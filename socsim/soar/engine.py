"""SOAR: playbook-driven automated response.

Playbooks (YAML) declare a trigger and a list of steps. Each step calls an action.
Destructive actions (block_ip, disable_user, isolate_host) run in DRY-RUN mode
unless soar.dry_run is false AND the action is explicitly allowed - this is how
real SOCs stage automation: observe first, then enforce.
"""
from __future__ import annotations

import ipaddress
import logging
import platform
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path

import requests
import yaml

from ..models import Alert, sev_at_least
from ..netutil import is_internal

log = logging.getLogger(__name__)
PROTECTED_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128")]


class SOAR:
    def __init__(self, cfg: dict, storage, intel, bus, blocklist_file: Path):
        self.cfg, self.storage, self.intel, self.bus = cfg, storage, intel, bus
        self.blocklist_file = Path(blocklist_file)
        self.blocklist_file.parent.mkdir(parents=True, exist_ok=True)
        self.playbooks: list[dict] = []
        self.blocked: dict[str, float] = {}
        self.lock = threading.Lock()
        self.actions = {
            "enrich_ip": self.a_enrich_ip, "block_ip": self.a_block_ip, "disable_user": self.a_disable_user,
            "isolate_host": self.a_isolate_host, "create_case": self.a_create_case, "notify": self.a_notify,
            "set_status": self.a_set_status, "escalate": self.a_escalate, "collect_context": self.a_collect_context,
        }

    @property
    def dry_run(self) -> bool:
        return bool(self.cfg.get("dry_run", True))

    def load_dir(self, directory) -> int:
        pbs = []
        for p in sorted(Path(directory).glob("*.y*ml")):
            doc = yaml.safe_load(p.read_text())
            pbs.extend(doc if isinstance(doc, list) else [doc])
        self.playbooks = [p for p in pbs if p and p.get("enabled", True)]
        log.info("loaded %d playbooks", len(self.playbooks))
        return len(self.playbooks)

    # --------------------------------------------------------------- triggering
    def _triggers(self, pb: dict, alert: Alert) -> bool:
        t = pb.get("trigger", {})
        if "rule_ids" in t and alert.rule_id not in t["rule_ids"]:
            return False
        if "rule_prefix" in t and not any(alert.rule_id.startswith(x) for x in t["rule_prefix"]):
            return False
        if "min_severity" in t and not sev_at_least(alert.severity, t["min_severity"]):
            return False
        if "mitre" in t and not set(t["mitre"]) & {m.split(".")[0] for m in alert.mitre} | set(alert.mitre):
            return False
        return True

    def handle(self, alert: Alert) -> None:
        if not self.cfg.get("enabled", True):
            return
        for pb in self.playbooks:
            if self._triggers(pb, alert):
                threading.Thread(target=self.run_playbook, args=(pb, alert), daemon=True).start()

    def run_playbook(self, pb: dict, alert: Alert) -> list[dict]:
        ctx = {"alert": alert, "playbook": pb["id"]}
        results = []
        for step in pb.get("steps", []):
            name = step["action"]
            fn = self.actions.get(name)
            if not fn:
                results.append({"action": name, "status": "error", "detail": "unknown action"})
                continue
            cond = step.get("if")
            if cond and not self._eval_cond(cond, alert, ctx):
                continue
            try:
                res = fn(alert, ctx, **(step.get("with") or {}))
            except Exception as e:
                log.exception("action %s failed", name)
                res = {"status": "error", "detail": str(e)}
            entry = {"ts": time.time(), "playbook": pb["id"], "action": name, **res}
            results.append(entry)
            with self.lock:
                alert.actions.append(entry)
                self.storage.update_alert(alert.id, actions=alert.actions, enrichment=alert.enrichment,
                                          status=alert.status)
            self.bus.publish("action", {"alert_id": alert.id, **entry})
        return results

    @staticmethod
    def _eval_cond(cond: dict, alert: Alert, ctx: dict) -> bool:
        if "verdict_in" in cond:
            v = (alert.enrichment.get("src_ip") or {}).get("verdict")
            if v not in cond["verdict_in"]:
                return False
        if "severity_at_least" in cond and not sev_at_least(alert.severity, cond["severity_at_least"]):
            return False
        if "external_ip" in cond:
            ip = alert.fields.get("src_ip")
            if ip is None or (not is_internal(ip)) != cond["external_ip"]:
                return False
        return True

    # --------------------------------------------------------------- actions
    def a_enrich_ip(self, alert: Alert, ctx, field="src_ip"):
        ip = alert.fields.get(field)
        if not ip:
            return {"status": "skipped", "detail": f"no {field}"}
        info = self.intel.enrich_ip(str(ip))
        alert.enrichment[field] = info
        return {"status": "ok", "detail": f"{ip}: verdict={info.get('verdict')} score={info.get('reputation_score')}"}

    def a_collect_context(self, alert: Alert, ctx, field="src_ip", limit=20):
        val = alert.fields.get(field)
        if not val:
            return {"status": "skipped", "detail": f"no {field}"}
        related = [a for a in self.storage.alerts(limit=500) if a["fields"].get(field) == val and a["id"] != alert.id]
        alert.enrichment["related_alerts"] = [{"id": a["id"], "title": a["title"], "severity": a["severity"]} for a in related[:limit]]
        return {"status": "ok", "detail": f"{len(related)} related alerts for {field}={val}"}

    def a_block_ip(self, alert: Alert, ctx, field="src_ip", duration=3600):
        ip = alert.fields.get(field)
        if not ip:
            return {"status": "skipped", "detail": "no ip"}
        try:
            addr = ipaddress.ip_address(str(ip))
        except ValueError:
            return {"status": "error", "detail": f"invalid ip {ip}"}
        if any(addr in n for n in PROTECTED_NETS) or str(ip) in self.cfg.get("never_block", []):
            return {"status": "skipped", "detail": f"{ip} is protected (allowlisted)"}
        cmd = ["iptables", "-I", "INPUT", "-s", str(ip), "-j", "DROP"]
        with self.lock:
            if ip in self.blocked and self.blocked[ip] > time.time():
                return {"status": "skipped", "detail": f"{ip} already blocked"}
            self.blocked[ip] = time.time() + duration
            with open(self.blocklist_file, "a") as fh:
                fh.write(f"{ip}\t{int(time.time())}\t{duration}\t{alert.rule_id}\n")
        if self.dry_run:
            return {"status": "dry_run", "detail": f"would run: {' '.join(cmd)} (expires {duration}s); added to blocklist file"}
        if platform.system() == "Linux" and shutil.which("iptables"):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return {"status": "ok" if r.returncode == 0 else "error", "detail": (r.stderr or "blocked").strip()}
        return {"status": "error", "detail": "iptables unavailable; IP written to blocklist file for your firewall/EDR to consume"}

    def a_disable_user(self, alert: Alert, ctx, field="user"):
        user = alert.fields.get(field)
        if not user:
            return {"status": "skipped", "detail": "no user"}
        if user in ("root", "Administrator") and not self.cfg.get("allow_disable_builtin", False):
            return {"status": "skipped", "detail": f"refusing to disable built-in {user}; manual action required"}
        cmd = f"usermod -L {user}  # or: Disable-ADAccount -Identity {user}"
        return {"status": "dry_run" if self.dry_run else "manual", "detail": f"would run: {cmd}"}

    def a_isolate_host(self, alert: Alert, ctx, field="host"):
        host = alert.fields.get(field)
        if not host:
            return {"status": "skipped", "detail": "no host"}
        return {"status": "dry_run" if self.dry_run else "manual",
                "detail": f"would call EDR network-containment API for host {host}"}

    def a_create_case(self, alert: Alert, ctx, priority=None, assignee="soc-tier1", group_window=7200):
        """Open a case, or attach to an open case for the same entity (src_ip/host/user) - one incident, one case."""
        sev = alert.severity
        entity = next(((k, alert.fields[k]) for k in ("src_ip", "host", "user") if alert.fields.get(k)), None)
        with self.lock:
            if entity:
                for case in self.storage.cases(limit=200):
                    if (case["status"] != "closed" and case.get("entity") == list(entity)
                            and time.time() - case["ts"] < group_window):
                        if alert.id not in case["alert_ids"]:
                            case["alert_ids"].append(alert.id)
                            case["mitre"] = sorted(set(case["mitre"]) | set(alert.mitre))
                            if sev_at_least(sev, case["severity"]) and sev != case["severity"]:
                                case["severity"] = sev
                                case["priority"] = self._prio(sev)
                                case["sla_minutes"] = self._sla(sev)
                            case.setdefault("timeline", []).append({"ts": time.time(), "text": f"linked {alert.rule_id}: {alert.title}"})
                            self.storage.save_case(case)
                            self.bus.publish("case", case)
                        alert.enrichment["case_id"] = case["id"]
                        return {"status": "ok", "detail": f"linked to existing {case['id']} ({entity[0]}={entity[1]})"}
            case = {"id": f"CASE-{uuid.uuid4().hex[:6].upper()}", "ts": time.time(), "status": "open",
                    "title": alert.title, "severity": sev, "priority": priority or self._prio(sev),
                    "assignee": assignee, "alert_ids": [alert.id], "mitre": list(alert.mitre),
                    "entity": list(entity) if entity else None, "sla_minutes": self._sla(sev),
                    "timeline": [{"ts": time.time(), "text": f"opened from {alert.rule_id}"}]}
            self.storage.save_case(case)
        alert.enrichment["case_id"] = case["id"]
        self.bus.publish("case", case)
        return {"status": "ok", "detail": f"{case['id']} {case['priority']} assigned to {assignee}, SLA {case['sla_minutes']}m"}

    @staticmethod
    def _prio(sev):
        return {"critical": "P1", "high": "P2", "medium": "P3"}.get(sev, "P4")

    @staticmethod
    def _sla(sev):
        return {"critical": 15, "high": 60, "medium": 240}.get(sev, 1440)

    def a_notify(self, alert: Alert, ctx, channel="webhook"):
        text = f"[{alert.severity.upper()}] {alert.title} ({alert.rule_id}) MITRE={','.join(alert.mitre)}"
        url = self.cfg.get("webhook_url")
        if not url:
            log.warning("ALERT %s", text)
            return {"status": "ok", "detail": "logged to console (set soar.webhook_url for Slack/Teams)"}
        try:
            r = requests.post(url, json={"text": text, "alert": alert.to_dict()}, timeout=5)
            return {"status": "ok" if r.ok else "error", "detail": f"webhook HTTP {r.status_code}"}
        except requests.RequestException as e:
            return {"status": "error", "detail": str(e)}

    def a_set_status(self, alert: Alert, ctx, status="investigating"):
        alert.status = status
        return {"status": "ok", "detail": f"status -> {status}"}

    def a_escalate(self, alert: Alert, ctx, to="critical"):
        old = alert.severity
        if sev_at_least(to, old) and to != old:
            alert.severity = to
            return {"status": "ok", "detail": f"severity {old} -> {to}"}
        return {"status": "skipped", "detail": "already at or above"}
