"""VAPT orchestration: scope -> discovery -> port scan -> service checks -> web scan -> risk score."""
from __future__ import annotations

import logging
import threading
import time
import uuid

from ..models import SEVERITY_ORDER, Finding
from .portscan import host_alive, parse_ports, scan_host
from .scope import Scope, ScopeError
from .services import check_service, match_versions
from .webscan import WebScanner

log = logging.getLogger(__name__)
WEIGHTS = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}


def risk_score(findings: list[dict]) -> dict:
    raw = sum(WEIGHTS.get(f["severity"], 0) for f in findings)
    score = min(100, raw * 2)
    worst = max((SEVERITY_ORDER[f["severity"]] for f in findings), default=0)
    rating = {4: "Critical", 3: "High", 2: "Medium", 1: "Low", 0: "Informational"}[worst]
    return {"score": score, "rating": rating}


class VAPTRunner:
    def __init__(self, cfg: dict, storage=None, bus=None):
        self.cfg, self.storage, self.bus = cfg, storage, bus
        self.scope = Scope(cfg["scope"])

    def start(self, target: str, profile: str = "quick", ports: str | None = None, web: bool = True,
              active: bool = True, background=True) -> dict:
        ips, url = self.scope.expand(target)    # raises ScopeError -> caller shows it
        scan = {"id": f"scan-{uuid.uuid4().hex[:10]}", "ts": time.time(), "target": target, "profile": profile,
                "status": "running", "progress": 0.0, "log": [], "hosts": [], "summary": {}, "ips": ips[:1024]}
        self._save(scan)
        args = (scan, ips, url, profile, ports, web, active)
        if background:
            threading.Thread(target=self._run, args=args, daemon=True).start()
        else:
            self._run(*args)
        return scan

    def _save(self, scan):
        if self.storage:
            self.storage.save_scan(scan)
        if self.bus:
            self.bus.publish("scan", {k: scan[k] for k in ("id", "target", "status", "progress", "summary")} | {"last": scan["log"][-1:] })

    def _log(self, scan, msg):
        log.info("[%s] %s", scan["id"], msg)
        scan["log"].append(f"{time.strftime('%H:%M:%S')} {msg}")
        self._save(scan)

    def _add(self, scan, findings: list[Finding], all_f: list[dict]):
        seen = scan.setdefault("_seen", set())
        for f in findings:
            host = f.target.split("://")[-1].split("/")[0].split(":")[0]
            key = (f.title, host, f.port)
            if key in seen:
                continue
            seen.add(key)
            f.scan_id = scan["id"]
            all_f.append(f.to_dict())
            if self.storage:
                self.storage.save_finding(f)
            if self.bus:
                self.bus.publish("finding", f.to_dict())

    def _run(self, scan, ips, url, profile, ports, web, active):
        findings: list[dict] = []
        try:
            port_list = parse_ports(ports or ("all" if profile == "full" else "top"))
            timeout = float(self.cfg.get("connect_timeout", 1.0))
            if url and profile == "web":
                targets = []
            elif len(ips) > 1:
                self._log(scan, f"host discovery on {len(ips)} addresses")
                targets = [ip for ip in ips if host_alive(ip)]
                self._log(scan, f"{len(targets)} hosts alive")
            else:
                targets = ips
            web_urls = [url] if url else []
            for i, ip in enumerate(targets):
                self._log(scan, f"port scanning {ip} ({len(port_list)} ports)")
                services = scan_host(ip, port_list, timeout, int(self.cfg.get("max_threads", 100)))
                scan["hosts"].append({"ip": ip, "services": services})
                self._log(scan, f"{ip}: {len(services)} open -> " + ", ".join(f"{s['port']}/{s['service']}" for s in services))
                for svc in services:
                    self._add(scan, check_service(ip, svc), findings)
                    if web and svc["service"] in ("http", "https") and not url:
                        web_urls.append(f"{svc['service']}://{ip}:{svc['port']}/")
                scan["progress"] = round((i + 1) / max(1, len(targets)) * (0.5 if web_urls else 1.0), 2)
                self._save(scan)
            for j, wu in enumerate(dict.fromkeys(web_urls)):
                self._log(scan, f"web application scan: {wu}")
                ws = WebScanner(wu, float(self.cfg.get("http_timeout", 5.0)), log=lambda m: self._log(scan, m), active=active,
                                max_pages=int(self.cfg.get("max_pages", 40)), proxy=self.cfg.get("proxy") or None)
                fs = ws.run()
                # server header -> version CVEs
                r = ws.req("GET", wu)
                if r is not None:
                    hdrs = " ".join(f"{k}: {v}" for k, v in r.headers.items())
                    fs += match_versions(hdrs, wu, ws.port, "http")
                self._add(scan, fs, findings)
                scan["progress"] = round(0.5 + (j + 1) / len(web_urls) * 0.5, 2)
            scan.pop("_seen", None)
            counts = {s: sum(1 for f in findings if f["severity"] == s) for s in WEIGHTS}
            scan["summary"] = {"findings": len(findings), "by_severity": counts, **risk_score(findings),
                               "hosts_scanned": len(targets), "web_apps": len(set(web_urls))}
            scan["status"], scan["progress"] = "completed", 1.0
            self._log(scan, f"done: {len(findings)} findings, risk {scan['summary']['rating']} ({scan['summary']['score']}/100)")
        except ScopeError as e:
            scan["status"] = "rejected"; self._log(scan, f"SCOPE: {e}")
        except Exception as e:
            log.exception("scan failed")
            scan["status"] = "error"; self._log(scan, f"error: {e}")
        scan["findings"] = findings
        scan.pop("_seen", None)
        self._save(scan)
        return scan
