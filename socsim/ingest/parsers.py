"""Log parsers -> normalized Event fields.

Normalized field names (ECS-inspired, flattened):
  event_type, outcome, service, src_ip, dst_ip, dst_port, user, host,
  http_method, url, status, user_agent, bytes, process, command_line, event_id
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote_plus

from ..models import Event

# --- Linux auth (sshd / sudo / useradd) ---------------------------------------
SYSLOG_PREFIX = re.compile(
    r"^(?:<\d+>)?(?P<ts>\w{3}\s+\d+\s[\d:]+|\d{4}-\d\d-\d\dT[\d:.+\-Z]+)\s+(?P<host>\S+)\s+(?P<prog>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")
SSH_FAIL = re.compile(r"Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
SSH_OK = re.compile(r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")
SUDO = re.compile(r"^\s*(?P<user>\S+) : (?:.*?;\s*)?TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$")
SUDO_FAIL = re.compile(r"(?P<user>\S+) : (?:\d+ )?incorrect password attempts?")
USERADD = re.compile(r"new user: name=(?P<user>[^,]+)")

# --- Web access (Apache/Nginx combined) ----------------------------------------
COMBINED = re.compile(
    r'^(?P<ip>[\d.:a-fA-F]+) \S+ (?P<authuser>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')

# --- iptables / netfilter firewall ---------------------------------------------
FW_KV = re.compile(r"(\w+)=(\S*)")


def _kv_firewall(msg: str) -> dict | None:
    if "SRC=" not in msg or "DST=" not in msg:
        return None
    kv = dict(FW_KV.findall(msg))
    action = "drop" if re.search(r"DROP|BLOCK|REJECT|DENY", msg, re.I) else "allow"
    out = {"event_type": "network_connection", "src_ip": kv.get("SRC"), "dst_ip": kv.get("DST"),
           "protocol": kv.get("PROTO", "").lower(), "action": action}
    if kv.get("DPT"):
        out["dst_port"] = int(kv["DPT"])
    if kv.get("SPT"):
        out["src_port"] = int(kv["SPT"])
    return out


def parse_auth(line: str) -> dict | None:
    m = SYSLOG_PREFIX.match(line)
    if not m:
        return None
    msg, prog = m["msg"], m["prog"].split("/")[-1]
    base = {"host": m["host"], "service": prog}
    if prog == "sshd":
        if (s := SSH_FAIL.search(msg)):
            return {**base, "event_type": "auth_failure", "outcome": "failure", "user": s["user"],
                    "src_ip": s["ip"], "src_port": int(s["port"]), "auth_method": s["method"]}
        if (s := SSH_INVALID.search(msg)):
            return {**base, "event_type": "auth_invalid_user", "outcome": "failure", "user": s["user"], "src_ip": s["ip"]}
        if (s := SSH_OK.search(msg)):
            return {**base, "event_type": "auth_success", "outcome": "success", "user": s["user"],
                    "src_ip": s["ip"], "src_port": int(s["port"]), "auth_method": s["method"]}
    if prog == "sudo":
        if (s := SUDO_FAIL.search(msg)):
            cmd = SUDO.search(msg)
            return {**base, "event_type": "privilege_use", "user": s["user"], "outcome": "failure",
                    "command_line": cmd["cmd"] if cmd else ""}
        if (s := SUDO.search(msg)):
            return {**base, "event_type": "privilege_use", "user": s["user"], "target_user": s["target"],
                    "command_line": s["cmd"], "outcome": "success"}
    if prog in ("useradd", "adduser") and (s := USERADD.search(msg)):
        return {**base, "event_type": "user_created", "user": s["user"]}
    if (fw := _kv_firewall(msg)):
        return {**base, **fw}
    if prog in ("bash", "sh", "zsh", "auditd", "audit", "process"):
        return {**base, "event_type": "process_start", "command_line": msg}
    return {**base, "event_type": "syslog", "message": msg}


def parse_web(line: str) -> dict | None:
    m = COMBINED.match(line)
    if not m:
        return None
    url = m["url"]
    return {
        "event_type": "http_request", "service": "web", "src_ip": m["ip"], "http_method": m["method"],
        "url": url, "url_decoded": unquote_plus(unquote_plus(url)), "status": int(m["status"]),
        "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]), "referrer": m["ref"] or "",
        "user_agent": m["ua"] or "", "outcome": "success" if int(m["status"]) < 400 else "failure",
    }


# Windows Security Event IDs -> normalized event_type
WIN_EVENTS = {
    4624: ("auth_success", "success"), 4625: ("auth_failure", "failure"), 4688: ("process_start", None),
    4720: ("user_created", None), 4732: ("group_member_added", None), 4728: ("group_member_added", None),
    1102: ("log_cleared", None), 4698: ("scheduled_task_created", None), 7045: ("service_installed", None),
    4672: ("special_privileges", None), 10: ("process_access", None),  # 10 = Sysmon ProcessAccess
    3: ("network_connection", None),  # Sysmon NetworkConnect
}


def parse_json(line: str) -> dict | None:
    """Generic JSON lines. Understands Windows-style EventID payloads (e.g. from winlogbeat)."""
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    out = {k: v for k, v in obj.items() if not isinstance(v, (dict, list))}
    eid = obj.get("EventID", obj.get("event_id"))
    if eid is not None:
        eid = int(eid)
        out["event_id"] = eid
        etype, outcome = WIN_EVENTS.get(eid, ("windows_event", None))
        out.setdefault("event_type", etype)
        if outcome:
            out.setdefault("outcome", outcome)
        mapping = {"IpAddress": "src_ip", "TargetUserName": "user", "SubjectUserName": "subject_user",
                   "NewProcessName": "process", "CommandLine": "command_line", "Computer": "host",
                   "TargetImage": "target_process", "SourceImage": "process", "GroupName": "group",
                   "DestinationIp": "dst_ip", "DestinationPort": "dst_port", "LogonType": "logon_type",
                   "ServiceName": "service_name", "TaskName": "task_name", "ImagePath": "command_line"}
        for k, v in mapping.items():
            if k in obj and v not in out:
                out[v] = obj[k]
        out.setdefault("service", "windows")
    return out


PARSERS = {"auth": parse_auth, "syslog": parse_auth, "web": parse_web, "json": parse_json, "firewall": parse_auth}


def parse_line(line: str, parser: str = "auto", source: str | None = None) -> Event | None:
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    fields = None
    if parser == "auto":
        for name in ("json", "web", "auth"):
            if (fields := PARSERS[name](line)):
                parser = name
                break
    else:
        fields = PARSERS.get(parser, parse_auth)(line)
    if fields is None:
        fields = {"event_type": "unparsed", "message": line}
    if isinstance(fields.get("dst_port"), str) and fields["dst_port"].isdigit():
        fields["dst_port"] = int(fields["dst_port"])
    return Event(source=source or parser, raw=line, fields=fields)
