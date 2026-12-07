"""Configuration loader. Settings live in config/settings.yaml; env vars override."""
from __future__ import annotations

import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

DEFAULTS = {
    "server": {"host": "127.0.0.1", "port": 8000},
    "database": "data/socsim.db",
    "rules_dir": "rules",
    "playbooks_dir": "playbooks",
    "intel": {"ioc_file": "intel/iocs.txt", "abuseipdb_api_key": ""},
    "ingest": {"files": [], "syslog_udp_port": 5514, "enable_syslog": True},
    "soar": {"enabled": True, "dry_run": True, "webhook_url": "", "blocklist_file": "data/blocklist.txt"},
    "vapt": {
        "scope": ["127.0.0.1/32"],
        "max_threads": 100,
        "connect_timeout": 1.0,
        "http_timeout": 5.0,
    },
}


def _merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in (override or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path: str | os.PathLike | None = None) -> dict:
    path = Path(path or os.environ.get("SOCSIM_CONFIG", ROOT / "config" / "settings.yaml"))
    data = {}
    if path.exists():
        data = yaml.safe_load(path.read_text()) or {}
    cfg = _merge(DEFAULTS, data)
    if os.environ.get("SOCSIM_SCOPE"):
        cfg["vapt"]["scope"] = [s.strip() for s in os.environ["SOCSIM_SCOPE"].split(",") if s.strip()]
    if os.environ.get("SOCSIM_WEBHOOK"):
        cfg["soar"]["webhook_url"] = os.environ["SOCSIM_WEBHOOK"]
    if os.environ.get("ABUSEIPDB_API_KEY"):
        cfg["intel"]["abuseipdb_api_key"] = os.environ["ABUSEIPDB_API_KEY"]
    return cfg


def resolve(p: str) -> Path:
    """Resolve a config-relative path against the project root."""
    pp = Path(p)
    return pp if pp.is_absolute() else ROOT / pp
