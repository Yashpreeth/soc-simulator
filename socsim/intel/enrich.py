"""Threat intelligence: IOC matching at ingest + IP enrichment for alerts."""
from __future__ import annotations

import ipaddress
import logging
import re
from pathlib import Path

import requests

from ..netutil import is_internal

log = logging.getLogger(__name__)
DOMAIN_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.I)


class ThreatIntel:
    def __init__(self, ioc_file: str | Path | None = None, abuseipdb_key: str = ""):
        self.ips: dict[str, tuple] = {}
        self.cidrs: list[tuple] = []
        self.domains: dict[str, tuple] = {}
        self.hashes: dict[str, tuple] = {}
        self.abuseipdb_key = abuseipdb_key
        self._cache: dict[str, dict] = {}
        if ioc_file:
            self.load(ioc_file)

    def load(self, path: str | Path) -> int:
        n = 0
        self.ips, self.cidrs, self.domains, self.hashes, self._cache = {}, [], {}, {}, {}
        p = Path(path)
        if not p.exists():
            log.warning("IOC file %s not found", p)
            return 0
        for line in p.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [x.strip() for x in line.split(",", 3)]
            if len(parts) < 2:
                continue
            typ, val = parts[0].lower(), parts[1]
            meta = (parts[2] if len(parts) > 2 else "", int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 50)
            self.add(typ, val, *meta)
            n += 1
        log.info("loaded %d IOCs", n)
        return n

    def add(self, typ: str, val: str, desc: str = "", confidence: int = 50):
        meta = (desc, confidence)
        if typ == "ip":
            self.ips[val] = meta
        elif typ == "cidr":
            self.cidrs.append((ipaddress.ip_network(val, strict=False), meta))
        elif typ == "domain":
            self.domains[val.lower()] = meta
        elif typ == "hash":
            self.hashes[val.lower()] = meta

    def lookup_ip(self, ip: str) -> tuple | None:
        if not ip:
            return None
        if ip in self.ips:
            return ("ip", ip, *self.ips[ip])
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, meta in self.cidrs:
            if addr in net:
                return ("cidr", str(net), *meta)
        return None

    def lookup_domain(self, text: str) -> tuple | None:
        for d in DOMAIN_RE.findall(text or ""):
            d = d.lower()
            parts = d.split(".")
            for i in range(len(parts) - 1):   # match parent domains too
                cand = ".".join(parts[i:])
                if cand in self.domains:
                    return ("domain", cand, *self.domains[cand])
        return None

    def match_event(self, fields: dict) -> dict | None:
        """Return IOC fields to merge into the event, or None."""
        hit = self.lookup_ip(str(fields.get("src_ip", ""))) or self.lookup_ip(str(fields.get("dst_ip", "")))
        if not hit:
            for k in ("domain", "query", "url", "command_line", "referrer"):
                if fields.get(k) and (hit := self.lookup_domain(str(fields[k]))):
                    break
        if not hit:
            for k in ("md5", "sha1", "sha256", "hash"):
                if str(fields.get(k, "")).lower() in self.hashes:
                    v = str(fields[k]).lower()
                    hit = ("hash", v, *self.hashes[v])
                    break
        if not hit:
            return None
        typ, val, desc, conf = hit
        return {"ioc_match": True, "ioc_type": typ, "ioc_value": val, "ioc_desc": desc, "ioc_confidence": conf}

    def enrich_ip(self, ip: str) -> dict:
        if not ip:
            return {}
        if ip in self._cache:
            return self._cache[ip]
        info: dict = {"ip": ip}
        try:
            a = ipaddress.ip_address(ip)
            info.update(private=is_internal(ip), loopback=a.is_loopback, reserved=a.is_reserved, version=a.version)
        except ValueError:
            info["valid"] = False
            return info
        hit = self.lookup_ip(ip)
        info["ioc"] = {"type": hit[0], "value": hit[1], "description": hit[2], "confidence": hit[3]} if hit else None
        score = hit[3] if hit else 0
        if self.abuseipdb_key and not info["private"]:
            try:
                r = requests.get("https://api.abuseipdb.com/api/v2/check", timeout=5,
                                 headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                                 params={"ipAddress": ip, "maxAgeInDays": 90})
                d = r.json().get("data", {})
                info["abuseipdb"] = {k: d.get(k) for k in ("abuseConfidenceScore", "countryCode", "isp", "totalReports", "usageType")}
                score = max(score, d.get("abuseConfidenceScore") or 0)
            except Exception as e:  # network optional
                info["abuseipdb_error"] = str(e)
        info["reputation_score"] = score
        info["verdict"] = "malicious" if score >= 75 else "suspicious" if score >= 40 else "unknown"
        self._cache[ip] = info
        return info
