"""Rules of engagement. Every VAPT action passes through here first.

Scanning systems you are not authorised to test is illegal in most jurisdictions
(CFAA, Computer Misuse Act, IT Act 2000 s.43/66...). The scope list in
config/settings.yaml is your written authorisation boundary - keep it tight.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class ScopeError(PermissionError):
    pass


class Scope:
    def __init__(self, entries: list[str]):
        self.nets, self.hosts = [], set()
        for e in entries:
            e = e.strip()
            try:
                self.nets.append(ipaddress.ip_network(e, strict=False))
            except ValueError:
                self.hosts.add(e.lower())

    def ip_allowed(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.nets)

    def check_host(self, host: str) -> list[str]:
        """Resolve host; every resolved IP must be in scope (or hostname explicitly listed)."""
        host = host.strip().lower()
        try:
            ips = [str(ipaddress.ip_address(host))]
        except ValueError:
            try:
                ips = sorted({ai[4][0] for ai in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)})
            except socket.gaierror as e:
                raise ScopeError(f"cannot resolve {host}: {e}")
            if host in self.hosts:
                return ips
        bad = [ip for ip in ips if not self.ip_allowed(ip)]
        if bad:
            raise ScopeError(f"{host} -> {', '.join(bad)} is OUT OF SCOPE. Add it to vapt.scope only if you have written authorisation.")
        return ips

    def expand(self, target: str) -> tuple[list[str], str | None]:
        """Return (ips, base_url_or_None) for a host, IP, CIDR (<= /22) or URL target."""
        target = target.strip()
        if "://" in target:
            u = urlparse(target)
            if u.scheme not in ("http", "https") or not u.hostname:
                raise ScopeError("only http/https URLs supported")
            return self.check_host(u.hostname), target
        if "/" in target:
            net = ipaddress.ip_network(target, strict=False)
            if net.num_addresses > 1024:
                raise ScopeError("range too large (max /22) - split it up")
            if not any(net.subnet_of(n) for n in self.nets if n.version == net.version):
                raise ScopeError(f"{net} is OUT OF SCOPE")
            hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
            return hosts, None
        return self.check_host(target), None
