"""Version-based vulnerability matching + active, non-destructive service misconfiguration checks."""
from __future__ import annotations

import ftplib
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

from ..models import Finding

SIG_FILE = Path(__file__).with_name("signatures.yml")
_SIGS = None


def _ver(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s))


def _in_range(v: tuple, r: dict) -> bool:
    if "eq" in r and v[:len(_ver(r["eq"]))] != _ver(r["eq"]):
        return False
    if "gte" in r and v < _ver(r["gte"]):
        return False
    if "lt" in r and v >= _ver(r["lt"]):
        return False
    if "lte" in r and v[:len(_ver(r["lte"]))] > _ver(r["lte"]):
        return False
    return True


def match_versions(text: str, target: str, port: int, service: str) -> list[Finding]:
    global _SIGS
    if _SIGS is None:
        _SIGS = yaml.safe_load(SIG_FILE.read_text())
    out = []
    for sig in _SIGS:
        m = re.search(sig["regex"], text)
        if not m:
            continue
        v = tuple(int(g) for g in m.groups() if g and g.isdigit())
        for c in sig["checks"]:
            if any(_in_range(v, r) for r in c["affected"]):
                out.append(Finding(
                    target=target, port=port, service=service, category="vulnerable-version",
                    title=f"{c['title']}", severity=c["severity"], cve=c.get("cve", []), cvss=c.get("cvss"),
                    description=f"{sig['product']} version {m.group(0)} detected. Version-based match: confirm patch level (distros backport fixes).",
                    evidence=m.group(0), remediation=c.get("remediation", "")))
    return out


def _f(target, port, service, title, severity, category, desc, evidence, remediation, cvss=None, cve=None):
    return Finding(target=target, port=port, service=service, title=title, severity=severity, category=category,
                   description=desc, evidence=evidence[:2000], remediation=remediation, cvss=cvss, cve=cve or [])


def _talk(ip, port, payload: bytes, timeout=3.0, read=4096) -> bytes:
    with socket.create_connection((ip, port), timeout=timeout) as s:
        s.settimeout(timeout)
        if payload:
            s.sendall(payload)
        data = b""
        end = time.time() + timeout
        while time.time() < end and len(data) < read:
            try:
                chunk = s.recv(read)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if payload and len(chunk) < read:
                break
        return data


def check_service(ip: str, svc: dict, timeout=3.0) -> list[Finding]:
    port, service, banner = svc["port"], svc["service"], svc.get("banner", "")
    F = []
    T = ip

    if service == "ftp":
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=timeout)
            ftp.login("anonymous", "anonymous@example.com")
            listing = []
            try:
                ftp.retrlines("LIST", listing.append)
            except ftplib.all_errors:
                pass
            ftp.quit()
            F.append(_f(T, port, service, "Anonymous FTP login allowed", "high", "misconfiguration",
                        "The FTP server accepts anonymous logins, exposing files and possibly allowing uploads.",
                        "230 login ok; LIST:\n" + "\n".join(listing[:15]),
                        "Disable anonymous access (anonymous_enable=NO) or restrict to a read-only chroot.", 7.5))
        except ftplib.all_errors:
            pass
        F.append(_f(T, port, service, "Cleartext FTP service", "medium", "cryptography",
                    "FTP transmits credentials in cleartext.", banner, "Replace with SFTP/FTPS.", 5.9))

    elif service == "telnet":
        F.append(_f(T, port, service, "Telnet service exposed", "high", "cryptography",
                    "Telnet sends credentials and sessions in cleartext and is a top botnet target (Mirai).",
                    banner or f"tcp/{port} open", "Disable telnet; use SSH with key auth.", 7.5))

    elif service == "redis":
        try:
            r = _talk(ip, port, b"PING\r\n", timeout).decode(errors="replace")
            if "+PONG" in r:
                info = _talk(ip, port, b"INFO server\r\n", timeout).decode(errors="replace")
                ver = re.search(r"redis_version:(\S+)", info)
                F.append(_f(T, port, service, "Redis accessible without authentication", "critical", "authentication",
                            "Unauthenticated Redis allows data theft and commonly RCE (CONFIG SET dir + SSH key / cron write, or module load).",
                            f"PING -> +PONG; version {ver.group(1) if ver else '?'}",
                            "Set requirepass/ACLs, bind to localhost, enable protected-mode, firewall the port.", 9.8))
        except OSError:
            pass

    elif service == "memcached":
        try:
            r = _talk(ip, port, b"stats\r\n", timeout).decode(errors="replace")
            if "STAT " in r:
                F.append(_f(T, port, service, "Memcached exposed without authentication", "high", "authentication",
                            "Open memcached leaks cached data and can be abused for UDP DDoS amplification.",
                            r[:300], "Bind to localhost, disable UDP (-U 0), enable SASL.", 7.5))
        except OSError:
            pass

    elif service == "elasticsearch":
        try:
            r = _talk(ip, port, f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode(), timeout).decode(errors="replace")
            if "cluster_name" in r:
                F.append(_f(T, port, service, "Elasticsearch API exposed without authentication", "critical", "authentication",
                            "Anyone can read, modify or delete all indices.", r[-400:],
                            "Enable xpack.security, require TLS + auth, restrict network access.", 9.1))
        except OSError:
            pass

    elif service == "docker":
        try:
            r = _talk(ip, port, f"GET /version HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode(), timeout).decode(errors="replace")
            if "ApiVersion" in r:
                F.append(_f(T, port, service, "Docker Engine API exposed without TLS/auth", "critical", "authentication",
                            "Unauthenticated Docker API = root on the host (run privileged container mounting /).",
                            r[-300:], "Never expose 2375. Use the unix socket, or TLS client-cert auth on 2376.", 10.0))
        except OSError:
            pass

    elif service == "vnc":
        if banner.startswith("RFB"):
            F.append(_f(T, port, service, "VNC service exposed", "medium", "exposure",
                        "Remote desktop over VNC is frequently weakly authenticated.", banner,
                        "Restrict to VPN; enforce strong auth; tunnel over SSH.", 6.5))

    elif service in ("smb", "rdp", "mysql", "postgresql", "mssql", "oracle", "mongodb", "winrm", "ldap",
                     "kubelet", "kubernetes", "couchdb", "cassandra", "kafka", "rpcbind", "nfs", "rsync", "mqtt", "msrpc", "netbios"):
        sev = "high" if service in ("smb", "rdp", "mongodb", "kubelet") else "medium"
        F.append(_f(T, port, service, f"{service.upper()} service exposed on the network", sev, "exposure",
                    f"{service} should not be reachable from untrusted networks. SMB/RDP are primary ransomware entry points; "
                    f"databases should only accept connections from app servers.",
                    banner or f"tcp/{port} open", f"Firewall {service} to trusted sources only, require strong auth, keep patched.",
                    8.1 if sev == "high" else 5.3))

    if svc.get("tls"):
        F += check_tls(ip, port, service, timeout)
    if banner:
        F += match_versions(banner, T, port, service)
    return F


def check_tls(ip: str, port: int, service: str, timeout=4.0) -> list[Finding]:
    F = []
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=ip):
            pass
    except ssl.SSLCertVerificationError as e:
        F.append(_f(ip, port, service, "Untrusted TLS certificate", "medium", "cryptography",
                    "Certificate failed validation (self-signed, expired or unknown CA). Users are trained to click through -> MITM.",
                    str(e.verify_message), "Use a certificate from a trusted CA (e.g. Let's Encrypt) and automate renewal.", 5.3))
    except (OSError, ssl.SSLError):
        return F
    # certificate expiry (fetch without verification)
    try:
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname, ctx2.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as s, ctx2.wrap_socket(s, server_hostname=ip) as ss:
            proto, cipher = ss.version(), ss.cipher()
            der = ss.getpeercert(binary_form=True)
        if der:
            pem = ssl.DER_cert_to_PEM_cert(der)
            exp = _cert_expiry(pem)
            if exp:
                days = (exp - datetime.now(timezone.utc)).days
                if days < 0:
                    F.append(_f(ip, port, service, "TLS certificate expired", "high", "cryptography",
                                f"Certificate expired {-days} days ago.", f"notAfter={exp.isoformat()}", "Renew the certificate.", 7.4))
                elif days < 30:
                    F.append(_f(ip, port, service, "TLS certificate expires soon", "low", "cryptography",
                                f"Certificate expires in {days} days.", f"notAfter={exp.isoformat()}", "Renew and automate renewal.", 3.1))
        if cipher and cipher[2] and cipher[2] < 128:
            F.append(_f(ip, port, service, "Weak TLS cipher negotiated", "medium", "cryptography",
                        "Cipher strength below 128 bits.", str(cipher), "Restrict to AEAD ciphers (AES-GCM / CHACHA20).", 5.9))
    except (OSError, ssl.SSLError):
        pass
    # legacy protocol support
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.minimum_version = c.maximum_version = ver
            c.set_ciphers("ALL:@SECLEVEL=0")
            with socket.create_connection((ip, port), timeout=timeout) as s, c.wrap_socket(s, server_hostname=ip):
                F.append(_f(ip, port, service, f"Deprecated protocol {name} enabled", "medium", "cryptography",
                            f"{name} is deprecated (RFC 8996) and vulnerable to downgrade attacks (BEAST/POODLE family).",
                            f"handshake succeeded with {name}", "Allow only TLS 1.2 and TLS 1.3.", 5.9))
        except (OSError, ssl.SSLError, ValueError):
            pass
    return F


def _cert_expiry(pem: str):
    """Parse notAfter without third-party libs by round-tripping through a temp file."""
    import tempfile, os
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        name = fh.name
    try:
        info = ssl._ssl._test_decode_cert(name)  # stdlib helper, stable for years
        return datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except Exception:
        return None
    finally:
        os.unlink(name)
