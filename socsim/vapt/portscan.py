"""Concurrent TCP connect scanner with banner grabbing (no raw sockets / root needed)."""
from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

TOP_PORTS = [21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 514, 587, 631,
             636, 873, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3000, 3128, 3268,
             3306, 3389, 4444, 4848, 5000, 5001, 5060, 5432, 5601, 5672, 5900, 5984, 5985, 5986, 6379, 6443,
             7001, 7077, 8000, 8008, 8009, 8080, 8081, 8088, 8443, 8500, 8888, 9000, 9001, 9042, 9090, 9092,
             9200, 9300, 9443, 10000, 10250, 11211, 15672, 27017, 50000]

SERVICE_BY_PORT = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
                   135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
                   587: "smtp", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
                   1883: "mqtt", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3306: "mysql", 3389: "rdp",
                   5432: "postgresql", 5601: "kibana", 5672: "amqp", 5900: "vnc", 5984: "couchdb", 5985: "winrm",
                   6379: "redis", 6443: "kubernetes", 8443: "https", 9042: "cassandra", 9092: "kafka",
                   9200: "elasticsearch", 10250: "kubelet", 11211: "memcached", 27017: "mongodb"}
HTTP_HINT_PORTS = {80, 81, 3000, 5000, 5001, 5601, 8000, 8008, 8080, 8081, 8088, 8500, 8888, 9000, 9090, 10000, 15672}
TLS_HINT_PORTS = {443, 465, 636, 993, 995, 2376, 4848, 5986, 6443, 8443, 9443, 10250}


def parse_ports(spec: str | None) -> list[int]:
    if not spec or spec == "top":
        return TOP_PORTS
    if spec == "all":
        return list(range(1, 65536))
    out = set()
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out.update(range(int(a), int(b) + 1))
        elif part.strip():
            out.add(int(part))
    return sorted(p for p in out if 0 < p < 65536)


def _grab(ip: str, port: int, timeout: float) -> tuple[str, bool]:
    """Return (banner, is_tls)."""
    def recv(sock):
        try:
            return sock.recv(1024).decode(errors="replace").strip()
        except (socket.timeout, OSError):
            return ""

    use_tls = port in TLS_HINT_PORTS
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
        sock = raw
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(raw, server_hostname=ip)
            except (ssl.SSLError, OSError):
                raw.close()
                raw = socket.create_connection((ip, port), timeout=timeout)
                sock, use_tls = raw, False
        sock.settimeout(timeout)
        banner = recv(sock)                    # services that talk first: ssh, ftp, smtp, mysql...
        if not banner:
            sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: socsim-vapt\r\n\r\n".encode())
            banner = recv(sock)
        sock.close()
        return banner[:512], use_tls
    except (OSError, ssl.SSLError):
        return "", use_tls


def identify(port: int, banner: str, tls: bool) -> str:
    b = banner.lower()
    if b.startswith("ssh-"):
        return "ssh"
    if b.startswith("http/") or "<html" in b:
        return "https" if tls else "http"
    if b.startswith("220") and "ftp" in b:
        return "ftp"
    if b.startswith("220") and ("smtp" in b or "esmtp" in b):
        return "smtp"
    if b.startswith("rfb "):
        return "vnc"
    if "-err" in b and "redis" in b or b.startswith("-noauth"):
        return "redis"
    if "mysql" in b or "mariadb" in b:
        return "mysql"
    svc = SERVICE_BY_PORT.get(port)
    if svc:
        return svc
    if port in HTTP_HINT_PORTS:
        return "https" if tls else "http"
    return "unknown"


def _probe(ip: str, port: int, timeout: float):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return port
    except OSError:
        return None


def scan_host(ip: str, ports: list[int], timeout=1.0, threads=100, progress=None) -> list[dict]:
    open_ports = []
    with ThreadPoolExecutor(max_workers=min(threads, max(1, len(ports)))) as ex:
        for i, r in enumerate(ex.map(lambda p: _probe(ip, p, timeout), ports)):
            if r:
                open_ports.append(r)
            if progress and i % 200 == 0:
                progress(i / len(ports))
    results = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        for port, (banner, tls) in zip(open_ports, ex.map(lambda p: _grab(ip, p, max(timeout, 2.0)), open_ports)):
            results.append({"ip": ip, "port": port, "banner": banner, "tls": tls, "service": identify(port, banner, tls)})
    return sorted(results, key=lambda r: r["port"])


def host_alive(ip: str, timeout=0.5) -> bool:
    for p in (80, 443, 22, 445, 3389, 8080):
        try:
            with socket.create_connection((ip, p), timeout=timeout):
                return True
        except ConnectionRefusedError:
            return True        # RST means the host is up
        except OSError:
            continue
    return False
