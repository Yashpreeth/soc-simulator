import socket
import threading

import pytest

from socsim.vapt.portscan import parse_ports, scan_host
from socsim.vapt.scope import Scope, ScopeError
from socsim.vapt.services import match_versions


def test_scope_allows_and_refuses():
    s = Scope(["127.0.0.1/32", "10.10.0.0/24"])
    assert s.check_host("127.0.0.1") == ["127.0.0.1"]
    with pytest.raises(ScopeError):
        s.check_host("8.8.8.8")
    with pytest.raises(ScopeError):
        s.expand("10.0.0.0/8")
    ips, _ = s.expand("10.10.0.0/30")
    assert ips == ["10.10.0.1", "10.10.0.2"]


def test_url_scope():
    s = Scope(["127.0.0.1/32"])
    ips, url = s.expand("http://127.0.0.1:5001/x")
    assert url and ips == ["127.0.0.1"]
    with pytest.raises(ScopeError):
        s.expand("ftp://127.0.0.1/")


def test_parse_ports():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert len(parse_ports("all")) == 65535


@pytest.mark.parametrize("banner,cve", [
    ("SSH-2.0-OpenSSH_9.3p1", "CVE-2024-6387"),
    ("220 (vsFTPd 2.3.4)", "CVE-2011-2523"),
    ("Server: Apache/2.4.49 (Unix)", "CVE-2021-41773"),
    ("Server: Apache/2.4.50", "CVE-2021-42013"),
])
def test_version_signatures(banner, cve):
    assert any(cve in f.cve for f in match_versions(banner, "t", 1, "x"))


def test_patched_version_clean():
    assert not any("CVE-2024-6387" in f.cve for f in match_versions("SSH-2.0-OpenSSH_9.8p1", "t", 22, "ssh"))
    assert not match_versions("Server: Apache/2.4.62", "t", 80, "http")


def test_scan_finds_listener():
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        c, _ = srv.accept(); c.sendall(b"SSH-2.0-OpenSSH_8.9p1\r\n"); c.close()
        c, _ = srv.accept(); c.sendall(b"SSH-2.0-OpenSSH_8.9p1\r\n"); c.close()
    threading.Thread(target=serve, daemon=True).start()
    res = scan_host("127.0.0.1", [port], timeout=1)
    assert res and res[0]["service"] == "ssh"
