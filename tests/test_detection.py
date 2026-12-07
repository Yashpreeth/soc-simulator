import time

import pytest

from socsim.config import load_config
from socsim.core import SOC
from socsim.detection.engine import match_block
from socsim.simulator.scenarios import run_scenario


@pytest.fixture
def soc(tmp_path):
    cfg = load_config()
    cfg["soar"]["blocklist_file"] = str(tmp_path / "bl.txt")
    return SOC(cfg, db_path=":memory:")


def fired(soc):
    time.sleep(0.5)  # SOAR runs in threads
    return {a["rule_id"] for a in soc.storage.alerts(limit=1000)}


def feed(soc, scenario):
    run_scenario(scenario, lambda l, p: soc.ingest_line(l, p, "test"), delay=0)


def test_operators():
    f = {"a": "Hello World", "n": 5, "ip": "10.1.2.3"}
    assert match_block({"a|contains": "world"}, f)
    assert match_block({"a|re": "^Hel"}, f)
    assert match_block({"n|gte": 5, "n|lt": 6}, f)
    assert match_block({"ip|cidr": "10.0.0.0/8"}, f)
    assert not match_block({"not": {"ip|cidr": "10.0.0.0/8"}}, f)
    assert match_block({"any": [{"a": "x"}, {"n": 5}]}, f)
    assert match_block({"a": ["x", "hello world"]}, f)


def test_ssh_bruteforce_threshold_and_correlation(soc):
    feed(soc, "ssh_bruteforce")
    r = fired(soc)
    assert {"LNX-001", "COR-001"} <= r


def test_below_threshold_no_alert(soc):
    for i in range(3):
        soc.ingest_line(f"Dec  7 10:00:0{i} h sshd[1]: Failed password for root from 203.0.113.200 port 1 ssh2", "auth")
    assert "LNX-001" not in fired(soc)


def test_alert_grouping(soc):
    for _ in range(3):
        soc.ingest_line('9.9.9.9 - - [07/Dec/2026:10:00:00 +0000] "GET /x?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 1 "-" "x"', "web")
    al = [a for a in soc.storage.alerts() if a["rule_id"] == "WEB-001"]
    assert len(al) == 1 and al[0]["fields"]["count"] == 3


def test_apt_campaign_coverage(soc):
    feed(soc, "apt_campaign")
    r = fired(soc)
    for must in ["NET-001", "NET-002", "WEB-001", "WEB-004", "COR-002", "LNX-004", "TI-001", "WIN-003", "COR-003", "WIN-005"]:
        assert must in r, must


def test_benign_is_quiet(soc):
    feed(soc, "benign")
    assert not {a["rule_id"] for a in soc.storage.alerts() if a["severity"] in ("high", "critical")}


def test_threat_intel_tags_event(soc):
    ev = soc.ingest_line("Dec  7 10:00:01 fw kernel: [UFW ALLOW] SRC=10.0.0.5 DST=198.51.100.23 PROTO=TCP SPT=1 DPT=443", "auth")
    assert ev.fields["ioc_match"] and ev.fields["ioc_value"] == "198.51.100.23"


def test_soar_blocks_external_not_internal(soc):
    feed(soc, "ssh_bruteforce")
    time.sleep(0.5)
    assert any(ip.startswith(("203.", "198.", "192.0.2")) for ip in soc.soar.blocked)
    for i in range(8):
        soc.ingest_line(f"Dec  7 10:00:0{i} h sshd[1]: Failed password for root from 10.9.9.9 port 1 ssh2", "auth")
    time.sleep(0.5)
    assert "10.9.9.9" not in soc.soar.blocked


def test_cases_grouped_by_entity(soc):
    feed(soc, "windows_intrusion")
    time.sleep(0.5)
    host_cases = [c for c in soc.storage.cases() if c.get("entity") == ["host", "WS-FIN-07"]]
    assert len(host_cases) == 1 and len(host_cases[0]["alert_ids"]) >= 2
