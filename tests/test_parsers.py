from socsim.ingest.parsers import parse_line


def test_ssh_failed():
    e = parse_line("Dec  7 10:00:01 web01 sshd[123]: Failed password for invalid user oracle from 203.0.113.9 port 51234 ssh2", "auth")
    assert e.fields["event_type"] == "auth_failure" and e.fields["user"] == "oracle" and e.fields["src_ip"] == "203.0.113.9"


def test_ssh_accepted():
    e = parse_line("Dec  7 10:00:01 web01 sshd[123]: Accepted publickey for deploy from 10.0.0.5 port 4000 ssh2", "auth")
    assert e.fields["event_type"] == "auth_success" and e.fields["auth_method"] == "publickey"


def test_sudo_failure_not_success():
    e = parse_line("Dec  7 10:00:01 web01 sudo[1]: www-data : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash", "auth")
    assert e.fields["outcome"] == "failure"


def test_web_combined_decodes():
    e = parse_line('1.2.3.4 - - [07/Dec/2026:10:00:00 +0000] "GET /a?q=%253Cscript%253E HTTP/1.1" 200 12 "-" "curl/8"', "web")
    assert e.fields["status"] == 200 and "<script>" in e.fields["url_decoded"]


def test_firewall():
    e = parse_line("Dec  7 10:00:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=1.2.3.4 DST=10.0.0.1 PROTO=TCP SPT=5555 DPT=445", "auth")
    assert e.fields["event_type"] == "network_connection" and e.fields["dst_port"] == 445 and e.fields["action"] == "drop"


def test_windows_json_mapping():
    e = parse_line('{"EventID": 4625, "Computer": "WS1", "IpAddress": "1.2.3.4", "TargetUserName": "bob"}', "auto")
    assert e.fields["event_type"] == "auth_failure" and e.fields["host"] == "WS1" and e.fields["user"] == "bob"


def test_unparsed_kept():
    e = parse_line("garbage line", "auto")
    assert e.fields["event_type"] in ("unparsed", "syslog")
