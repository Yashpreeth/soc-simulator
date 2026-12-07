"""Integration: the web scanner must find every planted vulnerability in the lab app."""
import importlib.util
import os
import threading
from pathlib import Path

import pytest
from werkzeug.serving import make_server

from socsim.vapt.webscan import WebScanner


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    os.environ["LAB_LOG"] = str(tmp_path_factory.mktemp("lab") / "access.log")
    spec = importlib.util.spec_from_file_location("labapp", Path(__file__).parent.parent / "lab/vulnapp/app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    srv = make_server("127.0.0.1", 0, mod.app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/"
    srv.shutdown()


def test_lab_full_coverage(lab):
    titles = " | ".join(f.title for f in WebScanner(lab, log=lambda *_: None).run())
    for expected in ["SQL injection in parameter 'id'", "Reflected XSS in parameter 'q'", "Path traversal / LFI",
                     "OS command injection", "Open redirect", "CORS: arbitrary origin reflected with credentials",
                     ".env", "Git repository exposed", "Cookie 'session' missing", "Missing Content-Security-Policy"]:
        assert expected in titles, expected


def test_passive_mode_sends_no_payloads(lab):
    titles = [f.title for f in WebScanner(lab, log=lambda *_: None, active=False).run()]
    assert not any("injection" in t.lower() or "XSS" in t for t in titles)
