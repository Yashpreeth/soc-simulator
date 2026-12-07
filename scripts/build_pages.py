"""Build the static GitHub Pages site.

1. Converts the real rules / playbooks / IOCs (YAML) to JSON for the in-browser engine.
2. Starts the vulnerable lab app and runs the REAL Python VAPT scanner against it, so the
   findings and reports on the site are genuine scanner output, regenerated on every push.
3. Copies the dashboard and injects the browser engine (pages/demo.js).

    python scripts/build_pages.py [out_dir]      # default: _site
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from socsim.vapt import report  # noqa: E402
from socsim.vapt.runner import VAPTRunner  # noqa: E402


def load_rules():
    rules = []
    for p in sorted((ROOT / "rules").glob("*.y*ml")):
        for doc in yaml.safe_load_all(p.read_text()):
            if doc:
                rules.extend(doc if isinstance(doc, list) else [doc])
    return rules


def load_playbooks():
    pbs = []
    for p in sorted((ROOT / "playbooks").glob("*.y*ml")):
        doc = yaml.safe_load(p.read_text())
        pbs.extend(doc if isinstance(doc, list) else [doc])
    return [p for p in pbs if p]


def load_iocs():
    out = []
    for line in (ROOT / "intel" / "iocs.txt").read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [x.strip() for x in line.split(",", 3)]
        if len(parts) >= 2:
            out.append({"type": parts[0].lower(), "value": parts[1], "description": parts[2] if len(parts) > 2 else "",
                        "confidence": int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 50})
    return out


def free_port(preferred=5001):
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]


def scan_lab():
    import logging
    from werkzeug.serving import make_server
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    os.environ["LAB_LOG"] = str(Path(tempfile.mkdtemp()) / "lab_access.log")
    spec = importlib.util.spec_from_file_location("labapp", ROOT / "lab/vulnapp/app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    port = free_port()
    srv = make_server("127.0.0.1", port, mod.app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        runner = VAPTRunner({"scope": ["127.0.0.1/32"], "connect_timeout": 1.0, "http_timeout": 5.0, "max_threads": 50})
        scan = runner.start("127.0.0.1", profile="quick", ports=str(port), web=True, active=True, background=False)
    finally:
        srv.shutdown()
    scan["target"] = f"lab app (127.0.0.1:{port}) - CI run"
    return scan


def main(out="_site"):
    out = ROOT / out
    if out.exists():
        shutil.rmtree(out)
    (out / "reports").mkdir(parents=True)

    print("[build] scanning the vulnerable lab with the real VAPT engine...")
    scan = scan_lab()
    findings = scan.pop("findings", [])
    print(f"[build] {len(findings)} findings, risk {scan['summary'].get('rating')}")
    (out / "reports" / f"{scan['id']}.html").write_text(report.to_html(scan, findings))
    (out / "reports" / f"{scan['id']}.md").write_text(report.to_markdown(scan, findings))
    (out / "reports" / f"{scan['id']}.json").write_text(report.to_json(scan, findings))

    repo = os.environ.get("GITHUB_REPOSITORY", "Yashpreeth/soc-simulator")
    data = {"rules": load_rules(), "playbooks": load_playbooks(), "iocs": load_iocs(),
            "scans": [{"scan": scan, "findings": findings}], "repo": f"https://github.com/{repo}"}
    (out / "data.js").write_text("window.SOCSIM_DATA = " + json.dumps(data, default=str) + ";\n")
    shutil.copy(ROOT / "pages" / "demo.js", out / "demo.js")

    html = (ROOT / "socsim/api/static/index.html").read_text()
    inject = ('<meta name="description" content="SOC Simulator - SIEM, SOAR, VAPT and adversary emulation, running in your browser.">\n'
              '<script src="data.js"></script>\n<script src="demo.js"></script>\n</head>')
    html = html.replace("</head>", inject, 1)
    (out / "index.html").write_text(html)
    (out / ".nojekyll").write_text("")
    print(f"[build] site written to {out}  ({len(data['rules'])} rules, {len(data['playbooks'])} playbooks, {len(data['iocs'])} IOCs)")


if __name__ == "__main__":
    main(*(sys.argv[1:2] or ["_site"]))
