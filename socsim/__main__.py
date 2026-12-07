"""socsim CLI.

  python -m socsim serve                         # dashboard + API + collectors
  python -m socsim simulate apt_campaign         # push attack telemetry into a running server
  python -m socsim scan http://127.0.0.1:5001/ --report out.html
  python -m socsim ingest /var/log/auth.log --parser auth     # offline replay / retro-hunt
  python -m socsim rules                         # list detections
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
import time

import requests


def main(argv=None):
    p = argparse.ArgumentParser(prog="socsim", description="SOC Simulator - SIEM / SOAR / VAPT / adversary emulation")
    p.add_argument("-c", "--config", help="path to settings.yaml")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the SOC platform")
    s.add_argument("--host"); s.add_argument("--port", type=int)

    s = sub.add_parser("simulate", help="run an attack scenario")
    s.add_argument("scenario")
    s.add_argument("--server", default="http://127.0.0.1:8000", help="send to running server")
    s.add_argument("--delay", type=float, default=0.05)
    s.add_argument("--to-files", action="store_true", help="write to logs/*.log instead (exercises the file tailers)")

    s = sub.add_parser("scan", help="run a VAPT scan from the CLI")
    s.add_argument("target")
    s.add_argument("--profile", default="quick", choices=["quick", "full", "web"])
    s.add_argument("--ports")
    s.add_argument("--passive", action="store_true", help="no active injection probes")
    s.add_argument("--report", help="write report (.html / .md / .json)")

    s = sub.add_parser("ingest", help="replay a log file through detections (offline)")
    s.add_argument("file"); s.add_argument("--parser", default="auto")

    sub.add_parser("rules", help="list detection rules")
    sub.add_parser("scenarios", help="list attack scenarios")

    a = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s", datefmt="%H:%M:%S")
    from .config import load_config, resolve
    cfg = load_config(a.config)

    if a.cmd == "serve":
        import uvicorn
        from .api.app import create_app
        from .core import SOC
        host, port = a.host or cfg["server"]["host"], a.port or cfg["server"]["port"]
        print(BANNER.format(host=host, port=port, scope=", ".join(cfg["vapt"]["scope"]),
                            mode="DRY-RUN" if cfg["soar"]["dry_run"] else "ENFORCING"))
        uvicorn.run(create_app(SOC(cfg)), host=host, port=port, log_level="warning")

    elif a.cmd == "simulate":
        from .simulator.scenarios import run_scenario
        if a.to_files:
            files = {"auth": resolve("logs/auth.log"), "web": resolve("logs/access.log"), "json": resolve("logs/windows.jsonl")}
            for f in files.values():
                f.parent.mkdir(parents=True, exist_ok=True)

            def emit(line, parser):
                with open(files[parser], "a") as fh:
                    fh.write(line + "\n")
            run_scenario(a.scenario, emit, a.delay)
            print(f"wrote {a.scenario} telemetry to logs/")
        else:
            try:
                r = requests.post(f"{a.server}/api/simulate", json={"scenario": a.scenario, "delay": a.delay}, timeout=5)
                print(r.json())
            except requests.RequestException as e:
                sys.exit(f"server not reachable ({e}). Start it with: python -m socsim serve")

    elif a.cmd == "scan":
        from .storage import Storage
        from .vapt import report
        from .vapt.runner import VAPTRunner
        from .vapt.scope import ScopeError
        st = Storage(resolve(cfg["database"]))
        runner = VAPTRunner(cfg["vapt"], st)
        try:
            scan = runner.start(a.target, a.profile, a.ports, True, not a.passive, background=False)
        except ScopeError as e:
            sys.exit(f"REFUSED: {e}")
        f = scan.get("findings", [])
        print(f"\n{'=' * 70}\n {scan['target']}  ->  {scan['summary'].get('rating')} risk ({scan['summary'].get('score')}/100)\n{'=' * 70}")
        for x in sorted(f, key=lambda x: -{"critical": 4, "high": 3, "medium": 2, "low": 1}.get(x["severity"], 0)):
            print(f" [{x['severity'].upper():8}] {x['title']}  ({x['target']}{':' + str(x['port']) if x.get('port') and '://' not in x['target'] else ''})")
        if a.report:
            out = report.to_html(scan, f) if a.report.endswith(".html") else report.to_markdown(scan, f) if a.report.endswith(".md") else report.to_json(scan, f)
            open(a.report, "w").write(out)
            print(f"\nreport written to {a.report}")

    elif a.cmd == "ingest":
        from .core import SOC
        cfg["soar"]["enabled"] = False
        soc = SOC(cfg)
        n = 0
        with open(a.file, errors="replace") as fh:
            for line in fh:
                if soc.ingest_line(line, a.parser, a.file):
                    n += 1
        time.sleep(0.5)
        print(f"ingested {n} events")

    elif a.cmd == "rules":
        from .detection.engine import DetectionEngine
        e = DetectionEngine(lambda *_: None)
        e.load_dir(resolve(cfg["rules_dir"]))
        for r in e.rules:
            print(f"{r.id:8} {r.severity:8} {r.type:11} {','.join(r.mitre):28} {r.title}")

    elif a.cmd == "scenarios":
        from .simulator.scenarios import SCENARIOS
        for k, (n, m) in SCENARIOS.items():
            print(f"{k:18} {m:38} {n}")


BANNER = r"""
  ____   ___   ____    ____ ___ __  __
 / ___| / _ \ / ___|  / ___|_ _|  \/  |   SIEM · SOAR · VAPT · Adversary Emulation
 \___ \| | | | |      \___ \| || |\/| |
  ___) | |_| | |___    ___) | || |  | |   Dashboard : http://{host}:{port}
 |____/ \___/ \____|  |____/___|_|  |_|   SOAR mode : {mode}
                                          VAPT scope: {scope}
"""

if __name__ == "__main__":
    main()
