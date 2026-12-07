"""REST API + real-time Server-Sent-Events stream + dashboard."""
from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import Counter
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel

from ..core import SOC
from ..simulator.scenarios import SCENARIOS, run_scenario
from ..vapt import report
from ..vapt.runner import VAPTRunner
from ..vapt.scope import ScopeError

STATIC = Path(__file__).parent / "static"


class IngestBody(BaseModel):
    lines: list[str]
    parser: str = "auto"
    source: str = "api"


class SimBody(BaseModel):
    scenario: str
    delay: float = 0.05


class ScanBody(BaseModel):
    target: str
    profile: str = "quick"     # quick | full | web
    ports: str | None = None
    web: bool = True
    active: bool = True


class AlertPatch(BaseModel):
    status: str | None = None
    note: str | None = None
    assignee: str | None = None


class CasePatch(BaseModel):
    status: str | None = None
    assignee: str | None = None
    note: str | None = None


def create_app(soc: SOC | None = None, start_collectors: bool = True) -> FastAPI:
    soc = soc or SOC()
    vapt = VAPTRunner(soc.cfg["vapt"], soc.storage, soc.bus)
    app = FastAPI(title="SOC Simulator", version="1.0.0")
    app.state.soc = soc
    clients: set[asyncio.Queue] = set()
    loop_holder = {}

    def fanout(topic, payload):
        loop = loop_holder.get("loop")
        if not loop:
            return
        msg = json.dumps({"topic": topic, "data": payload}, default=str)
        for q in list(clients):
            loop.call_soon_threadsafe(_put, q, msg)

    def _put(q, msg):
        if q.qsize() < 2000:
            q.put_nowait(msg)

    soc.bus.subscribe("*", fanout)

    @app.on_event("startup")
    async def _startup():
        loop_holder["loop"] = asyncio.get_running_loop()
        if start_collectors:
            soc.start_collectors()

    # ---------------------------------------------------------------- UI
    @app.get("/", response_class=HTMLResponse)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/stream")
    async def stream(request: Request):
        q: asyncio.Queue = asyncio.Queue()
        clients.add(q)

        async def gen():
            try:
                yield "retry: 3000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        msg = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {msg}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                clients.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ---------------------------------------------------------------- SIEM
    @app.get("/api/health")
    def health():
        return {"status": "ok", "uptime_s": int(time.time() - soc.started), "rules": len(soc.engine.rules),
                "playbooks": len(soc.soar.playbooks), "dry_run": soc.soar.dry_run, "scope": soc.cfg["vapt"]["scope"]}

    @app.get("/api/stats")
    def stats():
        s = soc.storage.stats()
        s["rules"] = len(soc.engine.rules)
        s["blocked_ips"] = len(soc.soar.blocked)
        s["dry_run"] = soc.soar.dry_run
        return s

    @app.post("/api/ingest")
    def ingest(body: IngestBody):
        n = sum(1 for line in body.lines if soc.ingest_line(line, body.parser, body.source))
        return {"ingested": n}

    @app.get("/api/events")
    def events(limit: int = Query(200, le=2000), q: str | None = None):
        return soc.storage.events(limit, q)

    @app.get("/api/alerts")
    def alerts(limit: int = Query(200, le=2000), status: str | None = None, severity: str | None = None):
        return soc.storage.alerts(limit, status, severity)

    @app.get("/api/alerts/{alert_id}")
    def alert(alert_id: str):
        a = soc.storage.get_alert(alert_id)
        if not a:
            raise HTTPException(404)
        a["events"] = soc.storage.get_events(a["event_ids"][-50:])
        return a

    @app.patch("/api/alerts/{alert_id}")
    def patch_alert(alert_id: str, body: AlertPatch):
        a = soc.storage.update_alert(alert_id, status=body.status, note=body.note, assignee=body.assignee)
        if not a:
            raise HTTPException(404)
        soc.bus.publish("alert", {**a, "_new": False})
        return a

    @app.get("/api/rules")
    def rules():
        return [r.summary() for r in soc.engine.rules]

    @app.post("/api/rules/{rule_id}/toggle")
    def toggle(rule_id: str):
        for r in soc.engine.rules:
            if r.id == rule_id:
                r.enabled = not r.enabled
                return r.summary()
        raise HTTPException(404)

    @app.post("/api/reload")
    def reload():
        return soc.reload()

    @app.get("/api/mitre")
    def mitre():
        c = Counter()
        for a in soc.storage.alerts(limit=5000):
            for t in a["mitre"]:
                c[t] += 1
        return dict(c)

    @app.get("/api/top")
    def top():
        al = soc.storage.alerts(limit=5000)
        return {"src_ip": Counter(a["fields"].get("src_ip") for a in al if a["fields"].get("src_ip")).most_common(10),
                "host": Counter(a["fields"].get("host") for a in al if a["fields"].get("host")).most_common(10),
                "rule": Counter(a["rule_id"] for a in al).most_common(10)}

    # ---------------------------------------------------------------- SOAR / cases
    @app.get("/api/cases")
    def cases():
        return soc.storage.cases()

    @app.patch("/api/cases/{case_id}")
    def patch_case(case_id: str, body: CasePatch):
        for c in soc.storage.cases(limit=1000):
            if c["id"] == case_id:
                if body.status:
                    c["status"] = body.status
                if body.assignee:
                    c["assignee"] = body.assignee
                c.setdefault("timeline", []).append({"ts": time.time(), "text": body.note or f"updated: status={c['status']}"})
                soc.storage.save_case(c)
                soc.bus.publish("case", c)
                return c
        raise HTTPException(404)

    @app.get("/api/playbooks")
    def playbooks():
        return soc.soar.playbooks

    @app.get("/api/blocklist", response_class=PlainTextResponse)
    def blocklist():
        """Consumable by firewalls (pfSense/OPNsense URL alias, FortiGate external feed, etc.)."""
        now = time.time()
        return "\n".join(ip for ip, exp in soc.soar.blocked.items() if exp > now)

    # ---------------------------------------------------------------- simulator
    @app.get("/api/scenarios")
    def scenarios():
        return [{"id": k, "name": v[0], "mitre": v[1]} for k, v in SCENARIOS.items()]

    @app.post("/api/simulate")
    def simulate(body: SimBody):
        if body.scenario not in SCENARIOS:
            raise HTTPException(400, f"unknown scenario; options: {list(SCENARIOS)}")
        threading.Thread(target=run_scenario, args=(body.scenario, lambda l, p: soc.ingest_line(l, p, f"sim:{body.scenario}"),
                                                    max(0.0, min(body.delay, 2.0))), daemon=True).start()
        return {"started": body.scenario}

    # ---------------------------------------------------------------- VAPT
    @app.post("/api/scans")
    def start_scan(body: ScanBody):
        try:
            scan = vapt.start(body.target, body.profile, body.ports, body.web, body.active)
        except (ScopeError, ValueError) as e:
            raise HTTPException(403, str(e))
        return {"id": scan["id"], "status": scan["status"]}

    @app.get("/api/scans")
    def scans():
        return [{k: v for k, v in s.items() if k not in ("findings", "log")} for s in soc.storage.scans()]

    @app.get("/api/scans/{scan_id}")
    def scan(scan_id: str):
        s = soc.storage.get_scan(scan_id)
        if not s:
            raise HTTPException(404)
        s["findings"] = soc.storage.findings(scan_id)
        return s

    @app.get("/api/scans/{scan_id}/report")
    def scan_report(scan_id: str, fmt: str = "html"):
        s = soc.storage.get_scan(scan_id)
        if not s:
            raise HTTPException(404)
        f = soc.storage.findings(scan_id)
        if fmt == "json":
            return JSONResponse(json.loads(report.to_json(s, f)))
        if fmt == "md":
            return PlainTextResponse(report.to_markdown(s, f), media_type="text/markdown")
        return HTMLResponse(report.to_html(s, f))

    @app.get("/api/findings")
    def findings(limit: int = 500):
        return soc.storage.findings(limit=limit)

    @app.post("/api/reset")
    def reset():
        soc.storage.reset()
        return {"reset": True}

    return app
