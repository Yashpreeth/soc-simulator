"""The SOC pipeline: collectors -> parse -> threat intel -> store -> detect -> SOAR."""
from __future__ import annotations

import logging
import threading
import time

from .bus import Bus
from .config import load_config, resolve
from .detection.engine import DetectionEngine
from .ingest.collectors import FileTailer, SyslogUDPServer
from .ingest.parsers import parse_line
from .intel.enrich import ThreatIntel
from .models import Alert, Event
from .soar.engine import SOAR
from .storage import Storage

log = logging.getLogger("socsim")


class SOC:
    def __init__(self, cfg: dict | None = None, db_path: str | None = None):
        self.cfg = cfg or load_config()
        self.bus = Bus()
        self.storage = Storage(db_path or resolve(self.cfg["database"]))
        self.intel = ThreatIntel(resolve(self.cfg["intel"]["ioc_file"]), self.cfg["intel"].get("abuseipdb_api_key", ""))
        self.engine = DetectionEngine(self._on_alert)
        self.engine.load_dir(resolve(self.cfg["rules_dir"]))
        self.soar = SOAR(self.cfg["soar"], self.storage, self.intel, self.bus, resolve(self.cfg["soar"]["blocklist_file"]))
        self.soar.load_dir(resolve(self.cfg["playbooks_dir"]))
        self.collectors: list[threading.Thread] = []
        self.eps_counter = 0
        self.started = time.time()

    # ------------------------------------------------------------------ ingest
    def ingest_line(self, line: str, parser: str = "auto", source: str | None = None) -> Event | None:
        ev = parse_line(line, parser, source)
        if ev is None:
            return None
        return self.ingest_event(ev)

    def ingest_event(self, ev: Event) -> Event:
        ioc = self.intel.match_event(ev.fields)
        if ioc:
            ev.fields.update(ioc)
        self.storage.add_event(ev)
        self.eps_counter += 1
        self.bus.publish("event", ev.to_dict())
        self.engine.process_event(ev)
        return ev

    def _sink(self, line: str, parser: str, source: str):
        self.ingest_line(line, parser, source)

    # ------------------------------------------------------------------ alerts
    def _on_alert(self, alert: Alert, is_new: bool):
        self.storage.save_alert(alert) if is_new else self.storage.update_alert(
            alert.id, fields=alert.fields, event_ids=alert.event_ids)
        self.bus.publish("alert", {**alert.to_dict(), "_new": is_new})
        if is_new:
            log.info("ALERT [%s] %s (%s)", alert.severity, alert.title, alert.rule_id)
            self.engine.process_alert(alert)
            self.soar.handle(alert)

    # ------------------------------------------------------------------ lifecycle
    def start_collectors(self):
        for f in self.cfg["ingest"].get("files", []):
            t = FileTailer(str(resolve(f["path"])), f.get("parser", "auto"), self._sink, f.get("from_start", False))
            t.start()
            self.collectors.append(t)
            log.info("tailing %s (%s)", f["path"], f.get("parser", "auto"))
        if self.cfg["ingest"].get("enable_syslog", True):
            s = SyslogUDPServer(int(self.cfg["ingest"]["syslog_udp_port"]), self._sink)
            s.start()
            self.collectors.append(s)
        threading.Thread(target=self._housekeeping, daemon=True).start()

    def _housekeeping(self):
        while True:
            time.sleep(300)
            self.engine.gc()

    def reload(self):
        return {"rules": self.engine.load_dir(resolve(self.cfg["rules_dir"])),
                "playbooks": self.soar.load_dir(resolve(self.cfg["playbooks_dir"])),
                "iocs": self.intel.load(resolve(self.cfg["intel"]["ioc_file"]))}
