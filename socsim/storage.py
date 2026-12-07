"""SQLite persistence for events, alerts, findings, scans and cases."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from .models import Alert, Event, Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, ts REAL, source TEXT, raw TEXT, fields TEXT);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, ts REAL, rule_id TEXT, severity TEXT, status TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, ts REAL, scan_id TEXT, severity TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, ts REAL, target TEXT, status TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, ts REAL, status TEXT, data TEXT);
"""


class Storage:
    def __init__(self, path: str | Path):
        path = Path(path)
        if str(path) != ":memory:":
            path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            self.conn.execute("PRAGMA journal_mode=WAL")

    def _exec(self, sql, params=()):
        with self.lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    def _query(self, sql, params=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    # events
    def add_event(self, e: Event):
        self._exec("INSERT OR REPLACE INTO events VALUES (?,?,?,?,?)",
                   (e.id, e.ts, e.source, e.raw, json.dumps(e.fields, default=str)))

    def events(self, limit=200, q: str | None = None):
        if q:
            rows = self._query("SELECT * FROM events WHERE raw LIKE ? ORDER BY ts DESC LIMIT ?", (f"%{q}%", limit))
        else:
            rows = self._query("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,))
        for r in rows:
            r["fields"] = json.loads(r["fields"])
        return rows

    def get_events(self, ids: list[str]):
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        rows = self._query(f"SELECT * FROM events WHERE id IN ({marks}) ORDER BY ts", ids)
        for r in rows:
            r["fields"] = json.loads(r["fields"])
        return rows

    # alerts
    def save_alert(self, a: Alert):
        self._exec("INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?)",
                   (a.id, a.ts, a.rule_id, a.severity, a.status, json.dumps(a.to_dict(), default=str)))

    def alerts(self, limit=200, status=None, severity=None):
        sql, p = "SELECT data FROM alerts WHERE 1=1", []
        if status:
            sql += " AND status=?"; p.append(status)
        if severity:
            sql += " AND severity=?"; p.append(severity)
        sql += " ORDER BY ts DESC LIMIT ?"; p.append(limit)
        return [json.loads(r["data"]) for r in self._query(sql, p)]

    def get_alert(self, alert_id) -> dict | None:
        r = self._query("SELECT data FROM alerts WHERE id=?", (alert_id,))
        return json.loads(r[0]["data"]) if r else None

    def update_alert(self, alert_id, **changes) -> dict | None:
        with self.lock:
            a = self.get_alert(alert_id)
            if not a:
                return None
            note = changes.pop("note", None)
            a.update({k: v for k, v in changes.items() if v is not None})
            if note:
                a.setdefault("notes", []).append({"ts": time.time(), "text": note})
            self._exec("UPDATE alerts SET status=?, data=? WHERE id=?", (a["status"], json.dumps(a), alert_id))
            return a

    # findings / scans
    def save_finding(self, f: Finding):
        self._exec("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?)",
                   (f.id, f.ts, f.scan_id, f.severity, json.dumps(f.to_dict())))

    def findings(self, scan_id=None, limit=500):
        if scan_id:
            rows = self._query("SELECT data FROM findings WHERE scan_id=? ORDER BY ts", (scan_id,))
        else:
            rows = self._query("SELECT data FROM findings ORDER BY ts DESC LIMIT ?", (limit,))
        return [json.loads(r["data"]) for r in rows]

    def save_scan(self, scan: dict):
        self._exec("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?)",
                   (scan["id"], scan["ts"], scan["target"], scan["status"], json.dumps(scan, default=str)))

    def scans(self, limit=50):
        return [json.loads(r["data"]) for r in self._query("SELECT data FROM scans ORDER BY ts DESC LIMIT ?", (limit,))]

    def get_scan(self, scan_id):
        r = self._query("SELECT data FROM scans WHERE id=?", (scan_id,))
        return json.loads(r[0]["data"]) if r else None

    # cases (tickets)
    def save_case(self, case: dict):
        self._exec("INSERT OR REPLACE INTO cases VALUES (?,?,?,?)",
                   (case["id"], case["ts"], case["status"], json.dumps(case)))

    def cases(self, limit=200):
        return [json.loads(r["data"]) for r in self._query("SELECT data FROM cases ORDER BY ts DESC LIMIT ?", (limit,))]

    # metrics
    def stats(self):
        q = lambda s, p=(): self._query(s, p)[0]["c"]
        day = time.time() - 86400
        by_sev = {r["severity"]: r["c"] for r in self._query(
            "SELECT severity, COUNT(*) c FROM alerts GROUP BY severity")}
        by_status = {r["status"]: r["c"] for r in self._query(
            "SELECT status, COUNT(*) c FROM alerts GROUP BY status")}
        fnd_sev = {r["severity"]: r["c"] for r in self._query(
            "SELECT severity, COUNT(*) c FROM findings GROUP BY severity")}
        return {
            "events_total": q("SELECT COUNT(*) c FROM events"),
            "events_24h": q("SELECT COUNT(*) c FROM events WHERE ts>?", (day,)),
            "alerts_total": q("SELECT COUNT(*) c FROM alerts"),
            "alerts_open": q("SELECT COUNT(*) c FROM alerts WHERE status IN ('new','investigating')"),
            "alerts_by_severity": by_sev,
            "alerts_by_status": by_status,
            "findings_total": q("SELECT COUNT(*) c FROM findings"),
            "findings_by_severity": fnd_sev,
            "cases_open": q("SELECT COUNT(*) c FROM cases WHERE status!='closed'"),
            "scans_total": q("SELECT COUNT(*) c FROM scans"),
        }

    def reset(self):
        with self.lock:
            for t in ("events", "alerts", "findings", "scans", "cases"):
                self.conn.execute(f"DELETE FROM {t}")
            self.conn.commit()
