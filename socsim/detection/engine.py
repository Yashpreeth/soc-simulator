"""Detection engine.

Rule types
----------
1. match      - single-event signature (Sigma-style field modifiers)
2. aggregate  - threshold / distinct-count over a sliding window, grouped by fields
3. correlation- ordered sequence of alerts and/or events sharing a join key in a window

Field modifiers:  field|eq (default) |contains |startswith |endswith |re |in |gt |gte |lt |lte |cidr |exists
List values mean OR. All keys in a `match` block are ANDed. Use `not:` for exclusions,
and `any:` for a list of OR'ed sub-blocks.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Callable

import yaml

from ..models import Alert, Event

log = logging.getLogger(__name__)


class _SafeDict(dict):
    def __missing__(self, key):
        return "?"


def _as_list(v):
    return v if isinstance(v, list) else [v]


def _cmp(op: str, actual, expected) -> bool:
    if op == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False
    try:
        if op in ("gt", "gte", "lt", "lte"):
            a, e = float(actual), float(expected)
            return {"gt": a > e, "gte": a >= e, "lt": a < e, "lte": a <= e}[op]
        if op == "cidr":
            return ipaddress.ip_address(str(actual)) in ipaddress.ip_network(str(expected), strict=False)
        if op == "re":
            return re.search(expected, str(actual)) is not None
    except (ValueError, TypeError):
        return False
    a, e = str(actual).lower(), str(expected).lower()
    if op == "contains":
        return e in a
    if op == "startswith":
        return a.startswith(e)
    if op == "endswith":
        return a.endswith(e)
    return a == e  # eq / in


def match_block(block: dict, fields: dict) -> bool:
    for key, expected in block.items():
        if key == "not":
            if match_block(expected, fields):
                return False
            continue
        if key == "any":
            if not any(match_block(b, fields) for b in expected):
                return False
            continue
        name, _, op = key.partition("|")
        op = op or "eq"
        actual = fields.get(name)
        if not any(_cmp(op, actual, e) for e in _as_list(expected)):
            return False
    return True


class Rule:
    def __init__(self, d: dict, path: str = ""):
        self.raw = d
        self.id = d["id"]
        self.title = d.get("title", self.id)
        self.description = d.get("description", "")
        self.severity = d.get("severity", "medium")
        self.mitre = d.get("mitre", [])
        self.tags = d.get("tags", [])
        self.enabled = d.get("enabled", True)
        self.match = d.get("match", {})
        self.agg = d.get("aggregate")
        self.sequence = d.get("sequence")
        self.type = "correlation" if self.sequence else ("aggregate" if self.agg else "match")
        self.group_by = _as_list((self.agg or {}).get("group_by") or d.get("group_by") or ["src_ip"])
        self.window = float((self.agg or d).get("window", 60))
        self.cooldown = float((self.agg or d).get("cooldown", self.window if self.agg else 120))
        self.path = path
        self.hits = 0

    def summary(self):
        return {"id": self.id, "title": self.title, "severity": self.severity, "mitre": self.mitre,
                "type": self.type, "enabled": self.enabled, "hits": self.hits, "description": self.description,
                "tags": self.tags}


class DetectionEngine:
    def __init__(self, on_alert: Callable[[Alert, bool], None]):
        """on_alert(alert, is_new) - is_new False means an existing grouped alert was updated."""
        self.on_alert = on_alert
        self.rules: list[Rule] = []
        self.lock = threading.RLock()
        self._windows: dict = defaultdict(deque)       # (rule, key) -> deque[(ts, event_id, distinct_val)]
        self._open: dict = {}                          # (rule, key) -> (alert, last_ts)  for grouping/cooldown
        self._seq: dict = {}                           # (rule, joinval) -> (step_idx, start_ts, ids)

    # ---------------------------------------------------------------- loading
    def load_dir(self, directory: str | Path) -> int:
        rules = []
        for p in sorted(Path(directory).glob("*.y*ml")):
            for doc in yaml.safe_load_all(p.read_text()):
                if not doc:
                    continue
                for d in _as_list(doc):
                    try:
                        rules.append(Rule(d, str(p)))
                    except KeyError as e:
                        log.error("bad rule in %s: missing %s", p, e)
        with self.lock:
            self.rules = rules
        log.info("loaded %d detection rules", len(rules))
        return len(rules)

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _key(rule: Rule, fields: dict) -> tuple:
        return tuple(str(fields.get(g, "")) for g in rule.group_by)

    def _render(self, text: str, fields: dict) -> str:
        try:
            return text.format_map(_SafeDict({k: v for k, v in fields.items()}))
        except (ValueError, IndexError):
            return text

    def _emit(self, rule: Rule, key: tuple, fields: dict, event_ids: list[str], extra: dict | None = None):
        now = time.time()
        okey = (rule.id, key)
        existing = self._open.get(okey)
        if existing and now - existing[1] < rule.cooldown:
            alert = existing[0]
            alert.fields["count"] = alert.fields.get("count", 1) + 1
            alert.fields["last_seen"] = now
            alert.event_ids = (alert.event_ids + [i for i in event_ids if i not in alert.event_ids])[-100:]
            self._open[okey] = (alert, now)
            self.on_alert(alert, False)
            return alert
        afields = {g: fields.get(g) for g in rule.group_by if fields.get(g) is not None}
        for k in ("src_ip", "dst_ip", "user", "host", "url", "command_line", "dst_port", "process"):
            if fields.get(k) is not None:
                afields.setdefault(k, fields[k])
        afields.update(extra or {})
        afields.update({"count": 1, "first_seen": now, "last_seen": now})
        alert = Alert(rule_id=rule.id, title=self._render(rule.title, afields), severity=rule.severity,
                      description=self._render(rule.description, afields), mitre=list(rule.mitre),
                      event_ids=list(event_ids)[-100:], fields=afields)
        rule.hits += 1
        self._open[okey] = (alert, now)
        self.on_alert(alert, True)
        return alert

    # ---------------------------------------------------------------- processing
    def process_event(self, ev: Event) -> None:
        with self.lock:
            f = ev.fields
            for rule in self.rules:
                if not rule.enabled:
                    continue
                if rule.type == "correlation":
                    self._advance_sequence(rule, f, ev.id, kind="event")
                    continue
                if not match_block(rule.match, f):
                    continue
                key = self._key(rule, f)
                if rule.type == "match":
                    self._emit(rule, key, f, [ev.id])
                    continue
                # aggregate
                win = self._windows[(rule.id, key)]
                distinct_field = rule.agg.get("distinct")
                win.append((ev.ts, ev.id, f.get(distinct_field) if distinct_field else None))
                cutoff = ev.ts - rule.window
                while win and win[0][0] < cutoff:
                    win.popleft()
                if distinct_field:
                    value = len({d for _, _, d in win if d is not None})
                else:
                    value = len(win)
                if value >= int(rule.agg.get("threshold", 5)):
                    extra = {"observed": value, "window_s": rule.window}
                    if distinct_field:
                        extra[f"distinct_{distinct_field}"] = sorted({str(d) for _, _, d in win if d is not None})[:50]
                    self._emit(rule, key, f, [i for _, i, _ in win], extra)

    def process_alert(self, alert: Alert) -> None:
        """Feed alerts back in so correlation rules can chain them."""
        with self.lock:
            for rule in self.rules:
                if rule.enabled and rule.type == "correlation":
                    self._advance_sequence(rule, alert.fields, alert.id, kind="alert", rule_id=alert.rule_id)

    def _advance_sequence(self, rule: Rule, fields: dict, item_id: str, kind: str, rule_id: str | None = None):
        join = rule.raw.get("join", "src_ip")
        jv = fields.get(join)
        if jv is None:
            return
        steps, now = rule.sequence, time.time()
        state = self._seq.get((rule.id, jv))
        if state and now - state[1] > rule.window:
            state = None
        idx = state[0] if state else 0

        def step_matches(step) -> bool:
            if "rule" in step:
                return kind == "alert" and rule_id in _as_list(step["rule"])
            return kind == "event" and match_block(step.get("match", {}), fields)

        if step_matches(steps[idx]):
            ids = (state[2] if state else []) + [item_id]
            start = state[1] if state else now
            if idx + 1 == len(steps):
                self._seq.pop((rule.id, jv), None)
                self._emit(rule, (str(jv),), {**fields, join: jv}, ids, {"chain": [s.get("rule") or "event" for s in steps]})
            else:
                self._seq[(rule.id, jv)] = (idx + 1, start, ids)
        elif idx > 0 and step_matches(steps[0]) and kind == "alert":
            # restart chain if first step re-occurs
            self._seq[(rule.id, jv)] = (1, now, [item_id])

    def gc(self, max_age: float = 3600):
        """Drop stale state so memory stays bounded on long runs."""
        now = time.time()
        with self.lock:
            for k in [k for k, w in self._windows.items() if not w or now - w[-1][0] > max_age]:
                del self._windows[k]
            for k in [k for k, (_, t) in self._open.items() if now - t > max_age]:
                del self._open[k]
            for k in [k for k, s in self._seq.items() if now - s[1] > max_age]:
                del self._seq[k]
