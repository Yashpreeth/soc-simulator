"""Tiny thread-safe pub/sub bus. Topics: event, alert, finding, scan, action."""
from __future__ import annotations

import logging
import threading
from collections import defaultdict
from typing import Callable

log = logging.getLogger(__name__)


class Bus:
    def __init__(self):
        self._subs: dict[str, list[Callable]] = defaultdict(list)
        self._lock = threading.Lock()

    def subscribe(self, topic: str, fn: Callable) -> None:
        with self._lock:
            self._subs[topic].append(fn)

    def unsubscribe(self, topic: str, fn: Callable) -> None:
        with self._lock:
            if fn in self._subs[topic]:
                self._subs[topic].remove(fn)

    def publish(self, topic: str, payload) -> None:
        with self._lock:
            subs = list(self._subs[topic]) + list(self._subs["*"])
        for fn in subs:
            try:
                fn(topic, payload)
            except Exception:  # a broken subscriber must never kill the pipeline
                log.exception("bus subscriber failed on %s", topic)
