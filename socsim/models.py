"""Core data models shared across every module."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def sev_at_least(sev: str, minimum: str) -> bool:
    return SEVERITY_ORDER.get(sev, 0) >= SEVERITY_ORDER.get(minimum, 0)


@dataclass
class Event:
    """A normalized log event (ECS-inspired flat field names)."""
    source: str
    raw: str
    fields: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: _id("evt"))

    def get(self, key: str, default=None):
        return self.fields.get(key, default)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    description: str = ""
    mitre: list[str] = field(default_factory=list)
    event_ids: list[str] = field(default_factory=list)
    fields: dict[str, Any] = field(default_factory=dict)
    enrichment: dict[str, Any] = field(default_factory=dict)
    actions: list[dict] = field(default_factory=list)
    status: str = "new"          # new | investigating | contained | closed | false_positive
    notes: list[dict] = field(default_factory=list)
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: _id("alr"))

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    """A VAPT finding."""
    target: str
    title: str
    severity: str
    category: str
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    port: int | None = None
    service: str = ""
    cve: list[str] = field(default_factory=list)
    cvss: float | None = None
    scan_id: str = ""
    ts: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: _id("fnd"))

    def to_dict(self) -> dict:
        return asdict(self)
