"""Common finding model shared by the malware and vulnerability scanners."""

from __future__ import annotations

import platform
import socket
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    category: str          # malware | persistence | heuristic | vulnerability
    severity: str          # informational | low | medium | high | critical
    title: str
    target: str            # file path, registry key, software name...
    detection: str         # engine / rule / CVE that fired
    details: dict = field(default_factory=dict)
    sha256: str | None = None
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = field(default_factory=utcnow)
    host: str = field(default_factory=socket.gethostname)
    os: str = field(default_factory=lambda: f"{platform.system()} {platform.release()}")

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 0) >= SEVERITY_ORDER.get(b, 0) else b


def finding_from_dict(d: dict) -> Finding:
    known = {k: d[k] for k in ("category", "severity", "title", "target", "detection", "details", "sha256",
                                "id", "timestamp", "host", "os") if k in d}
    return Finding(**known)
