"""0-100 security score combining malware, vulnerabilities, security settings and hygiene."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from malify.findings import Finding

# Points lost per finding, by category and severity; each category is capped so one
# noisy area can't zero the score on its own.
PENALTY = {
    "malware": {"critical": 40, "high": 15, "medium": 5},
    "process": {"critical": 40, "high": 20, "medium": 6},
    "network": {"critical": 35, "high": 15},
    "persistence": {"critical": 25, "high": 12, "medium": 4},
    "extension": {"critical": 25, "high": 10, "medium": 4},
    "ioc": {"critical": 30, "high": 15, "medium": 5},
    "heuristic": {"high": 4, "medium": 2},
    "vulnerability": {"critical": 12, "high": 6, "medium": 2, "low": 1},
}
CAP = {"malware": 60, "process": 60, "network": 50, "persistence": 35, "extension": 30, "ioc": 50,
       "heuristic": 10, "vulnerability": 35, "posture": 40}
GRADES = [(90, "Excellent"), (75, "Good"), (55, "Fair"), (35, "At risk"), (0, "Critical")]


@dataclass
class Score:
    value: int
    grade: str
    deductions: list[tuple[str, int]] = field(default_factory=list)  # (reason, points)


def compute(findings: list[Finding], *, definitions_installed: bool = True, realtime_on: bool = False,
            last_scan_ts: float | None = None, now: float | None = None) -> Score:
    now = now or time.time()
    lost: dict[str, int] = {}
    for f in findings:
        if f.details.get("resolved") or f.details.get("hidden"):
            continue
        if f.category == "posture":
            pts = int(f.details.get("weight", 4))
        else:
            pts = PENALTY.get(f.category, {}).get(f.severity, 0)
            if f.category == "vulnerability" and f.details.get("kev"):
                pts = max(pts, 15)  # actively exploited
        lost[f.category] = lost.get(f.category, 0) + pts
    deductions = []
    names = {"malware": "Malware files", "process": "Suspicious processes", "network": "Malicious connections",
             "persistence": "Suspicious startup items", "extension": "Risky browser extensions",
             "ioc": "IOC matches", "heuristic": "Suspicious files", "vulnerability": "Vulnerable software",
             "posture": "Security settings"}
    for cat, pts in lost.items():
        pts = min(pts, CAP.get(cat, 30))
        if pts:
            deductions.append((names.get(cat, cat), pts))
    if not definitions_installed:
        deductions.append(("Detection definitions not installed", 20))
    if not last_scan_ts:
        deductions.append(("No scan yet", 15))
    elif now - last_scan_ts > 7 * 86400:
        deductions.append(("No scan in the last 7 days", 10))
    if not realtime_on:
        deductions.append(("Malify real-time protection off", 3))
    value = max(0, 100 - sum(p for _, p in deductions))
    grade = next(g for t, g in GRADES if value >= t)
    deductions.sort(key=lambda d: -d[1])
    return Score(value, grade, deductions)
