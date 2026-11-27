"""Persisted scan results and history."""

from __future__ import annotations

import json
from pathlib import Path

from malify.config import Config
from malify.findings import SEVERITY_ORDER, Finding, finding_from_dict

MAX_HISTORY = 500


def _p(cfg: Config, name: str) -> Path:
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    return cfg.data_dir / name


def save_last_scan(cfg: Config, summary: dict, findings: list[Finding]) -> None:
    _p(cfg, "last_scan.json").write_text(
        json.dumps({"summary": summary, "findings": [f.to_dict() for f in findings]}), encoding="utf-8")


def load_last_scan(cfg: Config) -> tuple[dict, list[Finding]]:
    try:
        data = json.loads(_p(cfg, "last_scan.json").read_text(encoding="utf-8"))
        findings = [finding_from_dict(d) for d in data.get("findings", [])]
        findings.sort(key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
        return data.get("summary", {}), findings
    except (OSError, ValueError, TypeError):
        return {}, []


def last_scan_mtime(cfg: Config) -> float:
    try:
        return _p(cfg, "last_scan.json").stat().st_mtime
    except OSError:
        return 0.0


def append_history(cfg: Config, entry: dict) -> None:
    p = _p(cfg, "history.jsonl")
    lines = p.read_text(encoding="utf-8").splitlines() if p.exists() else []
    lines.append(json.dumps(entry))
    p.write_text("\n".join(lines[-MAX_HISTORY:]) + "\n", encoding="utf-8")


def load_history(cfg: Config) -> list[dict]:
    p = _p(cfg, "history.jsonl")
    out = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def history_entry(summary: dict, findings: list[Finding], score: int) -> dict:
    counts: dict[str, int] = {}
    cats: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        cats[f.category] = cats.get(f.category, 0) + 1
    return {"ts": summary.get("finished"), "kind": summary.get("kind"), "score": score,
            "files": summary.get("files_scanned", 0), "apps": summary.get("apps_checked", 0),
            "cancelled": summary.get("cancelled", False), "severity": counts, "categories": cats}
