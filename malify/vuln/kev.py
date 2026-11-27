"""CISA Known Exploited Vulnerabilities catalogue."""

from __future__ import annotations

import json
from pathlib import Path

from malify.net import session

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KEV:
    def __init__(self, definitions_dir: str | Path, allow_download: bool = True):
        self.entries: dict[str, dict] = {}
        self.catalog_version = ""
        path = Path(definitions_dir) / "kev.json"
        data = None
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = None
        if data is None and allow_download:
            try:
                resp = session().get(KEV_URL, timeout=30)
                resp.raise_for_status()
                data = resp.json()
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(data), encoding="utf-8")
            except Exception:  # network optional
                data = None
        if data:
            self.catalog_version = data.get("catalogVersion", "")
            for v in data.get("vulnerabilities", []):
                self.entries[v["cveID"].upper()] = v

    def __len__(self) -> int:
        return len(self.entries)

    def get(self, cve: str) -> dict | None:
        return self.entries.get(cve.upper())
