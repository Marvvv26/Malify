"""HTTP helpers with simple on-disk JSON caching."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import requests

from malify import __version__

USER_AGENT = f"Malify/{__version__} (+https://github.com/Marvvv26/Malify)"
_session: requests.Session | None = None


def session() -> requests.Session:
    global _session
    if _session is None:
        _session = requests.Session()
        _session.headers["User-Agent"] = USER_AGENT
    return _session


class JsonCache:
    def __init__(self, root: str | Path, ttl_seconds: int):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_seconds

    def _path(self, key: str) -> Path:
        return self.root / (hashlib.sha256(key.encode()).hexdigest()[:32] + ".json")

    def get(self, key: str):
        p = self._path(key)
        if p.exists() and time.time() - p.stat().st_mtime < self.ttl:
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return None
        return None

    def set(self, key: str, value) -> None:
        try:
            self._path(key).write_text(json.dumps(value), encoding="utf-8")
        except OSError:
            pass
