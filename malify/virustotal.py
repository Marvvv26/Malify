"""VirusTotal API v3 client: hash lookups, uploads, and a compact verdict summary.

Free public API keys allow 4 requests/minute and 500/day, so lookups are cached on disk
(24 h) and rate-limited here. Uploading a file shares it with VirusTotal and its partners,
so the app only uploads on an explicit, confirmed click.
"""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from pathlib import Path

from malify.net import JsonCache, session

API = "https://www.virustotal.com/api/v3"
GUI = "https://www.virustotal.com/gui/file/{}"
MAX_UPLOAD = 32 * 1024 * 1024        # simple upload limit; bigger files need an upload URL
LARGE_UPLOAD = 650 * 1024 * 1024


class VTError(Exception):
    pass


class VTClient:
    _lock = threading.Lock()
    _calls: deque = deque()            # shared across instances: one key, one quota

    def __init__(self, api_key: str, cache_dir: str | Path, per_minute: int = 4):
        if not api_key:
            raise VTError("No VirusTotal API key set (Settings > VirusTotal).")
        self.key = api_key.strip()
        self.per_minute = per_minute
        self.cache = JsonCache(Path(cache_dir) / "virustotal", ttl_seconds=24 * 3600)

    # ------------------------------------------------------------ plumbing
    def _wait_for_slot(self, on_wait=None) -> None:
        with self._lock:
            while True:
                now = time.monotonic()
                while self._calls and now - self._calls[0] > 60:
                    self._calls.popleft()
                if len(self._calls) < self.per_minute:
                    self._calls.append(now)
                    return
                wait = 60 - (now - self._calls[0]) + 0.5
                if on_wait:
                    on_wait(int(wait))
                time.sleep(min(wait, 5))

    def _request(self, method: str, url: str, on_wait=None, **kw):
        self._wait_for_slot(on_wait)
        headers = kw.pop("headers", {})
        headers["x-apikey"] = self.key
        r = session().request(method, url, headers=headers, timeout=kw.pop("timeout", 60), **kw)
        if r.status_code in (401, 403):
            detail = ""
            try:
                err = (r.json() or {}).get("error") or {}
                if err:
                    detail = f" ({err.get('code', '')}: {err.get('message', '')})"
            except (ValueError, AttributeError):
                pass
            raise VTError(f"VirusTotal rejected the API key{detail}. Copy the key from your VirusTotal profile > "
                          "API key, and make sure your VirusTotal email address is confirmed.")
        if r.status_code == 429:
            raise VTError("VirusTotal quota exceeded (free keys: 4 lookups/minute, 500/day). Try again later.")
        return r

    # --------------------------------------------------------------- calls
    def lookup(self, sha256: str, use_cache: bool = True, on_wait=None) -> dict:
        """Summary dict; ``found`` is False if VirusTotal has never seen the file."""
        sha256 = sha256.lower()
        if use_cache:
            cached = self.cache.get(sha256)
            if cached is not None:
                return cached
        r = self._request("GET", f"{API}/files/{sha256}", on_wait)
        if r.status_code == 404:
            out = {"found": False, "sha256": sha256, "link": GUI.format(sha256), "checked": time.time()}
        else:
            if not r.ok:
                raise VTError(f"VirusTotal error {r.status_code}: {r.text[:200]}")
            out = summarise(r.json())
        self.cache.set(sha256, out)
        return out

    def test(self) -> str:
        """Check the key works (looks up the harmless EICAR test file)."""
        eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        vt = self.lookup(eicar, use_cache=False)
        return f"Key works - EICAR test file: {vt.get('malicious', 0)}/{vt.get('total', 0)} engines"

    def upload(self, path: str | Path, on_wait=None) -> str:
        """Upload a file for analysis; returns the analysis id."""
        size = os.path.getsize(path)
        if size > LARGE_UPLOAD:
            raise VTError("File is too large for VirusTotal (650 MB max).")
        url = f"{API}/files"
        if size > MAX_UPLOAD:
            r = self._request("GET", f"{API}/files/upload_url", on_wait)
            if not r.ok:
                raise VTError(f"Couldn't get an upload URL ({r.status_code})")
            url = r.json()["data"]
        with open(path, "rb") as fh:
            r = self._request("POST", url, on_wait, files={"file": (os.path.basename(str(path)), fh)}, timeout=600)
        if not r.ok:
            raise VTError(f"Upload failed ({r.status_code}): {r.text[:200]}")
        return r.json()["data"]["id"]

    def wait_for_analysis(self, analysis_id: str, sha256: str, timeout: int = 600, on_status=None) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            r = self._request("GET", f"{API}/analyses/{analysis_id}", on_status)
            if r.ok:
                status = r.json().get("data", {}).get("attributes", {}).get("status")
                if on_status:
                    on_status(status or "queued")
                if status == "completed":
                    return self.lookup(sha256, use_cache=False, on_wait=on_status)
            time.sleep(15)
        raise VTError("VirusTotal is still analysing the file - check again in a few minutes.")


def summarise(doc: dict) -> dict:
    a = doc.get("data", {}).get("attributes", {})
    stats = a.get("last_analysis_stats", {}) or {}
    results = a.get("last_analysis_results", {}) or {}
    detections = sorted(((eng, r.get("result")) for eng, r in results.items()
                         if r.get("category") in ("malicious", "suspicious") and r.get("result")),
                        key=lambda x: x[0].lower())
    label = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
    sig = a.get("signature_info") or {}
    total = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    sha = a.get("sha256") or doc.get("data", {}).get("id", "")
    return {
        "found": True,
        "sha256": sha,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "undetected": stats.get("undetected", 0),
        "harmless": stats.get("harmless", 0),
        "total": total,
        "label": label,
        "names": (a.get("names") or [])[:5],
        "type": a.get("type_description"),
        "first_seen": a.get("first_submission_date"),
        "last_analysis": a.get("last_analysis_date"),
        "reputation": a.get("reputation"),
        "detections": detections[:12],
        "signature": {k: sig.get(k) for k in ("verified", "signers", "product", "copyright", "description")
                      if sig.get(k)},
        "link": GUI.format(sha),
        "checked": time.time(),
    }


def verdict(vt: dict) -> tuple[str, str]:
    """(level, sentence) where level is malicious | suspicious | clean | unknown."""
    if not vt.get("found"):
        return "unknown", "VirusTotal has never seen this file."
    m, s, total = vt.get("malicious", 0), vt.get("suspicious", 0), vt.get("total", 0)
    name = f" ({vt['label']})" if vt.get("label") else ""
    if m >= 5:
        return "malicious", f"{m}/{total} engines detect this as malicious{name}."
    if m >= 1 or s >= 3:
        return "suspicious", f"{m}/{total} engines flag this{name} - a few detections can be false positives."
    return "clean", f"0/{total} engines detect this file."
