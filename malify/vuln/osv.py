"""OSV.dev lookups for Linux distro packages and PyPI packages."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from malify.net import JsonCache, session
from malify.vuln.inventory import Software

QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/{}"
BATCH = 1000

try:
    from cvss import CVSS3, CVSS4  # type: ignore
except ImportError:  # pragma: no cover
    CVSS3 = CVSS4 = None


def _score_from_vector(vector: str) -> float | None:
    try:
        if vector.startswith("CVSS:4") and CVSS4:
            return float(CVSS4(vector).base_score)
        if vector.startswith("CVSS:3") and CVSS3:
            return float(CVSS3(vector).base_score)
    except Exception:
        return None
    return None


def _sev_from_score(score: float | None) -> str:
    if score is None:
        return ""
    return ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4
            else "low" if score > 0 else "informational")


def summarise(vuln: dict, package: str) -> dict:
    score = None
    sev = ""
    vector = ""
    for s in vuln.get("severity", []) or []:
        t, val = s.get("type", ""), str(s.get("score", ""))
        if t.startswith("CVSS"):
            vector = val
            score = _score_from_vector(val)
            sev = _sev_from_score(score)
        elif t.lower() == "ubuntu" and not sev:
            sev = {"negligible": "low", "untriaged": "medium"}.get(val.lower(), val.lower())
    if not sev:
        for aff in vuln.get("affected", []):
            ds = (aff.get("ecosystem_specific") or {}).get("severity") or \
                 (aff.get("database_specific") or {}).get("severity")
            if ds:
                sev = str(ds).lower()
                break
    if not sev:
        dbs = (vuln.get("database_specific") or {}).get("severity")
        sev = str(dbs).lower() if dbs else "medium"
    if sev == "moderate":
        sev = "medium"
    if sev not in ("critical", "high", "medium", "low", "informational"):
        sev = "medium"
    fixed = set()
    for aff in vuln.get("affected", []):
        if aff.get("package", {}).get("name", "").lower() != package.lower():
            continue
        for r in aff.get("ranges", []):
            for ev in r.get("events", []):
                if "fixed" in ev:
                    fixed.add(ev["fixed"])
    aliases = vuln.get("aliases", []) or []
    cves = [a for a in [vuln.get("id", ""), *aliases] if a.upper().startswith("CVE-")]
    return {
        "id": vuln.get("id"),
        "cves": sorted(set(cves)),
        "cvss": score,
        "severity": sev,
        "vector": vector,
        "published": (vuln.get("published") or "")[:10],
        "summary": (vuln.get("summary") or vuln.get("details") or "")[:300],
        "fixed_in": sorted(fixed),
    }


class OSVClient:
    def __init__(self, cache_dir: str | Path):
        self.cache = JsonCache(Path(cache_dir) / "osv", ttl_seconds=24 * 3600)
        self.errors: list[str] = []

    def _vuln(self, vid: str) -> dict | None:
        cached = self.cache.get(vid)
        if cached is not None:
            return cached
        try:
            resp = session().get(VULN_URL.format(vid), timeout=30)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:
            self.errors.append(f"OSV fetch {vid} failed: {exc}")
            return None
        self.cache.set(vid, data)
        return data

    def lookup(self, items: list[Software]) -> dict[str, list[dict]]:
        items = [s for s in items if s.ecosystem and s.version]
        ids_by_item: dict[str, list[str]] = {}
        for i in range(0, len(items), BATCH):
            chunk = items[i:i + BATCH]
            queries = [{"package": {"name": s.name, "ecosystem": s.ecosystem}, "version": s.version}
                       for s in chunk]
            try:
                resp = session().post(QUERYBATCH_URL, json={"queries": queries}, timeout=120)
                resp.raise_for_status()
                results = resp.json().get("results", [])
            except Exception as exc:
                self.errors.append(f"OSV query failed: {exc}")
                continue
            for sw, res in zip(chunk, results, strict=False):
                vids = [v["id"] for v in (res or {}).get("vulns", []) or []]
                if vids:
                    ids_by_item[sw.key()] = vids
        unique = sorted({v for vids in ids_by_item.values() for v in vids})
        with ThreadPoolExecutor(max_workers=8) as pool:
            details = dict(zip(unique, pool.map(self._vuln, unique), strict=True))
        by_key = {s.key(): s for s in items}
        out: dict[str, list[dict]] = {}
        for key, vids in ids_by_item.items():
            pkg = by_key[key].name
            out[key] = [summarise(details[v], pkg) for v in vids if details.get(v)]
        return out
