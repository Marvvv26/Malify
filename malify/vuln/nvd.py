"""NVD CVE API 2.0 lookups by CPE (used for Windows software and the Windows OS)."""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

from malify.net import JsonCache, session
from malify.vuln.inventory import Software

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
BUILTIN_MAP = Path(__file__).resolve().parent.parent / "data" / "cpe_map.json"


def load_cpe_map(definitions_dir: str | Path) -> dict:
    override = Path(definitions_dir) / "cpe_map.json"
    for p in (override, BUILTIN_MAP):
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
    return {"entries": [], "windows_os": {}}


def _cpe_escape_version(v: str) -> str:
    return re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", v)


def to_cpe(sw: Software, cpe_map: dict) -> str | None:
    """Return a CPE 2.3 string for an installed item, or None if unmapped."""
    if sw.source == "os":
        build = sw.extra.get("build", "")
        is_server = "server" in sw.name.lower()
        osmap = cpe_map.get("windows_os", {})
        product = osmap.get(f"server:{build}") if is_server else None
        product = product or osmap.get(build)
        if not product or (is_server != product.startswith("windows_server")):
            return None
        arch = "x64" if sw.extra.get("arch", "").lower() in ("amd64", "x86_64") else "*"
        return f"cpe:2.3:o:microsoft:{product}:{sw.version}:*:*:*:*:*:{arch}:*"

    for entry in cpe_map.get("entries", []):
        if not re.search(entry["match"], sw.name):
            continue
        source = sw.name if entry.get("version_from") == "name" else sw.version
        version = source
        if entry.get("version_regex"):
            m = re.search(entry["version_regex"], source)
            if not m:
                return None
            version = m.group(1)
        version = version.strip()
        if not version or not re.match(r"^\d", version):
            return None
        return f"cpe:2.3:a:{entry['vendor']}:{entry['product']}:{_cpe_escape_version(version)}:*:*:*:*:*:*:*"
    return None


def _cvss(cve: dict) -> tuple[float | None, str, str]:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        primary = next((m for m in arr if m.get("type") == "Primary"), arr[0])
        data = primary.get("cvssData", {})
        sev = data.get("baseSeverity") or primary.get("baseSeverity") or ""
        return data.get("baseScore"), sev.lower(), data.get("vectorString", "")
    return None, "", ""


def _vkey(v: str) -> tuple:
    """Version sort key: numeric parts compare as numbers, text parts as text."""
    parts = re.findall(r"\d+|[A-Za-z]+", v.replace("\\", ""))
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in parts)


def _vcmp(a: str, b: str) -> int:
    ka, kb = _vkey(a), _vkey(b)
    # Pad with zeros so 7.2 == 7.2.0
    n = max(len(ka), len(kb))
    ka += ((0, 0, ""),) * (n - len(ka))
    kb += ((0, 0, ""),) * (n - len(kb))
    return (ka > kb) - (ka < kb)


def _iter_matches(cve: dict):
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            yield from node.get("cpeMatch", [])


def version_affected(cve: dict, part: str, vendor_product: str, version: str) -> bool:
    """True only if the CVE marks THIS product as vulnerable (not merely a 'running on'
    platform) and ``version`` falls inside an affected range or matches exactly."""
    prefix = f"cpe:2.3:{part}:{vendor_product}:"
    for m in _iter_matches(cve):
        crit = m.get("criteria", "")
        if not m.get("vulnerable") or not crit.startswith(prefix):
            continue
        cpe_ver = crit[len(prefix):].split(":")[0].replace("\\", "")
        bounds = {k: m[k] for k in ("versionStartIncluding", "versionStartExcluding",
                                    "versionEndIncluding", "versionEndExcluding") if m.get(k)}
        if cpe_ver not in ("*", "-", ""):
            if not bounds and _vcmp(version, cpe_ver) == 0:
                return True
            if not bounds:
                continue
        if not bounds and cpe_ver in ("*", ""):
            return True  # NVD says every version is affected
        if "versionStartIncluding" in bounds and _vcmp(version, bounds["versionStartIncluding"]) < 0:
            continue
        if "versionStartExcluding" in bounds and _vcmp(version, bounds["versionStartExcluding"]) <= 0:
            continue
        if "versionEndIncluding" in bounds and _vcmp(version, bounds["versionEndIncluding"]) > 0:
            continue
        if "versionEndExcluding" in bounds and _vcmp(version, bounds["versionEndExcluding"]) >= 0:
            continue
        if bounds:
            return True
    return False


def _fixed_versions(cve: dict, part: str, vendor_product: str) -> list[str]:
    prefix = f"cpe:2.3:{part}:{vendor_product}:"
    return sorted({m["versionEndExcluding"] for m in _iter_matches(cve)
                   if m.get("vulnerable") and m.get("criteria", "").startswith(prefix)
                   and m.get("versionEndExcluding")}, key=_vkey)


class NVDClient:
    def __init__(self, cache_dir: str | Path, api_key: str = ""):
        self.api_key = api_key
        self.cache = JsonCache(Path(cache_dir) / "nvd", ttl_seconds=24 * 3600)
        # NVD rate limits: 5 req / 30s anonymous, 50 req / 30s with a key.
        self.delay = 0.7 if api_key else 6.5
        self._last = 0.0

    def _get(self, params: dict) -> dict:
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        headers = {"apiKey": self.api_key} if self.api_key else {}
        for attempt in range(4):
            self._last = time.monotonic()
            # NVD expects flag parameters such as noRejected with no "=value".
            url = f"{NVD_URL}?{urlencode(params)}&noRejected"
            resp = session().get(url, headers=headers, timeout=60)
            if resp.status_code in (403, 429, 503):
                time.sleep(self.delay * (attempt + 2))
                continue
            resp.raise_for_status()
            return resp.json()
        resp.raise_for_status()
        return {}

    def cves_for_cpe(self, cpe: str) -> list[dict]:
        cache_key = "v2:" + cpe  # v2: results are filtered to vulnerable + in-range only
        cached = self.cache.get(cache_key)
        if cached is not None:
            return cached
        fields = cpe.split(":")
        part, vendor_product = fields[2], ":".join(fields[3:5])
        version = fields[5].replace("\\", "")
        results: list[dict] = []
        start = 0
        while True:
            data = self._get({"virtualMatchString": cpe, "startIndex": start,
                              "resultsPerPage": 2000})
            vulns = data.get("vulnerabilities", [])
            for v in vulns:
                cve = v.get("cve", {})
                # virtualMatchString also returns CVEs where our product is only the
                # platform something else runs on (e.g. Next.js "on" Node.js). Drop those.
                if not version_affected(cve, part, vendor_product, version):
                    continue
                score, sev, vector = _cvss(cve)
                desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
                results.append({
                    "id": cve.get("id"),
                    "cvss": score,
                    "severity": sev,
                    "vector": vector,
                    "published": cve.get("published", "")[:10],
                    "summary": desc[:300],
                    "fixed_in": _fixed_versions(cve, part, vendor_product),
                })
            total = data.get("totalResults", 0)
            start += len(vulns)
            if not vulns or start >= total:
                break
        self.cache.set(cache_key, results)
        return results


def lookup(items: list[Software], definitions_dir, cache_dir, api_key: str = "",
           progress=None, errors: list[str] | None = None, cancel=None) -> dict[str, tuple[str, list[dict]]]:
    """Return {software.key(): (cpe, [cve...])} for mapped items."""
    cpe_map = load_cpe_map(definitions_dir)
    client = NVDClient(cache_dir, api_key)
    out: dict[str, tuple[str, list[dict]]] = {}
    for sw in items:
        if cancel is not None and cancel.is_set():
            break
        cpe = to_cpe(sw, cpe_map)
        if not cpe:
            continue
        if progress:
            progress(sw)
        try:
            out[sw.key()] = (cpe, client.cves_for_cpe(cpe))
        except Exception as exc:  # keep going on network errors
            if errors is not None:
                errors.append(f"NVD lookup failed for {sw.name}: {exc}")
            else:
                print(f"[!] NVD lookup failed for {sw.name}: {exc}", file=sys.stderr)
    return out
