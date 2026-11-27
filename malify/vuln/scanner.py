"""Vulnerability scan: inventory -> CVE lookup (NVD / OSV) -> KEV prioritisation."""

from __future__ import annotations

from malify.config import Config
from malify.findings import SEVERITY_ORDER, Finding
from malify.vuln import inventory as inv
from malify.vuln import nvd
from malify.vuln.kev import KEV
from malify.vuln.osv import OSVClient


def _build_finding(sw: inv.Software, vulns: list[dict], kev: KEV, source: str, cpe: str = "") -> Finding:
    kev_hits = []
    for v in vulns:
        ids = v.get("cves") or ([v["id"]] if v.get("id", "").startswith("CVE-") else [])
        v["cves"] = ids
        for cve in ids:
            entry = kev.get(cve)
            if entry:
                v["kev"] = True
                kev_hits.append({"cve": cve, "name": entry.get("vulnerabilityName"),
                                 "date_added": entry.get("dateAdded"),
                                 "ransomware": entry.get("knownRansomwareCampaignUse"),
                                 "due_date": entry.get("dueDate")})
    severity = "informational"
    for v in vulns:
        if SEVERITY_ORDER.get(v.get("severity", ""), 0) > SEVERITY_ORDER[severity]:
            severity = v["severity"]
    if kev_hits:
        severity = "critical"   # actively exploited in the wild beats any CVSS score
    vulns.sort(key=lambda v: (not v.get("kev"), -(v.get("cvss") or 0)))
    fixed = sorted({f for v in vulns for f in v.get("fixed_in", [])})
    top = vulns[0]
    label = ", ".join(top["cves"][:1] or [top["id"]])
    return Finding(
        category="vulnerability",
        severity=severity,
        title=f"{sw.name} {sw.version}: {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}"
              + (f" ({len(kev_hits)} actively exploited - CISA KEV)" if kev_hits else ""),
        target=f"{sw.name} {sw.version}",
        detection=label,
        details={
            "software": sw.name, "version": sw.version, "publisher": sw.publisher,
            "source": source, "cpe": cpe, "ecosystem": sw.ecosystem,
            "vulnerability_count": len(vulns), "kev": kev_hits,
            "fixed_in": fixed[-5:],
            "vulnerabilities": vulns[:50],
        },
    )


def scan(cfg: Config, include_python: bool = False, items: list[inv.Software] | None = None,
         progress=None, offline: bool = False, cancel=None) -> tuple[list[Finding], list[inv.Software], list[str]]:
    """Returns (findings, inventory, errors). Errors mean the lookup was incomplete."""
    items = items if items is not None else inv.collect(include_python=include_python)
    kev = KEV(cfg.definitions_dir, allow_download=not offline)
    findings: list[Finding] = []
    errors: list[str] = []
    if offline:
        return findings, items, errors

    osv_items = [s for s in items if s.ecosystem]
    if osv_items:
        client = OSVClient(cfg.cache_dir)
        results = client.lookup(osv_items)
        errors.extend(client.errors)
        by_key = {s.key(): s for s in osv_items}
        for key, vulns in results.items():
            if vulns:
                findings.append(_build_finding(by_key[key], vulns, kev, "osv"))

    nvd_items = [s for s in items if s.source in ("windows-registry", "os")]
    if nvd_items:
        results = nvd.lookup(nvd_items, cfg.definitions_dir, cfg.cache_dir, cfg.nvd_key(), progress, errors, cancel)
        by_key = {s.key(): s for s in nvd_items}
        for key, (cpe, vulns) in results.items():
            if vulns:
                findings.append(_build_finding(by_key[key], vulns, kev, "nvd", cpe))

    findings.sort(key=lambda f: (-f.rank, f.target))
    return findings, items, errors
