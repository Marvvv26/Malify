"""Authenticode signature verification (Windows) via Get-AuthenticodeSignature.

Paths are passed to PowerShell on stdin as JSON, never interpolated into the command,
and checked in one batch so verifying hundreds of files costs one PowerShell start-up.
"""

from __future__ import annotations

import json
import re
import subprocess

from malify.config import IS_WINDOWS

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SIGNABLE = (".exe", ".dll", ".sys", ".msi", ".ps1", ".psm1", ".scr", ".cpl", ".ocx", ".cat", ".appx",
            ".msix", ".vbs", ".js")

_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$paths = [Console]::In.ReadToEnd() | ConvertFrom-Json
$out = foreach ($p in $paths) {
  $s = Get-AuthenticodeSignature -LiteralPath $p
  if ($s) {
    [pscustomobject]@{
      Path = $p; Status = $s.Status.ToString(); Message = $s.StatusMessage;
      Signer = $s.SignerCertificate.Subject; Issuer = $s.SignerCertificate.Issuer;
      Expires = if ($s.SignerCertificate) { $s.SignerCertificate.NotAfter.ToString('o') } else { $null };
      Catalog = $s.SignatureType.ToString()
    }
  }
}
@($out) | ConvertTo-Json -Depth 3 -Compress
"""


def common_name(subject: str | None) -> str:
    if not subject:
        return ""
    m = re.search(r"CN=(\"[^\"]+\"|[^,]+)", subject)
    return (m.group(1).strip('"') if m else subject).strip()


def verify(paths: list[str], timeout: int = 300) -> dict[str, dict]:
    """{path: {status, valid, signer, issuer, ...}} for the given files (Windows only)."""
    paths = [p for p in dict.fromkeys(paths) if p.lower().endswith(SIGNABLE)]
    if not IS_WINDOWS or not paths:
        return {}
    out: dict[str, dict] = {}
    for i in range(0, len(paths), 400):
        chunk = paths[i:i + 400]
        try:
            r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
                               input=json.dumps(chunk), capture_output=True, text=True, encoding="utf-8",
                               timeout=timeout, creationflags=_NO_WINDOW)
            data = json.loads(r.stdout) if r.stdout.strip() else []
        except (OSError, subprocess.TimeoutExpired, ValueError):
            continue
        for d in data if isinstance(data, list) else [data]:
            status = d.get("Status") or "Unknown"
            out[d.get("Path")] = {
                "status": status,
                "valid": status == "Valid",
                "signer": common_name(d.get("Signer")),
                "issuer": common_name(d.get("Issuer")),
                "expires": d.get("Expires"),
                "catalog": d.get("Catalog") == "Catalog",   # signed via a Windows catalog file
                "message": d.get("Message") or "",
            }
    return out


def describe(sig: dict | None) -> str:
    if not sig:
        return "Not checked"
    if sig.get("valid"):
        how = " (Windows catalog)" if sig.get("catalog") else ""
        return f"Valid - signed by {sig.get('signer') or 'unknown'}{how}"
    st = sig.get("status")
    if st == "NotSigned":
        return "Not signed"
    if st == "HashMismatch":
        return "INVALID - file was modified after signing"
    return f"{st}: {sig.get('message', '')[:120]}"


def apply_to_findings(findings: list) -> int:
    """Attach signature info to file findings and downgrade findings that are ONLY weak heuristics
    on validly signed files. Hash/YARA/ClamAV hits are never downgraded (malware can be signed
    with stolen certificates). Returns how many findings were downgraded."""
    file_findings = [f for f in findings if f.category in ("malware", "heuristic")]
    sigs = verify([f.target for f in file_findings])
    downgraded = 0
    for f in file_findings:
        sig = sigs.get(f.target)
        if not sig:
            continue
        f.details["signature"] = sig
        engines = {h.get("engine") for h in f.details.get("hits", [])}
        if sig["valid"] and engines <= {"heuristic"} and f.severity != "informational":
            f.details["original_severity"] = f.severity
            f.severity = "informational"
            f.details.setdefault("notes", []).append(f"Downgraded: validly signed by {sig.get('signer')}")
            downgraded += 1
        elif sig["status"] == "HashMismatch":
            f.severity = "high" if f.rank < 3 else f.severity
            f.details.setdefault("notes", []).append("Signature is broken: the file was tampered with")
    return downgraded
