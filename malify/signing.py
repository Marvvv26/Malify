"""Authenticode signature verification (Windows) via Get-AuthenticodeSignature.

Paths are passed to PowerShell on stdin as JSON, never interpolated into the command,
and checked in one batch so verifying hundreds of files costs one PowerShell start-up.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess

from malify.config import IS_WINDOWS

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
SIGNABLE = (".exe", ".dll", ".sys", ".msi", ".ps1", ".psm1", ".scr", ".cpl", ".ocx", ".cat", ".appx",
            ".msix", ".vbs", ".js")

_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$paths = @(Get-Content -Raw -LiteralPath $env:MALIFY_SIG_LIST -Encoding UTF8 | ConvertFrom-Json)
$out = New-Object System.Collections.ArrayList
foreach ($p in $paths) {
  try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop } catch { continue }
  $signer = $null; $issuer = $null; $expires = $null
  if ($s.SignerCertificate) {
    $signer = $s.SignerCertificate.Subject
    $issuer = $s.SignerCertificate.Issuer
    $expires = $s.SignerCertificate.NotAfter.ToString('o')
  }
  [void]$out.Add([pscustomobject]@{
    Path = [string]$p; Status = $s.Status.ToString(); Message = [string]$s.StatusMessage
    Signer = $signer; Issuer = $issuer; Expires = $expires; Kind = $s.SignatureType.ToString()
  })
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
"""
LAST_ERROR = ""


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
    global LAST_ERROR
    import os
    import tempfile

    out: dict[str, dict] = {}
    for i in range(0, len(paths), 400):
        chunk = paths[i:i + 400]
        # Paths go through a temp JSON file (never the command line) to avoid any quoting issues.
        fd, list_file = tempfile.mkstemp(suffix=".json", prefix="malify-sig-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(chunk, fh)
            env = dict(os.environ, MALIFY_SIG_LIST=list_file)
            # -EncodedCommand: a multi-line script passed with -Command can be mangled by
            # Windows argument parsing; base64 UTF-16LE always arrives intact.
            encoded = base64.b64encode(_SCRIPT.encode("utf-16-le")).decode()
            r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                "-EncodedCommand", encoded], capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=timeout, creationflags=_NO_WINDOW, env=env)
            LAST_ERROR = (r.stderr.strip() or ("" if r.stdout.strip() else f"exit {r.returncode}, no output"))[:2000]
            data = json.loads(r.stdout) if r.stdout.strip() else []
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            LAST_ERROR = f"{type(exc).__name__}: {exc}"
            continue
        finally:
            try:
                os.unlink(list_file)
            except OSError:
                pass
        for d in data if isinstance(data, list) else [data]:
            status = d.get("Status") or "Unknown"
            out[d.get("Path")] = {
                "status": status,
                "valid": status == "Valid",
                "signer": common_name(d.get("Signer")),
                "issuer": common_name(d.get("Issuer")),
                "expires": d.get("Expires"),
                "catalog": d.get("Kind") == "Catalog",   # signed via a Windows catalog file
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
