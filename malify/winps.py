"""Run Windows PowerShell 5.1 reliably from Python.

* Scripts are sent with -EncodedCommand, so multi-line scripts survive Windows argument parsing.
* PSModulePath is removed from the child's environment: when PowerShell 7 is installed (or the
  parent process is pwsh), the inherited value points at PowerShell 7 modules and 5.1 then fails
  to load its own built-in modules (Microsoft.PowerShell.Security, Defender, NetSecurity...).
* No console window flashes up.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
LAST_STDERR = ""


def _env(extra: dict | None = None) -> dict:
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    if extra:
        env.update(extra)
    return env


def clixml_text(stderr: str) -> str:
    """Pull readable error text out of PowerShell's CLIXML stderr."""
    if "#< CLIXML" not in stderr:
        return stderr.strip()
    parts = re.findall(r'<S S="Error">(.*?)</S>', stderr)
    return "".join(parts).replace("_x000D__x000A_", "\n").strip() or "PowerShell error"


def run(script: str, timeout: int = 120, env: dict | None = None) -> subprocess.CompletedProcess:
    global LAST_STDERR
    encoded = base64.b64encode(("$ProgressPreference='SilentlyContinue'\n" + script).encode("utf-16-le")).decode()
    r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                        "-EncodedCommand", encoded], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, creationflags=_NO_WINDOW, env=_env(env))
    LAST_STDERR = clixml_text(r.stderr)[:2000]
    return r


def run_json(script: str, timeout: int = 120, env: dict | None = None, as_list: bool = False):
    """Run ``script`` piped into ConvertTo-Json; returns parsed JSON (None/[] on failure)."""
    try:
        r = run(f"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
                f"ConvertTo-Json -InputObject @({script}) -Depth 4 -Compress", timeout, env)
        data = json.loads(r.stdout) if r.stdout.strip() else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        data = []
    if as_list:
        return data if isinstance(data, list) else [data]
    # single objects come back as a 1-element list because of @(...)
    if isinstance(data, list) and len(data) == 1:
        return data[0]
    return data if data != [] else None
