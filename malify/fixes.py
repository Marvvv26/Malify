"""Remediation guidance and one-click fixes for findings."""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field

from malify.config import IS_WINDOWS
from malify.findings import Finding
from malify.vuln import nvd

# winget exit codes (HRESULTs as signed 32-bit ints)
WINGET_NO_UPGRADE = -1978335189     # APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE
WINGET_NOT_FOUND = -1978335212      # APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND


@dataclass
class FixPlan:
    summary: str                     # one-line advice shown in the UI
    steps: list[str] = field(default_factory=list)
    winget_id: str | None = None     # set when a one-click winget upgrade is possible
    winget_name: str | None = None   # fallback: upgrade by display name
    url: str | None = None           # vendor download page / reference link
    can_quarantine: bool = False
    can_allow: bool = False
    virustotal: str | None = None
    open_settings: str | None = None  # e.g. ms-settings:windowsupdate


def _cpe_entry(software: str, cpe_map: dict) -> dict | None:
    for entry in cpe_map.get("entries", []):
        if re.search(entry["match"], software):
            return entry
    return None


def plan_for(f: Finding, cpe_map: dict | None = None) -> FixPlan:
    if f.category == "vulnerability":
        return _vuln_plan(f, cpe_map or nvd.load_cpe_map("/nonexistent"))
    if f.category in ("malware", "heuristic"):
        return _file_plan(f)
    if f.category == "persistence":
        return _persistence_plan(f)
    return FixPlan("Review this finding.")


def _vuln_plan(f: Finding, cpe_map: dict) -> FixPlan:
    d = f.details
    fixed = d.get("fixed_in") or []
    target = f"version {fixed[-1]} or later" if fixed else "the latest version"
    kev = d.get("kev") or []
    urgency = "Actively exploited in the wild (CISA KEV) - update now. " if kev else ""
    if d.get("source") == "osv" and d.get("ecosystem") == "PyPI":
        return FixPlan(f"{urgency}Upgrade the Python package to {target}.",
                       [f"pip install --upgrade {d.get('software')}"])
    if d.get("source") == "osv":
        return FixPlan(f"{urgency}Install your distribution's security updates ({target}).",
                       ["sudo apt update && sudo apt upgrade", "or: sudo dnf upgrade --security"])
    if "cpe:2.3:o:microsoft:windows" in (d.get("cpe") or ""):
        return FixPlan(f"{urgency}Install the latest Windows cumulative update.",
                       ["Settings > Windows Update > Check for updates"],
                       open_settings="ms-settings:windowsupdate",
                       url="https://msrc.microsoft.com/update-guide")
    entry = _cpe_entry(d.get("software", ""), cpe_map) or {}
    wid = entry.get("winget")
    if wid and "{" in wid:
        m = re.match(r"(\d+)\.(\d+)", str(d.get("version", "")))
        if not m:
            m = re.search(r"(\d+)\.(\d+)", d.get("software", ""))
        wid = wid.format(major=m.group(1), minor=m.group(2)) if m else None
    plan = FixPlan(f"{urgency}Update {d.get('software')} to {target}.",
                   winget_id=wid,
                   winget_name=d.get("software"),
                   url=entry.get("homepage"))
    if wid:
        plan.steps.append(f"winget upgrade --id {wid} --exact")
    if entry.get("homepage"):
        plan.steps.append(f"or download from {entry['homepage']}")
    return plan


def _file_plan(f: Finding) -> FixPlan:
    vt = f"https://www.virustotal.com/gui/file/{f.sha256}" if f.sha256 else None
    hits = f.details.get("hits", [])
    engines = {h.get("engine") for h in hits}
    if f.detection.startswith("Hash.KnownMalware") or (engines & {"yara", "clamav"} and f.rank >= 3):
        summary = "Quarantine this file. If you ran it, treat the machine as compromised and investigate."
    elif f.detection == "Hash.MalwareBazaar.Unclassified":
        summary = ("This file is in MalwareBazaar without a malware family. Check it on VirusTotal: "
                   "quarantine it if several engines detect it, otherwise allow it.")
    elif f.rank <= 1:
        summary = "Low-confidence heuristic. Usually safe to ignore if you recognise the file."
    else:
        summary = "Suspicious file. Check it on VirusTotal before opening it."
    return FixPlan(summary, can_quarantine=True, can_allow=bool(f.sha256), virustotal=vt, url=vt)


def _persistence_plan(f: Finding) -> FixPlan:
    d = f.details
    where = f.target.split(" :: ")[0]
    steps = []
    if where.startswith(("HKCU", "HKLM")):
        steps.append("Task Manager > Startup apps: disable the entry, or remove the registry value with regedit")
    elif where == "ScheduledTask":
        steps.append("Task Scheduler: disable or delete the task")
    elif where == "Service":
        steps.append("services.msc: stop the service and set it to Disabled")
    elif where.startswith("WMI"):
        steps.append("Remove the WMI subscription (Get-CimInstance -Namespace root/subscription ... | Remove-CimInstance)")
    elif where == "StartupFolder":
        steps.append("Delete the shortcut from the Startup folder")
    return FixPlan("Check whether you recognise this autostart entry; if not, disable it and scan the file it runs.",
                   steps, can_quarantine=bool(d.get("executable")))


# ---------------------------------------------------------------- winget
def winget_available() -> bool:
    return IS_WINDOWS and shutil.which("winget") is not None


def winget_upgrade(plan: FixPlan, on_output=None) -> tuple[bool, str]:
    """Run ``winget upgrade`` for a plan. Returns (success, message)."""
    if not winget_available():
        return False, "winget is not available on this PC (install 'App Installer' from the Microsoft Store)."
    attempts = []
    if plan.winget_id:
        attempts.append(["--id", plan.winget_id, "--exact"])
    if plan.winget_name:
        attempts.append(["--name", plan.winget_name])
    output = []
    for selector in attempts:
        cmd = ["winget", "upgrade", *selector, "--accept-source-agreements",
               "--accept-package-agreements", "--disable-interactivity"]
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                    encoding="utf-8", errors="replace",
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError as exc:
            return False, f"Could not start winget: {exc}"
        for line in proc.stdout:  # type: ignore[union-attr]
            line = line.rstrip()
            # winget draws spinners/progress bars; keep only lines with real words
            if re.search(r"[A-Za-z]{3}", line):
                output.append(line)
                if on_output:
                    on_output(line)
        rc = proc.wait()
        if rc == 0:
            return True, "Update installed."
        if rc == WINGET_NO_UPGRADE:
            return True, "Already up to date (no newer version in winget yet)."
        if rc == WINGET_NOT_FOUND:
            continue  # try the next selector
        return False, f"winget exited with code {rc}.\n" + "\n".join(output[-15:])
    return False, "winget couldn't find this app. Use the download link to update it manually."
