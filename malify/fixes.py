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
    fix_ps: str | None = None         # elevated PowerShell fix (after confirmation + UAC)
    fix_ps_label: str = "Fix it"
    kill_pid: int | None = None       # offer "End process"
    kill_exe: str | None = None
    block_ip: str | None = None       # offer "Block with firewall"
    browser_page: tuple[str, str] | None = None  # (browser exe, internal page) e.g. ("chrome", "chrome://extensions")
    file_path: str | None = None      # file the quarantine / open-location actions act on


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
    if f.category == "process":
        return _process_plan(f)
    if f.category == "extension":
        return _extension_plan(f)
    if f.category == "network":
        return _network_plan(f)
    if f.category == "posture":
        return _posture_plan(f)
    if f.category == "ioc":
        return _ioc_plan(f)
    return FixPlan("Review this finding.")


def _process_plan(f: Finding) -> FixPlan:
    d = f.details
    bad_file = any(h.get("severity") in ("high", "critical") for h in d.get("file_detections", []))
    summary = ("End this process, then quarantine its file. If it was running, treat the PC as compromised: "
               "change passwords from another device." if bad_file else
               "Check whether you recognise this program and why it's running. End it if you don't.")
    return FixPlan(summary, kill_pid=d.get("pid"), kill_exe=d.get("executable"), can_quarantine=bad_file,
                   file_path=d.get("executable"),
                   virustotal=f"https://www.virustotal.com/gui/file/{f.sha256}" if f.sha256 else None)


BROWSER_PAGES = {"Chrome": ("chrome", "chrome://extensions"), "Edge": ("msedge", "edge://extensions"),
                 "Brave": ("brave", "brave://extensions"), "Vivaldi": ("vivaldi", "vivaldi://extensions"),
                 "Opera": ("opera", "opera://extensions"), "Firefox": ("firefox", "about:addons"),
                 "Chromium": ("chromium", "chrome://extensions")}


def _extension_plan(f: Finding) -> FixPlan:
    d = f.details
    page = BROWSER_PAGES.get(d.get("browser", ""))
    store = None
    if d.get("browser") in ("Chrome", "Brave", "Vivaldi", "Chromium") and d.get("from_store"):
        store = f"https://chromewebstore.google.com/detail/{d.get('id')}"
    elif d.get("browser") == "Edge" and d.get("from_store"):
        store = f"https://microsoftedge.microsoft.com/addons/detail/{d.get('id')}"
    summary = ("Remove this extension now." if f.severity == "critical" else
               "If you don't recognise or need this extension, remove it." if f.rank >= 2 else
               "Make sure you trust this extension - it has powerful permissions.")
    steps = [f"Open {page[1]} in {d.get('browser')} and click Remove" if page else "Remove it in the browser"]
    return FixPlan(summary, steps, browser_page=page, url=store)


def _network_plan(f: Finding) -> FixPlan:
    d = f.details
    return FixPlan("End the process and block the IP. A connection to a known C2/botnet server means the PC is "
                   "probably infected - run a full scan and change passwords from another device.",
                   kill_pid=d.get("pid"), kill_exe=d.get("executable"), block_ip=d.get("remote_ip"),
                   file_path=d.get("executable"), can_quarantine=bool(d.get("executable")),
                   url=f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{d.get('remote_ip')}")


def _posture_plan(f: Finding) -> FixPlan:
    d = f.details
    return FixPlan(d.get("fix_text") or "Change this Windows setting.", open_settings=d.get("fix_uri"),
                   fix_ps=d.get("fix_ps"))


def _ioc_plan(f: Finding) -> FixPlan:
    d = f.details
    where = d.get("where", "")
    if where == "file system":
        return FixPlan("This file matches an indicator from your investigation. Quarantine it and preserve a copy "
                       "of the hash/path for your notes.", can_quarantine=True, file_path=f.target,
                       virustotal=f"https://www.virustotal.com/gui/file/{f.sha256}" if f.sha256 else None)
    if where in ("running process", "active connection"):
        return FixPlan("A live match - contain it: end the process" + (" and block the IP." if d.get("type") == "ip"
                                                                       else "."),
                       kill_pid=d.get("pid"), kill_exe=d.get("executable"),
                       block_ip=d.get("ioc") if d.get("type") == "ip" else None,
                       file_path=d.get("executable"), can_quarantine=bool(d.get("executable")))
    return FixPlan("This PC resolved an indicator recently. Check the browser history and processes around that "
                   "time; consider blocking it.", block_ip=d.get("ioc") if d.get("type") == "ip" else None)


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


def block_ip_rule(ip: str) -> str:
    """PowerShell (run elevated) that blocks traffic to/from an IP in Windows Firewall."""
    import ipaddress

    ip = str(ipaddress.ip_address(ip))  # validates - never interpolate untrusted text
    return (f"New-NetFirewallRule -DisplayName 'Malify block {ip} (out)' -Direction Outbound -RemoteAddress {ip} "
            f"-Action Block; New-NetFirewallRule -DisplayName 'Malify block {ip} (in)' -Direction Inbound "
            f"-RemoteAddress {ip} -Action Block")


def open_browser_page(browser_exe: str, page: str) -> bool:
    """Try to open a browser's internal page (chrome://extensions etc.)."""
    try:
        if IS_WINDOWS:
            subprocess.Popen(["cmd", "/c", "start", "", browser_exe, page], creationflags=getattr(
                subprocess, "CREATE_NO_WINDOW", 0))
        else:
            exe = shutil.which(browser_exe) or shutil.which("google-chrome") or browser_exe
            subprocess.Popen([exe, page])
        return True
    except OSError:
        return False
