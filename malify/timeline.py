"""Recent-activity timeline: what appeared on this PC in the last N days.

The quick incident-response picture: new executables/scripts in user-writable places,
newly installed services and scheduled tasks, Run-key changes, installed apps and
browser extensions.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from malify.config import IS_WINDOWS

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
RISKY_EXT = {".exe", ".dll", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf",
             ".lnk", ".msi", ".iso", ".img", ".jar", ".py", ".sh", ".elf", ".com", ".pif", ".cpl", ".one"}
SUSPICIOUS_DIR = re.compile(r"[\\/](appdata[\\/]local[\\/]temp|windows[\\/]temp|users[\\/]public|"
                            r"programdata|\$recycle\.bin|tmp|dev[\\/]shm)[\\/]", re.IGNORECASE)
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "Cache", "Code Cache", "GPUCache", "WinSxS", "site-packages",
             "Packages", "INetCache"}


@dataclass
class Event:
    ts: float
    kind: str            # File | Service | Scheduled task | Autorun | App installed | Extension
    item: str
    detail: str = ""
    suspicious: bool = False
    path: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _filetime_to_unix(ft: int) -> float:
    return ft / 10_000_000 - 11644473600


def _ps_json(script: str):
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            f"{script} | ConvertTo-Json -Depth 3 -Compress"], capture_output=True, text=True,
                           timeout=120, creationflags=_NO_WINDOW)
        data = json.loads(r.stdout) if r.stdout.strip() else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    return data if isinstance(data, list) else [data]


def _parse_dt(s) -> float | None:
    if not s:
        return None
    s = str(s)
    m = re.match(r"/Date\((\d+)", s)  # PowerShell 5 JSON dates
    if m:
        return int(m.group(1)) / 1000
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return (d if d.tzinfo else d.astimezone()).timestamp()
    except ValueError:
        return None


def file_roots() -> list[Path]:
    home = Path.home()
    roots = [home / "Downloads", home / "Desktop", home / "Documents"]
    if IS_WINDOWS:
        for var in ("APPDATA", "LOCALAPPDATA", "PUBLIC", "PROGRAMDATA", "TEMP"):
            if os.environ.get(var):
                roots.append(Path(os.environ[var]))
    else:
        roots += [Path("/tmp"), Path("/var/tmp"), Path("/dev/shm"), home / ".local/bin", home / ".config/autostart"]
    # Drop roots nested inside another root (e.g. %TEMP% lives under %LOCALAPPDATA%).
    norm = sorted({os.path.normcase(str(r.resolve())): r for r in roots if r.exists()}.items())
    out: list[Path] = []
    kept: list[str] = []
    for key, r in norm:
        if not any(key == k or key.startswith(k.rstrip("\\/") + os.sep) for k in kept):
            kept.append(key)
            out.append(r)
    return out


def recent_files(since: float, cancel=None, progress: Callable[[str], None] | None = None,
                 own_dir: str = "") -> list[Event]:
    out = []
    own = os.path.normcase(own_dir) if own_dir else None
    for root in file_roots():
        for dirpath, dirnames, filenames in os.walk(root):
            if cancel is not None and cancel.is_set():
                return out
            if own and os.path.normcase(dirpath).startswith(own):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            if progress:
                progress(dirpath)
            for name in filenames:
                ext = os.path.splitext(name)[1].lower()
                if ext not in RISKY_EXT:
                    continue
                p = os.path.join(dirpath, name)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                created = st.st_ctime if IS_WINDOWS else st.st_mtime
                ts = max(created, st.st_mtime)
                if ts < since:
                    continue
                out.append(Event(ts, "File", name, f"{'Created' if created >= since else 'Modified'} · "
                                 f"{st.st_size / 1024:,.0f} KB", bool(SUSPICIOUS_DIR.search(p)) and
                                 ext in (".exe", ".dll", ".scr", ".ps1", ".vbs", ".js", ".hta", ".bat", ".cmd"),
                                 p))
    return out


def windows_events(since: float) -> list[Event]:
    import winreg  # type: ignore

    out: list[Event] = []
    # Newly installed services (System log 7045 is readable without admin)
    days = max(1, int((time.time() - since) / 86400) + 1)
    for e in _ps_json(f"Get-WinEvent -FilterHashtable @{{LogName='System';Id=7045;"
                      f"StartTime=(Get-Date).AddDays(-{days})}} -ErrorAction SilentlyContinue | "
                      "Select-Object TimeCreated,@{n='Name';e={$_.Properties[0].Value}},"
                      "@{n='Path';e={$_.Properties[1].Value}},@{n='Account';e={$_.Properties[4].Value}}"):
        ts = _parse_dt(e.get("TimeCreated"))
        if ts and ts >= since:
            path = str(e.get("Path") or "")
            out.append(Event(ts, "Service", str(e.get("Name")), f"{path} · runs as {e.get('Account')}",
                             bool(SUSPICIOUS_DIR.search(path)) or "powershell" in path.lower()
                             or "cmd.exe" in path.lower(), path))
    # Scheduled tasks registered recently (registration date)
    for t in _ps_json("Get-ScheduledTask | Where-Object { $_.Date } | Select-Object TaskName,TaskPath,Date,Author,"
                      "@{n='Actions';e={($_.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() })"
                      " -join ' ; '}}"):
        ts = _parse_dt(t.get("Date"))
        if ts and ts >= since:
            act = str(t.get("Actions") or "")
            out.append(Event(ts, "Scheduled task", f"{t.get('TaskPath', '')}{t.get('TaskName', '')}",
                             f"{act} · by {t.get('Author') or '?'}",
                             bool(SUSPICIOUS_DIR.search(act)) or bool(re.search(r"powershell|mshta|wscript|"
                                                                                  r"cscript|rundll32", act, re.I))
                             and not str(t.get("TaskPath", "")).startswith("\\Microsoft\\"), act))
    # Run-key changes (registry keys only record the key's last write time)
    for hive, hname in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for sub in (r"Software\Microsoft\Windows\CurrentVersion\Run",
                    r"Software\Microsoft\Windows\CurrentVersion\RunOnce"):
            try:
                with winreg.OpenKey(hive, sub) as k:
                    nvals, ts = winreg.QueryInfoKey(k)[1], _filetime_to_unix(winreg.QueryInfoKey(k)[2])
                    if ts >= since:
                        vals = [winreg.EnumValue(k, i)[0] for i in range(nvals)]
                        out.append(Event(ts, "Autorun", f"{hname}\\{sub.split(chr(92))[-1]} changed",
                                         "Entries now: " + ", ".join(vals[:12]), True, f"{hname}\\{sub}"))
            except OSError:
                continue
    # Apps installed recently
    for hive, sub in ((winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                      (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                      (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")):
        try:
            root = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        with root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                try:
                    with winreg.OpenKey(root, winreg.EnumKey(root, i)) as k:
                        name = winreg.QueryValueEx(k, "DisplayName")[0]
                        try:
                            d = str(winreg.QueryValueEx(k, "InstallDate")[0])
                            ts = datetime.strptime(d, "%Y%m%d").timestamp()
                        except (OSError, ValueError):
                            ts = _filetime_to_unix(winreg.QueryInfoKey(k)[2])
                        if ts >= since:
                            pub = ""
                            try:
                                pub = winreg.QueryValueEx(k, "Publisher")[0]
                            except OSError:
                                pass
                            out.append(Event(ts, "App installed", str(name), str(pub or "Unknown publisher"),
                                             not pub))
                except OSError:
                    continue
    return out


def extension_events(since: float) -> list[Event]:
    from malify.malware.extensions import chromium_extensions, firefox_extensions

    out = []
    for e in chromium_extensions() + firefox_extensions():
        try:
            ts = os.stat(e.path).st_mtime if e.path else 0
        except OSError:
            continue
        if ts >= since:
            out.append(Event(ts, "Extension", f"{e.browser}: {e.name}", f"v{e.version} · "
                             f"{'store' if e.from_store else 'SIDELOADED'}", not e.from_store, e.path))
    return out


def build(days: int = 7, cancel=None, progress: Callable[[str], None] | None = None,
          own_dir: str = "") -> list[Event]:
    since = time.time() - days * 86400
    events: list[Event] = []
    if progress:
        progress("Reading services, tasks, autoruns and installed apps")
    if IS_WINDOWS:
        try:
            events += windows_events(since)
        except Exception:
            pass
    try:
        events += extension_events(since)
    except Exception:
        pass
    events += recent_files(since, cancel, progress, own_dir)
    events.sort(key=lambda e: -e.ts)
    return events


def fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().strftime("%d %b %H:%M")
