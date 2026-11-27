"""Scheduled scans (Windows Task Scheduler) and start-with-Windows."""

from __future__ import annotations

import os
import subprocess
import sys

from malify.config import IS_WINDOWS

TASKS = {"quick": r"Malify\Daily quick scan", "full": r"Malify\Weekly full scan"}
DAYS = ["MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"]
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def gui_command(*args: str) -> str:
    """Command line that launches the desktop app (frozen exe or source checkout)."""
    if getattr(sys, "frozen", False):
        exe = sys.executable
        if os.path.basename(exe).lower() == "malify-cli.exe":  # called from the CLI build
            exe = os.path.join(os.path.dirname(exe), "Malify.exe")
        parts = [f'"{exe}"']
    else:
        pyw = sys.executable
        if IS_WINDOWS and pyw.lower().endswith("python.exe"):
            cand = pyw[:-10] + "pythonw.exe"
            pyw = cand if os.path.exists(cand) else pyw
        parts = [f'"{pyw}"', "-m", "malify.gui"]
    return " ".join(parts + list(args))


def _schtasks(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["schtasks", *args], capture_output=True, text=True, creationflags=_NO_WINDOW)


def set_scheduled_scan(kind: str, enabled: bool, time_hhmm: str = "13:00", day: str = "SUN") -> str:
    """Create/replace or delete a scheduled scan. Returns a short status message."""
    if not IS_WINDOWS:
        return "Scheduled scans are only available on Windows (use cron on Linux: `malify scan`)."
    name = TASKS[kind]
    if not enabled:
        _schtasks("/Delete", "/TN", name, "/F")
        return f"{kind.title()} scan schedule removed"
    args = ["/Create", "/F", "/TN", name, "/TR", gui_command("--scheduled", kind), "/ST", time_hhmm]
    if kind == "quick":
        args += ["/SC", "DAILY"]
    else:
        args += ["/SC", "WEEKLY", "/D", day if day in DAYS else "SUN"]
    r = _schtasks(*args)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or f"schtasks failed ({r.returncode})")
    when = f"daily at {time_hhmm}" if kind == "quick" else f"every {day.title()} at {time_hhmm}"
    return f"{kind.title()} scan scheduled {when}"


def scheduled_scan_exists(kind: str) -> bool:
    return IS_WINDOWS and _schtasks("/Query", "/TN", TASKS[kind]).returncode == 0


def set_start_with_windows(enabled: bool) -> None:
    if not IS_WINDOWS:
        return
    import winreg  # type: ignore

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        if enabled:
            winreg.SetValueEx(k, "Malify", 0, winreg.REG_SZ, gui_command("--minimized"))
        else:
            try:
                winreg.DeleteValue(k, "Malify")
            except FileNotFoundError:
                pass


def start_with_windows() -> bool:
    if not IS_WINDOWS:
        return False
    import winreg  # type: ignore

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
            winreg.QueryValueEx(k, "Malify")
            return True
    except OSError:
        return False
