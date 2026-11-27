"""Crash and error reporting.

* Native crashes (Qt / C extensions) are caught with faulthandler -> logs/fatal.log
* Unhandled Python exceptions (main thread, worker threads, Qt slots) -> logs/crash-*.txt
* Qt warnings and criticals -> logs/malify.log
* On the next start the app offers to show / copy / report the crash.
"""

from __future__ import annotations

import faulthandler
import logging
import logging.handlers
import os
import platform
import sys
import threading
import traceback
from datetime import datetime
from pathlib import Path

from malify import __version__

log = logging.getLogger("malify")
_fatal_fh = None
_on_error = None          # GUI callback for non-fatal exceptions


def logs_dir(data_dir: Path) -> Path:
    d = Path(data_dir) / "logs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def environment() -> str:
    return (f"Malify {__version__}\nPython {sys.version.split()[0]} ({'frozen' if getattr(sys, 'frozen', False) else 'source'})\n"
            f"OS {platform.platform()}\nMachine {platform.machine()}\n")


def install(data_dir: Path, on_error=None) -> None:
    """Install all hooks. Call as early as possible."""
    global _fatal_fh, _on_error
    _on_error = on_error
    d = logs_dir(data_dir)

    # Windowed (no console) builds have no stdout/stderr; give them somewhere to write.
    if sys.stdout is None or sys.stderr is None:
        stream = open(d / "console.log", "a", encoding="utf-8", buffering=1)  # noqa: SIM115
        sys.stdout = sys.stdout or stream
        sys.stderr = sys.stderr or stream

    handler = logging.handlers.RotatingFileHandler(d / "malify.log", maxBytes=1_000_000, backupCount=3,
                                                   encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s [%(threadName)s] %(message)s"))
    root = logging.getLogger()
    if not any(isinstance(h, logging.handlers.RotatingFileHandler) for h in root.handlers):
        root.addHandler(handler)
    root.setLevel(logging.INFO)
    log.info("---- start %s", environment().replace("\n", " | "))

    # Native crashes: faulthandler writes the Python stack of every thread on a segfault / abort.
    _fatal_fh = open(d / "fatal.log", "a", encoding="utf-8", buffering=1)  # noqa: SIM115
    _fatal_fh.write(f"\n=== session started {datetime.now().isoformat(timespec='seconds')} pid {os.getpid()} ===\n")
    faulthandler.enable(file=_fatal_fh, all_threads=True)

    sys.excepthook = _excepthook
    threading.excepthook = lambda a: _excepthook(a.exc_type, a.exc_value, a.exc_traceback, a.thread)
    _install_qt_handler()


def mark_clean_exit(data_dir: Path) -> None:
    if _fatal_fh:
        _fatal_fh.write("=== clean exit ===\n")
        _fatal_fh.flush()
    log.info("---- clean exit")


def _install_qt_handler() -> None:
    try:
        from PySide6.QtCore import QtMsgType, qInstallMessageHandler
    except ImportError:
        return

    def handler(mode, _ctx, msg):
        if "propagateSizeHints" in msg:
            return
        level = {QtMsgType.QtWarningMsg: logging.WARNING, QtMsgType.QtCriticalMsg: logging.ERROR,
                 QtMsgType.QtFatalMsg: logging.CRITICAL}.get(mode, logging.DEBUG)
        log.log(level, "Qt: %s", msg)
    qInstallMessageHandler(handler)


def write_report(exc_type, exc, tb, thread=None, data_dir: Path | None = None) -> Path | None:
    from malify.config import default_data_dir

    text = "".join(traceback.format_exception(exc_type, exc, tb))
    where = f"thread {thread.name}" if thread else "main thread"
    body = (f"Malify crash report {datetime.now().isoformat(timespec='seconds')}\n{environment()}"
            f"Where: {where}\n\n{text}")
    try:
        p = logs_dir(data_dir or default_data_dir()) / f"crash-{datetime.now():%Y%m%d-%H%M%S}.txt"
        p.write_text(body, encoding="utf-8")
        return p
    except OSError:
        return None


def _excepthook(exc_type, exc, tb, thread=None) -> None:
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc, tb)
        return
    log.error("Unhandled exception", exc_info=(exc_type, exc, tb))
    path = write_report(exc_type, exc, tb, thread)
    if _on_error:
        try:
            _on_error(exc_type, exc, path)
        except Exception:
            pass


def previous_crash(data_dir: Path) -> str | None:
    """Text of a crash from the previous session(s) that the user hasn't seen yet."""
    d = logs_dir(data_dir)
    seen_file = d / ".seen"
    seen = seen_file.read_text().splitlines() if seen_file.exists() else []
    reports = []
    for p in sorted(d.glob("crash-*.txt")):
        if p.name not in seen:
            reports.append(p)
    fatal = d / "fatal.log"
    native = ""
    if fatal.exists():
        sessions = fatal.read_text(encoding="utf-8", errors="replace").split("=== session started")
        # the last element is THIS session; look at the one before it
        if len(sessions) >= 3:
            prev = sessions[-2]
            if "clean exit" not in prev and ("Fatal Python error" in prev or "Windows fatal exception" in prev
                                              or "Current thread" in prev):
                marker = "session" + prev.split("\n", 1)[0]
                if marker not in seen:
                    native = "Native crash (Qt / C extension):\n" + prev[-6000:]
                    reports.append(None)
                    seen.append(marker)
    if not reports:
        return None
    texts = [native] if native else []
    for p in reports:
        if p is not None:
            texts.append(p.read_text(encoding="utf-8", errors="replace"))
            seen.append(p.name)
    seen_file.write_text("\n".join(seen[-200:]))
    return ("\n\n" + "-" * 60 + "\n\n").join(texts)[-12000:]


def github_issue_url(report: str) -> str:
    from urllib.parse import quote

    title = f"Crash in Malify {__version__}"
    body = ("**What were you doing when it crashed?**\n\n\n**Crash report**\n```\n"
            + report[-5000:] + "\n```\n")
    return f"https://github.com/Marvvv26/Malify/issues/new?title={quote(title)}&body={quote(body)}"
