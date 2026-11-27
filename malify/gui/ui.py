"""Shared widget helpers."""

from __future__ import annotations

import os
import subprocess
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFrame, QLabel, QVBoxLayout, QWidget

from malify.config import IS_WINDOWS


def card() -> tuple[QFrame, QVBoxLayout]:
    f = QFrame()
    f.setObjectName("Card")
    lay = QVBoxLayout(f)
    lay.setContentsMargins(20, 18, 20, 18)
    lay.setSpacing(8)
    return f, lay


def label(text: str = "", name: str | None = None, wrap: bool = False) -> QLabel:
    lb = QLabel(text)
    if name:
        lb.setObjectName(name)
    lb.setWordWrap(wrap)
    return lb


def page() -> tuple[QWidget, QVBoxLayout]:
    w = QWidget()
    w.setObjectName("Page")
    lay = QVBoxLayout(w)
    lay.setContentsMargins(32, 28, 32, 28)
    lay.setSpacing(16)
    return w, lay


def fmt_time(ts: float | None) -> str:
    if not ts:
        return "Never"
    d = datetime.fromtimestamp(ts)
    delta = time.time() - ts
    if delta < 60:
        return "Just now"
    if delta < 3600:
        return f"{int(delta // 60)} min ago"
    if d.date() == datetime.now().date():
        return f"Today {d:%H:%M}"
    return f"{d:%d %b %Y %H:%M}"


def open_in_folder(path: str) -> None:
    if IS_WINDOWS and os.path.exists(path):
        subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
    else:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(Path(path).parent)))




class _MainThreadInvoker(QObject):
    """Runs callables on the thread this object lives in (the GUI thread).

    Qt runs a lambda/closure connected to a worker's signal on the WORKER thread, and
    touching widgets from there crashes the app. Bound methods of main-thread QObjects
    are queued correctly, so we funnel every callback through this object's slot."""
    call = Signal(object, object)

    def __init__(self):
        super().__init__()
        self.call.connect(self._run)

    @Slot(object, object)
    def _run(self, fn, args) -> None:
        fn(*args)


_INVOKER: _MainThreadInvoker | None = None


def init_main_thread_invoker() -> None:
    """Call once from the GUI thread after QApplication exists."""
    global _INVOKER
    if _INVOKER is None:
        _INVOKER = _MainThreadInvoker()


def on_main(fn):
    """Wrap ``fn`` so that, whichever thread calls the wrapper, ``fn`` runs on the GUI thread."""
    if fn is None:
        return None

    def wrapper(*args):
        _INVOKER.call.emit(fn, args)
    return wrapper
