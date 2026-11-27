"""Malify main window."""

from __future__ import annotations

import html
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QThread, QTimer, QUrl
from PySide6.QtGui import QAction, QDesktopServices, QIcon
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from malify import __version__
from malify.config import IS_WINDOWS, Config, save_config
from malify.findings import SEVERITY_ORDER, Finding, finding_from_dict
from malify.fixes import FixPlan, plan_for, winget_available
from malify.gui import theme as th
from malify.gui.workers import FixWorker, ScanOptions, ScanSummary, ScanWorker, UpdateWorker, WatchWorker

ASSETS = Path(__file__).resolve().parent / "assets"
CATEGORY_LABEL = {"malware": "Malware", "heuristic": "Suspicious file", "persistence": "Startup item",
                  "vulnerability": "Vulnerable app"}


def app_icon() -> QIcon:
    return QIcon(str(ASSETS / ("malify.ico" if IS_WINDOWS else "malify.png")))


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


class MainWindow(QMainWindow):
    def __init__(self, cfg: Config, app: QApplication, start_minimized: bool = False):
        super().__init__()
        self.cfg = cfg
        self.app = app
        self.findings: list[Finding] = []
        self.summary: dict = {}
        self._threads: list[tuple[QThread, object]] = []
        self.scan_worker: ScanWorker | None = None
        self.watch_worker: WatchWorker | None = None
        self._tray_hint_shown = False
        self._quitting = False

        self.setWindowTitle("Malify")
        self.setWindowIcon(app_icon())
        self.resize(1180, 780)
        self.setMinimumSize(980, 640)

        root = QWidget()
        h = QHBoxLayout(root)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        h.addWidget(self._build_sidebar())
        self.stack = QStackedWidget()
        h.addWidget(self.stack, 1)
        self.setCentralWidget(root)

        self.pages = {}
        for key, builder in (("dashboard", self._build_dashboard), ("scan", self._build_scan),
                             ("results", self._build_results), ("quarantine", self._build_quarantine),
                             ("settings", self._build_settings)):
            self.pages[key] = builder()
            self.stack.addWidget(self.pages[key])

        self._build_tray()
        self.apply_theme()
        self._load_last_scan()
        self.navigate("dashboard")
        self.refresh_dashboard()

        hints = app.styleHints()
        if hasattr(hints, "colorSchemeChanged"):
            hints.colorSchemeChanged.connect(lambda *_: self.apply_theme())

        if self.cfg.realtime_protection:
            self.start_realtime()
        if self.cfg.auto_update:
            QTimer.singleShot(1500, lambda: self.update_definitions(silent=True))
        self._clock = QTimer(self)
        self._clock.timeout.connect(self._tick)
        self._clock.start(1000)
        if start_minimized and self.tray:
            self.hide()

    # ------------------------------------------------------------- plumbing
    def run_worker(self, worker, on_finished=None) -> QThread:
        thread = QThread(self)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        if hasattr(worker, "finished"):
            worker.finished.connect(thread.quit)
            if on_finished:
                worker.finished.connect(on_finished)
        thread.finished.connect(lambda: self._threads.remove((thread, worker))
                                if (thread, worker) in self._threads else None)
        self._threads.append((thread, worker))
        thread.start()
        return thread

    def apply_theme(self) -> None:
        self.t = th.resolve(self.cfg.theme)
        self.app.setStyle("Fusion")
        self.app.setPalette(th.palette(self.t))
        self.app.setStyleSheet(th.stylesheet(self.t))
        if hasattr(self, "table"):
            self.populate_results()
            self.refresh_dashboard()

    def navigate(self, key: str) -> None:
        self.stack.setCurrentWidget(self.pages[key])
        for k, b in self.nav.items():
            b.setChecked(k == key)
        if key == "quarantine":
            self.refresh_quarantine()
        if key == "dashboard":
            self.refresh_dashboard()

    # -------------------------------------------------------------- sidebar
    def _build_sidebar(self) -> QWidget:
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(220)
        v = QVBoxLayout(side)
        v.setContentsMargins(14, 20, 14, 16)
        v.setSpacing(4)
        brand = QHBoxLayout()
        icon = QLabel()
        icon.setPixmap(QIcon(str(ASSETS / "malify.png")).pixmap(QSize(34, 34)))
        brand.addWidget(icon)
        brand.addWidget(label("Malify", "Brand"))
        brand.addStretch()
        v.addLayout(brand)
        v.addSpacing(18)
        self.nav: dict[str, QPushButton] = {}
        for key, text in (("dashboard", "  Dashboard"), ("scan", "  Scan"), ("results", "  Results"),
                          ("quarantine", "  Quarantine"), ("settings", "  Settings")):
            b = QPushButton(text)
            b.setObjectName("Nav")
            b.setCheckable(True)
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self.navigate(k))
            self.nav[key] = b
            v.addWidget(b)
        v.addStretch()
        v.addWidget(label(f"Version {__version__}", "Muted"))
        return side

    # ------------------------------------------------------------ dashboard
    def _build_dashboard(self) -> QWidget:
        w, lay = page()
        lay.addWidget(label("Dashboard", "H1"))

        status, sl = card()
        row = QHBoxLayout()
        self.status_icon = QLabel()
        self.status_icon.setFixedSize(84, 84)
        self.status_icon.setAlignment(Qt.AlignCenter)
        row.addWidget(self.status_icon)
        txt = QVBoxLayout()
        self.status_title = label("", "Big")
        self.status_sub = label("", "Muted", wrap=True)
        txt.addWidget(self.status_title)
        txt.addWidget(self.status_sub)
        self.status_action = QPushButton("Review results")
        self.status_action.clicked.connect(lambda: self.navigate("results"))
        txt.addWidget(self.status_action, 0, Qt.AlignLeft)
        row.addSpacing(10)
        row.addLayout(txt, 1)
        self.hero = QPushButton("Scan now")
        self.hero.setObjectName("Hero")
        self.hero.setCursor(Qt.PointingHandCursor)
        self.hero.clicked.connect(lambda: self.start_scan(ScanOptions("quick")))
        row.addWidget(self.hero, 0, Qt.AlignVCenter)
        sl.addLayout(row)
        lay.addWidget(status)

        grid = QGridLayout()
        grid.setSpacing(16)
        c1, l1 = card()
        l1.addWidget(label("Detection definitions", "H2"))
        self.defs_label = label("", "Muted", wrap=True)
        l1.addWidget(self.defs_label)
        l1.addStretch()
        self.update_btn = QPushButton("Update now")
        self.update_btn.clicked.connect(lambda: self.update_definitions(silent=False))
        l1.addWidget(self.update_btn, 0, Qt.AlignLeft)

        c2, l2 = card()
        l2.addWidget(label("Last scan", "H2"))
        self.last_scan_label = label("", "Muted", wrap=True)
        l2.addWidget(self.last_scan_label)
        l2.addStretch()
        b = QPushButton("Full scan")
        b.clicked.connect(lambda: self.start_scan(ScanOptions("full")))
        l2.addWidget(b, 0, Qt.AlignLeft)

        c3, l3 = card()
        l3.addWidget(label("Real-time protection", "H2"))
        self.rt_label = label("", "Muted", wrap=True)
        l3.addWidget(self.rt_label)
        l3.addStretch()
        self.rt_btn = QPushButton()
        self.rt_btn.clicked.connect(self.toggle_realtime)
        l3.addWidget(self.rt_btn, 0, Qt.AlignLeft)
        for i, c in enumerate((c1, c2, c3)):
            c.setMinimumHeight(150)
            grid.addWidget(c, 0, i)
        lay.addLayout(grid)
        lay.addStretch()
        return w

    def _status_badge(self, glyph: str, colour: str) -> None:
        self.status_icon.setText(glyph)
        self.status_icon.setStyleSheet(
            f"background:{colour}; color:white; border-radius:42px; font-size:34pt; font-weight:700;")

    def refresh_dashboard(self) -> None:
        if not hasattr(self, "status_title"):
            return
        from malify.updater import local_manifest

        m = local_manifest(self.cfg) or {}
        stats = m.get("stats", {})
        if m:
            built = m.get("generated", "")[:16].replace("T", " ")
            self.defs_label.setText(f"Version {m.get('version')}\nBuilt {built} UTC\n"
                                    f"{stats.get('hashes', 0):,} malware hashes · "
                                    f"{stats.get('kev', 0):,} exploited CVEs")
        else:
            self.defs_label.setText("Not installed yet.\nClick Update now to download them.")

        open_threats = [f for f in self.findings if f.rank >= 3 and not f.details.get("resolved")]
        last = self.summary.get("finished")
        if last:
            self.last_scan_label.setText(
                f"{fmt_time(last)} · {self.summary.get('kind', 'quick').title()} scan"
                + (" (cancelled)" if self.summary.get("cancelled") else "")
                + f"\n{self.summary.get('files_scanned', 0):,} files, {self.summary.get('apps_checked', 0)} apps"
                + f"\n{len(self.findings)} findings")
        else:
            self.last_scan_label.setText("You haven't scanned yet.")

        rt = self.watch_worker is not None
        self.rt_label.setText(("On - watching " + ", ".join(Path(p).name for p in self.cfg.watch_paths))
                              if rt else "Off. New downloads aren't checked automatically.")
        self.rt_btn.setText("Turn off" if rt else "Turn on")
        self.rt_btn.setObjectName("" if rt else "Primary")
        self.rt_btn.style().unpolish(self.rt_btn)
        self.rt_btn.style().polish(self.rt_btn)

        scanning = self.scan_worker is not None
        self.hero.setEnabled(not scanning)
        self.hero.setText("Scanning…" if scanning else "Scan now")
        self.status_action.setVisible(bool(open_threats))
        if not m:
            self._status_badge("!", self.t.warn)
            self.status_title.setText("Definitions needed")
            self.status_sub.setText("Malify needs its malware definitions before it can protect you.")
        elif open_threats:
            n = len(open_threats)
            self._status_badge("!", self.t.danger)
            self.status_title.setText(f"{n} issue{'s' if n != 1 else ''} need{'' if n != 1 else 's'} attention")
            self.status_sub.setText("Review the results to quarantine threats and update vulnerable apps.")
        elif not last or time.time() - last > 7 * 86400:
            self._status_badge("!", self.t.warn)
            self.status_title.setText("Scan recommended")
            self.status_sub.setText("It's been more than a week since your last scan." if last
                                    else "Run your first scan to check this PC.")
        else:
            self._status_badge("✓", self.t.ok)
            self.status_title.setText("You're protected")
            self.status_sub.setText("No high-risk issues found in your last scan.")

    # ----------------------------------------------------------------- scan
    def _build_scan(self) -> QWidget:
        w, lay = page()
        lay.addWidget(label("Scan", "H1"))

        opts, ol = card()
        ol.addWidget(label("Scan type", "H2"))
        self.scan_group = QButtonGroup(self)
        for i, (key, title, desc) in enumerate((
                ("quick", "Quick scan", "Downloads, Desktop, Documents, Temp, AppData and startup locations"),
                ("full", "Full scan", "Every file on every local drive. This can take a while."),
                ("custom", "Custom scan", "Choose a file or folder"))):
            rb = QRadioButton(f"{title}  —  {desc}")
            rb.setProperty("kind", key)
            rb.setChecked(i == 0)
            self.scan_group.addButton(rb, i)
            ol.addWidget(rb)
        crow = QHBoxLayout()
        self.custom_path = QLineEdit()
        self.custom_path.setPlaceholderText("Folder or file to scan")
        browse = QPushButton("Browse…")
        browse.clicked.connect(self._browse_custom)
        crow.addWidget(self.custom_path, 1)
        crow.addWidget(browse)
        ol.addLayout(crow)
        ol.addSpacing(6)
        ol.addWidget(label("Check for", "H2"))
        checks = QHBoxLayout()
        self.chk_malware = QCheckBox("Malware files")
        self.chk_persist = QCheckBox("Startup items")
        self.chk_vuln = QCheckBox("Vulnerable software")
        for c in (self.chk_malware, self.chk_persist, self.chk_vuln):
            c.setChecked(True)
            checks.addWidget(c)
        checks.addStretch()
        ol.addLayout(checks)
        brow = QHBoxLayout()
        self.start_btn = QPushButton("Start scan")
        self.start_btn.setObjectName("Primary")
        self.start_btn.clicked.connect(self._start_from_page)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self.cancel_scan)
        brow.addWidget(self.start_btn)
        brow.addWidget(self.cancel_btn)
        brow.addStretch()
        ol.addLayout(brow)
        lay.addWidget(opts)

        prog, pl = card()
        self.phase_label = label("Ready to scan", "H2")
        pl.addWidget(self.phase_label)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        pl.addWidget(self.bar)
        self.current_label = label("", "Muted")
        self.current_label.setMinimumWidth(100)
        pl.addWidget(self.current_label)
        stats = QHBoxLayout()
        self.stat_files = label("0", "Big")
        self.stat_threats = label("0", "Big")
        self.stat_time = label("0:00", "Big")
        for value, caption in ((self.stat_files, "Files scanned"), (self.stat_threats, "Findings"),
                               (self.stat_time, "Elapsed")):
            col = QVBoxLayout()
            col.addWidget(value)
            col.addWidget(label(caption, "Muted"))
            stats.addLayout(col)
            stats.addSpacing(40)
        stats.addStretch()
        pl.addLayout(stats)
        lay.addWidget(prog)
        lay.addStretch()
        return w

    def _browse_custom(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "Choose a folder to scan", str(Path.home()))
        if path:
            self.custom_path.setText(path)
            self.scan_group.button(2).setChecked(True)

    def _start_from_page(self) -> None:
        kind = self.scan_group.checkedButton().property("kind")
        paths = []
        if kind == "custom":
            p = self.custom_path.text().strip().strip('"')
            if not p or not os.path.exists(p):
                QMessageBox.warning(self, "Malify", "Choose a folder or file that exists.")
                return
            paths = [p]
        opts = ScanOptions(kind, paths, self.chk_malware.isChecked(), self.chk_persist.isChecked(),
                           self.chk_vuln.isChecked())
        if not (opts.malware or opts.persistence or opts.vulnerabilities):
            QMessageBox.warning(self, "Malify", "Tick at least one thing to check.")
            return
        self.start_scan(opts)

    def start_scan(self, opts: ScanOptions) -> None:
        if self.scan_worker is not None:
            self.navigate("scan")
            return
        self.navigate("scan")
        self.findings = []
        self.populate_results()
        self.scan_started = time.monotonic()
        self.stat_files.setText("0")
        self.stat_threats.setText("0")
        self.start_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.phase_label.setText("Starting…")
        w = ScanWorker(self.cfg, opts)
        w.phase.connect(self.phase_label.setText)
        w.progress.connect(self._on_progress)
        w.current.connect(self._on_current)
        w.stats.connect(lambda files, n: (self.stat_files.setText(f"{files:,}"),
                                          self.stat_threats.setText(str(n))))
        w.finding.connect(self._on_finding)
        self.scan_worker = w
        self.run_worker(w, self._on_scan_finished)
        self.refresh_dashboard()

    def cancel_scan(self) -> None:
        if self.scan_worker:
            self.scan_worker.stop()
            self.phase_label.setText("Cancelling…")
            self.cancel_btn.setEnabled(False)

    def _on_progress(self, done: int, total: int) -> None:
        if total <= 0:
            self.bar.setRange(0, 0)  # indeterminate
        else:
            self.bar.setRange(0, 1000)
            self.bar.setValue(int(1000 * done / total))

    def _on_current(self, text: str) -> None:
        fm = self.current_label.fontMetrics()
        self.current_label.setText(fm.elidedText(text, Qt.ElideMiddle, max(200, self.current_label.width())))

    def _on_finding(self, f: Finding) -> None:
        self.findings.append(f)
        self.stat_threats.setText(str(len(self.findings)))

    def _tick(self) -> None:
        if self.scan_worker is not None:
            s = int(time.monotonic() - self.scan_started)
            self.stat_time.setText(f"{s // 60}:{s % 60:02d}")

    def _on_scan_finished(self, s: ScanSummary) -> None:
        self.scan_worker = None
        self.start_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.bar.setRange(0, 1000)
        self.bar.setValue(1000)
        self.current_label.setText("")
        self.findings = sorted(s.findings, key=lambda f: -f.rank)
        self.summary = {"kind": s.kind, "started": s.started, "finished": s.finished,
                        "files_scanned": s.files_scanned, "apps_checked": s.apps_checked,
                        "cancelled": s.cancelled, "errors": s.errors}
        self._save_last_scan()
        important = sum(1 for f in self.findings if f.rank >= 2)
        self.phase_label.setText(("Scan cancelled" if s.cancelled else "Scan complete")
                                 + f" - {important} important finding{'s' if important != 1 else ''}")
        self.populate_results()
        self.refresh_dashboard()
        if s.errors:
            QMessageBox.warning(self, "Malify", "Some checks didn't complete:\n\n" + "\n".join(s.errors[:6]))
        threats = [f for f in self.findings if f.rank >= 3]
        if self.tray and not self.isVisible() and threats:
            self.tray.showMessage("Malify", f"Scan found {len(threats)} high-risk issue(s).",
                                  QSystemTrayIcon.Warning, 8000)
        if self.findings:
            self.navigate("results")

    # -------------------------------------------------------------- results
    def _build_results(self) -> QWidget:
        w, lay = page()
        head = QHBoxLayout()
        head.addWidget(label("Results", "H1"))
        head.addStretch()
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["Important only", "Everything"])
        self.filter_combo.setCurrentIndex(1 if self.cfg.show_low_severity else 0)
        self.filter_combo.currentIndexChanged.connect(lambda *_: self.populate_results())
        self.type_combo = QComboBox()
        self.type_combo.addItems(["All types", "Malware", "Suspicious files", "Startup items", "Vulnerable apps"])
        self.type_combo.currentIndexChanged.connect(lambda *_: self.populate_results())
        export = QPushButton("Export report")
        export.clicked.connect(self.export_report)
        for x in (self.filter_combo, self.type_combo, export):
            head.addWidget(x)
        lay.addLayout(head)
        self.results_summary = label("", "Muted")
        lay.addWidget(self.results_summary)

        split = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Severity", "Type", "Detection", "Item"])
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(False)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.Interactive)
        hh.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.setColumnWidth(2, 300)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.itemSelectionChanged.connect(self.show_detail)
        split.addWidget(self.table)

        detail = QFrame()
        detail.setObjectName("Card")
        dl = QVBoxLayout(detail)
        dl.setContentsMargins(18, 14, 18, 14)
        self.detail_text = QTextBrowser()
        self.detail_text.setOpenExternalLinks(True)
        self.detail_text.setFrameShape(QFrame.NoFrame)
        self.detail_text.setStyleSheet("border:none; background:transparent;")
        dl.addWidget(self.detail_text, 1)
        self.action_row = QHBoxLayout()
        dl.addLayout(self.action_row)
        split.addWidget(detail)
        split.setSizes([360, 340])
        split.setChildrenCollapsible(False)
        lay.addWidget(split, 1)
        return w

    def visible_findings(self) -> list[Finding]:
        min_rank = 0 if self.filter_combo.currentIndex() == 1 else 2
        cat = {1: {"malware"}, 2: {"heuristic"}, 3: {"persistence"}, 4: {"vulnerability"}}.get(
            self.type_combo.currentIndex())
        return [f for f in self.findings
                if f.rank >= min_rank and (cat is None or f.category in cat) and not f.details.get("hidden")]

    def populate_results(self) -> None:
        rows = self.visible_findings()
        self.table.setRowCount(0)
        self.table.setRowCount(len(rows))
        for r, f in enumerate(rows):
            sev = QTableWidgetItem(f"  {f.severity.upper()}  ")
            bg, fg = th.SEVERITY_COLOURS.get(f.severity, ("#888", "#fff"))
            from PySide6.QtGui import QBrush, QColor
            sev.setBackground(QBrush(QColor(bg)))
            sev.setForeground(QBrush(QColor(fg)))
            sev.setTextAlignment(Qt.AlignCenter)
            sev.setData(Qt.UserRole, f.id)
            kind = CATEGORY_LABEL.get(f.category, f.category)
            status = f.details.get("action") or ("Resolved" if f.details.get("resolved") else "")
            items = [sev, QTableWidgetItem(kind),
                     QTableWidgetItem(f.detection + (f"  ·  {status}" if status else "")),
                     QTableWidgetItem(f.target)]
            items[3].setToolTip(f.target)
            for c, it in enumerate(items):
                self.table.setItem(r, c, it)
        total = len(self.findings)
        hidden = total - len(rows)
        by = {}
        for f in self.findings:
            by[f.severity] = by.get(f.severity, 0) + 1
        parts = [f"{by[s]} {s}" for s in ("critical", "high", "medium", "low", "informational") if by.get(s)]
        txt = (", ".join(parts) if parts else "No findings") + (
            f"  ·  {hidden} hidden by filter" if hidden else "")
        if self.summary.get("finished"):
            txt = f"Last scan {fmt_time(self.summary['finished'])}  ·  " + txt
        self.results_summary.setText(txt)
        if rows:
            self.table.selectRow(0)
        else:
            self.detail_text.setHtml(f"<p style='color:{self.t.text_muted}'>"
                                     + ("Nothing to show. Run a scan from the Scan page."
                                        if not self.findings else "No findings match this filter.") + "</p>")
            self._set_actions([])

    def selected_finding(self) -> Finding | None:
        r = self.table.currentRow()
        if r < 0 or not self.table.item(r, 0):
            return None
        fid = self.table.item(r, 0).data(Qt.UserRole)
        return next((f for f in self.findings if f.id == fid), None)

    def _set_actions(self, buttons: list[QPushButton]) -> None:
        while self.action_row.count():
            item = self.action_row.takeAt(0)
            w = item.widget()
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        for b in buttons:
            self.action_row.addWidget(b)
        self.action_row.addStretch()

    def _btn(self, text: str, fn, primary: bool = False, danger: bool = False) -> QPushButton:
        b = QPushButton(text)
        if primary:
            b.setObjectName("Primary")
        if danger:
            b.setObjectName("Danger")
        b.clicked.connect(fn)
        return b

    def show_detail(self) -> None:
        f = self.selected_finding()
        if not f:
            return
        plan = plan_for(f)
        e = html.escape
        t = self.t
        parts = [f"<h3 style='margin:0'>{e(f.title)}</h3>",
                 f"<p style='color:{t.text_muted};margin-top:4px'>{e(CATEGORY_LABEL.get(f.category, f.category))}"
                 f" · {e(f.detection)}</p>",
                 f"<p><b>What to do:</b> {e(plan.summary)}</p>"]
        if plan.steps:
            parts.append("<ul>" + "".join(f"<li><code>{e(s)}</code></li>" if s.startswith(("winget", "pip", "sudo"))
                                          else f"<li>{e(s)}</li>" for s in plan.steps) + "</ul>")
        d = f.details
        info = [("Location", f.target)]
        if f.sha256:
            info.append(("SHA256", f.sha256))
        if d.get("command"):
            info.append(("Command", d["command"]))
        if d.get("reasons"):
            info.append(("Why", "; ".join(d["reasons"])))
        if f.category in ("malware", "heuristic"):
            info.append(("Detections", "; ".join(f"{h.get('engine')}: {h.get('rule')}" for h in d.get("hits", []))))
        if f.category == "vulnerability":
            info.append(("Installed", f"{d.get('software')} {d.get('version')}"))
            if d.get("fixed_in"):
                info.append(("Fixed in", ", ".join(d["fixed_in"])))
            kev = d.get("kev") or []
            if kev:
                info.append(("Exploited in the wild",
                             "; ".join(f"{k['cve']} {k.get('name') or ''}" for k in kev)))
        parts.append("<table cellspacing='4'>" + "".join(
            f"<tr><td style='color:{t.text_muted};padding-right:12px' valign='top'>{e(k)}</td>"
            f"<td style='font-family:Consolas,monospace'>{e(str(v))}</td></tr>" for k, v in info) + "</table>")
        if f.category == "vulnerability":
            rows = "".join(
                f"<tr><td><a href='https://nvd.nist.gov/vuln/detail/{e((v.get('cves') or [v.get('id')])[0])}'>"
                f"{e((v.get('cves') or [v.get('id')])[0])}</a>{' 🔥' if v.get('kev') else ''}</td>"
                f"<td>{e(str(v.get('cvss') or ''))}</td><td>{e((v.get('summary') or '')[:140])}</td></tr>"
                for v in d.get("vulnerabilities", [])[:15])
            parts.append(f"<p><b>Vulnerabilities</b> ({d.get('vulnerability_count', 0)})</p>"
                         f"<table cellspacing='6'><tr><th align='left'>CVE</th><th align='left'>CVSS</th>"
                         f"<th align='left'>Summary</th></tr>{rows}</table>")
        self.detail_text.setHtml("".join(parts))

        btns = []
        if plan.winget_id or (f.category == "vulnerability" and plan.winget_name and IS_WINDOWS):
            if not plan.open_settings:
                btns.append(self._btn("Update with winget", lambda: self.run_fix(f, plan), primary=True))
        if plan.open_settings:
            btns.append(self._btn("Open Windows Update",
                                  lambda: QDesktopServices.openUrl(QUrl(plan.open_settings)), primary=True))
        is_file = f.category in ("malware", "heuristic") and os.path.isfile(f.target)
        if plan.can_quarantine and f.category in ("malware", "heuristic") and is_file:
            btns.append(self._btn("Quarantine", lambda: self.quarantine_finding(f), danger=f.rank >= 3))
        if f.category == "persistence" and d.get("executable") and os.path.isfile(d["executable"]):
            btns.append(self._btn("Open file location", lambda: open_in_folder(d["executable"])))
        if plan.virustotal:
            btns.append(self._btn("Check on VirusTotal", lambda: QDesktopServices.openUrl(QUrl(plan.virustotal))))
        if is_file:
            btns.append(self._btn("Open file location", lambda: open_in_folder(f.target)))
        if plan.url and plan.url != plan.virustotal:
            btns.append(self._btn("Download page", lambda: QDesktopServices.openUrl(QUrl(plan.url))))
        if plan.can_allow and f.sha256:
            btns.append(self._btn("Allow (not a threat)", lambda: self.allow_finding(f)))
        btns.append(self._btn("Hide", lambda: self.hide_finding(f)))
        self._set_actions(btns)

    def quarantine_finding(self, f: Finding) -> None:
        from malify.malware.quarantine import Quarantine

        if QMessageBox.question(self, "Quarantine file",
                                f"Move this file into quarantine?\n\n{f.target}\n\n"
                                "You can restore it later from the Quarantine page.") != QMessageBox.Yes:
            return
        try:
            qid = Quarantine(self.cfg.quarantine_dir).add(f.target, reason=f.detection)
        except OSError as exc:
            QMessageBox.warning(self, "Malify", f"Couldn't quarantine the file:\n{exc}\n\n"
                                "It may be in use, or need administrator rights.")
            return
        f.details["action"] = "Quarantined"
        f.details["quarantine_id"] = qid
        f.details["resolved"] = True
        self._save_last_scan()
        self.populate_results()
        self.refresh_dashboard()

    def allow_finding(self, f: Finding) -> None:
        if QMessageBox.question(self, "Allow file",
                                "Mark this file as safe? Malify won't flag this exact file (by its SHA256) "
                                "again.\n\nOnly do this if you've checked it, for example on VirusTotal.") \
                != QMessageBox.Yes:
            return
        self.cfg.allow_hashes = sorted(set(self.cfg.allow_hashes) | {f.sha256.lower()})
        save_config(self.cfg)
        for x in self.findings:
            if x.sha256 == f.sha256:
                x.details["hidden"] = True
                x.details["resolved"] = True
        self._save_last_scan()
        self.populate_results()
        self.refresh_dashboard()

    def hide_finding(self, f: Finding) -> None:
        f.details["hidden"] = True
        f.details["resolved"] = True
        self._save_last_scan()
        self.populate_results()
        self.refresh_dashboard()

    def run_fix(self, f: Finding, plan: FixPlan) -> None:
        if not winget_available():
            QMessageBox.information(self, "Malify",
                                    "winget isn't available on this PC. Use the Download page button instead.")
            return
        target = f"--id {plan.winget_id}" if plan.winget_id else f'--name "{plan.winget_name}"'
        if QMessageBox.question(
                self, "Update app",
                f"Update {f.details.get('software')} now?\n\nMalify will run:\n  winget upgrade {target}\n\n"
                "Close the app first if it's open. The installer may ask for administrator permission.") \
                != QMessageBox.Yes:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Updating {f.details.get('software')}")
        dlg.resize(640, 380)
        v = QVBoxLayout(dlg)
        status = label("Running winget…", "H2")
        v.addWidget(status)
        log = QPlainTextEdit()
        log.setReadOnly(True)
        v.addWidget(log, 1)
        close = QPushButton("Close")
        close.setEnabled(False)
        close.clicked.connect(dlg.accept)
        v.addWidget(close, 0, Qt.AlignRight)
        w = FixWorker(plan)
        w.output.connect(log.appendPlainText)

        def done(ok: bool, msg: str):
            status.setText(("✓ " if ok else "✗ ") + msg.splitlines()[0])
            if not ok:
                log.appendPlainText("\n" + msg)
            close.setEnabled(True)
            if ok:
                f.details["action"] = "Updated - rescan to confirm"
                f.details["resolved"] = True
                self._save_last_scan()
                self.populate_results()
                self.refresh_dashboard()
        self.run_worker(w, done)
        dlg.exec()

    def export_report(self) -> None:
        from malify.report import to_html

        default = str(Path.home() / "Desktop" / f"malify-report-{datetime.now():%Y%m%d-%H%M}.html")
        path, _ = QFileDialog.getSaveFileName(self, "Export report", default, "HTML (*.html)")
        if path:
            to_html([f for f in self.findings if not f.details.get("hidden")], path, {"scan": self.summary.get("kind")})
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _save_last_scan(self) -> None:
        p = self.cfg.data_dir / "last_scan.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"summary": self.summary, "findings": [f.to_dict() for f in self.findings]}),
                     encoding="utf-8")

    def _load_last_scan(self) -> None:
        p = self.cfg.data_dir / "last_scan.json"
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            self.summary = data.get("summary", {})
            self.findings = [finding_from_dict(d) for d in data.get("findings", [])]
        except (OSError, ValueError, TypeError):
            self.summary, self.findings = {}, []
        self.findings.sort(key=lambda f: -SEVERITY_ORDER.get(f.severity, 0))
        self.populate_results()

    # ----------------------------------------------------------- quarantine
    def _build_quarantine(self) -> QWidget:
        w, lay = page()
        lay.addWidget(label("Quarantine", "H1"))
        lay.addWidget(label("Quarantined files are encoded so they can't run. Restore them if they were safe.",
                            "Muted", wrap=True))
        self.q_table = QTableWidget(0, 4)
        self.q_table.setHorizontalHeaderLabels(["Date", "Detection", "Original location", "SHA256"])
        self.q_table.verticalHeader().setVisible(False)
        self.q_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.q_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.q_table.setShowGrid(False)
        self.q_table.setAlternatingRowColors(True)
        hh = self.q_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.Interactive)
        self.q_table.setColumnWidth(3, 200)
        lay.addWidget(self.q_table, 1)
        row = QHBoxLayout()
        row.addWidget(self._btn("Restore", self.q_restore))
        row.addWidget(self._btn("Delete permanently", self.q_delete, danger=True))
        row.addStretch()
        row.addWidget(self._btn("Delete all", self.q_purge))
        lay.addLayout(row)
        return w

    def refresh_quarantine(self) -> None:
        from malify.malware.quarantine import Quarantine

        items = Quarantine(self.cfg.quarantine_dir).list()
        self.q_table.setRowCount(len(items))
        for r, i in enumerate(items):
            vals = [i.get("quarantined_at", "")[:16].replace("T", " "), i.get("reason", ""),
                    i.get("original_path", ""), i.get("sha256", "")]
            for c, v in enumerate(vals):
                it = QTableWidgetItem(v)
                it.setToolTip(v)
                if c == 0:
                    it.setData(Qt.UserRole, i["id"])
                self.q_table.setItem(r, c, it)

    def _q_selected(self) -> str | None:
        r = self.q_table.currentRow()
        return self.q_table.item(r, 0).data(Qt.UserRole) if r >= 0 and self.q_table.item(r, 0) else None

    def q_restore(self) -> None:
        from malify.malware.quarantine import Quarantine

        qid = self._q_selected()
        if not qid:
            return
        if QMessageBox.question(self, "Restore", "Restore this file to its original location?\n\n"
                                "Tip: use Allow on the Results page too, so it isn't flagged again.") \
                != QMessageBox.Yes:
            return
        try:
            path = Quarantine(self.cfg.quarantine_dir).restore(qid)
            QMessageBox.information(self, "Malify", f"Restored to:\n{path}")
        except (OSError, FileExistsError) as exc:
            QMessageBox.warning(self, "Malify", str(exc))
        self.refresh_quarantine()

    def q_delete(self) -> None:
        from malify.malware.quarantine import Quarantine

        qid = self._q_selected()
        if qid and QMessageBox.question(self, "Delete", "Permanently delete this file? This can't be undone.") \
                == QMessageBox.Yes:
            Quarantine(self.cfg.quarantine_dir).delete(qid)
            self.refresh_quarantine()

    def q_purge(self) -> None:
        from malify.malware.quarantine import Quarantine

        if self.q_table.rowCount() and QMessageBox.question(
                self, "Delete all", f"Permanently delete all {self.q_table.rowCount()} quarantined files? "
                "This can't be undone.") == QMessageBox.Yes:
            Quarantine(self.cfg.quarantine_dir).purge()
            self.refresh_quarantine()

    # ------------------------------------------------------------- settings
    def _build_settings(self) -> QWidget:
        outer, olay = page()
        olay.addWidget(label("Settings", "H1"))
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("Page")
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(0, 0, 8, 0)
        lay.setSpacing(16)
        scroll.setWidget(inner)
        olay.addWidget(scroll, 1)

        c, cl = card()
        cl.addWidget(label("Appearance", "H2"))
        self.theme_combo = QComboBox()
        self.theme_combo.addItems(["Follow Windows", "Light", "Dark"])
        self.theme_combo.setCurrentIndex({"system": 0, "light": 1, "dark": 2}.get(self.cfg.theme, 0))
        cl.addWidget(self.theme_combo, 0, Qt.AlignLeft)
        lay.addWidget(c)

        c, cl = card()
        cl.addWidget(label("Protection", "H2"))
        self.set_auto_update = QCheckBox("Update detection definitions automatically when Malify starts")
        self.set_auto_update.setChecked(self.cfg.auto_update)
        self.set_realtime = QCheckBox("Real-time protection: scan new files in these folders as they appear")
        self.set_realtime.setChecked(self.cfg.realtime_protection)
        cl.addWidget(self.set_auto_update)
        cl.addWidget(self.set_realtime)
        self.watch_list = QListWidget()
        self.watch_list.addItems(self.cfg.watch_paths)
        self.watch_list.setMaximumHeight(110)
        cl.addWidget(self.watch_list)
        cl.addLayout(self._list_buttons(self.watch_list, folder=True))
        lay.addWidget(c)

        c, cl = card()
        cl.addWidget(label("Exclusions", "H2"))
        cl.addWidget(label("Files and folders Malify never scans.", "Muted"))
        self.excl_list = QListWidget()
        self.excl_list.addItems(self.cfg.exclude_paths)
        self.excl_list.setMaximumHeight(110)
        cl.addWidget(self.excl_list)
        cl.addLayout(self._list_buttons(self.excl_list, folder=True))
        self.allow_label = label("", "Muted")
        cl.addWidget(self.allow_label)
        clear_allow = QPushButton("Clear allowed files")
        clear_allow.clicked.connect(self._clear_allow)
        cl.addWidget(clear_allow, 0, Qt.AlignLeft)
        lay.addWidget(c)

        c, cl = card()
        cl.addWidget(label("Vulnerability scanning", "H2"))
        cl.addWidget(label("An NVD API key makes Windows app checks about 10x faster. The "
                           "MALIFY_NVD_API_KEY environment variable is used if set.", "Muted", wrap=True))
        self.nvd_key = QLineEdit(self.cfg.nvd_api_key)
        self.nvd_key.setEchoMode(QLineEdit.Password)
        self.nvd_key.setPlaceholderText("Using environment variable" if os.environ.get("MALIFY_NVD_API_KEY")
                                        else "Paste your NVD API key")
        cl.addWidget(self.nvd_key)
        lay.addWidget(c)

        c, cl = card()
        cl.addWidget(label("Advanced", "H2"))
        self.set_clam = QCheckBox("Also use ClamAV if it's installed")
        self.set_clam.setChecked(self.cfg.use_clamav)
        cl.addWidget(self.set_clam)
        r = QHBoxLayout()
        r.addWidget(QLabel("Skip files larger than"))
        self.max_size = QSpinBox()
        self.max_size.setRange(1, 4096)
        self.max_size.setSuffix(" MB")
        self.max_size.setValue(self.cfg.max_file_size_mb)
        r.addWidget(self.max_size)
        r.addStretch()
        cl.addLayout(r)
        open_data = QPushButton("Open data folder")
        open_data.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.cfg.data_dir))))
        cl.addWidget(open_data, 0, Qt.AlignLeft)
        lay.addWidget(c)
        lay.addStretch()

        save = QPushButton("Save settings")
        save.setObjectName("Primary")
        save.clicked.connect(self.save_settings)
        olay.addWidget(save, 0, Qt.AlignRight)
        self._update_allow_label()
        return outer

    def _list_buttons(self, lst: QListWidget, folder: bool) -> QHBoxLayout:
        row = QHBoxLayout()

        def add():
            p = QFileDialog.getExistingDirectory(self, "Choose folder", str(Path.home()))
            if p:
                lst.addItem(os.path.normpath(p))

        def remove():
            for it in lst.selectedItems():
                lst.takeItem(lst.row(it))
        row.addWidget(self._btn("Add folder…", add))
        row.addWidget(self._btn("Remove", remove))
        row.addStretch()
        return row

    def _update_allow_label(self) -> None:
        n = len(self.cfg.allow_hashes)
        self.allow_label.setText(f"{n} file{'s' if n != 1 else ''} marked as safe (allowed by SHA256).")

    def _clear_allow(self) -> None:
        if QMessageBox.question(self, "Clear", "Forget all files you've marked as safe?") == QMessageBox.Yes:
            self.cfg.allow_hashes = []
            save_config(self.cfg)
            self._update_allow_label()

    def save_settings(self) -> None:
        c = self.cfg
        c.theme = ["system", "light", "dark"][self.theme_combo.currentIndex()]
        c.auto_update = self.set_auto_update.isChecked()
        want_rt = self.set_realtime.isChecked()
        c.watch_paths = [self.watch_list.item(i).text() for i in range(self.watch_list.count())]
        c.exclude_paths = [self.excl_list.item(i).text() for i in range(self.excl_list.count())]
        c.nvd_api_key = self.nvd_key.text().strip()
        c.use_clamav = self.set_clam.isChecked()
        c.max_file_size_mb = self.max_size.value()
        rt_running = self.watch_worker is not None
        c.realtime_protection = want_rt
        save_config(c)
        if rt_running:
            self.stop_realtime()
        if want_rt:
            self.start_realtime()
        self.apply_theme()
        self.refresh_dashboard()
        self.statusBar().showMessage("Settings saved", 3000)

    # ------------------------------------------------------ definitions / RT
    def update_definitions(self, silent: bool) -> None:
        from malify.updater import local_manifest

        legacy = (self.cfg.definitions_dir / "yara").exists()  # plain-text rules from <= 0.2.0
        if silent and not legacy:
            m = local_manifest(self.cfg)
            if m and m.get("generated"):
                try:
                    built = datetime.fromisoformat(m["generated"]).timestamp()
                    if time.time() - built < 12 * 3600:
                        return
                except ValueError:
                    pass
        self.update_btn.setEnabled(False)
        self.update_btn.setText("Updating…")
        self.defs_label.setText("Downloading the latest definitions…")
        w = UpdateWorker(self.cfg, force=False)
        w.message.connect(lambda m: self.defs_label.setText(m.strip("[]*+= ")))

        def done(ok: bool, msg: str):
            self.update_btn.setEnabled(True)
            self.update_btn.setText("Update now")
            self.refresh_dashboard()
            if ok:
                self.statusBar().showMessage(msg, 5000)
                if self.watch_worker:  # reload engines in the watcher
                    self.stop_realtime()
                    self.start_realtime()
            elif not silent:
                QMessageBox.warning(self, "Update failed", msg)
            else:
                self.statusBar().showMessage(f"Definitions update failed: {msg}", 8000)
        self.run_worker(w, done)

    def start_realtime(self) -> None:
        if self.watch_worker:
            return
        existing = [p for p in self.cfg.watch_paths if os.path.isdir(p)]
        if not existing:
            self.statusBar().showMessage("Real-time protection: none of the watched folders exist", 6000)
            return
        w = WatchWorker(self.cfg)
        w.finding.connect(self._on_realtime_finding)
        w.failed.connect(lambda msg: (QMessageBox.warning(self, "Real-time protection", msg),
                                      self.stop_realtime()))
        self.watch_worker = w
        self.watch_thread = QThread(self)
        w.moveToThread(self.watch_thread)
        self.watch_thread.started.connect(w.run)
        self.watch_thread.start()
        if self.tray:
            self.rt_action.setChecked(True)
        self.refresh_dashboard()

    def stop_realtime(self) -> None:
        if not self.watch_worker:
            return
        self.watch_worker.stop()
        self.watch_thread.quit()
        self.watch_thread.wait(6000)
        self.watch_worker = None
        if self.tray:
            self.rt_action.setChecked(False)
        self.refresh_dashboard()

    def toggle_realtime(self) -> None:
        on = self.watch_worker is None
        self.cfg.realtime_protection = on
        save_config(self.cfg)
        self.set_realtime.setChecked(on)
        (self.start_realtime if on else self.stop_realtime)()

    def _on_realtime_finding(self, f: Finding) -> None:
        f.details.setdefault("action", "Detected by real-time protection")
        self.findings.insert(0, f)
        self._save_last_scan()
        self.populate_results()
        self.refresh_dashboard()
        if self.tray:
            act = f.details.get("action", "")
            self.tray.showMessage("Malify blocked a threat" if act == "quarantined" else "Malify detection",
                                  f"{f.detection}\n{Path(f.target).name}\n{act}",
                                  QSystemTrayIcon.Warning, 10000)

    # ----------------------------------------------------------------- tray
    def _build_tray(self) -> None:
        self.tray = None
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self.tray = QSystemTrayIcon(app_icon(), self)
        self.tray.setToolTip("Malify")
        menu = QMenu()
        menu.addAction("Open Malify", self.show_normal)
        menu.addAction("Quick scan", lambda: (self.show_normal(), self.start_scan(ScanOptions("quick"))))
        self.rt_action = QAction("Real-time protection", self, checkable=True)
        self.rt_action.setChecked(self.cfg.realtime_protection)
        self.rt_action.triggered.connect(lambda _: self.toggle_realtime())
        menu.addAction(self.rt_action)
        menu.addSeparator()
        menu.addAction("Quit", self.quit_app)
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(lambda reason: self.show_normal()
                                    if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick) else None)
        self.tray.show()

    def show_normal(self) -> None:
        self.show()
        self.setWindowState((self.windowState() & ~Qt.WindowMinimized) | Qt.WindowActive)
        self.raise_()
        self.activateWindow()

    def quit_app(self) -> None:
        self._quitting = True
        self.close()

    def closeEvent(self, event) -> None:  # noqa: N802 (Qt API)
        if not self._quitting and self.tray and (self.watch_worker or self.scan_worker):
            event.ignore()
            self.hide()
            if not self._tray_hint_shown:
                self.tray.showMessage("Malify is still running",
                                      "Real-time protection stays on in the background. "
                                      "Right-click the tray icon to quit.", QSystemTrayIcon.Information, 6000)
                self._tray_hint_shown = True
            return
        if self.scan_worker:
            self.scan_worker.stop()
        self.stop_realtime()
        for thread, _ in list(self._threads):
            thread.quit()
            thread.wait(3000)
        if self.tray:
            self.tray.hide()
        event.accept()
        QApplication.instance().quit()


def main(argv: list[str] | None = None) -> int:
    from malify.config import load_config

    argv = sys.argv if argv is None else argv
    if IS_WINDOWS:
        try:  # own taskbar icon/group instead of python.exe's
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Malify.Malify")
        except Exception:
            pass
    app = QApplication.instance() or QApplication(argv)
    app.setApplicationName("Malify")
    app.setApplicationDisplayName("Malify")
    app.setWindowIcon(app_icon())
    app.setQuitOnLastWindowClosed(False)
    cfg = load_config()
    if "--selftest" in argv:  # used by the release build to prove the frozen app starts
        cfg.auto_update = False
        cfg.realtime_protection = False
    win = MainWindow(cfg, app, start_minimized="--minimized" in argv)
    if "--selftest" in argv:
        win.show()
        app.processEvents()
        ok = bool(win.pages) and (ASSETS / "malify.png").exists()
        msg = f"Malify GUI selftest: {'OK' if ok else 'FAILED'}"
        # Windowed (no console) builds have no stdout, so also write the result to a file.
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        (cfg.data_dir / "selftest.txt").write_text(msg, encoding="utf-8")
        if sys.stdout:
            print(msg, flush=True)
        win.quit_app()
        return 0 if ok else 1
    if "--minimized" not in argv or not win.tray:
        win.show()
    return app.exec()
