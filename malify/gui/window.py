"""Malify main window."""

from __future__ import annotations

import html
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QThread, QTime, QTimer, QUrl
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
    QTimeEdit,
    QVBoxLayout,
    QWidget,
)

from malify import __version__, fixes, history
from malify import score as score_mod
from malify.config import IS_WINDOWS, Config, save_config
from malify.findings import Finding
from malify.fixes import FixPlan, plan_for, winget_available
from malify.gui import theme as th
from malify.gui.charts import HistoryChart, ScoreRing
from malify.gui.tools import IOCPage, NetworkPage, TimelinePage
from malify.gui.ui import card, fmt_time, init_main_thread_invoker, label, on_main, open_in_folder, page
from malify.gui.workers import FixWorker, ScanOptions, ScanSummary, ScanWorker, UpdateWorker, WatchWorker

ASSETS = Path(__file__).resolve().parent / "assets"
CATEGORY_LABEL = {"malware": "Malware", "heuristic": "Suspicious file", "persistence": "Startup item",
                  "process": "Running process", "extension": "Browser extension", "network": "Network",
                  "posture": "Security setting", "ioc": "IOC match",
                  "vulnerability": "Vulnerable app"}


def app_icon() -> QIcon:
    return QIcon(str(ASSETS / ("malify.ico" if IS_WINDOWS else "malify.png")))


class MainWindow(QMainWindow):
    def __init__(self, cfg: Config, app: QApplication, start_minimized: bool = False):
        super().__init__()
        init_main_thread_invoker()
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
                             ("results", self._build_results), ("network", lambda: NetworkPage(self)),
                             ("timeline", lambda: TimelinePage(self)), ("ioc", lambda: IOCPage(self)),
                             ("quarantine", self._build_quarantine), ("settings", self._build_settings)):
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
                worker.finished.connect(on_main(on_finished))
        thread.finished.connect(on_main(lambda: self._threads.remove((thread, worker))
                                        if (thread, worker) in self._threads else None))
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
            self._reload_if_changed()
            self.refresh_dashboard()
        if key == "network" and not self.pages["network"].conns:
            self.pages["network"].refresh()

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
                          ("network", "  Network"), ("timeline", "  Timeline"), ("ioc", "  IOC sweep"),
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
            c.setMinimumHeight(130)
            grid.addWidget(c, 0, i)

        c4, l4 = card()
        l4.addWidget(label("Security score", "H2"))
        srow = QHBoxLayout()
        self.score_ring = ScoreRing()
        srow.addWidget(self.score_ring)
        scol = QVBoxLayout()
        self.score_grade = label("", "H2")
        self.score_detail = label("", "Muted", wrap=True)
        scol.addWidget(self.score_grade)
        scol.addWidget(self.score_detail, 1)
        srow.addLayout(scol, 1)
        l4.addLayout(srow)
        c5, l5 = card()
        hrow = QHBoxLayout()
        hrow.addWidget(label("Score history", "H2"))
        hrow.addStretch()
        self.history_caption = label("", "Muted")
        hrow.addWidget(self.history_caption)
        l5.addLayout(hrow)
        self.history_chart = HistoryChart()
        l5.addWidget(self.history_chart, 1)
        grid.addWidget(c4, 1, 0)
        grid.addWidget(c5, 1, 1, 1, 2)
        for col in range(3):
            grid.setColumnStretch(col, 1)
        lay.addLayout(grid)
        lay.addStretch()
        return w

    def current_score(self):
        from malify.updater import local_manifest

        return score_mod.compute(self.findings, definitions_installed=bool(local_manifest(self.cfg)),
                                 realtime_on=self.watch_worker is not None,
                                 last_scan_ts=self.summary.get("finished"))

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

        sc = self.current_score()
        self.score_ring.set_value(sc.value, self.t)
        self.score_grade.setText(f"{sc.value}/100 · {sc.grade}")
        self.score_detail.setText("\n".join(f"−{pts}  {why}" for why, pts in sc.deductions[:5])
                                  or "Nothing is costing you points. Nice.")
        hist = history.load_history(self.cfg)
        self.history_chart.set_data(hist, self.t)
        self.history_caption.setText(f"{len(hist)} scan{'s' if len(hist) != 1 else ''} · bars = important findings")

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
        checks = QGridLayout()
        checks.setHorizontalSpacing(24)
        self.chk_malware = QCheckBox("Malware files")
        self.chk_procs = QCheckBox("Running processes")
        self.chk_persist = QCheckBox("Startup items")
        self.chk_ext = QCheckBox("Browser extensions")
        self.chk_net = QCheckBox("Network connections")
        self.chk_vuln = QCheckBox("Vulnerable software")
        self.chk_posture = QCheckBox("Windows security settings")
        for i, c in enumerate((self.chk_malware, self.chk_procs, self.chk_persist, self.chk_ext, self.chk_net,
                               self.chk_vuln, self.chk_posture)):
            c.setChecked(True)
            checks.addWidget(c, i // 4, i % 4)
        checks.setColumnStretch(4, 1)
        ol.addLayout(checks)
        ol.addWidget(label("Custom scans only check the chosen files.", "Muted"))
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
                           self.chk_vuln.isChecked(), self.chk_procs.isChecked(), self.chk_ext.isChecked(),
                           self.chk_net.isChecked(), self.chk_posture.isChecked())
        if not any((opts.malware, opts.persistence, opts.vulnerabilities, opts.processes, opts.extensions,
                    opts.network, opts.posture)):
            QMessageBox.warning(self, "Malify", "Tick at least one thing to check.")
            return
        self.start_scan(opts)

    def start_scan(self, opts: ScanOptions) -> None:
        import logging
        logging.getLogger("malify").info("scan start %s", opts)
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
        w.stats.connect(on_main(lambda files, n: (self.stat_files.setText(f"{files:,}"),
                                          self.stat_threats.setText(str(n)))))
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
        import logging
        logging.getLogger("malify").info("scan finished: %d findings, %d files, errors=%s", len(s.findings),
                                         s.files_scanned, s.errors)
        self.scan_worker = None
        self.start_btn.setEnabled(True)
        self.cancel_btn.setEnabled(False)
        self.bar.setRange(0, 1000)
        self.bar.setValue(1000)
        self.current_label.setText("")
        self.findings = sorted(s.findings, key=lambda f: -f.rank)
        self.summary = {"kind": s.kind, "started": s.started, "finished": s.finished,
                        "files_scanned": s.files_scanned, "apps_checked": s.apps_checked,
                        "cancelled": s.cancelled, "errors": s.errors, "posture": s.posture}
        self._save_last_scan()
        if not s.cancelled:
            history.append_history(self.cfg, history.history_entry(self.summary, self.findings,
                                                                   self.current_score().value))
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
        self.type_combo.addItems(["All types", "Malware", "Suspicious files", "Startup items", "Vulnerable apps",
                                  "Processes", "Browser extensions", "IOC matches", "Network",
                                  "Security settings"])
        self.type_combo.currentIndexChanged.connect(lambda *_: self.populate_results())
        export = QPushButton("Export report")
        export.clicked.connect(self.export_report)
        self.update_all_btn = QPushButton("Update all vulnerable apps")
        self.update_all_btn.setObjectName("Primary")
        self.update_all_btn.clicked.connect(self.update_all)
        self.vt_all_btn = QPushButton("Check all on VirusTotal")
        self.vt_all_btn.clicked.connect(self.vt_check_all)
        for x in (self.update_all_btn, self.vt_all_btn, self.filter_combo, self.type_combo, export):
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
        cat = {1: {"malware"}, 2: {"heuristic"}, 3: {"persistence"}, 4: {"vulnerability"}, 5: {"process"},
               6: {"extension"}, 7: {"ioc"}, 8: {"network"}, 9: {"posture"}}.get(self.type_combo.currentIndex())
        return [f for f in sorted(self.findings, key=lambda x: -x.rank)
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
        self.update_all_btn.setVisible(IS_WINDOWS and any(
            f.category == "vulnerability" and not f.details.get("resolved") and not f.details.get("hidden")
            and "cpe:2.3:o:" not in (f.details.get("cpe") or "") for f in self.findings))
        self.vt_all_btn.setVisible(bool(self.cfg.vt_key()) and any(f.sha256 and "vt" not in f.details
                                                                   for f in rows))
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
                # hide + deleteLater only: the button being clicked may be one of these, and
                # destroying it immediately (setParent(None)) inside its own click handler crashes Qt.
                w.hide()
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
        vt = f.details.get("vt")
        if vt and f.category in ("malware", "heuristic", "ioc", "process"):
            from malify.virustotal import verdict
            level, _ = verdict(vt)
            signed = (f.details.get("signature") or {}).get("valid")
            if level == "malicious":
                plan.summary = ("VirusTotal confirms this is malicious - quarantine it. If it was run, treat the PC "
                                "as compromised and change passwords from another device.")
            elif level == "clean" and (signed or f.category == "heuristic"):
                plan.summary = ("VirusTotal finds nothing" + (" and the file has a valid signature" if signed else "")
                                + ". This is very likely a false positive - Allow it to stop it being flagged.")
            elif level == "clean":
                plan.summary = ("No engine on VirusTotal detects this file. It's probably a false positive; Allow it "
                                "if you recognise it.")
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
        if f.category == "process":
            info += [("Executable", d.get("executable")), ("User", d.get("user") or "?"),
                     ("Parent PID", d.get("ppid"))]
        if f.category == "extension":
            info += [("Extension ID", d.get("id")), ("Version", d.get("version")),
                     ("Source", "Official store" if d.get("from_store") else "Sideloaded / developer mode"),
                     ("Permissions", ", ".join(d.get("permissions", [])[:25]) or "none")]
        if f.category == "network":
            info += [("Program", d.get("executable")), ("Remote", f"{d.get('remote_ip')}:{d.get('remote_port')}")]
        if f.category == "ioc":
            info += [("Indicator", f"{d.get('ioc')} ({d.get('type')})"), ("Found in", d.get("where"))]
        if f.category == "vulnerability":
            info.append(("Installed", f"{d.get('software')} {d.get('version')}"))
            if d.get("fixed_in"):
                info.append(("Fixed in", ", ".join(d["fixed_in"])))
            kev = d.get("kev") or []
            if kev:
                info.append(("Exploited in the wild",
                             "; ".join(f"{k['cve']} {k.get('name') or ''}" for k in kev)))
        if d.get("notes"):
            info.append(("Notes", "; ".join(d["notes"])))
        parts.append("<table cellspacing='4'>" + "".join(
            f"<tr><td style='color:{t.text_muted};padding-right:12px' valign='top'>{e(k)}</td>"
            f"<td style='font-family:Consolas,monospace'>{e(str(v))}</td></tr>" for k, v in info) + "</table>")
        parts.append(self._intel_html(f))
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
        self._ensure_intel(f)

        btns = []
        o = QDesktopServices.openUrl
        if f.category == "vulnerability" and (plan.winget_id or (plan.winget_name and IS_WINDOWS)) \
                and not plan.open_settings:
            btns.append(self._btn("Update with winget", lambda: self.run_fix(f, plan), primary=True))
        if f.category == "vulnerability" and plan.open_settings:
            btns.append(self._btn("Open Windows Update", lambda: o(QUrl(plan.open_settings)), primary=True))
        if f.category == "posture":
            if plan.fix_ps:
                btns.append(self._btn("Fix it (admin)", lambda: self.run_elevated_fix(f, plan.fix_ps), primary=True))
            if plan.open_settings:
                btns.append(self._btn("Open setting", lambda: self.open_setting(plan.open_settings),
                                      primary=not plan.fix_ps))
        if plan.kill_pid:
            btns.append(self._btn("End process", lambda: self.kill_process(plan.kill_pid, plan.kill_exe,
                                                                          d.get("name") or f.target, f),
                                  danger=f.rank >= 3))
        if plan.block_ip:
            btns.append(self._btn("Block IP in firewall", lambda: self.block_ip(plan.block_ip, f)))
        qpath = plan.file_path or (f.target if f.category in ("malware", "heuristic") else None)
        if plan.can_quarantine and qpath and os.path.isfile(qpath):
            btns.append(self._btn("Quarantine", lambda: self.quarantine_finding(f, qpath), danger=f.rank >= 3))
        if plan.browser_page:
            btns.append(self._btn(f"Open {d.get('browser')} extensions",
                                  lambda: fixes.open_browser_page(*plan.browser_page)))
        if f.sha256:
            vt = d.get("vt")
            if self.cfg.vt_key():
                btns.append(self._btn("Re-check VirusTotal" if vt else "Check on VirusTotal",
                                      lambda: self.vt_lookup([f], force=True)))
                fp = self._file_of(f)
                if vt and not vt.get("found") and fp and os.path.isfile(fp):
                    btns.append(self._btn("Upload to VirusTotal", lambda: self.vt_upload(f, fp)))
            if vt and vt.get("found") or not self.cfg.vt_key():
                btns.append(self._btn("Open VirusTotal report" if self.cfg.vt_key() else "Check on VirusTotal",
                                      lambda: o(QUrl(f"https://www.virustotal.com/gui/file/{f.sha256}"))))
        loc = qpath or (d.get("executable") if f.category in ("persistence", "process", "network") else None)
        if loc and os.path.isfile(loc):
            btns.append(self._btn("Open file location", lambda: open_in_folder(loc)))
        if plan.url and plan.url != plan.virustotal:
            label_txt = {"extension": "Store page", "network": "Look up IP"}.get(f.category, "Download page")
            btns.append(self._btn(label_txt, lambda: o(QUrl(plan.url))))
        if plan.can_allow and f.sha256:
            btns.append(self._btn("Allow (not a threat)", lambda: self.allow_finding(f)))
        btns.append(self._btn("Hide", lambda: self.hide_finding(f)))
        self._set_actions(btns)

    # ------------------------------------------------------ VirusTotal / signatures
    @staticmethod
    def _file_of(f: Finding) -> str | None:
        if f.category in ("malware", "heuristic"):
            return f.target
        if f.category == "ioc" and f.details.get("where") == "file system":
            return f.target
        return f.details.get("executable")

    def _intel_html(self, f: Finding) -> str:
        from malify import signing
        from malify.virustotal import verdict

        e, t, d = html.escape, self.t, f.details
        if not f.sha256 and not self._file_of(f):
            return ""
        rows = []
        path = self._file_of(f)
        if IS_WINDOWS and path and path.lower().endswith(signing.SIGNABLE):
            sig = d.get("signature")
            txt = signing.describe(sig) if sig else "Checking…"
            col = t.ok if sig and sig.get("valid") else (t.danger if sig and sig.get("status") == "HashMismatch"
                                                         else t.text)
            rows.append(("Digital signature", f"<span style='color:{col}'>{e(txt)}</span>"))
        if f.sha256:
            vt = d.get("vt")
            if vt:
                level, sentence = verdict(vt)
                col = {"malicious": t.danger, "suspicious": t.warn, "clean": t.ok}.get(level, t.text_muted)
                extra = ""
                if vt.get("found"):
                    bits = []
                    if vt.get("names"):
                        bits.append("Known as " + ", ".join(vt["names"][:3]))
                    if vt.get("first_seen"):
                        bits.append("first seen " + datetime.fromtimestamp(vt["first_seen"]).strftime("%d %b %Y"))
                    if vt.get("signature", {}).get("signers"):
                        bits.append("signer per VT: " + str(vt["signature"]["signers"])[:80])
                    dets = ", ".join(f"{eng}: {res}" for eng, res in vt.get("detections", [])[:6])
                    extra = ("<br><span style='color:%s'>%s</span>" % (t.text_muted, e(" · ".join(bits)))
                             if bits else "") + (f"<br><span style='color:{t.text_muted}'>{e(dets)}</span>"
                                                 if dets else "")
                rows.append(("VirusTotal", f"<b style='color:{col}'>{e(sentence)}</b>{extra}"))
            elif d.get("vt_error"):
                rows.append(("VirusTotal", f"<span style='color:{t.warn}'>{e(d['vt_error'])}</span>"))
            elif self.cfg.vt_key():
                rows.append(("VirusTotal", "Looking up…" if self.cfg.vt_auto_lookup else "Not checked yet"))
            else:
                rows.append(("VirusTotal", f"<span style='color:{t.text_muted}'>Add a free API key in Settings "
                             "to see detection results here</span>"))
        if not rows:
            return ""
        return ("<p style='margin-top:10px'><b>Reputation</b></p><table cellspacing='4'>" + "".join(
            f"<tr><td style='color:{t.text_muted};padding-right:12px' valign='top'>{e(k)}</td><td>{v}</td></tr>"
            for k, v in rows) + "</table>")

    def _ensure_intel(self, f: Finding) -> None:
        """Fetch missing signature / VirusTotal info for the selected finding in the background."""
        from malify import signing
        from malify.gui.workers import CallWorker

        path = self._file_of(f)
        pending = getattr(self, "_intel_pending", set())
        self._intel_pending = pending
        if IS_WINDOWS and path and path.lower().endswith(signing.SIGNABLE) and "signature" not in f.details \
                and ("sig", f.id) not in pending and os.path.isfile(path):
            pending.add(("sig", f.id))

            def got_sig(ok, res, f=f, path=path):
                pending.discard(("sig", f.id))
                if ok and res.get(path):
                    f.details["signature"] = res[path]
                    engines = {h.get("engine") for h in f.details.get("hits", [])}
                    if res[path].get("valid") and f.category == "heuristic" and engines <= {"heuristic"} \
                            and f.severity != "informational":
                        f.details["original_severity"] = f.severity
                        f.severity = "informational"
                        f.details.setdefault("notes", []).append(
                            f"Downgraded: validly signed by {res[path].get('signer')}")
                        self.populate_results_keep_selection()
                    self._save_last_scan()
                    self._refresh_if_selected(f)
            self.run_worker(CallWorker(signing.verify, [path]), got_sig)
        if f.sha256 and self.cfg.vt_key() and self.cfg.vt_auto_lookup and "vt" not in f.details \
                and "vt_error" not in f.details and ("vt", f.id) not in pending:
            self.vt_lookup([f])

    def _refresh_if_selected(self, f: Finding) -> None:
        cur = self.selected_finding()
        if cur is not None and cur.id == f.id:
            self.show_detail()

    def _apply_vt(self, f: Finding, vt: dict) -> None:
        from malify.virustotal import verdict

        f.details["vt"] = vt
        f.details.pop("vt_error", None)
        level, sentence = verdict(vt)
        notes = [n for n in f.details.get("notes", []) if not n.startswith("VirusTotal")]
        if level == "malicious" and f.rank < 3:
            f.details.setdefault("original_severity", f.severity)
            f.severity = "high"
            notes.append(f"VirusTotal: {sentence} Raised to HIGH.")
        f.details["notes"] = notes

    def vt_lookup(self, findings: list[Finding], force: bool = False) -> None:
        from malify.gui.workers import VTWorker

        pending = getattr(self, "_intel_pending", set())
        self._intel_pending = pending
        jobs = [(f.id, f.sha256) for f in findings if f.sha256 and ("vt", f.id) not in pending]
        if not jobs:
            return
        for fid, _ in jobs:
            pending.add(("vt", fid))
        by_id = {f.id: f for f in findings}
        w = VTWorker(self.cfg, jobs, force=force)

        def on_result(fid, vt):
            pending.discard(("vt", fid))
            f = by_id[fid]
            self._apply_vt(f, vt)
            self._save_last_scan()
            self.populate_results_keep_selection()

        def on_error(fid, msg):
            pending.discard(("vt", fid))
            by_id[fid].details["vt_error"] = msg
            self._refresh_if_selected(by_id[fid])
        w.result.connect(on_main(on_result))
        w.error.connect(on_main(on_error))
        w.status.connect(on_main(lambda m: self.statusBar().showMessage(m, 0 if m else 1)))
        self.run_worker(w, lambda: [pending.discard(("vt", fid)) for fid, _ in jobs])

    def test_vt_key(self) -> None:
        from malify.gui.workers import CallWorker
        from malify.virustotal import VTClient

        key = self.vt_key.text().strip() or os.environ.get("MALIFY_VT_API_KEY", "")
        if not key:
            QMessageBox.information(self, "VirusTotal", "Paste your API key first.")
            return
        if len(key) != 64:
            QMessageBox.warning(self, "VirusTotal", f"That key is {len(key)} characters long - VirusTotal API keys "
                                "are 64 characters. Copy it from your VirusTotal profile > API key.")
            return
        self.statusBar().showMessage("Testing VirusTotal key…")
        self.run_worker(CallWorker(lambda: VTClient(key, self.cfg.cache_dir).test()),
                        lambda ok, msg: (self.statusBar().clearMessage(),
                                         (QMessageBox.information if ok else QMessageBox.warning)(
                                             self, "VirusTotal", str(msg))))

    def vt_upload(self, f: Finding, path: str) -> None:
        from malify.gui.workers import VTWorker

        if QMessageBox.question(
                self, "Upload to VirusTotal",
                f"Upload this file to VirusTotal?\n\n{path}\n\nUploaded files are shared with VirusTotal's "
                "security partners and can be downloaded by premium users. Don't upload documents or files "
                "containing personal or company data.") != QMessageBox.Yes:
            return
        w = VTWorker(self.cfg, [(f.id, f.sha256)], upload_path=path)
        w.result.connect(on_main(lambda fid, vt: (self._apply_vt(f, vt), self._save_last_scan(),
                                          self.populate_results_keep_selection())))
        w.error.connect(on_main(lambda fid, msg: QMessageBox.warning(self, "VirusTotal", msg)))
        w.status.connect(on_main(lambda m: self.statusBar().showMessage(m, 0 if m else 1)))
        self.run_worker(w)

    def vt_check_all(self) -> None:
        todo = [f for f in self.visible_findings() if f.sha256 and "vt" not in f.details]
        if not todo:
            QMessageBox.information(self, "VirusTotal", "Every file in this list has already been checked.")
            return
        if len(todo) > 8 and QMessageBox.question(
                self, "VirusTotal", f"Check {len(todo)} files? Free API keys allow 4 lookups a minute, so this "
                f"takes about {len(todo) // 4 + 1} minutes (it runs in the background).") != QMessageBox.Yes:
            return
        self.vt_lookup(todo)

    def populate_results_keep_selection(self) -> None:
        cur = self.selected_finding()
        self.populate_results()
        if cur is not None:
            for r in range(self.table.rowCount()):
                it = self.table.item(r, 0)
                if it and it.data(Qt.UserRole) == cur.id:
                    self.table.selectRow(r)
                    break

    # ------------------------------------------------------------- actions
    def _mark(self, f: Finding | None, action: str) -> None:
        if f is None:
            return
        f.details["action"] = action
        f.details["resolved"] = True
        self._save_last_scan()
        self.populate_results()
        self.refresh_dashboard()

    def kill_process(self, pid: int, exe: str | None, name: str, f: Finding | None = None) -> None:
        from malify.malware.processes import kill_process

        if QMessageBox.question(self, "End process", f"End {name} (PID {pid})?\n\nUnsaved work in that program "
                                "will be lost.") != QMessageBox.Yes:
            return
        try:
            msg = kill_process(pid, exe)
        except Exception as exc:
            QMessageBox.warning(self, "Malify", f"Couldn't end the process:\n{exc}\n\n"
                                "It may need administrator rights - try Task Manager.")
            return
        self.statusBar().showMessage(msg, 5000)
        self._mark(f, "Process ended")

    def block_ip(self, ip: str, f: Finding | None = None) -> None:
        if not IS_WINDOWS:
            QMessageBox.information(self, "Malify", f"Block {ip} with your firewall, e.g. sudo ufw deny out to {ip}")
            return
        if QMessageBox.question(self, "Block IP", f"Add Windows Firewall rules blocking all traffic to and from "
                                f"{ip}?\n\nWindows will ask for administrator permission.") != QMessageBox.Yes:
            return
        self._elevated(fixes.block_ip_rule(ip), f"Blocked {ip} in Windows Firewall", f, "IP blocked")

    def run_elevated_fix(self, f: Finding, command: str) -> None:
        if QMessageBox.question(self, "Fix setting", f"{f.details.get('fix_text') or 'Apply the fix'}?\n\n"
                                f"Malify will run (as administrator):\n  {command}\n\n"
                                "Windows will ask for permission.") != QMessageBox.Yes:
            return
        self._elevated(command, "Setting changed - rescan to confirm", f, "Fixed - rescan to confirm")

    def _elevated(self, command: str, ok_msg: str, f: Finding | None, action: str) -> None:
        from malify.gui.workers import CallWorker
        from malify.posture import run_elevated_powershell

        def done(ok: bool, rc):
            if ok and rc == 0:
                self.statusBar().showMessage(ok_msg, 6000)
                self._mark(f, action)
            else:
                QMessageBox.warning(self, "Malify", "The change wasn't applied (cancelled at the admin prompt, "
                                    f"or it failed: {rc}).")
        self.run_worker(CallWorker(run_elevated_powershell, command), done)

    def open_setting(self, target: str) -> None:
        if ":" in target and not target.lower().endswith(".exe"):
            QDesktopServices.openUrl(QUrl(target))
        else:
            try:
                subprocess.Popen([target])
            except OSError as exc:
                QMessageBox.warning(self, "Malify", f"Couldn't open {target}: {exc}")

    def update_all(self) -> None:
        from malify.gui.workers import UpdateAllWorker

        jobs = []
        for f in self.findings:
            if f.category == "vulnerability" and not f.details.get("resolved") and not f.details.get("hidden"):
                plan = plan_for(f)
                if (plan.winget_id or plan.winget_name) and not plan.open_settings:
                    jobs.append((f.details.get("software") or f.target, plan, f))
        if not jobs:
            QMessageBox.information(self, "Malify", "No apps to update with winget. Windows updates go through "
                                    "Windows Update.")
            return
        if not winget_available():
            QMessageBox.information(self, "Malify", "winget isn't available on this PC.")
            return
        names = "\n".join(f"  • {n}" for n, _, _ in jobs)
        if QMessageBox.question(self, "Update everything", f"Update these {len(jobs)} apps with winget?\n\n{names}"
                                "\n\nClose them first. Installers may ask for administrator permission.") \
                != QMessageBox.Yes:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Updating apps")
        dlg.resize(680, 420)
        v = QVBoxLayout(dlg)
        status = label("Starting…", "H2")
        v.addWidget(status)
        bar = QProgressBar()
        bar.setRange(0, len(jobs))
        v.addWidget(bar)
        log = QPlainTextEdit()
        log.setReadOnly(True)
        v.addWidget(log, 1)
        close = QPushButton("Close")
        close.setEnabled(False)
        close.clicked.connect(dlg.accept)
        v.addWidget(close, 0, Qt.AlignRight)
        w = UpdateAllWorker([(n, p) for n, p, _ in jobs])
        w.item.connect(on_main(lambda i, n, name: (status.setText(f"Updating {name} ({i}/{n})…"), bar.setValue(i - 1),
                                           log.appendPlainText(f"\n=== {name} ==="))))
        w.output.connect(log.appendPlainText)

        def done(results):
            bar.setValue(len(jobs))
            ok = sum(1 for _, good, _ in results if good)
            status.setText(f"Done: {ok} of {len(results)} updated")
            log.appendPlainText("\nSummary:\n" + "\n".join(f"  {'✓' if g else '✗'} {n}: {m}"
                                                             for n, g, m in results))
            by_name = {n: f for n, _, f in jobs}
            for n, good, _ in results:
                if good and n in by_name:
                    by_name[n].details["action"] = "Updated - rescan to confirm"
                    by_name[n].details["resolved"] = True
            self._save_last_scan()
            self.populate_results()
            self.refresh_dashboard()
            close.setEnabled(True)
        self.run_worker(w, done)
        dlg.exec()

    def quarantine_finding(self, f: Finding, path: str | None = None) -> None:
        from malify.malware.quarantine import Quarantine

        path = path or f.target
        if QMessageBox.question(self, "Quarantine file",
                                f"Move this file into quarantine?\n\n{path}\n\n"
                                "You can restore it later from the Quarantine page.") != QMessageBox.Yes:
            return
        try:
            qid = Quarantine(self.cfg.quarantine_dir).add(path, reason=f.detection)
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
        history.save_last_scan(self.cfg, self.summary, self.findings)
        self._last_mtime = history.last_scan_mtime(self.cfg)

    def _load_last_scan(self) -> None:
        self.summary, self.findings = history.load_last_scan(self.cfg)
        self._last_mtime = history.last_scan_mtime(self.cfg)
        self.populate_results()

    def _reload_if_changed(self) -> None:
        """A scheduled scan (separate process) may have written new results."""
        if self.scan_worker is None and history.last_scan_mtime(self.cfg) > getattr(self, "_last_mtime", 0):
            self._load_last_scan()

    def add_findings(self, new: list[Finding], focus_category: str | None = None) -> None:
        self.findings = sorted(new + self.findings, key=lambda f: -f.rank)
        self._save_last_scan()
        if focus_category:
            idx = {"ioc": 7}.get(focus_category, 0)
            self.filter_combo.setCurrentIndex(1)
            self.type_combo.setCurrentIndex(idx)
        self.populate_results()
        self.refresh_dashboard()
        self.navigate("results")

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
        cl.addWidget(label("Scheduled scans", "H2"))
        cl.addWidget(label("Runs in the background through Windows Task Scheduler, even when Malify is closed. "
                           "You get a notification if anything is found.", "Muted", wrap=True))
        r1 = QHBoxLayout()
        self.sch_quick = QCheckBox("Quick scan every day at")
        self.sch_quick.setChecked(self.cfg.schedule_quick)
        self.sch_quick_time = QTimeEdit(QTime.fromString(self.cfg.schedule_quick_time, "HH:mm"))
        self.sch_quick_time.setDisplayFormat("HH:mm")
        r1.addWidget(self.sch_quick)
        r1.addWidget(self.sch_quick_time)
        r1.addStretch()
        cl.addLayout(r1)
        r2 = QHBoxLayout()
        self.sch_full = QCheckBox("Full scan every")
        self.sch_full.setChecked(self.cfg.schedule_full)
        self.sch_full_day = QComboBox()
        self.sch_full_day.addItems(["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"])
        from malify.schedule import DAYS
        self.sch_full_day.setCurrentIndex(DAYS.index(self.cfg.schedule_full_day)
                                          if self.cfg.schedule_full_day in DAYS else 6)
        self.sch_full_time = QTimeEdit(QTime.fromString(self.cfg.schedule_full_time, "HH:mm"))
        self.sch_full_time.setDisplayFormat("HH:mm")
        for x in (self.sch_full, self.sch_full_day, QLabel("at"), self.sch_full_time):
            r2.addWidget(x)
        r2.addStretch()
        cl.addLayout(r2)
        from malify.schedule import start_with_windows
        self.set_startup = QCheckBox("Start Malify with Windows (in the tray, for real-time protection)")
        self.set_startup.setChecked(start_with_windows())
        self.set_notify = QCheckBox("Notify me when new detection definitions are installed")
        self.set_notify.setChecked(self.cfg.notify_updates)
        cl.addWidget(self.set_startup)
        cl.addWidget(self.set_notify)
        if not IS_WINDOWS:
            for x in (self.sch_quick, self.sch_full, self.set_startup):
                x.setEnabled(False)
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
        cl.addWidget(label("VirusTotal", "H2"))
        cl.addWidget(label("With a free VirusTotal API key, Malify shows how many antivirus engines detect a "
                           "flagged file when you select it. Lookups only send the file's SHA256 hash; files are "
                           "uploaded only when you click Upload. The MALIFY_VT_API_KEY environment variable is "
                           "used if set.", "Muted", wrap=True))
        vrow = QHBoxLayout()
        self.vt_key = QLineEdit(self.cfg.vt_api_key)
        self.vt_key.setEchoMode(QLineEdit.Password)
        self.vt_key.setPlaceholderText("Using environment variable" if os.environ.get("MALIFY_VT_API_KEY")
                                       else "Paste your VirusTotal API key")
        vrow.addWidget(self.vt_key, 1)
        vrow.addWidget(self._btn("Test key", self.test_vt_key))
        vrow.addWidget(self._btn("Get a free key", lambda: QDesktopServices.openUrl(
            QUrl("https://www.virustotal.com/gui/join-us"))))
        cl.addLayout(vrow)
        self.vt_auto = QCheckBox("Look up a file automatically when I select it in Results")
        self.vt_auto.setChecked(self.cfg.vt_auto_lookup)
        cl.addWidget(self.vt_auto)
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
        logs_btn = QPushButton("Open logs / crash reports")
        logs_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.cfg.data_dir / "logs"))))
        cl.addWidget(logs_btn, 0, Qt.AlignLeft)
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
        if self.vt_key.text().strip() != c.vt_api_key:
            for f in self.findings:      # retry lookups that failed with the old key
                f.details.pop("vt_error", None)
            self._save_last_scan()
        c.vt_api_key = self.vt_key.text().strip()
        c.vt_auto_lookup = self.vt_auto.isChecked()
        c.use_clamav = self.set_clam.isChecked()
        c.max_file_size_mb = self.max_size.value()
        c.notify_updates = self.set_notify.isChecked()
        from malify import schedule
        from malify.schedule import DAYS
        sched_msgs = []
        new_sched = (self.sch_quick.isChecked(), self.sch_quick_time.time().toString("HH:mm"),
                     self.sch_full.isChecked(), DAYS[self.sch_full_day.currentIndex()],
                     self.sch_full_time.time().toString("HH:mm"))
        old_sched = (c.schedule_quick, c.schedule_quick_time, c.schedule_full, c.schedule_full_day,
                     c.schedule_full_time)
        if IS_WINDOWS and new_sched != old_sched:
            try:
                sched_msgs.append(schedule.set_scheduled_scan("quick", new_sched[0], new_sched[1]))
                sched_msgs.append(schedule.set_scheduled_scan("full", new_sched[2], new_sched[4], new_sched[3]))
            except Exception as exc:
                QMessageBox.warning(self, "Scheduled scans", f"Couldn't update the schedule:\n{exc}")
        (c.schedule_quick, c.schedule_quick_time, c.schedule_full, c.schedule_full_day,
         c.schedule_full_time) = new_sched
        if IS_WINDOWS and self.set_startup.isChecked() != schedule.start_with_windows():
            try:
                schedule.set_start_with_windows(self.set_startup.isChecked())
            except OSError as exc:
                QMessageBox.warning(self, "Start with Windows", str(exc))
        rt_running = self.watch_worker is not None
        c.realtime_protection = want_rt
        save_config(c)
        if rt_running:
            self.stop_realtime()
        if want_rt:
            self.start_realtime()
        self.apply_theme()
        self.refresh_dashboard()
        self.statusBar().showMessage("Settings saved" + (" · " + " · ".join(sched_msgs) if sched_msgs else ""),
                                     6000)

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
        before = (local_manifest(self.cfg) or {}).get("version")
        w = UpdateWorker(self.cfg, force=False)
        w.message.connect(on_main(lambda m: self.defs_label.setText(m.strip("[]*+= "))))

        def done(ok: bool, msg: str):
            self.update_btn.setEnabled(True)
            self.update_btn.setText("Update now")
            self.refresh_dashboard()
            if ok:
                self.statusBar().showMessage(msg, 5000)
                after = (local_manifest(self.cfg) or {}).get("version")
                if after != before and self.cfg.notify_updates and self.tray:
                    stats = (local_manifest(self.cfg) or {}).get("stats", {})
                    self.tray.showMessage("Malify definitions updated",
                                          f"Version {after}: {stats.get('hashes', 0):,} malware hashes, "
                                          f"{stats.get('yara_files', 0)} rule sets, {stats.get('kev', 0):,} "
                                          "exploited CVEs", QSystemTrayIcon.Information, 6000)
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
        w.failed.connect(on_main(lambda msg: (QMessageBox.warning(self, "Real-time protection", msg),
                                      self.stop_realtime())))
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

    # -------------------------------------------------------- crash reporting
    def show_error(self, exc_type, exc, report_path) -> None:
        """A bug was caught - tell the user without killing the app (at most every 10 s)."""
        now = time.monotonic()
        if now - getattr(self, "_last_error_dialog", 0) < 10:
            return
        self._last_error_dialog = now
        text = report_path.read_text(encoding="utf-8") if report_path and report_path.exists() else \
            f"{exc_type.__name__}: {exc}"
        self._crash_dialog("Something went wrong", "Malify hit an error but kept running. The details below "
                           "were saved to the logs folder.", text)

    def check_previous_crash(self) -> None:
        from malify import crash
        report = crash.previous_crash(self.cfg.data_dir)
        if report:
            self._crash_dialog("Malify closed unexpectedly", "Malify crashed last time it ran. Sending the report "
                               "helps get it fixed.", report)

    def _crash_dialog(self, title: str, intro: str, report: str) -> None:
        from malify import crash

        dlg = QDialog(self)
        dlg.setWindowTitle(title)
        dlg.resize(720, 460)
        v = QVBoxLayout(dlg)
        v.addWidget(label(title, "H2"))
        v.addWidget(label(intro, "Muted", wrap=True))
        box = QPlainTextEdit(report)
        box.setReadOnly(True)
        box.setStyleSheet("font-family: Consolas, monospace; font-size: 9pt;")
        v.addWidget(box, 1)
        row = QHBoxLayout()
        row.addWidget(self._btn("Copy report", lambda: (QApplication.clipboard().setText(report),
                                                        self.statusBar().showMessage("Crash report copied", 3000))))
        row.addWidget(self._btn("Open logs folder", lambda: QDesktopServices.openUrl(
            QUrl.fromLocalFile(str(crash.logs_dir(self.cfg.data_dir))))))
        row.addWidget(self._btn("Report on GitHub", lambda: QDesktopServices.openUrl(
            QUrl(crash.github_issue_url(report))), primary=True))
        row.addStretch()
        row.addWidget(self._btn("Close", dlg.accept))
        v.addLayout(row)
        dlg.exec()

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
    from malify import crash
    from malify.config import default_data_dir
    crash.install(default_data_dir())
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
    if "--scheduled" in argv:
        i = argv.index("--scheduled")
        kind = argv[i + 1] if i + 1 < len(argv) and argv[i + 1] in ("quick", "full") else "quick"
        return run_scheduled_scan(app, cfg, kind)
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
    crash._on_error = on_main(win.show_error)    # non-fatal exceptions -> dialog, app keeps running
    if "--minimized" not in argv or not win.tray:
        win.show()
    QTimer.singleShot(800, win.check_previous_crash)
    rc = app.exec()
    crash.mark_clean_exit(cfg.data_dir)
    return rc


def run_scheduled_scan(app: QApplication, cfg, kind: str) -> int:
    """Headless scan started by Task Scheduler: update, scan, save, notify, exit."""
    from malify.gui.workers import ScanOptions, ScanWorker
    from malify.updater import local_manifest, update

    tray = QSystemTrayIcon(app_icon()) if QSystemTrayIcon.isSystemTrayAvailable() else None
    if tray:
        tray.setToolTip(f"Malify - scheduled {kind} scan running")
        tray.show()
    if cfg.auto_update:
        try:
            update(cfg, log=lambda *_: None)
        except Exception:
            pass
    holder = {}
    worker = ScanWorker(cfg, ScanOptions(kind))
    worker.finished.connect(lambda s: holder.setdefault("s", s))
    worker.run()  # synchronous: we're headless
    s = holder["s"]
    findings = sorted(s.findings, key=lambda f: -f.rank)
    summary = {"kind": f"scheduled {kind}", "started": s.started, "finished": s.finished,
               "files_scanned": s.files_scanned, "apps_checked": s.apps_checked, "cancelled": False,
               "errors": s.errors, "posture": s.posture}
    history.save_last_scan(cfg, summary, findings)
    sc = score_mod.compute(findings, definitions_installed=bool(local_manifest(cfg)),
                           realtime_on=cfg.realtime_protection, last_scan_ts=s.finished)
    history.append_history(cfg, history.history_entry(summary, findings, sc.value))
    serious = [f for f in findings if f.rank >= 3]
    if tray:
        from malify.schedule import gui_command

        def open_app():
            subprocess.Popen(gui_command(), shell=True)
            app.quit()
        tray.messageClicked.connect(open_app)
        if serious:
            tray.showMessage("Malify scheduled scan", f"Found {len(serious)} issue(s) that need attention. "
                             f"Security score {sc.value}/100. Click to review.", QSystemTrayIcon.Warning, 15000)
        else:
            tray.showMessage("Malify scheduled scan", f"No threats found. Security score {sc.value}/100.",
                             QSystemTrayIcon.Information, 6000)
        QTimer.singleShot(16000 if serious else 7000, app.quit)
        app.exec()
        tray.hide()
    return 0
