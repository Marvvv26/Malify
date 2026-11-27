"""Network, Timeline and IOC sweep pages."""

from __future__ import annotations

import csv
import os
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QBrush, QColor, QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from malify.gui.ui import card, label, on_main, open_in_folder, page


def make_table(headers: list[str], stretch_col: int) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setShowGrid(False)
    t.setAlternatingRowColors(True)
    t.setWordWrap(False)
    t.verticalHeader().setDefaultSectionSize(30)
    hh = t.horizontalHeader()
    for i in range(len(headers)):
        hh.setSectionResizeMode(i, QHeaderView.Stretch if i == stretch_col else QHeaderView.ResizeToContents)
    return t


def btn(text: str, fn, primary: bool = False) -> QPushButton:
    b = QPushButton(text)
    if primary:
        b.setObjectName("Primary")
    b.clicked.connect(fn)
    return b


# ---------------------------------------------------------------- network
class NetworkPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.conns = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        w, lay = page()
        outer.addWidget(w)
        head = QHBoxLayout()
        head.addWidget(label("Network", "H1"))
        head.addStretch()
        self.public_only = QCheckBox("Internet connections only")
        self.public_only.setChecked(True)
        self.public_only.toggled.connect(self.populate)
        self.auto = QCheckBox("Auto-refresh")
        self.auto.toggled.connect(lambda on: self.timer.start(5000) if on else self.timer.stop())
        head.addWidget(self.public_only)
        head.addWidget(self.auto)
        head.addWidget(btn("Refresh", self.refresh, primary=True))
        lay.addLayout(head)
        self.info = label("Programs on this PC with open network connections. Known-malicious IPs "
                          "(abuse.ch ThreatFox / Feodo Tracker) are flagged in red.", "Muted", wrap=True)
        lay.addWidget(self.info)
        self.table = make_table(["Program", "PID", "Remote address", "Port", "State", "Threat"], 5)
        self.table.itemSelectionChanged.connect(self._sel)
        lay.addWidget(self.table, 1)
        row = QHBoxLayout()
        self.b_kill = btn("End process", self.kill)
        self.b_block = btn("Block IP in firewall", self.block)
        self.b_loc = btn("Open file location", lambda: self._cur() and open_in_folder(self._cur().exe))
        self.b_lookup = btn("Look up IP", lambda: self._cur() and QDesktopServices.openUrl(
            QUrl(f"https://www.abuseipdb.com/check/{self._cur().remote_ip}")))
        for b in (self.b_kill, self.b_block, self.b_loc, self.b_lookup):
            row.addWidget(b)
            b.setEnabled(False)
        row.addStretch()
        lay.addLayout(row)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self._busy = False

    def refresh(self) -> None:
        if self._busy:
            return
        from malify.gui.workers import CallWorker
        from malify.malware.network import connections, load_bad_ips

        self._busy = True
        cfg = self.win.cfg
        self.win.run_worker(CallWorker(lambda: connections(load_bad_ips(cfg.definitions_dir))), self._done)

    def _done(self, ok: bool, result) -> None:
        self._busy = False
        if ok:
            self.conns = result
            self.populate()
        else:
            self.info.setText(f"Couldn't read connections: {result}")

    def populate(self) -> None:
        rows = [c for c in self.conns if c.is_public or c.threat or not self.public_only.isChecked()]
        self.table.setRowCount(len(rows))
        bad = 0
        for r, c in enumerate(rows):
            vals = [c.process, str(c.pid or ""), c.remote_ip, str(c.remote_port or ""), c.status, c.threat or ""]
            for col, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if col == 0:
                    it.setData(Qt.UserRole, r)
                    it.setToolTip(c.exe)
                if c.threat:
                    it.setForeground(QBrush(QColor(self.win.t.danger)))
                self.table.setItem(r, col, it)
            bad += bool(c.threat)
        self._rows = rows
        procs = len({c.pid for c in rows})
        self.info.setText(f"{len(rows)} connections from {procs} programs"
                          + (f"  ·  {bad} to KNOWN MALICIOUS servers" if bad else "  ·  none to known-bad IPs"))
        self._sel()

    def _cur(self):
        r = self.table.currentRow()
        return self._rows[r] if 0 <= r < len(getattr(self, "_rows", [])) else None

    def _sel(self) -> None:
        c = self._cur()
        self.b_kill.setEnabled(bool(c and c.pid and c.pid > 4))
        self.b_block.setEnabled(bool(c and c.is_public))
        self.b_loc.setEnabled(bool(c and c.exe and os.path.exists(c.exe)))
        self.b_lookup.setEnabled(bool(c and c.is_public))

    def kill(self) -> None:
        c = self._cur()
        if c:
            self.win.kill_process(c.pid, c.exe, c.process)
            QTimer.singleShot(800, self.refresh)

    def block(self) -> None:
        c = self._cur()
        if c:
            self.win.block_ip(c.remote_ip)


# --------------------------------------------------------------- timeline
class TimelinePage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.events = []
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        w, lay = page()
        outer.addWidget(w)
        head = QHBoxLayout()
        head.addWidget(label("Timeline", "H1"))
        head.addStretch()
        self.days = QComboBox()
        self.days.addItems(["Last 24 hours", "Last 7 days", "Last 30 days"])
        self.days.setCurrentIndex(1)
        self.only_susp = QCheckBox("Suspicious only")
        self.only_susp.toggled.connect(self.populate)
        self.kind = QComboBox()
        self.kind.addItems(["Everything", "File", "Service", "Scheduled task", "Autorun", "App installed",
                            "Extension"])
        self.kind.currentIndexChanged.connect(self.populate)
        self.build_btn = btn("Build timeline", self.build, primary=True)
        for x in (self.days, self.kind, self.only_susp, self.build_btn, btn("Export CSV", self.export)):
            head.addWidget(x)
        lay.addLayout(head)
        self.info = label("What appeared on this PC recently: new programs and scripts, services, scheduled tasks, "
                          "autorun changes, installed apps and browser extensions.", "Muted", wrap=True)
        lay.addWidget(self.info)
        self.table = make_table(["When", "Type", "Item", "Details"], 3)
        self.table.cellDoubleClicked.connect(self._open)
        lay.addWidget(self.table, 1)
        lay.addWidget(label("Double-click a file to open its location. Rows in amber are in places malware "
                            "commonly uses.", "Muted"))

    def build(self) -> None:
        from malify import timeline
        from malify.gui.workers import CallWorker

        days = [1, 7, 30][self.days.currentIndex()]
        self.build_btn.setEnabled(False)
        self.info.setText(f"Building the last {days} day(s)… this can take a minute.")
        own = str(self.win.cfg.data_dir)
        self.win.run_worker(CallWorker(timeline.build, days, None, None, own), self._done)

    def _done(self, ok: bool, result) -> None:
        self.build_btn.setEnabled(True)
        if not ok:
            self.info.setText(f"Couldn't build the timeline: {result}")
            return
        self.events = result
        self.populate()

    def _visible(self):
        k = self.kind.currentText()
        return [e for e in self.events if (k == "Everything" or e.kind == k)
                and (e.suspicious or not self.only_susp.isChecked())]

    def populate(self) -> None:
        from malify.timeline import fmt_ts

        rows = self._visible()
        self._rows = rows
        self.table.setRowCount(len(rows))
        warn = QColor(self.win.t.warn)
        for r, e in enumerate(rows):
            for c, v in enumerate([fmt_ts(e.ts), e.kind, e.item, e.detail]):
                it = QTableWidgetItem(v)
                it.setToolTip(e.path or e.detail)
                if e.suspicious:
                    it.setForeground(QBrush(warn))
                self.table.setItem(r, c, it)
        if self.events:
            sus = sum(e.suspicious for e in self.events)
            self.info.setText(f"{len(self.events)} events  ·  {sus} in suspicious places  ·  showing {len(rows)}")

    def _open(self, row: int, _col: int) -> None:
        e = self._rows[row] if row < len(self._rows) else None
        if e and e.path and os.path.exists(e.path):
            open_in_folder(e.path)

    def export(self) -> None:
        if not self.events:
            return
        from malify.timeline import fmt_ts

        default = str(Path.home() / "Desktop" / "malify-timeline.csv")
        path, _ = QFileDialog.getSaveFileName(self, "Export timeline", default, "CSV (*.csv)")
        if path:
            with open(path, "w", newline="", encoding="utf-8") as fh:
                wr = csv.writer(fh)
                wr.writerow(["time", "type", "item", "details", "path", "suspicious"])
                for e in self._visible():
                    wr.writerow([fmt_ts(e.ts), e.kind, e.item, e.detail, e.path, e.suspicious])


# -------------------------------------------------------------- IOC sweep
class IOCPage(QWidget):
    def __init__(self, win):
        super().__init__()
        self.win = win
        self.worker = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        w, lay = page()
        outer.addWidget(w)
        lay.addWidget(label("IOC sweep", "H1"))
        lay.addWidget(label("Paste indicators from an investigation, threat report or ticket - hashes (MD5/SHA1/"
                            "SHA256), IPs, domains and file names. Defanged values like evil[.]com and hxxp:// are "
                            "fine. Malify hunts for them in files, running processes, network connections, the DNS "
                            "cache and the hosts file.", "Muted", wrap=True))
        c, cl = card()
        self.text = QPlainTextEdit()
        self.text.setPlaceholderText("e.g.\n44d88612fea8a8f36de82e1278abb02f\n185.220.101[.]4\nhxxps://login-micros0ft[.]com\n"
                                     "invoice_8812.pdf.exe")
        self.text.textChanged.connect(self._parse)
        cl.addWidget(self.text, 1)
        row = QHBoxLayout()
        row.addWidget(btn("Import file…", self.import_file))
        self.parsed = label("No indicators yet", "Muted")
        row.addWidget(self.parsed, 1)
        cl.addLayout(row)
        lay.addWidget(c, 1)

        c2, l2 = card()
        l2.addWidget(label("Where to look for files", "H2"))
        self.scope = QButtonGroup(self)
        srow = QHBoxLayout()
        for i, t in enumerate(["Quick locations", "Whole PC", "Folder:"]):
            rb = QRadioButton(t)
            rb.setChecked(i == 0)
            self.scope.addButton(rb, i)
            srow.addWidget(rb)
        self.folder = QLineEdit()
        self.folder.setPlaceholderText("C:\\Users\\…")
        srow.addWidget(self.folder, 1)
        srow.addWidget(btn("Browse…", self._browse))
        l2.addLayout(srow)
        arow = QHBoxLayout()
        self.run_btn = btn("Run sweep", self.run, primary=True)
        self.stop_btn = btn("Stop", lambda: self.worker and self.worker.stop())
        self.stop_btn.setEnabled(False)
        arow.addWidget(self.run_btn)
        arow.addWidget(self.stop_btn)
        self.status = label("", "Muted")
        arow.addWidget(self.status, 1)
        l2.addLayout(arow)
        lay.addWidget(c2)

    def _parse(self) -> None:
        from malify.ioc import parse

        self.iocs = parse(self.text.toPlainText())
        self.parsed.setText(f"Found {self.iocs.summary()}")

    def import_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Import indicators", str(Path.home()),
                                              "Indicator files (*.txt *.csv *.json *.ioc);;All files (*)")
        if path:
            from malify.ioc import parse_file
            s = parse_file(path)
            lines = sorted(s.sha256 | s.sha1 | s.md5 | s.ips | s.domains | s.filenames)
            self.text.setPlainText("\n".join(lines))

    def _browse(self) -> None:
        p = QFileDialog.getExistingDirectory(self, "Folder to sweep", str(Path.home()))
        if p:
            self.folder.setText(p)
            self.scope.button(2).setChecked(True)

    def run(self) -> None:
        from malify.cli import full_scan_paths, quick_scan_paths
        from malify.gui.workers import IOCWorker

        self._parse()
        if not self.iocs.count():
            QMessageBox.information(self, "IOC sweep", "Paste or import some indicators first.")
            return
        sid = self.scope.checkedId()
        if sid == 2:
            if not os.path.isdir(self.folder.text()):
                QMessageBox.warning(self, "IOC sweep", "Choose a folder that exists.")
                return
            roots = [self.folder.text()]
        else:
            roots = full_scan_paths() if sid == 1 else quick_scan_paths()
        self.run_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.worker = IOCWorker(self.win.cfg, self.iocs, roots)
        self.worker.current.connect(on_main(lambda m: self.status.setText(
            self.status.fontMetrics().elidedText(m, Qt.ElideMiddle, max(200, self.status.width())))))
        self.win.run_worker(self.worker, self._done)

    def _done(self, ok: bool, result) -> None:
        self.run_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.worker = None
        if not ok:
            self.status.setText(f"Sweep failed: {result}")
            return
        self.status.setText(f"Sweep finished: {len(result)} match(es) for {self.iocs.summary()}")
        if result:
            self.win.add_findings(result, focus_category="ioc")
        else:
            QMessageBox.information(self, "IOC sweep", f"No matches for {self.iocs.summary()}.")
