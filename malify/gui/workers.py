"""Background workers. Engines run in QThreads; results come back through Qt signals."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from PySide6.QtCore import QObject, Signal

from malify.config import Config
from malify.findings import Finding


@dataclass
class ScanOptions:
    kind: str = "quick"                       # quick | full | custom
    paths: list[str] = field(default_factory=list)
    malware: bool = True
    persistence: bool = True
    vulnerabilities: bool = True


@dataclass
class ScanSummary:
    kind: str
    started: float
    finished: float
    files_scanned: int = 0
    apps_checked: int = 0
    cancelled: bool = False
    errors: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)


class ScanWorker(QObject):
    phase = Signal(str)                 # human readable phase name
    progress = Signal(int, int)         # done, total (total 0 = indeterminate)
    current = Signal(str)               # current file / app
    finding = Signal(object)            # Finding
    stats = Signal(int, int)            # files scanned, threats found
    finished = Signal(object)           # ScanSummary

    def __init__(self, cfg: Config, opts: ScanOptions):
        super().__init__()
        self.cfg = cfg
        self.opts = opts
        self.cancel = threading.Event()
        self._last_emit = 0.0

    def stop(self) -> None:
        self.cancel.set()

    def _throttled(self) -> bool:
        now = time.monotonic()
        if now - self._last_emit >= 0.08:
            self._last_emit = now
            return True
        return False

    def run(self) -> None:
        from malify.cli import full_scan_paths, quick_scan_paths
        from malify.malware.persistence import scan_persistence
        from malify.malware.scanner import MalwareScanner

        o = self.opts
        summary = ScanSummary(o.kind, time.time(), 0)
        found = 0

        def emit_finding(f: Finding):
            nonlocal found
            summary.findings.append(f)
            found += 1
            self.finding.emit(f)

        try:
            scanner = MalwareScanner(self.cfg)
            if o.malware and not self.cancel.is_set():
                roots = o.paths if o.kind == "custom" else (full_scan_paths() if o.kind == "full"
                                                            else quick_scan_paths())
                self.phase.emit("Preparing - counting files")
                self.progress.emit(0, 0)
                total = scanner.count_files(roots, cancel=self.cancel,
                                            progress=lambda n: self.current.emit(f"{n:,} files found so far"))
                self.phase.emit("Scanning files for malware")
                done = 0

                def on_file(p):
                    nonlocal done
                    done += 1
                    if self._throttled():
                        self.progress.emit(done, max(total, done))
                        self.current.emit(str(p))
                        self.stats.emit(scanner.stats.files_scanned, found)

                scanner.scan_paths(roots, progress=on_file, on_finding=emit_finding, cancel=self.cancel)
                self.progress.emit(total, total)
                summary.files_scanned = scanner.stats.files_scanned
                self.stats.emit(summary.files_scanned, found)

            if o.persistence and not self.cancel.is_set() and o.kind != "custom":
                self.phase.emit("Checking startup items, services and scheduled tasks")
                self.progress.emit(0, 0)
                self.current.emit("")
                for f in scan_persistence(scanner):
                    emit_finding(f)
                self.stats.emit(summary.files_scanned, found)

            if o.vulnerabilities and not self.cancel.is_set() and o.kind != "custom":
                self._vuln_phase(summary, emit_finding)
        except Exception as exc:  # surface engine errors in the UI instead of crashing
            summary.errors.append(f"{type(exc).__name__}: {exc}")
        summary.cancelled = self.cancel.is_set()
        summary.finished = time.time()
        self.finished.emit(summary)

    def _vuln_phase(self, summary: ScanSummary, emit_finding) -> None:
        from malify.vuln import inventory, nvd
        from malify.vuln import scanner as vscan

        self.phase.emit("Checking installed software for known vulnerabilities")
        self.progress.emit(0, 0)
        items = inventory.collect()
        cpe_map = nvd.load_cpe_map(self.cfg.definitions_dir)
        total = sum(1 for s in items if nvd.to_cpe(s, cpe_map)) or 1
        done = 0

        def on_app(sw):
            nonlocal done
            done += 1
            self.progress.emit(done, total)
            self.current.emit(f"{sw.name} {sw.version}")

        findings, items, errors = vscan.scan(self.cfg, items=items, progress=on_app, cancel=self.cancel)
        summary.apps_checked = len(items)
        summary.errors.extend(errors)
        for f in findings:
            emit_finding(f)


class UpdateWorker(QObject):
    message = Signal(str)
    finished = Signal(bool, str)  # ok, message

    def __init__(self, cfg: Config, force: bool = False):
        super().__init__()
        self.cfg = cfg
        self.force = force

    def run(self) -> None:
        from malify.updater import update

        try:
            m = update(self.cfg, force=self.force, log=self.message.emit)
            self.finished.emit(True, f"Definitions {m.get('version', '')} installed")
        except Exception as exc:
            self.finished.emit(False, str(exc))


class FixWorker(QObject):
    output = Signal(str)
    finished = Signal(bool, str)

    def __init__(self, plan):
        super().__init__()
        self.plan = plan

    def run(self) -> None:
        from malify.fixes import winget_upgrade

        ok, msg = winget_upgrade(self.plan, on_output=self.output.emit)
        self.finished.emit(ok, msg)


class WatchWorker(QObject):
    finding = Signal(object)
    failed = Signal(str)

    def __init__(self, cfg: Config):
        super().__init__()
        self.cfg = cfg
        self.stop_event = threading.Event()

    def stop(self) -> None:
        self.stop_event.set()

    def run(self) -> None:
        from malify.malware.scanner import MalwareScanner
        from malify.malware.watcher import watch

        try:
            watch(MalwareScanner(self.cfg), self.cfg.watch_paths, self.finding.emit,
                  auto_quarantine=True, stop_event=self.stop_event)
        except Exception as exc:
            self.failed.emit(str(exc))
