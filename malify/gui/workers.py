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
    processes: bool = True
    extensions: bool = True
    network: bool = True
    posture: bool = True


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
    posture: list[dict] = field(default_factory=list)   # all posture checks, passed or not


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
                if summary.findings and not self.cancel.is_set():
                    from malify import signing
                    self.phase.emit("Verifying digital signatures of flagged files")
                    self.progress.emit(0, 0)
                    try:
                        signing.apply_to_findings(summary.findings)
                    except Exception as exc:
                        summary.errors.append(f"Signature check: {exc}")
                self.stats.emit(summary.files_scanned, found)

            system = o.kind != "custom"   # custom scans only look at the chosen files

            def phase(enabled: bool, name: str, fn) -> None:
                """Run one check; a failure is reported but never stops the other checks."""
                if not (enabled and system) or self.cancel.is_set():
                    return
                try:
                    fn()
                except Exception as exc:
                    summary.errors.append(f"{name}: {type(exc).__name__}: {exc}")
                self.stats.emit(summary.files_scanned, found)

            def processes():
                from malify.malware.processes import scan_processes
                self.phase.emit("Checking running processes and loaded modules")
                self.progress.emit(0, 0)
                for f in scan_processes(scanner, progress=self.current.emit, cancel=self.cancel):
                    emit_finding(f)

            def startup():
                self.phase.emit("Checking startup items, services and scheduled tasks")
                self.progress.emit(0, 0)
                self.current.emit("")
                for f in scan_persistence(scanner):
                    emit_finding(f)

            def extensions():
                from malify.malware.extensions import scan_extensions
                self.phase.emit("Checking browser extensions")
                self.current.emit("Chrome, Edge, Brave, Firefox…")
                for f in scan_extensions(self.cfg.definitions_dir):
                    emit_finding(f)

            def network():
                from malify.malware.network import scan_network
                self.phase.emit("Checking network connections")
                self.current.emit("")
                for f in scan_network(self.cfg.definitions_dir):
                    emit_finding(f)

            def settings():
                from malify import posture
                self.phase.emit("Checking Windows security settings")
                self.current.emit("Defender, firewall, BitLocker, Secure Boot, UAC, SMBv1, RDP…")
                results = posture.run_checks()
                summary.posture = [r.__dict__ for r in results]
                for f in posture.to_findings(results):
                    emit_finding(f)

            phase(o.processes, "Running processes", processes)
            phase(o.persistence, "Startup items", startup)
            phase(o.extensions, "Browser extensions", extensions)
            phase(o.network, "Network connections", network)
            phase(o.posture, "Windows security settings", settings)
            phase(o.vulnerabilities, "Vulnerable software", lambda: self._vuln_phase(summary, emit_finding))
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


class CallWorker(QObject):
    """Run any blocking callable off the UI thread: finished(ok, result_or_error)."""
    finished = Signal(bool, object)

    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn, self.args, self.kwargs = fn, args, kwargs

    def run(self) -> None:
        try:
            self.finished.emit(True, self.fn(*self.args, **self.kwargs))
        except Exception as exc:
            self.finished.emit(False, f"{exc}")


class IOCWorker(QObject):
    current = Signal(str)
    finished = Signal(bool, object)

    def __init__(self, cfg: Config, iocs, roots: list[str]):
        super().__init__()
        self.cfg, self.iocs, self.roots = cfg, iocs, roots
        self.cancel = threading.Event()
        self._last = 0.0

    def stop(self) -> None:
        self.cancel.set()

    def run(self) -> None:
        from malify.ioc import sweep
        from malify.malware.scanner import MalwareScanner

        def progress(msg):
            now = time.monotonic()
            if now - self._last > 0.1:
                self._last = now
                self.current.emit(msg)
        try:
            self.finished.emit(True, sweep(self.iocs, MalwareScanner(self.cfg), self.roots, progress, self.cancel))
        except Exception as exc:
            self.finished.emit(False, str(exc))


class UpdateAllWorker(QObject):
    """Run winget for several apps one after another."""
    item = Signal(int, int, str)      # index, total, app name
    output = Signal(str)
    finished = Signal(object)         # list of (name, ok, message)

    def __init__(self, jobs: list[tuple[str, object]]):
        super().__init__()
        self.jobs = jobs
        self.cancel = threading.Event()

    def run(self) -> None:
        from malify.fixes import winget_upgrade

        results = []
        for i, (name, plan) in enumerate(self.jobs):
            if self.cancel.is_set():
                break
            self.item.emit(i + 1, len(self.jobs), name)
            ok, msg = winget_upgrade(plan, on_output=self.output.emit)
            results.append((name, ok, msg.splitlines()[0] if msg else ""))
        self.finished.emit(results)


class VTWorker(QObject):
    """Look up (or upload then look up) files on VirusTotal, one after another."""
    result = Signal(str, object)     # finding id, summary dict
    error = Signal(str, str)         # finding id, message
    status = Signal(str)
    finished = Signal()

    def __init__(self, cfg: Config, jobs: list[tuple[str, str]], upload_path: str | None = None,
                 force: bool = False):
        super().__init__()
        self.cfg, self.jobs, self.upload_path, self.force = cfg, jobs, upload_path, force
        self.cancel = threading.Event()

    def stop(self) -> None:
        self.cancel.set()

    def run(self) -> None:
        from malify.virustotal import VTClient, VTError

        try:
            client = VTClient(self.cfg.vt_key(), self.cfg.cache_dir)
        except VTError as exc:
            for fid, _ in self.jobs:
                self.error.emit(fid, str(exc))
            self.finished.emit()
            return
        wait = lambda s: self.status.emit(f"VirusTotal rate limit - waiting {s}s (free keys: 4 lookups/min)")  # noqa: E731
        for i, (fid, sha) in enumerate(self.jobs):
            if self.cancel.is_set():
                break
            try:
                if self.upload_path:
                    self.status.emit("Uploading to VirusTotal…")
                    aid = client.upload(self.upload_path, on_wait=wait)
                    self.status.emit("Uploaded - waiting for VirusTotal to analyse it (usually 1-3 minutes)…")
                    res = client.wait_for_analysis(aid, sha, on_status=lambda st: self.status.emit(
                        f"VirusTotal analysis: {st}…" if isinstance(st, str) else f"waiting {st}s…"))
                else:
                    if len(self.jobs) > 1:
                        self.status.emit(f"VirusTotal: checking {i + 1} of {len(self.jobs)}…")
                    res = client.lookup(sha, use_cache=not self.force, on_wait=wait)
                self.result.emit(fid, res)
            except VTError as exc:
                self.error.emit(fid, str(exc))
                if "quota" in str(exc).lower() or "API key" in str(exc):
                    break
            except Exception as exc:
                self.error.emit(fid, f"{type(exc).__name__}: {exc}")
        self.status.emit("")
        self.finished.emit()
