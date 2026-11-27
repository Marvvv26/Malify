"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import string
import sys
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from malify import __version__
from malify.config import IS_WINDOWS, Config, load_config, save_config
from malify.findings import SEVERITY_ORDER, Finding

BANNER = f"Malify {__version__} - anti-malware & vulnerability scanner"


def _console():
    from rich.console import Console
    return Console(highlight=False)


def quick_scan_paths() -> list[str]:
    home = Path.home()
    paths = [home / "Downloads", home / "Desktop", home / "Documents"]
    if IS_WINDOWS:
        for var in ("TEMP", "APPDATA", "PUBLIC"):
            if os.environ.get(var):
                paths.append(Path(os.environ[var]))
        paths.append(Path(os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp")))
    else:
        paths += [Path("/tmp"), Path("/var/tmp"), Path("/dev/shm"), home / ".config" / "autostart"]
    return [str(p) for p in paths if p.exists()]


def full_scan_paths() -> list[str]:
    if IS_WINDOWS:
        return [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    return ["/"]


def write_reports(args, cfg: Config, findings: list[Finding], kind: str, meta: dict) -> None:
    from malify import report

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    outputs = []
    json_out = args.json or (cfg.reports_dir / f"{kind}-{stamp}.json")
    outputs.append(report.to_json(findings, json_out, meta))
    if args.html:
        outputs.append(report.to_html(findings, args.html, meta))
    if args.jsonl:
        outputs.append(report.to_jsonl(findings, args.jsonl))
    for o in outputs:
        print(f"Report: {o}")


def exit_code(findings: list[Finding], threshold: str) -> int:
    t = SEVERITY_ORDER[threshold]
    return 1 if any(f.rank >= t for f in findings) else 0


# ----------------------------------------------------------------- commands
def cmd_scan(args, cfg: Config) -> int:
    from malify.malware.persistence import scan_persistence
    from malify.malware.scanner import MalwareScanner
    from malify.report import print_findings

    console = _console()
    scanner = MalwareScanner(cfg)
    status = scanner.engine_status()
    console.print(f"[bold]{BANNER}[/]")
    console.print(f"Engines: {status['hash_signatures']:,} hash signatures, "
                  f"{status['yara_rule_files']} YARA rule files"
                  + (", ClamAV" if status["clamav"] else ""))
    if status["hash_signatures"] == 0:
        console.print("[yellow]No hash definitions installed - run `malify update` for full coverage.[/]")

    if args.paths:
        roots = args.paths
    elif args.full:
        roots = full_scan_paths()
    else:
        roots = quick_scan_paths()
    console.print("Scanning: " + ", ".join(roots))

    start = time.monotonic()
    with console.status("Scanning...") as st:
        def progress(p: Path):
            if scanner.stats.files_scanned % 50 == 0:
                st.update(f"Scanning ({scanner.stats.files_scanned:,} files) {str(p)[-80:]}")
        findings = scanner.scan_paths(roots, auto_quarantine=args.quarantine, progress=progress)
        if findings:
            from malify import signing
            st.update("Verifying digital signatures of flagged files...")
            signing.apply_to_findings(findings)
        if not args.no_persistence and not args.paths:
            st.update("Checking autostart/persistence locations...")
            findings += scan_persistence(scanner)
    elapsed = time.monotonic() - start
    s = scanner.stats
    console.print(f"Scanned {s.files_scanned:,} files ({s.bytes_scanned / 1_048_576:,.0f} MB) in {elapsed:.0f}s; "
                  f"skipped {s.files_skipped:,}; {len(s.errors)} unreadable")
    print_findings(findings, console)
    write_reports(args, cfg, findings, "malware", {"roots": roots, "files_scanned": s.files_scanned,
                                                    "engines": status})
    return exit_code(findings, args.fail_on)


def cmd_persistence(args, cfg: Config) -> int:
    from malify.malware.persistence import scan_persistence
    from malify.malware.scanner import MalwareScanner
    from malify.report import print_findings

    findings = scan_persistence(MalwareScanner(cfg), include_all=args.all)
    print_findings(findings, _console())
    write_reports(args, cfg, findings, "persistence", {})
    return exit_code(findings, args.fail_on)


def cmd_vuln(args, cfg: Config) -> int:
    from malify.report import print_findings
    from malify.vuln import inventory
    from malify.vuln import scanner as vscan

    console = _console()
    console.print(f"[bold]{BANNER}[/]")
    if args.inventory:
        items = inventory.collect(include_python=args.python)
        for s in sorted(items, key=lambda x: x.name.lower()):
            print(f"{s.source:17} {s.name}  {s.version}  {s.publisher}")
        print(f"\n{len(items)} items")
        return 0
    if not cfg.nvd_key():
        console.print("[dim]Tip: set MALIFY_NVD_API_KEY (free from nvd.nist.gov) to make Windows lookups ~10x faster.[/]")
    with console.status("Collecting installed software...") as st:
        def progress(sw):
            st.update(f"Checking NVD: {sw.name} {sw.version}")
        findings, items, errors = vscan.scan(cfg, include_python=args.python, progress=progress)
    console.print(f"Checked {len(items)} installed packages/applications")
    if errors:
        console.print(f"[bold yellow]Warning: {len(errors)} lookup(s) failed - results are INCOMPLETE.[/]")
        for e in errors[:5]:
            console.print(f"  [yellow]{e[:200]}[/]")
    print_findings(findings, console)
    kev_total = sum(len(f.details.get("kev", [])) for f in findings)
    if kev_total:
        console.print(f"[bold red]{kev_total} vulnerabilities are on the CISA Known Exploited list - patch these first.[/]")
    write_reports(args, cfg, findings, "vuln", {"items_checked": len(items), "lookup_errors": len(errors)})
    if errors and not findings:
        return 2
    return exit_code(findings, args.fail_on)


def cmd_posture(args, cfg: Config) -> int:
    from malify import posture
    from malify.report import print_findings

    results = posture.run_checks()
    if not results:
        print("Security settings checks are only available on Windows.")
        return 0
    for r in results:
        mark = "PASS" if r.passed else ("FAIL" if r.passed is False else " ?  ")
        print(f"[{mark}] {r.title}: {r.detail}")
    findings = posture.to_findings(results)
    print()
    print_findings(findings, _console())
    write_reports(args, cfg, findings, "posture", {})
    return exit_code(findings, args.fail_on)


def cmd_system(args, cfg: Config) -> int:
    """Running processes, browser extensions and network connections."""
    from malify.malware.extensions import scan_extensions
    from malify.malware.network import scan_network
    from malify.malware.processes import scan_processes
    from malify.malware.scanner import MalwareScanner
    from malify.report import print_findings

    findings = scan_processes(MalwareScanner(cfg)) + scan_extensions(cfg.definitions_dir) + \
        scan_network(cfg.definitions_dir)
    print_findings(findings, _console())
    write_reports(args, cfg, findings, "system", {})
    return exit_code(findings, args.fail_on)


def cmd_ioc(args, cfg: Config) -> int:
    from malify import ioc
    from malify.malware.scanner import MalwareScanner
    from malify.report import print_findings

    iocs = ioc.parse_file(args.file)
    print(f"Loaded {iocs.summary()} from {args.file}")
    roots = args.paths or (full_scan_paths() if args.full else quick_scan_paths())
    findings = ioc.sweep(iocs, MalwareScanner(cfg), roots)
    print_findings(findings, _console())
    write_reports(args, cfg, findings, "ioc", {"indicators": iocs.summary()})
    return exit_code(findings, args.fail_on)


def cmd_timeline(args, cfg: Config) -> int:
    from malify import timeline

    events = timeline.build(days=args.days, own_dir=str(cfg.data_dir))
    for e in events:
        if args.suspicious and not e.suspicious:
            continue
        flag = "!" if e.suspicious else " "
        print(f"{flag} {timeline.fmt_ts(e.ts)}  {e.kind:15} {e.item}  {e.detail}")
    print(f"\n{len(events)} events in the last {args.days} day(s)")
    return 0


def cmd_vt(args, cfg: Config) -> int:
    from malify.malware.hashdb import sha256_file
    from malify.virustotal import VTClient, VTError, verdict

    target = args.target
    sha = target.lower() if len(target) == 64 and all(c in "0123456789abcdefABCDEF" for c in target) \
        else sha256_file(target)
    try:
        vt = VTClient(cfg.vt_key(), cfg.cache_dir).lookup(sha, on_wait=lambda s: print(f"(rate limit, waiting {s}s)"))
    except VTError as exc:
        print(f"[x] {exc}", file=sys.stderr)
        return 2
    level, sentence = verdict(vt)
    print(f"{sha}\n{level.upper()}: {sentence}")
    for eng, res in vt.get("detections", []):
        print(f"  {eng}: {res}")
    if vt.get("signature"):
        print("Signature (VirusTotal):", vt["signature"])
    print(vt.get("link", ""))
    return 1 if level == "malicious" else 0


def cmd_watch(args, cfg: Config) -> int:
    from malify.malware.scanner import MalwareScanner
    from malify.malware.watcher import watch
    from malify.report import to_jsonl

    console = _console()
    paths = args.paths or cfg.watch_paths
    console.print(f"[bold]{BANNER}[/]\nWatching: {', '.join(paths)}  (Ctrl+C to stop)")
    scanner = MalwareScanner(cfg)

    def on_finding(f: Finding):
        style = "bold red" if f.rank >= 3 else "yellow"
        console.print(f"[{style}]{f.severity.upper()}[/] {f.detection} -> {f.target} "
                      f"{f.details.get('action', '')}")
        to_jsonl([f], args.jsonl or cfg.reports_dir / "watch.jsonl")

    try:
        watch(scanner, paths, on_finding, auto_quarantine=not args.no_quarantine)
    except KeyboardInterrupt:
        pass
    return 0


def cmd_update(args, cfg: Config) -> int:
    from malify.updater import UpdateError, update

    try:
        update(cfg, force=args.force)
    except UpdateError as exc:
        print(f"[x] Update failed: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[x] Update failed: {exc}", file=sys.stderr)
        return 2
    return 0


def cmd_quarantine(args, cfg: Config) -> int:
    from malify.malware.quarantine import Quarantine

    q = Quarantine(cfg.quarantine_dir)
    if args.action == "list":
        items = q.list()
        for i in items:
            print(f"{i['id']}  {i['quarantined_at']}  {i['reason']}\n    {i['original_path']}  sha256={i['sha256']}")
        print(f"{len(items)} item(s) in quarantine")
    elif args.action == "restore":
        print(f"Restored to {q.restore(args.id, args.to)}")
        print("Tip: add its SHA256 to allow_hashes if this was a false positive.")
    elif args.action == "delete":
        q.delete(args.id)
        print("Deleted")
    elif args.action == "purge":
        print(f"Purged {q.purge()} item(s)")
    return 0


def cmd_status(args, cfg: Config) -> int:
    from malify.malware.scanner import MalwareScanner
    from malify.updater import local_manifest

    m = local_manifest(cfg) or {}
    status = MalwareScanner(cfg).engine_status()
    print(BANNER)
    print(f"Data dir:            {cfg.data_dir}")
    print(f"Definitions version: {m.get('version', 'none installed')}")
    print(f"Definitions built:   {m.get('generated', '-')}")
    print(f"Hash signatures:     {status['hash_signatures']:,}")
    print(f"YARA rule files:     {status['yara_rule_files']} (engine {'OK' if status['yara_available'] else 'unavailable'})")
    print(f"ClamAV:              {'enabled' if status['clamav'] else 'off'}")
    for e in status["yara_errors"]:
        print(f"  ! {e}")
    return 0


def cmd_config(args, cfg: Config) -> int:
    if args.action == "show":
        print(json.dumps(asdict(cfg), indent=2))
    elif args.action == "init":
        print(f"Wrote {save_config(cfg)}")
    elif args.action == "set":
        if not hasattr(cfg, args.key):
            print(f"Unknown key {args.key}", file=sys.stderr)
            return 2
        current = getattr(cfg, args.key)
        value: object = args.value
        if isinstance(current, bool):
            value = args.value.lower() in ("1", "true", "yes", "on")
        elif isinstance(current, int):
            value = int(args.value)
        elif isinstance(current, list):
            value = [v.strip() for v in args.value.split(",") if v.strip()]
        setattr(cfg, args.key, value)
        print(f"Wrote {save_config(cfg)}")
    elif args.action == "allow":
        cfg.allow_hashes = sorted(set(cfg.allow_hashes) | {args.key.lower()})
        print(f"Allow-listed {args.key}; wrote {save_config(cfg)}")
    elif args.action == "exclude":
        cfg.exclude_paths = sorted(set(cfg.exclude_paths) | {args.key})
        print(f"Excluded {args.key}; wrote {save_config(cfg)}")
    return 0


# -------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="malify", description=BANNER)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    def add_report_args(sp):
        sp.add_argument("--json", type=Path, help="write JSON report here (default: data dir)")
        sp.add_argument("--html", type=Path, help="also write an HTML report")
        sp.add_argument("--jsonl", type=Path, help="append findings as JSON lines (for Sentinel ingestion)")
        sp.add_argument("--fail-on", default="high", choices=list(SEVERITY_ORDER),
                        help="exit code 1 if any finding at/above this severity (default: high)")

    s = sub.add_parser("scan", help="scan files for malware (quick scan by default)")
    s.add_argument("paths", nargs="*", help="files/folders to scan (default: quick-scan locations)")
    s.add_argument("--full", action="store_true", help="scan all local drives")
    s.add_argument("--quarantine", action="store_true", help="quarantine high/critical malware detections")
    s.add_argument("--no-persistence", action="store_true", help="skip autostart/persistence checks")
    add_report_args(s)
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("persistence", help="check autostart/persistence locations")
    s.add_argument("--all", action="store_true", help="list every autostart entry, not just suspicious ones")
    add_report_args(s)
    s.set_defaults(func=cmd_persistence)

    s = sub.add_parser("vuln", help="scan installed software for known vulnerabilities")
    s.add_argument("--python", action="store_true", help="also check installed Python packages")
    s.add_argument("--inventory", action="store_true", help="just list installed software")
    add_report_args(s)
    s.set_defaults(func=cmd_vuln)

    s = sub.add_parser("posture", help="check Windows security settings (Defender, firewall, BitLocker...)")
    add_report_args(s)
    s.set_defaults(func=cmd_posture)

    s = sub.add_parser("system", help="check running processes, browser extensions and network connections")
    add_report_args(s)
    s.set_defaults(func=cmd_system)

    s = sub.add_parser("ioc", help="sweep this PC for indicators (hashes, IPs, domains, file names) from a file")
    s.add_argument("file", help="text/CSV/JSON file containing indicators")
    s.add_argument("paths", nargs="*", help="folders to search (default: quick-scan locations)")
    s.add_argument("--full", action="store_true", help="search all local drives")
    add_report_args(s)
    s.set_defaults(func=cmd_ioc)

    s = sub.add_parser("vt", help="look up a file or SHA256 on VirusTotal (needs vt_api_key)")
    s.add_argument("target", help="file path or SHA256")
    s.set_defaults(func=cmd_vt)

    s = sub.add_parser("timeline", help="what appeared on this PC recently")
    s.add_argument("--days", type=int, default=7)
    s.add_argument("--suspicious", action="store_true", help="only show suspicious events")
    s.set_defaults(func=cmd_timeline)

    s = sub.add_parser("watch", help="near-real-time protection for folders (Downloads/Desktop by default)")
    s.add_argument("paths", nargs="*")
    s.add_argument("--no-quarantine", action="store_true", help="detect only, don't quarantine")
    s.add_argument("--jsonl", type=Path)
    s.set_defaults(func=cmd_watch)

    s = sub.add_parser("update", help="download the latest detection definitions")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_update)

    s = sub.add_parser("quarantine", help="manage quarantined files")
    s.add_argument("action", choices=["list", "restore", "delete", "purge"])
    s.add_argument("id", nargs="?")
    s.add_argument("--to", help="restore to a different path")
    s.set_defaults(func=cmd_quarantine)

    s = sub.add_parser("status", help="show engine and definitions status")
    s.set_defaults(func=cmd_status)

    s = sub.add_parser("gui", help="open the Malify desktop app")
    s.set_defaults(func=lambda args, cfg: __import__("malify.gui.window", fromlist=["main"]).main(["malify"]))

    s = sub.add_parser("config", help="show/edit configuration")
    s.add_argument("action", choices=["show", "init", "set", "allow", "exclude"],
                   help="set KEY VALUE | allow SHA256 | exclude PATH")
    s.add_argument("key", nargs="?")
    s.add_argument("value", nargs="?")
    s.set_defaults(func=cmd_config)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "action", None) in ("restore", "delete") and not args.id:
        print("An item id is required", file=sys.stderr)
        return 2
    cfg = load_config()
    from malify import crash
    crash.install(cfg.data_dir)
    try:
        return args.func(args, cfg)
    except KeyboardInterrupt:
        return 130
