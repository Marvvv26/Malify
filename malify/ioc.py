"""IOC sweep: paste or import indicators from an investigation and hunt for them locally."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from malify.config import IS_WINDOWS
from malify.findings import Finding

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DOMAIN_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.IGNORECASE)
FILENAME_RE = re.compile(r"\b[\w\-.]{1,120}\.(?:exe|dll|ps1|bat|cmd|vbs|js|jse|hta|scr|lnk|msi|iso|zip|rar|"
                         r"7z|docm|xlsm|one|py|sh|elf|bin|jar)\b", re.IGNORECASE)
# Common "domains" that are really file names or noise.
NOT_DOMAINS = re.compile(r"\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|lnk|msi|zip|rar|7z|txt|log|json|xml|csv|py|sh|"
                         r"docx?|xlsx?|pdf|png|jpg)$", re.IGNORECASE)


@dataclass
class IOCSet:
    sha256: set[str] = field(default_factory=set)
    sha1: set[str] = field(default_factory=set)
    md5: set[str] = field(default_factory=set)
    ips: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    filenames: set[str] = field(default_factory=set)

    def count(self) -> int:
        return sum(len(s) for s in (self.sha256, self.sha1, self.md5, self.ips, self.domains, self.filenames))

    def summary(self) -> str:
        parts = [(len(self.sha256) + len(self.sha1) + len(self.md5), "hash", "hashes"),
                 (len(self.ips), "IP", "IPs"), (len(self.domains), "domain", "domains"),
                 (len(self.filenames), "file name", "file names")]
        return ", ".join(f"{n} {one if n == 1 else many}" for n, one, many in parts if n) or "no indicators"


def refang(text: str) -> str:
    return (text.replace("hxxps://", "https://").replace("hxxp://", "http://").replace("[.]", ".")
            .replace("(.)", ".").replace("{.}", ".").replace("[:]", ":").replace("[@]", "@"))


def parse(text: str) -> IOCSet:
    text = refang(text)
    s = IOCSet()
    for tok in re.findall(r"\b[a-fA-F0-9]{32,64}\b", text):
        tok = tok.lower()
        {64: s.sha256, 40: s.sha1, 32: s.md5}.get(len(tok), set()).add(tok)
    for tok in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F:]{2,}:[0-9a-fA-F:]+\b", text):
        try:
            ip = ipaddress.ip_address(tok)
        except ValueError:
            continue
        if not (ip.is_private or ip.is_loopback or ip.is_unspecified):
            s.ips.add(str(ip))
    for name in FILENAME_RE.findall(text):
        s.filenames.add(name.strip().lower())
    for d in DOMAIN_RE.findall(text):
        d = d.lower().rstrip(".")
        if not NOT_DOMAINS.search(d) and not re.fullmatch(r"[\d.]+", d):
            s.domains.add(d)
    return s


def parse_file(path: str | Path) -> IOCSet:
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    if str(path).lower().endswith(".json"):
        try:  # STIX / MISP-ish JSON: just flatten all string values
            data = json.loads(raw)
            strings: list[str] = []

            def walk(o):
                if isinstance(o, dict):
                    for v in o.values():
                        walk(v)
                elif isinstance(o, list):
                    for v in o:
                        walk(v)
                elif isinstance(o, str):
                    strings.append(o)
            walk(data)
            raw = "\n".join(strings)
        except ValueError:
            pass
    return parse(raw)


def _hashes(path: str, want: set[str]) -> dict[str, str]:
    algos = {a: hashlib.new(a) for a in want}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            for h in algos.values():
                h.update(chunk)
    return {a: h.hexdigest() for a, h in algos.items()}


def dns_cache() -> list[tuple[str, str]]:
    """(name, data) pairs from the Windows DNS client cache."""
    if not IS_WINDOWS:
        return []
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-Command",
                            "Get-DnsClientCache | Select-Object Entry,Data | ConvertTo-Json -Compress"],
                           capture_output=True, text=True, timeout=60, creationflags=_NO_WINDOW)
        data = json.loads(r.stdout) if r.stdout.strip() else []
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    data = data if isinstance(data, list) else [data]
    return [(str(d.get("Entry", "")).lower(), str(d.get("Data", ""))) for d in data]


def hosts_file_entries() -> list[tuple[str, str]]:
    p = Path(os.path.expandvars(r"%SystemRoot%\System32\drivers\etc\hosts")) if IS_WINDOWS else Path("/etc/hosts")
    out = []
    try:
        for line in p.read_text(errors="replace").splitlines():
            parts = line.split("#")[0].split()
            if len(parts) >= 2:
                out.extend((h.lower(), parts[0]) for h in parts[1:])
    except OSError:
        pass
    return out


def sweep(iocs: IOCSet, file_scanner, roots: list[str], progress: Callable[[str], None] | None = None,
          cancel=None) -> list[Finding]:
    from malify.malware.network import connections

    findings: list[Finding] = []
    want = {a for a, s in (("sha256", iocs.sha256), ("sha1", iocs.sha1), ("md5", iocs.md5)) if s}
    sets = {"sha256": iocs.sha256, "sha1": iocs.sha1, "md5": iocs.md5}

    def match_domain(name: str) -> str | None:
        name = name.lower().rstrip(".")
        for d in iocs.domains:
            if name == d or name.endswith("." + d):
                return d
        return None

    # 1. Live network connections and DNS cache / hosts file (fast, do first)
    if iocs.ips or iocs.domains:
        if progress:
            progress("Checking network connections and DNS cache")
        for c in connections():
            if c.remote_ip in iocs.ips:
                findings.append(Finding("ioc", "critical", f"{c.process} is connected to IOC IP {c.remote_ip}",
                                        f"{c.process} (PID {c.pid}) -> {c.remote_ip}:{c.remote_port}",
                                        f"IOC.IP.{c.remote_ip}",
                                        details={"ioc": c.remote_ip, "type": "ip", "where": "active connection",
                                                 "pid": c.pid, "executable": c.exe}))
        for name, data in dns_cache() + hosts_file_entries():
            hit = match_domain(name)
            ip_hit = data if data in iocs.ips else None
            if hit or ip_hit:
                ind = hit or ip_hit
                findings.append(Finding("ioc", "high", f"IOC {'domain' if hit else 'IP'} {ind} was resolved on "
                                        "this PC", f"DNS: {name} -> {data}", f"IOC.DNS.{ind}",
                                        details={"ioc": ind, "type": "domain" if hit else "ip",
                                                 "where": "DNS cache / hosts file", "record": f"{name} {data}"}))

    # 2. Running process images
    if want:
        import psutil
        seen = set()
        for p in psutil.process_iter(["pid", "name", "exe"]):
            exe = p.info.get("exe")
            if not exe or exe in seen or not os.path.isfile(exe):
                continue
            seen.add(exe)
            try:
                hs = _hashes(exe, want)
            except OSError:
                continue
            for algo, val in hs.items():
                if val in sets[algo]:
                    findings.append(Finding("ioc", "critical", f"Running process matches IOC hash ({algo})",
                                            f"{p.info.get('name')} (PID {p.info['pid']})", f"IOC.Hash.{val}",
                                            sha256=hs.get("sha256"),
                                            details={"ioc": val, "type": algo, "where": "running process",
                                                     "pid": p.info["pid"], "executable": exe}))

    # 3. Files on disk (hashes and file names)
    if want or iocs.filenames:
        for path in file_scanner.iter_files(roots):
            if cancel is not None and cancel.is_set():
                break
            sp = str(path)
            if progress:
                progress(sp)
            base = os.path.basename(sp).lower()
            if base in iocs.filenames:
                findings.append(Finding("ioc", "medium", f"File name matches IOC: {base}", sp, f"IOC.FileName.{base}",
                                        details={"ioc": base, "type": "filename", "where": "file system"}))
            if not want:
                continue
            try:
                if path.stat().st_size > file_scanner.cfg.max_file_size_mb * 1024 * 1024:
                    continue
                hs = _hashes(sp, want)
            except OSError:
                continue
            for algo, val in hs.items():
                if val in sets[algo]:
                    findings.append(Finding("ioc", "critical", f"File matches IOC hash ({algo})", sp,
                                            f"IOC.Hash.{val}", sha256=hs.get("sha256"),
                                            details={"ioc": val, "type": algo, "where": "file system"}))
    return findings
