"""Installed software inventory for Windows, Linux and Python environments."""

from __future__ import annotations

import platform
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from malify.config import IS_LINUX, IS_WINDOWS


@dataclass
class Software:
    name: str
    version: str
    publisher: str = ""
    source: str = ""            # windows-registry | dpkg | rpm | apk | pypi | os
    ecosystem: str = ""         # OSV ecosystem, if applicable
    extra: dict = field(default_factory=dict)

    def key(self) -> str:
        return f"{self.source}:{self.name}:{self.version}"


# ------------------------------------------------------------------- Windows
def windows_software() -> list[Software]:
    import winreg  # type: ignore

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM64"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM32"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
    ]
    seen: set[tuple[str, str]] = set()
    items: list[Software] = []
    for hive, path, label in roots:
        try:
            root = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        def val(name: str):
                            try:
                                return winreg.QueryValueEx(k, name)[0]
                            except OSError:
                                return None
                        name = val("DisplayName")
                        if not name or val("SystemComponent") == 1 or val("ParentKeyName"):
                            continue
                        version = str(val("DisplayVersion") or "")
                        ident = (str(name).strip(), version)
                        if ident in seen:
                            continue
                        seen.add(ident)
                        items.append(Software(str(name).strip(), version, str(val("Publisher") or ""),
                                              "windows-registry", extra={"hive": label,
                                                                         "install_location": val("InstallLocation") or ""}))
                except OSError:
                    continue
    return items


def windows_os() -> Software | None:
    import winreg  # type: ignore

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows NT\CurrentVersion") as k:
            def val(n):
                try:
                    return winreg.QueryValueEx(k, n)[0]
                except OSError:
                    return None
            build = str(val("CurrentBuild") or val("CurrentBuildNumber") or "")
            ubr = val("UBR") or 0
            product = str(val("ProductName") or "Windows")
            display = str(val("DisplayVersion") or val("ReleaseId") or "")
            installation = str(val("InstallationType") or "")
    except OSError:
        return None
    # Windows 11 still reports "Windows 10" in ProductName; build >= 22000 is Windows 11.
    if build.isdigit() and int(build) >= 22000 and "Server" not in product:
        product = product.replace("Windows 10", "Windows 11")
    return Software(product, f"10.0.{build}.{ubr}", "Microsoft Corporation", "os",
                    extra={"display_version": display, "build": build, "ubr": ubr,
                           "installation_type": installation, "arch": platform.machine()})


# --------------------------------------------------------------------- Linux
def read_os_release() -> dict[str, str]:
    data: dict[str, str] = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        if Path(p).exists():
            for line in Path(p).read_text(errors="replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    data[k] = v.strip().strip('"')
            break
    return data


def osv_ecosystem_for_distro(osr: dict[str, str]) -> str | None:
    distro = osr.get("ID", "").lower()
    ver = osr.get("VERSION_ID", "")
    if distro == "debian" and ver:
        return f"Debian:{ver.split('.')[0]}"
    if distro == "ubuntu" and ver:
        return f"Ubuntu:{ver}:LTS" if "LTS" in osr.get("VERSION", "") else f"Ubuntu:{ver}"
    if distro == "alpine" and ver:
        return "Alpine:v" + ".".join(ver.split(".")[:2])
    if distro == "almalinux" and ver:
        return f"AlmaLinux:{ver.split('.')[0]}"
    if distro == "rocky" and ver:
        return f"Rocky Linux:{ver.split('.')[0]}"
    return None


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def linux_software() -> list[Software]:
    osr = read_os_release()
    eco = osv_ecosystem_for_distro(osr) or ""
    items: list[Software] = []
    out = _run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${source:Package}\t${db:Status-Abbrev}\n"])
    if out:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 4 or not parts[3].startswith("ii"):
                continue
            pkg, ver, src = parts[0], parts[1], parts[2] or parts[0]
            # OSV's Debian/Ubuntu data is keyed by *source* package name.
            items.append(Software(src, ver, "", "dpkg", eco, extra={"binary_package": pkg}))
        return _dedupe(items)
    out = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{VENDOR}\n"])
    if out:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0] != "gpg-pubkey":
                ver = parts[1][2:] if parts[1].startswith("0:") else parts[1]
                items.append(Software(parts[0], ver, parts[2] if len(parts) > 2 else "", "rpm", eco))
        return items
    out = _run(["apk", "info", "-v"])
    for line in out.splitlines():
        m = re.match(r"^(.+)-([^-]+-r\d+)$", line.strip())
        if m:
            items.append(Software(m.group(1), m.group(2), "", "apk", eco))
    return items


def _dedupe(items: list[Software]) -> list[Software]:
    seen: dict[tuple[str, str], Software] = {}
    for s in items:
        k = (s.name, s.version)
        if k in seen:
            seen[k].extra.setdefault("binary_packages", [seen[k].extra.get("binary_package")]).append(
                s.extra.get("binary_package"))
        else:
            seen[k] = s
    return list(seen.values())


# ------------------------------------------------------------------- Python
def python_packages() -> list[Software]:
    from importlib import metadata

    items = []
    seen = set()
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        items.append(Software(name, dist.version, "", "pypi", "PyPI"))
    return items


def collect(include_python: bool = False) -> list[Software]:
    items: list[Software] = []
    if IS_WINDOWS:
        os_item = windows_os()
        if os_item:
            items.append(os_item)
        items.extend(windows_software())
    elif IS_LINUX:
        items.extend(linux_software())
    if include_python:
        items.extend(python_packages())
    return items
