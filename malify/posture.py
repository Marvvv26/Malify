"""Windows security posture checks (no admin rights needed).

Each check returns a CheckResult; failed checks become findings of category "posture"
with a fix action: an ms-settings / control panel page, or an elevated PowerShell
command that the user confirms (and Windows asks UAC for).
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field

from malify.config import IS_WINDOWS
from malify.findings import Finding

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


@dataclass
class CheckResult:
    key: str
    title: str
    passed: bool | None          # None = couldn't determine
    severity: str                # severity if failed
    detail: str
    fix_text: str = ""
    fix_uri: str | None = None   # ms-settings:..., windowsdefender:..., or an exe
    fix_ps: str | None = None    # PowerShell to run elevated (after confirmation)
    weight: int = 5              # score impact when failed
    extra: dict = field(default_factory=dict)


def _reg(hive, path: str, name: str):
    import winreg  # type: ignore

    try:
        with winreg.OpenKey(hive, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def _reg_key_exists(hive, path: str) -> bool:
    import winreg  # type: ignore

    try:
        winreg.OpenKey(hive, path).Close()
        return True
    except OSError:
        return False


def _ps_json(script: str, timeout: int = 60):
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            f"{script} | ConvertTo-Json -Depth 3 -Compress"],
                           capture_output=True, text=True, timeout=timeout, creationflags=_NO_WINDOW)
        return json.loads(r.stdout) if r.stdout.strip() else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None


def windows_checks() -> list[CheckResult]:
    import winreg  # type: ignore

    HKLM = winreg.HKEY_LOCAL_MACHINE
    out: list[CheckResult] = []

    # --- Microsoft Defender (Get-MpComputerStatus works without admin)
    mp = _ps_json("Get-MpComputerStatus | Select-Object AMServiceEnabled,AntivirusEnabled,"
                  "RealTimeProtectionEnabled,IsTamperProtected,AntivirusSignatureAge,AMRunningMode") or {}
    pref = _ps_json("Get-MpPreference | Select-Object MAPSReporting,PUAProtection,"
                    "EnableNetworkProtection,DisableRealtimeMonitoring") or {}
    third_party = mp.get("AMRunningMode") in ("Passive Mode", "EDR Block Mode") or (mp and not mp.get("AMServiceEnabled"))
    if mp and not third_party:
        out.append(CheckResult("defender_rtp", "Microsoft Defender real-time protection",
                               bool(mp.get("RealTimeProtectionEnabled")), "critical",
                               "On" if mp.get("RealTimeProtectionEnabled") else "Real-time protection is OFF",
                               "Turn on Real-time protection in Windows Security", "windowsdefender://threat",
                               weight=20))
        out.append(CheckResult("defender_tamper", "Defender tamper protection", bool(mp.get("IsTamperProtected")),
                               "high", "On" if mp.get("IsTamperProtected") else
                               "Off - malware can switch Defender off", "Turn on Tamper Protection",
                               "windowsdefender://threatsettings", weight=8))
        age = mp.get("AntivirusSignatureAge")
        if isinstance(age, int):
            out.append(CheckResult("defender_sigs", "Defender signatures up to date", age <= 3, "medium",
                                   f"Signatures are {age} day(s) old", "Check for protection updates",
                                   "windowsdefender://threat", weight=4))
        if pref:
            maps = pref.get("MAPSReporting")
            out.append(CheckResult("defender_cloud", "Defender cloud-delivered protection", maps not in (0, None),
                                   "medium", "On" if maps else "Off - Defender can't use Microsoft's cloud lookups",
                                   "Turn on cloud-delivered protection", "windowsdefender://threatsettings",
                                   fix_ps="Set-MpPreference -MAPSReporting Advanced", weight=4))
            pua = pref.get("PUAProtection")
            out.append(CheckResult("defender_pua", "Block potentially unwanted apps (PUA)", pua in (1, 2), "low",
                                   "On" if pua == 1 else ("Audit mode" if pua == 2 else
                                                          "Off - adware/bundleware installers aren't blocked"),
                                   "Turn on PUA blocking", "windowsdefender://threatsettings",
                                   fix_ps="Set-MpPreference -PUAProtection Enabled", weight=2))
    elif third_party:
        out.append(CheckResult("defender_rtp", "Antivirus", True, "informational",
                               "Another antivirus product is active (Defender in passive mode)", weight=0))

    # --- Firewall
    fw = _ps_json("Get-NetFirewallProfile | Select-Object Name,Enabled")
    if fw is not None:
        profiles = fw if isinstance(fw, list) else [fw]
        off = [p.get("Name") for p in profiles if not p.get("Enabled")]
        out.append(CheckResult("firewall", "Windows Firewall", not off, "high",
                               "On for all network profiles" if not off else f"OFF for: {', '.join(off)}",
                               "Turn the firewall on", "windowsdefender://network",
                               fix_ps="Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
                               weight=12))

    # --- BitLocker (Shell property, readable without admin): 1=on, 3=encrypting, 2=off
    bl = _ps_json("(New-Object -ComObject Shell.Application).NameSpace('C:').Self."
                  "ExtendedProperty('System.Volume.BitLockerProtection')")
    if bl is not None:
        on = bl in (1, 3, 5)
        out.append(CheckResult("bitlocker", "Drive encryption (BitLocker) on C:", on, "medium",
                               "Encrypted" if bl == 1 else ("Encrypting" if bl in (3, 5) else
                                                            "Not encrypted - data is readable if the PC is stolen"),
                               "Turn on BitLocker / Device encryption", "ms-settings:deviceencryption", weight=6,
                               extra={"raw": bl}))

    # --- Secure Boot
    sb = _reg(HKLM, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
    if sb is not None:
        out.append(CheckResult("secureboot", "Secure Boot", sb == 1, "medium",
                               "On" if sb == 1 else "Off - bootkits can load before Windows",
                               "Enable Secure Boot in your PC's UEFI/BIOS settings (manufacturer specific)",
                               weight=5))

    # --- UAC
    lua = _reg(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    consent = _reg(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin")
    if lua is not None:
        ok = lua == 1 and consent != 0
        out.append(CheckResult("uac", "User Account Control (UAC)", ok, "high",
                               "On" if ok else ("Disabled" if lua == 0 else "Set to never notify"),
                               "Set UAC to at least the default level", "UserAccountControlSettings.exe",
                               weight=8))

    # --- SMBv1
    smb1_server = _reg(HKLM, r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    smb1_client = _reg_key_exists(HKLM, r"SYSTEM\CurrentControlSet\Services\mrxsmb10")
    smb1 = smb1_client or smb1_server == 1
    out.append(CheckResult("smb1", "SMBv1 (used by WannaCry) removed", not smb1, "high",
                           "Not installed" if not smb1 else "SMBv1 is installed",
                           "Remove the SMB 1.0/CIFS feature",
                           fix_ps="Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
                           weight=6))

    # --- Remote Desktop
    deny = _reg(HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    if deny is not None:
        nla = _reg(HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
                   "UserAuthentication")
        rdp_on = deny == 0
        ok = not rdp_on or nla == 1
        out.append(CheckResult("rdp", "Remote Desktop", ok, "high" if rdp_on and nla != 1 else "low",
                               "Off" if not rdp_on else ("On, with Network Level Authentication" if nla == 1 else
                                                         "On WITHOUT Network Level Authentication"),
                               "Turn off Remote Desktop if you don't use it", "ms-settings:remotedesktop",
                               weight=6))
        if rdp_on and nla == 1:
            out.append(CheckResult("rdp_on", "Remote Desktop enabled", False, "low",
                                   "Remote Desktop is on - make sure it isn't exposed to the internet",
                                   "Turn off Remote Desktop if you don't use it", "ms-settings:remotedesktop",
                                   weight=2))

    # --- Auto-logon with stored password
    auto = _reg(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon")
    pw = _reg(HKLM, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultPassword")
    out.append(CheckResult("autologon", "Automatic logon", not (str(auto) == "1"), "high" if pw else "medium",
                           "Off" if str(auto) != "1" else ("On with a plain-text password in the registry" if pw
                                                           else "On - anyone can use this PC without a password"),
                           "Turn off automatic sign-in (netplwiz)", "netplwiz.exe", weight=6))

    # --- Windows Update service
    wu = _reg(HKLM, r"SYSTEM\CurrentControlSet\Services\wuauserv", "Start")
    if wu is not None:
        out.append(CheckResult("wuauserv", "Windows Update service", wu != 4, "high",
                               "Enabled" if wu != 4 else "DISABLED - Windows won't get security fixes",
                               "Re-enable Windows Update", "ms-settings:windowsupdate",
                               fix_ps="Set-Service wuauserv -StartupType Manual; Start-Service wuauserv",
                               weight=10))

    # --- SmartScreen
    ss = _reg(HKLM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled")
    if ss is not None:
        out.append(CheckResult("smartscreen", "SmartScreen for apps and files", str(ss).lower() != "off", "medium",
                               "On" if str(ss).lower() != "off" else "Off",
                               "Turn on 'Check apps and files'", "windowsdefender://appbrowser", weight=3))

    # --- LSA protection (credential theft hardening) - informational
    ppl = _reg(HKLM, r"SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL")
    out.append(CheckResult("lsa", "LSA protection (credential theft hardening)", ppl in (1, 2), "low",
                           "On" if ppl in (1, 2) else "Off - tools like Mimikatz can read credentials from memory",
                           "Turn on Local Security Authority protection", "windowsdefender://devicesecurity",
                           weight=2))
    return out


def run_checks() -> list[CheckResult]:
    if not IS_WINDOWS:
        return []
    try:
        return windows_checks()
    except Exception as exc:  # never let posture checks break a scan
        return [CheckResult("error", "Security settings", None, "informational", f"Checks failed: {exc}", weight=0)]


def to_findings(results: list[CheckResult]) -> list[Finding]:
    out = []
    for r in results:
        if r.passed is not False:
            continue
        out.append(Finding(
            category="posture", severity=r.severity, title=f"{r.title}: {r.detail}", target=r.title,
            detection=f"Posture.{r.key}",
            details={"check": r.key, "detail": r.detail, "fix_text": r.fix_text, "fix_uri": r.fix_uri,
                     "fix_ps": r.fix_ps, "weight": r.weight},
        ))
    return out


def run_elevated_powershell(command: str) -> int:
    """Run a PowerShell command elevated. Windows shows the UAC prompt; returns its exit code."""
    import base64

    # -EncodedCommand avoids every quoting problem between the two PowerShell layers.
    encoded = base64.b64encode(command.encode("utf-16-le")).decode()
    wrapper = ("$p = Start-Process powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden "
               f"-ArgumentList '-NoProfile','-EncodedCommand','{encoded}'; exit $p.ExitCode")
    r = subprocess.run(["powershell.exe", "-NoProfile", "-Command", wrapper], capture_output=True, text=True,
                       creationflags=_NO_WINDOW)
    return r.returncode
