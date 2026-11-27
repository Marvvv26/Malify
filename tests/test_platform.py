"""Smoke tests that exercise the real OS collectors (run on both Windows and Linux in CI)."""

from malify.malware.persistence import collect_autoruns
from malify.vuln import inventory


def test_collect_autoruns_runs():
    entries = collect_autoruns()
    assert isinstance(entries, list)


def test_inventory_runs():
    items = inventory.collect(include_python=True)
    assert any(i.source == "pypi" for i in items)


def test_new_collectors_run():
    """Exercise the real OS collectors - on the Windows CI runner this hits winreg, PowerShell,
    Get-WinEvent, psutil memory maps etc."""
    import sys

    from malify import posture, timeline
    from malify.config import load_config
    from malify.malware.extensions import scan_extensions
    from malify.malware.network import scan_network
    from malify.malware.processes import scan_processes
    from malify.malware.scanner import MalwareScanner

    cfg = load_config()
    assert isinstance(scan_processes(MalwareScanner(cfg)), list)
    assert isinstance(scan_extensions(cfg.definitions_dir), list)
    assert isinstance(scan_network(cfg.definitions_dir), list)
    results = posture.run_checks()
    if sys.platform.startswith("win"):
        keys = {r.key for r in results}
        assert "error" not in keys, [r.detail for r in results]
        assert {"uac", "smb1", "autologon"} <= keys
        for r in results:
            print(f"{r.key}: passed={r.passed} {r.detail}")
    assert isinstance(timeline.build(days=1), list)


def test_schedule_command():
    from malify import schedule
    cmd = schedule.gui_command("--scheduled", "quick")
    assert "--scheduled quick" in cmd and "malify" in cmd.lower()


def test_authenticode_on_windows(tmp_path):
    import os
    import sys

    import pytest
    if not sys.platform.startswith("win"):
        pytest.skip("Windows only")
    from malify import signing
    explorer = os.path.expandvars(r"%SystemRoot%\explorer.exe")
    unsigned = tmp_path / "unsigned.exe"
    unsigned.write_bytes(b"MZ" + b"\0" * 1024)
    res = signing.verify([explorer, str(unsigned)])
    print(res, signing.LAST_ERROR)
    assert res, f"no output; stderr: {signing.LAST_ERROR}"
    assert res[explorer]["valid"] and "Microsoft" in res[explorer]["signer"]
    assert res[str(unsigned)]["valid"] is False
