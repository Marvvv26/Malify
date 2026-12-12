import time

from conftest import EICAR

from malify import ioc, score, timeline
from malify.config import load_config
from malify.findings import Finding
from malify.malware import extensions, network, processes
from malify.malware.scanner import MalwareScanner


def test_ioc_parse_refang():
    text = """sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
    md5 d41d8cd98f00b204e9800998ecf8427e and sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709
    C2: 45[.]33[.]32[.]156 and hxxps://evil-updates[.]com/payload.exe, internal 10.0.0.5
    dropper: invoice_2026.pdf.exe"""
    s = ioc.parse(text)
    assert len(s.sha256) == 1 and len(s.md5) == 1 and len(s.sha1) == 1
    assert s.ips == {"45.33.32.156"}                     # private IP ignored
    assert "evil-updates.com" in s.domains
    assert "payload.exe" in s.filenames and "invoice_2026.pdf.exe" in s.filenames
    assert not any(d.endswith(".exe") for d in s.domains)


def test_ioc_sweep_files(tmp_path):
    (tmp_path / "a.bin").write_bytes(b"ioc-content")
    (tmp_path / "dropper.exe").write_bytes(b"x")
    import hashlib
    s = ioc.parse(hashlib.md5(b"ioc-content").hexdigest() + " dropper.exe")
    found = ioc.sweep(s, MalwareScanner(load_config()), [str(tmp_path)])
    kinds = {f.details["type"] for f in found}
    assert {"md5", "filename"} <= kinds


def test_score():
    now = time.time()
    clean = score.compute([], realtime_on=True, last_scan_ts=now, now=now)
    assert clean.value == 100 and clean.grade == "Excellent"
    bad = score.compute([Finding("malware", "critical", "t", "x", "d"),
                         Finding("vulnerability", "high", "t", "x", "d", details={"kev": [{"cve": "C"}]}),
                         Finding("posture", "high", "t", "x", "d", details={"weight": 12})],
                        realtime_on=True, last_scan_ts=now, now=now)
    assert bad.value == 100 - 40 - 15 - 12
    resolved = Finding("malware", "critical", "t", "x", "d", details={"resolved": True})
    assert score.compute([resolved], realtime_on=True, last_scan_ts=now, now=now).value == 100
    assert score.compute([], last_scan_ts=None).value == 100 - 15 - 3


def test_extension_assessment():
    bad = {"abcdefghijklmnopabcdefghijklmnop": "Known malicious (test)"}
    e = extensions.Extension("Chrome", "Default", "abcdefghijklmnopabcdefghijklmnop", "Free VPN", "1.0",
                             ["<all_urls>", "proxy"])
    assert extensions.assess(e, bad).severity == "critical"
    side = extensions.Extension("Chrome", "Default", "x" * 32, "Helper", "1.0", ["<all_urls>", "cookies"],
                                from_store=False)
    f = extensions.assess(side, {})
    assert f.severity == "high" and any("cookies" in r for r in f.details["reasons"])
    assert extensions.assess(extensions.Extension("Chrome", "Default", "y" * 32, "Dark mode", "1",
                                                  ["storage"]), {}) is None


def test_extension_discovery(tmp_path, monkeypatch):
    root = tmp_path / "chrome"
    ext = root / "Default" / "Extensions" / ("z" * 32) / "1.0_0"
    ext.mkdir(parents=True)
    (ext / "manifest.json").write_text('{"name":"__MSG_n__","default_locale":"en","version":"1.0",'
                                       '"permissions":["debugger"],"host_permissions":["<all_urls>"]}')
    (ext / "_locales" / "en").mkdir(parents=True)
    (ext / "_locales" / "en" / "messages.json").write_text('{"n":{"message":"Sneaky Ext"}}')
    monkeypatch.setattr(extensions, "_chromium_roots", lambda: [("Chrome", root)])
    found = extensions.chromium_extensions()
    assert found[0].name == "Sneaky Ext" and not found[0].from_store
    assert "<all_urls>" in found[0].permissions


def test_network_and_processes_run():
    cfg = load_config()
    cfg.definitions_dir.mkdir(parents=True, exist_ok=True)
    (cfg.definitions_dir / "bad_ips.txt").write_text("203.0.113.9\tTest C2\n")
    assert network.load_bad_ips(cfg.definitions_dir) == {"203.0.113.9": "Test C2"}
    assert isinstance(network.connections(), list)
    assert isinstance(network.scan_network(cfg.definitions_dir), list)
    found = processes.scan_processes(MalwareScanner(cfg), include_modules=False)
    assert isinstance(found, list)


def test_process_detects_running_bad_binary(tmp_path):
    import hashlib
    import shutil
    import subprocess
    import sys

    from malify.malware.hashdb import build_hashdb
    cfg = load_config()
    # A copy of a harmless system tool whose hash we put in the DB as "known malware".
    if sys.platform.startswith("win"):
        src, args = shutil.which("ping"), ["-n", "30", "127.0.0.1"]
        exe = tmp_path / "evil_ping.exe"
    else:
        src, args = shutil.which("sleep"), ["30"]
        exe = tmp_path / "evil_sleep"
    shutil.copy(src, exe)
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    build_hashdb([digest], cfg.definitions_dir / "hashes.bin")
    (cfg.definitions_dir / "families.tsv").write_text(f"{digest}\tTestRAT\n")
    proc = subprocess.Popen([str(exe), *args], stdout=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        found = processes.scan_processes(MalwareScanner(cfg), include_modules=False)
        hit = [f for f in found if f.details["pid"] == proc.pid]
        assert hit and hit[0].severity == "critical"
        assert "Ended" in processes.kill_process(proc.pid, str(exe))
    finally:
        proc.kill()


def test_timeline_finds_recent_files(tmp_path, monkeypatch):
    (tmp_path / "new_tool.exe").write_bytes(EICAR)
    (tmp_path / "notes.txt").write_text("ignored")
    monkeypatch.setattr(timeline, "file_roots", lambda: [tmp_path])
    events = timeline.build(days=1)
    names = [e.item for e in events if e.kind == "File"]
    assert "new_tool.exe" in names and "notes.txt" not in names


def test_locked_extension_folder_is_skipped(tmp_path, monkeypatch):
    from pathlib import Path
    root = tmp_path / "edge"
    for name in ("a" * 32, "b" * 32):
        d = root / "Default" / "Extensions" / name / "1.0_0"
        d.mkdir(parents=True)
        (d / "manifest.json").write_text('{"name":"Ext","version":"1.0","permissions":["<all_urls>"]}')
    monkeypatch.setattr(extensions, "_chromium_roots", lambda: [("Edge", root)])
    real_is_file = Path.is_file

    def flaky(self):
        if "a" * 32 in str(self):
            raise PermissionError(5, "Access is denied", str(self))
        return real_is_file(self)
    monkeypatch.setattr(Path, "is_file", flaky)
    found = extensions.chromium_extensions()
    assert [e.ext_id for e in found] == ["b" * 32]


def test_one_failing_check_does_not_stop_the_others(monkeypatch):
    import pytest
    pytest.importorskip("PySide6")
    from malify.gui.workers import ScanOptions, ScanWorker
    from malify.malware import extensions as ext_mod

    def boom(*_a, **_k):
        raise PermissionError(5, "Access is denied")
    monkeypatch.setattr(ext_mod, "scan_extensions", boom)
    ran = []
    monkeypatch.setattr("malify.malware.network.scan_network", lambda *_a, **_k: ran.append("network") or [])
    w = ScanWorker(load_config(), ScanOptions("quick", malware=False, processes=False, persistence=False,
                                              vulnerabilities=False, posture=False))
    out = {}
    w.finished.connect(lambda s: out.setdefault("s", s))
    w.run()
    assert ran == ["network"]
    assert any(e.startswith("Browser extensions:") for e in out["s"].errors)


def test_firefox_system_addons_not_flagged(tmp_path, monkeypatch):
    import json as _json
    prof = tmp_path / "Profiles" / "abc.default-release"
    prof.mkdir(parents=True)
    addons = [
        {"id": "webcompat@mozilla.org", "type": "extension", "location": "app-system-addons", "signedState": 4,
         "userPermissions": {"permissions": ["webRequestBlocking", "cookies"], "origins": ["<all_urls>"]},
         "defaultLocale": {"name": "Web Compatibility Interventions"}},
        {"id": "addons-search-detection@mozilla.com", "type": "extension", "location": "app-profile",
         "signedState": 3, "userPermissions": {"permissions": ["webRequestBlocking"], "origins": ["<all_urls>"]},
         "defaultLocale": {"name": "Add-ons Search Detection"}},
        {"id": "ublock0@raymondhill.net", "type": "extension", "location": "app-profile", "signedState": 2,
         "userPermissions": {"permissions": ["webRequestBlocking"], "origins": ["<all_urls>"]},
         "defaultLocale": {"name": "uBlock Origin"}},
        {"id": "evil@helper.biz", "type": "extension", "location": "app-profile", "signedState": 2,
         "foreignInstall": True, "userPermissions": {"permissions": ["proxy"], "origins": ["<all_urls>"]},
         "defaultLocale": {"name": "Helper"}},
    ]
    (prof / "extensions.json").write_text(_json.dumps({"addons": addons}))
    monkeypatch.setattr(extensions, "_firefox_roots", lambda: [tmp_path / "Profiles"])
    found = {e.ext_id: e for e in extensions.firefox_extensions()}
    assert "webcompat@mozilla.org" not in found and "addons-search-detection@mozilla.com" not in found
    assert found["ublock0@raymondhill.net"].from_store
    assert not found["evil@helper.biz"].from_store       # sideloaded by another program
    sev = {k: (extensions.assess(v, {}) or None) for k, v in found.items()}
    assert sev["ublock0@raymondhill.net"].severity == "low"
    assert sev["evil@helper.biz"].severity == "high"
