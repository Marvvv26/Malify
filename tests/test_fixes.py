from malify.findings import Finding
from malify.fixes import plan_for


def _vuln(software, version, **extra):
    return Finding("vulnerability", "high", "t", f"{software} {version}", "CVE-1",
                   details={"software": software, "version": version, "source": "nvd",
                            "fixed_in": ["9.9"], **extra})


def test_winget_ids():
    assert plan_for(_vuln("Google Chrome", "158.0.1")).winget_id == "Google.Chrome"
    p = plan_for(_vuln("Python 3.12.10 (64-bit)", "3.12.10150.0"))
    assert p.winget_id == "Python.Python.3.12"
    assert "9.9" in p.summary and p.url.startswith("https://www.python.org")
    assert plan_for(_vuln("Mystery App", "1.0")).winget_id is None


def test_windows_os_plan():
    p = plan_for(_vuln("Windows 11 Pro", "10.0.22631.1", cpe="cpe:2.3:o:microsoft:windows_11_23h2:x"))
    assert p.open_settings == "ms-settings:windowsupdate"


def test_kev_urgency():
    p = plan_for(_vuln("Google Chrome", "1.0", kev=[{"cve": "CVE-1"}]))
    assert p.summary.startswith("Actively exploited")


def test_file_plans():
    f = Finding("malware", "high", "t", "C:/x.exe", "Hash.MalwareBazaar.Unclassified", sha256="ab" * 32)
    p = plan_for(f)
    assert p.can_quarantine and p.can_allow and "virustotal.com" in p.virustotal
