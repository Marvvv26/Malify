import json

from malify.config import load_config
from malify.vuln import nvd, osv
from malify.vuln import scanner as vscan
from malify.vuln.inventory import Software, osv_ecosystem_for_distro
from malify.vuln.kev import KEV

CPE_MAP = nvd.load_cpe_map("/nonexistent")


def test_cpe_mapping():
    assert nvd.to_cpe(Software("Google Chrome", "131.0.6778.86"), CPE_MAP) == \
        "cpe:2.3:a:google:chrome:131.0.6778.86:*:*:*:*:*:*:*"
    assert nvd.to_cpe(Software("Python 3.12.4 (64-bit)", "3.12.4150.0"), CPE_MAP) == \
        "cpe:2.3:a:python:python:3.12.4:*:*:*:*:*:*:*"
    assert "notepad\\+\\+:8.6.9" in nvd.to_cpe(Software("Notepad++ (64-bit x64)", "8.6.9"), CPE_MAP)
    assert nvd.to_cpe(Software("Some Unknown App", "1.0"), CPE_MAP) is None
    win = Software("Windows 11 Pro", "10.0.22631.4460", source="os", extra={"build": "22631", "arch": "AMD64"})
    assert nvd.to_cpe(win, CPE_MAP) == "cpe:2.3:o:microsoft:windows_11_23h2:10.0.22631.4460:*:*:*:*:*:x64:*"


def test_osv_ecosystems():
    assert osv_ecosystem_for_distro({"ID": "ubuntu", "VERSION_ID": "22.04", "VERSION": "22.04.4 LTS"}) == \
        "Ubuntu:22.04:LTS"
    assert osv_ecosystem_for_distro({"ID": "debian", "VERSION_ID": "12"}) == "Debian:12"
    assert osv_ecosystem_for_distro({"ID": "alpine", "VERSION_ID": "3.20.3"}) == "Alpine:v3.20"


def test_osv_summarise():
    vuln = {
        "id": "GHSA-xxxx", "aliases": ["CVE-2024-0001"], "summary": "bad thing",
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": "requests", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}],
    }
    s = osv.summarise(vuln, "requests")
    assert s["cves"] == ["CVE-2024-0001"]
    assert s["severity"] == "critical" and s["cvss"] == 9.8
    assert s["fixed_in"] == ["2.32.0"]


def test_kev_escalates_to_critical(tmp_path):
    cfg = load_config()
    cfg.definitions_dir.mkdir(parents=True, exist_ok=True)
    (cfg.definitions_dir / "kev.json").write_text(json.dumps({
        "catalogVersion": "test",
        "vulnerabilities": [{"cveID": "CVE-2024-0002", "vulnerabilityName": "Test RCE",
                             "dateAdded": "2024-01-01", "knownRansomwareCampaignUse": "Known"}]}))
    kev = KEV(cfg.definitions_dir, allow_download=False)
    sw = Software("7-Zip 23.01 (x64)", "23.01")
    vulns = [{"id": "CVE-2024-0002", "severity": "medium", "cvss": 5.0, "fixed_in": ["24.07"]},
             {"id": "CVE-2024-0003", "severity": "high", "cvss": 7.8, "fixed_in": ["24.09"]}]
    f = vscan._build_finding(sw, vulns, kev, "nvd")
    assert f.severity == "critical"
    assert f.details["kev"][0]["cve"] == "CVE-2024-0002"
    assert f.details["vulnerabilities"][0]["id"] == "CVE-2024-0002"  # KEV sorted first
    assert f.details["fixed_in"] == ["24.07", "24.09"]


def _cve(*matches):
    return {"configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def test_nvd_ignores_running_on_platform():
    # CVE-2021-43803 style: Next.js is vulnerable, Node.js is only the platform.
    cve = _cve({"vulnerable": True, "criteria": "cpe:2.3:a:vercel:next.js:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "11.1.3"},
               {"vulnerable": False, "criteria": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"})
    assert not nvd.version_affected(cve, "a", "nodejs:node.js", "26.13.1")


def test_nvd_version_ranges():
    cve = _cve({"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "158.0.8127.50"})
    assert nvd.version_affected(cve, "a", "google:chrome", "158.0.8127.37")
    assert not nvd.version_affected(cve, "a", "google:chrome", "158.0.8127.50")
    assert not nvd.version_affected(cve, "a", "google:chrome", "159.0.1.0")
    rng = _cve({"vulnerable": True, "criteria": "cpe:2.3:a:oracle:vm_virtualbox:*:*:*:*:*:*:*:*",
                "versionStartIncluding": "7.2.0", "versionEndIncluding": "7.2.4"})
    assert nvd.version_affected(rng, "a", "oracle:vm_virtualbox", "7.2.4")
    assert not nvd.version_affected(rng, "a", "oracle:vm_virtualbox", "7.1.9")
    exact = _cve({"vulnerable": True, "criteria": "cpe:2.3:a:python:python:3.12.10:*:*:*:*:*:*:*"})
    assert nvd.version_affected(exact, "a", "python:python", "3.12.10")
    assert not nvd.version_affected(exact, "a", "python:python", "3.12.11")
    assert nvd._vcmp("7.2", "7.2.0") == 0 and nvd._vcmp("10.0.22631.4460", "10.0.22631.4317") > 0
