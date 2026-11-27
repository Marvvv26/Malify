from malify import signing, virustotal
from malify.config import load_config
from malify.findings import Finding

SAMPLE = {"data": {"id": "ab" * 32, "attributes": {
    "sha256": "ab" * 32,
    "last_analysis_stats": {"malicious": 41, "suspicious": 1, "undetected": 28, "harmless": 0},
    "last_analysis_results": {"EngineA": {"category": "malicious", "result": "Trojan.Agent"},
                              "EngineB": {"category": "undetected", "result": None}},
    "popular_threat_classification": {"suggested_threat_label": "trojan.agenttesla/msil"},
    "names": ["invoice.exe"], "first_submission_date": 1700000000,
    "signature_info": {"verified": "Unsigned"}}}}


class FakeResp:
    def __init__(self, code, data=None):
        self.status_code, self._d = code, data
        self.ok = 200 <= code < 300
        self.text = ""

    def json(self):
        return self._d


def test_summary_and_verdict():
    s = virustotal.summarise(SAMPLE)
    assert s["malicious"] == 41 and s["total"] == 70 and s["label"] == "trojan.agenttesla/msil"
    assert s["detections"] == [("EngineA", "Trojan.Agent")]
    assert virustotal.verdict(s)[0] == "malicious"
    assert virustotal.verdict({"found": True, "malicious": 0, "suspicious": 0, "total": 70})[0] == "clean"
    assert virustotal.verdict({"found": False})[0] == "unknown"


def test_client_lookup_and_cache(monkeypatch, tmp_path):
    calls = []

    class Sess:
        def request(self, method, url, headers=None, **kw):
            calls.append(url)
            assert headers["x-apikey"] == "KEY"
            return FakeResp(404) if "cd" * 32 in url else FakeResp(200, SAMPLE)
    monkeypatch.setattr(virustotal, "session", lambda: Sess())
    c = virustotal.VTClient("KEY", tmp_path, per_minute=100)
    assert c.lookup("ab" * 32)["malicious"] == 41
    assert c.lookup("ab" * 32)["malicious"] == 41          # cached
    assert c.lookup("cd" * 32)["found"] is False
    assert len(calls) == 2


def test_client_errors(monkeypatch, tmp_path):
    import pytest

    class Sess:
        def request(self, *a, **k):
            return FakeResp(401)
    monkeypatch.setattr(virustotal, "session", lambda: Sess())
    with pytest.raises(virustotal.VTError, match="API key"):
        virustotal.VTClient("BAD", tmp_path, per_minute=100).lookup("ab" * 32)
    with pytest.raises(virustotal.VTError):
        virustotal.VTClient("", tmp_path)


def test_signature_downgrades_only_heuristics(monkeypatch):
    heur = Finding("heuristic", "medium", "t", "C:/Windows/x.dll", "Heur.DoubleExtension",
                   details={"hits": [{"engine": "heuristic"}]})
    mal = Finding("malware", "critical", "t", "C:/bad.exe", "Hash.KnownMalware.X",
                  details={"hits": [{"engine": "hash"}]})
    tampered = Finding("heuristic", "low", "t", "C:/t.exe", "Heur.PE.HighEntropy",
                       details={"hits": [{"engine": "heuristic"}]})
    sigs = {"C:/Windows/x.dll": {"status": "Valid", "valid": True, "signer": "Microsoft Windows"},
            "C:/bad.exe": {"status": "Valid", "valid": True, "signer": "Stolen Cert Ltd"},
            "C:/t.exe": {"status": "HashMismatch", "valid": False, "signer": "Vendor"}}
    monkeypatch.setattr(signing, "verify", lambda paths, **k: {p: sigs[p] for p in paths if p in sigs})
    assert signing.apply_to_findings([heur, mal, tampered]) == 1
    assert heur.severity == "informational" and heur.details["signature"]["signer"] == "Microsoft Windows"
    assert mal.severity == "critical"                     # signed malware is NOT downgraded
    assert tampered.severity == "high"


def test_signing_helpers():
    assert signing.common_name("CN=Microsoft Windows, O=Microsoft Corporation, C=US") == "Microsoft Windows"
    assert signing.common_name('CN="Acme, Inc.", O=Acme') == "Acme, Inc."
    assert "modified" in signing.describe({"status": "HashMismatch"})
    assert signing.describe({"valid": True, "signer": "X", "catalog": True}).startswith("Valid")
    assert load_config().vt_key() == ""
