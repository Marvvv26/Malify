import base64
import gzip
import hashlib
import json
import zipfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from malify.config import load_config
from malify.malware.hashdb import build_hashdb
from malify.malware.scanner import MalwareScanner
from malify.updater import UpdateError, install_from_dir, verify_signature


def _bundle(src):
    build_hashdb([hashlib.sha256(b"x").hexdigest()], src / "hashes.bin")
    (src / "hashes.bin.gz").write_bytes(gzip.compress((src / "hashes.bin").read_bytes()))
    (src / "hashes.bin").unlink()
    with zipfile.ZipFile(src / "yara.zip", "w") as zf:
        zf.writestr("custom/t.yar", 'rule T { strings: $a = "malify-test-marker" condition: $a }')
    files = []
    for name, extract in (("hashes.bin.gz", "gunzip"), ("yara.zip", "unzip")):
        files.append({"name": name, "sha256": hashlib.sha256((src / name).read_bytes()).hexdigest(),
                      "extract": extract})
    return json.dumps({"version": "1", "files": files}).encode()


def test_install_bundle(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    manifest = _bundle(src)
    cfg = load_config()
    install_from_dir(src, manifest, cfg)
    status = MalwareScanner(cfg).engine_status()
    assert status["hash_signatures"] == 1
    assert status["yara_rule_files"] >= 2  # builtin + delivered


def test_tampered_file_rejected(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    manifest = _bundle(src)
    (src / "yara.zip").write_bytes(b"tampered")
    with pytest.raises(UpdateError):
        install_from_dir(src, manifest, load_config())


def test_signature():
    sk = Ed25519PrivateKey.generate()
    pub = base64.b64encode(sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    data = b'{"version": "1"}'
    sig = base64.b64encode(sk.sign(data)).decode()
    verify_signature(data, sig, pub)
    with pytest.raises(UpdateError):
        verify_signature(data + b" ", sig, pub)


def test_update_while_definitions_in_use(tmp_path, monkeypatch):
    """Windows can't rename a folder with an open/memory-mapped file inside it (the 0.4.x
    'Access is denied ... definitions -> definitions.old' error). Installs must never rename
    the live folder, and must cope with old files that can't be deleted yet."""
    import os
    from pathlib import Path

    cfg = load_config()
    src = tmp_path / "src"
    src.mkdir()
    install_from_dir(src, _bundle(src), cfg)
    first = cfg.definitions_dir
    scanner = MalwareScanner(cfg)                  # holds hashes.bin memory-mapped, like real-time protection
    assert len(scanner.hashdb) == 1

    def no_rename(*a, **k):
        raise PermissionError(5, "Access is denied")
    monkeypatch.setattr(Path, "rename", no_rename)
    monkeypatch.setattr(os, "rename", no_rename)
    real_unlink = Path.unlink

    def locked_unlink(self, *a, **k):
        if self.name == "hashes.bin" and self.parent == first:
            raise PermissionError(5, "in use")
        return real_unlink(self, *a, **k)
    monkeypatch.setattr(Path, "unlink", locked_unlink)

    src2 = tmp_path / "src2"
    src2.mkdir()
    manifest = json.loads(_bundle(src2))
    manifest["version"] = "2"
    install_from_dir(src2, json.dumps(manifest).encode(), cfg)
    assert cfg.definitions_dir != first and cfg.definitions_dir.name.startswith("v-2-")
    assert (cfg.definitions_dir / "hashes.bin").exists()
    assert first.exists() and (first / "hashes.bin").exists()   # in-use version left intact
    assert len(scanner.hashdb) == 1                              # old scanner still works
    assert MalwareScanner(cfg).engine_status()["hash_signatures"] == 1


def test_legacy_flat_layout_migrates(tmp_path):
    cfg = load_config()
    legacy = cfg.data_dir / "definitions"
    legacy.mkdir(parents=True)
    (legacy / "hashes.bin").write_bytes(b"\0" * 32)
    (legacy / "manifest.json").write_text('{"version": "old"}')
    assert cfg.definitions_dir == legacy
    src = tmp_path / "src"
    src.mkdir()
    install_from_dir(src, _bundle(src), cfg)
    assert cfg.definitions_dir.parent == legacy
    assert not (legacy / "hashes.bin").exists() and not (legacy / "manifest.json").exists()
