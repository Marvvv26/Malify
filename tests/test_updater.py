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
