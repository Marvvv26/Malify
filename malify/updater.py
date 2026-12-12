"""Definition updates from a GitHub release, with SHA256 + Ed25519 verification.

Layout of the release (fixed tag, e.g. ``definitions``)::

    manifest.json       {"version": "...", "generated": "...", "files": [{name, sha256, size, extract}]}
    manifest.json.sig   base64 Ed25519 signature of manifest.json (optional but recommended)
    hashes.bin.gz, families.tsv.gz, yara.pack (encoded rules), kev.json.gz, cpe_map.json
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

from malify.config import Config
from malify.net import session


class UpdateError(Exception):
    pass


def verify_signature(manifest_bytes: bytes, signature_b64: str, public_key_b64: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64))
        key.verify(base64.b64decode(signature_b64.strip()), manifest_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise UpdateError("manifest signature verification FAILED - definitions rejected (possible tampering)") from exc


def _download(url: str, dest: Path) -> None:
    with session().get(url, stream=True, timeout=120, allow_redirects=True) as resp:
        if resp.status_code == 404:
            raise UpdateError(f"not found: {url}")
        resp.raise_for_status()
        with open(dest, "wb") as fh:
            for chunk in resp.iter_content(1024 * 256):
                fh.write(chunk)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_extract_zip(zpath: Path, dest: Path) -> None:
    dest = dest.resolve()
    with zipfile.ZipFile(zpath) as zf:
        for member in zf.infolist():
            target = (dest / member.filename).resolve()
            if not str(target).startswith(str(dest)):
                raise UpdateError(f"unsafe path in archive: {member.filename}")
        zf.extractall(dest)


def local_manifest(cfg: Config) -> dict | None:
    p = cfg.definitions_dir / "manifest.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    return None


def install_from_dir(src: Path, manifest_bytes: bytes, cfg: Config) -> dict:
    """Verify and install a set of downloaded definition files from ``src``.

    The files are verified and unpacked into a new folder definitions/v-<version>-<n>, then
    definitions/CURRENT is switched to it with an atomic replace of that small text file. The
    old version is deleted afterwards if nothing has it open; otherwise on a later update."""
    manifest = json.loads(manifest_bytes)
    root = cfg.data_dir / "definitions"
    root.mkdir(parents=True, exist_ok=True)
    safe_ver = "".join(c for c in str(manifest.get("version", "x")) if c.isalnum() or c in ".-_")[:40] or "x"
    staging = Path(tempfile.mkdtemp(prefix=f"v-{safe_ver}-", dir=root))
    try:
        for f in manifest.get("files", []):
            path = src / f["name"]
            if not path.exists():
                raise UpdateError(f"missing file {f['name']}")
            actual = _sha256(path)
            if actual != f["sha256"]:
                raise UpdateError(f"hash mismatch for {f['name']}: {actual} != {f['sha256']}")
            extract = f.get("extract", "copy")
            if extract == "gunzip":
                out = staging / f["name"][:-3]
                with gzip.open(path, "rb") as gin, open(out, "wb") as gout:
                    shutil.copyfileobj(gin, gout)
            elif extract == "unzip":
                _safe_extract_zip(path, staging / Path(f["name"]).stem)
            else:
                shutil.copy2(path, staging / f["name"])
        (staging / "manifest.json").write_bytes(manifest_bytes)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    # Switch: write CURRENT.tmp then atomically replace CURRENT (nobody keeps it open).
    tmp = root / "CURRENT.tmp"
    tmp.write_text(staging.name, encoding="utf-8")
    os.replace(tmp, root / "CURRENT")
    cleanup_old(cfg)
    return manifest


def cleanup_old(cfg: Config) -> None:
    """Best-effort removal of inactive definition versions and the old flat layout.
    Anything still in use (e.g. a running scan's memory-mapped hash DB) is left for next time."""
    root = cfg.data_dir / "definitions"
    active = cfg.definitions_dir
    for p in root.iterdir() if root.exists() else []:
        if p == active or p.name in ("CURRENT", "CURRENT.tmp"):
            continue
        try:
            if p.is_dir():
                # Delete the hash DB first: if a running scanner still has it mapped this fails on
                # Windows and we leave the whole version alone, so that scanner keeps a complete set.
                hb = p / "hashes.bin"
                if hb.exists():
                    hb.unlink()
                shutil.rmtree(p)
            else:
                p.unlink()              # legacy flat files (hashes.bin, manifest.json, ...)
        except OSError:
            pass
    legacy = cfg.data_dir / "definitions.old"
    shutil.rmtree(legacy, ignore_errors=True)


def update(cfg: Config, force: bool = False, log=print) -> dict:
    base = cfg.definitions_url.rstrip("/")
    if "OWNER/" in base:
        raise UpdateError("definitions_url still points at OWNER/malify - set it with "
                          "`malify config set definitions_url https://github.com/<you>/<repo>/releases/download/definitions`")
    with tempfile.TemporaryDirectory(prefix="malify-dl-") as tmp:
        tmpdir = Path(tmp)
        mpath = tmpdir / "manifest.json"
        _download(f"{base}/manifest.json", mpath)
        manifest_bytes = mpath.read_bytes()
        manifest = json.loads(manifest_bytes)

        if cfg.definitions_public_key:
            spath = tmpdir / "manifest.json.sig"
            _download(f"{base}/manifest.json.sig", spath)
            verify_signature(manifest_bytes, spath.read_text(), cfg.definitions_public_key)
            log("[+] Manifest signature verified")
        else:
            print("[!] No definitions_public_key configured - skipping signature check", file=sys.stderr)

        current = local_manifest(cfg)
        # Older builds stored rules as plain .yar files, which other AV products flag;
        # always reinstall to replace them with the encoded pack.
        legacy_plaintext = (cfg.definitions_dir / "yara").exists() or (cfg.data_dir / "definitions" / "yara").exists()
        if current and current.get("version") == manifest.get("version") and not force and not legacy_plaintext:
            log(f"[=] Definitions already up to date ({manifest.get('version')})")
            return manifest

        for f in manifest.get("files", []):
            log(f"[*] Downloading {f['name']} ({f.get('size', 0) / 1_048_576:.1f} MB)")
            _download(f"{base}/{f['name']}", tmpdir / f["name"])
        installed = install_from_dir(tmpdir, manifest_bytes, cfg)
        log(f"[+] Installed definitions {installed.get('version')}")
        return installed
