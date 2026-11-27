#!/usr/bin/env python3
"""Build a Malify definitions bundle (run daily by GitHub Actions).

Sources:
  * MalwareBazaar (abuse.ch)   - SHA256 hashes of known malware (+ family names for recent samples)
  * YARA-Forge core rule set   - curated, low-false-positive community YARA rules
  * CISA KEV catalogue         - known exploited vulnerabilities
  * malify/data/cpe_map.json  - software -> CPE mapping (from this repo)

Output (in --out): hashes.bin.gz, families.tsv.gz, yara.zip, kev.json.gz, cpe_map.json,
manifest.json and, if MALIFY_SIGNING_KEY is set, manifest.json.sig.

Env:
  ABUSECH_AUTH_KEY     optional abuse.ch Auth-Key (free at https://auth.abuse.ch/)
  MALIFY_SIGNING_KEY  base64 Ed25519 private key (32 raw bytes) used to sign manifest.json
"""

from __future__ import annotations

import argparse
import base64
import csv
import gzip
import hashlib
import io
import json
import os
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from malify.malware.hashdb import build_hashdb  # noqa: E402

MB_FULL = "https://bazaar.abuse.ch/export/txt/sha256/full/"
MB_RECENT_TXT = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
MB_RECENT_CSV = "https://bazaar.abuse.ch/export/csv/recent/"
YARA_FORGE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
YARA_FORGE_ASSET = "yara-forge-rules-core.zip"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

S = requests.Session()
S.headers["User-Agent"] = "Malify-definitions-builder"


def abuse_headers() -> dict:
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    return {"Auth-Key": key} if key else {}


def fetch(url: str, **kw) -> bytes:
    r = S.get(url, timeout=300, **kw)
    r.raise_for_status()
    return r.content


def unzip_text(blob: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        name = zf.namelist()[0]
        return zf.read(name).decode("utf-8", errors="replace")


def build_hashes(out: Path, extra_hashes: Path | None) -> int:
    lines: list[str] = []
    try:
        blob = fetch(MB_FULL, headers=abuse_headers())
        lines = unzip_text(blob).splitlines() if blob[:2] == b"PK" else blob.decode().splitlines()
        print(f"MalwareBazaar full export: {len(lines):,} lines")
    except Exception as exc:
        print(f"! full export failed ({exc}); falling back to recent", file=sys.stderr)
        try:
            lines = fetch(MB_RECENT_TXT, headers=abuse_headers()).decode().splitlines()
        except Exception as exc2:
            print(f"! recent export failed too: {exc2}", file=sys.stderr)
    if extra_hashes and extra_hashes.exists():
        lines += extra_hashes.read_text().splitlines()
    count = build_hashdb(lines, out / "hashes.bin")
    with open(out / "hashes.bin", "rb") as fin, gzip.open(out / "hashes.bin.gz", "wb", 9) as gout:
        gout.write(fin.read())
    (out / "hashes.bin").unlink()
    print(f"hash DB: {count:,} unique SHA256")
    return count


def build_families(out: Path) -> int:
    rows = 0
    try:
        blob = fetch(MB_RECENT_CSV, headers=abuse_headers())
        text = unzip_text(blob) if blob[:2] == b"PK" else blob.decode("utf-8", errors="replace")
        data = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
        with gzip.open(out / "families.tsv.gz", "wt", encoding="utf-8") as fh:
            for rec in csv.reader(data, skipinitialspace=True):
                # first_seen, sha256, md5, sha1, reporter, file_name, file_type, mime, signature, ...
                if len(rec) > 8 and len(rec[1]) == 64 and rec[8] not in ("n/a", ""):
                    fh.write(f"{rec[1].lower()}\t{rec[8]}\n")
                    rows += 1
    except Exception as exc:
        print(f"! families export failed: {exc}", file=sys.stderr)
        with gzip.open(out / "families.tsv.gz", "wt", encoding="utf-8"):
            pass
    print(f"families: {rows:,}")
    return rows


def build_yara(out: Path, extra_rules: Path | None) -> int:
    import yara  # yara-python

    rules: dict[str, bytes] = {}
    try:
        rel = S.get(YARA_FORGE_API, timeout=60,
                    headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
                    if os.environ.get("GITHUB_TOKEN") else {}).json()
        url = next(a["browser_download_url"] for a in rel.get("assets", []) if a["name"] == YARA_FORGE_ASSET)
        with zipfile.ZipFile(io.BytesIO(fetch(url))) as zf:
            for n in zf.namelist():
                if n.endswith((".yar", ".yara")):
                    rules[f"yara-forge/{Path(n).name}"] = zf.read(n)
        print(f"YARA-Forge {rel.get('tag_name')}: {len(rules)} file(s)")
    except Exception as exc:
        print(f"! YARA-Forge download failed: {exc}", file=sys.stderr)
    if extra_rules and extra_rules.exists():
        for p in extra_rules.rglob("*.yar*"):
            rules[f"custom/{p.name}"] = p.read_bytes()

    # Validate: only ship files that compile with the current yara-python.
    good = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in rules.items():
            p = Path(tmp) / Path(name).name
            p.write_bytes(data)
            try:
                yara.compile(filepath=str(p))
                good[name] = data
            except yara.Error as exc:
                print(f"! dropping {name}: {exc}", file=sys.stderr)
    with zipfile.ZipFile(out / "yara.zip", "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in good.items():
            zf.writestr(name, data)
    return len(good)


def build_kev(out: Path) -> int:
    data = json.loads(fetch(KEV_URL))
    with gzip.open(out / "kev.json.gz", "wt", encoding="utf-8") as fh:
        json.dump(data, fh)
    n = len(data.get("vulnerabilities", []))
    print(f"KEV: {n:,} entries (catalog {data.get('catalogVersion')})")
    return n


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def write_manifest(out: Path, stats: dict) -> None:
    files = []
    for name, extract in (("hashes.bin.gz", "gunzip"), ("families.tsv.gz", "gunzip"),
                          ("yara.zip", "unzip"), ("kev.json.gz", "gunzip"), ("cpe_map.json", "copy")):
        p = out / name
        files.append({"name": name, "sha256": sha256(p), "size": p.stat().st_size, "extract": extract})
    now = datetime.now(timezone.utc)
    manifest = {"version": now.strftime("%Y.%m.%d.%H%M"), "generated": now.isoformat(timespec="seconds"),
                "stats": stats, "files": files}
    mbytes = json.dumps(manifest, indent=2).encode()
    (out / "manifest.json").write_bytes(mbytes)
    key = os.environ.get("MALIFY_SIGNING_KEY", "").strip()
    if key:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        sk = Ed25519PrivateKey.from_private_bytes(base64.b64decode(key))
        (out / "manifest.json.sig").write_text(base64.b64encode(sk.sign(mbytes)).decode())
        print("manifest signed")
    else:
        print("! MALIFY_SIGNING_KEY not set - manifest NOT signed", file=sys.stderr)
    print(json.dumps(manifest, indent=2))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "dist" / "definitions")
    ap.add_argument("--extra-hashes", type=Path, default=ROOT / "definitions" / "extra_hashes.txt")
    ap.add_argument("--extra-rules", type=Path, default=ROOT / "definitions" / "yara")
    ap.add_argument("--min-hashes", type=int, default=1000,
                    help="fail the build if fewer hashes than this (protects users from an empty update)")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    stats = {
        "hashes": build_hashes(args.out, args.extra_hashes),
        "families": build_families(args.out),
        "yara_files": build_yara(args.out, args.extra_rules),
        "kev": build_kev(args.out),
    }
    (args.out / "cpe_map.json").write_bytes((ROOT / "malify" / "data" / "cpe_map.json").read_bytes())
    if stats["hashes"] < args.min_hashes:
        print(f"x only {stats['hashes']} hashes - refusing to publish", file=sys.stderr)
        return 1
    write_manifest(args.out, stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
