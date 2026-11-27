#!/usr/bin/env python3
"""Build a Malify definitions bundle (run daily by GitHub Actions).

Sources:
  * MalwareBazaar (abuse.ch)   - SHA256 hashes of known malware (+ family names for recent samples)
  * YARA-Forge core rule set   - curated, low-false-positive community YARA rules
  * CISA KEV catalogue         - known exploited vulnerabilities
  * malify/data/cpe_map.json  - software -> CPE mapping (from this repo)

Output (in --out): hashes.bin.gz, families.tsv.gz, yara.pack (encoded rules), kev.json.gz, cpe_map.json,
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
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from malify.malware import rulepack  # noqa: E402
from malify.malware.hashdb import build_hashdb  # noqa: E402

# abuse.ch retired the keyless bazaar.abuse.ch/export/* URLs (HTTP 410) in Oct 2026.
# Exports now live under mb-api with the Auth-Key IN THE URL PATH (a header gets a 404).
MB_EXPORT_BASE = "https://mb-api.abuse.ch/v2/files/exports/{key}/"
MB_RECENT = "recent.csv"                                   # last 48h, includes family names
MB_FULL_CANDIDATES = ("full.csv.zip", "full.zip", "full.csv")  # full dump (name tried in order)
YARA_FORGE_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
YARA_FORGE_ASSET = "yara-forge-rules-core.zip"
THREATFOX_RECENT = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.json"
FEODO_BLOCKLIST = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

S = requests.Session()
S.headers["User-Agent"] = "Malify-definitions-builder"


def abuse_key() -> str:
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    if not key:
        raise SystemExit("x ABUSECH_AUTH_KEY is not set. Get a free key at https://auth.abuse.ch/ and add it "
                         "as a repository secret (Settings -> Secrets and variables -> Actions).")
    return key


def redact(text: str) -> str:
    key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    return text.replace(key, "***") if key else text


def fetch(url: str, **kw) -> bytes:
    r = S.get(url, timeout=300, **kw)
    r.raise_for_status()
    return r.content


def unzip_text(blob: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        name = zf.namelist()[0]
        return zf.read(name).decode("utf-8", errors="replace")


def _csv_rows(blob: bytes) -> list[list[str]]:
    text = unzip_text(blob) if blob[:2] == b"PK" else blob.decode("utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    return list(csv.reader(lines, skipinitialspace=True))


def fetch_malwarebazaar() -> tuple[list[str], dict[str, str]]:
    """Return (sha256 list, {sha256: family}) from the MalwareBazaar v2 exports."""
    base = MB_EXPORT_BASE.format(key=abuse_key())
    hashes: list[str] = []
    families: dict[str, str] = {}

    def ingest(rows: list[list[str]]) -> int:
        n = 0
        for rec in rows:
            # first_seen, sha256, md5, sha1, reporter, file_name, file_type, mime, signature, ...
            if len(rec) > 1 and len(rec[1]) == 64:
                h = rec[1].lower()
                hashes.append(h)
                n += 1
                if len(rec) > 8 and rec[8] not in ("n/a", ""):
                    families[h] = rec[8]
        return n

    key = abuse_key()
    attempts = [
        ("key in path", base + MB_RECENT, {}),
        ("auth-key query parameter", MB_EXPORT_BASE.replace("{key}/", "") + MB_RECENT, {"params": {"auth-key": key}}),
        ("Auth-Key header", MB_EXPORT_BASE.replace("{key}/", "") + MB_RECENT, {"headers": {"Auth-Key": key}}),
    ]
    problems = []
    for label, url, kw in attempts:
        r = S.get(url, timeout=300, **kw)
        if r.ok:
            n = ingest(_csv_rows(r.content))
            print(f"MalwareBazaar recent ({label}): {n:,} samples")
            if label != "key in path":
                base = url.rsplit("/", 1)[0] + "/"  # use the working form for the full dump too
            break
        problems.append(f"{label}: HTTP {r.status_code} - {redact(r.text.strip())[:200]!r}")
    else:
        raise SystemExit("x MalwareBazaar export rejected every auth method:\n  " + "\n  ".join(problems)
                         + "\nCheck the key at https://auth.abuse.ch/ (copy it again, no spaces).")

    for name in MB_FULL_CANDIDATES:
        try:
            n = ingest(_csv_rows(fetch(base + name)))
            print(f"MalwareBazaar full dump ({name}): {n:,} samples")
            break
        except Exception as exc:
            print(f"  full dump '{name}' unavailable: {redact(str(exc))[:120]}", file=sys.stderr)
    return hashes, families


def read_previous_hashes(path: Path | None) -> list[str]:
    """Carry forward yesterday's hash DB so coverage accumulates even with only the 48h export."""
    if not path or not path.exists():
        return []
    raw = gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes()
    return [raw[i:i + 32].hex() for i in range(0, len(raw) - len(raw) % 32, 32)]


def read_previous_families(path: Path | None) -> dict[str, str]:
    if not path or not path.exists():
        return {}
    out = {}
    for line in gzip.decompress(path.read_bytes()).decode("utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and len(parts[0]) == 64:
            out[parts[0]] = parts[1]
    return out


def build_hashes(out: Path, extra_hashes: Path | None, previous_dir: Path | None) -> tuple[int, int, int]:
    """Returns (total hashes, previous count, families)."""
    mb_hashes, mb_families = fetch_malwarebazaar()
    prev = read_previous_hashes(previous_dir / "hashes.bin.gz" if previous_dir else None)
    lines = prev + mb_hashes
    if extra_hashes and extra_hashes.exists():
        lines += extra_hashes.read_text().splitlines()
    count = build_hashdb(lines, out / "hashes.bin")
    with open(out / "hashes.bin", "rb") as fin, gzip.open(out / "hashes.bin.gz", "wb", 9) as gout:
        gout.write(fin.read())
    (out / "hashes.bin").unlink()
    print(f"hash DB: {count:,} unique SHA256 ({len(set(prev)):,} carried forward)")

    families = read_previous_families(previous_dir / "families.tsv.gz" if previous_dir else None)
    families.update(mb_families)
    with gzip.open(out / "families.tsv.gz", "wt", encoding="utf-8") as fh:
        for h, fam in sorted(families.items()):
            fh.write(f"{h}\t{fam}\n")
    print(f"families: {len(families):,}")
    return count, len(set(prev)), len(families)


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

    # Validate: only ship sources that compile with the current yara-python. Rules are
    # shipped as an encoded pack (never plain .yar) so Defender & co. don't flag them.
    good: dict[str, str] = {}
    for name, data in rules.items():
        src = data.decode("utf-8", errors="replace")
        try:
            yara.compile(source=src)
            good[name] = src
        except yara.Error as exc:
            print(f"! dropping {name}: {exc}", file=sys.stderr)
    (out / "yara.pack").write_bytes(rulepack.encode_rules(good))
    return len(good)


def build_bad_ips(out: Path) -> int:
    """Known-malicious IPs (C2 / botnet) from ThreatFox (last 48h) and Feodo Tracker."""
    import ipaddress

    bad: dict[str, str] = {}

    def add(ip: str, desc: str) -> None:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return
        bad.setdefault(ip, desc)

    try:
        blob = fetch(THREATFOX_RECENT.format(key=abuse_key()))
        text = unzip_text(blob) if blob[:2] == b"PK" else blob.decode("utf-8", errors="replace")
        data = json.loads(text)
        n = 0

        def walk(o):
            nonlocal n
            if isinstance(o, dict):
                if o.get("ioc_type") == "ip:port" and o.get("ioc_value"):
                    ip = str(o["ioc_value"]).rsplit(":", 1)[0].strip("[]")
                    add(ip, f"ThreatFox: {o.get('malware_printable') or o.get('threat_type') or 'C2'}")
                    n += 1
                for v in o.values():
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(data)
        print(f"ThreatFox recent: {n:,} ip:port IOCs")
    except Exception as exc:
        print(f"! ThreatFox export failed: {redact(str(exc))[:160]}", file=sys.stderr)
    try:
        for line in fetch(FEODO_BLOCKLIST).decode("utf-8", errors="replace").splitlines():
            if line and not line.startswith("#"):
                add(line.strip(), "Feodo Tracker: botnet C2")
    except Exception as exc:
        print(f"! Feodo Tracker blocklist failed: {redact(str(exc))[:160]}", file=sys.stderr)
    with gzip.open(out / "bad_ips.txt.gz", "wt", encoding="utf-8") as fh:
        fh.write("# ip<TAB>description\n")
        for ip, desc in sorted(bad.items()):
            fh.write(f"{ip}\t{desc}\n")
    print(f"bad IPs: {len(bad):,}")
    return len(bad)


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
                          ("yara.pack", "copy"), ("kev.json.gz", "gunzip"), ("cpe_map.json", "copy"),
                          ("bad_ips.txt.gz", "gunzip"), ("malicious_extensions.txt", "copy")):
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
    ap.add_argument("--previous", type=Path, default=None,
                    help="folder holding the previous release's hashes.bin.gz / families.tsv.gz to carry forward")
    ap.add_argument("--min-hashes", type=int, default=100,
                    help="fail the build if fewer hashes than this (protects users from an empty update)")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    hashes, previous, families = build_hashes(args.out, args.extra_hashes, args.previous)
    stats = {
        "hashes": hashes,
        "families": families,
        "yara_files": build_yara(args.out, args.extra_rules),
        "kev": build_kev(args.out),
        "bad_ips": build_bad_ips(args.out),
    }
    (args.out / "cpe_map.json").write_bytes((ROOT / "malify" / "data" / "cpe_map.json").read_bytes())
    ext_src = ROOT / "definitions" / "malicious_extensions.txt"
    (args.out / "malicious_extensions.txt").write_bytes(ext_src.read_bytes() if ext_src.exists() else b"")
    if stats["hashes"] < args.min_hashes or stats["hashes"] < previous:
        print(f"x {stats['hashes']} hashes (previous {previous}) - refusing to publish", file=sys.stderr)
        return 1
    if stats["yara_files"] == 0:
        print("x no community YARA rules compiled - refusing to publish", file=sys.stderr)
        return 1
    write_manifest(args.out, stats)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
