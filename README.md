# Malify

Open-source **anti-malware** and **vulnerability scanner** for Windows and Linux. Detection
definitions are rebuilt automatically **every day** by GitHub Actions, signed, and
published as a GitHub release. The app downloads and verifies them with `malify update`.

> ⚠️ Malify is a learning/portfolio project and a useful second-opinion scanner. It is
> **not** a replacement for Microsoft Defender or an EDR. Keep your real AV switched on.

## What it does

| | Anti-malware (`scan`, `watch`, `persistence`) | Vulnerability scanner (`vuln`) |
|---|---|---|
| **Engine** | SHA256 reputation (MalwareBazaar) · YARA (YARA-Forge core + built-in rules) · static heuristics · optional ClamAV | Software inventory → CVE lookup (NVD for Windows apps & OS build, OSV.dev for Linux packages & PyPI) |
| **Prioritisation** | Severity from rule metadata; known-bad hash = critical | **CISA KEV** match = critical, regardless of CVSS |
| **Extras** | Autostart/persistence audit (Run keys, services, scheduled tasks, WMI subscriptions, IFEO, Winlogon, cron, systemd, ld.so.preload), quarantine with restore, near-real-time folder watching | "Fixed in" versions, per-app CVE lists |
| **Output** | Console table · JSON · HTML · JSONL for **Microsoft Sentinel** | same |

## Desktop app (Windows)

Download **`Malify-Setup-x.y.z.exe`** from the [latest release](https://github.com/Marvvv26/Malify/releases/latest) and run it.
It installs per-user, so no admin prompt.

* **Dashboard:** protection status, **security score (0-100)** with what's costing points, **score history chart**,
  definitions version, last scan, real-time protection switch
* **Scan:** Quick / Full / Custom with live progress and cancel. It checks malware files, **running processes and loaded
  DLLs**, startup items, **browser extensions** (Chrome, Edge, Brave, Vivaldi, Opera, Firefox), **network connections
  to known C2/botnet IPs** (abuse.ch ThreatFox + Feodo Tracker), vulnerable software, and **Windows security settings**
  (Defender real-time/tamper/cloud/PUA, firewall, BitLocker, Secure Boot, UAC, SMBv1, RDP/NLA, auto-logon,
  Windows Update service, SmartScreen, LSA protection)
* **Network:** live view of which programs are connected where; end the process, block the IP, look it up
* **Timeline:** what appeared in the last 1/7/30 days: new executables/scripts, services (event 7045), scheduled
  tasks, Run-key changes, installed apps, extensions. Suspicious locations are highlighted, with CSV export
* **IOC sweep:** paste or import hashes (MD5/SHA1/SHA256), IPs, domains and file names (defanged values are fine)
  and hunt for them in files, running processes, live connections, the DNS cache and the hosts file
* **Scheduled scans:** daily quick and/or weekly full scan via Task Scheduler, with a notification when issues are found
* **VirusTotal built in:** add a free API key in Settings and selecting a flagged file shows how many engines
  detect it, the threat name and when it was first seen. Unknown files can be uploaded (asks first), and there's a
  **Check all on VirusTotal** button. Free keys allow 4 lookups/min and 500/day; results are cached for 24 hours
* **Digital signature verification:** flagged files get an Authenticode check (who signed it, and whether the
  signature is valid or broken). Weak heuristic hits on validly signed files are downgraded automatically;
  hash/YARA hits never are, because malware can be signed with stolen certificates
* **Update all vulnerable apps** in one go with winget; **Fix it (admin)** buttons for insecure Windows settings
* **Results:** severity-sorted findings with fix advice and one-click actions: **Quarantine**, **Allow**,
  **Check on VirusTotal**, **Open file location**, **Update with winget** (asks first), **Download page**, **Windows Update**
* **Quarantine:** restore or delete quarantined files
* **Settings:** theme (follows Windows light/dark by default), auto-update, watched folders, exclusions, NVD API key
* Tray icon. Closing the window keeps real-time protection running. Optional start-with-Windows, and a
  notification when new definitions are installed.

The installer optionally starts Malify with Windows and adds `malify-cli` to PATH.

> Unsigned builds trigger SmartScreen ("Windows protected your PC" → More info → Run anyway) until the app is code-signed.

Run from source instead: `pip install ".[gui]"` then `malify-gui` (or `python -m malify.gui`).

## Command line quick start

```bash
git clone https://github.com/Marvvv26/Malify && cd Malify
python -m venv .venv && .venv\Scripts\activate        # Linux: source .venv/bin/activate
pip install -e .

malify config set definitions_url https://github.com/Marvvv26/Malify/releases/download/definitions
malify config set definitions_public_key <PUBLIC KEY from setup step 2>
malify update                 # pull today's signed definitions
malify scan                   # quick scan (Downloads, Desktop, Documents, Temp, AppData, Startup + persistence)
malify scan --full --quarantine --html report.html
malify vuln                   # vulnerable software, KEV first
malify watch                  # near-real-time protection for Downloads/Desktop
```

Other commands: `malify vt <file|sha256>` (needs `malify config set vt_api_key …`), `malify system` (processes, extensions, network), `malify posture`, `malify ioc iocs.txt`,
`malify timeline --days 7 --suspicious`, `malify persistence --all`, `malify quarantine list|restore <id>|delete <id>|purge`,
`malify status`, `malify config show|allow <sha256>|exclude <path>`, `malify vuln --inventory`, `malify vuln --python`.

Exit codes: `0` clean · `1` a finding at or above `--fail-on` severity (default `high`) · `2` error / incomplete lookup.
This lets you use it in scripts and CI.

Test detection safely with the [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/).
Never commit real malware to this repo; GitHub's policies prohibit it, and only hashes and rules are needed.

## One-time GitHub setup (the daily update pipeline)

1. **Push this repo** to GitHub (public repos get free unlimited Actions minutes).
2. **Create a signing key:** `python scripts/generate_signing_key.py`
   * Private key → *Settings → Secrets and variables → Actions → New repository secret* named `MALIFY_SIGNING_KEY`
   * Public key → set as the default `definitions_public_key` in `malify/config.py` (and/or via `malify config set`)
3. **abuse.ch key (required):** get a free Auth-Key at <https://auth.abuse.ch/> and add it as the secret `ABUSECH_AUTH_KEY`. abuse.ch retired its keyless exports in Oct 2026, so the hash feed needs it. Hashes accumulate day by day, carried forward from the previous release.
4. `definitions_url` in `malify/config.py` already points at this repo's `definitions` release (change it if you fork).
5. **Actions tab → "Update definitions" → Run workflow.** After that it runs daily at 03:17 UTC and publishes to the rolling `definitions` release.

| Workflow | Trigger | What it does |
|---|---|---|
| `update-definitions.yml` | daily + manual + changes to `definitions/` | Pulls feeds, validates YARA, builds + signs the bundle, smoke-tests it, publishes |
| `ci.yml` | push / PR | Lint + tests on Windows and Linux |
| `release.yml` | tag `v*` | Builds `malify-windows-x64.exe` and `malify-linux-x64` with PyInstaller and attaches them to a release |

To ship an app release: bump `__version__` in `malify/__init__.py`, then either push a tag (`git tag v0.2.0 && git push --tags`) or go to **Actions → Release app → Run workflow** and tick **Publish**.

## Adding your own detections

* **Hashes:** add SHA256s (e.g. IOCs from an investigation) to `definitions/extra_hashes.txt`.
* **YARA:** drop `.yar` files in `definitions/yara/`. They are validated and shipped in the next build.
* **Software → CPE mappings** for the Windows vulnerability scanner: `malify/data/cpe_map.json`.

Pushing changes to these files triggers a definitions rebuild automatically.

## Code signing (optional)

Add a code-signing certificate as repository secrets `WINDOWS_CERT_PFX` (base64 of the .pfx) and
`WINDOWS_CERT_PASSWORD`. The release workflow then signs `Malify.exe`, `malify-cli.exe` and the installer,
which removes the SmartScreen warning once the certificate has built reputation. Without them, builds are unsigned.

## How updates are protected

`manifest.json` lists every definition file with its SHA256 and is signed with Ed25519 in
Actions. The client verifies the signature with the public key, then verifies every file
hash before swapping the new definitions in. A tampered or truncated update is rejected and
the previous definitions stay in place. The builder also refuses to publish if the hash
feed comes back nearly empty.

## Limitations (by design, for now)

* **No kernel driver:** `watch` reacts after a file is written. It can't block execution like
  Defender's minifilter. On-access blocking on Windows needs a Microsoft-signed driver.
* Windows vulnerability matching only covers apps listed in `cpe_map.json` (about 35 common
  apps plus the Windows OS build). Unmapped apps are skipped, not reported as safe.
* NVD without an API key is slow (one request every ~6 s). Get a free key at
  <https://nvd.nist.gov/developers/request-an-api-key> and set `MALIFY_NVD_API_KEY`.
* Community YARA rules can false-positive. Use `malify config allow <sha256>` or `exclude <path>`.

## Sending results to Microsoft Sentinel

See [docs/sentinel.md](docs/sentinel.md) for ingestion and ready-made KQL.

## Project layout

```
malify/
  cli.py                 commands
  malware/               hashdb, yara_engine, heuristics, clamav, scanner, persistence, quarantine, watcher
  vuln/                  inventory, nvd, osv, kev, scanner
  updater.py             signed definitions download/install
  report.py              console / JSON / JSONL / HTML
  rules/builtin.yar      always-on rules (EICAR, PowerShell cradles, LOLBins, LNK, macros, shell droppers)
  data/cpe_map.json      Windows software → CPE
scripts/                 build_definitions.py, generate_signing_key.py
definitions/             your custom hashes + YARA (merged into daily builds)
.github/workflows/       update-definitions, ci, release
```

## Licence

MIT. Detection content keeps its own licences: YARA-Forge rules (see each rule's
`license` meta), MalwareBazaar data (CC0), CISA KEV (public domain).
