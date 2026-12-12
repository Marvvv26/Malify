"""Configuration and on-disk locations."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

IS_WINDOWS = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")
IS_MAC = sys.platform == "darwin"


def default_data_dir() -> Path:
    override = os.environ.get("MALIFY_HOME")
    if override:
        return Path(override)
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "Malify"
    if IS_MAC:
        return Path.home() / "Library" / "Application Support" / "Malify"
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(xdg) / "malify"


def default_watch_paths() -> list[str]:
    home = Path.home()
    return [str(home / "Downloads"), str(home / "Desktop")]


@dataclass
class Config:
    # Where definition updates are published (a GitHub release with a fixed tag).
    # Points at this repo's rolling "definitions" release. Change it if you fork.
    definitions_url: str = "https://github.com/Marvvv26/Malify/releases/download/definitions"
    # Base64 Ed25519 public key used to verify manifest.json.sig. Empty = verification
    # is skipped with a warning (fine for development, not for real use).
    definitions_public_key: str = "Cl1S8YtzSvUtz/xscW9NVWFBB3VBGGgm6A38y+1dG5M="
    # Paths (prefixes) and SHA256 hashes that are never reported.
    exclude_paths: list[str] = field(default_factory=list)
    allow_hashes: list[str] = field(default_factory=list)
    # Skip files bigger than this when scanning.
    max_file_size_mb: int = 100
    # Folders watched by `malify watch`.
    watch_paths: list[str] = field(default_factory=default_watch_paths)
    # Optional ClamAV integration (uses clamdscan/clamscan if on PATH).
    use_clamav: bool = False
    # NVD API key (optional, raises rate limits). Env var MALIFY_NVD_API_KEY wins.
    nvd_api_key: str = ""
    # VirusTotal API key (free: 4 lookups/min, 500/day). Env var MALIFY_VT_API_KEY wins.
    vt_api_key: str = ""
    vt_auto_lookup: bool = True      # look up a file finding's hash when you select it
    # Desktop app settings.
    theme: str = "system"            # system | light | dark
    auto_update: bool = True         # update definitions when the app starts
    realtime_protection: bool = False
    show_low_severity: bool = False  # show low/informational findings in the results list
    notify_updates: bool = True      # tray notification when new definitions are installed
    # Scheduled scans (Windows Task Scheduler)
    schedule_quick: bool = False
    schedule_quick_time: str = "13:00"
    schedule_full: bool = False
    schedule_full_day: str = "SUN"
    schedule_full_time: str = "13:30"

    @property
    def data_dir(self) -> Path:
        return default_data_dir()

    @property
    def definitions_dir(self) -> Path:
        """The active definitions folder.

        Updates install into a fresh versioned subfolder (definitions/v-<version>) and then
        point definitions/CURRENT at it, so a folder that's in use (the hash DB is memory-
        mapped by scans and real-time protection) is never renamed or overwritten - Windows
        refuses that with "Access is denied". Older layouts kept files directly in definitions/."""
        root = self.data_dir / "definitions"
        try:
            name = (root / "CURRENT").read_text(encoding="utf-8").strip()
        except OSError:
            return root
        if name and "/" not in name and "\\" not in name and (root / name).is_dir():
            return root / name
        return root

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    def nvd_key(self) -> str:
        return os.environ.get("MALIFY_NVD_API_KEY", self.nvd_api_key)

    def vt_key(self) -> str:
        return os.environ.get("MALIFY_VT_API_KEY", self.vt_api_key)

    def is_excluded(self, path: str | Path) -> bool:
        p = os.path.normcase(os.path.abspath(str(path)))
        for ex in self.exclude_paths:
            exn = os.path.normcase(os.path.abspath(os.path.expandvars(os.path.expanduser(ex))))
            if p == exn or p.startswith(exn.rstrip("\\/") + os.sep):
                return True
        return False


def config_path() -> Path:
    return default_data_dir() / "config.json"


def load_config() -> Config:
    path = config_path()
    cfg = Config()
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"[!] Could not read {path}: {exc}; using defaults", file=sys.stderr)
            return cfg
        for key, value in data.items():
            if hasattr(cfg, key):
                setattr(cfg, key, value)
    # Lower-case allowlisted hashes once.
    cfg.allow_hashes = [h.lower() for h in cfg.allow_hashes]
    return cfg


def save_config(cfg: Config) -> Path:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")
    return path
