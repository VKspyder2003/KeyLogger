#!/usr/bin/env python3
"""
Modular local host-diagnostics collector for defensive lab environments.

Collects non-credential host diagnostics (OS/hardware info, optional public IP,
browser history metadata, DNS cache, Wi-Fi interface/profile metadata,
installed software inventory, running processes, and allowlisted environment
variables), compresses and Base64-encodes the report, and splits large outputs
into configurable chunks.

Safety & Lab Scope:
    - Designed exclusively for local, authorized cybersecurity education labs.
    - Does NOT extract Wi-Fi keys/passwords (no ``netsh ... key=clear``).
    - Does NOT transmit data over the network to any exfiltration endpoint.
    - Provides a local mock/unit-test mode via ``--test`` or ``unittest``.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import gzip
import importlib.util
import io
import logging
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union
import unittest
from unittest import mock
import urllib.request
from xml.etree import ElementTree
import zlib
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------------------
# Logging configuration (quiet by default; callers may configure handlers)
# ---------------------------------------------------------------------------
logger = logging.getLogger(__name__)
if not logger.handlers:
    logging.basicConfig(
        level=logging.WARNING,
        format="[%(levelname)s] %(message)s",
    )

# ---------------------------------------------------------------------------
# Constants and default configuration
# ---------------------------------------------------------------------------
# Microseconds between Windows/WebKit epoch (1601-01-01) and Unix epoch (1970-01-01)
WEBKIT_EPOCH_OFFSET_US: int = 11_644_473_600 * 1_000_000

DEFAULT_MAX_CHUNK_BYTES: int = 900_000
DEFAULT_HISTORY_LOOKBACK_MINUTES: int = 30
DEFAULT_HISTORY_MAX_ROWS: int = 100
DEFAULT_SUBPROCESS_TIMEOUT_SEC: int = 15
DEFAULT_SYSTEMINFO_TIMEOUT_SEC: int = 30
DEFAULT_NETWORK_TIMEOUT_SEC: int = 5

DEFAULT_CHROMIUM_ROOTS: Tuple[Tuple[str, str], ...] = (
    ("Chrome", r"~\AppData\Local\Google\Chrome\User Data"),
    ("Edge", r"~\AppData\Local\Microsoft\Edge\User Data"),
    ("Brave", r"~\AppData\Local\BraveSoftware\Brave-Browser\User Data"),
    ("Opera", r"~\AppData\Roaming\Opera Software\Opera Stable"),
)
DEFAULT_FIREFOX_PROFILES_ROOT: str = r"~\AppData\Roaming\Mozilla\Firefox\Profiles"

DEFAULT_PUBLIC_IP_URLS: Tuple[str, ...] = (
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
)

DEFAULT_REGISTRY_UNINSTALL_PATHS: Tuple[str, ...] = (
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
)

# Curated allowlist of non-sensitive diagnostic environment variables.
# Intentionally excludes API keys, tokens, passwords, and session secrets.
DEFAULT_ENV_ALLOWLIST: Tuple[str, ...] = (
    "ALLUSERSPROFILE",
    "APPDATA",
    "COMPUTERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "LOGONSERVER",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PSModulePath",
    "PUBLIC",
    "SESSIONNAME",
    "SystemDrive",
    "SystemRoot",
    "TEMP",
    "TMP",
    "USERDNSDOMAIN",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "WINDIR",
)


@dataclass(frozen=True)
class CollectorConfig:
    """Configuration options for all host-diagnostic collectors."""

    history_lookback_minutes: int = DEFAULT_HISTORY_LOOKBACK_MINUTES
    history_max_rows: int = DEFAULT_HISTORY_MAX_ROWS
    chromium_roots: Tuple[Tuple[str, str], ...] = DEFAULT_CHROMIUM_ROOTS
    firefox_profiles_root: str = DEFAULT_FIREFOX_PROFILES_ROOT
    public_ip_urls: Tuple[str, ...] = DEFAULT_PUBLIC_IP_URLS
    allow_network: bool = True
    subprocess_timeout_sec: int = DEFAULT_SUBPROCESS_TIMEOUT_SEC
    systeminfo_timeout_sec: int = DEFAULT_SYSTEMINFO_TIMEOUT_SEC
    network_timeout_sec: int = DEFAULT_NETWORK_TIMEOUT_SEC
    registry_uninstall_paths: Tuple[str, ...] = DEFAULT_REGISTRY_UNINSTALL_PATHS
    env_allowlist: Tuple[str, ...] = DEFAULT_ENV_ALLOWLIST
    compression_method: str = "zlib"
    max_chunk_bytes: int = DEFAULT_MAX_CHUNK_BYTES

    @classmethod
    def from_dict(cls, overrides: Optional[Dict[str, object]]) -> "CollectorConfig":
        """Create a CollectorConfig from a partial configuration dictionary."""
        if not overrides:
            return cls()
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in overrides.items() if k in valid_fields}
        return cls(**filtered)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Timestamp and encoding helpers
# ---------------------------------------------------------------------------
def datetime_to_webkit_us(dt: datetime) -> int:
    """Convert an aware datetime to Chromium WebKit microseconds (since 1601)."""
    aware = dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return int(aware.timestamp() * 1_000_000) + WEBKIT_EPOCH_OFFSET_US


def webkit_us_to_datetime(webkit_us: int) -> datetime:
    """Convert Chromium WebKit microseconds (since 1601) to a UTC datetime."""
    unix_seconds = (webkit_us - WEBKIT_EPOCH_OFFSET_US) / 1_000_000
    return datetime.fromtimestamp(unix_seconds, tz=timezone.utc)


def compress_and_encode(text: str, method: str = "zlib") -> str:
    """Compress a UTF-8 string with zlib or gzip and Base64-encode the bytes."""
    raw_bytes = text.encode("utf-8")
    normalized = method.lower()
    if normalized == "zlib":
        compressed = zlib.compress(raw_bytes, level=9)
    elif normalized == "gzip":
        compressed = gzip.compress(raw_bytes, compresslevel=9)
    else:
        raise ValueError(f"Unsupported compression method: {method!r}")
    return base64.b64encode(compressed).decode("ascii")


def decode_and_decompress(encoded_payload: str, method: str = "zlib") -> str:
    """Base64-decode and decompress a payload produced by compress_and_encode."""
    compressed = base64.b64decode(encoded_payload.encode("ascii"))
    normalized = method.lower()
    if normalized == "zlib":
        return zlib.decompress(compressed).decode("utf-8")
    if normalized == "gzip":
        return gzip.decompress(compressed).decode("utf-8")
    raise ValueError(f"Unsupported compression method: {method!r}")


def decode_chunks(
    chunk_paths: Sequence[Union[str, Path]],
    compression: str = "zlib",
) -> str:
    """Reassemble, Base64-decode, and decompress one or more report chunks."""
    if not chunk_paths:
        raise ValueError("No chunk paths provided.")
    parts: List[str] = []
    for path in chunk_paths:
        parts.append(Path(path).read_text(encoding="utf-8"))
    return decode_and_decompress("".join(parts), method=compression)


# ---------------------------------------------------------------------------
# Base collector
# ---------------------------------------------------------------------------
class BaseCollector(ABC):
    """Abstract base class for independent host-diagnostic collectors."""

    def __init__(
        self,
        config: Optional[CollectorConfig] = None,
        enabled: bool = True,
    ) -> None:
        self.config: CollectorConfig = config or CollectorConfig()
        self.enabled: bool = enabled

    @property
    def name(self) -> str:
        """Human-readable collector identifier."""
        return self.__class__.__name__

    @abstractmethod
    def is_available(self) -> bool:
        """Return True if this collector can run in the current environment."""

    @abstractmethod
    def collect(self) -> str:
        """Collect diagnostic data and return formatted text."""

    def _run_command(
        self,
        args: Sequence[str],
        timeout: Optional[int] = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run an external command safely without shell=True."""
        effective_timeout = (
            timeout if timeout is not None else self.config.subprocess_timeout_sec
        )
        return subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            timeout=effective_timeout,
            check=False,
        )


# ---------------------------------------------------------------------------
# 1. Host info (systeminfo / platform fallback + optional public IP)
# ---------------------------------------------------------------------------
class HostInfoCollector(BaseCollector):
    """Collects operating system summary and optional public IP address."""

    def is_available(self) -> bool:
        """Host platform metadata is always available via stdlib fallback."""
        return True

    def collect(self) -> str:
        """Gather OS details via systeminfo (with platform fallback) and public IP."""
        lines: List[str] = ["\nHost Information:\n"]
        lines.append(self._collect_system_summary())
        lines.append(self._get_public_ip())
        return "".join(lines)

    def _collect_system_summary(self) -> str:
        """Run Windows systeminfo when available, falling back to platform.uname."""
        if platform.system() == "Windows" and shutil.which("systeminfo"):
            try:
                result = self._run_command(
                    ["systeminfo"],
                    timeout=self.config.systeminfo_timeout_sec,
                )
                if result.returncode == 0 and result.stdout.strip():
                    return result.stdout.strip() + "\n"
                err = result.stderr.strip() or f"exit code {result.returncode}"
                logger.debug("systeminfo failed (%s); using platform fallback.", err)
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("systeminfo error (%s); using platform fallback.", exc)

        uname = platform.uname()
        return (
            f"System: {uname.system}\n"
            f"Node: {uname.node}\n"
            f"Release: {uname.release}\n"
            f"Version: {uname.version}\n"
            f"Machine: {uname.machine}\n"
            f"Processor: {uname.processor or 'unknown'}\n"
            f"Python: {platform.python_version()}\n"
        )

    def _get_public_ip(self) -> str:
        """Fetch public IP using requests if installed, else urllib.request."""
        if not self.config.allow_network:
            return "Public IP: skipped (offline mode)\n"

        requests_get = self._load_requests_get()
        for url in self.config.public_ip_urls:
            try:
                if requests_get is not None:
                    resp = requests_get(url, timeout=self.config.network_timeout_sec)
                    resp.raise_for_status()
                    ip = resp.text.strip()
                else:
                    ip = self._fetch_url_urllib(url, self.config.network_timeout_sec)
                if ip and len(ip) <= 64 and "<" not in ip:
                    return f"Public IP: {ip}\n"
            except Exception as exc:
                logger.debug("Public IP lookup failed for %s: %s", url, exc)

        return "Public IP: unavailable\n"

    @staticmethod
    def _load_requests_get() -> Optional[Callable[..., object]]:
        """Return requests.get if requests is importable, otherwise None."""
        if importlib.util.find_spec("requests") is None:
            return None
        try:
            import requests  # type: ignore[import-untyped]

            return requests.get
        except ImportError:
            return None

    @staticmethod
    def _fetch_url_urllib(url: str, timeout: int) -> str:
        """Fetch short text response via standard-library urllib."""
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "LabHostDiagnostics/1.0"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace").strip()


# ---------------------------------------------------------------------------
# 2. Browser history (multi-browser, temp-copy lock workaround)
# ---------------------------------------------------------------------------
class BrowserHistoryCollector(BaseCollector):
    """Collects recent visited URLs from Chromium-family browsers and Firefox."""

    def is_available(self) -> bool:
        """Always runnable; missing browsers/profiles are skipped gracefully."""
        return True

    def collect(self) -> str:
        """Inspect supported browser profiles and format recent visit history."""
        lines: List[str] = ["\nBrowser History:\n"]
        found_any = False

        for browser_name, root_pattern in self.config.chromium_roots:
            for profile_dir, history_db in self._discover_chromium_dbs(root_pattern):
                found_any = True
                lines.append(f"\n--- {browser_name} ({profile_dir.name}) ---\n")
                lines.append(self._extract_chromium_history(history_db))

        for profile_dir in self._discover_firefox_profiles():
            places_db = profile_dir / "places.sqlite"
            if places_db.is_file():
                found_any = True
                lines.append(f"\n--- Firefox ({profile_dir.name}) ---\n")
                lines.append(self._extract_firefox_history(places_db))

        if not found_any:
            lines.append("No browser history databases found.\n")
        return "".join(lines)

    @staticmethod
    def _discover_chromium_dbs(root_pattern: str) -> List[Tuple[Path, Path]]:
        """Locate Chromium History DBs in a profile dir or User Data root."""
        root = Path(root_pattern).expanduser()
        if not root.exists():
            return []

        candidates: List[Path] = []
        if (root / "History").is_file() or (root / "history").is_file():
            candidates.append(root)
        else:
            default_dir = root / "Default"
            if default_dir.is_dir():
                candidates.append(default_dir)
            for profile_dir in sorted(root.glob("Profile *")):
                if profile_dir.is_dir():
                    candidates.append(profile_dir)

        discovered: List[Tuple[Path, Path]] = []
        seen: set[Path] = set()
        for profile_dir in candidates:
            for filename in ("History", "history"):
                db_path = profile_dir / filename
                if db_path.is_file():
                    resolved = db_path.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        discovered.append((profile_dir, db_path))
                    break
        return discovered

    def _discover_firefox_profiles(self) -> List[Path]:
        """Return existing Firefox profile directories under the configured root."""
        root = Path(self.config.firefox_profiles_root).expanduser()
        if not root.is_dir():
            return []
        return sorted(p for p in root.iterdir() if p.is_dir())

    @staticmethod
    def _copy_db_to_temp_dir(db_path: Path, tmp_dir: Path) -> Path:
        """Copy an SQLite DB and optional WAL/SHM sidecars to a temp directory."""
        copied_db = tmp_dir / db_path.name
        shutil.copy2(db_path, copied_db)
        for suffix in ("-wal", "-shm"):
            sidecar = db_path.with_name(db_path.name + suffix)
            if sidecar.is_file():
                try:
                    shutil.copy2(sidecar, tmp_dir / sidecar.name)
                except OSError as exc:
                    logger.debug("Skipping sidecar %s: %s", sidecar, exc)
        return copied_db

    @staticmethod
    def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
        """Open an SQLite database copy in strict read-only URI mode."""
        return sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)

    def _extract_chromium_history(self, db_path: Path) -> str:
        """Read recent URLs from a Chromium History DB via a temporary copy."""
        threshold = datetime.now(timezone.utc) - timedelta(
            minutes=self.config.history_lookback_minutes
        )
        threshold_webkit_us = datetime_to_webkit_us(threshold)

        try:
            with tempfile.TemporaryDirectory(prefix="com_info_chr_") as tmp:
                copied_db = self._copy_db_to_temp_dir(db_path, Path(tmp))
                conn = self._open_readonly_sqlite(copied_db)
                try:
                    cursor = conn.cursor()
                    query = (
                        "SELECT urls.url, MAX(visits.visit_time) "
                        "FROM urls "
                        "INNER JOIN visits ON urls.id = visits.url "
                        "WHERE urls.hidden = 0 AND visits.visit_time > ? "
                        "GROUP BY urls.url "
                        "ORDER BY MAX(visits.visit_time) DESC "
                        "LIMIT ?"
                    )
                    cursor.execute(
                        query,
                        (threshold_webkit_us, self.config.history_max_rows),
                    )
                    rows = cursor.fetchall()
                finally:
                    conn.close()
        except (sqlite3.Error, OSError) as exc:
            return f"Could not read Chromium history ({db_path.name}): {exc}\n"

        if not rows:
            return "No recent visits in lookback window.\n"

        out: List[str] = []
        for url, last_visit_us in rows:
            visit_dt = webkit_us_to_datetime(int(last_visit_us))
            out.append(
                f"URL: {url}\n  Last Visit (UTC): {visit_dt:%Y-%m-%d %H:%M:%S}\n"
            )
        return "".join(out)

    def _extract_firefox_history(self, places_db: Path) -> str:
        """Read recent URLs from a Firefox places.sqlite DB via a temporary copy."""
        threshold = datetime.now(timezone.utc) - timedelta(
            minutes=self.config.history_lookback_minutes
        )
        threshold_unix_us = int(threshold.timestamp() * 1_000_000)

        try:
            with tempfile.TemporaryDirectory(prefix="com_info_ff_") as tmp:
                copied_db = self._copy_db_to_temp_dir(places_db, Path(tmp))
                conn = self._open_readonly_sqlite(copied_db)
                try:
                    cursor = conn.cursor()
                    query = (
                        "SELECT url, last_visit_date "
                        "FROM moz_places "
                        "WHERE last_visit_date IS NOT NULL "
                        "AND last_visit_date > ? "
                        "ORDER BY last_visit_date DESC "
                        "LIMIT ?"
                    )
                    cursor.execute(
                        query,
                        (threshold_unix_us, self.config.history_max_rows),
                    )
                    rows = cursor.fetchall()
                finally:
                    conn.close()
        except (sqlite3.Error, OSError) as exc:
            return f"Could not read Firefox history ({places_db.name}): {exc}\n"

        if not rows:
            return "No recent visits in lookback window.\n"

        out: List[str] = []
        for url, last_visit_us in rows:
            visit_dt = datetime.fromtimestamp(
                int(last_visit_us) / 1_000_000,
                tz=timezone.utc,
            )
            out.append(
                f"URL: {url}\n  Last Visit (UTC): {visit_dt:%Y-%m-%d %H:%M:%S}\n"
            )
        return "".join(out)


# ---------------------------------------------------------------------------
# 3. DNS cache (PowerShell with ipconfig /displaydns fallback)
# ---------------------------------------------------------------------------
class DNSCacheCollector(BaseCollector):
    """Collects local DNS resolver cache via PowerShell or ipconfig fallback."""

    def is_available(self) -> bool:
        """Available on Windows when powershell/pwsh or ipconfig is present."""
        if platform.system() != "Windows":
            return False
        return bool(
            self._find_powershell() or shutil.which("ipconfig")
        )

    def collect(self) -> str:
        """Query DNS cache using PowerShell first, falling back to ipconfig."""
        header = "\nDNS Cache:\n"
        ps_exe = self._find_powershell()
        if ps_exe:
            ps_output = self._collect_powershell(ps_exe)
            if ps_output is not None:
                return header + ps_output

        return header + self._collect_ipconfig()

    @staticmethod
    def _find_powershell() -> Optional[str]:
        """Locate powershell or pwsh on PATH without spawning a subprocess."""
        return shutil.which("powershell") or shutil.which("pwsh")

    def _collect_powershell(self, ps_exe: str) -> Optional[str]:
        """Attempt Get-DnsClientCache; return None to trigger fallback on failure."""
        try:
            result = self._run_command(
                [
                    ps_exe,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-DnsClientCache | Format-Table -AutoSize",
                ]
            )
            if result.returncode == 0:
                text = result.stdout.strip()
                return text + "\n" if text else "No DNS cache entries.\n"
            logger.debug(
                "PowerShell Get-DnsClientCache exited %d: %s",
                result.returncode,
                result.stderr.strip(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("PowerShell DNS cache query failed: %s", exc)
        return None

    def _collect_ipconfig(self) -> str:
        """Fallback DNS cache collection using ipconfig /displaydns."""
        if not shutil.which("ipconfig"):
            return "DNS cache unavailable (neither PowerShell nor ipconfig found).\n"
        try:
            result = self._run_command(["ipconfig", "/displaydns"])
            if result.returncode == 0:
                text = result.stdout.strip()
                return text + "\n" if text else "No DNS cache entries.\n"
            err = result.stderr.strip() or f"exit code {result.returncode}"
            return f"ipconfig /displaydns failed: {err}\n"
        except (OSError, subprocess.SubprocessError) as exc:
            return f"ipconfig fallback failed: {exc}\n"


# ---------------------------------------------------------------------------
# 4. Wi-Fi interfaces & profile metadata (non-credential, multi-pattern)
# ---------------------------------------------------------------------------
class WiFiCollector(BaseCollector):
    """
    Collects Wi-Fi interface status and configured profile metadata safely.

    Note: Intentionally omits ``key=clear`` and never extracts Wi-Fi
    passphrases/keys, reporting only profile names and security settings.
    """

    # Ordered patterns covering English and common localized netsh outputs
    PROFILE_PATTERNS: Tuple[re.Pattern[str], ...] = (
        re.compile(r"^\s*All User Profile\s*:\s*(.+?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*User Profile\s*:\s*(.+?)\s*$", re.IGNORECASE),
        re.compile(r"^\s*Profile\s*:\s*(.+?)\s*$", re.IGNORECASE),
    )
    GENERIC_COLON_PATTERN: re.Pattern[str] = re.compile(
        r"^\s*[^:\r\n]{2,40}\s*:\s+(.+?)\s*$"
    )
    WLAN_XML_NS: Dict[str, str] = {
        "w": "http://www.microsoft.com/networking/WLAN/profile/v1"
    }

    def is_available(self) -> bool:
        """Return True if netsh is available and WLAN interfaces respond."""
        if platform.system() != "Windows" or not shutil.which("netsh"):
            return False
        try:
            result = self._run_command(["netsh", "wlan", "show", "interfaces"], timeout=5)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def collect(self) -> str:
        """Collect Wi-Fi interface summary and profile names with XML fallback."""
        lines: List[str] = ["\nWi-Fi Information (metadata only):\n"]

        try:
            iface_res = self._run_command(["netsh", "wlan", "show", "interfaces"])
            if iface_res.returncode == 0 and iface_res.stdout.strip():
                lines.append(iface_res.stdout.strip() + "\n")
            elif iface_res.stderr.strip():
                lines.append(f"Interface query note: {iface_res.stderr.strip()}\n")
        except (OSError, subprocess.SubprocessError) as exc:
            lines.append(f"Interface query error: {exc}\n")

        profiles = self._collect_profiles_via_text()
        if profiles is None:
            profiles = self._collect_profiles_via_xml()

        if profiles:
            lines.append("Configured Profiles:\n")
            for profile in profiles:
                lines.append(f"  - {profile}\n")
        else:
            lines.append("No Wi-Fi profiles found or WLAN service unavailable.\n")

        return "".join(lines)

    def parse_profile_names(self, netsh_output: str) -> List[str]:
        """Extract profile names from ``netsh wlan show profiles`` text output."""
        found: List[str] = []
        seen: set[str] = set()

        for line in netsh_output.splitlines():
            for pattern in self.PROFILE_PATTERNS:
                match = pattern.match(line)
                if match:
                    name = match.group(1).strip()
                    if name and name not in seen:
                        seen.add(name)
                        found.append(name)
                    break

        if found:
            return found

        # Locale-agnostic fallback: inspect lines after the divider ("---")
        after_divider = False
        for line in netsh_output.splitlines():
            stripped = line.strip()
            if stripped and set(stripped) <= {"-", "="}:
                after_divider = True
                continue
            if after_divider:
                match = self.GENERIC_COLON_PATTERN.match(line)
                if match:
                    name = match.group(1).strip()
                    if name and name not in seen:
                        seen.add(name)
                        found.append(name)
        return found

    def _collect_profiles_via_text(self) -> Optional[List[str]]:
        """Query profile list via ``netsh wlan show profiles``."""
        try:
            result = self._run_command(["netsh", "wlan", "show", "profiles"])
            if result.returncode != 0:
                logger.debug(
                    "netsh wlan show profiles returned %d: %s",
                    result.returncode,
                    result.stderr.strip(),
                )
                return None
            profiles = self.parse_profile_names(result.stdout)
            return profiles if profiles else None
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Text Wi-Fi profile query failed: %s", exc)
            return None

    def _collect_profiles_via_xml(self) -> List[str]:
        """Fallback: export WLAN profile XMLs (without key=clear) and parse metadata."""
        profiles: List[str] = []
        try:
            with tempfile.TemporaryDirectory(prefix="com_info_wlan_") as tmp:
                tmp_dir = Path(tmp)
                result = self._run_command(
                    [
                        "netsh",
                        "wlan",
                        "export",
                        "profile",
                        f"folder={tmp_dir}",
                    ]
                )
                if result.returncode != 0:
                    logger.debug(
                        "netsh wlan export failed (%d): %s",
                        result.returncode,
                        result.stderr.strip(),
                    )
                    return []
                for xml_file in sorted(tmp_dir.glob("*.xml")):
                    parsed = self.parse_wlan_xml(xml_file)
                    if parsed:
                        profiles.append(parsed)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("XML Wi-Fi profile fallback failed: %s", exc)
        return profiles

    @classmethod
    def parse_wlan_xml(cls, xml_path: Path) -> Optional[str]:
        """Parse SSID name and auth/encryption type from an exported WLAN XML."""
        try:
            tree = ElementTree.parse(xml_path)
        except (ElementTree.ParseError, OSError) as exc:
            logger.debug("Failed to parse WLAN XML %s: %s", xml_path.name, exc)
            return None

        name_el = tree.find(".//w:name", cls.WLAN_XML_NS)
        if name_el is None or not (name_el.text and name_el.text.strip()):
            return None

        auth_el = tree.find(".//w:authentication", cls.WLAN_XML_NS)
        enc_el = tree.find(".//w:encryption", cls.WLAN_XML_NS)
        auth = auth_el.text.strip() if auth_el is not None and auth_el.text else "unknown"
        enc = enc_el.text.strip() if enc_el is not None and enc_el.text else "unknown"
        return f"{name_el.text.strip()} (auth={auth}, encryption={enc})"


# ---------------------------------------------------------------------------
# 5. Installed software (winreg primary with reg.exe CLI fallback)
# ---------------------------------------------------------------------------
class InstalledSoftwareCollector(BaseCollector):
    """Collects installed software names and versions from Windows Uninstall keys."""

    REG_LINE_PATTERN: re.Pattern[str] = re.compile(
        r"^\s*(DisplayName|DisplayVersion|Publisher)\s+REG_(?:SZ|EXPAND_SZ)\s+(.+?)\s*$"
    )

    def is_available(self) -> bool:
        """Available on Windows via winreg or reg.exe."""
        if platform.system() != "Windows":
            return False
        return (importlib.util.find_spec("winreg") is not None) or bool(
            shutil.which("reg")
        )

    def collect(self) -> str:
        """Query Uninstall registry hives and return a sorted software list."""
        lines: List[str] = ["\nInstalled Software:\n"]
        entries = self._collect_via_winreg()
        if entries is None:
            entries = self._collect_via_reg_cli()

        if entries:
            for item in sorted(entries, key=str.casefold):
                lines.append(f"{item}\n")
        else:
            lines.append("No installed software entries found.\n")
        return "".join(lines)

    def _collect_via_winreg(self) -> Optional[set[str]]:
        """Read Uninstall entries directly using stdlib winreg."""
        if importlib.util.find_spec("winreg") is None:
            return None
        try:
            import winreg
        except ImportError:
            return None

        hive_map = {
            "HKLM": winreg.HKEY_LOCAL_MACHINE,
            "HKCU": winreg.HKEY_CURRENT_USER,
        }
        software: set[str] = set()
        for full_path in self.config.registry_uninstall_paths:
            hive_name, _, subkey = full_path.partition("\\")
            hive = hive_map.get(hive_name.upper())
            if hive is None or not subkey:
                continue
            try:
                with winreg.OpenKey(hive, subkey) as root_key:
                    index = 0
                    while True:
                        try:
                            child_name = winreg.EnumKey(root_key, index)
                        except OSError:
                            break
                        index += 1
                        entry = self._read_winreg_entry(winreg, root_key, child_name)
                        if entry:
                            software.add(entry)
            except OSError:
                continue
        return software

    @staticmethod
    def _read_winreg_entry(
        winreg_mod: object,
        root_key: object,
        child_name: str,
    ) -> Optional[str]:
        """Extract DisplayName, DisplayVersion, and Publisher from a subkey."""
        try:
            with winreg_mod.OpenKey(root_key, child_name) as subkey:  # type: ignore[attr-defined]
                display_name, _ = winreg_mod.QueryValueEx(subkey, "DisplayName")  # type: ignore[attr-defined]
                name = str(display_name).strip()
                if not name:
                    return None
                version = ""
                try:
                    ver_val, _ = winreg_mod.QueryValueEx(subkey, "DisplayVersion")  # type: ignore[attr-defined]
                    version = str(ver_val).strip()
                except OSError:
                    pass
                return f"{name} ({version})" if version else name
        except OSError:
            return None

    def _collect_via_reg_cli(self) -> set[str]:
        """Fallback: query Uninstall registry paths via ``reg query``."""
        software: set[str] = set()
        if not shutil.which("reg"):
            return software

        for reg_path in self.config.registry_uninstall_paths:
            try:
                result = self._run_command(["reg", "query", reg_path, "/s"])
                if result.returncode == 0 and result.stdout:
                    software.update(self.parse_reg_query_output(result.stdout))
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug("reg query failed for %s: %s", reg_path, exc)
        return software

    @classmethod
    def parse_reg_query_output(cls, output: str) -> set[str]:
        """Parse DisplayName and DisplayVersion from ``reg query /s`` output."""
        software: set[str] = set()
        current: Dict[str, str] = {}

        def flush_current() -> None:
            name = current.get("DisplayName", "").strip()
            if name:
                ver = current.get("DisplayVersion", "").strip()
                software.add(f"{name} ({ver})" if ver else name)

        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith(("HKEY_", "HKLM\\", "HKCU\\")):
                flush_current()
                current = {}
                continue
            match = cls.REG_LINE_PATTERN.match(line)
            if match:
                current[match.group(1)] = match.group(2).strip()
        flush_current()
        return software


# ---------------------------------------------------------------------------
# 6. Running processes (psutil with tasklist / ps fallback)
# ---------------------------------------------------------------------------
class RunningProcessesCollector(BaseCollector):
    """Collects running processes using psutil when available, else OS CLI."""

    def is_available(self) -> bool:
        """Available if psutil, tasklist (Windows), or ps (POSIX) is present."""
        if self._psutil_available():
            return True
        if platform.system() == "Windows":
            return bool(shutil.which("tasklist"))
        return bool(shutil.which("ps"))

    def collect(self) -> str:
        """Collect process list via psutil or system command fallback."""
        header = "\nRunning Processes:\n"
        if self._psutil_available():
            psutil_out = self._collect_psutil()
            if psutil_out is not None:
                return header + psutil_out
        return header + self._collect_cli_fallback()

    @staticmethod
    def _psutil_available() -> bool:
        """Check whether psutil can be imported."""
        return importlib.util.find_spec("psutil") is not None

    def _collect_psutil(self) -> Optional[str]:
        """Enumerate processes via psutil; return None to fall back on error."""
        try:
            import psutil  # type: ignore[import-untyped]

            lines: List[str] = []
            for proc in psutil.process_iter(["pid", "name", "username"]):
                try:
                    info = proc.info
                    name = info.get("name") or "unknown"
                    pid = info.get("pid")
                    user = info.get("username") or "N/A"
                    lines.append(f"{name} (PID: {pid}, User: {user})")
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
            return "\n".join(lines) + "\n"
        except Exception as exc:
            logger.debug("psutil collection error: %s", exc)
            return None

    def _collect_cli_fallback(self) -> str:
        """Fallback to tasklist on Windows or ps on POSIX."""
        if platform.system() == "Windows":
            if not shutil.which("tasklist"):
                return "Process list unavailable (psutil and tasklist missing).\n"
            cmd = ["tasklist", "/V", "/FO", "CSV", "/NH"]
        else:
            if not shutil.which("ps"):
                return "Process list unavailable (psutil and ps missing).\n"
            cmd = ["ps", "-eo", "pid,comm,user"]

        try:
            result = self._run_command(cmd)
            if result.returncode == 0:
                return result.stdout.strip() + "\n" if result.stdout.strip() else "No processes.\n"
            err = result.stderr.strip() or f"exit code {result.returncode}"
            return f"{cmd[0]} failed: {err}\n"
        except (OSError, subprocess.SubprocessError) as exc:
            return f"{cmd[0]} fallback failed: {exc}\n"


# ---------------------------------------------------------------------------
# 7. Environment variables (filtered allowlist)
# ---------------------------------------------------------------------------
class EnvironmentCollector(BaseCollector):
    """Collects only curated, non-sensitive environment variables."""

    def is_available(self) -> bool:
        """Environment dictionary is always readable."""
        return True

    def collect(self) -> str:
        """Format allowlisted environment variables present in os.environ."""
        lines: List[str] = ["\nEnvironment Variables (Allowlisted):\n"]
        for var in self.config.env_allowlist:
            value = os.environ.get(var)
            if value is not None:
                lines.append(f"{var}={value}\n")
        return "".join(lines)


# ---------------------------------------------------------------------------
# Orchestrator: fetch_info
# ---------------------------------------------------------------------------
def build_default_collectors(config: CollectorConfig) -> List[BaseCollector]:
    """Instantiate the default ordered list of diagnostic collectors."""
    return [
        HostInfoCollector(config=config),
        BrowserHistoryCollector(config=config),
        DNSCacheCollector(config=config),
        WiFiCollector(config=config),
        InstalledSoftwareCollector(config=config),
        RunningProcessesCollector(config=config),
        EnvironmentCollector(config=config),
    ]


def write_encoded_chunks(
    encoded_payload: str,
    output_path: Union[str, Path],
    max_chunk_bytes: int,
) -> List[str]:
    """Write a Base64 string to one file or split it into numbered part files."""
    if max_chunk_bytes <= 0:
        raise ValueError("max_chunk_bytes must be a positive integer.")

    base_path = Path(output_path)
    base_path.parent.mkdir(parents=True, exist_ok=True)

    if len(encoded_payload) <= max_chunk_bytes:
        base_path.write_text(encoded_payload, encoding="utf-8")
        return [str(base_path)]

    chunk_paths: List[str] = []
    for part_idx, offset in enumerate(
        range(0, len(encoded_payload), max_chunk_bytes),
        start=1,
    ):
        chunk = encoded_payload[offset : offset + max_chunk_bytes]
        chunk_path = base_path.with_name(
            f"{base_path.stem}_part{part_idx}{base_path.suffix}"
        )
        chunk_path.write_text(chunk, encoding="utf-8")
        chunk_paths.append(str(chunk_path))
    return chunk_paths


def fetch_info(
    output_path: str,
    max_chunk_bytes: int = DEFAULT_MAX_CHUNK_BYTES,
    config: Optional[CollectorConfig] = None,
    collectors: Optional[Sequence[BaseCollector]] = None,
) -> List[str]:
    """
    Run enabled collectors, compress and Base64-encode the report, and write chunks.

    Args:
        output_path: Base path for the output file (without chunk suffix).
        max_chunk_bytes: Maximum character/byte length per output chunk.
        config: Optional CollectorConfig overriding defaults.
        collectors: Optional custom sequence of BaseCollector instances.

    Returns:
        List of string file paths for the written report chunk(s).
    """
    cfg = config or CollectorConfig(max_chunk_bytes=max_chunk_bytes)
    effective_chunk_limit = (
        max_chunk_bytes if config is None else cfg.max_chunk_bytes
    )
    active_collectors = (
        list(collectors)
        if collectors is not None
        else build_default_collectors(cfg)
    )

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    sections: List[str] = [f"=== System Diagnostics Report {timestamp} ===\n"]

    for collector in active_collectors:
        if not collector.enabled:
            continue
        try:
            if collector.is_available():
                sections.append(collector.collect())
            else:
                sections.append(f"\n[{collector.name}] skipped - unavailable.\n")
        except Exception as exc:
            sections.append(f"\n[{collector.name}] error: {exc}\n")

    full_report = "".join(sections)
    encoded = compress_and_encode(full_report, method=cfg.compression_method)
    chunk_paths = write_encoded_chunks(
        encoded_payload=encoded,
        output_path=output_path,
        max_chunk_bytes=effective_chunk_limit,
    )
    logger.info("Diagnostics report saved to %d file(s).", len(chunk_paths))
    return chunk_paths


# ---------------------------------------------------------------------------
# Local non-exfiltrating test helper & unittest suite
# ---------------------------------------------------------------------------
def test(offline: bool = True, max_preview_chars: int = 1500) -> str:
    """
    Run the collector locally into a temporary directory without sending data.

    Returns the decoded report text after verifying round-trip compression.
    """
    cfg = CollectorConfig(allow_network=not offline)
    with tempfile.TemporaryDirectory(prefix="com_info_local_test_") as tmp_dir:
        out_path = Path(tmp_dir) / "local_diagnostics.txt"
        chunks = fetch_info(str(out_path), config=cfg)
        decoded = decode_chunks(chunks, compression=cfg.compression_method)
        print(f"Generated {len(chunks)} local chunk(s), decoded {len(decoded)} chars.")
        print(decoded[:max_preview_chars])
        return decoded


class ComInfoUnitTests(unittest.TestCase):
    """Self-contained unit tests using temp files and mocks (zero exfiltration)."""

    def test_chromium_webkit_timestamp_roundtrip(self) -> None:
        now = datetime(2026, 5, 1, 12, 30, 0, tzinfo=timezone.utc)
        webkit_us = datetime_to_webkit_us(now)
        restored = webkit_us_to_datetime(webkit_us)
        self.assertEqual(restored, now)

    def test_chromium_and_firefox_history_with_open_lock_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            chrome_default = root / "Chrome" / "User Data" / "Default"
            chrome_default.mkdir(parents=True)
            chrome_db = chrome_default / "History"

            recent_dt = datetime.now(timezone.utc) - timedelta(minutes=5)
            old_dt = datetime.now(timezone.utc) - timedelta(days=2)

            conn = sqlite3.connect(str(chrome_db))
            conn.execute(
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, hidden INTEGER)"
            )
            conn.execute(
                "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)"
            )
            conn.execute(
                "INSERT INTO urls (id, url, hidden) VALUES (1, 'https://example.local/recent', 0)"
            )
            conn.execute(
                "INSERT INTO urls (id, url, hidden) VALUES (2, 'https://example.local/old', 0)"
            )
            conn.execute(
                "INSERT INTO visits (id, url, visit_time) VALUES (1, 1, ?)",
                (datetime_to_webkit_us(recent_dt),),
            )
            conn.execute(
                "INSERT INTO visits (id, url, visit_time) VALUES (2, 2, ?)",
                (datetime_to_webkit_us(old_dt),),
            )
            conn.commit()
            # Keep an active write transaction open to simulate browser DB lock
            conn.execute("BEGIN EXCLUSIVE")

            ff_root = root / "Firefox" / "Profiles"
            ff_profile = ff_root / "abc123.default-release"
            ff_profile.mkdir(parents=True)
            ff_db = ff_profile / "places.sqlite"
            ff_conn = sqlite3.connect(str(ff_db))
            ff_conn.execute(
                "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, last_visit_date INTEGER)"
            )
            ff_conn.execute(
                "INSERT INTO moz_places (id, url, last_visit_date) VALUES (1, 'https://ff.local/lab', ?)",
                (int(recent_dt.timestamp() * 1_000_000),),
            )
            ff_conn.commit()
            ff_conn.close()

            try:
                cfg = CollectorConfig(
                    chromium_roots=(
                        ("Chrome", str(root / "Chrome" / "User Data")),
                        ("MissingBrowser", str(root / "DoesNotExist")),
                    ),
                    firefox_profiles_root=str(ff_root),
                )
                output = BrowserHistoryCollector(cfg).collect()
            finally:
                conn.rollback()
                conn.close()

            self.assertIn("https://example.local/recent", output)
            self.assertNotIn("https://example.local/old", output)
            self.assertIn("https://ff.local/lab", output)

    def test_wifi_multi_regex_and_xml_without_clear_keys(self) -> None:
        collector = WiFiCollector()
        sample_en = (
            "Profiles on interface Wi-Fi:\n\n"
            "Group policy profiles (read only)\n"
            "---------------------------------\n"
            "    <None>\n\n"
            "User profiles\n"
            "-------------\n"
            "    All User Profile     : LabNet-5G\n"
            "    All User Profile     : GuestLab\n"
        )
        self.assertEqual(
            collector.parse_profile_names(sample_en),
            ["LabNet-5G", "GuestLab"],
        )

        sample_localized = (
            "Benutzerprofile\n"
            "---------------\n"
            "    Profil aller Benutzer : CampusWiFi\n"
        )
        self.assertEqual(
            collector.parse_profile_names(sample_localized),
            ["CampusWiFi"],
        )

        with tempfile.TemporaryDirectory() as tmp:
            xml_path = Path(tmp) / "sample.xml"
            xml_path.write_text(
                '<?xml version="1.0"?>'
                '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
                "<name>LabSSID</name>"
                "<MSM><security><authEncryption>"
                "<authentication>WPA2PSK</authentication>"
                "<encryption>AES</encryption>"
                "</authEncryption></security></MSM>"
                "</WLANProfile>",
                encoding="utf-8",
            )
            parsed = WiFiCollector.parse_wlan_xml(xml_path)
            self.assertEqual(parsed, "LabSSID (auth=WPA2PSK, encryption=AES)")

    def test_reg_query_parsing_and_deduplication(self) -> None:
        sample_reg = (
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App1\n"
            "    DisplayName    REG_SZ    Lab Tool\n"
            "    DisplayVersion    REG_SZ    1.2.3\n\n"
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App2\n"
            "    DisplayName    REG_EXPAND_SZ    Expanded App\n"
        )
        parsed = InstalledSoftwareCollector.parse_reg_query_output(sample_reg)
        self.assertEqual(parsed, {"Lab Tool (1.2.3)", "Expanded App"})

    def test_dns_powershell_failure_falls_back_to_ipconfig(self) -> None:
        collector = DNSCacheCollector()
        with mock.patch.object(
            DNSCacheCollector, "_find_powershell", return_value="powershell"
        ), mock.patch.object(
            shutil, "which", return_value="ipconfig"
        ), mock.patch.object(
            collector,
            "_run_command",
            side_effect=[
                subprocess.CompletedProcess(["powershell"], 1, stdout="", stderr="denied"),
                subprocess.CompletedProcess(
                    ["ipconfig", "/displaydns"],
                    0,
                    stdout="Record Name . . . . . : localhost.localdomain\n",
                    stderr="",
                ),
            ],
        ):
            out = collector.collect()
        self.assertIn("localhost.localdomain", out)

    def test_public_ip_urllib_fallback_and_offline_mode(self) -> None:
        offline_cfg = CollectorConfig(allow_network=False)
        self.assertIn("skipped (offline mode)", HostInfoCollector(offline_cfg)._get_public_ip())

        online_cfg = CollectorConfig(
            allow_network=True,
            public_ip_urls=("https://mock.local/ip",),
        )
        collector = HostInfoCollector(online_cfg)
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.read.return_value = b"192.0.2.10\n"
        with mock.patch.object(
            HostInfoCollector, "_load_requests_get", return_value=None
        ), mock.patch.object(
            urllib.request, "urlopen", return_value=fake_resp
        ):
            out = collector._get_public_ip()
        self.assertEqual(out, "Public IP: 192.0.2.10\n")

    def test_process_collector_psutil_missing_uses_cli_fallback(self) -> None:
        collector = RunningProcessesCollector()
        with mock.patch.object(
            RunningProcessesCollector, "_psutil_available", return_value=False
        ), mock.patch.object(
            shutil, "which", return_value="mock_cli"
        ), mock.patch.object(
            collector,
            "_run_command",
            return_value=subprocess.CompletedProcess(
                ["mock_cli"], 0, stdout='"python.exe","1234","Console","1","10,000 K"\n', stderr=""
            ),
        ):
            out = collector.collect()
        self.assertIn("python.exe", out)

    def test_environment_collector_filters_sensitive_vars(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"COMPUTERNAME": "LAB-VM-01", "MOCK_SECRET_TOKEN": "should_not_appear"},
            clear=False,
        ):
            out = EnvironmentCollector().collect()
        self.assertIn("COMPUTERNAME=LAB-VM-01", out)
        self.assertNotIn("MOCK_SECRET_TOKEN", out)
        self.assertNotIn("should_not_appear", out)

    def test_compression_chunking_and_fetch_info_resilience(self) -> None:
        class GoodCollector(BaseCollector):
            def is_available(self) -> bool:
                return True

            def collect(self) -> str:
                return "DIAGNOSTIC_OK " * 80

        class FailingCollector(BaseCollector):
            def is_available(self) -> bool:
                return True

            def collect(self) -> str:
                raise RuntimeError("simulated failure")

        class UnavailableCollector(BaseCollector):
            def is_available(self) -> bool:
                return False

            def collect(self) -> str:
                return "SHOULD_NOT_RUN"

        for method in ("zlib", "gzip"):
            cfg = CollectorConfig(compression_method=method, max_chunk_bytes=40)
            with tempfile.TemporaryDirectory() as tmp:
                base_out = Path(tmp) / "report.txt"
                chunks = fetch_info(
                    output_path=str(base_out),
                    config=cfg,
                    collectors=[
                        GoodCollector(cfg),
                        FailingCollector(cfg),
                        UnavailableCollector(cfg),
                    ],
                )
                self.assertGreater(len(chunks), 1)
                decoded = decode_chunks(chunks, compression=method)
                self.assertIn("DIAGNOSTIC_OK", decoded)
                self.assertIn("[FailingCollector] error: simulated failure", decoded)
                self.assertIn("[UnavailableCollector] skipped - unavailable.", decoded)
                self.assertNotIn("SHOULD_NOT_RUN", decoded)


def run_mock_tests() -> bool:
    """Execute ComInfoUnitTests cleanly and return True if all tests pass."""
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ComInfoUnitTests)
    stream = io.StringIO()
    runner = unittest.TextTestRunner(stream=stream, verbosity=2)
    result = runner.run(suite)
    print(stream.getvalue())
    return result.wasSuccessful()


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for local testing and unit-test verification."""
    parser = argparse.ArgumentParser(
        description="Local host-diagnostics collector (lab use only)."
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Run the mocked unit test suite locally without network calls.",
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help="Allow public IP lookup during local diagnostic run.",
    )
    args = parser.parse_args(argv)

    if args.test:
        return 0 if run_mock_tests() else 1

    test(offline=not args.online)
    return 0


if __name__ == "__main__":
    sys.exit(main())
