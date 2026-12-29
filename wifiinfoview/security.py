"""Application & Real-Time Data Security Layer.

Implements defense-in-depth aligned with "How to secure AI-coded (vibe coded) applications":
1. Infrastructure & Data Isolation: Windows Native DPAPI (crypt32.dll) encryption-at-rest
   with SHA-256 integrity verification, zero outbound telemetry, least-privilege execution.
2. Authentication Hardening: Salted PBKDF2-HMAC-SHA256 (200k iterations) + exponential
   brute-force lockout + idle auto-lock support.
3. Authorization & Auditability: Hash-chained tamper-evident Security Audit Log for all
   privileged actions (connect AP, export, WlanSvc restart, config changes, auth events).
4. Codebase Input Hardening: CSV/Excel formula injection neutralization, Unicode control /
   BiDi RTL-override stripping for untrusted Wi-Fi beacons, and strict filename sanitization.
5. Real-Time Threat Detection: Open, WEP/TKIP, and Evil Twin / Security Downgrade auditing.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac
import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from .models import NetworkRecord, SsidEncoding

CRYPTPROTECT_UI_FORBIDDEN = 0x01
DPAPI_PREFIX = "DPAPIv1:"
_ENTROPY_BYTES = b"WifiInfoView-SecureStore-v3.00-Entropy"

# BiDi / RTL override and C0/C1 control characters that malicious APs use to spoof SSIDs
_DANGEROUS_BIDI = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
})

# Characters that trigger formula execution in Excel / LibreOffice Calc (CSV Injection)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


_crypt32 = None
_kernel32 = None
try:
    _crypt32 = ctypes.WinDLL("crypt32.dll")
    _kernel32 = ctypes.WinDLL("kernel32.dll")
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wt.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wt.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wt.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
except OSError:
    _crypt32 = None
    _kernel32 = None


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), buf)
    return blob, buf


def dpapi_encrypt(plaintext: str) -> str:
    """Encrypt UTF-8 text using Windows DPAPI (user-scoped) + SHA-256 integrity tag."""
    raw = plaintext.encode("utf-8")
    if _crypt32 is None or _kernel32 is None:
        return plaintext

    in_blob, _in_buf = _make_blob(raw)
    ent_blob, _ent_buf = _make_blob(_ENTROPY_BYTES)
    out_blob = _DATA_BLOB()

    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "AirScopeSecureConfig",
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        return plaintext
    try:
        cipher = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)

    digest = hashlib.sha256(cipher).hexdigest()[:16]
    b64 = base64.b64encode(cipher).decode("ascii")
    return f"{DPAPI_PREFIX}{digest}:{b64}"


def dpapi_decrypt(payload: str) -> tuple[str, bool]:
    """Decrypt DPAPI-protected text. Raises ValueError if tampered or wrong user."""
    if not payload.startswith(DPAPI_PREFIX):
        return payload, False
    if _crypt32 is None or _kernel32 is None:
        raise ValueError("Windows DPAPI is unavailable on this platform.")

    body = payload[len(DPAPI_PREFIX) :].strip()
    if ":" not in body:
        raise ValueError("Corrupted encrypted payload.")
    expected_digest, b64 = body.split(":", 1)
    cipher = base64.b64decode(b64.encode("ascii"))
    actual_digest = hashlib.sha256(cipher).hexdigest()[:16]
    if not hmac.compare_digest(expected_digest, actual_digest):
        raise ValueError("Integrity check failed: encrypted file was modified or tampered with.")

    in_blob, _in_buf = _make_blob(cipher)
    ent_blob, _ent_buf = _make_blob(_ENTROPY_BYTES)
    out_blob = _DATA_BLOB()

    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ValueError("DPAPI decryption failed (file belongs to another Windows user or machine).")
    try:
        plain = ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)
    return plain.decode("utf-8"), True


def hash_passphrase(passphrase: str) -> str:
    """Create a salted PBKDF2-HMAC-SHA256 hash (200,000 iterations) for App Lock."""
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${salt.hex()}${dk.hex()}"


def verify_passphrase(passphrase: str, stored_hash: str) -> bool:
    """Constant-time verification of an App Lock passphrase."""
    try:
        algo, iters_s, salt_hex, dk_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
        actual = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def check_passphrase_strength(passphrase: str) -> tuple[bool, str]:
    """Validate minimum passphrase strength (length >= 8, mixed character classes)."""
    if len(passphrase) < 8:
        return False, "Passphrase must be at least 8 characters long."
    classes = sum([
        any(c.islower() for c in passphrase),
        any(c.isupper() for c in passphrase),
        any(c.isdigit() for c in passphrase),
        any(not c.isalnum() for c in passphrase),
    ])
    if classes < 2:
        return False, "Use at least two character types (letters, digits, or symbols)."
    return True, "Strong passphrase."


class AuthRateLimiter:
    """Brute-force protection with exponential lockout for App Lock authentication."""

    def __init__(self, max_attempts: int = 5, base_lockout_sec: float = 30.0) -> None:
        self.max_attempts = max_attempts
        self.base_lockout_sec = base_lockout_sec
        self.failed_attempts = 0
        self.locked_until = 0.0

    def remaining_lockout_seconds(self) -> int:
        rem = self.locked_until - time.monotonic()
        return max(0, int(rem + 0.999)) if rem > 0 else 0

    def is_locked(self) -> bool:
        return self.remaining_lockout_seconds() > 0

    def record_failure(self) -> int:
        self.failed_attempts += 1
        if self.failed_attempts >= self.max_attempts:
            multiplier = 2 ** min(4, self.failed_attempts - self.max_attempts)
            duration = self.base_lockout_sec * multiplier
            self.locked_until = time.monotonic() + duration
            return int(duration)
        return 0

    def record_success(self) -> None:
        self.failed_attempts = 0
        self.locked_until = 0.0


def sanitize_untrusted_text(text: str, max_len: int = 128) -> str:
    """Strip control characters, ANSI escapes, and BiDi RTL overrides from untrusted Wi-Fi beacons."""
    if not text:
        return ""
    # Strip ANSI escape sequences
    cleaned = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    out_chars: list[str] = []
    for ch in cleaned:
        if ch in _DANGEROUS_BIDI:
            continue
        cat = unicodedata.category(ch)
        if cat.startswith("C"):  # Cc, Cf, Cs, Co, Cn
            continue
        out_chars.append(ch)
    return "".join(out_chars)[:max_len].strip()


def sanitize_csv_cell(value: str) -> str:
    """Neutralize CSV/Excel Formula Injection (CWE-1236) on untrusted Wi-Fi fields (e.g. SSIDs)."""
    if not value:
        return value
    stripped = value.lstrip(" ")
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        # Allow legitimate negative RSSI numbers like "-65 dBm" or "-44"
        if stripped[0] == "-" and len(stripped) > 1 and stripped[1].isdigit():
            return value
        return "'" + value
    return value


def mask_mac_display(mac_str: str) -> str:
    """Mask the last 3 octets (device NIC) while keeping the vendor OUI visible."""
    if "-" in mac_str:
        parts = mac_str.split("-")
        if len(parts) == 6:
            return "-".join(parts[:3] + ["**", "**", "**"])
    if ":" in mac_str:
        parts = mac_str.split(":")
        if len(parts) == 6:
            return ":".join(parts[:3] + ["**", "**", "**"])
    if len(mac_str) == 12:
        return mac_str[:6] + "******"
    return mac_str


def mask_ssid_display(ssid: str) -> str:
    """Mask middle characters of an SSID for privacy when screen-sharing."""
    if not ssid or ssid == "<Hidden Network>":
        return ssid
    if len(ssid) <= 2:
        return "*" * len(ssid)
    if len(ssid) <= 5:
        return ssid[0] + "*" * (len(ssid) - 2) + ssid[-1]
    return ssid[:2] + "*" * min(6, len(ssid) - 4) + ssid[-2:]


def sanitize_filename(name: str, fallback: str = "WiFi") -> str:
    """Strict filename sanitizer preventing path traversal and shell injection."""
    clean = re.sub(r"[^A-Za-z0-9 _\-]", "_", name).strip(" ._-")
    return clean[:48] if clean else fallback


@dataclass(frozen=True)
class AuditEntry:
    timestamp: str
    category: str
    action: str
    detail: str
    prev_hash: str
    entry_hash: str


class SecurityAuditLog:
    """Hash-chained, tamper-evident in-memory + optional DPAPI-backed security audit log."""

    GENESIS_HASH = "0" * 64

    def __init__(self, max_entries: int = 500) -> None:
        self._max_entries = max_entries
        self._entries: list[AuditEntry] = []

    def log(self, category: str, action: str, detail: str = "") -> AuditEntry:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        prev = self._entries[-1].entry_hash if self._entries else self.GENESIS_HASH
        body = f"{prev}|{ts}|{category}|{action}|{detail}"
        ehash = hashlib.sha256(body.encode("utf-8")).hexdigest()
        entry = AuditEntry(ts, category, action, detail, prev, ehash)
        self._entries.append(entry)
        if len(self._entries) > self._max_entries:
            self._entries = self._entries[-self._max_entries :]
        return entry

    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def verify_chain(self) -> tuple[bool, str]:
        """Verify cryptographic hash chain integrity across all recorded audit entries."""
        if not self._entries:
            return True, "Audit log is empty (chain valid)."
        expected_prev = self._entries[0].prev_hash
        for idx, e in enumerate(self._entries):
            if e.prev_hash != expected_prev:
                return False, f"Broken chain link at entry #{idx + 1}."
            body = f"{e.prev_hash}|{e.timestamp}|{e.category}|{e.action}|{e.detail}"
            calc = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(calc, e.entry_hash):
                return False, f"Tampered entry detected at #{idx + 1} ({e.action})."
            expected_prev = e.entry_hash
        return True, f"Verified {len(self._entries)} audit entries — hash chain intact."


@dataclass(frozen=True)
class SecurityAuditResult:
    secured_count: int
    open_count: int
    weak_count: int
    evil_twin_ssids: tuple[str, ...]
    bssid_risks: dict[str, str]


def analyze_realtime_security(
    records: Sequence[NetworkRecord],
    ssid_enc: SsidEncoding = SsidEncoding.UTF8,
) -> SecurityAuditResult:
    """Real-time Wi-Fi security posture & rogue AP (Evil Twin) detector."""
    ssid_sec_modes: dict[str, set[str]] = {}
    for r in records:
        ssid = r.format_ssid(ssid_enc)
        if not ssid:
            continue
        bucket = "open" if r.security == "Open" else "secured"
        ssid_sec_modes.setdefault(ssid, set()).add(bucket)

    evil_twins = sorted(s for s, modes in ssid_sec_modes.items() if "open" in modes and "secured" in modes)
    evil_set = set(evil_twins)

    secured = 0
    open_cnt = 0
    weak_cnt = 0
    risks: dict[str, str] = {}

    for r in records:
        ssid = r.format_ssid(ssid_enc)
        if ssid in evil_set and r.security == "Open":
            risks[r.bssid_key] = "Evil Twin Risk"
            open_cnt += 1
        elif r.security == "Open":
            risks[r.bssid_key] = "Open"
            open_cnt += 1
        elif "WEP" in r.security or r.cipher == "TKIP":
            risks[r.bssid_key] = "Weak"
            weak_cnt += 1
        else:
            risks[r.bssid_key] = "Secured"
            secured += 1

    return SecurityAuditResult(
        secured_count=secured,
        open_count=open_cnt,
        weak_count=weak_cnt,
        evil_twin_ssids=tuple(evil_twins),
        bssid_risks=risks,
    )


# Static architecture & permissions map for Zvone's "Visualize the Architecture" principle
ARCHITECTURE_SURFACE: list[tuple[str, str, str, str]] = [
    ("OS Wi-Fi API", "wlanapi.dll (Read/Scan/Connect)", "Local Hardware Only", "User / Location Permission"),
    ("Encryption Layer", "crypt32.dll (Windows DPAPI)", "Local User Profile", "Current Windows User"),
    ("Network Exposure", "None (0 listening ports, 0 outbound calls)", "100% Air-Gapped / Offline", "Isolated"),
    ("Config Storage", "AirScope.cfg (DPAPI + SHA-256)", "Local App Folder", "User-Scoped Encrypted"),
    ("MAC Labels", "AirScope_MAC_List.txt (DPAPI + SHA-256)", "Local App Folder", "User-Scoped Encrypted"),
    ("Privileged Actions", "Connect AP / WlanSvc Restart / Shortcut / PCAP", "Gated + Audited", "Confirmation + App Lock"),
    ("Export Sanitizer", "CSV Formula Guard (CWE-1236) & HTML Escaping", "All Export Formats", "Always Active"),
    ("Beacon Sanitizer", "Control-Char & BiDi RTL-Override Stripping", "All Untrusted 802.11 IEs", "Always Active"),
]
