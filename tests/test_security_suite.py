"""Automated Static (AST) + Dynamic Runtime Security Test Suite.

Directly enforces Layer 3 of "How to secure AI-coded (vibe coded) applications":
- Static Code Analysis: verifies zero dangerous calls (eval, exec, pickle, shell=True,
  outbound network/HTTP modules, hardcoded API keys/secrets) across the entire codebase.
- Dynamic Runtime Security Tests: verifies DPAPI encryption & tamper detection, PBKDF2 +
  brute-force lockout, CSV formula injection neutralization (CWE-1236), untrusted Wi-Fi
  beacon BiDi/control-char stripping, filename sanitization, hash-chained Audit Log
  tamper detection, and Evil Twin real-time detection.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from wifiinfoview.exporters import export_delimited
from wifiinfoview.models import NetworkRecord
from wifiinfoview.security import (
    AuthRateLimiter,
    SecurityAuditLog,
    analyze_realtime_security,
    check_passphrase_strength,
    dpapi_decrypt,
    dpapi_encrypt,
    hash_passphrase,
    mask_mac_display,
    mask_ssid_display,
    sanitize_csv_cell,
    sanitize_filename,
    sanitize_untrusted_text,
    verify_passphrase,
)

FORBIDDEN_IMPORTS = {"urllib", "requests", "httpx", "http", "socket", "ftplib", "telnetlib", "pickle", "marshal", "shelve"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"ghp_[A-Za-z0-9]{36}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]


def test_static_security_audit() -> None:
    """AST + regex scan across all production Python files."""
    py_files = sorted((ROOT / "wifiinfoview").glob("*.py")) + [ROOT / "main.py"]
    assert len(py_files) >= 10

    for path in py_files:
        src = path.read_text(encoding="utf-8")
        # 1. Check for accidental hardcoded secrets/API keys
        for pat in SECRET_PATTERNS:
            assert not pat.search(src), f"Potential hardcoded secret found in {path.name}"

        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            # 2. Check forbidden imports (no outbound network / unsafe deserialization)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in FORBIDDEN_IMPORTS, f"Forbidden import '{alias.name}' in {path.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top not in FORBIDDEN_IMPORTS, f"Forbidden import '{node.module}' in {path.name}"

            # 3. Check forbidden dynamic code execution calls & shell=True
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in FORBIDDEN_CALLS, f"Forbidden call '{node.func.id}' in {path.name}"
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        raise AssertionError(f"Forbidden shell=True in {path.name}")

    print(f"[PASS] Static AST Security Audit ({len(py_files)} files: 0 unsafe sinks, 0 network imports, 0 secrets)")


def test_dpapi_and_tamper() -> None:
    sample = "[General]\nAppLockHash=test\n"
    enc = dpapi_encrypt(sample)
    assert enc.startswith("DPAPIv1:")
    plain, was_enc = dpapi_decrypt(enc)
    assert plain == sample and was_enc
    try:
        dpapi_decrypt(enc[:-6] + "ZZZZZZ")
        raise AssertionError("Tampered DPAPI payload should have raised ValueError")
    except ValueError:
        pass
    print("[PASS] Windows DPAPI encryption & SHA-256 tamper detection")


def test_auth_and_rate_limiter() -> None:
    ok_weak, _ = check_passphrase_strength("1234")
    assert not ok_weak
    ok_strong, _ = check_passphrase_strength("WifiGuard#2026")
    assert ok_strong

    h = hash_passphrase("WifiGuard#2026")
    assert verify_passphrase("WifiGuard#2026", h)
    assert not verify_passphrase("wrong", h)

    limiter = AuthRateLimiter(max_attempts=3, base_lockout_sec=10.0)
    assert limiter.record_failure() == 0
    assert limiter.record_failure() == 0
    assert limiter.record_failure() == 10
    assert limiter.is_locked()
    limiter.record_success()
    assert not limiter.is_locked()
    print("[PASS] PBKDF2-SHA256 authentication, passphrase strength & brute-force lockout")


def test_csv_formula_injection_and_beacon_sanitization() -> None:
    malicious_ssid = "=CMD|' /C calc'!A0"
    assert sanitize_csv_cell(malicious_ssid).startswith("'=")
    assert sanitize_csv_cell("-65 dBm") == "-65 dBm"  # legitimate RSSI untouched

    csv_out = export_delimited(["SSID", "RSSI"], [[malicious_ssid, "-65 dBm"]])
    assert "'=CMD" in csv_out

    spoofed = "Free\u202eWiFi\x1b[31m\x00"
    cleaned = sanitize_untrusted_text(spoofed)
    assert "\u202e" not in cleaned and "\x1b" not in cleaned and "\x00" not in cleaned

    assert sanitize_filename("../../../evil;calc.exe") == "evil_calc_exe"
    assert mask_mac_display("AA-BB-CC-11-22-33") == "AA-BB-CC-**-**-**"
    assert mask_ssid_display("CorpWiFi") == "Co****Fi"
    print("[PASS] CSV formula injection guard (CWE-1236), BiDi/control-char & path sanitization")


def test_audit_log_chain_and_evil_twin() -> None:
    log = SecurityAuditLog()
    log.log("Lifecycle", "Start", "OK")
    log.log("Privileged", "ConnectAP", "CorpNet")
    ok, _ = log.verify_chain()
    assert ok

    # Simulate tampering with entry 1
    orig = log._entries[0]
    log._entries[0] = type(orig)(orig.timestamp, orig.category, "Tampered", orig.detail, orig.prev_hash, orig.entry_hash)
    ok_after, _ = log.verify_chain()
    assert not ok_after

    # Simulate Evil Twin (same SSID broadcasting both WPA2-PSK and Open)
    r_legit = NetworkRecord(bssid_bytes=b"\x04\xd4\xc4\x00\x00\x01", ssid_raw=b"CorpWiFi", security="WPA2-PSK")
    r_rogue = NetworkRecord(bssid_bytes=b"\xde\xad\xbe\xef\x00\x01", ssid_raw=b"CorpWiFi", security="Open")
    audit = analyze_realtime_security([r_legit, r_rogue])
    assert "CorpWiFi" in audit.evil_twin_ssids
    assert audit.bssid_risks[r_rogue.bssid_key] == "Evil Twin Risk"
    print("[PASS] Tamper-evident hash-chained Audit Log & Real-Time Evil Twin detection")


if __name__ == "__main__":
    test_static_security_audit()
    test_dpapi_and_tamper()
    test_auth_and_rate_limiter()
    test_csv_formula_injection_and_beacon_sanitization()
    test_audit_log_chain_and_evil_twin()
    print("\nALL STATIC & DYNAMIC SECURITY TESTS PASSED!")
