<p align="center">
  <img src="assets/airscope-logo.png" alt="AirScope Logo" width="128" />
</p>

<h1 align="center">AirScope v3.00 — Modern & Secure Windows Wi-Fi Network Analyzer</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0F766E" alt="Platform" />
  <img src="https://img.shields.io/badge/Python-3.11%2B-0F766E" alt="Python" />
  <img src="https://img.shields.io/badge/GUI-PySide6%20(CERN%20Guided)-14B8A6" alt="GUI" />
  <img src="https://img.shields.io/badge/Security-DPAPI%20%7C%20PBKDF2%20%7C%20Offline-15803D" alt="Security" />
  <img src="https://img.shields.io/badge/License-MIT-475569" alt="License" />
</p>

**AirScope** is a modern, real-time, security-hardened Windows wireless network analyzer built with Python, PySide6, and the Windows Native Wi-Fi API (`wlanapi.dll`). It delivers full wireless inspection parity (34 detail columns, 12 display/summary modes, raw 802.11 Information Element Hex/ASCII decoding, Wireshark `.pcap` Beacon export, and full CLI automation) wrapped in a clean high-DPI interface engineered from the **CERN _Guidelines for Developing a Good GUI_** and hardened with defense-in-depth application & data security.

### Direct Download (Windows & iPhone / iOS)

[![Download AirScope.exe](https://img.shields.io/badge/Windows-AirScope.exe%20(48.5%20MB)-0F766E?style=for-the-badge&logo=windows)](https://github.com/dyemspol/Airscope/raw/main/release/AirScope.exe)
[![Download AirScope.ipa](https://img.shields.io/badge/iPhone%20%2F%20iOS-AirScope.ipa%20(Sideload)-14B8A6?style=for-the-badge&logo=apple)](https://github.com/dyemspol/Airscope/releases)
[![GitHub Releases](https://img.shields.io/badge/GitHub-Releases-475569?style=for-the-badge&logo=github)](https://github.com/dyemspol/Airscope/releases)

- **Windows 10/11 (x64) 1-Click EXE**: [`release/AirScope.exe`](https://github.com/dyemspol/Airscope/raw/main/release/AirScope.exe) ([`SHA256SUMS.txt`](release/SHA256SUMS.txt))
- **iPhone / iOS (`AirScope.ipa`)**: Built automatically via GitHub Actions (`macos-15`) and attached to **[GitHub Releases](https://github.com/dyemspol/Airscope/releases)** — install directly on iPhone 13 without the App Store using **[Sideloadly](https://sideloadly.io/)** or **[AltStore](https://altstore.io/)**:
  1. Download `AirScope.ipa` from the latest GitHub Release on your Windows PC.
  2. Connect your iPhone 13 via USB, open **Sideloadly** (or **AltStore**), drag in `AirScope.ipa`, and sign with your free Apple ID.
  3. On your iPhone 13, go to **Settings → General → VPN & Device Management** → tap your Apple ID → **Trust**.
  4. Open **AirScope** from your Home Screen!

---

## Dashboard Preview

### Modern Dark Theme
![AirScope Dashboard — Modern Dark Theme](assets/screenshot-dark.png)

### Modern Light Theme
![AirScope Dashboard — Modern Light Theme](assets/screenshot-light.png)

---

## Download (Windows Release & GitHub Packages)

> **Note:** AirScope is a native **Windows desktop application** (`.exe`) using Windows `wlanapi.dll` and `crypt32.dll` (not an Android `.apk`).

- **GitHub Releases (Direct Download)**: Download standalone **`AirScope.exe`** and **`SHA256SUMS.txt`** from **[GitHub Releases](https://github.com/dyemspol/Airscope/releases)**.
- **GitHub Packages (GHCR OCI Package)**: Published to `ghcr.io/dyemspol/airscope` under the repository's **[Packages](https://github.com/dyemspol/Airscope/packages)** tab.

### Windows 11 24H2+ Requirement
Starting with Windows 11 24H2, Windows requires Location access for desktop Wi-Fi scanners:
- Open **Windows Settings → Privacy & security → Location** and enable:
  1. **Location services**
  2. **Let apps access your location**
  3. **Let desktop apps access your location**
- AirScope also provides a direct shortcut under **Help → Open Windows Location Privacy Settings...**

---

## Key Features

### 1. Real-Time Wireless Scanning & Telemetry
- **Direct Windows Native Wi-Fi API (`wlanapi.dll`)**: Off-thread non-blocking scanning (`WlanScan`, `WlanGetNetworkBssList`, `WlanQueryInterface`, `WlanConnect`).
- **Real-Time Telemetry Strip**: 4 live KPI cards above the main table showing **Live Networks & Timestamp**, **Connected AP & Signal**, **2.4 / 5 / 6 GHz Band Split**, and **Security Posture** (toggleable via `View → Show Real-Time Telemetry Bar`).
- **AP Brand Detection**: Automatically identifies clean AP brands (`Ruijie`, `Comfast`, `LB-LINK`, `TP-Link`, `ASUS`, `Ubiquiti`, `Huawei`, `ZTE`, `FiberHome`, `Netgear`, `MikroTik`, `Tenda`, `Mercusys`, `D-Link`, `Linksys`, `Cisco`, `Aruba`, `Xiaomi`, `OPPO`, etc.) from OUI, WPS, and SSID signatures, plus supports external IEEE `oui.txt`.
- **All 34 Detail Columns**:
  `SSID`, `MAC Address`, `AP Brand`, `PHY Type` (`802.11a/b/g/n/ac/ax/be` multi-PHY), `RSSI`, `Signal Quality` (with inline color-coded signal bar), `Average/Min/Max Signal Quality`, `Frequency` (2.4 / 5 / 6 GHz), `Channel`, `Channel Width` (20 / 40 / 80 / 160 / 320 MHz), `Channels Range`, `Information Size`, `Elements Count`, `Company`, `Router Model`, `Router Name`, `Security` (`Open`, `WEP`, `WPA`, `WPA2`, `WPA3-SAE`, `Enterprise`), `Cipher`, `WPS Support`, `Maximum Speed`, `First Detection`, `Last Detection`, `Detection Count`, `Start Time`, `BSS Type`, `802.11 Standards` (`d/e/h/i/k/r/u/v/w`), `Connected`, `Stations Count`, `Channel Utilization`, `Country Code`, `Description`, and `MAC Group`.

### 2. Lower-Pane 802.11 Information Elements Inspector
- Decodes every 802.11 Information Element (including 802.11n HT, 802.11ac VHT, 802.11ax HE, 802.11be EHT, RSN, WPS, BSS Load, Country, and Vendor Specific IEs) with a classic side-by-side **Hex + ASCII dump**.
- Press `Tab` to switch focus seamlessly between the upper table and lower inspector.

### 3. All 12 Display & Summary Modes (`Ctrl+1` / `Ctrl+2`)
1. Full Details Mode
2. Channels Summary Mode
3. Affected Channels Summary Mode
4. Companies Summary Mode
5. PHY Types Summary Mode
6. Max Speed Summary Mode
7. Router Model Summary Mode
8. Router Name Summary Mode
9. Signal Quality Summary Mode
10. BSS Type Summary Mode
11. Security Summary Mode
12. WPS Summary Mode

### 4. Defense-in-Depth Application & Data Security
- **100% Local / Offline Isolation**: Zero listening sockets, zero outbound network/telemetry calls, and zero hardcoded secrets.
- **Windows DPAPI Encryption at Rest**: `AirScope.cfg` and `AirScope_MAC_List.txt` are encrypted via Windows native `crypt32.dll` (`CryptProtectData` / `CryptUnprotectData`), bound to the current Windows user with SHA-256 tamper detection.
- **App Lock (`Ctrl+L`) with Brute-Force Protection**: Optional passphrase lock using salted **PBKDF2-HMAC-SHA256** (200,000 iterations), passphrase strength enforcement, and exponential lockout after 5 failed attempts.
- **Real-Time Threat & Evil Twin Detection**: Continuously audits every scan for Open networks, deprecated WEP/TKIP ciphers, and potential **Evil Twin / Security Downgrade** attacks (same SSID broadcasting simultaneously as Encrypted and Open).
- **Privacy Masking (`Ctrl+Shift+P`) & Clipboard Auto-Clear**: Masks SSIDs and device MAC octets on screen, in the lower pane, and in exports/clipboard, with optional 30-second clipboard auto-clear.
- **Input & Export Sanitization**:
  - **CSV Formula Injection Guard (CWE-1236)**: Neutralizes malicious SSIDs starting with `=`, `+`, `-`, `@` in CSV/TSV exports.
  - **Untrusted Beacon Sanitizer**: Strips control characters, ANSI escapes, and Unicode BiDi RTL-override spoofing (`\u202e`) from 802.11 beacons.
  - **Hardened Shortcut Creation**: Strict filename sanitization + PowerShell `-EncodedCommand` (zero command injection risk).
- **Architecture & Tamper-Evident Audit Log Visualizer** (`Security → Architecture & Security Audit Log...`): Displays every OS API, file path, security boundary, and a SHA-256 hash-chained audit log with one-click integrity verification.

### 5. CERN-Guided Modern UI
- Built strictly following **Antcheva, Brun & Rademakers (CERN) — _Guidelines for Developing a Good GUI_**:
  - Natural top-left to bottom-right visual scanning hierarchy.
  - 7 single-word top-level menus (≤ 10), 13 vector-icon toolbar controls (≤ 15), ≤ 10 context menu entries.
  - Maximum 7 semantic colors (no blue for small text/objects), 3 font sizes, mixed-case typography, right-aligned numeric columns.
  - **Modern Light**, **Modern Dark**, and **Black Background (High Contrast)** themes with one-click toolbar cycling.

---

## Export Formats & CLI Automation

AirScope supports exporting selected or all items to **CSV, Tab-delimited, Regular TXT, Tabular TXT, HTML (Horizontal & Vertical), XML, JSON**, and **Wireshark `.pcap`** (IEEE 802.11 Radiotap + Beacon frames via `Ctrl+E`).

| CLI Switch | Description |
| --- | --- |
| `/ConnectAP <SSID> [BSSID] [Profile] [Adapter]` | Connect to a specific AP by SSID & BSSID |
| `/scomma <file \| "">` | Export CSV (`""` prints to stdout) |
| `/sjson <file \| "">` | Export JSON |
| `/shtml <file>` / `/sverhtml <file>` | Export Horizontal / Vertical HTML report |
| `/sxml <file>` / `/stext <file>` / `/stab <file>` / `/stabular <file>` | Export XML / Text / Tab / Tabular |
| `/DisplayMode <1-12>` | Select Full Details or any Summary Mode |
| `/NumberOfScans <N>` | Perform multiple scans before exporting |
| `/sort <col>` / `/nosort` | Sort by column name/index (`~` prefix for descending) |
| `/cfg <path>` | Load custom configuration file |
| `/demo` | Launch with simulated Wi-Fi 6E/7 networks |

---

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `F2` | Connect Selected Access Point |
| `F5` | Scan / Refresh Now |
| `F9` | Advanced Options & Filters |
| `F11` | Toggle Full Screen |
| `Alt+Enter` | AP Properties (Tabbed) |
| `Ctrl+1` / `Ctrl+2` | Next / Previous Display Mode |
| `Ctrl+E` | Export Selected APs to Wireshark `.pcap` |
| `Ctrl+S` | Save Selected Items |
| `Ctrl+F` | Modeless Find Dialog |
| `Ctrl+C` / `Ctrl+M` | Copy Selected Rows / Copy MAC Addresses |
| `Ctrl+F8` | Edit MAC Addresses List (`AirScope_MAC_List.txt`) |
| `Ctrl+L` | Lock Application |
| `Ctrl+Shift+P` | Toggle Privacy Masking (SSID / MAC) |
| `Shift+Click` Header | Secondary Multi-Column Sorting |

---

## Development & Building from Source

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run AirScope from source
python main.py

# 3. Run automated Static (AST) + Dynamic Security Test Suite
python tests/test_security_suite.py

# 4. Build standalone Windows executable (dist\AirScope.exe)
pip install pyinstaller
python build_exe.py
```

---

## Project Structure

```text
├── main.py                     # CLI + GUI entry point
├── build_exe.py                # Icon generator + PyInstaller EXE builder
├── requirements.txt            # Minimal pinned dependency (PySide6)
├── assets/airscope.ico         # Multi-resolution application icon
├── tests/
│   └── test_security_suite.py  # Automated Static AST + Dynamic Security Tests
└── wifiinfoview/
    ├── __init__.py             # App name & version
    ├── models.py               # 34-column schema, DisplayModes, NetworkRecord
    ├── wlan_api.py             # Windows Native Wi-Fi API (wlanapi.dll) wrapper
    ├── ie_parser.py            # 802.11 IE decoder & Hex/ASCII formatter
    ├── oui_db.py               # OUI vendor lookup & AP Brand detection engine
    ├── security.py             # DPAPI, PBKDF2, RateLimiter, AuditLog, Evil Twin
    ├── config.py               # DPAPI-encrypted AirScope.cfg & MAC list
    ├── filtering.py            # Wildcard filters, multi-sort, 11 Summary Modes
    ├── exporters.py            # CSV (CWE-1236 guarded), JSON, HTML, XML, PCAP
    ├── cli.py                  # Full command-line interface
    ├── theme.py                # CERN-guided Light / Dark / Black QSS themes
    ├── widgets.py              # TelemetryBar, SignalQualityDelegate, IEInspector
    ├── dialogs.py              # AdvancedOptions, Columns, Properties, Audit, Lock
    └── main_window.py          # MainWindow, background ScanWorker, Tray icon
```
