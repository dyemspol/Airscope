"""Configuration persistence (WifiInfoView.cfg compatible INI) with Windows DPAPI encryption."""

from __future__ import annotations

import configparser
import io
from pathlib import Path

from .models import (
    FULL_COLUMNS,
    AppConfig,
    DisplayMode,
    MacFormat,
    SsidEncoding,
    UpdateRate,
)
from .security import dpapi_decrypt, dpapi_encrypt

DEFAULT_CFG_NAME = "AirScope.cfg"
DEFAULT_MAC_LIST_NAME = "AirScope_MAC_List.txt"


def _as_bool(val: str, default: bool = False) -> bool:
    s = val.strip().lower()
    if s in ("1", "true", "yes", "on"):
        return True
    if s in ("0", "false", "no", "off"):
        return False
    return default


def _as_int(val: str, default: int = 0) -> int:
    try:
        return int(val.strip())
    except ValueError:
        return default


def load_config(cfg_path: Path | str | None = None) -> AppConfig:
    """Load AppConfig from plaintext or DPAPI-encrypted WifiInfoView.cfg."""
    cfg = AppConfig()
    path = Path(cfg_path) if cfg_path else Path.cwd() / DEFAULT_CFG_NAME
    if not path.is_file():
        return cfg

    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return cfg

    try:
        plain_text, was_encrypted = dpapi_decrypt(raw_text)
    except ValueError:
        # Integrity failure or wrong Windows user — fall back safely to defaults
        return cfg

    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(plain_text)
    except Exception:
        return cfg

    if not parser.has_section("General"):
        return cfg

    g = parser["General"]
    cfg.sort_on_every_update = _as_bool(g.get("SortOnEveryUpdate", "1"), True)
    cfg.keep_selected_item_visible = _as_bool(g.get("KeepSelectedItemVisible", "0"), False)
    cfg.mark_odd_even_rows = _as_bool(g.get("MarkOddEvenRows", "1"), True)
    cfg.mark_connected_ap = _as_bool(g.get("MarkConnectedAP", "1"), True)
    cfg.black_background = _as_bool(g.get("BlackBackground", "0"), False)
    cfg.dark_mode = _as_bool(g.get("DarkMode", "0"), False)
    cfg.show_grid_lines = _as_bool(g.get("ShowGridLines", "0"), False)
    cfg.show_info_tip = _as_bool(g.get("ShowInfoTip", "1"), True)
    cfg.show_time_in_gmt = _as_bool(g.get("ShowTimeInGMT", "0"), False)
    cfg.auto_scroll_down = _as_bool(g.get("AutoScrollDown", "0"), False)
    cfg.show_lower_pane = _as_bool(g.get("ShowLowerPane", "1"), True)
    cfg.use_only_adapter = _as_bool(g.get("UseOnlyAdapter", "0"), False)
    cfg.network_adapter = g.get("NetworkAdapter", "").strip()
    cfg.tray_icon = _as_bool(g.get("TrayIcon", "0"), False)
    cfg.start_as_hidden = _as_bool(g.get("StartAsHidden", "0"), False)
    cfg.use_show_only_detect_time = _as_bool(g.get("UseShowOnlyDetectTime", "0"), False)
    cfg.show_only_detect_time = max(1, _as_int(g.get("ShowOnlyDetectTime", "60"), 60))
    cfg.use_show_only_detect_higher = _as_bool(g.get("UseShowOnlyDetectHigher", "0"), False)
    cfg.show_only_detect_higher = max(0, _as_int(g.get("ShowOnlyDetectHigher", "10"), 10))
    cfg.use_show_only_channels = _as_bool(g.get("UseShowOnlyChannels", "0"), False)
    cfg.show_only_channels = g.get("ShowOnlyChannels", "").strip()
    cfg.use_show_only_bssids = _as_bool(g.get("UseShowOnlyBSSIDs", "0"), False)
    cfg.show_only_bssids = g.get("ShowOnlyBSSIDs", "").strip()
    cfg.use_show_only_ssids = _as_bool(g.get("UseShowOnlySSIDs", "0"), False)
    cfg.show_only_ssids = g.get("ShowOnlySSIDs", "").strip()
    cfg.align_numbers_to_right = _as_bool(g.get("AlignNumbersToRight", "1"), True)
    cfg.mark_mac_groups = _as_bool(g.get("MarkMACGroups", "0"), False)
    cfg.use_signal_quality_range = _as_bool(g.get("UseSignalQualityRange", "0"), False)
    cfg.signal_quality_from = max(0, min(100, _as_int(g.get("SignalQualityFrom", "50"), 50)))
    cfg.signal_quality_to = max(0, min(100, _as_int(g.get("SignalQualityTo", "100"), 100)))
    cfg.demo_mode = _as_bool(g.get("DemoMode", "0"), False)
    cfg.show_telemetry_bar = _as_bool(g.get("ShowTelemetryBar", "1"), True)
    cfg.encrypt_local_data = _as_bool(g.get("EncryptLocalData", "1" if was_encrypted else "1"), True)
    cfg.privacy_mask = _as_bool(g.get("PrivacyMask", "0"), False)
    cfg.auto_clear_clipboard = _as_bool(g.get("AutoClearClipboard", "0"), False)
    cfg.realtime_security_alerts = _as_bool(g.get("RealtimeSecurityAlerts", "1"), True)
    cfg.app_lock_hash = g.get("AppLockHash", "").strip()

    mac_fmt = _as_int(g.get("MacAddressFormat", "1"), 1)
    if mac_fmt in (1, 2, 3):
        cfg.mac_address_format = MacFormat(mac_fmt)

    rate = _as_int(g.get("UpdateRate", "3"), 3)
    if rate in (1, 2, 3, 4, 5):
        cfg.update_rate = UpdateRate(rate)

    enc = _as_int(g.get("SSIDEncoding", "2"), 2)
    if enc in (1, 2):
        cfg.ssid_encoding = SsidEncoding(enc)

    dm = _as_int(g.get("DisplayMode", "1"), 1)
    try:
        cfg.display_mode = DisplayMode(dm)
    except ValueError:
        cfg.display_mode = DisplayMode.FULL_DETAILS

    if "FontFamily" in g:
        cfg.font_family = g.get("FontFamily", "Segoe UI").strip() or "Segoe UI"
    if "FontSize" in g:
        cfg.font_size = max(7, min(18, _as_int(g.get("FontSize", "9"), 9)))
    if "WindowGeometry" in g:
        cfg.window_geometry = g.get("WindowGeometry", "").strip()
    if "SplitterRatio" in g:
        try:
            cfg.splitter_ratio = max(0.2, min(0.9, float(g.get("SplitterRatio", "0.68"))))
        except ValueError:
            pass
    if "VisibleColumns" in g:
        valid_keys = {c.key for c in FULL_COLUMNS}
        cols = [c.strip() for c in g.get("VisibleColumns", "").split(",") if c.strip() in valid_keys]
        if cols:
            cfg.visible_columns = cols
    if "ColumnWidths" in g:
        for pair in g.get("ColumnWidths", "").split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                w = _as_int(v, 0)
                if w >= 30:
                    cfg.column_widths[k.strip()] = w
        # Auto-enable newly added 'ap_brand' column for configs saved before it existed
        if "ap_brand=" not in g.get("ColumnWidths", "") and "ap_brand" not in cfg.visible_columns:
            insert_at = cfg.visible_columns.index("mac_address") + 1 if "mac_address" in cfg.visible_columns else 1
            cfg.visible_columns.insert(insert_at, "ap_brand")
    if "SortSpecs" in g:
        specs: list[tuple[str, bool]] = []
        for item in g.get("SortSpecs", "").split(","):
            item = item.strip()
            if not item:
                continue
            desc = item.startswith("~")
            key = item[1:] if desc else item
            specs.append((key, desc))
        if specs:
            cfg.sort_specs = specs

    return cfg


def save_config(cfg: AppConfig, cfg_path: Path | str | None = None) -> None:
    """Save AppConfig to WifiInfoView.cfg (DPAPI-encrypted when encrypt_local_data is enabled)."""
    path = Path(cfg_path) if cfg_path else Path.cwd() / DEFAULT_CFG_NAME
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    parser["General"] = {
        "SortOnEveryUpdate": "1" if cfg.sort_on_every_update else "0",
        "KeepSelectedItemVisible": "1" if cfg.keep_selected_item_visible else "0",
        "MarkOddEvenRows": "1" if cfg.mark_odd_even_rows else "0",
        "MarkConnectedAP": "1" if cfg.mark_connected_ap else "0",
        "BlackBackground": "1" if cfg.black_background else "0",
        "DarkMode": "1" if cfg.dark_mode else "0",
        "ShowGridLines": "1" if cfg.show_grid_lines else "0",
        "ShowInfoTip": "1" if cfg.show_info_tip else "0",
        "MacAddressFormat": str(int(cfg.mac_address_format)),
        "ShowTimeInGMT": "1" if cfg.show_time_in_gmt else "0",
        "UpdateRate": str(int(cfg.update_rate)),
        "SSIDEncoding": str(int(cfg.ssid_encoding)),
        "DisplayMode": str(int(cfg.display_mode)),
        "AutoScrollDown": "1" if cfg.auto_scroll_down else "0",
        "ShowLowerPane": "1" if cfg.show_lower_pane else "0",
        "UseOnlyAdapter": "1" if cfg.use_only_adapter else "0",
        "NetworkAdapter": cfg.network_adapter,
        "TrayIcon": "1" if cfg.tray_icon else "0",
        "StartAsHidden": "1" if cfg.start_as_hidden else "0",
        "UseShowOnlyDetectTime": "1" if cfg.use_show_only_detect_time else "0",
        "ShowOnlyDetectTime": str(cfg.show_only_detect_time),
        "UseShowOnlyDetectHigher": "1" if cfg.use_show_only_detect_higher else "0",
        "ShowOnlyDetectHigher": str(cfg.show_only_detect_higher),
        "UseShowOnlyChannels": "1" if cfg.use_show_only_channels else "0",
        "ShowOnlyChannels": cfg.show_only_channels,
        "UseShowOnlyBSSIDs": "1" if cfg.use_show_only_bssids else "0",
        "ShowOnlyBSSIDs": cfg.show_only_bssids,
        "UseShowOnlySSIDs": "1" if cfg.use_show_only_ssids else "0",
        "ShowOnlySSIDs": cfg.show_only_ssids,
        "AlignNumbersToRight": "1" if cfg.align_numbers_to_right else "0",
        "MarkMACGroups": "1" if cfg.mark_mac_groups else "0",
        "UseSignalQualityRange": "1" if cfg.use_signal_quality_range else "0",
        "SignalQualityFrom": str(cfg.signal_quality_from),
        "SignalQualityTo": str(cfg.signal_quality_to),
        "FontFamily": cfg.font_family,
        "FontSize": str(cfg.font_size),
        "WindowGeometry": cfg.window_geometry,
        "SplitterRatio": f"{cfg.splitter_ratio:.3f}",
        "VisibleColumns": ",".join(cfg.visible_columns),
        "ColumnWidths": ",".join(f"{k}={v}" for k, v in cfg.column_widths.items()),
        "SortSpecs": ",".join(("~" if d else "") + k for k, d in cfg.sort_specs),
        "DemoMode": "1" if cfg.demo_mode else "0",
        "ShowTelemetryBar": "1" if cfg.show_telemetry_bar else "0",
        "EncryptLocalData": "1" if cfg.encrypt_local_data else "0",
        "PrivacyMask": "1" if cfg.privacy_mask else "0",
        "AutoClearClipboard": "1" if cfg.auto_clear_clipboard else "0",
        "RealtimeSecurityAlerts": "1" if cfg.realtime_security_alerts else "0",
        "AppLockHash": cfg.app_lock_hash,
    }
    buf = io.StringIO()
    parser.write(buf, space_around_delimiters=False)
    payload = buf.getvalue()
    if cfg.encrypt_local_data:
        payload = dpapi_encrypt(payload)
    try:
        path.write_text(payload, encoding="utf-8")
    except OSError:
        pass


def normalize_mac_key(mac_str: str) -> str:
    return mac_str.replace("-", "").replace(":", "").replace(" ", "").strip().upper()


def load_mac_descriptions(base_dir: Path | None = None) -> dict[str, str]:
    """Load plaintext or DPAPI-encrypted WifiInfoView_MAC_List.txt."""
    path = (base_dir or Path.cwd()) / DEFAULT_MAC_LIST_NAME
    result: dict[str, str] = {}
    if not path.is_file():
        return result
    try:
        raw_text = path.read_text(encoding="utf-8", errors="replace")
        plain_text, _ = dpapi_decrypt(raw_text)
        for line in plain_text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
            elif "\t" in line:
                k, v = line.split("\t", 1)
            elif "," in line:
                k, v = line.split(",", 1)
            elif " " in line:
                k, v = line.split(" ", 1)
            else:
                continue
            mk = normalize_mac_key(k)
            if len(mk) == 12:
                result[mk] = v.strip()
    except (OSError, ValueError):
        pass
    return result


def save_mac_descriptions(
    mapping: dict[str, str],
    base_dir: Path | None = None,
    encrypt: bool = True,
) -> Path:
    """Save MAC descriptions to WifiInfoView_MAC_List.txt (optionally DPAPI-encrypted)."""
    path = (base_dir or Path.cwd()) / DEFAULT_MAC_LIST_NAME
    lines = [
        "# AirScope MAC Addresses List (Format: XX-XX-XX-XX-XX-XX=Description)",
    ]
    for mk, desc in sorted(mapping.items()):
        clean = normalize_mac_key(mk)
        if len(clean) == 12:
            dashed = "-".join(clean[i : i + 2] for i in range(0, 12, 2))
            lines.append(f"{dashed}={desc}")
    payload = "\n".join(lines) + "\n"
    if encrypt:
        payload = dpapi_encrypt(payload)
    path.write_text(payload, encoding="utf-8")
    return path
