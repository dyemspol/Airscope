"""Core data models, column definitions, display modes, and configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any


class DisplayMode(IntEnum):
    FULL_DETAILS = 1
    CHANNELS_SUMMARY = 2
    COMPANIES_SUMMARY = 3
    PHY_TYPES_SUMMARY = 4
    MAX_SPEED_SUMMARY = 5
    ROUTER_MODEL_SUMMARY = 6
    ROUTER_NAME_SUMMARY = 7
    SIGNAL_QUALITY_SUMMARY = 8
    BSS_TYPE_SUMMARY = 9
    SECURITY_SUMMARY = 10
    WPS_SUMMARY = 11
    AFFECTED_CHANNELS_SUMMARY = 12


DISPLAY_MODE_NAMES: dict[DisplayMode, str] = {
    DisplayMode.FULL_DETAILS: "Full Details Mode",
    DisplayMode.CHANNELS_SUMMARY: "Channels Summary Mode",
    DisplayMode.AFFECTED_CHANNELS_SUMMARY: "Affected Channels Summary Mode",
    DisplayMode.COMPANIES_SUMMARY: "Companies Summary Mode",
    DisplayMode.PHY_TYPES_SUMMARY: "PHY Types Summary Mode",
    DisplayMode.MAX_SPEED_SUMMARY: "Max Speed Summary Mode",
    DisplayMode.ROUTER_MODEL_SUMMARY: "Router Model Summary Mode",
    DisplayMode.ROUTER_NAME_SUMMARY: "Router Name Summary Mode",
    DisplayMode.SIGNAL_QUALITY_SUMMARY: "Signal Quality Summary Mode",
    DisplayMode.BSS_TYPE_SUMMARY: "BSS Type Summary Mode",
    DisplayMode.SECURITY_SUMMARY: "Security Summary Mode",
    DisplayMode.WPS_SUMMARY: "WPS Summary Mode",
}

DISPLAY_MODE_ORDER: list[DisplayMode] = [
    DisplayMode.FULL_DETAILS,
    DisplayMode.CHANNELS_SUMMARY,
    DisplayMode.AFFECTED_CHANNELS_SUMMARY,
    DisplayMode.COMPANIES_SUMMARY,
    DisplayMode.PHY_TYPES_SUMMARY,
    DisplayMode.MAX_SPEED_SUMMARY,
    DisplayMode.ROUTER_MODEL_SUMMARY,
    DisplayMode.ROUTER_NAME_SUMMARY,
    DisplayMode.SIGNAL_QUALITY_SUMMARY,
    DisplayMode.BSS_TYPE_SUMMARY,
    DisplayMode.SECURITY_SUMMARY,
    DisplayMode.WPS_SUMMARY,
]


class UpdateRate(IntEnum):
    LOW = 1       # 5000 ms
    MEDIUM = 2    # 2000 ms
    HIGH = 3      # 1000 ms
    VERY_HIGH = 4 # 500 ms
    PAUSED = 5


UPDATE_RATE_MS: dict[UpdateRate, int] = {
    UpdateRate.LOW: 5000,
    UpdateRate.MEDIUM: 2000,
    UpdateRate.HIGH: 1000,
    UpdateRate.VERY_HIGH: 500,
    UpdateRate.PAUSED: 0,
}


class MacFormat(IntEnum):
    DASH = 1   # XX-XX-XX-XX-XX-XX
    COLON = 2  # XX:XX:XX:XX:XX:XX
    PLAIN = 3  # XXXXXXXXXXXX


class SsidEncoding(IntEnum):
    ANSI = 1
    UTF8 = 2


@dataclass
class ColumnDef:
    key: str
    title: str
    width: int
    numeric: bool = False
    visible: bool = True


# All 34 columns of WifiInfoView v3.00 + AP Brand
FULL_COLUMNS: list[ColumnDef] = [
    ColumnDef("ssid", "SSID", 155, False, True),
    ColumnDef("mac_address", "MAC Address", 140, False, True),
    ColumnDef("ap_brand", "AP Brand", 115, False, True),
    ColumnDef("phy_type", "PHY Type", 110, False, True),
    ColumnDef("rssi", "RSSI", 68, True, True),
    ColumnDef("signal_quality", "Signal Quality", 118, True, True),
    ColumnDef("avg_signal_quality", "Average Signal Quality", 110, True, True),
    ColumnDef("min_signal_quality", "Minimum Signal Quality", 110, True, False),
    ColumnDef("max_signal_quality", "Maximum Signal Quality", 110, True, False),
    ColumnDef("frequency", "Frequency", 88, True, True),
    ColumnDef("channel", "Channel", 72, True, True),
    ColumnDef("channel_width", "Channel Width", 96, True, True),
    ColumnDef("channels_range", "Channels Range", 108, False, True),
    ColumnDef("info_size", "Information Size", 104, True, True),
    ColumnDef("elements_count", "Elements Count", 98, True, True),
    ColumnDef("company", "Company", 170, False, True),
    ColumnDef("router_model", "Router Model", 130, False, True),
    ColumnDef("router_name", "Router Name", 130, False, True),
    ColumnDef("security", "Security", 125, False, True),
    ColumnDef("cipher", "Cipher", 95, False, True),
    ColumnDef("wps_support", "WPS Support", 105, False, True),
    ColumnDef("max_speed", "Maximum Speed", 105, True, True),
    ColumnDef("first_detection", "First Detection", 148, False, True),
    ColumnDef("last_detection", "Last Detection", 148, False, True),
    ColumnDef("detection_count", "Detection Count", 102, True, True),
    ColumnDef("start_time", "Start Time", 148, False, False),
    ColumnDef("bss_type", "BSS Type", 98, False, True),
    ColumnDef("standards", "802.11 Standards", 150, False, True),
    ColumnDef("connected", "Connected", 82, False, True),
    ColumnDef("stations_count", "Stations Count", 96, True, True),
    ColumnDef("channel_utilization", "Channel Utilization", 116, True, True),
    ColumnDef("country_code", "Country Code", 92, False, True),
    ColumnDef("description", "Description", 150, False, True),
    ColumnDef("mac_group", "MAC Group", 82, True, True),
]

SUMMARY_COLUMNS: list[ColumnDef] = [
    ColumnDef("group_name", "Group", 220, False, True),
    ColumnDef("networks_count", "Networks Count", 120, True, True),
    ColumnDef("percent", "Percent", 96, True, True),
    ColumnDef("avg_signal_quality", "Average Signal Quality", 145, True, True),
    ColumnDef("min_signal_quality", "Minimum Signal Quality", 145, True, True),
    ColumnDef("max_signal_quality", "Maximum Signal Quality", 145, True, True),
]


@dataclass
class InformationElement:
    element_id: int
    ext_id: int | None
    length: int
    name: str
    description: str
    raw_data: bytes

    @property
    def id_display(self) -> str:
        if self.ext_id is not None:
            return f"255 / {self.ext_id} (0xFF/0x{self.ext_id:02X})"
        return f"{self.element_id} (0x{self.element_id:02X})"


@dataclass
class WirelessAdapter:
    guid: str
    description: str
    state: str
    connection_name: str = ""


@dataclass
class NetworkRecord:
    bssid_bytes: bytes
    ssid_raw: bytes
    phy_type: str = "802.11n"
    rssi: int = -100
    signal_quality: int = 0
    frequency_khz: int = 2412000
    channel: int = 1
    channel_width: int = 20
    channels_range: str = "1"
    info_size: int = 0
    elements_count: int = 0
    ap_brand: str = ""
    company: str = ""
    router_model: str = ""
    router_name: str = ""
    security: str = "Open"
    cipher: str = "None"
    wps_support: str = ""
    max_speed: float = 0.0
    first_detection: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_detection: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    detection_count: int = 1
    start_time: datetime | None = None
    bss_type: str = "Infrastructure"
    standards: str = ""
    connected: bool = False
    stations_count: int | None = None
    channel_utilization: float | None = None
    country_code: str = ""
    description: str = ""
    mac_group: int = 0
    capability_info: int = 0
    beacon_period: int = 100
    tsf_timestamp: int = 0
    raw_ie_blob: bytes = b""
    elements: list[InformationElement] = field(default_factory=list)
    adapter_guid: str = ""

    # Running stats
    _signal_sum: int = 0
    min_signal_quality: int = 100
    max_signal_quality: int = 0

    def __post_init__(self) -> None:
        if self._signal_sum == 0 and self.detection_count >= 1:
            self._signal_sum = self.signal_quality * self.detection_count
        self.min_signal_quality = min(self.min_signal_quality, self.signal_quality)
        self.max_signal_quality = max(self.max_signal_quality, self.signal_quality)

    @property
    def bssid_key(self) -> str:
        return self.bssid_bytes.hex().upper()

    @property
    def avg_signal_quality(self) -> float:
        if self.detection_count <= 0:
            return float(self.signal_quality)
        return self._signal_sum / self.detection_count

    @property
    def frequency_ghz(self) -> float:
        return self.frequency_khz / 1_000_000.0

    def format_mac(self, fmt: MacFormat = MacFormat.DASH) -> str:
        parts = [f"{b:02X}" for b in self.bssid_bytes]
        if fmt == MacFormat.DASH:
            return "-".join(parts)
        if fmt == MacFormat.COLON:
            return ":".join(parts)
        return "".join(parts)

    def format_ssid(self, encoding: SsidEncoding = SsidEncoding.UTF8) -> str:
        if not self.ssid_raw or all(b == 0 for b in self.ssid_raw):
            return ""
        if encoding == SsidEncoding.UTF8:
            try:
                raw = self.ssid_raw.decode("utf-8", errors="replace").rstrip("\x00")
            except Exception:
                raw = self.ssid_raw.decode("latin-1", errors="replace").rstrip("\x00")
        else:
            raw = self.ssid_raw.decode("mbcs", errors="replace").rstrip("\x00")
        # Strip BiDi RTL-override & C0/C1 control chars from untrusted beacons
        return "".join(
            ch for ch in raw
            if ord(ch) >= 32 and ch not in "\x7f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
        )

    def update_from(self, newer: NetworkRecord) -> None:
        self.ssid_raw = newer.ssid_raw or self.ssid_raw
        self.phy_type = newer.phy_type
        self.rssi = newer.rssi
        self.signal_quality = newer.signal_quality
        self.frequency_khz = newer.frequency_khz
        self.channel = newer.channel
        self.channel_width = newer.channel_width
        self.channels_range = newer.channels_range
        self.info_size = newer.info_size
        self.elements_count = newer.elements_count
        self.ap_brand = newer.ap_brand or self.ap_brand
        self.company = newer.company or self.company
        self.router_model = newer.router_model or self.router_model
        self.router_name = newer.router_name or self.router_name
        self.security = newer.security
        self.cipher = newer.cipher
        self.wps_support = newer.wps_support
        self.max_speed = newer.max_speed
        self.last_detection = newer.last_detection
        self.detection_count += 1
        self._signal_sum += newer.signal_quality
        self.min_signal_quality = min(self.min_signal_quality, newer.signal_quality)
        self.max_signal_quality = max(self.max_signal_quality, newer.signal_quality)
        self.start_time = newer.start_time
        self.bss_type = newer.bss_type
        self.standards = newer.standards
        self.connected = newer.connected
        self.stations_count = newer.stations_count
        self.channel_utilization = newer.channel_utilization
        self.country_code = newer.country_code or self.country_code
        self.capability_info = newer.capability_info
        self.beacon_period = newer.beacon_period
        self.tsf_timestamp = newer.tsf_timestamp
        self.raw_ie_blob = newer.raw_ie_blob
        self.elements = newer.elements
        self.adapter_guid = newer.adapter_guid


def format_timestamp(dt: datetime | None, gmt: bool = False) -> str:
    if dt is None:
        return ""
    target = dt.astimezone(timezone.utc) if gmt else dt.astimezone()
    return target.strftime("%Y-%m-%d %H:%M:%S")


def get_record_value(
    rec: NetworkRecord,
    key: str,
    mac_fmt: MacFormat = MacFormat.DASH,
    ssid_enc: SsidEncoding = SsidEncoding.UTF8,
    gmt: bool = False,
) -> tuple[str, Any]:
    """Return (display_text, sort_key) for a NetworkRecord column."""
    if key == "ssid":
        s = rec.format_ssid(ssid_enc)
        return (s if s else "<Hidden Network>", s.lower())
    if key == "mac_address":
        m = rec.format_mac(mac_fmt)
        return (m, m)
    if key == "ap_brand":
        return (rec.ap_brand, rec.ap_brand.lower())
    if key == "phy_type":
        return (rec.phy_type, rec.phy_type)
    if key == "rssi":
        return (f"{rec.rssi} dBm", rec.rssi)
    if key == "signal_quality":
        return (f"{rec.signal_quality}%", rec.signal_quality)
    if key == "avg_signal_quality":
        v = rec.avg_signal_quality
        return (f"{v:.1f}%", v)
    if key == "min_signal_quality":
        return (f"{rec.min_signal_quality}%", rec.min_signal_quality)
    if key == "max_signal_quality":
        return (f"{rec.max_signal_quality}%", rec.max_signal_quality)
    if key == "frequency":
        return (f"{rec.frequency_ghz:.3f} GHz", rec.frequency_khz)
    if key == "channel":
        return (str(rec.channel), rec.channel)
    if key == "channel_width":
        return (f"{rec.channel_width} MHz", rec.channel_width)
    if key == "channels_range":
        return (rec.channels_range, rec.channel)
    if key == "info_size":
        return (str(rec.info_size), rec.info_size)
    if key == "elements_count":
        return (str(rec.elements_count), rec.elements_count)
    if key == "company":
        return (rec.company, rec.company.lower())
    if key == "router_model":
        return (rec.router_model, rec.router_model.lower())
    if key == "router_name":
        return (rec.router_name, rec.router_name.lower())
    if key == "security":
        return (rec.security, rec.security.lower())
    if key == "cipher":
        return (rec.cipher, rec.cipher.lower())
    if key == "wps_support":
        return (rec.wps_support, rec.wps_support.lower())
    if key == "max_speed":
        if rec.max_speed <= 0:
            return ("", 0.0)
        if rec.max_speed == int(rec.max_speed):
            return (f"{int(rec.max_speed)} Mbps", rec.max_speed)
        return (f"{rec.max_speed:.1f} Mbps", rec.max_speed)
    if key == "first_detection":
        return (format_timestamp(rec.first_detection, gmt), rec.first_detection.timestamp())
    if key == "last_detection":
        return (format_timestamp(rec.last_detection, gmt), rec.last_detection.timestamp())
    if key == "detection_count":
        return (str(rec.detection_count), rec.detection_count)
    if key == "start_time":
        ts = rec.start_time.timestamp() if rec.start_time else 0.0
        return (format_timestamp(rec.start_time, gmt), ts)
    if key == "bss_type":
        return (rec.bss_type, rec.bss_type)
    if key == "standards":
        return (rec.standards, rec.standards)
    if key == "connected":
        return ("Yes" if rec.connected else "No", 1 if rec.connected else 0)
    if key == "stations_count":
        if rec.stations_count is None:
            return ("", -1)
        return (str(rec.stations_count), rec.stations_count)
    if key == "channel_utilization":
        if rec.channel_utilization is None:
            return ("", -1.0)
        return (f"{rec.channel_utilization:.1f}%", rec.channel_utilization)
    if key == "country_code":
        return (rec.country_code, rec.country_code)
    if key == "description":
        return (rec.description, rec.description.lower())
    if key == "mac_group":
        return (str(rec.mac_group) if rec.mac_group > 0 else "", rec.mac_group)
    return ("", "")


@dataclass
class SummaryRow:
    group_name: str
    networks_count: int
    percent: float
    avg_signal_quality: float
    min_signal_quality: int
    max_signal_quality: int


@dataclass
class AppConfig:
    sort_on_every_update: bool = True
    keep_selected_item_visible: bool = False
    mark_odd_even_rows: bool = True
    mark_connected_ap: bool = True
    black_background: bool = False
    dark_mode: bool = False
    show_grid_lines: bool = False
    show_info_tip: bool = True
    mac_address_format: MacFormat = MacFormat.DASH
    show_time_in_gmt: bool = False
    update_rate: UpdateRate = UpdateRate.HIGH
    ssid_encoding: SsidEncoding = SsidEncoding.UTF8
    display_mode: DisplayMode = DisplayMode.FULL_DETAILS
    auto_scroll_down: bool = False
    show_lower_pane: bool = True
    use_only_adapter: bool = False
    network_adapter: str = ""
    tray_icon: bool = False
    start_as_hidden: bool = False
    use_show_only_detect_time: bool = False
    show_only_detect_time: int = 60
    use_show_only_detect_higher: bool = False
    show_only_detect_higher: int = 10
    use_show_only_channels: bool = False
    show_only_channels: str = ""
    use_show_only_bssids: bool = False
    show_only_bssids: str = ""
    use_show_only_ssids: bool = False
    show_only_ssids: str = ""
    align_numbers_to_right: bool = True
    mark_mac_groups: bool = False
    use_signal_quality_range: bool = False
    signal_quality_from: int = 50
    signal_quality_to: int = 100
    font_family: str = "Segoe UI"
    font_size: int = 9
    window_geometry: str = ""
    splitter_ratio: float = 0.68
    visible_columns: list[str] = field(default_factory=lambda: [c.key for c in FULL_COLUMNS if c.visible])
    column_widths: dict[str, int] = field(default_factory=lambda: {c.key: c.width for c in FULL_COLUMNS})
    sort_specs: list[tuple[str, bool]] = field(default_factory=lambda: [("signal_quality", True)])
    summary_sort_specs: list[tuple[str, bool]] = field(default_factory=lambda: [("networks_count", True)])
    demo_mode: bool = False
    # Modern UI & Security settings
    show_telemetry_bar: bool = True
    encrypt_local_data: bool = True
    privacy_mask: bool = False
    auto_clear_clipboard: bool = False
    realtime_security_alerts: bool = True
    app_lock_hash: str = ""
