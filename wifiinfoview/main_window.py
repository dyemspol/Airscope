"""Main application window for WifiInfoView v3.00 Modern & Secure Edition."""

from __future__ import annotations

import base64
import os
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QByteArray, QItemSelectionModel, QObject, QSize, QThread, QTimer, Qt, Signal
from PySide6.QtGui import (
    QAction,
    QActionGroup,
    QColor,
    QFont,
    QGuiApplication,
    QIcon,
    QKeySequence,
    QPainter,
    QPixmap,
)
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFontDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QSplitter,
    QStatusBar,
    QSystemTrayIcon,
    QTableView,
    QToolBar,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from . import __app_name__, __version__
from .config import load_mac_descriptions, save_config, save_mac_descriptions
from .dialogs import (
    AboutDialog,
    AdvancedOptionsDialog,
    AppLockDialog,
    ChooseColumnsDialog,
    FindDialog,
    MacListDialog,
    PropertiesDialog,
    SecurityAuditDialog,
    SecuritySettingsDialog,
)
from .exporters import export_to_pcap, write_export
from .filtering import build_summary_rows, filter_records, sort_records, sort_summary_rows
from .models import (
    DISPLAY_MODE_NAMES,
    DISPLAY_MODE_ORDER,
    FULL_COLUMNS,
    SUMMARY_COLUMNS,
    UPDATE_RATE_MS,
    AppConfig,
    DisplayMode,
    MacFormat,
    NetworkRecord,
    SsidEncoding,
    UpdateRate,
    WirelessAdapter,
    get_record_value,
)
from .security import (
    SecurityAuditLog,
    SecurityAuditResult,
    analyze_realtime_security,
    mask_mac_display,
    mask_ssid_display,
    sanitize_filename,
)
from .theme import build_stylesheet, get_palette
from .widgets import (
    IEInspectorPane,
    NetworksTableModel,
    SignalQualityDelegate,
    SummaryTableModel,
    TelemetryBar,
    make_toolbar_icon,
)
from .wlan_api import WlanScanner, assign_mac_groups, generate_demo_networks, restart_wlan_service


def _resource_path(rel_path: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / rel_path


def create_app_icon(accent_hex: str = "#0F766E") -> QIcon:
    """Load the official AirScope logo PNG/ICO, falling back to a synthesized vector icon."""
    for candidate in ("assets/airscope-logo.png", "assets/airscope.ico"):
        p = _resource_path(candidate)
        if p.is_file():
            icon = QIcon(str(p))
            if not icon.isNull():
                return icon
    pm = QPixmap(64, 64)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    col = QColor(accent_hex)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(col)
    p.drawRoundedRect(4, 4, 56, 56, 14, 14)

    pen = p.pen()
    pen.setColor(QColor("#FFFFFF"))
    pen.setWidth(5)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawArc(12, 16, 40, 40, 40 * 16, 100 * 16)
    p.drawArc(20, 26, 24, 24, 40 * 16, 100 * 16)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor("#FFFFFF"))
    p.drawEllipse(28, 42, 8, 8)
    p.end()
    return QIcon(pm)


class ScanWorker(QObject):
    """Runs Windows Native Wi-Fi scanning off the UI thread so the GUI stays 100% responsive."""

    scanFinished = Signal(list, list, str)

    def __init__(self, scanner: WlanScanner) -> None:
        super().__init__()
        self._scanner = scanner

    def run_scan(self, adapter_guid: str, demo_mode: bool, trigger_active: bool) -> None:
        if demo_mode:
            recs, adapters = generate_demo_networks()
            self.scanFinished.emit(recs, adapters, "")
            return
        recs, adapters, err = self._scanner.scan_networks(
            adapter_guid=adapter_guid,
            trigger_active_scan=trigger_active,
        )
        self.scanFinished.emit(recs, adapters, err)


class MainWindow(QMainWindow):
    _requestScan = Signal(str, bool, bool)

    def __init__(self, cfg: AppConfig, cfg_path: Path | None = None) -> None:
        super().__init__()
        self.cfg = cfg
        self.cfg_path = cfg_path
        self.scanner = WlanScanner()
        self.palette_theme = get_palette(cfg.black_background, cfg.dark_mode)

        self.all_networks: dict[str, NetworkRecord] = {}
        self.filtered_networks: list[NetworkRecord] = []
        self.adapters: list[WirelessAdapter] = []
        self.mac_descriptions: dict[str, str] = load_mac_descriptions()
        self.audit_log = SecurityAuditLog()
        self.audit_log.log("Lifecycle", "AppStarted", f"DPAPI={'ON' if cfg.encrypt_local_data else 'OFF'}")
        self._last_audit = SecurityAuditResult(0, 0, 0, (), {})
        self._scan_in_flight = False
        self._scan_count = 0
        self._last_error = ""
        self._find_dialog: FindDialog | None = None
        self._tray_icon: QSystemTrayIcon | None = None
        self._tb_buttons: list[tuple[QToolButton, str]] = []
        self._clip_clear_timer = QTimer(self)
        self._clip_clear_timer.setSingleShot(True)
        self._clip_clear_timer.timeout.connect(self._clear_clipboard_now)

        self.setWindowIcon(create_app_icon(self.palette_theme.accent))
        self.resize(1280, 790)
        self._restore_geometry()

        # Background worker thread
        self._scan_thread = QThread(self)
        self._worker = ScanWorker(self.scanner)
        self._worker.moveToThread(self._scan_thread)
        self._requestScan.connect(self._worker.run_scan)
        self._worker.scanFinished.connect(self._on_scan_finished)
        self._scan_thread.start()

        self._build_ui()
        self._build_menus()
        self._build_toolbar()
        self._build_tray()
        self._apply_theme()
        self._apply_display_mode(self.cfg.display_mode, initial=True)
        self._update_window_title()

        # Periodic live scan timer
        self._timer = QTimer(self)
        self._timer.timeout.connect(self.trigger_scan)
        self._apply_update_rate()

        # Trigger immediate initial scan
        QTimer.singleShot(100, self.trigger_scan)

    # ------------------------------------------------------------------
    # UI Construction (CERN Top-Left -> Bottom-Right natural visual flow)
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        root_lay = QVBoxLayout(central)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        # Inline error banner (Error 5 / No adapter)
        self.error_banner = QLabel("")
        self.error_banner.setObjectName("ErrorBanner")
        self.error_banner.setWordWrap(True)
        self.error_banner.setVisible(False)
        root_lay.addWidget(self.error_banner)

        # Inline real-time security alert banner (Evil Twin / Rogue AP)
        self.alert_banner = QLabel("")
        self.alert_banner.setObjectName("AlertBanner")
        self.alert_banner.setWordWrap(True)
        self.alert_banner.setVisible(False)
        root_lay.addWidget(self.alert_banner)

        # Modern Real-Time Telemetry Strip (4 balanced KPI cards)
        self.telemetry_bar = TelemetryBar(self.palette_theme, self)
        self.telemetry_bar.setVisible(self.cfg.show_telemetry_bar)
        root_lay.addWidget(self.telemetry_bar)

        # Main vertical splitter: Upper Networks Table + Lower IE Inspector Pane
        self.splitter = QSplitter(Qt.Orientation.Vertical)

        self.full_model = NetworksTableModel(self.cfg, self.palette_theme, self)
        self.summary_model = SummaryTableModel(self.cfg, self.palette_theme, self)
        self.signal_delegate = SignalQualityDelegate(self.palette_theme, self)

        self.table = QTableView()
        self.table.setModel(self.full_model)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.ExtendedSelection)
        self.table.setShowGrid(self.cfg.show_grid_lines)
        self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(27)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        self.table.doubleClicked.connect(self.show_properties)

        hdr = self.table.horizontalHeader()
        hdr.setSectionsClickable(True)
        hdr.setSectionsMovable(True)
        hdr.setHighlightSections(False)
        hdr.setStretchLastSection(False)
        hdr.sectionClicked.connect(self._on_header_clicked)
        hdr.sectionResized.connect(self._on_column_resized)

        self.ie_pane = IEInspectorPane(self)
        self.ie_pane.setVisible(self.cfg.show_lower_pane)

        self.splitter.addWidget(self.table)
        self.splitter.addWidget(self.ie_pane)
        self.splitter.setStretchFactor(0, 7)
        self.splitter.setStretchFactor(1, 3)
        root_lay.addWidget(self.splitter, 1)

        self.setCentralWidget(central)
        self._connect_table_selection()

        # Tab key switches focus cleanly between upper table and lower IE pane (v2.21)
        self.setTabOrder(self.table, self.ie_pane.ie_table)
        self.setTabOrder(self.ie_pane.ie_table, self.ie_pane.hex_view)

        # Status Bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.lbl_status_count = QLabel("0 networks")
        self.lbl_status_selected = QLabel("0 selected")
        self.lbl_status_adapter = QLabel("Adapter: Detecting...")
        self.lbl_status_security = QLabel("")
        self.lbl_status_rate = QLabel("")
        self.lbl_status_error = QLabel("")

        self.status_bar.addWidget(self.lbl_status_count, 0)
        self.status_bar.addWidget(QLabel("  |  "))
        self.status_bar.addWidget(self.lbl_status_selected, 0)
        self.status_bar.addWidget(QLabel("  |  "))
        self.status_bar.addWidget(self.lbl_status_adapter, 1)
        self.status_bar.addPermanentWidget(self.lbl_status_error)
        self.status_bar.addPermanentWidget(self.lbl_status_security)
        self.status_bar.addPermanentWidget(QLabel("  |  "))
        self.status_bar.addPermanentWidget(self.lbl_status_rate)

    def _connect_table_selection(self) -> None:
        sel = self.table.selectionModel()
        if sel:
            sel.selectionChanged.connect(self._on_selection_changed)

    # ------------------------------------------------------------------
    # Menus (7 single-word titles — strictly within CERN Table 1 max 10)
    # ------------------------------------------------------------------
    def _build_menus(self) -> None:
        mb = self.menuBar()

        # 1. File
        m_file = mb.addMenu("&File")
        self._add_action(m_file, "Save &Selected Items...", self.save_selected_items, "Ctrl+S")
        self._add_action(m_file, "Save &All Items...", self.save_all_items)
        self._add_action(m_file, "&Export Selected Items to .pcap...", self.export_selected_pcap, "Ctrl+E")
        m_file.addSeparator()
        self._add_action(m_file, "&Connect Selected Access Point", self.connect_selected_ap, "F2")
        m_shortcut = m_file.addMenu("Create Desktop &Shortcut")
        self._add_action(m_shortcut, "Connect Access Point By &BSSID", lambda: self.create_ap_shortcut(by_bssid=True))
        self._add_action(m_shortcut, "Connect Access Point By &Name (SSID)", lambda: self.create_ap_shortcut(by_bssid=False))
        m_file.addSeparator()
        self._add_action(m_file, "&Properties", self.show_properties, "Alt+Return")
        m_file.addSeparator()
        self._add_action(m_file, "E&xit", self.force_exit, "Alt+F4")

        # 2. Edit
        m_edit = mb.addMenu("&Edit")
        self._add_action(m_edit, "&Find...", self.open_find_dialog, "Ctrl+F")
        m_edit.addSeparator()
        self._add_action(m_edit, "&Copy Selected Items", self.copy_selected_items, "Ctrl+C")
        self._add_action(m_edit, "Copy &MAC Addresses", self.copy_mac_addresses, "Ctrl+M")
        self._add_action(m_edit, "Select &All", self.table.selectAll, "Ctrl+A")
        m_edit.addSeparator()
        self._add_action(m_edit, "Clear &Networks List", self.clear_networks_list)

        # 3. View
        m_view = mb.addMenu("&View")
        self.act_telemetry_bar = self._add_check_action(
            m_view, "Show Real-Time &Telemetry Bar", self.cfg.show_telemetry_bar, self._toggle_telemetry_bar
        )
        self.act_lower_pane = self._add_check_action(
            m_view, "Show &Lower Pane (Information Elements)", self.cfg.show_lower_pane, self._toggle_lower_pane
        )
        self.act_grid_lines = self._add_check_action(
            m_view, "Show &Grid Lines", self.cfg.show_grid_lines, self._toggle_grid_lines
        )
        self.act_odd_even = self._add_check_action(
            m_view, "Mark &Odd/Even Rows", self.cfg.mark_odd_even_rows, self._toggle_odd_even
        )
        self.act_mark_connected = self._add_check_action(
            m_view, "Mark &Connected Access Point", self.cfg.mark_connected_ap, self._toggle_mark_connected
        )
        self.act_mark_mac_groups = self._add_check_action(
            m_view, "Mark &MAC Groups", self.cfg.mark_mac_groups, self._toggle_mark_mac_groups
        )
        m_view.addSeparator()

        m_theme = m_view.addMenu("&Theme")
        grp_theme = QActionGroup(self)
        self.act_theme_light = self._add_radio_action(
            m_theme, grp_theme, "Modern &Light", not self.cfg.dark_mode and not self.cfg.black_background,
            lambda: self._set_theme(False, False),
        )
        self.act_theme_dark = self._add_radio_action(
            m_theme, grp_theme, "Modern &Dark", self.cfg.dark_mode and not self.cfg.black_background,
            lambda: self._set_theme(True, False),
        )
        self.act_black_bg = self._add_radio_action(
            m_theme, grp_theme, "&Black Background (High Contrast)", self.cfg.black_background,
            lambda: self._set_theme(False, True),
        )

        self.act_align_right = self._add_check_action(
            m_view, "&Align Numeric Columns To Right", self.cfg.align_numbers_to_right, self._toggle_align_right
        )
        self.act_info_tip = self._add_check_action(
            m_view, "Show &Info Tip (Tooltips)", self.cfg.show_info_tip, self._toggle_info_tip
        )
        self.act_gmt = self._add_check_action(
            m_view, "Show Time In &GMT", self.cfg.show_time_in_gmt, self._toggle_gmt
        )
        self.act_auto_scroll = self._add_check_action(
            m_view, "Automatically &Scroll Down On New Item", self.cfg.auto_scroll_down, self._toggle_auto_scroll
        )
        self.act_keep_visible = self._add_check_action(
            m_view, "&Keep Selected Item Visible", self.cfg.keep_selected_item_visible, self._toggle_keep_visible
        )
        m_view.addSeparator()

        self.m_sort_by = m_view.addMenu("Sort &By")
        self._populate_sort_menu(self.m_sort_by)

        self._add_action(m_view, "&Choose Columns...", self.open_choose_columns)
        self._add_action(m_view, "Select Another &Font...", self.choose_font)
        m_view.addSeparator()
        self.act_fullscreen = self._add_check_action(
            m_view, "&Full Screen", False, self._toggle_fullscreen, "F11"
        )
        self._add_action(m_view, "&Refresh / Scan Now", self.trigger_scan, "F5")

        # 4. Options
        m_opt = mb.addMenu("&Options")
        m_rate = m_opt.addMenu("&Update Rate")
        grp_rate = QActionGroup(self)
        rate_labels = [
            (UpdateRate.LOW, "Low (5s)"),
            (UpdateRate.MEDIUM, "Medium (2s)"),
            (UpdateRate.HIGH, "High (1s)"),
            (UpdateRate.VERY_HIGH, "Very High (0.5s)"),
            (UpdateRate.PAUSED, "Paused"),
        ]
        self._rate_actions: dict[UpdateRate, QAction] = {}
        for rate_val, label in rate_labels:
            act = self._add_radio_action(
                m_rate, grp_rate, label, self.cfg.update_rate == rate_val,
                lambda checked=False, r=rate_val: self._set_update_rate(r),
            )
            self._rate_actions[rate_val] = act

        m_mac = m_opt.addMenu("&MAC Address Format")
        grp_mac = QActionGroup(self)
        for fmt, lbl in [
            (MacFormat.DASH, "XX-XX-XX-XX-XX-XX"),
            (MacFormat.COLON, "XX:XX:XX:XX:XX:XX"),
            (MacFormat.PLAIN, "XXXXXXXXXXXX"),
        ]:
            self._add_radio_action(
                m_mac, grp_mac, lbl, self.cfg.mac_address_format == fmt,
                lambda checked=False, f=fmt: self._set_mac_format(f),
            )

        m_enc = m_opt.addMenu("SSID &Encoding")
        grp_enc = QActionGroup(self)
        self._add_radio_action(
            m_enc, grp_enc, "UTF-8 (Default)", self.cfg.ssid_encoding == SsidEncoding.UTF8,
            lambda: self._set_ssid_encoding(SsidEncoding.UTF8),
        )
        self._add_radio_action(
            m_enc, grp_enc, "ANSI", self.cfg.ssid_encoding == SsidEncoding.ANSI,
            lambda: self._set_ssid_encoding(SsidEncoding.ANSI),
        )

        m_opt.addSeparator()
        self.act_sort_every = self._add_check_action(
            m_opt, "&Sort On Every Update", self.cfg.sort_on_every_update, self._toggle_sort_every
        )
        self.act_tray = self._add_check_action(
            m_opt, "Put Icon On &Tray", self.cfg.tray_icon, self._toggle_tray_icon
        )
        self.act_start_hidden = self._add_check_action(
            m_opt, "Start As &Hidden", self.cfg.start_as_hidden, self._toggle_start_hidden
        )
        m_opt.addSeparator()
        self._add_action(m_opt, "&Advanced Options...", self.open_advanced_options, "F9")
        self._add_action(m_opt, "MAC Addresses &List...", self.open_mac_list, "Ctrl+F8")
        m_opt.addSeparator()
        self.act_demo = self._add_check_action(
            m_opt, "&Demo Simulation Mode (Offline Preview)", self.cfg.demo_mode, self._toggle_demo_mode
        )

        # 5. Mode
        m_mode = mb.addMenu("&Mode")
        grp_mode = QActionGroup(self)
        self._mode_actions: dict[DisplayMode, QAction] = {}
        for dm in DISPLAY_MODE_ORDER:
            act = self._add_radio_action(
                m_mode, grp_mode, DISPLAY_MODE_NAMES[dm], self.cfg.display_mode == dm,
                lambda checked=False, m=dm: self._apply_display_mode(m),
            )
            self._mode_actions[dm] = act
        m_mode.addSeparator()
        self._add_action(m_mode, "&Next Display Mode", lambda: self._cycle_display_mode(1), "Ctrl+1")
        self._add_action(m_mode, "&Previous Display Mode", lambda: self._cycle_display_mode(-1), "Ctrl+2")

        # 6. Security
        m_sec = mb.addMenu("&Security")
        self._add_action(m_sec, "&Lock Application", self.lock_application, "Ctrl+L")
        self.act_privacy_mask = self._add_check_action(
            m_sec, "&Mask Sensitive Data (SSID/MAC)", self.cfg.privacy_mask, self._toggle_privacy_mask, "Ctrl+Shift+P"
        )
        self.act_dpapi = self._add_check_action(
            m_sec, "&Encrypt Local Data (Windows DPAPI)", self.cfg.encrypt_local_data, self._toggle_dpapi
        )
        self.act_auto_clip = self._add_check_action(
            m_sec, "Auto-Clear &Clipboard (30s)", self.cfg.auto_clear_clipboard, self._toggle_auto_clip
        )
        self.act_sec_alerts = self._add_check_action(
            m_sec, "Real-Time &Evil Twin / Rogue AP Alerts", self.cfg.realtime_security_alerts, self._toggle_sec_alerts
        )
        m_sec.addSeparator()
        self._add_action(m_sec, "&Architecture && Security Audit Log...", self.open_security_audit)
        self._add_action(m_sec, "Security &Settings && Passphrase...", self.open_security_settings)

        # 7. Help
        m_help = mb.addMenu("&Help")
        self._add_action(m_help, "&Restart Windows Wireless Service (WlanSvc)", self.do_restart_wlan)
        self._add_action(m_help, "Open Windows &Location Privacy Settings...", self.open_location_settings)
        m_help.addSeparator()
        self._add_action(m_help, "&About AirScope...", lambda: AboutDialog(self).exec())

    def _populate_sort_menu(self, menu: QMenu) -> None:
        menu.clear()
        cols = FULL_COLUMNS if self.cfg.display_mode == DisplayMode.FULL_DETAILS else SUMMARY_COLUMNS
        for col in cols:
            act = QAction(col.title, self)
            act.triggered.connect(lambda checked=False, k=col.key: self._sort_by_key_from_menu(k))
            menu.addAction(act)

    # ------------------------------------------------------------------
    # Toolbar (13 controls — strictly within CERN Table 1 max 15)
    # ------------------------------------------------------------------
    def _build_toolbar(self) -> None:
        tb = QToolBar("Main Toolbar")
        tb.setMovable(False)
        tb.setFloatable(False)
        tb.setIconSize(QSize(16, 16))
        self.addToolBar(Qt.ToolBarArea.TopToolBarArea, tb)

        # Official AirScope brand logo badge on top-left
        logo_file = _resource_path("assets/airscope-logo.png")
        if logo_file.is_file():
            brand_lbl = QLabel()
            brand_pm = QPixmap(str(logo_file)).scaled(
                22, 22, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            brand_lbl.setPixmap(brand_pm)
            brand_lbl.setContentsMargins(2, 0, 4, 0)
            brand_lbl.setToolTip(f"{__app_name__} v{__version__}")
            tb.addWidget(brand_lbl)
            tb.addSeparator()

        self._add_tb_btn(tb, "Scan", "scan", "Scan wireless networks now (F5)", self.trigger_scan)
        self.btn_pause = self._add_tb_btn(
            tb, "Pause", "pause", "Pause or resume live scanning", self._toggle_pause, checkable=True
        )
        self.btn_pause.setChecked(self.cfg.update_rate == UpdateRate.PAUSED)

        tb.addSeparator()

        self.cmb_mode = QComboBox()
        self.cmb_mode.setToolTip("Switch between Full Details and Summary Modes (Ctrl+1 / Ctrl+2)")
        self.cmb_mode.setMinimumWidth(165)
        self.cmb_mode.setMaximumWidth(185)
        for dm in DISPLAY_MODE_ORDER:
            self.cmb_mode.addItem(DISPLAY_MODE_NAMES[dm], dm)
        self.cmb_mode.setCurrentIndex(DISPLAY_MODE_ORDER.index(self.cfg.display_mode))
        self.cmb_mode.currentIndexChanged.connect(self._on_mode_combo_changed)
        tb.addWidget(self.cmb_mode)

        tb.addSeparator()

        self.btn_sort = QToolButton()
        self.btn_sort.setText("Sort")
        self.btn_sort.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        self.btn_sort.setToolTip("Sort networks (hold Shift for secondary sort)")
        self.btn_sort.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.btn_sort.setMenu(self.m_sort_by)
        self._tb_buttons.append((self.btn_sort, "sort"))
        tb.addWidget(self.btn_sort)

        self._add_tb_btn(tb, "Connect", "connect", "Connect to selected Access Point (F2)", self.connect_selected_ap)
        self._add_tb_btn(tb, "Info", "info", "View full properties of selected AP (Alt+Enter)", self.show_properties)
        self._add_tb_btn(tb, "Save", "save", "Save selected items (Ctrl+S)", self.save_selected_items)
        self._add_tb_btn(tb, "PCAP", "pcap", "Export selected APs to Wireshark .pcap (Ctrl+E)", self.export_selected_pcap)
        self._add_tb_btn(tb, "Clear", "clear", "Clear detected networks list", self.clear_networks_list)
        self._add_tb_btn(tb, "Filters", "filter", "Advanced Options & Adapter Selection (F9)", self.open_advanced_options)
        self._add_tb_btn(tb, "Columns", "columns", "Choose visible columns and order", self.open_choose_columns)
        self._add_tb_btn(tb, "Security", "shield", "Security, DPAPI Encryption & App Lock", self.open_security_settings)
        self._add_tb_btn(tb, "Theme", "theme", "Cycle Modern Light / Modern Dark / Black Background", self._cycle_theme)

        spacer = QWidget()
        spacer.setMinimumWidth(8)
        spacer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        tb.addWidget(spacer)

        self.edt_quick_filter = QLineEdit()
        self.edt_quick_filter.setPlaceholderText("Quick filter...")
        self.edt_quick_filter.setClearButtonEnabled(True)
        self.edt_quick_filter.setFixedWidth(175)
        self.edt_quick_filter.setToolTip("Filter displayed networks live as you type")
        self.edt_quick_filter.textChanged.connect(self._refresh_view)
        tb.addWidget(self.edt_quick_filter)

    def _add_tb_btn(self, tb: QToolBar, text: str, icon_kind: str, tip: str, slot, checkable: bool = False) -> QToolButton:
        btn = QToolButton()
        btn.setText(text)
        btn.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        btn.setToolTip(tip)
        btn.setCheckable(checkable)
        btn.clicked.connect(slot)
        self._tb_buttons.append((btn, icon_kind))
        tb.addWidget(btn)
        return btn

    def _refresh_toolbar_icons(self) -> None:
        col = self.palette_theme.text_primary
        for btn, kind in self._tb_buttons:
            actual_kind = "play" if (btn is self.btn_pause and self.cfg.update_rate == UpdateRate.PAUSED) else kind
            btn.setIcon(make_toolbar_icon(actual_kind, col))

    def _add_action(self, menu: QMenu, text: str, slot, shortcut: str | None = None) -> QAction:
        act = QAction(text, self)
        if shortcut:
            act.setShortcut(QKeySequence(shortcut))
        act.triggered.connect(slot)
        menu.addAction(act)
        return act

    def _add_check_action(self, menu: QMenu, text: str, checked: bool, slot, shortcut: str | None = None) -> QAction:
        act = QAction(text, self)
        act.setCheckable(True)
        act.setChecked(checked)
        if shortcut:
            act.setShortcut(QKeySequence(shortcut))
        act.toggled.connect(slot)
        menu.addAction(act)
        return act

    def _add_radio_action(self, menu: QMenu, group: QActionGroup, text: str, checked: bool, slot) -> QAction:
        act = QAction(text, self)
        act.setCheckable(True)
        act.setChecked(checked)
        group.addAction(act)
        act.triggered.connect(slot)
        menu.addAction(act)
        return act

    # ------------------------------------------------------------------
    # System Tray
    # ------------------------------------------------------------------
    def _build_tray(self) -> None:
        if not QSystemTrayIcon.isSystemTrayAvailable():
            return
        self._tray_icon = QSystemTrayIcon(self.windowIcon(), self)
        self._tray_icon.setToolTip(f"{__app_name__} v{__version__}")
        tray_menu = QMenu(self)
        tray_menu.addAction("Show / Hide", self._toggle_window_visibility)
        tray_menu.addAction("Scan Now", self.trigger_scan)
        tray_menu.addAction("Lock Application", self.lock_application)
        tray_menu.addSeparator()
        tray_menu.addAction("Exit", self.force_exit)
        self._tray_icon.setContextMenu(tray_menu)
        self._tray_icon.activated.connect(self._on_tray_activated)
        if self.cfg.tray_icon:
            self._tray_icon.show()

    def _on_tray_activated(self, reason: QSystemTrayIcon.ActivationReason) -> None:
        if reason in (QSystemTrayIcon.ActivationReason.Trigger, QSystemTrayIcon.ActivationReason.DoubleClick):
            self._toggle_window_visibility()

    def _toggle_window_visibility(self) -> None:
        if self.isVisible():
            self.hide()
        else:
            self.showNormal()
            self.activateWindow()

    # ------------------------------------------------------------------
    # Context Menu (10 entries — within CERN Table 1 max 10)
    # ------------------------------------------------------------------
    def _show_context_menu(self, pos) -> None:
        menu = QMenu(self)
        is_full = self.cfg.display_mode == DisplayMode.FULL_DETAILS
        if is_full:
            menu.addAction("Connect Selected Access Point\tF2", self.connect_selected_ap)
            menu.addAction("Properties\tAlt+Enter", self.show_properties)
            menu.addSeparator()
        menu.addAction("Copy Selected Items\tCtrl+C", self.copy_selected_items)
        if is_full:
            menu.addAction("Copy MAC Addresses\tCtrl+M", self.copy_mac_addresses)
            menu.addAction("Edit MAC Description...\tCtrl+F8", self.open_mac_list)
        menu.addSeparator()
        menu.addAction("Save Selected Items...\tCtrl+S", self.save_selected_items)
        if is_full:
            menu.addAction("Export Selected to .pcap...\tCtrl+E", self.export_selected_pcap)
        menu.addSeparator()
        menu.addAction("Select All\tCtrl+A", self.table.selectAll)
        menu.exec(self.table.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------
    # Real-Time Scanning & Security Pipeline
    # ------------------------------------------------------------------
    def trigger_scan(self) -> None:
        if self._scan_in_flight:
            return
        self._scan_in_flight = True
        adapter = self.cfg.network_adapter if self.cfg.use_only_adapter else ""
        active = (self._scan_count % 2 == 0)
        self._requestScan.emit(adapter, self.cfg.demo_mode, active)

    def _on_scan_finished(self, recs: list[NetworkRecord], adapters: list[WirelessAdapter], error_msg: str) -> None:
        self._scan_in_flight = False
        self._scan_count += 1
        self.adapters = adapters
        self._last_error = error_msg

        had_new = False
        seen_keys = {r.bssid_key for r in recs}

        for r in recs:
            r.description = self.mac_descriptions.get(r.bssid_key, "")
            if r.bssid_key in self.all_networks:
                self.all_networks[r.bssid_key].update_from(r)
            else:
                self.all_networks[r.bssid_key] = r
                had_new = True

        for k, existing in self.all_networks.items():
            if k not in seen_keys:
                existing.connected = False

        all_list = list(self.all_networks.values())
        assign_mac_groups(all_list)
        self._last_audit = analyze_realtime_security(all_list, self.cfg.ssid_encoding)

        self._update_status_adapter_and_error()
        self._refresh_view(had_new=had_new)

    def _refresh_view(self, had_new: bool = False) -> None:
        selected_bssids = [r.bssid_key for r in self._selected_records()]
        primary_bssid = selected_bssids[0] if selected_bssids else ""

        all_list = list(self.all_networks.values())
        filtered = filter_records(
            all_list,
            self.cfg,
            quick_search=self.edt_quick_filter.text(),
        )

        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            if self.cfg.sort_on_every_update or not self.filtered_networks:
                filtered = sort_records(filtered, self.cfg.sort_specs, self.cfg)
            self.filtered_networks = filtered
            self.full_model.set_records(filtered, self._last_audit.bssid_risks)
            self._apply_column_widths_and_delegates()

            if selected_bssids:
                sel_model = self.table.selectionModel()
                for bkey in selected_bssids:
                    row = self.full_model.row_of_bssid(bkey)
                    if row >= 0:
                        sel_model.select(
                            self.full_model.index(row, 0),
                            QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
                        )
                if self.cfg.keep_selected_item_visible and primary_bssid:
                    row = self.full_model.row_of_bssid(primary_bssid)
                    if row >= 0:
                        self.table.scrollTo(self.full_model.index(row, 0))
            if had_new and self.cfg.auto_scroll_down and filtered:
                self.table.scrollToBottom()

            self.lbl_status_count.setText(f"{len(filtered)} / {len(all_list)} networks")
        else:
            srows = build_summary_rows(filtered, self.cfg.display_mode)
            srows = sort_summary_rows(srows, self.cfg.summary_sort_specs)
            self.summary_model.set_rows(srows)
            self.lbl_status_count.setText(f"{len(srows)} groups ({len(filtered)} networks)")

        # Update real-time Telemetry Strip & Security Alerts
        self.telemetry_bar.update_metrics(
            all_list,
            len(filtered),
            self._last_audit,
            self.cfg,
            paused=(self.cfg.update_rate == UpdateRate.PAUSED),
        )
        self._update_security_banner_and_status()
        self._on_selection_changed()

    def _update_security_banner_and_status(self) -> None:
        if self.cfg.realtime_security_alerts and self._last_audit.evil_twin_ssids:
            names = ", ".join(
                mask_ssid_display(s) if self.cfg.privacy_mask else s
                for s in self._last_audit.evil_twin_ssids[:3]
            )
            self.alert_banner.setText(
                f"Security Alert: Potential Evil Twin / Security Downgrade detected for SSID: {names} "
                "(broadcasting as both Encrypted and Open)."
            )
            self.alert_banner.setVisible(True)
        else:
            self.alert_banner.setVisible(False)

        shield_parts = ["DPAPI Encrypted" if self.cfg.encrypt_local_data else "Plaintext Config"]
        if self.cfg.privacy_mask:
            shield_parts.append("Privacy Mask")
        if self.cfg.app_lock_hash:
            shield_parts.append("App Lock")
        self.lbl_status_security.setText(" • ".join(shield_parts))

    def _update_status_adapter_and_error(self) -> None:
        if self._last_error:
            self.error_banner.setText(self._last_error)
            self.error_banner.setVisible(True)
            self.lbl_status_error.setText(f"⚠ {self._last_error[:80]}")
            self.lbl_status_error.setStyleSheet(f"color: {self.palette_theme.signal_weak}; font-weight: 600;")
        else:
            self.error_banner.setVisible(False)
            self.lbl_status_error.setText("")

        if self.adapters:
            ad = self.adapters[0]
            if self.cfg.use_only_adapter and self.cfg.network_adapter:
                for a in self.adapters:
                    if a.guid == self.cfg.network_adapter:
                        ad = a
                        break
            conn = ad.connection_name
            if conn and self.cfg.privacy_mask:
                conn = mask_ssid_display(conn)
            conn_str = f" ({conn})" if conn else ""
            prefix = "[DEMO] " if self.cfg.demo_mode else ""
            self.lbl_status_adapter.setText(f"{prefix}Adapter: {ad.description} — {ad.state}{conn_str}")
        else:
            self.lbl_status_adapter.setText("Adapter: None detected")

    # ------------------------------------------------------------------
    # Sorting
    # ------------------------------------------------------------------
    def _on_header_clicked(self, logical_index: int) -> None:
        shift_held = bool(QGuiApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier)
        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            cols = self.full_model.columns()
            if not (0 <= logical_index < len(cols)):
                return
            key = cols[logical_index].key
            self._update_sort_specs(self.cfg.sort_specs, key, shift_held)
            self.filtered_networks = sort_records(self.filtered_networks, self.cfg.sort_specs, self.cfg)
            self.full_model.set_records(self.filtered_networks, self._last_audit.bssid_risks)
        else:
            if not (0 <= logical_index < len(SUMMARY_COLUMNS)):
                return
            key = SUMMARY_COLUMNS[logical_index].key
            self._update_sort_specs(self.cfg.summary_sort_specs, key, shift_held)
            srows = sort_summary_rows(self.summary_model.rows(), self.cfg.summary_sort_specs)
            self.summary_model.set_rows(srows)

    def _sort_by_key_from_menu(self, key: str) -> None:
        shift_held = bool(QGuiApplication.keyboardModifiers() & Qt.KeyboardModifier.ShiftModifier)
        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            self._update_sort_specs(self.cfg.sort_specs, key, shift_held)
        else:
            self._update_sort_specs(self.cfg.summary_sort_specs, key, shift_held)
        self._refresh_view()

    @staticmethod
    def _update_sort_specs(specs: list[tuple[str, bool]], key: str, shift_held: bool) -> None:
        if not shift_held:
            if specs and specs[0][0] == key:
                specs[:] = [(key, not specs[0][1])]
            else:
                specs[:] = [(key, False)]
        else:
            for i, (k, desc) in enumerate(specs):
                if k == key:
                    specs[i] = (key, not desc)
                    return
            specs.append((key, False))

    def _on_column_resized(self, logical_index: int, _old_size: int, new_size: int) -> None:
        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            cols = self.full_model.columns()
            if 0 <= logical_index < len(cols) and new_size >= 30:
                self.cfg.column_widths[cols[logical_index].key] = new_size

    def _apply_column_widths_and_delegates(self) -> None:
        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            cols = self.full_model.columns()
            for idx, col in enumerate(cols):
                w = self.cfg.column_widths.get(col.key, col.width)
                if self.table.columnWidth(idx) != w:
                    self.table.setColumnWidth(idx, w)
                if col.key == "signal_quality":
                    self.table.setItemDelegateForColumn(idx, self.signal_delegate)
                else:
                    self.table.setItemDelegateForColumn(idx, None)
        else:
            for idx, col in enumerate(SUMMARY_COLUMNS):
                self.table.setColumnWidth(idx, col.width)
                self.table.setItemDelegateForColumn(idx, None)

    # ------------------------------------------------------------------
    # Selection & Lower Pane Update
    # ------------------------------------------------------------------
    def _selected_records(self) -> list[NetworkRecord]:
        if self.cfg.display_mode != DisplayMode.FULL_DETAILS:
            return []
        sel = self.table.selectionModel()
        if not sel:
            return []
        rows = sorted({idx.row() for idx in sel.selectedRows()})
        out: list[NetworkRecord] = []
        for r in rows:
            rec = self.full_model.record_at(r)
            if rec is not None:
                out.append(rec)
        return out

    def _on_selection_changed(self) -> None:
        sel = self.table.selectionModel()
        count = len(sel.selectedRows()) if sel else 0
        self.lbl_status_selected.setText(f"{count} selected")

        if self.cfg.display_mode == DisplayMode.FULL_DETAILS and self.cfg.show_lower_pane:
            recs = self._selected_records()
            if recs:
                rec = recs[0]
                ssid = rec.format_ssid(self.cfg.ssid_encoding) or "<Hidden Network>"
                mac = rec.format_mac(self.cfg.mac_address_format)
                if self.cfg.privacy_mask:
                    ssid = mask_ssid_display(ssid)
                    mac = mask_mac_display(mac)
                self.ie_pane.set_network(rec, ssid, mac)
            else:
                self.ie_pane.set_network(None)

    # ------------------------------------------------------------------
    # Security Actions (App Lock, Privacy Mask, Clipboard Auto-Clear)
    # ------------------------------------------------------------------
    def open_security_audit(self) -> None:
        dlg = SecurityAuditDialog(self.cfg, self.audit_log, self)
        dlg.exec()

    def open_security_settings(self) -> None:
        dlg = SecuritySettingsDialog(self.cfg, self)
        if dlg.exec():
            dlg.apply_to_config(self.cfg)
            self.audit_log.log(
                "Security",
                "SettingsUpdated",
                f"DPAPI={self.cfg.encrypt_local_data}, Mask={self.cfg.privacy_mask}, Lock={bool(self.cfg.app_lock_hash)}",
            )
            self.act_privacy_mask.setChecked(self.cfg.privacy_mask)
            self.act_dpapi.setChecked(self.cfg.encrypt_local_data)
            self.act_auto_clip.setChecked(self.cfg.auto_clear_clipboard)
            self.act_sec_alerts.setChecked(self.cfg.realtime_security_alerts)
            save_config(self.cfg, self.cfg_path)
            save_mac_descriptions(self.mac_descriptions, encrypt=self.cfg.encrypt_local_data)
            self._refresh_view()

    def lock_application(self) -> None:
        if not self.cfg.app_lock_hash:
            reply = QMessageBox.question(
                self,
                "App Lock Not Configured",
                "No App Lock passphrase is set yet. Would you like to configure one now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self.open_security_settings()
            return
        self.hide()
        dlg = AppLockDialog(self.cfg.app_lock_hash)
        if dlg.exec():
            self.show()
            self.activateWindow()
        else:
            self.force_exit()

    def _toggle_privacy_mask(self, checked: bool) -> None:
        self.cfg.privacy_mask = checked
        self._update_status_adapter_and_error()
        self._refresh_view()

    def _toggle_dpapi(self, checked: bool) -> None:
        self.cfg.encrypt_local_data = checked
        save_config(self.cfg, self.cfg_path)
        save_mac_descriptions(self.mac_descriptions, encrypt=checked)
        self._update_security_banner_and_status()

    def _toggle_auto_clip(self, checked: bool) -> None:
        self.cfg.auto_clear_clipboard = checked

    def _toggle_sec_alerts(self, checked: bool) -> None:
        self.cfg.realtime_security_alerts = checked
        self._update_security_banner_and_status()

    def _schedule_clipboard_clear(self) -> None:
        if self.cfg.auto_clear_clipboard:
            self._clip_clear_timer.start(30_000)

    def _clear_clipboard_now(self) -> None:
        QApplication.clipboard().clear()
        self.status_bar.showMessage("Clipboard automatically cleared for security.", 3000)

    # ------------------------------------------------------------------
    # Actions: Connect, Hardened Shortcut, Export, PCAP, Copy, Clear, Dialogs
    # ------------------------------------------------------------------
    def connect_selected_ap(self) -> None:
        recs = self._selected_records()
        if not recs:
            QMessageBox.information(self, "Connect Access Point", "Select a wireless network first.")
            return
        rec = recs[0]
        ssid = rec.format_ssid(self.cfg.ssid_encoding)
        mac = rec.format_mac(MacFormat.DASH)
        if not ssid:
            QMessageBox.warning(self, "Connect Access Point", "Cannot connect to a hidden SSID without a profile name.")
            return
        reply = QMessageBox.question(
            self,
            "Connect Selected Access Point",
            f"Connect to '{ssid}' ({mac})?\n\n"
            "Windows will use the existing saved Wi-Fi profile for this network and target this exact BSSID.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = self.scanner.connect_ap(
            ssid=ssid,
            bssid_str=mac,
            adapter_filter=self.cfg.network_adapter if self.cfg.use_only_adapter else "",
        )
        if ok:
            self.audit_log.log("Privileged", "ConnectAP", f"SSID={ssid} BSSID={mac}")
            QMessageBox.information(self, "Connect Access Point", msg)
            QTimer.singleShot(1500, self.trigger_scan)
        else:
            QMessageBox.warning(self, "Connect Access Point", msg)

    def create_ap_shortcut(self, by_bssid: bool = True) -> None:
        """Create a desktop shortcut safely using PowerShell -EncodedCommand (zero injection risk)."""
        recs = self._selected_records()
        if not recs:
            QMessageBox.information(self, "Create Desktop Shortcut", "Select a wireless network first.")
            return
        rec = recs[0]
        ssid = rec.format_ssid(self.cfg.ssid_encoding)
        mac = rec.format_mac(MacFormat.DASH)
        if not ssid:
            QMessageBox.warning(self, "Create Desktop Shortcut", "Selected network has an empty SSID.")
            return

        desktop = Path.home() / "Desktop"
        safe_name = sanitize_filename(ssid)
        lnk_name = f"Connect {safe_name} ({mac}).lnk" if by_bssid else f"Connect {safe_name}.lnk"
        lnk_path = str(desktop / lnk_name)

        if getattr(sys, "frozen", False):
            target_exe = sys.executable
            work_dir = str(Path(sys.executable).parent)
            arg_str = f'/ConnectAP "{ssid}" "{mac}"' if by_bssid else f'/ConnectAP "{ssid}"'
        else:
            main_py = Path(__file__).resolve().parent.parent / "main.py"
            target_exe = sys.executable
            work_dir = str(main_py.parent)
            arg_str = f'"{main_py}" /ConnectAP "{ssid}" "{mac}"' if by_bssid else f'"{main_py}" /ConnectAP "{ssid}"'

        # Safely escape single quotes for PowerShell single-quoted literal strings
        def _ps_lit(s: str) -> str:
            return "'" + s.replace("'", "''") + "'"

        script = (
            "$ws = New-Object -ComObject WScript.Shell; "
            f"$s = $ws.CreateShortcut({_ps_lit(lnk_path)}); "
            f"$s.TargetPath = {_ps_lit(target_exe)}; "
            f"$s.Arguments = {_ps_lit(arg_str)}; "
            f"$s.WorkingDirectory = {_ps_lit(work_dir)}; "
            "$s.Save()"
        )
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            QMessageBox.information(self, "Shortcut Created", f"Desktop shortcut created:\n{lnk_path}")
        else:
            QMessageBox.warning(self, "Shortcut Failed", res.stderr or "Unable to create desktop shortcut.")

    def _extract_table_data(self, selected_only: bool) -> tuple[list[str], list[list[str]]]:
        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            cols = self.full_model.columns()
            headers = [c.title for c in cols]
            recs = self._selected_records() if selected_only else self.filtered_networks
            rows: list[list[str]] = []
            for r in recs:
                row_vals: list[str] = []
                for c in cols:
                    v = get_record_value(
                        r, c.key, self.cfg.mac_address_format, self.cfg.ssid_encoding, self.cfg.show_time_in_gmt
                    )[0]
                    if self.cfg.privacy_mask:
                        if c.key == "mac_address":
                            v = mask_mac_display(v)
                        elif c.key == "ssid":
                            v = mask_ssid_display(v)
                    row_vals.append(v)
                rows.append(row_vals)
            return headers, rows
        else:
            headers = [c.title for c in SUMMARY_COLUMNS]
            all_srows = self.summary_model.rows()
            if selected_only and self.table.selectionModel():
                idxs = sorted({i.row() for i in self.table.selectionModel().selectedRows()})
                target = [all_srows[i] for i in idxs if 0 <= i < len(all_srows)]
            else:
                target = all_srows
            rows = [
                [
                    sr.group_name,
                    str(sr.networks_count),
                    f"{sr.percent:.1f}%",
                    f"{sr.avg_signal_quality:.1f}%",
                    f"{sr.min_signal_quality}%",
                    f"{sr.max_signal_quality}%",
                ]
                for sr in target
            ]
            return headers, rows

    def save_selected_items(self) -> None:
        self._save_items(selected_only=True)

    def save_all_items(self) -> None:
        self._save_items(selected_only=False)

    def _save_items(self, selected_only: bool) -> None:
        headers, rows = self._extract_table_data(selected_only)
        if not rows:
            QMessageBox.information(self, "Save Items", "There are no items to save.")
            return
        filters = (
            "Comma-Delimited CSV (*.csv);;"
            "Tab-Delimited Text (*.txt);;"
            "Regular Text File (*.txt);;"
            "Tabular Text File (*.txt);;"
            "HTML File - Horizontal (*.html);;"
            "HTML File - Vertical (*.html);;"
            "JSON File (*.json);;"
            "XML File (*.xml)"
        )
        path, chosen = QFileDialog.getSaveFileName(self, "Save Wireless Networks", "airscope_networks.csv", filters)
        if not path:
            return
        fmt_map = {
            "Comma-Delimited CSV (*.csv)": "csv",
            "Tab-Delimited Text (*.txt)": "tab",
            "Regular Text File (*.txt)": "txt",
            "Tabular Text File (*.txt)": "tabular",
            "HTML File - Horizontal (*.html)": "html",
            "HTML File - Vertical (*.html)": "verhtml",
            "JSON File (*.json)": "json",
            "XML File (*.xml)": "xml",
        }
        fmt = fmt_map.get(chosen, "csv")
        try:
            write_export(fmt, headers, rows, path)
            self.status_bar.showMessage(f"Saved {len(rows)} items to {path}", 4000)
        except OSError as exc:
            QMessageBox.critical(self, "Save Error", str(exc))

    def export_selected_pcap(self) -> None:
        recs = self._selected_records()
        if not recs:
            QMessageBox.information(self, "Export to .pcap", "Select one or more access points in Full Details Mode.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Selected Items to .pcap (Wireshark)", "airscope_beacons.pcap", "Wireshark Capture (*.pcap)"
        )
        if not path:
            return
        try:
            count = export_to_pcap(recs, path)
            self.audit_log.log("Export", "ExportPCAP", f"{count} frames -> {Path(path).name}")
            self.status_bar.showMessage(f"Exported {count} Beacon frame(s) to {path}", 5000)
        except OSError as exc:
            QMessageBox.critical(self, "PCAP Export Error", str(exc))

    def copy_selected_items(self) -> None:
        headers, rows = self._extract_table_data(selected_only=True)
        if not rows:
            return
        lines = ["\t".join(headers)] + ["\t".join(r) for r in rows]
        QApplication.clipboard().setText("\n".join(lines))
        self._schedule_clipboard_clear()
        self.status_bar.showMessage(f"Copied {len(rows)} row(s) to clipboard", 3000)

    def copy_mac_addresses(self) -> None:
        recs = self._selected_records()
        if not recs:
            return
        macs = []
        for r in recs:
            m = r.format_mac(self.cfg.mac_address_format)
            macs.append(mask_mac_display(m) if self.cfg.privacy_mask else m)
        QApplication.clipboard().setText("\n".join(macs))
        self._schedule_clipboard_clear()
        self.status_bar.showMessage(f"Copied {len(macs)} MAC address(es) to clipboard", 3000)

    def clear_networks_list(self) -> None:
        if not self.all_networks:
            return
        reply = QMessageBox.question(
            self,
            "Clear Networks List",
            "Clear all currently accumulated wireless networks from the list?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.all_networks.clear()
        self.filtered_networks.clear()
        self._last_audit = SecurityAuditResult(0, 0, 0, (), {})
        self.ie_pane.set_network(None)
        self._refresh_view()

    def show_properties(self) -> None:
        recs = self._selected_records()
        if not recs:
            return
        dlg = PropertiesDialog(recs[0], self.cfg, self)
        dlg.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dlg.show()

    def open_advanced_options(self) -> None:
        dlg = AdvancedOptionsDialog(self.cfg, self.adapters, self)
        if dlg.exec():
            dlg.apply_to_config(self.cfg)
            self._refresh_view()
            self.trigger_scan()

    def open_choose_columns(self) -> None:
        dlg = ChooseColumnsDialog(self.cfg, self)
        if dlg.exec():
            self.cfg.visible_columns = dlg.selected_columns()
            self.full_model.refresh_schema()
            self._apply_column_widths_and_delegates()
            self._refresh_view()

    def open_mac_list(self) -> None:
        recs = self._selected_records()
        prefill = recs[0].format_mac(MacFormat.DASH) if recs else ""
        dlg = MacListDialog(self.mac_descriptions, prefill_mac=prefill, parent=self)
        if dlg.exec():
            self.mac_descriptions = dlg.get_mapping()
            save_mac_descriptions(self.mac_descriptions, encrypt=self.cfg.encrypt_local_data)
            for rec in self.all_networks.values():
                rec.description = self.mac_descriptions.get(rec.bssid_key, "")
            self._refresh_view()

    def open_find_dialog(self) -> None:
        if self._find_dialog is None:
            self._find_dialog = FindDialog(self)
            self._find_dialog.findRequested.connect(self._find_in_table)
        self._find_dialog.show()
        self._find_dialog.raise_()
        self._find_dialog.edt_query.setFocus()

    def _find_in_table(self, query: str, backward: bool) -> None:
        q = query.strip().lower()
        if not q:
            return
        model = self.table.model()
        rows = model.rowCount()
        cols = model.columnCount()
        if rows == 0:
            return
        cur = self.table.currentIndex().row()
        start = cur if cur >= 0 else (rows if backward else -1)
        step = -1 if backward else 1
        for offset in range(1, rows + 1):
            r = (start + offset * step) % rows
            for c in range(cols):
                val = str(model.data(model.index(r, c), Qt.ItemDataRole.DisplayRole) or "").lower()
                if q in val:
                    self.table.selectRow(r)
                    self.table.scrollTo(model.index(r, 0))
                    return
        self.status_bar.showMessage(f"'{query}' not found.", 3000)

    def choose_font(self) -> None:
        current = QFont(self.cfg.font_family, self.cfg.font_size)
        ok, font = QFontDialog.getFont(current, self, "Select Application Font")
        if ok:
            self.cfg.font_family = font.family()
            self.cfg.font_size = max(7, min(16, font.pointSize()))
            self._apply_theme()
            self.full_model.refresh_schema()
            self._refresh_view()

    def do_restart_wlan(self) -> None:
        reply = QMessageBox.question(
            self,
            "Restart Windows Wireless Service",
            "Restart the Windows WLAN AutoConfig service (WlanSvc)?\n"
            "Your Wi-Fi connection will briefly disconnect. Administrator privileges are required.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        ok, msg = restart_wlan_service()
        self.audit_log.log("Privileged", "RestartWlanSvc", "Success" if ok else "Failed")
        if ok:
            QMessageBox.information(self, "WlanSvc Restarted", msg)
            QTimer.singleShot(2000, self.trigger_scan)
        else:
            QMessageBox.warning(self, "Restart Failed", msg)

    def open_location_settings(self) -> None:
        try:
            os.startfile("ms-settings:privacy-location")
        except OSError:
            pass

    # ------------------------------------------------------------------
    # Display Mode, Theme & View Option Toggles
    # ------------------------------------------------------------------
    def _apply_display_mode(self, mode: DisplayMode, initial: bool = False) -> None:
        self.cfg.display_mode = mode
        if mode in self._mode_actions:
            self._mode_actions[mode].setChecked(True)
        if hasattr(self, "cmb_mode"):
            idx = DISPLAY_MODE_ORDER.index(mode)
            if self.cmb_mode.currentIndex() != idx:
                self.cmb_mode.blockSignals(True)
                self.cmb_mode.setCurrentIndex(idx)
                self.cmb_mode.blockSignals(False)

        if mode == DisplayMode.FULL_DETAILS:
            self.table.setModel(self.full_model)
            self.ie_pane.setVisible(self.cfg.show_lower_pane)
        else:
            self.table.setModel(self.summary_model)
            self.ie_pane.setVisible(False)

        self._connect_table_selection()
        self._populate_sort_menu(self.m_sort_by)
        self._apply_column_widths_and_delegates()
        self._update_window_title()
        if not initial:
            self._refresh_view()

    def _on_mode_combo_changed(self, idx: int) -> None:
        if 0 <= idx < len(DISPLAY_MODE_ORDER):
            self._apply_display_mode(DISPLAY_MODE_ORDER[idx])

    def _cycle_display_mode(self, delta: int) -> None:
        idx = DISPLAY_MODE_ORDER.index(self.cfg.display_mode)
        next_mode = DISPLAY_MODE_ORDER[(idx + delta) % len(DISPLAY_MODE_ORDER)]
        self._apply_display_mode(next_mode)

    def _update_window_title(self) -> None:
        mode_title = DISPLAY_MODE_NAMES.get(self.cfg.display_mode, "Full Details Mode")
        demo_tag = " [DEMO]" if self.cfg.demo_mode else ""
        self.setWindowTitle(f"{__app_name__} v{__version__} — {mode_title}{demo_tag}")

    def _cycle_theme(self) -> None:
        if not self.cfg.dark_mode and not self.cfg.black_background:
            self._set_theme(True, False)
            self.act_theme_dark.setChecked(True)
        elif self.cfg.dark_mode and not self.cfg.black_background:
            self._set_theme(False, True)
            self.act_black_bg.setChecked(True)
        else:
            self._set_theme(False, False)
            self.act_theme_light.setChecked(True)

    def _set_theme(self, dark_mode: bool, black_bg: bool) -> None:
        self.cfg.dark_mode = dark_mode
        self.cfg.black_background = black_bg
        self._apply_theme()

    def _apply_theme(self) -> None:
        self.palette_theme = get_palette(self.cfg.black_background, self.cfg.dark_mode)
        qss = build_stylesheet(self.palette_theme, self.cfg.font_family, self.cfg.font_size)
        QApplication.instance().setStyleSheet(qss)
        self.full_model.set_palette(self.palette_theme)
        self.summary_model.set_palette(self.palette_theme)
        self.signal_delegate.set_palette(self.palette_theme)
        self.telemetry_bar.set_palette(self.palette_theme)
        self._refresh_toolbar_icons()
        self.setWindowIcon(create_app_icon(self.palette_theme.accent))
        if self._tray_icon:
            self._tray_icon.setIcon(self.windowIcon())

    def _apply_update_rate(self) -> None:
        ms = UPDATE_RATE_MS.get(self.cfg.update_rate, 1000)
        if ms <= 0:
            self._timer.stop()
            self.lbl_status_rate.setText("Update: Paused")
            self.btn_pause.setChecked(True)
            self.btn_pause.setText("Resume")
        else:
            self._timer.start(ms)
            self.lbl_status_rate.setText(f"Live: {ms / 1000:.1f}s")
            self.btn_pause.setChecked(False)
            self.btn_pause.setText("Pause")
        self._refresh_toolbar_icons()

    def _set_update_rate(self, rate: UpdateRate) -> None:
        self.cfg.update_rate = rate
        if rate in self._rate_actions:
            self._rate_actions[rate].setChecked(True)
        self._apply_update_rate()

    def _toggle_pause(self, checked: bool) -> None:
        self._set_update_rate(UpdateRate.PAUSED if checked else UpdateRate.HIGH)

    def _toggle_telemetry_bar(self, checked: bool) -> None:
        self.cfg.show_telemetry_bar = checked
        self.telemetry_bar.setVisible(checked)

    def _toggle_lower_pane(self, checked: bool) -> None:
        self.cfg.show_lower_pane = checked
        if self.cfg.display_mode == DisplayMode.FULL_DETAILS:
            self.ie_pane.setVisible(checked)
            self._on_selection_changed()

    def _toggle_grid_lines(self, checked: bool) -> None:
        self.cfg.show_grid_lines = checked
        self.table.setShowGrid(checked)

    def _toggle_odd_even(self, checked: bool) -> None:
        self.cfg.mark_odd_even_rows = checked
        self._refresh_view()

    def _toggle_mark_connected(self, checked: bool) -> None:
        self.cfg.mark_connected_ap = checked
        self._refresh_view()

    def _toggle_mark_mac_groups(self, checked: bool) -> None:
        self.cfg.mark_mac_groups = checked
        self._refresh_view()

    def _toggle_align_right(self, checked: bool) -> None:
        self.cfg.align_numbers_to_right = checked
        self._refresh_view()

    def _toggle_info_tip(self, checked: bool) -> None:
        self.cfg.show_info_tip = checked

    def _toggle_gmt(self, checked: bool) -> None:
        self.cfg.show_time_in_gmt = checked
        self._refresh_view()

    def _toggle_auto_scroll(self, checked: bool) -> None:
        self.cfg.auto_scroll_down = checked

    def _toggle_keep_visible(self, checked: bool) -> None:
        self.cfg.keep_selected_item_visible = checked

    def _toggle_sort_every(self, checked: bool) -> None:
        self.cfg.sort_on_every_update = checked

    def _toggle_fullscreen(self, checked: bool) -> None:
        if checked:
            self.showFullScreen()
        else:
            self.showNormal()

    def _set_mac_format(self, fmt: MacFormat) -> None:
        self.cfg.mac_address_format = fmt
        self._refresh_view()

    def _set_ssid_encoding(self, enc: SsidEncoding) -> None:
        self.cfg.ssid_encoding = enc
        self._refresh_view()

    def _toggle_tray_icon(self, checked: bool) -> None:
        self.cfg.tray_icon = checked
        if self._tray_icon:
            if checked:
                self._tray_icon.show()
            else:
                self._tray_icon.hide()

    def _toggle_start_hidden(self, checked: bool) -> None:
        self.cfg.start_as_hidden = checked

    def _toggle_demo_mode(self, checked: bool) -> None:
        self.cfg.demo_mode = checked
        self.all_networks.clear()
        self._update_window_title()
        self.trigger_scan()

    # ------------------------------------------------------------------
    # Window State Persistence & Clean Shutdown
    # ------------------------------------------------------------------
    def _restore_geometry(self) -> None:
        if self.cfg.window_geometry:
            try:
                self.restoreGeometry(QByteArray.fromHex(self.cfg.window_geometry.encode("ascii")))
            except Exception:
                pass

    def _save_state(self) -> None:
        self.cfg.window_geometry = bytes(self.saveGeometry().toHex()).decode("ascii")
        sizes = self.splitter.sizes()
        if len(sizes) == 2 and sum(sizes) > 0:
            self.cfg.splitter_ratio = sizes[0] / sum(sizes)
        save_config(self.cfg, self.cfg_path)

    def force_exit(self) -> None:
        self._force_quitting = True
        self.close()

    def closeEvent(self, event) -> None:
        if self.cfg.tray_icon and self._tray_icon and self._tray_icon.isVisible() and not getattr(self, "_force_quitting", False):
            self.hide()
            event.ignore()
            return
        self._timer.stop()
        self._clip_clear_timer.stop()
        self._save_state()
        if self._tray_icon:
            self._tray_icon.hide()
        self._scan_thread.quit()
        self._scan_thread.wait(2000)
        event.accept()
