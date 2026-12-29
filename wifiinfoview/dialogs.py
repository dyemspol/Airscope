"""Modal and modeless dialogs strictly adhering to CERN GUI Guidelines (Table 1 widget limits)."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from . import __app_name__, __version__
from .config import normalize_mac_key
from .models import (
    FULL_COLUMNS,
    AppConfig,
    NetworkRecord,
    WirelessAdapter,
    get_record_value,
)


class AdvancedOptionsDialog(QDialog):
    """F9 Advanced Options dialog: Adapter selection + all WifiInfoView v3.00 filters."""

    def __init__(
        self,
        cfg: AppConfig,
        adapters: list[WirelessAdapter],
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Advanced Options")
        self.setMinimumWidth(520)
        self._cfg = cfg
        self._adapters = adapters

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Group 1: Wireless Adapter
        adapter_box = QGroupBox("Wireless Network Adapter")
        adapter_lay = QVBoxLayout(adapter_box)
        self.chk_only_adapter = QCheckBox("Use only the following wireless network adapter:")
        self.chk_only_adapter.setChecked(cfg.use_only_adapter)
        self.cmb_adapter = QComboBox()
        for ad in adapters:
            label = ad.description
            if ad.connection_name:
                label += f"  [{ad.connection_name}]"
            label += f"  ({ad.state})"
            self.cmb_adapter.addItem(label, ad.guid)
        if cfg.network_adapter:
            for i in range(self.cmb_adapter.count()):
                if self.cmb_adapter.itemData(i) == cfg.network_adapter:
                    self.cmb_adapter.setCurrentIndex(i)
                    break
        self.cmb_adapter.setEnabled(cfg.use_only_adapter)
        self.chk_only_adapter.toggled.connect(self.cmb_adapter.setEnabled)
        adapter_lay.addWidget(self.chk_only_adapter)
        adapter_lay.addWidget(self.cmb_adapter)
        layout.addWidget(adapter_box)

        # Group 2: Detection & Signal Filters
        filter_box = QGroupBox("Network Filters")
        grid = QGridLayout(filter_box)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)

        # Detect time
        self.chk_detect_time = QCheckBox("Show only networks detected in the last (seconds):")
        self.chk_detect_time.setChecked(cfg.use_show_only_detect_time)
        self.spn_detect_time = QSpinBox()
        self.spn_detect_time.setRange(1, 86400)
        self.spn_detect_time.setValue(cfg.show_only_detect_time)
        self.spn_detect_time.setEnabled(cfg.use_show_only_detect_time)
        self.chk_detect_time.toggled.connect(self.spn_detect_time.setEnabled)
        grid.addWidget(self.chk_detect_time, 0, 0)
        grid.addWidget(self.spn_detect_time, 0, 1)

        # Detection count
        self.chk_detect_higher = QCheckBox("Show only networks with detection count higher than:")
        self.chk_detect_higher.setChecked(cfg.use_show_only_detect_higher)
        self.spn_detect_higher = QSpinBox()
        self.spn_detect_higher.setRange(0, 100000)
        self.spn_detect_higher.setValue(cfg.show_only_detect_higher)
        self.spn_detect_higher.setEnabled(cfg.use_show_only_detect_higher)
        self.chk_detect_higher.toggled.connect(self.spn_detect_higher.setEnabled)
        grid.addWidget(self.chk_detect_higher, 1, 0)
        grid.addWidget(self.spn_detect_higher, 1, 1)

        # Signal quality range
        self.chk_sig_range = QCheckBox("Show only networks with signal quality between:")
        self.chk_sig_range.setChecked(cfg.use_signal_quality_range)
        sig_row = QHBoxLayout()
        self.spn_sig_from = QSpinBox()
        self.spn_sig_from.setRange(0, 100)
        self.spn_sig_from.setSuffix("%")
        self.spn_sig_from.setValue(cfg.signal_quality_from)
        self.spn_sig_to = QSpinBox()
        self.spn_sig_to.setRange(0, 100)
        self.spn_sig_to.setSuffix("%")
        self.spn_sig_to.setValue(cfg.signal_quality_to)
        sig_row.addWidget(self.spn_sig_from)
        sig_row.addWidget(QLabel("and"))
        sig_row.addWidget(self.spn_sig_to)
        self.spn_sig_from.setEnabled(cfg.use_signal_quality_range)
        self.spn_sig_to.setEnabled(cfg.use_signal_quality_range)
        self.chk_sig_range.toggled.connect(self.spn_sig_from.setEnabled)
        self.chk_sig_range.toggled.connect(self.spn_sig_to.setEnabled)
        grid.addWidget(self.chk_sig_range, 2, 0)
        grid.addLayout(sig_row, 2, 1)

        # Channels
        self.chk_channels = QCheckBox("Show only networks in channels (e.g. 1,6,11,36-48):")
        self.chk_channels.setChecked(cfg.use_show_only_channels)
        self.edt_channels = QLineEdit(cfg.show_only_channels)
        self.edt_channels.setPlaceholderText("1, 6, 11, 36-64")
        self.edt_channels.setEnabled(cfg.use_show_only_channels)
        self.chk_channels.toggled.connect(self.edt_channels.setEnabled)
        grid.addWidget(self.chk_channels, 3, 0)
        grid.addWidget(self.edt_channels, 3, 1)

        # BSSIDs (wildcards supported)
        self.chk_bssids = QCheckBox("Show only specified BSSIDs (wildcards * ?):")
        self.chk_bssids.setChecked(cfg.use_show_only_bssids)
        self.edt_bssids = QLineEdit(cfg.show_only_bssids)
        self.edt_bssids.setPlaceholderText("00-11-22*, AA-BB-CC-DD-EE-FF")
        self.edt_bssids.setEnabled(cfg.use_show_only_bssids)
        self.chk_bssids.toggled.connect(self.edt_bssids.setEnabled)
        grid.addWidget(self.chk_bssids, 4, 0)
        grid.addWidget(self.edt_bssids, 4, 1)

        # SSIDs (wildcards supported)
        self.chk_ssids = QCheckBox("Show only specified SSIDs (wildcards * ?):")
        self.chk_ssids.setChecked(cfg.use_show_only_ssids)
        self.edt_ssids = QLineEdit(cfg.show_only_ssids)
        self.edt_ssids.setPlaceholderText("MyNet??, Office*")
        self.edt_ssids.setEnabled(cfg.use_show_only_ssids)
        self.chk_ssids.toggled.connect(self.edt_ssids.setEnabled)
        grid.addWidget(self.chk_ssids, 5, 0)
        grid.addWidget(self.edt_ssids, 5, 1)

        layout.addWidget(filter_box)

        # Buttons (max 6 per dialog per CERN Table 1)
        btn_row = QHBoxLayout()
        btn_reset = QPushButton("Reset Filters")
        btn_reset.clicked.connect(self._reset_filters)
        btn_row.addWidget(btn_reset)
        btn_row.addStretch(1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        btn_row.addWidget(buttons)
        layout.addLayout(btn_row)

    def _reset_filters(self) -> None:
        self.chk_only_adapter.setChecked(False)
        self.chk_detect_time.setChecked(False)
        self.chk_detect_higher.setChecked(False)
        self.chk_sig_range.setChecked(False)
        self.chk_channels.setChecked(False)
        self.chk_bssids.setChecked(False)
        self.chk_ssids.setChecked(False)

    def apply_to_config(self, cfg: AppConfig) -> None:
        cfg.use_only_adapter = self.chk_only_adapter.isChecked()
        cfg.network_adapter = self.cmb_adapter.currentData() or ""
        cfg.use_show_only_detect_time = self.chk_detect_time.isChecked()
        cfg.show_only_detect_time = self.spn_detect_time.value()
        cfg.use_show_only_detect_higher = self.chk_detect_higher.isChecked()
        cfg.show_only_detect_higher = self.spn_detect_higher.value()
        cfg.use_signal_quality_range = self.chk_sig_range.isChecked()
        cfg.signal_quality_from = min(self.spn_sig_from.value(), self.spn_sig_to.value())
        cfg.signal_quality_to = max(self.spn_sig_from.value(), self.spn_sig_to.value())
        cfg.use_show_only_channels = self.chk_channels.isChecked()
        cfg.show_only_channels = self.edt_channels.text().strip()
        cfg.use_show_only_bssids = self.chk_bssids.isChecked()
        cfg.show_only_bssids = self.edt_bssids.text().strip()
        cfg.use_show_only_ssids = self.chk_ssids.isChecked()
        cfg.show_only_ssids = self.edt_ssids.text().strip()


class ChooseColumnsDialog(QDialog):
    """Choose Columns dialog with Select All, Deselect All, Move Up/Down, and Default."""

    def __init__(self, cfg: AppConfig, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Column Settings")
        self.resize(440, 500)
        self._cfg = cfg

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Check the columns to display and arrange their order:"))

        body = QHBoxLayout()
        self.list_widget = QListWidget()

        # Preserve current visible order first, then hidden columns
        by_key = {c.key: c for c in FULL_COLUMNS}
        ordered_keys = [k for k in cfg.visible_columns if k in by_key]
        for c in FULL_COLUMNS:
            if c.key not in ordered_keys:
                ordered_keys.append(c.key)

        vis_set = set(cfg.visible_columns)
        for k in ordered_keys:
            c = by_key[k]
            item = QListWidgetItem(c.title)
            item.setData(Qt.ItemDataRole.UserRole, c.key)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if k in vis_set else Qt.CheckState.Unchecked)
            self.list_widget.addItem(item)

        body.addWidget(self.list_widget, 1)

        side = QVBoxLayout()
        btn_up = QPushButton("Move Up")
        btn_down = QPushButton("Move Down")
        btn_all = QPushButton("Select All")
        btn_none = QPushButton("Deselect All")
        btn_default = QPushButton("Default")

        btn_up.clicked.connect(lambda: self._move(-1))
        btn_down.clicked.connect(lambda: self._move(1))
        btn_all.clicked.connect(lambda: self._set_all(True))
        btn_none.clicked.connect(lambda: self._set_all(False))
        btn_default.clicked.connect(self._reset_default)

        for b in (btn_up, btn_down, btn_all, btn_none, btn_default):
            side.addWidget(b)
        side.addStretch(1)
        body.addLayout(side)
        layout.addLayout(body, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _move(self, delta: int) -> None:
        row = self.list_widget.currentRow()
        new_row = row + delta
        if row < 0 or not (0 <= new_row < self.list_widget.count()):
            return
        item = self.list_widget.takeItem(row)
        self.list_widget.insertItem(new_row, item)
        self.list_widget.setCurrentRow(new_row)

    def _set_all(self, checked: bool) -> None:
        state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
        for i in range(self.list_widget.count()):
            self.list_widget.item(i).setCheckState(state)

    def _reset_default(self) -> None:
        self.list_widget.clear()
        for c in FULL_COLUMNS:
            item = QListWidgetItem(c.title)
            item.setData(Qt.ItemDataRole.UserRole, c.key)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if c.visible else Qt.CheckState.Unchecked)
            self.list_widget.addItem(item)

    def selected_columns(self) -> list[str]:
        cols: list[str] = []
        for i in range(self.list_widget.count()):
            item = self.list_widget.item(i)
            if item.checkState() == Qt.CheckState.Checked:
                cols.append(item.data(Qt.ItemDataRole.UserRole))
        return cols or ["ssid", "mac_address", "signal_quality"]


class PropertiesDialog(QDialog):
    """Resizable, tabbed Properties window (WifiInfoView v2.67 multi-page design)."""

    def __init__(self, rec: NetworkRecord, cfg: AppConfig, parent=None) -> None:
        super().__init__(parent)
        ssid = rec.format_ssid(cfg.ssid_encoding) or "<Hidden Network>"
        self.setWindowTitle(f"Properties — {ssid}")
        self.resize(520, 480)

        layout = QVBoxLayout(self)
        tabs = QTabWidget()

        pages = [
            ("General & Signal", [
                "ssid", "mac_address", "ap_brand", "connected", "company", "description", "mac_group",
                "rssi", "signal_quality", "avg_signal_quality", "min_signal_quality", "max_signal_quality",
            ]),
            ("Radio & Channel", [
                "phy_type", "frequency", "channel", "channel_width", "channels_range",
                "max_speed", "bss_type", "standards", "country_code",
            ]),
            ("Security & Router", [
                "security", "cipher", "wps_support", "router_model", "router_name",
                "stations_count", "channel_utilization",
            ]),
            ("Detection & Elements", [
                "first_detection", "last_detection", "detection_count", "start_time",
                "info_size", "elements_count",
            ]),
        ]

        by_key = {c.key: c for c in FULL_COLUMNS}
        for title, keys in pages:
            page = QWidget()
            form = QFormLayout(page)
            form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
            form.setSpacing(8)
            for k in keys:
                c = by_key[k]
                val, _ = get_record_value(rec, k, cfg.mac_address_format, cfg.ssid_encoding, cfg.show_time_in_gmt)
                edt = QLineEdit(val)
                edt.setReadOnly(True)
                form.addRow(f"{c.title}:", edt)
            tabs.addTab(page, title)

        layout.addWidget(tabs)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.close)
        layout.addWidget(buttons)


class MacListDialog(QDialog):
    """Ctrl+F8 MAC Addresses List editor (saves to WifiInfoView_MAC_List.txt)."""

    def __init__(self, mapping: dict[str, str], prefill_mac: str = "", parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("MAC Addresses List (AirScope_MAC_List.txt)")
        self.resize(540, 420)

        layout = QVBoxLayout(self)
        layout.addWidget(
            QLabel("Assign custom descriptions to MAC addresses (displayed in the Description column):")
        )

        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["MAC Address", "Description"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 170)
        for mk, desc in sorted(mapping.items()):
            dashed = "-".join(mk[i : i + 2] for i in range(0, 12, 2)) if len(mk) == 12 else mk
            self._append_row(dashed, desc)
        layout.addWidget(self.table, 1)

        add_row = QHBoxLayout()
        self.edt_mac = QLineEdit(prefill_mac)
        self.edt_mac.setPlaceholderText("XX-XX-XX-XX-XX-XX")
        self.edt_desc = QLineEdit()
        self.edt_desc.setPlaceholderText("e.g. Living Room Router")
        btn_add = QPushButton("Add / Update")
        btn_del = QPushButton("Remove")
        btn_add.clicked.connect(self._add_or_update)
        btn_del.clicked.connect(self._remove_selected)
        add_row.addWidget(self.edt_mac, 2)
        add_row.addWidget(self.edt_desc, 3)
        add_row.addWidget(btn_add)
        add_row.addWidget(btn_del)
        layout.addLayout(add_row)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _append_row(self, mac: str, desc: str) -> None:
        r = self.table.rowCount()
        self.table.insertRow(r)
        self.table.setItem(r, 0, QTableWidgetItem(mac))
        self.table.setItem(r, 1, QTableWidgetItem(desc))

    def _add_or_update(self) -> None:
        mk = normalize_mac_key(self.edt_mac.text())
        if len(mk) != 12:
            return
        dashed = "-".join(mk[i : i + 2] for i in range(0, 12, 2))
        desc = self.edt_desc.text().strip()
        for r in range(self.table.rowCount()):
            if normalize_mac_key(self.table.item(r, 0).text()) == mk:
                self.table.item(r, 1).setText(desc)
                return
        self._append_row(dashed, desc)
        self.edt_mac.clear()
        self.edt_desc.clear()

    def _remove_selected(self) -> None:
        rows = sorted({idx.row() for idx in self.table.selectedIndexes()}, reverse=True)
        for r in rows:
            self.table.removeRow(r)

    def get_mapping(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for r in range(self.table.rowCount()):
            mac_item = self.table.item(r, 0)
            desc_item = self.table.item(r, 1)
            if mac_item and desc_item:
                mk = normalize_mac_key(mac_item.text())
                if len(mk) == 12:
                    out[mk] = desc_item.text().strip()
        return out


class FindDialog(QDialog):
    """Modeless Find dialog (per CERN guideline: ongoing tasks use modeless dialogs)."""

    findRequested = Signal(str, bool)  # (query, backward)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Find Network")
        self.setModal(False)
        self.setMinimumWidth(360)

        layout = QVBoxLayout(self)
        row = QHBoxLayout()
        row.addWidget(QLabel("Find what:"))
        self.edt_query = QLineEdit()
        self.edt_query.setPlaceholderText("SSID, MAC, Company, Channel, Security...")
        self.edt_query.returnPressed.connect(lambda: self.findRequested.emit(self.edt_query.text(), False))
        row.addWidget(self.edt_query, 1)
        layout.addLayout(row)

        btns = QHBoxLayout()
        btns.addStretch(1)
        btn_prev = QPushButton("Find Previous")
        btn_next = QPushButton("Find Next")
        btn_next.setDefault(True)
        btn_close = QPushButton("Close")
        btn_prev.clicked.connect(lambda: self.findRequested.emit(self.edt_query.text(), True))
        btn_next.clicked.connect(lambda: self.findRequested.emit(self.edt_query.text(), False))
        btn_close.clicked.connect(self.hide)
        btns.addWidget(btn_prev)
        btns.addWidget(btn_next)
        btns.addWidget(btn_close)
        layout.addLayout(btns)


class AboutDialog(QDialog):
    """Clean About dialog summarizing WifiInfoView v3.00 parity and CERN GUI principles."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"About {__app_name__}")
        self.setFixedWidth(440)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        import sys
        from PySide6.QtGui import QPixmap
        hdr_row = QHBoxLayout()
        base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
        logo_file = base / "assets" / "airscope-logo.png"
        if logo_file.is_file():
            lbl_logo = QLabel()
            pm = QPixmap(str(logo_file)).scaled(
                52, 52, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            lbl_logo.setPixmap(pm)
            hdr_row.addWidget(lbl_logo)

        title = QLabel(f"<b>{__app_name__} v{__version__}</b>")
        title.setStyleSheet("font-size: 13pt;")
        hdr_row.addWidget(title, 1)
        layout.addLayout(hdr_row)

        desc = QLabel(
            "A modern, security-hardened Windows wireless network analyzer with real-time "
            "telemetry, 802.11 Information Element inspection, and a clean PySide6 GUI designed "
            "using the CERN <i>Guidelines for Developing a Good GUI</i>."
        )
        desc.setWordWrap(True)
        layout.addWidget(desc)

        highlights = QLabel(
            "• Live Windows Native Wi-Fi API (wlanapi.dll) scanning &amp; IE hex inspection\n"
            "• All 33 detail columns, 12 display/summary modes, and multi-column Shift+click sorting\n"
            "• Wireshark .pcap Beacon export, CSV/JSON/XML/HTML/TXT export, and CLI switches\n"
            "• Accessible Light, Dark, and High-Contrast Black themes with keyboard-first shortcuts"
        )
        highlights.setWordWrap(True)
        layout.addWidget(highlights)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)


class SecuritySettingsDialog(QDialog):
    """Application & Real-Time Data Security settings dialog."""

    def __init__(self, cfg: AppConfig, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Security & Privacy Settings")
        self.setMinimumWidth(470)
        self._cfg = cfg
        self._new_hash: str | None = None

        from .security import hash_passphrase, verify_passphrase
        self._hash_fn = hash_passphrase
        self._verify_fn = verify_passphrase

        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        # Data Protection Group
        data_box = QGroupBox("Data & Privacy Protection")
        d_lay = QVBoxLayout(data_box)
        self.chk_dpapi = QCheckBox("Encrypt local config & MAC list with Windows DPAPI (user-bound + integrity check)")
        self.chk_dpapi.setChecked(cfg.encrypt_local_data)
        self.chk_mask = QCheckBox("Mask sensitive SSIDs & MAC addresses on screen and in clipboard (Privacy Mode)")
        self.chk_mask.setChecked(cfg.privacy_mask)
        self.chk_clip = QCheckBox("Auto-clear clipboard 30 seconds after copying network data")
        self.chk_clip.setChecked(cfg.auto_clear_clipboard)
        self.chk_alerts = QCheckBox("Enable real-time Evil Twin / Rogue AP security alert banner")
        self.chk_alerts.setChecked(cfg.realtime_security_alerts)
        for w in (self.chk_dpapi, self.chk_mask, self.chk_clip, self.chk_alerts):
            d_lay.addWidget(w)
        layout.addWidget(data_box)

        # App Lock Group
        lock_box = QGroupBox("Application Lock (PBKDF2-SHA256 Passphrase)")
        l_form = QFormLayout(lock_box)
        self.lbl_lock_state = QLabel("Enabled" if cfg.app_lock_hash else "Not configured")
        l_form.addRow("Current status:", self.lbl_lock_state)

        self.edt_pass1 = QLineEdit()
        self.edt_pass1.setEchoMode(QLineEdit.EchoMode.Password)
        self.edt_pass1.setPlaceholderText("Enter new passphrase (leave empty to keep current)")
        self.edt_pass2 = QLineEdit()
        self.edt_pass2.setEchoMode(QLineEdit.EchoMode.Password)
        self.edt_pass2.setPlaceholderText("Confirm new passphrase")
        l_form.addRow("New passphrase:", self.edt_pass1)
        l_form.addRow("Confirm:", self.edt_pass2)

        self.chk_remove_lock = QCheckBox("Disable / remove App Lock passphrase")
        self.chk_remove_lock.setVisible(bool(cfg.app_lock_hash))
        l_form.addRow("", self.chk_remove_lock)

        self.lbl_err = QLabel("")
        self.lbl_err.setStyleSheet("color: #B91C1C; font-weight: 600;")
        l_form.addRow("", self.lbl_err)
        layout.addWidget(lock_box)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self._validate_and_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _validate_and_accept(self) -> None:
        if self.chk_remove_lock.isChecked():
            self._new_hash = ""
            self.accept()
            return
        p1 = self.edt_pass1.text()
        p2 = self.edt_pass2.text()
        if p1 or p2:
            from .security import check_passphrase_strength
            ok_str, msg_str = check_passphrase_strength(p1)
            if not ok_str:
                self.lbl_err.setText(msg_str)
                return
            if p1 != p2:
                self.lbl_err.setText("Passphrases do not match.")
                return
            self._new_hash = self._hash_fn(p1)
        self.accept()

    def apply_to_config(self, cfg: AppConfig) -> None:
        cfg.encrypt_local_data = self.chk_dpapi.isChecked()
        cfg.privacy_mask = self.chk_mask.isChecked()
        cfg.auto_clear_clipboard = self.chk_clip.isChecked()
        cfg.realtime_security_alerts = self.chk_alerts.isChecked()
        if self._new_hash is not None:
            cfg.app_lock_hash = self._new_hash


class AppLockDialog(QDialog):
    """Modal unlock screen with PBKDF2 verification and exponential brute-force lockout."""

    def __init__(self, stored_hash: str, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle(f"{__app_name__} — Locked")
        self.setFixedWidth(380)
        self._stored_hash = stored_hash
        from .security import AuthRateLimiter
        self._limiter = AuthRateLimiter(max_attempts=5, base_lockout_sec=30.0)

        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.addWidget(QLabel("<b>Application Locked</b>"))
        layout.addWidget(QLabel("Enter your passphrase to access real-time wireless data:"))

        self.edt_pass = QLineEdit()
        self.edt_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.edt_pass.setPlaceholderText("Passphrase")
        self.edt_pass.returnPressed.connect(self._check)
        layout.addWidget(self.edt_pass)

        self.lbl_err = QLabel("")
        self.lbl_err.setWordWrap(True)
        self.lbl_err.setStyleSheet("color: #B91C1C; font-weight: 600;")
        layout.addWidget(self.lbl_err)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Unlock")
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _check(self) -> None:
        from .security import verify_passphrase
        if self._limiter.is_locked():
            rem = self._limiter.remaining_lockout_seconds()
            self.lbl_err.setText(f"Too many failed attempts. Try again in {rem}s.")
            return
        if verify_passphrase(self.edt_pass.text(), self._stored_hash):
            self._limiter.record_success()
            self.accept()
        else:
            lock_sec = self._limiter.record_failure()
            if lock_sec > 0:
                self.lbl_err.setText(f"Too many failed attempts. Locked for {lock_sec}s.")
            else:
                left = self._limiter.max_attempts - self._limiter.failed_attempts
                self.lbl_err.setText(f"Incorrect passphrase ({left} attempt(s) remaining before lockout).")
            self.edt_pass.selectAll()
            self.edt_pass.setFocus()


class SecurityAuditDialog(QDialog):
    """Architecture, Data Access Map, and Tamper-Evident Security Audit Log visualizer."""

    def __init__(self, cfg: AppConfig, audit_log, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Security Posture, Architecture & Audit Log")
        self.resize(740, 500)
        self._audit_log = audit_log

        from .security import ARCHITECTURE_SURFACE

        layout = QVBoxLayout(self)
        tabs = QTabWidget()

        # Tab 1: Transparent Architecture & Data Access Map
        arch_page = QWidget()
        a_lay = QVBoxLayout(arch_page)
        a_lay.addWidget(
            QLabel(
                "Transparent view of every OS API, storage file, network surface, and security boundary "
                "used by this application:"
            )
        )
        arch_tbl = QTableWidget(len(ARCHITECTURE_SURFACE), 4)
        arch_tbl.setHorizontalHeaderLabels(["Component", "Mechanism / API", "Scope", "Access Control"])
        arch_tbl.verticalHeader().setVisible(False)
        arch_tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        arch_tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        for r_idx, row in enumerate(ARCHITECTURE_SURFACE):
            for c_idx, val in enumerate(row):
                arch_tbl.setItem(r_idx, c_idx, QTableWidgetItem(val))
        arch_tbl.resizeColumnsToContents()
        arch_tbl.horizontalHeader().setStretchLastSection(True)
        a_lay.addWidget(arch_tbl)
        tabs.addTab(arch_page, "Architecture & Data Access")

        # Tab 2: Live Tamper-Evident Security Audit Log
        log_page = QWidget()
        l_lay = QVBoxLayout(log_page)
        entries = list(reversed(audit_log.entries()))
        log_tbl = QTableWidget(len(entries), 5)
        log_tbl.setHorizontalHeaderLabels(["Timestamp", "Category", "Action", "Details", "Chain Hash"])
        log_tbl.verticalHeader().setVisible(False)
        log_tbl.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        log_tbl.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        for r_idx, e in enumerate(entries):
            log_tbl.setItem(r_idx, 0, QTableWidgetItem(e.timestamp))
            log_tbl.setItem(r_idx, 1, QTableWidgetItem(e.category))
            log_tbl.setItem(r_idx, 2, QTableWidgetItem(e.action))
            log_tbl.setItem(r_idx, 3, QTableWidgetItem(e.detail))
            log_tbl.setItem(r_idx, 4, QTableWidgetItem(e.entry_hash[:12] + "…"))
        log_tbl.resizeColumnsToContents()
        log_tbl.horizontalHeader().setStretchLastSection(True)
        l_lay.addWidget(log_tbl)

        verify_row = QHBoxLayout()
        self.lbl_verify = QLabel("")
        btn_verify = QPushButton("Verify Hash Chain Integrity")
        btn_verify.clicked.connect(self._verify_chain)
        verify_row.addWidget(btn_verify)
        verify_row.addWidget(self.lbl_verify, 1)
        l_lay.addLayout(verify_row)
        tabs.addTab(log_page, f"Audit Log ({len(entries)})")

        # Tab 3: Active Controls Summary
        ctrl_page = QWidget()
        c_form = QFormLayout(ctrl_page)
        c_form.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        c_form.addRow("Network Exposure:", QLabel("None — 100% local/offline (0 sockets, 0 telemetry)"))
        c_form.addRow("Local Data Encryption:", QLabel("Windows DPAPI + SHA-256" if cfg.encrypt_local_data else "Disabled (Plaintext)"))
        c_form.addRow("Application Lock:", QLabel("Enabled (PBKDF2-SHA256 + 5-try lockout)" if cfg.app_lock_hash else "Not configured"))
        c_form.addRow("Privacy Masking:", QLabel("Active (SSID/MAC masked)" if cfg.privacy_mask else "Off"))
        c_form.addRow("CSV Formula Guard:", QLabel("Always Active (CWE-1236 neutralization)"))
        c_form.addRow("Beacon Input Guard:", QLabel("Always Active (Control-char & BiDi RTL stripping)"))
        c_form.addRow("Real-Time Evil Twin Audit:", QLabel("Active" if cfg.realtime_security_alerts else "Disabled"))
        tabs.addTab(ctrl_page, "Active Security Controls")

        layout.addWidget(tabs)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.close)
        layout.addWidget(buttons)
        self._verify_chain()

    def _verify_chain(self) -> None:
        ok, msg = self._audit_log.verify_chain()
        self.lbl_verify.setText(msg)
        color = "#15803D" if ok else "#B91C1C"
        self.lbl_verify.setStyleSheet(f"color: {color}; font-weight: 600;")
