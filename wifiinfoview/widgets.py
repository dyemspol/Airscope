"""Custom PySide6 models, vector icons, real-time telemetry strip, and Lower-Pane IE Inspector."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPointF, QRectF, Qt
from PySide6.QtGui import QBrush, QColor, QFont, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QSplitter,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .ie_parser import format_hex_dump
from .models import (
    FULL_COLUMNS,
    SUMMARY_COLUMNS,
    AppConfig,
    ColumnDef,
    InformationElement,
    NetworkRecord,
    SummaryRow,
    get_record_value,
)
from .security import SecurityAuditResult, mask_mac_display, mask_ssid_display
from .theme import ThemePalette


def make_toolbar_icon(kind: str, color_hex: str) -> QIcon:
    """Draw crisp 18x18 vector icons in code (zero external assets, crisp at any DPI)."""
    pm = QPixmap(32, 32)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color_hex), 2.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)

    if kind == "scan":
        p.drawArc(6, 6, 20, 20, 35 * 16, 290 * 16)
        p.drawLine(23, 6, 26, 11)
        p.drawLine(26, 11, 20, 12)
    elif kind == "pause":
        p.drawRoundedRect(8, 7, 5, 18, 1.5, 1.5)
        p.drawRoundedRect(19, 7, 5, 18, 1.5, 1.5)
    elif kind == "play":
        path = QPainterPath()
        path.moveTo(10, 7)
        path.lineTo(25, 16)
        path.lineTo(10, 25)
        path.closeSubpath()
        p.drawPath(path)
    elif kind == "connect":
        p.drawArc(5, 8, 22, 22, 40 * 16, 100 * 16)
        p.drawArc(10, 13, 12, 12, 40 * 16, 100 * 16)
        p.setBrush(QColor(color_hex))
        p.drawEllipse(14, 22, 4, 4)
    elif kind == "info":
        p.drawEllipse(5, 5, 22, 22)
        p.drawLine(16, 14, 16, 22)
        p.setBrush(QColor(color_hex))
        p.drawEllipse(15, 9, 2, 2)
    elif kind == "save":
        p.drawRoundedRect(6, 6, 20, 20, 3, 3)
        p.drawRect(10, 6, 12, 7)
        p.drawRect(10, 17, 12, 9)
    elif kind == "pcap":
        p.drawRoundedRect(5, 7, 22, 18, 3, 3)
        p.drawLine(9, 19, 13, 12)
        p.drawLine(13, 12, 18, 19)
        p.drawLine(18, 19, 23, 13)
    elif kind == "clear":
        p.drawLine(7, 9, 25, 9)
        p.drawRoundedRect(9, 9, 14, 17, 2, 2)
        p.drawLine(13, 6, 19, 6)
    elif kind == "filter":
        path = QPainterPath()
        path.moveTo(5, 7)
        path.lineTo(27, 7)
        path.lineTo(18, 17)
        path.lineTo(18, 25)
        path.lineTo(14, 23)
        path.lineTo(14, 17)
        path.closeSubpath()
        p.drawPath(path)
    elif kind == "columns":
        p.drawRoundedRect(5, 6, 22, 20, 3, 3)
        p.drawLine(12, 6, 12, 26)
        p.drawLine(20, 6, 20, 26)
    elif kind == "sort":
        p.drawLine(11, 7, 11, 25)
        p.drawLine(7, 11, 11, 7)
        p.drawLine(15, 11, 11, 7)
        p.drawLine(21, 7, 21, 25)
        p.drawLine(17, 21, 21, 25)
        p.drawLine(25, 21, 21, 25)
    elif kind == "shield":
        path = QPainterPath()
        path.moveTo(16, 4)
        path.lineTo(26, 8)
        path.lineTo(26, 16)
        path.quadTo(26, 24, 16, 28)
        path.quadTo(6, 24, 6, 16)
        path.lineTo(6, 8)
        path.closeSubpath()
        p.drawPath(path)
        p.drawLine(12, 16, 15, 19)
        p.drawLine(15, 19, 21, 12)
    elif kind == "theme":
        p.drawEllipse(7, 7, 18, 18)
        path = QPainterPath()
        path.moveTo(16, 7)
        path.arcTo(QRectF(7, 7, 18, 18), 90, 180)
        path.closeSubpath()
        p.setBrush(QColor(color_hex))
        p.drawPath(path)

    p.end()
    return QIcon(pm)


class TelemetryBar(QFrame):
    """Real-time KPI telemetry strip (4 balanced cards) directly above the main table."""

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("TelemetryBar")
        self._palette = palette

        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)

        self._card_net, self.lbl_net_val, self.lbl_net_sub = self._make_card("LIVE NETWORKS")
        self._card_conn, self.lbl_conn_val, self.lbl_conn_sub = self._make_card("CONNECTED AP")
        self._card_band, self.lbl_band_val, self.lbl_band_sub = self._make_card("SPECTRUM BANDS")
        self._card_sec, self.lbl_sec_val, self.lbl_sec_sub = self._make_card("SECURITY POSTURE")

        for c in (self._card_net, self._card_conn, self._card_band, self._card_sec):
            layout.addWidget(c, 1)

    def _make_card(self, title: str) -> tuple[QFrame, QLabel, QLabel]:
        card = QFrame()
        card.setObjectName("TelemetryCard")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        lbl_t = QLabel(title.title())
        lbl_t.setObjectName("CardTitle")
        lbl_v = QLabel("—")
        lbl_v.setObjectName("CardValue")
        lbl_s = QLabel("Waiting for live scan...")
        lbl_s.setObjectName("CardSub")
        lay.addWidget(lbl_t)
        lay.addWidget(lbl_v)
        lay.addWidget(lbl_s)
        return card, lbl_v, lbl_s

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette

    def update_metrics(
        self,
        all_records: list[NetworkRecord],
        visible_count: int,
        audit: SecurityAuditResult,
        cfg: AppConfig,
        paused: bool,
    ) -> None:
        now_str = datetime.now().strftime("%H:%M:%S")
        status_dot = "Paused" if paused else f"Live • {now_str}"
        self.lbl_net_val.setText(f"{visible_count} active")
        self.lbl_net_sub.setText(f"{len(all_records)} total detected  |  {status_dot}")

        # Connected AP
        conn = next((r for r in all_records if r.connected), None)
        if conn:
            ssid = conn.format_ssid(cfg.ssid_encoding) or "<Hidden>"
            if cfg.privacy_mask:
                ssid = mask_ssid_display(ssid)
            self.lbl_conn_val.setText(ssid)
            self.lbl_conn_val.setStyleSheet(f"color: {self._palette.signal_good};")
            self.lbl_conn_sub.setText(
                f"{conn.signal_quality}% ({conn.rssi} dBm)  |  Ch {conn.channel} ({conn.channel_width} MHz)"
            )
        else:
            self.lbl_conn_val.setText("Not Connected")
            self.lbl_conn_val.setStyleSheet("")
            self.lbl_conn_sub.setText("Select an AP and press F2 to connect")

        # Band split
        b24 = sum(1 for r in all_records if r.frequency_khz < 3000000)
        b5 = sum(1 for r in all_records if 4900000 <= r.frequency_khz < 5925000)
        b6 = sum(1 for r in all_records if r.frequency_khz >= 5925000)
        self.lbl_band_val.setText(f"2.4G: {b24}   •   5G: {b5}   •   6G: {b6}")
        wifi6_plus = sum(1 for r in all_records if ("ax" in r.phy_type or "be" in r.phy_type))
        self.lbl_band_sub.setText(f"Wi-Fi 6 / 6E / 7 APs: {wifi6_plus}")

        # Security posture
        dpapi_tag = "DPAPI Protected" if cfg.encrypt_local_data else "Local Plaintext"
        if audit.evil_twin_ssids:
            self.lbl_sec_val.setText(f"Alert: {len(audit.evil_twin_ssids)} Evil Twin Risk")
            self.lbl_sec_val.setStyleSheet(f"color: {self._palette.signal_weak};")
        elif audit.weak_count > 0:
            self.lbl_sec_val.setText(f"{audit.secured_count} Secured  •  {audit.weak_count} Weak")
            self.lbl_sec_val.setStyleSheet(f"color: {self._palette.signal_med};")
        elif audit.open_count > 0:
            self.lbl_sec_val.setText(f"{audit.secured_count} Secured  •  {audit.open_count} Open")
            self.lbl_sec_val.setStyleSheet(f"color: {self._palette.signal_med};")
        else:
            self.lbl_sec_val.setText(f"{audit.secured_count} Secured")
            self.lbl_sec_val.setStyleSheet(f"color: {self._palette.signal_good};")
        mask_tag = "  |  Privacy Mask ON" if cfg.privacy_mask else ""
        self.lbl_sec_sub.setText(f"{dpapi_tag}{mask_tag}")


class SignalQualityDelegate(QStyledItemDelegate):
    """Renders a crisp inline signal-strength bar + right-aligned percentage in Signal Quality column."""

    def __init__(self, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._palette = palette

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        raw = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(raw, (int, float)):
            super().paint(painter, option, index)
            return

        pct = max(0, min(100, int(raw)))
        painter.save()

        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(self._palette.selection_bg))
        else:
            bg = index.data(Qt.ItemDataRole.BackgroundRole)
            if isinstance(bg, QBrush):
                painter.fillRect(option.rect, bg)

        rect = option.rect.adjusted(6, 5, -6, -5)
        text_w = 38
        bar_rect = rect.adjusted(0, 2, -(text_w + 6), -2)

        if bar_rect.width() > 12:
            painter.setPen(Qt.PenStyle.NoPen)
            track_col = QColor(self._palette.border)
            track_col.setAlpha(130)
            painter.setBrush(track_col)
            painter.drawRoundedRect(bar_rect, 3, 3)

            if pct >= 70:
                fill_col = QColor(self._palette.signal_good)
            elif pct >= 40:
                fill_col = QColor(self._palette.signal_med)
            else:
                fill_col = QColor(self._palette.signal_weak)

            fill_w = max(2, int(bar_rect.width() * (pct / 100.0)))
            fill_rect = bar_rect.adjusted(0, 0, -(bar_rect.width() - fill_w), 0)
            painter.setBrush(fill_col)
            painter.drawRoundedRect(fill_rect, 3, 3)

        fg = index.data(Qt.ItemDataRole.ForegroundRole)
        text_col = fg.color() if isinstance(fg, QBrush) else QColor(self._palette.text_primary)
        painter.setPen(QPen(text_col))
        text_rect = rect.adjusted(max(0, rect.width() - text_w), 0, 0, 0)
        painter.drawText(text_rect, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{pct}%")
        painter.restore()


class NetworksTableModel(QAbstractTableModel):
    """High-performance Qt table model for Full Details Mode with Privacy Mask & Security Risk cues."""

    def __init__(self, cfg: AppConfig, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._cfg = cfg
        self._palette = palette
        self._records: list[NetworkRecord] = []
        self._bssid_risks: dict[str, str] = {}
        self._columns: list[ColumnDef] = self._resolve_columns()
        self._mono_font = QFont("Cascadia Code", max(8, cfg.font_size))
        self._mono_font.setStyleHint(QFont.StyleHint.Monospace)

    def _resolve_columns(self) -> list[ColumnDef]:
        by_key = {c.key: c for c in FULL_COLUMNS}
        cols = [by_key[k] for k in self._cfg.visible_columns if k in by_key]
        return cols or list(FULL_COLUMNS)

    def refresh_schema(self) -> None:
        self.beginResetModel()
        self._columns = self._resolve_columns()
        self._mono_font = QFont("Cascadia Code", max(8, self._cfg.font_size))
        self.endResetModel()

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        if self._records and self._columns:
            self.dataChanged.emit(
                self.index(0, 0),
                self.index(len(self._records) - 1, len(self._columns) - 1),
            )

    def set_records(self, records: list[NetworkRecord], bssid_risks: dict[str, str] | None = None) -> None:
        self.beginResetModel()
        self._records = list(records)
        if bssid_risks is not None:
            self._bssid_risks = bssid_risks
        self.endResetModel()

    def record_at(self, row: int) -> NetworkRecord | None:
        if 0 <= row < len(self._records):
            return self._records[row]
        return None

    def row_of_bssid(self, bssid_key: str) -> int:
        for idx, rec in enumerate(self._records):
            if rec.bssid_key == bssid_key:
                return idx
        return -1

    def columns(self) -> list[ColumnDef]:
        return self._columns

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._records)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._columns)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            if 0 <= section < len(self._columns):
                col = self._columns[section]
                arrow = ""
                for s_idx, (s_key, desc) in enumerate(self._cfg.sort_specs):
                    if s_key == col.key:
                        sym = "▼" if desc else "▲"
                        arrow = f" {sym}" if s_idx == 0 else f" {sym}{s_idx + 1}"
                        break
                return col.title + arrow
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        rec = self._records[index.row()]
        col = self._columns[index.column()]

        if role == Qt.ItemDataRole.DisplayRole:
            text, _ = get_record_value(
                rec,
                col.key,
                self._cfg.mac_address_format,
                self._cfg.ssid_encoding,
                self._cfg.show_time_in_gmt,
            )
            if self._cfg.privacy_mask:
                if col.key == "mac_address":
                    return mask_mac_display(text)
                if col.key == "ssid":
                    return mask_ssid_display(text)
            return text

        if role == Qt.ItemDataRole.UserRole:
            if col.key == "signal_quality":
                return rec.signal_quality
            return rec.bssid_key

        if role == Qt.ItemDataRole.TextAlignmentRole:
            if col.numeric and self._cfg.align_numbers_to_right:
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if col.key in ("connected", "country_code", "mac_group"):
                return int(Qt.AlignmentFlag.AlignCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        if role == Qt.ItemDataRole.FontRole:
            if col.key == "mac_address":
                return self._mono_font
            if rec.connected and self._cfg.mark_connected_ap:
                f = QFont(self._cfg.font_family, self._cfg.font_size)
                f.setBold(True)
                return f

        if role == Qt.ItemDataRole.BackgroundRole:
            if rec.connected and self._cfg.mark_connected_ap:
                return QBrush(QColor(self._palette.connected_bg))
            if self._cfg.mark_mac_groups and rec.mac_group > 0:
                colors = self._palette.mac_group_colors
                return QBrush(QColor(colors[(rec.mac_group - 1) % len(colors)]))
            if self._cfg.mark_odd_even_rows and (index.row() % 2 == 1):
                return QBrush(QColor(self._palette.alt_row_bg))

        if role == Qt.ItemDataRole.ForegroundRole:
            if col.key == "security":
                risk = self._bssid_risks.get(rec.bssid_key, "")
                if risk in ("Evil Twin Risk", "Weak"):
                    return QBrush(QColor(self._palette.signal_weak))
                if risk == "Open":
                    return QBrush(QColor(self._palette.signal_med))
                if risk == "Secured":
                    return QBrush(QColor(self._palette.signal_good))
            if rec.connected and self._cfg.mark_connected_ap:
                return QBrush(QColor(self._palette.connected_fg))
            if col.key == "ssid" and not rec.format_ssid(self._cfg.ssid_encoding):
                return QBrush(QColor(self._palette.text_secondary))

        if role == Qt.ItemDataRole.ToolTipRole and self._cfg.show_info_tip:
            ssid = rec.format_ssid(self._cfg.ssid_encoding) or "<Hidden Network>"
            mac = rec.format_mac(self._cfg.mac_address_format)
            if self._cfg.privacy_mask:
                ssid = mask_ssid_display(ssid)
                mac = mask_mac_display(mac)
            risk = self._bssid_risks.get(rec.bssid_key, "Unknown")
            return (
                f"{ssid} ({mac})\n"
                f"Signal: {rec.signal_quality}% ({rec.rssi} dBm) | Ch {rec.channel} ({rec.channel_width} MHz)\n"
                f"PHY: {rec.phy_type} | Security: {rec.security} ({rec.cipher}) — [{risk}]\n"
                f"Company: {rec.company or 'Unknown'}"
            )

        return None


class SummaryTableModel(QAbstractTableModel):
    """Qt table model for all 11 Summary Modes."""

    def __init__(self, cfg: AppConfig, palette: ThemePalette, parent=None) -> None:
        super().__init__(parent)
        self._cfg = cfg
        self._palette = palette
        self._rows: list[SummaryRow] = []

    def set_palette(self, palette: ThemePalette) -> None:
        self._palette = palette
        if self._rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self._rows) - 1, len(SUMMARY_COLUMNS) - 1))

    def set_rows(self, rows: list[SummaryRow]) -> None:
        self.beginResetModel()
        self._rows = list(rows)
        self.endResetModel()

    def rows(self) -> list[SummaryRow]:
        return self._rows

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(SUMMARY_COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            col = SUMMARY_COLUMNS[section]
            arrow = ""
            for s_idx, (s_key, desc) in enumerate(self._cfg.summary_sort_specs):
                if s_key == col.key:
                    sym = "▼" if desc else "▲"
                    arrow = f" {sym}" if s_idx == 0 else f" {sym}{s_idx + 1}"
                    break
            return col.title + arrow
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        sr = self._rows[index.row()]
        col = SUMMARY_COLUMNS[index.column()]

        if role == Qt.ItemDataRole.DisplayRole:
            if col.key == "group_name":
                return sr.group_name
            if col.key == "networks_count":
                return str(sr.networks_count)
            if col.key == "percent":
                return f"{sr.percent:.1f}%"
            if col.key == "avg_signal_quality":
                return f"{sr.avg_signal_quality:.1f}%"
            if col.key == "min_signal_quality":
                return f"{sr.min_signal_quality}%"
            if col.key == "max_signal_quality":
                return f"{sr.max_signal_quality}%"

        if role == Qt.ItemDataRole.TextAlignmentRole:
            if col.numeric and self._cfg.align_numbers_to_right:
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        if role == Qt.ItemDataRole.BackgroundRole:
            if self._cfg.mark_odd_even_rows and (index.row() % 2 == 1):
                return QBrush(QColor(self._palette.alt_row_bg))

        return None


class IETableModel(QAbstractTableModel):
    """Table model for the lower pane's decoded Information Elements list."""

    HEADERS = ("Element ID", "Name", "Length", "Description")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._items: list[InformationElement] = []

    def set_elements(self, items: list[InformationElement]) -> None:
        self.beginResetModel()
        self._items = list(items)
        self.endResetModel()

    def element_at(self, row: int) -> InformationElement | None:
        if 0 <= row < len(self._items):
            return self._items[row]
        return None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._items)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        ie = self._items[index.row()]
        c = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if c == 0:
                return ie.id_display
            if c == 1:
                return ie.name
            if c == 2:
                return f"{ie.length} B"
            if c == 3:
                return ie.description
        if role == Qt.ItemDataRole.TextAlignmentRole and c == 2:
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None


class IEInspectorPane(QWidget):
    """Lower pane displaying Wi-Fi Information Elements (left: decoded IE list, right: Hex + ASCII dump)."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        header_bar = QHBoxLayout()
        header_bar.setContentsMargins(10, 5, 10, 5)
        self._title_lbl = QLabel("Information Elements — Select a wireless network above")
        self._title_lbl.setObjectName("PaneHeader")
        self._meta_lbl = QLabel("")
        self._meta_lbl.setObjectName("CardSub")
        header_bar.addWidget(self._title_lbl)
        header_bar.addStretch(1)
        header_bar.addWidget(self._meta_lbl)
        layout.addLayout(header_bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._ie_model = IETableModel(self)
        self.ie_table = QTableView()
        self.ie_table.setModel(self._ie_model)
        self.ie_table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.ie_table.setSelectionMode(QTableView.SelectionMode.SingleSelection)
        self.ie_table.setAlternatingRowColors(True)
        self.ie_table.verticalHeader().setVisible(False)
        self.ie_table.verticalHeader().setDefaultSectionSize(23)
        self.ie_table.horizontalHeader().setStretchLastSection(True)
        self.ie_table.setColumnWidth(0, 130)
        self.ie_table.setColumnWidth(1, 180)
        self.ie_table.setColumnWidth(2, 64)

        self.hex_view = QPlainTextEdit()
        self.hex_view.setReadOnly(True)
        mono = QFont("Cascadia Code", 9)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.hex_view.setFont(mono)
        self.hex_view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)

        splitter.addWidget(self.ie_table)
        splitter.addWidget(self.hex_view)
        splitter.setStretchFactor(0, 5)
        splitter.setStretchFactor(1, 4)
        layout.addWidget(splitter)

        self.ie_table.selectionModel().selectionChanged.connect(self._on_ie_selected)

    def set_network(self, rec: NetworkRecord | None, ssid_display: str = "", mac_display: str = "") -> None:
        if rec is None:
            self._title_lbl.setText("Information Elements — Select a wireless network above")
            self._meta_lbl.setText("")
            self._ie_model.set_elements([])
            self.hex_view.setPlainText("")
            return

        self._title_lbl.setText(f"Information Elements: {ssid_display}  [{mac_display}]")
        self._meta_lbl.setText(f"{rec.elements_count} elements  •  {rec.info_size} bytes")
        self._ie_model.set_elements(rec.elements)
        if rec.elements:
            self.ie_table.selectRow(0)
            self._show_element_hex(rec.elements[0])
        else:
            self.hex_view.setPlainText(format_hex_dump(rec.raw_ie_blob))

    def _on_ie_selected(self) -> None:
        idxs = self.ie_table.selectionModel().selectedRows()
        if not idxs:
            return
        ie = self._ie_model.element_at(idxs[0].row())
        if ie is not None:
            self._show_element_hex(ie)

    def _show_element_hex(self, ie: InformationElement) -> None:
        header = (
            f"Element ID : {ie.id_display}\n"
            f"Name       : {ie.name}\n"
            f"Length     : {ie.length} bytes\n"
            f"Details    : {ie.description}\n"
            + "-" * 66
            + "\n"
        )
        self.hex_view.setPlainText(header + format_hex_dump(ie.raw_data))
