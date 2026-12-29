"""Modern Fluent-inspired CERN-guided visual theme system.

Strictly adheres to CERN GUI Guidelines:
- Maximum 7 semantic colors (no blue for small text or small UI objects)
- Maximum 3 font sizes, mixed-case labels
- High foreground/background contrast across Modern Light, Modern Dark, and High-Contrast Black
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ThemePalette:
    name: str
    window_bg: str
    surface_bg: str
    card_bg: str
    alt_row_bg: str
    header_bg: str
    border: str
    text_primary: str
    text_secondary: str
    accent: str
    selection_bg: str
    selection_text: str
    connected_bg: str
    connected_fg: str
    signal_good: str
    signal_med: str
    signal_weak: str
    error_bg: str
    error_fg: str
    warn_bg: str
    warn_fg: str
    mac_group_colors: tuple[str, ...]


LIGHT_PALETTE = ThemePalette(
    name="light",
    window_bg="#F1F5F9",
    surface_bg="#FFFFFF",
    card_bg="#FFFFFF",
    alt_row_bg="#F8FAFC",
    header_bg="#F1F5F9",
    border="#DCE3EC",
    text_primary="#0F172A",
    text_secondary="#475569",
    accent="#0F766E",
    selection_bg="#CCFBF1",
    selection_text="#0F172A",
    connected_bg="#DCFCE7",
    connected_fg="#14532D",
    signal_good="#15803D",
    signal_med="#B45309",
    signal_weak="#B91C1C",
    error_bg="#FEE2E2",
    error_fg="#991B1B",
    warn_bg="#FEF3C7",
    warn_fg="#92400E",
    mac_group_colors=(
        "#FEF3C7",
        "#E0F2FE",
        "#FCE7F3",
        "#EDE9FE",
        "#FFEDD5",
        "#ECFCCB",
    ),
)

DARK_PALETTE = ThemePalette(
    name="dark",
    window_bg="#0D1117",
    surface_bg="#141922",
    card_bg="#181F2B",
    alt_row_bg="#1A212E",
    header_bg="#1E2635",
    border="#2B3548",
    text_primary="#F1F5F9",
    text_secondary="#94A3B8",
    accent="#14B8A6",
    selection_bg="#134E4A",
    selection_text="#F8FAFC",
    connected_bg="#123121",
    connected_fg="#86EFAC",
    signal_good="#22C55E",
    signal_med="#F59E0B",
    signal_weak="#EF4444",
    error_bg="#450A0A",
    error_fg="#FCA5A5",
    warn_bg="#422006",
    warn_fg="#FCD34D",
    mac_group_colors=(
        "#3B2F14",
        "#163242",
        "#3E1D32",
        "#2A2145",
        "#3D2514",
        "#223618",
    ),
)

BLACK_PALETTE = ThemePalette(
    name="black",
    window_bg="#000000",
    surface_bg="#000000",
    card_bg="#0A0A0A",
    alt_row_bg="#0E0E0E",
    header_bg="#141414",
    border="#303030",
    text_primary="#FFFFFF",
    text_secondary="#B8B8B8",
    accent="#2DD4BF",
    selection_bg="#115E59",
    selection_text="#FFFFFF",
    connected_bg="#052E16",
    connected_fg="#4ADE80",
    signal_good="#4ADE80",
    signal_med="#FBBF24",
    signal_weak="#F87171",
    error_bg="#450A0A",
    error_fg="#FCA5A5",
    warn_bg="#422006",
    warn_fg="#FDE68A",
    mac_group_colors=(
        "#2B2106",
        "#0C2430",
        "#2D1122",
        "#1F1636",
        "#2D1A0B",
        "#15260E",
    ),
)


def get_palette(black_bg: bool = False, dark_mode: bool = False) -> ThemePalette:
    if black_bg:
        return BLACK_PALETTE
    if dark_mode:
        return DARK_PALETTE
    return LIGHT_PALETTE


def build_stylesheet(palette: ThemePalette, font_family: str = "Segoe UI", font_size: int = 9) -> str:
    """Generate modern Fluent-inspired QSS following CERN typography & color principles."""
    p = palette
    small_pt = max(8, font_size - 1)
    header_pt = font_size + 1
    return f"""
QMainWindow, QDialog {{
    background-color: {p.window_bg};
    color: {p.text_primary};
    font-family: "{font_family}", "Segoe UI", sans-serif;
    font-size: {font_size}pt;
}}

QWidget {{
    color: {p.text_primary};
    font-family: "{font_family}", "Segoe UI", sans-serif;
    font-size: {font_size}pt;
}}

QMenuBar {{
    background-color: {p.surface_bg};
    color: {p.text_primary};
    border-bottom: 1px solid {p.border};
    padding: 3px 6px;
}}

QMenuBar::item {{
    padding: 5px 10px;
    border-radius: 5px;
    background: transparent;
}}

QMenuBar::item:selected {{
    background-color: {p.selection_bg};
    color: {p.selection_text};
}}

QMenu {{
    background-color: {p.surface_bg};
    color: {p.text_primary};
    border: 1px solid {p.border};
    border-radius: 6px;
    padding: 5px;
}}

QMenu::item {{
    padding: 6px 26px 6px 12px;
    border-radius: 4px;
}}

QMenu::item:selected {{
    background-color: {p.selection_bg};
    color: {p.selection_text};
}}

QMenu::separator {{
    height: 1px;
    background: {p.border};
    margin: 4px 8px;
}}

QToolBar {{
    background-color: {p.surface_bg};
    border-bottom: 1px solid {p.border};
    spacing: 3px;
    padding: 5px 8px;
}}

QToolBar::separator {{
    background-color: {p.border};
    width: 1px;
    margin: 4px 5px;
}}

QToolButton {{
    background-color: transparent;
    color: {p.text_primary};
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 4px 8px;
    font-weight: 500;
}}

QToolButton:hover {{
    background-color: {p.header_bg};
    border-color: {p.border};
}}

QToolButton:checked {{
    background-color: {p.selection_bg};
    border-color: {p.accent};
    color: {p.selection_text};
}}

QToolButton:pressed {{
    background-color: {p.selection_bg};
}}

QFrame#TelemetryBar {{
    background-color: {p.window_bg};
    border-bottom: 1px solid {p.border};
}}

QFrame#TelemetryCard {{
    background-color: {p.card_bg};
    border: 1px solid {p.border};
    border-radius: 8px;
}}

QLabel#CardTitle {{
    color: {p.text_secondary};
    font-size: {small_pt}pt;
    font-weight: 600;
}}

QLabel#CardValue {{
    color: {p.text_primary};
    font-size: {header_pt}pt;
    font-weight: 700;
}}

QLabel#CardSub {{
    color: {p.text_secondary};
    font-size: {small_pt}pt;
}}

QLineEdit, QComboBox, QSpinBox, QPlainTextEdit, QTextEdit {{
    background-color: {p.surface_bg};
    color: {p.text_primary};
    border: 1px solid {p.border};
    border-radius: 6px;
    padding: 5px 9px;
    selection-background-color: {p.selection_bg};
    selection-color: {p.selection_text};
}}

QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QPlainTextEdit:focus {{
    border: 1px solid {p.accent};
}}

QComboBox::drop-down {{
    border: none;
    width: 22px;
}}

QPushButton {{
    background-color: {p.surface_bg};
    color: {p.text_primary};
    border: 1px solid {p.border};
    border-radius: 6px;
    padding: 6px 14px;
    font-weight: 500;
    min-width: 74px;
}}

QPushButton:hover {{
    background-color: {p.header_bg};
    border-color: {p.accent};
}}

QPushButton:default {{
    background-color: {p.accent};
    color: #FFFFFF;
    border-color: {p.accent};
}}

QTableView {{
    background-color: {p.surface_bg};
    alternate-background-color: {p.alt_row_bg};
    color: {p.text_primary};
    gridline-color: {p.border};
    border: none;
    selection-background-color: {p.selection_bg};
    selection-color: {p.selection_text};
    outline: 0;
}}

QTableView::item {{
    padding: 3px 7px;
}}

QTableView::item:selected {{
    background-color: {p.selection_bg};
    color: {p.selection_text};
}}

QHeaderView::section {{
    background-color: {p.header_bg};
    color: {p.text_primary};
    padding: 7px 8px;
    border: none;
    border-right: 1px solid {p.border};
    border-bottom: 1px solid {p.border};
    font-weight: 600;
}}

QHeaderView::section:hover {{
    background-color: {p.selection_bg};
}}

QSplitter::handle {{
    background-color: {p.border};
    height: 4px;
    width: 4px;
}}

QSplitter::handle:hover {{
    background-color: {p.accent};
}}

QTabWidget::pane {{
    border: 1px solid {p.border};
    border-radius: 6px;
    background-color: {p.surface_bg};
}}

QTabBar::tab {{
    background-color: {p.header_bg};
    color: {p.text_secondary};
    padding: 7px 14px;
    border: 1px solid {p.border};
    border-bottom: none;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    margin-right: 3px;
}}

QTabBar::tab:selected {{
    background-color: {p.surface_bg};
    color: {p.text_primary};
    font-weight: 600;
    border-bottom: 2px solid {p.accent};
}}

QGroupBox {{
    border: 1px solid {p.border};
    border-radius: 8px;
    margin-top: 12px;
    padding: 12px 10px 10px 10px;
    font-weight: 600;
}}

QGroupBox::title {{
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: {p.text_primary};
}}

QStatusBar {{
    background-color: {p.surface_bg};
    color: {p.text_secondary};
    border-top: 1px solid {p.border};
    font-size: {small_pt}pt;
    padding: 2px 6px;
}}

QStatusBar::item {{
    border: none;
}}

QLabel#PaneHeader {{
    font-size: {header_pt}pt;
    font-weight: 600;
    color: {p.text_primary};
    padding: 4px 8px;
}}

QLabel#ErrorBanner {{
    background-color: {p.error_bg};
    color: {p.error_fg};
    border-bottom: 1px solid {p.signal_weak};
    padding: 7px 12px;
    font-weight: 600;
}}

QLabel#AlertBanner {{
    background-color: {p.warn_bg};
    color: {p.warn_fg};
    border-bottom: 1px solid {p.signal_med};
    padding: 6px 12px;
    font-weight: 600;
}}

QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}

QScrollBar::handle:vertical {{
    background: {p.border};
    border-radius: 4px;
    min-height: 28px;
}}

QScrollBar::handle:vertical:hover {{
    background: {p.accent};
}}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
    height: 0px;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}

QScrollBar::handle:horizontal {{
    background: {p.border};
    border-radius: 4px;
    min-width: 28px;
}}

QScrollBar::handle:horizontal:hover {{
    background: {p.accent};
}}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
    width: 0px;
}}

QToolTip {{
    background-color: {p.surface_bg};
    color: {p.text_primary};
    border: 1px solid {p.accent};
    border-radius: 4px;
    padding: 5px 8px;
    font-size: {small_pt}pt;
}}
"""
