"""WifiInfoView v3.00 Modern & Secure Edition — Entry Point (CLI + PySide6 GUI)."""

from __future__ import annotations

import sys

from wifiinfoview.cli import parse_cli_and_maybe_run


def main() -> int:
    handled, cfg, cfg_path = parse_cli_and_maybe_run(sys.argv[1:])
    if handled:
        return 0

    from PySide6.QtWidgets import QApplication
    from wifiinfoview.dialogs import AppLockDialog
    from wifiinfoview.main_window import MainWindow
    from wifiinfoview.theme import build_stylesheet, get_palette

    app = QApplication(sys.argv)
    app.setApplicationName("AirScope")
    app.setApplicationVersion("3.00")

    # Apply theme early so App Lock dialog matches user's selected theme
    pal = get_palette(cfg.black_background, cfg.dark_mode)
    app.setStyleSheet(build_stylesheet(pal, cfg.font_family, cfg.font_size))

    # Enforce App Lock passphrase on startup if configured
    if cfg.app_lock_hash:
        lock_dlg = AppLockDialog(cfg.app_lock_hash)
        if not lock_dlg.exec():
            return 0

    window = MainWindow(cfg, cfg_path)
    if not (cfg.start_as_hidden and cfg.tray_icon):
        window.show()

    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
