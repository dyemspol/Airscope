"""Build script to generate app icon (.ico) and package standalone WifiInfoView.exe."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
from pathlib import Path


def generate_ico(out_path: Path) -> None:
    """Render a crisp 256x256 PNG-in-ICO app icon using PySide6 (zero Pillow dependency)."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QBuffer, QIODevice, Qt
    from PySide6.QtGui import QColor, QPainter, QPixmap
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    sizes = [256, 64, 48, 32, 16]
    png_blobs: list[tuple[int, bytes]] = []

    for sz in sizes:
        pm = QPixmap(sz, sz)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        # Rounded emerald-teal badge
        pad = max(1, int(sz * 0.06))
        rad = max(3, int(sz * 0.22))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#0F766E"))
        p.drawRoundedRect(pad, pad, sz - 2 * pad, sz - 2 * pad, rad, rad)

        # Wi-Fi arcs
        pen = p.pen()
        pen.setColor(QColor("#FFFFFF"))
        pen.setWidthF(max(1.5, sz * 0.085))
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(int(sz * 0.18), int(sz * 0.24), int(sz * 0.64), int(sz * 0.64), 40 * 16, 100 * 16)
        p.drawArc(int(sz * 0.31), int(sz * 0.39), int(sz * 0.38), int(sz * 0.38), 40 * 16, 100 * 16)

        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#FFFFFF"))
        dot = max(2, int(sz * 0.13))
        p.drawEllipse(int((sz - dot) / 2), int(sz * 0.65), dot, dot)
        p.end()

        buf = QBuffer()
        buf.open(QIODevice.OpenModeFlag.WriteOnly)
        pm.save(buf, "PNG")
        png_blobs.append((sz, bytes(buf.data())))

    # Pack standard ICO container with PNG payloads
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = struct.pack("<HHH", 0, 1, len(png_blobs))
    entries = bytearray()
    data_offset = 6 + 16 * len(png_blobs)
    payload = bytearray()
    for sz, blob in png_blobs:
        w = 0 if sz >= 256 else sz
        h = 0 if sz >= 256 else sz
        entries += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(blob), data_offset)
        payload += blob
        data_offset += len(blob)

    out_path.write_bytes(header + bytes(entries) + bytes(payload))
    print(f"Generated icon: {out_path} ({out_path.stat().st_size} bytes)")


def build_exe() -> int:
    root = Path(__file__).resolve().parent
    ico_path = root / "assets" / "airscope.ico"
    logo_path = root / "assets" / "airscope-logo.png"
    if not ico_path.is_file():
        generate_ico(ico_path)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "AirScope",
        "--icon",
        str(ico_path),
        "--exclude-module",
        "tkinter",
        "--exclude-module",
        "unittest",
        "--exclude-module",
        "pydoc",
    ]
    if logo_path.is_file():
        cmd += ["--add-data", f"{logo_path};assets"]
    cmd.append(str(root / "main.py"))
    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(root))
    if res.returncode == 0:
        exe = root / "dist" / "AirScope.exe"
        if exe.is_file():
            mb = exe.stat().st_size / (1024 * 1024)
            print(f"\nSUCCESS: Built {exe} ({mb:.1f} MB)")
    return res.returncode


if __name__ == "__main__":
    raise SystemExit(build_exe())
