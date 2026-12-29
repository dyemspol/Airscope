"""Export utilities: TXT, TAB, CSV, Tabular, HTML (Horizontal/Vertical), XML, JSON, and Wireshark PCAP."""

from __future__ import annotations

import csv
import html
import io
import json
import struct
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Sequence

from .models import NetworkRecord
from .security import sanitize_csv_cell


def export_text(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    """Export as WifiInfoView regular text format (Key : Value blocks)."""
    blocks: list[str] = []
    max_key = max((len(h) for h in headers), default=10)
    for row in rows:
        lines = ["=" * 50]
        for h, val in zip(headers, row):
            lines.append(f"{h:<{max_key}} : {val}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) + ("\n" if blocks else "")


def export_delimited(headers: Sequence[str], rows: Sequence[Sequence[str]], delimiter: str = ",") -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow([sanitize_csv_cell(v) for v in row])
    return buf.getvalue()


def export_tabular(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, val in enumerate(row):
            if i < len(widths):
                widths[i] = max(widths[i], len(val))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(val.ljust(widths[i]) for i, val in enumerate(row)))
    return "\n".join(lines) + "\n"


def export_html_horizontal(headers: Sequence[str], rows: Sequence[Sequence[str]], title: str = "AirScope Report") -> str:
    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    tr_list: list[str] = []
    for row in rows:
        tds = "".join(f"<td>{html.escape(v)}</td>" for v in row)
        tr_list.append(f"<tr>{tds}</tr>")
    return (
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        f"<title>{html.escape(title)}</title>\n"
        "<style>"
        "body{font-family:'Segoe UI',sans-serif;font-size:13px;background:#f8fafc;color:#0f172a;padding:20px;}"
        "h1{font-size:18px;margin-bottom:12px;}"
        "table{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,0.08);}"
        "th,td{border:1px solid #e2e8f0;padding:6px 10px;text-align:left;white-space:nowrap;}"
        "th{background:#f1f5f9;font-weight:600;}"
        "tr:nth-child(even){background:#f8fafc;}"
        "</style>\n</head>\n<body>\n"
        f"<h1>{html.escape(title)}</h1>\n"
        f"<table><thead><tr>{th}</tr></thead><tbody>\n"
        + "\n".join(tr_list)
        + "\n</tbody></table>\n</body>\n</html>\n"
    )


def export_html_vertical(headers: Sequence[str], rows: Sequence[Sequence[str]], title: str = "AirScope Report") -> str:
    tables: list[str] = []
    for idx, row in enumerate(rows, 1):
        trs = "".join(
            f"<tr><th>{html.escape(h)}</th><td>{html.escape(v)}</td></tr>"
            for h, v in zip(headers, row)
        )
        tables.append(f"<h2>Item {idx}</h2><table><tbody>{trs}</tbody></table>")
    return (
        "<!DOCTYPE html>\n<html lang='en'>\n<head>\n<meta charset='utf-8'>\n"
        f"<title>{html.escape(title)}</title>\n"
        "<style>"
        "body{font-family:'Segoe UI',sans-serif;font-size:13px;background:#f8fafc;color:#0f172a;padding:20px;}"
        "h2{font-size:15px;margin-top:20px;}"
        "table{border-collapse:collapse;width:100%;max-width:720px;background:#fff;margin-bottom:16px;}"
        "th,td{border:1px solid #e2e8f0;padding:6px 10px;text-align:left;}"
        "th{background:#f1f5f9;width:220px;font-weight:600;}"
        "</style>\n</head>\n<body>\n"
        f"<h1>{html.escape(title)}</h1>\n"
        + "\n".join(tables)
        + "\n</body>\n</html>\n"
    )


def export_xml(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    root = ET.Element("wifi_networks")
    for row in rows:
        item = ET.SubElement(root, "item")
        for h, val in zip(headers, row):
            tag = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in h.lower()).strip("_")
            if not tag or tag[0].isdigit():
                tag = "col_" + tag
            el = ET.SubElement(item, tag)
            el.text = val
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def export_json(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    data = [{h: v for h, v in zip(headers, row)} for row in rows]
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def export_to_pcap(records: Sequence[NetworkRecord], output_path: Path | str) -> int:
    """Export selected access points to a Wireshark-compatible .pcap file.

    Uses Link-Layer Header Type 127 (LINKTYPE_IEEE802_11_RADIOTAP) and synthesizes
    a valid 802.11 Beacon frame containing each AP's BSSID, TSF, Beacon Period,
    Capability Info, and full raw Information Elements.
    """
    LINKTYPE_IEEE802_11_RADIOTAP = 127
    # Global PCAP header (little-endian magic 0xA1B2C3D4)
    pcap_global = struct.pack(
        "<IHHiIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        65535,
        LINKTYPE_IEEE802_11_RADIOTAP,
    )

    out = bytearray(pcap_global)
    base_ts = time.time()

    for idx, rec in enumerate(records):
        # Radiotap header: version(1), pad(1), len(2)=14, present(4)=Channel(bit3)+DBM_ANTSIGNAL(bit5)
        freq_mhz = max(2412, min(7115, rec.frequency_khz // 1000))
        chan_flags = 0x0140 if freq_mhz >= 5000 else 0x00A0
        rssi_byte = max(-128, min(127, rec.rssi))
        present = (1 << 3) | (1 << 5)
        radiotap = struct.pack("<BBHIHHbB", 0, 0, 14, present, freq_mhz, chan_flags, rssi_byte, 0)

        # 802.11 Beacon Management Frame Header (24 bytes)
        frame_ctrl = 0x0080  # Type 0 (Mgmt), Subtype 8 (Beacon)
        duration = 0
        dst_addr = b"\xff\xff\xff\xff\xff\xff"
        src_addr = rec.bssid_bytes[:6].ljust(6, b"\x00")
        bssid = src_addr
        seq_ctrl = (idx & 0x0FFF) << 4
        mac_hdr = struct.pack("<HH", frame_ctrl, duration) + dst_addr + src_addr + bssid + struct.pack("<H", seq_ctrl)

        # Fixed parameters (12 bytes): Timestamp (8), Beacon Interval (2), Capability (2)
        fixed_params = struct.pack("<QHH", rec.tsf_timestamp, rec.beacon_period or 100, rec.capability_info)

        # Tagged parameters (raw IEs; ensure SSID IE 0 is present if raw_ie_blob is empty)
        ie_bytes = rec.raw_ie_blob
        if not ie_bytes:
            ie_bytes = bytes([0, len(rec.ssid_raw)]) + rec.ssid_raw

        packet = radiotap + mac_hdr + fixed_params + ie_bytes
        ts_sec = int(base_ts)
        ts_usec = int((base_ts - ts_sec) * 1_000_000) + idx * 1000
        pkt_hdr = struct.pack("<IIII", ts_sec, ts_usec % 1_000_000, len(packet), len(packet))
        out += pkt_hdr + packet

    Path(output_path).write_bytes(bytes(out))
    return len(records)


def write_export(fmt: str, headers: Sequence[str], rows: Sequence[Sequence[str]], path: str) -> str:
    """Render export string and optionally write to path (empty path => return string for stdout)."""
    fmt_l = fmt.lower()
    if fmt_l in ("txt", "text", "stext"):
        content = export_text(headers, rows)
    elif fmt_l in ("tab", "tsv", "stab"):
        content = export_delimited(headers, rows, delimiter="\t")
    elif fmt_l in ("csv", "comma", "scomma"):
        content = export_delimited(headers, rows, delimiter=",")
    elif fmt_l in ("tabular", "stabular"):
        content = export_tabular(headers, rows)
    elif fmt_l in ("html", "shtml"):
        content = export_html_horizontal(headers, rows)
    elif fmt_l in ("verhtml", "sverhtml"):
        content = export_html_vertical(headers, rows)
    elif fmt_l in ("xml", "sxml"):
        content = export_xml(headers, rows)
    elif fmt_l in ("json", "sjson"):
        content = export_json(headers, rows)
    else:
        content = export_text(headers, rows)

    if path:
        Path(path).write_text(content, encoding="utf-8")
    return content
