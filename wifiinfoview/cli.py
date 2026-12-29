"""Command-line interface matching WifiInfoView v3.00 switches.

Supported flags:
  /ConnectAP <SSID> [BSSID] [Profile] [Adapter]
  /cfg <Filename>
  /NumberOfScans <N>
  /stext /stab /scomma /stabular /shtml /sverhtml /sxml /sjson <Filename | "">
  /sort <column> (multiple allowed, ~ prefix for descending)
  /nosort
  /UseOnlyAdapter <0|1>
  /NetworkAdapter <GUID>
  /SortOnEveryUpdate <0|1>
  /MacAddressFormat <1-3>
  /DisplayMode <1-12>
  /UpdateRate <1-4>
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from .config import load_config, load_mac_descriptions
from .exporters import write_export
from .filtering import build_summary_rows, filter_records, sort_records, sort_summary_rows
from .models import (
    FULL_COLUMNS,
    SUMMARY_COLUMNS,
    AppConfig,
    DisplayMode,
    MacFormat,
    NetworkRecord,
    UpdateRate,
    get_record_value,
)
from .wlan_api import WlanScanner, assign_mac_groups, generate_demo_networks

SAVE_FLAGS = {
    "/stext": "stext",
    "/stab": "stab",
    "/scomma": "scomma",
    "/stabular": "stabular",
    "/shtml": "shtml",
    "/sverhtml": "sverhtml",
    "/sxml": "sxml",
    "/sjson": "sjson",
}


def parse_cli_and_maybe_run(argv: list[str]) -> tuple[bool, AppConfig, Path | None]:
    """Parse NirSoft-style CLI options.

    Returns (handled_headless, cfg, cfg_path).
    If handled_headless is True, the caller should exit immediately without launching the GUI.
    """
    cfg_path: Path | None = None
    # First pass: check /cfg
    i = 0
    while i < len(argv):
        if argv[i].lower() == "/cfg" and i + 1 < len(argv):
            p = Path(argv[i + 1])
            cfg_path = p if p.is_absolute() else (Path.cwd() / p)
            break
        i += 1

    cfg = load_config(cfg_path)

    save_actions: list[tuple[str, str]] = []
    sort_args: list[str] = []
    no_sort = False
    num_scans = 1
    connect_ap_args: list[str] | None = None

    i = 0
    while i < len(argv):
        arg = argv[i]
        low = arg.lower()

        if low == "/cfg" and i + 1 < len(argv):
            i += 2
            continue
        if low == "/connectap":
            connect_ap_args = []
            i += 1
            while i < len(argv) and not argv[i].startswith("/"):
                connect_ap_args.append(argv[i])
                i += 1
            continue
        if low in SAVE_FLAGS:
            if i + 1 < len(argv) and not argv[i + 1].startswith("/"):
                save_actions.append((SAVE_FLAGS[low], argv[i + 1]))
                i += 2
            else:
                save_actions.append((SAVE_FLAGS[low], ""))
                i += 1
            continue
        if low == "/numberofscans" and i + 1 < len(argv):
            try:
                num_scans = max(1, int(argv[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if low == "/sort" and i + 1 < len(argv):
            sort_args.append(argv[i + 1])
            i += 2
            continue
        if low == "/nosort":
            no_sort = True
            i += 1
            continue
        if low == "/useonlyadapter" and i + 1 < len(argv):
            cfg.use_only_adapter = argv[i + 1] == "1"
            i += 2
            continue
        if low == "/networkadapter" and i + 1 < len(argv):
            cfg.network_adapter = argv[i + 1]
            i += 2
            continue
        if low == "/sortoneveryupdate" and i + 1 < len(argv):
            cfg.sort_on_every_update = argv[i + 1] == "1"
            i += 2
            continue
        if low == "/macaddressformat" and i + 1 < len(argv):
            try:
                cfg.mac_address_format = MacFormat(int(argv[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if low == "/displaymode" and i + 1 < len(argv):
            try:
                cfg.display_mode = DisplayMode(int(argv[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if low == "/updaterate" and i + 1 < len(argv):
            try:
                cfg.update_rate = UpdateRate(int(argv[i + 1]))
            except ValueError:
                pass
            i += 2
            continue
        if low == "/demo":
            cfg.demo_mode = True
            i += 1
            continue
        i += 1

    # Handle /ConnectAP headless action
    if connect_ap_args is not None:
        if not connect_ap_args:
            print("Usage: /ConnectAP <SSID> [BSSID] [ProfileName] [NetworkAdapter]", file=sys.stderr)
            return True, cfg, cfg_path
        ssid = connect_ap_args[0]
        bssid = connect_ap_args[1] if len(connect_ap_args) > 1 else ""
        profile = connect_ap_args[2] if len(connect_ap_args) > 2 else ""
        adapter = connect_ap_args[3] if len(connect_ap_args) > 3 else ""
        ok, msg = WlanScanner().connect_ap(ssid, bssid, profile, adapter)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return True, cfg, cfg_path

    # Handle headless save actions
    if save_actions:
        scanner = WlanScanner()
        merged: dict[str, NetworkRecord] = {}
        mac_descs = load_mac_descriptions()

        for s_idx in range(num_scans):
            if cfg.demo_mode:
                recs, _ = generate_demo_networks()
            else:
                recs, _, err = scanner.scan_networks(
                    adapter_guid=cfg.network_adapter if cfg.use_only_adapter else "",
                    trigger_active_scan=True,
                )
                if err and not recs:
                    print(err, file=sys.stderr)
            for rec in recs:
                rec.description = mac_descs.get(rec.bssid_key, "")
                if rec.bssid_key in merged:
                    merged[rec.bssid_key].update_from(rec)
                else:
                    merged[rec.bssid_key] = rec
            if s_idx + 1 < num_scans:
                time.sleep(0.8)

        all_recs = list(merged.values())
        assign_mac_groups(all_recs)
        filtered = filter_records(all_recs, cfg)

        # Resolve CLI sort specs
        if no_sort:
            sort_specs: list[tuple[str, bool]] = []
        elif sort_args:
            sort_specs = _resolve_sort_args(sort_args, cfg.display_mode)
        else:
            sort_specs = cfg.sort_specs if cfg.display_mode == DisplayMode.FULL_DETAILS else cfg.summary_sort_specs

        if cfg.display_mode == DisplayMode.FULL_DETAILS:
            ordered = sort_records(filtered, sort_specs, cfg)
            cols = [c for c in FULL_COLUMNS if c.key in cfg.visible_columns] or FULL_COLUMNS
            headers = [c.title for c in cols]
            rows = [
                [
                    get_record_value(r, c.key, cfg.mac_address_format, cfg.ssid_encoding, cfg.show_time_in_gmt)[0]
                    for c in cols
                ]
                for r in ordered
            ]
        else:
            srows = build_summary_rows(filtered, cfg.display_mode)
            srows = sort_summary_rows(srows, sort_specs)
            headers = [c.title for c in SUMMARY_COLUMNS]
            rows = [
                [
                    sr.group_name,
                    str(sr.networks_count),
                    f"{sr.percent:.1f}%",
                    f"{sr.avg_signal_quality:.1f}%",
                    f"{sr.min_signal_quality}%",
                    f"{sr.max_signal_quality}%",
                ]
                for sr in srows
            ]

        for fmt, out_path in save_actions:
            content = write_export(fmt, headers, rows, out_path)
            if not out_path:
                sys.stdout.write(content)
        return True, cfg, cfg_path

    return False, cfg, cfg_path


def _resolve_sort_args(sort_args: list[str], mode: DisplayMode) -> list[tuple[str, bool]]:
    cols = FULL_COLUMNS if mode == DisplayMode.FULL_DETAILS else SUMMARY_COLUMNS
    specs: list[tuple[str, bool]] = []
    for raw in sort_args:
        desc = raw.startswith("~")
        token = raw[1:] if desc else raw
        if token.isdigit():
            idx = int(token)
            if 0 <= idx < len(cols):
                specs.append((cols[idx].key, desc))
        else:
            t_low = token.lower().replace(" ", "")
            for c in cols:
                if c.key.lower().replace("_", "") == t_low or c.title.lower().replace(" ", "") == t_low:
                    specs.append((c.key, desc))
                    break
    return specs
