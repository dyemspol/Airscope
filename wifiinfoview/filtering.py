"""Filtering, multi-column sorting, and 11 Summary Mode aggregators."""

from __future__ import annotations

import fnmatch
from collections import defaultdict
from datetime import datetime, timezone
from typing import Sequence

from .ie_parser import get_affected_channels
from .models import (
    AppConfig,
    DisplayMode,
    NetworkRecord,
    SummaryRow,
    get_record_value,
)


def _parse_channel_filter(expr: str) -> set[int]:
    result: set[int] = set()
    for part in expr.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                lo, hi = int(a.strip()), int(b.strip())
                result.update(range(min(lo, hi), max(lo, hi) + 1))
            except ValueError:
                pass
        else:
            try:
                result.add(int(part))
            except ValueError:
                pass
    return result


def _matches_wildcard_list(value: str, pattern_csv: str) -> bool:
    patterns = [p.strip() for p in pattern_csv.split(",") if p.strip()]
    if not patterns:
        return True
    val_l = value.lower()
    for p in patterns:
        if fnmatch.fnmatch(val_l, p.lower()):
            return True
    return False


def filter_records(
    records: Sequence[NetworkRecord],
    cfg: AppConfig,
    quick_search: str = "",
) -> list[NetworkRecord]:
    """Apply Advanced Options filters + quick search to NetworkRecord list."""
    now_ts = datetime.now(timezone.utc).timestamp()
    allowed_channels = _parse_channel_filter(cfg.show_only_channels) if cfg.use_show_only_channels else set()
    q = quick_search.strip().lower()

    out: list[NetworkRecord] = []
    for rec in records:
        if cfg.use_show_only_detect_time:
            age = now_ts - rec.last_detection.timestamp()
            if age > cfg.show_only_detect_time:
                continue

        if cfg.use_show_only_detect_higher:
            if rec.detection_count <= cfg.show_only_detect_higher:
                continue

        if cfg.use_show_only_channels and allowed_channels:
            if rec.channel not in allowed_channels:
                continue

        if cfg.use_show_only_bssids and cfg.show_only_bssids.strip():
            mac_dash = rec.format_mac()
            mac_colon = mac_dash.replace("-", ":")
            mac_plain = mac_dash.replace("-", "")
            if not (
                _matches_wildcard_list(mac_dash, cfg.show_only_bssids)
                or _matches_wildcard_list(mac_colon, cfg.show_only_bssids)
                or _matches_wildcard_list(mac_plain, cfg.show_only_bssids)
            ):
                continue

        if cfg.use_show_only_ssids and cfg.show_only_ssids.strip():
            ssid = rec.format_ssid(cfg.ssid_encoding)
            if not _matches_wildcard_list(ssid, cfg.show_only_ssids):
                continue

        if cfg.use_signal_quality_range:
            if not (cfg.signal_quality_from <= rec.signal_quality <= cfg.signal_quality_to):
                continue

        if q:
            ssid = rec.format_ssid(cfg.ssid_encoding).lower()
            mac = rec.format_mac(cfg.mac_address_format).lower()
            haystack = (
                f"{ssid} {mac} {rec.ap_brand.lower()} {rec.company.lower()} {rec.phy_type.lower()} "
                f"{rec.security.lower()} {rec.router_model.lower()} {rec.router_name.lower()} "
                f"{rec.description.lower()} ch{rec.channel}"
            )
            if q not in haystack:
                continue

        out.append(rec)
    return out


def sort_records(
    records: list[NetworkRecord],
    sort_specs: Sequence[tuple[str, bool]],
    cfg: AppConfig,
) -> list[NetworkRecord]:
    """Stable multi-column sort (supporting Shift+click secondary sorting)."""
    if not sort_specs:
        return list(records)
    result = list(records)
    # Apply from least-significant to most-significant sort key (Python sort is Timsort/stable)
    for key, descending in reversed(sort_specs):
        result.sort(
            key=lambda r: get_record_value(
                r, key, cfg.mac_address_format, cfg.ssid_encoding, cfg.show_time_in_gmt
            )[1],
            reverse=descending,
        )
    return result


def build_summary_rows(
    records: Sequence[NetworkRecord],
    mode: DisplayMode,
) -> list[SummaryRow]:
    """Aggregate filtered networks into one of the 11 Summary Modes."""
    total = len(records)
    if total == 0:
        return []

    buckets: dict[str, list[int]] = defaultdict(list)

    for rec in records:
        q = rec.signal_quality
        if mode == DisplayMode.CHANNELS_SUMMARY:
            buckets[f"Channel {rec.channel}"].append(q)
        elif mode == DisplayMode.AFFECTED_CHANNELS_SUMMARY:
            for ch in get_affected_channels(rec.channel, rec.channel_width, rec.frequency_khz):
                buckets[f"Channel {ch}"].append(q)
        elif mode == DisplayMode.COMPANIES_SUMMARY:
            buckets[rec.company or "(Unknown)"].append(q)
        elif mode == DisplayMode.PHY_TYPES_SUMMARY:
            buckets[rec.phy_type or "(Unknown)"].append(q)
        elif mode == DisplayMode.MAX_SPEED_SUMMARY:
            lbl = f"{int(rec.max_speed)} Mbps" if rec.max_speed == int(rec.max_speed) else f"{rec.max_speed:.1f} Mbps"
            buckets[lbl if rec.max_speed > 0 else "(Unknown)"].append(q)
        elif mode == DisplayMode.ROUTER_MODEL_SUMMARY:
            buckets[rec.router_model or "(Not Specified)"].append(q)
        elif mode == DisplayMode.ROUTER_NAME_SUMMARY:
            buckets[rec.router_name or "(Not Specified)"].append(q)
        elif mode == DisplayMode.SIGNAL_QUALITY_SUMMARY:
            lo = (q // 10) * 10
            hi = min(100, lo + 9 if lo < 100 else 100)
            buckets[f"{lo}% - {hi}%"].append(q)
        elif mode == DisplayMode.BSS_TYPE_SUMMARY:
            buckets[rec.bss_type].append(q)
        elif mode == DisplayMode.SECURITY_SUMMARY:
            buckets[rec.security or "Open"].append(q)
        elif mode == DisplayMode.WPS_SUMMARY:
            buckets[rec.wps_support or "No WPS"].append(q)

    rows: list[SummaryRow] = []
    for grp, quals in buckets.items():
        cnt = len(quals)
        pct = (cnt / total) * 100.0
        rows.append(
            SummaryRow(
                group_name=grp,
                networks_count=cnt,
                percent=pct,
                avg_signal_quality=sum(quals) / cnt,
                min_signal_quality=min(quals),
                max_signal_quality=max(quals),
            )
        )
    return rows


def sort_summary_rows(
    rows: list[SummaryRow],
    sort_specs: Sequence[tuple[str, bool]],
) -> list[SummaryRow]:
    if not sort_specs:
        return list(rows)
    result = list(rows)
    for key, descending in reversed(sort_specs):
        def _key_fn(r: SummaryRow, k: str = key):
            if k == "group_name":
                # Natural sort for "Channel 6" vs "Channel 11"
                if r.group_name.startswith("Channel "):
                    try:
                        return (0, int(r.group_name.split()[1]), "")
                    except ValueError:
                        pass
                return (1, 0, r.group_name.lower())
            return getattr(r, k, 0)

        result.sort(key=_key_fn, reverse=descending)
    return result
