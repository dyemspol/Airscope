"""802.11 Wi-Fi Information Element (IE) parser and decoder.

Parses raw IE blobs from Windows WLAN_BSS_ENTRY into structured fields:
- Full IE list with names, descriptions, and formatted Hex + ASCII dumps
- Multi-PHY detection (802.11a/b/g/n/ac/ax/be)
- Channel, Channel Width (20/40/80/160/320 MHz), and Channels Range (2.4/5/6 GHz)
- Security (Open, WEP, WPA, WPA2, WPA3-SAE, Enterprise) and Cipher (TKIP, CCMP, GCMP)
- WPS Status (Configured, Not Configured, Locked), Router Name, Router Model
- BSS Load (Stations Count, Channel Utilization %)
- 802.11d Country Code & supported 802.11 Standards (d/e/h/i/k/r/v/w)
- Maximum Speed estimation (Mbps)
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .models import InformationElement

# Standard IEEE 802.11 Information Element names (ID -> (Name, Description))
IE_CATALOG: dict[int, tuple[str, str]] = {
    0: ("SSID", "Service Set Identifier (Network Name)"),
    1: ("Supported Rates", "Basic and supported data rates"),
    2: ("FH Parameter Set", "Frequency-Hopping parameter set"),
    3: ("DS Parameter Set", "Direct-Sequence current channel number"),
    4: ("CF Parameter Set", "Contention-Free parameter set"),
    5: ("TIM", "Traffic Indication Map"),
    6: ("IBSS Parameter Set", "Independent BSS (Ad-Hoc) ATIM window"),
    7: ("Country", "802.11d Country string and regulatory constraints"),
    8: ("Hopping Pattern Parameters", "FH hopping pattern parameters"),
    9: ("Hopping Pattern Table", "FH hopping pattern table"),
    10: ("Request", "Request for specific information elements"),
    11: ("BSS Load", "802.11e Station count, channel utilization, and admission capacity"),
    12: ("EDCA Parameter Set", "Enhanced Distributed Channel Access QoS parameters"),
    13: ("TSPEC", "Traffic Specification"),
    14: ("TCLAS", "Traffic Classification"),
    15: ("Schedule", "QoS schedule"),
    16: ("Challenge Text", "Shared-key authentication challenge text"),
    32: ("Power Constraint", "802.11h Local maximum transmit power constraint"),
    33: ("Power Capability", "802.11h Min/max transmit power capability"),
    34: ("TPC Request", "Transmit Power Control request"),
    35: ("TPC Report", "802.11h Transmit Power and link margin report"),
    36: ("Supported Channels", "802.11h List of supported channels"),
    37: ("Channel Switch Announcement", "802.11h Upcoming channel switch notice"),
    38: ("Measurement Request", "Radio measurement request"),
    39: ("Measurement Report", "Radio measurement report"),
    40: ("Quiet", "802.11h Quiet interval for radar detection"),
    41: ("IBSS DFS", "IBSS Dynamic Frequency Selection"),
    42: ("ERP Information", "802.11g Extended Rate PHY protection flags"),
    43: ("TS Delay", "Traffic Stream delay"),
    44: ("TCLAS Processing", "TCLAS processing"),
    45: ("HT Capabilities", "802.11n High Throughput capabilities and MCS set"),
    46: ("QoS Capability", "802.11e Quality of Service capability"),
    48: ("RSN Information", "802.11i Robust Security Network (WPA2/WPA3) ciphers and AKMs"),
    50: ("Extended Supported Rates", "Additional supported data rates"),
    51: ("AP Channel Report", "802.11k List of channels where APs may be found"),
    52: ("Neighbor Report", "802.11k Neighbor AP report"),
    54: ("Mobility Domain", "802.11r Fast BSS Transition mobility domain"),
    55: ("Fast BSS Transition", "802.11r Fast roaming parameters"),
    56: ("Timeout Interval", "802.11w Reassociation / SA Query timeout"),
    59: ("Supported Operating Classes", "Supported regulatory operating classes"),
    60: ("Extended Channel Switch", "Extended channel switch announcement"),
    61: ("HT Operation", "802.11n Primary channel, secondary offset, and width"),
    62: ("Secondary Channel Offset", "40 MHz secondary channel offset"),
    66: ("Measurement Pilot Transmission", "802.11k Measurement pilot"),
    70: ("RM Enabled Capabilities", "802.11k Radio Measurement enabled capabilities"),
    71: ("Multiple BSSID", "Multiple BSSID advertisement"),
    72: ("20/40 BSS Coexistence", "20/40 MHz BSS coexistence management"),
    74: ("Overlapping BSS Scan Parameters", "20/40 MHz OBSS scan parameters"),
    90: ("Time Advertisement", "802.11p/v Time advertisement"),
    107: ("Interworking", "802.11u HotSpot 2.0 / Passpoint interworking"),
    108: ("Advertisement Protocol", "802.11u Advertisement protocol"),
    110: ("QoS Map", "802.11u DSCP to User Priority mapping"),
    111: ("Roaming Consortium", "802.11u Passpoint roaming consortium"),
    114: ("Mesh ID", "802.11s Mesh network identifier"),
    127: ("Extended Capabilities", "Extended 802.11 capabilities (802.11v BSS Transition, etc.)"),
    133: ("Cisco CCX1", "Cisco Compatible Extensions v1 (AP Name / Load)"),
    191: ("VHT Capabilities", "802.11ac Very High Throughput capabilities and MCS"),
    192: ("VHT Operation", "802.11ac Channel width and center frequency segments"),
    193: ("Extended BSS Load", "Extended BSS Load"),
    194: ("Wide Bandwidth Channel Switch", "802.11ac Wide bandwidth channel switch"),
    195: ("Transmit Power Envelope", "802.11ac/ax Maximum transmit power envelope"),
    196: ("Channel Switch Wrapper", "802.11ac Channel switch wrapper"),
    221: ("Vendor Specific", "Vendor-specific extension (WPA, WMM, WPS, proprietary)"),
    244: ("RSN Extension", "802.11 RSNX (WPA3 SAE H2E, Protected TWT)"),
}

# Element ID Extension (Element ID = 255) for 802.11ax (HE) & 802.11be (EHT)
EXT_IE_CATALOG: dict[int, tuple[str, str]] = {
    35: ("HE Capabilities", "802.11ax High Efficiency MAC/PHY capabilities & HE-MCS/NSS set"),
    36: ("HE Operation", "802.11ax HE operation parameters, BSS color, and 6 GHz operation"),
    37: ("UORA Parameter Set", "802.11ax Uplink OFDMA Random Access parameters"),
    38: ("MU EDCA Parameter Set", "802.11ax Multi-User EDCA QoS parameters"),
    39: ("Spatial Reuse Parameter Set", "802.11ax Spatial Reuse / OBSS PD parameters"),
    40: ("NDP Feedback Report Parameter", "802.11ax NDP feedback report"),
    41: ("BSS Color Change Announcement", "802.11ax BSS color change notice"),
    42: ("Quiet Time Period Setup", "802.11ax Quiet time period"),
    55: ("HE 6 GHz Band Capabilities", "802.11ax 6 GHz band capabilities"),
    59: ("Supported HE-MCS and NSS Set", "802.11ax Supported HE-MCS and spatial streams"),
    106: ("EHT Operation", "802.11be Extremely High Throughput operation (up to 320 MHz)"),
    107: ("Multi-Link", "802.11be Multi-Link Operation (MLO)"),
    108: ("EHT Capabilities", "802.11be Extremely High Throughput capabilities"),
}

_CIPHER_SUITE_MAP: dict[int, str] = {
    1: "WEP-40",
    2: "TKIP",
    4: "CCMP",
    5: "WEP-104",
    8: "GCMP-128",
    9: "GCMP-256",
    10: "CCMP-256",
}

_AKM_SUITE_MAP: dict[int, str] = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    8: "SAE",
    9: "FT-SAE",
    11: "802.1X-SuiteB",
    12: "802.1X-SuiteB-192",
    18: "OWE",
}


def freq_khz_to_channel(freq_khz: int) -> int:
    """Convert center frequency in kHz to IEEE 802.11 channel number (2.4 / 5 / 6 GHz)."""
    freq_mhz = freq_khz // 1000
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5170 <= freq_mhz <= 5895:
        return (freq_mhz - 5000) // 5
    if 5955 <= freq_mhz <= 7115:
        return (freq_mhz - 5950) // 5
    if freq_mhz == 5935:
        return 2
    return 0


def compute_channels_range(primary_ch: int, width_mhz: int, freq_khz: int, sec_offset: int = 0) -> str:
    """Compute the channels range string (e.g. '6', '1 - 5', '36 - 48', '36 - 64')."""
    if primary_ch <= 0:
        return ""
    if width_mhz <= 20:
        return str(primary_ch)

    freq_mhz = freq_khz // 1000
    # 2.4 GHz band
    if 2400 <= freq_mhz <= 2500:
        if width_mhz == 40:
            if sec_offset == 1:  # SCA (above)
                return f"{primary_ch} - {min(14, primary_ch + 4)}"
            if sec_offset == 3:  # SCB (below)
                return f"{max(1, primary_ch - 4)} - {primary_ch}"
            return f"{max(1, primary_ch - 2)} - {min(14, primary_ch + 2)}"
        return str(primary_ch)

    # 5 GHz band standard channel groups
    if 5000 <= freq_mhz <= 5900:
        groups_40 = [
            (36, 40), (44, 48), (52, 56), (60, 64),
            (100, 104), (108, 112), (116, 120), (124, 128),
            (132, 136), (140, 144), (149, 153), (157, 161), (165, 169),
        ]
        groups_80 = [
            (36, 48), (52, 64), (100, 112), (116, 128),
            (132, 144), (149, 161), (165, 177),
        ]
        groups_160 = [
            (36, 64), (100, 128), (149, 177),
        ]
        target = groups_40 if width_mhz == 40 else (groups_80 if width_mhz == 80 else groups_160)
        for lo, hi in target:
            if lo <= primary_ch <= hi:
                return f"{lo} - {hi}"
        span = (width_mhz // 20 - 1) * 4
        return f"{primary_ch} - {primary_ch + span}"

    # 6 GHz band (channels 1, 5, 9, ... spaced by 4)
    if freq_mhz >= 5925:
        n_ch = max(1, width_mhz // 20)
        block_span = n_ch * 4
        idx = (primary_ch - 1) // block_span
        lo = idx * block_span + 1
        hi = lo + (n_ch - 1) * 4
        return f"{lo} - {hi}"

    return str(primary_ch)


def get_affected_channels(primary_ch: int, width_mhz: int, freq_khz: int, sec_offset: int = 0) -> list[int]:
    """Return list of all channel numbers affected by this AP (for Affected Channels Summary)."""
    if primary_ch <= 0:
        return []
    freq_mhz = freq_khz // 1000
    if 2400 <= freq_mhz <= 2500:
        # 2.4 GHz 20 MHz channel spans +/- 2 channels; 40 MHz spans wider
        if width_mhz >= 40:
            if sec_offset == 1:
                lo, hi = max(1, primary_ch - 2), min(14, primary_ch + 6)
            elif sec_offset == 3:
                lo, hi = max(1, primary_ch - 6), min(14, primary_ch + 2)
            else:
                lo, hi = max(1, primary_ch - 4), min(14, primary_ch + 4)
        else:
            lo, hi = max(1, primary_ch - 2), min(14, primary_ch + 2)
        return list(range(lo, hi + 1))

    # 5 GHz / 6 GHz: step by 4
    ch_range = compute_channels_range(primary_ch, width_mhz, freq_khz, sec_offset)
    if " - " in ch_range:
        try:
            a, b = ch_range.split(" - ")
            return list(range(int(a), int(b) + 1, 4))
        except ValueError:
            pass
    return [primary_ch]


@dataclass
class ParsedIEInfo:
    elements: list[InformationElement]
    phy_type: str
    channel: int
    channel_width: int
    channels_range: str
    sec_offset: int
    security: str
    cipher: str
    wps_support: str
    router_name: str
    router_model: str
    max_speed: float
    standards: str
    stations_count: int | None
    channel_utilization: float | None
    country_code: str


def _parse_wps_tlvs(payload: bytes) -> tuple[str, str, str]:
    """Parse WPS Vendor-Specific IE (OUI 00:50:F2:04). Returns (wps_status, router_name, router_model)."""
    status = ""
    router_name = ""
    router_model = ""
    ap_setup_locked = False
    pos = 0
    n = len(payload)
    while pos + 4 <= n:
        attr_type, attr_len = struct.unpack_from(">HH", payload, pos)
        pos += 4
        if pos + attr_len > n:
            break
        val = payload[pos : pos + attr_len]
        pos += attr_len
        if attr_type == 0x1044 and attr_len >= 1:  # Wi-Fi Protected Setup State
            if val[0] == 1:
                status = "Not Configured"
            elif val[0] == 2:
                status = "Configured"
        elif attr_type == 0x1057 and attr_len >= 1:  # AP Setup Locked
            if val[0] != 0:
                ap_setup_locked = True
        elif attr_type == 0x1011:  # Device Name
            raw_rn = val.decode("utf-8", errors="replace").strip("\x00 ")
            router_name = "".join(c for c in raw_rn if ord(c) >= 32 and c != "\x7f")[:64]
        elif attr_type == 0x1023:  # Model Name
            raw_rm = val.decode("utf-8", errors="replace").strip("\x00 ")
            router_model = "".join(c for c in raw_rm if ord(c) >= 32 and c != "\x7f")[:64]
        elif attr_type == 0x1024 and not router_model:  # Model Number
            raw_rm = val.decode("utf-8", errors="replace").strip("\x00 ")
            router_model = "".join(c for c in raw_rm if ord(c) >= 32 and c != "\x7f")[:64]
    if ap_setup_locked:
        status = "Locked"
    return status, router_name, router_model


def _parse_rsn_or_wpa(data: bytes, is_wpa1: bool = False) -> tuple[list[str], list[str], bool]:
    """Parse RSN (IE 48) or WPA1 (Vendor IE) body. Returns (ciphers, akms, has_mfp)."""
    ciphers: list[str] = []
    akms: list[str] = []
    has_mfp = False
    if len(data) < 6:
        return ciphers, akms, has_mfp
    # version (2 bytes) + group cipher (4 bytes)
    pos = 6
    if pos + 2 > len(data):
        return ciphers, akms, has_mfp
    pairwise_count = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    for _ in range(pairwise_count):
        if pos + 4 > len(data):
            break
        ctype = data[pos + 3]
        cname = _CIPHER_SUITE_MAP.get(ctype)
        if cname and cname not in ciphers:
            ciphers.append(cname)
        pos += 4
    if pos + 2 > len(data):
        return ciphers, akms, has_mfp
    akm_count = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    for _ in range(akm_count):
        if pos + 4 > len(data):
            break
        atype = data[pos + 3]
        aname = _AKM_SUITE_MAP.get(atype)
        if aname and aname not in akms:
            akms.append(aname)
        pos += 4
    if not is_wpa1 and pos + 2 <= len(data):
        rsn_caps = struct.unpack_from("<H", data, pos)[0]
        if rsn_caps & 0x00C0:  # MFPR or MFPC (802.11w)
            has_mfp = True
    return ciphers, akms, has_mfp


def parse_ie_blob(
    raw_ie: bytes,
    freq_khz: int,
    capability_info: int = 0,
    fallback_phy: str = "",
) -> ParsedIEInfo:
    """Parse raw 802.11 IE bytes into structured Wi-Fi attributes + IE list."""
    elements: list[InformationElement] = []
    pos = 0
    n = len(raw_ie)

    has_erp = False
    has_ht = False
    has_vht = False
    has_he = False
    has_eht = False
    has_ofdm_rates = False
    has_dsss_rates = False
    max_legacy_rate = 0.0

    ds_channel = 0
    ht_primary_ch = 0
    sec_offset = 0
    channel_width = 20
    ht_streams = 1
    ht_sgi_20 = False
    ht_sgi_40 = False
    vht_width_code = 0
    vht_streams = 1
    he_width_mhz = 0
    eht_width_mhz = 0

    wpa1_ciphers: list[str] = []
    wpa1_akms: list[str] = []
    rsn_ciphers: list[str] = []
    rsn_akms: list[str] = []

    wps_status = ""
    router_name = ""
    router_model = ""
    stations_count: int | None = None
    channel_utilization: float | None = None
    country_code = ""
    standards_set: set[str] = set()

    while pos + 2 <= n:
        eid = raw_ie[pos]
        elen = raw_ie[pos + 1]
        pos += 2
        if pos + elen > n:
            elen = n - pos
        data = raw_ie[pos : pos + elen]
        pos += elen

        ext_id: int | None = None
        if eid == 255 and len(data) >= 1:
            ext_id = data[0]
            ext_body = data[1:]
            name, desc = EXT_IE_CATALOG.get(ext_id, (f"Extension IE {ext_id}", "IEEE 802.11 Extension Element"))
        else:
            ext_body = b""
            name, desc = IE_CATALOG.get(eid, (f"Element {eid}", "IEEE 802.11 Information Element"))

        # Refine Vendor Specific (221) name & description
        if eid == 221 and len(data) >= 4:
            oui = data[:3]
            vtype = data[3]
            if oui == b"\x00\x50\xf2":
                if vtype == 1:
                    name, desc = "Microsoft WPA", "WPA1 Robust Security Network element"
                    c, a, _ = _parse_rsn_or_wpa(data[4:], is_wpa1=True)
                    wpa1_ciphers.extend(x for x in c if x not in wpa1_ciphers)
                    wpa1_akms.extend(x for x in a if x not in wpa1_akms)
                elif vtype == 2:
                    name, desc = "Microsoft WMM / WME", "Wi-Fi Multimedia QoS parameters (802.11e)"
                    standards_set.add("802.11e")
                elif vtype == 4:
                    name, desc = "Microsoft WPS", "Wi-Fi Protected Setup information"
                    ws, rn, rm = _parse_wps_tlvs(data[4:])
                    if ws:
                        wps_status = ws
                    if rn:
                        router_name = rn
                    if rm:
                        router_model = rm
            elif oui == b"\x50\x6f\x9a":
                if vtype == 9:
                    name, desc = "Wi-Fi Alliance P2P", "Wi-Fi Direct Peer-to-Peer"
                elif vtype == 16:
                    name, desc = "Wi-Fi Alliance Hotspot 2.0", "Passpoint / HS2.0 Indication"
                elif vtype == 28:
                    name, desc = "Wi-Fi Alliance OWE", "Opportunistic Wireless Encryption Transition"
            elif oui == b"\x00\x0c\x43":
                name, desc = "Ralink / MediaTek", "Vendor-specific Ralink/MediaTek element"
            elif oui == b"\x00\x10\x18":
                name, desc = "Broadcom", "Vendor-specific Broadcom element"
            elif oui == b"\x00\x03\x7f":
                name, desc = "Atheros / Qualcomm", "Vendor-specific Qualcomm Atheros element"
            elif oui == b"\x8c\xfd\xf0":
                name, desc = "Qualcomm", "Vendor-specific Qualcomm element"

        elements.append(
            InformationElement(
                element_id=eid,
                ext_id=ext_id,
                length=elen,
                name=name,
                description=desc,
                raw_data=data,
            )
        )

        # Decode key elements
        if eid in (1, 50):  # Supported Rates / Extended Supported Rates
            for b in data:
                rate_mbps = (b & 0x7F) * 0.5
                if rate_mbps > max_legacy_rate:
                    max_legacy_rate = rate_mbps
                if rate_mbps in (1.0, 2.0, 5.5, 11.0):
                    has_dsss_rates = True
                if rate_mbps in (6.0, 9.0, 12.0, 18.0, 24.0, 36.0, 48.0, 54.0):
                    has_ofdm_rates = True
        elif eid == 3 and len(data) >= 1:
            ds_channel = data[0]
        elif eid == 7 and len(data) >= 2:
            standards_set.add("802.11d")
            cc = data[:2].decode("ascii", errors="ignore").strip()
            if cc.isalpha():
                country_code = cc.upper()
        elif eid == 11 and len(data) >= 3:
            standards_set.add("802.11e")
            stations_count = struct.unpack_from("<H", data, 0)[0]
            channel_utilization = (data[2] / 255.0) * 100.0
        elif eid in (12, 46):
            standards_set.add("802.11e")
        elif eid in (32, 33, 35, 36, 37, 40):
            standards_set.add("802.11h")
        elif eid == 42:
            has_erp = True
        elif eid == 45 and len(data) >= 26:  # HT Capabilities (802.11n)
            has_ht = True
            ht_cap_info = struct.unpack_from("<H", data, 0)[0]
            if ht_cap_info & 0x0002:
                channel_width = max(channel_width, 40)
            ht_sgi_20 = bool(ht_cap_info & 0x0020)
            ht_sgi_40 = bool(ht_cap_info & 0x0040)
            mcs = data[3:7]
            streams = sum(1 for byte in mcs if byte != 0)
            ht_streams = max(1, streams)
        elif eid == 48:  # RSN (802.11i)
            standards_set.add("802.11i")
            c, a, mfp = _parse_rsn_or_wpa(data, is_wpa1=False)
            rsn_ciphers.extend(x for x in c if x not in rsn_ciphers)
            rsn_akms.extend(x for x in a if x not in rsn_akms)
            if mfp:
                standards_set.add("802.11w")
        elif eid in (51, 52, 66, 70):
            standards_set.add("802.11k")
        elif eid in (54, 55):
            standards_set.add("802.11r")
        elif eid == 56:
            standards_set.add("802.11w")
        elif eid == 61 and len(data) >= 2:  # HT Operation
            has_ht = True
            ht_primary_ch = data[0]
            sec_offset = data[1] & 0x03
            sta_ch_width = (data[1] >> 2) & 0x01
            if sta_ch_width == 1 and sec_offset in (1, 3):
                channel_width = max(channel_width, 40)
            elif sta_ch_width == 0:
                channel_width = 20
        elif eid in (107, 108, 110, 111):
            standards_set.add("802.11u")
        elif eid == 127 and len(data) >= 3:
            if data[2] & 0x08:  # BSS Transition
                standards_set.add("802.11v")
        elif eid == 133 and len(data) >= 26 and not router_name:
            # Cisco AP Name in CCX1 IE
            try:
                cname = data[10:26].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
                if cname:
                    router_name = cname
            except Exception:
                pass
        elif eid == 191 and len(data) >= 12:  # VHT Capabilities (802.11ac)
            has_vht = True
            vht_cap = struct.unpack_from("<I", data, 0)[0]
            supp_w = (vht_cap >> 2) & 0x03
            if supp_w in (1, 2):
                channel_width = max(channel_width, 160)
            rx_mcs_map = struct.unpack_from("<H", data, 4)[0]
            streams = 0
            for s in range(8):
                if ((rx_mcs_map >> (s * 2)) & 0x03) != 3:
                    streams += 1
            vht_streams = max(1, streams)
        elif eid == 192 and len(data) >= 3:  # VHT Operation
            has_vht = True
            vht_width_code = data[0]
            ccfs0 = data[1]
            ccfs1 = data[2]
            if vht_width_code == 1:
                if ccfs1 != 0 and abs(ccfs1 - ccfs0) == 8:
                    channel_width = 160
                else:
                    channel_width = max(channel_width, 80)
            elif vht_width_code in (2, 3):
                channel_width = 160
        elif eid == 255 and ext_id is not None:
            if ext_id == 35:  # HE Capabilities (802.11ax)
                has_he = True
            elif ext_id == 36:  # HE Operation
                has_he = True
                if len(ext_body) >= 6:
                    he_ops = struct.unpack_from("<I", ext_body, 0)[0]
                    # 6 GHz Operation Info Present bit (bit 17)
                    if he_ops & (1 << 17):
                        # Locate 6 GHz op info control byte if present
                        offset = 6
                        if he_ops & (1 << 14):  # VHT op info present
                            offset += 3
                        if he_ops & (1 << 15):  # Co-Hosted BSS
                            offset += 1
                        if offset + 2 <= len(ext_body):
                            ctrl = ext_body[offset + 1]
                            w_code = ctrl & 0x03
                            he_width_mhz = {0: 20, 1: 40, 2: 80, 3: 160}.get(w_code, 80)
            elif ext_id in (106, 108):  # EHT Operation / Capabilities (802.11be)
                has_eht = True
                if ext_id == 106 and len(ext_body) >= 6:
                    eht_ops = ext_body[0]
                    if eht_ops & 0x01:
                        ctrl = ext_body[5]
                        w_code = ctrl & 0x07
                        eht_width_mhz = {0: 20, 1: 40, 2: 80, 3: 160, 4: 320}.get(w_code, 160)

    # Finalize channel width
    if eht_width_mhz:
        channel_width = max(channel_width, eht_width_mhz)
    elif he_width_mhz:
        channel_width = max(channel_width, he_width_mhz)

    # Channel number
    channel = freq_khz_to_channel(freq_khz)
    if channel == 0:
        channel = ht_primary_ch or ds_channel

    channels_range = compute_channels_range(channel, channel_width, freq_khz, sec_offset)

    # Determine multi-PHY string (e.g. 802.11g/n, 802.11n/ac, 802.11n/ac/ax, 802.11ax/be)
    is_5ghz_or_6ghz = freq_khz >= 4900000
    phys: list[str] = []
    if not is_5ghz_or_6ghz:
        if has_dsss_rates and not has_erp and not has_ht:
            phys.append("b")
        if has_erp or has_ofdm_rates:
            phys.append("g")
    else:
        if freq_khz < 5925000 and not has_ht and not has_vht and not has_he and not has_eht:
            phys.append("a")
    if has_ht:
        phys.append("n")
    if has_vht:
        phys.append("ac")
    if has_he:
        phys.append("ax")
    if has_eht:
        phys.append("be")

    if phys:
        phy_type = "802.11" + "/".join(phys)
    elif fallback_phy:
        phy_type = fallback_phy
    else:
        phy_type = "802.11a" if is_5ghz_or_6ghz else "802.11g"

    # Security & Cipher
    privacy_bit = bool(capability_info & 0x0010)
    sec_parts: list[str] = []
    if wpa1_akms or wpa1_ciphers:
        if any("802.1X" in a for a in wpa1_akms):
            sec_parts.append("WPA-Enterprise")
        else:
            sec_parts.append("WPA-PSK")
    if rsn_akms or rsn_ciphers:
        has_sae = any("SAE" in a for a in rsn_akms)
        has_psk = any(a in ("PSK", "FT-PSK", "PSK-SHA256") for a in rsn_akms)
        has_ent = any("802.1X" in a for a in rsn_akms)
        has_owe = "OWE" in rsn_akms
        if has_psk and has_sae:
            sec_parts.append("WPA2/WPA3-PSK")
        elif has_sae:
            sec_parts.append("WPA3-SAE")
        elif has_psk:
            sec_parts.append("WPA2-PSK")
        elif has_ent:
            sec_parts.append("WPA2-Enterprise")
        elif has_owe:
            sec_parts.append("OWE")
        else:
            sec_parts.append("WPA2")

    if sec_parts:
        security = " / ".join(sec_parts)
    elif privacy_bit:
        security = "WEP"
    else:
        security = "Open"

    all_ciphers: list[str] = []
    for c in wpa1_ciphers + rsn_ciphers:
        if c not in all_ciphers:
            all_ciphers.append(c)
    if all_ciphers:
        cipher = "+".join(all_ciphers)
    elif privacy_bit:
        cipher = "WEP"
    else:
        cipher = "None"

    # Estimate Maximum Speed (Mbps)
    max_speed = max_legacy_rate
    if has_eht:
        base = {20: 144.1, 40: 288.2, 80: 600.5, 160: 1201.0, 320: 2402.0}.get(channel_width, 1201.0)
        max_speed = round(base * max(vht_streams, ht_streams, 2), 1)
    elif has_he:
        base = {20: 143.4, 40: 286.8, 80: 600.4, 160: 1201.0}.get(channel_width, 600.4)
        max_speed = round(base * max(vht_streams, ht_streams), 1)
    elif has_vht:
        base = {20: 86.7, 40: 200.0, 80: 433.3, 160: 866.7}.get(channel_width, 433.3)
        max_speed = round(base * vht_streams, 1)
    elif has_ht:
        if channel_width >= 40:
            per_stream = 150.0 if ht_sgi_40 else 135.0
        else:
            per_stream = 72.2 if ht_sgi_20 else 65.0
        max_speed = round(per_stream * ht_streams, 1)

    standards = ", ".join(sorted(standards_set))

    return ParsedIEInfo(
        elements=elements,
        phy_type=phy_type,
        channel=channel,
        channel_width=channel_width,
        channels_range=channels_range,
        sec_offset=sec_offset,
        security=security,
        cipher=cipher,
        wps_support=wps_status,
        router_name=router_name,
        router_model=router_model,
        max_speed=max_speed,
        standards=standards,
        stations_count=stations_count,
        channel_utilization=channel_utilization,
        country_code=country_code,
    )


def format_hex_dump(data: bytes, bytes_per_line: int = 16) -> str:
    """Format binary bytes as classic WifiInfoView / Wireshark hex + ASCII dump."""
    if not data:
        return "0000  (empty)"
    lines: list[str] = []
    for offset in range(0, len(data), bytes_per_line):
        chunk = data[offset : offset + bytes_per_line]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04X}  {hex_part:<{bytes_per_line * 3 - 1}}  {ascii_part}")
    return "\n".join(lines)
