"""Windows Native Wi-Fi API (wlanapi.dll) ctypes wrapper + AP connect + Demo generator.

Directly calls:
- WlanOpenHandle / WlanCloseHandle / WlanFreeMemory
- WlanEnumInterfaces
- WlanScan
- WlanGetNetworkBssList (provides full RSSI, LinkQuality, Frequency, TSF, and raw 802.11 IEs)
- WlanQueryInterface (for current connection BSSID)
- WlanConnect (connect to specific SSID + BSSID)
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import random
import subprocess
import uuid
from datetime import datetime, timedelta, timezone

from .ie_parser import parse_ie_blob
from .models import NetworkRecord, WirelessAdapter
from .oui_db import detect_ap_brand, lookup_vendor

# Windows Error Codes
ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_SERVICE_NOT_ACTIVE = 1062

# WLAN Constants
DOT11_BSS_TYPE_INFRASTRUCTURE = 1
DOT11_BSS_TYPE_INDEPENDENT = 2
DOT11_BSS_TYPE_ANY = 3

WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7
WLAN_CONNECTION_MODE_PROFILE = 0

INTERFACE_STATES: dict[int, str] = {
    0: "Not Ready",
    1: "Connected",
    2: "Ad-Hoc Network Formed",
    3: "Disconnecting",
    4: "Disconnected",
    5: "Associating",
    6: "Discovering",
    7: "Authenticating",
}

PHY_TYPE_NAMES: dict[int, str] = {
    1: "FHSS",
    2: "DSSS",
    3: "IR-Baseband",
    4: "802.11a",
    5: "High-Rate DSSS",
    6: "802.11g",
    7: "802.11n",
    8: "802.11ac",
    9: "802.11ad",
    10: "802.11ax",
    11: "802.11be",
}


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    def to_str(self) -> str:
        raw = bytes(self)
        return "{" + str(uuid.UUID(bytes_le=raw)).upper() + "}"

    @classmethod
    def from_str(cls, guid_str: str) -> GUID:
        u = uuid.UUID(guid_str.strip("{}"))
        return cls.from_buffer_copy(u.bytes_le)


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", ctypes.c_wchar * 256),
        ("isState", ctypes.c_uint32),
    ]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wt.DWORD),
        ("dwIndex", wt.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),
    ]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [
        ("uSSIDLength", ctypes.c_ulong),
        ("ucSSID", ctypes.c_ubyte * 32),
    ]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [
        ("uRateSetLength", ctypes.c_ulong),
        ("usRateSet", ctypes.c_ushort * 126),
    ]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", ctypes.c_ulong),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11BssType", ctypes.c_uint32),
        ("dot11BssPhyType", ctypes.c_uint32),
        ("lRssi", ctypes.c_long),
        ("uLinkQuality", ctypes.c_ulong),
        ("bInRegDomain", wt.BOOL),
        ("usBeaconPeriod", ctypes.c_ushort),
        ("ullTimestamp", ctypes.c_ulonglong),
        ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", ctypes.c_ushort),
        ("ulChCenterFrequency", ctypes.c_ulong),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", ctypes.c_ulong),
        ("ulIeSize", ctypes.c_ulong),
    ]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [
        ("dwTotalSize", wt.DWORD),
        ("dwNumberOfItems", wt.DWORD),
        ("wlanBssEntries", WLAN_BSS_ENTRY * 1),
    ]


class WLAN_ASSOCIATION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("dot11BssType", ctypes.c_uint32),
        ("dot11Bssid", ctypes.c_ubyte * 6),
        ("dot11PhyType", ctypes.c_uint32),
        ("uDot11PhyIndex", ctypes.c_ulong),
        ("wlanSignalQuality", ctypes.c_ulong),
        ("ulRxRate", ctypes.c_ulong),
        ("ulTxRate", ctypes.c_ulong),
    ]


class WLAN_SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("bSecurityEnabled", wt.BOOL),
        ("bOneXEnabled", wt.BOOL),
        ("dot11AuthAlgorithm", ctypes.c_uint32),
        ("dot11CipherAlgorithm", ctypes.c_uint32),
    ]


class WLAN_CONNECTION_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("isState", ctypes.c_uint32),
        ("wlanConnectionMode", ctypes.c_uint32),
        ("strProfileName", ctypes.c_wchar * 256),
        ("wlanAssociationAttributes", WLAN_ASSOCIATION_ATTRIBUTES),
        ("wlanSecurityAttributes", WLAN_SECURITY_ATTRIBUTES),
    ]


class NDIS_OBJECT_HEADER(ctypes.Structure):
    _fields_ = [
        ("Type", ctypes.c_ubyte),
        ("Revision", ctypes.c_ubyte),
        ("Size", ctypes.c_ushort),
    ]


class DOT11_BSSID_LIST(ctypes.Structure):
    _fields_ = [
        ("Header", NDIS_OBJECT_HEADER),
        ("uNumOfEntries", ctypes.c_ulong),
        ("uTotalNumOfEntries", ctypes.c_ulong),
        ("BSSIDs", (ctypes.c_ubyte * 6) * 1),
    ]


class WLAN_CONNECTION_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("wlanConnectionMode", ctypes.c_uint32),
        ("strProfile", ctypes.c_wchar_p),
        ("pDot11Ssid", ctypes.POINTER(DOT11_SSID)),
        ("pDesiredBssidList", ctypes.POINTER(DOT11_BSSID_LIST)),
        ("dot11BssType", ctypes.c_uint32),
        ("dwFlags", wt.DWORD),
    ]


class WlanScanner:
    """Thread-safe wrapper around Windows Native Wi-Fi API (wlanapi.dll)."""

    def __init__(self) -> None:
        self._wlan = None
        try:
            self._wlan = ctypes.WinDLL("wlanapi.dll")
            self._configure_signatures()
        except OSError:
            self._wlan = None

    def _configure_signatures(self) -> None:
        w = self._wlan
        w.WlanOpenHandle.argtypes = [wt.DWORD, ctypes.c_void_p, ctypes.POINTER(wt.DWORD), ctypes.POINTER(wt.HANDLE)]
        w.WlanOpenHandle.restype = wt.DWORD

        w.WlanCloseHandle.argtypes = [wt.HANDLE, ctypes.c_void_p]
        w.WlanCloseHandle.restype = wt.DWORD

        w.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        w.WlanFreeMemory.restype = None

        w.WlanEnumInterfaces.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        w.WlanEnumInterfaces.restype = wt.DWORD

        w.WlanScan.argtypes = [wt.HANDLE, ctypes.POINTER(GUID), ctypes.POINTER(DOT11_SSID), ctypes.c_void_p, ctypes.c_void_p]
        w.WlanScan.restype = wt.DWORD

        w.WlanGetNetworkBssList.argtypes = [
            wt.HANDLE,
            ctypes.POINTER(GUID),
            ctypes.POINTER(DOT11_SSID),
            ctypes.c_uint32,
            wt.BOOL,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        w.WlanGetNetworkBssList.restype = wt.DWORD

        w.WlanQueryInterface.argtypes = [
            wt.HANDLE,
            ctypes.POINTER(GUID),
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        ]
        w.WlanQueryInterface.restype = wt.DWORD

        w.WlanConnect.argtypes = [
            wt.HANDLE,
            ctypes.POINTER(GUID),
            ctypes.POINTER(WLAN_CONNECTION_PARAMETERS),
            ctypes.c_void_p,
        ]
        w.WlanConnect.restype = wt.DWORD

    def _open_handle(self) -> tuple[wt.HANDLE | None, int]:
        if self._wlan is None:
            return None, -1
        negotiated = wt.DWORD()
        handle = wt.HANDLE()
        ret = self._wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
        if ret != ERROR_SUCCESS:
            return None, int(ret)
        return handle, ERROR_SUCCESS

    def _close_handle(self, handle: wt.HANDLE | None) -> None:
        if handle and self._wlan:
            self._wlan.WlanCloseHandle(handle, None)

    def enum_adapters(self) -> tuple[list[WirelessAdapter], str]:
        """Return (list of WirelessAdapter, error_message)."""
        handle, err = self._open_handle()
        if handle is None:
            return [], _format_win_error(err)

        adapters: list[WirelessAdapter] = []
        p_list = ctypes.c_void_p()
        try:
            ret = self._wlan.WlanEnumInterfaces(handle, None, ctypes.byref(p_list))
            if ret != ERROR_SUCCESS:
                return [], _format_win_error(int(ret))
            if not p_list.value:
                return [], "Cannot find wireless adapter !"

            header = WLAN_INTERFACE_INFO_LIST.from_address(p_list.value)
            count = header.dwNumberOfItems
            if count == 0:
                return [], "Cannot find wireless adapter !"

            base_addr = p_list.value + WLAN_INTERFACE_INFO_LIST.InterfaceInfo.offset
            item_size = ctypes.sizeof(WLAN_INTERFACE_INFO)
            for i in range(count):
                info = WLAN_INTERFACE_INFO.from_address(base_addr + i * item_size)
                guid_str = info.InterfaceGuid.to_str()
                state_str = INTERFACE_STATES.get(info.isState, f"State {info.isState}")
                conn_name = ""
                if info.isState == 1:
                    _, conn_name = self._get_connected_bssid(handle, info.InterfaceGuid)
                adapters.append(
                    WirelessAdapter(
                        guid=guid_str,
                        description=info.strInterfaceDescription,
                        state=state_str,
                        connection_name=conn_name,
                    )
                )
        finally:
            if p_list.value:
                self._wlan.WlanFreeMemory(p_list)
            self._close_handle(handle)

        return adapters, ""

    def _get_connected_bssid(self, handle: wt.HANDLE, guid: GUID) -> tuple[bytes | None, str]:
        data_size = wt.DWORD()
        p_data = ctypes.c_void_p()
        ret = self._wlan.WlanQueryInterface(
            handle,
            ctypes.byref(guid),
            WLAN_INTF_OPCODE_CURRENT_CONNECTION,
            None,
            ctypes.byref(data_size),
            ctypes.byref(p_data),
            None,
        )
        if ret != ERROR_SUCCESS or not p_data.value:
            return None, ""
        try:
            conn = WLAN_CONNECTION_ATTRIBUTES.from_address(p_data.value)
            bssid = bytes(conn.wlanAssociationAttributes.dot11Bssid)
            return bssid, conn.strProfileName
        finally:
            self._wlan.WlanFreeMemory(p_data)

    def scan_networks(
        self,
        adapter_guid: str = "",
        trigger_active_scan: bool = True,
    ) -> tuple[list[NetworkRecord], list[WirelessAdapter], str]:
        """Scan wireless networks via Windows WLAN API.

        Returns (records, adapters, error_message).
        """
        handle, err = self._open_handle()
        if handle is None:
            return [], [], _format_win_error(err)

        adapters: list[WirelessAdapter] = []
        records: list[NetworkRecord] = []
        error_msg = ""
        p_list = ctypes.c_void_p()

        try:
            ret = self._wlan.WlanEnumInterfaces(handle, None, ctypes.byref(p_list))
            if ret != ERROR_SUCCESS:
                return [], [], _format_win_error(int(ret))
            if not p_list.value:
                return [], [], "Cannot find wireless adapter !"

            header = WLAN_INTERFACE_INFO_LIST.from_address(p_list.value)
            count = header.dwNumberOfItems
            if count == 0:
                return [], [], "Cannot find wireless adapter !"

            base_addr = p_list.value + WLAN_INTERFACE_INFO_LIST.InterfaceInfo.offset
            item_size = ctypes.sizeof(WLAN_INTERFACE_INFO)
            now = datetime.now(timezone.utc)

            for i in range(count):
                info = WLAN_INTERFACE_INFO.from_address(base_addr + i * item_size)
                guid_str = info.InterfaceGuid.to_str()
                state_str = INTERFACE_STATES.get(info.isState, f"State {info.isState}")
                conn_bssid, conn_profile = self._get_connected_bssid(handle, info.InterfaceGuid)
                adapters.append(
                    WirelessAdapter(
                        guid=guid_str,
                        description=info.strInterfaceDescription,
                        state=state_str,
                        connection_name=conn_profile,
                    )
                )

                if adapter_guid and adapter_guid.upper() != guid_str.upper():
                    continue

                if trigger_active_scan:
                    scan_ret = self._wlan.WlanScan(handle, ctypes.byref(info.InterfaceGuid), None, None, None)
                    if scan_ret == ERROR_ACCESS_DENIED:
                        error_msg = _format_win_error(ERROR_ACCESS_DENIED)

                p_bss = ctypes.c_void_p()
                bss_ret = self._wlan.WlanGetNetworkBssList(
                    handle,
                    ctypes.byref(info.InterfaceGuid),
                    None,
                    DOT11_BSS_TYPE_ANY,
                    False,
                    None,
                    ctypes.byref(p_bss),
                )
                if bss_ret != ERROR_SUCCESS:
                    error_msg = _format_win_error(int(bss_ret))
                    continue

                if not p_bss.value:
                    continue

                try:
                    bss_header = WLAN_BSS_LIST.from_address(p_bss.value)
                    bss_base = p_bss.value + WLAN_BSS_LIST.wlanBssEntries.offset
                    bss_size = ctypes.sizeof(WLAN_BSS_ENTRY)

                    for j in range(bss_header.dwNumberOfItems):
                        entry_addr = bss_base + j * bss_size
                        entry = WLAN_BSS_ENTRY.from_address(entry_addr)
                        bssid_bytes = bytes(entry.dot11Bssid)
                        ssid_len = min(int(entry.dot11Ssid.uSSIDLength), 32)
                        ssid_raw = bytes(entry.dot11Ssid.ucSSID[:ssid_len])

                        raw_ie = b""
                        if entry.ulIeSize > 0 and entry.ulIeOffset > 0:
                            ie_addr = entry_addr + entry.ulIeOffset
                            raw_ie = ctypes.string_at(ie_addr, entry.ulIeSize)

                        fallback_phy = PHY_TYPE_NAMES.get(entry.dot11BssPhyType, "802.11n")
                        parsed = parse_ie_blob(
                            raw_ie=raw_ie,
                            freq_khz=int(entry.ulChCenterFrequency),
                            capability_info=int(entry.usCapabilityInformation),
                            fallback_phy=fallback_phy,
                        )

                        # Compute approximate AP start/boot time from TSF (microseconds since AP start)
                        start_dt: datetime | None = None
                        if entry.ullTimestamp > 0:
                            uptime_sec = entry.ullTimestamp / 1_000_000.0
                            # Sanity bound: up to 10 years
                            if 0 < uptime_sec < 315_360_000:
                                start_dt = now - timedelta(seconds=uptime_sec)

                        bss_type = "Ad-Hoc" if entry.dot11BssType == DOT11_BSS_TYPE_INDEPENDENT else "Infrastructure"
                        is_connected = conn_bssid is not None and conn_bssid == bssid_bytes
                        company = lookup_vendor(bssid_bytes)
                        ssid_hint = ssid_raw.decode("utf-8", errors="ignore")
                        ap_brand = detect_ap_brand(company, parsed.router_model, parsed.router_name, ssid_hint)

                        rec = NetworkRecord(
                            bssid_bytes=bssid_bytes,
                            ssid_raw=ssid_raw,
                            phy_type=parsed.phy_type,
                            rssi=int(entry.lRssi),
                            signal_quality=int(entry.uLinkQuality),
                            frequency_khz=int(entry.ulChCenterFrequency),
                            channel=parsed.channel,
                            channel_width=parsed.channel_width,
                            channels_range=parsed.channels_range,
                            info_size=len(raw_ie),
                            elements_count=len(parsed.elements),
                            ap_brand=ap_brand,
                            company=company,
                            router_model=parsed.router_model,
                            router_name=parsed.router_name,
                            security=parsed.security,
                            cipher=parsed.cipher,
                            wps_support=parsed.wps_support,
                            max_speed=parsed.max_speed,
                            first_detection=now,
                            last_detection=now,
                            detection_count=1,
                            start_time=start_dt,
                            bss_type=bss_type,
                            standards=parsed.standards,
                            connected=is_connected,
                            stations_count=parsed.stations_count,
                            channel_utilization=parsed.channel_utilization,
                            country_code=parsed.country_code,
                            capability_info=int(entry.usCapabilityInformation),
                            beacon_period=int(entry.usBeaconPeriod),
                            tsf_timestamp=int(entry.ullTimestamp),
                            raw_ie_blob=raw_ie,
                            elements=parsed.elements,
                            adapter_guid=guid_str,
                        )
                        records.append(rec)
                finally:
                    self._wlan.WlanFreeMemory(p_bss)
        finally:
            if p_list.value:
                self._wlan.WlanFreeMemory(p_list)
            self._close_handle(handle)

        return records, adapters, error_msg

    def connect_ap(
        self,
        ssid: str,
        bssid_str: str = "",
        profile_name: str = "",
        adapter_filter: str = "",
    ) -> tuple[bool, str]:
        """Connect to a specific access point by SSID and optional BSSID."""
        handle, err = self._open_handle()
        if handle is None:
            return False, _format_win_error(err)

        p_list = ctypes.c_void_p()
        try:
            ret = self._wlan.WlanEnumInterfaces(handle, None, ctypes.byref(p_list))
            if ret != ERROR_SUCCESS or not p_list.value:
                return False, _format_win_error(int(ret))

            header = WLAN_INTERFACE_INFO_LIST.from_address(p_list.value)
            if header.dwNumberOfItems == 0:
                return False, "Cannot find wireless adapter !"

            base_addr = p_list.value + WLAN_INTERFACE_INFO_LIST.InterfaceInfo.offset
            item_size = ctypes.sizeof(WLAN_INTERFACE_INFO)
            target_guid: GUID | None = None
            for i in range(header.dwNumberOfItems):
                info = WLAN_INTERFACE_INFO.from_address(base_addr + i * item_size)
                gstr = info.InterfaceGuid.to_str()
                if not adapter_filter:
                    target_guid = info.InterfaceGuid
                    break
                if adapter_filter.lower() in gstr.lower() or adapter_filter.lower() in info.strInterfaceDescription.lower():
                    target_guid = info.InterfaceGuid
                    break

            if target_guid is None:
                return False, f"Adapter matching '{adapter_filter}' not found."

            prof = profile_name or ssid
            ssid_bytes = ssid.encode("utf-8")[:32]
            dot11_ssid = DOT11_SSID()
            dot11_ssid.uSSIDLength = len(ssid_bytes)
            for idx, b in enumerate(ssid_bytes):
                dot11_ssid.ucSSID[idx] = b

            bssid_list = None
            bssid_ptr = None
            if bssid_str:
                clean = bssid_str.replace("-", "").replace(":", "").strip()
                if len(clean) == 12:
                    raw_mac = bytes.fromhex(clean)
                    bssid_list = DOT11_BSSID_LIST()
                    bssid_list.Header.Type = 0x80  # NDIS_OBJECT_TYPE_DEFAULT
                    bssid_list.Header.Revision = 1
                    bssid_list.Header.Size = ctypes.sizeof(DOT11_BSSID_LIST)
                    bssid_list.uNumOfEntries = 1
                    bssid_list.uTotalNumOfEntries = 1
                    for idx in range(6):
                        bssid_list.BSSIDs[0][idx] = raw_mac[idx]
                    bssid_ptr = ctypes.pointer(bssid_list)

            params = WLAN_CONNECTION_PARAMETERS()
            params.wlanConnectionMode = WLAN_CONNECTION_MODE_PROFILE
            params.strProfile = prof
            params.pDot11Ssid = ctypes.pointer(dot11_ssid)
            params.pDesiredBssidList = bssid_ptr
            params.dot11BssType = DOT11_BSS_TYPE_INFRASTRUCTURE
            params.dwFlags = 0

            conn_ret = self._wlan.WlanConnect(handle, ctypes.byref(target_guid), ctypes.byref(params), None)
            if conn_ret != ERROR_SUCCESS:
                return False, (
                    f"WlanConnect failed ({_format_win_error(int(conn_ret))}). "
                    "Make sure a saved Windows Wi-Fi profile exists for this SSID."
                )
            return True, f"Connection request sent for '{ssid}'" + (f" ({bssid_str})" if bssid_str else "")
        finally:
            if p_list.value:
                self._wlan.WlanFreeMemory(p_list)
            self._close_handle(handle)


def _format_win_error(code: int) -> str:
    if code == ERROR_ACCESS_DENIED:
        return (
            "Error 5: Access is denied. On Windows 11 24H2+, enable Location Services "
            "(Settings > Privacy & security > Location > Let desktop apps access your location)."
        )
    if code == ERROR_SERVICE_NOT_ACTIVE:
        return "Error 1062: Windows WLAN AutoConfig service (WlanSvc) is not running."
    if code == -1:
        return "Cannot load wlanapi.dll on this system."
    return f"Error {code}: Unable to scan wireless networks."


def restart_wlan_service() -> tuple[bool, str]:
    """Restart Windows WLAN AutoConfig service (WlanSvc). Requires Administrator privileges."""
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Restart-Service -Name WlanSvc -Force"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if res.returncode == 0:
            return True, "Windows Wireless Service (WlanSvc) restarted successfully."
        err = (res.stderr or res.stdout).strip()
        return False, f"Failed to restart WlanSvc (run as Administrator): {err}"
    except Exception as exc:
        return False, f"Error restarting WlanSvc: {exc}"


def assign_mac_groups(records: list[NetworkRecord]) -> None:
    """Assign MAC Group numbers to APs with similar MAC addresses (same physical device).

    Two APs are grouped together if their first 5 bytes match and the last byte differs
    by <= 15 (typical multi-SSID / dual-band virtual BSSID allocation), or if they share
    the same OUI and bytes 3..4 with nibble proximity.
    """
    groups: list[list[NetworkRecord]] = []
    for rec in records:
        rec.mac_group = 0

    for rec in records:
        placed = False
        b = rec.bssid_bytes
        for grp in groups:
            ref = grp[0].bssid_bytes
            # Same OUI (ignoring local-admin bit) + same bytes 3..4 + close last byte
            if (b[0] & 0xFC) == (ref[0] & 0xFC) and b[1:5] == ref[1:5] and abs(b[5] - ref[5]) <= 16:
                grp.append(rec)
                placed = True
                break
        if not placed:
            groups.append([rec])

    group_id = 1
    for grp in groups:
        if len(grp) >= 2:
            for r in grp:
                r.mac_group = group_id
            group_id += 1


def generate_demo_networks() -> tuple[list[NetworkRecord], list[WirelessAdapter]]:
    """Generate realistic demo Wi-Fi networks with valid 802.11 IE blobs for offline preview/testing."""
    now = datetime.now(timezone.utc)
    demo_specs = [
        ("HomeFiber_5G", "04D4C4A1B201", 5180000, -42, 96, True, "RT-AX86U", "ASUS_Main", "US", 6, 18.4, 160, "802.11n/ac/ax"),
        ("HomeFiber_2.4G", "04D4C4A1B200", 2437000, -46, 92, False, "RT-AX86U", "ASUS_Main", "US", 11, 34.1, 40, "802.11g/n/ax"),
        ("HomeFiber_Guest", "06D4C4A1B202", 5180000, -44, 94, False, "RT-AX86U", "ASUS_Main", "US", 2, 18.4, 80, "802.11n/ac/ax"),
        ("Office_WiFi7_6G", "18E82944C110", 6115000, -51, 86, False, "U7-Pro", "UniFi-AP-01", "US", 14, 9.2, 320, "802.11ax/be"),
        ("Office_Corp", "18E82944C111", 5745000, -55, 81, False, "U7-Pro", "UniFi-AP-01", "US", 22, 41.0, 80, "802.11n/ac/ax"),
        ("TP-Link_5G_A42B", "A42BB0778801", 5220000, -64, 68, False, "Archer AX55", "ArcherAX55", "PH", 4, 24.7, 80, "802.11n/ac/ax"),
        ("TP-Link_2G_A42B", "A42BB0778800", 2412000, -61, 72, False, "Archer AX55", "ArcherAX55", "PH", 5, 52.3, 20, "802.11g/n"),
        ("PLDT_HomeFibr_9F2A", "54899833219F", 2462000, -71, 56, False, "HG8145V5", "Huawei-ONT", "PH", 3, 47.8, 20, "802.11g/n"),
        ("Netgear_Nighthawk", "204E7F112233", 5785000, -76, 46, False, "RAX70", "Nighthawk", "US", 1, 12.1, 80, "802.11n/ac/ax"),
        ("Cafe_Free_WiFi", "7483C25599AA", 2437000, -82, 34, False, "UAP-AC-Lite", "CafeAP", "US", 19, 68.5, 20, "802.11g/n"),
        ("", "C83A35901122", 2412000, -87, 22, False, "F3", "", "CN", None, None, 20, "802.11g/n"),
    ]

    records: list[NetworkRecord] = []
    for idx, (ssid, mac_hex, freq, rssi, qual, conn, model, rname, cc, sta, util, width, phy) in enumerate(demo_specs):
        jitter = random.randint(-2, 2)
        q = max(5, min(100, qual + jitter))
        r = min(-25, max(-98, rssi + jitter))
        bssid_bytes = bytes.fromhex(mac_hex)
        ssid_bytes = ssid.encode("utf-8")

        # Build realistic raw 802.11 IE blob so lower pane hex & PCAP export work identically
        ies = bytearray()
        # IE 0: SSID
        ies += bytes([0, len(ssid_bytes)]) + ssid_bytes
        # IE 1: Supported Rates
        ies += bytes([1, 8, 0x82, 0x84, 0x8B, 0x96, 0x24, 0x30, 0x48, 0x6C])
        # IE 3: DS Parameter (for 2.4 GHz)
        ch = 1 if freq == 2412000 else (6 if freq == 2437000 else (11 if freq == 2462000 else 36))
        if freq < 3000000:
            ies += bytes([3, 1, ch])
        # IE 7: Country
        ies += bytes([7, 6]) + cc.encode("ascii") + b" \x01\x0b\x14"
        # IE 11: BSS Load
        if sta is not None and util is not None:
            ies += bytes([11, 5]) + int(sta).to_bytes(2, "little") + bytes([int(util * 2.55), 0x00, 0x00])
        # IE 48: RSN (WPA2/WPA3) unless Cafe_Free_WiFi
        if ssid != "Cafe_Free_WiFi":
            if "ax" in phy or "be" in phy:
                # WPA2/WPA3-PSK CCMP
                rsn = (
                    b"\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04"
                    b"\x02\x00\x00\x0f\xac\x02\x00\x0f\xac\x08\x80\x00"
                )
            else:
                # WPA2-PSK CCMP
                rsn = b"\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"
            ies += bytes([48, len(rsn)]) + rsn
        # IE 45: HT Capabilities
        ies += bytes([45, 26]) + b"\xef\x01\x17\xff\xff\x00\x00" + b"\x00" * 19
        # IE 191: VHT Capabilities if ac/ax/be
        if "ac" in phy or "ax" in phy:
            ies += bytes([191, 12]) + b"\x32\x00\x80\x03\xfa\xff\x00\x00\xfa\xff\x00\x00"
        # IE 255/35: HE Capabilities if ax/be
        if "ax" in phy or "be" in phy:
            ies += bytes([255, 10, 35]) + b"\x01\x02\x03\x04\x05\x06\x07\x08\x09"
        # IE 255/108: EHT Capabilities if be
        if "be" in phy:
            ies += bytes([255, 8, 108]) + b"\x01\x02\x03\x04\x05\x06\x07"
        # IE 221: WPS with Router Name & Model
        if model or rname:
            wps = bytearray(b"\x00\x50\xf2\x04")
            wps += b"\x10\x44\x00\x01\x02"  # Configured
            if rname:
                rb = rname.encode("utf-8")
                wps += b"\x10\x11" + len(rb).to_bytes(2, "big") + rb
            if model:
                mb = model.encode("utf-8")
                wps += b"\x10\x23" + len(mb).to_bytes(2, "big") + mb
            ies += bytes([221, len(wps)]) + bytes(wps)

        raw_ie = bytes(ies)
        parsed = parse_ie_blob(raw_ie, freq, 0x0411 if ssid != "Cafe_Free_WiFi" else 0x0401, phy)
        company = lookup_vendor(bssid_bytes)
        ap_brand = detect_ap_brand(company, parsed.router_model, parsed.router_name, ssid)
        rec = NetworkRecord(
            bssid_bytes=bssid_bytes,
            ssid_raw=ssid_bytes,
            phy_type=phy,
            rssi=r,
            signal_quality=q,
            frequency_khz=freq,
            channel=parsed.channel,
            channel_width=width,
            channels_range=parsed.channels_range,
            info_size=len(raw_ie),
            elements_count=len(parsed.elements),
            ap_brand=ap_brand,
            company=company,
            router_model=parsed.router_model,
            router_name=parsed.router_name,
            security=parsed.security,
            cipher=parsed.cipher,
            wps_support=parsed.wps_support,
            max_speed=parsed.max_speed,
            first_detection=now - timedelta(minutes=idx * 3),
            last_detection=now,
            detection_count=1,
            start_time=now - timedelta(hours=12 + idx * 7),
            bss_type="Infrastructure",
            standards=parsed.standards,
            connected=conn,
            stations_count=sta,
            channel_utilization=util,
            country_code=cc,
            capability_info=0x0411 if ssid != "Cafe_Free_WiFi" else 0x0401,
            beacon_period=100,
            tsf_timestamp=(12 + idx * 7) * 3600 * 1_000_000,
            raw_ie_blob=raw_ie,
            elements=parsed.elements,
            adapter_guid="{DEMO-ADAPTER-0000-0000-000000000001}",
        )
        records.append(rec)

    adapters = [
        WirelessAdapter(
            guid="{DEMO-ADAPTER-0000-0000-000000000001}",
            description="Demo Wi-Fi 7 Tri-Band Adapter (Simulated)",
            state="Connected",
            connection_name="HomeFiber_5G",
        )
    ]
    return records, adapters
