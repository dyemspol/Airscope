"""OUI (Organizationally Unique Identifier) vendor lookup database.

Supports built-in common Wi-Fi router / chipset manufacturers plus automatic
loading of an external IEEE 'oui.txt' file placed in the application folder.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

# Comprehensive built-in OUI table covering major consumer, enterprise & ISP Wi-Fi vendors
BUILTIN_OUI: dict[str, str] = {
    "00037F": "Atheros Communications, Inc.",
    "000C43": "Ralink Technology, Corp.",
    "000F66": "Cisco-Linksys, LLC",
    "001122": "CIMSYS Inc",
    "001217": "Cisco-Linksys, LLC",
    "0014BF": "Cisco-Linksys, LLC",
    "0018E7": "Cameo Communications, Inc.",
    "0019E0": "TP-Link Technologies Co., Ltd.",
    "001B11": "D-Link Corporation",
    "001CF0": "D-Link Corporation",
    "001DD8": "Microsoft Corporation",
    "001E58": "D-Link Corporation",
    "001F33": "Netgear",
    "002129": "Cisco-Linksys, LLC",
    "00226B": "Cisco-Linksys, LLC",
    "002369": "Cisco-Linksys, LLC",
    "0024B2": "Netgear",
    "00259C": "Cisco-Linksys, LLC",
    "00265A": "D-Link Corporation",
    "0026F2": "Netgear",
    "005056": "VMware, Inc.",
    "00904C": "Epigram, Inc.",
    "00A0C9": "Intel Corporation",
    "00E04C": "Realtek Semiconductor Corp.",
    "0418D6": "Ubiquiti Inc",
    "04D4C4": "ASUSTek COMPUTER INC.",
    "080027": "Oracle VirtualBox",
    "085700": "TP-Link Technologies Co., Ltd.",
    "0C8063": "TP-Link Technologies Co., Ltd.",
    "0C9D92": "ASUSTek COMPUTER INC.",
    "100501": "Palo Alto Networks",
    "1062EB": "D-Link International",
    "107B44": "ASUSTek COMPUTER INC.",
    "10FEED": "TP-Link Technologies Co., Ltd.",
    "14CC20": "TP-Link Technologies Co., Ltd.",
    "14DAE9": "ASUSTek COMPUTER INC.",
    "180F76": "D-Link International",
    "18D6C7": "TP-Link Technologies Co., Ltd.",
    "18E829": "Ubiquiti Inc",
    "1C3BF3": "TP-Link Technologies Co., Ltd.",
    "1C61B4": "TP-Link Technologies Co., Ltd.",
    "1C872C": "ASUSTek COMPUTER INC.",
    "200CC8": "Netgear",
    "204E7F": "Netgear",
    "20CF30": "ASUSTek COMPUTER INC.",
    "240A64": "AzureWave Technology Inc.",
    "244BFE": "ASUSTek COMPUTER INC.",
    "245EBE": "QNAP Systems, Inc.",
    "246968": "TP-Link Technologies Co., Ltd.",
    "24A43C": "Ubiquiti Inc",
    "28107B": "D-Link International",
    "283B82": "D-Link International",
    "288088": "Netgear",
    "2C3033": "Netgear",
    "2C4D54": "ASUSTek COMPUTER INC.",
    "2CFDA1": "ASUSTek COMPUTER INC.",
    "30469A": "Netgear",
    "305A3A": "ASUSTek COMPUTER INC.",
    "3085A9": "ASUSTek COMPUTER INC.",
    "30B5C2": "TP-Link Technologies Co., Ltd.",
    "340804": "D-Link Corporation",
    "3460F9": "TP-Link Technologies Co., Ltd.",
    "3497F6": "ASUSTek COMPUTER INC.",
    "382C4A": "ASUSTek COMPUTER INC.",
    "38D547": "ASUSTek COMPUTER INC.",
    "3C1E04": "D-Link International",
    "3C52A1": "TP-Link Technologies Co., Ltd.",
    "3C7C3F": "ASUSTek COMPUTER INC.",
    "3C846A": "TP-Link Technologies Co., Ltd.",
    "40167E": "ASUSTek COMPUTER INC.",
    "403F8C": "TP-Link Technologies Co., Ltd.",
    "40B076": "ASUSTek COMPUTER INC.",
    "44D9E7": "Ubiquiti Inc",
    "482254": "TP-Link Technologies Co., Ltd.",
    "485B39": "ASUSTek COMPUTER INC.",
    "4C5E0C": "Routerboard.com (MikroTik)",
    "4CEDFB": "ASUSTek COMPUTER INC.",
    "50465D": "ASUSTek COMPUTER INC.",
    "50C7BF": "TP-Link Technologies Co., Ltd.",
    "50D4F7": "TP-Link Technologies Co., Ltd.",
    "5404A6": "ASUSTek COMPUTER INC.",
    "54AF97": "TP-Link Technologies Co., Ltd.",
    "58D56E": "D-Link International",
    "5CA6E6": "TP-Link Technologies Co., Ltd.",
    "6032B1": "TP-Link Technologies Co., Ltd.",
    "6045CB": "ASUSTek COMPUTER INC.",
    "60A44C": "ASUSTek COMPUTER INC.",
    "60E327": "TP-Link Technologies Co., Ltd.",
    "6459F8": "Vodafone Italia S.p.A.",
    "6466B3": "TP-Link Technologies Co., Ltd.",
    "647002": "TP-Link Technologies Co., Ltd.",
    "68FF7B": "TP-Link Technologies Co., Ltd.",
    "6C5AB0": "TP-Link Technologies Co., Ltd.",
    "6CB0CE": "Netgear",
    "704F57": "TP-Link Technologies Co., Ltd.",
    "708BCD": "ASUSTek COMPUTER INC.",
    "744401": "Netgear",
    "7483C2": "Ubiquiti Inc",
    "74ACB9": "Ubiquiti Inc",
    "74DA88": "TP-Link Technologies Co., Ltd.",
    "7824AF": "ASUSTek COMPUTER INC.",
    "784476": "Zioncom Electronics (TOTOLINK)",
    "788A20": "Ubiquiti Inc",
    "7C10C9": "ASUSTek COMPUTER INC.",
    "7C8BCA": "TP-Link Technologies Co., Ltd.",
    "802AA8": "Ubiquiti Inc",
    "8416F9": "TP-Link Technologies Co., Ltd.",
    "84D81B": "TP-Link Technologies Co., Ltd.",
    "88D7F6": "ASUSTek COMPUTER INC.",
    "8C3BAD": "Netgear",
    "909A4A": "TP-Link Technologies Co., Ltd.",
    "90E6BA": "ASUSTek COMPUTER INC.",
    "940C6D": "TP-Link Technologies Co., Ltd.",
    "98DED0": "TP-Link Technologies Co., Ltd.",
    "9C5C8E": "ASUSTek COMPUTER INC.",
    "9CA2F4": "TP-Link Technologies Co., Ltd.",
    "A00460": "Netgear",
    "A021B7": "Netgear",
    "A040A0": "Netgear",
    "A06391": "Netgear",
    "A42BB0": "TP-Link Technologies Co., Ltd.",
    "A85E45": "ASUSTek COMPUTER INC.",
    "AC220B": "ASUSTek COMPUTER INC.",
    "AC84C6": "TP-Link Technologies Co., Ltd.",
    "AC9E17": "ASUSTek COMPUTER INC.",
    "B04E26": "TP-Link Technologies Co., Ltd.",
    "B06EBF": "ASUSTek COMPUTER INC.",
    "B09575": "TP-Link Technologies Co., Ltd.",
    "B0BE76": "TP-Link Technologies Co., Ltd.",
    "B42E99": "GIGA-BYTE TECHNOLOGY CO.,LTD.",
    "B4B024": "TP-Link Technologies Co., Ltd.",
    "B4FBE4": "Ubiquiti Inc",
    "BC5FF4": "ASRock Incorporation",
    "BCEE7B": "ASUSTek COMPUTER INC.",
    "C025E9": "TP-Link Technologies Co., Ltd.",
    "C04A00": "TP-Link Technologies Co., Ltd.",
    "C05627": "Belkin International Inc.",
    "C40415": "Netgear",
    "C46E1F": "TP-Link Technologies Co., Ltd.",
    "C83A35": "Tenda Technology Co., Ltd.",
    "C86000": "ASUSTek COMPUTER INC.",
    "C87F54": "ASUSTek COMPUTER INC.",
    "CC32E5": "TP-Link Technologies Co., Ltd.",
    "D017C2": "ASUSTek COMPUTER INC.",
    "D46E0E": "TP-Link Technologies Co., Ltd.",
    "D4CA6D": "Routerboard.com (MikroTik)",
    "D80D17": "TP-Link Technologies Co., Ltd.",
    "D84732": "TP-Link Technologies Co., Ltd.",
    "D850E6": "ASUSTek COMPUTER INC.",
    "DC9FDB": "Ubiquiti Inc",
    "E03F49": "ASUSTek COMPUTER INC.",
    "E0469A": "Netgear",
    "E091F5": "Netgear",
    "E4C32A": "TP-Link Technologies Co., Ltd.",
    "E848B8": "TP-Link Technologies Co., Ltd.",
    "E894F6": "TP-Link Technologies Co., Ltd.",
    "E8DE27": "TP-Link Technologies Co., Ltd.",
    "EC086B": "TP-Link Technologies Co., Ltd.",
    "EC172F": "TP-Link Technologies Co., Ltd.",
    "F02F74": "ASUSTek COMPUTER INC.",
    "F07959": "ASUSTek COMPUTER INC.",
    "F09FC2": "Ubiquiti Inc",
    "F4F26D": "TP-Link Technologies Co., Ltd.",
    "F81A67": "TP-Link Technologies Co., Ltd.",
    "F832E4": "ASUSTek COMPUTER INC.",
    "FC7516": "D-Link International",
    "FCECDA": "Ubiquiti Inc",
    # Huawei / ZTE / FiberHome / PLDT / Converge / Sagemcom / Nokia / Aruba / Cisco / Apple / Samsung / Google / Xiaomi
    "001E10": "Huawei Technologies Co., Ltd.",
    "00259E": "Huawei Technologies Co., Ltd.",
    "00464B": "Huawei Technologies Co., Ltd.",
    "04F938": "Huawei Technologies Co., Ltd.",
    "0819A6": "Huawei Technologies Co., Ltd.",
    "104780": "Huawei Technologies Co., Ltd.",
    "14A0F8": "Huawei Technologies Co., Ltd.",
    "2008ED": "Huawei Technologies Co., Ltd.",
    "240995": "Huawei Technologies Co., Ltd.",
    "283152": "Huawei Technologies Co., Ltd.",
    "346BD3": "Huawei Technologies Co., Ltd.",
    "4846FB": "Huawei Technologies Co., Ltd.",
    "548998": "Huawei Technologies Co., Ltd.",
    "60DE44": "Huawei Technologies Co., Ltd.",
    "70723C": "Huawei Technologies Co., Ltd.",
    "80B686": "Huawei Technologies Co., Ltd.",
    "88CEFA": "Huawei Technologies Co., Ltd.",
    "A49947": "Huawei Technologies Co., Ltd.",
    "C8D15E": "Huawei Technologies Co., Ltd.",
    "D46AA8": "Huawei Technologies Co., Ltd.",
    "E0247F": "Huawei Technologies Co., Ltd.",
    "F4E3FB": "Huawei Technologies Co., Ltd.",
    "0019C6": "ZTE Corporation",
    "002293": "ZTE Corporation",
    "146080": "ZTE Corporation",
    "2C957F": "ZTE Corporation",
    "344DEA": "ZTE Corporation",
    "48282F": "ZTE Corporation",
    "5422F8": "ZTE Corporation",
    "6C8B2F": "ZTE Corporation",
    "78312B": "ZTE Corporation",
    "8C68C8": "ZTE Corporation",
    "9C6F52": "ZTE Corporation",
    "B49842": "ZTE Corporation",
    "CC1AFA": "ZTE Corporation",
    "DC7144": "ZTE Corporation",
    "E47723": "ZTE Corporation",
    "F4B8A7": "ZTE Corporation",
    "000AC2": "Fiberhome Telecommunication Technologies Co.,LTD",
    "048D38": "Fiberhome Telecommunication Technologies Co.,LTD",
    "1C184A": "Fiberhome Telecommunication Technologies Co.,LTD",
    "2C9E5F": "Fiberhome Telecommunication Technologies Co.,LTD",
    "3C57BD": "Fiberhome Telecommunication Technologies Co.,LTD",
    "4C16FC": "Fiberhome Telecommunication Technologies Co.,LTD",
    "544B8C": "Fiberhome Telecommunication Technologies Co.,LTD",
    "68A0F6": "Fiberhome Telecommunication Technologies Co.,LTD",
    "781DBA": "Fiberhome Telecommunication Technologies Co.,LTD",
    "8853D4": "Fiberhome Telecommunication Technologies Co.,LTD",
    "A06518": "Fiberhome Telecommunication Technologies Co.,LTD",
    "C850E9": "Fiberhome Telecommunication Technologies Co.,LTD",
    "E86819": "Fiberhome Telecommunication Technologies Co.,LTD",
    "001970": "Sagemcom Broadband SAS",
    "18622C": "Sagemcom Broadband SAS",
    "348AA7": "Sagemcom Broadband SAS",
    "44CE7D": "Sagemcom Broadband SAS",
    "68A378": "Sagemcom Broadband SAS",
    "7C03D8": "Sagemcom Broadband SAS",
    "A43E51": "Sagemcom Broadband SAS",
    "E8F1B0": "Sagemcom Broadband SAS",
    "000B86": "Aruba, a Hewlett Packard Enterprise Company",
    "24DE9A": "Aruba, a Hewlett Packard Enterprise Company",
    "6CF37F": "Aruba, a Hewlett Packard Enterprise Company",
    "9C1C12": "Aruba, a Hewlett Packard Enterprise Company",
    "D8C7C8": "Aruba, a Hewlett Packard Enterprise Company",
    "001E13": "Cisco Systems, Inc",
    "0024C4": "Cisco Systems, Inc",
    "0C2724": "Cisco Systems, Inc",
    "2C542D": "Cisco Systems, Inc",
    "5897BD": "Cisco Systems, Inc",
    "70DF2F": "Cisco Systems, Inc",
    "881DFC": "Cisco Systems, Inc",
    "AC7E8A": "Cisco Systems, Inc",
    "CC46D6": "Cisco Systems, Inc",
    "F4CF82": "Cisco Systems, Inc",
    "0017F2": "Apple, Inc.",
    "002500": "Apple, Inc.",
    "28CFE9": "Apple, Inc.",
    "3C0754": "Apple, Inc.",
    "68A86D": "Apple, Inc.",
    "8C8590": "Apple, Inc.",
    "A483E7": "Apple, Inc.",
    "DC2B2A": "Apple, Inc.",
    "F01898": "Apple, Inc.",
    "001632": "Samsung Electronics Co., Ltd.",
    "1C5A3E": "Samsung Electronics Co., Ltd.",
    "3423BA": "Samsung Electronics Co., Ltd.",
    "5C0A5B": "Samsung Electronics Co., Ltd.",
    "8C7712": "Samsung Electronics Co., Ltd.",
    "B479A7": "Samsung Electronics Co., Ltd.",
    "E458B8": "Samsung Electronics Co., Ltd.",
    "F4F5D8": "Google, Inc.",
    "546009": "Google, Inc.",
    "3C5AB4": "Google, Inc.",
    "18B430": "Nest Labs Inc.",
    "009EC8": "Xiaomi Communications Co Ltd",
    "286C07": "Xiaomi Communications Co Ltd",
    "34CE00": "Xiaomi Communications Co Ltd",
    "50642B": "Xiaomi Communications Co Ltd",
    "640980": "Xiaomi Communications Co Ltd",
    "7811DC": "Xiaomi Communications Co Ltd",
    "9C99A0": "Xiaomi Communications Co Ltd",
    "C40BCB": "Xiaomi Communications Co Ltd",
    "F8A45F": "Xiaomi Communications Co Ltd",
    "001A2B": "Ayecom Technology Co., Ltd.",
    "18D717": "Nokia",
    "38458C": "Nokia",
    "689423": "Nokia",
    "80E01D": "Nokia",
    "C4AD34": "Routerboard.com (MikroTik)",
    "B869F4": "Routerboard.com (MikroTik)",
    "E48D8C": "Routerboard.com (MikroTik)",
    "001B63": "Apple, Inc.",
    "B827EB": "Raspberry Pi Foundation",
    "DC A632": "Raspberry Pi Trading Ltd",
    "E45F01": "Raspberry Pi Trading Ltd",
    "246F28": "Espressif Inc.",
    "30AEA4": "Espressif Inc.",
    "84CCA8": "Espressif Inc.",
    "A4CF12": "Espressif Inc.",
    "001C10": "Cisco-Linksys, LLC",
    "149182": "Belkin International Inc.",
    "EC1A59": "Belkin International Inc.",
    "001310": "Cisco-Linksys, LLC",
    "002275": "Belkin International Inc.",
    "001D7E": "Cisco-Linksys, LLC",
    "48F8B3": "Linksys",
    "C05627": "Linksys",
    "6038E0": "Belkin International Inc.",
    "B07FB9": "Netgear",
    "9C3DCF": "Netgear",
    "80CC9C": "Netgear",
    "00184D": "Netgear",
    "001E2A": "Netgear",
    "E4F4C6": "Netgear",
    "4494FC": "Netgear",
    "C03F0E": "Netgear",
    "08BD43": "Netgear",
    "00095B": "Netgear",
    "00146C": "Netgear",
    "001B2F": "Netgear",
    # Popular AP / PisoWiFi / Outdoor CPE & Mesh brands (Ruijie, Comfast, Tenda, Mercusys, Cambium, Bilian, Four Seas)
    "60123C": "Ruijie Networks Co., Ltd.",
    "58696C": "Ruijie Networks Co., Ltd.",
    "001A4D": "Ruijie Networks Co., Ltd.",
    "14144B": "Ruijie Networks Co., Ltd.",
    "800588": "Ruijie Networks Co., Ltd.",
    "E0E1A9": "Shenzhen Bilian Electronic Co., Ltd. (LB-LINK)",
    "200DB0": "Shenzhen Four Seas Global Link (Comfast)",
    "40A5EF": "Shenzhen Four Seas Global Link (Comfast)",
    "E4956E": "GL Technologies (GL.iNet)",
    "9483C4": "GL Technologies (GL.iNet)",
    "000456": "Cambium Networks Limited",
    "BC9FEF": "Cambium Networks Limited",
    "0495E6": "Tenda Technology Co., Ltd.",
    "500FF5": "Tenda Technology Co., Ltd.",
    "D83214": "Tenda Technology Co., Ltd.",
    "34E894": "Mercusys Technologies Co., Ltd.",
    "C006C3": "Mercusys Technologies Co., Ltd.",
    "98254A": "Mercusys Technologies Co., Ltd.",
    "30C50F": "Guangdong Oppo / Consumer Wi-Fi",
}

# Normalize keys (remove any accidental spaces)
_NORMALIZED_BUILTIN = {k.replace(" ", "").upper(): v for k, v in BUILTIN_OUI.items()}
_EXTERNAL_OUI: dict[str, str] = {}
_OUI_LOADED = False

_OUI_HEX_RE = re.compile(r"^\s*([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$")
_OUI_BASE16_RE = re.compile(r"^\s*([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$")


def load_external_oui(search_dirs: list[Path] | None = None) -> int:
    """Load IEEE oui.txt if present in the app directory or current working directory."""
    global _OUI_LOADED
    if _OUI_LOADED:
        return len(_EXTERNAL_OUI)
    _OUI_LOADED = True

    dirs = search_dirs or [Path.cwd(), Path(__file__).resolve().parent.parent]
    for d in dirs:
        oui_path = d / "oui.txt"
        if oui_path.is_file():
            try:
                with oui_path.open("r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        m = _OUI_HEX_RE.match(line)
                        if m:
                            key = (m.group(1) + m.group(2) + m.group(3)).upper()
                            _EXTERNAL_OUI[key] = m.group(4).strip()
                            continue
                        m2 = _OUI_BASE16_RE.match(line)
                        if m2:
                            _EXTERNAL_OUI[m2.group(1).upper()] = m2.group(2).strip()
                return len(_EXTERNAL_OUI)
            except OSError:
                pass
    return 0


def lookup_vendor(bssid_bytes: bytes) -> str:
    """Look up the router manufacturer from the first 3 bytes (OUI) of the MAC address."""
    if len(bssid_bytes) < 3:
        return ""
    load_external_oui()
    prefix = bssid_bytes[:3].hex().upper()
    if prefix in _EXTERNAL_OUI:
        return _EXTERNAL_OUI[prefix]
    if prefix in _NORMALIZED_BUILTIN:
        return _NORMALIZED_BUILTIN[prefix]
    # Check locally administered MAC bit (bit 1 of first byte)
    if bssid_bytes[0] & 0x02:
        # Try stripping local bit to see if it's a virtual BSSID of a known OUI
        base_first = bssid_bytes[0] & ~0x02
        alt_prefix = f"{base_first:02X}{bssid_bytes[1]:02X}{bssid_bytes[2]:02X}"
        if alt_prefix in _EXTERNAL_OUI:
            return _EXTERNAL_OUI[alt_prefix]
        if alt_prefix in _NORMALIZED_BUILTIN:
            return _NORMALIZED_BUILTIN[alt_prefix]
    return ""


_BRAND_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("tp-link", "TP-Link"),
    ("archer", "TP-Link"),
    ("deco", "TP-Link"),
    ("asus", "ASUS"),
    ("rt-ax", "ASUS"),
    ("rt-ac", "ASUS"),
    ("ubiquiti", "Ubiquiti"),
    ("unifi", "Ubiquiti"),
    ("uap-", "Ubiquiti"),
    ("u7-", "Ubiquiti"),
    ("netgear", "Netgear"),
    ("nighthawk", "Netgear"),
    ("orbi", "Netgear"),
    ("huawei", "Huawei"),
    ("hg81", "Huawei"),
    ("hg82", "Huawei"),
    ("zte", "ZTE"),
    ("f670", "ZTE"),
    ("fiberhome", "FiberHome"),
    ("an5506", "FiberHome"),
    ("ruijie", "Ruijie"),
    ("reyee", "Ruijie"),
    ("comfast", "Comfast"),
    ("four seas", "Comfast"),
    ("lb-link", "LB-LINK"),
    ("bilian", "LB-LINK"),
    ("tenda", "Tenda"),
    ("mercusys", "Mercusys"),
    ("d-link", "D-Link"),
    ("linksys", "Linksys"),
    ("belkin", "Belkin"),
    ("cisco", "Cisco"),
    ("aruba", "Aruba"),
    ("mikrotik", "MikroTik"),
    ("routerboard", "MikroTik"),
    ("sagemcom", "Sagemcom"),
    ("nokia", "Nokia"),
    ("xiaomi", "Xiaomi"),
    ("apple", "Apple"),
    ("samsung", "Samsung"),
    ("google", "Google"),
    ("nest", "Google Nest"),
    ("gl.inet", "GL.iNet"),
    ("cambium", "Cambium"),
    ("totolink", "TOTOLINK"),
    ("zioncom", "TOTOLINK"),
    ("intel", "Intel"),
    ("realtek", "Realtek"),
    ("atheros", "Qualcomm Atheros"),
    ("qualcomm", "Qualcomm"),
    ("broadcom", "Broadcom"),
    ("ralink", "MediaTek / Ralink"),
    ("mediatek", "MediaTek"),
    ("espressif", "Espressif"),
    ("raspberry", "Raspberry Pi"),
    ("microsoft", "Microsoft"),
    ("qnap", "QNAP"),
    ("giga-byte", "Gigabyte"),
    ("asrock", "ASRock"),
    ("palo alto", "Palo Alto"),
    ("vodafone", "Vodafone"),
    ("oppo", "OPPO"),
)


def detect_ap_brand(
    company: str = "",
    router_model: str = "",
    router_name: str = "",
    ssid: str = "",
) -> str:
    """Derive a clean, human-readable AP Brand name from OUI company, WPS model/name, or SSID."""
    for source in (company, router_model, router_name, ssid):
        if not source:
            continue
        low = source.lower()
        for needle, brand in _BRAND_KEYWORDS:
            if needle in low:
                return brand
    # Fallback: clean first word(s) of OUI company name if present
    if company:
        cleaned = re.sub(
            r",?\s*\b(inc\.?|ltd\.?|llc|corp\.?|corporation|co\.?|technologies|technology|communications|electronics|international|sas|gmbh)\b",
            "",
            company,
            flags=re.IGNORECASE,
        ).strip(" ,.-")
        if cleaned:
            return cleaned[:24]
    return ""
