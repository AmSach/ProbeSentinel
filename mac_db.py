"""MAC OUI vendor lookup and tracker detection."""
from typing import Optional

# Common OUI prefixes for device vendors (sample)
OUI_VENDORS = {
    "A44C11": "Apple, Inc.",
    "D0C5D3": "Apple, Inc.",
    "FC253F": "Google, LLC",
    "504156": "Samsung Electronics",
    "B47F9F": "Microsoft",
    "00155D": "Microsoft",
    "000C29": "VMware, Inc.",
    "8ECFAB": "Samsung Electronics",
    "EC0EC4": "Microsoft Xbox",
    "001D28": "Parrot SA",
    "FC8B7A": "Huawei Technologies",
    "00C0EE": "Intel Corporate",
    "3C5AB4": "LG Electronics",
    "00E04C": "Realtek Semiconductor",
}

def lookup_vendor(mac: str) -> str:
    """Look up vendor from MAC address OUI."""
    clean = mac.replace(":", "").replace("-", "").upper()
    oui = clean[:6]
    return OUI_VENDORS.get(oui, "Unknown")

def is_spoofed_mac(mac: str) -> bool:
    """Detect if a MAC might be randomized (iOS, Android 10+)."""
    clean = mac.replace(":", "").upper()
    # iOS randomizes with this pattern: second-least-significant bit of first byte = 1
    try:
        first_octet = int(clean[:2], 16)
        if first_octet & 0x02:
            return True
    except ValueError:
        pass
    return False

def is_tracker_ssid(ssid: str) -> tuple[bool, str]:
    """Classify SSID as potential tracker with reason."""
    import re
    if re.match(r"^[A-F0-9]{6}!$", ssid):
        return True, "hex_mac_suffix"
    if re.match(r"^[A-Z0-9]{6,8}$", ssid) and len(ssid) >= 6:
        return True, "all_caps_alphanum"
    if ssid.startswith("MBB_") or ssid.startswith("ATT_"):
        return True, "carrier_tracker"
    if re.match(r"^_[A-Z0-9]{6,12}$", ssid):
        return True, "underscore_hex"
    return False, ""

