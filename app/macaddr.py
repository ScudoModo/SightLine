"""MAC address helpers: normalisation, vendor lookup, deterministic identity.

MAC addresses are used as the stable device key. IPs move, hostnames change,
MACs are what the switch, DHCP and the endpoint agent all agree on.
"""

from __future__ import annotations

import hashlib
import re

_HEX = re.compile(r"[^0-9a-f]")

# A deliberately small, offline OUI table for the demo fleet. Unknown vendors
# still work; they are labelled "Unknown" rather than guessed.
OUI: dict[str, str] = {
    "005056": "VMware",
    "000c29": "VMware",
    "001c14": "VMware",
    "080027": "VirtualBox",
    "00155d": "Microsoft Hyper-V",
    "3c5282": "Hewlett Packard",
    "f4ce46": "Apple",
    "d89ef3": "Apple",
    "b827eb": "Raspberry Pi",
    "001aa0": "Dell",
    "1866da": "Dell",
    "002590": "Supermicro",
    "ac1f6b": "Cisco",
    "001b21": "Intel",
    "001a2b": "Cisco",
    "0050f2": "Microsoft",
    "a4c361": "Apple",
    "9c5c8e": "ASUS",
    "e4a471": "Intel",
}


def normalize(mac: str | None) -> str:
    """Return ``aa:bb:cc:dd:ee:ff`` or an empty string when invalid."""
    if not mac:
        return ""
    raw = _HEX.sub("", str(mac).lower())
    if len(raw) != 12:
        return ""
    return ":".join(raw[i : i + 2] for i in range(0, 12, 2))


def is_valid(mac: str | None) -> bool:
    return bool(normalize(mac))


def vendor(mac: str | None) -> str:
    raw = _HEX.sub("", str(mac or "").lower())
    return OUI.get(raw[:6], "Unknown")


def device_id(mac: str | None) -> str:
    raw = _HEX.sub("", str(mac or "").lower())
    if len(raw) != 12:
        return ""
    return "DEV-" + hashlib.sha1(raw.encode()).hexdigest()[:8].upper()


def is_remote(connectivity: str) -> bool:
    return str(connectivity).lower() in {"remote", "vpn", "cloud"}


def vlan(device: dict) -> int:
    kind = str(device.get("kind") or "workstation").lower()
    connectivity = str(device.get("connectivity") or "on-prem").lower()
    if connectivity in {"remote", "vpn"}:
        return 30
    if kind in {"server"}:
        return 20
    if kind in {"network"}:
        return 40
    if kind in {"cloud"}:
        return 50
    return 10


def route(device: dict) -> dict:
    v = vlan(device)
    return {
        "vlan": v,
        "subnet": f"10.{v}.{v}.0/24",
        "gateway": f"10.{v}.{v}.1",
        "zone": "remote-vpn" if v == 30 else ("edge" if v in {40, 50} else "corporate"),
    }
