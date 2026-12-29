"""Passive Foundry Discovery Protocol announcements on 802.3 Ethernet."""

from ipaddress import IPv4Address
import struct


# lldpd and Wireshark use the multicast address. The FastIron guide also
# lists the second destination. Always require Foundry's exact SNAP header.
FDP_DESTINATIONS = (bytes.fromhex("01e052cccccc"), bytes.fromhex("000000cccccc"))
FDP_SNAP = bytes.fromhex("aaaa0300e0522000")
_TEXT = {1: "name", 3: "port", 5: "description", 6: "model"}


def _addresses(value):
    """Only typed, counted IPv4 entries can supply a launch address."""
    if len(value) < 4:
        return None
    count = int.from_bytes(value[:4], "big")
    pos = 4
    addresses = set()
    # Each entry needs two protocol fields and a two-byte address length.
    if count > (len(value) - pos) // 4:
        return None
    for _ in range(count):
        if pos + 2 > len(value):
            return None
        family, size = value[pos:pos + 2]
        pos += 2
        if not size or pos + size + 2 > len(value):
            return None
        protocol = value[pos:pos + size]
        pos += size
        length = int.from_bytes(value[pos:pos + 2], "big")
        pos += 2
        if not length or pos + length > len(value):
            return None
        if family == 1 and protocol == b"\xcc":
            if length != 4:
                return None
            ip = IPv4Address(value[pos:pos + length])
            if not (ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.packed[0] == 0):
                addresses.add(str(ip))
        pos += length
    return addresses if pos == len(value) else None


def remaining_hold(device, now):
    """Count time in capture and UI queues. Refuse a clock jump before receipt."""
    ttl, deadline = device.get("ttl"), device.get("expires_at")
    if type(ttl) is not int or not 1 <= ttl <= 255 or type(deadline) not in (int, float):
        return 0
    remaining = deadline - now
    return remaining if 0 < remaining <= ttl else 0


def parse_fdp(pkt):
    """Return one complete, unambiguous device/port pair or no observation."""
    raw = bytes(pkt)
    if raw[:6] not in FDP_DESTINATIONS:
        return None
    pos = 12
    # The outer service/customer tags are not the advertised native VLAN.
    for _ in range(2):
        if raw[pos:pos + 2] not in (b"\x81\x00", b"\x88\xa8"):
            break
        pos += 4
    length = int.from_bytes(raw[pos:pos + 2], "big")
    pos += 2
    end = pos + length
    if not 12 <= length <= 1500 or end > len(raw) or raw[pos:pos + 8] != FDP_SNAP:
        return None
    version, hold = raw[pos + 8:pos + 10]
    if version not in (1, 2) or not hold:
        return None
    pos += 12  # LLC/SNAP, version, hold time and checksum
    device = {"protocol": "FDP", "ttl": hold}
    addresses = set()
    unknown_address = False
    native_vlan = None
    while pos < end:
        if end - pos < 4:
            return None
        kind, size = struct.unpack_from("!HH", raw, pos)
        if size < 4 or size > end - pos:
            return None
        value = raw[pos + 4:pos + size]
        pos += size
        if kind in _TEXT:
            key = _TEXT[kind]
            try:
                text = value.rstrip(b"\0").decode("utf-8").strip()
            except UnicodeDecodeError:
                if key in ("name", "port"):
                    return None
                continue
            if key == "description":
                text = text.partition("\n")[0].strip()[:80]
            if not text or not text.isprintable() or len(text) > 255:
                if key in ("name", "port"):
                    return None
                continue
            if key in device and device[key] != text:
                return None
            device[key] = text
        elif kind == 2:
            # Some Net TLVs have an opaque prefix. Never guess an address
            # from a byte offset or use a partial list to choose a target.
            found = _addresses(value)
            if found is None:
                unknown_address = True
            else:
                addresses.update(found)
        elif kind == 0x0102:  # Tagging info, distinct from CDP TLV 10
            if len(value) < 4:
                return None
            vlan = int.from_bytes(value[:2], "big")
            if native_vlan is not None and native_vlan != vlan:
                return None
            native_vlan = vlan
            if 1 <= vlan <= 4094:
                device["vlan"] = vlan

    if any(device.get(field, "").casefold() in ("", "unknown") for field in ("name", "port")):
        return None
    if not unknown_address and len(addresses) == 1:
        device["ip"] = addresses.pop()
    return device
