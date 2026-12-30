"""Shared Ethernet framing, text and counted SNAP address records."""

from ipaddress import IPv4Address

_BLANK = b"\0\t\r\n "


def payload_offset(raw):
    """Locate length or EtherType after at most two supported VLAN tags."""
    pos = 12
    for _ in range(2):
        if raw[pos:pos+2] not in (b"\x81\x00", b"\x88\xa8"):
            break
        if len(raw) < pos + 6 or int.from_bytes(raw[pos+2:pos+4], "big") & 4095 == 4095:
            return None
        pos += 4
    return pos if len(raw) >= pos + 2 else None


def readable(value):
    """Text sent by a switch, which can end in NULs or use another character set.

    Anything that cannot be shown becomes U+FFFD, so that damage stays visible.
    """
    text = value.strip(_BLANK).decode("utf-8", errors="replace")
    return "".join(c if c.isprintable() else " " if c.isspace() else "\ufffd" for c in text).strip()[:255]


def first_line(value):
    lines = value.strip(_BLANK).splitlines()
    return readable(lines[0]) if lines else ""


def settle(found):
    """Keep each field that has one value. A blank, or two that differ, leaves it unknown."""
    device = {}
    for name, values in found.items():
        values.discard("")
        if len(values) == 1:
            device[name] = values.pop()
    return device


def usable_address(packed):
    """An IPv4 address that a switch could answer on, or an empty string."""
    ip = IPv4Address(packed)
    return "" if ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.packed[0] == 0 else str(ip)


def set_addresses(device, addresses):
    """One address can be opened straight away. The user chooses between several."""
    different = list(dict.fromkeys(filter(None, addresses)))
    if len(different) == 1:
        device["ip"] = different[0]
    elif different:
        device["ips"] = different


def address_text(device):
    """Every address that the switch advertised, for copying and exports."""
    return ", ".join(device.get("ips") or ()) or device.get("ip", "Unknown")


def counted_addresses(value):
    """Only typed, counted IPv4 entries can supply a launch address. Keep the switch's order."""
    if len(value) < 4:
        return None
    count = int.from_bytes(value[:4], "big")
    pos = 4
    addresses = []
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
            addresses.append(usable_address(value[pos:pos + length]))
        pos += length
    return addresses if pos == len(value) else None
