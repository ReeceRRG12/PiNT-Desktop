"""Shared Ethernet framing and counted SNAP address records."""

from ipaddress import IPv4Address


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


def counted_addresses(value):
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
