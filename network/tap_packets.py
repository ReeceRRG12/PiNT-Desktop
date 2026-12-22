"""Read and build the few packets PiNT Tap needs. No capture, sockets or Tk here.

Every frame comes from the network, so it is untrusted. Short, damaged or
unrelated frames return None and never raise.
"""

import struct
from typing import NamedTuple

ANY = "0.0.0.0"
ALL_ROUTERS = "224.0.0.2"
MDNS = "224.0.0.251"
# The first group carries PTPv2 and the PTPv1 default domain. The others carry
# the PTPv1 alternate domains. None is in 224.0.0.x, so a snooping switch only
# sends them to ports that have joined.
PTP_GROUPS = ("224.0.1.129", "224.0.1.130", "224.0.1.131", "224.0.1.132")
DANTE_TYPES = ("_netaudio-arc._udp.local.", "_netaudio-cmc._udp.local.")

_WANTED = "igmp or (udp and (port 319 or port 320 or port 5353))"
FILTER = f"{_WANTED} or (vlan and ({_WANTED}))"


class Query(NamedTuple):
    """An IGMP query. A general query has group 0.0.0.0."""
    vlan: int | None
    source: str
    mac: str
    version: int
    group: str
    interval: int | None  # Only IGMPv3 states its interval.


class Join(NamedTuple):
    """An IGMPv1 or v2 join. A snooping switch normally sends these only to routers."""
    vlan: int | None
    source: str
    mac: str


class Lead(NamedTuple):
    """A PTPv1 Sync or PTPv2 Announce, which both name the current leader."""
    vlan: int | None
    source: str
    version: int
    domain: str
    sender: str
    clock: str            # Stays the same when a boundary clock passes it on.
    rank: str
    interval: float | None


class Follow(NamedTuple):
    """A PTP Delay_Req, which only a following clock sends."""
    vlan: int | None
    source: str
    version: int
    domain: str
    sender: str


class Reply(NamedTuple):
    """An mDNS response that mentions a Dante service. The payload is undecoded."""
    vlan: int | None
    source: str
    payload: bytes


def _ip(data):
    return ".".join(map(str, data))


def _seconds(exponent):
    """PTP states intervals as a signed power of two. Ignore implausible values."""
    value = exponent - 256 if exponent > 127 else exponent
    return 2.0 ** value if -7 <= value <= 6 else None


def _igmp(vlan, source, frame, body):
    if len(body) < 8:
        return None
    mac = frame[6:12].hex(":")
    if body[0] in (0x12, 0x16):
        # Many switches flood 01:00:5e:00:00:xx whatever their settings, so a join sent there
        # shows nothing. An IGMPv3 join shows nothing either, because IGMPv2 snooping can flood it.
        return Join(vlan, source, mac) if frame[:3] == b"\x01\0\x5e" and frame[3:5] != b"\0\0" else None
    if body[0] != 0x11 or 8 < len(body) < 12:
        return None
    version = 3 if len(body) >= 12 else 2 if body[1] else 1
    interval = None
    if version == 3:
        code = body[9]
        interval = code if code < 128 else (code & 15 | 16) << ((code >> 4 & 7) + 3)
    return Query(vlan, source, mac, version, _ip(body[4:8]), interval or None)


def _ptp(vlan, source, data):
    if len(data) < 34:
        return None
    if data[0] == 0 and data[1] == 1:
        name = data[4:20].split(b"\0")[0].decode("ascii", "replace")
        domain = "".join(c for c in name if c.isprintable()) or "unnamed"
        sender = data[22:28].hex()
        if data[32] == 1:
            return Follow(vlan, source, 1, domain, sender)
        if data[32] == 0 and len(data) >= 84:
            rank = f"Stratum {data[67]}" + (", preferred" if data[77] else "")
            return Lead(vlan, source, 1, domain, sender, data[54:60].hex(), rank, _seconds(data[83]))
    elif data[1] & 15 == 2:  # PTP 2.1 puts its minor version in the high bits.
        kind, domain, sender = data[0] & 15, str(data[4]), data[20:28].hex()
        if kind == 1:
            return Follow(vlan, source, 2, domain, sender)
        # An alternate master is a standby that announces itself by design.
        if kind == 11 and len(data) >= 64 and not data[6] & 1:
            rank = f"Priority {data[47]}/{data[52]}, class {data[48]}"
            return Lead(vlan, source, 2, domain, sender, data[53:61].hex(), rank, _seconds(data[33]))
    return None


def parse(frame):
    """Return a Query, Join, Lead, Follow or Reply from an Ethernet frame, or None."""
    size = len(frame)
    if size < 34:
        return None
    at, kind, vlan = 14, frame[12] << 8 | frame[13], None
    while kind in (0x8100, 0x88A8) and size >= at + 4:
        # A tag of 0 carries priority only, so the frame is still untagged.
        vlan = (frame[at] << 8 | frame[at + 1]) & 0xFFF or None
        kind = frame[at + 2] << 8 | frame[at + 3]
        at += 4
    if kind != 0x0800 or size < at + 20 or frame[at] >> 4 != 4:
        return None
    header = (frame[at] & 15) * 4
    # The stated length excludes the padding on short Ethernet frames.
    end = min(size, at + (frame[at + 2] << 8 | frame[at + 3]))
    fragment = (frame[at + 6] << 8 | frame[at + 7]) & 0x3FFF
    if header < 20 or fragment:
        return None
    body, source, protocol = frame[at + header:end], _ip(frame[at + 12:at + 16]), frame[at + 9]
    if protocol == 2:
        return _igmp(vlan, source, frame, body)
    if protocol != 17 or len(body) < 8:
        return None
    sender, port, length = struct.unpack_from("!HHH", body)
    data = body[8:length]
    if port in (319, 320):
        return _ptp(vlan, source, data)
    if sender == 5353 and len(data) >= 12 and data[2] & 0x80 and b"_netaudio-" in data.lower():
        return Reply(vlan, source, data)
    return None


def hardware(identity):
    """Reduce a clock or Dante ID to 12 hex digits so the two can be compared.

    Six-byte IDs are already an address. Eight-byte IDs either carry ff:fe in
    the middle or end in 0000. Return "" for anything else.
    """
    if len(identity) == 12:
        return identity
    if len(identity) == 16:
        if identity[6:10] in ("fffe", "ffff"):
            return identity[:6] + identity[10:]
        if identity.endswith("0000"):
            return identity[:12]
    return ""


def _checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _pack(address):
    return bytes(map(int, address.split(".")))


def _frame(mac, source, group, protocol, body, *, ttl, tos=0, options=b""):
    """Wrap a multicast packet in IPv4 and Ethernet, padded to the minimum size."""
    target = _pack(group)
    words = 5 + len(options) // 4
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | words, tos, words * 4 + len(body), 0, 0,
                         ttl, protocol, 0, _pack(source), target) + options
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    ethernet = bytes((1, 0, 0x5E, target[1] & 127, target[2], target[3])) + bytes.fromhex(mac)
    return (ethernet + b"\x08\x00" + header + body).ljust(60, b"\0")


def _membership(kind, mac, source, group, destination):
    body = bytes((kind, 0, 0, 0)) + _pack(group)
    body = body[:2] + struct.pack("!H", _checksum(body)) + body[4:]
    # RFC 2236 requires a TTL of 1 and the Router Alert option.
    return _frame(mac, source, destination, 2, body, ttl=1, tos=0xC0, options=b"\x94\x04\0\0")


def join(mac, source, group):
    """IGMPv2 report. IGMPv3 switches accept it, and IGMPv2-only switches need it."""
    return _membership(0x16, mac, source, group, group)


def leave(mac, source, group):
    return _membership(0x17, mac, source, group, ALL_ROUTERS)


def dante_query(mac, source):
    """One mDNS question for each Dante service type."""
    data = struct.pack("!6H", 0, 0, len(DANTE_TYPES), 0, 0, 0)
    for name in DANTE_TYPES:
        for label in name.strip(".").split("."):
            data += bytes((len(label),)) + label.encode()
        data += b"\0" + struct.pack("!HH", 12, 1)
    length = 8 + len(data)
    pseudo = _pack(source) + _pack(MDNS) + struct.pack("!HH", 17, length)
    udp = struct.pack("!HHH", 5353, 5353, length)
    check = _checksum(pseudo + udp + b"\0\0" + data) or 0xFFFF
    return _frame(mac, source, MDNS, 17, udp + struct.pack("!H", check) + data, ttl=255)
