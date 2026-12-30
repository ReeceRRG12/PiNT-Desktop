import struct

from network.discovery import counted_addresses, payload_offset


# CDP shares its destination with UDLD, VTP and DTP, and its PID with FDP.
CDP_DESTINATION = bytes.fromhex("01000ccccccc")
CDP_SNAP = bytes.fromhex("aaaa0300000c2000")


def parse_cdp(pkt):
    raw = bytes(pkt)
    offset = payload_offset(raw)
    if offset is None or raw[:6] != CDP_DESTINATION:
        return None
    length = int.from_bytes(raw[offset:offset+2], "big")
    offset += 2
    end = offset + length
    if (not 12 <= length <= 1500 or end > len(raw) or raw[offset:offset+8] != CDP_SNAP
            or raw[offset+8] not in (1, 2) or not raw[offset+9]):
        return None
    offset += 12
    device = {"protocol": "CDP"}
    addresses = set()
    while offset < end:
        if end - offset < 4:
            return None
        kind, size = struct.unpack_from("!HH", raw, offset)
        if size < 4 or offset + size > end:
            return None
        value = raw[offset+4:offset+size]
        offset += size
        if kind in (1, 3):
            key = "name" if kind == 1 else "port"
            try:
                text = value.decode().strip()
            except UnicodeError:
                return None
            if (not text or not text.isprintable() or text.casefold() == "unknown"
                    or device.setdefault(key, text) != text):
                return None
        elif kind == 2:
            found = counted_addresses(value)
            if found is None:
                return None
            addresses.update(found)
        elif kind in (5, 6):
            device["description" if kind == 5 else "model"] = value.decode(
                errors="replace").partition("\n")[0].strip()
        elif kind == 10:
            if len(value) != 2:
                return None
            vlan = int.from_bytes(value, "big")
            if 1 <= vlan <= 4094 and device.setdefault("vlan", vlan) != vlan:
                return None
    if len(addresses) == 1:
        device["ip"] = addresses.pop()
    return device if device.get("name") and device.get("port") else None
