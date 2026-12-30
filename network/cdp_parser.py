from collections import defaultdict
import struct

from network.discovery import (counted_addresses, first_line, payload_offset, readable,
                               set_addresses, settle)


# CDP shares its destination with UDLD, VTP and DTP, and its PID with FDP.
CDP_DESTINATION = bytes.fromhex("01000ccccccc")
CDP_SNAP = bytes.fromhex("aaaa0300000c2000")


def parse_cdp(pkt):
    """Read one announcement. An optional field that is damaged does not hide the rest."""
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
    found = defaultdict(set)
    addresses = []
    while end - offset >= 4:
        kind, size = struct.unpack_from("!HH", raw, offset)
        if size < 4 or offset + size > end:
            break  # Nothing after this can be placed. Keep what came before.
        value = raw[offset+4:offset+size]
        offset += size
        if kind in (1, 3):
            text = readable(value)
            found["name" if kind == 1 else "port"].add("" if text.casefold() == "unknown" else text)
        elif kind == 2:
            addresses += counted_addresses(value) or ()
        elif kind in (5, 6):
            found["description" if kind == 5 else "model"].add(first_line(value))
        elif kind == 10 and len(value) == 2:
            vlan = int.from_bytes(value, "big")
            if 1 <= vlan <= 4094:
                found["vlan"].add(vlan)
    device = {"protocol": "CDP", **settle(found)}
    set_addresses(device, addresses)
    return device if "name" in device and "port" in device else None
