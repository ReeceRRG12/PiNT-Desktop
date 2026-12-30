from collections import defaultdict
import struct

from network.discovery import (first_line, payload_offset, readable, set_addresses, settle,
                               usable_address)

# Port ID subtypes, IEEE 802.1AB
INTERFACE_ALIAS = 1
MAC_ADDRESS = 3
INTERFACE_NAME = 5
LOCALLY_ASSIGNED = 7


def parse_lldp(pkt):
    """Read one announcement. An optional field that is damaged does not hide the rest."""
    raw = bytes(pkt)
    pos = payload_offset(raw)
    if pos is None or raw[pos:pos+2] != b"\x88\xcc":
        return None
    pos += 2
    mandatory = 1
    found = defaultdict(set)
    addresses = []

    port_id = ""
    port_id_subtype = 0

    while pos + 2 <= len(raw):
        header = struct.unpack_from("!H", raw, pos)[0]
        tlv_type = (header >> 9) & 0x7F
        tlv_len  = header & 0x1FF
        pos += 2

        # Some switches leave out the End marker. Keep what came before a field that was cut short.
        if tlv_type == 0 or pos + tlv_len > len(raw):
            break
        value = raw[pos: pos + tlv_len]
        pos += tlv_len

        if mandatory <= 3 or tlv_type <= 3:
            # Chassis, port and lifetime must come first, in that order and once each.
            if tlv_type != mandatory or (tlv_type < 3 and not 2 <= tlv_len <= 256):
                return None
            mandatory += 1

        if tlv_type == 2:  # Port ID
            port_id_subtype = value[0]
            if port_id_subtype in (INTERFACE_ALIAS, INTERFACE_NAME, LOCALLY_ASSIGNED):
                port_id = readable(value[1:])
            elif port_id_subtype == MAC_ADDRESS and len(value) == 7:
                port_id = value[1:].hex(":").upper()

        elif tlv_type == 3 and (tlv_len < 2 or value[:2] == b"\x00\x00"):
            return None  # A zero lifetime withdraws this neighbour.

        elif tlv_type == 4:
            found["port_description"].add(readable(value))

        elif tlv_type == 5:
            found["name"].add(readable(value))

        elif tlv_type == 6:
            # Trim kernel strings — take only the first line
            found["description"].add(first_line(value)[:80])

        elif tlv_type == 8 and tlv_len >= 6 and value[:2] == b"\x05\x01":
            # Its length covers the family and four bytes. What follows never changes the address.
            addresses.append(usable_address(value[2:6]))

        elif tlv_type == 127 and tlv_len >= 6 and value[:4] == b"\x00\x80\xc2\x01":
            vlan = int.from_bytes(value[4:6], "big")
            if 1 <= vlan <= 4094:
                found["vlan"].add(vlan)

    if mandatory <= 3:
        return None
    device = {"protocol": "LLDP", **settle(found)}
    set_addresses(device, addresses)
    port_description = device.pop("port_description", "")

    # An interface name is the real port. The description is often free text set
    # by an administrator. Other ID types can be a bare index or MAC, so there
    # the description comes first. Keep whichever value is not the main one.
    if port_id_subtype == INTERFACE_NAME and port_id:
        device["port"] = port_id
        if port_description and port_description != port_id:
            device["port_detail"] = f"Description: {port_description}"
    else:
        device["port"] = port_description or port_id or "Unknown"
        if port_description and port_id and port_id != port_description:
            device["port_detail"] = f"Port ID: {port_id}"

    # A MAC alone can come from any LLDP host, including this computer.
    device["port_is_mac"] = port_id_subtype == MAC_ADDRESS and not port_description

    return device
