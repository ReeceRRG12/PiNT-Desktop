from ipaddress import IPv4Address
import struct

from network.discovery import payload_offset

# Port ID subtypes, IEEE 802.1AB
INTERFACE_ALIAS = 1
MAC_ADDRESS = 3
INTERFACE_NAME = 5
LOCALLY_ASSIGNED = 7


def parse_lldp(pkt):
    raw = bytes(pkt)
    device = {"protocol": "LLDP"}

    pos = payload_offset(raw)
    if pos is None or raw[pos:pos+2] != b"\x88\xcc":
        return None
    pos += 2
    mandatory = 1
    seen = set()
    addresses = set()

    port_id = ""
    port_id_subtype = 0
    port_description = ""

    while pos + 2 <= len(raw):
        header = struct.unpack_from("!H", raw, pos)[0]
        tlv_type = (header >> 9) & 0x7F
        tlv_len  = header & 0x1FF
        pos += 2

        if tlv_type == 0:
            if tlv_len or mandatory != 4:
                return None
            break
        if pos + tlv_len > len(raw):
            return None
        if mandatory <= 3:
            if tlv_type != mandatory:
                return None
            mandatory += 1
        if tlv_type <= 7:
            if tlv_type in seen:
                return None
            seen.add(tlv_type)

        value = raw[pos: pos + tlv_len]
        pos += tlv_len

        if tlv_type in (1, 2):
            if not 2 <= len(value) <= 256 or not 1 <= value[0] <= 7:
                return None
            if value[0] == (4 if tlv_type == 1 else 3) and len(value) != 7:
                return None
            if value[0] == (5 if tlv_type == 1 else 4):
                if len(value) < 3 or (value[1] in (1, 2) and len(value) != (6 if value[1] == 1 else 18)):
                    return None
        if tlv_type == 2:  # Port ID
            port_id_subtype = value[0] if value else 0
            if port_id_subtype in (INTERFACE_ALIAS, INTERFACE_NAME, LOCALLY_ASSIGNED):
                try:
                    port_id = value[1:].decode().strip()
                except UnicodeError:
                    return None
                if not port_id or not port_id.isprintable():
                    return None
            elif port_id_subtype == MAC_ADDRESS and len(value) == 7:
                port_id = value[1:].hex(":").upper()

        elif tlv_type == 3 and (len(value) != 2 or value == b"\x00\x00"):
            return None  # A zero lifetime withdraws this neighbour.

        elif tlv_type == 4:  # Port Description
            port_description = value.decode("utf-8", errors="ignore").strip()

        elif tlv_type == 5:  # System Name
            device["name"] = value.decode("utf-8", errors="ignore").strip()

        elif tlv_type == 6:  # System Description
            raw_desc = value.decode("utf-8", errors="ignore").strip()
            # Trim kernel strings — take only the first line
            device["description"] = raw_desc.splitlines()[0][:80] if raw_desc else ""

        elif tlv_type == 7 and len(value) != 4:
            return None
        elif tlv_type == 8:
            # Address length includes its family, then subtype, interface number and OID.
            if not value or not 2 <= value[0] <= 32:
                return None
            oid = 6 + value[0]
            if (oid >= len(value) or value[oid] > 128 or oid + 1 + value[oid] != len(value)
                    or value[1 + value[0]] not in (1, 2, 3)):
                return None
            if value[1] == 1:
                if value[0] != 5:
                    return None
                ip = IPv4Address(value[2:6])
                if not (ip.is_loopback or ip.is_reserved or ip.is_multicast or ip.packed[0] == 0):
                    addresses.add(str(ip))
            elif value[1] == 2 and value[0] != 17:
                return None
        elif tlv_type == 127:
            if len(value) < 4:
                return None
            if value[:4] == b"\x00\x80\xc2\x01":
                if len(value) != 6:
                    return None
                vlan = int.from_bytes(value[4:], "big")
                if 1 <= vlan <= 4094 and device.setdefault("vlan", vlan) != vlan:
                    return None
    else:
        return None  # No complete End TLV.
    if len(addresses) == 1:
        device["ip"] = addresses.pop()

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
