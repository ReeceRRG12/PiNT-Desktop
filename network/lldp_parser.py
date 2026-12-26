import struct

# Port ID subtypes, IEEE 802.1AB
INTERFACE_ALIAS = 1
MAC_ADDRESS = 3
INTERFACE_NAME = 5
LOCALLY_ASSIGNED = 7


def parse_lldp(pkt):
    raw = bytes(pkt)
    device = {"protocol": "LLDP"}

    pos = 14  # skip Ethernet header

    port_id = ""
    port_id_subtype = 0
    port_description = ""

    while pos + 2 <= len(raw):
        header = struct.unpack_from("!H", raw, pos)[0]
        tlv_type = (header >> 9) & 0x7F
        tlv_len  = header & 0x1FF
        pos += 2

        if tlv_type == 0:
            break
        if pos + tlv_len > len(raw):
            break

        value = raw[pos: pos + tlv_len]
        pos += tlv_len

        if tlv_type == 2:  # Port ID
            port_id_subtype = value[0] if value else 0
            if port_id_subtype in (INTERFACE_ALIAS, INTERFACE_NAME, LOCALLY_ASSIGNED):
                port_id = value[1:].decode("utf-8", errors="ignore").strip()
            elif port_id_subtype == MAC_ADDRESS and len(value) == 7:
                port_id = value[1:].hex(":").upper()

        elif tlv_type == 3 and value == b"\x00\x00":
            return None  # A zero lifetime withdraws this neighbour.

        elif tlv_type == 4:  # Port Description
            port_description = value.decode("utf-8", errors="ignore").strip()

        elif tlv_type == 5:  # System Name
            device["name"] = value.decode("utf-8", errors="ignore").strip()

        elif tlv_type == 6:  # System Description
            raw_desc = value.decode("utf-8", errors="ignore").strip()
            # Trim kernel strings — take only the first line
            device["description"] = raw_desc.splitlines()[0][:80] if raw_desc else ""

        elif tlv_type == 8:  # Management Address
            if len(value) >= 6 and value[1] == 1:  # subtype 1 = IPv4
                ip_bytes = value[2:6]
                device["ip"] = f"{ip_bytes[0]}.{ip_bytes[1]}.{ip_bytes[2]}.{ip_bytes[3]}"

        elif tlv_type == 127:  # Organizationally Specific
            if len(value) < 4:
                continue
            oui     = value[0:3]
            subtype = value[3]
            # IEEE 802.1 OUI = 00:80:c2, subtype 1 = Port VLAN ID
            if oui == b'\x00\x80\xc2' and subtype == 0x01 and len(value) >= 6:
                device["vlan"] = struct.unpack_from("!H", value, 4)[0]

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
