import socket
import secrets
from scapy.all import (
    sniff, sendp, Ether, IP, UDP, BOOTP, DHCP,
    conf, get_if_list, get_if_hwaddr, get_if_addr
)
from scapy.layers.dhcp import DHCPRevOptions

# ── DHCP Option definitions ───────────────────────────────────────────────────

DHCP_OPTIONS = {
    1:  ("Subnet Mask",          "standard"),
    3:  ("Router / Gateway",     "standard"),
    6:  ("DNS Servers",          "standard"),
    12: ("Hostname",             "standard"),
    15: ("Domain Name",          "standard"),
    28: ("Broadcast Address",    "standard"),
    42: ("NTP Servers",          "notable"),
    43: ("Vendor Specific",      "notable"),
    44: ("WINS Servers",         "notable"),
    51: ("Lease Time",           "standard"),
    54: ("DHCP Server",          "standard"),
    58: ("Renewal Time (T1)",    "standard"),
    59: ("Rebinding Time (T2)",  "standard"),
    66: ("TFTP Server",          "notable"),
    67: ("Bootfile Name",        "notable"),
    119: ("Domain Search List",  "standard"),
    121: ("Classless Static Routes", "notable"),
    150: ("TFTP Server Address", "notable"),
    252: ("WPAD (Proxy)",        "notable"),
}

FLAG_COLOURS = {
    "standard": "#00ff88",   # green
    "notable":  "#ffaa00",   # amber
    "unknown":  "#ff4757",   # red
}


# ── Native adapter configuration ─────────────────────────────────────────────

def get_ip_config(iface=None):
    """Read IP/DHCP metadata for exactly the adapter used by the scanners."""
    from network.platform_info import get_platform_ip_config

    selected = iface if iface is not None else conf.iface
    obj = selected if hasattr(selected, "network_name") else conf.ifaces.get(selected)
    name = getattr(obj, "network_name", None) or str(selected or "")
    result = get_platform_ip_config(name, getattr(obj, "ip", None),
                                    getattr(obj, "mac", None))
    result["interface"] = name
    return result


# ── DHCP option sniffer ───────────────────────────────────────────────────────

def _find_active_iface():
    """Return the Scapy interface name that has a non-loopback IPv4 address."""
    for iface in get_if_list():
        try:
            addr = get_if_addr(iface)
            if addr and not addr.startswith("127.") and addr != "0.0.0.0":
                return iface
        except Exception:
            continue
    return conf.iface


def get_dhcp_options(timeout=10, iface=None):
    """
    Send a DHCP INFORM packet and sniff the ACK to get full scope options.
    Returns a list of (option_number, label, value, flag) tuples.
    Falls back to an empty list if nothing is captured.
    Pass iface (scapy interface name) to bind to a specific adapter.
    """
    options = []

    try:
        iface = iface or _find_active_iface()
        my_ip  = get_if_addr(iface)
        my_mac = get_if_hwaddr(iface)

        if not my_ip or my_ip == "0.0.0.0":
            return options

        # Build a DHCP INFORM — tells the server we already have an IP,
        # please just send us the options
        xid = secrets.randbits(32)
        mac_bytes = bytes.fromhex(my_mac.replace(":", "").replace("-", ""))

        dhcp_inform = (
            Ether(dst="ff:ff:ff:ff:ff:ff", src=my_mac) /
            IP(src=my_ip, dst="255.255.255.255") /
            UDP(sport=68, dport=67) /
            BOOTP(
                op=1,
                xid=xid,
                ciaddr=my_ip,
                chaddr=mac_bytes
            ) /
            DHCP(options=[
                ("message-type", "inform"),
                ("param_req_list", [1, 3, 6, 12, 15, 28, 42, 43, 44,
                                     51, 54, 58, 59, 66, 67, 119, 121, 150, 252]),
                "end"
            ])
        )

        def _is_dhcp_ack(pkt):
            return (
                pkt.haslayer(BOOTP) and pkt.haslayer(DHCP) and
                pkt[BOOTP].op == 2 and
                pkt[BOOTP].xid == xid and
                pkt[BOOTP].chaddr[:len(mac_bytes)] == mac_bytes and
                any(opt[0] == "message-type" and opt[1] == 5
                    for opt in pkt[DHCP].options
                    if isinstance(opt, tuple) and len(opt) > 1)
            )

        result = sniff(
            iface=iface,
            lfilter=_is_dhcp_ack,
            count=1,
            timeout=timeout,
            store=True,
            # Open the capture socket before sending, so a fast ACK is not lost.
            started_callback=lambda: sendp(dhcp_inform, iface=iface, verbose=False)
        )

        if not result:
            return options

        pkt = result[0]

        for opt in pkt[DHCP].options:
            if not isinstance(opt, tuple) or not opt or opt[0] == "end":
                continue
            opt_name_raw = opt[0]
            # Scapy expands multi-address options into (name, value1, value2, ...).
            opt_val      = opt[1:] if len(opt) > 2 else (opt[1] if len(opt) > 1 else "")

            opt_num = _option_number(opt_name_raw)
            if opt_num in (None, 0, 53):   # unrecognised, padding, message type
                continue

            label, flag = DHCP_OPTIONS.get(opt_num, (f"Option {opt_num}", "unknown"))

            # Format the value into something readable
            value = _format_option_value(opt_num, opt_val)

            options.append((opt_num, label, value, flag))

        options.sort(key=lambda x: x[0])

    except Exception as e:
        options.append((0, "Error", str(e), "unknown"))

    return options


def _option_number(name):
    """Scapy names the options it knows and numbers the rest. Use its own table,
    because the names differ between Scapy versions."""
    if isinstance(name, int):
        return name
    return DHCPRevOptions.get(name, (None,))[0]


def _domain_list(data):
    """Decode option 119 (RFC 3397), DNS names with optional compression."""
    names, pos = [], 0
    while pos < len(data):
        labels, cursor, end = [], pos, None
        while data[cursor]:
            length = data[cursor]
            if length >= 0xC0:
                target = (length & 0x3F) << 8 | data[cursor + 1]
                end = end or cursor + 2
                if target >= cursor:
                    raise ValueError("Invalid compression pointer")
                cursor = target
                continue
            label = data[cursor + 1:cursor + 1 + length]
            if length > 63 or len(label) != length:
                raise ValueError("Invalid label")
            labels.append(label.decode("ascii"))
            cursor += 1 + length
            if len(labels) > 127:
                raise ValueError("Name too long")
        names.append(".".join(labels))
        pos = end or cursor + 1
    return ", ".join(names)


def _format_option_value(opt_num, raw):
    """Turn raw Scapy option values into human-readable strings."""
    try:
        if opt_num == 119 and isinstance(raw, bytes):
            try:
                return _domain_list(raw)
            except (ValueError, IndexError):
                return raw.hex()
        if isinstance(raw, (list, tuple)):
            return ", ".join(_format_single(v) for v in raw)
        if opt_num in (51, 58, 59):   # time values in seconds
            secs = int(raw)
            if secs >= 86400:
                return f"{secs // 86400}d {(secs % 86400) // 3600}h"
            elif secs >= 3600:
                return f"{secs // 3600}h {(secs % 3600) // 60}m"
            else:
                return f"{secs // 60}m"
        return _format_single(raw)
    except Exception:
        return str(raw)


def _format_single(v):
    if isinstance(v, bytes):
        # Binary options such as 43 can be valid UTF-8 control characters.
        try:
            text = v.decode("utf-8").strip("\x00\r\n")
        except UnicodeDecodeError:
            return v.hex()
        return text if text.isprintable() and (text or not v) else v.hex()
    try:
        socket.inet_ntoa(v.to_bytes(4, "big") if isinstance(v, int) else v)
        return socket.inet_ntoa(v)
    except Exception:
        pass
    return str(v)
