import time

from scapy.all import sniff

from network import adapters
from network.capture import capture_error_message
from network.lldp_parser import parse_lldp
from network.cdp_parser import CDP_DESTINATION, parse_cdp
from network.fdp_parser import FDP_DESTINATIONS, parse_fdp


PORT_FILTER = "ether proto 0x88cc or " + " or ".join(
    f"ether dst {mac.hex(':')}" for mac in (CDP_DESTINATION, *FDP_DESTINATIONS)
)


def _identifies_switch(device):
    fields = ("name", "ip") if device.get("port_is_mac") else ("name", "ip", "port")
    return any(device.get(key) not in (None, "", "Unknown") for key in fields)


def scan(callback, timeout=30, iface=None, error_callback=None):
    """Complete once with the first usable advertisement on this adapter."""
    result = None

    def handle(pkt):
        nonlocal result
        if result is not None:
            return  # Never combine fields from different announcements.
        raw = bytes(pkt)
        if len(raw) < 14:
            return
        if raw[:6] in FDP_DESTINATIONS:
            device = parse_fdp(raw)
            if device:
                now = time.time()
                # Count capture buffering against the hold time as well.
                stamp = getattr(pkt, "time", None)
                received = now if stamp is None else min(now, float(stamp))
                device["expires_at"] = received + device["ttl"]
                if device["expires_at"] <= now:
                    return
        elif raw[12:14] == b"\x88\xcc":
            device = parse_lldp(pkt)
        elif raw[:6] == CDP_DESTINATION:
            device = parse_cdp(raw)
        else:
            return
        if device and _identifies_switch(device):
            result = device

    try:
        sniff(iface=adapters.find(iface), filter=PORT_FILTER,
              prn=handle, stop_filter=lambda pkt: result is not None, store=False,
              timeout=timeout)
    except Exception as exc:
        if error_callback:
            error_callback(capture_error_message(exc))
            return
        raise
    callback(result)
