import time
import math
from datetime import datetime, timezone

from network import capture_backend  # Install the read-only policy before Scapy loads.
from scapy.all import sniff

from network import adapters
from network.capture import capture_error_message
from network.lldp_parser import parse_lldp
from network.cdp_parser import CDP_DESTINATION, parse_cdp
from network.fdp_parser import FDP_DESTINATIONS, parse_fdp


PORT_FILTER = (
    "ether proto 0x88cc or "
    "((ether[12:2] = 0x8100 or ether[12:2] = 0x88a8) and "
    "(ether[16:2] = 0x88cc or ((ether[16:2] = 0x8100 or ether[16:2] = 0x88a8) "
    "and ether[20:2] = 0x88cc))) or "
) + " or ".join(
    f"ether dst {mac.hex(':')}" for mac in (CDP_DESTINATION, *FDP_DESTINATIONS)
)


def _identifies_switch(device):
    fields = ("name", "ip", "ips") if device.get("port_is_mac") else ("name", "ip", "ips", "port")
    return any(device.get(key) not in (None, "", "Unknown") for key in fields)


def scan(callback, timeout=30, iface=None, error_callback=None, cancel=None):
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
        elif raw[:6] == CDP_DESTINATION:
            device = parse_cdp(raw)
        else:
            device = parse_lldp(raw)
        if not device or not _identifies_switch(device):
            return
        now = time.time()
        stamp = getattr(pkt, "time", None)
        received = now if stamp is None else float(stamp)
        if not math.isfinite(received) or received < 0:
            return
        received = min(now, received)
        if device["protocol"] == "FDP":
            device["expires_at"] = received + device["ttl"]
            if device["expires_at"] <= now:
                return
        device["capture_iface"] = getattr(adapter, "network_name", adapter)
        device["observed_at"] = datetime.fromtimestamp(received, timezone.utc).isoformat()
        result = device

    try:
        adapter = adapters.find(iface)
        if cancel and cancel.is_set():
            return
        # Nothing joins the groups that switches announce to, so many cards only pass
        # these frames on in promiscuous mode. The filter still admits nothing else.
        sniff(iface=adapter, filter=PORT_FILTER, promisc=True, prn=handle,
              stop_filter=lambda pkt: result is not None or bool(cancel and cancel.is_set()),
              store=False, timeout=timeout)
    except Exception as exc:
        if error_callback:
            error_callback(capture_error_message(exc))
            return
        raise
    callback(result)
