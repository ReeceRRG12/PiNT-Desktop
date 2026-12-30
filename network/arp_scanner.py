"""Find the devices on a local network by asking for every address with ARP."""

from ipaddress import IPv4Address, IPv4Network
import math
import socket
from time import monotonic, sleep

from network import adapters
from network.capture import AdapterError, capture_error_message
from network.flow_path import snapshot

RATE = 1000  # Requests a second. Every device on the network has to read each one.
_MAX_ADDRESSES = 65536
_MAX_SECONDS = 180
_BURST = 100
_GIVE_UP = 2  # Seconds without being able to send.
_FILTER = "arp and arp[7] = 2"
_REQUEST, _REPLY = (b"\x08\x06\x00\x01\x08\x00\x06\x04\x00" + bytes([kind]) for kind in (1, 2))


def get_subnet_for_iface(iface):
    """
    Return the network CIDR string (e.g. '192.168.1.0/24') for the given
    Scapy interface name, or None if it cannot be determined.
    """
    try:
        name = snapshot(iface or adapters.find(None).network_name).name
        return str(adapters.networks(name)[0].network)
    except Exception:
        return None


def scan_arp(network, iface=None, timeout=3, callback=None, error_callback=None, warning_callback=None,
             cancel=None):
    """
    ARP-sweep *network* (CIDR string, e.g. '192.168.1.0/24').

    Calls callback(results) when complete where results is a list of dicts:
        {"ip": str, "mac": str, "hostname": str}
    sorted by IP address.

    If the sweep was cut short but devices had answered, warning_callback(message)
    runs just before callback. Without one, a sweep that was cut short is an error.
    """
    try:
        targets = IPv4Network(network)
        if targets.num_addresses > _MAX_ADDRESSES:
            raise AdapterError("Choose a /16 or smaller network for each scan.")
        if not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise AdapterError("Choose a timeout of up to 60 seconds.")
        if cancel and cancel.is_set():
            return []
        deadline = monotonic() + _MAX_SECONDS
        found, problem = _sweep(targets, iface, timeout, cancel, deadline)
        if cancel and cancel.is_set():
            return []
        if problem and not (found and warning_callback):
            raise AdapterError(problem)

        results = []
        for ip, mac in sorted(found.items()):
            if cancel and cancel.is_set():
                return []
            hostname = ""
            if monotonic() >= deadline:
                problem = problem or "Time limit reached. Some host names were not looked up."
            else:
                try:
                    hostname = socket.gethostbyaddr(str(ip))[0]
                except OSError:
                    pass
            results.append({"ip": str(ip), "mac": mac, "hostname": hostname})

    except Exception as exc:
        if error_callback:
            error_callback(capture_error_message(exc))
            return []
        raise

    if problem:
        warning_callback(problem)
    if callback:
        callback(results)
    return results


def _sweep(targets, iface, timeout, cancel, deadline):
    """Return the hardware address of each device that answered, and what cut the sweep short."""
    adapter = adapters.find(iface)
    snap = snapshot(adapter.network_name)
    if not snap.mac or snap.up is False:
        raise AdapterError("This adapter has no Ethernet link. Connect it, or choose another adapter.")
    mac = bytes.fromhex(adapters.own_mac(snap.name, snap.mac))
    # Some devices ignore a sender outside their own network. With no address, ask as a probe does.
    own = adapters.networks(snap.name)
    source = next((item.ip for item in own if item.network.overlaps(targets)),
                  own[0].ip if own else IPv4Address(0))
    request = b"\xff" * 6 + mac + _REQUEST + mac + source.packed + bytes(6)

    found, asked, total = {}, 0, targets.num_addresses
    def stopped():
        return (cancel and cancel.is_set()) or monotonic() >= deadline

    if stopped():
        return {}, "Search stopped before opening the adapter."
    sock = adapters.open_ethernet(adapter, _FILTER)

    def listen(seconds):
        until = monotonic() + seconds
        while not stopped() and (left := until - monotonic()) > 0:
            if not sock.select([sock], min(left, 0.2)):
                continue
            frame = adapters.read(sock)
            if not frame:
                sleep(0.02)
            elif len(frame) >= 42 and frame[12:22] == _REPLY and frame[22:28] != mac:
                ip = IPv4Address(frame[28:32])
                if ip in targets:
                    found.setdefault(ip, frame[22:28].hex(":").upper())

    try:
        start = sent = monotonic()
        while asked < total:
            if stopped():
                return found, f"Search stopped after {asked} of {total} addresses."
            now = monotonic()
            # Reading can take a while on Windows, so send all that are due by now.
            due = min(total, asked + _BURST, int((now - start) * RATE) + 1)
            while asked < due and not stopped() and adapters.send(sock, request + targets[asked].packed):
                asked, sent = asked + 1, now
            if asked < due and now - sent > _GIVE_UP:
                return found, f"The adapter stopped sending after {asked} of {total} addresses."
            listen(0.02)
        listen(timeout)
        if stopped():
            return found, "Search stopped before all replies could arrive."
    finally:
        sock.close()

    after = snapshot(adapter.network_name)
    if after.mac != snap.mac or after.up is False:
        return found, "The adapter lost its link before the search finished."
    if not source.is_unspecified and all(item.ip != source for item in adapters.networks(snap.name)):
        return found, "The adapter lost its IPv4 address before the search finished."
    return found, ""
