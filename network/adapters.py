"""The network adapter that PiNT's tools share: kept up to date, opened, and used for sending."""

from ipaddress import IPv4Address, IPv4Interface
import socket
import sys
from threading import Lock

import psutil

from network.capture import AdapterError, capture_error_message
from network.flow_path import snapshot

_refreshing = Lock()


def refresh():
    """Read the adapters, addresses and routes again. This sends nothing.

    Scapy reads them once, when it is loaded. A dock, a new address or a move to another
    VLAN would otherwise be missed until PiNT is restarted.
    """
    from scapy.all import conf

    with _refreshing:
        fresh = type(conf.ifaces)()
        for provider in conf.ifaces.providers:
            fresh.register_provider(provider)
        fresh.reload()
        # Reloading the list in place empties it first, which could fail another scan.
        # The routes come second, because Scapy looks up their adapters in this list.
        conf.ifaces = fresh
        conf.route.resync()
        conf.ifaces.load_confiface()


def find(iface):
    """Return Scapy's current entry for the chosen adapter, or for the default one on Auto-detect."""
    from scapy.all import conf
    from scapy.interfaces import resolve_iface

    refresh()
    if sys.platform == "win32" and not conf.ifaces:
        # Its service may have stopped, or be limited to administrators.
        raise AdapterError(capture_error_message("Npcap lists no adapters"))
    if iface:
        try:
            return resolve_iface(iface, retry=False)
        except ValueError:
            raise AdapterError("PiNT could not find the adapter. Connect it, or choose another adapter.") from None
    # Scapy follows the default route, but can offer the loopback adapter if there is none.
    for adapter in (conf.iface, *conf.ifaces.values()):
        if adapter and adapter.ip and not adapter.ip.startswith(("0.", "127.")):
            return adapter
    raise AdapterError("Auto-detect found no adapter with an IPv4 address. Press Change to choose one.")


def networks(name):
    """Return the IPv4 addresses of an adapter, named as psutil does, with self-assigned ones last."""
    return sorted((IPv4Interface(f"{row.address}/{row.netmask}")
                   for row in psutil.net_if_addrs().get(name, ())
                   if row.family == socket.AF_INET and row.netmask), key=lambda own: own.is_link_local)


def binder(iface, address):
    """Return a function that ties a socket to the chosen adapter, for traffic to one address.

    The system picks the adapter on Auto-detect, and for this computer's own addresses.
    """
    if not iface:
        return lambda sock: None
    target = IPv4Address(address)
    if target.is_loopback or any(row.family == socket.AF_INET and row.address == str(target)
                                 for rows in psutil.net_if_addrs().values() for row in rows):
        return lambda sock: None

    snap = snapshot(iface)
    own = networks(snap.name)
    if snap.up is False or not own:
        raise AdapterError("This adapter has no link with an IPv4 address. Connect it, or choose another adapter.")
    if sys.platform == "darwin":
        # From netinet/in.h. Some Python builds leave the constant out.
        option, index = getattr(socket, "IP_BOUND_IF", 25), socket.if_nametoindex(snap.name)
        return lambda sock: sock.setsockopt(socket.IPPROTO_IP, option, index)
    # Windows sends from the adapter that has the source address.
    source = next((item for item in own if target in item.network), own[0])
    return lambda sock: sock.bind((str(source.ip), 0))


def route_hint(iface):
    """What to try if a host does not answer through the chosen adapter."""
    return " If it is on another network, press Change and choose Auto-detect." if iface else ""


def open_ethernet(adapter, capture_filter):
    """Open an adapter from find() to send and receive whole Ethernet frames."""
    sock = adapter.l2socket()(iface=adapter, filter=capture_filter)
    layer = getattr(sock, "guessed_cls", None) or getattr(sock, "LL", None)
    if getattr(layer, "__name__", "") != "Ether":
        sock.close()
        raise AdapterError("This adapter does not carry Ethernet frames. Choose a wired adapter.")
    return sock


def send(sock, *frames):
    """Return whether every frame was accepted. Windows returns -1 where macOS raises an error."""
    try:
        return all(sock.send(frame) >= 0 for frame in frames)
    except OSError:
        return False


def read(sock):
    """Return one captured frame, or None if there was nothing to read."""
    try:
        return sock.recv_raw()[1]
    except RecursionError:
        # Scapy unpacks a full buffer recursively. It keeps the frames it reached.
        return None
