"""The network adapter that PiNT's tools share: kept up to date, opened, and used for sending."""

from ipaddress import IPv4Address, IPv4Interface
import os
import socket
import struct
import sys
from threading import Lock

import psutil

from network.capture import AdapterError, capture_error_message
from network.flow_path import snapshot
from network.platform_info import real_mac

_refreshing = Lock()


def refresh():
    """Read the adapters, addresses and routes again. This sends nothing.

    Scapy reads them once, when it is loaded. A dock, a new address or a move to another
    VLAN would otherwise be missed until PiNT is restarted.
    """
    from network.capture_backend import scapy
    conf = scapy.conf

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
    from network.capture_backend import scapy
    conf = scapy.conf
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


def selected_capture_adapter(iface):
    """Use only the picker's exact capture key. Never trigger a provider refresh here."""
    if not isinstance(iface, str) or not iface.strip():
        raise AdapterError("Press Change and choose one Ethernet adapter before starting.")
    from network.capture_backend import scapy
    conf = scapy.conf

    if sys.platform == "win32":
        from network.capture_backend import service_running
        if not service_running():
            raise AdapterError(capture_error_message("Npcap is stopped or unavailable"))
    adapter = conf.ifaces.get(iface)
    if adapter is None or adapter.network_name != iface:
        raise AdapterError("Adapter unavailable. Press Change and select a connected adapter.")
    return adapter


def listen_ethernet(adapter, capture_filter):
    """Only known Scapy listen sockets, with no promiscuous or monitor mode."""
    factory = adapter.l2listen()
    backend = getattr(factory, "__module__", None), getattr(factory, "__name__", None)
    if backend not in {("scapy.arch.bpf.supersocket", "L2bpfListenSocket"),
                       ("scapy.arch.libpcap", "L2pcapListenSocket")}:
        raise AdapterError("A receive-only Ethernet capture is unavailable on this adapter.")
    # Omit monitor deliberately. On Windows even monitor=False can change the adapter mode.
    sock = factory(iface=adapter, filter=capture_filter, promisc=False)
    try:
        if getattr(sock, "promisc", None) is not False or getattr(sock, "monitor", False):
            raise AdapterError("Could not confirm non-promiscuous capture.")
        if hasattr(sock, "bpf_fd"):
            import fcntl
            from scapy.arch.bpf.consts import BIOCGDLT

            dlt, = struct.unpack("I", fcntl.ioctl(sock.bpf_fd, BIOCGDLT, bytes(4)))
        else:
            dlt = sock.pcap_fd.datalink()
        if dlt != 1:  # DLT_EN10MB
            raise AdapterError("Select an adapter that carries Ethernet frames.")
        return sock
    except Exception:
        sock.close()
        raise


def open_ethernet(adapter, capture_filter):
    """Open an adapter from find() to send and receive whole Ethernet frames."""
    sock = adapter.l2socket()(iface=adapter, filter=capture_filter)
    layer = getattr(sock, "guessed_cls", None) or getattr(sock, "LL", None)
    if getattr(layer, "__name__", "") != "Ether":
        sock.close()
        raise AdapterError("This adapter does not carry Ethernet frames. Choose a wired adapter.")
    return sock


def own_mac(name, stated):
    """Return the adapter's hardware address, for frames that PiNT builds itself.

    macOS can hide it behind a made-up one. Sending that would teach other devices the wrong
    address for this computer, and they could lose touch with it.
    """
    mac = real_mac(name, stated)
    if not mac:
        raise AdapterError("macOS is hiding this adapter's hardware address, and PiNT needs it to send. "
                           "Try another adapter.")
    return mac.replace(":", "").replace("-", "").lower()


def send(sock, *frames):
    """Return whether every frame was accepted. Windows returns -1 where macOS raises an error."""
    try:
        return all(sock.send(frame) >= 0 for frame in frames)
    except OSError:
        return False


_RECORD = struct.Struct("=IIIIH")  # macOS puts this before each frame it captured.


def frames(sock, *, prefix=None):
    """Yield the frames that are waiting, as (data, full length, time captured).

    With a prefix, copy at most that many header bytes for passive decoding.
    Scapy hands over one frame at a time, and slowly enough for a video stream to overflow the
    system's buffer. It also unpacks a full buffer recursively, which can fail.
    """
    if hasattr(sock, "bpf_fd"):
        from scapy.arch.bpf.consts import BPF_BUFFER_LENGTH

        try:
            data = os.read(sock.bpf_fd, BPF_BUFFER_LENGTH)
        except BlockingIOError:
            return
        at = 0
        while at + _RECORD.size <= len(data):
            seconds, micros, kept, full, header = _RECORD.unpack_from(data, at)
            if header < _RECORD.size or kept > full or at + header + kept > len(data):
                if prefix is not None:
                    raise AdapterError("Capture returned an incomplete record.")
                return  # Never advance by zero or yield a partial capture record.
            at += header
            size = kept if prefix is None else min(prefix, kept)
            yield data[at:at + size], full, seconds + micros / 1e6
            at += kept
            at += -(header + kept) % 4  # Each record is padded to four bytes.
        if prefix is not None and at < len(data):
            raise AdapterError("Capture returned an incomplete record.")
    elif hasattr(sock, "pcap_fd"):
        from ctypes import byref, string_at
        from scapy.libs.winpcapy import pcap_next_ex

        pcap = sock.pcap_fd
        for _ in range(4096):  # Return now and then, so that the caller can check the time.
            status = pcap_next_ex(pcap.pcap, byref(pcap.header), byref(pcap.pkt_data))
            if status < 0 and prefix is not None:
                raise AdapterError("The capture handle stopped delivering packets.")
            if status <= 0:
                pcap.remaining = False  # Scapy then waits for more instead of asking again.
                return
            header = pcap.header.contents
            if prefix is not None and (header.caplen > header.len or not pcap.pkt_data):
                raise AdapterError("Capture returned an incomplete record.")
            size = header.caplen if prefix is None else min(prefix, header.caplen)
            yield string_at(pcap.pkt_data, size), header.len, header.ts.tv_sec + header.ts.tv_usec / 1e6
    else:
        _, data, when = sock.recv_raw()
        if data:
            yield data[:prefix], len(data), when or 0


def missed(sock):
    """How many frames this computer has dropped because PiNT was too slow, or None if it does not say."""
    if hasattr(sock, "get_stats"):
        return sock.get_stats()[1]
    if hasattr(sock, "pcap_fd"):
        from ctypes import byref
        from scapy.libs.winpcapy import pcap_stat, pcap_stats

        counts = pcap_stat()
        return counts.ps_drop if pcap_stats(sock.pcap_fd.pcap, byref(counts)) == 0 else None
    return None


def shorten(sock, adapter, capture_filter, size):
    """Keep only the start of each frame, so that ten times as many fit in the buffer on macOS.

    This also empties the buffer. Without it PiNT still works, but may not keep up with video.
    """
    if not hasattr(sock, "bpf_fd"):
        return
    try:
        import fcntl
        from scapy.arch.bpf.consts import BIOCSETF
        from scapy.arch.common import compile_filter, free_filter

        program = compile_filter(capture_filter, adapter)
        try:
            for number in range(program.bf_len):
                step = program.bf_insns[number]
                if step.code == 6 and step.k:
                    step.k = size
            fcntl.ioctl(sock.bpf_fd, BIOCSETF, program)
        finally:
            free_filter(program)
    except Exception:
        pass


def read(sock):
    """Return one captured frame, or None if there was nothing to read."""
    try:
        return sock.recv_raw()[1]
    except RecursionError:
        # Scapy unpacks a full buffer recursively. It keeps the frames it reached.
        return None
