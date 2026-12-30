"""PiNT Listener. One explicit, receive-only Ethernet capture per run."""

import socket
import sys
from time import monotonic, time

from network import adapters
from network.arp_events import HEADER_BYTES, Observations, decode
from network.capture import AdapterError
from network.flow_path import snapshot
from network.listener_traffic import Traffic
from network.tap_listener import Worker


def identity_mac(value):
    mac = str(value or "").replace(":", "").replace("-", "").lower()
    if len(mac) != 12 or mac in {"000000000000", "ffffffffffff"}:
        return ""
    if sys.platform == "darwin" and mac == "020000000000":
        return ""  # macOS privacy placeholder, shared by unrelated adapters.
    return mac


CLOCK_SLACK = 0.1  # Seconds. Far more than two clocks drift apart between checks.


class Clock:
    """Place capture times on the monotonic clock.

    On a Mac they follow the wall clock. Npcap reads that once, when capture begins, then counts.
    The wall clock drifts from the monotonic one, so align the two regularly, not only at the start.
    """

    def __init__(self, now, wall, counted=sys.platform == "win32"):
        self._since, self._counted = now, counted
        self._opened = self._offset = wall - now

    def align(self, now, wall):
        """True after a corrected clock or a sleep. Times on each side of that cannot be compared."""
        before, self._offset = self._offset, wall - now
        if abs(self._offset - before) <= CLOCK_SLACK:
            return False
        self._since = now
        return True

    def place(self, stamp, now, wall):
        """Return the time, and whether it is a receipt estimate, which cannot prove a claim interval."""
        if abs(wall - now - self._offset) > CLOCK_SLACK:
            self.align(now, wall)
        elif stamp:
            likely, other = self._offset, self._opened
            if self._counted:
                likely, other = other, likely
            for offset in (likely, other, 0):
                if self._since <= stamp - offset <= now + CLOCK_SLACK:
                    return min(stamp - offset, now), False
        return now, True


# Absolute offsets avoid libpcap's stateful 'vlan' offsets across OR branches.
ARP_FILTER = (
    "ether[12:2] = 0x0806 or "
    "((ether[12:2] = 0x8100 or ether[12:2] = 0x88a8) and "
    "(ether[16:2] = 0x0806 or "
    "((ether[16:2] = 0x8100 or ether[16:2] = 0x88a8) and ether[20:2] = 0x0806)))"
)
VISIBLE_FILTER = "greater 0"  # Match every Ethernet length. No group joins or sends.
_TURN = 1024  # Packets to read before giving the window a turn
_LOST = "The selected adapter changed or lost its link. Check the adapter, then press Start."


class ArpListener(Worker):
    """Poll immutable reports from Tk. There is no per-packet UI queue."""

    filter = ARP_FILTER
    thread_name = "PiNT Listener"

    def __init__(self, iface, identity=None, *, traffic=None):
        super().__init__(iface)
        self._identity = identity
        self._limits = traffic
        if traffic is not None:
            self.filter = VISIBLE_FILTER
        self._observations = self._clock = None
        self._sampled_drops = False

    def _link(self):
        snap = snapshot(self._iface)
        mac = identity_mac(snap.mac)
        index = getattr(self._adapter, "index", None)
        selected_mac, selected_index = self._identity or ("", None)
        selected_mac = identity_mac(selected_mac)
        cached = identity_mac(getattr(self._adapter, "mac", ""))
        # Windows snapshot resolves the capture GUID directly. On Darwin a
        # BSD name can be reused, so also verify the native interface index.
        if sys.platform == "darwin" and (index or selected_index) and snap.name:
            try:
                index = socket.if_nametoindex(snap.name)
            except OSError as exc:
                raise AdapterError(_LOST) from exc
        if (not snap.name or snap.name != self._adapter.name or
                any(expected and expected != index for expected in
                    (selected_index, getattr(self._adapter, "index", None))) or
                any(expected and mac and expected != mac for expected in (cached, selected_mac)) or
                (not mac and not index and "{" not in self._iface)):
            with self._lock:
                self._observations = None
            raise AdapterError(_LOST)
        if snap.up is not True:
            raise AdapterError(_LOST)
        return snap.name, mac, index

    def _verify(self, link):
        if self._link() != link:
            with self._lock:
                self._observations = None
            raise AdapterError(_LOST)

    def _open(self):
        self._adapter = adapters.selected_capture_adapter(self._iface)
        link = self._link()
        if self._stop.is_set():
            return link, None
        return link, adapters.listen_ethernet(self._adapter, self.filter)

    def _work(self, link, sock):
        self._verify(link)  # Worker owns the handle now, even if this check fails.
        self._shorten(sock, HEADER_BYTES)
        start, wall = monotonic(), time()
        count = self._last_counter = adapters.missed(sock)
        with self._lock:
            if self._ended is not None:
                return
            self.track = self.journal.begin("arp", link, start, count)
            self._clock = Clock(start, wall)
            self._observations = Observations(link[0], start, wall)
            if self._limits is not None:
                self._observations.traffic = Traffic(start, self._limits)
        check_at = start + 1
        processed = 0
        while not self._stop.is_set():
            waiting = sock.select([sock], 0.15)
            if self._stop.is_set():
                return
            if monotonic() >= check_at:
                self._poll(link, sock)
                check_at = monotonic() + 1
            if not waiting:
                self._stop.wait(0.01)  # Also bound retries on an immediately empty select.
                continue
            before = processed
            for data, original, stamp in adapters.frames(sock, prefix=HEADER_BYTES):
                if self._stop.is_set():
                    return
                now = monotonic()
                if now >= check_at:
                    self._poll(link, sock)
                    check_at = now + 1
                with self._lock:
                    if self._ended is not None:
                        return
                    traffic = self._observations.traffic
                    if traffic is None or traffic.add(data, original) == "ARP":
                        at, estimated = self._clock.place(stamp, monotonic(), time())
                        self._observations.add(decode(data), at, estimated=estimated)
                # Yield even under a continuously readable capture handle. In a storm the rest
                # costs far more than the reading, so short turns would drop most of it.
                processed += 1
                if processed % _TURN == 0 and self._stop.wait(0.01):
                    return
            if processed == before:
                self._stop.wait(0.02)

    def _poll(self, link, sock):
        self._verify(link)
        count = adapters.missed(sock)
        with self._lock:
            if self._ended is None:
                now = monotonic()
                moved = self._clock.align(now, time())
                delta = self.track.poll(now, count)
                traffic = self._observations.traffic
                if traffic is not None:
                    reset = count is not None and self._last_counter is not None and count < self._last_counter
                    traffic.sample(now, delta, reset=reset)
                if moved or delta or (delta is None and self._last_counter is not None):
                    self._observations.gap()
                self._last_counter = count
                self._sampled_drops = True

    def report(self):
        with self._lock:
            if self._observations is None:
                return None
            end = monotonic() if self._ended is None else self._ended
            # A single counter at startup cannot establish zero drops.
            drops = self.track.drops if self._sampled_drops else None
            return self._observations.report(end, drops, stopped=self._ended is not None)
