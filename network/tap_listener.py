"""Capture for PiNT Tap. One explicit start listens on one adapter until stopped.

PiNT sends its own IGMP joins through the capture socket instead of asking the
operating system to join. A normal join ends with a leave, and a switch with fast
leave can answer that by cutting the clock to another device on the same port,
such as a daisy-chained amplifier. PiNT never leaves the PTP groups. The switch
forgets this port a few minutes after the reports stop.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
import random
import socket
from threading import Event, Lock, Thread
from time import monotonic

import psutil

from network import tap_packets as packets
from network.capture import capture_error_message
from network.flow_path import snapshot
from network.flow_source import sources
from network.tap_state import TapState

_REPORT_EVERY = 60
_LOST = "The adapter lost its link or changed address. Press Start once it is connected."


class TapError(Exception):
    """A setup problem that can be shown as it is."""


@dataclass(frozen=True)
class Link:
    name: str
    mac: str
    address: str
    network: IPv4Network | None = None


def find_link(name):
    """Read the adapter's own settings. This sends nothing."""
    snap = snapshot(name)
    addresses = sources(snap)
    if not addresses or not snap.mac:
        raise TapError("This adapter has no Ethernet link with an IPv4 address. "
                       "Connect it, or choose another adapter.")
    # A self-assigned address works, but use a configured one if there is a choice.
    address = min(addresses, key=lambda item: IPv4Address(item).is_link_local)
    network = next((IPv4Network(f"{address}/{row.netmask}", strict=False)
                    for rows in psutil.net_if_addrs().values() for row in rows
                    if row.family == socket.AF_INET and row.address == address and row.netmask), None)
    return Link(name, snap.mac, address, network)


class Listener:
    def __init__(self, iface):
        self._iface = iface
        self._lock, self._stop, self._nudge = Lock(), Event(), Event()
        self._state = self._ended = None
        self.link = None
        self.message = ""  # Why listening ended, unless the user stopped it.

    def start(self):
        Thread(target=self._run, name="PiNT Tap", daemon=True).start()

    def stop(self):
        self._finish("")
        self._stop.set()

    def nudge(self):
        self._nudge.set()

    @property
    def running(self):
        return self._ended is None

    def view(self):
        """The current picture, or the last one once listening has ended."""
        with self._lock:
            if self._state is None:
                return None
            return self._state.view(monotonic() if self._ended is None else self._ended)

    def _finish(self, message):
        with self._lock:
            if self._ended is None:
                self._ended, self.message = monotonic(), message

    def _run(self):
        sock = None
        try:
            link, sock = self._open()
            self._listen(link, sock)
        except TapError as exc:
            self._finish(str(exc))
        except Exception as exc:
            self._finish(capture_error_message(exc))
        finally:
            if sock is not None:
                sock.close()

    def _open(self):
        from scapy.all import conf
        from scapy.interfaces import resolve_iface
        import zeroconf  # noqa: F401  Load it now, not while the window waits for a reply.

        iface = resolve_iface(self._iface or conf.iface)
        link = find_link(iface.network_name)
        sock = iface.l2socket()(iface=iface, filter=packets.FILTER)
        layer = getattr(sock, "guessed_cls", None) or getattr(sock, "LL", None)
        if getattr(layer, "__name__", "") != "Ether":
            sock.close()
            raise TapError("This adapter does not carry Ethernet frames. Choose a wired adapter.")
        return link, sock

    @staticmethod
    def _send(sock, *frames):
        try:
            for frame in frames:
                if sock.send(frame) < 0:
                    return False
        except OSError:
            return False
        return True

    @staticmethod
    def _read(sock):
        try:
            return sock.recv_raw()[1]
        except RecursionError:
            # Scapy unpacks a full buffer recursively. It keeps the frames it reached.
            return None

    def _listen(self, link, sock):
        if self._stop.is_set():  # Stopped while the adapter was opening.
            return
        now = monotonic()
        state = TapState(now, link.network, link.mac)
        with self._lock:
            self.link, self._state = link, state
        join_at = ask_at = now
        check_at, missed = now + 2, 0
        joined, gap, steps = False, 1, []
        report = [packets.join(link.mac, link.address, group) for group in packets.PTP_GROUPS]

        while not self._stop.is_set():
            now = monotonic()
            if now >= join_at:
                sent = self._send(sock, *report)
                # Repeat the first report, because nothing confirms that it arrived.
                join_at = now + (_REPORT_EVERY if sent and joined else 1 if sent else 5)
                joined = sent
                with self._lock:
                    state.joined = sent
            if now >= ask_at:
                # RFC 6762 asks for the gap between repeated questions to double.
                self._send(sock, packets.dante_query(link.mac, link.address))
                ask_at, gap = now + gap, min(gap * 2, 3600)
            if now >= check_at:
                missed = 0 if link.address in sources(snapshot(link.name)) else missed + 1
                if missed > 1:
                    raise TapError(_LOST)
                check_at = now + 2

            if self._nudge.is_set() and not steps:
                self._nudge.clear()
                steps = self._plan_nudge(link, state, now)
            while steps and now >= steps[0][0]:
                _, final, frames = steps.pop(0)
                if not (final and state.nudge_answered):
                    self._send(sock, *frames)

            for ready in sock.select([sock], 0.2):
                frame = self._read(ready)
                if not frame:
                    self._stop.wait(0.02)
                    continue
                event = packets.parse(frame)
                if event is None:
                    continue
                with self._lock:
                    if self._ended is None:
                        state.add(event, monotonic())
                if isinstance(event, packets.Query) and event.group == packets.ANY:
                    # Members answer each general query, or the switch drops them.
                    join_at = min(join_at, now + random.uniform(0.5, 3))

    def _plan_nudge(self, link, state, now):
        """Join and leave a spare group, which should make the querier check that group.

        Rejoining straight after the first leave keeps this port open for the reply
        on a switch with fast leave. The second leave is for switches that would
        otherwise see the rejoin and pass nothing on.
        """
        group = f"239.253.{random.randint(1, 127)}.{random.randint(1, 254)}"
        join, leave = (build(link.mac, link.address, group) for build in (packets.join, packets.leave))
        with self._lock:
            state.nudged(group, now + 1.5)
        return [(now, False, [join]), (now + 0.5, False, [join]),
                (now + 1.5, False, [leave, join]), (now + 4.5, True, [leave])]
