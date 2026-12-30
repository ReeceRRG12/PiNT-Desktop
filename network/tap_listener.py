"""Capture for PiNT Tap. One explicit start listens on one adapter until it ends or is stopped.

PiNT sends its own IGMP joins through the capture socket instead of asking the
operating system to join. A normal join ends with a leave, and a switch with fast
leave can answer that by cutting the clock to another device on the same port,
such as a daisy-chained amplifier. PiNT never leaves the PTP groups, or those that
carry stream announcements. The switch forgets this port a few minutes after the
reports stop.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
import random
import socket
from threading import Event, Lock, Thread
from time import monotonic, time

import psutil

from network import adapters, tap_packets as packets
from network.capture import AdapterError, capture_error_message
from network.flow_path import snapshot
from network.flow_source import sources
from network.tap_state import TapState
from network.tap_incidents import Journal

_REPORT_EVERY = 60
_LOST = "The adapter lost its link or changed address. Press Start once it is connected."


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
        raise AdapterError("This adapter has no Ethernet link with an IPv4 address. "
                           "Connect it, or choose another adapter.")
    # A self-assigned address works, but use a configured one if there is a choice.
    address = min(addresses, key=lambda item: IPv4Address(item).is_link_local)
    network = next((IPv4Network(f"{address}/{row.netmask}", strict=False)
                    for rows in psutil.net_if_addrs().values() for row in rows
                    if row.family == socket.AF_INET and row.address == address and row.netmask), None)
    return Link(name, adapters.own_mac(name, snap.mac), address, network)


def capture_time(when, offset, start, received):
    """Map wall-clock or monotonic packet times to the same time base as incident marks."""
    if when:
        earliest = max(start, received - 0.5)
        if earliest <= when + offset <= received:
            return when + offset
        if earliest <= when <= received:
            return when
    return received  # Missing timestamp, a clock correction or a stale buffer.


class Worker:
    """One run on its own thread and adapter. It ends by itself, or when it is stopped."""

    filter = ""
    thread_name = "PiNT Tap"

    def __init__(self, iface):
        self._iface, self._adapter, self._thread = iface, None, None
        self._lock, self._stop = Lock(), Event()
        self._ended = self.link = self.track = None
        self.journal = Journal()
        self.message = ""  # Why it ended, unless the user stopped it.

    def start(self):
        self._thread = Thread(target=self._run, name=self.thread_name, daemon=True)
        self._thread.start()

    def stop(self):
        self._finish("")
        self._stop.set()

    def wait(self, seconds):
        """Give a stopped run time to say goodbye to the network."""
        if self._thread:
            self._thread.join(seconds)

    @property
    def running(self):
        return self._ended is None

    @property
    def closing(self):
        # A completed check may still owe an IGMP leave in its finally block.
        return not self.running and self._thread is not None and self._thread.is_alive()

    def _finish(self, message):
        with self._lock:
            if self._ended is None:
                self._ended, self.message = monotonic(), message
                if self.track is not None:
                    if message:
                        self.track.add(self._ended, "stop", "Capture ended unexpectedly")
                    self.track.finish(self._ended)

    def _run(self):
        sock = None
        try:
            self.link, sock = self._open()
            if not self._stop.is_set():  # Stopped while the adapter was opening.
                self._work(self.link, sock)
        except Exception as exc:
            self._finish(capture_error_message(exc))
        finally:
            if self.track is not None and self.track.ended is None:
                self.track.finish(monotonic())
            if sock is not None:
                sock.close()

    def _open(self):
        adapter = self._adapter = adapters.find(self._iface)
        return find_link(adapter.network_name), adapters.open_ethernet(adapter, self.filter)

    def _shorten(self, sock, size):
        adapters.shorten(sock, self._adapter, self.filter, size)


class Listener(Worker):
    """Hear the querier, clocks, Dante devices and announced streams until stopped."""

    filter = packets.FILTER

    def __init__(self, iface):
        super().__init__(iface)
        self._nudge, self._state = Event(), None

    def nudge(self):
        self._nudge.set()

    def view(self):
        """The current picture, or the last one once listening has ended."""
        with self._lock:
            if self._state is None:
                return None
            return self._state.view(monotonic() if self._ended is None else self._ended)

    def sample(self):
        """Freeze the same sources as the screen, at their actual observation time."""
        from network.tap_snapshots import listener_sample
        with self._lock:
            if self._state is not None:
                return listener_sample(self._state, monotonic() if self._ended is None else self._ended)

    def _open(self):
        import zeroconf  # noqa: F401  Load it now, not while the window waits for a reply.

        return super()._open()

    def _work(self, link, sock):
        now = monotonic()
        self.track = self.journal.begin("listen", link, now, adapters.missed(sock))
        state = TapState(now, link.network, link.mac, track=self.track)
        with self._lock:
            self._state = state
        offset = now - time()
        join_at = ask_at = now
        check_at, missed = now + 2, 0
        joined, gap, steps = False, 1, []
        report = [packets.join(link.mac, link.address, group)
                  for group in packets.PTP_GROUPS + packets.SAP_GROUPS]

        while not self._stop.is_set():
            now = monotonic()
            if now >= join_at:
                sent = adapters.send(sock, *report)
                # Repeat the first report, because nothing confirms that it arrived.
                join_at = now + (_REPORT_EVERY if sent and joined else 1 if sent else 5)
                joined = sent
                with self._lock:
                    if not sent and state.joined is not False:
                        self.track.add(now, "join", "Could not send a clock or announcement join")
                    state.joined = sent
            if now >= ask_at:
                # RFC 6762 asks for the gap between repeated questions to double.
                adapters.send(sock, packets.dante_query(link.mac, link.address))
                ask_at, gap = now + gap, min(gap * 2, 3600)
            if now >= check_at:
                missed = 0 if link.address in sources(snapshot(link.name)) else missed + 1
                if missed > 1:
                    raise AdapterError(_LOST)
                check_at = now + 2

            if self._nudge.is_set() and not steps:
                self._nudge.clear()
                steps = self._plan_nudge(link, state, now)
            while steps and now >= steps[0][0]:
                _, final, frames = steps.pop(0)
                if not (final and state.nudge_answered):
                    adapters.send(sock, *frames)

            waiting = sock.select([sock], 0.2)
            read_at = monotonic()
            with self._lock:
                if self.track.poll(read_at, adapters.missed(sock)):
                    state.deaf(read_at)
            for ready in waiting:
                heard = False
                for frame, _, captured in adapters.frames(ready):
                    heard, event = True, packets.parse(frame)
                    if event is None:
                        continue
                    with self._lock:
                        if self._ended is None:
                            received = monotonic()
                            observed = capture_time(captured, offset, state.started, received)
                            state.add(event, observed, captured)
                    if isinstance(event, packets.Query) and event.group == packets.ANY:
                        # Members answer each general query, or the switch drops them.
                        join_at = min(join_at, now + random.uniform(0.5, 3))
                if not heard:
                    self._stop.wait(0.02)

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
