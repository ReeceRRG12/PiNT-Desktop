"""Two short checks for PiNT Tap: which streams reach this port, and how well one of them arrives.

Scanning the port only listens. Checking a stream joins it if it is not already here, then leaves
again so that a video stream does not keep filling the port.
"""

from time import monotonic

from network import adapters, tap_packets as packets
from network.flow_path import snapshot
from network.tap_listener import Worker
from network.tap_state import Card
from network.tap_streams import Finding, Flows, Meter, judge, survey

_HEADERS = 128  # Enough for the Ethernet, VLAN, IP, UDP and RTP headers.
_WHOLE = 65535


def _tagged(wanted):
    return f"({wanted}) or (vlan and ({wanted}))"


def _errors(name):
    """Receive errors, as the adapter counts them. A bad cable at this port shows up here."""
    return snapshot(name).counters.get("errin", 0)


class _Check(Worker):
    def __init__(self, iface):
        super().__init__(iface)
        self._finding = Finding(Card("Opening the adapter"), share=0.0)

    def view(self):
        if self.running or self._finding.share is None:
            return self._finding
        return Finding(Card("Could not check", self.message, "warn") if self.message else
                       Card("Stopped", "The check was stopped before it finished."))

    def _gather(self, sock, seconds, take, *, until=lambda: False, share=(0, 1)):
        """Pass each frame to take for this long, or until something is true. Return the time spent."""
        start = self._heard = monotonic()
        while (now := monotonic()) - start < seconds and not self._stop.is_set():
            done = share[0] + (share[1] - share[0]) * (now - start) / seconds
            self._finding = Finding(self._finding.card, self._finding.facts, done)
            for ready in sock.select([sock], 0.1):
                for frame, size, when in adapters.frames(ready):
                    take(frame, size, when)
                    self._heard = 0  # Something came, so take the time below.
            if not self._heard:
                self._heard = monotonic()
            if until():
                break
        return max(0.001, monotonic() - start)

    def _say(self, value, note=""):
        self._finding = Finding(Card(value, note), share=self._finding.share)


class PortScan(_Check):
    """Count every multicast stream that reaches this port. It sends nothing."""

    SECONDS = 5
    filter = _tagged("udp and ip multicast")

    def _work(self, link, sock):
        flows = Flows()
        self._say("Counting the streams at this port", "PiNT only listens. It does not ask for any.")
        self._shorten(sock, _HEADERS)
        seconds = self._gather(sock, self.SECONDS, flows.add)
        if not self._stop.is_set():
            self._finding = survey(flows.found(seconds), seconds, adapters.missed(sock),
                                   snapshot(link.name).speed_mbps)
            self._finish("")


class StreamCheck(_Check):
    """Join one stream, measure how it arrives, then leave."""

    LISTEN, WAIT, MEASURE = 1, 5, 10

    def __init__(self, iface, group, port=None):
        super().__init__(iface)
        self.group, self.port = group, port
        self.filter = _tagged(f"udp and dst host {group}")

    def _work(self, link, sock):
        self._shorten(sock, _HEADERS)
        self._say(f"Checking {self.group}", "Listening first, in case it already arrives.")
        meter, asked = Meter(self.port), None
        self._gather(sock, self.LISTEN, meter.add, share=(0, 0.06))
        already = bool(meter.senders)
        try:
            if not already and not self._stop.is_set():
                asked = monotonic()
                self._say(f"Asking for {self.group}", "PiNT has joined it and is waiting for the first packet.")
                # Nothing confirms that a join arrived, so send it again after a second.
                for part in (1, self.WAIT - 1):
                    adapters.send(sock, packets.join(link.mac, link.address, self.group))
                    self._gather(sock, part, meter.add, until=lambda: meter.senders,
                                 share=(0.06, 0.12) if part == 1 else (0.12, 0.35))
                    if meter.senders:
                        break
            if not self._stop.is_set():
                self._measure(link, sock, meter, already, asked and monotonic() - asked)
        finally:
            # On a switch with fast leave, this can also stop it for another device on this port.
            # That device would already have been receiving it, and then PiNT never joined.
            if asked is not None:
                adapters.send(sock, packets.leave(link.mac, link.address, self.group))

    def _measure(self, link, sock, meter, already, delay):
        if not meter.senders:
            where = f"{self.group}:{self.port}" if self.port else self.group
            self._finding = Finding(Card(
                "Nothing arrived", f"PiNT asked for {where} and waited {self.WAIT} s. Either nothing is sending to it, "
                "or the network did not pass it on. With IGMP snooping on, that needs a querier on this VLAN.", "warn"))
            self._finish("")
            return
        self._say(f"Measuring {self.group}", f"Counting packets for {self.MEASURE} s.")
        # MPEG-TS numbers its packets deep inside each frame.
        self._shorten(sock, _WHOLE if meter.mpeg else _HEADERS)
        self._gather(sock, 0.5, lambda *frame: None, share=(0.35, 0.38))  # Let the switch settle.
        fresh, dropped, errors = Meter(self.port), adapters.missed(sock), _errors(link.name)
        fresh.mpeg = meter.mpeg
        seconds = self._gather(sock, self.MEASURE, fresh.add, share=(0.38, 1))
        if self._stop.is_set():
            return
        missed = adapters.missed(sock)
        if not fresh.senders:
            self._finding = Finding(Card(
                "The stream stopped", "It arrived for a moment and then went quiet. Check the source, and that this "
                "VLAN has a querier.", "bad"))
        else:
            self._finding = judge(
                fresh, self.group, seconds, missed=None if missed is None else missed - (dropped or 0),
                errors=_errors(link.name) - errors, already=already, delay=delay,
                quiet=monotonic() - self._heard)
        self._finish("")
