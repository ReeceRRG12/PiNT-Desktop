"""Two short checks for PiNT Tap: which streams reach this port, and how well one of them arrives.

Scanning the port only listens. A stream check can join a quiet group and leaves it afterwards.
IGMP membership covers the whole multicast group. The UDP port only selects what to measure.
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
        start = monotonic()
        first = last = None
        while (now := monotonic()) - start < seconds and not self._stop.is_set():
            done = share[0] + (share[1] - share[0]) * (now - start) / seconds
            self._finding = Finding(self._finding.card, self._finding.facts, done)
            heard = False
            for ready in sock.select([sock], 0.1):
                for frame, size, when in adapters.frames(ready):
                    if take(frame, size, when):
                        heard = True
            if heard:
                last = monotonic()
                if first is None:
                    first = last
            if until():
                break
        end = monotonic()
        # Capture timestamps only cover gaps between packets. Include both edges of the sample.
        self._quiet = max(first - start, end - last) if first is not None else end - start
        return max(0.001, end - start)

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

    def __init__(self, iface, group, port=None, vlan=None):
        super().__init__(iface)
        self.group, self.port, self.vlan = group, port, vlan
        self.filter = _tagged(f"ip and dst host {group}")

    def _work(self, link, sock):
        self._shorten(sock, _HEADERS)
        self._say(f"Checking {self.group}", "Listening first, in case it already arrives.")
        meter = Meter(self.port, self.vlan)
        present = False

        def listen(frame, size, when):
            nonlocal present
            # The capture filter selects the group. Even another port is evidence of a receiver.
            present = True
            return meter.add(frame, size, when)

        self._gather(sock, self.LISTEN, listen, share=(0, 0.06))
        asked = None
        try:
            if not meter.senders and not self._stop.is_set():
                # Our IGMP reports are untagged. Never send one for a tagged VLAN.
                passive = present or bool(self.vlan)
                self._say(f"Waiting for {self.group}", "Listening for the selected stream." if passive else
                          "Asking for the group and waiting for the first packet.")
                for part, share in ((1, (0.06, 0.12)), (self.WAIT - 1, (0.12, 0.35))):
                    if self._stop.is_set():
                        return
                    if not passive and (asked is not None or not present):
                        sent = adapters.send(sock, packets.join(link.mac, link.address, self.group))
                        if sent and asked is None:
                            asked = monotonic()
                        if not sent and asked is None and part != 1:
                            self._finding = Finding(Card("Could not join", "The adapter rejected the IGMP join. "
                                                         "Check the link and capture access.", "warn"))
                            self._finish("")
                            return
                    self._gather(sock, part, listen, until=lambda: meter.senders, share=share)
                    if meter.senders:
                        break
            if not self._stop.is_set():
                delay = monotonic() - asked if asked is not None else None
                self._measure(link, sock, meter, delay)
        finally:
            if asked is not None:
                adapters.send(sock, packets.leave(link.mac, link.address, self.group))

    def _measure(self, link, sock, meter, delay):
        if not meter.senders:
            where = f"{self.group}:{self.port}" if self.port else self.group
            if delay is None:
                scope = f"on VLAN {self.vlan}" if self.vlan else "at this switch port"
                note = f"PiNT listened for {where} {scope} without joining the group. Check the port and VLAN."
            else:
                note = (f"PiNT asked for {where} and waited {self.WAIT} s. Either nothing is sending to it, "
                        "or the network did not pass it on. With IGMP snooping on, that needs a querier on this VLAN.")
            self._finding = Finding(Card("Nothing arrived", note, "warn"))
            self._finish("")
            return
        self._say(f"Measuring {self.group}", f"Counting packets for {self.MEASURE} s.")
        self._gather(sock, 0.5, meter.add, share=(0.35, 0.38))  # Let the switch settle.
        if self._stop.is_set():
            return
        # With Port left blank, follow the busiest port from the sample throughout the check.
        # Reports on the next port must not keep a stopped stream alive.
        (_, _, port), sender = meter.main
        # MPEG-TS numbers its packets deep inside each frame.
        self._shorten(sock, _WHOLE if sender.is_mpeg else _HEADERS)
        fresh = Meter(port, self.vlan)
        fresh.vlans.update(meter.vlans)
        dropped, errors = adapters.missed(sock), _errors(link.name)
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
                errors=_errors(link.name) - errors, already=delay is None, delay=delay,
                quiet=self._quiet)
        self._finish("")
