"""PiNT Tap stream checks: which streams reach this port, and how well one of them arrives.

Scans and watches only listen. A stream check can join a quiet group and leaves it afterwards.
IGMP membership covers the whole multicast group. The UDP port only selects what to measure.
"""

from ipaddress import IPv4Address
from time import monotonic, time

from network import adapters, tap_packets as packets
from network.capture import AdapterError
from network.flow_path import snapshot
from network.flow_source import sources
from network.tap_listener import Worker, capture_time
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
    FRAME_LIMIT = None

    def __init__(self, iface):
        super().__init__(iface)
        self.measured = None
        self._finding = Finding(Card("Opening the adapter"), share=0.0)

    @property
    def completed(self):
        return not self.running and self._finding.share is None

    def view(self):
        if self.running or self._finding.share is None:
            return self._finding
        return Finding(Card("Could not check", self.message, "warn") if self.message else
                       Card("Stopped", "The check was stopped before it finished."))

    def _begin(self, sock, kind, target=""):
        with self._lock:
            if not self.running:
                return False
            self.track = self.journal.begin(kind, self.link, monotonic(), adapters.missed(sock), target=target)
            return True

    def _complete(self, finding, measured=None):
        # Stop might have been pressed while reading the last adapter counters.
        with self._lock:
            if not self.running:
                return
            self._finding, self.measured = finding, measured
        self._finish("")

    @property
    def _missed(self):
        # A counter reset cannot erase drops already observed in this run.
        return self.track.known_drops or self.track.drops

    def _gather(self, sock, seconds, take, *, until=lambda: False, share=(0, 1), meter=None):
        """Count only the timed measurement as coverage. Probes use the same loop without a track."""
        track = self.track
        start = track.started if track else monotonic()
        deadline, offset = start + seconds, monotonic() - time()
        first, last, quiet = None, start, False
        refresh, priority, poll = start, start + 1, start + 0.5
        reset, link_check, frames = start + 1, start + 2, 0
        priorities = ()
        while (now := monotonic()) < deadline and not self._stop.is_set():
            if now >= refresh:
                done = share[0] + (share[1] - share[0]) * (now - start) / seconds
                if meter is not None and now >= priority:
                    priorities = meter.priorities()
                    priority = now + 1
                self._finding = Finding(self._finding.card, self._finding.facts, done, priorities=priorities)
                refresh = now + 0.2

            if self.FRAME_LIMIT:
                if now >= reset:
                    reset, frames = now + 1, 0
                if now >= link_check:
                    if self.link.address not in sources(snapshot(self.link.name)):
                        raise AdapterError("Watch stopped. The adapter lost its link or changed address.")
                    link_check = now + 2

            before, read = now, False
            for ready in sock.select([sock], max(0.001, min(0.1, deadline - now))):
                received = monotonic()
                if self._stop.is_set() or received >= deadline:
                    break
                for frame, size, when in adapters.frames(ready):
                    read = True
                    if self.FRAME_LIMIT:
                        frames += 1
                        if frames > self.FRAME_LIMIT:
                            raise AdapterError(f"Watch stopped. More than {self.FRAME_LIMIT:,} frames in one second "
                                               "would make this capture unreliable. Try a short check.")
                    if meter is not None:
                        when = capture_time(when, offset, start, received)
                    if take(frame, size, when):
                        if first is None:
                            first = received
                        last = received
                        if quiet:
                            track.add(received, "resume", "Stream resumed at this port")
                            quiet = False
            now = monotonic()
            if track and track.ended is None and now >= poll:
                track.poll(now, adapters.missed(sock))
                poll = now + 0.5
            if meter is not None and not quiet and now - last >= 1:
                track.add(now, "silence", "Stream interrupted for at least 1 s")
                quiet = True
            if until():
                break
            if not read and now < deadline and now - before < 0.005:
                self._stop.wait(0.02)  # Some drivers signal readiness with no frames waiting.
        end = monotonic()
        if track and track.ended is None:
            track.poll(end, adapters.missed(sock))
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
        if not self._begin(sock, "scan"):
            return
        seconds = self._gather(sock, self.SECONDS, flows.add)
        if not self._stop.is_set():
            found = flows.found(seconds)
            self.partial = flows.partial or len(found) > 200
            self._complete(survey(found, seconds, self._missed, snapshot(link.name).speed_mbps))


class _Stream(_Check):
    LISTEN = 1

    def __init__(self, iface, group, port=None, vlan=None):
        super().__init__(iface)
        self.group, self.port, self.vlan = group, port, vlan
        self.filter = _tagged(f"ip and dst host {group}")

    def _meter(self, port):
        meter = Meter(port, self.vlan)
        meter.group = IPv4Address(self.group).packed
        return meter

    def _count(self, link, sock, meter, delay, share):
        # With Port left blank, follow the busiest port from the sample throughout the check.
        # Reports on the next port must not keep a stopped stream alive.
        (_, _, _, port), sender = meter.main
        # MPEG-TS numbers its packets deep inside each frame.
        self._shorten(sock, _WHOLE if sender.is_mpeg else _HEADERS)
        fresh = self._meter(port)
        fresh.vlans.update(meter.vlans)
        errors = _errors(link.name)
        vlan = "any VLAN" if self.vlan is None else f"VLAN {self.vlan}" if self.vlan else "untagged"
        target = f"{self.group}:{port} · {vlan}"
        if not self._begin(sock, self.KIND, target):
            return
        fresh.track = self.track
        seconds = self._gather(sock, self.MEASURE, fresh.add, meter=fresh, share=(share, 1),
                               until=lambda: self.KIND == "watch" and len(fresh.vlans) > 1)
        if self._stop.is_set():
            return
        missed = self._missed
        if fresh.senders:
            result = judge(fresh, self.group, seconds, missed=missed, errors=_errors(link.name) - errors,
                           already=delay is None, delay=delay, quiet=self._quiet)
        elif missed:
            result = Finding(Card("PiNT could not keep up", f"This computer dropped at least {missed:,} packets. "
                                  "Stream delivery cannot be judged.", "warn"))
        else:
            doubt = " Local capture drops are unknown." if missed is None else ""
            result = Finding(Card("The stream stopped", "It arrived for a moment and then went quiet. "
                                  "Check the source and the querier on this VLAN." + doubt, "bad"))
        self._complete(result, fresh)


class StreamWatch(_Stream):
    """Only observe a stream already arriving here. No membership requests, even on a quiet port."""

    KIND, MEASURE, FRAME_LIMIT = "watch", 120, 25_000

    def _work(self, link, sock):
        self._shorten(sock, _HEADERS)
        self._say(f"Listening for {self.group}", "Watching requires a stream already arriving at this port.")
        meter = self._meter(self.port)
        self._gather(sock, self.LISTEN, meter.add, share=(0, 0.01))
        if self._stop.is_set():
            return
        if not meter.senders:
            self._complete(Finding(Card("Nothing arrived", "No matching stream in the first second. "
                                        "PiNT sent no join. Check the address, port and VLAN.", "warn")))
        elif len(meter.vlans) > 1:
            self._complete(judge(meter, self.group, self.LISTEN))
        else:
            self._say(f"Watching {self.group}", f"Listening for {self.MEASURE} s without joining.")
            self._count(link, sock, meter, None, 0.01)


class StreamCheck(_Stream):
    """Join one stream if needed, measure how it arrives, then leave."""

    KIND, WAIT, MEASURE = "check", 5, 10

    def _work(self, link, sock):
        self._shorten(sock, _HEADERS)
        self._say(f"Checking {self.group}", "Listening first, in case it already arrives.")
        meter = self._meter(self.port)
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
        self._count(link, sock, meter, delay, 0.38)
