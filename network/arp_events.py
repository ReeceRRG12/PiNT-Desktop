"""Bounded, per-capture Ethernet/IPv4 ARP metadata. No frames are retained."""

from collections import OrderedDict, deque
import csv
from dataclasses import dataclass
from io import StringIO
from ipaddress import IPv4Address
import struct
from typing import NamedTuple

from network.listener_traffic import TrafficReport, write_traffic


MAX_EVENTS = 256
MAX_SENDERS = 256
MAX_CLAIMS = 512
MAX_CONFLICTS = 64
CLAIM_SECONDS = 60
HEADER_BYTES = 50  # Ethernet, up to two tags and Ethernet/IPv4 ARP
_TAGS = (0x8100, 0x88a8)
_ZERO = bytes(6)


class Packet(NamedTuple):
    operation: str
    kind: str
    sender_ip: str
    sender_mac: str
    target_ip: str
    target_mac: str
    tags: tuple


def _plausible(ip):
    return ip.packed[0] != 0 and not (ip.is_multicast or ip.is_reserved or ip.is_loopback)


def decode(data):
    """Recognise one complete ARP header. Never parse Ethernet padding."""
    if len(data) < 42:
        return None
    pos = 12
    tags = []
    ether_type = struct.unpack_from("!H", data, pos)[0]
    while ether_type in _TAGS:
        if len(tags) == 2 or len(data) < pos + 34:
            return None
        control, ether_type = struct.unpack_from("!HH", data, pos + 2)
        vlan = control & 0x0fff
        if vlan == 4095:
            return None
        tags.append(vlan)
        pos += 4
    if ether_type != 0x0806:
        return None
    hardware, protocol, hlen, plen, opcode, sha, spa, tha, tpa = struct.unpack_from(
        "!HHBBH6s4s6s4s", data, pos + 2)
    if (hardware, protocol, hlen, plen) != (1, 0x0800, 6, 4) or opcode not in (1, 2):
        return None
    if sha == _ZERO or sha[0] & 1:
        return None
    sender, target = IPv4Address(spa), IPv4Address(tpa)
    operation = "Request" if opcode == 1 else "Reply"
    kind = ""
    if opcode == 1 and data[:6] == b"\xff" * 6 and _plausible(target):
        if sender.is_unspecified:
            kind = "Probe"
        elif sender == target:
            kind = "Announcement"
    return Packet(operation, kind, str(sender), sha.hex(":"), str(target),
                  "" if tha == _ZERO else tha.hex(":"), tuple(tags))


class Event(NamedTuple):
    at: float  # monotonic seconds
    packet: Packet
    estimated: bool = False


class Conflict(NamedTuple):
    tags: tuple
    address: str
    first_mac: str
    first_at: float
    second_mac: str
    second_at: float


class Sender(NamedTuple):
    mac: str
    requests: int
    replies: int


@dataclass(frozen=True)
class Report:
    interface: str
    started: float
    wall_start: float
    elapsed: float
    requests: int
    replies: int
    senders: tuple
    events: tuple
    conflicts: tuple
    malformed: int
    evictions: int
    drops: int | None
    traffic: TrafficReport | None = None

    def rate(self, count):
        return count / self.elapsed if self.elapsed > 0 else 0.0

    @property
    def replaced(self):
        return self.requests + self.replies - len(self.events)


class Observations:
    """One selected interface and one run. The worker serialises writes and reads."""

    def __init__(self, interface, started, wall_start):
        self.interface, self.started, self.wall_start = interface, started, wall_start
        self.traffic = None
        self.events = deque(maxlen=MAX_EVENTS)
        self._counts = [0, 0]
        self._senders = {}
        self._other = [0, 0]
        self._claims = OrderedDict()
        self._conflicts = OrderedDict()
        self.malformed = self.evictions = 0

    def gap(self):
        """Keep historical warnings, but never join claims across uncertain timing."""
        self._claims.clear()

    def add(self, packet, at, *, estimated=False):
        if estimated:
            self.gap()
        if packet is None:
            self.malformed += 1
            return
        self.events.append(Event(at, packet, estimated))
        index = int(packet.operation == "Reply")
        self._counts[index] += 1
        mac = packet.sender_mac
        if mac not in self._senders and len(self._senders) < MAX_SENDERS:
            self._senders[mac] = [0, 0]
        self._senders.get(mac, self._other)[index] += 1

        # Only an ARP sender can make a claim. A probe asks about a target.
        ip = IPv4Address(packet.sender_ip)
        if estimated or not _plausible(ip):
            return
        # VID zero marks priority, not membership. Keep it on the displayed packet.
        key = tuple(tag for tag in packet.tags if tag), packet.sender_ip
        previous = self._claims.pop(key, None)
        if previous:
            old_mac, old_at = previous
            if old_at > at:  # Out-of-order capture times must not rewind the cache.
                self._claims[key] = previous
                return
            if old_mac != mac and at - old_at <= CLAIM_SECONDS:
                self._conflicts[key] = Conflict(*key, old_mac, old_at, mac, at)
                self._conflicts.move_to_end(key)
                if len(self._conflicts) > MAX_CONFLICTS:
                    self._conflicts.popitem(last=False)
                    self.evictions += 1
        self._claims[key] = mac, at
        if len(self._claims) > MAX_CLAIMS:
            self._claims.popitem(last=False)
            self.evictions += 1

    def report(self, now, drops, *, stopped=False):
        senders = [Sender(mac, *counts) for mac, counts in self._senders.items()]
        if any(self._other):
            senders.append(Sender("", *self._other))
        # Retain a bounded history of possible conflicts seen during this run.
        return Report(self.interface, self.started, self.wall_start, max(0, now - self.started),
                      *self._counts, tuple(senders), tuple(reversed(self.events)),
                      tuple(reversed(self._conflicts.values())), self.malformed, self.evictions, drops,
                      self.traffic.report(now, stopped) if self.traffic else None)


def redacted_csv(report):
    """Build the entire preview once. No raw identifiers or wall times leave the view."""
    aliases = {}

    def alias(kind, value):
        if value == "" or value is None:
            return "Unknown"
        names = aliases.setdefault(kind, {})
        return names.setdefault(value, f"{kind}-{len(names) + 1}")

    def stack(tags):
        return " / ".join(alias("VLAN", tag) for tag in tags) or "Unseen"

    def seconds(at):
        return f"{at - report.started:.3f}"

    buf = StringIO(newline="")
    write = csv.writer(buf).writerow
    write(["Interface", "Duration (s)", "Requests", "Replies", "Capture drops",
           "Ignored", "Older events replaced", "Evidence evicted"])
    write([alias("Interface", report.interface), f"{report.elapsed:.3f}", report.requests,
           report.replies, "Unknown" if report.drops is None else report.drops,
           report.malformed, report.replaced, report.evictions])
    write([])
    write(["Elapsed (s)", "Operation", "Kind", "Sender IP", "Sender MAC",
           "Target IP", "Target MAC", "VLAN tags", "Timing"])
    for at, p, estimated in report.events:
        write([seconds(at), p.operation, p.kind, alias("IP", p.sender_ip),
               alias("MAC", p.sender_mac), alias("IP", p.target_ip),
               alias("MAC", p.target_mac), stack(p.tags),
               "Receipt estimate" if estimated else "Captured"])
    write([])
    write(["Sender MAC", "Requests", "Replies", "Mean packets/s"])
    for mac, requests, replies in report.senders:
        write([alias("MAC", mac) if mac else "Other senders", requests, replies,
               f"{report.rate(requests + replies):.2f}"])
    write([])
    write(["Possible duplicate address", "VLAN tags", "First MAC", "First (s)",
           "Second MAC", "Second (s)"])
    for c in report.conflicts:
        write([alias("IP", c.address), stack(c.tags), alias("MAC", c.first_mac),
               seconds(c.first_at), alias("MAC", c.second_mac), seconds(c.second_at)])
    if report.traffic is not None:
        write_traffic(report.traffic, write, seconds, lambda mac: alias("MAC", mac))
    return buf.getvalue()
