"""Bounded, passive Ethernet summaries for one Listener run. No frames retained."""

from collections import deque
from dataclasses import dataclass, replace
from math import isfinite
from typing import NamedTuple

CLASSES = ("Broadcast", "Multicast", "Other")
HISTORY = 120
SOURCE_LIMIT = 128
TOP = 5
CLOSED_LIMIT = 32
QUIET_WINDOWS = 30
WARMUP = 3
MAX_INTERVAL = 2.5
RECOVERY = 0.8
_ETHERTYPES = {0x0806: "ARP", 0x0800: "IPv4", 0x86DD: "IPv6", 0x88CC: "LLDP",
               0x888E: "EAPOL", 0x88F7: "PTP"}
_TRANSPORT = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


@dataclass(frozen=True)
class Thresholds:
    """Either absolute limit or packet share, with a per-class packet floor."""
    pps: int = 1000
    bps: int = 10000000
    share: int = 50
    minimum: int = 100
    seconds: int = 5

    def __post_init__(self):
        for value, low, high, name in (
            (self.pps, 0, 10**9, "Packets/s"), (self.bps, 0, 10**12, "Bits/s"),
            (self.share, 0, 100, "Packet share"), (self.minimum, 2, 10**9, "Minimum packets"),
            (self.seconds, 2, 120, "Duration"),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{name} must be a whole number from {low} to {high}.")
        if not (self.pps or self.bps or self.share):
            raise ValueError("Set at least one rate or packet share threshold.")


class Count(NamedTuple):
    name: str
    packets: int
    size: int


@dataclass(frozen=True)
class Reading:
    packets: int
    size: int
    pps: float
    bps: float
    share: float | None
    sources: tuple[Count, ...]
    protocols: tuple[Count, ...]
    baseline: float | None   # mean packets/s before this window
    limited: bool


@dataclass(frozen=True)
class Window:
    start: float
    end: float
    readings: tuple[Reading, ...]
    drops: int | None
    problems: tuple[str, ...]
    lower_bound: bool

    @property
    def quality(self):
        return ", ".join(self.problems) or "Complete"


@dataclass(frozen=True)
class Incident:
    kind: str
    start: float
    detected: float
    reading: Reading
    reason: str
    end: float | None = None
    interrupted: bool = False
    quality: str = "Complete"  # Of the window that confirmed it. Otherwise its rates are lower bounds.


@dataclass(frozen=True)
class TrafficReport:
    limits: Thresholds
    windows: tuple[Window, ...]
    incidents: tuple[Incident, ...]
    discarded: int
    partial: Window | None
    incomplete: int


def protocol(data, original=None):
    """Bounded header inspection. A type or next-header label is not a service ID."""
    offset = 14
    for depth in range(3):
        if len(data) < offset:
            return "Short header"
        kind = int.from_bytes(data[offset - 2:offset], "big")
        if kind not in (0x8100, 0x88A8):
            break
        if depth == 2:
            return "More VLAN tags"
        offset += 4
    label = _ETHERTYPES.get(kind)
    available = (original if original is not None else len(data)) - offset
    if kind == 0x0800 and len(data) >= offset + 20 and data[offset] >> 4 == 4:
        header = (data[offset] & 15) * 4
        total = int.from_bytes(data[offset + 2:offset + 4], "big")
        if 20 <= header <= total <= available:
            return _TRANSPORT.get(data[offset + 9], label)
    elif kind == 0x86DD and len(data) >= offset + 7 and data[offset] >> 4 == 6:
        size = int.from_bytes(data[offset + 4:offset + 6], "big")
        if size and 40 + size <= available:
            return _TRANSPORT.get(data[offset + 6], label)
    return label or ("802.3" if kind <= 1500 else "Other Ethernet")


def _count(table, key, size):
    row = table.get(key)
    if row is None:
        table[key] = [1, size]
    else:
        row[0] += 1
        row[1] += size


def _rank(table):
    """Keep the busiest individually counted rows plus an exact combined remainder."""
    rows = sorted((Count(key, *value) for key, value in table.items() if key),
                  key=lambda row: (-row.packets, -row.size, row.name))
    packets, size = table.get("", (0, 0))
    for row in rows[TOP:]:
        packets += row.packets
        size += row.size
    return tuple(rows[:TOP]) + ((Count("", packets, size),) if packets else ())


class _Bucket:
    def __init__(self):
        self.packets = self.size = 0
        self.sources, self.protocols = {}, {}
        self.limited = False

    def add(self, data, name, size):
        self.packets += 1
        self.size += size
        mac = data[6:12].hex(":") if len(data) >= 12 else ""
        if mac not in self.sources and len(self.sources) >= SOURCE_LIMIT:
            mac = ""
            self.limited = True
        _count(self.sources, mac, size)
        _count(self.protocols, name, size)

    def reading(self, duration, total, baseline):
        return Reading(self.packets, self.size, self.packets / duration, self.size * 8 / duration,
                       self.packets * 100 / total if total else None,
                       _rank(self.sources), _rank(self.protocols), baseline, self.limited)


class Traffic:
    """One writer under the capture lock. Sample by monotonic receipt time."""

    def __init__(self, started, limits):
        self.limits = limits
        self._windows = deque(maxlen=HISTORY)
        self._baseline = [deque(maxlen=QUIET_WINDOWS) for _ in CLASSES]
        self._since, self._recovering, self._active = {}, {}, {}
        self._closed = deque(maxlen=CLOSED_LIMIT)
        self.discarded = self.incomplete = 0
        self._begin(started)

    def _begin(self, now):
        self.start = now
        self._buckets = [_Bucket() for _ in CLASSES]
        self._short = self._lower = False

    def add(self, data, original):
        """Count a frame once. Return its type so ARP can share this capture."""
        if type(original) is not int or not len(data) <= original <= 0xffffffff or not original:
            original = len(data)
            self._lower = True
        kind = protocol(data, original)
        if kind == "Short header":
            self._short = True
        if data[:6] == b"\xff" * 6:
            index = 0
        elif len(data) >= 6 and data[0] & 1:
            index = 1
        else:
            index = 2
        self._buckets[index].add(data, kind, original)
        return kind

    def _window(self, now, drops, issue):
        duration = now - self.start
        if not isfinite(duration) or duration <= 0:
            return None
        problems = []
        if issue:
            problems.append(issue)
        if duration > MAX_INTERVAL:
            problems.append("Timing gap")
        if drops is None and not issue:
            problems.append("Drops unknown")
        elif drops:
            problems.append(f"{drops:,} local drops")
        if self._short:
            problems.append("Short header")
        if self._lower:
            problems.append("Bits/s lower bound")
        total = sum(row.packets for row in self._buckets)
        readings = tuple(bucket.reading(duration, total, sum(ref) / len(ref) if len(ref) >= WARMUP else None)
                         for bucket, ref in zip(self._buckets, self._baseline))
        return Window(self.start, now, readings, drops, tuple(problems), self._lower)

    def sample(self, now, drops, *, reset=False):
        window = self._window(now, drops, "Drop counter reset" if reset else "")
        if window is None:
            return
        self._windows.append(window)
        self._begin(now)
        # Missing packets can hide a storm but never invent one. An incomplete window can
        # therefore start or continue an alert. It cannot end one or join the baseline.
        if window.problems:
            self.incomplete += 1
            self._recovering.clear()
        if window.end - window.start > MAX_INTERVAL:
            self._since.clear()
            for kind in self._active:
                self._interrupt(kind)
            return
        quiet = not (window.problems or self._active)
        for kind, row in zip(CLASSES[:2], window.readings):
            if self._evaluate(kind, row, window):
                quiet = False
        if quiet:
            for ref, row in zip(self._baseline, window.readings):
                ref.append(row.pps)

    def _interrupt(self, kind):
        self._active[kind] = replace(self._active[kind], interrupted=True)

    def _evaluate(self, kind, row, window):
        limits = self.limits
        # Every packet that was dropped could belong to another class.
        seen = sum(reading.packets for reading in window.readings)
        share = row.packets * 100 / (seen + window.drops) if seen and window.drops is not None else 0
        tests = ((row.pps, limits.pps, "packets/s"), (row.bps, limits.bps, "bits/s"),
                 (share, limits.share, "% of packets"))
        crossed = [f"{limit:,} {unit}" for value, limit, unit in tests if limit and value >= limit]
        enough = row.packets >= limits.minimum
        if kind in self._active:
            if window.problems:
                if not (enough and crossed):
                    self._interrupt(kind)
                return True
            # A sparse but still high-share window is not proof of recovery.
            # An empty complete window, in contrast, has zero observed traffic.
            low = all(not limit or value < limit * RECOVERY for value, limit, _ in tests)
            if low:
                since = self._recovering.setdefault(kind, window.start)
                if since < window.start and window.end - since >= limits.seconds:
                    if len(self._closed) == CLOSED_LIMIT:
                        self.discarded += 1
                    self._closed.append(replace(self._active.pop(kind), end=window.end))
                    self._recovering.pop(kind)
            else:
                self._recovering.pop(kind, None)
            return True
        if not enough or not crossed:
            self._since.pop(kind, None)
            return False
        since = self._since.setdefault(kind, window.start)
        if since < window.start and window.end - since >= limits.seconds:
            self._active[kind] = Incident(kind, since, window.end, row, ", ".join(crossed),
                                          quality=window.quality)
            self._since.pop(kind)
        return True

    def report(self, now, stopped=False):
        events = sorted((*self._closed, *self._active.values()), key=lambda e: e.detected, reverse=True)
        partial = None
        if stopped and any(bucket.packets for bucket in self._buckets):
            partial = self._window(now, None, "Partial at stop")
        return TrafficReport(self.limits, tuple(self._windows), tuple(events), self.discarded,
                             partial, self.incomplete)


def write_traffic(report, write, seconds, alias):
    """Only enumerated protocol labels, amounts, relative times and existing MAC aliases."""
    limits = report.limits
    write([])
    write(["Observed on this adapter only", "No application packet queue",
           "Incomplete windows are lower bounds in storm decisions", "Older incidents replaced",
           report.discarded])
    write(["Packets/s limit", "Bits/s limit", "Packet share limit (%)", "Minimum class packets",
           "Sustained seconds", "Incomplete windows"])
    write([limits.pps, limits.bps, limits.share, limits.minimum, limits.seconds, report.incomplete])
    write([])
    write(["From (s)", "To (s)", "Class", "Packets", "Frame bytes", "Packets/s", "Bits/s",
           "Share of observed packets (%)", "Baseline packets/s", "Window capture drops",
           "Quality", "Source limit reached"])
    windows = report.windows + ((report.partial,) if report.partial else ())
    for window in windows:
        for kind, row in zip(CLASSES, window.readings):
            write([seconds(window.start), seconds(window.end), kind, row.packets, row.size,
                   f"{row.pps:.2f}", f"{row.bps:.2f}", "" if row.share is None else f"{row.share:.2f}",
                   "" if row.baseline is None else f"{row.baseline:.2f}",
                   "Unknown" if window.drops is None else window.drops, window.quality, row.limited])
    write([])
    write(["To (s)", "Class", "Grouped by", "Name", "Packets", "Frame bytes"])
    for window in windows:
        for kind, row in zip(CLASSES, window.readings):
            for field, counts in (("Source", row.sources), ("Protocol", row.protocols)):
                for name, packets, size in counts:
                    value = alias(name) if name and field == "Source" else name
                    write([seconds(window.end), kind, field, value or "Remainder", packets, size])
    write([])
    write(["Suspected storm", "From (s)", "Detected (s)", "Recovered (s)", "Threshold at detection",
           "Packets/s", "Bits/s", "Packet share (%)", "Baseline packets/s", "Evidence interrupted",
           "Sources at detection (packets)", "Source limit reached", "Quality at detection"])
    for event in report.incidents:
        row = event.reading
        sources = " / ".join(f"{alias(m) if m else 'Remainder'} ({n})" for m, n, _ in row.sources)
        write([event.kind, seconds(event.start), seconds(event.detected),
               seconds(event.end) if event.end is not None else "Unresolved", event.reason,
               f"{row.pps:.2f}", f"{row.bps:.2f}", f"{row.share:.2f}",
               "" if row.baseline is None else f"{row.baseline:.2f}", event.interrupted, sources, row.limited,
               event.quality])
