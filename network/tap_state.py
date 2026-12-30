"""What PiNT Tap has heard and what that fairly shows. No capture, traffic or Tk here.

One switch port sees only part of a network, so these rules keep the claims honest.

- Leaders conflict only within one PTP version, domain and VLAN, and only when
  they overlap for longer than an election. AES67 adds a separate PTPv2 leader.
- A querier looks after its own VLAN only, so one elsewhere does not count.
- Dante uses PTPv1. A PTPv2 leader, or a clock on another VLAN, does not show that
  Dante has one.
- Nothing is called missing until the time it normally takes to appear has passed.
- A device that sends no clock traffic is "Not heard". It may still be synced.
- Another device's join suggests that multicast is not being filtered on its way
  here. Hearing no joins proves nothing.
- Clocks number their Sync messages, so a missing number is a message that was sent
  and lost. A late message with no number missing may just be a leader that paused.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import re
from time import strftime
from typing import NamedTuple

from network import tap_qos
from network.tap_packets import (
    ANY, DANTE_TYPES, Follow, Join, Lead, Notice, Query, Reply, Sync, clean, hardware)
from network.tap_sdp import Stream, describe

QUERY_WAIT = 130       # Queriers default to one general query every 125 s.
QUERIER_TIMEOUT = 260  # The default IGMP membership time, 2 x 125 + 10.
CLOCK_WAIT = 30
FOLLOW_WAIT = 60       # Followers can leave up to a minute between requests.
FOLLOW_TIMEOUT = 150
HOLD = 10
NUDGE_WAIT = 8
CHANGE_WINDOW = 300    # How long a change of clock leader matters.
BEAT = 2               # Seconds of Sync messages behind each bar of the clock history.
_DEAF = 5              # How long to ignore missing Syncs after this computer drops a packet.
_LATE_SYNC = 15        # How far behind the latest Sync a message can still fill a gap.
_STEPS = 300           # Bars of clock history to keep, which is ten minutes.
_LEADERS = 64          # Remembered in each clock domain.
_ANYWHERE = "anywhere"  # Every VLAN. None already means untagged.
_UNMARKED = "Steady, no priority"
_WORDS = {2: "Two", 3: "Three", 4: "Four", 5: "Five", _LEADERS: f"At least {_LEADERS}"}
# Hyper-V, Parallels, VirtualBox and VMware. Others use locally administered addresses.
_VIRTUAL = ("00:0c:29", "00:15:5d", "00:1c:42", "00:50:56", "08:00:27")


@dataclass(frozen=True)
class Card:
    """Level is good, warn, bad or empty for plain text."""
    value: str
    note: str = ""
    level: str = ""


@dataclass(frozen=True)
class Row:
    key: str
    values: tuple
    level: str = ""


class Announced(NamedTuple):
    """A stream that a device has announced. The clock says how its leader compares with the one heard here."""
    stream: Stream
    vlan: int | None
    ago: float
    clock: str
    level: str


@dataclass(frozen=True)
class View:
    elapsed: float
    verdict: Card
    querier: Card
    leader: Card
    devices: Card
    nudge: Card
    filtering: Card
    delivery: Card = Card("")
    joined: bool | None = None
    device_rows: tuple[Row, ...] = ()
    clock_rows: tuple[Row, ...] = ()
    querier_rows: tuple[Row, ...] = ()
    changes: tuple[str, ...] = ()
    beats: tuple[str, ...] = ()  # One level for every BEAT seconds, oldest first.
    streams: tuple[Announced, ...] = ()
    priorities: tuple[tap_qos.Priority, ...] = ()


class _Recent(OrderedDict):
    """Forget the entry heard longest ago, so a flood cannot use up memory."""

    def __init__(self, limit):
        super().__init__()
        self.limit = limit
        self.truncated = False

    def touch(self, key, make):
        if key in self:
            self.move_to_end(key)
        else:
            self[key] = make()
            if len(self) > self.limit:
                self.truncated = True
                self.popitem(last=False)
        return self[key]


@dataclass
class _Querier:
    kind: str
    address: str
    mac: str
    vlan: int | None
    since: float
    last: float
    version: int = 2
    stated: int | None = None
    gap: float | None = None
    count: int = 0

    @property
    def hold(self):
        return max(QUERIER_TIMEOUT, 2 * (self.stated or self.gap or 0) + 10)


@dataclass
class _Leader:
    clock: str
    version: int
    since: float
    last: float
    rank: str = ""
    interval: float | None = None
    quiet: bool = True
    sources: _Recent = field(default_factory=lambda: _Recent(8))

    @property
    def hold(self):
        # PTPv1 gives up on a leader after ten Syncs, PTPv2 after about three Announces.
        return max(HOLD, (10 if self.version == 1 else 4) * (self.interval or 4))


@dataclass
class _Beat:
    """How one clock's Sync messages have arrived, in steps of BEAT seconds."""
    sequence: int
    last: float
    captured: float
    marks: tap_qos.Marks = field(default_factory=tap_qos.Marks)
    missing: dict = field(default_factory=dict)  # Distance behind sequence -> bar that counted the loss.
    gaps: deque = field(default_factory=lambda: deque(maxlen=99))
    steps: deque = field(default_factory=lambda: deque(maxlen=_STEPS))  # [number, heard, missed, longest gap]

    @property
    def usual(self):
        """The usual time between two messages, once there are enough to tell."""
        return sorted(self.gaps)[len(self.gaps) // 2] if len(self.gaps) > 4 else None

    def note(self, number, missed=0, gap=0.0):
        if not self.steps or self.steps[-1][0] != number:
            self.steps.append([number, 0, 0, 0.0])
        step = self.steps[-1]
        step[1:] = step[1] + 1, step[2] + missed, max(step[3], gap)

    def lately(self, now):
        """Messages heard, messages missed and the longest gap. A fault that has been fixed drops out."""
        recent = [step for step in self.steps if step[0] > now // BEAT - CHANGE_WINDOW // BEAT]
        return (sum(step[1] for step in recent), sum(step[2] for step in recent),
                max((step[3] for step in recent), default=0.0))


class _Domain:
    def __init__(self):
        self.leaders = _Recent(_LEADERS)
        self.beats = _Recent(16)
        self.followers = _Recent(2048)
        self.first = None  # When a leader was first heard.
        self.starts = deque(maxlen=8)

    def active(self, now):
        return [item for item in self.leaders.values() if now - item.last <= item.hold]

    def history(self, until):
        """One level for each finished step, whichever clock was leading. Nothing is known before the first."""
        found = {}
        for beat in self.beats.values():
            for number, _, missed, _ in beat.steps:
                found[number] = max(missed, found.get(number, 0))
        # A slow clock can miss a step without a fault.
        usual = next(reversed(self.beats.values())).usual if self.beats else None
        silent = "bad" if usual and usual <= BEAT / 2 else "dim"
        first = min(found, default=until)
        return tuple("dim" if number < first else silent if number not in found else
                     "warn" if found[number] else "good" for number in range(max(0, until - _STEPS), until))

    def rivals(self, now):
        """Leaders that have overlapped for longer than an election takes."""
        active = self.active(now)
        return _overlapping(active, max((item.hold for item in active), default=HOLD))


@dataclass
class _Device:
    name: str
    vlan: int | None
    first: float
    source: str = ""
    host: str = ""
    maker: str = ""
    model: str = ""
    clock: str = ""


def _overlapping(items, wait):
    """Items that were active at the same time as another for longer than wait."""
    items = [item for item in items if item.last - item.since > wait]
    return [item for item in items if any(
        other is not item and min(item.last, other.last) - max(item.since, other.since) > wait
        for other in items)]


def span(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} min {seconds} s" if seconds else f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if minutes else f"{hours} h"


def _plural(count, noun):
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _identity(clock):
    return ":".join(clock[i:i + 2] for i in range(0, len(clock), 2))


def _place(vlan):
    return f"on VLAN {vlan}" if vlan else "untagged"


def _by_address(address):
    return int(IPv4Address(address))


def _label(name):
    """The Dante name is the part of the service name before its type."""
    for kind in DANTE_TYPES:
        if name.casefold().endswith("." + kind):
            return clean(name[:-len(kind) - 1])
    return ""


def _txt(data):
    found, at = {}, 0
    while at < len(data):
        key, equals, value = data[at + 1:at + 1 + data[at]].partition(b"=")
        at += 1 + data[at]
        if key and equals:
            found.setdefault(key.decode("ascii", "replace").lower(),
                             clean(value.decode("utf-8", "replace")))
    return found


class TapState:
    def __init__(self, started, network=None, mac="", wall=lambda: strftime("%H:%M:%S"), *, track=None):
        self.started, self.track = started, track
        self.joined = None  # Set by the listener once it has asked for the PTP groups.
        self._network, self._mac, self._wall = network, _identity(mac), wall
        self._queriers = _Recent(64)
        self._joins = _Recent(1024)
        self._domains = _Recent(32)
        self._devices = _Recent(1024)
        self._hosts = _Recent(2048)
        self._changes = deque(maxlen=50)
        self._announced = _Recent(512)
        self._nudge = self._measured = None
        self._deaf_until = 0

    # ── Recording ─────────────────────────────────────────────────────────────

    def add(self, event, now, captured=0):
        """Record a message. Its capture time, where known, is steadier than the time it was read."""
        if isinstance(event, Query):
            self._query(event, now)
        elif isinstance(event, Join):
            self._join(event, now)
        elif isinstance(event, Lead):
            self._lead(event, now)
            if event.sequence is not None:
                self._sync(event, now, captured)
        elif isinstance(event, Sync):
            self._sync(event, now, captured)
        elif isinstance(event, Notice):
            self._notice(event, now)
        elif isinstance(event, Follow):
            domain = self._domains.touch((event.vlan, event.version, event.domain), _Domain)
            domain.followers.touch(event.source, list)[:] = event.sender, now
        elif isinstance(event, Reply):
            self._reply(event, now)

    def deaf(self, now):
        """This computer dropped packets itself, so a missing Sync says nothing about the network."""
        self._deaf_until = now + _DEAF

    def nudged(self, group, now):
        """Record a nudge whose leave goes out at this time."""
        self._nudge = [group, now, None]

    @property
    def nudge_answered(self):
        return self._nudge is not None and self._nudge[2] is not None

    def _query(self, event, now):
        if self.track:
            target = "general" if event.group == ANY else f"for {event.group}"
            self.track.add(now, "query", f"IGMPv{event.version} query {target} from {event.source} {_place(event.vlan)}")
        kind = "check" if event.group != ANY else "proxy" if event.source == ANY else "general"
        if self._nudge and event.group == self._nudge[0] and self._nudge[2] is None:
            self._nudge[2] = event.source
        who = event.mac if kind == "proxy" else event.source
        item = self._queriers.touch((event.vlan, kind, who), lambda: _Querier(
            kind, event.source, event.mac, event.vlan, now, now))
        if now - item.last > item.hold:
            item.since, item.gap = now, None
        elif now - item.last >= 2:  # Anything closer is a repeat of the same query.
            item.gap = now - item.last
        item.last, item.version, item.stated, item.mac = now, event.version, event.interval, event.mac
        item.count += 1

    def _join(self, event, now):
        """Note another device's join, unless it could reach this port through a snooping switch."""
        # A virtual machine on this computer shares its adapter, so its joins may not have
        # crossed a switch at all. Switches can send summarised joins from 0.0.0.0.
        virtual = event.mac.startswith(_VIRTUAL) or int(event.mac[1], 16) & 2
        if not virtual and event.mac != self._mac and event.source != ANY:
            self._joins.touch((event.vlan, event.mac), list)[:] = event.source, now

    def _lead(self, event, now):
        key = event.vlan, event.version, event.domain
        domain = self._domains.touch(key, _Domain)
        if event.clock not in domain.leaders and len(domain.leaders) == _LEADERS:
            oldest = next(iter(domain.leaders.values()))
            if now - oldest.last <= oldest.hold:
                domain.leaders.truncated = True
                return  # Making room would forget a leader that is still active, and hide the conflict.
        leader = domain.leaders.touch(event.clock, lambda: _Leader(event.clock, event.version, now, now))
        self._expire(key, leader, now)
        if leader.quiet:
            leader.quiet, leader.since, leader.interval = False, now, event.interval
            # Leaders first heard together were there already. Counting each one as a change
            # would report an unstable clock for minutes after the fault had been fixed.
            already = domain.first is None or now - domain.first <= leader.hold
            if domain.first is None:
                domain.first = now
            if not already or not domain.starts:
                domain.starts.append(now)
            self._change(now, key, leader.clock, "was leading when first heard" if already else "started leading")
        leader.last, leader.rank, leader.interval = now, event.rank, event.interval
        leader.sources.touch(event.source, list)[:] = event.sender, now

    def _change(self, now, key, clock, what):
        self._changes.append((self._wall(), key, clock, what))
        if self.track:
            kind = "quiet" if what == "went quiet" else "leader"
            self.track.add(now, kind, f"{self._clock_name(key)} leader {_identity(clock)} {what}")

    def _expire(self, key, leader, now):
        if not leader.quiet and now - leader.last > leader.hold:
            leader.quiet = True
            self._change(now, key, leader.clock, "went quiet")

    def _sync(self, event, now, captured):
        beats, number = self._domains.touch((event.vlan, event.version, event.domain), _Domain).beats, int(
            (now - self.started) // BEAT)
        key = event.source, event.sender
        beat = beats.get(key)
        first = beat is None
        if first:
            beat = beats.touch(key, lambda: _Beat(event.sequence, now, captured))
        # DSCP describes each observed packet, including duplicates and late arrivals.
        if self.track:
            self.track.observed(now, True)
        if self.track and (first or beat.marks.current != event.dscp):
            who = f"PTPv{event.version} {event.domain} Sync {event.sender} from {event.source} {_place(event.vlan)}"
            if first:
                self.track.add(now, "clock", f"First {who}, DSCP {event.dscp}")
            else:
                self.track.add(now, "clock_mark", f"{who}, DSCP {beat.marks.current} to {event.dscp}")
        beat.marks.add(event.dscp, now - self.started)
        if first or now - beat.last > HOLD:
            beat.sequence, beat.last, beat.captured = event.sequence, now, captured
            beat.missing.clear()
            beat.note(number)
            return
        step = event.sequence - beat.sequence & 0xFFFF
        if step == 0:  # The same message twice.
            return
        if step > 0xFFFF - _LATE_SYNC:
            # Only a message with the missing number can repair its original bar.
            bar = beat.missing.pop(0x10000 - step, None)
            if bar is not None:
                bar[2] -= 1
                if self.track:
                    self.track.add(now, "repair", f"Late Sync from {event.source} filled a gap", 1)
                beat.note(number)
            return
        if beat.missing:
            beat.missing = {behind + step: bar for behind, bar in beat.missing.items()
                            if behind + step <= _LATE_SYNC}
        gap, usual = captured - beat.captured, beat.usual
        if gap <= 0 or abs(gap - (now - beat.last)) > 0.5:  # This computer's clock was corrected, or gave no time.
            gap = now - beat.last
        beats.move_to_end(key)
        beat.sequence, beat.last, beat.captured = event.sequence, now, captured
        if now < self._deaf_until:
            beat.note(number)
            return
        # A clock that restarts can jump to any number, and one could count in twos. So each missing
        # message must also have left a space in time.
        restarted = usual is None or step > 3 * gap / usual + 3
        lost = 0 if restarted else max(0, min(step, round(gap / usual)) - 1)
        if not lost and gap > 0:
            beat.gaps.append(gap)
        beat.note(number, lost, gap)
        if lost and self.track:
            self.track.add(now, "sync", f"{lost} missed Sync from {event.source} {_place(event.vlan)}, "
                           f"PTPv{event.version} {event.domain} ID {event.sender}", lost)
        if restarted:
            beat.missing.clear()
        for behind in range(1, min(lost, _LATE_SYNC) + 1):
            beat.missing[behind] = beat.steps[-1]

    def _notice(self, event, now):
        identity, streams = describe(event.text)
        key = event.vlan, event.source, identity
        if event.ended or not streams:
            self._announced.pop(key, None)
        else:
            self._announced.touch(key, list)[:] = streams, now

    def _reply(self, event, now):
        from zeroconf import DNSAddress, DNSIncoming, DNSPointer, DNSService, DNSText

        message = DNSIncoming(event.payload)
        if not message.valid:
            return
        hosts = {}
        for record in message.answers()[:512]:
            if isinstance(record, DNSAddress):
                if len(record.address) == 4 and record.ttl:
                    hosts.setdefault(record.name.casefold(), []).append(str(IPv4Address(record.address)))
                continue
            name = _label(record.alias if isinstance(record, DNSPointer) else record.name)
            if not name or not isinstance(record, (DNSPointer, DNSService, DNSText)):
                continue
            key = event.vlan, name.casefold()
            if not record.ttl:  # The device says it is leaving.
                self._devices.pop(key, None)
                continue
            device = self._devices.touch(key, lambda: _Device(name, event.vlan, now))
            device.source = event.source
            if isinstance(record, DNSService):
                device.host = record.server.casefold()
            elif isinstance(record, DNSText):
                self._describe(device, _txt(record.text))
        for host, addresses in hosts.items():
            self._hosts.touch((event.vlan, host), list)[:] = addresses[:4]

    @staticmethod
    def _describe(device, text):
        device.maker = text.get("mf") or device.maker
        # Some devices give a hex product number, which helps nobody.
        model, info = ("" if re.fullmatch(r"[0-9a-fA-F]{8,}", value) else value
                       for value in (text.get("model", ""), text.get("router_info", "")))
        device.model = info or device.model or model
        identity = text.get("id", "").lower()
        if re.fullmatch(r"[0-9a-f]{12}|[0-9a-f]{16}", identity):
            device.clock = hardware(identity)

    # ── Reading ───────────────────────────────────────────────────────────────

    def view(self, now):
        for key, domain in self._domains.items():
            for leader in domain.leaders.values():
                self._expire(key, leader, now)
        elapsed = now - self.started
        rows, heard = self._device_rows(now)
        key, _, delivery = self._delivery(now)
        if self.track:
            drops, note = self.track.known_drops, delivery.note.rstrip(".")
            if now < self._deaf_until:
                delivery = Card("Local capture drops", f"At least {drops:,} dropped locally. Clock loss cannot be "
                                "judged for the next few seconds.", "warn")
            elif drops:
                delivery = Card(delivery.value, f"{note}. {_plural(drops, 'local drop')} not counted as loss.",
                                delivery.level)
            elif self.track.drops is None:
                delivery = Card(delivery.value, f"{note}. Local drops unknown.", delivery.level)
        self._measured = key or self._measured  # Keep the history on show after a clock stops.
        measured = self._domains.get(self._measured)
        return View(
            elapsed, self._verdict(now, elapsed, rows), self._querier_card(now, elapsed),
            self._leader_card(now, elapsed), self._device_card(elapsed, heard),
            self._nudge_card(now), self._filter_card(now, elapsed), delivery, self.joined,
            rows, self._clock_rows(now), self._querier_rows(now),
            tuple(f"{when}  {self._clock_name(key)}: {self._leader_name(key[0], clock)} {what}"
                  for when, key, clock, what in reversed(self._changes)),
            measured.history(int(elapsed // BEAT)) if measured else (), self._streams(now),
            tuple(item for item, _ in self.sync_sources()))

    def sync_sources(self):
        for (vlan, version, name), domain in self._domains.items():
            for (source, sender), beat in domain.beats.items():
                yield beat.marks.result(vlan, source, version=version, domain=name, sender=sender), beat

    def _delivery(self, now):
        """Judge how the clock messages arrive. Return the domain, clock and card with the most to say."""
        found = []
        for key, domain in sorted(self._domains.items(), key=lambda item: (item[0][1], item[0][0] or 0, item[0][2])):
            for leader in domain.active(now):
                for source, (sender, _) in leader.sources.items():
                    beat = domain.beats.get((source, sender))
                    if beat and now - beat.last <= leader.hold:
                        found.append((key, beat, self._judge(key, beat, now)))
        if not found:
            return None, None, Card("Nothing to measure", "No clock is leading at this port", "dim")
        return max(found, key=lambda item: ("dim", "good", "warn", "bad").index(item[2].level))

    def _judge(self, key, beat, now):
        usual, (heard, missed, longest) = beat.usual, beat.lately(now - self.started)
        total = heard + missed
        if usual is None or heard < 20:
            return Card("Measuring", f"Counting {self._clock_name(key)} messages", "dim")
        rate = f"{1 / usual:.3g} a second" if usual < 0.9 else f"one every {usual:.2g} s"
        if missed * 1000 > total:
            return Card(f"{missed:,} missed", f"{missed:,} of {total:,} {self._clock_name(key)} messages "
                        "missing from the capture", "bad" if missed * 100 > total else "warn")
        note = f"{missed:,} of {total:,} messages missed" if missed else f"None of {total:,} messages missed"
        if longest > max(4 * usual, usual + 0.2):
            return Card("Uneven", f"{note}, but one came {longest:.2g} s after the last. Usually {rate}", "warn")
        if beat.marks.changes:
            return Card("Steady", f"{note}. DSCP varied. See Priority for timings.", "good")
        if key[1] == 1 and not beat.marks.current:
            return Card(_UNMARKED, f"{note}. Software clocks can send unmarked Sync messages.", "good")
        return Card("Steady", f"{note}, {rate}", "good")

    def _streams(self, now):
        found = []
        for (vlan, _, _), (streams, last) in self._announced.items():
            leaders = {leader.clock for key, domain in self._domains.items()
                       if key[0] == vlan and key[1] == 2 for leader in domain.active(now)}
            for stream in streams:
                clock, level = (("Not stated", "") if not stream.clock else
                                ("Leader not heard", "") if not leaders else
                                ("Matches the leader", "") if stream.clock in leaders else
                                ("Different leader", "warn"))
                found.append(Announced(stream._replace(sender=self._named(vlan, stream.sender)),
                                       vlan, now - last, clock, level))
        return tuple(sorted(found, key=lambda item: item.stream.name.casefold()))

    def _address(self, device):
        """Prefer the sender's address unless its own records say otherwise."""
        known = self._hosts.get((device.vlan, device.host), ())
        return device.source if device.source in known or not known else known[0]

    def _clock_name(self, key):
        vlan, version, domain = key
        name = f"PTPv{version}"
        if domain != ("_DFLT" if version == 1 else "0"):
            name += f" {domain}" if version == 1 else f" domain {domain}"
        return f"{name} on VLAN {vlan}" if vlan else name

    def _leader_address(self, leader):
        """The leader's own address. A boundary clock's address is not the leader's."""
        return next((source for source, (sender, _) in reversed(leader.sources.items())
                     if sender == leader.clock), "")

    def _leader_name(self, vlan, clock):
        wanted, address = hardware(clock), ""
        for key, domain in self._domains.items():
            if key[0] == vlan and clock in domain.leaders:
                address = self._leader_address(domain.leaders[clock]) or address
        for device in self._devices.values():
            if device.vlan == vlan and (device.clock == wanted if device.clock and wanted
                                        else address and self._address(device) == address):
                return device.name
        return address or _identity(clock)

    def _general(self, now):
        return sorted((item for item in self._queriers.values()
                       if item.kind == "general" and now - item.last <= item.hold),
                      key=lambda item: _by_address(item.address))

    def _rival_queriers(self, now):
        found = []
        for vlan in {item.vlan for item in self._general(now)}:
            found += _overlapping([item for item in self._general(now) if item.vlan == vlan], HOLD)
        return found

    def _clocks(self, now):
        """Sort the clocks into running, stopped, and stopped some time ago with another in its place.

        Dante uses PTPv1, so a PTPv2 leader never takes its place.
        """
        live = [(key, domain.active(now)) for key, domain in self._domains.items() if domain.active(now)]
        stopped, replaced = [], []
        for key, domain in self._domains.items():
            if domain.leaders and not domain.active(now):
                quiet = now - max(item.last for item in domain.leaders.values())
                old = quiet > CHANGE_WINDOW and any(
                    vlan == key[0] and version <= key[1] for (vlan, version, _), _ in live)
                (replaced if old else stopped).append((key, quiet))
        return live, stopped, replaced

    def _near(self):
        """The VLANs of Dante devices in this subnet. A gateway can relay names from other networks."""
        return {device.vlan for device in self._devices.values()
                if not self._network or _inside(self._address(device), self._network)}

    def _querier_state(self, now, vlan):
        """Whether queries on this VLAN are active, stopped, nameless (only from 0.0.0.0) or none."""
        found = {(item.kind, now - item.last <= item.hold) for item in self._queriers.values()
                 if vlan in (item.vlan, _ANYWHERE)}
        return ("active" if ("general", True) in found else "stopped" if ("general", False) in found else
                "nameless" if ("proxy", True) in found else "none")

    def _querier_gaps(self, now):
        """The VLANs that need a querier, and those of them without one.

        They are those with a clock or Dante devices. With neither, a querier anywhere will do.
        """
        live, stopped, _ = self._clocks(now)
        vlans = {key[0] for key, _ in live + stopped} | self._near() or {_ANYWHERE}
        return vlans, sorted((vlan for vlan in vlans if self._querier_state(now, vlan) != "active"),
                             key=lambda vlan: vlan if isinstance(vlan, int) else 0)

    def _querier_problem(self, now, elapsed, vlan):
        """What is wrong with the querier on this VLAN, as a sentence without its full stop."""
        state = self._querier_state(now, vlan)
        if state == "active":
            return ""
        text = {"stopped": "The querier has stopped", "nameless": "Queries arrive only from 0.0.0.0",
                "none": "No querier has been heard"}[state]
        if isinstance(vlan, int):
            text += f" on VLAN {vlan}"
        elif self._general(now):
            text += " on the untagged VLAN"
        return text + (" yet" if state == "none" and elapsed < QUERY_WAIT else "")

    def _querier_note(self, now, elapsed, vlan):
        """Add any querier problem to a clock fault, so that neither hides the other."""
        gaps = self._querier_gaps(now)[1] if elapsed >= QUERY_WAIT else []
        if vlan in gaps:
            return f" {self._querier_problem(now, elapsed, vlan)}, which can cause this."
        return f" {self._querier_problem(now, elapsed, gaps[0])}." if gaps else ""

    def _joiners(self, now):
        """The VLAN and address of each device whose join has reached this port lately."""
        return sorted(((vlan, source) for (vlan, _), (source, last) in self._joins.items()
                       if now - last <= QUERIER_TIMEOUT), key=lambda item: (item[0] or 0, _by_address(item[1])))

    def _named(self, vlan, address):
        """The device's name, or its address if the name is not known."""
        return next((device.name for device in self._devices.values()
                     if device.vlan == vlan and self._address(device) == address), address)

    def _device_name(self, vlan, address):
        name = self._named(vlan, address)
        return f"{name} on VLAN {vlan}" if vlan else name

    def _heard(self, now):
        """Map each hardware or IP address on the clock to its role per PTP version."""
        roles = {}
        for (vlan, version, _), domain in self._domains.items():
            for source, (sender, last) in domain.followers.items():
                if now - last <= FOLLOW_TIMEOUT:
                    for key in filter(None, (hardware(sender), source)):
                        roles.setdefault((vlan, key), {}).setdefault(version, "Follower")
            for leader in domain.active(now):
                for source, (sender, last) in leader.sources.items():
                    if now - last <= leader.hold:
                        role = "Leader" if sender == leader.clock else "Boundary clock"
                        for key in filter(None, (hardware(sender), source)):
                            roles.setdefault((vlan, key), {})[version] = role
        return roles

    def _device_rows(self, now):
        roles, rows, heard = self._heard(now), [], []
        both = len({version for item in roles.values() for version in item}) > 1
        rivals = {(key[0], self._leader_name(key[0], item.clock))
                  for key, domain in self._domains.items() for item in domain.rivals(now)}
        for key, device in sorted(self._devices.items(), key=lambda item: item[1].name.casefold()):
            address = self._address(device)
            found = {**roles.get((device.vlan, address), {}), **roles.get((device.vlan, device.clock), {})}
            level = ""
            if not found:
                waiting = now - max(device.first, self.started) < FOLLOW_WAIT
                text, level = ("Waiting", "") if waiting else ("Not heard", "warn")
            else:
                heard.append(found)
                names = set(found.values())
                if not both:
                    text = names.pop()
                elif len(found) == 1:
                    version, role = next(iter(found.items()))
                    text = f"{role}, v{version}"
                elif len(names) == 1:
                    text = f"{names.pop()}, v1 and v2"
                else:
                    text = f"{found[1]} v1, {found[2].lower()} v2"
                if "Leader" in found.values():
                    level = "bad" if (device.vlan, device.name) in rivals else "good"
            model = device.model if not device.maker or device.maker.casefold() in device.model.casefold() \
                else f"{device.maker} {device.model}".strip()
            rows.append(Row(f"{key[0]}/{key[1]}", (device.name, address, model or "Unknown", text), level))
        return tuple(rows), heard

    def _clock_rows(self, now):
        rows = []
        for key, domain in sorted(self._domains.items(), key=lambda item: (item[0][0] or 0, item[0][1:])):
            rivals = domain.rivals(now)
            followers = sum(now - last <= FOLLOW_TIMEOUT for _, last in domain.followers.values())
            for leader in sorted(domain.leaders.values(), key=lambda item: (item.quiet, item.since)):
                address = self._leader_address(leader)
                relays = [source for source, (sender, _) in leader.sources.items() if sender != leader.clock]
                if not address and relays:
                    address = f"via {relays[-1]}"
                if leader.quiet:
                    status, level = f"Last heard {span(now - leader.last)} ago", "dim"
                elif leader in rivals:
                    status, level = f"Conflict, active for {span(now - leader.since)}", "bad"
                else:
                    status, level = f"Active for {span(now - leader.since)}", "good"
                beat = max((domain.beats[source, sender] for source, (sender, _) in leader.sources.items()
                            if (source, sender) in domain.beats), key=lambda item: item.last, default=None)
                heard, missed, _ = beat.lately(now - self.started) if beat else (0, 0, 0)
                if beat and level == "good" and self._judge(key, beat, now).level in ("warn", "bad"):
                    level = "warn"
                rows.append(Row("/".join(map(str, (*key, leader.clock))), (
                    self._clock_name(key), self._leader_name(key[0], leader.clock), address,
                    leader.rank, "" if leader.quiet else str(followers), status,
                    _identity(leader.clock),
                    f"{missed:,} of {heard + missed:,}" if heard >= 20 else "",
                    beat.marks.summary if beat else ""), level))
        return tuple(rows)

    def _querier_rows(self, now):
        rows, rivals = [], self._rival_queriers(now)
        general = {(item.vlan, item.address) for item in self._queriers.values() if item.kind == "general"}
        for key, item in self._queriers.items():
            if item.kind == "check" and (item.vlan, item.address) in general:
                continue
            kind = {"general": "Querier", "proxy": "Switch with no address",
                    "check": "Group check only"}[item.kind]
            live = now - item.last <= item.hold
            level = ("dim" if not live else "" if item.kind == "check" else
                     "warn" if item.kind == "proxy" or item in rivals else "good")
            rows.append(Row("/".join(map(str, key)), (
                item.address, kind, f"IGMPv{item.version}", self._interval(item) or "Not measured yet",
                f"{span(now - item.last)} ago", item.mac, str(item.vlan or "Untagged")), level))
        return tuple(sorted(rows, key=lambda row: (row.values[1] != "Querier", row.values[0])))

    @staticmethod
    def _interval(item):
        if item.kind == "check":
            return "On request"
        if item.gap is None:
            return f"States {item.stated} s" if item.stated else ""
        differs = item.stated and abs(item.stated - item.gap) > 5
        return f"Every {item.gap:.0f} s" + (f", states {item.stated} s" if differs else "")

    # ── Plain-English results ─────────────────────────────────────────────────

    def _querier_card(self, now, elapsed):
        rivals, general = self._rival_queriers(now), self._general(now)
        vlans, gaps = self._querier_gaps(now)
        if rivals and not (gaps and elapsed >= QUERY_WAIT):
            return Card(_plural(len(rivals), "querier"), ", ".join(item.address for item in rivals[:3]), "warn")
        if not gaps:
            item = max((item for item in general if vlans & {item.vlan, _ANYWHERE}), key=lambda entry: entry.last)
            interval = self._interval(item)
            interval = interval[0].lower() + interval[1:] if interval else "interval not measured yet"
            return Card(item.address, f"IGMPv{item.version}, {interval}", "good")
        vlan, state = gaps[0], self._querier_state(now, gaps[0])
        if state == "stopped":
            item = max((item for item in self._queriers.values() if item.kind == "general"
                        and vlan in (item.vlan, _ANYWHERE)), key=lambda entry: entry.last)
            return Card("Stopped", f"{item.address}, last heard {span(now - item.last)} ago", "warn")
        if state == "nameless":
            return Card("No address", "Queries only from 0.0.0.0", "warn")
        if elapsed < QUERY_WAIT:
            return Card("Listening", f"{span(elapsed)} of {span(QUERY_WAIT)}")
        if general:
            return Card(f"None on VLAN {vlan}" if vlan else "None on this VLAN",
                        f"{general[0].address} is {_place(general[0].vlan)}", "warn")
        return Card("None heard", f"Listened for {span(elapsed)}", "warn")

    def _leader_card(self, now, elapsed):
        live = [(key, domain, domain.active(now)) for key, domain in self._domains.items()]
        for key, domain, active in live:
            rivals = domain.rivals(now)
            if rivals:
                shared = min(item.last for item in rivals) - max(item.since for item in rivals)
                return Card(_plural(len(rivals), "leader"),
                            f"{self._clock_name(key)}, together for {span(shared)}", "bad")
        live = sorted((item for item in live if item[2]), key=lambda item: item[0][1:])
        if not live:
            last = max((item.last for domain in self._domains.values()
                        for item in domain.leaders.values()), default=None)
            if last is not None:
                return Card("Stopped", f"Last heard {span(now - last)} ago", "warn")
            waiting = elapsed < CLOCK_WAIT
            return Card("Listening" if waiting else "None heard",
                        "" if waiting else f"Listened for {span(elapsed)}")
        if any(len(active) > 1 for _, _, active in live):
            return Card("Changing", "More than one leader heard in the last few seconds")
        names = [(key, self._leader_name(key[0], active[0].clock), active[0]) for key, _, active in live]
        key, name, leader = names[0]
        if len(names) == 1:
            address = self._leader_address(leader)
            return Card(name, ", ".join(filter(None, (
                self._clock_name(key), address if address != name else ""))), "good")
        if len({entry[1] for entry in names}) == 1:
            return Card(name, "Leads " + " and ".join(self._clock_name(entry[0]) for entry in names[:3]), "good")
        others = ". ".join(f"{self._clock_name(entry[0])}: {entry[1]}" for entry in names[1:3])
        return Card(name, f"{self._clock_name(key)}. {others}", "good")

    def _device_card(self, elapsed, heard):
        total = len(self._devices)
        if not total:
            return Card("Searching" if elapsed < 10 else "None found",
                        "" if elapsed < 10 else "No Dante names answered over mDNS")
        note = ("None heard on the clock yet" if not heard else
                f"All {total} heard on the clock" if len(heard) == total > 1 else
                f"{len(heard)} heard on the clock")
        return Card(f"{total} found", note)

    def _nudge_card(self, now):
        if self._nudge is None:
            return Card("")
        _, sent, source = self._nudge
        if source == ANY:
            return Card("A switch answered without an address",
                        "Queries are being sent, but not every device accepts them from 0.0.0.0.", "warn")
        if source:
            return Card(f"{source} answered",
                        "That is the querier, or a snooping switch answering for it.", "good")
        if now - sent < NUDGE_WAIT:
            return Card("Waiting for an answer", "")
        return Card("No answer", "This does not rule out a querier. Many switches keep the reply to themselves.")

    def _filter_card(self, now, elapsed):
        heard = self._joiners(now)
        if heard:
            names = [self._device_name(*item) for item in heard[:2]]
            if len(heard) > 2:
                names.append(f"{len(heard) - 2} more")
            listed = " and ".join(filter(None, (", ".join(names[:-1]), names[-1])))
            return Card(f"Joins heard from {_plural(len(heard), 'device')}",
                        f"{listed}. IGMP snooping normally hides these, so multicast is probably not "
                        "filtered between there and here.")
        if self._joins:
            (vlan, _), (source, last) = next(reversed(self._joins.items()))
            why = ("A querier is still asking, so filtering may have started or that device may have stopped."
                   if self._querier_state(now, vlan) == "active" else
                   "Devices repeat joins only when a querier asks, so this does not prove that filtering has started.")
            return Card("No joins heard lately",
                        f"The last was from {self._device_name(vlan, source)}, {span(now - last)} ago. {why}")
        if elapsed < QUERY_WAIT:
            return Card("Listening", "Other devices repeat their joins after each query.")
        return Card("No IGMPv2 joins heard", "This is normal with IGMP snooping on, but it does not prove "
                                             "that multicast is being filtered.")

    def _verdict(self, now, elapsed, rows):
        live, stopped, replaced = self._clocks(now)
        rivals, gaps = self._rival_queriers(now), self._querier_gaps(now)[1]

        conflict, key = max(((len(domain.rivals(now)), key) for key, domain in self._domains.items()),
                            key=lambda item: item[0], default=(0, None))
        if conflict:
            text = f"{_WORDS.get(conflict, str(conflict))} leaders are active in one clock domain"
            problem = self._querier_problem(now, elapsed, key[0])
            if any(item.vlan == key[0] for item in rivals):
                text += (". More than one querier is active too. Check the querier settings first, "
                         "then IGMP snooping on each switch.")
            elif problem:
                text += f" and {problem[0].lower()}{problem[1:]}. Check IGMP snooping and the querier on this VLAN."
            else:
                text += (", although a querier is present. Check IGMP snooping on each switch "
                         "and the links between them.")
            return Card("Likely multicast fault", text, "bad")

        if stopped:
            key = stopped[0][0]
            return Card("Clock traffic has stopped",
                        f"The {self._clock_name(key)} leader went quiet and nothing has replaced it. "
                        "Either it is off the network or its multicast no longer reaches this port."
                        + self._querier_note(now, elapsed, key[0]), "warn")

        for key, domain in self._domains.items():
            if sum(now - start < CHANGE_WINDOW for start in domain.starts) >= 4:
                return Card("The clock leader keeps changing",
                            "Several changes in five minutes suggest that clock traffic is being lost. "
                            "Check IGMP snooping, then the links between switches."
                            + self._querier_note(now, elapsed, key[0]), "warn")

        no_clock = self._no_clock(now, elapsed, rows) if rows and elapsed >= CLOCK_WAIT else None
        if no_clock:
            return no_clock

        key, beat, _ = self._delivery(now)
        heard, missed, _ = beat.lately(elapsed) if beat else (0, 0, 0)
        if missed >= 5 and missed * 100 >= heard + missed:
            return Card("Clock messages are being lost",
                        f"{missed:,} of the last {heard + missed:,} {self._clock_name(key)} messages were missing "
                        "from this capture. Check the ports along the path for errors and congestion, "
                        "then IGMP snooping." + self._querier_note(now, elapsed, key[0]), "warn")

        if gaps and elapsed >= QUERY_WAIT:
            return self._no_querier(now, gaps[0])

        if rivals:
            return Card("More than one querier",
                        f"{' and '.join(item.address for item in rivals[:3])} are both sending queries on one VLAN. "
                        "The lowest address should win and the others should go quiet.", "warn")

        # A few drops on this computer do not explain the faults above, but they do rule out an all-clear.
        if now < self._deaf_until:
            return Card("Local capture drops", "PiNT missed packets locally in the last few seconds, so clock loss "
                        "cannot be judged. Reduce laptop load if this stays.", "warn")

        if any(len(active) > 1 for _, active in live):
            return Card("Clock leader changing",
                        "More than one leader has been heard. This is normal for a few seconds. "
                        "It is a fault if both stay active.")

        if gaps:
            seen = "The clock looks steady so far. " if live else ""
            return Card("Listening", f"{seen}A querier can take up to {span(QUERY_WAIT)} to appear.")

        if not live:
            if elapsed < CLOCK_WAIT:
                return Card("Listening", "A querier is present. Waiting for clock traffic and Dante devices.")
            return Card("No Dante devices or clock heard",
                        "A querier is present, but there is no AV clock at this port. Check that it is on the AV VLAN.")

        if elapsed < CLOCK_WAIT:  # A second leader needs time to show itself.
            return Card("Listening", "A querier is present and the clock looks steady so far. "
                                     f"Allow {span(CLOCK_WAIT)} to rule out a second leader.")
        clocked = {key[0] for key, _ in live if key[1] == 1}
        others = [device.vlan for device in self._devices.values() if device.vlan not in clocked]
        if others:
            where = f" on VLAN {others[0]}" if others[0] and len(set(others)) == 1 else ""
            return Card("Dante clock not confirmed",
                        f"{_plural(len(others), 'Dante device')} answered{where}, but no PTPv1 clock was heard with "
                        f"{'it' if len(others) == 1 else 'them'}. This can be normal on a trunk port, with Dante Domain "
                        "Manager, or if a gateway is relaying the names. To be sure, use an access port on the same "
                        "VLAN and an address in the same subnet.")
        return Card("No fault found at this port", self._healthy(now, live, replaced, rows), "good")

    def _no_clock(self, now, elapsed, rows):
        """Dante devices answered. Return a result if the PTPv1 clock they share has not been heard with them."""
        led, near = [key for key, domain in self._domains.items() if domain.leaders], self._near()
        versions = {version for vlan, version, _ in led if vlan in near}
        if 1 in versions or led and not near:
            return None
        if self.joined is False and not versions:
            return Card("The clock could not be checked",
                        "PiNT could not ask the switch for clock traffic on this adapter, so a switch with "
                        "IGMP snooping would hide it.", "warn")
        found = _plural(len(rows), "Dante device")
        problem = self._querier_problem(now, elapsed, None if None in near else min(near, default=_ANYWHERE))
        problem = f" {problem}." if problem else ""
        if not near:
            return Card("No clock heard",
                        f"{found} answered from another subnet. A gateway may be relaying the names, in which case "
                        f"no clock is expected at this port. To be sure, use an address in the same subnet.{problem}")
        if versions:
            return Card("No PTPv1 clock heard",
                        f"{found} answered, but the only clock on the same VLAN is PTPv2. Dante uses PTPv1, unless "
                        f"Dante Domain Manager has turned it off.{problem} Check IGMP snooping and the links "
                        "between switches, then the sync status in Dante Controller.", "warn")
        clock = "the only clock heard is on another VLAN" if led else "no clock traffic has reached this port"
        return Card("No clock heard", f"{found} answered, but {clock}.{problem} "
                                      "Check IGMP snooping and the querier on this VLAN.", "warn")

    def _no_querier(self, now, vlan):
        state, others = self._querier_state(now, vlan), self._general(now)
        if state == "stopped":
            return Card("The querier has stopped",
                        "Queries were heard earlier and then went quiet. With IGMP snooping on, multicast "
                        "can stop within a few minutes.", "warn")
        if state == "nameless":
            return Card("The querier has no address",
                        "Queries arrive only from 0.0.0.0, which some switches and devices ignore. "
                        "Give the querier an IP address on this VLAN.", "warn")
        if vlan == _ANYWHERE:
            return Card("No querier, clock or Dante devices heard",
                        "Check that this port is on the AV VLAN.", "warn")
        if any(place == vlan for place, _ in self._joiners(now)):
            return Card("No querier heard",
                        "This may be normal here, because other devices' joins reach this port and IGMP snooping "
                        "would normally hide them. Any switch with snooping on still needs a querier.", "warn")
        if others:
            where = _place(others[0].vlan) if len({item.vlan for item in others}) == 1 else "on other VLANs"
            led = any(key[0] == vlan and domain.leaders for key, domain in self._domains.items())
            return Card("No querier heard",
                        f"{'The clock traffic is' if led else 'Dante devices are'} {_place(vlan)}, but queries were "
                        f"only heard {where}. "
                        "With IGMP snooping on, each VLAN needs its own querier or multicast can stop after a "
                        "few minutes.", "warn")
        return Card("No querier heard",
                    "With IGMP snooping on, this VLAN needs a querier or multicast can stop after a few minutes. "
                    "If snooping is off on every switch, this is normal.", "warn")

    def _healthy(self, now, live, replaced, rows):
        versions = sorted(key[1] for key, _ in live)
        if len({key[0] for key, _ in live}) > 1:
            text = "One querier on each VLAN, and one leader in each clock domain."
        elif versions == [1, 2]:
            text = "One querier, one PTPv1 leader and one PTPv2 leader. Having both is normal with AES67 on."
        elif len(live) == 1:
            text = "One querier and one leader."
        else:
            text = "One querier, and one leader in each clock domain."
        if replaced:
            key, quiet = min(replaced, key=lambda item: item[1])
            text += f" The {self._clock_name(key)} clock stopped {span(quiet)} ago."
        if self._delivery(now)[2].value == _UNMARKED:
            text += " The clock arrives unmarked, which is normal for some software clocks."
        silent = sum(row.values[3] == "Not heard" for row in rows)
        if silent:
            text += (f" {_plural(silent, 'device')} {'was' if silent == 1 else 'were'} not heard on the clock. "
                     f"Check {'its' if silent == 1 else 'their'} sync status in Dante Controller, because "
                     "unicast delay requests cannot be seen from here.")
        return text + " Check a port on another switch to rule out a split network."


def _inside(address, network):
    try:
        return IPv4Address(address) in network
    except ValueError:
        return False


def report(view, adapter, when, streams=()):
    """A plain summary to paste into a ticket. There is no view if only a stream was checked."""
    title, end = "PiNT Tap: AV over IP check", "This shows what one switch port could hear, not the whole network."
    if view is None:
        return "\n".join([title, f"{when}. {adapter}.", *streams, "", end])
    lines = [title, f"{when}. {adapter}. Listened for {span(view.elapsed)}.", "",
             f"Result: {view.verdict.value}", view.verdict.note, "", "IGMP querier"]
    lines += [f"  {row.values[0]}, {row.values[1]}, {row.values[2]}, {row.values[3]}, "
              f"heard {row.values[4]}, {row.values[5]}" for row in view.querier_rows] or [
                  f"  {view.querier.value}. {view.querier.note}".rstrip(". ")]
    if view.nudge.value:
        lines.append(f"  Nudge: {view.nudge.value}")
    lines.append(f"  Multicast filtering: {view.filtering.value}. {view.filtering.note}")
    lines += ["", "Clock leaders"]
    lines += [f"  {row.values[0]}: " + ", ".join(filter(None, (
        *row.values[1:4], _plural(int(row.values[4]), "follower") if row.values[4] else "", *row.values[5:7],
        f"{row.values[7]} messages missed" if row.values[7] else "",
        f"priority mark {row.values[8]}" if row.values[8] else "")))
        for row in view.clock_rows] or [f"  {view.leader.value}"]
    if view.priorities:
        lines += ["", "PTP Sync DSCP, seconds from listening", *tap_qos.lines(view.priorities, limit=8, runs=6),
                  tap_qos.LIMIT]
    if view.delivery.level != "dim":
        lines.append(f"  Clock delivery: {view.delivery.value}. {view.delivery.note}")
    lines += ["", f"Dante devices: {len(view.device_rows)}"]
    lines += ["  " + ", ".join(row.values) for row in view.device_rows]
    if len(view.changes) > 1:
        lines += ["", "Leader changes, newest first", *(f"  {line}" for line in view.changes[:20])]
    return "\n".join([*lines, *streams, "", end])
