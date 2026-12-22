"""What PiNT Tap has heard and what that fairly shows. No capture, traffic or Tk here.

One switch port sees only part of a network, so these rules keep the claims honest.

- Leaders conflict only within one PTP version, domain and VLAN, and only when
  they overlap for longer than an election. AES67 adds a separate PTPv2 leader.
- Nothing is called missing until the time it normally takes to appear has passed.
- A device that sends no clock traffic is "Not heard". It may still be synced.
- Another device's join suggests that multicast is not being filtered on its way
  here. Hearing no joins proves nothing.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from ipaddress import IPv4Address
import re
from time import strftime

from network.tap_packets import ANY, DANTE_TYPES, Follow, Join, Lead, Query, Reply, hardware

QUERY_WAIT = 130       # Queriers default to one general query every 125 s.
QUERIER_TIMEOUT = 260  # The default IGMP membership time, 2 x 125 + 10.
CLOCK_WAIT = 30
FOLLOW_WAIT = 60       # Followers can leave up to a minute between requests.
FOLLOW_TIMEOUT = 150
HOLD = 10
NUDGE_WAIT = 8
_WORDS = {2: "Two", 3: "Three", 4: "Four", 5: "Five"}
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


@dataclass(frozen=True)
class View:
    elapsed: float
    verdict: Card
    querier: Card
    leader: Card
    devices: Card
    nudge: Card
    filtering: Card
    joined: bool | None = None
    device_rows: tuple[Row, ...] = ()
    clock_rows: tuple[Row, ...] = ()
    querier_rows: tuple[Row, ...] = ()
    changes: tuple[str, ...] = ()


class _Recent(OrderedDict):
    """Forget the entry heard longest ago, so a flood cannot use up memory."""

    def __init__(self, limit):
        super().__init__()
        self.limit = limit

    def touch(self, key, make):
        if key in self:
            self.move_to_end(key)
        else:
            self[key] = make()
            if len(self) > self.limit:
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


class _Domain:
    def __init__(self):
        self.leaders = _Recent(16)
        self.followers = _Recent(2048)
        self.starts = deque(maxlen=8)

    def active(self, now):
        return [item for item in self.leaders.values() if now - item.last <= item.hold]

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


def clean(text, limit=64):
    """Names come from the network. Keep them to one short, printable line."""
    text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())[:limit]


def _plural(count, noun):
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _identity(clock):
    return ":".join(clock[i:i + 2] for i in range(0, len(clock), 2))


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
    def __init__(self, started, network=None, mac="", wall=lambda: strftime("%H:%M:%S")):
        self.started = started
        self.joined = None  # Set by the listener once it has asked for the PTP groups.
        self._network, self._mac, self._wall = network, _identity(mac), wall
        self._queriers = _Recent(64)
        self._joins = _Recent(1024)
        self._domains = _Recent(32)
        self._devices = _Recent(1024)
        self._hosts = _Recent(2048)
        self._changes = deque(maxlen=50)
        self._nudge = None

    # ── Recording ─────────────────────────────────────────────────────────────

    def add(self, event, now):
        if isinstance(event, Query):
            self._query(event, now)
        elif isinstance(event, Join):
            self._join(event, now)
        elif isinstance(event, Lead):
            self._lead(event, now)
        elif isinstance(event, Follow):
            domain = self._domains.touch((event.vlan, event.version, event.domain), _Domain)
            domain.followers.touch(event.source, list)[:] = event.sender, now
        elif isinstance(event, Reply):
            self._reply(event, now)

    def nudged(self, group, now):
        """Record a nudge whose leave goes out at this time."""
        self._nudge = [group, now, None]

    @property
    def nudge_answered(self):
        return self._nudge is not None and self._nudge[2] is not None

    def _query(self, event, now):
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
        leader = domain.leaders.touch(event.clock, lambda: _Leader(event.clock, event.version, now, now))
        self._expire(key, leader, now)
        if leader.quiet:
            leader.quiet, leader.since = False, now
            what = "started leading" if domain.starts else "was leading when first heard"
            domain.starts.append(now)
            self._changes.append((self._wall(), key, leader.clock, what))
        leader.last, leader.rank, leader.interval = now, event.rank, event.interval
        leader.sources.touch(event.source, list)[:] = event.sender, now

    def _expire(self, key, leader, now):
        if not leader.quiet and now - leader.last > leader.hold:
            leader.quiet = True
            self._changes.append((self._wall(), key, leader.clock, "went quiet"))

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
        return View(
            elapsed, self._verdict(now, elapsed, rows), self._querier_card(now, elapsed),
            self._leader_card(now, elapsed), self._device_card(elapsed, heard),
            self._nudge_card(now), self._filter_card(now, elapsed), self.joined,
            rows, self._clock_rows(now), self._querier_rows(now),
            tuple(f"{when}  {self._clock_name(key)}: {self._leader_name(key[0], clock)} {what}"
                  for when, key, clock, what in reversed(self._changes)))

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

    def _joiners(self, now):
        """The VLAN and address of each device whose join has reached this port lately."""
        return sorted(((vlan, source) for (vlan, _), (source, last) in self._joins.items()
                       if now - last <= QUERIER_TIMEOUT), key=lambda item: (item[0] or 0, _by_address(item[1])))

    def _device_name(self, vlan, address):
        name = next((device.name for device in self._devices.values()
                     if device.vlan == vlan and self._address(device) == address), address)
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
                rows.append(Row("/".join(map(str, (*key, leader.clock))), (
                    self._clock_name(key), self._leader_name(key[0], leader.clock), address,
                    leader.rank, "" if leader.quiet else str(followers), status,
                    _identity(leader.clock)), level))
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
        if rivals:
            return Card(_plural(len(rivals), "querier"), ", ".join(item.address for item in rivals[:3]), "warn")
        if general:
            item = max(general, key=lambda entry: entry.last)
            interval = self._interval(item)
            interval = interval[0].lower() + interval[1:] if interval else "interval not measured yet"
            return Card(item.address, f"IGMPv{item.version}, {interval}", "good")
        past = [item for item in self._queriers.values() if item.kind == "general"]
        if past:
            item = max(past, key=lambda entry: entry.last)
            return Card("Stopped", f"{item.address}, last heard {span(now - item.last)} ago", "warn")
        if any(item.kind == "proxy" and now - item.last <= item.hold for item in self._queriers.values()):
            return Card("No address", "Queries only from 0.0.0.0", "warn")
        if elapsed < QUERY_WAIT:
            return Card("Listening", f"{span(elapsed)} of {span(QUERY_WAIT)}")
        return Card("None heard", f"Listened for {span(elapsed)}", "warn")

    def _leader_card(self, now, elapsed):
        live = [(key, domain, domain.active(now)) for key, domain in self._domains.items()]
        for key, domain, active in live:
            rivals = domain.rivals(now)
            if rivals:
                shared = min(item.last for item in rivals) - max(item.since for item in rivals)
                together = "both active for" if len(rivals) == 2 else "all active for"
                return Card(_plural(len(rivals), "leader"),
                            f"{self._clock_name(key)}, {together} {span(shared)}", "bad")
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
                   if self._general(now) else
                   "Devices repeat joins only when a querier asks, so this does not prove that filtering has started.")
            return Card("No joins heard lately",
                        f"The last was from {self._device_name(vlan, source)}, {span(now - last)} ago. {why}")
        if elapsed < QUERY_WAIT:
            return Card("Listening", "Other devices repeat their joins after each query.")
        return Card("No IGMPv2 joins heard", "This is normal with IGMP snooping on, but it does not prove "
                                             "that multicast is being filtered.")

    def _verdict(self, now, elapsed, rows):
        general, rivals = self._general(now), self._rival_queriers(now)
        domains = list(self._domains.values())
        conflict = max((len(domain.rivals(now)) for domain in domains), default=0)
        live = [(key, domain.active(now)) for key, domain in self._domains.items() if domain.active(now)]
        led = any(domain.leaders for domain in domains)

        if conflict:
            count = _WORDS.get(conflict, str(conflict))
            text = f"{count} leaders are active in one clock domain"
            if rivals:
                text += (". More than one querier is active too. Check the querier settings first, "
                         "then IGMP snooping on each switch.")
            elif general:
                text += (", although a querier is present. Check IGMP snooping on each switch "
                         "and the links between them.")
            else:
                text += (" and no querier has been heard" + ("" if elapsed >= QUERY_WAIT else " yet")
                         + ". Check IGMP snooping and the querier on this VLAN.")
            return Card("Likely multicast fault", text, "bad")

        stopped = [key for key, domain in self._domains.items() if domain.leaders and not domain.active(now)]
        if stopped:
            return Card("Clock traffic has stopped",
                        f"The {self._clock_name(stopped[0])} leader went quiet and nothing has replaced it. "
                        "Either it is off the network or its multicast no longer reaches this port.", "warn")

        if any(sum(now - start < 300 for start in domain.starts) >= 4 for domain in domains):
            return Card("The clock leader keeps changing",
                        "Several changes in five minutes suggest that clock traffic is being lost. "
                        "Check IGMP snooping, then the links between switches.", "warn")

        if rows and not led and elapsed >= CLOCK_WAIT:
            return self._no_clock(rows, general, elapsed)

        if rivals:
            return Card("More than one querier",
                        f"{' and '.join(item.address for item in rivals[:3])} are both sending queries on one VLAN. "
                        "The lowest address should win and the others should go quiet.", "warn")

        if any(len(active) > 1 for _, active in live):
            return Card("Clock leader changing",
                        "More than one leader has been heard. This is normal for a few seconds. "
                        "It is a fault if both stay active.")

        if not general and (elapsed >= QUERY_WAIT or any(
                item.kind == "general" for item in self._queriers.values())):
            return self._no_querier(now, elapsed, bool(live), bool(rows))

        if not general:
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
        return Card("No fault found at this port", self._healthy(live, rows), "good")

    def _no_clock(self, rows, general, elapsed):
        if self.joined is False:
            return Card("The clock could not be checked",
                        "PiNT could not ask the switch for clock traffic on this adapter, so a switch with "
                        "IGMP snooping would hide it.", "warn")
        found = _plural(len(rows), "Dante device")
        if self._network and not any(_inside(row.values[1], self._network) for row in rows):
            return Card("No clock heard",
                        f"{found} answered from another subnet. A gateway may be relaying the names, "
                        "in which case no clock is expected at this port.")
        missing = "" if general else " No querier has been heard" + (
            "." if elapsed >= QUERY_WAIT else " yet.")
        return Card("No clock heard",
                    f"{found} answered, but no clock traffic has reached this port.{missing} "
                    "Check IGMP snooping and the querier on this VLAN.", "warn")

    def _no_querier(self, now, elapsed, live, devices):
        if any(item.kind == "general" for item in self._queriers.values()):
            return Card("The querier has stopped",
                        "Queries were heard earlier and then went quiet. With IGMP snooping on, multicast "
                        "can stop within a few minutes.", "warn")
        if any(item.kind == "proxy" and now - item.last <= item.hold for item in self._queriers.values()):
            return Card("The querier has no address",
                        "Queries arrive only from 0.0.0.0, which some switches and devices ignore. "
                        "Give the querier an IP address on this VLAN.", "warn")
        if not live and not devices:
            return Card("No querier, clock or Dante devices heard",
                        "Check that this port is on the AV VLAN.", "warn")
        if self._joiners(now):
            return Card("No querier heard",
                        "This may be normal here, because other devices' joins reach this port and IGMP snooping "
                        "would normally hide them. Any switch with snooping on still needs a querier.", "warn")
        return Card("No querier heard",
                    "With IGMP snooping on, this VLAN needs a querier or multicast can stop after a few minutes. "
                    "If snooping is off on every switch, this is normal.", "warn")

    @staticmethod
    def _healthy(live, rows):
        versions = sorted(key[1] for key, _ in live)
        if versions == [1, 2]:
            text = "One querier, one PTPv1 leader and one PTPv2 leader. Having both is normal with AES67 on."
        elif len(live) == 1:
            text = "One querier and one leader."
        else:
            text = "One querier, and one leader in each clock domain."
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


def report(view, adapter, when):
    """A plain summary to paste into a ticket."""
    lines = ["PiNT Tap: AV over IP check", f"{when}. {adapter}. Listened for {span(view.elapsed)}.", "",
             f"Result: {view.verdict.value}", view.verdict.note, "", "IGMP querier"]
    lines += [f"  {row.values[0]}, {row.values[1]}, {row.values[2]}, {row.values[3]}, "
              f"heard {row.values[4]}, {row.values[5]}" for row in view.querier_rows] or [
                  f"  {view.querier.value}. {view.querier.note}".rstrip(". ")]
    if view.nudge.value:
        lines.append(f"  Nudge: {view.nudge.value}")
    lines.append(f"  Multicast filtering: {view.filtering.value}. {view.filtering.note}")
    lines += ["", "Clock leaders"]
    lines += [f"  {row.values[0]}: " + ", ".join(filter(None, (
        *row.values[1:4], _plural(int(row.values[4]), "follower") if row.values[4] else "", *row.values[5:])))
        for row in view.clock_rows] or [f"  {view.leader.value}"]
    lines += ["", f"Dante devices: {len(view.device_rows)}"]
    lines += ["  " + ", ".join(row.values) for row in view.device_rows]
    if len(view.changes) > 1:
        lines += ["", "Leader changes, newest first", *(f"  {line}" for line in view.changes[:20])]
    return "\n".join([*lines, "", "This shows what one switch port could hear, not the whole network."])
