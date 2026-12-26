"""Count and judge the multicast streams at one switch port. No capture, traffic or Tk here.

- A computer that cannot keep up drops packets itself. That is never blamed on the network.
- Lost packets can only be counted where a stream numbers them, as RTP and MPEG-TS do.
- A stream that nobody asked for may still be wanted by a program on this computer.
"""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import NamedTuple

from network.tap_packets import PTP_GROUPS, SAP_GROUPS, stream
from network.tap_sdp import is_multicast
from network import tap_qos
from network.tap_state import Card, Row, span

LOCAL = IPv4Network("224.0.0.0/24")
_SOURCE_SPECIFIC = IPv4Network("232.0.0.0/8")
_DANTE_AUDIO = IPv4Network("239.255.0.0/16")  # Dante multicast audio is always on port 4321.
_HOUSEKEEPING = {*PTP_GROUPS, *SAP_GROUPS, "239.255.255.250"}  # The last is SSDP, which PCs and TVs send.
_BUSY = 10_000_000  # Bits a second. Less than this is unlikely to trouble anything.
_SHOWN = 200


class Flow(NamedTuple):
    vlan: int | None
    source: str
    group: str
    port: int
    bits: float  # A second


@dataclass(frozen=True)
class Finding:
    """How a check is going, or what it found."""
    card: Card
    facts: tuple[tuple[str, str, str], ...] = ()  # A name, its value and a few more words.
    share: float | None = None  # From 0 to 1 while it runs.
    flows: tuple[Flow, ...] | None = None
    priorities: tuple[tap_qos.Priority, ...] = ()


def refuse(address):
    """Say why PiNT will not check an address, or return nothing."""
    if not is_multicast(address):
        return "Enter a multicast address, from 224.0.1.0 to 239.255.255.255."
    if IPv4Address(address) in LOCAL:
        return "Switches send 224.0.0.x to every port, so there is nothing to check."
    if address in PTP_GROUPS + SAP_GROUPS:
        return "PiNT uses this address itself. Press Start listening to see what arrives there."
    if IPv4Address(address) in _SOURCE_SPECIFIC:
        return "Addresses from 232.0.0.0 need a source-specific join, which PiNT does not send."
    return ""


def speed(bits):
    for size, unit in ((1e9, "Gbps"), (1e6, "Mbps")):
        if bits >= size * 0.9995:
            return f"{bits / size:.3g} {unit}" if bits < size * 99.95 else f"{bits / size:.0f} {unit}"
    return f"{bits / 1e3:.0f} kbps" if bits >= 1000 else "Under 1 kbps"


def brief(seconds):
    if seconds >= 0.9995:
        return f"{seconds:.1f} s"
    return f"{seconds * 1000:.1f} ms" if seconds < 0.00995 else f"{seconds * 1000:.0f} ms"


def _share(part, whole):
    return f"{100 * part / whole:.2g}%" if part < whole else "100%"


# ── Every stream at this port ─────────────────────────────────────────────────

class Flows:
    """Count what each stream brings."""

    def __init__(self):
        self._octets, self._ports = {}, {}
        self.partial = False

    def add(self, frame, size, _when=None):
        found = stream(frame)
        if found is None:
            return
        key = found[0]
        if not key[3]:  # A later fragment does not repeat its port.
            key = self._ports.get(key[:3])
            if not key:
                self.partial = True
                return
        if key in self._octets:
            self._octets[key] += size
        elif len(self._octets) < 4096:
            self._octets[key] = size
            self._ports[key[:3]] = key
        else:
            self.partial = True

    def found(self, seconds):
        """The streams, busiest first, without the housekeeping that every network carries."""
        rows = []
        for (vlan, source, group, port), octets in self._octets.items():
            source, group = IPv4Address(source), IPv4Address(group)
            if group.is_multicast and group not in LOCAL and str(group) not in _HOUSEKEEPING:
                rows.append(Flow(vlan, str(source), str(group), port, octets * 8 / seconds))
        return tuple(sorted(rows, key=lambda flow: -flow.bits))


def survey(flows, seconds, missed, link):
    """Sum up a scan of the port. link is the adapter's speed in Mbps, or nothing if unknown."""
    total, groups = sum(flow.bits for flow in flows), {(flow.vlan, flow.group) for flow in flows}
    facts = (("Streams", str(len(groups)), "at this port"),
             ("Multicast", speed(total) if flows else "None", "in total"),
             ("Share of the link", f"{total / link / 1e4:.0f}%" if link else "Unknown",
              f"of {speed(link * 1e6)}" if link else ""),
             ("Missed by PiNT", "Unknown" if missed is None else f"{missed:,}" if missed else "None",
              "so rates are too low" if missed else "" if missed is None else "so the count is complete"))
    short = " PiNT could not count every packet, so the real rates are higher." if missed else ""
    if not flows:
        card = Card("No streams arrive at this port", f"PiNT listened for {span(seconds)}. That is normal when "
                    "nothing here has asked for one. Check a stream to ask for it." + short)
    else:
        many = "1 stream arrives" if len(groups) == 1 else f"{len(groups)} streams arrive"
        card = Card(f"{many} at this port, {speed(total)}",
                    "They may be wanted by a program on this computer. If not, the switch is probably sending "
                    "multicast to every port, so check that IGMP snooping is on." + short,
                    "warn" if total >= _BUSY else "")
    return Finding(card, facts, flows=flows[:_SHOWN])


def table(announced, flows):
    """One row for each stream that is announced or arrives. flows is None until the port is scanned."""
    arriving, rows = {}, []
    for flow in flows or ():
        arriving.setdefault((flow.vlan, flow.group, flow.port), []).append(flow)
    rates = {key: sum(flow.bits for flow in found) for key, found in arriving.items()}
    # Match explicit source filters first, even if an unfiltered announcement sorts first.
    matched = {}
    for number, (item, vlan, *_) in enumerate(announced):
        key = vlan, item.group, item.port
        if item.source_filter and key in arriving:
            here = [flow for flow in arriving[key] if item.source_filter.accepts(flow.source)]
            matched[number] = here
            remaining = [flow for flow in arriving[key] if not item.source_filter.accepts(flow.source)]
            if remaining:
                arriving[key] = remaining
            else:
                del arriving[key]
    for number, (item, vlan, ago, clock, level) in enumerate(announced):
        here = matched.get(number) if item.source_filter else arriving.pop((vlan, item.group, item.port), None)
        rows.append(Row(f"a/{vlan}/{item.group}/{item.port}/{item.name}/{number}", (
            item.name, f"{item.group}:{item.port}", item.sender, item.format,
            "" if flows is None else speed(sum(flow.bits for flow in here)) if here else "No",
            clock, f"{span(ago)} ago", str(vlan or "Untagged")), level))
    for (vlan, group, port), found in arriving.items():
        if rates[vlan, group, port] < rates.get((vlan, group, port - 1), 0) / 20:
            continue  # RTP sends a trickle of reports on the port above each stream.
        audio = port == 4321 and IPv4Address(group) in _DANTE_AUDIO
        rows.append(Row(f"s/{vlan}/{group}/{port}", (
            "Not announced", f"{group}:{port}", ", ".join(flow.source for flow in found[:3]),
            "Dante audio" if audio else "Unknown", speed(sum(flow.bits for flow in found)),
            "", "", str(vlan or "Untagged")), "warn" if len(found) > 1 else ""))
    return tuple(rows)


# ── One stream in detail ──────────────────────────────────────────────────────

class _Sender:
    """One device's packets to one port of the group."""

    _LATE = 100
    _WINDOW = (1 << _LATE) - 1

    def __init__(self, when):
        self.is_mpeg = False
        self._missing = 0
        self.packets = self.octets = self.numbered = 0
        self.lost = self.late = self.repeats = self.jumps = self.breaks = 0
        self.longest, self.last, self.marks = 0.0, when, tap_qos.Marks()
        self._session, self._highest, self._counters = None, 0, {}

    @property
    def readable(self):
        return (not self.is_mpeg and self.numbered > 0.9 * self.packets and self.repeats < 0.9 * self.numbered
                and self.jumps * 50 < self.packets)

    def rtp(self, frame, at):
        """Follow the packet numbers, as RFC 3550 describes."""
        if len(frame) < at + 12 or frame[at] >> 6 != 2:
            return
        number, session = frame[at + 2] << 8 | frame[at + 3], frame[at + 8:at + 12]
        if self._session is None:
            self._session, self._highest = session, number - 1 & 0xFFFF
        if session != self._session:
            return
        self.numbered += 1
        step = number - self._highest & 0xFFFF
        if step == 0:
            self.repeats += 1
        elif step < 3000:
            # Bit zero is the packet just before the highest number. Keep only the
            # last 100 positions, even when the sequence wraps or a large gap opens.
            if self._missing or step > 1:
                holes = (1 << min(step - 1, self._LATE)) - 1
                self._missing = (self._missing << step & self._WINDOW) | holes
            self.lost, self._highest = self.lost + step - 1, number
        elif step > 0xFFFF - self._LATE:
            bit = 1 << (0xFFFF - step)
            if self._missing & bit:
                self._missing ^= bit
                self.lost, self.late = self.lost - 1, self.late + 1
            else:
                self.repeats += 1
        else:
            self._missing = 0
            self.jumps, self._highest = self.jumps + 1, number

    def mpeg(self, frame, at):
        """Follow the counter that MPEG-TS keeps for each part of a programme."""
        for start in range(at, len(frame) - 187, 188):
            if frame[start] != 0x47:
                return
            part, control = (frame[start + 1] & 31) << 8 | frame[start + 2], frame[start + 3]
            if part == 0x1FFF or not control & 16:  # Padding, or a packet that does not count.
                continue
            before, count = self._counters.get(part), control & 15
            planned = control & 32 and frame[start + 4] and frame[start + 5] & 128
            if before is not None and not planned and count - before & 15 > 1:
                self.breaks += 1
            self._counters[part] = count


class Meter:
    """Measure one stream from the time, size and numbering of its packets."""

    def __init__(self, port=None, vlan=None):
        # A blank field accepts any VLAN. Zero selects untagged frames, including priority tags.
        self.port, self._vlan = port, vlan
        self.senders, self._latest = {}, {}
        self.vlans = set()
        self.origin = self.track = self.group = None
        self.truncated = False

    def add(self, frame, size, when):
        """Return true only for a packet of the requested stream."""
        found = stream(frame)
        if found is None:
            return
        (vlan, source, group, port), dscp, at = found
        if self.group is not None and group != self.group:
            return
        if self._vlan is not None and (vlan or 0) != self._vlan:
            return
        if not port:
            sender = self._latest.get((vlan, source, group))
            if sender:
                sender.octets += size
            return
        if self.port and port != self.port:
            self._latest.pop((vlan, source, group), None)
            return
        self.vlans.add(vlan)
        sender = self.senders.get((vlan, source, group, port))
        if sender is None:
            if len(self.senders) >= 64:
                if not self.truncated and self.track:
                    self.track.add(when, "limited", "More than 64 stream sources. Further sources omitted.")
                self.truncated = True
                return
            sender = self.senders[vlan, source, group, port] = _Sender(when)
            sender.name = f"{IPv4Address(source)} to {IPv4Address(group)}:{port} " + (
                f"on VLAN {vlan}" if vlan else "untagged")
            if self.track:
                self.track.add(when, "first", f"First packet from {sender.name}, DSCP {dscp}")
                if len(self.vlans) == 2 and self._vlan is None:
                    self.track.add(when, "limited", "Multiple VLANs. Choose a VLAN before judging loss.")
            octets = (frame[at - 4] << 8 | frame[at - 3]) - 8
            sender.is_mpeg = octets > 0 and octets % 188 == 0 and frame[at:at + 1] == b"\x47"
        self._latest[vlan, source, group] = sender
        if self.origin is None:
            self.origin = when
        old = sender.marks.current
        sender.marks.add(dscp, when - self.origin)
        if self.track and old is not None and old != dscp:
            self.track.add(when, "dscp", f"{sender.name}, DSCP {old} to {dscp}")
        gap = when - sender.last
        if self.track and gap >= 0.25:
            self.track.add(when, "gap", f"{brief(gap)} between packets from {sender.name}")
        if gap > sender.longest:
            sender.longest = gap
        sender.last, sender.packets, sender.octets = when, sender.packets + 1, sender.octets + size
        if sender.is_mpeg:
            before = sender.breaks
            sender.mpeg(frame, at)
            if self.track and sender.breaks > before:
                self.track.add(when, "mpeg", f"MPEG numbering break from {sender.name}", sender.breaks - before)
        else:
            before, jumps = sender.lost, sender.jumps
            sender.rtp(frame, at)
            if self.track:
                if sender.lost > before:
                    lost = sender.lost - before
                    self.track.add(when, "loss", f"{lost:,} missing RTP numbers from {sender.name}", lost)
                elif sender.lost < before:
                    self.track.add(when, "repair", f"Late RTP packet from {sender.name} filled a gap", 1)
                elif sender.jumps > jumps:
                    self.track.add(when, "restart", f"Sequence jump from {sender.name}. Loss uncertain.")
        if self.track:
            self.track.observed(when, sender.is_mpeg or sender.numbered > 0.9 * sender.packets)
        return True

    def priorities(self):
        return tuple(sender.marks.result(vlan, str(IPv4Address(source)), group=str(IPv4Address(group)), port=port)
                     for (vlan, source, group, port), sender in self.senders.items())

    @property
    def main(self):
        return max(self.senders.items(), key=lambda item: item[1].octets)


def judge(meter, group, seconds, *, missed=0, errors=0, already=False, delay=None, quiet=0.0):
    """Say how well a stream arrived.

    missed: packets this computer dropped, or None if it does not say. errors: receive errors at
    the adapter. already: it arrived before PiNT asked. quiet: longest silence at either end of the sample.
    """
    if len(meter.vlans) > 1:
        return Finding(Card("Choose a VLAN", f"{group} arrived on more than one VLAN. Select the stream "
                            "in the list or enter its VLAN, then check it again.", "warn"))
    (vlan, _, target, port), main = meter.main
    total, longest = main.numbered + main.lost - main.repeats, max(main.longest, quiet)
    numbered = main.readable
    lost = main.breaks if main.is_mpeg else main.lost if numbered else None
    rivals = sorted({str(IPv4Address(other)) for _, other, dest, place in meter.senders
                     if dest == target and place == port})
    facts = (
        ("Rate", speed(main.octets * 8 / seconds), f"{main.packets / seconds:,.0f} packets/s"),
        ("Lost", "Unknown", "") if lost is None or missed or main.jumps else
        ("Lost", f"{lost:,}" if lost else "None", "numbering breaks" if main.is_mpeg else f"of {total:,} packets"),
        ("Longest gap", brief(longest), "between packets"),
        ("Priority mark", "By sender", "See Priority") if len(rivals) > 1 else
        ("Priority mark", main.marks.summary, "See Priority" if main.marks.changes else "DSCP"),
        ("First packet", "Already here", "without a join") if already else
        ("First packet", "Unknown" if delay is None else brief(delay), "after asking"),
        ("Sent by", ", ".join(rivals[:3]), f"to port {port}" + (f" on VLAN {vlan}" if vlan else "")))
    before = (" It was already arriving here. Either a program on this computer uses it, or the switch "
              "sends it to every port." if already else "")
    if missed is None:
        before += " This computer does not say whether it dropped any itself."
    blame = (f" This adapter also reported {errors:,} receive errors, so try another cable first." if errors else "")

    if len(rivals) > 1:
        card = Card(f"{len(rivals)} devices send to this address",
                    f"{' and '.join(rivals[:3])} send to {group}:{port} at the same time. Receivers can mix them "
                    f"up, so give each stream its own address.{before}", "bad")
    elif missed:
        card = Card("PiNT could not keep up",
                    f"This computer dropped at least {missed:,} packets itself, so loss on the network cannot be judged. "
                    "Close other programs and try again." + before, "warn")
    elif numbered and main.repeats + main.late > main.numbered / 5:
        card = Card("Packets arrive more than once",
                    "A network loop, port mirroring or two paths to this port can cause this." + before, "warn")
    elif longest >= 1:
        card = Card("The stream was interrupted",
                    f"Nothing arrived for {brief(longest)} during the check. Check the source, then the links "
                    f"between switches.{blame}{before}", "bad")
    elif numbered and main.jumps:
        card = Card("The source started again", "Its packet numbers jumped during the check, so loss was not "
                                                f"judged. Try again.{before}", "warn")
    elif lost:
        what = (f"MPEG-TS numbering broke {lost} times in {seconds:.0f} s." if main.is_mpeg else
                f"{lost:,} of {total:,} packets ({_share(lost, total)}) missing from the capture.")
        card = Card("Losing packets", f"{what} Check the ports along the path for errors, congestion and speed "
                                      f"changes.{blame}{before}", "bad")
    elif longest >= 0.25:
        card = Card("Arriving in bursts", f"The longest gap between packets was {brief(longest)}, which is more "
                                          f"than most receivers can hide.{before}", "warn")
    elif lost is None:
        card = Card("Arriving", "This stream does not number its packets in a way PiNT can read, so loss cannot be "
                                f"counted.{before}")
    else:
        card = Card("Arriving cleanly", f"No sequence gaps detected in {seconds:.0f} s.{before}", "good")
    return Finding(card, facts, priorities=meter.priorities())


def _line(row):
    """One stream in words, because a ticket has no column headings."""
    name, address, sender, form, rate, clock, heard, vlan = row.values
    return "  " + ", ".join(filter(None, (
        name, address, f"from {sender}", "format unknown" if form == "Unknown" else form,
        "" if not rate else "not arriving at this port" if rate == "No" else f"arriving at {rate[0].lower()}{rate[1:]}",
        f"clock: {clock[0].lower()}{clock[1:]}" if clock else "", f"announced {heard}" if heard else "",
        "" if vlan == "Untagged" else f"VLAN {vlan}")))


def report(rows, finding):
    """The streams part of the summary for a ticket."""
    lines = ["", f"Streams: {len(rows)}"] if rows else []
    lines += map(_line, rows[:100])
    if finding:
        lines += ["", f"Last stream check: {finding.card.value}", f"  {finding.card.note}"]
        if finding.priorities:
            lines += ["Media DSCP, seconds from first measured packet",
                      *tap_qos.lines(finding.priorities, limit=8, runs=6), tap_qos.LIMIT]
        lines += [f"  {name}: {value} {more}".rstrip() for name, value, more in finding.facts]
    return lines
