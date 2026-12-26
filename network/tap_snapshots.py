"""Local PiNT Tap observations. Only measured fields cross the file boundary."""

from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address
import json
from pathlib import Path
import re

from network import tap_qos
from network.flow_records import read_object
from network.tap_incidents import AV_LIMIT, av_note
from network.tap_state import CHANGE_WINDOW, CLOCK_WAIT, QUERY_WAIT

SCHEMA = "pint.desktop.tap/1"
AV_SCHEMA = "pint.desktop.tap/2"
MAX_FILE = 4 * 1024 * 1024
_MAX_ANNOUNCEMENTS = 8192
_KINDS = {"listen": "Listener", "scan": "Port scan", "check": "Stream check", "watch": "Passive watch"}
_SAMPLES = ("kind", "started", "seconds", "drops", "queriers", "leaders", "streams", "priorities",
            "loss", "partial", "target")
_PRIORITY = ("vlan", "source", "counts", "changes", "runs", "group", "port", "version", "domain", "sender")


@dataclass(frozen=True)
class Sample:
    """One independently timed measurement. None means untagged for a VLAN, unknown for drops."""
    kind: str
    started: str
    seconds: float
    drops: int | None
    queriers: tuple = ()   # VLAN, source
    leaders: tuple = ()    # VLAN, PTP version, domain, leader ID
    streams: tuple = ()    # VLAN, source, group, port. Only the listener records announcements.
    priorities: tuple[tap_qos.Priority, ...] = ()
    loss: tuple = ()       # Index in priorities, missing packets, expected packets
    partial: bool = False
    target: tuple | None = None  # Resolved VLAN, group, port for a single stream
    av_periods: tuple = ()  # Synthetic AV test windows, seconds from listener start


@dataclass(frozen=True)
class Observation:
    label: str
    location: str
    adapter: str
    samples: tuple[Sample, ...]


def _timing(track, end):
    return track.kind, track.utc, max(0, end - track.started), track.known_drops or track.drops


def _announcements(state):
    rows = []
    partial = False
    for (vlan, source, _), (items, _) in state._announced.items():
        for item in items:
            rule = item.source_filter
            if rule and rule.include:
                senders = sorted(rule.sources)
            elif rule and item.sender == "Unknown":
                # The origin was explicitly excluded and no sender is known.
                partial = True
                continue
            else:
                senders = (item.sender or source,)
            for sender in senders:
                if len(rows) == _MAX_ANNOUNCEMENTS:
                    return tuple(rows), True
                rows.append((vlan, sender, item.group, item.port))
    return tuple(rows), partial


def listener_sample(state, now):
    """Called under the listener lock. Use identities before device display names are substituted."""
    domains = state._domains
    queriers = tuple((item.vlan, item.address) for item in state._general(now))
    leaders = tuple((*key, leader.clock) for key, domain in domains.items() for leader in domain.active(now))
    streams, incomplete = _announcements(state)
    priorities, loss = [], []
    for item, beat in state.sync_sources():
        heard, missing, _ = beat.lately(now - state.started)
        if beat.usual and heard >= 20 and not state.track.known_drops:
            loss.append((len(priorities), missing, heard + missing))
        priorities.append(item)
    partial = (incomplete or state.joined is False or state._queriers.truncated or state._announced.truncated or
               domains.truncated or any(d.leaders.truncated or d.beats.truncated for d in domains.values()))
    return Sample(*_timing(state.track, now), queriers, leaders, streams, tuple(priorities), tuple(loss), partial,
                  av_periods=state.track.av_periods(now))


def stream_sample(check):
    """A scan and a targeted measurement each retain their own time and coverage."""
    track = check.track
    if check.running or track is None or track.ended is None:
        return None
    timing = _timing(track, track.ended)
    if track.kind == "scan":
        flows = check.view().flows
        if flows is None:
            return None
        return Sample(*timing, streams=tuple(row[:4] for row in flows), partial=check.partial)
    meter = check.measured
    if meter is None:
        return None
    priorities = meter.priorities()
    streams = tuple((p.vlan, p.source, p.group, p.port) for p in priorities)
    partial = meter.truncated or len(meter.vlans) != 1
    target = None if partial else (next(iter(meter.vlans)), check.group, meter.port)
    loss = []
    if not partial and not track.known_drops:
        for index, sender in enumerate(meter.senders.values()):
            if sender.readable and not sender.jumps and sender.numbered > 1:
                loss.append((index, sender.lost, sender.numbered + sender.lost - sender.repeats))
    return Sample(*timing, streams=streams, priorities=priorities, loss=tuple(loss), partial=partial, target=target)


# File format. Decode and check our own output using the same rules as imported evidence.
def _require(ok):
    if not ok:
        raise ValueError("Invalid PiNT Tap observation.")


def _fields(value, names):
    _require(isinstance(value, dict) and value.keys() == set(names))


def _text(value, limit):
    _require(isinstance(value, str) and value.strip() and len(value) <= limit and value.isprintable())


def _integer(value, high=2**63 - 1, low=0):
    _require(type(value) is int and low <= value <= high)


def _seconds(value):
    _require(type(value) in (float, int) and 0 <= value <= 366 * 86400)


def _vlan(value):
    if value is not None:
        _integer(value, 4094, 1)


def _address(value, multicast=False):
    _text(value, 15)
    _require(IPv4Address(value).is_multicast == multicast)


def _clock(version, domain, identity):
    _integer(version, 2, 1)
    _text(domain, 16)
    _text(identity, 16)
    _require(len(identity) == (12 if version == 1 else 16) and re.fullmatch("[0-9a-f]+", identity))
    if version == 2:
        _require(re.fullmatch("[0-9]{1,3}", domain) and str(int(domain)) == domain and int(domain) <= 255)


def _array(value, limit):
    _require(isinstance(value, list) and len(value) <= limit)
    return value


def _rows(value, limit, width):
    rows = _array(value, limit)
    _require(all(isinstance(row, list) and len(row) == width for row in rows))
    return tuple(map(tuple, rows))


def _priority(data, listen, seconds):
    _fields(data, _PRIORITY)
    counts = _rows(data["counts"], 64, 2)
    runs = tuple(tap_qos.Run(*row) for row in _rows(data["runs"], 32, 4))
    item = tap_qos.Priority(**{**data, "counts": counts, "runs": runs})
    _vlan(item.vlan)
    _address(item.source)
    _integer(item.port, 65535)
    _integer(item.version, 2)
    if listen:
        _clock(item.version, item.domain, item.sender)
        _require(item.group == "" and not item.port)
    else:
        _address(item.group, True)
        _require(item.port and item.sender == item.domain == "" and not item.version)
    for mark, count in counts:
        _integer(mark, 63)
        _integer(count, low=1)
    remaining = dict(counts)
    _require(counts and len(remaining) == len(counts))
    _integer(item.changes, sum(remaining.values()) - 1, len(counts) - 1)
    _require((len(counts) == 1) == (item.changes == 0) and len(runs) <= item.changes + 1)
    last = 0
    for run in runs:
        _seconds(run.start)
        _seconds(run.end)
        _require(last <= run.start <= run.end <= seconds)
        last = run.end
        _integer(run.mark, 63)
        _integer(run.packets, remaining.get(run.mark, 0), 1)
        remaining[run.mark] -= run.packets
    return item


def _key(item):
    return item.vlan, item.source, item.group, item.port, item.version, item.domain, item.sender


def _sample(data, av):
    _fields(data, (*_SAMPLES, "av_periods") if av else _SAMPLES)
    kind = data["kind"]
    _require(isinstance(kind, str) and kind in _KINDS and type(data["partial"]) is bool)
    _text(data["started"], 32)
    _require(re.fullmatch(r"[0-9]{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z", data["started"]))
    datetime.fromisoformat(data["started"])
    _seconds(data["seconds"])
    if data["drops"] is not None:
        _integer(data["drops"])
    listen = kind == "listen"
    periods = _rows(data["av_periods"], AV_LIMIT if listen else 0, 2) if av else ()
    last = 0
    for start, end in periods:
        _seconds(start)
        _seconds(end)
        _require(last <= start < end <= data["seconds"])
        last = end
    queries = _rows(data["queriers"], 64 if listen else 0, 2)
    for vlan, source in queries:
        _vlan(vlan)
        _address(source)
    leaders = _rows(data["leaders"], 2048 if listen else 0, 4)
    for vlan, version, domain, clock in leaders:
        _vlan(vlan)
        _clock(version, domain, clock)
    streams = _rows(data["streams"], _MAX_ANNOUNCEMENTS if listen else 200 if kind == "scan" else 64, 4)
    for vlan, source, group, port in streams:
        _vlan(vlan)
        if listen:  # A SAP description can give a hostname.
            _text(source, 128)
        else:
            _address(source)
        _address(group, True)
        _integer(port, 65535, 1)
    priorities = tuple(_priority(item, listen, data["seconds"]) for item in
                       _array(data["priorities"], 512 if listen else 0 if kind == "scan" else 64))
    _require(len(set(map(_key, priorities))) == len(priorities))
    loss = _rows(data["loss"], len(priorities), 3)
    for index, missing, expected in loss:
        _integer(index, len(priorities) - 1)
        _integer(expected, low=1)
        _integer(missing, expected)
    _require(len({index for index, _, _ in loss}) == len(loss))
    target = data["target"]
    if target is not None:
        _require(kind in ("watch", "check"))
        target = tuple(_array(target, 3))
        _require(len(target) == 3)
        _vlan(target[0])
        _address(target[1], True)
        _integer(target[2], 65535, 1)
        _require(all((vlan, group, port) == target for vlan, _, group, port in streams))
        _require(all((p.vlan, p.group, p.port) == target for p in priorities))
    return Sample(kind, data["started"], data["seconds"], data["drops"], queries, leaders,
                  streams, priorities, loss, data["partial"], target, periods)


def _slot(kind):
    return "media" if kind in ("check", "watch") else kind


def _decode(raw):
    if len(raw) > MAX_FILE:
        raise ValueError("PiNT Tap snapshots are limited to 4 MiB.")
    doc = read_object(raw.decode("utf-8-sig"))
    _fields(doc, ("schema", "label", "location", "adapter", "samples"))
    if doc["schema"] not in (SCHEMA, AV_SCHEMA):
        raise ValueError("Unsupported PiNT Tap snapshot version.")
    _text(doc["label"], 128)
    _text(doc["location"], 128)
    _text(doc["adapter"], 256)
    av = doc["schema"] == AV_SCHEMA
    samples = tuple(_sample(row, av) for row in _array(doc["samples"], 3))
    _require(av == any(s.av_periods for s in samples))
    _require(samples and len({_slot(s.kind) for s in samples}) == len(samples))
    return Observation(doc["label"], doc["location"], doc["adapter"], samples)


def load(path):
    """Read a local, inert summary. No destinations or settings are applied."""
    path = Path(path)
    if not path.is_file():
        raise ValueError("Choose a local PiNT Tap snapshot.")
    with path.open("rb") as file:
        return _decode(file.read(MAX_FILE + 1))


def save(path, observation):
    # Keep ordinary snapshots readable by 2.0.3. Older readers must refuse to drop AV markings.
    av = any(sample.av_periods for sample in observation.samples)
    samples = []
    for sample in observation.samples:
        row = {name: getattr(sample, name) for name in _SAMPLES}
        row["priorities"] = [{name: getattr(item, name) for name in _PRIORITY} for item in sample.priorities]
        if av:
            row["av_periods"] = sample.av_periods
        samples.append(row)
    data = dict(schema=AV_SCHEMA if av else SCHEMA, label=observation.label, location=observation.location,
                adapter=observation.adapter, samples=samples)
    raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()
    _decode(raw)
    Path(path).write_bytes(raw)

# Reports. The shareable report uses only fixed names and measurements.
def _where(vlan):
    return f"VLAN {vlan}" if vlan is not None else "Untagged"


def _coverage(sample, hide=False):
    title = _KINDS[sample.kind]
    if not hide:
        title += f"   {sample.started}"
        if sample.target:
            vlan, group, port = sample.target
            title += f"   {_where(vlan)}   {group}:{port}"
    drops = "unknown" if sample.drops is None else f"{sample.drops:,}"
    line = f"{title}   {sample.seconds:g} s   Local capture drops {drops}"
    if sample.partial:
        line += "   Partial coverage"
    if sample.av_periods:
        line += "\n  " + av_note(sample.av_periods)
    if sample.kind == "listen":
        line += (f"\n  General queriers {len(sample.queriers)}   Leaders {len(sample.leaders)}   "
                 f"Announcements {len(sample.streams)}   Sync sources {len(sample.priorities)}")
        if sample.loss:
            line += f"\n  Sync sequence gaps cover up to the last {CHANGE_WINDOW} s."
        if not sample.queriers and sample.seconds < QUERY_WAIT:
            line += f"\n  Allow {QUERY_WAIT} s for a general query."
        if not sample.leaders and sample.seconds < CLOCK_WAIT:
            line += f"\n  Allow {CLOCK_WAIT} s for a leader."
    else:
        line += f"\n  Arriving streams {len(sample.streams)}"
    if sample.drops:
        line += "\n  Local capture missed packets. Network loss cannot be judged."
    elif sample.drops is None:
        line += "\n  Local capture loss cannot be ruled out."
    if sample.kind != "scan" and not sample.loss:
        line += "\n  Loss rate unavailable."
    return line


def describe(observation):
    """Show when each part of this observation was actually taken."""
    return "\n".join((f"{observation.label}   {observation.location}   {observation.adapter}",
                      *map(_coverage, observation.samples)))


def _rate(counts):
    missing, expected = counts
    return f"{missing:,}/{expected:,} ({100 * missing / expected:.4g}%)"


def _marks(item):
    counts = ", ".join(f"{tap_qos.label(mark)} × {count:,}" for mark, count in sorted(item.counts))
    return f"{counts}, {tap_qos.changes(item.changes)}"


def _recent(item):
    if not item.changes or not item.runs:
        return ""
    intervals = [f"+{r.start:.3f} to +{r.end:.3f} s {tap_qos.label(r.mark)} × {r.packets:,}"
                 for r in item.runs[-3:]]
    origin = "the first measured packet" if item.group else "the start of listening"
    return f"\n    Latest intervals from {origin}\n      " + "\n      ".join(intervals)


def redacted(observation):
    """Generate a share-only summary without free text, wall times or persistent identifiers."""
    out = ["PiNT Tap   Redacted observation"]
    for sample in observation.samples:
        out.append(_coverage(sample, hide=True))
        rates = {index: (lost, expected) for index, lost, expected in sample.loss}
        for index, item in enumerate(sample.priorities):
            role = "Media" if item.group else "Sync"
            out.append(f"  {role} {index + 1}   {_marks(item)}{_recent(item)}")
            if index in rates and not sample.drops and not sample.partial:
                out.append(f"    Sequence gaps   {_rate(rates[index])}")
    return "\n".join((*out, tap_qos.LIMIT))


def _changed(a, b):
    if a.changes != b.changes:
        return True
    # Compare proportions exactly, so twice as many packets alone is not a difference.
    left, right = dict(a.counts), dict(b.counts)
    a_total, b_total = sum(left.values()), sum(right.values())
    return left.keys() != right.keys() or any(left[k] * b_total != right[k] * a_total for k in left)


def _limit(rows):
    return rows if len(rows) <= 12 else [*rows[:12], f"  {len(rows) - 12} more differences omitted."]


def _sets(name, a, b, show, match):
    before, after = ({row for row in rows if match or row[0] is not None} for rows in (a, b))
    out = []
    for tag, diff in (("A", before - after), ("B", after - before)):
        out.extend(f"  {name} in {tag} only   {_where(row[0])}   {show(*row[1:])}"
                   for row in sorted(diff, key=str))
    return _limit(out)


def _delivery(a, b, match):
    left, right = ({_key(p): p for p in s.priorities if match or p.vlan is not None} for s in (a, b))
    changes, loss = [], []
    for tag, rows, other in (("A", left, right), ("B", right, left)):
        for key in rows.keys() - other.keys():
            item = rows[key]
            changes.append(f"  DSCP in {tag} only   {item.name}\n    {_marks(item)}{_recent(item)}")
    for key in left.keys() & right.keys():
        x, y = left[key], right[key]
        changed = _changed(x, y)
        if changed or x.changes:
            title = "DSCP changed" if changed else "DSCP transitions in both windows"
            changes.append(f"  {title}   {x.name}\n    A   {_marks(x)}{_recent(x)}"
                           f"\n    B   {_marks(y)}{_recent(y)}")
    if a.drops or b.drops or a.partial or b.partial:
        loss.append("  Loss rates not compared due to incomplete coverage or local capture drops.")
    else:
        rates_a, rates_b = ({_key(s.priorities[i]): (n, total) for i, n, total in s.loss} for s in (a, b))
        common = rates_a.keys() & rates_b.keys() & left.keys() & right.keys()
        if not common:
            loss.append("  No matching sources with measured loss rates.")
        title = "Sequence gap rate" if None in (a.drops, b.drops) else "Loss rate"
        for key in common:
            x, y = rates_a[key], rates_b[key]
            if x[0] * y[1] != y[0] * x[1]:
                loss.append(f"  {title} changed   {left[key].name}\n    A   {_rate(x)}   B   {_rate(y)}")
        if not loss:
            loss.append(f"  {title} unchanged for {len(common)} matched source" + ("s." if len(common) != 1 else "."))
        for key in (left.keys() & right.keys()) - common:
            if key in rates_a or key in rates_b:
                loss.append(f"  Loss rate unavailable in {'B' if key in rates_a else 'A'}   {left[key].name}")
    if left and right and not changes:
        changes.append("  Matching DSCP proportions and change counts.")
    return _limit(sorted(changes)) + _limit(sorted(loss))


def _untagged(sample):
    return (any(row[0] is None for rows in (sample.queriers, sample.leaders, sample.streams) for row in rows)
            or any(item.vlan is None for item in sample.priorities)
            or (sample.target and sample.target[0] is None))


def _pair(a, b, match):
    offset = (datetime.fromisoformat(b.started) - datetime.fromisoformat(a.started)).total_seconds()
    if offset >= a.seconds or -offset >= b.seconds:
        out = ["  Different times. Recorded windows do not overlap."]
    elif offset or a.seconds != b.seconds:
        out = ["  Recorded windows overlap but cover different times."]
    else:
        out = ["  Recorded windows coincide."]
    if a.kind in ("watch", "check"):
        if not a.target or a.target != b.target:
            return out + ["  Stream targets differ or are unresolved. Cannot compare."]
        if not match and a.target[0] is None:
            return out + ["  Untagged targets have not been matched."]
        if a.kind != b.kind:
            out.append("  A check can join a group. A passive watch only listens.")
    count = len(out)
    listen = a.kind == "listen"
    if listen:
        out += _sets("Querier", a.queriers, b.queriers, str, match)
        out += _sets("Leader", a.leaders, b.leaders, lambda v, d, c: f"PTPv{v} domain {d}   {c}", match)
    out += _sets("Announcement" if listen else "Arriving stream", a.streams, b.streams,
                 lambda source, group, port: f"{source} to {group}:{port}", match)
    if len(out) == count:
        found = any(match or row[0] is not None for rows in (a.queriers, a.leaders, a.streams) for row in rows)
        out.append("  Comparable sources match." if found else "  No comparable sources in the lists.")
    if a.kind != "scan":
        out += _delivery(a, b, match)
    return out


def compare(before, after, match_untagged=False):
    """Match like observations only. A and B are selection order, never assumed chronology."""
    out = [f"{side}   {item.label}   ·   {item.location}   ·   {item.adapter}   ·   "
           f"{min(datetime.fromisoformat(s.started) for s in item.samples):%d %b %Y %H:%M:%S} UTC"
           for side, item in (("A", before), ("B", after))]
    out.extend(["", "Imported evidence and clock alignment are unverified. A missing observation cannot prove absence.",
                "Loss rates count sequence gaps. These alone cannot establish network loss."])
    for side, obs in (("A", before), ("B", after)):
        if any(sample.av_periods for sample in obs.samples):
            out.append(f"Synthetic AV test during {side}. See listener coverage below. Repeat under normal show conditions.")
    if any(_untagged(s) for s in (*before.samples, *after.samples)):
        out.append("Untagged ports matched manually for this comparison. VLAN identity remains unknown."
                   if match_untagged else "Untagged ports excluded. Match them manually to compare.")
    a, b = ({_slot(s.kind): s for s in obj.samples} for obj in (before, after))
    for key, name in (("media", "Stream measurement"), ("listen", "Listener"), ("scan", "Port scan")):
        out.append(f"\n{name}")
        if key in a and key in b:
            out.extend(_pair(a[key], b[key], match_untagged))
        else:
            missing = "A and B" if key not in a and key not in b else "B" if key in a else "A"
            out.append(f"  No coverage in {missing}.")
    out.extend(["", "Coverage and times in UTC", f"A   {describe(before)}", "", f"B   {describe(after)}"])
    return "\n".join([*out, "", tap_qos.LIMIT])
