"""Single-client iPerf3 evidence. Directions are always relative to the client."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import re
from uuid import uuid4


MAX_RAW = 4 * 1024 * 1024
MAX_COUNT = 2**63 - 1
MAX_SECONDS = 7 * 24 * 3600
MAX_MBPS = 100_000_000


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class Leg:
    direction: str = ""
    status: str = "completed"
    started: str = ""
    ended: str = ""
    elapsed: float | None = None
    warnings: list[str] = field(default_factory=list)
    raw: str = ""
    context: dict = field(default_factory=dict)
    protocol: str = ""
    engine: str = ""
    role: str = "client"
    local: str = ""
    remote: str = ""
    local_port: int | None = None
    remote_port: int | None = None
    seconds: float | None = None
    receiver_bytes: int | None = None
    receiver_mbps: float | None = None
    sender_mbps: float | None = None
    sender_bytes: int | None = None
    retransmits: int | None = None
    packets: int | None = None
    lost_packets: int | None = None
    loss_percent: float | None = None
    jitter_ms: float | None = None
    intervals: list[dict] = field(default_factory=list)


@dataclass
class Run:
    id: str = field(default_factory=lambda: str(uuid4()))
    origin: str = "Desktop"
    target: str = ""
    port: int | None = None
    adapter: str = ""
    protocol: str = "TCP"
    engine: str = ""
    started: str = ""
    ended: str = ""
    elapsed: float | None = None
    status: str = "completed"
    warnings: list[str] = field(default_factory=list)
    legs: list[Leg] = field(default_factory=list)
    settings: dict = field(default_factory=dict)
    native: dict = field(default_factory=dict)


def number(value, upper, *, integer=False):
    if (type(value) not in (int, float) or (integer and type(value) is not int)
            or not 0 <= value <= upper or not math.isfinite(value)):
        raise ValueError("Invalid or out-of-range iPerf3 value.")
    return value


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _finite(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite JSON number.")
    return result


def read_object(raw):
    try:
        obj = json.loads(raw, object_pairs_hook=_object, parse_constant=_finite,
                         parse_float=_finite)
    except RecursionError:
        raise ValueError("Excessively nested JSON.") from None
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object.")
    return obj


def _flag(value):
    if type(value) not in (int, bool) or value not in (0, 1):
        raise ValueError("Invalid iPerf3 flag.")
    return bool(value)


def _dict(value):
    if not isinstance(value, dict):
        raise ValueError("Invalid iPerf3 record.")
    return value


def _records(raw):
    # Ordinary -J can span many lines. Only fall back to newline-delimited
    # events on a JSON syntax error, never on failed semantic validation.
    try:
        record = read_object(raw)
    except json.JSONDecodeError:
        record = {}
        for line in raw.split("\n"):
            if not line.strip():
                continue
            event = read_object(line)
            name = event.get("event")
            if name == "interval" and "start" in record and "end" not in record:
                record.setdefault("intervals", []).append(_dict(event.get("data")))
                continue
            if name != ("start" if not record else "end") or name in record:
                raise ValueError("Unexpected or failed iPerf3 event.")
            record[name] = _dict(event.get("data"))
    if record.get("error") or not {"start", "end"} <= record.keys():
        raise ValueError("Incomplete or failed iPerf3 result.")
    intervals = record.get("intervals", [])
    if not isinstance(intervals, list) or len(intervals) > 60_000:
        raise ValueError("Invalid iPerf3 intervals.")
    return _dict(record["start"]), _dict(record["end"]), intervals


def _metric(data, key, upper, integer=False):
    if data.get(key) is not None:
        return number(data[key], upper, integer=integer)
    return None


def _rate(data, *, include_omitted=False):
    seconds = _metric(data, "seconds", MAX_SECONDS)
    count = _metric(data, "bytes", MAX_COUNT, True)
    bps = _metric(data, "bits_per_second", MAX_MBPS * 1e6)
    # Some builds send a zero-length placeholder for the unavailable side.
    if not seconds or (not include_omitted and _flag(data.get("omitted", False))):
        return None, None, None
    if count is not None:
        bps = count * 8 / seconds
    mbps = number(bps / 1e6, MAX_MBPS) if bps is not None else None
    return seconds, count, mbps


def _intervals(samples):
    for sample in samples:
        total = _dict(_dict(sample).get("sum", {}))
        seconds, count, rate = _rate(total, include_omitted=True)
        if seconds is None or count is None or "sender" not in total:
            continue
        omitted = _flag(total.get("omitted", False))
        start = total.get("start")
        end = total.get("end")
        if (type(start) not in (float, int) or type(end) not in (float, int)
                or not -86400 <= start < end <= MAX_SECONDS
                or abs(end - start - seconds) > 0.0011):
            # A final rounded zero-length interval cannot establish coverage.
            continue
        yield dict(start=start, end=end, seconds=seconds, bytes=count, mbps=rate,
                   role="sender" if _flag(total["sender"]) else "receiver",
                   omitted=omitted)


def parse_interval(line):
    """A genuine aggregate sample, never an interpolation or a final average."""
    try:
        event = read_object(line)
        if event.get("event") != "interval":
            return None
        data = _dict(event.get("data"))
        sample = _dict(data.get("sum"))
        start = number(sample.get("start"), MAX_SECONDS)
        end = number(sample.get("end"), MAX_SECONDS)
        seconds, _, rate = _rate(sample)
        if rate is not None and end > start and abs(end - start - seconds) <= 0.0011:
            return start, end, rate
    except (ValueError, OverflowError):
        pass
    return None


def _totals(end, protocol):
    # Explicit aggregate names identify the measurement. A "sender" flag on
    # these objects can instead describe which side ran the command.
    sent = _dict(end.get("sum_sent", {}))
    received = _dict(end.get("sum_received", {}))
    if not sent and not received:
        streams = end.get("streams", [])
        if not isinstance(streams, list):
            raise ValueError("Invalid iPerf3 stream list.")
        if len(streams) == 1:
            stream = _dict(streams[0])
            sent = _dict(stream.get("sender", {}))
            received = _dict(stream.get("receiver", {}))
        # Legacy UDP sum mixes sent bytes with receiver diagnostics. Its
        # sender flag identifies the reporting side even on a reverse test.
        legacy = _dict(end.get("sum", {}))
        if legacy and "sender" in legacy:
            if _flag(legacy["sender"]) or protocol == "UDP":
                sent = sent or legacy
            else:
                received = received or legacy
    if not sent and not received:
        raise ValueError("No supported iPerf3 totals.")
    return sent, received


def _endpoints(leg, start):
    connections = start.get("connected", [])
    if not isinstance(connections, list):
        raise ValueError("Invalid iPerf3 connections.")
    if not connections:
        return
    # Record a representative socket only when all streams agree on the
    # local and remote addresses. Different ephemeral ports are normal.
    first = _dict(connections[0])
    for key in ("local", "remote"):
        host = first.get(key + "_host", "")
        if not isinstance(host, str) or len(host) > 255 or (host and not host.isprintable()):
            raise ValueError("Invalid iPerf3 socket address.")
        if any(_dict(c).get(key + "_host", "") != host for c in connections):
            leg.warnings.append("Multiple socket addresses. Path unverified.")
            return
        setattr(leg, key, host)
        port = _metric(first, key + "_port", 65535, True)
        if port == 0:
            raise ValueError("Invalid iPerf3 port.")
        if all(c.get(key + "_port") == port for c in connections):
            setattr(leg, key + "_port", port)


def parse_leg(raw: str, direction: str = "") -> Leg:
    if len(raw.encode("utf-8")) > MAX_RAW:
        raise ValueError("iPerf3 evidence exceeds 4 MiB.")
    start, end, intervals = _records(raw)
    test = _dict(start.get("test_start"))
    protocol = test.get("protocol")
    version = start.get("version", "")
    if protocol not in ("TCP", "UDP") or _flag(test.get("bidir", False)):
        raise ValueError("Only sequential TCP or UDP client tests are supported.")
    if not isinstance(version, str) or not re.fullmatch(r"iperf 3\.\d[.\w+~-]{0,60}", version):
        raise ValueError("Expected an iPerf3 version.")
    if "reverse" in test:
        observed = "download" if _flag(test["reverse"]) else "upload"
        if direction and direction != observed:
            raise ValueError("Unexpected iPerf3 direction.")
        direction = observed
    if direction not in ("upload", "download"):
        raise ValueError("Missing iPerf3 direction.")
    leg = Leg(direction=direction, raw=raw, protocol=protocol, engine=version,
              role="server" if "accepted_connection" in start else "client")
    _endpoints(leg, start)
    leg.intervals = list(_intervals(intervals))
    stamp = _metric(_dict(start.get("timestamp", {})), "timesecs", 253402300799, True)
    if stamp is not None:
        leg.started = datetime.fromtimestamp(stamp, timezone.utc).isoformat().replace("+00:00", "Z")

    sent, received = _totals(end, protocol)
    if leg.role == "server" and direction == "download":
        # The server writes its report before receiving the client's totals.
        # Its remote receiver placeholder can have a full duration and zero bytes.
        received = {}
    leg.seconds, leg.receiver_bytes, leg.receiver_mbps = _rate(received)
    sent_seconds, sent_bytes, sent_rate = _rate(sent)
    if leg.receiver_mbps is None:
        leg.seconds, leg.sender_bytes, leg.sender_mbps = sent_seconds, sent_bytes, sent_rate
        leg.warnings.append("Receiver throughput unavailable.")
        if sent_rate is None:
            leg.status = "failed"
            leg.warnings.append("No usable measured duration and throughput.")
    if protocol == "TCP" and not _flag(sent.get("omitted", False)):
        # iPerf3 uses -1 when the sender cannot report retransmissions.
        if sent.get("retransmits") != -1:
            leg.retransmits = _metric(sent, "retransmits", MAX_COUNT, True)
    elif protocol == "UDP" and not _flag(received.get("omitted", False)):
        leg.packets = _metric(received, "packets", MAX_COUNT, True)
        leg.lost_packets = _metric(received, "lost_packets", MAX_COUNT, True)
        leg.loss_percent = _metric(received, "lost_percent", 100)
        if leg.packets is not None:
            if leg.lost_packets is not None and leg.lost_packets > leg.packets:
                raise ValueError("Invalid iPerf3 packet counts.")
            # iPerf3 may use the sender packet total for its percentage while
            # sum_received.packets is the receiver's sequence count.
            if not leg.packets:
                leg.loss_percent = None
            elif leg.loss_percent is None and leg.lost_packets is not None:
                leg.loss_percent = 100 * leg.lost_packets / leg.packets
        leg.jitter_ms = _metric(received, "jitter_ms", MAX_SECONDS * 1000)
    return leg
