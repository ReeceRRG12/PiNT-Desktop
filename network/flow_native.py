"""File-only PiNT Flow v1 interchange. See flow_contract/LICENSE for schema origin."""

from datetime import datetime, timedelta
from functools import lru_cache
import json
from math import isclose
from pathlib import Path
import re
from uuid import NAMESPACE_URL, uuid5

from network.flow_records import Leg, Run

_LIMIT = 16 << 20
_SCHEMA = Path(__file__).with_name("flow_contract") / "run-v1.schema.json"
_PRIVATE = re.compile(r"credential|passw|secret|pairing|private_key|token|invitation|^invite$|certificate|^raw$", re.I)
_INVITATION = re.compile(r"PF1\.[a-f0-9]{64}\.[A-Za-z0-9_-]{43}")


def _check(condition, message):
    if not condition:
        raise ValueError("Invalid Flow evidence. " + message)


def _bounds(item, depth=0):
    _check(depth <= 20, "Too deeply nested.")
    if isinstance(item, dict):
        for key, value in item.items():
            _check(len(key) <= 128 and not _PRIVATE.search(key) and not _INVITATION.search(key),
                   "Unsupported or sensitive field.")
            key.encode()
            _bounds(value, depth + 1)
    elif isinstance(item, list):
        _check(len(item) <= 60000, "Too many entries.")
        for value in item:
            _bounds(value, depth + 1)
    elif isinstance(item, str):
        _check(len(item) <= 65536 and "\0" not in item, "Invalid text.")
        _check(not _INVITATION.search(item), "Remove private invitations before import.")
        item.encode()
    elif type(item) in (int, float):
        _check(-1e20 <= item <= 1e20, "Out of range number.")


@lru_cache(maxsize=4)
def _validator(part):
    from jsonschema import Draft202012Validator
    # Only the pinned local schema can supply refs. File contents are instance data.
    schema = json.loads(_SCHEMA.read_text(encoding="utf-8"))
    if part:
        section = schema["properties"]["clock"] if part == "clock" else schema["$defs"][part]
        schema = {"$defs": schema["$defs"], **section}
    return Draft202012Validator(schema)


def _stamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def _metric(row):
    _check(isclose(8 * row["bytes"] / row["seconds"] / 1e6, row["mbps"],
                   rel_tol=1e-6, abs_tol=1e-8), "Rate does not match bytes and time.")
    for key in ("bytes", "packets", "lost_packets", "retransmits", "repetition"):
        if row.get(key) is not None:
            _check(type(row[key]) is int, "Expected an integer count.")
    if row.get("lost_packets") is not None and row.get("packets") is not None:
        _check(row["lost_packets"] <= row["packets"], "Lost count exceeds packet count.")


def validate_part(part, data):
    error = next(_validator(part).iter_errors(data), None)
    if error:
        raise ValueError(f"Invalid Flow {part or 'run'} at {error.json_path[:100]}.")
    if part == "metric":
        _metric(data)
    elif part == "config":
        limits = {"port": (1, 65535), "duration": (1, 600), "warmup": (0, 60),
                  "idle": (0, 120), "recovery": (0, 120), "streams": (1, 16),
                  "repetitions": (1, 10), "cooldown": (0, 120), "payload": (16, 65507),
                  "timeout": (1, 30), "probe_port": (0, 65535), "interval": (0.25, 10),
                  "rate": (0, 10000), "dscp": (-1, 63)}
        for key, (low, high) in limits.items():
            if key in data:
                _check(low <= data[key] <= high and
                       (key in ("rate", "interval") or type(data[key]) is int), key)
        _check(data.get("interval", 0) <= data.get("duration", 600), "Reporting interval.")
        _check(data.get("protocol") != "UDP" or data.get("rate") != 0, "Unlimited UDP.")
    elif part == "clock":
        _check(type(data["samples"]) is int, "Clock sample count.")


def _validate(doc):
    validate_part("", doc)
    _check(doc["outcome"] != "simulated" or doc["source"] == "simulated",
           "Simulated outcomes require a simulated source.")
    if doc["engine"] == "PiNT Flow TCP/1":
        _check(doc["config"].get("protocol") != "UDP", "PiNT Flow TCP/1 requires TCP.")
        if doc.get("os") == "In memory" or doc.get("path", {}).get("kind") == "Simulation":
            _check(doc["source"] == "simulated", "Simulation labelled as non-simulated.")
    validate_part("config", doc["config"])
    validate_part("clock", doc["clock"])
    start, end = _stamp(doc["started"]), _stamp(doc["ended"])
    _check(not (start and end) or start <= end, "Run timestamps are reversed.")
    for row in doc["summaries"]:
        _metric(row)
    for row in doc["intervals"]:
        _metric(row)
        a, b = _stamp(row["start_utc"]), _stamp(row["end_utc"])
        duration = row["end"] - row["start"]
        _check(duration > 0 and abs(duration - row["seconds"]) <= 0.0011, "Interval length.")
        _check((a is None and b is None) or (a and b and a < b and
               abs((b - a).total_seconds() - row["seconds"]) <= 0.0011), "UTC interval.")
    for sample in doc.get("latency", {}).get("samples", []):
        _check((sample["status"] == "ok") == (sample["rtt_ms"] is not None), "Probe sample.")
    for phase in doc.get("phases", []):
        _check(phase.get("name") in ("setup", "idle", "warm-up", "measured", "cooldown",
                                     "recovery", "finalising") and
               type(phase.get("at")) in (int, float) and phase["at"] >= 0, "Phase.")


def read_native(doc):
    _bounds(doc)
    if doc.get("schema") == "network.group/1":
        from network.flow_group import read_group
        return read_group(doc)
    _validate(doc)
    cfg = doc["config"]
    simulated = doc["source"] == "simulated"
    # Keep placeholder endpoints in the original JSON only, never as test targets in reports.
    memory = simulated and doc["engine"] == "PiNT Flow TCP/1"
    record = Run(id=doc["id"], origin="SIMULATED" if simulated else "PiNT Flow",
                 target="" if memory else cfg.get("host", ""), port=None if memory else cfg.get("port"),
                 protocol=cfg.get("protocol", ""),
                 engine=doc["engine"], started=doc["started"] or "", ended=doc["ended"] or "",
                 elapsed=doc["elapsed"], status=doc["outcome"], native=doc,
                 warnings=list(doc.get("warnings", [])))
    # Pair only within a repetition, never across participants or directions.
    chosen = {}
    for row in doc["summaries"]:
        key = (row.get("repetition"), row["direction"])
        if key not in chosen or row["role"] == "receiver":
            chosen[key] = row
    for (_, direction), row in chosen.items():
        receiver = row["role"] == "receiver"
        leg = Leg(direction=direction, seconds=row["seconds"], protocol=record.protocol,
                  role=doc["role"], retransmits=row.get("retransmits"))
        if receiver:
            leg.receiver_bytes, leg.receiver_mbps = row["bytes"], row["mbps"]
            leg.loss_percent, leg.jitter_ms = row.get("loss_percent"), row.get("jitter_ms")
            leg.packets, leg.lost_packets = row.get("packets"), row.get("lost_packets")
        else:
            leg.sender_bytes, leg.sender_mbps = row["bytes"], row["mbps"]
        record.legs.append(leg)
    return record


def _portable(record):
    if record.native:
        return record.native
    if record.origin != "Desktop" or not record.settings:
        raise ValueError("Use a local client run or an original Flow record.")
    settings = record.settings
    config = dict(host=record.target, bind=settings["source"], port=record.port,
                  protocol=record.protocol, duration=settings["seconds"],
                  rate=settings["rate"] if record.protocol == "UDP" else 0,
                  interval=settings["interval"], direction=settings["direction"],
                  streams=settings["streams"], repetitions=1, warmup=0)
    group = str(uuid5(NAMESPACE_URL, "PiNT Desktop/group/" + record.id))
    revision = str(uuid5(NAMESPACE_URL, "network.profile/1/" + json.dumps(config, sort_keys=True)))
    doc = dict(schema="network.run/1", id=record.id, source="live", role="client",
               experiment_id=group, group_id=group, endpoint_id=settings["endpoint_id"],
               profile_revision=revision, app="PiNT Desktop", engine=record.engine,
               config=config, outcome=record.status, started=record.started, ended=record.ended,
               elapsed=record.elapsed, warnings=list(record.warnings),
               clock=dict(method="local UTC, unsynchronised", samples=0, offset_ms=None,
                          uncertainty_ms=None), units=dict(rate="Mbps", time="s", rtt="ms",
                                                          transfer="bytes"),
               summaries=[], intervals=[], legs=[])
    for leg in record.legs:
        doc["legs"].append(dict(direction=leg.direction, outcome=leg.status,
                                utc=leg.started or None, end_utc=leg.ended or None,
                                local=leg.local, remote=leg.remote, context=leg.context))
        doc["warnings"].extend(leg.warnings)
        if leg.receiver_bytes is not None:
            role, count, rate = "receiver", leg.receiver_bytes, leg.receiver_mbps
        else:
            role, count, rate = "sender", leg.sender_bytes, leg.sender_mbps
        if rate is None or not leg.seconds or count is None:
            continue
        doc["summaries"].append(dict(direction=leg.direction, repetition=1, role=role,
                                     seconds=leg.seconds, bytes=count, mbps=rate,
                                     retransmits=leg.retransmits, packets=leg.packets,
                                     lost_packets=leg.lost_packets, loss_percent=leg.loss_percent,
                                     jitter_ms=leg.jitter_ms))
        # Monotonic placement on this run only. Keep clock uncertainty unknown.
        for row in leg.intervals:
            offset = leg.context["offset_s"]
            anchor = _stamp(record.started)
            def bound(key):
                return (anchor + timedelta(seconds=offset + row[key])).isoformat()
            doc["intervals"].append(dict(row, direction=leg.direction, repetition=1,
                                         start=offset + row["start"], end=offset + row["end"],
                                         start_utc=bound("start"), end_utc=bound("end")))
    return doc


def save_native(filename, record):
    doc = _portable(record)
    read_native(doc)
    payload = json.dumps(doc, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    _check(len(payload) <= _LIMIT, "File exceeds 16 MiB.")
    Path(filename).write_bytes(payload)
