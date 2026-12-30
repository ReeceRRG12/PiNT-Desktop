"""File-only adapters for Flow results. Imported records never carry runnable settings."""

import csv
from datetime import datetime
import json
import math
from pathlib import Path
import re
from uuid import UUID, NAMESPACE_URL, uuid5

from .flow_records import (
    Leg, Run, MAX_COUNT, MAX_MBPS, MAX_SECONDS, number, parse_leg, read_object,
)


SCHEMA = "pint.desktop.flow/1"
UNITS = {"rate": "Mbps", "time": "s", "transfer": "bytes", "jitter": "ms", "loss": "%"}
MAX_FILE = 16 * 1024 * 1024
MAX_RUNS = 100
STATES = ("completed", "cancelled", "partial", "failed", "expired")
DIRECTIONS = ("upload", "download")
PROTOCOLS = ("TCP", "UDP")
ORIGINS = ("Desktop", "Stock iPerf3", "Desktop import")
COUNTERS = ("dropin", "dropout", "errin", "errout", "bytes_sent", "bytes_recv")
FLAGS = ("verified", "link_up", "link_changed", "counter_reset")
FIELDS = ("adapter", "duplex", "family", "route", "bind", "destination", "switch",
          "switch_protocol", "port_adapter", "switch_port", "vlan")
TIMES = ("link_start_utc", "link_end_utc", "port_observed_utc")
# Freeze the v1 payload independently of future runtime and evidence fields.
COMMON = ("protocol", "engine", "started", "ended", "elapsed", "status", "warnings")
RUN_FIELDS = (*COMMON, "id", "origin", "target", "port", "adapter", "legs")
LEG_FIELDS = (*COMMON, "direction", "role", "local", "remote", "local_port", "remote_port",
              "seconds", "receiver_bytes", "receiver_mbps", "sender_bytes", "sender_mbps",
              "retransmits", "packets", "lost_packets", "loss_percent", "jitter_ms", "context")


def _require(condition):
    if not condition:
        raise ValueError("Invalid PiNT Desktop Flow record.")


def _text(value, limit=1024):
    _require(isinstance(value, str) and len(value) <= limit)
    value.encode("utf-8")  # Reject unpaired surrogates before rendering or exporting.


def _utc(value):
    _text(value, 40)
    if value:
        _require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)", value))
        datetime.fromisoformat(value.replace("Z", "+00:00"))


def _check_context(data):
    _require(isinstance(data, dict))
    for key, value in data.items():
        _require(key in (*COUNTERS, *FLAGS, *FIELDS, *TIMES, "link_mbps", "offset_s"))
        if value is None:
            continue
        if key in FLAGS:
            _require(type(value) is bool)
        elif key in COUNTERS or (key in ("switch_port", "vlan") and type(value) is int):
            number(value, MAX_COUNT, integer=True)
        elif key in TIMES:
            _utc(value)
        elif key == "link_mbps":
            number(value, MAX_MBPS)
        elif key == "offset_s":
            number(value, MAX_SECONDS)
        else:
            _text(value)
    fields = ("switch", "switch_port", "vlan", "switch_protocol", "port_adapter", "port_observed_utc")
    if any(data.get(key) not in (None, "") for key in fields):
        port = str(data.get("switch_port") or "").strip()
        switch = (data.get("switch") or "").strip()
        _require(port and port.casefold() != "unknown")
        if data.get("switch_protocol") in ("FDP", "CDP"):
            _require(switch and switch.casefold() != "unknown")
        _require(data.get("verified") and (data.get("adapter") or "").strip()
                 and data["adapter"] == data.get("port_adapter")
                 and data.get("switch_protocol") in ("LLDP", "CDP", "FDP")
                 and data.get("port_observed_utc"))


def _check_common(record):
    _require(record.status in STATES)
    _text(record.engine)
    _utc(record.started)
    _utc(record.ended)
    if record.elapsed is not None:
        number(record.elapsed, MAX_SECONDS)
    _require(isinstance(record.warnings, list) and len(record.warnings) <= 100)
    for warning in record.warnings:
        _text(warning, 8192)


def _port(value):
    if value is not None:
        _require(number(value, 65535, integer=True) > 0)


def _leg(doc):
    _require(isinstance(doc, dict) and doc.keys() == set(LEG_FIELDS))
    leg = Leg(**doc)
    _check_common(leg)
    _check_context(leg.context)
    _require(leg.direction in DIRECTIONS and leg.role in ("client", "server"))
    _text(leg.local, 255)
    _text(leg.remote, 255)
    _port(leg.local_port)
    _port(leg.remote_port)
    for count in (leg.receiver_bytes, leg.sender_bytes, leg.packets, leg.lost_packets, leg.retransmits):
        if count is not None:
            number(count, MAX_COUNT, integer=True)
    if leg.seconds is not None:
        _require(number(leg.seconds, MAX_SECONDS) > 0)
    if leg.packets is not None and leg.lost_packets is not None:
        _require(leg.packets >= leg.lost_packets)
    if leg.loss_percent is not None:
        number(leg.loss_percent, 100)
    if leg.jitter_ms is not None:
        number(leg.jitter_ms, MAX_SECONDS * 1000)
    _require(leg.receiver_mbps is None or leg.sender_mbps is None)
    for rate, count in ((leg.receiver_mbps, leg.receiver_bytes), (leg.sender_mbps, leg.sender_bytes)):
        if rate is not None:
            number(rate, MAX_MBPS)
            _require(leg.seconds)
            if count is not None:
                _require(math.isclose(rate, count * 8 / leg.seconds / 1e6,
                                      rel_tol=1e-6, abs_tol=1e-8))
    return leg


def _desktop(doc):
    _require(doc.keys() == {"schema", "units", "runs"} and doc["schema"] == SCHEMA)
    _require(doc["units"] == UNITS and isinstance(doc["runs"], list)
             and 0 < len(doc["runs"]) <= MAX_RUNS)
    result = []
    ids = set()
    for item in doc["runs"]:
        _require(isinstance(item, dict) and item.keys() == set(RUN_FIELDS))
        run = Run(**item)
        _text(run.id, 36)
        _require(str(UUID(run.id)) == run.id and run.id not in ids)
        ids.add(run.id)
        _check_common(run)
        _text(run.target)
        _text(run.adapter)
        _port(run.port)
        _require(run.protocol in PROTOCOLS and run.origin in ORIGINS)
        _require(isinstance(run.legs, list) and 1 <= len(run.legs) <= 2)
        run.legs = [_leg(leg) for leg in run.legs]
        _require(all(leg.protocol in ("", run.protocol) for leg in run.legs))
        _require(all(not leg.context.get("verified") or
                     leg.context.get("adapter") == run.adapter for leg in run.legs))
        _require(len({leg.direction for leg in run.legs}) == len(run.legs))
        if run.origin == "Desktop":
            run.origin = "Desktop import"
        result.append(run)
    return result


def load(path, *, allow_av=False):
    path = Path(path)
    if not path.is_file():
        raise ValueError("Choose a local JSON file.")
    with path.open("rb") as file:
        data = file.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("Flow imports are limited to 16 MiB.")
    raw = data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    try:
        doc = read_object(raw)
    except json.JSONDecodeError:
        doc = None  # Possibly newline-delimited iPerf3 JSON.
    if doc and "schema" in doc:
        if allow_av and doc["schema"] == "pint.av.result/1":
            from .flow_av_records import AVRecord
            return AVRecord.read(data)
        if doc["schema"] in ("network.run/1", "network.group/1"):
            from .flow_native import read_native
            return [read_native(doc)]
        if doc["schema"] != SCHEMA:
            raise ValueError("Unsupported Flow schema or version.")
        return _desktop(doc)
    leg = parse_leg(raw)
    if leg.status != "completed":
        raise ValueError("No usable final throughput in the iPerf3 report.")
    identity = json.dumps(doc, sort_keys=True) if doc else raw
    server = leg.role == "server"
    return [Run(id=str(uuid5(NAMESPACE_URL, identity)), origin="Stock iPerf3",
                target=leg.local if server else leg.remote,
                port=leg.local_port if server else leg.remote_port,
                protocol=leg.protocol, engine=leg.engine, started=leg.started,
                status=leg.status, legs=[leg], warnings=["Imported evidence. Origin unverified."])]


def save_json(path, runs):
    """Export bounded Desktop summaries. Keep original stock files per leg."""
    doc = {"schema": SCHEMA, "units": UNITS, "runs": []}
    for run in runs:
        if run.native:
            raise ValueError("Use native Flow export for imported Flow evidence.")
        item = {k: getattr(run, k) for k in RUN_FIELDS}
        item["legs"] = [{k: getattr(leg, k) for k in LEG_FIELDS} for leg in run.legs]
        doc["runs"].append(item)
    _desktop(doc)
    data = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(data) > MAX_FILE:
        raise ValueError("Export fewer results to keep the file within 16 MiB.")
    Path(path).write_bytes(data)


HEADER = (
    "Run ID", "Start UTC", "End UTC", "Origin", "Adapter", "Verified", "Switch", "Port",
    "VLAN", "Port protocol", "Port observed UTC", "Endpoint", "Test port", "Direction",
    "Protocol", "Seconds", "Receiver Mbps", "Received bytes", "Sender estimate Mbps",
    "Retransmits", "UDP loss %", "Jitter ms", "State", "Run state", "Warnings",
    "Endpoint role", "Engine", "Family", "Expected source", "Requested bind",
    "Destination", "Observed local", "Observed remote", "Link Mbps", "Duplex",
    "Link changed", "Counters reset", "Drops in", "Drops out", "Errors in", "Errors out",
    "Interface bytes sent", "Interface bytes received", "Elapsed seconds", "Lost packets",
    "Packets", "Observed local port", "Observed remote port",
)


def _sheet(value):
    if isinstance(value, str):
        value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", "", value)
        if value.lstrip().startswith(("=", "@", "+", "-")) or value.startswith(("\t", "\r", "\n")):
            value = "'" + value
        return value[:32767]
    return value


def _origin(run, redacted):
    if run.native.get("schema") == "network.group/1":
        return "SIMULATED Flow group" if run.native.get("source") == "simulated" else "Flow group"
    if not redacted or run.origin in ORIGINS:
        return run.origin
    if run.native.get("source") == "simulated" or "simulated" in run.origin.lower():
        return "SIMULATED"
    return "PiNT Flow"


def rows(runs, redacted=False):
    """One row per leg. Keep groups as supplied, with no inferred measurements."""
    yield HEADER
    for index, run in enumerate(runs, 1):
        run_id = f"Run {index}" if redacted else run.id
        for leg in run.legs or [Leg(status="", role="")]:
            c = leg.context
            fields = [
                run_id, leg.started or run.started, leg.ended or run.ended,
                _origin(run, redacted), run.adapter or c.get("adapter"), c.get("verified"),
                c.get("switch"), c.get("switch_port"), c.get("vlan"), c.get("switch_protocol"),
                c.get("port_observed_utc"), run.target, run.port, leg.direction,
                leg.protocol or (run.protocol if run.legs else ""), leg.seconds, leg.receiver_mbps,
                leg.receiver_bytes, leg.sender_mbps, leg.retransmits, leg.loss_percent,
                leg.jitter_ms, leg.status, run.status, " | ".join(run.warnings + leg.warnings),
                leg.role, leg.engine or run.engine, c.get("family"), c.get("route"), c.get("bind"),
                c.get("destination"), leg.local, leg.remote, c.get("link_mbps"), c.get("duplex"),
                c.get("link_changed"), c.get("counter_reset"), *(c.get(k) for k in COUNTERS),
                leg.elapsed, leg.lost_packets, leg.packets, leg.local_port, leg.remote_port,
            ]
            if redacted:
                # Allow only fixed labels, validated enums and numeric measurements.
                fields = [v if k in _REDACTED_FIELDS else None for k, v in zip(HEADER, fields)]
            yield tuple(_sheet(v) for v in fields)


_REDACTED_FIELDS = {
    "Run ID", "Origin", "Verified", "Direction", "Protocol", "Seconds", "Receiver Mbps",
    "Received bytes", "Sender estimate Mbps", "Retransmits", "UDP loss %", "Jitter ms",
    "State", "Run state", "Endpoint role", "Link Mbps", "Link changed", "Counters reset",
    "Drops in", "Drops out", "Errors in", "Errors out", "Interface bytes sent",
    "Interface bytes received", "Elapsed seconds", "Lost packets", "Packets",
}


def save_csv(path, runs, redacted=False):
    with open(path, "w", encoding="utf-8-sig", newline="") as file:
        csv.writer(file).writerows(rows(runs, redacted))


def in_memory(run):
    return (run.engine == "PiNT Flow TCP/1" and run.native.get("source") == "simulated"
            and run.native.get("schema") == "network.run/1")


def display_status(run):
    # Keep the original outcome in JSON and reports. The adjacent origin already says SIMULATED.
    if in_memory(run) and run.status == "simulated" and run.legs:
        return "completed"
    return run.status


def summary(run, redacted=False):
    """Ticket-sized evidence, keeping the two directions distinct."""
    parts = [_origin(run, redacted), display_status(run)]
    if run.native.get("schema") == "network.run/1" and run.engine == "PiNT Flow TCP/1":
        parts.append("PiNT Flow TCP/1")
        rate = run.native["config"].get("rate")
        if rate and run.protocol == "TCP" and run.legs:
            parts.append(f"{rate} Mbps requested cap")
    elif run.legs:
        parts.append(run.protocol)
    if run.legs and run.legs[0].role == "server":
        parts.append("server report")
    if not redacted:
        parts.extend((run.id[:8], run.started))
    if in_memory(run):
        parts.append("in memory")
    elif not redacted:
        parts.extend((run.adapter, run.target))
        if run.target and run.port:
            parts[-1] = f"{run.target} port {run.port}"
    lines = [" · ".join(" ".join(p.split())[:255] for p in parts if p)]
    for leg in run.legs[:8]:
        c = leg.context
        parts = [leg.direction.title(), leg.status]
        if leg.receiver_mbps is not None:
            parts.append(f"{leg.receiver_mbps:,.2f} Mbps receiver")
        elif leg.sender_mbps is not None:
            parts.append(f"{leg.sender_mbps:,.2f} Mbps sender estimate")
        if leg.receiver_bytes is not None:
            parts.append(f"{leg.receiver_bytes:,} B received")
        if leg.seconds is not None:
            parts.append(f"{leg.seconds:.3f} s")
        if leg.loss_percent is not None:
            loss = "<0.01" if 0 < leg.loss_percent < 0.01 else f"{leg.loss_percent:.2f}"
            parts.append(f"{loss}% UDP loss")
            # The receiver count may differ from the sender total used for the percentage.
            if leg.lost_packets is not None:
                noun = "packet" if leg.lost_packets == 1 else "packets"
                parts.append(f"{leg.lost_packets:,} {noun} lost")
        if leg.jitter_ms is not None:
            parts.append(f"{leg.jitter_ms:.3f} ms jitter")
        if leg.retransmits is not None:
            parts.append(f"{leg.retransmits} TCP retransmits")
        if not in_memory(run):
            parts.append("path verified" if c.get("verified") else "path unverified")
        if c.get("link_changed"):
            parts.append("link changed")
        elif c.get("link_up") is True and c.get("link_changed") is False:
            parts.append("link unchanged")
        if not redacted and c.get("switch_port"):
            port = f"{c.get('switch_protocol', '')} {c.get('switch', '')} port {c['switch_port']}"
            parts.append(" ".join(port.split())[:255])
        for key, direction in (("dropin", "in"), ("dropout", "out")):
            if c.get(key) is not None:
                parts.append(f"{c[key]} interface drops {direction}")
        lines.append(" · ".join(parts))
    if len(run.legs) > 8:
        lines.append(f"{len(run.legs) - 8} more legs in the full report.")
    if not redacted:
        warnings = run.warnings + [w for leg in run.legs for w in leg.warnings]
        if warnings:
            lines.append(" ".join(" | ".join(dict.fromkeys(warnings))[:300].split()))
    return "\n".join(lines)
