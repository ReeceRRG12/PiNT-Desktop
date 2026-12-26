"""Read-only AV v1 evidence. A Desktop reserve never changes the portable result."""

from datetime import datetime
from functools import lru_cache
import math
import re
from threading import Event

from network import av
from network.av.live import Link
from network.av.plan import CATALOGUE, COST, CRITERIA, SEQUENCE, _data
from network.av.session import sequence
from network.flow_native import _bounds
from network.flow_records import read_object

MAX_BYTES = 256 * 1024
_DEFAULT = SEQUENCE["budget"]["reserve_percent"]
_INVITATION = re.compile(r"[a-fA-F0-9]{64}\.[A-Za-z0-9_-]{43}")


def _check(ok, reason):
    if not ok:
        raise ValueError("Invalid AV report. " + reason)


@lru_cache(maxsize=1)
def _validator():
    from jsonschema import Draft202012Validator
    return Draft202012Validator(_data("result.schema.json"))


def _trial(row):
    duration = row["duration_s"]
    worst = row["worst_interval"]
    _check(row["observed_s"] <= duration, "Observed time exceeds the planned duration.")
    if worst:
        _check(worst["start_s"] < worst["end_s"], "Reversed interval.")
    if row["status"] in ("clean", "borderline", "failed"):
        _check(row["observed_s"] == duration and worst is not None
               and all(row[key] is not None for key in ("sender_mbps", "receiver_mbps", "lost_packets",
                                                         "loss_percent", "jitter_ms")),
               "Scored trial missing measurements.")
    if row["status"] != "clean":
        return
    rate = row["requested_mbps"]
    # The schema checks loss and jitter. Check throughput here. A final
    # sub-50 ms bucket is scored together with the preceding full second.
    tail = worst["start_s"] >= duration - 0.05 and worst["end_s"] - worst["start_s"] < 0.05
    _check(row["sender_mbps"] >= rate * CRITERIA["min_sender_percent"] / 100
           and row["receiver_mbps"] >= rate * CRITERIA["min_receiver_percent"] / 100
           and worst["end_s"] <= duration + 0.05
           and worst["end_s"] - worst["start_s"] <= 1.051
           and worst["receiver_mbps"] is not None
           and (tail or worst["receiver_mbps"] >= rate * CRITERIA["min_interval_percent"] / 100),
           "Clean trial contradicts its measurements.")


def _reconcile(doc):
    """Replay only the decisions, using the file's trials instead of a measurement engine."""
    rows = doc["trials"]
    count = 0
    stop = Event()
    # A Stop or deadline can arrive between trials, even after the final measurement.
    interrupted = doc["outcome"] in ("cancelled", "stopped")
    if interrupted and not rows:
        stop.set()

    def recorded(phase, rate, duration, deadline):
        nonlocal count
        _check(count < len(rows), "Missing probe, repeat or confirmation.")
        row = rows[count]
        count += 1
        _check((row["phase"], row["requested_mbps"], row["duration_s"]) == (phase, rate, duration),
               "Trial order, load or duration differs from the plan.")
        _trial(row)
        if interrupted and count == len(rows):
            stop.set()
        return row

    expected = sequence(av.Settings(**doc["settings"]), {}, stop, recorded)
    _check(count == len(rows), "Unexpected trials after the test ended.")
    for key, value in expected.items():
        if key in ("reason", "trials") or (key == "outcome" and interrupted):
            continue
        _check(doc[key] == value, f"Inconsistent {key}.")


def loads(raw: bytes) -> dict:
    """Validate an inert shared result. Never populate a test plan from an import."""
    _check(len(raw) <= MAX_BYTES, "File exceeds 256 KiB.")
    doc = read_object(raw.decode("utf-8-sig"))
    _bounds(doc)
    _check(_validator().is_valid(doc), "Expected a complete pint.av.result/1 document.")
    for text in (doc["scenario"] or "", doc["reason"], *(r["reason"] for r in doc["trials"])):
        _check(len(text) <= 1024 and text.isprintable() and not _INVITATION.search(text),
               "Unsupported or sensitive text.")
    if meta := doc.get("measurement"):
        Link(meta["client_ip"], meta["peer_ip"], meta["port"], meta["control_port"]).validate()
        stamp = meta["started_utc"]
        _check(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|\+00:00)", stamp),
               "Expected a UTC start time.")
        datetime.fromisoformat(stamp)
    _reconcile(doc)
    return doc


def budget(doc, reserve=_DEFAULT):
    """Project a local working budget from the sustained evidence, without rounding first."""
    if type(reserve) is not int or not 0 <= reserve <= 90:
        raise ValueError("Use a whole headroom percentage from 0 to 90.")
    result = dict(recommended_mbps=None, eligible_profiles=[], fixed_range_mbps=None,
                  profile_verdict=doc["profile_verdict"])
    payload = doc["confirmed_payload_mbps"]
    if not payload or doc["settings"]["reverse"] or doc["outcome"] != "completed":
        return result
    working = math.floor(payload * (100 - reserve) / COST)
    result["profile_verdict"] = "fits" if working >= doc["target_mbps"] else "insufficient_headroom"
    if doc["settings"]["profile"] != "custom":
        profiles = CATALOGUE["profiles"]
        limits = profiles["fixed"]
        if working < limits["min_mbps"]:
            return result
        result["fixed_range_mbps"] = [limits["min_mbps"], min(working, limits["max_mbps"])]
        result["eligible_profiles"] = [key for key, p in profiles.items()
                                       if "mbps" in p and math.ceil(p["mbps"]) <= working]
    result["recommended_mbps"] = working or None
    return result


def _value(value, unit=" Mbps"):
    if value is None:
        return "unavailable"
    return f"{value:.7g}{unit}"


def _quality(row):
    loss = _value(row["loss_percent"], "%")
    if row["lost_packets"] is not None:
        loss += f" ({row['lost_packets']} packets)"
    return f"{loss} loss · {_value(row['jitter_ms'], ' ms')} jitter"


def _worst(row):
    interval = row["worst_interval"]
    if not interval:
        return "Receiver interval unavailable"
    return (f"Worst {interval['start_s']:g} to {interval['end_s']:g} s · "
            f"{_value(interval['receiver_mbps'])} · {_quality(interval)}")


def summary(doc, reserve=_DEFAULT):
    """Short handover with the direction, limits, evidence and any relevant exclusions."""
    view = budget(doc, reserve)
    settings = doc["settings"]
    source = "Simulated · no network measurement"
    if "measurement" in doc:
        source = "Live synthetic load · " + doc["measurement"]["started_utc"]
    direction = doc["direction"].replace("_to_", " → ")
    lines = [
        f"AV path · {source}",
        f"{direction} · client at {settings['local']} · iPerf3 UDP {doc['iperf_direction']}",
        f"{settings['mode'].title()} · {settings['ceiling_mbps']} Mbps ceiling · "
        f"{doc['load_s']:g} s load · {reserve}% reserve + 5% AV allowance",
        f"{av.PROFILES[settings['profile']]} · target {doc['target_mbps']} Mbps",
    ]
    if doc["trials"]:
        row = doc["trials"][-1]
        lines.append(f"{row['phase'].title()} {row['observed_s']:g} s · {row['requested_mbps']} Mbps requested · "
                     f"{_value(row['sender_mbps'])} sent · {_value(row['receiver_mbps'])} received")
        lines.append(_quality(row))
        excluded = next((trial for trial in doc["trials"] if trial["status"] != "clean"), None)
        if excluded:
            lines.append(f"{excluded['requested_mbps']} Mbps {excluded['status']} · {_worst(excluded)}")
        elif row["reason"] != "All receiver checks passed.":
            lines.append(row["reason"])
    if doc["highest_clean_mbps"]:
        bound = " · ceiling reached, limit unknown" if doc["ceiling_reached_cleanly"] else ""
        lines.append(f"Highest clean 30 s request {_value(doc['highest_clean_mbps'])}{bound}")
    verdict = {
        "fits": "Target fits",
        "insufficient_headroom": "Insufficient headroom for the target",
        "reverse_only": "Reverse only. No forward recommendation",
        "failed": "No clean confirmation",
        "inconclusive": doc["outcome"].title(),
    }[view["profile_verdict"]]
    lines.append(f"{verdict} · working bitrate {_value(view['recommended_mbps'])}")
    if not doc["highest_clean_mbps"]:
        lines.append(doc["reason"][:200])
    if reserve != _DEFAULT:
        lines.append(f"Desktop budget only. Flow v1 keeps {_DEFAULT}% reserve in JSON.")
    lines.append("Unicast load only. Codec and multicast behaviour untested.")
    return "\n".join(lines)


def details(doc, reserve=_DEFAULT):
    """On-screen explanation and complete trial history for the selected reserve."""
    view = budget(doc, reserve)
    lines = [summary(doc, reserve), ""]
    if meta := doc.get("measurement"):
        lines.append(f"Client {meta['client_ip']} · peer {meta['peer_ip']} · "
                     f"data {meta['port']} · control {meta['control_port']} · receiver at {meta['supervised_by']}")
    else:
        lines.append("Offline example · " + av.SCENARIOS.get(doc["scenario"], doc["scenario"]))
    lines.extend([
        f"Highest clean 5 s probe {_value(doc['highest_clean_probe_mbps'])} (provisional)",
        f"Confirmed payload floor {_value(doc['confirmed_payload_mbps'])}",
        f"Headroom at target {_value(doc['headroom_percent'], '%')}",
    ])
    if len(doc["reason"]) > 200 or doc["highest_clean_mbps"]:
        lines.append(doc["reason"])
    if reserve != _DEFAULT:
        lines.append(f"Original Flow v1 working bitrate at {_DEFAULT}% reserve · {_value(doc['recommended_mbps'])}")
    if doc["settings"]["profile"] == "custom":
        lines.append("Generic bitrate only. No device or format recommendation.")
    elif doc["settings"]["reverse"]:
        lines.append("Test encoder to decoder separately to assess NVX settings.")
    elif fixed := view["fixed_range_mbps"]:
        lines.extend(["", "DM-NVX-363 pair · Pixel Perfect Processing",
                      f"Fixed · {fixed[0]} to {fixed[1]} Mbps within budget"])
        for key, profile in CATALOGUE["profiles"].items():
            if "mbps" in profile:
                label = "Fits" if key in view["eligible_profiles"] else "Over budget"
                lines.append(f"{label} · {profile['label']}")
        lines.extend([
            "Fixed 4K60 below 350 Mbps can give a black screen. Check the actual format separately.",
            "Adaptive follows input format. Variable depends on content, so budget for its peak.",
        ])
    elif doc["highest_clean_mbps"]:
        lines.append("No NVX setting fits. The working budget is below the 200 Mbps fixed minimum.")
    else:
        lines.append("No NVX setting recommended without a clean 30 s confirmation.")
    lines.extend([
        "",
        "Trials · requested / sent / received in Mbps",
    ])
    for row in doc["trials"]:
        lines.append(f"{row['phase'].title()} {row['observed_s']:g}/{row['duration_s']} s · {row['status']} · "
                     f"{row['requested_mbps']} / {_value(row['sender_mbps'], '')} / {_value(row['receiver_mbps'], '')}")
        lines.append(f"  {_quality(row)}")
        lines.append("  " + _worst(row))
        if row["reason"] != "All receiver checks passed.":
            lines.append("  " + row["reason"])
    lines.extend([
        "",
        "Pass requires ≥99% sent and received, ≥95% per full receiver interval, zero loss and ≤1 ms jitter.",
        f"Working Mbps = floor(confirmed payload × {100 - reserve} / {COST}). "
        "The payload floor uses the lowest request, sender or receiver rate across both clean trials.",
        "Throughput cannot establish picture quality, multicast delivery or switch queue behaviour.",
    ])
    return "\n".join(lines)
