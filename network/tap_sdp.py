"""Read the SDP text that describes a stream, as announced through SAP.

It comes from the network, so it is untrusted. Anything damaged or unfamiliar is left out.
"""

from ipaddress import IPv4Address
import re
from typing import NamedTuple

from network.tap_packets import clean

# RFC 3551 gives these numbers a fixed meaning, so an SDP can leave the format out.
_FIXED = {"10": "L16/44100/2", "11": "L16/44100/1", "33": "MP2T/90000"}
_NAMES = {"am824": "AES3", "h264": "H.264", "h265": "H.265", "jxsv": "JPEG XS", "mp2t": "MPEG-TS",
          "raw": "Raw video", "smpte291": "Ancillary data"}
_CLOCK = re.compile(r"ptp=IEEE1588-20\d\d:([0-9a-f]{2}(?:-[0-9a-f]{2}){7})", re.IGNORECASE)  # RFC 7273


class SourceFilter(NamedTuple):
    include: bool
    sources: frozenset[str]

    def accepts(self, source):
        return (source in self.sources) == self.include


class Stream(NamedTuple):
    name: str
    group: str
    port: int
    sender: str
    format: str
    clock: str  # The PTP leader it says it follows, as 16 hex digits.
    source_filter: SourceFilter | None = None


def is_multicast(address):
    try:
        return IPv4Address(address).is_multicast
    except ValueError:
        return False


def _number(text, highest):
    """Read a whole number from 1 to highest, or return 0."""
    value = int(text) if re.fullmatch(r"[0-9]{1,9}", text) else 0
    return value if value <= highest else 0


def _fields(lines):
    """The first value of each field. An attribute goes under its own name, such as a=ptime."""
    found = {}
    for line in lines:
        name, _, value = line.partition("=")
        if name == "a":
            kind, _, value = value.partition(":")
            name = f"a={kind}"
            if kind in ("rtpmap", "fmtp"):  # There is one for each payload type.
                payload, _, value = value.strip().partition(" ")
                name = f"{name} {payload}"
        if name == "a=source-filter":
            found.setdefault(name, []).append(value.split())
        else:
            found.setdefault(name, value.strip())
    return found


def _source_filter(part, session, group):
    for fields in part.get("a=source-filter", []) + session.get("a=source-filter", []):
        if len(fields) < 5 or fields[1:3] != ["IN", "IP4"] or fields[3] not in (group, "*"):
            continue
        if fields[0] not in ("incl", "excl"):
            continue
        try:
            addresses = [IPv4Address(value) for value in fields[4:]]
        except ValueError:
            continue
        if all(not ip.is_multicast and not ip.is_unspecified for ip in addresses):
            return SourceFilter(fields[0] == "incl", frozenset(fields[4:]))
    return None


def _format(kind, payload, part):
    coding = part.get(f"a=rtpmap {payload}") or _FIXED.get(payload, "")
    name, rate, channels = (coding.split("/") + ["", ""])[:3]
    text = [_NAMES.get(name.casefold(), clean(name, 24)) or clean(kind, 24).capitalize()]
    if kind == "audio" and _number(rate, 10_000_000):
        text += [f"{int(rate) / 1000:g} kHz", f"{_number(channels, 1024) or 1} ch"]
        if re.fullmatch(r"\d{1,3}(\.\d{1,4})?", part.get("a=ptime", "")):
            text.append(f"{float(part['a=ptime']):g} ms")
    elif kind == "video":
        detail = dict((key.strip(), value.strip()) for key, _, value in (
            item.partition("=") for item in part.get(f"a=fmtp {payload}", "").split(";")))
        width, height = (_number(detail.get(key, ""), 100_000) for key in ("width", "height"))
        if width and height:
            text.append(f"{width}×{height}" + ("i" if "interlace" in detail else ""))
        frames, _, share = detail.get("exactframerate", "").partition("/")
        if _number(frames, 1_000_000):
            text.append(f"{int(frames) / (_number(share, 1_000_000) or 1):.4g} fps")
    return ", ".join(text)


def describe(text):
    """Return what identifies a session, and its IPv4 multicast streams."""
    parts = [[]]
    for line in text[:8192].decode("utf-8", "replace").splitlines():
        if line.startswith("m="):
            parts.append([])
        parts[-1].append(line)
    session, *media = map(_fields, parts)
    # The user, session number and address stay the same when the description is updated.
    origin = session.get("o", "").split()
    if len(origin) < 6:
        return None, ()

    streams = []
    for part in media[:16]:
        words, place = part["m"].split(), (part.get("c") or session.get("c", "")).split()
        group = place[2].partition("/")[0] if len(place) > 2 else ""
        port = _number(words[1].partition("/")[0], 65535) if len(words) > 3 else 0
        if not port or not is_multicast(group):
            continue
        name = clean(session.get("s", "").strip("- ")) or "Unnamed stream"
        if len(media) > 1:
            name += f", {clean(part.get('a=mid', '') or words[0], 24)}"
        # Without a source filter, the session's own address is the best guide.
        rule = _source_filter(part, session, group)
        sender = origin[5]
        if rule and rule.include:
            sender = next(iter(rule.sources)) if len(rule.sources) == 1 else "Multiple sources"
        elif rule and not rule.accepts(sender):
            sender = "Unknown"
        clock = _CLOCK.search(part.get("a=ts-refclk") or session.get("a=ts-refclk", ""))
        streams.append(Stream(
            name, group, port, clean(sender, 45), _format(words[0], words[3], part),
            clock[1].replace("-", "").lower() if clock else "", rule))
    return (clean(origin[0]), clean(origin[1]), clean(origin[5])), tuple(streams)
