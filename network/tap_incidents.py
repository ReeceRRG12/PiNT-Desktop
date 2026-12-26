"""One local monotonic timeline shared by the independent Tap capture sockets."""

from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import NamedTuple

WINDOW = 10
AV_LIMIT = 64
_NAMES = {"listen": "Clock and IGMP listener", "scan": "Stream list only",
          "check": "Stream check", "watch": "Passive watch"}
# Only fixed phrases, relative times and numeric counts may go into a shared incident.
_SAFE = {"leader": "Clock leader activity", "quiet": "Clock leader went quiet",
         "sync": "Missing Sync numbers", "repair": "Late packet filled a gap",
         "query": "IGMP query", "dscp": "Media DSCP changed", "clock_mark": "Sync DSCP changed",
         "loss": "Missing RTP numbers", "mpeg": "MPEG numbering breaks",
         "restart": "Sequence restarted", "silence": "Stream interruption",
         "gap": "Gap between packets", "resume": "Stream resumed", "drops": "Local capture drops",
         "unknown": "Drop counter unavailable", "first": "First media packet",
         "limited": "Evidence incomplete", "join": "Listener join failed",
         "stop": "Capture ended unexpectedly", "clock": "First Sync seen"}


def av_note(periods, origin="listener start"):
    if not periods:
        return ""
    spans = ", ".join(f"{a:+.3f} to {b:+.3f} s" for a, b in periods)
    limit = f" (latest {AV_LIMIT} per listener)" if len(periods) >= AV_LIMIT else ""
    return f"Synthetic AV test{limit}   {spans} from {origin}. Repeat under normal show conditions."


class Event(NamedTuple):
    at: float
    kind: str
    detail: str
    count: int


class Track:
    """Coverage and changes on a single socket. Only its worker records packets."""

    def __init__(self, journal, kind, link, now, counter, target):
        self.journal, self.kind, self.link = journal, kind, link
        self.started, self.ended, self.target = now, None, target
        self.utc = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        self.drops = None if counter is None else 0
        self.known_drops = 0
        self._counter, self._polled = counter, now
        self.events = deque(maxlen=512)
        # Preserve local capture failures even when the ordinary event ring rolls over.
        self.failures = deque(maxlen=128)
        self._rates = {}
        self.trimmed = None
        # Keep numbered and unnumbered evidence distinct at the edges of a mark.
        self.observations = (deque(maxlen=120), deque(maxlen=120))
        self._av = deque(maxlen=AV_LIMIT)

    def _overlaps(self, left, right):
        # Under the journal lock. Clip the test window to the actual listener coverage.
        if self.ended is not None:
            right = min(right, self.ended)
        for start, end in self._av:
            a, b = max(left, start), min(right, end) if end is not None else right
            if a < b:
                yield a, b

    def av_periods(self, now):
        with self.journal.lock:
            return tuple((a - self.started, b - self.started) for a, b in self._overlaps(self.started, now))

    def observed(self, now, numbered):
        # Retain both edges of each short burst. A mark can cut through it.
        with self.journal.lock:
            spans = self.observations[bool(numbered)]
            if not spans or not 0 <= now - spans[-1][0] < 0.25:
                spans.append([now, now])
            else:
                spans[-1][1] = max(now, spans[-1][1])

    def poll(self, now, counter):
        """Return the increase, if known. Never turn a reset into negative loss."""
        previous, last = self._counter, self._polled
        self._counter, self._polled = counter, now
        if previous is None or counter is None or counter < previous:
            if self.drops is not None:
                self.add(now, "unknown", "Capture drop counter reset or became unavailable")
            self.drops = None
            return None
        delta = counter - previous
        if delta:
            self.known_drops += delta
            if self.drops is not None:
                self.drops += delta
            self.add(now, "drops", f"{delta:,} local capture drops in the preceding {now - last:.2f} s", delta)
        return delta

    def add(self, now, kind, detail, count=0):
        # Keep a flapping source from crowding out the drop counters or growing a report.
        if kind in ("clock", "query", "leader", "sync", "repair", "loss", "mpeg", "dscp", "clock_mark", "restart"):
            bucket = int(now * 4)
            previous, count_in_bucket = self._rates.get(kind, (None, 0))
            if previous != bucket:
                count_in_bucket = 0
            if count_in_bucket >= 5:
                return
            self._rates[kind] = bucket, count_in_bucket + 1
            if count_in_bucket == 4:
                kind, detail, count = "limited", "Rapid changes. Some events omitted.", 0
        with self.journal.lock:
            if self.ended is not None:
                return
            if len(self.events) == self.events.maxlen:
                self.trimmed = self.events[0].at
            event = Event(now, kind, detail, count)
            if kind in ("drops", "unknown"):
                self.failures.append(event)
            self.events.append(event)

    def finish(self, now):
        with self.journal.lock:
            if self.ended is None:
                self.ended = now


@dataclass(frozen=True)
class Incident:
    stamp: str
    remaining: float
    coverage: tuple
    events: tuple
    excluded: bool
    av_periods: tuple = ()

    def text(self, *, brief=False, redacted=False):
        title = "Marked dropout" if redacted else f"Dropout marked at {self.stamp}"
        lines = [f"{title}   ·   10 s before and after"]
        if self.av_periods:
            lines.append(av_note(self.av_periods, "dropout mark"))
        if self.remaining:
            lines.append(f"Post-mark window still open for {self.remaining:.1f} s.")
        kinds = {event.kind for _, event in self.events}
        highlights = [_SAFE[k] for k in ("drops", "sync", "loss", "silence", "mpeg", "dscp", "clock_mark",
                                          "leader", "quiet", "repair", "limited") if k in kinds]
        if highlights:
            lines.append("   ·   ".join(highlights))
        if "drops" in kinds:
            lines.append("Local capture dropped packets. Network loss cannot be confirmed.")
            next_check = "Reduce laptop load and repeat while comparing receiver counters."
        elif kinds & {"loss", "sync", "mpeg", "gap", "silence"}:
            lines.append("A delivery gap was observed. Late arrivals may repair missing numbers.")
            next_check = "Compare the receiver error count and a capture closer to the sender."
        elif "dscp" in kinds or "clock_mark" in kinds:
            next_check = "Compare the same source at the sending port and check the QoS policy."
        elif "leader" in kinds or "quiet" in kinds:
            next_check = "Compare the clock leader and sync status in Dante Controller."
        else:
            next_check = "Watch the affected stream and compare the receiver log at the next dropout."
        lines.append(f"Next check  ·  {next_check}")
        lines.append("Events at one port cannot establish cause or switch queue behaviour.")
        if self.excluded:
            lines.append("Other adapter or address excluded from this window.")
        lines.append("")
        for role, label in (("listen", "Clock and IGMP listener"), ("media", "Stream check or watch")):
            runs = [item for item in self.coverage if item[0] == role or
                    (role == "media" and item[0] in ("check", "watch"))]
            if not runs:
                lines.append(f"{label} inactive. No evidence.")
        for kind, start, end, target, drops_known, seen, numbered, limited in self.coverage:
            name = _NAMES[kind] + (" " + target if target and not redacted else "")
            note = "" if drops_known else " · local drop count unavailable"
            if not seen:
                note += " · no Sync seen" if kind == "listen" else " · no stream evidence"
            elif not numbered and kind in ("check", "watch"):
                note += " · packet loss unavailable"
            if limited:
                note += " · earlier events omitted"
            lines.append(f"{name}   {start:+.2f} to {end:+.2f} s{note}")
        lines.append("Outside these intervals evidence is unavailable.")
        if not self.events:
            lines.append("No recorded changes in the window.")
        events = self.events
        if brief and len(events) > 10:
            events = sorted(sorted(events, key=lambda row: (row[1].kind != "drops", abs(row[1].at)))[:10],
                            key=lambda row: row[1].at)
            lines.append(f"Showing 10 of {len(self.events)} events.")
        if events:
            lines.append("")
        for name, event in events:
            detail = event.detail
            if redacted:
                detail = _SAFE.get(event.kind, "Observation")
                if event.count:
                    detail += f" ({event.count:,})"
            channel = "Listener" if name == "listen" else _NAMES[name]
            lines.append(f"{event.at:+.3f} s   {channel}   {detail}")
        return "\n".join(lines)


class Journal:
    """One per adapter selection. Freeze completed windows independently of later checks."""

    def __init__(self, *, av_active=False):
        self.av_active = av_active
        self.lock = Lock()
        self._tracks = []
        self._marks = deque(maxlen=5)

    def av_period(self, active, now):
        """Bracket a live AV session, even when listening starts or stops part way through it."""
        with self.lock:
            if active == self.av_active:
                return
            self.av_active = active
            for track in self._tracks:
                if track.kind == "listen" and track.ended is None:
                    if active:
                        track._av.append((max(track.started, now), None))
                    else:
                        track._av[-1] = (track._av[-1][0], now)

    def begin(self, kind, link, now, counter, target=""):
        track = Track(self, kind, link, now, counter, target)
        with self.lock:
            if len(self._tracks) >= 16:
                self._tracks.remove(next((t for t in self._tracks if t.ended is not None), self._tracks[0]))
            if self.av_active and kind == "listen":
                track._av.append((now, None))
            self._tracks.append(track)
        return track

    def mark(self, now, link=None):
        stamp = datetime.now().astimezone().isoformat(sep=" ", timespec="milliseconds")
        with self.lock:
            self._marks.appendleft([now, stamp, link, None])

    def incidents(self, now):
        with self.lock:
            return tuple(self._read(marker, now) for marker in self._marks)

    def _read(self, marker, now):
        at, stamp, link, frozen = marker
        if frozen:
            return frozen
        left, right = at - WINDOW, min(now, at + WINDOW)
        coverage, events, periods, excluded = [], [], [], False
        for track in self._tracks:
            first = max(track.started, left)
            last = min(track.ended if track.ended is not None else now, right)
            if first > last:
                continue
            if link is None:
                link = marker[2] = track.link
            if track.link != link:
                excluded = True
                continue
            periods.extend((a - at, b - at) for a, b in track._overlaps(first, last))
            samples = [numbered for numbered, spans in enumerate(track.observations)
                       if any(left <= start <= right or left <= end <= right for start, end in spans)]
            seen = track.kind == "scan" or bool(samples)
            coverage.append((track.kind, first - at, last - at, track.target, track.drops is not None,
                             seen, any(samples), track.trimmed is not None and track.trimmed >= left))
            history = [e for e in track.events if e.kind not in ("drops", "unknown")]
            events.extend((track.kind, e._replace(at=e.at - at)) for e in (*history, *track.failures)
                          if left <= e.at <= right)
        events.sort(key=lambda row: row[1].at)
        if len(events) > 256:
            events.sort(key=lambda row: (row[1].kind not in ("drops", "unknown", "silence", "sync", "loss"),
                                         row[1].kind != "drops", abs(row[1].at)))
            events = sorted(events[:255], key=lambda row: row[1].at)
            events.insert(0, (events[0][0], Event(events[0][1].at, "limited", "Some events omitted", 0)))
        result = Incident(stamp, at + WINDOW - right, tuple(coverage), tuple(events), excluded, tuple(periods))
        if not result.remaining:
            marker[3] = result
        return result
