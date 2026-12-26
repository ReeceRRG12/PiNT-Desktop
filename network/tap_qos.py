"""Bounded DSCP evidence for one stream sender or Sync source. No frames retained."""

from collections import deque
from dataclasses import dataclass
from typing import NamedTuple


def marking(dscp):
    """Name a DSCP value, as observed at the capture port."""
    if dscp in (0, 46):
        return "EF (46)" if dscp else "None"
    low, high = dscp >> 3, dscp & 7
    return (f"CS{low} ({dscp})" if not high else
            f"AF{low}{high // 2} ({dscp})" if high % 2 == 0 and low in (1, 2, 3, 4) else str(dscp))


class Run(NamedTuple):
    start: float
    end: float
    mark: int
    packets: int


@dataclass(frozen=True)
class Priority:
    vlan: int | None
    source: str
    counts: tuple[tuple[int, int], ...]
    changes: int
    runs: tuple[Run, ...]
    group: str = ""
    port: int = 0
    version: int = 0
    domain: str = ""
    sender: str = ""

    @property
    def name(self):
        where = f"VLAN {self.vlan}" if self.vlan else "Untagged"
        target = (f"{self.group}:{self.port}" if self.group else
                  f"PTPv{self.version} domain {self.domain}   ID {self.sender}")
        return f"{where}   {self.source}   {target}"


class Marks:
    """Count every mark. Keep only the latest runs, even if every packet differs."""

    def __init__(self):
        self.counts = {}
        self.changes = self.packets = 0
        self.last = self.start = 0.0
        self.current = None
        self.closed = deque(maxlen=31)

    def add(self, mark, when):
        when = max(when, self.last)
        if mark != self.current:
            if self.current is not None:
                self.closed.append(Run(self.start, when, self.current, self.packets))
                self.changes += 1
            self.current, self.start, self.packets = mark, when, 0
        self.last = when
        self.packets += 1
        self.counts[mark] = self.counts.get(mark, 0) + 1

    @property
    def summary(self):
        return changes(self.changes) if self.changes else marking(self.current)

    def result(self, vlan, source, **key):
        runs = (*self.closed, Run(self.start, self.last, self.current, self.packets))
        return Priority(vlan, source, tuple(self.counts.items()), self.changes, runs, **key)


def changes(number):
    return f"{number:,} change" + ("" if number == 1 else "s")


def label(mark):
    return marking(mark) if mark else "Unmarked (0)"


def lines(items, *, limit=64, runs=32):
    """Times run to the first different packet, or to the last observed packet."""
    out = []
    for item in sorted(items, key=lambda item: -item.changes)[:limit]:
        out.append(item.name)
        counts = "   ·   ".join(f"{label(mark)} × {count:,}" for mark, count in item.counts)
        out.append(f"{changes(item.changes)}   ·   {counts}")
        if item.changes:
            recent = item.runs[-runs:]
            if len(recent) <= item.changes:
                out.append(f"  Latest {len(recent)} intervals shown")
            for run in recent:
                out.append(f"  +{run.start:.3f} to +{run.end:.3f} s    {label(run.mark)}    "
                           f"{run.packets:,} packets")
        out.append("")
    if len(items) > limit:
        out.append(f"{len(items) - limit} more sources omitted.")
    return out


LIMIT = ("Only markings arriving here are visible. They cannot identify a switch that changed them "
         "or show how packets were queued. Software can send unmarked traffic.")
