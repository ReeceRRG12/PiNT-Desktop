"""Traffic controls and graphs for PiNT Listener. Render immutable samples only."""

import tkinter as tk

import customtkinter as ctk

from gui import theme, widgets
from network.listener_traffic import CLASSES, HISTORY, Thresholds


COLOURS = (theme.WARNING, theme.ACCENT, "#95B7FA")
ARP_ONLY = "ARP only"
WITH_TRAFFIC = "ARP + visible traffic"


def _amount(value):
    for scale, unit in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        if value >= scale:
            return f"{value / scale:.2f} {unit}"
    return f"{value:.1f}"


def _share(value):
    return "No packets" if value is None else f"{value:.1f}%"


def _change(row):
    if row.baseline is None:
        return "Learning"
    return f"{row.pps - row.baseline:+,.1f}"


def _ranked(rows):
    return "   ·   ".join(f"{r.name or 'Remainder'} ({r.packets:,})" for r in rows)


def details(window):
    lines = []
    for kind, row in zip(CLASSES, window.readings):
        if row.packets:
            lines.append(f"{kind}   ·   {_ranked(row.sources)}")
            lines.append(_ranked(row.protocols))
            if row.limited:
                lines.append("Source limit reached. Later sources are grouped in the remainder.")
    return "\n".join(lines) or "No packets in this interval."


def incidents(report):
    traffic = report.traffic
    lines = []
    for event in traffic.incidents:
        row = event.reading
        end = "Unresolved" if event.end is None else f"Recovered at +{event.end - report.started:.1f} s"
        baseline = "Learning" if row.baseline is None else f"{row.baseline:,.1f} packets/s"
        complete = event.quality == "Complete"
        least = "" if complete else "at least "
        lines.append(f"{event.kind}   ·   {report.interface}   ·   {end}\n"
                     f"From +{event.start - report.started:.1f} s until detection at "
                     f"+{event.detected - report.started:.1f} s ({event.detected - event.start:.1f} s). "
                     f"At detection, {least}{row.pps:,.1f} packets/s, {least}{row.bps:,.0f} bits/s, "
                     f"{_share(row.share)} of {'' if complete else 'the '}packets"
                     f"{'' if complete else ' that were counted'}. Limit met at detection   ·   {event.reason}\n"
                     f"Baseline   ·   {baseline}   ·   "
                     + ("Complete at detection" if complete else f"Incomplete at detection ({event.quality})")
                     + (". Later evidence interrupted" if event.interrupted else "")
                     + "\nSources   ·   " + _ranked(row.sources)
                     + ("   ·   Source limit reached" if row.limited else ""))
    if traffic.discarded:
        lines.append(f"{traffic.discarded:,} older incidents replaced.")
    return "\n\n".join(lines) or "No sustained threshold crossing recorded."


def graph(canvas, windows):
    """Stack the three disjoint classes. Width is elapsed time, gaps are hatched."""
    canvas.delete("all")
    px = theme.px
    width = canvas.winfo_width()
    if width < px(190):
        return
    font = theme.tk_font(11)
    if not windows:
        canvas.create_text(width / 2, px(85), text="Waiting for the first interval…", fill=theme.FG_DIM, font=font)
        return
    left, right = px(75), width - px(12)
    end = windows[-1].end
    span = max(10, end - windows[0].start)

    def x(t):
        return right - (end - t) / span * (right - left)

    for top, key, title in ((12, "pps", "Packets/s"), (99, "bps", "Bits/s")):
        floor = px(top + 60)
        high = max((sum(getattr(r, key) for r in w.readings) for w in windows
                    if "Timing gap" not in w.problems), default=0)
        canvas.create_text(px(10), px(top + 6), text=title, anchor="w", fill=theme.FG, font=font)
        canvas.create_text(px(10), px(top + 24), text=_amount(high), anchor="w", fill=theme.FG_DIM, font=font)
        for y in (px(top), px(top + 30), floor):
            canvas.create_line(left, y, right, y, fill=theme.DIVIDER)
        for w in windows:
            a, b = x(w.start), x(w.end)
            if w.problems:
                canvas.create_rectangle(a, px(top), b, floor, fill=theme.DIVIDER, outline="")
                if "Timing gap" in w.problems:
                    canvas.create_line(a, floor, b, px(top), fill=theme.FG_DIM)
                    continue
            y = floor
            for row, colour in zip(w.readings, COLOURS):
                height = px(60) * getattr(row, key) / (high or 1)
                if height > 0:
                    canvas.create_rectangle(a, y - height, b, y, fill=colour, outline="")
                y -= height
            if w.problems:
                canvas.create_line(a, floor, b, px(top), fill=theme.FG)
    for where, text, anchor in ((left, f"{span:.0f} s earlier", "w"), (right, "Latest interval", "e")):
        canvas.create_text(where, px(174), anchor=anchor, text=text, font=font, fill=theme.FG_DIM)


class TrafficPane:
    def __init__(self, parent):
        self.frame = ctk.CTkFrame(parent, fg_color="transparent")
        self._scroll = body = widgets.scroll_area(self.frame)
        body.pack(fill="both", expand=True)
        self._windows = ()
        self._last = self._partial = None

        def line(colour=theme.FG_MUTED, size=12):
            item = ctk.CTkLabel(body, text="", anchor="w", justify="left", height=20,
                                font=theme.font(size), text_color=colour, wraplength=460)
            item.pack(fill="x", pady=(4, 3))
            widgets.wrap_to(item, body, 8)
            return item

        self._summary = line(theme.FG, 13)
        table = widgets.card(body)
        table.pack(fill="x", pady=(4, 0))
        self._cells = []
        for col, title in enumerate(("Observed", "Packets/s", "Bits/s", "Packet share", "Δ packets/s")):
            table.grid_columnconfigure(col, weight=1)
            ctk.CTkLabel(table, text=title, anchor="w", text_color=theme.FG_DIM, height=23,
                         font=theme.font(12)).grid(row=0, column=col, sticky="ew", padx=8, pady=(6, 0))
        for i, (kind, colour) in enumerate(zip(CLASSES, COLOURS), 1):
            cells = []
            for j in range(5):
                cell = ctk.CTkLabel(table, text=kind if not j else "", anchor="w", height=21,
                                    text_color=colour if not j else theme.FG, font=theme.font(12, "bold"))
                cell.grid(row=i, column=j, sticky="ew", padx=8)
                if j:
                    cells.append(cell)
            self._cells.append(cells)
        self._graph = tk.Canvas(table, height=theme.px(186), width=1, background=theme.PANEL,
                                borderwidth=0, highlightthickness=0)
        self._graph.grid(row=4, column=0, columnspan=5, sticky="ew", padx=5, pady=(4, 8))
        self._graph.bind("<Configure>", lambda _: graph(self._graph, self._windows))
        self._quality = line()
        widgets.heading(body, "Suspected storms", pady=(10, 0))
        self._limits = line()
        self._events = line(theme.FG)
        widgets.heading(body, "Top sources and protocols by packet count", pady=(12, 0))
        self._sources = line(theme.FG)
        self._tail = line(theme.FG_DIM)

    def clear(self):
        self._last = self._partial = None
        self._windows = ()
        self._graph.delete("all")
        self._scroll._parent_canvas.yview_moveto(0)
        for line in (self._summary, self._quality, self._limits, self._events, self._sources, self._tail):
            line.configure(text="")
        for cells in self._cells:
            for cell in cells:
                cell.configure(text="")

    def render(self, report):
        traffic = report.traffic
        window = traffic.windows[-1] if traffic.windows else traffic.partial
        if window is None:
            self._summary.configure(text="Waiting for the first interval…")
            return
        if self._last is window and self._partial is traffic.partial:
            return
        self._last, self._partial = window, traffic.partial
        self._windows = traffic.windows
        active = [e.kind for e in traffic.incidents if e.end is None]
        label = "Suspected storm   ·   " + ", ".join(active) + "   ·   " if active else ""
        totals = [_amount(sum(getattr(row, key) for row in window.readings)) for key in ("pps", "bps")]
        lower = "≥ " if window.lower_bound else ""
        self._summary.configure(text=f"{label}{report.interface}   ·   "
                                     f"+{window.start - report.started:.1f} to +{window.end - report.started:.1f} s"
                                     f"   ·   {totals[0]} packets/s   ·   {lower}{totals[1]} bits/s   ·   {window.quality}",
                                text_color=theme.WARNING if active or window.problems else theme.FG)
        for row, cells in zip(window.readings, self._cells):
            bits = ("≥ " if window.lower_bound else "") + _amount(row.bps)
            for cell, value in zip(cells, (_amount(row.pps), bits, _share(row.share), _change(row))):
                cell.configure(text=value)
        graph(self._graph, self._windows)
        quality = ("Share of packets seen on this adapter. Δ compares the quiet baseline. "
                   f"Showing {len(self._windows)} of up to {HISTORY} intervals. "
                   f"Stripes mark incomplete samples ({traffic.incomplete} this run). "
                   "Gaps are blank. No application packet queue.")
        if traffic.partial is not None:
            quality += (" Last partial interval included in the CSV only." if self._windows
                        else " Only a partial interval was captured. No graph or alert decision.")
        self._quality.configure(text=quality)
        limits = traffic.limits
        self._limits.configure(text=f"Broadcast or multicast for {limits.seconds} s with at least "
                                    f"{limits.minimum:,} class packets per interval. "
                                    + " or ".join(f"{n:,} {unit}" for n, unit in
                                                  ((limits.pps, "packets/s"), (limits.bps, "bits/s"),
                                                   (limits.share, "% of packets")) if n)
                                    + ". Sustained recovery requires all enabled measures below 80% of their limits.")
        self._events.configure(text=incidents(report))
        self._sources.configure(text=details(window))
        self._tail.configure(text="Latest interval only. Check switch counters and compare another capture point "
                                  "before inferring a loop or a wider network problem.")


def edit_thresholds(root, limits, accept, cancel):
    """Local to this Listener tab. No silent persistence or changes during capture."""
    win = ctk.CTkToplevel(root)
    win.title("Suspected storm thresholds for the next run")
    win.configure(fg_color=theme.BG)
    win.transient(root)
    widgets.open_over(win, root, 540, 450)
    win.protocol("WM_DELETE_WINDOW", cancel)
    win.bind("<Escape>", lambda _: cancel())
    widgets.heading(win, "Broadcast and multicast", padx=20, pady=(16, 4))
    widgets.description(win, "Each class is checked separately. Set a rate or share to zero to disable it. "
                             "At least one enabled limit must be met throughout the duration.")
    form = ctk.CTkFrame(win, fg_color="transparent")
    form.pack(fill="x", padx=24)
    form.grid_columnconfigure(0, weight=1)
    fields = {}
    for i, (key, name) in enumerate((
            ("pps", "Packets per second"), ("bps", "Bits per second"),
            ("share", "Share of observed packets (%)"), ("minimum", "Minimum class packets per interval"),
            ("seconds", "Sustained and recovery time (seconds)"))):
        ctk.CTkLabel(form, text=name, anchor="w", text_color=theme.FG,
                     font=theme.font(13)).grid(row=i, column=0, sticky="w")
        box = fields[key] = widgets.entry(form, width=136, height=32)
        box.insert(0, str(getattr(limits, key)))
        box.grid(row=i, column=1, pady=4)
    warning = ctk.CTkLabel(win, text="", anchor="w", justify="left", height=22,
                           font=theme.font(12), text_color=theme.WARNING, wraplength=460)
    warning.pack(fill="x", padx=24, pady=6)

    def apply():
        try:
            values = {}
            for key, field in fields.items():
                raw = field.get().strip()
                if not 1 <= len(raw) <= 13 or not raw.isascii() or not raw.isdecimal():
                    field.focus_set()
                    raise ValueError("Use whole numbers only, without separators.")
                values[key] = int(raw)
            new = Thresholds(**values)
        except ValueError as exc:
            warning.configure(text=str(exc))
            return
        accept(new)

    def defaults():
        for key, box in fields.items():
            box.delete(0, "end")
            box.insert(0, str(getattr(Thresholds(), key)))
        warning.configure(text="")

    bottom = ctk.CTkFrame(win, fg_color="transparent")
    bottom.pack(side="bottom", fill="x", pady=16, padx=20)
    widgets.secondary_button(bottom, "Defaults", defaults).pack(side="left")
    widgets.primary_button(bottom, "Apply", apply).pack(side="right")
    widgets.secondary_button(bottom, "Cancel", cancel).pack(side="right", padx=8)
    win.bind("<Return>", lambda _: apply())
    win.grab_set()
    return win
