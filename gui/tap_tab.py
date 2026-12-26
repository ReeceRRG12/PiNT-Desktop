"""PiNT Tap: the IGMP querier, PTP clocks, Dante devices and multicast streams at one switch port."""

from datetime import datetime
from time import monotonic

import customtkinter as ctk

from gui import motion, theme, widgets
from gui.history import History
from gui.interface_picker import get_iface_display
from gui.tap_compare import Comparison, evidence_text
from network import tap_qos, tap_snapshots, tap_streams
from network.tap_checks import PortScan, StreamCheck, StreamWatch
from network.tap_incidents import Journal, Track, av_note
from network.tap_listener import Listener
from network.tap_state import QUERY_WAIT, Card, report, span

_VIEWS = {"Overview": "Overview", "Streams": "Streams", "Clocks": "Clocks", "Querier": "Querier",
          "Priority": "Priority", "Incidents": "Incidents", "Compare": "Compare"}
_COLOURS = {"good": theme.SUCCESS, "warn": theme.WARNING, "bad": theme.ERROR, "dim": theme.FG_HINT}
_TICK, _CHECK_TICK = 500, 200
_IDLE = Card("Ready to listen",
             "PiNT joins the clock and announcement groups and asks Dante devices for their names. It changes no "
             f"settings. Allow {span(QUERY_WAIT)} for a querier to appear.")
_UNCHECKED = Card("Not checked", level="dim")
_STREAM_IDLE = Card("Check a stream, or list what arrives",
                    "Select a row or enter an address. Check stream can join a quiet group. Use a spare port. "
                    "Watch only measures traffic already arriving here.")
_CLOCK_HELP = ("Each clock domain should have one leader. AES67 adds a PTPv2 leader beside the PTPv1 one, "
               "so one of each is normal.")
_QUERIER_HELP = ("With IGMP snooping on, each VLAN needs one querier to keep multicast flowing. A querier cannot "
                 "be asked directly. A nudge joins and leaves a spare group, which should make it check that group.")


class TapTab:
    def __init__(self, parent, root, app_state, indicator=lambda listening: None):
        self._root, self._state, self._indicator = root, app_state, indicator
        self._listener = self._check = self._flows = self._timer = None
        self._refused = None  # Why the last check did not start. It stays until the next one does.
        self._rows, self._names = {}, {}
        self._unbuilt = parent
        self._journal = Journal()
        self._incidents = ()
        self._closing = self._scan = self._media = self._comparison = None
        self._previous_samples = {}

    def av_period(self, active: bool):
        """Called on the UI thread for live AV tests, including cancellation and teardown."""
        self._journal.av_period(active, monotonic())
        if self._listener:
            self._render()

    def _av_periods(self):
        track = getattr(self._listener, "track", None)
        return track.av_periods(monotonic()) if isinstance(track, Track) else ()

    def on_show(self):
        """Build the page when it is first opened, so it does not slow down the launch."""
        if self._unbuilt is not None:
            parent, self._unbuilt = self._unbuilt, None
            self._build(parent)
            self._show("Overview")
            self._render()

    # ── Layout ────────────────────────────────────────────────────────────────

    def _build(self, parent):
        panel = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        panel.pack(fill="both", expand=True, padx=theme.EDGE)
        self._tabs = widgets.Tabs(panel, _VIEWS, self._show)
        self._tabs.pack(fill="x", pady=(0, 14))
        self._progress = self._tabs.line

        footer = widgets.card(panel)
        footer.pack(side="bottom", fill="x", pady=(12, 0))
        self._start_btn = widgets.primary_button(footer, "Start listening", self._start, width=130)
        self._start_btn.pack(side="right", padx=(0, 10), pady=10)
        self._stop_btn = widgets.secondary_button(footer, "Stop", self._stop, width=130, text_color=theme.ERROR)
        self._copy_btn = widgets.secondary_button(footer, "Copy for IT", self._copy, width=104)
        self._copy_btn.pack(side="right", padx=10)
        self._mark_btn = widgets.secondary_button(footer, "Mark dropout", self._mark, width=118,
                                                   text_color=theme.WARNING)
        self._mark_btn.pack(side="right")
        self._status = widgets.toolbar_status(footer, "Not listening")
        self._status.pack_configure(padx=(16, 8), pady=16)

        body = ctk.CTkFrame(panel, fg_color="transparent", corner_radius=0)
        body.pack(fill="both", expand=True)
        self._pages = {name: ctk.CTkFrame(body, fg_color="transparent", corner_radius=0) for name in _VIEWS}
        self._build_overview(self._pages["Overview"])
        self._build_streams(self._pages["Streams"])
        self._build_clocks(self._pages["Clocks"])
        self._build_querier(self._pages["Querier"])
        self._build_priority(self._pages["Priority"])
        self._timeline = self._evidence(self._pages["Incidents"], "Latest five dropouts   ·   Newest first")
        self._comparison = Comparison(self._pages["Compare"], self._capture, self._redacted, self._clear)

    @staticmethod
    def _above_table(page, tools=None):
        # Leave room for a row even when the Flow banner and synthetic test period are visible.
        results = widgets.scroll_area(page)
        results.pack(fill="x", pady=8 if tools else 0)

        def fit(_event):
            space = page.winfo_height() - theme.px(96)
            if tools:
                space -= tools.winfo_height() + theme.px(16)
            height = max(theme.px(38), min(results.winfo_reqheight(), space))
            results.configure(height=height / results._get_widget_scaling())

        for area in (results, results.master, page):
            area.bind("<Configure>", fit, add="+")
        return results

    def _build_overview(self, page):
        results = self._above_table(page)
        self._verdict = self._card(results, size=20)
        self._verdict[0].pack(fill="x")
        # The colour of the result, along the edge of its card.
        self._edge = ctk.CTkFrame(self._verdict[0], width=4, corner_radius=2, fg_color=theme.DIVIDER)
        self._edge.place(x=0, rely=0.5, relheight=0.56, anchor="w")
        row, self._cards = self._card_row(results, "IGMP querier", "Clock leader", "Clock delivery", "Dante devices")
        row.pack(fill="x", pady=10)
        self._device_tree = self._table(page, [
            ("device", "Device", 210), ("address", "Address", 140), ("model", "Model", 270), ("clock", "Clock", 190)],
            "Dante devices appear here while PiNT listens")

    def _build_streams(self, page):
        tools = widgets.card(page)
        tools.pack(fill="x")
        row = ctk.CTkFrame(tools, fg_color="transparent", corner_radius=0)
        row.pack(fill="x", padx=12, pady=(10, 4))
        self._address = widgets.field(row, "Multicast address", widgets.entry, width=140,
                                      placeholder_text="239.69.1.20")
        self._port = widgets.field(row, "Port", widgets.entry, width=62, placeholder_text="Any")
        self._vlan = widgets.field(row, "VLAN", widgets.entry, width=86, placeholder_text="Any")
        self._check_btn = widgets.primary_button(row, "Check stream", self._check_stream, width=110)
        self._check_btn.pack(side="left", anchor="s")
        self._watch_btn = widgets.secondary_button(row, "Watch 2 min", self._watch_stream, width=108)
        self._watch_btn.pack(side="left", padx=6, anchor="s")
        self._scan_btn = widgets.secondary_button(row, "List streams", self._scan_port, width=105)
        self._scan_btn.pack(side="right", anchor="s")
        self._label(tools, 12, theme.FG_DIM, text="Check may join for 10 s of measurement. "
                    "Watch and List only listen.").pack(fill="x", padx=14, pady=(0, 8))

        results = self._above_table(page, tools)
        self._found = self._card(results, size=17)
        self._found[0].pack(fill="x")
        self._share = widgets.SignalLine(self._found[0], 1, theme.PANEL)
        self._share.pack(fill="x", padx=18, pady=(0, 8))
        self._facts = ctk.CTkFrame(self._found[0], fg_color="transparent", corner_radius=0)
        self._fact_labels = []
        for column in range(6):
            self._facts.grid_columnconfigure(column, weight=1, uniform="fact")
            box = ctk.CTkFrame(self._facts, fg_color="transparent", corner_radius=0)
            labels = (self._label(box, 12, theme.FG_DIM), self._label(box, 15, theme.FG, "bold"),
                      self._label(box, 12, theme.FG_DIM))
            for label in labels:
                label.pack(fill="x")
                widgets.wrap_to(label, box, 6)
            box.grid(row=0, column=column, sticky="new", padx=(0, 4))
            self._fact_labels.append(labels)

        self._stream_tree = self._table(page, [
            ("stream", "Stream", 165), ("address", "Address", 144), ("sender", "Sent by", 114),
            ("format", "Format", 198), ("rate", "Arriving", 92), ("clock", "Clock", 135),
            ("heard", "Announced", 92), ("vlan", "VLAN", 84)],
            "Announced streams appear here while PiNT listens")
        self._scanned = [*self._stream_tree["columns"]]
        self._stream_tree.configure(displaycolumns=[name for name in self._scanned if name != "rate"])
        self._stream_tree.bind("<<TreeviewSelect>>", self._choose, add="+")

    def _build_clocks(self, page):
        # The table goes last, so a short window shrinks it instead of hiding the rest.
        self._help(page, _CLOCK_HELP)
        beats = widgets.card(page)
        beats.pack(fill="x", pady=(0, 10))
        title = ctk.CTkFrame(beats, fg_color="transparent", corner_radius=0)
        title.pack(fill="x", padx=18, pady=(10, 4))
        self._label(title, 12, theme.FG_DIM, text="Clock messages").pack(side="left")
        self._beat_note = self._label(title, 12, theme.FG_DIM)
        self._beat_note.pack(side="right")
        self._beats = History(beats, height=44)
        self._beats.pack(fill="x", padx=18, pady=(0, 12))
        self._changes = widgets.TextArea(page, height=92, text_color=theme.FG_DIM, font=theme.font(12),
                                         border_spacing=8, state="disabled")
        self._changes.pack(side="bottom", fill="x")
        self._label(page, 13, theme.FG, "bold", "Leader changes").pack(side="bottom", fill="x", pady=(10, 6))
        self._clock_tree = self._table(page, [
            ("clock", "Clock", 110), ("leader", "Leader", 160), ("address", "Address", 120),
            ("rank", "Rank", 190), ("followers", "Followers", 90), ("status", "Status", 220),
            ("identity", "Clock ID", 180), ("missed", "Missed", 105), ("mark", "Priority mark", 110)],
            "Clock leaders appear here while PiNT listens")
        # Keep a conflict in sight on a narrow window.
        self._clock_tree.configure(displaycolumns=(
            "clock", "leader", "status", "missed", "mark", "address", "rank", "followers", "identity"))

    def _build_priority(self, page):
        self._help(page, tap_qos.LIMIT)
        self._media_marks, self._sync_marks = [
            self._evidence(page, title) for title in ("Media DSCP", "PTP Sync DSCP")]

    def _evidence(self, page, title):
        self._label(page, 14, theme.ACCENT, "bold", title).pack(fill="x", pady=(2, 6))
        area = widgets.TextArea(page, height=72, border_spacing=12, state="disabled")
        area.pack(fill="both", expand=True, pady=(0, 10))
        return area

    def _show_priority(self, view, finding):
        for area, worker, items, origin, empty in (
                (self._media_marks, self._media or self._check, finding.priorities, "first measured packet",
                 "Check a stream to measure its priority marks."),
                (self._sync_marks, self._listener, view.priorities if view else (), "start of listening",
                 "No Sync messages recorded. Start listening to check the clocks.")):
            if items:
                heading = f"{self._adapter(worker)}   ·   Seconds from {origin}"
                if worker is self._listener and (periods := self._av_periods()):
                    heading += "\n" + av_note(periods)
                evidence_text(area, "\n".join([heading, *tap_qos.lines(items)]).rstrip())
            else:
                evidence_text(area, empty)

    def _build_querier(self, page):
        top = ctk.CTkFrame(page, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", pady=(0, 12))
        self._nudge_btn = widgets.secondary_button(top, "Nudge querier", self._nudge, width=122)
        self._nudge_btn.pack(side="right", anchor="n", padx=(16, 0))
        self._help(top, _QUERIER_HELP, 140).pack_configure(pady=0)
        row, (self._filtering, self._nudged) = self._card_row(page, "Multicast filtering", "Nudge result")
        row.pack(side="bottom", fill="x", pady=(10, 0))
        self._querier_tree = self._table(page, [
            ("address", "Address", 125), ("kind", "Type", 175), ("version", "Version", 80),
            ("interval", "Interval", 175), ("heard", "Last heard", 115), ("mac", "Hardware address", 160),
            ("vlan", "VLAN", 90)], "Queriers appear here while PiNT listens")

    @staticmethod
    def _label(parent, size, colour, weight="normal", text=""):
        return ctk.CTkLabel(parent, text=text, text_color=colour, anchor="w", justify="left",
                            height=20, font=theme.font(size, weight))

    def _help(self, page, text, margin=0):
        label = self._label(page, 13, theme.FG_DIM, text=text)
        label.pack(fill="x", pady=(0, 12))
        widgets.wrap_to(label, page, margin)
        return label

    def _card(self, parent, heading="", size=17):
        """Return the frame, its main line and its note."""
        frame = widgets.card(parent)
        inside = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0)
        inside.pack(fill="both", expand=True, padx=18, pady=(12, 10))
        if heading:
            self._label(inside, 12, theme.FG_DIM, text=heading).pack(fill="x")
        value = self._label(inside, size, theme.FG, "bold")
        note = self._label(inside, 13, theme.FG_DIM)
        for label in (value, note):
            label.pack(fill="x", pady=(2, 0))
            widgets.wrap_to(label, frame, 40)
        return frame, value, note

    def _card_row(self, page, *headings):
        """Return a row and its equal, side-by-side cards."""
        row, cards = ctk.CTkFrame(page, fg_color="transparent", corner_radius=0), []
        for column, heading in enumerate(headings):
            row.grid_columnconfigure(column, weight=1, uniform="card")
            cards.append(self._card(row, heading))
            cards[-1][0].grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 10, 0))
        return row, cards

    def _table(self, page, columns, empty):
        tree, frame = widgets.results_tree(page, columns, empty)
        for level, colour in _COLOURS.items():
            tree.tag_configure(level, foreground=colour)
        frame.pack(fill="both", expand=True)
        self._rows[tree] = {}
        return tree

    # ── Actions ───────────────────────────────────────────────────────────────

    @property
    def listening(self):
        return self._listener is not None and self._listener.running

    @property
    def checking(self):
        return bool(self._check and (self._check.running or getattr(self._check, "closing", False) is True)
                    or self._closing and self._closing.closing)

    @property
    def busy(self):
        return self.listening or self.checking

    def _show(self, name):
        self._page = name
        self._tabs.select(name)
        for key, page in self._pages.items():
            if key != name:
                page.pack_forget()
        self._pages[name].pack(fill="both", expand=True)
        if name in ("Priority", "Incidents"):
            self._render()

    def _start(self):
        if self.listening:
            return
        self._listener = Listener(self._state.selected_iface)
        self._listener.journal = self._journal
        self._listener.start()
        self._progress.start(calm=True)
        self._tick()

    def _stop(self):
        if self._listener:
            self._listener.stop()
        if self._check and self._check.running:
            self._check.stop()
        self._tick()

    def _nudge(self):
        if self.listening:
            self._listener.nudge()

    def _choose(self, _event):
        """Fill in the address of the chosen stream, ready to check."""
        chosen = self._stream_tree.selection()
        if chosen and not self.checking:
            address, _, port = self._stream_tree.set(chosen[0], "address").partition(":")
            vlan = self._stream_tree.set(chosen[0], "vlan")
            for box, text in ((self._address, address), (self._port, port), (self._vlan, vlan)):
                box.delete(0, "end")
                box.insert(0, text)

    def _watch_stream(self):
        self._check_stream(watch=True)

    def _check_stream(self, watch=False):
        if self.checking:
            if self._check and self._check.running and watch == isinstance(self._check, StreamWatch):
                self._stop_check()
            return
        # The port can also come after the address, as in 239.69.1.20:5004.
        address, _, port = self._address.get().strip().partition(":")
        port = self._port.get().strip() or port
        problem = tap_streams.refuse(address)
        if not problem and port and not (port.isdecimal() and len(port) < 6 and 0 < int(port) < 65536):
            problem = "Enter a port from 1 to 65535, or leave it empty to accept any."
        vlan = self._vlan.get().strip().lower()
        if vlan == "untagged":
            vlan = "0"
        if not problem and vlan and not (vlan.isdecimal() and len(vlan) <= 4 and int(vlan) <= 4094):
            problem = "Enter a VLAN from 1 to 4094, type Untagged, or leave it empty for any VLAN."
        if problem:
            self._refuse("Check the address", problem)
        else:
            worker = StreamWatch if watch else StreamCheck
            self._run(worker(self._state.selected_iface, address, int(port) if port else None,
                             int(vlan) if vlan else None))

    def _scan_port(self):
        if self.checking:
            self._stop_check()
        else:
            self._run(PortScan(self._state.selected_iface))

    def _run(self, check):
        if self.checking:
            return
        if self._state.flow_busy:
            self._refuse("Wait for PiNT Flow", "Finish or stop the Flow session before checking, watching or listing streams.")
            return
        self._check, self._refused = check, None
        kind = "scan" if isinstance(check, PortScan) else "media"
        previous = self._scan if kind == "scan" else self._media
        if previous and previous.completed:
            self._previous_samples[kind] = previous.link, tap_snapshots.stream_sample(previous)
        elif (previous and previous.link and kind in self._previous_samples
              and previous.link != self._previous_samples[kind][0]):
            del self._previous_samples[kind]
        if kind == "scan":
            self._scan = check
            self._flows = None
        else:
            self._media = check
        check.journal = self._journal
        check.start()
        self._tick()

    def _refuse(self, reason, advice):
        self._refused = tap_streams.Finding(Card(reason, advice, "warn"))
        self._tick()

    def _stop_check(self):
        if self._check:
            self._check.stop()
        self._tick()

    def _mark(self):
        # Marking never starts a worker, renews a subscription or changes the check deadline.
        when = monotonic()
        link = next((w.link for w in (self._check, self._listener) if w and w.running and w.link), None)
        self._journal.mark(when, link)
        self._show("Incidents")
        self._timeline.yview_moveto(0)
        self._tick()

    def _copy(self):
        view, finding = self._listener and self._listener.view(), self._check and self._check.view()
        parts = [item.text(brief=True) for item in self._journal.incidents(monotonic())[:1]]
        if view or finding:
            now = datetime.now()
            if periods := self._av_periods():
                parts.append(av_note(periods))
            notes = tap_streams.report(self._streams(view), finding)
            for worker in (self._listener, self._scan, self._media):
                track = getattr(worker, "track", None)
                if isinstance(track, Track):
                    end = track.ended if track.ended is not None else monotonic()
                    notes.append(f"  {track.kind.capitalize()} on {worker.link.name} from {track.utc} "
                                 f"for {end - track.started:.1f} s")
            if view and finding and self._listener.link != self._check.link:
                notes.insert(0, "Different adapters. Stream and listener results cannot be correlated.")
            parts.append(report(view, self._adapter(self._listener if view else self._check),
                                f"{now.day} {now:%B %Y, %H:%M}", notes))
        if parts:
            widgets.copy_to_clipboard(self._root, "\n\n".join(parts), "Summary copied")

    def _capture(self, label, location):
        if self.checking:
            raise ValueError("Wait for the scan or measurement to finish before taking a snapshot.")
        samples, links = [], set()
        for worker in (self._listener, self._scan, self._media):
            if worker is None:
                continue
            link = worker.link
            if worker is self._listener:
                sample = worker.sample()
            elif worker.completed:
                sample = tap_snapshots.stream_sample(worker)
            else:
                # A stopped retry must not erase or relabel the last complete measurement.
                kind = "scan" if worker is self._scan else "media"
                old_link, sample = self._previous_samples.get(kind, (None, None))
                if link is not None and link != old_link:
                    continue
                link = old_link
            if sample is not None:
                samples.append(sample)
                links.add(link)
        if not samples:
            raise ValueError("No observations available. Listen, list streams or complete a stream measurement first.")
        if len(links) != 1:
            raise ValueError("These results came from different adapters or addresses. Use New port and repeat.")
        link, = links
        return tap_snapshots.Observation(label, location, link.name, tuple(samples))

    def _redacted(self):
        parts = [item.text(redacted=True) for item in self._journal.incidents(monotonic())[:1]]
        try:
            current = self._capture("Current", "Local")
        except ValueError:
            if not parts:
                raise
            parts.append("Incident only. No completed, comparable observation included.")
        else:
            parts.append(tap_snapshots.redacted(current))
        return "\n\n".join(parts)

    def _clear(self):
        if self.busy:
            raise ValueError("Stop listening and finish or stop the stream check before changing port.")
        self.on_interface_changed()

    def on_interface_changed(self):
        """Results from the old adapter would be misleading beside the new one."""
        if self._comparison:
            self._comparison.reset()
        if self._listener or self._check or self._incidents:
            self.stop_workers(wait=0)
            if getattr(self._check, "closing", False) is True:
                self._closing = self._check
            self._journal, self._incidents = Journal(av_active=self._journal.av_active), ()
            self._scan = self._media = None
            self._previous_samples.clear()
            self._listener = self._check = self._flows = self._refused = None
            self._vlan.delete(0, "end")
            self._stream_tree.configure(displaycolumns=[name for name in self._scanned if name != "rate"])
            self._tick()

    def shutdown(self):
        if self._timer:
            self._root.after_cancel(self._timer)
            self._timer = None
        self.stop_workers()

    def stop_workers(self, wait=0.6):
        """Also safe when the Tcl interpreter has already gone away."""
        for worker in (self._listener, self._check):
            if worker:
                worker.stop()
        if self._closing:
            self._closing.wait(wait)
        if self._check:
            self._check.wait(wait)  # It still has to leave its stream, which could be filling the port.

    # ── Display ───────────────────────────────────────────────────────────────

    def _tick(self):
        if self._closing and not self._closing.closing:
            self._closing = None  # Release the old adapter's measurements after the leave.
        if self._timer:
            self._root.after_cancel(self._timer)
            self._timer = None
        self._render()
        if self.busy or self._incidents and self._incidents[0].remaining:
            self._timer = self._root.after(_CHECK_TICK if self.checking else _TICK, self._tick)
        self._indicator(self.busy)

    def _adapter(self, worker):
        link, chosen = worker.link, self._state.selected_iface
        if link is None:
            return get_iface_display(chosen).partition("  (")[0]
        if link not in self._names:  # Looking this up can be slow, so do it once.
            name = get_iface_display(chosen or link.name).partition("  (")[0]
            self._names = {link: f"{name}, {link.address}" + ("" if chosen else " (auto-detected)")}
        return self._names[link]

    def _streams(self, view):
        same_link = not view or not self._scan or self._scan.link == self._listener.link
        return tap_streams.table(view.streams if view else (), self._flows if same_link else None)

    def _render(self):
        listener, listening = self._listener, self.listening
        view = listener.view() if listener else None
        message = listener.message if listener else ""
        if view:
            verdict, nudge = view.verdict, view.nudge
            cards = view.querier, view.leader, view.delivery, view.devices
        else:
            verdict = (Card("Could not listen", message, "warn") if message else
                       Card("Opening the adapter") if listening else _IDLE)
            cards, nudge = (_UNCHECKED,) * 4, Card("")
        if not listening:
            self._progress.stop()
        self._fill_card(self._verdict, verdict)
        edge = _COLOURS.get(verdict.level, theme.ACCENT if listening else theme.DIVIDER)
        if self._edge.cget("fg_color") != edge:
            self._fade(self._edge, "fg_color", self._edge.cget("fg_color"), edge)
        for widget, card in zip(self._cards, cards):
            self._fill_card(widget, card)
        self._fill_card(self._nudged, nudge if nudge.value else Card("Not sent", level="dim"))
        self._fill_card(self._filtering, view.filtering if view else _UNCHECKED)
        self._fill(self._device_tree, view.device_rows if view else ())
        self._fill(self._clock_tree, view.clock_rows if view else ())
        self._fill(self._querier_tree, view.querier_rows if view else ())
        self._beats.show(view.beats if view else ())
        self._put(self._beat_note, view.delivery.note if view else "", theme.FG_DIM)
        self._set_changes("\n".join(view.changes) if view else "")
        self._set_status(view, message, listening)
        self._render_check(view)

        self._incidents = self._journal.incidents(monotonic())
        if self._page == "Incidents":
            evidence_text(self._timeline, "\n\n".join(item.text() for item in self._incidents) or
                       "Mark dropout when you hear a fault. Tap shows the 10 seconds before and after. "
                       "Marking starts no capture. Use Start listening for clock and IGMP evidence, "
                       "and Watch for a stream already reaching this port.")
        waiting = nudge.value == "Waiting for an answer"
        self._enable(self._nudge_btn, bool(view) and listening and not waiting)
        self._enable(self._copy_btn, bool(self._incidents or view or self._check and not self.checking))
        stop = "Stop both" if listening and self.checking else "Stop"
        if self._stop_btn.cget("text") != stop:
            self._stop_btn.configure(text=stop)
        shown, hidden = ((self._stop_btn, self._start_btn) if listening else (self._start_btn, self._stop_btn))
        if not shown.winfo_manager():
            hidden.pack_forget()
            shown.pack(side="right", padx=(0, 10), pady=10, before=self._copy_btn)

    def _render_check(self, view):
        check, checking = self._check, self.checking
        finding = check.view() if check else tap_streams.Finding(_STREAM_IDLE)
        if finding.flows is not None and finding.flows is not self._flows:
            self._flows = finding.flows
            self._stream_tree.configure(displaycolumns=self._scanned)
        self._show_finding(self._refused or finding)
        if self._page == "Priority":
            self._show_priority(view, self._media.view() if self._media else finding)
        self._fill(self._stream_tree, self._streams(view))
        scanning = checking and isinstance(check, PortScan)
        watching = checking and isinstance(check, StreamWatch)
        measuring = checking and not scanning and not watching and check is not None
        for button, mine, start, stop in (
                (self._check_btn, measuring, "Check stream", "Stop check"),
                (self._watch_btn, watching, "Watch 2 min", "Stop watch"),
                (self._scan_btn, scanning, "List streams", "Stop listing")):
            text = stop if mine else start
            if button.cget("text") != text:
                button.configure(text=text)
            self._enable(button, mine or not checking)

    def _show_finding(self, finding):
        self._fill_card(self._found, finding.card)
        share = finding.share or 0
        if self._share["value"] != share:
            self._share["value"] = share
        if finding.facts and not self._facts.winfo_manager():
            self._facts.pack(fill="x", padx=18, pady=(0, 12))
        elif not finding.facts and self._facts.winfo_manager():
            self._facts.pack_forget()
        for labels, fact in zip(self._fact_labels, (*finding.facts, *((("", "", ""),) * 6))):
            for label, text in zip(labels, fact):
                if label.cget("text") != text:
                    label.configure(text=text)

    def _set_status(self, view, message, listening):
        colour = theme.ACCENT if listening else theme.FG_DIM
        if not view:
            text = "Not listening" if not listening else "Opening the adapter"
        elif listening:
            text = f"Listening on {self._adapter(self._listener)} for {span(view.elapsed)}"
            # Nothing confirms a join, so claim only that it was sent.
            if view.joined is False:
                text, colour = f"{text}. The clock join could not be sent.", theme.WARNING
        elif message:
            text, colour = f"{message} Results are from {self._adapter(self._listener)}.", theme.ERROR
        else:
            text = f"Stopped after {span(view.elapsed)}. Results are from {self._adapter(self._listener)}."
        if self.checking and not listening and not message:
            if isinstance(self._check, StreamWatch):
                text = "Passive watch running. Stop on Streams."
            elif not view:
                text = "Stream measurement running. Stop on Streams."
        if periods := self._av_periods():
            first, last = periods[-1]
            end = "now" if self._journal.av_active and listening else f"+{last:.1f} s"
            latest = " (latest)" if len(periods) > 1 else ""
            if view and not message and not self.checking and colour != theme.WARNING:
                state = "Listening" if listening else "Stopped"
                text = f"{state}   {self._adapter(self._listener)}   {span(view.elapsed)}"
            text = f"Synthetic AV test{latest} +{first:.1f} s to {end}\n{text}"
            if colour != theme.ERROR:
                colour = theme.WARNING
        self._put(self._status, text, colour)

    @staticmethod
    def _put(label, text, colour):
        # Redrawing unchanged labels twice a second would waste time and flicker.
        if label.cget("text") != text or label.cget("text_color") != colour:
            label.configure(text=text, text_color=colour)

    @staticmethod
    def _fade(widget, option, start, end):
        motion.animate(widget, 320, lambda t: widget.configure(**{option: motion.mix(start, end, t)}))

    @staticmethod
    def _enable(button, enabled):
        state = "normal" if enabled else "disabled"
        if button.cget("state") != state:
            button.configure(state=state)

    def _fill_card(self, widgets_, card):
        _, value, note = widgets_
        self._put(value, card.value, _COLOURS.get(card.level, theme.FG))
        self._put(note, card.note, theme.FG_DIM)

    def _fill(self, tree, rows):
        """Update rows in place, so a selection, sort order or scroll position survives."""
        known = self._rows[tree]
        for key in known.keys() - {row.key for row in rows}:
            tree.delete(known.pop(key)[0])
        for index, row in enumerate(rows):
            item, *previous = known.get(row.key, (None,))
            if item is None:
                item = tree.insert("", index, values=row.values, tags=(row.level,))
            elif previous != [row.values, row.level]:
                tree.item(item, values=row.values, tags=(row.level,))
            known[row.key] = item, row.values, row.level

    def _set_changes(self, text):
        if self._changes.get("1.0", "end-1c") != text:
            self._changes.configure(state="normal")
            self._changes.delete("1.0", "end")
            self._changes.insert("1.0", text)
            self._changes.configure(state="disabled")
