"""Native PiNT Flow client, temporary listener and offline evidence browser."""

import json
from pathlib import Path
from queue import Empty, Full, Queue
import sys
from threading import Event, Thread
from time import monotonic, time
import tkinter as tk
from tkinter import filedialog
from uuid import uuid4

import customtkinter as ctk

from gui import native, theme as t, widgets
from network import flow_client, flow_discovery, flow_source
from network import flow_engine as engine, flow_exchange as exchange, flow_path as path
from network.flow_av_records import AVRecord
from network.flow_jobs import WINDOWS_UDP_NOTE, Job, Plan, prepare
from network.flow_native import save_native

_OS = "Use OS route"
_UNAVAILABLE = "Unavailable"
_DIRECTIONS = {"Quick Test": "sequential", "Upload only": "upload", "Download only": "download"}
_VIEWS = {"Native": "Speed test", "AV": "AV video path", "Results": "Results",
          "Client": "iPerf3 client", "Server": "iPerf3 server"}


def _row(parent, pad=4):
    frame = ctk.CTkFrame(parent, fg_color="transparent")
    frame.pack(fill="x", pady=pad)
    return frame


def _page(parent):
    """Scrollable page. On macOS its contents stay hidden until it is first on screen.

    CTk's canvas maps its contents straight away, even off screen, and Tk on macOS then
    redraws the whole window for every widget it places. That was most of the launch time.
    """
    page = widgets.scroll_area(parent)
    if sys.platform == "darwin":
        canvas = page.master
        canvas.itemconfigure("all", state="hidden")
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure("all", state="normal"), add="+")
    return page


def _label(parent, text="", size=13, colour=t.FG_DIM, bold=False):
    label = ctk.CTkLabel(parent, text=text, text_color=colour, anchor="w", justify="left",
                         height=20, wraplength=490, font=t.font(size, "bold" if bold else "normal"))
    label.pack(fill="x", pady=2)
    if isinstance(parent, ctk.CTkScrollableFrame):
        def fit(event):
            width = max(120, round(event.width / t._scale()) - 8)
            if label.cget("wraplength") != width:
                label.configure(wraplength=width)
        parent.bind("<Configure>", fit, add="+")
    return label


def _button(parent, text, callback, primary=False, side="left", width=80):
    factory = widgets.primary_button if primary else widgets.secondary_button
    button = factory(parent, text, callback, width=width)
    button.pack(side=side, padx=(0, 8) if side == "left" else (8, 0))
    return button


def _field(parent, title, value="", width=90, options=None, expand=False, hint=""):
    if options:
        control = widgets.field(parent, title, widgets.option_menu, expand, values=options, width=width,
                                dynamic_resizing=False)
        control.set(value or options[0])
    else:
        control = widgets.field(parent, title, widgets.entry, expand, width=width, placeholder_text=hint)
        if value:
            control.insert(0, value)
    return control


def _replace(widget, value):
    widget.delete(0, "end")
    widget.insert(0, str(value))


def _port(widget):
    raw = widget.get().strip()
    if not raw.isascii() or not raw.isdecimal() or not 1 <= int(raw) <= 65535:
        raise ValueError("Choose a port from 1 to 65535.")
    return int(raw)


def _rate(leg):
    if leg.receiver_mbps is not None:
        return f"{leg.receiver_mbps:,.2f} Mbps  ·  receiver"
    if leg.sender_mbps is not None:
        return f"{leg.sender_mbps:,.2f} Mbps  ·  sender estimate"
    return leg.status.title()


def _rate_cards(parent):
    row = ctk.CTkFrame(parent, fg_color="transparent")
    cards = {}
    for column, direction in enumerate(("upload", "download")):
        row.grid_columnconfigure(column, weight=1, uniform="rate")
        card = widgets.card(row)
        card.grid(row=0, column=column, sticky="nsew", padx=0 if column else (0, 10))
        box = ctk.CTkFrame(card, fg_color="transparent")
        box.pack(fill="both", expand=True, padx=18, pady=(12, 14))
        _label(box, direction.title(), 12)
        cards[direction] = (_label(box, "Pending", 26, t.ACCENT, True),
                            _label(box, "No measurement yet", 12))
    return row, cards


class FlowTab:
    def __init__(self, parent, root, state, indicator, other_active, workbook, *, tap_checking,
                 av_period=lambda active: None):
        self.root, self.state, self.session = root, state, state.session
        self._parent = parent
        self._indicator, self._other_active, self._workbook = indicator, other_active, workbook
        self._tap_checking = tap_checking
        self._av_period = av_period
        self._av = None
        self._av_live = False
        self._events, self._generation = Queue(maxsize=256), 0
        self._epoch = self.session.generation
        self._endpoint = str(uuid4())
        self._job = self._worker = self._binary = self._review = None
        self._cancel_probe = Event()
        self._bundled = engine.bundled_path()
        self._engine_buttons = []
        self._view = self._mode = "Native"
        self._native_job = None
        self._native_live = False
        self._setup = None
        self._cancel_search = Event()
        self._sources_stale = False
        self._stock_checked = False
        self._stock_label = "iPerf3 unavailable"
        self._pending = ""
        self._closing = False
        self._last_check = 0
        self._active_status = ""
        self.indicator = ""
        self._points = []
        self._selection = {}
        self._build(parent)
        self.session.register_listener(self._session_change)
        self._timer = root.after(120, self._tick)

    def _build(self, parent):
        # The pages scroll, so their right edge leaves room for the scroll bar.
        panel = ctk.CTkFrame(parent, fg_color="transparent")
        panel.pack(fill="both", expand=True, padx=(t.EDGE, t.EDGE - widgets.BAR))
        self._tabs = widgets.Tabs(panel, _VIEWS, self._visit, maximum=1)
        self._tabs.pack(fill="x", padx=(0, widgets.BAR), pady=(0, 10))
        self._tabs["Client"].pack_configure(padx=(8, 6))
        self._progress = self._tabs.line
        self._engine_label = ctk.CTkLabel(self._tabs.row, text="Memory only", text_color=t.FG_HINT,
                                          font=t.font(12), height=20)
        self._engine_label.pack(side="right")

        # Fixed status and Stop remain accessible even with Advanced expanded.
        self._footer = footer = widgets.card(panel)
        footer.pack(side="bottom", fill="x", padx=(0, widgets.BAR), pady=(10, 0))
        self._start = _button(footer, "Start", self._begin, primary=True, side="right", width=146)
        self._start.pack_configure(padx=(8, 10), pady=10)
        self._stop = _button(footer, "Stop", self._stop_active, side="right", width=104)
        self._stop.configure(text_color=t.ERROR)
        self._status = widgets.toolbar_status(footer, "")
        self._status.pack_configure(padx=(16, 8), pady=16)
        self._pages = {name: _page(panel) for name in _VIEWS}
        self._native(self._pages["Native"])
        self._client(self._pages["Client"])
        self._server(self._pages["Server"])
        self._results(self._pages["Results"])
        self._say("Ready. No test has started.")

    def _native(self, page):
        self._native_header = _row(page, 8)
        self._native_title = _label(self._native_header, "LAN speed test", 18, t.FG, True)
        self._native_title.pack_configure(side="left", expand=True)
        self._native_note = _label(page)
        self._activity = widgets.card(page)
        box = ctk.CTkFrame(self._activity, fg_color="transparent")
        box.pack(fill="x", padx=20, pady=20)
        self._phase = _label(box, "Connecting", 26, t.ACCENT, True)
        _label(box, "Upload and download rates appear when the test finishes.")

    def _client(self, page):
        first = _row(page)
        self._host = _field(first, "Destination IP or hostname", expand=True, hint="Wired IP or hostname")
        self._port = _field(first, "Port", "5201", 78)
        self._direction = _field(first, "Direction", width=142, options=list(_DIRECTIONS))
        self._direction.master.pack_configure(padx=0)
        self._host.bind("<Return>", lambda event: self._begin() if self._view == "Client" else None)
        second = _row(page)
        self._source = _field(second, "Source on selected adapter", options=[_OS], expand=True)
        self._advanced_button = _button(second, "Advanced  ▾", self._toggle, width=112)
        self._advanced_button.pack_configure(anchor="s", padx=0)
        self._advanced = ctk.CTkFrame(page, fg_color="transparent")
        opts = _row(self._advanced)
        self._protocol = _field(opts, "Protocol", options=["TCP", "UDP"], width=95)
        self._seconds = _field(opts, "Seconds", "5", 75)
        self._streams = _field(opts, "Streams", "1", 72)
        self._interval = _field(opts, "Interval (s)", "1", 83)
        self._rate = _field(opts, "UDP total (Mbps)", "1", 118)
        widgets.wrap_to(_label(
            self._advanced, "1 to 60 s   ·   1 to 8 streams   ·   0.25 to 10 s reports   ·   "
            "UDP only, 0.01 to 1,000 Mbps split across streams", 12), self._advanced, 0)
        self._engine_settings(self._advanced)
        self._plan_label = _label(page, "", 13, t.FG_MUTED)
        for control in (self._rate, self._seconds, self._streams, self._interval):
            control.bind("<KeyRelease>", self._preview)
        for menu in (self._protocol, self._direction):
            menu.configure(command=self._preview)
        self._preview()
        cards, self._cards = _rate_cards(page)
        cards.pack(fill="x", pady=8)
        self._plot = tk.Canvas(page, height=round(62*t._scale()), bg=t.PANEL,
                               borderwidth=0, highlightthickness=0)
        self._plot.bind("<Configure>", lambda e: self._draw())
        self._other = _label(page, "", 12, t.WARNING)

    def _server(self, page):
        _label(page, "Temporary server", 18, t.FG, True)
        form = _row(page)
        self._bind = _field(form, "Local bind address", options=[_UNAVAILABLE], expand=True)
        self._server_port = _field(form, "Port", "5201", 76)
        self._policy = _field(form, "Five-minute limit", width=165,
                              options=["Successive tests", "One-off test"])
        self._policy.master.pack_configure(padx=0)
        _label(page, "Any reachable stock client can test without pairing. Allow TCP control "
               "and, for UDP tests, UDP data on the same port. PiNT leaves the firewall alone.")
        _label(page, "Expiry interrupts active tests. One-off accepts a single direction. "
               "Choose successive tests for Quick Test.", 13, t.WARNING)
        if sys.platform == "win32":
            _label(page, WINDOWS_UDP_NOTE, 13, t.WARNING)
        self._listener = _label(page, "Stopped", 16, t.FG, True)
        self._listener.pack_configure(pady=(12, 2))
        self._example = _label(page, "", 14, t.ACCENT)
        tools = _row(page)
        _button(tools, "Copy client example", self._copy_example, width=154)
        self._server_advanced_button = _button(tools, "Advanced  ▾", self._toggle, side="right", width=112)
        self._server_advanced = ctk.CTkFrame(page, fg_color="transparent")
        self._engine_settings(self._server_advanced)
        self._bind.configure(command=self._example_text)
        self._server_port.bind("<KeyRelease>", self._example_text)
        self._server_note = _label(page, "Only local listener observations appear here. "
                                   "Ask the client for its measurements.")

    def _engine_settings(self, parent):
        row = _row(parent)
        choose = _button(row, "Choose iPerf3…", self._choose_engine, width=120)
        restore = None
        if self._bundled:
            restore = _button(row, "Use bundled", lambda: self._probe(self._bundled), width=108)
        self._engine_buttons.append((choose, restore))
        _label(row, "Applies to client and server for this session.", 12).pack_configure(side="left")

    def _results(self, page):
        row = _row(page)
        self._history = _field(row, "Session records  ·  newest first", options=["No results"], expand=True)
        self._history.configure(command=self._select)
        self._import_btn = _button(row, "Import JSON…", self._import, width=112)
        self._import_btn.pack_configure(anchor="s", padx=0)
        self._overview = ctk.CTkFrame(page, fg_color="transparent")
        cards, self._result_cards = _rate_cards(self._overview)
        cards.pack(fill="x", pady=6)
        self._result_note = _label(self._overview)
        self._report = widgets.TextArea(page, height=172, padx=12, pady=8)
        self._result_tools = tools = _row(page)
        self._again = _button(tools, "Run again", self._repeat)
        self._retry = _button(tools, "Retry missing", lambda: self._repeat(True))
        self._details = _button(tools, "View details", self._toggle_details, width=105)
        _button(tools, "Copy summary", self._copy, width=110)
        _button(tools, "Copy redacted", lambda: self._copy(True), width=108)
        self._export_toggle = _button(tools, "Export  ▾", self._toggle_export, side="right", width=90)
        self._exports = ctk.CTkFrame(page, fg_color="transparent")
        export = _row(self._exports)
        self._format = _field(export, "Export", width=182,
                              options=["Flow CSV", "Redacted Flow CSV", "Desktop JSON",
                                       "Native Flow JSON", "Original upload", "Original download"])
        _button(export, "Save…", self._save, True).pack_configure(anchor="s")
        _button(export, "Session workbook", self._workbook, width=140).pack_configure(anchor="s")
        widgets.wrap_to(_label(
            self._exports, "Both CSV options include all Flow records. JSON and original output use the selected run. "
            "Flow CSV and the session workbook can identify devices. Copy redacted and Redacted Flow CSV "
            "omit identifiers, wall times, free text and raw evidence.", 12), self._exports, 0)
        self._select()

    def _toggle_details(self):
        self._select(details=not self._showing_details)

    def _toggle_export(self):
        if self._exports.winfo_manager():
            self._exports.pack_forget()
            self._export_toggle.configure(text="Export  ▾")
        else:
            self._exports.pack(fill="x")
            self._export_toggle.configure(text="Export  ▴")

    def _say(self, text, colour=t.FG_DIM):
        self._status.configure(text=text, text_color=colour)

    def _toggle(self):
        if self._view == "Server":
            panel, button, before = self._server_advanced, self._server_advanced_button, self._server_note
        else:
            panel, button, before = self._advanced, self._advanced_button, self._plan_label
        if panel.winfo_manager():
            panel.pack_forget()
            button.configure(text="Advanced  ▾")
        else:
            panel.pack(before=before, fill="x")
            button.configure(text="Advanced  ▴")

    def _options(self):
        try:
            return dict(direction=_DIRECTIONS[self._direction.get()], protocol=self._protocol.get(),
                        seconds=int(self._seconds.get()), streams=int(self._streams.get()),
                        rate=float(self._rate.get()) if self._protocol.get() == "UDP" else 1,
                        interval=float(self._interval.get()))
        except (ValueError, OverflowError):
            raise ValueError("Check the numeric fields in Advanced.") from None

    def _preview(self, *_):
        try:
            plan = Plan("", 5201, "", **self._options())
            description = plan.describe()
            colour = t.WARNING if plan.parallel_udp else t.FG_MUTED
        except ValueError as exc:
            description, colour = str(exc), t.WARNING
        self._plan_label.configure(text=description, text_color=colour)
        self._rate.configure(state="normal" if self._protocol.get() == "UDP" else "disabled")

    def _refresh_sources(self, reset=False):
        link = path.snapshot(self.state.selected_iface)
        reset = reset or self._sources_stale
        self._sources_stale = False
        # Losing a selected adapter must never silently opt into another route.
        binds = list(link.addresses) or [_UNAVAILABLE]
        sources = [*binds, _OS] if self.state.selected_iface else [_OS]
        for control, choices in ((self._source, sources), (self._bind, binds)):
            old = control.get()
            control.configure(values=choices)
            if reset or old not in choices or (old == _OS and not hasattr(self, "_link")):
                control.set(choices[0])
        self._link = link
        self._example_text()

    def _example_text(self, *_):
        source = self._bind.get()
        try:
            port = _port(self._server_port)
            if source not in self._link.addresses:
                raise ValueError
            family = "-6" if ":" in source else "-4"
            host = source.split("%")[0] + ("%CLIENT_SCOPE" if "%" in source else "")
            self._command = f"iperf3 {family} -c {host} -p {port} -t 5"
        except ValueError:
            self._command = ""
        suffix = "\nReplace CLIENT_SCOPE with the client interface." if "%" in self._command else ""
        self._example.configure(text=self._command + suffix or "Select an adapter and valid port.")

    def _copy_example(self):
        if self._command:
            widgets.copy_to_clipboard(self.root, self._command)

    def _review_native(self):
        self._close_setup()
        problem = flow_client.availability()
        if not problem and not engine.offline():
            problem = flow_client.server_availability()
        self._native_live = not (problem or engine.offline())
        self._native_job = None if problem or self._native_live else flow_client.NativeJob()
        self._native_title.configure(text="PiNT Flow" if problem else
                                     "LAN speed test" if self._native_live else "Offline simulation")
        message = (_NativeSetup.SPEED_NOTE
                   if self._native_live else
                   "Offline example in memory at 1 Mbps for two seconds each way. "
                   "No network speed is measured.")
        self._native_note.configure(text=problem or message, text_color=t.WARNING if problem else t.FG_MUTED)
        if self._native_live:
            self._open_setup()
        else:
            self._say(problem or "Simulation only. No network traffic.", t.WARNING if problem else t.FG_DIM)

    def _av_panel(self):
        if self._av is None:
            from gui.flow_av import AVPanel
            self._av = AVPanel(self, self._pages["AV"])
        return self._av

    def _visit(self, name):
        """Only an explicit visit to an iPerf3 page may look for the executable."""
        if self._closing or self.state.flow_busy or self._pending or self._review:
            return
        if name in ("Client", "Server") and engine.offline():
            self._say(engine.OFFLINE_NOTICE, t.WARNING)
            return
        if self._view == "AV" and self._av and self._av.panel is not self._av.result:
            self._av.reset()
        self._native_job = None
        if name != "Native":
            self._close_setup()
        if name == "Native":
            self._review_native()
        elif name == "AV":
            self._av_panel()
            self._say("Review your AV plan or import a shared report.")
        elif name in ("Client", "Server"):
            self._refresh_sources()
            self._say("Use only an authorised iPerf3 endpoint.")
        else:
            self._say("Review and export evidence without starting a test.")
        self._show(name)
        if name in ("Client", "Server") and not self._stock_checked:
            self._stock_checked = True
            candidate = engine.discover()
            if candidate:
                self._probe(candidate)

    def _show(self, name):
        self._view = name
        for key, page in self._pages.items():
            # On macOS, remapping the visible scrollable frame can leave it blank.
            if key != name:
                page.pack_forget()
        self._tabs.select(name)
        self._pages[name].pack(fill="both", expand=True)
        self._controls()

    def _controls(self):
        busy = self.state.flow_busy
        idle = not busy and not self._pending
        stock = idle and not engine.offline()
        native = self._view == "Native"
        start = (idle and (self._native_live or self._native_job is not None)
                 if native else stock and self._view != "Results")
        for name, tab in self._tabs.items():
            enabled = stock if name in ("Server", "Client") else idle
            tab.configure(state="normal" if enabled else "disabled")
        label = ("" if self._native_live else "Offline") if native else (
            "" if self._view in ("Results", "AV") else self._stock_label)
        if self._view == "AV" and self._av:
            self._av.controls(idle)
            start = idle
        self._engine_label.configure(text=label)
        if self._view == "Results" or busy:
            self._start.pack_forget()
        elif not self._start.winfo_manager():
            self._start.pack(side="right", before=self._status, padx=(8, 10), pady=10)
        if busy or self._pending == "prepare":
            if not self._stop.winfo_manager():
                self._stop.pack(side="right", before=self._status, padx=(8, 10), pady=10)
        else:
            self._stop.pack_forget()
        self._start_action(start)
        self._stop.configure(text="Stop server" if busy and self._mode == "Server" else "Stop",
                             state="normal" if busy or self._pending == "prepare" else "disabled")
        self._import_btn.configure(state="normal" if idle else "disabled")
        for choose, restore in self._engine_buttons:
            choose.configure(state="normal" if stock else "disabled")
            if restore:
                restore.configure(state="normal" if stock and not self._using_bundled() else "disabled")
        for control in (self._bind, self._server_port, self._policy, self._host, self._port,
                        self._source, self._direction, self._seconds, self._interval,
                        self._protocol, self._streams, self._rate):
            state = "disabled" if busy or self._pending == "prepare" else "normal"
            if control.cget("state") != state:
                control.configure(state=state)
        if self._view == "Client" and stock:
            self._preview()

    def _start_action(self, enabled):
        action = "Start server" if self._view == "Server" else "Start"
        if self._view == "Native":
            action = "Refresh adapter" if self._native_live else "Run simulation"
            if self._setup:
                action = self._setup.action
                enabled = enabled and bool(self._setup.host.get())
        elif self._view == "AV" and self._av:
            action, allowed = self._av.action()
            enabled = enabled and allowed
        self._start.configure(text=action, state="normal" if enabled else "disabled")

    def on_show(self):
        if not self.state.flow_busy and not self._pending:
            if self._view == "Native":
                self._review_native()
            elif self._view in ("Client", "Server") and not engine.offline():
                self._refresh_sources()
                if self._view == "Client":
                    self._host.focus_set()
        self._show(self._view)
        if self._view == "Client":
            self._other.configure(text=self._scan_warning())

    def on_hide(self):
        if self._av and self._view == "AV" and not self.state.flow_busy:
            self._av.reset()
        if self._pending == "discovery":
            self._cancel_search.set()

    def _scan_warning(self):
        return "Another tool is active and may affect the measurement." if self._other_active() else ""

    def _tap_conflict(self):
        """A live test could spoil a stream check. Listening on its own is fine."""
        if not self._tap_checking():
            return False
        self._say("Wait for PiNT Tap to finish checking or listing streams, or stop it first.", t.WARNING)
        return True

    def show_active(self):
        self._show(self._mode)

    def _using_bundled(self):
        return bool(self._bundled and self._binary and Path(self._binary.path) == Path(self._bundled))

    def _choose_engine(self):
        if engine.offline() or self.state.flow_busy or self._pending:
            return
        candidate = filedialog.askopenfilename(title="Choose a trusted local iPerf3 executable")
        if candidate:
            self._probe(candidate)

    def _probe(self, candidate):
        if engine.offline() or self.state.flow_busy or self._pending:
            return
        self._binary = None
        self._stock_label = "Checking iPerf3…"
        self._launch("probe", lambda: engine.probe(candidate, self._cancel_probe))

    def _launch(self, kind, action):
        self._generation += 1
        generation = self._generation
        self._pending = kind
        self._controls()

        def worker():
            try:
                value = action()
                event = "done"
            except Exception as exc:
                event, value = "error", str(exc)[:320] or "Flow operation failed."
            self._events.put((generation, event, value))

        self._worker = Thread(target=worker, daemon=kind != "av")
        try:
            self._worker.start()
        except RuntimeError:
            self._finished("error", "Cannot start the Flow worker.")

    def _open_setup(self):
        if self._closing or self._setup or not self._native_live or engine.offline():
            return
        try:
            link = path.snapshot(self.state.selected_iface, native=True)
            sources = flow_source.sources(link)
        except Exception:
            sources = ()
        if not sources:
            self._say("Choose an active Desktop adapter with a unique IPv4 address.", t.WARNING)
            return
        self._setup = _NativeSetup(self, link, sources)
        self._say(_NativeSetup.TRUST_NOTE)

    def _close_setup(self):
        if self._setup:
            self._cancel_search.set()
            self._setup.destroy()
            self._setup = None

    def _start_native(self, job):
        if (self._closing or self._pending or self.state.flow_busy or self._review
                or self._view != "Native" or not self._parent.winfo_ismapped()):
            job.cancel()
            return
        if self.session.native_full or len(self.session.flow_runs) >= exchange.MAX_RUNS:
            job.cancel()
            self._review_native()
            self._controls()
            self._say("Session full. Export and clear before another test.", t.WARNING)
            return
        self._native_job = None
        self._seconds_planned = job.planned_seconds
        if self._native_live:
            self._phase.configure(text=job.phase)
            self._activity.pack(fill="x", pady=(12, 0))
        self._new_job("Native", job)
        self._launch("native", job.run)

    def _begin(self):
        if (self._closing or not self._parent.winfo_ismapped() or self.state.flow_busy or self._pending
                or self._review or self._view == "Results"):
            return
        if self._view == "AV":
            self._av_panel().begin()
            return
        if self._view == "Native":
            if self._native_live:
                if self._setup:
                    self._setup.submit()
                else:
                    self._review_native()
                    self._controls()
                return
            if self._native_job is None:
                self._say("Native simulation unavailable. Reopen the native client.", t.WARNING)
                return
            self._start_native(self._native_job)
            return
        if engine.offline():
            self._say(engine.OFFLINE_NOTICE, t.WARNING)
            return
        if not self._binary:
            self._say("Choose a trusted local iPerf3 executable first.", t.WARNING)
            self._choose_engine()
            return
        try:
            if self._view == "Server":
                if self._tap_conflict():
                    return
                source, port = self._bind.get(), _port(self._server_port)
                if source not in path.snapshot(self.state.selected_iface).addresses:
                    raise ValueError("Bind address unavailable. Change adapter or refresh the view.")
                once = self._policy.get() == "One-off test"
                engine.server_args(self._binary, source, port, once)
                self._address = f"{self._link.name}   ·   {source}   port {port}"
                self._listener.configure(text=self._address + "\nStarting…")
                job = self._new_job("Server")
                self._launch("server", lambda: job.serve(source, port, once))
                return
            if len(self.session.flow_runs) >= exchange.MAX_RUNS:
                raise ValueError("Session full. Export and clear before starting a new test.")
            source = self._source.get()
            if source == _UNAVAILABLE:
                raise ValueError("No address on the selected adapter. Change adapter or select Use OS route.")
            if self._tap_conflict():
                return
            plan = Plan(path.validate_target(self._host.get()), _port(self._port),
                        "" if source == _OS else source, **self._options())
            binary, iface = self._binary, self.state.selected_iface
            self._say("Checking addresses and expected route. No test traffic yet.")
            self._launch("prepare", lambda: prepare(binary, iface, plan))
        except ValueError as exc:
            self._say(str(exc), t.WARNING)

    def _confirm(self, reviews):
        window = ctk.CTkToplevel(self.root)
        window.title("Review PiNT Flow test")
        window.transient(self.root)
        window.configure(fg_color=t.BG)
        widgets.open_over(window, self.root, 600, 490)
        self._review = window
        buttons = ctk.CTkFrame(window, fg_color="transparent")
        buttons.pack(side="bottom", fill="x", padx=24, pady=(10, 20))
        frame = widgets.scroll_area(window)
        frame.pack(fill="both", expand=True, padx=(24, 24 - widgets.BAR), pady=(18, 0))
        _label(frame, "Review the authorised path", 18, t.FG, True)
        candidates = {review.destination: review for review in reviews}
        choice = _field(_row(frame), "Resolved destination", options=list(candidates), expand=True)
        description = _label(frame, "", 13, t.FG)
        plan = reviews[0].plan
        _label(frame, plan.describe(), 13, t.WARNING if plan.parallel_udp else t.FG_MUTED)
        _label(frame, self._scan_warning(), 12, t.WARNING)

        def update(*_):
            review = candidates[choice.get()]
            description.configure(text=review.describe(),
                                  text_color=t.WARNING if review.warning() else t.ACCENT)
            wrong = review.route and review.plan.source and not path.same_address(
                review.route, review.plan.source)
            confirm.configure(state="disabled" if wrong else "normal")

        def submit():
            review = candidates[choice.get()]
            self._dismiss()
            self._start_client(review)

        _button(buttons, "Cancel", self._dismiss)
        confirm = _button(buttons, "Start test", submit, True, "right", 115)
        choice.configure(command=update)
        update()
        window.protocol("WM_DELETE_WINDOW", self._dismiss)
        window.bind("<Escape>", lambda event: self._dismiss())
        window.grab_set()
        native.blend_title_bar(window, t.BG)

    def _dismiss(self):
        if self._review:
            self._review.destroy()
            self._review = None
            self._say("Review cancelled. No traffic sent.")

    def _new_job(self, mode, native_job=None, *, reviewed=None):
        self._mode, self.state.flow_busy = mode, True
        self._job_epoch = self._epoch
        self._start_time, self._wall = monotonic(), time()
        self._active_status = ("Testing Flow server" if self._native_live else "Simulating in memory"
                               ) if native_job else "Starting"
        self.indicator = "PiNT Flow   ·   " + self._active_status
        self._indicator()
        if native_job is not None:
            self._job = native_job
            return native_job
        generation = self._generation + 1

        def emit(key, data):
            try:
                self._events.put_nowait((generation, key, data))
            except Full:
                pass  # Dropped display samples leave a gap. The final record is independent.

        if mode == "AV":
            from network.flow_av_job import Job as AVJob
            self._job = AVJob(self._binary, self.state.selected_iface, emit, reviewed=reviewed)
        else:
            self._job = Job(self._binary, self.state.selected_iface, self.state.attachment, emit)
        return self._job

    def _start_av(self, plan):
        # Recheck after the load review, immediately before taking Flow's busy lock.
        if (self._closing or self._pending or self.state.flow_busy or self._view != "AV"
                or self._tap_conflict() or (plan.link and engine.offline())):
            self._av.edit()
            return
        self._seconds_planned = 240
        self._av_live = plan.link is not None
        self._av_reserve = plan.reserve
        job = self._new_job("AV", reviewed=plan.snapshot)
        if self._av_live:
            self._av_period(True)
        self._launch("av", lambda: job.run(plan.settings, approved=True, scenario=plan.scenario,
                                           link=plan.link, invitation=plan.invitation))

    def _av_finished(self, job, event, value):
        if self._av_live:
            self._av_period(False)
            self._av_live = False
        self._indicator()
        self._progress["value"] = 0
        if self._epoch != self._job_epoch or event == "error":
            self._av.finished(None)
            if self._epoch != self._job_epoch:
                self._say("Session cleared. Unfinished result discarded.")
            else:
                self._say(job.reason or value, t.WARNING if job.stop.is_set() else t.ERROR)
            return
        document = job.finalise(value)
        adapter = job.reviewed.name if job.reviewed else ""
        try:
            record = AVRecord.measured(document, self._av_reserve, adapter)
            self.session.add_av(record, self._epoch)
        except ValueError as exc:
            self._av.finished(None)
            self._say(str(exc), t.ERROR)
            return
        self._av.finished(document)
        if document["outcome"] != "completed":
            self._say(document["reason"], t.WARNING)

    def _start_client(self, review):
        # Tap may have started while the iPerf3 addresses were being checked.
        if engine.offline() or self.state.flow_busy or self._pending or self._tap_conflict():
            return
        self._show("Client")
        self._points.clear()
        self._plot.pack_forget()
        for direction, (value, note) in self._cards.items():
            value.configure(text="Pending" if direction in review.plan.directions else "Skipped")
            note.configure(text="No measurement yet")
        self._seconds_planned = review.plan.seconds * len(review.plan.directions)
        job = self._new_job("Client")
        warnings = list(filter(None, [self._scan_warning()]))
        self._launch("client", lambda: job.client(review, self._endpoint, warnings))

    def _stop_active(self, reason="Stopped by operator."):
        if self._pending == "discovery":
            self._cancel_search.set()
        elif self._job:
            self._job.cancel(reason)
            self._active_status = "Stopping"
            self._stop.configure(state="disabled")
        elif self._pending == "prepare":
            self._generation += 1
            self._pending = ""
            self._controls()
            self._say("Preparation cancelled. No test sent.")

    def _draw(self):
        canvas = self._plot
        canvas.delete("all")
        if not self._points:
            return
        width, height = canvas.winfo_width(), canvas.winfo_height()
        peak = max(max(p[2] for p in self._points), 1)
        span = max(self._points[-1][1], 1)
        # Bars follow observed time bounds. No interpolation across gaps.
        top = 23 * t._scale()
        for start, end, rate in self._points:
            left, right, level = width*start/span, width*end/span - 2, (height-top-1)*(1-rate/peak)+top
            canvas.create_rectangle(left, height, right, level, fill=t.SELECT, outline="")
            canvas.create_rectangle(left, level, right, level + 2*t._scale(), fill=t.ACCENT, outline="")
        role = "sender" if self._active_status == "Upload" else "receiver"
        canvas.create_text(8, 3, anchor="nw", fill=t.FG, font=t.tk_font(12),
                           text=f"Last {role} interval   {self._points[-1][2]:,.2f} Mbps")

    def _update_job(self, event, value):
        if event == "leg":
            if self._epoch != self._job_epoch:
                return
            metric, note = self._cards[value.direction]
            metric.configure(text=_rate(value))
            verified = "Adapter verified" if value.context.get("verified") else "Unverified"
            note.configure(text=f"{verified}   ·   {value.seconds:.2f} s" if value.seconds else verified)
        elif not self._job or self._job.stop.is_set():
            return
        elif event == "av_progress":
            self._active_status = value
            self._av.progress.configure(text=value)
        elif event == "direction":
            self._active_status = value.title()
            self._points.clear()
            self._plot.pack_forget()
        elif event == "interval":
            if len(self._points) == 600:
                self._points.pop(0)
            self._points.append(value)
            self._plot.pack(fill="x", before=self._other)
            self._draw()
        elif event == "listener":
            state, client = value
            self._active_status = "Ready · idle" if state in ("ready", "idle") else state.title()
            if client:
                self._active_status += "   " + client
            self._listener.configure(text=self._address + "\n" + self._active_status)

    def _finished(self, event, value):
        self._generation += 1
        task, self._pending = self._pending, ""
        self._worker = None
        job, self._job = self._job, None
        self.state.flow_busy = False
        if task == "av":
            self._av_finished(job, event, value)
            return
        if task == "discovery":
            if self._setup:
                self._setup.finish_search(value if event == "done" else None)
            self._controls()
            return
        if task == "probe":
            self._binary = value if event == "done" else None
            source = "Bundled" if self._using_bundled() else "Local"
            self._stock_label = f"{source} iPerf3 {value.version}" if self._binary else "iPerf3 unavailable"
        if task == "native":
            self._activity.pack_forget()
            if (event == "error" or self._job_epoch != self._epoch
                    or job.stop.is_set() and value.status != "cancelled"):
                self._review_native()
        self._indicator()
        self._controls()
        self._progress["value"] = int(task in ("native", "client") and event == "done"
                                      and value.status == "completed")
        if task == "server":
            self._listener.configure(text="Stopped")
        if task == "native" and self._job_epoch != self._epoch:
            self._say("Session cleared. Result discarded.")
        elif event == "error":
            self._say(value, t.ERROR)
        elif task == "probe":
            self._say("Ready. Use only an authorised endpoint.")
        elif task == "prepare":
            self._confirm(value)
        elif task == "server":
            message = job.reason or value.message or "One-off listener finished."
            self._listener.configure(text="Stopped   ·   " + message)
            self._say(message, t.WARNING if value.status != "completed" else t.FG_DIM)
        elif task in ("native", "client", "import"):
            if self._epoch != self._job_epoch:
                self._say("Session cleared. Unfinished result discarded.")
                return
            if task == "native" and job.stop.is_set() and value.status != "cancelled":
                # Stop arrived between worker completion and dispatch on the Tk thread.
                self._say("Test stopped. Result discarded.")
                return
            try:
                if task == "import" and isinstance(value, AVRecord):
                    self.session.add_av(value, self._epoch)
                    self._av_panel().show_latest()
                    self._show("AV")
                    self._say("Imported AV evidence. No test settings applied.")
                    return
                self.session.add_flow(value if task == "import" else [value], self._epoch)
            except ValueError as exc:
                if task == "native":
                    self._review_native()
                    self._controls()
                self._say(str(exc), t.ERROR)
                return
            self._show("Results")
            self._select()
            if task == "import":
                self._say("Imported offline. No test settings applied.")
            elif task == "native":
                self._format.set("Native Flow JSON")
                if exchange.in_memory(value):
                    self._say(f"Simulation {exchange.display_status(value)}. No network speed was measured.",
                              t.SUCCESS if value.status == "simulated" else t.WARNING)
                elif value.status == "completed":
                    self._say("Test complete. Export before clearing the session.", t.SUCCESS)
                elif value.status == "cancelled":
                    self._say(job.reason or "Test stopped.", t.WARNING)
                else:
                    self._say(f"Test {value.status}. Check the address and restart the server.", t.WARNING)
            elif value.status == "completed":
                self._say("Completed. Copy the summary or export the session.", t.SUCCESS)
            else:
                self._say(value.status.title() + ". Check the link and re-enable the server before retrying.",
                          t.WARNING)

    def _tick(self):
        if self._closing:
            return
        try:
            for _ in range(48):
                try:
                    generation, key, value = self._events.get_nowait()
                except Empty:
                    break
                if generation != self._generation:
                    continue
                if key in ("done", "error"):
                    self._finished(key, value)
                else:
                    self._update_job(key, value)
            now = monotonic()
            if now - self._last_check >= 1:
                self._last_check = now
                # On every page, because Port ID details lapse after five seconds without a check.
                if not engine.offline() and self.state.attachment.active:
                    self.state.attachment.check(path.snapshot(self.state.selected_iface))
                if self.state.flow_busy and self._mode in ("Client", "Server"):
                    self._other.configure(text=self._scan_warning())
            if self.state.flow_busy:
                elapsed = now - self._start_time
                if self._mode == "Native" and self._native_live:
                    phase = "Stopping" if self._job.stop.is_set() else self._job.phase
                    if self._active_status != phase:
                        self._active_status = phase
                        self._phase.configure(text=phase)
                if self._mode == "Server":
                    elapsed = max(elapsed, time() - self._wall)
                    left = max(0, 300-int(elapsed))
                    timer = f"{left//60}:{left%60:02d} remaining"
                    total = 300
                else:
                    timer, total = f"{elapsed:.1f} s elapsed", self._seconds_planned
                self._progress["value"] = min(elapsed / total, 1)
                role = "PiNT Flow" if self._mode == "Native" else f"Flow {self._mode.lower()}"
                if self._mode == "AV":
                    role = "AV synthetic UDP" if self._av_live else "AV simulation"
                self.indicator = f"{role}   ·   {self._active_status}   ·   {timer}"
                self._say(self.indicator, t.ACCENT)
                self._indicator()
        finally:
            if not self._closing:
                self._timer = self.root.after(120, self._tick)

    def _session_change(self):
        if self._epoch != self.session.generation:
            self._epoch = self.session.generation
            self._dismiss()
            self._stop_active("Session cleared.")
            if self._av:
                self._av.reset(clear=True)
            if self._view == "Native" and not self.state.flow_busy:
                self._review_native()
                self._controls()
            self.state.attachment.clear()
            self._plot.pack_forget()
            self._points.clear()
            for metric, note in (*self._cards.values(), *self._result_cards.values()):
                metric.configure(text="Pending")
                note.configure(text="No measurement yet")
            self._say("Session cleared.")
        elif len(self._selection) == len(self.session.flow_runs):
            # Flow history only grows between clears. Other tools also notify
            # this listener and must leave the selected run and details alone.
            return
        self._selection = {}
        for i, run in reversed(list(enumerate(self.session.flow_runs, 1))):
            origin = "SIMULATED" if run.native.get("source") == "simulated" else run.origin
            target = "In memory" if exchange.in_memory(run) else run.target[:42]
            name = f"{i}. {origin}   ·   {exchange.display_status(run)}   ·   {run.id[:8]}   ·   {target}"
            if (run.engine == "PiNT Flow TCP/1" and run.native.get("source") == "live"
                    and run.native.get("role") == "client"):
                mode = "Limited test" if run.native["config"].get("rate") else "Speed test"
                name = f"{i}. {mode}   ·   {target}   ·   {exchange.display_status(run)}"
            self._selection[name] = run
        options = list(self._selection) or ["No results"]
        self._history.configure(values=options)
        self._history.set(options[0])
        self._select()

    def _show_rates(self, record):
        """Summarise only a single complete pair of measured receiver rates."""
        if not (record and record.engine == "PiNT Flow TCP/1" and record.status == "completed"
                and record.native.get("schema") == "network.run/1"
                and record.native.get("source") == "live" and record.native.get("role") == "client"
                and len(record.legs) == 2
                and {leg.direction for leg in record.legs} == {"upload", "download"}
                and all(leg.receiver_mbps is not None and leg.seconds for leg in record.legs)):
            return False
        for leg in record.legs:
            value, note = self._result_cards[leg.direction]
            value.configure(text=f"{leg.receiver_mbps:,.2f} Mbps")
            note.configure(text=f"Receiver   ·   {leg.seconds:.2f} s")
        cap = record.native["config"].get("rate")
        title = f"Limited to {cap} Mbps" if cap else "LAN speed test"
        notes = " ".join(" ".join(record.warnings)[:300].split()) or "Server identity unverified."
        self._result_note.configure(text=f"{title}   ·   {notes}", text_color=t.WARNING if cap else t.FG_DIM)
        return True

    def _select(self, *_args, details=False):
        record = self._selection.get(self._history.get())
        if _args:
            self._say("Reviewing a session result. Export before clearing the session.")
        self._showing_details = details
        self._details.configure(text="Show summary" if details else "View details",
                                state="normal" if record else "disabled")
        repeat = bool(record and record.settings and record.origin == "Desktop" and not engine.offline())
        self._again.configure(state="normal" if repeat else "disabled")
        retry = (repeat and record.status == "partial" and
                 record.settings["direction"] == "sequential" and
                 sum(leg.status == "completed" for leg in record.legs) == 1)
        self._retry.configure(state="normal" if retry else "disabled")
        for button, visible in ((self._again, repeat), (self._retry, retry)):
            if visible:
                button.pack(side="left", padx=(0, 8), before=self._details)
            else:
                button.pack_forget()
        if not details and self._show_rates(record):
            self._report.pack_forget()
            self._overview.pack(before=self._result_tools, fill="x", pady=6)
            return
        self._overview.pack_forget()
        self._report.pack(before=self._result_tools, fill="x", pady=6)
        if not record:
            text = ("No Flow results in this session.\n\nImport stock iPerf3 JSON, Desktop JSON "
                    "or a native Flow run or group. No local engine is required.")
        elif record.native.get("schema") == "network.group/1":
            from network.flow_group import group_text
            text = group_text(record.native)
        else:
            text = exchange.summary(record)
            in_memory = exchange.in_memory(record)
            if in_memory:
                text += "\nSimulated receiver totals only. No network path or link speed was measured."
            elif (record.engine == "PiNT Flow TCP/1" and not details
                  and record.native.get("config", {}).get("rate")):
                text += "\nThis test is capped. Maximum link speed is unknown."
            elif record.native:
                clock = record.native["clock"]
                uncertainty = clock["uncertainty_ms"]
                text += "\nClock uncertainty   " + ("unknown" if uncertainty is None else f"{uncertainty} ms")
            if details and in_memory:
                text += "\n\nReceiver windows"
                for row in record.native["intervals"]:
                    if row["role"] == "receiver" and not row.get("omitted"):
                        text += (f"\n{row['direction'].title()}   ·   {row['seconds']:.3f} s"
                                 f"   ·   {row['bytes']:,} bytes   ·   {row['mbps']:.3f} Mbps")
            elif details:
                text += "\n\nInterface counters include other traffic. Link rate is separate from throughput."
                for leg in record.legs:
                    text += (f"\n\n{leg.direction.title()}   ·   {leg.role}   ·   {leg.engine or record.engine}\n"
                             f"Observed local   {leg.local or 'unknown'}    Peer   {leg.remote or 'unknown'}\n"
                             + json.dumps(leg.context, ensure_ascii=False, indent=2))
                if record.native:
                    text += "\n" + json.dumps({key: record.native[key] for key in
                        ("source", "endpoint_id", "profile_revision", "experiment_id", "group_id", "clock")},
                                              indent=2)
        self._report.configure(state="normal")
        self._report.delete("1.0", "end")
        self._report.insert("1.0", text)
        self._report.configure(state="disabled")

    def _repeat(self, missing=False):
        run = self._selection.get(self._history.get())
        if engine.offline() or self.state.flow_busy or self._pending or not run or not run.settings:
            return
        cfg = run.settings
        self._refresh_sources()
        if cfg["source"] and cfg["source"] not in self._link.addresses:
            self._say("Previous bind unavailable. Select the original adapter.", t.WARNING)
            return
        self._source.set(cfg["source"] or _OS)
        _replace(self._host, run.target)
        _replace(self._port, run.port)
        self._rate.configure(state="normal")
        for name in ("seconds", "streams", "interval", "rate"):
            _replace(getattr(self, "_" + name), cfg[name])
        direction = cfg["direction"]
        if missing:
            complete = {leg.direction for leg in run.legs if leg.status == "completed"}
            direction = "download" if "upload" in complete else "upload"
        self._direction.set(next(k for k, v in _DIRECTIONS.items() if v == direction))
        self._protocol.set(run.protocol)
        self._show("Client")
        self._say("Settings restored. Re-enable the server if needed, then press Start.")

    def _copy(self, redacted=False):
        run = self._selection.get(self._history.get())
        if run:
            widgets.copy_to_clipboard(self.root, exchange.summary(run, redacted))
            self._say("Redacted summary copied." if redacted else "Summary copied.", t.SUCCESS)

    def _import(self):
        if self.state.flow_busy or self._pending:
            return
        filename = filedialog.askopenfilename(title="Import offline evidence",
                                              filetypes=[("JSON", "*.json *.jsonl *.ndjson"), ("All", "*")])
        if filename:
            self._job_epoch = self._epoch
            self._say("Validating offline evidence…")
            self._launch("import", lambda: exchange.load(filename, allow_av=True))

    def _save(self):
        record = self._selection.get(self._history.get())
        if not record:
            self._say("Select or import a Flow result first.")
            return
        choice = self._format.get()
        original = None
        if choice.startswith("Original"):
            direction = choice.split()[-1]
            original = next((leg.raw for leg in record.legs if leg.direction == direction), "")
            if not original:
                self._say("No original output for this direction.", t.WARNING)
                return
        ext = ".csv" if choice.endswith("CSV") else ".json"
        if original:
            try:
                json.loads(original)
            except ValueError:
                ext = ".jsonl" if '"event"' in original.splitlines()[0] else ".txt"
        filename = filedialog.asksaveasfilename(title=choice, defaultextension=ext,
                                               initialfile="pint-" + choice.lower().replace(" ", "-") + ext)
        if not filename:
            return
        try:
            if original:
                Path(filename).write_bytes(original.encode())
            elif choice.endswith("CSV"):
                exchange.save_csv(filename, self.session.flow_runs, choice.startswith("Redacted"))
            elif choice == "Desktop JSON":
                exchange.save_json(filename, [record])
            else:
                save_native(filename, record)
            self._say("Flow evidence saved.", t.SUCCESS)
        except (OSError, ValueError) as exc:
            self._say(str(exc)[:240], t.ERROR)

    def on_interface_changed(self):
        self._dismiss()
        self.state.attachment.clear()
        self._stop_active("Adapter changed. Review the path before starting again.")
        # A deferred refresh must not keep Use OS route from the previous adapter.
        self._sources_stale = True
        if self._av and not self._av_live:
            self._av.reset()
        if self._view == "AV":
            self._say("Adapter changed. Review the source before starting again.", t.WARNING)
            return
        if self._view == "Native":
            if not self.state.flow_busy:
                self._review_native()
                self._controls()
            self._say("Adapter changed. Check the source before starting again.")
            return
        if engine.offline():
            return
        self._refresh_sources(reset=True)
        self._say("Adapter changed. Check the source before starting again.")

    def shutdown(self):
        self.root.after_cancel(self._timer)
        self._dismiss()
        self._close_setup()
        self.stop_workers()
        if self._av_live and not self.state.flow_busy:
            self._av_period(False)
            self._av_live = False

    def stop_workers(self):
        """Also safe when the Tcl interpreter has already gone away."""
        self._closing = True
        self._native_job = None
        self._cancel_probe.set()
        self._cancel_search.set()
        if self._job:
            self._job.cancel("Closing PiNT.")
        self._generation += 1
        if self._worker and self._pending in ("probe", "client", "server", "native", "discovery", "av"):
            self._worker.join(timeout=4)
        if not self._worker or not self._worker.is_alive():
            self.state.flow_busy = False
            self._job = self._worker = None
            self._pending = ""


class _NativeSetup:
    """Inline address review. Only the separate Start button can create a job."""

    SPEED_NOTE = "10 seconds up, then 10 seconds down. This can briefly slow other traffic."
    TRUST_NOTE = "Use a trusted network. Server identity is unverified."
    HINT = "Start a Flow server on the other computer, then find it or enter its IP."

    def __init__(self, tab, link, sources):
        self.tab, self.link = tab, link
        self.iface = tab.state.selected_iface
        self.limited = False
        self.timer = None
        self.servers = ()
        self.search_source = ""
        self.switch = _button(tab._native_header, "Use limited test", self.toggle_mode,
                              side="right", width=130)
        self.frame = ctk.CTkFrame(tab._pages["Native"], fg_color="transparent")
        self.frame.pack(fill="x")
        card = widgets.card(self.frame)
        card.pack(fill="x", pady=(14, 8))
        fields = ctk.CTkFrame(card, fg_color="transparent")
        fields.pack(fill="x", padx=(20, 8), pady=(12, 16))
        local = _row(fields)
        self.source = None
        if len(sources) == 1:
            self._address = sources[0]
            origin = _label(local, f"This computer   ·   {link.name}   ·   {self._address}", 14, t.FG)
            origin.pack_configure(side="left", expand=True)
        else:
            self.source = _field(local, f"This computer   ·   {link.name}", "Choose IPv4",
                                 options=list(sources), expand=True)
            self.source.configure(command=self.source_changed)
        self.limits = ctk.CTkFrame(local, fg_color="transparent")
        self.rate = _field(self.limits, "Limit (Mbps)", "1", 105)
        row = _row(fields)
        self.host = _field(row, "Flow server IPv4", expand=True)
        self.port = _field(row, "TCP port", "5202", 86)
        self.find = _button(row, "Find servers", self.find_servers, width=126)
        self.find.pack_configure(anchor="s", padx=(0, 12))
        self.find.configure(text_color=t.ACCENT)
        for widget, limit in ((self.host, 15), (self.port, 5), (self.rate, 3)):
            check = self.frame.register(lambda text, size=limit: self.endpoint_edit(text, size))
            widget.configure(validate="key", validatecommand=(check, "%P"))
        self.hint = _label(self.frame, self.HINT)
        self.choices = ctk.CTkFrame(self.frame, fg_color="transparent")
        self.choices.pack(fill="x")

    @property
    def action(self):
        return "Start limited test" if self.limited else "Start speed test"

    @property
    def address(self):
        return self.source.get() if self.source else self._address

    def _touch(self):
        # Begin the existing two-minute review window on first interaction.
        if self.timer is None:
            self.opened, self.wall = monotonic(), time()
            self.timer = self.tab.root.after(120_000, self.expire)

    def _current(self):
        tab = self.tab
        if (tab._setup is not self or tab._closing or tab._view != "Native"
                or not tab._parent.winfo_ismapped() or tab.state.flow_busy):
            return False
        self._touch()
        age, elapsed = monotonic() - self.opened, time() - self.wall
        if not (0 <= age < 120 and 0 <= elapsed < 120 and abs(age - elapsed) <= 1):
            self.expire()
            return False
        if (tab.state.selected_iface != self.iface or engine.offline()
                or flow_client.server_availability()):
            tab._say("Adapter or availability changed. Reopen Speed test.", t.WARNING)
            return False
        return True

    def toggle_mode(self):
        if not self._current() or self.tab._pending:
            return
        self.limited = not self.limited
        if self.limited:
            self.limits.pack(side="right")
            note = "2 seconds each way. Set 1 to 100 Mbps within the server limit."
        else:
            self.limits.pack_forget()
            note = self.SPEED_NOTE
        self.tab._native_note.configure(text=note)
        self.tab._native_title.configure(text="Limited test" if self.limited else "LAN speed test")
        self.switch.configure(text="Use speed test" if self.limited else "Use limited test")
        self.tab._say(self.TRUST_NOTE)
        self._show_terms()

    def _show_terms(self):
        if self.tab._setup is not self or self.tab._pending:
            return
        self.tab._start_action(True)
        if self.choices.winfo_children():
            return
        self.hint.configure(text=self.HINT, text_color=t.FG_DIM)
        server = self._matching_server()
        if server and server.mode == "limited":
            limit = server.max_bps // 1_000_000
            self.hint.configure(text=f"Limited test only. Choose up to {limit} Mbps for this server.",
                                text_color=t.FG_MUTED if self.limited else t.WARNING)
        elif server and server.mode == "speed":
            self.hint.configure(text="Switch to a speed test to use this server."
                                if self.limited else "Check the server address before starting the speed test.",
                                text_color=t.WARNING if self.limited else t.FG_MUTED)
        elif server:
            self.hint.configure(text="Check the test mode on the server before starting.")

    def _matching_server(self):
        endpoint = self.host.get(), self.port.get().lstrip("0")
        return next((s for s in self.servers if (s.host, str(s.port)) == endpoint), None)

    def endpoint_edit(self, text, limit):
        allowed = "0123456789." if limit == 15 else "0123456789"
        if len(text) > limit or any(c not in allowed for c in text):
            return False
        self._touch()
        if limit != 3:
            # Tk has not committed the new entry value during validation.
            self.tab.root.after_idle(self._show_terms)
        return True

    def destroy(self):
        if self.timer is not None:
            self.tab.root.after_cancel(self.timer)
        self.switch.destroy()
        self.frame.destroy()

    def expire(self):
        if self.tab._setup is self:
            self.tab._review_native()
            self.tab._controls()
            self.tab._say("Setup expired. Choose the server again.", t.WARNING)

    def _clear_choices(self):
        for row in self.choices.winfo_children():
            row.destroy()

    def source_changed(self, *_):
        self._touch()
        self.tab._cancel_search.set()
        self._clear_choices()
        self.servers = ()
        _replace(self.host, "")
        _replace(self.port, "5202")
        self.hint.configure(text=self.HINT, text_color=t.FG_DIM)
        self.tab._say(self.TRUST_NOTE)

    def _same_source(self):
        current = path.snapshot(self.iface, native=True)
        return (self.search_source == self.address and current.name == self.link.name
                and current.mac == self.link.mac and self.search_source in flow_source.sources(current))

    def find_servers(self):
        tab = self.tab
        if tab._setup is not self:
            return
        if tab._pending == "discovery":
            tab._cancel_search.set()
            self.find.configure(state="disabled")
            return
        if tab._pending or not self._current():
            return
        source = self.search_source = self.address
        if source not in flow_source.sources(self.link) or not self._same_source():
            tab._say("Check the selected adapter and choose a source IPv4 address.", t.WARNING)
            return
        self._clear_choices()
        self.servers = ()
        self.find.configure(text="Cancel search")
        if self.source:
            self.source.configure(state="disabled")
        self.switch.configure(state="disabled")
        self.hint.configure(text="Looking for PiNT Flow servers on this adapter…", text_color=t.ACCENT)
        tab._say("Searching with mDNS. No test traffic.")
        cancel = tab._cancel_search = Event()
        link = self.link
        tab._launch("discovery", lambda: flow_discovery.discover(link, source, cancel))

    def finish_search(self, servers):
        if self.source:
            self.source.configure(state="normal")
        self.switch.configure(state="normal")
        self.find.configure(text="Find servers", state="normal")
        if self.tab._cancel_search.is_set():
            if self.search_source:
                self.hint.configure(text="Search cancelled. You can still enter an IPv4 address.",
                                    text_color=t.FG_DIM)
                self.tab._say(self.TRUST_NOTE)
            return
        if not self._current():
            return
        if not self._same_source():
            self.source_changed()
            self.tab._say("Adapter changed. Reopen Speed test and check the source.", t.WARNING)
            return
        self.tab._say(self.TRUST_NOTE)
        if servers is None:
            self.hint.configure(text="Search unavailable. Check local network access or enter the IPv4 address.",
                                text_color=t.WARNING)
            return
        if not servers:
            self.hint.configure(text="No servers found. Check that the server is advertising on this LAN "
                                "or enter its IPv4 address.", text_color=t.FG_MUTED)
            return
        self.servers = servers
        self.hint.configure(text="Choose a server, then check its address before starting.", text_color=t.FG)
        for server in servers:
            row = _row(self.choices, 2)
            _button(row, "Choose", lambda item=server: self.choose_server(item), side="right")
            endpoint = f"{server.host}:{server.port}"
            mode = ("Speed test" if server.mode == "speed" else
                    f"Limited to {server.max_bps / 1_000_000:g} Mbps" if server.mode else "Check mode")
            # Flow's default instance name repeats the address and port.
            default = f"PiNT Flow {server.host.replace('.', '-')} ({server.port})"
            name = "" if server.name == default else f"    ·    {server.name[:35]}"
            _label(row, f"{endpoint}    ·    {mode}{name}", 13, t.FG).pack_configure(side="left", expand=True)

    def choose_server(self, server):
        if self.tab._pending or server not in self.servers or not self._current():
            return
        if not self._same_source():
            self.source_changed()
            self.tab._say("Adapter changed. Reopen Speed test and check the source.", t.WARNING)
            return
        _replace(self.host, server.host)
        _replace(self.port, server.port)
        if server.mode == "limited" and not self.limited:
            self.toggle_mode()
        self._clear_choices()
        self._show_terms()
        self.tab._say(self.TRUST_NOTE)

    def submit(self):
        tab = self.tab
        if tab._pending or not self._current() or tab._tap_conflict():
            return
        try:
            rate = "auto"
            if self.limited:
                text = self.rate.get()
                if not text.isascii() or not text.isdigit() or len(text) > 3:
                    raise flow_source.SetupError("Choose a whole number from 1 to 100 Mbps.")
                rate = int(text)
            review = flow_source.prepare(self.link, self.address, self.host.get(), self.port.get(), rate)
            server = self._matching_server()
            if server:
                if server.mode == "speed" and self.limited:
                    raise flow_source.SetupError("Switch to a speed test to use this server.")
                if server.mode == "limited" and (not self.limited or rate * 1_000_000 > server.max_bps):
                    limit = server.max_bps // 1_000_000
                    raise flow_source.SetupError(f"Use a limited test of at most {limit} Mbps on this server.")
            iface = self.iface
            job = flow_client.NativeJob.server(review, lambda: path.snapshot(iface, native=True))
        except Exception as exc:
            message = str(exc) if isinstance(exc, flow_source.SetupError) else "Check the source and server address."
            tab._say(message, t.WARNING)
            return
        cap = f"   ·   {review.plan.rate} Mbps limit" if self.limited else ""
        tab._native_note.configure(text=f"{self.address}   →   {review.plan.host}:{review.plan.port}"
                                   f"   ·   {review.plan.duration} seconds each way{cap}")
        tab._close_setup()
        tab._start_native(job)
