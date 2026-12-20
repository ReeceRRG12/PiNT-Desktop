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

from gui import theme as t, widgets
from network import flow_client, flow_source
from network import flow_engine as engine, flow_exchange as exchange, flow_path as path
from network.flow_jobs import WINDOWS_UDP_NOTE, Job, Plan, prepare
from network.flow_native import save_native

_OS = "Use OS route"
_UNAVAILABLE = "Unavailable"
_DIRECTIONS = {"Quick Test": "sequential", "Upload only": "upload", "Download only": "download"}
_VIEWS = {"Native": "Native client", "Client": "iPerf3 client",
          "Server": "iPerf3 server", "Results": "Results"}


def _row(parent, pad=4):
    frame = ctk.CTkFrame(parent, fg_color="transparent")
    frame.pack(fill="x", pady=pad)
    return frame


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
    button = factory(parent, text, callback, width=width, height=33)
    button.pack(side=side, padx=3)
    # CTk buttons have no default keyboard activation.
    tk.Frame.configure(button, takefocus=True)
    tk.Frame.bind(button, "<Return>", lambda event: button.invoke())
    tk.Frame.bind(button, "<space>", lambda event: button.invoke())
    tk.Frame.bind(button, "<FocusIn>", lambda event: button.configure(border_color=t.FG, border_width=2))
    tk.Frame.bind(button, "<FocusOut>", lambda event: button.configure(
        border_color=t.DIVIDER, border_width=0 if primary else 1))
    return button


def _field(parent, title, value="", width=90, options=None, expand=False, hint=""):
    frame = ctk.CTkFrame(parent, fg_color="transparent")
    frame.pack(side="left", fill="x", expand=expand, padx=(0, 9))
    _label(frame, title, 12)
    if options:
        control = ctk.CTkOptionMenu(frame, values=list(options), width=width, height=34,
                                    dynamic_resizing=False, fg_color=t.PANEL, text_color=t.FG,
                                    button_color=t.DIVIDER, button_hover_color=t.NAV_ACTIVE,
                                    font=t.font(13), dropdown_font=t.font(13))
        control.set(value or options[0])
        tk.Frame.configure(control, takefocus=True)
        tk.Frame.bind(control, "<space>", control._clicked)
        tk.Frame.bind(control, "<Down>", control._clicked)
        tk.Frame.bind(control, "<FocusIn>", lambda event: control.configure(button_color=t.ACCENT))
        tk.Frame.bind(control, "<FocusOut>", lambda event: control.configure(button_color=t.DIVIDER))
    else:
        control = ctk.CTkEntry(frame, width=width, height=34, fg_color=t.PANEL,
                               border_color=t.DIVIDER, border_width=1, text_color=t.FG,
                               placeholder_text=hint, font=t.font(14))
        if value:
            control.insert(0, value)
    control.pack(fill="x")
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


class FlowTab:
    def __init__(self, parent, root, state, indicator, other_active, workbook):
        self.root, self.state, self.session = root, state, state.session
        self._parent = parent
        self._indicator, self._other_active, self._workbook = indicator, other_active, workbook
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
        panel = ctk.CTkFrame(parent, fg_color="transparent")
        panel.pack(fill="both", expand=True, padx=18, pady=(8, 0))
        nav = _row(panel, 2)
        self._tabs = {name: _button(nav, title, lambda n=name: self._visit(n), width=104)
                      for name, title in _VIEWS.items()}
        self._engine_label = widgets.status_label(nav, "Memory only")
        self._engine_label.pack(side="right", padx=6)

        # Fixed status and Stop remain accessible even with Advanced expanded.
        footer = ctk.CTkFrame(panel, fg_color=t.SIDEBAR, corner_radius=9)
        footer.pack(side="bottom", fill="x", pady=(6, 0))
        self._start = _button(footer, "Start", self._begin, primary=True, side="right", width=120)
        self._stop = _button(footer, "Stop", self._stop_active, side="right", width=104)
        self._stop.configure(text_color=t.ERROR)
        self._status = ctk.CTkLabel(footer, text="", anchor="w", justify="left",
                                    text_color=t.FG, font=t.font(13), height=44)
        self._status.pack(fill="x", expand=True, padx=12, pady=4)
        self._status.configure(wraplength=415)
        self._progress = widgets.scan_progressbar(panel, mode="determinate", maximum=1,
                                                  side="bottom", fill="x", pady=(3, 0))
        self._pages = {name: ctk.CTkScrollableFrame(panel, fg_color="transparent",
                                                    scrollbar_button_color=t.DIVIDER)
                       for name in _VIEWS}
        self._native(self._pages["Native"])
        self._client(self._pages["Client"])
        self._server(self._pages["Server"])
        self._results(self._pages["Results"])
        self._say("Ready. No test has started.")

    def _native(self, page):
        self._native_title = _label(page, "PiNT Flow", 20, t.FG, True)
        _label(page, "Upload then download", 15, t.ACCENT, True)
        self._native_note = _label(page, "", 14, t.FG_MUTED)

    def _client(self, page):
        first = _row(page)
        self._host = _field(first, "Destination IP or hostname", expand=True, hint="Wired IP or hostname")
        self._port = _field(first, "Port", "5201", 78)
        self._direction = _field(first, "Direction", width=142, options=list(_DIRECTIONS))
        self._host.bind("<Return>", lambda event: self._begin() if self._view == "Client" else None)
        second = _row(page)
        self._source = _field(second, "Source on selected adapter", options=[_OS], expand=True)
        self._advanced_button = _button(second, "Advanced  ▾", self._toggle, width=112)
        self._advanced = ctk.CTkFrame(page, fg_color="transparent")
        opts = _row(self._advanced)
        self._protocol = _field(opts, "Protocol", options=["TCP", "UDP"], width=95)
        self._seconds = _field(opts, "Seconds", "5", 75)
        self._streams = _field(opts, "Streams", "1", 72)
        self._interval = _field(opts, "Interval (s)", "1", 83)
        self._rate = _field(opts, "UDP total (Mbps)", "1", 118)
        _label(self._advanced, "1 to 60 s   ·   1 to 8 streams   ·   0.25 to 10 s reports   ·   "
               "UDP only, 0.01 to 1,000 Mbps split across streams", 12)
        self._engine_settings(self._advanced)
        self._plan_label = _label(page, "", 13, t.FG_MUTED)
        for control in (self._rate, self._seconds, self._streams, self._interval):
            control.bind("<KeyRelease>", self._preview)
        for menu in (self._protocol, self._direction):
            menu.configure(command=self._preview)
        self._preview()
        self._cards = {}
        cards = _row(page, 8)
        for direction in ("upload", "download"):
            card = ctk.CTkFrame(cards, fg_color=t.PANEL, corner_radius=10)
            card.pack(side="left", fill="both", expand=True, padx=(0, 8))
            box = ctk.CTkFrame(card, fg_color="transparent")
            box.pack(fill="both", expand=True, padx=14, pady=9)
            _label(box, direction.upper(), 12, t.FG_DIM, True)
            self._cards[direction] = (_label(box, "Pending", 16, t.ACCENT, True),
                                      _label(box, "No measurement yet", 12))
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
        _label(page, "Any reachable stock client can test without pairing. Allow TCP control "
               "and, for UDP tests, UDP data on the same port. PiNT leaves the firewall alone.")
        _label(page, "Expiry interrupts active tests. One-off accepts a single direction. "
               "Choose successive tests for Quick Test.", 13, t.WARNING)
        if sys.platform == "win32":
            _label(page, WINDOWS_UDP_NOTE, 13, t.WARNING)
        self._listener = _label(page, "Stopped", 16, t.FG, True)
        self._example = _label(page, "", 14, t.ACCENT)
        tools = _row(page)
        _button(tools, "Copy client example", self._copy_example, width=148)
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
        _label(row, "Applies to client and server for this session.", 12)

    def _results(self, page):
        row = _row(page)
        self._history = _field(row, "Session records  ·  newest first", options=["No results"], expand=True)
        self._history.configure(command=self._select)
        self._import_btn = _button(row, "Import JSON…", self._import, width=112)
        self._report = ctk.CTkTextbox(page, height=172, wrap="word", fg_color=t.PANEL,
                                      text_color=t.FG, font=t.font(13), padx=12, pady=8)
        self._report.pack(fill="x", pady=6)
        tools = _row(page)
        self._again = _button(tools, "Run again", self._repeat)
        self._retry = _button(tools, "Retry missing", lambda: self._repeat(True))
        _button(tools, "Copy summary", self._copy, width=110)
        _button(tools, "Copy redacted", lambda: self._copy(True), width=108)
        _button(tools, "View details", lambda: self._select(details=True), width=95)
        export = _row(page)
        self._format = _field(export, "Export", width=182,
                              options=["Flow CSV", "Redacted Flow CSV", "Desktop JSON",
                                       "Native Flow JSON", "Original upload", "Original download"])
        _button(export, "Save…", self._save, True)
        _button(export, "Session workbook", self._workbook, width=140)
        _label(page, "CSV includes all Flow records. JSON and original output use the selected run. "
               "Redacted copies and CSV omit identifiers, times, free text and raw evidence. "
               "The session workbook contains identifiers.", 12)
        self._select()

    def _say(self, text, colour=t.FG):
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
        problem = flow_client.availability()
        if not problem and not engine.offline():
            problem = flow_client.server_availability()
        self._native_live = not (problem or engine.offline())
        self._native_job = None if problem or self._native_live else flow_client.NativeJob()
        self._native_title.configure(text="PiNT Flow" if problem else
                                     "LAN speed test" if self._native_live else "Offline simulation")
        message = ("On the other computer, start a LAN speed test server in PiNT Flow. "
                   "Each direction runs for 10 seconds. This can briefly slow other traffic."
                   if self._native_live else
                   "Offline example in memory at 1 Mbps for two seconds each way. "
                   "No network speed is measured.")
        self._native_note.configure(text=problem or message, text_color=t.WARNING if problem else t.FG_MUTED)

    def _visit(self, name):
        """Only an explicit visit to an iPerf3 page may start discovery."""
        if self._closing or self.state.flow_busy or self._pending or self._review:
            return
        if name in ("Client", "Server") and engine.offline():
            self._say(engine.OFFLINE_NOTICE, t.WARNING)
            return
        self._native_job = None
        if name == "Native":
            self._review_native()
            self._say("Ready. No test has started.")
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
            self._tabs[key].configure(text_color=t.ACCENT if key == name else t.FG_DIM,
                                      fg_color=t.NAV_ACTIVE if key == name else t.PANEL)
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
        label = ("TCP/1" if self._native_live else "Offline") if native else (
            "Results" if self._view == "Results" else self._stock_label)
        self._engine_label.configure(text=label)
        if self._view == "Results":
            self._start.pack_forget()
        elif not self._start.winfo_manager():
            self._start.pack(side="right", before=self._stop, padx=3)
        action = "Set up test" if self._native_live else "Run simulation"
        self._start.configure(text=action if native else "Start server" if self._view == "Server" else "Start",
                              state="normal" if start else "disabled", text_color_disabled=t.FG_DIM,
                              fg_color=t.ACCENT if start else t.PANEL)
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

    def _scan_warning(self):
        return "Another tool is active and may affect the measurement." if self._other_active() else ""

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

        self._worker = Thread(target=worker, daemon=True)
        self._worker.start()

    def _open_setup(self):
        if (self._closing or self._review or self._pending or self.state.flow_busy
                or self._view != "Native" or not self._parent.winfo_ismapped()):
            return
        if engine.offline() or flow_client.server_availability():
            self._say("Native tests are unavailable. Reopen the native client.", t.WARNING)
            return
        try:
            link = path.snapshot(self.state.selected_iface, native=True)
            sources = flow_source.sources(link)
        except Exception:
            sources = ()
        if not sources:
            self._say("Choose an active Desktop adapter with a unique IPv4 address.", t.WARNING)
            return
        self._review = _NativeSetup(self, link, sources)

    def _start_native(self, job):
        if (self._closing or self._pending or self.state.flow_busy or self._review
                or self._view != "Native" or not self._parent.winfo_ismapped()):
            job.cancel()
            return
        if len(self.session.flow_runs) >= exchange.MAX_RUNS:
            job.cancel()
            self._review_native()
            self._say("Session full. Export and clear before another test.", t.WARNING)
            return
        self._native_job = None
        self._seconds_planned = job.planned_seconds
        if job.rate_limit:
            self._native_title.configure(text="Limited test")
            self._native_note.configure(text=f"Up to {job.rate_limit} Mbps for two seconds each way.")
        self._new_job("Native", job)
        self._launch("native", job.run)

    def _begin(self):
        if (self._closing or not self._parent.winfo_ismapped() or self.state.flow_busy or self._pending
                or self._review or self._view == "Results"):
            return
        if self._view == "Native":
            if self._native_live:
                self._open_setup()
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
        window.geometry("560x465")
        self._review = window
        buttons = ctk.CTkFrame(window, fg_color="transparent")
        buttons.pack(side="bottom", fill="x", padx=16, pady=10)
        frame = ctk.CTkScrollableFrame(window, fg_color="transparent")
        frame.pack(fill="both", expand=True, padx=16, pady=8)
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

    def _dismiss(self):
        if self._review:
            self._review.destroy()
            self._review = None
            self._say("Review cancelled. No traffic sent.")

    def _new_job(self, mode, native_job=None):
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

        self._job = Job(self._binary, self.state.selected_iface, self.state.attachment, emit)
        return self._job

    def _start_client(self, review):
        if engine.offline() or self.state.flow_busy or self._pending:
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
        if self._job:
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
            canvas.create_rectangle(width*start/span, height-1, width*end/span-1,
                                    (height-top-1)*(1-rate/peak)+top, fill=t.ACCENT, outline="")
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
        if task == "probe":
            self._binary = value if event == "done" else None
            source = "Bundled" if self._using_bundled() else "Local"
            self._stock_label = f"{source} iPerf3 {value.version}" if self._binary else "iPerf3 unavailable"
        if task == "native":
            self._review_native()
        self._indicator()
        self._controls()
        self._progress["value"] = 0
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
            self._say(message, t.WARNING if value.status != "completed" else t.FG)
        elif task in ("native", "client", "import"):
            if self._epoch != self._job_epoch:
                self._say("Session cleared. Unfinished result discarded.")
                return
            if task == "native" and job.stop.is_set() and value.status != "cancelled":
                # Stop arrived between worker completion and dispatch on the Tk thread.
                self._say("Test stopped. Result discarded.")
                return
            try:
                self.session.add_flow(value if task == "import" else [value], self._epoch)
            except ValueError as exc:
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
                    speeds = "   ·   ".join(f"{leg.direction.title()} {leg.receiver_mbps:,.2f} Mbps"
                                            for leg in value.legs)
                    self._say(speeds, t.SUCCESS)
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
                if self._view != "Native" and not engine.offline() and self.state.attachment.active:
                    self.state.attachment.check(path.snapshot(self.state.selected_iface))
                if self.state.flow_busy and self._mode != "Native":
                    self._other.configure(text=self._scan_warning())
            if self.state.flow_busy:
                elapsed = now - self._start_time
                if self._mode == "Server":
                    elapsed = max(elapsed, time() - self._wall)
                    left = max(0, 300-int(elapsed))
                    timer = f"{left//60}:{left%60:02d} remaining"
                    total = 300
                else:
                    timer, total = f"{elapsed:.1f} s elapsed", self._seconds_planned
                self._progress["value"] = min(elapsed / total, 1)
                self.indicator = f"Flow {self._mode.lower()}   ·   {self._active_status}   ·   {timer}"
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
            if self._view == "Native" and not self.state.flow_busy:
                self._review_native()
                self._controls()
            self.state.attachment.clear()
            self._plot.pack_forget()
            self._points.clear()
            for metric, note in self._cards.values():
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
            self._selection[name] = run
        options = list(self._selection) or ["No results"]
        self._history.configure(values=options)
        self._history.set(options[0])
        self._select()

    def _select(self, *_args, details=False):
        record = self._selection.get(self._history.get())
        repeat = bool(record and record.settings and record.origin == "Desktop" and not engine.offline())
        self._again.configure(state="normal" if repeat else "disabled")
        retry = (repeat and record.status == "partial" and
                 record.settings["direction"] == "sequential" and
                 sum(leg.status == "completed" for leg in record.legs) == 1)
        self._retry.configure(state="normal" if retry else "disabled")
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
            self._launch("import", lambda: exchange.load(filename))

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
        self.stop_workers()

    def stop_workers(self):
        """Also safe when the Tcl interpreter has already gone away."""
        self._closing = True
        self._native_job = None
        self._cancel_probe.set()
        if self._job:
            self._job.cancel("Closing PiNT.")
        self._generation += 1
        if self._worker and self._pending in ("probe", "client", "server", "native"):
            self._worker.join(timeout=4)
        if not self._worker or not self._worker.is_alive():
            self.state.flow_busy = False
            self._job = self._worker = None
            self._pending = ""


class _NativeSetup:
    """One native server test. Choosing a mode never starts a transfer."""

    SPEED_NOTE = ("Upload then download for 10 seconds each. "
                  "This can briefly slow other traffic. Use Stop at any time.")
    TRUST_NOTE = "Use a trusted network. The server identity is unverified."

    def __init__(self, tab, link, sources):
        self.tab, self.link = tab, link
        self.iface = tab.state.selected_iface
        self.opened, self.wall = monotonic(), time()
        self.window = window = ctk.CTkToplevel(tab.root)
        window.title("PiNT Flow")
        window.transient(tab.root)
        window.configure(fg_color=t.BG)
        window.geometry("560x410")
        buttons = ctk.CTkFrame(window, fg_color="transparent")
        buttons.pack(side="bottom", fill="x", padx=16, pady=12)
        _button(buttons, "Cancel", tab._dismiss)
        self.start = _button(buttons, "Start speed test", self.submit, True, "right", 155)
        self.switch = _button(buttons, "Use limited test", self.toggle_mode, width=145)
        frame = ctk.CTkScrollableFrame(window, fg_color="transparent")
        frame.pack(fill="both", expand=True, padx=16, pady=8)
        self.title = _label(frame, "LAN speed test", 18, t.FG, True)
        self.source = _field(_row(frame), f"From this computer   ·   {link.name}",
                             sources[0] if len(sources) == 1 else "Choose IPv4",
                             options=list(sources), expand=True)
        row = _row(frame)
        self.host = _field(row, "Server IPv4", expand=True)
        self.port = _field(row, "TCP port", "5202", 88)
        self.limited = False
        self.limits = _row(frame)
        self.rate = _field(self.limits, "Limit per direction (Mbps)", "1", 180)
        self.limits.pack_forget()
        self.note = _label(frame, self.SPEED_NOTE)
        for widget, limit in ((self.host, 15), (self.port, 5), (self.rate, 3)):
            check = window.register(lambda text, size=limit: self.endpoint_edit(text, size))
            widget.configure(validate="key", validatecommand=(check, "%P"))
        self.status = _label(frame, self.TRUST_NOTE)
        window.protocol("WM_DELETE_WINDOW", tab._dismiss)
        window.bind("<Escape>", lambda _: tab._dismiss())
        self.timer = window.after(120_000, self.expire)
        window.grab_set()
        self.host.focus_set()

    def toggle_mode(self):
        self.limited = not self.limited
        if self.limited:
            self.limits.pack(fill="x", pady=4, before=self.note)
            self.note.configure(text="Select Limited test on the server. Choose 1 to 100 Mbps "
                                "within its limit. Each direction runs for two seconds.")
        else:
            self.limits.pack_forget()
            self.note.configure(text=self.SPEED_NOTE)
        self.title.configure(text="Limited test" if self.limited else "LAN speed test")
        self.switch.configure(text="Use speed test" if self.limited else "Use limited test")
        self.start.configure(text="Start limited test" if self.limited else "Start speed test")
        self.status.configure(text=self.TRUST_NOTE, text_color=t.FG_DIM)

    def endpoint_edit(self, text, limit):
        allowed = "0123456789." if limit == 15 else "0123456789"
        return len(text) <= limit and all(c in allowed for c in text)

    def destroy(self):
        self.window.after_cancel(self.timer)
        self.window.destroy()

    def expire(self):
        if self.tab._review is self:
            self.tab._dismiss()
            self.tab._say("Setup expired. Open a fresh test.", t.WARNING)

    def submit(self):
        tab = self.tab
        if tab._review is not self or tab._closing:
            return
        age, elapsed = monotonic() - self.opened, time() - self.wall
        if not (0 <= age < 120 and 0 <= elapsed < 120 and abs(age - elapsed) <= 1):
            self.expire()
            return
        try:
            if (tab.state.selected_iface != self.iface or engine.offline()
                    or flow_client.server_availability()):
                raise flow_source.SetupError("Adapter or availability changed. Reopen the test.")
            rate = "auto"
            if self.limited:
                text = self.rate.get()
                if not text.isascii() or not text.isdigit() or len(text) > 3:
                    raise flow_source.SetupError("Choose a whole number from 1 to 100 Mbps.")
                rate = int(text)
            review = flow_source.prepare(self.link, self.source.get(), self.host.get(), self.port.get(), rate)
            iface = self.iface
            job = flow_client.NativeJob.server(review, lambda: path.snapshot(iface, native=True))
        except Exception as exc:
            message = str(exc) if isinstance(exc, flow_source.SetupError) else "Check the source and server address."
            self.status.configure(text=message, text_color=t.WARNING)
            return
        tab._review = None
        self.destroy()
        tab._start_native(job)
