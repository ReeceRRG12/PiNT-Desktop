"""PiNT Tap: the IGMP querier, PTP clock leaders and Dante devices at one switch port."""

from datetime import datetime

import customtkinter as ctk

from gui import theme, widgets
from gui.interface_picker import get_iface_display
from network.tap_listener import Listener
from network.tap_state import QUERY_WAIT, Card, report, span

_VIEWS = ("Overview", "Clocks", "Querier")
_COLOURS = {"good": theme.SUCCESS, "warn": theme.WARNING, "bad": theme.ERROR, "dim": theme.FG_HINT}
_TICK = 500
_IDLE = Card("Ready to listen",
             "PiNT joins the PTP groups and asks Dante devices for their names. It changes no settings. "
             f"Allow {span(QUERY_WAIT)} for a querier to appear.")
_UNCHECKED = Card("Not checked", level="dim")
_CLOCK_HELP = ("Each clock domain should have one leader. AES67 adds a PTPv2 leader beside the PTPv1 one, "
               "so one of each is normal.")
_QUERIER_HELP = ("With IGMP snooping on, each VLAN needs one querier to keep multicast flowing. A querier cannot "
                 "be asked directly. A nudge joins and leaves a spare group, which should make it check that group.")


class TapTab:
    def __init__(self, parent, root, app_state, indicator=lambda listening: None):
        self._root, self._state, self._indicator = root, app_state, indicator
        self._listener = self._timer = None
        self._rows, self._adapter_name = {}, ""
        self._unbuilt = parent

    def on_show(self):
        """Build the page when it is first opened, so it does not slow down the launch."""
        if self._unbuilt is not None:
            parent, self._unbuilt = self._unbuilt, None
            self._build(parent)
            self._show("Overview")
            self._render()

    # ── Layout ────────────────────────────────────────────────────────────────

    def _build(self, parent):
        panel = ctk.CTkFrame(parent, fg_color="transparent")
        panel.pack(fill="both", expand=True, padx=18, pady=(8, 0))

        nav = ctk.CTkFrame(panel, fg_color="transparent")
        nav.pack(fill="x", pady=(2, 8))
        self._tabs = {}
        for name in _VIEWS:
            self._tabs[name] = widgets.secondary_button(
                nav, name, lambda key=name: self._show(key), width=104, height=33)
            self._tabs[name].pack(side="left", padx=3)

        footer = ctk.CTkFrame(panel, fg_color=theme.SIDEBAR, corner_radius=9)
        footer.pack(side="bottom", fill="x", pady=(8, 0))
        self._start_btn = widgets.primary_button(footer, "Start listening", self._start, width=130, height=33)
        self._start_btn.pack(side="right", padx=(3, 8), pady=8)
        self._stop_btn = widgets.secondary_button(footer, "Stop", self._stop, width=130, height=33,
                                                  text_color=theme.ERROR)
        self._copy_btn = widgets.secondary_button(footer, "Copy for IT", self._copy, width=100, height=33)
        self._copy_btn.pack(side="right", padx=3)
        self._nudge_btn = widgets.secondary_button(footer, "Nudge querier", self._nudge, width=116, height=33)
        self._nudge_btn.pack(side="right", padx=3)
        self._status = self._label(footer, 12, theme.FG_DIM)
        self._status.pack(side="left", fill="x", expand=True, padx=12)
        self._wrap(self._status, footer, 420)

        body = ctk.CTkFrame(panel, fg_color="transparent")
        body.pack(fill="both", expand=True)
        self._pages = {name: ctk.CTkFrame(body, fg_color="transparent") for name in _VIEWS}
        self._build_overview(self._pages["Overview"])
        self._build_clocks(self._pages["Clocks"])
        self._build_querier(self._pages["Querier"])

    def _build_overview(self, page):
        self._verdict = self._card(page)
        self._verdict[0].pack(fill="x", padx=3)
        row, self._cards = self._card_row(page, "IGMP querier", "Clock leader", "Dante devices")
        row.pack(fill="x", pady=8)
        self._device_tree = self._table(page, [
            ("device", "Device", 210), ("address", "Address", 140), ("model", "Model", 270), ("clock", "Clock", 190)])

    def _build_clocks(self, page):
        # The table goes last, so a short window shrinks it instead of hiding the rest.
        self._help(page, _CLOCK_HELP)
        self._changes = ctk.CTkTextbox(page, height=110, fg_color=theme.PANEL, text_color=theme.FG_DIM,
                                       font=theme.font(12), corner_radius=8, state="disabled")
        self._changes.pack(side="bottom", fill="x", padx=3)
        self._label(page, 13, theme.FG, "bold", "Leader changes").pack(
            side="bottom", fill="x", padx=6, pady=(10, 4))
        self._clock_tree = self._table(page, [
            ("clock", "Clock", 110), ("leader", "Leader", 160), ("address", "Address", 120),
            ("rank", "Priority", 190), ("followers", "Followers", 90), ("status", "Status", 220),
            ("identity", "Clock ID", 180)])
        # Keep a conflict in sight on a narrow window.
        self._clock_tree.configure(displaycolumns=(
            "clock", "leader", "status", "address", "rank", "followers", "identity"))

    def _build_querier(self, page):
        self._help(page, _QUERIER_HELP)
        row, (self._filtering, self._nudged) = self._card_row(page, "Multicast filtering", "Nudge result")
        row.pack(side="bottom", fill="x", pady=(10, 0))
        self._querier_tree = self._table(page, [
            ("address", "Address", 125), ("kind", "Type", 175), ("version", "Version", 80),
            ("interval", "Interval", 175), ("heard", "Last heard", 115), ("mac", "Hardware address", 160),
            ("vlan", "VLAN", 90)])

    @staticmethod
    def _label(parent, size, colour, weight="normal", text=""):
        return ctk.CTkLabel(parent, text=text, text_color=colour, anchor="w", justify="left",
                            height=20, font=theme.font(size, weight))

    @staticmethod
    def _wrap(label, frame, margin):
        def fit(event):
            width = max(160, round(event.width / theme._scale()) - margin)
            if label.cget("wraplength") != width:
                label.configure(wraplength=width)
        frame.bind("<Configure>", fit, add="+")

    def _help(self, page, text):
        label = self._label(page, 13, theme.FG_DIM, text=text)
        label.pack(fill="x", padx=6, pady=(2, 10))
        self._wrap(label, page, 20)

    def _card(self, parent, heading=""):
        """Return the frame, its main line and its note."""
        frame = ctk.CTkFrame(parent, fg_color=theme.PANEL, corner_radius=10)
        inside = ctk.CTkFrame(frame, fg_color="transparent")
        inside.pack(fill="both", expand=True, padx=16, pady=10)
        if heading:
            self._label(inside, 12, theme.FG_LABEL, text=heading).pack(fill="x")
        value = self._label(inside, 18, theme.FG, "bold")
        note = self._label(inside, 13, theme.FG_DIM)
        for label in (value, note):
            label.pack(fill="x", pady=(2, 0))
            self._wrap(label, frame, 36)
        return frame, value, note

    def _card_row(self, page, *headings):
        """Return a row and its equal, side-by-side cards."""
        row, cards = ctk.CTkFrame(page, fg_color="transparent"), []
        for column, heading in enumerate(headings):
            row.grid_columnconfigure(column, weight=1, uniform="card")
            cards.append(self._card(row, heading))
            cards[-1][0].grid(row=0, column=column, sticky="nsew", padx=3)
        return row, cards

    def _table(self, page, columns):
        tree, frame = widgets.results_tree(page, columns)
        for level, colour in _COLOURS.items():
            tree.tag_configure(level, foreground=colour)
        frame.pack(fill="both", expand=True, padx=3)
        self._rows[tree] = {}
        return tree

    # ── Actions ───────────────────────────────────────────────────────────────

    @property
    def listening(self):
        return self._listener is not None and self._listener.running

    def _show(self, name):
        for key, page in self._pages.items():
            if key != name:
                page.pack_forget()
            self._tabs[key].configure(text_color=theme.ACCENT if key == name else theme.FG_DIM,
                                      fg_color=theme.NAV_ACTIVE if key == name else theme.PANEL)
        self._pages[name].pack(fill="both", expand=True)

    def _start(self):
        if self.listening:
            return
        self._adapter_name = ""
        self._listener = Listener(self._state.selected_iface)
        self._listener.start()
        self._indicator(True)
        self._tick()

    def _stop(self):
        if self._listener:
            self._listener.stop()
        self._tick()

    def _nudge(self):
        if self.listening:
            self._listener.nudge()
            self._show("Querier")

    def _copy(self):
        view = self._listener and self._listener.view()
        if view:
            now = datetime.now()
            widgets.copy_to_clipboard(self._root, report(
                view, self._adapter(), f"{now.day} {now:%B %Y, %H:%M}"))
            self._copy_btn.configure(text="Copied")
            self._root.after(2000, lambda: self._copy_btn.configure(text="Copy for IT"))

    def on_interface_changed(self):
        """Results from the old adapter would be misleading beside the new one."""
        if self._listener:
            self._listener.stop()
            self._listener = None
            self._tick()

    def shutdown(self):
        if self._timer:
            self._root.after_cancel(self._timer)
            self._timer = None
        self.stop_workers()

    def stop_workers(self):
        """Also safe when the Tcl interpreter has already gone away."""
        if self._listener:
            self._listener.stop()

    # ── Display ───────────────────────────────────────────────────────────────

    def _tick(self):
        if self._timer:
            self._root.after_cancel(self._timer)
            self._timer = None
        self._render()
        if self.listening:
            self._timer = self._root.after(_TICK, self._tick)
        else:
            self._indicator(False)

    def _adapter(self):
        link, chosen = self._listener.link, self._state.selected_iface
        if not self._adapter_name:  # Looking this up can be slow, so do it once per run.
            name = get_iface_display(chosen or link.name).partition("  (")[0]
            self._adapter_name = f"{name}, {link.address}" + ("" if chosen else " (auto-detected)")
        return self._adapter_name

    def _render(self):
        listener, listening = self._listener, self.listening
        view = listener.view() if listener else None
        message = listener.message if listener else ""
        if view:
            verdict, cards, nudge = view.verdict, (view.querier, view.leader, view.devices), view.nudge
        else:
            verdict = (Card("Could not listen", message, "warn") if message else
                       Card("Opening the adapter") if listening else _IDLE)
            cards, nudge = (_UNCHECKED,) * 3, Card("")
        self._fill_card(self._verdict, verdict)
        for widget, card in zip(self._cards, cards):
            self._fill_card(widget, card)
        self._fill_card(self._nudged, nudge if nudge.value else Card("Not sent", level="dim"))
        self._fill_card(self._filtering, view.filtering if view else _UNCHECKED)
        self._fill(self._device_tree, view.device_rows if view else ())
        self._fill(self._clock_tree, view.clock_rows if view else ())
        self._fill(self._querier_tree, view.querier_rows if view else ())
        self._set_changes("\n".join(view.changes) if view else "")
        self._set_status(view, message, listening)

        waiting = nudge.value == "Waiting for an answer"
        self._enable(self._nudge_btn, bool(view) and listening and not waiting)
        self._enable(self._copy_btn, bool(view))
        shown, hidden = ((self._stop_btn, self._start_btn) if listening else (self._start_btn, self._stop_btn))
        if not shown.winfo_manager():
            hidden.pack_forget()
            shown.pack(side="right", padx=(3, 8), pady=8, before=self._copy_btn)

    def _set_status(self, view, message, listening):
        colour = theme.FG_DIM
        if not view:
            text = "Not listening." if not listening else "Opening the adapter."
        elif listening:
            text = f"Listening on {self._adapter()} for {span(view.elapsed)}."
            # Nothing confirms a join, so claim only that it was sent.
            if view.joined:
                text += " PTP join sent."
            elif view.joined is False:
                text, colour = f"{text} The PTP join could not be sent.", theme.WARNING
        elif message:
            text, colour = f"{message} Results are from {self._adapter()}.", theme.ERROR
        else:
            text = f"Stopped after {span(view.elapsed)}. Results are from {self._adapter()}."
        self._put(self._status, text, colour)

    @staticmethod
    def _put(label, text, colour):
        # Redrawing unchanged labels twice a second would waste time and flicker.
        if label.cget("text") != text or label.cget("text_color") != colour:
            label.configure(text=text, text_color=colour)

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
