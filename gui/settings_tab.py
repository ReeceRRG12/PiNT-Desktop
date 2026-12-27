import tkinter as tk

import customtkinter as ctk
from gui import desktop, motion, theme, widgets


class SettingsTab:
    """Scan times, monitor readings, animations and startup update checks. Saved as they change."""

    def __init__(self, parent, root, app_state):
        self._root  = root
        self._state = app_state
        self._timer = None
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Changes are saved as you make them. A new scan time applies from the next scan.")
        s = self._state.settings

        scans = self._card(parent, "Scans and monitoring")
        self._port_var = self._number(
            scans, "Port ID time limit", "How long to listen for the switch.", s.port_timeout, 5, 120)
        self._mdns_var = self._number(
            scans, "mDNS scan time", "How long to listen for devices.", s.mdns_timeout, 5, 120)
        self._poll_var = self._number(
            scans, "Monitor interval", "Time between readings of the link.", s.monitor_poll_ms // 1000, 1, 30)

        app = self._card(parent, "PiNT")
        self._motion_var = tk.BooleanVar(value=motion.allowed())
        self._switch(app, "Animations", "They always stop while a PiNT Flow speed test runs.",
                     self._motion_var, self._set_motion)
        self._updates_var = tk.BooleanVar(value=s.check_updates_on_startup)
        self._switch(app, "Check for updates when PiNT starts",
                     "Asks GitHub for the latest stable version. PiNT never downloads it without asking.",
                     self._updates_var, self._apply)

        if desktop.supports_terminal():
            row = self._row(app, "SSH and Telnet", "Choose which app Port ID opens for a switch.")
            choices = ("PiNT Terminal", desktop.system_client())
            menu = widgets.option_menu(row, choices, width=174, command=self._set_terminal)
            menu.pack(side="right", padx=(16, 0))
            # Port ID can change this preference while Settings is hidden.
            tk.Misc.bind(row, "<Map>", lambda event: menu.set(choices[0 if s.use_pint_terminal else 1]))

        self._feedback = ctk.CTkLabel(parent, text="", fg_color="transparent", text_color=theme.SUCCESS,
                                      font=theme.font(13), anchor="w", height=22)
        self._feedback.pack(fill="x", padx=theme.EDGE + 2, pady=(2, 0))

    @staticmethod
    def _card(parent, title):
        card = widgets.card(parent)
        card.pack(fill="x", padx=theme.EDGE, pady=(0, 14))
        widgets.heading(card, title, padx=20, pady=(16, 4))
        # Space under the last row.
        ctk.CTkFrame(card, fg_color="transparent", height=10, corner_radius=0).pack(side="bottom")
        return card

    @staticmethod
    def _row(card, title, note):
        row = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        row.pack(fill="x", padx=20, pady=7)
        words = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0)
        words.pack(side="left", fill="x", expand=True)
        for text, colour, size in ((title, theme.FG, 14), (note, theme.FG_DIM, 12)):
            ctk.CTkLabel(words, text=text, text_color=colour, font=theme.font(size), anchor="w", height=20).pack(
                fill="x")
        return row

    def _number(self, card, title, note, initial, low, high):
        row, var = self._row(card, title, note), tk.IntVar(value=initial)
        value = ctk.CTkLabel(row, text=f"{initial} s", text_color=theme.ACCENT, font=theme.font(14, "bold"),
                             width=56, anchor="e")
        value.pack(side="right")

        def changed():
            value.configure(text=f"{var.get()} s")
            self._apply_soon()
        widgets.slider(row, var, low, high, changed).pack(side="right", padx=(16, 0))
        return var

    def _switch(self, card, title, note, variable, command):
        widgets.Switch(self._row(card, title, note), variable, command).pack(side="right", padx=(16, 0))

    def _set_terminal(self, choice):
        self._state.settings.use_pint_terminal = choice == "PiNT Terminal"
        self._apply()

    def _set_motion(self):
        """Keep a choice made here, instead of following the computer's own setting."""
        self._state.settings.animations = self._motion_var.get()
        motion.allow(self._motion_var.get())
        self._apply()

    def _apply_soon(self):
        """A slider passes through many values, so wait until it rests."""
        if self._timer:
            self._root.after_cancel(self._timer)
        self._timer = self._root.after(250, self._apply)

    def _apply(self):
        self._timer = None
        s = self._state.settings
        s.port_timeout    = self._port_var.get()
        s.mdns_timeout    = self._mdns_var.get()
        s.monitor_poll_ms = self._poll_var.get() * 1000
        s.check_updates_on_startup = self._updates_var.get()
        try:
            s.save()
        except OSError:
            self._feedback.configure(text="Could not save preferences. Changes apply only to this session.",
                                     text_color=theme.WARNING)
            return
        self._feedback.configure(text="Saved", text_color=theme.SUCCESS)
        self._root.after(2500, lambda: self._feedback.configure(text=""))
