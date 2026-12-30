from datetime import datetime
import threading

import customtkinter as ctk
from gui.scan_run import Run, post
from gui import theme, widgets

_FLAGS = {"standard": theme.SUCCESS, "notable": theme.WARNING, "unknown": theme.FG_HINT}


def _when(text):
    """'24 December 2026, 08:12' from the system's own stamp. Anything else stays as it is."""
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return text
    return f"{when.day} {when:%B %Y, %H:%M}"


class IpTab:
    """The adapter's address, its DHCP lease and the options the DHCP server offers."""

    def __init__(self, parent, root, app_state):
        self._root  = root
        self._state = app_state
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Shows this computer's address, gateway and DNS servers, and what the DHCP "
                                    "server offers, without needing access to the switch or router.")

        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=theme.EDGE)

        self.scan_btn = widgets.primary_button(top, "Scan", self.start_scan)
        self.scan_btn.pack(side="right")

        self.status = widgets.toolbar_status(top, "Press Scan to load IP and DHCP information")

        self._progress = widgets.scan_progressbar(parent, fill="x", padx=theme.EDGE, pady=(12, 14))

        self._inner = widgets.scroll_area(parent)
        self._inner.pack(fill="both", expand=True, padx=(theme.EDGE, theme.EDGE - widgets.BAR))

    # ── Scan ──────────────────────────────────────────────────────────────────

    def reset_scan(self):
        self._progress.stop()
        for child in self._inner.winfo_children():
            child.destroy()
        self.scan_btn.configure(state="normal")
        self.status.configure(text="Read the adapter again for current details.", text_color=theme.FG_DIM)

    def start_scan(self):
        self._session_generation = self._state.session.generation
        self.scan_btn.configure(state="disabled")
        self.status.configure(
            text="Reading the adapter, then asking DHCP. This can take 15 s.",
            text_color=theme.ACCENT)
        for w in self._inner.winfo_children():
            w.destroy()
        self._progress.start()
        # Capture selection now so adapter changes cannot mix two networks.
        run = Run(self)
        threading.Thread(target=self._run_scan,
                         args=(self._state.selected_iface, run), daemon=True).start()

    def _run_scan(self, iface, run=None):
        cancel = run.cancel if run else None
        if cancel and cancel.is_set():
            return
        try:
            from network.ip_info import get_ip_config, get_dhcp_options
            ip_data = get_ip_config(iface)
            if cancel and cancel.is_set():
                return
            dhcp_opts = (get_dhcp_options(timeout=10, iface=ip_data.get("interface", iface), cancel=cancel)
                         if ip_data.get("dhcp_enabled") is True and not ip_data.get("error") else [])
        except Exception as exc:
            ip_data, dhcp_opts = {"error": str(exc)}, []
        post(self, run, self._update_ui, ip_data, dhcp_opts)

    def _update_ui(self, ip_data, dhcp_opts):
        self._progress.stop()

        if ip_data.get("error"):
            self.status.configure(text=ip_data["error"], text_color=theme.ERROR)
            self.scan_btn.configure(state="normal")
            return

        if self._session_generation != self._state.session.generation:
            self.status.configure(text="Session cleared during the scan. Scan again.",
                                  text_color=theme.FG_DIM)
            self.scan_btn.configure(state="normal")
            return

        known = lambda name: ip_data.get(name, "Unknown")
        tiles = ctk.CTkFrame(self._inner, fg_color="transparent", corner_radius=0)
        tiles.pack(fill="x", pady=(0, 10))
        for column, (label, value) in enumerate((
                ("IP address", known("ip")), ("Subnet mask", known("subnet")), ("Gateway", known("gateway")))):
            tiles.grid_columnconfigure(column, weight=1, uniform="tile")
            self._tile(tiles, column, label, value)

        adapter = self._section("Adapter")
        for label, name in (("Name", "adapter"), ("MAC address", "mac"), ("Hostname", "hostname"),
                            ("Domain", "domain")):
            self._row(adapter, label, known(name))
        for number, server in enumerate(ip_data.get("dns", []), 1):
            self._row(adapter, "DNS server" if number == 1 else f"DNS server {number}", server)

        enabled = ip_data.get("dhcp_enabled")
        lease = self._section("DHCP")
        self._row(lease, "DHCP", "On" if enabled is True else
                  "Off. This address was set by hand." if enabled is False else "Unavailable",
                  theme.SUCCESS if enabled is True else theme.FG_DIM)
        if enabled:
            for label, name in (("Server", "dhcp_server"), ("Lease obtained", "lease_obtained"),
                                ("Lease expires", "lease_expires")):
                self._row(lease, label, _when(known(name)))
            self._options(dhcp_opts)

        self._state.session.add_ip_snapshot(ip_data, dhcp_opts)
        probe_error = next((value for number, label, value, flag in dhcp_opts
                            if number == 0 and label == "Error"), None)
        warning = ip_data.get("warning") or (
            f"IP information loaded. The DHCP query failed: {probe_error}" if probe_error else None)
        self.status.configure(
            text=warning or "IP and DHCP information loaded",
            text_color=theme.WARNING if warning else theme.SUCCESS)
        self.scan_btn.configure(state="normal")

    # ── Parts of the page ─────────────────────────────────────────────────────

    def _section(self, title):
        """Return a card for rows, with its title."""
        card = widgets.card(self._inner)
        card.pack(fill="x", pady=(0, 10))
        widgets.heading(card, title, padx=18, pady=(14, 6))
        # Space under the last row, however many follow.
        ctk.CTkFrame(card, fg_color="transparent", height=10, corner_radius=0).pack(side="bottom")
        return card

    def _tile(self, parent, column, label, value):
        card = widgets.card(parent)
        card.grid(row=0, column=column, sticky="nsew", padx=(0, 10 if column < 2 else 0))
        ctk.CTkLabel(card, text=label, text_color=theme.FG_DIM, height=20, font=theme.font(12),
                     anchor="w").pack(fill="x", padx=18, pady=(14, 2))
        ctk.CTkLabel(card, text=value, text_color=theme.FG, font=theme.font(19, "bold"),
                     anchor="w").pack(fill="x", padx=18, pady=(0, 14))
        widgets.copies(card, self._root, lambda: value if value != "Unknown" else "")

    def _row(self, card, label, value, colour=theme.FG, number=None, dot=None):
        row = ctk.CTkFrame(card, fg_color="transparent", corner_radius=8)
        row.pack(fill="x", padx=8)
        if dot:
            ctk.CTkLabel(row, text="●", text_color=dot, font=theme.font(12), width=20, height=30).pack(
                side="left", padx=(8, 0))
            ctk.CTkLabel(row, text=number, text_color=theme.FG_HINT, font=theme.font(12, mono=True), width=34,
                         height=30, anchor="e").pack(side="left", padx=(0, 10))
        ctk.CTkLabel(row, text=label, text_color=theme.FG_DIM, font=theme.font(13), width=180, height=30,
                     anchor="w").pack(side="left", padx=(0 if dot else 10, 0))
        words = ctk.CTkLabel(row, text=value, text_color=colour, font=theme.font(13), height=30, anchor="w",
                             justify="left")
        words.pack(side="left", fill="x", expand=True, padx=(0, 10))
        widgets.wrap_to(words, row, 310 if dot else 230)
        widgets.copies(row, self._root, lambda: value if value not in ("Unknown", "Unavailable") else "",
                       plain="transparent")

    def _options(self, dhcp_opts):
        card = self._section("DHCP options")
        if not dhcp_opts:
            self._row(card, "None", "The DHCP server returned no options.", theme.FG_DIM)
            return
        for number, label, value, flag in dhcp_opts:
            self._row(card, label, value, number=number, dot=_FLAGS.get(flag, theme.FG_HINT))
        legend = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        legend.pack(fill="x", padx=16, pady=(8, 4))
        for flag, colour in _FLAGS.items():
            ctk.CTkLabel(legend, text="●", text_color=colour, font=theme.font(12), width=20).pack(side="left")
            ctk.CTkLabel(legend, text=flag.title(), text_color=theme.FG_DIM, font=theme.font(12)).pack(
                side="left", padx=(0, 16))
