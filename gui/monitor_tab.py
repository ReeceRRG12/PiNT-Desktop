from datetime import datetime
import sys
import threading
import socket

import customtkinter as ctk
from gui import theme, widgets
from gui.history import LEVELS, History
from network import adapters
from network.flow_path import snapshot
from network.platform_info import WindowsLink, link_state


def _find_psutil_iface(selected_scapy_iface):
    """
    Match an adapter by name, MAC or a unique IP address. Auto-detect uses the same
    adapter as the other tools. Only if Scapy cannot name one does it fall back to the
    first active non-loopback adapter.
    """
    import psutil

    addrs = psutil.net_if_addrs()
    if not selected_scapy_iface:
        try:
            selected_scapy_iface = adapters.find(None).network_name
        except Exception:
            pass
    if selected_scapy_iface:
        if selected_scapy_iface in addrs:
            return selected_scapy_iface
        iface_obj = None
        try:
            from network.capture_backend import scapy
            conf = scapy.conf
            iface_obj = conf.ifaces.get(selected_scapy_iface)
        except Exception:
            pass
        native_name = getattr(iface_obj, 'name', None)
        if native_name in addrs:
            return native_name

        def _mac(value):
            return str(value or '').replace(':', '').replace('-', '').lower()

        target_mac = _mac(getattr(iface_obj, 'mac', None))
        if len(target_mac) == 12 and target_mac != '000000000000':
            matches = [name for name, rows in addrs.items()
                       if any(addr.family == psutil.AF_LINK and
                              _mac(addr.address) == target_mac for addr in rows)]
            if len(matches) == 1:
                return matches[0]

        target_ip = getattr(iface_obj, 'ip', None)
        if target_ip and target_ip != '0.0.0.0':
            matches = [name for name, rows in addrs.items()
                       if any(addr.family == socket.AF_INET and
                              addr.address == target_ip for addr in rows)]
            if len(matches) == 1:
                return matches[0]
        # Scapy forgets an unplugged adapter at the next scan, and may not know that it is back.
        return snapshot(selected_scapy_iface).name or None

    # Fallback: first adapter that has an IPv4 address and is up
    stats = psutil.net_if_stats()
    for name, addr_list in addrs.items():
        if not stats.get(name, None) or not stats[name].isup:
            continue
        for addr in addr_list:
            if (addr.family == socket.AF_INET and addr.address != '0.0.0.0'
                    and not addr.address.startswith('127.')):
                return name

    return None


def _get_link_stats(psutil_iface):
    """Return (speed_mbps, duplex_str, is_up) for a psutil interface name. None is unknown."""
    import psutil
    try:
        st = psutil.net_if_stats().get(psutil_iface)
        # An adapter that has been unplugged is not listed at all.
        up, speed, duplex = link_state(psutil_iface, st) if st else (False, None, None)
        return speed, duplex, up
    except Exception:
        return None, None, None


def _get_counters(psutil_iface):
    """
    Return (dropin, dropout, errin, errout) for a psutil interface name, or None
    if the adapter has no counters. dropout is None on macOS, where psutil
    always reports 0 because the system does not supply it.
    """
    import psutil
    try:
        c = psutil.net_io_counters(pernic=True).get(psutil_iface)
        if not c:
            return None
        return c.dropin, None if sys.platform == "darwin" else c.dropout, c.errin, c.errout
    except Exception:
        return None


class MonitorTab:
    """
    Port Monitor: the link's speed and duplex, and packets dropped or damaged since it started.
    Useful as a basic cable test, because drops or half duplex often mean a bad cable or a
    wrongly configured switch port.
    """

    def __init__(self, parent, root, app_state):
        self._root         = root
        self._state        = app_state
        self._psutil_iface = None
        self._baseline     = None
        self._running      = False
        self._after_id     = None
        self._generation   = 0
        self._build(parent)

    # ── Build UI ──────────────────────────────────────────────────────────────

    def _build(self, parent):
        widgets.description(parent, "Watches the link's speed, duplex and packet errors. Leave it running while you "
                                    "move a cable: drops, errors or half duplex point to the cable or the port.")

        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=theme.EDGE)
        self._start_btn = widgets.primary_button(top, "Start monitor", self._start, width=130)
        self._start_btn.pack(side="right")
        self._stop_btn = widgets.secondary_button(
            top, "Stop", self._stop, text_color=theme.ERROR, state="disabled")
        self._stop_btn.pack(side="right", padx=(0, 10))
        self._reset_btn = widgets.secondary_button(
            top, "Reset counters", self._reset_counters, width=124, state="disabled")
        self._reset_btn.pack(side="right", padx=(0, 10))
        self._status = widgets.toolbar_status(top, "Press Start monitor to begin")

        self._progress = widgets.scan_progressbar(parent, fill="x", padx=theme.EDGE, pady=(12, 14))

        link = self._row_of_cards(parent, ("Link", "—"), ("Speed", "—"), ("Duplex", "—"), ("Adapter", "—"))
        self._link_status_dot, self._speed_val, self._duplex_val, self._iface_val = link
        counters = self._row_of_cards(parent, *((name, "0") for name in (
            "Receive drops", "Transmit drops", "Receive errors", "Transmit errors")))
        self._dropin_val, self._dropout_val, self._errin_val, self._errout_val = counters

        card = widgets.card(parent)
        card.pack(fill="x", padx=theme.EDGE, pady=(5, 0))
        title = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        title.pack(fill="x", padx=18, pady=(14, 8))
        ctk.CTkLabel(title, text="Link history", text_color=theme.FG_DIM, font=theme.font(12), height=20).pack(
            side="left")
        self._events = ctk.CTkLabel(title, text="", text_color=theme.FG_DIM, font=theme.font(12), height=20)
        self._events.pack(side="right")
        self._history = History(card)
        self._history.pack(fill="x", padx=18, pady=(0, 10))
        legend = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0)
        legend.pack(fill="x", padx=14, pady=(0, 12))
        for level, meaning in (("good", "Clean"), ("warn", "Drops or errors"), ("bad", "Link down")):
            ctk.CTkLabel(legend, text="●", text_color=LEVELS[level][0], font=theme.font(12), width=20,
                         height=18).pack(side="left")
            ctk.CTkLabel(legend, text=meaning, text_color=theme.FG_DIM, font=theme.font(12), height=18).pack(
                side="left", padx=(0, 16))

    def _row_of_cards(self, parent, *names):
        """Return the value label of each card."""
        row, values = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0), []
        row.pack(fill="x", padx=theme.EDGE - 5, pady=(0, 5))
        for column, (name, value) in enumerate(names):
            row.grid_columnconfigure(column, weight=1, uniform="card")
            card = widgets.card(row)
            card.grid(row=0, column=column, sticky="nsew", padx=5, pady=5)
            ctk.CTkLabel(card, text=name, text_color=theme.FG_DIM, font=theme.font(12), height=20,
                         anchor="w").pack(fill="x", padx=18, pady=(14, 2))
            values.append(ctk.CTkLabel(card, text=value, text_color=theme.FG_HINT, anchor="w", justify="left",
                                       font=theme.font(21, "bold")))
            values[-1].pack(fill="x", padx=18, pady=(0, 14))
        return values

    # ── Monitor logic ─────────────────────────────────────────────────────────

    def _start(self):
        self._psutil_iface = _find_psutil_iface(self._state.selected_iface)
        if not self._psutil_iface:
            self._status.configure(
                text="Could not find the selected network adapter. Check that it is connected.",
                text_color=theme.ERROR)
            return

        self._baseline = _get_counters(self._psutil_iface)
        self._windows_link = WindowsLink()
        self._generation += 1
        self._running  = True
        self._last, self._was_up, self._losses = self._baseline, None, 0
        self._history.reset()
        self._events.configure(text="")
        self._progress.start(calm=True)
        self._start_btn.configure(state="disabled")
        self._stop_btn.configure(state="normal")
        self._reset_btn.configure(state="normal")
        poll_s = self._state.settings.monitor_poll_ms // 1000
        self._status.configure(
            text=f"Monitoring {self._psutil_iface}, updated every {poll_s} s",
            text_color=theme.ACCENT)
        self._poll()

    def _stop(self):
        self._running = False
        self._progress.stop()
        self._generation += 1
        if self._after_id:
            self._root.after_cancel(self._after_id)
            self._after_id = None
        self._start_btn.configure(state="normal")
        self._stop_btn.configure(state="disabled")
        self._reset_btn.configure(state="disabled")
        self._status.configure(text="Monitor stopped", text_color=theme.FG_DIM)

    def _reset_counters(self):
        if self._psutil_iface:
            self._baseline = _get_counters(self._psutil_iface)
            self._show_counters(self._baseline)
            # Drop any reading taken before the reset, then resume polling.
            self._generation += 1
            if self._after_id:
                self._root.after_cancel(self._after_id)
                self._after_id = None
            self._poll()

    def _poll(self):
        if not self._running:
            return
        threading.Thread(target=self._fetch,
                         args=(self._generation, self._psutil_iface), daemon=True).start()

    def _fetch(self, generation, iface):
        if not iface:
            return
        speed, duplex, is_up = _get_link_stats(iface)
        windows, link = sys.platform == "win32", (iface, speed)
        if windows and is_up:
            if self._state.settings.monitor_poll_ms >= 5000:
                # There is time to ask first. The cable may have moved since the last reading.
                self._windows_link = WindowsLink()
                self._windows_link.update(*link)
            faster, duplex = self._windows_link.read(*link)
            speed = speed or faster
        elif windows:
            # The link may come back at the same speed but another duplex.
            self._windows_link = WindowsLink()
        current = _get_counters(iface)
        self._root.after(0, self._refresh_ui, speed, duplex, is_up, current, generation)
        if windows and is_up:
            # This takes about a second. With a short interval it comes last, and shows at the next reading.
            self._windows_link.update(*link)

    def _refresh_ui(self, speed, duplex, is_up, current, generation):
        if not self._running or generation != self._generation:
            return

        if is_up:
            self._link_status_dot.configure(text="●  Up", text_color=theme.SUCCESS)
        elif is_up is False:
            self._link_status_dot.configure(text="●  Down", text_color=theme.ERROR)
        else:
            self._link_status_dot.configure(text="●  Unknown", text_color=theme.FG_DIM)

        # With no link there is no speed or duplex to know.
        missing = "—" if is_up is False else "Unknown"
        self._speed_val.configure(
            text=f"{speed} Mbps" if speed else missing,
            text_color=theme.FG_DIM if not speed else theme.ACCENT if speed >= 1000 else theme.WARNING)

        self._duplex_val.configure(
            text=duplex or missing,
            text_color=theme.SUCCESS if duplex == "Full" else theme.ERROR if duplex == "Half" else theme.FG_DIM)

        self._iface_val.configure(text=self._psutil_iface, text_color=theme.FG_DIM)

        self._show_counters(current)
        self._record(is_up, current)

        self._after_id = self._root.after(self._state.settings.monitor_poll_ms, self._poll)

    def _record(self, is_up, current):
        """Add this reading to the history, and say when the link was lost."""
        worse = current is not None and self._last is not None and any(
            now is not None and before is not None and now > before
            for now, before in zip(current, self._last))
        self._last = current
        self._history.add("bad" if is_up is False else "dim" if is_up is None else "warn" if worse else "good")
        if is_up is False and self._was_up:
            self._losses += 1
            times = "once" if self._losses == 1 else f"{self._losses} times"
            self._events.configure(text=f"Link lost {times}, last at {datetime.now():%H:%M:%S}",
                                   text_color=theme.WARNING)
        if is_up is not None:
            self._was_up = is_up

    def _show_counters(self, current):
        """Show the change since the baseline. Unknown stays unknown, never zero."""
        if current is None:
            # The adapter has gone. Its counters may restart when it returns.
            self._baseline = None
            self._update_counter_display(None, None, None, None)
            return
        if self._baseline is None or any(
                now is not None and start is not None and now < start
                for now, start in zip(current, self._baseline)):
            self._baseline = current
            self._status.configure(
                text=f"Monitoring {self._psutil_iface}. Counters restarted when the adapter returned.",
                text_color=theme.WARNING)
        self._update_counter_display(*(
            None if now is None or start is None else now - start
            for now, start in zip(current, self._baseline)))

    def _update_counter_display(self, dropin, dropout, errin, errout):
        def _text(n):
            return "—" if n is None else str(n)

        def _colour(n):
            return theme.FG_DIM if n is None else theme.SUCCESS if n == 0 else theme.ERROR

        self._dropin_val.configure( text=_text(dropin),  text_color=_colour(dropin))
        self._dropout_val.configure(text=_text(dropout), text_color=_colour(dropout))
        self._errin_val.configure(  text=_text(errin),   text_color=_colour(errin))
        self._errout_val.configure( text=_text(errout),  text_color=_colour(errout))
