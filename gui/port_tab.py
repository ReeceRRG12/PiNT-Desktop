import math
import threading
import time
import tkinter as tk
import webbrowser

import customtkinter as ctk
from gui.scan_run import Run, post
from gui import theme, widgets
from gui.desktop import Launch, launch_terminal, management_address, system_client
from gui.link_map import LinkMap
from network.discovery import address_text
from network.flow_path import snapshot
from network.fdp_parser import remaining_hold


class PortTab:
    """
    Port ID: shows the first usable LLDP, CDP or FDP announcement on the selected link.
    A diagram shows the cable, and cards below it fill in once the switch is heard.
    Buttons for SSH, Telnet, HTTP and HTTPS appear with a management address. If the switch
    advertised several, a menu on the card chooses which one they use.
    """

    _ip_menu = None  # Made the first time a switch sends several addresses

    def __init__(self, parent, root, app_state):
        self._root   = root
        self._state  = app_state
        self._device = {}
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Listen for LLDP, CDP and FDP on the selected Ethernet adapter. "
                                    "Port ID shows the first usable announcement.")

        toolbar = ctk.CTkFrame(parent, fg_color="transparent")
        toolbar.pack(fill="x", padx=theme.EDGE, pady=(0, 14))
        self.scan_btn = widgets.primary_button(
            toolbar, "Identify port", self.start_scan, width=130)
        self.scan_btn.pack(side="right")
        self.status = widgets.toolbar_status(toolbar, "Ready to identify your connection")

        cable = widgets.card(parent)
        cable.pack(fill="x", padx=theme.EDGE, pady=(0, 6))
        self._map = LinkMap(cable)
        self._map.pack(fill="x", padx=22, pady=(18, 12))

        # In a short window the cards scroll, so that the buttons under them stay in view.
        body = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        body.pack(fill="x")
        grid = self._cards = widgets.scroll_area(body)
        for part in (grid, grid.master):
            part.bind("<Configure>", self._fit_cards, add="+")
        grid.columnconfigure((0, 1, 2), weight=1, uniform="col")
        self._switch_val   = self._card(grid, "Switch",             0, 0, primary=True)
        self._port_val     = self._card(grid, "Switch port",        1, 0, primary=True)
        # Shown under the port only when the switch sends a second port value.
        self._port_detail = ctk.CTkLabel(
            self._port_val.master, text="", fg_color="transparent", text_color=theme.FG_DIM,
            font=theme.font(12), anchor="w", wraplength=180, justify="left")
        self._port_val.master.bind("<Configure>", lambda e: self._port_detail.configure(
            wraplength=max(100, e.width / self._port_detail._get_widget_scaling() - 36)), add="+")
        self._vlan_val     = self._card(grid, "VLAN",               2, 0, primary=True)
        self._ip_val       = self._card(grid, "Advertised IP",      0, 1)
        self._model_val    = self._card(grid, "Model",              1, 1)
        self._protocol_val = self._card(grid, "Protocol",           2, 1)

        # Give the offline choice and explanation space before the cards scroll.
        self._footer = ctk.CTkFrame(body, fg_color="transparent", corner_radius=0)
        self._footer.pack(side="bottom", fill="x", padx=theme.EDGE, pady=(6, 0))
        self._fallback = widgets.secondary_button(
            self._footer, f"Use {system_client()} instead", None, height=30,
            text_color=theme.ACCENT, font=theme.font(12))
        self._btn_frame = ctk.CTkFrame(body, fg_color="transparent", corner_radius=0)
        self._btn_frame.pack(side="bottom", fill="x", padx=theme.EDGE, pady=(2, 8))
        self.copy_btn = widgets.secondary_button(
            self._btn_frame, "Copy connection details", self.copy_to_clipboard,
            width=180, state="disabled")
        self.copy_btn.pack(side="left", padx=(0, 16))
        self._ql_frame = ctk.CTkFrame(self._btn_frame, fg_color="transparent", corner_radius=0)
        for label, cmd in [("SSH", self._launch_ssh), ("Telnet", self._launch_telnet),
                           ("HTTP", self._open_http), ("HTTPS", self._open_https)]:
            widgets.secondary_button(self._ql_frame, label, cmd, width=84).pack(
                side="left", padx=(0, 8))
        # Packed after the buttons, so the cards get the space that is left.
        grid.pack(fill="x", padx=(theme.EDGE - 5, theme.EDGE - 5 - widgets.BAR), pady=(0, 8))
        self._help = ctk.CTkLabel(
            self._footer, text="Connect to a managed switch, choose your adapter, then identify the port.",
            text_color=theme.FG_DIM, font=theme.font(13), anchor="w", justify="left",
            wraplength=650)
        self._help.pack(side="left", fill="x", expand=True)
        tk.Misc.bind(self._help, "<Configure>", lambda e: self._help.configure(
            wraplength=max(200, e.width / self._help._get_widget_scaling() - 6)), add="+")

    def _card(self, parent, label, col, row, primary=False):
        card = widgets.card(parent)
        card.grid(row=row, column=col, padx=5, pady=5, sticky="nsew")
        ctk.CTkLabel(card, text=label, fg_color="transparent", text_color=theme.FG_DIM,
                     font=theme.font(12), anchor="w", height=20).pack(
                         fill="x", padx=18, pady=(14, 2))
        val = ctk.CTkLabel(card, text="—", fg_color="transparent",
                           text_color=theme.FG_HINT,
                           font=theme.font(21 if primary else 15, "bold"),
                           anchor="w", wraplength=180, justify="left")
        val.pack(anchor="w", fill="x", padx=18, pady=(0, 14))
        card.bind("<Configure>", lambda e: val.configure(
            wraplength=max(100, e.width / val._get_widget_scaling() - 36)), add="+")
        widgets.copies(card, self._root, lambda: self._card_value(val))
        return val

    def _card_value(self, label):
        return label.cget("text").strip("—") if self._current() else ""

    def reset_scan(self):
        self._device = {}
        self._state.attachment.clear()
        self._map.idle()
        self._reset_cards()
        self.copy_btn.configure(state="disabled")
        self._fallback.pack_forget()
        self._ql_frame.pack_forget()
        self._help.configure(text="Identify the port for a fresh observation.", text_color=theme.FG_DIM)
        self.status.configure(text="Ready to identify your connection", text_color=theme.FG_DIM)
        self.scan_btn.configure(state="normal")

    def _fit_cards(self, _event):
        """Ask for the height the cards need. They scroll when there is less."""
        self._cards.configure(height=self._cards.winfo_reqheight() / self._cards._get_widget_scaling())

    def _reset_cards(self):
        for v in (self._switch_val, self._port_val, self._protocol_val,
                  self._model_val,  self._ip_val,   self._vlan_val):
            v.configure(text="—", text_color=theme.FG_HINT)
        self._show_port_detail("")
        self._offer_addresses(())

    def _show_port_detail(self, text):
        self._port_detail.configure(text=text)
        self._port_val.pack_configure(pady=(0, 0 if text else 14))
        if text:
            self._port_detail.pack(anchor="w", fill="x", padx=18, pady=(0, 14))
        else:
            self._port_detail.pack_forget()

    def _offer_addresses(self, addresses):
        """Show a menu in place of the address when the switch sent several."""
        if self._ip_menu is None:
            if not addresses:
                return
            self._ip_menu = widgets.option_menu(self._ip_val.master, addresses, height=30,
                                                text_color=theme.ACCENT, command=self._use_address)
        if addresses:
            self._ip_menu.configure(values=addresses)
            self._ip_menu.set(addresses[0])
        shown, hidden = (self._ip_menu, self._ip_val) if addresses else (self._ip_val, self._ip_menu)
        hidden.pack_forget()
        shown.pack(anchor="w", fill="x", padx=18, pady=(0, 14))

    def _use_address(self, address):
        if not self._current():
            return
        self._device["ip"] = address
        self._ip_val.configure(text=address)
        self._fallback.pack_forget()
        self._help.configure(text=f"SSH, Telnet, HTTP and HTTPS will use {address}.",
                             text_color=theme.FG_DIM)

    # ── Scan logic ────────────────────────────────────────────────────────────

    def start_scan(self):
        self._fallback.pack_forget()
        self._state.attachment.clear()
        self._scan_generation = self._state.adapter_generation
        self._session_generation = self._state.session.generation
        self._scan_iface = self._state.selected_iface
        timeout = self._state.settings.port_timeout
        self.scan_btn.configure(state="disabled")
        self.status.configure(
            text=f"Listening for LLDP, CDP and FDP for up to {timeout} s",
            text_color=theme.ACCENT)
        self._device = {}
        self.copy_btn.configure(state="disabled")
        self._help.configure(text="Announcement intervals vary. The switch must advertise on this link.",
                             text_color=theme.FG_DIM)
        self._reset_cards()
        self._ql_frame.pack_forget()
        self._map.listen(timeout)
        run = Run(self)
        threading.Thread(target=self._run_scan,
                         args=(timeout, self._state.selected_iface, run), daemon=True).start()

    def _run_scan(self, timeout, iface, run=None):
        cancel = run.cancel if run else None
        if cancel and cancel.is_set():
            return
        try:
            from network.scanner import scan
            scan(lambda device: self._handle_result(device, run), timeout=timeout, iface=iface,
                 cancel=cancel,
                 error_callback=lambda e: post(self, run, self._scan_error, e))
        except Exception as exc:
            post(self, run, self._scan_error, str(exc))

    def _scan_error(self, message):
        self._map.silent("Could not listen")
        self.status.configure(text="Could not capture switch announcements", text_color=theme.ERROR)
        self._help.configure(text=message, text_color=theme.ERROR)
        self.scan_btn.configure(state="normal")

    def _handle_result(self, device, run=None):
        if run and run.cancel.is_set():
            return
        observation = snapshot(device.get("capture_iface") if device else None)
        post(self, run, self._update_ui, device, observation)

    def _update_ui(self, device, observation):
        if (self._scan_generation != self._state.adapter_generation or
                self._session_generation != self._state.session.generation):
            self._map.idle()
            self.status.configure(text="Previous capture discarded. Identify the port again.",
                                  text_color=theme.FG_DIM)
            self.scan_btn.configure(state="normal")
            return

        if device:
            protocol = device.get('protocol', 'Unknown')
            if protocol == "FDP":
                remaining = remaining_hold(device, time.time())
                if not remaining:
                    self._device = device
                    self._expire_fdp(device)
                    self.scan_btn.configure(state="normal")
                    return
                self._root.after(math.ceil(remaining * 1000), self._expire_fdp, device)
            addresses = device.get("ips") or ()
            if addresses:
                device["ip"] = addresses[0]  # Shown in the menu, where the user can change it.
            self._offer_addresses(addresses)
            values = (
                (self._switch_val, device.get('name', '—'), theme.FG),
                (self._port_val, device.get('port', '—'), theme.FG),
                (self._protocol_val, protocol, theme.FG),
                # CDP and FDP can carry a hardware model as well as software.
                (self._model_val, device.get('model') or device.get('description') or '—', theme.FG),
                (self._ip_val, device.get('ip', '—'), theme.ACCENT),
                (self._vlan_val, str(device.get('vlan', '—')), theme.FG))
            for label, text, colour in values:
                label.configure(text=text, text_color=colour)
            self._show_port_detail(device.get('port_detail', ''))
            self._map.found(protocol, device.get('name', 'Your switch'))

            self._device = device
            self.copy_btn.configure(state="normal")
            hint = ("FDP can pass through switches. Confirm the advertised port and IP before use."
                    if protocol == "FDP" else "Saved to this session. Use Export results to keep it.")
            if addresses:
                hint = (f"This switch advertised {len(addresses)} addresses. "
                        "Choose which one SSH, Telnet, HTTP and HTTPS use. " + hint)
            self._help.configure(text=hint, text_color=theme.FG_DIM)
            self.status.configure(text=f"Announcement received over {protocol}", text_color=theme.SUCCESS)
            self._state.attachment.record(observation, device)
            self._state.session.add_port_scan(
                device, adapter=observation.name or device.get("capture_iface", ""),
                observed_at=device.get("observed_at") or observation.utc)

            if self._mgmt_ip():
                self._ql_frame.pack(side="left")
        else:
            self._reset_cards()
            self._map.silent("No announcement heard")
            self.status.configure(
                text="No switch detected. Are you plugged into a managed switch?",
                text_color=theme.ERROR)
            self._ql_frame.pack_forget()
            self._help.configure(text="Check the Ethernet adapter. The switch must advertise LLDP, CDP or FDP.", text_color=theme.FG_DIM)

        self.scan_btn.configure(state="normal")

    def _expire_fdp(self, device):
        # A queued timeout must never invalidate a more recent scan.
        if device is not self._device:
            return
        self._device = {}
        self._state.attachment.clear()
        self.copy_btn.configure(state="disabled")
        self._fallback.pack_forget()
        self._ql_frame.pack_forget()
        self._reset_cards()
        self._map.silent("FDP expired")
        self.status.configure(text="FDP announcement expired", text_color=theme.FG_DIM)
        self._help.configure(text="Identify the port again for a fresh observation.",
                             text_color=theme.FG_DIM)

    def _current(self):
        if self._device and hasattr(self, "_scan_generation"):
            if (self._scan_generation != self._state.adapter_generation or
                    self._session_generation != self._state.session.generation):
                self.reset_scan()
            elif self._device.get("protocol") == "FDP" and not remaining_hold(self._device, time.time()):
                self._expire_fdp(self._device)
        return bool(self._device)

    def copy_to_clipboard(self):
        if not self._current():
            return
        d = self._device
        port = d.get('port', 'Unknown')
        if d.get('port_detail'):
            port += f" ({d['port_detail']})"
        text = (f"Switch: {d.get('name', 'Unknown')} | "
                f"Port: {port} | "
                f"Model: {d.get('model') or d.get('description') or 'Unknown'} | "
                f"IP: {address_text(d)} | "
                f"Protocol: {d.get('protocol', 'Unknown')}")
        widgets.copy_to_clipboard(self._root, text, "Connection details copied")

    # ── Quick-launch helpers ──────────────────────────────────────────────────

    def _mgmt_ip(self):
        if not self._current():
            return ""
        try:
            return management_address(self._device.get("ip", ""))
        except ValueError:
            return ""

    def _launch(self, protocol, *, choose_system=False):
        self._fallback.pack_forget()
        ip = self._mgmt_ip()
        if not ip:
            return
        settings = self._state.settings
        warning = ""
        if choose_system:
            settings.use_pint_terminal = False
            try:
                settings.save()
            except OSError:
                warning = " Could not save this choice beyond this session."
        try:
            result = launch_terminal(protocol, ip, use_pint=settings.use_pint_terminal)
        except Exception as exc:
            self._help.configure(text=str(exc) + warning, text_color=theme.ERROR)
            return
        colour = theme.SUCCESS
        if result in (Launch.DOWNLOAD, Launch.BROWSER_FAILED):
            message = ("PiNT Terminal isn’t installed. Opening the download page."
                       if result == Launch.DOWNLOAD else
                       "PiNT Terminal isn’t installed. Couldn’t open the download page.")
            colour = theme.WARNING
            target = self._device
            self._fallback.configure(command=lambda: self._launch(protocol, choose_system=True)
                                     if self._device is target else None)
            self._fallback.pack(side="right", before=self._help, padx=(12, 0))
        elif result == Launch.COPY_ADDRESS:
            try:
                self._root.clipboard_clear()
                self._root.clipboard_append(ip)
                message = "Address copied. Paste it into PiNT Terminal."
            except tk.TclError:
                message = f"Couldn’t copy the address. Enter {ip} in PiNT Terminal."
            message += " Update PiNT Terminal to fill it in automatically."
            colour = theme.WARNING
        elif result == Launch.SYSTEM:
            message = f"Opening {protocol.upper()} with {system_client()}."
            if choose_system:
                message += " Change this choice in Settings."
        else:
            message = f"Opening PiNT Terminal with {ip} for {protocol.upper()}."
        self._help.configure(text=message + warning, text_color=theme.WARNING if warning else colour)

    def _launch_ssh(self):
        self._launch("ssh")

    def _launch_telnet(self):
        self._launch("telnet")

    def _open_web(self, protocol):
        ip = self._mgmt_ip()
        if ip:
            host = f"[{ip}]" if ":" in ip else ip
            webbrowser.open(f"{protocol}://{host}")

    def _open_http(self):
        self._open_web("http")

    def _open_https(self):
        self._open_web("https")
