import sys
from tkinter import font

import customtkinter as ctk
from gui import motion, native, theme, widgets
from gui.draw import Drawn, Icon, Pill
from network import adapters
from network.flow_path import snapshot
from network.platform_info import real_mac


def _enumerate_interfaces(refresh=False):
    """
    Return a list of dicts describing usable network interfaces,
    using scapy's conf.ifaces. Layer-2 discovery also works without an IPv4 lease.
    Scapy reads them when it is loaded. Pass refresh=True to read them again.
    """
    interfaces = []
    try:
        from network.capture_backend import scapy
        conf = scapy.conf
        import psutil
        if refresh:
            adapters.refresh()
        stats = psutil.net_if_stats()
        details = {}
        if sys.platform == 'darwin':
            from network.platform_info import macos_interface_details
            details = macos_interface_details()
        for name, iface in conf.ifaces.items():
            try:
                ip  = getattr(iface, 'ip',          '') or ''
                mac = getattr(iface, 'mac',         '') or ''
                desc = getattr(iface, 'description', '') or name
                native = details.get(name, {})
                if native.get('description'):
                    desc = f"{native['description']} ({name})"

                if ip.startswith('127.') or desc.lower().startswith('loopback') or name == 'lo0':
                    continue

                dl = desc.lower()
                is_wireless = native.get('type') == 'Wireless' or any(w in dl for w in
                                  ['wi-fi', 'wifi', 'wireless', '802.11'])
                is_virtual  = native.get('type') == 'Virtual/VPN' or any(w in dl for w in
                                  ['virtual', 'hyper-v', 'vmware', 'vpn',
                                   'tunnel', 'loopback', 'bluetooth',
                                   'npcap loopback', 'miniport'])
                if sys.platform == 'darwin' and name.startswith(('bridge', 'utun', 'awdl', 'llw', 'anpi')):
                    is_virtual = True
                is_apipa    = ip.startswith('169.254.')
                has_ip = bool(ip and ip != '0.0.0.0')
                if not has_ip and (is_virtual or not mac or mac == '00:00:00:00:00:00'):
                    continue
                link = stats.get(name)
                if not has_ip and link is not None and not link.isup:
                    continue
                is_wired = (not is_wireless and not is_virtual and
                            (native.get('type') == 'Wired' or sys.platform == 'win32' or
                             any(w in dl for w in ('ethernet', 'wired', 'lan adapter'))))

                itype = ('Wireless' if is_wireless
                         else 'Virtual/VPN' if is_virtual
                         else 'Wired' if is_wired else 'Network')
                recommended = is_wired and has_ip and not is_apipa

                interfaces.append({
                    'name':        name,
                    'identity':    (mac, getattr(iface, 'index', None)),
                    'description': desc,
                    'ip':          ip if has_ip else 'No IPv4 address',
                    'mac':         real_mac(name, mac),
                    'type':        itype,
                    'recommended': recommended,
                })
            except Exception:
                continue
    except Exception:
        pass
    if not interfaces:
        from network.flow_path import fallback_interfaces
        interfaces = fallback_interfaces()
    interfaces.sort(key=lambda item: (not item['recommended'],
                                     item['ip'] == 'No IPv4 address',
                                     item['description'].casefold()))
    return interfaces


def get_iface_display(iface_name):
    """Return a short human-readable label for the given scapy interface name."""
    if not iface_name:
        return "Auto-detect"
    try:
        name = snapshot(iface_name).name
        if not name:
            return "Adapter not connected"
        if sys.platform == 'darwin':
            from network.platform_info import macos_interface_details
            desc = macos_interface_details().get(name, {}).get('description')
        else:
            from network.capture_backend import scapy
            conf = scapy.conf
            desc = getattr(conf.ifaces.get(iface_name), 'description', '')
        desc = desc or name
        # Scapy's own address can be old. It is only read again before a scan.
        ip = next((own.ip for own in adapters.networks(name)), None)
        label = desc[:32] + ('…' if len(desc) > 32 else '')
        return f"{label}  ({ip})" if ip else label
    except Exception:
        pass
    return iface_name


_ICONS = {"Wireless": "wifi", "Virtual/VPN": "vpn"}


class AdapterButton(Drawn):
    """The adapter in use, at the top of every page. Press it to choose another."""

    def __init__(self, parent, command):
        super().__init__(parent, theme.BG, 1, 50, takefocus=1)
        self._command, self._lines, self._near = command, ("", ""), False
        self._stop = lambda: None
        self.configure(cursor=widgets.HAND)
        self.bind("<Enter>", lambda event: self._light(True))
        self.bind("<Leave>", lambda event: self._light(False))
        self.bind("<FocusIn>", lambda event: self._light(True))
        self.bind("<FocusOut>", lambda event: self._light(False))
        for key in ("<ButtonRelease-1>", "<Return>", "<space>"):
            self.bind(key, lambda event: command())

    def show(self, text):
        name, _, address = text.partition("  (")
        lines = name, address.removesuffix(")") or "Network adapter"
        if lines != self._lines:
            self._lines = lines
            wide = max(font.Font(root=self, font=face).measure(line)
                       for line, face in zip(lines, self._faces()))
            self._logical = wide / self._get_widget_scaling() + 92, self._logical[1]
            self.configure(width=self.px(self._logical[0]))
            self.paint()

    @staticmethod
    def _faces():
        return theme.tk_font(13), theme.tk_font(12, mono=True)

    def _light(self, near):
        if near != self._near:
            self._near = near
            start, end = (theme.PANEL, theme.RAISED) if near else (theme.RAISED, theme.PANEL)
            self._stop()
            self._stop = motion.animate(self, 140, lambda t: self._shape.tint(motion.mix(start, end, t)))

    def paint(self):
        self._stop()
        self.clear()
        px, width, height = self.px, self.winfo_width(), self.winfo_height()
        name, address = self._lines
        self._shape = Pill(self, 0, 0, width, height, px(12), theme.RAISED if self._near else theme.PANEL)
        wireless = any(word in name.lower() for word in ("wi-fi", "wifi", "wireless", "802.11"))
        Icon(self, "wifi" if wireless else "port", px(28), height / 2, px(22), theme.ACCENT)
        for text, y, colour, face in ((name, px(16), theme.FG, self._faces()[0]),
                                      (address, px(34), theme.FG_DIM, self._faces()[1])):
            self.create_text(px(50), y, anchor="w", text=text, fill=colour, font=face)
        Icon(self, "down", width - px(21), height / 2, px(18), theme.FG_DIM)


class _AdapterRows(Drawn):
    """The choice of adapters. A highlight glides to the chosen one."""

    _ROW, _GAP = 58, 6

    def __init__(self, parent, adapters, chosen, confirm):
        super().__init__(parent, theme.BG, takefocus=1)
        self._adapters, self.chosen, self._near = adapters, chosen, None
        self._stop = lambda: None
        self.bind("<Motion>", lambda event: self._point(self._row_at(event)))
        self.bind("<Leave>", lambda event: self._point(None))
        self.bind("<Button-1>", lambda event: self._choose(self._row_at(event)))
        self.bind("<Double-Button-1>", lambda event: self._row_at(event) is not None and confirm())
        self.bind("<Up>", lambda event: self._choose(max(0, self.chosen - 1)))
        self.bind("<Down>", lambda event: self._choose(min(len(adapters) - 1, self.chosen + 1)))
        self.bind("<MouseWheel>", lambda event: self.yview_scroll(-1 if event.delta > 0 else 1, "units"))

    def _step(self):
        return self.px(self._ROW) + self.px(self._GAP)

    def _row_at(self, event):
        row = int(self.canvasy(event.y) // self._step())
        return row if 0 <= row < len(self._adapters) else None

    def paint(self):
        self._stop()
        self.clear()
        px, width, step = self.px, self.winfo_width(), self._step()
        self.configure(yscrollincrement=px(16), scrollregion=(0, 0, width, step * len(self._adapters) - px(self._GAP)))
        shape = width, px(self._ROW), px(12)
        self._shapes = [Pill(self, 0, row * step, *shape, theme.PANEL) for row in range(len(self._adapters))]
        self._light = Pill(self, 0, self.chosen * step, *shape, theme.SELECT)
        self._top, name, small = self.chosen * step, theme.tk_font(14), theme.tk_font(12)
        for row, adapter in enumerate(self._adapters):
            y, good, address = row * step, adapter["recommended"], adapter["ip"]
            number = theme.tk_font(13, mono=address[:1].isdigit())
            taken = font.Font(root=self, font=number).measure(address)
            Icon(self, _ICONS.get(adapter["type"], "port"), px(30), y + px(self._ROW) / 2, px(24),
                 theme.ACCENT if good else theme.FG_DIM)
            self.create_text(px(56), y + px(21), anchor="w", fill=theme.FG, font=name,
                             text=widgets.shorten(adapter["description"], name, width - px(92) - taken))
            self.create_text(px(56), y + px(40), anchor="w", text=f"{adapter['type']}   {adapter['mac']}",
                             fill=theme.FG_DIM, font=small)
            self.create_text(width - px(18), y + px(21), anchor="e", text=address, fill=theme.FG_MUTED, font=number)
            if good:
                self.create_text(width - px(18), y + px(40), anchor="e", text="Recommended",
                                 fill=theme.SUCCESS, font=small)

        self._reveal()

    def _point(self, row):
        for changed, colour in ((self._near, theme.PANEL), (row, theme.RAISED)):
            if changed is not None and self._near != row:
                self._shapes[changed].tint(colour)
        self._near = row

    def _choose(self, row):
        if row is None:
            return
        if row == self.chosen:
            self._reveal()
            return
        self.chosen, start, end = row, self._top, row * self._step()

        def move(t):
            self._top = round(start + (end - start) * t)
            self._light.place(0, self._top)
        self._stop()
        self._stop = motion.animate(self, 180, move)
        self._reveal()

    def _reveal(self):
        # Return confirms this row even before the first arrow key press.
        step = self._step()
        total = step * len(self._adapters) - self.px(self._GAP)
        first, last = self.yview()
        top = self.chosen * step
        bottom = top + self.px(self._ROW)
        if top < first * total:
            self.yview_moveto(top / total)
        elif bottom > last * total + 1:
            self.yview_moveto(bottom / total - (last - first))


class InterfacePicker:
    """
    Modal dialog for selecting a network interface.

    After instantiation check self.result for the chosen scapy interface
    name (str) or None if the user dismissed or only one option existed.

    Pass force=True to always show the dialog (used when the user presses
    the adapter button rather than on first launch), and the adapter in use
    now as current, so that it is already highlighted.
    """

    def __init__(self, parent, force=False, current=None):
        self.cancelled = False
        self.result = self.identity = None
        self._current = current
        # At launch Scapy has only just been loaded, so its list is current.
        self._interfaces = _enumerate_interfaces(refresh=force)

        if not self._interfaces:
            # No choice was made. Keep an existing selection on Change.
            self.cancelled = force
            return

        if not force:
            if len(self._interfaces) == 1:
                self.result = self._interfaces[0]['name']
                self.identity = self._interfaces[0].get('identity')
                return

        self._build(parent)

    def _build(self, parent):
        win = ctk.CTkToplevel(parent)
        win.title("Network adapter")
        win.configure(fg_color=theme.BG)
        win.resizable(False, False)
        win.grab_set()
        widgets.open_over(win, parent, 660, 480)

        ctk.CTkLabel(win, text="Choose a network adapter", text_color=theme.FG, height=28,
                     font=theme.font(20, "bold"), anchor="w").pack(fill="x", padx=24, pady=(20, 4))
        ctk.CTkLabel(win, text="Use Ethernet for Port ID. PiNT Flow works over Wi-Fi or Ethernet.",
                     text_color=theme.FG_DIM, font=theme.font(13), height=22, anchor="w").pack(
                         fill="x", padx=24, pady=(0, 14))

        def _confirm():
            self.result = self._interfaces[rows.chosen]["name"]
            self.identity = self._interfaces[rows.chosen].get("identity")
            win.destroy()

        def _cancel():
            self.cancelled = True
            win.destroy()

        buttons = ctk.CTkFrame(win, fg_color="transparent", corner_radius=0)
        buttons.pack(side="bottom", fill="x", padx=24, pady=(14, 20))
        widgets.primary_button(buttons, "Use this adapter", _confirm, width=150).pack(side="right")
        widgets.secondary_button(buttons, "Auto-detect", win.destroy, width=110).pack(side="right", padx=(0, 10))

        area = ctk.CTkFrame(win, fg_color="transparent", corner_radius=0)
        area.pack(fill="both", expand=True, padx=(24, 12))
        names = [adapter["name"] for adapter in self._interfaces]
        # The list starts with a recommended adapter, if there is one.
        rows = _AdapterRows(area, self._interfaces,
                            names.index(self._current) if self._current in names else 0, _confirm)
        bar = widgets.ScrollBar(area, rows.yview, background=theme.BG)
        rows.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y", padx=(2, 0))
        rows.pack(side="left", fill="both", expand=True)

        win.protocol("WM_DELETE_WINDOW", _cancel)
        win.bind("<Return>", lambda event: _confirm())
        win.bind("<Escape>", lambda event: _cancel())
        rows.focus_set()
        native.blend_title_bar(win, theme.BG)
        parent.wait_window(win)
