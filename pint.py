import tkinter as tk
from tkinter import ttk
import os
import sys

import customtkinter as ctk

from session import SessionManager
from app_settings import AppSettings
from updater import APP_VERSION, REPOSITORY
from gui import motion, native, theme, widgets
from gui.interface_picker import AdapterButton, InterfacePicker, get_iface_display
from gui.rail import Rail
from gui.updates import UpdateControl
from gui.port_tab     import PortTab
from gui.mdns_tab     import MdnsTab
from gui.ip_tab       import IpTab
from gui.export_tab   import ExportTab
from gui.monitor_tab  import MonitorTab
from gui.flow_tab import FlowTab
from gui.tap_tab import TapTab
from gui.listener_tab import ListenerTab
from network.flow_path import Attachment
from gui.settings_tab import SettingsTab
from gui.arp_tab      import ArpTab
from gui.portscan_tab import PortScanTab
from gui.snmp_tab     import SnmpTab


class AppState:
    def __init__(self, selected_iface, session):
        self.selected_iface = selected_iface
        self.session        = session
        self.settings       = AppSettings()
        self.attachment = Attachment()
        self.adapter_generation = 0
        self.flow_busy = False


def _base_path():
    return (sys._MEIPASS if hasattr(sys, '_MEIPASS')
            else os.path.dirname(os.path.abspath(__file__)))


class PiNTApp:
    PAGE_TITLES = {
        "port": "Identify switch port", "mdns": "Discover services",
        "arp": "Find network devices", "ip": "IP & DHCP details",
        "listener": "PiNT Listener",
        "monitor": "Monitor connection", "portscan": "Scan TCP ports",
        "flow": "PiNT Flow", "tap": "PiNT Tap: AV over IP",
        "snmp": "Query SNMP", "export": "Session & export",
        "settings": "Settings", "about": "About PiNT",
    }

    def __init__(self, root):
        self.root = root
        self.root.title("PiNT — Network Tools")
        from gui.scale_manager import window_position, window_size
        width, height = window_size(root)
        self.root.geometry(f"{width}x{height}{window_position(root)}")
        self.root.configure(fg_color=theme.BG)
        self.root.resizable(True, True)
        self.root.minsize(min(1000, width), min(640, height))

        ttk.Style().theme_use("clam")  # The only theme that lets tables take PiNT's colours.

        self._state = AppState(selected_iface=None, session=SessionManager())
        wanted = self._state.settings.animations
        motion.allow(native.animations_wanted() if wanted is None else wanted)
        picker = InterfacePicker(root)
        self._state.selected_iface = picker.result
        self._state.capture_identity = getattr(picker, "identity", None)

        self._active_panel = None
        self._panels       = {}

        widgets.redraw_when_shown(root)
        widgets.release_hidden_focus(root)
        self._build_sidebar()
        self._build_content()

        self._state.session.register_listener(
            lambda: root.after(0, self._export_tab.refresh))

        self._navigate("port")
        # Open the Flow client from the keyboard without starting a test.
        flow_key = "<Command-Shift-F>" if sys.platform == "darwin" else "<Control-Shift-F>"
        self.root.bind(flow_key, lambda event: self._navigate("flow"))
        self.root.protocol("WM_DELETE_WINDOW", self._close)
        if sys.platform == "darwin":
            self.root.createcommand("tk::mac::Quit", self._close)

    # ── Sidebar ───────────────────────────────────────────────────────────────

    def _build_sidebar(self):
        self._rail = Rail(self.root, self._navigate)
        self._rail.pack(side="left", fill="y")
        self.root.after(100, self._set_window_icon)

    def _set_window_icon(self):
        """Use platform-supported icons; macOS takes its Dock icon from the bundle."""
        try:
            if sys.platform == "win32":
                self.root.iconbitmap(os.path.join(_base_path(), "logo.ico"))
            elif sys.platform != "darwin":
                from PIL import Image, ImageTk
                self._window_icon = ImageTk.PhotoImage(Image.open(os.path.join(_base_path(), "logo.png")))
                self.root.iconphoto(True, self._window_icon)
        except (OSError, tk.TclError):
            pass

    # ── Content area ──────────────────────────────────────────────────────────

    def _build_content(self):
        content = ctk.CTkFrame(self.root, fg_color=theme.BG, corner_radius=0)
        content.pack(side="left", fill="both", expand=True)

        header = ctk.CTkFrame(content, fg_color="transparent", corner_radius=0)
        header.pack(fill="x", padx=theme.EDGE, pady=(18, 12))
        self._flow_indicator = widgets.secondary_button(
            content, "", self._return_to_flow, height=30, fg_color=theme.NAV_ACTIVE,
            text_color=theme.ACCENT, font=theme.font(13, "bold"))
        self._adapter = AdapterButton(header, self._change_interface)
        self._adapter.pack(side="right", padx=(24, 0))
        self._adapter.show(get_iface_display(self._state.selected_iface))
        self._page_title = tk.Label(header, bg=theme.BG, fg=theme.FG, font=theme.tk_font(26, "bold"),
                                    anchor="w", padx=0, borderwidth=0)
        self._page_title.pack(side="left", fill="both", expand=True)
        self._stop_title = lambda: None
        body = self._body = tk.Frame(content, bg=theme.BG)
        body.pack(fill="both", expand=True, pady=(0, theme.px(18)))

        def _panel(key):
            self._panels[key] = tk.Frame(body, bg=theme.BG)
            return self._panels[key]

        self._port_tab = port = PortTab(_panel("port"), self.root, self._state)
        mdns = MdnsTab(_panel("mdns"), self.root, self._state)
        ip = IpTab(_panel("ip"), self.root, self._state)
        self._monitor_tab = MonitorTab(_panel("monitor"), self.root, self._state)
        self._arp_tab = ArpTab(_panel("arp"), self.root, self._state)
        self._listener_tab = ListenerTab(_panel("listener"), self.root, self._state,
                                         lambda running: self._rail.mark("listener", running))
        scan = PortScanTab(_panel("portscan"), self.root, self._state)
        snmp = SnmpTab(_panel("snmp"), self.root, self._state)
        self._scan_tabs = (port, mdns, ip, self._arp_tab, scan, snmp)
        self._session_generation = self._state.session.generation
        self._state.session.register_listener(self._session_changed)
        self._tap_tab = TapTab(_panel("tap"), self.root, self._state, self._tap_status)
        other_tools = (port.scan_btn, mdns.scan_btn, ip.scan_btn, self._arp_tab._scan_btn,
                       scan._scan_btn, snmp._query_btn)
        self._flow_tab = FlowTab(
            _panel("flow"), self.root, self._state, self._flow_status,
            lambda: self._tap_tab.busy or self._listener_tab.busy or any(
                btn.cget("state") == "disabled" for btn in other_tools),
            lambda: self._navigate("export"), tap_checking=lambda: self._tap_tab.checking,
            av_period=self._tap_tab.av_period)
        self._export_tab = ExportTab(_panel("export"), self.root, self._state)
        SettingsTab(_panel("settings"), self.root, self._state)
        self._build_about_panel(_panel("about"))

    def _build_about_panel(self, parent):
        import webbrowser

        frame = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        frame.place(relx=0.5, rely=0.46, anchor="center")

        def line(text, colour=theme.FG_DIM, size=13, weight="normal", **pack):
            label = ctk.CTkLabel(frame, text=text, fg_color="transparent", text_color=colour, height=22,
                                 font=theme.font(size, weight))
            label.pack(**pack)
            return label

        try:
            from PIL import Image
            logo = Image.open(os.path.join(_base_path(), "PiNT_InAppLogo.png"))
            picture = ctk.CTkImage(logo, size=(248, round(logo.height * 248 / logo.width)))
            ctk.CTkLabel(frame, image=picture, text="", fg_color="transparent").pack(pady=(0, 18))
        except Exception:
            pass

        line("Port Identifier Network Tool", theme.FG, 18, "bold")
        line(f"Version {APP_VERSION}", pady=(4, 6))
        self._updates = UpdateControl(frame, self.root, self._state.settings)
        line("Find your switch port, see what is on the network and check AV over IP.",
             theme.FG_MUTED, 14, pady=(22, 22))

        links = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0)
        links.pack()
        for text, url in (("pinetworktools.com", "https://pinetworktools.com"),
                          ("GitHub", f"https://github.com/{REPOSITORY}"),
                          ("reece@pinetworktools.com", "mailto:reece@pinetworktools.com")):
            widgets.secondary_button(links, text, lambda url=url: webbrowser.open(url), height=32,
                                     text_color=theme.ACCENT).pack(side="left", padx=5)

        # Tk on Windows draws the mark that asks for a red heart as a wide gap.
        heart = "\u2764" if sys.platform == "win32" else "\u2764\ufe0f"
        line(f"Built by Reece Rainer. Fully open source, with {heart} for the networking community.",
             theme.FG_HINT, pady=(26, 0))

    # ── Navigation ────────────────────────────────────────────────────────────

    def _navigate(self, key):
        self._rail.select(key)
        previous, self._active_panel = self._active_panel, key
        self._page_title.configure(text=self.PAGE_TITLES[key])
        self._stop_title()
        self._stop_title = motion.animate(self._page_title, 260, lambda t: self._page_title.configure(
            fg=motion.mix(theme.BG, theme.FG, t)))
        self.root.title(f"PiNT — {self.PAGE_TITLES[key]}")
        if key == "tap":
            self._tap_tab.on_show()
        if key == "listener":
            self._listener_tab.on_show()
        if key == "arp":
            self._arp_tab.on_show()
        self._adapter.show(get_iface_display(self._state.selected_iface))
        # Only the open page is laid out. Tab would reach the buttons on a hidden one, and resizing would be slow.
        self._panels[key].place(relwidth=1, relheight=1)
        self._panels[key].tkraise()
        if previous not in (None, key):
            self._panels[previous].place_forget()
        if key == "flow":
            self._flow_tab.on_show()
        else:
            self._flow_tab.on_hide()
        self._flow_status()

    def _flow_status(self):
        busy = self._state.flow_busy
        # Drawing takes time from a speed test, which runs in this same program.
        motion.hold(busy)
        self._rail.mark("flow", busy)
        if busy and self._active_panel != "flow":
            self._flow_indicator.configure(text=self._flow_tab.indicator + "    \u00b7    Return to PiNT Flow")
            if not self._flow_indicator.winfo_manager():
                self._flow_indicator.pack(before=self._body, fill="x", padx=theme.EDGE, pady=(0, 10))
        else:
            self._flow_indicator.pack_forget()

    def _tap_status(self, listening):
        """Listening continues on other pages, so mark it in the sidebar."""
        self._rail.mark("tap", listening)

    def _return_to_flow(self):
        self._navigate("flow")
        self._flow_tab.show_active()

    def _session_changed(self):
        if self._session_generation != self._state.session.generation:
            self._session_generation = self._state.session.generation
            self._reset_tools()

    def _reset_tools(self):
        from gui.scan_run import invalidate
        for tab in getattr(self, "_scan_tabs", ()):
            invalidate(tab)
            tab.reset_scan()

    def _close(self):
        self._reset_tools()
        self._listener_tab.shutdown()
        self._flow_tab.shutdown()
        self._tap_tab.shutdown()
        self.root.destroy()

    def _change_interface(self):
        picker = InterfacePicker(self.root, force=True, current=self._state.selected_iface)
        if getattr(picker, "cancelled", False):
            return
        previous = self._state.selected_iface
        identity = getattr(picker, "identity", None)
        replaced = getattr(self._state, "capture_identity", None) != identity
        self._state.capture_identity = identity
        self._state.selected_iface = picker.result
        self._adapter.show(get_iface_display(self._state.selected_iface))
        if previous != picker.result or replaced:
            self._state.adapter_generation = getattr(self._state, "adapter_generation", 0) + 1
            self._reset_tools()
            if hasattr(self, "_flow_tab"):
                self._flow_tab.on_interface_changed()
            self._monitor_tab._stop()
            self._tap_tab.on_interface_changed()
            self._listener_tab.on_interface_changed()
            self._arp_tab.on_interface_changed()


# ── Npcap check (Windows) ─────────────────────────────────────────────────────

def check_npcap(parent):
    import tkinter.messagebox as mb
    import webbrowser

    windows = os.environ.get("SystemRoot", r"C:\Windows")
    if os.path.isdir(os.path.join(windows, "System32", "Npcap")):
        return True
    if mb.askyesno("Packet capture setup", parent=parent,
                    message="Port ID, ARP Scanner, mDNS, PiNT Listener and PiNT Tap need Npcap. "
                            "PiNT Flow, TCP and SNMP tools work without it.\n\n"
                            "Open the official Npcap download page? "
                            "Restart PiNT after installing it."):
        webbrowser.open("https://npcap.com/#download")
    return False


if __name__ == "__main__":
    from gui.desktop import leave_start_folder
    from gui.scale_manager import detect_scale, apply_scale

    if sys.platform == "win32":
        leave_start_folder()  # Before anything loads Scapy.
    ctk.set_appearance_mode("dark")
    root = ctk.CTk()
    apply_scale(detect_scale(root))
    if sys.platform == "win32":
        check_npcap(root)
    app = PiNTApp(root)
    native.blend_title_bar(root, theme.BG)
    try:
        root.mainloop()
    finally:
        app._listener_tab.stop_workers()
        app._flow_tab.stop_workers()
        app._tap_tab.stop_workers()

    # Release the UI graph while Tk and Python are both still available. On Tk 9
    # late font destructors can otherwise call Tcl during interpreter shutdown.
    import gc
    del app, root
    gc.collect()
