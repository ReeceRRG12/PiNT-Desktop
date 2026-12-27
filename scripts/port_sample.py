"""Try Port ID with a sample switch. No scans or permanent preferences."""

import gc
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

if __name__ == "__main__":
    os.environ["PINT_FLOW_OFFLINE"] = "1"
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import customtkinter as ctk

from app_settings import AppSettings
from gui import desktop, motion, native, theme, widgets
from gui.port_tab import PortTab
from gui.scale_manager import apply_scale, detect_scale
from gui.settings_tab import SettingsTab
from network.flow_path import Attachment, Snapshot
from session import SessionManager


CASES = ("PiNT Terminal 0.7.6", "PiNT Terminal 0.7.0", "Not installed", "Unsupported computer")
INSTALLED = "My installed copy"
SIMULATED = "Sample switch   ·   No scans or app launches   ·   Temporary settings"
SWITCH = dict(name="Studio switch", port="Port 12", ip="192.0.2.10", vlan=20,
              model="Sample switch", protocol="LLDP")


class Sample:
    def __init__(self, root, settings_path):
        self.root = root
        self.state = SimpleNamespace(settings=AppSettings(settings_path), adapter_generation=0,
                                     session=SessionManager(), attachment=Attachment())
        root.title("PiNT Desktop · Port ID sample")
        root.geometry("910x640")
        root.minsize(780, 600)
        root.configure(fg_color=theme.BG)
        header = ctk.CTkFrame(root, fg_color=theme.BG)
        header.pack(fill="x", padx=theme.EDGE, pady=(16, 10))
        self.title = ctk.CTkLabel(header, text="Identify switch port", font=theme.font(24, "bold"),
                                  text_color=theme.FG)
        self.title.pack(side="left")
        self.toggle = widgets.secondary_button(header, "Settings", self.show_settings, width=100)
        self.toggle.pack(side="right")
        cases = (*CASES, INSTALLED) if desktop.supports_terminal() else CASES
        self.case = widgets.option_menu(header, cases, width=210, command=self.select)
        self.case.pack(side="right", padx=12)
        self.notice = ctk.CTkLabel(root, text=SIMULATED, text_color=theme.ACCENT, font=theme.font(13))
        self.notice.pack(side="bottom", pady=10)
        self.body = ctk.CTkFrame(root, fg_color=theme.BG)
        self.body.pack(fill="both", expand=True)
        self.port = PortTab(self.body, root, self.state)
        self.port._scan_generation = self.state.adapter_generation
        self.port._session_generation = self.state.session.generation
        self.port._update_ui(SWITCH, Snapshot())
        self.port.scan_btn.configure(state="disabled")
        for button in self.port._ql_frame.winfo_children():
            if button.cget("text") in ("HTTP", "HTTPS"):
                button.configure(state="disabled")
        self.settings_pages = {}
        self.select(CASES[0])

    def select(self, case):
        self.case.set(case)
        real = case == INSTALLED
        self.toggle.configure(state="disabled" if real else "normal")
        self.notice.configure(text="SSH and Telnet will open your installed PiNT Terminal. No scans."
                              if real else SIMULATED, text_color=theme.WARNING if real else theme.ACCENT)
        # Start each scenario with the default client. Within that scenario the
        # real Settings and Port ID tabs share a temporary preference file.
        self.state.settings.use_pint_terminal = True
        self.port._fallback.pack_forget()
        self.port._help.configure(text="Choose SSH or Telnet to try this case.", text_color=theme.FG_DIM)

    def launch(self, protocol, host, *, use_pint):
        if self.case.get() == INSTALLED:
            # System SSH/Telnet clients could connect immediately to the sample IP.
            if not use_pint or not desktop.supports_terminal():
                raise RuntimeError("System clients are disabled in the sample.")
            with patch("gui.desktop._open_downloads", side_effect=RuntimeError(
                    "PiNT Terminal was not found. Select a simulated case to try the buttons.")):
                return desktop.launch_terminal(protocol, host)
        result = (desktop.Launch.PREFILLED, desktop.Launch.COPY_ADDRESS,
                  desktop.Launch.DOWNLOAD, desktop.Launch.SYSTEM)
        return result[CASES.index(self.case.get())] if use_pint else desktop.Launch.SYSTEM

    def show_settings(self):
        self.body.pack_forget()
        self.case.configure(state="disabled")
        self.title.configure(text="Settings")
        self.toggle.configure(text="Port ID", command=self.show_port)
        supported = self.case.get() != CASES[-1]
        if supported not in self.settings_pages:
            page = ctk.CTkFrame(self.root, fg_color=theme.BG)
            with patch("gui.desktop.supports_terminal", return_value=supported):
                SettingsTab(page, self.root, self.state)
            self.settings_pages[supported] = page
        self.preferences = self.settings_pages[supported]
        self.preferences.pack(fill="both", expand=True)

    def show_port(self):
        self.preferences.pack_forget()
        self.title.configure(text="Identify switch port")
        self.toggle.configure(text="Settings", command=self.show_settings)
        self.case.configure(state="normal")
        self.body.pack(fill="both", expand=True)


def main():
    ctk.set_appearance_mode("dark")
    root = ctk.CTk()
    apply_scale(detect_scale(root))
    motion.allow(False)
    native.blend_title_bar(root, theme.BG)
    with tempfile.TemporaryDirectory() as folder:
        sample = Sample(root, Path(folder) / "settings.json")
        with patch("gui.port_tab.launch_terminal", sample.launch):
            root.mainloop()
    # Release Tk fonts before interpreter shutdown, as in the main app.
    del sample, root
    gc.collect()


if __name__ == "__main__":
    main()
