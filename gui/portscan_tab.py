import tkinter as tk
import threading
import math

import customtkinter as ctk
from gui.scan_run import Run, post
from gui import theme, widgets
from network import adapters
from network.port_scanner import PRESET_LABELS, PRESET_PORTS


class PortScanTab:
    """Port scanner tab — TCP connect scan with presets or a custom range."""

    def __init__(self, parent, root, app_state):
        self._root    = root
        self._state   = app_state
        self._results = []
        self._scan_host = None
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Tries to open TCP ports on one device and lists those that answer, "
                                    "with the service each one is normally used for.")

        # ── What to scan ──────────────────────────────────────────────────────
        opts = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        opts.pack(fill="x", padx=theme.EDGE, pady=(0, 14))

        self._host_var = tk.StringVar()
        widgets.field(opts, "Host name or IP address", widgets.entry, textvariable=self._host_var, width=230)

        self._preset_var = tk.StringVar(value="Top 20")
        self._preset_menu = widgets.field(
            opts, "Ports", widgets.option_menu, values=PRESET_LABELS, variable=self._preset_var,
            command=self._on_preset_change, width=130)

        self._timeout_var = tk.StringVar(value="1")
        widgets.field(opts, "Timeout (s)", widgets.entry, textvariable=self._timeout_var, width=90)

        # Shown only for the Custom preset.
        self._custom_frame = ctk.CTkFrame(opts, fg_color="transparent", corner_radius=0)
        self._port_from, self._port_to = tk.StringVar(value="1"), tk.StringVar(value="1024")
        widgets.field(self._custom_frame, "From port", widgets.entry, textvariable=self._port_from, width=90)
        widgets.field(self._custom_frame, "To port", widgets.entry, textvariable=self._port_to, width=90)

        # ── Toolbar ───────────────────────────────────────────────────────────
        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=theme.EDGE)

        self._scan_btn = widgets.primary_button(top, "Scan", self._start_scan)
        self._scan_btn.pack(side="right")

        self._status = widgets.toolbar_status(top, "Enter a host and press Scan")

        self._progress = widgets.scan_progressbar(
            parent, mode="determinate", maximum=100, fill="x", padx=theme.EDGE, pady=(12, 14))

        # ── Results ───────────────────────────────────────────────────────────
        self._tree, tree_frame = widgets.results_tree(parent, [
            ("port",    "Port",    160),
            ("service", "Service", 500),
        ], "Open ports appear here after a scan")
        tree_frame.pack(fill="both", expand=True, padx=theme.EDGE)

        # ── Bottom bar ────────────────────────────────────────────────────────
        bottom = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        bottom.pack(side="bottom", before=tree_frame, fill="x", padx=theme.EDGE, pady=(12, 0))

        self._detail = ctk.CTkLabel(
            bottom, text="",
            fg_color="transparent", text_color=theme.FG_DIM,
            font=theme.font(12), anchor="w")

        self._copy_btn = widgets.secondary_button(
            bottom, "Copy", self._copy, state="disabled")
        self._copy_btn.pack(side="right", padx=(10, 0))
        # Packed last, so a long detail is cut short instead of pushing the buttons out.
        self._detail.pack(side="left", fill="x", expand=True)

    # ── Preset toggle ─────────────────────────────────────────────────────────

    def _on_preset_change(self, value):
        if value == "Custom":
            self._custom_frame.pack(side="left")
        else:
            self._custom_frame.pack_forget()

    # ── Scan ──────────────────────────────────────────────────────────────────

    def reset_scan(self):
        self._results = []
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._detail.configure(text="")
        self._progress["value"] = 0
        self._scan_btn.configure(state="normal")
        self._copy_btn.configure(state="disabled")
        self._status.configure(text="Ready for a new scan", text_color=theme.FG_DIM)

    def _start_scan(self):
        host = self._host_var.get().strip()
        if not host:
            self._status.configure(text="Enter a host to scan",
                                   text_color=theme.ERROR)
            return

        preset = self._preset_var.get()
        if preset == "Custom":
            try:
                p_from = int(self._port_from.get())
                p_to   = int(self._port_to.get())
                if p_from < 1 or p_to > 65535 or p_from > p_to:
                    raise ValueError
                ports = list(range(p_from, p_to + 1))
            except ValueError:
                self._status.configure(text="Enter a port range from 1 to 65535",
                                       text_color=theme.ERROR)
                return
        else:
            ports = PRESET_PORTS[preset]

        try:
            timeout = float(self._timeout_var.get())
            if not math.isfinite(timeout) or not 0.1 <= timeout <= 30:
                raise ValueError
        except ValueError:
            self._status.configure(text="Enter a timeout from 0.1 to 30 seconds",
                                   text_color=theme.ERROR)
            return

        self._scan_btn.configure(state="disabled")
        self._copy_btn.configure(state="disabled")
        self._progress["value"] = 0
        self._status.configure(
            text=f"Scanning {len(ports)} port{'s' if len(ports) != 1 else ''} on {host}",
            text_color=theme.ACCENT)
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._results = []
        self._scan_host = host
        self._detail.configure(text="")

        run = Run(self)
        threading.Thread(
            target=self._run_scan,
            args=(host, ports, timeout, self._state.selected_iface, run),
            daemon=True).start()

    def _run_scan(self, host, ports, timeout, iface=None, run=None):
        cancel = run.cancel if run else None
        if cancel and cancel.is_set():
            return
        def _progress(completed, total):
            pct = int(completed / total * 100) if total else 100
            post(self, run, self._set_progress, pct)

        try:
            from network.port_scanner import scan_ports
            scan_ports(host, ports, timeout=timeout, iface=iface,
                       progress_callback=_progress, cancel=cancel,
                       done_callback=lambda r: post(self, run, self._update_ui, r, adapters.route_hint(iface)))
        except Exception as exc:
            post(self, run, self._scan_error, str(exc))

    def _scan_error(self, message):
        self._status.configure(text="Scan failed. See the details below.", text_color=theme.ERROR)
        self._detail.configure(text=message)
        self._scan_btn.configure(state="normal")

    def _set_progress(self, pct):
        self._progress["value"] = pct

    def _update_ui(self, results, hint=""):
        self._progress["value"] = 100
        self._results = results
        for d in results:
            label = f"{d['port']}/tcp"
            self._tree.insert("", "end", values=(label, d["service"]))
        open_count = len(results)
        host = self._scan_host
        if results:
            self._status.configure(
                text=f"{open_count} open port{'s' if open_count != 1 else ''} on {host}",
                text_color=theme.SUCCESS)
        else:
            self._status.configure(text=f"No open ports found on {host}", text_color=theme.FG_DIM)
            self._detail.configure(text="Ports may be closed or filtered, or the host may be offline." + hint)
        self._scan_btn.configure(state="normal")
        if results:
            self._copy_btn.configure(state="normal")

    # ── Copy ──────────────────────────────────────────────────────────────────

    def _copy(self):
        if not self._results:
            return
        host = self._scan_host
        lines = [f"Port scan — {host}", "Port\tService"]
        for d in self._results:
            lines.append(f"{d['port']}/tcp\t{d['service']}")
        widgets.copy_to_clipboard(self._root, "\n".join(lines))
