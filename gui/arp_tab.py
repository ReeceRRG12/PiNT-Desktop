import tkinter as tk
import threading
import os
import ipaddress
from datetime import datetime
from tkinter import filedialog

import customtkinter as ctk
from gui.scan_run import Run, post
from gui import theme, widgets
from network import arp_scanner


class ArpTab:
    """ARP scanner tab — sweeps the local subnet and lists IP/MAC/hostname."""

    def __init__(self, parent, root, app_state):
        self._root    = root
        self._state   = app_state
        self._results = []
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Asks every address on the local subnet who is there, then lists each "
                                    "device's IP address, MAC address and hostname.")

        # ── What to scan ──────────────────────────────────────────────────────
        opts = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        opts.pack(fill="x", padx=theme.EDGE, pady=(0, 14))
        # Filled in each time the page is shown, because the adapter's address can change.
        self._detected_subnet = ""
        self._subnet_var = tk.StringVar()
        widgets.field(opts, "Subnet", widgets.entry, textvariable=self._subnet_var, width=210)
        self._timeout_var = tk.StringVar(value="3")
        widgets.field(opts, "Timeout (s)", widgets.entry, textvariable=self._timeout_var, width=90)

        # ── Toolbar ───────────────────────────────────────────────────────────
        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=theme.EDGE)

        self._scan_btn = widgets.primary_button(top, "Scan", self._start_scan)
        self._scan_btn.pack(side="right")
        self._cancel_btn = widgets.secondary_button(top, "Cancel", self._cancel, state="disabled")
        self._cancel_btn.pack(side="right", padx=(0, 8))

        self._status = widgets.toolbar_status(top, "Press Scan to discover devices on the subnet")

        self._progress = widgets.scan_progressbar(parent, fill="x", padx=theme.EDGE, pady=(12, 14))

        # ── Results ───────────────────────────────────────────────────────────
        self._tree, tree_frame = widgets.results_tree(parent, [
            ("ip",       "IP address",  170),
            ("mac",      "MAC address", 200),
            ("hostname", "Hostname",    320),
        ], "Devices appear here after a scan")
        tree_frame.pack(fill="both", expand=True, padx=theme.EDGE)

        # ── Bottom bar ────────────────────────────────────────────────────────
        bottom = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        bottom.pack(side="bottom", before=tree_frame, fill="x", padx=theme.EDGE, pady=(12, 0))

        self._detail = ctk.CTkLabel(
            bottom, text="",
            fg_color="transparent", text_color=theme.FG_DIM,
            font=theme.font(12), anchor="w")

        self._export_btn = widgets.secondary_button(
            bottom, "Export XLSX", self._export, width=108, state="disabled")
        self._export_btn.pack(side="right", padx=(10, 0))

        self._copy_btn = widgets.secondary_button(
            bottom, "Copy", self._copy, state="disabled")
        self._copy_btn.pack(side="right", padx=(10, 0))
        # Packed last, so a long detail is cut short instead of pushing the buttons out.
        self._detail.pack(side="left", fill="x", expand=True)

        self._tree.bind("<<TreeviewSelect>>", self._on_select)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _detect_subnet(self):
        return arp_scanner.get_subnet_for_iface(self._state.selected_iface) or ""

    # ── Scan ──────────────────────────────────────────────────────────────────

    def on_interface_changed(self):
        previous = self._detected_subnet
        self._detected_subnet = self._detect_subnet()
        if self._subnet_var.get().strip() in ("", previous):
            self._subnet_var.set(self._detected_subnet)

    on_show = on_interface_changed

    def reset_scan(self):
        self._results = []
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._detail.configure(text="")
        self._progress.stop()
        self._scan_btn.configure(state="normal")
        self._copy_btn.configure(state="disabled")
        self._status.configure(text="Ready for a new scan", text_color=theme.FG_DIM)
        self._export_btn.configure(state="disabled")
        self._cancel_btn.configure(state="disabled")

    def _cancel(self):
        from gui.scan_run import invalidate
        invalidate(self)
        self.reset_scan()
        self._status.configure(text="Cancelled. Pending results discarded.", text_color=theme.FG_DIM)

    def _start_scan(self):
        # The cable may have moved to another VLAN while this page was open.
        self.on_interface_changed()
        network = self._subnet_var.get().strip()
        if not network:
            self._status.configure(
                text="Enter a subnet (e.g. 192.168.1.0/24)", text_color=theme.ERROR)
            return

        try:
            network = str(ipaddress.IPv4Network(network, strict=False))
        except ValueError:
            self._status.configure(text="Enter a valid IPv4 subnet, such as 192.168.1.0/24",
                                   text_color=theme.ERROR)
            return

        try:
            timeout = max(1, int(self._timeout_var.get()))
        except ValueError:
            timeout = 3

        self._scan_btn.configure(state="disabled")
        self._copy_btn.configure(state="disabled")
        self._export_btn.configure(state="disabled")
        seconds = ipaddress.IPv4Network(network).num_addresses // arp_scanner.RATE + timeout
        wait = f" This takes at least {seconds} seconds." if seconds > 10 else ""
        self._status.configure(
            text=f"Scanning {network}...{wait}", text_color=theme.ACCENT)
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._results = []
        self._scanned = network
        self._detail.configure(text="")
        self._progress.start(10)

        iface = self._state.selected_iface
        self._cancel_btn.configure(state="normal")
        run = Run(self)
        threading.Thread(
            target=self._run_scan,
            args=(network, timeout, iface, run),
            daemon=True).start()

    def _run_scan(self, network, timeout, iface, run=None):
        cancel = run.cancel if run else None
        if cancel and cancel.is_set():
            return
        warnings = []
        try:
            arp_scanner.scan_arp(
                network, iface=iface, timeout=timeout, warning_callback=warnings.append, cancel=cancel,
                callback=lambda r: post(self, run, self._update_ui, r, "".join(warnings)),
                error_callback=lambda e: post(self, run, self._scan_error, e))
        except Exception as exc:
            post(self, run, self._scan_error, str(exc))

    def _scan_error(self, message):
        self._progress.stop()
        self._status.configure(text="Scan failed. See the details below.", text_color=theme.ERROR)
        self._detail.configure(text=message)
        self._cancel_btn.configure(state="disabled")
        self._scan_btn.configure(state="normal")

    def _update_ui(self, results, warning=""):
        self._progress.stop()
        self._results = results
        for d in results:
            self._tree.insert("", "end",
                               values=(d["ip"], d["mac"], d["hostname"]))
        count = len(results)
        self._status.configure(
            text=f"Found {count} device{'s' if count != 1 else ''}",
            text_color=theme.SUCCESS if count > 0 else theme.WARNING)
        self._tree.say("No device answered")
        if warning:
            self._status.configure(
                text=f"Found {count} device{'s' if count != 1 else ''}. Search incomplete.",
                text_color=theme.WARNING)
            self._detail.configure(text=warning)
        self._cancel_btn.configure(state="disabled")
        self._scan_btn.configure(state="normal")
        if results:
            self._copy_btn.configure(state="normal")
            self._export_btn.configure(state="normal")
        else:
            self._export_btn.configure(state="disabled")

    # ── Events ────────────────────────────────────────────────────────────────

    def _on_select(self, _event):
        sel = self._tree.selection()
        if sel:
            vals = self._tree.item(sel[0], "values")
            if vals:
                self._detail.configure(text=f"{vals[0]}   {vals[1]}   {vals[2]}")

    def _copy(self):
        if not self._results:
            return
        lines = ["IP Address\tMAC Address\tHostname"]
        for d in self._results:
            lines.append(f"{d['ip']}\t{d['mac']}\t{d['hostname']}")
        widgets.copy_to_clipboard(self._root, "\n".join(lines))

    def _export(self):
        if not self._results:
            return

        # Derive a filename-safe "<site>" hint from the subnet so the user
        # gets a meaningful default they can rename in the save dialog.
        site = "".join(c if c.isalnum() else "_" for c in self._scanned)
        date = datetime.now().strftime("%Y%m%d")
        default_name = f"arp_export_{site}_{date}.xlsx"

        filepath = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel files", "*.xlsx")],
            initialfile=default_name,
            title="Export ARP table to XLSX",
        )
        if not filepath:
            return

        try:
            from exporter import export_arp_xlsx
            export_arp_xlsx(self._results, filepath)
            self._status.configure(
                text=f"Saved {os.path.basename(filepath)}",
                text_color=theme.SUCCESS)
        except Exception as e:
            self._status.configure(
                text=f"Export failed: {e}", text_color=theme.ERROR)
