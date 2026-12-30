import tkinter as tk
from tkinter import filedialog
import threading
import csv
import os
from datetime import datetime

import customtkinter as ctk
from gui.scan_run import Run, post
from gui import theme, widgets


class MdnsTab:
    """
    mDNS tab — discovers Bonjour/mDNS services on the local network.
    """

    def __init__(self, parent, root, app_state):
        self._root      = root
        self._state     = app_state
        self._results   = []
        self._view_mode = "simple"
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Finds printers, cameras, speakers, Dante devices and anything else that "
                                    "announces itself over mDNS (Bonjour) on your local network.")

        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=theme.EDGE)

        self.scan_btn = widgets.primary_button(top, "Scan", self.start_scan)
        self.scan_btn.pack(side="right")

        self.toggle_btn = widgets.secondary_button(top, "Show all services", self._toggle_view, width=146)
        self.toggle_btn.pack(side="right", padx=(0, 10))

        self.status = widgets.toolbar_status(top, "Press Scan to discover mDNS devices")

        self._progress = widgets.scan_progressbar(parent, fill="x", padx=theme.EDGE, pady=(12, 14))

        # ── Filter ────────────────────────────────────────────────────────────
        search = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        search.pack(fill="x", padx=theme.EDGE, pady=(0, 10))
        ctk.CTkLabel(search, text="Filter", fg_color="transparent", text_color=theme.FG_DIM,
                     font=theme.font(13)).pack(side="left", padx=(0, 10))
        self._filter_var = tk.StringVar()
        self._filter_var.trace_add("write", self._apply_filter)
        widgets.entry(search, textvariable=self._filter_var).pack(side="left", fill="x", expand=True)

        # ── Results ───────────────────────────────────────────────────────────
        self._tree, tree_frame = widgets.results_tree(parent, [
            ("friendly", "Device",  300),
            ("type",     "Service", 220),
            ("ip",       "Address", 160),
        ], "Devices appear here after a scan")
        tree_frame.pack(fill="both", expand=True, padx=theme.EDGE)

        # ── Bottom bar ────────────────────────────────────────────────────────
        bottom = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        bottom.pack(side="bottom", before=tree_frame, fill="x", padx=theme.EDGE, pady=(12, 0))

        self._detail = ctk.CTkLabel(bottom, text="",
                                    fg_color="transparent", text_color=theme.FG_DIM,
                                    font=theme.font(12), anchor="w")

        self.export_btn = widgets.secondary_button(
            bottom, "Export CSV", self._export_csv,
            width=104, state="disabled")
        self.export_btn.pack(side="right", padx=(10, 0))

        self.copy_btn = widgets.secondary_button(
            bottom, "Copy", self._copy, state="disabled")
        self.copy_btn.pack(side="right", padx=(10, 0))
        # Packed last, so a long detail is cut short instead of pushing the buttons out.
        self._detail.pack(side="left", fill="x", expand=True)

        self._tree.bind("<<TreeviewSelect>>", self._on_select)

    # ── Scan ──────────────────────────────────────────────────────────────────

    def reset_scan(self):
        self._results = []
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._detail.configure(text="")
        self._progress.stop()
        self.scan_btn.configure(state="normal")
        self.copy_btn.configure(state="disabled")
        self.status.configure(text="Ready for a new scan", text_color=theme.FG_DIM)
        self.export_btn.configure(state="disabled")

    def start_scan(self):
        timeout = self._state.settings.mdns_timeout
        self._session_generation = self._state.session.generation
        self.scan_btn.configure(state="disabled")
        self.export_btn.configure(state="disabled")
        self.copy_btn.configure(state="disabled")
        self.status.configure(
            text=f"Listening for mDNS devices for {timeout} s",
            text_color=theme.ACCENT)
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._results = []
        self._detail.configure(text="")
        self._progress.start(10)
        run = Run(self)
        threading.Thread(target=self._run_scan,
                         args=(timeout, self._state.selected_iface, run), daemon=True).start()

    def _run_scan(self, timeout, iface, run=None):
        cancel = run.cancel if run else None
        if cancel and cancel.is_set():
            return
        warnings = []
        try:
            from network.mdns_scanner import scan_mdns
            observed = []
            scan_mdns(lambda devices: post(self, run, self._update_ui, devices, "".join(warnings),
                                           observed[0] if observed else iface),
                      adapter_callback=observed.append, cancel=cancel,
                      timeout=timeout, iface=iface, warning_callback=warnings.append,
                      error_callback=lambda e: post(self, run, self._scan_error, e))
        except Exception as exc:
            post(self, run, self._scan_error, str(exc))

    def _scan_error(self, message):
        self._progress.stop()
        self.status.configure(text="Discovery failed. See the details below.", text_color=theme.ERROR)
        self._detail.configure(text=message)
        self.scan_btn.configure(state="normal")

    def _update_ui(self, devices, warning="", adapter=""):
        self._progress.stop()
        if self._session_generation != self._state.session.generation:
            self.status.configure(text="Session cleared during the scan. Scan again.",
                                  text_color=theme.FG_DIM)
            self.scan_btn.configure(state="normal")
            return
        self._results = devices
        self._apply_filter()
        count = len(devices)
        self.status.configure(
            text=f"Found {count} mDNS device{'s' if count != 1 else ''}",
            text_color=theme.SUCCESS if count > 0 else theme.WARNING)
        if warning:
            self.status.configure(
                text=f"Found {count} mDNS device{'s' if count != 1 else ''}. Search incomplete.",
                text_color=theme.WARNING)
            self._detail.configure(text=warning)
        self.scan_btn.configure(state="normal")
        self.export_btn.configure(state="normal")
        self.copy_btn.configure(state="normal")
        if devices:
            self._state.session.add_mdns_scan(devices, adapter=adapter)

    # ── Filter / view ─────────────────────────────────────────────────────────

    def _matches(self):
        query = self._filter_var.get().casefold()
        for device in self._results:
            values = tuple(device.get(key, "") for key in ("friendly", "type", "ip"))
            if any(query in value.casefold() for value in values):
                hidden = self._view_mode == "simple" and not device.get("simple", False)
                yield device, values, hidden

    def _apply_filter(self, *_):
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._tree.say("Nothing here matches. Show all services, or change the filter." if self._results else
                       "Devices appear here after a scan")
        hidden = 0
        for d, values, omitted in self._matches():
            if omitted:
                hidden += 1
            else:
                self._tree.insert("", "end", values=values, tags=(d.get("raw", ""),))
        self.toggle_btn.configure(text="Show main services" if self._view_mode == "full" else
                                  f"Show {hidden} more" if hidden else "Show all services")

    def _toggle_view(self):
        self._view_mode = "full" if self._view_mode == "simple" else "simple"
        self._apply_filter()

    def _on_select(self, _event):
        sel = self._tree.selection()
        if sel:
            tags = self._tree.item(sel[0], "tags")
            if tags:
                self._detail.configure(text=f"Raw: {tags[0]}")

    # ── Copy / export ─────────────────────────────────────────────────────────

    def _copy(self):
        lines = ["\t".join(values) for _, values, hidden in self._matches() if not hidden]
        if lines:
            lines.insert(0, "Device Name\tService Type\tIP Address")
            widgets.copy_to_clipboard(self._root, "\n".join(lines))

    def _export_csv(self):
        if not self._results:
            return
        timestamp    = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"pint_mdns_{timestamp}.csv"
        filepath = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")],
            initialfile=default_name,
            title="Export mDNS results"
        )
        if not filepath:
            return
        try:
            from exporter import csv_text
            # Excel on Windows needs the byte-order mark to read accents and curly quotes.
            with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow(["Device Name", "Service Type", "IP Address", "Raw"])
                for d in self._results:
                    writer.writerow([csv_text(d.get(key, ""))
                                     for key in ("friendly", "type", "ip", "raw")])
        except (OSError, UnicodeError) as exc:
            self.status.configure(text=f"Export failed: {exc}", text_color=theme.ERROR)
            return
        self.status.configure(
            text=f"Exported to {os.path.basename(filepath)}",
            text_color=theme.SUCCESS)
