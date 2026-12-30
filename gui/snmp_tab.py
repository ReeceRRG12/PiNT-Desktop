import tkinter as tk
import threading

import customtkinter as ctk
from gui.scan_run import Run, post
from gui import theme, widgets
from network.snmp_query import COMMON_OIDS


class SnmpTab:
    """SNMP query tab — GET or WALK against a v1/v2c device."""

    def __init__(self, parent, root, app_state):
        self._root    = root
        self._state   = app_state
        self._results = []
        self._build(parent)

    def _build(self, parent):
        widgets.description(parent, "Reads values from switches, routers and access points over SNMP v1 or v2c. "
                                    "GET reads one value. WALK reads everything below an OID, such as a table.")

        # ── Where to ask, and what for ────────────────────────────────────────
        row1 = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        row1.pack(fill="x", padx=theme.EDGE, pady=(0, 10))
        self._host_var = tk.StringVar()
        widgets.field(row1, "Host name or IP address", widgets.entry, textvariable=self._host_var, width=230)
        self._community_var = tk.StringVar(value="public")
        widgets.field(row1, "Community", widgets.entry, textvariable=self._community_var, width=150)
        self._port_var = tk.StringVar(value="161")
        widgets.field(row1, "Port", widgets.entry, textvariable=self._port_var, width=80)
        self._version_var = tk.StringVar(value="v2c")
        widgets.field(row1, "Version", widgets.option_menu, values=["v2c", "v1"],
                      variable=self._version_var, width=90)

        row2 = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        row2.pack(fill="x", padx=theme.EDGE, pady=(0, 14))
        self._oid_preset_var = tk.StringVar(value="System Description")
        widgets.field(row2, "Preset", widgets.option_menu, values=list(COMMON_OIDS),
                      variable=self._oid_preset_var, command=self._on_oid_preset, width=230)
        self._oid_var = tk.StringVar(value=COMMON_OIDS["System Description"])
        widgets.field(row2, "OID", widgets.entry, textvariable=self._oid_var, width=242)
        self._op_var = tk.StringVar(value="GET")
        widgets.field(row2, "Operation", widgets.option_menu, values=["GET", "WALK"],
                      variable=self._op_var, width=90)

        # ── Toolbar ───────────────────────────────────────────────────────────
        top = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        top.pack(fill="x", padx=theme.EDGE)

        self._query_btn = widgets.primary_button(top, "Query", self._start_query)
        self._query_btn.pack(side="right")
        self._cancel_btn = widgets.secondary_button(top, "Cancel", self._cancel, state="disabled")
        self._cancel_btn.pack(side="right", padx=(0, 8))

        self._status = widgets.toolbar_status(top, "Enter a host and press Query")

        self._progress = widgets.scan_progressbar(parent, fill="x", padx=theme.EDGE, pady=(12, 14))

        # ── Results ───────────────────────────────────────────────────────────
        self._tree, tree_frame = widgets.results_tree(parent, [
            ("oid",   "OID",   300),
            ("value", "Value", 420),
        ], "Values appear here after a query")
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

        self._tree.bind("<<TreeviewSelect>>", self._on_select)

    # ── OID preset ────────────────────────────────────────────────────────────

    def _on_oid_preset(self, label):
        oid = COMMON_OIDS[label]
        self._oid_var.set(oid)
        # The OID of a single value ends in .0. The others are tables, which GET cannot read.
        self._op_var.set("GET" if oid.endswith(".0") else "WALK")

    # ── Query ─────────────────────────────────────────────────────────────────

    def reset_scan(self):
        self._results = []
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._detail.configure(text="")
        self._progress.stop()
        self._query_btn.configure(state="normal")
        self._copy_btn.configure(state="disabled")
        self._status.configure(text="Ready for a new scan", text_color=theme.FG_DIM)
        self._cancel_btn.configure(state="disabled")

    def _cancel(self):
        from gui.scan_run import invalidate
        invalidate(self)
        self.reset_scan()
        self._status.configure(text="Cancelled. Pending results discarded.", text_color=theme.FG_DIM)

    def _start_query(self):
        host      = self._host_var.get().strip()
        community = self._community_var.get().strip()
        oid       = self._oid_var.get().strip()

        if not host:
            self._status.configure(text="Enter a host", text_color=theme.ERROR)
            return
        if not oid:
            self._status.configure(text="Enter an OID", text_color=theme.ERROR)
            return

        try:
            port = int(self._port_var.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            self._status.configure(text="Enter a port from 1 to 65535", text_color=theme.ERROR)
            return

        version = 1 if self._version_var.get() == "v2c" else 0
        op      = self._op_var.get()

        self._query_btn.configure(state="disabled")
        self._copy_btn.configure(state="disabled")
        self._status.configure(
            text=f"{op} {oid} on {host}", text_color=theme.ACCENT)
        for row in self._tree.get_children():
            self._tree.delete(row)
        self._results = []
        self._detail.configure(text="")
        self._progress.start(10)

        self._cancel_btn.configure(state="normal")
        run = Run(self)
        threading.Thread(
            target=self._run_query,
            args=(host, community, oid, port, version, op, self._state.selected_iface, run),
            daemon=True).start()

    def _run_query(self, host, community, oid, port, version, op, iface=None, run=None):
        cancel = run.cancel if run else None
        if cancel and cancel.is_set():
            return
        from network.snmp_query import snmp_get, snmp_walk

        if op == "GET":
            value, err = snmp_get(host, community, oid, port=port, version=version, iface=iface, cancel=cancel)
            if err:
                post(self, run, self._finish_error, err)
            else:
                post(self, run, self._update_ui, [(oid, value)])
        else:
            rows = []
            errors = []

            def _row(o, v, e):
                if e:
                    errors.append(e)
                elif o is not None:
                    rows.append((o, v))

            snmp_walk(host, community, oid, port=port, version=version,
                      row_callback=_row, iface=iface, cancel=cancel)

            if errors and not rows:
                post(self, run, self._finish_error, errors[0])
            else:
                post(self, run, self._update_ui, rows, errors[0] if errors else None)

    def _update_ui(self, rows, error=None):
        self._progress.stop()
        self._results = rows
        for oid, value in rows:
            self._tree.insert("", "end", values=(oid, value))
        count = len(rows)
        self._status.configure(
            text=(f"WALK incomplete: {count} partial results" if error else
                  f"{count} result{'s' if count != 1 else ''}"),
            text_color=theme.WARNING if error else theme.SUCCESS if count > 0 else theme.FG_DIM)
        if error:
            self._detail.configure(text=error)
        self._cancel_btn.configure(state="disabled")
        self._query_btn.configure(state="normal")
        if rows:
            self._copy_btn.configure(state="normal")

    def _finish_error(self, msg):
        self._progress.stop()
        self._status.configure(text=f"Error: {msg}", text_color=theme.ERROR)
        self._cancel_btn.configure(state="disabled")
        self._query_btn.configure(state="normal")

    # ── Events ────────────────────────────────────────────────────────────────

    def _on_select(self, _event):
        sel = self._tree.selection()
        if sel:
            vals = self._tree.item(sel[0], "values")
            if vals:
                self._detail.configure(text=vals[1])

    def _copy(self):
        if not self._results:
            return
        lines = ["OID\tValue"]
        for oid, value in self._results:
            lines.append(f"{oid}\t{value}")
        widgets.copy_to_clipboard(self._root, "\n".join(lines))
