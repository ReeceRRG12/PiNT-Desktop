from tkinter import filedialog
import os
from datetime import datetime

import customtkinter as ctk
from gui import theme, widgets


def _local(stamp):
    """A Flow record's UTC time on this computer's clock, like the other rows. Anything else stays as it is."""
    try:
        return datetime.fromisoformat(stamp).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OverflowError, OSError):
        return stamp


class ExportTab:
    """
    Lists the session's results and exports them as an Excel workbook.
    Call refresh() whenever the session changes (wired up in pint.py).
    """

    def __init__(self, parent, root, app_state):
        self._root  = root
        self._state = app_state
        self._build(parent)

    def _build(self, parent):
        widgets.description(
            parent,
            "Save everything found in this session as an Excel workbook, including PiNT Flow results. It "
            "contains addresses and names. For a redacted Flow CSV, open PiNT Flow, then Results.")

        header = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        header.pack(fill="x", padx=theme.EDGE, pady=(0, 16))
        self._export_btn = widgets.primary_button(
            header, "Export XLSX", self._do_export, width=120, state="disabled")
        self._export_btn.pack(side="right")
        self._status = widgets.toolbar_status(header, "No results in this session yet")

        # ── Session tree ──────────────────────────────────────────────────────
        self._tree, tree_frame = widgets.results_tree(parent, [
            ("time",    "Time",    200),
            ("type",    "Tool",    130),
            ("summary", "Summary", 460),
        ], "Results from Port ID, IP & DHCP, mDNS and PiNT Flow are listed here")
        tree_frame.pack(fill="both", expand=True, padx=theme.EDGE)

        # ── Bottom bar ────────────────────────────────────────────────────────
        bottom = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        bottom.pack(side="bottom", before=tree_frame, fill="x", padx=theme.EDGE, pady=(12, 0))
        widgets.secondary_button(
            bottom, "Clear session", self._clear_session,
            width=112, text_color=theme.ERROR).pack(side="right", padx=(10, 0))
        # Packed last, so a long file name is cut short instead of pushing the button out.
        self._result_label = ctk.CTkLabel(bottom, text="", fg_color="transparent", text_color=theme.SUCCESS,
                                          font=theme.font(13), anchor="w")
        self._result_label.pack(side="left", fill="x", expand=True)

    # ── Refresh (called by session listener) ──────────────────────────────────

    def refresh(self):
        session = self._state.session
        for row in self._tree.get_children():
            self._tree.delete(row)

        for entry in session.port_scans:
            summary = f"{entry['switch']}, port {entry['port']} ({entry['protocol']})"
            if entry.get("adapter") not in (None, "", "Unknown"):
                summary += " · " + entry["adapter"]
            self._tree.insert("", "end",
                               values=(entry["timestamp"], "Port ID", summary))

        for entry in session.ip_snapshots:
            summary = (f"{entry['ip']} via {entry['dhcp_server']}"
                       if entry["dhcp_enabled"] is True else
                       f"{entry['ip']} (static)" if entry["dhcp_enabled"] is False else
                       f"{entry['ip']} (DHCP status unavailable)")
            if entry.get("adapter") not in (None, "", "Unknown"):
                summary += " · " + entry["adapter"]
            self._tree.insert("", "end",
                               values=(entry["timestamp"], "IP & DHCP", summary))

        for entry in session.mdns_scans:
            count   = len(entry["devices"])
            summary = f"{count} device{'s' if count != 1 else ''} discovered"
            if entry.get("adapter") not in (None, "", "Unknown"):
                summary += " · " + entry["adapter"]
            self._tree.insert("", "end",
                               values=(entry["timestamp"], "mDNS", summary))

        for run in session.flow_runs:
            origin = "SIMULATED" if run.native.get("source") == "simulated" else run.origin
            summary = f"{origin} · {run.status} · {run.target or run.id[:8]}"
            self._tree.insert("", "end", values=(_local(run.started), "PiNT Flow", summary))

        for record in session.av_runs:
            doc = record.document
            stamp = doc.get("measurement", {}).get("started_utc", "")
            summary = f"{record.origin} · {doc['outcome']} · {doc['direction'].replace('_to_', ' → ')}"
            self._tree.insert("", "end", values=(_local(stamp), "AV video path", summary))

        total = session.total_entries()
        if total == 0:
            self._status.configure(text="No results in this session yet", text_color=theme.FG_DIM)
            self._export_btn.configure(state="disabled")
        else:
            parts = []
            if session.port_scans:
                n = len(session.port_scans)
                parts.append(f"{n} switch port{'s' if n != 1 else ''}")
            if session.ip_snapshots:
                n = len(session.ip_snapshots)
                parts.append(f"{n} IP snapshot{'s' if n != 1 else ''}")
            if session.mdns_scans:
                n = len(session.mdns_scans)
                parts.append(f"{n} mDNS scan{'s' if n != 1 else ''}")
            if session.av_runs:
                n = len(session.av_runs)
                parts.append(f"{n} AV report{'s' if n != 1 else ''}")
            if session.flow_runs:
                n = len(session.flow_runs)
                parts.append(f"{n} Flow record{'s' if n != 1 else ''}")
            self._status.configure(
                text="In this session: " + ", ".join(parts), text_color=theme.ACCENT)
            self._export_btn.configure(state="normal")

    # ── Export / clear ────────────────────────────────────────────────────────

    def _do_export(self):
        session = self._state.session
        if not session.has_data():
            return
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel files", "*.xlsx")],
            initialfile=f"pint_session_{timestamp}.xlsx",
            title="Export session to Excel"
        )
        if not filepath:
            return
        try:
            from exporter import export_xlsx
            export_xlsx(session, filepath)
            self._result_label.configure(
                text=f"Saved {os.path.basename(filepath)}",
                text_color=theme.SUCCESS)
        except Exception as e:
            self._result_label.configure(
                text=f"Export failed: {e}", text_color=theme.ERROR)

    def _clear_session(self):
        import tkinter.messagebox as mb
        session = self._state.session
        if not session.has_data() and not self._state.flow_busy:
            return
        if mb.askyesno("Clear Session",
                        "Clear all session results and stop any active PiNT Flow test "
                        "or server? Its unfinished result will be discarded."):
            session.clear()
            self._result_label.configure(text="")
