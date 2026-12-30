"""Standalone passive ARP view. No packet data goes through SessionManager."""

from datetime import datetime
import logging
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from tkinter import filedialog

import customtkinter as ctk

from gui import theme, widgets
from network.arp_events import CLAIM_SECONDS, redacted_csv
from network.arp_listener import ArpListener


_VIEWS = {
    "Packets": (
        ("at", "Local time", 114), ("kind", "Operation", 180),
        ("ip", "Sender IP", 136), ("target", "Target IP", 136),
        ("mac", "Sender MAC", 162), ("to", "Target MAC", 162), ("tags", "VLAN", 100)),
    "Senders": (
        ("mac", "Sender MAC", 174), ("requests", "Requests", 102), ("replies", "Replies", 92),
        ("total", "Total", 84), ("rate", "Mean packets/s", 140)),
    "Possible duplicates": (
        ("ip", "Claimed IP", 138), ("tags", "VLAN", 100), ("first", "First MAC", 162),
        ("at", "Earlier time", 114), ("second", "Second MAC", 162), ("then", "Later time", 124)),
}
_EMPTY = ("ARP requests and replies will appear here", "No senders observed",
          "No competing claims observed")
_HINT = ("Only visible ARP packets are shown. Unseen VLAN tags may have been stripped.",
         "Rates are averages since Start. Extra senders share one row when the list is full.",
         f"Two MACs claiming one IP within {CLAIM_SECONDS} s can mean a duplicate, proxy ARP or failover.")


def _clock(stamp):
    return datetime.fromtimestamp(stamp).strftime("%H:%M:%S.%f")[:-3]


def _tags(values):
    return " / ".join(map(str, values)) or "Unseen"


def _rows(report, view):
    """Stable row IDs let a selection survive new arrivals and rate changes."""
    if not report:
        return

    def clock(at):
        return _clock(report.wall_start + (at - report.started))

    if view == "Packets":
        total = report.requests + report.replies
        for number, (at, p, estimated) in enumerate(report.events):
            label = p.operation if not p.kind else f"{p.operation} · {p.kind}"
            stamp = ("~" if estimated else "") + clock(at)
            yield str(total - number), (stamp, label, p.sender_ip, p.target_ip, p.sender_mac,
                                        p.target_mac or "Unknown", _tags(p.tags))
    elif view == "Senders":
        for i, (mac, requests, replies) in enumerate(report.senders):
            total = requests + replies
            yield str(i), (mac or "Other senders", requests, replies, total, f"{report.rate(total):.2f}")
    else:
        for c in report.conflicts:
            yield f"{c.tags}/{c.address}", (c.address, _tags(c.tags), c.first_mac, clock(c.first_at),
                                             c.second_mac, clock(c.second_at))


def save_preview(path, text):
    """Publish only a complete, closed preview on the same filesystem."""
    pending = None
    try:
        with NamedTemporaryFile(dir=Path(path).parent, delete=False) as output:
            pending = output.name
            output.write(text.encode("utf-8"))
            output.flush()
            os.fsync(output.fileno())
        os.replace(pending, path)
        pending = None
    finally:
        if pending:
            Path(pending).unlink(missing_ok=True)


class ListenerTab:
    def __init__(self, parent, root, app_state, indicator):
        self._root, self._state, self._indicator = root, app_state, indicator
        self._worker = self._timer = self._report = self._preview = None
        self._discard = False
        self._message = ""
        self._view = "Packets"
        self._shown = {view: {} for view in _VIEWS}
        self._parent, self._built = parent, False

    def on_show(self):
        if not self._built:
            self._build(self._parent)
            self._built = True
        self._render()

    @property
    def busy(self):
        return self._worker is not None

    def _build(self, parent):
        intro = widgets.description(parent, "Listen for ARP on one adapter. Listener sends no packets "
                                            "and stays active on other pages.")
        top = ctk.CTkFrame(parent, fg_color="transparent")
        top.pack(fill="x", padx=theme.EDGE)
        self._start_btn = widgets.primary_button(top, "Start listening", self._start, width=124)
        self._stop_btn = widgets.secondary_button(top, "Stop", self._stop, width=76)
        self._start_btn.pack(side="right")
        self._stop_btn.pack(side="right", padx=(0, 8))
        self._status = widgets.toolbar_status(top, "")

        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.pack(fill="x", padx=theme.EDGE, pady=(12, 14))

        # Keep the table and Stop reachable on short displays.
        def fit(event):
            compact = event.height < theme.px(440)
            if compact and intro.winfo_manager():
                intro.pack_forget()
                stats.pack_configure(pady=(5, 6))
            elif not compact and not intro.winfo_manager():
                intro.pack(before=top, fill="x", padx=theme.px(theme.EDGE), pady=(theme.px(2), theme.px(16)))
                stats.pack_configure(pady=(12, 14))

        parent.bind("<Configure>", fit, add="+")
        self._numbers = []
        for i, label in enumerate(("ARP packets", "Requests", "Replies")):
            stats.grid_columnconfigure(i, weight=1, uniform="totals")
            card = widgets.card(stats)
            card.grid(row=0, column=i, padx=(0 if not i else 8, 0), sticky="nsew")
            ctk.CTkLabel(card, text=label, text_color=theme.FG_DIM, font=theme.font(12),
                         anchor="w", height=18).pack(fill="x", padx=14, pady=(9, 0))
            number = ctk.CTkLabel(card, text="", text_color=theme.ACCENT if i == 0 else theme.FG,
                                  font=theme.font(19, "bold"), anchor="w", height=24)
            number.pack(fill="x", padx=14)
            rate = ctk.CTkLabel(card, text="", text_color=theme.FG_MUTED, font=theme.font(12),
                                anchor="w", height=18)
            rate.pack(fill="x", padx=14, pady=(0, 9))
            self._numbers.append((number, rate))

        nav = ctk.CTkFrame(parent, fg_color="transparent")
        nav.pack(fill="x", padx=theme.EDGE)
        self._buttons, self._tables = {}, {}
        for i, (view, columns) in enumerate(_VIEWS.items()):
            btn = widgets.secondary_button(nav, view, lambda name=view: self._select(name),
                                           width=186 if i == 2 else 94, height=32)
            btn.pack(side="left", padx=(0, 6))
            self._buttons[view] = btn
            tree, frame = widgets.results_tree(parent, columns, _EMPTY[i])
            self._tables[view] = tree, frame
        self._hint = ctk.CTkLabel(parent, anchor="w", justify="left", font=theme.font(12),
                                  text_color=theme.FG_DIM, height=20, text="")
        self._hint.pack(fill="x", padx=theme.EDGE, pady=(6, 8))
        widgets.wrap_to(self._hint, parent, 2 * theme.EDGE)
        bottom = ctk.CTkFrame(parent, fg_color="transparent")
        bottom.pack(side="bottom", fill="x", padx=theme.EDGE, pady=(10, 0))
        self._export_btn = widgets.secondary_button(bottom, "Preview redacted CSV", self._export, width=158)
        self._export_btn.pack(side="right")
        self._clear_btn = widgets.secondary_button(bottom, "Clear", self._clear)
        self._clear_btn.pack(side="right", padx=(0, 8))
        self._quality = ctk.CTkLabel(bottom, text="", text_color=theme.FG_DIM, font=theme.font(12),
                                     height=20, justify="left", anchor="w")
        self._quality.pack(side="left", fill="x", expand=True)
        widgets.wrap_to(self._quality, bottom, 262)
        self._select("Packets")

    def _select(self, view):
        self._tables[self._view][1].pack_forget()
        self._view = view
        self._tables[view][1].pack(fill="both", expand=True, padx=theme.EDGE)
        self._hint.configure(text=_HINT[list(_VIEWS).index(view)])
        for name, button in self._buttons.items():
            button.configure(fg_color=theme.NAV_ACTIVE if name == view else theme.RAISED)
        self._update_table()

    def _update_table(self):
        tree = self._tables[self._view][0]
        rows = dict(_rows(self._report, self._view))
        previous = self._shown[self._view]
        removed = previous.keys() - rows.keys()
        if removed:
            tree.delete(*removed)
        for key, values in reversed(rows.items()):
            if key not in previous:
                tree.insert("", 0, iid=key, values=values)
            elif previous[key] != values:
                tree.item(key, values=values)
        if rows != previous:
            widgets.reapply_sort(tree)
        self._shown[self._view] = rows

    def _start(self):
        iface = self._state.selected_iface
        if self.busy or not iface:
            return
        self._clear()
        identity = getattr(self._state, "capture_identity", None)
        worker = self._worker = ArpListener(iface, identity) if identity else ArpListener(iface)
        try:
            worker.start()
        except RuntimeError as exc:
            self._worker = None
            self._message = str(exc)
            self._render()
            return
        self._tick(worker)

    def _stop(self):
        if self._worker:
            self._worker.stop()
            self._tick(self._worker)

    def _clear(self):
        self._dismiss()
        self._report, self._message = None, ""
        for tree, _ in self._tables.values():
            if tree.get_children():
                tree.delete(*tree.get_children())
        self._shown = {view: {} for view in _VIEWS}
        if self._worker:
            self._discard = True
            self._stop()
        else:
            self._render()

    def on_interface_changed(self):
        if self._built:
            self._clear()

    def _tick(self, worker):
        if worker is not self._worker:
            return
        if self._timer is not None:
            self._root.after_cancel(self._timer)
            self._timer = None
        finished = not worker.running and not worker.closing
        if not self._discard:
            self._report = worker.report()
        if finished:
            if not self._discard:
                self._message = worker.message
            self._worker = None
            self._discard = False
        else:
            self._timer = self._root.after(500, self._tick, worker)
            if not self._parent.winfo_ismapped():
                self._indicator(True)
                return
        self._render()

    def _render(self):
        r, worker = self._report, self._worker
        iface = self._state.selected_iface
        running = bool(worker and worker.running)
        self._indicator(self.busy)
        self._start_btn.configure(state="normal" if iface and not self.busy else "disabled")
        self._stop_btn.configure(state="normal" if running else "disabled")
        self._clear_btn.configure(state="normal" if not self.busy and (r or self._message) else "disabled")
        self._export_btn.configure(state="normal" if not self.busy and r and r.events else "disabled")
        if self._message:
            status = self._message
        elif worker and not running:
            status = "Stopping capture…"
        elif worker:
            status = "Listening" if r else "Opening selected adapter…"
        elif r:
            status = "Stopped"
        elif iface:
            status = "Ready. Listening continues on other pages."
        else:
            status = "Press Change and select one Ethernet adapter."
        if r:
            minutes, seconds = divmod(int(r.elapsed), 60)
            status += f"  ·  {r.interface}  ·  Started {_clock(r.wall_start)[:8]}  ·  {minutes:02d}:{seconds:02d}"
        colour = theme.WARNING if self._message else theme.SUCCESS if running and r else theme.FG_DIM
        self._status.configure(text=status, text_color=colour)
        counts = (r.requests + r.replies, r.requests, r.replies) if r else (0, 0, 0)
        for (label, rate), count in zip(self._numbers, counts):
            label.configure(text=f"{count:,}")
            rate.configure(text=f"{r.rate(count):.2f} packets/s mean" if r else "Mean packets/s")
        conflicts = len(r.conflicts) if r else 0
        self._buttons["Possible duplicates"].configure(
            text=f"Possible duplicates ({conflicts})", text_color=theme.WARNING if conflicts else theme.FG)
        quality = []
        if r:
            quality.append(f"Capture drops {r.drops if r.drops is not None else 'unknown'}")
            if any(e.estimated for e in r.events):
                quality.append("~ receipt time, excluded from claims")
            if r.malformed:
                quality.append(f"{r.malformed:,} ignored")
            if r.replaced:
                quality.append(f"{r.replaced:,} rows replaced")
            if r.evictions:
                quality.append(f"{r.evictions:,} claims or warnings removed")
        self._quality.configure(text="  ·  ".join(quality) if quality else "Separate from session exports.")
        self._update_table()

    def _dismiss(self):
        if self._preview:
            self._preview.destroy()
            self._preview = None

    def _export(self):
        if self.busy or not self._report or not self._report.events or self._preview:
            return
        text = redacted_csv(self._report)
        win = self._preview = ctk.CTkToplevel(self._root)
        win.title("Preview redacted CSV")
        win.transient(self._root)
        win.configure(fg_color=theme.BG)
        widgets.open_over(win, self._root, 640, 430)
        win.protocol("WM_DELETE_WINDOW", self._dismiss)
        win.bind("<Escape>", lambda _: self._dismiss())
        widgets.heading(win, "Review before saving", padx=18, pady=(14, 4))
        widgets.description(win, "Addresses, VLANs and the adapter use aliases. Times are relative to Start. "
                                 "The file contains only the text below.")
        box = widgets.TextArea(win, font=theme.font(12, mono=True))
        footer = ctk.CTkFrame(win, fg_color="transparent")
        footer.pack(side="bottom", padx=18, pady=14, fill="x")
        widgets.primary_button(footer, "Save CSV", lambda: self._save(win, text)).pack(side="right")
        widgets.secondary_button(footer, "Cancel", self._dismiss).pack(side="right", padx=8)
        box.pack(fill="both", expand=True, padx=18)
        box.insert("1.0", text.replace("\r\n", "\n"))
        box.configure(state="disabled")
        win.grab_set()

    def _save(self, win, text):
        if self._preview is not win:
            return
        path = filedialog.asksaveasfilename(parent=win, title="Save redacted ARP observations",
                                           initialfile="PiNT-listener-redacted.csv",
                                           filetypes=[("CSV", "*.csv")], defaultextension=".csv")
        if path and self._preview is win:
            try:
                save_preview(path, text)
            except OSError as exc:
                widgets.toast(win, f"Could not save CSV. {exc}")
                return
            self._dismiss()
            widgets.toast(self._root, "Redacted CSV saved")

    def stop_workers(self):
        if self._worker:
            self._worker.stop()
            self._worker.wait(1)
            if self._worker.closing:
                logging.warning("Listener is still closing. Cleanup will retry on exit.")
            else:
                self._worker = None
        self._report = None
        self._shown = {view: {} for view in _VIEWS}

    def shutdown(self):
        if self._timer is not None:
            self._root.after_cancel(self._timer)
            self._timer = None
        self._dismiss()
        self.stop_workers()
