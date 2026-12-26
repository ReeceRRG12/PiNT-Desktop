"""Local Tap observations. Opening or comparing a file never starts a worker."""

from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from gui import theme, widgets
from network import tap_snapshots as snapshots

_JSON = [("PiNT Tap snapshot", "*.json")]
_INTRO = ("Save a labelled observation here or open a Desktop snapshot as A. "
          "Then use a later observation or open another file as B.\n\n"
          "Current includes the listener, last port scan and last completed stream measurement. "
          "They can cover different times. Use New port before collecting fresh evidence.\n\n"
          "JSON includes addresses and clock identities. Export redacted writes a shareable text "
          "summary of the current measurements and latest dropout, without those identifiers.")


def evidence_text(area, text, *, reset=False):
    """Preserve scroll position during capture. Draw attention to changes, uncertainty and time."""
    if not reset and area.get("1.0", "end-1c") == text:
        return
    position = 0 if reset else area.yview()[0]
    area.configure(state="normal")
    area.delete("1.0", "end")
    area.insert("1.0", text)
    area.tag_config("title", foreground=theme.ACCENT)
    area.tag_config("change", foreground=theme.WARNING)
    for i, line in enumerate(text.splitlines()[:256], start=1):
        if line.startswith(("A   ", "B   ", "Dropout marked", "Next check", "Stream measurement",
                            "Listener", "Port scan", "Coverage and times")):
            tag = "title"
        elif any(word in line for word in (" changed", " changes   ·", " change   ·", " in A only",
                                           " in B only", "cannot be confirmed", "unavailable", "Cannot compare",
                                           "Synthetic AV test", "Media DSCP", "Missing RTP", "Untagged ports excluded",
                                           "local capture drops")):
            if line.startswith("0 changes"):
                continue
            tag = "change"
        else:
            continue
        area.tag_add(tag, f"{i}.0", f"{i}.end")
    area.configure(state="disabled")
    area.yview_moveto(position)


class Comparison:
    def __init__(self, parent, capture, share, clear):
        self.capture, self.share, self.clear = capture, share, clear
        self.parent = parent
        self.a = self.b = None
        self.paired = False
        tools = widgets.card(parent)
        tools.pack(fill="x", pady=(0, 10))
        first = ctk.CTkFrame(tools, fg_color="transparent")
        first.pack(fill="x", padx=12, pady=(10, 8))
        self.label = widgets.field(first, "Observation label", widgets.entry, width=128,
                                   placeholder_text="Soundcheck", expand=True)
        self.location = widgets.field(first, "Location or port", widgets.entry, width=135,
                                      placeholder_text="Stage left", expand=True)
        widgets.primary_button(first, "Save current", self.save, width=112).pack(side="left", anchor="s")
        widgets.secondary_button(first, "Export redacted", self.export, width=134).pack(
            side="left", anchor="s", padx=(8, 0))
        row = ctk.CTkFrame(tools, fg_color="transparent")
        row.pack(fill="x", padx=12, pady=(0, 10))
        for title, action, width in (("Open A", lambda: self.open("a"), 82),
                                     ("Open B", lambda: self.open("b"), 82),
                                     ("Use current as B", self.current, 134)):
            widgets.secondary_button(row, title, action, width=width).pack(side="left", padx=(0, 6))
        self.match = widgets.secondary_button(row, "Match untagged", self.toggle, width=140)
        self.match.pack(side="left")
        widgets.secondary_button(row, "New port", self.new_port, width=90).pack(side="right")
        self.output = widgets.TextArea(parent, height=70, border_spacing=12, state="disabled")
        self.output.pack(fill="both", expand=True)
        self.show()

    def show(self, note=""):
        both = self.a and self.b
        self.match.configure(text="Unmatch ports" if self.paired else "Match untagged",
                             state="normal" if both else "disabled")
        if both:
            result = snapshots.compare(self.a, self.b, self.paired)
        elif self.a or self.b:
            result = ("A   " if self.a else "B   ") + snapshots.describe(self.a or self.b)
            result += "\n\n" + ("Choose B to compare." if self.a else "Open A to compare.")
        else:
            result = _INTRO
        evidence_text(self.output, (note + "\n\n" if note else "") + result, reset=True)

    def toggle(self):
        self.paired = not self.paired
        self.show()

    def _capture(self):
        label, place = self.label.get().strip(), self.location.get().strip()
        if not all(s and len(s) <= 128 and s.isprintable() for s in (label, place)):
            raise ValueError("Enter a label and location of up to 128 printable characters each.")
        return self.capture(label, place)

    def current(self):
        try:
            self.b = self._capture()
        except ValueError as exc:
            self.show(str(exc))
            return
        self.paired = False
        self.show()

    def open(self, slot):
        path = filedialog.askopenfilename(parent=self.parent, title=f"Open Tap snapshot {slot.upper()}",
                                          filetypes=_JSON)
        if not path:
            return
        try:
            observation = snapshots.load(path)
        except (OSError, ValueError):
            self.show("Cannot read that Desktop Tap snapshot. Check its version, format and size (4 MiB maximum).")
            return
        if slot == "a":
            self.a = observation
        else:
            self.b = observation
        self.paired = False
        self.show()

    def save(self):
        try:
            value = self._capture()
            path = filedialog.asksaveasfilename(parent=self.parent, title="Save local Tap snapshot with identifiers",
                                                defaultextension=".json", filetypes=_JSON)
            if not path:
                return
            snapshots.save(path, value)
        except (OSError, ValueError) as exc:
            self.show(f"Could not save snapshot. {exc}")
            return
        if self.a:
            self.b = value
        else:
            self.a = value
        self.paired = False
        self.show("Saved locally with identifiers. Use Export redacted for sharing.")

    def export(self):
        try:
            text = self.share()
            path = filedialog.asksaveasfilename(parent=self.parent, title="Export redacted current observations",
                                                defaultextension=".txt", filetypes=[("Text", "*.txt")])
            if not path:
                return
            Path(path).write_text(text, encoding="utf-8")
        except (OSError, ValueError) as exc:
            self.show(f"Could not export. {exc}")
            return
        self.show("Exported redacted text for sharing. Use a local JSON snapshot to compare.")

    def new_port(self):
        if messagebox.askyesno("New port", "Clear current results and dropout marks? "
                              "Saved files and the observations selected for comparison will stay.",
                              parent=self.parent):
            try:
                self.clear()
            except ValueError as exc:
                self.show(str(exc))
                return

    def reset(self):
        self.label.delete(0, "end")
        self.location.delete(0, "end")
        self.paired = False
        self.show("Use a new label and location for the next observation.")
