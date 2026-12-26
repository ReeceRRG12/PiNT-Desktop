"""AV controls live inside Flow. Only an immutable review can be approved once."""

from dataclasses import dataclass, field
import math
from pathlib import Path
import tkinter as tk
from tkinter import filedialog

import customtkinter as ctk

from gui import theme as t, widgets
from gui.flow_tab import _button, _field, _label, _port, _replace, _row
from network import av, flow_av_report as report, flow_engine, flow_path, flow_source
from network.av import live, safety
from network.av.plan import COST
from network.flow_exchange import MAX_RUNS


_SIM, _LIVE = "Simulation", "Live · paired peer"
_QUICK, _SEARCH = "Quick profile check", "Stepped search"
_FORWARD, _REVERSE = "Encoder → decoder", "Decoder → encoder"
_PROFILES = {v: k for k, v in av.PROFILES.items()}
_CASES = {v: k for k, v in av.SCENARIOS.items()}


@dataclass(frozen=True)
class Review:
    settings: av.Settings
    reserve: int
    scenario: str | None
    snapshot: flow_path.Snapshot | None = None
    link: live.Link | None = None
    invitation: str = field(default="", repr=False)

    def describe(self):
        s = self.settings
        if self.link:
            text = (f"{self.snapshot.name} · {self.link.local_ip} on this laptop\n"
                    + live.preview_live(s, self.link, peer=False))
        else:
            text = f"{av.SCENARIOS[self.scenario]} · No network traffic\n{av.preview(s)}"
        if self.reserve != 15:
            text += (f"\nDesktop working budget uses {self.reserve}% reserve. "
                     "The peer plan and shared JSON keep 15%.")
        if s.reverse:
            text += "\nReverse evidence only. No forward recommendation."
        elif s.rates()[-1] < math.ceil(s.target * COST / (100 - self.reserve)):
            text += ("\nEven perfect delivery at this load cannot prove the target with this reserve. "
                     "Check the ceiling or use a stepped search.")
        return text


def _number(control, name):
    text = control.get().strip()
    if not (text.isascii() and text.isdecimal() and len(text) <= 3):
        raise ValueError(f"Enter a whole number for {name}.")
    return int(text)


def _frame(parent):
    return ctk.CTkFrame(parent, fg_color="transparent")


def _note(parent, text="", colour=t.FG_MUTED, size=13, bold=False):
    label = _label(parent, text, size, colour, bold)
    widgets.wrap_to(label, parent, 4)
    return label


class AVPanel:
    def __init__(self, tab, page):
        self.tab, self.page = tab, page
        self.plan = self.snapshot = None
        self.setup, self.review, self.running, self.result = (_frame(page) for _ in range(4))
        self._build_setup()
        self._build_review()
        self._build_result()
        self._case(av.SCENARIOS["edge"])
        self.edit()

    def _display(self, panel):
        self.panel = panel
        for frame in (self.setup, self.review, self.running, self.result):
            if frame is not panel:
                frame.pack_forget()
        panel.pack(fill="x")
        self.page._parent_canvas.yview_moveto(0)
        self.tab._controls()

    def _build_setup(self):
        box = self.setup
        row = _row(box)
        _label(row, "AV video path", 19, t.FG, True).pack_configure(side="left")
        _button(row, "Import JSON…", self.tab._import, side="right", width=114)
        self.history_btn = _button(row, "AV reports", self.show_latest, side="right", width=96)
        _note(box, "Check a proposed DM-NVX-363 pair or a custom UDP bitrate. "
              "Unicast load cannot verify picture quality, codec operation or multicast delivery.")
        row = _row(box, 7)
        self.kind = _field(row, "Test environment", options=[_SIM, _LIVE], width=168)
        self.kind.configure(command=self._environment)
        self.case = _field(row, "Offline example · loads settings", options=list(_CASES),
                           width=225, expand=True)
        self.case.configure(command=self._case)
        self.network = _frame(box)
        _note(self.network, "Select the adapter in the Desktop header. Use a Flow AV v1 peer at the "
              "opposite end with matching settings. An ordinary iPerf3 server cannot supervise this test.",
              t.WARNING)
        self.adapter = _note(self.network)
        row = _row(self.network)
        self.source = _field(row, "Source IPv4", options=["Unavailable"], width=140, expand=True)
        self.peer = _field(row, "Peer IPv4", width=138, expand=True, hint="192.0.2.2")
        _button(row, "Refresh", self.refresh, width=86).pack_configure(anchor="s")
        row = _row(self.network)
        self.data_port = _field(row, "iPerf3 port", "5201", 88)
        self.control_port = _field(row, "Control port", "5212", 96)
        self.invite = _field(row, "Private AV invitation · single use", expand=True, width=145)
        self.invite.configure(show="•")
        self.engine = _note(self.network)
        self.tab._engine_settings(self.network)
        self.method = _row(box)
        self.mode = _field(self.method, "Test", options=[_QUICK, _SEARCH], width=175, expand=True)
        self.position = _field(self.method, "This laptop", options=["Encoder", "Decoder"],
                               width=118, expand=True)
        self.direction = _field(self.method, "Video direction", options=[_FORWARD, _REVERSE],
                                width=174, expand=True)
        row = _row(box)
        self.profile = _field(row, "DM-NVX-363 setting or custom rate", options=list(_PROFILES),
                              width=280, expand=True)
        self.bitrate = _field(row, "Bitrate (Mbps)", "400", width=112)
        self.profile.configure(command=self._profile)
        row = _row(box)
        self.reserve = _field(row, "Headroom (0 to 90%)", "15", width=153, expand=True)
        self.ceiling = _field(row, "UDP ceiling (1 to 940 Mbps)", "940", width=193, expand=True)
        _note(box, "Quick checks use the Flow v1 probe for 15% reserve. Search steps up by 100 Mbps "
              "to the ceiling. Both confirm for 30 s. Desktop applies your headroom plus 5% for AV overhead.",
              t.FG_DIM, 12)
        _note(box, "Fixed mode supports 200 to 950 Mbps. Below 350 Mbps, 4K60 may go black. "
              "Custom rates are 1 to 950 Mbps and give no device recommendation.", t.FG_DIM, 12)

    def _build_review(self):
        _note(self.review, "Review load and direction", t.FG, 19, True)
        self.preview = _note(self.review, colour=t.FG)
        self.warning = _note(self.review, colour=t.WARNING)
        row = _row(self.review, 10)
        self.approve = ctk.CTkCheckBox(
            row, text="", width=26, checkbox_width=22, checkbox_height=22,
            command=self.tab._controls, fg_color=t.ACCENT, checkmark_color=t.BG, hover_color=t.ACCENT_HOVER)
        self.approve.pack(side="left", padx=(0, 6))
        self.approval_label = _label(row, "", 13, t.FG, True)
        widgets.wrap_to(self.approval_label, row, 40)
        self.approval_label.bind("<Button-1>", lambda _: self.approve.toggle())
        tk.Frame.configure(self.approve, takefocus=True)
        tk.Frame.bind(self.approve, "<space>", lambda _: self.approve.toggle())
        _button(_row(self.review), "Edit setup", self.edit, width=110)
        self.active_title = _note(self.running, colour=t.ACCENT, size=19, bold=True)
        self.progress = _note(self.running, colour=t.FG, size=16)
        self.active_plan = _note(self.running)

    def _build_result(self):
        box = self.result
        row = _row(box)
        self.history = _field(row, "AV reports · newest first", options=["No reports"], expand=True)
        self.history.configure(command=self.select)
        _button(row, "Import JSON…", self.tab._import, width=112).pack_configure(anchor="s")
        self.origin = _note(box, colour=t.WARNING, size=13, bold=True)
        self.verdict = _note(box, colour=t.FG, size=18, bold=True)
        cards = _row(box, 7)
        self.values = []
        for i, title in enumerate(("Confirmed · 30 s", "Working bitrate", "Target headroom")):
            cards.grid_columnconfigure(i, weight=1, uniform="reading")
            card = widgets.card(cards)
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if not i else 5, 0))
            inner = _frame(card)
            inner.pack(fill="x", padx=12, pady=9)
            _note(inner, title, t.FG_DIM, 12)
            self.values.append(_note(inner, colour=t.ACCENT, size=19, bold=True))
        self.findings = _note(box)
        row = _row(box, 9)
        _button(row, "Copy for IT", self.copy, width=104)
        _button(row, "Save AV JSON…", self.save, width=125)
        _button(row, "Save text…", lambda: self.save(text=True), width=100)
        self.detail_toggle = _button(row, "Details", self.toggle, side="right", width=94)
        self.detail = _note(box)
        self.detail.pack_forget()
        _note(box, "Shared JSON keeps Flow’s 15% reserve. Text and XLSX include the Desktop budget. "
              "Live reports contain addresses. Export before clearing or quitting.", t.FG_DIM, 12)

    @property
    def is_live(self):
        return self.kind.get() == _LIVE

    def _case(self, label):
        settings = av.example_settings(_CASES[label])
        self.case.set(label)
        self.mode.set(_QUICK if settings.mode == "quick" else _SEARCH)
        self.position.set(settings.local.title())
        self.direction.set(_REVERSE if settings.reverse else _FORWARD)
        self.profile.set(av.PROFILES[settings.profile])
        _replace(self.ceiling, settings.ceiling_mbps)
        _replace(self.reserve, 15)
        self._profile()

    def _profile(self, *_):
        editable = _PROFILES[self.profile.get()] in ("custom", "fixed")
        self.bitrate.master.pack_forget()
        if editable:
            self.bitrate.master.pack(side="left", fill="x", padx=(0, 12))

    def _environment(self, *_):
        self.invite.delete(0, "end")
        self.case.master.pack_forget()
        self.network.pack_forget()
        if self.is_live:
            self.network.pack(fill="x", before=self.method)
            self.refresh()
            if not self.held() and not self.tab._stock_checked:
                self.tab._stock_checked = True
                if candidate := flow_engine.discover():
                    self.tab._probe(candidate)
        else:
            self.case.master.pack(side="left", fill="x", expand=True, padx=(0, 12))
            self.tab._say("Simulation only. No traffic will be sent.")
        self.tab._controls()

    @staticmethod
    def held():
        return flow_engine.offline() or bool(safety.OFFLINE_NOTICE)

    def refresh(self):
        if not self.is_live:
            return
        self.snapshot = (flow_path.Snapshot() if self.held() else
                         flow_path.snapshot(self.tab.state.selected_iface, native=True))
        sources = flow_source.sources(self.snapshot)
        options = list(sources) or ["Unavailable"]
        self.source.configure(values=options)
        self.source.set(options[0] if len(sources) <= 1 else "Select address")
        self.adapter.configure(text=flow_engine.OFFLINE_NOTICE if self.held() else
                               f"Selected adapter · {self.snapshot.name or 'Choose an active adapter'}")

    def edit(self):
        self.plan = None
        self.approve.deselect()
        self.invite.delete(0, "end")
        self.history_btn.configure(state="normal" if self.tab.session.av_runs else "disabled")
        self.refresh()
        self._display(self.setup)
        self.tab._say("Review the maximum load before starting." if self.is_live else
                      "Simulation only. No traffic will be sent.")

    def reset(self, *, clear=False):
        self.plan = None
        self.approve.deselect()
        self.invite.delete(0, "end")
        if clear:
            self.records = {}
            self.selected = None
            self.history.configure(values=["No reports"])
            self.history.set("No reports")
            for label in (*self.values, self.findings, self.verdict, self.detail, self.origin):
                label.configure(text="")
        if self.panel is self.running:
            return  # Stop remains available until the worker and any helper have exited.
        if self.panel is not self.result or clear:
            self.edit()

    def action(self):
        if self.panel is self.result:
            return "New check", True
        if self.panel is self.review:
            return ("Start AV test" if self.is_live else "Run example"), self.approve.get()
        return "Review load", not self.is_live or not self.held()

    def controls(self, idle):
        if self.panel is self.setup:
            self.kind.configure(state="normal" if idle else "disabled")
            self.engine.configure(text=self.tab._stock_label)
            self.history_btn.configure(state="normal" if idle and self.tab.session.av_runs else "disabled")

    def read(self):
        profile = _PROFILES[self.profile.get()]
        bitrate = _number(self.bitrate, "bitrate") if profile in ("custom", "fixed") else None
        settings = av.Settings(profile=profile, bitrate_mbps=bitrate,
                               local=self.position.get().lower(), reverse=self.direction.get() == _REVERSE,
                               mode="quick" if self.mode.get() == _QUICK else "search",
                               ceiling_mbps=_number(self.ceiling, "UDP ceiling"))
        settings.rates()
        reserve = _number(self.reserve, "headroom")
        if reserve > 90:
            raise ValueError("Headroom must be between 0 and 90%.")
        if not self.is_live:
            return Review(settings, reserve, _CASES[self.case.get()])
        if self.held():
            raise ValueError(flow_engine.OFFLINE_NOTICE)
        if not self.tab._binary:
            raise ValueError("Choose a compatible iPerf3 first.")
        if self.source.get() not in flow_source.sources(self.snapshot):
            raise ValueError("Choose a source on the selected adapter.")
        link = live.Link(self.source.get(), self.peer.get().strip(), _port(self.data_port),
                         _port(self.control_port))
        link.validate()
        invitation = self.invite.get().strip()
        if not live.valid_invitation(invitation):
            raise ValueError("Paste the complete private invitation from the AV peer.")
        return Review(settings, reserve, None, self.snapshot, link, invitation)

    def begin(self):
        if self.panel is self.result:
            self.edit()
            return
        if self.tab._tap_conflict():
            return
        if len(self.tab.session.av_runs) >= MAX_RUNS:
            self.tab._say("AV history full. Export and clear the session first.", t.WARNING)
            return
        try:
            plan = self.read()
        except ValueError as exc:
            if self.panel is self.review:
                self.edit()
            self.tab._say(str(exc), t.WARNING)
            return
        if self.panel is self.setup or self.plan != plan:
            self.plan = plan
            self.preview.configure(text=plan.describe())
            self.warning.configure(text=(
                "Synthetic traffic may disrupt a show. Use two authorised hosts. "
                "Allow only this pair through the firewall. Address binding cannot prove every hop. "
                + self.tab._scan_warning() if plan.link else
                "This offline example uses synthetic data. It cannot qualify a real path."))
            self.approval_label.configure(text="I confirm an isolated network or maintenance window." if plan.link
                                          else "Run this example in memory only.")
            self.approve.deselect()
            self._display(self.review)
            self.tab._say("Confirm this run only. Stop stays available during the test.")
            return
        if self.panel is not self.review or not self.approve.get():
            return
        self.plan = None
        self.approve.deselect()
        self.invite.delete(0, "end")
        self.active_title.configure(text="Synthetic UDP · live" if plan.link else "Simulation · offline")
        self.active_plan.configure(text=plan.describe())
        self.progress.configure(text="Preparing…")
        self._display(self.running)
        self.tab._start_av(plan)

    def finished(self, document):
        self.active_plan.configure(text="")
        self.progress.configure(text="")
        if document is None:
            self.edit()
            return
        self.show_latest()

    def show_latest(self):
        if not self.tab.session.av_runs or self.tab._pending:
            return
        self.records = {}
        for i, record in reversed(list(enumerate(self.tab.session.av_runs, 1))):
            d = record.document
            name = f"{i}. {record.origin} · {d['target_mbps']} Mbps · {d['outcome']}"
            self.records[name] = record
        self.history.configure(values=list(self.records))
        self.history.set(next(iter(self.records)))
        self.plan = None
        self.approve.deselect()
        self.invite.delete(0, "end")
        self._display(self.result)
        self.select()

    def select(self, *_):
        record = self.selected = self.records[self.history.get()]
        doc = record.document
        result = report.budget(doc, record.reserve)
        verdict = result["profile_verdict"]
        message = {"fits": "Fits", "insufficient_headroom": "Insufficient headroom",
                   "reverse_only": "Reverse only", "failed": "No clean confirmation",
                   "inconclusive": doc["outcome"].title()}[verdict]
        direction = doc["direction"].replace("_to_", " → ")
        self.origin.configure(text=f"{record.origin} · {direction} · {record.reserve}% reserve + 5% AV")
        key = doc["settings"]["profile"]
        profile = (f"{key.title()} · {doc['target_mbps']} Mbps" if key in ("custom", "fixed")
                   else av.PROFILES[key])
        self.verdict.configure(text=f"{message}   ·   {profile}",
                               text_color=t.SUCCESS if verdict == "fits" else t.WARNING)
        for label, number, unit in zip(self.values, (doc["highest_clean_mbps"], result["recommended_mbps"],
                                                      doc["headroom_percent"]), (" Mbps", " Mbps", "%")):
            label.configure(text=f"{number:g}{unit}" if number is not None else "Unavailable")
        notes = []
        if record.imported:
            notes.append("Imported report. Origin unverified.")
        if doc["source"] == "simulated":
            notes.append("No network measurement. " + av.SCENARIOS.get(doc["scenario"], "Offline example") + ".")
        if not doc["highest_clean_mbps"]:
            notes.append(doc["reason"])
        if doc["ceiling_reached_cleanly"]:
            notes.append("Ceiling passed. The path limit is unknown.")
        if doc["trials"]:
            trial = doc["trials"][-1]
            numbers = [trial[key] for key in ("requested_mbps", "sender_mbps", "receiver_mbps")]
            rates = " / ".join(f"{n:.7g}" if n is not None else "?" for n in numbers)
            notes.append(f"{trial['phase'].title()} · requested / sent / received   {rates} Mbps")
            notes.append(report._quality(trial) + "   ·   " + report._worst(trial))
            excluded = next((item for item in doc["trials"] if item["status"] != "clean"), None)
            if excluded and excluded is not trial:
                notes.append(f"{excluded['requested_mbps']} Mbps {excluded['status']}   ·   "
                             + report._worst(excluded))
        if fixed := result["fixed_range_mbps"]:
            notes.append(f"Fixed {fixed[0]} to {fixed[1]} Mbps · 4K60 needs at least 350 Mbps.")
            notes.extend(av.PROFILES[key] for key in result["eligible_profiles"])
        elif verdict == "reverse_only":
            notes.append("Test the forward path separately. No forward recommendation.")
        if record.reserve != 15:
            notes.append("Custom Desktop reserve. Shared JSON retains the 15% Flow v1 budget.")
        notes.append("Unicast only. Codec performance and multicast delivery remain untested.")
        self.findings.configure(text="\n".join(notes))
        self.detail.configure(text="")
        self.detail.pack_forget()
        self.detail_toggle.configure(text="Details")
        self.page._parent_canvas.yview_moveto(0)
        self.tab._say("Open Details for excluded settings and individual trials.")

    def toggle(self):
        if self.detail.winfo_manager():
            self.detail.pack_forget()
            self.detail_toggle.configure(text="Details")
        else:
            self.detail.configure(text=self.selected.text())
            self.detail.pack(fill="x", pady=6)
            self.detail_toggle.configure(text="Hide details")

    def copy(self):
        widgets.copy_to_clipboard(self.tab.root, self.selected.text(brief=True), "IT summary copied")

    def save(self, text=False):
        record = self.selected
        ext = ".txt" if text else ".json"
        name = filedialog.asksaveasfilename(title="Save AV report", defaultextension=ext,
                                            initialfile="pint-av-" + record.document["source"] + ext)
        if name:
            try:
                Path(name).write_bytes(record.text().encode() if text else record.original)
                self.tab._say("AV report saved.", t.SUCCESS)
            except OSError as exc:
                self.tab._say(str(exc)[:200], t.ERROR)
