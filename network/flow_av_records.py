"""AV evidence stays separate from network.run/1 and the existing speed-test rows."""

from dataclasses import dataclass
import json


@dataclass(frozen=True)
class AVRecord:
    document: dict
    original: bytes
    reserve: int = 15
    adapter: str = ""
    imported: bool = False

    @classmethod
    def read(cls, raw):
        from network import flow_av_report as report
        return cls(report.loads(raw), raw, imported=True)

    @classmethod
    def measured(cls, document, reserve, adapter):
        raw = json.dumps(document, indent=2, ensure_ascii=False, allow_nan=False).encode() + b"\n"
        return cls(document, raw, reserve, adapter)

    @property
    def origin(self):
        source = "SIMULATED" if self.document["source"] == "simulated" else "Synthetic UDP"
        return ("Imported · " if self.imported else "") + source

    def text(self, *, brief=False):
        from network import flow_av_report as report
        describe = report.summary if brief else report.details
        header = "Imported evidence · origin unverified\n" if self.imported else ""
        if self.adapter and not brief:
            header += f"Selected adapter · {self.adapter}\n"
        return header + describe(self.document, self.reserve)


def rows(records):
    from network import flow_av_report as report
    yield ("Record", "Source", "Scenario", "Start UTC", "Adapter", "Client", "Peer", "Data port",
           "Control port", "Receiver", "Laptop", "Direction", "iPerf3 UDP", "Mode", "Profile",
           "Target Mbps", "Ceiling Mbps", "Load s", "Outcome", "Reason", "Highest clean probe Mbps",
           "Confirmed request Mbps", "Confirmed floor Mbps", "Headroom at target %", "Reserve %",
           "Working Mbps", "Verdict", "Fixed range Mbps", "Eligible profiles", "Flow v1 working Mbps",
           "Trial", "Phase", "Planned s", "Observed s", "Status", "Trial reason", "Requested Mbps",
           "Sender Mbps", "Receiver Mbps", "Lost packets", "Loss %", "Jitter ms", "Worst start s",
           "Worst end s", "Worst receiver Mbps", "Worst lost packets", "Worst loss %", "Worst jitter ms")
    for number, record in enumerate(records, 1):
        d = record.document
        meta, settings = d.get("measurement", {}), d["settings"]
        view = report.budget(d, record.reserve)
        common = (number, record.origin, d["scenario"], meta.get("started_utc"), record.adapter,
                  meta.get("client_ip"), meta.get("peer_ip"), meta.get("port"), meta.get("control_port"),
                  meta.get("supervised_by"), settings["local"], d["direction"], d["iperf_direction"],
                  settings["mode"], settings["profile"], d["target_mbps"], settings["ceiling_mbps"],
                  d["load_s"], d["outcome"], d["reason"], d["highest_clean_probe_mbps"],
                  d["highest_clean_mbps"], d["confirmed_payload_mbps"], d["headroom_percent"],
                  record.reserve, view["recommended_mbps"], view["profile_verdict"],
                  " to ".join(map(str, view["fixed_range_mbps"] or [])),
                  ", ".join(view["eligible_profiles"]), d["recommended_mbps"])
        if not d["trials"]:
            yield common
        for index, trial in enumerate(d["trials"], 1):
            worst = trial["worst_interval"] or {}
            yield (*common, index, trial["phase"], trial["duration_s"], trial["observed_s"],
                   trial["status"], trial["reason"], trial["requested_mbps"], trial["sender_mbps"],
                   trial["receiver_mbps"], trial["lost_packets"], trial["loss_percent"], trial["jitter_ms"],
                   worst.get("start_s"), worst.get("end_s"), worst.get("receiver_mbps"),
                   worst.get("lost_packets"), worst.get("loss_percent"), worst.get("jitter_ms"))
