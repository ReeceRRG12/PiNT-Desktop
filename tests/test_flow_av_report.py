"""File-only AV v1 imports, commissioning budgets and IT summaries."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from network import av, flow_av_report as report
from network.av.plan import FIXTURES
from network.flow_av_job import Job


def encoded(doc):
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


def example(scenario="healthy", **changes):
    settings = av.Settings(**(FIXTURES["defaults"] | FIXTURES["cases"][scenario].get("settings", {}) | changes))
    return av.simulate(settings, scenario, approved=True)


class AVReports(unittest.TestCase):
    def setUp(self):
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen"):
            blocked = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(blocked.assert_not_called)

    def test_every_portable_case_reconciles_without_mutation(self):
        for case, fixture in FIXTURES["cases"].items():
            with self.subTest(case=case):
                raw = encoded(example(case))
                doc = report.loads(raw)
                self.assertEqual({k: doc[k] for k in fixture["expected"]}, fixture["expected"])
                view = report.budget(doc)
                self.assertEqual(view, {k: doc[k] for k in view})
                self.assertIn("Simulated", report.summary(doc))
                self.assertIn(doc["reason"], report.details(doc))
                self.assertEqual(encoded(doc), raw)

    def test_shared_example_keeps_loss_precision_and_repeated_probe(self):
        path = Path(av.__file__).parent / "v1" / "examples" / "edge-result.json"
        raw = path.read_bytes()
        doc = report.loads(raw)
        self.assertEqual(doc, example("edge"))
        self.assertEqual(json.loads(encoded(doc)), json.loads(raw))
        self.assertEqual(doc["trials"][-2]["worst_interval"]["loss_percent"], 0.07954249352002962)
        text = report.summary(doc)
        for detail in ("no network measurement", "encoder → decoder", "940 Mbps ceiling",
                       "700 Mbps borderline", "600 Mbps sent", "600 Mbps received",
                       "58 packets", "0.15 ms", "485 Mbps", "15% reserve", "multicast"):
            self.assertIn(detail, text)
        full = report.details(doc)
        for detail in ("Fixed · 200 to 485", "Fits · Adaptive · 1080p60", "Over budget · Adaptive · UHD30",
                       "Over budget · Variable", "Repeat 5/5 s", "Worst 2 to 3 s"):
            self.assertIn(detail, full)

    def test_local_reserve_never_changes_the_flow_report(self):
        doc = example("edge")
        raw = encoded(doc)
        for reserve, bitrate, verdict in ((0, 571, "fits"), (30, 400, "fits"),
                                          (31, 394, "insufficient_headroom"),
                                          (90, None, "insufficient_headroom")):
            view = report.budget(doc, reserve)
            self.assertEqual(view["recommended_mbps"], bitrate)
            self.assertEqual(view["profile_verdict"], verdict)
            self.assertIn("Flow v1 keeps 15%", report.summary(doc, reserve))
            self.assertIn("485 Mbps", report.details(doc, reserve))
        self.assertIn("200 Mbps fixed minimum", report.details(doc, 90))
        self.assertEqual(encoded(doc), raw)
        for invalid in (False, 1.5, -1, 91):
            with self.assertRaises(ValueError):
                report.budget(doc, invalid)

    def test_custom_and_reverse_never_imply_device_compatibility(self):
        for doc in (example(profile="custom", bitrate_mbps=100), example(reverse=True)):
            self.assertEqual(report.loads(encoded(doc)), doc)
            for reserve in (0, 15, 40):
                self.assertEqual(report.budget(doc, reserve)["eligible_profiles"], [])
                self.assertIsNone(report.budget(doc, reserve)["fixed_range_mbps"])
        self.assertIn("Generic bitrate", report.details(example(profile="custom", bitrate_mbps=100)))
        self.assertIsNone(report.budget(example(reverse=True), 0)["recommended_mbps"])
        self.assertIn("Reverse only", report.summary(example(reverse=True)))

    def test_inconclusive_and_stopped_reports_withhold_recommendations(self):
        for case in ("sender", "missing", "cancel", "sustained", "burst"):
            doc = example(case)
            self.assertIsNone(report.budget(doc, 0)["recommended_mbps"])
            self.assertIn(doc["reason"], report.summary(doc))
            self.assertIn("working bitrate unavailable", report.summary(doc))
        self.assertIn("limit unknown", report.summary(example("ceiling")))

    def test_stop_after_clean_confirmation_keeps_the_evidence(self):
        job = Job(None, None, None)
        job.cancel("Adapter changed.")
        doc = job.finalise(example("edge"))
        self.assertEqual(doc["trials"][-1]["status"], "clean")
        self.assertEqual(doc["trials"][-1]["observed_s"], 30)
        self.assertEqual(report.loads(encoded(doc)), doc)
        self.assertIsNone(report.budget(doc, 0)["recommended_mbps"])
        self.assertIn("Adapter changed.", report.summary(doc))

    def test_live_shaped_file_is_read_only_and_requires_consistent_metadata(self):
        measurement = dict(started_utc="2026-12-26T12:34:56Z", client_ip="192.0.2.10",
                           peer_ip="192.0.2.11", port=5201, control_port=5212, supervised_by="client")
        doc = dict(example(local="decoder"), source="live", scenario=None, measurement=measurement)
        self.assertEqual(report.loads(encoded(doc)), doc)
        self.assertIn("Live synthetic load", report.summary(doc))
        self.assertIn("client at decoder · iPerf3 UDP download", report.summary(doc))
        self.assertIn("192.0.2.11", report.details(doc))
        for key, value in (("started_utc", "tomorrow"), ("peer_ip", "192.0.2.10"), ("peer_ip", "localhost"),
                           ("control_port", 5201), ("supervised_by", "peer")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                report.loads(encoded(dict(doc, measurement=measurement | {key: value})))

    def test_reject_false_conclusions_and_changed_settings(self):
        doc = example("edge")
        for key, value in (("schema", "pint.av.result/2"), ("direction", "decoder_to_encoder"),
                           ("iperf_direction", "download"), ("target_mbps", 500), ("load_s", 60),
                           ("recommended_mbps", 486), ("confirmed_payload_mbps", 605),
                           ("eligible_profiles", ["adaptive-uhd30"]), ("fixed_range_mbps", [200, 501]),
                           ("highest_clean_probe_mbps", 700), ("headroom_percent", 29),
                           ("profile_verdict", "failed"), ("source", "live"),
                           ("settings", doc["settings"] | {"mode": "quick"}),
                           ("trials", doc["trials"][:-1]), ("trials", doc["trials"][1:]),
                           ("trials", doc["trials"] + doc["trials"][-1:])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                report.loads(encoded(doc | {key: value}))

    def test_reject_unsubstantiated_clean_trials(self):
        doc = example()
        first, final = doc["trials"]
        for key, value in (("sender_mbps", 410), ("receiver_mbps", 420), ("observed_s", 2),
                           ("requested_mbps", 470), ("jitter_ms", 1.3), ("lost_packets", 1),
                           ("worst_interval", first["worst_interval"] | {"receiver_mbps": 450}),
                           ("worst_interval", first["worst_interval"] | {"end_s": 4})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                report.loads(encoded(doc | {"trials": [first | {key: value}, final]}))

    def test_invalid_input_never_becomes_readable_evidence(self):
        doc = example()
        for raw in (b" " * (report.MAX_BYTES + 1), b'{"schema":1,"schema":1}',
                    b'{"n":1e999}', b'{"n":NaN}', b'{"n":Infinity}', b'{}', b'[]', b'\xff',
                    encoded(doc | {"reason": "a" * 64 + "." + "b" * 43}),
                    encoded(doc | {"reason": "first\nspoofed result"}),
                    encoded(doc | {"settings": doc["settings"] | {"command": "unknown"}})):
            with self.assertRaises(ValueError):
                report.loads(raw)
