"""File-only contract checks for simulated Flow records."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from network.flow_native import read_native, save_native
from network.flow_exchange import load, summary
from session import SessionManager

EXAMPLES = Path(__file__).resolve().parents[1] / "network/flow_contract/examples"
FLOW_04 = Path(__file__).with_name("fixtures") / "flow-04-offline-example.json"


class Flow04Tests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)

    def round_trip(self, path):
        original = json.loads(path.read_bytes())
        run, = load(path)
        exported = self.folder / "round-trip.json"
        save_native(exported, run)
        self.assertEqual(json.loads(exported.read_bytes()), original)
        reloaded, = load(exported)
        for record in (run, reloaded):
            self.assertEqual(record.native, original)
            self.assertEqual(record.engine, "PiNT Flow TCP/1")
            self.assertEqual(record.origin, "SIMULATED")
            self.assertEqual(record.status, original["outcome"])
            self.assertFalse(record.settings)
            self.assertIn("SIMULATED", summary(record, redacted=True))
        return run

    def test_simulation_round_trip(self):
        run = self.round_trip(FLOW_04)
        self.assertEqual(run.status, "simulated")
        self.assertIn("PiNT Flow TCP/1", summary(run))
        self.assertIn("1 Mbps requested cap", summary(run))
        self.assertEqual([(leg.direction, leg.receiver_bytes) for leg in run.legs],
                         [("upload", 250000), ("download", 248750)])
        for leg in run.legs:
            self.assertAlmostEqual(leg.receiver_mbps, 8 * leg.receiver_bytes / leg.seconds / 1e6)
            self.assertIsNone(leg.sender_mbps)
            intervals = [i for i in run.native["intervals"] if i["direction"] == leg.direction]
            self.assertEqual(len(intervals), 2)
            self.assertEqual(sum(i["bytes"] for i in intervals), leg.receiver_bytes)
            self.assertTrue(all(i["timing_source"] == "receiver-window" for i in intervals))

    def test_partial_round_trip(self):
        doc = json.loads(FLOW_04.read_bytes())
        doc.update(outcome="partial", future={"executable": "/no/program"})
        for key in ("summaries", "legs", "intervals"):
            doc[key] = [item for item in doc[key] if item["direction"] == "upload"]
        del doc["config"]["rate"]
        path = self.folder / "partial.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        run = self.round_trip(path)
        self.assertEqual([leg.direction for leg in run.legs], ["upload"])
        self.assertNotIn("requested cap", summary(run))
        self.assertNotIn("/no/program", summary(run))

    def test_invalid_outcome_round_trip(self):
        doc = json.loads(FLOW_04.read_bytes())
        doc.update(summaries=[], legs=[], intervals=[], phases=[])
        path = self.folder / "invalid.json"
        for outcome in ("invalid", "cancelled"):
            with self.subTest(outcome=outcome):
                doc["outcome"] = outcome
                path.write_text(json.dumps(doc), encoding="utf-8")
                run = self.round_trip(path)
                self.assertFalse(run.legs)
                self.assertNotIn("Mbps", summary(run))

    def test_invalid_evidence(self):
        path = self.folder / "rejected.json"
        for key, change in (
            ("source", "live"),
            ("future", {"invite": "private"}),
            ("notes", "Pasted PF1." + "0" * 64 + "." + "a" * 43),
            ("config", {"executable": "/no/program"}),
            ("config", {"protocol": "UDP"}),
            ("intervals", {"timing_uncertainty_ms": -1}),
            ("summaries", {"mbps": 2}),
        ):
            doc = json.loads(FLOW_04.read_bytes())
            if key in ("intervals", "summaries"):
                doc[key][0].update(change)
            elif key == "config":
                doc[key].update(change)
            else:
                doc[key] = change
            path.write_text(json.dumps(doc), encoding="utf-8")
            with self.subTest(key=key), self.assertRaises(ValueError):
                load(path)


class ContractTests(unittest.TestCase):
    def test_original_examples_are_preserved_including_unknown_clock(self):
        for name, expected in (("client-a", 80), ("client-b", 90), ("sender-only", 70)):
            source = EXAMPLES / f"simulated-{name}.json"
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp) / "out.json"
                with patch("socket.getaddrinfo") as dns, patch("subprocess.Popen") as process:
                    run, = load(source)
                    save_native(dest, run)
                    dns.assert_not_called()
                    process.assert_not_called()
                self.assertEqual(json.loads(dest.read_bytes()), json.loads(source.read_bytes()))
                self.assertIn("SIMULATED", summary(run, True))
                self.assertFalse(run.settings)
                if name == "sender-only":
                    self.assertIsNone(run.legs[0].receiver_mbps)
                    self.assertEqual(run.legs[0].sender_mbps, expected)
                    self.assertIsNone(run.native["clock"]["uncertainty_ms"])
                else:
                    self.assertEqual(run.legs[0].receiver_mbps, expected)

    def test_partial_duplicate_and_inert_fields(self):
        source = json.loads((EXAMPLES / "simulated-client-a.json").read_bytes())
        source.update(outcome="partial", notes="=HYPERLINK()", future={"path":"/no/program"})
        run = read_native(source)
        self.assertEqual(run.status, "partial")
        self.assertFalse(run.settings)
        self.assertNotIn("HYPERLINK", summary(run, True))
        self.assertEqual(run.native["future"], source["future"])
        session = SessionManager()
        session.add_flow([run], 0)
        with self.assertRaises(ValueError):
            session.add_flow([read_native(source)], 0)
        self.assertEqual(session.flow_runs, [run])

    def test_reject_out_of_contract_records(self):
        for key, value in (("schema", "network.run/2"), ("units", {}), ("endpoint_id", "x"),
                           ("clock", {}), ("intervals.0.end_utc", None),
                           ("intervals.0.start", 1), ("intervals.0.mbps", 1),
                           ("summaries.0.bytes", True), ("config.port", 65536),
                           ("config.streams", 0), ("raw", ""), ("pairing", {})):
            with self.subTest(key=key):
                doc = json.loads((EXAMPLES / "simulated-client-a.json").read_bytes())
                parent, *keys = key.split(".")
                if keys:
                    item = doc[parent]
                    if len(keys) == 2:
                        item = item[0]
                    item[keys[-1]] = value
                else:
                    doc[parent] = value
                with self.assertRaises(ValueError):
                    read_native(doc)
