"""Contract tests against the three public Flow v1 examples, all simulated."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from network.flow_native import read_native, save_native
from network.flow_exchange import load, summary
from session import SessionManager

EXAMPLES = Path(__file__).resolve().parents[1] / "network/flow_contract/examples"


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
