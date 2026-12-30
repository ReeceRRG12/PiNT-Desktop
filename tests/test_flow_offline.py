"""The Desktop Flow hold covers stock jobs even with a cached review."""
import os
from pathlib import Path
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import Mock, patch

from network import flow_engine as engine, flow_exchange, flow_path as path
from network.av import safety
from network.flow_jobs import Job, Plan, Review, prepare


BINARY = engine.Engine("/local/iperf3", "3.22", options=frozenset("-c -s -p -t -B -J".split()))
LOCAL = "127.0.0.1"
PLAN = Plan(LOCAL, 5201, LOCAL)


class HoldTests(unittest.TestCase):
    def test_only_a_clear_no_leaves_any_part_of_flow_live(self):
        self.assertIs(safety.offline, engine.offline)  # AV tests and iPerf3 share one answer.
        with tempfile.TemporaryDirectory() as folder, patch.object(engine, "__file__", f"{folder}/network/flow_engine.py"):
            for held, values in ((True, ("1", "1 ", " 1", '"1"', "true", "TRUE", "yes", "on", "2", "hold")),
                                 (False, ("", " ", "0", " 0 ", "false", "No", "off"))):
                for value in values:
                    with self.subTest(value=value), patch.dict(os.environ, PINT_FLOW_OFFLINE=value):
                        self.assertIs(engine.offline(), held)
                        if held:
                            with self.assertRaisesRegex(ValueError, "offline"):
                                engine.require_live()
                            self.assertEqual(engine.run([], Event(), 5, None).message, engine.OFFLINE_NOTICE)
                        else:
                            engine.require_live()
            with patch.dict(os.environ):
                os.environ.pop("PINT_FLOW_OFFLINE", None)
                self.assertFalse(engine.offline())

    def test_hold_file_covers_a_source_checkout_but_never_a_package(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, PINT_FLOW_OFFLINE=""), patch.object(
                engine, "__file__", f"{folder}/network/flow_engine.py"):
            hold = Path(folder, ".local", "offline-only")
            hold.parent.mkdir()
            hold.touch()
            self.assertTrue(engine.offline())
            with patch.object(sys, "frozen", True, create=True):
                self.assertFalse(engine.offline())


class OfflineTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        for name in ("subprocess.Popen", "socket.socket.__init__", "socket.getaddrinfo",
                     "socket.if_nametoindex", "network.flow_path.snapshot", "network.flow_jobs.Thread"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)

    def test_probe_and_direct_launch_are_blocked(self):
        self.assertTrue(engine.offline())
        with patch.object(engine, "_executable") as check:
            with self.assertRaisesRegex(ValueError, "offline"):
                engine.probe(BINARY.path)
            check.assert_not_called()
        for server, args in ((False, PLAN.args(BINARY, LOCAL, "upload")),
                             (True, engine.server_args(BINARY, LOCAL, 5201, False))):
            with self.subTest(server=server):
                outcome = engine.run(args, Event(), 5, None, server=server)
                self.assertEqual(outcome, engine.Outcome("failed", engine.OFFLINE_NOTICE))

    def test_resolution_and_routes_are_blocked_even_on_loopback(self):
        for host in ("rack.example", LOCAL, "fe80::1%en7"):
            with self.subTest(host=host):
                with self.assertRaisesRegex(ValueError, "offline"):
                    path.resolve(host, 5201)
                with self.assertRaisesRegex(ValueError, "offline"):
                    path.route(host, 5201)

    def test_reject_before_review_or_starting_a_job(self):
        review = Review(PLAN, path.Snapshot("lo", (LOCAL,), True), LOCAL, LOCAL)
        job = Job(BINARY, "lo", path.Attachment(), Mock())
        with patch.object(engine, "run") as launch:
            with self.assertRaisesRegex(ValueError, "offline"):
                prepare(BINARY, "lo", PLAN)
            with self.assertRaisesRegex(ValueError, "offline"):
                job.serve(LOCAL, 5201, False)
            with self.assertRaisesRegex(ValueError, "offline"):
                job.client(review, "example")
            launch.assert_not_called()
        job.emit.assert_not_called()

    def test_syntax_and_file_import_still_work(self):
        self.assertEqual(path.validate_target("rack.example"), "rack.example")
        fixture = Path(__file__).with_name("fixtures") / "flow-04-offline-example.json"
        record, = flow_exchange.load(fixture)
        self.assertEqual(record.origin, "SIMULATED")
        self.assertFalse(record.settings)
