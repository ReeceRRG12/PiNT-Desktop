"""Native Flow Desktop jobs with in-memory peers and fictional metadata."""

from dataclasses import asdict, replace
from functools import partial
import json
import os
from pathlib import Path
import socket
import ssl
import threading
import unittest
from unittest.mock import ANY, Mock, patch

from network import flow_client as client

FIXTURE = Path(__file__).with_name("fixtures") / "flow-04-offline-example.json"
PRIVATE = "private diagnostic"


def evidence():
    """Reuse the archived windows with the current simulation endpoints."""
    from flow.model import Plan, revision

    doc = json.loads(FIXTURE.read_bytes())
    doc["app"] = "0.6.7"
    doc["config"].update(bind="192.0.2.50", host="192.0.2.51")
    doc["profile_revision"] = revision(Plan(**doc["config"]))
    for peer in (doc["path"], doc["observed"], *(leg["observed"] for leg in doc["legs"])):
        peer.update(source="192.0.2.50", destination="192.0.2.51")
    return doc


class ServerClientTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen",
                     "network.flow_path.snapshot", "psutil.net_if_addrs", "psutil.net_if_stats",
                     "flow.native_io.connect", "flow.simulation.simulate",
                     "network.flow_engine.run"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)
        from network.flow_path import Snapshot
        from network.flow_source import prepare

        self.send = self.enterContext(patch("flow.native.run_ip"))
        self.preview = self.enterContext(patch("flow.network.native_path"))
        link = Snapshot("Example adapter", ("192.0.2.50", "192.0.2.49"), True)
        self.current = Mock(return_value=link)
        self.review = prepare(link, "192.0.2.50", "192.0.2.51", "5309", rate=25)
        plan = self.review.plan
        self.preview.return_value = dict(interface=link.name, host=plan.host, bind=plan.bind,
                                         source=plan.bind, destination=plan.host, port=plan.port,
                                         family="IPv4", kind="Ethernet")

    def enable_double(self):
        # Keep both the environment hold and the actual library guard intact.
        self.enterContext(patch("network.flow_engine.offline", return_value=False))
        self.gate = self.enterContext(patch.object(client, "server_availability", return_value=""))

    def job(self):
        return client.NativeJob.server(self.review, self.current)

    def select_speed_test(self):
        from network.flow_source import prepare

        self.enable_double()
        plan = self.review.plan
        self.review = prepare(self.current.return_value, plan.bind, plan.host, str(plan.port), rate="auto")

    def response(self, outcome="completed", count=2):
        from flow.model import revision

        plan = self.review.plan
        doc = evidence()
        peer = dict(source=plan.bind, destination=plan.host, port=plan.port)
        doc.update(source="live", outcome=outcome, os="Fixture", host="Test client",
                   config=asdict(plan), profile_revision=revision(plan), observed=peer,
                   path=self.preview.return_value.copy(), warnings=[], raw=[PRIVATE])
        doc["legs"] = doc["legs"][:count]
        doc["summaries"] = doc["summaries"][:count]
        doc["intervals"] = doc["intervals"][:2 * count]
        for leg in doc["legs"]:
            leg.update(observed=peer.copy(), rate_bps=25_000_000, byte_limit=6_250_000)
        return doc

    def speed_response(self, seconds=10.25, outcome="completed", count=2):
        """Synthetic receiver windows, including the tail in the final window."""
        doc = self.response(outcome, count)
        templates, doc["intervals"] = doc["intervals"][::2], []
        doc.update(elapsed=count * seconds, ended=None, phases=[])
        for i, (leg, window, total) in enumerate(zip(doc["legs"], templates, doc["summaries"])):
            start, mbps = i * seconds, (160, 800)[i]
            leg.update(start=start, end=start + seconds, rate_bps=0, byte_limit=0)
            leg["receiver_timing"][leg["direction"]]["origin"] = start
            total.update(mbps=mbps, seconds=seconds, bytes=round(mbps * 125_000 * seconds))
            for n in range(10):
                length = seconds - n if n == 9 else 1
                doc["intervals"].append(dict(window, mbps=mbps, seconds=length,
                                             bytes=round(mbps * 125_000 * length),
                                             start=start + n, end=start + n + length,
                                             start_utc=None, end_utc=None))
        return doc

    def test_hold_or_unavailable_release_blocks_before_adapter_access(self):
        with self.assertRaises(ValueError):
            self.job()
        with patch("network.flow_engine.offline", return_value=False):
            with patch("flow.safety.OFFLINE_NOTICE", "Held"), self.assertRaises(ValueError):
                self.job()
            with patch("importlib.metadata.version", return_value="0.3"), self.assertRaises(ValueError):
                self.job()
            with patch("flow.native.run_ip", None), self.assertRaisesRegex(ValueError, "unavailable"):
                self.job()
            with patch("flow.native.speed_plan", None), self.assertRaisesRegex(ValueError, "unavailable"):
                self.job()
        self.current.assert_not_called()
        self.preview.assert_not_called()
        self.send.assert_not_called()

    def test_one_use_public_client_preserves_receiver_evidence(self):
        self.enable_double()
        self.send.return_value = self.response()
        job = self.job()
        self.assertEqual(job.planned_seconds, 4)
        self.send.assert_not_called()
        record = job.run()
        self.assertEqual((self.current.call_count, self.preview.call_count), (2, 2))
        self.assertEqual(self.send.call_count, 1)
        self.send.assert_called_once_with(self.review.plan, job.stop, emit=ANY)
        self.assertEqual((record.origin, record.status), ("PiNT Flow", "completed"))
        self.assertEqual([leg.receiver_bytes for leg in record.legs], [250000, 248750])
        self.assertEqual(record.native["config"]["rate"], 25)
        self.assertFalse(record.settings)
        self.assertNotIn("raw", record.native)
        self.assertNotIn(PRIVATE, repr(record))
        with self.assertRaises(ValueError):
            job.run()
        self.assertEqual(self.send.call_count, 1)

    def test_live_phases_follow_engine_events_without_exposing_unchecked_measurements(self):
        self.select_speed_test()
        job = self.job()
        seen = []

        def run(plan, cancel, emit):
            for kind, name in (("phase", "setup"), ("phase", "measured"), ("summary", PRIVATE),
                               ("phase", "measured"), ("phase", "finalising")):
                emit(kind, {"name": name})
                seen.append(job.phase)
            return self.speed_response()

        self.send.side_effect = run
        job.run()
        self.assertEqual(seen, ["Connecting", "Upload", "Upload", "Download", "Finalising"])

    def test_speed_test_uses_actual_receiver_rates_and_tail_without_a_cap(self):
        from network.flow_exchange import summary

        self.select_speed_test()
        self.send.return_value = self.speed_response()
        job = self.job()
        self.assertEqual(job.planned_seconds, 20)
        record = job.run()
        self.send.assert_called_once_with(self.review.plan, job.stop, emit=ANY)
        self.assertEqual([leg.receiver_mbps for leg in record.legs], [160, 800])
        self.assertEqual(len(record.native["intervals"]), 20)
        self.assertEqual(record.native["intervals"][-1]["seconds"], 1.25)
        self.assertIn("800.00 Mbps receiver", summary(record))
        self.assertNotIn("cap", summary(record))
        self.assertFalse(record.settings)

    def test_speed_test_accepts_data_still_arriving_on_a_slow_link(self):
        self.select_speed_test()
        for seconds in (12.5, 13.0):
            with self.subTest(seconds=seconds):
                self.send.return_value = self.speed_response(seconds)
                record = self.job().run()
                self.assertEqual(record.status, "completed")
                self.assertEqual([leg.seconds for leg in record.legs], [seconds, seconds])
                self.assertEqual([leg.receiver_mbps for leg in record.legs], [160, 800])

    def test_speed_test_keeps_only_complete_legs_when_stopped(self):
        self.select_speed_test()
        for outcome in ("partial", "cancelled"):
            self.send.return_value = self.speed_response(outcome=outcome, count=1)
            record = self.job().run()
            self.assertEqual((record.status, len(record.legs)), (outcome, 1))
            self.assertEqual(record.legs[0].receiver_mbps, 160)

    def test_reject_speed_test_with_wrong_limits_duration_or_windows(self):
        self.select_speed_test()
        for change in (
            lambda d: d["legs"][0].update(rate_bps=1),
            lambda d: d["legs"][1].update(byte_limit=1),
            lambda d: d["intervals"].pop(4),
            lambda d: d["intervals"][6].update(role="sender"),
            lambda d: d["intervals"][4].update(start=4.1, end=5.1),
            lambda d: d["intervals"][13].update(bytes=0, mbps=0),
            lambda d: d["summaries"][0].update(bytes=0, mbps=0),
        ):
            doc = self.speed_response()
            change(doc)
            self.send.return_value = doc
            with self.assertRaisesRegex(ValueError, "invalid test evidence"):
                self.job().run()
        for seconds in (9.75, 13.25):
            self.send.return_value = self.speed_response(seconds)
            with self.assertRaisesRegex(ValueError, "invalid test evidence"):
                self.job().run()

    def test_numeric_zero_cannot_promote_a_limited_review_to_a_speed_test(self):
        self.enable_double()
        self.review = replace(self.review, plan=replace(self.review.plan, rate=0, duration=10))
        with self.assertRaises(ValueError):
            self.job()
        self.send.assert_not_called()

    def test_cancel_expiry_hold_or_changed_source_stops_before_transport(self):
        self.enable_double()
        for case in ("cancel", "expire", "hold", "adapter", "route"):
            with self.subTest(case=case):
                job = self.job()
                if case == "cancel":
                    job.cancel()
                elif case == "expire":
                    job._opened -= 121
                elif case == "hold":
                    self.gate.return_value = "Held"
                elif case == "adapter":
                    self.current.return_value = replace(self.current.return_value, up=False)
                else:
                    self.preview.side_effect = OSError(PRIVATE)
                with self.assertRaises(ValueError) as caught:
                    job.run()
                self.assertNotIn(PRIVATE, str(caught.exception))
                self.gate.return_value = ""
                self.current.return_value = replace(self.current.return_value, up=True)
                self.preview.side_effect = None
        self.send.assert_not_called()

    def test_unreviewed_profile_never_runs(self):
        self.enable_double()
        review = self.review
        for change in ({"duration": 3}, {"direction": "upload"}, {"rate": 101},
                       {"bind": "127.0.0.1"}, {"host": review.plan.bind}, {"port": 5201}):
            self.review = replace(review, plan=replace(review.plan, **change))
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.job()
        self.send.assert_not_called()

    def test_failure_and_partial_records_do_not_expose_diagnostics(self):
        self.enable_double()
        for status, count in (("partial", 1), ("failed", 0), ("cancelled", 0)):
            doc = self.response(status, count)
            doc["warnings"] = [PRIVATE]
            if count == 0:
                del doc["observed"], doc["path"]
            self.send.return_value = doc
            result = self.job().run()
            self.assertEqual((result.status, len(result.legs)), (status, count))
            self.assertNotIn(PRIVATE, repr(result))
        self.send.side_effect = RuntimeError(PRIVATE)
        with self.assertRaises(ValueError) as caught:
            self.job().run()
        self.assertNotIn(PRIVATE, str(caught.exception))
        self.assertIsNone(caught.exception.__context__)

    def test_reject_substituted_or_incomplete_evidence(self):
        self.enable_double()
        for change in (
            lambda d: d.update(source="simulated"),
            lambda d: d["config"].update(rate=1),
            lambda d: d["path"].update(interface="Other"),
            lambda d: d["observed"].update(port=5202),
            lambda d: d["legs"][0].update(byte_limit=6_250_001),
            lambda d: d["legs"][0]["observed"].update(source="192.0.2.49"),
            lambda d: d["summaries"].pop(),
            lambda d: d["summaries"][0].update(role="sender"),
            lambda d: d["intervals"][0].update(bytes=100000, mbps=0.8),
        ):
            doc = self.response()
            change(doc)
            self.send.return_value = doc
            with self.assertRaisesRegex(ValueError, "invalid test evidence"):
                self.job().run()


class NativeClientTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen"):
            attempt = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(attempt.assert_not_called)

    def check_stalled_peer(self, *, stop):
        """Exercise the real client and time limit with a TLS read that never returns on its own."""
        from flow.native_protocol import Guard
        from network.flow_path import Snapshot
        from network.flow_source import prepare

        link = Snapshot("Example adapter", ("192.0.2.50",), True)
        review = prepare(link, link.addresses[0], "192.0.2.51", "5202", rate="auto")
        plan = review.plan
        path = dict(interface=link.name, host=plan.host, bind=plan.bind, source=plan.bind,
                    destination=plan.host, port=plan.port, family="IPv4", kind="Ethernet")
        clock = Mock()
        clock.time.return_value = clock.monotonic.return_value = 0
        closed = threading.Event()

        def stuck():
            if stop:
                job.cancel()
            else:
                clock.time.return_value = clock.monotonic.return_value = plan.timeout
            if not closed.wait(4):
                self.fail("Flow left the connection open.")
            raise ssl.SSLError("Connection closed")

        # As in Flow's test_native_io, replace the OS boundary before allowing the
        # client into setup. Keep the process offline and bound the fake read.
        with (
            patch("socket.socket") as factory,
            patch("socket.gethostname", return_value="Test client"),
            patch("platform.platform", return_value="Fixture"),
            patch("flow.network.native_path", return_value=path),
            patch("flow.network.bind_device"), patch("flow.network.verify_device"),
            patch("flow.network.verify_native_scope"),
            patch("flow.native_io.client_context") as context,
            patch("flow.native_protocol.Guard", partial(Guard, clock=clock)),
            patch("network.flow_engine.offline", return_value=False),
            patch("flow.safety.OFFLINE_NOTICE", ""),
        ):
            sock = factory.return_value.__enter__.return_value
            sock.getsockname.return_value = (plan.bind, 54321)
            sock.getpeername.return_value = (plan.host, plan.port)
            sock.connect_ex.return_value = 0
            tls = context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.do_handshake.side_effect = stuck
            factory.shutdown.side_effect = lambda *_: closed.set()
            job = client.NativeJob.server(review, lambda: link)
            record = job.run()

        sock.connect_ex.assert_called_once_with((plan.host, plan.port))
        tls.do_handshake.assert_called_once_with()
        factory.shutdown.assert_called_once_with(tls, socket.SHUT_RDWR)
        self.assertFalse(any(t.name == "PiNT Flow time limit" for t in threading.enumerate()))
        self.assertEqual(record.status, "cancelled" if stop else "failed")
        self.assertFalse(record.legs)

    def test_stop_interrupts_a_stalled_peer(self):
        self.check_stalled_peer(stop=True)

    def test_deadline_interrupts_a_stalled_peer(self):
        self.check_stalled_peer(stop=False)

    def test_released_simulation_and_one_use_review(self):
        self.assertEqual(client.availability(), "")
        from flow import simulation

        job = client.NativeJob()
        with patch.object(simulation, "simulate", wraps=simulation.simulate) as simulate:
            run = job.run()
            with self.assertRaisesRegex(ValueError, "already been used"):
                job.run()
            simulate.assert_called_once_with(cancel=job.stop)
        self.assertEqual((run.origin, run.status, run.engine),
                         ("SIMULATED", "simulated", "PiNT Flow TCP/1"))
        self.assertFalse(run.settings)
        self.assertNotIn("raw", run.native)
        self.assertEqual(run.native["observed"], dict(source="192.0.2.50", destination="192.0.2.51",
                                                      port=5202))
        self.assertEqual(run.native["path"]["interface"], "Memory")
        self.assertEqual([leg.direction for leg in run.legs], ["upload", "download"])
        self.assertEqual(len(run.native["intervals"]), 4)
        for leg in run.legs:
            self.assertTrue(0 < leg.receiver_bytes <= 250000)
            self.assertAlmostEqual(leg.receiver_mbps, 8 * leg.receiver_bytes / leg.seconds / 1e6)
            self.assertIsNone(leg.sender_mbps)
        self.assertFalse(any(t.name == "PiNT Flow simulated peer" for t in threading.enumerate()))

    def test_missing_or_mismatched_release(self):
        # Initialise modules that copy VERSION before substituting a different release.
        self.assertEqual(client.availability(), "")
        missing = client.metadata.PackageNotFoundError(PRIVATE)
        with patch.object(client.metadata, "version", side_effect=missing):
            self.assertTrue(client.availability())
            self.assertNotIn(PRIVATE, client.availability())
            with self.assertRaisesRegex(ValueError, "unavailable"):
                client.NativeJob().run()
        for name, value in (
            ("importlib.metadata.version", lambda dist: "0.4"),
            ("flow.brand.VERSION", "0.4"),
            ("flow.brand.NAME", "Other"),
            ("flow.native.NAME", "Other"),
            ("flow.native.PORT", 5201),
            ("flow.simulation.simulate", None),
        ):
            with self.subTest(name=name), patch(name, value):
                self.assertTrue(client.availability())

    def test_expired_or_interrupted_review(self):
        for mono, wall in ((120, 120), (1, 121), (121, 1), (2, -3), (1, 30)):
            with (
                self.subTest(mono=mono, wall=wall),
                patch.object(client, "monotonic", side_effect=[0, mono]),
                patch.object(client, "time", side_effect=[0, wall]),
                patch("flow.simulation.simulate") as simulate,
            ):
                with self.assertRaisesRegex(ValueError, "expired"):
                    client.NativeJob().run()
                simulate.assert_not_called()

    def test_stop_before_start(self):
        job = client.NativeJob()
        job.cancel(PRIVATE)
        job.cancel("Stopped by operator.")
        self.assertTrue(job.stop.is_set())
        self.assertNotIn(PRIVATE, job.reason)
        with patch("flow.simulation.simulate") as simulate:
            with self.assertRaisesRegex(ValueError, "cancelled"):
                job.run()
        simulate.assert_not_called()

    def test_adapter_change_during_first_leg_or_finalisation(self):
        reason = "Adapter changed. Review the path before starting again."
        for count in (0, 1, 2):
            job = client.NativeJob()

            def stop(*, cancel):
                self.assertIs(cancel, job.stop)
                job.cancel(reason)
                self.assertTrue(cancel.is_set())
                doc = evidence()
                if count < 2:
                    doc.update(outcome="cancelled", legs=doc["legs"][:count],
                               summaries=doc["summaries"][:count], intervals=doc["intervals"][:2*count])
                return doc

            with self.subTest(count=count), patch("flow.simulation.simulate", side_effect=stop):
                run = job.run()
                self.assertEqual(run.origin, "SIMULATED")
                self.assertEqual(run.status, "cancelled")
                self.assertEqual(run.native["outcome"], "cancelled")
                self.assertEqual(len(run.legs), count)
                self.assertEqual(job.reason, reason)
                self.assertFalse(run.settings)

    def test_failure_keeps_only_receiver_evidence_and_safe_messages(self):
        for outcome, count in (("failed", 0), ("partial", 1)):
            doc = evidence()
            doc.update(outcome=outcome, legs=doc["legs"][:count], warnings=["private exception"],
                       summaries=doc["summaries"][:count], intervals=doc["intervals"][:2*count])
            with self.subTest(outcome=outcome), patch("flow.simulation.simulate", return_value=doc):
                run = client.NativeJob().run()
                self.assertEqual((run.origin, run.status), ("SIMULATED", outcome))
                self.assertEqual(len(run.legs), count)
                self.assertNotIn("private exception", repr(run))
        with patch("flow.simulation.simulate", side_effect=RuntimeError(PRIVATE)):
            with self.assertRaises(ValueError) as raised:
                client.NativeJob().run()
            self.assertNotIn(PRIVATE, str(raised.exception))
            self.assertIsNone(raised.exception.__context__)

    def test_refuse_malformed_engine_evidence(self):
        for index, change in enumerate((
            lambda d: d.update(source="live", outcome="completed"),
            lambda d: d.update(profile_revision=d["id"]),
            lambda d: d.update(raw=[PRIVATE]),
            lambda d: d["config"].update(rate=2),
            lambda d: d["path"].update(kind="Loopback"),
            lambda d: d["observed"].update(port=5201),
            lambda d: d["legs"][0].update(byte_limit=250001),
            lambda d: d["legs"][1].update(rate_bps=1000001),
            lambda d: d["summaries"][0].update(role="sender"),
            lambda d: d["summaries"].pop(),
            lambda d: d["intervals"].pop(),
            lambda d: d["intervals"][0].update(bytes=50000, mbps=0.4),
            lambda d: d["intervals"][1].update(omitted=True),
            lambda d: d["intervals"][2].update(timing_uncertainty_ms=1),
        )):
            doc = evidence()
            change(doc)
            with self.subTest(index=index), patch("flow.simulation.simulate", return_value=doc):
                with self.assertRaisesRegex(ValueError, "invalid simulation evidence"):
                    client.NativeJob().run()
