"""AV client tests use fictional adapters, a memory peer and no processes or sockets."""

from collections import deque
from dataclasses import replace
import errno
import json
import os
import ssl
import subprocess
import unittest
from unittest.mock import Mock, patch

from network import av, flow_av_job as jobs, flow_engine, flow_path
from network.av import fixtures, iperf, live, process, transport
from network.av.plan import FIXTURES
from network.flow_av_report import loads

LINK = live.Link("192.0.2.1", "192.0.2.2")
ADAPTER = flow_path.Snapshot("Example", (LINK.local_ip,), True, mac="001122334455")
INVITE = "a" * 64 + "." + "b" * 43
BINARY = flow_engine.Engine("/example/iperf3", "3.22.2", True,
                            fixtures.ENGINE.flags | {"-B", "--bind-dev"})
OPTIONS = dict(link=LINK, invitation=INVITE, approved=True)


class MemoryPair:
    """Replay the two iPerf3 event streams through the real client supervisor."""

    address = LINK.peer_ip

    def __init__(self, settings, scenario="healthy", fault=""):
        self.settings, self.case, self.fault = settings, FIXTURES["cases"][scenario], fault
        self.replies = deque()
        self.steps = []
        self.now = 0
        self.stop, self.close, self.check = Mock(), Mock(), Mock()

    def send(self, frame, *, timeout):
        kind = frame["type"]
        if kind == "plan" and self.fault == "plan":
            self.replies.append(frame | {"data": {}})
        elif kind in ("plan", "verdict"):
            self.replies.append(frame)
        elif kind == "arm":
            self.step = frame["step"]
            self.replies.append(frame | {"type": "ready"})

    def receive(self, timeout, *, limit):
        packet = self.replies.popleft()
        if packet["type"] == "pulse":
            self.now += 0.25
        return packet

    def start(self, rate, duration):
        self.steps.append((rate, duration))
        data = fixtures.capture(self.settings, rate, duration, self.case)
        for peer, path in ((False, LINK), (True, LINK.opposite())):
            start = data["start"] | {"connected": [dict(
                local_host=path.local_ip, remote_host=path.peer_ip,
                local_port=LINK.port if peer else 50123, remote_port=50123 if peer else LINK.port)]}
            if peer:
                start["accepted_connection"] = {"host": LINK.local_ip}
                if self.fault == "cookie":
                    start["cookie"] = "foreign"
            if peer == (self.settings.iperf_direction == "upload"):
                rows = data.get("server_output_json", data)["intervals"]
            else:
                upload = replace(self.settings, local="encoder", reverse=False)
                rows = fixtures.capture(upload, rate, duration, self.case)["intervals"]
                if self.fault == "overrun":
                    rows[0]["sum"]["bytes"] *= 2
            end = data["end"]
            if peer:
                key = "sum_received" if self.settings.iperf_direction == "upload" else "sum_sent"
                end = {key: dict(end[key])} if key in end else {}
                if self.fault == "old-peer":
                    end = {}
                if self.fault == "peer-total":
                    end[key]["bytes"] -= 1200
                if self.fault in ("boundary", "short-count"):
                    rows[0]["sum"]["bytes"] -= 1200 * (1 if self.fault == "boundary" else duration + 1)
            events = [dict(event="start", data=start),
                      *(dict(event="interval", data=row) for row in rows),
                      dict(event="end", data=end)]
            if duration == 5 and self.fault == "final-send":
                # Flow 0.6.7 reverse sender can snapshot just before its final write.
                last = events[-2]["data"]["sum"]
                last.update(packets=last["packets"] + 1, bytes=last["bytes"] + 1200)
                end["sum_sent"].update(seconds=5.000709, packets=5210, bytes=5210 * 1200)
                if not peer:
                    end["sum_received"].update(seconds=5.000647, packets=5209, bytes=5209 * 1200)
            if peer and self.fault == "silent":
                self.replies.append(dict(step=self.step, type="event", data=events[0]))
                self.replies.extend(dict(step=self.step, type="pulse", data=None) for _ in range(12))
            elif peer:
                self.replies.extend(dict(step=self.step, type="event", data=e) for e in events)
                self.replies.append(dict(step=self.step, type="done", data=None))
            else:
                self.events = events

    def poll(self):
        return self.events, True


class JobTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen",
                     "psutil.net_if_addrs", "psutil.net_if_stats"):
            blocked = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(blocked.assert_not_called)
        self.snapshot = self.enterContext(patch.object(flow_path, "snapshot", return_value=ADAPTER))
        self.route = self.enterContext(patch.object(flow_path, "route", return_value=LINK.local_ip))
        self.join = self.enterContext(patch.object(live, "join"))
        self.job = jobs.Job(BINARY, ADAPTER.name, Mock(), reviewed=ADAPTER)
        self.plan = av.Settings()

    def pair(self, scenario="healthy", fault=""):
        # Replace only the outer checks and the test endpoints. The real
        # transport and process offline holds stay in force throughout.
        self.enterContext(patch.object(jobs, "flow_engine"))
        self.enterContext(patch.object(jobs, "safety"))
        self.peer = MemoryPair(self.plan, scenario, fault)
        self.join.return_value = self.peer
        self.enterContext(patch.object(live, "_prepare", return_value=(self.plan, self.peer)))
        result = self.job.run(self.plan, **OPTIONS)
        self.peer.close.assert_called_once()
        self.assertEqual(self.peer.stop.call_count, len(self.peer.steps))
        raw = json.dumps(result).encode()
        self.assertNotIn(INVITE.encode(), raw)
        self.assertNotIn(b"cookie", raw)
        self.assertEqual(loads(raw), result)
        return result

    def test_hold_or_missing_consent_never_touches_adapter(self):
        with self.assertRaisesRegex(ValueError, "offline"):
            self.job.run(self.plan, **OPTIONS)
        for approval in (False, 1, None):
            job = jobs.Job(BINARY, ADAPTER.name, Mock(), reviewed=ADAPTER)
            with self.assertRaisesRegex(ValueError, "maintenance"):
                job.run(self.plan, **(OPTIONS | {"approved": approval}))
        self.snapshot.assert_not_called()
        self.route.assert_not_called()
        self.join.assert_not_called()

    def test_stop_and_one_use_only_even_in_simulation(self):
        self.job.emit.side_effect = lambda *_: self.job.cancel()
        result = self.job.run(self.plan, approved=True, scenario="healthy")
        self.assertEqual((result["source"], result["outcome"], result["load_s"]),
                         ("simulated", "cancelled", 0))
        with self.assertRaisesRegex(ValueError, "fresh"):
            self.job.run(self.plan, approved=True, scenario="healthy")
        self.snapshot.assert_not_called()
        self.join.assert_not_called()

    def test_forward_with_remote_receiver_and_late_stop(self):
        result = self.pair()
        self.assertEqual(result["recommended_mbps"], 404)
        self.assertEqual(self.peer.steps, [(500, 5), (500, 30)])
        self.assertEqual(result["measurement"]["supervised_by"], "peer")
        self.job.cancel("Adapter changed.")
        late = self.job.finalise(result)
        self.assertEqual(late["trials"], result["trials"])
        self.assertIsNone(late["recommended_mbps"])
        self.assertEqual(loads(json.dumps(late).encode()), late)

    def test_forward_with_local_receiver(self):
        self.plan = replace(self.plan, local="decoder")
        result = self.pair()
        self.assertEqual(result["measurement"]["supervised_by"], "client")
        self.assertEqual(result["recommended_mbps"], 404)

    def test_reverse_final_write_never_inflates_received_bytes(self):
        self.plan = av.Settings(local="decoder", profile="custom", bitrate_mbps=8, ceiling_mbps=10)
        result = self.pair(fault="final-send")
        probe = result["trials"][0]
        self.assertEqual(probe["status"], "clean")
        self.assertIn("0.062 ms longer", probe["reason"])
        self.assertAlmostEqual(probe["receiver_mbps"], 5209 * 9600 / 5.000647 / 1e6)
        self.assertEqual(result["recommended_mbps"], 8)

    def test_peer_totals_required_even_when_samples_are_close(self):
        self.plan = av.Settings(local="decoder", profile="custom", bitrate_mbps=8, ceiling_mbps=10)
        result = self.pair(fault="boundary")
        self.assertIn("1200 B less", result["trials"][0]["reason"])
        self.assertEqual(result["recommended_mbps"], 8)
        for fault in ("short-count", "peer-total", "old-peer"):
            with self.subTest(fault=fault):
                self.job = jobs.Job(BINARY, ADAPTER.name, Mock(), reviewed=ADAPTER)
                result = self.pair(fault=fault)
                self.assertEqual(result["outcome"], "inconclusive")
                self.assertIsNone(result["recommended_mbps"])
                self.assertEqual(self.peer.steps, [(10, 5)])

    def test_bad_peer_or_pacing_never_retries(self):
        for fault, expected in (("cookie", "inconclusive"), ("overrun", "stopped")):
            with self.subTest(fault=fault):
                self.job = jobs.Job(BINARY, ADAPTER.name, Mock(), reviewed=ADAPTER)
                result = self.pair(fault=fault)
                self.assertEqual(result["outcome"], expected)
                self.assertIsNone(result["recommended_mbps"])
                self.assertEqual(self.peer.steps, [(500, 5)])

    def test_different_peer_plan_never_arms(self):
        with self.assertRaisesRegex(ValueError, "plans differ"):
            self.pair(fault="plan")
        self.peer.close.assert_called_once()
        self.assertFalse(self.peer.steps)

    def test_receiver_guard_stops_after_two_seconds(self):
        result = self.pair(scenario="sustained")
        self.assertEqual((result["outcome"], result["load_s"]), ("stopped", 2))
        self.assertEqual(self.peer.steps, [(500, 5)])

    def test_heartbeats_cannot_replace_receiver_intervals(self):
        with patch.object(live, "time") as clock:
            clock.monotonic.side_effect = lambda: self.peer.now
            result = self.pair(fault="silent")
        self.assertEqual(result["outcome"], "inconclusive")
        self.assertIn("Receiver feedback missing", result["reason"])
        self.assertEqual(self.peer.steps, [(500, 5)])

    def test_stop_during_measurement_releases_owner(self):
        def progress(key, message):
            if "received" in message:
                self.job.cancel("Closing PiNT.")
        self.job.emit.side_effect = progress
        result = self.pair()
        self.assertEqual((result["outcome"], result["reason"]), ("cancelled", "Closing PiNT."))
        self.assertEqual(self.peer.steps, [(500, 5)])

    def test_link_loss_while_joining_cancels_once(self):
        def waiting(*args, **kwargs):
            self.snapshot.return_value = replace(ADAPTER, up=False)
            self.assertTrue(kwargs["cancel"].wait(2))
            raise ValueError("Pairing cancelled.")
        self.join.side_effect = waiting
        with self.assertRaisesRegex(ValueError, "link changed"):
            self.pair()
        self.join.assert_called_once()
        self.assertFalse(self.peer.steps)

    def test_replacement_before_start_or_lost_route_at_end(self):
        self.snapshot.return_value = replace(ADAPTER, mac="001122334466")
        with self.assertRaisesRegex(ValueError, "Adapter"):
            self.pair()
        self.join.assert_not_called()
        self.snapshot.return_value = ADAPTER
        self.job = jobs.Job(BINARY, ADAPTER.name, Mock(), reviewed=ADAPTER)
        self.route.side_effect = [LINK.local_ip, LINK.local_ip, "192.0.2.11"]
        result = self.pair()
        self.assertIn("route", result["reason"])
        self.assertIsNone(result["confirmed_payload_mbps"])

    def test_sleep_with_same_adapter_invalidates_result(self):
        with patch.object(jobs, "time", side_effect=[100, 100, 110]):
            result = self.pair()
        self.assertIn("interrupted", result["reason"])
        self.assertIsNone(result["recommended_mbps"])

    def test_capabilities_binding_pacing_and_single_direction(self):
        engine = jobs.Engine(BINARY.path, BINARY.version, BINARY.options)
        for local in ("encoder", "decoder"):
            for reverse in (False, True):
                plan = replace(self.plan, local=local, reverse=reverse)
                args = iperf.command(engine, plan, LINK, False, ADAPTER.name, 500, 5)
                self.assertEqual("-R" in args, (local == "decoder") != reverse)
                self.assertTrue({"-u", "-4", "--json-stream", "--forceflush"} <= set(args))
                self.assertFalse({"-P", "--bidir", "--get-server-output"} & set(args))
                for flag, value in (("-B", LINK.local_ip), ("-b", "500000000"), ("-l", "1200"),
                                    ("--pacing-timer", "1000"), ("-i", "1")):
                    self.assertEqual(args[args.index(flag) + 1], value)
        for flag in ("-u", "--pacing-timer", "--json-stream", "--connect-timeout"):
            with self.assertRaises(ValueError):
                iperf.command(replace(engine, flags=engine.flags - {flag}), self.plan,
                              LINK, False, ADAPTER.name, 500, 5)

    def test_pairing_polls_stop_during_connect_and_tls(self):
        for stage in ("connect", "tls"):
            with self.subTest(stage=stage), patch.object(transport, "select") as poll:
                stop = jobs.Event()
                sock = Mock()
                sock.connect_ex.return_value = errno.EINPROGRESS
                sock.do_handshake.side_effect = ssl.SSLWantReadError()

                def wait(read, write, errors, delay):
                    self.assertLessEqual(delay, 0.025)
                    stop.set()
                    return [], [], []

                poll.select.side_effect = wait
                deadline = jobs.monotonic() + 1
                with self.assertRaisesRegex(ValueError, "cancelled"):
                    if stage == "connect":
                        transport._bound_connect(sock, LINK.local_ip,
                                                 (LINK.peer_ip, LINK.control_port), stop, deadline)
                    else:
                        transport._handshake(sock, stop, deadline)
                poll.select.assert_called_once()
                if stage == "connect":
                    sock.bind.assert_called_once_with((LINK.local_ip, 0))
                    sock.connect_ex.assert_called_once()

    def test_stop_is_clean_when_iperf3_exits_just_before_the_forced_stop(self):
        child, group = Mock(pid=4321), Mock(side_effect=[None, PermissionError(1, "Operation not permitted")])
        child.wait.side_effect = subprocess.TimeoutExpired("iperf3", 0.4)
        child.poll.side_effect = lambda: 1 if group.call_count == 2 else None
        proc = process.Managed(["example"], Mock(), limit=1024)
        proc.child, proc.readers = child, [Mock()]
        proc.readers[0].is_alive.return_value = False
        with patch.object(flow_engine.os, "name", "posix"), patch.object(
                flow_engine.os, "killpg", group, create=True), patch.object(
                flow_engine.signal, "SIGKILL", 9, create=True):
            proc.stop()
        self.assertEqual(group.call_count, 2)
        child.kill.assert_not_called()
        proc.readers[0].join.assert_called_once()
        child.stderr.close.assert_called_once()

    def test_stop_drains_reader_and_closes_unstarted_pipe_after_partial_launch(self):
        child = Mock()
        owner = object.__new__(iperf.Iperf)
        proc = owner.process = process.Managed(["example"], Mock(), limit=1024)
        proc.child = child
        proc.readers = [Mock()]
        proc.readers[0].is_alive.return_value = False
        with patch.object(flow_engine, "_shutdown") as stop:
            owner.stop()
            owner.stop()
        stop.assert_called_once_with(child, None)
        proc.readers[0].join.assert_called_once()
        child.stderr.close.assert_called_once()
        self.assertIsNone(owner.process)
