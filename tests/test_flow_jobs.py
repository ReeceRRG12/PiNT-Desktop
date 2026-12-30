"""No traffic. Simulated route, capture and in-flight adapter changes."""
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch
import unittest
from uuid import uuid4

from gui.flow_tab import FlowTab
from network import flow_engine as engine, flow_exchange, flow_path as path
from network.flow_records import Leg, Run
from network.flow_jobs import Job, Plan, Review, prepare
from pint import PiNTApp

LINK = path.Snapshot("en4", ("192.0.2.10",), True, 1000, "Full", "001122334455")
SOURCE = LINK.addresses[0]
TARGET = "192.0.2.5"
BINARY = engine.Engine("/local/iperf3", "3.22", False, frozenset("-c -4 -J -t -B -R -p -s".split()))
DEVICE_BINARY = replace(BINARY, options=BINARY.options | {"--bind-dev"})
PLAN = Plan(TARGET, 5201, SOURCE)


class JobTests(unittest.TestCase):
    def setUp(self):
        self.fresh_link = replace(LINK, utc=path.Snapshot().utc)
        self.attach = path.Attachment()
        self.job = Job(BINARY, "en4", self.attach, Mock())
        self.endpoint = str(uuid4())
        self.review = Review(PLAN, LINK, TARGET, SOURCE)
        self.snapshot = self.enterContext(patch.object(path, "snapshot", return_value=LINK))
        self.route = self.enterContext(patch.object(path, "route", return_value=SOURCE))
        self.launch = self.enterContext(patch.object(engine, "run", return_value=engine.Outcome("completed")))
        self.enterContext(patch("network.flow_jobs.parse_leg", side_effect=lambda _, direction:
                                Leg(direction=direction, protocol="TCP", local=SOURCE, remote=TARGET)))

    def test_preparation_pins_candidates_without_probe_or_fallback(self):
        with patch.object(path, "resolve", return_value=[TARGET, "192.0.2.6", "::1"]):
            options = prepare(BINARY, "en4", PLAN)
            self.assertEqual([r.destination for r in options], [TARGET, "192.0.2.6"])
            with self.assertRaises(ValueError):
                prepare(BINARY, "en4", replace(PLAN, source="192.0.2.3"))
        self.launch.assert_not_called()

    def test_parallel_udp_warns_before_load_and_on_timeout_without_retry(self):
        binary = replace(BINARY, options=BINARY.options | {"-u", "-P", "-b"})
        plan = replace(PLAN, protocol="UDP", streams=2)
        self.assertIn("one UDP stream", plan.describe())
        self.assertNotIn("Windows server", replace(plan, streams=1).describe())
        self.assertNotIn("Windows server", replace(plan, protocol="TCP").describe())
        self.launch.return_value = engine.Outcome("expired", "Test timed out.")
        result = Job(binary, "en4", self.attach, Mock()).client(
            replace(self.review, plan=plan), self.endpoint)
        self.launch.assert_called_once()
        args = self.launch.call_args.args[0]
        self.assertEqual(args[args.index("-P") + 1], "2")
        self.assertEqual(result.status, "failed")
        self.assertIn("one UDP stream", flow_exchange.summary(result))
        self.assertIsNone(result.legs[0].receiver_mbps)

    @patch("sys.platform", "darwin")
    def test_mac_two_adapters_use_same_reviewed_device_for_both_legs(self):
        # The unscoped route prefers a different adapter on the same subnet.
        self.route.side_effect = lambda host, port, *, device: SOURCE if device == "en4" else "192.0.2.20"
        review, = prepare(DEVICE_BINARY, "en4", PLAN)
        self.assertEqual(review.device, "en4")
        self.assertIn("Device bind   en4", review.describe())
        self.assertFalse(review.warning())
        job = Job(DEVICE_BINARY, "en4", self.attach, Mock())
        result = job.client(review, self.endpoint)
        self.assertEqual(result.status, "completed")
        self.assertTrue(all(leg.context["verified"] for leg in result.legs))
        self.assertGreaterEqual(self.route.call_count, 5)  # Review and before/after each leg.
        self.assertEqual(self.launch.call_count, 2)
        for invocation in self.launch.call_args_list:
            args = invocation.args[0]
            self.assertEqual(args[args.index("-B") + 1], SOURCE)
            self.assertEqual(args[args.index("--bind-dev") + 1], "en4")

    @patch("sys.platform", "darwin")
    def test_mac_scoped_route_must_be_available_and_match(self):
        self.route.return_value = ""
        with self.assertRaisesRegex(ValueError, "No route via en4"):
            prepare(DEVICE_BINARY, "en4", PLAN)
        self.route.return_value = "192.0.2.20"
        review, = prepare(DEVICE_BINARY, "en4", PLAN)
        self.assertIn("differs", review.warning())
        job = Job(DEVICE_BINARY, "en4", self.attach, Mock())
        self.assertEqual(job.client(review, self.endpoint).status, "cancelled")
        self.launch.assert_not_called()

    @patch("sys.platform", "darwin")
    def test_mac_scoped_route_loss_stops_watcher(self):
        review, = prepare(DEVICE_BINARY, "en4", PLAN)
        self.route.return_value = ""
        tick = Mock()
        tick.wait.side_effect = [False, True]
        job = Job(DEVICE_BINARY, "en4", self.attach, Mock())
        job._watch(tick, LINK, SOURCE, review)
        self.route.assert_called_with(TARGET, PLAN.port, device="en4")
        self.assertTrue(job.stop.is_set())

    def test_plain_engine_other_platform_and_os_route_stay_unscoped(self):
        for platform, binary, source in (("darwin", BINARY, SOURCE),
                                         ("win32", DEVICE_BINARY, SOURCE),
                                         ("darwin", DEVICE_BINARY, "")):
            with self.subTest(platform=platform, source=source), patch("sys.platform", platform):
                review, = prepare(binary, "en4", replace(PLAN, source=source))
                self.assertFalse(review.device)
                job = Job(binary, "en4", self.attach, Mock())
                self.assertEqual(job.client(review, self.endpoint).status, "completed")
                self.route.assert_called_with(TARGET, PLAN.port, device="")
                args = self.launch.call_args.args[0]
                self.assertNotIn("--bind-dev", args)
                self.assertEqual("-B" in args, bool(source))

    def test_mismatch_requires_explicit_route_and_loses_port_association(self):
        self.attach.record(self.fresh_link, dict(name="Switch", protocol="LLDP", port="1"))
        self.route.return_value = "192.0.2.20"
        review, = prepare(BINARY, "en4", PLAN)
        self.assertIn("differs", review.warning())
        self.job.client(review, self.endpoint)
        self.launch.assert_not_called()
        self.snapshot.reset_mock()
        self.snapshot.return_value = replace(LINK, counters={"dropin": 8})
        review, = prepare(BINARY, "en4", replace(PLAN, source=""))
        self.assertNotIn("en4", review.describe())
        job = Job(BINARY, "en4", self.attach, Mock())
        result = job.client(review, self.endpoint)
        self.assertEqual(result.status, "completed")
        self.assertNotIn("-B", self.launch.call_args.args[0])
        self.assertEqual(result.adapter, "")
        self.snapshot.assert_not_called()
        self.assertNotIn("link unchanged", flow_exchange.summary(result, redacted=True))
        for leg in result.legs:
            self.assertFalse(leg.context["verified"])
            self.assertEqual(leg.context["route"], "192.0.2.20")
            for key in ("switch", "adapter", "link_mbps", "link_up", "dropin", "link_changed"):
                self.assertNotIn(key, leg.context)

    def test_os_route_watches_route_but_ignores_unused_adapter(self):
        review, = prepare(BINARY, "en4", replace(PLAN, source=""))
        self.snapshot.return_value = replace(LINK, up=False, addresses=())
        self.route.side_effect = [SOURCE, "192.0.2.20"]
        tick = Mock()
        tick.wait.side_effect = [False, False, True]
        self.job._watch(tick, review.link, "", review)
        self.assertTrue(self.job.stop.is_set())
        self.assertEqual(self.route.call_count, 3)
        self.snapshot.assert_not_called()

    def test_previously_verified_leg_survives_cable_loss_between_legs(self):
        self.attach.record(self.fresh_link, dict(name="Switch", protocol="LLDP", port="1"))
        down = replace(LINK, up=False, addresses=())
        self.snapshot.side_effect = [LINK, LINK, down, down]
        result = self.job.client(self.review, self.endpoint)
        self.assertEqual(result.status, "partial")
        self.assertEqual(result.legs[0].context["switch"], "Switch")
        self.assertTrue(result.legs[1].context["link_changed"])
        self.assertNotIn("switch", result.legs[1].context)
        self.launch.assert_called_once()

    def test_own_ethernet_address_cannot_verify_a_switch_path(self):
        self.attach.record(self.fresh_link, dict(name="Switch", protocol="LLDP", port="1"))
        review, = prepare(BINARY, "en4", replace(PLAN, host=SOURCE, direction="upload"))
        self.assertIn("second device", review.warning())
        with patch("network.flow_jobs.parse_leg", return_value=Leg(
                direction="upload", protocol="TCP", local=SOURCE, remote=SOURCE)):
            result = self.job.client(review, self.endpoint)
        self.assertEqual(result.status, "completed")
        leg, = result.legs
        self.assertFalse(leg.context["verified"])
        self.assertNotIn("switch", leg.context)
        self.assertNotIn("link_mbps", leg.context)
        self.assertIn("second device", flow_exchange.summary(result))

    def test_route_changes_during_first_leg_suppress_second(self):
        self.route.side_effect = [SOURCE, "192.0.2.20"]
        result = self.job.client(self.review, self.endpoint)
        self.assertEqual(result.status, "partial")
        self.assertTrue(result.legs[0].context["link_changed"])
        self.assertFalse(result.legs[0].context["verified"])
        self.launch.assert_called_once()

    def test_server_loss_or_hardware_replacement_stops_owned_job(self):
        for after in (replace(LINK, addresses=()), replace(LINK, mac="001122334466")):
            job = Job(BINARY, "en4", self.attach, Mock())
            self.snapshot.return_value = after
            tick = Mock()
            tick.wait.side_effect = [False, True]
            job._watch(tick, LINK, SOURCE, None)
            self.assertTrue(job.stop.is_set())
        self.snapshot.return_value = replace(LINK, addresses=())
        with self.assertRaises(ValueError):
            self.job.serve(SOURCE, 5201, False)
        self.launch.assert_not_called()


class CallbackTests(unittest.TestCase):
    def test_hidden_busy_or_closing_start_cannot_launch(self):
        tab = FlowTab.__new__(FlowTab)
        tab._closing = False
        tab._pending, tab._review = "", None
        tab._view, tab._native_live = "Native", True
        tab._setup = Mock()
        tab.state = SimpleNamespace(flow_busy=False)
        tab._parent = Mock()
        tab._new_job = Mock()
        tab._parent.winfo_ismapped.return_value = False
        tab._begin()
        tab._parent.winfo_ismapped.return_value = True
        tab.state.flow_busy = True
        tab._begin()
        tab.state.flow_busy = False
        tab._closing = True
        tab._begin()
        tab._setup.submit.assert_not_called()
        tab._new_job.assert_not_called()
        tab._closing = False
        tab._begin()
        tab._setup.submit.assert_called_once_with()

    def test_same_cancelled_and_changed_picker(self):
        app = PiNTApp.__new__(PiNTApp)
        app.root = app._adapter = Mock()
        app._state = SimpleNamespace(selected_iface="en4", adapter_generation=0)
        app._listener_tab = Mock()
        app._flow_tab, app._monitor_tab, app._arp_tab, app._tap_tab = Mock(), Mock(), Mock(), Mock()
        with patch("pint.get_iface_display"), patch("pint.InterfacePicker") as picker:
            for result, cancelled in ((None, True), ("en4", False), ("en3", False)):
                picker.return_value = SimpleNamespace(result=result, cancelled=cancelled)
                app._change_interface()
        app._flow_tab.on_interface_changed.assert_called_once()
        app._monitor_tab._stop.assert_called_once()
        app._arp_tab.on_interface_changed.assert_called_once()
        app._listener_tab.on_interface_changed.assert_called_once()
        app._tap_tab.on_interface_changed.assert_called_once()
        self.assertEqual(app._state.adapter_generation, 1)

    def test_clear_during_job_rejects_stale_card_and_terminal_update(self):
        tab = FlowTab.__new__(FlowTab)
        tab._epoch, tab._job_epoch, tab._generation = 2, 1, 5
        tab._pending, tab._job, tab.state, tab.session = "client", Mock(), Mock(), Mock()
        tab._controls = tab._indicator = tab._say = Mock()
        tab._progress = MagicMock()
        tab._update_job("leg", Leg())
        tab._finished("done", Run())
        tab.session.add_flow.assert_not_called()
        self.assertEqual(tab._generation, 6)
