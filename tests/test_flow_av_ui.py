"""Headless AV control, history and export checks. No display, sockets or helper needed."""

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from openpyxl import load_workbook

from exporter import export_xlsx
from gui.flow_av import AVPanel, _LIVE, _QUICK, _REVERSE
from gui.flow_tab import FlowTab
from network import av, flow_engine, flow_exchange, flow_path
from network.av import evidence, live
from network.flow_av_job import Job
from network.flow_av_records import AVRecord
from session import SessionManager
from test_flow_ui import build_controls

EXAMPLES = Path(av.__file__).parent / "v1" / "examples"
SOURCE = flow_path.Snapshot("Lab", ("192.0.2.1",), True, mac="001122334455")
LINK = live.Link(SOURCE.addresses[0], "192.0.2.2")
INVITATION = "a" * 64 + "." + "b" * 43


def field(value):
    control = Mock()
    control.get.return_value = value
    control.set.side_effect = lambda text: setattr(control.get, "return_value", text)
    control.deselect.side_effect = lambda: control.set(False)
    control.delete.side_effect = lambda *_: control.set("")
    return control


def panel(tab):
    ui = AVPanel.__new__(AVPanel)
    ui.tab, ui.page = tab, Mock()
    ui.plan, ui.snapshot = None, SOURCE
    for key in ("setup review running result preview warning approval_label active_title active_plan "
                "progress history_btn adapter engine findings verdict origin detail detail_toggle").split():
        setattr(ui, key, Mock())
    ui.values = [Mock() for _ in range(3)]
    ui.panel = ui.setup
    for name, value in dict(kind=_LIVE, source=LINK.local_ip, peer=LINK.peer_ip, data_port="5201",
                            control_port="5212", invite=INVITATION, mode=_QUICK, position="Encoder",
                            direction="Encoder → decoder", ceiling="940", reserve="15", approve=False,
                            profile=av.PROFILES["adaptive-1080p60"], bitrate="400",
                            case=av.SCENARIOS["healthy"], history="").items():
        setattr(ui, name, field(value))
    return ui


class AVControls(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        for name in ("socket.socket.__init__", "socket.getaddrinfo", "subprocess.Popen",
                     "network.av.live.run_client", "network.flow_engine.discover"):
            blocked = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(blocked.assert_not_called)
        self.enterContext(patch.object(FlowTab, "_build", build_controls))
        self.enterContext(patch("gui.flow_tab.path.snapshot", return_value=SOURCE))
        self.session = SessionManager()
        state = SimpleNamespace(session=self.session, selected_iface="Lab", flow_busy=False,
                                attachment=Mock(active=False))
        self.checking, self.period = Mock(return_value=False), Mock()
        self.tab = FlowTab(Mock(), Mock(), state, Mock(), Mock(return_value=False), Mock(),
                           tap_checking=self.checking, av_period=self.period)
        self.addCleanup(self.tab.stop_workers)
        self.tab._av = self.ui = panel(self.tab)
        self.tab._binary = flow_engine.Engine("/example/iperf3", "3.22.2", True)
        self.tab._visit("AV")

    def permit_ui_only(self):
        # Live code remains disabled at every transport and process boundary.
        self.enterContext(patch.object(self.ui, "held", return_value=False))
        engine = self.enterContext(patch("gui.flow_tab.engine", wraps=flow_engine))
        engine.offline.return_value = False
        self.enterContext(patch.object(self.tab, "_refresh_sources"))

    def finish(self):
        worker = self.tab._worker
        worker.join(3)
        self.assertFalse(worker.is_alive())
        self.tab._tick()
        self.assertFalse(self.tab.state.flow_busy)

    def test_hold_and_rejected_plans_cannot_start(self):
        with patch.object(self.tab, "_launch") as launch:
            self.tab._begin()
            self.assertIsNone(self.ui.plan)
            self.permit_ui_only()
            for name, bad in (("peer", "224.0.0.1"), ("data_port", "5212"), ("ceiling", "941"),
                              ("reserve", "91"), ("invite", ""), ("source", "192.0.2.40")):
                with self.subTest(name=name):
                    control = getattr(self.ui, name)
                    good = control.get()
                    control.set(bad)
                    self.tab._begin()
                    self.assertIsNone(self.ui.plan)
                    control.set(good)
            launch.assert_not_called()

    def test_review_is_specific_to_plan_and_checks_tap_again_at_start(self):
        self.permit_ui_only()
        with patch.object(self.tab, "_launch") as launch:
            self.checking.return_value = True
            self.tab._begin()
            self.assertIsNone(self.ui.plan)
            self.checking.return_value = False
            self.tab._begin()
            text = self.ui.preview.configure.call_args.kwargs["text"]
            for item in ("500 Mbps", "529.2 Mbps", "70 s load", "240 s", "encoder → decoder"):
                self.assertIn(item, text)
            self.assertNotIn(INVITATION, text + repr(self.ui.plan))
            self.tab._begin()  # Without consent.
            self.ui.approve.set(True)
            self.ui.ceiling.set("410")
            self.tab._begin()
            self.assertFalse(self.ui.approve.get())
            self.assertIn("cannot prove", self.ui.plan.describe())
            self.ui.approve.set(True)
            self.checking.return_value = True
            self.tab._begin()
            launch.assert_not_called()
            self.tab.on_interface_changed()
            self.assertFalse(self.ui.approve.get())
            self.assertFalse(self.ui.invite.get())
            self.assertIsNone(self.ui.plan)
            self.period.assert_not_called()

    def start_waiting(self):
        self.permit_ui_only()
        started = Event()

        def hold(job, settings, **kwargs):
            started.set()
            if not job.stop.wait(3):
                raise AssertionError("Expected cancellation")
            raise ValueError(job.reason)

        self.run_mock = self.enterContext(patch.object(Job, "run", autospec=True, side_effect=hold))
        self.tab._begin()
        self.ui.approve.set(True)
        self.tab._begin()
        self.assertTrue(started.wait(1))
        self.assertTrue(self.tab.state.flow_busy)
        self.assertEqual(self.tab._mode, "AV")
        self.period.assert_called_once_with(True)
        self.assertFalse(self.ui.approve.get())
        self.assertFalse(self.ui.invite.get())
        self.tab._begin()
        self.run_mock.assert_called_once()

    def test_adapter_change_stops_and_holds_exclusion_until_teardown(self):
        self.start_waiting()
        self.tab.state.selected_iface = "Spare"
        self.tab.on_interface_changed()
        self.assertTrue(self.tab.state.flow_busy)
        self.assertIn("Adapter changed", self.tab._job.reason)
        self.finish()
        self.assertEqual(self.period.call_args_list, [call(True), call(False)])
        self.assertEqual(self.session.av_runs, [])

    def test_exit_drains_before_closing_period(self):
        self.start_waiting()
        job, worker = self.tab._job, self.tab._worker
        self.tab.shutdown()
        self.assertTrue(job.stop.is_set())
        self.assertFalse(worker.is_alive())
        self.assertFalse(self.tab.state.flow_busy)
        self.assertEqual(self.period.call_args_list, [call(True), call(False)])

    def test_simulated_run_stops_and_history_clears(self):
        self.ui.kind.set("Simulation")
        self.tab._begin()
        self.ui.approve.set(True)
        self.tab._begin()
        self.tab._stop_active()
        self.finish()
        self.period.assert_not_called()
        record, = self.session.av_runs
        self.assertEqual(record.document["outcome"], "cancelled")
        self.assertIsNone(record.document["recommended_mbps"])
        self.assertFalse(self.session.flow_runs)
        self.assertEqual(self.ui.selected, record)
        self.session.clear()
        self.assertFalse(self.session.has_data())
        self.assertIsNone(self.ui.selected)
        self.assertIsNone(self.ui.plan)

    def test_clear_during_run_discards_late_result(self):
        self.ui.kind.set("Simulation")
        self.tab._begin()
        self.ui.approve.set(True)
        self.tab._begin()
        self.session.clear()
        self.finish()
        self.assertFalse(self.session.has_data())
        self.assertIs(self.ui.panel, self.ui.setup)

    def test_import_from_results_keeps_original_and_never_arms_test(self):
        self.tab._visit("Results")
        path = EXAMPLES / "edge-result.json"
        with patch("gui.flow_tab.filedialog.askopenfilename", return_value=str(path)):
            self.tab._import()
            self.finish()
        self.assertEqual(self.tab._view, "AV")
        self.assertIs(self.ui.panel, self.ui.result)
        self.assertEqual(self.ui.mode.get(), _QUICK)
        self.assertFalse(self.ui.approve.get())
        self.assertFalse(self.ui.invite.get())
        with TemporaryDirectory() as folder:
            name = Path(folder) / "roundtrip.json"
            with patch("gui.flow_av.filedialog.asksaveasfilename", return_value=str(name)):
                self.ui.save()
                self.assertEqual(name.read_bytes(), path.read_bytes())
                self.ui.save(text=True)
                self.assertIn("origin unverified", name.read_text())
        with patch("gui.flow_av.widgets.copy_to_clipboard") as copy:
            self.ui.copy()
            self.assertIn("485 Mbps", copy.call_args.args[1])

    def test_custom_and_fixed_direction_budget_and_limits(self):
        self.ui.kind.set("Simulation")
        self.ui.mode.set("Stepped search")
        self.ui.direction.set(_REVERSE)
        self.ui.position.set("Decoder")
        for profile, low in (("custom", 1), ("fixed", 200)):
            self.ui.profile.set(av.PROFILES[profile])
            for number in (low - 1, 951):
                self.ui.bitrate.set(str(number))
                with self.assertRaises(ValueError):
                    self.ui.read()
            self.ui.bitrate.set(str(low))
            review = self.ui.read()
            self.assertEqual(review.settings.target, low)
            self.assertEqual(review.settings.iperf_direction, "upload")
            self.assertIn("175 s load", review.describe())
            self.assertIn("Reverse evidence only", review.describe())


class AVFiles(unittest.TestCase):
    def test_stock_shaped_flow_examples(self):
        for fixture, direction, rate, status in (("burst", "upload", 500, "borderline"),
                                                 ("ceiling", "download", 735, "clean")):
            raw = json.loads((EXAMPLES / (fixture + "-probe.json")).read_bytes())
            trial = evidence.assess(raw, direction, "probe", rate, 5)
            self.assertEqual(trial["status"], status)
            self.assertEqual(trial["requested_mbps"], rate)
            self.assertIsNotNone(trial["worst_interval"])

    def test_mixed_workbook_preserves_flow_results_and_numeric_av_trials(self):
        source = Path(__file__).parent / "fixtures" / "flow-04-offline-example.json"
        session = SessionManager()
        session.add_flow(flow_exchange.load(source, allow_av=True), 0)
        edge = av.simulate(av.example_settings("edge"), "edge", approved=True)
        item = AVRecord.measured(edge, 30, "")
        self.assertEqual(AVRecord.read(item.original).document, edge)
        self.assertFalse(session.add_av(item, 1))
        session.add_av(item, 0)
        self.assertEqual(session.total_entries(), 2)
        with TemporaryDirectory() as folder:
            book = Path(folder) / "report.xlsx"
            export_xlsx(session, book)
            wb = load_workbook(book)
            self.addCleanup(wb.close)
            self.assertEqual(wb["PiNT Flow"].max_row, 3)
            names, *data = wb["AV video path"].values
            self.assertEqual(len(data), 9)
            rows = [dict(zip(names, row, strict=True)) for row in data]
            self.assertEqual(rows[-1]["Source"], "SIMULATED")
            self.assertEqual(rows[-1]["Working Mbps"], 400)
            self.assertEqual(rows[-1]["Flow v1 working Mbps"], 485)
            self.assertEqual(rows[-1]["Receiver Mbps"], 600)
            self.assertAlmostEqual(rows[-2]["Worst loss %"], 0.07954249352)
            self.assertEqual(rows[-2]["Worst lost packets"], 58)
            self.assertEqual(rows[-2]["Status"], "borderline")
            self.assertEqual(rows[-2]["Phase"], "repeat")
