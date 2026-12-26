"""Headless Flow engine selection. No file chooser, executable or network."""

import json
import os
from pathlib import Path
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, MagicMock, Mock, patch

from gui.flow_tab import FlowTab, _VIEWS, _page
from network import flow_engine as engine
from network.flow_discovery import Server
from network.flow_exchange import summary
from session import SessionManager


BUNDLED = "/app/engine/iperf3"
LOCAL = "/local/iperf3"


class PretendTabs(dict):
    """The names of the views, by key. It remembers which one was opened."""

    def select(self, key):
        self.chosen = key


def build_controls(tab, parent):
    for name in ("_engine_label _status _start _stop _import_btn _bind _server_port _policy "
                 "_host _port _source _direction _seconds _interval _protocol _streams _rate "
                 "_preview _native_header _native_title _native_note _other _plot _history _again "
                 "_retry _report _format _details _result_tools _overview _result_note _activity _phase").split():
        setattr(tab, name, Mock())
    tab._progress, tab._footer = MagicMock(), Mock()
    tab._tabs = PretendTabs((key, Mock()) for key in _VIEWS)
    tab._pages = {key: Mock() for key in _VIEWS}
    tab._cards = {}
    tab._result_cards = {name: (Mock(), Mock()) for name in ("upload", "download")}
    tab._history.set.side_effect = lambda key: setattr(tab._history.get, "return_value", key)
    with patch("gui.flow_tab._row"), patch("gui.flow_tab._label"), patch(
            "gui.flow_tab._button", side_effect=lambda row, text, callback, **kw: Mock(invoke=callback)):
        tab._engine_settings(parent)  # Client Advanced
        tab._engine_settings(parent)  # Server Advanced


class NavigationTests(unittest.TestCase):
    def test_export_guidance_identifies_both_redacted_controls(self):
        with (patch("gui.flow_tab._row"), patch("gui.flow_tab._field"),
              patch("gui.flow_tab._button"), patch("gui.flow_tab.ctk.CTkFrame"),
              patch("gui.flow_tab.widgets.TextArea"), patch("gui.flow_tab.widgets.wrap_to"),
              patch("gui.flow_tab._rate_cards", return_value=(Mock(), [])),
              patch("gui.flow_tab._label") as label):
            FlowTab._results(Mock(), Mock())
        help_text = label.call_args.args[1]
        self.assertIn("Redacted Flow CSV", help_text)
        self.assertIn("Copy redacted", help_text)
        self.assertIn("Flow CSV and the session workbook", help_text)

    def test_reopening_flow_keeps_the_current_page_mapped(self):
        pages = {name: Mock() for name in ("Client", "Server", "Results")}
        tab = SimpleNamespace(_pages=pages, _tabs=PretendTabs(), _controls=Mock())
        FlowTab._show(tab, "Client")
        FlowTab._show(tab, "Client")
        pages["Client"].pack.assert_called_with(fill="both", expand=True)
        pages["Client"].pack_forget.assert_not_called()
        FlowTab._show(tab, "Server")
        pages["Client"].pack_forget.assert_called_once_with()
        pages["Server"].pack.assert_called_with(fill="both", expand=True)
        self.assertEqual(tab._tabs.chosen, "Server")

    def test_mac_page_contents_stay_hidden_until_the_page_has_a_size(self):
        with patch("gui.flow_tab.widgets.scroll_area"), patch("gui.flow_tab.sys.platform", "darwin"):
            canvas = _page(Mock()).master
        canvas.itemconfigure.assert_called_once_with("all", state="hidden")
        # Keep CTk's own handler, which fits the contents to the width of the page.
        canvas.bind.assert_called_once_with("<Configure>", ANY, add="+")
        canvas.bind.call_args.args[1](Mock())
        canvas.itemconfigure.assert_called_with("all", state="normal")

    def test_windows_page_is_left_alone(self):
        with patch("gui.flow_tab.widgets.scroll_area"), patch("gui.flow_tab.sys.platform", "win32"):
            canvas = _page(Mock()).master
        canvas.itemconfigure.assert_not_called()
        canvas.bind.assert_not_called()


class EngineSelectionTests(unittest.TestCase):
    def setUp(self):
        # Simulate an enabled picker without lifting the underlying engine hold.
        self.ui_engine = self.enterContext(patch("gui.flow_tab.engine", wraps=engine))
        self.ui_engine.offline.return_value = False
        self.choose = self.enterContext(patch("gui.flow_tab.filedialog.askopenfilename", return_value=LOCAL))
        self.probe = self.enterContext(patch.object(self.ui_engine, "probe", side_effect=lambda path, stop:
                                        engine.Engine(path, "3.22.2" if path == BUNDLED else "3.20")))
        self.enterContext(patch.object(FlowTab, "_build", build_controls))
        self.enterContext(patch.object(FlowTab, "_refresh_sources"))

    def start_tab(self, bundled=BUNDLED):
        state = SimpleNamespace(session=SessionManager(), flow_busy=False, selected_iface="en7")
        with patch.object(self.ui_engine, "bundled_path", return_value=bundled), patch.object(
                self.ui_engine, "discover", return_value=bundled) as discover:
            self.tap_checking = Mock(return_value=False)
            tab = FlowTab(Mock(), Mock(), state, Mock(), Mock(), Mock(), tap_checking=self.tap_checking)
            self.assertEqual(tab._view, "Native")
            discover.assert_not_called()
            tab._visit("Client")
            discover.assert_called_once()
            return tab

    def finish_probe(self, tab):
        self.assertEqual(tab._pending, "probe")
        generation, event, result = tab._events.get(timeout=2)
        self.assertEqual(generation, tab._generation)
        tab._finished(event, result)

    def test_bundled_start_uses_ready_engine_without_a_picker(self):
        tab = self.start_tab()
        self.finish_probe(tab)
        self.probe.assert_called_once_with(BUNDLED, tab._cancel_probe)
        tab._engine_label.configure.assert_called_with(text="Bundled iPerf3 3.22.2")
        tab._host.get.return_value = "192.0.2.8"
        tab._port.get.return_value = "5201"
        tab._source.get.return_value = "192.0.2.7"
        tab._options = Mock(return_value={})
        with patch.object(tab, "_launch") as launch:
            tab._begin()
            self.assertEqual(launch.call_args.args[0], "prepare")
        self.choose.assert_not_called()

    def test_tap_check_blocks_iperf3_including_after_client_preparation(self):
        tab = self.start_tab()
        self.finish_probe(tab)
        self.tap_checking.return_value = True
        with patch.object(tab, "_launch") as launch, patch.object(tab, "_new_job") as job:
            for view in ("Client", "Server"):
                tab._view = view
                tab._status.reset_mock()
                tab._begin()
                self.assertIn("Wait for PiNT Tap", tab._status.configure.call_args.kwargs["text"])
            tab._status.reset_mock()
            tab._start_client(Mock())  # The user accepted a review prepared before Tap started.
            self.assertIn("Wait for PiNT Tap", tab._status.configure.call_args.kwargs["text"])
            self.assertFalse(tab.state.flow_busy)
            launch.assert_not_called()
            job.assert_not_called()

    def test_override_and_restore_are_shared_and_locked_while_busy(self):
        tab = self.start_tab()
        self.finish_probe(tab)
        (choose, _), (_, restore) = tab._engine_buttons
        restore.configure.assert_called_with(state="disabled")
        choose.invoke()
        choose.configure.assert_called_with(state="disabled")
        self.finish_probe(tab)
        tab._engine_label.configure.assert_called_with(text="Local iPerf3 3.20")
        restore.configure.assert_called_with(state="normal")
        tab._view = "Server"
        restore.invoke()
        self.finish_probe(tab)
        self.assertEqual(tab._binary.path, BUNDLED)
        tab.state.flow_busy = True
        tab._controls()
        for choose, restore in tab._engine_buttons:
            choose.configure.assert_called_with(state="disabled")
            restore.configure.assert_called_with(state="disabled")

    def test_missing_or_broken_engine_can_be_chosen_from_server(self):
        for bundled in ("", BUNDLED):
            with self.subTest(bundled=bundled):
                self.probe.side_effect = ValueError("Cannot run iPerf3.")
                tab = self.start_tab(bundled)
                if bundled:
                    self.finish_probe(tab)
                    tab._engine_label.configure.assert_called_with(text="iPerf3 unavailable")
                else:
                    self.assertIsNone(tab._engine_buttons[1][1])
                self.assertIsNone(tab._binary)
                self.probe.side_effect = [engine.Engine(LOCAL, "3.20")]
                tab._view = "Server"
                tab._begin()
                self.finish_probe(tab)
                self.assertEqual(tab._binary.path, LOCAL)
                self.assertFalse(tab.state.flow_busy)


class NativeViewTests(unittest.TestCase):
    """Use the actual job queue and SessionManager, without opening a window."""

    def setUp(self):
        self.enterContext(patch.dict(os.environ, PINT_FLOW_OFFLINE="1"))
        for name in ("gui.flow_tab.Job", "gui.flow_tab.prepare", "gui.flow_tab.path.snapshot",
                     "gui.flow_tab.engine.discover", "gui.flow_tab.engine.probe",
                     "gui.flow_tab.filedialog.askopenfilename", "flow.native.run_ip",
                     "flow.native_io.connect", "socket.socket.__init__", "socket.getaddrinfo",
                     "subprocess.Popen"):
            blocked = self.enterContext(patch(name, side_effect=AssertionError(name)))
            self.addCleanup(blocked.assert_not_called)
        self.enterContext(patch.object(FlowTab, "_build", build_controls))
        state = SimpleNamespace(session=SessionManager(), flow_busy=False,
                                selected_iface="en7", attachment=Mock(active=True))
        self.tap_checking = Mock(return_value=False)
        self.tab = FlowTab(Mock(), Mock(), state, Mock(), Mock(), Mock(), tap_checking=self.tap_checking)
        self.addCleanup(self.tab.stop_workers)
        self.tab.on_show()

    def finish(self):
        worker = self.tab._worker
        worker.join(timeout=12)
        self.assertFalse(worker.is_alive())
        self.tab._tick()
        self.assertFalse(self.tab.state.flow_busy)
        self.assertIsNone(self.tab._worker)

    def test_held_stock_controls_and_unavailable_engine_do_nothing(self):
        tab = self.tab
        self.assertEqual(tab._view, "Native")
        self.assertTrue(tab._native_job)
        pending = tab._native_job
        tab._open_setup()
        self.assertIsNone(tab._review)
        for name in ("Client", "Server"):
            tab._visit(name)
            self.assertEqual(tab._view, "Native")
            self.assertEqual(tab._tabs[name].configure.call_args.kwargs["state"], "disabled")
            self.assertIs(tab._native_job, pending)
        tab._choose_engine()
        tab._probe("/ignored")
        tab._start_client(Mock())
        tab._visit("Results")
        with patch("gui.flow_tab.flow_client.availability", return_value="Unavailable"):
            tab._visit("Native")
            tab._begin()
            self.assertEqual(tab._start.configure.call_args.kwargs["state"], "disabled")
        self.assertIsNone(tab._worker)
        self.assertIsNone(tab._binary)

    def test_port_id_details_are_kept_alive_on_every_page(self):
        tab = self.tab
        for tab._view in ("Native", "Client", "Server", "Results"):
            tab._last_check = 0
            with self.subTest(tab._view), patch("gui.flow_tab.engine.offline", return_value=False), patch(
                    "gui.flow_tab.path.snapshot", return_value="current link") as snapshot:
                tab._tick()
                snapshot.assert_called_once_with("en7")
                tab.state.attachment.check.assert_called_once_with("current link")
            tab.state.attachment.check.reset_mock()

    def test_adapter_change_in_av_resets_stock_source_on_next_visit(self):
        self.tab._view = "AV"
        self.tab._av = Mock()
        self._check_source_after_adapter_change()
        self.tab._av.reset.assert_called_with()

    def test_adapter_change_in_native_resets_stock_source_on_next_visit(self):
        self._check_source_after_adapter_change()

    def _check_source_after_adapter_change(self):
        from network.flow_path import Snapshot
        tab = self.tab
        tab._link = Snapshot("en7", ("192.0.2.3",), True)
        tab._source.get.return_value = "Use OS route"
        tab.state.selected_iface = "en8"
        tab.on_interface_changed()
        self.assertTrue(tab._sources_stale)
        tab._example_text = Mock()
        with patch("gui.flow_tab.engine") as picker, patch(
                "gui.flow_tab.path.snapshot", return_value=Snapshot("en8", ("192.0.2.8",), True)):
            picker.offline.return_value = False
            picker.discover.return_value = ""
            tab._visit("Client")
        tab._source.set.assert_called_with("192.0.2.8")
        self.assertFalse(tab._sources_stale)
        self.assertIsNone(tab._worker)

    def test_full_native_evidence_budget_prevents_start_even_with_few_runs(self):
        tab = self.tab
        tab.session._native_bytes = 32 << 20
        with patch.object(tab, "_launch") as launch, patch.object(tab, "_say") as say:
            tab._begin()
            launch.assert_not_called()
            self.assertIn("Session full", say.call_args.args[0])
        self.assertFalse(tab.state.flow_busy)

    def test_memory_run_enters_history_once(self):
        self.tap_checking.return_value = True  # In-memory simulation does not use the link.
        tab = self.tab
        tab._host.get.return_value = "example.invalid"
        tab._begin()
        job = tab._job
        self.assertTrue(tab.state.flow_busy)
        tab._begin()
        tab._visit("Client")
        self.assertIs(tab._job, job)
        self.assertEqual(tab._view, "Native")
        self.finish()
        self.assertEqual(tab._view, "Results")
        record, = tab.session.flow_runs
        self.assertEqual((record.origin, record.status), ("SIMULATED", "simulated"))
        self.assertTrue(summary(record).startswith("SIMULATED · completed · PiNT Flow TCP/1"))
        self.assertIn("SIMULATED   ·   completed", tab._history.get())
        self.assertEqual(record.native["outcome"], "simulated")
        self.assertIn("in memory", summary(record))
        self.assertNotIn("192.0.2.", summary(record))
        self.assertNotIn("path unverified", summary(record, redacted=True))
        self.assertNotIn("example.invalid", json.dumps(record.native))
        self.assertFalse(record.settings)
        tab._format.set.assert_called_with("Native Flow JSON")
        tab._again.configure.assert_called_with(state="disabled")
        tab._retry.configure.assert_called_with(state="disabled")
        tab._select(details=True)
        self.assertIn("Receiver windows", tab._report.insert.call_args.args[1])
        tab._visit("Native")
        self.assertIsNot(tab._native_job, job)

    def test_stop_during_upload_joins_memory_peer(self):
        from flow import native_protocol
        tab = self.tab
        entered = Event()
        transmit = native_protocol.transmit

        def pause(wire, *args, **kwargs):
            entered.set()
            wire.guard.cancel.wait(3)
            return transmit(wire, *args, **kwargs)

        with patch.object(native_protocol, "transmit", side_effect=pause):
            tab._begin()
            self.assertTrue(entered.wait(5))
            tab._stop_active()
            self.finish()
        self.assertEqual(len(tab.session.flow_runs), 1, tab._status.configure.call_args.kwargs["text"])
        record, = tab.session.flow_runs
        self.assertEqual((record.status, record.native["source"]), ("cancelled", "simulated"))
        self.assertFalse(record.legs)

    def test_shutdown_signals_and_joins_active_simulation(self):
        tab = self.tab
        ready = Event()

        def waiting(*, cancel):
            ready.set()
            if not cancel.wait(5):
                raise AssertionError("No cancellation signal")
            raise RuntimeError("Interrupted")

        with patch("flow.simulation.simulate", side_effect=waiting):
            tab._begin()
            worker, job = tab._worker, tab._job
            self.assertTrue(ready.wait(3))
            tab.shutdown()
            self.assertTrue(job.stop.is_set())
            self.assertFalse(worker.is_alive())
            self.assertFalse(tab.state.flow_busy)
            tab.root.after.reset_mock()
            tab._tick()
            tab.root.after.assert_not_called()
            self.assertFalse(tab.session.flow_runs)

    def test_expiry_refreshes_review_without_automatic_retry(self):
        tab = self.tab
        review = tab._native_job
        review._opened -= 121
        review._wall -= 121
        with patch("flow.simulation.simulate") as simulate:
            tab._begin()
            self.finish()
            simulate.assert_not_called()
        self.assertFalse(tab.session.flow_runs)
        self.assertIsNot(tab._native_job, review)
        self.assertIn("expired", tab._status.configure.call_args.kwargs["text"])
        self.assertEqual(tab._view, "Native")

    def test_clear_stop_or_quit_cannot_restore_queued_success(self):
        from network.flow_native import read_native

        tab = self.tab
        sample = Path(__file__).parent / "fixtures/flow-04-offline-example.json"
        for action in (tab._stop_active, tab.on_interface_changed, tab.session.clear, tab.shutdown):
            with self.subTest(action=action.__name__), patch(
                    "gui.flow_tab.flow_client.NativeJob.run", return_value=read_native(json.loads(sample.read_bytes()))):
                tab._visit("Native")
                tab._begin()
                worker = tab._worker
                worker.join(timeout=4)
                self.assertFalse(worker.is_alive())
                action()
                tab._tick()
                self.assertFalse(tab.session.flow_runs)
                self.assertEqual(tab._view, "Native")

    def setup_form(self):
        """Construct the real setup with lightweight widgets. No Tk interpreter."""
        def entry(*args, options=None, **kwargs):
            widget = Mock()
            widget.get.return_value = args[2] if len(args) > 2 else ""
            widget.set.side_effect = lambda value: setattr(widget.get, "return_value", value)
            widget.insert.side_effect = lambda index, value: widget.set(value)
            widget.delete.side_effect = lambda *args: widget.set("")
            return widget

        self.enterContext(patch("gui.flow_tab._row"))
        self.enterContext(patch("gui.flow_tab.ctk.CTkFrame", side_effect=lambda *a, **k:
                                Mock(winfo_children=Mock(return_value=[]))))
        self.enterContext(patch("gui.flow_tab._button", side_effect=lambda *args, **kw: Mock()))
        self.enterContext(patch("gui.flow_tab._label", side_effect=lambda *args, **kw: Mock()))
        self.enterContext(patch("gui.flow_tab._field", side_effect=entry))
        from network.flow_path import Snapshot

        self.enterContext(patch("gui.flow_tab.engine.offline", return_value=False))
        self.enterContext(patch("gui.flow_tab.flow_client.server_availability", return_value=""))
        self.snapshot = self.enterContext(patch("gui.flow_tab.path.snapshot",
                                                return_value=Snapshot("en7", ("192.0.2.50",), True)))
        self.factory = self.enterContext(patch("gui.flow_tab.flow_client.NativeJob.server"))
        self.discover = self.enterContext(patch("gui.flow_tab.flow_discovery.discover", return_value=()))
        self.tab.on_show()
        self.snapshot.assert_called_once_with("en7", native=True)
        self.discover.assert_not_called()
        self.factory.assert_not_called()
        self.assertIsNone(self.tab._review)
        return self.tab._setup

    def test_native_start_uses_explicit_source_and_ip_only(self):
        form = self.setup_form()
        self.factory.assert_not_called()
        self.assertEqual(form.address, "192.0.2.50")
        self.assertEqual((form.host.get(), form.port.get(), form.rate.get()), ("", "5202", "1"))
        self.assertFalse(form.limited)
        form.limits.pack.assert_not_called()
        form.host.set("192.0.2.51")
        with patch.object(self.tab, "_start_native") as start:
            self.tab._begin()
            form.submit()
            start.assert_called_once_with(self.factory.return_value)
        self.factory.assert_called_once()
        review, current = self.factory.call_args.args
        self.assertTrue(review.automatic)
        self.assertEqual((review.plan.bind, review.plan.host, review.plan.rate, review.plan.duration),
                         ("192.0.2.50", "192.0.2.51", 0, 10))
        self.tab.state.selected_iface = "en9"
        current()
        self.snapshot.assert_called_with("en7", native=True)
        self.assertIsNone(self.tab._setup)

    def test_tap_check_blocks_live_flow_but_keeps_the_form_for_retry(self):
        form = self.setup_form()
        form.host.set("192.0.2.51")
        self.tap_checking.return_value = True
        with patch.object(self.tab, "_launch") as launch:
            self.tab._begin()
            self.assertIn("Wait for PiNT Tap", self.tab._status.configure.call_args.kwargs["text"])
            self.factory.assert_not_called()
            launch.assert_not_called()
            self.assertIs(self.tab._setup, form)
            self.assertFalse(self.tab.state.flow_busy)
            self.tap_checking.return_value = False
            self.tab._other_active.return_value = True  # Listening alone is allowed.
            self.tab._begin()
            launch.assert_called_once_with("native", self.factory.return_value.run)

    def test_limited_diagnostic_needs_explicit_choice_and_start(self):
        form = self.setup_form()
        form.host.set("192.0.2.51")
        form.toggle_mode()
        self.assertTrue(form.limited)
        self.assertEqual(self.tab._start.configure.call_args.kwargs["text"], "Start limited test")
        form.toggle_mode()
        self.assertFalse(form.limited)
        self.assertEqual(self.tab._start.configure.call_args.kwargs["text"], "Start speed test")
        form.toggle_mode()
        self.factory.assert_not_called()
        form.rate.set("25")
        job = self.factory.return_value
        job.rate_limit, job.planned_seconds = 25, 4
        with patch.object(self.tab, "_launch") as launch:
            form.submit()
            launch.assert_called_once_with("native", job.run)
        self.tab._native_title.configure.assert_called_with(text="Limited test")
        self.assertIn("25 Mbps", self.tab._native_note.configure.call_args.kwargs["text"])
        self.assertEqual(self.tab._seconds_planned, 4)
        self.tab._stop_active()
        job.cancel.assert_called_once_with("Stopped by operator.")
        review, _ = self.factory.call_args.args
        self.assertFalse(review.automatic)
        self.assertEqual((review.plan.rate, review.plan.duration), (25, 2))

    def test_invalid_test_or_adapter_change_blocks_start(self):
        form = self.setup_form()
        form.toggle_mode()
        self.assertFalse(form.endpoint_edit("example.test", 15))
        for host, port, rate in (("example.test", "5202", "1"), ("192.0.2.50", "5202", "1"),
                                 ("192.0.2.51", "5201", "1"), ("192.0.2.51", "5202", "101"),
                                 ("192.0.2.51", "5202", "0"), ("192.0.2.51", "5202", "auto")):
            form.host.set(host)
            form.port.set(port)
            form.rate.set(rate)
            form.submit()
            self.assertIs(self.tab._setup, form)
            self.factory.assert_not_called()
        form.rate.set("1")
        self.tab.state.selected_iface = "en9"
        form.submit()
        self.factory.assert_not_called()
        self.tab.on_interface_changed()
        self.assertIsNot(self.tab._setup, form)
        self.assertEqual(self.tab._setup.host.get(), "")
        self.assertIsNone(self.tab._worker)

    def test_expired_native_form_cannot_start_or_retain_input(self):
        form = self.setup_form()
        self.assertTrue(form.endpoint_edit("192.0.2.51", 15))
        form.host.set("192.0.2.51")
        self.tab.root.after.assert_called_with(120_000, form.expire)
        form.wall -= 121
        form.submit()
        self.assertIsNot(self.tab._setup, form)
        self.assertEqual(self.tab._setup.host.get(), "")
        self.factory.assert_not_called()
        self.assertIn("expired", self.tab._status.configure.call_args.kwargs["text"])

    def test_discovery_selects_address_and_port_without_starting(self):
        form = self.setup_form()
        peer = Server("Studio", "192.0.2.51", 5308, "speed", 10)
        self.discover.return_value = (peer, Server("Hall", "192.0.2.52", 5202))
        form.find_servers()
        self.assertEqual(self.tab._pending, "discovery")
        self.tab._begin()
        self.finish()
        self.discover.assert_called_once_with(form.link, "192.0.2.50", self.tab._cancel_search)
        self.assertFalse(form.host.get())
        self.assertEqual(len(form.servers), 2)
        form.choose_server(peer)
        self.assertEqual((form.host.get(), form.port.get()), (peer.host, "5308"))
        self.assertFalse(self.tab.session.flow_runs)
        self.factory.assert_not_called()
        with patch.object(self.tab, "_start_native") as start:
            self.tab._begin()
            start.assert_called_once_with(self.factory.return_value)
        review, _ = self.factory.call_args.args
        self.assertEqual((review.plan.host, review.plan.port), (peer.host, peer.port))

    def test_limited_discovery_respects_advertised_cap_and_mode(self):
        form = self.setup_form()
        peer = Server("Limited", "192.0.2.51", 5308, "limited", 5, 5_500_000)
        self.discover.return_value = (peer,)
        form.find_servers()
        self.finish()
        form.choose_server(peer)
        self.assertTrue(form.limited)
        self.assertEqual(form.rate.get(), "1")
        form.rate.set("6")
        self.tab._begin()
        form.toggle_mode()
        self.tab._begin()
        self.factory.assert_not_called()
        form.toggle_mode()
        form.rate.set("5")
        with patch.object(self.tab, "_start_native"):
            self.tab._begin()
        self.assertEqual(self.factory.call_args.args[0].plan.rate, 5)

    def test_empty_search_and_unavailable_discovery_keep_manual_entry(self):
        form = self.setup_form()
        form.host.set("192.0.2.51")
        for outcome, message in (((), "No servers"), (OSError("internal"), "unavailable")):
            self.discover.side_effect = [outcome]
            form.find_servers()
            self.finish()
            self.assertIn(message, form.hint.configure.call_args.kwargs["text"])
            self.assertEqual(form.host.get(), "192.0.2.51")
            self.factory.assert_not_called()
        with patch.object(self.tab, "_start_native") as start:
            self.tab._begin()
            start.assert_called_once()

    def test_cancel_or_changed_source_drops_queued_discovery(self):
        from network.flow_path import Snapshot
        form = self.setup_form()
        self.discover.return_value = (Server("Studio", "192.0.2.51", 5202),)
        for cancel in (form.find_servers, self.tab.on_hide, self.tab.on_interface_changed,
                       self.tab.session.clear):
            form = self.tab._setup
            form.find_servers()
            self.tab._worker.join(timeout=2)
            cancel()
            self.assertTrue(self.tab._cancel_search.is_set())
            self.finish()
            self.assertFalse(self.tab._setup.servers)
            self.assertFalse(self.tab._setup.host.get())
        form = self.tab._setup
        form.find_servers()
        self.snapshot.return_value = Snapshot("en7", ("192.0.2.99",), True)
        self.finish()
        self.assertFalse(form.servers)
        self.factory.assert_not_called()

    def test_missing_adapter_and_offline_hold_cannot_browse(self):
        from network.flow_path import Snapshot
        form = self.setup_form()
        with patch("gui.flow_tab.engine.offline", return_value=True):
            form.find_servers()
        self.snapshot.return_value = Snapshot()
        form.find_servers()
        self.tab.on_interface_changed()
        self.assertIsNone(self.tab._setup)
        self.tab._begin()
        self.discover.assert_not_called()
        self.factory.assert_not_called()
        self.assertIsNone(self.tab._worker)

    def test_shutdown_joins_discovery_without_opening_a_connection(self):
        form = self.setup_form()
        waiting = Event()

        def search(link, source, cancel):
            waiting.set()
            self.assertTrue(cancel.wait(3))
            return ()

        self.discover.side_effect = search
        form.find_servers()
        worker = self.tab._worker
        self.assertTrue(waiting.wait(2))
        self.tab.shutdown()
        self.assertFalse(worker.is_alive())
        self.assertIsNone(self.tab._setup)
        self.factory.assert_not_called()

    def test_new_search_clears_old_mode_even_if_server_was_restarted(self):
        form = self.setup_form()
        peer = Server("Old", "192.0.2.51", 5202, "limited", 2, 1_000_000)
        self.discover.side_effect = [(peer,), ()]
        form.find_servers()
        self.finish()
        form.choose_server(peer)
        form.toggle_mode()
        form.find_servers()
        self.finish()
        self.assertFalse(form.servers)
        self.assertEqual(form.host.get(), peer.host)
        with patch.object(self.tab, "_start_native") as start:
            self.tab._begin()
            start.assert_called_once()
        self.assertTrue(self.factory.call_args.args[0].automatic)

    def test_multiple_addresses_need_explicit_source_and_reselection(self):
        from network.flow_path import Snapshot
        self.setup_form()
        self.snapshot.return_value = Snapshot("en7", ("192.0.2.50", "192.0.2.51"), True)
        self.tab.on_show()
        form = self.tab._setup
        form.find_servers()
        self.discover.assert_not_called()
        form.source.set("192.0.2.51")
        form.source_changed()
        peer = Server("Studio", "192.0.2.52", 5321, "speed", 10)
        self.discover.return_value = (peer,)
        form.find_servers()
        self.finish()
        self.assertEqual(self.discover.call_args.args[1], "192.0.2.51")
        form.choose_server(peer)
        form.source.set("192.0.2.50")
        form.source_changed()
        form.choose_server(peer)
        self.assertEqual((form.host.get(), form.port.get()), ("", "5202"))
        self.factory.assert_not_called()

    def test_result_cards_require_one_complete_live_receiver_pair(self):
        from network.flow_records import Leg, Run
        record = Run(engine="PiNT Flow TCP/1", origin="PiNT Flow", status="completed",
                     warnings=["Capped application payload. Maximum link capacity is unknown.",
                               "IP test. Peer identity was not verified."],
                     native={"role": "client", "source": "live", "config": {"rate": 5},
                             "schema": "network.run/1"},
                     legs=[Leg(direction="upload", seconds=2, receiver_mbps=4.92),
                           Leg(direction="download", seconds=2.1, receiver_mbps=4.98)])
        self.assertTrue(self.tab._show_rates(record))
        for i, direction in enumerate(("upload", "download")):
            metric, note = self.tab._result_cards[direction]
            metric.configure.assert_called_once_with(text=f"{record.legs[i].receiver_mbps:.2f} Mbps")
            self.assertIn("Receiver", note.configure.call_args.kwargs["text"])
        self.assertIn("Limited to 5 Mbps", self.tab._result_note.configure.call_args.kwargs["text"])
        self.assertIn("Peer identity was not verified.", self.tab._result_note.configure.call_args.kwargs["text"])
        record.native["source"] = "simulated"
        self.assertFalse(self.tab._show_rates(record))
        record.native["source"] = "live"
        record.status = "partial"
        self.assertFalse(self.tab._show_rates(record))
        record.status = "completed"
        record.legs[0].receiver_mbps = None
        self.assertFalse(self.tab._show_rates(record))
