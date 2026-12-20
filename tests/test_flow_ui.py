"""Headless Flow engine selection. No file chooser, executable or network."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gui.flow_tab import FlowTab
from network import flow_engine as engine
from session import SessionManager


BUNDLED = "/app/engine/iperf3"
LOCAL = "/local/iperf3"


def build_controls(tab, parent):
    for name in ("_engine_label _status _start _stop _import_btn _bind _server_port _policy "
                 "_host _port _source _direction _seconds _interval _protocol _streams _rate "
                 "_preview").split():
        setattr(tab, name, Mock())
    tab._progress = {}
    with patch("gui.flow_tab._row"), patch("gui.flow_tab._label"), patch(
            "gui.flow_tab._button", side_effect=lambda row, text, callback, **kw: Mock(invoke=callback)):
        tab._engine_settings(parent)  # Client Advanced
        tab._engine_settings(parent)  # Server Advanced


class NavigationTests(unittest.TestCase):
    def test_reopening_flow_keeps_the_current_page_mapped(self):
        pages = {name: Mock() for name in ("Client", "Server", "Results")}
        tab = SimpleNamespace(_pages=pages, _tabs={name: Mock() for name in pages},
                              _controls=Mock())
        FlowTab._show(tab, "Client")
        FlowTab._show(tab, "Client")
        pages["Client"].pack.assert_called_with(fill="both", expand=True)
        pages["Client"].pack_forget.assert_not_called()
        FlowTab._show(tab, "Server")
        pages["Client"].pack_forget.assert_called_once_with()
        pages["Server"].pack.assert_called_with(fill="both", expand=True)


class EngineSelectionTests(unittest.TestCase):
    def setUp(self):
        self.choose = self.enterContext(patch("gui.flow_tab.filedialog.askopenfilename", return_value=LOCAL))
        self.probe = self.enterContext(patch.object(engine, "probe", side_effect=lambda path, stop:
                                        engine.Engine(path, "3.22.2" if path == BUNDLED else "3.20")))
        self.enterContext(patch.object(FlowTab, "_build", build_controls))
        self.enterContext(patch.object(FlowTab, "_refresh_sources"))

    def start_tab(self, bundled=BUNDLED):
        state = SimpleNamespace(session=SessionManager(), flow_busy=False, selected_iface="en7")
        with patch.object(engine, "bundled_path", return_value=bundled), patch.object(
                engine, "discover", return_value=bundled):
            return FlowTab(Mock(), Mock(), state, Mock(), Mock(), Mock())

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
