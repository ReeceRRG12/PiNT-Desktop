"""Headless PiNT Listener checks with synthetic data and a fake capture worker."""

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gui import listener_tab as ui
from gui.draw import _ICONS
from gui.rail import _NAMES
from network.arp_events import Observations, Packet, redacted_csv
from pint import PiNTApp


def sample():
    data = Observations("Fixture LAN", 100, 1800000000)
    request = Packet("Request", "Announcement", "192.0.2.1", "02:00:00:00:00:01",
                     "192.0.2.1", "", (20, 10))
    data.add(request, 101)
    data.add(request._replace(operation="Reply", kind="", sender_mac="02:00:00:00:00:02"), 102)
    return data.report(104, None)


class ListenerPageTests(unittest.TestCase):
    def setUp(self):
        self.root, self.indicator = Mock(), Mock()
        self.state = SimpleNamespace(selected_iface=None)
        self.worker = Mock(running=True, closing=False, message="")
        self.worker.report.return_value = sample()
        self.worker.stop.side_effect = lambda: setattr(self.worker, "running", False)
        self.factory = self.enterContext(patch.object(ui, "ArpListener", return_value=self.worker))
        with patch.object(ui.ListenerTab, "_build", self.make_widgets):
            self.tab = ui.ListenerTab(Mock(), self.root, self.state, self.indicator)
            self.tab.on_show()

    @staticmethod
    def make_widgets(tab, parent):
        tab._buttons = {view: Mock() for view in ui._VIEWS}
        tab._tables = {view: (Mock(), Mock()) for view in ui._VIEWS}
        for tree, _ in tab._tables.values():
            tree.get_children.return_value = ()
        tab._numbers = [(Mock(), Mock()) for _ in range(3)]
        tab._start_btn, tab._stop_btn, tab._clear_btn, tab._export_btn = Mock(), Mock(), Mock(), Mock()
        tab._status, tab._hint, tab._quality = Mock(), Mock(), Mock()

    def start(self):
        self.state.selected_iface = "fixture-id"
        self.tab.on_interface_changed()
        self.factory.assert_not_called()
        self.tab._start()
        self.factory.assert_called_once_with("fixture-id")

    def test_requires_an_explicit_start_and_a_specific_interface(self):
        self.tab._start()
        self.factory.assert_not_called()
        self.tab._start_btn.configure.assert_called_with(state="disabled")
        self.start()
        self.tab._start()
        self.worker.start.assert_called_once()
        self.indicator.assert_called_with(True)
        self.tab._stop_btn.configure.assert_called_with(state="normal")
        self.tab._export_btn.configure.assert_called_with(state="disabled")
        self.tab._export()
        self.assertIsNone(self.tab._preview)
        self.assertIn("Fixture LAN", self.tab._status.configure.call_args.kwargs["text"])
        self.tab._numbers[0][1].configure.assert_called_with(text="0.50 packets/s mean")
        self.assertIn("unknown", self.tab._quality.configure.call_args.kwargs["text"])

    def test_views_keep_independent_rows_and_clear_together(self):
        self.start()
        packets = self.tab._shown["Packets"]
        self.assertEqual(packets["1"][1], "Request · Announcement")
        self.assertEqual(packets["1"][-2:], ("Unknown", "20 / 10"))
        self.tab._select("Senders")
        self.assertEqual(self.tab._shown["Senders"]["0"][1:], (1, 0, 1, "0.25"))
        self.tab._select("Possible duplicates")
        conflict, = self.tab._shown["Possible duplicates"].values()
        self.assertEqual(conflict[2:6:2], (packets["1"][4], packets["2"][4]))
        self.assertEqual(conflict[3:6:2], (packets["1"][0], packets["2"][0]))
        self.tab._select("Packets")
        self.assertEqual(self.tab._tables["Packets"][0].insert.call_count, 2)
        self.tab._stop()
        self.assertFalse(self.tab.busy)
        self.indicator.assert_called_with(False)
        self.tab._export_btn.configure.assert_called_with(state="normal")
        for tree, _ in self.tab._tables.values():
            tree.get_children.return_value = ("0",)
        self.tab._clear()
        for tree, _ in self.tab._tables.values():
            tree.delete.assert_called_once_with("0")
        self.assertFalse(any(self.tab._shown.values()))
        self.assertIsNone(self.tab._report)

    def test_new_selection_discards_closing_results_and_late_callbacks(self):
        self.start()
        self.worker.closing = True
        self.state.selected_iface = "second"
        self.tab.on_interface_changed()
        self.worker.stop.assert_called_once()
        self.assertIsNone(self.tab._report)
        self.tab._start()
        self.factory.assert_called_once()
        self.worker.closing = False
        self.tab._tick(self.worker)
        self.assertFalse(self.tab.busy)
        self.assertIsNone(self.tab._report)
        other = self.factory.return_value = Mock(running=True, closing=False)
        other.report.return_value = None
        self.tab._start()
        self.factory.assert_called_with("second")
        self.tab._tick(self.worker)
        self.assertIsNone(self.tab._report)
        self.assertTrue(self.tab.busy)
        self.tab.shutdown()
        self.root.after_cancel.assert_called_with(self.root.after.return_value)
        other.stop.assert_called_once()
        other.wait.assert_called_once()
        self.assertFalse(self.tab.busy)

    def test_unexpected_stop_preserves_the_reason_and_final_snapshot(self):
        self.start()
        self.worker.running = False
        self.worker.message = "Adapter lost"
        self.tab._tick(self.worker)
        self.assertFalse(self.tab.busy)
        self.assertIn("Adapter lost", self.tab._status.configure.call_args.kwargs["text"])
        self.assertEqual(self.tab._report, sample())
        self.tab._tick(self.worker)
        self.factory.assert_called_once()

    @patch.object(ui.widgets, "toast")
    @patch.object(ui.filedialog, "asksaveasfilename")
    def test_cancel_save_exact_preview_and_reject_closed_preview(self, dialog, toast):
        self.start()
        self.tab._stop()
        text = redacted_csv(self.tab._report)
        window = self.tab._preview = Mock()
        dialog.return_value = ""
        self.tab._save(window, text)
        self.assertIs(self.tab._preview, window)
        toast.assert_not_called()
        with TemporaryDirectory() as folder:
            path = Path(folder) / "preview.csv"
            dialog.return_value = str(path)
            self.tab._save(window, text)
            self.assertEqual(path.read_bytes(), text.encode("utf-8"))
            window.destroy.assert_called_once()
            self.assertIsNone(self.tab._preview)
            self.tab._save(window, "late")
            self.assertEqual(dialog.call_count, 2)
            self.assertEqual(path.read_bytes(), text.encode("utf-8"))

    def test_hidden_page_waits_to_draw_and_never_starts_on_navigation(self):
        tab = ui.ListenerTab(Mock(), self.root, self.state, self.indicator)
        tab.on_interface_changed()
        tab.shutdown()
        self.factory.assert_not_called()
        self.start()
        self.tab._parent.winfo_ismapped.return_value = False
        self.worker.report.return_value = None
        self.tab._tick(self.worker)
        self.assertTrue(self.tab._shown["Packets"])
        self.tab.on_show()
        self.assertFalse(self.tab._shown["Packets"])
        self.factory.assert_called_once()
        self.tab.shutdown()

    def test_cleanup_retries_a_delayed_close(self):
        self.start()
        self.worker.closing = True
        with self.assertLogs(level="WARNING"):
            self.tab.shutdown()
        self.assertTrue(self.tab.busy)
        self.worker.closing = False
        self.tab.stop_workers()
        self.assertFalse(self.tab.busy)
        self.assertEqual(self.worker.wait.call_count, 2)

    def test_atomic_save_preserves_previous_file_on_late_failure(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "original.csv"
            path.write_bytes(b"previous")
            for operation in ("fsync", "replace"):
                with patch.object(ui.os, operation, side_effect=OSError), self.assertRaises(OSError):
                    ui.save_preview(path, "new contents")
                self.assertEqual(path.read_bytes(), b"previous")
                self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_live_refresh_reapplies_current_order(self):
        self.start()
        tree = self.tab._tables["Packets"][0]
        tree._sort_order = "ip", False
        rows = ["3", "1", "2"]
        tree.get_children.return_value = rows
        tree.set.side_effect = lambda item, column: "192.0.2." + item
        self.tab._shown["Packets"] = {}
        self.tab._update_table()
        self.assertEqual([x.args[0] for x in tree.move.call_args_list], ["1", "2", "3"])

    def test_all_hit_targets_survive_short_windows_and_scale_changes(self):
        from gui import rail
        sidebar = rail.Rail.__new__(rail.Rail)
        sidebar._tops = {}
        sidebar._running = set()
        sidebar._chosen = "port"
        for method in ("_stop_glide", "_stop_near", "_stop_lights", "clear", "create_rectangle",
                       "create_text", "_highlight", "_colour_rows", "_light_up"):
            setattr(sidebar, method, Mock())
        sidebar._draw_row = lambda key, name, y: sidebar._tops.update({key: y})
        with patch.object(rail, "Pill"):
            for size in (360, 384, 424, 640, 880):
                for scale in (1, 1.25, 1.5, 1.75, 2):
                    sidebar.px = lambda x: round(x * scale)
                    sidebar.winfo_width = lambda: sidebar.px(212)
                    sidebar.winfo_height = lambda: sidebar.px(size)
                    sidebar.paint()
                    for key in _NAMES:
                        y = sidebar._tops[key]
                        for dy in (0, sidebar._row // 2, sidebar._row - 1):
                            self.assertEqual(sidebar._page_at(y + dy), key)
                            self.assertLess(y + dy, sidebar.winfo_height())

    def test_navigation_and_app_shutdown(self):
        self.assertEqual(_NAMES["listener"], PiNTApp.PAGE_TITLES["listener"])
        self.assertIn("listener", _ICONS)
        self.start()
        app = PiNTApp.__new__(PiNTApp)
        app.root, app._listener_tab, app._flow_tab, app._tap_tab = self.root, self.tab, Mock(), Mock()
        app._close()
        self.worker.stop.assert_called_once()
        self.worker.wait.assert_called_once()
        self.root.destroy.assert_called_once()
        self.assertIsNone(self.tab._report)
        self.assertFalse(any(self.tab._shown.values()))
