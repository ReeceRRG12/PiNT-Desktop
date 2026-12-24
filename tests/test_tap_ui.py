"""PiNT Tap panel behaviour without a window, capture or traffic."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gui import theme
from gui.tap_tab import TapTab
from network.tap_listener import Link
from network.tap_state import Card, Row, View
from pint import PiNTApp


class Widget:
    """Just enough of a CTk or Treeview widget to read back what was shown."""

    def __init__(self, **options):
        self.options, self.packed, self.text = options, False, ""
        self.items, self.order = {}, []

    def cget(self, key):
        return self.options.get(key)

    def configure(self, **options):
        self.options.update(options)

    def pack(self, **_):
        self.packed = True

    def pack_forget(self):
        self.packed = False

    def winfo_manager(self):
        return "pack" if self.packed else ""

    # Text box and table
    def get(self, *_):
        return self.text

    def insert(self, where, position, *_, **row):
        if not row:
            self.text = position
            return None
        item = f"I{len(self.items) + 1}"
        self.items[item] = row
        self.order.insert(position, item)
        return item

    def delete(self, item, *_):
        if item in self.items:
            self.items[item] = None
            self.order.remove(item)
        else:
            self.text = ""

    def item(self, item, **row):
        self.items[item] = row


def build(tab, parent):
    for name in ("_start_btn", "_stop_btn", "_copy_btn", "_nudge_btn", "_status", "_changes"):
        setattr(tab, name, Widget())
    card = lambda: (Widget(), Widget(), Widget())
    tab._verdict, tab._nudged, tab._filtering, tab._cards = card(), card(), card(), [card() for _ in range(3)]
    tab._tabs = {name: Widget() for name in ("Overview", "Clocks", "Querier")}
    tab._pages = {name: Widget() for name in tab._tabs}
    tab._device_tree, tab._clock_tree, tab._querier_tree = Widget(), Widget(), Widget()
    tab._rows = {tree: {} for tree in (tab._device_tree, tab._clock_tree, tab._querier_tree)}


def view(verdict="No fault found at this port", nudge="", joined=True, devices=(), elapsed=134.0):
    return View(elapsed, Card(verdict, "Note.", "good"), Card("10.20.0.1", "IGMPv2, every 125 s", "good"),
                Card("Stage-Box-1", "PTPv1", "good"), Card("1 found"), Card(nudge),
                Card("Joins heard from 1 device", "10.20.0.60."), joined, devices,
                changes=("12:00:00  PTPv1: Stage-Box-1 was leading when first heard",))


class TapTabTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(TapTab, "_build", build))
        self.enterContext(patch("gui.tap_tab.get_iface_display", return_value="Ethernet  (10.20.0.50)"))
        self.listener = Mock(running=True, message="", link=Link("en7", "020000000009", "10.20.0.50"))
        self.listener.view.return_value = None
        self.listener.stop.side_effect = lambda: setattr(self.listener, "running", False)
        self.make = self.enterContext(patch("gui.tap_tab.Listener", return_value=self.listener))
        self.root, self.lit = Mock(), []
        self.state = SimpleNamespace(selected_iface="en7")
        self.tab = TapTab(Mock(), self.root, self.state, self.lit.append)
        self.tab.on_show()

    def shown(self):
        return self.tab._verdict[1].cget("text"), self.tab._status.cget("text")

    def test_nothing_listens_until_start_is_pressed(self):
        self.make.assert_not_called()
        self.root.after.assert_not_called()
        self.assertEqual(self.shown(), ("Ready to listen", "Not listening."))
        self.assertEqual((self.tab._copy_btn.cget("state"), self.tab._nudge_btn.cget("state")), ("disabled",) * 2)
        self.assertTrue(self.tab._start_btn.packed)
        self.assertFalse(self.tab._stop_btn.packed)

    def test_start_uses_the_selected_adapter_once(self):
        self.tab._start()
        self.tab._start()
        self.make.assert_called_once_with("en7")
        self.listener.start.assert_called_once_with()
        self.assertEqual(self.shown(), ("Opening the adapter", "Opening the adapter."))
        self.assertEqual((self.lit, self.tab._stop_btn.packed, self.tab._start_btn.packed), ([True], True, False))

    def test_results_refresh_while_listening_then_freeze_on_stop(self):
        self.tab._start()
        self.listener.view.return_value = view()
        self.root.after.call_args.args[1]()
        self.assertEqual(self.shown(), ("No fault found at this port",
                                        "Listening on Ethernet, 10.20.0.50 for 2 min 14 s. PTP join sent."))
        self.assertEqual(self.tab._changes.text, "12:00:00  PTPv1: Stage-Box-1 was leading when first heard")
        self.assertEqual([label.cget("text") for label in self.tab._filtering[1:]],
                         ["Joins heard from 1 device", "10.20.0.60."])
        self.root.after.reset_mock()
        self.tab._stop()
        self.root.after.assert_not_called()
        self.assertEqual(self.shown(), ("No fault found at this port",
                                        "Stopped after 2 min 14 s. Results are from Ethernet, 10.20.0.50."))
        self.assertEqual((self.lit[-1], self.tab._start_btn.packed), (False, True))

    def test_automatic_adapter_is_named(self):
        self.state.selected_iface = None
        self.listener.view.return_value = view()
        self.tab._start()
        self.assertIn("Ethernet, 10.20.0.50 (auto-detected)", self.shown()[1])

    def test_failed_join_is_not_described_as_sent(self):
        self.listener.view.return_value = view(joined=False)
        self.tab._start()
        self.assertIn("The PTP join could not be sent.", self.shown()[1])
        self.assertEqual(self.tab._status.cget("text_color"), theme.WARNING)

    def test_setup_problem_and_lost_link_are_explained(self):
        self.listener.running, self.listener.message = False, "Packet capture access is required."
        self.tab._start()
        self.assertEqual(self.shown()[0], "Could not listen")
        self.assertEqual(self.tab._verdict[2].cget("text"), "Packet capture access is required.")
        self.listener.message, self.listener.view.return_value = "The adapter lost its link.", view()
        self.tab._tick()
        self.assertEqual(self.shown(), ("No fault found at this port",
                                        "The adapter lost its link. Results are from Ethernet, 10.20.0.50."))
        self.assertEqual(self.lit[-1], False)

    def test_changing_adapter_stops_and_clears_the_old_results(self):
        self.listener.view.return_value = view(devices=(Row("a", ("Box", "", "", "Leader")),))
        self.tab._start()
        self.assertEqual(len(self.tab._device_tree.order), 1)
        self.tab.on_interface_changed()
        self.listener.stop.assert_called_once_with()
        self.assertEqual((self.shown()[0], self.tab._device_tree.order), ("Ready to listen", []))
        self.assertEqual(self.tab._filtering[1].cget("text"), "Not checked")
        self.assertFalse(self.tab.listening)

    def test_the_next_run_names_the_new_adapter(self):
        self.listener.view.return_value = view()
        self.tab._start()
        self.tab.on_interface_changed()
        self.listener.running, self.listener.link = True, Link("en8", "020000000008", "192.0.2.8")
        with patch("gui.tap_tab.get_iface_display", return_value="USB LAN  (192.0.2.8)"):
            self.tab._start()
        self.assertIn("Listening on USB LAN, 192.0.2.8 for", self.shown()[1])

    def test_nudge_needs_a_live_view_and_waits_for_its_answer(self):
        self.tab._nudge()
        self.listener.nudge.assert_not_called()
        self.listener.view.return_value = view()
        self.tab._start()
        self.assertEqual(self.tab._nudge_btn.cget("state"), "normal")
        self.tab._nudge()
        self.listener.nudge.assert_called_once_with()
        self.assertTrue(self.tab._pages["Querier"].packed)
        self.assertFalse(self.tab._pages["Overview"].packed)
        self.listener.view.return_value = view(nudge="Waiting for an answer")
        self.tab._tick()
        self.assertEqual((self.tab._nudge_btn.cget("state"), self.tab._nudged[1].cget("text")),
                         ("disabled", "Waiting for an answer"))

    def test_copy_gives_a_plain_summary(self):
        self.tab._copy()
        self.root.clipboard_append.assert_not_called()
        self.listener.view.return_value = view()
        self.tab._start()
        self.tab._copy()
        text = self.root.clipboard_append.call_args.args[0]
        self.assertIn("Ethernet, 10.20.0.50. Listened for 2 min 14 s.", text)
        self.assertIn("Result: No fault found at this port", text)

    def test_rows_update_in_place(self):
        tree, row = self.tab._device_tree, lambda key, clock, level="": Row(key, (key, "", "", clock), level)
        self.tab._fill(tree, (row("a", "Leader", "good"), row("c", "Follower")))
        first = list(tree.order)
        tree.item = Mock(wraps=tree.item)
        self.tab._fill(tree, (row("a", "Leader", "good"), row("b", "Waiting"), row("c", "Not heard", "warn")))
        self.assertEqual([tree.items[item]["values"][0] for item in tree.order], ["a", "b", "c"])
        self.assertEqual([tree.order[0], tree.order[2]], first)
        tree.item.assert_called_once_with(first[1], values=("c", "", "", "Not heard"), tags=("warn",))
        self.tab._fill(tree, (row("b", "Waiting"),))
        self.assertEqual([tree.items[item]["values"][0] for item in tree.order], ["b"])

    def test_closing_cancels_the_refresh_and_stops_listening(self):
        self.tab._start()
        self.tab.shutdown()
        self.root.after_cancel.assert_called_once_with(self.root.after.return_value)
        self.listener.stop.assert_called_once_with()


class UnopenedTabTests(unittest.TestCase):
    def test_page_is_built_once_and_only_when_opened(self):
        with patch.object(TapTab, "_build", autospec=True, side_effect=build) as made:
            tab = TapTab("parent", Mock(), SimpleNamespace(selected_iface=None))
            # The app does all of this whether or not the page was ever opened.
            tab.on_interface_changed()
            tab.shutdown()
            tab.stop_workers()
            self.assertFalse(tab.listening)
            made.assert_not_called()
            tab.on_show()
            tab.on_show()
            made.assert_called_once_with(tab, "parent")


class AppWiringTests(unittest.TestCase):
    def test_opening_the_page_tells_the_tab(self):
        app = PiNTApp.__new__(PiNTApp)
        app.root, app._page_title, app._flow_tab, app._tap_tab = Mock(), Mock(), Mock(), Mock()
        app._nav_buttons, app._flow_status = {}, Mock()
        app._iface_label, app._state = Mock(), SimpleNamespace(selected_iface=None)
        app._panels = {key: Mock() for key in ("port", "flow", "tap")}
        app._navigate("port")
        app._tap_tab.on_show.assert_not_called()
        app._navigate("tap")
        app._tap_tab.on_show.assert_called_once_with()
        app._panels["tap"].tkraise.assert_called_once_with()

    def test_sidebar_marks_a_running_tap_and_close_stops_it(self):
        app = PiNTApp.__new__(PiNTApp)
        app.root, app._tap_tab, app._flow_tab = Mock(), Mock(), Mock()
        app._nav_buttons = {"tap": Widget()}
        app._tap_status(True)
        self.assertEqual(app._nav_buttons["tap"].cget("text"), "  PiNT Tap  ●")
        app._tap_status(False)
        self.assertEqual(app._nav_buttons["tap"].cget("text"), "  PiNT Tap")
        app._close()
        app._tap_tab.shutdown.assert_called_once_with()
        app.root.destroy.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
