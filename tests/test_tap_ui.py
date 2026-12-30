"""PiNT Tap panel behaviour without a window, capture or traffic."""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from gui import theme
from gui.rail import Rail
from gui.tap_tab import _VIEWS, TapTab
from network.tap_listener import Link
from network.tap_sdp import Stream
from network.tap_state import Announced, Card, Row, View
from network.tap_streams import Finding, Flow
from pint import PiNTApp


class Widget:
    """Just enough of a CTk or Treeview widget to read back what was shown."""

    def __init__(self, text="", **options):
        self.options, self.packed, self.text = options, False, text
        self.items, self.order, self.chosen = {}, [], ()

    def cget(self, key):
        return self.options.get(key)

    def configure(self, **options):
        self.options.update(options)

    def pack(self, **_):
        self.packed = True

    def tag_config(self, name, **kw):
        pass

    def tag_add(self, name, start, end):
        pass

    def yview(self):
        return (0, 1)

    def yview_moveto(self, position):
        pass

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

    def selection(self):
        return self.chosen

    def set(self, item, column):
        return self.items[item]["values"][COLUMNS.index(column)]


COLUMNS = ["stream", "address", "sender", "format", "rate", "clock", "heard", "vlan"]


def build(tab, parent):
    for name in ("_start_btn", "_stop_btn", "_copy_btn", "_nudge_btn", "_check_btn", "_scan_btn", "_status",
                 "_changes", "_address", "_port", "_vlan", "_facts", "_beat_note", "_watch_btn", "_timeline", "_media_marks", "_sync_marks"):
        setattr(tab, name, Widget())
    tab._edge = Widget(fg_color=theme.DIVIDER)
    card = lambda: (Widget(), Widget(), Widget())
    tab._verdict, tab._nudged, tab._filtering, tab._found = (card() for _ in range(4))
    tab._cards, tab._fact_labels = [card() for _ in range(4)], [card() for _ in range(6)]
    tab._tabs, tab._progress, tab._beats, tab._share = Mock(), Mock(), Mock(), {"value": 0}
    tab._pages, tab._scanned = {name: Widget() for name in _VIEWS}, COLUMNS
    tab._device_tree, tab._stream_tree, tab._clock_tree, tab._querier_tree = (Widget() for _ in range(4))
    tab._rows = {tree: {} for tree in (tab._device_tree, tab._stream_tree, tab._clock_tree, tab._querier_tree)}


ANNOUNCED = Announced(Stream("Stage left", "239.69.1.20", 5004, "Stage-Box-1", "L24, 48 kHz, 8 ch, 1 ms",
                             "001dc1fffe000021"), None, 12.0, "Matches the leader", "")


def view(verdict="No fault found at this port", nudge="", joined=True, devices=(), elapsed=134.0, streams=()):
    return View(elapsed, Card(verdict, "Note.", "good"), Card("10.20.0.1", "IGMPv2, every 125 s", "good"),
                Card("Stage-Box-1", "PTPv1", "good"), Card("1 found"), Card(nudge),
                Card("Joins heard from 1 device", "10.20.0.60."), Card("Steady", "None of 500 messages missed", "good"),
                joined, devices, changes=("12:00:00  PTPv1: Stage-Box-1 was leading when first heard",),
                beats=("good", "warn"), streams=streams)


class PageTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(TapTab, "_build", build))
        self.enterContext(patch("gui.tap_tab.get_iface_display", return_value="Ethernet  (10.20.0.50)"))
        self.enterContext(patch("gui.tap_tab.motion.animate", side_effect=lambda widget, time, step: step(1)))
        self.listener = Mock(running=True, message="", link=Link("en7", "020000000009", "10.20.0.50"))
        self.listener.view.return_value = None
        self.listener.stop.side_effect = lambda: setattr(self.listener, "running", False)
        self.make = self.enterContext(patch("gui.tap_tab.Listener", return_value=self.listener))
        self.root, self.lit = Mock(), []
        self.state = SimpleNamespace(selected_iface="en7", flow_busy=False)
        self.tab = TapTab(Mock(), self.root, self.state, self.lit.append)
        self.tab.on_show()

    def shown(self):
        return self.tab._verdict[1].cget("text"), self.tab._status.cget("text")


class TapTabTests(PageTest):
    def test_nothing_listens_until_start_is_pressed(self):
        self.make.assert_not_called()
        self.root.after.assert_not_called()
        self.assertEqual(self.shown(), ("Ready to listen", "Not listening"))
        self.assertIn("joins the clock and announcement groups", self.tab._verdict[2].cget("text"))
        self.assertEqual((self.tab._copy_btn.cget("state"), self.tab._nudge_btn.cget("state")), ("disabled",) * 2)
        self.assertTrue(self.tab._start_btn.packed)
        self.assertFalse(self.tab._stop_btn.packed)

    def test_start_uses_the_selected_adapter_once(self):
        self.tab._start()
        self.tab._start()
        self.make.assert_called_once_with("en7")
        self.listener.start.assert_called_once_with()
        self.assertEqual(self.shown(), ("Opening the adapter", "Opening the adapter"))
        self.assertEqual((self.lit, self.tab._stop_btn.packed, self.tab._start_btn.packed), ([True], True, False))

    def test_results_refresh_while_listening_then_freeze_on_stop(self):
        self.tab._start()
        self.listener.view.return_value = view()
        self.root.after.call_args.args[1]()
        self.assertEqual(self.shown(), ("No fault found at this port",
                                        "Listening on Ethernet, 10.20.0.50 for 2 min 14 s"))
        self.assertEqual([card[1].cget("text") for card in self.tab._cards],
                         ["10.20.0.1", "Stage-Box-1", "Steady", "1 found"])
        self.tab._beats.show.assert_called_with(("good", "warn"))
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
        self.assertIn("The clock join could not be sent.", self.shown()[1])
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


    def test_the_open_view_is_the_only_one_shown(self):
        for name in ("Streams", "Clocks", "Overview"):
            self.tab._show(name)
            self.assertEqual([key for key, page in self.tab._pages.items() if page.packed], [name])
            self.tab._tabs.select.assert_called_with(name)


class StreamTests(PageTest):
    """Scanning the port and checking one stream."""

    def setUp(self):
        super().setUp()
        self.check = Mock(running=False, message="", link=Link("en7", "020000000009", "10.20.0.50"))
        self.check.view.return_value = Finding(Card("Measuring 239.69.1.20"), share=0.4)
        self.check.stop.side_effect = lambda: setattr(self.check, "running", False)
        self.one = self.enterContext(patch(
            "gui.tap_tab.StreamCheck", side_effect=lambda *asked: setattr(self.check, "running", True) or self.check))
        # isinstance needs a real class here.
        scan = self.scan = type("PortScan", (), {
            "running": True, "message": "", "link": self.check.link, "start": Mock(), "stop": self.check.stop,
            "__init__": lambda made, iface: setattr(made, "iface", iface), "wait": Mock(),
            "view": lambda made: Finding(Card("Counting the streams at this port"), share=0.5)})
        self.enterContext(patch("gui.tap_tab.PortScan", scan))

    def enter(self, address, port=""):
        self.tab._address.text, self.tab._port.text = address, port
        self.tab._check_stream()

    def said(self):
        return self.tab._found[1].cget("text")

    def test_what_cannot_be_checked_is_refused_and_says_why(self):
        self.listener.view.return_value = view()
        self.tab._start()
        for address, port, why in (("", "", "Enter a multicast address"), ("192.0.2.1", "", "Enter a multicast address"),
                                   ("224.0.0.5", "", "to every port"), ("239.255.255.255", "", "uses this address"),
                                   ("232.1.1.1", "", "source-specific"), ("239.69.1.20", "0", "from 1 to 65535"),
                                   ("239.69.1.20", "65536", "from 1 to 65535"), ("239.69.1.20:rtp", "", "from 1 to 65535")):
            with self.subTest(address=address, port=port):
                self.enter(address, port)
                self.tab._tick()  # The page refreshes twice a second, which must not hide the reason.
                self.assertEqual((self.said(), why in self.tab._found[2].cget("text")), ("Check the address", True))
        self.one.assert_not_called()
        self.enter(" 239.69.1.20 ")
        self.assertEqual(self.said(), "Measuring 239.69.1.20")

    def test_the_port_can_follow_the_address(self):
        for address, port, wanted in (("239.69.1.20", "", None), ("239.69.1.20:5004", "", 5004),
                                      ("239.69.1.20", " 4321 ", 4321), ("239.69.1.20:5004", "4321", 4321)):
            with self.subTest(address=address, port=port):
                self.enter(address, port)
                self.one.assert_called_with("en7", "239.69.1.20", wanted, None)
                self.tab._stop_check()

    def test_selecting_a_stream_keeps_its_vlan_including_untagged(self):
        self.scan.running = False
        flows = tuple(Flow(vlan, "10.20.0.21", "239.69.1.20", 5004, 9.4e6) for vlan in (10, 20, None))
        self.scan.view = lambda made: Finding(Card("3 streams arrive"), flows=flows)
        self.tab._scan_port()
        tree = self.tab._stream_tree
        for item, label, vlan in zip(tree.order, ("10", "20", "Untagged"), (10, 20, 0), strict=True):
            tree.chosen = (item,)
            self.tab._choose(None)
            self.assertEqual(self.tab._vlan.text, label)
            self.tab._check_stream()
            self.one.assert_called_with("en7", "239.69.1.20", 5004, vlan)
            self.tab._stop_check()
        self.tab.on_interface_changed()
        self.assertEqual(self.tab._vlan.text, "")

    def test_invalid_vlan_cannot_start_a_check(self):
        for invalid in ("-1", "4095", "10a", "10.5"):
            self.tab._vlan.text = invalid
            self.enter("239.69.1.20")
            self.assertIn("Enter a VLAN", self.tab._found[2].cget("text"))
        self.one.assert_not_called()

    def test_nothing_is_checked_during_a_speed_test(self):
        self.state.flow_busy = True
        for run in (lambda: self.enter("239.69.1.20"), self.tab._scan_port):
            run()
            self.assertEqual(self.said(), "Wait for PiNT Flow")
        self.check.start.assert_not_called()
        self.scan.start.assert_not_called()
        self.assertFalse(self.tab.busy)

    def test_a_check_shows_its_progress_and_can_be_stopped(self):
        self.enter("239.69.1.20")
        self.check.start.assert_called_once_with()
        self.assertEqual((self.said(), self.tab._share["value"]), ("Measuring 239.69.1.20", 0.4))
        self.assertEqual((self.tab._check_btn.cget("text"), self.tab._scan_btn.cget("state")), ("Stop check", "disabled"))
        self.assertEqual((self.tab.busy, self.tab.listening, self.lit[-1]), (True, False, True))
        # There is nothing to copy until it ends, even though the last run may have left something.
        self.assertEqual(self.tab._copy_btn.cget("state"), "disabled")
        self.check.view.return_value = Finding(Card("Stopped", "The check was stopped before it finished."))
        self.tab._check_stream()
        self.check.stop.assert_called_once_with()
        self.assertEqual((self.said(), self.tab._share["value"], self.lit[-1]), ("Stopped", 0, False))
        self.assertEqual((self.tab._check_btn.cget("text"), self.tab._scan_btn.cget("state")), ("Check stream", "normal"))

    def test_results_show_as_facts_until_the_next_check(self):
        self.enter("239.69.1.20")
        self.assertFalse(self.tab._facts.packed)
        self.check.running, self.check.view.return_value = False, Finding(
            Card("Arriving cleanly", "No packets were lost in 10 s.", "good"), (("Rate", "2.8 Mbps", "1,000 packets/s"),))
        self.tab._tick()
        self.assertTrue(self.tab._facts.packed)
        self.assertEqual([[label.cget("text") for label in labels] for labels in self.tab._fact_labels[:2]],
                         [["Rate", "2.8 Mbps", "1,000 packets/s"], ["", "", ""]])
        self.assertEqual(self.tab._found[1].cget("text_color"), theme.SUCCESS)

    def test_a_scan_adds_what_arrives_to_the_announced_streams(self):
        self.listener.view.return_value = view(streams=(ANNOUNCED,))
        self.tab._start()
        rows = lambda: [self.tab._stream_tree.items[item]["values"] for item in self.tab._stream_tree.order]
        self.assertEqual([row[:5] for row in rows()], [
            ("Stage left", "239.69.1.20:5004", "Stage-Box-1", "L24, 48 kHz, 8 ch, 1 ms", "")])
        self.tab._scan_port()
        self.scan.start.assert_called_once_with()
        self.assertEqual((self.tab._scan_btn.cget("text"), self.tab._check_btn.cget("state")), ("Stop listing", "disabled"))
        flows = (Flow(None, "10.20.0.21", "239.69.1.20", 5004, 9.4e6), Flow(None, "10.20.0.23", "239.255.4.5", 4321, 6e6))
        self.scan.running, self.scan.view = False, lambda made: Finding(Card("2 streams arrive"), flows=flows)
        self.tab._tick()
        self.assertEqual([row[:5] for row in rows()], [
            ("Stage left", "239.69.1.20:5004", "Stage-Box-1", "L24, 48 kHz, 8 ch, 1 ms", "9.4 Mbps"),
            ("Not announced", "239.255.4.5:4321", "10.20.0.23", "Dante audio", "6 Mbps")])
        self.assertIn("rate", self.tab._stream_tree.cget("displaycolumns"))
        # A check that follows keeps what the scan found.
        self.enter("239.255.4.5")
        self.assertEqual(len(rows()), 2)

    def test_choosing_a_stream_fills_in_its_address(self):
        self.listener.view.return_value = view(streams=(ANNOUNCED,))
        self.tab._start()
        self.tab._choose(None)
        self.assertEqual(self.tab._address.text, "")
        self.tab._stream_tree.chosen = tuple(self.tab._stream_tree.order)
        self.tab._choose(None)
        self.assertEqual((self.tab._address.text, self.tab._port.text), ("239.69.1.20", "5004"))
        self.enter("239.69.1.99")
        self.tab._choose(None)  # Not while another address is being checked.
        self.assertEqual(self.tab._address.text, "239.69.1.99")

    def test_a_check_alone_can_be_copied(self):
        self.enter("239.69.1.20")
        self.check.running, self.check.view.return_value = False, Finding(
            Card("Losing packets", "19 of 9,999 packets (0.19%) never arrived.", "bad"),
            (("Lost", "19", "of 9,999 packets"), ("Longest gap", "2.0 ms", "")))
        self.tab._tick()
        self.assertEqual(self.tab._copy_btn.cget("state"), "normal")
        self.tab._copy()
        text = self.root.clipboard_append.call_args.args[0].splitlines()
        self.assertTrue(text[1].endswith("Ethernet, 10.20.0.50."), text[1])
        self.assertEqual(text[2:], ["", "Last stream check: Losing packets",
                                    "  19 of 9,999 packets (0.19%) never arrived.", "  Lost: 19 of 9,999 packets",
                                    "  Longest gap: 2.0 ms", "",
                                    "This shows what one switch port could hear, not the whole network."])

    def test_the_summary_lists_the_streams(self):
        self.listener.view.return_value = view(streams=(ANNOUNCED,))
        self.tab._start()
        self.tab._copy()
        text = self.root.clipboard_append.call_args.args[0]
        self.assertIn("Streams: 1\n  Stage left, 239.69.1.20:5004, from Stage-Box-1, L24, 48 kHz, 8 ch, 1 ms, "
                      "clock: matches the leader, announced 12 s ago", text)
        self.assertIn("Clock delivery: Steady. None of 500 messages missed", text)

    def test_changing_adapter_forgets_the_check(self):
        self.scan.running, self.scan.view = False, lambda made: Finding(
            Card("1 stream arrives"), flows=(Flow(None, "10.20.0.21", "239.69.1.20", 5004, 9.4e6),))
        self.tab._scan_port()
        self.assertEqual(len(self.tab._stream_tree.order), 1)
        self.tab.on_interface_changed()
        self.check.stop.assert_called_once_with()
        self.assertEqual((self.said(), self.tab._stream_tree.order), ("Check a stream, or list what arrives", []))
        self.assertNotIn("rate", self.tab._stream_tree.cget("displaycolumns"))
        self.assertEqual(self.tab._copy_btn.cget("state"), "disabled")

    def test_closing_gives_a_check_time_to_leave_its_stream(self):
        self.enter("239.69.1.20")
        self.tab.shutdown()
        self.assertEqual([call[0] for call in self.check.method_calls if call[0] in ("stop", "wait")], ["stop", "wait"])
        self.assertGreater(self.check.wait.call_args.args[0], 0)


class UnopenedTabTests(unittest.TestCase):
    def test_page_is_built_once_and_only_when_opened(self):
        with patch.object(TapTab, "_build", autospec=True, side_effect=build) as made:
            tab = TapTab("parent", Mock(), SimpleNamespace(selected_iface=None))
            # The app does all of this whether or not the page was ever opened.
            tab.on_interface_changed()
            tab.shutdown()
            tab.stop_workers()
            self.assertFalse(tab.busy)
            made.assert_not_called()
            tab.on_show()
            tab.on_show()
            made.assert_called_once_with(tab, "parent")


class AppWiringTests(unittest.TestCase):
    def test_opening_the_page_tells_the_tab(self):
        app = PiNTApp.__new__(PiNTApp)
        app.root, app._page_title, app._flow_tab, app._tap_tab = Mock(), Mock(), Mock(), Mock()
        app._rail, app._adapter, app._stop_title, app._flow_status = Mock(), Mock(), Mock(), Mock()
        app._state = SimpleNamespace(selected_iface=None)
        app._panels, app._active_panel = {key: Mock() for key in ("port", "flow", "tap")}, None
        app._navigate("port")
        app._tap_tab.on_show.assert_not_called()
        app._navigate("tap")
        app._tap_tab.on_show.assert_called_once_with()
        app._panels["tap"].tkraise.assert_called_once_with()

    def test_sidebar_marks_a_running_tap_and_close_stops_it(self):
        app = PiNTApp.__new__(PiNTApp)
        app.root, app._tap_tab, app._flow_tab, app._listener_tab = Mock(), Mock(), Mock(), Mock()
        rail = app._rail = Rail.__new__(Rail)
        rail._running, rail._lights, rail._tops, rail._row = set(), {}, {"flow": 300, "tap": 338}, 38
        rail._stop_lights, rail.delete, rail.winfo_width, rail.px = Mock(), Mock(), lambda: 220, lambda size: size
        rail.later = Mock()
        with patch("gui.rail.Pill") as light, patch("gui.rail.motion.moving", return_value=False):
            app._tap_status(True)
            app._tap_status(True)
            self.assertEqual(light.call_count, 1)
            self.assertEqual(light.call_args.args[1:3], (186, 352))  # Beside PiNT Tap.
            drawn = rail._lights["tap"].item
            app._tap_status(False)
        rail.delete.assert_called_once_with(drawn)
        self.assertEqual(rail._lights, {})
        app._close()
        app._tap_tab.shutdown.assert_called_once_with()
        app._listener_tab.shutdown.assert_called_once_with()
        app.root.destroy.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
