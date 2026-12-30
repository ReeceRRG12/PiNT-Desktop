"""Exercise UI callbacks without creating windows or sending network traffic."""

import socket
import csv
import sys
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from tkinter import TclError
from types import SimpleNamespace
from unittest.mock import ANY, Mock, call, patch

import psutil

from gui import motion, native, theme
from gui.arp_tab import ArpTab
from gui.draw import Pill
from gui.export_tab import ExportTab
from gui.ip_tab import IpTab
from gui.monitor_tab import _find_psutil_iface
from gui.mdns_tab import MdnsTab
from gui.port_tab import PortTab
from gui.portscan_tab import PortScanTab
from gui.scale_manager import (
    _windows_screen, detect_scale, window_position, window_size)
from gui.snmp_tab import SnmpTab
from gui.widgets import (
    HAND, Button, ScrollBar, SignalLine, Table, Tabs, copies, open_over, redraw_when_shown, release_hidden_focus,
    scroll_area, set_pointer, shorten, toolbar_status)
from pint import PiNTApp
from session import SessionManager


class MonitorAdapterTests(unittest.TestCase):
    def _find(self, selected, scapy, addresses):
        with patch("scapy.all.conf", SimpleNamespace(ifaces=scapy)), patch(
                "psutil.net_if_addrs", return_value=addresses), patch(
                "psutil.net_if_stats", return_value={
                    name: SimpleNamespace(isup=True) for name in addresses}):
            return _find_psutil_iface(selected)

    def test_selected_unassigned_adapter_is_matched_by_name(self):
        addresses = {"en0": [SimpleNamespace(family=socket.AF_INET, address="192.0.2.1")],
                     "en9": []}
        self.assertEqual(self._find("en9", {}, addresses), "en9")

    def test_selected_missing_adapter_does_not_fall_back_to_wifi(self):
        addresses = {"Wi-Fi": [SimpleNamespace(family=socket.AF_INET, address="192.0.2.1")]}
        selected = SimpleNamespace(ip="0.0.0.0", mac="00:11:22:33:44:55")
        self.assertIsNone(self._find("missing", {"missing": selected}, addresses))

    def test_windows_unassigned_adapter_matches_mac_with_different_separators(self):
        addresses = {"Wi-Fi": [SimpleNamespace(family=socket.AF_INET, address="192.0.2.1")],
                     "Ethernet": [SimpleNamespace(family=psutil.AF_LINK, address="00-11-22-33-44-55")]}
        selected = SimpleNamespace(ip="0.0.0.0", mac="00:11:22:33:44:55")
        self.assertEqual(self._find("npcap-guid", {"npcap-guid": selected}, addresses), "Ethernet")

    def test_ambiguous_ip_does_not_select_an_arbitrary_adapter(self):
        addresses = {name: [SimpleNamespace(family=socket.AF_INET, address="192.0.2.1")]
                     for name in ("Ethernet", "Wi-Fi")}
        selected = SimpleNamespace(ip="192.0.2.1", mac="")
        self.assertIsNone(self._find("npcap-guid", {"npcap-guid": selected}, addresses))

    def test_auto_detect_still_selects_active_ipv4_adapter(self):
        addresses = {"lo0": [SimpleNamespace(family=socket.AF_INET, address="127.0.0.1")],
                     "en0": [SimpleNamespace(family=socket.AF_INET, address="192.0.2.1")]}
        self.assertEqual(self._find(None, {}, addresses), "en0")


class PortScanCallbackTests(unittest.TestCase):
    def _tab(self):
        tab = PortScanTab.__new__(PortScanTab)
        for name in ("_root", "_status", "_scan_btn", "_copy_btn", "_detail", "_tree"):
            setattr(tab, name, Mock())
        tab._tree.get_children.return_value = []
        tab._root.after.side_effect = lambda delay, callback, *args: callback(*args)
        tab._progress, tab._state = {}, SimpleNamespace(selected_iface="en9")
        tab._host_var = Mock(get=Mock(return_value="192.0.2.10"))
        tab._preset_var = Mock(get=Mock(return_value="Web"))
        tab._timeout_var = Mock(get=Mock(return_value="1"))
        return tab

    @patch("gui.portscan_tab.widgets.copy_to_clipboard")
    @patch("gui.portscan_tab.threading.Thread")
    def test_result_and_copy_keep_original_host_after_user_edits_input(self, thread, copy):
        tab = self._tab()
        tab._start_scan()
        tab._host_var.get.return_value = "192.0.2.99"
        tab._update_ui([{"port": 443, "service": "HTTPS"}])
        self.assertIn("192.0.2.10", tab._status.configure.call_args.kwargs["text"])
        tab._copy()
        self.assertIn("192.0.2.10", copy.call_args.args[1])
        self.assertNotIn("192.0.2.99", copy.call_args.args[1])
        self.assertEqual(thread.call_args.kwargs["args"][0], "192.0.2.10")

    @patch("network.port_scanner.scan_ports", side_effect=OSError("resolver failed"))
    def test_worker_failure_restores_scan_button_and_displays_error(self, scan):
        tab = self._tab()
        tab._run_scan("192.0.2.10", [80], 1)
        tab._scan_btn.configure.assert_called_with(state="normal")
        tab._detail.configure.assert_called_with(text="resolver failed")
        self.assertIn("failed", tab._status.configure.call_args.kwargs["text"])


class QueuedScanTests(unittest.TestCase):
    def test_callbacks_queued_before_picker_or_clear_cannot_apply(self):
        from gui.scan_run import Run
        from gui.ip_tab import IpTab
        from gui.snmp_tab import SnmpTab
        from gui.arp_tab import ArpTab

        def arp(*args, **kw):
            kw["callback"]([{}])
            kw["error_callback"]("late")

        def mdns(done, **kw):
            done([{}])
            kw["error_callback"]("late")

        def tcp(*args, **kw):
            kw["progress_callback"](1, 2)
            kw["done_callback"]([{}])

        def port(done, **kw):
            done(None)
            kw["error_callback"]("late")

        cases = (
            (ArpTab._run_scan, ("192.0.2.0/30", 1, "a"), "arp_scanner.scan_arp", arp),
            (MdnsTab._run_scan, (1, "a"), "mdns_scanner.scan_mdns", mdns),
            (PortTab._run_scan, (1, "a"), "scanner.scan", port),
            (IpTab._run_scan, ("a",), "ip_info.get_ip_config", lambda *_: {}),
            (PortScanTab._run_scan, ("host", [80], 1, "a"), "port_scanner.scan_ports", tcp),
            (SnmpTab._run_query, ("host", "public", "1.3.6", 161, 1, "GET", "a"),
             "snmp_query.snmp_get", lambda *a, **kw: ("value", None)),
        )
        for worker, args, target, fake in cases:
            for change in ("adapter", "session", "superseded"):
                with self.subTest(target=target, change=change), patch("network." + target, side_effect=fake):
                    tab = Mock()
                    tab._state = SimpleNamespace(adapter_generation=1, session=SessionManager())
                    tab._handle_result = lambda *a: PortTab._handle_result(tab, *a)
                    run = Run(tab)
                    worker(tab, *args, run)
                    self.assertTrue(tab._root.after.called)
                    if change == "adapter":
                        tab._state.adapter_generation += 2  # Away and back.
                    elif change == "session":
                        tab._state.session.clear()
                    else:
                        Run(tab)
                        self.assertTrue(run.cancel.is_set())
                    for scheduled in tab._root.after.call_args_list:
                        scheduled.args[1](*scheduled.args[2:])
                    for method in (tab._update_ui, tab._scan_error, tab._finish_error, tab._set_progress):
                        method.assert_not_called()


class AppCallbackTests(unittest.TestCase):
    @patch("pint.get_iface_display", return_value="Auto-detect")
    @patch("pint.InterfacePicker", return_value=SimpleNamespace(result=None))
    def test_change_interface_can_return_to_auto_detect(self, picker, display):
        app = PiNTApp.__new__(PiNTApp)
        app.root = Mock()
        app._state = SimpleNamespace(selected_iface="en9")
        app._adapter = Mock()
        app._listener_tab = Mock()
        app._monitor_tab, app._arp_tab, app._tap_tab = Mock(), Mock(), Mock()
        app._change_interface()
        self.assertIsNone(app._state.selected_iface)
        app._adapter.show.assert_called_once_with("Auto-detect")
        app._monitor_tab._stop.assert_called_once()
        app._arp_tab.on_interface_changed.assert_called_once()
        app._listener_tab.on_interface_changed.assert_called_once()

    def test_session_summary_distinguishes_unknown_dhcp_from_static(self):
        session = SessionManager()
        session.add_ip_snapshot({"ip": "192.0.2.10"}, [])
        session.add_ip_snapshot({"ip": "192.0.2.11", "dhcp_enabled": False}, [])
        session.add_ip_snapshot({"ip": "192.0.2.12", "dhcp_enabled": True,
                                 "dhcp_server": "192.0.2.1"}, [])
        tab = ExportTab.__new__(ExportTab)
        tab._state = SimpleNamespace(session=session)
        tab._tree = Mock()
        tab._tree.get_children.return_value = []
        tab._status = Mock()
        tab._export_btn = Mock()
        tab.refresh()
        summaries = [call.kwargs["values"][2] for call in tab._tree.insert.call_args_list]
        self.assertEqual(summaries, ["192.0.2.10 (DHCP status unavailable)",
                                    "192.0.2.11 (static)",
                                    "192.0.2.12 via 192.0.2.1"])


class DialogTests(unittest.TestCase):
    def test_a_dialog_opens_in_the_middle_of_the_main_window(self):
        """CustomTkinter scales the size it is given, but Tk takes the place in real pixels."""
        for scale, place, size, expected in ((1, (100, 50), (1000, 700), "600x400+300+200"),
                                             (1.5, (100, 50), (1000, 700), "600x400+400+275"),
                                             (2, (100, 50), (500, 350), "600x400+100+50"),
                                             (1, (-1900, -40), (1000, 700), "600x400+-1700+110")):
            for shown in (True, False):
                with self.subTest(scale=scale, place=place, shown=shown):
                    window, parent = Mock(), Mock(_current_width=size[0], _current_height=size[1])
                    window._get_window_scaling.return_value = scale
                    parent.winfo_viewable.return_value = shown
                    # Before the main window is drawn, only the place it was given is right.
                    parent.winfo_x.return_value, parent.winfo_y.return_value = place if shown else (0, 0)
                    parent.geometry.return_value = f"200x200+{place[0]}+{place[1]}"
                    open_over(window, parent, 600, 400)
                    window.geometry.assert_called_once_with(expected)

    def test_a_dialog_goes_by_the_size_the_main_window_is_growing_to(self):
        """At launch, macOS draws the main window small first and reports that size for a moment."""
        window, parent = Mock(), Mock(_current_width=1240, _current_height=820)
        window._get_window_scaling.return_value = 1
        parent.winfo_x.return_value, parent.winfo_y.return_value = 34, 47

        def draw():
            parent._current_width, parent._current_height = 600, 500
        parent.update_idletasks.side_effect = draw
        open_over(window, parent, 660, 480)
        window.geometry.assert_called_once_with("660x480+324+217")

    def test_a_windows_dialog_has_pints_icon(self):
        """CustomTkinter puts its own in the title bar unless the dialog already has one."""
        for system, expected in (("win32", 1), ("darwin", 0)):
            with self.subTest(system=system), patch("gui.native.sys.platform", system):
                window, parent = Mock(), Mock(_current_width=1240, _current_height=820)
                window._get_window_scaling.return_value = 1
                parent.winfo_x.return_value = parent.winfo_y.return_value = 0
                open_over(window, parent, 660, 480)
                self.assertEqual(window.iconbitmap.call_count, expected)
        with patch("gui.native.sys.platform", "win32"):
            native.show_icon(window)
        icon = Path(window.iconbitmap.call_args.args[0])
        self.assertTrue(icon.name == "logo.ico" and icon.is_file(), icon)

    def test_long_names_are_cut_to_the_room_there_is(self):
        with patch("gui.widgets.font.Font") as made:
            made.return_value.measure.side_effect = lambda text: 10 * len(text)
            self.assertEqual(shorten("USB LAN", "face", 70), "USB LAN")
            self.assertEqual(shorten("USB LAN adapter", "face", 90), "USB LAN…")
            self.assertEqual(shorten("USB LAN", "face", 0), "…")


class TabsTests(unittest.TestCase):
    def test_the_open_tab_stays_lit_while_a_test_locks_them(self):
        tabs = SimpleNamespace(_chosen=None, _buttons={"speed": Mock(), "server": Mock()}, _underline=Mock())
        Tabs.select(tabs, "server")
        locked = {name: button.configure.call_args.kwargs["text_color_disabled"] for name, button in tabs._buttons.items()}
        self.assertEqual(locked["server"], theme.ACCENT)
        self.assertNotEqual(locked["speed"], theme.ACCENT)


class PointerTests(unittest.TestCase):
    """Moving the pointer over something may light it up, but must not flash it or move the page."""

    def _card(self, value):
        box, text = Mock(), Mock()
        box.winfo_children.return_value = [text]
        box.cget.return_value = theme.PANEL
        with patch("gui.widgets.tk.Misc.bind") as whole:
            copies(box, Mock(), lambda: value)
        return box, text, {bound.args[1]: bound.args[2] for bound in whole.call_args_list}

    def test_a_card_lights_up_as_a_whole(self):
        """Its parts would each report the pointer, and the card would flash as it crossed from one to the next."""
        box, text, whole = self._card("192.0.2.10")
        self.assertEqual(list(whole), ["<Enter>", "<Leave>"])
        for part in (box, text):
            self.assertEqual([bound.args[0] for bound in part.bind.call_args_list], ["<ButtonRelease-1>"])

    def test_lighting_a_card_changes_only_its_colour_and_the_pointer(self):
        """Tk asks for a frame's first size again when its pointer is set, and the page would jump."""
        box, text, whole = self._card("192.0.2.10")
        with patch("gui.widgets.set_pointer") as pointer:
            whole["<Enter>"](None)
            box.cget.return_value = theme.RAISED
            whole["<Leave>"](None)
        self.assertEqual(box.configure.call_args_list, [call(fg_color=theme.RAISED), call(fg_color=theme.PANEL)])
        text.configure.assert_not_called()
        self.assertEqual(pointer.call_args_list, [call(box, HAND), call(text, HAND), call(box, ""), call(text, "")])

    def test_a_card_without_a_value_stays_dark(self):
        box, _text, whole = self._card(None)
        whole["<Enter>"](None)
        box.configure.assert_not_called()

    def test_the_pointer_is_set_on_the_parts_and_never_on_the_frame(self):
        control = Mock()
        canvas, label, inner = (Mock(spec=kind) for kind in (tk.Canvas, tk.Label, tk.Frame))
        with patch("gui.widgets.tk.Misc.winfo_children", return_value=[canvas, label, inner]):
            set_pointer(control, HAND)
        for part in (canvas, label):
            part.configure.assert_called_once_with(cursor=HAND)
        for frame in (control, inner):
            frame.configure.assert_not_called()

    def test_switching_a_button_on_or_off_does_not_touch_its_frame(self):
        for state, shape in (("normal", HAND), ("disabled", "")):
            button = Mock(_state=state)
            with self.subTest(state=state), patch("gui.widgets.set_pointer") as pointer:
                Button._set_cursor(button)
                pointer.assert_called_once_with(button, shape)
                button.configure.assert_not_called()

    def test_a_button_is_coloured_in_a_way_that_works_on_windows(self):
        """CustomTkinter draws round corners there with letters. Its itemconfigure fails on them, and PiNT would not open."""
        button = Mock(_text_label=Mock(), _image_label=None)
        Button._paint(button, theme.RAISED)
        button._canvas.itemconfig.assert_called_once_with("inner_parts", outline=theme.RAISED, fill=theme.RAISED)
        button._canvas.itemconfigure.assert_not_called()

    def test_a_button_fades_only_to_another_colour(self):
        for resting, fades in ((theme.RAISED, 0), (theme.PANEL, 1)):
            button = Mock(_shown=theme.RAISED)
            button._resting.return_value = resting
            with self.subTest(fades=fades), patch("gui.widgets.motion.animate") as animate:
                Button._fade(button)
                self.assertEqual(animate.call_count, fades)

    def test_a_table_redraws_only_when_the_pointer_reaches_another_row(self):
        table = Mock(_under="one", _w=".table")
        table.tag_has.return_value = True
        Table._point(table, "one")
        table.tk.call.assert_not_called()
        Table._point(table, "two")
        self.assertEqual(table.tk.call.call_args_list, [
            call(".table", "tag", "remove", "under", "one"), call(".table", "tag", "add", "under", "two")])
        table._under = ""
        table.tk.call.reset_mock()
        Table._point(table, "")
        table.tk.call.assert_not_called()

    def test_adding_a_row_never_reads_the_whole_table(self):
        table = Table.__new__(Table)
        table._empty = Mock()
        with patch("tkinter.ttk.Treeview.insert", return_value="I001") as insert, patch(
                "tkinter.ttk.Treeview.get_children", side_effect=AssertionError("Read every row")):
            self.assertEqual(table.insert("", "end", values=("a",)), "I001")
        insert.assert_called_once_with("", "end", values=("a",))
        table._empty.place_forget.assert_called_once_with()


class RedrawTests(unittest.TestCase):
    """Tk 8.6 on macOS can leave a page blank when it is hidden and then shown again."""

    children = {".page": [".page.card"], ".page.card": [".page.card.text"], ".page.card.text": [],
                ".menu": [], ".hidden": [".hidden.text"], ".hidden.text": []}

    def _tk(self, command, action, path, *options):
        if command == "event":
            self.assertEqual((action, *options),
                             ("generate", "<Expose>", "-width", 300, "-height", 200))
            self.drawn.append(path)
        return {"exists": int(path in self.children), "viewable": int("hidden" not in path),
                "children": " ".join(self.children.get(path, ())),
                "width": 300, "height": 200}.get(action)

    def _watch(self, platform="darwin", version=8.6):
        root, self.drawn = Mock(), []
        root.tk.call.side_effect = self._tk
        root.tk.splitlist.side_effect = str.split
        with patch("gui.widgets.sys.platform", platform), patch(
                "gui.widgets.tk.TkVersion", version):
            redraw_when_shown(root)
        return root

    def _show(self, root, *paths):
        shown = root.bind_all.call_args.args[1]
        for path in paths:
            shown(SimpleNamespace(widget=path))

    def test_everything_that_reappears_is_redrawn_once(self):
        root = self._watch()
        root.bind_all.assert_called_once_with("<Map>", ANY, add="+")
        self._show(root, ".page.card", ".page", ".menu")
        self.assertEqual(self.drawn, [])
        root.after_idle.assert_called_once()
        root.after_idle.call_args.args[0]()
        self.assertCountEqual(self.drawn, [".page", ".page.card", ".page.card.text", ".menu"])

    def test_hidden_and_closed_parts_are_left_alone(self):
        root = self._watch()
        self._show(root, ".hidden", ".closed")
        root.after_idle.call_args.args[0]()
        self.assertEqual(self.drawn, [])

    def test_each_later_change_is_redrawn_too(self):
        root = self._watch()
        for _ in range(2):
            self._show(root, ".menu")
            root.after_idle.call_args.args[0]()
        self.assertEqual(root.after_idle.call_count, 2)
        self.assertEqual(self.drawn, [".menu", ".menu"])

    def test_windows_and_tk_9_do_not_need_it(self):
        for platform, version in (("win32", 8.6), ("darwin", 9.0)):
            with self.subTest(platform=platform, version=version):
                self._watch(platform, version).bind_all.assert_not_called()

    def test_a_hidden_box_gives_up_the_keyboard(self):
        """Return in a hidden box, or Space on a hidden button, would still start its scan."""
        for focus, hidden, moves in ((".page.card.entry", ".page", True), (".page.entry", ".page.entry", True),
                                     (".page2.entry", ".page", False), (".", ".page", False), ("", ".page", False)):
            with self.subTest(focus=focus, hidden=hidden):
                root = Mock()
                root.tk.call.return_value = focus
                release_hidden_focus(root)
                root.bind_all.assert_called_once_with("<Unmap>", ANY, add="+")
                root.bind_all.call_args.args[1](SimpleNamespace(widget=hidden))
                root.tk.call.assert_called_once_with("focus", "-lastfor", root)
                self.assertEqual(root.focus_set.called, moves)

    def test_app_starts_watching_before_it_builds_its_pages(self):
        steps, root = Mock(), Mock()
        with patch("pint.InterfacePicker", return_value=SimpleNamespace(result=None)), patch(
                "pint.ttk.Style"), patch("pint.motion.allow"), patch(
                "gui.scale_manager.window_size", return_value=(1000, 700)), patch(
                "gui.scale_manager.window_position", return_value=""), patch(
                "pint.widgets.redraw_when_shown", steps.watch), patch.object(
                PiNTApp, "_build_sidebar", steps.sidebar), patch.object(
                PiNTApp, "_build_content", steps.content), patch.object(PiNTApp, "_navigate"):
            PiNTApp(root)
        self.assertEqual([call[0] for call in steps.mock_calls], ["watch", "sidebar", "content"])
        steps.watch.assert_called_once_with(root)


class WindowSizeTests(unittest.TestCase):
    """Windows display scaling must come off the screen size once, and the window must fit."""

    # Scaling, edges of the space above the taskbar, what Tk reports, expected size and density.
    # Tk's figure already has the scaling taken off.
    WINDOWS = (
        (1.0, (0, 0, 1366, 720), (1366, 768), (1240, 680), 0.9),
        (1.0, (0, 0, 1920, 1032), (1920, 1080), (1240, 820), 1.0),
        (1.25, (0, 0, 1728, 911), (1382, 777), (1240, 688), 0.9),
        (1.25, (0, 0, 1920, 1020), (1536, 864), (1240, 776), 1.0),
        (1.5, (0, 0, 1920, 1008), (1280, 720), (1240, 632), 0.9),
        (1.5, (-1920, 300, 0, 1308), (1280, 720), (1240, 632), 0.9),
        (1.75, (0, 0, 1920, 996), (1097, 617), (1081, 529), 0.9),
        (2.0, (0, 0, 3840, 2064), (1920, 1080), (1240, 820), 1.0))

    def _root(self, tk_screen, scaling):
        root = Mock()
        root.winfo_screenwidth.return_value, root.winfo_screenheight.return_value = tk_screen
        # Tk does not know where Windows put the window until it is on screen.
        root.winfo_x.return_value = root.winfo_y.return_value = 0
        root._get_window_scaling.return_value = scaling
        return root

    def _screen(self, area, at=(26, 26)):
        return patch("gui.scale_manager._windows_screen", return_value=area and area + at)

    def test_windows_uses_the_real_space_on_scaled_displays(self):
        for scaling, area, tk_screen, size, density in self.WINDOWS:
            with self.subTest(scaling=scaling, area=area), self._screen(area):
                root = self._root(tk_screen, scaling)
                self.assertEqual(window_size(root), size)
                self.assertEqual(detect_scale(root), density)

    def test_size_does_not_depend_on_what_tk_reports_on_windows(self):
        for tk_screen in ((1382, 777), (1728, 971), (1, 1)):
            with self._screen((0, 0, 1728, 911)):
                self.assertEqual(window_size(self._root(tk_screen, 1.25)), (1240, 688))

    def test_window_stays_clear_of_the_taskbar_wherever_windows_would_put_it(self):
        for scaling, area, tk_screen, (width, height), _ in self.WINDOWS:
            for step in range(0, 400, 26):
                at = area[0] + step, area[1] + step
                with self.subTest(scaling=scaling, area=area, step=step), self._screen(area, at):
                    x, y = map(int, window_position(self._root(tk_screen, scaling))[1:].split("+"))
                    self.assertTrue(area[0] <= x <= at[0] and area[1] <= y <= at[1])
                    # Measured at 100% scaling, the title bar and border add 39 to the height.
                    self.assertLessEqual(x + (width + 16) * scaling, area[2] + 1)
                    self.assertLessEqual(y + (height + 39) * scaling, area[3])

    def test_windows_keeps_its_own_position_when_the_window_fits(self):
        for at, place in (((156, 156), "+156+156"), ((182, 182), "+182+172")):
            with self._screen((0, 0, 1920, 1032), at):
                self.assertEqual(window_position(self._root((1920, 1080), 1.0)), place)

    def test_without_an_answer_from_windows_the_figure_from_tk_is_not_scaled_again(self):
        with self._screen(None):
            self.assertEqual(window_size(self._root((1280, 720), 1.5)), (1216, 608))
            self.assertEqual(window_position(self._root((1280, 720), 1.5)), "")

    def test_mac_is_unchanged(self):
        with patch.object(sys, "platform", "darwin"):
            for tk_screen, size, density in (((1728, 1117), (1240, 820), 1.0),
                                             ((1280, 800), (1216, 688), 0.9)):
                root = self._root(tk_screen, 1)
                self.assertEqual((window_size(root), detect_scale(root)), (size, density))
                self.assertEqual(window_position(root), "")

    def test_app_opens_with_that_size_and_position(self):
        for area, geometry in (((0, 0, 1728, 911), "1240x688+158+1"), (None, "1240x665")):
            root = self._root((1382, 777), 1.25)
            with self.subTest(area=area), self._screen(area, (192, 192)), patch(
                    "pint.InterfacePicker", return_value=SimpleNamespace(result=None)), patch(
                    "pint.ttk.Style"), patch("pint.motion.allow"), patch.object(
                    PiNTApp, "_build_sidebar"), patch.object(
                    PiNTApp, "_build_content"), patch.object(PiNTApp, "_navigate"):
                PiNTApp(root)
            root.geometry.assert_called_once_with(geometry)
            root.minsize.assert_called_once_with(1000, 640)

    @unittest.skipUnless(sys.platform == "win32", "Asks Windows about its screen")
    def test_windows_reports_the_free_space_and_where_the_window_is(self):
        import ctypes
        user32 = ctypes.windll.user32
        desktop = SimpleNamespace(wm_frame=lambda: hex(user32.GetDesktopWindow()))
        left, top, right, bottom, x, y = _windows_screen(desktop)
        self.assertTrue(0 < right - left <= user32.GetSystemMetrics(0))
        self.assertTrue(0 < bottom - top <= user32.GetSystemMetrics(1))
        self.assertEqual((x, y), (0, 0))


class ButtonRoomTests(unittest.TestCase):
    """A short window or a long line of text must not hide a page's buttons."""

    TABS = ((ArpTab, "arp_tab", {"Copy", "Export XLSX"}), (ExportTab, "export_tab", {"Clear session"}),
            (MdnsTab, "mdns_tab", {"Copy", "Export CSV"}), (PortScanTab, "portscan_tab", {"Copy"}),
            (SnmpTab, "snmp_tab", {"Copy"}))

    def _build(self, tab, module):
        """Return a page, its table, and its parts in the order that Tk gives them room."""
        order = []

        class Part:
            def __init__(self, master=None, text="", *args, **options):
                self.master, self.text = master, text

            def __getattr__(self, name):
                setattr(self, name, Mock())
                return vars(self)[name]

            def pack(self, before=None, after=None, side="top", **options):
                order.insert(order.index(before) if before else
                             order.index(after) + 1 if after else len(order), self)
                self.side = side

        page = Part()
        table = Part(page)
        with patch(f"gui.{module}.ctk") as ctk, patch(f"gui.{module}.widgets") as widgets, patch(
                f"gui.{module}.tk", create=True), patch("gui.theme.font"), patch.object(
                ArpTab, "_detect_subnet", return_value="192.0.2.0/24"), patch(
                "gui.widgets.status_label", Part), patch("gui.port_tab.LinkMap"):
            ctk.CTkFrame = ctk.CTkLabel = widgets.scroll_area = Part
            widgets.primary_button = widgets.secondary_button = Part
            widgets.toolbar_status = toolbar_status
            widgets.results_tree.return_value = Mock(), table
            built = tab(page, Mock(), Mock())
        return built, table, order

    def test_buttons_get_their_room_before_the_table_and_the_text_beside_them(self):
        for tab, module, names in self.TABS:
            with self.subTest(module):
                _, table, order = self._build(tab, module)
                below = [made for made in order if made.text in names]
                self.assertEqual({made.text for made in below}, names)
                (bar,) = {made.master for made in below}
                self.assertEqual(bar.side, "bottom")
                self.assertLess(order.index(bar), order.index(table))
                (beside,) = (made for made in order if made.master is bar and made not in below)
                self.assertLess(max(map(order.index, below)), order.index(beside))

    def test_buttons_get_their_room_before_the_status_which_wraps_beside_them(self):
        for tab, module, _ in (*self.TABS, (IpTab, "ip_tab", ()), (PortTab, "port_tab", ())):
            with self.subTest(module):
                built, _, order = self._build(tab, module)
                status = getattr(built, "status", None) or built._status
                *buttons, last = (made for made in order if made.master is status.master)
                self.assertTrue(buttons)
                self.assertIs(last, status)
                status._get_widget_scaling.return_value = 1.25
                resized = status._bind.call_args.args[2]
                resized(SimpleNamespace(width=505))
                status.configure.assert_called_with(wraplength=400)

    def test_port_id_buttons_get_their_room_before_the_cards(self):
        tab, _, order = self._build(PortTab, "port_tab")
        tab._scan_generation = tab._state.adapter_generation
        tab._session_generation = tab._state.session.generation
        tab._update_ui({"protocol": "LLDP", "ip": "192.0.2.1"}, Mock())
        body = tab._cards.master
        self.assertEqual([made for made in order if made.master is body], [tab._footer, tab._btn_frame, tab._cards])
        self.assertEqual([tab._footer.side, tab._btn_frame.side, tab._cards.side], ["bottom", "bottom", "top"])
        self.assertEqual([made for made in order if made.master is tab._btn_frame], [tab.copy_btn, tab._ql_frame])
        self.assertLess(order.index(body), order.index(tab._help))
        for part in (tab._cards, body):
            part.bind.assert_called_with("<Configure>", tab._fit_cards, add="+")

    def test_port_id_cards_ask_for_the_height_they_need(self):
        tab = PortTab.__new__(PortTab)
        tab._cards = Mock()
        tab._cards.winfo_reqheight.return_value = 300
        tab._cards._get_widget_scaling.return_value = 1.25
        tab._fit_cards(None)
        tab._cards.configure.assert_called_once_with(height=240)

    def test_scroll_areas_use_the_bar_that_hides_itself(self):
        with patch("gui.widgets.ctk.CTkScrollableFrame") as made, patch("gui.widgets.ScrollBar") as bar:
            area = scroll_area(Mock())
        self.assertIs(area, made.return_value)
        area._scrollbar.grid_forget.assert_called_once_with()
        area._parent_canvas.configure.assert_called_once_with(yscrollcommand=bar.return_value.set)
        self.assertEqual(bar.call_args.args, (area._parent_frame, area._parent_canvas.yview))


class ScrollBarTests(unittest.TestCase):
    def bar(self, length=200, across=False, scale=1):
        bar = ScrollBar.__new__(ScrollBar)
        bar._across, bar._held, bar._near, bar._first, bar._last = across, None, False, 0.0, 1.0
        bar.clear, bar.px, bar._command = Mock(), lambda size: round(size * scale), Mock()
        bar.winfo_height = lambda: 10 if across else length
        bar.winfo_width = lambda: length if across else 10
        return bar

    def test_the_whole_handle_drags_to_both_ends_without_jumping(self):
        for across in (False, True):
            for scale, visible in ((1, 0.01), (1.5, 0.01), (1, 0.4)):
                with self.subTest(across=across, scale=scale, visible=visible), patch("gui.widgets.Pill") as handle:
                    bar = self.bar(across=across, scale=scale)
                    bar.set(0, visible)
                    size = handle.call_args.args[3 if across else 4]
                    self.assertEqual(size, max(round(28 * scale), visible * 200))

                    def point(at):
                        return SimpleNamespace(x=at, y=-1) if across else SimpleNamespace(y=at, x=-1)

                    for grab in (1, size / 2, size - 1):
                        bar._command.reset_mock()
                        bar._press(point(grab))
                        bar._command.assert_not_called()
                        for progress in (0, 0.5, 1, 1.1, -0.1):
                            bar._drag(point(grab + progress * (200 - size)))
                            command, first = bar._command.call_args.args
                            self.assertEqual(command, "moveto")
                            self.assertAlmostEqual(first, min(1, max(0, progress)) * (1 - visible))
                        bar._release(None)
                        bar._drag(point(100))
                        self.assertEqual(bar._command.call_count, 5)

    def test_only_the_track_outside_the_painted_handle_pages(self):
        bar = self.bar()
        with patch("gui.widgets.Pill"):
            bar.set(0.495, 0.505)  # The 28-pixel handle runs from 86 to 114.
            for y in (85, 87, 113, 115):
                bar._press(SimpleNamespace(y=y))
                bar._release(None)
            self.assertEqual(bar._command.call_args_list, [call("scroll", -1, "pages"), call("scroll", 1, "pages")])

    def test_short_tracks_keep_the_handle_inside_and_allow_travel_when_possible(self):
        for length in (1, 20):
            with self.subTest(length=length), patch("gui.widgets.Pill") as handle:
                bar = self.bar(length)
                bar.set(0.99, 1.0)
                _, start, _, size = handle.call_args.args[1:5]
                self.assertGreaterEqual(start, 0)
                self.assertAlmostEqual(start + size, length)
                bar._press(SimpleNamespace(y=length - 1))
                bar._drag(SimpleNamespace(y=0))
                if length == 1:
                    bar._command.assert_not_called()
                else:
                    bar._command.assert_called_once_with("moveto", 0)
                bar.set(0, 1)
                bar._command.reset_mock()
                bar._press(SimpleNamespace(y=0))
                bar._drag(SimpleNamespace(y=length))
                bar._command.assert_not_called()

    def test_a_scroll_bar_shows_only_when_there_is_something_to_scroll(self):
        bar = self.bar(300)
        with patch("gui.widgets.Pill") as handle:
            for first, last, shown in (("0.0", "0.8", (2, 0, 5, 240)), ("0.2", "1.0", (2, 60, 5, 240)),
                                       ("0.0", "1.0", None), ("0.0", "0.01", (2, 0, 5, 28)),
                                       ("0.99", "1.0", (2, 272, 5, 28))):
                handle.reset_mock()
                bar.set(first, last)
                with self.subTest(first=first, last=last):
                    self.assertEqual(handle.call_count, bool(shown))
                    if shown:
                        for got, wanted in zip(handle.call_args.args[1:5], shown):
                            self.assertAlmostEqual(got, wanted)
            # Drawing it is not free, so it is left alone when nothing has changed.
            handle.reset_mock()
            bar.set("0.99", "1.0")
            handle.assert_not_called()


class MdnsExportTests(unittest.TestCase):
    def _tab(self):
        tab = MdnsTab.__new__(MdnsTab)
        tab._results = [{"friendly": "打印机 — Café", "type": "Printer",
                         "ip": "192.0.2.1", "raw": "打印机._ipp._tcp.local"}]
        tab.status = Mock()
        return tab

    def test_devices_left_out_of_the_main_view_are_counted(self):
        tab = self._tab()
        tab._tree, tab.toggle_btn, tab._filter_var = Mock(), Mock(), Mock(get=Mock(return_value=""))
        tab._tree.get_children.return_value = ()
        tab._view_mode = "simple"
        tab._results = [dict(friendly=name, type=kind, ip="192.0.2.1", raw=name, simple=simple) for name, kind, simple in (
            ("Printer", "_ipp._tcp", True), ("Stage-Box-1", "_netaudio-arc._udp", False), ("Amp", "_netaudio-arc._udp", False))]
        label = lambda: tab.toggle_btn.configure.call_args.kwargs["text"]
        shown = lambda: [call.kwargs["values"][0] for call in tab._tree.insert.call_args_list]
        tab._apply_filter()
        self.assertEqual((shown(), label()), (["Printer"], "Show 2 more"))
        tab._filter_var.get.return_value = "AMP"
        tab._apply_filter()
        self.assertEqual(label(), "Show 1 more")
        tab._tree.insert.reset_mock()
        tab._toggle_view()
        self.assertEqual((shown(), label()), (["Amp"], "Show main services"))
        tab._filter_var.get.return_value = "printer"
        tab._toggle_view()
        self.assertEqual(label(), "Show all services")

    @patch("gui.mdns_tab.widgets.copy_to_clipboard")
    def test_copy_includes_only_visible_devices(self, copy):
        tab = self._tab()
        tab._root, tab._filter_var = Mock(), Mock(get=Mock(return_value="CAFÉ"))
        tab._results += [dict(friendly=name, type="Printer", ip="192.0.2.2", simple=True)
                         for name in ("Back office", "Café")]
        tab._view_mode = "simple"
        tab._copy()
        self.assertEqual(copy.call_args.args[1].splitlines()[1:], ["Café\tPrinter\t192.0.2.2"])
        tab._view_mode = "full"
        tab._copy()
        self.assertEqual(len(copy.call_args.args[1].splitlines()), 3)
        tab._filter_var.get.return_value = "no matches"
        tab._copy()
        self.assertEqual(copy.call_count, 2)

    def test_csv_export_opens_in_excel_with_its_accents(self):
        tab = self._tab()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "discovery.csv"
            with patch("gui.mdns_tab.filedialog.asksaveasfilename", return_value=str(path)), patch(
                    "gui.mdns_tab.open", wraps=open) as output:
                tab._export_csv()
            self.assertEqual(output.call_args.kwargs["encoding"], "utf-8-sig")
            self.assertTrue(path.read_bytes().startswith(b"\xef\xbb\xbfDevice Name,"))
            with path.open(encoding="utf-8-sig", newline="") as saved:
                rows = list(csv.reader(saved))
        self.assertEqual(rows[1], ["打印机 — Café", "Printer", "192.0.2.1",
                                   "打印机._ipp._tcp.local"])
        self.assertIn("Exported", tab.status.configure.call_args.kwargs["text"])

    @patch("gui.mdns_tab.filedialog.asksaveasfilename", return_value="unwritable.csv")
    @patch("gui.mdns_tab.open", side_effect=PermissionError("Permission denied"))
    def test_csv_save_failure_is_reported_without_escaping_callback(self, output, dialog):
        tab = self._tab()
        tab._export_csv()
        self.assertEqual(tab.status.configure.call_args.kwargs["text"],
                         "Export failed: Permission denied")


class MotionTests(unittest.TestCase):
    """Animations, on a pretend window and clock."""

    def setUp(self):
        self.now, self.timers = 0.0, {}
        self.window = Mock()
        self.window.after.side_effect = self.after
        self.window.after_cancel.side_effect = self.timers.pop
        self.widget = Mock(_root=Mock(return_value=self.window))
        self.enterContext(patch("gui.motion.perf_counter", side_effect=lambda: self.now))
        self.addCleanup(motion.allow, motion.allowed())
        self.addCleanup(motion.hold, False)
        motion.allow(True)
        self.seen, self.done = [], Mock()

    def after(self, wait, call):
        self.timers[f"after#{len(self.window.after.mock_calls)}"] = call
        return f"after#{len(self.window.after.mock_calls)}"

    def run_timers(self, limit=1000):
        while self.timers and limit:
            self.now, limit = self.now + motion.FRAME / 1000, limit - 1
            self.timers.pop(next(iter(self.timers)))()

    def test_it_moves_from_start_to_end_and_finishes_once(self):
        motion.animate(self.widget, 160, self.seen.append, self.done)
        self.run_timers()
        self.assertEqual((self.seen[0], self.seen[-1], self.seen), (0, 1, sorted(self.seen)))
        self.assertGreater(len(self.seen), 8)
        self.done.assert_called_once_with()

    def test_everything_that_moves_shares_its_frames(self):
        """On macOS each frame draws the whole window, so two movements must not cost twice as many."""
        for now, every, due in ((5.003, motion.FRAME, 5.008), (5.003, motion.SLOW_FRAME, 5.024),
                                (5.0239, motion.FRAME, 5.040)):  # Too close to 5.024, so it waits for the next.
            with self.subTest(now=now, every=every):
                self.now = now
                motion.animate(self.widget, 500, self.seen.append, every=every)
                self.assertAlmostEqual(now + self.window.after.call_args.args[0] / 1000, due, places=3)

    def test_repeating_lights_rest_and_stay_still_on_hidden_pages(self):
        """PiNT Tap and Monitor can run for hours, so their lights must cost next to nothing."""
        for shown, calm, moves in ((True, True, True), (True, False, True), (False, True, False), (False, False, False)):
            with self.subTest(shown=shown, calm=calm), patch("gui.widgets.comet"), patch(
                    "gui.widgets.glow"), patch("gui.widgets.motion.animate") as animate:
                line = SignalLine.__new__(SignalLine)
                line._calm, line.px = calm, lambda size: size
                for name in ("later", "picture", "coords"):
                    setattr(line, name, Mock())
                line.winfo_viewable = lambda: shown
                line.winfo_height, line.winfo_width = lambda: 7, lambda: 900
                line._travel()
                self.assertEqual(animate.called, moves)
                if not moves:
                    line.later.assert_called_once_with(500, line.paint)
                    continue
                _widget, duration, _step, done, _curve, every = animate.call_args.args
                done()
                rest = line.later.call_args.args[0]
                self.assertEqual(rest > 2 * duration, calm)
                self.assertEqual(every, motion.SLOW_FRAME if calm else motion.FRAME)

    def test_a_shape_is_not_drawn_again_in_the_same_colour(self):
        canvas = Mock()
        with patch("gui.draw._LINES", True):
            shape = Pill(canvas, 0, 0, 40, 20, 4, "#112233")
            shape.tint("#112233")
            canvas.itemconfigure.assert_not_called()
            shape.tint("#445566")
            shape.tint("#445566")
        canvas.itemconfigure.assert_called_once()

    def test_turned_off_or_held_it_goes_straight_to_the_end(self):
        for still in (lambda: motion.allow(False), lambda: (motion.allow(True), motion.hold(True))):
            still()
            self.seen.clear()
            motion.animate(self.widget, 160, self.seen.append, self.done)
            self.assertEqual((self.seen, self.timers), ([1], {}))
        self.assertEqual(self.done.call_count, 2)

    def test_a_speed_test_stops_what_is_already_moving(self):
        motion.animate(self.widget, 1000, self.seen.append, self.done)
        app = PiNTApp.__new__(PiNTApp)
        app._active_panel, app._state = "flow", SimpleNamespace(flow_busy=True)
        app._rail, app._flow_tab, app._flow_indicator, app._body = Mock(), Mock(), Mock(), Mock()
        app._flow_status()
        self.assertFalse(motion.moving())
        self.run_timers(limit=1)
        self.assertEqual((self.seen[-1], self.timers), (1, {}))
        app._state.flow_busy = False
        app._flow_status()
        self.assertTrue(motion.moving())

    def test_stopping_or_closing_part_way_is_safe(self):
        stop = motion.animate(self.widget, 160, self.seen.append, self.done)
        stop()
        stop()
        self.assertEqual(self.timers, {})
        motion.animate(self.widget, 160, self.seen.append, self.done)
        self.widget.winfo_exists.return_value = False
        self.run_timers()
        motion.animate(Mock(_root=Mock(return_value=self.window), winfo_exists=Mock(side_effect=TclError("gone"))),
                       160, self.seen.append, self.done)
        self.done.assert_not_called()


if __name__ == "__main__":
    unittest.main()
