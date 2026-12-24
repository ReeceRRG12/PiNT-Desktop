"""Exercise UI callbacks without creating windows or sending network traffic."""

import socket
import csv
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import ANY, Mock, patch

import psutil

from gui import theme
from gui.arp_tab import ArpTab
from gui.export_tab import ExportTab
from gui.ip_tab import IpTab
from gui.monitor_tab import _find_psutil_iface
from gui.mdns_tab import MdnsTab
from gui.port_tab import PortTab
from gui.portscan_tab import PortScanTab
from gui.scale_manager import (
    _windows_screen, detect_scale, window_position, window_size)
from gui.snmp_tab import SnmpTab
from gui.widgets import redraw_when_shown, toolbar_status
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


class AppCallbackTests(unittest.TestCase):
    @patch("pint.get_iface_display", return_value="Auto-detect")
    @patch("pint.InterfacePicker", return_value=SimpleNamespace(result=None))
    def test_change_interface_can_return_to_auto_detect(self, picker, display):
        app = PiNTApp.__new__(PiNTApp)
        app.root = Mock()
        app._state = SimpleNamespace(selected_iface="en9")
        app._iface_label = Mock()
        app._monitor_tab, app._arp_tab, app._tap_tab = Mock(), Mock(), Mock()
        app._change_interface()
        self.assertIsNone(app._state.selected_iface)
        app._iface_label.configure.assert_called_once_with(text="Auto-detect")
        app._monitor_tab._stop.assert_called_once()
        app._arp_tab.on_interface_changed.assert_called_once()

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

    def test_app_starts_watching_before_it_builds_its_pages(self):
        steps, root = Mock(), Mock()
        with patch("pint.InterfacePicker", return_value=SimpleNamespace(result=None)), patch(
                "pint.ttk.Style"), patch("gui.theme.apply_scrollbar_style"), patch(
                "gui.scale_manager.window_size", return_value=(1000, 700)), patch(
                "gui.scale_manager.window_position", return_value=""), patch(
                "pint._load_icon"), patch("pint.widgets.redraw_when_shown", steps.watch), patch.object(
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
                    "pint.ttk.Style"), patch("gui.theme.apply_scrollbar_style"), patch(
                    "pint._load_icon"), patch.object(PiNTApp, "_build_sidebar"), patch.object(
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

    TABS = ((ArpTab, "arp_tab", {"Copy", "Export XLSX"}), (ExportTab, "export_tab", {"Export XLSX"}),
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
                "gui.widgets.status_label", Part):
            ctk.CTkFrame = ctk.CTkLabel = ctk.CTkEntry = ctk.CTkOptionMenu = Part
            ctk.CTkScrollableFrame = Part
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
        self.assertEqual([made for made in order if made.master is body],
                         [tab._btn_frame, tab._ql_frame, tab._cards])
        self.assertEqual([tab._btn_frame.side, tab._ql_frame.side, tab._cards.side],
                         ["bottom", "bottom", "top"])
        self.assertLess(order.index(body), order.index(tab._help))
        for part in (tab._cards, body):
            part.bind.assert_called_with("<Configure>", tab._fit_cards, add="+")

    def test_port_id_cards_scroll_only_when_there_is_too_little_room(self):
        tab, now = PortTab.__new__(PortTab), {}
        tab._cards = Mock()
        tab._cards.cget.side_effect = now.get
        tab._cards.configure.side_effect = lambda **options: now.update(options)
        tab._cards.winfo_reqheight.return_value = 300
        tab._cards._get_widget_scaling.return_value = 1.25
        for room, colour in ((300, theme.BG), (299, theme.DIVIDER), (300, theme.BG)):
            tab._cards.master.winfo_height.return_value = room
            tab._fit_cards(None)
            self.assertEqual(now, {"height": 240, "scrollbar_button_color": colour})
        # Redrawing the bar is slow, so it is left alone when nothing has changed.
        tab._cards.configure.reset_mock()
        tab._fit_cards(None)
        tab._cards.configure.assert_called_once_with(height=240)


class MdnsExportTests(unittest.TestCase):
    def _tab(self):
        tab = MdnsTab.__new__(MdnsTab)
        tab._results = [{"friendly": "打印机 — Café", "type": "Printer",
                         "ip": "192.0.2.1", "raw": "打印机._ipp._tcp.local"}]
        tab.status = Mock()
        return tab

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


if __name__ == "__main__":
    unittest.main()
