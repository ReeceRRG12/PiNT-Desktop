import contextlib
import importlib.util
import json
import marshal
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from app_settings import AppSettings
from gui import desktop, motion, native
from gui.desktop import launch_terminal, management_address
from gui.settings_tab import SettingsTab
from network.scanner import scan
from network.arp_scanner import scan_arp


def setUpModule():
    # Scans look up their adapter first. Accept any name, so that no test reads this computer's.
    unittest.enterModuleContext(patch("network.adapters.find", side_effect=lambda iface: iface))


class SettingsTests(unittest.TestCase):
    def test_preferences_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "PiNT" / "settings.json"
            settings = AppSettings(path)
            self.assertFalse(settings.check_updates_on_startup)
            settings.port_timeout = 45
            settings.monitor_poll_ms = 5000
            settings.save()
            restored = AppSettings(path)
            self.assertEqual(restored.port_timeout, 45)
            self.assertEqual(restored.monitor_poll_ms, 5000)

    def test_apply_settings_saves_and_revokes_startup_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            path.write_text(json.dumps({"version": 1, "port_timeout": 40}))
            settings = AppSettings(path)
            self.assertFalse(settings.check_updates_on_startup)
            self.assertEqual(settings.port_timeout, 40)
            tab = SettingsTab.__new__(SettingsTab)
            tab._state = SimpleNamespace(settings=settings)
            tab._feedback, tab._root = Mock(), Mock()
            tab._port_var = Mock(get=Mock(return_value=40))
            tab._mdns_var = Mock(get=Mock(return_value=30))
            tab._poll_var = Mock(get=Mock(return_value=2))
            for enabled in (True, False):
                tab._updates_var = Mock(get=Mock(return_value=enabled))
                tab._apply()
                self.assertIs(AppSettings(path).check_updates_on_startup, enabled)

    def test_animations_follow_the_computer_until_a_choice_is_made(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            settings = AppSettings(path)
            settings.save()
            self.assertNotIn("animations", json.loads(path.read_text()))
            self.assertIsNone(AppSettings(path).animations)
            tab = SettingsTab.__new__(SettingsTab)
            tab._state, tab._apply = SimpleNamespace(settings=settings), settings.save
            self.addCleanup(motion.allow, motion.allowed())
            for chosen in (False, True):
                tab._motion_var = Mock(get=Mock(return_value=chosen))
                tab._set_motion()
                self.assertIs(AppSettings(path).animations, chosen)
                self.assertIs(motion.allowed(), chosen)
            for value in (1, "false", None, []):
                path.write_text(json.dumps({"animations": value}))
                self.assertIsNone(AppSettings(path).animations)

    def test_the_computers_own_choice_never_stops_pint_from_starting(self):
        for platform in ("win32", "darwin", "linux"):
            with patch("gui.native.sys.platform", platform), patch("gui.native.ctypes.CDLL", side_effect=OSError), \
                    patch("gui.native.ctypes.WinDLL", side_effect=OSError, create=True):
                self.assertIs(native.animations_wanted(), True)
                native.blend_title_bar(Mock(), "#0B111C")

    def test_startup_check_requires_explicit_boolean_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            for value in (1, "true", "false", None, [True], {"enabled": True}):
                with self.subTest(value=value):
                    path.write_text(json.dumps({"check_updates_on_startup": value}))
                    self.assertFalse(AppSettings(path).check_updates_on_startup)

    def test_corrupt_and_invalid_preferences_use_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "settings.json"
            for contents in ("broken", "[]", json.dumps({"port_timeout": -1,
                                                        "mdns_timeout": "oops"})):
                path.write_text(contents)
                settings = AppSettings(path)
                self.assertEqual(settings.port_timeout, 30)
                self.assertEqual(settings.mdns_timeout, 30)
                self.assertFalse(settings.check_updates_on_startup)


class TerminalTests(unittest.TestCase):
    def setUp(self):
        # Exercise the Windows command selection on every test host.
        win = self.enterContext(patch("gui.windows_terminal._Windows"))
        win.return_value.elevated.return_value = False

    def test_discovery_cannot_inject_terminal_arguments(self):
        for value in ("-oProxyCommand=bad", "192.0.2.1; echo bad", "$(bad)", "fe80::1%x;bad"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                management_address(value)

    @patch("gui.desktop.subprocess.run")
    @patch("gui.desktop.sys.platform", "darwin")
    def test_mac_ssh_uses_terminal_registered_url(self, run):
        launch_terminal("ssh", "2001:db8::1", use_pint=False)
        self.assertEqual(run.call_args.args[0],
                         ["/usr/bin/open", "-a", "Terminal", "ssh://[2001:db8::1]"])

    @patch("gui.desktop.subprocess.Popen")
    @patch("gui.desktop._find_putty", return_value="putty.exe")
    @patch("gui.desktop.sys.platform", "win32")
    def test_windows_keeps_putty_support(self, find, popen):
        launch_terminal("ssh", "192.0.2.1", use_pint=False)
        popen.assert_called_once_with(["putty.exe", "-ssh", "192.0.2.1"])


    def test_programs_beside_pint_are_never_run(self):
        with tempfile.TemporaryDirectory() as here, tempfile.TemporaryDirectory() as tools:
            for folder in (here, tools):
                for name in ("putty.exe", "ssh.exe", "telnet.exe"):
                    Path(folder, name).touch(mode=0o755)
            search = os.pathsep.join(("", ".", os.path.basename(here), f'"{tools}"'))
            is_file = os.path.isfile
            with contextlib.chdir(here), patch.dict(os.environ, PATH=search, LOCALAPPDATA="", APPDATA=""), patch(
                    "os.path.isfile", side_effect=lambda path: "PuTTY" not in str(path) and is_file(path)):
                self.assertEqual(desktop._find_putty(), os.path.join(tools, "putty.exe"))
                os.remove(os.path.join(tools, "putty.exe"))
                self.assertIsNone(desktop._find_putty())
                for protocol in ("ssh", "telnet"):
                    with patch("gui.desktop.sys.platform", "win32"), patch(
                            "gui.desktop.subprocess.Popen") as popen, patch.object(
                            subprocess, "CREATE_NEW_CONSOLE", 16, create=True):
                        launch_terminal(protocol, "192.0.2.1", use_pint=False)
                    self.assertEqual(popen.call_args.args[0], [os.path.join(tools, protocol + ".exe"), "192.0.2.1"])

    def test_windows_start_leaves_the_folder_before_scapy_loads(self):
        with tempfile.TemporaryDirectory() as here, tempfile.TemporaryDirectory() as home, contextlib.chdir(here):
            with patch("os.path.expanduser", return_value=home):
                desktop.leave_start_folder()
            self.assertEqual(os.path.realpath(os.getcwd()), os.path.realpath(home))
            with patch("os.path.expanduser", return_value="~"), patch.dict(os.environ, SystemRoot=here):
                desktop.leave_start_folder()
            self.assertEqual(os.path.realpath(os.getcwd()), os.path.realpath(here))
            os.chdir(home)
        # Scapy searches as it loads, so importing PiNT must not load it.
        code = "import sys, pint; sys.exit('scapy' in sys.modules)"
        root = Path(__file__).resolve().parents[1]
        subprocess.run([sys.executable, "-B", "-c", code], cwd=root, check=True, timeout=60, capture_output=True)
        start = root.joinpath("pint.py").read_text(encoding="utf-8").partition('if __name__ == "__main__":')[2]
        self.assertLess(start.index("leave_start_folder()"), start.index("PiNTApp("))


class WindowsLibraryTests(unittest.TestCase):
    """scripts/windows_libraries.py, which the packaged Windows app runs first."""

    ROOT = Path(__file__).resolve().parents[1]
    # From Windows' libloaderapi.h. DEFAULT includes the folder that the program is in.
    USER, SYSTEM32, DEFAULT = 0x400, 0x800, 0x1000

    def start(self, beside=(), packaged=(), windows=(), folder="", listdir=os.listdir):
        """Run it with these files in place. Return what it opened, and where Python then searches."""
        opened = []

        def library(name, winmode=None):
            opened.append((name, winmode))
            if winmode and name.lower() not in windows:
                raise OSError("not found")

        nt = SimpleNamespace(_LOAD_LIBRARY_SEARCH_USER_DIRS=self.USER, _LOAD_LIBRARY_SEARCH_SYSTEM32=self.SYSTEM32,
                             _LOAD_LIBRARY_SEARCH_DEFAULT_DIRS=self.DEFAULT)
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as unpacked:
            for name in beside:
                Path(root, name).touch()
            for name in packaged:
                Path(unpacked, name).touch()
            with patch.dict(sys.modules, nt=nt), patch("ctypes.WinDLL", library, create=True), patch.object(
                    sys, "executable", os.path.join(root, folder, "PiNT.exe")), patch.object(
                    sys, "_MEIPASS", unpacked, create=True), patch.dict(os.environ, SystemRoot=root), patch(
                    "os.listdir", listdir):
                left = runpy.run_path(str(self.ROOT / "scripts/windows_libraries.py"))
            self.assertNotIn("use_genuine_libraries", left)
            opened = [(name.replace(unpacked, "packaged"), winmode) for name, winmode in opened]
        return sorted(opened, key=str), nt._LOAD_LIBRARY_SEARCH_DEFAULT_DIRS

    def test_a_library_beside_pint_is_never_the_one_used(self):
        opened, search = self.start(beside=["IPHLPAPI.DLL", "only-here.dll", "python3.dll", "notes.txt", "PiNT.exe"],
                                    packaged=["python3.dll"], windows=["iphlpapi.dll"])
        self.assertEqual(opened, [("IPHLPAPI.DLL", self.SYSTEM32), ("only-here.dll", self.SYSTEM32),
                                  (os.path.join("packaged", "python3.dll"), None)])
        self.assertEqual(search, self.SYSTEM32 | self.USER)

    def test_scapy_still_chooses_the_capture_library(self):
        self.assertEqual(self.start(beside=["wpcap.dll", "Packet.dll"], windows=["wpcap.dll", "packet.dll"]),
                         ([], self.SYSTEM32 | self.USER))

    def test_pint_still_starts_from_an_awkward_folder(self):
        for folder, problem in (("", PermissionError), ("System32", AssertionError("Windows has thousands"))):
            with self.subTest(folder=folder):
                self.assertEqual(self.start(folder=folder, listdir=Mock(side_effect=problem)),
                                 ([], self.SYSTEM32 | self.USER))

    # The launcher opens a library by name, reads 4 KB from a file, and opens one from Windows' folder only.
    BY_NAME, READ, FROM_WINDOWS = (bytes.fromhex(code) for code in (
        "33D2 41B800100000 488B4CCC0A FF15", "488BD6 41B800100000 488BCF FF15", "33D2 41B800080000 488B4CCC0A FF15"))

    def build(self, launcher, times=1):
        """Run pint.spec with stand-ins for PyInstaller. Return the EXE, and as it was when its checksum was set."""
        summed = []

        def exe(*_, **options):
            if not program.exists():  # PyInstaller may keep one that it takes to be up to date.
                program.write_bytes(launcher)
            return SimpleNamespace(name=str(program))

        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder, "pint.exe")
            hooks = SimpleNamespace(**dict.fromkeys(
                ("collect_data_files", "collect_submodules", "copy_metadata"), lambda name: []))
            winutils = SimpleNamespace(update_exe_pe_checksum=lambda path: summed.append(Path(path).read_bytes()))
            self.recipe = dict(Analysis=Mock(), PYZ=Mock(), EXE=exe, SPECPATH=str(self.ROOT), DISTPATH=folder)
            with patch.dict(sys.modules, {
                    "PyInstaller.utils.hooks": hooks, "PyInstaller.utils.win32.winutils": winutils}):
                try:
                    for _ in range(times):
                        runpy.run_path(str(self.ROOT / "pint.spec"), self.recipe)
                finally:
                    self.program = program.read_bytes()
        return self.program, summed

    def test_the_launcher_leaves_out_pints_folder_too(self):
        for times in (1, 2):
            with self.subTest(builds=times):
                program, summed = self.build(b"MZ" + self.READ + self.BY_NAME + self.FROM_WINDOWS + b"PiNT", times)
                self.assertEqual(program, b"MZ" + self.READ + self.FROM_WINDOWS + self.FROM_WINDOWS + b"PiNT")
                self.assertEqual(summed, [program] * times)

    def test_a_launcher_that_has_changed_stops_the_build(self):
        for launcher in (self.READ + self.FROM_WINDOWS, self.BY_NAME + self.READ + self.BY_NAME):
            with self.subTest(launcher=launcher.hex()), self.assertRaisesRegex(RuntimeError, "windows_launcher.py"):
                self.build(launcher)
            self.assertEqual(self.program, launcher)

    def test_it_runs_first_and_python_still_has_the_setting(self):
        self.build(self.BY_NAME)
        self.assertEqual(self.recipe["Analysis"].call_args.kwargs["runtime_hooks"],
                         ["scripts/windows_libraries.py", "scripts/openssl_runtime.py"])
        # The setting is private to Python. If ctypes stops reading it, find another way to leave out PiNT's folder.
        code = importlib.util.find_spec("ctypes").loader.get_code("ctypes")
        self.assertIn(b"_LOAD_LIBRARY_SEARCH_DEFAULT_DIRS", marshal.dumps(code))


class AdapterAndExportTests(unittest.TestCase):
    @patch("gui.interface_picker._enumerate_interfaces", return_value=[])
    def test_empty_picker_cannot_switch_an_existing_selection_to_auto(self, _enumerate):
        from gui.interface_picker import InterfacePicker
        self.assertTrue(InterfacePicker(None, force=True).cancelled)
        initial = InterfacePicker(None)
        self.assertFalse(initial.cancelled)
        self.assertIsNone(initial.result)

    def test_picker_keeps_unassigned_link_but_orders_active_ip_first(self):
        from gui.interface_picker import _enumerate_interfaces
        interfaces = {
            name: SimpleNamespace(ip=ip, mac="00:11:22:33:44:55", description=name)
            for name, ip in [("en1", "0.0.0.0"), ("en2", "192.0.2.2"), ("en3", "")]
        }
        stats = {name: SimpleNamespace(isup=name != "en3") for name in interfaces}
        with patch("scapy.all.conf", SimpleNamespace(ifaces=interfaces)), patch(
                "psutil.net_if_stats", return_value=stats), patch("gui.interface_picker.sys.platform", "darwin"), patch(
                "network.platform_info.macos_interface_details", return_value={}):
            found = _enumerate_interfaces()
        self.assertEqual([row["name"] for row in found], ["en2", "en1"])
        self.assertEqual(found[1]["ip"], "No IPv4 address")
        self.assertFalse(found[0]["recommended"])

    def test_unknown_dhcp_is_preserved_in_export(self):
        from exporter import _build_ip_sheet
        from session import SessionManager
        from openpyxl import Workbook
        session = SessionManager()
        session.add_ip_snapshot({}, [])
        workbook = Workbook()
        _build_ip_sheet(workbook, session.ip_snapshots)
        self.assertEqual(workbook["IP Snapshots"]["J2"].value, "Unavailable")


class CaptureTests(unittest.TestCase):
    @patch("network.scanner.sniff", side_effect=PermissionError("BPF denied"))
    def test_port_capture_failure_does_not_report_no_switch(self, sniff):
        success, failure = Mock(), Mock()
        scan(success, iface="en9", error_callback=failure)
        success.assert_not_called()
        failure.assert_called_once()
        self.assertIn("capture", failure.call_args.args[0].lower())

    @patch("network.arp_scanner._sweep", side_effect=PermissionError("capture denied"))
    def test_arp_capture_failure_does_not_report_zero_devices(self, sweep):
        success, failure = Mock(), Mock()
        scan_arp("192.0.2.0/30", iface="en9", callback=success, error_callback=failure)
        success.assert_not_called()
        failure.assert_called_once()

    @patch("network.scanner.parse_lldp", return_value={"protocol": "LLDP", "port": "7"})
    @patch("network.scanner.sniff")
    def test_port_capture_stops_and_returns_once(self, sniff, parse):
        packet = bytes.fromhex("0180c200000e00112233445588cc")
        def receive(**kwargs):
            self.assertEqual(kwargs["iface"], "en9")
            self.assertFalse(kwargs["stop_filter"](packet))
            kwargs["prn"](packet)
            self.assertTrue(kwargs["stop_filter"](packet))
        sniff.side_effect = receive
        done = Mock()
        scan(done, iface="en9")
        done.assert_called_once()
        result = done.call_args.args[0]
        self.assertEqual((result["protocol"], result["port"], result["capture_iface"]), ("LLDP", "7", "en9"))
        self.assertTrue(result["observed_at"].endswith("+00:00"))


if __name__ == "__main__":
    unittest.main()
