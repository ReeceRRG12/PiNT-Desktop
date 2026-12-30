"""Port ID hand-off tests. No installed apps, browser, registry or network required."""

import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import tkinter as tk
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from app_settings import AppSettings
from gui import desktop, windows_terminal as windows
from gui.desktop import Launch, launch_terminal
from gui.port_tab import PortTab
from gui.settings_tab import SettingsTab


ADDRESS = "192.0.2.10"
SCOPED = "fe80::12%en0"
EXE = r"D:\Field tools\PiNT Terminal.exe"


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.mac = self.enterContext(patch("gui.desktop._mac_terminal"))
        self.win = self.enterContext(patch("gui.windows_terminal.registered_terminal"))
        self.run = self.enterContext(patch("subprocess.run"))
        self.start = self.enterContext(patch("gui.windows_terminal.start"))
        self.browser = self.enterContext(patch("os.startfile", create=True))
        self.enterContext(patch("platform.machine", return_value="arm64"))
        self.enterContext(patch("platform.mac_ver", return_value=("15.4", (), "")))

    def test_address_and_protocol_are_checked_first(self):
        for protocol, address in (("ftp", ADDRESS), ("SSH", ADDRESS), ("ssh", None),
                                  ("ssh", 42), ("telnet", "switch.local"), ("ssh", "fe80::a%en0 -v"),
                                  ("ssh", "192.0.2.10\n"), ("ssh", "[2001:db8::1]")):
            with self.subTest(address=address), self.assertRaises(ValueError):
                launch_terminal(protocol, address)
        for operation in (self.mac, self.win, self.run, self.start, self.browser):
            operation.assert_not_called()

    @patch("sys.platform", "darwin")
    def test_scope_length_matches_the_terminal_receiver(self):
        self.mac.return_value = ("/PiNT Terminal.app", "0.7.6")
        limit = "fe80::1%" + "a" * 64
        self.assertEqual(launch_terminal("ssh", limit), Launch.PREFILLED)
        self.assertEqual(self.run.call_args.args[0][-1], limit)
        with self.assertRaises(ValueError):
            launch_terminal("telnet", limit + "a")
        self.mac.assert_called_once()
        self.run.assert_called_once()

    def test_both_protocols_are_separate_arguments_on_both_systems(self):
        for protocol, host in (("ssh", ADDRESS), ("telnet", SCOPED), ("ssh", "2001:db8::3")):
            for version in ("0.7.6", "0.7.10", "1.0.0"):
                args = ["--connect", protocol, host]
                with self.subTest(version=version, host=host), patch("sys.platform", "darwin"):
                    self.mac.return_value = ("/Field Apps/PiNT Terminal.app", version)
                    self.assertEqual(launch_terminal(protocol, host), Launch.PREFILLED)
                    self.assertEqual(self.run.call_args.args[0],
                                     ["/usr/bin/open", "-n", "-a", self.mac.return_value[0], "--args", *args])
                    self.assertFalse(self.run.call_args.kwargs.get("shell"))
                with patch("sys.platform", "win32"):
                    self.win.return_value = (EXE, version)
                    self.assertEqual(launch_terminal(protocol, host), Launch.PREFILLED)
                    self.assertEqual(self.start.call_args.args[0], [EXE, *args])

    def test_old_or_unreadable_version_never_gets_arguments(self):
        for version in ("0.7.0", "0.7.5", None, "", 7, "0.7.6-beta", "0.7.6\n", "broken"):
            with self.subTest(version=version), patch("sys.platform", "darwin"):
                self.mac.return_value = ("/PiNT.app", version)
                self.assertEqual(launch_terminal("telnet", ADDRESS), Launch.COPY_ADDRESS)
                self.assertEqual(self.run.call_args.args[0], ["/usr/bin/open", "-n", "-a", "/PiNT.app"])
            with patch("sys.platform", "win32"):
                self.win.return_value = (EXE, version)
                self.assertEqual(launch_terminal("ssh", SCOPED), Launch.COPY_ADDRESS)
                self.assertEqual(self.start.call_args.args[0], [EXE])

    def test_no_install_opens_only_the_fixed_download_url_even_offline(self):
        self.mac.return_value = self.win.return_value = None
        url = "https://pinetworktools.com/terminal#downloads"
        with patch("sys.platform", "darwin"):
            self.assertEqual(launch_terminal("ssh", ADDRESS), Launch.DOWNLOAD)
            self.assertEqual(self.run.call_args.args[0], ["/usr/bin/open", url])
            self.run.side_effect = subprocess.TimeoutExpired("open", 5)
            self.assertEqual(launch_terminal("telnet", ADDRESS), Launch.BROWSER_FAILED)
        with patch("sys.platform", "win32"):
            self.assertEqual(launch_terminal("telnet", ADDRESS), Launch.DOWNLOAD)
            self.browser.assert_called_once_with(url)
            self.browser.side_effect = OSError("offline")
            self.assertEqual(launch_terminal("ssh", ADDRESS), Launch.BROWSER_FAILED)
            self.start.assert_not_called()

    @patch("sys.platform", "darwin")
    def test_mac_compatibility_and_rosetta(self):
        for cpu, version, translated, supported in (
                ("arm64", "15.3.2", False, False), ("arm64", "15.4", False, True),
                ("x86_64", "27.1", False, False), ("x86_64", "15.4", True, True)):
            with patch("platform.mac_ver", return_value=(version, (), "")), patch(
                    "platform.machine", return_value=cpu), patch("gui.desktop._translated_mac", return_value=translated):
                self.assertIs(desktop.supports_terminal(), supported)
                if not supported:
                    self.assertEqual(launch_terminal("ssh", ADDRESS), Launch.SYSTEM)
                    self.assertEqual(self.run.call_args.args[0], ["/usr/bin/open", "-a", "Terminal", "ssh://" + ADDRESS])
        self.mac.assert_not_called()

    @patch("sys.platform", "win32")
    def test_unsupported_windows_goes_directly_to_putty(self):
        with patch("platform.machine", return_value="x86"), patch("gui.desktop._find_putty", return_value="putty.exe"):
            self.assertEqual(launch_terminal("telnet", ADDRESS), Launch.SYSTEM)
            self.assertEqual(self.start.call_args.args[0], ["putty.exe", "-telnet", ADDRESS])
        self.win.assert_not_called()
        self.browser.assert_not_called()

    def test_a_saved_system_preference_skips_lookup(self):
        with patch("sys.platform", "darwin"), patch("shutil.which", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "Telnet is not installed"):
                launch_terminal("telnet", ADDRESS, use_pint=False)
        with patch("sys.platform", "win32"), patch("gui.desktop._find_putty", return_value=None), patch(
                "gui.desktop._on_path", return_value="ssh.exe"):
            self.assertEqual(launch_terminal("ssh", ADDRESS, use_pint=False), Launch.SYSTEM)
            self.assertTrue(self.start.call_args.kwargs["console"])
        self.mac.assert_not_called()
        self.win.assert_not_called()

    @patch("sys.platform", "darwin")
    def test_frozen_mac_keeps_unrelated_library_paths(self):
        bundle = os.path.abspath("Frameworks")
        original = os.pathsep.join([bundle, os.path.join(bundle, "lib"), bundle + "-other"])
        with patch.object(sys, "_MEIPASS", bundle, create=True), patch.dict(
                os.environ, DYLD_LIBRARY_PATH=original, DYLD_FRAMEWORK_PATH=bundle):
            self.mac.return_value = ("/Terminal.app", "0.7.6")
            launch_terminal("ssh", ADDRESS)
            env = self.run.call_args.kwargs["env"]
            self.assertEqual(env["DYLD_LIBRARY_PATH"], bundle + "-other")
            self.assertNotIn("DYLD_FRAMEWORK_PATH", env)
            self.assertEqual(os.environ["DYLD_LIBRARY_PATH"], original)


class DiscoveryTests(unittest.TestCase):
    @patch("gui.native.mac_application")
    def test_mac_uses_only_launch_services_and_handles_bad_plists(self, lookup):
        with tempfile.TemporaryDirectory() as directory:
            app = Path(directory) / "PiNT Terminal.app"
            lookup.return_value = app
            self.assertIsNone(desktop._mac_terminal())
            lookup.assert_called_once_with("com.pinetworktools.terminal")
            lookup.return_value = Path("relative.app")
            self.assertIsNone(desktop._mac_terminal())
            lookup.return_value = app
            (app / "Contents").mkdir(parents=True)
            info = app / "Contents" / "Info.plist"
            self.assertEqual(desktop._mac_terminal(), (str(app), None))
            for invalid in (b"broken", b'<?xml version="1.0"?><plist>', plistlib.dumps({})):
                info.write_bytes(invalid)
                self.assertEqual(desktop._mac_terminal(), (str(app), None))
            info.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "0.7.6"}))
            self.assertEqual(desktop._mac_terminal(), (str(app), "0.7.6"))

    def test_registry_requires_a_real_absolute_exe_and_text(self):
        reg = Mock(REG_SZ=1)
        reg.OpenKey.return_value = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        with patch.dict(sys.modules, winreg=reg), patch("os.path.isfile", return_value=True) as exists:
            for bad in ("", "PiNT.exe", r"C:PiNT.exe", r"\PiNT.exe", "C:/tools/run.cmd",
                        r"\\.\local.exe", "C:/a\0.exe", '"C:/test.exe" /x.exe'):
                reg.QueryValueEx.return_value = bad, 1
                self.assertIsNone(windows.registered_terminal())
            exists.assert_not_called()
            reg.QueryValueEx.return_value = EXE, 2
            self.assertIsNone(windows.registered_terminal())
            reg.QueryValueEx.return_value = EXE, 1
            exists.return_value = False
            self.assertIsNone(windows.registered_terminal())
            exists.return_value = True
            for value, expected in ((("0.7.6", 1), "0.7.6"), (("9.0.0", 2), None), (OSError(), None)):
                reg.QueryValueEx.side_effect = [(EXE, 1), value]
                self.assertEqual(windows.registered_terminal(), (EXE, expected))
            reg.OpenKey.assert_called_with(reg.HKEY_CURRENT_USER, r"Software\PiNT\PiNT Terminal")
            self.assertEqual([c.args[-1] for c in reg.QueryValueEx.call_args_list[-2:]], ["executable", "version"])
            reg.OpenKey.side_effect = FileNotFoundError
            self.assertIsNone(windows.registered_terminal())

    @patch("sys.platform", "win32")
    @patch("platform.machine", return_value="AMD64")
    @patch("gui.windows_terminal.start")
    @patch("gui.desktop._open_downloads", return_value=Launch.DOWNLOAD)
    def test_relocation_uses_the_new_registration_on_the_next_click(self, downloads, start, machine):
        moved = r"E:\Portable Tools\PiNT Terminal.exe"
        values = {"executable": EXE, "version": "0.7.6"}
        reg = Mock(REG_SZ=1)
        reg.OpenKey.return_value = Mock(__enter__=Mock(), __exit__=Mock(return_value=False))
        reg.QueryValueEx.side_effect = lambda key, name: (values[name], reg.REG_SZ)
        files = {EXE}
        with patch.dict(sys.modules, winreg=reg), patch("os.path.isfile", side_effect=files.__contains__):
            self.assertEqual(launch_terminal("ssh", ADDRESS), Launch.PREFILLED)
            files.clear()
            files.add(moved)
            self.assertEqual(launch_terminal("ssh", ADDRESS), Launch.DOWNLOAD)
            values["executable"] = moved
            self.assertEqual(launch_terminal("telnet", SCOPED), Launch.PREFILLED)
        self.assertEqual([item.args[0] for item in start.call_args_list],
                         [[EXE, "--connect", "ssh", ADDRESS], [moved, "--connect", "telnet", SCOPED]])
        downloads.assert_called_once_with()


class WindowsProcessTests(unittest.TestCase):
    @patch("sys.platform", "win32")
    def test_restore_frozen_dll_search_even_on_failure(self):
        bundle = r"C:\Temp\_MEI"
        with patch.object(sys, "_MEIPASS", bundle, create=True), patch.dict(
                os.environ, PATH=r"C:\Temp\_MEI;c:\temp\_mei\bin;C:\Tools"), patch(
                "gui.windows_terminal._Windows") as api, patch("subprocess.Popen", side_effect=OSError) as popen:
            api.return_value.elevated.return_value = False
            with self.assertRaises(OSError):
                windows.start([EXE], desktop._external_env())
            self.assertEqual(popen.call_args.kwargs["env"]["PATH"], r"C:\Tools")
            self.assertEqual(popen.call_args.kwargs["env"]["PYINSTALLER_RESET_ENVIRONMENT"], "1")
            self.assertEqual(api.return_value.kernel.SetDllDirectoryW.call_args_list, [call(None), call(bundle)])

    @patch("subprocess.Popen")
    def test_elevated_launch_never_retries_as_admin(self, popen):
        api = windows._Windows.__new__(windows._Windows)
        api.kernel, api.security = Mock(), Mock()
        api.desktop_token = Mock(return_value=123)
        api.same_user = Mock()
        api.elevated = Mock()
        args = [EXE, "--connect", "ssh", SCOPED]
        with patch("gui.windows_terminal._Windows", return_value=api):
            for elevated, same in ((True, False), (False, False)):
                api.elevated.side_effect = [True, elevated]
                api.same_user.return_value = same
                with self.assertRaisesRegex(RuntimeError, "administrator"):
                    windows.start(args, {})
                api.kernel.CloseHandle.assert_called_with(123)
                api.security.CreateProcessWithTokenW.assert_not_called()
            api.elevated.side_effect = [True, False]
            api.same_user.return_value = True
            windows.start(args, {})
            created = api.security.CreateProcessWithTokenW.call_args.args
            self.assertEqual(created[:3], (123, 0, EXE))
            self.assertEqual(created[3].value, f'"{EXE}" --connect ssh {SCOPED}')
            self.assertEqual(created[4:7], (0, None, None))
            self.assertEqual(api.kernel.CloseHandle.call_count, 5)
            for failure in ([OSError()], [True, False]):
                api.elevated.side_effect = failure
                api.security.CreateProcessWithTokenW.side_effect = OSError
                with self.assertRaisesRegex(RuntimeError, "administrator"):
                    windows.start(args, {})
            popen.assert_not_called()

    @patch("subprocess.Popen")
    def test_elevated_desktop_opens_the_client_directly(self, popen):
        # User Account Control is off, or this is the built-in Administrator. There is no standard token.
        api = windows._Windows.__new__(windows._Windows)
        api.kernel, api.security = Mock(), Mock()
        api.desktop_token, api.same_user = Mock(return_value=123), Mock(return_value=True)
        api.elevated = Mock(return_value=True)
        args = [EXE, "--connect", "ssh", ADDRESS]
        with patch("gui.windows_terminal._Windows", return_value=api):
            windows.start(args, {})
            popen.assert_called_once_with(args)
            with patch("subprocess.CREATE_NEW_CONSOLE", 16, create=True):
                windows.start(["ssh.exe", ADDRESS], {}, console=True)
            popen.assert_called_with(["ssh.exe", ADDRESS], creationflags=16)
            bundle = r"C:\Temp\_MEI"
            with patch.object(sys, "_MEIPASS", bundle, create=True):
                windows.start(args, {"PATH": "clean"})
            popen.assert_called_with(args, env={"PATH": "clean"})
            self.assertEqual(api.kernel.SetDllDirectoryW.call_args_list, [call(None), call(bundle)])
        api.security.CreateProcessWithTokenW.assert_not_called()
        self.assertEqual(api.kernel.CloseHandle.call_args_list, [call(123)] * 3)


class PortActions(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "settings.json"
        self.tab = PortTab.__new__(PortTab)
        self.tab._device = {"ip": SCOPED}
        self.tab._state = SimpleNamespace(settings=AppSettings(self.path))
        self.tab._root, self.tab._help, self.tab._fallback = Mock(), Mock(), Mock()
        self.launch = self.enterContext(patch("gui.port_tab.launch_terminal"))

    def message(self):
        return self.tab._help.configure.call_args.kwargs["text"]

    def test_only_legacy_launch_copies_the_address(self):
        for result in (Launch.PREFILLED, Launch.DOWNLOAD, Launch.SYSTEM, Launch.COPY_ADDRESS):
            self.launch.return_value = result
            self.tab._launch_ssh()
        self.tab._root.clipboard_append.assert_called_once_with(SCOPED)
        self.assertIn("Update PiNT Terminal", self.message())
        self.tab._root.clipboard_append.side_effect = tk.TclError()
        self.tab._launch_telnet()
        self.assertIn(SCOPED, self.message())
        self.assertNotIn("Address copied", self.message())

    def test_missing_offline_remembers_client_for_both_buttons_and_can_restore(self):
        self.launch.side_effect = [Launch.BROWSER_FAILED, Launch.SYSTEM, Launch.SYSTEM, Launch.PREFILLED]
        self.tab._launch_telnet()
        self.tab._fallback.pack.assert_called_once()
        self.assertIn("download page", self.message())
        self.tab._fallback.configure.call_args.kwargs["command"]()
        self.assertFalse(AppSettings(self.path).use_pint_terminal)
        self.tab._launch_ssh()
        settings = SettingsTab.__new__(SettingsTab)
        settings._state = self.tab._state
        settings._apply = settings._state.settings.save
        settings._set_terminal("PiNT Terminal")
        self.assertTrue(AppSettings(self.path).use_pint_terminal)
        self.tab._launch_ssh()
        self.assertEqual(self.launch.call_args_list, [
            call("telnet", SCOPED, use_pint=True), call("telnet", SCOPED, use_pint=False),
            call("ssh", SCOPED, use_pint=False), call("ssh", SCOPED, use_pint=True)])
        self.assertNotIn(SCOPED, self.path.read_text())

    def test_failed_save_still_uses_the_client(self):
        self.launch.side_effect = [Launch.DOWNLOAD, Launch.SYSTEM]
        self.tab._launch_ssh()
        self.tab._state.settings.save = Mock(side_effect=OSError)
        self.tab._fallback.configure.call_args.kwargs["command"]()
        self.launch.assert_called_with("ssh", SCOPED, use_pint=False)
        self.assertIn("this session", self.message())

    def test_missing_or_malformed_preference_defaults_to_pint(self):
        for value in ('{}', '{"use_pint_terminal":0}', '{"use_pint_terminal":"false"}'):
            self.path.write_text(value)
            self.assertTrue(AppSettings(self.path).use_pint_terminal)


class SampleTests(unittest.TestCase):
    @patch("sys.platform", "darwin")
    @patch("gui.desktop.supports_terminal", return_value=True)
    @patch("gui.desktop._mac_terminal")
    @patch("gui.desktop._open_mac")
    def test_sample_only_starts_an_installed_copy_by_explicit_choice(self, opened, lookup, supported):
        from scripts.port_sample import CASES, INSTALLED, Sample
        sample = Sample.__new__(Sample)
        sample.case = Mock()
        for case in CASES:
            sample.case.get.return_value = case
            sample.launch("ssh", ADDRESS, use_pint=True)
            sample.launch("telnet", ADDRESS, use_pint=False)
        lookup.assert_not_called()
        sample.case.get.return_value = INSTALLED
        lookup.return_value = None
        with self.assertRaisesRegex(RuntimeError, "not found"):
            sample.launch("ssh", ADDRESS, use_pint=True)
        with self.assertRaisesRegex(RuntimeError, "disabled"):
            sample.launch("telnet", ADDRESS, use_pint=False)
        opened.assert_not_called()
        lookup.return_value = ("/PiNT Terminal.app", "0.7.0")
        self.assertEqual(sample.launch("ssh", ADDRESS, use_pint=True), Launch.COPY_ADDRESS)
        opened.assert_called_once_with("-n", "-a", "/PiNT Terminal.app")
