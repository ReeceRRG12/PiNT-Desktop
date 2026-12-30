"""Offline configuration fixtures: no capture or network requests."""
import copy
import base64
import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import psutil

from gui import monitor_tab
from network import platform_info as platform


WIFI_GUID = "{11111111-1111-1111-1111-111111111111}"
WIRED_GUID = "{22222222-2222-2222-2222-222222222222}"
WINDOWS_ADAPTERS = [
    {"Description": "Wi-Fi", "SettingID": WIFI_GUID,
     "IPAddress": ["192.0.2.2"], "IPSubnet": ["255.255.255.0"],
     "DefaultIPGateway": ["192.0.2.1"], "DHCPEnabled": True},
    {"Description": "Éthernet USB", "SettingID": WIRED_GUID,
     "IPAddress": ["2001:db8::2", "198.51.100.2"],
     "IPSubnet": ["64", "255.255.255.0"],
     "DefaultIPGateway": ["fe80::1", "198.51.100.1"],
     "DNSServerSearchOrder": ["198.51.100.53", "2001:db8::53"],
     "DNSDomain": "field.example", "MACAddress": "00:11:22:33:44:55",
     "DHCPEnabled": True, "DHCPServer": "198.51.100.1",
     "DHCPLeaseObtained": "2026-10-03T09:00:00+01:00",
     "DHCPLeaseExpires": "2026-10-04T09:00:00+01:00"},
]


class FakeMacStore:
    """Representative dictionaries returned by SystemConfiguration."""
    def __init__(self, method="DHCP"):
        self.values = {
            "State:/Network/Service/wifi/IPv4": {
                "InterfaceName": "en0", "Addresses": ["192.0.2.2"],
                "SubnetMasks": ["255.255.255.0"], "Router": "192.0.2.1"},
            "State:/Network/Service/wired/IPv4": {
                "InterfaceName": "en7", "Addresses": ["198.51.100.2"],
                "SubnetMasks": ["255.255.255.0"], "Router": "198.51.100.1"},
            "Setup:/Network/Service/wired": {"UserDefinedName": "USB Ethernet"},
            "Setup:/Network/Service/wired/IPv4": {"ConfigMethod": method},
            "State:/Network/Service/wired/DNS": {
                "ServerAddresses": ["198.51.100.53"], "DomainName": "field.example"},
        }
        self.dhcp_calls = []

    def keys(self, pattern):
        return [key for key in self.values if key.startswith("State:") and key.endswith("IPv4")]

    def get(self, key):
        return copy.deepcopy(self.values.get(key, {}))

    def dhcp(self, service):
        self.dhcp_calls.append(service)
        return dict(dhcp_server="198.51.100.1", lease_obtained="2026-10-03T08:00:00+00:00",
                    lease_expires="2026-10-04T08:00:00+00:00")


class WindowsConfigTests(unittest.TestCase):
    def test_selected_npcap_guid_wins_over_first_gateway(self):
        result = platform.parse_windows_config(json.dumps(WINDOWS_ADAPTERS),
                                               "\\Device\\NPF_" + WIRED_GUID)
        self.assertEqual(result["adapter"], "Éthernet USB")
        self.assertEqual(result["ip"], "198.51.100.2")
        self.assertEqual(result["subnet"], "255.255.255.0")
        self.assertEqual(result["gateway"], "198.51.100.1")
        self.assertEqual(result["dns"], ["198.51.100.53", "2001:db8::53"])
        self.assertTrue(result["dhcp_enabled"])
        self.assertEqual(result["lease_expires"], "2026-10-04T09:00:00+01:00")

    def test_single_adapter_json_object_and_static_ip(self):
        row = dict(WINDOWS_ADAPTERS[1], DHCPEnabled=False, DHCPLeaseObtained=None)
        result = platform.parse_windows_config("\ufeff" + json.dumps(row), WIRED_GUID)
        self.assertIs(result["dhcp_enabled"], False)
        self.assertEqual(result["lease_obtained"], "Unavailable")

    def test_unknown_guid_never_falls_back_to_another_adapter(self):
        with self.assertRaisesRegex(ValueError, "matched uniquely"):
            platform.parse_windows_config(json.dumps(WINDOWS_ADAPTERS), "{wrong-guid}", "192.0.2.2")

    def test_friendly_name_can_match_using_known_scapy_mac(self):
        result = platform.parse_windows_config(json.dumps(WINDOWS_ADAPTERS),
                                               "Ethernet", iface_mac="00-11-22-33-44-55")
        self.assertEqual(result["ip"], "198.51.100.2")

    def test_absent_dhcp_field_is_unknown(self):
        row = dict(WINDOWS_ADAPTERS[0])
        del row["DHCPEnabled"]
        self.assertIsNone(platform.parse_windows_config(json.dumps(row), WIFI_GUID)["dhcp_enabled"])

    def test_windows_command_is_bounded_and_structured(self):
        with patch.object(platform.sys, "platform", "win32"), patch.object(
                platform.subprocess, "check_output", return_value=json.dumps(WINDOWS_ADAPTERS)) as run:
            result = platform.get_platform_ip_config(WIRED_GUID)
        self.assertNotIn("error", result)
        self.assertEqual(run.call_args.kwargs["timeout"], 15)
        self.assertIn("ConvertTo-Json", run.call_args.args[0][-1])

    def test_powershell_is_started_by_its_full_path(self):
        for root, expected in (("D:\\Win", "D:\\Win"), ("", "C:\\Windows")):
            with patch.dict(platform.os.environ, SystemRoot=root), patch.object(
                    platform.subprocess, "check_output", return_value="[]") as run:
                platform._powershell("query")
            self.assertEqual(run.call_args.args[0][0],
                             expected + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")

    def test_failures_are_short_and_never_repeat_the_query(self):
        for error, reason in (
                (subprocess.TimeoutExpired(["powershell.exe", platform.WINDOWS_QUERY], 15),
                 "Windows did not answer within 15 seconds."),
                (subprocess.CalledProcessError(1, ["powershell.exe", platform.WINDOWS_QUERY], stderr="\r\n"
                                               "Get-CimInstance : Access denied\r\nAt line:4 char:1\r\n"),
                 "Get-CimInstance : Access denied"),
                (subprocess.CalledProcessError(1, ["powershell.exe", platform.WINDOWS_QUERY], stderr=""),
                 "PowerShell gave no reason."),
                (FileNotFoundError(2, "The system cannot find the file specified"),
                 "[Errno 2] The system cannot find the file specified")):
            with self.subTest(reason), patch.object(platform.sys, "platform", "win32"), patch.object(
                    platform.subprocess, "check_output", side_effect=error):
                self.assertEqual(platform.get_platform_ip_config(WIRED_GUID)["error"],
                                 f"Could not read the selected adapter: {reason}")

    @unittest.skipUnless(sys.platform == "win32", "PowerShell parser requires Windows")
    def test_exact_windows_queries_parse_in_powershell(self):
        for query in (platform.WINDOWS_QUERY, platform.WINDOWS_LINK_QUERY):
            encoded = base64.b64encode(query.encode()).decode("ascii")
            platform._powershell("$ErrorActionPreference='Stop'; [scriptblock]::Create("
                                 "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('"
                                 + encoded + "'))) | Out-Null")

    @unittest.skipUnless(sys.platform == "win32", "Needs the Windows adapter class")
    def test_windows_has_every_link_property(self):
        raw = platform._powershell("(Get-CimClass -Namespace root/StandardCimv2 -ClassName MSFT_NetAdapter)"
                                   ".CimClassProperties.Name | ConvertTo-Json -Compress")
        self.assertLessEqual({"Name", "InterfaceType", "Speed", "FullDuplex", "MediaDuplexState"}, set(json.loads(raw)))


class LinkTests(unittest.TestCase):
    wired = {"Name": "Ethernet", "InterfaceType": 6, "Speed": 10 ** 9, "FullDuplex": True, "MediaDuplexState": 2}

    def state(self, system, speed=1000, up=True):
        with patch.object(platform.sys, "platform", system):
            return platform.link_state("en7", SimpleNamespace(isup=up, speed=speed, duplex=psutil.NIC_DUPLEX_FULL))

    def test_mac_port_without_a_cable_is_down(self):
        with patch.object(platform, "_MacStore") as store:
            for link, expected in (({"Active": True}, (True, 1000, "Full")), ({"Active": False}, (False, None, None)),
                                   ({}, (True, 1000, "Full"))):  # Tunnels have no such record.
                store.return_value.get.return_value = link
                self.assertEqual(self.state("darwin"), expected)
            store.return_value.get.assert_called_with("State:/Network/Interface/en7/Link")
            store.side_effect = OSError("SystemConfiguration unavailable")
            self.assertEqual(self.state("darwin"), (None, 1000, "Full"))

    def test_values_that_psutil_makes_up_on_windows_are_unknown(self):
        self.assertEqual(self.state("win32"), (True, 1000, None))
        self.assertEqual(self.state("win32", speed=4294), (True, None, None))
        self.assertEqual(self.state("win32", up=False), (False, None, None))

    def test_windows_duplex_is_shown_only_when_windows_is_clear(self):
        for changes, expected in (
                ({}, (1000, "Full")), (dict(Speed=10 ** 10), (10000, "Full")),
                (dict(Speed=10 ** 8, FullDuplex=False, MediaDuplexState=1), (100, "Half")),
                (dict(MediaDuplexState=None), (1000, "Full")),
                (dict(FullDuplex=False, MediaDuplexState=0), (1000, None)),
                (dict(FullDuplex=None, MediaDuplexState=None, Speed=None), (None, None)),
                (dict(Speed=2 ** 64 - 1), (None, "Full")), (dict(Speed=0), (None, "Full")),
                (dict(InterfaceType=71), (1000, None)), (dict(Name="Wi-Fi"), (None, None))):
            with self.subTest(changes):
                self.assertEqual(platform.parse_windows_link(json.dumps({**self.wired, **changes}), "Ethernet"), expected)
        self.assertEqual(platform.parse_windows_link(json.dumps([self.wired] * 2), "Ethernet"), (None, None))

    def test_windows_is_asked_again_after_a_change_or_ten_seconds(self):
        with patch.object(platform, "read_windows_link", return_value=(1000, "Full")) as ask, patch.object(
                platform, "monotonic", return_value=5) as clock:
            link = platform.WindowsLink()
            self.assertEqual(link.read("Ethernet", 1000), (None, None))
            for now, speed, asked in ((5, 1000, 1), (14, 1000, 1), (15, 1000, 2), (16, 100, 3), (17, 100, 3)):
                clock.return_value = now
                link.update("Ethernet", speed)
                self.assertEqual(ask.call_count, asked)
            self.assertEqual(link.read("Ethernet", 100), (1000, "Full"))
            self.assertEqual(link.read("Ethernet", 1000), (None, None))
            # A slow answer must not start a queue of them, even if the link has dropped since.
            ask.side_effect = lambda name: link.update(name, 10) or platform.WindowsLink().update(name, 10) or (10, "Half")
            link.update("Ethernet", 10)
            self.assertEqual(ask.call_count, 4)
            # The wait starts when the answer arrives, so that a slow PC is not kept busy.
            def slow(name):
                clock.return_value += 12
                return 100, "Full"
            ask.side_effect = slow
            link.update("Ethernet", 100)
            link.update("Ethernet", 100)
            self.assertEqual(ask.call_count, 5)
        with patch.object(platform, "_powershell", side_effect=RuntimeError("Blocked")):
            self.assertEqual(platform.read_windows_link("Ethernet"), (None, None))

    def test_wifi_speed_changes_do_not_keep_starting_powershell(self):
        with patch.object(platform, "read_windows_link", return_value=(866, None)) as ask, patch.object(
                platform, "monotonic", return_value=5) as clock:
            link = platform.WindowsLink()
            for now, name, speed, asked in ((5, "Wi-Fi", 866, 1), (7, "Wi-Fi", 780, 1), (64, "Wi-Fi", 866, 1),
                                            (65, "Wi-Fi", 866, 2), (66, "Ethernet", 1000, 3),
                                            # Windows gives the only speed above 4294 Mbps.
                                            (67, "Wi-Fi", None, 4), (76, "Wi-Fi", None, 4), (77, "Wi-Fi", None, 5)):
                clock.return_value = now
                link.update(name, speed)
                self.assertEqual(ask.call_count, asked)

    def test_a_check_that_windows_did_not_answer_is_repeated_soon(self):
        with patch.object(platform, "read_windows_link", return_value=(None, None)) as ask, patch.object(
                platform, "monotonic", return_value=5) as clock:
            link = platform.WindowsLink()
            # The wired port keeps one speed. Wi-Fi changes its speed, which must not bring the next check forward.
            for now, name, speed, asked in ((5, "Ethernet", 1000, 1), (14, "Ethernet", 1000, 1), (15, "Ethernet", 1000, 2),
                                            (16, "Wi-Fi", 866, 3), (18, "Wi-Fi", 780, 3), (26, "Wi-Fi", 866, 4)):
                clock.return_value = now
                link.update(name, speed)
                self.assertEqual(ask.call_count, asked)
            ask.return_value = 1000, "Half"
            clock.return_value = 27
            link.update("Ethernet", 1000)
            self.assertEqual(link.read("Ethernet", 1000), (1000, "Half"))

    def test_monitor_shows_half_duplex_on_windows_and_forgets_it_with_the_link(self):
        tab = monitor_tab.MonitorTab.__new__(monitor_tab.MonitorTab)
        tab._root, tab._windows_link = Mock(), platform.WindowsLink()
        settings = SimpleNamespace(monitor_poll_ms=2000)
        tab._state = SimpleNamespace(settings=settings)
        stat = SimpleNamespace(isup=True, speed=100, duplex=psutil.NIC_DUPLEX_FULL)
        with patch.object(platform.sys, "platform", "win32"), patch(
                "psutil.net_if_stats", return_value={"Ethernet": stat}), patch.object(
                monitor_tab, "_get_counters", return_value=None), patch.object(
                platform, "read_windows_link", return_value=(100, "Half")) as ask:
            def reading():
                tab._fetch(1, "Ethernet")
                return tab._root.after.call_args.args[2:5]
            self.assertEqual([reading(), reading()], [(100, None, True), (100, "Half", True)])
            stat.isup = False
            self.assertEqual(reading(), (None, None, False))
            stat.isup, ask.return_value = True, (100, "Full")
            self.assertEqual([reading(), reading()], [(100, None, True), (100, "Full", True)])
            stat.speed, ask.return_value = 4294, (10000, "Full")
            self.assertEqual([reading(), reading()], [(None, None, True), (10000, "Full", True)])
            # A longer interval leaves time to ask before every reading.
            settings.monitor_poll_ms, stat.speed, ask.return_value = 5000, 100, (100, "Half")
            self.assertEqual(reading(), (100, "Half", True))
            ask.return_value, asked = (100, "Full"), ask.call_count
            self.assertEqual(reading(), (100, "Full", True))
            self.assertEqual(ask.call_count, asked + 1)

    def test_monitor_never_calls_an_unknown_link_up_or_down(self):
        tab = MagicMock(_running=True, _generation=1)
        for reading, shown in (((1000, "Full", True), ("●  Up", "1000 Mbps", "Full")),
                               ((None, None, True), ("●  Up", "Unknown", "Unknown")),
                               ((None, None, False), ("●  Down", "—", "—")),
                               ((None, None, None), ("●  Unknown", "Unknown", "Unknown"))):
            monitor_tab.MonitorTab._refresh_ui(tab, *reading, None, 1)
            self.assertEqual(tuple(getattr(tab, name).configure.call_args.kwargs["text"] for name in
                                   ("_link_status_dot", "_speed_val", "_duplex_val")), shown)
        with patch("psutil.net_if_stats", return_value={}):
            self.assertEqual(monitor_tab._get_link_stats("en7"), (None, None, False))
        with patch("psutil.net_if_stats", side_effect=OSError()):
            self.assertEqual(monitor_tab._get_link_stats("en7"), (None, None, None))


class MacConfigTests(unittest.TestCase):
    def test_friendly_interface_names_and_hardware_types_without_ipv4(self):
        values = {
            "Setup:/Network/Service/wifi/Interface": {
                "DeviceName": "en0", "Type": "Ethernet", "Hardware": "AirPort"},
            "Setup:/Network/Service/wifi": {"UserDefinedName": "Wi-Fi"},
            "Setup:/Network/Service/usb/Interface": {
                "DeviceName": "en17", "Type": "Ethernet", "Hardware": "Ethernet"},
            "Setup:/Network/Service/usb": {"UserDefinedName": "USB 10/100/1000 LAN"},
            "Setup:/Network/Service/bridge/Interface": {
                "DeviceName": "bridge0", "Type": "Ethernet", "Hardware": "Ethernet"},
            "Setup:/Network/Service/bridge": {"UserDefinedName": "Thunderbolt Bridge"},
        }
        store = Mock()
        store.keys.return_value = [key for key in values if key.endswith("/Interface")]
        store.get.side_effect = lambda key: values.get(key, {})
        result = platform.macos_interface_details(store)
        self.assertEqual(result["en0"], {"description": "Wi-Fi", "type": "Wireless"})
        self.assertEqual(result["en17"], {"description": "USB 10/100/1000 LAN", "type": "Wired"})
        self.assertEqual(result["bridge0"]["type"], "Virtual/VPN")

    def test_only_the_made_up_address_is_looked_up(self):
        with patch.object(platform, "_MacStore") as store, patch.object(platform.sys, "platform", "darwin"):
            for stated in ("00:00:5e:00:53:01", "02:00:00:00:00:01", ""):
                self.assertEqual(platform.real_mac("en7", stated), stated)
            store.assert_not_called()
            store.return_value.card.return_value = "00:00:5e:00:53:01"
            self.assertEqual(platform.real_mac("en7", "02:00:00:00:00:00"), "00:00:5e:00:53:01")
            store.return_value.card.assert_called_once_with("en7")
            platform.sys.platform = "win32"
            self.assertEqual(platform.real_mac("Ethernet", "02:00:00:00:00:00"), "02:00:00:00:00:00")

    @unittest.skipUnless(sys.platform == "darwin", "reads this Mac's own settings")
    def test_only_wired_cards_give_their_address(self):
        store, details = platform._MacStore(), platform.macos_interface_details()
        self.assertEqual(store.card("none"), "")
        for name, row in details.items():
            card = store.card(name)
            self.assertRegex(card, "^([0-9a-f]{2}(:[0-9a-f]{2}){5})?$")
            self.assertFalse(card and row["type"] == "Wireless")

    def test_interface_details_unavailable_falls_back_without_error(self):
        store = Mock()
        store.keys.side_effect = OSError("SystemConfiguration unavailable")
        self.assertEqual(platform.macos_interface_details(store), {})

    def test_selected_service_with_dhcp_metadata(self):
        store = FakeMacStore()
        result = platform.read_macos_config("en7", "00:11:22:33:44:55", store)
        self.assertEqual(result["adapter"], "USB Ethernet (en7)")
        self.assertEqual(result["ip"], "198.51.100.2")
        self.assertEqual(result["dns"], ["198.51.100.53"])
        self.assertEqual(result["dhcp_server"], "198.51.100.1")
        self.assertEqual(store.dhcp_calls, ["wired"])

    def test_static_service_does_not_read_dhcp_lease(self):
        store = FakeMacStore("Manual")
        result = platform.read_macos_config("en7", store=store)
        self.assertIs(result["dhcp_enabled"], False)
        self.assertEqual(store.dhcp_calls, [])

    def test_unknown_method_remains_unknown_and_warns(self):
        result = platform.read_macos_config("en7", store=FakeMacStore(None))
        self.assertIsNone(result["dhcp_enabled"])
        self.assertIn("unavailable", result["warning"])

    def test_manual_dns_overrides_only_this_services_dhcp_dns(self):
        store = FakeMacStore()
        store.values["Setup:/Network/Service/wired/DNS"] = {"ServerAddresses": ["203.0.113.53"]}
        result = platform.read_macos_config("en7", store=store)
        self.assertEqual(result["dns"], ["203.0.113.53"])
        self.assertEqual(result["domain"], "field.example")

    def test_disconnected_adapter_does_not_fall_back_to_wifi(self):
        with self.assertRaisesRegex(ValueError, "no unique active"):
            platform.read_macos_config("en9", store=FakeMacStore())

    def test_macos_failure_is_not_reported_as_dhcp_disabled(self):
        with patch.object(platform.sys, "platform", "darwin"), patch.object(
                platform, "read_macos_config", side_effect=OSError("access denied")):
            result = platform.get_platform_ip_config("en7")
        self.assertIsNone(result["dhcp_enabled"])
        self.assertIn("access denied", result["error"])


class IpTabTests(unittest.TestCase):
    def test_read_error_reenables_scan_without_success_or_export(self):
        from gui.ip_tab import IpTab
        tab = IpTab.__new__(IpTab)
        tab.status, tab.scan_btn, tab._progress = Mock(), Mock(), Mock()
        tab._inner, tab._state = Mock(), SimpleNamespace(session=Mock())
        tab._update_ui({"error": "Selected adapter unavailable"}, [])
        self.assertEqual(tab.status.configure.call_args.kwargs["text"], "Selected adapter unavailable")
        tab.scan_btn.configure.assert_called_once_with(state="normal")
        tab._progress.stop.assert_called_once_with()
        tab._state.session.add_ip_snapshot.assert_not_called()

    def test_worker_uses_captured_adapter_for_both_reads(self):
        from gui.ip_tab import IpTab
        tab = IpTab.__new__(IpTab)
        tab._root = Mock()
        tab._state = SimpleNamespace(selected_iface="different-adapter-now")
        with patch("network.ip_info.get_ip_config", return_value={"dhcp_enabled": True}) as config, patch(
                "network.ip_info.get_dhcp_options", return_value=[]) as dhcp:
            tab._run_scan("captured-adapter")
        config.assert_called_once_with("captured-adapter")
        dhcp.assert_called_once_with(timeout=10, cancel=None, iface="captured-adapter")

    def test_auto_selection_uses_same_resolved_adapter_for_dhcp(self):
        from gui.ip_tab import IpTab
        tab = IpTab.__new__(IpTab)
        tab._root = Mock()
        with patch("network.ip_info.get_ip_config", return_value={
                "dhcp_enabled": True, "interface": "en7"}), patch(
                "network.ip_info.get_dhcp_options", return_value=[]) as dhcp:
            tab._run_scan(None)
        dhcp.assert_called_once_with(timeout=10, cancel=None, iface="en7")

    def test_lease_times_read_like_a_date(self):
        from gui.ip_tab import _when
        for stamp, shown in (("2026-12-24T08:12:05+00:00", "24 December 2026, 08:12"),
                             ("2026-12-04T08:12:05.0000000+01:00", "4 December 2026, 08:12"),  # As Windows writes it.
                             ("Infinite", "Infinite"), ("Unavailable", "Unavailable")):
            self.assertEqual(_when(stamp), shown)


if __name__ == "__main__":
    unittest.main()
