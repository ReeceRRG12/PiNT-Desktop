"""Which adapter each tool uses, and how the ARP sweep uses it. Nothing is sent or captured."""

from ipaddress import IPv4Address
import socket
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from scapy.interfaces import InterfaceProvider, NetworkInterface, NetworkInterfaceDict

from gui import interface_picker, monitor_tab
from gui.arp_tab import ArpTab
from gui.monitor_tab import _find_psutil_iface
from gui.portscan_tab import PortScanTab
from gui.snmp_tab import SnmpTab
from pint import PiNTApp
from network import adapters, arp_scanner, ip_info, mdns_scanner, port_scanner, scanner, snmp_query
from network.capture import AdapterError
from network.flow_path import Snapshot

MAC = "00005e005301"


def rows(*addresses):
    return [SimpleNamespace(family=socket.AF_INET, address=address, netmask=mask) for address, mask in addresses]


class FindTests(unittest.TestCase):
    """Scapy's own adapter list and default adapter, with a pretend system underneath."""

    def setUp(self):
        self.system = {"lo0": "127.0.0.1", "en0": "192.0.2.5"}
        self.gateway = "en0"
        test = self

        class Provider(InterfaceProvider):
            def load(self):
                return {name: NetworkInterface(self, dict(
                    name=name, network_name=name, description=name, mac="00:00:5e:00:53:01",
                    ips=[ip] if ip else [])) for name, ip in test.system.items()}

        def resync():
            # Like Scapy, leave out any route whose adapter is not in the current list.
            self.conf.route.routes = [(0, 0, "", self.gateway, "", 1)] if self.gateway in self.conf.ifaces else []

        self.conf = SimpleNamespace(ifaces=NetworkInterfaceDict(), iface=None, loopback_name="lo0",
                                    route=MagicMock(routes=[], resync=Mock(side_effect=resync)))
        self.conf.ifaces.register_provider(Provider)
        for target in ("scapy.all.conf", "scapy.interfaces.conf"):
            self.enterContext(patch(target, self.conf))
        adapters.refresh()

    def test_dock_connected_after_launch_is_found_and_used_by_auto_detect(self):
        self.assertEqual(adapters.find(None).network_name, "en0")
        self.system["en7"], self.gateway = "198.51.100.9", "en7"
        # One read has to be enough: the routes depend on the new list, and the default on both.
        self.assertEqual(adapters.find(None).network_name, "en7")
        self.assertEqual(adapters.find("en7").ip, "198.51.100.9")

    def test_new_address_is_read_and_a_removed_adapter_is_reported(self):
        self.system["en0"] = "203.0.113.20"
        self.assertEqual(adapters.find("en0").ip, "203.0.113.20")
        del self.system["en0"]
        with self.assertRaisesRegex(AdapterError, "could not find the adapter"):
            adapters.find("en0")

    def test_another_scan_never_sees_a_list_being_emptied(self):
        in_use = self.conf.ifaces
        self.system["en7"] = "198.51.100.9"
        adapters.refresh()
        self.assertEqual((list(in_use), list(self.conf.ifaces)), (["lo0", "en0"], ["lo0", "en0", "en7"]))

    def test_failed_read_keeps_the_last_list(self):
        in_use = self.conf.ifaces
        self.system = None
        with self.assertRaises(AttributeError):
            adapters.refresh()
        self.assertIs(self.conf.ifaces, in_use)

    def test_blocked_npcap_is_named_instead_of_the_adapter(self):
        """Npcap lists nothing while its service is stopped, or if only administrators may use it."""
        self.system.clear()
        for iface in ("Ethernet", None):
            with patch.object(adapters.sys, "platform", "win32"), self.assertRaisesRegex(AdapterError, "Check Npcap"):
                adapters.find(iface)
            with patch.object(adapters.sys, "platform", "darwin"), self.assertRaisesRegex(
                    AdapterError, "could not find the adapter" if iface else "Press Change"):
                adapters.find(iface)

    def test_auto_detect_never_settles_for_loopback(self):
        self.gateway = "lo0"
        self.assertEqual(adapters.find(None).network_name, "en0")
        self.system["en0"] = ""
        with self.assertRaisesRegex(AdapterError, "Press Change"):
            adapters.find(None)


class ToolTests(unittest.TestCase):
    """Every tool looks its adapter up first, so none works from old details."""

    def setUp(self):
        self.adapter = SimpleNamespace(network_name="en7", ip="198.51.100.9", mac="00:00:5e:00:53:01")
        self.find = self.enterContext(patch.object(adapters, "find", return_value=self.adapter))

    def test_port_id_and_mdns_capture_on_the_adapter_that_was_found(self):
        with patch.object(scanner, "sniff") as sniff:
            scanner.scan(Mock(), iface="en7")
        self.assertIs(sniff.call_args.kwargs["iface"], self.adapter)
        with patch.object(mdns_scanner, "sniff") as sniff, patch.object(mdns_scanner.threading, "Thread"):
            mdns_scanner.scan_mdns(Mock())
        self.assertIs(sniff.call_args.kwargs["iface"], self.adapter)
        self.assertEqual([call.args for call in self.find.call_args_list], [("en7",), (None,)])

    def test_missing_adapter_is_explained_instead_of_reported_as_no_switch(self):
        self.find.side_effect = AdapterError("Connect it.")
        done, error = Mock(), Mock()
        scanner.scan(done, iface="en7", error_callback=error)
        mdns_scanner.scan_mdns(done, iface="en7", error_callback=error)
        done.assert_not_called()
        self.assertEqual([call.args for call in error.call_args_list], [("Connect it.",)] * 2)

    def test_ip_page_uses_the_adapter_that_was_found(self):
        with patch("network.platform_info.get_platform_ip_config", return_value={}) as read:
            self.assertEqual(ip_info.get_ip_config(None)["interface"], "en7")
        read.assert_called_once_with("en7", "198.51.100.9", "00:00:5e:00:53:01")

    def test_queries_that_cannot_be_sent_are_reported(self):
        with patch.object(mdns_scanner, "get_if_addr", return_value="0.0.0.0"), self.assertRaisesRegex(
                AdapterError, "no IPv4 address"):
            mdns_scanner.send_mdns_queries(["_ipp._tcp.local"], iface="en7")
        with patch.object(ip_info, "get_if_addr", return_value="0.0.0.0"), patch.object(
                ip_info, "get_if_hwaddr", return_value="00:00:5e:00:53:01"):
            self.assertEqual(ip_info.get_dhcp_options(iface="en7"),
                             [(0, "Error", "the adapter has no IPv4 address", "unknown")])

    def test_monitor_follows_the_same_adapter_on_auto_detect(self):
        addresses = {"en0": rows(("192.0.2.5", "255.255.255.0")), "en7": rows(("198.51.100.9", "255.255.255.0"))}
        with patch("psutil.net_if_addrs", return_value=addresses):
            self.assertEqual(_find_psutil_iface(None), "en7")

    def test_monitor_finds_an_adapter_that_was_unplugged_and_is_back(self):
        """Scapy forgets it if a scan is tried while it is away, and only looks again at the next scan."""
        device = r"\Device\NPF_{3F2504E0-4F89-11D3-9A0C-0305E82C3301}"
        with patch("psutil.net_if_addrs", return_value={"Ethernet 3": []}), patch(
                "scapy.all.conf", SimpleNamespace(ifaces={})), patch.object(
                monitor_tab, "snapshot", return_value=Snapshot("Ethernet 3")) as snapshot:
            self.assertEqual(_find_psutil_iface(device), "Ethernet 3")
            snapshot.assert_called_once_with(device)
            snapshot.return_value = Snapshot()
            self.assertIsNone(_find_psutil_iface(device))

    def test_change_reads_the_adapters_again_but_launch_does_not(self):
        with patch.object(adapters, "refresh") as refresh, patch(
                "scapy.all.conf", SimpleNamespace(ifaces={})), patch(
                "network.flow_path.fallback_interfaces", return_value=[{
                    "name": "en7", "description": "en7", "ip": "198.51.100.9", "recommended": False}]), patch.object(
                interface_picker.InterfacePicker, "_build"):
            interface_picker.InterfacePicker(None)
            refresh.assert_not_called()
            interface_picker.InterfacePicker(None, force=True)
            refresh.assert_called_once_with()

    def test_adapter_label_shows_the_current_address(self):
        old = SimpleNamespace(description="USB LAN", ip="192.0.2.5")
        with patch("scapy.all.conf", SimpleNamespace(ifaces={"en7": old})), patch.object(
                interface_picker.sys, "platform", "win32"), patch.object(
                interface_picker, "snapshot", return_value=Snapshot("en7")), patch.object(
                adapters.psutil, "net_if_addrs", return_value={"en7": rows(("198.51.100.9", "255.255.255.0"))}):
            self.assertEqual(interface_picker.get_iface_display("en7"), "USB LAN  (198.51.100.9)")

    def test_adapter_label_is_readable_once_the_adapter_has_been_unplugged(self):
        device = r"\Device\NPF_{3F2504E0-4F89-11D3-9A0C-0305E82C3301}"
        found = {"Ethernet 3": rows(("198.51.100.9", "255.255.255.0"))}
        with patch("scapy.all.conf", SimpleNamespace(ifaces={})), patch.object(
                interface_picker.sys, "platform", "win32"), patch.object(
                interface_picker, "snapshot", return_value=Snapshot()) as snapshot, patch.object(
                adapters.psutil, "net_if_addrs", return_value=found):
            self.assertEqual(interface_picker.get_iface_display(device), "Adapter not connected")
            # It is back, but Scapy has not looked again.
            snapshot.return_value = Snapshot("Ethernet 3")
            self.assertEqual(interface_picker.get_iface_display(device), "Ethernet 3  (198.51.100.9)")


class BindingTests(unittest.TestCase):
    """Port Scanner and SNMP send through the chosen adapter."""

    def setUp(self):
        self.addresses = {"en0": rows(("192.0.2.5", "255.255.255.0")),
                          "en7": rows(("169.254.7.7", "255.255.0.0"), ("198.51.100.9", "255.255.255.0"))}
        self.enterContext(patch.object(adapters.psutil, "net_if_addrs", side_effect=lambda: self.addresses))
        self.snapshot = self.enterContext(patch.object(
            adapters, "snapshot", side_effect=lambda name: Snapshot(name, up=True)))
        self.enterContext(patch.object(adapters.socket, "if_nametoindex", return_value=14))

    def bound(self, platform, iface, address):
        sock = Mock()
        with patch.object(adapters.sys, "platform", platform):
            adapters.binder(iface, address)(sock)
        return [(name, args) for name, args, _ in sock.method_calls]

    def test_mac_ties_the_socket_to_the_adapter(self):
        self.assertEqual(self.bound("darwin", "en7", "192.0.2.1"),
                         [("setsockopt", (socket.IPPROTO_IP, 25, 14))])

    def test_windows_sends_from_the_adapters_best_address(self):
        self.assertEqual(self.bound("win32", "en7", "192.0.2.1"), [("bind", (("198.51.100.9", 0),))])
        self.assertEqual(self.bound("win32", "en7", "169.254.1.1"), [("bind", (("169.254.7.7", 0),))])

    def test_system_chooses_on_auto_detect_and_for_this_computer(self):
        for iface, address in ((None, "192.0.2.1"), ("en7", "127.0.0.1"), ("en7", "192.0.2.5")):
            with self.subTest(iface=iface, address=address):
                self.assertEqual(self.bound("darwin", iface, address), [])

    def test_adapter_without_a_link_or_address_is_refused(self):
        self.snapshot.side_effect = lambda name: Snapshot(name, up=False)
        with self.assertRaisesRegex(AdapterError, "no link with an IPv4 address"):
            self.bound("darwin", "en7", "192.0.2.1")
        self.snapshot.side_effect = lambda name: Snapshot()
        with self.assertRaisesRegex(AdapterError, "no link with an IPv4 address"):
            self.bound("darwin", "en9", "192.0.2.1")

    def test_both_tools_tie_the_socket_before_using_it(self):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.connect_ex.return_value = 0
        sock.recvfrom.side_effect = socket.timeout()
        with patch.object(adapters.sys, "platform", "win32"), patch.object(
                port_scanner.socket, "socket", return_value=sock):
            port_scanner.scan_ports("198.51.100.1", [80], iface="en7")
            snmp_query.snmp_get("198.51.100.1", "public", "1.3.6.1", iface="en7")
            snmp_query.snmp_walk("198.51.100.1", "public", "1.3.6.1", iface="en7")
        used = [name for name, _, _ in sock.method_calls if name in ("bind", "connect_ex", "sendto")]
        self.assertEqual(used, ["bind", "connect_ex", "bind", "sendto", "bind", "sendto"])

    def test_silent_host_points_to_auto_detect_only_if_an_adapter_was_chosen(self):
        """PiNT picks a computer's only adapter by itself, so a VPN that starts later is not used."""
        hint = "If it is on another network, press Change and choose Auto-detect."
        sock, errors = MagicMock(), []
        sock.__enter__.return_value = sock
        sock.connect_ex.return_value = 10065
        sock.recvfrom.side_effect = socket.timeout()
        args = "198.51.100.1", "public", "1.3.6.1"
        for iface in ("en7", None):
            with patch.object(adapters.sys, "platform", "win32"), patch.object(
                    port_scanner.socket, "socket", return_value=sock):
                errors.append(snmp_query.snmp_get(*args, iface=iface)[1])
                snmp_query.snmp_walk(*args, iface=iface, row_callback=lambda oid, value, error: errors.append(error))
                with self.assertRaises(OSError) as raised:
                    port_scanner.scan_ports("198.51.100.1", [80], iface=iface)
                errors.append(str(raised.exception))
            tab = MagicMock(_scan_host="198.51.100.1")
            with patch("network.port_scanner.scan_ports") as scan:
                PortScanTab._run_scan(tab, "198.51.100.1", [80], 1, iface)
                scan.call_args.kwargs["done_callback"]([])
            PortScanTab._update_ui(tab, *tab._root.after.call_args.args[2:])
            errors.append(tab._detail.configure.call_args.kwargs["text"])
        self.assertEqual([hint in error for error in errors], [True] * 4 + [False] * 4)

    def test_partial_walk_does_not_blame_the_route(self):
        errors = []
        with patch.object(snmp_query.socket, "socket"), patch.object(
                snmp_query, "_exchange", side_effect=[[("1.3.6.1.1", "value")], socket.timeout()]):
            snmp_query.snmp_walk("198.51.100.1", "public", "1.3.6.1", iface="en7",
                                 row_callback=lambda oid, value, error: errors.append(error))
        self.assertEqual(errors, [None, "Timeout: WALK incomplete at 198.51.100.1:161."])

    def test_both_pages_pass_on_the_chosen_adapter(self):
        fields = dict(_host_var="198.51.100.1", _preset_var="Web", _timeout_var="1", _community_var="public",
                      _oid_var="1.3.6.1", _port_var="161", _version_var="v2c")
        for page, start, work, tool, operation in (
                (PortScanTab, "_start_scan", "_run_scan", "port_scanner.scan_ports", ""),
                (SnmpTab, "_start_query", "_run_query", "snmp_query.snmp_get", "GET"),
                (SnmpTab, "_start_query", "_run_query", "snmp_query.snmp_walk", "WALK")):
            tab = MagicMock(**{f"{name}.get.return_value": value for name, value in fields.items()})
            tab._op_var.get.return_value, tab._state.selected_iface = operation, "en7"
            with self.subTest(tool=tool), patch("threading.Thread") as thread, patch(
                    "network." + tool, return_value=("", None)) as used:
                getattr(page, start)(tab)
                getattr(page, work)(tab, *thread.call_args.kwargs["args"])
                self.assertEqual(used.call_args.kwargs["iface"], "en7")


class PretendLan:
    """A capture socket on a pretend clock, joined to devices that answer for their own address."""

    def __init__(self, *devices, guessed="Ether"):
        self.devices = {IPv4Address(address).packed: bytes.fromhex(f"00005e0054{number:02x}")
                        for number, address in enumerate(devices, 1)}
        self.now, self.sent, self.waiting, self.closed, self.delay = 0.0, [], [], False, 0
        self.guessed_cls = type(guessed, (), {})
        self.works = lambda: True

    def reply(self, address, mac, opcode=2):
        self.waiting.append((self.now + self.delay, bytes(6) + mac + b"\x08\x06\x00\x01\x08\x00\x06\x04\x00" +
                             bytes([opcode]) + mac + address + bytes(10)))

    def send(self, frame):
        if not self.works():
            raise OSError("Network is down")
        self.sent.append((self.now, frame))
        if frame[38:42] in self.devices:
            self.reply(frame[38:42], self.devices[frame[38:42]])
        return len(frame)

    def select(self, sockets, remain):
        due = self.waiting[0][0] if self.waiting else float("inf")
        self.now = max(self.now, min(due, self.now + remain))
        return [self] if due <= self.now else []

    def recv_raw(self):
        return None, self.waiting.pop(0)[1], self.now

    def close(self):
        self.closed = True


class ArpSweepTests(unittest.TestCase):
    def setUp(self):
        self.addresses = rows(("198.51.100.9", "255.255.255.0"))
        self.snapshot = self.enterContext(patch.object(
            arp_scanner, "snapshot", return_value=Snapshot("en7", up=True, mac=MAC)))
        self.enterContext(patch.object(adapters.psutil, "net_if_addrs", side_effect=lambda: {
            "en0": rows(("192.0.2.5", "255.255.255.0")), "en7": self.addresses}))
        self.enterContext(patch.object(arp_scanner.socket, "gethostbyaddr", side_effect=OSError))

    def sweep(self, lan, network="198.51.100.0/24", **callbacks):
        adapter = Mock(network_name="en7")
        adapter.l2socket.return_value = self.opened = Mock(return_value=lan)
        with patch.object(adapters, "find", return_value=adapter), patch.object(
                arp_scanner, "monotonic", side_effect=lambda: lan.now), patch.object(
                arp_scanner, "sleep", side_effect=lambda seconds: setattr(lan, "now", lan.now + seconds)):
            return [(row["ip"], row["mac"]) for row in arp_scanner.scan_arp(network, "en7", **callbacks)]

    def test_requests_carry_the_chosen_adapters_own_details(self):
        lan = PretendLan("198.51.100.20")
        self.assertEqual(self.sweep(lan), [("198.51.100.20", "00:00:5E:00:54:01")])
        frames = [frame for _, frame in lan.sent]
        mac, own = bytes.fromhex(MAC), IPv4Address("198.51.100.9").packed
        self.assertEqual({(frame[:6], frame[6:12], frame[22:28], frame[28:32]) for frame in frames},
                         {(b"\xff" * 6, mac, mac, own)})
        self.assertEqual([frame[41] for frame in frames], list(range(256)))
        self.assertEqual(self.opened.call_args.kwargs["filter"], "arp and arp[7] = 2")
        self.assertTrue(lan.closed)

    def test_request_is_a_valid_arp_frame(self):
        from scapy.all import ARP, Ether
        lan = PretendLan()
        self.sweep(lan, "198.51.100.20/32")
        self.assertEqual(lan.sent[0][1], bytes(
            Ether(dst="ff:ff:ff:ff:ff:ff", src="00:00:5e:00:53:01") /
            ARP(hwsrc="00:00:5e:00:53:01", psrc="198.51.100.9", pdst="198.51.100.20")))

    def test_sender_address_belongs_to_the_scanned_network_if_it_can(self):
        self.addresses = rows(("169.254.7.7", "255.255.0.0"), ("198.51.100.9", "255.255.255.0"))
        for network, sender in (("169.254.1.0/24", "169.254.7.7"), ("203.0.113.0/30", "198.51.100.9")):
            lan = PretendLan()
            self.sweep(lan, network)
            self.assertEqual(lan.sent[0][1][28:32], IPv4Address(sender).packed)
        self.addresses = []
        lan = PretendLan()
        self.sweep(lan, "203.0.113.0/30")
        self.assertEqual(lan.sent[0][1][28:32], bytes(4))

    def test_whole_self_assigned_network_is_asked_at_a_steady_pace(self):
        devices = [f"169.254.{number * 5}.{number}" for number in range(1, 52)]
        lan = PretendLan(*devices)
        self.assertEqual([ip for ip, _ in self.sweep(lan, "169.254.0.0/16")], devices)
        self.assertEqual(len(lan.sent), 65536)
        for start in range(0, 65536 - arp_scanner.RATE - 100, 5000):
            self.assertGreaterEqual(lan.sent[start + arp_scanner.RATE + 100][0] - lan.sent[start][0], 1)
        self.assertAlmostEqual(lan.sent[-1][0], 65.5, delta=0.5)

    def test_only_answers_from_the_scanned_network_count(self):
        lan = PretendLan()
        first, second = b"\x00\x00\x5e\x00\x54\x01", b"\x00\x00\x5e\x00\x54\x02"
        wanted, outside = IPv4Address("198.51.100.20").packed, IPv4Address("192.0.2.20").packed
        lan.reply(wanted, second, opcode=1)
        lan.reply(outside, second)
        lan.reply(wanted, bytes.fromhex(MAC))
        lan.waiting.append((0, b"\0" * 20))
        lan.reply(wanted, first)
        lan.reply(wanted, second)
        self.assertEqual(self.sweep(lan), [("198.51.100.20", "00:00:5E:00:54:01")])

    def test_slow_devices_have_until_the_timeout_to_answer(self):
        for timeout, found in ((3, 1), (1, 0)):
            lan = PretendLan("198.51.100.255")
            lan.delay = 2
            self.assertEqual(len(self.sweep(lan, timeout=timeout)), found)

    def test_short_send_failure_loses_no_address(self):
        lan = PretendLan("198.51.100.200")
        lan.works = lambda: not 0.1 < lan.now < 1
        warning = Mock()
        self.assertEqual(len(self.sweep(lan, warning_callback=warning)), 1)
        self.assertEqual(len(lan.sent), 256)
        warning.assert_not_called()

    def test_adapter_that_stops_sending_is_never_shown_as_complete(self):
        for refuse in (OSError("Network is down"), -1):  # macOS, then Windows
            lan = PretendLan("198.51.100.1", "198.51.100.200")
            sending = lan.send
            lan.send = Mock(side_effect=lambda frame: sending(frame) if len(lan.sent) < 41 else (
                refuse if refuse == -1 else (_ for _ in ()).throw(refuse)))
            warning, error = Mock(), Mock()
            self.assertEqual([ip for ip, _ in self.sweep(lan, warning_callback=warning)], ["198.51.100.1"])
            warning.assert_called_once_with("The adapter stopped sending after 41 of 256 addresses.")
            # The page shows the last thing it was told, so the results have to know about the warning.
            told = Mock()
            lan.sent.clear()
            self.sweep(lan, warning_callback=told.warning, callback=told.results)
            self.assertEqual([name for name, _, _ in told.method_calls], ["warning", "results"])
        lan = PretendLan("198.51.100.1")
        lan.works = lambda: False
        done = Mock()
        self.assertEqual(self.sweep(lan, callback=done, error_callback=error, warning_callback=warning), [])
        error.assert_called_once_with("The adapter stopped sending after 0 of 256 addresses.")
        done.assert_not_called()

    def test_link_lost_during_the_sweep_is_reported(self):
        warning = Mock()
        for after in (Snapshot(), Snapshot("en7", up=False, mac=MAC)):
            self.snapshot.side_effect = [Snapshot("en7", up=True, mac=MAC), after]
            self.sweep(PretendLan("198.51.100.1"), warning_callback=warning)
            warning.assert_called_with("The adapter lost its link before the search finished.")

    def test_adapter_that_cannot_ask_is_refused(self):
        with self.assertRaisesRegex(AdapterError, "does not carry Ethernet frames"):
            self.sweep(PretendLan(guessed="Loopback"))
        for snap in (Snapshot("utun3", up=True), Snapshot("en7", up=False, mac=MAC)):
            self.snapshot.return_value = snap
            with self.assertRaisesRegex(AdapterError, "no Ethernet link"):
                self.sweep(PretendLan())

    def test_capture_that_stops_reading_does_not_spin(self):
        lan = PretendLan()
        lan.recv_raw = Mock(return_value=(None, None, None))
        lan.waiting.append((0, b""))
        self.sweep(lan, "198.51.100.0/30")
        self.assertLess(lan.recv_raw.call_count, 200)

    def test_subnet_comes_from_the_adapters_current_netmask(self):
        self.addresses = rows(("169.254.7.7", "255.255.0.0"), ("198.51.100.9", "255.255.254.0"))
        self.assertEqual(arp_scanner.get_subnet_for_iface("en7"), "198.51.100.0/23")
        with patch.object(adapters, "find", return_value=Mock(network_name="en7")) as find:
            self.assertEqual(arp_scanner.get_subnet_for_iface(None), "198.51.100.0/23")
        find.assert_called_once_with(None)
        self.addresses = []
        self.assertIsNone(arp_scanner.get_subnet_for_iface("en7"))


class ArpPageTests(unittest.TestCase):
    def setUp(self):
        self.tab = ArpTab.__new__(ArpTab)
        for name in ("_root", "_status", "_scan_btn", "_copy_btn", "_export_btn", "_detail", "_tree", "_progress"):
            setattr(self.tab, name, Mock())
        self.tab._tree.get_children.return_value = []
        self.box = "192.0.2.0/24"
        self.tab._detected_subnet = self.box
        self.tab._subnet_var = Mock(get=lambda: self.box, set=lambda value: setattr(self, "box", value))
        self.tab._timeout_var = Mock(get=Mock(return_value="3"))
        self.tab._state = SimpleNamespace(selected_iface="en7")
        self.detect = self.enterContext(patch.object(arp_scanner, "get_subnet_for_iface"))
        self.thread = self.enterContext(patch("gui.arp_tab.threading.Thread"))

    def test_subnet_is_read_again_when_shown_and_at_scan(self):
        self.detect.return_value = "198.51.100.0/24"
        self.tab.on_show()
        self.assertEqual(self.box, "198.51.100.0/24")
        self.detect.return_value = "203.0.113.0/24"
        self.tab._start_scan()
        self.assertEqual(self.thread.call_args.kwargs["args"], ("203.0.113.0/24", 3, "en7"))
        self.box = "10.0.0.0/30"
        self.tab._start_scan()
        self.assertEqual(self.thread.call_args.kwargs["args"][0], "10.0.0.0/30")

    def test_long_sweep_says_how_long_it_takes(self):
        self.detect.return_value = "169.254.0.0/16"
        self.tab._start_scan()
        self.assertIn("at least 68 seconds", self.tab._status.configure.call_args.kwargs["text"])
        self.detect.return_value = "192.0.2.0/24"
        self.tab._start_scan()
        self.assertEqual(self.tab._status.configure.call_args.kwargs["text"], "Scanning 192.0.2.0/24...")

    def test_partial_sweep_is_not_shown_as_success(self):
        def cut_short(network, warning_callback, callback, **others):
            warning_callback("The adapter stopped sending.")
            callback([{"ip": "192.0.2.1", "mac": "", "hostname": ""}])
        self.tab._root.after.side_effect = lambda delay, action, *args: action(*args)
        with patch.object(arp_scanner, "scan_arp", side_effect=cut_short):
            self.tab._run_scan("192.0.2.0/24", 3, "en7")
        self.assertEqual(self.tab._status.configure.call_args.kwargs["text"], "Found 1 device. Search incomplete.")
        self.tab._detail.configure.assert_called_with(text="The adapter stopped sending.")

    def test_export_is_named_after_the_subnet_that_was_scanned(self):
        self.detect.return_value = "192.0.2.0/24"
        self.tab._start_scan()
        self.tab._results, self.box = [{}], "198.51.100.0/24"
        with patch("gui.arp_tab.filedialog.asksaveasfilename", return_value="") as ask:
            self.tab._export()
        self.assertIn("192_0_2_0_24", ask.call_args.kwargs["initialfile"])


class MainWindowTests(unittest.TestCase):
    def test_opening_a_page_updates_the_adapter_details(self):
        app = PiNTApp.__new__(PiNTApp)
        for name in ("root", "_page_title", "_flow_tab", "_tap_tab", "_arp_tab", "_iface_label", "_flow_status"):
            setattr(app, name, Mock())
        app._nav_buttons, app._panels = {}, {key: Mock() for key in ("port", "flow", "arp")}
        app._state = SimpleNamespace(selected_iface="en7")
        with patch("pint.get_iface_display", return_value="USB LAN  (198.51.100.9)") as display:
            app._navigate("port")
            app._arp_tab.on_show.assert_not_called()
            app._navigate("arp")
        app._arp_tab.on_show.assert_called_once_with()
        display.assert_called_with("en7")
        app._iface_label.configure.assert_called_with(text="USB LAN  (198.51.100.9)")


if __name__ == "__main__":
    unittest.main()
