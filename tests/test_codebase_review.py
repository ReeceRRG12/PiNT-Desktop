"""Offline regressions from the whole codebase review, 22 December 2026."""

import errno
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from openpyxl import load_workbook
from scapy.all import BOOTP, DHCP, DNS, DNSRR, Ether, IP, UDP

from exporter import export_xlsx
from gui import monitor_tab
from gui.ip_tab import IpTab
from gui.mdns_tab import MdnsTab
from gui.monitor_tab import MonitorTab
from gui.port_tab import PortTab
from gui.portscan_tab import PortScanTab
from network import ip_info, mdns_scanner, port_scanner, scanner, snmp_query
from network.cdp_parser import parse_cdp
from network.lldp_parser import parse_lldp
from session import SessionManager

MAC = bytes.fromhex("020000000001")


def setUpModule():
    # Scans look up their adapter first. Accept any name, so that no test reads this computer's.
    unittest.enterModuleContext(patch("network.adapters.find", side_effect=lambda iface: iface))


def lldp(*tlvs):
    if tlvs[0][0] != 1:
        tlvs = ((1, bytes([4]) + MAC),) + tlvs
    if not any(kind == 3 for kind, value in tlvs):
        tlvs = tlvs[:2] + ((3, bytes([0, 120])),) + tlvs[2:]
    body = b"".join(struct.pack("!H", kind << 9 | len(value)) + value for kind, value in tlvs)
    return bytes.fromhex("0180c200000e02000000000188cc") + body + b"\x00\x00"


def cisco(protocol, header, *tlvs):
    """A frame to the MAC address shared by CDP, UDLD, VTP and DTP."""
    body = b"".join(struct.pack("!HH", kind, len(value) + 4) + value for kind, value in tlvs)
    payload = b"\xaa\xaa\x03\x00\x00\x0c" + protocol + header + body
    return bytes.fromhex("01000ccccccc") + MAC + struct.pack("!H", len(payload)) + payload


CDP_FRAME = cisco(b"\x20\x00", b"\x02\xb4\x00\x00",
                  (1, b"sw1"), (3, b"GigabitEthernet1/0/12"),
                  (5, b"Cisco IOS Software, C2960X Software\nCompiled"),
                  (6, b"cisco WS-C2960X-48LPS-L"), (10, b"\x00\x14"), (11, b"\x01"))


class DhcpOptionTests(unittest.TestCase):
    def options(self, *options):
        # Set every address. Scapy looks up a real adapter for any left out.
        ack = Ether(bytes(Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") /
                          IP(src="192.0.2.1", dst="192.0.2.9") /
                          UDP(sport=67, dport=68) / BOOTP(op=2, xid=7, chaddr=MAC) /
                          DHCP(options=[("message-type", 5), *options, "end"])))
        with patch.object(ip_info, "sniff", return_value=[ack]), patch.object(
                ip_info, "get_if_addr", return_value="192.0.2.9"), patch.object(
                ip_info, "get_if_hwaddr", return_value="02:00:00:00:00:01"):
            return {number: (label, value, flag) for number, label, value, flag
                    in ip_info.get_dhcp_options(iface="test")}

    def test_voip_and_boot_options_are_reported(self):
        result = self.options((44, socket.inet_aton("192.0.2.44")), (66, b"tftp.example"),
                              (67, b"pxelinux.0\x00"), (150, socket.inet_aton("192.0.2.150")))
        self.assertEqual({key: value[1] for key, value in result.items()},
                         {44: "192.0.2.44", 66: "tftp.example", 67: "pxelinux.0", 150: "192.0.2.150"})
        self.assertEqual({value[2] for value in result.values()}, {"notable"})

    def test_other_named_options_are_flagged_unknown_instead_of_dropped(self):
        self.assertEqual(self.options((60, b"vendor"))[60], ("Option 60", "vendor", "unknown"))

    def test_binary_vendor_option_is_hex_and_text_stays_text(self):
        self.assertEqual(self.options((43, bytes.fromhex("01040a000005")))[43][1], "01040a000005")
        self.assertEqual(self.options((43, b"192.0.2.5"))[43][1], "192.0.2.5")
        self.assertEqual(self.options((252, b"http://wpad.example/wpad.dat\n"))[252][1],
                         "http://wpad.example/wpad.dat")

    def test_domain_search_list_is_decoded(self):
        plain = b"\x03lab\x07example\x00"
        self.assertEqual(self.options((119, plain + b"\x03eng\xc0\x04"))[119][1],
                         "lab.example, eng.example")

    def test_malformed_domain_search_list_falls_back_to_hex(self):
        for raw in (b"\x05ab", b"\xc0\x00", b"\x01a\xc0\x00", b"\x01a"):
            with self.subTest(raw=raw):
                self.assertEqual(ip_info._format_option_value(119, raw), raw.hex())


class PortIdentityTests(unittest.TestCase):
    def test_interface_name_is_not_replaced_by_admin_description(self):
        device = parse_lldp(lldp((2, b"\x05Gi1/0/12"), (4, b"AP-Lobby uplink"), (5, b"sw1")))
        self.assertEqual(device["port"], "Gi1/0/12")
        self.assertEqual(device["port_detail"], "Description: AP-Lobby uplink")

    def test_local_index_keeps_description_first_and_shows_both(self):
        device = parse_lldp(lldp((2, b"\x07526"), (4, b"ge-0/0/12"), (5, b"sw1")))
        self.assertEqual((device["port"], device["port_detail"]), ("ge-0/0/12", "Port ID: 526"))

    def test_matching_values_have_no_detail(self):
        self.assertNotIn("port_detail", parse_lldp(lldp((2, b"\x0512"), (4, b"12"))))

    def test_alias_and_mac_port_ids_are_used_without_a_description(self):
        self.assertEqual(parse_lldp(lldp((2, b"\x01uplink")))["port"], "uplink")
        self.assertEqual(parse_lldp(lldp((2, b"\x03" + MAC)))["port"], "02:00:00:00:00:01")

    def test_cdp_reports_hardware_model_and_native_vlan(self):
        device = parse_cdp(CDP_FRAME)
        self.assertEqual((device["model"], device["vlan"]), ("cisco WS-C2960X-48LPS-L", 20))

    def scan(self, *frames):
        """Replay frames and stop as Scapy would."""
        def replay(**kwargs):
            for frame in frames:
                kwargs["prn"](frame)
                if kwargs["stop_filter"](frame):
                    break
        done = Mock()
        with patch.object(scanner, "sniff", side_effect=replay):
            scanner.scan(done)
        return done.call_args.args[0]

    def test_retired_lldp_port_does_not_end_the_scan(self):
        port = ((1, b"\x04" + MAC), (2, b"\x05Gi1/0/9"))
        for ttl, expected in ((0, "CDP"), (120, "LLDP")):
            frame = lldp(*port, (3, ttl.to_bytes(2, "big")))
            self.assertEqual(self.scan(frame, CDP_FRAME)["protocol"], expected)

    def test_announcement_with_expired_cdp_hold_time_cannot_win_a_scan(self):
        expired = cisco(b"\x20\x00", b"\x02\x00\x00\x00", (1, b"old"), (3, b"Gi1/0/9"))
        self.assertIsNone(self.scan(expired))
        self.assertEqual(self.scan(expired, CDP_FRAME)["name"], "sw1")

    def test_udld_does_not_end_the_scan(self):
        udld = cisco(b"\x01\x11", b"\x21\x00\x00\x00", (1, b"FOC1234X0AB"), (2, b"Gi1/0/12"),
                     (3, b"\x00\x00\x00\x01\x00\x04PEER\x00\x03Gi1"))
        self.assertIsNone(self.scan(udld))
        self.assertEqual(self.scan(udld, CDP_FRAME)["name"], "sw1")

    def test_host_announcing_only_a_mac_is_not_a_switch(self):
        host = lldp((1, b"\x04" + MAC), (2, b"\x03" + MAC))
        self.assertIsNone(self.scan(host))
        self.assertEqual(self.scan(host, lldp((2, b"\x05eth1"), (5, b"sw1")))["name"], "sw1")

    def test_port_tab_shows_and_copies_model_and_port_detail(self):
        tab = PortTab.__new__(PortTab)
        for name in ("_map", "status", "scan_btn", "copy_btn", "_help", "_root", "_ql_frame",
                     "_btn_frame", "_switch_val", "_port_val", "_port_detail", "_protocol_val",
                     "_model_val", "_ip_val", "_vlan_val"):
            setattr(tab, name, Mock())
        session = SessionManager()
        tab._scan_generation = tab._session_generation = 0
        tab._state = SimpleNamespace(adapter_generation=0, session=session, attachment=Mock())
        device = dict(parse_cdp(CDP_FRAME), port_detail="Description: AP-Lobby")
        tab._update_ui(device, SimpleNamespace(name="en9", utc=""))
        self.assertEqual(tab._model_val.configure.call_args.kwargs["text"], "cisco WS-C2960X-48LPS-L")
        self.assertEqual(tab._port_detail.configure.call_args.kwargs["text"], "Description: AP-Lobby")
        with patch("gui.port_tab.widgets.copy_to_clipboard") as copy:
            tab.copy_to_clipboard()
        self.assertIn("(Description: AP-Lobby)", copy.call_args.args[1])
        self.assertIn("Model: cisco WS-C2960X-48LPS-L", copy.call_args.args[1])

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.xlsx"
            export_xlsx(session, path)
            workbook = load_workbook(path)
            row = [cell.value for cell in workbook["Port Scans"][2]][:8]
            workbook.close()
        self.assertEqual(row[3:], ["GigabitEthernet1/0/12",
                                   "cisco WS-C2960X-48LPS-L / Cisco IOS Software, C2960X Software",
                                   "Unknown", 20, "Description: AP-Lobby"])


class SnmpOctetTests(unittest.TestCase):
    def test_binary_strings_are_hex_and_text_is_unchanged(self):
        for raw, expected in ((bytes.fromhex("001a2b3c4d5e"), "001a2b3c4d5e"),
                              (bytes.fromhex("001a2b3c4d00"), "001a2b3c4d00"),
                              (b"\x00", "00"), (b"", ""), (b"sw1\x00", "sw1"),
                              ("Café\r\nRack 2".encode(), "Café\r\nRack 2")):
            with self.subTest(raw=raw):
                self.assertEqual(snmp_query._decode_value(0x04, raw), expected)

    def test_mac_columns_are_addresses_even_when_every_byte_is_printable(self):
        tlv = snmp_query._ber_tlv
        for oid in ("1.3.6.1.2.1.4.22.1.2.7.192.0.2.1", "1.3.6.1.2.1.2.2.1.6.7"):
            varbind = tlv(0x30, snmp_query._ber_oid(oid) + snmp_query._ber_str(b"HMz123"))
            pdu = tlv(0xA2, snmp_query._ber_int(1) + snmp_query._ber_int(0) * 2 + tlv(0x30, varbind))
            packet = tlv(0x30, snmp_query._ber_int(1) + snmp_query._ber_str("public") + pdu)
            with self.subTest(oid=oid):
                self.assertEqual(snmp_query._parse_response(packet), [(oid, "48:4D:7A:31:32:33")])


class MonitorCounterTests(unittest.TestCase):
    def tab(self, baseline):
        tab = MonitorTab.__new__(MonitorTab)
        for name in ("_root", "_status", "_link_status_dot", "_speed_val", "_duplex_val", "_iface_val",
                     "_dropin_val", "_dropout_val", "_errin_val", "_errout_val", "_history", "_events",
                     "_progress"):
            setattr(tab, name, Mock())
        tab._last, tab._was_up, tab._losses = baseline, None, 0
        tab._state = MagicMock()
        tab._psutil_iface, tab._running, tab._generation = "en9", True, 1
        tab._after_id, tab._baseline = None, baseline
        return tab

    def shown(self, tab, current):
        tab._refresh_ui(1000, "Full", True, current, 1)
        return [getattr(tab, name).configure.call_args.kwargs["text"] for name in
                ("_dropin_val", "_dropout_val", "_errin_val", "_errout_val")]

    def test_missing_adapter_is_unknown_then_counts_from_its_return(self):
        with patch("psutil.net_io_counters", return_value={}):
            self.assertIsNone(monitor_tab._get_counters("en9"))
        tab = self.tab((12, 0, 3, 0))
        self.assertEqual(self.shown(tab, (13, 0, 3, 0)), ["1", "0", "0", "0"])
        self.assertEqual(self.shown(tab, None), ["—"] * 4)
        self.assertEqual(self.shown(tab, (40, 0, 9, 0)), ["0"] * 4)
        self.assertIn("restarted", tab._status.configure.call_args.kwargs["text"])
        self.assertEqual(self.shown(tab, (42, 0, 9, 0)), ["2", "0", "0", "0"])

    def test_restarted_counters_never_show_negative_drops(self):
        self.assertEqual(self.shown(self.tab((12, 0, 3, 0)), (0, 0, 0, 0)), ["0"] * 4)

    def test_macos_transmit_drops_are_unknown(self):
        counters = {"en9": SimpleNamespace(dropin=1, dropout=0, errin=2, errout=3)}
        for platform, dropout in (("darwin", None), ("win32", 0)):
            with self.subTest(platform=platform), patch(
                    "psutil.net_io_counters", return_value=counters), patch(
                    "gui.monitor_tab.sys.platform", platform):
                self.assertEqual(monitor_tab._get_counters("en9"), (1, dropout, 2, 3))
        self.assertEqual(self.shown(self.tab((1, None, 2, 3)), (1, None, 2, 4)), ["0", "—", "0", "1"])

    def test_reset_ignores_a_reading_taken_before_it(self):
        tab = self.tab((1, 0, 0, 0))
        with patch.object(monitor_tab, "_get_counters", return_value=(9, 0, 0, 0)), patch.object(
                monitor_tab.threading, "Thread") as thread:
            tab._reset_counters()
        self.assertEqual(thread.call_args.kwargs["args"], (2, "en9"))
        tab._refresh_ui(1000, "Full", True, (8, 0, 0, 0), 1)
        self.assertEqual(tab._baseline, (9, 0, 0, 0))
        tab._status.configure.assert_not_called()

    def test_history_marks_what_is_worse_than_the_last_reading(self):
        tab = self.tab((1, None, 0, 0))
        for is_up, current in ((True, (1, None, 0, 0)), (True, (2, None, 0, 0)), (True, (2, None, 0, 0)),
                               (False, (2, None, 0, 0)), (False, None), (None, None), (True, (0, None, 0, 0)),
                               (True, (0, None, 0, 1)), (False, (0, None, 0, 1))):
            tab._refresh_ui(1000, "Full", is_up, current, 1)
        # An adapter that returns starts its counters again, which is not an error.
        self.assertEqual([call.args[0] for call in tab._history.add.call_args_list],
                         ["good", "warn", "good", "bad", "bad", "dim", "good", "warn", "bad"])
        told = [call.kwargs["text"] for call in tab._events.configure.call_args_list]
        self.assertEqual([text.rpartition(" at ")[0] for text in told], ["Link lost once, last", "Link lost 2 times, last"])


class PortScannerReachabilityTests(unittest.TestCase):
    def scan(self, *results):
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.connect_ex.side_effect = results
        with patch.object(port_scanner.socket, "gethostbyname", return_value="192.0.2.1"), patch.object(
                port_scanner.socket, "socket", return_value=sock):
            return port_scanner.scan_ports("192.0.2.1", list(range(80, 80 + len(results))))

    def test_unreachable_network_is_an_error(self):
        for code in (errno.ENETUNREACH, errno.EHOSTUNREACH, 10051, 10065):
            with self.subTest(code=code), self.assertRaisesRegex(OSError, "Cannot reach 192.0.2.1"):
                self.scan(code, code)

    def test_partial_or_closed_results_are_still_results(self):
        self.assertEqual(self.scan(errno.ECONNREFUSED, errno.EAGAIN), [])
        self.assertEqual(self.scan(errno.EHOSTUNREACH, errno.ECONNREFUSED), [])
        self.assertEqual(len(self.scan(errno.EHOSTUNREACH, 0)), 1)

    def test_empty_result_is_not_shown_as_a_success(self):
        tab = PortScanTab.__new__(PortScanTab)
        tab._status, tab._detail, tab._scan_btn, tab._progress = Mock(), Mock(), Mock(), {}
        tab._scan_host = "192.0.2.1"
        tab._update_ui([])
        self.assertEqual(tab._status.configure.call_args.kwargs["text"], "No open ports found on 192.0.2.1")
        self.assertIn("offline", tab._detail.configure.call_args.kwargs["text"])


class SessionAndMdnsTests(unittest.TestCase):
    def mdns_tab(self, session):
        tab = MdnsTab.__new__(MdnsTab)
        for name in ("_progress", "status", "scan_btn", "export_btn", "copy_btn", "_detail", "_tree",
                     "_filter_var", "_root", "toggle_btn"):
            setattr(tab, name, Mock())
        tab._state = SimpleNamespace(session=session, selected_iface="en9",
                                     settings=SimpleNamespace(mdns_timeout=5))
        tab._tree.get_children.return_value = []
        tab._filter_var.get.return_value = ""
        tab._view_mode = "full"
        tab._root.after.side_effect = lambda delay, callback, *args: callback(*args)
        return tab

    def test_mdns_result_from_before_clear_is_discarded(self):
        session = SessionManager()
        tab = self.mdns_tab(session)
        with patch("gui.mdns_tab.threading.Thread"):
            tab.start_scan()
        session.clear()
        tab._update_ui([{"friendly": "Old"}])
        self.assertFalse(session.has_data())
        self.assertEqual(tab._results, [])
        tab.scan_btn.configure.assert_called_with(state="normal")

    def test_ip_result_from_before_clear_is_discarded(self):
        session = SessionManager()
        tab = IpTab.__new__(IpTab)
        tab.status, tab.scan_btn, tab._root, tab._inner, tab._progress = (Mock() for _ in range(5))
        tab._inner.winfo_children.return_value = []
        tab._state = SimpleNamespace(session=session, selected_iface="en9")
        with patch("gui.ip_tab.threading.Thread"):
            tab.start_scan()
        session.clear()
        with patch.object(tab, "_section"), patch.object(tab, "_row"), patch("gui.ip_tab.ctk"):
            tab._update_ui({"ip": "192.0.2.9"}, [])
        self.assertFalse(session.has_data())
        tab.scan_btn.configure.assert_called_with(state="normal")

    def test_query_failure_keeps_devices_already_found_and_warns(self):
        packet = IP(bytes(IP(src="192.0.2.5", dst="224.0.0.251") / UDP(sport=5353, dport=5353) / DNS(
            qr=1, an=[DNSRR(rrname="_ipp._tcp.local.", type="PTR", rdata="Printer._ipp._tcp.local.")])))
        session = SessionManager()
        tab = self.mdns_tab(session)
        with patch("gui.mdns_tab.threading.Thread"):
            tab.start_scan()
        # Run the query worker inline. It fails on its first send.
        make_thread = lambda target, daemon: Mock(ident=None, start=target)
        with patch.object(mdns_scanner.threading, "Thread", side_effect=make_thread), patch.object(
                mdns_scanner.threading, "Event", return_value=Mock(wait=Mock(return_value=False))), patch.object(
                mdns_scanner, "send_mdns_queries", side_effect=OSError("no route")), patch.object(
                mdns_scanner, "sniff", side_effect=lambda **kwargs: kwargs["prn"](packet)):
            tab._run_scan(5, "en9")
        self.assertEqual([device["friendly"] for device in tab._results], ["Printer"])
        self.assertEqual(len(session.mdns_scans), 1)
        self.assertIn("incomplete", tab.status.configure.call_args.kwargs["text"])
        self.assertIn("no route", tab._detail.configure.call_args.kwargs["text"])


if __name__ == "__main__":
    unittest.main()
