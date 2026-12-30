"""Synthetic Ethernet only. Never open a capture interface or contact a host."""

import csv
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from openpyxl import load_workbook
from scapy.layers.l2 import Ether

from exporter import export_csv, export_xlsx
from gui.port_tab import PortTab
from network import scanner
from network.cdp_parser import parse_cdp
from network.fdp_parser import parse_fdp
from network.flow_path import Attachment, Snapshot
from session import SessionManager


def tlv(kind, value):
    return struct.pack("!HH", kind, 4 + len(value)) + value


def frame(body, *, version=1, hold=45, tags=b"", cisco=False):
    dst = "01000ccccccc" if cisco else "01e052cccccc"
    snap = "aaaa0300000c2000" if cisco else "aaaa0300e0522000"
    payload = bytes.fromhex(snap) + struct.pack("!BBH", version, hold, 0) + body
    return bytes.fromhex(dst + "020000000010") + tags + struct.pack("!H", len(payload)) + payload


def addresses(*records):
    return tlv(2, struct.pack("!I", len(records)) + b"".join(records))


DEVICE = tlv(1, b"studio.example")
PORT = tlv(3, b"ethernet 1/2/24")
IP = bytes.fromhex("0101cc0004c0000211")
OTHER = bytes.fromhex("0101cc0004c0000212")
BODY = (DEVICE + addresses(IP) + PORT + tlv(4, b"Switch") +
        tlv(5, b"FastIron sample\nbuild") + tlv(6, b"ICX sample") +
        tlv(0x0101, b"\x02") + tlv(0x0102, bytes.fromhex("002a8100")))
FDP = frame(BODY)
CDP = frame(DEVICE + PORT, cisco=True, version=2)
LLDP = (bytes.fromhex("0180c200000e02000000001088cc020704020000000010") +
        b"\x04\x10\x05ethernet 1/2/24\x06\x02\x00\x78\x0a\x0estudio.example\x00\x00")


class FrameTests(unittest.TestCase):
    def test_foundry_type_and_values_survive_ethernet_decoding(self):
        for version in (1, 2):
            for tags in ("", "81000099", "88a8001181000099"):
                with self.subTest(version=version, tags=tags):
                    packet = Ether(frame(BODY, version=version, tags=bytes.fromhex(tags)))
                    self.assertEqual(parse_fdp(packet), dict(
                        protocol="FDP", ttl=45, name="studio.example", port="ethernet 1/2/24",
                        description="FastIron sample", model="ICX sample", ip="192.0.2.17", vlan=42))

    def test_destination_oui_and_pid_must_agree(self):
        self.assertIsNone(parse_cdp(FDP))
        self.assertIsNone(parse_fdp(CDP))
        alternate = bytes.fromhex("000000cccccc") + FDP[6:]
        self.assertEqual(parse_fdp(alternate), parse_fdp(FDP))
        for offset in (0, 14, 15, 16, 17, 18, 19, 20, 21):
            data = bytearray(FDP)
            data[offset] ^= 1
            with self.subTest(offset=offset):
                self.assertIsNone(parse_fdp(data))
        self.assertIsNone(parse_fdp(frame(BODY, version=3)))
        self.assertIsNone(parse_fdp(frame(BODY, hold=0)))
        self.assertIsNone(parse_fdp(frame(BODY, tags=bytes.fromhex("81000001") * 3)))

    def test_length_bounds_and_trailing_ethernet_padding(self):
        for end in range(len(FDP)):
            self.assertIsNone(parse_fdp(FDP[:end]), end)
        for size in (0, 11, 12, 1501, 65535):
            data = FDP[:12] + struct.pack("!H", size) + FDP[14:]
            self.assertIsNone(parse_fdp(data))
        self.assertIsNone(parse_fdp(frame(DEVICE) + PORT))
        self.assertEqual(parse_fdp(FDP + tlv(3, b"padding")), parse_fdp(FDP))

    def test_malformed_tail_cannot_leave_a_partial_identity(self):
        for suffix in (b"\x00", b"\x00\x01", b"\x00\x03\x00", b"\x00\x03\x00\x00",
                       b"\x00\x03\x00\x03", b"\x00\x03\xff\xff", tlv(0x0102, b"\0" * 3)):
            self.assertIsNone(parse_fdp(frame(BODY + suffix)), suffix)
        self.assertEqual(parse_fdp(frame(BODY + tlv(0x9999, b""))), parse_fdp(FDP))

    def test_ambiguous_or_missing_device_or_port_is_not_a_hit(self):
        for body in (PORT, DEVICE, addresses(IP), DEVICE + PORT + tlv(1, b"other"),
                     BODY + tlv(3, b"other"), BODY + tlv(0x0102, b"\0\x09\x81\0")):
            self.assertIsNone(parse_fdp(frame(body)))
        for bad in (b" ", b"Unknown", b"\xff", b"sw\x00hidden", b"split\nname", b"x" * 256):
            self.assertIsNone(parse_fdp(frame(PORT + tlv(1, bad))))
            self.assertIsNone(parse_fdp(frame(DEVICE + tlv(3, bad))))
        self.assertEqual(parse_fdp(frame(BODY + PORT + DEVICE)), parse_fdp(FDP))
        self.assertIsNone(parse_fdp(frame(tlv(0x0102, bytes(4)) + BODY)))

    def test_vlan_bitmap_outer_tag_and_cdp_vlan_are_not_native_vlan(self):
        for extra in (tlv(10, b"\x00\x2a"), tlv(0x0101, b"\x02"), tlv(0x0102, b"\xff\xff\x81\0")):
            result = parse_fdp(frame(DEVICE + PORT + extra, tags=bytes.fromhex("81000002")))
            self.assertNotIn("vlan", result)

    def test_only_unambiguous_counted_ipv4_supplies_a_target(self):
        other_family = bytes.fromhex("0208aaaa0300000086dd0010") + bytes.fromhex("20010db8") + bytes(12)

        def ip(value):
            return parse_fdp(frame(DEVICE + PORT + value)).get("ip")
        self.assertEqual(ip(addresses(other_family, IP, IP)), "192.0.2.17")
        for value in (addresses(other_family), addresses(IP, OTHER), addresses(IP) + addresses(OTHER),
                      addresses(IP, OTHER[:-1]), addresses(b"\x01\xff"), addresses(IP[:3] + b"\0\x03abc"),
                      tlv(2, b"\xff" * 4 + IP), tlv(2, b"\x00\x00\x00\x01" + IP + b"\x01"),
                      tlv(2, b"\x01\x02\x03\x04\x05\x06\x07\x00\x04\xc0\x00\x02\x01")):
            self.assertIsNone(ip(value), value)
        for invalid in ("00000000", "7f000001", "ffffffff", "e0000001"):
            self.assertIsNone(ip(addresses(IP[:5] + bytes.fromhex(invalid))))


class CaptureTests(unittest.TestCase):
    def replay(self, *frames, overrun=False):
        def feed(**options):
            self.assertFalse(options["store"])
            self.assertIs(options["promisc"], True)
            self.assertEqual(options["iface"], "fixture")
            for mac in ("01:e0:52:cc:cc:cc", "00:00:00:cc:cc:cc", "01:00:0c:cc:cc:cc"):
                self.assertIn("ether dst " + mac, options["filter"])
            self.assertIn("0x88cc", options["filter"])
            for packet in frames:
                options["prn"](packet)
                if options["stop_filter"](packet) and not overrun:
                    break

        done = Mock()
        with patch.object(scanner, "sniff", side_effect=feed), patch.object(
                scanner.adapters, "find", return_value="fixture"), patch("time.time", return_value=1000):
            scanner.scan(done, iface="fixture")
        done.assert_called_once()
        return done.call_args.args[0]

    def test_legacy_tags_padding_malformed_order_and_mandatory_fields(self):
        for raw, protocol in ((LLDP, "LLDP"), (CDP, "CDP")):
            for tags in ("", "81000011", "88a800118100000a"):
                tagged = raw[:12] + bytes.fromhex(tags) + raw[12:]
                self.assertEqual(self.replay(Ether(tagged + bytes(8)), FDP)["protocol"], protocol)
                # CDP states its length. LLDP is usable once its three required fields are complete.
                usable = len(tagged) if protocol == "CDP" else 45 + len(tags) // 2
                for end in range(len(tagged)):
                    self.assertEqual(self.replay(tagged[:end], FDP)["protocol"],
                                     protocol if end >= usable else "FDP")
        short = frame(DEVICE, cisco=True) + PORT + addresses(IP)
        invalid = (short, LLDP[:14] + LLDP[23:], LLDP[:-2] + LLDP[14:23] + bytes(2))
        for packet in invalid:
            self.assertEqual(self.replay(Ether(packet), Ether(FDP))["protocol"], "FDP")
        minimal = LLDP[:45] + bytes(2)
        self.assertEqual(self.replay(minimal)["port"], "ethernet 1/2/24")
        self.assertNotIn("name", self.replay(minimal))

    def test_auto_capture_supplies_observation_time_and_adapter(self):
        packet = Ether(FDP)
        packet.time = 985.25
        result = self.replay(packet)
        self.assertEqual(result["capture_iface"], "fixture")
        self.assertEqual(result["observed_at"], "1970-01-01T00:16:25.250000+00:00")

    def test_first_usable_result_wins_without_overwriting_or_merging(self):
        for first, label in ((FDP, "FDP"), (CDP, "CDP"), (LLDP, "LLDP")):
            result = self.replay(first, first, LLDP, FDP, CDP, frame(tlv(1, b"other") + PORT), overrun=True)
            self.assertEqual(result["protocol"], label)
            self.assertEqual((result["name"], result["port"]), ("studio.example", "ethernet 1/2/24"))
            self.assertEqual("ip" in result, label == "FDP")
            self.assertEqual("vlan" in result, label == "FDP")

    def test_no_match_keeps_listening_and_following_scan_is_independent(self):
        bad = [frame(BODY, hold=0), frame(PORT), FDP[:-1], FDP[:14] + CDP[14:], CDP[:14] + FDP[14:]]
        self.assertIsNone(self.replay(*bad))
        self.assertEqual(self.replay(*bad, CDP)["protocol"], "CDP")
        self.assertEqual(self.replay(*bad, FDP)["protocol"], "FDP")

    def test_hold_time_counts_capture_buffering_and_never_extends_into_future(self):
        packet = Ether(FDP)
        packet.time = 955
        self.assertEqual(self.replay(packet, LLDP)["protocol"], "LLDP")
        packet.time = 960
        self.assertEqual(self.replay(packet)["expires_at"], 1005)
        packet.time = 1200
        self.assertEqual(self.replay(packet)["expires_at"], 1045)


class PortEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch("time.time", return_value=1_750_000_000))
        self.tab = tab = PortTab.__new__(PortTab)
        for field in ("_root", "_map", "status", "copy_btn", "scan_btn", "_fallback", "_ql_frame",
                      "_switch_val", "_port_val", "_model_val", "_ip_val", "_vlan_val", "_protocol_val",
                      "_port_detail", "_help"):
            setattr(tab, field, Mock())
        self.snap = Snapshot("wired", ("192.0.2.10",), True, 1000, "Full", "020000000010")
        self.dev = dict(parse_fdp(FDP), expires_at=self.clock.return_value + 3)
        tab._scan_generation = tab._session_generation = 0
        self.session = SessionManager()
        tab._state = SimpleNamespace(adapter_generation=0, session=self.session, attachment=Attachment(),
                                     settings=SimpleNamespace(use_pint_terminal=True))

    def test_ui_clipboard_quick_launch_and_historical_exports(self):
        self.tab._update_ui(self.dev, self.snap)
        for part, value in (("_protocol_val", "FDP"), ("_switch_val", "studio.example"),
                            ("_port_val", "ethernet 1/2/24"), ("_ip_val", "192.0.2.17"), ("_vlan_val", "42")):
            self.assertEqual(getattr(self.tab, part).configure.call_args.kwargs["text"], value)
        with patch("gui.port_tab.widgets.copy_to_clipboard") as copy, patch("gui.port_tab.launch_terminal") as launch:
            self.tab.copy_to_clipboard()
            self.assertIn("Protocol: FDP", copy.call_args.args[1])
            self.tab._launch_ssh()
            launch.assert_called_once_with("ssh", "192.0.2.17", use_pint=True)
        delay, expire, device = self.tab._root.after.call_args.args
        self.assertEqual(delay, 3000)
        self.clock.return_value += 3
        expire(device)
        self.assertFalse(self.tab._device)
        self.tab._ql_frame.pack_forget.assert_called_once()
        self.assertEqual(len(self.session.port_scans), 1)
        self.assertEqual(self.session.port_scans[0]["adapter"], "wired")
        with tempfile.TemporaryDirectory() as folder:
            csv_path, xlsx_path = Path(folder) / "ports.csv", Path(folder) / "ports.xlsx"
            export_csv(self.session, csv_path)
            export_xlsx(self.session, xlsx_path)
            with csv_path.open(newline="", encoding="utf-8") as f:
                _, row = list(csv.reader(f))
            expected = ["FDP", "studio.example", "ethernet 1/2/24", "ICX sample / FastIron sample", "192.0.2.17"]
            self.assertEqual(row[1:6], expected)
            self.assertEqual(row[7:], ["wired", self.snap.utc])
            book = load_workbook(xlsx_path)
            try:
                values = [c.value for c in book["Port Scans"][2]]
                self.assertEqual(values[1:6], expected)
                self.assertEqual(values[8:10], ["wired", self.snap.utc])
            finally:
                book.close()

    def test_missing_or_inconsistent_deadline_cannot_refresh_an_attachment(self):
        link = self.tab._state.attachment
        for device in (parse_fdp(FDP), dict(self.dev, ttl=0), dict(self.dev, ttl=1),
                       dict(self.dev, expires_at=None)):
            link.record(self.snap, self.dev)
            self.assertTrue(link.active)
            link.record(self.snap, device)
            self.assertFalse(link.active)

    def test_expired_queued_result_cannot_be_attached_or_saved(self):
        self.clock.return_value = self.dev["expires_at"]
        self.tab._update_ui(self.dev, self.snap)
        self.assertFalse(self.session.port_scans)
        self.assertFalse(self.tab._state.attachment.active)
        self.tab._ql_frame.pack.assert_not_called()

    def test_late_timer_cannot_clear_a_newer_scan(self):
        self.tab._update_ui(self.dev, self.snap)
        current = parse_cdp(CDP)
        self.tab._update_ui(current, self.snap)
        self.tab._expire_fdp(self.dev)
        self.assertIs(self.tab._device, current)
        self.assertEqual(self.tab._state.attachment.check(self.snap)["switch_protocol"], "CDP")

    def test_expired_target_cannot_be_used_before_the_timer_runs(self):
        self.tab._update_ui(self.dev, self.snap)
        self.clock.return_value = self.dev["expires_at"]
        with patch("gui.port_tab.webbrowser.open") as web, patch("gui.port_tab.launch_terminal") as launch:
            self.tab._open_https()
            self.tab._launch_telnet()
            web.assert_not_called()
            launch.assert_not_called()

    def test_path_evidence_ends_at_the_original_deadline(self):
        with patch("time.monotonic", return_value=20) as mono:
            link = self.tab._state.attachment
            link.record(self.snap, self.dev)
            self.assertEqual(link.check(self.snap)["switch_protocol"], "FDP")
            self.clock.return_value = self.dev["expires_at"] - 1
            mono.return_value = 23
            self.assertEqual(link.check(self.snap), {})
            link.record(self.snap, self.dev)
            self.clock.return_value = self.dev["expires_at"]
            self.assertEqual(link.check(self.snap), {})
            link.record(self.snap, self.dev)
            self.assertFalse(link.active)

    def test_all_actions_invalidated_by_picker_or_session_clear(self):
        from pint import PiNTApp
        from gui.scan_run import Run, post
        app = PiNTApp.__new__(PiNTApp)
        app._state = self.tab._state
        app._scan_tabs = (self.tab,)
        app._session_generation = 0
        self.session.register_listener(app._session_changed)
        for attr in ("root", "_adapter", "_flow_tab", "_monitor_tab", "_tap_tab", "_listener_tab", "_arp_tab"):
            setattr(app, attr, Mock())
        with (patch("pint.InterfacePicker") as picker, patch("pint.get_iface_display"),
              patch("gui.port_tab.webbrowser.open") as web, patch("gui.port_tab.launch_terminal") as launch,
              patch("gui.port_tab.widgets.copy_to_clipboard") as copy):
            picker.return_value = SimpleNamespace(result="next")
            for protocol in ("CDP", "FDP", "LLDP"):
                for clear in (False, True):
                    app._state.selected_iface = "wired"
                    self.tab._scan_generation = app._state.adapter_generation
                    self.tab._session_generation = self.session.generation
                    run = Run(self.tab)
                    self.tab._update_ui(dict(self.dev, protocol=protocol), self.snap)
                    self.assertTrue(self.tab._mgmt_ip())
                    late = Mock()
                    post(self.tab, run, late, "stale")
                    queued = self.tab._root.after.call_args.args[1]
                    if clear:
                        self.session.clear()
                    else:
                        app._change_interface()
                    queued()
                    late.assert_not_called()
                    self.assertFalse(self.tab._device)
                    self.assertFalse(self.tab._card_value(self.tab._ip_val))
                    self.tab._open_https()
                    self.tab._launch_ssh()
                    self.tab.copy_to_clipboard()
            for action in (web, launch, copy):
                action.assert_not_called()

    def test_auto_detect_uses_resolved_interface_and_original_time(self):
        device = dict(self.dev, capture_iface="actual", observed_at="2026-03-01T09:00:00+00:00")
        self.tab._root.after.side_effect = lambda delay, fn, *args: fn(*args) if not delay else None
        with patch("gui.port_tab.snapshot", return_value=self.snap) as lookup:
            self.tab._handle_result(device)
        lookup.assert_called_once_with("actual")
        entry, = self.session.port_scans
        self.assertEqual((entry["adapter"], entry["observed_at"]), ("wired", device["observed_at"]))

    def test_changing_adapter_invalidates_quick_launch(self):
        self.tab._update_ui(self.dev, self.snap)
        self.tab._state.adapter_generation += 1
        self.assertEqual(self.tab._mgmt_ip(), "")
        self.assertFalse(self.tab._state.attachment.active)
