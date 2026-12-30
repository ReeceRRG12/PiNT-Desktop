"""Switch announcements with damaged, repeated or unusual fields. Synthetic frames only."""

import csv
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

from exporter import export_csv
from gui import theme
from network import scanner
from network.cdp_parser import parse_cdp
from network.discovery import readable
from network.fdp_parser import parse_fdp
from network.lldp_parser import parse_lldp
from test_codebase_review import MAC, cisco, lldp
import test_fdp


def cdp(*tlvs):
    return cisco(b"\x20\x00", b"\x02\xb4\x00\x00", *tlvs)


def address(ip, numbering=2, oid=b"\0"):
    """An LLDP Management Address."""
    return 8, b"\x05\x01" + bytes(map(int, ip.split("."))) + bytes([numbering]) + struct.pack("!I", 7) + oid


def counted(*ips):
    """A CDP Address field."""
    return 2, struct.pack("!I", len(ips)) + b"".join(
        b"\x01\x01\xcc\x00\x04" + bytes(map(int, ip.split("."))) for ip in ips)


NAME, PORT = (5, b"sw1"), (2, b"\x05Gi1/0/1")
CDP_NAME, CDP_PORT = (1, b"sw1"), (3, b"Gi1/0/1")
VLAN = 127, b"\x00\x80\xc2\x01\x00\x14"


class LldpFieldTests(unittest.TestCase):
    def check(self, frame, **expected):
        device = parse_lldp(frame)
        self.assertIsNotNone(device)
        found = {key: device.get(key) for key in ("name", "port", "ip", "ips", "vlan")}
        self.assertEqual(found, {"name": "sw1", "port": "Gi1/0/1", "ip": None, "ips": None, "vlan": None} | expected)

    def test_missing_end_marker_keeps_the_announcement(self):
        frame = lldp(PORT, NAME, VLAN)
        self.check(frame[:-2], vlan=20)
        self.check(frame[:-1], vlan=20)
        self.check(frame[:-2] + b"\0\x01x", vlan=20)

    def test_field_cut_short_is_left_out(self):
        self.check(lldp(PORT, NAME, VLAN)[:-3])
        self.check(lldp(PORT, NAME)[:-2] + b"\xfe\x06\x00\x80")

    def test_ids_and_names_can_end_in_nuls(self):
        self.check(lldp((2, b"\x05Gi1/0/1\0"), (5, b"sw1\0\0\0")))
        self.check(lldp((2, b"\x05\0"), (4, b"Gi1/0/1\0"), NAME))

    def test_unusual_management_address_keeps_the_rest(self):
        whole = address("192.0.2.1")[1]
        for value in (b"", b"\x05", b"\x01\x01", whole[:5], b"\x04" + whole[1:], b"\xff" + whole[1:],
                      b"\x05\x02" + whole[2:], b"\x05\x01\x7f\0\0\1" + whole[6:]):
            with self.subTest(value=value.hex()):
                self.check(lldp(PORT, NAME, (8, value)))

    def test_address_is_read_whatever_follows_it(self):
        whole = address("192.0.2.1")
        for tlv in (whole, address("192.0.2.1", numbering=0), address("192.0.2.1", oid=b""),
                    address("192.0.2.1", oid=b"\x05ab"), (8, whole[1] + b"extra"), (8, whole[1][:6])):
            with self.subTest(value=tlv[1].hex()):
                self.check(lldp(PORT, NAME, tlv), ip="192.0.2.1")

    def test_short_vendor_field_keeps_the_rest(self):
        for value in (b"", b"\x00", b"\x00\x80\xc2", b"\x00\x80\xc2\x01", b"\x00\x80\xc2\x01\x00"):
            with self.subTest(value=value.hex()):
                self.check(lldp(PORT, NAME, (127, value), VLAN), vlan=20)

    def test_repeated_field_is_unknown_only_when_it_changes(self):
        self.check(lldp(PORT, NAME, NAME, VLAN, VLAN), vlan=20)
        self.check(lldp(PORT, NAME, (5, b"sw2"), VLAN, (127, VLAN[1][:4] + b"\x00\x15")), name=None)

    def test_chassis_port_and_lifetime_are_still_required(self):
        ttl, chassis = (3, b"\x00\x78"), (1, b"\x04" + MAC)
        for tlvs in ((chassis, ttl, PORT), (chassis, PORT, ttl, PORT), (chassis, PORT, ttl, ttl),
                     (chassis, PORT, (3, b"\0\0")), (chassis, PORT, (3, b"\x78")), (chassis, (2, b"\x05"), ttl)):
            with self.subTest(tlvs=tlvs):
                self.assertIsNone(parse_lldp(lldp(*tlvs, NAME)))
        self.assertIsNone(parse_lldp(lldp(PORT, NAME)[:14] + b"\0\0"))

    def test_unusual_chassis_id_does_not_hide_the_port(self):
        for value in (b"\x04abc", b"\x05\x01\x7f", b"\x00x", b"\xffx"):
            with self.subTest(value=value):
                self.check(lldp((1, value), PORT, NAME))


class CdpFieldTests(unittest.TestCase):
    def check(self, *tlvs, name="sw1", port="Gi1/0/1", **expected):
        device = parse_cdp(cdp(*tlvs))
        self.assertIsNotNone(device)
        self.assertEqual(device, {"protocol": "CDP", "name": name, "port": port} | expected)

    def test_names_can_end_in_nuls_or_use_another_character_set(self):
        self.check((1, b"sw1\0"), (3, b"Gi1/0/1\0\0"))
        self.check((1, "Büro".encode("latin-1")), CDP_PORT, name="B\ufffdro")

    def test_odd_optional_field_keeps_the_rest(self):
        for tlv in ((2, b""), (2, b"\0\0\0\1\1\1\xcc\0\4\xc0"), (2, b"\xff" * 12), (10, b""), (10, b"\x14"),
                    (10, b"\0\0"), (10, b"\xff\xff"), (5, b"\0"), (6, b" \r\n"), (99, b"")):
            with self.subTest(tlv=tlv):
                self.check(CDP_NAME, tlv, CDP_PORT)
                self.check(CDP_NAME, tlv, CDP_PORT, counted("192.0.2.1"), ip="192.0.2.1")

    def test_unreadable_tail_is_left_out(self):
        payload = cdp(CDP_NAME, CDP_PORT)[14:]
        for tail in (b"\0", b"\0\1\0", b"\0\1\0\3", b"\0\1\0\xffsw2", bytes(4)):
            with self.subTest(tail=tail):
                frame = cdp(CDP_NAME, CDP_PORT)[:12] + struct.pack("!H", len(payload + tail)) + payload + tail
                self.assertEqual(parse_cdp(frame), {"protocol": "CDP", "name": "sw1", "port": "Gi1/0/1"})

    def test_device_and_port_are_still_required(self):
        for tlvs in ((CDP_NAME,), (CDP_PORT,), (CDP_NAME, (3, b"\0")), ((1, b"Unknown"), CDP_PORT),
                     (CDP_NAME, (1, b"sw2"), CDP_PORT), (CDP_NAME, CDP_PORT, (3, b"Gi1/0/2"))):
            with self.subTest(tlvs=tlvs):
                self.assertIsNone(parse_cdp(cdp(*tlvs)))

    def test_repeated_vlan_is_unknown_only_when_it_changes(self):
        self.check(CDP_NAME, CDP_PORT, (10, b"\0\x14"), (10, b"\0\x14"), vlan=20)
        self.check(CDP_NAME, CDP_PORT, (10, b"\0\x14"), (10, b"\0\x15"))


class TextTests(unittest.TestCase):
    def test_text_from_a_switch_is_safe_to_show_and_copy(self):
        for raw, shown in ((b" sw1 \0\0", "sw1"), (b"\0", ""), (b"", ""), (b"a\0b", "a\ufffdb"),
                           (b"a\tb\nc", "a b c"), (b"\x1b[31mred", "\ufffd[31mred"), (b"\xff\xfe", "\ufffd\ufffd"),
                           ("Zürich".encode(), "Zürich"), (b"x" * 600, "x" * 255)):
            with self.subTest(raw=raw[:12]):
                self.assertEqual(readable(raw), shown)


FIRST, SECOND = "192.0.2.17", "192.0.2.18"
SEVERAL = {
    "LLDP": lldp(PORT, NAME, address(FIRST), address(SECOND), address(FIRST)),
    "CDP": cdp(CDP_NAME, CDP_PORT, counted(FIRST), counted(SECOND, FIRST)),
    "FDP": test_fdp.frame(test_fdp.DEVICE + test_fdp.PORT + test_fdp.addresses(
        test_fdp.IP, test_fdp.OTHER, test_fdp.IP)),
}
PARSERS = {"LLDP": parse_lldp, "CDP": parse_cdp, "FDP": parse_fdp}


class SeveralAddressTests(unittest.TestCase):
    """The page itself, with stand-ins for its widgets."""

    setUp = test_fdp.PortEvidenceTests.setUp

    def show(self, protocol="LLDP"):
        device = dict(PARSERS[protocol](SEVERAL[protocol]), expires_at=self.clock.return_value + 3)
        self.menu = Mock()
        with patch("gui.port_tab.widgets.option_menu", return_value=self.menu) as make:
            self.tab._update_ui(device, self.snap)
        self.make = make
        return device

    def test_every_protocol_keeps_each_address_once_in_the_order_sent(self):
        for protocol, frame in SEVERAL.items():
            with self.subTest(protocol=protocol):
                device = PARSERS[protocol](frame)
                self.assertEqual(device["ips"], [FIRST, SECOND])
                self.assertNotIn("ip", device)

    def test_address_without_a_name_still_identifies_a_switch(self):
        only_mac = lldp((2, b"\x03" + MAC), address(FIRST), address(SECOND))
        done = Mock()
        with (patch.object(scanner, "sniff", side_effect=lambda **options: options["prn"](only_mac)),
              patch.object(scanner.adapters, "find", return_value="fixture")):
            scanner.scan(done)
        self.assertEqual(done.call_args.args[0]["ips"], [FIRST, SECOND])

    def test_partly_unreadable_fdp_list_offers_nothing(self):
        body = test_fdp.DEVICE + test_fdp.PORT + test_fdp.addresses(test_fdp.IP, test_fdp.OTHER)
        device = parse_fdp(test_fdp.frame(body + test_fdp.tlv(2, b"\xff" * 8)))
        self.assertFalse({"ip", "ips"} & set(device))

    def test_buttons_use_the_address_chosen_in_the_menu(self):
        for protocol in SEVERAL:
            with self.subTest(protocol=protocol):
                self.tab._ip_menu = None
                self.show(protocol)
                self.assertEqual(self.make.call_args.args[1], [FIRST, SECOND])
                self.menu.set.assert_called_once_with(FIRST)
                self.menu.pack.assert_called_once()
                self.tab._ip_val.pack_forget.assert_called()
                self.tab._ql_frame.pack.assert_called_with(side="left")
                self.assertIn("advertised 2 addresses", self.tab._help.configure.call_args.kwargs["text"])
                with (patch("gui.port_tab.launch_terminal") as launch,
                      patch("gui.port_tab.webbrowser.open") as web):
                    self.tab._launch_ssh()
                    self.make.call_args.kwargs["command"](SECOND)
                    self.assertIn(SECOND, self.tab._help.configure.call_args.kwargs["text"])
                    self.tab._launch_ssh()
                    self.tab._open_https()
                self.assertEqual([call.args for call in launch.call_args_list], [("ssh", FIRST), ("ssh", SECOND)])
                web.assert_called_once_with("https://" + SECOND)
                self.assertEqual(self.tab._ip_val.configure.call_args.kwargs["text"], SECOND)

    def test_copy_and_export_list_every_address(self):
        self.show()
        self.tab._use_address(SECOND)
        with patch("gui.port_tab.widgets.copy_to_clipboard") as copy:
            self.tab.copy_to_clipboard()
        self.assertIn(f"IP: {FIRST}, {SECOND} |", copy.call_args.args[1])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ports.csv"
            export_csv(self.session, path)
            with path.open(newline="", encoding="utf-8") as f:
                self.assertEqual(list(csv.reader(f))[1][5], f"{FIRST}, {SECOND}")

    def test_menu_goes_when_the_result_does(self):
        self.show("FDP")
        self.clock.return_value += 3
        self.tab._expire_fdp(self.tab._device)
        self.menu.pack_forget.assert_called()
        self.tab._ip_val.pack.assert_called()
        self.tab._ip_val.reset_mock()
        self.tab._use_address(SECOND)  # Chosen as the result expired.
        self.assertFalse(self.tab._device)
        self.tab._ip_val.configure.assert_not_called()

    def test_next_switch_with_one_address_has_no_menu(self):
        self.show()
        self.menu.reset_mock()
        self.tab._update_ui(parse_lldp(lldp(PORT, NAME, address("192.0.2.30"))), self.snap)
        self.menu.pack_forget.assert_called_once()
        self.menu.pack.assert_not_called()
        self.tab._ip_val.configure.assert_called_with(text="192.0.2.30", text_color=theme.ACCENT)
        self.assertEqual(self.tab._mgmt_ip(), "192.0.2.30")


if __name__ == "__main__":
    unittest.main()
