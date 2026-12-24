"""PiNT Tap offline checks. Made-up frames only, with no capture or traffic."""

import inspect
from ipaddress import IPv4Network
import random
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scapy.contrib.igmp import IGMP
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from zeroconf import DNSAddress, DNSOutgoing, DNSPointer, DNSService, DNSText

from network import tap_listener, tap_packets as packets, tap_state
from network.capture import AdapterError
from network.flow_path import Snapshot
from network.tap_packets import Follow, Join, Lead, Query, Reply, parse
from network.tap_listener import Link, Listener, find_link
from network.tap_state import TapState

MAC = "00005e005309"  # Reserved for documentation.
HOST = "192.0.2.9"


def frame(source, group, protocol, body, *, vlan=None, options=b"", fragment=0, pad=60, mac="001dc1000001"):
    """Built separately from tap_packets, so one mistake cannot hide in both."""
    words = 5 + len(options) // 4
    last = list(map(int, group.split(".")))
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | words, 0, words * 4 + len(body), 0, fragment, 1,
                         protocol, 0, bytes(map(int, source.split("."))), bytes(last)) + options
    tag = b"" if vlan is None else b"\x81\x00" + struct.pack("!H", vlan)
    return (bytes([1, 0, 0x5E, last[1] & 127, *last[2:]]) + bytes.fromhex(mac) + tag
            + b"\x08\x00" + header + body).ljust(pad, b"\0")


def udp(source, group, port, data, sender=None, **kw):
    return frame(source, group, 17, struct.pack("!HHHH", sender or port, port, 8 + len(data), 0) + data, **kw)


def query(source, version=2, group="0.0.0.0", code=125, **kw):
    target = bytes(map(int, group.split(".")))
    body = bytes([0x11, 0 if version == 1 else 100, 0, 0]) + target
    if version == 3:
        body += bytes([2, code, 0, 0])
    return frame(source, "224.0.0.1" if group == "0.0.0.0" else group, 2, body,
                 options=b"\x94\x04\0\0", **kw)


def member(source, group="239.255.255.250", kind=0x16, **kw):
    """A device's own join, which it sends to the group itself."""
    body = bytes([kind, 0, 0, 0]) + bytes(map(int, group.split(".")))
    return frame(source, group, 2, body, options=b"\x94\x04\0\0", **kw)


def sync(source, clock, sender=None, control=0, domain=b"_DFLT", interval=-2, preferred=0,
         group="224.0.1.129", **kw):
    data = bytearray(124)
    data[0:4] = b"\0\1\0\1"
    data[4:4 + len(domain)] = domain
    data[20] = data[21] = 1
    data[22:28] = bytes.fromhex(sender or clock)
    data[32] = control
    data[54:60] = bytes.fromhex(clock)
    data[67], data[77], data[83] = 4, preferred, interval & 255
    return udp(source, group, 319, bytes(data), **kw)


def announce(source, clock, sender=None, domain=0, minor=0, interval=1, kind=11, flags=0, **kw):
    data = bytearray(64)
    data[0], data[1], data[4], data[6] = kind, minor << 4 | 2, domain, flags
    data[20:28] = bytes.fromhex(sender or clock)
    data[29], data[33] = 1, interval & 255
    data[47], data[48], data[52] = 128, 248, 127
    data[53:61] = bytes.fromhex(clock)
    return udp(source, "224.0.1.129", 320 if kind == 11 else 319, bytes(data), **kw)


def dante(name, address, identity="", *, ttl=4500, source=None, model="DIOUSB", info="", maker="Audinate", **kw):
    """The records a Dante device returns, in the layout netaudio's samples show."""
    out = DNSOutgoing(0x8400)
    host = name.replace(" ", "-") + ".local."
    for kind, pairs in (("_netaudio-arc._udp.local.", {"mf": maker, "model": model, "router_info": info}),
                        ("_netaudio-cmc._udp.local.", {"id": identity, "mf": maker, "model": model})):
        full = f"{name}.{kind}"
        text = b"".join(bytes([len(item)]) + item for item in (
            f"{key}={value}".encode() for key, value in pairs.items() if value))
        for record in (DNSPointer(kind, 12, 1, ttl, full), DNSService(full, 33, 0x8001, ttl, 0, 0, 8800, host),
                       DNSText(full, 16, 0x8001, ttl, text)):
            out.add_answer_at_time(record, 0)
    out.add_answer_at_time(DNSAddress(host, 1, 0x8001, 120, bytes(map(int, address.split(".")))), 0)
    data, = out.packets()
    return udp(source or address, "224.0.0.251", 5353, data, **kw)


A1, B1, C1 = "001dc1000021", "001dc1000022", "001dc1000023"
A2, B2, C2 = "001dc1fffe000021", "001dc1fffe000022", "001dc1fffe000023"
BOX, DESK, AMP = "10.20.0.21", "10.20.0.22", "10.20.0.23"


class ParseTests(unittest.TestCase):
    def test_igmp_queries_report_version_group_and_stated_interval(self):
        cases = [
            (query("10.20.0.1"), 2, "0.0.0.0", None),
            (query("10.20.0.1", 1), 1, "0.0.0.0", None),
            (query("10.20.0.1", 3), 3, "0.0.0.0", 125),
            (query("10.20.0.1", 3, code=0), 3, "0.0.0.0", None),
            (query("10.20.0.1", 3, code=0x8A), 3, "0.0.0.0", 208),
            (query("10.20.0.1", group="239.1.2.3"), 2, "239.1.2.3", None),
        ]
        for data, version, group, interval in cases:
            with self.subTest(version=version, group=group, interval=interval):
                self.assertEqual(parse(data), Query(None, "10.20.0.1", "00:1d:c1:00:00:01",
                                                    version, group, interval))

    def test_only_joins_that_snooping_would_hold_back_are_kept(self):
        for group, kind in (("239.255.255.250", 0x16), ("224.0.1.129", 0x16), ("239.0.1.5", 0x16), ("239.1.0.5", 0x12)):
            with self.subTest(group=group, kind=kind):
                self.assertEqual(parse(member("10.20.0.9", group, kind)), Join(None, "10.20.0.9", "00:1d:c1:00:00:01"))
        self.assertEqual(parse(member("10.20.0.9", vlan=20)).vlan, 20)
        others = {
            "224.0.0.x": member("10.20.0.9", "224.0.0.251"),
            "shares hardware addresses with 224.0.0.x": member("10.20.0.9", "239.128.0.5"),
            "leave": member("10.20.0.9", kind=0x17),
            "IGMPv3": frame("10.20.0.9", "224.0.0.22", 2, b"\x22\0\0\0\0\0\0\1\4\0\0\0\xef\1\1\1"),
            "IGMPv3 sent to a normal group": member("10.20.0.9", kind=0x22),
            "sent straight to this computer": bytes.fromhex(MAC) + member("10.20.0.9")[6:],
            "cut short": frame("10.20.0.9", "239.1.1.1", 2, b"\x16\0\0\0\xef\1\1"),
        }
        for name, data in others.items():
            with self.subTest(name):
                self.assertIsNone(parse(data))

    def test_vlan_tags_are_kept_and_priority_tags_count_as_untagged(self):
        self.assertEqual(parse(query("10.20.0.1", vlan=20)).vlan, 20)
        self.assertEqual(parse(query("10.20.0.1", vlan=5 << 13 | 20)).vlan, 20)
        self.assertIsNone(parse(query("10.20.0.1", vlan=5 << 13)).vlan)

    def test_ptp_version_1_leader_and_follower(self):
        self.assertEqual(parse(sync("10.20.0.21", A1)),
                         Lead(None, "10.20.0.21", 1, "_DFLT", A1, A1, "Stratum 4", 0.25))
        self.assertEqual(parse(sync("10.20.0.21", A1, preferred=1)).rank, "Stratum 4, preferred")
        self.assertEqual(parse(sync("10.20.0.21", A1, B1, domain=b"_ALT1", group="224.0.1.130"))[3:6],
                         ("_ALT1", B1, A1))
        self.assertEqual(parse(sync("10.20.0.22", A1, B1, control=1)),
                         Follow(None, "10.20.0.22", 1, "_DFLT", B1))
        self.assertIsNone(parse(sync("10.20.0.21", A1, control=2)))

    def test_ptp_version_2_leader_and_follower(self):
        expected = Lead(None, "10.20.0.21", 2, "0", A2, A2, "Priority 128/127, class 248", 2.0)
        for minor in (0, 1):
            with self.subTest(minor=minor):
                self.assertEqual(parse(announce("10.20.0.21", A2, minor=minor)), expected)
        self.assertEqual(parse(announce("10.20.0.2", A2, B2, domain=127))[3:6], ("127", B2, A2))
        self.assertEqual(parse(announce("10.20.0.22", A2, B2, kind=1)),
                         Follow(None, "10.20.0.22", 2, "0", B2))

    def test_alternate_master_is_not_reported_as_a_leader(self):
        self.assertIsNone(parse(announce("10.20.0.21", A2, flags=1)))

    def test_implausible_intervals_are_unknown(self):
        self.assertIsNone(parse(announce("10.20.0.21", A2, interval=127)).interval)
        self.assertIsNone(parse(sync("10.20.0.21", A1, interval=-100)).interval)

    def test_only_dante_mdns_responses_are_kept(self):
        header = struct.pack("!6H", 0, 0x8400, 0, 0, 0, 0)
        data = header + b"\x0d_netaudio-arc"
        found = parse(udp("10.20.0.21", packets.MDNS, 5353, data))
        self.assertEqual(found, Reply(None, "10.20.0.21", data))
        self.assertIsNone(parse(udp("10.20.0.21", packets.MDNS, 5353, header + b"\x08_airplay")))
        question = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + b"\x0d_netaudio-arc"
        self.assertIsNone(parse(udp("10.20.0.21", packets.MDNS, 5353, question)))
        self.assertIsNone(parse(udp("10.20.0.21", packets.MDNS, 5353, data, sender=40000)))

    def test_fragments_and_unrelated_traffic_are_ignored(self):
        self.assertIsNone(parse(query("10.20.0.1", fragment=0x2000)))
        self.assertIsNone(parse(query("10.20.0.1", fragment=5)))
        self.assertIsNone(parse(member("10.20.0.9", fragment=0x2000)))
        self.assertIsNone(parse(udp("10.20.0.9", "239.255.1.1", 4321, b"\0" * 64)))
        # RFC 3376 says to ignore a query of 9 to 11 bytes.
        self.assertIsNone(parse(frame("10.20.0.1", "224.0.0.1", 2, b"\x11\x64" + b"\0" * 8)))

    def test_damaged_frames_never_raise(self):
        samples = [query("10.20.0.1"), query("10.20.0.1", 3), member("10.20.0.9"), sync("10.20.0.21", A1, vlan=20),
                   announce("10.20.0.21", A2), announce("10.20.0.22", A2, kind=1)]
        rng = random.Random(1)
        for _ in range(20000):
            data = bytearray(rng.choice(samples))
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            parse(bytes(data[:rng.randint(0, len(data))]))
        for sample in samples:
            for size in range(len(sample)):
                parse(sample[:size])

    def test_clock_and_dante_ids_reduce_to_the_same_address(self):
        for identity in (A1, A2, "001dc10000210000"):
            with self.subTest(identity=identity):
                self.assertEqual(packets.hardware(identity), A1)
        for identity in ("", "001dc1", "0011223344556677"):
            self.assertEqual(packets.hardware(identity), "")


class BuildTests(unittest.TestCase):
    """Check outgoing packets with Scapy's own decoders."""

    def check(self, data, destination, ttl):
        packet = Ether(data)
        self.assertEqual((packet.src, packet[IP].src, packet[IP].dst, packet[IP].ttl),
                         ("00:00:5e:00:53:09", HOST, destination, ttl))
        self.assertGreaterEqual(len(data), 60)
        stated = packet[IP].chksum
        del packet[IP].chksum
        self.assertEqual(IP(bytes(packet[IP])).chksum, stated)
        return Ether(data)

    def test_join_and_leave_are_valid_igmp_version_2(self):
        for build, kind, group, destination, mac in (
                (packets.join, 0x16, "224.0.1.129", "224.0.1.129", "01:00:5e:00:01:81"),
                (packets.join, 0x16, "239.253.9.8", "239.253.9.8", "01:00:5e:7d:09:08"),
                (packets.leave, 0x17, "239.253.9.8", "224.0.0.2", "01:00:5e:00:00:02")):
            with self.subTest(kind=kind, group=group):
                packet = self.check(build(MAC, HOST, group), destination, 1)
                self.assertEqual(packet.dst, mac)
                self.assertEqual([o.name for o in packet[IP].options], ["IP Option Router Alert"])
                igmp = IGMP(bytes(packet[IP].payload)[:8])
                self.assertEqual((igmp.type, igmp.gaddr), (kind, group))
                self.assertEqual(packets._checksum(bytes(packet[IP].payload)[:8]), 0)

    def test_dante_query_is_valid_mdns(self):
        packet = self.check(packets.dante_query(MAC, HOST), "224.0.0.251", 255)
        self.assertEqual((packet[UDP].sport, packet[UDP].dport), (5353, 5353))
        stated = packet[UDP].chksum
        del packet[UDP].chksum
        self.assertEqual(IP(bytes(packet[IP]))[UDP].chksum, stated)
        questions = [(q.qname, q.qtype, q.qclass) for q in packet[DNS].qd]
        self.assertEqual(questions, [(b"_netaudio-arc._udp.local.", 12, 1),
                                     (b"_netaudio-cmc._udp.local.", 12, 1)])


class Scene:
    """Play made-up frames into the state in time order."""

    def __init__(self, network=IPv4Network("10.20.0.0/24")):
        self.state = TapState(0, network, MAC, wall=lambda: "12:00:00")
        self.state.joined = True

    def play(self, start, stop, *streams):
        """Each stream is (seconds between frames, frame, optional start, optional stop)."""
        moments = []
        for order, (every, data, *window) in enumerate(streams):
            first, last = (*window, *(start, stop)[len(window):])
            for step in range(int((last - first) / every) + 1):
                moments.append((first + step * every, order, data))
        for now, _, data in sorted(moments):
            self.state.add(parse(data), now)
        return self.state.view(stop)


QUERIER = (125, query("10.20.0.1"))
NAMES = [(600, dante("Stage-Box-1", BOX, A2)), (600, dante("FOH-Console", DESK, B2)),
         (600, dante("Amp-Rack-A", AMP, C2))]
FOLLOWERS = [(5, sync(DESK, A1, B1, control=1)), (5, sync(AMP, A1, C1, control=1))]


class VerdictTests(unittest.TestCase):
    def test_a_healthy_result_waits_until_a_second_leader_would_have_shown(self):
        scene = Scene()
        early = scene.play(0, 29, QUERIER, (1, sync(BOX, A1))).verdict
        self.assertEqual((early.value, early.level), ("Listening", ""))
        self.assertIn("steady so far", early.note)
        later = scene.play(30, 31, (1, sync(BOX, A1))).verdict
        self.assertEqual(later.value, "No fault found at this port")

    def test_healthy_network(self):
        view = Scene().play(0, 140, QUERIER, (1, sync(BOX, A1)), *FOLLOWERS, *NAMES)
        self.assertEqual((view.verdict.value, view.verdict.level), ("No fault found at this port", "good"))
        self.assertEqual(view.verdict.note, "One querier and one leader. Check a port on another switch "
                                            "to rule out a split network.")
        self.assertEqual(tuple(vars(view.querier).values()), ("10.20.0.1", "IGMPv2, every 125 s", "good"))
        self.assertEqual(tuple(vars(view.leader).values()), ("Stage-Box-1", "PTPv1, 10.20.0.21", "good"))
        self.assertEqual((view.devices.value, view.devices.note), ("3 found", "All 3 heard on the clock"))
        self.assertEqual([row.values for row in view.device_rows], [
            ("Amp-Rack-A", AMP, "Audinate DIOUSB", "Follower"),
            ("FOH-Console", DESK, "Audinate DIOUSB", "Follower"),
            ("Stage-Box-1", BOX, "Audinate DIOUSB", "Leader")])

    def test_two_leaders_without_a_querier_is_the_headline_fault(self):
        streams = (1, sync(BOX, A1)), (1, sync(DESK, B1)), (5, sync(AMP, A1, C1, control=1)), *NAMES
        early = Scene().play(0, 60, *streams)
        self.assertEqual((early.verdict.value, early.verdict.level), ("Likely multicast fault", "bad"))
        self.assertIn("no querier has been heard yet", early.verdict.note)
        view = Scene().play(0, 134, *streams)
        self.assertEqual(view.verdict.note, "Two leaders are active in one clock domain and no querier has been "
                                            "heard. Check IGMP snooping and the querier on this VLAN.")
        self.assertEqual(tuple(vars(view.leader).values()), ("2 leaders", "PTPv1, both active for 2 min 14 s", "bad"))
        self.assertEqual(tuple(vars(view.querier).values()), ("None heard", "Listened for 2 min 14 s", "warn"))
        self.assertEqual({row.values[0]: (row.values[3], row.level) for row in view.device_rows}, {
            "Stage-Box-1": ("Leader", "bad"), "FOH-Console": ("Leader", "bad"), "Amp-Rack-A": ("Follower", "")})

    def test_advice_changes_when_queriers_are_present(self):
        leaders = (1, sync(BOX, A1)), (1, sync(DESK, B1))
        self.assertIn("although a querier is present", Scene().play(0, 60, QUERIER, *leaders).verdict.note)
        view = Scene().play(0, 260, QUERIER, (125, query("10.20.0.2"), 5), *leaders)
        self.assertIn("More than one querier is active too", view.verdict.note)

    def test_leaders_conflict_only_in_one_version_domain_and_vlan(self):
        base = (1, sync(BOX, A1))
        cases = {
            "AES67 adds PTPv2": (1, announce(DESK, B2)),
            "PTPv1 alternate domain": (1, sync(DESK, B1, domain=b"_ALT1", group="224.0.1.130")),
            "another VLAN": (1, sync(DESK, B1, vlan=20)),
        }
        for name, other in cases.items():
            with self.subTest(name):
                self.assertNotEqual(Scene().play(0, 60, base, other).verdict.level, "bad")
        announced = Scene().play(0, 60, (1, announce(BOX, A2)), (1, announce(DESK, B2, domain=127)))
        self.assertNotEqual(announced.verdict.level, "bad")
        self.assertEqual(Scene().play(0, 60, (1, announce(BOX, A2)), (1, announce(DESK, B2))).verdict.level, "bad")

    def test_boundary_clocks_repeating_one_leader_are_not_a_conflict(self):
        view = Scene().play(0, 60, QUERIER, (1, announce("10.20.0.2", A2, B2)), (1, announce("10.20.0.3", A2, C2)))
        self.assertEqual(view.verdict.level, "good")
        row, = view.clock_rows
        self.assertEqual(row.values[2], "via 10.20.0.3")

    def test_normal_handover_is_never_reported_as_a_fault(self):
        scene = Scene()
        scene.play(0, 40, QUERIER, (1, sync(BOX, A1)))
        for now in range(41, 90):
            view = scene.play(now, now, *([(1, sync(BOX, A1))] if now < 44 else []), (1, sync(DESK, B1)))
            self.assertNotEqual(view.verdict.level, "bad", now)
            if now == 45:
                self.assertEqual((view.leader.value, view.verdict.value), ("Changing", "Clock leader changing"))
        self.assertEqual(view.leader.value, DESK)
        self.assertEqual(view.changes, (f"12:00:00  PTPv1: {BOX} went quiet", f"12:00:00  PTPv1: {DESK} started leading",
                                        f"12:00:00  PTPv1: {BOX} was leading when first heard"))

    def test_fault_clears_once_the_second_leader_stops(self):
        scene = Scene()
        leaders = (1, sync(BOX, A1)), (1, sync(DESK, B1))
        self.assertEqual(scene.play(0, 60, QUERIER, *leaders).verdict.level, "bad")
        self.assertEqual(scene.play(61, 90, leaders[0]).verdict.level, "good")

    def test_leader_that_keeps_changing_is_flagged(self):
        scene = Scene()
        for start in range(0, 200, 40):
            view = scene.play(start, start + 24, (1, sync(BOX, A1), start, start + 3), (1, sync(DESK, B1), start + 20))
        self.assertEqual(view.verdict.value, "The clock leader keeps changing")

    def test_clock_that_stops_is_flagged(self):
        view = Scene().play(0, 100, QUERIER, (1, sync(BOX, A1), 0, 50))
        self.assertEqual((view.verdict.value, view.leader.value, view.leader.note),
                         ("Clock traffic has stopped", "Stopped", "Last heard 50 s ago"))

    def test_a_clock_switched_off_on_purpose_does_not_hide_a_later_fault(self):
        scene = Scene()
        dante_clock, aes67 = (5, sync(BOX, A1)), (5, announce(BOX, A2), 0, 100)
        view = scene.play(0, 390, QUERIER, dante_clock, aes67)
        self.assertEqual(view.verdict.value, "Clock traffic has stopped")
        view = scene.play(395, 1000, (125, query("10.20.0.1"), 500), dante_clock)
        self.assertEqual((view.verdict.level, view.verdict.note), (
            "good", "One querier and one leader. The PTPv2 clock stopped 15 min ago. "
                    "Check a port on another switch to rule out a split network."))
        self.assertEqual(scene.play(1005, 1300, dante_clock).verdict.value, "The querier has stopped")

    def test_a_dante_clock_that_stops_is_never_replaced_by_ptpv2(self):
        scene = Scene()
        view = scene.play(0, 1000, QUERIER, (5, sync(BOX, A1), 0, 100), (5, announce(DESK, B2)))
        self.assertEqual(view.verdict.value, "Clock traffic has stopped")
        self.assertTrue(view.verdict.note.endswith("The PTPv1 leader went quiet and nothing has replaced it. Either it "
                        "is off the network or its multicast no longer reaches this port."), view.verdict.note)
        view = scene.play(1005, 1300, (5, announce(DESK, B2)))
        self.assertTrue(view.verdict.note.endswith("The querier has stopped, which can cause this."), view.verdict.note)
        # Nor by a clock on another VLAN, and a querier missing there is still mentioned.
        view = Scene().play(0, 1000, QUERIER, (5, sync(BOX, A1), 0, 100), (5, sync(DESK, B1, vlan=20)))
        self.assertEqual(view.verdict.value, "Clock traffic has stopped")
        self.assertTrue(view.verdict.note.endswith("No querier has been heard on VLAN 20."), view.verdict.note)

    def test_leaders_already_active_at_the_start_are_not_changes(self):
        scene = Scene()
        fault = [(1, sync(f"10.20.0.{n}", f"001dc10000{n}")) for n in range(21, 26)]
        view = scene.play(0, 90, QUERIER, *((*leader, order) for order, leader in enumerate(fault)))
        self.assertEqual(view.verdict.level, "bad")
        self.assertEqual([line.split(" ", 4)[4] for line in view.changes], ["was leading when first heard"] * 5)
        for end in range(101, 300, 20):
            view = scene.play(end - 10, end, fault[0], QUERIER)
            self.assertEqual((view.verdict.value, view.verdict.level), ("No fault found at this port", "good"), end)

    def test_the_main_fault_is_found_however_many_devices_lead(self):
        for count, words in ((17, "17"), (48, "48"), (65, "At least 64"), (200, "At least 64")):
            scene, fault = Scene(), [(1, sync(f"10.20.0.{n}", f"001dc10000{n:02x}")) for n in range(1, count + 1)]
            with self.subTest(count):
                self.assertNotEqual(scene.play(0, 10, QUERIER, *fault).verdict.level, "bad")
                self.assertEqual(scene.play(11, 11, *fault).verdict.level, "bad")
                view = scene.play(12, 90, *fault)
                self.assertEqual((view.verdict.value, view.verdict.level), ("Likely multicast fault", "bad"))
                self.assertIn(f"{words} leaders are active in one clock domain, although", view.verdict.note)
                self.assertEqual({row.level for row in view.clock_rows}, {"bad"})
                # One device leads again, and it may be one that there was no room for.
                view = scene.play(91, 112, fault[-1])
                self.assertEqual((view.verdict.value, view.verdict.level), ("No fault found at this port", "good"))

    def test_long_announce_interval_does_not_look_like_a_failure(self):
        view = Scene().play(0, 250, QUERIER, (16, announce(BOX, A2, interval=4)))
        self.assertEqual((view.verdict.level, len(view.changes)), ("good", 1))


class QuerierTests(unittest.TestCase):
    clock = (1, sync(BOX, A1))

    def test_none_is_not_reported_before_a_query_was_due(self):
        view = Scene().play(0, 129, self.clock)
        self.assertEqual((view.querier.value, view.querier.note, view.verdict.value),
                         ("Listening", "2 min 9 s of 2 min 10 s", "Listening"))
        view = Scene().play(0, 130, self.clock)
        self.assertEqual((view.querier.value, view.verdict.value), ("None heard", "No querier heard"))
        self.assertIn("If snooping is off on every switch, this is normal", view.verdict.note)

    def test_queries_from_no_address_do_not_count_as_a_querier(self):
        view = Scene().play(0, 260, (125, query("0.0.0.0")), self.clock)
        self.assertEqual((view.querier.value, view.verdict.value), ("No address", "The querier has no address"))

    def test_group_checks_are_shown_apart_from_queriers(self):
        view = Scene().play(0, 140, (30, query("10.20.0.1", group="239.1.2.3")), self.clock)
        self.assertEqual(view.querier.value, "None heard")
        self.assertEqual([row.values[:2] for row in view.querier_rows], [("10.20.0.1", "Group check only")])

    def test_two_queriers_are_flagged_only_if_both_persist(self):
        view = Scene().play(0, 260, QUERIER, (125, query("10.20.0.2"), 5), self.clock)
        self.assertEqual((view.querier.value, view.querier.note, view.verdict.value),
                         ("2 queriers", "10.20.0.1, 10.20.0.2", "More than one querier"))
        handover = Scene().play(0, 260, (125, query("10.20.0.2"), 0, 125), (125, query("10.20.0.1"), 130), self.clock)
        self.assertEqual((handover.querier.value, handover.verdict.level), ("10.20.0.1", "good"))
        vlans = Scene().play(0, 260, (125, query("10.20.0.1", vlan=10)), (125, query("10.30.0.1", vlan=20)),
                             (1, sync(BOX, A1, vlan=10)), (1, sync(DESK, B1, vlan=20)))
        self.assertEqual(vlans.verdict.level, "good")
        self.assertIn("One querier on each VLAN, and one leader in each clock domain.", vlans.verdict.note)

    def test_a_querier_on_another_vlan_does_not_cover_the_clock(self):
        voice, video = (125, query("10.30.0.1", vlan=20)), (125, query("10.40.0.1", vlan=30))
        self.assertEqual(Scene().play(0, 129, voice, self.clock).verdict.value, "Listening")
        for streams, where, card in (
                ((voice, self.clock), "untagged, but queries were only heard on VLAN 20", "None on this VLAN"),
                ((voice, video, self.clock), "untagged, but queries were only heard on other VLANs", "None on this VLAN"),
                ((QUERIER, (1, sync(BOX, A1, vlan=10))), "on VLAN 10, but queries were only heard untagged", "None on VLAN 10")):
            with self.subTest(where):
                view = Scene().play(0, 130, *streams)
                self.assertEqual((view.verdict.value, view.verdict.level), ("No querier heard", "warn"))
                self.assertIn(f"The clock traffic is {where}. ", view.verdict.note)
                self.assertEqual((view.querier.value, view.querier.level), (card, "warn"))
        # The card names the clock's own querier, even if another VLAN's was heard last.
        view = Scene().play(0, 130, QUERIER, (125, query("10.30.0.1", vlan=20), 5), self.clock)
        self.assertEqual((view.querier.value, view.verdict.level), ("10.20.0.1", "good"))
        # The same goes for the advice about two leaders and about joins.
        view = Scene().play(0, 280, voice, self.clock, (1, sync(DESK, B1)), (600, member("10.20.0.60")))
        self.assertIn("and no querier has been heard on the untagged VLAN. Check", view.verdict.note)
        self.assertIn("does not prove that filtering has started", view.filtering.note)
        view = Scene().play(0, 130, voice, self.clock, (125, member("10.30.0.60", vlan=20)))
        self.assertNotIn("This may be normal here", view.verdict.note)

    def test_querier_that_stops_is_flagged(self):
        view = Scene().play(0, 400, (125, query("10.20.0.1"), 0, 125), self.clock)
        self.assertEqual((view.querier.value, view.querier.note, view.verdict.value),
                         ("Stopped", "10.20.0.1, last heard 4 min 35 s ago", "The querier has stopped"))

    def test_interval_is_measured_and_a_different_stated_value_is_shown(self):
        self.assertEqual(Scene().play(0, 5, QUERIER).querier.note, "IGMPv2, interval not measured yet")
        self.assertEqual(Scene().play(0, 5, (125, query("10.20.0.1", 3))).querier.note, "IGMPv3, states 125 s")
        view = Scene().play(0, 125, (60, query("10.20.0.1", 3)))
        self.assertEqual(view.querier.note, "IGMPv3, every 60 s, states 125 s")

    def test_nudge_reports_who_answered_without_overstating_silence(self):
        for source, value, level in (("10.20.0.1", "10.20.0.1 answered", "good"),
                                     ("0.0.0.0", "A switch answered without an address", "warn")):
            scene = Scene()
            scene.state.nudged("239.253.9.8", 10)
            self.assertEqual(scene.state.view(12).nudge.value, "Waiting for an answer")
            scene.state.add(parse(query("10.20.0.5", group="239.1.1.1")), 10.1)
            self.assertFalse(scene.state.nudge_answered)
            scene.state.add(parse(query(source, group="239.253.9.8")), 10.2)
            card = scene.state.view(12).nudge
            self.assertEqual((card.value, card.level, scene.state.nudge_answered), (value, level, True))
        scene = Scene()
        scene.state.nudged("239.253.9.8", 10)
        card = scene.state.view(30).nudge
        self.assertEqual((card.value, card.level), ("No answer", ""))
        self.assertIn("does not rule out a querier", card.note)


class FilteringTests(unittest.TestCase):
    clock = (1, sync(BOX, A1))

    def test_another_device_heard_joining_suggests_no_filtering(self):
        card = Scene().play(0, 5, (600, member("10.20.0.60"))).filtering
        self.assertEqual(tuple(vars(card).values()), (
            "Joins heard from 1 device", "10.20.0.60. IGMP snooping normally hides these, so multicast is probably "
                                         "not filtered between there and here.", ""))

    def test_devices_are_counted_once_and_named_where_possible(self):
        joins = [(60, member(f"10.20.0.{n}", group, mac=f"001dc10000{n:02x}"))
                 for n in (100, 23, 9) for group in ("239.255.255.250", "224.0.1.129")]
        card = Scene().play(0, 130, *joins[:4], *NAMES).filtering
        self.assertEqual((card.value, card.note.split(". ")[0]),
                         ("Joins heard from 2 devices", "Amp-Rack-A and 10.20.0.100"))
        card = Scene().play(0, 130, *joins, *NAMES).filtering
        self.assertEqual((card.value, card.note.split(". ")[0]),
                         ("Joins heard from 3 devices", "10.20.0.9, Amp-Rack-A and 1 more"))
        tagged = Scene().play(0, 5, (600, member(AMP, vlan=20)), *NAMES).filtering
        self.assertTrue(tagged.note.startswith("10.20.0.23 on VLAN 20. "), tagged.note)

    def test_joins_that_could_pass_a_snooping_switch_are_not_counted(self):
        others = {
            "this computer": member("10.20.0.50", mac=MAC),
            "a switch's summary": member("0.0.0.0"),
            **{f"virtual machine {mac}": member("10.20.0.60", mac=mac) for mac in (
                "001c42000001", "000c29000001", "005056000001", "080027000001", "00155d000001", "525400000001", "0242ac110002")},
        }
        for name, data in others.items():
            with self.subTest(name):
                self.assertEqual(Scene().play(0, 5, (600, data)).filtering.value, "Listening")

    def test_silence_is_never_called_filtering(self):
        self.assertEqual(Scene().play(0, 129, QUERIER).filtering.value, "Listening")
        card = Scene().play(0, 130, QUERIER).filtering
        self.assertEqual((card.value, card.level), ("No IGMPv2 joins heard", ""))
        self.assertIn("does not prove that multicast is being filtered", card.note)

    def test_an_old_join_stops_counting_but_is_not_called_filtering(self):
        heard = (600, member("10.20.0.60"), 10, 10)
        self.assertEqual(Scene().play(0, 270, heard, self.clock).filtering.value, "Joins heard from 1 device")
        view = Scene().play(0, 271, heard, self.clock)
        self.assertEqual((view.filtering.value, view.filtering.level), ("No joins heard lately", ""))
        self.assertIn("The last was from 10.20.0.60, 4 min 21 s ago.", view.filtering.note)
        self.assertIn("does not prove that filtering has started", view.filtering.note)
        self.assertIn("If snooping is off on every switch", view.verdict.note)
        asked = Scene().play(0, 271, heard, QUERIER, self.clock).filtering
        self.assertEqual((asked.value, asked.level), ("No joins heard lately", ""))
        self.assertIn("A querier is still asking, so filtering may have started", asked.note)

    def test_a_missing_querier_is_put_in_context(self):
        view = Scene().play(0, 131, (125, member("10.20.0.60")), self.clock)
        self.assertEqual((view.verdict.value, view.verdict.level), ("No querier heard", "warn"))
        self.assertIn("This may be normal here", view.verdict.note)
        self.assertIn("Any switch with snooping on still needs a querier", view.verdict.note)

    def test_joins_alone_are_not_av_traffic(self):
        view = Scene().play(0, 131, (125, member("10.20.0.60")))
        self.assertEqual(view.verdict.value, "No querier, clock or Dante devices heard")


class DeviceTests(unittest.TestCase):
    def test_devices_without_a_clock_point_to_snooping(self):
        self.assertEqual(Scene().play(0, 29, QUERIER, *NAMES).verdict.value, "Listening")
        view = Scene().play(0, 31, QUERIER, *NAMES)
        self.assertEqual((view.verdict.value, view.verdict.level), ("No clock heard", "warn"))
        self.assertEqual(view.verdict.note, "3 Dante devices answered, but no clock traffic has reached this port. "
                                            "Check IGMP snooping and the querier on this VLAN.")
        self.assertIn("No querier has been heard yet.", Scene().play(0, 31, *NAMES).verdict.note)

    def test_a_clock_of_another_kind_or_vlan_does_not_count_for_dante(self):
        aes67, elsewhere = (1, announce("10.20.0.50", C2)), (1, sync("10.30.0.21", A1, vlan=20))
        view = Scene().play(0, 31, QUERIER, aes67, *NAMES)
        self.assertEqual((view.verdict.value, view.verdict.level), ("No PTPv1 clock heard", "warn"))
        self.assertIn("unless Dante Domain Manager has turned it off", view.verdict.note)
        view = Scene().play(0, 31, QUERIER, elsewhere, *NAMES)
        self.assertEqual((view.verdict.value, view.verdict.level), ("No clock heard", "warn"))
        self.assertIn("the only clock heard is on another VLAN", view.verdict.note)
        # A gateway can relay names from another network, where the clock would not reach this port. But this
        # computer may only have the wrong address, so that is neither a fault nor a healthy result.
        for clock in (aes67, elsewhere):
            view = Scene(IPv4Network("192.0.2.0/24")).play(0, 31, QUERIER, (125, query("10.30.0.1", vlan=20)), clock, *NAMES)
            self.assertEqual((view.verdict.value, view.verdict.level), ("Dante clock not confirmed", ""))
            self.assertIn("3 Dante devices answered, but no PTPv1 clock was heard with them. ", view.verdict.note)
        view = Scene(IPv4Network("192.0.2.0/24")).play(0, 31, QUERIER, (1, sync("192.0.2.21", A1)), *NAMES)
        self.assertEqual(view.verdict.value, "No fault found at this port")
        scene = Scene()
        scene.state.joined = False
        self.assertEqual(scene.play(0, 31, QUERIER, elsewhere, *NAMES).verdict.value, "The clock could not be checked")

    def test_a_clock_on_one_vlan_does_not_vouch_for_another(self):
        healthy = QUERIER, (1, sync(BOX, A1)), *NAMES
        lone = 600, dante("Lobby-Amp", "10.30.0.23", C2, vlan=20)
        for network in (None, IPv4Network("10.20.0.0/24")):
            view = Scene(network).play(0, 140, *healthy, (125, query("10.30.0.1", vlan=20)), lone)
            self.assertEqual((view.verdict.value, view.verdict.level), ("Dante clock not confirmed", ""))
            self.assertIn("1 Dante device answered on VLAN 20, but no PTPv1 clock was heard with it. ", view.verdict.note)
        # A VLAN with nearby Dante devices needs a querier too.
        self.assertEqual(Scene(None).play(0, 129, *healthy, lone).verdict.value, "Listening")
        view = Scene(None).play(0, 130, *healthy, lone)
        self.assertEqual((view.verdict.value, view.querier.value), ("No querier heard", "None on VLAN 20"))
        self.assertIn("Dante devices are on VLAN 20, but queries were only heard untagged. ", view.verdict.note)

    def test_the_querier_card_agrees_with_the_result(self):
        """A querier on another VLAN must not look like the one that the Dante devices need."""
        voice = 125, query("10.30.0.1", vlan=20)
        for clock in ((), ((1, sync("10.30.0.21", A1, vlan=20)),)):
            view = Scene().play(0, 130, voice, *clock, *NAMES)
            self.assertIn("No querier has been heard on the untagged VLAN.", view.verdict.note)
            self.assertEqual((view.querier.value, view.querier.level), ("None on this VLAN", "warn"))

    def test_a_querier_that_stops_is_named_even_without_a_clock(self):
        view = Scene().play(0, 300, (125, query("10.20.0.1"), 0, 0), *NAMES)
        self.assertEqual(view.verdict.note, "3 Dante devices answered, but no clock traffic has reached this port. The "
                                            "querier has stopped. Check IGMP snooping and the querier on this VLAN.")

    def test_relayed_names_and_failed_joins_are_not_called_faults(self):
        view = Scene(IPv4Network("192.0.2.0/24")).play(0, 60, QUERIER, *NAMES)
        self.assertEqual((view.verdict.value, view.verdict.level), ("No clock heard", ""))
        self.assertIn("another subnet", view.verdict.note)
        self.assertNotIn("querier", view.verdict.note)
        view = Scene(IPv4Network("192.0.2.0/24")).play(0, 130, *NAMES)
        self.assertTrue(view.verdict.note.endswith(" No querier has been heard."), view.verdict.note)
        scene = Scene()
        scene.state.joined = False
        self.assertEqual(scene.play(0, 60, QUERIER, *NAMES).verdict.value, "The clock could not be checked")

    def test_silent_device_is_not_heard_rather_than_unsynced(self):
        streams = QUERIER, (1, sync(BOX, A1)), (5, sync(DESK, A1, B1, control=1)), *NAMES
        self.assertEqual(Scene().play(0, 50, *streams).device_rows[0].values[3], "Waiting")
        view = Scene().play(0, 70, *streams)
        self.assertEqual((view.device_rows[0].values[3], view.device_rows[0].level), ("Not heard", "warn"))
        self.assertEqual(view.verdict.level, "good")
        self.assertIn("1 device was not heard on the clock. Check its sync status in Dante Controller",
                      view.verdict.note)

    def test_aes67_roles_and_wording(self):
        view = Scene().play(0, 140, QUERIER, (1, sync(BOX, A1)), (1, announce(BOX, A2)), *FOLLOWERS,
                            (5, announce(DESK, A2, B2, kind=1)), *NAMES)
        self.assertEqual(view.verdict.note, "One querier, one PTPv1 leader and one PTPv2 leader. Having both is "
                         "normal with AES67 on. Check a port on another switch to rule out a split network.")
        self.assertEqual((view.leader.value, view.leader.note), ("Stage-Box-1", "Leads PTPv1 and PTPv2"))
        self.assertEqual([row.values[3] for row in view.device_rows],
                         ["Follower, v1", "Follower, v1 and v2", "Leader, v1 and v2"])
        bridge = Scene().play(0, 60, QUERIER, (1, sync(BOX, A1)), (1, announce(DESK, B2)), *FOLLOWERS, *NAMES)
        self.assertEqual(bridge.device_rows[1].values[3], "Follower v1, leader v2")
        self.assertEqual((bridge.leader.value, bridge.leader.note), ("Stage-Box-1", "PTPv1. PTPv2: FOH-Console"))

    def test_leader_is_named_from_either_id_layout_or_its_address(self):
        for identity in (A2, A1 + "0000", ""):
            with self.subTest(identity=identity):
                view = Scene().play(0, 20, (1, sync(BOX, A1)), (600, dante("Stage-Box-1", BOX, identity)))
                self.assertEqual(view.leader.value, "Stage-Box-1")
        # The hardware ID wins when an address has moved to another device.
        view = Scene().play(0, 20, (1, sync(BOX, A1)), (600, dante("Other", BOX, B2)),
                            (600, dante("Stage-Box-1", AMP, A2)))
        self.assertEqual(view.leader.value, "Stage-Box-1")
        self.assertEqual(Scene().play(0, 20, (1, sync(BOX, A1))).leader.value, BOX)

    def test_unusable_ids_never_match_each_other(self):
        odd, rival = "0011223344556677", "8899aabbccddeeff"
        view = Scene().play(0, 60, (1, announce("10.20.0.50", odd)), (1, announce("10.20.0.51", rival)),
                            (1, announce(BOX, A2, domain=5)), (600, dante("Stage-Box-1", BOX, "")))
        self.assertEqual(view.verdict.level, "bad")
        self.assertEqual((view.device_rows[0].values[3], view.device_rows[0].level), ("Leader", "good"))

    def test_relayed_device_keeps_its_own_address(self):
        view = Scene().play(0, 5, (600, dante("Stage-Box-1", BOX, A2, source="10.20.0.1")))
        self.assertEqual(view.device_rows[0].values[1], BOX)

    def test_model_prefers_the_description_and_drops_product_numbers(self):
        cases = [(dict(model="DvsWin", info="Dante Virtual Soundcard for Windows"),
                  "Audinate Dante Virtual Soundcard for Windows"),
                 (dict(model="0000000000000001", maker="Example Audio"), "Example Audio"),
                 (dict(model="Example Audio Box", maker="Example Audio"), "Example Audio Box"),
                 (dict(model="", maker=""), "Unknown")]
        for fields, expected in cases:
            with self.subTest(expected=expected):
                view = Scene().play(0, 5, (1, dante("Unit", BOX, A2, **fields)))
                self.assertEqual(view.device_rows[0].values[2], expected)

    def test_goodbye_removes_the_device(self):
        scene = Scene()
        self.assertEqual(scene.play(0, 5, *NAMES).devices.value, "3 found")
        self.assertEqual(scene.play(6, 7, (600, dante("FOH-Console", DESK, B2, ttl=0))).devices.value, "2 found")

    def test_names_from_the_network_become_one_short_printable_line(self):
        self.assertEqual(tap_state.clean("Box\n\x1b[31m\u202e  one\t"), "Box [31m one")
        self.assertEqual(len(tap_state.clean("x" * 500)), 64)
        view = Scene().play(0, 5, (600, dante("Bad\nName\u202e", BOX, A2)))
        self.assertEqual(view.device_rows[0].values[0], "Bad Name")

    def test_floods_stay_within_fixed_limits(self):
        state = TapState(0)
        for number in range(6000):
            source = f"10.{number >> 16 & 255}.{number >> 8 & 255}.{number & 255}"
            identity = f"{number:012x}"
            state.add(parse(sync(source, identity)), number / 1000)
            state.add(parse(sync(source, A1, identity, control=1)), number / 1000)
            state.add(parse(query(source)), number / 1000)
            state.add(parse(member(source, mac=identity)), number / 1000)
            state.add(parse(sync(source, identity, domain=f"_D{number}".encode())), number / 1000)
            state.add(parse(dante(f"Unit {number}", source, identity)), number / 1000)
        view = state.view(6)
        self.assertEqual((len(state._domains), len(state._queriers), len(state._devices), len(state._joins)),
                         (32, 64, 1024, 1024))
        self.assertLessEqual(max(len(d.leaders) for d in state._domains.values()), 64)
        self.assertLessEqual(len(view.changes), 50)

    def test_damaged_names_never_raise(self):
        good, rng = dante("Stage Box 1", BOX, A2), random.Random(2)
        state = TapState(0)
        for step in range(4000):
            data = bytearray(good)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(42, len(data))] = rng.randrange(256)
            state.add(parse(bytes(data)), step / 100)
        state.view(41)


class ReportTests(unittest.TestCase):
    def test_report_reads_as_plain_text(self):
        view = Scene().play(0, 134, (1, sync(BOX, A1)), (1, sync(DESK, B1)), *NAMES)
        text = tap_state.report(view, "Adapter en7, 10.20.0.50", "22 December 2026, 12:41")
        for line in ("22 December 2026, 12:41. Adapter en7, 10.20.0.50. Listened for 2 min 14 s.",
                     "Result: Likely multicast fault", "  None heard. Listened for 2 min 14 s",
                     "  Multicast filtering: No IGMPv2 joins heard. This is normal with IGMP snooping on, "
                     "but it does not prove that multicast is being filtered.",
                     "  PTPv1: Stage-Box-1, 10.20.0.21, Stratum 4, 0 followers, Conflict, active for 2 min 14 s, 00:1d:c1:00:00:21",
                     "Dante devices: 3", "  Amp-Rack-A, 10.20.0.23, Audinate DIOUSB, Not heard",
                     "This shows what one switch port could hear, not the whole network."):
            self.assertIn(line, text.splitlines())

    def test_span(self):
        self.assertEqual([tap_state.span(n) for n in (-1, 59.9, 60, 134, 3600, 3900)],
                         ["0 s", "59 s", "1 min", "2 min 14 s", "1 h", "1 h 5 min"])


class PretendSocket:
    """A capture socket on a pretend clock. Waiting in select moves time on."""

    def __init__(self, frames=(), until=10, at_end=None):
        self.now, self.until, self.at_end = 0.0, until, at_end
        self.waiting = sorted(frames, key=lambda item: item[0])
        self.sent, self.closed, self.works = [], False, True

    def select(self, sockets, remain):
        if self.waiting and self.waiting[0][0] <= self.now:
            return [self]
        self.now = round(self.now + remain, 3)
        if self.now >= self.until:
            self.at_end()
        return []

    def recv_raw(self):
        return None, self.waiting.pop(0)[1], 0

    def send(self, data):
        if not self.works:
            raise OSError("Network is down")
        packet = Ether(data)
        if packet[IP].proto == 2:
            igmp = IGMP(bytes(packet[IP].payload)[:8])
            self.sent.append((self.now, "join" if igmp.type == 0x16 else "leave", igmp.gaddr))
        else:
            self.sent.append((self.now, "ask", packet[IP].dst))
        return len(data)

    def close(self):
        self.closed = True


class ListenerTests(unittest.TestCase):
    link = Link("en7", MAC, HOST, IPv4Network("192.0.2.0/24"))

    def setUp(self):
        self.sources = self.enterContext(patch.object(tap_listener, "sources", return_value=(HOST,)))
        self.enterContext(patch.object(tap_listener, "snapshot"))
        self.enterContext(patch.object(tap_listener.random, "uniform", return_value=2))

    def run_with(self, sock, before=lambda listener: None):
        listener = Listener("en7")
        sock.at_end = sock.at_end or listener.stop
        with patch.object(tap_listener, "monotonic", side_effect=lambda: sock.now), patch.object(
                Listener, "_open", return_value=(self.link, sock)):
            before(listener)
            listener._run()
            self.assertFalse(listener.running)
            self.assertTrue(sock.closed)
            return listener, listener.view()

    @staticmethod
    def times(sock, what, group=packets.PTP_GROUPS[0]):
        return [when for when, kind, target in sock.sent if (kind, target) == (what, group)]

    def test_joins_every_ptp_group_twice_then_each_minute_and_never_leaves(self):
        sock = PretendSocket(until=130)
        listener, view = self.run_with(sock)
        for group in packets.PTP_GROUPS:
            self.assertEqual(self.times(sock, "join", group), [0, 1, 61, 121])
        self.assertEqual([item for item in sock.sent if item[1] == "leave"], [])
        self.assertEqual((listener.message, listener.link.name), ("", "en7"))
        self.assertEqual(view.querier.value, "None heard")

    def test_answers_a_general_query_like_any_other_member(self):
        sock = PretendSocket([(10, query("192.0.2.1")), (20, query("0.0.0.0")),
                              (30, query("192.0.2.1", group="239.1.1.1"))], until=40)
        self.run_with(sock)
        self.assertEqual(self.times(sock, "join"), [0, 1, 12, 22])

    def test_dante_questions_are_spaced_further_apart_each_time(self):
        sock = PretendSocket(until=70)
        self.run_with(sock)
        self.assertEqual(self.times(sock, "ask", packets.MDNS), [0, 1, 3, 7, 15, 31, 63])

    def test_captured_frames_reach_the_view(self):
        sock = PretendSocket([(1, query("192.0.2.1")), *((n, sync("192.0.2.21", A1)) for n in range(1, 40)),
                              (2, dante("Stage-Box-1", "192.0.2.21", A2)), (3, b"\0" * 60)], until=40)
        _, view = self.run_with(sock)
        self.assertEqual((view.verdict.level, view.querier.value, view.leader.value),
                         ("good", "192.0.2.1", "Stage-Box-1"))

    def test_pints_own_joins_say_nothing_about_filtering(self):
        # The capture hears what this adapter sends as well as what it receives.
        own = [(n, packets.join(MAC, HOST, group)) for n, group in enumerate(packets.PTP_GROUPS, 1)]
        _, view = self.run_with(PretendSocket(own, until=10))
        self.assertEqual(view.filtering.value, "Listening")
        _, view = self.run_with(PretendSocket([*own, (5, member("192.0.2.60"))], until=10))
        self.assertEqual(view.filtering.value, "Joins heard from 1 device")

    def test_view_is_frozen_once_stopped(self):
        sock = PretendSocket([(n, sync("192.0.2.21", A1)) for n in range(1, 30)], until=30)
        listener, view = self.run_with(sock)
        sock.now = 5000
        self.assertEqual(listener.view(), view)
        self.assertEqual(view.elapsed, 30)

    def test_nudge_joins_and_leaves_only_a_spare_group(self):
        for answered in (False, True):
            with self.subTest(answered=answered):
                sock = PretendSocket(until=12)
                plan = Listener._plan_nudge

                def watch(listener, link, state, now):
                    steps = plan(listener, link, state, now)
                    if answered:
                        sock.waiting.append((1.6, query("192.0.2.1", group=state._nudge[0])))
                    return steps

                with patch.object(Listener, "_plan_nudge", watch):
                    _, view = self.run_with(sock, before=Listener.nudge)
                spare = [item for item in sock.sent if item[2].startswith("239.253.")]
                self.assertEqual(len({group for _, _, group in spare}), 1)
                steps = [(0, "join"), (0.6, "join"), (1.6, "leave"), (1.6, "join")]
                self.assertEqual([item[:2] for item in spare], steps if answered else [*steps, (4.6, "leave")])
                self.assertEqual(view.nudge.value, "192.0.2.1 answered" if answered else "No answer")
                self.assertFalse([item for item in sock.sent if item[1] == "leave" and item not in spare])

    def test_lost_link_ends_listening_and_keeps_the_results(self):
        sock = PretendSocket([(1, query("192.0.2.1"))], until=60)
        self.sources.side_effect = lambda _: (HOST,) if sock.now < 10 or 20 < sock.now < 21.9 else ()
        listener, view = self.run_with(sock)
        self.assertIn("lost its link", listener.message)
        self.assertLess(sock.now, 15)
        self.assertEqual(view.querier.value, "192.0.2.1")

    def test_one_missed_link_check_is_forgiven(self):
        sock = PretendSocket(until=30)
        self.sources.side_effect = lambda _: () if 9.9 < sock.now < 11 else (HOST,)
        self.assertEqual(self.run_with(sock)[0].message, "")

    def test_failed_join_is_reported_and_retried(self):
        sock = PretendSocket([(1, dante("Stage-Box-1", "192.0.2.21", A2))], until=40)
        sock.works = False
        self.assertEqual(self.run_with(sock)[1].verdict.value, "The clock could not be checked")
        sock = PretendSocket(until=20)
        sock.works = False
        moved = sock.select

        def recover(sockets, remain):
            sock.works = sock.now >= 7
            return moved(sockets, remain)

        sock.select = recover
        listener, _ = self.run_with(sock)
        self.assertEqual(self.times(sock, "join"), [10, 11])
        self.assertTrue(listener._state.joined)

    def test_capture_errors_become_setup_guidance(self):
        listener = Listener("en7")
        with patch.object(Listener, "_open", side_effect=PermissionError("denied")), patch(
                "network.capture.sys.platform", "darwin"):
            listener._run()
        self.assertIn("Packet capture access is required", listener.message)
        self.assertIsNone(listener.view())
        self.assertFalse(listener.running)

    def test_stopping_while_the_adapter_opens_sends_nothing(self):
        sock = PretendSocket()
        listener = Listener("en7")
        listener.stop()
        with patch.object(Listener, "_open", return_value=(self.link, sock)):
            listener._run()
        self.assertEqual((sock.sent, sock.closed, listener.view()), ([], True, None))


class AdapterTests(unittest.TestCase):
    def test_link_uses_the_adapters_own_address_and_netmask(self):
        rows = {"en7": [SimpleNamespace(family=tap_listener.socket.AF_INET, address="192.0.2.9",
                                        netmask="255.255.255.0")]}
        with patch.object(tap_listener, "snapshot", return_value=Snapshot(
                "en7", ("169.254.9.9", "192.0.2.9", "fe80::1%4"), True, mac=MAC)), patch.object(
                tap_listener.psutil, "net_if_addrs", return_value=rows):
            self.assertEqual(find_link("en7"), Link("en7", MAC, "192.0.2.9", IPv4Network("192.0.2.0/24")))

    def test_adapter_without_a_link_address_or_mac_is_refused(self):
        for snap in (Snapshot(), Snapshot("en7", ("192.0.2.9",), False, mac=MAC),
                     Snapshot("en7", (), True, mac=MAC), Snapshot("utun3", ("192.0.2.9",), True)):
            with self.subTest(snap=snap.name), patch.object(tap_listener, "snapshot", return_value=snap), \
                    self.assertRaises(AdapterError):
                find_link("en7")

    def open(self, selected, layer):
        sock = Mock(guessed_cls=type(layer, (), {}))
        chosen = Mock(network_name="en7")
        chosen.l2socket.return_value = Mock(return_value=sock)
        with patch.object(tap_listener.adapters, "find", return_value=chosen) as find, patch.object(
                tap_listener, "find_link", return_value=ListenerTests.link) as link:
            try:
                opened = Listener(selected)._open()[1]
            except AdapterError as exc:
                opened = exc
        return opened, sock, find.call_args.args, chosen.l2socket(), link.call_args.args

    def test_opens_only_the_selected_adapter_with_the_narrow_filter(self):
        opened, sock, resolved, factory, linked = self.open("en7", "Ether")
        self.assertIs(opened, sock)
        self.assertEqual((resolved, linked), (("en7",), ("en7",)))
        self.assertEqual(factory.call_args.kwargs["filter"], packets.FILTER)
        self.assertEqual(self.open(None, "Ether")[2], (None,))

    def test_scapy_still_offers_what_the_listener_uses(self):
        """Read the signatures only. This opens no adapter."""
        from scapy.all import conf
        inspect.signature(conf.L2socket.__init__).bind(None, iface="en7", filter=packets.FILTER)
        inspect.signature(conf.L2socket.select).bind([], 0.2)
        inspect.signature(conf.L2socket.send).bind(None, b"")
        inspect.signature(conf.L2socket.recv_raw).bind(None)

    def test_adapter_without_ethernet_frames_is_refused_and_closed(self):
        error, sock, *_ = self.open("utun3", "Loopback")
        self.assertIn("does not carry Ethernet frames", str(error))
        sock.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
