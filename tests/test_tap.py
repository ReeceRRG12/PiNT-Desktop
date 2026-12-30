"""PiNT Tap offline checks. Made-up frames only, with no capture or traffic."""

from dataclasses import replace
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

from network import flow_path, tap_checks, tap_listener, tap_packets as packets, tap_state
from network.capture import AdapterError
from network.tap_incidents import Journal
from network.flow_path import Snapshot
from network.tap_packets import Follow, Join, Lead, Notice, Query, Reply, Sync, parse
from network.tap_checks import PortScan, StreamCheck
from network.tap_listener import Link, Listener, find_link
from network.tap_sdp import SourceFilter, describe
from network.tap_state import TapState
from network.tap_streams import Flow, Flows, Meter, judge, refuse, report, speed, survey, table

MAC = "00005e005309"  # Reserved for documentation.
HOST = "192.0.2.9"


def frame(source, group, protocol, body, *, vlan=None, options=b"", fragment=0, pad=60, mac="001dc1000001",
          tos=0):
    """Built separately from tap_packets, so one mistake cannot hide in both."""
    words = 5 + len(options) // 4
    last = list(map(int, group.split(".")))
    header = struct.pack("!BBHHHBBH4s4s", 0x40 | words, tos, words * 4 + len(body), 0, fragment, 1,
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
         group="224.0.1.129", number=0, tos=0xE0, **kw):
    data = bytearray(124)
    data[0:4] = b"\0\1\0\1"
    data[4:4 + len(domain)] = domain
    data[20] = data[21] = 1
    data[22:28] = bytes.fromhex(sender or clock)
    data[30:32] = struct.pack("!H", number & 0xFFFF)
    data[32] = control
    data[54:60] = bytes.fromhex(clock)
    data[67], data[77], data[83] = 4, preferred, interval & 255
    return udp(source, group, 319, bytes(data), tos=tos, **kw)


def announce(source, clock, sender=None, domain=0, minor=0, interval=1, kind=11, flags=0, number=0, **kw):
    data = bytearray(64)
    data[0], data[1], data[4], data[6] = kind, minor << 4 | 2, domain, flags
    data[20:28] = bytes.fromhex(sender or clock)
    data[29], data[30:32], data[33] = 1, struct.pack("!H", number & 0xFFFF), interval & 255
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


def rtp(number, source="10.20.0.21", group="239.69.1.20", port=5004, session=b"PiNT", size=288, tos=0xB8, **kw):
    data = b"\x80\x61" + struct.pack("!HI", number & 0xFFFF, number * 48 & 0xFFFFFFFF) + session + bytes(size)
    return udp(source, group, port, data, tos=tos, **kw)


def mpeg(number, source="10.20.0.40", group="239.1.1.7", port=1234):
    """Seven MPEG-TS packets, each with a counter from 0 to 15."""
    data = b"".join(b"\x47\x01\0" + bytes([0x10 | number * 7 + part & 15]) + bytes(184) for part in range(7))
    return udp(source, group, port, data)


STAGE = b"""v=0
o=- 1311738121 1311738121 IN IP4 10.20.0.21
s=Stage left
c=IN IP4 239.69.1.20/32
t=0 0
a=clock-domain:PTPv2 0
m=audio 5004 RTP/AVP 97
a=rtpmap:97 L24/48000/8
a=ptime:1
a=ts-refclk:ptp=IEEE1588-2008:00-1D-C1-FF-FE-00-00-21:0
"""


def sap(text=STAGE, source="10.20.0.21", group="239.255.255.255", first=0x20, kind=b"application/sdp\0", extra=b"", **kw):
    header = bytes([first, len(extra) // 4, 0x12, 0x34]) + bytes(map(int, source.split("."))) + extra
    return udp(source, group, 9875, header + kind + text, **kw)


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
                         Lead(None, "10.20.0.21", 1, "_DFLT", A1, A1, "Stratum 4", 0.25, 0, 56))
        self.assertEqual(parse(sync("10.20.0.21", A1, number=65535, tos=0))[8:], (65535, 0))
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
        self.assertEqual(parse(announce("10.20.0.21", A2, kind=0, number=300, tos=0xB8)),
                         Sync(None, "10.20.0.21", 2, "0", A2, 300, 46))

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

    def test_announcements_are_read_whatever_their_header_holds(self):
        for name, data, ended in (("usual", sap(), False), ("ended", sap(first=0x24), True), ("no type", sap(kind=b""), False),
                                  ("signed", sap(extra=b"\0" * 8), False), ("type in capitals", sap(kind=b"Application/SDP\0"), False)):
            with self.subTest(name):
                self.assertEqual(parse(data), Notice(None, "10.20.0.21", ended, STAGE))
        address = bytes(16)  # An IPv6 sender takes four times the space.
        self.assertEqual(parse(udp(BOX, "239.255.255.255", 9875, b"\x30\0\x12\x34" + address + STAGE)).text, STAGE)
        for name, data in (("old version", sap(first=0)), ("compressed", sap(first=0x21)), ("encrypted", sap(first=0x22)),
                           ("another type", sap(kind=b"text/plain\0")), ("cut short", sap(STAGE[:0], kind=b"")),
                           ("a length beyond the end", sap(b"", extra=b"")[:42] + b"\x20\xff" + bytes(16))):
            with self.subTest(name):
                self.assertIsNone(parse(data))

    def test_fragments_and_unrelated_traffic_are_ignored(self):
        self.assertIsNone(parse(query("10.20.0.1", fragment=0x2000)))
        self.assertIsNone(parse(query("10.20.0.1", fragment=5)))
        self.assertIsNone(parse(member("10.20.0.9", fragment=0x2000)))
        self.assertIsNone(parse(udp("10.20.0.9", "239.255.1.1", 4321, b"\0" * 64)))
        # RFC 3376 says to ignore a query of 9 to 11 bytes.
        self.assertIsNone(parse(frame("10.20.0.1", "224.0.0.1", 2, b"\x11\x64" + b"\0" * 8)))

    def test_damaged_frames_never_raise(self):
        samples = [query("10.20.0.1"), query("10.20.0.1", 3), member("10.20.0.9"), sync("10.20.0.21", A1, vlan=20),
                   announce("10.20.0.21", A2), announce("10.20.0.22", A2, kind=1), sap(), rtp(7, vlan=20), mpeg(7)]
        rng, state = random.Random(1), TapState(0)
        meters = [Meter(), Meter(5004)]
        for step in range(20000):
            data = bytearray(rng.choice(samples))
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            data = bytes(data[:rng.randint(0, len(data))])
            event = parse(data)
            if isinstance(event, (Notice, Sync)):
                state.add(event, step / 100)
            for meter in meters:
                meter.add(data, len(data), step / 100)
        state.view(201)
        for sample in samples:
            for size in range(len(sample)):
                parse(sample[:size])
                packets.stream(sample[:size])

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
        self.assertEqual(tuple(vars(view.leader).values()), ("2 leaders", "PTPv1, together for 2 min 14 s", "bad"))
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


class DeliveryTests(unittest.TestCase):
    """How steadily the clock's own messages arrive."""

    def beats(self, start, stop, every=0.25, skip=lambda n: False, late=lambda n: 0, count=lambda n: n, build=None, **kw):
        build = build or (lambda number: sync(BOX, A1, number=number, **kw))
        return [(start + n * every + late(n), build(count(n)))
                for n in range(int((stop - start) / every)) if not skip(n)]

    def hear(self, until, *moments, scene=None, dropped=()):
        scene = scene or Scene()
        for now, data in sorted((item for part in moments for item in part), key=lambda item: item[0]):
            for moment in dropped:
                if moment - 0.25 < now <= moment:
                    scene.state.deaf(now)
            scene.state.add(parse(data), now, 50000 + now)
        return scene.state.view(until)

    def card(self, view):
        return view.delivery.value, view.delivery.level

    def test_a_steady_clock(self):
        view = self.hear(100, self.beats(0, 100))
        self.assertEqual(vars(view.delivery), {"value": "Steady", "note": "None of 400 messages missed, 4 a second",
                                               "level": "good"})
        self.assertEqual((set(view.beats), len(view.beats)), ({"good"}, 50))
        row, = view.clock_rows
        self.assertEqual((row.values[-2:], row.level), (("0 of 400", "CS7 (56)"), "good"))

    def test_nothing_is_claimed_before_there_is_enough_to_judge(self):
        self.assertEqual(self.card(self.hear(5, [])), ("Nothing to measure", "dim"))
        self.assertEqual(self.card(self.hear(4, self.beats(0, 4))), ("Measuring", "dim"))

    def test_missing_messages_are_counted_from_their_numbers(self):
        for skip, value, level in ((lambda n: n == 100, "Steady", "good"), (lambda n: n in (300, 700), "2 missed", "warn"),
                                   (lambda n: n % 40 == 7, "29 missed", "bad")):
            view = self.hear(290, self.beats(0, 290, skip=skip))
            with self.subTest(value):
                self.assertEqual(self.card(view), (value, level))
                self.assertEqual(view.clock_rows[0].level, "good" if level == "good" else "warn")
        self.assertEqual(view.delivery.note, "29 of 1,160 PTPv1 messages missing from the capture")
        self.assertEqual(self.hear(290, self.beats(0, 290, skip=lambda n: n == 100)).delivery.note,
                         "1 of 1,160 messages missed, 4 a second")

    def test_what_only_looks_like_loss_is_not_counted(self):
        beats = self.beats
        cases = {
            "the number starts again from 0": beats(0, 100, count=lambda n: n + 65400),
            "the clock restarts": beats(0, 100, count=lambda n: n if n < 200 else n + 9000),
            "the clock restarts from 0": beats(0, 100, count=lambda n: n + 500 if n < 200 else n - 200),
            "it counts in twos": beats(0, 100, count=lambda n: n * 2),
            "every message arrives twice": beats(0, 100) + [(when + 0.001, data) for when, data in beats(0, 100)],
            "two swap places": beats(0, 100, late=lambda n: 0.26 if n == 200 else 0),
        }
        for name, moments in cases.items():
            with self.subTest(name):
                view = self.hear(100, moments)
                self.assertIn("None of ", view.delivery.note)
                self.assertNotIn("bad", view.beats)
                self.assertEqual(view.clock_rows[0].level, "good")

    def test_packets_this_computer_dropped_are_not_blamed_on_the_network(self):
        gap = lambda n: 200 <= n < 210
        self.assertEqual(self.card(self.hear(100, self.beats(0, 100, skip=gap))), ("10 missed", "bad"))
        view = self.hear(100, self.beats(0, 100, skip=gap), dropped=(52.5,))
        self.assertEqual(self.card(view), ("Steady", "good"))

    def test_only_the_seconds_around_a_local_drop_are_in_doubt(self):
        scene = Scene()
        scene.state.track = Journal().begin("listen", None, 0, 0)

        def clock(start, stop, skip=lambda n: False, drops=()):
            """The worker's order. It polls the drop counter before the packets that follow."""
            for now, data in self.beats(start, stop, skip=lambda n: skip(n), count=lambda n: n + start * 4):
                if now in drops and scene.state.track.poll(now, scene.state.track.known_drops + 1):
                    scene.state.deaf(now)
                if now % 125 == 0:
                    scene.state.add(parse(query("10.20.0.1")), now)
                scene.state.add(parse(data), now, 50000 + now)
            return scene.state.view(stop)

        view = clock(0, 50, skip=lambda n: 40 <= n < 50, drops=(12.5,))  # Its own ten missing messages.
        self.assertEqual(self.card(view), ("Steady", "good"))
        self.assertEqual(view.delivery.note, "None of 190 messages missed, 4 a second. 1 local drop not counted as loss.")
        view = clock(50, 140, drops=(139,))
        self.assertEqual(self.card(view), ("Local capture drops", "warn"))
        self.assertEqual(view.verdict.value, "Local capture drops")
        view = clock(140, 145)
        self.assertEqual(self.card(view), ("Steady", "good"))
        self.assertIn("2 local drops not counted", view.delivery.note)
        self.assertEqual(view.verdict.value, "No fault found at this port")
        view = clock(145, 300, skip=lambda n: n % 5 == 0)
        self.assertEqual((view.delivery.level, view.verdict.value), ("bad", "Clock messages are being lost"))
        # A drop now takes nothing away from the loss that was already counted.
        view = clock(300, 310, drops=(309,))
        self.assertEqual((view.delivery.value, view.verdict.value),
                         ("Local capture drops", "Clock messages are being lost"))

    def test_constant_local_drops_never_count_as_clock_loss(self):
        scene = Scene()
        scene.state.track = Journal().begin("listen", None, 0, 0)
        scene.state.add(parse(query("10.20.0.1")), 0)
        for total, start in enumerate(range(0, 120, 4), 1):
            scene.state.track.poll(start, total)
            scene.state.deaf(start)
            view = self.hear(start + 4, self.beats(start, start + 4, skip=lambda n: n in (5, 6, 7),
                                                   count=lambda n: n + start * 4), scene=scene)
        self.assertEqual((view.delivery.value, view.verdict.value), ("Local capture drops",) * 2)
        self.assertEqual(view.clock_rows[0].values[7], "0 of 390")

    def test_local_drops_do_not_hide_what_the_queriers_are_doing(self):
        clock = (1, sync(BOX, A1))
        for until, queries, verdict in (
                (260, (QUERIER, (125, query("10.20.0.2"), 5)), "More than one querier"),
                (400, ((125, query("10.20.0.1"), 0, 125),), "The querier has stopped"),
                (140, (), "No querier heard")):
            for dropped in (1, until - 1):
                with self.subTest(verdict=verdict, dropped=dropped):
                    scene = Scene()
                    scene.state.track = Journal().begin("listen", None, 0, 0)
                    scene.play(0, dropped, clock, *queries)
                    self.assertEqual(scene.state.track.poll(dropped, 1), 1)
                    scene.state.deaf(dropped)
                    later = [(every, data, *(window or (0,))) for every, data, *window in queries]
                    moments = [(every, data, first + every * -(-(dropped + 1 - first) // every), *last)
                               for every, data, first, *last in later]
                    view = scene.play(dropped + 1, until, clock, *moments)
                    self.assertEqual(view.verdict.value, verdict)

    def test_a_late_message_is_uneven_not_lost(self):
        held = lambda n: max(0, 51.65 - n / 4) + n / 10000 if 200 <= n < 207 else 0  # Six then arrive together.
        view = self.hear(100, self.beats(0, 100, late=held))
        self.assertEqual(self.card(view), ("Uneven", "warn"))
        self.assertIn("None of 400 messages missed, but one came 1.9 s after the last. Usually 4 a second", view.delivery.note)

    def test_an_unmarked_dante_clock_is_informational(self):
        view = self.hear(100, self.beats(0, 100, tos=0))
        self.assertEqual(self.card(view), ("Steady, no priority", "good"))
        self.assertIn("Software clocks", view.delivery.note)
        self.assertEqual(view.clock_rows[0].values[-1], "None")
        # The rule is Dante's, so it says nothing about PTPv2.
        aes67 = self.beats(0, 100, build=lambda n: announce(BOX, A2, kind=0, number=n)), [
            (n, announce(BOX, A2)) for n in range(100)]
        self.assertEqual(self.card(self.hear(100, *aes67)), ("Steady", "good"))

    def test_a_fault_that_has_been_fixed_drops_out(self):
        scene = Scene()
        self.assertEqual(self.card(self.hear(60, self.beats(0, 60, skip=lambda n: n % 10 == 9), scene=scene)), ("23 missed", "bad"))
        later = self.beats(60, 361, count=lambda n: n + 240)
        self.assertEqual(self.card(self.hear(361, later, scene=scene)), ("Steady", "good"))

    def test_the_worst_clock_is_the_one_shown(self):
        view = self.hear(100, self.beats(0, 100), self.beats(0, 100, skip=lambda n: n % 20 == 13, build=lambda n: sync(
            DESK, B1, domain=b"_ALT1", group="224.0.1.130", number=n)))
        self.assertEqual(self.card(view), ("20 missed", "bad"))
        self.assertIn("PTPv1 _ALT1 messages", view.delivery.note)

    def test_the_history_shows_when_the_clock_was_silent(self):
        scene = Scene()
        self.hear(40, self.beats(10, 40, skip=lambda n: n == 60), scene=scene)
        history = lambda now: "".join(level[0] for level in scene.state.view(now).beats)
        self.assertEqual(history(60), "ddddd" + "ggggggg" + "w" + "ggggggg" + "b" * 10)
        # It keeps the last ten minutes.
        self.assertEqual(history(620), "gg" + "w" + "ggggggg" + "b" * 290)
        # A slow clock can miss a step without a fault.
        self.assertEqual(set(self.hear(60, self.beats(0, 60, every=4)).beats), {"good", "dim"})


class AnnouncementTests(unittest.TestCase):
    """Streams that devices announce through SAP."""

    def test_an_aes67_stream(self):
        identity, (stream,) = describe(STAGE)
        self.assertEqual(identity, ("-", "1311738121", "10.20.0.21"))
        self.assertEqual(tuple(stream), ("Stage left", "239.69.1.20", 5004, "10.20.0.21",
                                         "L24, 48 kHz, 8 ch, 1 ms", "001dc1fffe000021", None))

    def test_a_video_session_with_several_streams(self):
        _, streams = describe(b"""v=0\r\no=cam 5 6 IN IP4 10.20.0.70\r\ns=Camera 1\r\nt=0 0\r\n\
a=ts-refclk:ptp=IEEE1588-2008:00-1d-c1-ff-fe-00-00-22:127\r\n\
m=video 20000 RTP/AVP 96\r\nc=IN IP4 239.10.1.1/64\r\na=source-filter: incl IN IP4 239.10.1.1 10.20.0.71\r\n\
a=rtpmap:96 raw/90000\r\na=fmtp:96 sampling=YCbCr-4:2:2; width=1920; height=1080; exactframerate=30000/1001; depth=10; interlace\r\n\
a=mid:primary\r\nm=audio 20002/1 RTP/AVP 10 96\r\nc=IN IP4 239.10.1.2/64\r\n""")
        self.assertEqual([tuple(stream) for stream in streams], [
            ("Camera 1, primary", "239.10.1.1", 20000, "10.20.0.71", "Raw video, 1920×1080i, 29.97 fps", "001dc1fffe000022",
             SourceFilter(True, frozenset({"10.20.0.71"}))),
            ("Camera 1, audio", "239.10.1.2", 20002, "10.20.0.70", "L16, 44.1 kHz, 2 ch", "001dc1fffe000022", None)])

    def test_what_is_missing_or_odd_is_left_out(self):
        swap = lambda old, new: describe(STAGE.replace(old, new))[1]
        self.assertEqual(swap(b"s=Stage left", b"s= ")[0].name, "Unnamed stream")
        self.assertEqual(swap(b"L24/48000/8", b"L24/48000")[0].format, "L24, 48 kHz, 1 ch, 1 ms")
        self.assertEqual(swap(b"a=ptime:1", b"a=ptime:a while")[0].format, "L24, 48 kHz, 8 ch")
        self.assertEqual(swap(b"a=rtpmap:97 L24/48000/8", b"")[0].format, "Audio")
        self.assertEqual(swap(b"00-1D-C1-FF-FE-00-00-21", b"traceable")[0].clock, "")
        self.assertEqual(swap(b"Stage left", b"Stage\x1b[31m\xe2\x80\xae \xff" + b"x" * 500)[0].name, "Stage [31m \ufffd" + "x" * 52)
        for old, new in ((b"239.69.1.20/32", b"192.0.2.1"), (b"IP4 239.69.1.20/32", b"IP6 ff3e::1"), (b"audio 5004", b"audio 0"),
                         (b"audio 5004", b"audio 65536"), (b"audio 5004", b"audio 5_004"), (b"m=audio 5004 RTP/AVP 97", b"m=audio"),
                         (b"c=IN IP4 239.69.1.20/32", b""), (b"o=-", b"p=-")):
            with self.subTest(new):
                self.assertEqual(swap(old, new), ())
        self.assertEqual(len(describe(STAGE + STAGE[STAGE.index(b"m="):] * 500)[1]), 16)

    def test_damaged_descriptions_never_raise(self):
        rng = random.Random(3)
        for _ in range(4000):
            data = bytearray(STAGE)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            describe(bytes(data[:rng.randint(0, len(data))]))

    def test_each_stream_is_compared_with_the_leader_heard_here(self):
        heard = lambda *others: Scene().play(0, 60, (30, sap()), *others).streams
        self.assertEqual([(item.clock, item.level) for item in heard()], [("Leader not heard", "")])
        for others, clock, level in ((((1, announce(BOX, A2)),), "Matches the leader", ""),
                                     (((1, announce(DESK, B2)),), "Different leader", "warn"),
                                     (((1, announce(DESK, B2)), (1, announce(BOX, A2, domain=5))), "Matches the leader", ""),
                                     (((1, sync(BOX, A1)), (1, announce(DESK, B2, vlan=20))), "Leader not heard", "")):
            with self.subTest(clock):
                self.assertEqual([(item.clock, item.level) for item in heard(*others)], [(clock, level)])
        plain = STAGE[:STAGE.index(b"a=ts-refclk")]
        self.assertEqual(Scene().play(0, 60, (30, sap(plain)), (1, announce(BOX, A2))).streams[0].clock, "Not stated")

    def test_senders_are_named_and_streams_can_change_or_end(self):
        scene = Scene()
        item, = scene.play(0, 60, (30, sap()), *NAMES).streams
        self.assertEqual((item.stream.sender, item.ago), ("Stage-Box-1", 0))
        item, = scene.play(61, 61, (1, sap(STAGE.replace(b"1311738121 IN", b"1311738122 IN").replace(b"left", b"right")))).streams
        self.assertEqual(item.stream.name, "Stage right")
        other = STAGE.replace(b"1311738121 13", b"7 13").replace(b"Stage left", b"Announcer")
        self.assertEqual([item.stream.name for item in scene.play(62, 62, (1, sap(other))).streams], ["Announcer", "Stage right"])
        self.assertEqual([item.stream.name for item in scene.play(63, 90, (99, sap(b"o=- 1311738121 9 IN IP4 10.20.0.21\n", first=0x24))).streams],
                         ["Announcer"])

    def test_a_flood_of_announcements_stays_within_a_fixed_limit(self):
        state = TapState(0)
        for number in range(3000):
            state.add(parse(sap(STAGE.replace(b"1311738121", str(number).encode()))), number / 100)
        self.assertEqual(len(state.view(31).streams), 512)


class StreamTests(unittest.TestCase):
    """Counting and judging the packets of a stream."""

    def judge(self, frames, port=None, seconds=10, **kw):
        meter = Meter(port)
        frames = sorted(((item[0], order, item[1]) for order, item in enumerate(frames)), key=lambda item: item[:2])
        for when, _, data in frames:
            meter.add(data, len(data), 1000 + when)
        found = judge(meter, "239.69.1.20", seconds, **kw)
        return found.card.value, found.card.level, found.card.note, {name: (value, more) for name, value, more in found.facts}

    steady = [(n / 500, rtp(65000 + n)) for n in range(5000)]

    def test_a_stream_that_arrives_in_full(self):
        value, level, note, facts = self.judge(self.steady, delay=0.041)
        self.assertEqual((value, level, note), ("Arriving cleanly", "good", "No sequence gaps detected in 10 s."))
        self.assertEqual(facts, {"Rate": ("1.37 Mbps", "500 packets/s"), "Lost": ("None", "of 5,000 packets"),
                                 "Longest gap": ("2.0 ms", "between packets"), "Priority mark": ("EF (46)", "DSCP"),
                                 "First packet": ("41 ms", "after asking"), "Sent by": ("10.20.0.21", "to port 5004")})
        value, _, note, facts = self.judge(self.steady, already=True)
        self.assertEqual((value, facts["First packet"][0]), ("Arriving cleanly", "Already here"))
        self.assertIn("Either a program on this computer uses it, or the switch sends it to every port.", note)

    def test_lost_packets_are_counted_from_their_numbers(self):
        value, level, note, facts = self.judge([item for n, item in enumerate(self.steady) if n % 500 != 9])
        self.assertEqual((value, level, facts["Lost"]), ("Losing packets", "bad", ("10", "of 5,000 packets")))
        self.assertTrue(note.startswith("10 of 5,000 packets (0.2%) missing from the capture. Check the ports along the path"), note)
        self.assertNotIn("cable", note)
        self.assertIn("reported 12 receive errors, so try another cable first",
                      self.judge(self.steady[:9] + self.steady[10:], errors=12)[2])

    def test_loss_is_not_judged_when_this_computer_fell_behind(self):
        lossy = self.steady[:9] + self.steady[20:]
        value, level, note, facts = self.judge(lossy, missed=11)
        self.assertEqual((value, level, facts["Lost"][0]), ("PiNT could not keep up", "warn", "Unknown"))
        self.assertIn("does not say whether it dropped any itself", self.judge(lossy, missed=None)[2])
        self.assertEqual(self.judge(self.steady, missed=None)[0], "Arriving cleanly")

    def test_what_only_looks_like_loss_is_not_called_loss(self):
        steady = self.steady
        swapped = [*steady[:50], (steady[50][0], steady[52][1]), steady[51], (steady[52][0], steady[50][1]), *steady[53:]]
        jumped = steady[:2000] + [(when, rtp(n + 9000)) for n, (when, _) in enumerate(steady[2001:])]
        cases = (("out of order", swapped, "Arriving cleanly", "None"), ("a restart", jumped, "The source started again", "Unknown"),
                 ("two copies", steady + steady, "Packets arrive more than once", "None"),
                 ("a second session from one sender", steady + [(n / 100, rtp(n * 7, session=b"else")) for n in range(300)],
                  "Arriving cleanly", "None"))
        for name, frames, value, lost in cases:
            with self.subTest(name):
                found = self.judge(frames)
                self.assertEqual((found[0], found[3]["Lost"][0]), (value, lost))

    def test_gaps_in_time_are_judged_apart_from_loss(self):
        pause = lambda seconds: self.steady[:2000] + [(when + seconds, data) for when, data in self.steady[2000:]]
        self.assertEqual(self.judge(pause(0.3))[:2], ("Arriving in bursts", "warn"))
        self.assertEqual(self.judge(pause(1.5))[:2], ("The stream was interrupted", "bad"))
        value, _, note, facts = self.judge(self.steady[:2000], quiet=6.0)  # It stopped and stayed stopped.
        self.assertEqual((value, facts["Longest gap"][0]), ("The stream was interrupted", "6.0 s"))

    def test_two_senders_to_one_address_and_port(self):
        rival = [(n / 100, rtp(n, source="10.20.0.99", session=b"else")) for n in range(1000)]
        value, level, note, facts = self.judge(self.steady + rival)
        self.assertEqual((value, level), ("2 devices send to this address", "bad"))
        self.assertIn("10.20.0.21 and 10.20.0.99 send to 239.69.1.20:5004", note)
        # Reports on the port above are part of the stream, and another port can carry another stream.
        reports = [(n, rtp(n, source="10.20.0.99", port=5005)) for n in range(10)]
        self.assertEqual(self.judge(self.steady + reports)[0], "Arriving cleanly")
        self.assertEqual(self.judge(self.steady + rival + reports, port=5005)[3]["Sent by"], ("10.20.0.99", "to port 5005"))

    def test_streams_without_packet_numbers_are_not_called_clean(self):
        noise = random.Random(1)
        for name, first in (("looks like RTP at first", 0x90), ("nothing like RTP", 0x20)):
            frames = [(n / 100, udp(BOX, "239.255.1.1", 4321, bytes([first]) + noise.randbytes(300))) for n in range(1000)]
            with self.subTest(name):
                value, level, note, facts = self.judge(frames)
                self.assertEqual((value, level, facts["Lost"]), ("Arriving", "", ("Unknown", "")))
                self.assertIn("loss cannot be counted", note)

    def test_mpeg_ts_is_counted_from_its_own_numbers(self):
        frames = [(n / 100, mpeg(n)) for n in range(1000)]
        self.assertEqual(self.judge(frames)[:2], ("Arriving cleanly", "good"))
        value, _, note, facts = self.judge([item for n, item in enumerate(frames) if n % 200 != 9])
        self.assertEqual((value, facts["Lost"]), ("Losing packets", ("5", "numbering breaks")))

    def test_fragments_count_towards_the_rate_of_their_stream(self):
        whole, tail = rtp(1, size=1300, fragment=0x2000), frame(BOX, "239.69.1.20", 17, bytes(1300), fragment=160)
        flows, meter = Flows(), Meter(5004)
        for data in (whole, tail, tail):
            flows.add(data, len(data))
            meter.add(data, len(data), 1)
        flow, = flows.found(1)
        self.assertEqual((flow.port, flow.bits), (5004, 8 * (len(whole) + 2 * len(tail))))
        self.assertEqual([sender.octets for sender in meter.senders.values()], [flow.bits / 8])

    def test_floods_of_senders_stay_within_fixed_limits(self):
        flows, meter = Flows(), Meter()
        for number in range(9000):
            data = rtp(1, source=f"10.{number >> 8}.{number & 255}.1")
            flows.add(data, len(data))
            meter.add(data, len(data), 1)
        self.assertEqual((len(flows.found(5)), len(meter.senders)), (4096, 64))
        self.assertEqual(len(survey(flows.found(5), 5, 0, 1000).flows), 200)

    def scan(self, *frames, seconds=5, missed=0, link=1000):
        flows = Flows()
        for data in frames:
            flows.add(data, len(data))
        return survey(flows.found(seconds), seconds, missed, link)

    def test_a_scan_leaves_out_what_every_network_carries(self):
        found = self.scan(rtp(1), sync(BOX, A1), sap(), udp(BOX, "224.0.0.251", 5353, b"x"), udp(BOX, "239.255.255.250", 1900, b"x"),
                          query("10.20.0.1"), b"\0" * 60)
        self.assertEqual([flow.group for flow in found.flows], ["239.69.1.20"])
        self.assertEqual((found.card.value, found.card.level), ("1 stream arrives at this port, Under 1 kbps", ""))

    def test_a_scan_sums_up_what_reaches_the_port(self):
        busy = [rtp(n, size=1200) for n in range(6000)] + [rtp(n, group="239.255.4.5", port=4321, source=AMP) for n in range(900)]
        found = self.scan(*busy)
        self.assertEqual((found.card.value, found.card.level), ("2 streams arrive at this port, 12.5 Mbps", "warn"))
        self.assertIn("check that IGMP snooping is on", found.card.note)
        self.assertEqual({name: value for name, value, _ in found.facts}, {
            "Streams": "2", "Multicast": "12.5 Mbps", "Share of the link": "1%", "Missed by PiNT": "None"})
        self.assertIn("the real rates are higher", self.scan(*busy, missed=44).card.note)
        facts = {name: value for name, value, _ in self.scan(missed=None, link=0).facts}
        self.assertEqual((facts["Missed by PiNT"], facts["Share of the link"], facts["Multicast"]), ("Unknown", "Unknown", "None"))
        self.assertEqual(self.scan().card.value, "No streams arrive at this port")

    def test_source_filters_match_before_replacing_addresses_with_names(self):
        def rows(mode, group="239.69.1.20", sources=BOX):
            rule = f"a=source-filter: {mode} IN IP4 {group} {sources}\n".encode()
            announced = Scene().play(0, 60, (30, sap(STAGE + rule)), *NAMES).streams
            flows = [Flow(None, source, "239.69.1.20", 5004, rate)
                     for source, rate in ((BOX, 3e6), (DESK, 8e6))]
            return [(row.values[2], row.values[4]) for row in table(announced, flows)]

        self.assertEqual(rows("incl"), [("Stage-Box-1", "3 Mbps"), (DESK, "8 Mbps")])
        self.assertEqual(rows("excl", sources=DESK), rows("incl"))
        self.assertEqual(rows("excl"), [("Unknown", "8 Mbps"), (BOX, "3 Mbps")])
        self.assertEqual(rows("incl", sources=f"{BOX} {DESK}"), [("Multiple sources", "11 Mbps")])
        self.assertEqual(rows("incl", sources=AMP), [("Amp-Rack-A", "No"), (f"{BOX}, {DESK}", "11 Mbps")])
        self.assertEqual(rows("incl", group="239.69.1.21", sources=DESK), [("Stage-Box-1", "11 Mbps")])

    def test_two_filtered_announcements_at_one_port_have_independent_rates(self):
        first = STAGE + b"a=source-filter: incl IN IP4 239.69.1.20 10.20.0.21\n"
        second = first.replace(b"left", b"right").replace(b".21", b".22")
        announced = Scene().play(0, 60, (30, sap(first)), (30, sap(second, source=DESK))).streams
        flows = [Flow(None, source, "239.69.1.20", 5004, rate)
                 for source, rate in ((BOX, 3e6), (DESK, 8e6))]
        self.assertEqual([(row.values[0], row.values[4]) for row in table(announced, flows)],
                         [("Stage left", "3 Mbps"), ("Stage right", "8 Mbps")])

    def test_the_table_joins_what_is_announced_with_what_arrives(self):
        announced = Scene().play(0, 60, (30, sap()), (30, sap(STAGE.replace(b"239.69.1.20", b"239.69.9.9").replace(b"left", b"right"),
                                                              source=DESK)), *NAMES).streams
        rows = lambda flows: [(row.values[0], row.values[1], row.values[2], row.values[4], row.level) for row in table(announced, flows)]
        self.assertEqual(rows(None), [("Stage left", "239.69.1.20:5004", "Stage-Box-1", "", ""),
                                      ("Stage right", "239.69.9.9:5004", "Stage-Box-1", "", "")])
        found = self.scan(*[rtp(n) for n in range(5000)], rtp(1, port=5005), *[rtp(n, group="239.1.1.1", source=DESK) for n in range(40)],
                          *[rtp(n, group="239.1.1.1", source=AMP) for n in range(50)], udp(AMP, "239.255.4.5", 4321, bytes(900)),
                          rtp(1, vlan=20))
        self.assertEqual(rows(found.flows), [
            ("Stage left", "239.69.1.20:5004", "Stage-Box-1", "2.74 Mbps", ""),
            ("Stage right", "239.69.9.9:5004", "Stage-Box-1", "No", ""),
            ("Not announced", "239.1.1.1:5004", "10.20.0.23, 10.20.0.22", "49 kbps", "warn"),
            ("Not announced", "239.255.4.5:4321", "10.20.0.23", "2 kbps", ""),
            ("Not announced", "239.69.1.20:5004", "10.20.0.21", "Under 1 kbps", "")])
        self.assertEqual([row.values[3] for row in table(announced, found.flows)][2:], ["Unknown", "Dante audio", "Unknown"])
        # A ticket has no column headings, so there each value says what it is.
        self.assertEqual(report(table(announced, found.flows), None)[1:], [
            "Streams: 5",
            "  Stage left, 239.69.1.20:5004, from Stage-Box-1, L24, 48 kHz, 8 ch, 1 ms, arriving at 2.74 Mbps, "
            "clock: leader not heard, announced 0 s ago",
            "  Stage right, 239.69.9.9:5004, from Stage-Box-1, L24, 48 kHz, 8 ch, 1 ms, not arriving at this port, "
            "clock: leader not heard, announced 0 s ago",
            "  Not announced, 239.1.1.1:5004, from 10.20.0.23, 10.20.0.22, format unknown, arriving at 49 kbps",
            "  Not announced, 239.255.4.5:4321, from 10.20.0.23, Dante audio, arriving at 2 kbps",
            "  Not announced, 239.69.1.20:5004, from 10.20.0.21, format unknown, arriving at under 1 kbps, VLAN 20"])

    def test_addresses_that_cannot_be_checked(self):
        self.assertEqual(refuse("239.69.1.20"), "")
        for address, words in (("192.0.2.1", "Enter a multicast address"), ("239.1.1", "Enter a multicast address"),
                               ("ff02::1", "Enter a multicast address"), ("224.0.0.251", "to every port"),
                               ("224.0.1.129", "PiNT uses this address itself"), ("232.1.2.3", "source-specific")):
            with self.subTest(address):
                self.assertIn(words, refuse(address))

    def test_speeds_read_naturally(self):
        self.assertEqual([speed(bits) for bits in (0, 999, 1000, 999_400, 999_600, 9_400_000, 99_990_000, 940e6, 1e9, 2.5e9)],
                         ["Under 1 kbps", "Under 1 kbps", "1 kbps", "999 kbps", "1 Mbps", "9.4 Mbps", "100 Mbps", "940 Mbps", "1 Gbps", "2.5 Gbps"])


class ReportTests(unittest.TestCase):
    def test_report_reads_as_plain_text(self):
        view = Scene().play(0, 134, (1, sync(BOX, A1)), (1, sync(DESK, B1)), *NAMES)
        text = tap_state.report(view, "Adapter en7, 10.20.0.50", "22 December 2026, 12:41")
        for line in ("22 December 2026, 12:41. Adapter en7, 10.20.0.50. Listened for 2 min 14 s.",
                     "Result: Likely multicast fault", "  None heard. Listened for 2 min 14 s",
                     "  Multicast filtering: No IGMPv2 joins heard. This is normal with IGMP snooping on, "
                     "but it does not prove that multicast is being filtered.",
                     "  PTPv1: Stage-Box-1, 10.20.0.21, Stratum 4, 0 followers, Conflict, active for 2 min 14 s, 00:1d:c1:00:00:21, "
                     "priority mark CS7 (56)",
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
        when, data = self.waiting.pop(0)
        return None, data, when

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

    def test_joins_every_group_twice_then_each_minute_and_never_leaves(self):
        sock = PretendSocket(until=130)
        listener, view = self.run_with(sock)
        for group in packets.PTP_GROUPS + packets.SAP_GROUPS:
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


class CheckTests(unittest.TestCase):
    """The two stream checks, on a pretend adapter and clock."""

    GROUP = "239.69.1.20"

    def setUp(self):
        self.errors = lambda: 0
        self.snapshot = self.enterContext(patch.object(tap_checks, "snapshot", side_effect=lambda name: Snapshot(
            name, speed_mbps=1000, counters={"errin": self.errors()})))

    def run_with(self, check, sock, link=ListenerTests.link):
        sock.at_end = sock.at_end or (lambda: self.fail("The check did not end by itself"))
        with patch.object(tap_checks, "monotonic", side_effect=lambda: sock.now), patch.object(
                tap_listener, "monotonic", side_effect=lambda: sock.now), patch.object(
                type(check), "_open", return_value=(link, sock)):
            check._run()
        self.assertFalse(check.running)
        self.assertTrue(sock.closed)
        return check.view()

    def stream(self, start, stop, every=0.05, skip=lambda n: False, **kw):
        return [(start + n * every, rtp(n, **kw)) for n in range(int((stop - start) / every)) if not skip(n)]

    def test_a_scan_only_listens_and_ends_by_itself(self):
        sock = PretendSocket(self.stream(0, 5) + self.stream(0, 5, group="239.255.4.5", port=4321, source=AMP), until=20)
        found = self.run_with(PortScan("en7"), sock)
        self.assertEqual((sock.sent, round(sock.now)), ([], 5))
        self.assertEqual((found.card.value, found.share), ("2 streams arrive at this port, 108 kbps", None))
        self.assertEqual({(flow.group, flow.port) for flow in found.flows}, {(self.GROUP, 5004), ("239.255.4.5", 4321)})

    def test_a_stream_that_is_not_here_is_joined_measured_and_left(self):
        sock = PretendSocket(self.stream(1.4, 30), until=30)
        found = self.run_with(StreamCheck("en7", self.GROUP), sock)
        self.assertEqual([item[1:] for item in sock.sent], [("join", self.GROUP), ("leave", self.GROUP)])
        self.assertEqual((sock.sent[0][0], round(sock.sent[1][0])), (1, 12))
        facts = {name: value for name, value, _ in found.facts}
        self.assertEqual((found.card.value, found.card.level, facts["Lost"]), ("Arriving cleanly", "good", "None"))
        self.assertNotEqual(facts["First packet"], "Already here")

    def test_a_stream_already_here_is_never_joined_or_left(self):
        sock = PretendSocket(self.stream(0, 30, skip=lambda n: n == 200), until=30)
        found = self.run_with(StreamCheck("en7", self.GROUP), sock)
        self.assertEqual(sock.sent, [])
        self.assertEqual((found.card.value, dict((name, value) for name, value, _ in found.facts)["First packet"]),
                         ("Losing packets", "Already here"))

    def test_nothing_arriving_is_explained_and_the_group_is_still_left(self):
        sock = PretendSocket(until=30)
        found = self.run_with(StreamCheck("en7", self.GROUP, 5004), sock)
        self.assertEqual([(round(when), what) for when, what, _ in sock.sent], [(1, "join"), (2, "join"), (6, "leave")])
        self.assertEqual((found.card.value, found.card.level), ("Nothing arrived", "warn"))
        self.assertIn("asked for 239.69.1.20:5004 and waited 5 s", found.card.note)

    def test_existing_group_on_another_port_is_never_joined_or_left(self):
        for extra in ([], self.stream(1.6, 30)):
            sock = PretendSocket(self.stream(0, 30, port=6000) + extra, until=30)
            found = self.run_with(StreamCheck("en7", self.GROUP, 5004), sock)
            self.assertEqual(sock.sent, [])
            self.assertEqual(found.card.value, "Arriving cleanly" if extra else "Nothing arrived")
            if not extra:
                self.assertIn("5004", found.card.note)
                self.assertNotIn("PiNT asked", found.card.note)

    def test_a_rejected_join_is_never_left_or_blamed_on_the_network(self):
        sock = PretendSocket(until=30)
        sock.works = False
        sock.send = Mock(wraps=sock.send)
        found = self.run_with(StreamCheck("en7", self.GROUP), sock)
        self.assertEqual(sock.send.call_count, 2)
        self.assertEqual((found.card.value, found.card.level), ("Could not join", "warn"))

    def test_only_a_successful_join_is_timed_and_left(self):
        sock = PretendSocket(self.stream(2.2, 30), until=30)
        send = sock.send
        sock.send = lambda data: -1 if sock.now < 2 else send(data)
        found = self.run_with(StreamCheck("en7", self.GROUP), sock)
        self.assertEqual([what for _, what, _ in sock.sent], ["join", "leave"])
        self.assertIn(("First packet", "200 ms", "after asking"), found.facts)

    def test_stopping_before_the_retry_does_not_join_again(self):
        check = StreamCheck("en7", self.GROUP)
        sock = PretendSocket(until=1.5, at_end=check.stop)
        self.assertEqual(self.run_with(check, sock).card.value, "Stopped")
        self.assertEqual([what for _, what, _ in sock.sent], ["join", "leave"])

    def test_other_ports_cannot_hide_an_interruption(self):
        frames = self.stream(0, 6) + self.stream(0, 30, port=5005, every=0.2)
        for port in (5004, None):
            sock = PretendSocket(frames, until=30)
            found = self.run_with(StreamCheck("en7", self.GROUP, port), sock)
            self.assertEqual(found.card.value, "The stream was interrupted")
            self.assertIn("5.5 s", found.card.note)
            self.assertEqual(sock.sent, [])

    def test_an_interruption_at_the_start_of_measurement_is_counted(self):
        frames = self.stream(0, 1.4) + self.stream(7.5, 25) + self.stream(0, 25, port=5005)
        found = self.run_with(StreamCheck("en7", self.GROUP, 5004), PretendSocket(frames, until=30))
        self.assertEqual(found.card.value, "The stream was interrupted")
        self.assertIn("6.0 s", found.card.note)

    def test_a_second_port_cannot_change_the_chosen_streams_format(self):
        frames = self.stream(0, 25, skip=lambda n: n % 50 == 6)
        frames += [(n / 2, mpeg(n, group=self.GROUP)) for n in range(50)]
        found = self.run_with(StreamCheck("en7", self.GROUP), PretendSocket(frames, until=30))
        self.assertEqual(found.card.value, "Losing packets")
        self.assertIn(("Sent by", BOX, "to port 5004"), found.facts)

    def test_a_row_checks_only_its_vlan_even_with_the_same_source(self):
        target = self.stream(0, 30, vlan=10, skip=lambda n: n % 50 == 6)
        frames = target + self.stream(0, 30, vlan=20) + self.stream(0, 30)
        for vlan, expected in ((10, "Losing packets"), (20, "Arriving cleanly"),
                               (0, "Arriving cleanly"), (None, "Choose a VLAN")):
            with self.subTest(vlan=vlan):
                sock = PretendSocket(frames, until=30)
                found = self.run_with(StreamCheck("en7", self.GROUP, 5004, vlan), sock)
                self.assertEqual(sock.sent, [])
                self.assertEqual(found.card.value, expected)
                if vlan:
                    self.assertIn(f"VLAN {vlan}", report((), found)[-1])

    def test_tagged_checks_never_send_untagged_joins_or_use_the_wrong_vlan(self):
        for traffic in ([], self.stream(0, 30), self.stream(0, 30, vlan=20)):
            sock = PretendSocket(traffic, until=30)
            found = self.run_with(StreamCheck("en7", self.GROUP, 5004, 10), sock)
            self.assertEqual(sock.sent, [])
            self.assertEqual(found.card.value, "Nothing arrived")
            self.assertIn("VLAN 10", found.card.note)

    def test_a_vlan_appearing_midway_cannot_take_over_the_result(self):
        frames = self.stream(0, 6, vlan=10) + self.stream(6, 30, vlan=20)
        for vlan, expected in ((None, "Choose a VLAN"), (10, "The stream was interrupted")):
            sock = PretendSocket(frames, until=30)
            found = self.run_with(StreamCheck("en7", self.GROUP, 5004, vlan), sock)
            self.assertEqual(found.card.value, expected)

    def test_a_stream_that_goes_quiet_again(self):
        sock = PretendSocket(self.stream(1.4, 1.6), until=30)
        self.assertEqual(self.run_with(StreamCheck("en7", self.GROUP), sock).card.value, "The stream stopped")
        self.assertEqual(sock.sent[-1][1], "leave")
        sock = PretendSocket(self.stream(0, 6), until=30)
        self.assertEqual(self.run_with(StreamCheck("en7", self.GROUP), sock).card.value, "The stream was interrupted")

    def test_only_errors_during_the_check_count(self):
        sock = PretendSocket(self.stream(0, 30, skip=lambda n: n == 200), until=30)
        self.errors = lambda: 100 if sock.now < 5 else 107
        self.assertIn("reported 7 receive errors", self.run_with(StreamCheck("en7", self.GROUP), sock).card.note)

    def test_windows_files_speed_and_errors_under_another_name(self):
        """A capture there opens \\Device\\NPF_{...}, but the adapter's own figures belong to "Ethernet"."""
        link = replace(ListenerTests.link, name="\\Device\\NPF_{01234567-89AB-CDEF-0123-456789ABCDEF}")
        self.snapshot.side_effect = flow_path.snapshot
        with patch.object(flow_path.sys, "platform", "win32"), patch.object(
                flow_path, "_windows_alias", return_value="Ethernet"), patch.multiple(
                flow_path.psutil, net_if_addrs=Mock(return_value={"Ethernet": []}),
                net_if_stats=Mock(return_value={"Ethernet": SimpleNamespace(isup=True, speed=1000, duplex=2)}),
                net_io_counters=Mock(return_value={"Ethernet": SimpleNamespace(errin=7)})):
            found = self.run_with(PortScan(link.name), PretendSocket(self.stream(0, 5), until=20), link)
            self.assertEqual(tap_checks._errors(link.name), 7)
        self.assertIn(("Share of the link", "0%", "of 1 Gbps"), found.facts)

    def test_stopping_part_way_leaves_and_shows_no_result(self):
        for stop_at, sent in ((0.5, []), (3, ["join", "join", "leave"])):
            check = StreamCheck("en7", self.GROUP)
            sock = PretendSocket(until=stop_at, at_end=check.stop)
            found = self.run_with(check, sock)
            with self.subTest(stop_at):
                self.assertEqual([item[1] for item in sock.sent], sent)
                self.assertEqual((found.card.value, found.facts, check.message), ("Stopped", (), ""))
        check = PortScan("en7")
        found = self.run_with(check, PretendSocket(self.stream(0, 5), until=2, at_end=check.stop))
        self.assertEqual((found.card.value, found.flows), ("Stopped", None))

    def test_a_failure_part_way_still_leaves_and_says_why(self):
        sock = PretendSocket(until=3)
        sock.at_end = Mock(side_effect=OSError("The adapter went away"))
        found = self.run_with(StreamCheck("en7", self.GROUP), sock)
        self.assertEqual([item[1] for item in sock.sent], ["join", "join", "leave"])
        self.assertEqual((found.card.value, found.card.level), ("Could not check", "warn"))
        self.assertIn("The adapter went away", found.card.note)

    def test_progress_only_moves_forward(self):
        check, seen = StreamCheck("en7", self.GROUP), []
        sock = PretendSocket(self.stream(1.4, 30), until=30)
        waited = sock.select
        sock.select = lambda sockets, remain: seen.append(check.view().share) or waited(sockets, remain)
        self.run_with(check, sock)
        self.assertEqual(seen, sorted(seen))
        self.assertGreater(seen[-1], 0.95)
        self.assertLess(seen[-1], 1)


class AdapterTests(unittest.TestCase):
    def test_link_uses_the_adapters_own_address_and_netmask(self):
        rows = {"en7": [SimpleNamespace(family=tap_listener.socket.AF_INET, address="192.0.2.9",
                                        netmask="255.255.255.0")]}
        with patch.object(tap_listener, "snapshot", return_value=Snapshot(
                "en7", ("169.254.9.9", "192.0.2.9", "fe80::1%4"), True, mac=MAC)), patch.object(
                tap_listener.psutil, "net_if_addrs", return_value=rows):
            self.assertEqual(find_link("en7"), Link("en7", MAC, "192.0.2.9", IPv4Network("192.0.2.0/24")))
            # PiNT also needs the real address to leave this computer's own joins out of the filtering check.
            with patch.object(tap_listener.adapters, "real_mac", side_effect=["00:00:5E:00:53:02", ""]) as real:
                self.assertEqual(find_link("en7").mac, "00005e005302")
                real.assert_called_with("en7", MAC)
                with self.assertRaisesRegex(AdapterError, "hiding"):
                    find_link("en7")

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
