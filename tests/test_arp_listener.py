"""Synthetic ARP packets and fake capture handles only. No interface is opened."""

import csv
from dataclasses import replace
from io import StringIO
from ipaddress import IPv4Address
from itertools import count
import struct
import sys
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from network import adapters
from network.arp_events import (HEADER_BYTES, MAX_CLAIMS, MAX_CONFLICTS, MAX_EVENTS, MAX_SENDERS,
                                Observations, decode, redacted_csv)
from network.arp_listener import _TURN, ARP_FILTER, VISIBLE_FILTER, ArpListener, Clock
from network.listener_traffic import Thresholds
from network.capture import AdapterError
from network.flow_path import Snapshot


A, B = "02:00:00:00:00:01", "02:00:00:00:00:02"
IP, TARGET = "192.0.2.1", "192.0.2.2"


def frame(mac=A, ip=IP, target=TARGET, opcode=1, tags=(), dest="ff:ff:ff:ff:ff:ff",
          target_mac="00:00:00:00:00:00"):
    src = bytes.fromhex(mac.replace(":", ""))
    outer = bytes.fromhex(dest.replace(":", "")) + src
    for kind, vid in tags:
        outer += struct.pack("!HH", kind, vid)
    return outer + struct.pack("!HHHBBH6s4s6s4s", 0x0806, 1, 0x0800, 6, 4, opcode,
                               src, IPv4Address(ip).packed, bytes.fromhex(target_mac.replace(":", "")),
                               IPv4Address(target).packed)


TAG = ((0x8100, 10),)
DOUBLE = ((0x88a8, 0xb014), (0x8100, 10))


class PacketTests(unittest.TestCase):
    def test_request_reply_and_padding(self):
        p = decode(frame() + b"discard this")
        self.assertEqual(tuple(p), ("Request", "", IP, A, TARGET, "", ()))
        p = decode(frame(B, TARGET, IP, 2, DOUBLE, A, A))
        self.assertEqual(tuple(p), ("Reply", "", TARGET, B, IP, A, (20, 10)))

    def test_special_requests_keep_operation(self):
        self.assertEqual(decode(frame(ip="0.0.0.0")).kind, "Probe")
        p = decode(frame(target=IP, tags=TAG))
        self.assertEqual((p.operation, p.kind, p.tags), ("Request", "Announcement", (10,)))
        self.assertFalse(decode(frame(target=IP, dest=B)).kind)
        self.assertFalse(decode(frame(target=IP, opcode=2)).kind)
        self.assertFalse(decode(frame(ip="0.0.0.0", dest=B)).kind)

    def test_malformed_and_truncated(self):
        for tags in ((), TAG, DOUBLE):
            raw = frame(tags=tags)
            for end in range(len(raw)):
                self.assertIsNone(decode(raw[:end]), (tags, end))
        for offset in (12, 13, 14, 15, 16, 17, 18, 19):
            bad = bytearray(frame())
            bad[offset] ^= 1
            self.assertIsNone(decode(bad), offset)
        for raw in (frame(opcode=3), frame(tags=DOUBLE+TAG), frame(tags=((0x8100, 4095),)),
                    frame(mac="00:00:00:00:00:00"), frame(mac="ff:ff:ff:ff:ff:ff")):
            self.assertIsNone(decode(raw))

    def test_offline_filter_includes_only_arp_and_supported_tags(self):
        import ctypes
        from scapy.arch.common import compile_filter, free_filter
        try:
            from scapy.libs import winpcapy
            library = winpcapy._lib
            apply = library.pcap_offline_filter
        except (AttributeError, ImportError, OSError):
            self.skipTest("No offline pcap filter API")
        program = compile_filter(ARP_FILTER, linktype=1)
        self.addCleanup(free_filter, program)
        visible = compile_filter(VISIBLE_FILTER, linktype=1)
        self.addCleanup(free_filter, visible)
        for data, expected in ((frame(), True), (frame(tags=TAG), True), (frame(tags=DOUBLE), True),
                               (frame(tags=DOUBLE+TAG), False), (bytes(60), False),
                               (frame()[:12] + b"\x08\x00" + bytes(36), False)):
            header = winpcapy.pcap_pkthdr()
            header.len = header.caplen = len(data)
            self.assertEqual(bool(apply(ctypes.byref(program), ctypes.byref(header),
                                        ctypes.create_string_buffer(data))), expected)
            self.assertTrue(apply(ctypes.byref(visible), ctypes.byref(header), ctypes.create_string_buffer(data)))


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.data = Observations("wired-private", 100, 1800000000)

    def add(self, when, **kw):
        self.data.add(decode(frame(**kw)), when)

    def test_counts_and_elapsed_rates(self):
        self.add(100)
        self.add(100.5, ip="0.0.0.0")
        self.add(101, target=IP)
        self.add(102, mac=B, ip=TARGET, opcode=2)
        self.data.add(None, 103)
        r = self.data.report(104, None)
        self.assertEqual((r.requests, r.replies, r.malformed), (3, 1, 1))
        self.assertEqual(r.senders, ((A, 3, 0), (B, 0, 1)))
        self.assertEqual((r.rate(r.requests), r.rate(r.replies)), (0.75, 0.25))
        self.assertEqual(self.data.report(100, 0).rate(1), 0)
        self.assertEqual([e.at for e in r.events], [102, 101, 100.5, 100])
        self.assertFalse(r.conflicts)

    def test_special_targets_and_priority_only_tags(self):
        for target in ("0.0.0.1", "224.0.0.1", "127.0.0.1", "255.255.255.255"):
            for sender in ("0.0.0.0", target):
                self.assertFalse(decode(frame(ip=sender, target=target)).kind)
        self.add(100, tags=((0x8100, 0x4000),))
        self.add(101, mac=B)
        self.add(102, tags=TAG)
        report = self.data.report(103, None)
        self.assertEqual(report.events[-1].packet.tags, (0,))
        self.assertEqual([c.tags for c in report.conflicts], [()])

    def test_claims_are_per_interface_per_tag_stack_and_time_limited(self):
        self.add(100, tags=TAG)
        self.add(101, tags=DOUBLE, mac=B)
        self.add(102, mac=B)
        self.add(103, tags=TAG)
        self.add(164, mac=B, tags=TAG)
        self.assertFalse(self.data.report(164, 0).conflicts)
        self.add(165, target=IP, tags=TAG)
        self.add(166, target=IP, tags=TAG)
        self.assertEqual(self.data.report(166, 0).conflicts, (((10,), IP, B, 164, A, 165),))
        other = Observations("second", 160, 1800000060)
        other.add(decode(frame(mac=B, tags=TAG)), 166)
        self.assertFalse(other.report(167, 0).conflicts)

    def test_boundary_and_reordered_claims_do_not_extend_the_window(self):
        self.add(101)
        self.add(161, mac=B)
        self.add(159)  # Older than the latest claim, so cannot replace it.
        conflict, = self.data.report(161, None).conflicts
        self.assertEqual((conflict.first_at, conflict.second_at), (101, 161))
        self.add(221.001)
        self.assertEqual(self.data.report(222, None).conflicts, (conflict,))
        self.add(222, mac=B)
        self.assertEqual(self.data.report(222, None).conflicts[0].first_at, 221.001)

    def test_probes_targets_and_missing_sender_are_never_claims(self):
        self.add(100)
        for mac in (A, B):
            self.add(101, mac=mac, ip="0.0.0.0", target=IP)
            self.add(102, mac=mac, ip="0.0.0.0", opcode=2)
            self.add(103, mac=mac, ip="224.0.0.1")
        self.add(104, mac=B, ip=TARGET, target=IP)
        self.assertFalse(self.data.report(104, 0).conflicts)

    def test_history_and_key_tables_stay_bounded_with_accounting(self):
        for i in range(MAX_CLAIMS + 8):
            address = str(IPv4Address("198.51.100.1") + i)
            mac = "02:aa:bb:cc:%02x:%02x" % divmod(i, 256)
            self.add(101, ip=address, mac=mac)
            self.add(102, ip=address, mac=B, opcode=2)
        r = self.data.report(103, 0)
        self.assertEqual(len(self.data._claims), MAX_CLAIMS)
        self.assertEqual(len(r.conflicts), MAX_CONFLICTS)
        self.assertEqual(len(r.events), MAX_EVENTS)
        self.assertEqual(len(r.senders), MAX_SENDERS + 1)
        self.assertEqual(r.senders[-1].mac, "")
        self.assertEqual(sum(row.requests + row.replies for row in r.senders), r.requests + r.replies)
        self.assertEqual(r.replaced + MAX_EVENTS, 2 * (MAX_CLAIMS + 8))
        self.assertGreater(r.evictions, 0)

    def test_review_replay_with_1088_packets_and_bounded_evidence(self):
        for i in range(544):
            ip = str(IPv4Address("198.51.100.1") + i)
            mac = "02:aa:bb:cc:%02x:%02x" % divmod(i, 256)
            self.add(100 + i / 50, ip=ip, mac=mac)
            self.add(100 + i / 50 + 0.01, ip=ip, mac=B, opcode=2)
        report = self.data.report(112, 0)
        self.assertEqual((report.requests, report.replies, report.replaced, report.evictions),
                         (544, 544, 832, 512))
        self.assertEqual((len(report.senders), len(report.conflicts), len(self.data._claims)), (257, 64, 512))
        self.assertAlmostEqual(report.rate(1088), 90.6666667)
        self.assertEqual(sum(s.requests + s.replies for s in report.senders), 1088)
        text = redacted_csv(report)
        for private in ("198.51.", "02:aa:", B, "wired-private", "1800000000"):
            self.assertNotIn(private, text)

    def test_redacted_preview_never_contains_raw_identifiers(self):
        self.add(100, tags=TAG)
        self.add(102, mac=B, target_mac=A, opcode=2, tags=TAG)
        text = redacted_csv(self.data.report(103, None))
        for private in (A, B, IP, TARGET, "wired-private", "1800000000"):
            self.assertNotIn(private, text)
        rows = list(csv.reader(StringIO(text)))
        self.assertEqual(rows[4][3:5], rows[-1][:1] + rows[-1][4:5])
        self.assertEqual(rows[4][6], rows[5][4])
        self.assertEqual(rows[4][7], rows[-1][1])
        self.assertIn("2.000", rows[4])
        self.assertIn("Unknown", rows[5])


class AdapterTests(unittest.TestCase):
    def test_provider_registration_cannot_start_a_service_or_probe_bpf(self):
        from network import capture_backend as backend
        class WindowsInterfacesProvider:
            _pcap_check = Mock(side_effect=AssertionError)
            def reload(self):
                self._pcap_check()
                return {"fixture": 1}

        class BPFInterfaceProvider:
            _is_valid = Mock(side_effect=AssertionError)

        backend._restrict(WindowsInterfacesProvider)
        backend._restrict(BPFInterfaceProvider)
        with patch.object(backend, "service_running", side_effect=[False, True, False]):
            self.assertEqual(WindowsInterfacesProvider().reload(), {})
            self.assertEqual(WindowsInterfacesProvider().reload(), {"fixture": 1})
            with patch.object(sys, "platform", "win32"), self.assertRaisesRegex(AdapterError, "Npcap"):
                adapters.selected_capture_adapter("fixture")
        self.assertTrue(BPFInterfaceProvider()._is_valid(SimpleNamespace(flags=1)))

    @unittest.skipUnless(sys.platform == "darwin", "BPF filter")
    def test_free_compiled_filter_on_ioctl_failure(self):
        with (patch("scapy.arch.common.compile_filter", return_value=SimpleNamespace(bf_len=0)),
              patch("scapy.arch.common.free_filter") as free,
              patch("fcntl.ioctl", side_effect=OSError) as ioctl):
            for _ in range(3):
                adapters.shorten(SimpleNamespace(bpf_fd=2), None, "arp", 50)
            self.assertEqual((ioctl.call_count, free.call_count), (3, 3))

    @patch("network.capture_backend.service_running", return_value=True)
    def test_no_auto_detect_or_provider_reload(self, service):
        from scapy.config import conf
        with patch.object(conf, "ifaces", {"fixture": SimpleNamespace(network_name="fixture")}), \
                patch.object(adapters, "refresh", side_effect=AssertionError):
            for name in ("", None, " ", "unknown"):
                with self.assertRaises(AdapterError):
                    adapters.selected_capture_adapter(name)
            self.assertEqual(adapters.selected_capture_adapter("fixture").network_name, "fixture")

    def test_passive_handle_options_and_closed_on_invalid_mode_or_datalink(self):
        opened = []

        class L2pcapListenSocket:
            __module__ = "scapy.arch.libpcap"

            def __init__(self, **kw):
                self.promisc = kw["promisc"]
                self.pcap_fd = SimpleNamespace(datalink=lambda: dlt)
                self.monitor = monitor
                self.close = Mock()
                opened.append((self, kw))

        adapter = SimpleNamespace(l2listen=lambda: L2pcapListenSocket)
        dlt, monitor = 1, False
        sock = adapters.listen_ethernet(adapter, ARP_FILTER)
        self.assertEqual(opened, [(sock, dict(iface=adapter, filter=ARP_FILTER, promisc=False))])
        for dlt, monitor in ((101, False), (1, True)):
            with self.assertRaises(AdapterError):
                adapters.listen_ethernet(adapter, ARP_FILTER)
            opened[-1][0].close.assert_called_once()
        adapter.l2listen = lambda: object
        with self.assertRaises(AdapterError):
            adapters.listen_ethernet(adapter, ARP_FILTER)

    @unittest.skipUnless(sys.platform == "darwin", "macOS capture headers")
    def test_mac_reader_copies_only_the_prefix_and_rejects_short_headers(self):
        sock = SimpleNamespace(bpf_fd=42)
        padded = frame() + b"x"*100
        record = struct.pack("=IIIIH", 1, 0, len(padded), len(padded), 18) + padded
        with patch("network.adapters.os.read", return_value=record):
            self.assertEqual(list(adapters.frames(sock, prefix=50)), [(padded[:50], len(padded), 1)])
        for data in (bytes(24), bytes(8), record[:-4], struct.pack("=IIIIH", 1, 0, 6, 2, 18) + bytes(6)):
            with patch("network.adapters.os.read", return_value=data):
                with self.assertRaises(AdapterError):
                    next(adapters.frames(sock, prefix=50))
                self.assertIsNone(next(adapters.frames(sock), None))

    @unittest.skipUnless(sys.platform == "darwin", "macOS libpcap")
    def test_pcap_reader_extracts_only_the_header_and_reports_a_closed_handle(self):
        """Use the Windows reader on an entirely synthetic local pcap file."""
        import ctypes
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from scapy.libs import winpcapy

        secret = b"data past the header"
        raw = (frame(tags=DOUBLE) + secret, frame(B, opcode=2, tags=DOUBLE) + secret,
               frame()[:23])
        with TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.pcap"
            with path.open("wb") as stream:
                stream.write(struct.pack("=IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for i, data in enumerate(raw):
                    stream.write(struct.pack("=IIII", 100 + i, 250000, len(data), len(data)))
                    stream.write(data)
            handle = winpcapy.pcap_open_offline(bytes(path), ctypes.create_string_buffer(256))
            self.assertTrue(handle)
            try:
                pcap = SimpleNamespace(pcap=handle, header=ctypes.POINTER(winpcapy.pcap_pkthdr)(),
                                       pkt_data=ctypes.POINTER(ctypes.c_ubyte)())
                reader = adapters.frames(SimpleNamespace(pcap_fd=pcap), prefix=HEADER_BYTES)
                obs = Observations("fixture", 100, 1800000000)
                for i, data in enumerate(raw):
                    part, length, when = next(reader)
                    self.assertEqual((part, length, when), (data[:50], len(data), 100.25 + i))
                    self.assertNotIn(secret, part)
                    obs.add(decode(part), when)
                with self.assertRaises(AdapterError):
                    next(reader)  # End of file simulates a handle that stopped producing frames.
                report = obs.report(103, None)
                self.assertEqual((report.requests, report.replies, report.malformed), (1, 1, 1))
                self.assertEqual(report.conflicts[0].tags, (20, 10))
                self.assertNotIn(secret.decode(), redacted_csv(report))
            finally:
                winpcapy.pcap_close(handle)

    @unittest.skipUnless(sys.platform == "darwin", "macOS capture controls")
    def test_mac_backend_requires_ethernet_and_non_promiscuous_mode(self):
        from scapy.arch.bpf.consts import BIOCGDLT

        class L2bpfListenSocket:
            __module__ = "scapy.arch.bpf.supersocket"

            def __init__(self, **options):
                self.options = options
                self.promisc = options["promisc"]
                self.bpf_fd = 123
                self.close = Mock()
                opened.append(self)

        opened = []
        adapter = SimpleNamespace(l2listen=lambda: L2bpfListenSocket)
        with patch("fcntl.ioctl", side_effect=[struct.pack("I", 1), struct.pack("I", 12)]) as ioctl:
            sock = adapters.listen_ethernet(adapter, ARP_FILTER)
            ioctl.assert_called_once_with(123, BIOCGDLT, bytes(4))
            self.assertEqual(sock.options, dict(iface=adapter, filter=ARP_FILTER, promisc=False))
            with self.assertRaises(AdapterError):
                adapters.listen_ethernet(adapter, ARP_FILTER)
            opened[-1].close.assert_called_once()


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.a = SimpleNamespace(name="wired", network_name="device-id")
        self.link = Snapshot(name="wired", up=True, mac=A)  # No IPv4 lease.
        self.snap = self.enterContext(patch("network.arp_listener.snapshot", return_value=self.link))
        self.sock = Mock(spec=["select", "close"])
        self.lookup = self.enterContext(patch.object(adapters, "selected_capture_adapter", return_value=self.a))
        self.open = self.enterContext(patch.object(adapters, "listen_ethernet", return_value=self.sock))
        self.read = self.enterContext(patch.object(adapters, "frames", return_value=[]))
        self.drop = self.enterContext(patch.object(adapters, "missed", return_value=0))
        self.enterContext(patch.object(adapters, "shorten"))
        self.now = self.enterContext(patch("network.arp_listener.monotonic", return_value=100.0))
        self.enterContext(patch("network.tap_listener.monotonic", new=self.now))
        self.wall = self.enterContext(patch("network.arp_listener.time",
            side_effect=lambda: 1800000000.0 + self.now.return_value - 100))
        self.worker = ArpListener("device-id")
        for target in ("network.adapters.send", "network.adapters.find", "network.adapters.open_ethernet",
                       "socket.gethostbyaddr", "socket.getaddrinfo", "socket.socket"):
            forbidden = self.enterContext(patch(target, side_effect=AssertionError(target)))
            self.addCleanup(forbidden.assert_not_called)

    def test_exact_selection_no_sends_no_dns_and_no_ip_lease_required(self):
        def ready(*_):
            self.now.return_value += 1
            if self.now.return_value >= 103:
                self.worker.stop()
            return [self.sock]
        self.sock.select.side_effect = ready
        self.read.side_effect = [[(frame(), 42, 1800000000.75)], [(frame(mac=B), 42, 101.8)]]
        self.drop.side_effect = [3, 4, 6]
        self.worker._run()
        self.lookup.assert_called_once_with("device-id")
        self.open.assert_called_once_with(self.a, ARP_FILTER)
        self.sock.close.assert_called_once()
        self.assertEqual(self.read.call_count, 2)
        self.read.assert_called_with(self.sock, prefix=50)
        self.now.return_value += 100
        r = self.worker.report()
        self.assertEqual((r.elapsed, r.drops, r.interface), (3, 3, "wired"))
        self.assertEqual([e.at for e in r.events], [101.8, 100.75])
        self.assertIsNone(r.traffic)
        self.assertFalse(r.conflicts)  # Local drops break the inference window.

    def test_opt_in_traffic_shares_one_passive_handle_and_arp_evidence(self):
        self.worker = ArpListener("device-id", traffic=Thresholds())

        def ready(*_):
            self.now.return_value += 0.5
            if self.now.return_value >= 102.5:
                self.worker.stop()
            return [self.sock]

        self.sock.select.side_effect = ready
        self.read.side_effect = [
            [(frame(tags=DOUBLE), 64, 100.4), (bytes(50), 1500, 100.4)],
            [(frame(mac=B, tags=DOUBLE), 64, 100.9)],
            [(frame(dest="01:00:5e:00:00:01"), 128, 101.5)],
            [(bytes(50), 300, 102)],
        ]
        self.worker._run()
        self.open.assert_called_once_with(self.a, VISIBLE_FILTER)
        self.sock.close.assert_called_once()
        self.read.assert_called_with(self.sock, prefix=50)
        r = self.worker.report()
        self.assertEqual((r.requests, r.malformed, len(r.conflicts)), (3, 0, 1))
        self.assertEqual([row.size for row in r.traffic.windows[0].readings], [64, 0, 1500])
        self.assertEqual([row.size for row in r.traffic.windows[1].readings], [64, 128, 0])
        self.assertEqual(r.traffic.partial.readings[2].size, 300)
        self.assertEqual(r.traffic.incomplete, 0)

    def test_opt_in_traffic_discarded_on_identity_change(self):
        self.worker = ArpListener("device-id", traffic=Thresholds())
        self.snap.side_effect = [self.link, self.link, replace(self.link, name="replacement")]
        self.sock.select.return_value = [self.sock]
        self.now.side_effect = [100, 100.1, 100.1, 100.1, 101.2, 101.3]
        self.read.return_value = [(frame(), 64, 100.1)]
        self.worker._run()
        self.assertIsNone(self.worker.report())
        self.sock.close.assert_called_once()

    def test_cached_and_selected_identity_checked_before_and_after_open(self):
        self.a.mac = A
        self.snap.return_value = replace(self.link, mac=B)
        self.worker._run()
        self.open.assert_not_called()
        self.a.mac = B  # Cache refreshed by another tool since picker selection.
        ArpListener("device-id", (A, None))._run()
        self.open.assert_not_called()
        self.a.mac = A
        self.snap.side_effect = [self.link, replace(self.link, mac=B)]
        other = ArpListener("device-id")
        other._run()
        self.sock.close.assert_called_once()
        self.sock.select.assert_not_called()
        self.assertIsNone(other.report())

    @unittest.skipUnless(sys.platform == "darwin", "BSD identity")
    def test_hidden_mac_uses_native_index(self):
        self.a.index = 7
        self.a.mac = "02:00:00:00:00:00"
        with patch("socket.if_nametoindex", side_effect=[7, 8]):
            self.worker._run()
        self.sock.select.assert_not_called()
        self.sock.close.assert_called_once()

    def test_worker_compares_capture_times_even_after_buffering(self):
        for gap, first, second, warning in ((60.25, 1, 0, False), (59.75, 0, 1.25, True),
                                             (60, 1, 1, True), (60.01, 0, 2, False)):
            worker = ArpListener("device-id")
            self.now.return_value = 100
            def ready(*_):
                self.now.return_value = next(clock)
                return [self.sock]
            clock = iter([101 + first, 101 + gap + second])
            self.sock.select.side_effect = ready
            self.read.side_effect = [[(frame(), 42, 1800000001)], [(frame(B), 42, 1800000001 + gap)]]
            worker._run()
            report = worker.report()
            self.assertEqual(bool(report.conflicts), warning)
            self.assertAlmostEqual(report.events[0].at, 101 + gap, places=5)
            self.assertFalse(any(e.estimated for e in report.events))

    def test_clock_change_and_absent_stamp_do_not_create_claims(self):
        for stamp, wall in ((None, 1003), (1001, 1006), (999, 1003), (1004, 1003)):
            self.assertEqual(Clock(100, 1000).place(stamp, 103, wall), (103, True))
        data = Observations("fixture", 100, 1000)
        data.add(decode(frame()), 101)
        data.add(decode(frame(B)), 102, estimated=True)
        data.add(decode(frame(B)), 103)
        self.assertFalse(data.report(104, 0).conflicts)
        self.assertIn("Receipt estimate", redacted_csv(data.report(104, 0)))

    def test_clocks_that_drift_apart_keep_finding_duplicates(self):
        # A hardware address moves between two cards every 20 seconds for two hours.
        for rate in (-50e-6, -4.5e-6, 4.5e-6, 50e-6):
            for follows_wall in (True, False):
                with self.subTest(rate=rate, follows_wall=follows_wall):
                    clock, data = Clock(100, 1000, not follows_wall), Observations("fixture", 100, 1000)
                    for second in range(1, 7200):
                        wall = 1000 + second * (1 + rate)
                        self.assertFalse(clock.align(100 + second, wall))
                        if second % 20:
                            continue
                        captured = wall if follows_wall else 1000 + second
                        at, estimated = clock.place(captured, 100.0003 + second, wall + 0.0003)
                        self.assertFalse(estimated)
                        self.assertAlmostEqual(at, 100 + second, places=3)
                        data.add(decode(frame(mac=(A, B)[second // 20 % 2])), at, estimated=estimated)
                    latest, = data.report(7300, 0).conflicts
                    self.assertAlmostEqual(latest.second_at, 7280, places=3)

    def test_capture_time_is_found_again_after_the_wall_clock_is_set(self):
        for change in (-3600, -5, -0.15, 0.15, 5, 3600):
            for follows_wall in (True, False):
                with self.subTest(change=change, follows_wall=follows_wall):
                    clock = Clock(100, 1000, not follows_wall)
                    self.assertEqual(clock.place(1010, 110.5, 1010.5), (110, False))
                    # This one was captured before the change was noticed.
                    self.assertEqual(clock.place(1019, 120, 1020 + change), (120, True))
                    for second in (21, 40, 4000):
                        at, estimated = clock.place(1000 + second + (change if follows_wall else 0),
                                                    100.05 + second, 1000.05 + second + change)
                        self.assertFalse(estimated)
                        self.assertAlmostEqual(at, 100 + second)

    def test_claims_on_each_side_of_a_clock_change_are_not_compared(self):
        # A Mac's monotonic clock stops in sleep, so an hour can look like a second.
        for quiet in (True, False):
            with self.subTest(quiet=quiet):
                worker = ArpListener("device-id")
                self.now.return_value, slept = 100, 0
                self.wall.side_effect = lambda: 1800000000.0 + self.now.return_value - 100 + slept

                def ready(*_):
                    nonlocal slept
                    self.now.return_value += 1.5 if quiet else 0.4
                    if self.now.return_value > (104 if quiet else 101):
                        worker.stop()
                    slept = 3600 * (self.now.return_value > 101)
                    return [self.sock]

                def captured(*_, **__):
                    mac = B if slept else A
                    return [(frame(mac=mac), 42, self.wall())]

                self.sock.select.side_effect = ready
                self.read.side_effect = captured
                worker._run()
                report = worker.report()
                self.assertGreaterEqual(report.requests, 2)
                self.assertFalse(report.conflicts)

    def test_slow_identity_check_does_not_look_like_a_clock_change(self):
        def slow(_):
            if self.sock.select.called:
                self.now.return_value += 0.6
            return self.link

        def ready(*_):
            self.now.return_value += 0.5
            if self.now.return_value > 110:
                self.worker.stop()
            return [self.sock]

        def captured(*_, **__):
            for mac in (A, B):
                self.now.return_value += 0.3
                yield frame(mac=mac), 42, self.wall()

        self.snap.side_effect = slow
        self.sock.select.side_effect = ready
        self.read.side_effect = captured
        self.worker._run()
        report = self.worker.report()
        self.assertFalse(any(e.estimated for e in report.events))
        self.assertTrue(report.conflicts)

    def test_storm_faster_than_the_capture_is_still_flagged(self):
        self.worker = ArpListener("device-id", traffic=Thresholds(pps=100, bps=0, share=0, minimum=2, seconds=3))

        def ready(*_):
            self.now.return_value += 0.5
            if self.now.return_value > 105:
                self.worker.stop()
            return [self.sock]

        self.sock.select.side_effect = ready
        self.read.side_effect = lambda *_, **__: [(frame(), 60, None)] * 100
        self.drop.side_effect = count(0, 5000)
        self.worker._run()
        traffic = self.worker.report().traffic
        self.assertEqual(traffic.incomplete, len(traffic.windows))
        storm, = traffic.incidents
        self.assertEqual((storm.kind, storm.start, storm.quality), ("Broadcast", 100, "5,000 local drops"))
        self.assertIsNone(storm.end)
        self.assertFalse(storm.interrupted)

    def test_link_loss_and_replacement_end_capture_even_when_quiet(self):
        for change in (replace(self.link, up=False), Snapshot(), replace(self.link, mac=B),
                       replace(self.link, name="another")):
            worker = ArpListener("device-id")
            self.sock.reset_mock()
            self.snap.side_effect = [self.link, change]
            self.sock.select.side_effect = lambda *_: setattr(self.now, "return_value", self.now.return_value + 2)
            worker._run()
            self.assertFalse(worker.running)
            self.assertIn("adapter", worker.message)
            self.sock.close.assert_called_once()

    def test_capture_error_and_wrong_adapter_fail_closed(self):
        self.snap.return_value = replace(self.link, name="other")
        self.worker._run()
        self.open.assert_not_called()
        self.assertFalse(self.worker.running)
        self.snap.return_value = self.link
        worker = ArpListener("device-id")
        self.sock.select.side_effect = PermissionError("no capture access")
        worker._run()
        self.assertTrue(worker.message)
        self.assertFalse(worker.running)
        self.sock.close.assert_called_once()

    def test_stop_while_opening_closes_late_handle(self):
        entered, resume = Event(), Event()
        def delayed(*_):
            entered.set()
            resume.wait(2)
            return self.sock
        self.open.side_effect = delayed
        self.worker.start()
        try:
            self.assertTrue(entered.wait(1))
            self.worker.stop()
            self.assertTrue(self.worker.closing)
        finally:
            resume.set()
            self.worker.wait(2)
        self.sock.close.assert_called_once()
        self.sock.select.assert_not_called()
        self.assertFalse(self.worker.closing)
        self.assertIsNone(self.worker.report())

    def test_stop_inside_batch_discards_remaining_packets(self):
        def frames():
            yield frame(), 42, None
            self.worker.stop()
            yield frame(B), 42, None
        self.sock.select.return_value = [self.sock]
        self.read.return_value = frames()
        self.worker._run()
        self.assertEqual(self.worker.report().requests, 1)
        self.assertIsNone(self.worker.report().drops)  # Stopped before the second sample.
        self.sock.close.assert_called_once()

    def test_yields_even_across_small_batches_and_stops_under_load(self):
        batches = [[(frame(), 42, None)] * (_TURN // 4) for _ in range(5)]
        self.sock.select.side_effect = [[self.sock]] * len(batches)
        self.read.side_effect = batches

        def cancel(delay):
            self.worker.stop()
            return True

        with patch.object(self.worker._stop, "wait", side_effect=cancel) as pause:
            self.worker._run()
        pause.assert_called_once_with(0.01)
        self.assertEqual(self.worker.report().requests, _TURN)
        self.assertFalse(self.worker.message)
        self.sock.close.assert_called_once()

    def test_counter_reset_is_not_zero_drops(self):
        self.drop.side_effect = [6, 2]
        self.sock.select.side_effect = [[], OSError("lost")]
        self.now.side_effect = [100, 102, 102, 102, 103, 103, 103]
        self.worker._run()
        self.assertIsNone(self.worker.report().drops)
        self.sock.close.assert_called_once()
