"""Synthetic headers, clocks and local metadata only."""

from dataclasses import replace
import unittest

from network.arp_events import Observations, decode, redacted_csv
from network.listener_traffic import (CLOSED_LIMIT, HISTORY, SOURCE_LIMIT, TOP,
                                      Thresholds, Traffic, protocol)
from test_arp_listener import A, B, DOUBLE, IP, frame


BROADCAST = frame()
MULTICAST = frame(dest="01:00:5e:01:02:03", tags=DOUBLE)
OTHER = frame(dest=B, opcode=2)
LIMITS = Thresholds(pps=10, bps=0, share=0, minimum=2, seconds=3)


class TrafficTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.data = Traffic(self.now, LIMITS)

    def window(self, broadcast=0, multicast=0, other=0, *, duration=1, drops=0, reset=False):
        for data, count in zip((BROADCAST, MULTICAST, OTHER), (broadcast, multicast, other)):
            for _ in range(count):
                self.data.add(data, 100)
        self.now += duration
        self.data.sample(self.now, drops, reset=reset)
        return self.data.report(self.now)

    def test_elapsed_rates_and_shares_use_original_bytes_once(self):
        w = self.window(6, 3, 3, duration=1.5).windows[-1]
        self.assertEqual([r.packets for r in w.readings], [6, 3, 3])
        self.assertEqual([r.share for r in w.readings], [50, 25, 25])
        self.assertEqual([r.pps for r in w.readings], [4, 2, 2])
        self.assertEqual([r.bps for r in w.readings], [3200, 1600, 1600])
        self.assertEqual(w.readings[1].protocols, (("ARP", 3, 300),))
        self.assertEqual(w.readings[0].sources, ((A, 6, 600),))
        self.assertEqual([r.share for r in self.window().windows[-1].readings], [None] * 3)

    def test_header_boundaries_and_protocols(self):
        for end in range(22):
            self.assertEqual(protocol(MULTICAST[:end]), "Short header")
        self.assertEqual(protocol(MULTICAST[:20] + b"\x81\x00"), "More VLAN tags")
        for code, name in ((0x88cc, "LLDP"), (0x88f7, "PTP"), (0x88b5, "Other Ethernet"), (30, "802.3")):
            self.assertEqual(protocol(BROADCAST[:12] + code.to_bytes(2, "big")), name)
        ipv4 = b"\x08\x00\x45\x00\x00\x1c" + bytes(5) + b"\x11" + bytes(10)
        ipv6 = b"\x86\xdd\x60" + bytes(3) + b"\x00\x14\x06"
        for packet, expected in ((ipv4, "UDP"), (ipv6, "TCP"), (b"\x08\x00", "IPv4"), (b"\x86\xdd", "IPv6")):
            self.assertEqual(protocol(MULTICAST[:20] + packet, 96), expected)
        self.assertEqual(protocol(MULTICAST[:20] + ipv4), "IPv4")
        self.assertEqual(protocol(MULTICAST[:20] + ipv6), "IPv6")
        for data in (b"", b"\xff", b"\x01" * 6, MULTICAST[:21]):
            self.data.add(data, None)
        self.data.add(BROADCAST, len(BROADCAST)-1)
        w = self.window().windows[-1]
        self.assertTrue(w.lower_bound)
        self.assertIn("Short header", w.problems)
        self.assertEqual(sum(r.packets for r in w.readings), 5)
        self.assertEqual(w.readings[0].size, len(BROADCAST))

    def test_threshold_bounds(self):
        for settings in (dict(seconds=1), dict(seconds=121), dict(share=101), dict(pps=-1),
                         dict(minimum=1), dict(pps=True), dict(bps=1.1), dict(pps=0, bps=0, share=0)):
            with self.assertRaises(ValueError):
                Thresholds(**settings)

    def test_baseline_excludes_spikes_loss_gaps_and_alerts(self):
        for n in (2, 3, 4):
            self.assertIsNone(self.window(n).windows[-1].readings[0].baseline)
        self.window(100)
        self.window(3, drops=2)
        self.window(8, duration=6)
        self.window(4, drops=None)
        self.window(5, drops=None, reset=True)
        r = self.window(12)
        self.assertEqual(r.windows[-1].readings[0].baseline, 3)
        self.assertEqual(r.incomplete, 4)
        self.assertIn("Timing gap", r.windows[-4].quality)
        self.assertIn("reset", r.windows[-2].quality)
        self.assertFalse(r.incidents)
        self.window(12)
        self.assertEqual(self.window(12).incidents[0].reading.baseline, 3)
        self.assertEqual(self.window().windows[-1].readings[0].baseline, 3)

    def test_single_burst_sparse_background_and_busy_unicast_do_not_alert(self):
        for i in range(10):
            self.assertFalse(self.window(100 if i % 3 == 0 else 1, other=100).incidents)
        self.data = Traffic(self.now, replace(LIMITS, share=40, pps=0))
        for _ in range(5):
            self.assertFalse(self.window(1).incidents)
        self.data = Traffic(self.now, replace(LIMITS, seconds=2))
        self.assertFalse(self.window(40, duration=2.2).incidents)

    def test_percentage_and_bit_rate_trigger_independently(self):
        self.data = Traffic(self.now, Thresholds(pps=0, bps=8000, share=50, minimum=3, seconds=2))
        self.window(3, 1, 2)
        self.assertEqual(self.window(3, 1, 2).incidents[0].reason, "50 % of packets")
        self.window(0, 10, 20)
        new, old = self.window(0, 10, 20).incidents
        self.assertEqual((new.kind, new.reason), ("Multicast", "8,000 bits/s"))
        self.assertEqual(old.end, self.now)

    def test_sustained_incident_requires_clean_hysteretic_recovery(self):
        self.window(20)
        self.window(15)
        self.window(50, duration=3)
        self.window(14)
        self.assertFalse(self.window(12).incidents)
        first, = self.window(10).incidents
        self.assertEqual((first.kind, first.start, first.detected), ("Broadcast", 105, 108))
        for n in (20, 20, 20, 8, 8, 8, 7, 7):
            self.assertEqual(self.window(n).incidents, (first,))
        self.window(0, drops=None)
        self.window()
        self.window()
        self.assertIsNone(self.window(0, duration=10).incidents[0].end)
        self.window()
        self.window()
        event, = self.window().incidents
        self.assertTrue(event.interrupted)
        self.assertEqual(event.end, self.now)
        for _ in range(3):
            latest = self.window(14)
        self.assertEqual(len(latest.incidents), 2)
        self.assertIsNone(latest.incidents[0].end)

    def test_dropped_packets_cannot_hide_a_storm(self):
        for drops, reset, quality in ((1, False, "1 local drops"), (140000, False, "140,000 local drops"),
                                      (None, False, "Drops unknown"), (None, True, "Drop counter reset")):
            with self.subTest(quality=quality):
                start, self.data = self.now, Traffic(self.now, LIMITS)
                for _ in range(2):
                    self.assertFalse(self.window(10, drops=drops, reset=reset).incidents)
                for _ in range(4):
                    r = self.window(10, drops=drops, reset=reset)
                storm, = r.incidents
                self.assertEqual((storm.kind, storm.start, storm.detected, storm.end, storm.reason, storm.quality),
                                 ("Broadcast", start, start + 3, None, "10 packets/s", quality))
                self.assertFalse(storm.interrupted)
                self.assertEqual(r.incomplete, len(r.windows))
                self.assertIsNone(r.windows[-1].readings[0].baseline)

    def test_incomplete_window_below_the_limits_proves_nothing(self):
        self.window(50)
        self.window(50, drops=5)
        self.window(9, drops=5)  # Starts the wait again.
        self.window(50)
        self.assertFalse(self.window(50).incidents)
        self.assertEqual(self.window(50).incidents[0].start, 103)
        for _ in range(8):
            storm, = self.window(drops=5).incidents
        self.assertIsNone(storm.end)
        self.assertTrue(storm.interrupted)
        for n, drops in ((0, 0), (0, 0), (0, 1), (0, 0), (0, 0)):
            self.assertIsNone(self.window(n, drops=drops).incidents[0].end)
        self.assertEqual(self.window().incidents[0].end, self.now)

    def test_share_treats_every_dropped_packet_as_another_class(self):
        for drops, flagged in ((0, True), (20, True), (21, False), (None, False)):
            with self.subTest(drops=drops):
                self.data = Traffic(self.now, Thresholds(pps=0, bps=0, share=50, minimum=2, seconds=2))
                self.window(60, other=40, drops=drops)
                self.assertEqual(bool(self.window(60, other=40, drops=drops).incidents), flagged)

    def test_missing_length_still_counts_packets_but_never_proves_recovery(self):
        for _ in range(3):
            self.data.add(BROADCAST, None)
            r = self.window(50)
        storm, = r.incidents
        self.assertEqual((storm.reason, storm.quality), ("10 packets/s", "Bits/s lower bound"))
        self.assertTrue(r.windows[-1].lower_bound)
        self.assertEqual(r.windows[-1].readings[0].size, 5000 + len(BROADCAST))
        for _ in range(6):
            self.data.add(BROADCAST, None)
            r = self.window()
        self.assertIsNone(r.incidents[0].end)

    def test_multiple_sources_and_exact_remainder(self):
        for i in range(SOURCE_LIMIT + 6):
            data = BROADCAST[:6] + (0x020000000000 + i).to_bytes(6, "big") + BROADCAST[12:]
            self.data.add(data, 60)
        for _ in range(8):
            self.data.add(frame(mac=B), 100)
        row = self.window().windows[-1].readings[0]
        self.assertEqual(row.sources[0], (B, 9, 860))
        self.assertTrue(row.limited)
        self.assertEqual(len(row.sources), TOP + 1)
        self.assertEqual(row.sources[-1].name, "")
        self.assertEqual(sum(s.packets for s in row.sources), row.packets)
        self.assertEqual(sum(s.size for s in row.sources), row.size)
        self.assertFalse(self.window(1).windows[-1].readings[0].limited)

    def test_incidents_and_time_series_are_bounded(self):
        for _ in range(CLOSED_LIMIT + 2):
            for n in (15, 15, 15, 0, 0, 0):
                r = self.window(n)
        self.assertEqual((len(r.windows), len(r.incidents), r.discarded), (HISTORY, CLOSED_LIMIT, 2))
        self.assertTrue(all(i.end is not None for i in r.incidents))

    def test_partial_window_is_separate_and_never_confirms_an_alert(self):
        self.window(12)
        self.window(12)
        for _ in range(20):
            self.data.add(OTHER, 64)
        r = self.data.report(self.now + .5, stopped=True)
        self.assertEqual(len(r.windows), 2)
        self.assertEqual(r.partial.readings[2].pps, 40)
        self.assertIn("Partial", r.partial.quality)
        self.assertFalse(r.incidents)

    def test_redaction_reuses_aliases_and_excludes_payloads(self):
        obs = Observations("PRIVATE-INTERFACE", 100, 1800000000)
        obs.add(decode(BROADCAST), 100.25)
        obs.traffic = self.data
        for _ in range(3):
            self.data.add(frame(mac=B) + b"SECRET-PAYLOAD", 120)
            self.window(10)
        r = obs.report(103, 0)
        self.assertNotIn("SECRET-PAYLOAD", repr(r))
        csv = redacted_csv(r)
        for raw in (A, B, IP, "PRIVATE-INTERFACE", "SECRET-PAYLOAD", "1800000000"):
            self.assertNotIn(raw, csv)
        self.assertIn("Source,MAC-1,10,1000", csv)
        self.assertIn("MAC-1 (10) / MAC-2 (1)", csv)
        self.assertIn("Suspected storm", csv)
        self.assertIn("Quality at detection", csv)
        self.assertEqual(csv, redacted_csv(r))
