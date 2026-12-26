"""Passive stream watch on a simulated adapter and clock. No live traffic."""

import unittest
from unittest.mock import Mock, patch

import test_tap as fixtures
from network import tap_checks
from network.flow_path import Snapshot
from network.tap_checks import PortScan, StreamCheck, StreamWatch
from test_tap import HOST, MAC, PretendSocket, rtp


class WatchTests(unittest.TestCase):
    GROUP = "239.69.1.20"
    stream = fixtures.CheckTests.stream

    def setUp(self):
        self.link = Snapshot("en7", (HOST,), True, mac=MAC)
        self.snapshot = self.enterContext(patch.object(tap_checks, "snapshot", return_value=self.link))

    def play(self, check, sock, drops=lambda now: 0):
        with patch.object(tap_checks.adapters, "missed", side_effect=lambda _: drops(sock.now)):
            result = fixtures.CheckTests.run_with(self, check, sock)
        self.assertEqual(sock.sent, [])
        return result

    def test_watch_only_measures_traffic_already_arriving(self):
        for frames in ([], [(0.1, rtp(1, port=5005))], [(0.1, rtp(1, vlan=12))],
                       [(0.1, rtp(1, group="239.69.1.21"))], [(1.1, rtp(1))]):
            watch = StreamWatch("en7", self.GROUP, 5004, 0)
            sock = PretendSocket(frames)
            found = self.play(watch, sock)
            self.assertEqual((sock.now, found.card.value), (1, "Nothing arrived"))
            self.assertIsNone(watch.track)

    def test_two_minutes_after_probe_publishes_live_priority_and_finishes(self):
        watch = StreamWatch("en7", self.GROUP, vlan=12)
        sock = PretendSocket(self.stream(0, 122, every=0.1, vlan=12), until=123)
        seen, select = [], sock.select

        def sample(sockets, seconds):
            view = watch.view()
            if view.priorities and (not seen or seen[-1] is not view.priorities):
                seen.append(view.priorities)
            return select(sockets, seconds)

        sock.select = sample
        found = self.play(watch, sock)
        self.assertEqual(found.card.value, "Arriving cleanly")
        self.assertEqual((watch.track.started, watch.track.ended), (1, 121))
        self.assertEqual(watch.track.kind, "watch")
        self.assertIn("239.69.1.20:5004", watch.track.target)
        self.assertIn("VLAN 12", watch.track.target)
        self.assertGreater(len(seen), 80)
        self.assertLessEqual(len(seen), 120)
        self.assertEqual(watch.measured.priorities(), found.priorities)
        self.assertLess(seen[0][0].counts[0][1], found.priorities[0].counts[0][1])

    def test_blank_vlan_refuses_an_ambiguous_probe_or_later_cross_over(self):
        for when in (0.5, 2.5):
            sock = PretendSocket([(0, rtp(1, vlan=12)), (when, rtp(2, vlan=13))])
            found = self.play(StreamWatch("en7", self.GROUP), sock)
            self.assertEqual(found.card.value, "Choose a VLAN")
            self.assertFalse(found.priorities)
            self.assertLess(sock.now, 3)

    def test_other_port_cannot_mask_initial_or_trailing_silence(self):
        watch = StreamWatch("en7", self.GROUP)
        watch.MEASURE = 5
        frames = self.stream(0, 1) + self.stream(2.5, 3) + self.stream(0, 7, every=0.1, port=5005)
        found = self.play(watch, PretendSocket(frames))
        self.assertEqual(found.card.value, "The stream was interrupted")
        events = [e.kind for e in watch.track.events if e.kind in ("silence", "resume")]
        self.assertEqual(events, ["silence", "resume", "silence"])
        self.assertEqual(found.priorities[0].port, 5004)

    def test_quiet_socket_still_reports_drops_from_this_measurement_only(self):
        watch = StreamWatch("en7", self.GROUP)
        watch.MEASURE = 4
        sock = PretendSocket([(0.1, rtp(1))])
        found = self.play(watch, sock, lambda now: 15 if now < 2 else 18)
        self.assertEqual((found.card.value, watch.track.drops), ("PiNT could not keep up", 3))
        event, = (e for e in watch.track.events if e.kind == "drops")
        self.assertEqual(event.count, 3)
        self.assertLessEqual(event.at, 2.6)

    def test_missing_or_reset_drop_counter_is_unknown(self):
        for drops in (lambda now: None, lambda now: 100 if now < 2 else 1):
            watch = StreamWatch("en7", self.GROUP)
            watch.MEASURE = 4
            self.play(watch, PretendSocket(self.stream(0, 6)), drops)
            self.assertIsNone(watch.track.drops)
            watch.journal.mark(3)
            incident, = watch.journal.incidents(20)
            self.assertIn("local drop count unavailable", incident.text())

    def test_local_capture_drops_override_missing_rtp_numbers(self):
        watch = StreamWatch("en7", self.GROUP)
        watch.MEASURE = 4
        frames = self.stream(0, 6, skip=lambda n: n == 40)
        found = self.play(watch, PretendSocket(frames), lambda now: 3 if now >= 2 else 0)
        self.assertEqual(found.card.value, "PiNT could not keep up")
        self.assertIn(("Lost", "Unknown", ""), found.facts)

    def test_counter_reset_after_drops_cannot_make_a_watch_look_clean(self):
        watch = StreamWatch("en7", self.GROUP)
        watch.MEASURE = 4
        sock = PretendSocket(self.stream(0, 6))
        found = self.play(watch, sock, lambda now: 5 if now < 2 else 8 if now < 3 else 0)
        self.assertEqual((watch.track.drops, watch.track.known_drops), (None, 3))
        self.assertEqual(found.card.value, "PiNT could not keep up")

    def test_timestamp_mapping_and_fallback_keep_changes_inside_the_incident(self):
        watch = StreamWatch("en7", self.GROUP)
        watch.MEASURE = 3
        sock = PretendSocket([(0, rtp(0)), (1.1, rtp(1)), (1.5, rtp(2, tos=0)),
                              (2.0, rtp(3)), (2.5, rtp(4, tos=0))])
        receive = sock.recv_raw
        stamps = iter([100000, 100001.08, 100001.45, 0, 99999])  # Missing and corrected clock.
        sock.recv_raw = lambda: (*receive()[:2], next(stamps))
        with patch.object(tap_checks, "time", side_effect=lambda: 100000 + sock.now):
            found = self.play(watch, sock)
        self.assertEqual(found.priorities[0].changes, 3)
        changes = [round(e.at, 2) for e in watch.track.events if e.kind == "dscp"]
        self.assertEqual(changes, [1.45, 2.0, 2.5])

    def test_stop_keeps_the_timeline_without_a_completed_result(self):
        for stop_at in (0.5, 4):
            watch = StreamWatch("en7", self.GROUP)
            sock = PretendSocket(self.stream(0, 1), until=stop_at, at_end=watch.stop)
            found = self.play(watch, sock)
            self.assertEqual((found.card.value, found.facts, watch.measured), ("Stopped", (), None))
            if stop_at > 1:
                self.assertEqual(watch.track.ended, stop_at)
                self.assertIn("silence", [event.kind for event in watch.track.events])

    def test_link_change_ends_watch_even_if_no_more_frames_arrive(self):
        for change in (Snapshot("en7", (HOST,), False, mac=MAC), Snapshot("en7", ("192.0.2.8",), True, mac=MAC)):
            self.snapshot.side_effect = [self.link, change]
            watch = StreamWatch("en7", self.GROUP)
            sock = PretendSocket([(0.1, rtp(1))])
            found = self.play(watch, sock)
            self.assertIn("link or changed address", found.card.note)
            self.assertEqual((watch.track.ended, watch.measured), (3, None))

    def test_busy_group_stops_during_probe_or_measurement(self):
        for when in (0.1, 1.1):
            watch = StreamWatch("en7", self.GROUP)
            watch.FRAME_LIMIT = 4
            sock = PretendSocket([(0, rtp(1))] + [(when, rtp(i, port=5005)) for i in range(5)])
            found = self.play(watch, sock)
            self.assertIn("frames in one second", found.card.note)
            self.assertIsNone(watch.measured)

    def test_empty_ready_reads_back_off(self):
        watch, sock = StreamWatch("en7", self.GROUP), PretendSocket()
        select = sock.select
        spurious = iter([True])
        sock.select = lambda *args: [sock] if next(spurious, False) else select(*args)
        sock.recv_raw = lambda: (None, None, None)
        watch._stop.wait = Mock()
        self.play(watch, sock)
        watch._stop.wait.assert_called_once_with(0.02)

    def test_scan_and_short_check_keep_their_own_coverage(self):
        for check, kind, start, end in ((PortScan("en7"), "scan", 0, 5),
                                         (StreamCheck("en7", self.GROUP), "check", 1.5, 11.5)):
            self.play(check, PretendSocket(self.stream(0, 15), until=16))
            self.assertEqual((check.track.kind, check.track.started, check.track.ended), (kind, start, end))
            self.assertEqual(check.measured is None, kind == "scan")
