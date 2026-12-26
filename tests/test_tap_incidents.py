"""Synthetic clocks, queries and stream packets on a single monotonic incident timeline."""

from dataclasses import replace
import unittest
from unittest.mock import Mock, patch

from gui.flow_tab import FlowTab
from network.tap_checks import PortScan, StreamCheck, StreamWatch
from network.tap_incidents import Journal
from network.tap_state import TapState
from network.tap_streams import Meter
from test_tap import A1, B1, BOX, DESK, parse, query, rtp, sync
from test_tap_ui import PageTest
import test_tap as fixtures


def incident(journal, link, when=100):
    listener = journal.begin("listen", link, when - 14, 0)
    state = TapState(listener.started, track=listener)
    for n in range(96):
        t = when - 14 + n / 4
        if n != 55:
            state.add(parse(sync(BOX, A1, number=n, vlan=12, tos=0 if n == 54 else 224)), t, t)
        if n == 53:
            state.add(parse(query("10.20.0.1", vlan=12)), t)
        if n == 60:
            state.add(parse(sync(DESK, B1, vlan=12)), t, t)
    listener.finish(when + 10)
    meter = Meter(5004, 12)
    meter.track = journal.begin("watch", link, when - 4, 0, "239.69.1.20:5004 on VLAN 12")
    for n in range(80):
        t = when - 4 + n / 10
        if n == 40:
            journal.mark(t, link)
        if 40 <= n < 53:
            continue
        data = rtp(n, tos=0 if 30 <= n < 55 else 184, vlan=12)
        meter.add(data, len(data), t)
    meter.track.finish(when + 4)
    return journal.incidents(when + 10)[0]


class IncidentTests(unittest.TestCase):
    link = fixtures.ListenerTests.link

    def test_packet_either_side_of_window_edge_preserves_loss_evidence(self):
        for end in (1.01, 1.10, 1.20):
            journal = Journal()
            meter = Meter(5004)
            meter.track = journal.begin("watch", self.link, 0, 0)
            for number, when in ((1, 0.90), (3, end)):
                frame = rtp(number)
                meter.add(frame, len(frame), when)
            meter.track.finish(end + 0.05)
            journal.mark(11, self.link)
            result, = journal.incidents(21)
            self.assertIn("1 missing RTP", result.text())
            self.assertNotIn("no stream evidence", result.text())
            self.assertNotIn("packet loss unavailable", result.text())

    def test_samples_just_outside_the_window_do_not_count_as_coverage(self):
        journal = Journal()
        watch = journal.begin("watch", self.link, 0, 0)
        watch.observed(1.05, True)
        watch.observed(1.18, False)
        journal.mark(11.1, self.link)
        journal.mark(11.2, self.link)
        watch.observed(21.21, True)
        later, earlier = journal.incidents(22)
        self.assertIn("no stream evidence", later.text())
        self.assertIn("packet loss unavailable", earlier.text())

    def test_correlated_evidence_around_mark(self):
        result = incident(Journal(), self.link)
        events = [(e.at, e.kind) for _, e in result.events]
        self.assertEqual(events, sorted(events, key=lambda row: row[0]))
        self.assertIn((-1, "dscp"), events)
        self.assertIn((1.5, "dscp"), events)
        self.assertIn((-0.5, "clock_mark"), events)
        self.assertIn((-0.75, "query"), events)
        self.assertIn((0, "sync"), events)
        self.assertIn((1, "leader"), events)
        self.assertIn("13 missing RTP numbers", result.text())
        self.assertIn("1.4 s between packets", result.text())
        self.assertIn("Next check", result.text(brief=True))
        self.assertTrue(all(-10 <= stamp <= 10 for stamp, kind in events))

    def test_av_windows_clip_to_the_listener_and_each_dropout(self):
        journal = Journal()
        journal.av_period(True, 4)
        listener = journal.begin("listen", self.link, 12, None)
        journal.mark(15, self.link)
        self.assertEqual(journal.incidents(16)[0].av_periods, ((-3, 1),))
        journal.av_period(False, 18)
        journal.av_period(False, 19)
        journal.av_period(True, 22)
        journal.av_period(True, 23)
        listener.finish(28)
        journal.av_period(False, 35)
        self.assertEqual(listener.av_periods(50), ((0, 6), (10, 16)))
        result, = journal.incidents(36)
        self.assertEqual(result.av_periods, ((-3, 3), (7, 10)))
        for text in (result.text(), result.text(brief=True), result.text(redacted=True)):
            self.assertIn("Synthetic AV test", text)
            self.assertIn("-3.000 to +3.000 s, +7.000 to +10.000 s from dropout mark", text)
        journal.mark(40, self.link)
        self.assertNotIn("Synthetic AV test", journal.incidents(46)[0].text())
        self.assertFalse(journal.begin("listen", self.link, 46, 0).av_periods(70))

    def test_one_link_only_and_missing_coverage(self):
        journal = Journal()
        other = journal.begin("listen", replace(self.link, name="en8"), 30, 0)
        other.add(34, "query", "Other port")
        journal.begin("watch", self.link, 31, None, "one stream")
        journal.mark(35, self.link)
        msg = journal.incidents(37)[0].text()
        self.assertIn("listener inactive", msg)
        self.assertIn("local drop count unavailable", msg)
        self.assertIn("no stream evidence", msg)
        self.assertIn("excluded", msg)
        self.assertNotIn("Other port", msg)
        self.assertIn("open for 8.0 s", msg)

    def test_drop_counters_local_and_coverage_per_socket(self):
        journal = Journal()
        control = journal.begin("listen", self.link, 0, 0)
        media = journal.begin("watch", self.link, 10, 40)
        self.assertEqual(media.poll(11, 45), 5)
        journal.mark(12, self.link)
        media.add(13, "loss", "Missing RTP numbers")
        media.poll(14, 2)
        self.assertEqual((control.drops, media.known_drops, media.drops), (0, 5, None))
        first = journal.incidents(22)[0]
        self.assertIn("Network loss cannot be confirmed", first.text())
        self.assertIn("5 local capture drops", first.text())
        self.assertIn("drop count unavailable", first.text())
        media.poll(23, 3)
        self.assertEqual(journal.incidents(30)[0], first)

    def test_rapid_changes_cannot_erase_local_drop_warning(self):
        journal = Journal()
        watch = journal.begin("watch", self.link, 0, 0)
        journal.mark(10, self.link)
        watch.poll(1, 1)
        for n in range(320):
            watch.add(2 + n / 20, "dscp", "Change")
        watch.add(19, "loss", "Missing packet")
        result, = journal.incidents(20)
        self.assertIn("Local capture dropped packets", result.text(brief=True))
        self.assertIn("Some events omitted", result.text())

    def test_bounded_history_before_and_after_mark(self):
        journal = Journal()
        control = journal.begin("listen", self.link, 0, 0)
        for i in range(7):
            journal.mark(100 + i, self.link)
        for n in range(650):
            control.add(n / 6, "query", str(n))
        self.assertLessEqual(len(control.events), 512)
        results = journal.incidents(120)
        self.assertEqual(len(results), 5)
        self.assertTrue(all(-10 <= e.at <= 10 for result in results for _, e in result.events))
        self.assertTrue(all(len(result.events) <= 256 for result in results))

    def test_redacted_incident_excludes_timestamps_and_identifiers(self):
        result = incident(Journal(), self.link)
        text = result.text(redacted=True)
        self.assertIn("Media DSCP changed", text)
        self.assertIn("Missing RTP numbers (13)", text)
        for original in (BOX, DESK, "VLAN 12", "239.69.", "10.20.", "00:1d", result.stamp):
            self.assertNotIn(original, text)

    def test_no_capture_timestamps_and_duplicates_do_not_break_sync_measurement(self):
        for times in ([n / 4 for n in range(30)], [1] * 30):
            state = TapState(0)
            for n, now in enumerate(times):
                state.add(parse(sync(BOX, A1, number=n)), now)
            self.assertIn(state.view(8).delivery.value, ("Measuring", "Steady"))

    def test_real_listener_loop_records_local_drops_and_suppresses_missing_sync(self):
        journal = Journal()
        frames = [(n / 4, sync(BOX, A1, number=n)) for n in range(36) if n != 12]
        sock = fixtures.PretendSocket(frames, until=9)
        worker = fixtures.Listener("en7")
        worker.journal = journal
        sock.at_end = worker.stop
        with patch.object(worker, "_open", return_value=(self.link, sock)), patch(
                "network.tap_listener.monotonic", side_effect=lambda: sock.now), patch(
                "network.tap_listener.adapters.missed", side_effect=lambda _: int(sock.now >= 3)), patch(
                "network.tap_listener.snapshot"), patch("network.tap_listener.sources", return_value=(self.link.address,)):
            worker._run()
        journal.mark(4, self.link)
        text = journal.incidents(14)[0].text()
        self.assertIn("local capture drops", text)
        self.assertNotIn("missed Sync", text)

    def test_late_packets_are_reported_as_repairs(self):
        journal = Journal()
        meter = Meter()
        meter.track = journal.begin("check", self.link, 1, 0)
        for i, n in enumerate((1, 3, 2, 2)):
            data = rtp(n)
            meter.add(data, len(data), 1 + i / 20)
        journal.mark(1, self.link)
        kinds = [e.kind for _, e in journal.incidents(12)[0].events]
        self.assertEqual(kinds, ["first", "loss", "repair"])
        self.assertEqual(meter.main[1].lost, 0)


class IncidentUiTests(PageTest):
    def test_mark_alone_never_starts_a_worker_or_joins_a_group(self):
        self.tab._mark()
        self.make.assert_not_called()
        self.assertFalse(self.tab.busy)
        self.assertIn("inactive", self.tab._timeline.text)
        self.tab._copy()
        self.assertIn("No evidence", self.root.clipboard_append.call_args.args[0])
        self.tab.on_interface_changed()
        self.assertFalse(self.tab._incidents)

    def test_live_av_and_stream_operations_exclude_each_other_in_both_orders(self):
        flow = FlowTab.__new__(FlowTab)
        flow._tap_checking, flow._say = lambda: self.tab.checking, Mock()
        self.tab._address.text = "239.69.1.20"
        for cls, action in ((StreamCheck, self.tab._check_stream), (StreamWatch, self.tab._watch_stream),
                            (PortScan, self.tab._scan_port)):
            with self.subTest(worker=cls.__name__), patch.object(cls, "start") as start:
                self.state.flow_busy = True
                self.tab.av_period(True)
                action()
                start.assert_not_called()
                self.assertEqual(self.tab._found[1].cget("text"), "Wait for PiNT Flow")
                self.tab.av_period(False)
                self.state.flow_busy = False
                action()
                start.assert_called_once()
                self.assertTrue(flow._tap_conflict())
                with patch.object(cls, "closing", True):
                    self.tab._stop_check()
                    self.assertTrue(flow._tap_conflict())
                self.assertFalse(flow._tap_conflict())

    def test_passive_watch_uses_same_guards_and_stop(self):
        self.tab._address.text = "232.1.1.2"
        self.tab._watch_stream()
        self.assertIn("source-specific", self.tab._found[2].cget("text"))
        self.tab._address.text = "239.69.1.20:5004"
        self.tab._vlan.text = "Untagged"
        with patch.object(StreamWatch, "start") as start:
            self.state.flow_busy = True
            self.tab._watch_stream()
            start.assert_not_called()
            self.state.flow_busy = False
            self.tab._watch_stream()
            start.assert_called_once()
            self.assertTrue(self.tab.checking)
            self.assertEqual((self.tab._check.port, self.tab._check.vlan), (5004, 0))
            self.tab._mark()
            self.assertTrue(self.tab.checking)
            self.tab._watch_stream()
            self.assertFalse(self.tab.checking)
            self.make.assert_not_called()

    def test_watch_cannot_extend_a_check_or_race_its_leave(self):
        self.tab._address.text = "239.69.1.20"
        with patch.object(StreamCheck, "start"), patch.object(StreamWatch, "start") as watch:
            self.tab._check_stream()
            check = self.tab._check
            self.tab._watch_stream()
            self.assertTrue(check.running)
            check.stop()
            with patch.object(StreamCheck, "closing", True):
                self.tab._watch_stream()
                self.assertTrue(self.tab.checking)
                self.tab.on_interface_changed()
                self.tab._watch_stream()
                watch.assert_not_called()
                self.assertIs(self.tab._closing, check)
            self.tab._tick()
            self.assertIsNone(self.tab._closing)
            self.assertFalse(self.tab.checking)
