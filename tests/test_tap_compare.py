"""Drive the Tap comparison actions with real worker results, fake clocks and local files."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from gui.tap_compare import Comparison
from network import tap_checks, tap_snapshots
from network.flow_path import Snapshot
from network.tap_checks import PortScan, StreamCheck
from network.tap_listener import Listener
from network.tap_state import TapState
from test_tap import A1, BOX, HOST, MAC, PretendSocket, parse, query, rtp, sap, sync
from test_tap_ui import PageTest, Widget
import test_tap as fixtures


class ComparisonActions(PageTest):
    def setUp(self):
        super().setUp()
        self.path = Path(self.enterContext(TemporaryDirectory())) / "local.json"
        self.link = fixtures.ListenerTests.link
        self.enterContext(patch.object(tap_checks, "snapshot", return_value=Snapshot("en7", (HOST,), True, mac=MAC)))
        self.enterContext(patch.object(tap_checks.adapters, "missed", return_value=0))
        self.save_path = self.enterContext(patch("gui.tap_compare.filedialog.asksaveasfilename", return_value=self.path))
        self.enterContext(patch("gui.tap_compare.filedialog.askopenfilename", return_value=self.path))
        panel = self.panel = self.tab._comparison = Comparison.__new__(Comparison)
        panel.parent = None
        panel.capture, panel.share, panel.clear = self.tab._capture, self.tab._redacted, self.tab._clear
        panel.a = panel.b = None
        panel.paired = False
        panel.output, panel.match = Widget(), Widget()
        panel.label, panel.location = Widget("Soundcheck"), Widget("Stage left")

    def listen(self, running=False):
        listener = self.tab._listener = Listener("en7")
        listener.link = self.link
        listener.track = self.tab._journal.begin("listen", self.link, 0, 0)
        state = listener._state = TapState(0, track=listener.track)
        for frame in (query("10.20.0.1"), sap()):
            state.add(parse(frame), 1)
        for n in range(40):
            state.add(parse(sync(BOX, A1, number=n)), n / 4, n / 4)
        if not running:
            with patch("network.tap_listener.monotonic", return_value=10):
                listener.stop()
        return listener

    def check(self, remark=False):
        check = self.tab._media = StreamCheck("en7", "239.69.1.20", 5004, 0)
        frames = [(n / 20, rtp(n, tos=0 if remark and 90 <= n < 130 else 184, session=b"HIDE"))
                  for n in range(240) if not remark or n != 150]
        fixtures.CheckTests.run_with(self, check, PretendSocket(frames, until=15))
        return check

    def test_stopped_retry_keeps_last_complete_scan_and_measurement_until_new_port(self):
        previous = self.check(True)
        scan = self.tab._scan = PortScan("en7")
        fixtures.CheckTests.run_with(self, scan, PretendSocket([(2, rtp(4))]))
        expected = self.tab._capture("A", "Hall")
        for retry in (StreamCheck("en7", previous.group, 5004), PortScan("en7")):
            with patch.object(retry, "start"):
                self.tab._run(retry)
            retry.link = self.link
            self.tab._stop_check()
            self.assertEqual(self.tab._capture("A", "Hall"), expected)
            self.assertEqual(self.tab._check.view().card.value, "Stopped")
        self.tab._clear()
        with self.assertRaisesRegex(ValueError, "No observations"):
            self.tab._capture("B", "Hall")

    def test_stopped_retry_on_different_link_never_reuses_the_old_sample(self):
        previous = self.check()
        retry = StreamCheck("en7", previous.group, 5004)
        with patch.object(retry, "start"):
            self.tab._run(retry)
        retry.link = replace(self.link, name="en8")
        self.tab._stop_check()
        with self.assertRaisesRegex(ValueError, "No observations"):
            self.tab._capture("A", "Hall")

    def test_full_observation_reopens_with_original_times_and_no_payload(self):
        self.listen()
        scan = self.tab._scan = PortScan("en7")
        fixtures.CheckTests.run_with(self, scan, PretendSocket([(2, rtp(4))]))
        check = self.check(True)
        self.panel.save()
        self.assertIsNotNone(self.panel.a, self.panel.output.text)
        self.assertNotIn(b"HIDE", self.path.read_bytes())
        control, survey, media = tap_snapshots.load(self.path).samples
        self.assertEqual([control.seconds, survey.seconds, media.seconds], [10, 5, 10])
        self.assertEqual((media.started, media.target), (check.track.utc, (None, "239.69.1.20", 5004)))
        self.assertEqual(control.queriers, ((None, "10.20.0.1"),))
        self.assertEqual(control.leaders, ((None, 1, "_DFLT", A1),))
        self.assertEqual(control.loss, ((0, 0, 40),))
        self.assertEqual(control.streams, survey.streams)
        self.assertEqual(media.loss, ((0, 1, 200),))
        self.assertEqual(media.priorities[0].runs[1], (3, 5, 0, 40))
        self.panel.open("b")
        self.assertEqual(self.panel.a, self.panel.b)

    def test_live_av_labels_survive_stop_copy_export_and_import(self):
        listener = self.listen(running=True)
        with patch("gui.tap_tab.monotonic", return_value=10) as clock, patch(
                "network.tap_listener.monotonic", clock):
            self.tab.av_period(True)
            clock.return_value = 12
            self.tab._show("Priority")
            self.assertIn("Synthetic AV test +10.0 s to now", self.shown()[1])
            self.assertIn("+10.000 to +12.000 s", self.tab._sync_marks.text)
            self.tab._mark()
            clock.return_value = 14
            self.tab.av_period(False)
            self.assertIn("-2.000 to +2.000 s from dropout mark", self.tab._timeline.text)
            clock.return_value = 23
            listener.stop()
            self.tab._copy()
            ticket = self.root.clipboard_append.call_args.args[0]
            self.assertIn("+10.000 to +14.000 s from listener start", ticket)
            self.assertIn("-2.000 to +2.000 s from dropout mark", ticket)
            self.panel.save()
            loaded = tap_snapshots.load(self.path)
            self.assertEqual(loaded.samples[0].av_periods, ((10, 14),))
            self.assertIn("Synthetic AV test", self.panel.output.text)
            self.panel.open("b")
            self.assertIn("Synthetic AV test during B", self.panel.output.text)
            self.panel.export()
            text = self.path.read_text()
            self.assertIn("+10.000 to +14.000 s from listener start", text)
            self.assertNotIn(listener.track.utc, text)
            self.assertNotIn(self.link.address, text)

    def test_frozen_listener_never_picks_up_later_av_tests(self):
        listener = self.listen()
        self.tab.av_period(True)
        self.tab.av_period(False)
        self.assertFalse(listener.sample().av_periods)
        self.assertNotIn("Synthetic AV test", self.shown()[1])

    def test_manual_match_resets_and_invalid_file_does_not_replace_pair(self):
        self.check()
        self.panel.save()
        self.check(True)
        self.panel.current()
        self.assertIn("Untagged ports excluded", self.panel.output.text)
        self.panel.toggle()
        self.assertIn("Loss rate changed", self.panel.output.text)
        self.assertIn("DSCP changed", self.panel.output.text)
        self.panel.open("a")
        self.assertFalse(self.panel.paired)
        pair = self.panel.a, self.panel.b
        self.path.write_bytes(b"not a snapshot")
        self.panel.open("b")
        self.assertIn("Cannot read", self.panel.output.text)
        self.assertEqual((self.panel.a, self.panel.b), pair)

    def test_share_includes_the_incident_and_only_numeric_evidence(self):
        self.listen()
        self.check(True)
        self.tab._journal.mark(4, self.link)
        self.panel.export()
        text = self.path.read_text()
        for phrase in ("Marked dropout", "Redacted observation", "Media 1", "Sync 1", "2 changes"):
            self.assertIn(phrase, text)
        for private in ("HIDE", HOST, BOX, "10.20.", "239.69.", "en7", A1, "Stage left", "Soundcheck"):
            self.assertNotIn(private, text)

    def test_new_port_clears_old_evidence_but_holds_baseline(self):
        self.listen()
        self.panel.save()
        with patch("gui.tap_compare.messagebox.askyesno", return_value=True):
            self.panel.new_port()
        self.assertTrue(self.panel.a)
        self.assertFalse(self.panel.location.text)
        with self.assertRaisesRegex(ValueError, "No observations"):
            self.tab._capture("Show", "Port B")

    def test_cannot_mix_links_or_save_running_checks(self):
        self.listen()
        self.check().link = replace(self.link, name="en8")
        self.panel.save()
        self.assertIn("different adapters", self.panel.output.text)
        self.tab._check = StreamCheck("en8", "239.69.1.20")
        self.panel.save()
        self.assertIn("Wait for", self.panel.output.text)
        self.save_path.assert_not_called()

    def test_unconfirmed_and_too_short_are_not_zero_loss(self):
        listener = self.listen()
        listener.track.poll(10, 7)
        self.assertFalse(listener.sample().loss)
        self.assertEqual(listener.sample().drops, 7)
        listener._ended = 340
        sample = listener.sample()
        self.assertFalse(sample.queriers)
        self.assertFalse(sample.leaders)

    def test_unknown_fragment_does_not_create_a_port_zero_snapshot(self):
        from test_tap import frame
        tail = frame(BOX, "239.69.1.20", 17, bytes(500), fragment=20)
        scan = self.tab._scan = PortScan("en7")
        fixtures.CheckTests.run_with(self, scan, PretendSocket([(2, tail)]))
        self.panel.save()
        sample, = tap_snapshots.load(self.path).samples
        self.assertTrue(sample.partial)
        self.assertFalse(sample.streams)
