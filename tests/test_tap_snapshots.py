"""Synthetic Tap evidence only. Saving, opening and comparing never start a capture."""

from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from network import tap_snapshots as snapshots
from network.tap_incidents import Journal
from network.tap_packets import parse
from network.tap_snapshots import Observation, Sample, compare, load, redacted, save
from network.tap_state import TapState
from network.tap_streams import Meter
from test_tap import A1, B1, AMP, BOX, DESK, STAGE, rtp, sap, sync

START = "2026-12-26T10:00:00.000000Z"
LATER = "2026-12-26T17:00:00Z"
GROUP = "239.69.1.20"


def media(vlan=12, remark=False, missing=0):
    meter = Meter()
    for n in range(100):
        if n < missing:
            continue
        mark = 0 if remark and 30 <= n < 50 else 46
        packet = rtp(n, source=BOX, vlan=vlan, tos=mark << 2, session=b"HIDE")
        meter.add(packet, len(packet), n / 10)
    return Sample("check", START, 10, 0, streams=((vlan, BOX, GROUP, 5004),), priorities=meter.priorities(),
                  loss=((0, missing, 100),), target=(vlan, GROUP, 5004))


def listener(leader=A1, querier=DESK, mark=56):
    state = TapState(0)
    for number in range(40):
        packet = sync(BOX, leader, vlan=12, domain=b"zone/one", tos=mark << 2, number=number)
        state.add(parse(packet), number / 4, 100 + number / 4)
    return Sample("listen", START, 135, 0, queriers=((12, querier),), leaders=((12, 1, "zone/one", leader),),
                  streams=((12, "studio.local", GROUP, 5004),), priorities=state.view(10).priorities,
                  loss=((0, 0, 40),))


def observation(*samples):
    return Observation("Soundcheck", "Hall A", "en7", samples)


class SnapshotFiles(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "snapshot.json"
        self.sample = observation(listener(), Sample("scan", START, 5, None, streams=media().streams),
                                  media(remark=True))
        save(self.path, self.sample)

    def test_round_trip_keeps_clock_and_media_intervals_but_no_payloads(self):
        self.assertNotIn(b"HIDE", self.path.read_bytes())
        with patch("network.tap_listener.Worker.start") as start:
            result = load(self.path)
            self.assertEqual(result, self.sample)
            self.assertEqual(result.samples[2].priorities[0].runs[1], (3, 5, 0, 20))
            compare(result, self.sample)
            start.assert_not_called()

    def test_redaction_uses_no_free_text_addresses_times_ports_or_ids(self):
        text = redacted(load(self.path))
        for secret in ("zone/one", "Hall A", "Soundcheck", "en7", "studio.local", "VLAN 12",
                       "2026-12", "5004", BOX, DESK, A1, GROUP):
            self.assertNotIn(secret, text)
        for evidence in ("Sync 1", "Media 1", "CS7 (56)", "Unmarked (0)", "2 changes", "0/100", "10 s"):
            self.assertIn(evidence, text)

    def test_reject_unknown_fields_malformed_rows_and_inconsistent_counters(self):
        original = self.path.read_bytes()
        for path, value in (
            (("schema",), "pint.desktop.tap/2"), (("extra",), "unknown"), (("label",), "a\nb"),
            (("adapter",), "x" * 257), (("samples",), []), ((0, "started"), "2026-12-26T10:00:00"),
            ((0, "seconds"), True), ((0, "drops"), -1), ((0, "leaders", 0, 1), 3),
            ((0, "queriers", 0, 0), 0), ((0, "queriers", 0, 1), "invalid"), ((1, "streams", 0, 2), BOX),
            ((1, "partial"), 1), ((2, "priorities", 0, "payload"), "HIDE"), ((2, "loss", 0, 1), 101),
            ((2, "loss", 0, 0), 1), ((2, "target", 2), 5005), ((2, "priorities", 0, "counts", 0, 0), 64),
            ((2, "priorities", 0, "runs", 0, 3), 1000), ((2, "priorities", 0, "runs", 0, 1), -1),
            ((2, "priorities", 0, "changes"), 0), ((2, "priorities", 0, "counts"), [[1, 1], [1, 1]]),
        ):
            with self.subTest(field=path):
                doc = json.loads(original)
                row = doc if isinstance(path[0], str) else doc["samples"]
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = value
                self.path.write_text(json.dumps(doc))
                with self.assertRaises(ValueError):
                    load(self.path)

    def test_compare_keeps_each_included_sender_even_when_the_table_abbreviates_them(self):
        def record(second):
            state = TapState(0, track=Journal().begin("listen", "en7", 0, 0))
            rule = f"a=source-filter: incl IN IP4 {GROUP} {BOX} {second}\n"
            state.add(parse(sap(STAGE + rule.encode(), vlan=12)), 1)
            sample = snapshots.listener_sample(state, 10)
            save(self.path, observation(sample))
            return load(self.path)

        a, b = record(DESK), record(AMP)
        text = compare(a, b)
        self.assertIn(f"{DESK} to {GROUP}:5004", text)
        self.assertIn(f"{AMP} to {GROUP}:5004", text)
        self.assertNotIn("Multiple sources", text)
        self.assertNotIn(DESK, redacted(a))
        with patch.object(snapshots, "_MAX_ANNOUNCEMENTS", 1):
            limited, = record(DESK).samples
            self.assertTrue(limited.partial)
            self.assertEqual(len(limited.streams), 1)

    def test_priority_runs_must_fit_their_own_recording(self):
        original = self.path.read_bytes()
        for index in (0, 2):
            doc = json.loads(original)
            sample = doc["samples"][index]
            run = sample["priorities"][0]["runs"][-1]
            run[1] = sample["seconds"]
            self.path.write_text(json.dumps(doc))
            load(self.path)
            run[1] += 1
            self.path.write_text(json.dumps(doc))
            with self.assertRaises(ValueError):
                load(self.path)

    def test_duplicate_keys_non_finite_numbers_and_large_files_refused(self):
        original = self.path.read_text()
        for bad in ('{"label":"Other",' + original[1:], original.replace('"drops":0', '"drops":NaN')):
            self.path.write_text(bad)
            with self.assertRaises(ValueError):
                load(self.path)
        with patch.object(snapshots, "MAX_FILE", 256):
            with self.assertRaisesRegex(ValueError, "4 MiB"):
                load(self.path)

    def test_only_affected_snapshots_require_the_extended_format(self):
        original = json.loads(self.path.read_text())
        self.assertEqual(original["schema"], "pint.desktop.tap/1")
        self.assertNotIn("av_periods", original["samples"][0])
        overlap = observation(replace(listener(), av_periods=((0, 5), (25, 38))), media())
        save(self.path, overlap)
        self.assertEqual(json.loads(self.path.read_text())["schema"], "pint.desktop.tap/2")
        self.assertEqual(load(self.path), overlap)
        for sample, periods in ((media(), ((0, 5),)), (listener(), ((-1, 2),)), (listener(), ((0, 136),)),
                                (listener(), ((1, 3), (2, 4))), (listener(), ((1, True),))):
            with self.subTest(periods=periods), self.assertRaises(ValueError):
                save(self.path, observation(replace(sample, av_periods=periods)))
        self.assertEqual(load(self.path), overlap)

    def test_invalid_export_does_not_replace_existing_file(self):
        with self.assertRaises(ValueError):
            save(self.path, observation(media(), replace(media(), kind="watch")))
        self.assertEqual(load(self.path), self.sample)


class ComparisonTests(unittest.TestCase):
    def test_separate_times_locations_and_scopes(self):
        scan = Sample("scan", START, 5, 0, streams=media().streams)
        a = observation(listener(), scan, media())
        b = Observation("Show", "Rack B", "en2", (
            replace(listener(B1, BOX, 0), started=LATER, streams=()),
            replace(scan, started=LATER, streams=((12, DESK, GROUP, 5004),)),
            replace(media(remark=True), started=LATER, kind="watch", loss=((0, 2, 102),))))
        text = compare(a, b)
        for evidence in ("Hall A", "Rack B", START, LATER, "135 s", "do not overlap", "Querier in A only",
                         "Leader in B only", "Announcement in A only", "Arriving stream in B only",
                         "DSCP changed", "CS7 (56)", "Unmarked (0)", "+3.000 to +5.000 s", "2 changes",
                         "Loss rate changed", "2/102", "watch only listens", "clock alignment"):
            self.assertIn(evidence, text)

    def test_untagged_ports_require_manual_pairing_for_each_comparison(self):
        a, b = observation(media(None)), observation(media(None, remark=True))
        self.assertIn("Untagged ports excluded", compare(a, b))
        self.assertNotIn("DSCP changed", compare(a, b))
        paired = compare(a, b, match_untagged=True)
        self.assertIn("DSCP changed", paired)
        self.assertIn("VLAN identity remains unknown", paired)
        self.assertNotIn("DSCP changed", compare(a, b))
        self.assertIn("Cannot compare", compare(a, observation(media(17)), match_untagged=True))

    def test_sample_duration_alone_does_not_change_rates_or_marking_distribution(self):
        a = replace(media(remark=True), loss=((0, 1, 101),))
        item, = a.priorities
        b = replace(a, priorities=(replace(item, counts=((0, 40), (46, 160)), runs=()),),
                    loss=((0, 2, 202),), seconds=20)
        text = compare(observation(a), observation(b))
        self.assertNotIn("DSCP changed", text)
        self.assertNotIn("Loss rate changed", text)
        self.assertIn("cover different times", text)
        for change in (dict(changes=4), dict(counts=((0, 50), (46, 50)))):
            c = replace(a, priorities=(replace(item, runs=(), **change),))
            self.assertIn("DSCP changed", compare(observation(a), observation(c)))

    def test_local_drops_incomplete_and_unavailable_rates_are_distinct(self):
        a, b = observation(media()), replace(media(), loss=((0, 5, 105),))
        for issue in (dict(drops=4), dict(partial=True)):
            text = compare(a, observation(replace(b, **issue)))
            self.assertIn("Loss rates not compared", text)
            self.assertNotIn("Loss rate changed", text)
        self.assertIn("Loss rate unavailable in B", compare(a, observation(replace(b, loss=()))))
        unknown = compare(a, observation(replace(b, drops=None)))
        self.assertIn("cannot be ruled out", unknown)
        self.assertIn("Sequence gap rate changed", unknown)
        self.assertNotIn("Loss rate changed", unknown)

    def test_clock_comparison_uses_the_same_sender_and_discloses_its_window(self):
        a = listener()
        b = replace(listener(mark=0), loss=((0, 1, 41),))
        text = compare(observation(a), observation(b))
        self.assertIn("DSCP changed", text)
        self.assertIn("last 300 s", text)
        self.assertIn("Loss rate changed", text)
        self.assertIn("cannot establish network loss", text)

    def test_short_listener_and_survey_are_not_evidence_of_target_delivery(self):
        a, b = observation(Sample("listen", START, 15, None)), observation(Sample("scan", START, 5, 0))
        text = compare(a, b)
        for note in ("Allow 130 s", "Allow 30 s", "No coverage in A and B", "Loss rate unavailable"):
            self.assertIn(note, text)
        self.assertNotIn("in A only", text)

    def test_different_targets_cannot_be_compared_as_one_stream(self):
        a = media()
        for b in (media(7), replace(a, target=None), replace(a, target=(12, GROUP, 5005))):
            self.assertIn("Cannot compare", compare(observation(a), observation(b)))
