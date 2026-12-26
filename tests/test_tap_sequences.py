"""Offline checks for duplicate and delayed RTP packets and PTP Sync messages."""

import struct
import unittest

from network.tap_packets import Lead, Sync
from network.tap_state import TapState
from network.tap_streams import _Sender


class RTPSequenceTests(unittest.TestCase):
    @staticmethod
    def stream(*numbers):
        sender = _Sender(0, 46)
        for number in numbers:
            header = struct.pack("!BBHII", 0x80, 97, number, 0, 1)
            sender.rtp(header, 0)
        return sender

    def test_delayed_duplicate_cannot_fill_an_unrelated_gap(self):
        sender = self.stream(100, 102, 100, 103)
        self.assertEqual((sender.lost, sender.late, sender.repeats), (1, 0, 1))
        self.assertEqual(sender.numbered + sender.lost - sender.repeats, 4)

    def test_late_packet_fills_its_own_gap_only_once(self):
        sender = self.stream(100, 104, 103, 103, 101, 105)
        self.assertEqual((sender.lost, sender.late, sender.repeats), (1, 2, 1))

    def test_late_packet_across_wrap(self):
        sender = self.stream(65534, 1, 65534, 0, 0, 2, 65535)
        self.assertEqual((sender.lost, sender.late, sender.repeats, sender.jumps), (0, 2, 2, 0))

    def test_restart_preserves_recorded_loss_and_forgets_old_positions(self):
        sender = self.stream(100, 102, 9000, 8999, 9001)
        self.assertEqual((sender.lost, sender.late, sender.jumps), (1, 0, 1))

    def test_only_the_last_hundred_positions_can_be_repaired(self):
        sender = self.stream(100, 301, 201, 201, *range(302, 402))
        self.assertEqual((sender.lost, sender.late, sender.repeats), (199, 1, 1))
        self.assertEqual(sender._missing, 0)


class SyncSequenceTests(unittest.TestCase):
    @staticmethod
    def clock(*, skip, extra, version=1, offset=0, restart=0):
        """Four Syncs a second. Extra messages specify the arrival tick and sequence."""
        state = TapState(0)
        identity = "00005e005309" if version == 1 else "00005efffe005309"
        source = (None, "192.0.2.9", version, "_DFLT" if version == 1 else "0", identity)
        leader = Lead(*source, identity, "", 0.25)
        events = [(n, n + (restart if n >= 16 else 0)) for n in range(32) if n not in skip]
        for tick, number in sorted(events + extra):
            now, seq = tick / 4, (number + offset) & 0xFFFF
            if version == 1:
                state.add(leader._replace(sequence=seq, dscp=56), now, now)
            else:
                if tick % 4 == 0:
                    state.add(leader, now, now)
                state.add(Sync(*source, seq, 56), now, now)
        return state.view(8)

    def test_delayed_duplicate_neither_hides_a_loss_nor_inflates_total(self):
        for version in (1, 2):
            with self.subTest(version=version):
                view = self.clock(skip={14}, extra=[(15.1, 13)], version=version)
                self.assertEqual(view.clock_rows[0].values[-2], "1 of 32")
                self.assertEqual(view.beats, ("good", "warn", "good", "good"))

    def test_late_sync_repairs_its_own_history_bar_only_once(self):
        view = self.clock(skip={14, 17}, extra=[(18.1, 14), (18.2, 14)])
        self.assertEqual(view.clock_rows[0].values[-2], "1 of 32")
        self.assertEqual(view.beats, ("good", "good", "warn", "good"))

    def test_late_sync_across_wrap(self):
        view = self.clock(skip={14}, extra=[(15.1, 14)], offset=65535 - 14)
        self.assertEqual(view.clock_rows[0].values[-2], "0 of 32")
        self.assertEqual(view.delivery.value, "Steady")

    def test_restart_cannot_repair_a_gap_from_the_previous_sequence(self):
        view = self.clock(skip={14}, extra=[(16.1, 29)], restart=14)
        self.assertEqual(view.clock_rows[0].values[-2], "1 of 32")
