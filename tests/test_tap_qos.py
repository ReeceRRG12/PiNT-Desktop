"""Priority runs on synthetic Ethernet frames only."""

import unittest
from types import SimpleNamespace

from network import tap_qos
from network.tap_packets import parse
from network.tap_state import TapState
from network.tap_streams import Meter, judge, report
from test_tap import A1, A2, B1, BOX, DESK, announce, rtp, sync
from test_tap_ui import PageTest

GROUP = "239.69.1.20"


def soundcheck():
    meter = Meter(5004, 12)
    for n in range(10000):
        frame = rtp(n, vlan=12, tos=(0 if 3000 <= n < 5000 else 46) << 2 | n % 4)
        meter.add(frame, len(frame), 100 + n / 1000)
    return judge(meter, GROUP, 10, already=True)


class PriorityTests(unittest.TestCase):
    def test_two_seconds_unmarked_even_when_first_and_last_match(self):
        result = soundcheck()
        mark, = result.priorities
        self.assertEqual(mark.counts, ((46, 8000), (0, 2000)))
        self.assertEqual(mark.changes, 2)
        self.assertEqual(mark.runs[1], (3, 5, 0, 2000))
        self.assertEqual(result.facts[3], ("Priority mark", "2 changes", "See Priority"))
        self.assertIn("+3.000 to +5.000 s    Unmarked (0)    2,000 packets", "\n".join(report((), result)))

    def test_sources_ports_groups_tags_and_interfaces_are_independent(self):
        meter = Meter()
        for n, extra in enumerate(({}, {"source": DESK}, {"port": 4321}, {"group": "239.69.2.1"}, {"vlan": 12})):
            data = rtp(n, tos=n << 2, **extra)
            meter.add(data, len(data), n)
        self.assertEqual(len(meter.priorities()), 5)
        self.assertTrue(all(item.changes == 0 for item in meter.priorities()))
        self.assertFalse(Meter().priorities())

    def test_unmarked_software_and_ecn_variation(self):
        meter = Meter()
        for n in range(100):
            data = rtp(n, tos=n % 4)
            meter.add(data, len(data), n / 100)
        self.assertEqual(judge(meter, GROUP, 1).card.level, "good")
        item, = meter.priorities()
        self.assertEqual((item.changes, item.counts), (0, ((0, 100),)))

    def test_sync_counts_both_versions_but_never_announces_or_delay_requests(self):
        state = TapState(50)
        for n in range(10):
            tos = 0 if 3 <= n < 5 else 224
            for frame in (sync(BOX, A1, number=n, tos=tos), announce(BOX, A2, kind=0, number=n, tos=tos),
                          sync(DESK, A1), sync(BOX, B1), sync(BOX, A1, vlan=12), sync(BOX, A1, domain=b"other"),
                          announce(BOX, A2, tos=0), sync(BOX, A1, control=1, tos=0)):
                state.add(parse(frame), 50 + n)
        items = state.view(60).priorities
        self.assertEqual(len(items), 6)
        self.assertEqual(sorted(item.changes for item in items), [0, 0, 0, 0, 2, 2])
        for item in items:
            if item.changes:
                self.assertEqual(item.counts, ((56, 8), (0, 2)))
                self.assertEqual(item.runs[1], (3, 5, 0, 2))

    def test_run_history_bound_without_losing_totals(self):
        marks = tap_qos.Marks()
        for n in range(100):
            marks.add(n % 2, n)
        item = marks.result(None, BOX)
        self.assertEqual((item.changes, len(item.runs), item.counts), (99, 32, ((0, 50), (1, 50))))
        self.assertIn("Latest 32 intervals shown", "\n".join(tap_qos.lines([item])))


class PriorityPageTests(PageTest):
    def test_priorities_are_visible_in_tap(self):
        finding = soundcheck()
        self.tab._check = SimpleNamespace(running=False, view=lambda: finding, link=self.listener.link)
        self.tab._show("Priority")
        self.assertIn("2 changes", self.tab._media_marks.text)
        self.assertIn("No Sync", self.tab._sync_marks.text)
        self.assertIn("VLAN 12", self.tab._media_marks.text)
        self.assertIn("2,000 packets", self.tab._media_marks.text)
        self.tab._copy()
        self.assertIn("Unmarked (0)", self.root.clipboard_append.call_args.args[0])
