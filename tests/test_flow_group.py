"""SIMULATED group test double using the two supplied Flow run examples."""
import json
from pathlib import Path
import unittest

from network.flow_group import group_text, read_group
from network.flow_native import read_native


def report():
    """There is no dedicated published group fixture. No controller is run."""
    samples = Path(__file__).resolve().parents[1] / 'network' / 'flow_contract' / 'examples'
    runs = [json.loads((samples / f'simulated-client-{name}.json').read_text(encoding='utf-8'))
            for name in ('a', 'b')]
    first = runs[0]
    clients = {
        r['endpoint_id']: dict(name=f"Station {i}", label=r['label'], state='Completed',
                               clock=r['clock'], actual=[r['started']], run_id=r['id'],
                               summaries=r['summaries'])
        for i, r in enumerate(runs, 1)
    }
    upload = dict(mbps=170, ap_mbps={'SIMULATED AP-A': 80, 'SIMULATED AP-B': 90},
                  client_mbps=dict(zip(clients, (80, 90))), contributors=list(clients),
                  excluded=[], overlap_s=2, matched=2, excluded_s=0, partial=False,
                  loss_percent=None, reason='')
    return dict(schema='network.group/1', source='simulated', notes='Fictional group',
                group_id=first['group_id'], experiment_id=first['experiment_id'],
                server_id='aaaaaaaa-1234-5678-9abc-123456789abc', server_clock=None,
                planned_controller_utc_s=None, settings=first['config'],
                expected=list(clients), missing=[], clients=clients,
                tolerance_ms=25, warnings=[], directions=dict(upload=upload))


class GroupEvidenceTests(unittest.TestCase):
    def test_preserves_supplied_matched_result_separately_from_run_averages(self):
        group = report()
        # Simulate a single matched interval. The matched rates below are
        # different from whole-run averages and must be displayed as supplied.
        upload = group['directions']['upload']
        upload.update(mbps=160, matched=1, partial=True, overlap_s=1, excluded_s=1,
                      reason='One matched interval.',
                      ap_mbps={'SIMULATED AP-A': 75, 'SIMULATED AP-B': 85},
                      client_mbps=dict(zip(group['expected'], (75, 85))))
        run = read_native(group)
        self.assertIs(run.native, group)
        self.assertEqual((run.origin, run.id, run.status, run.legs),
                         ('Flow group', group['group_id'], 'partial', []))
        text = group_text(run.native)
        for phrase in ('SIMULATED', 'Matched 1 s', 'excluded 1 s', '160 Mbps', '80 Mbps', '90 Mbps',
                       'Timing tolerance 25 ms', 'offset 2 ms', 'uncertainty 0.5 ms'):
            self.assertIn(phrase, text)
        self.assertNotIn('170 Mbps', text)

    def test_withheld_preserves_unknown_offset_and_each_reading(self):
        group = report()
        a, b = group['expected']
        group['clients'][a]['clock'].update(offset_ms=None, uncertainty_ms=None)
        group['clients'][b]['clock']['uncertainty_ms'] = 27
        group['directions']['upload'] = dict(
            mbps=None, ap_mbps={}, client_mbps={}, contributors=[], excluded=[a, b],
            overlap_s=0, excluded_s=None, partial=True, loss_percent=None,
            reason='No matching receiver boundaries within clock tolerance.')
        text = group_text(read_group(group).native)
        for phrase in ('Combined throughput unavailable', 'within clock tolerance.',
                       'uncertainty unknown', 'uncertainty 27 ms', '80 Mbps', '90 Mbps'):
            self.assertIn(phrase, text)
        self.assertNotIn('170 Mbps', text)

    def test_missing_client_and_alignment_error(self):
        group = report()
        uid = group['expected'][0]
        group['clients'][uid].update(run_id=None, summaries=[], clock=None, actual=[], state='Missing')
        group['missing'] = [uid]
        group['directions'] = {}
        del group['tolerance_ms']
        group['warnings'] = ['Cannot align group.']
        run = read_group(group)
        self.assertEqual(run.status, 'partial')
        self.assertIn('Combined throughput unavailable', group_text(run.native))
        self.assertIn('Cannot align group.', group_text(run.native))
        self.assertIn('90 Mbps', group_text(run.native))

    def test_invalid_or_conflicting_group_evidence_is_rejected(self):
        self.assertEqual(read_group(report()).status, 'completed')
        for mutation in (
            lambda g, a, b: g.update(schema='network.group/2'),
            lambda g, a, b: g.update(expected=[a, a]),
            lambda g, a, b: g.update(missing=[a]),
            lambda g, a, b: g['clients'][a].update(run_id=g['clients'][b]['run_id']),
            lambda g, a, b: g['clients'][b]['clock'].update(uncertainty_ms=None),
            lambda g, a, b: g['clients'][a]['summaries'][0].update(mbps=1),
            lambda g, a, b: g['directions']['upload'].update(contributors=[a, a]),
            lambda g, a, b: g['directions']['upload'].update(mbps=float('inf')),
            lambda g, a, b: g['directions']['upload'].update(loss_percent=101),
            lambda g, a, b: g['directions']['upload'].update(mbps=None),
        ):
            group = report()
            mutation(group, *group['expected'])
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                read_group(group)
