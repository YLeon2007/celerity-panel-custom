"""Offline timing checks; every input is a fixture, not a native receipt."""
from collections import deque
from contextlib import contextmanager
from importlib.util import find_spec
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import vm_five_insert as insert
import insert_history_model as history
from insert_history_model import ProbeWindow, Sample


PHASE = 'apply-middle'
LANES = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
NS = 1_000_000_000


def flow(lane, ns, status='ok'):
    return dict(kind='insert-flow', phase=PHASE, lane=lane, observedNs=ns, status=status,
                path=list(LANES[lane]) if status == 'ok' else [], evidenceSha256='1'*64)


def summaries(default=(), geo=(), ppp=()):
    return [dict(kind='insert-interruption', phase=PHASE, lane=lane, boundsNs=list(bounds))
            for lane, bounds in zip(LANES, (default, geo, ppp))]


def clean():
    return [flow(lane, ns) for ns in (1, 3) for lane in LANES] + summaries()


class RetainedMath(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(find_spec('vm_insert_timing'), 'offline interruption recomputation is missing')
        from vm_insert_timing import TimingRefused, recompute
        self.recompute, self.refused = recompute, TimingRefused

    def test_multiple_brackets_preserve_integer_ns_and_do_not_cap_at_10s(self):
        # Independent lanes can interleave out of global timestamp order.
        t = 2**53
        rows = [flow('default', t+1), flow('geo', t), flow('ppp', t+3),
                flow('default', t+2, 'miss'), flow('geo', t+1, 'miss'),
                flow('default', t+11*NS, 'miss'), flow('default', t+12*NS),
                flow('geo', t+2), flow('ppp', t+4),
                flow('default', t+12*NS+5, 'miss'), flow('default', t+12*NS+9)]
        rows += summaries([[t+1,t+2,t+11*NS,t+12*NS], [t+12*NS,t+12*NS+5,t+12*NS+5,t+12*NS+9]],
                          [[t,t+1,t+1,t+2]])
        actual = self.recompute(rows, PHASE)
        self.assertEqual(actual, {
            'default': [dict(boundsNs=[t+1,t+2,t+11*NS,t+12*NS], missSampleSpanNs=11*NS-2,
                             enclosingOkGapNs=12*NS-1),
                        dict(boundsNs=[t+12*NS,t+12*NS+5,t+12*NS+5,t+12*NS+9], missSampleSpanNs=0,
                             enclosingOkGapNs=9)],
            'geo': [dict(boundsNs=[t,t+1,t+1,t+2], missSampleSpanNs=0,enclosingOkGapNs=2)], 'ppp': []})

    def test_no_sampled_miss_has_no_duration(self):
        self.assertEqual(self.recompute(clean(), PHASE), dict(default=[], geo=[], ppp=[]))

    def test_incomplete_or_out_of_order_windows_do_not_get_metrics(self):
        for rows in (clean()[:-1], clean()[:3]+summaries(),
                     [flow('default', 0, 'miss')]+clean(),
                     clean()[:6]+[flow('ppp', 4, 'miss')]+summaries(),
                     clean()[:5]+[flow('ppp', 1)]+summaries(),
                     clean()+[flow('default', 4)]):
            with self.subTest(kinds=[r['kind'] for r in rows]), self.assertRaises(self.refused):
                self.recompute(rows, PHASE)

    def test_summary_cannot_move_a_bookend_or_omit_a_miss(self):
        flows = clean()[:3]+[flow('default', 2, 'miss')]+clean()[3:6]
        for claimed in (summaries(), summaries([[0,2,2,3]]), summaries([[True,2,2,3]]),
                        summaries([[1,2,2,3]])+[summaries()[0]]):
            with self.subTest(claimed=claimed), self.assertRaises(self.refused):
                self.recompute(flows+claimed, PHASE)

    def test_reject_wrong_phase_and_noninteger_observation(self):
        for altered in (dict(phase='apply-tail'), dict(observedNs=1.0), dict(observedNs=True)):
            rows = clean()
            rows[0].update(altered)
            with self.subTest(altered=altered), self.assertRaises(self.refused):
                self.recompute(rows, PHASE)

    def test_real_probe_window_rows_round_trip_through_json(self):
        # Drive the pinned producer using only a monotonic clock and an in-memory queue.
        after = dict(LANES, default=insert.NEW_DEFAULT, ppp=insert.NEW_PPP)
        events, writes, pending = [], [], deque()
        now = 1
        seq = 0

        def add(lane, at, path):
            nonlocal seq
            seq += 1
            pending.append((lane, at, Sample(f'{seq:032x}', path, 'ok' if path else 'miss', f'{seq:064x}')))

        def get(*, timeout):
            nonlocal now
            lane, at, sample = pending.popleft()
            now = max(now, at)
            return lane, at, sample

        @contextmanager
        def source(phase, deadline):
            self.assertEqual((phase, deadline), (PHASE, 30))
            for at, (lane, path) in enumerate(LANES.items(), 2):
                add(lane, at, path)
            yield SimpleNamespace(get=get)
            self.assertFalse(pending)

        def write():
            nonlocal now
            writes.append(now)
            add('default', 5, ())
            now = 6
            add('default', 19, ())
            for at, (lane, path) in enumerate(after.items(), 20):
                add(lane, at, path)

        with patch.object(history, 'time', SimpleNamespace(monotonic=lambda: now)):
            ProbeWindow(source, events.append)(PHASE, LANES, after, write, 30)
        self.assertEqual(writes, [4])
        self.assertEqual(self.recompute(json.loads(json.dumps(events)), PHASE), {
            'default': [dict(boundsNs=[n*NS for n in (2,5,19,20)], missSampleSpanNs=14*NS,
                             enclosingOkGapNs=18*NS)], 'geo': [], 'ppp': []})
