"""Isolated source-contract regressions; not a native five-role traffic proof."""
from contextlib import contextmanager
import os
from queue import Queue
import time
from types import SimpleNamespace
import unittest
from uuid import uuid4

import vm_five_insert as insert
import vm_fork_ppp as ppp
from test_vm_five_insert import PanelModel


class NativeProbeContract(unittest.TestCase):
    def test_ppp_samples_outside_the_write_do_not_prove_the_same_session_during(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows, events = Queue(), []

        def push_ok():
            for lane, path in paths.items():
                rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows

        def write(*, on_dispatch, on_reply):
            on_dispatch()
            on_reply()
            push_ok()

        probe = insert.ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(insert.Hold, 'FIVE_INSERT_PPP_DURING_UNPROVED'):
            probe('apply-middle', paths, paths, write, time.monotonic() + 1)
        self.assertEqual(sum(row['kind']=='insert-flow' for row in events), 6)
        self.assertFalse(any(row['kind']=='insert-interruption' for row in events))

    def test_kernel_lac_reader_refuses_process_without_pppol2tp(self):
        pp = os.getpid()
        with ppp.observer.pin_process(pp) as fd:
            with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_KERNEL_LAC_REQUIRED'):
                ppp._lac_epoch(2, pp, fd, {}, 1)

    def test_ppp_epoch_mismatch_cannot_be_counted_as_https_miss(self):
        epoch = ppp.LacEpoch(pid=31, start_ticks=41, ifindex=7,
                             socket_inode=28, ids=(1, 2, 3, 4))
        replacement = ppp.LacEpoch(pid=31, start_ticks=42, ifindex=7,
                                   socket_inode=28, ids=(1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows = Queue()
        events = []
        sent = []

        def push(lane, path, *, status='ok', ppp_epoch=None):
            rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, path, status,
                                                            'a' * 64, ppp_epoch)))

        @contextmanager
        def opened(_phase, _deadline):
            push('default', paths['default'])
            push('geo', paths['geo'])
            push('ppp', paths['ppp'], ppp_epoch=epoch)
            yield rows

        def write(*, on_dispatch, on_reply):
            on_dispatch()
            sent.append(True)
            push('ppp', (), status='miss', ppp_epoch=replacement)
            on_reply()

        probe = insert.ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(insert.Hold, 'FIVE_INSERT_PPP_SESSION_CHANGED'):
            probe('apply-priority', paths, paths, write, time.monotonic() + 1)
        self.assertEqual(sent, [True])
        self.assertEqual([e['status'] for e in events], ['ok', 'ok', 'ok'])

    def test_recovery_after_wire_ack_does_not_wait_for_state_readback(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows = Queue()
        events = []

        def push_ok():
            for lane, path in paths.items():
                rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows

        def write(*, on_dispatch, on_reply):
            on_dispatch()
            rows.put(('ppp', time.monotonic(), insert.Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply()
            push_ok()

        probe = insert.ProbeWindow(opened, events.append, ppp_epoch=epoch)
        probe('apply-priority', paths, paths, write, time.monotonic() + .25)
        self.assertEqual(len([r for r in events if r['kind'] == 'insert-interruption' and r['boundsNs']]), 1)

    def test_window_stops_after_original_ack_if_held_ppp_is_lost(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        events, fences = [], []
        session = SimpleNamespace(check=lambda:3, _unknown=False, _spent=set(), _operations=set(),
            _setup_identity=False, _onboarding_wizard=False, _broadcast_wire=None,
            _cookie='offline-session', _csrf='offline-csrf')

        @contextmanager
        def opened(_phase, _deadline):
            rows = Queue()
            for lane,path in (('default',insert.OLD_DEFAULT),('geo',insert.GEO),('ppp',insert.OLD_PPP)):
                rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, path, 'ok',
                          'b' * 64, epoch if lane == 'ppp' else None)))
            yield rows

        def fence(label, _deadline):
            fences.append(label)
            if label=='after-apply-priority':
                raise ppp.Hold('FORK_PPP_P_SESSION_CHANGED')

        with (model := PanelModel()).serve():
            window = insert.Window(session, read=model.observe, probes=insert.ProbeWindow(
                opened, events.append, ppp_epoch=epoch), retain=events.append, timeout=2, ppp_fence=fence)
            with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
                window.run(model.cards,model.opening)
            self.assertEqual(fences,['before-apply-priority','after-apply-priority'])
            self.assertTrue(model.calls[-1][1].endswith('/deploy'))  # no journal read or subsequent write
            self.assertFalse(any(r['kind']=='insert-interruption' for r in events))
            self.assertTrue(session._unknown)
            count = len(model.calls)
            with self.assertRaisesRegex(insert.Hold,'PANEL_SESSION'):
                window.run(model.cards,model.opening)
            self.assertEqual(len(model.calls),count)

    def test_window_does_not_dispatch_with_a_queued_ppp_loss(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        events, fences = [], []
        rows = Queue()
        session = SimpleNamespace(check=lambda:3, _unknown=False, _spent=set(), _operations=set(),
            _setup_identity=False, _onboarding_wizard=False, _broadcast_wire=None,
            _cookie='offline-session', _csrf='offline-csrf')

        @contextmanager
        def opened(_phase, _deadline):
            for lane,path in (('default',insert.OLD_DEFAULT),('geo',insert.GEO),('ppp',insert.OLD_PPP)):
                rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, path, 'ok',
                          'b' * 64, epoch if lane == 'ppp' else None)))
            yield rows

        def fence(label, _deadline):
            fences.append(label)
            if label=='before-apply-priority':
                rows.put(ppp.Hold('FORK_PPP_P_SESSION_CHANGED'))

        with (model := PanelModel()).serve():
            window = insert.Window(session, read=model.observe, probes=insert.ProbeWindow(
                opened, events.append, ppp_epoch=epoch), retain=events.append, timeout=2, ppp_fence=fence)
            with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
                window.run(model.cards,model.opening)
            self.assertEqual(fences,['before-apply-priority'])
            self.assertFalse(any(path.endswith('/deploy') for _,path,_,_ in model.calls))
            self.assertFalse(any(r['kind']=='insert-interruption' for r in events))
            self.assertTrue(session._unknown)

    def test_unjoined_producer_close_cannot_credit_interruption_bounds(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows, events = Queue(), []

        def push_ok():
            for lane, path in paths.items():
                rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows
            raise ppp.Hold('FORK_PPP_P_SESSION_CHANGED')

        def write(*, on_dispatch, on_reply):
            on_dispatch()
            rows.put(('ppp', time.monotonic(), insert.Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply()
            push_ok()

        probe = insert.ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
            probe('apply-priority', paths, paths, write, time.monotonic() + 1)
        self.assertFalse(any(r['kind']=='insert-interruption' for r in events))
