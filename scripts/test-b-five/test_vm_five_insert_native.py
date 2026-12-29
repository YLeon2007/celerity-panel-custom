"""Isolated source-contract regressions; not a native five-role traffic proof."""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
import http.client
from queue import Queue
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import vm_five_insert as insert
from insert_history_model import ProbeWindow, Sample
import vm_fork_ppp as ppp
from test_vm_five_insert import PanelModel


class NativeCardRead(unittest.TestCase):
    def bookend(self, group, name):
        model = PanelModel()
        role_ids = model.cards
        pins = model.observe({}, 0).cards
        ppp_epoch = ppp.LacEpoch(31,41,7,28,(1,2,3,4))
        observed = insert.NativeRead.__new__(insert.NativeRead)
        observed.cards = role_ids
        observed.watch = SimpleNamespace(inventory=Mock(),check=Mock(),epoch=ppp_epoch)
        observed.install_main, observed.r1_advanced, observed.retained = 'a'*64,False,set()
        observed.tproxy = object()
        observed.fixture = SimpleNamespace(insertion_inventory=Mock(return_value={'R1':{'main':{'profile':'a'*64}}}))
        roles = insert.baseline.ROLES
        row = {'locks':0,'links':[],'profileSnapshots':[],
               'cards':[dict(id=role_ids[r],name=r,address=insert.traffic.ADDRESSES[r],kind=k,active=True)
                        for r,k in zip(roles,('portal','relay','relay','bridge','bridge'))],
               'insert':{'forbidden':[1,1,0,0],'cardPins':list(zip(role_ids.values(),pins))}}
        follow = deepcopy(row)
        changed = follow['insert']['cardPins'][1][1]
        changed[group][name] = 'b'*43
        changed[group+'Sha256'] = insert.traffic.digest(insert.traffic.encode(changed[group])[:-1])
        observed.read = Mock(side_effect=(row, follow))
        events, evidence = [], []
        observed.record = events.append
        observed.retain = lambda pin,raw: evidence.append((pin,json.loads(raw)))
        return observed, events, evidence

    def test_bookend_telemetry_keeps_settings_inventory_and_never_exports_commitments_for_telemetry(self):
        observed, events, evidence = self.bookend('telemetry','traffic.tx')
        state = observed({},time.monotonic()+5)
        self.assertEqual(events,[dict(kind='insert-card-telemetry',phase='bookend',role='R1',fields=['traffic.tx'])])
        (pin, row), = evidence
        self.assertEqual(pin,state.digest)
        self.assertEqual(row['cardSettings'],dict(zip(observed.cards.values(),(p['settingsSha256'] for p in state.cards))))
        self.assertNotIn('telemetry',json.dumps(row).lower())
        self.assertEqual(observed.watch.inventory.call_count,2)
        self.assertEqual(observed.watch.check.call_count,1)

    def test_bookend_unknown_setting_stops_without_retaining_successor_inventory(self):
        observed, events, evidence = self.bookend('settings','traffic.futureOption')
        with self.assertRaisesRegex(insert.CardDrift,'^FIVE_INSERT_CARD_DRIFT$'):
            observed({},time.monotonic()+5)
        self.assertEqual(events,[dict(kind='insert-card-drift',phase='bookend',role='R1',fields=['traffic.futureOption'])])
        self.assertEqual(evidence,[])
        observed.watch.check.assert_not_called()


class NativeProbeContract(unittest.TestCase):
    def test_r1_checkpoint_precedes_save_and_preview_even_without_p_loss(self):
        for label, mutation_count in (('dispatch-save-priority', 0), ('dispatch-preview-apply-priority', 1)):
            with self.subTest(label=label):
                session = SimpleNamespace(check=lambda:600, _unknown=False, _spent=set(), _operations=set(),
                    _setup_identity=False, _onboarding_wizard=False, _broadcast_wire=None,
                    _cookie='offline-session', _csrf='offline-csrf')

                def fence(current, _deadline):
                    if current==label:
                        raise ppp.Hold('FORK_PPP_R1_SESSION_CHANGED')

                def no_probes(*_args):
                    self.fail('lost R1 must stop before write sampling')

                with (model := PanelModel()).serve():
                    window = insert.Window(session,read=model.observe,probes=no_probes,retain=lambda _:None,
                                           timeout=600,ppp_fence=fence)
                    with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_R1_SESSION_CHANGED'):
                        window.run(model.cards,model.opening)
                    self.assertEqual(sum(method!='GET' for method,*_ in model.calls), mutation_count)

    def test_ppp_samples_outside_the_write_do_not_prove_the_same_session_during(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows, events = Queue(), []

        def push_ok():
            for lane, path in paths.items():
                rows.put((lane, time.monotonic(), Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            on_reply(time.monotonic())
            push_ok()

        probe = ProbeWindow(opened, events.append, ppp_epoch=epoch)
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
            rows.put((lane, time.monotonic(), Sample(uuid4().hex, path, status,
                                                            'a' * 64, ppp_epoch)))

        @contextmanager
        def opened(_phase, _deadline):
            push('default', paths['default'])
            push('geo', paths['geo'])
            push('ppp', paths['ppp'], ppp_epoch=epoch)
            yield rows

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            sent.append(True)
            push('ppp', (), status='miss', ppp_epoch=replacement)
            on_reply(time.monotonic())

        probe = ProbeWindow(opened, events.append, ppp_epoch=epoch)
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
                rows.put((lane, time.monotonic(), Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            rows.put(('ppp', time.monotonic(), Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply(time.monotonic())
            push_ok()

        probe = ProbeWindow(opened, events.append, ppp_epoch=epoch)
        probe('apply-priority', paths, paths, write, time.monotonic() + .25)
        self.assertEqual(len([r for r in events if r['kind'] == 'insert-interruption' and r['boundsNs']]), 1)

    def test_original_producer_can_report_stop_at_join_after_all_lanes_recovered(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows, events = Queue(), []

        def push_ok():
            for lane, path in paths.items():
                rows.put((lane, time.monotonic(), Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows
            rows.put(ppp.Hold('FORK_PPP_P_SESSION_CHANGED'))

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            rows.put(('ppp', time.monotonic(), Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply(time.monotonic())
            push_ok()

        probe = ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
            probe('apply-priority', paths, paths, write, time.monotonic() + 1)
        self.assertFalse(any(r['kind']=='insert-interruption' for r in events))

    def test_unjoined_producer_close_cannot_credit_interruption_bounds(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        rows, events = Queue(), []

        def push_ok():
            for lane, path in paths.items():
                rows.put((lane, time.monotonic(), Sample(uuid4().hex, path, 'ok',
                          'a' * 64, epoch if lane == 'ppp' else None)))

        @contextmanager
        def opened(_phase, _deadline):
            push_ok()
            yield rows
            raise ppp.Hold('FORK_PPP_P_SESSION_CHANGED')

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            rows.put(('ppp', time.monotonic(), Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply(time.monotonic())
            push_ok()

        probe = ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
            probe('apply-priority', paths, paths, write, time.monotonic() + 1)
        self.assertFalse(any(r['kind']=='insert-interruption' for r in events))
