"""Isolated source-contract regressions; not a native five-role traffic proof."""
from contextlib import contextmanager
import os
import http.client
from queue import Queue
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import vm_five_insert as insert
import vm_fork_ppp as ppp
from test_vm_five_insert import PanelModel


class NativeProbeContract(unittest.TestCase):
    def test_only_ppp_between_original_http_send_and_receive_counts(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        real = http.client.HTTPConnection
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        for when in ('before-send', 'after-body', 'after-reply', 'in-flight'):
            with self.subTest(when=when):
                rows, events = Queue(), []
                session = SimpleNamespace(check=lambda:3, _unknown=False, _spent=set(), _operations=set(),
                    _setup_identity=False, _onboarding_wizard=False, _broadcast_wire=None,
                    _cookie='offline-session', _csrf='offline-csrf')

                def push(lane):
                    rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, paths[lane], 'ok',
                              'a' * 64, epoch if lane == 'ppp' else None)))

                @contextmanager
                def opened(phase, _deadline):
                    self.assertEqual(phase, 'apply-priority')
                    for lane in paths:
                        push(lane)
                    yield rows

                terminal = ppp.Hold('NEXT_PHASE_TRAP')

                def fence(label, _deadline):
                    if label=='after-apply-priority':
                        for lane in paths:
                            push(lane)
                    if label=='before-save-tail':
                        raise terminal

                class Response(http.client.HTTPResponse):
                    def read(self, *args, **kwargs):
                        body = super().read(*args, **kwargs)
                        if self.is_apply and when=='after-body':
                            push('ppp')  # Body complete, but the caller has not decoded it.
                        return body

                class Wire(real):
                    def request(self, method, url, *args, **kwargs):
                        self.is_apply = url.endswith('/deploy')
                        response_class = Response
                        def response(*args, **kwargs):
                            reply = response_class(*args, **kwargs)
                            reply.is_apply = self.is_apply
                            return reply
                        self.response_class = response
                        if self.is_apply and when=='before-send':
                            push('ppp')  # Client has not sent any bytes.
                        return super().request(method, url, *args, **kwargs)

                    def getresponse(self):
                        if self.is_apply and when=='in-flight':
                            push('ppp')  # Request sent, complete ACK not read.
                        return super().getresponse()

                class CopiedReplyWindow(insert.Window):
                    def request(self, method, path, **kwargs):
                        result = super().request(method,path,**kwargs)
                        if path.endswith('/deploy') and when=='after-reply':
                            push('ppp')  # The bounded ACK was already read and decoded.
                        return result

                with (model := PanelModel()).serve(), patch.object(http.client, 'HTTPConnection', Wire):
                    window = CopiedReplyWindow(session, read=model.observe, probes=insert.ProbeWindow(
                        opened,events.append,ppp_epoch=epoch), retain=events.append, timeout=2,ppp_fence=fence)
                    is_during = when=='in-flight'
                    failure, expected = ((ppp.Hold,'NEXT_PHASE_TRAP') if is_during else
                                         (insert.Hold,'FIVE_INSERT_PPP_DURING_UNPROVED'))
                    with self.assertRaisesRegex(failure, expected):
                        window.run(model.cards,model.opening)
                    self.assertEqual(sum(r['kind']=='insert-interruption' for r in events), 3 if is_during else 0)
                    self.assertTrue(session._unknown)

    def test_sampler_context_cannot_suppress_consumed_stop_and_advance(self):
        epoch = ppp.LacEpoch(31, 41, 7, 28, (1, 2, 3, 4))
        paths = {'default': insert.OLD_DEFAULT, 'geo': insert.GEO, 'ppp': insert.OLD_PPP}
        real = http.client.HTTPConnection
        stop = ppp.Hold('FORK_PPP_P_SESSION_CHANGED')
        for suppress_stop in (False, True):
            with self.subTest(suppress_stop=suppress_stop):
                rows, events, caught, fences = Queue(), [], [], []
                session = SimpleNamespace(check=lambda:3, _unknown=False, _spent=set(), _operations=set(),
                    _setup_identity=False, _onboarding_wizard=False, _broadcast_wire=None,
                    _cookie='offline-session', _csrf='offline-csrf')

                def push(lane):
                    rows.put((lane, time.monotonic(), insert.Sample(uuid4().hex, paths[lane], 'ok',
                              'a' * 64, epoch if lane == 'ppp' else None)))

                @contextmanager
                def opened(_phase, _deadline):
                    for lane in paths:
                        push(lane)
                    try:
                        yield rows
                    except ppp.Hold as exc:
                        caught.append(exc)
                        if not suppress_stop or exc is not stop:
                            raise

                def fence(label, _deadline):
                    fences.append(label)
                    if label=='after-apply-priority':
                        for lane in paths:
                            push(lane)
                    if label=='before-preview-apply-tail':
                        self.fail('sampler STOP did not fence the next Save')

                class Wire(real):
                    def request(self, method, url, *args, **kwargs):
                        self.is_apply = url.endswith('/deploy')
                        return super().request(method, url, *args, **kwargs)

                    def getresponse(self):
                        if self.is_apply:
                            push('ppp')  # The valid in-flight sample precedes the STOP.
                            rows.put(stop)
                        return super().getresponse()

                with (model := PanelModel()).serve(), patch.object(http.client, 'HTTPConnection', Wire):
                    window = insert.Window(session, read=model.observe, probes=insert.ProbeWindow(
                        opened,events.append,ppp_epoch=epoch), retain=events.append, timeout=2,ppp_fence=fence)
                    with self.assertRaises(ppp.Hold) as result:
                        window.run(model.cards,model.opening)
                    self.assertIs(result.exception, stop)
                    self.assertEqual(caught, [stop])
                    self.assertNotIn('before-save-tail', fences)
                    self.assertEqual([method for method,*_ in model.calls if method!='GET'],
                                     ['PUT', 'POST', 'POST'])
                    self.assertTrue(session._unknown)
                    self.assertFalse(any(r['kind']=='insert-interruption' for r in events))

    def test_r1_checkpoint_precedes_save_and_preview_even_without_p_loss(self):
        for label, mutation_count in (('before-save-priority', 0), ('before-preview-apply-priority', 1)):
            with self.subTest(label=label):
                session = SimpleNamespace(check=lambda:3, _unknown=False, _spent=set(), _operations=set(),
                    _setup_identity=False, _onboarding_wizard=False, _broadcast_wire=None,
                    _cookie='offline-session', _csrf='offline-csrf')

                def fence(current, _deadline):
                    if current==label:
                        raise ppp.Hold('FORK_PPP_R1_SESSION_CHANGED')

                def no_probes(*_args):
                    self.fail('lost R1 must stop before write sampling')

                with (model := PanelModel()).serve():
                    window = insert.Window(session,read=model.observe,probes=no_probes,retain=lambda _:None,
                                           timeout=2,ppp_fence=fence)
                    with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_R1_SESSION_CHANGED'):
                        window.run(model.cards,model.opening)
                    self.assertEqual(sum(method!='GET' for method,*_ in model.calls), mutation_count)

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

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            on_reply(time.monotonic())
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

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            sent.append(True)
            push('ppp', (), status='miss', ppp_epoch=replacement)
            on_reply(time.monotonic())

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

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            rows.put(('ppp', time.monotonic(), insert.Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply(time.monotonic())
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
            self.assertEqual(fences,['before-save-priority','before-preview-apply-priority',
                                     'before-apply-priority','after-apply-priority'])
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
            self.assertEqual(fences,['before-save-priority','before-preview-apply-priority','before-apply-priority'])
            self.assertFalse(any(path.endswith('/deploy') for _,path,_,_ in model.calls))
            self.assertFalse(any(r['kind']=='insert-interruption' for r in events))
            self.assertTrue(session._unknown)

    def test_original_producer_can_report_stop_at_join_after_all_lanes_recovered(self):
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
            rows.put(ppp.Hold('FORK_PPP_P_SESSION_CHANGED'))

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            rows.put(('ppp', time.monotonic(), insert.Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply(time.monotonic())
            push_ok()

        probe = insert.ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
            probe('apply-priority', paths, paths, write, time.monotonic() + 1)
        self.assertFalse(any(r['kind']=='insert-interruption' for r in events))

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

        def write(*, before_dispatch, on_dispatch, on_reply):
            before_dispatch()
            on_dispatch()
            rows.put(('ppp', time.monotonic(), insert.Sample(uuid4().hex, (), 'miss', 'a' * 64, epoch)))
            on_reply(time.monotonic())
            push_ok()

        probe = insert.ProbeWindow(opened, events.append, ppp_epoch=epoch)
        with self.assertRaisesRegex(ppp.Hold,'FORK_PPP_P_SESSION_CHANGED'):
            probe('apply-priority', paths, paths, write, time.monotonic() + 1)
        self.assertFalse(any(r['kind']=='insert-interruption' for r in events))
