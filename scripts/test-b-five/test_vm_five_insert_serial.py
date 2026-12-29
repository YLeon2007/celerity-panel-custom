"""Offline insertion timing on the stock serial path; no native traffic or VM."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
from pathlib import Path
from queue import Queue
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import launcher as l
import vm
import vm_five_insert as insert
import insert_history_model as history
from insert_history_model import ProbeWindow, Sample
import vm_guest as guest
import vm_insert_timing as replay_timing


NONCE, SSH, ARCHIVE = 'a'*32, 'b'*32, 'c'*64
HOST = 'f0000000-0000-4000-8000-000000000001'
PLAN = {'payloadSha256': '1'*64}
PRIVATE = 'synthetic-private-subscribe-response'
FLOW = dict(kind='insert-flow', phase='apply-middle', lane='default', status='ok',
            path=('P','R1','R2','B'), evidenceSha256='d'*64, observedNs=100)
BOUNDS = dict(kind='insert-interruption', phase='apply-priority', lane='default', boundsNs=[[1,2,3,4]])


def digest(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def event(row, seq=1, **envelope):
    # Host-side adversarial input that never passes through ActivationContext.
    return guest.serial_frame('PANEL_EVENT', dict(nonce=NONCE, seq=seq, sha256=digest(row), **row) | envelope)


class InsertSerial(unittest.TestCase):
    def replay(self, produce, *, exercise=l.VM_FIVE_INSERT, guest_insert=True, refusal=None):
        roles, seeds = {}, {}
        for i, (role, address) in enumerate(guest.ROLES.items(), 1):
            slot, files = guest.slot(role), f'{i:064x}'
            roles[role] = dict(role=role, nonce=f'{i:032x}', address=address, slot=slot, filesSha256=files,
                               boot=f'a0000000-0000-4000-8000-{i:012x}', dmi=f'b0000000-0000-4000-8000-{i:012x}',
                               release=vm.RELEASE, pid1='systemd', mac='52:54:00:77:57:%02x' % (i+1))
            seeds[role] = dict(slot=slot, filesSha256=files, diskSha256=f'{i+5:064x}')
        files = {'lac_debs': [0, ARCHIVE], 'panel_payload': [0, PLAN['payloadSha256']]}
        legacy = l.VM_FIVE_MODULES if exercise == l.VM_FIVE_ORDINARY else l.VM_EXERCISE_MODULES
        names = l.VM_INSERT_MODULES if guest_insert else legacy
        files.update({'exercise-'+name: [0, '0'*64] for name in names})
        if guest_insert:
            files['exercise-vm_fork_controller.py'] = [0, '0'*64]
        manifest = dict(role='P', files=files)
        end = time.monotonic()+vm.PANEL_RETURN_SECONDS+8
        relay = dict(role='R1', archiveSha256=ARCHIVE)
        # No fabric/backend methods are available if anything attempts a dispatch.
        bridge = vm.activation_fault_bridge(None, NONCE, end, exercise, record=lambda _: self.fail('unexpected dispatch'))
        host, peer = socket.socketpair()
        with host, peer, tempfile.TemporaryDirectory() as temp, ThreadPoolExecutor(1) as pool:
            work = Path(temp)
            host.settimeout(.1)
            peer.settimeout(3)

            def worker():
                try:
                    with peer.makefile('rb') as commands:
                        data = guest.activation_args(commands.readline(guest.SERIAL_LIMIT).rstrip(b'\n'), manifest, SSH)
                    self.assertEqual(data['nonce'], NONCE)
                    for phase in vm.ACTIVATION_PHASES[:vm.ACTIVATION_PHASES.index('EXERCISE')+1]:
                        peer.sendall(f'PANEL_PHASE {NONCE} {phase}\n'.encode())
                    session = SimpleNamespace(check=lambda: end-time.monotonic())
                    ctx = guest.ActivationContext(data, manifest, session, None, peer.sendall)
                    produce(ctx, peer.sendall)
                    peer.sendall(guest.serial_frame('PANEL', dict(nonce=NONCE, boot=roles['P']['boot'], **PLAN,
                                      status='HOLD', waits={}, disposed=True, reason='PANEL_EXERCISE_HOLD')))
                finally:
                    peer.shutdown(socket.SHUT_WR)

            future = pool.submit(worker)
            portal = {'role': 'P', 'socket': host, 'buffer': b'', 'proc': SimpleNamespace(poll=lambda: None)}
            with patch.object(vm, 'WORK', work), patch.object(vm, 'gate', lambda: None), bridge:
                def qualify():
                    return vm.qualify_panel([portal], roles, PLAN, end, bridge=bridge,
                                            activation=(seeds, {'challenge':SSH}, relay, HOST))
                if refusal is None:
                    self.assertEqual(qualify()['status'], 'HOLD')
                else:
                    with self.assertRaisesRegex(l.Hold, '^'+refusal+'$'):
                        qualify()
            future.result(timeout=2)
            self.assertEqual(list((work/'native-evidence').iterdir()), [])
            return (work/'activation-progress.jsonl').read_bytes()

    def test_probe_window_numeric_fields_survive_the_stock_durable_sink(self):
        old = dict(default=('P','R1','B'), geo=('P','R1','A'), ppp=('R1','B'))
        new = dict(old, default=('P','R1','R2','B'), ppp=('R1','R2','B'))
        batches = [
            [('default',1,'ok'), ('geo',2,'ok'), ('ppp',3,'ok')],
            [('default',5,'miss'), ('default',6,'miss'), ('ppp',7,'miss'),
             ('default',8,'ok'), ('default',9,'miss')],
            [('geo',11,'ok'), ('ppp',12,'ok'), ('default',13,'ok')],
        ]
        # Whole milliseconds in a separately fixed producer clock; the host's atNs is different.
        stamps = {i: 1000_000_000_000+i*1_000_000 for i in range(14)}
        known_flows = []
        clock = [1000.0]
        queue = Queue()
        original_get = queue.get

        def push(index):
            for lane, at, status in batches[index]:
                paths = old if index == 0 else new
                path = paths[lane] if status == 'ok' else ()
                evidence = hashlib.sha256(f'synthetic-sample:{at}'.encode()).hexdigest()
                known_flows.append(dict(kind='insert-flow', phase='apply-middle', lane=lane,
                                   status=status, path=list(path), evidenceSha256=evidence, observedNs=stamps[at]))
                queue.put((lane, stamps[at]/1_000_000_000, Sample(f'{at:032x}', path, status, evidence)))

        @contextmanager
        def open_samples(phase, deadline):
            self.assertEqual((phase, deadline), ('apply-middle', 1001.0))
            push(0)
            clock[0] = 1000.004
            yield queue

        def write():
            push(1)
            clock[0] = 1000.010

        def get(*args, **kwargs):
            if queue.empty():
                push(2)
                clock[0] = 1000.014
            return original_get(*args, **kwargs)

        def produce(ctx, _emit):
            with patch.object(history, 'time', SimpleNamespace(monotonic=lambda: clock[0])), patch.object(queue, 'get', get):
                ProbeWindow(open_samples, ctx.record)('apply-middle', old, new, write, 1001.0)

        journal = self.replay(produce)
        rows = [json.loads(line) for line in journal.splitlines()]
        flow = [r for r in rows if r['kind'] == 'insert-flow']
        summary = [r for r in rows if r['kind'] == 'insert-interruption']
        envelope = {'nonce','seq','sha256','atNs'}
        self.assertEqual([{k:v for k,v in row.items() if k not in envelope} for row in flow], known_flows)
        expected_bounds = {'default': [[1,5,6,8], [8,9,9,13]], 'geo': [], 'ppp': [[3,7,7,12]]}
        self.assertEqual([(r['lane'], r['boundsNs']) for r in summary],
                         [(lane, [[stamps[t] for t in episode] for episode in episodes])
                          for lane, episodes in expected_bounds.items()])
        # Independently reconstruct the maximal runs of misses from durable observations.
        for row in summary:
            readings = [(r['observedNs'], r['status']) for r in flow if (r['phase'],r['lane']) == (row['phase'],row['lane'])]
            misses = [i for i, (_, status) in enumerate(readings) if status == 'miss']
            self.assertEqual(row['boundsNs'], [
                [readings[first-1][0], readings[first][0], readings[last][0], readings[last+1][0]]
                for first, last in zip((i for i in misses if readings[i-1][1] == 'ok'),
                                       (i for i in misses if readings[i+1][1] == 'ok'), strict=True)])
        for seq, row in enumerate(rows, 1):
            self.assertEqual((row['nonce'], row['seq']), (NONCE, seq))
            self.assertEqual(row['sha256'], digest({k:v for k,v in row.items() if k not in envelope}))
            self.assertGreater(row['atNs'], 0)
        replay = replay_timing.recompute_journal(BytesIO(journal), 'apply-middle')
        self.assertEqual({lane:[(r['missSampleSpanNs'],r['enclosingOkGapNs']) for r in segments]
                          for lane,segments in replay.items()},
                         {'default':[(1_000_000,7_000_000),(0,5_000_000)],'geo':[],'ppp':[(0,9_000_000)]})
        for corrupted, code in (
            (journal.replace(str(stamps[1]).encode(),str(stamps[1]+1).encode(),1), 'DIGEST'),
            (b'\n'.join(journal.splitlines()[1:])+b'\n', 'ENVELOPE'),
            (journal[:-1], 'JOURNAL'),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(replay_timing.TimingRefused, code):
                replay_timing.recompute_journal(BytesIO(corrupted), 'apply-middle')

    def test_guest_checks_complete_schema_before_serializing_or_spending_a_sequence(self):
        def produce(ctx, _emit):
            malformed = (
                dict(FLOW, observedNs=1 << 20000),  # CPython itself will not decimal-encode this.
                dict(FLOW, observedNs=True), dict(FLOW, observedNs=100.0),
                dict(FLOW, observedNs=0), dict(FLOW, observedNs=-1),
                dict(FLOW, status='miss'), dict(FLOW, evidenceSha256=PRIVATE),
                dict(FLOW, phase='delete-geo'), dict(FLOW, phase='apply-tail'),
                dict(FLOW, path=['P','R1','R2','B']), dict(FLOW, path=('P','R1',PRIVATE)),
                dict(FLOW, lane='main'), dict(FLOW, rawHttp=PRIVATE),
                dict(BOUNDS, boundsNs=[[1,2,3,None]]), dict(BOUNDS, boundsNs=[[1,2,3,2**63]]),
                dict(BOUNDS, boundsNs=[[1,2,True,4]]), dict(BOUNDS, boundsNs=[[1,3,2,4]]),
                dict(BOUNDS, boundsNs=[[1,2,3,4],[3,5,6,7]]),
                dict(BOUNDS, boundsNs=[[1,1,1,1]]*45),
                {k:v for k,v in BOUNDS.items() if k != 'boundsNs'},
            )
            for i, row in enumerate(malformed):
                with self.subTest(invalid=i), self.assertRaisesRegex(RuntimeError, '^PANEL_ACTIVATION_INSERT_TIMING$'):
                    ctx.record(row)
            ctx.record(dict(FLOW, observedNs=2**63-1))

        raw = self.replay(produce)
        row, = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual((row['seq'], row['observedNs']), (1, 2**63-1))
        self.assertNotIn(PRIVATE.encode(), raw)

    def test_host_refuses_old_malformed_or_relabelled_insert_frames_before_append(self):
        cases = (
            ('old flow label only', event({'kind':'insert-flow','phase':'apply-middle'}), 'VM_ACTIVATION_INSERT_TIMING'),
            ('old summary label only', event({'kind':'insert-interruption','phase':'delete-old'}), 'VM_ACTIVATION_INSERT_TIMING'),
            ('boolean stamp', event(dict(FLOW, observedNs=True)), 'VM_ACTIVATION_INSERT_TIMING'),
            ('big stamp', event(dict(FLOW, observedNs=10**900)), 'VM_ACTIVATION_INSERT_TIMING'),
            ('overflow stamp', event(dict(FLOW, observedNs=2**63)), 'VM_ACTIVATION_INSERT_TIMING'),
            ('extra payload', event(dict(FLOW, subscription=PRIVATE)), 'VM_ACTIVATION_INSERT_TIMING'),
            ('foreign role', event(dict(FLOW, path=['P','R1',PRIVATE])), 'VM_ACTIVATION_INSERT_TIMING'),
            ('unobserved phase', event(dict(FLOW, phase='delete-chain')), 'VM_ACTIVATION_INSERT_TIMING'),
            ('unordered bounds', event(dict(BOUNDS, boundsNs=[[1,3,2,4]])), 'VM_ACTIVATION_INSERT_TIMING'),
            ('too many bounds', event(dict(BOUNDS, boundsNs=[[1,1,1,1]]*45)), 'VM_ACTIVATION_INSERT_TIMING'),
            ('duplicate stamp', event(FLOW).replace(b'"observedNs":100', b'"observedNs":101,"observedNs":100'),
             'VM_ACTIVATION_JSON'),
            ('changed stamp', event(FLOW).replace(b'"observedNs":100', b'"observedNs":101'), 'VM_ACTIVATION_INSERT_DIGEST'),
            ('foreign nonce', event(FLOW, nonce='0'*32), 'VM_ACTIVATION_EVENT'),
            ('boolean sequence', event(FLOW, seq=True), 'VM_ACTIVATION_EVENT'),
        )
        for label, wire, reason in cases:
            with self.subTest(label=label):
                self.assertEqual(self.replay(lambda _, emit: emit(wire), refusal=reason), b'')

    def test_ordinary_and_simple_keep_old_bytes_and_do_not_adopt_insert_schema(self):
        for exercise, kind in ((l.VM_FIVE_ORDINARY, 'five-ordinary-flow-hold'), (l.VM_EXERCISE, 'switch-timing')):
            with self.subTest(exercise=exercise):
                ordinary = exercise == l.VM_FIVE_ORDINARY
                legacy = dict(kind=kind, phase='main' if ordinary else 'failover', rawHttp=PRIVATE)
                if not ordinary:
                    legacy['elapsedMs'] = 100
                emitted = []

                def produce(ctx, emit):
                    with self.assertRaisesRegex(RuntimeError, '^PANEL_ACTIVATION_INSERT_SCOPE$'):
                        ctx.record(FLOW)
                    def save(frame):
                        emitted.append(frame)
                        emit(frame)
                    with patch.object(ctx, '_emit', save):
                        ctx.record(legacy)

                raw = self.replay(produce, exercise=exercise, guest_insert=False)
                public = {'nonce':NONCE, 'seq':1, **{k:v for k,v in legacy.items() if k != 'rawHttp'}, 'sha256':digest(legacy)}
                self.assertEqual(emitted, [b'PANEL_EVENT '+json.dumps(public, separators=(',', ':')).encode()+b'\n'])
                legacy_fields = {'check':'main','reason':'flow-unproved'} if ordinary else {}
                self.assertEqual(raw, json.dumps({**public, **legacy_fields, 'atNs':json.loads(raw)['atNs']}).encode()+b'\n')
                self.assertNotIn(PRIVATE.encode(), raw)
                self.assertEqual(self.replay(lambda _, emit: emit(event(FLOW)), exercise=exercise,
                                             guest_insert=False, refusal='VM_ACTIVATION_INSERT_SCOPE'), b'')
                self.assertEqual(self.replay(lambda _, emit: emit(event(dict(kind=kind, phase=legacy['phase'], observedNs=100))),
                                             exercise=exercise, guest_insert=False, refusal='VM_ACTIVATION_EVENT'), b'')

    def test_exact_max_summary_and_last_event_fit_but_next_event_refuses(self):
        start = 2**63 - 44*4
        body = dict(BOUNDS, boundsNs=[list(range(t,t+4)) for t in range(start,2**63,4)])
        frame_sizes = []

        def produce(ctx, emit):
            for _ in range(guest.INSERT_REGULAR_EVENTS-1):
                ctx.record({'kind':'state'})
            def save(frame):
                frame_sizes.append(len(frame))
                emit(frame)
            with patch.object(ctx, '_emit', save):
                ctx.record(body)
                with self.assertRaisesRegex(RuntimeError, '^PANEL_ACTIVATION_EVENT_BOUND$'):
                    ctx.record(FLOW)

        raw = self.replay(produce)
        self.assertEqual(frame_sizes, [3835])
        rows = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual([r['seq'] for r in rows], list(range(1,guest.INSERT_REGULAR_EVENTS+1)))
        self.assertEqual({k:rows[-1][k] for k in body}, body)
        self.assertEqual(rows[-1]['sha256'], digest(body))

    def test_inventory_is_not_an_insert_timing_or_legacy_evidence_payload(self):
        inventory = {'kind':'five-insert-inventory', 'cardSettings':{}, 'links':{}, 'native':{'raw':PRIVATE}}
        raw = json.dumps(inventory, separators=(',', ':')).encode()

        def produce(ctx, _emit):
            with self.assertRaisesRegex(RuntimeError, '^PANEL_ACTIVATION_EVIDENCE_SHAPE$'):
                ctx.retain(hashlib.sha256(raw).hexdigest(), raw)

        self.assertEqual(self.replay(produce), b'')

    def test_card_events_are_one_closed_projection_from_guest_to_durable_host_log(self):
        telemetry = dict(kind='insert-card-telemetry',phase='bookend',role='P',fields=['traffic.tx','updatedAt'])
        drift = dict(kind='insert-card-drift',phase='state',role='R1',fields=['xray.accessLogs.enabled'])
        invalid = dict(drift, values=[PRIVATE])
        def produce(ctx, _emit):
            ctx.record(telemetry)
            ctx.record(drift)
            with self.assertRaisesRegex(RuntimeError, '^PANEL_ACTIVATION_INSERT_CARD_EVENT$'):
                ctx.record(invalid)
            ctx.flush_insert_card_telemetry()
        rows = [json.loads(row) for row in self.replay(produce).splitlines()]
        self.assertEqual([{k:v for k,v in row.items() if k not in ('nonce','seq','sha256','atNs')} for row in rows],
                         [drift,telemetry])
        self.assertEqual([row['sha256'] for row in rows],[digest(drift),digest(telemetry)])
        for foreign, reason in ((invalid,'VM_ACTIVATION_INSERT_CARD_EVENT'),
                                 (dict(drift,fields=['foo', 'foo']),'VM_ACTIVATION_INSERT_CARD_EVENT')):
            with self.subTest(reason=reason, fields=foreign['fields']):
                self.assertEqual(self.replay(lambda _,emit:emit(event(foreign)),refusal=reason),b'')
        self.assertEqual(self.replay(lambda _,emit:emit(event(telemetry)),exercise=l.VM_FIVE_ORDINARY,
                          guest_insert=False,refusal='VM_ACTIVATION_INSERT_SCOPE'),b'')

    def test_card_storm_leaves_room_for_full_drift_and_core_progress(self):
        roles = tuple(guest.ROLES)
        def pin(settings, changes):
            telemetry = {name: value*43 for name, value in changes.items()}
            return dict(settings=settings, telemetry=telemetry, settingsSha256=digest(settings),
                        telemetrySha256=digest(telemetry))

        # 19 NativeRead calls: 19 bookends and 18 comparisons with the
        # previous State. Assume that a cron write changes all five roles
        # between every observation. Include a field first seen at the end.
        def storm(ctx):
            for n, phase in enumerate(('bookend','state')*18+('bookend',)):
                extras = {'traffic.lastUpdate':'f'} if n>=35 else {}
                before = (pin({}, {'onlineUsers':'a', 'traffic.tx':'b'}),)*5
                after = (pin({}, {'onlineUsers':'c', 'traffic.tx':'d', **extras}),)*5
                insert.compare_cards(before, after, ctx.record, phase)

        storm_failures = []
        def produce(ctx, emit):
            for _ in range(304):
                ctx.record({'kind':'state'})
            try:
                storm(ctx)
            except RuntimeError as exc:
                storm_failures.append(str(exc))
                return
            left = {f'parent.child.field{i:03d}':'e'*43 for i in range(160)}
            right = {f'parent.other.field{i:03d}':'g'*43 for i in range(160)}
            with self.assertRaisesRegex(insert.CardDrift, '^FIVE_INSERT_CARD_DRIFT$'):
                insert.compare_cards((pin(left,{}),)*5, (pin(right,{}),)*5, ctx.record, 'state')
            ctx.flush_insert_card_telemetry()
            emit(event(FLOW, seq=385))

        rows = [json.loads(line) for line in self.replay(produce, refusal='VM_ACTIVATION_EVENT').splitlines()]
        self.assertEqual(storm_failures, [], 'telemetry consumed the activation event budget')
        self.assertEqual(len(rows), guest.ACTIVATION_EVENT_LIMIT)
        self.assertEqual([row['seq'] for row in rows], list(range(1,385)))
        telemetry = [row for row in rows if row.get('kind')=='insert-card-telemetry']
        self.assertEqual({(row['role'],row['phase']) for row in telemetry},
                         {(role,phase) for role in roles for phase in ('state','bookend')})
        self.assertEqual(len(telemetry), 10)
        for row in telemetry:
            self.assertEqual(row['fields'], ['onlineUsers','traffic.lastUpdate','traffic.tx'])
        for role in roles:
            fields = [f for row in rows if row.get('kind')=='insert-card-drift' and row['role']==role
                      for f in row['fields']]
            self.assertEqual(fields, sorted([f'parent.{part}.field{i:03d}'
                                            for part in ('child','other') for i in range(160)]))

    def test_insert_entry_flushes_at_success_or_hold_and_never_masks_primary(self):
        telemetry = dict(kind='insert-card-telemetry',phase='state',role='R2',fields=['traffic.rx'])
        for failure, broken_log in ((False,False),(True,False),(True,True)):
            with self.subTest(failure=failure, broken_log=broken_log):
                def produce(ctx, emit):
                    def activate(_session, context):
                        context.record(telemetry)
                        if failure:
                            raise insert.CardDrift()
                        context._spent.add(guest.INSERT_MIDDLE_CARRIER)
                        context._insert_deleted = 'modeled'
                        return {'modeled':True}
                    def sink(frame):
                        if broken_log and frame.startswith(b'PANEL_EVENT '):
                            raise OSError('modeled telemetry sink failure')
                        emit(frame)
                    with (patch.object(ctx,'_emit',sink), patch.object(ctx,'source'),
                          patch.object(guest,'ActivationContext',return_value=ctx),
                          patch.object(guest,'insert_case',side_effect=lambda case,_:case),
                          patch.object(insert,'activate',side_effect=activate),
                          patch.dict(guest.sys.modules), patch.object(guest.sys,'path',guest.sys.path.copy())):
                        args = (vm.panel_runtime, {'nonce':NONCE}, ctx._manifest, ctx._session, None, emit)
                        if failure:
                            with self.assertRaisesRegex(insert.CardDrift,'^FIVE_INSERT_CARD_DRIFT$'):
                                guest.run_activation(*args)
                        else:
                            guest.run_activation(*args)
                rows = [json.loads(line) for line in self.replay(produce).splitlines()]
                self.assertEqual([row['kind'] for row in rows], [] if broken_log else [telemetry['kind']])


if __name__ == '__main__':
    unittest.main()
