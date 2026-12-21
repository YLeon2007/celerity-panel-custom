"""Offline exercise of the exact TEST B book (no guest/native traffic claims)."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import time
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

import simple_fork_baseline as baseline
import simple_fork_scenario as sf
import vm_panel


def obj(n):
    return f'{n:024x}'


def pin(data):
    return hashlib.sha256(data.encode()).hexdigest()


class Clock:
    ns = 8 * sf.NS

    def time_ns(self):
        return 5_000 * sf.NS + self.ns

    def monotonic_ns(self):
        return self.ns

    def sleep(self, seconds):
        self.ns += round(seconds * sf.NS)


class Lab:
    """Injected evidence only. Actual PanelSession issues every wire request."""

    def __init__(self, testcase, fault=None):
        self.t, self.fault, self.clock = testcase, fault, Clock()
        self.plan = sf.Plan(obj(1), obj(2), obj(3), obj(4), obj(5), obj(6), sf.Target('geo.test', '1' * 64),
                            sf.Target('default.test', '2' * 64), 3,
                            sf.Limits(cut=8, recover=8, read=2, apply_wire=3, preview_wire=3))
        self.desired = self.applied = None
        self.events, self.wire, self.notes, self.journals, self.journal_reads = [], [], [], {}, set()
        self.change_timeouts = []
        self.labels = ['opening']
        self.active_cut, self.restored_ns, self.reserve_switched = None, None, None
        self.switch_ns = self.clock.time_ns() - sf.NS
        self.panel = vm_panel.PanelSession(lambda: 260, 'fixture-cookie', 'fixture-csrf')
        self.joined = False

    def draft(self):
        p = self.plan
        return dict(linkId=p.anchor, gatewayId=p.default, geoGatewayId=p.geo, reserveNodeId=self.desired,
                    appliedReserveNodeId=self.applied, options=[dict(nodeId=p.reserve)])

    def http(self, method, path, timeout, headers, raw):
        t, p = self.t, self.plan
        self.clock.sleep(.01)
        t.assertGreater(timeout, 0)
        t.assertEqual(headers['Cookie'], 'fixture-cookie')
        t.assertEqual(headers['Origin'], 'http://127.0.0.1:3000')
        t.assertEqual(headers['Sec-Fetch-Site'], 'same-origin')
        if method != 'GET':
            t.assertEqual(headers['X-CSRF-Token'], 'fixture-csrf')
            t.assertEqual(headers['Content-Type'], 'application/json')
        else:
            t.assertNotIn('X-CSRF-Token', headers)
            t.assertIsNone(raw)
        op = headers.get('X-Rebuild-Operation-Id')
        if op:
            t.assertEqual(UUID(op).version, 4)
            t.assertEqual(headers['X-Rebuild-Operation-Journal'], '1')
        body = json.loads(raw) if raw else None
        self.wire.append((method, path, body, op))
        if method == 'GET' and path == sf.RESERVE + p.primary:
            row = {'chains': [self.draft()]}
        elif method == 'PUT' and path == sf.RESERVE + p.anchor:
            t.assertIsNone(op)
            t.assertEqual(body, {'nodeId': p.reserve if self.applied is None else None})
            assert body is not None
            self.desired = body['nodeId']
            self.events.append(('draft', self.desired is not None))
            row = self.draft()
        elif method == 'POST' and path == sf.PREVIEW:
            adding = self.desired is not None
            self.change_timeouts.append(('preview', adding, timeout))
            if self.fault in ('slow-preview', 'late-preview'):
                self.clock.sleep(14 if self.fault == 'slow-preview' else 31)
            self.events.append(('preview', adding))
            t.assertEqual(body, {'intent': 'reserve-add-preview', 'linkId': p.anchor, 'reserveNodeId': p.reserve}
                          if adding else {'linkId': p.anchor, 'remove': False})
            order = p.add_order if adding else p.add_order[::-1]
            profiles = [{'nodeId': node, 'profiles': [dict(profile=profile, change='replace', protectedChanged=False)]}
                        for node, profile in order]
            consent = ('b' if adding or self.fault == 'reused-consent' else 'c') * 64
            restart = [dict(nodeId=node, profile=profile, estimatedSeconds=[5, 10],
                            ppp=self.fault == 'ppp-restart' and node == p.portal)
                       for node, profile in order if p.portal_restart or node != p.portal]
            row = dict(allowed=True, previewId=('d' if adding else 'e') * 128, nodes=profiles,
                       reserveRestart=dict(consentToken=consent, nodes=restart))
            if adding and self.fault != 'missing-add-selector':
                row['reserveAddNodeId'] = p.primary if self.fault == 'wrong-add-selector' else p.reserve
            self.journals[op] = 'preview'
        elif method == 'POST' and path == sf.DEPLOY:
            adding = self.desired is not None
            self.change_timeouts.append(('apply', adding, timeout))
            self.events.append(('apply', adding))
            t.assertEqual(body, {'linkId': p.anchor, 'expectedPreview': ('d' if adding else 'e') * 128,
                                 'acceptPortalRestart': ('b' if adding else 'c') * 64})
            self.journals[op] = 'apply'
            self.applied = self.desired
            if self.fault == 'lost-apply' and adding:
                raise EOFErrorAsWire()
            assert body is not None
            row = dict(executionMode='rebuild', status='succeeded', operationId=op, allowed=True,
                       previewId=body['expectedPreview'])
        elif method == 'GET' and path.startswith(sf.OPERATIONS):
            t.assertIsNone(op)
            op, _, tail = path.removeprefix(sf.OPERATIONS).partition('/')
            kind = self.journals[op]
            row = dict(operationId=op, status='succeeded')
            if tail == 'journal':
                row['kind'] = kind
                if self.fault == 'wrong-journal' and kind == 'apply':
                    row['operationId'] = 'another'
                elif op not in self.journal_reads:
                    row['status'] = 'running'
                    self.journal_reads.add(op)
            else:
                t.assertEqual(tail, '')
                t.assertEqual(kind, 'apply')
        else:
            t.fail(f'unexpected scoped call {(method, path)}')
        return 200, [], json.dumps(row).encode()

    def enroll(self, plan, challenge, timeout):
        self.events.append(('enroll',))
        carriers = tuple(sf.Carrier(a, b, 25010 + i, plan.anchor if i == 0 else obj(10+i), pin(a+b))
                         for i, (a, b) in enumerate((('R1', 'P'), ('A', 'R1'), ('B', 'R1'))))
        if self.fault == 'foreign-carrier':
            carriers = carriers[:2] + (replace(carriers[2], listener='R2'),)
        return sf.Enrollment(challenge, (carriers[0], carriers[1], carriers[2]), plan.dwell_seconds, pin(challenge),
                             plan.portal_restart)

    def flow(self, request, timeout):
        self.clock.sleep(.03)
        self.events.append(('flow', request.phase, request.lane))
        relay = 'R2' if self.active_cut else 'R1'
        bridge = 'A' if request.lane == 'geo' else 'B'
        if self.fault == 'wrong-cut-exit' and self.active_cut is not None:
            bridge = 'B'
        if self.fault == 'wrong-baseline-nonce' and request.phase == 'baseline':
            return sf.Flow('stale', request.target.host, request.target.tls_sha256, ('P', relay, bridge), pin(request.nonce))
        return sf.Flow(request.nonce, request.target.host, request.target.tls_sha256, ('P', relay, bridge), pin(request.nonce))

    def route(self, group_id, dwell_seconds, timeout):
        self.clock.sleep(.02)
        now = self.clock.time_ns()
        switch = self.switch_ns
        if self.active_cut is not None:
            active, good, switch = 'reserve', False, self.reserve_switched
        elif self.restored_ns is not None:
            elapsed = now - self.restored_ns
            switch = self.reserve_switched
            return_at = (1 if self.fault == 'early-return' else dwell_seconds + 1) * sf.NS
            if self.fault == 'dwell-only-since-release':
                return_at = dwell_seconds * sf.NS + sf.NS // 10
            if elapsed >= return_at:
                active, good, switch = 'primary', True, self.restored_ns + return_at
                self.switch_ns = switch
            else:
                active, good = 'reserve', elapsed >= sf.NS // 2
        else:
            active, good = 'primary', True
        assert switch is not None
        return sf.RouteSample(group_id, pin('controller'), now, switch, active, good, True)

    def snapshot(self):
        return {role: dict(rx=1, tx=1, rejected=0, undelivered=0) for role in ('P', 'R1', 'R2', 'A', 'B')
                if role != 'R2' or self.fault != 'fabric-missing-role'}

    @contextmanager
    def cut_carrier(self, dialer, listener, port, *, seconds):
        self.t.assertIsNone(self.active_cut)
        self.active_cut = (dialer, listener)
        self.clock.sleep(.02)
        opened = self.clock.monotonic_ns()
        expiry = opened + round(seconds * sf.NS)
        self.reserve_switched = self.clock.time_ns()
        released = None
        self.events.append(('cut', dialer, listener, port))

        def read():
            return dict(dialer=dialer, listener=listener, port=port, activatedNs=opened, expiresNs=expiry,
                        releaseRequestedNs=released, active=released is None, ambiguousTCP=0,
                        drops={'dialerToListener': 0 if self.fault == 'zero-drops' else 1, 'listenerToDialer': 0})

        try:
            yield read
        finally:
            released = self.clock.monotonic_ns()
            self.active_cut = None
            self.restored_ns = self.clock.time_ns()
            self.events.append(('release', dialer, listener))

    @contextmanager
    def ppp(self, gate):
        self.events.append(('ppp', 'opening'))
        yield self
        gate()
        self.labels.append('closing')
        self.events.append(('ppp', 'closing'))
        self.joined = True

    def checkpoint(self, label):
        self.labels.append(label)
        self.events.append(('ppp', label))
        if self.fault == 'apply-budget' and label == 'before-add':
            self.clock.sleep(self.plan.limits.change_phase - self.plan.limits.apply_reserve)
        if self.fault == 'ppp-lost' and label == 'r1-a-reserve':
            raise RuntimeError('modeled PPP loss')

    def receipt(self):
        self.t.assertTrue(self.joined)
        return {'sshExit': 0, 'checkpoints': [{'label': value} for value in self.labels]}

    def run(self):
        with patch.object(vm_panel, '_http_request', self.http):
            return sf._run(self.panel, self.plan, self, self, self.ppp, self.notes.append, clock=self.clock)


class EOFErrorAsWire(OSError):
    pass


class BookTests(unittest.TestCase):
    def test_baseline_add_remove_share_session_without_weakening_replay_guard(self):
        lab = Lab(self)
        op = str(uuid4())
        body = {'linkId': lab.plan.anchor}
        opened = baseline._Book(lab.panel, 90, self.fail, lab.notes.append)
        with patch.object(vm_panel, '_http_request', return_value=(200, [], b'{"allowed":true}')) as http:
            self.assertEqual(opened._wire('preview', 'POST', sf.PREVIEW, body=body, operation=op), {'allowed': True})
            with self.assertRaisesRegex(vm_panel._ExerciseRefusal, '^PANEL_EXERCISE_REPLAY$'):
                lab.panel.request('POST', sf.PREVIEW, expect=200, json_body=body, operation_id=str(uuid4()))
            with self.assertRaisesRegex(vm_panel._ExerciseRefusal, '^PANEL_EXERCISE_REPLAY$'):
                lab.panel.request('POST', sf.PREVIEW, expect=200,
                                  json_body={'intent': 'reserve-add-preview', 'linkId': lab.plan.anchor,
                                             'reserveNodeId': lab.plan.reserve}, operation_id=op)
            http.assert_called_once()
        lab.run()
        previews = [(req, operation) for method, path, req, operation in lab.wire
                    if method == 'POST' and path == sf.PREVIEW]
        self.assertEqual([req for req, _ in previews],
                         [{'intent': 'reserve-add-preview', 'linkId': lab.plan.anchor,
                           'reserveNodeId': lab.plan.reserve}, {**body, 'remove': False}])
        self.assertEqual(len({op, *(operation for _, operation in previews)}), 3)
        self.assertFalse(lab.panel._unknown)

    def test_run_never_gives_ppp_observer_more_than_its_cap_or_panel_time_left(self):
        lab = Lab(self)
        ppp = sf.PppInput({}, b'fixture', 'b'*64)
        def invoke_open(_panel, _plan, _witness, _faults, open_ppp, _record, *, prepare_add):
            return open_ppp(self.fail)
        for factor, left, expected in ((1,1490.125,600),(1,599.875,599),(8,8100,4800)):
            with self.subTest(factor=factor,left=left), patch.dict(os.environ, TCG_SLOWDOWN=str(factor)):
                panel = vm_panel.PanelSession(lambda:left, 'fixture-cookie', 'fixture-csrf')
                with patch.object(sf,'validate'), patch.object(sf,'_run',side_effect=invoke_open), \
                     patch.object(sf.r1_ppp_runner,'window_from_substrate') as window:
                    sf.run(panel,lab.plan,witness=lab,faults=lab,ppp=ppp,prepare_add=self.fail)
                self.assertEqual(window.call_args.kwargs['seconds'],expected)

    def test_missing_witness_refuses_before_panel_mutation(self):
        panel = vm_panel.PanelSession(lambda: 300, 'fixture-cookie', 'fixture-csrf')
        with self.assertRaisesRegex(sf.Hold, 'INPUTS'):
            sf.run(panel, None, witness=None, faults=None, ppp=None)
        self.assertFalse(panel._spent)

    def test_exact_stock_writes_and_ordered_controls(self):
        lab = Lab(self)
        result = lab.run()
        phases = ['baseline', 'added', 'p-r1-cut', 'p-r1-returned', 'r1-a-cut', 'r1-a-returned',
                  'r1-b-cut', 'r1-b-returned', 'removed']
        self.assertEqual([e for e in lab.events if e[0] == 'flow'],
                         [('flow', phase, lane) for phase in phases for lane in ('geo', 'default')])
        self.assertEqual([e for e in lab.events if e[0] in ('draft', 'preview', 'apply', 'cut', 'release')], [
            ('draft', True), ('preview', True), ('apply', True),
            ('cut', 'R1', 'P', 25010), ('release', 'R1', 'P'),
            ('cut', 'A', 'R1', 25011), ('release', 'A', 'R1'),
            ('cut', 'B', 'R1', 25012), ('release', 'B', 'R1'),
            ('draft', False), ('preview', False), ('apply', False)])
        for label, (dialer, listener) in zip(sf.FAULT_LABELS, sf.PAIRS):
            i = lab.events.index(('release', dialer, listener))
            self.assertLess(lab.events.index(('flow', label + '-cut', 'default')), i)
            self.assertGreater(lab.events.index(('flow', label + '-returned', 'geo')), i)
        self.assertEqual(lab.labels, ['opening', *sf.PPP_LABELS, 'closing'])
        self.assertEqual(len(lab.journals), 4)
        self.assertEqual(lab.journals[result['addOperationId']], 'apply')
        self.assertEqual(lab.journals[result['removeOperationId']], 'apply')
        emitted = json.dumps(lab.notes)
        for secret in ('fixture-cookie', 'fixture-csrf', 'b' * 64, 'c' * 64, 'd' * 128, 'e' * 128):
            self.assertNotIn(secret, emitted)

    def test_hot_portal_preview_accepts_only_the_other_three_restarts(self):
        lab = Lab(self)
        lab.plan = replace(lab.plan, portal_restart=False)
        self.assertEqual(lab.run()['faults'], ('p-r1', 'r1-a', 'r1-b'))

    def test_foreign_carrier_or_synthetic_replayed_flow_blocks_before_add(self):
        for fault, reason in [('foreign-carrier', 'CARRIER'), ('wrong-baseline-nonce', 'FLOW'),
                              ('fabric-missing-role', 'FABRIC_OPENING')]:
            with self.subTest(fault=fault):
                lab = Lab(self, fault)
                with self.assertRaisesRegex(sf.Hold, reason):
                    lab.run()
                self.assertFalse(lab.wire)

    def test_preview_cannot_authorize_ppp_restart_or_reused_consent(self):
        for fault, reason, writes in [('ppp-restart', 'RESTART_SCOPE', []),
                                      ('reused-consent', 'RESTART_CONSENT', [('apply', True)])]:
            with self.subTest(fault=fault):
                lab = Lab(self, fault)
                with self.assertRaisesRegex(sf.Hold, reason):
                    lab.run()
                self.assertEqual([e for e in lab.events if e[0] == 'apply'], writes)

    def test_add_preview_requires_exact_reserve_node_before_apply(self):
        for fault in ('missing-add-selector', 'wrong-add-selector'):
            with self.subTest(fault=fault):
                lab = Lab(self, fault)
                with self.assertRaisesRegex(sf.Hold, '^SIMPLE_FORK_PREVIEW_RESERVE_ADD$'):
                    lab.run()
                self.assertEqual(lab.events[-1], ('preview', True))
                self.assertFalse(any(path == sf.DEPLOY for _, path, _, _ in lab.wire))

    def test_wrong_terminal_receipt_blocks_first_fault(self):
        lab = Lab(self, 'wrong-journal')
        with self.assertRaisesRegex(sf.Hold, 'JOURNAL'):
            lab.run()
        self.assertFalse(any(e[0] == 'cut' for e in lab.events))
        self.assertFalse(lab.joined)

    def test_add_and_remove_keep_full_apply_reserve_after_slow_preview(self):
        import vm_fork_entry as entry
        lab = Lab(self, 'slow-preview')
        lab.plan = replace(lab.plan, limits=entry.RESERVE_LIMITS)
        lab.panel = vm_panel.PanelSession(lambda: 600, 'fixture-cookie', 'fixture-csrf')
        limits = lab.plan.limits
        self.assertEqual(limits.apply_reserve, 60 + 3 * 8)
        self.assertEqual(limits.change_phase, 3 * 8 + 30 + 8 + limits.apply_reserve + 8)
        with patch.dict(os.environ, TCG_SLOWDOWN='8'):
            enlarged = limits.scaled()
        self.assertEqual(enlarged.preview_wire, 8 * limits.preview_wire)
        self.assertEqual(enlarged.change_phase, 8 * limits.change_phase)
        result = lab.run()
        self.assertEqual(lab.change_timeouts, [('preview', True, 30), ('apply', True, 60),
                                               ('preview', False, 30), ('apply', False, 60)])
        timings = [row for row in result['events'] if row['kind'] == 'reserve-change-timing']
        self.assertEqual([(r['phase'], r['elapsedMs'], r['completed']) for r in timings],
                         [('add-draft', 30, True), ('add-preview', 14010, True),
                          ('remove-draft', 30, True), ('remove-preview', 14010, True)])
        self.assertEqual([r['operationId'] for r in timings if r['phase'].endswith('-preview')],
                         [op for method, path, _, op in lab.wire if method == 'POST' and path == sf.PREVIEW])

    def test_late_preview_never_spends_apply_and_still_records_wire_time(self):
        import vm_fork_entry as entry
        lab = Lab(self, 'late-preview')
        lab.plan = replace(lab.plan, limits=entry.RESERVE_LIMITS)
        lab.panel = vm_panel.PanelSession(lambda: 600, 'fixture-cookie', 'fixture-csrf')
        with self.assertRaisesRegex(sf.Hold, '^SIMPLE_FORK_PREVIEW_WIRE_TIMEOUT$'):
            lab.run()
        self.assertEqual(lab.change_timeouts, [('preview', True, 30)])
        timing = lab.notes[-1]
        self.assertEqual((timing['kind'], timing['phase'], timing['elapsedMs'], timing['completed']),
                         ('reserve-change-timing', 'add-preview', 31010, False))

    def test_insufficient_settlement_budget_does_not_spend_apply(self):
        lab = Lab(self, 'apply-budget')
        with self.assertRaisesRegex(sf.Hold, 'APPLY_BUDGET'):
            lab.run()
        self.assertNotIn(('apply', True), lab.events)

    def test_lost_apply_is_not_replayed_or_followed_by_remove(self):
        lab = Lab(self, 'lost-apply')
        with self.assertRaisesRegex(vm_panel._ExerciseRefusal, 'HTTP_REPLY'):
            lab.run()
        self.assertTrue(lab.panel._unknown)
        self.assertEqual(lab.events[-1], ('apply', True))
        self.assertTrue(any(r['kind'] == 'intent' and r['phase'] == 'add-apply' for r in lab.notes))

    def test_wrong_exit_no_drops_early_return_or_ppp_loss_unwinds_fault(self):
        cases = [('wrong-cut-exit', sf.Hold, 'FLOW', 1), ('zero-drops', sf.Hold, 'FABRIC_NO_DROPS', 1),
                 ('early-return', sf.Hold, 'EARLY_RETURN', 1), ('dwell-only-since-release', sf.Hold, 'EARLY_RETURN', 1),
                 ('ppp-lost', RuntimeError, 'modeled PPP loss', 2)]
        for fault, exception, reason, cuts in cases:
            with self.subTest(fault=fault):
                lab = Lab(self, fault)
                with self.assertRaisesRegex(exception, reason):
                    lab.run()
                self.assertIsNone(lab.active_cut)
                self.assertEqual(len([e for e in lab.events if e[0] == 'release']), cuts)
                self.assertFalse(lab.joined)
                self.assertNotIn(('draft', False), lab.events)

    @unittest.skipUnless(os.getenv('C3_FORK_HTTP_PARENT_NS'), 'requires opt-in private loopback namespace')
    def test_real_loopback_stock_preview_apply_and_status_routes(self):
        namespace = os.environ['C3_FORK_HTTP_PARENT_NS']
        self.assertNotEqual(namespace, os.readlink('/proc/self/ns/net'))
        self.assertEqual(socket.if_nameindex(), [(1, 'lo')])
        repo = Path(__file__).resolve().parents[2]
        node = shutil.which('node')
        self.assertIsNotNone(node)
        assert node is not None
        deps = (repo/'node_modules').resolve(strict=True)
        cmd = ['bwrap', '--unshare-user', '--uid', '0', '--gid', '0', '--unshare-pid', '--die-with-parent', '--clearenv',
               '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
               '--proc', '/proc', '--dev', '/dev', '--ro-bind', str(repo), '/checkout',
               '--ro-bind', str(Path(node).resolve()), '/node', '--ro-bind', str(deps), '/deps',
               '--setenv', 'NODE_PATH', '/deps', '--tmpfs', '/usr/local', '--tmpfs', '/checkout/logs', '--chdir', '/',
               '--setenv', 'C3_FORK_HTTP_PARENT_NS', namespace, '--setenv', 'NODE_ENV', 'test',
               '--setenv', 'PANEL_DOMAIN', 'fixture.test', '--setenv', 'ACME_EMAIL', 'fixture@fixture.test',
               '--setenv', 'ENCRYPTION_KEY', 'x' * 32, '--setenv', 'SESSION_SECRET', 't' * 32,
               '/node', '/checkout/scripts/test-b-five/test_simple_fork_loopback.cjs']
        lab = Lab(self)
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as worker:
            assert worker.stdout is not None
            try:
                self.assertTrue(select.select([worker.stdout], [], [], 10)[0], 'stock HTTP fixture did not start')
                address = worker.stdout.readline().strip()
                if not address.isdecimal():
                    _, stderr = worker.communicate(timeout=4)
                    self.fail(f'stock HTTP fixture startup: {address!r}; {stderr}')
                with patch.dict(vm_panel.PORTS, panel=int(address)):
                    import test_simple_fork_baseline as card
                    import vm_fork_traffic as native
                    import vm_guest
                    import vm
                    p = lab.plan
                    opened, identities, _, captured = card.reserve_book(lab.notes.append, plan=p, panel=lab.panel)
                    pinned = []

                    def observe_card(stage, timeout):
                        # Separate read of the modeled writer; only unit state
                        # and native boot IDs are supplied by the offline model.
                        status, _, raw = vm_panel._http_request('GET', '/fixture/r2', timeout, {'Cookie':'fixture-cookie'})
                        self.assertEqual(status, 200)
                        row = json.loads(raw)
                        self.assertEqual(row['bridgeSha256'], None if stage == 'before' else native.digest(native.EMPTY_BRIDGE))
                        return {**card.reserve_sample(identities['R2'], stage), **row}

                    roles = {role:dict(boot=i.boot_id,dmi=i.dmi) for role,i in identities.items()}
                    progress = []
                    context = vm_guest.ActivationContext(dict(nonce='e'*32, roles=roles, seeds={}, relay={},
                        hostBoot='f'*32, sshChallenge='d'*32), {}, lab.panel, self.fail, self.fail)

                    def emit(frame):
                        line = frame.decode('ascii').strip() if isinstance(frame, bytes) else frame.strip()
                        if line.startswith('PANEL_EVENT '):
                            progress.append({**vm.decode_frame(line,'PANEL_EVENT'),'atNs':time.monotonic_ns()})
                        else:
                            evidence = vm.decode_frame(line,'PANEL_EVIDENCE')
                            raw, kind = vm_guest.evidence_bytes(evidence['sha256'], evidence['body'])
                            self.assertEqual(kind, 'r2-card-preparation')
                            pinned.append((evidence['sha256'], json.loads(raw)))

                    context._emit = emit
                    opened.record = context.record

                    op = captured.preview_operation_id
                    self.assertEqual(opened._wire('preview', 'POST', sf.PREVIEW, body={'linkId':p.anchor}, operation=op),
                                     {'allowed': True, 'previewId': 'f'*128})
                    opened.journal(op, 'preview')
                    apply = opened._wire('apply', 'POST', sf.DEPLOY, body={'linkId':p.anchor,'expectedPreview':'f'*128},
                                         operation=captured.apply_operation_id)
                    self.assertEqual(apply['operationId'], captured.apply_operation_id)
                    opened.journal(captured.apply_operation_id, 'apply')
                    for phase in ('baseline-settled','profile-snapshot-verified'):
                        opened.note(phase, operationId=captured.apply_operation_id)

                    def prepare_add():
                        self.assertEqual(lab.labels, ['opening','baseline'])
                        baseline.prepare_reserve(lab.panel,captured,opened.observe,timeout=150,reserve_observe=observe_card,
                            primary_observe=lambda *_: card.primary_sample(identities['R1']),retain=context.retain,record=context.record)
                        observation = pinned[0][1]['observationOperationId']
                        for body, operation in (
                            (dict(intent='reserve-add-observation',linkId=p.anchor,reserveNodeId=p.reserve),str(uuid4())),
                            (dict(linkId=p.anchor,remove=False),observation),
                        ):
                            with self.assertRaisesRegex(vm_panel._ExerciseRefusal, '^PANEL_EXERCISE_REPLAY$'):
                                lab.panel.request('POST',sf.PREVIEW,expect=200,json_body=body,operation_id=operation)

                    errors = []
                    def capture_error(raw):
                        errors.append(dict(vm.panel_http_error(raw), phase='EXERCISE', atNs=time.monotonic_ns()))

                    capture = vm_panel.HTTP_ERRORS.set((capture_error, ['fixture-cookie', 'fixture-csrf']))
                    try:
                        receipt = sf._run(lab.panel, p, lab, lab, lab.ppp, context.record, clock=lab.clock, prepare_add=prepare_add)
                    except (baseline.Hold, vm_panel._ExerciseRefusal) as exc:
                        self.fail(f'{exc}: {[(row["status"], row["error"]["code"]) for row in errors]}')
                    finally:
                        vm_panel.HTTP_ERRORS.reset(capture)
                    [expected_error] = errors
                    [(pin, prepared)] = pinned
                    self.assertEqual((expected_error['status'], expected_error['operationId'], expected_error['error']['code']),
                                     (409, prepared['observationOperationId'], baseline.RESERVE_BRIDGE_MISSING))
                    self.assertNotEqual(prepared['before']['mainSha256'], prepared['after']['mainSha256'])
                    case = dict(receipt, r2PreparationSha256=pin)
                    carriers = [{'linkId':p.anchor}]
                    vm.check_reserve_preparation(prepared,case,carriers,progress,errors,roles)
                    for wrong in ({**prepared,'anchorLinkId':'9'*24}, {**prepared,'observationOperationId':receipt['addOperationId']}):
                        with self.assertRaisesRegex(vm.l.Hold, 'VM_RESERVE_CARD_PREPARATION'):
                            vm.check_reserve_preparation(wrong,case,carriers,progress,errors,roles)
                    order = [event for event in progress if event.get('phase') != 'r2-card-prepared']
                    with self.assertRaisesRegex(vm.l.Hold, 'VM_RESERVE_CARD_PHASE_ORDER'):
                        vm.check_reserve_preparation(prepared,case,carriers,order,errors,roles)
                    with self.assertRaisesRegex(vm.l.Hold, 'VM_RESERVE_CARD_PHASE_EVIDENCE'):
                        vm.check_reserve_preparation(prepared,dict(case,r2PreparationSha256='9'*64),carriers,progress,errors,roles)
                    with self.assertRaisesRegex(vm.l.Hold, 'VM_RESERVE_CARD_OBSERVATION'):
                        vm.check_reserve_preparation(prepared,case,carriers,progress,[],roles)
                stdout, stderr = worker.communicate(timeout=8)
                self.assertEqual(worker.returncode, 0, stderr)
                self.assertEqual(stdout.strip(), 'primary Apply, paired refusal, signed R2 preparation, and separate reserve Add/Remove')
                self.assertNotEqual(receipt['addOperationId'], receipt['removeOperationId'])
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=4)


if __name__ == '__main__':
    unittest.main()
