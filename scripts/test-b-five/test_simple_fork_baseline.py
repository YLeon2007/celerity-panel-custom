"""Stock baseline coordinator tests (no external service or guest dispatch)."""
from contextlib import nullcontext
from dataclasses import replace
from uuid import uuid4
from pathlib import Path
from types import SimpleNamespace
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm_panel
import vm_panel_seed
import vm_guest


class Shape(unittest.TestCase):
    def test_primary_only_order_and_explicit_geo(self):
        cards = {k: f'{i:024x}' for i, k in enumerate(('P', 'R1', 'R2', 'A', 'B'), 1)}
        p, primary, spare, geo, default = cards.values()
        draft = baseline.chain_request(cards, '11111111-1111-4111-8111-111111111111',
                                       scenario.Target('geo.testb.invalid', 'e' * 64), 10)
        self.assertEqual(draft['gatewayIds'], [default, geo])
        self.assertNotIn('reserveRelayId', draft)
        self.assertNotIn(spare, str(draft))
        self.assertEqual([(r['portalNodeId'], r['bridgeNodeId']) for r in draft['links']],
                         [(p, primary), (primary, default), (primary, geo)])
        self.assertEqual(draft['links'][-1]['geoRouting'],
                         {'enabled': True, 'domains': ['full:geo.testb.invalid'], 'geoip': []})
        self.assertEqual(len({r['tunnelPort'] for r in draft['links']}), 3)
        with self.assertRaisesRegex(baseline.Hold, 'STOCK_DWELL'):
            baseline.chain_request(cards, draft['batchId'], scenario.Target('geo.testb.invalid', 'e'*64), 5)

    def test_reserve_preparation_without_captured_primary_cannot_dispatch(self):
        panel = vm_panel.PanelSession(lambda: 240, 'fixture-cookie', 'fixture-csrf')
        with patch.object(vm_panel, '_http_request') as wire:
            with self.assertRaisesRegex(baseline.Hold, 'RESERVE_CARD_BASELINE'):
                baseline.prepare_reserve(panel, None, self.fail, timeout=90, reserve_observe=self.fail,
                                         primary_observe=self.fail, retain=self.fail)
            wire.assert_not_called()

    def test_stock_session_allowlist_is_not_widened(self):
        session = vm_panel.PanelSession(lambda: 45, 'test-cookie', 'test-token')
        book = baseline._Book(session, 30, lambda _: {}, lambda _: None)
        with patch.object(vm_panel, '_http_request', side_effect=AssertionError('outside baseline')) as wire:
            for method, path in [('DELETE', baseline.CHAIN), ('PUT', scenario.RESERVE+'a'*24),
                                 ('POST', '/api/nodes/'+'b'*24+'/setup'), ('POST', baseline.SNAPSHOT)]:
                with self.assertRaisesRegex(baseline.Hold, 'WIRE_SCOPE'):
                    book._wire('wrong', method, path, body={'linkId':'a'*24})
            wire.assert_not_called()

    def test_enrollment_requires_stock_snapshot_and_exact_native_listeners(self):
        geo = scenario.Target('geo.testb.invalid', 'a'*64)
        default = scenario.Target('else.testb.invalid', 'b'*64)
        anchor, p, r1, r2, a, b = (f'{n:024x}' for n in range(1, 7))
        plan = scenario.Plan(anchor, p, r1, r2, a, b, geo, default, 10)
        links = tuple((dialer, listener, 25101 + i, f'{i+1:024x}', f'{i+1:064x}')
                      for i, (dialer, listener) in enumerate(scenario.PAIRS))
        proofs = tuple(baseline.ListenerProof(lid, d, l, p, main, 'e'*64) for d,l,p,lid,main in links)
        with self.assertRaisesRegex(baseline.Hold, 'NATIVE_ENROLLMENT'):
            baseline.Baseline(plan, links, '', '', '').enrollment('a'*32, proofs, 'c'*64,
                                                                  dwell_seconds=10, portal_restart=True)
        settled = baseline.Baseline(plan, links, '', '', '', snapshot_verified=True)
        enrollment = settled.enrollment('a'*32, proofs, 'c'*64, dwell_seconds=10, portal_restart=True)
        self.assertEqual(enrollment.carriers[0].link_id, plan.anchor)
        self.assertEqual(enrollment.challenge, 'a'*32)
        with self.assertRaisesRegex(baseline.Hold, 'NATIVE_LISTENER'):
            settled.enrollment('a'*32, proofs[::-1], 'c'*64, dwell_seconds=10, portal_restart=True)


def identities(challenge, _timeout):
    # Only a projection of the unavailable outer guest fabric. The stock
    # identity endpoint must discover a real SSH key; never fabricate its reply.
    return tuple(baseline.Identity(role, challenge, baseline.ADDRESSES[role], f'{n:032x}', f'{n:064x}',
                  f'12345678-1234-4234-8234-{n:012x}', f'22345678-1234-4234-8234-{n:012x}')
                 for n, role in enumerate(baseline.ROLES, 1))


def reserve_book(record, *, plan=None, panel=None):
    enrolled = {i.role: i for i in identities('1'*32, 0)}
    ids = [f'{n:024x}' for n in range(1,7)]
    plan = plan or scenario.Plan(*ids, scenario.Target('geo.testb.invalid','a'*64),
                                 scenario.Target('else.testb.invalid','b'*64), 10)
    cards = dict(zip(baseline.ROLES, (plan.portal,plan.primary,plan.reserve,plan.geo,plan.default)))
    view = dict(links=[], locks=0, profileSnapshots=[{'fixture':True}], cards=[
        dict(id=cards[role], name=role, address=i.address, kind=baseline.KINDS[role], active=True,
             machineId=i.machine_id, pin=i.host_key_sha256, port=22, username='root') for role,i in enrolled.items()])
    links = tuple((dialer,listener,port,lid,pin) for (dialer,listener),port,lid,pin in
                  zip(scenario.PAIRS, (25101,25103,25102), (plan.anchor,'8'*24,'9'*24), ('a'*64,'b'*64,'b'*64)))
    view['links'] = [dict(id=lid, source=cards[listener], target=cards[dialer], tunnelPort=port, mainSha256=pin,
        status='online', active=True, reserved=False, applied={'port':port}, businessSha256='e'*64)
        for dialer,listener,port,lid,pin in links]
    panel = panel or vm_panel.PanelSession(lambda: 240, 'fixture-cookie', 'fixture-csrf')
    applied = baseline.Baseline(plan, links, str(uuid4()), str(uuid4()), str(uuid4()))
    panel._simple_fork_baseline_ack = applied
    panel._simple_fork_captured = captured = replace(applied, snapshot_verified=True)
    book = baseline._Book(panel, 150, lambda _: view, record)
    book.cards = cards
    return book, enrolled, view, captured


def reserve_sample(identity, stage):
    return {'role': 'R2', 'boot': identity.boot_id, 'dmi': identity.dmi,
            'mainSha256': ('1' if stage == 'before' else '2')*64,
            'bridgeSha256': None if stage == 'before' else vm_guest.EMPTY_BRIDGE_SHA256,
            'bridgeInactive': True, 'mainChange': None if stage == 'before' else 'replace'}


def primary_sample(identity):
    return dict(role='R1', boot=identity.boot_id, dmi=identity.dmi, mainSha256='b'*64, generationSha256='c'*64)


class ManagedAgentOpening(unittest.TestCase):
    def test_only_missing_store_dispatches_stock_sync_and_finishes_before_deploy(self):
        book = object.__new__(baseline._Book)
        book.cards = {'P': '1'*24, 'R2': '2'*24}
        book.session = SimpleNamespace(_unknown=False)
        seen = []
        book.left = lambda cap: cap
        book.note = lambda phase: seen.append(phase)
        first = '2026-12-22T10:00:00.000Z'
        last = '2026-12-22T10:00:01.000Z'
        def wire(phase, method, path, **kw):
            seen.append((phase,method,path))
            return ({'success': True, 'message': 'Синхронизация запущена'} if method == 'POST' else
                    {'name': 'R2', 'status': 'online', 'lastSync': last if phase.endswith('verify') else first})
        book._wire = wire
        samples = iter(('ready','absent','ready','ready'))
        snapshots = iter([{'cards': [{'id': '2'*24, 'name':'R2', 'kind':'relay', 'active':True}],
                           'links': [],'locks': 0,'profileSnapshots': []}]*2)
        book.observe = lambda timeout: next(snapshots)
        book.snapshot = lambda: next(snapshots)
        book.sync_managed_agents(lambda role,timeout: next(samples))
        post = [p for p in seen if isinstance(p,tuple) and p[1]=='POST']
        self.assertEqual(post,[('managed-agent-r2-sync','POST','/api/nodes/'+'2'*24+'/sync')])
        self.assertEqual(seen[-1],'managed-agent-r2-synced')
        self.assertFalse(book.session._unknown)
        self.assertIsNone(getattr(book,'_managed_agent_wire',None))
        with self.assertRaisesRegex(baseline.Hold, 'AGENT_SYNC_SCOPE'):
            book.sync_managed_agents(lambda *_: self.fail('observer replay'))

    def test_sync_ack_loss_fences_following_writes_and_other_role(self):
        book = object.__new__(baseline._Book)
        book.cards = {'P':'1'*24, 'R2':'2'*24}
        book.session = SimpleNamespace(_unknown=False)
        book.left = lambda seconds: seconds
        book.note = lambda *_: None
        book.snapshot = lambda: {'cards':[{'id':'1'*24,'name':'P','kind':'portal','active':True}],
                                 'links':[],'profileSnapshots':[]}
        effects = []
        def request(phase, method, path, **kw):
            if method == 'POST':
                effects.append(path)
                raise OSError('lost response')
            return {'name':'P','lastSync':None}
        book._wire = request
        def observe(role, _):
            self.assertEqual(role, 'P')
            return 'absent'
        with self.assertRaises(OSError):
            book.sync_managed_agents(observe)
        self.assertTrue(book.session._unknown)
        self.assertIsNone(book._managed_agent_wire)
        self.assertEqual(effects,['/api/nodes/'+'1'*24+'/sync'])

class ReservePreparation(unittest.TestCase):
    def exercise(self, fault=None):
        events, stored, calls = [], [], []
        book, ids, view, captured = reserve_book(events.append)
        p = captured.plan
        node, token = p.reserve, 'a'*128
        main = dict(profile='main', change='replace', sections=['outbounds', 'routing'], protectedChanged=False)
        bridge = dict(profile='bridge', change='create', sections=['inbounds','log','outbounds','routing'], protectedChanged=False)
        report = dict(allowed=True, previewId=token, nodes=[dict(nodeId=node, profiles=[main, bridge])],
                      idleRelayPreparation={'nodeId':node, 'mainRestart':True})
        operations = {}
        if fault == 'linked':
            view['links'][0]['target'] = node
        elif fault == 'scope':
            report['nodes'].append(dict(nodeId=p.primary, profiles=[main, bridge]))
        elif fault == 'no-create':
            bridge['change'] = 'replace'
        elif fault == 'wrong-main':
            main['sections'] = ['log']
        elif fault == 'consent':
            report['acceptClientChanges'] = 'b'*64
        elif fault == 'wrong-disclosure':
            report['idleRelayPreparation']['mainRestart'] = False

        def http(method, path, _, headers, raw):
            calls.append((method, path))
            op = headers.get('X-Rebuild-Operation-Id')
            if method == 'POST':
                self.assertEqual(headers['X-Rebuild-Operation-Journal'], '1')
                self.assertEqual(headers['X-CSRF-Token'], 'fixture-csrf')
                self.assertNotIn(op, operations)
                body = json.loads(raw)
                if body.get('intent') == 'reserve-add-observation':
                    self.assertEqual(body, {'intent':'reserve-add-observation','linkId':p.anchor,'reserveNodeId':node})
                    operations[op] = 'observation'
                    self.assertEqual(path, scenario.PREVIEW)
                    if fault == 'observation-mutation':
                        view['links'][0]['businessSha256'] = 'f'*64
                    if fault == 'health-only':
                        view['links'][0]['status'] = 'offline'
                    code = 'REBUILD_FAILED' if fault == 'wrong-observation' else baseline.RESERVE_BRIDGE_MISSING
                    return 409, [], json.dumps({'error': {'code': code}}).encode()
                self.assertEqual(body, {'nodeId':node} if path == scenario.PREVIEW else {'nodeId':node,'expectedPreview':token})
                if path == scenario.PREVIEW:
                    operations[op] = 'preview'
                    row = report
                else:
                    self.assertEqual(path, scenario.DEPLOY)
                    operations[op] = 'apply'
                    if fault == 'lost-apply':
                        raise OSError('modeled lost Apply reply')
                    row = {**report, 'operationId': op, 'executionMode': 'rebuild', 'status': 'succeeded'}
            elif path == scenario.RESERVE+p.primary:
                row = {'chains':[dict(linkId=p.anchor, gatewayId=p.default, geoGatewayId=p.geo,
                    reserveNodeId=None, appliedReserveNodeId=None, options=[{'nodeId':p.reserve}])]}
            else:
                op, _, suffix = path.removeprefix(scenario.OPERATIONS).partition('/')
                row = {'operationId': op, 'status': 'succeeded'}
                if suffix == 'journal':
                    row['kind'] = operations[op]
                    if row['kind'] == 'observation':
                        row.update(kind='preview', status='failed',
                                   error='rolled-back' if fault == 'wrong-observation-journal' else 'refused')
                    if fault == 'wrong-journal' and row['kind'] == 'apply':
                        row['operationId'] = 'unrelated'
            return 200, [], json.dumps(row).encode()

        def observe(stage, _):
            calls.append(('native', stage))
            row = reserve_sample(ids['R2'], stage)
            if fault == 'active-bridge' and stage == 'after':
                row['bridgeInactive'] = False
            if fault == 'wrong-bridge-bytes' and stage == 'after':
                row['bridgeSha256'] = 'd'*64
            if fault == 'stock-delta-mismatch' and stage == 'after':
                row['mainChange'] = 'unchanged'
            return row

        def observe_primary(stage, _):
            row = primary_sample(ids['R1'])
            if stage == 'after' and fault == 'primary-changed':
                row['generationSha256'] = 'd'*64
            return row

        def retain(pin, raw):
            self.assertEqual(vm_guest.check_evidence(pin, raw), 'r2-card-preparation')
            stored.append((pin, json.loads(raw)))

        with patch.object(vm_panel, '_http_request', http):
            call = lambda: baseline.prepare_reserve(book.session,captured,book.observe,timeout=150,
                reserve_observe=observe,primary_observe=observe_primary,retain=retain,record=events.append)
            if fault and fault != 'health-only':
                with self.assertRaises((baseline.Hold, vm_panel._ExerciseRefusal)):
                    call()
                self.assertEqual(stored, [])
                spent = len(calls)
                with self.assertRaises((baseline.Hold, vm_panel._ExerciseRefusal)):
                    call()
                self.assertEqual(len(calls), spent, 'failed preparation cannot replay even the first observation')
            else:
                call()
        return calls, stored, operations, events, book.session._unknown

    def test_card_apply_signed_then_bound_terminal_and_independent_r2_readback(self):
        for fault in (None, 'health-only'):
            with self.subTest(fault=fault):
                calls, [(pin, proof)], operations, events, unknown = self.exercise(fault)
                observation, preview, apply = operations
                self.assertEqual(calls[1:-1], [('native','before'), ('POST',scenario.PREVIEW),
                    ('GET',scenario.OPERATIONS+observation+'/journal'), ('POST',scenario.PREVIEW),
                    ('GET',scenario.OPERATIONS+preview+'/journal'), ('POST',scenario.DEPLOY),
                    ('GET',scenario.OPERATIONS+apply), ('GET',scenario.OPERATIONS+apply+'/journal'), ('native','after')])
                self.assertEqual((proof['observationOperationId'],proof['previewOperationId'],proof['operationId']),
                                 (observation,preview,apply))
                self.assertEqual(events[-1]['phase'], 'r2-card-prepared')
                self.assertEqual(events[-1]['evidenceSha256'], pin)
                self.assertNotIn('a'*128, json.dumps([events, proof]))
                self.assertFalse(unknown)

    def test_observation_http_refusal_keeps_operation_bound_check_and_redacted_message(self):
        events, errors = [], []
        book, ids, _, captured = reserve_book(events.append)
        reply = SimpleNamespace(status=409, headers=Mock(), read=lambda _: json.dumps({'error': {
            'code':'REBUILD_FIXTURE_REFUSAL', 'check':'HOST_PREFLIGHT',
            'message':'fixture-cookie refused the fixture'}, 'raw':'not retained'}).encode())
        connection = Mock()
        connection.getresponse.return_value = nullcontext(reply)
        capture = vm_panel.HTTP_ERRORS.set((errors.append, ['fixture-cookie']))
        try:
            with patch.object(vm_panel.http.client, 'HTTPConnection', return_value=connection), \
                 patch.object(book, 'reserve_opening'):
                with self.assertRaisesRegex(baseline.Hold,'RESERVE_OBSERVATION$'):
                    book.prepare_reserve(captured, lambda stage, _: reserve_sample(ids['R2'], stage),
                                         lambda *_: primary_sample(ids['R1']), self.fail)
                self.assertTrue(book.session._unknown)
                connection.request.assert_called_once()
        finally:
            vm_panel.HTTP_ERRORS.reset(capture)
        [receipt] = map(json.loads,errors)
        self.assertEqual(receipt, {'method':'POST','path':scenario.PREVIEW,'status':409,
            'operationId':events[0]['operationId'],'error':{'code':'REBUILD_FIXTURE_REFUSAL','check':'HOST_PREFLIGHT'},
            'message':'[redacted] refused the fixture','truncated':False})

    def test_card_refusal_or_lost_apply_never_advances_or_replays(self):
        for fault in ('linked','wrong-observation','wrong-observation-journal','observation-mutation','scope','no-create','wrong-main','consent',
                      'wrong-disclosure','lost-apply','wrong-journal','active-bridge','wrong-bridge-bytes',
                      'stock-delta-mismatch','primary-changed'):
            with self.subTest(fault=fault):
                calls, _, operations, _, unknown = self.exercise(fault)
                expected = (0 if fault == 'linked' else 1 if fault in ('wrong-observation','wrong-observation-journal','observation-mutation') else
                            2 if fault in ('scope','no-create','wrong-main','consent','wrong-disclosure') else 3)
                self.assertEqual(len(operations), expected)
                self.assertEqual(sum(method == 'POST' for method,_ in calls), expected)
                self.assertTrue(unknown)

class MountedStock(unittest.TestCase):
    @unittest.skipUnless(os.getenv('C3_BASELINE_STOCK'), 'explicit isolated stock test')
    def test_exact_stock_panel_and_real_mongo_first_unavailable_ssh(self):
        root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory(prefix='fork-base-') as d:
            d = Path(d)
            archive, package = d/'candidate.tar', d/'panel.zip'
            with archive.open('wb') as file:
                subprocess.run(['git', 'archive', '0bef311d167b82a07f75c78885bd7152420f9fb9'],
                    cwd=root, stdout=file, check=True, timeout=30)
            vm_panel_seed.build(package, archive, vm_panel_seed.INPUTS, Path(__file__).parent, lambda: None)
            (d/'app').mkdir()
            cmd = ['/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--disable-userns', '--clearenv',
                '--setenv', 'LC_ALL', 'C', '--setenv', 'PATH', '/usr/bin:/usr/sbin', '--cap-drop', 'ALL',
                '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', '/usr', '/usr',
                '--ro-bind', '/sys/devices/system/cpu/possible', '/sys/devices/system/cpu/possible',
                '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--ro-bind',
                str(Path(__file__).parent), '/checkout/scripts/test-b-five', '--ro-bind', str(package), '/panel.zip',
                '--bind', str(d/'app'), '/app', '--tmpfs', '/work', '--chdir', '/work',
                '/usr/bin/python3', '-B', '/checkout/scripts/test-b-five/test_simple_fork_baseline.py',
                '--stock-child', os.readlink('/proc/self/ns/net')]
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=160)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.strip(), 'stock card 201/readback; identity probe HTTP 503 (public code sanitized); one unbound majority card; zero links; clean waits')


def stock_child(parent):
    import socket
    assert os.readlink('/proc/self/ns/net') != parent
    assert socket.if_nameindex() == [(1, 'lo')]
    runtime, app = Path('/work/runtime'), Path('/app')
    plan = vm_panel.unpack(Path('/panel.zip'), runtime, app)
    opening, records = [], []
    stock_opening = vm_panel.observe_opening
    stock_http = vm_panel._http_request
    comparison = {}

    def observed_http(method, path, timeout, headers, body):
        response = stock_http(method, path, timeout, headers, body)
        if method == 'POST' and path == '/api/nodes' and response[0] == 201:
            source, reply = json.loads(body), json.loads(response[2])
            fields = ('name', 'type', 'ip', 'port', 'cascadeRole', 'groups')
            comparison['created'] = [k for k in fields if source.get(k) != reply.get(k)] + [
                k for k in source['xray'] if source['xray'][k] != reply.get('xray',{}).get(k)]
            comparison['want'] = {k: source[k] for k in (*fields, 'xray')}
        if method == 'GET' and path.startswith('/api/nodes/') and response[0] == 200:
            reply = json.loads(response[2]); source = comparison['want']
            comparison['read'] = [k for k in source if k != 'xray' and source[k] != reply.get(k)] + [
                k for k in source['xray'] if source['xray'][k] != reply.get('xray',{}).get(k)]
        return response

    def opening_reader(*args, **kwargs):
        original = stock_opening(*args, **kwargs)
        opening.append((args[:4], {k: kwargs[k] for k in ('uri','db','replica')}))
        return original

    def exercise(session):
        [(args, kwargs)] = opening
        observer = baseline.majority_reader(*args, **kwargs, verify=session.check)
        try:
            baseline.prepare(session, identities, '-----BEGIN OPENSSH PRIVATE KEY-----\n' + 'fixture-not-a-key'*3
                + '\n-----END OPENSSH PRIVATE KEY-----\n', observer, geo_target=scenario.Target('geo.testb.invalid','a'*64),
                default_target=scenario.Target('else.testb.invalid','b'*64), timeout=65, record=records.append)
        except baseline.Hold as exc:
            records.append({'hold': str(exc)})
            assert str(exc) == 'SIMPLE_FORK_BASELINE_IDENTITY_PROBE_P_HTTP_503', (str(exc), records)
        else:
            raise AssertionError('native SSH observation added by stock in no-fabric sandbox')
        assert records[-2] == {'phase':'identity-probe-p-http','status':503}
        snapshot = observer(8)
        assert len(snapshot['cards']) == 1 and snapshot['cards'][0]['name'] == 'P'
        assert 'machineId' not in snapshot['cards'][0] and 'pin' not in snapshot['cards'][0]
        assert snapshot['links'] == [] and snapshot['locks'] == 0 and snapshot['profileSnapshots'] == []
        assert session._unknown is True

    with patch.object(vm_panel, 'observe_opening', opening_reader), patch.object(vm_panel, '_http_request', observed_http):
        try:
            vm_panel.probe(runtime, plan, 'a'*32, timeout=130, app=app, exercise=exercise)
        except vm_panel.Refusal as exc:
            assert str(exc) == 'PANEL_EXERCISE_WRITE_UNKNOWN', (str(exc), records, comparison.get('created'), comparison.get('read'))
            assert exc.disposed and exc.waits == {'panel':0, 'mongo':0, 'redis':0}
        else:
            raise AssertionError('write fence not retained')
    print('stock card 201/readback; identity probe HTTP 503 (public code sanitized); one unbound majority card; zero links; clean waits')


if __name__ == '__main__':
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == '--stock-child':
        stock_child(sys.argv[2])
    else:
        unittest.main()
