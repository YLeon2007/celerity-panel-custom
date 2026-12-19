"""Stock baseline coordinator tests (no external service or guest dispatch)."""
from pathlib import Path
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm_panel
import vm_panel_seed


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
