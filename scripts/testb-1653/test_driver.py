import copy
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from urllib.parse import parse_qsl
from unittest.mock import patch

from driver import BASE, CARD, LOCK, PREVIEW, DEPLOY, FORM_FIELD, Stop, Panel, Scenario, StockHTTP, StockProbe, private_input

P, R, B6, B7, RU, ANCHOR = (f'{i:024x}' for i in range(1, 7))
COMMIT = 'a' * 40
TAG = 'vless-extra'
OP = '11111111-1111-4111-8111-111111111111'
OP2 = '22222222-2222-4222-8222-222222222222'
OP3 = '33333333-3333-4333-8333-333333333333'
L6, L7 = 'a' * 24, 'b' * 24
USER = '33333333-3333-4333-8333-333333333333'
TOKEN = 'fixture-private-subscription'
CREDS = {'cookie': 'connect.sid=fixture-cookie', 'csrf': 'fixture-csrf'}


def h(value):
    return f'{value:064x}'


def route(bridge, ip):
    return {'nodes': [P, R, bridge], 'egressIp': ip}


ROUTES = {
    'main:bts': route(B6, '192.0.2.6'), 'extra:bts': route(B6, '192.0.2.6'),
    'main:ru': route(RU, '192.0.2.8'), 'extra:ru': route(RU, '192.0.2.8'),
}
SCOPE = {
    'stand': 'TEST B', 'deployment': COMMIT, 'host': 'test-b.invalid', 'portal': P, 'relay': R,
    'b6': B6, 'b7': B7, 'ru': RU, 'anchor': ANCHOR, 'extraId': TAG, 'extraTag': TAG,
    'subscriberHost': 'portal.invalid', 'mainPort': 18443, 'extraPort': 18444,
    'origins': {'bts': 'https://bts.invalid/download', 'ru': 'https://ru.invalid/download'},
    'baselineRoutes': ROUTES, 'selectedRoutes': ROUTES | {'extra:bts': route(B7, '192.0.2.7')},
}


def uri(port, label):
    return (f'vless://{USER}@portal.invalid:{port}?encryption=none&security=reality&type=tcp'
            f'&sni=target.invalid&pbk={"q" * 43}&sid=abab#{label}')


SUB = '\n'.join((uri(18443, 'Test'), uri(18444, 'Test%20(vless-extra)'))).encode()


class Fixture:
    def __init__(self):
        self.wire = []
        self.reads = []

        self.published = None
        self.desired = {}
        self.count = 0
        self.error: str | None = None
        self.last = ''

        self.readback_fault: str | None = None
        self.outer_lock = False
        self.preview_count = 0

    def connection(self, target, port, *, timeout):
        fixture = self
        assert (target, port) == ('fixture-transport', 80) and timeout > 0

        class Connection:
            def request(self, method, path, body, headers):
                fixture.wire.append((method, path, body, headers))
                self.status, self.payload, self.location = fixture.handle(method, path, body, headers)

            def getresponse(self):
                return self

            def read(self, size):
                assert size == 8_000_001
                return self.payload if isinstance(self.payload, bytes) else json.dumps(self.payload).encode()

            def getheader(self, name):
                assert name.casefold() == 'location'
                return self.location

            def close(self):
                pass

        return Connection()

    def handle(self, method, path, body, headers):
        def result(status, payload, location=None):
            return status, payload, location

        assert headers['Host'] == SCOPE['host'] and headers['Origin'] == 'https://' + SCOPE['host']
        assert headers['Sec-Fetch-Site'] == 'same-origin'
        if path.startswith('/api/files/'):
            assert (method, path) == ('GET', f'/api/files/{TOKEN}?format=raw')
            assert headers['Accept'] == 'text/plain'
            assert 'Cookie' not in headers and 'x-csrf-token' not in headers
            return result(200, SUB + (b'\n' + uri(18444, 'Test%20(vless-extra)').encode() if self.error == 'duplicate' else b''))
        assert headers['Cookie'] == CREDS['cookie'] and headers['x-csrf-token'] == CREDS['csrf']
        if method == 'GET':
            assert body is None and 'X-Rebuild-Operation-Id' not in headers
            if path == LOCK:
                locked = self.outer_lock or self.error == 'lock-before-apply' and self.preview_count > 0
                return result(200, {'locked': locked})
            if path == BASE + '/rebuild/mode':
                return result(200, {'mode': 'rebuild'})
            if path.endswith('/journal'):
                if self.error == 'missing':
                    return result(404, b'Not Found')
                return result(200, {'operationId': OP2 if self.error == 'foreign' else self.last,
                                    'kind': 'apply', 'status': 'unknown' if self.error == 'unknown' else 'succeeded',
                                    'events': [{'step': 'finish', 'result': 'succeeded'}]})
            assert path == BASE + '/rebuild/operations/' + self.last
            return result(200, {'operationId': self.last, 'status': 'unknown' if self.error == 'unknown' else
                               'not-dispatched' if self.error == 'refused' else 'succeeded'})
        if path == CARD + P:
            assert method == 'POST' and headers['Content-Type'] == 'application/x-www-form-urlencoded'
            assert 'X-Rebuild-Operation-Id' not in headers
            fields = parse_qsl(body.decode('ascii'), keep_blank_values=True, strict_parsing=True)
            wanted = 'relay:' + B7 if self.count == 0 else ''
            assert fields == [('_csrf', CREDS['csrf']), ('name', 'fixture & exact'),
                              ('xray_extra_id', TAG), (FORM_FIELD, wanted)]
            self.desired = {'relayExitNodeId': B7 if wanted else None}
            if self.error == 'form-lost':
                raise OSError('opaque response')
            return result(302, b'', '/panel/nodes?error=fixture' if self.error == 'redirect' else '/panel/nodes')
        assert headers['Content-Type'] == 'application/json'
        data = json.loads(body)
        if method == 'PUT':
            assert (path, data) == (BASE + '/links/' + ANCHOR, {'rebuildExit': {'nodeId': B6, 'relayGeo': False}})
            assert 'X-Rebuild-Operation-Journal' not in headers
            return result(200, {'status': 'saved', 'desiredSaved': True, 'executionMode': 'rebuild', 'linkId': ANCHOR})
        if path == PREVIEW:
            assert method == 'POST' and data == {'nodeId': P}
            assert 'X-Rebuild-Operation-Journal' not in headers
            self.preview_count += 1
            if self.error == 'preview-409':
                return result(409, {'error': {'code': 'REBUILD_PREVIEW_CHANGED'}})
            paths = [{'nodeId': P, 'inboundTag': TAG, 'path': [{'nodeId': R}, {'nodeId': B7}]}] if self.count == 0 else []
            if self.error == 'preview-drift':
                paths[0]['path'][1]['nodeId'] = B6
            return result(200, {'allowed': True, 'previewId': 'b' * 128, 'extraInboundRelayPaths': paths,
                                'nodes': [{'nodeId': P, 'mainRestartCount': 1}]})
        assert (method, path, data) == ('POST', DEPLOY, {'nodeId': P, 'expectedPreview': 'b' * 128})
        assert headers['X-Rebuild-Operation-Journal'] == '1'
        self.last = headers['X-Rebuild-Operation-Id']
        self.count += 1
        if self.error == 'unknown':
            return result(409, {'operationId': self.last, 'error': {'code': 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN'}})
        if self.error == 'refused':
            return result(409, {'operationId': self.last, 'applyOutcome': 'not-dispatched',
                                'error': {'code': 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'}})
        self.published = self.desired.get('relayExitNodeId')
        if self.error == 'lost':
            raise OSError('lost acknowledgement after effect')
        return result(200, {'allowed': True, 'executionMode': 'rebuild', 'status': 'succeeded',
                            'previewId': 'b' * 128, 'operationId': self.last})

    def observe(self, operation, get):
        self.reads.append(operation)
        assert get(LOCK) == (200, {'locked': False}) or self.error == 'lock-before-apply'
        if operation is not None:
            assert get(BASE + '/rebuild/operations/' + operation)[0] == 200
        return {'stand': 'TEST B', 'deployment': COMMIT, 'productionMode': True, 'chainFlag': 'unset',
                'lockFree': True, 'nodes': [P, R, B6, B7, RU], 'anchor': ANCHOR,
                'desired': copy.copy(self.desired), 'applied': self.published, 'mainExit': B6,
                'profileImage': h(8 if self.published else 7), 'generations': h(self.count + 10),
                'unchangedScope': h(3), 'clientInbounds': h(4),
                'operation': {'id': operation if self.readback_fault != 'foreign' else OP2, 'kind': 'apply', 'status': 'succeeded'}
                              if operation is not None and self.error not in ('unknown', 'refused') else None}

    def probe(self, inlet, traffic, profile, origin):
        routes = SCOPE['selectedRoutes'] if self.published else ROUTES
        port = {'main': 18443, 'extra': 18444}[inlet]
        assert f':{port}?' in profile and origin == SCOPE['origins'][traffic]
        selected = routes[f'{inlet}:{traffic}']
        all_edges = {(P, R), (R, B6), (R, B7), (R, RU)}
        hops = set(zip(selected['nodes'], selected['nodes'][1:]))
        return {'route': selected, 'port': port, 'https': 200, 'tlsVerify': 0,
                'curl': 0, 'bytes': 3_000_000, 'clientStopped': True, 'portClosed': True, 'socks5h': True,
                'attributed': self.error != 'wrong-route', 'captureSha256': h(50),
                'carrierDeltas': {f'{a}/{b}': 3_000_002 if (a, b) in hops or self.error == 'wrong-carrier' else 100
                                  for a, b in all_edges}}


class Preparations(Fixture):
    def __init__(self):
        super().__init__()
        self.phase = ''
        self.drafted = set()
        self.applied = set()

    def handle(self, method, path, body, headers):
        if method == 'GET':
            return super().handle(method, path, body, headers)
        assert headers['Host'] == SCOPE['host'] and headers['Origin'] == 'https://' + SCOPE['host']
        assert headers['Cookie'] == CREDS['cookie'] and headers['x-csrf-token'] == CREDS['csrf']
        link = {'bridge6': L6, 'bridge7': L7, 'add': P}[self.phase]
        kind = 'nodeId' if self.phase == 'add' else 'linkId'
        assert method == 'POST'
        if path == CARD + P:
            assert self.phase == 'add' and headers['Content-Type'] == 'application/x-www-form-urlencoded'
            assert parse_qsl(body.decode(), keep_blank_values=True) == [('_csrf', CREDS['csrf']),
                       ('xray_extra_id', TAG), ('xray_extra_port', '18444'), ('xray_extra_inboundTag', TAG), (FORM_FIELD, '')]
            self.drafted.add(link)
            return 302, b'', '/panel/nodes'
        assert headers['Content-Type'] == 'application/json'
        data = json.loads(body)
        if path == BASE + '/links':
            assert data == prep_body(self.phase) and 'X-Rebuild-Operation-Journal' not in headers
            self.drafted.add(link)
            return 200, {'executionMode': 'rebuild', 'linkId': link, 'status': 'saved', 'desiredSaved': True}, None
        if path == PREVIEW:
            assert data == {kind: link} and 'X-Rebuild-Operation-Journal' not in headers
            report = {'allowed': self.phase != 'add', 'previewId': 'b' * 128}
            if self.phase == 'add':
                report.update(clientChangesConfirmable=True, acceptClientChanges=h(6), clientChanges=[{
                    'nodeId': P, 'inbounds': [{'tag': TAG, 'port': 18444, 'changes': [{'field': 'added'}]}]}])
            return 200, report, None
        expected = {'expectedPreview': 'b' * 128}
        if self.phase == 'add':
            assert path == DEPLOY
            expected = {'nodeId': P, **expected, 'acceptClientChanges': h(6)}
        else:
            assert path == BASE + '/links/' + link + '/deploy'
        assert data == expected and headers['X-Rebuild-Operation-Journal'] == '1'
        self.last = headers['X-Rebuild-Operation-Id']
        self.count += 1
        self.applied.add(link)
        if self.error == 'lost':
            raise OSError('lost modeled HTTP acknowledgement')
        return 200, {'allowed': True, 'executionMode': 'rebuild', 'status': 'succeeded',
                     'previewId': 'b' * 128, 'operationId': self.last}, None

    def prep_observe(self, target, operation, get):
        assert get(LOCK) == (200, {'locked': False})
        if operation:
            assert get(BASE + '/rebuild/operations/' + operation)[0] == 200
        return {'target': target, 'desired': target in self.drafted, 'applied': target in self.applied,
                'stand': 'TEST B', 'deployment': COMMIT, 'productionMode': True, 'chainFlag': 'unset', 'lockFree': True,
                'operation': {'id': operation, 'kind': 'apply', 'status': 'succeeded'} if operation else None}


def prep_body(phase):
    return {'portalNodeId': R, 'bridgeNodeId': B6 if phase == 'bridge6' else B7,
            'tunnelPort': 41016 if phase == 'bridge6' else 41017, 'mode': 'reverse',
            'tunnelProtocol': 'vless', 'tunnelSecurity': 'reality', 'autoDeploy': False}


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.f = Fixture()
        network = patch.object(socket.socket, 'connect', side_effect=AssertionError('offline socket sentinel'))
        network.start()
        self.addCleanup(network.stop)
        self.scope = copy.deepcopy(SCOPE)

    def driver(self, *, ids=(OP, OP2)):
        http = StockHTTP(Path(os.environ.get('TESTB_STOCK_SOURCE', '/home/leon/c3-1650-evidence/0305-live/transport.py')),
                         host=SCOPE['host'], target='fixture-transport', port=80, connection=self.f.connection)
        panel = Panel(http, CREDS)
        op = iter(ids)
        return Scenario(self.scope, panel, self.directory, self.f.observe, self.f.probe,
                        subscriber={'token': TOKEN, 'user': USER, 'labels': ['Test', 'Test (vless-extra)']},
                        fence=lambda: None, uuid_factory=lambda: next(op))

    def form(self, selected):
        return [('name', 'fixture & exact'), ('xray_extra_id', TAG), (FORM_FIELD, selected)]

    def run_leg(self, leg='forward'):
        return self.driver(ids=(OP if leg == 'forward' else OP2,)).run_leg(leg, self.form('' if leg == 'forward' else 'relay:' + B7))

    def assert_stop(self, state, code, *, applies):
        with self.assertRaises(Stop) as got:
            self.run_leg()
        self.assertEqual((got.exception.state, got.exception.code), (state, code))
        self.assertEqual(self.f.count, applies)
        before = self.f.wire.copy()
        with self.assertRaises(Stop):
            self.run_leg()
        self.assertEqual(self.f.wire, before)

    def test_forward_inverse_wire_and_settlement(self):
        self.assertEqual(self.run_leg()['state'], 'verified')
        self.assertEqual(self.run_leg('inverse')['state'], 'verified')
        writes = [(m, p) for m, p, *_ in self.f.wire if m != 'GET']
        self.assertEqual(writes, [('POST', CARD + P), ('POST', PREVIEW), ('POST', DEPLOY)] * 2)
        for i, (m, p, *_) in enumerate(self.f.wire):
            if m == 'POST':
                self.assertEqual(self.f.wire[i - 1][:2], ('GET', LOCK))
        receipts = list(self.directory.glob('*.json'))
        self.assertEqual(len(receipts), 12)
        for receipt in receipts:
            text = receipt.read_text()
            self.assertNotIn(TOKEN, text)
            self.assertNotIn(CREDS['cookie'], text)
            self.assertNotIn(CREDS['csrf'], text)
            self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)

    def test_unexpected_409_stops_even_if_bound_not_dispatched(self):
        self.f.error = 'refused'
        self.assert_stop('stopped', 'APPLY_409', applies=1)
        self.assertIn(OP, self.f.reads)
        self.assertTrue(self.f.wire[-1][0] == 'GET')

    def test_unknown_is_sticky_and_read_only(self):
        self.f.error = 'unknown'
        self.assert_stop('unknown', 'APPLY_UNKNOWN', applies=1)
        idx = next(i for i, (_, p, *_) in enumerate(self.f.wire) if p == DEPLOY)
        self.assertTrue(all(row[0] == 'GET' for row in self.f.wire[idx + 1:]))
        before = self.f.wire.copy()
        with self.assertRaises(Stop):
            self.run_leg('inverse')
        self.assertEqual(self.f.wire, before)

    def test_lost_original_ack_even_with_matching_success_stops(self):
        self.f.error = 'lost'
        self.assert_stop('unknown', 'APPLY_UNKNOWN', applies=1)
        self.assertEqual(self.f.published, B7)

    def test_missing_and_foreign_journals_and_majority_stop(self):
        for error, independent in [('missing', None), ('foreign', None), (None, 'foreign')]:
            with self.subTest(error=error, independent=independent), tempfile.TemporaryDirectory() as other:
                self.directory = Path(other)
                self.f = Fixture()
                self.f.error, self.f.readback_fault = error, independent
                self.assert_stop('unknown', 'APPLY_SETTLEMENT', applies=1)

    def test_lock_gate_before_confirm(self):
        self.f.error = 'lock-before-apply'
        self.assert_stop('stopped', 'LOCK_NOT_FREE', applies=0)

    def test_preview_refusals(self):
        for error in ('preview-409', 'preview-drift'):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as other:
                self.directory = Path(other)
                self.f = Fixture()
                self.f.error = error
                self.assert_stop('stopped', 'PREVIEW_REFUSED', applies=0)

    def test_card_redirect_and_lost_ack(self):
        for error in ('redirect', 'form-lost'):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as other:
                self.directory = Path(other)
                self.f = Fixture()
                self.f.error = error
                self.assert_stop('unknown', 'CARD_ACK', applies=0)

    def test_duplicate_subscription_and_unattributed_traffic(self):
        for error, code in [('duplicate', 'SUBSCRIPTION_ROWS'), ('wrong-route', 'PROBE_ROUTE'),
                            ('wrong-carrier', 'PROBE_CARRIERS')]:
            with self.subTest(error=error), tempfile.TemporaryDirectory() as other:
                self.directory = Path(other)
                self.f = Fixture()
                self.f.error = error
                self.assert_stop('stopped', code, applies=0)

    def test_no_inverse_without_original_verified_receipt(self):
        with self.assertRaises(Stop):
            self.run_leg('inverse')
        self.assertEqual(self.f.wire, [])

    def test_desired_only_stock_put_encoding(self):
        self.assertEqual(self.driver().panel.save_link_desired(ANCHOR, B6),
                         (200, {'status': 'saved', 'desiredSaved': True, 'executionMode': 'rebuild', 'linkId': ANCHOR}))
        self.assertEqual(self.f.wire[0][:2], ('GET', LOCK))
        self.assertEqual(self.f.wire[1][2], '{"rebuildExit":{"nodeId":"' + B6 + '","relayGeo":false}}')

    def test_prerequisite_stock_link_applies_and_membership_add(self):
        self.f = Preparations()
        self.scope['requirePrerequisites'] = True
        d = self.driver(ids=(OP, OP2, OP3))
        add = [('xray_extra_id', TAG), ('xray_extra_port', '18444'), ('xray_extra_inboundTag', TAG), (FORM_FIELD, '')]

        def verify(stage, opening, observed, target):
            return (observed['target'], observed['desired'], observed['applied']) == (target, stage != 'opening', stage == 'applied')

        with self.assertRaisesRegex(Stop, 'PREREQUISITE_REQUIRED'):
            d.run_leg('forward', self.form(''))
        with self.assertRaisesRegex(Stop, 'PREREQUISITE_ORDER'):
            d.run_prerequisite('add', P, add, self.f.prep_observe, verify, membership='added')
        self.assertEqual(self.f.wire, [])
        for phase, operation in zip(('bridge6', 'bridge7', 'add'), (OP, OP2, OP3), strict=True):
            self.f.phase = phase
            result = d.run_prerequisite(phase, P if phase == 'add' else None,
                                        add if phase == 'add' else prep_body(phase), self.f.prep_observe, verify,
                                        membership='added' if phase == 'add' else None)
            self.assertEqual((result['state'], result['operationId']), ('verified', operation))
            if phase == 'add':
                self.assertEqual(result['traffic']['rows'], 2)
        self.assertEqual(self.f.count, 3)
        for index, row in enumerate(self.f.wire):
            if row[0] == 'POST':
                self.assertEqual(self.f.wire[index - 1][:2], ('GET', LOCK))

    def test_ambiguous_prerequisite_blocks_next_phase(self):
        self.f = Preparations()
        self.f.error, self.f.phase = 'lost', 'bridge6'
        d = self.driver()
        with self.assertRaisesRegex(Stop, 'APPLY_UNKNOWN'):
            d.run_prerequisite('bridge6', None, prep_body('bridge6'), self.f.prep_observe, lambda *args: True)
        before = self.f.wire.copy()
        with self.assertRaisesRegex(Stop, 'PREREQUISITE_ORDER'):
            d.run_prerequisite('bridge7', None, prep_body('bridge7'), self.f.prep_observe, self.fail)
        with self.assertRaisesRegex(Stop, 'PREREQUISITE_REQUIRED'):
            d.run_leg('forward', self.form(''))
        self.assertEqual(self.f.wire, before)

    def test_private_input_and_exact_stock_profile(self):
        path = self.directory / 'private.json'
        path.write_text('{"scope":"fixture"}')
        path.chmod(0o644)
        with self.assertRaisesRegex(Stop, 'PRIVATE_INPUT'):
            private_input(path)
        path.chmod(0o600)
        self.assertEqual(private_input(path), {'scope': 'fixture'})
        path.write_text('{"scope":0,"scope":1}')
        with self.assertRaisesRegex(Stop, 'AMBIGUOUS_JSON'):
            private_input(path)

        def transfer(inlet, traffic, port, cfg, origin):
            self.assertEqual((inlet, traffic, port, origin), ('extra', 'bts', 18444, 'https://bts.invalid/download'))
            client = json.loads(cfg)['outbounds'][0]['settings']['vnext'][0]
            self.assertEqual(client, {'port': 18444, 'address': '192.0.2.42', 'users': [{'id': USER, 'encryption': 'none'}]})
            return {'fixture': True}

        probe = StockProbe(Path('/home/leon/c3-1652-evidence/scenario-1030-wire.py'), '192.0.2.42', 18444, transfer)
        self.assertEqual(probe('extra', 'bts', uri(18444, 'Test%20(vless-extra)'), SCOPE['origins']['bts']), {'fixture': True})


if __name__ == '__main__':
    unittest.main()
