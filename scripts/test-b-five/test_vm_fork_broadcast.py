"""Exercise the stock serializer with modeled HTTP; no panel/guest is started."""
import http.client
import io
import json
import time
import unittest
from unittest.mock import patch

import vm_panel as panel

P, R2 = '638a614078963c844942901a', '635a614078363c84494290ab'
BASE = '/panel/broadcast-updates'
CURRENT = BASE + '/current'
IDS = [f'01010101-0101-4101-8101-01010101010{i}' for i in range(4)]
AGENT_RELEASE = '1.6.90'


def response(stage, status='queued', *, operation_id=None, rows=None):
    kind, target, nodes, index = {
        'fault': ('xray', '26.11.8', [R2, P], 0),
        'xray': ('xray', '26.11.9', [R2, P], 1),
        'agent-upgrade': ('agent', AGENT_RELEASE, [R2, P], 2),
        'agent-current': ('agent', AGENT_RELEASE, [P], 3),
    }[stage]
    if rows is None:
        rows = [(None, 'queued', None)] * len(nodes)
    return {'operation': {'operationId': operation_id or IDS[index], 'kind': kind, 'status': status,
                          'progress': 100 if status == 'succeeded' else 0,
                          'rows': [{'nodeId': node, 'nodeName': None, 'currentVersion': version,
                                    'targetVersion': target, 'status': row_status, 'reason': reason}
                                   for node, (version, row_status, reason) in zip(nodes, rows)]}}


def fault_rollback():
    return response('fault', 'failed', rows=[('26.3.27', 'rolled-back', 'UPDATE_REVERTED'),
                                           (None, 'stopped', 'AFTER_FAILURE')])


class Broadcast(unittest.TestCase):
    def setUp(self):
        import vm_fork_broadcast as broadcast
        self.driver = broadcast
        self.session = self.operator()
        self.book = self.driver.bind_broadcast(self.session, portal=P, reserve=R2)
        self.hits, self.replies, self.current = [], [], {'operation': None}
        connector = patch.object(panel, '_http_request', self.http)
        connector.start()
        self.addCleanup(connector.stop)

    def operator(self, **kwargs):
        session = panel.PanelSession(lambda: 8, 'sid=fixture', 'fixture-csrf', **kwargs)
        self.addCleanup(session._close)
        return session

    def http(self, method, path, timeout, headers, body=None, **options):
        self.hits.append((method, path, body))
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 8)
        self.assertEqual(headers['Cookie'], 'sid=fixture')
        self.assertEqual(headers['Origin'], 'http://127.0.0.1:3000')
        self.assertEqual(headers['Connection'], 'close')
        self.assertEqual(options, {'complete': True} if path.startswith(BASE) else {})
        if method == 'POST':
            self.assertEqual(headers['X-CSRF-Token'], 'fixture-csrf')
            self.assertEqual(headers['Content-Type'], 'application/json')
        else:
            self.assertNotIn('X-CSRF-Token', headers)
            self.assertIsNone(body)
        if path.startswith(BASE):
            self.assertNotIn('X-Rebuild-Operation-Id', headers)
            self.assertNotIn('X-Rebuild-Operation-Journal', headers)
        elif path == panel.CASCADE+'/rebuild/preview':
            self.assertEqual(headers['X-Rebuild-Operation-Id'], IDS[0])
            self.assertEqual(headers['X-Rebuild-Operation-Journal'], '1')
        result = self.replies.pop(0)
        if isinstance(result, Exception):
            raise result
        status, value = result
        return status, [], value if isinstance(value, bytes) else json.dumps(value).encode()

    def replies_for(self, stage, terminal, *, closing=True):
        self.replies.extend([(200, self.current), (202, response(stage)), (200, terminal)])
        if closing:
            self.replies.append((200, terminal))
        self.current = terminal

    def run_stage(self, stage, terminal):
        self.replies_for(stage, terminal)
        self.assertEqual(self.book.run(stage, timeout=8), terminal['operation'])

    def test_plan_uses_real_bound_ids_order_and_exact_one_post_per_stage(self):
        self.run_stage('fault', fault_rollback())
        self.run_stage('xray', response('xray', 'succeeded', rows=[('26.11.9', 'succeeded', None)]*2))
        self.run_stage('agent-upgrade', response('agent-upgrade', 'succeeded', rows=[('1.6.2', 'succeeded', None)]*2))
        self.run_stage('agent-current', response('agent-current', 'succeeded', rows=[('1.6.2', 'skipped', 'ALREADY_CURRENT')]))
        prefix = f'{{"canaryId":"{R2}","kind":'
        roster = f'"nodeIds":["{R2}","{P}"]'
        expected = [prefix + f'"xray",{roster},"targetVersion":"26.11.8"}}',
                    prefix + f'"xray",{roster},"targetVersion":"26.11.9"}}',
                    prefix + f'"agent",{roster},"targetVersion":"{AGENT_RELEASE}"}}',
                    f'{{"canaryId":"{P}","kind":"agent","nodeIds":["{P}"],"targetVersion":"{AGENT_RELEASE}"}}']
        self.assertEqual(self.hits, [hit for op, body in zip(IDS, expected) for hit in (
            ('GET', CURRENT, None), ('POST', BASE, body.encode()), ('GET', BASE+'/'+op, None), ('GET', CURRENT, None))])
        self.assertFalse(self.session._unknown)
        self.assertEqual(len(self.session._spent), 4)
        self.assertEqual(self.replies, [])
        with self.assertRaises(self.driver.Hold):
            self.book.run('agent-current', timeout=8)

    def test_agent_upgrade_optional_but_stages_not_reorderable(self):
        for stage in ('xray', 'agent-upgrade', 'agent-current', 'arbitrary', ['fault']):
            with self.assertRaises(self.driver.Hold):
                self.book.run(stage, timeout=8)
        self.assertEqual(self.hits, [])
        self.run_stage('fault', fault_rollback())
        self.run_stage('xray', response('xray', 'succeeded', rows=[('26.11.9', 'succeeded', None)]*2))
        self.run_stage('agent-current', response('agent-current', 'succeeded', rows=[('1.6.2', 'skipped', 'ALREADY_CURRENT')]))
        with self.assertRaises(self.driver.Hold):
            self.book.run('agent-upgrade', timeout=8)
        self.assertEqual(len(self.session._spent), 3)

    def test_xray_refuses_rollback_and_review_warning_with_exact_terminal(self):
        for terminal, label in [
            (response('xray', 'failed', rows=[('26.3.27', 'rolled-back', 'UPDATE_REVERTED'),
                                               (None, 'stopped', 'AFTER_FAILURE')]), 'XRAY'),
            (response('xray', 'succeeded', rows=[('26.11.9', 'succeeded', 'SNAPSHOT_REVIEW_REQUIRED'),
                                                  ('26.11.9', 'succeeded', None)]), 'XRAY'),
        ]:
            with self.subTest(status=terminal['operation']['status']):
                self.session = self.operator()
                self.book = self.driver.bind_broadcast(self.session, portal=P, reserve=R2)
                self.current = {'operation': None}
                self.run_stage('fault', fault_rollback())
                self.replies_for('xray', terminal)
                with self.assertRaisesRegex(self.driver.Hold, label) as failure:
                    self.book.run('xray', timeout=8)
                self.assertEqual(failure.exception.terminal, terminal['operation'])
                count = len(self.hits)
                with self.assertRaises(self.driver.Hold):
                    self.book.run('agent-upgrade', timeout=8)
                self.assertEqual(len(self.hits), count)

    def test_unknown_terminal_preserved_but_lost_post_is_not_replayed(self):
        unknown = response('fault', 'unknown', rows=[(None, 'unknown', 'REMOTE_UNCONFIRMED'),
                                                      (None, 'stopped', 'AFTER_FAILURE')])
        for replies, receipt in [([(200, {'operation': None}), http.client.RemoteDisconnected('private')], None),
                                ([(200, {'operation': None}), (202, response('fault')), (200, unknown)], unknown['operation'])]:
            with self.subTest(terminal=receipt is not None):
                self.session = self.operator()
                self.book = self.driver.bind_broadcast(self.session, portal=P, reserve=R2)
                self.replies = replies
                offset = len(self.hits)
                with self.assertRaises(self.driver.Hold) as failure:
                    self.book.run('fault', timeout=8)
                self.assertEqual(failure.exception.terminal, receipt)
                self.assertNotIn('private', str(failure.exception))
                self.assertTrue(self.session._unknown)
                with self.assertRaises(self.driver.Hold):
                    self.book.run('fault', timeout=8)
                with self.assertRaisesRegex(panel._ExerciseRefusal, 'WRITE_UNKNOWN'):
                    self.session.request('POST', '/api/nodes', expect=200, json_body={})
                self.replies.append((200, {}))
                self.assertEqual(self.session.request('GET', panel.MODE, expect=200), {})
                self.assertEqual([(m, p) for m, p, _ in self.hits[offset:]], [('GET', CURRENT), ('POST', BASE)]
                                 + ([('GET', BASE+'/'+IDS[0])] if receipt else []) + [('GET', panel.MODE)])

    def test_no_poll_without_exact_ack_or_no_fallback_on_wrong_poll(self):
        wrong = response('fault')
        wrong['operation']['rows'].reverse()
        duplicated = json.dumps(response('fault')).replace('"status": "queued"', '"status": "failed", "status": "queued"', 1).encode()
        for tail in [[(202, wrong)], [(202, duplicated)],
                     [(202, response('fault')), (200, response('fault', operation_id=IDS[1]))]]:
            with self.subTest(polls=len(tail)-1):
                self.session = self.operator()
                self.book = self.driver.bind_broadcast(self.session, portal=P, reserve=R2)
                self.replies = [(200, {'operation': None}), *tail]
                offset = len(self.hits)
                with self.assertRaises(self.driver.Hold) as failure:
                    self.book.run('fault', timeout=8)
                self.assertIsNone(failure.exception.terminal)
                self.assertTrue(self.session._unknown)
                self.assertEqual([(m,p) for m,p,_ in self.hits[offset:]], [('GET', CURRENT), ('POST', BASE)]
                                 + ([('GET', BASE+'/'+IDS[0])] if len(tail) == 2 else []))

    def test_active_wire_rejects_wrong_requests_before_spending_stock_replay_ledger(self):
        # Drive the session boundary directly, where tests can try requests the
        # public Book API deliberately does not let callers construct.
        wire = self.driver._BroadcastWire(self.book, 'fault', time.monotonic()+8)
        self.session._broadcast_wire = wire
        self.replies = [(200, {'operation': None}), (202, response('fault'))]
        self.session.request('GET', CURRENT, expect=200)
        body = {'kind': 'xray', 'nodeIds': [R2, P], 'canaryId': R2, 'targetVersion': '26.11.8'}
        for path, candidate, status in [
            (BASE, body | {'targetVersion': '26.11.9'}, 202), (BASE, body | {'canaryId': P}, 202),
            (BASE, body | {'nodeIds': [P, R2]}, 202), (BASE, body | {'nodeIds': [R2]}, 202),
            (BASE, body | {'url': 'fixture.invalid'}, 202), (BASE, body, 200),
            (BASE+'/', body, 202), ('/api/nodes', body, 202),
        ]:
            with self.assertRaisesRegex((self.driver.Hold, panel._ExerciseRefusal), 'BROADCAST_'):
                self.session.request('POST', path, expect=status, json_body=candidate)
        self.assertEqual(self.hits, [('GET', CURRENT, None)])
        self.assertFalse(self.session._spent)
        self.session.request('POST', BASE, expect=202, json_body=body)
        with self.assertRaisesRegex(panel._ExerciseRefusal, 'REPLAY'):
            self.session.request('POST', BASE, expect=202, json_body=dict(reversed(list(body.items()))))
        for path in (CURRENT, BASE+'/'+IDS[1], BASE+'/'+IDS[0]+'?x=1'):
            with self.assertRaisesRegex((self.driver.Hold, panel._ExerciseRefusal), 'BROADCAST_'):
                self.session.request('GET', path, expect=200)
        self.assertEqual(len(self.hits), 2)

    def test_same_id_terminal_is_retained_even_if_closing_read_does_not_match(self):
        terminal = fault_rollback()
        self.replies_for('fault', terminal, closing=False)
        self.replies.append((200, {'operation': None}))
        with self.assertRaisesRegex(self.driver.Hold, 'WIRE_REPLY') as failure:
            self.book.run('fault', timeout=8)
        self.assertEqual(failure.exception.terminal, terminal['operation'])
        self.assertTrue(self.session._unknown)

    def test_deadline_after_same_id_terminal_keeps_that_receipt(self):
        terminal = fault_rollback()
        self.replies_for('fault', terminal)
        send = self.session.request

        def expire_after_poll(method, path, **kwargs):
            response = send(method, path, **kwargs)
            if path == BASE+'/'+IDS[0]:
                self.session._verify = lambda: 0
            return response

        with patch.object(self.session, 'request', expire_after_poll):
            with self.assertRaisesRegex(self.driver.Hold, 'DEADLINE') as failure:
                self.book.run('fault', timeout=8)
        self.assertEqual(failure.exception.terminal, terminal['operation'])
        self.assertTrue(self.session._unknown)

    def test_binding_and_stock_routes_fail_closed_without_active_stage(self):
        for portal, reserve in [(P, P), (P.upper(), R2), (P+'\n', R2), (P, None), (None, R2)]:
            with self.assertRaises(self.driver.Hold):
                self.driver.bind_broadcast(self.operator(), portal=portal, reserve=reserve)
        for mode in ('setup_identity', 'onboarding_wizard'):
            with self.assertRaises(self.driver.Hold):
                self.driver.bind_broadcast(self.operator(**{mode: True}), portal=P, reserve=R2)
        with self.assertRaises(self.driver.Hold):
            self.driver.bind_broadcast(self.session, portal=R2, reserve=P)
        for session in (self.session, self.operator()):
            with self.assertRaisesRegex(panel._ExerciseRefusal, '^PANEL_EXERCISE_ROUTE$'):
                session.request('GET', CURRENT, expect=200)
        self.assertEqual(self.hits, [])
        preview = panel.CASCADE+'/rebuild/preview'
        self.replies.append((200, {}))
        self.session.request('POST', preview, expect=200, json_body={'linkId': P}, operation_id=IDS[0])
        with self.assertRaisesRegex(panel._ExerciseRefusal, 'REPLAY'):
            self.session.request('POST', preview, expect=200, json_body={'linkId': P}, operation_id=IDS[1])
        self.assertEqual(len(self.hits), 1)
        self.session._close()
        with self.assertRaisesRegex(panel._ExerciseRefusal, 'CLOSED'):
            self.book.run('fault', timeout=8)


class HttpFraming(unittest.TestCase):
    def test_content_length_short_valid_json_is_not_accepted(self):
        raw = b'{"operation":null}'

        class Peer:
            def makefile(self, *args):
                return io.BytesIO(b'HTTP/1.1 202 Accepted\r\nContent-Length: '+str(len(raw)+1).encode()
                                  +b'\r\nConnection: close\r\n\r\n'+raw)

        class Connector:
            def __init__(self, *args, **kwargs):
                pass

            def request(self, *args):
                pass

            def getresponse(self):
                reply = http.client.HTTPResponse(Peer())
                reply.begin()
                return reply

            def close(self):
                pass

        with patch.object(http.client, 'HTTPConnection', Connector):
            # Regression at the actual HTTP parser boundary, not a transport returning invented JSON.
            with self.assertRaises(http.client.IncompleteRead):
                panel._http_request('POST', BASE, 8, {}, b'{}', complete=True)


if __name__ == '__main__':
    unittest.main()
