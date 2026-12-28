"""Offline TCP wire model; deliberately not a panel, browser or native Xray test."""
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
from threading import Lock, Thread
import time
import unittest
from unittest.mock import Mock

import topology_window as tw

LINKS = '/api/cascade/links'
PREVIEW = '/api/cascade/rebuild/preview'
OPS = '/api/cascade/rebuild/operations/'
PRECHECK = '/panel/delete-precheck/link/'
P, R, Q, A, B, OLD, HEAD, TAIL, CONTROL = (f'{i:024x}' for i in range(1, 10))


def pin(value):
    return sha256(repr(value).encode()).hexdigest()


def opening(mode):
    old = tw.Edge(OLD, P, A, 25000)
    head, tail = tw.Edge(HEAD, P, R, 25002), tw.Edge(TAIL, R, A, 25001)
    return tw.Plan(P, R, Q, A, B, (old,) if mode == 'insert' else (head, tail),
                   tw.Edge(CONTROL, Q, B, 25003), tuple(tw.Route(node, pin(('client', node)),
                   pin(('origin', node)), pin(('leaf', node))) for node in (P, Q)),
                   (25001, 25002) if mode == 'insert' else ())


class Model:
    def __init__(self, mode, fault):
        self.mode, self.fault, self.plan = mode, fault, opening(mode)
        self.seq, self.log, self.ops, self.tickets, self.records = 0, [], {}, {}, []
        self.links = {e.id: tw.LinkState(e, pin(e)[:32], pin(('applied', e))) for e in (*self.plan.main, self.plan.control)}
        self.hosts = {n: tw.Host(role, pin(n), pin(('profiles', n))) for n, role in self.plan.roles().items()}
        self.path = tuple(e.id for e in self.plan.main)
        self.lock = Lock()
        self.in_change = False
        self.during = set()
        self.approvals = set()

    def read(self, _):
        with self.lock:
            return tw.State(dict(self.hosts), dict(self.links), frozenset(k for k, row in self.links.items()
                            if row.epoch is not None), 0, pin((self.hosts, self.links)))

    def probe(self, route, nonce, _):
        with self.lock:
            if self.in_change:
                self.during.add(route.portal)
            path = (CONTROL,) if route.portal == Q else self.path
            if self.fault == 'control-failed' and route.portal == Q and self.path == ():
                return tw.Sample(nonce, route, 'failed', (), pin((route, nonce, 'failed')))
            return tw.Sample(nonce, route, 'ok' if path else 'withdrawn', path, pin((route, nonce, path)))

    def approve(self, intent, _):
        if self.fault == 'cancel':
            return False
        self.approvals.add(intent['operationId'])
        return True

    def props(self, edge):
        return dict(id=edge.id, source=edge.source, target=edge.target)

    def exchange(self, method, path, body, op):
        self.log.append((method, path, body, op))
        if path.startswith(OPS):
            kind = self.ops[path.split('/')[-2]]
            ident = path.split('/')[-2]
            return dict(operationId=ident if self.fault != 'wrong-journal' else 'another-id', kind=kind, status='succeeded')
        if path == PRECHECK + HEAD:
            links = [self.links[k].desired for k in (TAIL, HEAD) if k in self.links]
            steps = [e.id for e in links] if len(links) > 1 else []
            if self.fault == 'wrong-order':
                steps.reverse()
            return dict(version=1, coverage='complete', target=dict(id=HEAD, kind='link', presence='present'),
                        chain=dict(state='ordered' if steps else 'none', steps=steps),
                        actions=dict(chain=bool(steps), standard=True), blockers=[], links=list(map(self.props, links)))
        assert op not in self.ops, 'operation ID was retried'
        self.seq += 1
        if path == PREVIEW:
            assert body.keys() in ({'linkId'}, {'linkId', 'remove'})
            ident, remove = body['linkId'], body.get('remove', False)
            assert ident in self.links and ident != CONTROL
            component = [row.desired for k, row in self.links.items() if k != CONTROL]
            nodes = {n for e in component for n in (e.source, e.target)}
            ticket = pin(('preview', self.seq, body))
            self.tickets[ident] = ticket, remove
            self.ops[op] = 'preview'
            reply = dict(allowed=True, previewId=ticket, nodes=[dict(nodeId=n, profiles=[
                dict(profile=p, change='replace', protectedChanged=False) for p in ('main', 'bridge')]) for n in nodes])
            if remove:
                if self.fault == 'exit-loss':
                    next(row for row in reply['nodes'] if row['nodeId'] == P)['exitImpact'] = 'lost'
                reply.update(removal=True, previewGraph=dict(version=1, kind='remove-link', edges=[
                    dict(**self.props(e), state='removed' if e.id == ident else 'retained') for e in component]))
            return reply
        assert op in self.approvals, 'writer without original confirmation'
        if method == 'PUT' or path == LINKS:
            self.ops[op] = 'link-draft'
            if method == 'PUT':
                assert path == LINKS + '/' + OLD and body == {'priority': 200, 'autoDeploy': False}
                row = self.links[OLD]
                updated = replace(row.desired, priority=200)
                self.links[OLD] = tw.LinkState(updated, row.epoch, pin(('edited', updated)))
                ident = OLD
            else:
                key = body['portalNodeId'], body['bridgeNodeId']
                ident, port = {(R, A): (TAIL, 25001), (P, R): (HEAD, 25002)}[key]
                assert body == dict(portalNodeId=key[0], bridgeNodeId=key[1], mode='reverse', tunnelPort=port,
                                    tunnelProtocol='vless', tunnelTransport='tcp', tunnelSecurity='none',
                                    tunnelEncryption='vless-enc', ipVersion=4, active=True, dualStack=False,
                                    autoDeploy=False, priority=100)
                self.links[ident] = tw.LinkState(tw.Edge(ident, *key, port), None, pin(('pending', ident)))
            return dict(executionMode='rebuild', desiredSaved=True, linkId=ident, status='saved')
        remove = method == 'DELETE'
        ident = path.split('/')[-1 if remove else -2]
        ticket = body['expectedPreview']
        assert body.keys() == {'expectedPreview'} and self.tickets.pop(ident) == (ticket, remove)
        with self.lock:
            self.in_change = True
        time.sleep(.12)  # Both sampling lanes run while the writer is in flight.
        with self.lock:
            self.in_change = False
            if remove:
                del self.links[ident]
                if self.mode == 'delete':
                    self.path = ()
                if self.fault == 'neighbor-drift':
                    self.hosts[Q] = replace(self.hosts[Q], profiles=pin('dirty'))
            elif self.fault != 'stale-epoch':
                edge = self.links[ident].desired
                self.links[ident] = tw.LinkState(edge, pin((ident, self.seq))[:32], pin((edge, self.seq)))
                if ident == HEAD:
                    assert self.links[TAIL].epoch and OLD in self.links
                    if self.fault != 'old-path':
                        self.path = (HEAD, TAIL)
        self.ops[op] = 'delete' if remove else 'apply'
        common = dict(allowed=True, operationId=op, previewId=ticket, executionMode='rebuild')
        return dict(**common, deleted=ident, kind='delete', deleteOutcome='applied') if remove else dict(**common, status='succeeded')


@contextmanager
def server(model):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def route(self):
            # Synthetic credentials only; assert the adapter binds every request to the same scoped session.
            assert self.headers['Cookie'] == 'model=only' and self.headers['Origin'] == 'http://127.0.0.1:3000'
            assert self.headers['Sec-Fetch-Site'] == 'same-origin' and 'Authorization' not in self.headers
            op, body = self.headers.get('X-Rebuild-Operation-Id'), None
            if self.command != 'GET':
                assert op and self.headers['X-Rebuild-Operation-Journal'] == '1' and self.headers['X-CSRF-Token'] == 'model-only'
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            else:
                assert op is None and 'X-CSRF-Token' not in self.headers
            reply = model.exchange(self.command, self.path, body, op)
            raw = json.dumps(reply, separators=(',', ':')).encode()
            truncated = model.fault == 'truncated' and self.command == 'DELETE'
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw) + int(truncated)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(raw)  # valid JSON with an incomplete declared frame, not an ACK

        do_GET = do_POST = do_PUT = do_DELETE = route

        def log_message(self, *_):
            pass

    # No address override; refuse even to start the model with a non-loopback interface.
    assert socket.if_nameindex() == [(1, 'lo')]
    with HTTPServer(('127.0.0.1', 3000), Handler) as httpd:
        worker = Thread(target=httpd.serve_forever, kwargs={'poll_interval': .01})
        worker.start()
        try:
            yield
        finally:
            httpd.shutdown()
            worker.join()


class WindowTests(unittest.TestCase):
    def exercise(self, mode, fault=None, code=None):
        model = Model(mode, fault)
        end = time.monotonic() + 10
        session = tw.panel_wire.PanelSession(lambda: end - time.monotonic(), 'model=only', 'model-only')
        window = tw.TopologyWindow(session)
        hooks = tw.Hooks(lambda *_: ('private-carrier-reachability',) if fault == 'missing' else (),
                         model.read, model.probe, model.approve, model.records.append)
        args = (mode, model.plan, hooks)
        with server(model):
            if code:
                with self.assertRaisesRegex(tw.Hold, '^FIVE_TOPOLOGY_' + code + '$') as caught:
                    window.run(*args, timeout=7, period=.05, probe_timeout=.5, max_gap=2)
                if fault == 'missing':
                    self.assertEqual(caught.exception.missing, ('private-carrier-reachability',))
                self.assertEqual(model.records[-1]['kind'], 'hold')
            else:
                ident = window.run(*args, timeout=7, period=.05, probe_timeout=.5, max_gap=2)
                self.assertEqual({r['windowId'] for r in model.records}, {ident})
                self.assertEqual(model.during, {P, Q})
                by_digest = {r['digest']: r for r in model.records if r['kind'] == 'probe'}
                for checkpoint in (r for r in model.records if r['kind'] == 'checkpoint'):
                    self.assertEqual(by_digest[checkpoint['control']]['path'], (CONTROL,))
                    probe = by_digest[checkpoint['target']]
                    self.assertEqual(probe['path'], tuple(e.id for e in model.plan.main) if checkpoint['phase'] == 'opening'
                                     else () if mode == 'delete' else (OLD,) if checkpoint['phase'] not in
                                     ('apply-upstream', 'delete-old') else (HEAD, TAIL))
                ids = [r['operationId'] for r in model.records if r['kind'] == 'journal']
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(set(ids), set(model.ops))
                self.assertEqual(model.records[-1]['kind'], 'complete')
            writes = [row for row in model.log if row[0] != 'GET']
            if code and writes:
                self.assertTrue(session._unknown)
            before = len(model.log)
            with self.assertRaisesRegex(tw.Hold, 'NO_REPLAY'):
                window.run(*args, timeout=7)
            if not code:
                with self.assertRaisesRegex(tw.Hold, 'NO_REPLAY'):
                    tw.TopologyWindow(session).run(*args, timeout=7)
            self.assertEqual(before, len(model.log))
        return model

    def test_insert_exact_stock_order(self):
        m = self.exercise('insert')
        writes = [(method, path, body.get('linkId')) for method, path, body, _ in m.log if method != 'GET']
        self.assertEqual(writes, [('PUT', LINKS + '/' + OLD, None), ('POST', PREVIEW, OLD),
            ('POST', LINKS + '/' + OLD + '/deploy', None), ('POST', LINKS, None), ('POST', PREVIEW, TAIL),
            ('POST', LINKS + '/' + TAIL + '/deploy', None), ('POST', LINKS, None), ('POST', PREVIEW, HEAD),
            ('POST', LINKS + '/' + HEAD + '/deploy', None), ('POST', PREVIEW, OLD), ('DELETE', LINKS + '/' + OLD, None)])
        self.assertEqual(set(m.links), {HEAD, TAIL, CONTROL})
        self.assertEqual(sum(r['kind'] == 'checkpoint' for r in m.records), 8)

    def test_delete_same_window_tail_then_head(self):
        m = self.exercise('delete')
        self.assertEqual([(a, b, c) for a, b, c, _ in m.log if not b.startswith(OPS) and a != 'DELETE'], [
            ('GET', PRECHECK + HEAD, None), ('POST', PREVIEW, {'linkId': TAIL, 'remove': True}),
            ('GET', PRECHECK + HEAD, None), ('POST', PREVIEW, {'linkId': HEAD, 'remove': True})])
        self.assertEqual([b for a, b, _, _ in m.log if a == 'DELETE'], [LINKS + '/' + TAIL, LINKS + '/' + HEAD])
        self.assertEqual(set(m.links), {CONTROL})
        self.assertEqual(sum(r['kind'] == 'checkpoint' for r in m.records), 3)

    def test_refusals_do_not_open_another_write(self):
        for mode, fault, code, requests in (
            ('insert', 'exit-loss', 'REMOVAL_EXIT_LOSS', ('PUT', 'POST', 'POST', 'POST', 'POST', 'POST', 'POST', 'POST', 'POST', 'POST')),
            ('insert', 'old-path', 'TARGET_ROUTE', ('PUT',) + ('POST',) * 8),
            ('insert', 'stale-epoch', 'APPLY_EPOCH_UNCHANGED', ('PUT', 'POST', 'POST')),
            ('insert', 'wrong-journal', 'JOURNAL_UNCONFIRMED', ('PUT',)),
            ('delete', 'wrong-order', 'PRECHECK_REFUSED', ()),
            ('delete', 'cancel', 'CANCELLED', ('POST',)),
            ('delete', 'neighbor-drift', 'NEIGHBOR_DRIFT', ('POST', 'DELETE')),
            ('delete', 'control-failed', 'CONTROL_ROUTE', ('POST', 'DELETE')),
            ('delete', 'truncated', 'HTTP_FRAMING', ('POST', 'DELETE')),
        ):
            with self.subTest(fault=fault):
                m = self.exercise(mode, fault, code)
                self.assertEqual(tuple(r[0] for r in m.log if r[0] != 'GET'), requests)
                if fault == 'truncated':
                    self.assertEqual(set(m.links), {HEAD, CONTROL})  # writer did apply; no speculative continuation
                    self.assertNotIn(m.log[-1][3], {r['operationId'] for r in m.records if r['kind'] == 'ack'})

    def test_missing_native_inputs_are_named_before_panel_io(self):
        panel = Mock()
        with self.assertRaises(tw.Hold) as caught:
            tw.TopologyWindow(panel).run('delete', None, None, timeout=5)
        self.assertEqual(caught.exception.missing, (
            'five-owned-cards-and-listener-ports', 'owned-opening-and-port-path-attestation',
            'primary-majority-and-native-readback',
            'two-attributed-subscriber-probes', 'explicit-step-approval', 'owned-evidence-sink',
            'scoped-stock-panel-session',
        ))
        self.assertEqual(panel.mock_calls, [])
        self.assertEqual(self.exercise('insert', 'missing', 'MISSING_INPUTS').log, [])
