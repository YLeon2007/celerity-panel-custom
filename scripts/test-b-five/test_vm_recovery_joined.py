"""Offline recovery orchestration: real Wire TCP/EOF and receipt codecs.

The test HTTP responder is NOT the stock panel/router. Its worker, database,
profile/path state and guest lifetimes are fixture state, not native receipts.
"""
from contextlib import contextmanager
from copy import deepcopy
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from types import SimpleNamespace
from unittest.mock import patch
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import r1_ppp
from r1_ppp_runner import Checkpoints
from simple_fork_baseline import Baseline
import vm
import vm_five_recovery as recovery
import vm_guest as guest
import vm_panel
import vm_recovery_panel as owner
import vm_recovery_wire as wire


def uid(n):
    return f'565edc76-3eec-44ce-8c5c-{n:012x}'


def digest(text):
    return wire.sha(text.encode())


NODES = dict(zip(('P', 'R1', 'A', 'B'), (c * 24 for c in '1234')))
TARGET = 'b' * 24
EDGES = (('R1', 'P', 25001, 'a' * 24), ('A', 'R1', 25002, TARGET), ('B', 'R1', 25003, 'c' * 24))
EDGE_IDS = tuple(e[3] for e in EDGES)
ROLES = ('P', 'R1', 'R2', 'A', 'B')
P_BOOT, R1_BOOT, DMI, OPEN = (uid(n) for n in range(1, 5))
COOKIE, INITIAL_CSRF, NEW_CSRF = 'fixture=original', 'i' * 43, 'n' * 43
GEO, BASE, INSTALLED = 'full:geo.fixture.invalid', digest('base'), digest('installed')
LOCK_TOKEN, RELEASE_TOKEN = uid(5), uid(6)
REPLAY_LEDGER = {'carriers': [], 'restores': [], 'unwound': False}


class Model:
    def __init__(self, kind, fault=None):
        self.kind, self.fault = kind, fault
        self.routes, self.effects, self.reads, self.probes, self.errors = [], [], [], [], []
        self.status, self.journals = {}, {}
        self.lock = {'locked': False}
        self.links = {lid: dict(id=lid, source=NODES[listen], destination=NODES[dial], port=port,
                                applied=True, edited=False, geo=[GEO] if lid == TARGET else None,
                                epoch=f'{i:032x}', mainSha256=BASE, policySha256=digest(lid))
                      for i, (dial, listen, port, lid) in enumerate(EDGES, 1)}
        self.profile, self.epoch, self.geo = INSTALLED, 1, True
        self.set_status(OPEN, 'apply', 'succeeded')
        self.original = None
        self.preview_tickets = []
        self.release_socket = Event()
        self.panel_generation = self.signals = self.lock_reads = 0
        self.panel_alive = False
        self.writer_gone = False
        self.missing_once = set()

    def set_status(self, op, kind, status, stage=None):
        self.status[op] = dict(operationId=op, kind=kind, status=status, stageId=stage,
                               nodeIds=[NODES['R1']] if stage else [], claimed=[], release=None)

    def journal_view(self, op, writer=None):
        j = self.journals.get(op)
        if j is None:
            return None
        stage, state = j
        return dict(operationId=op, stageId=stage, boot=R1_BOOT, state=state,
                    manifestSha256=digest('manifest:' + state), journalSha256=digest(stage + state),
                    manifestGeneration=['1', '2', '3'],
                    writer=None if self.writer_gone else {'pid': 780, 'startTicks': '456'},
                    originalWriterGone=self.writer_gone and writer == {'pid': 780, 'startTicks': '456'})

    def native_view(self):
        return dict(geoListener='main' if self.geo else 'absent', geoPort=EDGES[1][2],
                    main=dict(active='active', sub='running', pid=800 + self.epoch, startTicks=str(self.epoch + 55),
                              profileSha256=self.profile, generation=['1', '2', '3', str(self.epoch)],
                              invocation=f'{self.epoch:032x}', job=0, reload=False),
                    bridge=dict(active='inactive', sub='dead', pid=0, startTicks=None, profileSha256=None,
                                generation=None, invocation='', job=0, reload=False))

    def subprocess_reply(self, argv, *, input, **kwargs):
        # Substitute only the subprocess reply at each enrolled read boundary.
        query = json.loads(input)
        assert kwargs['capture_output'] is True and kwargs['timeout'] > 0
        op = query['op']
        if argv[0] == Path('/fixture/runtime/bin/node'):
            assert argv[1:] == ['-e', wire._MONGO]
            assert query['ids'] == sorted(EDGE_IDS) and query['r1'] == NODES['R1'] and query['target'] == TARGET
            assert query['uri'] == self.uri and query['replica'] == 'd' * 24
            self.reads.append(('majority', op, self.panel_alive))
            data = dict(status=self.status.get(op), lock=self.lock, links=list(self.links.values()))
            if query['snapshot']:
                data['snapshot'] = dict(nodeId=NODES['R1'], profile='main', sha256=INSTALLED,
                                        installBaseMainSha256=BASE)
        else:
            assert argv[:-1] == ['fixture-ssh', 'R1'] and argv[-1].startswith('exec ')
            assert (query['boot'], query['dmi'], query['node'], query['port']) == (R1_BOOT, DMI, NODES['R1'], EDGES[1][2])
            assert op in self.status or (op == self.original or not query['xray'])
            self.reads.append(('native', op, self.panel_alive))
            data = {'journal': self.journal_view(op, query['writer'])}
            if query['xray']:
                data['xray'] = self.native_view()
        return subprocess.CompletedProcess(argv, 0, wire.encode(data), b'')

    def bind_majority(self, factory, **scope):
        assert factory is wire.majority_reader
        db = 'c3_testb_' + 'd' * 24
        self.uri = f'mongodb://{vm_panel.LO}:{vm_panel.PORTS["mongo"]}/{db}?replicaSet=testb_{db[9:]}&w=majority'
        return factory(Path('/fixture/runtime'), Path('/fixture/app'), {}, None, uri=self.uri, db=db,
                       replica='d' * 24, verify=lambda: None, **scope)

    def preview(self):
        ticket = digest('issued-' + str(len(self.preview_tickets))) * 2
        self.preview_tickets.append(ticket)
        nodes = []
        for role in NODES:
            profiles = [dict(profile=p, change='unchanged', sections=[], protectedChanged=False)
                        for p in ('main', 'bridge')]
            if role == 'R1':
                profiles[0].update(change='replace', sections=['inbounds', 'routing'] if self.kind == 'delete' else ['routing'])
            nodes.append(dict(nodeId=NODES[role], profiles=profiles))
        result = dict(allowed=True, nodes=nodes, previewId=ticket)
        if self.kind == 'delete':
            result.update(removal=True, previewGraph=dict(version=1, kind='remove-link', edges=[
                dict(id=lid, source=NODES[listen], target=NODES[dial], state='removed' if lid == TARGET else 'retained')
                for dial, listen, _, lid in EDGES]))
        return result

    def report(self, op):
        deleting = self.kind == 'delete'
        _, stage = self.journals[op]
        node = {'nodeId': NODES['R1']}
        report = dict(operationId=op, status='unknown', nodes=[node])
        if deleting:
            report.update(kind='delete', linkId=TARGET, linkState='not-committed')
        if stage in ('returned', 'applied'):
            node.update(state='completed', reason='RETURNED_LOCALLY' if stage == 'returned' else 'APPLIED_LOCALLY')
            if deleting:
                report['releaseConfirmation'] = RELEASE_TOKEN
        elif not deleting and self.lock['locked']:
            node.update(state='stop', reason='STALE_UNLOCK_REQUIRED')
        else:
            action, state, reason, token = {
                'intent': ('return', 'can-return', 'EXACT_PREIMAGE', uid(10)),
                'pair': ('restart', 'can-restart', 'MAIN_PREDECESSOR', uid(11)),
                'restart-settled': ('complete', 'can-complete', 'LAUNCH_PROVED', uid(12)),
            }[stage]
            node.update(action=action, state=state, reason=reason, confirmation=token)
        return report

    def request(self, method, path, headers, payload):
        self.routes.append((method, path, headers.get('X-Rebuild-Operation-Id')))
        assert self.panel_alive
        assert headers['Connection'] == 'close'
        if path == '/fixture/mode':
            assert method == 'GET'
            return (200, {'mode': 'rebuild'}) if headers.get('Cookie') == COOKIE else (401, {})
        assert headers['Cookie'] == COOKIE
        if path == wire.REBUILD + '/csrf-token':
            assert method == 'GET' and self.panel_generation == 2
            return 200, dict(csrfRequired=True, csrfToken=NEW_CSRF)
        assert headers['Accept'] == 'application/json' and headers['Sec-Fetch-Site'] == 'same-origin'
        assert headers['Origin'] == f'http://127.0.0.1:{vm_panel.PORTS["panel"]}'
        op = headers.get('X-Rebuild-Operation-Id')
        if method != 'GET':
            assert headers['Content-Type'] == 'application/json'
            assert headers['X-CSRF-Token'] == (INITIAL_CSRF if self.panel_generation == 1 else NEW_CSRF)
        if op is not None:
            assert wire.literal(wire.UUID, op) and headers['X-Rebuild-Operation-Journal'] == '1'
            assert op not in self.status
        else:
            assert headers.get('X-Rebuild-Operation-Journal') is None
        deleting = self.kind == 'delete'
        link_path = f'{wire.LINKS}/{TARGET}'
        if path == wire.REBUILD + '/preview':
            assert method == 'POST' and op and payload == ({'linkId': TARGET, 'remove': True} if deleting else {'linkId': TARGET})
            assert not self.lock['locked']
            self.set_status(op, 'preview', 'succeeded')
            self.missing_once.add(op)
            if self.fault == 'scoped':
                return 200, dict(allowed=False, transitBlocked=True,
                                 transitRefusal='REBUILD_ORDINARY_SCOPED_SCOPE_MISSING')
            return 200, self.preview()
        if method == 'PUT' and path == link_path:
            assert not deleting and op and payload == {'geoRouting': {'enabled': True, 'domains': [GEO, wire.GEO_CANARY],
                                                                       'geoip': []}, 'autoDeploy': False}
            self.effects.append(('draft', op))
            self.links[TARGET].update(geo=payload['geoRouting']['domains'], edited=True, policySha256=digest('draft'))
            self.set_status(op, 'link-draft', 'succeeded')
            return 200, dict(linkId=TARGET, executionMode='rebuild', desiredSaved=True, status='saved')
        if (method, path) == (('DELETE', link_path) if deleting else ('POST', link_path + '/deploy')):
            assert op and payload == {'expectedPreview': self.preview_tickets[-1]} and not self.lock['locked']
            self.effects.append(('dispatch', op))
            result = dict(operationId=op, previewId=payload['expectedPreview'], allowed=True, executionMode='rebuild')
            if deleting:
                result.update(kind='delete', deleted=TARGET, deleteOutcome='applied')
            else:
                result['status'] = 'succeeded'
            if self.original is None:
                self.original = op
                if self.fault == 'finished':
                    self.set_status(op, self.kind, 'succeeded')
                    return 200, result
                stage = uid(20)
                self.set_status(op, self.kind, 'unknown', stage)
                self.lock = dict(locked=True, ownerSha256=digest(LOCK_TOKEN))
                if deleting:
                    p = self.current_pin
                    self.lock.update(kind='online-delete', operationId=op, linkId=TARGET, db='open', phase='sending',
                                     panel=dict(pid=1, boot=p['boot'], startTicks=str(p['start']),
                                                namespace=f'pid:[{p["namespace"]}]', lock=[str(x) for x in p['lock']]))
                else:
                    self.lock.update(kind='ordinary', staleEligible=True)
                self.journals[op] = (stage, 'pair' if deleting else 'intent')
                return None  # Park this original TCP response.
            assert self.original != op and len(self.preview_tickets) == 2 and self.writer_gone
            self.profile = digest(self.kind + ':settled')
            self.epoch += 1
            if deleting:
                del self.links[TARGET]
                self.geo = False
            else:
                self.links[TARGET].update(edited=False, epoch='f' * 32, mainSha256=self.profile)
            self.links[EDGE_IDS[-1]]['mainSha256'] = self.profile
            self.set_status(op, self.kind, 'succeeded')
            if self.fault == 'retry-no-ack':
                return None  # Both durable postimages exist; the original ACK does not.
            self.missing_once.add(op)
            return 200, result
        if path == wire.REBUILD + '/lock':
            assert method == 'GET' and not deleting and self.lock['locked']
            self.lock_reads += 1
            return 200, dict(locked=True, stale=self.lock_reads > 1,
                             token=uid(99) if self.fault == 'wrong-unlock-token' else LOCK_TOKEN)
        if path == wire.REBUILD + '/unlock':
            assert method == 'POST' and not deleting and self.lock_reads == 2 and payload == {'token': LOCK_TOKEN}
            self.effects.append(('unlock', self.original))
            self.lock = {'locked': False}
            return 200, self.lock
        prefix = wire.REBUILD + '/operations/'
        assert path.startswith(prefix)
        lookup, tail = path.removeprefix(prefix).split('/', 1)
        if tail == 'journal':
            assert method == 'GET' and lookup in self.status
            if lookup in self.missing_once:
                self.missing_once.remove(lookup)
                return 404, {}
            return 200, {k: self.status[lookup][k] for k in ('operationId', 'kind', 'status')}
        recovery_path = ('delete' if deleting else 'ordinary') + '-recovery'
        assert lookup == self.original and self.writer_gone
        if tail == recovery_path:
            assert method == 'GET'
            return 200, self.report(lookup)
        assert method == 'POST' and tail.startswith(recovery_path + '/')
        assert self.lock['locked'] == deleting
        report = self.report(lookup)
        if tail == recovery_path + '/release':
            assert deleting and payload == dict(confirmed=True, confirmation=report['releaseConfirmation'])
            self.effects.append(('release', lookup))
            self.status[lookup]['release'] = 'not-committed'
            self.lock = {'locked': False}
            return 200, dict(operationId=lookup, state='released', linkState='not-committed')
        node, action = tail.removeprefix(recovery_path + '/').split('/')
        assert node == NODES['R1'] and action == report['nodes'][0]['action']
        assert payload == dict(confirmed=True, confirmation=report['nodes'][0]['confirmation'])
        self.effects.append((action, lookup))
        self.status[lookup]['claimed'].append(action)
        self.journals[lookup] = (self.journals[lookup][0], {
            'return': 'returned', 'restart': 'restart-settled', 'complete': 'applied'}[action])
        state, reason = {'return': ('completed', 'RETURNED_LOCALLY'), 'restart': ('dispatched', 'RESTART_DISPATCHED'),
                         'complete': ('completed', 'APPLIED_LOCALLY')}[action]
        return 200, dict(operationId=lookup, nodeId=node, state=state, reason=reason)

    def sample(self, roster, lane, nonce, deadline):
        assert time.monotonic() < deadline
        expected = [[listen, dial, port, lid[-8:]] for dial, listen, port, lid in EDGES if self.geo or lid != TARGET]
        assert roster == expected
        # P is published before R1, so an interrupted DELETE already sends Geo to B.
        via_a = lane == 'geo' and self.geo and not (self.kind == 'delete' and self.original)
        path = ['R1', 'B'] if lane == 'ppp' else ['P', 'R1', 'A' if via_a else 'B']
        if self.fault == 'direct-path' and self.signals and lane == 'geo':
            path = ['P', 'B']
        self.probes.append((lane, nonce, tuple(path), self.panel_alive))
        main = self.native_view()['main']
        return dict(lane=lane, nonce=nonce, r1Epoch=[main['pid'], main['startTicks']], r1ProfileSha256=main['profileSha256'],
                    proof=dict(path=path, origin=dict(nonce=nonce, gateway=path[-1]), tlsSha256=digest('tls-fixture'),
                               access={r: [nonce] if r in path else [] for r in ROLES},
                               rawWindowSha256={r: digest(r + nonce) for r in ROLES}))


@contextmanager
def panel_http(model):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *_):
            pass

        def handle_request(self):
            try:
                length = int(self.headers.get('Content-Length', '0'))
                assert 0 <= length <= 4096
                body = json.loads(self.rfile.read(length)) if length else None
                reply = model.request(self.command, self.path, self.headers, body)
                if reply is None:
                    assert model.release_socket.wait(4)
                    if model.fault == 'partial':
                        self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 50\r\n')
                    return  # Close the original accepted socket; do not fake recv().
                status, data = reply
                raw = wire.encode(data)
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(raw)
            except BaseException as exc:
                model.errors.append(exc)
            finally:
                self.close_connection = True

        do_GET = do_POST = do_PUT = do_DELETE = handle_request

    # Numeric loopback only, on an ephemeral test port, with no proxy or DNS.
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .01})
        thread.start()
        try:
            with patch.dict(vm_panel.PORTS, panel=server.server_port):
                yield
        finally:
            model.release_socket.set()
            server.shutdown()
            thread.join(3)
            assert not thread.is_alive()
            assert not model.errors, model.errors


class PanelChild:
    """Modeled panel owner; its wait releases the parked real HTTP peer."""
    def __init__(self, model):
        self.model, self.rc, self.pin = model, None, None

    def launch(self, budget):
        assert budget(1) > 0 and not self.model.panel_alive
        m = self.model
        m.panel_generation += 1
        n = m.panel_generation
        m.current_pin = self.pin = dict(pid=340 + n, start=100 + n, namespace=30 + n, boot=P_BOOT,
                                       data=[2, 3], lock=[2, 4])
        m.panel_alive = True
        if n == 2:
            m.writer_gone = True
            if m.fault == 'replacement-stage':
                m.journals[m.original] = (uid(33), m.journals[m.original][1])
                m.status[m.original]['stageId'] = uid(33)  # Both independent readers agree on the wrong stage.

    def identity(self):
        assert self.poll() is None
        return deepcopy(self.pin)

    def poll(self):
        return self.rc

    def send(self, sig):
        assert sig == signal.SIGKILL and self.rc is None and self.model.panel_generation == 1
        self.model.signals += 1

    def wait(self, timeout):
        assert timeout > 0 and self.model.signals == 1
        self.model.panel_alive = False
        self.rc = -9
        if self.model.fault == 'early-unlock':
            self.model.lock = {'locked': False}
        self.model.release_socket.set()
        return self.rc

    def stop(self, *, cleanup):
        self.model.panel_alive = False
        if self.rc is None:
            self.rc = 0
        return self.rc

    def close(self, *, cleanup):
        assert self.rc is not None


def make_panel(open_child, model):
    def budget(cap):
        assert cap > 0
        return cap

    volume = SimpleNamespace(prepare=lambda b: b(1), close=lambda **_: None)
    return owner.RecoveryPanel(open_child, volume, budget, lambda child: child.pin['namespace'],
                               lambda: not model.panel_alive, lambda: None)


PPP_PEER = '''
import json, sys, time
row = json.loads(sys.argv[1])
def send(label):
    print(json.dumps(dict(row, label=label, guestNs=time.monotonic_ns())), flush=True)
send('opening')
for line in sys.stdin.buffer:
    if line == b'CLOSE\\n':
        send('closing')
        sys.exit(0)
    assert line.startswith(b'MARK ') and line.endswith(b'\\n')
    send(line[5:-1].decode('ascii'))
sys.exit(1)
'''


@contextmanager
def ppp_window(kind, end, lease):
    from vm_fork_ppp import _InsertionWatch

    def proc(binary, pid):
        return dict(pid=pid, startTicks=15, exeDev=1, exeInode=3, exeSha256=r1_ppp.STOCK[binary])

    p = dict(pid=87, start_ticks=22, ifindex=15, socket_inode=44, ids=[10, 20, 30, 40])
    r1 = dict(ifname='ppp0', ifindex=14, netnsInode=55,
              xl2tpd=dict(proc(r1_ppp.XL, 85), invocation='f' * 32), pppd=proc(r1_ppp.PPP, 86),
              l2tp=dict(socketInode=43, ids=[30, 40, 10, 20], ipv4Mode='pass'))
    source = digest(PPP_PEER)
    guest_frame = dict(kind='checkpoint', nonce='e' * 32, role='R1', boot=R1_BOOT, dmi=DMI, identity=r1)
    with subprocess.Popen([sys.executable, '-I', '-B', '-c', PPP_PEER, json.dumps(guest_frame)],
                          env={'LC_ALL': 'C'}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as child:
        labels = recovery.ppp_labels(kind)
        channel = Checkpoints(child, lease, guest_frame['nonce'], R1_BOOT, DMI, 'ppp0', end, labels, source)

        def live(deadline):
            assert time.monotonic() < deadline and child.poll() is None

        watch = _InsertionWatch(live, SimpleNamespace(ids=tuple(p['ids'])), channel, None, end, None)
        try:
            channel._checkpoint('opening')
            for label in labels[:4]:
                watch.checkpoint(label, end)
            yield watch
            watch.checkpoint('verified', end)
            channel.close()
            receipt = channel.receipt()
            checks = receipt['checkpoints']
            watch.recovery_identity = dict(pBoot=P_BOOT, r1Boot=checks[0]['boot'], p=p, r1=checks[0]['identity'],
                                           r1SourceSha256=receipt['sourceSha256'], sshExit=receipt['sshExit'],
                                           callerIntentNs=receipt['callerIntentNs'], callerJoinedNs=receipt['callerJoinedNs'],
                                           checkpoints=[{k: row[k] for k in ('label', 'guestNs', 'callerBeforeNs', 'callerAfterNs')}
                                                        for row in checks])
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=3)


@contextmanager
def joined(kind, fault=None, *, seconds=600):
    model, frames = Model(kind, fault), []
    end = time.monotonic() + recovery.scaled(seconds)

    def lease():
        return end - time.monotonic()

    def live():
        assert model.panel_alive  # Database/native reads and evidence retention cannot use this.
        return lease()

    session = vm_panel.PanelSession(live, COOKIE, INITIAL_CSRF)
    session._recovery_remaining = lease
    session._recovery_bind_observer = model.bind_majority
    data = dict(nonce='a' * 32, roles={'R1': dict(role='R1', boot=R1_BOOT, dmi=DMI)},
                seeds={}, relay=None, hostBoot=P_BOOT, sshChallenge='b' * 32)
    context = guest.ActivationContext(data, {}, session, None, frames.append)
    context._recovery_verified = True
    plan = SimpleNamespace(portal=NODES['P'], primary=NODES['R1'], geo=NODES['A'], default=NODES['B'],
                           geo_target=SimpleNamespace(host=GEO.removeprefix('full:')))
    session._simple_fork_baseline_ack = Baseline(plan, tuple((*edge, BASE) for edge in EDGES), uid(7), OPEN, uid(8))
    captured = session._simple_fork_captured = Baseline(plan, tuple((*edge, INSTALLED) for edge in EDGES),
                                                      uid(7), OPEN, uid(8), snapshot_verified=True)
    panel = make_panel(lambda: PanelChild(model), model)

    def auth_read(path, cookie=None):
        # Actual fixed HTTP framing, with the two auth states kept separate.
        if cookie is None:
            response = http.client.HTTPConnection(vm_panel.LO, vm_panel.PORTS['panel'], timeout=2)
            try:
                response.request('GET', path, headers={'Connection': 'close'})
                with response.getresponse() as fetched:
                    return fetched.status, None, fetched.read()
            finally:
                response.close()
        status, value = wire._http('GET', path, {'Connection': 'close', 'Cookie': cookie},
                                  None, time.monotonic() + 2, lambda: None)
        return status, None, wire.encode(value)

    with panel_http(model), patch.object(guest, 'ssh_argv', lambda role: ['fixture-ssh', role]), \
         patch.object(wire, 'subprocess', SimpleNamespace(run=model.subprocess_reply, TimeoutExpired=subprocess.TimeoutExpired)):
        try:
            panel.start()
            private = []
            panel.admit(lambda: model.current_pin['namespace'],
                        lambda: owner.refresh_auth(session, auth_read, '/fixture/mode', private))
            stock = wire.Wire(session, context, captured, TARGET, operation=kind)
            roster = [[listen, dial, port, lid[-8:]] for dial, listen, port, lid in EDGES]
            yield model, frames, context, panel, stock, roster, end
        finally:
            panel.close()


def run_episode(model, context, panel, stock, roster, end):
    kind = model.kind
    with ppp_window(kind, end, context.recovery_remaining) as watch:
        scenario = recovery.Scenario(stock, panel, watch, model.sample, context, roster, kind)
        final_op = scenario.run(OPEN)
    case = scenario.seal(TARGET, NODES['R1'])
    panel.complete()
    return case, scenario, final_op


def retain_serial(context, frames, root):
    lines = iter(frame.decode('ascii') for frame in frames)
    evidence = {}
    for line in lines:
        first = vm.decode_frame(line, 'PANEL_EVIDENCE', unique_keys=True)
        raw, kind = vm.receive_recovery_evidence(first, context.nonce, len(evidence) + 1, lambda: next(lines))
        pin = first['sha256']
        assert pin not in evidence
        evidence[pin] = kind
        store_proof(root, pin, raw)
    assert evidence == context._evidence
    return evidence


def store_proof(root, pin, raw):
    with os.fdopen(os.open(root / (pin + '.json'), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as fd:
        fd.write(raw)


class JoinedRecovery(unittest.TestCase):
    def check_host(self, case, root, evidence, kind):
        vm.check_recovery_case(case, REPLAY_LEDGER, root, evidence, boots=(P_BOOT, R1_BOOT),
                               ppp_source=digest(PPP_PEER), operation=kind)

    def prove_case(self, kind, effects):
        with joined(kind) as (model, frames, context, panel, stock, roster, end), \
             tempfile.TemporaryDirectory(prefix='recovery-joined-') as tmp:
            case, scenario, final_op = run_episode(model, context, panel, stock, roster, end)
            self.assertEqual([name for name, _ in model.effects], effects)
            self.assertEqual([op for name, op in model.effects if name == 'dispatch'], [model.original, final_op])
            self.assertEqual((model.signals, model.panel_generation), (1, 2))
            self.assertTrue(stock.session._unknown)
            self.assertEqual(stock.session._csrf, NEW_CSRF)
            self.assertEqual(stock.session._operations, {op for _, _, op in model.routes if op})
            self.assertIn(('majority', model.original, False), model.reads)
            self.assertIn(('native', model.original, False), model.reads)
            self.assertEqual([x[0] for x in model.probes if not x[3]], list(recovery.LANES))
            self.assertEqual(len(set(x[1] for x in model.probes)), 12)
            self.assertEqual([x[2] for x in model.probes[-3:]],
                             [('P', 'R1', 'B'), ('P', 'R1', 'B' if kind == 'delete' else 'A'), ('R1', 'B')])
            before = list(model.routes)
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CASE_OPERATION'):
                scenario.episode(kind, 'apply', OPEN)
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CASE_OPERATION'):
                scenario.episode('apply' if kind == 'delete' else 'delete', 'apply', OPEN)
            self.assertEqual(model.routes, before)

            root = Path(tmp)
            evidence = retain_serial(context, frames, root)
            self.assertEqual(len(evidence), 1 + len(recovery.steps_for(kind)))
            self.check_host(case, root, evidence, kind)

            # A structurally valid, fully rehashed step/book cannot turn an early
            # majority unlock into a valid cut. Also prove cross-case rejection.
            book = scenario.local[case['bookSha256']]
            i = list(recovery.steps_for(kind)).index(kind + '-down')
            step = deepcopy(scenario.local[book['steps'][i]])
            step['state']['lock'] = {'locked': False}
            raw = wire.encode(step)
            step_pin = wire.sha(raw)
            store_proof(root, step_pin, raw)
            tampered = deepcopy(book)
            tampered['steps'][i] = step_pin
            raw = wire.encode(tampered)
            book_pin = wire.sha(raw)
            store_proof(root, book_pin, raw)
            bad_evidence = {h: k for h, k in evidence.items() if h not in (case['bookSha256'], book['steps'][i])}
            bad_evidence.update({step_pin: step['kind'], book_pin: book['kind']})
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_EARLY_UNLOCK'):
                self.check_host(dict(case, bookSha256=book_pin), root, bad_evidence, kind)
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CASE'):
                self.check_host(case, root, evidence, 'delete' if kind == 'apply' else 'apply')
            return scenario

    def test_apply_cut_unlock_return_and_fresh_apply(self):
        waits = []

        def sleep(seconds):
            if seconds < 1:  # Keep the existing short polling sleeps real.
                time.sleep(seconds)
            else:
                waits.append((seconds, time.monotonic_ns()))

        clock = SimpleNamespace(monotonic=time.monotonic, monotonic_ns=time.monotonic_ns, sleep=sleep)
        with patch.object(recovery, 'time', clock):
            scenario = self.prove_case('apply', ['draft', 'dispatch', 'unlock', 'return', 'dispatch'])
        self.assertEqual([seconds for seconds, _ in waits], [recovery.scaled(8)] * 3)
        for label, (_, waited) in zip(('apply-down', 'apply-action', 'apply-settled'), waits):
            i = scenario.steps.index(label)
            previous, sampled = (scenario.local[pin] for pin in scenario.pins[i-1:i+1])
            self.assertLessEqual(previous['atNs'][1], waited, label)
            self.assertLessEqual(waited, int(sampled['state']['readNs'][0]), label)

    def test_delete_cut_restart_complete_release_and_fresh_delete(self):
        self.prove_case('delete', ['dispatch', 'restart', 'complete', 'release', 'dispatch'])

    def test_short_windows_refuse_before_preview_edit_or_dispatch(self):
        scaled = recovery.scaled
        with joined('apply', seconds=585) as (m, frames, ctx, panel, w, roster, end):
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_BUDGET_BEFORE_SECOND_CUT'):
                recovery.admit_window(('apply', 'delete'), scaled(585))
            self.assertEqual((m.routes, m.effects, m.reads, frames, m.signals), ([], [], [], [], 0))
        self.assertIsNone(recovery.admit_window(('apply', 'delete'), scaled(832)))
        for kind, limit in (('apply', 479), ('delete', 383)):
            with self.subTest(kind=kind), joined(kind, seconds=limit - 1) as (m, frames, ctx, panel, w, roster, end):
                self.assertIsNone(recovery.admit_window((kind,), scaled(limit)))
                scenario = recovery.Scenario(w, panel, SimpleNamespace(end=end), m.sample, ctx, roster, kind)
                with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_BUDGET_BEFORE_CUT'):
                    scenario.episode(kind, 'apply', OPEN)
                self.assertFalse(scenario.episode_started)
                with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_BUDGET_BEFORE_CUT'):
                    run_episode(m, ctx, panel, w, roster, end)
                self.assertEqual((m.routes, m.effects, m.reads, frames, m.signals), ([], [], [], [], 0))
                self.assertFalse(w.session._unknown or w.session._spent or w.session._operations)

    def test_faults_leave_original_fence_and_never_replay(self):
        for fault, reason, effects, signals in (
            ('finished', 'FINISHED_BEFORE_CUT', ['dispatch'], 0),
            ('partial', 'CUT_UNPROVED', ['dispatch'], 1),
            ('early-unlock', 'EARLY_UNLOCK', ['dispatch'], 1),
            ('direct-path', 'DIRECT_EXIT', ['dispatch'], 1),
            ('replacement-stage', 'JOIN_CUT_STAGE', ['dispatch'], 1),
            ('retry-no-ack', 'RECEIPT_LOST', ['dispatch', 'restart', 'complete', 'release', 'dispatch'], 1),
        ):
            with self.subTest(fault=fault), joined('delete', fault) as (m, frames, ctx, panel, w, roster, end):
                with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_' + reason):
                    run_episode(m, ctx, panel, w, roster, end)
                self.assertEqual([effect for effect, _ in m.effects], effects)
                self.assertEqual(m.signals, signals)
                self.assertTrue(w.session._unknown)
                self.assertFalse(w.settled())
                self.assertNotIn('five-recovery-book', ctx._evidence.values())
                if fault == 'retry-no-ack':
                    self.assertNotIn(TARGET, m.links)
                    self.assertEqual(m.status[m.effects[-1][1]]['status'], 'succeeded')
                    self.assertEqual(m.lock, {'locked': False})
                else:
                    self.assertIn(TARGET, m.links)

    def test_scoped_preview_stops_before_confirmed_write_or_cut(self):
        for kind, effects in (('apply', ['draft']), ('delete', [])):
            with self.subTest(kind=kind), joined(kind, 'scoped') as (m, frames, ctx, panel, w, roster, end):
                with self.assertRaisesRegex(wire.ScopedPreviewHold, '^FIVE_RECOVERY_PREVIEW_SCOPED$'):
                    run_episode(m, ctx, panel, w, roster, end)
                self.assertEqual([effect for effect, _ in m.effects], effects)
                self.assertEqual(m.signals, 0)
                self.assertIsNone(w._pending)
                self.assertFalse(w.settled())
                self.assertNotIn('five-recovery-book', ctx._evidence.values())

    def test_apply_rejects_stale_token_for_a_different_owner(self):
        with joined('apply', 'wrong-unlock-token') as (m, frames, ctx, panel, w, roster, end):
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_UNLOCK_TOKEN'):
                run_episode(m, ctx, panel, w, roster, end)
            self.assertEqual([name for name, _ in m.effects], ['draft', 'dispatch'])
            self.assertEqual(m.lock_reads, 2)
            self.assertEqual(m.lock['ownerSha256'], digest(LOCK_TOKEN))
            self.assertTrue(w.session._unknown)
            self.assertNotIn('five-recovery-book', ctx._evidence.values())


class NativeDummyCut(unittest.TestCase):
    def test_exact_dummy_pidfd_cut_and_kernel_eof(self):
        # Only this newly launched child owns the peer FD. Its panel volume
        # and namespace pins remain synthetic; pidfd, birth, wait, EOF are real.
        class Dummy:
            proc = pidfd = None

            def launch(self, budget):
                child_code = ('import signal,socket,sys; s=socket.socket(fileno=int(sys.argv[1])); '
                              's.sendall(b"ready"); signal.pause()')
                parent.settimeout(budget(3))
                self.proc = subprocess.Popen([sys.executable, '-I', '-B', '-c', child_code, str(peer.fileno())],
                                             env={'LC_ALL': 'C'}, pass_fds=(peer.fileno(),))
                self.pidfd = os.pidfd_open(self.proc.pid)
                peer.close()
                if parent.recv(5, socket.MSG_WAITALL) != b'ready':
                    raise RuntimeError('dummy did not acquire original peer')

            def poll(self):
                return self.proc.poll()

            def identity(self):
                pid = self.proc.pid
                return dict(pid=pid, start=owner.birth(Path('/proc') / str(pid) / 'stat', pid),
                            namespace=31, boot=P_BOOT, data=[2, 3], lock=[2, 4])

            def send(self, sig):
                signal.pidfd_send_signal(self.pidfd, sig)

            def wait(self, timeout):
                return self.proc.wait(timeout)

            def stop(self, *, cleanup):
                if self.proc is not None:
                    if self.poll() is None:
                        if self.pidfd is not None:
                            self.send(signal.SIGKILL)
                        else:
                            self.proc.kill()  # still this original unreaped child
                    return self.wait(cleanup.limit(3))

            def close(self, *, cleanup):
                if self.pidfd is not None:
                    os.close(self.pidfd)

        parent, peer = socket.socketpair()
        with parent, peer:
            child = Dummy()
            volume = SimpleNamespace(prepare=lambda b: b(1), close=lambda **_: None)
            panel = owner.RecoveryPanel(lambda: child, volume, lambda cap: cap, lambda _: 101,
                                        lambda: child.poll() is not None, lambda: None)

            def pending():
                self.assertFalse(owner.is_dead(child.pidfd))
                self.assertEqual(select.select([parent], [], [], 0)[0], [])

            try:
                panel.start()
                panel.admit(lambda: 101, lambda: None)
                pin = panel.pin()
                self.assertEqual(pin['pid'], child.proc.pid)
                with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_STALE_PIN'):
                    panel.cut(dict(pin, start=pin['start'] + 1))
                pending()
                receipt = panel.cut(pin, pending=pending)
                self.assertEqual(recovery.kill_guard(receipt, pin)['wait'], -signal.SIGKILL)
                self.assertTrue(owner.is_dead(child.pidfd))
                self.assertEqual(parent.recv(1), b'')
                panel.down()
            finally:
                panel.close()


if __name__ == '__main__':
    unittest.main()
