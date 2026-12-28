"""Offline P-to-creator journal regression; only physical and panel I/O are modeled."""

import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import launcher as l
import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm
import vm_five_client as client
import vm_five_relay as relay
import vm_fork_entry as entry
import vm_fork_ppp as ppp
import vm_guest as guest
import vm_panel as panel
from vm_fork_traffic import LANES


HERE = Path(__file__).resolve().parent
NONCE = 'a'*32
HOST, SSH, ARCHIVE = 'a0000000-0000-4000-8000-000000000001', 'b'*32, 'c'*64
PIN = 'd'*32
PRIVATE = 'synthetic-private-reply-not-for-journal'
PASSWORD = 'p'*32
P_MAIN = b'{"fixture":"P MAIN"}\n'
R_MAIN = sha256(b'{"fixture":"R1 MAIN"}\n').hexdigest()
PLAN = dict(payloadSha256='1'*64, candidateSha256='2'*64, indexSha256='3'*64, version='fixture')


def op(n):
    return f'11111111-1111-4111-8111-{n:012x}'


def canonical(row):
    return json.dumps(row, sort_keys=True, separators=(',', ':')).encode()


def syntax(path):
    return ast.parse(path.read_bytes(), filename=str(path))


def literal(node):
    return node.value if isinstance(node, ast.Constant) else None


def calls(tree, name):
    return (node for node in ast.walk(tree) if isinstance(node, ast.Call) and
            ((isinstance(node.func, ast.Name) and node.func.id == name) or
             (isinstance(node.func, ast.Attribute) and node.func.attr == name)))


def five_emitter_kinds():
    """Census producer call sites, including the phase-coded _FiveOrdinary.fail wrapper."""
    kinds = set()
    for path in HERE.glob('*.py'):
        if path.name.startswith('test_'):
            continue
        tree = syntax(path)
        operands = []
        for call in calls(tree, 'record'):
            if call.args and isinstance(call.args[0], ast.Dict):
                operands.extend(v for k,v in zip(call.args[0].keys, call.args[0].values) if literal(k) == 'kind')
            if call.args and isinstance(call.args[0], ast.Call):
                operands.extend(k.value for k in call.args[0].keywords if k.arg == 'kind')
            operands.extend(k.value for k in call.keywords if k.arg == 'kind')
        for call in calls(tree, 'fail'):
            operands.extend(k.value for k in call.keywords if k.arg == 'kind')
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef) and fn.name == 'fail':
                operands.extend(v for k,v in zip(fn.args.kwonlyargs, fn.args.kw_defaults) if k.arg == 'kind')
        kinds.update(value for node in operands if isinstance(value := literal(node), str) and
                     value.startswith('five-') and not value.startswith('five-insert-'))
    return kinds


def ordinary_producer(tree):
    return next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == '_FiveOrdinary')


def source_phases(scope, name, index=0):
    return {value for call in calls(scope, name) if len(call.args) > index and
            (value := literal(call.args[index])) is not None}


def five_read_emitter_phases():
    tree = syntax(HERE/'vm_fork_ppp.py')
    ordinary = ordinary_producer(tree)
    active = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'active')
    stock = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_stock_calls')
    return (source_phases(ordinary,'observe',1) | source_phases(active,'observe',1) |
            source_phases(stock,'observe_install',1) | source_phases(ordinary,'fail') | source_phases(active,'fail'))


def five_flow_emitter_lanes():
    # main_geo_obs calls on_hold with the key, but sends the lane from the value.
    producer = next(node for node in syntax(HERE/'vm_five_client.py').body
                    if isinstance(node, ast.FunctionDef) and node.name == 'main_geo_obs')
    choices = next(node.value for node in producer.body if isinstance(node, ast.Assign) and
                   any(isinstance(target, ast.Name) and target.id == 'choices' for target in node.targets))
    assert isinstance(choices, ast.Dict), 'update the producer-side flow census'
    return {ast.literal_eval(key): ast.literal_eval(value.elts[0])
            for key,value in zip(choices.keys, choices.values, strict=True)}


def roles_and_seeds():
    roles, seeds = {}, {}
    for i, (role, addr) in enumerate(guest.ROLES.items(), 1):
        files, slot = f'{i:064x}', guest.slot(role)
        roles[role] = dict(role=role, nonce=f'{i:032x}', boot=op(100+i), dmi=op(200+i),
                           release=vm.RELEASE, pid1='systemd', address=addr,
                           mac='52:54:00:77:57:%02x' % int(addr.rsplit('.', 1)[1]),
                           slot=slot, filesSha256=files)
        seeds[role] = dict(diskSha256=f'{100+i:064x}', slot=slot, filesSha256=files)
    return roles, seeds


class FabricModel:
    def __init__(self):
        self.snapshots = 0

    def snapshot(self):
        self.snapshots += 1
        return {'fixture': 'read-only-snapshot'}

    def cut_carrier(self, *_args, **_kwargs):
        raise AssertionError('ordinary must not reach a physical cut')


class OrdinaryIO:
    """Native replies and a small stateful panel transport, not an event producer."""

    def __init__(self, test, roles, **faults):
        self.test, self.roles, self.faults = test, roles, faults
        self.trace = []
        self.flows = {}
        ids = [f'{i:024x}' for i in range(1, 9)]
        targets = [scenario.Target(LANES[lane][0], str(i)*64) for i, lane in enumerate(('geo', 'default'), 4)]
        plan = scenario.Plan(*ids[:6], *targets, 10)
        links = (('R1', 'P', 25101, ids[0], sha256(P_MAIN).hexdigest()),
                 ('A', 'R1', 25103, ids[6], R_MAIN), ('B', 'R1', 25102, ids[7], R_MAIN))
        self.book = baseline.Baseline(plan, links, op(1), op(2), op(3), settled_read_unix_ns=(10, 11))
        self.node, self.boot = plan.primary, roles['R1']['boot']
        self.prep = ppp.PreparedLac({}, HOST, ARCHIVE, roles['P']['boot'], roles['P']['dmi'],
                                    self.boot, roles['R1']['dmi'], (1, 2))
        self.binding = dict(nodeId=self.node, host=ppp.R1, port=22, username='root',
                            sshHostKeySha256='d'*64, machineId='e'*32)
        self.state = dict(node=self.node, machineId=self.binding['machineId'], status='installed', desiredState='installed',
                          routingMode='follow-relay', routingVersion=1, secretRevision=1, owner=True,
                          local='10.255.40.1', cidr='10.255.40.0/24', fwmark=115, routeTable=144)
        self.default, self.local = '10.255.40.10', '10.255.40.11'
        self.base = ppp.RELAY_ROUTE.format(node=self.node)
        self.stage = 'opening'
        self.majority_reads, self.chap_reads, self.censuses, self.zero_reads = 0, 0, 0, 0
        self.active = False

    def check_read(self, label):
        if label == self.faults.get('read'):
            self.trace.append('failed:'+label)
            raise OSError(PRIVATE)

    def read(self, _timeout):
        self.majority_reads += 1
        # Install and account checkpoints bracket their own stock calls.
        label = {3:'install-majority', 6:'disable-majority-preimage', 7:'disable-majority-postimage',
                 8:'remove-majority'}.get(self.majority_reads, self.stage)
        self.trace.append('majority:'+label)
        self.check_read(label)
        accounts = []
        if self.stage in ('installed','account','disabled'):
            accounts.append(dict(node=self.node, login='relay-bootstrap', ip=self.default, enabled=True, synced=True))
        if self.stage in ('account','disabled'):
            accounts.append(dict(accounts[0], login=ppp.LOGIN, ip=self.local, enabled=self.stage == 'account'))
        return dict(cards=[self.binding], grants=[] if self.stage == 'opening' else [self.binding],
                    states=[] if self.stage in ('opening','granted') else [self.state], accounts=accounts,
                    locks=0, pending=0, installPin=PIN if accounts else None, retired=self.stage == 'removed')

    def native(self, _prep, _deadline, *, installed):
        label = 'install-native' if installed else 'remove-native' if self.stage == 'removed' else 'opening'
        self.trace.append('native:'+label)
        self.check_read(label)
        return {'machine':self.binding['machineId'], 'main':R_MAIN}

    def unit_probe(self, _deadline, cap, *_ssh, env, data):
        self.test.assertEqual((cap, env, data), (22, guest.ENV, b'synthetic DIRECT bundle'))
        nonce, boot, dmi, digest, machine = shlex.split(_ssh[-1])[-5:]
        self.test.assertEqual((boot, dmi, digest, machine),
                              (self.boot, self.prep.r_dmi, sha256(data).hexdigest(), self.binding['machineId']))
        return canonical(dict(nonce=nonce, ensureUnitSha256='b'*64, pending='unobserved', ikeNative=None,
                              outcome='not-needed', units=dict.fromkeys(guest.R1_SNAPSHOT_UNITS), refusals=[],
                              seedService=None, managerJobs=dict(exit=0, stdoutBytes=0, stderrBytes=0, empty=True)))

    def target(self, _prep, _deadline, _gate, binding, kind, **options):
        self.test.assertEqual(binding, self.binding)
        old, meta = relay.FIVE_CHAP_OLD, (0o600,0,0)
        bootstrap = f'"relay-bootstrap" l2tpd "{PRIVATE}" {self.default}\n'.encode()
        user = f'"{ppp.LOGIN}" l2tpd "{PASSWORD}" {self.local}\n'.encode()
        begin, end = relay.FIVE_CHAP_MARKERS
        def block(lines):
            return old+b'\n'+begin+b'\n'+lines+end+b'\n', meta
        if kind == 'seed':
            return old, meta
        if kind == 'installed':
            self.test.assertEqual(options, {'pin':PIN})
            return block(bootstrap), old
        if kind == 'ppp-links':
            self.trace.append('native:ppp-links')
            return 9 if self.faults.get('native_count') == 'one' else 8
        if kind == 'zero':
            self.zero_reads += 1
            self.trace.append('native:zero')
            if self.zero_reads == 3:
                self.check_read('drain-native')
            bad = {'zero':2, 'drain':5}.get(self.faults.get('native_count'))
            return None if self.zero_reads == bad else (self.boot, ())
        self.test.assertEqual(kind, 'chap')
        self.chap_reads += 1
        label = ('seed', 'dial-chap', 'disable-chap-preimage', 'disable-chap-postimage', 'remove-chap')[self.chap_reads-1]
        self.trace.append('native:'+label)
        self.check_read(label)
        if self.stage == 'account':
            return block(bootstrap+user)
        if self.stage == 'disabled':
            return block(bootstrap)
        return (old+b'\n' if self.stage == 'removed' else old), meta

    def http(self, method, path, timeout, headers, body, **options):
        self.test.assertGreater(timeout, 0)
        self.test.assertEqual(options, dict(fixed=True, complete=True) |
                              ({'wizard':True} if path.endswith('session-census') or path == '/panel/nodes/'+self.node else {}))
        meta = {'content-type':'application/json','cache-control':'no-store'}
        phase = path.removeprefix(self.base+'/')
        public_binding = {k:v for k,v in self.binding.items() if k != 'machineId'}
        if phase == 'session-census':
            phase = 'one' if self.active else 'zero' if not self.censuses else 'drain'
            self.censuses += 1
            self.trace.append('census:'+phase)
            self.test.assertEqual((method, body), ('POST', b'{}'))
            count = self.faults.get('counts', {}).get(phase, int(phase == 'one'))
            if count == 'unreadable':
                raise TimeoutError(PRIVATE)
            return 200, meta, canonical(dict(nodeId=self.node, activeSessions=count))
        if path == '/api/nodes/'+self.node:  # independent read probe, even after a lost write ACK
            self.trace.append('read-after-unknown')
            self.test.assertEqual(method, 'GET')
            return 200, meta, canonical({'_id': self.node})
        if path == '/panel/nodes/'+self.node:
            self.trace.append('remove-eligibility')
            self.test.assertEqual(method, 'GET')
            form = (f'<form method="POST" action="{self.base}/remove" data-l2tp-remove data-node-id="{self.node}">'
                    f'<input type="hidden" name="ticket" value="{"f"*64}"></form>').encode()
            return 200, meta | {'content-type':'text/html'}, b'<html/>' if self.faults.get('read') == 'remove-eligibility' else form
        phase = 'account' if path == ppp.ACCOUNT else 'disable' if path == panel.FIVE_DISABLE else phase
        self.trace.append('write:'+phase)
        self.test.assertEqual(method, 'POST')
        transitions = {'admission/confirm':('opening','granted'), 'install':('granted','installed'),
                       'account':('installed','account'), 'disable':('account','disabled'), 'remove':('disabled','removed')}
        if phase in transitions:
            before, after = transitions[phase]
            self.test.assertEqual(self.stage, before)
            self.stage = after
        if phase == self.faults.get('write'):
            raise TimeoutError(PRIVATE)
        responses = {
            'admission/probe': public_binding | {'challenge':'a'*64,'sshHostKeyType':'ssh-ed25519'},
            'admission/verify': self.binding | {'challenge':'b'*64,'sshHostKeyType':'ssh-ed25519'},
            'admission/confirm':self.binding,
            'install':dict(executionMode='rebuild',status='installed',nodeId=self.node),
            'account':dict(executionMode='rebuild',status='created',login=ppp.LOGIN,relayCount=1),
            'psk/reveal':{'secret':'q'*32},
            'disable':dict(executionMode='rebuild',status='disabled',login=ppp.LOGIN,relayCount=1,
                           sessionsTerminated=self.faults.get('terminated',0)),
            'remove':dict(executionMode='rebuild',status='not_installed',nodeId=self.node),
        }
        if phase in ('disable', 'remove'):
            self.test.assertFalse(self.active, 'only the original closed LAC may precede cleanup')
        return 201 if phase == 'account' else 200, meta, canonical(responses[phase])

    @contextmanager
    def dial(self, *_args):
        self.trace.append('lac-open')
        self.active = True
        try:
            yield lambda: self.test.assertTrue(self.active)
        finally:
            self.active = False
            self.trace.append('lac-closed')

    @contextmanager
    def window(self, *_args, **kwargs):
        self.test.assertEqual(kwargs['labels'], ('census-before', 'census-after'))
        self.check_read('active-window')
        def checkpoint(label):
            self.trace.append(label)
            return {'boot':self.boot,'identity':{'ifindex':8,'l2tp':{'ids':[9,10,11,12]}}}
        yield SimpleNamespace(checkpoint=checkpoint, receipt=lambda: {'fixture':'native-window-joined'})

    def prepare(self, session, *_args, before_setup, **_kwargs):
        # We start from a modeled stock baseline ACK; tested PPP Install is not mocked.
        before_setup(self.book.plan.portal, 10)
        session._simple_fork_baseline_ack = self.book
        return self.book

    def capture(self, *_args, **_kwargs):
        self.trace.append('caller-capture-read')
        return replace(self.book, snapshot_verified=True)

    def provision(self, *_args, retain, **_kwargs):
        def flow(request, _timeout):
            lane = request.lane
            self.trace.append('flow:'+lane)
            if lane in self.faults.get('flows', ()):
                raise OSError(PRIVATE)
            host, addr = LANES[lane]
            gateway = {'default':'B', 'geo':'A'}[lane]
            tls, nonce = request.target.tls_sha256, request.nonce
            target = [addr,24000]
            row = dict(kind='subscriber', request={'phase':'baseline','lane':lane,'nonce':nonce,
                       'target':{'host':host,'tls_sha256':tls}}, origin=dict(gateway=gateway, host=host,
                       nonce=nonce, local=target, peer=[addr,40000], pid=123), tlsSha256=tls,
                       path=['P','R1',gateway], target=target, epoch={r:[role['boot'], {'epoch':[123,'1']}]
                       for r,role in self.roles.items()}, access={}, rawWindowSha256={})
            raw = canonical(row)
            pin = sha256(raw).hexdigest()
            retain(pin, raw)
            self.flows[{'default':'main','geo':'geo'}[lane]] = pin
            return scenario.Flow(nonce, host, tls, tuple(row['path']), pin)
        native = SimpleNamespace(enroll=lambda *_: self.check_read('caller-observation'), flow=flow)
        yield_value = SimpleNamespace(geo_target=self.book.plan.geo_target, default_target=self.book.plan.default_target,
                                      bind=lambda *_a, **_kw: native)
        return self.fixture(yield_value)

    @contextmanager
    def fixture(self, value):
        yield value

    def patches(self, stack):
        seams = (
            (entry.provision, 'provision_from_substrate', lambda *a, **kw: {}),
            (entry.provision, 'read_owned', lambda *a, **kw: b'synthetic-key'),
            (entry.traffic, 'load_controller', lambda *_: SimpleNamespace(FAILURES=3,PERIOD=2,API_TIMEOUT=1)),
            (entry.traffic, 'provision', self.provision), (entry, 'subscriber', lambda *a, **kw: object()),
            (baseline, 'prepare', self.prepare), (baseline, 'capture_snapshot', self.capture),
            (client, 'issue', lambda *a: object()), (client, 'native_main', lambda *a: P_MAIN),
            (panel, '_http_request', self.http),
            (ppp, 'prepare_lac', lambda *a, **kw: self.prep), (ppp.stock, 'guest_identity', lambda *a: None),
            (ppp, '_claim_identity', lambda: self.prep.claim), (ppp, '_r1_receipt', lambda *a: None),
            (ppp, '_host_pin', lambda: self.binding['sshHostKeySha256']),
            (ppp, '_direct_unit_sources', lambda: b'synthetic DIRECT bundle'), (ppp, '_native', self.unit_probe),
            (ppp.secrets, 'token_urlsafe', lambda _n: PASSWORD), (ppp, '_r1_read', self.native),
            (relay, 'r1', self.target), (ppp, '_dial', self.dial), (ppp.runner, 'window_from_substrate', self.window),
        )
        for obj, name, fn in seams:
            stack.enter_context(patch.object(obj, name, fn))


class OrdinarySerialTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, TCG_SLOWDOWN='1'))

    def replay(self, *, exercise=l.VM_FIVE_ORDINARY, injected=None, refused=False, **faults):
        roles, seeds = roles_and_seeds()
        model, fabric = OrdinaryIO(self, roles, **faults), FabricModel()
        host, peer = socket.socketpair()
        with tempfile.TemporaryDirectory() as temp, host, peer, peer.makefile('rb', buffering=0) as commands, ExitStack() as stack:
            work = Path(temp)
            stage = work/'guest-sources'
            stage.mkdir()
            files = {'lac_debs':[0, ARCHIVE], 'panel_payload':[0, PLAN['payloadSha256']]}
            required = guest.FIVE_SOURCES | {guest.SOURCE_PREFIX+name for name in
                       ('vm_fork_entry.py','r1_ppp_provision.py','r1_ppp.py')}
            for key in required:
                name = key.removeprefix(guest.SOURCE_PREFIX)
                data = (HERE/name).read_bytes()
                (stage/name).write_bytes(data)
                (stage/name).chmod(0o400)
                files[key] = [len(data),sha256(data).hexdigest()]
            # The generated traffic-controller member is not loaded by the modeled native I/O.
            controller = stage/'vm_fork_controller.py'
            raw = b'# synthetic traffic controller\n'
            controller.write_bytes(raw)
            controller.chmod(0o400)
            files[guest.SOURCE_PREFIX+controller.name] = [len(raw),sha256(raw).hexdigest()]
            manifest = {'role':'P','files':files}
            deadline = time.monotonic()+1000
            model.patches(stack)
            for obj, name, value in ((vm, 'WORK', work), (vm, 'gate', lambda: None),
                                     (guest, 'EXERCISE_ROOT', stage), (guest, 'EXERCISE_SOURCE_UID', os.getuid()),
                                     (sys, 'path', sys.path[:])):
                stack.enter_context(patch.object(obj, name, value))
            fabric_events = []
            bridge = stack.enter_context(vm.activation_fault_bridge(fabric, NONCE, deadline, exercise, record=fabric_events.append))
            pool = stack.enter_context(ThreadPoolExecutor(1))
            head = vm.ACTIVATION_PHASES.index('EXERCISE')+1

            def run_worker(data, session):
                emit = peer.sendall
                def phase(label):
                    emit(f'PANEL_PHASE {data["nonce"]} {label}\n'.encode())
                for label in vm.ACTIVATION_PHASES[:head]:
                    phase(label)
                rpc = guest.WorkerRPC(data['nonce'], emit, commands, lambda: False)
                context = guest.ActivationContext(data, manifest, session, rpc, emit)
                self.assertEqual(context.snapshot(), {'fixture':'read-only-snapshot'})
                identity = dict(nonce=data['nonce'], boot=data['roles']['P']['boot'], payloadSha256=PLAN['payloadSha256'])
                waits = dict.fromkeys(panel.PORTS,0)
                try:
                    if injected is None:
                        guest.run_activation(panel, data, manifest, session, rpc, emit)
                    else:
                        context.record(injected)
                        context.record({'kind':'sentinel-after-invalid'})
                except ppp.Hold as exc:
                    reason = str(exc)
                    if reason in ('FORK_PPP_FIVE_DISABLE_UNKNOWN','FORK_PPP_FIVE_REMOVE_UNKNOWN'):
                        self.assertTrue(session._unknown)
                        self.assertEqual(session.request('GET','/api/nodes/'+model.node,expect=200), {'_id':model.node})
                        with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_WRITE_UNKNOWN$'):
                            session.request('POST','/api/nodes',expect=201,json_body={'name':'never-dispatch'})
                    emit(guest.serial_frame('PANEL_CASE_HOLD',dict(nonce=NONCE,reason=reason)))
                    phase('CLEANUP')
                    emit(guest.serial_frame('PANEL', identity | dict(status='HOLD', waits=waits, disposed=True, reason='PANEL_EXERCISE_HOLD')))
                else:
                    for label in vm.ACTIVATION_PHASES[head:]:
                        phase(label)
                    emit(guest.serial_frame('PANEL', PLAN | identity | dict(status=panel.READY, waits=waits, disposed=True,
                         replicaSetId='f'*24, checks=panel.HTTP_CHECKS, majoritySeedVerified=True,
                         openingCensus=dict.fromkeys(panel.OPENING_COLLECTIONS,0))))

            def worker():
                try:
                    request = commands.readline(guest.SERIAL_LIMIT)
                    data = guest.activation_args(request.removesuffix(b'\n'), manifest, SSH)
                    end = time.monotonic()+data['budget']
                    session = panel.PanelSession(lambda:end-time.monotonic(), 'fixture-cookie', 'fixture-csrf')
                    session._observer = lambda _factory, _scope: model.read
                    try:
                        run_worker(data, session)
                    finally:
                        model.unknown = session._unknown
                        session._close()
                finally:
                    peer.shutdown(socket.SHUT_WR)

            host.settimeout(.1)
            peer.settimeout(3)
            future = pool.submit(worker)
            vms = [{'role':'P', 'socket':host, 'buffer':b'', 'proc':SimpleNamespace(poll=lambda: None)}]
            try:
                result = vm.qualify_panel(vms, roles, PLAN, deadline,
                                          activation=(seeds, {'challenge':SSH}, {'role':'R1','archiveSha256':ARCHIVE}, HOST),
                                          bridge=bridge)
            except l.Hold as exc:
                # Preserve the actual creator refusal rather than masking it with a worker wait error.
                host.shutdown(socket.SHUT_WR)
                future.result(timeout=4)
                if refused:
                    self.assertEqual(str(exc), 'VM_FIVE_HOLD_EVENT')
                    self.assertEqual((work/'activation-progress.jsonl').read_bytes(), b'')
                    self.assertFalse((work/'activation-receipt.json').exists())
                    return
                raise
            future.result(timeout=4)
            self.assertFalse(refused, 'creator accepted an invalid diagnostic frame')
            raw = (work/'activation-progress.jsonl').read_bytes()
            progress = [json.loads(line) for line in raw.splitlines()]
            self.assertTrue(raw.endswith(b'\n'))
            self.assertEqual([row['seq'] for row in progress], list(range(1,len(progress)+1)))
            self.assertTrue(all(row['nonce'] == NONCE and type(row['atNs']) is int and row['atNs'] > 0 for row in progress))
            for private in (PRIVATE, PASSWORD, model.node, model.boot, 'sessionsTerminated','activeSessions','batchId','flows','lane'):
                self.assertNotIn(private.encode(), raw)
            self.assertEqual((fabric.snapshots, bridge.receipt()['snapshots'], fabric_events), (1,1,[]))
            joined = json.loads((work/'activation-receipt.json').read_bytes())
            if result['status'] == panel.READY and injected is None:
                vm.check_five_case(joined['case'], bridge.receipt(), work/'native-evidence', progress, roles)
            return model, bridge, result, joined, progress

    def hold_rows(self, progress):
        return [row for row in progress if row.get('kind','').startswith('five-') and
                ('hold' in row['kind'] or row['kind'].endswith('-unknown'))]

    def assert_hold(self, row, kind, phase, fields):
        original = dict(kind=kind, phase=phase)
        self.assertEqual({k:v for k,v in row.items() if k not in ('seq','atNs')},
                         {'nonce': NONCE, **original, 'sha256':sha256(canonical(original)).hexdigest(), **fields})
        for key in ('observed', 'expected'):
            if key in fields:
                self.assertIs(type(row[key]), type(fields[key]))

    def assert_case_hold(self, replay, reason='FORK_PPP_FIVE_READ_HOLD'):
        model, _, terminal, joined, progress = replay
        self.assertEqual(terminal['status'], 'HOLD')
        self.assertEqual((joined['case'], joined['reason']), (None, reason))
        return model, progress

    def test_happy_path_joins_all_original_success_rows(self):
        model, bridge, result, joined, progress = self.replay()
        self.assertIsInstance(bridge, vm.FaultBridge)
        self.assertEqual(bridge.exercise, l.VM_FIVE_ORDINARY)
        self.assertFalse(bridge.allow_cuts)
        self.assertEqual(result['status'], panel.READY)
        self.assertIsNone(joined['reason'])
        self.assertFalse(model.unknown)
        self.assertEqual(joined['case'], dict(operationId=op(2), batchId=op(3), relayNodeId=model.node,
                         flows=model.flows, ppp=[0,1], chap='verified', l2tpRemove='verified'))
        # check_five_case already consumed the actual persisted case and evidence;
        # here also check the exact public projection (no raw node, flow or CHAP data).
        rows = [row for row in progress if row.get('kind','').startswith('five-')]
        self.assertEqual([(row['kind'], row.get('phase'), row.get('operationId')) for row in rows], [
            ('five-chap-install-preimage-joined',None,None), ('five-ppp-census','zero',None),
            ('five-ppp-census','one',None), ('five-ordinary-subscription',None,op(2)), ('five-chap-complete',None,None)])
        for row in rows:
            self.assertEqual(row.keys(), {'nonce','seq','atNs','sha256','kind'} | (row.keys() & {'phase','operationId'}))
        self.assertEqual(model.trace[-8:], ['write:disable','majority:disable-majority-postimage','native:disable-chap-postimage',
                         'remove-eligibility','write:remove','majority:remove-majority','native:remove-chap','native:remove-native'])

    def test_active_count_hold_keeps_independent_reads_without_cleanup_writes(self):
        model, progress = self.assert_case_hold(self.replay(counts={'one':0}))
        row, = self.hold_rows(progress)
        self.assert_hold(row, 'five-ppp-count-hold', 'one-count-mismatch-o0-e1',
                         dict(check='one', reason='count-mismatch', observed=0, expected=1))
        trace = model.trace
        start = trace.index('census:one')
        self.assertEqual(trace[start:], ['census:one','census-after','native:ppp-links','caller-capture-read',
                         'flow:default','flow:geo','lac-closed','native:zero','native:zero','census:drain','native:zero',
                         'majority:disable-majority-preimage','native:disable-chap-preimage'])
        self.assertNotIn('write:disable', trace)
        self.assertNotIn('write:remove', trace)

    def test_flow_holds_prove_both_closed_labels_and_continue(self):
        model, progress = self.assert_case_hold(self.replay(flows=('default','geo')))
        rows = self.hold_rows(progress)
        self.assertEqual(len(rows), 3)
        for row, phase in zip(rows[:2], ('main','geo'), strict=True):
            self.assert_hold(row, 'five-ordinary-flow-hold', phase, dict(check=phase, reason='flow-unproved'))
        lanes = [label.removeprefix('flow:') for label in model.trace if label.startswith('flow:')]
        self.assertEqual(dict(zip((row['phase'] for row in rows[:2]), lanes, strict=True)), five_flow_emitter_lanes())
        self.assert_hold(rows[2], 'five-read-hold', 'caller-observation', dict(check='caller-observation', reason='read-unproved'))
        self.assertNotIn('five-ordinary-subscription', {row.get('kind') for row in progress})
        self.assertLess(model.trace.index('flow:default'), model.trace.index('flow:geo'))
        self.assertLess(model.trace.index('flow:geo'), model.trace.index('lac-closed'))
        self.assertIn('native:remove-native', model.trace)

    def test_write_unknown_is_durable_and_latches_later_writes(self):
        seen = set()
        for phase, fault in (('disable', {'write':'disable'}), ('disable', {'terminated':2048}), ('remove', {'write':'remove'})):
            with self.subTest(phase=phase, fault=fault):
                model, progress = self.assert_case_hold(self.replay(**fault), 'FORK_PPP_FIVE_'+phase.upper()+'_UNKNOWN')
                rows = self.hold_rows(progress)
                if phase == 'disable':
                    count = fault.get('terminated')
                    why, code = ('ack-unreadable','null') if count is None else ('count-mismatch',str(count))
                    self.assert_hold(rows.pop(0), 'five-ppp-count-hold', f'disable-{why}-o{code}-e0',
                                     dict(check='disable',reason=why,observed=count,expected=0))
                    self.assertNotIn('remove-eligibility', model.trace)
                    self.assertNotIn('write:remove', model.trace)
                row, = rows
                self.assert_hold(row, 'five-write-unknown', phase, dict(check=phase, reason='write-unknown'))
                seen.add(row['phase'])
                self.assertTrue(model.unknown)
                self.assertEqual(model.trace[-2:], ['write:'+phase, 'read-after-unknown'])
                self.assertEqual(model.trace.count('write:'+phase), 1)
        self.assertEqual(source_phases(ordinary_producer(syntax(HERE/'vm_fork_ppp.py')), 'write'), seen)

    def test_closed_flow_labels_reject_missing_alias_unknown_and_foreign_exercise(self):
        for row, exercise in (({},l.VM_FIVE_ORDINARY), ({'lane':'geo'},l.VM_FIVE_ORDINARY),
                              ({'phase':'default'},l.VM_FIVE_ORDINARY), ({'phase':'misc'},l.VM_FIVE_ORDINARY),
                              ({'phase':'geo','operationId':op(2)},l.VM_FIVE_ORDINARY),
                              ({'phase':'main'},l.VM_EXERCISE)):
            with self.subTest(row=row, exercise=exercise):
                self.replay(injected=dict(kind='five-ordinary-flow-hold', **row), exercise=exercise, refused=True)

    def test_census_hold_projects_all_count_reasons_and_bounds(self):
        seen = set()
        for phase, expected in (('zero',0), ('one',1), ('drain',0)):
            for reason, count in (('count-unavailable',None), ('ack-unreadable','unreadable'),
                                  ('count-mismatch',1-expected), ('native-unproved',expected),
                                  ('ack-unreadable',2049), ('ack-unreadable',True)):
                with self.subTest(phase=phase, reason=reason, count=count):
                    fault = {'native_count': phase} if reason == 'native-unproved' else {'counts':{phase:count}}
                    model, progress = self.assert_case_hold(self.replay(**fault))
                    row, = self.hold_rows(progress)
                    observed = None if reason == 'ack-unreadable' else count
                    code = 'null' if observed is None else str(observed)
                    self.assert_hold(row, 'five-ppp-count-hold', f'{phase}-{reason}-o{code}-e{expected}',
                                     dict(check=phase,reason=reason,observed=observed,expected=expected))
                    seen.add(row['check'])
                    self.assertNotIn('write:disable', model.trace)
                    self.assertNotIn('write:remove', model.trace)

        self.assertEqual(source_phases(ordinary_producer(syntax(HERE/'vm_fork_ppp.py')), 'census'), seen)

    def test_read_hold_projection_closes_over_producer_phases(self):
        # Independently observed successors, not merely a read-failure label.
        continuation = {
            'install-majority':'native:install-native', 'install-native':None,
            'dial-chap':'census:zero', 'active-window':'native:disable-chap-preimage',
            'caller-observation':'native:remove-native', 'drain-native':'census:drain',
            'disable-majority-preimage':'native:disable-chap-preimage', 'disable-chap-preimage':None,
            'disable-majority-postimage':'native:disable-chap-postimage', 'disable-chap-postimage':None,
            'remove-eligibility':None, 'remove-majority':'native:remove-native',
            'remove-chap':'native:remove-native', 'remove-native':None,
        }
        self.assertEqual(continuation.keys(), five_read_emitter_phases())
        for phase, next_read in continuation.items():
            with self.subTest(phase=phase):
                model, progress = self.assert_case_hold(self.replay(read=phase))
                row, = self.hold_rows(progress)
                self.assert_hold(row, 'five-read-hold', phase, dict(check=phase, reason='read-unproved'))
                if next_read is not None:
                    self.assertLess(model.trace.index('failed:'+phase), model.trace.index(next_read))
                writes = [] if phase in ('install-majority','install-native','dial-chap','active-window','drain-native',
                                         'disable-majority-preimage','disable-chap-preimage') else (
                         ['write:disable'] if phase.startswith('disable-') or phase == 'remove-eligibility'
                         else ['write:disable','write:remove'])
                self.assertEqual([label for label in model.trace if label in ('write:disable','write:remove')], writes)

    def test_static_five_emitter_kinds_match_runtime_coverage(self):
        scenarios = ({}, {'counts':{'one':0}}, {'flows':('default','geo')}, {'write':'remove'})
        seen = {row['kind'] for fault in scenarios for row in self.replay(**fault)[-1]
                if row.get('kind','').startswith('five-')}
        self.assertEqual(five_emitter_kinds(), seen)

    def test_controller_routes_activation_through_production_factory(self):
        tree = syntax(HERE/'vm.py')
        # The VM lifecycle stays out of this test. The live activation call site
        # must use the same constructor exercised by the Unix-wire tests above.
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            factory_calls = set(calls(node, 'activation_fault_bridge'))
            bound = {target.id for assign in ast.walk(node) if isinstance(assign, ast.Assign) and assign.value in factory_calls
                     for target in assign.targets if isinstance(target, ast.Name)}
            passed = {k.value.id for call in calls(node, 'qualify_panel') for k in call.keywords
                      if k.arg == 'bridge' and isinstance(k.value, ast.Name)}
            if bound & passed:
                self.assertFalse(list(calls(node, 'FaultBridge')), 'panel activation bypasses the exercise-bound factory')
                return
        self.fail('qualify_panel never receives the exercise-bound production factory result')

    def test_factory_keeps_ordinary_read_only_without_changing_legacy_mode(self):
        fabric = FabricModel()
        deadline = time.monotonic()+5
        with patch.object(vm, 'gate', lambda: None):
            for mode, allow_cuts in ((l.VM_FIVE_ORDINARY,False), (l.VM_EXERCISE,True)):
                bridge = vm.activation_fault_bridge(fabric, NONCE, deadline, mode, record=self.fail)
                self.assertEqual((bridge.exercise,bridge.allow_cuts), (mode,allow_cuts))
                if not allow_cuts:
                    dialer, listener, port = vm.carrier_roster()[0]
                    carrier = dict(dialer=dialer,listener=listener,port=port,linkId='a'*24,listenerProofSha256='b'*64)
                    with self.assertRaisesRegex(l.Hold, '^VM_FAULT_COMMAND$'):
                        bridge.handle(dict(nonce=NONCE,seq=1,op='cut',carrier=carrier,seconds=1))
                    self.assertEqual(bridge.receipt()['carriers'], [])


if __name__ == '__main__':
    unittest.main()
