"""Offline seed and authenticated stock app readiness; does not boot or dispatch a VM."""
import io
import json
import os
from hashlib import sha256
from pathlib import Path
import signal
import socket
import subprocess as sp
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import time
import unittest
from unittest.mock import patch
import warnings
import zipfile

import launcher as l
import vm_panel as panel
import vm_panel_seed as seed
import vm_guest as guest
import vm_prepare as prep


class PanelTests(unittest.TestCase):
    def test_exercise_wire_is_same_origin_one_shot_and_fenced_after_lost_reply(self):
        session = panel.PanelSession(lambda: 4, 'connect.sid=fixture', 'fixture-csrf')
        path = '/api/cascade/topology/deploy'
        first = '10000000-0000-4000-8000-000000000001'
        lost = '10000000-0000-4000-8000-000000000002'
        with patch.object(panel, '_http_request', side_effect=[(200, [], b'{"allowed":true}'),
                                                               TimeoutError('private'), (200, [], b'{}')]) as wire:
            for invalid in ('http://127.0.0.1:3000'+path, '//127.0.0.1'+path, path+'?extra=1', path+'%2f'):
                with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_ROUTE$'):
                    session.request('POST', invalid, expect=200, operation_id=first)
            self.assertEqual(wire.call_count, 0)
            self.assertEqual(session.request('POST', path, expect=200, json_body={'linkId': 'a'*24},
                                             operation_id=first), {'allowed': True})
            wire.assert_called_once_with('POST', path, 4, {
                'Connection': 'close', 'Accept': 'application/json', 'Content-Type': 'application/json',
                'Cookie': 'connect.sid=fixture', 'Sec-Fetch-Site': 'same-origin', 'Origin': 'http://127.0.0.1:3000',
                'X-CSRF-Token': 'fixture-csrf', 'X-Rebuild-Operation-Id': first, 'X-Rebuild-Operation-Journal': '1',
            }, b'{"linkId":"aaaaaaaaaaaaaaaaaaaaaaaa"}')
            with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_REPLAY$'):
                session.request('POST', path, expect=200, json_body={'linkId': 'a'*24}, operation_id=lost)
            with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_REPLAY$'):
                session.request('POST', path, expect=200, json_body={'linkId': 'b'*24}, operation_id=first)
            with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_HTTP_REPLY$'):
                session.request('POST', path, expect=200, json_body={'linkId': 'b'*24}, operation_id=lost)
            with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_WRITE_UNKNOWN$'):
                session.request('POST', '/api/cascade/links', expect=200, json_body={})
            self.assertEqual(session.request('GET', f'/api/cascade/rebuild/operations/{lost}/journal', expect=200), {})
            self.assertEqual(wire.call_count, 3)

    def test_health_window_starts_after_bootstrap_and_reserves_post_health_time(self):
        # Prior TCG attempt entered HEALTH at ~202s and expired at ~230s.
        self.assertEqual(panel.health_deadline(202, 370), 292)
        self.assertEqual(panel.health_deadline(270, 370), 345)
        with self.assertRaisesRegex(RuntimeError, 'PANEL_TIMEOUT_HEALTH'):
            panel.health_deadline(346, 370)

    def test_mongo_initiate_has_its_own_budget_and_is_not_retried(self):
        # Simulate a cold guest where replica initialization exceeds the
        # ordinary read timeout. Leave the actual Mongo/HTTP path to the
        # isolated real-daemon test below.
        src = Path(__file__).with_name('vm_panel_bootstrap.cjs')
        script = '''
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { runInNewContext } = require('node:vm');
const source = readFileSync(process.argv[1], 'utf8');
const commands = [];
let error = '', closes = 0, exitCode = 0;
const input = { member: '127.0.0.1:27157', set: 'testb_fixture' };
class MongoClient {
    constructor(_url, options) { assert.equal(options.timeoutMS, 4500); }
    async connect() {}
    async close() { closes++; }
    db() { return this; }
    async command(command, options) {
        const action = Object.keys(command)[0];
        commands.push([action, options?.timeoutMS ?? null]);
        if (action === 'hello') return { isreplicaset: true };
        if (action === 'replSetInitiate') {
            const failure = new Error('never put connection or command details in the receipt');
            failure.name = 'MongoOperationTimeoutError';
            throw failure;
        }
        assert.fail(action);
    }
}
function load(key) {
    if (key === 'mongodb') return { MongoClient };
    assert.fail('loaded panel models before Mongo joined');
}
const proc = { argv: ['node', process.argv[1], 'bootstrap'], cwd: () => '/fixture',
    stderr: { write: text => { error += text; } }, stdout: { write: () => assert.fail('lost command granted readiness') },
    set exitCode(code) { exitCode = code; } };
runInNewContext(source, { process: proc, require(name) {
    if (name === 'node:fs') return { readFileSync: (fd) => { assert.equal(fd, 0); return JSON.stringify(input); } };
    if (name === 'node:module') return { createRequire: () => load };
    return require(name);
} });
setImmediate(() => {
    assert.deepEqual(commands, [['hello', null], ['replSetInitiate', 45000]]);
    assert.equal(error, 'INITIATE_TIMEOUT');
    assert.equal(exitCode, 1);
    assert.equal(closes, 1);
});
'''
        result = sp.run([seed.INPUTS['bin/node'], '-e', script, src], env=l.ENV,
                        capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(result.stdout, b'')

    def test_poweroff_interrupts_stalled_panel_worker_and_reaps_original_child(self):
        nonce = 'a'*32
        cmd = f'PANEL {nonce} 120'.encode()
        peer, serial = socket.socketpair()
        script = ('import signal,sys,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '
                  'print("PANEL_PHASE " + sys.argv[1] + " NETWORK", flush=True); time.sleep(20)')
        with peer, serial, peer.makefile('rb', buffering=0) as reader, serial.makefile('rwb', buffering=0) as wire, \
             sp.Popen([sys.executable, '-I', '-c', script, nonce], stdout=sp.PIPE, start_new_session=True) as child:
            peer.settimeout(3)
            def send(data):
                serial.sendall(data)
            manifest = {'role': 'P', 'files': {'panel_payload': [1, '3'*64]}}
            try:
                with patch.object(guest, 'start_panel', return_value=child), \
                     patch.object(guest, 'PANEL_CANCEL_SECONDS', .1), ThreadPoolExecutor(1) as pool:
                    future = pool.submit(guest.supervise_panel, wire, send, cmd, manifest)
                    try:
                        self.assertEqual(reader.readline(), f'PANEL_PHASE {nonce} ACCEPTED\n'.encode())
                        self.assertEqual(reader.readline(), f'PANEL_PHASE {nonce} NETWORK\n'.encode())
                        at = time.monotonic()
                        peer.sendall(b'POWER')
                        peer.sendall(b'OFF\n')
                        self.assertEqual(future.result(timeout=2), b'POWEROFF')
                        self.assertLess(time.monotonic()-at, 2)
                        self.assertEqual(child.returncode, -signal.SIGKILL)
                    finally:
                        peer.shutdown(socket.SHUT_RDWR)
            finally:
                if child.poll() is None:
                    child.kill()

    def test_host_does_not_receive_worker_result_until_original_wait(self):
        nonce = 'a'*32
        terminal = guest.serial_frame('PANEL', {'nonce': nonce, 'status': 'HOLD', 'reason': 'PANEL_FIXTURE'})
        manifest = {'role':'P', 'files':{'panel_payload':[1, '3'*64]}}
        peer, serial = socket.socketpair()
        with peer, serial, peer.makefile('rb', buffering=0) as reader, serial.makefile('rwb', buffering=0) as wire, \
             sp.Popen([sys.executable, '-I', '-c', 'import sys; sys.stdout.write(sys.argv[1])', terminal.decode()],
                      stdout=sp.PIPE, start_new_session=True) as child:
            peer.settimeout(3)
            def send(frame):
                if frame.startswith(b'PANEL '):
                    self.assertEqual(child.returncode, 0)
                serial.sendall(frame)
            with patch.object(guest, 'start_panel', return_value=child), ThreadPoolExecutor(1) as pool:
                future = pool.submit(guest.supervise_panel, wire, send, f'PANEL {nonce} 120'.encode(), manifest)
                try:
                    self.assertEqual(reader.readline(), f'PANEL_PHASE {nonce} ACCEPTED\n'.encode())
                    self.assertEqual(reader.readline(), terminal)
                    peer.sendall(b'POWEROFF\n')
                    self.assertEqual(future.result(timeout=2), b'POWEROFF')
                finally:
                    peer.shutdown(socket.SHUT_RDWR)

    def test_archive_traversal_duplicate_and_foreign_inputs_refused(self):
        for names in [('app/../escape',), ('app/x', 'app/x'), ('foreign',)]:
            with self.subTest(names=names), tempfile.TemporaryDirectory() as tmp:
                stream = io.BytesIO()
                with warnings.catch_warnings(action='ignore', category=UserWarning), zipfile.ZipFile(stream, 'w') as z:
                    for name in names:
                        item = zipfile.ZipInfo(name)
                        item.create_system = 3
                        item.external_attr = 0o100644 << 16
                        z.writestr(item, b'bytes')
                with self.assertRaisesRegex(RuntimeError, 'PANEL_ZIP_'):
                    panel.unpack(stream, Path(tmp)/'runtime')
                self.assertFalse((Path(tmp)/'escape').exists())

    def test_real_offline_exact_seed_and_stock_http(self):
        self._offline_exact_seed_and_stock_http()

    def test_real_offline_retained_operator_session(self):
        self._offline_exact_seed_and_stock_http(retain=True)

    def _offline_exact_seed_and_stock_http(self, *, retain=False):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            app = work/'app'
            app.mkdir()
            candidate, media = work/'candidate.tar', work/'panel.zip'
            with candidate.open('wb') as out:
                sp.run([*l.GIT, 'archive', 'HEAD'], env=l.GIT_ENV, check=True, stdout=out, timeout=20)
            h = Path(__file__).parent
            plan = seed.build(media, candidate, seed.INPUTS, h, lambda: None)
            self.assertEqual(plan['candidateSha256'], l.digest(candidate))
            self.assertEqual(plan['payloadSha256'], l.digest(media))
            # Exercise the real TAR writer and streaming guest installer, not
            # an independently written copy of the panel ZIP for the consumer.
            import tarfile
            worker = (h/'vm_guest.py').read_bytes()
            files = {**dict.fromkeys(guest.destinations('P'), b'non-panel-fixture'),
                     'panel_payload': media, 'panel_worker': (h/'vm_panel.py').read_bytes()}
            disk, guest_fs = work/'P.seed', work/'guest'
            (guest_fs/'run').mkdir(parents=True)
            prep.put_seed(disk, worker, 'P', files, {})
            with tarfile.open(disk, 'r|') as tar:
                self.assertEqual(guest.member(tar, 'worker.py', 65535).read(), worker)
                manifest = json.loads(guest.member(tar, 'manifest', 65535).read())
                guest.install(tar, manifest, worker, guest_fs)
            payload = guest_fs/str(guest.PANEL_PAYLOAD).lstrip('/')
            self.assertEqual(l.digest(payload), plan['payloadSha256'])
            self.assertEqual((guest_fs/str(guest.PANEL_WORKER).lstrip('/')).read_bytes(), files['panel_worker'])
            with self.assertRaisesRegex(RuntimeError, 'SEED_PANEL_ROLE'):
                guest.destinations('R1', panel=True)
            script = '''import hashlib,json,os,socket,subprocess,sys,time
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, '/staged/harness')
import vm, vm_panel as panel, vm_guest as guest
assert os.readlink('/proc/self/ns/net') != sys.argv[1]
vm.host_routes()
assert not Path('/home').exists() and not Path('/run').exists()
assert set(os.environ) <= {'PATH','LC_ALL','PWD'}
assert os.statvfs('/media').f_flag & os.ST_RDONLY
with open('/media', 'rb') as media:
    assert hashlib.file_digest(media, 'sha256').hexdigest() == sys.argv[2]
root = Path('/work/guest')
private = root/'run/c3-testb'
manifest = json.loads((private/'manifest.json').read_bytes())
guest.PANEL_WORKER = private/'panel.py'
guest.PANEL_PAYLOAD = root/'var/lib/c3-testb-panel.zip'
guest.PANEL_RUNTIME = runtime = Path('/work/runtime')
# Actual bwrap loopback routes, not the five-guest NIC roster in this test.
guest.net = lambda: ()
guest.network_ok = lambda *_: vm.host_routes()
phases = []
result = guest.panel_probe('f'*32, 120, manifest, lambda phase: phases.append((phase,time.monotonic_ns())),
                           lambda: False)
assert result['status'] == panel.READY, result
assert result['openingCensus'] == dict.fromkeys(panel.OPENING_COLLECTIONS, 0), result
assert tuple(p for p,t in phases) == vm.PANEL_PHASES[1:], phases
assert all(x[1] < y[1] for x,y in zip(phases,phases[1:])), phases
plan = json.loads((runtime/'plan.json').read_bytes())
assert plan['candidateSha256'] == sys.argv[3]
assert hashlib.sha256(Path('/app/index.js').read_bytes()).hexdigest() == sys.argv[4]
app = Path('/app')
with socket.socket() as foreign:
    foreign.bind(('127.0.0.1', panel.PORTS['mongo']))
    foreign.listen()
    try:
        panel.probe(runtime, plan, 'd'*32, timeout=45, app=app)
        raise AssertionError('foreign listener was accepted')
    except RuntimeError as exc:
        assert str(exc) == 'PANEL_PORT_OCCUPIED' and foreign.fileno() >= 0
        assert not (runtime/'state').exists()
assert result['disposed'] is True
try:
    panel.probe(runtime, {**plan, 'version': '0.0.0'}, 'e'*32, timeout=45, app=app)
    raise AssertionError('wrong rendered version was accepted')
except panel.Refusal as exc:
    assert str(exc) == 'PANEL_RENDERED_VERSION', (str(exc), exc.waits)
    assert exc.disposed and exc.waits == {'panel':0, 'mongo':0, 'redis':0}, exc.waits

# Only this disposable namespace / daemon sees the synthetic negative rows.
# Exercise the exact packaged CJS and Python refusal with live MongoDB.
real_opening = panel.observe_opening
def nonempty_opening(runtime, app, env, uid, *, uri, db, replica, timeout):
    fake_replica = 'f'*24 if replica != 'f'*24 else '0'*24
    opts = dict(cwd=app, env=env, capture_output=True, timeout=timeout, user=uid, group=uid,
                extra_groups=() if uid is not None else None)
    try:
        real_opening(runtime, app, env, uid, uri=uri, db=db, replica=fake_replica, timeout=timeout)
        raise AssertionError('foreign Mongo replica was accepted')
    except RuntimeError as exc:
        assert str(exc) == 'PANEL_OPENING_READ_FAILED'
    fixture = """const {MongoClient} = require('mongodb');
        const input = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
        (async () => {
          const m = new MongoClient(input.uri);
          try { await Promise.all(input.names.map(name => m.db(input.db).collection(name)
              .insertOne({_id: 'offline-opening-negative'}, {writeConcern: {w: 'majority'}}))); }
          finally { await m.close(); }
        })().catch(() => {process.exitCode = 1});"""
    seeded = subprocess.run([runtime/'bin/node', '-e', fixture],
        input=json.dumps(dict(uri=uri, db=db, names=panel.OPENING_COLLECTIONS)).encode(), **opts)
    assert seeded.returncode == 0, seeded.returncode
    observation = subprocess.run([runtime/'bin/node', runtime/'opening.cjs'],
        input=json.dumps(dict(uri=uri, dbName=db, replica=replica)).encode(), **opts)
    assert observation.returncode == 0 and not observation.stderr
    assert json.loads(observation.stdout) == dict.fromkeys(panel.OPENING_COLLECTIONS, 1)
    return real_opening(runtime, app, env, uid, uri=uri, db=db, replica=replica, timeout=timeout)

def reject_nonempty(**kwargs):
    with patch.object(panel, 'observe_opening', nonempty_opening):
        try:
            panel.probe(runtime, plan, 'c'*32, timeout=70, app=app, **kwargs)
            raise AssertionError('nonempty topology or ownership was accepted')
        except panel.Refusal as exc:
            assert str(exc) == 'PANEL_OPENING_NOT_EMPTY', (str(exc), exc.waits)
            assert exc.disposed and exc.waits == {'panel':0, 'mongo':0, 'redis':0}, exc.waits
'''
            if not retain:
                script += 'reject_nonempty()\n'
            else:
                script += '''
exercises, primary, denied = [], [], []
def capture_opening(runtime, app, env, uid, *, uri, db, replica, timeout):
    census = real_opening(runtime, app, env, uid, uri=uri, db=db, replica=replica, timeout=timeout)
    primary.append((runtime, app, env, uid, uri, db, replica))
    return census

def read_saved_link(session, link_id, source, target):
    [(runtime, app, env, uid, uri, db, replica)] = primary
    fixture = """const {MongoClient, ObjectId} = require('mongodb');
      const assert = require('node:assert/strict');
      const p = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
      const client = new MongoClient(p.uri, {retryReads:false, readPreference:'primary',
          readConcern:{level:'majority'}, serverSelectionTimeoutMS:3000});
      (async () => {
        try {
          const db = client.db(p.db);
          const hello = await db.admin().command({hello:1});
          const {config, commitmentStatus} = await db.admin().command({replSetGetConfig:1,commitmentStatus:true});
          assert(hello.isWritablePrimary && hello.me === '127.0.0.1:27157' && commitmentStatus);
          assert.equal(String(config.settings.replicaSetId), p.replica);
          const rows = await db.collection('cascadelinks').find({}, {maxTimeMS:3000, limit:2,
            projection:{portalNode:1, bridgeNode:1, status:1, tunnelPort:1, rebuildApplied:1}}).toArray();
          assert.deepEqual(rows, [{_id:new ObjectId(p.linkId), portalNode:new ObjectId(p.source),
            bridgeNode:new ObjectId(p.target), status:'pending', tunnelPort:25003, rebuildApplied:null}]);
          assert.equal(await db.collection('c3_rebuild_locks').countDocuments(), 0);
        } finally { await client.close(); }
      })().catch(() => { process.exitCode = 1; });"""
    checked = subprocess.run([runtime/'bin/node', '-e', fixture], cwd=app, env=env, user=uid, group=uid,
        extra_groups=() if uid is not None else None, capture_output=True, timeout=min(8, session.check()),
        input=json.dumps(dict(uri=uri, db=db, replica=replica, linkId=link_id, source=source, target=target)).encode())
    assert checked.returncode == 0 and not checked.stdout and not checked.stderr, 'exact majority link readback'

stock_wire = panel._http_request
def csrf_control(method, path, timeout, headers, body):
    if (method, path) == ('POST', '/api/cascade/links'):
        status, _, refusal = stock_wire(method, path, timeout,
            {k:v for k,v in headers.items() if k != 'X-CSRF-Token'}, body)
        assert status == 403 and json.loads(refusal)['code'] == 'CSRF_TOKEN_INVALID'
        denied.append(status)
    return stock_wire(method, path, timeout, headers, body)

def exercise(session):
    exercises.append(session)
    assert session.request('GET', '/api/cascade/topology', expect=200) == {'nodes': [], 'edges': []}
    assert session.request('GET', '/api/cascade/rebuild/relay-reserve/' + 'f'*24, expect=200) == {'chains': []}
    nodes = [session.request('POST', '/api/nodes', expect=201,
        json_body={'name':'offline-'+role, 'type':'xray', 'ip':ip, 'cascadeRole':role})['_id']
        for role, ip in [('portal','10.77.57.2'), ('bridge','10.77.57.5')]]
    link = session.request('POST', '/api/cascade/links', expect=200, json_body={
        'portalNodeId':nodes[0], 'bridgeNodeId':nodes[1], 'tunnelPort':25003, 'ipVersion':4,
        'mode':'reverse', 'tunnelProtocol':'vless', 'tunnelSecurity':'none', 'tunnelTransport':'tcp', 'autoDeploy':False})
    assert set(link) == {'executionMode', 'desiredSaved', 'linkId', 'status'}
    assert {k:v for k,v in link.items() if k != 'linkId'} == {
        'executionMode':'rebuild', 'desiredSaved':True, 'status':'saved'}
    topo = session.request('GET', '/api/cascade/topology', expect=200)
    [edge] = [e['data'] for e in topo['edges'] if e['data']['linkId'] == link['linkId']]
    assert (edge['source'], edge['target'], edge['tunnelPort'], edge['status']) == (*nodes, 25003, 'pending')
    read_saved_link(session, link['linkId'], *nodes)
    return {'private': 'this callback result must not be published'}

reject_nonempty(exercise=exercise)
assert not exercises
with patch.object(panel, 'observe_opening', capture_opening), patch.object(panel, '_http_request', csrf_control):
    retained = panel.probe(runtime, plan, 'b'*32, timeout=65, app=app, exercise=exercise)
assert set(retained) == set(result) - {'boot', 'payloadSha256'}
assert denied == [403] and len(exercises) == 1 and retained['disposed']
assert retained['waits'] == {'panel':0, 'mongo':0, 'redis':0}
try:
    exercises[0].request('GET', '/api/cascade/topology', expect=200)
    raise AssertionError('session used after exit')
except RuntimeError as exc:
    assert str(exc) == 'PANEL_EXERCISE_CLOSED'

before_failure = []
def fail_exercise(session):
    before_failure.append(session.request('GET', panel.MODE, expect=200))
    raise RuntimeError('PANEL_SECRET_MUST_NOT_REACH_RECEIPT')
try:
    panel.probe(runtime, plan, 'a'*32, timeout=55, app=app, exercise=fail_exercise)
    raise AssertionError('callback failure was accepted')
except panel.Refusal as exc:
    assert str(exc) == 'PANEL_EXERCISE_FAILED', str(exc)
    assert exc.disposed and exc.waits == {'panel':0, 'mongo':0, 'redis':0}
assert before_failure == [{'mode':'rebuild'}]
'''
            script += '''
assert not any(panel.listeners(panel.PORTS.values()).values())
vm.host_routes()
print(json.dumps(result))
'''
            pin = sp.check_output([*l.GIT, 'show', 'HEAD:index.js'], env=l.GIT_ENV)
            result = sp.run(['/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--disable-userns', '--clearenv',
                             '--setenv', 'LC_ALL', 'C', '--setenv', 'PATH', '/usr/bin:/usr/sbin', '--cap-drop', 'ALL',
                             '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', '/usr', '/usr',
                             '--ro-bind', '/sys/devices/system/cpu/possible', '/sys/devices/system/cpu/possible',
                             '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
                             '--ro-bind', h, '/staged/harness', '--ro-bind', payload, '/media', '--bind', work, '/work',
                             '--bind', app, '/app',
                             '--', '/usr/bin/python3', '-IB', '-c', script, os.readlink('/proc/self/ns/net'),
                             plan['payloadSha256'], plan['candidateSha256'], sha256(pin).hexdigest()],
                            capture_output=True, timeout=110, env=l.ENV)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            row = json.loads(result.stdout)
            self.assertEqual(row['status'], panel.READY)
            self.assertEqual(row['waits'], {'panel': 0, 'mongo': 0, 'redis': 0})
            self.assertEqual(row['checks'], {'health': 200, 'loginPage': 200, 'anonymousMode': 401,
                                             'badLogin': 401, 'login': 200, 'authenticatedMode': 200, 'csrf': 200})
            self.assertEqual(row['nonce'], 'f'*32)
            self.assertFalse((work/'runtime/state').exists())
            self.assertFalse(payload.exists())
            self.assertEqual(row['candidateSha256'], plan['candidateSha256'])
