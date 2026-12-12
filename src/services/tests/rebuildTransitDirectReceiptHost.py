"""Real MAIN/DIRECT file generations and writes, with modeled native observers."""
import copy
import base64
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

# The shared DIRECT fixture accepts a source override on its own CLI; don't
# pass unittest's test selector through to it. It installs a native-I/O veto.
with patch.object(sys, 'argv', sys.argv[:1]):
    import rebuildRelayDirectReattestHost as fixture
from rebuildTransitMainWindowHost import System

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rebuildTransitDirectReceipt import DirectReceipt, direct_main_wire, FINAL, LEGACY_NET, MAIN_DRIFT, UNCONFIRMED, UNPROVED, WRITERS
from rebuildTransitMainSession import HostMainFlock, HostMainSession, STOP, WindowError
import rebuildTransitMainWindow as window
from rebuildTransitMainWindow import XRAY_PROPS


class ReceiptFixture(unittest.TestCase):
    active_bridge = False
    legacy_empty_bridge = False
    reattest_before_apply = False

    def setUp(self):
        f = self.f = fixture.RuntimeReattest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.h = h = f.h
        # The modeled units use Debian account IDs. Resolve them from the
        # fixture even when the offline sandbox exposes only its own user.
        accounts = {'root': SimpleNamespace(pw_uid=0, pw_gid=0),
                    'nobody': SimpleNamespace(pw_uid=65534, pw_gid=65534)}
        groups = {'root': SimpleNamespace(gr_gid=0), 'nogroup': SimpleNamespace(gr_gid=65534)}
        h['pwd'] = SimpleNamespace(getpwnam=accounts.__getitem__)
        h['grp'] = SimpleNamespace(getgrnam=groups.__getitem__)
        f.stage_pinned_network()
        self.x, self.xl, self.ike, self.net = f.watch
        b = h['B']
        f.units[b].update(FragmentPath='', UnitFileState='', ExecStart='', ControlGroup='', InvocationID='')
        self.lock = f.physical(h['SYSTEM'])
        f.manifest['before']['installLock'] = list((self.lock.stat().st_dev, self.lock.stat().st_ino))
        self.main = f.physical(h['MAIN'])
        # Match the existing DIRECT fixture's simulated root uid/gid. MAIN
        # still uses real file modes, inodes, bytes, rename and fsync.
        owners = patch.object(window, '_file_metadata', lambda st: (stat.S_IMODE(st.st_mode), 0, 0))
        owners.start()
        self.addCleanup(owners.stop)
        f.put(h['XRAY'], b'modeled binary\n', 0o755)
        f.put(f.units[self.x]['FragmentPath'], b'modeled MAIN unit\n', 0o644)
        f.put(f.units[self.ike]['FragmentPath'], b'modeled IKE unit\n', 0o644)
        if self.legacy_empty_bridge:
            f.put(h['BRIDGE'], h['EMPTY_BRIDGE_BYTES'], 0o640)
            with f.physical(h['BRIDGE']).open('rb') as file:
                h['os'].fchown(file.fileno(), 0, h['grp'].getgrnam('nogroup').gr_gid)
            f.manifest['before']['bridge'] = h['read'](h['BRIDGE'])
            f.manifest['before']['units'][b] = h['install_unit_pins'](f.units)[b]
            f.save_manifest()
        if self.reattest_before_apply:
            # Stock Install can lack boot/PID pins. The modeled boot change
            # triggers the existing typed refusal and attestation, not a
            # hand-written runtime or a repair after the ordinary Apply.
            with patch.dict(f.request):
                del f.request['nodeId']
                self.assertEqual(f.call('check-apply-network'), (70, '', 'DIRECT_RUNTIME_REATTEST_REQUIRED\n'))
            self.call('reattest-runtime')
            runtime = self.manifest()['runtime']
            self.pre_apply_epoch = {key: runtime[key] for key in ('boot', 'invocations', 'pids')}
        params, handoff = f.apply_fixture(bridge=self.active_bridge)
        if self.legacy_empty_bridge:
            f.put(h['BRIDGE'] + '.rebuild-' + params['stageId'] + '.json', h['EMPTY_BRIDGE_BYTES'], 0o600)
            params['profiles']['bridge'] = h['digest'](h['EMPTY_BRIDGE_BYTES'])
        proof = self.call('publish-apply-profiles', **params)['proof']
        f.model_apply_main_restart(handoff)
        self.call('restart-apply-network', proof=proof)
        if self.active_bridge:
            f.units[b].update(LoadState='loaded', ActiveState='active', SubState='running', User='nobody',
                              FragmentPath=h['SYSTEM'] + '/' + b, UnitFileState='enabled', MainPID='76',
                              InvocationID='3' * 32, ModelCgroup=['76'], ControlGroup='/' + b)
            f.starts['76'] = 202
            f.rows.append(('tcp', '127.0.0.1', 9443, ['76']))
        self.call('finalize-apply-profiles', proof=proof)
        f.request['nodeId'] = f.node
        if not self.reattest_before_apply:
            self.call('reattest-runtime')
        self.original = self.main.read_bytes()
        self.loaded = self.original
        cfg = json.loads(self.original)
        cfg['inbounds'][0]['port'] = 444
        self.candidate = h['encode'](cfg)
        self.cg = f.root / 'system.slice'
        self.cg.mkdir()
        self.manager = System(self.cg)
        self.proofs = []
        self.permit_writers = True
        self.permit_final = True
        self.at_start = lambda: None
        self.write_calls = 0
        self.direct_write = h['write']
        h['write'] = self.count_write
        # Attribute process-cgroup witnesses to the modeled current PID.
        h['in_cgroup'] = lambda pid, row: pid == row['MainPID'] if row['ControlGroup'] == '/xray' else pid in row['ModelCgroup']

    def count_write(self, *args, **kwargs):
        self.write_calls += 1
        return self.direct_write(*args, **kwargs)

    def call(self, action, **kwargs):
        rc, out, err = self.f.call(action, **kwargs)
        self.assertEqual((rc, err), (0, ''))
        return json.loads(out)

    def run_model(self, argv, timeout):
        cmd = argv[1]
        if argv[-1] == self.x:
            row = self.f.units[self.x]
            if cmd == 'show':
                row = {**row, 'Id': self.x, 'Job': '', 'ExecStart': '{ path=/usr/local/bin/xray ; argv[]='
                       '/usr/local/bin/xray run -config /usr/local/etc/xray/config.json ; ignore_errors=no ; }'}
                return ''.join(f'{k}={row[k]}\n' for k in XRAY_PROPS)
            self.assertEqual(cmd, 'restart')
            self.manager.trace.append(tuple(argv))
            old = row['MainPID']
            pid = str(int(old) + 1)
            row.update(MainPID=pid, InvocationID=f'{int(pid) + 300:032x}')
            self.f.starts[pid] = int(pid) + 200
            self.loaded = self.main.read_bytes()
            port = json.loads(self.loaded)['inbounds'][0]['port']
            self.f.rows = [(p, a, port if n in (443, 444) else n, [pid] if owners == [old] else owners)
                           for p, a, n, owners in self.f.rows]
            return ''
        result = self.manager(argv, timeout)
        if cmd == 'start':
            self.manager.inv = f'{self.manager.generation:032x}'
        return result

    def runtime(self, phase, snapshot):
        self.proofs.append(phase)
        return phase == 'capture' or snapshot.main.data == self.loaded

    def final_proof(self, final):
        self.proofs.append('independent')
        return self.permit_final and final.main.data == self.loaded

    def session(self, flock=None, *, rollback=False, scoped=False):
        def run(argv, timeout):
            if scoped and tuple(argv) == STOP:
                session._guard_stop_handoff(session._window._old, session._window._xray, None)
            return self.run_model(argv, timeout)
        session = HostMainSession(run, lambda: True, self.runtime, frozenset({'client'}),
                                  main=self.main, cgroup_root=self.cg, lock_dir=self.lock,
                                  clock=lambda: self.manager.now, sleep=self.manager.sleep, flock=flock,
                                  verify_rollback_scope=(lambda: True) if rollback else None,
                                  bridge=self.f.physical(self.h['BRIDGE']) if scoped else None,
                                  bridge_invocation=(lambda: None) if scoped else None)
        return session

    def capture(self, session, **overrides):
        rollback = overrides.get('rollback')
        baseline = session.read() if rollback is None else session.read_rollback(rollback['currentSha256'])
        kwargs = dict(direct=SimpleNamespace(**self.h), machine_id=self.f.machine, backup_id=self.f.token,
                      node_id=self.f.node, network=self.f.network, verify_writers=lambda: self.permit_writers)
        return baseline, DirectReceipt.capture(session, baseline, **(kwargs | overrides))

    def cutover(self, session, baseline, receipt, target=None):
        session.stop()
        pending = session.capture(baseline, target or self.candidate)
        receipt.check_drained(pending)
        session.publish(*pending)
        session.restart()
        session.start()
        self.at_start()
        return session.reconcile()

    def manifest(self):
        return self.h['read_manifest'](self.f.token)[2]

    def effects(self):
        return [argv[1] for argv in self.manager.trace if argv[1] in ('start', 'stop', 'restart')]

    def rewrite_same(self, path):
        stage = path.with_name('independent-rewrite')
        stage.write_bytes(path.read_bytes())
        stage.chmod(path.stat().st_mode & 0o777)
        stage.replace(path)


class RecoveryReceiptHost(ReceiptFixture):
    def pending_publication(self):
        # Execute through restart then lose the channel before agent start and
        # receipt settlement. Keep the actual capture image as sealed evidence.
        with self.session() as session:
            baseline, receipt = self.capture(session)
            session.stop()
            publication = session.capture(baseline, self.candidate)
            receipt.check_drained(publication)
            session.publish(*publication)
            session.restart()
        # Model the stock check for escaped BRIDGE listeners when the
        # observed combined TCP roster differs from the manifest's pin.
        h = self.h
        executables = {f'/proc/{pid}/exe': executable for name, executable in (
            (self.xl, '/usr/sbin/xl2tpd'), (self.ike, '/usr/lib/ipsec/charon'))
            for pid in self.f.units[name]['ModelCgroup']}
        readlink = h['os'].readlink
        h['os'].readlink = lambda path, **kwargs: executables[path] if path in executables else readlink(path, **kwargs)
        return dict(stepId='step-1', currentSha256=self.h['digest'](publication.desired),
                    targetSha256=self.h['digest'](publication.before.data),
                    preimageGeneration=list(map(str, publication.before.generation)))

    def test_pending_inverse_restores_raw_preimage_with_stock_receipt_cas(self):
        self.pending_inverse(scoped=False)

    def test_scoped_pending_inverse_with_ready_agent_and_historical_direct_receipt(self):
        self.pending_inverse(scoped=True)

    def pending_inverse(self, *, scoped):
        prior = self.manifest()
        old_pin = prior['currentApply']['files']['main']
        proof = self.pending_publication()
        self.assertEqual(old_pin[1], list(map(int, proof['preimageGeneration'])))
        self.assertNotEqual(old_pin, self.h['file_pin'](*self.h['apply_profile_read'](self.h['MAIN'])))
        x, b = self.f.units[self.x], self.f.units[self.h['B']]
        self.assertNotEqual(prior['currentApply']['tcp'], self.h['apply_tcp_pin'](self.f.rows, x, b))
        with self.session() as session, self.assertRaises(WindowError):
            self.capture(session)  # The ordinary path still refuses this exact mixed state.
        if scoped:
            self.manager.active = True
            self.manager.events.write_text('populated 1\nfrozen 0\n')
            self.manager.inv = '1' * 32
            pin = dict(sha256=proof['targetSha256'], generation=':'.join(proof['preimageGeneration']))
            self.assertEqual(self.call(self.h['SCOPED_AUTHORITY_READ'], preimage=pin),
                             {**pin, 'metadata': [old_pin[0]['mode'], old_pin[0].get('uid', 0), old_pin[0]['gid']]})
            for wrong in (dict(pin, sha256=proof['currentSha256']), dict(pin, generation='1:2:3')):
                self.assertEqual(self.f.call(self.h['SCOPED_AUTHORITY_READ'], preimage=wrong)[0], 70)
        deadline = time.monotonic() + 10
        scope = str(uuid4())
        binding = dict(scope=scope, operationId=scope, fenceId=str(uuid4()),
                       planDigest='c' * 64, nodeId=self.f.node) if scoped else None
        wire = direct_main_wire(lambda _, flock: self.session(flock, rollback=not scoped, scoped=scoped),
                                direct=SimpleNamespace(**(self.h | {'DEADLINE': deadline})),
                                machine_id=self.f.machine, backup_id=self.f.token, node_id=self.f.node,
                                network=self.f.network, verify_writers=lambda: True,
                                prove_final=lambda final, _: self.final_proof(final), rollback_steps=[proof], scoped_stop=binding)
        query, tx = os.pipe()
        rx, reply = os.pipe()
        result = []

        def server():
            try:
                result.append(wire.serve_held(query, reply, deadline=deadline,
                                              lock_factory=lambda: HostMainFlock(self.lock), verify_hold=lambda _: True))
            finally:
                os.close(query)
                os.close(reply)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        try:
            with os.fdopen(tx, 'wb', buffering=0) as send, os.fdopen(rx, 'rb') as recv:
                def request(action, **fields):
                    send.write(json.dumps(dict(action=action, **fields)).encode('ascii') + b'\n')
                    response = json.loads(recv.readline())
                    self.assertIs(response['ok'], True, response.get('reason'))
                    return response['value']

                request('hold')
                opening = request('read', stepId=proof['stepId'], direction='rollback')
                stop = {}
                if scoped:
                    def parts(fields, item):
                        return [item[key] for key in fields]
                    frame = ['rebuild-main-stop-before-v1',
                             [proof['currentSha256'], *parts(('metadata', 'generation', 'xray'), opening)],
                             parts(('sha256', 'metadata', 'generation', 'invocationId'), opening['bridge']), opening['agent']]
                    stop['beforeSha256'] = hashlib.sha256(json.dumps(frame, separators=(',', ':')).encode('ascii')).hexdigest()
                request('stop', **stop)
                target = base64.b64encode(self.original).decode('ascii')
                pair = request('capture', target=target)
                self.assertEqual(pair['desired'], target)
                self.assertEqual(pair['before'], {k: opening[k] for k in ('data', 'metadata', 'generation')})
                compact = json.dumps(pair['before'], separators=(',', ':')).encode('ascii')
                request('publish', beforeSha256=hashlib.sha256(compact).hexdigest(),
                        desiredSha256=proof['targetSha256'])
                request('restart')
                request('start')
                final = request('reconcile')
                self.assertEqual(self.manifest(), prior)
                self.assertEqual(request('verify'), final)
                request('release')
                send.close()
                self.assertEqual(recv.read(), b'')
        finally:
            thread.join(timeout=11)
        self.assertEqual(result, [0])
        self.assertEqual(self.write_calls, 1)
        self.assertEqual(self.effects(), ['stop', 'restart', *(['stop'] if scoped else []), 'restart', 'start'])
        self.assertEqual(self.main.read_bytes(), self.original)
        final_generation = list(map(int, final['generation']))
        self.assertNotEqual(final_generation, old_pin[1])
        prior['currentApply']['files']['main'][1] = final_generation
        prior['runtime']['pids'][0] = str(final['xray'][0])
        prior['runtime']['invocations'][0] = final['xray'][1]
        self.assertEqual(self.manifest(), prior)
        self.call('reattest-runtime')
        self.assertEqual(self.manifest(), prior)

    def test_pending_read_rejects_wrong_receipt_pins_and_other_live_drift(self):
        proof = self.pending_publication()
        prior = self.manifest()
        path = self.f.manifest_path
        for field in ('data', 'mode', 'generation', 'phase', 'bridge'):
            with self.subTest(field=field):
                modified = copy.deepcopy(prior)
                pin = modified['currentApply']['files']['main']
                if field == 'generation':
                    pin[1][2] += 1
                elif field == 'phase':
                    modified['phase'] = self.h['APPLY_PROFILES_PHASE']
                elif field == 'bridge':
                    modified['currentApply']['files']['bridge'][1][2] += 1
                else:
                    pin[0][field] = 'a' * 64 if field == 'data' else 0o644
                self.f.put(path, self.h['encode'](modified), 0o600)
                with self.session(rollback=True) as session, self.assertRaises(WindowError):
                    self.capture(session, rollback=proof)
        self.f.put(path, self.h['encode'](prior), 0o600)
        for field in ('currentSha256', 'targetSha256', 'preimageGeneration'):
            with self.subTest(authority=field):
                wrong = dict(proof)
                wrong[field] = ['1', '2', '3'] if field == 'preimageGeneration' else 'b' * 64
                with self.session(rollback=True) as session, self.assertRaises(WindowError):
                    self.capture(session, rollback=wrong)
        self.assertEqual(self.effects(), ['stop', 'restart'])
        self.assertEqual(self.write_calls, 0)

    def test_mixed_inverse_cannot_stamp_an_unproved_historical_tcp_pin(self):
        proof = self.pending_publication()
        prior = self.manifest()
        prior['currentApply']['tcp'] = 'f' * 64
        self.f.put(self.f.manifest_path, self.h['encode'](prior), 0o600)
        with self.session(rollback=True) as session:
            baseline, receipt = self.capture(session, rollback=proof)
            final = self.cutover(session, baseline, receipt, self.original)
            with self.assertRaisesRegex(WindowError, MAIN_DRIFT):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.main.read_bytes(), self.original)
        self.assertEqual(self.manifest(), prior)
        self.assertEqual(self.write_calls, 0)

    def test_settled_inverse_uses_stock_receipt_writer(self):
        with self.session() as session:
            baseline, receipt = self.capture(session)
            receipt.advance(self.cutover(session, baseline, receipt), prove_final=self.final_proof)
        proof = dict(stepId='step-1', currentSha256=self.h['digest'](self.candidate),
                     targetSha256=self.h['digest'](self.original))
        with self.session(rollback=True) as session:
            baseline, receipt = self.capture(session, rollback=proof)
            final = self.cutover(session, baseline, receipt, self.original)
            receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.write_calls, 2)
        self.assertEqual(self.main.read_bytes(), self.original)
        self.call('reattest-runtime')

    def test_start_only_checks_exact_main_and_manifest_after_agent_start(self):
        with self.session() as session:
            self.capture(session)
            session.stop()
        digest = self.h['digest'](self.original)
        manifest = self.h['apply_profile_read'](self.f.manifest_path)
        with self.session(rollback=True) as session:
            baseline, receipt = self.capture(session, rollback=dict(
                stepId='step-1', currentSha256=digest, targetSha256=digest, startOnly=True))
            # Model the start-only session seam here. START and reconcile are
            # the real stock session methods and preserve the opening image.
            with session._action(('ready',), 'restarted'):
                session._window.join_stopped(session._rollback_agent, session._rollback_xray)
                session._written = baseline.main
            session.start()
            receipt.verify_unchanged(session.reconcile(), prove_final=self.final_proof)
        self.assertEqual(self.effects(), ['stop', 'start'])
        self.assertEqual(self.h['apply_profile_read'](self.f.manifest_path), manifest)
        self.assertEqual(self.h['remove_generation'](self.h['MAIN']), list(baseline.main.generation))
        self.assertEqual(self.write_calls, 0)

    def test_start_only_refuses_matching_bytes_with_unsettled_file_generation(self):
        digest = self.h['digest'](self.original)
        self.rewrite_same(self.main)
        with self.session(rollback=True) as session, self.assertRaisesRegex(WindowError, MAIN_DRIFT):
            self.capture(session, rollback=dict(stepId='step-1', currentSha256=digest, targetSha256=digest, startOnly=True))
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.write_calls, 0)


class ReceiptHost(ReceiptFixture):
    def test_scoped_preview_discards_direct_capture_without_advancing_the_manifest(self):
        deadline = time.monotonic() + 10
        scope = str(uuid4())
        binding = dict(scope=scope, operationId=scope, fenceId=str(uuid4()), planDigest='c' * 64, nodeId=self.f.node)
        namespace = SimpleNamespace(**(self.h | {'DEADLINE': deadline}))
        path = namespace.manifest_path(self.f.token)
        before = self.manifest(), namespace.remove_generation(path)
        wire = direct_main_wire(lambda _, flock: self.session(flock, scoped=True), direct=namespace,
                                machine_id=self.f.machine, backup_id=self.f.token, node_id=self.f.node,
                                network=self.f.network, verify_writers=lambda: True, prove_final=lambda *_: False,
                                scoped_stop=binding, preview_only=True)
        query, tx = os.pipe()
        rx, reply = os.pipe()
        result = []

        def server():
            try:
                result.append(wire.serve_held(query, reply, deadline=deadline,
                                              lock_factory=lambda: HostMainFlock(self.lock), verify_hold=lambda _: True))
            finally:
                os.close(query)
                os.close(reply)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        try:
            with os.fdopen(tx, 'wb', buffering=0) as send, os.fdopen(rx, 'rb') as recv:
                for action in ('hold', 'release'):
                    send.write(json.dumps(dict(action=action)).encode('ascii') + b'\n')
                    self.assertEqual(json.loads(recv.readline()), {'ok': True, 'value': None})
                    with open_lock(self.lock) as contender, self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            thread.join(timeout=12)
        self.assertEqual(result, [0])
        self.assertEqual(self.proofs, ['baseline'])
        self.assertEqual((self.manifest(), namespace.remove_generation(path)), before)
        self.assertEqual(self.write_calls, 0)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.main.read_bytes(), self.original)

    def test_one_wire_discards_read_then_advances_forward_and_inverse_under_original_flock(self):
        deadline = time.monotonic() + 10
        namespace = SimpleNamespace(**(self.h | {'DEADLINE': deadline}))
        wire = direct_main_wire(lambda _, flock: self.session(flock), direct=namespace, machine_id=self.f.machine,
                                backup_id=self.f.token, node_id=self.f.node, network=self.f.network,
                                verify_writers=lambda: True, prove_final=lambda final, _: self.final_proof(final))
        query, tx = os.pipe()
        rx, reply = os.pipe()
        result = []

        def server():
            try:
                result.append(wire.serve_held(query, reply, deadline=deadline,
                                              lock_factory=lambda: HostMainFlock(self.lock), verify_hold=lambda _: True))
            finally:
                os.close(query)
                os.close(reply)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        try:
            with os.fdopen(tx, 'wb', buffering=0) as send, os.fdopen(rx, 'rb') as recv:
                def request(action, **fields):
                    send.write(json.dumps(dict(action=action, **fields)).encode('ascii') + b'\n')
                    response = json.loads(recv.readline())
                    self.assertIs(response['ok'], True, response.get('reason'))
                    return response['value']

                def still_held():
                    request('check')
                    with open_lock(self.lock) as contender, self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)

                request('hold')
                before = self.manifest()
                request('read')
                request('discard-read')
                still_held()
                self.assertEqual(self.manifest(), before)
                self.assertEqual(self.effects(), [])
                for step, target in enumerate((self.candidate, self.original), start=1):
                    request('read')
                    request('stop')
                    pair = request('capture', target=base64.b64encode(target).decode('ascii'))
                    compact = json.dumps(pair['before'], separators=(',', ':')).encode('ascii')
                    request('publish', beforeSha256=hashlib.sha256(compact).hexdigest(),
                            desiredSha256=hashlib.sha256(base64.b64decode(pair['desired'])).hexdigest())
                    request('restart')
                    request('start')
                    final = request('reconcile')
                    self.assertEqual(self.manifest(), before)
                    self.assertEqual(request('verify'), final)
                    before = self.manifest()
                    self.assertEqual(before['currentApply']['files']['main'],
                                     self.h['file_pin'](*self.h['apply_profile_read'](self.h['MAIN'])))
                    self.assertEqual(self.write_calls, step)
                    still_held()
                request('release')
                send.close()
                self.assertEqual(recv.read(), b'')
        finally:
            thread.join(timeout=11)
        self.assertEqual(result, [0])
        with open_lock(self.lock) as contender:
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(self.effects(), ['stop', 'restart', 'start'] * 2)
        self.assertEqual(self.main.read_bytes(), self.original)
        self.call('reattest-runtime')

    def drive_wire(self, final_ok):
        deadline = time.monotonic() + 5
        namespace = SimpleNamespace(**(self.h | {'DEADLINE': deadline}))
        def prove(snapshot, end):
            self.assertEqual(end, deadline)
            return final_ok and self.final_proof(snapshot)

        wire = direct_main_wire(lambda _: self.session(), direct=namespace, machine_id=self.f.machine,
                                backup_id=self.f.token, node_id=self.f.node, network=self.f.network,
                                verify_writers=lambda: self.permit_writers, prove_final=prove)
        query, tx = os.pipe()
        rx, reply = os.pipe()
        result = []

        def server():
            try:
                result.append(wire.serve(query, reply, deadline=deadline))
            finally:
                os.close(query)
                os.close(reply)

        thread = threading.Thread(target=server, daemon=True)
        before = self.manifest()
        thread.start()
        try:
            with os.fdopen(tx, 'wb', buffering=0) as send, os.fdopen(rx, 'rb') as recv:
                def frame(action, **fields):
                    send.write(json.dumps(dict(action=action, **fields)).encode('ascii') + b'\n')
                    return json.loads(recv.readline())

                def request(action, **fields):
                    response = frame(action, **fields)
                    self.assertIs(response['ok'], True, response.get('reason'))
                    return response['value']

                request('read')
                request('stop')
                pair = request('capture', target=base64.b64encode(self.candidate).decode('ascii'))
                compact = json.dumps(pair['before'], separators=(',', ':')).encode('ascii')
                request('publish', beforeSha256=hashlib.sha256(compact).hexdigest(),
                        desiredSha256=hashlib.sha256(base64.b64decode(pair['desired'])).hexdigest())
                request('restart')
                request('start')
                final = request('reconcile')
                self.assertEqual(self.manifest(), before)
                with open_lock(self.lock) as contender, self.assertRaises(BlockingIOError):
                    fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if final_ok:
                    self.assertEqual(request('verify'), final)
                    self.assertEqual(self.manifest()['currentApply']['files']['main'],
                                     self.h['file_pin'](*self.h['apply_profile_read'](self.h['MAIN'])))
                    self.assertEqual(self.write_calls, 1)
                else:
                    self.assertEqual(frame('verify'), {'ok': False, 'reason': FINAL})
                    self.assertEqual(self.manifest(), before)
                    self.assertEqual(self.write_calls, 0)
        finally:
            thread.join(timeout=6)
        self.assertEqual(result, [0 if final_ok else 1])
        self.assertEqual(self.effects(), ['stop', 'restart', 'start'])

    def test_wire_advances_receipt_before_verify_ack_on_original_lock(self):
        self.drive_wire(True)
        self.call('reattest-runtime')

    def test_wire_failed_final_proof_cannot_advance_receipt(self):
        self.drive_wire(False)

    def test_real_producer_then_forward_inverse_consumer(self):
        h, f = self.h, self.f
        before = f.image()
        prior = self.manifest()
        for target in (self.candidate, self.original):
            with self.session() as session:
                with open_lock(self.lock) as contender:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
                frozen = f.image()
                baseline, receipt = self.capture(session)
                self.assertEqual(f.image(), frozen)
                final = self.cutover(session, baseline, receipt, target)
                self.assertEqual(self.manifest(), prior)
                receipt.advance(final, prove_final=self.final_proof)
                expected = copy.deepcopy(prior)
                expected['currentApply']['files']['main'] = h['file_pin'](*h['apply_profile_read'](h['MAIN']))
                expected['currentApply']['tcp'] = h['apply_tcp_pin'](f.rows, f.units[self.x], f.units[h['B']])
                expected['runtime']['pids'][0] = str(final.xray.pid)
                expected['runtime']['invocations'][0] = final.xray.invocation_id
                self.assertEqual(self.manifest(), expected)
                prior = expected
            self.assertEqual(self.proofs[-2:], ['reconcile', 'independent'])
            self.call('reattest-runtime')  # Actual reader, must be an exact no-op.
        self.assertEqual(self.main.read_bytes(), self.original)
        after = f.image()
        keys = {name for name in before if before[name] != after[name]}
        self.assertEqual(keys, {f.manifest_path[1:], h['MAIN'][1:], str(self.manager.events.relative_to(f.root))})
        self.assertEqual(self.write_calls, 2)

    def test_same_byte_predecessor_replacement_after_final_proof_is_not_adopted(self):
        p = self.f.physical(self.f.manifest_path)
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            def proof(snapshot):
                self.rewrite_same(p)
                return self.final_proof(snapshot)
            with self.assertRaises(WindowError):
                receipt.advance(final, prove_final=proof)
            with self.assertRaises(WindowError):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.write_calls, 0)

    def test_same_byte_drain_rewrite_refuses_before_publish(self):
        with self.session() as session:
            baseline, receipt = self.capture(session)
            session.stop()
            self.rewrite_same(self.main)
            pending = session.capture(baseline, self.candidate)
            with self.assertRaises(WindowError):
                receipt.check_drained(pending)
        self.assertEqual(self.effects(), ['stop'])
        self.assertEqual(self.write_calls, 0)

    def test_same_byte_agent_startup_rewrite_never_stamps(self):
        self.at_start = lambda: self.rewrite_same(self.main)
        with self.session() as session:
            baseline, receipt = self.capture(session)
            with self.assertRaises(WindowError):
                self.cutover(session, baseline, receipt)
        self.assertEqual(self.write_calls, 0)

    def test_independent_final_proof_is_not_optional(self):
        self.permit_final = False
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            with self.assertRaisesRegex(WindowError, FINAL):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.write_calls, 0)

    def test_missing_writer_exclusion_refuses_even_before_stop(self):
        self.permit_writers = False
        before = self.f.image()
        with self.session() as session, self.assertRaisesRegex(WindowError, WRITERS):
            self.capture(session)
        self.assertEqual(self.f.image(), before)
        self.assertEqual(self.effects(), [])

    def test_requires_network_is_not_upgraded(self):
        h, f = self.h, self.f
        manifest = self.manifest()
        net = h['network_unit'](f.network, False, legacy=True)
        f.put(h['NET'], net, 0o644)
        manifest['after']['net'], manifest['runtime']['files']['net'] = h['file_pin'](*h['apply_profile_read'](h['NET']))
        f.put(f.manifest_path, h['encode'](manifest), 0o600)
        before = f.image()
        with self.session() as session, self.assertRaisesRegex(WindowError, LEGACY_NET):
            self.capture(session)
        self.assertEqual(f.image(), before)
        self.assertEqual(self.effects(), [])

    def test_exact_non_requires_network_layout_is_not_upgraded(self):
        h, f = self.h, self.f
        manifest = self.manifest()
        net = h['network_unit'](f.network, False)
        f.put(h['NET'], net, 0o644)
        f.units[self.net]['ExecStart'] = fixture.NETWORK_FIXTURE['systemctl_start'](net)
        manifest['after']['net'], manifest['runtime']['files']['net'] = h['file_pin'](*h['apply_profile_read'](h['NET']))
        manifest['runtime']['nft'] = h['network_projection'](f.network, f.token)['nft']
        f.put(f.manifest_path, h['encode'](manifest), 0o600)
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            receipt.advance(final, prove_final=self.final_proof)
        after = self.manifest()
        self.assertEqual(after['after'], manifest['after'])
        self.assertEqual(after['runtime']['files'], manifest['runtime']['files'])
        self.call('reattest-runtime')
        self.assertEqual(self.write_calls, 1)

    def test_install_only_and_stale_or_unknown_receipts_never_stop(self):
        h, f = self.h, self.f
        original = self.manifest()

        def stale_vpn(receipt):
            receipt['runtime']['invocations'][1] = '9' * 32

        for edit in (lambda m: m.pop('currentApply'), lambda m: m['runtime'].pop('pids'), stale_vpn,
                     lambda m: m.update(phase='apply-profiles-pending'), lambda m: m.update(unknown=True)):
            with self.subTest(edit=edit):
                changed = copy.deepcopy(original)
                edit(changed)
                f.put(f.manifest_path, h['encode'](changed), 0o600)
                before = f.image()
                with self.session() as session, self.assertRaises(WindowError):
                    self.capture(session)
                self.assertEqual(f.image(), before)
        self.assertEqual(self.effects(), [])

    def test_orphaned_stage_is_evidence_not_cleanup_permission(self):
        f = self.f
        scratch = str(Path(f.manifest_path).with_name('.direct-' + 'a' * 32))
        f.put(scratch, b'orphaned staging evidence', 0o600)
        before = f.image()
        with self.session() as session, self.assertRaises(WindowError):
            self.capture(session)
        self.assertEqual(f.image(), before)
        self.assertEqual(self.effects(), [])

    def test_profile_guard_drift_refuses_before_publication(self):
        h = self.h
        cfg = json.loads(self.candidate)
        for row in cfg['routing']['rules'][:2]:
            row['ip'] = ['geoip:loopback']
        with self.session() as session:
            baseline, receipt = self.capture(session)
            session.stop()
            pending = session.capture(baseline, h['encode'](cfg))
            with self.assertRaises(WindowError):
                receipt.check_drained(pending)
        self.assertEqual(self.main.read_bytes(), self.original)
        self.assertEqual(self.effects(), ['stop'])

    def test_manifest_cas_rechecks_exclusion_after_staging(self):
        h = self.h
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            prior = self.manifest()
            def write(*args, **kw):
                reader = kw['reader']
                def veto_at_staged_read(path):
                    if any(self.f.physical(path).parent.glob('.direct-*')):
                        self.permit_writers = False
                    return reader(path)
                return self.count_write(*args, **(kw | dict(reader=veto_at_staged_read)))
            receipt._direct.write = write
            with self.assertRaisesRegex(WindowError, UNCONFIRMED):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.manifest(), prior)
        self.assertEqual(self.write_calls, 1)
        self.assertEqual(list(self.f.physical(h['VAULT']).rglob('.direct-*')), [])

    def test_lost_ack_after_real_write_stays_unknown_and_never_replays(self):
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            def write(*args, **kwargs):
                self.count_write(*args, **kwargs)
                raise OSError('modeled lost acknowledgement')
            receipt._direct.write = write
            with self.assertRaisesRegex(WindowError, UNCONFIRMED):
                receipt.advance(final, prove_final=self.final_proof)
            with self.assertRaises(WindowError):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.manifest()['runtime']['pids'][0], str(final.xray.pid))
        self.assertEqual(self.write_calls, 1)


    def test_same_byte_manifest_replacement_at_staged_cas_is_preserved(self):
        p = self.f.physical(self.f.manifest_path)
        changed = []
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            prior = p.read_bytes()
            def write(*args, **kw):
                reader = kw['reader']
                def replace_at_staged_read(path):
                    if list(p.parent.glob('.direct-*')):
                        self.rewrite_same(p)
                        changed.append(p.stat().st_ino)
                    return reader(path)
                return self.count_write(*args, **(kw | dict(reader=replace_at_staged_read)))
            receipt._direct.write = write
            with self.assertRaisesRegex(WindowError, UNCONFIRMED):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(changed, [p.stat().st_ino])
        self.assertEqual(p.read_bytes(), prior)
        self.assertEqual(self.write_calls, 1)


class ActiveBridgeReceiptHost(ReceiptFixture):
    active_bridge = True

    def test_replaced_active_bridge_invocation_refuses(self):
        frozen = self.f.image()
        with patch.dict(self.f.units[self.h['B']], InvocationID='f' * 32), self.session() as session:
            with self.assertRaises(WindowError) as exc:
                self.capture(session)
            self.assertEqual((exc.exception.code, exc.exception.check_id), (UNPROVED, 'runtime-epoch'))
        self.assertEqual(self.f.image(), frozen)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.write_calls, 0)

    def test_active_bridge_epoch_preserved_in_fenced_chap_phase(self):
        h, f = self.h, self.f
        users = [dict(login='synthetic', password='fixture-only', ipAddress='10.60.0.4', enabled=True)]
        self.call('sync-chap', currentUsers=[], desiredUsers=users)
        self.call('fence-chap', currentUsers=users, desiredUsers=users, generation=None)
        self.write_calls = 0
        before = self.manifest()
        self.assertIsNotNone(h['chap_generation'](before['phase']))
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            receipt.advance(final, prove_final=self.final_proof)
        after = self.manifest()
        self.assertEqual(after['currentApply']['bridgeUnit'], before['currentApply']['bridgeUnit'])
        self.assertEqual(after['currentApply']['files']['bridge'], before['currentApply']['files']['bridge'])
        self.assertEqual(after['runtime']['pids'][1:], before['runtime']['pids'][1:])
        self.assertEqual(after['phase'], before['phase'])
        self.assertEqual(after['currentChap'], before['currentChap'])
        self.call('reattest-runtime')
        self.assertEqual(self.call('check-chap', currentUsers=users, desiredUsers=users)['generation'],
                         h['chap_generation'](before['phase']))
        self.assertEqual(self.write_calls, 1)

    def test_foreign_remaining_bridge_listener_cannot_be_rebased(self):
        with self.session() as session:
            baseline, receipt = self.capture(session)
            final = self.cutover(session, baseline, receipt)
            self.f.rows.append(('tcp', '127.0.0.1', 9444, ['76']))
            with self.assertRaises(WindowError):
                receipt.advance(final, prove_final=self.final_proof)
        self.assertEqual(self.write_calls, 0)


class StockAbsentBridgeReceiptHost(ReceiptFixture):
    legacy_empty_bridge = True
    reattest_before_apply = True

    def setUp(self):
        super().setUp()
        f, h = self.f, self.h
        b = h['B']
        self.call('sync-chap', currentUsers=[], desiredUsers=[dict(login='synthetic', password='fixture-only',
                                                                  ipAddress='10.60.0.4', enabled=True)])
        self.write_calls = 0
        self.bridge_row = dict(LoadState='not-found', UnitFileState='not-found', ActiveState='inactive', SubState='dead',
                               MainPID='0', InvocationID='0' * 32, NeedDaemonReload='no', FragmentPath='', DropInPaths='',
                               SourcePath='', ControlGroup='', Job='')
        self.exit_code = 1
        self.show_calls = 0
        self.change_spelling_at = None
        existing_unit, existing_command = h['unit'], h['command']

        def run(argv, **kw):
            self.assertEqual(argv[:4], ('/usr/bin/systemctl', '--no-pager', 'show', '--all'))
            self.assertEqual(argv[-1], b)
            self.assertTrue(set(self.bridge_row) <= set(argv[4].removeprefix('--property=').split(',')))
            self.assertIs(kw['stderr'], subprocess.DEVNULL)
            self.show_calls += 1
            row = dict(self.bridge_row, UnitFileState='') if self.show_calls == self.change_spelling_at else self.bridge_row
            stdout = ''.join(f'{k}={v}\n' for k, v in row.items()).encode()
            return subprocess.CompletedProcess(argv, self.exit_code, stdout)

        def command(*argv, **kw):
            return f.native_command(*argv, **kw) if argv[-1] == b else existing_command(*argv, **kw)

        h.update(unit=lambda name: f.native_unit(name) if name == b else existing_unit(name), command=command,
                 subprocess=SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, PIPE=subprocess.PIPE,
                                            TimeoutExpired=subprocess.TimeoutExpired))

    def test_ordinary_apply_restart_then_serial_capture_and_cutover(self):
        b = self.h['B']
        self.assertEqual(self.h['unit'](b)['UnitFileState'], 'not-found')
        before = self.manifest()
        self.assertEqual({key: before['runtime'][key] for key in self.pre_apply_epoch}, self.pre_apply_epoch)
        x = self.f.units[self.x]
        self.assertNotEqual(x['InvocationID'], self.pre_apply_epoch['invocations'][0])
        self.assertNotEqual(x['MainPID'], self.pre_apply_epoch['pids'][0])
        self.assertIsNone(before['currentApply']['bridgeUnit'])
        self.assertIs(before['currentApply']['bridgeActive'], False)
        self.assertTrue(self.h['canonical_empty_bridge'](self.h['read'](self.h['BRIDGE'])))
        frozen = self.f.image()
        with patch.dict(self.f.request):
            del self.f.request['nodeId']
            self.assertTrue(self.call('check-apply-network')['ok'])
        self.assertEqual(self.f.image(), frozen)
        with self.session() as session:
            baseline, receipt = self.capture(session)
            self.assertEqual(self.f.image(), frozen)
            final = self.cutover(session, baseline, receipt)
            receipt.advance(final, prove_final=self.final_proof)
        after = self.manifest()
        self.assertEqual(after['runtime']['pids'], [str(final.xray.pid), *self.pre_apply_epoch['pids'][1:]])
        self.assertEqual(after['runtime']['invocations'], [final.xray.invocation_id, *self.pre_apply_epoch['invocations'][1:]])
        self.assertEqual(after['runtime']['boot'], self.pre_apply_epoch['boot'])
        self.assertEqual(after['currentApply']['files']['bridge'], before['currentApply']['files']['bridge'])
        self.assertEqual(after['currentChap'], before['currentChap'])
        self.assertGreater(self.show_calls, 3)
        self.assertEqual(self.write_calls, 1)

    def refuse_capture(self, check_id):
        deadline = time.monotonic() + 5
        d = SimpleNamespace(**(self.h | {'DEADLINE': deadline}))
        wire = direct_main_wire(lambda _: self.session(), direct=d, machine_id=self.f.machine,
                                backup_id=self.f.token, node_id=self.f.node, network=self.f.network,
                                verify_writers=lambda: True, prove_final=lambda *_: self.fail('unexpected final proof'))
        frozen = self.f.image()
        query, tx = os.pipe()
        rx, reply = os.pipe()
        with os.fdopen(query, 'rb') as read, os.fdopen(tx, 'wb', buffering=0) as send, \
                os.fdopen(rx, 'rb') as recv, os.fdopen(reply, 'wb') as write:
            send.write(b'{"action":"read"}\n')
            self.assertEqual(wire.serve(read.fileno(), write.fileno(), deadline=deadline), 1)
            write.close()
            self.assertEqual(json.loads(recv.read(1024)), {'ok': False, 'reason': UNPROVED, 'checkId': check_id})
        self.assertEqual(self.f.image(), frozen)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.write_calls, 0)

    def test_exact_absence_refuses_foreign_properties_and_files(self):
        for key, value in [('UnitFileState', 'disabled'), ('FragmentPath', '/fixture-private-marker'), ('Job', 'start'),
                           ('ControlGroup', '/fixture-private-marker'), ('NeedDaemonReload', 'yes'), ('InvocationID', '1' * 32)]:
            with self.subTest(property=key), patch.dict(self.bridge_row, {key: value}):
                self.refuse_capture('bridge-unit')
        self.exit_code = 2  # The real command gate rejects even structured stdout.
        self.refuse_capture('runtime-sample')
        self.exit_code = 1
        self.f.put(self.h['SYSTEM'] + '/' + self.h['B'], b'foreign unit on disk', 0o644)
        self.refuse_capture('runtime-sample')

    def test_boot_and_non_main_epochs_still_refuse(self):
        f = self.f
        with patch.object(f, 'boot', '12345678-1234-1234-1234-123456789abe'):
            self.refuse_capture('runtime-epoch')
        for unit in (self.xl, self.ike, self.net):
            with self.subTest(unit=unit), patch.dict(f.units[unit], InvocationID='f' * 32):
                self.refuse_capture('runtime-epoch')
        # Keep the invocation and model a coherent replacement xl2tpd PID,
        # including the UDP listener, so only the saved PID pin disagrees.
        xl = f.units[self.xl]
        old, new = xl['MainPID'], '112'
        rows = [(p, a, n, [new if pid == old else pid for pid in owners]) for p, a, n, owners in f.rows]
        with patch.dict(xl, MainPID=new, ModelCgroup=[new]), patch.dict(f.starts, {new: 312}), patch.object(f, 'rows', rows):
            self.refuse_capture('runtime-epoch')

    def test_current_main_generation_must_match_held_session(self):
        f, h = self.f, self.h
        frozen = f.image()
        with self.session() as session:
            baseline = session.read()
            with patch.dict(f.units[self.x], InvocationID='f' * 32), self.assertRaises(WindowError) as exc:
                DirectReceipt.capture(session, baseline, direct=SimpleNamespace(**h), machine_id=f.machine,
                                      backup_id=f.token, node_id=f.node, network=f.network, verify_writers=lambda: True)
            self.assertEqual(str(exc.exception), MAIN_DRIFT)
        self.assertEqual(f.image(), frozen)
        self.assertEqual(self.effects(), [])
        self.assertEqual(self.write_calls, 0)

    def test_profile_generation_still_refuses(self):
        f, h = self.f, self.h
        self.rewrite_same(f.physical(h['BRIDGE']))
        self.refuse_capture('profile-pin')

    def test_absence_projection_does_not_widen_boundary_comparison(self):
        # Two observations in reattest_sample, then the receipt's own sample
        # and boundary. Both spellings prove absence but are not a stable row.
        self.change_spelling_at = 4
        self.refuse_capture('receipt-boundary')
        self.assertEqual(self.show_calls, 4)


class open_lock:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        return self.fd

    def __exit__(self, *_):
        os.close(self.fd)


if __name__ == '__main__':
    unittest.main()
