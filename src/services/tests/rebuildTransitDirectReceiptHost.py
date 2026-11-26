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

# The shared DIRECT fixture accepts a source override on its own CLI; don't
# pass unittest's test selector through to it. It installs a native-I/O veto.
with patch.object(sys, 'argv', sys.argv[:1]):
    import rebuildRelayDirectReattestHost as fixture
from rebuildTransitMainWindowHost import System

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rebuildTransitDirectReceipt import DirectReceipt, direct_main_wire, FINAL, LEGACY_NET, UNCONFIRMED, UNPROVED, WRITERS
from rebuildTransitMainSession import HostMainFlock, HostMainSession, WindowError
import rebuildTransitMainWindow as window
from rebuildTransitMainWindow import XRAY_PROPS


class ReceiptFixture(unittest.TestCase):
    active_bridge = False
    legacy_empty_bridge = False

    def setUp(self):
        f = self.f = fixture.RuntimeReattest()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.h = h = f.h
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

    def session(self, flock=None):
        return HostMainSession(self.run_model, lambda: True, self.runtime, frozenset({'client'}),
                               main=self.main, cgroup_root=self.cg, lock_dir=self.lock,
                               clock=lambda: self.manager.now, sleep=self.manager.sleep, flock=flock)

    def capture(self, session, **overrides):
        baseline = session.read()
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


class ReceiptHost(ReceiptFixture):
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

        def stale(receipt):
            receipt['runtime']['invocations'][0] = '9' * 32

        for edit in (lambda m: m.pop('currentApply'), lambda m: m['runtime'].pop('pids'), stale,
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

    def test_stock_not_found_bridge_capture_and_cutover_preserve_legacy_profile(self):
        b = self.h['B']
        self.assertEqual(self.h['unit'](b)['UnitFileState'], 'not-found')
        before = self.manifest()
        self.assertIsNone(before['currentApply']['bridgeUnit'])
        self.assertIs(before['currentApply']['bridgeActive'], False)
        self.assertTrue(self.h['canonical_empty_bridge'](self.h['read'](self.h['BRIDGE'])))
        frozen = self.f.image()
        with self.session() as session:
            baseline, receipt = self.capture(session)
            self.assertEqual(self.f.image(), frozen)
            final = self.cutover(session, baseline, receipt)
            receipt.advance(final, prove_final=self.final_proof)
        after = self.manifest()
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

    def test_runtime_and_profile_fences_still_refuse(self):
        f, h = self.f, self.h
        with patch.object(f, 'boot', '12345678-1234-1234-1234-123456789abe'):
            self.refuse_capture('runtime-boot')
        with patch.dict(f.units[self.x], InvocationID='f' * 32):
            self.refuse_capture('runtime-epoch')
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
