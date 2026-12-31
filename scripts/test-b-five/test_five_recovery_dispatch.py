"""No-dispatch tests for the closed five-recovery launch and evidence seams."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import five_admission as admission
import launcher
import vm
import vm_guest as guest
import vm_prepare as prep

MODE = 'five-recovery-apply'
NONCE = 'a' * 32
BOOT = '00000000-0000-0000-0000-000000000001'


def proof_bytes(row):
    raw = json.dumps(row, separators=(',', ':'), sort_keys=True).encode()
    return hashlib.sha256(raw).hexdigest(), raw


class RecoveryAdmissionTests(unittest.TestCase):
    def test_recovery_uses_distinct_fixed_slots_for_every_revision(self):
        for commit, tree in ((admission.ORIGINAL_INSERT, admission.ORIGINAL_INSERT_TREE),
                             (admission.ORIGINAL_ORDINARY, admission.ORIGINAL_TREE),
                             ('a' * 40, 'b' * 40)):
            source = admission._source(commit, tree, 'vm', MODE)
            self.assertEqual(admission._slot(source), MODE)
        self.assertNotIn(MODE, admission.RETRY_SCHEMAS)
        self.assertEqual(admission.RECOVERY_SLOTS,launcher.VM_FIVE_RECOVERY)
        for pair, slot in ((('a'*40,'b'*40),'five-recovery-delete-retry'),
                           ((admission.RECOVERY_DELETE,admission.RECOVERY_DELETE_TREE),'five-recovery-delete')):
            self.assertEqual(admission._slot(admission._source(*pair,'vm','five-recovery-delete')),slot)
        with self.assertRaisesRegex(admission.Refusal,'FIVE_SOURCE'):
            admission._source('a'*40,'b'*40,'vm','five-recovery')

    def test_public_entry_cannot_reach_launch_without_recovery_main(self):
        with patch.object(admission, 'read_main', side_effect=admission.Refusal('FIVE_MAIN_MISSING')) as read, \
             patch.object(launcher, '_launch', side_effect=AssertionError('unexpected launch')):
            with self.assertRaisesRegex(launcher.Hold, '^FIVE_MAIN_MISSING$'):
                launcher.launch('a' * 40, 'b' * 40, 'test-b', 'vm', exercise=MODE)
        read.assert_called_once_with('a' * 40, 'b' * 40, 'vm', MODE)

    def test_scope_budget_charges_preflight_against_34_minute_limit(self):
        with patch.object(launcher.time, 'monotonic', return_value=77.2):
            cap = launcher.recovery_scope_cap(10)
        self.assertEqual(cap, 1960)
        self.assertEqual(launcher.vm_seconds(True, 1, cap), (1930, 1950, 1960))

    def test_main_path_and_exact_source_have_no_ordinary_or_retry_fallback(self):
        pair = ('a' * 40, 'b' * 40)
        source = admission._source(*pair, 'vm', MODE)
        doc = {'version': 1, **source, 'inputs': {'/fixture': 'c' * 64}}

        @contextmanager
        def directory(path):
            self.assertEqual(path, admission.MAIN_DIR)
            yield object()

        def read(_, name, **owners):
            self.assertEqual(name, MODE + '.json')
            self.assertEqual(owners, {'uid': admission.ROOT_UID, 'gid': admission.ROOT_GID})
            return json.dumps(doc).encode(), ()

        with patch.object(admission, '_directory', directory), patch.object(admission, '_read', side_effect=read):
            approval = admission.read_main(*pair, 'vm', MODE)
            approval.check_inputs(doc['inputs'])
            with self.assertRaisesRegex(admission.Refusal, 'FIVE_MAIN_MISMATCH'):
                admission.read_main('d' * 40, pair[1], 'vm', MODE)
            doc[admission.PREVIOUS_PIN] = 'e' * 64
            with self.assertRaisesRegex(admission.Refusal, 'FIVE_MAIN_SCHEMA'):
                admission.read_main(*pair, 'vm', MODE)
        with self.assertRaisesRegex(launcher.Hold, 'FIVE_HARNESS_OVERLAY_FORBIDDEN'):
            launcher.launch(*pair, 'test-b', 'vm', exercise=MODE, pins={})
        with self.assertRaisesRegex(launcher.Hold, 'FIVE_KVM_REQUIRED'), \
             patch.object(launcher.timing, 'host_accel', return_value='tcg'), \
             patch.object(launcher, 'flock_file', side_effect=AssertionError('unexpected shared lock')):
            launcher._launch(*pair, 'test-b', 'vm', exercise=MODE, five=(admission, approval))

    def test_seed_roundtrip_roster_and_worker_caps(self):
        with tempfile.TemporaryDirectory(prefix='five-recovery-seed-model-') as directory:
            root = Path(directory)
            staging = root/'seed-sources'
            staging.mkdir()
            harness = {}
            for name in launcher.exercise_modules({}, MODE):
                source = (launcher.HERE/name).read_bytes()
                (staging/name).write_bytes(source)
                harness[name] = hashlib.sha256(source).hexdigest()
            sources = prep.exercise_sources(harness, staging, MODE)
            self.assertEqual(set(sources), guest.RECOVERY_ROSTER - {'exercise-vm_fork_controller.py'})
            sources['exercise-vm_fork_controller.py'] = b'MODELED_CONTROLLER = True\n'
            files = {**dict.fromkeys((*guest.destinations('P', panel=True), 'lac_debs', *guest.AGENT_KIT_FILES), b'fixture'),
                     **sources}
            worker = prep.worker_payload()
            self.assertLessEqual(len(worker), 65535)
            self.assertLessEqual(len(prep.timing.embed(Path(guest.__file__).read_bytes())), guest.EXERCISE_MEMBER_MAX)
            self.assertEqual(launcher.vm_seconds(True, factor=1), (1980, 2000, 2010))
            disk = root/'p.seed'
            prep.put_seed(disk, worker, 'P', files, {})
            guest_root = root/'unpacked'
            (guest_root/'run').mkdir(parents=True)
            with tarfile.open(disk, 'r:') as tar:
                with guest.member(tar, 'worker.py', 65535) as fd:
                    self.assertEqual(fd.read(), worker)
                with guest.member(tar, 'manifest', 65535) as fd:
                    manifest = json.load(fd)
                guest.install(tar, manifest, worker, root=guest_root)
            for name, source in sources.items():
                path = guest_root/'run/c3-testb/exercise'/name.removeprefix('exercise-')
                self.assertEqual((path.read_bytes(), path.stat().st_mode & 0o777), (source, 0o400))
            for name in ('exercise-vm_five_recovery.py', 'exercise-vm_recovery_wire.py', 'exercise-vm_recovery_panel.py'):
                with self.subTest(missing=name), self.assertRaisesRegex(RuntimeError, 'SEED_RECOVERY_ROSTER'):
                    guest.seed_destinations('P', {k: v for k, v in files.items() if k != name})
            with self.assertRaisesRegex(RuntimeError, 'SEED_RECOVERY_ROSTER'):
                guest.seed_destinations('P', {**files, 'exercise-vm_five_insert.py': b'fixture'})
            with self.assertRaisesRegex(launcher.Hold, 'VM_FIVE_ROSTER'):
                launcher.exercise_modules(harness, launcher.VM_FIVE_ORDINARY)

    def test_recovery_terminal_needs_original_book_kind_and_exact_schema(self):
        pin = 'a' * 64
        case = {'schema': guest.RECOVERY_SCHEMA, 'bookSha256': pin, 'operation': 'apply'}
        self.assertEqual(guest.recovery_case(case, {pin: 'five-recovery-book'}, operation='apply'), case)
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CASE'):
            guest.recovery_case(case, {pin:'five-recovery-book'}, operation='delete')
        for evidence in ({}, {pin: 'five-recovery-step'}, {pin: 'five-insert-point'}):
            with self.subTest(evidence=evidence), self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CASE'):
                guest.recovery_case(case, evidence, operation='apply')
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_CASE'):
            guest.recovery_case({**case, 'extra': True}, {pin: 'five-recovery-book'}, operation='apply')

    def test_activation_flag_must_match_the_recovery_seed(self):
        manifest = {'role': 'P', 'files': {**dict.fromkeys(guest.RECOVERY_ROSTER), 'lac_debs': [0, 'c'*64],
                                           'panel_payload': [0, 'd'*64]}}
        rows = {}
        seeds = {}
        for i, role in enumerate(guest.ROLES, 2):
            rows[role] = {'role': role, 'nonce': f'{i:032x}', 'boot': f'{i:08x}'+BOOT[8:], 'dmi': f'{i+8:08x}'+BOOT[8:],
                'release': 'fixture', 'pid1': 'systemd', 'address': guest.ROLES[role], 'mac': vm.mac(role),
                'slot': guest.slot(role), 'filesSha256': '1'*64}
            seeds[role] = {'slot': guest.slot(role), 'filesSha256': '1'*64, 'diskSha256': f'{i:064x}'}
        args = (NONCE, 10, rows, seeds, {'challenge': 'b'*32}, {'role': 'R1', 'archiveSha256': 'c'*64}, BOOT)
        old = vm.activation_command(*args)
        new = vm.activation_command(*args, recovery='apply')
        self.assertEqual(guest.activation_args(new, manifest)['fiveRecovery'], 'apply')
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_SCOPE'):
            guest.activation_args(old, manifest)
        manifest['files'] = {k: v for k, v in manifest['files'].items() if k not in guest.RECOVERY_SOURCES}
        self.assertNotIn('fiveRecovery', guest.activation_args(old, manifest))
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_SCOPE'):
            guest.activation_args(new, manifest)

    def test_interrupted_delete_reads_each_side_of_the_geo_link_from_its_own_profile(self):
        import vm_fork_traffic as traffic
        wires = [['P','R1',25101,'1'*8],['R1','B',25102,'2'*8],['R1','A',25103,'3'*8]]
        def conn(port, short):
            return dict(protocol='vless',port=port,tag='rebuild-rp-conn-'+short,
                        settings=dict(clients=[dict(reverse=dict(tag='rebuild-rp-egress-'+short))]))
        def dial(role, port, short):
            return dict(protocol='vless',tag='rebuild-rp-dial-'+short,settings=dict(address=traffic.ADDRESSES[role],port=port,
                        reverse=dict(tag='rebuild-rp-ingress-'+short)))
        def ports(role, inbounds, outbounds):
            config = dict(inbounds=inbounds,outbounds=outbounds)
            rows = traffic.project_profile(config,role,traffic.recovery_profile_wires(config,role,wires))
            return [row[0] for row in rows[0]],[row[1] for row in rows[1]]
        up = dial('P',25101,'1'*8)
        self.assertEqual(ports('R1',[conn(25102,'2'*8),conn(25103,'3'*8)],[up]),([25102,25103],[25101]))
        self.assertEqual(ports('R1',[conn(25102,'2'*8)],[up]),([25102],[25101]))
        self.assertEqual(ports('A',[],[dial('R1',25103,'3'*8)]),([],[25103]))
        self.assertEqual(ports('A',[],[]),([],[]))
        with self.assertRaises(traffic.Refused):
            ports('R1',[conn(25102,'2'*8),conn(25109,'9'*8)],[up])

    def test_guest_enables_real_recovery_probe_without_exercise_traces(self):
        with tempfile.TemporaryDirectory(prefix='five-recovery-probe-model-') as directory, ExitStack() as stack:
            root = Path(directory)
            source_root, agent, run = (root/name for name in ('exercise', 'agent', 'run'))
            for path in (source_root, agent, run):
                path.mkdir()
            files = {}

            def file(key, path, raw, mode=0o400):
                path.write_bytes(raw)
                path.chmod(mode)
                files[key] = [len(raw), hashlib.sha256(raw).hexdigest()]

            for key in guest.RECOVERY_ROSTER:
                file(key, source_root/key.removeprefix('exercise-'), b'MODEL_SOURCE = True\n')
            for key, name in guest.AGENT_KIT_FILES.items():
                file(key, agent/name, b'model\n', 0o444)
            # Model guest paths and root ownership without mutating /var/lib.
            class KitPath:
                def __truediv__(self, filename):
                    return agent/filename

                def __str__(self):
                    return '/var/lib/c3-testb-agent'

            lstat = Path.lstat

            def kit_root_stat(path):
                st = lstat(path)
                if path.parent == agent:
                    return SimpleNamespace(st_uid=0, st_mode=st.st_mode, st_size=st.st_size)
                return st

            # Reach the real probe pre-STATE guard without unpacking /app.
            raw = Path(vm.panel_runtime.__file__).read_bytes() + b'''
def unpack(*args, **kwargs):
    return {}
def install_exercise_traces(*args, **kwargs):
    raise AssertionError('recovery attempted to edit product bytes')
'''
            worker, payload = root/'panel.py', root/'payload.zip'
            file('panel_worker', worker, raw)
            file('panel_payload', payload, b'model')
            role = {'nonce': NONCE}
            manifest = {'role': 'P', 'mac': vm.mac('P'), 'files': files}
            activation = {'roles': {'P': role}, 'fiveRecovery': 'apply'}
            phases = []

            def report(phase):
                phases.append(phase)
                if phase == 'STATE':
                    self.assertEqual(sys.path[0], str(source_root))
                    raise RuntimeError('PANEL_TEST_PRE_STATE_STOP')

            for module, attr, value in ((guest, 'EXERCISE_ROOT', source_root), (guest, 'RUN', run),
                (guest, 'PANEL_PAYLOAD', payload), (guest, 'PANEL_WORKER', worker), (guest, 'AGENT_KIT_ROOT', KitPath()),
                (guest, 'EXERCISE_SOURCE_UID', os.getuid()), (guest, 'observe', lambda _: role),
                (guest, 'net', lambda: ()), (guest, 'network_ok', lambda *a, **kw: None),
                (sys, 'path', sys.path.copy()), (os, 'geteuid', lambda: 0), (Path, 'lstat', kit_root_stat)):
                stack.enter_context(patch.object(module, attr, value))
            stack.enter_context(patch.dict(sys.modules))
            stack.enter_context(patch.object(guest, 'panel_identity', return_value={
                'nonce': NONCE, 'boot': BOOT, 'payloadSha256': files['panel_payload'][1]}))
            result = guest.panel_probe(NONCE, 20, manifest, report, lambda: False,
                                       activation=activation, rpc=lambda *a: None, emit=lambda _: None)
            self.assertEqual(result['reason'], 'PANEL_TEST_PRE_STATE_STOP')
            self.assertEqual(phases, ['NETWORK', 'WORKER', 'PAYLOAD', 'UNPACK', 'STATE'])


class RecoverySerialTests(unittest.TestCase):
    def consume(self, work, frames, *, mode=MODE, terminal=True, reason='PANEL_EXERCISE_FAILED'):
        host, peer = socket.socketpair()
        with host, peer:
            host.settimeout(1)
            frames = [*(f'PANEL_PHASE {NONCE} {phase}\n'.encode() for phase in
                        vm.ACTIVATION_PHASES[:vm.ACTIVATION_PHASES.index('EXERCISE')+1]), *frames]
            if terminal:
                frames.append(guest.serial_frame('PANEL', {'nonce': NONCE, 'boot': BOOT, 'payloadSha256': 'a' * 64,
                    'status': 'HOLD', 'reason': reason, 'waits': {}, 'disposed': False}))
            peer.sendall(b''.join(frames))
            peer.shutdown(socket.SHUT_WR)
            alive = SimpleNamespace(poll=lambda: None)
            fake_fabric = SimpleNamespace(cut_carrier=lambda *_: self.fail('unexpected cut'))
            bridge = vm.activation_fault_bridge(fake_fabric, NONCE, time.monotonic()+10, mode, record=lambda _: None)
            portal = {'role': 'P', 'socket': host, 'proc': alive, 'buffer': b''}
            role = dict.fromkeys(('role','nonce','boot','dmi','release','pid1','address','mac','slot','filesSha256'), '')
            with patch.object(vm, 'WORK', work), patch.object(vm, 'gate', lambda: None):
                result = vm.qualify_panel([portal], {'P': {**role, 'boot': BOOT}}, {'payloadSha256': 'a' * 64},
                    time.monotonic()+40, activation=({}, {'challenge': 'b' * 32}, None, BOOT), bridge=bridge)
            return result, bridge.receipt()

    def test_guest_retainer_to_host_reader_checks_exact_original_file_bytes(self):
        # Digest-heavy retained evidence must not overflow a serial line.
        step = {'kind': 'five-recovery-step', 'step': 'model-step',
                'rows': [hashlib.sha256(str(i).encode()).hexdigest() for i in range(230)]}
        step_pin, step_raw = proof_bytes(step)
        book = {'kind': 'five-recovery-book', 'stepSha256': step_pin}
        book_pin, book_raw = proof_bytes(book)
        model = SimpleNamespace()
        verified = []

        def validate_proof(proof):
            self.assertIn(proof, (step, book))
            verified.append(proof)

        def validate_book(case, load):
            reopened = load(case['bookSha256'], 'five-recovery-book')
            self.assertEqual(load(reopened['stepSha256'], 'five-recovery-step'), step)

        def activate(_, context, operation):
            self.assertEqual(operation,'apply')
            self.assertEqual(context.recovery_remaining(), 9)
            self.assertEqual(context.bind_recovery_observer(lambda **params: params['target'], target='test-observer'),
                             'test-observer')
            context.retain(step_pin, step_raw)
            context.retain(book_pin, book_raw)
            return {'schema': guest.RECOVERY_SCHEMA, 'bookSha256': book_pin, 'operation': 'apply'}

        model.activate, model.validate_proof, model.validate_book = activate, validate_proof, validate_book
        manifest = {'role': 'P', 'files': dict.fromkeys(guest.RECOVERY_ROSTER)}
        activation = {'nonce': NONCE, 'roles': {}, 'seeds': {}, 'relay': None, 'hostBoot': BOOT, 'sshChallenge': 'b' * 32,
                      'fiveRecovery': 'apply'}
        frames = []
        with tempfile.TemporaryDirectory(prefix='five-recovery-serial-model-') as directory, \
             patch.dict(sys.modules, {'vm_five_recovery': model}), patch.object(sys, 'path', sys.path.copy()), \
             patch.object(guest, 'exercise_source', return_value=(b'model', 'c' * 64)) as source:
            work = Path(directory)
            session = SimpleNamespace(check=lambda: self.fail('must not require panel liveness during retain'),
                                      _recovery_remaining=lambda: 9,
                                      _recovery_bind_observer=lambda factory, **scope: factory(**scope))
            guest.run_activation(vm.panel_runtime, activation, manifest, session, None, frames.append)
            self.assertEqual(source.call_count, len(guest.RECOVERY_ROSTER))
            self.assertTrue(all(len(frame) <= guest.SERIAL_LIMIT for frame in frames))
            reply, ledger = self.consume(work, frames)
            # A modeled terminal HOLD can still leave readable evidence; it
            # must not become a final PASS at the controller's teardown join.
            self.assertEqual(reply['status'], 'HOLD')
            joined = launcher.load(work/'activation-receipt.json')
            self.assertEqual(joined['recoveryEvidence'], {step_pin: step['kind'], book_pin: book['kind']})
            root = work/'native-evidence'
            vm.check_recovery_case(joined['case'], ledger, root, joined['recoveryEvidence'], operation='apply')
            self.assertGreaterEqual(len(verified), 6)
            for raw in (step_raw + b'\n', b'{}'):
                (root/(step_pin+'.json')).write_bytes(raw)
                with self.assertRaisesRegex(launcher.Hold, 'FIVE_RECOVERY_EVIDENCE_READBACK'):
                    vm.check_recovery_case(joined['case'], ledger, root, joined['recoveryEvidence'], operation='apply')

    def test_wrong_chunk_and_legacy_mode_refuse_new_evidence(self):
        proof = {'kind': 'five-recovery-step', 'rows': 'a'*guest.LOG_CHUNK}
        pin, raw = proof_bytes(proof)
        frames = [guest.serial_frame('PANEL_EVIDENCE', {'nonce': NONCE, 'seq': 1, 'kind': proof['kind'],
                    'sha256': pin, 'index': index, 'count': 2, 'body': guest.base64.b64encode(chunk).decode()})
                  for index, chunk in enumerate((raw[:guest.LOG_CHUNK], raw[guest.LOG_CHUNK:]))]
        with tempfile.TemporaryDirectory(prefix='five-recovery-chunk-model-') as directory:
            root = Path(directory)
            for name in ('wrong-index', 'legacy'):
                work = root/name
                work.mkdir()
                with self.subTest(name=name), self.assertRaisesRegex(launcher.Hold,
                        'FIVE_RECOVERY_EVIDENCE_CHUNK' if name == 'wrong-index' else 'VM_NATIVE_EVIDENCE_FRAME'):
                    self.consume(work, [frames[0], frames[0]] if name == 'wrong-index' else frames,
                                 mode=MODE if name == 'wrong-index' else launcher.VM_FIVE_ORDINARY)
                self.assertEqual(list((work/'native-evidence').iterdir()), [])

    def test_exact_hold_survives_terminal_eof_and_outer_cleanup_error(self):
        frame = guest.serial_frame('PANEL_CASE_HOLD', {'nonce': NONCE, 'reason': 'FIVE_RECOVERY_SAME_EPOCH_UNPROVED'})
        with tempfile.TemporaryDirectory(prefix='five-recovery-hold-model-') as directory:
            work = Path(directory)
            (work/'vm').mkdir()
            with self.assertRaisesRegex(launcher.Hold, 'VM_SERIAL_DISCONNECTED'):
                self.consume(work/'vm', [frame], terminal=False)
            receipt = vm.failure_receipt(work, 'VM_DISPOSAL', [], recovery_nonce=NONCE)
            self.assertEqual(receipt['error'], 'FIVE_RECOVERY_SAME_EPOCH_UNPROVED')
            self.assertEqual(receipt['cleanup'][0]['code'], 'VM_DISPOSAL')
            self.assertEqual(vm.failure_receipt(work, 'VM_DISPOSAL', [], recovery_nonce='b'*32)['error'], 'VM_DISPOSAL')

    def test_terminal_only_hold_retains_original_code_across_outer_cleanup(self):
        reason = 'FIVE_RECOVERY_NEW_LISTENER'
        with tempfile.TemporaryDirectory(prefix='five-recovery-terminal-hold-model-') as directory:
            work = Path(directory)
            (work/'vm').mkdir()
            self.consume(work/'vm', [], reason=reason)
            self.assertEqual(vm.failure_receipt(work, 'VM_DISPOSAL', [], recovery_nonce=NONCE)['error'], reason)

    def test_recovery_proof_and_cut_are_mode_fenced(self):
        raw = b'{"kind":"five-recovery-step"}'
        pin = hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_EVIDENCE_SCOPE'):
            guest.check_evidence(pin, raw)
        for bad in (b'{"kind":"five-recovery-step","kind":"five-recovery-step"}', b'{"kind":"five-recovery-step","x":1e999}'):
            with self.assertRaisesRegex(RuntimeError, 'FIVE_RECOVERY_EVIDENCE_JSON'):
                guest.check_evidence(hashlib.sha256(bad).hexdigest(), bad, recovery=True)
        cut = guest.serial_frame('FABRIC_REQUEST', {'nonce': NONCE, 'seq': 1, 'op': 'cut', 'carrier': {}, 'seconds': 1})
        with tempfile.TemporaryDirectory(prefix='five-recovery-cut-model-') as directory:
            with self.assertRaisesRegex(launcher.Hold, 'VM_FAULT_COMMAND'):
                self.consume(Path(directory), [cut])


if __name__ == '__main__':
    unittest.main()
