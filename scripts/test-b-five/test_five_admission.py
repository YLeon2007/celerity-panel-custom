"""Effect-denied offline tests; every approval and spend record is ephemeral."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, redirect_stderr
import errno
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
from threading import Barrier
import unittest
from unittest.mock import patch

import five_admission as a
import launcher as l
import vm


COMMIT, TREE = a.ORIGINAL_ORDINARY, a.ORIGINAL_TREE
REPAIR, REPAIR_TREE = 'a' * 40, 'b' * 40
HISTORICAL_RETRY = '5542a60622f7c0efd69edc27830c8d2e6f725948'
HISTORICAL_RETRY_TREE = '239bd282b17d4f66c80ac506fc9c2977983588d4'
CENSUS_SLOT = 'five-ordinary-census-retry'
PINS = {'boot/disk': 'c' * 64, 'panel/dependencies': 'd' * 64, 'agent/kit': 'e' * 64}
OWNER = {'pid': 4321, 'start': '1234', 'boot': '0e64392c-2c5d-4fcb-bc21-26280f6cf95d', 'nonce': 'f' * 32}


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.stack = stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.main = self.root/'control/MAIN'
        self.spent = self.root/'state/spent'
        self.main.mkdir(parents=True)
        self.spent.mkdir(parents=True)
        for directory in (self.main.parent, self.main, self.spent.parent):
            directory.chmod(0o755)
        self.spent.chmod(0o770)
        for key, value in {'ROOT_UID': os.getuid(), 'ROOT_GID': os.getgid(), 'RUN_UID': os.getuid(),
                           'RUN_GID': os.getgid(), 'MAIN_DIR': Path('/control/MAIN'), 'SPENT_DIR': Path('/state/spent'),
                           '_open_root': lambda: os.open(self.root, a.DIR_FLAGS)}.items():
            stack.enter_context(patch.object(a, key, value))
        # Filesystem publication and fsync are real; fixture append-only provisioning is modeled.
        self.append_only = stack.enter_context(patch.object(a, '_persistent'))

    def document(self, exercise='five-ordinary', **changes):
        return {'version': 1, 'commit': COMMIT, 'tree': TREE, 'backend': 'vm', 'exercise': exercise,
                'inputs': PINS.copy(), **changes}

    def main_file(self, exercise='five-ordinary'):
        return self.main/(exercise + '.json')

    def publish(self, exercise='five-ordinary', raw=None, **changes):
        path = self.main_file(exercise)
        path.unlink(missing_ok=True)
        path.write_bytes(json.dumps(self.document(exercise, **changes)).encode() if raw is None else raw)
        path.chmod(0o444)
        return path

    def read(self, exercise='five-ordinary', commit=COMMIT, tree=TREE):
        return a.read_main(commit, tree, 'vm', exercise)

    def mock_launcher(self, *, through_claim=False):
        lock = self.root/'unit.lock'
        lock.touch()
        self.stack.enter_context(patch.object(l, 'LOCK', lock))
        self.stack.enter_context(patch.object(l, 'LOCK_ID', l.ident(lock.stat())))
        self.stack.enter_context(patch.dict(os.environ, {'TMPDIR': str(l.SCRATCH)}))
        for key, value in {'getuid': 1000, 'geteuid': 1000}.items():
            self.stack.enter_context(patch.object(l.os, key, return_value=value))
        self.stack.enter_context(patch.object(l.timing, 'host_accel', return_value='kvm'))
        self.stack.enter_context(patch.object(l, '_five_source_blobs', return_value={'unit': b'fixture'}))
        self.stack.enter_context(patch.object(l.sp, 'Popen', side_effect=AssertionError('spawn')))
        reader = self.stack.enter_context(patch.object(vm, 'five_input_pins', create=True, return_value=PINS.copy()))
        starts = self.stack.enter_context(patch.object(l.tempfile, 'mkdtemp', side_effect=AssertionError('run-directory birth')))
        if through_claim:
            for method, result in (('enroll_kernel_watch', (1, 'test')), ('kernel_guard', None), ('room', None),
                                   ('gateway', {}), ('boot', OWNER['boot']), ('start', OWNER['start'])):
                self.stack.enter_context(patch.object(l, method, return_value=result))
        return reader, starts

    def test_both_stock_five_modes_stop_at_missing_main_before_runtime_preflight(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(l, 'flock_file', side_effect=AssertionError('opened lock')))
            stack.enter_context(patch.object(l.timing, 'host_accel', side_effect=AssertionError('timing probe')))
            stack.enter_context(patch.object(vm, 'five_input_pins', create=True, side_effect=AssertionError('input bytes')))
            for exercise in a.EXERCISES:
                with self.subTest(exercise=exercise), self.assertRaisesRegex(l.Hold, '^FIVE_MAIN_MISSING$'):
                    l.launch(COMMIT, TREE, 'test-b', 'vm', exercise=exercise)
        self.assertEqual(list(self.spent.iterdir()), [])

    def test_insert_checks_committed_roster_before_claim_even_with_a_matching_main(self):
        with patch.object(a,'read_main',return_value=object()), patch.object(a,'ensure_unspent'), \
                patch.object(l,'_five_source_blobs',side_effect=l.Hold('VM_FIVE_ROSTER')), \
                patch.object(a,'claim',side_effect=AssertionError('entered spend')):
            with self.assertRaisesRegex(l.Hold, '^VM_FIVE_ROSTER$'):
                l._five_preflight(COMMIT,TREE,l.VM_FIVE_INSERT,1,a,a.read_main())
        self.assertEqual(list(self.spent.iterdir()),[])

    def test_cli_rejects_overlays_before_reading_caller_paths(self):
        for exercise in a.EXERCISES:
            stderr = io.StringIO()
            with self.subTest(exercise=exercise), patch.object(l.sys, 'argv', ['launcher.py', 'test-b', COMMIT, TREE,
                    '--backend', 'vm', '--exercise', exercise, '--exercise-pins', 'this-must-never-be-opened']), \
                    patch.object(l, 'load', side_effect=AssertionError('overlay read')), \
                    patch.object(l.os, 'umask'), redirect_stderr(stderr):
                self.assertEqual(l.main(), 78)
            self.assertEqual(stderr.getvalue(), 'HOLD: FIVE_HARNESS_OVERLAY_FORBIDDEN\n')

    def test_missing_wrong_literal_source_backend_and_cross_mode_refuse(self):
        with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_MISSING$'):
            self.read()
        for key, value in (('commit', 'c'*40), ('tree', 'c'*40), ('backend', 'oci'), ('exercise', 'five-insert')):
            with self.subTest(key=key):
                doc = self.document()
                doc[key] = value
                self.publish(raw=json.dumps(doc).encode())
                with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_MISMATCH$'):
                    self.read()
        self.publish()
        with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_MISSING$'):
            self.read('five-insert')
        for commit, tree in (('HEAD', TREE), (COMMIT, 'B'*40), (COMMIT+'\n', TREE)):
            with self.subTest(commit=commit, tree=tree), self.assertRaisesRegex(a.Refusal, '^FIVE_SOURCE$'):
                self.read(commit=commit, tree=tree)
        self.assertEqual(list(self.spent.iterdir()), [])

    def test_exact_schema_and_duplicate_keys_rejected(self):
        good = json.dumps(self.document()).encode()
        for bad in (b'{"version":1,'+good[1:], good.replace(b'"agent/kit":', b'"agent/kit":"x","agent/kit":'),
                    good+b'\n{}', json.dumps(self.document(version=True)).encode(),
                    json.dumps(self.document(token='not-a-field')).encode(), json.dumps(self.document(inputs={})).encode(),
                    json.dumps(self.document(inputs={'bin': 'A'*64})).encode(), b'\xff'):
            with self.subTest(bad=bad[:30]):
                self.publish(raw=bad)
                with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_SCHEMA$'):
                    self.read()

    def test_no_symlinks_unsafe_modes_hardlinks_special_or_oversized_files(self):
        path = self.publish()
        path.chmod(0o664)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_FILE_TRUST$'):
            self.read()
        self.publish()
        alias = self.main/'alias'
        os.link(path, alias)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_FILE_TRUST$'):
            self.read()
        path.unlink()
        path.symlink_to(alias)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_FILE_TRUST$'):
            self.read()
        path.unlink()
        os.mkfifo(path, 0o444)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_FILE_TRUST$'):
            self.read()
        self.publish(raw=b' '* (a.MAX_BYTES + 1))
        with self.assertRaisesRegex(a.Refusal, '^FIVE_FILE_TRUST$'):
            self.read()
        self.main.chmod(0o775)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_DIRECTORY_TRUST$'):
            self.read()
        other = self.main.with_name('alternate')
        self.main.rename(other)
        self.main.symlink_to(other, target_is_directory=True)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_IO$'):
            self.read()

    def test_launcher_missing_changed_extra_inputs_refuse_without_spend_or_runtime(self):
        exercise = 'five-ordinary'
        self.publish(exercise)
        reader, starts = self.mock_launcher()
        with patch.object(l, 'enroll_kernel_watch', side_effect=AssertionError('runtime preflight')):
            for observed in ({'boot/disk': PINS['boot/disk']}, {**PINS, 'agent/kit': '9'*64},
                             {**PINS, 'extra/unapproved': '9'*64}, None):
                reader.return_value = observed
                with self.subTest(observed=observed), self.assertRaisesRegex(l.Hold, '^FIVE_INPUTS_MISMATCH$'):
                    l.launch(COMMIT, TREE, 'test-b', 'vm', exercise=exercise)
                reader.assert_called_with(exercise)
                self.assertEqual(list(self.spent.iterdir()), [])
        starts.assert_not_called()

    def test_unavailable_kvm_does_not_fall_back_or_spend(self):
        self.publish()
        self.mock_launcher()
        with patch.object(l.timing, 'host_accel', return_value='tcg'), patch.object(l, 'flock_file') as lock:
            with self.assertRaisesRegex(l.Hold, '^FIVE_KVM_REQUIRED$'):
                l.launch(COMMIT, TREE, 'test-b', 'vm', exercise='five-ordinary')
        lock.assert_not_called()
        self.assertEqual(list(self.spent.iterdir()), [])

    def test_launcher_uses_real_stock_flock_and_claim_is_already_durable_at_first_birth(self):
        self.publish()
        reader, starts = self.mock_launcher()
        for method, result in (('enroll_kernel_watch', (1, 'test')), ('kernel_guard', None), ('room', None),
                               ('gateway', {}), ('boot', 'fixture'), ('start', '1234')):
            self.stack.enter_context(patch.object(l, method, return_value=result))
        with l.directory_fd(self.root) as lock_parent:
            other = os.open(l.LOCK.name, os.O_RDONLY, dir_fd=lock_parent)
            try:
                l.fcntl.flock(other, l.fcntl.LOCK_EX | l.fcntl.LOCK_NB)
                with self.assertRaisesRegex(l.Hold, 'SHARED_DISPATCH_BUSY'):
                    l.launch(COMMIT, TREE, 'test-b', 'vm', exercise='five-ordinary')
                reader.assert_not_called()
                self.assertEqual(list(self.spent.iterdir()), [])
            finally:
                os.close(other)
        marker = self.spent/'five-ordinary.used'
        synced = []
        sync = os.fsync
        def record_sync(fd):
            sync(fd)
            synced.append(stat.S_IFMT(os.fstat(fd).st_mode))
        def stop_at_birth(**_):
            self.assertTrue(marker.is_file())
            self.assertEqual(synced, [stat.S_IFREG, stat.S_IFDIR])
            raise OSError('fixture stop immediately before run-directory birth')
        starts.side_effect = stop_at_birth
        with patch.object(a.os, 'fsync', side_effect=record_sync), self.assertRaisesRegex(OSError, 'fixture stop'):
            l.launch(COMMIT, TREE, 'test-b', 'vm', exercise='five-ordinary')
        reader.assert_called_once_with('five-ordinary')
        old = marker.read_bytes()
        # Replacing the original approval or pointing it at a new commit cannot authorize a retry.
        self.publish(raw=json.dumps(self.document(), indent=2).encode())
        with self.assertRaisesRegex(l.Hold, '^FIVE_ALREADY_SPENT$'):
            l.launch(COMMIT, TREE, 'test-b', 'vm', exercise='five-ordinary')
        self.publish(commit=REPAIR, tree=REPAIR_TREE)
        with self.assertRaisesRegex(l.Hold, '^FIVE_MAIN_MISSING$'):
            l.launch(REPAIR, REPAIR_TREE, 'test-b', 'vm', exercise='five-ordinary')
        self.assertEqual(marker.read_bytes(), old)
        starts.assert_called_once()

    def test_exclusive_create_selects_one_winner_without_relying_on_lock(self):
        self.publish()
        approval = self.read()
        barrier = Barrier(2)
        def race(pid):
            barrier.wait(timeout=5)
            try:
                return a.claim(approval, {**OWNER, 'pid': pid})[0]['pid']
            except a.Refusal as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(race, (4321, 9876)))
        self.assertEqual(results.count('FIVE_ALREADY_SPENT'), 1)
        winner, = (pid for pid in results if type(pid) is int)
        self.assertEqual(json.loads((self.spent/'five-ordinary.used').read_bytes())['pid'], winner)
        # Separate fixed slot, not shared nor keyed by a user token.
        self.publish('five-insert', commit=a.ORIGINAL_INSERT, tree=a.ORIGINAL_INSERT_TREE)
        a.claim(self.read('five-insert', commit=a.ORIGINAL_INSERT, tree=a.ORIGINAL_INSERT_TREE), OWNER)
        self.assertEqual({path.name for path in self.spent.iterdir()}, {'five-ordinary.used', 'five-insert.used'})

    def test_claim_dir_fsync_unknown_is_fail_stop_and_retains_marker(self):
        self.publish()
        approval = self.read()
        sync = os.fsync
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, 'fixture directory fsync')
            sync(fd)
        with patch.object(a.os, 'fsync', side_effect=fail_directory), self.assertRaisesRegex(a.Refusal, '^FIVE_SPENT_IO$'):
            a.claim(approval, OWNER)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_ALREADY_SPENT$'):
            a.claim(approval, OWNER)
        self.assertTrue((self.spent/'five-ordinary.used').is_file())

    def test_preclaim_main_replacement_even_with_same_content_consumes_nothing(self):
        original = self.publish()
        opening = self.read()
        new = self.main/'fixture-replacement'
        new.write_bytes(original.read_bytes())
        new.chmod(0o444)
        new.replace(original)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_CHANGED$'):
            a.claim(opening, OWNER)
        self.assertEqual(list(self.spent.iterdir()), [])

    def test_any_preexisting_marker_is_spent_without_following_it(self):
        self.publish()
        marker = self.spent/'five-ordinary.used'
        marker.symlink_to(self.root/'absent')
        with self.assertRaisesRegex(a.Refusal, '^FIVE_ALREADY_SPENT$'):
            a.ensure_unspent(self.read())
        with self.assertRaisesRegex(a.Refusal, '^FIVE_ALREADY_SPENT$'):
            a.claim(self.read(), OWNER)
        self.assertTrue(marker.is_symlink())

    def test_directory_append_only_is_mandatory(self):
        self.publish()
        self.append_only.side_effect = a.Refusal('FIVE_SPENT_NOT_APPEND_ONLY')
        with self.assertRaisesRegex(a.Refusal, '^FIVE_SPENT_NOT_APPEND_ONLY$'):
            a.claim(self.read(), OWNER)
        self.assertEqual(list(self.spent.iterdir()), [])

    def test_controller_guard_rejects_direct_pid_wrong_claim_and_cross_mode(self):
        exercise = 'five-ordinary'
        owner = {**OWNER, 'exercise': exercise}
        source = {key: self.document()[key] for key in a.SOURCE_FIELDS} | {
            'harnessOverlay': {}, 'archiveSha256': '1'*64, 'harness': {'vm.py': '2'*64}}
        ancestor = lambda pid: pid == OWNER['pid']
        def no_packet(_):
            self.fail('read live packet for invalid claim')
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CONTROLLER_CREATOR$'):
            a.require_controller(owner, source, is_creator_ancestor=lambda _: False, receive=no_packet)
        self.publish()
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CONTROLLER_CLAIM$'):
            a.require_controller(owner, source, is_creator_ancestor=ancestor, receive=no_packet)
        approval = self.read()
        claimed = a.claim(approval, OWNER)
        packet = a.creator_packet(claimed, approval, source)
        def verify(s=source, raw=packet):
            return a.require_controller(owner, s, is_creator_ancestor=ancestor, receive=lambda _:raw)
        self.assertEqual(verify(), claimed[0]['inputsSha256'])
        for replacement in ({'archiveSha256':'3'*64}, {'harness':{'vm.py':'4'*64}}):
            with self.assertRaisesRegex(a.Refusal, '^FIVE_CREATOR_BINDING$'):
                verify({**source,**replacement})
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CREATOR_BINDING$'):
            verify(raw=b'')
        for key, value in (('boot', 'foreign'), ('start', 'other'), ('nonce', '0'*32)):
            with self.subTest(key=key), self.assertRaisesRegex(a.Refusal, '^FIVE_CONTROLLER_CLAIM$'):
                a.require_controller({**owner, key: value}, source, is_creator_ancestor=ancestor, receive=no_packet)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CONTROLLER_CREATOR$'):
            a.require_controller(owner, {**source, 'exercise': 'five-insert'}, is_creator_ancestor=ancestor, receive=no_packet)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CONTROLLER_CREATOR$'):
            a.require_controller({'exercise': 'simple-fork'}, source, is_creator_ancestor=ancestor, receive=no_packet)
        self.assertFalse(a.require_controller({'exercise': 'simple-fork'}, {'exercise': 'simple-fork'},
                                              is_creator_ancestor=lambda _: self.fail('legacy ancestry lookup'),
                                              receive=no_packet))
        marker = self.spent/(exercise+'.used')
        original = marker.read_bytes()
        # Do not depend on the filesystem ticking ctime between two writes.
        replacement = marker.with_suffix('.replacement')
        replacement.write_bytes(original)
        replacement.chmod(0o400)
        self.assertNotEqual(marker.stat().st_ino, replacement.stat().st_ino)
        os.replace(replacement, marker)
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CREATOR_BINDING$'):
            verify()

    def test_scope_launch_keeps_five_mode_independent_of_json(self):
        exercise = l.VM_FIVE_ORDINARY
        work = l.SCRATCH/'test-b-five-aaaabbbb'
        argv = l.scope_command(work, 'hermes-testb-five-'+'f'*16, 'test-b', 'vm', exercise, factor=1)
        self.assertEqual(argv[-3:], [work, 'test-b', exercise])
        with patch.object(l,'load',return_value={'exercise':l.VM_EXERCISE}), \
             patch.object(vm,'fence',side_effect=AssertionError('fence called for wrong mode')):
            with self.assertRaisesRegex(l.Hold,'^VM_FIVE_CONTROLLER_MODE$'):
                vm.controller(work, 'test-b', exercise)
        with patch.object(l,'load',return_value={'exercise':exercise}), \
             patch.object(vm,'fence',side_effect=AssertionError('fence called without mode')):
            with self.assertRaisesRegex(l.Hold,'^VM_FIVE_CONTROLLER_MODE$'):
                vm.controller(work, 'test-b')

    def test_live_creator_handoff_rejects_foreign_peer_and_replay(self):
        with self.assertRaisesRegex(a.Refusal, '^FIVE_CREATOR_PACKET$'):
            a.receive_creator(self.root, os.getpid())
        code = ('import os,sys; from pathlib import Path; import five_admission as a; '
                'a.RUN_UID=os.getuid(); print(a.receive_creator(Path(sys.argv[1]),int(sys.argv[2])).decode())')
        with a.CreatorHandoff(self.root,b'owned-packet') as creator:
            def exchange(creator_pid, authorize):
                with subprocess.Popen([sys.executable,'-B','-c',code,str(self.root),str(creator_pid)],
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE) as child:
                    deadline = time.monotonic()+3
                    while child.poll() is None and time.monotonic()<deadline:
                        creator.offer(lambda pid: authorize and pid==child.pid and vm.proc_descends(pid,os.getpid()))
                        time.sleep(.01)
                    if child.poll() is None:
                        child.kill()
                        self.fail('creator socket did not finish')
                    return child.returncode, child.communicate(timeout=1)
            rc, (_, err) = exchange(os.getpid(),False)
            self.assertNotEqual(rc,0)
            self.assertIn(b'FIVE_CREATOR_PACKET',err)
            rc, (out, err) = exchange(os.getpid(),True)
            self.assertEqual((rc,out,err),(0,b'owned-packet\n',b''))
            rc, (_, err) = exchange(os.getpid(),True)
            self.assertNotEqual(rc,0)
            self.assertIn(b'FIVE_CREATOR_PACKET',err)
            rc, (_, err) = exchange(os.getpid()+1,False)
            self.assertNotEqual(rc,0)
            self.assertIn(b'FIVE_CREATOR_PEER',err)

    def retry(self, *, old=None, pin=None):
        original = self.spent/'five-ordinary.used'
        if old is None and not original.exists():
            self.publish()
            a.claim(self.read(), OWNER)
        if old is not None:
            original.write_bytes(old)
            original.chmod(0o400)
        path = self.main_file(a.RETRY_SLOT)
        path.unlink(missing_ok=True)
        path.write_bytes(a._encode(self.document(version=2, commit=HISTORICAL_RETRY, tree=HISTORICAL_RETRY_TREE,
                  previousSpendSha256=pin or a._sha(original.read_bytes()))) + b'\n')
        path.chmod(0o444)
        return self.read(commit=HISTORICAL_RETRY, tree=HISTORICAL_RETRY_TREE), original

    def test_retry_requires_original_commit_and_exact_old_bytes(self):
        approval, old = self.retry()
        original = old.read_bytes()
        old.unlink()
        for action in (lambda: a.ensure_unspent(approval), lambda: a.claim(approval, OWNER)):
            with self.assertRaisesRegex(a.Refusal, '^FIVE_PREVIOUS_SPEND_MISSING$'):
                action()
        for change in ({'commit':'c'*40}, {'tree':'d'*40}, {'version':True}, {'approvalSha256':'e'*64}):
            with self.subTest(change=change):
                data = {**json.loads(original), **change}
                raw = a._encode(data) + b'\n'
                # Pin even incorrect old bytes in a properly shaped new approval.
                pin = approval.document[a.PREVIOUS_PIN] if 'approvalSha256' in change else a._sha(raw)
                old.unlink(missing_ok=True)
                altered, _ = self.retry(old=raw, pin=pin)
                with self.assertRaisesRegex(a.Refusal, '^FIVE_PREVIOUS_SPEND_MISMATCH$'):
                    a.claim(altered, OWNER)
                self.assertFalse((self.spent/'five-ordinary-retry.used').exists())

    def test_historical_retry_race_and_replay_even_with_changed_main_bytes(self):
        approval, old = self.retry()
        original = (old.stat().st_ino, old.read_bytes())
        barrier = Barrier(2)
        def race(pid):
            barrier.wait(timeout=4)
            try:
                return a.claim(approval, {**OWNER, 'pid':pid})
            except a.Refusal as exc:
                return str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(race, (1234, 2345)))
        self.assertEqual(results.count('FIVE_ALREADY_SPENT'), 1)
        (receipt, marker), = (x for x in results if type(x) is tuple)
        source = {k:approval.document[k] for k in a.SOURCE_FIELDS} | {'harnessOverlay':{}}
        winner = {**OWNER, 'exercise':'five-ordinary', 'pid':receipt['pid']}
        packet = a.creator_packet((receipt, marker), approval, source)
        self.assertEqual(a.require_controller(winner, source, is_creator_ancestor=lambda _:True,
                                              receive=lambda _:packet), receipt['inputsSha256'])
        self.publish(a.RETRY_SLOT, raw=json.dumps(approval.document, indent=2).encode())
        new = self.read(commit=HISTORICAL_RETRY, tree=HISTORICAL_RETRY_TREE)
        self.assertNotEqual(new.sha256, approval.sha256)
        self.assertEqual(new.slot, approval.slot)
        for action in (lambda: a.ensure_unspent(new), lambda: a.claim(new, OWNER)):
            with self.assertRaisesRegex(a.Refusal, '^FIVE_ALREADY_SPENT$'):
                action()
        self.assertEqual((old.stat().st_ino, old.read_bytes()), original)
        self.assertEqual({x.name for x in self.spent.iterdir()}, {'five-ordinary.used','five-ordinary-retry.used'})

    def test_retry_short_write_blocks_birth_and_consumes_slot(self):
        approval, old = self.retry()
        original = old.read_bytes()
        _, starts = self.mock_launcher()
        for method, result in (('enroll_kernel_watch', (1,'test')), ('kernel_guard', None), ('room', None),
                               ('gateway', {}), ('boot', OWNER['boot']), ('start', OWNER['start'])):
            self.stack.enter_context(patch.object(l, method, return_value=result))
        write = os.write
        with patch.object(a.os, 'write', side_effect=lambda fd, raw:write(fd,raw[:9])), \
                self.assertRaisesRegex(l.Hold, '^FIVE_SPENT_WRITE_UNKNOWN$'):
            l.launch(HISTORICAL_RETRY, HISTORICAL_RETRY_TREE, 'test-b','vm',exercise='five-ordinary')
        self.assertEqual((self.spent/'five-ordinary-retry.used').stat().st_size,9)
        with self.assertRaisesRegex(l.Hold, '^FIVE_ALREADY_SPENT$'):
            l.launch(HISTORICAL_RETRY, HISTORICAL_RETRY_TREE, 'test-b','vm',exercise='five-ordinary')
        starts.assert_not_called()
        self.assertEqual(old.read_bytes(), original)

    def census_predecessors(self):
        previous, original = self.retry()
        a.claim(previous, {**OWNER, 'pid': 5432})
        return original, self.spent/'five-ordinary-retry.used'

    def publish_census(self, predecessors, **changes):
        fields = {'version': 3, 'commit': REPAIR, 'tree': REPAIR_TREE,
                  'previousSpendSha256': a._sha(predecessors[0].read_bytes()),
                  'previousRetrySpendSha256': a._sha(predecessors[1].read_bytes()), **changes}
        raw = json.dumps({**self.document(), **fields}).encode()
        self.publish(CENSUS_SLOT, raw=raw)
        return self.read(commit=fields['commit'], tree=fields['tree'])

    def test_census_claim_binds_both_predecessors_for_controller(self):
        predecessors = self.census_predecessors()
        before = [(path.stat().st_ino, path.read_bytes()) for path in predecessors]
        approval = self.publish_census(predecessors)
        self.assertEqual(approval.slot, CENSUS_SLOT)
        marker_path = self.spent/(CENSUS_SLOT+'.used')
        reader, starts = self.mock_launcher(through_claim=True)
        real_sync = os.fsync
        real_claim = a.claim
        synced = []
        claims = []
        def record_sync(fd):
            real_sync(fd)
            synced.append(stat.S_IFMT(os.fstat(fd).st_mode))
        def record_claim(*args):
            claims.append(real_claim(*args))
            return claims[-1]
        def stop_at_birth(**_):
            self.assertTrue(marker_path.exists())
            self.assertEqual(synced, [stat.S_IFREG, stat.S_IFDIR])
            raise OSError('fixture stops before census birth')
        starts.side_effect = stop_at_birth
        with patch.object(a.os, 'fsync', side_effect=record_sync), \
             patch.object(l.os, 'urandom', return_value=bytes.fromhex(OWNER['nonce'])), \
             patch.object(a, 'claim', side_effect=record_claim), \
             self.assertRaisesRegex(OSError, '^fixture stops before census birth$'):
            l.launch(REPAIR, REPAIR_TREE, 'test-b', 'vm', exercise='five-ordinary')
        reader.assert_called_once_with('five-ordinary')
        starts.assert_called_once()
        owner = {**OWNER, 'exercise': 'five-ordinary', 'pid': os.getpid()}
        raw = marker_path.read_bytes()
        claimed, = claims
        receipt, _ = claimed
        self.assertEqual(receipt, {'version': 3, 'commit': REPAIR, 'tree': REPAIR_TREE,
                                  'backend': 'vm', **owner,
                                  'approvalSha256': a._sha(self.main_file(CENSUS_SLOT).read_bytes()),
                                  'inputsSha256': a._sha(a._encode(PINS)),
                                  'previousSpendSha256': a._sha(before[0][1]),
                                  'previousRetrySpendSha256': a._sha(before[1][1])})
        self.assertEqual(raw, a._encode(receipt) + b'\n')
        source = {k: receipt[k] for k in a.SOURCE_FIELDS} | {'harnessOverlay': {}}
        packet = a.creator_packet(claimed, approval, source)
        self.assertEqual(a.require_controller(owner, source,
                                              is_creator_ancestor=lambda pid: pid == owner['pid'],
                                              receive=lambda _: packet), receipt['inputsSha256'])
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in predecessors], before)

    def test_census_main_rejects_wrong_source_pair_and_nonexact_schema(self):
        predecessors = self.census_predecessors()
        approval = self.publish_census(predecessors)
        for commit, tree in ((REPAIR, 'c'*40), ('d'*40, REPAIR_TREE)):
            with self.subTest(commit=commit, tree=tree), self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_MISMATCH$'):
                self.read(commit=commit, tree=tree)
        # The historical commit cannot move into the new slot or authorize a different tree.
        mismatch = {**approval.document, 'commit': HISTORICAL_RETRY}
        legacy = {k: v for k, v in mismatch.items() if k != 'previousRetrySpendSha256'} | {'version': 2}
        self.publish(a.RETRY_SLOT, raw=json.dumps(legacy).encode())
        self.publish(CENSUS_SLOT, raw=json.dumps(mismatch).encode())
        with self.assertRaisesRegex(a.Refusal, '^FIVE_SOURCE$'):
            self.read(commit=HISTORICAL_RETRY, tree=REPAIR_TREE)
        pins = ('previousSpendSha256', 'previousRetrySpendSha256')
        for drop in pins:
            invalid = {k: v for k, v in approval.document.items() if k != drop}
            self.publish(CENSUS_SLOT, raw=json.dumps(invalid).encode())
            with self.subTest(missing=drop), self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_SCHEMA$'):
                self.read(commit=REPAIR, tree=REPAIR_TREE)
        for change in ({'version': 2}, {'version': 3.0}, {'extra': None},
                       {'previousSpendSha256': 'A'*64}, {'previousRetrySpendSha256': ['a'*64]}):
            with self.subTest(change=change), self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_SCHEMA$'):
                self.publish_census(predecessors, **change)
        self.publish(a.INSERT_RETRY_SLOT, raw=json.dumps({**approval.document, 'exercise': 'five-insert',
                     'commit': a.RETRY_INSERT, 'tree': a.RETRY_INSERT_TREE}).encode())
        with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_SCHEMA$'):
            self.read('five-insert', commit=a.RETRY_INSERT, tree=a.RETRY_INSERT_TREE)
        self.publish(a.INSERT_FINAL_SLOT, raw=json.dumps({**approval.document, 'exercise': 'five-insert'}).encode())
        with self.assertRaisesRegex(a.Refusal, '^FIVE_MAIN_MISMATCH$'):
            self.read('five-insert', commit=REPAIR, tree=REPAIR_TREE)
        self.assertEqual(set(self.spent.iterdir()), set(predecessors))

    @contextmanager
    def model_predecessor_damage(self, path, raw=None, mode=0o400):
        # Simulate corruption only in the disposable fixture, never in the live store.
        saved = path.with_suffix('.saved')
        path.rename(saved)
        try:
            if raw is not None:
                path.write_bytes(raw)
                path.chmod(mode)
            yield
        finally:
            saved.replace(path)

    def test_census_missing_or_mutated_either_predecessor_refuses_launcher_and_controller(self):
        predecessors = self.census_predecessors()
        approval = self.publish_census(predecessors)
        prefixes = ('FIVE_PREVIOUS_SPEND', 'FIVE_PREVIOUS_RETRY_SPEND')
        reader, starts = self.mock_launcher()
        marker = self.spent/(CENSUS_SLOT+'.used')

        def reject_launch(code):
            with self.assertRaisesRegex(l.Hold, f'^{code}$'):
                l.launch(REPAIR, REPAIR_TREE, 'test-b', 'vm', exercise='five-ordinary')
            with self.assertRaisesRegex(a.Refusal, f'^{code}$'):
                a.claim(approval, OWNER)
            self.assertFalse(marker.exists())

        def damage_checks(reject):
            for path, prefix in zip(predecessors, prefixes, strict=True):
                old = path.read_bytes()
                changed = a._encode({**json.loads(old), 'nonce': '0'*32}) + b'\n'
                for raw, mode, code in ((None, 0o400, prefix+'_MISSING'),
                                        (changed, 0o400, prefix+'_MISMATCH'),
                                        (old, 0o600, 'FIVE_FILE_TRUST')):
                    with self.subTest(slot=path.name, code=code), self.model_predecessor_damage(path, raw, mode):
                        reject(code)

        damage_checks(reject_launch)
        reader.assert_not_called()
        starts.assert_not_called()
        receipt, _ = a.claim(approval, OWNER)
        source = {k: receipt[k] for k in a.SOURCE_FIELDS} | {'harnessOverlay': {}}
        owner = {**OWNER, 'exercise': 'five-ordinary'}
        work = l.SCRATCH/'test-b-five-aaaabbbb'
        before = marker.read_bytes()

        def reject_controller(code):
            with self.assertRaisesRegex(l.Hold, f'^{code}$'):
                vm.controller(work, 'test-b', 'five-ordinary')
            self.assertEqual(marker.read_bytes(), before)

        with patch.object(l, 'load', side_effect=lambda path: owner if path.name == 'owner.json' else source), \
             patch.object(vm, 'proc_descends', side_effect=lambda _, pid: pid == OWNER['pid']), \
             patch.object(a, 'receive_creator', side_effect=AssertionError('read packet for a damaged chain')), \
             patch.object(vm, 'fence', side_effect=AssertionError('fence after a damaged chain')):
            damage_checks(reject_controller)

    def test_census_repinning_invalid_predecessor_bytes_cannot_bypass_shape_pair_or_lineage(self):
        predecessors = self.census_predecessors()
        for index, path in enumerate(predecessors):
            old = path.read_bytes()
            row = json.loads(old)
            prefix = ('FIVE_PREVIOUS_SPEND', 'FIVE_PREVIOUS_RETRY_SPEND')[index]
            bad = [a._encode(candidate) + b'\n' for candidate in (
                {**row, 'commit': '0'*40}, {**row, 'tree': '0'*40}, {**row, 'version': float(row['version'])},
                {**row, 'pid': True}, {**row, 'start': '0'}, {**row, 'extra': None},
                {key: value for key, value in row.items() if key != 'nonce'},
            )]
            if index == 1:
                bad.extend((a._encode({**row, 'previousSpendSha256': '0'*64}) + b'\n',
                            a._encode({key: value for key, value in row.items() if key != 'previousSpendSha256'}) + b'\n'))
            bad.append(old.rstrip(b'\n'))  # Equivalent JSON, not the canonical stored bytes.
            for raw in bad:
                with self.subTest(slot=path.name, raw=raw), self.model_predecessor_damage(path, raw):
                    approval = self.publish_census(predecessors)
                    with self.assertRaisesRegex(a.Refusal, f'^{prefix}_MISMATCH$'):
                        a.claim(approval, OWNER)
                    self.assertFalse((self.spent/(CENSUS_SLOT+'.used')).exists())
        # A canonically valid, repinned v1 row still has to match the untouched v2 lineage.
        old = predecessors[0].read_bytes()
        changed = a._encode({**json.loads(old), 'nonce': '0'*32}) + b'\n'
        with self.model_predecessor_damage(predecessors[0], changed):
            with self.assertRaisesRegex(a.Refusal, '^FIVE_PREVIOUS_RETRY_SPEND_MISMATCH$'):
                a.claim(self.publish_census(predecessors), OWNER)
        self.assertEqual(set(self.spent.iterdir()), set(predecessors))

    def test_census_exclusive_race_and_fourth_attempt_with_new_pair_and_authorization(self):
        predecessors = self.census_predecessors()
        before = [(path.stat().st_ino, path.read_bytes()) for path in predecessors]
        approval = self.publish_census(predecessors)
        barrier = Barrier(2)
        real_open = os.open

        def open_at_race(name, flags, *args, **kwargs):
            if name == CENSUS_SLOT+'.used' and flags & os.O_EXCL:
                barrier.wait(timeout=5)
            return real_open(name, flags, *args, **kwargs)

        def race(pid):
            try:
                return a.claim(approval, {**OWNER, 'pid': pid})[0]['pid']
            except a.Refusal as exc:
                return str(exc)

        with patch.object(a.os, 'open', side_effect=open_at_race), ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(race, (4567, 9876)))
        self.assertEqual(results.count('FIVE_ALREADY_SPENT'), 1)
        winner, = (pid for pid in results if type(pid) is int)
        marker = self.spent/(CENSUS_SLOT+'.used')
        spent = marker.stat().st_ino, marker.read_bytes()
        self.assertEqual(json.loads(spent[1])['pid'], winner)
        newer_pair = {'commit': 'e'*40, 'tree': 'f'*40}
        new = self.publish_census(predecessors, **newer_pair, inputs={**PINS, 'agent/kit': '1'*64})
        self.assertEqual(new.slot, CENSUS_SLOT)
        self.assertNotEqual(new.sha256, approval.sha256)
        reader, starts = self.mock_launcher()
        with self.assertRaisesRegex(l.Hold, '^FIVE_ALREADY_SPENT$'):
            l.launch(newer_pair['commit'], newer_pair['tree'], 'test-b', 'vm', exercise='five-ordinary')
        with self.assertRaisesRegex(a.Refusal, '^FIVE_ALREADY_SPENT$'):
            a.claim(new, OWNER)
        reader.assert_not_called()
        starts.assert_not_called()
        self.assertEqual((marker.stat().st_ino, marker.read_bytes()), spent)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in predecessors], before)
        self.assertEqual(set(self.spent.iterdir()), {*predecessors, marker})

    def check_census_uncertain_claim(self, fault, code):
        predecessors = self.census_predecessors()
        before = [(path.stat().st_ino, path.read_bytes()) for path in predecessors]
        self.publish_census(predecessors)
        reader, starts = self.mock_launcher(through_claim=True)
        write, sync = os.write, os.fsync

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, 'fixture directory fsync')
            return sync(fd)

        with (patch.object(a.os, 'write', side_effect=lambda fd, raw: write(fd, raw[:9])) if fault == 'write'
              else patch.object(a.os, 'fsync', side_effect=fsync)), self.assertRaisesRegex(l.Hold, f'^{code}$'):
            l.launch(REPAIR, REPAIR_TREE, 'test-b', 'vm', exercise='five-ordinary')
        marker = self.spent/(CENSUS_SLOT+'.used')
        partial = marker.stat().st_ino, marker.read_bytes()
        if fault == 'write':
            self.assertEqual(len(partial[1]), 9)
        else:
            self.assertEqual(json.loads(partial[1])['version'], 3)
        with self.assertRaisesRegex(l.Hold, '^FIVE_ALREADY_SPENT$'):
            l.launch(REPAIR, REPAIR_TREE, 'test-b', 'vm', exercise='five-ordinary')
        reader.assert_called_once_with('five-ordinary')
        starts.assert_not_called()
        self.assertEqual((marker.stat().st_ino, marker.read_bytes()), partial)
        self.assertEqual([(path.stat().st_ino, path.read_bytes()) for path in predecessors], before)

    def test_census_short_write_blocks_birth_and_retains_marker(self):
        self.check_census_uncertain_claim('write', 'FIVE_SPENT_WRITE_UNKNOWN')

    def test_census_directory_fsync_fault_blocks_birth_and_retains_marker(self):
        self.check_census_uncertain_claim('fsync', 'FIVE_SPENT_IO')
