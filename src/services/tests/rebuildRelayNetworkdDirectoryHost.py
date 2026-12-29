"""DIRECT networkd directory provenance on an isolated fake filesystem root."""
import errno
import contextlib
import fcntl
import json
import os
from pathlib import Path
import runpy
import signal
import struct
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
HOST = HERE.parent / 'rebuildRelayDirectHost.py'
MODEL = runpy.run_path(str(HERE / 'test_rebuild_relay_foreign_config.py'))
FAULTS = runpy.run_path(str(HERE / 'rebuildRelayDirectCleanupInstallFaults.py'))
TOKEN = 'c' * 32
MARK = 'user.celerity-rebuild-l2tp-created'


@contextlib.contextmanager
def before_dropin(h, cut):
    write = h['write']
    def boundary(path, before, after, **kw):
        if path == h['NETWORKD_PATH'] and after is not None:
            cut()
        return write(path, before, after, **kw)
    with patch.dict(h, write=boundary):
        yield


class Directory(MODEL['ForeignConfig']):
    def setUp(self):
        super().setUp()
        self.folder = self.path(self.h['NETWORKD_DIRS'][0])
        self.dropin = self.path(self.h['NETWORKD_PATH'])
        self.backup = {'backupId': TOKEN}
        self.h['remove_generation'] = self.generation

    def generation(self, path):
        try:
            st = self.path(path).lstat()
        except FileNotFoundError:
            return None
        return [st.st_dev, st.st_ino, st.st_ctime_ns]

    def install(self, *, fresh=True):
        return self.h['ensure_networkd_protection'](self.backup, fresh=fresh)

    def release(self, token=TOKEN):
        self.h['release_networkd_protection'](token, self.h['networkd_protection_owner'](token))
        self.assertFalse(self.dropin.exists())

    def reloaded(self, source=HOST):
        fresh = runpy.run_path(str(source))['main'].__globals__
        fresh.update(directory=self.directory, remove_generation=self.generation)
        self.h = fresh

    def test_created_directory_is_removed_after_exact_dropin(self):
        self.assertFalse(self.folder.exists())
        self.install()
        self.assertTrue(self.dropin.is_file())
        self.reloaded()
        self.release()
        self.assertFalse(self.folder.exists())
        self.release()
        self.assertFalse(self.folder.exists())

    def test_preexisting_directory_is_unchanged(self):
        self.folder.mkdir(mode=0o755)
        before = self.h['directory_pin'](self.folder.stat())
        self.install()
        self.release()
        self.assertEqual(self.h['directory_pin'](self.folder.stat()), before)
        self.assertNotIn(MARK, os.listxattr(self.folder))
        self.assertEqual(list(self.folder.iterdir()), [])

    def test_non_install_repair_cannot_acquire_provenance(self):
        self.install(fresh=False)
        self.release()
        self.assertTrue(self.folder.is_dir())
        self.assertNotIn(MARK, os.listxattr(self.folder))

    def test_foreign_file_is_preserved(self):
        self.install()
        foreign = self.folder / 'foreign.conf'
        foreign.write_bytes(b'# unrelated\n')
        self.release()
        self.assertEqual(foreign.read_bytes(), b'# unrelated\n')
        self.assertEqual(list(self.folder.iterdir()), [foreign])

    def test_mode_and_owner_drift_leave_directory(self):
        self.install()
        self.folder.chmod(0o755 | 0o1000)
        self.release()
        self.assertTrue(self.folder.is_dir())
        self.assertEqual(self.folder.stat().st_mode & 0o7777, 0o1755)
        self.folder.chmod(0o755)
        # The sandbox maps one UID/GID only. Model metadata on the
        # actual directory inode, without modeling files or deletion.
        self.foreign_owner.add(self.folder.stat().st_ino)
        self.release()
        self.assertTrue(self.folder.is_dir())

    def test_replaced_inode_with_copied_proof_is_preserved(self):
        self.install()
        attr = os.getxattr(self.folder, MARK)
        moved = self.folder.with_name('old-directory')
        self.folder.rename(moved)
        self.folder.mkdir(mode=0o755)
        (moved/self.dropin.name).rename(self.dropin)
        os.setxattr(self.folder, MARK, attr)
        self.release()
        self.assertTrue(self.folder.is_dir())
        self.assertTrue(moved.is_dir())
        self.assertNotEqual(self.folder.stat().st_ino, moved.stat().st_ino)

    def test_access_acl_change_without_mode_change_preserves_directory(self):
        self.install()
        pin = self.h['directory_pin'](self.folder.stat())
        # Linux POSIX access ACL with a named-user entry. Its mask is r-x,
        # so fstat still reports the exact original mode, owner and inode.
        acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', tag, perms, uid)
            for tag, perms, uid in ((1, 7, 0xffffffff), (2, 0, os.geteuid()), (4, 5, 0xffffffff),
                                    (16, 5, 0xffffffff), (32, 5, 0xffffffff)))
        os.setxattr(self.folder, 'system.posix_acl_access', acl)
        self.assertEqual(self.h['directory_pin'](self.folder.stat()), pin)
        self.release()
        self.assertTrue(self.folder.is_dir())
        self.assertEqual(os.getxattr(self.folder, 'system.posix_acl_access'), acl)

    def test_unknown_proof_does_not_block_dropin_removal(self):
        self.install()
        os.setxattr(self.folder, MARK, b'invalid proof')
        self.release()
        self.assertTrue(self.folder.is_dir())
        self.assertEqual(os.getxattr(self.folder, MARK), b'invalid proof')

    def test_other_install_id_cannot_remove_proven_empty_directory(self):
        owner = self.install()
        self.h['write'](self.h['NETWORKD_PATH'], self.h['networkd_protection_record'](TOKEN), None, generation=owner)
        self.release('b' * 32)
        self.assertTrue(self.folder.is_dir())
        self.release()
        self.assertFalse(self.folder.exists())

    def test_mkdir_collision_is_not_tagged(self):
        mkdir = os.mkdir
        def competitor(path, mode, *, dir_fd=None):
            mkdir(path, mode, dir_fd=dir_fd)
            if path == self.folder.name:
                raise FileExistsError(errno.EEXIST, 'fixture concurrent mkdir')
        with patch.object(os, 'mkdir', side_effect=competitor):
            self.install()
        self.assertNotIn(MARK, os.listxattr(self.folder))
        self.release()
        self.assertTrue(self.folder.is_dir())

    def test_unavailable_xattrs_leave_directory_without_refusing_install(self):
        with patch.object(os, 'setxattr', side_effect=OSError(errno.EOPNOTSUPP, 'unsupported')):
            self.install()
        self.release()
        self.assertTrue(self.folder.is_dir())

    def kill_at(self, callback, action):
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r)
                def cut():
                    os.write(w, b'cut')
                    os.kill(os.getpid(), signal.SIGKILL)
                with callback(cut):
                    action()
            finally:
                os._exit(2)
        os.close(w)
        try:
            evidence = os.read(r, 8)
        finally:
            os.close(r)
            _, status = os.waitpid(pid, 0)
        self.assertEqual((evidence, os.waitstatus_to_exitcode(status)), (b'cut', -signal.SIGKILL))

    def test_cut_after_mkdir_before_proof_retains_unproved_directory(self):
        self.kill_at(lambda cut: patch.object(os, 'setxattr', side_effect=lambda *_: cut()), self.install)
        self.assertTrue(self.folder.is_dir())
        self.assertFalse(self.dropin.exists())
        self.assertNotIn(MARK, os.listxattr(self.folder))
        original = self.h['directory_pin'](self.folder.stat())
        self.reloaded()
        self.release()
        self.release()
        self.assertEqual(self.h['directory_pin'](self.folder.stat()), original)

    def test_cut_after_durable_proof_before_dropin_recovers_same_as_after_dropin(self):
        self.kill_at(lambda cut: before_dropin(self.h, cut), self.install)
        self.assertTrue(self.folder.is_dir())
        self.assertFalse(self.dropin.exists())
        self.assertTrue(os.getxattr(self.folder, MARK))
        self.reloaded()
        self.release()
        self.release()
        self.assertFalse(self.folder.exists())

    def test_cut_after_unlink_before_rmdir_leaves_repeatable_cleanup(self):
        self.install()
        self.kill_at(lambda cut: patch.object(os, 'rmdir', side_effect=lambda *a, **kw: cut()), self.release)
        self.assertTrue(self.folder.is_dir())
        self.assertFalse(self.dropin.exists())
        self.reloaded()
        self.release()
        self.release()
        self.assertFalse(self.folder.exists())


class JoinedRollback(FAULTS['CleanupInstallFaults']):
    def crash_before_dropin(self, where):
        frame, original = self.plan()
        self.assertFalse(self.path(self.h['NETWORKD_PATH']).parent.exists())
        Directory.kill_at(self, where, lambda: self.run_wire('install', **frame, progress=True))
        self.assertTrue(self.manifest.is_file())
        self.assertTrue(self.fence.is_file())
        self.assertFalse(self.path(self.h['NETWORKD_PATH']).exists())
        return original

    def test_reconcile_install_cut_after_proof_before_dropin(self):
        original = self.crash_before_dropin(lambda cut: before_dropin(self.h, cut))
        self.assertTrue(os.getxattr(self.path(self.h['NETWORKD_DIRS'][0]), MARK))
        self.recover(original)

    def test_reconcile_install_cut_before_proof_keeps_unattributed_directory(self):
        original = self.crash_before_dropin(lambda cut: patch.object(os, 'setxattr', side_effect=lambda *_: cut()))
        folder = self.path(self.h['NETWORKD_DIRS'][0])
        self.assertNotIn(MARK, os.listxattr(folder))
        original[folder.relative_to(self.temp).as_posix()] = (folder.stat().st_mode, 0, 0, None)
        self.recover(original)

    def test_restore_legacy_install_without_directory_proof(self):
        base = os.environ.get('C3_NETWORKD_BASE_HOST')
        if base is None:
            self.skipTest('set C3_NETWORKD_BASE_HOST to the exact predecessor host')
        old = runpy.run_path(base)['main'].__globals__
        folder = self.path(self.h['NETWORKD_DIRS'][0])
        frame, original = self.plan()
        # Run the exact old writer at the changed seam with identical model
        # adapters. The operation writes its own real on-disk manifest.
        with patch.dict(self.h, ensure_networkd_protection=type(old['ensure_networkd_protection'])(
                old['ensure_networkd_protection'].__code__, self.h, argdefs=old['ensure_networkd_protection'].__defaults__)):
            self.h['ensure_networkd_protection'].__kwdefaults__ = old['ensure_networkd_protection'].__kwdefaults__
            self.process_cut(frame, 'restart-progress', [])
        self.assertNotIn(MARK, os.listxattr(folder))
        original[folder.relative_to(self.temp).as_posix()] = (folder.stat().st_mode, 0, 0, None)
        self.recover(original)

    def test_legacy_recovery_reads_manifest_emitted_by_new_install(self):
        base = os.environ.get('C3_NETWORKD_BASE_HOST')
        if base is None:
            self.skipTest('set C3_NETWORKD_BASE_HOST to the exact predecessor host')
        old = runpy.run_path(base)['main'].__globals__
        folder = self.path(self.h['NETWORKD_DIRS'][0])
        frame, original = self.plan()
        self.process_cut(frame, 'restart-progress', [])
        self.assertTrue(os.getxattr(folder, MARK))
        names = ('recovery_manifest', 'release_networkd_protection')
        old_seam = {name: type(old[name])(old[name].__code__, self.h, argdefs=old[name].__defaults__) for name in names}
        original[folder.relative_to(self.temp).as_posix()] = (folder.stat().st_mode, 0, 0, None)
        with patch.dict(self.h, old_seam):
            self.recover(original)
        self.assertTrue(os.getxattr(folder, MARK))
        self.assertFalse(self.path(self.h['NETWORKD_PATH']).exists())


class OrdinaryRollback(FAULTS['CleanupInstallFaults']):
    def ordinary_plan(self):
        h = self.h
        self.put(h['NAMES']['chap'], b'# No foreign accounts\n', 0o640)
        original = self.exact_snapshot()
        code, out, err = self.run_wire('prepare', network=FAULTS['NETWORK'])
        self.assertEqual((code, err), (0, ''))
        frame = dict(network=FAULTS['NETWORK'], backupId=FAULTS['TOKEN'], baseline=json.loads(out)['baseline'])
        main = dict(inbounds=[dict(tag='relay-l2tp-' + FAULTS['NODE'], port=FAULTS['NETWORK']['tproxyPort']),
                              dict(tag='rebuild-relay-ingress', listen='127.0.0.1', port=23456)],
                    outbounds=[], routing={'rules': []})
        frame['files'] = {k: h['b64'](v) for k, v in dict(main=h['encode'](main),
            nft=h['managed_nft_bytes'](FAULTS['NETWORK'], FAULTS['TOKEN']), ike=b'# fixture IKE\n',
            lns=b'# fixture LNS\n', options=b'# fixture options\n', secrets=b'# fixture secrets\n',
            chap=b'# fixture install block\n').items()}
        self.assertEqual(self.run_wire('check', **frame)[0], 0)
        self.assertEqual(self.exact_snapshot(), original)
        return frame, original

    def ordinary_cut_with_dropin(self):
        h = self.h
        folder = self.path(h['NETWORKD_DIRS'][0])
        dropin = self.path(h['NETWORKD_PATH'])
        folder.mkdir(mode=0o755)
        (folder / '99-foreign.conf').write_text('# unrelated\n')
        frame, original = self.ordinary_plan()
        write = h['write']
        @contextlib.contextmanager
        def after_dropin(cut):
            def call(path, before, after, **kw):
                result = write(path, before, after, **kw)
                if path == h['NETWORKD_PATH'] and after is not None:
                    cut()
                return result
            with patch.dict(h, write=call):
                yield
        Directory.kill_at(self, after_dropin, lambda: self.run_wire('install', **frame))
        self.assertTrue(dropin.is_file())
        return frame, original, folder, dropin

    def test_ordinary_explicit_rollback_refuses_pending_package_preparation(self):
        frame, original, _, dropin = self.ordinary_cut_with_dropin()
        marker = self.manifest.parent / self.h['NETWORKD_PRELUDE']
        pending = self.path(self.h['VAULT']) / self.h['PACKAGE_PENDING']
        pending.write_bytes(b'{}\n')
        pending.chmod(0o600)
        before = self.exact_snapshot(), self.manifest.read_bytes(), marker.read_bytes()
        self.assertEqual(self.run_wire('rollback', network=frame['network'], backupId=frame['backupId'],
                                       baseline=frame['baseline']), (75, '', ''))
        self.assertEqual((self.exact_snapshot(), self.manifest.read_bytes(), marker.read_bytes()), before)
        self.assertTrue(dropin.is_file())
        pending.unlink()
        self.recover(original)

    def test_ordinary_recovery_syncs_preexisting_directory_after_dropin_unlink_cut(self):
        self.assert_recover_syncs_after_unlink_cut('reconcile-install')

    def test_ordinary_explicit_rollback_keeps_unknown_after_dropin_unlink_cut(self):
        self.assert_recover_syncs_after_unlink_cut('rollback')

    def assert_recover_syncs_after_unlink_cut(self, action):
        h = self.h
        frame, original, folder, dropin = self.ordinary_cut_with_dropin()
        args = dict(network=FAULTS['NETWORK'], backupId=FAULTS['TOKEN'], nodeId=FAULTS['NODE'], challenge=FAULTS['CHALLENGE'])
        rollback = {k: frame[k] for k in ('network', 'backupId', 'baseline')}
        unlink, fsync = os.unlink, os.fsync
        @contextlib.contextmanager
        def after_unlink(cut):
            def call(name, *, dir_fd=None):
                unlink(name, dir_fd=dir_fd)
                if name == dropin.name:
                    cut()
            with patch.object(os, 'unlink', side_effect=call):
                yield
        Directory.kill_at(self, after_unlink, lambda: self.run_wire('reconcile-install', **args))
        self.assertFalse(dropin.exists())
        self.assertEqual(json.loads(self.manifest.read_bytes())['phase'], 'preparing-native')
        pin = h['directory_pin'](folder.stat())
        attempts = []
        def sync(fd):
            if h['directory_pin'](os.fstat(fd)) == pin:
                attempts.append(pin)
                raise OSError(errno.EIO, 'injected drop-in directory fsync failure')
            fsync(fd)
        with patch.object(os, 'fsync', side_effect=sync):
            self.assertEqual(self.run_wire(action, **(rollback if action == 'rollback' else args)), (75, '', ''))
        self.assertEqual(attempts, [pin])
        self.assertEqual(json.loads(self.manifest.read_bytes())['phase'], 'preparing-native')
        self.recover(original)
        self.assertEqual(h['directory_pin'](folder.stat()), pin)

    def ordinary_cut(self, where):
        frame, original = self.ordinary_plan()
        def under_flock(cut):
            def witness():
                with self.directory(self.h['SYSTEM']) as fd, self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                cut()
            return where(witness)
        Directory.kill_at(self, under_flock, lambda: self.run_wire('install', **frame, progress=True))
        self.assertTrue(self.manifest.is_file())
        self.assertFalse(self.fence.exists())
        folder = self.path(self.h['NETWORKD_PATH']).parent
        self.assertTrue(folder.is_dir())
        return folder, original

    def test_ordinary_recovery_after_proof_before_dropin(self):
        folder, original = self.ordinary_cut(lambda cut: before_dropin(self.h, cut))
        self.assertTrue(os.getxattr(folder, MARK))
        self.assertFalse(self.path(self.h['NETWORKD_PATH']).exists())
        self.recover(original)

    def test_ordinary_recovery_before_proof_preserves_directory(self):
        folder, original = self.ordinary_cut(lambda cut: patch.object(os, 'setxattr', side_effect=lambda *_: cut()))
        self.assertFalse(self.path(self.h['NETWORKD_PATH']).exists())
        self.assertNotIn(MARK, os.listxattr(folder))
        original[folder.relative_to(self.temp).as_posix()] = (folder.stat().st_mode, 0, 0, None)
        self.recover(original)


    def test_ordinary_cut_after_dropin_and_after_terminal_manifest(self):
        write = self.h['write']
        @contextlib.contextmanager
        def after_dropin(cut):
            def call(path, before, after, **kw):
                result = write(path, before, after, **kw)
                if path == self.h['NETWORKD_PATH'] and after is not None:
                    cut()
                return result
            with patch.dict(self.h, write=call):
                yield
        folder, original = self.ordinary_cut(after_dropin)
        self.assertTrue(self.path(self.h['NETWORKD_PATH']).is_file())
        marker = self.manifest.parent / self.h['NETWORKD_PRELUDE']
        self.assertTrue(marker.is_file())
        args = dict(network=FAULTS['NETWORK'], backupId=FAULTS['TOKEN'], nodeId=FAULTS['NODE'], challenge=FAULTS['CHALLENGE'])
        base = os.environ.get('C3_NETWORKD_BASE_HOST')
        if base is not None:
            old = runpy.run_path(base)['main'].__globals__
            old_reconcile = type(old['reconcile_install'])(old['reconcile_install'].__code__, self.h)
            snapshot = self.exact_snapshot()
            with patch.dict(self.h, reconcile_install=old_reconcile):
                self.assertEqual(self.run_wire('reconcile-install', **args), (75, '', ''))
            self.assertEqual(self.exact_snapshot(), snapshot)
        @contextlib.contextmanager
        def before_retire(cut):
            def call(path, before, after, **kw):
                if self.path(path) == marker and after is None:
                    cut()
                return write(path, before, after, **kw)
            with patch.dict(self.h, write=call):
                yield
        Directory.kill_at(self, before_retire, lambda: self.run_wire('reconcile-install', **args))
        self.assertEqual(json.loads(self.manifest.read_bytes())['phase'], 'rolled-back')
        self.assertFalse(folder.exists())
        self.assertTrue(marker.is_file())
        self.recover(original)
        self.assertEqual(self.effects, [])

    def test_ordinary_native_dispatch_has_no_prelude_recovery_authority(self):
        sc = self.h['sc']
        @contextlib.contextmanager
        def on_native_dispatch(cut):
            def call(*args, **kw):
                if args == ('daemon-reload',):
                    cut()
                return sc(*args, **kw)
            with patch.dict(self.h, sc=call):
                yield
        self.ordinary_cut(on_native_dispatch)
        self.assertFalse((self.manifest.parent / self.h['NETWORKD_PRELUDE']).exists())
        before = self.exact_snapshot()
        self.assertEqual(self.run_wire('reconcile-install', network=FAULTS['NETWORK'], backupId=FAULTS['TOKEN'],
                                      nodeId=FAULTS['NODE'], challenge=FAULTS['CHALLENGE']), (75, '', ''))
        self.assertEqual(self.exact_snapshot(), before)
        self.assertEqual(self.effects, [])


def load_tests(loader, _suites, _pattern):
    return unittest.TestSuite(cls(name) for cls in (Directory, JoinedRollback, OrdinaryRollback)
                              for name in vars(cls) if name.startswith('test_'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
