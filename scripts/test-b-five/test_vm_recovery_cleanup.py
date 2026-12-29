"""Recovery-only teardown faults. No VM, database, HTTP or network launches."""
import os
from pathlib import Path
import select
import signal
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import vm_panel as panel
import vm_recovery_panel as recovery
import vm


class InertChild(unittest.TestCase):
    def test_first_fd_close_fault_does_not_skip_other_owned_fds(self):
        child = recovery.NamespaceChild([], None, None, None, None, None, None)
        fds = [os.open(os.devnull, os.O_RDONLY) for _ in range(3)]
        child._ns_fd, child._node_fd, child._wrapper_fd = fds
        actual_close = os.close
        fault = OSError('first close acknowledgement lost')
        calls = []

        def close(fd):
            calls.append(fd)
            actual_close(fd)
            if fd == fds[0]:
                raise fault

        try:
            with patch.object(recovery.os, 'close', close):
                with self.assertRaises(OSError) as caught:
                    child.close()
            self.assertIs(caught.exception, fault)
            self.assertEqual(calls, fds)
            for fd in fds:
                with self.assertRaises(OSError):
                    os.fstat(fd)
        finally:
            for fd in fds:
                if fd not in calls:
                    actual_close(fd)

    def test_real_sigterm_ignoring_child_reaped_after_signal_ack_fault(self):
        source = 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print("ready", flush=True); time.sleep(30)'
        proc = sp.Popen([sys.executable, '-IB', '-c', source], stdout=sp.PIPE,
                        stdin=sp.DEVNULL, env={'LC_ALL': 'C'})
        child = recovery.NamespaceChild([], None, None, None, None, None, None)
        try:
            self.assertTrue(select.select([proc.stdout], [], [], 2)[0])
            self.assertEqual(proc.stdout.readline(), b'ready\n')
            child._proc, child._node_fd = proc, os.pidfd_open(proc.pid)
            real_signal = signal.pidfd_send_signal
            fault = OSError('SIGTERM acknowledgement lost')
            calls = []

            def send(fd, sig):
                calls.append(sig)
                real_signal(fd, sig)
                if sig == signal.SIGTERM:
                    raise fault

            with patch.object(recovery.signal, 'pidfd_send_signal', send), patch.object(recovery, 'scaled', lambda n: n / 20):
                with self.assertRaises(OSError) as caught:
                    child.stop()
            self.assertIs(caught.exception, fault)
            self.assertEqual(calls, [signal.SIGTERM, signal.SIGKILL])
            self.assertEqual(proc.returncode, -signal.SIGKILL)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=2)
            proc.stdout.close()
            child.close()


class PanelProbe(unittest.TestCase):
    def test_first_hold_survives_mongo_terminate_kill_wait_faults(self):
        mongo, redis = Mock(), Mock()
        for child in (mongo, redis):
            child.poll.return_value = None
        redis.terminate.side_effect = lambda: setattr(redis.poll, 'return_value', 0)
        redis.wait.return_value = 0
        mongo.terminate.side_effect = OSError('TERM acknowledgement lost')
        mongo.kill.side_effect = OSError('KILL acknowledgement lost')
        mongo.wait.side_effect = sp.TimeoutExpired('mongo-model', 0)
        attempts = []

        def progress(label):
            attempts.append(label)
            if label == 'REDIS':
                raise RuntimeError('FIVE_RECOVERY_FIXTURE_PRIMARY')

        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as root:
            runtime = Path(root)
            # No real app paths: replace only probe's fixed path constructor and
            # chown at this boundary; the contained filesystem effects are real.
            path = lambda *parts: runtime/'app' if parts == ('/app',) else Path(*parts)
            (runtime/'app').mkdir()
            with patch.object(panel, 'Path', path), patch.object(panel.os, 'geteuid', return_value=0), \
                 patch.object(panel.os, 'chown'), patch.object(panel.sp, 'Popen', side_effect=[mongo, redis]), \
                 patch.object(panel, 'listeners', return_value={}), patch.object(panel, 'scaled', lambda n: n/50):
                with self.assertRaises(panel.Refusal) as caught:
                    panel.probe(runtime, {}, 'a'*32, timeout=1, app=runtime/'app', recovery=True,
                                exercise=lambda _: None, progress=progress)
            self.assertEqual(str(caught.exception), 'FIVE_RECOVERY_FIXTURE_PRIMARY')
            self.assertEqual(caught.exception.waits, {'redis': 0})
            self.assertFalse(caught.exception.disposed)
            redis.terminate.assert_called_once()
            redis.wait.assert_called_once()
            mongo.kill.assert_called_once()
            mongo.wait.assert_called_once()
            self.assertIn('CLEANUP', attempts)
            self.assertCountEqual((runtime/'app').iterdir(), [])

    def test_panel_and_store_waits_share_the_end_and_a_cleanup_only_fault_is_hold(self):
        owner, mongo, redis = Mock(), Mock(), Mock()
        owner.poll.return_value = None
        for child in (mongo, redis):
            child.poll.side_effect = [None, 0, 0]
        redis.wait.return_value = 0
        clock = 100.0

        def close(*, cleanup):
            nonlocal clock
            self.assertEqual(cleanup.left(), 1)
            clock += .5
            return 0

        def first_wait(*, timeout):
            nonlocal clock
            self.assertEqual(timeout, .5)
            clock += timeout
            raise sp.TimeoutExpired('first store model', timeout)

        owner.close.side_effect = close
        mongo.wait.side_effect = first_wait
        waits = {}
        with patch.object(recovery.time, 'monotonic', side_effect=lambda: clock), patch.object(panel, 'listeners', return_value={}):
            result = panel.recovery_cleanup(recovery.Cleanup(101), None,
                        {'panel': owner, 'mongo': mongo, 'redis': redis}, owner, (), waits, Mock())
        self.assertEqual(result, ('FIVE_RECOVERY_CLEANUP_UNKNOWN', False))
        self.assertEqual(waits, {'panel': 0, 'redis': 0})
        redis.wait.assert_called_once_with(timeout=0)


class SandboxDisposal(unittest.TestCase):
    def test_real_cleanup_scope_preserves_body_fault_across_vm_and_fabric_fault(self):
        primary = vm.l.Hold('FIVE_RECOVERY_FIXTURE_PRIMARY')
        vms = [{'role': role, 'proc': Mock(), 'socket': Mock(), 'serial': 'none', 'qmp': 'none'}
               for role in vm.l.ROLES]
        for guest in vms:
            guest['proc'].poll.return_value = None
            guest['proc'].terminate.side_effect = lambda p=guest['proc']: setattr(p.poll, 'return_value', 0)
            guest['proc'].wait.return_value = 0
        vms[0]['proc'].terminate.side_effect = OSError('first TERM')
        vms[0]['proc'].kill.side_effect = OSError('first KILL')
        vms[0]['proc'].wait.side_effect = sp.TimeoutExpired('owned model', 0)
        vms[0]['socket'].close.side_effect = OSError('first socket')
        fabric = Mock()
        fabric.__enter__ = Mock(return_value=fabric)
        fabric.__exit__ = Mock(side_effect=OSError('fabric close'))
        sockets = [guest['socket'] for guest in vms]

        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as root, patch.object(vm, 'WORK', Path(root)/'vm'):
            vm.WORK.mkdir()
            def make_media(suffix):
                roster = {}
                for guest in vms:
                    path = vm.WORK/(guest['role']+suffix)
                    path.touch(exist_ok=False)
                    roster[path] = vm.l.ident(path.lstat())
                return roster

            overlays, seeds = make_media('.qcow2'), make_media('.seed')
            nonce = 'e'*32
            cleanup_end = vm.time.monotonic()  # still perform all zero-time wait attempts
            with self.assertRaises(vm.l.Hold) as caught:
                with vm.recovery_disposal(fabric, vms, overlays, seeds, lambda: False, cleanup_end, nonce=nonce):
                    raise primary
            self.assertIs(caught.exception, primary)
            saved = vm.l.load(vm.WORK/'waits.json')
            self.assertFalse(vm.clean_disposal(saved))
            self.assertNotIn('exit', saved['waits'][vms[0]['role']])
            for path in (*overlays, *seeds):
                self.assertEqual(path.exists(), path.stem == vms[0]['role'])
            for guest in vms[1:]:
                guest['proc'].terminate.assert_called_once()
                guest['proc'].wait.assert_called_once_with(timeout=0)
                self.assertEqual(saved['waits'][guest['role']]['exit'], 0)
            for sock in sockets:
                sock.close.assert_called_once()
            vms[0]['proc'].kill.assert_called_once()
            vms[0]['proc'].wait.assert_called_once_with(timeout=0)
            fabric.__exit__.assert_called_once()
            failure = vm.failure_receipt(Path(root), 'VM_DISPOSAL', [], recovery_nonce=nonce)
            self.assertEqual(failure['error'], str(primary))
            self.assertIn('FIVE_RECOVERY_CLEANUP_UNKNOWN', [row['code'] for row in failure['cleanup']])

    def test_cleanup_only_and_expired_budget_still_attempts_every_fabric_close(self):
        cleanup = recovery.Cleanup(vm.time.monotonic())
        fabric = vm.RecoveryFabric(cleanup, exercise=vm.l.VM_FIVE_RECOVERY)
        sockets = [Mock(), Mock(), Mock()]
        fabric._guest['P'], fabric._guest['R1'], fabric._ports['P'] = sockets
        fault = OSError('close acknowledgement lost')
        sockets[0].close.side_effect = fault
        fabric.close()
        for sock in sockets:
            sock.close.assert_called_once()
        with self.assertRaises(OSError) as caught:
            cleanup.finish()
        self.assertIs(caught.exception, fault)

    def test_controller_keeps_primary_and_closes_real_log_after_kill_wait_fail(self):
        child = Mock()
        child.poll.return_value = None
        child.kill.side_effect = OSError('controller kill acknowledgement lost')
        child.wait.side_effect = sp.TimeoutExpired('original sandbox model', 0)
        groups = Mock(joined={})
        fault = vm.l.Hold('FIVE_RECOVERY_FIXTURE_PRIMARY')
        groups.handle.side_effect = fault
        log, listener = [], Mock()

        def bind(name):
            Path(name).touch(exist_ok=False)

        def spawn(args, **kwargs):
            log.append(kwargs['stdout'])
            return child

        listener.bind.side_effect = bind
        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as root:
            work = Path(root)
            output = work/'vm'
            output.mkdir()
            with patch.object(vm.socket, 'socket', return_value=listener), patch.object(vm, 'fence'), \
                 patch.object(vm.sp, 'Popen', side_effect=spawn), patch.object(vm, 'scaled', lambda n: n/1000):
                with self.assertRaises(vm.l.Hold) as caught:
                    vm.recovery_sandbox(work, output, {}, ['no operator binary'], groups, vm.time.monotonic()+.05, lambda: None)
            self.assertIs(caught.exception, fault)
            self.assertTrue(log[0].closed)
            self.assertFalse((output/vm.PID_SOCKET).exists())
            self.assertFalse((work/'vm-sandbox-wait.json').exists())
            child.kill.assert_called_once()
            child.wait.assert_called_once()
            self.assertLessEqual(child.wait.call_args.kwargs['timeout'], .005)
            listener.close.assert_called_once()
