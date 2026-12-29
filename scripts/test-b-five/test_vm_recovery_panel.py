"""Focused no-VM tests of the P panel restart owner."""
import copy
import os
from pathlib import Path
import shutil
import signal
import subprocess as sp
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, call

from vm_panel import MODE, PanelSession, probe
from vm_recovery_panel import NamespaceChild, RecoveryPanel, Volume, refresh_auth, successor


def pin(n=0):
    return dict(pid=950+n, start=8000+n, namespace=7700+n,
                boot='52cb2ed3-4d6a-42b8-9f4f-59759cd14bd9', data=[2049, 90], lock=[2049, 91])


class RecoveryOwnerModel(unittest.TestCase):
    def make(self):
        child, replacement = Mock(), Mock()
        for c, code in ((child, -signal.SIGKILL), (replacement, 0)):
            c.poll.return_value = None
            c.wait.return_value = code
        child.identity.return_value, replacement.identity.return_value = pin(), pin(1)
        listener = Mock(side_effect=lambda p: '11' if p is child else '12')
        absent = Mock(return_value=True)
        services, health, auth = Mock(), Mock(return_value='12'), Mock()
        open_child = Mock(side_effect=[child, replacement])
        owner = RecoveryPanel(open_child, Mock(), lambda _: 2, listener, absent, services)
        owner.start()
        owner.admit(health, auth)
        return owner, child, replacement, open_child, absent, health, auth

    def test_genuine_contract_and_one_way_transition(self):
        owner, old, new, launch, absent, health, auth = self.make()
        before = owner.pin()
        before['lock'][1] = 99
        self.assertEqual(owner.pin(), pin())
        cut = owner.cut(pin())
        sent, queued = cut.pop('signalNs')
        self.assertLess(sent, queued)
        self.assertEqual(cut, {'old': pin(), 'signal': 9, 'wait': -9})
        old.send.assert_called_once_with(signal.SIGKILL)
        old.wait.assert_called_once()
        absent.assert_called_once()
        self.assertEqual(owner.restart(), pin(1))
        self.assertEqual(owner.pin(), pin(1))
        self.assertEqual(launch.call_count, 2)
        health.assert_called_once()
        auth.assert_called_once()
        owner.complete()
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_CUT_QUOTA$'):
            owner.cut(pin(1))
        new.send.assert_not_called()

    def test_natural_exit_is_not_a_kill(self):
        for natural in (0, 1, -signal.SIGTERM):
            with self.subTest(natural=natural):
                owner, old, _, launch, absent, *_ = self.make()
                old.wait.return_value = natural
                with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_KILL_WAIT$'):
                    owner.cut(pin())
                absent.assert_not_called()
                with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_ORDER$'):
                    owner.restart()
                self.assertEqual(launch.call_count, 1)

    def test_stale_pin_and_old_listener_still_present(self):
        owner, old, _, launch, absent, *_ = self.make()
        bad = pin()
        bad['start'] += 1
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_STALE_PIN$'):
            owner.cut(bad)
        old.send.assert_not_called()
        owner, _, _, launch, absent, *_ = self.make()
        absent.return_value = False
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_OLD_LISTENER$'):
            owner.cut(pin())
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_ORDER$'):
            owner.restart()
        self.assertEqual(launch.call_count, 1)

    def test_generation_controls(self):
        first, second = pin(), pin(1)
        successor(first, second, '11', '12')
        for field in first:
            with self.subTest(field=field):
                wrong = copy.deepcopy(second)
                original = first[field]
                if field in ('pid', 'start', 'namespace'):
                    wrong[field] = original
                elif field == 'boot':
                    wrong[field] = '38afce97-5fb1-4a60-9efc-8c3a05b70218'
                else:
                    wrong[field] = [original[0], original[1]+1]
                with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_[A-Z_]+$'):
                    successor(first, wrong, '11', '12')
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_NEW_LISTENER$'):
            successor(first, second, '11', '11')

    def test_other_thread_has_no_cut_authority(self):
        owner, old, *_ = self.make()
        with ThreadPoolExecutor(max_workers=1) as work:
            with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_OWNER_THREAD$'):
                work.submit(owner.cut, pin()).result(timeout=2)
        old.send.assert_not_called()

    def test_receipt_returned_while_repinning_vetoes_signal(self):
        owner, old, _, launch, *_ = self.make()
        def received():
            raise RuntimeError('FIVE_RECOVERY_FINISHED_BEFORE_CUT')
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_FINISHED_BEFORE_CUT$'):
            owner.cut(pin(), pending=received)
        old.send.assert_not_called()
        self.assertEqual(launch.call_count, 1)
        owner.close()
        old.stop.assert_called_once()

    def test_failed_successor_auth_cannot_complete_or_retry(self):
        owner, old, new, launch, _, _, auth = self.make()
        owner.cut(pin())
        auth.side_effect = RuntimeError('FIVE_RECOVERY_NEW_AUTH')
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_NEW_AUTH$'):
            owner.restart()
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_ORDER$'):
            owner.complete()
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_ORDER$'):
            owner.restart()
        self.assertEqual(launch.call_count, 2)
        owner.close()
        new.stop.assert_called_once()
        old.close.assert_called_once()
        new.close.assert_called_once()

    def test_kill_wait_fault_stays_unknown_and_cleanup_visits_every_retained_generation(self):
        kids = [Mock(), Mock(), Mock()]
        for index, child in enumerate(kids):
            child.identity.return_value = pin(index)
            child.wait.return_value = -signal.SIGKILL
        volume = Mock()
        launch = Mock(side_effect=kids)
        owner = RecoveryPanel(launch, volume, lambda _: 2, lambda child: str(kids.index(child)),
                              lambda: True, lambda: None, cuts=2)
        owner.start()
        healthy = Mock(side_effect=['1', '2'])
        owner.admit(healthy, lambda: None)
        for index in range(2):
            owner.cut(pin(index))
            owner.restart()
        # The failed wait models the separate one-shot kill-unknown branch.
        failed, old, _, failed_open, *_ = self.make()
        old.wait.side_effect = sp.TimeoutExpired('original panel', 0)
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_KILL_UNKNOWN$'):
            failed.cut(pin())
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_ORDER$'):
            failed.restart()
        failed.close()
        old.send.assert_called_once_with(signal.SIGKILL)
        self.assertEqual(failed_open.call_count, 1)

        fault = OSError('stop acknowledgement lost')
        kids[-1].stop.side_effect = fault
        kids[0].close.side_effect = OSError('retired close acknowledgement lost')
        with self.assertRaises(OSError) as caught:
            owner.close()
        self.assertIs(caught.exception, fault)
        for child in kids:
            child.close.assert_called_once()
        volume.close.assert_called_once()
        self.assertEqual(launch.call_count, 3)

    def test_opt_in_requires_an_exercise_before_process_birth(self):
        progress = Mock()
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_SCOPE$'):
            probe(Path('/not-touched'), {}, 'a'*32, app=Path('/app'), recovery=True, progress=progress)
        progress.assert_not_called()

    def test_current_cookie_reauth_does_not_revive_a_poisoned_write_ledger(self):
        session = PanelSession(lambda: 2, 'fixture-cookie', 'old-csrf')
        spent, ops = session._spent, session._operations
        spent.add(('POST', 'mock', b'fake-digest'))
        ops.add('example-operation')
        session._unknown = True
        csrf = 'a'*43
        read = Mock(side_effect=[(401, [], b'{}'), (200, [], b'{"mode":"rebuild"}'),
                                 (200, [], ('{"csrfRequired":true,"csrfToken":"'+csrf+'"}').encode())])
        private = []
        refresh_auth(session, read, MODE, private)
        self.assertEqual(read.call_args_list, [call(MODE), call(MODE, cookie='fixture-cookie'),
                         call('/api/cascade/rebuild/csrf-token', cookie='fixture-cookie')])
        self.assertEqual((session._cookie, session._csrf, private), ('fixture-cookie', csrf, [csrf]))
        self.assertTrue(session._unknown)
        self.assertIs(session._spent, spent)
        self.assertIs(session._operations, ops)
        self.assertEqual(spent, {('POST', 'mock', b'fake-digest')})
        self.assertEqual(ops, {'example-operation'})
        bad = Mock(side_effect=[(401, [], b'{}'), (401, [], b'{}')])
        with self.assertRaisesRegex(RuntimeError, '^FIVE_RECOVERY_NEW_AUTH$'):
            refresh_auth(session, bad, MODE, private)
        self.assertEqual(bad.call_count, 2)
        self.assertEqual((session._csrf, private), (csrf, [csrf]))


class LinuxInertOwner(unittest.TestCase):
    def test_real_unshare_pidfd_wait_and_continuous_ext4_generation(self):
        env = {'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}
        ns = ['--user', '--map-current-user']
        preflight = sp.run(['/usr/bin/unshare', *ns, '--pid', '--fork', '--mount-proc', '--kill-child', '--',
                            '/usr/bin/true'], env=env, capture_output=True, timeout=3)
        if preflight.returncode and b'Operation not permitted' in preflight.stderr:
            self.skipTest('private user/PID/mount namespaces unavailable')
        self.assertEqual(preflight.returncode, 0)
        scratch = os.environ.get('TMPDIR')
        if not scratch:
            self.skipTest('needs explicitly selected owned TMPDIR')
        node = shutil.which('node')
        if node is None:
            self.skipTest('needs the local Node runtime')
        stock = Path(__file__).resolve().parents[2]/'src/services/rebuildDeletePanelLifetime.js'
        script = '''const fs = require('node:fs');
if (process.pid !== 1 || fs.readlinkSync('/proc/self') !== '1') process.exit(17);
require(process.argv[1]).startPanelLifetime(process.argv[2]).then(locked => {
    if (!locked) process.exit(18);
    process.on('SIGTERM', () => process.exit(0));
    setInterval(() => {}, 1000);
    console.log('ready');
});'''
        with tempfile.TemporaryDirectory(prefix='recovery-panel-', dir=scratch) as base:
            app = Path(base)
            data = app/'data'
            data.mkdir()
            volume = Volume(data, os.geteuid())
            children = []
            end = time.monotonic()+12

            def budget(cap):
                left = min(cap, end-time.monotonic())
                self.assertGreater(left, 0)
                return left

            def launch():
                child = NamespaceChild([Path(node).resolve(), '-e', script, stock, data],
                                       app, None, env, b'{}', app/f'child-{len(children)}.log', volume, unshare_user=ns)
                children.append(child)
                return child

            def ready():
                child = children[-1]
                while child.log.read_bytes() != b'ready\n':
                    self.assertIsNone(child.poll())
                    time.sleep(budget(.025))
                return child.pid  # synthetic listener; kernel process and flock are not modeled

            owner = RecoveryPanel(launch, volume, budget, lambda child: child.pid,
                                  lambda: children[-1].poll() == -signal.SIGKILL, lambda: None, cuts=2)
            try:
                owner.start()
                ready()
                owner.admit(ready, lambda: None)
                opening = owner.pin()
                cut = owner.cut(opening)
                sent, queued = cut.pop('signalNs')
                self.assertLess(sent, queued)
                self.assertEqual(cut, {'old': opening, 'signal': 9, 'wait': -9})
                closing = owner.restart()
                self.assertNotEqual(opening['namespace'], closing['namespace'])
                self.assertEqual(opening['lock'], closing['lock'])
                second = owner.cut(closing)
                sent, queued = second.pop('signalNs')
                self.assertLess(sent, queued)
                self.assertEqual(second, {'old': closing, 'signal': 9, 'wait': -9})
                last = owner.restart()
                self.assertEqual(len({opening['namespace'], closing['namespace'], last['namespace']}), 3)
                for key in ('boot', 'data', 'lock'):
                    self.assertEqual(opening[key], last[key])
                owner.complete()
            finally:
                status = owner.close()
            self.assertEqual(status, 0)
            self.assertEqual([child.poll() for child in children], [-9, -9, 0])


if __name__ == '__main__':
    unittest.main()
