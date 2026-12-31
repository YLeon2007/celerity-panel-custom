"""Recovery cleanup: local child waits and modeled guest I/O only."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import r1_ppp_runner as runner
import vm_fork_ppp as ppp
import vm_guest as guest
from vm_recovery_panel import Cleanup

NONCE = 'a' * 32
ENV = {'LC_ALL': 'C', 'TCG_SLOWDOWN': '1'}
MANIFEST = {'role': 'P', 'files': {k: None for k in guest.RECOVERY_ROSTER}}
IDENTITY = {'nonce': NONCE, 'boot': 'fixture', 'payloadSha256': 'b' * 64}


class BrokenClose:
    def __init__(self, stream):
        self.stream = stream
        self.closes = 0

    def fileno(self):
        return self.stream.fileno()

    def close(self):
        self.closes += 1
        self.stream.close()
        raise OSError('injected after close')


class GuestCleanupTests(unittest.TestCase):
    def worker(self, code, *, group=False):
        child = sp.Popen([sys.executable, '-IBu', '-c', code], env=ENV,
                         stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL,
                         bufsize=0, start_new_session=group)
        def dispose():
            if child.poll() is None:
                child.kill()
            child.wait(timeout=2)
            for stream in (child.stdin, child.stdout):
                if isinstance(stream, BrokenClose):
                    stream = stream.stream
                stream.close()
        self.addCleanup(dispose)
        return child

    def supervise(self, child, send):
        mine, controller = socket.socketpair()
        with mine, controller, mine.makefile('rb', buffering=0) as wire:
            def tell(row):
                send(row)
                if row.startswith(b'PANEL '):
                    controller.sendall(b'POWEROFF\n')
            raw = Path(guest.__file__).with_name('vm_recovery_panel.py').read_bytes()
            with (patch.object(guest, 'activation_args', return_value={'nonce': NONCE, 'budget': 2}),
                  patch.object(guest, 'exercise_source', return_value=(raw, 'pin')),
                  patch.object(guest, 'start_panel', return_value=child),
                  patch.object(guest, 'panel_identity', return_value=IDENTITY)):
                return guest.supervise_panel(wire, tell, b'ACTIVATE fixture', MANIFEST)

    def test_guest_hold_survives_pipe_fault_after_real_worker_wait(self):
        hold = guest.serial_frame('PANEL', {**IDENTITY, 'status': 'HOLD', 'reason': 'FIVE_RECOVERY_FIXTURE',
                                          'waits': {'panel': 0}, 'disposed': True})
        child = self.worker(f'import os; os.write(1, {hold!r})', group=True)
        child.stdout = BrokenClose(child.stdout)
        rows = []
        self.assertEqual(self.supervise(child, rows.append), b'POWEROFF')
        self.assertEqual(rows[-1], hold)
        self.assertEqual(child.returncode, 0)
        self.assertTrue(child.stdin.closed)
        self.assertEqual(child.stdout.closes, 1)

    def test_guest_cleanup_only_refuses_ready_without_erasing_waits(self):
        ready = guest.serial_frame('PANEL', {**IDENTITY, 'status':'READY', 'waits':{'panel':0}, 'disposed':True})
        child = self.worker(f'import os; os.write(1, {ready!r})', group=True)
        child.stdout = BrokenClose(child.stdout)
        rows = []
        self.assertEqual(self.supervise(child, rows.append), b'POWEROFF')
        self.assertEqual(json.loads(rows[-1][6:]), {**IDENTITY, 'reason':'FIVE_RECOVERY_CLEANUP_UNKNOWN',
                                                   'status':'HOLD', 'waits':{'panel':0}, 'disposed':False})
        self.assertTrue(child.stdin.closed)

    def test_guest_lost_worker_wait_never_publishes_terminal(self):
        terminal = guest.serial_frame('PANEL', {**IDENTITY, 'status':'HOLD', 'reason':'FIVE_RECOVERY_FIXTURE',
                                                'waits':{'panel':0}, 'disposed':True})
        child = self.worker(f'import os; os.write(1, {terminal!r})', group=True)
        child.stdout = BrokenClose(child.stdout)
        wait = child.wait
        primary = OSError('injected after real wait')
        def unconfirmed_wait(*args, **kwargs):
            wait(*args, **kwargs)
            raise primary
        rows = []
        with patch.object(child, 'wait', side_effect=unconfirmed_wait):
            with self.assertRaises(OSError) as raised:
                self.supervise(child, rows.append)
        self.assertIs(raised.exception, primary)
        self.assertFalse(any(row.startswith(b'PANEL ') for row in rows))
        self.assertEqual(child.returncode, 0)
        self.assertTrue(child.stdin.closed)
        self.assertEqual(child.stdout.closes, 1)

    def test_guest_primary_survives_sigkill_and_independent_pipe_fault(self):
        phase = guest.serial_frame('PANEL_PHASE '+NONCE+' NETWORK')
        child = self.worker('import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); '
                            f'os.write(1, {phase!r}); time.sleep(30)', group=True)
        child.stdout = BrokenClose(child.stdout)
        primary = RuntimeError('GUEST_SERIAL_WRITE')
        rows = []
        def write(row):
            rows.append(row)
            if row == phase:
                raise primary
        with patch.object(guest, 'PANEL_CANCEL_SECONDS', .01):
            with self.assertRaises(RuntimeError) as raised:
                self.supervise(child, write)
        self.assertIs(raised.exception, primary)
        self.assertEqual(getattr(primary, '__notes__', []), ['Recovery cleanup: guest-panel-stdout'])
        self.assertEqual(child.returncode, -signal.SIGKILL)
        self.assertTrue(child.stdin.closed)
        self.assertEqual(child.stdout.closes, 1)
        self.assertFalse(any(row.startswith(b'PANEL ') for row in rows))

    def test_guest_does_not_wait_past_cleanup_end_for_poweroff(self):
        mine, controller = socket.socketpair()
        with mine, controller, mine.makefile('rb', buffering=0) as wire:
            controller.sendall(b'POWER')
            end = time.monotonic()+.03
            with self.assertRaisesRegex(RuntimeError, 'GUEST_POWEROFF_COMMAND'):
                guest.recovery_poweroff(wire, b'', Cleanup(end))
            self.assertLess(time.monotonic()-end, .5)

    def test_r1_failure_kills_waits_and_closes_both_original_streams(self):
        child = self.worker('import time; time.sleep(30)')
        child.stdout = BrokenClose(child.stdout)
        primary = RuntimeError('FIVE_RECOVERY_FIXTURE')
        cleanup = Cleanup(time.monotonic() + 1)
        with (patch.object(runner, 'ssh_command', return_value=['fixture']),
              patch.object(runner.sp, 'Popen', return_value=child),
              patch.object(runner.Checkpoints, '_checkpoint', return_value=None)):
            with self.assertRaises(RuntimeError) as raised:
                with runner.window(lambda: None, b'', '', boot='', dmi='', labels=('mark',), cleanup=cleanup):
                    raise primary
        self.assertIs(raised.exception, primary)
        self.assertEqual(child.returncode, -signal.SIGKILL)
        self.assertTrue(child.stdin.closed)
        self.assertEqual(child.stdout.closes, 1)
        self.assertTrue(any(label == 'r1-stdout' for label, _ in cleanup.errors))

    def test_r1_original_wait_without_eof_does_not_publish_close(self):
        rd, wr = os.pipe()
        with os.fdopen(wr, 'wb', buffering=0), os.fdopen(rd, 'rb', buffering=0) as reading:
            child = self.worker('pass')
            child.stdout.close()
            child.stdout = reading  # silent writer is held open by this fixture
            end = time.monotonic()+.2
            session = runner.Checkpoints(child, lambda: None, NONCE, 'boot', 'dmi', 'ppp0', end, ('mark',), '')
            session._rows = [{'label':'opening'}, {'label':'mark'}]
            with patch.object(session, '_checkpoint'):
                with self.assertRaisesRegex(runner.ppp.Hold, 'PPP_SSH_EXIT'):
                    session.close(cleanup=Cleanup(end))
            self.assertEqual(child.returncode, 0)
            self.assertIsNone(session._exit)
            self.assertLess(time.monotonic()-end, .5)

    def test_lac_unit_stops_share_end_even_when_first_stop_fails(self):
        cleanup = Cleanup(time.monotonic() + 1)
        primary = RuntimeError('FIVE_RECOVERY_FIXTURE')
        visits = []
        def stop(unit, identity):
            visits.append((unit, identity, cleanup.end))
            if unit == ppp.XL_UNIT:
                raise OSError('stop observation lost')
        with self.assertRaises(RuntimeError) as raised:
            with ppp._lac_unwind(stop, lambda _: None, lambda _: {}, None, recovery_cleanup=cleanup) as own:
                own(ppp.IPSEC_UNIT, 1)
                own(ppp.XL_UNIT, 2)
                raise primary
        self.assertIs(raised.exception, primary)
        self.assertEqual(visits, [(ppp.XL_UNIT, 2, cleanup.end), (ppp.IPSEC_UNIT, 1, cleanup.end)])
        self.assertTrue(cleanup.errors)

    def test_lac_command_timeout_reaps_original_child_within_same_end(self):
        argv = (sys.executable, '-IBu', '-c', 'import time; time.sleep(30)')
        end = time.monotonic()+.3
        cleanup = Cleanup(end)
        children = []
        spawn = sp.Popen
        def dispose(child):
            if child.poll() is None:
                child.kill()
            child.wait(timeout=1)
            child.stdout.close()
        def start(*args, **options):
            child = spawn(*args, **options)
            children.append(child)
            self.addCleanup(dispose, child)
            return child
        with patch.object(ppp.sp, 'Popen', side_effect=start):
            with self.assertRaisesRegex(ppp.Hold, 'FORK_PPP_NATIVE_WAIT'):
                ppp._native(end+1, 1, *argv, env=ENV, cleanup=cleanup)
            with self.assertRaisesRegex(ppp.Hold, 'FORK_PPP_DEADLINE'):
                ppp._native(end+1, 1, *argv, env=ENV, cleanup=Cleanup(time.monotonic()))
        child, = children
        self.assertEqual(child.returncode, -signal.SIGKILL)
        self.assertTrue(child.stdout.closed)
        self.assertFalse(cleanup.errors)
        self.assertLess(time.monotonic()-end, .5)

    def test_partial_dial_retires_proved_ipsec_before_reporting_original_failure(self):
        primary = ppp.Hold('FORK_PPP_NATIVE_WAIT')
        observed = []
        with tempfile.TemporaryDirectory() as root:
            work, config = Path(root)/'work', Path(root)/'ipsec'
            end = time.monotonic()+10
            cleanup = Cleanup(end)
            def stage(_cfg, *, cleanup, owned):
                config.write_bytes(b'synthetic')
                owned[config] = config.lstat()
            def remove(path, identity):
                self.assertTrue(os.path.samestat(path.lstat(), identity))
                path.unlink()
            def native(_deadline, _cap, *args):
                if '--unit='+ppp.XL_UNIT in args:
                    raise primary  # dispatch may have reached systemd; no owned invocation
                return b''
            def stop(unit, _identity, defer, _private, *, cutoff, observe_stopped, cleanup):
                self.assertEqual((unit, cutoff, cleanup.end), (ppp.IPSEC_UNIT, end, end))
                observe_stopped(unit)
                defer('fixture-pin', b'fixture-evidence')
                observed.append('stop')
            def retain(_pin, _raw):
                self.assertFalse(config.exists())
                self.assertTrue(work.is_dir())
                observed.append('retain')
                raise OSError('report refused after local disposal')
            identity = ('a'*32, 8, '/system.slice/'+ppp.IPSEC_UNIT)
            with (patch.object(ppp, 'WORK', work), patch.object(ppp.stock, 'guest_identity'),
                  patch.object(ppp, '_p_device'), patch.object(ppp, '_lac_pins'), patch.object(ppp, '_p_routes'),
                  patch.object(ppp, '_stage_lac_ipsec', side_effect=stage), patch.object(ppp, '_remove_lac_file', side_effect=remove),
                  patch.object(ppp, '_inactive', return_value=True), patch.object(ppp.os.path, 'lexists', return_value=False),
                  patch.object(ppp, '_native', side_effect=native), patch.object(ppp, '_service'),
                  patch.object(ppp, '_invocation', return_value=identity), patch.object(ppp, '_wait', return_value=True),
                  patch.object(ppp, '_stop_lac_unit', side_effect=stop),
                  patch.object(ppp, '_lac_start_diagnostic', side_effect=AssertionError('diagnostic before stop'))):
                with self.assertRaises(ppp.Hold) as raised:
                    with ppp._recovery_cleanup_boundary(cleanup), ppp._dial(SimpleNamespace(p_boot='p',p_dmi='p'),
                            lambda: None, end, 'e'*32, 'f'*32, '10.255.40.11', '10.255.40.1',
                            lambda row: observed.append(row['kind']), retain, insertion=True, cleanup=cleanup):
                        self.fail('unproved XL start opened the caller')
            self.assertIs(raised.exception, primary)
            self.assertEqual(observed[-3:], ['stop','retain','retain'])
            self.assertTrue(work.is_dir())
            self.assertFalse(config.exists())
            self.assertNotIn('fork-ppp-lac-closed', observed)
            self.assertEqual([name for name, _ in cleanup.errors], ['lac-work-retained','lac-evidence','lac-evidence'])

    def test_lac_only_unproved_unit_retains_its_dependent_paths(self):
        for unknown in (ppp.XL_UNIT, ppp.IPSEC_UNIT):
            with self.subTest(unknown=unknown), tempfile.TemporaryDirectory() as root:
                work = Path(root)/'work'
                work.mkdir()
                names = {Path(root)/str(n):object() for n in range(2)}
                attempted = set(ppp.SERVICES)
                cleanup = Cleanup(time.monotonic())  # no further native reads are allowed
                called = []
                def remove(path, identity):
                    called.append((path, identity))
                    if path == list(names)[-1]:
                        raise OSError('independent unlink failed')
                with (patch.object(ppp, 'WORK', work), patch.object(ppp, '_remove_lac_file', side_effect=remove),
                      patch.object(ppp, '_native', side_effect=AssertionError('native cleanup after expiry'))):
                    ppp._dispose_recovery_lac(cleanup, attempted, attempted-{unknown}, names, work.lstat(), {})
                self.assertTrue(work.is_dir())
                self.assertEqual(called, list(reversed(tuple(names.items()))) if unknown == ppp.XL_UNIT else [])
                self.assertIn('lac-work-retained', [name for name, _ in cleanup.errors])


if __name__ == '__main__':
    unittest.main()
