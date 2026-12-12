"""Scoped STOP and rollback over real pipes, flock and files with modeled host authority."""
import base64
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import rebuildTransitMainHost as host
import rebuildTransitMainReceiver as receiver
import rebuildTransitMainRuntime as runtime
from rebuildTransitMainSession import HostMainFlock, RUNTIME, STOP
from rebuildTransitMainWindow import UNIT, XRAY, WindowError, read_agent_config
from rebuildTransitMainRuntimeHost import large_named_profile
import rebuildTransitMainSessionHost as model
import rebuildTransitMainWireHost as stock
from rebuildTransitMainWireHost import compact, digest, target


IDENTITY = dict(scope='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
                operationId='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                fenceId='cccccccc-cccc-4ccc-8ccc-cccccccccccc', planDigest='d' * 64, nodeId='e' * 24)
BRIDGE_UNIT = 'xray-bridge.service'
NO_EFFECT = 'REBUILD_MAIN_STOP_NO_EFFECT'
ROLLBACK_STEP = 'listeners-1'
ROLLBACK_TARGET = model.config('b', [{'id': 'initial'}])
START_USER = {'id': 'initial', 'email': 'initial@example.invalid'}


def before_sha(read):
    br = read['bridge']
    return digest(compact(['rebuild-main-stop-before-v1',
                           [digest(base64.b64decode(read['data'])), read['metadata'], read['generation'], read['xray']],
                           [br['sha256'], br['metadata'], br['generation'], br['invocationId']], read['agent']]))


def receipt(before, step='step-1', direction='forward'):
    binding = digest(compact(['rebuild-main-stop-no-effect-v1', *IDENTITY.values(), step, direction, before]))
    return {'ok': False, 'reason': NO_EFFECT, 'bindingSha256': binding}


def replace(path, data=None):
    stage = path.with_name('independent-agent-stage')
    stage.write_bytes(path.read_bytes() if data is None else data)
    stage.chmod(path.stat().st_mode & 0o777)
    stage.replace(path)


def fixture(root, fault, rollback=False, rollback_bootstrap=None):
    preview = fault.startswith('preview:')
    if preview:
        fault = fault.removeprefix('preview:')
    main, bridge, cgroup, lock = (root / name for name in ('MAIN', 'BRIDGE', 'slice', 'lock'))
    manager = model.System(cgroup)
    start_only = rollback_bootstrap == 'start-only'
    scoped_inverse = rollback_bootstrap == 'scoped-inverse' or (
        isinstance(rollback_bootstrap, dict) and 'scopedStop' in rollback_bootstrap)
    agent_config, store = root / 'agent.json', root / 'users.json'
    monotonic = time.monotonic
    def clock():
        return monotonic() + manager.now if start_only else monotonic()

    if fault == 'readiness-deadline':
        manager.terminal_time = 31
    if rollback and not scoped_inverse and fault != 'already-active':
        manager.active = False
        manager.xray_generation = 2  # The interrupted forward Xray restart already joined.
        if fault != 'populated':
            manager.events.unlink()
            manager.cg.rmdir()
    bridge_inv = 'd' * 32
    armed = False
    started = None
    trace = root / 'trace'

    def record(event):
        with trace.open('a') as stream:
            stream.write(event + '\n')

    def exchange(args, data, *, timeout, limit, end):
        nonlocal bridge_inv, armed, started
        assert data == b'' and timeout > 0
        if args == host._ACTIVE_SHOW:
            active = {XRAY: f'{manager.xray_generation + 300:032x}'}
            if fault not in ('inactive-bridge', 'scoped-journal-error'):
                active[BRIDGE_UNIT] = 'e' * 32 if (root / 'runtime-drift').exists() else bridge_inv
            if manager.active:
                active[UNIT] = manager.inv
            return '\n'.join(f'Id={name}\nLoadState=loaded\nActiveState=active\nInvocationID={inv}\n'
                             for name, inv in active.items()).encode()
        if args == host._JOBS:
            if start_only and (root / 'start').exists() and not armed:
                armed = True
                if fault == 'late-start-main':
                    replace(main)
                if fault == 'late-start-xray':
                    manager.xray_generation += 1
                if fault == 'late-store':
                    replace(store)
                if fault == 'pending-start-job':
                    return b'1 cc-agent.service start waiting\n'
            if fault.startswith('late-') and (root / 'stop').exists() and not armed:
                armed = True
                record('manager-preflight')
                if fault == 'late-main-generation':
                    while not (root / 'continue').exists() and time.monotonic() < end:
                        time.sleep(0.005)
                    assert (root / 'continue').exists()
                elif fault == 'late-main-roster':
                    replace(main, model.config(users=[{'id': 'background'}]))
                elif fault == 'late-bridge-generation':
                    replace(bridge)
            return b''
        if args == STOP:
            record('stop')
            result = manager(list(args), timeout)
            manager.events.unlink()
            manager.cg.rmdir()
            if fault == 'shutdown-flush':
                replace(main, model.config(users=[{'id': 'drained'}]))
            if fault == 'shutdown-same-bytes':
                replace(main)
            if fault == 'shutdown-bridge':
                replace(bridge)
            if fault == 'stop-reply-loss':
                while not (root / 'continue').exists() and time.monotonic() < end:
                    time.sleep(0.005)
            if fault == 'stop-child-error':
                raise subprocess.SubprocessError('modeled loss after dispatch')
            return result.encode()
        if args in (host.RESTART, host.START):
            record(args[1])
            if args == host.RESTART:
                manager.xray_generation += 1
                return b''
            if start_only:
                started = clock()
                assert end <= started + 30
                assert timeout <= 15
                if fault == 'readiness-deadline':
                    manager.now += 12  # Spend part of the single readiness budget in systemctl.
            manager.cg.mkdir()
            if fault == 'start-reply-loss':
                manager(list(args), timeout)
                raise subprocess.SubprocessError('modeled loss after dispatch')
            if fault == 'startup-rewrite':
                replace(main)
        if fault == 'scoped-journal-error' and manager.generation > 1 and args[0] == '/usr/bin/journalctl':
            raise subprocess.SubprocessError('fixture-private')
        if start_only and args[0] == '/usr/bin/journalctl':
            assert started is not None and end <= started + 30 and clock() < end
        return manager(list(args), timeout).encode()

    original = host.HostMainSession

    def sleep(seconds):
        if manager.active and manager.generation > 1:
            manager.sleep(seconds)
        else:
            time.sleep(seconds)

    def session(*args, **kw):
        obj = original(*args, **kw, main=main, cgroup_root=cgroup, clock=clock)
        # The MAIN birth delay uses real time. Polling the successor's journal advances the model.
        obj._window._sleep = sleep
        if fault == 'dispose':
            close = obj._close
            def lose_close(error):
                close(error)
                record('step-disposed')
                raise OSError('modeled cleanup acknowledgement loss')
            obj._close = lose_close
        return obj

    bootstrap: dict[str, object] = dict(machineId=None, managed=['vless-in'], direct=None,
                                       routes=[dict(inboundTag='vless-in', network='tcp', targetPort=443,
                                                    outboundTag='selected', targetIP='127.0.0.1')])
    if fault == 'runtime-plan':
        bootstrap['managed'] = ['vless-in', 'extra']
        bootstrap['routes'] = [dict(inboundTag=tag, network='tcp', targetPort=443, outboundTag='blocked',
                                    targetIP='127.0.0.1') for tag in ('vless-in', 'extra')]
    if start_only:
        agent_config.write_bytes(b'{"inbounds":[{"tag":"vless-in","flow":""}]}')
        users = [{'id': 'other', 'email': START_USER['email']}] if fault == 'wrong-store' else [START_USER]
        store.write_bytes(compact({'users': users, 'lastSync': '2026-12-10T12:00:00Z'}))
        sha = digest(main.read_bytes()) if fault != 'wrong-current' else '0' * 64
        row = dict(stepId=ROLLBACK_STEP, currentSha256=sha, targetSha256=sha, startOnly=True)
        if fault == 'other-target':
            row['targetSha256'] = '1' * 64
        if fault == 'false-flag':
            row['startOnly'] = False
        if fault == 'extra-field':
            row['extra'] = True
        bootstrap.update(rollbackOnly=True, rollbackSteps=[row])
    elif rollback_bootstrap == 'scoped-inverse':
        bootstrap.update(scopedStop=IDENTITY, rollbackOnly=True, rollbackSteps=[dict(stepId='step-1',
                         currentSha256=digest(main.read_bytes()), targetSha256=digest(ROLLBACK_TARGET))])
    elif rollback_bootstrap is not None:
        assert rollback
        bootstrap = rollback_bootstrap
    elif rollback:
        bootstrap.update(rollbackOnly=True, rollbackSteps=[dict(stepId=ROLLBACK_STEP,
                         currentSha256='0' * 64 if fault == 'wrong-current' else digest(main.read_bytes()),
                         targetSha256=digest(ROLLBACK_TARGET))])
    else:
        bootstrap['scopedStop'] = IDENTITY
    if preview:
        bootstrap['previewOnly'] = True
    with contextlib.ExitStack() as stack:
        def check(authority):
            authority.flock.check()
            if start_only and authority.pin is None:
                authority.pin = (None, None, trusted_file(agent_config, 65536)[1], None)
            return True

        def trusted_file(path, limit):
            assert path in (agent_config, store)
            image = read_agent_config(path)
            assert len(image.data) <= limit
            return image.data, (image.generation, image.metadata)

        if start_only:
            stack.enter_context(patch.object(time, 'monotonic', clock))
            stack.enter_context(patch.object(receiver, '_AGENT_CONFIG', agent_config))
            stack.enter_context(patch.object(receiver, '_AGENT_USERS', store))
            stack.enter_context(patch.object(receiver, '_trusted_file', trusted_file))
            pidfd_open = os.pidfd_open
            def open_xray(pid):
                assert pid == 502  # The unit PID is modeled; the pidfd is real.
                return pidfd_open(os.getpid())
            stack.enter_context(patch.object(os, 'pidfd_open', open_xray))
        stack.enter_context(patch.object(host, 'DIRECT_LOCK', lock))
        stack.enter_context(patch.object(host, 'BRIDGE_CONFIG', bridge, create=True))
        stack.enter_context(patch.object(host, '_exchange', exchange))
        if fault == 'runtime-plan':
            # The stock runtime reader rejects the fixture before native I/O.
            def no_native(*_a, **_kw):
                raise AssertionError('unexpected native proof launch')
            stack.enter_context(patch.object(runtime, '_exchange', no_native))
        else:
            def observer(*_):
                if fault == 'runtime-unknown-check':
                    raise WindowError(RUNTIME, check_id='fixture-private')
                if fault == 'runtime-wrong-reason':
                    raise WindowError('REBUILD_AGENT_RECONCILE_UNPROVED', check_id='runtime-plan')
                return True
            stack.enter_context(patch.object(host, 'MainRuntimeObserver', lambda *a, **k: observer))
        stack.enter_context(patch.object(host, 'HostMainSession', session))
        stack.enter_context(patch.object(receiver, 'HostMainFlock', lambda: HostMainFlock(lock)))
        stack.enter_context(patch.object(receiver._Authority, 'check', check))
        def scope(self, deadline, *, active=False):
            if fault == 'hold-lost' and (root / 'stop').exists():
                return False
            return self.check()
        if rollback and not scoped_inverse:
            def verify_manager_scope(end):
                host._require_idle(end)
                return host._unit(end, UNIT, host.PROPERTIES)

            def observe_window(run):
                return receiver_window(run, main=main, cgroup_root=cgroup)

            receiver_window = receiver.AgentWindow
            stack.enter_context(patch.object(receiver, 'AgentWindow', observe_window))
            stack.enter_context(patch.object(receiver, 'verify_manager_scope', verify_manager_scope))
            stack.enter_context(patch.object(receiver._Authority, '_loaded_agent', lambda *_: None))
        else:
            stack.enter_context(patch.object(receiver._Authority, 'scope', scope))
        return receiver.serve(bootstrap, b'\x7fELFmodeled', None, deadline=clock() + (60 if start_only else 8))


class GuardedStop(unittest.TestCase):
    # Reuse the exact raw-pipe client and independent flock contender from the
    # stock wire fixture without inheriting its unittest methods.
    reply, write, send, ok, finish, trace, assert_lock, publication = (
        stock.Wire.reply, stock.Wire.write, stock.Wire.send, stock.Wire.ok, stock.Wire.finish,
        stock.Wire.trace, stock.Wire.assert_lock, stock.Wire.publication)

    def open(self, fault='', *, rollback=False, expect_hold=True, start_only=False, scoped_inverse=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.main, self.bridge, self.lock = (self.root / name for name in ('MAIN', 'BRIDGE', 'lock'))
        self.lock.mkdir()
        (self.root / 'slice').mkdir()
        self.original = (compact(large_named_profile()) if fault in ('runtime-plan', 'preview:runtime-plan')
                         else model.config(users=[START_USER if start_only else {'id': 'initial'}])) + b'\n'
        self.main.write_bytes(self.original)
        self.main.chmod(0o640)
        self.bridge.write_bytes(b'{"inbounds":[]}\n')
        mode = ['rollback', 'start-only'] if start_only else ['rollback'] if rollback else []
        if scoped_inverse:
            mode = ['rollback', 'scoped-inverse']
        self.child = child = subprocess.Popen([sys.executable, '-B', __file__, '--fixture', str(self.root), fault, *mode],
                                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        assert child.stdin is not None and child.stdout is not None and child.stderr is not None
        self.input, self.output, self.errors = streams = child.stdin, child.stdout, child.stderr
        self.pending = bytearray()
        def cleanup():
            if child.poll() is None:
                child.kill()
            child.wait(timeout=8)
            for stream in streams:
                stream.close()
        self.addCleanup(cleanup)
        if expect_hold:
            self.ok('hold')
            self.assert_lock(True)

    def read(self, step='step-1', direction='forward'):
        read = self.ok('read', stepId=step, direction=direction)
        self.assertEqual(set(read), {'data', 'metadata', 'generation', 'xray', 'bridge', 'agent'})
        self.assertEqual(set(read['bridge']), {'sha256', 'metadata', 'generation', 'invocationId'})
        self.assertEqual(read['bridge']['sha256'], digest(self.bridge.read_bytes()))
        return before_sha(read), read

    def release(self):
        self.ok('release')
        self.assert_lock(True)
        self.finish(0)

    def wait_trace(self, event):
        end = time.monotonic() + 2
        while event not in self.trace() and time.monotonic() < end:
            time.sleep(0.005)
        self.assertIn(event, self.trace())

    def test_original_pair_can_stop_and_capture_exact_without_merging(self):
        self.open('inactive-bridge')
        before, read = self.read()
        self.assertIsNone(read['bridge']['invocationId'])
        self.assertEqual(base64.b64decode(read['data']), self.original)
        self.assertIsNone(self.ok('stop', beforeSha256=before))
        candidate = model.config('b', [{'id': 'initial'}]) + b' \n'
        result = self.ok('capture', target=target(candidate))
        self.assertEqual(result['before'], {key: read[key] for key in ('data', 'metadata', 'generation')})
        self.assertEqual(result['desired'], target(candidate))
        self.assertEqual(self.ok('publish', **self.publication(result))['data'], target(candidate))
        self.ok('restart')
        self.ok('start')
        self.assertEqual(self.ok('reconcile'), self.ok('verify'))
        self.release()
        self.assertEqual(self.trace(), ['stop', 'restart', 'start'])

    def test_drift_at_last_manager_preflight_is_a_bound_no_effect(self):
        for fault in ('late-main-generation', 'late-main-roster', 'late-bridge-generation'):
            with self.subTest(fault=fault):
                self.open(fault)
                before, _ = self.read(direction='rollback')
                (self.root / 'stop').touch()
                self.write(compact(dict(action='stop', beforeSha256=before)) + b'\n')
                if fault == 'late-main-generation':
                    self.wait_trace('manager-preflight')
                    self.assert_lock(True)
                    orig_ino = self.main.stat().st_ino
                    replace(self.main)  # independent parent ignores the native flock
                    self.assertNotEqual(self.main.stat().st_ino, orig_ino)
                    self.assertEqual(self.main.read_bytes(), self.original)
                    (self.root / 'continue').touch()
                self.assertEqual(self.reply(), receipt(before, direction='rollback'))
                self.assertEqual(self.trace(), ['manager-preflight'])
                self.assert_lock(True)
                self.ok('check')
                self.release()

    def test_scoped_inverse_requires_guarded_stop_and_publishes_original_preimage(self):
        self.open(scoped_inverse=True)
        before, _ = self.read(direction='rollback')
        self.ok('stop', beforeSha256=before)
        capture = self.ok('capture', target=target(ROLLBACK_TARGET))
        self.assertEqual(capture['desired'], target(ROLLBACK_TARGET))
        self.assertEqual(self.ok('publish', **self.publication(capture))['data'], target(ROLLBACK_TARGET))
        self.ok('restart')
        self.ok('start')
        self.assertEqual(self.ok('reconcile'), self.ok('verify'))
        self.release()
        self.assertEqual(self.main.read_bytes(), ROLLBACK_TARGET)
        self.assertEqual(self.trace(), ['stop', 'restart', 'start'])

    def test_runtime_generation_drift_refuses_before_stop(self):
        self.open()
        before, read = self.read()
        self.assertEqual(read['bridge']['invocationId'], 'd' * 32)
        (self.root / 'runtime-drift').touch()
        self.assertEqual(self.send('stop', beforeSha256=before), receipt(before))
        self.assertEqual(self.trace(), [])
        self.release()

    def test_preview_checks_guarded_baseline_without_allowing_a_writer(self):
        self.open('preview:runtime-plan', expect_hold=False)
        self.assertEqual(self.send('hold'), {'ok': False, 'reason': RUNTIME, 'checkId': 'runtime-plan-size'})
        self.finish(1)
        self.assertEqual(self.trace(), [])
        self.assertEqual(self.main.read_bytes(), self.original)
        self.open('preview:inactive-bridge')
        self.release()
        self.assertEqual(self.trace(), [])
        for action, fields in [('read', dict(stepId='step-1', direction='forward')), ('stop', dict(beforeSha256='1' * 64))]:
            self.open('preview:inactive-bridge')
            self.assertIs(self.send(action, **fields)['ok'], False)
            self.finish(1)
            self.assertEqual(self.trace(), [])
            self.assertEqual(self.main.read_bytes(), self.original)

    def test_scoped_read_runtime_refusal_has_only_reason_and_allowed_check(self):
        for fault, expected in (
            ('runtime-plan', {'reason': RUNTIME, 'checkId': 'runtime-plan-size'}),
            ('runtime-unknown-check', {'reason': RUNTIME}),
            ('runtime-wrong-reason', {'reason': 'REBUILD_AGENT_RECONCILE_UNPROVED'}),
        ):
            with self.subTest(fault=fault):
                self.open(fault)
                before = self.main.stat()
                self.assertEqual(self.send('read', stepId='step-1', direction='forward'), {'ok': False, **expected})
                self.finish(1)
                self.assertEqual(self.trace(), [])
                self.assertEqual(self.main.read_bytes(), self.original)
                after = self.main.stat()
                self.assertEqual((after.st_dev, after.st_ino, after.st_ctime_ns),
                                 (before.st_dev, before.st_ino, before.st_ctime_ns))

    def test_unguarded_stop_frame_has_no_certificate(self):
        self.open()
        self.read()
        self.assertEqual(self.send('stop'), {'ok': False, 'reason': 'REBUILD_MAIN_WIRE_REQUEST'})
        self.assertEqual(self.trace(), [])
        self.finish(1)

    def test_wrong_before_is_bound_and_cannot_reuse_the_same_step(self):
        self.open()
        self.read()
        wrong = '0' * 64
        self.assertEqual(self.send('stop', beforeSha256=wrong), receipt(wrong))
        self.assertEqual(self.trace(), [])
        reply = self.send('read', stepId='step-1', direction='forward')
        self.assertFalse(reply['ok'])
        self.assertNotIn('bindingSha256', reply)
        self.finish(1)

    def test_lost_disposal_or_authority_is_never_a_bound_refusal(self):
        for fault in ('dispose', 'hold-lost'):
            with self.subTest(fault=fault):
                self.open(fault)
                self.read()
                (self.root / 'stop').touch()
                reply = self.send('stop', beforeSha256='0' * 64)
                self.assertFalse(reply['ok'])
                self.assertNotIn('bindingSha256', reply)
                self.assertNotIn('stop', self.trace())
                self.finish(1)

    def test_after_stop_never_adopts_new_preimage_or_managed_roster(self):
        for fault in ('shutdown-flush', 'shutdown-same-bytes', 'shutdown-bridge', 'wrong-target-roster'):
            with self.subTest(fault=fault):
                self.open(fault)
                before, _ = self.read()
                self.ok('stop', beforeSha256=before)
                users = [{'id': 'different'}] if fault == 'wrong-target-roster' else [{'id': 'initial'}]
                self.assertEqual(self.send('capture', target=target(model.config('b', users))),
                                 {'ok': False, 'reason': 'REBUILD_MAIN_CAS_UNPROVED'})
                self.assertEqual(self.trace(), ['stop'])
                self.finish(1)

    def test_stop_fault_and_broken_reply_pipe_have_no_certificate(self):
        self.open('stop-child-error')
        before, _ = self.read()
        self.assertEqual(self.send('stop', beforeSha256=before), {'ok': False, 'reason': 'REBUILD_AGENT_STOP_UNCONFIRMED'})
        self.assertEqual(self.trace(), ['stop'])
        self.finish(1)
        self.open('stop-reply-loss')
        before, _ = self.read()
        self.write(compact(dict(action='stop', beforeSha256=before)) + b'\n')
        self.wait_trace('stop')
        self.assertEqual(self.trace(), ['stop'])
        self.output.close()
        (self.root / 'continue').touch()
        self.finish(1, drained=False)

    def test_scoped_reconcile_failure_emits_only_the_allowlisted_reason_and_check(self):
        self.open('scoped-journal-error')
        before, _ = self.read()
        self.ok('stop', beforeSha256=before)
        capture = self.ok('capture', target=target(model.config('b', [{'id': 'initial'}])))
        self.ok('publish', **self.publication(capture))
        self.ok('restart')
        self.ok('start')
        self.assertEqual(self.send('reconcile'), {'ok': False, 'reason': 'REBUILD_AGENT_RECONCILE_UNPROVED',
                                                  'checkId': 'journal-error'})
        self.finish(1)
        self.assertEqual(self.trace(), ['stop', 'restart', 'start'])

    def test_rollback_receiver_restarts_and_proves_terminal_with_zero_stop(self):
        self.open(rollback=True)
        before = self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
        self.assertEqual(base64.b64decode(before['data']), self.original)
        self.assertEqual(before['xray'][0], 502)
        self.assertIsNone(self.ok('stop'))
        self.assertEqual(self.trace(), [])
        capture = self.ok('capture', target=target(ROLLBACK_TARGET))
        self.assertEqual(capture['before'], {key: before[key] for key in ('data', 'metadata', 'generation')})
        self.assertEqual(capture['desired'], target(ROLLBACK_TARGET))
        self.assertEqual(self.ok('publish', **self.publication(capture))['data'], target(ROLLBACK_TARGET))
        restarted = self.ok('restart')
        self.assertEqual(restarted['xray'][0], 503)
        self.ok('start')
        self.assertEqual(restarted, self.ok('reconcile'))
        self.assertEqual(restarted, self.ok('verify'))
        self.ok('check')
        self.release()
        self.assertEqual(self.trace(), ['restart', 'start'])
        self.assertEqual(self.main.read_bytes(), ROLLBACK_TARGET)

    def test_rollback_receiver_refuses_forward_unregistered_and_wrong_sha(self):
        for fault, step, direction, reason in (
            ('', ROLLBACK_STEP, 'forward', 'REBUILD_MAIN_WIRE_PHASE'),
            ('', 'listeners-3', 'rollback', 'REBUILD_MAIN_WIRE_PHASE'),
            ('wrong-current', ROLLBACK_STEP, 'rollback', 'REBUILD_MAIN_CAS_UNPROVED'),
        ):
            with self.subTest(fault=fault, step=step, direction=direction):
                self.open(fault, rollback=True)
                self.assertEqual(self.send('read', stepId=step, direction=direction), {'ok': False, 'reason': reason})
                self.finish(1)
                self.assertEqual(self.trace(), [])
                self.assertEqual(self.main.read_bytes(), self.original)

    def test_rollback_receiver_refuses_populated_cgroup_or_wrong_target(self):
        self.open('populated', rollback=True, expect_hold=False)
        self.assertEqual(self.send('hold'), {'ok': False, 'reason': 'REBUILD_MAIN_AUTHORITY_UNPROVED'})
        self.finish(1)
        self.assertEqual(self.trace(), [])

        self.open(rollback=True)
        self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
        self.ok('stop')
        self.assertEqual(self.send('capture', target=target(self.original)),
                         {'ok': False, 'reason': 'REBUILD_MAIN_CAS_UNPROVED'})
        self.finish(1)
        self.assertEqual(self.trace(), [])
        self.assertEqual(self.main.read_bytes(), self.original)


    def test_start_only_keeps_exact_main_and_xray_under_one_flock(self):
        self.open(start_only=True)
        inode = self.main.stat()
        before = self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
        self.assertEqual(base64.b64decode(before['data']), self.original)
        self.assertEqual(before['xray'], [502, '0000000000000000000000000000012e'])
        self.assertEqual(self.trace(), [])
        self.assert_lock(True)
        self.assertIsNone(self.ok('start'))
        self.assertEqual(self.ok('reconcile'), before)
        self.assertEqual(self.ok('verify'), before)
        self.ok('check')
        self.release()
        self.assertEqual(self.trace(), ['start'])
        self.assertEqual(self.main.read_bytes(), self.original)
        after = self.main.stat()
        self.assertEqual((after.st_ino, after.st_mode, after.st_uid, after.st_gid, after.st_ctime_ns),
                         (inode.st_ino, inode.st_mode, inode.st_uid, inode.st_gid, inode.st_ctime_ns))

    def test_start_only_refuses_bad_pins_and_wrong_initial_state(self):
        for fault in ('other-target', 'false-flag', 'extra-field'):
            with self.subTest(fault=fault):
                self.open(fault, start_only=True, expect_hold=False)
                self.finish(1)
                self.assertEqual(self.trace(), [])
        for fault in ('wrong-current', 'already-active', 'wrong-store'):
            with self.subTest(fault=fault):
                self.open(fault, start_only=True)
                self.assertFalse(self.send('read', stepId=ROLLBACK_STEP, direction='rollback')['ok'])
                self.finish(1)
                self.assertEqual(self.trace(), [])

    def test_start_only_refuses_wrong_phase_and_drift_before_dispatch(self):
        for fault, action in (('', 'stop'), ('late-start-main', 'start'), ('late-start-xray', 'start'),
                              ('pending-start-job', 'start'), ('late-roster', 'start'), ('late-store', 'start')):
            with self.subTest(fault=fault, action=action):
                self.open(fault, start_only=True)
                self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
                (self.root / 'start').touch()
                if fault == 'late-roster':
                    (self.root / 'runtime-drift').touch()
                self.assertFalse(self.send(action)['ok'])
                self.finish(1)
                self.assertEqual(self.trace(), [])

    def test_start_only_never_retries_after_dispatch(self):
        for fault in ('start-reply-loss', 'startup-rewrite', 'repeat-start', 'repeat-step'):
            with self.subTest(fault=fault):
                self.open(fault, start_only=True)
                before = self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
                if fault in ('start-reply-loss', 'startup-rewrite'):
                    self.assertFalse(self.send('start')['ok'])
                else:
                    self.ok('start')
                    if fault == 'repeat-step':
                        self.assertEqual(self.ok('reconcile'), before)
                        self.assertEqual(self.ok('verify'), before)
                        self.assertFalse(self.send('read', stepId=ROLLBACK_STEP, direction='rollback')['ok'])
                    else:
                        self.assertFalse(self.send('start')['ok'])
                self.finish(1)
                self.assertEqual(self.trace(), ['start'])

    def test_start_only_readiness_has_one_budget_from_dispatch(self):
        self.open('readiness-deadline', start_only=True)
        self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
        self.ok('start')
        self.assertEqual(self.send('reconcile'), {'ok': False, 'reason': 'REBUILD_AGENT_RECONCILE_UNPROVED',
                                                  'checkId': 'deadline'})
        self.finish(1)
        self.assertEqual(self.trace(), ['start'])

    def test_start_only_refuses_drift_between_reconcile_and_verify(self):
        self.open(start_only=True)
        before = self.ok('read', stepId=ROLLBACK_STEP, direction='rollback')
        self.ok('start')
        self.assertEqual(self.ok('reconcile'), before)
        replace(self.main)
        self.assertEqual(self.send('verify'), {'ok': False, 'reason': 'REBUILD_MAIN_CAS_UNPROVED'})
        self.finish(1)
        self.assertEqual(self.trace(), ['start'])


if __name__ == '__main__':
    if sys.argv[1:2] == ['--fixture']:
        rollback = sys.argv[4:5] == ['rollback']
        bootstrap = None
        if rollback and len(sys.argv) == 6:
            bootstrap = sys.argv[5] if sys.argv[5] in ('start-only', 'scoped-inverse') else json.loads(sys.argv[5])
        raise SystemExit(fixture(Path(sys.argv[2]), sys.argv[3], rollback, bootstrap))
    unittest.main()
