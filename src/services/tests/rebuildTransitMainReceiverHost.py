"""Packaged receiver admission with only modeled manager and native fixtures."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rebuildTransitMainHost as host
import rebuildTransitMainReceiver as receiver
import rebuildTransitMainRuntime as runtime
from rebuildTransitMainRuntimeHost import profile
from rebuildTransitMainSession import AUTHORITY
from rebuildTransitMainWindow import UNIT, XRAY, MainImage, ManagerScopeError, WindowError

ELF = b'\x7fELFprivate-fixture'
ROUTE = dict(inboundTag='vless-in', network='tcp', targetPort=443, outboundTag='selected', targetIP='127.0.0.1')


def scope_row(name, props, **values):
    baseline = dict(Id=name, LoadState='loaded', NeedDaemonReload='no', ActiveState='active', SubState='running',
                    Type='simple', KillMode='control-group', PrivateNetwork='no', StopWhenUnneeded='no', ControlPID='0',
                    RefuseManualStart='no', RefuseManualStop='no',
                    **dict.fromkeys(host._SCOPE_NONE, 'none'))
    # Debian 13 systemctl --all omits the empty hook/file arrays.
    omitted = {'ExecCondition', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'ExecReload', 'EnvironmentFiles'}
    fields = {key: values.get(key, baseline.get(key, '')) for key in props}
    return ''.join(f'{key}={value}\n' for key, value in fields.items() if value or key not in omitted)


class PackagedReceiver(unittest.TestCase):
    def test_unit_file_mode_controls_trust_for_both_services(self):
        # Model root ownership and trusted parents only. Both modes, reads,
        # link count and file generation come from the same real inode.
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            fstat, lstat = os.fstat, Path.lstat

            def owned(info):
                return SimpleNamespace(st_uid=0, **{k: getattr(info, k) for k in (
                    'st_gid', 'st_mode', 'st_size', 'st_nlink', 'st_dev', 'st_ino', 'st_ctime_ns')})

            def named(path):
                if path == directory or path in directory.parents:
                    return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
                return owned(lstat(path))

            for name in (UNIT, XRAY):
                fragment = directory / name
                fragment.write_bytes(b'[Service]\n')
                fragment.chmod(0o666)
                with self.subTest(name=name), patch.object(host, '_UNIT_DIR', directory), \
                        patch.object(os, 'fstat', lambda fd: owned(fstat(fd))), patch.object(Path, 'lstat', named):
                    with self.assertRaises(ManagerScopeError) as error:
                        host._layout(name, {'FragmentPath': str(fragment)})
                    self.assertEqual(error.exception.checks, [name + ':UnitFile'])
                    fragment.chmod(0o644)
                    self.assertEqual(host._trusted_file(fragment, 16384)[0], b'[Service]\n')

    def test_scoped_hold_refuses_untrusted_unit_and_only_sends_known_checks(self):
        from rebuildTransitMainWire import HostMainWire, _MANAGER_CHECKS
        from rebuildTransitMainSession import HostMainFlock
        from socket import socketpair
        scope = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        binding = dict(scope=scope, operationId=scope, fenceId=scope, planDigest='a'*64, nodeId='b'*24)
        base = {'ok': False, 'reason': AUTHORITY}
        for fault, expected in [
            ('mode', {'checks': ['cc-agent.service:UnitFile']}),
            ('manager', {'checks': ['list-jobs', 'xray.service:Wants']}),
            ('full', {'checks': sorted(_MANAGER_CHECKS)}),
            ('config', {'checkId': 'agent-config'}), ('unknown', {}), ('mixed', {}),
        ]:
            a, b = socketpair()
            with self.subTest(fault=fault), a, b, tempfile.TemporaryDirectory() as root:
                def hold(end):
                    if fault == 'mode':
                        row = {'FragmentPath': '/etc/systemd/system/cc-agent.service'}
                        with patch.object(host, '_trusted_file', side_effect=WindowError(AUTHORITY)):
                            host._layout(UNIT, row)
                    if fault == 'manager':
                        raise ManagerScopeError(['list-jobs', 'xray.service:Wants'])
                    if fault == 'mixed':
                        raise ManagerScopeError(['list-jobs', 'xray.service:Wants=private'])
                    if fault == 'full':
                        raise ManagerScopeError(_MANAGER_CHECKS)
                    raise WindowError(AUTHORITY, check_id='agent-config' if fault == 'config' else '/private')
                wire = HostMainWire(lambda *_: self.fail('no writer'), scoped_stop=binding)
                a.settimeout(2)
                a.sendall(b'{"action":"hold"}\n')
                self.assertEqual(wire.serve_held(b.fileno(), b.fileno(), deadline=time.monotonic()+2,
                                 lock_factory=lambda: HostMainFlock(root), verify_hold=hold), 1)
                data = a.recv(2048)
                self.assertTrue(data.endswith(b'\n'))
                self.assertEqual(json.loads(data), dict(base, **expected))

    def test_config_advance_needs_the_exact_staged_generation_without_repinning_boot(self):
        cfg = lambda tags: json.dumps({'inbound_tag': 'vless-in', 'inbounds': [{'tag': t, 'flow': ''} for t in tags]}).encode()
        metadata = (0o600, 0, 0)
        old = MainImage(cfg(['vless-in']), metadata, (1, 2, 3))
        after = MainImage(cfg(['vless-in', 'extra']), metadata, (1, 4, 5))
        identity = lambda img: (img.generation, img.metadata)
        a = receiver._Authority(SimpleNamespace(check=lambda: None), time.monotonic() + 5, None, {'vless-in'})
        with patch.object(receiver.os, 'geteuid', return_value=0), \
             patch.object(receiver, '_trusted_file', return_value=(old.data, identity(old))) as disk, \
             patch.object(receiver, '_exec_identity', return_value=identity(old)), \
             patch.object(receiver, '_boot', return_value=b'old-boot') as boot:
            self.assertTrue(a.check())
            original = a.pin
            disk.return_value = (after.data, identity(after))
            with self.assertRaisesRegex(WindowError, AUTHORITY):
                a.check()
            boot.return_value = b'foreign-boot'
            with self.assertRaisesRegex(WindowError, AUTHORITY):
                a.advance_config(old, after, {'vless-in', 'extra'})
            self.assertEqual(a.pin, original)
            boot.return_value = b'old-boot'
            self.assertTrue(a.advance_config(old, after, {'vless-in', 'extra'}))
            self.assertIsNotNone(a.pin)
            self.assertEqual(a.pin and a.pin[2], identity(after))
            self.assertEqual(a.managed, {'vless-in', 'extra'})
            with self.assertRaisesRegex(WindowError, AUTHORITY):
                a.advance_config(old, after, {'vless-in', 'extra'})

    def test_scope_joins_inactive_pid_zero_without_a_substate_requirement(self):
        deadline = time.monotonic() + 5
        props = host._SCOPE_PROPS

        for active, substate, pid, allowed in (
            ('inactive', 'dead-resources-pinned', '0', True),
            ('inactive', 'dead', '41', False),
            ('failed', 'failed', '0', False),
        ):
            with self.subTest(active=active, substate=substate, pid=pid):
                def run(end, args, timeout):
                    if args == host._JOBS:
                        return ''
                    if args == host._show(UNIT, props):
                        return scope_row(UNIT, props, ActiveState=active, SubState=substate, MainPID=pid)
                    self.assertEqual(args, host._show(XRAY, props))
                    return scope_row(XRAY, props, MainPID='52')

                # This scope check doesn't replace AgentWindow's separate
                # exact cgroup, invocation, and successful-shutdown checks.
                with patch.object(host, '_run', side_effect=run), patch.object(host, '_layout'):
                    if allowed:
                        self.assertEqual(host.verify_manager_scope(deadline)['SubState'], substate)
                    else:
                        with self.assertRaisesRegex(WindowError, '^' + AUTHORITY + '$'):
                            host.verify_manager_scope(deadline)

    def test_no_local_machine_id_dependency_without_existing_pin(self):
        flock = SimpleNamespace(check=lambda: None)
        deadline = time.monotonic() + 5
        pin = ((1, 2, 3), (0o600, 0, 0))
        ordinary = receiver._Authority(flock, deadline, None, {'vless-in'})
        granted = receiver._Authority(flock, deadline, 'f' * 32, {'vless-in'})
        with patch.object(receiver.os, 'geteuid', return_value=0), \
             patch.object(receiver, '_trusted_file', return_value=(b'{}', pin)), \
             patch.object(receiver, '_exec_identity', return_value=pin), \
             patch.object(receiver, '_boot', side_effect=[b'boot-a', b'boot-a', b'boot-b', b'boot-a', b'boot-a']), \
             patch.object(receiver, '_machine', side_effect=FileNotFoundError) as machine:
            self.assertIs(ordinary.check(), True)
            self.assertIs(ordinary.check(), True)
            with self.assertRaisesRegex(WindowError, '^' + AUTHORITY + '$'):
                ordinary.check()  # boot drift still vetoes the same hold
            machine.assert_not_called()
            with self.assertRaisesRegex(WindowError, '^' + AUTHORITY + '$'):
                granted.check()
            machine.assert_called_once_with()
            machine.side_effect = None
            machine.return_value = 'f' * 32
            self.assertIs(granted.check(), True)
            machine.return_value = 'e' * 32
            with self.assertRaisesRegex(WindowError, '^' + AUTHORITY + '$'):
                granted.check()

    def test_scope_checks_named_units_without_expanding_the_debian_boot_graph(self):
        seen = []
        deadline = time.monotonic() + 5
        for fault in ('', 'queued', 'two reverse edges', 'OnSuccess', 'inactive dependency',
                      'foreign dependency', 'RefuseManualStart', 'shutdown active'):
            with self.subTest(fault=fault):
                def run(end, args, timeout):
                    self.assertEqual((end, timeout), (deadline, 4))
                    self.assertEqual(host._command(args)[0], args)
                    seen.append(args)
                    if args == host._JOBS:
                        return '2 foreign.service start waiting\n' if fault == 'queued' else ''
                    if args == host._show(UNIT, host._SCOPE_PROPS):
                        fields = {'RequiredBy': 'foreign.service', 'PropagatesReloadTo': 'another.service'} if fault == 'two reverse edges' else {}
                        if fault == 'OnSuccess':
                            fields[fault] = 'foreign.service'
                        if fault == 'RefuseManualStart':
                            fields[fault] = 'yes'
                        return scope_row(UNIT, host._SCOPE_PROPS, Requires='sysinit.target', Conflicts='shutdown.target', **fields)
                    if args == host._show(XRAY, host._SCOPE_PROPS):
                        return scope_row(XRAY, host._SCOPE_PROPS, Requires='-.mount system.slice',
                            BindsTo='foreign.service' if fault == 'foreign dependency' else 'network.target')
                    name = args[-1]
                    self.assertIn(name, ('-.mount', 'system.slice', 'sysinit.target', 'network.target', 'shutdown.target'))
                    # The Debian sysinit dependencies are deliberately NOT read.
                    self.assertEqual(args, host._show(name, host._DEPENDENCY_PROPS))
                    inactive = (name == 'system.slice' and fault == 'inactive dependency'
                                or name == 'shutdown.target' and fault != 'shutdown active')
                    state = 'inactive' if inactive else 'active'
                    return scope_row(name, host._DEPENDENCY_PROPS, ActiveState=state)

                seen.clear()
                with patch.object(host, '_run', side_effect=run), patch.object(host, '_layout'):
                    if fault:
                        with self.assertRaisesRegex(ManagerScopeError, '^REBUILD_MAIN_AUTHORITY_UNPROVED$') as refusal:
                            host.verify_manager_scope(deadline)
                        self.assertEqual(set(refusal.exception.checks), set({
                            'queued': ['list-jobs'], 'two reverse edges': [f'{UNIT}:RequiredBy', f'{UNIT}:PropagatesReloadTo'],
                            'OnSuccess': [f'{UNIT}:OnSuccess'], 'inactive dependency': [f'{XRAY}:Requires'],
                            'foreign dependency': [f'{XRAY}:BindsTo'], 'RefuseManualStart': [f'{UNIT}:RefuseManualStart'],
                            'shutdown active': ['shutdown.target:ActiveState'],
                        }[fault]))
                        self.assertTrue(all(args == host._JOBS or args[1] == 'show' for args in seen))
                    else:
                        self.assertEqual(host.verify_manager_scope(deadline)['Id'], UNIT)
                        self.assertEqual(seen[-1], host._JOBS)
                        self.assertIn(host._show('sysinit.target', host._DEPENDENCY_PROPS), seen)

    def test_bootstrap_uses_existing_machine_authority_and_one_absolute_deadline(self):
        ordinary = dict(machineId=None, managed=['vless-in'], direct=None, routes=[ROUTE])
        grant = dict(backupId='b' * 32, nodeId='c' * 24, network={})
        direct = SimpleNamespace(DEADLINE=1, routing=lambda network: network)
        end = time.monotonic() + 5

        def held(_wire, read_fd, write_fd, *, deadline, lock_factory, verify_hold):
            self.assertEqual((read_fd, write_fd, deadline), (0, 1, end))
            self.assertIs(lock_factory(), lock_factory())
            self.assertEqual(direct.DEADLINE, end if granted else 1)
            return 17

        with patch.object(receiver.HostMainWire, 'serve_held', held):
            granted = False
            self.assertEqual(receiver.serve(ordinary, ELF, None, deadline=end), 17)
            self.assertEqual(receiver.serve(ordinary, ELF, None, deadline=end - 6), 1)
            self.assertEqual(receiver.serve({**ordinary, 'direct': grant}, ELF, direct, deadline=end), 1)
            granted = True
            self.assertEqual(receiver.serve({**ordinary, 'machineId': 'a' * 32, 'direct': grant}, ELF, direct, deadline=end), 17)
            self.assertEqual(direct.DEADLINE, 1)

    def test_rollback_bootstrap_refuses_mixed_modes_and_malformed_pins(self):
        base = dict(machineId=None, managed=['vless-in'], direct=None, routes=[ROUTE])
        row = dict(stepId='listeners-1', currentSha256='a' * 64, targetSha256='b' * 64)
        rollback = dict(base, rollbackOnly=True, rollbackSteps=[row])
        direct = SimpleNamespace(DEADLINE=1)
        variants = [
            (dict(rollback, rollbackOnly=1), None),
            (dict(rollback, rollbackSteps=[]), None),
            (dict(rollback, rollbackSteps=[row, row]), None),
            (dict(rollback, rollbackSteps=[dict(row, currentSha256='A' * 64)]), None),
            (dict(rollback, agentConfig={}), None),
            (dict(rollback, scopedStop={}), None),
            (dict(rollback, machineId='a' * 32,
                  direct=dict(backupId='b' * 32, nodeId='c' * 24, network={})), direct),
        ]
        end = time.monotonic() + 5
        with patch.object(receiver.HostMainWire, 'serve_held', return_value=17) as held:
            for boot, module in variants:
                with self.subTest(boot=boot):
                    self.assertEqual(receiver.serve(boot, ELF, module, deadline=end), 1)
            held.assert_not_called()
            self.assertEqual(receiver.serve(rollback, ELF, None, deadline=end), 17)
            held.assert_called_once()

    def test_ip_if_nonmatch_probes_literal_context_without_domain(self):
        config = profile()
        config['routing']['domainStrategy'] = 'IPIfNonMatch'
        data = json.dumps(config).encode()
        route = runtime.RouteCheck('vless-in', 'tcp', 443, 'selected', target_ip='127.0.0.1')
        frame, _ = runtime._plan(data, {'vless-in'}, (route,))
        self.assertEqual(json.loads(frame)['routes'][0]['context'],
                         dict(inboundTag='vless-in', network='tcp', targetPort=443, targetIP='127.0.0.1'))
        with self.assertRaises(WindowError):
            runtime._plan(data, {'vless-in'}, (route._replace(target_domain='fixture.invalid'),))

    def test_only_scoped_bootstrap_selects_scoped_proof_in_preview_apply_and_inverse(self):
        ordinary = dict(machineId=None, managed=['vless-in'], direct=None, routes=[ROUTE])
        binding = dict(scope='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', operationId='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                       fenceId='cccccccc-cccc-4ccc-8ccc-cccccccccccc', planDigest='d' * 64, nodeId='e' * 24)
        inverse = dict(rollbackOnly=True, rollbackSteps=[dict(stepId='step-1', currentSha256='1' * 64, targetSha256='2' * 64)])
        for extra in ({}, inverse, dict(scopedStop=binding), dict(scopedStop=binding, previewOnly=True),
                      dict(scopedStop=binding, **inverse)):
            with self.subTest(keys=sorted(extra)), patch.object(receiver.HostMainWire, 'serve_held', return_value=17), \
                    patch.object(receiver, '_PackagedProof', wraps=runtime._PackagedProof) as proof:
                self.assertEqual(receiver.serve({**ordinary, **extra}, ELF, None), 17)
                proof.assert_called_once_with(ELF, scoped='scopedStop' in extra)

    def test_scoped_proof_is_immutable_and_independent_of_run_mount(self):
        import fcntl
        descriptors = []
        def native(argv, frame, timeout, limit, *, proof_fd):
            descriptors.append(proof_fd)
            self.assertEqual(argv, (f'/proc/self/fd/{proof_fd}',))
            self.assertFalse(os.get_inheritable(proof_fd))
            self.assertEqual((os.pread(proof_fd, len(ELF) + 1, 0), frame, timeout, limit),
                             (ELF, b'frame', runtime.PROOF_TIMEOUT, runtime.RECEIPT_LIMIT))
            self.assertEqual(stat.S_IMODE(os.fstat(proof_fd).st_mode), 0o500)
            seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
            self.assertEqual(fcntl.fcntl(proof_fd, fcntl.F_GET_SEALS) & seals, seals)
            with self.assertRaises(PermissionError):
                os.pwrite(proof_fd, b'x', 0)
            if fails:
                raise WindowError('fixture')
            return b'answer'

        with patch.object(runtime, '_run_identity', side_effect=AssertionError('unexpected staging')):
            proof = runtime._PackagedProof(ELF, scoped=True)
            for fails in (False, True):
                if fails:
                    with self.assertRaisesRegex(WindowError, 'fixture'):
                        proof.execute(native, b'frame', time.monotonic() + 5)
                else:
                    self.assertEqual(proof.execute(native, b'frame', time.monotonic() + 5), b'answer')
                with self.assertRaises(OSError):
                    os.fstat(descriptors[-1])
            with patch.object(os, 'memfd_create', side_effect=PermissionError()):
                with self.assertRaises(PermissionError):
                    proof.execute(native, b'frame', time.monotonic() + 5)
            with patch.object(os, 'pread', return_value=b'wrong'):
                with self.assertRaises(WindowError):
                    proof.execute(native, b'frame', time.monotonic() + 5)
            self.assertEqual(len(descriptors), 2)

    def test_private_proof_cleanup_on_success_and_failed_child(self):
        # Model ownership only. Staging/cleanup and mode checks are real; the
        # child seam never executes the synthetic ELF or opens a socket.
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            old_fstat = os.fstat
            def file_info(fd):
                s = old_fstat(fd)
                return SimpleNamespace(**{k: getattr(s, k) for k in
                    ('st_nlink', 'st_size', 'st_mode', 'st_gid', 'st_dev', 'st_ino', 'st_ctime_ns')}, st_uid=0)

            def identity(path, production):
                self.assertTrue(production)
                s = path.lstat()
                return runtime._file_generation(s), (stat.S_IMODE(s.st_mode), 0, s.st_gid)

            def native(argv, frame, timeout, limit):
                path = Path(argv[0])
                self.assertEqual(path.parent.parent, run)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                self.assertEqual((path.read_bytes(), frame, timeout, limit),
                                 (ELF, b'frame', runtime.PROOF_TIMEOUT, runtime.RECEIPT_LIMIT))
                if fails:
                    raise WindowError('fixture')
                return b'answer'

            def directory_identity(path, *, private=False):
                s = path.lstat()
                self.assertTrue(stat.S_ISDIR(s.st_mode))
                if private:
                    self.assertEqual(stat.S_IMODE(s.st_mode), 0o700)
                return runtime._id(s)

            with patch.object(runtime, '_RUN', run), patch.object(runtime, '_run_identity', directory_identity), \
                 patch.object(runtime, '_exec_identity', identity), patch.object(os, 'fstat', file_info):
                proof = runtime._PackagedProof(ELF)
                fails = False
                self.assertEqual(proof.execute(native, b'frame', time.monotonic() + 5), b'answer')
                self.assertEqual(list(run.iterdir()), [])
                fails = True
                with self.assertRaisesRegex(WindowError, 'fixture'):
                    proof.execute(native, b'frame', time.monotonic() + 5)
                self.assertEqual(list(run.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
