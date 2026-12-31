"""Offline lifecycle and guard regressions; simulated QEMU replies are not evidence."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

import launcher as l
import vm
import vm_guest as guest
import vm_panel as panel
from vm_fabric import mac


class FiveDraftTests(unittest.TestCase):
    def test_ordinary_count_hold_crosses_stock_event_projection_without_reply_fields(self):
        frames = []
        context = guest.ActivationContext(dict(nonce='a'*32, roles={}, seeds={}, relay={}, hostBoot='',
            sshChallenge=''), {}, SimpleNamespace(check=lambda: 5), None, frames.append)
        context.record({'kind':'five-ppp-count-hold','phase':'one-count-mismatch-o0-e1'})
        _, payload = frames.pop().split(maxsplit=1)
        row = json.loads(payload)
        self.assertEqual(vm.five_hold_fields(row, l.VM_FIVE_ORDINARY),
            {'check':'one','reason':'count-mismatch','observed':0,'expected':1})
        self.assertEqual(vm.five_hold_fields(dict(row,phase='drain-ack-unreadable-onull-e0'), l.VM_FIVE_ORDINARY),
            {'check':'drain','reason':'ack-unreadable','observed':None,'expected':0})
        for phase in ('one-count-mismatch-o2049-e1','one-count-mismatch-o00-e1','one-count-mismatch-o0-e0',
                      'one-count-unavailable-o1-e1','one-count-mismatch-onull-e1','one-count-mismatch-o1-e1',
                      'sensitive-field-goes-here'):
            with self.assertRaisesRegex(l.Hold, 'VM_FIVE_HOLD_EVENT'):
                vm.five_hold_fields(dict(row,phase=phase),l.VM_FIVE_ORDINARY)
        with self.assertRaisesRegex(l.Hold, 'VM_FIVE_HOLD_EVENT'):
            vm.five_hold_fields(row,l.VM_EXERCISE)
        self.assertEqual(vm.five_hold_fields({'kind':'five-ppp-census'},l.VM_EXERCISE),{})

    def test_insert_cannot_start_when_main_is_missing(self):
        import five_admission
        with patch.object(l, '_launch') as start, patch.object(five_admission, 'read_main',
                side_effect=five_admission.Refusal('FIVE_MAIN_MISSING')):
            with self.assertRaisesRegex(l.Hold, '^FIVE_MAIN_MISSING$'):
                l.launch('0'*40, '1'*40, 'test-b', 'vm', exercise=l.VM_FIVE_INSERT)
            start.assert_not_called()

    def test_inner_rejects_missing_handoff_before_runtime_or_media(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(vm, 'WORK', Path(tmp)), \
                patch.object(vm.resource, 'setrlimit') as set_limit:
            with self.assertRaises(FileNotFoundError):
                vm.inner({}, '', {'five_admission.py':'a'*64}, '', 0, '', 'kvm', l.VM_FIVE_ORDINARY)
            with self.assertRaisesRegex(l.Hold, '^VM_FIVE_ROSTER$'):
                vm.inner({}, '', {'vm_five_client.py':'a'*64}, '', 0, '', 'kvm', l.VM_EXERCISE)
            set_limit.assert_not_called()

    def test_only_one_handoff_returns_the_spent_claim_input_pin(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(vm, 'WORK', Path(tmp)):
            root = Path(tmp)
            (root/'cgroup.procs').write_text(str(os.getpid()))
            guard = object.__new__(vm.VmCgroups)
            guard.five_pin, guard.five_joined, guard.supervisor = 'a'*64, False, root
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server, ThreadPoolExecutor(1) as tasks:
                server.bind(str(root/vm.PID_SOCKET))
                server.listen(1)
                with patch.object(vm, 'proc_descends', return_value=False):
                    denied = tasks.submit(vm.join_five_cgroup)
                    with self.assertRaisesRegex(l.Hold, '^VM_FIVE_PEER$'):
                        guard.handle(server, 1)
                    with self.assertRaisesRegex(l.Hold, '^VM_FIVE_HANDOFF$'):
                        denied.result(5)
                with patch.object(vm, 'proc_descends', return_value=True):
                    first = tasks.submit(vm.join_five_cgroup)
                    guard.handle(server, 1)
                    self.assertEqual(first.result(5), guard.five_pin)
                    second = tasks.submit(vm.join_five_cgroup)
                    with self.assertRaisesRegex(l.Hold, '^VM_FIVE_HANDOFF$'):
                        guard.handle(server, 1)
                    with self.assertRaisesRegex(l.Hold, '^VM_FIVE_HANDOFF$'):
                        second.result(5)

    def test_input_tree_includes_unpacked_files_modes_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            child = path/'module.js'
            child.write_bytes(b'one')
            before = vm.five_tree_digest(path)
            child.write_bytes(b'two')
            after = vm.five_tree_digest(path)
            self.assertNotEqual(before, after)
            directory = path/'.bin'
            directory.mkdir()
            (directory/'module').symlink_to('../module.js')
            self.assertNotEqual(after, vm.five_tree_digest(path))
            os.mkfifo(path/'bad')
            with self.assertRaisesRegex(l.Hold, '^FIVE_INPUT_TREE_ENTRY:bad$'):
                vm.five_tree_digest(path)

    def test_host_join_checks_original_origin_shape_and_progress_digests(self):
        from vm_fork_traffic import LANES, encode

        roles = {r: {'boot': str(uuid.uuid4())} for r in l.ROLES}
        ledger = {'carriers': [], 'restores': [], 'unwound': False}
        op, batch, node = str(uuid.uuid4()), str(uuid.uuid4()), 'e'*24
        case = {'operationId': op, 'batchId': batch, 'relayNodeId': node, 'ppp': [0, 1],
                'chap': 'verified', 'l2tpRemove': 'verified', 'flows': {}}
        events = [('fork-ppp-panel-intent', phase) for phase in ('probe', 'verify', 'confirm')]
        events += [('fork-ppp-grant-verified', None), ('fork-ppp-r1-units-before-install', None),
                   ('fork-ppp-install-path', 'existing-grant'), ('fork-ppp-panel-intent', 'install'),
                   ('fork-ppp-install-verified', None), ('fork-ppp-panel-intent', 'account'),
                   ('fork-ppp-account-verified', None), ('fork-ppp-panel-intent', 'psk'),
                   ('fork-ppp-r1-opening-verified', None)]
        progress = [{'kind': kind, 'phase': phase} for kind, phase in events]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def save(row):
                raw = encode(row)
                pin = hashlib.sha256(raw).hexdigest()
                (root/(pin+'.json')).write_bytes(raw)
                return pin

            def flow(lane, gateway, nonce):
                host, ip = LANES[lane]
                tls = 'f'*64
                return {'kind': 'subscriber', 'request': {'phase': 'baseline', 'lane': lane,
                        'target': {'host': host, 'tls_sha256': tls}, 'nonce': nonce},
                        'origin': {'gateway': gateway, 'host': host, 'nonce': nonce, 'local': [ip, 24000],
                                   'peer': [ip, 40000], 'pid': 123},
                        'tlsSha256': tls, 'path': ['P', 'R1', gateway], 'target': [ip, 24000],
                        'epoch': {r: [identity['boot'], {'epoch': [123, '1']}] for r, identity in roles.items()},
                        'access': {}, 'rawWindowSha256': {}}

            main = flow('default', 'B', 'a'*32)
            geo = flow('geo', 'A', 'b'*32)
            case['flows'].update(main=save(main), geo=save(geo))
            chap = {'kind': 'five-chap-install-preimage-joined', 'nodeId': node}
            ppp = [{'kind': 'five-ppp-census', 'phase': phase, 'nodeId': node,
                    'boot': roles['R1']['boot'], 'activeSessions': n}
                   for n, phase in enumerate(('zero', 'one'))]
            sub = {'kind': 'five-ordinary-subscription', 'operationId': op,
                   'batchId': batch, 'flows': case['flows']}
            done = {'kind': 'five-chap-complete', 'nodeId': node, 'inactivePrefixPreserved': True,
                    'workingBlockChanged': True, 'workingBlockRemoved': True}
            for row in (chap, *ppp, sub, done):
                raw = json.dumps(row, sort_keys=True, separators=(',', ':')).encode()
                progress.append({k: row[k] for k in ('kind', 'phase', 'operationId') if k in row} |
                                {'sha256': hashlib.sha256(raw).hexdigest()})

            vm.check_five_case(json.loads(guest.serial_frame('PANEL_CASE', {'case': case}).split(b' ',1)[1])['case'],
                               ledger, root, progress, roles)
            bad_progress = [*progress[:-1], {**progress[-1], 'sha256': '0'*64}]
            with self.assertRaisesRegex(l.Hold, 'VM_FIVE_PROGRESS'):
                vm.check_five_case(case, ledger, root, bad_progress, roles)
            with self.assertRaisesRegex(l.Hold, 'VM_FIVE_UNEXPECTED_CUT'):
                vm.check_five_case(case, {**ledger, 'carriers': ['unexpected']}, root, progress, roles)
            main['origin']['gateway'] = 'A'
            case['flows']['main'] = save(main)
            raw = json.dumps(sub, sort_keys=True, separators=(',', ':')).encode()
            progress[-2]['sha256'] = hashlib.sha256(raw).hexdigest()
            with self.assertRaisesRegex(l.Hold, 'VM_FIVE_TRAFFIC_BINDING'):
                vm.check_five_case(case, ledger, root, progress, roles)


class VMTests(unittest.TestCase):
    def test_only_panel_and_package_install_guest_get_large_qemu_files(self):
        self.assertEqual(vm.VM_FILE_CAP, {k: mib << 20 for k, mib in
                         {'P': 1024, 'R1': 1024, 'R2': 96, 'A': 96, 'B': 96}.items()})

    def test_kvm_uses_host_cpu_with_same_vcpu_roster(self):
        for role in l.ROLES:
            self.assertEqual(vm.compute_args(role, 'kvm'),
                             ['-accel', 'kvm', '-cpu', 'host', '-smp', '2' if role == 'P' else '1'])

    def test_sandbox_binds_only_kvm_in_kvm_mode(self):
        args = ('/fixture', '/fixture/vm', {'vmHostNamespaces': {}, 'boot': 'fixture'},
                {'harness': {}, 'archiveSha256': 'fixture'})
        for accel in ('tcg', 'kvm'):
            with self.subTest(accel=accel):
                argv = vm.sandbox_args(*(Path(x) for x in args[:2]), *args[2:], accel=accel)
                self.assertEqual(argv.count('--dev-bind'), int(accel == 'kvm'))
                if accel == 'kvm':
                    index = argv.index('--dev-bind')
                    self.assertEqual(argv[index:index+3], ['--dev-bind', '/dev/kvm', '/dev/kvm'])
                    self.assertLess(argv.index('--dev'), index)
                else:
                    self.assertNotIn('/dev/kvm', argv)
                self.assertTrue({'/sys', '/home', '/run', '/dev/net/tun'}.isdisjoint(argv))
                self.assertEqual(argv[-2:], [accel, '-'])

    def test_simple_fork_continuation_uses_same_seed_closure_and_sandbox(self):
        import vm_prepare as prep
        roster = {name: l.digest(l.HERE/name) for name in (*l.VM_HARNESS, *l.VM_EXERCISE_MODULES)}
        source = {'harness': roster, 'archiveSha256': 'a'*64}
        owner = {'vmHostNamespaces': {}, 'boot': 'fixture', 'nonce': 'b'*32}
        direct, continued = l.VM_SIMPLE_FORKS
        first, second = (vm.sandbox_args(Path('/fixture'), Path('/fixture/vm'), dict(owner, exercise=mode),
                                        source, accel='tcg') for mode in l.VM_SIMPLE_FORKS)
        self.assertEqual(first[:-1], second[:-1])
        self.assertEqual((first[-1], second[-1]), (direct, continued))
        for mode in l.VM_SIMPLE_FORKS:
            vm.check_harness(roster, True, mode)
        self.assertEqual(prep.exercise_sources(roster, l.HERE, direct), prep.exercise_sources(roster, l.HERE, continued))

    def test_l2tp_install_progress_requires_one_mode_bound_install_after_grant_and_native_check(self):
        intent = 'fork-ppp-panel-intent'
        valid = [{'kind': intent, 'phase': phase} for phase in ('probe', 'verify', 'confirm')]+[
            {'kind':'fork-ppp-grant-verified'}, {'kind':'fork-ppp-r1-units-before-install'},
            {'kind':'fork-ppp-install-path', 'phase':'continuation'}, {'kind':intent, 'phase':'install'},
            {'kind':'fork-ppp-install-verified'}, {'kind':intent, 'phase':'account'},
            {'kind':'fork-ppp-account-verified'}, {'kind':intent, 'phase':'psk'}, {'kind':'fork-ppp-r1-opening-verified'}]
        vm.check_l2tp_install_progress(valid, 'continuation')
        vm.check_l2tp_install_progress([*valid[:5], dict(valid[5], phase='existing-grant'), *valid[6:]], 'existing-grant')
        for rows, mode in ((valid, 'existing-grant'), (valid[:3]+valid[4:], 'continuation'),
                           (valid[:5]+[valid[6],valid[5]]+valid[7:], 'continuation'),
                           (valid+[valid[6]], 'continuation'), (valid[:-1], 'continuation'),
                           (valid+[{'kind':'fork-ppp-uncertain-read', 'phase':'install-majority-observed'}], 'continuation')):
            with self.assertRaisesRegex(l.Hold, 'VM_L2TP_INSTALL_PROGRESS'):
                vm.check_l2tp_install_progress(rows, mode)

    def test_only_portal_uses_two_vcpus_and_multithreaded_tcg(self):
        for role in l.ROLES:
            self.assertEqual(vm.compute_args(role, 'tcg'), ['-accel',
                f'tcg,thread={"multi" if role == "P" else "single"},tb-size=32',
                '-cpu', 'max', '-smp', '2' if role == 'P' else '1'])

    def test_panel_log_frames_join_and_refuse_invalid_sequences(self):
        nonce = '7'*32
        data = b'x'*2199 + b'\n'
        frames = [x.decode('ascii').strip() for x in guest.panel_log_frames(nonce, 'panel', data)]
        self.assertGreater(len(frames), 1)
        tag = 'PANEL_LOG'
        def receive(frames):
            return vm.receive_panel_log(vm.decode_frame(frames[0], tag), nonce, iter(frames[1:]).__next__)
        self.assertEqual(receive(frames), ('panel', data))
        for changed in (frames[::-1], [frames[0], frames[0]], [frames[0], frames[1].replace(nonce, '8'*32)]):
            with self.assertRaisesRegex(l.Hold, 'VM_PANEL_LOG'):
                receive(changed)
        with self.assertRaisesRegex(l.Hold, 'VM_PANEL_LOG'):
            receive([x.decode('ascii').strip() for x in guest.panel_log_frames(nonce, 'panel', b'x\n'*201)])

    @patch.object(vm, 'gate')
    def test_health_logs_cross_original_guest_supervisor_before_cleanup(self, _gate):
        rows, guests = self.live()
        payload = '2'*64
        files = {'bootstrap': b'bootstrap exit=0\n', 'panel': b'p'*2200+b'\nError: native test fixture\n',
                 'health-ps': b'PID TID STAT COMM\n42 42 R node\n'}
        script = '''import json, sys
nonce, boot, payload, logs, path = sys.argv[1:]
from pathlib import Path
sys.path.insert(0, path)
from vm_guest import panel_log_frames, serial_frame
wire = sys.stdout.buffer
for phase in ('NETWORK', 'BOOTSTRAP', 'APP', 'HEALTH'):
    wire.write(f'PANEL_PHASE {nonce} {phase}\\n'.encode())
error = dict(method='GET', path='/health', status=503, operationId=None,
             error={'code':'REBUILD_FIXTURE_REFUSAL','check':'HOST_PREFLIGHT'}, message='я'*1500, truncated=False)
for frame in panel_log_frames(nonce, '1', json.dumps(error, ensure_ascii=False).encode(), tag='PANEL_HTTP_ERROR'):
    wire.write(frame)
for name, body in json.loads(logs).items():
    for frame in panel_log_frames(nonce, name, body.encode()):
        wire.write(frame)
wire.write(f'PANEL_PHASE {nonce} CLEANUP\\n'.encode())
wire.write(serial_frame('PANEL', dict(nonce=nonce, boot=boot, payloadSha256=payload, status='HOLD',
          reason='PANEL_TIMEOUT_HEALTH_NO_LISTENER', waits={'panel': -9}, disposed=True)))
'''
        manifest = {'role': 'P', 'files': {'panel_payload': [1, payload]}}
        peer, serial = socket.socketpair()
        with tempfile.TemporaryDirectory() as d, peer, serial, serial.makefile('rwb', buffering=0) as wire:
            path = Path(d)
            peer.settimeout(.5)
            guests[0].update(socket=peer, buffer=b'')
            def start(nonce, timeout, command):
                return sp.Popen([sys.executable, '-IB', '-c', script, nonce, rows['P']['boot'], payload,
                                json.dumps({k:v.decode() for k,v in files.items()}), str(l.HERE)],
                                stdout=sp.PIPE, bufsize=0, start_new_session=True)
            def supervise():
                request = wire.readline(guest.SERIAL_LIMIT).rstrip(b'\n')
                return guest.supervise_panel(wire, serial.sendall, request, manifest)
            with patch.object(vm, 'WORK', path), patch.object(guest, 'start_panel', side_effect=start), ThreadPoolExecutor(1) as pool:
                future = pool.submit(supervise)
                try:
                    result = vm.qualify_panel(guests, rows, {'payloadSha256': payload}, time.monotonic()+45)
                    self.assertEqual(result['reason'], 'PANEL_TIMEOUT_HEALTH_NO_LISTENER')
                    errors = path/'panel-http-errors.jsonl'
                    self.assertEqual(errors.stat().st_mode & 0o777, 0o600)
                    recorded, = map(json.loads, errors.read_text().splitlines())
                    self.assertEqual((recorded['seq'], recorded['phase'], recorded['status']), (1, 'HEALTH', 503))
                    self.assertEqual(recorded['error']['code'], 'REBUILD_FIXTURE_REFUSAL')
                    self.assertEqual(recorded['error']['check'], 'HOST_PREFLIGHT')
                    self.assertEqual(recorded['message'], 'я'*1500)
                    for name, data in files.items():
                        log = path/(name+'.log')
                        self.assertEqual(log.read_bytes(), data)
                        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
                finally:
                    peer.sendall(b'POWEROFF\n')
                self.assertEqual(future.result(timeout=3), b'POWEROFF')

    def test_guest_kernel_memory_projection_does_not_publish_raw_log(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root/'meminfo').write_text('MemTotal:     3072000 kB\nMemFree:        12345 kB\n')
            (root/'vmstat').write_text('oom_kill 1\n')
            kernel = sp.CompletedProcess([], 0, b'[100] oom-kill: private\n[100] Out of memory: Killed process 5 (private)\n')
            with patch.object(guest.sp, 'run', return_value=kernel):
                self.assertEqual(guest.memory_diagnostics(root), {
                    'memTotalKiB': 3072000, 'oomKills': 1,
                    'kernelOom': {'oom-kill': 1, 'Out of memory': 1, 'Killed process': 1}})
            with patch.object(guest.sp, 'run', side_effect=sp.TimeoutExpired('dmesg', 3)):
                self.assertEqual(guest.memory_diagnostics(root), {
                    'memTotalKiB': 3072000, 'oomKills': 1, 'kernelOom': None})

    @patch.object(vm, 'gate')
    def test_original_fabric_rpc_refuses_wrong_port_replay_and_releases_on_unwind(self, _gate):
        nonce = '1'*32
        carrier = dict(dialer='R1', listener='P', port=25101, linkId='2'*24, listenerProofSha256='3'*64)
        def frame(seq, op, **payload):
            return dict(nonce=nonce, seq=seq, op=op, **payload)
        with vm.Fabric() as fabric:
            with vm.FaultBridge(fabric, nonce, time.monotonic()+5) as bridge:
                with self.assertRaisesRegex(l.Hold, 'VM_FAULT_CARRIER'):
                    bridge.handle(frame(1, 'cut', carrier={**carrier, 'port': 25102}, seconds=2))
                self.assertIsNone(fabric._cut)
            with vm.FaultBridge(fabric, nonce, time.monotonic()+5) as bridge:
                first = bridge.handle(frame(1, 'cut', carrier=carrier, seconds=2))['result']
                self.assertTrue(first['active'])
                self.assertEqual(first['port'], 25101)
                with self.assertRaisesRegex(l.Hold, 'VM_FAULT_FRAME'):
                    bridge.handle(frame(1, 'restore', carrier=carrier))
            self.assertIsNone(fabric._cut)
            self.assertFalse(bridge.receipts[0]['active'])
            self.assertTrue(bridge.unwound)

    def test_activation_cannot_use_old_readiness_verb_or_unseeded_portal(self):
        with self.assertRaisesRegex(RuntimeError, 'ACTIVATION_COMMAND'):
            guest.activation_args(b'PANEL '+b'0'*32+b' 300', {'role': 'P', 'files': {}})
        with self.assertRaisesRegex(RuntimeError, 'ACTIVATION_COMMAND'):
            guest.activation_args(b'ACTIVATE {}', {'role': 'R1', 'files': {}})

    def test_continuation_actuate_frame_is_explicit_and_never_managed(self):
        rows, _ = self.live()
        runtime, seeds = self.runtime(rows)
        for i, seed in enumerate(seeds.values(), 1):
            seed['diskSha256'] = str(i)*64
        relay = {'role':'R1', 'archiveSha256':'b'*64}
        manifest = {'role':'P', 'files': {'panel_payload':[1,'c'*64], 'lac_debs':[1,'b'*64],
                    guest.SOURCE_PREFIX+'vm_fork_entry.py':[1,'d'*64]}}
        args = ('9'*32, 300, rows, seeds, runtime, relay, str(uuid.uuid4()))
        direct = guest.activation_args(vm.activation_command(*args).rstrip(b'\n'), manifest, runtime['challenge'])
        line = vm.activation_command(*args, continuation=True).rstrip(b'\n')
        continued = guest.activation_args(line, manifest, runtime['challenge'])
        self.assertEqual(continued, dict(direct, l2tpInstallContinuation=True))
        self.assertTrue(guest.ActivationContext(continued, manifest, None, None, None).l2tp_install_continuation)
        self.assertFalse(guest.ActivationContext(direct, manifest, None, None, None).l2tp_install_continuation)
        for bogus in (False, 1, 'true', None):
            frame = vm.serial_frame('ACTIVATE', dict(direct, l2tpInstallContinuation=bogus)).rstrip(b'\n')
            with self.assertRaisesRegex(RuntimeError, 'ACTIVATION_IDENTITY'):
                guest.activation_args(frame, manifest)
        with self.assertRaisesRegex(RuntimeError, 'ACTIVATION_IDENTITY'):
            guest.activation_args(line, dict(manifest, files={**manifest['files'], guest.MANAGED_SOURCE:[1,'e'*64]}))

    @patch.object(vm, 'gate')
    def test_staged_invocation_joins_real_serial_to_original_fabric_but_holds_without_native_case(self, _gate):
        for continuation in (False, True):
            with self.subTest(continuation=continuation):
                self._staged_invocation(continuation)

    def _staged_invocation(self, continuation):
        rows, vms = self.live()
        runtime, seeds = self.runtime(rows)
        nonce, payload_sha = '9'*32, 'a'*64
        host_boot = str(uuid.uuid4())
        for i, seed in enumerate(seeds.values(), 1):
            seed['diskSha256'] = str(i)*64
        relay = {'role': 'R1', 'archiveSha256': 'b'*64}
        plan = {'payloadSha256': payload_sha}
        entry = b'''def run(session, context):
    import hashlib, json
    import simple_fork_scenario as s
    assert context.roles['P']['boot'] == context.substrate['ssh']['P']['boot']
    assert context.relay['archiveSha256'] == 'b'*64
    assert context.l2tp_install_continuation is EXPECTED_CONTINUATION
    def keep(row):
        raw = json.dumps(row).encode(); pin = hashlib.sha256(raw).hexdigest()
        context.retain(pin, raw)
        return pin
    carriers=[]
    for i, (dialer, listener, port) in enumerate((('R1','P',25101),('A','R1',25103),('B','R1',25102)),1):
        link = str(i)*24; addr = context.roles[listener]['address']
        in_tag,out_tag = 'rebuild-rp-egress-'+link[-8:], 'rebuild-rp-ingress-'+link[-8:]
        proof = keep({'kind':'listener','challenge':'c'*32,'linkId':link,'leg':[port,in_tag,out_tag],
                      'listener':{'owners':{str(port):[addr,51]},'in':[[port,in_tag,addr]]},
                      'dialer':{'out':[[addr,port,out_tag]]}})
        carriers.append(s.Carrier(dialer,listener,port,link,proof))
    enrolled = keep({'kind':'enrollment','challenge':'c'*32,'roles':{},'marks':{},'nativeApiSha256':'d'*64,'noBalancerReply':'fixture',
                     'controllerPin':'d'*64,'controllerProbe':{},'originReadiness':{}})
    context.arm(s.Enrollment('c'*32, tuple(carriers), 10, enrolled, True))
    assert len(context.faults.snapshot()) == 5
    for row in carriers:
        with context.faults.cut_carrier(row.dialer,row.listener,row.port,seconds=2) as read:
            assert read()['active'] and read()['active']
        assert not read()['active']
    unit = 'c3-testb-lac-xl2tpd.service'
    state = {'LoadState':'loaded','ActiveState':'active','SubState':'running','Result':'success',
             'MainPID':'42','Job':'','InvocationID':'d'*32,'ControlGroup':'/system.slice/'+unit,
             'ExecMainCode':'0','ExecMainStatus':'0'}
    stopped = dict(state, LoadState='not-found', ActiveState='inactive', SubState='dead',
                   MainPID='0', InvocationID='', ControlGroup='')
    # Force the real chunked serial path rather than a small evidence frame.
    journal = chr(10).join(f'[200.0000{i:02d}] systemd[1]: {unit}: Killing process 43 (pppd) with signal SIGTERM.'
                           for i in range(36))
    snap = {'atUs':205,'cgroup':'missing','processes':[],'truncated':False,
            'xl2tpd':{'exit':0,'text':journal,'truncated':False},'pppd':{'exit':0,'text':'','truncated':False}}
    keep({'kind':'fork-ppp-lac-stop','role':'P','unit':unit,'invocationId':'d'*32,'before':state,'after':stopped,'stopExit':0,
          'signal':15,'requestedUs':200,'sigtermUs':210,'stoppedUs':220,'observedUs':230,
          'failure':None,'snapshots':{'afterStop':snap,'atFailure':None}})
    context.record({'kind':'hold','phase':'no-native-case','private':'not exported'})
    context.record({'kind':'reserve-change-timing','phase':'add-preview',
                    'operationId':'12345678-1234-4234-8234-123456789abc',
                    'elapsedMs':14010,'budgetMs':30000,'completed':True,'private':'not exported'})
    context.record({'kind':'fork-ppp-r1-baseline-main','operationId':'12345678-1234-4234-8234-123456789abc',
                    'panelMainSha256ByDialer':{'A':'a'*64,'B':'a'*64},'nativeMainSha256':'b'*64,
                    'panelReadUnixNs':[1,2],'nativeReadUnixNs':[3,4],'private':'not exported'})
    keep({'kind':'fork-ppp-unit','role':'P','unit':'c3-testb-lac-ipsec.service','reason':'FORK_PPP_UNIT_NOT_RUNNING',
          'commands':{name:{'exit':0,'stdout':'fixture','stderr':'','truncated':False}
                      for name in ('show','kernelDenied','journalUnit','journalStock','ipLink','xl2tpdRunDir')},
          'kernel':{'pppDevice':True,'modules':{'l2tp_ppp':True},'pidsEvents':{'root':0}}})
    from vm_guest import IKE_SNAPSHOT_COMMANDS
    keep({'kind':'fork-ppp-ike','reason':'FORK_PPP_DEADLINE','sides':{role:{'boot':context.roles[role]['boot'],
          'error':None,'commands':{name:{'exit':0,'stdout':'a'*cap,'stderr':'','truncated':False}
                                  for name,cap in IKE_SNAPSHOT_COMMANDS.items()}} for role in ('P','R1')}})
    from vm_guest import PPP_SNAPSHOT_COMMANDS
    keep({'kind':'fork-ppp-ppp','reason':'FORK_PPP_CONTROL_FIFO','sides':{role:{'boot':context.roles[role]['boot'],
          'error':None,'commands':{name:{'exit':0,'stdout':'b'*cap,'stderr':'','truncated':False}
                                  for name,cap in PPP_SNAPSHOT_COMMANDS.items()}} for role in ('P','R1')}})
    keep({'kind':'fork-ppp-fabric','reason':'FORK_PPP_FABRIC_CHANGED','boot':context.roles['P']['boot'],
          'tables':{'routes6':{'removed':[],'added':[{'dev':'test0','dst':'2001:db8::/64'}],'order':None}}})
    frame = {'file':'vm_fork_ppp.py','function':'fifo','line':7}
    keep({'kind':'fork-ppp-failure','primary':{'code':'FORK_PPP_OBSERVATION_INVALID','frame':frame,'unit':None,'state':None,
          'observer':{'phase':'opening','exc_type':'KeyError','message':repr('ifindex'),
                      'frame':{'file':'r1_ppp.py','function':'kernel_session','line':99}}},
          'cleanup':[{'code':'FORK_PPP_UNIT_STOP_UNVERIFIED','frame':dict(frame,function='stop'),
                      'unit':'c3-testb-lac-ipsec.service','state':{'ActiveState':'failed','Job':''},
                      'stop':{'before':{'ActiveState':'active','MainPID':'42'},'exit':0}}]})
    raise RuntimeError('SIMPLE_FORK_BASELINE_TEST_WITHOUT_NATIVE')
'''.replace(b'EXPECTED_CONTINUATION', repr(continuation).encode())
        child_source = '''import json, os, pathlib, sys, types
sys.path.insert(0, sys.argv[1]); import vm_guest as g, vm_panel as panel
g.EXERCISE_ROOT = pathlib.Path(sys.argv[2]); g.EXERCISE_SOURCE_UID = os.geteuid()
request, manifest = sys.argv[3].encode(), json.loads(sys.argv[4]); data = g.activation_args(request, manifest)
nonce = data['nonce']
def emit(raw):
    sys.stdout.buffer.write(raw); sys.stdout.buffer.flush()
from vm import ACTIVATION_PHASES
for label in ACTIVATION_PHASES[1:ACTIVATION_PHASES.index('CLEANUP')]:
    emit(f'PANEL_PHASE {nonce} {label}\\n'.encode())
try:
    g.run_activation(panel,data,manifest,types.SimpleNamespace(check=lambda: 10),
                     g.WorkerRPC(nonce,emit,sys.stdin.buffer,lambda: False),emit)
except RuntimeError as exc:
    assert str(exc) == 'SIMPLE_FORK_BASELINE_TEST_WITHOUT_NATIVE', str(exc)
    emit(g.serial_frame('PANEL_CASE_HOLD', {'nonce':nonce,'reason':str(exc)}))
else:
    raise AssertionError('fixture must HOLD, not claim a native case')
emit(f'PANEL_PHASE {nonce} CLEANUP\\n'.encode())
emit(g.serial_frame('PANEL',{'nonce':nonce,'boot':data['roles']['P']['boot'],
     'payloadSha256':manifest['files']['panel_payload'][1],'status':'HOLD','reason':'PANEL_EXERCISE_FAILED',
     'waits':{},'disposed':True}))
'''
        peer, serial = socket.socketpair()
        with tempfile.TemporaryDirectory() as d, peer, serial, serial.makefile('rwb', buffering=0) as wire, vm.Fabric() as fabric:
            root = Path(d)
            path = root/'vm_fork_entry.py'
            path.write_bytes(entry)
            path.chmod(0o400)
            manifest = {'role':'P', 'files': {'panel_payload':[1,payload_sha], 'lac_debs':[1,relay['archiveSha256']],
                guest.SOURCE_PREFIX+path.name:[len(entry),l.digest(path)]}}
            peer.settimeout(.2)
            vms[0]['socket'], vms[0]['buffer'] = peer, b''
            def start(nonce, seconds, request):
                return sp.Popen([sys.executable, '-IB', '-c', child_source, str(l.HERE), str(root), request.decode(), json.dumps(manifest)],
                                stdin=sp.PIPE, stdout=sp.PIPE, bufsize=0, start_new_session=True)
            def supervise():
                command = wire.readline(guest.SERIAL_LIMIT).rstrip(b'\n')
                command_data = guest.activation_args(command, manifest, runtime['challenge'])
                self.assertEqual(command_data['hostBoot'], host_boot)
                stop = guest.supervise_panel(wire, serial.sendall, command, manifest, runtime['challenge'])
                self.assertEqual(stop, b'POWEROFF')
                serial.sendall(b'POWERDOWN\n')
            with patch.object(guest, 'start_panel', side_effect=start) as start_mock, patch.object(vm, 'WORK', root), \
                 ThreadPoolExecutor(1) as pool, vm.FaultBridge(fabric, nonce, time.monotonic()+20) as bridge:
                future = pool.submit(supervise)
                try:
                    reply = vm.qualify_panel(vms, rows, plan, time.monotonic()+50,
                                            activation=(seeds, runtime, relay, host_boot), bridge=bridge,
                                            continuation=continuation)
                    self.assertEqual(reply['status'], 'HOLD')
                    candidate = l.load(root/'activation-receipt.json')
                    self.assertIsNone(candidate['case'])
                    self.assertEqual(candidate['reason'], 'SIMPLE_FORK_BASELINE_TEST_WITHOUT_NATIVE')
                    self.assertEqual(len(bridge.receipts), 3)
                    self.assertIsNone(fabric._cut)
                    evidence = list((root/'native-evidence').iterdir())
                    self.assertEqual(len(evidence), 4)
                    lac = root/'fork-ppp-lac-stop.json'
                    self.assertGreater(lac.stat().st_size, guest.SERIAL_LIMIT)
                    self.assertEqual(lac.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(l.load(root/'fork-ppp-lac-stop.sha256.json')['sha256'], l.digest(lac))
                    self.assertEqual(l.load(lac)['after']['Result'], 'success')
                    failure_receipt = root/'fork-ppp-start-unit.json'
                    self.assertEqual(l.load(failure_receipt)['unit'], 'c3-testb-lac-ipsec.service')
                    self.assertEqual(failure_receipt.stat().st_mode & 0o777, 0o600)
                    ike_file = root/'fork-ppp-ike.json'
                    self.assertGreater(ike_file.stat().st_size, guest.SERIAL_LIMIT)
                    self.assertEqual(l.load(root/'fork-ppp-ike-fabric.json')['snapshotSha256'], l.digest(ike_file))
                    self.assertEqual({k:v['boot'] for k,v in l.load(ike_file)['sides'].items()},
                                     {k:rows[k]['boot'] for k in ('P','R1')})
                    ppp_file = root/'fork-ppp-unit.json'
                    self.assertGreater(ppp_file.stat().st_size, guest.SERIAL_LIMIT)
                    self.assertEqual(l.load(ppp_file)['reason'], 'FORK_PPP_CONTROL_FIFO')
                    self.assertEqual(l.load(root/'fork-ppp-fabric.json')['tables']['routes6']['added'],
                                     [{'dev':'test0','dst':'2001:db8::/64'}])
                    self.assertEqual(l.load(root/'fork-ppp-failure.json')['cleanup'][0]['state']['Job'], '')
                    caller = root/'fake-outer'
                    (caller/'vm').mkdir(parents=True)
                    (caller/'vm'/'fork-ppp-failure.json').write_bytes((root/'fork-ppp-failure.json').read_bytes())
                    joined_failure = vm.failure_receipt(caller,'FORK_PPP_UNIT_STOP_UNVERIFIED',[])
                    self.assertEqual(joined_failure['error'], 'FORK_PPP_OBSERVATION_INVALID')
                    self.assertEqual(joined_failure['primary']['observer']['frame']['function'], 'kernel_session')
                    self.assertEqual([err['code'] for err in joined_failure['cleanup']], ['FORK_PPP_UNIT_STOP_UNVERIFIED'])
                    self.assertEqual(joined_failure['cleanup'][0]['stop'],
                                     {'before':{'ActiveState':'active','MainPID':'42'},'exit':0})
                    with self.assertRaisesRegex(l.Hold, 'VM_FAULT_LISTENER_EVIDENCE'):
                        vm.check_listener_evidence({**bridge.spent[0], 'listenerProofSha256':bridge.spent[1]['listenerProofSha256']},
                                                   root/'native-evidence')
                    log = (root/'activation-progress.jsonl').read_text()
                    self.assertNotIn('not exported', log)
                    timing, = (r for r in map(json.loads, log.splitlines()) if r['kind'] == 'reserve-change-timing')
                    self.assertEqual((timing['phase'],timing['elapsedMs'],timing['budgetMs'],timing['completed']),
                                     ('add-preview',14010,30000,True))
                    self.assertEqual(timing['operationId'],'12345678-1234-4234-8234-123456789abc')
                    comparison, = (r for r in map(json.loads, log.splitlines()) if r['kind'] == 'fork-ppp-r1-baseline-main')
                    self.assertEqual(comparison['panelMainSha256ByDialer'], {'A':'a'*64, 'B':'a'*64})
                    self.assertEqual(comparison['nativeMainSha256'], 'b'*64)
                    self.assertEqual((comparison['panelReadUnixNs'], comparison['nativeReadUnixNs']), ([1,2], [3,4]))
                    peer.sendall(b'POWEROFF\n')
                    vm.powerdown_ack(vms[0], time.monotonic()+3)
                    future.result(timeout=3)
                    start_mock.assert_called_once()
                finally:
                    peer.shutdown(socket.SHUT_RDWR)

    def test_original_disposal_joins_real_creator_waits_and_removes_only_bound_media(self):
        script = '''import socket,sys
s=socket.socket(fileno=int(sys.argv[1]))
assert s.recv(64) == b'POWEROFF\\n'
s.sendall(b'POWERDOWN\\n')
print('reboot: Power down',flush=True)
'''
        with tempfile.TemporaryDirectory() as d, patch.object(vm, 'WORK', Path(d)):
            vms, overlays, seeds = [], {}, {}
            try:
                for role in l.ROLES:
                    for extension, tracked in (('qcow2', overlays), ('seed', seeds)):
                        path = Path(d)/(role+'.'+extension)
                        path.touch()
                        tracked[path] = l.ident(path.lstat())
                    peer, child = socket.socketpair()
                    with child, (Path(d)/(role+'.console')).open('wb') as out:
                        proc = sp.Popen([sys.executable, '-IB', '-c', script, str(child.fileno())], stdout=out,
                                        pass_fds=(child.fileno(),), stdin=sp.DEVNULL)
                    peer.settimeout(.2)
                    vms.append(dict(role=role, proc=proc, socket=peer, buffer=b'',
                                    qmp=Path(d)/(role+'.qmp'), serial=Path(d)/(role+'.serial')))
                receipt = vm.dispose(vms, overlays, seeds, True)
                self.assertTrue(vm.clean_disposal(receipt))
                self.assertTrue(all(not path.exists() for path in (*overlays,*seeds)))
                self.assertEqual(receipt, l.load(Path(d)/'waits.json'))
            finally:
                for row in vms:
                    row['socket'].close()
                    if row['proc'].poll() is None:
                        row['proc'].kill()
                    row['proc'].wait(timeout=3)

    def test_vm_selection_is_test_only_and_has_independent_limits(self):
        work = Path('/owned')
        name = 'hermes-testb-five-0123456789abcdef.scope'
        oci = l.scope_command(work, name, 'test-b', 'oci')
        args = l.scope_command(work, name, 'test-b', 'vm')
        self.assertIn('/usr/bin/unshare', oci)
        self.assertIn(work/'harness/native.py', oci)
        self.assertNotIn('/usr/bin/unshare', args)  # bwrap inside the original scope
        self.assertIn(work/'harness/vm.py', args)
        self.assertIn('MemoryMax=12G', oci)
        self.assertIn(f'MemoryMax={10 << 30}', args)
        self.assertIn('TasksMax=1600', args)
        self.assertIn('Delegate=pids', args)
        self.assertIn('CPUQuota=500%', args)
        self.assertIn(f'MemoryHigh={9 << 30}', args)
        self.assertIn('MemorySwapMax=0', args)
        self.assertIn(f'RuntimeMaxSec={l.VM_SCOPE_SECONDS}s', args)
        self.assertIn(f'{l.VM_WATCHDOG_SECONDS}s', args)
        self.assertGreater(l.VM_SCOPE_SECONDS, l.VM_WATCHDOG_SECONDS)
        self.assertGreaterEqual(l.VM_WATCHDOG_SECONDS - l.VM_CONTROLLER_SECONDS, 20)
        self.assertEqual(vm.MAX_PANEL_SECONDS, panel.MAX_PANEL_SECONDS)
        self.assertEqual(vm.MAX_ACTIVATION_SECONDS, panel.MAX_EXERCISE_SECONDS)
        self.assertEqual(vm.MAX_PANEL_SECONDS, 880)
        self.assertEqual(vm.MAX_ACTIVATION_SECONDS, 1610)
        overhead = (vm.RUNTIME_CUTOFF_SECONDS + vm.PANEL_RETURN_SECONDS +
                    vm.PANEL_ADMISSION_SECONDS + vm.DISPOSAL_SECONDS)
        self.assertGreaterEqual(l.VM_CONTROLLER_SECONDS, overhead + vm.MAX_PANEL_SECONDS)
        self.assertGreaterEqual(l.VM_EXERCISE_CONTROLLER_SECONDS, overhead + vm.MAX_ACTIVATION_SECONDS)
        self.assertGreaterEqual(l.VM_EXERCISE_WATCHDOG_SECONDS - l.VM_EXERCISE_CONTROLLER_SECONDS, 20)
        self.assertGreater(l.VM_EXERCISE_SCOPE_SECONDS, l.VM_EXERCISE_WATCHDOG_SECONDS)
        activated = l.scope_command(work, name, 'test-b', 'vm', l.VM_EXERCISE)
        self.assertIn(f'RuntimeMaxSec={l.VM_EXERCISE_SCOPE_SECONDS}s', activated)
        self.assertIn(f'{l.VM_EXERCISE_WATCHDOG_SECONDS}s', activated)
        with self.assertRaisesRegex(l.Hold, 'VM_TEST_B_ONLY'):
            l.scope_command(work, name, 'bootstrap', 'vm')

    def test_checks_original_flock_without_taking_one(self):
        with tempfile.TemporaryDirectory() as d, (Path(d)/'lock').open('xb') as fd:
            path = Path(fd.name)
            owner = {'pid': os.getpid(), 'lockFd': fd.fileno()}
            with patch.object(l, 'LOCK', path), patch.object(l, 'LOCK_ID', l.ident(path.stat())):
                with self.assertRaisesRegex(l.Hold, 'OUTER_SHARED_FLOCK_NOT_HELD'):
                    vm.owner_holds_lock(owner)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                vm.owner_holds_lock(owner)
                with self.assertRaisesRegex(l.Hold, 'OUTER_SHARED_FLOCK_NOT_HELD'):
                    vm.owner_holds_lock({**owner, 'lockFd': fd.fileno() + 10000})
                path.rename(Path(d)/'preserved')
                path.touch()
                with self.assertRaisesRegex(l.Hold, 'SHARED_LOCK_CHANGED'):
                    vm.owner_holds_lock(owner)

    def test_vm_accepts_intrinsic_local_route_but_no_fabric_or_nexthop(self):
        row = {'type': 'local', 'dst': '::1', 'dev': 'lo', 'table': 'local', 'protocol': 'kernel',
               'metric': 0, 'flags': [], 'pref': 'medium'}
        row4 = {'type': 'broadcast', 'dst': '127.255.255.255', 'dev': 'lo', 'table': 'local', 'protocol': 'kernel',
                'scope': 'link', 'prefsrc': '127.0.0.1', 'flags': []}
        vm.check_sandbox_routes(['lo'], {'-4': [row4], '-6': [row]})
        vm.check_sandbox_routes(['lo'], {'-4': [], '-6': []})
        for links, routes in ((['lo', 'test0'], {'-4': [], '-6': [row]}),
                              (['lo'], {'-4': [], '-6': [{**row, 'gateway': '::2'}]}),
                              (['lo'], {'-4': [{'dst': 'default'}], '-6': [row]})):
            with self.assertRaisesRegex(l.Hold, 'VM_NAMESPACE_NOT_ROUTE_FREE'):
                vm.check_sandbox_routes(links, routes)

    def live(self):
        rows, guests = {}, []
        for pid, role in enumerate(l.ROLES, 2):
            boot, dmi, nonce = str(uuid.uuid4()), str(uuid.uuid4()), uuid.uuid4().hex
            rows[role] = dict(role=role, boot=boot, dmi=dmi, nonce=nonce, pidInSandbox=pid, overlayInode=(1, pid),
                              release=vm.RELEASE, pid1='systemd', address=l.ROLES[role], mac=mac(role),
                              slot=guest.slot(role), filesSha256='0'*64)
            guests.append(dict(role=role, proc=SimpleNamespace(pid=pid, poll=Mock(return_value=None)),
                               dmi=dmi, challenge=nonce, qmp=Path(role), overlay=(1, pid)))
        return rows, guests

    def runtime(self, rows):
        nonce = uuid.uuid4().hex
        remote = {r: {**{k: v for k, v in row.items() if k not in ('pidInSandbox', 'overlayInode')}, 'nonce': nonce}
                  for r, row in rows.items()}
        before = {r: dict(rx=1, tx=1, undelivered=0, rejected=0) for r in rows}
        after = {r: dict(rx=2, tx=2, undelivered=0, rejected=1) for r in rows}
        return dict(status=vm.SUBSTRATE, sshFrom='P', challenge=nonce, ssh=remote, before=before, after=after,
                    atNs=1), {r: dict(slot=row['slot'], filesSha256=row['filesSha256']) for r, row in rows.items()}

    @patch.object(vm, 'gate')
    def test_admission_requires_original_five_live_and_emits_only_hold(self, _gate):
        rows, guests = self.live()
        substrate, _ = self.runtime(rows)
        host = str(uuid.uuid4())
        with patch.object(vm, 'qmp', side_effect=lambda path, proc, deadline: (
                {'status': 'running', 'running': True}, {'UUID': rows[path.name]['dmi']}, [])) as qmp:
            receipt = vm.live_admission(guests, rows, host, substrate)
            self.assertEqual(qmp.call_count, 5)
        self.assertEqual(receipt['status'], 'HOLD')
        self.assertEqual(receipt['reason'], vm.PRODUCT_HOLD)
        self.assertEqual(receipt['productDispatches'], 0)
        self.assertEqual(set(receipt['productPhases'].values()), {'not-exercised'})
        self.assertTrue(receipt['allFiveAlive'])
        self.assertEqual(set(receipt['guests']), set(l.ROLES))
        with patch.object(vm, 'qmp', side_effect=AssertionError('must fail before QMP')):
            for bad in (guests[:-1], [*guests[:-1], guests[0]], [*guests[:-1], {**guests[-1], 'challenge': 'stale'}]):
                with self.assertRaisesRegex(l.Hold, 'VM_LIVE_IDENTITY'):
                    vm.live_admission(bad, rows, host, substrate)
            with self.assertRaisesRegex(l.Hold, 'VM_LIVE_IDENTITY'):
                vm.live_admission(guests, rows, rows['P']['boot'], substrate)
            guests[-1]['proc'].poll.return_value = 0
            with self.assertRaisesRegex(l.Hold, 'VM_LIVE_IDENTITY'):
                vm.live_admission(guests, rows, host, substrate)

    def test_clean_disposal_requires_every_original_wait_not_just_exit_zero(self):
        row = {'exit': 0, 'forcedTeardown': False, 'kernelPoweredDown': True, 'qemuSocketsRemoved': True}
        receipt = {'waits': {r: dict(row) for r in l.ROLES}, 'powerdownAcknowledgedByAll': True, 'allOverlaysRemoved': True,
                   'allSeedsRemoved': True}
        self.assertTrue(vm.clean_disposal(receipt))
        for key in ('forcedTeardown', 'kernelPoweredDown', 'qemuSocketsRemoved'):
            with self.subTest(key=key):
                receipt['waits']['P'][key] = not row[key]
                self.assertFalse(vm.clean_disposal(receipt))
                receipt['waits']['P'][key] = row[key]
        receipt['waits'].pop('R2')
        self.assertFalse(vm.clean_disposal(receipt))

    @patch.object(vm, 'gate')
    def test_exit_verifier_refuses_admission_after_powerdown_or_from_other_run(self, _gate):
        rows, guests = self.live()
        runtime, seeds = self.runtime(rows)
        host = str(uuid.uuid4())
        with patch.object(vm, 'qmp', side_effect=lambda path, proc, deadline: (
                {'status': 'running', 'running': True}, {'UUID': rows[path.name]['dmi']}, [])):
            admission = vm.live_admission(guests, rows, host, runtime)
        proof = {'status': 'VM_BACKEND_SEEDED_BOOT', 'allFiveAlive': True, 'hostBoot': host, 'guests': rows}
        waits = {'powerdownStartedNs': admission['atNs']+1, 'atNs': admission['atNs']+2}
        vm.check_receipts(proof, runtime, admission, waits, seeds, host)
        with self.assertRaisesRegex(l.Hold, 'VM_ADMISSION_RECEIPT'):
            vm.check_receipts(proof, runtime, {**admission, 'atNs': waits['atNs']}, waits, seeds, host)
        other, _ = self.live()
        with self.assertRaisesRegex(l.Hold, 'VM_ADMISSION_RECEIPT'):
            vm.check_receipts({**proof, 'guests': other}, runtime, admission, waits, seeds, host)

    def test_panel_frame_needs_same_boot_nonce_bytes_and_original_waits(self):
        plan = {'candidateSha256': '1'*64, 'indexSha256': '2'*64, 'payloadSha256': '3'*64, 'version': '1.6.76'}
        nonce, boot = uuid.uuid4().hex, str(uuid.uuid4())
        ready = {**plan, 'nonce': nonce, 'boot': boot, 'status': panel.READY, 'disposed': True,
                 'majoritySeedVerified': True, 'replicaSetId': '4'*24, 'checks': panel.HTTP_CHECKS,
                 'openingCensus': dict.fromkeys(panel.OPENING_COLLECTIONS, 0),
                 'waits': dict.fromkeys(panel.PORTS, 0)}
        vm.check_panel(ready, plan, boot, nonce)
        self.assertEqual(vm.admission_reason(ready), vm.OWNER_HOLD)
        for changed in ({'nonce': '0'*32}, {'boot': str(uuid.uuid4())}, {'payloadSha256': '5'*64},
                        {'indexSha256': '5'*64}, {'checks': {}}, {'disposed': False}, {'waits': {'panel': 0}},
                        {'openingCensus': {}}, {'openingCensus': {**ready['openingCensus'], 'hynodes': False}},
                        {'openingCensus': {**ready['openingCensus'], 'relayl2tpstates': 1}},
                        {'waits': {'panel': -9, 'mongo': 0, 'redis': 0}}):
            with self.subTest(changed=changed), self.assertRaisesRegex(l.Hold, 'VM_PANEL_(IDENTITY|READINESS)'):
                vm.check_panel({**ready, **changed}, plan, boot, nonce)
        refusal = {'nonce': nonce, 'boot': boot, 'payloadSha256': plan['payloadSha256'], 'status': 'HOLD',
                   'reason': 'PANEL_RENDERED_VERSION', 'disposed': True, 'waits': ready['waits']}
        vm.check_panel(refusal, plan, boot, nonce)
        self.assertEqual(vm.admission_reason(refusal), vm.PANEL_HOLD)

    @patch.object(vm, 'gate')
    def test_panel_deadline_preserves_last_sanitized_phase_and_powerdown_can_drain(self, _gate):
        rows, vms = self.live()
        portal = vms[0]
        portal['socket'] = Mock()
        nonce = '9'*32
        plan = {'payloadSha256': '3'*64}
        with tempfile.TemporaryDirectory() as tmp, patch.object(vm, 'WORK', Path(tmp)), \
             patch.object(vm.uuid, 'uuid4', return_value=SimpleNamespace(hex=nonce)), \
             patch.object(vm, 'serial_line', side_effect=[f'PANEL_PHASE {nonce} ACCEPTED',
                 f'PANEL_PHASE {nonce} NETWORK', l.Hold('VM_SERIAL_DEADLINE:P'),
                 f'PANEL_PHASE {nonce} WORKER', 'POWERDOWN']) as serial:
            with self.assertRaisesRegex(l.Hold, 'VM_SERIAL_DEADLINE:P'):
                vm.qualify_panel(vms, rows, plan, time.monotonic()+vm.MAX_PANEL_SECONDS+vm.PANEL_RETURN_SECONDS+5)
            rows = [json.loads(line) for line in (Path(tmp)/'panel-progress.jsonl').read_text().splitlines()]
            self.assertEqual([row['phase'] for row in rows], ['ACCEPTED', 'NETWORK'])
            self.assertTrue(all(set(row) == {'phase', 'atNs'} for row in rows))
            self.assertEqual(portal['socket'].sendall.call_args.args, (f'PANEL {nonce} {vm.MAX_PANEL_SECONDS}\n'.encode(),))
            vm.powerdown_ack(portal, time.monotonic()+1)
            self.assertTrue(serial.call_args.kwargs['exiting'])

    def test_panel_progress_refuses_replay_unknown_or_unbound_frame(self):
        nonce = '9'*32
        for line in (f'PANEL_PHASE {nonce} NETWORK', f'PANEL_PHASE {nonce} private-data',
                     f'PANEL_PHASE {"8"*32} WORKER'):
            with self.subTest(line=line), self.assertRaisesRegex(l.Hold, 'VM_PANEL_PHASE'):
                vm.panel_phase(line, nonce, 'NETWORK')

    @patch.object(vm, 'gate')
    def test_incomplete_panel_never_joins_late_result_as_readiness(self, _gate):
        nonce = '9'*32
        portal = {'role': 'P', 'panelProgress': {'nonce': nonce, 'phase': 'AUTH_HTTP', 'pending': True}}
        late = 'PANEL '+json.dumps({'nonce': nonce})
        with patch.object(vm, 'serial_line', side_effect=['PANEL_PHASE '+nonce+' CLEANUP', late, 'POWERDOWN']) as serial:
            vm.powerdown_ack(portal, time.monotonic()+1)
        self.assertEqual(serial.call_count, 3)
        self.assertFalse(portal['panelProgress']['pending'])
        self.assertNotIn('panel', portal)

    def test_real_gate_rejects_wrong_ssh_boot_digest_or_no_guest_l2(self):
        rows, _ = self.live()
        runtime, seeds = self.runtime(rows)
        host = str(uuid.uuid4())
        def check(remote, after):
            vm.check_stock_ssh(rows, seeds, host, runtime['challenge'], remote, runtime['before'], after)
        check(runtime['ssh'], runtime['after'])
        for change in ({'boot': rows['B']['boot']}, {'filesSha256': '1'*64}, {'nonce': rows['A']['nonce']}):
            with self.assertRaisesRegex(l.Hold, 'VM_(ATTESTATION|SSH_BOOKENDS):A'):
                check({**runtime['ssh'], 'A': {**runtime['ssh']['A'], **change}}, runtime['after'])
        with self.assertRaisesRegex(l.Hold, 'VM_SSH_BOOKENDS:R2'):
            check(runtime['ssh'], {**runtime['after'], 'R2': runtime['before']['R2']})
