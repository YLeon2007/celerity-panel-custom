"""No VM boot: real activation framing and typed verifier with modeled native I/O."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import launcher as l
import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm
import vm_guest as guest
import vm_panel as panel
import vm_prepare as prep
from test_simple_fork_scenario import Lab
from test_vm_fork_managed import modeled_r2_mark

NONCE = '1'*32
MARKER = 'exercise-vm_fork_managed.py'
RELEASE = 'exercise-vm_fork_release.py'
OVERLAY = {'NODE_USE_ENV_PROXY': '1', 'HTTPS_PROXY': 'http://127.0.0.1:18444',
           'NO_PROXY': '127.0.0.1,localhost,::1,10.77.57.2,10.77.57.3,10.77.57.4,10.77.57.5,10.77.57.6',
           'NODE_EXTRA_CA_CERTS': '/run/c3-testb-release/ca.pem'}
EXERCISE_ENV = {'CC_AGENT_OFFLINE_KIT_DIR': str(guest.AGENT_KIT_ROOT), 'C3_REBUILD_L2TP_INSTALL_ENABLED': 'true',
                'C3_REBUILD_SIMPLE_FORK_PROBES':'{"default":{"host":"default.fixture.invalid"},"geo":{"host":"geo.fixture.invalid"}}'}
MANAGED_LABELS = tuple(k for k in scenario.PPP_LABELS if k not in ('before-remove','after-remove'))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def op(number):
    return f'10000000-0000-4000-8000-{number:012d}'


class MirrorTests(unittest.TestCase):
    def test_terminal_fields_allow_exact_outcomes_but_not_arbitrary_output(self):
        from vm_fork_broadcast import Hold, terminal_fields
        row = {'kind': 'managed-terminal', 'phase': 'xray', 'operationId': op(9),
               'status': 'unknown', 'reasons': ['LOCK_UNCONFIRMED', 'AFTER_FAILURE']}
        self.assertEqual(terminal_fields(row | {'stderr': 'private'}),
                         {'status': 'unknown', 'reasons': ['LOCK_UNCONFIRMED', 'AFTER_FAILURE']})
        for patch in ({'phase': 'unknown'}, {'status': 'running'}, {'reasons': ['private', None]},
                      {'reasons': ['LOCK_UNCONFIRMED']}, {'operationId': 'foreign'}):
            with self.assertRaisesRegex(Hold, 'TERMINAL_FIELDS'):
                terminal_fields(row | patch)

    def test_panel_only_environment_and_exact_allowlist(self):
        def probe(options):
            with tempfile.TemporaryDirectory() as d:
                runtime = Path(d)
                app = runtime/'app'
                app.mkdir()
                environments = {}

                def launch(argv, *, env, **kw):
                    child = Mock(pid=42, stdin=io.BytesIO())
                    child.poll.return_value = None
                    child.wait.return_value = 0
                    child.terminate.side_effect = lambda: setattr(child.poll, 'return_value', 0)
                    environments['panel' if argv[-1] == 'serve' else argv[0].name] = env
                    return child

                def bootstrap(argv, *, env, **kw):
                    environments['bootstrap'] = env
                    return SimpleNamespace(returncode=0, stdout=b'{"replicaId":"000000000000000000000001"}', stderr=b'')

                stream = Mock()
                stream.readline.return_value = b'+PONG\r\n'
                conn = Mock()
                conn.makefile.return_value = nullcontext(stream)
                with patch.object(panel.sp, 'Popen', side_effect=launch), patch.object(panel.sp, 'run', side_effect=bootstrap), \
                     patch.object(panel, 'listeners', side_effect=lambda ports: {p: [42] if len(ports) == 1 else [] for p in ports}), \
                     patch.object(panel, 'owned'), patch.object(panel.socket, 'create_connection', return_value=nullcontext(conn)), \
                     patch.object(panel, 'request', side_effect=ConnectionRefusedError), \
                     patch.object(panel, 'health_deadline', side_effect=lambda now, end: now+.03):
                    with self.assertRaisesRegex(RuntimeError, 'PANEL_TIMEOUT_HEALTH_NO_LISTENER'):
                        panel.probe(runtime, {}, NONCE, app=app, exercise=lambda _: None,
                                    exercise_environment=EXERCISE_ENV, **options)
                self.assertEqual(set(environments), {'panel','mongod','redis-server','bootstrap'})
                self.assertFalse((runtime/'state').exists())
                return environments

        env_before = {k: os.environ.get(k) for k in OVERLAY}
        ordinary = probe({})
        managed = probe({'release_environment': OVERLAY})
        self.assertEqual(managed['panel'], ordinary['panel'] | OVERLAY | {
            # Only disposable independently randomized DB names differ between runs.
            'MONGO_URI': managed['panel']['MONGO_URI'], 'HOME': managed['panel']['HOME'], 'TMPDIR': managed['panel']['TMPDIR']})
        self.assertTrue(all(OVERLAY.keys().isdisjoint(managed[name]) for name in ('mongod','redis-server','bootstrap')))
        self.assertEqual({k: os.environ.get(k) for k in OVERLAY}, env_before)
        for invalid in ({}, OVERLAY | {'NODE_OPTIONS': 'unapproved'}, OVERLAY | {'HTTPS_PROXY': 'http://127.0.0.2:9'},
                        OVERLAY | {'NO_PROXY': '127.0.0.1,localhost,::1'}, OVERLAY | {'NO_PROXY': '*'}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, 'PANEL_RELEASE_ENVIRONMENT'):
                panel.probe(None, {}, NONCE, app=Path('/unused'), exercise=lambda _: None,
                            exercise_environment=EXERCISE_ENV, release_environment=invalid)
        with self.assertRaisesRegex(RuntimeError, 'PANEL_RELEASE_ENVIRONMENT'):
            panel.probe(None, {}, NONCE, app=Path('/unused'), release_environment=OVERLAY)

    def test_guest_requires_an_admitted_release_module_and_owns_its_lifetime(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            mirror = root/'vm_fork_release.py'
            events = []
            builtins_source = '''from contextlib import contextmanager
@contextmanager
def serve():
    import managed_test_hooks
    managed_test_hooks.events.append('enter')
    try:
        yield managed_test_hooks.overlay
    finally:
        managed_test_hooks.events.append('exit')
'''.encode()
            mirror.write_bytes(builtins_source)
            mirror.chmod(0o400)
            worker = root/'panel.py'
            worker.write_bytes(b'from managed_test_hooks import runtime\nunpack, probe, Refusal, install_exercise_traces = runtime\n')
            payload = root/'payload'
            kit = root/'kit'
            kit.mkdir()
            files = {'panel_worker':[worker.stat().st_size,l.digest(worker)], 'panel_payload':[1,sha256(b'x').hexdigest()]}
            for name, filename in guest.AGENT_KIT_FILES.items():
                path = kit/filename
                path.write_bytes(b'kit')
                path.chmod(0o444)
                files[name] = [path.stat().st_size,l.digest(path)]
            enrolled = [len(builtins_source),sha256(builtins_source).hexdigest()]
            activation = {'roles':{'P':{'nonce':NONCE}}}

            def run_probe(_runtime, plan, nonce, **kw):
                events.append('panel')
                self.assertEqual(kw.get('release_environment'), OVERLAY if files_case.get(MARKER) else None)
                if files_case.get(MARKER):
                    self.assertEqual(events, ['enter','panel'])
                    raise panel.Refusal('PANEL_TEST_REFUSAL', {'panel': 0}, True)
                return {'status': panel.READY, 'waits': {}, 'disposed': True}

            hooks = SimpleNamespace(events=events, overlay=OVERLAY,
                runtime=(lambda *a, **k: {},run_probe,panel.Refusal,lambda _: None))
            # The nonroot host must model the guest's root-owned preinstalled
            # agent kit; still check the real bytes, modes and exercise pin.
            real_lstat = Path.lstat
            def lstat(path):
                st = real_lstat(path)
                return SimpleNamespace(st_mode=st.st_mode, st_uid=0, st_size=st.st_size) if path.parent == kit else st

            with patch.dict(sys.modules, {'managed_test_hooks': hooks, 'vm_fork_release': SimpleNamespace(serve=lambda: self.fail('ambient mirror'))}), \
                 patch.multiple(guest, RUN=root, PANEL_WORKER=worker, PANEL_PAYLOAD=payload, EXERCISE_ROOT=root,
                                EXERCISE_SOURCE_UID=os.getuid(), AGENT_KIT_ROOT=kit), \
                 patch.object(guest, 'observe', return_value=activation['roles']['P']), patch.object(guest, 'net', return_value=()), \
                 patch.object(guest, 'network_ok'), patch.object(guest, 'put'), patch.object(guest, 'panel_identity',
                     return_value={'payloadSha256': files['panel_payload'][1]}), patch.object(Path, 'lstat', lstat):
                for extra, expected, trace in [({}, panel.READY, ['panel']),
                        ({MARKER: [1,'2'*64]}, 'PANEL_ACTIVATION_SOURCE', []),
                        ({MARKER: [1,'2'*64],RELEASE:[enrolled[0],'0'*64]}, 'PANEL_ACTIVATION_SOURCE_PIN', []),
                        ({MARKER: [1,'2'*64],RELEASE:enrolled}, 'PANEL_TEST_REFUSAL', ['enter','panel','exit'])]:
                    files_case = files | extra
                    events.clear()
                    payload.write_bytes(b'x')
                    row = guest.panel_probe(NONCE, 20, {'files': files_case, 'mac': 'test'}, lambda _: None, lambda: False,
                                            activation=activation)
                    self.assertEqual(row.get('reason',row['status']), expected)
                    self.assertEqual(trace, events)
                events.clear()
                payload.write_bytes(b'x')
                row = guest.panel_probe(NONCE, 20, {'files':files_case, 'mac':'test'}, lambda _: None, lambda: False)
                self.assertEqual(row['reason'], 'PANEL_ACTIVATION_MODE')
                self.assertEqual(events, [])


class SerialCaseTests(unittest.TestCase):
    def replay(self, managed):
        lab = Lab(self)
        lab.plan = replace(lab.plan, dwell_seconds=baseline.STOCK_DWELL_SECONDS,
                           limits=replace(lab.plan.limits, recover=20))
        roles = {role: {'address': addr, 'boot': op(i+10), 'dmi': op(i+20)}
                 for i, (role, addr) in enumerate(l.ROLES.items())}
        data = {'nonce':NONCE, 'hostBoot':op(30), 'roles':roles, 'seeds':{}, 'relay':None, 'sshChallenge':'2'*32}
        plan = {'payloadSha256':'a'*64, 'candidateSha256':'b'*64, 'indexSha256':'c'*64, 'version':'1.6.91'}
        main_sha = sha256(b'fixture MAIN').hexdigest()
        files, produced = {}, []
        initial_plan = lab.plan
        if managed:
            import vm_fork_managed as book

        def run(session, ctx):
            def retain(proof):
                raw = canonical(proof)
                pin = sha256(raw).hexdigest()
                ctx.retain(pin, raw)
                return pin

            def enroll(plan, challenge, timeout):
                carriers = []
                for i,(dialer,listener,port) in enumerate(vm.carrier_roster()):
                    link = plan.anchor if i == 0 else f'{i+32:024x}'
                    addr = l.ROLES[listener]
                    ingress, egress = 'rebuild-rp-ingress-'+link[-8:], 'rebuild-rp-egress-'+link[-8:]
                    pin = retain(dict(kind='listener', challenge=challenge, linkId=link, leg=[port,egress,ingress],
                        listener={'owners':{str(port):[addr,51]}, 'in':[[port,egress,addr]], 'profile':main_sha},
                        dialer={'out':[[addr,port,ingress]]}))
                    carriers.append(scenario.Carrier(dialer, listener, port, link, pin))
                pin = retain(dict(kind='enrollment', challenge=challenge, roles={}, marks={}, nativeApiSha256='d'*64,
                                  noBalancerReply='fixture', controllerPin='d'*64, controllerProbe={}, originReadiness={}))
                enrolled = scenario.Enrollment(challenge, tuple(carriers), plan.dwell_seconds, pin, plan.portal_restart)
                ctx.arm(enrolled)
                return enrolled

            def flow(request, timeout):
                found = lab.flow(request, timeout)
                pin = retain(dict(kind='subscriber', request={'phase':request.phase, 'lane':request.lane, 'nonce':request.nonce},
                    origin={}, tlsSha256=found.tls_sha256, path=found.path, target={}, epoch={}, access=[], rawWindowSha256='d'*64))
                return replace(found, evidence_sha256=pin)

            def prepare_add():
                ctx.record({'phase':'r2-observation-intent','operationId':op(2)})
                raw = canonical({'method':'POST','path':scenario.PREVIEW,'status':409,'operationId':op(2),
                                 'error':{'code':baseline.RESERVE_BRIDGE_MISSING,'check':None},'message':None,'truncated':False})
                for frame in guest.panel_log_frames(NONCE, '1', raw, tag='PANEL_HTTP_ERROR'):
                    ctx._emit(frame)
                for phase,oid in (('r2-observation-refused',2),('r2-card-preview-intent',3),('r2-card-preview-verified',3),
                                  ('r2-card-apply-intent',4),('r2-card-apply-ack',4)):
                    ctx.record({'phase':phase,'operationId':op(oid)})
                before = {k:roles['R2'][k] for k in ('boot','dmi')} | {'role':'R2','mainSha256':'d'*64,
                    'bridgeSha256':None,'mainChange':None,'bridgeInactive':True}
                r1 = {k:roles['R1'][k] for k in ('boot','dmi')} | {'role':'R1','mainSha256':main_sha,'generationSha256':'e'*64}
                pin = retain(dict(kind='r2-card-preparation', nodeId=lab.plan.reserve, anchorLinkId=lab.plan.anchor,
                    baselineOperationId=op(1), observationOperationId=op(2), previewOperationId=op(3), operationId=op(4),
                    before=before, after=before | {'bridgeSha256':guest.EMPTY_BRIDGE_SHA256,'mainChange':'unchanged'}, r1=r1))
                ctx.record({'phase':'r2-card-prepared','operationId':op(4),'evidenceSha256':pin})

            for phase in ('baseline-settled','profile-snapshot-verified'):
                ctx.record({'phase':phase,'operationId':op(1)})
            witness = SimpleNamespace(enroll=enroll, flow=flow, route=lab.route, managed_marks=lambda *a,**kw: 'marks',
                                      rebind_after_updates=lambda *a,rollback=False,**kw: modeled_r2_mark(rollback))
            inputs = (session, initial_plan, witness, ctx.faults, lab.ppp, ctx.record)
            if not managed:
                found = scenario._run(*inputs, clock=lab.clock, prepare_add=prepare_add)
                produced.append(found)
                return found

            old = book.Agent(book.AGENT_VERSIONS[0], 'old', 10, 10, 'old', (1,2))
            new = book.Agent(book.AGENT_VERSIONS[1], 'new', 11, 11, 'new', (2,2))
            agents = iter((old,new,new))

            def update(stage, *, timeout):
                if stage == 'agent-current':  # the same stock Preview models a now-hot P
                    lab.plan = replace(lab.plan, portal_restart=False)
                return {'operationId':op(100+('fault','xray','agent-upgrade','agent-current').index(stage)),
                        'rows':[{'currentVersion':book.OLD_XRAY}]}

            found = book._run(*inputs, clock=lab.clock, prepare_add=prepare_add, updates=SimpleNamespace(run=update),
                              read_snapshot=lambda _: 'snapshot', verify_successor=lambda *a,**kw: None,
                              read_agent=lambda _: next(agents))
            produced.append(found)
            return found

        parent, peer = socket.socketpair()
        with tempfile.TemporaryDirectory() as d, parent, peer, peer.makefile('rb', buffering=0) as request, \
             ThreadPoolExecutor(1) as pool:
            work = Path(d)
            if managed:
                marker = work/'vm_fork_managed.py'
                marker.write_bytes(Path(book.__file__).read_bytes())
                marker.chmod(0o400)
                files[MARKER] = [marker.stat().st_size,l.digest(marker)]

            def worker():
                self.assertTrue(request.readline().startswith(b'ACTIVATE '))
                emit = peer.sendall
                for phase in vm.ACTIVATION_PHASES[:vm.ACTIVATION_PHASES.index('EXERCISE')+1]:
                    emit(f'PANEL_PHASE {NONCE} {phase}\n'.encode())
                rpc = guest.WorkerRPC(NONCE, emit, request, lambda: False)
                session = panel.PanelSession(lambda: 260, 'fixture-cookie', 'fixture-csrf')
                try:
                    guest.run_activation(panel, data, {'files':files}, session, rpc, emit)
                finally:
                    session._close()
                for phase in vm.ACTIVATION_PHASES[-2:]:
                    emit(f'PANEL_PHASE {NONCE} {phase}\n'.encode())
                emit(guest.serial_frame('PANEL', plan | {'nonce':NONCE,'boot':roles['P']['boot'],'status':panel.READY,
                    'waits':dict.fromkeys(panel.PORTS,0),'disposed':True,'replicaSetId':'f'*24,'checks':panel.HTTP_CHECKS,
                    'majoritySeedVerified':True,'openingCensus':dict.fromkeys(panel.OPENING_COLLECTIONS,0)}))

            parent.settimeout(.1)
            vms = [{'role':'P', 'socket':parent, 'buffer':b'', 'proc':SimpleNamespace(poll=lambda: None)}]
            deadline = time.monotonic()+30
            with patch.dict(sys.modules, {'vm_fork_entry':SimpleNamespace(run=run)}), patch.object(sys, 'path', sys.path[:]), \
                 patch.object(guest, 'EXERCISE_ROOT', work), patch.object(guest, 'EXERCISE_SOURCE_UID', os.getuid()), \
                 patch.object(panel, '_http_request', lab.http), patch.object(vm, 'WORK', work), patch.object(vm, 'gate'), \
                 patch.object(vm, 'activation_command', return_value=b'ACTIVATE {}\n'), vm.FaultBridge(lab, NONCE, deadline+10) as bridge:
                def child():
                    try:
                        worker()
                    finally:
                        peer.shutdown(socket.SHUT_WR)
                pending = pool.submit(child)
                try:
                    final = vm.qualify_panel(vms, roles, plan, deadline, activation=(), bridge=bridge, managed=managed)
                finally:
                    if not pending.done():
                        parent.shutdown(socket.SHUT_WR)
                    pending.result(timeout=2)
                self.assertEqual(final['status'], panel.READY)
                projected = l.load(work/'activation-receipt.json')['case']
                root, ledger = work/'native-evidence', bridge.receipt()
                rows = [json.loads(line) for line in (work/'activation-progress.jsonl').read_text().splitlines()]
                errors = [json.loads(line) for line in (work/'panel-http-errors.jsonl').read_text().splitlines()]
                def check(case=projected, observed=ledger, progress=rows, *, mode=managed):
                    vm.check_case(case, observed, root, progress, errors, roles=roles, managed=mode)

                check()
                receipt, = produced
                self.assertEqual(projected['caseSha256'], sha256(canonical(receipt)).hexdigest())
                self.assertEqual(projected['pppSha256'], sha256(canonical(receipt['ppp'])).hexdigest())
                self.assertEqual(projected['pppCheckpoints'], ['opening', *(MANAGED_LABELS if managed else scenario.PPP_LABELS), 'closing'])
                if managed:
                    self.assertEqual([row for row in lab.events if row[0]=='apply'], [('apply',True)])
                    self.assertEqual(lab.journals[projected['previewOperationId']], 'preview')
                    self.assertEqual(projected['settled'], {'add':projected['addOperationId']})
                    self.assertEqual(projected['updates'], receipt['updates'])
                    runtime_rows = {r['phase']:r for r in rows if 'r2Runtime' in r}
                    self.assertEqual(set(runtime_rows), {'rollback-verified','reattested'})
                    for phase, rollback in (('rollback-verified', True), ('reattested', False)):
                        r2 = modeled_r2_mark(rollback)['R2']
                        self.assertEqual(runtime_rows[phase]['r2Runtime'], dict(epoch=r2['epoch'], invocation=r2['invocation'],
                            xraySha256=r2['exe'][0], runtime=r2['r2Runtime']))
                    updated = runtime_rows['reattested']
                    proof = updated['r2Runtime']
                    for candidate in (None, proof | {'xraySha256':runtime_rows['rollback-verified']['r2Runtime']['xraySha256']},
                                      proof | {'runtime':proof['runtime'] | {'uid':0}},
                                      proof | {'runtime':proof['runtime'] | {'dropInSha256':'0'*64}},
                                      proof | {'runtime':proof['runtime'] | {'configOwner':[0,0,0o640]}},
                                      proof | {'invocation':runtime_rows['rollback-verified']['r2Runtime']['invocation']}):
                        public = {k:updated[k] for k in ('kind','phase','operationId')}
                        forged = {k:v for k,v in updated.items() if k != 'r2Runtime'}
                        if candidate is not None:
                            public['r2Runtime'] = forged['r2Runtime'] = candidate
                        forged['sha256'] = sha256(canonical(public)).hexdigest()
                        with self.assertRaisesRegex(l.Hold, 'VM_MANAGED_R2_PROGRESS'):
                            check(progress=[forged if r is updated else r for r in rows])
                    for case, payload, events, reason in (
                            (projected | {'updates':projected['updates'] | {'fault':op(4)}}, ledger, rows, 'VM_RESERVE_CARD_PREPARATION'),
                            (projected | {'previewOperationId':op(98)}, ledger, rows, 'VM_MANAGED_PROGRESS'),
                            (projected, ledger, [r for r in rows if r.get('phase') != 'reattested'], 'VM_MANAGED_PROGRESS'),
                            (projected, ledger, [r | {'sha256':'0'*64} if r.get('phase') == 'preview' else r for r in rows],
                             'VM_MANAGED_PROGRESS'),
                            (projected, ledger, rows + [{'kind':'intent','phase':'remove-apply','operationId':op(99)}],
                             'VM_MANAGED_PROGRESS'),
                            (projected, ledger, [r for r in rows if not (r.get('kind') == 'traffic' and r.get('phase') == 'r1-b-cut')],
                             'VM_MANAGED_PROGRESS'),
                            (projected, ledger | {'restores':ledger['restores'][:-1]}, rows, 'VM_NATIVE_RESTORES'),
                            (projected | {'traffic':{k:v for k,v in projected['traffic'].items() if k != 'r1-b-cut'}}, ledger, rows, 'VM_NATIVE_TRAFFIC')):
                        with self.assertRaisesRegex(l.Hold, reason):
                            check(case, payload, events)
                    with self.assertRaisesRegex(l.Hold, 'VM_NATIVE_CASE'):
                        check(mode=False)
                else:
                    self.assertFalse(any('r2Runtime' in row for row in rows))
                    self.assertEqual([row for row in lab.events if row[0]=='apply'], [('apply',True),('apply',False)])
                    self.assertEqual(projected['schema'], 'c3-test-b-simple-fork/v1')
                    with self.assertRaisesRegex(l.Hold, 'VM_NATIVE_CASE'):
                        check(mode=True)

    def test_managed_producer_to_original_serial_case_verifier(self):
        self.replay(True)

    def test_ordinary_producer_keeps_the_add_remove_verdict(self):
        self.replay(False)

    def test_embedded_worker_member_stays_under_original_cap(self):
        raw = prep.worker_payload()
        self.assertLessEqual(len(raw), 65535)
        compile(raw, 'worker', 'exec')


class SandboxModeTests(unittest.TestCase):
    def test_only_managed_reserve_overlay_grows_for_binary_staging(self):
        ordinary = vm.qemu_file_caps(managed=False)
        self.assertEqual(ordinary, {k: mib << 20 for k, mib in
                         {'P': 1024, 'R1': 1024, 'R2': 96, 'A': 96, 'B': 96}.items()})
        self.assertEqual(vm.qemu_file_caps(managed=True), ordinary | {'R2': 320 << 20})
        self.assertEqual(vm.VM_FILE_CAP, ordinary)

    def test_managed_input_binds_are_read_only_and_mode_bound(self):
        work = Path('/fixture')
        owner = {'vmHostNamespaces': {}, 'boot': 'fixture', 'nonce': NONCE}
        harness = dict.fromkeys(l.VM_HARNESS, '1'*64)
        ordinary_harness = harness | dict.fromkeys(l.VM_EXERCISE_MODULES, '2'*64)
        managed_harness = harness | dict.fromkeys(l.VM_MANAGED_MODULES, '3'*64)

        def mounts(mode, pins):
            vm.check_harness(pins, True, mode)
            argv = vm.sandbox_args(work, work/'vm', owner | {'exercise':mode},
                                   {'harness':pins,'archiveSha256':'4'*64}, accel='tcg')
            return {argv[i+2]: argv[i+1] for i, part in enumerate(argv) if part == '--ro-bind'}

        ordinary = mounts(l.VM_EXERCISE, ordinary_harness)
        managed = mounts(l.VM_MANAGED_FORK, managed_harness)
        self.assertEqual(managed, ordinary | l.managed_inputs(work))
        self.assertTrue(l.managed_inputs(work).keys().isdisjoint(ordinary))
        with self.assertRaisesRegex(l.Hold, 'VM_MANAGED_MODE'):
            vm.sandbox_args(work, work/'vm', owner | {'exercise':l.VM_EXERCISE},
                            {'harness':managed_harness,'archiveSha256':'4'*64}, accel='tcg')


if __name__ == '__main__':
    unittest.main()
