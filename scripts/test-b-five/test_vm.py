"""Offline lifecycle and guard regressions; simulated QEMU replies are not evidence."""
import fcntl
import json
import os
from pathlib import Path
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


class VMTests(unittest.TestCase):
    def test_vm_selection_is_test_only_and_has_independent_limits(self):
        work = Path('/owned')
        name = 'hermes-testb-five-0123456789abcdef.scope'
        oci = l.scope_command(work, name, 'test-b', 'oci')
        args = l.scope_command(work, name, 'test-b', 'vm')
        self.assertIn('/usr/bin/unshare', oci)
        self.assertIn(work/'harness/native.py', oci)
        self.assertNotIn('/usr/bin/unshare', args)  # bwrap inside the original scope
        self.assertIn(work/'harness/vm.py', args)
        self.assertIn('MemoryMax=4G', args)
        self.assertIn('TasksMax=96', args)
        self.assertIn('CPUQuota=500%', args)
        self.assertIn('MemoryHigh=3G', args)
        self.assertIn('MemorySwapMax=0', args)
        self.assertIn(f'RuntimeMaxSec={l.VM_SCOPE_SECONDS}s', args)
        self.assertIn(f'{l.VM_WATCHDOG_SECONDS}s', args)
        self.assertGreater(l.VM_SCOPE_SECONDS, l.VM_WATCHDOG_SECONDS)
        self.assertGreaterEqual(l.VM_WATCHDOG_SECONDS - l.VM_CONTROLLER_SECONDS, 20)
        self.assertGreaterEqual(l.VM_CONTROLLER_SECONDS,
            vm.RUNTIME_CUTOFF_SECONDS + vm.MAX_PANEL_SECONDS + vm.PANEL_RETURN_SECONDS +
            vm.PANEL_ADMISSION_SECONDS + vm.DISPOSAL_SECONDS)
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
