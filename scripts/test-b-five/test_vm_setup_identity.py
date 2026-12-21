"""Offline tests: no QEMU, no real panel writes."""
from copy import deepcopy
from pathlib import Path
import socket
import subprocess
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import uuid

import launcher
import vm
import vm_guest as guest
import vm_panel
import vm_prepare
import vm_setup_identity as identity
import vm_timing
from native import ASSETS


class SetupIdentityWire(unittest.TestCase):
    def test_unbound_card_accepts_stock_health_tick_but_no_identity_or_online_agent(self):
        clean = {'status': 'offline', 'agentStatus': 'unknown'}
        identity.check_unbound_card(clean)
        identity.check_unbound_card(dict(clean, status='unknown'))
        for field in ('machineId', 'sshHostKeySha256', 'setupIdentityTrustSource'):
            with self.assertRaisesRegex(RuntimeError, 'MONGO_UNBOUND_IDENTITY'):
                identity.check_unbound_card(dict(clean, **{field: None}))
        for row in (dict(clean, status='online'), dict(clean, status='error'), dict(clean, agentStatus='online')):
            with self.assertRaisesRegex(RuntimeError, 'MONGO_UNBOUND_HEALTH'):
                identity.check_unbound_card(row)

    def test_vm_only_and_distinct_harness_roster(self):
        exercise = 'setup-identity'
        self.assertEqual(launcher.exercise_modules({}, exercise), ('vm_setup_identity.py',))
        self.assertIn('vm_fork_entry.py', launcher.exercise_modules({}))
        for mode, backend in [('bootstrap', 'vm'), ('test-b', 'oci')]:
            with self.assertRaisesRegex(launcher.Hold, 'VM_EXERCISE_MODE'):
                launcher.scope_command('/unused', 'x', mode, backend, exercise, factor=1)

    def test_setup_requires_scoped_session_and_keeps_replay_guard(self):
        path = '/panel/nodes/' + 'a'*24 + '/setup'
        op = '01234567-0123-4123-8123-012345678901'
        tag = '"' + 'b'*64 + '"'
        stock = vm_panel.PanelSession(lambda: 120, 'test-cookie', 'test-csrf')
        with patch.object(vm_panel, '_http_request', return_value=(200, [], b'{"success":true}')) as wire:
            with self.assertRaisesRegex(RuntimeError, 'PANEL_EXERCISE_ROUTE'):
                stock.request('POST', path, expect=200, json_body={}, operation_id=op)
            self.assertEqual(wire.call_count, 0)
            session = vm_panel.PanelSession(lambda: 120, 'test-cookie', 'test-csrf', setup_identity=True)
            self.assertEqual(session.request('POST', path, expect=200, json_body={}, operation_id=op, if_match=tag), {'success': True})
            args = wire.call_args.args
            self.assertEqual({k: args[3][k] for k in ('If-Match', 'X-CSRF-Token', 'X-Rebuild-Operation-Id',
                'X-Rebuild-Operation-Journal', 'Cookie')}, {'If-Match': tag, 'Cookie': 'test-cookie',
                    'X-CSRF-Token': 'test-csrf', 'X-Rebuild-Operation-Id': op, 'X-Rebuild-Operation-Journal': '1'})
            self.assertEqual(args[4], b'{}')
            with self.assertRaisesRegex(RuntimeError, 'PANEL_EXERCISE_REPLAY'):
                session.request('POST', path, expect=200, json_body={}, operation_id=op, if_match=tag)
            with self.assertRaisesRegex(RuntimeError, 'PANEL_EXERCISE_ROUTE'):
                session.request('POST', path.replace('/panel/', '/api/'), expect=200, json_body={})
            self.assertEqual(wire.call_count, 1)

    def test_setup_lost_ack_fences_even_different_intent(self):
        path = '/panel/nodes/' + 'a'*24
        tag = '"' + 'b'*64 + '"'
        session = vm_panel.PanelSession(lambda: 120, 'test-cookie', 'test-csrf', setup_identity=True)
        with patch.object(vm_panel, '_http_request', side_effect=TimeoutError) as wire:
            with self.assertRaisesRegex(RuntimeError, 'HTTP_REPLY'):
                session.request('POST', path+'/setup', expect=200, json_body={'identity': {'trustOnFirstUse': True}},
                                operation_id=str(uuid.uuid4()), if_match=tag)
            with self.assertRaisesRegex(RuntimeError, 'WRITE_UNKNOWN'):
                session.request('POST', path+'/setup', expect=200, json_body={}, operation_id=str(uuid.uuid4()), if_match=tag)
            self.assertEqual(wire.call_count, 1)

    def test_exact_seed_scope_and_embedded_worker_bound(self):
        key = guest.SETUP_SOURCE
        for role in ('R1', 'R2', 'B'):
            files = guest.seed_destinations(role, {key: None})
            self.assertIn(key, files)
            self.assertFalse({'bridge_main', 'relay_debs', 'lac_debs'} & files.keys())
        self.assertIn('bridge_main', guest.seed_destinations('B', {}))
        for role in ('P', 'A'):
            with self.assertRaisesRegex(RuntimeError, 'SEED_SETUP_ROSTER'):
                guest.seed_destinations(role, {key: None})
        for factor in (1, 8):
            with patch.dict('os.environ', {vm_timing.KEY: str(factor)}):
                source = vm_timing.embed(Path(guest.__file__).read_bytes())
                self.assertLessEqual(len(source), 65535)
                compile(source, 'guest-worker', 'exec')

    def test_guest_generated_key_matches_openssh_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = Path(tmp)/'key'
            vm_prepare.keygen(host)
            public = subprocess.check_output(['/usr/bin/ssh-keygen', '-y', '-f', host], env=launcher.ENV)
            stock = subprocess.check_output(['/usr/bin/ssh-keygen', '-lf', host.with_suffix('.pub')], env=launcher.ENV)
            self.assertEqual(identity.fingerprint(identity.host_pin(public)), stock.decode().split()[1])
            with self.assertRaisesRegex(RuntimeError, 'HOST_PUBLIC_KEY'):
                identity.host_pin(public + b'\nwrong-key')

    def test_majority_journal_is_exact_and_not_just_an_http_ack(self):
        ids = {'R1': 'a'*24}
        operation_id = str(uuid.uuid4())
        operations = [{'operationId': operation_id, 'role': 'R1', 'status': 409}]
        base = dict(_id=operation_id, kind='node-setup', nodeId=ids['R1'])
        self.assertFalse(identity.operation_readback([], operations, ids))
        self.assertFalse(identity.operation_readback([dict(base, status='running')], operations, ids))
        row = dict(base, status='failed', error='refused')
        self.assertTrue(identity.operation_readback([row], operations, ids))
        for wrong in (dict(row, status='unknown'), dict(row, kind='apply'), dict(row, nodeId='b'*24)):
            with self.assertRaisesRegex(RuntimeError, 'MONGO_OPERATION'):
                identity.operation_readback([wrong], operations, ids)


def opening(role):
    tag = {'B': 'b', 'R1': '1', 'R2': '2'}[role]
    return {'boot': str(uuid.UUID(hex=tag*32)), 'machineId': tag*32, 'keySha256': tag*64,
            'xraySha256': ASSETS['xray'], 'mainSha256': None, 'xray': 'not-found' if role == 'B' else 'loaded',
            'bridge': 'loaded' if role == 'B' else 'not-seeded', 'agent': 'not-found', 'agentSha256': None,
            'agentConfigSha256': None, 'ssh': [1, 1, 0]}


class SetupIdentityWitness(unittest.TestCase):
    def test_actual_host_and_guest_serial_transport_with_local_observation_seam(self):
        snapshot = opening('B')
        nonce = '0'*32
        request = {'nonce': nonce, 'seq': 1, 'role': 'B', 'phase': 'control-before', 'op': 'setup-witness'}
        host, peer = socket.socketpair()
        with host, peer, peer.makefile('rwb', buffering=0) as stream:
            host.settimeout(.1)
            target = {'role': 'B', 'proc': SimpleNamespace(poll=lambda: None), 'socket': host, 'buffer': b''}
            bridge = vm.SetupIdentityBridge([target], {'B': snapshot}, nonce, time.monotonic()+2)
            exits = []

            def relay():
                exits.append(identity.serve(stream, peer.sendall, stream.readline(128).strip(), {'role': 'B'}))

            daemon = Thread(target=relay, daemon=True)
            with patch.object(identity, 'guest_snapshot', return_value=snapshot), patch.object(vm, 'gate'):
                daemon.start()
                try:
                    with self.assertRaisesRegex(launcher.Hold, 'WITNESS_REQUEST'):
                        bridge.handle({**request, 'role': 'R1'})
                    self.assertEqual(bridge.handle(request)['result'], snapshot)
                    with self.assertRaisesRegex(launcher.Hold, 'WITNESS_REQUEST'):
                        bridge.handle(request)
                finally:
                    host.sendall(b'POWEROFF\n')
                    daemon.join(2)
            self.assertEqual(exits, [b'POWEROFF'])
            self.assertEqual(len(bridge.witnesses), 1)

    def test_negative_observables_reject_extra_connections_auth_or_writes(self):
        initial = opening('R2')
        identity.check_transition('R2', 'wrong-fingerprint', {**initial, 'ssh': [2, 1, 0]}, initial)
        for changed in (initial, {**initial, 'ssh': [2, 2, 0]}, {**initial, 'ssh': [2, 1, 1]},
                        {**initial, 'ssh': [2, 1, 0], 'mainSha256': 'a'*64}):
            with self.assertRaisesRegex(RuntimeError, 'WRONG_FINGERPRINT'):
                identity.check_transition('R2', 'wrong-fingerprint', changed, initial)
        with self.assertRaisesRegex(RuntimeError, 'NO_CONSENT'):
            identity.check_transition('R1', 'no-consent', {**initial, 'ssh': [2, 1, 0]}, initial)

    def test_complete_case_rejects_changes_to_pins_coverage_or_process(self):
        runtime = {role: opening(role) for role in identity.ROLES}
        op_rows = [dict(role=r, phase=p, status=s, code=c, operationId=str(uuid.uuid4())) for r,p,s,c in identity.OPERATIONS]
        case = {'schema': identity.SCHEMA, 'cards': {r: v['machineId'][:24] for r,v in runtime.items()},
                'pins': {r: [runtime[r]['keySha256'], runtime[r]['machineId'], s] for r,s in [('R1','tofu'), ('R2','fingerprint')]},
                'operations': op_rows, 'runtimeBoundary': 'sshd-connections-and-auth-outcomes-plus-native-state',
                'packetOrdering': 'requires-separate-offline-product-test'}
        rows = []
        for i, (role, phase) in enumerate(identity.WITNESSES):
            snap = dict(runtime[role])
            if phase == 'wrong-fingerprint':
                snap['ssh'] = [2, 1, 0]
            if phase in ('tofu', 'pinned-repeat', 'expected'):
                snap.update(xray={'pid': 112+i, 'invocation': 'a'*32}, agent={'pid': 212+i, 'invocation': 'b'*32},
                            agentSha256=identity.AGENT_SHA, mainSha256='a'*64, agentConfigSha256='b'*64, ssh=[i+1, i, 0])
            rows.append({'role': role, 'phase': phase, 'atNs': 10+i, 'snapshot': snap})
        identity.check_case(case, rows, runtime, after=1, before=100)
        for idx, change in ((6, {'keySha256':'f'*64}), (5, {'agent': 'loaded'}), (10, {'mainSha256':'e'*64}),
                            (8, {'ssh':[3,2,0]}), (9, {'boot': runtime['B']['boot']})):
            bad = deepcopy(rows)
            bad[idx]['snapshot'].update(change)
            with self.assertRaisesRegex(RuntimeError, 'SETUP_IDENTITY_'):
                identity.check_case(case, bad, runtime, after=1, before=100)
        with self.assertRaisesRegex(RuntimeError, 'CASE_WITNESSES'):
            identity.check_case(case, rows[:-1], runtime, after=1, before=100)
