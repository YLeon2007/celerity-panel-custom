"""R1 provisioning tests: real retained archives; no host install or devices."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import shlex
import subprocess as sp
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch
from uuid import UUID

import r1_ppp_provision as p
import vm_prepare


def id_for(n):
    return str(UUID(int=n))


def epoch(pin='2'*64):
    return p.Epoch('1'*32, id_for(1), id_for(11), pin)


def wire(rows):
    return ''.join(json.dumps(row)+'\n' for row in rows).encode()


class Packages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        sources = {key: vm_prepare.RELAY_DONOR / key for key in vm_prepare.RELAY_PINS}
        if not all(path.is_file() for path in sources.values()):
            raise unittest.SkipTest('retained Debian package inputs not present')
        cls.archive = cls.root / 'R1.tar'
        cls.plan = vm_prepare.relay_debs(cls.archive, sources, lambda: None)
        cls.data = cls.archive.read_bytes()

    def test_exact_seed_cohort_and_native_unpack(self):
        self.assertEqual(p.PINS, {Path(k).name: v for k, v in vm_prepare.RELAY_PINS.items()})
        self.assertEqual({pname for pname in p.VERSIONS if pname in ('libjansson4', 'libnftables1', 'nftables')},
                         {'libjansson4', 'libnftables1', 'nftables'})
        with tempfile.TemporaryDirectory(dir=self.root) as work:
            dest = Path(work) / 'tree'
            receipt = p.extract_only(self.data, self.plan['archiveSha256'], dest)
            self.assertEqual(receipt['status'], 'R1_STOCK_PAYLOADS_EXTRACTED_ONLY')
            self.assertEqual(receipt['archives'], 11)
            self.assertEqual(receipt['stockFiles'], p.STOCK)
            self.assertTrue((dest / 'usr/sbin/nft').is_file())
            self.assertFalse((dest / 'var/lib/dpkg/status').exists())

    def test_outer_hash_and_inner_archive_policy(self):
        variants = []
        with tarfile.open(fileobj=io.BytesIO(self.data), mode='r:') as original:
            payload = []
            for m in original:
                fd = original.extractfile(m)
                assert fd is not None
                payload.append((m.name, fd.read()))
        for rows in (payload[:-1], payload + payload[:1],
                     [(payload[0][0], b'x' * len(payload[0][1]))] + payload[1:],
                     [('../outside.deb', payload[0][1])] + payload[1:]):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as t:
                for name, data in rows:
                    m = tarfile.TarInfo(name)
                    m.size, m.mode = len(data), 0o400
                    t.addfile(m, io.BytesIO(data))
            variants.append(out.getvalue())
        for raw in (*variants, self.data + b'nonzero trailing archive'):
            with self.subTest(length=len(raw)), self.assertRaises(p.Hold):
                p.verified_debs(raw, hashlib.sha256(raw).hexdigest())
        with self.assertRaisesRegex(p.Hold, 'R1_ARCHIVE_PIN'):
            p.verified_debs(self.data, '0' * 64)

    def test_guarded_guest_method_with_native_effects_denied(self):
        bind = epoch(self.plan['archiveSha256'])
        manifest = {'files': {'relay_debs': [len(self.data), bind.archive_sha]}}
        for failure in (None, 'packages', 'manager-reload'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory(dir=self.root) as work:
                root = Path(work)
                claim, policy = root/'claim', root/'policy'
                ledger, commands = [], []

                def emit(**row):
                    ledger.append({'nonce': bind.nonce, **row})

                def inert(emit, action, limit, _deadline, *cmd, offline):
                    commands.append((action, limit, cmd))
                    if action == 'packages':
                        self.assertEqual(cmd[:3], ('/usr/bin/dpkg', '--force-confold', '-i'))
                        self.assertTrue(offline)
                        self.assertEqual(policy.read_bytes(), b'#!/bin/sh\nexit 101\n')
                        self.assertEqual({Path(x).name: hashlib.sha256(Path(x).read_bytes()).hexdigest()
                                          for x in cmd[3:]}, p.PINS)
                    else:
                        self.assertFalse(offline)
                    emit(kind='action', action=action, guestMs=125, timeoutMs=limit*1000,
                         exit=1 if failure == action else 0, timedOut=False)
                    if failure == action:
                        raise p.Hold('R1_NATIVE_REFUSED')
                    if action == 'package-versions':
                        return ''.join(f'{n} installed {v}\n' for n, v in p.VERSIONS.items()).encode()
                    if action == 'manager-show':
                        return b'LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nNRestarts=0\n'
                    if action == 'vpn-inactive':
                        return b'inactive\n\n' * len(p.R1_INACTIVE_UNITS)
                    return b''

                with patch.multiple(p, RUN=root, CLAIM=claim, POLICY=policy), \
                     patch.object(p, 'guest_identity', return_value=manifest), \
                     patch.object(p, 'read_owned', return_value=self.data), \
                     patch.object(p, 'stock_pins', return_value=p.STOCK), \
                     patch.object(p, 'open_ppp', return_value='kernel-node-present'), \
                     patch.object(p.sp, 'run', return_value=sp.CompletedProcess([], 0, b'inactive\n')), \
                     patch.object(p, 'run_action', side_effect=inert):
                    if failure is None:
                        p.install(bind, time.monotonic()+45, emit)
                        self.assertEqual(ledger[-1]['status'], p.PREPARED)
                        bounds = {k: sec for k, sec, _ in commands}
                        self.assertEqual((bounds['manager-reload'], bounds['manager-show']), (4, 1))
                    else:
                        with self.assertRaisesRegex(p.Hold, 'R1_NATIVE_REFUSED'):
                            p.install(bind, time.monotonic()+45, emit)
                        emit(kind='hold', reason='R1_NATIVE_REFUSED', diagnostic=p.command_diagnostic(failure))
                        self.assertFalse(any(r['kind'] == 'prepared' for r in ledger))
                    self.assertEqual(p.frames(wire(ledger), bind), ledger)
                    self.assertEqual([r['transient'] for r in ledger if r['kind'] == 'cleanup'], ['removed'])
                    self.assertEqual([x.name for x in root.iterdir()], ['claim'])
                    with self.assertRaisesRegex(p.Hold, 'R1_CLAIM_SPENT'):
                        p.install(bind, time.monotonic()+45, lambda **_: None)
                    self.assertEqual(sum(k == 'packages' for k, _, _ in commands), 1)


class Guard(unittest.TestCase):
    def test_manager_harness_deadlines_and_receipt_scale_together(self):
        bind = epoch()
        for factor in (1, 8):
            with self.subTest(factor=factor), patch.dict(os.environ, TCG_SLOWDOWN=str(factor)):
                prefix = [{'kind':'preflight', 'nonce':bind.nonce,'archiveSha256':bind.archive_sha,'archiveCount':len(p.PINS)}]
                for key in ('audit-before','claim','packages','cleanup',*p.ACTIONS[2:p.ACTIONS.index('manager-reload')]):
                    row = {'nonce':bind.nonce,'kind':key}
                    if key == 'cleanup': row.update(transient='removed')
                    elif key == 'ppp-device': row.update(result='kernel-node-present',guestMs=0)
                    elif key != 'claim': row.update(kind='action',action=key,exit=0,timedOut=False,guestMs=0,timeoutMs=1)
                    prefix.append(row)
                    if key == 'package-versions':
                        prefix.append({'nonce':bind.nonce,'kind':'package-postimage','versions':p.VERSIONS,
                                       'nftables':{'status':'installed','version':p.VERSIONS['nftables']}})
                for action, seconds in (('manager-reload',4),('manager-show',1)):
                    p.run_action(lambda **row: prefix.append({'nonce':bind.nonce,**row}), action,
                                 seconds,time.monotonic()+60,'/usr/bin/true')
                    self.assertEqual(prefix[-1]['timeoutMs'],seconds*factor*1000)
                    self.assertEqual(p.frames(wire(prefix),bind),prefix)
                    over = [*prefix[:-1], dict(prefix[-1],timeoutMs=seconds*factor*1000+1)]
                    with self.assertRaisesRegex(p.Hold,'R1_WIRE_ACTION'):
                        p.frames(wire(over),bind)

    def test_dpkg_postimage_pins_and_native_diagnostic(self):
        valid = ''.join(f'{n} installed {v}\n' for n, v in p.VERSIONS.items()).encode()
        self.assertNotIn('nftables', p.LAC_VERSIONS)
        self.assertEqual(p.pinned_postimage(valid), p.VERSIONS)
        for invalid in (valid.replace(b' installed ', b' unpacked ', 1), valid+valid.splitlines()[0]+b'\n',
                        valid.replace(b'2.5.2-1+1', b'2.5.2-1+2')):
            with self.assertRaisesRegex(p.Hold, 'R1_DPKG_POSTIMAGE'):
                p.pinned_postimage(invalid)
        with self.assertRaisesRegex(p.Hold, 'R1_DPKG_POSTIMAGE'):
            p.pinned_postimage(b'\n'.join(row for row in valid.splitlines() if not row.startswith(b'nftables ')))
        streams = p.command_diagnostic('package-versions', b'x'*4097, b'error')
        self.assertTrue(streams['truncated'])
        self.assertEqual(p.base64.b64decode(streams['stderrB64']), b'error')
        self.assertEqual(sum(len(p.base64.b64decode(streams[k])) for k in ('stdoutB64','stderrB64')),4096)

    def test_live_entry_without_disposable_guest_does_not_dispatch(self):
        source = Path(p.__file__).read_bytes()
        args = p.actor_args(epoch(), 20)
        launcher = ['/usr/bin/python3', '-IBu', '-c', p.embed(source).decode(), *args]
        # In a private user/net/mount namespace, UID=0 alone is insufficient.
        if shutil.which('unshare'):
            prefix = ['unshare', '--user', '--map-root-user', '--mount', '--net']
            if sp.run([*prefix, '/usr/bin/true'], capture_output=True, timeout=5).returncode == 0:
                launcher = [*prefix, *launcher]
        before = tuple(os.lstat(x).st_ino if os.path.lexists(x) else None for x in (p.DEV, p.POLICY, p.CLAIM))
        result = sp.run(launcher, capture_output=True, timeout=5)
        after = tuple(os.lstat(x).st_ino if os.path.lexists(x) else None for x in (p.DEV, p.POLICY, p.CLAIM))
        self.assertEqual(before, after)
        self.assertEqual(result.returncode, 78)
        self.assertEqual(result.stderr, b'')
        row = json.loads(result.stdout)
        self.assertEqual((row['kind'], row['reason']), ('hold', 'R1_GUEST_IDENTITY'))

    def test_policy_cleanup_is_exclusive_and_inode_scoped(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'policy-rc.d'
            with patch.object(p, 'POLICY', path):
                path.write_text('foreign')
                with self.assertRaises(p.Hold):
                    with p.no_daemon_autostart():
                        self.fail('foreign policy must not be overwritten')
                self.assertEqual(path.read_text(), 'foreign')
                path.unlink()
                with self.assertRaisesRegex(ValueError, 'injected'):
                    with p.no_daemon_autostart():
                        self.assertEqual(path.read_bytes(), b'#!/bin/sh\nexit 101\n')
                        raise ValueError('injected')
                self.assertFalse(path.exists())
                with self.assertRaisesRegex(p.Hold, 'R1_POLICY_CHANGED'):
                    with p.no_daemon_autostart():
                        path.rename(Path(work) / 'original')
                        path.write_text('replacement')
                self.assertEqual(path.read_text(), 'replacement')

    def test_wrong_ppp_inode_is_not_replaced_or_opened(self):
        with tempfile.TemporaryDirectory() as work:
            node = Path(work) / 'ppp'
            node.symlink_to('/dev/null')
            with patch.object(p, 'DEV', node), patch.object(p, 'registered_kernel_ppp'), \
                 patch.object(p, 'guest_identity'), patch.object(p.os, 'mknod') as mknod:
                with self.assertRaisesRegex(p.Hold, 'R1_PPP_DEVICE_IDENTITY'):
                    p.open_ppp(epoch(), time.monotonic()+10)
                mknod.assert_not_called()
            self.assertEqual(os.readlink(node), '/dev/null')

    def test_real_child_timeout_is_reaped_without_raw_output(self):
        rows = []
        with self.assertRaisesRegex(p.Hold, 'R1_NATIVE_TIMEOUT'):
            p.run_action(lambda **kw: rows.append(kw), 'inert', .1, time.monotonic()+4,
                         '/usr/bin/python3', '-IBu', '-c', 'import time; print("private"); time.sleep(3)')
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['timedOut'], rows[0]['exit']), (True, -9))
        self.assertNotIn('private', str(rows))


class Caller(unittest.TestCase):
    def test_exact_pinned_ssh_serializer(self):
        source = Path(p.__file__).read_bytes()
        args = p.ssh_command(source, p.sha(source), epoch(), 70)
        self.assertIn('StrictHostKeyChecking=yes', args)
        self.assertEqual(args[-2], 'root@10.77.57.3')
        parts = shlex.split(args[-1])
        self.assertEqual(parts[:6], ['exec', '/usr/bin/env', f'TCG_SLOWDOWN={p.scaled(1)}', '/usr/bin/python3', '-IBu', '-c'])
        self.assertEqual(parts[6].encode(), p.embed(source))
        self.assertEqual(parts[7:], p.actor_args(epoch(), 70))
        with self.assertRaisesRegex(p.Hold, 'R1_ACTOR_PIN'):
            p.ssh_command(source+b'\n', p.sha(source), epoch(), 70)

    def test_caller_reaps_original_transport_and_keeps_failed_prefix(self):
        challenge = '3'*32
        rows = {role: {'boot': id_for(i), 'dmi': id_for(i+10), 'role': role, 'nonce': challenge, 'pid1': 'systemd',
                       'address': p.IPS.get(role), 'mac': p.MACS.get(role)}
                for i, role in enumerate(('R1', 'P', 'R2', 'A', 'B'), 1)}
        runtime = {'status': 'VM_PRIVATE_STOCK_SSH_SUBSTRATE', 'sshFrom': 'P', 'challenge': challenge, 'ssh': rows}
        with self.assertRaisesRegex(p.Hold, 'R1_SUBSTRATE'):
            p.runtime_epoch(runtime, rows['R1']['boot'], epoch().archive_sha)
        ledger, evidence = [], []
        native = p.command_diagnostic('preimage-xl2tpd', b'failed\n', b'fixture detail\n')

        def local_only(_source, _pin, bind, _seconds):
            frames = [{'kind': 'preflight', 'nonce': bind.nonce, 'archiveSha256': bind.archive_sha,
                       'archiveCount': len(p.PINS)}, {'kind':'hold','nonce':bind.nonce,
                       'reason':'R1_NONPRISTINE','diagnostic':native}]
            return ['/usr/bin/python3', '-IB', '-c', 'import sys; sys.stdout.buffer.write('+repr(wire(frames))+');sys.exit(78)']

        with patch.object(p, 'guest_identity'), patch.object(p, 'ssh_command', side_effect=local_only) as dispatch:
            with self.assertRaisesRegex(p.Hold, 'R1_NONPRISTINE'):
                p.provision_from_substrate(lambda: None, b'', '0'*64, runtime, host_boot=id_for(99),
                                             relay_archive_sha256=epoch().archive_sha,
                                             deadline=time.monotonic()+90, record=ledger.append,
                                             retain=lambda pin,body:evidence.append((pin,body)))
        self.assertEqual(dispatch.call_count, 1)
        intent, receipt = ledger
        self.assertEqual(intent['nonce'], receipt['nonce'])
        self.assertEqual(receipt['sshExit'], 78)
        self.assertEqual(receipt['status'], 'HOLD')
        self.assertEqual(receipt['actorFrames'][0]['kind'], 'preflight')
        self.assertEqual(receipt['vmDisposal'], 'original-owner-required')
        import vm_guest
        import zlib
        pin, body = evidence[0]
        encoded = p.base64.b64encode(zlib.compress(body)).decode()
        self.assertEqual(vm_guest.evidence_bytes(pin, encoded), (body, 'r1-provision'))
        self.assertEqual(json.loads(body)['diagnostic'], native)

    def test_wire_refuses_unknown_extra_or_reordered_frames(self):
        row = {'kind': 'preflight', 'nonce': epoch().nonce, 'archiveSha256': epoch().archive_sha,
               'archiveCount': len(p.PINS)}
        fabricated = {'kind': 'action', 'nonce': epoch().nonce, 'action': 'preflight',
                      'guestMs': 1, 'timeoutMs': 500, 'exit': 0, 'timedOut': False}
        for bad in (dict(row, kind='audit-before'), dict(row, extra='PRIVATE'), dict(row, nonce='3'*32), fabricated):
            with self.assertRaises(p.Hold):
                p.frames(wire([bad]), epoch())
        with self.assertRaises(p.Hold):
            p.frames(wire([row, row]), epoch())
        self.assertEqual(p.frames(wire([row])+b'{"partial', epoch(), interrupted=True), [row])


if __name__ == '__main__':
    unittest.main()
