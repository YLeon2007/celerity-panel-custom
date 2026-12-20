"""Focused controls; neither synthetic receipts nor dummy links are PPP evidence."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
from threading import Thread
import time
import unittest
from unittest.mock import patch

import r1_ppp as ppp
import r1_ppp_runner as runner

HERE = Path(__file__).resolve().parent
NS = ['/usr/bin/unshare', '--user', '--map-root-user', '--net', '--mount', '--pid', '--fork', '--mount-proc', '--']
NONCE = 'a'*32
BOOT = '11111111-1111-4111-8111-111111111111'
DMI = '22222222-2222-4222-8222-222222222222'


class NamespaceTests(unittest.TestCase):
    def private(self, source):
        proc = sp.run([*NS, sys.executable, '-B', '-c', source], cwd=HERE,
                      stdin=sp.DEVNULL, capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_real_ip_fabric_requires_both_mac_and_exact_ipv4_address(self):
        self.assertEqual(self.private('''
import json, subprocess as s, r1_ppp as p
ip = '/usr/bin/ip'
mac = '02:01:02:03:04:05'
def cmd(*a): return s.check_output([ip, *a])
cmd('link', 'add', 'test0', 'address', mac, 'type', 'dummy')
cmd('link', 'set', 'test0', 'up')
cmd('addr', 'add', '10.77.57.3/24', 'dev', 'test0')
cmd('-6', 'addr', 'add', '2001:db8::3/64', 'dev', 'test0', 'nodad')
projection = json.loads(cmd('-j', '-4', 'address', 'show', 'dev', 'test0'))[0]
assert 'address' not in projection
def check(expected):
    try: p.r1_fabric(expected)
    except p.Hold as exc: return str(exc)
    return 'verified'
results = [check(mac), check('02:01:02:03:04:06')]
cmd('addr', 'add', '10.77.57.4/24', 'dev', 'test0')
results.append(check(mac))
print(json.dumps(results))
'''), ['verified', 'PPP_R1_FABRIC', 'PPP_R1_FABRIC'])

    def test_real_absent_ppp_and_non_ppp_link(self):
        self.assertEqual(self.private('''
import json, subprocess as s, r1_ppp as p
ret = []
for setup in (False, True):
    if setup:
        s.run(['/usr/bin/ip', 'link', 'add', 'ppp0', 'type', 'dummy'], check=True)
        s.run(['/usr/bin/ip', 'addr', 'add', '192.0.2.1/32', 'dev', 'ppp0'], check=True)
        s.run(['/usr/bin/ip', 'link', 'set', 'ppp0', 'up'], check=True)
    try:
        p.link('ppp0')
    except p.Hold as exc:
        ret.append(str(exc))
print(json.dumps(ret))
'''), ['PPP_INTERFACE_ABSENT', 'PPP_INTERFACE_NOT_PPP'])

    def test_real_netlink_detects_delete_even_after_recreation(self):
        self.assertEqual(self.private('''
import json, socket, subprocess as s, r1_ppp as p
ip = '/usr/bin/ip'
def cmd(*a): return s.check_output([ip, *a])
with p.link_monitor() as events:
    cmd('link', 'add', 'owned0', 'type', 'dummy')
    index = socket.if_nametoindex('owned0')
    p.drain(events)  # Do not assess synthetic link flags as if PPP.
    cmd('link', 'add', 'unrelated0', 'type', 'dummy')
    cmd('link', 'delete', 'unrelated0')
    p.drain(events, index, 'owned0')
    cmd('link', 'delete', 'owned0')
    cmd('link', 'add', 'owned0', 'type', 'dummy')
    try: p.drain(events, index, 'owned0')
    except p.Hold as exc: print(json.dumps([str(exc), index != socket.if_nametoindex('owned0')]))
'''), ['PPP_INTERFACE_DELETED', True])

    def test_real_netlink_detects_removed_ipv4_address(self):
        self.assertEqual(self.private('''
import json, socket, subprocess as s, r1_ppp as p
def cmd(*a): return s.check_output(['/usr/bin/ip', *a])
with p.link_monitor() as events:
    cmd('addr', 'add', '192.0.2.1/32', 'dev', 'lo')
    p.drain(events)
    cmd('addr', 'del', '192.0.2.1/32', 'dev', 'lo')
    try: p.drain(events, socket.if_nametoindex('lo'), 'lo')
    except p.Hold as exc: print(json.dumps(str(exc)))
'''), 'PPP_IPV4_REMOVED')

    def test_live_pidfd_and_real_exit(self):
        self.assertEqual(self.private('''
import json, subprocess as s, r1_ppp as p
with s.Popen(['/usr/bin/sleep','10']) as child:
    with p.pin_process(child.pid) as fd:
        p.process_live(fd)
        child.terminate()
        child.wait(timeout=2)
        try: p.process_live(fd)
        except p.Hold as exc: print(json.dumps(str(exc)))
'''), 'PPP_PROCESS_EXITED')


class RunnerTests(unittest.TestCase):
    def test_kernel_session_keyerror_emits_safe_last_frame_and_opening_stage(self):
        def exercise(key):
            def kernel_session(*_):
                raise KeyError(key)

            def observe(*_):
                kernel_session()

            with patch.object(ppp,'observe',observe), patch.object(ppp,'emit') as emit:
                self.assertEqual(ppp.main([NONCE,BOOT,DMI,'ppp0','8']),78)
            row, = emit.call_args.args
            with patch.object(runner.Checkpoints,'_line',return_value=json.dumps(row).encode()):
                session = runner.Checkpoints(None,lambda:None,NONCE,BOOT,DMI,'ppp0',time.monotonic()+8,(),None)
                with self.assertRaisesRegex(ppp.ObserverHold,'^PPP_OBSERVATION_INVALID$') as got:
                    session._checkpoint('opening')
            return row, got.exception.observer

        row, diagnostic = exercise('ifindex')
        self.assertEqual(row['exc_type'],'KeyError')
        self.assertEqual(row['message'],"'ifindex'")
        self.assertEqual(row['frame']['file'],'test_r1_ppp.py')
        self.assertEqual(row['frame']['function'],'kernel_session')
        self.assertGreater(row['frame']['line'],0)
        self.assertEqual(diagnostic['phase'],'opening')
        self.assertEqual(diagnostic['frame'],row['frame'])
        raw, _ = exercise('unguessable_payload_key_4ad823c1')
        self.assertEqual(raw['message'],'[redacted]')

    def test_pinned_r1_argv_and_source(self):
        import hashlib
        src = (HERE/'r1_ppp.py').read_bytes()
        sha = hashlib.sha256(src).hexdigest()
        argv = runner.ssh_command(src, sha, NONCE, BOOT, DMI, 'ppp0', 8)
        self.assertIn('root@10.77.57.3', argv)
        self.assertIn('StrictHostKeyChecking=yes', argv)
        self.assertIn("UserKnownHostsFile=/run/c3-testb/known_hosts", argv)
        self.assertIn('ppp0 8', argv[-1])
        with self.assertRaisesRegex(ppp.Hold, 'PPP_SOURCE_PIN'):
            runner.ssh_command(src+b'\n', sha, NONCE, BOOT, DMI, 'ppp0', 8)

    def test_actual_guest_command_refuses_real_non_vm_namespace(self):
        # Use the actual pinned command serializer and guest entrypoint, but
        # a local pipe rather than the absent R1 SSH server. No identity mocked.
        import hashlib
        src = (HERE/'r1_ppp.py').read_bytes()
        pin = hashlib.sha256(src).hexdigest()
        command = runner.ssh_command(src, pin, NONCE, BOOT, DMI, 'ppp0', 8)[-1]
        gates = []
        with sp.Popen([*NS, '/bin/sh', '-c', command], stdin=sp.PIPE, stdout=sp.PIPE,
                      stderr=sp.DEVNULL, bufsize=0) as child:
            session = runner.Checkpoints(child, lambda: gates.append('gate'), NONCE, BOOT, DMI, 'ppp0',
                                         time.monotonic()+8, ('before-add', 'after-add'), pin)
            with self.assertRaisesRegex(ppp.Hold, 'PPP_NOT_R1_GUEST'):
                session._checkpoint('opening')
            self.assertEqual(child.wait(timeout=2), 78)
            self.assertGreaterEqual(len(gates), 2)
            with self.assertRaisesRegex(ppp.Hold, 'PPP_WINDOW_NOT_JOINED'):
                session.receipt()
            with self.assertRaisesRegex(ppp.Hold, 'PPP_CALLER_LABEL'):
                session.checkpoint('after-add')

    def test_wrong_substrate_nonce_precedes_dispatch(self):
        row = {'role': 'R1', 'pid1': 'systemd', 'address': '10.77.57.3', 'boot': BOOT, 'dmi': DMI,
               'nonce': 'b'*32}
        runtime = {'status': 'VM_PRIVATE_STOCK_SSH_SUBSTRATE', 'sshFrom': 'P', 'ssh': {'R1': row}, 'challenge': NONCE}
        with self.assertRaisesRegex(ppp.Hold, 'PPP_SUBSTRATE_R1'):
            runner.window_from_substrate(self.fail, b'', None, runtime, labels=('before',))
        row['nonce'] = NONCE
        with self.assertRaisesRegex(ppp.Hold, 'PPP_SOURCE_PIN'):
            with runner.window_from_substrate(self.fail, b'', None, runtime, labels=('before',)):
                self.fail('unpinned source must not enter the dispatch scope')

    def test_guest_marker_is_bounded_and_accepts_fragmented_pipe(self):
        src, dst = os.pipe()
        try:
            os.write(dst, b'MARK before-')
            writer = Thread(target=lambda: (time.sleep(.01), os.write(dst, b'add\n')))
            writer.start()
            try:
                self.assertEqual(ppp.read_command(src, time.monotonic()+1), b'MARK before-add\n')
            finally:
                writer.join(1)
            os.write(dst, b'x'*128)
            with self.assertRaisesRegex(ppp.Hold, 'PPP_WINDOW_PROTOCOL'):
                ppp.read_command(src, time.monotonic()+1)
        finally:
            os.close(src)
            os.close(dst)

    def test_identity_comparison_fails_closed(self):
        # These are only typed comparison inputs, not live evidence.
        opening = {'ifindex': 15, 'xl2tpd': {'pid': 92, 'startTicks': 200},
                   'pppd': {'pid': 93, 'startTicks': 202}}
        ppp.assert_same(opening, opening)
        for patch in ({'ifindex': 16}, {'xl2tpd': {'pid': 92, 'startTicks': 201}},
                      {'pppd': {'pid': 94, 'startTicks': 202}}):
            with self.subTest(patch=patch), self.assertRaisesRegex(ppp.Hold, 'PPP_IDENTITY_CHANGED'):
                ppp.assert_same(opening, {**opening, **patch})


if __name__ == '__main__':
    unittest.main()
