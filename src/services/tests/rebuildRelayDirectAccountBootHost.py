"""Run with python3 -IB; real nft/IP/boot entry, modeled manager and sockets."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import shlex
import signal
import subprocess
import sys
import unittest

F = runpy.run_path(str(Path(__file__).with_name('rebuildRelayDirectApplyMapHost.py')))
HISTORICAL_PINNED_NET = runpy.run_path(str(Path(__file__).with_name('helpers') / 'rebuildRelayHistoricalPinnedNet.py'))[
    'historical_pinned_net']
N, T, P = F['NETWORK'], F['TOKEN'], F['PORTS'][0]
A = [[F['TARGET'], P]]


class Boot(F['ApplyMap']):
    def setup_stock(self):
        self.seed([], mapped=False, lifecycle=True)
        h = self.h
        sc = h['sc']

        def manager(*args, **kwargs):
            if 'account_guard_path' not in h:  # Exact pre-change RED replay.
                return sc(*args, **kwargs)
            file = Path(h['account_guard_path']())
            if args == ('daemon-reload',):
                line = self.command_line(file) if file.exists() else ''
                self.main_sample.update(DropInPaths=str(file) if line else '', After='nftables.service' if line else '',
                                        ExecStartPre=('{ path=/usr/bin/python3 ; argv[]=' + ' '.join(shlex.split(line)) +
                                                      ' ; ignore_errors=no ; }') if line else '')
            if args == ('restart', h['X']):
                result = self.early(file)
                self.assertEqual((result.returncode, result.stderr), (0, b''))
            return sc(*args, **kwargs)

        h['sc'] = manager

    @staticmethod
    def command_line(file):
        line, = [s.removeprefix('ExecStartPre=+') for s in file.read_text().splitlines()
                 if s.startswith('ExecStartPre=+')]
        return line

    def early(self, file):
        # Reuse mount isolation; change only which exact generated command runs.
        proxy = self.root / 'early-command.fixture'
        proxy.write_text('ExecStart=' + self.command_line(file) + '\n')
        return F['boot_loader'](self.root, proxy)

    def cold_early(self, okay):
        h = self.h
        self.assertIn('account_guard_path', h, 'MAIN has no early ingress guard')
        proc = subprocess.run(['/usr/bin/unshare', '-n', '--', sys.executable, '-IB', __file__, '--cold',
                               str(self.root), h['account_guard_path'](), F['ns'](), str(int(okay))],
                              capture_output=True, timeout=12)
        self.assertEqual((proc.returncode, proc.stderr), (0, b''), proc)

    def publish(self, before, after):
        fields = self.publication(self.prepare(), before, after)
        status, reply, err = self.wire('publish-apply-profiles', **fields)
        self.assertEqual((status, err), (0, ''), (status, reply, err))
        return fields, reply['proof']

    def finish(self, fields, proof):
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.wire('finalize-apply-profiles', proof=proof)[0], 0)
        self.clear_stages(fields['stageId'])

    def cut_after(self, path, action, **fields):
        h = self.h
        write = h['write']
        pid = os.fork()
        if pid == 0:
            def cut(target, *args, **kwargs):
                result = write(target, *args, **kwargs)
                if target == path:
                    os.kill(os.getpid(), signal.SIGKILL)
                return result

            h['write'] = cut
            self.wire(action, **fields)
            os._exit(90)
        self.assertEqual(os.waitpid(pid, 0), (pid, signal.SIGKILL))

    def cut_publish(self, key, expected_main):
        self.setup_stock()
        h = self.h
        fields = self.publication(self.prepare(), [], A)
        self.cut_after(h[key], 'publish-apply-profiles', **fields)
        self.assertEqual(self.ports(json.loads(Path(h['MAIN']).read_text())), expected_main)
        self.assertIn(f'{N["tproxyPort"]}, {P}'.encode(), self.nft.read_bytes())
        self.cold_early(False)

    def test_cut_after_durable_ingress(self):
        self.cut_publish('NFT_FILE', [])

    def test_cut_after_durable_main(self):
        self.cut_publish('MAIN', [P])

    def test_restart_guard_requires_submitted_attempt(self):
        self.setup_stock()
        h = self.h
        self.publish([], A)
        self.assertNotIn('accountRestart', json.loads(self.manifest.read_bytes())['applyPending'])
        table = F['native'](*F['LIST'])
        with h['directory'](h['SYSTEM']) as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run = self.early(Path(h['account_guard_path']()))
        self.assertEqual((run.returncode, run.stdout, run.stderr),
                         (1, b'', b'Celerity L2TP policy missing, conflicting or unverified\n'))
        self.assertEqual(F['native'](*F['LIST']), table)

    def test_cut_after_restart_attempt(self):
        self.setup_stock()
        _, proof = self.publish([], A)
        self.cut_after(str(self.manifest), 'restart-apply-network', proof=proof)
        pending = json.loads(self.manifest.read_bytes())['applyPending']
        self.assertIsNone(pending['accountRestart'])
        self.cold_early(False)
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 70)

    def test_cut_after_durable_net(self):
        self.setup_stock()
        h = self.h
        fields, proof = self.publish([], A)
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 0)
        self.cut_after(h['NET'], 'finalize-apply-profiles', proof=proof)
        self.assertEqual(self.ports(json.loads(Path(h['MAIN']).read_text())), [P])
        self.assertIn(f'{N["tproxyPort"]}, {P}'.encode(), self.nft.read_bytes())
        self.cold_early(False)

    def test_cut_after_narrowing(self):
        self.setup_stock()
        h = self.h
        self.finish(*self.publish([], A))
        self.profile = h['digest'](Path(h['MAIN']).read_bytes())
        self.ack(self.apply(A, []), [])
        fields, proof = self.publish([], [])
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 0)
        self.cut_after(h['NFT_FILE'], 'finalize-apply-profiles', proof=proof)
        self.assertEqual(self.ports(json.loads(Path(h['MAIN']).read_text())), [])
        self.assertEqual(self.nft.read_bytes(), h['managed_nft_bytes'](N, T))
        self.cold_early(False)

    def test_reattest_new_owner(self):
        self.setup_stock()
        h = self.h
        main = Path(h['MAIN'])
        record = json.loads(main.read_bytes())
        record['inbounds'].append(dict(tag=h['FOLLOW_RELAY_SOCKS'], protocol='socks', listen='127.0.0.1', port=23456))
        self.persist(main, h['encode'](record), 0o640)
        self.backup['currentApply']['files']['main'] = h['file_pin'](*h['apply_profile_read'](str(main)))
        self.backup['before']['globalFiles'] = {}
        h['apply_tcp_pin'] = lambda *_: 'stable-tcp-roster'
        starter = str(self.root / 'starter.fixture')
        ike = str(self.root / 'ike.fixture')
        h['NAMES'] = dict(main=str(main), net=h['NET'], nft=h['NFT_FILE'], drop=h['NAMES']['drop'], starter=starter, ike=ike)
        for key, file in (('starter', starter), ('ike', ike)):
            self.persist(Path(file), b'modeled stock include\n', 0o644)
            self.backup['after'][key], self.backup['runtime']['files'][key] = h['file_pin'](*h['apply_profile_read'](file))
        self.persist(self.manifest, h['encode'](self.backup), 0o600)
        self.finish(*self.publish([], A))
        self.cold_early(True)
        self.profile = h['digest'](main.read_bytes())
        self.ack(self.apply(A, []), [])
        self.assertEqual(h['_ACCOUNT_MAP']['map_nft_pin'](json.loads(self.manifest.read_bytes())),
                         h['file_pin'](*h['apply_profile_read'](h['NFT_FILE'])))
        boot = 'abcdefab-1234-1234-1234-123456789abc'
        for i, name in enumerate(h['RUNTIME_UNITS'][:-1]):
            self.units[name].update(LoadState='loaded', NeedDaemonReload='no', InvocationID=str(i + 1) * 32,
                                    SubState='exited' if name == h['NET_UNIT'] else 'running')
            if name != h['NET_UNIT']:
                self.units[name]['MainPID'] = str(100 + i)
        self.units[h['XL']].update(Requires=h['NET_UNIT'] + ' ' + h['IKE'], After=h['NET_UNIT'] + ' ' + h['IKE'])
        self.set_sockets()
        self.rows += [('tcp', '127.0.0.1', 23456, ['100']), ('udp', '127.0.0.1', 23456, ['100'])]
        self.rows += [('udp', '0.0.0.0', port, ['102']) for port in (500, 4500)]
        self.rows = [(proto, addr, port, ['101'] if port == 1701 else pids) for proto, addr, port, pids in self.rows]
        command = h['command']

        def observe(*args, **kwargs):
            if args == ('/usr/sbin/ipsec', 'statusall'):
                return b'Connections:\n  celerity-l2tp: fixture\nSecurity Associations (0 up, 0 connecting):\n'
            return command(*args, **kwargs)

        h.update(boot=lambda: boot, command=observe, require_network_observers=lambda: None, ppp_device=lambda: True,
                 ppp_registered=lambda: True, removal_native=lambda *a, **kw: True, module_boot_owner=lambda *_: None,
                 check_module_boot_owner=lambda *_: None, check_swan_profile=lambda *_: None,
                 ike_include_matches=lambda *a, **kw: True, in_cgroup=lambda pid, info: pid == info['MainPID'])
        before = self.manifest.read_bytes()
        good = list(self.rows)
        self.rows = [(proto, addr, port, ['42'] if port == P else pids) for proto, addr, port, pids in self.rows]
        fields = dict(nodeId='a' * 24)
        self.assertEqual(self.wire('reattest-runtime', **fields), (70, None, 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'))
        self.assertEqual(self.manifest.read_bytes(), before)
        self.rows = good
        status, reply, err = self.wire('reattest-runtime', **fields)
        self.assertEqual((status, err), (0, ''), (status, reply, err))
        new = json.loads(self.manifest.read_bytes())
        self.assertEqual((new['runtime']['boot'], new['runtime']['pids']), (boot, ['100', '101', '102', '0']))

    def test_boot_ordinary(self):
        self.check_boot_ordinary(historical=False)

    def test_historical_pinned_net_account_map(self):
        self.check_boot_ordinary(historical=True)

    def test_unmap_pre_1655_receipt(self):
        self.check_boot_ordinary(historical=False, legacy_receipt=True)

    def check_boot_ordinary(self, *, historical, legacy_receipt=False):
        self.setup_stock()
        h = self.h
        if historical:
            old_net, old_nft = HISTORICAL_PINNED_NET('native', nft_file=h['NFT_FILE'], network_run=h['NETWORK_RUN'])
            self.assertEqual(old_nft, self.nft.read_bytes())
            self.assertNotEqual(old_net, self.net.read_bytes())
            self.persist(self.net, old_net, 0o644)
            self.reload_net()
            self.backup['after']['net'], self.backup['runtime']['files']['net'] = h['file_pin'](*h['apply_profile_read'](h['NET']))
        # First Apply on an install that has not needed runtime reattestation.
        del self.backup['runtime']['boot']
        self.persist(self.manifest, h['encode'](self.backup), 0o600)
        stock = (self.nft.read_bytes(), self.net.read_bytes())
        fields, proof = self.publish([], A)
        self.assertIn(f'{N["tproxyPort"]}, {P}'.encode(), self.nft.read_bytes())
        self.assertEqual(self.net.read_bytes(), stock[1])
        self.cold_early(False)
        self.finish(fields, proof)
        self.cold_early(True)
        backup = json.loads(self.manifest.read_bytes())
        if legacy_receipt:
            del backup['accountStockNet']
            self.persist(self.manifest, h['encode'](backup), 0o600)
        self.assertEqual(h['reattest_account_policy'](backup), h['file_pin'](*h['apply_profile_read'](h['NFT_FILE'])))
        # Canonical disk bytes alone cannot attest a different live element set.
        F['native']('/usr/sbin/nft', '-f', '-', data=f'delete element inet {F["TABLE"]} acct {{ {A[0][0]} }}\n'.encode())
        with self.assertRaises((ValueError, h['Refusal'])):
            h['reattest_account_policy'](backup)
        F['native']('/usr/sbin/nft', '-f', '-', data=f'add element inet {F["TABLE"]} acct {{ {A[0][0]} : {P} }}\n'.encode())
        self.profile = h['digest'](Path(h['MAIN']).read_bytes())
        def image():
            return ([h['apply_profile_read'](str(p)) for p in (self.manifest, self.net, self.nft, Path(h['MAIN']))],
                    F['table_rows'](), len(self.events), len(self.policy_batches), len(self.batches))

        before_observe = image()
        observed = self.ack(self.wire(), A)
        self.assertEqual(image(), before_observe)
        self.assertEqual(self.apply(A, [], '0' * 64), (70, None, 'DIRECT_ACCOUNT_MAP_UNPROVED\n'))
        self.assertEqual(image(), before_observe)
        self.ack(self.apply(A, [], observed), [])
        fields, proof = self.publish([], [])
        self.assertIn(f'{N["tproxyPort"]}, {P}'.encode(), self.nft.read_bytes())
        self.cold_early(False)
        self.finish(fields, proof)
        self.assertEqual((self.nft.read_bytes(), self.net.read_bytes()), stock)
        self.assertFalse(Path(h['account_guard_path']()).exists())
        self.assertEqual(self.events, [('daemon-reload',)] + [('restart', h['X']), ('daemon-reload',)] * 2)
        self.assertEqual((len(self.policy_batches), len(self.batches)), (3, 1))
        self.assertNotIn('accountMapPorts', json.loads(self.manifest.read_bytes()))


if __name__ == '__main__':
    args = sys.argv[1:]
    if args and args[0] == '--cold':
        _, root, file, parent, okay = args
        F['private_empty'](parent)
        root = Path(root)
        proxy = root / 'cold-command.fixture'
        proxy.write_text('ExecStart=' + Boot.command_line(Path(file)) + '\n')
        run = F['boot_loader'](root, proxy)
        if okay == '1':
            assert (run.returncode, run.stderr) == (0, b''), run
            assert F['table_rows']() == A
        else:
            assert (run.returncode, run.stderr) == (1, b'Celerity L2TP policy missing, conflicting or unverified\n'), run
            F['private_empty'](parent)
    elif args and args[0] == '--inner':
        F['private_empty'](args[1])
        unittest.main(argv=[__file__, '-v', args[2]])
    else:
        names = args or ['test_boot_ordinary', 'test_historical_pinned_net_account_map', 'test_unmap_pre_1655_receipt',
                         'test_cut_after_durable_ingress', 'test_cut_after_durable_main',
                         'test_restart_guard_requires_submitted_attempt', 'test_cut_after_restart_attempt',
                         'test_cut_after_durable_net', 'test_cut_after_narrowing', 'test_reattest_new_owner']
        results = [subprocess.run(['/usr/bin/unshare', '-Urn', '--', sys.executable, '-IB', __file__,
                                   '--inner', F['ns'](), 'Boot.' + name], timeout=18).returncode for name in names]
        print(f'Account boot ledger: {results.count(0)}/{len(results)} passed', flush=True)
        sys.exit(any(results))
