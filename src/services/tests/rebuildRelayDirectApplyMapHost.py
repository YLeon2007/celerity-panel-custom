"""Native DIRECT Apply-map regression. Run: python3 -IB <this file>.

The parent starts a fresh user/netns per method. The generated NET ExecStart
runs unmodified in a private mount view. Systemd and Xray identity are modeled;
nft, ip, disk pins, the receiver, its flock and durable writes are real.
"""
import contextlib
import errno
import fcntl
import io
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / 'rebuildRelayDirectHost.py'
MACHINE, TOKEN = 'a' * 32, 'b' * 32
NETWORK = dict(clientCidr='10.255.1.0/24', tproxyPort=12345, fwmark=77, routeTable=177)
TARGET, OTHER = '10.255.1.4', '10.255.1.5'
PORTS = [32001, 32002]
TABLE = 'celerity_rebuild_l2tp'
LIST = ('/usr/sbin/nft', '-j', '-s', '-a', 'list', 'table', 'inet', TABLE)
OBSERVE, APPLY = 'observe-apply-account-map', 'apply-account-map'


def ns():
    return os.readlink('/proc/self/ns/net')


def native(*argv, data=None):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=5, check=True,
                            env={'LC_ALL': 'C'}, cwd='/')
    assert not result.stderr, result.stderr
    return result.stdout


def private_empty(parent):
    assert os.geteuid() == 0 and ns() != parent
    assert [row['ifname'] for row in json.loads(native('/usr/sbin/ip', '-j', 'link', 'show'))] == ['lo']
    for family in ('-4', '-6'):
        assert not json.loads(native('/usr/sbin/ip', '-j', family, 'route', 'show', 'table', 'all'))
    assert not json.loads(native('/usr/sbin/nft', '-j', 'list', 'tables'))['nftables'][1:]


def boot_loader(root, net):
    command, = [line[10:] for line in net.read_text().splitlines() if line.startswith('ExecStart=')]
    argv = shlex.split(command)
    assert argv[:5] == ['/usr/bin/python3', '-I', '-B', '-S', '-c']
    ancestors = [part for path in reversed(root.parents[:-1]) for part in ('--perms', '0755', '--dir', str(path))]
    with tempfile.TemporaryFile(dir=root) as machine, tempfile.TemporaryFile(dir=root) as protocols:
        machine.write((MACHINE + '\n').encode())
        machine.seek(0)
        # Stock libnftables observer expects names just as on Debian.
        protocols.write(b'tcp 6 TCP\nudp 17 UDP\n')
        protocols.seek(0)
        return subprocess.run(['/usr/bin/bwrap', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib',
                               '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--dir', '/etc', '--file', str(machine.fileno()),
                               '/etc/machine-id', '--file', str(protocols.fileno()), '/etc/protocols',
                               *ancestors, '--ro-bind', str(root), str(root), '--cap-add', 'CAP_NET_ADMIN',
                               '--', *argv], pass_fds=(machine.fileno(), protocols.fileno()), capture_output=True, timeout=9,
                              env={'LC_ALL': 'C'}, cwd='/')


def table_rows():
    maps = [row['map'] for row in json.loads(native(*LIST))['nftables'] if 'map' in row]
    return sorted(maps[0].get('elem', [])) if maps else None


def cold(root, net, allow, parent, expected):
    private_empty(parent)
    result = boot_loader(Path(root), Path(net))
    if allow == 'ok':
        assert (result.returncode, result.stdout, result.stderr) == (0, b'', b''), result
        assert table_rows() == json.loads(expected)
    else:
        assert (result.returncode, result.stdout, result.stderr) == (
            1, b'', b'Celerity L2TP policy missing, conflicting or unverified\n'), result
        private_empty(parent)


class ApplyMap(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=SOURCE.parents[2], prefix='.direct-apply-map-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.h: dict[str, Any] = {'__name__': 'direct_apply_map_fixture'}
        h = self.h
        src = Path(os.environ.get('DIRECT_APPLY_MAP_TEST_SOURCE', SOURCE))
        exec(compile(src.read_bytes(), str(src), 'exec'), h)
        self.real_reattest_process = h['reattest_process']
        self.real_sock_rows = h['sock_rows']
        for k, p in [('SYSTEM', 'etc/systemd'), ('VAULT', 'vault'), ('NFT_DIR', 'etc/policy'), ('NETWORK_RUN', 'run')]:
            h[k] = str(self.root / p)
            Path(h[k]).mkdir(parents=True, mode=0o700)
        (self.root / 'etc').chmod(0o755)
        if 'NETWORKD_DIRS' in h:
            h['NETWORKD_DIRS'] = tuple(str(self.root) + p for p in h['NETWORKD_DIRS'])
            h['NETWORKD_PATH'] = h['NETWORKD_DIRS'][0] + '/' + h['NETWORKD_NAME']
        h['MAIN'], h['BRIDGE'] = str(self.root / 'main.json'), str(self.root / 'idle-bridge/bridge.json')
        h['NET'], h['NFT_FILE'] = h['SYSTEM'] + '/' + h['NET_UNIT'], h['NFT_DIR'] + '/ingress.nft'
        self.manifest = Path(h['manifest_path'](TOKEN))
        self.manifest.parent.mkdir(mode=0o700)
        self.nft, self.net = Path(h['NFT_FILE']), Path(h['NET'])
        h['NAMES'] = {**h['NAMES'], 'nft': h['NFT_FILE'], 'drop': str(self.root / 'drop.conf')}

        @contextlib.contextmanager
        def directory(path, private=False):
            # Outside this root the host's user-owned scratch ancestors are
            # intentionally not part of the receiver's modeled root FS.
            assert Path(path).is_relative_to(self.root), path
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                if private:
                    assert os.fstat(fd).st_mode & 0o777 == 0o700
                yield fd
            finally:
                os.close(fd)
        self.batches = []
        self.policy_batches = []
        self.on_batch = None
        self.net_sample = dict(LoadState='loaded', ActiveState='active', SubState='exited', InvocationID='c' * 32,
                               MainPID='0', FragmentPath=h['NET'], DropInPaths='', UnitFileState='static',
                               NeedDaemonReload='no', PrivateNetwork='no', User='', Group='', Type='oneshot',
                               After=h['X'], Requires='', Wants=h['X'],
                               ExecStartPre='{ path=/usr/bin/systemctl ; argv[]=' + h['NETWORK_START_CHECK']
                                            + ' ; ignore_errors=no ; }')
        self.main_sample = dict(LoadState='loaded', ActiveState='active', SubState='running', InvocationID='d' * 32,
                                MainPID='42', PrivateNetwork='no', NeedDaemonReload='no', DropInPaths='',
                                After='', ExecStartPre='')
        self.rows = [(proto, '0.0.0.0', p, ['42']) for proto in ('tcp', 'udp') for p in [*PORTS, NETWORK['tproxyPort']]]
        self.units = {h['NET_UNIT']: self.net_sample, h['X']: self.main_sample}

        def command(*args, data=None, **kwargs):
            if args == ('/usr/bin/ss', '-H', '-lntup'):
                return ''.join(f'{p} {"LISTEN" if p == "tcp" else "UNCONN"} 0 0 {a}:{n} *:*'
                               + (' users:(' + ','.join(f'("fixture",pid={pid},fd=3)' for pid in owners) + ')'
                                  if owners else '') + '\n' for p, a, n, owners in self.rows).encode()
            if args == ('/usr/sbin/nft', '-f', '-'):
                assert isinstance(data, bytes)
                if data.startswith(f'delete table inet {TABLE}\ncreate table inet {TABLE} '.encode()):
                    self.policy_batches.append(data)
                    return native(*args, data=data)
                self.assertRegex(data, rb'^(?:delete element inet celerity_rebuild_l2tp acct \{ 10\.255\.1\.4 \}\n)?(?:add element inet celerity_rebuild_l2tp acct \{ 10\.255\.1\.4 : 3200[12] \}\n)?$')
                self.batches.append(data)
                result = native(*args, data=data)
                if self.on_batch:
                    self.on_batch()
                return result
            assert data is None and args in (LIST, ('/usr/sbin/nft', '-j', 'list', 'tables'),
                            ('/usr/sbin/ip', '-j', '-N', '-4', 'rule', 'show'),
                            ('/usr/sbin/ip', '-j', '-N', '-4', 'route', 'show', 'table', 'all')), args
            return native(*args)

        def sockets(**kwargs):
            return self.real_sock_rows(**kwargs) if kwargs else self.rows

        h.update(directory=directory, command=command, require_machine=lambda m: self.assertEqual(m, MACHINE),
                 no_jobs=lambda names: self.assertEqual(names, h['UNITS']), unit=lambda name: dict(self.units[name]),
                 sock_rows=sockets, xray_argv=lambda x: x['MainPID'], reattest_process=lambda p, x: 17,
                 main_loaded_after_file=lambda x, ticks, gen: self.assertEqual(ticks, 17),
                 preflight=lambda m: dict(ppp=True, unitsLoaded=True, masked=False),
                 boot=lambda: '12345678-1234-1234-1234-123456789abc')

    def persist(self, path, data, mode):
        path.write_bytes(data)
        path.chmod(mode)

    def seed(self, elements, *, mapped=True, lifecycle=False):
        h = self.h
        main = Path(h['MAIN'])
        inbounds = [dict(h['follow_relay_tproxy']('relay-l2tp-x-' + c * 24, p),
                         sniffing=dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=True))
                    for c, p in zip('ef', PORTS if mapped else [])]
        inbounds.insert(0, h['follow_relay_tproxy']('relay-l2tp-' + 'a' * 24, NETWORK['tproxyPort']))
        self.persist(main, h['encode'](dict(inbounds=inbounds, outbounds=[], routing={'rules': []})), 0o640)
        self.profile = h['digest'](main.read_bytes())
        if mapped:
            nft, net, nft_hash = h['render_account_map_layout'](NETWORK, TOKEN, False, PORTS, elements)
        else:
            nft = h['managed_nft_bytes'](NETWORK, TOKEN)
            net = h['network_unit'](NETWORK, False, backup_id=TOKEN, nft_sha256=h['digest'](nft))
            nft_hash = None
        for path, data in [(self.nft, nft), (self.net, net)]:
            self.persist(path, data, 0o644)
        self.reload_net()
        pins = {key: h['file_pin'](h['read'](str(path)), h['remove_generation'](str(path)))
                for key, path in [('main', main), ('nft', self.nft), ('net', self.net)]}
        self.backup: dict[str, Any] = dict(backupId=TOKEN, machineId=MACHINE, phase='installed', network=NETWORK,
                           before={'boot': h['boot']()}, after={k: v[0] for k, v in pins.items()},
                           runtime=dict(boot=h['boot'](), nft=nft_hash,
                                        invocations=['d' * 32, 'e' * 32, 'f' * 32, 'c' * 32],
                                        pids=['42', '2', '3', '0'], files={k: v[1] for k, v in pins.items()}))
        if mapped:
            self.backup['accountMapPorts'] = PORTS
            if 'map_shape_pin' in h['_ACCOUNT_MAP']:  # Exact pre-fix RED control.
                self.backup['after']['nft'] = h['_ACCOUNT_MAP']['map_shape_pin'](h['managed_nft_bytes'](NETWORK, TOKEN), NETWORK, PORTS)
                self.backup['runtime']['nft'] = h['account_map_hash'](NETWORK, TOKEN, PORTS, [])
        if lifecycle:
            self.seed_lifecycle()
        self.persist(self.manifest, h['encode'](self.backup), 0o600)
        if mapped or lifecycle:
            result = boot_loader(self.root, self.net)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))
            self.assertEqual(table_rows(), elements if mapped else None)
            if not mapped:
                self.backup['runtime']['nft'] = h['pinned_network_projection'](NETWORK, TOKEN, False)['nft']
                self.persist(self.manifest, h['encode'](self.backup), 0o600)

    def reload_net(self):
        argv = ' '.join(shlex.split(next(x[10:] for x in self.net.read_text().splitlines() if x.startswith('ExecStart='))))
        self.net_sample['ExecStart'] = '{ path=/usr/bin/python3 ; argv[]=' + argv + ' ; ignore_errors=no ; }'

    def reload_main_guard(self):
        # Model what systemd has loaded, not whether DIRECT should trust it.
        # The on-disk record and its generation are read separately by DIRECT.
        self.main_sample.update(DropInPaths='', After='', ExecStartPre='')
        path = Path(self.h['account_guard_path']())
        if not path.exists():
            return
        lines = path.read_text(encoding='ascii').splitlines()
        after, = (line.removeprefix('After=') for line in lines if line.startswith('After='))
        command, = (line.removeprefix('ExecStartPre=+') for line in lines if line.startswith('ExecStartPre=+'))
        argv = shlex.split(command)
        self.main_sample.update(DropInPaths=str(path), After=after,
                                ExecStartPre=f'{{ path={argv[0]} ; argv[]={" ".join(argv)} ; ignore_errors=no ; }}')

    def seed_lifecycle(self):
        h = self.h
        bridge = Path(h['BRIDGE'])
        bridge.parent.mkdir()
        self.persist(bridge, h['EMPTY_BRIDGE_BYTES'], 0o640)
        drop = Path(h['NAMES']['drop'])
        self.persist(drop, b'modeled xl2tpd drop-in\n', 0o644)
        after, runtime = self.backup['after'], self.backup['runtime']
        after['drop'], runtime['files']['drop'] = h['file_pin'](*h['apply_profile_read'](str(drop)))
        self.main_sample.update(UnitFileState='enabled', RequiredBy='', ControlGroup='/xray')
        self.net_sample.update(RequiredBy=h['XL'], ControlGroup='')
        self.units[h['XL']] = dict(ActiveState='active', MainPID='2', InvocationID='e' * 32, ControlGroup='/lns')
        self.units[h['IKE']] = dict(ActiveState='active', MainPID='3', InvocationID='f' * 32, ControlGroup='/ike')
        self.units[h['B']] = dict(LoadState='not-found', ActiveState='inactive', SubState='dead', MainPID='0',
                                  InvocationID='', FragmentPath='', DropInPaths='', UnitFileState='', NeedDaemonReload='no')
        for info in self.units.values():
            for key in h['UNIT_DEPENDENCIES']:
                info.setdefault(key, '')
        self.backup['before'].update(units={name: dict(info) for name, info in self.units.items()},
                                     bridge=h['read'](str(bridge)),
                                     emptyBridgeGeneration=h['remove_generation'](str(bridge)))
        if 'accountMapPorts' in self.backup:
            path = Path(h['account_guard_path']())
            path.parent.mkdir(mode=0o755)
            record = h['account_guard_record'](NETWORK, TOKEN)
            h['write'](str(path), None, record)
            self.reload_main_guard()
            self.backup['accountGuard'] = h['file_pin'](*h['apply_profile_read'](str(path)))
        self.backup['currentApply'] = dict(nodeId='a' * 24, bridgeActive=False, bridgeUnit=None,
                                           files={k: h['file_pin'](*h['apply_profile_read'](h[k.upper()]))
                                                  for k in ('main', 'bridge')})
        self.events = []
        self.set_sockets()

        def sc(*args, **kwargs):
            self.events.append(args)
            if args == ('daemon-reload',):
                self.reload_net()
                self.reload_main_guard()
            else:
                self.assertEqual(args, ('restart', h['X']))
                self.main_sample['MainPID'] = str(int(self.main_sample['MainPID']) + 1)
                self.main_sample['InvocationID'] = self.main_sample['MainPID'].zfill(32)
                self.set_sockets()

        # Integration assumption: sibling MAIN validator returns the sorted
        # owned port roster as field 4. This fixture substitutes only that
        # trust decision, not the host's actual profile/listener/NET writers.
        def validate_main(record, profile, side, node, port):
            self.assertEqual((node, port), ('a' * 24, NETWORK['tproxyPort']))
            return {}, 0, 'main', self.ports(profile)

        def removal_units(units, before, runtime, remove, legacy, net):
            self.assertFalse(remove)
            self.assertTrue(h['network_unit_loaded'](units[h['NET_UNIT']], legacy, net))
            for service in (h['XL'], h['IKE'], h['NET_UNIT']):
                h['check_runtime_unit_epoch'](runtime, service, units[service])

        h.update(sc=sc, subtract_follow_relay=validate_main, removal_units=removal_units,
                 removal_boot=lambda *a: None, xray_accounts_match=lambda *a: True, verify_apply_handoff=lambda *a, **k: None,
                 xray_users=lambda *a: None, apply_udp_check=lambda *a: None, transit_inbounds=lambda *a: None,
                 apply_tcp_pin=lambda rows, x, b: x['MainPID'], reattest_process=lambda p, x: int(p),
                 main_loaded_after_file=lambda x, ticks, gen: self.assertEqual(gen, h['remove_generation'](h['MAIN'])))

    @staticmethod
    def ports(profile):
        return sorted(i['port'] for i in profile['inbounds'] if i['tag'].startswith('relay-l2tp-x-'))

    def set_sockets(self):
        h = self.h
        profile = json.loads(Path(h['MAIN']).read_bytes())
        self.rows = [(proto, '0.0.0.0', port, [self.main_sample['MainPID']])
                     for proto in ('tcp', 'udp') for port in [NETWORK['tproxyPort'], *self.ports(profile)]]
        self.rows.append(('udp', '0.0.0.0', 1701, ['2']))

    def prepare(self):
        status, reply, err = self.wire('prepare-apply-network')
        assert reply is not None and (status, err) == (0, ''), (status, reply, err)
        return reply['proof']

    def publication(self, proof, before, after):
        h = self.h
        main = Path(h['MAIN'])
        profile = json.loads(main.read_bytes())
        profile['inbounds'] = [i for i in profile['inbounds'] if not i['tag'].startswith('relay-l2tp-x-')]
        profile['inbounds'] += [dict(h['follow_relay_tproxy']('relay-l2tp-x-' + c * 24, p),
                                     sniffing=dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=True))
                                for c, p in zip('ef', PORTS) if p in {row[1] for row in after}]
        stage = '12345678-1234-4234-8234-123456789abc'
        profiles = dict(main=h['encode'](profile), bridge=Path(h['BRIDGE']).read_bytes())
        for key, data in profiles.items():
            self.persist(Path(h[key.upper()] + '.rebuild-' + stage + '.json'), data, 0o600)
        self.addCleanup(self.clear_stages, stage)
        return dict(proof=proof, nodeId='a' * 24, stageId=stage, bridgeUnit='unused',
                    profiles={k: h['digest'](data) for k, data in profiles.items()},
                    accountMap=dict(before=self.wire_rows(before), after=self.wire_rows(after)))

    def clear_stages(self, stage):
        for k in ('MAIN', 'BRIDGE'):
            Path(self.h[k] + '.rebuild-' + stage + '.json').unlink(missing_ok=True)

    def transition(self, before, after):
        proof = self.prepare()
        predecessor = table_rows()
        fields = self.publication(proof, before, after)
        guarded = before if {p for _, p in after} - set(json.loads(self.manifest.read_bytes()).get('accountMapPorts', [])) else predecessor
        status, reply, err = self.wire('publish-apply-profiles', **fields)
        assert reply is not None and (status, err) == (0, ''), (status, reply, err)
        self.assertTrue(reply['bridgeUnchanged'])
        self.assertEqual(table_rows(), guarded)
        proof = reply['proof']
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(table_rows(), guarded)
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 70)
        self.assertEqual(self.wire('finalize-apply-profiles', proof=proof), (0, dict(ok=True, backupId=TOKEN, proof=proof), ''))
        self.assertEqual(self.wire('finalize-apply-profiles', proof=proof)[0], 70)
        self.clear_stages(fields['stageId'])
        self.profile = self.h['digest'](Path(self.h['MAIN']).read_bytes())
        self.assertEqual(table_rows(), after or None)
        self.cold(True, after or None)

    def test_ordinary_first_and_last_listener(self):
        a = [[TARGET, PORTS[0]]]
        self.seed([], mapped=False, lifecycle=True)
        initial = (self.nft.read_bytes(), self.net.read_bytes())
        bridge = self.h['apply_profile_read'](self.h['BRIDGE'])
        native('/usr/sbin/nft', '-f', '-', data=b'create table inet unrelated\n')
        unrelated = native('/usr/sbin/nft', '-j', '-a', 'list', 'table', 'inet', 'unrelated')
        self.transition([], a)
        self.ack(self.wire(), a)
        fields = self.publication(self.prepare(), a, [])
        self.assertEqual(self.wire('publish-apply-profiles', **fields)[0], 70)
        self.assertEqual(table_rows(), a)
        self.clear_stages(fields['stageId'])
        self.ack(self.apply(a, []), [])
        self.cold(True, [])
        self.transition([], [])
        self.assertEqual((self.nft.read_bytes(), self.net.read_bytes()), initial)
        self.assertNotIn('accountMapPorts', json.loads(self.manifest.read_bytes()))
        self.assertEqual(self.h['apply_profile_read'](self.h['BRIDGE']), bridge)
        self.assertNotIn('accountGuard', json.loads(self.manifest.read_bytes()))
        self.assertFalse(Path(self.h['account_guard_path']()).exists())
        self.assertEqual(self.events, [('daemon-reload',)] + [('restart', self.h['X']), ('daemon-reload',)] * 2)
        self.assertEqual(len(self.policy_batches), 3)
        self.assertEqual(len(self.batches), 1)
        self.assertEqual(native('/usr/sbin/nft', '-j', '-a', 'list', 'table', 'inet', 'unrelated'), unrelated)

    def test_ordinary_keeps_remaining_listener_when_other_port_withdraws(self):
        a, b = [[TARGET, PORTS[0]]], [[OTHER, PORTS[1]]]
        self.seed(a + b, lifecycle=True)
        self.ack(self.apply(a + b, b), b)
        self.transition(b, b)
        self.ack(self.wire(), b)
        self.assertEqual(json.loads(self.manifest.read_bytes())['accountMapPorts'], [PORTS[1]])
        self.assertEqual(len(self.policy_batches), 1)

    def test_ordinary_finalization_refuses_replacement_main(self):
        self.seed([], mapped=False, lifecycle=True)
        fields = self.publication(self.prepare(), [], [[TARGET, PORTS[0]]])
        status, reply, err = self.wire('publish-apply-profiles', **fields)
        assert reply is not None and (status, err) == (0, ''), (status, err)
        proof = reply['proof']
        self.assertEqual(self.wire('restart-apply-network', proof=proof)[0], 0)
        self.main_sample.update(MainPID='47', InvocationID='f' * 32)
        self.set_sockets()
        self.assertEqual(self.wire('finalize-apply-profiles', proof=proof)[0], 75)
        self.assertEqual(self.events, [('daemon-reload',), ('restart', self.h['X'])])
        self.assertEqual(table_rows(), [])
        self.assertEqual(len(self.policy_batches), 1)  # only the port guard, no elements

    def assert_prewrite_guard_refusal(self, fault):
        h = self.h
        rows = [[OTHER, PORTS[1]]]
        self.seed(rows, lifecycle=True)
        fields = self.publication(self.prepare(), rows, rows)
        guard = Path(h['account_guard_path']())
        expected = self.backup['accountGuard']
        observe = h['account_guard_loaded']
        self.assertTrue(observe(h['unit'](h['X']), expected))
        targets = [str(self.manifest), h['MAIN'], h['BRIDGE'], h['NET'], h['NFT_FILE']]
        before = [h['apply_profile_read'](path) for path in targets]
        effects = (tuple(self.events), tuple(self.batches), tuple(self.policy_batches), native(*LIST))
        observations, writes, staged = [], [], []
        actual_write = h['write']
        actual_sockets = h['sock_rows']
        fault_reached = []

        def write(path, *args, **kwargs):
            writes.append(Path(path).name)
            return actual_write(path, *args, **kwargs)

        def guard_observation(info, pin=None):
            result = observe(info, pin)
            if pin is not None:
                observations.append(result)
                staged.extend(path.name for path in self.manifest.parent.glob('.direct-*'))
            return result

        def load_other_guard():
            replacement = h['account_guard_record'](NETWORK, 'c' * 32)
            self.persist(guard, h['raw'](replacement), replacement['mode'])
            self.reload_main_guard()
            info = h['unit'](h['X'])
            self.assertTrue(observe(info))
            self.assertFalse(observe(info, expected))

        def sockets(**kwargs):
            if fault == 'drift' and not fault_reached:
                # This observer is reached after the real snapshot's guard
                # check, before the first writer call. Only the fixture moves.
                self.assertEqual(observations, [True])
                self.assertEqual(writes, [])
                load_other_guard()
                fault_reached.append(True)
            return actual_sockets(**kwargs)

        if fault == 'unloaded':
            self.main_sample.update(DropInPaths='', After='', ExecStartPre='')
            self.assertEqual(h['file_pin'](*h['apply_profile_read'](str(guard))), expected)
        elif fault == 'other':
            load_other_guard()
        else:
            self.assertEqual(fault, 'drift')
        with patch.dict(h, write=write, account_guard_loaded=guard_observation, sock_rows=sockets):
            result = self.wire('publish-apply-profiles', **fields)
        self.assertEqual(fault_reached, [True] if fault == 'drift' else [])
        after = [h['apply_profile_read'](path) for path in targets]
        self.assertEqual((tuple(self.events), tuple(self.batches), tuple(self.policy_batches), native(*LIST)), effects)
        phase = json.loads(self.manifest.read_bytes())['phase']
        observed = (result, writes, [path for path, a, b in zip(map(os.path.basename, targets), before, after) if a != b])
        print(f'Guard pre-write witness: {fault}, {observations=}, {phase=}, {observed=}', flush=True)
        self.assertEqual(observed, ((70, None, 'DIRECT_ROLLBACK_DRIFT\n'),
                                    ['manifest.json'] if fault == 'drift' else [], []))
        self.assertEqual(observations, [True, False] if fault == 'drift' else [False])
        self.assertEqual(len(staged), 1 if fault == 'drift' else 0)
        self.assertEqual(list(self.manifest.parent.glob('.direct-*')), [])

    def test_ordinary_unloaded_account_guard_refuses_before_write(self):
        self.assert_prewrite_guard_refusal('unloaded')

    def test_ordinary_different_account_guard_refuses_before_write(self):
        self.assert_prewrite_guard_refusal('other')

    def test_ordinary_account_guard_drift_refuses_before_write(self):
        self.assert_prewrite_guard_refusal('drift')

    def assert_account_journal_boundary(self, fault):
        h = self.h
        proc_fault = fault in ('cgroup', 'cgroup-read', 'proc-stat')
        policy_fault = fault in ('mapped-policy', 'mapped-chain', 'policy-read', 'policy-shape', 'mapped-table-row',
                                 'stock-policy-shape', 'stock-table-row', 'mapped-route-row', 'stock-route-row',
                                 'mapped-empty-route', 'stock-empty-route', 'mapped-rows-route', 'stock-chain-route',
                                 'mapped-bad-dst', 'stock-bad-dst-chain')
        unproved = fault in ('cgroup-read', 'proc-stat', 'policy-read', 'policy-shape', 'stock-policy-shape',
                             'sockets-read', 'socket-process-read', 'dropin-read', 'manager-read', 'guard-exec-read',
                             'mapped-table-row', 'stock-table-row', 'mapped-route-row', 'stock-route-row', 'socket-peer-read',
                             'mapped-empty-route', 'stock-empty-route', 'mapped-rows-route', 'stock-chain-route',
                             'mapped-bad-dst', 'stock-bad-dst-chain')
        mapped = fault in ('after-check', 'guard-exec-read') or proc_fault or (policy_fault and not fault.startswith('stock-'))
        old = [[OTHER, PORTS[1]]] if mapped else []
        new = old if mapped else [[TARGET, PORTS[0]]]
        if proc_fault:
            # Keep the real proc parser and move only its modeled cgroup record.
            proc = self.root / 'proc' / '42'
            proc.mkdir(parents=True)
            (proc / 'cgroup').write_text('0::/xray\n', encoding='ascii')
            (proc / 'stat').write_bytes(b'42 (xray) S ' + b'0 ' * 18 + b'42\n')

            def proc_open(path, *args, **kwargs):
                if path in ('/proc/42/cgroup', '/proc/42/stat'):
                    path = proc / Path(path).name
                return open(path, *args, **kwargs)

        self.seed(old, mapped=mapped, lifecycle=True)
        if proc_fault:
            h.update(open=proc_open, reattest_process=self.real_reattest_process)
        fields = self.publication(self.prepare(), old, new)
        guard = Path(h['account_guard_path']())
        targets = tuple(map(str, (self.manifest, self.nft, self.net, Path(h['MAIN']), Path(h['BRIDGE']))))
        before = [h['apply_profile_read'](path) for path in targets]
        events = tuple(self.events)
        injected, renames = [], []
        old_guard = h['apply_profile_read'](str(guard))
        actual_command = h['command']
        actual_sockets, actual_argv, actual_directory = (h[k] for k in ('sock_rows', 'xray_argv', 'directory'))

        def command(*args, **kwargs):
            if injected and args == LIST and fault in ('policy-read', 'policy-shape', 'stock-policy-shape'):
                return b'{' if fault == 'policy-read' else b'{"nftables":null}'
            if injected and fault == 'sockets-read' and args == ('/usr/bin/ss', '-H', '-lntup'):
                return b'tcp LISTEN 0 5\n'
            if injected and fault == 'socket-process-read' and args == ('/usr/bin/ss', '-H', '-lntup'):
                fixture_rows = actual_command(*args, **kwargs)
                return fixture_rows.replace(b'pid=42,fd=3))', b'pid=168,', 1)
            if injected and fault == 'socket-peer-read' and args == ('/usr/bin/ss', '-H', '-lntup'):
                fixture_rows = actual_command(*args, **kwargs)
                return fixture_rows.replace(b' *:* users:(("fixture",pid=42,', b' ? users:(("fixture",pid=168,', 1)
            if injected and fault in ('mapped-table-row', 'stock-table-row') and args == ('/usr/sbin/nft', '-j', 'list', 'tables'):
                meta = json.loads(actual_command(*args, **kwargs))['nftables'][0]
                return json.dumps({'nftables': [meta, {'table': {'name': 'fixture_other', 'handle': 321}}]}).encode() + b'\n'
            if injected and fault in ('mapped-route-row', 'stock-route-row', 'mapped-empty-route', 'stock-empty-route',
                                      'mapped-rows-route', 'stock-chain-route', 'mapped-bad-dst', 'stock-bad-dst-chain') and args == (
                    '/usr/sbin/ip', '-j', '-N', '-4', 'route', 'show', 'table', 'all'):
                route_rows = json.loads(actual_command(*args, **kwargs))
                if fault.endswith('-empty-route'):
                    route_rows.append({})
                elif fault in ('mapped-bad-dst', 'stock-bad-dst-chain'):
                    route_rows.append({'dst': '?'})
                else:
                    route, = (item for item in route_rows if str(item.get('table')) == str(NETWORK['routeTable']))
                    del route['table']
                return json.dumps(route_rows).encode() + b'\n'
            return actual_command(*args, **kwargs)

        def sockets(**kwargs):
            if injected and fault in ('sockets-read', 'socket-process-read', 'socket-peer-read'):
                return self.real_sock_rows(**kwargs)
            return actual_sockets(**kwargs)

        def directory(path, *args, **kwargs):
            if injected and fault == 'dropin-read' and path == str(guard.parent):
                raise OSError(errno.EIO, 'fixture drop-in directory read')
            return actual_directory(path, *args, **kwargs)

        def argv(info):
            if injected and fault == 'dropin-read':
                h['xray_dropin'](info, h['MAIN'], [h['XRAY'], 'run', '-config', h['MAIN']])
            return actual_argv(info)

        def other_guard():
            guard.parent.mkdir(mode=0o755, exist_ok=True)
            record = h['account_guard_record'](NETWORK, 'c' * 32)
            self.persist(guard, h['raw'](record), record['mode'])

        def stale_loaded_guard():
            other_guard()
            self.reload_main_guard()
            guard.unlink()

        class JournalOperations:
            def __getattr__(self, name):
                return getattr(os, name)

            def fsync(self, fd):
                path = Path(os.readlink(f'/proc/self/fd/{fd}'))
                if renames and path == manifest.parent:
                    if fault == 'after-replace-eio':
                        injected.append(fault)
                    if fault in ('after-replace-eio', 'mapped-empty-route', 'stock-empty-route', 'mapped-bad-dst'):
                        raise OSError(errno.EIO, 'fixture journal directory sync')
                os.fsync(fd)
                if injected or not path.name.startswith('.direct-'):
                    return
                if fault == 'before-guard-link' and path.parent == guard.parent:
                    stale_loaded_guard()
                    injected.append(fault)
                    return
                if path.parent != manifest.parent:
                    return
                if fault == 'disk-only':
                    other_guard()
                elif fault == 'loaded-only':
                    stale_loaded_guard()
                elif fault == 'owner':
                    fixture.main_sample['InvocationID'] = '7' * 32
                elif fault in ('policy', 'mapped-chain', 'stock-chain-route', 'stock-bad-dst-chain'):
                    native('/usr/sbin/nft', '-f', '-', data=f'add chain inet {TABLE} fixture_extra\n'.encode())
                elif fault in ('mapped-policy', 'mapped-rows-route'):
                    native('/usr/sbin/nft', '-f', '-', data=(
                        f'add element inet {TABLE} acct {{ {TARGET} : {PORTS[1]} }}\n').encode())
                elif fault == 'cgroup':
                    (proc / 'cgroup').write_text('0::/different\n', encoding='ascii')
                elif fault == 'cgroup-read':
                    (proc / 'cgroup').write_text('0::/different', encoding='ascii')
                elif fault == 'proc-stat':
                    (proc / 'stat').write_bytes(b'42 (xray) S\n')
                elif fault == 'socket-owner':
                    fixture.rows = [(p, a, n, ['168'] if n == NETWORK['tproxyPort'] else owners)
                                    for p, a, n, owners in fixture.rows]
                elif fault == 'manager-read':
                    fixture.main_sample.pop('DropInPaths')
                elif fault == 'guard-exec-read':
                    fixture.main_sample['ExecStartPre'] = fixture.main_sample['ExecStartPre'][:-2]
                elif fault in ('policy-read', 'policy-shape', 'stock-policy-shape', 'sockets-read', 'dropin-read',
                               'socket-process-read', 'socket-peer-read', 'mapped-table-row', 'stock-table-row',
                               'mapped-route-row', 'stock-route-row', 'mapped-empty-route', 'stock-empty-route', 'mapped-bad-dst'):
                    pass  # Next read returns an incomplete observation, not verified drift.
                else:
                    return
                injected.append(fault)

            def replace(self, source, name, **kwargs):
                if name == manifest.name:
                    renames.append(name)
                    if fault == 'after-check':
                        other_guard()
                        fixture.reload_main_guard()
                        injected.append(fault)
                    elif fault == 'after-check-loaded-only':
                        stale_loaded_guard()
                        injected.append(fault)
                return os.replace(source, name, **kwargs)

        fixture, manifest = self, self.manifest
        with patch.dict(h, os=JournalOperations(), command=command, sock_rows=sockets, directory=directory, xray_argv=argv):
            reply = self.wire('publish-apply-profiles', **fields)
        after = [h['apply_profile_read'](path) for path in targets]
        self.assertEqual(injected, [fault])
        self.assertEqual(tuple(self.events), events)
        self.assertEqual(self.batches, [])
        self.assertEqual(self.policy_batches, [])
        self.assertEqual(list(self.manifest.parent.glob('.direct-*')), [])
        self.assertEqual(list(guard.parent.glob('.direct-*')), [])
        self.assertEqual(after[1:], before[1:])
        if proc_fault or (policy_fault and mapped):
            self.assertEqual(h['apply_profile_read'](str(guard)), old_guard)
            self.assertEqual(table_rows(), [[TARGET, PORTS[1]], *old] if fault in ('mapped-policy', 'mapped-rows-route') else old)
        phase = json.loads(self.manifest.read_bytes())['phase']
        print(f'Journal boundary: {fault}, {reply=}, {renames=}, {phase=}', flush=True)
        if fault in ('after-replace-eio', 'after-check', 'after-check-loaded-only', 'before-guard-link'):
            self.assertEqual(reply, (75, None, ''))
            self.assertEqual(renames, ['manifest.json'])
            self.assertNotEqual(after[0], before[0])
            self.assertEqual(phase, 'apply-profiles-pending')
        else:
            self.assertEqual(reply, (75, None, '') if unproved
                             else (70, None, 'DIRECT_ROLLBACK_DRIFT\n'))
            self.assertEqual(renames, [])
            self.assertEqual(after, before)
            self.assertEqual(phase, 'installed')

    def test_ordinary_empty_roster_refuses_guard_file_before_replace(self):
        self.assert_account_journal_boundary('disk-only')

    def test_ordinary_empty_roster_refuses_loaded_guard_before_replace(self):
        self.assert_account_journal_boundary('loaded-only')

    def test_ordinary_first_journal_refuses_owner_drift_before_replace(self):
        self.assert_account_journal_boundary('owner')

    def test_ordinary_first_journal_refuses_policy_drift_before_replace(self):
        self.assert_account_journal_boundary('policy')

    def test_ordinary_first_journal_refuses_mapped_policy_drift_before_replace(self):
        self.assert_account_journal_boundary('mapped-policy')

    def test_ordinary_first_journal_refuses_cgroup_drift_before_replace(self):
        self.assert_account_journal_boundary('cgroup')

    def test_ordinary_first_journal_unproved_policy_read_is_unknown(self):
        self.assert_account_journal_boundary('policy-read')

    def test_ordinary_first_journal_unproved_policy_shape_is_unknown(self):
        self.assert_account_journal_boundary('policy-shape')

    def test_ordinary_first_journal_unproved_stock_policy_shape_is_unknown(self):
        self.assert_account_journal_boundary('stock-policy-shape')

    def test_ordinary_first_journal_refuses_mapped_chain_drift_before_replace(self):
        self.assert_account_journal_boundary('mapped-chain')

    def test_ordinary_first_journal_refuses_socket_owner_drift_before_replace(self):
        self.assert_account_journal_boundary('socket-owner')

    def test_ordinary_first_journal_unproved_socket_read_is_unknown(self):
        self.assert_account_journal_boundary('sockets-read')

    def test_ordinary_first_journal_unproved_dropin_read_is_unknown(self):
        self.assert_account_journal_boundary('dropin-read')

    def test_ordinary_first_journal_unproved_manager_read_is_unknown(self):
        self.assert_account_journal_boundary('manager-read')

    def test_ordinary_first_journal_unproved_mapped_table_row_is_unknown(self):
        self.assert_account_journal_boundary('mapped-table-row')

    def test_ordinary_first_journal_unproved_stock_table_row_is_unknown(self):
        self.assert_account_journal_boundary('stock-table-row')

    def test_ordinary_first_journal_unproved_socket_process_read_is_unknown(self):
        self.assert_account_journal_boundary('socket-process-read')

    def test_ordinary_first_journal_unproved_guard_exec_read_is_unknown(self):
        self.assert_account_journal_boundary('guard-exec-read')

    def test_ordinary_first_journal_unproved_mapped_route_is_unknown(self):
        self.assert_account_journal_boundary('mapped-route-row')

    def test_ordinary_first_journal_unproved_stock_route_is_unknown(self):
        self.assert_account_journal_boundary('stock-route-row')

    def test_ordinary_first_journal_unproved_socket_peer_is_unknown(self):
        self.assert_account_journal_boundary('socket-peer-read')

    def test_ordinary_first_journal_unproved_mapped_route_with_nft_drift_is_unknown(self):
        self.assert_account_journal_boundary('mapped-rows-route')

    def test_ordinary_first_journal_unproved_stock_route_with_nft_drift_is_unknown(self):
        self.assert_account_journal_boundary('stock-chain-route')

    def test_ordinary_first_journal_refuses_empty_mapped_route_row_before_replace(self):
        self.assert_account_journal_boundary('mapped-empty-route')

    def test_ordinary_first_journal_refuses_empty_stock_route_row_before_replace(self):
        self.assert_account_journal_boundary('stock-empty-route')

    def test_ordinary_first_journal_refuses_invalid_mapped_route_destination_before_replace(self):
        self.assert_account_journal_boundary('mapped-bad-dst')

    def test_ordinary_first_journal_unproved_stock_route_destination_with_nft_drift_is_unknown(self):
        self.assert_account_journal_boundary('stock-bad-dst-chain')

    def test_ordinary_first_journal_unproved_cgroup_read_is_unknown(self):
        self.assert_account_journal_boundary('cgroup-read')

    def test_ordinary_first_journal_unproved_proc_stat_is_unknown(self):
        self.assert_account_journal_boundary('proc-stat')

    def test_ordinary_first_journal_sync_failure_is_unknown(self):
        self.assert_account_journal_boundary('after-replace-eio')

    def test_ordinary_guard_drift_after_staged_check_is_unknown(self):
        self.assert_account_journal_boundary('after-check')

    def test_ordinary_stale_load_after_journal_refuses_guard_creation(self):
        self.assert_account_journal_boundary('after-check-loaded-only')

    def test_ordinary_stale_load_at_guard_publication_refuses_link(self):
        self.assert_account_journal_boundary('before-guard-link')

    def wire(self, action=OBSERVE, **fields):
        envelope = dict(action=action, machineId=MACHINE, backupId=TOKEN, network=NETWORK)
        if action in (OBSERVE, APPLY):
            envelope['profileSha256'] = self.profile
        data = json.dumps(envelope | fields)
        if getattr(self, 'duplicate_field', False):
            data = '{"profileSha256":null,' + data[1:]
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(data.encode()))), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                status = self.h['main']()
            finally:
                # Model a new one-shot DIRECT process on the next frame.
                self.h['NETWORK_UPGRADE_ENTERED'] = False
        return status, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def apply(self, before, after, generation=None):
        if generation is None:
            status, reply, _ = self.wire()
            # Negative cases may intentionally prevent even a new observation.
            generation = reply['generation'] if status == 0 else '0' * 64
        return self.wire(APPLY, before=self.wire_rows(before), after=self.wire_rows(after), generation=generation)

    @staticmethod
    def wire_rows(rows):
        return [dict(ipAddress=ip, port=p) for ip, p in rows]

    def ack(self, reply, rows):
        status, frame, err = reply
        self.assertEqual((status, err), (0, ''))
        self.assertRegex(frame.get('generation', ''), r'\A[a-f0-9]{64}\Z')
        self.assertEqual(frame, dict(ok=True, backupId=TOKEN, profileSha256=self.profile,
                                     rows=self.wire_rows(rows), generation=frame['generation']))
        return frame['generation']

    def cold(self, ok, rows=()):
        result = subprocess.run(['/usr/bin/unshare', '-Urn', '--', sys.executable, '-IB', __file__,
                                 '--cold', str(self.root), str(self.net), 'ok' if ok else 'refuse', ns(), json.dumps(rows)],
                                capture_output=True, timeout=12)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''), result)

    def test_add_replace_delete_boot_and_lost_ack(self):
        a, b = [[TARGET, PORTS[0]]], [[TARGET, PORTS[1]]]
        self.seed([])
        manifest = (self.manifest.read_bytes(), self.manifest.stat().st_ino)
        self.ack(self.wire(), [])
        new = self.apply([], a)
        # Discard the writer result at the client; use a separate read only.
        self.ack(self.wire(), a)
        self.ack(new, a)
        self.cold(True, a)
        self.assertEqual(self.apply([], a)[0], 70)
        self.ack(self.apply(a, b), b)
        self.assertEqual(self.batches[1].count(b' element '), 2)
        self.cold(True, b)
        self.ack(self.apply(b, []), [])
        self.cold(True, [])
        self.assertEqual(len(self.batches), 3)
        self.assertNotEqual((self.manifest.read_bytes(), self.manifest.stat().st_ino), manifest)
        receipt = json.loads(self.manifest.read_bytes())
        self.assertEqual(self.h['_ACCOUNT_MAP']['map_nft_pin'](receipt),
                         self.h['file_pin'](*self.h['apply_profile_read'](self.h['NFT_FILE'])))
        self.assertEqual([r['map']['name'] for r in json.loads(native(*LIST))['nftables'] if 'map' in r], ['acct'])

    def test_preview_generation_refuses_same_rows_after_aba(self):
        a, b = [[TARGET, PORTS[0]]], [[TARGET, PORTS[1]]]
        self.seed(a)
        before = self.ack(self.wire(), a)
        self.assertEqual(self.ack(self.wire(), a), before)
        originals = {path: (path.read_bytes(), self.h['remove_generation'](str(path)))
                     for path in (self.net, Path(self.h['MAIN']))}
        nft_bytes = self.nft.read_bytes()

        def under_flock():
            with self.h['directory'](self.h['SYSTEM']) as fd:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)

        self.on_batch = under_flock
        original_write = self.h['write']

        pinned_writes = []

        def write_under_flock(path, *args, **kwargs):
            under_flock()
            pinned_writes.append(path)
            return original_write(path, *args, **kwargs)

        self.h['write'] = write_under_flock
        g1 = self.ack(self.apply(a, b, before), b)
        self.assertEqual(self.ack(self.wire(), b), g1)
        g2 = self.ack(self.apply(b, a, g1), a)
        self.assertEqual(self.ack(self.wire(), a), g2)
        self.assertEqual(len({before, g1, g2}), 3)
        self.assertEqual(self.nft.read_bytes(), nft_bytes)
        settled_pin = self.h['remove_generation'](str(self.nft))
        self.assertEqual(self.apply(a, b, before), (70, None, 'DIRECT_ACCOUNT_MAP_UNPROVED\n'))
        self.assertEqual(self.h['remove_generation'](str(self.nft)), settled_pin)
        self.assertEqual(self.nft.read_bytes(), nft_bytes)
        self.assertEqual(table_rows(), a)
        self.assertEqual(len(self.batches), 2)
        self.assertEqual(pinned_writes, [str(self.nft), str(self.manifest)] * 2)
        for path, pin in originals.items():
            self.assertEqual((path.read_bytes(), self.h['remove_generation'](str(path))), pin)
        self.assertEqual(sorted(x.name for x in self.manifest.parent.iterdir()), ['manifest.json'])
        self.assertEqual(sorted(x.name for x in self.nft.parent.iterdir()), [self.nft.name])

    def test_legacy_not_a_map_capability(self):
        self.seed([], mapped=False)
        self.assertEqual(self.wire(), (70, None, 'DIRECT_ACCOUNT_MAP_UNSUPPORTED\n'))
        self.assertEqual(self.apply([], [[TARGET, PORTS[0]]]), (70, None, 'DIRECT_ACCOUNT_MAP_UNSUPPORTED\n'))
        self.assertFalse(self.batches)

    def test_neighbor_preserved_and_malformed_or_stale_requests_refuse(self):
        a = [[TARGET, PORTS[0]], [OTHER, PORTS[1]]]
        self.seed(a)
        durable = (self.manifest.read_bytes(), self.nft.read_bytes(), self.net.read_bytes())
        for before, after in ((a, a), (a, []), (a[::-1], a[1:]), (a[:1], []),
                              (a, [[TARGET, 32003], a[1]]), (a, [['10.255.1.0', PORTS[0]], a[1]]),
                              (a, [[TARGET, True], a[1]]), (a, a + a[1:])):
            with self.subTest(before=before, after=after):
                self.assertEqual(self.apply(before, after)[0], 70)
        self.assertEqual(self.wire(profileSha256='0' * 64)[0], 70)
        self.assertEqual(self.wire('observe-account-map', ipAddress=TARGET)[0], 70)
        self.assertEqual(self.wire('remove-account-map', ipAddress=TARGET, generation='a' * 32)[0], 70)
        self.duplicate_field = True
        self.assertEqual(self.wire()[0], 70)
        self.duplicate_field = False
        generation = self.ack(self.wire(), a)
        for fields in ({}, {'generation': None}, {'generation': 'a' * 65},
                       {'generation': generation + '\n'}, {'generation': generation, 'extra': True}):
            self.assertEqual(self.wire(APPLY, before=self.wire_rows(a), after=self.wire_rows(a[1:]), **fields),
                             (70, None, 'DIRECT_CANDIDATE_INVALID\n'))
        self.assertEqual(self.wire(generation=generation), (70, None, 'DIRECT_CANDIDATE_INVALID\n'))
        self.assertEqual(table_rows(), a)
        self.assertEqual((self.manifest.read_bytes(), self.nft.read_bytes(), self.net.read_bytes()), durable)
        self.assertFalse(self.batches)
        self.ack(self.apply(a, a[1:]), a[1:])
        self.cold(True, a[1:])
        self.assertNotEqual(self.manifest.read_bytes(), durable[0])
        self.assertEqual(self.net.read_bytes(), durable[2])

    def test_first_last_listener_changes_refused_before_write(self):
        a = [[TARGET, PORTS[0]]]
        self.seed(a)
        durable = (self.manifest.read_bytes(), self.nft.read_bytes(), self.net.read_bytes())
        h = self.h
        generation = self.ack(self.wire(), a)
        cfg = Path(h['MAIN'])
        data = json.loads(cfg.read_bytes())
        data['inbounds'].pop()
        self.persist(cfg, h['encode'](data), 0o640)
        hsh = h['digest'](cfg.read_bytes())
        # A claimed successor profile digest is not a profile publication.
        self.assertEqual(self.wire(APPLY, before=self.wire_rows(a), after=[], profileSha256=hsh, generation=generation)[0], 70)
        self.assertEqual((self.manifest.read_bytes(), self.nft.read_bytes(), self.net.read_bytes()), durable)
        self.assertFalse(self.batches)
        self.cold(False)
        # Even pinning that exact file in the synthetic manifest cannot make
        # the reduced roster admissible on the already installed layout.
        main_pin = h['file_pin'](h['read'](str(cfg)), h['remove_generation'](str(cfg)))
        self.backup['after']['main'], self.backup['runtime']['files']['main'] = main_pin
        self.persist(self.manifest, h['encode'](self.backup), 0o600)
        self.profile = hsh
        self.assertEqual(self.apply(a, [], generation)[0], 70)
        self.assertFalse(self.batches)

    def test_busy_lock_foreign_listener_and_epoch_drift(self):
        self.seed([])
        a = [[TARGET, PORTS[0]]]
        with self.h['directory'](self.h['SYSTEM']) as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.wire(), (75, None, ''))
            self.assertEqual(self.apply([], a), (75, None, ''))
            self.cold(False)
        self.rows.append(('tcp', '127.0.0.1', PORTS[0], ['75']))
        self.assertEqual(self.wire()[0], 70)
        self.assertEqual(self.apply([], a)[0], 70)
        self.rows.pop()
        self.net_sample['InvocationID'] = '5' * 32
        self.assertEqual(self.apply([], a)[0], 70)
        self.assertFalse(self.batches)
        self.assertEqual(table_rows(), [])

    def test_disk_and_kernel_each_must_match_preimage(self):
        self.seed([])
        a = [[TARGET, PORTS[0]]]
        pristine = self.nft.read_bytes()
        self.nft.write_bytes(pristine + b'# changed on disk\n')
        self.assertEqual(self.wire()[0], 70)
        self.cold(False)
        self.nft.write_bytes(pristine)
        self.backup['runtime']['files']['nft'] = self.h['remove_generation'](str(self.nft))
        self.persist(self.manifest, self.h['encode'](self.backup), 0o600)
        native('/usr/sbin/nft', '-f', '-', data=f'add element inet {TABLE} acct {{ {OTHER} : {PORTS[1]} }}\n'.encode())
        self.assertEqual(self.apply([], a)[0], 70)
        self.assertEqual(table_rows(), [[OTHER, PORTS[1]]])
        self.assertFalse(self.batches)

    def test_profile_stage_blocks_both_receivers_and_cold_boot(self):
        self.seed([])
        stage = Path(self.h['MAIN'] + '.rebuild-' + '3' * 32 + '.json')
        self.persist(stage, b'{}', 0o600)
        self.assertEqual(self.wire(), (75, None, ''))
        self.assertEqual(self.apply([], [[TARGET, PORTS[0]]]), (75, None, ''))
        self.assertFalse(self.batches)
        self.assertEqual(stage.read_bytes(), b'{}')
        self.cold(False)

    def test_failed_exact_readback_does_not_publish_table_or_ack(self):
        self.seed([])
        old = self.nft.read_bytes()

        def drift():
            native('/usr/sbin/nft', '-f', '-', data=f'add element inet {TABLE} acct {{ {OTHER} : {PORTS[1]} }}\n'.encode())

        self.on_batch = drift
        a = [[TARGET, PORTS[0]]]
        self.assertEqual(self.apply([], a), (75, None, ''))
        self.assertEqual(len(self.batches), 1)
        self.assertEqual(table_rows(), [*a, [OTHER, PORTS[1]]])
        self.assertEqual(self.nft.read_bytes(), old)
        self.assertNotEqual(self.wire()[0], 0)
        self.cold(True, [])  # no marker: a cold boot uses the last durable file

    def interrupted(self, where, expected_rows, disk_new):
        self.seed([])
        expected = [[TARGET, PORTS[0]]]
        h = self.h
        existing = h['write']
        nft_preimage = self.nft.read_bytes()
        manifest = self.manifest.read_bytes()

        def kill():
            os.kill(os.getpid(), signal.SIGKILL)

        def fault(path, before, after, **kwargs):
            result = existing(path, before, after, **kwargs)
            if path == str(self.nft) and where == 'file':
                kill()
            self.assertNotEqual(path, str(self.manifest))
            return result

        pid = os.fork()
        if pid == 0:
            try:
                if where == 'native':
                    self.on_batch = kill
                h['write'] = fault
                self.apply([], expected)
            finally:
                os._exit(91)  # Unexpected return must never masquerade as the cut.
        self.assertEqual(os.waitpid(pid, 0), (pid, signal.SIGKILL))
        self.assertEqual(table_rows(), expected_rows)
        self.assertEqual(self.nft.read_bytes() != nft_preimage, disk_new)
        self.assertEqual(self.manifest.read_bytes(), manifest)
        if disk_new:
            with self.subTest(observer='settled view'):
                self.assertNotEqual(self.wire()[0], 0)
            with self.subTest(observer='cold NET'):
                self.cold(False)
        else:
            self.assertNotEqual(self.wire()[0], 0)
            self.cold(True, [])
        self.assertEqual(self.apply([], expected)[0], 70)
        self.assertFalse(self.batches)

    def test_sigkill_after_native_transaction(self):
        self.interrupted('native', [[TARGET, PORTS[0]]], False)

    def test_sigkill_after_durable_table_file(self):
        self.interrupted('file', [[TARGET, PORTS[0]]], True)

    def test_settled_pin_and_canonical_element_drift(self):
        h = self.h
        a, b = [[TARGET, PORTS[0]]], [[TARGET, PORTS[1]]]
        self.seed([])
        prior_manifest = h['remove_generation'](str(self.manifest))
        ack = self.ack(self.apply([], a), a)
        self.assertEqual(self.ack(self.wire(), a), ack)
        self.cold(True, a)
        before = self.manifest.read_bytes()
        receipt = json.loads(before)
        recorded = [receipt['after']['nft'], receipt['runtime']['files']['nft']]
        exact = h['file_pin'](*h['apply_profile_read'](h['NFT_FILE']))
        with self.subTest(pin='settled'):
            self.assertEqual(recorded, exact)
            self.assertNotEqual(h['remove_generation'](str(self.manifest)), prior_manifest)
        # The exact renderer produces another valid file, and the native
        # table agrees with that file. Agreement is not publication authority.
        other, _, _ = h['render_account_map_layout'](NETWORK, TOKEN, False, PORTS, b)
        h['write'](h['NFT_FILE'], h['read'](h['NFT_FILE']), h['entry'](other, 0o644), generation=exact[1])
        native('/usr/sbin/nft', '-f', '-', data=(f'delete element inet {TABLE} acct {{ {TARGET} }}\n'
                f'add element inet {TABLE} acct {{ {TARGET} : {PORTS[1]} }}\n').encode())
        self.assertEqual(table_rows(), b)
        for check in ('observe', 'cold', 'reattest'):
            with self.subTest(observer=check):
                if check == 'observe':
                    self.assertNotEqual(self.wire()[0], 0)
                elif check == 'cold':
                    self.cold(False)
                else:
                    with self.assertRaises((ValueError, h['Refusal'])):
                        h['reattest_account_policy'](receipt)
        self.assertEqual(self.manifest.read_bytes(), before)
        self.assertEqual(self.nft.read_bytes(), other)
        self.assertEqual(table_rows(), b)



if __name__ == '__main__':
    args = sys.argv[1:]
    if args and args[0] == '--cold':
        cold(*args[1:])
    elif args and args[0] == '--inner':
        private_empty(args[1])
        unittest.main(argv=[__file__, '-v', *args[2:]])
    else:
        suite = unittest.defaultTestLoader.getTestCaseNames(ApplyMap)
        if args:
            suite = [name for name in suite if name in args]
            assert suite, args
        failed = 0
        for name in suite:
            result = subprocess.run(['/usr/bin/unshare', '-Urn', '--', sys.executable, '-IB', __file__,
                                     '--inner', ns(), 'ApplyMap.' + name], timeout=60)
            failed += result.returncode != 0
        print(f'Native Apply-map ledger: {len(suite)-failed}/{len(suite)} methods passed', flush=True)
        sys.exit(bool(failed))
