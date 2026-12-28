"""Model only native observers; exercise the actual DIRECT main and file CAS."""
import contextlib
import copy
import fcntl
import io
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest


SOURCE = (Path(sys.argv.pop(1)) if len(sys.argv) > 1 and not sys.argv[1].startswith('-')
          else Path(__file__).resolve().parents[1] / 'rebuildRelayDirectHost.py')
NETWORK_FIXTURE = runpy.run_path(str(Path(__file__).with_name('helpers') / 'rebuildRelayNetworkFixture.py'))
HISTORICAL_PINNED_NET = runpy.run_path(str(Path(__file__).with_name('helpers') / 'rebuildRelayHistoricalPinnedNet.py'))[
    'historical_pinned_net']

# Exact generateBridgeSystemdService() output at 4615c511, including its single final LF.
CLASSIC_BRIDGE_426 = b'''[Unit]
Description=Xray Bridge (Cascade Tunnel)
After=network.target nss-lookup.target

[Service]
User=nobody
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Type=simple
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray-bridge/config.json
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
'''


def deny_native(event, args):
    allow_query = globals().get('allow_private_dpkg_query')
    if event == 'subprocess.Popen' and allow_query is not None and allow_query(*args):
        return
    if event in ('os.system', 'os.exec', 'os.posix_spawn', 'os.kill', 'subprocess.Popen') or event.startswith('socket.'):
        raise AssertionError('unmodeled native dispatch forbidden')


sys.addaudithook(deny_native)
os.umask(0o077)


class RuntimeReattest(unittest.TestCase):
    def physical(self, path):
        assert path.startswith('/') and '..' not in path.split('/')
        return self.root / path[1:]

    @contextlib.contextmanager
    def directory(self, path, private=False):
        fd = os.open(self.physical(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if private:
                assert stat.S_IMODE(os.fstat(fd).st_mode) == 0o700
            yield fd
        finally:
            os.close(fd)

    def put(self, path, data, mode):
        p = self.physical(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)

    def image(self):
        return {str(p.relative_to(self.root)): (p.lstat().st_ino, p.lstat().st_ctime_ns, p.lstat().st_mode,
                    os.readlink(p) if p.is_symlink() else p.read_bytes())
                for p in self.root.rglob('*') if p.is_symlink() or not p.is_dir()}

    def call(self, action, *, wire=None, **kwargs):
        self.h.update(REATTEST_ENTERED=False, REMOVE_ENTERED=False, CHAP_ENTERED=False, NETWORK_UPGRADE_ENTERED=False)
        old_in = sys.stdin
        sys.stdin = SimpleNamespace(buffer=io.BytesIO(wire if wire is not None else
                                                       json.dumps({**self.request, 'action': action, **kwargs}).encode()))
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = self.h['main']()
        finally:
            sys.stdin = old_in
        self.assertEqual(self.unexpected, [])
        return rc, out.getvalue(), err.getvalue()

    def setUp(self):
        h: dict[str, Any] = {'__name__': 'modeled_direct'}
        self.h = h
        exec(compile(SOURCE.read_bytes(), str(SOURCE), 'exec'), h)
        self.native_unit, self.native_command = h['unit'], h['command']
        temp = tempfile.TemporaryDirectory(prefix='.reattest-runtime-', dir=Path.cwd())
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        h['NETWORK_RUN'] = str(self.root / 'run')
        self.unexpected = []
        self.token, self.machine, self.node = 'a' * 32, 'b' * 32, 'c' * 24
        self.old_boot, self.boot = '12345678-1234-1234-1234-123456789abc', '12345678-1234-1234-1234-123456789abd'
        self.network = dict(clientCidr='10.60.0.0/24', tproxyPort=12456, fwmark=805, routeTable=210)
        self.request = dict(backupId=self.token, machineId=self.machine, nodeId=self.node, network=self.network)
        self.watch = [h[k] for k in ('X', 'XL', 'IKE', 'NET_UNIT')]
        x, xl, ike, net = self.watch
        self.tcpudp = [('tcp', '0.0.0.0', 12456, ['11']), ('udp', '0.0.0.0', 12456, ['11']),
                       ('tcp', '127.0.0.1', 12700, ['11']), ('udp', '127.0.0.1', 12700, ['11']),
                       ('udp', '0.0.0.0', 1701, ['12']), ('udp', '0.0.0.0', 500, ['15']),
                       ('udp', '0.0.0.0', 4500, ['15'])]
        self.rows = copy.deepcopy(self.tcpudp)
        self.nft = [{'metainfo': {'json_schema_version': 1}}, {'table': {'family': 'inet', 'name': h['TABLE'], 'comment': self.token}},
                    {'chain': {'family': 'inet', 'table': h['TABLE'], 'name': 'ingress', 'policy': 'drop'}}]
        self.rules = [{'priority': p, 'table': t, 'src': 'all'} for p, t in ((0, 255), (32766, 254), (32767, 253))]
        self.rules.insert(1, dict(priority=h['PRIORITY'], table=210, src='10.60.0.0/24', fwmark='0x325'))
        self.routes = [dict(type='local', dst='default', dev='lo', scope='host', table='210', flags=[])]
        self.nft_reads = 0
        self.rule_writes = []
        self.after_rule_write = lambda: None
        self.rotate_between = False
        self.rotate_pid_between = False
        self.write_at_second_sample = None

        def bad(*args, **kw):
            self.unexpected.append((args, kw))
            raise AssertionError('unexpected observer')

        def command(*args, **kw):
            if args == ('/usr/bin/systemctl', '--no-pager', 'list-jobs', '--no-legend', '--plain'):
                return b''
            if args == ('/usr/sbin/nft', '-j', 'list', 'tables'):
                return h['encode']({'nftables': self.nft[:2]})
            if args in (('/usr/sbin/nft', '-j', '-s', 'list', 'table', 'inet', h['TABLE']),
                        ('/usr/sbin/nft', '-j', '-s', '-a', 'list', 'table', 'inet', h['TABLE'])):
                self.nft_reads += 1
                if self.rotate_between and self.nft_reads == 1:
                    self.units[xl]['InvocationID'] = 'e' * 32
                if self.rotate_pid_between and self.nft_reads == 1:
                    self.starts['12'] += 1
                if self.write_at_second_sample is not None and self.nft_reads == 2:
                    self.write_at_second_sample()
                return h['encode']({'nftables': self.nft})
            if args == ('/usr/sbin/ip', '-j', '-N', '-4', 'rule', 'show'):
                return h['encode'](self.rules)
            if args == ('/usr/sbin/ip', '-j', '-N', '-4', 'route', 'show', 'table', 'all'):
                return h['encode'](self.routes)
            if args[:4] == ('/usr/sbin/ip', '-4', 'rule', 'add'):
                self.rule_writes.append(args)
                assert args[4:] == ('priority', '10077', 'from', self.network['clientCidr'],
                                    'fwmark', str(self.network['fwmark']), 'table', str(self.network['routeTable']))
                assert not any(row['priority'] == 10077 for row in self.rules)
                self.rules.insert(1, dict(priority=10077, table=210, src='10.60.0.0/24', fwmark='0x325'))
                self.after_rule_write()
                return b''
            if args == ('/usr/sbin/ipsec', 'statusall'):
                return b'Connections:\n celerity-l2tp: %any...%any IKEv1\nSecurity Associations (0 up, 0 connecting):\n none\n'
            if args == (h['XRAY'], 'api', 'inbounduser', '--server=127.0.0.1:10085', '-tag=client'):
                return b'{}'
            if args in (('/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys'),
                        ('/usr/sbin/ip', 'xfrm', 'policy', 'list', 'nosock')):
                return b''
            if args[:3] == ('/usr/bin/setpriv', '--reuid=0', '--regid=0') and args[3:8] == ('--init-groups', h['XRAY'], 'run', '-test', '-format'):
                return b''  # No native validator is started by this fixture.
            return bad(*args, **kw)

        self.starts = {'11': 100, '12': 101, '13': 102, '15': 103}

        def proc_open(path, mode):
            pid = path.removeprefix('/proc/').removesuffix('/stat')
            if path == f'/proc/{pid}/stat' and pid in self.starts and mode == 'rb':
                return io.BytesIO((pid + ' (fixture) S ' + '0 ' * 18 + str(self.starts[pid]) + '\n').encode())
            return bad(path, mode)

        def installed_open(path, mode='r'):
            if path == '/proc/net/dev' and mode == 'r':
                return io.StringIO('Inter-| Receive | Transmit\n face | bytes\n lo: 0\n' + (' ppp0: 0\n' if self.has_ppp_link else ''))
            return proc_open(path, mode)

        real_os = os
        parent = self

        class OwnerStat:
            def __init__(self, value):
                self.value = value
                self.st_uid = fixture_uids.get(value.st_ino, 0)
                self.st_gid = fixture_gids.get(value.st_ino, 0)

            def __getattr__(self, name):
                return getattr(self.value, name)

        class FixtureOS:
            def __getattr__(self, name):
                return getattr(real_os, name)

            def fstat(self, fd):
                return OwnerStat(real_os.fstat(fd))

            def lstat(self, path):
                if path == '/proc/' + parent.units[parent.watch[0]]['MainPID'] + '/root' + h['MAIN']:
                    path = getattr(parent, 'process_main', h['MAIN'])
                return OwnerStat(real_os.lstat(parent.physical(path)))

            def stat(self, path, **kw):
                if path.startswith('/proc/') and path == '/proc/' + parent.units[parent.watch[0]]['MainPID']:
                    return OwnerStat(real_os.stat(parent.physical(h['XRAY'])))
                return OwnerStat(real_os.stat(path, **kw))

            def fchown(self, fd, uid, gid):
                assert uid in (0, 65534) and gid in (0, 65534)
                inode = real_os.fstat(fd).st_ino
                fixture_uids[inode], fixture_gids[inode] = uid, gid

            def geteuid(self):
                return 0

        fixture_uids, fixture_gids = {}, {}
        self.has_ppp_link = False
        self.xray_users = h['xray_users']
        self.xray_argv = h['xray_argv']
        h.update(os=FixtureOS(), directory=self.directory, boot=lambda: self.boot,
                 require_machine=lambda m: h['need'](m == self.machine, 'IDENTITY'), require_census_machine=lambda m: h['need'](m == self.machine, 'IDENTITY'),
                 preflight=lambda m: {'ppp': True, 'unitsLoaded': True, 'masked': False},
                 ppp_device=lambda: True, ppp_registered=lambda: True, missing_network_observers=lambda: [],
                 command=command, open=installed_open, sock_rows=lambda: copy.deepcopy(self.rows),
                 unit=lambda n: copy.deepcopy(self.units[n]), in_cgroup=lambda pid, u: str(pid) in {'11'} if u.get('ControlGroup') == '/xray' else str(pid) in u.get('ModelCgroup', []),
                 xray_users=lambda *a: [], xray_argv=lambda u, path=None: u['MainPID'])
        records = {k: h['entry'](b'modeled file\n') for k in h['NAMES']}
        starts = h['network_unit'](self.network, False)
        # Install refuses an absent chap-secrets, so its receipt always has a preimage.
        stock_chap = h['entry'](b'# Secrets for authentication using CHAP\n')
        records.update(net=h['entry'](starts, 0o644), nft=h['entry'](f'create table inet {h["TABLE"]} {{\n    comment "{self.token}"\n}}\n'.encode(), 0o644),
                       lns=h['entry'](b'[global]\nport = 1701\n\n[lns default]\nip range = 10.60.0.2-10.60.0.20\n'
                                      b'local ip = 10.60.0.1\nrequire authentication = yes\n'
                                      b'pppoptfile = /etc/ppp/options.xl2tpd\nlength bit = yes\n'),
                       options=h['entry'](b'auth\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrequire-mschap-v2\nrefuse-eap\n'
                                          b'name l2tpd\nmtu 1400\nmru 1400\nnoipv6\nnodefaultroute\nms-dns 192.0.2.53\n'),
                       chap=h['entry'](h['raw'](stock_chap) + b'\n' + h['CHAP_BEGIN'] + b'\n' + h['CHAP_END'] + b'\n'),
                       starter=h['entry'](b'include ' + h['NAMES']['ike'].encode() + b'\n'),
                       main=h['entry'](h['encode']({'outbounds': [], 'routing': {'rules': []},
                                                   'inbounds': [{'tag': 'relay-l2tp-' + self.node, 'port': 12456},
                                                                  {'tag': 'rebuild-relay-ingress', 'listen': '127.0.0.1', 'port': 12700, 'protocol': 'socks'}]})))
        for key, path in h['NAMES'].items():
            self.put(path, h['raw'](records[key]), records[key]['mode'])
        self.put(h['SYSTEM'] + '/' + xl, b'modeled native unit\n', 0o644)
        h['NATIVE_XL_SHA'] = h['digest'](b'modeled native unit\n')
        link = self.physical(h['XL_BOOT'])
        link.parent.mkdir(parents=True)
        link.symlink_to(h['SYSTEM'] + '/' + xl)
        receipt = h['boot_link']()

        def unit(n, pid, argv, **fields):
            return {**dict.fromkeys(('DropInPaths', 'Environment', 'EnvironmentFiles', 'RootDirectory', 'RootImage', 'ExecStartPre',
                                     'ExecStartPost', 'ExecStop', 'ExecStopPost', 'RequiredBy', 'BoundBy', 'ConsistsOf',
                                     'PropagatesStopTo', 'Conflicts', 'ConflictedBy', 'Requires', 'Wants', 'BindsTo', 'Upholds',
                                     'After', 'Group', 'User', 'PartOf'), ''),
                    **dict(LoadState='loaded', UnitFileState='enabled', ActiveState='active', SubState='running', MainPID=str(pid),
                           FragmentPath=h['SYSTEM'] + '/' + n, InvocationID=f'{pid + 10:032x}', NeedDaemonReload='no',
                           PrivateNetwork='no', KillMode='control-group', ControlGroup='/' + n, Type='simple',
                           ExecStart='{ path=' + argv.split(' ')[0] + ' ; argv[]=' + argv + ' ; ignore_errors=no ; pid=' + str(pid) + ' }'),
                    **fields}

        network_starts = ' '.join('{ path=' + cmd.split(' ')[0] + ' ; argv[]=' + cmd + ' ; ignore_errors=no ; pid=0 }'
                                  for line in starts.decode().splitlines() if line.startswith('ExecStart=') for cmd in [line.split('=', 1)[1]])
        self.units = {x: unit(x, 11, h['XRAY'] + ' run -config ' + h['MAIN'], ControlGroup='/xray'),
                      xl: unit(xl, 12, '/usr/sbin/xl2tpd -D', DropInPaths=h['DROP'], Requires=net + ' ' + ike,
                               After=net + ' ' + ike, ModelCgroup=['12']),
                      ike: unit(ike, 13, '/usr/sbin/ipsec start --nofork', FragmentPath='/usr/lib/systemd/system/' + ike,
                                RequiredBy=xl, ModelCgroup=['13', '15']),
                      net: unit(net, 0, 'unused', ExecStart=network_starts, Type='oneshot', SubState='exited',
                                UnitFileState='static', Wants=x, After=x, RequiredBy=xl,
                                ExecStartPre='{ path=/usr/bin/systemctl ; argv[]=' + h['NETWORK_START_CHECK'] + ' ; ignore_errors=no ; pid=0 }'),
                      h['B']: unit(h['B'], 0, 'unused', ActiveState='inactive', SubState='dead', LoadState='not-found')}

        original = copy.deepcopy(self.units)
        for field in ('User', 'Group'):
            del original[h['B']][field]  # No Install account for a not-found BRIDGE.
        original[xl].update(UnitFileState='disabled', ActiveState='inactive', DropInPaths='')
        original[ike].update(ActiveState='inactive', SubState='dead', MainPID='0')
        self.manifest = dict(machineId=self.machine, backupId=self.token, network=self.network, phase='installed',
                             before=dict(boot=self.old_boot, units=original, files={'chap': stock_chap}, sockets=[], globalFiles={}, bridge=None,
                                         installBoot=True, ikeSockets=[]),
                             after={k: {**r, 'data': h['digest'](h['raw'](r))} for k, r in records.items()},
                             runtime=dict(nft=h['digest'](h['encode'](self.nft)), files=h['file_generations'](records),
                                          invocations=['d' * 31 + str(i) for i in range(1, 5)], bootEnrollment=receipt),
                             bootEnrollment=receipt)
        self.manifest_path = h['manifest_path'](self.token)
        self.save_manifest()

    def save_manifest(self):
        self.put(self.manifest_path, self.h['encode'](self.manifest), 0o600)

    def reattest(self):
        return self.call('reattest-runtime')

    def stage_pinned_network(self, *, historical=False):
        h = self.h
        self.nft = NETWORK_FIXTURE['nft_rows'](self.network, self.token)
        nft = NETWORK_FIXTURE['nft_source'](SOURCE, self.network, self.token)
        unit = h['network_unit'](self.network, False, backup_id=self.token, nft_sha256=h['digest'](nft))
        if historical:
            old_unit, old_nft = HISTORICAL_PINNED_NET('runtime', network_run=h['NETWORK_RUN'])
            self.assertEqual(nft, old_nft)
            self.assertNotEqual(unit, old_unit)
            unit = old_unit
        for key, data in (('nft', nft), ('net', unit)):
            path = h['NAMES'][key]
            self.put(path, data, 0o644)
            self.manifest['after'][key] = dict(h['entry'](data, 0o644), data=h['digest'](data))
            self.manifest['runtime']['files'][key] = h['remove_generation'](path)
        self.units[self.watch[-1]]['ExecStart'] = NETWORK_FIXTURE['systemctl_start'](unit, 'quoted')
        self.manifest['runtime']['nft'] = h['network_projection'](self.network, self.token, pinned=True)['nft']
        self.save_manifest()

    def repair_rule(self, **kwargs):
        wire = dict(self.request, action='repair-missing-rule')
        wire.pop('network')
        return self.call('repair-missing-rule', wire=json.dumps({**wire, **kwargs}).encode())

    def image_after_protection(self):
        image = self.image()
        dropin = image.pop(self.h['NETWORKD_PATH'].lstrip('/'))
        self.assertEqual(stat.S_IMODE(dropin[2]), 0o644)
        self.assertEqual(dropin[3], self.h['raw'](self.h['networkd_protection_record'](self.token)))
        return image

    def test_repair_historical_partial_policy_and_reattest(self):
        self.stage_pinned_network(historical=True)
        h = self.h
        expected_policy = copy.deepcopy((self.rules, self.routes, self.nft))
        self.rules.pop(1)
        before = self.image()
        self.assert_foreign()
        self.request.pop('nodeId')
        self.assertNotEqual(self.call('check-apply-network')[0], 0)
        self.request['nodeId'] = self.node
        self.assertEqual(self.rule_writes, [])
        self.assertEqual(self.image(), before)

        code, out, err = self.repair_rule()
        self.assertEqual((code, err), (0, ''))
        self.assertEqual(json.loads(out), {'ok': True, 'backupId': self.token, 'repaired': True})
        self.assertEqual((self.rules, self.routes, self.nft), expected_policy)
        self.assertEqual(len(self.rule_writes), 1)
        receipt = h['read_manifest'](self.token)[2]
        epoch = {k: receipt['runtime'][k] for k in ('boot', 'invocations', 'pids')}
        self.assertEqual(epoch['boot'], self.boot)
        self.assertEqual(receipt, {**self.manifest, 'runtime': {**self.manifest['runtime'], **epoch}})
        after = self.image()
        self.assertEqual({k: v for k, v in self.image_after_protection().items() if k != self.manifest_path[1:]},
                         {k: v for k, v in before.items() if k != self.manifest_path[1:]})
        self.assertEqual(self.reattest()[0], 0)
        self.assertEqual(self.repair_rule(), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.image(), after)
        self.assertEqual(len(self.rule_writes), 1)

    def test_repair_refuses_foreign_or_different_partial_state(self):
        self.stage_pinned_network()
        rules, routes, nft = copy.deepcopy((self.rules, self.routes, self.nft))
        expected = rules.pop(1)
        cases = {
            'rule-selectors': ([{**expected, 'fwmask': '0xff'}], routes, nft),
            'rule-priority': ([{**expected, 'priority': 10078}], routes, nft),
            'rule-address': ([{**expected, 'src': '10.60.1.0/24'}], routes, nft),
            'rule-table': ([{**expected, 'table': 211}], routes, nft),
            'rule-mark': ([{**expected, 'fwmark': '0x326'}], routes, nft),
            'malformed-rule': ([{**expected, 'priority': '10077'}], routes, nft),
            'duplicate-rule': ([expected, expected], routes, nft),
            'route-missing': ([], [], nft),
            'route-address': ([], [{**routes[0], 'dst': '10.60.0.0/24'}], nft),
            'route-table': ([], [{**routes[0], 'table': '211'}], nft),
            'route-flags': ([], [{**routes[0], 'flags': ['linkdown']}], nft),
            'route-duplicate': ([], routes * 2, nft),
            'malformed-route-row': ([], [*routes, {}], nft),
            'nft-missing': ([], routes, nft[:1]),
            'nft-changed': ([], routes, [*nft[:-1], {'rule': {**nft[-1]['rule'], 'expr': [{'accept': None}]}}]),
            'empty': ([], [], nft[:1]),
        }
        before = self.image()
        for name, (extra_rules, self.routes, self.nft) in cases.items():
            with self.subTest(name):
                self.rules = [*rules, *extra_rules]
                self.assertEqual(self.repair_rule(), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.rule_writes, [])
        self.assertEqual(self.image(), before)

    def test_repair_rejects_unpinned_manifest_and_pending_apply(self):
        self.stage_pinned_network()
        self.rules.pop(1)
        runtime = self.manifest['runtime']
        nft = runtime['nft']
        runtime['nft'] = '0' * 64
        self.save_manifest()
        self.assertEqual(self.repair_rule(), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        runtime['nft'] = nft
        self.manifest['applyPending'] = {}
        self.save_manifest()
        self.assertEqual(self.repair_rule(), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.rule_writes, [])

    def test_repair_refuses_wrong_identity_drift_and_lock(self):
        self.stage_pinned_network()
        h = self.h
        self.rules.pop(1)
        before = self.image()
        with self.directory(h['SYSTEM']) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.assertEqual(self.repair_rule(), (75, '', ''))
        self.assertEqual(self.repair_rule(nodeId='f' * 24), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.repair_rule(machineId='f' * 32), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.repair_rule(network=self.network), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.image(), before)
        self.put(h['NET'], self.physical(h['NET']).read_bytes(), 0o644)
        self.assertEqual(self.repair_rule(), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(self.rule_writes, [])

    def test_repair_returns_uncertain_after_failed_proof(self):
        self.stage_pinned_network()
        self.rules.pop(1)
        before = self.image()
        self.after_rule_write = lambda: self.starts.__setitem__('12', self.starts['12'] + 1)
        self.assertEqual(self.repair_rule(), (75, '', ''))
        self.assertEqual(len(self.rule_writes), 1)
        self.assertEqual(self.rules[1]['priority'], 10077)
        self.assertEqual(self.image_after_protection(), before)
        self.assertEqual(self.repair_rule(), (70, '', 'DIRECT_RULE_REPAIR_REFUSED\n'))
        self.assertEqual(len(self.rule_writes), 1)

    def test_repair_returns_uncertain_when_add_does_not_prove_postimage(self):
        self.stage_pinned_network()
        self.rules.pop(1)
        before = self.image()
        self.after_rule_write = lambda: self.rules[1].update(src='10.60.1.0/24')
        self.assertEqual(self.repair_rule(), (75, '', ''))
        self.assertEqual(len(self.rule_writes), 1)
        self.assertEqual(self.image_after_protection(), before)

    def test_previous_install_new_kernel_nft_handles(self):
        h = self.h
        self.nft = NETWORK_FIXTURE['nft_rows'](self.network, self.token)
        nft = NETWORK_FIXTURE['nft_source'](SOURCE, self.network, self.token)
        path = h['NAMES']['nft']
        self.put(path, nft, 0o644)
        self.manifest['after']['nft'] = dict(h['entry'](nft, 0o644), data=h['digest'](nft))
        self.manifest['runtime']['files']['nft'] = h['remove_generation'](path)
        self.manifest['runtime']['nft'] = h['digest'](h['encode'](self.nft))
        self.save_manifest()
        for row in self.nft:
            value = next(iter(row.values()))
            if 'handle' in value:
                value['handle'] += 37
        self.assertEqual(self.reattest()[0], 0)
        self.assertEqual(h['read_manifest'](self.token)[2]['runtime']['nft'], self.manifest['runtime']['nft'])
        self.request.pop('nodeId')
        self.assertEqual(self.call('check-apply-network')[0], 0)
        self.request['nodeId'] = self.node
        self.nft[-1]['rule']['expr'][-1] = {'accept': None}
        self.assert_foreign()

    def test_pinned_reattest_refuses_changed_loaded_argv(self):
        self.stage_pinned_network()
        unit = self.units[self.watch[-1]]
        unit['ExecStart'] = unit['ExecStart'].replace(' -I ', ' -E ')
        self.assert_foreign()

    def test_missing_observer_is_not_configuration_drift(self):
        h = self.h
        h['missing_network_observers'] = lambda: ['tcp_diag']
        before = self.image()
        self.assertEqual(self.reattest(), (70, '', 'DIRECT_NETWORK_OBSERVATION_REQUIRED\n'))
        self.assertEqual(self.image(), before)
        self.assertEqual(self.nft_reads, 0)

    def assert_foreign(self):
        image = self.image()
        self.assertEqual(self.reattest(), (70, '', 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'))
        self.assertEqual(self.image(), image)

    def test_xray_accounts_in_serialized_install_receipts(self):
        h, x, b = self.h, self.watch[0], self.h['B']
        self.units[x].update(User='xray', Group='xray')
        self.units[b].update(LoadState='loaded', ActiveState='active', SubState='running', UnitFileState='enabled',
                             User='nobody', Group='nogroup', InvocationID='b' * 32, MainPID='16', ModelCgroup=['16'])
        argv = {pid: (h['XRAY'], 'run', '-config', profile) for pid, profile in
                (('11', h['MAIN']), ('16', h['BRIDGE']))}
        self.units[b]['ExecStart'] = '{ path=' + h['XRAY'] + ' ; argv[]=' + ' '.join(argv['16']) + ' ; }'
        proc_open = h['open']
        cmdlines = {f'/proc/{pid}/cmdline': b'\0'.join(a.encode() for a in args) + b'\0' for pid, args in argv.items()}
        h.update(xray_argv=self.xray_argv, open=lambda p, m='r': io.BytesIO(cmdlines[p]) if p in cmdlines else proc_open(p, m))
        h['os'].path = SimpleNamespace(**{**vars(os.path),
            'realpath': lambda p: {'/proc/11/exe': h['XRAY'], '/proc/16/exe': h['XRAY']}[p]})
        self.units[x]['WorkingDirectory'] = self.units[b]['WorkingDirectory'] = '/'
        self.starts['16'] = 104
        main = json.loads(h['raw'](h['read'](h['MAIN'])))
        side = dict(inbounds=[main['inbounds'].pop()], outbounds=[], routing={'rules': []})
        for key, data in (('main', h['encode'](main)), ('bridge', h['encode'](side)),
                          ('net', h['network_unit'](self.network, True))):
            record = h['entry'](data, 0o644 if key == 'net' else 0o600)
            path = h['BRIDGE'] if key == 'bridge' else h['NAMES'][key]
            self.put(path, data, record['mode'])
            self.manifest['after'][key] = dict(record, data=h['digest'](data))
            self.manifest['runtime']['files'][key] = h['remove_generation'](path)
        self.manifest['runtime']['invocations'].append('d' * 31 + '5')
        self.rows = [(p, a, n, ['16'] if n == 12700 else owners) for p, a, n, owners in self.rows]
        pins = h['install_unit_pins'](self.units)
        self.assertEqual((pins[x]['User'], pins[x]['Group'], pins[b]['User'], pins[b]['Group']),
                         ('xray', 'xray', 'nobody', 'nogroup'))
        for fields in (('User', 'Group'), ('User',), ('Group',), ()):
            with self.subTest(fields=fields):
                for name in (x, b):
                    self.manifest['before']['units'][name] = {
                        k: v for k, v in pins[name].items() if k not in {'User', 'Group'} - set(fields)}
                self.save_manifest()
                self.assertEqual(self.reattest()[0], 0)
                updated = h['read_manifest'](self.token)[2]
                self.assertEqual(updated['before'], self.manifest['before'])
                self.assertEqual(updated['runtime']['boot'], self.boot)
                for name, optional in ((x, {'User', 'Group'}), (b, {'Group'})):
                    for field in optional - set(fields):
                        old, self.units[name][field] = self.units[name][field], 'root'
                        self.assertEqual(self.reattest()[0], 0)
                        self.units[name][field] = old
                for name in (x, b):
                    for field in fields:
                        old = self.units[name][field]
                        self.units[name][field] = 'root'
                        self.assert_foreign()
                        self.units[name][field] = old
                for owners in (self.rows[2][3], self.units[b]['ModelCgroup']):
                    old = owners[0]
                    owners[0] = '99'
                    self.assert_foreign()
                    owners[0] = old
                p = '/proc/11/cmdline'
                old, cmdlines[p] = cmdlines[p], cmdlines[p].replace(b'-config', b'-confdir')
                self.assert_foreign()
                cmdlines[p] = old
                if 'User' not in fields:
                    self.units[b]['User'] = 'root'
                    self.assert_foreign()  # Independent managed-BRIDGE requirement.
                    self.units[b]['User'] = 'nobody'

        self.manifest['before']['units'][x]['Group'] = self.units[x]['Group'] = ''
        self.save_manifest()
        self.assertEqual(self.reattest()[0], 0)
        del self.units[x]['Group']
        self.assert_foreign()  # A pinned empty property is not an omitted pin.

    def test_install_recovery_accepts_full_and_old_unit_projections(self):
        h, (x, xl, _, _) = self.h, self.watch
        self.units[x].update(User='xray', Group='xray')
        # Loaded units cannot silently get the legacy projection when an
        # observer omits just one account property.
        for field in ('User', 'Group'):
            missing = {**self.units, x: {k: v for k, v in self.units[x].items() if k != field}}
            with self.assertRaisesRegex(h['Refusal'], '^PREREQUISITE$'):
                h['install_unit_pins'](missing)
        self.manifest['phase'] = 'rolled-back'
        before = self.manifest['before']
        before.update(installLock=[1, 2], pppModules={}, swanInputs='fixture', units=h['install_unit_pins'](self.units),
                      files=dict.fromkeys((*h['NAMES'], 'swan')),
                      globalFiles=dict.fromkeys(('/etc/ppp/options', h['SWAN_CONF'], h['XL_DEFAULT'])))
        self.manifest['after']['swan'] = dict(h['entry'](b'fixture'), data=h['digest'](b'fixture'))
        scope = dict(machineId=self.machine, boot=self.old_boot, installLock=[1, 2])
        for removed in (None, 'User', 'Group'):
            with self.subTest(removed=removed):
                if removed is not None:
                    del before['units'][x][removed]
                self.save_manifest()
                self.assertEqual(h['recovery_manifest'](self.request, scope)[2], self.manifest)
        before['units'][xl]['Group'] = 'root'  # Shape expansion was only for X/B.
        self.save_manifest()
        with self.assertRaisesRegex(h['Refusal'], '^IN_FLIGHT$'):
            h['recovery_manifest'](self.request, scope)

    def test_legacy_receipt_refreshes_only_runtime_epoch(self):
        before = self.image()
        rc, response, err = self.reattest()
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(response), {'ok': True, 'backupId': self.token})
        expected = copy.deepcopy(self.manifest)
        expected['runtime'].update(boot=self.boot, invocations=[self.units[n]['InvocationID'] for n in self.watch],
                                   pids=[self.units[n]['MainPID'] for n in self.watch])
        self.assertEqual(self.h['read_manifest'](self.token)[2], expected)
        self.assertGreaterEqual(self.nft_reads, 2)
        after = self.image()
        key = self.manifest_path[1:]
        self.assertNotEqual(before.pop(key), after.pop(key))
        self.assertEqual(before, after)
        after = self.image()
        self.assertEqual(self.reattest()[0], 0)
        self.assertEqual(after, self.image())
        self.request.pop('nodeId')
        rc, response, err = self.call('check-apply-network')
        self.assertEqual((rc, err), (0, ''))
        self.assertRegex(json.loads(response)['proof'], r'^[a-f0-9]{64}$')
        self.assertEqual(after, self.image())

    def test_reattest_preserves_requires_template(self):
        h, (x, _, _, net) = self.h, self.watch
        unit = h['network_unit'](self.network, False, legacy=True)
        path = h['NAMES']['net']
        self.put(path, unit, 0o644)
        self.units[net].update(Requires=x, Wants='', ExecStartPre='', ExecStart=NETWORK_FIXTURE['systemctl_start'](unit))
        self.units[x]['RequiredBy'] = net
        self.manifest['after']['net'] = dict(h['entry'](unit, 0o644), data=h['digest'](unit))
        self.manifest['runtime']['files']['net'] = h['remove_generation'](path)
        self.save_manifest()
        image = self.image()
        self.assertEqual(self.reattest()[0], 0)
        after = self.image()
        for state in (image, after):
            state.pop(self.manifest_path[1:])
        self.assertEqual(image, after)
        self.assertEqual(h['read_manifest'](self.token)[2]['after'], self.manifest['after'])

    def test_reattest_refuses_recreated_boot_enrollment_link(self):
        link = self.physical(self.h['XL_BOOT'])
        target = os.readlink(link)
        replacement = link.with_name('foreign-link')
        replacement.symlink_to(target)
        replacement.replace(link)
        self.assert_foreign()

    def test_chap_writer_then_boot_reattest(self):
        self.boot = self.old_boot
        self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
        self.save_manifest()
        users = [dict(login='synthetic', password='fixture-only', ipAddress='10.60.0.4', enabled=True)]
        self.assertEqual(self.call('sync-chap', currentUsers=[], desiredUsers=users)[0], 0)
        self.boot = '12345678-1234-1234-1234-123456789abb'
        self.assertEqual(self.call('inspect-chap', currentUsers=users, desiredUsers=users),
                         (70, '', 'DIRECT_RUNTIME_REATTEST_REQUIRED\n'))
        self.assertEqual(self.reattest(), (0, '{"ok":true,"backupId":"' + self.token + '"}\n', ''))
        self.assertEqual(self.call('inspect-chap', currentUsers=users, desiredUsers=users)[0], 0)
        current = self.h['read_manifest'](self.token)[2]
        self.assertEqual(current['before'], self.manifest['before'])
        self.assertEqual(current['after'], self.manifest['after'])
        path = self.h['NAMES']['chap']
        self.put(path + '.replacement', self.physical(path).read_bytes(), 0o600)
        self.physical(path + '.replacement').replace(self.physical(path))
        self.assert_foreign()

    def test_chap_reads_reattest_after_boot_and_invocation_change(self):
        self.boot = self.old_boot
        self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
        self.save_manifest()
        params = dict(currentUsers=[], desiredUsers=[])
        cases = [('check-chap', params, dict(ok=True, backupId=self.token, changed=False)),
                 ('read-chap-generation', {}, dict(ok=True, backupId=self.token, generation=None))]
        stale = (70, '', 'DIRECT_RUNTIME_REATTEST_REQUIRED\n')
        for transition in ('boot', 'invocation'):
            if transition == 'boot':
                self.boot = '12345678-1234-1234-1234-123456789abb'
            else:
                self.units[self.watch[1]]['InvocationID'] = 'e' * 32
            before = self.image()
            for action, args, _ in cases:
                with self.subTest(transition=transition, action=action):
                    self.assertEqual(self.call(action, **args), stale)
            self.assertEqual(self.call('sync-chap', **params), (70, '', 'DIRECT_CHAP_REFUSED\n'))
            self.assertEqual(self.image(), before)
            self.assertEqual(self.reattest(), (0, '{"ok":true,"backupId":"' + self.token + '"}\n', ''))
            after = self.image()
            self.assertEqual({p for p in before if before[p] != after[p]}, {self.manifest_path[1:]})
            for action, args, success in cases:
                with self.subTest(transition=transition, retry=action):
                    rc, out, err = self.call(action, **args)
                    self.assertEqual((rc, err), (0, ''))
                    self.assertEqual(json.loads(out), success)
            self.assertEqual(self.image(), after)

    def test_chap_writer_preserves_unpinned_neighbors_without_reattesting_them(self):
        h = self.h
        self.boot = self.old_boot
        self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
        self.save_manifest()
        path = h['NAMES']['chap']
        neighbor = b'# additional administrator-owned content\n'
        self.put(path + '.replacement', neighbor + self.physical(path).read_bytes(), 0o600)
        self.physical(path + '.replacement').replace(self.physical(path))
        users = [dict(login='synthetic', password='fixture-only', ipAddress='10.60.0.4', enabled=True)]
        self.assertEqual(self.call('sync-chap', currentUsers=[], desiredUsers=users)[0], 0)
        self.assertTrue(self.physical(path).read_bytes().startswith(neighbor))
        self.assertNotIn('currentChap', h['read_manifest'](self.token)[2])
        self.boot = '12345678-1234-1234-1234-123456789abb'
        self.assert_foreign()

    def apply_fixture(self, *, bridge=False, classic=False, classic_fragment=CLASSIC_BRIDGE_426):
        _, _, installed = self.h['read_manifest'](self.token)
        if self.boot != self.h['installed_boot'](installed):
            self.boot = self.old_boot
            self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
            self.save_manifest()
        h = self.h
        ppp, socks, hop, block = ('relay-l2tp-' + self.node, h['FOLLOW_RELAY_SOCKS'], 'rebuild-l2tp-handoff', 'rebuild-l2tp-block')
        port = 18000 + int(h['digest'](f'cascade-path-ingress:{self.node}:follow-relay-v1'.encode())[:8], 16) % 2000
        profile = dict(api=dict(tag='API', services=['HandlerService']),
                       inbounds=[dict(tag='client', protocol='vless', listen='0.0.0.0', port=443, settings=dict(clients=[])),
                                 dict(tag='API_INBOUND', protocol='dokodemo-door', listen='127.0.0.1', port=10085),
                                 dict(tag='synthetic-fixed-udp', protocol='dokodemo-door', listen='127.0.0.1', port=5300,
                                      settings=dict(network='udp')),
                                 h['follow_relay_tproxy'](ppp, self.network['tproxyPort']),
                                 dict(tag=socks, port=port, listen='127.0.0.1', protocol='socks',
                                      settings=dict(auth='noauth', udp=True, ip='127.0.0.1'),
                                      sniffing=dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=False))],
                       outbounds=[dict(tag='block', protocol='blackhole'), dict(tag=block, protocol='blackhole'), h['follow_relay_hop'](port)],
                       routing=dict(rules=[dict(type='field', inboundTag=[tag], outboundTag=block, ip=['geoip:private']) for tag in (ppp, socks)]
                                    + [dict(type='field', inboundTag=[ppp], outboundTag=hop),
                                       dict(type='field', inboundTag=['client', socks], outboundTag='block', ruleTag='rebuild-policy-default')]))
        stage_id = '12345678-1234-4234-8234-123456789abc'
        stages, targets = {}, {'main': h['MAIN'], 'bridge': h['BRIDGE']}
        side = dict(inbounds=[dict(tag='bridge-test', protocol='vless', listen='127.0.0.1', port=9443)] if bridge else [],
                    outbounds=[], routing=dict(rules=[]))
        for key, data in [('main', profile), ('bridge', side)]:
            wire = h['EMPTY_BRIDGE_BYTES'] if classic and key == 'bridge' and not bridge else h['encode'](data)
            self.put(targets[key] + '.rebuild-' + stage_id + '.json', wire, 0o600)
            stages[key] = h['digest'](wire)
        self.request.pop('nodeId')
        source = SOURCE.with_name('configGenerator.js').read_text()
        bridge_unit = source.split('function generateBridgeSystemdService() {', 1)[1].split('`', 2)[1]
        if classic:
            b, target = h['B'], h['BRIDGE']
            fragment = h['SYSTEM'] + '/' + b
            self.units[b].update(LoadState='loaded', UnitFileState='disabled', FragmentPath=fragment,
                                 User='nobody', Job='', ControlGroup='', InvocationID='0' * 32,
                                 Requires='sysinit.target system.slice',
                                 ExecStart=f'{{ path={h["XRAY"]} ; argv[]={h["XRAY"]} run -config {target} ; }}')
            self.put(fragment, classic_fragment, 0o644)
            self.put(target, h['EMPTY_BRIDGE_BYTES'], 0o640)
            with self.physical(target).open('rb') as stream:
                h['os'].fchown(stream.fileno(), 0, h['grp'].getgrnam('nogroup').gr_gid)
            self.manifest['before']['bridge'] = h['read'](target)
            self.manifest['before']['units'][b] = h['install_unit_pins'](self.units)[b]
            self.save_manifest()
        before = self.call('prepare-apply-network')
        self.assertEqual((before[0], before[2]), (0, ''))
        params = dict(nodeId=self.node, stageId=stage_id, profiles=stages, bridgeUnit=bridge_unit,
                      proof=json.loads(before[1])['proof'])
        return params, port

    def check_classic_bridge_apply(self, active, **fixture):
        params, port = self.apply_fixture(bridge=active, classic=True, **fixture)
        h, b = self.h, self.h['B']
        fragment = h['SYSTEM'] + '/' + b
        unit_before, profile_before = (h['apply_profile_read'](p) for p in (fragment, h['BRIDGE']))
        original = self.manifest['before']
        self.assertNotIn('emptyBridgeGeneration', original)
        self.assertNotIn('bridge', self.manifest['after'])
        self.assertFalse({'Job', 'ControlGroup', 'NeedDaemonReload'} & original['units'][b].keys())
        self.assertTrue(h['canonical_empty_bridge'](profile_before[0]))
        params['bridgeUnit'] = 'never replace the existing unit'
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        reply = json.loads(out)
        self.assertEqual(reply.get('bridgeUnchanged', False), not active)
        proof = reply['proof']
        pending = h['read_manifest'](self.token)[2]['applyPending']
        self.assertEqual(pending['bridgeUnit'], h['file_pin'](*unit_before))
        self.assertEqual(h['apply_profile_read'](fragment), unit_before)
        if not active:
            self.assertEqual(h['apply_profile_read'](h['BRIDGE']), profile_before)

        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        if active:
            self.units[b].update(ActiveState='active', SubState='running', UnitFileState='enabled', MainPID='22',
                                 InvocationID='3' * 32, ModelCgroup=['22'])
            self.starts['22'] = 202
            self.rows.append(('tcp', '127.0.0.1', 9443, ['22']))
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        finished = h['read_manifest'](self.token)[2]
        self.assertEqual(finished['before'], original)
        self.assertEqual(finished['currentApply']['bridgeActive'], active)
        self.assertEqual(finished['currentApply']['bridgeUnit'], h['file_pin'](*unit_before))
        self.assertEqual(h['apply_profile_read'](fragment), unit_before)

    def test_apply_classic_empty_bridge_stays_untouched(self):
        self.check_classic_bridge_apply(False)

    def test_apply_classic_empty_bridge_reuses_unit_when_activated(self):
        self.check_classic_bridge_apply(True)

    def test_apply_classic_empty_bridge_accepts_current_stock_fragment(self):
        source = SOURCE.with_name('configGenerator.js').read_bytes()
        fragment = source.split(b'function generateBridgeSystemdService() {', 1)[1].split(b'`', 2)[1]
        self.check_classic_bridge_apply(False, classic_fragment=fragment)

    def test_apply_classic_empty_bridge_requires_exact_stock_proof(self):
        params, _ = self.apply_fixture(bridge=True, classic=True)
        h, b = self.h, self.h['B']
        unit = self.units[b].copy()
        original = self.manifest['before']['bridge'].copy()
        for key in ('Requires', 'Wants', 'BindsTo', 'Upholds', 'mode'):
            with self.subTest(key=key):
                self.units[b] = unit.copy()
                self.manifest['before']['bridge'] = original.copy()
                if key == 'mode':
                    self.manifest['before']['bridge']['mode'] = float(original['mode'])
                else:
                    self.units[b][key] = (unit[key] + ' ' if unit[key] else '') + 'foreign.service'
                self.save_manifest()
                rc, out, err = self.call('prepare-apply-network')
                self.assertEqual((rc, err), (0, ''))
                params['proof'] = json.loads(out)['proof']
                before = self.image()
                self.assertEqual(self.call('publish-apply-profiles', **params),
                                 (70, '', 'DIRECT_BRIDGE_PLACEHOLDER_UNPROVED\n'))
                self.assertEqual(self.image(), before)

    def test_apply_classic_empty_bridge_refuses_unproved_preimage(self):
        params, _ = self.apply_fixture(classic=True)
        h, b = self.h, self.h['B']
        fragment = h['SYSTEM'] + '/' + b
        stock = self.physical(fragment).read_bytes()
        snapshot = self.units[b].copy()
        original = self.manifest['before']
        retired = {'LoadState': 'masked', 'UnitFileState': 'enabled', 'ActiveState': 'active', 'SubState': 'running',
                   'DropInPaths': fragment + '.d/override.conf', 'FragmentPath': '/run/systemd/system/' + b,
                   'MainPID': '22', 'InvocationID': '1' * 32, 'User': '', 'Group': 'nogroup'}
        cases = [('current', key, value) for key, value in retired.items() if key != 'LoadState']
        cases += [('current', 'Job', '7'), ('current', 'ControlGroup', '/system.slice/' + b),
                  ('current', 'NeedDaemonReload', 'yes'), ('current', 'sha', None), ('both', 'profile', None)]
        cases += [('install', key, value) for key, value in retired.items()]
        for where, key, value in cases:
            with self.subTest(where=where, key=key):
                self.units[b] = snapshot.copy()
                original['units'][b] = h['install_unit_pins'](self.units)[b]
                self.physical(fragment).write_bytes(stock)
                self.physical(h['BRIDGE']).write_bytes(h['EMPTY_BRIDGE_BYTES'])
                if key == 'sha':
                    self.physical(fragment).write_bytes(stock.replace(b'RestartSec=5', b'RestartSec=6', 1))
                elif key == 'profile':
                    self.physical(h['BRIDGE']).write_bytes(b'{"inbounds":[{}]}')
                else:
                    (self.units[b] if where == 'current' else original['units'][b])[key] = value
                original['bridge'] = h['read'](h['BRIDGE'])
                self.save_manifest()
                prep = self.call('prepare-apply-network')
                if prep[0] == 0:
                    params['proof'] = json.loads(prep[1])['proof']
                before = self.image()
                rc, out, err = self.call('publish-apply-profiles', **params)
                self.assertEqual((rc, out), (70, ''))
                if key == 'sha':
                    self.assertEqual(err, 'DIRECT_BRIDGE_PLACEHOLDER_UNPROVED\n')
                self.assertIn(err, ('DIRECT_BRIDGE_PLACEHOLDER_UNPROVED\n', 'DIRECT_ROLLBACK_DRIFT\n',
                                    'DIRECT_RUNTIME_UNPROVED\n'))
                self.assertEqual(self.image(), before)

    def model_apply_main_restart(self, port):
        h, x = self.h, self.watch[0]
        systemctl = h['sc']
        def restart(*args, **options):
            if args != ('restart', x):
                return systemctl(*args, **options)
            self.units[x].update(MainPID='21', InvocationID='1' * 32)
            self.starts['21'] = 201
            self.rows = [(p, a, port if n == 12700 else n, ['21'] if ids == ['11'] else ids) for p, a, n, ids in self.rows]
            self.rows.extend([('tcp', '0.0.0.0', 443, ['21']), ('tcp', '127.0.0.1', 10085, ['21']),
                              ('udp', '127.0.0.1', 5300, ['21']), ('udp', '0.0.0.0', 34000, ['21'])])
        h['sc'] = restart
        h['xray_users'] = self.xray_users
        h['in_cgroup'] = lambda pid, u: pid == self.units[x]['MainPID'] if u['ControlGroup'] == '/xray' else pid in u['ModelCgroup']

    def model_idle_ppp_census(self):
        h = self.h
        xl = self.units[self.watch[1]]
        pid = int(xl['MainPID'])
        group = '/sys/fs/cgroup' + h['SESSION_GROUP']
        self.put(group + '/cgroup.procs', f'{pid}\n'.encode(), 0o644)
        self.put(group + '/cgroup.stat', b'nr_descendants 0\nnr_dying_descendants 0\n', 0o644)
        self.put('/proc/self/net/pppol2tp', h['SESSION_L2TP_HEADER'], 0o444)
        self.physical('/root').mkdir()
        for path in h['SESSION_STOCK']:
            self.put(path, b'modeled stock executable', 0o755)
        h['SESSION_STOCK'] = dict.fromkeys(h['SESSION_STOCK'], h['digest'](b'modeled stock executable'))

        @contextlib.contextmanager
        def process(proc, task_pid, main, binaries, watch):
            self.assertEqual((task_pid, main), (pid, pid))
            watch()
            yield None, self.starts[str(pid)], b'/usr/sbin/xl2tpd\0-D\0'

        @contextlib.contextmanager
        def route_socket(*args):
            def bind(addr):
                self.assertEqual(addr, (0, 17))
            yield SimpleNamespace(bind=bind)

        h['os'].pidfd_open = lambda task_pid: os.open(self.physical(group), os.O_RDONLY | os.O_DIRECTORY)
        h.update(session_fs=lambda *a: None, session_process=process,
                 socket=SimpleNamespace(AF_NETLINK=0, SOCK_RAW=1, SOCK_NONBLOCK=2, socket=route_socket),
                 select=SimpleNamespace(POLLIN=1, poll=lambda: SimpleNamespace(register=lambda *a: None, poll=lambda n: [])))

    def test_apply_writer_then_same_boot_restart_and_reboot(self):
        self.check_pinned_network_lifecycle(historical=False)

    def test_historical_pinned_net_apply_writer_then_same_boot_restart_and_reboot(self):
        self.check_pinned_network_lifecycle(historical=True)

    def check_pinned_network_lifecycle(self, *, historical):
        self.stage_pinned_network(historical=historical)
        h, (x, xl, ike, net) = self.h, self.watch
        self.units[x]['UnitFileState'] = self.manifest['before']['units'][x]['UnitFileState'] = 'disabled'
        self.units[xl]['ControlGroup'] = h['SESSION_GROUP']
        self.physical('/etc/ppp/ip-pre-up.d').mkdir()
        for path in h['SESSION_GLOBAL']:
            self.put(path, b'modeled stock PPP helper\n', 0o644)
        h['SESSION_GLOBAL'] = dict.fromkeys(h['SESSION_GLOBAL'], h['digest'](b'modeled stock PPP helper\n'))
        self.manifest['before']['globalFiles']['/etc/ppp/options'] = h['read']('/etc/ppp/options')
        self.boot = self.old_boot
        self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
        self.save_manifest()
        net_file = self.physical(h['NET'])
        original_net = net_file.read_bytes(), net_file.stat().st_ino, net_file.stat().st_ctime_ns
        # Apply preparation can enroll preservation separately from NET.
        request = self.request
        self.request = {k: v for k, v in request.items() if k != 'nodeId'}
        before_observers = self.image()
        for action in ('check-apply-network', 'prepare-apply-network'):
            rc, out, err = self.call(action)
            self.assertEqual((rc, err), (0, ''), (action, out, err))
            self.assertTrue(json.loads(out)['ok'])
            image = self.image()
            if action == 'prepare-apply-network':
                self.assertEqual(image.pop(h['NETWORKD_PATH'].lstrip('/'))[3],
                                 h['raw'](h['networkd_protection_record'](self.token)))
            self.assertEqual(image, before_observers)
        self.request = request
        users = [dict(login='synthetic', password='fixture-only', ipAddress='10.60.0.4', enabled=True)]
        self.assertEqual(self.call('sync-chap', currentUsers=[], desiredUsers=users)[0], 0)
        chap = h['read_manifest'](self.token)[2]['currentChap']
        params, port = self.apply_fixture()
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        proof = json.loads(out)['proof']
        self.assertNotEqual(proof, params['proof'])
        self.assertEqual(h['read_manifest'](self.token)[2]['phase'], 'apply-profiles-pending')
        pending_image = self.image()
        self.assertEqual(self.call('verify-apply-network', proof=proof), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.assertEqual(self.image(), pending_image)
        self.model_apply_main_restart(port)
        self.units[x]['UnitFileState'] = 'enabled'  # The legitimate panel Apply enables MAIN.
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        finished = h['read_manifest'](self.token)[2]
        self.assertEqual(finished['before'], self.manifest['before'])
        self.assertEqual(finished['after'], self.manifest['after'])
        self.assertNotIn('applyPending', finished)
        self.request['nodeId'] = self.node
        self.units[xl]['InvocationID'] = '2' * 32
        self.assertEqual(self.call('inspect-chap', currentUsers=users, desiredUsers=users)[2], 'DIRECT_RUNTIME_REATTEST_REQUIRED\n')
        self.assertEqual(self.reattest()[0], 0)
        self.boot = '12345678-1234-1234-1234-123456789abb'
        for n, pid, invocation in zip((x, xl, ike, net), ('31', '32', '33', '0'), '4567'):
            self.units[n].update(MainPID=pid, InvocationID=invocation * 32, ModelCgroup=[pid])
        self.units[ike]['ModelCgroup'].append('35')
        pids = {'21': '31', '12': '32', '15': '35'}
        self.starts.update({str(pid): pid + 100 for pid in (31, 32, 33, 35)})
        self.rows = [(p, a, 34100 if n == 34000 else n, [pids[pid] for pid in ids]) for p, a, n, ids in self.rows]
        self.assertEqual(self.reattest()[0], 0)
        self.assertEqual(h['read_manifest'](self.token)[2]['currentApply'], finished['currentApply'])
        self.assertEqual(h['read_manifest'](self.token)[2]['currentChap'], chap)
        self.assertEqual(self.call('inspect-chap', currentUsers=users, desiredUsers=users)[0], 0)
        self.put(h['XRAY'], b'modeled executable', 0o755)
        self.model_idle_ppp_census()
        rc, out, err = self.call('session-count', currentUsers=users)
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual({k: v for k, v in json.loads(out).items() if k != 'census'}, {'activeSessions': 0, 'activeIpsec': 0})
        census = json.loads(out)['census']
        self.assertEqual(len(census), 64)
        self.assertIsNone(json.loads(self.call('session-count', currentUsers=[])[1])['activeSessions'])
        before_preview = self.image()
        rc, out, err = self.call('prepare-remove', currentUsers=users)
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(self.image(), before_preview)
        self.assertEqual((net_file.read_bytes(), net_file.stat().st_ino, net_file.stat().st_ctime_ns), original_net)
        baseline = json.loads(out)['baseline']
        self.assertEqual(len(baseline), 64)
        self.has_ppp_link = True
        self.assertNotEqual(self.call('prepare-remove', currentUsers=users)[0], 0)
        self.has_ppp_link = False
        original = self.image()
        remove = dict(currentUsers=users, baseline=baseline, expectedCensus=census)
        self.assertEqual(self.call('remove', **{**remove, 'expectedCensus': 'f' * 64}),
                         (70, '', 'DIRECT_REMOVE_REFUSED\n'))
        self.assertEqual(self.image(), original)
        previous = self.rows[:]
        self.rows = [row for row in self.rows if row[2] != 5300]
        self.assert_foreign()
        self.rows = previous

        # Model an otherwise identical file with a new inode. Keep the real
        # positive fixture intact so it can exercise the durable Remove gate.
        path = h['MAIN']
        lstat = h['os'].lstat
        def replaced_stat(p):
            st = lstat(p)
            if p == path:
                st.st_ino = st.st_ino + 1
            return st
        h['os'].lstat = replaced_stat
        self.assert_foreign()
        self.assertEqual(self.call('prepare-remove', currentUsers=users), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.assertEqual(self.call('remove', **remove), (70, '', 'DIRECT_REMOVE_REFUSED\n'))
        h['os'].lstat = lstat

        # The actual Remove entry must accept the current proofs under its
        # exclusive lock and publish intent before its first service effect.
        # Stop at that effect: service teardown is not part of this fixture.
        stop, sc = [], h['sc']
        def before_first_stop(*args, **kw):
            if args == ('stop', xl):
                stop.append(args)
                raise OSError('fixture stops at first Remove service effect')
            return sc(*args, **kw)
        h['sc'] = before_first_stop
        self.assertEqual(self.call('remove', **remove), (75, '', ''))
        self.assertEqual(stop, [('stop', xl)])
        intent = str(Path(self.manifest_path).with_name('remove-attempt.json'))
        self.assertEqual(json.loads(self.physical(intent).read_bytes()), {'baseline': baseline})
        after = self.image()
        del after[str(self.physical(intent).relative_to(self.root))]
        self.assertEqual(after, original)

    def test_apply_interrupted_publication_cannot_be_reattested(self):
        params, _ = self.apply_fixture()
        h = self.h
        write = h['write']

        def interrupted(path, *args, **kwargs):
            if path == h['MAIN']:
                raise OSError('modeled interruption between profile writes')
            return write(path, *args, **kwargs)

        h['write'] = interrupted
        self.assertEqual(self.call('publish-apply-profiles', **params), (75, '', ''))
        self.assertTrue(self.physical(h['BRIDGE']).is_file())
        manifest = h['read_manifest'](self.token)[2]
        self.assertEqual(manifest['phase'], 'apply-profiles-pending')
        self.assertNotIn('currentApply', manifest)
        self.boot = '12345678-1234-1234-1234-123456789abb'
        self.request['nodeId'] = self.node
        self.assert_foreign()

    def test_apply_new_active_bridge_is_pinned_across_reboot(self):
        params, port = self.apply_fixture(bridge=True)
        h, b = self.h, self.h['B']
        unit_path = h['SYSTEM'] + '/' + b
        for fragment in ('arbitrary fragment', CLASSIC_BRIDGE_426.decode('ascii')):
            before = self.image()
            self.assertEqual(self.call('publish-apply-profiles', **{**params, 'bridgeUnit': fragment}),
                             (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
            self.assertEqual(self.image(), before)
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        proof = json.loads(out)['proof']
        self.assertEqual(self.physical(unit_path).read_bytes(), params['bridgeUnit'].encode())
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.units[b].update(LoadState='loaded', ActiveState='active', SubState='running', User='nobody',
                             UnitFileState='enabled', MainPID='22', InvocationID='3' * 32, ModelCgroup=['22'])
        self.starts['22'] = 202
        self.rows.append(('tcp', '127.0.0.1', 9443, ['22']))
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        self.request['nodeId'] = self.node
        self.boot = '12345678-1234-1234-1234-123456789abb'
        self.assertEqual(self.reattest()[0], 0)
        self.rows[-1][3].append('23')
        self.assert_foreign()  # A shared listener is not equivalent to the old owner.
        self.rows[-1][3].pop()
        self.put(unit_path + '.foreign', self.physical(unit_path).read_bytes(), 0o644)
        self.physical(unit_path + '.foreign').replace(self.physical(unit_path))
        self.assert_foreign()

    def test_apply_refuses_historical_profile_replacement_at_publication(self):
        params, _ = self.apply_fixture()
        target = self.h['MAIN']
        self.put(target + '.foreign', self.physical(target).read_bytes(), 0o600)
        self.physical(target + '.foreign').replace(self.physical(target))
        before = self.image()
        self.assertEqual(self.call('publish-apply-profiles', **params), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.assertEqual(before, self.image())

    def test_apply_refuses_unproved_empty_bridge_preimage(self):
        params, _ = self.apply_fixture()
        h, target = self.h, self.h['BRIDGE']
        original_unit = self.units[h['B']].copy()
        absent_unit = dict(original_unit, FragmentPath='', UnitFileState='', ExecStart='', ControlGroup='', InvocationID='0' * 32)
        empty = h['EMPTY_BRIDGE_BYTES']
        group = h['grp'].getgrnam('nogroup').gr_gid
        legacy_cases = ('noncanonical bytes', 'nonempty', 'wrong mode', 'wrong group', 'wrong owner', 'missing file',
                        'unrecorded file', 'noncanonical receipt', 'original loaded', 'original unknown',
                        'original pid', 'original invocation', 'original fragment',
                        'loaded', 'fragment on disk', 'job', 'cgroup', 'reload pending', 'unknown observation')
        for case in (*legacy_cases, 'replaced inode', 'changed ctime', 'null pin', 'pinned file missing'):
            with self.subTest(case=case):
                self.units[h['B']] = absent_unit.copy()
                self.manifest['before']['units'][h['B']] = h['install_unit_pins'](self.units)[h['B']]
                path = self.physical(target)
                path.unlink(missing_ok=True)
                self.put(target, empty, 0o640)
                with path.open('rb') as stream:
                    h['os'].fchown(stream.fileno(), 0, group)
                original = self.manifest['before']
                original['bridge'] = h['read'](target)
                original.pop('emptyBridgeGeneration', None)
                if case not in legacy_cases:
                    original['emptyBridgeGeneration'] = h['remove_generation'](target)
                if case in ('noncanonical bytes', 'nonempty'):
                    path.write_bytes(empty + b'\n' if case == 'noncanonical bytes' else b'{"inbounds":[{}]}')
                elif case == 'wrong mode':
                    path.chmod(0o644)
                elif case in ('wrong owner', 'wrong group'):
                    with path.open('rb') as stream:
                        h['os'].fchown(stream.fileno(), h['pwd'].getpwnam('nobody').pw_uid if case == 'wrong owner' else 0,
                                       0 if case == 'wrong group' else group)
                elif case in ('missing file', 'pinned file missing'):
                    path.unlink()
                    if case == 'pinned file missing':
                        original['bridge'] = None  # A contradictory newer pin is not a legacy absence.
                elif case == 'unrecorded file':
                    original['bridge'] = None
                elif case == 'noncanonical receipt':
                    original['bridge'] = h['entry'](empty + b'\n', 0o640, group)
                    path.write_bytes(empty + b'\n')  # Agreement alone is insufficient.
                elif case.startswith('original '):
                    name, value = {'original loaded': ('LoadState', 'loaded'), 'original unknown': ('LoadState', None),
                                   'original pid': ('MainPID', '22'), 'original invocation': ('InvocationID', '1' * 32),
                                   'original fragment': ('FragmentPath', original_unit['FragmentPath'])}[case]
                    original['units'][h['B']][name] = value
                elif case == 'replaced inode':
                    self.put(target + '.foreign', empty, 0o640)
                    self.physical(target + '.foreign').replace(path)
                    with path.open('rb') as stream:
                        h['os'].fchown(stream.fileno(), 0, group)
                elif case == 'changed ctime':
                    time.sleep(0.02)  # Allow the filesystem ctime clock to tick.
                    path.chmod(0o600)
                    path.chmod(0o640)
                    self.assertNotEqual(h['remove_generation'](target), self.manifest['before']['emptyBridgeGeneration'])
                elif case == 'null pin':
                    original['emptyBridgeGeneration'] = None
                elif case == 'loaded':
                    self.units[h['B']].update(LoadState='loaded', FragmentPath=original_unit['FragmentPath'], UnitFileState='disabled')
                elif case == 'fragment on disk':
                    self.put(h['SYSTEM'] + '/' + h['B'], b'[Service]\n', 0o644)
                elif case == 'job':
                    self.units[h['B']]['Job'] = '7'
                elif case == 'cgroup':
                    self.units[h['B']]['ControlGroup'] = '/system.slice/' + h['B']
                elif case == 'reload pending':
                    self.units[h['B']]['NeedDaemonReload'] = 'yes'
                elif case == 'unknown observation':
                    del self.units[h['B']]['InvocationID']
                self.save_manifest()
                rc, reply, err = self.call('prepare-apply-network')
                self.assertEqual((rc, err), (0, ''))
                before = self.image()
                self.assertEqual(self.call('publish-apply-profiles', **{**params, 'proof': json.loads(reply)['proof']}),
                                 (70, '', 'DIRECT_BRIDGE_PLACEHOLDER_UNPROVED\n'))
                self.assertEqual(before, self.image())
                if case == 'fragment on disk':
                    self.physical(h['SYSTEM'] + '/' + h['B']).unlink()

    def check_apply_empty_bridge_collision(self, *, legacy, after_entry, unit_appears=False):
        params, _ = self.apply_fixture()
        h, target = self.h, self.h['BRIDGE']
        self.units[h['B']].update(FragmentPath='', UnitFileState='', ExecStart='', ControlGroup='', InvocationID='0' * 32)
        self.put(target, h['EMPTY_BRIDGE_BYTES'], 0o640)
        group = h['grp'].getgrnam('nogroup').gr_gid
        with self.physical(target).open('rb') as stream:
            h['os'].fchown(stream.fileno(), 0, group)
        original = self.manifest['before']
        original['bridge'] = h['read'](target)
        original['units'][h['B']] = h['install_unit_pins'](self.units)[h['B']]
        generation = h['remove_generation'](target)
        if not legacy:
            original['emptyBridgeGeneration'] = generation
        self.save_manifest()
        rc, reply, err = self.call('prepare-apply-network')
        self.assertEqual((rc, err), (0, ''))

        write, remove_generation = h['write'], h['remove_generation']
        collisions = []

        def collide():
            collisions.append(True)
            if unit_appears:
                self.units[h['B']]['Job'] = '8'
                return
            self.put(target + '.foreign', h['EMPTY_BRIDGE_BYTES'], 0o640)
            self.physical(target + '.foreign').replace(self.physical(target))
            with self.physical(target).open('rb') as stream:
                h['os'].fchown(stream.fileno(), 0, group)

        def replace_after_entry(path, *args, **kwargs):
            result = write(path, *args, **kwargs)
            if path == self.manifest_path:
                collide()
            return result

        def replace_before_entry(path):
            if path == self.manifest_path:
                collide()
            return remove_generation(path)

        main = h['apply_profile_read'](h['MAIN'])
        receipt = self.physical(self.manifest_path).read_bytes()
        if after_entry:
            h['write'] = replace_after_entry
        else:
            h['remove_generation'] = replace_before_entry
        expected = (75, '', '') if after_entry else (70, '', 'DIRECT_BRIDGE_PLACEHOLDER_UNPROVED\n')
        self.assertEqual(self.call('publish-apply-profiles', **{**params, 'proof': json.loads(reply)['proof']}), expected)
        self.assertEqual(collisions, [True])
        h.update(write=write, remove_generation=remove_generation)
        self.assertEqual(h['apply_profile_read'](h['MAIN']), main)
        self.assertEqual(h['read'](target), original['bridge'])
        self.assertEqual(h['remove_generation'](target) == generation, unit_appears)
        manifest = h['read_manifest'](self.token)[2]
        self.assertEqual(manifest['before'], original)
        if after_entry:
            self.assertEqual(manifest['phase'], 'apply-profiles-pending')
            self.assertNotIn('currentApply', manifest)
            self.assertEqual(self.call('prepare-apply-network'), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        else:
            self.assertEqual(self.physical(self.manifest_path).read_bytes(), receipt)

    def test_apply_legacy_empty_bridge_generation_is_checked_before_journal(self):
        self.check_apply_empty_bridge_collision(legacy=True, after_entry=False)

    def test_apply_legacy_empty_bridge_generation_is_checked_at_write(self):
        self.check_apply_empty_bridge_collision(legacy=True, after_entry=True)

    def test_apply_legacy_empty_bridge_unit_is_checked_at_write(self):
        self.check_apply_empty_bridge_collision(legacy=True, after_entry=True, unit_appears=True)

    def test_apply_pinned_empty_bridge_generation_is_checked_at_write(self):
        self.check_apply_empty_bridge_collision(legacy=False, after_entry=True)

    def test_reattest_refuses_changed_or_replaced_owned_bytes(self):
        for key in ('chap', 'nft'):
            path = self.h['NAMES'][key]
            original = self.physical(path).read_bytes()
            with self.subTest(key=key):
                self.physical(path).write_bytes(original + b'changed\n')
                self.assert_foreign()
                successor = path + '.successor'
                self.put(successor, original, 0o644 if key == 'nft' else 0o600)
                self.physical(successor).replace(self.physical(path))
                self.assert_foreign()
                self.manifest['runtime']['files'][key] = self.h['remove_generation'](path)
                self.save_manifest()

    def test_reattest_refuses_rotating_epoch(self):
        self.rotate_between = True
        self.assert_foreign()
        self.assertGreaterEqual(self.nft_reads, 1)

    def test_reattest_refuses_pid_reuse_between_samples(self):
        self.rotate_pid_between = True
        self.assert_foreign()
        self.assertEqual(self.nft_reads, 2)

    def test_file_changed_during_second_observation_is_not_published(self):
        path = self.physical(self.h['NAMES']['nft'])
        self.write_at_second_sample = lambda: path.write_bytes(path.read_bytes() + b'changed\n')
        before = self.physical(self.manifest_path).read_bytes()
        self.assertEqual(self.reattest(), (70, '', 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'))
        self.assertEqual(self.nft_reads, 2)
        self.assertEqual(self.physical(self.manifest_path).read_bytes(), before)

    def test_refuses_foreign_kernel_policy_and_wrong_owners(self):
        changes: list[tuple[str, Any, Any, str]] = [
                ('token', self.nft[1]['table'], 'comment', 'f' * 32),
                ('nft-policy', self.nft[2]['chain'], 'policy', 'accept'),
                ('rule', self.rules[1], 'fwmark', '0x326'),
                ('route', self.routes[0], 'dev', 'eth0'),
                ('fragment', self.units[self.h['XL']], 'FragmentPath', '/usr/lib/systemd/system/xl2tpd.service'),
                ('unit-inactive', self.units[self.h['NET_UNIT']], 'ActiveState', 'failed'),
                ('lns-owner', self.rows[4][3], 0, '21'),
                ('ike-owner', self.rows[6][3], 0, '139'),
                ('tproxy-owner', self.rows[0][3], 0, '50'),
                ('handoff-owner', self.rows[2][3], 0, '50')]
        for change, item, key, value in changes:
            with self.subTest(change=change):
                old, item[key] = item[key], value
                self.assert_foreign()
                item[key] = old

    def test_requires_matching_node_installed_phase_and_exclusive_lock(self):
        before = self.image()
        self.assertEqual(self.call('reattest-runtime', nodeId='f' * 24), (70, '', 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'))
        self.assertEqual(self.call('reattest-runtime', currentUsers=[]), (70, '', 'DIRECT_CANDIDATE_INVALID\n'))
        with self.directory(self.h['SYSTEM']) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.assertEqual(self.reattest(), (75, '', ''))
        self.assertEqual(self.image(), before)
        self.manifest['phase'] = 'applying'
        self.save_manifest()
        self.assert_foreign()

    def test_same_boot_restart_does_not_reauthorize_install_rollback(self):
        self.boot = self.old_boot
        self.assertEqual(self.reattest()[0], 0)
        self.request.pop('nodeId')
        before = self.image()
        self.assertEqual(self.call('rollback', baseline=self.h['digest'](self.h['encode'](self.manifest['before']))),
                         (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.assertEqual(self.image(), before)

    def test_inspection_same_boot_requires_proven_epoch_difference(self):
        self.boot = self.old_boot
        xl = self.watch[1]
        self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
        self.save_manifest()
        before = self.image()
        params = dict(currentUsers=[], desiredUsers=[])
        self.assertEqual(self.call('inspect-chap', **params)[0], 0)
        self.units[xl]['InvocationID'] = '1' * 32
        self.assertEqual(self.call('inspect-chap', **params), (70, '', 'DIRECT_RUNTIME_REATTEST_REQUIRED\n'))
        self.assertEqual(self.image(), before)
        self.assertEqual(self.reattest()[0], 0)
        before = self.image()
        self.assertEqual(self.call('inspect-chap', **params)[0], 0)
        self.assertEqual(self.image(), before)
        self.units[xl]['FragmentPath'] = '/usr/lib/systemd/system/xl2tpd.service'
        self.assertEqual(self.call('inspect-chap', **params), (70, '', 'DIRECT_INSPECT_CHAP_PROJECTION_UNPROVED\n'))
        self.assertEqual(self.image(), before)

    def test_lost_manifest_write_acknowledgement_is_unknown(self):
        original_write = self.h['write']

        def lost_ack(*a, **kw):
            original_write(*a, **kw)
            raise OSError('fixture acknowledgement loss')

        self.h['write'] = lost_ack
        self.assertEqual(self.reattest(), (75, '', ''))
        self.assertEqual(self.h['read_manifest'](self.token)[2]['runtime']['boot'], self.boot)

    def test_read_actions_report_stale_epoch_without_write(self):
        before = self.image()
        for action in ('session-count', 'retirement-count', 'inspect-chap', 'prepare-remove', 'check-apply-network'):
            with self.subTest(action=action):
                extras = {'currentUsers': [], 'desiredUsers': []} if action == 'inspect-chap' else {}
                request = self.request
                if action == 'check-apply-network':
                    self.request = {k: v for k, v in request.items() if k != 'nodeId'}
                try:
                    self.assertEqual(self.call(action, **extras), (70, '', 'DIRECT_RUNTIME_REATTEST_REQUIRED\n'))
                finally:
                    self.request = request
        self.assertEqual(self.image(), before)


    def settled_main_fixture(self, *, bridge=True):
        self.stage_pinned_network()
        params, port = self.apply_fixture(bridge=bridge, classic=not bridge)
        h, x, b = self.h, self.watch[0], self.h['B']
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        proof = json.loads(out)['proof']
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        if bridge:
            self.units[b].update(LoadState='loaded', ActiveState='active', SubState='running', User='nobody',
                                 UnitFileState='enabled', MainPID='22', InvocationID='3' * 32, ModelCgroup=['22'])
            self.starts['22'] = 202
            self.rows.append(('tcp', '127.0.0.1', 9443, ['22']))
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        # Model rebuildTransport.close() removing exactly this Apply's stages.
        for path in (h['MAIN'], h['BRIDGE']):
            self.physical(path + '.rebuild-' + params['stageId'] + '.json').unlink()
        self.request['nodeId'] = self.node
        self.boot = '12345678-1234-1234-1234-123456789abb'
        self.assertEqual(self.reattest()[0], 0)
        self.manifest = h['read_manifest'](self.token)[2]

        # Model only argv/exe inputs, not the predicate. Ordinary Apply can
        # leave slot zero behind; all other runtime slots remain the original.
        self.units[x].update(MainPID='31', InvocationID='4' * 32)
        self.starts['31'] = 301
        self.rows = [(p, a, port, ['31'] if owners == ['21'] else owners) for p, a, port, owners in self.rows]
        proc = {}
        for name, target in ((x, h['MAIN']), (b, h['BRIDGE'])) if bridge else ((x, h['MAIN']),):
            pid = self.units[name]['MainPID']
            argv = (h['XRAY'], 'run', '-config', target)
            self.units[name].update(WorkingDirectory='/', ExecStart=f'{{ path={argv[0]} ; argv[]={" ".join(argv)} ; }}')
            proc['/proc/' + pid] = ('\0'.join(argv) + '\0').encode()
        open_observer = h['open']
        def proc_open(path, mode):
            if mode == 'rb' and path.endswith('/cmdline') and path[:-8] in proc:
                return io.BytesIO(proc[path[:-8]])
            return open_observer(path, mode)
        h['open'] = proc_open
        class ProcPath:
            def __getattr__(self, key):
                return getattr(os.path, key)

            def realpath(self, path):
                if path.endswith('/exe') and path[:-4] in proc:
                    return h['XRAY']
                return os.path.realpath(path)

        h['os'].path = ProcPath()
        h['xray_argv'] = self.xray_argv
        h['sc'] = lambda *args, **kw: h['command']('/usr/bin/systemctl', '--no-pager', *args, **kw)
        self.applied_bytes = self.physical(h['MAIN']).read_bytes()
        h['reattest_sample'](self.request, self.manifest)  # Control: unchanged normal observer accepts the fixture.

    def replace_main(self, content):
        path = self.h['MAIN']
        self.put(path + '.fixture-replacement', content, stat.S_IMODE(self.physical(path).stat().st_mode))
        self.physical(path + '.fixture-replacement').replace(self.physical(path))

    def reattest_main(self, expected=None):
        return self.call('reattest-main', appliedMain=self.h['digest'](self.applied_bytes if expected is None else expected))

    def assert_main_refused(self, expected=None, frame='DIRECT_MAIN_REATTEST_REFUSED\n'):
        before = self.image()
        self.assertEqual(self.reattest_main(expected), (70, '', frame))
        self.assertEqual(self.image(), before)

    def assert_main_accepted(self, *, tcp=None):
        h = self.h
        before = self.image()
        expected = copy.deepcopy(self.manifest)
        expected['currentApply']['files']['main'] = h['file_pin'](*h['apply_profile_read'](h['MAIN']))
        if tcp is not None:
            expected['currentApply']['tcp'] = tcp
        self.assertEqual(self.reattest_main(), (0, '{"ok":true,"backupId":"' + self.token + '"}\n', ''))
        self.assertEqual(h['read_manifest'](self.token)[2], expected)
        after = self.image()
        key = str(self.physical(self.manifest_path).relative_to(self.root))
        if expected != self.manifest:
            self.assertNotEqual(after[key][0], before[key][0])
            del before[key], after[key]
        self.assertEqual(before, after)

    def test_apply_network_check_does_not_read_settled_main_generation(self):
        self.settled_main_fixture()
        # The ordinary activation observer checks runtime and the handoff, not
        # the settled MAIN file generation used by the serial receipt checker.
        del self.request['nodeId']
        self.assertEqual(self.call('check-apply-network')[0], 0)
        self.replace_main(self.applied_bytes)
        self.assertNotEqual(self.manifest['currentApply']['files']['main'][1],
                            self.h['remove_generation'](self.h['MAIN']))
        before = self.image()
        self.assertEqual(self.call('check-apply-network')[0], 0)
        self.assertEqual(self.image(), before)

    def test_main_reattest_same_bytes_different_inode_then_verified_noop(self):
        self.settled_main_fixture()
        self.replace_main(self.applied_bytes)
        self.assertEqual(self.reattest(), (70, '', 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'))
        self.assert_main_accepted()
        self.manifest = self.h['read_manifest'](self.token)[2]
        self.assert_main_accepted()

    def test_main_reattest_different_predecessor_matches_canonical_digest(self):
        self.settled_main_fixture()
        # A separate publication before-image. Same listener/user inventory,
        # different route bytes. The wire digest is computed from these bytes,
        # not from a read of the replacement after it is installed.
        profile = json.loads(self.applied_bytes)
        profile['routing']['rules'][-1]['ruleTag'] += '-canonical'
        self.applied_bytes = self.h['encode'](profile) + b'\n'
        self.replace_main(self.applied_bytes)
        self.assert_main_accepted()

    def main_tcp_drift_fixture(self, *, bridge=False):
        self.settled_main_fixture(bridge=bridge)
        h, x = self.h, self.watch[0]
        profile = json.loads(self.applied_bytes)
        profile['inbounds'].append(dict(tag='fwd-hop-abcdef01', listen='0.0.0.0', port=28912, protocol='vless',
                                       settings=dict(clients=[{'id': 'bbd54a5d-e043-42f6-b0da-3f34de9b8b34'}])))
        self.applied_bytes = h['encode'](profile)
        self.replace_main(self.applied_bytes)
        pid = self.units[x]['MainPID']
        self.rows.append(('tcp', '*', 28912, [pid]))
        ctime = self.physical(h['MAIN']).stat().st_ctime_ns
        hz = os.sysconf('SC_CLK_TCK')
        self.starts[pid] = 10 * hz
        self.clock_reference = ctime + 10**9
        self.start_manager = [(ctime + 20_000_000) // 1000, 10_009_000]
        self.clock_elapsed = 10_980_000_000
        h['time'] = SimpleNamespace(monotonic=time.monotonic, time_ns=lambda: self.clock_reference,
                                    monotonic_ns=lambda: self.clock_elapsed, CLOCK_BOOTTIME=time.CLOCK_BOOTTIME,
                                    clock_gettime_ns=lambda _: self.clock_elapsed)
        observer = h['command']
        def clock_command(*args, **kwargs):
            if args == ('/usr/bin/busctl', '--no-pager', 'get-property', 'org.freedesktop.systemd1',
                        '/org/freedesktop/systemd1/unit/xray_2eservice', 'org.freedesktop.systemd1.Service',
                        'ExecMainStartTimestamp', 'ExecMainStartTimestampMonotonic'):
                return f't {self.start_manager[0]}\nt {self.start_manager[1]}\n'.encode()
            return observer(*args, **kwargs)
        h['command'] = clock_command
        readlink = h['os'].readlink
        def owner_exe(path, **kwargs):
            if path.startswith('/proc/') and path.endswith('/exe'):
                return h['XRAY'] if path == '/proc/22/exe' else '/usr/sbin/fixture'
            return readlink(path, **kwargs)
        h['os'].readlink = owner_exe
        tcp = h['apply_tcp_pin'](self.rows, self.units[x], self.units[h['B']])
        self.assertNotEqual(tcp, self.manifest['currentApply']['tcp'])
        return tcp

    def test_main_reattest_refreshes_stale_tcp_for_post_write_main_and_inactive_bridge(self):
        tcp = self.main_tcp_drift_fixture()
        before = self.image()
        self.assertEqual(self.reattest(), (70, '', 'DIRECT_RUNTIME_FOREIGN_CHANGE\n'))
        self.assertEqual(self.image(), before)
        self.assert_main_accepted(tcp=tcp)
        self.manifest = self.h['read_manifest'](self.token)[2]
        self.assert_main_accepted()  # Idempotent, manifest generation unchanged.

    def test_main_reattest_refuses_stale_tcp_for_process_older_than_file(self):
        self.main_tcp_drift_fixture()
        self.clock_elapsed += 10**9
        self.start_manager[0] -= 10**6
        self.assert_main_refused()
        # Same boot and process after a forward wall-clock step, not a restart.
        self.clock_reference += 2 * 10**9
        self.assert_main_refused()

    def test_main_reattest_refuses_unattributed_or_detached_bridge_listener(self):
        self.main_tcp_drift_fixture()
        for owners in (['22'], []):
            self.rows.append(('tcp', '127.0.0.1', 54443, owners))
            self.assert_main_refused()
            self.rows.pop()

    def test_main_reattest_refuses_process_root_alias_and_unproved_idle_bridge(self):
        self.main_tcp_drift_fixture()
        self.process_main = self.h['MAIN'] + '.alias'
        self.put(self.process_main, self.applied_bytes, 0o600)
        self.assert_main_refused()  # Same bytes through a different mount/inode.
        self.process_main = self.h['MAIN']
        self.units[self.h['B']]['ControlGroup'] = '/system.slice/' + self.h['B']
        self.assert_main_refused()

    def test_main_reattest_refresh_rechecks_tcp_at_staged_cas(self):
        self.main_tcp_drift_fixture()
        h = self.h
        generation = h['remove_generation'](self.manifest_path)
        cuts = []
        def fsync(fd):
            os.fsync(fd)
            if Path(os.readlink(f'/proc/self/fd/{fd}')).name.startswith('.direct-'):
                cuts.append(fd)
                self.rows.append(('tcp', '127.0.0.1', 54443, [self.units[self.watch[0]]['MainPID']]))
        h['os'].fsync = fsync
        before = self.image()
        self.assertEqual(self.reattest_main(), (75, '', ''))
        self.assertEqual(len(cuts), 1)
        self.assertEqual(self.image(), before)
        self.assertEqual(h['remove_generation'](self.manifest_path), generation)

    def test_main_reattest_refuses_stale_tcp_with_foreign_socket_owner(self):
        self.main_tcp_drift_fixture()
        proto, address, port, owners = self.rows[-1]
        for observed in (['23'], owners + ['23']):
            self.rows[-1] = (proto, address, port, observed)
            self.assert_main_refused()

    def test_main_reattest_rechecks_detached_bridge_at_staged_cas(self):
        self.main_tcp_drift_fixture()
        h = self.h
        before = self.image()
        def fsync(fd):
            os.fsync(fd)
            if Path(os.readlink(f'/proc/self/fd/{fd}')).name.startswith('.direct-'):
                self.rows.append(('tcp', '127.0.0.1', 54443, ['22']))
        h['os'].fsync = fsync
        self.assertEqual(self.reattest_main(), (75, '', ''))
        self.assertEqual(self.image(), before)

    def test_main_reattest_refuses_stale_tcp_with_active_bridge(self):
        self.main_tcp_drift_fixture(bridge=True)
        self.assert_main_refused(frame='DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE\n')

    def test_main_reattest_refuses_stale_tcp_without_publication_match(self):
        self.main_tcp_drift_fixture()
        self.assert_main_refused(self.applied_bytes + b'\n')

    def test_main_reattest_refuses_noncanonical_bytes_and_metadata(self):
        self.settled_main_fixture()
        self.replace_main(self.applied_bytes + b'\n')
        self.assert_main_refused()
        self.replace_main(self.applied_bytes)
        path = self.physical(self.h['MAIN'])
        path.chmod(0o644 if stat.S_IMODE(path.stat().st_mode) == 0o600 else 0o600)
        self.assert_main_refused()

    def test_main_reattest_refuses_original_epoch_bridge_net_and_tcp_drift(self):
        self.settled_main_fixture()
        h, (_, xl, ike, net) = self.h, self.watch
        self.replace_main(self.applied_bytes)
        epoch, units, rows = self.boot, copy.deepcopy(self.units), copy.deepcopy(self.rows)
        for name, field, value in ((xl, 'InvocationID', '5' * 32), (xl, 'MainPID', '32'),
                                   (ike, 'InvocationID', '5' * 32), (net, 'InvocationID', '5' * 32),
                                   (h['B'], 'InvocationID', '5' * 32)):
            with self.subTest(name=name, field=field):
                self.units = copy.deepcopy(units)
                previous = self.units[name][field]
                self.units[name][field] = value
                if field == 'MainPID':
                    self.units[name]['ModelCgroup'] = [value]
                    self.starts[value] = 302
                self.rows = [(p, a, port, [value] if field == 'MainPID' and owners == [previous] else owners)
                             for p, a, port, owners in rows]
                self.assert_main_refused()
        self.units, self.rows = units, rows
        self.boot = self.old_boot
        self.assert_main_refused()
        self.boot = epoch
        self.rows.append(('tcp', '127.0.0.1', 54443, ['22']))
        self.assert_main_refused(frame='DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE\n')
    def assert_main_neighbor_replacement_refused(self, path):
        self.settled_main_fixture()
        h = self.h
        record = h['read'](path)
        stage = path + '.fixture-next'
        self.put(stage, h['raw'](record), record['mode'])
        with self.physical(stage).open('rb') as fd:
            h['os'].fchown(fd.fileno(), record.get('uid', 0), record['gid'])
        self.physical(stage).replace(self.physical(path))
        self.assertEqual(h['read'](path), record)
        self.assert_main_refused()

    def test_main_reattest_refuses_replaced_bridge_unit(self):
        self.assert_main_neighbor_replacement_refused(self.h['SYSTEM'] + '/' + self.h['B'])

    def test_main_reattest_refuses_replaced_bridge_profile(self):
        self.assert_main_neighbor_replacement_refused(self.h['BRIDGE'])

    def test_main_reattest_refuses_replaced_net_unit(self):
        self.assert_main_neighbor_replacement_refused(self.h['NET'])

    def test_main_reattest_refuses_legacy_and_pending_state(self):
        self.settled_main_fixture()
        h = self.h
        settled = copy.deepcopy(self.manifest)
        for keys in (('currentApply',), ('runtime', 'boot'), ('runtime', 'pids'), ('currentApply', 'bridgeUnit'),
                     ('currentApply', 'files', 'bridge')):
            with self.subTest(keys=keys):
                self.manifest = copy.deepcopy(settled)
                target = self.manifest
                for key in keys[:-1]:
                    target = target[key]
                del target[keys[-1]]
                self.save_manifest()
                self.assert_main_refused()
        self.manifest = copy.deepcopy(settled)
        self.manifest['runtime']['invocations'].pop()
        self.manifest['runtime']['pids'].pop()
        self.save_manifest()
        self.assert_main_refused()
        self.manifest = settled
        self.save_manifest()
        for path in (h['VAULT'] + '/' + h['FOREIGN_PENDING'], h['VAULT'] + '/' + h['PACKAGE_PENDING'],
                     h['VAULT'] + '/.direct-foreign', str(Path(self.manifest_path).with_name('remove-attempt.json')),
                     str(Path(self.manifest_path).with_name('.direct-foreign')), h['BRIDGE'] + '.rebuild-orphan.json'):
            with self.subTest(path=path):
                self.put(path, b'fixture pending\n', 0o600)
                self.assert_main_refused()
                self.physical(path).unlink()

    def test_main_reattest_rechecks_files_at_staged_cas(self):
        self.settled_main_fixture()
        h = self.h
        self.replace_main(self.applied_bytes)
        self.assertEqual(h['read_manifest'](self.token)[2], self.manifest)
        generation = h['remove_generation'](self.manifest_path)
        syncs = []
        def fsync(fd):
            os.fsync(fd)
            if Path(os.readlink(f'/proc/self/fd/{fd}')).name.startswith('.direct-'):
                syncs.append(fd)
                self.replace_main(self.applied_bytes)
        h['os'].fsync = fsync
        self.assertEqual(self.reattest_main(), (75, '', ''))
        self.assertEqual(len(syncs), 1)
        self.assertEqual(h['remove_generation'](self.manifest_path), generation)
        self.assertEqual(os.listdir(self.physical(str(Path(self.manifest_path).parent))), ['manifest.json'])

    def test_main_reattest_final_stage_check_uses_original_deadline(self):
        self.settled_main_fixture()
        h = self.h
        self.replace_main(self.applied_bytes)
        before = self.image()
        now, end = time.monotonic(), h['DEADLINE']
        h['time'] = SimpleNamespace(monotonic=lambda: now)
        original_stat = h['os'].stat
        checked = []
        def check(path, **kw):
            nonlocal now
            result = original_stat(path, **kw)
            if path.startswith('.direct-') and kw.get('dir_fd') is not None:
                now = end  # Successful final stage observation returns exactly at the original deadline.
                checked.append(path)
            return result
        h['os'].stat = check
        self.assertEqual(self.reattest_main(), (75, '', ''))
        self.assertEqual(len(checked), 1)
        self.assertEqual(self.image(), before)

    def test_main_reattest_lost_durability_ack_is_unknown(self):
        tcp = self.main_tcp_drift_fixture()
        h = self.h
        parent = self.physical(str(Path(self.manifest_path).parent)).resolve()
        def fsync(fd):
            if Path(os.readlink(f'/proc/self/fd/{fd}')) == parent:
                raise OSError('fixture lost directory sync acknowledgement')
            os.fsync(fd)
        h['os'].fsync = fsync
        self.assertEqual(self.reattest_main(), (75, '', ''))
        written = h['read_manifest'](self.token)[2]
        self.assertEqual(written['currentApply']['files']['main'], h['file_pin'](*h['apply_profile_read'](h['MAIN'])))
        self.assertEqual(written['currentApply']['tcp'], tcp)

    def test_main_reattest_exact_parser_and_original_deadline(self):
        h = self.h
        frame = {**self.request, 'action': 'reattest-main', 'appliedMain': 'e' * 64}
        wire = json.dumps(frame).encode()
        refused = (70, '', 'DIRECT_MAIN_REATTEST_REFUSED\n')
        before = self.image()
        for raw in (wire[:-1] + b', "appliedMain":"' + b'e' * 64 + b'"}', wire + b' ' * 1024,
                    json.dumps({**frame, 'foreignCleanup': {}}).encode(), json.dumps({**frame, 'appliedMain': True}).encode()):
            self.assertEqual(self.call('reattest-main', wire=raw), refused)
        h['DEADLINE'] = time.monotonic()
        self.assertEqual(self.call('reattest-main', wire=wire), (75, '', ''))
        self.assertEqual(self.image(), before)


if __name__ == '__main__':
    unittest.main()
