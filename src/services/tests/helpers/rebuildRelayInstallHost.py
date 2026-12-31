"""Local SSH endpoint for DIRECT install and removal. Never calls host commands."""
import argparse
import base64
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path

import re
import runpy
import shlex
import stat
from subprocess import CompletedProcess, run as native_child
import sys
import tempfile
from types import SimpleNamespace
from typing import Any
import zlib

parser = argparse.ArgumentParser()
parser.add_argument('root', type=Path)
parser.add_argument('scenario')
parser.add_argument('--sshd', action='store_true')
args = parser.parse_args()
root, scenario = args.root, args.scenario
sshd = args.sshd
native_network = sshd and not json.loads(Path('/fixture/scope.json').read_bytes())['modeledNetwork']
if sshd:
    assert root == Path('/tmp/account-relay') and (root / 'manager.json').is_file()
    command_line = shlex.split(os.environ['SSH_ORIGINAL_COMMAND'])
else:
    command_line = shlex.split(json.loads(sys.stdin.buffer.readline()))
bundle = json.loads(Path(__file__).resolve().parents[2].joinpath('rebuildRelayDirectPayload.json').read_bytes())
size = bundle['directSize']
payload = sys.stdin.buffer.read(size + 2**20 + 1)
assert len(payload) <= size + 2**20
wire = payload
loader = re.fullmatch(r'exec\(__import__\("zlib"\)\.decompress\(__import__\("base64"\)\.b64decode\("([A-Za-z0-9+/]+={0,2})"\)\)\)', command_line[-1])
if loader:
    digest = bundle['sha256']
    script = zlib.decompress(base64.b64decode(loader[1], validate=True))
    assert script.startswith(b'import hashlib,lzma,os,re,select,sys,time,types\ndef _c3_take(n,h):\n')
    assert f'\n _c3_packed=_c3_take({size},"{digest}")\n'.encode() in script
    assert len(payload) > size and hashlib.sha256(payload[:size]).hexdigest() == digest
    wire = payload[size:]
    assert wire.startswith(b'{')
    # The actual loader uses os.read(0) on the packed stream. Rewind with a
    # real descriptor, not TextIO, and hand the verified JSON to main below.
    with tempfile.TemporaryFile(dir='/tmp' if sshd else None) as replay:
        replay.write(payload)
        replay.seek(0)
        os.dup2(replay.fileno(), 0)
request = json.loads(wire)
timeout = {'session-count': ['1s', '9s'], 'prepare-packages': ['4s', '220s']}.get(request['action'], ['4s', '125s'])
assert command_line[:-1] == ['/usr/bin/timeout', '-k', *timeout, '/usr/bin/python3', '-I', '-B', '-c']
state_path = root / 'manager.json'
s = json.loads(state_path.read_text())
network_fixture = runpy.run_path(str(Path(__file__).with_name('rebuildRelayNetworkFixture.py')))
lifecycle_native = runpy.run_path(str(Path(__file__).with_name('rebuildJoinedAccountNative.py'))) if sshd else None
h: dict[str, Any] = {'__name__': 'direct_fixture'}
package_stock = scenario.startswith('package-stock-')
native_stock = scenario.startswith('native-stock-') or package_stock

def no_host_dispatch(event, args):
    if sshd:
        # Only this fixture's direct native command wrapper may spawn a child.
        if event == 'subprocess.Popen' and native_dispatch[0] is not None and list(args[1]) == native_dispatch[0]:
            return
        if event == 'socket.__new__' and native_dispatch[0] == ['fixture-xray'] and args[1:3] == (1, 1):
            return
        if event == 'socket.connect' and native_dispatch[0] == ['fixture-xray'] and args[1] == '/tmp/account-native.sock':
            return
    if event in {'subprocess.Popen', 'os.system', 'os.posix_spawn', 'os.exec', 'os.fork'} or event.startswith('socket.'):
        s.setdefault('faults', []).append(event)
        raise AssertionError('non-modeled host dispatch')
    if native_stock and event == 'open':
        path, _, flags = args
        if (isinstance(path, (str, bytes)) and flags & os.O_CREAT
                and os.fsdecode(path).endswith('/etc/systemd/system/xl2tpd.service')):
            exclusive = os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW
            if (path != str(backing(XL_NATIVE)) or flags & exclusive != exclusive or request['action'] != 'install'):
                s.setdefault('faults', []).append('unscoped native create')
                raise AssertionError('native create must be exclusive, mapped and reserved')
            assert_host_lock()
            s.setdefault('nativeCreates', []).append(request['action'])

native_dispatch: list[list[str] | None] = [None]
sys.addaudithook(no_host_dispatch)
exec(compile(command_line[-1], '<DIRECT command>', 'exec'), h)
if s.get('syntheticSwan'):
    assert scenario.startswith('ppp-')
    # Only substitute the unrelated package-data pin. The real settings
    # validator and all install/remove generation checks still run.
    pin = {'strongswan.conf': [0o644, 0, h['digest'](b'# synthetic defaults\n')]}
    h['STOCK_SWAN_SHA'] = h['digest'](h['encode'](pin))
# Seed pre-fix Install through the existing fixture, not by adopting the live
# generation under test. Apply/Remove run the candidate without this override.
if s.get('legacyNetwork') and request['action'] in ('prepare', 'check', 'install', 'verify') and 'network_unit' in h:
    render = h['network_unit']
    h['network_unit'] = lambda d, sidecar, *, legacy=False: render(d, sidecar, legacy=True)
XL, IKE, X, B, NET = (h[k] for k in ('XL', 'IKE', 'X', 'B', 'NET_UNIT'))
MAIN, BRIDGE, SYSTEM = (h[k] for k in ('MAIN', 'BRIDGE', 'SYSTEM'))
STOCK_UID = 65534
XRAY_PATHS = {X: MAIN, B: BRIDGE}
XL_INIT = '/etc/init.d/xl2tpd'
XL_DEFAULT = '/etc/default/xl2tpd'
SYSV_GENERATOR = '/usr/lib/systemd/system-generators/systemd-sysv-generator'
XL_GENERATED = '/run/systemd/generator.late/xl2tpd.service'
XL_NATIVE = '/etc/systemd/system/xl2tpd.service'
XL_ALIAS = 'l2tpd.service'
XL_CONFFILES = (' /etc/default/xl2tpd fadc31f26078d8c3fb033d7d4516500b\n'
                ' /etc/init.d/xl2tpd 65b9d6566a0eb3ba4078b72e08ab38a0\n'
                ' /etc/xl2tpd/xl2tpd.conf 3c7f48565aff98751a9ef2d734b56405\n')
STOCK_MANAGER_OPTIONS = ['--system', '--no-pager', '--no-ask-password', '--full']


def exec_property(path, argv):
    return (f'{{ path={path} ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] ; '
            'stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }')


def xray_path(pid):
    return next(p for n, p in XRAY_PATHS.items()
                if pid != '0' and s['units'][n]['MainPID'] == pid and n in s['running'])

def backing(path):
    assert str(path).startswith('/') and '..' not in Path(path).parts
    return root / str(path).lstrip('/')

def fake_stat(value, uid=0, gid=0):
    return SimpleNamespace(**{key: (uid if key == 'st_uid' else gid if key == 'st_gid' else getattr(value, key))
                              for key in dir(value) if key.startswith('st_')})


class LocalPath:
    def __getattr__(self, name):
        assert name in ('split', 'basename', 'dirname', 'join'), name
        return getattr(os.path, name)

    def lexists(self, path):
        return os.path.lexists(backing(path))

    def realpath(self, path):
        proc, pid, leaf = path.strip('/').split('/')
        assert (proc, leaf) == ('proc', 'exe')
        xray_path(pid)
        return h['XRAY']


class LocalOS:
    path = LocalPath()

    def __getattr__(self, name):
        assert name in ('O_RDONLY', 'O_NOFOLLOW', 'O_NONBLOCK', 'O_WRONLY', 'O_CREAT', 'O_EXCL', 'O_DIRECTORY',
                        'fdopen', 'listxattr', 'getxattr', 'setxattr', 'XATTR_CREATE', 'mkdir', 'rmdir', 'fsync', 'close', 'fchmod', 'link',
                        'replace', 'unlink', 'listdir', 'scandir', 'umask', 'major', 'minor', 'symlink', 'uname', 'getpid',
                        'get_blocking', 'set_blocking', 'write', 'sysconf'), name
        return getattr(os, name)

    def readlink(self, path, *, dir_fd=None):
        if path == '/proc/self/ns/user':
            return 'user:[4026532500]' if scenario == 'ppp-child-userns' else 'user:[4026531837]'
        return os.readlink(backing(path)) if dir_fd is None else os.readlink(path, dir_fd=dir_fd)

    def link(self, src, dst, **kwargs):
        if dst == '70-celerity-rebuild-l2tp.conf':
            assert_install_intent()
            if scenario == 'ppp-publish-race':
                backing('/etc/modules-load.d/' + dst).write_bytes(b'# foreign late arrival\n')
        os.link(src, dst, **kwargs)

    def open(self, path, flags, mode=0o777, *, dir_fd=None):
        # Project only the initial '/' descriptor. The real production
        # openat/nofollow traversal and file protocol run under this root.
        if dir_fd is None:
            assert path == '/' and flags & os.O_DIRECTORY
            return os.open(root, flags, mode)
        assert path not in ('', '.', '..') and '/' not in path
        parent = os.readlink('/proc/self/fd/' + str(dir_fd))
        assert parent == str(root) or parent.startswith(str(root) + '/')
        if (scenario == 'ppp-observers-mixed-release-race' and request['action'] == 'remove'
                and parent == str(backing('/etc/modules-load.d')) and path.startswith('.direct-') and flags & os.O_CREAT):
            assert_host_lock()
            live = backing(h['PPP_PATH'])
            replacement = live.with_suffix('.fixture')
            replacement.write_bytes(live.read_bytes())
            replacement.chmod(0o644)
            replacement.replace(live)
            s['moduleRaceInode'] = live.stat().st_ino
        return os.open(path, flags, mode, dir_fd=dir_fd)

    def geteuid(self):
        return 0

    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        if dir_fd is not None:
            return fake_stat(os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks))
        proc, pid = path.strip('/').split('/')
        assert proc == 'proc'
        xray_path(pid)
        return SimpleNamespace(st_uid=STOCK_UID, st_gid=STOCK_UID)

    def lstat(self, path):
        if sshd and s.get('nativeXray') and path == f"/proc/{s['nativeXray']['pid']}/root{MAIN}":
            return os.lstat(f"/proc/{s['nativeXray']['pid']}/root{backing(MAIN)}")
        if path == '/dev/ppp':
            if scenario in ('ppp-both', 'ppp-device-missing') and ('ppp_generic' not in s['modules'] or scenario == 'ppp-device-missing'):
                raise FileNotFoundError(path)
            return SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_rdev=os.makedev(108, 0))
        return os.lstat(backing(path))

    def fstat(self, fd):
        v = os.fstat(fd)
        # Only file ownership is projected. A newly made fixture directory can
        # reuse an unlinked profile inode on the next installation.
        return fake_stat(v) if stat.S_ISDIR(v.st_mode) else fake_stat(v, *s['owners'].get(str(v.st_ino), [0, 0]))

    def fchown(self, fd, uid, gid):
        assert os.readlink('/proc/self/fd/' + str(fd)).startswith(str(root) + '/')
        assert uid in (0, STOCK_UID) and gid in (0, STOCK_UID)
        if native_network:
            # The separate native pre-start process reads real file metadata.
            os.fchown(fd, uid, gid)
        s['owners'][str(os.fstat(fd).st_ino)] = [uid, gid]


OBSERVERS = ('inet_diag', 'tcp_diag', 'udp_diag', 'nfnetlink', 'nf_tables', 'xfrm_user')
OBSERVER_MIXED = scenario.startswith('ppp-observers-mixed')
BUILTIN_OBSERVERS = set(OBSERVERS) if scenario == 'ppp-observers-builtin' else {'tcp_diag'} if OBSERVER_MIXED else set()
MISSING_OBSERVERS = BUILTIN_OBSERVERS | ({'udp_diag', 'nf_tables', 'xfrm_user'} if OBSERVER_MIXED else
                                       {'xfrm_user'} if scenario.startswith(('ppp-network-observers', 'ppp-observer-')) else set())


def active_observers():
    if 'postBootRequests' in s:
        # Cold boot does not inherit the socket observer loaded in the old
        # boot. Only an explicit boot request brings tcp_diag back here.
        return (set(OBSERVERS) - {'tcp_diag'}) | set(s['postBootRequests']) | set(s['modules'])
    return (set(OBSERVERS) - MISSING_OBSERVERS) | set(s['modules'])


def observe_net(*names):
    assert set(names) <= active_observers() | BUILTIN_OBSERVERS, 'observer could implicitly load an absent module'
    if (set(names) & (MISSING_OBSERVERS - BUILTIN_OBSERVERS) and request['action'] == 'install'
            and s.get('moduleLoadToken') == request['backupId']):
        assert_install_intent()
        s.setdefault('reservedObservers', []).append(list(names))


def stock_open(path, mode='r'):
    if path == '/etc/machine-id' and s.get('cohort'):
        return backing(path).open(mode)
    if native_stock and path in ('/etc/os-release', '/usr/lib/os-release'):
        return backing(path).open(mode)
    if sshd and (x := s.get('nativeXray')) and s['units'][X]['MainPID'] == str(x['pid']):
        proc = f"/proc/{x['pid']}"
        if path == proc + '/stat' and mode == 'rb':
            return open(path, mode)
        if path == proc + '/cgroup' and mode == 'r':
            # The child is real; systemd/cgroup affiliation is modeled.
            assert os.path.samefile(proc + '/exe', '/usr/local/bin/xray')
            return io.StringIO('0::' + s['units'][X]['ControlGroup'] + '\n')
    modules = sorted(active_observers())
    facts = {'/etc/machine-id': s['machine'] + '\n', '/proc/devices': 'Character devices:\n' +
             ('108 ppp\n' if 'ppp_generic' in s['modules'] else '') + 'Block devices:\n',
             '/proc/net/dev': 'header\nheader\n eth0: 0\n',
             '/proc/net/udp': 'sl local_address rem_address st\n',
             '/proc/net/udp6': 'sl local_address remote_address st\n',
             '/proc/sys/kernel/random/boot_id': '12345678-1234-1234-1234-123456789abc\n' if package_stock else 'fixture-boot\n',
             '/proc/999/cgroup': '0::/system.slice/foreign.service\n',
             '/proc/modules': ''.join(f'{name} 4096 0 - Live 0x0\n' for name in modules),
             '/proc/cmdline': 'root=fixture' + ({'ppp-boot-blacklist': ' module_blacklist=l2tp_ppp', 'ppp-observer-boot-blacklist': ' modprobe.blacklist=xfrm-user'}.get(scenario, '')),
             '/proc/self/status': 'CapEff:\t0000000000010000\n',
             '/proc/sys/kernel/modules_disabled': '1\n' if scenario == 'ppp-disabled' else '0\n'}
    if s['units'][IKE]['ActiveState'] == 'active':
        facts[f"/proc/{s['charonPid']}/cgroup"] = '0::/system.slice/' + IKE + '\n'
    for name, config in XRAY_PATHS.items():
        if name in s['running']:
            facts[f"/proc/{s['units'][name]['MainPID']}/cmdline"] = '\0'.join((h['XRAY'], 'run', '-config', config, ''))
    assert path in facts, path
    return io.BytesIO(facts[path].encode()) if mode == 'rb' else io.StringIO(facts[path])


def reloaded():
    units = s['units']
    if native_stock and units[XL]['FragmentPath'] != XL_NATIVE:
        assert request['action'] == 'install' and s['effects'] == [['daemon-reload']]
        assert units[XL]['ActiveState'] == 'inactive' and units[IKE]['ActiveState'] == 'inactive'
        unitfile = backing(XL_NATIVE)
        assert stat.S_IMODE(unitfile.stat().st_mode) == 0o644
        assert hashlib.sha256(unitfile.read_bytes()).hexdigest() == h['NATIVE_XL_SHA']
        assert s['running'][X] == json.loads(backing(MAIN).read_bytes())
        assert not any(backing(path).exists() for path in (h['DROP'], h['NET'], h['NFT_FILE']))
        # PID 1 would drop the shadowed generator output at its next reload.
        if units[XL]['FragmentPath'] == XL_GENERATED:
            backing(XL_GENERATED).unlink()
            backing(str(Path(XL_GENERATED).with_name(XL_ALIAS))).unlink()
        units[XL].update(LoadState='loaded', FragmentPath=XL_NATIVE, SourcePath='', UnitFileState='disabled',
                         Type='simple', KillMode='control-group', Restart='on-failure', RemainAfterExit='no',
                         ControlGroup='/system.slice/' + XL, RuntimeDirectory='xl2tpd', RuntimeDirectoryMode='0755',
                         ExecStart=exec_property('/usr/sbin/xl2tpd', '/usr/sbin/xl2tpd -D'), ExecStop='')
        s['nativeReload'] = {'action': request['action'], 'inode': unitfile.stat().st_ino}
        if scenario == 'native-stock-readback-failed':
            units[XL]['NeedDaemonReload'] = 'yes'
    if backing(h['NET']).exists():
        net = backing(h['NET']).read_text()
        legacy = f'Requires={X}\n' in net
        assert legacy != (f'Wants={X}\n' in net) and 'Type=oneshot\n' in net
        commands = [line.removeprefix('ExecStart=') for line in net.splitlines() if line.startswith('ExecStart=')]
        # systemctl show emits one property row per command on the real relay.
        records = [f'{{ path={cmd.split()[0]} ; argv[]={cmd} ; ignore_errors=no ; '
                   'start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0 }' for cmd in commands]
        pre = next((line.removeprefix('ExecStartPre=') for line in net.splitlines() if line.startswith('ExecStartPre=')), '')
        units[NET].update(LoadState='loaded', FragmentPath=h['NET'], UnitFileState='static',
                          Type='oneshot', Requires=X if legacy else '', Wants='' if legacy else X,
                          After=next(line.removeprefix('After=') for line in net.splitlines() if line.startswith('After=')),
                          RequiredBy=XL, ExecStart=records, ExecStartPre=f'{{ path={pre.split()[0]} ; argv[]={pre} ; ignore_errors=no ; }}' if pre else '')
        units[X]['RequiredBy'] = NET if legacy else ''
        units[IKE]['RequiredBy'] = XL
    else:
        units[NET] = dict(s['original'][NET])
        units[X]['RequiredBy'] = units[IKE]['RequiredBy'] = ''
    units[XL]['DropInPaths'] = h['DROP'] if backing(h['DROP']).is_file() else ''
    units[XL]['Requires'] = NET + ' ' + IKE if units[XL]['DropInPaths'] else ''
    units[XL]['After'] = units[XL]['Requires']
    units[XL]['UnitFileState'] = 'enabled' if backing(h['XL_BOOT']).is_symlink() else 'disabled'
    if native_network and 'account_guard_path' in h:
        path = h['account_guard_path']()
        base = s['original'][X]
        s.pop('accountGuardArgv', None)
        units[X].update({k: base.get(k, '') for k in ('After', 'DropInPaths', 'ExecStartPre')})
        if backing(path).exists():
            unit_section, order, service_section, start_pre = backing(path).read_text().splitlines()
            assert (unit_section, order, service_section) == ('[Unit]', 'After=nftables.service', '[Service]')
            assert start_pre.startswith('ExecStartPre=+') and not units[X]['ExecStartPre']
            argv = shlex.split(start_pre.removeprefix('ExecStartPre=+'))
            assert argv[:5] == ['/usr/bin/python3', '-I', '-B', '-S', '-c'] and argv[-1] == path
            units[X].update(After=' '.join(filter(None, (units[X]['After'], 'nftables.service'))),
                            DropInPaths=' '.join(filter(None, (units[X]['DropInPaths'], path))),
                            ExecStartPre=exec_property(argv[0], ' '.join(argv)))
            s['accountGuardArgv'] = argv


def stop(name):
    s['units'][name].update(ActiveState='inactive', SubState='dead', MainPID='0', InvocationID='')
    s['running'].pop(name, None)
    if name == IKE:
        s['ikeConnection'] = False


def start(name):
    info = s['units'][name]
    assert info['LoadState'] == 'loaded'
    s['nextPid'] += 1
    pid = s['nextPid']
    info.update(ActiveState='active', SubState='exited' if name == NET else 'running',
                MainPID='0' if name == NET else str(pid), InvocationID=f'{pid:032x}')
    if name in XRAY_PATHS:
        s['running'][name] = json.loads(backing(XRAY_PATHS[name]).read_bytes())
        if sshd and name == X:
            native_dispatch[0] = ['fixture-xray']
            try:
                assert lifecycle_native is not None
                s['nativeXray'] = lifecycle_native['call']('restart')
                info['MainPID'] = str(s['nativeXray']['pid'])
            finally:
                native_dispatch[0] = None
    elif name == IKE:
        s['nextPid'] += 1
        s['charonPid'] = str(s['nextPid'])
        s['ikeConnection'] = backing(h['NAMES']['ike']).exists()


def sockets():
    result = list(s['foreign']['sockets'])
    for n, profile in s['running'].items():
        info = s['units'][n]
        assert info['ActiveState'] == 'active'
        for inbound in profile['inbounds']:
            protocols = ['tcp', 'udp'] if inbound['protocol'] == 'socks' or inbound['tag'].startswith('relay-l2tp-') else ['tcp']
            address = inbound.get('listen', '0.0.0.0')
            if scenario == 'transit-loopback-listener' and inbound['tag'] == 'rebuild-rp-conn-eeeeeeee':
                address = '127.0.0.1'
            result.extend((proto, address, inbound['port'], info['MainPID']) for proto in protocols)
    if s['units'][IKE]['ActiveState'] == 'active':
        result.extend(('udp', '0.0.0.0', port, s['charonPid']) for port in (500, 4500))
    if s['units'][XL]['ActiveState'] == 'active' and scenario not in (
            'settled', 'sidecar-refusal', 'ppp-network-observers-rollback', 'ppp-observers-mixed-rollback'):
        result.append(('udp', '0.0.0.0', 1701, s['units'][XL]['MainPID']))
    return result


def assert_host_lock():
    fd = os.open(backing(SYSTEM), os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return  # production holds a distinct, exclusive lock for this inode
        raise AssertionError('mutation outside host lock')
    finally:
        os.close(fd)


def assert_install_intent():
    assert request['action'] == 'install'
    manifest = json.loads(backing(h['manifest_path'](request['backupId'])).read_bytes())
    assert manifest['phase'] == 'applying' and manifest['machineId'] == request['machineId']
    assert h['digest'](h['encode'](manifest['before'])) == request['baseline']
    assert_host_lock()


def stock_unit_properties(name):
    assert name in {XL, XL_ALIAS}
    xl = s['units'][XL]
    generated = xl['FragmentPath'] == XL_GENERATED
    info = dict(Id=name, Names=name, LoadState='not-found', UnitFileState='', FragmentPath='', SourcePath='',
                ActiveState='inactive', SubState='dead', MainPID='0', ControlPID='0', Job='', NeedDaemonReload='no',
                Transient='no', DropInPaths='', TriggeredBy='', Environment='', RootDirectory='', RootImage='',
                User='', Group='', Type='simple', KillMode='control-group', Restart='no', RemainAfterExit='no',
                RuntimeDirectory='', RuntimeDirectoryMode='0755')
    if generated or name == XL:
        info.update({key: value for key, value in xl.items() if key in info})
    if generated:
        info.update(Id=XL, Names=XL_ALIAS + ' ' + XL,
                    ExecStart=exec_property(XL_INIT, XL_INIT + ' start'), ExecStop=exec_property(XL_INIT, XL_INIT + ' stop'))
    elif name == XL and xl['FragmentPath'] == XL_NATIVE:
        info['ExecStart'] = xl['ExecStart']
    return info


def native_run(argv, data=None):
    assert sshd and native_dispatch[0] is None
    native_dispatch[0] = list(argv)
    try:
        return native_child(argv, input=data, capture_output=True, timeout=6, cwd='/',
                            env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C', 'XRAY_LOCATION_ASSET': '/assets'})
    finally:
        native_dispatch[0] = None


def native_account_guard(argv):
    assert native_network and argv == s['accountGuardArgv']
    assert_host_lock()
    # Same inode/flock, exact unit argv, fixture-only mount aliases. The
    # startup guard should only observe live policy while Apply owns the lock.
    mounts = [(str(backing(p)), p) for p in (SYSTEM, h['VAULT'], h['NFT_DIR'], str(Path(MAIN).parent))]
    mounts += [(p, p) for p in ('/etc/machine-id', '/etc/protocols')]
    witness_dir = h['NETWORK_RUN']
    if Path(witness_dir).exists():
        mounts.append((witness_dir, witness_dir))
    # Host /usr's owner is unmapped here. Build namespace-owned ancestors
    # and bind only the runtime leaves, without changing any host metadata.
    runtime = [(p, p) for p in ('/usr/bin', '/usr/sbin', '/usr/lib', '/usr/lib64')]
    launch = ['/usr/bin/bwrap', '--die-with-parent', '--chdir', '/',
              '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev',
              *(part for src, dst in runtime + mounts for part in ('--ro-bind', src, dst)),
              '--cap-add', 'CAP_NET_ADMIN', '--']
    return native_run([*launch, *argv])


def run(argv, **kwargs):
    prog, *v = argv
    def reply(value: bytes | str = b'', code=0):
        return SimpleNamespace(returncode=code, stdout=value if isinstance(value, bytes) else value.encode(), stderr=b'')
    def js(value):
        return reply(json.dumps(value))
    if sshd and prog == '/usr/bin/busctl' and v == ['--no-pager', 'get-property', 'org.freedesktop.systemd1',
            '/org/freedesktop/systemd1/unit/xray_2eservice', 'org.freedesktop.systemd1.Service',
            'ExecMainStartTimestamp', 'ExecMainStartTimestampMonotonic']:
        x = s['nativeXray']
        assert str(x['pid']) == s['units'][X]['MainPID']
        return reply(f"t {x['launchRealtimeUs']}\nt {x['launchMonotonicUs']}\n")
    if native_stock and prog == '/usr/bin/dpkg-divert':
        assert v in (['--truename', XL_INIT], ['--truename', XL_DEFAULT], ['--truename', SYSV_GENERATOR])
        return reply(v[1] + '\n')
    if prog == '/usr/bin/systemd-detect-virt':
        if v == ['--container']:
            if scenario == 'ppp-container-ready':
                return reply('systemd-nspawn\n', 0)
            return reply('lxc\n', 0) if scenario == 'ppp-container' else reply('none\n', 1)
        assert v == ['--chroot']
        return reply(code=1)
    if prog == '/usr/sbin/modprobe':
        if v == ['--showconfig']:
            return reply({'ppp-blacklist': 'blacklist l2tp-ppp\n', 'ppp-dependency-blacklist': 'blacklist l2tp_core\n',
                          'ppp-install-hook': 'install l2tp_ppp /bin/false\n',
                          'ppp-observer-blacklist': 'blacklist xfrm-user\n',
                          'ppp-observer-blacklist-missing-packages': 'blacklist xfrm-user\n',
                          'ppp-resident-observer-blacklist': 'blacklist tcp-diag\n',
                          'ppp-observer-dependency-blacklist': 'blacklist xfrm-algo\n'}.get(scenario, 'blacklist unrelated\n'))
        if v[:2] == ['--show-depends', '--']:
            assert len(v) == 3 and v[2] in OBSERVERS
            if v[2] in BUILTIN_OBSERVERS:
                return reply(f'builtin {v[2]}\n')
            extra = 'insmod /lib/modules/fixture/kernel/xfrm-algo.ko\n' if v[2] == 'xfrm_user' else ''
            return reply(extra + f'insmod /lib/modules/fixture/kernel/{v[2]}.ko\n')
        if v[:3] == ['--show-depends', '--use-blacklist', '--']:
            assert v[3:] in (['ppp_generic'], ['l2tp_ppp'])
            modules = ['slhc', 'ppp_generic'] if v[3] == 'ppp_generic' else ['l2tp_core', 'ppp_generic', 'l2tp_ppp']
            return reply(''.join(f'insmod /lib/modules/fixture/kernel/{name}.ko\n' for name in modules))
        assert request['action'] == 'install' and v[:2] == ['--use-blacklist', '--'] and len(v) == 3
        assert v[2] in {'ppp_generic', 'l2tp_ppp'} | (MISSING_OBSERVERS - BUILTIN_OBSERVERS) and v[2] not in s['modules']
        assert_install_intent()
        s.setdefault('moduleLoads', []).append(v[2])
        if scenario == 'ppp-load-timeout':
            raise h['subprocess'].TimeoutExpired(argv, 1)
        if scenario == 'ppp-load-failure':
            return reply(code=1)
        if scenario != 'ppp-no-readback':
            s['modules'].append(v[2])
            s['moduleLoadToken'] = request['backupId']
        return reply()
    if prog == '/usr/bin/systemctl':
        stock_ctl = v[:len(STOCK_MANAGER_OPTIONS)] == STOCK_MANAGER_OPTIONS
        if stock_ctl:
            assert native_stock
            v = v[len(STOCK_MANAGER_OPTIONS):]
            s.setdefault('stockManagerCalls', []).append([request['action'], v])
            if v == ['show', '--all', '--property=UnitPath']:
                return reply('UnitPath=/etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system '
                             '/usr/lib/systemd/system /run/systemd/generator.late\n')
        else:
            assert v.pop(0) == '--no-pager'
        action, *rest = v
        if action == 'show':
            assert len(rest) == 3 and rest[0] == '--all' and rest[1].startswith('--property=')
            if rest[2] == 'systemd-modules-load.service':
                mask = scenario == 'ppp-service-mask'
                info = dict(LoadState='masked' if mask else 'loaded', UnitFileState='masked' if mask else 'static',
                            ActiveState='inactive', NeedDaemonReload='no',
                            FragmentPath='/usr/lib/systemd/system/systemd-modules-load.service')
            elif native_stock and rest[2] in (XL, XL_ALIAS) and (stock_ctl or s['units'][XL]['LoadState'] != 'loaded'
                                                                  or s['units'][XL]['FragmentPath'] == XL_GENERATED):
                info = stock_unit_properties(rest[2])
            elif rest[2] in h.get('FRESH_VPN_UNITS', ()) and rest[2] not in s['units']:
                info = {'LoadState': 'not-found', 'ActiveState': 'inactive'}
            else:
                info = s['units'][rest[2]]
            rows = []
            for k in rest[1].split('=', 1)[1].split(','):
                if stock_ctl and k not in info:
                    # systemctl 257 omits these empty struct-array properties.
                    assert k in {'ExecCondition', 'ExecStartPre', 'ExecStart', 'ExecStartPost', 'ExecReload',
                                 'ExecStop', 'ExecStopPost', 'EnvironmentFiles'}
                    continue
                value = info.get(k, '')
                if native_network and rest[2] == X and k == 'ExecStart':
                    argv = f'{h["XRAY"]} run -config {MAIN}'
                    if value == f'{{ path={h["XRAY"]} ; argv[]={argv} ; }}':
                        value = exec_property(h['XRAY'], argv)
                rows.extend(f'{k}={entry}\n' for entry in (value if isinstance(value, list) else [value]))
            if native_stock and rest[2] == XL and info.get('FragmentPath') == XL_NATIVE and not info.get('DropInPaths'):
                s.setdefault('nativeReadback', []).append(request['action'])
            return reply(''.join(rows), 1 if info['LoadState'] == 'not-found' else 0)
        if action == 'list-jobs':
            assert rest == ['--no-legend', '--plain']
            return reply()
        if action == 'show-environment':
            assert not rest
            return reply(s['managerEnvironment'])
        if native_stock:
            assert request['action'] in ('install', 'remove')
            assert not stock_ctl or v == ['daemon-reload']
            assert_host_lock()
            if v == ['start', XL]:
                assert 'install' in s.get('nativeReadback', [])
        s['effects'].append(v)
        if v == ['daemon-reload']:
            if request['action'] == 'prepare-apply-network' and s.get('failApplyReload'):
                return reply(code=1)
            reloaded()
        elif action == 'restart' and len(rest) == 1 and rest[0] in (X, B, IKE):
            if native_network and rest == [X] and (argv := s.get('accountGuardArgv')):
                pre = native_account_guard(argv)
                s.setdefault('accountGuardWaits', []).append(pre.returncode)
                if pre.returncode != 0 or pre.stdout or pre.stderr:
                    return reply(code=1)
            if rest == [X] and s['units'][NET]['ActiveState'] == 'active' and X in s['units'][NET]['Requires'].split():
                stop(XL)
                stop(NET)
                s.pop('ppp', None)
            start(rest[0])
        elif action == 'start' and rest in ([NET], [XL]):
            assert request['action'] == 'install'
            assert s['units'][NET]['LoadState'] == 'loaded' and s['units'][X]['ActiveState'] == 'active'
            assert set(s['units'][XL]['Requires'].split()) == {NET, IKE}
            d = request['network']
            token = request['backupId']
            nft_bytes = backing(h['NFT_FILE']).read_bytes()
            assert h['nft_marker'](nft_bytes, token)
            kind = h['network_kind'](h['read'](h['NET']), d, 'bridge' in request['files'], token, h['digest'](nft_bytes))
            if rest == [NET] or kind != 'pinned':
                assert (rest == [NET]) == (kind == 'pinned')
                assert not s['rule'] and not s['route'] and s['nft'] is None
                if native_network:
                    # Run the emitted NET start command with the exact
                    # product-owned policy path mounted in this namespace.
                    starts = [shlex.split(line.removeprefix('ExecStart=')) for line in backing(h['NET']).read_text().splitlines()
                              if line.startswith('ExecStart=')]
                    assert kind == 'pinned' and len(starts) == 1 and starts[0][:3] == ['/usr/bin/python3', '-I', '-B']
                    child = native_run(starts[0])
                    s['netBoot'] = {'exit': child.returncode}
                    if child.returncode:
                        # Diagnostic only: do not change bytes supplied to any
                        # native observer, and do not persist raw table comments.
                        observed = native_run(['/usr/sbin/nft', '-j', '-s', '-a', 'list', 'table', 'inet', h['TABLE']])
                        if not observed.returncode:
                            rows = json.loads(observed.stdout)['nftables']
                            l4 = [m.get('right') for row in rows for expr in row.get('rule', {}).get('expr', [])
                                  if (m := expr.get('match', {})).get('left') == {'meta': {'key': 'l4proto'}}]
                            s['netBoot']['numericL4Proto'] = l4 == [{'set': [6, 17]}] * 2
                    assert child.returncode == 0 and not child.stderr, s['netBoot']
                s['rule'] = dict(priority=h['PRIORITY'], src=d['clientCidr'], table=str(d['routeTable']), fwmark=hex(d['fwmark']))
                s['route'] = dict(type='local', dst='default', dev='lo', table=str(d['routeTable']), scope='254')
                s['nft'] = token
                start(NET)
            if rest == [NET]:
                return reply()
            assert s['units'][NET]['ActiveState'] == 'active' and s['nft'] == token
            if s['units'][IKE]['ActiveState'] != 'active':
                start(IKE)
            if scenario == 'unacknowledged-start':
                s['units'][XL].update(ActiveState='failed', SubState='failed')
                return reply(code=1)
            start(XL)
        elif action == 'start' and rest == [IKE]:
            start(IKE)
        elif action in ('stop', 'reset-failed') and len(rest) == 1 and rest[0] in (XL, IKE, NET):
            stop(rest[0])
        else:
            raise AssertionError('unexpected manager mutation: ' + action)
        return reply()
    if prog == '/usr/bin/dpkg-query':
        if len(v) == 3 and v[:2] == ['-W', r'-f=${Status}\n${Conffiles}']:
            if package_stock and v[2] not in packages.installed:
                return reply('', 1)
            if v[2] == 'strongswan-starter':
                data = s['starterMd5']
                return reply('install ok installed\n' + ''.join(f' {path} {value}\n' for path, value in data.items()))
            assert v[2] == 'xl2tpd'
            return reply('install ok installed\n' + (package_stock_conffiles() if package_stock else
                         ' /etc/xl2tpd/xl2tpd.conf ' + s['lnsMd5'] + '\n'))
        if native_stock:
            if v == ['-S', SYSV_GENERATOR]:
                assert backing(SYSV_GENERATOR).is_file()
                return reply(f'systemd: {SYSV_GENERATOR}\n')
            if v in (['-S', XL_INIT], ['-S', XL_DEFAULT]):
                return reply(f'xl2tpd: {v[1]}\n')
            if v in (['-W', r'-f=${binary:Package}\t${Status}\t${Architecture}\t${Version}\n${Conffiles}\n', 'xl2tpd'],
                     ['-W', r'-f=${Version}\n${Architecture}\n${Conffiles}', 'xl2tpd'],
                     ['-W', '-f=${Conffiles}', 'xl2tpd']):
                heading = {r'-f=${Version}\n${Architecture}\n${Conffiles}': '1.3.18-1+b1\namd64\n',
                           '-f=${Conffiles}': ''}.get(v[1], 'xl2tpd\tinstall ok installed\tamd64\t1.3.18-1+b1\n')
                return reply(heading + (package_stock_conffiles() if package_stock else XL_CONFFILES))
        assert len(v) == 3 and v[0] == '-W'
        if v[1] == '-f=${Conffiles}':
            assert v[2:] == ['xl2tpd']
            return reply(' /etc/xl2tpd/xl2tpd.conf ' + s['lnsMd5'] + '\n')
        assert v[1] == '-f=${db:Status-Abbrev}' and v[2] in s['packages']
        if scenario == 'fresh-stock-runtime':
            s.setdefault('packageChecks', []).append(v[2])
        missing = v[2] not in packages.installed if package_stock else v[2] in s.get('missingPackages', ())
        return reply('' if missing else 'ii ', int(missing))
    if prog == '/usr/bin/ps' and v == ['-ww', '-e', '-o', 'pid=', '-o', 'comm=']:
        return reply('1 systemd\n500 ps\n')
    if prog == '/usr/bin/ss' and v == ['-H', '-lntup']:
        observe_net('inet_diag', 'tcp_diag', 'udp_diag')
        return reply(''.join(f'{p} LISTEN 0 0 {a}:{n} *:* users:(("fixture",pid={pid},fd=3))\n' for p, a, n, pid in sockets()))
    if prog == '/usr/sbin/ip':
        if native_network and (v[:5] in (['-j', '-N', '-4', 'rule', 'show'], ['-j', '-N', '-4', 'route', 'show']) or
                     v[:3] in (['-4', 'rule', 'del'], ['-4', 'route', 'del'])):
            result = native_run(argv)
            if result.returncode == 0 and v[:3] == ['-4', 'rule', 'del']:
                s['rule'] = None
            if result.returncode == 0 and v[:3] == ['-4', 'route', 'del']:
                s['route'] = None
            return result
        if v == ['-j', '-details', 'link', 'show']:
            return js([{'ifname': 'lo', 'link_type': 'loopback'}])
        if v == ['-j', '-N', '-4', 'rule', 'show']:
            return js(s['stockRules'] + s['foreign']['rules'] + ([s['rule']] if s['rule'] else []))
        if v == ['-j', '-N', '-6', 'rule', 'show']:
            return js(s['rules6'])
        if v == ['-j', '-N', '-4', 'route', 'show', 'table', 'all']:
            return js(s['foreign']['routes'] + ([s['route']] if s['route'] else []))
        if v == ['-j', '-N', '-4', 'addr', 'show']:
            return js([dict(addr_info=[dict(local=s.get('address', '192.0.2.4'), prefixlen=24)])])
        if v in (['xfrm', 'policy', 'list'], ['xfrm', 'policy', 'list', 'nosock'], ['xfrm', 'state', 'list', 'nokeys']):
            observe_net('xfrm_user')
            return reply('foreign XFRM policy\n' if scenario == 'ppp-observers-mixed-conflict' else '')
        if v[:3] == ['-4', 'rule', 'del'] and s['rule']:
            r = s['rule']
            assert v == ['-4', 'rule', 'del', 'priority', str(r['priority']), 'from', r['src'],
                         'fwmark', str(int(r['fwmark'], 0)), 'table', r['table']]
            s['effects'].append(v)
            s['rule'] = None
            return reply()
        if v[:3] == ['-4', 'route', 'del'] and s['route']:
            assert v == ['-4', 'route', 'del', 'local', '0.0.0.0/0', 'dev', s['route']['dev'], 'table', s['route']['table']]
            s['effects'].append(v)
            s['route'] = None
            return reply()
    if prog == '/usr/sbin/nft':
        observe_net('nfnetlink', 'nf_tables')
        if native_network:
            result = native_run(argv, kwargs.get('input'))
            if result.returncode == 0 and v == ['delete', 'table', 'inet', h['TABLE']]:
                s['nft'] = None
            return result
        table = dict(table=dict(family='inet', name=h['TABLE'], comment=s['nft']))
        if v == ['-j', 'list', 'tables']:
            own = network_fixture['nft_rows'](request['network'], s['nft'])[1:2] if s['nft'] else []
            return js(dict(nftables=s['foreign']['tables'] + own))
        if v == ['-j', '-s', 'list', 'table', 'inet', h['TABLE']]:
            return js(dict(nftables=[table]))
        if v == ['-j', '-s', '-a', 'list', 'table', 'inet', h['TABLE']]:
            assert s['nft'] == request['backupId']
            return js(dict(nftables=network_fixture['nft_rows'](request['network'], s['nft'])))
        if v == ['-c', '-f', '-']:
            assert_install_intent()
            assert h['nft_marker'](kwargs['input'], request['backupId'])
            return reply()
        if v == ['delete', 'table', 'inet', h['TABLE']]:
            assert s['nft'] == request['backupId']
            s['nft'] = None
            s['effects'].append(v)
            return reply()
    if prog == '/usr/sbin/ipsec' and v == ['statusall']:
        assert s['units'][IKE]['ActiveState'] == 'active'
        connection = '  celerity-l2tp:  fixture-connection\n' if s['ikeConnection'] else ''
        return reply('Status of IKE charon daemon:\nConnections:\n' + connection
                     + 'Security Associations (0 up, 0 connecting):\n  none\n')
    if prog == h['XRAY'] and v[:2] == ['api', 'inbounduser']:
        assert len(v) == 4 and v[3].startswith('-tag=')
        profile = s['running'][X]
        api = next(i for i in profile['inbounds'] if i['tag'] == 'API_INBOUND')
        assert v[2] == f"--server=127.0.0.1:{api['port']}"
        tag = v[3][5:]
        s.setdefault('inboundUserCalls', []).append(tag)
        clients = next(i['settings']['clients'] for i in profile['inbounds'] if i['tag'] == tag)
        # Real Xray enumerates its email index, not its UUID index.
        clients = [a for a in clients if a.get('email')]
        if scenario == 'transit-missing-client' and tag == 'vless-in':
            return js({})
        if not clients and scenario == 'main':
            return js({})  # protobuf JSON omits empty repeated fields
        if scenario == 'user-rpc-error':
            return SimpleNamespace(returncode=0, stdout=b'{}', stderr=b'RPC failed\n')
        return js({'users': [{'email': a.get('email', ''), 'level': a.get('level', 0), 'account': {'_TypedMessage_': 'xray.proxy.vless.Account',
                           **{k: a[k] for k in ('id', 'flow', 'reverse') if k in a}}} for a in clients]})
    if prog == '/usr/bin/setpriv':
        assert v[:3] == ['--reuid=65534', '--regid=65534', '--init-groups']
        assert len(v) == 10 and v[3:9] == [h['XRAY'], 'run', '-test', '-format', 'json', '-config']
        assert v[-1] in ('stdin:', MAIN, BRIDGE)
        candidate = json.loads(kwargs['input'] if v[-1] == 'stdin:' else backing(v[-1]).read_bytes())
        assert isinstance(candidate['inbounds'], list)
        if sshd:
            return native_run([h['XRAY'], 'run', '-test', '-format', 'json', '-config', 'stdin:'], h['encode'](candidate))
        return reply()
    raise AssertionError('unexpected command: ' + repr(argv))


def modeled_run(argv, **kwargs):
    try:
        return run(argv, **kwargs)
    except h['subprocess'].TimeoutExpired:
        assert scenario == 'ppp-load-timeout' and list(argv) == ['/usr/sbin/modprobe', '--use-blacklist', '--', 'l2tp_ppp']
        raise
    except Exception as error:
        s.setdefault('faults', []).append([type(error).__name__, list(argv)])
        raise

def stock_runtime_command(*argv):
    # Only the I/O boundary is substituted: the JS-packed stock verifier and
    # ensure helper run unchanged with real ownership, bytes and file creation.
    assert native_stock
    result = modeled_run(argv)
    return CompletedProcess(argv, result.returncode, result.stdout.decode(), result.stderr.decode())


def modeled_open(path, mode='r'):
    try:
        return stock_open(path, mode)
    except AssertionError:
        s.setdefault('faults', []).append(['unmodeled observer', path])
        raise


def modeled_session_collection(query):
    # There are no real PPP processes or kernel PPP objects in the fixture.
    # Model collection, not the DIRECT dispatch/lock, CHAP validation, or
    # Remove's comparison against the receipt under the exclusive lock.
    assert request['action'] in ('session-count', 'remove')
    s.setdefault('censusCalls', []).append(request['action'])
    _, manifest, backup, _ = h['owned_installation'](query)
    _, _, rows = h['owned_chap'](h['read'](h['NAMES']['chap']), backup,
                                h['chap_expected'](query, h['read'](h['NAMES']['lns'])))
    xl = h['unit'](XL)
    assert xl['ActiveState'] == 'active' and xl['InvocationID'] == backup['runtime']['invocations'][1]
    count = s.get('activeSessions', 0)
    ipsec = h['ipsec_session_sample'](query)
    return {'activeSessions': count, 'activeIpsec': ipsec[0], 'census': h['digest'](h['encode']([
        'fixture-only-session-collection', query['nodeId'], query['machineId'], query['backupId'],
        h['digest'](h['raw'](manifest)), h['chap_rows_digest'](rows), xl['InvocationID'], count, ipsec,
    ]))}


def modeled_empty_revoke(request, blocked, chap, path, manifest, xl):
    # This two-root harness has no PPP kernel/pppd. Target selection and the
    # pidfd path are exercised independently by test_rebuild_relay_revoke.py.
    assert request['action'] == 'sync-chap' and not s.get('activeSessions')
    assert request['revokedLogin'] not in [u['login'] for u in blocked['currentUsers'] if u['enabled']]
    assert chap == h['read'](h['NAMES']['chap']) and manifest == h['read'](path, 2 * h['MAX_FILE'])
    assert h['unit'](XL) == xl
    return {'sessionsTerminated': 0, 'complete': True}


def model_package_timing(package_model):
    # Advance only the two host/model clocks; the packed guard and runner
    # still do their ordinary admission, writes, and readback.
    started = h['DEADLINE'] - 115
    now = started + 3
    package_model.time = h['time'] = SimpleNamespace(monotonic=lambda: now)
    child_status = h['bounded_status']
    apt_calls = []

    def timed_child(argv, end, maximum, *, may_write=False, progress=None):
        nonlocal now
        suffix = argv[7:] if argv[0] == '/usr/bin/env' and may_write else ()
        if suffix:
            assert end - now == 78, 'APT child ceiling was clipped'
            apt_calls.append(suffix[1])
        result = child_status(argv, end, maximum, may_write=may_write, progress=progress)
        now += 77.75 if suffix else 0.125
        return result

    def check():
        assert apt_calls == ['--error-on=any', '-y'] and 2 * 78 < now - started < 210

    h['bounded_status'] = timed_child
    return check

h.update(os=LocalOS(), open=modeled_open, NETWORK_RUN=str(root / 'run'),
         subprocess=SimpleNamespace(run=modeled_run, PIPE=-1, DEVNULL=-3, TimeoutExpired=h['subprocess'].TimeoutExpired))
check_package_timing = None
if package_stock:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import rebuildRelayInstallPackageModel as package_model
    sys.path.pop(0)
    packages = package_model.attach(root, s, scenario, h, request, assert_host_lock)

    if scenario == 'package-stock-empty-ok' and request['action'] == 'prepare-packages':
        check_package_timing = model_package_timing(package_model)

    def package_stock_conffiles():
        assert 'xl2tpd' in packages.installed
        return ''.join(f' {name} {definition[2]}\n' for name, definition in h['C3_STOCK_RUNTIME']['PACKAGE_FILES'].items()) + (
            f" /etc/xl2tpd/xl2tpd.conf {s['lnsMd5']}\n")
elif scenario == 'fresh-stock-runtime':
    # This legacy refusal fixture lacks a Debian package DB and never runs APT.
    h['stock_runtime_root'] = lambda: root
if native_stock and 'C3_STOCK_RUNTIME' in h:
    # No fallback to a locally loaded helper on the RED base.
    assert 'C3_STOCK_ENSURE' in h
    h['C3_STOCK_RUNTIME']['ROOT_OWNER'] = (os.getuid(), os.getgid())
    h.update(stock_runtime_root=lambda: root, stock_runtime_command=stock_runtime_command)
if s.get('cohort'):
    assert h['pwd'].getpwnam('nobody').pw_uid == h['grp'].getgrnam('nogroup').gr_gid == STOCK_UID
    assert h['pwd'].getpwuid(0).pw_dir == '/root'
    h['collect_session_census'] = modeled_session_collection
    h['revoke_ppp'] = modeled_empty_revoke
else:
    h.update(pwd=SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=STOCK_UID, pw_gid=STOCK_UID)),
             grp=SimpleNamespace(getgrnam=lambda name: SimpleNamespace(gr_gid=STOCK_UID)))
# Model a real external baseline change after CHECK, but no DIRECT mutations.
if scenario == 'prewrite' and request['action'] == 'install':
    backing('/etc/ppp/options').write_bytes(b'# external change\n')
product_refusal = h['need']

def observe_refusal(condition, code):
    if not condition:
        caller = sys._getframe(1)
        s['lastRefusal'] = [code, caller.f_code.co_name, caller.f_lineno]
    return product_refusal(condition, code)

h['need'] = observe_refusal
s['lastRefusal'] = None
errors = []
def trace_host_exception(frame, event, value):
    if frame.f_code.co_filename == '<DIRECT host>':
        if event == 'exception' and len(errors) < 80:
            cls, exc, tb = value
            if cls not in (StopIteration, GeneratorExit, FileNotFoundError):
                errors.append([frame.f_code.co_name, frame.f_lineno, cls.__name__])
        return trace_host_exception
    return None
try:
    sys.stdin = io.TextIOWrapper(io.BytesIO(wire))
    if sshd:
        sys.settrace(trace_host_exception)
    status = h['main']()
    if package_stock and status == 0 and request['action'] == 'prepare-packages':
        if check_package_timing is not None:
            check_package_timing()
        package_model.readback(packages, s)
finally:
    if sshd:
        sys.settrace(None)
    s['sockets'] = sockets()
    if sshd:
        frame = {'action': request['action'], 'exit': locals().get('status'), 'refusal': s['lastRefusal']}
        if frame['exit'] != 0:
            frame.update(errors=errors[-12:], nativeBoot=s.get('netBoot'), faults=s.get('faults'))
        s.setdefault('lifecycleFrames', []).append(frame)
    state_path.write_text(json.dumps(s))
sys.exit(status)
