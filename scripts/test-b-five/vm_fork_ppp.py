"""Five-guest TEST B only: P's fixed stock LAC and R1's stock panel install.

The parent must enroll `lac_debs` on P's authenticated read-only seed media
at LAC_ARCHIVE, independently pin the archive and observer source, and retain
exclusive ownership of the original five guests. Import EXERCISE_ROUTES into
that TEST panel's closed route allowlist; use its existing PanelSession.

Call prepare_lac() on P and the original R1 provisioning actor before stock
baseline setup. After simple_fork_baseline.prepare(), enter active() on P and
keep the context open through snapshot capture and the scenario's independent
R1 continuity window. On HOLD do not replay or send panel recovery/cleanup;
the original owner disposes the guests. No CLI or host dispatch entry point.
"""
from collections import Counter
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from functools import partial
import base64
import ctypes
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import struct
import subprocess as sp
import time
import traceback
from uuid import uuid4

import r1_ppp as observer
import r1_ppp_provision as stock
import r1_ppp_runner as runner
from vm_fork_traffic import LogProbeHold, NoDirectConfigHold, PrivateRouteHold, Refused as TrafficRefused, ReverseInboundHold, TproxyPolicy
import vm_guest
from vm_timing import embed, environment as timing_env, scaled

P, R1 = '10.77.57.2', '10.77.57.3'
LAC_ARCHIVE = Path('/var/lib/c3-testb-lac-debs.tar')
WORK = stock.RUN/'lac'
CLAIM = stock.RUN/'lac-packages.claim'
LOGIN = 'testb-fork-lac'
IPSEC_UNIT, XL_UNIT = vm_guest.LAC_DIAG_UNITS
SERVICES = (IPSEC_UNIT, XL_UNIT)
LAC_IPSEC_CONF = Path('/etc/ipsec.d/c3-testb-lac.conf')
LAC_IPSEC_PSK = Path('/etc/ipsec.d/c3-testb-lac.secrets')
LAC_SWAN_DROPIN = Path('/etc/strongswan.d/zz-c3-testb-lac.conf')
R1_UNITS = ('xray.service', 'strongswan-starter.service', 'xl2tpd.service',
            'celerity-rebuild-l2tp-network.service')
IP = '/usr/sbin/ip'
SYSTEMCTL = '/usr/bin/systemctl'
OID, HEX64, SECRET = r'[a-f0-9]{24}', r'[a-f0-9]{64}', r'[A-Za-z0-9_-]{32}'
UUID4 = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
PREFIX = '/panel/rebuild/relays'
RELAY_ROUTE = f'{PREFIX}/{{node}}/l2tp'
ACCOUNT = f'{PREFIX}/l2tp/accounts/create'
EXERCISE_ROUTES = {'POST': (f'{PREFIX}/{OID}/l2tp/(?:admission/(?:probe|verify|confirm)|install|psk/reveal)', ACCOUNT)}
LAC_PINS = {
    'etc/ppp/options': '5ec5ff67de7a81f6fedb5a32ef06b839f543a410a42055da169c8d2ef3d04246',
    'usr/sbin/xl2tpd-control': 'e5abc3798b12b839d800cb48de5225e59c40bb9ce5f2c5d79d54f5db1e4fe881',
    'usr/lib/ipsec/starter': '8111327ec6f670d4c17db45a9dc7665d3efec1a9f2ae55fefd523d29bbb3f90d',
    'usr/lib/ipsec/charon': '34a53a308cb45f563612bf006bb2ec913a1bee99a5a8a5128c78f5eedbbc5978',
    'usr/sbin/ipsec': '39fdba93a7adbd86a55a3e7f3c94867ee206b687574dd8dbeb00a67687aa915e',
    'usr/lib/ipsec/stroke': '8319bcbeecae0166cb0e48bef73e9203ed36b648b6936adfdf885687ba2e204c',
    'etc/strongswan.conf': '0a043e77911c7e831b4f5e155c5265749fbffaeef9e2f91c6115955d27fb62fd',
}


class Hold(RuntimeError):
    stop_trace: dict | None = None


def need(ok, phase):
    if not ok:
        raise Hold('FORK_PPP_' + phase)


@dataclass(frozen=True, slots=True, repr=False)
class Config:
    ike: bytes
    strongswan: bytes
    xl2tp: bytes
    ppp: bytes
    secrets: bytes


def compile_lac(directory, options_fd, password, psk):
    """Pure fixed-role renderer. Only the last two operands are credentials."""
    path = r'/proc/[1-9][0-9]{0,9}/fd/[1-9][0-9]{0,8}'
    need(directory == str(WORK) and stock.literal(path, options_fd)
         and stock.literal(SECRET, password) and stock.literal(SECRET, psk), 'CONFIG_INPUT')
    # A single compatible stock suite, literal fabric addresses, no route install,
    # and no other selectors. No cleartext dial before both SAs are observed.
    ike = f'''config setup
    uniqueids=yes
conn testb-fork-lac
    keyexchange=ikev1
    type=transport
    authby=psk
    aggressive=no
    ike=aes256-sha256-modp2048!
    esp=aes256-sha256!
    left={P}
    leftid={P}
    leftprotoport=17/1701
    right={R1}
    rightid={R1}
    rightprotoport=17/1701
    keyingtries=1
    reauth=no
    auto=start
'''
    # install_routes does not prevent kernel-netlink from creating rules for
    # the default IPsec table. This fixed transport link uses the fabric route.
    strongswan = f'''charon {{
    routing_table = 0
    install_routes = no
    install_virtual_ip = no
    interfaces_use = test0
    plugins {{
        stroke {{
            secrets_file = {LAC_IPSEC_PSK}
        }}
    }}
}}
'''
    xl2tp = f'''[global]
listen-addr = {P}
port = 1701
[lac {LOGIN}]
lns = {R1}
require authentication = no
pppoptfile = {options_fd}
autodial = no
redial = no
length bit = yes
'''
    ppp = f'''noauth
refuse-pap
refuse-chap
refuse-mschap
refuse-eap
user {LOGIN}
password {password}
remotename l2tpd
ifname ppp0
unit 0
mtu 1400
mru 1400
noipdefault
nodefaultroute
nodefaultroute6
noresolvconf
noipv6
noproxyarp
nopersist
lcp-max-terminate 1
lcp-restart 1
nodetach
net-init-script /bin/true
net-pre-up-script /bin/true
net-down-script /bin/true
ip-up-script /bin/true
ip-down-script /bin/true
ip-pre-up-script /bin/true
'''
    return Config(*(v.encode('ascii') for v in (ike, strongswan, xl2tp, ppp, f'{P} {R1} : PSK "{psk}"\n')))


def _remaining(deadline, cap):
    left = min(scaled(cap), deadline-time.monotonic())
    need(left > 0, 'DEADLINE')
    return left


def _cleanup_command(cleanup, deadline, cap, argv, env):
    # subprocess.run's POSIX timeout path kills then waits without a timeout.
    # Keep the original child and spend its reap reserve within the same end.
    end = min(deadline, cleanup.end, time.monotonic()+scaled(cap))
    _remaining(end, cap)
    proc = sp.Popen(argv, env=env, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0)
    try:
        left = _remaining(end, cap)
        raw, _ = proc.communicate(timeout=left-min(scaled(.1), left/2))
        _remaining(end, cap)
        return proc.returncode, raw
    finally:
        if proc.returncode is None:
            cleanup.attempt('lac-command-kill', proc.kill)
            cleanup.attempt('lac-command-wait', proc.wait, timeout=cleanup.left(end-time.monotonic()))
        if not proc.stdout.closed:
            cleanup.attempt('lac-command-pipe', proc.stdout.close)


def _native(deadline, cap, *argv, ok=(0,), env=stock.ENV, data=None, observe_exit=None, cleanup=None):
    """Fixed argv; never return stderr, exception operands, or command output to receipts."""
    try:
        if cleanup is None:
            input_args = {'stdin': sp.DEVNULL} if data is None else {'input': data}
            out = sp.run(argv, env=env, **input_args, stdout=sp.PIPE, stderr=sp.DEVNULL,
                         timeout=_remaining(deadline, cap))
            rc, raw = out.returncode, out.stdout
        else:
            assert data is None
            rc, raw = _cleanup_command(cleanup, deadline, cap, argv, env)
    except (sp.SubprocessError, OSError):
        raise Hold('FORK_PPP_NATIVE_WAIT') from None
    if observe_exit is not None:
        observe_exit(rc)
    need(rc in ok and len(raw) <= 65536, 'NATIVE_STATUS')
    return raw


def _inactive(deadline, *units, run=None):
    return (run or _native)(deadline, 5, SYSTEMCTL, 'show', '--value', '-p', 'ActiveState', *units).split() == [b'inactive']*len(units)


def _p_device(deadline):
    stock.registered_kernel_ppp()
    try:
        node = stock.DEV.lstat()
    except FileNotFoundError:
        # This path is reached only after the original guest fence and the
        # native devtmpfs/driver check, never on a host or a bind-mounted /dev.
        try:
            os.mknod(stock.DEV, stat.S_IFCHR | 0o600, os.makedev(108, 0))
        except FileExistsError:
            pass
        node = stock.DEV.lstat()
    need(stat.S_ISCHR(node.st_mode) and node.st_uid == 0 and not node.st_mode & 0o007
         and node.st_rdev == os.makedev(108, 0) and node.st_dev == stock.DEV.parent.stat().st_dev, 'DEVICE_IDENTITY')
    _remaining(deadline, 3)
    try:
        fd = os.open(stock.DEV, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise Hold('FORK_PPP_DEVICE_OPEN_' + errno.errorcode.get(exc.errno, 'UNKNOWN')) from None
    try:
        need(os.path.samestat(node, os.fstat(fd)) and os.path.samestat(node, stock.DEV.lstat()), 'DEVICE_IDENTITY')
    finally:
        os.close(fd)


@dataclass(frozen=True, slots=True, repr=False)
class PreparedLac:
    runtime: dict
    host_boot: str
    archive_sha256: str
    p_boot: str
    p_dmi: str
    r_boot: str
    r_dmi: str
    claim: tuple[int, int]


def _claim_identity():
    row = CLAIM.lstat()
    need(stat.S_ISREG(row.st_mode) and (row.st_uid, row.st_gid, stat.S_IMODE(row.st_mode), row.st_nlink)
         == (0, 0, 0o400, 1), 'PACKAGE_CLAIM')
    return row.st_dev, row.st_ino


def _lac_pins(root):
    stock.stock_pins(root)
    for relative, expected in LAC_PINS.items():
        with os.fdopen(os.open(root/relative, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC), 'rb') as f:
            st = os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 1 << 20 and not st.st_mode & 0o022 and
                 hashlib.file_digest(f, 'sha256').hexdigest() == expected, 'LAC_PAYLOAD_PIN')


def prepare_lac(runtime, *, host_boot, archive_sha256, gate, deadline, record):
    """Native package/device stage on the still-joined P only, no VPN launch."""
    try:
        gate()
        p, r = stock.runtime_epoch(runtime, host_boot, archive_sha256)
        manifest = stock.guest_identity('P', p['boot'], p['dmi'])
        meta = manifest['files'].get('lac_debs')
        need(type(meta) is list and len(meta) == 2 and type(meta[0]) is int and 0 < meta[0] <= stock.MAX_ARCHIVE
             and meta[1] == archive_sha256, 'ARCHIVE_SEED_BINDING')
        raw = stock.read_owned(LAC_ARCHIVE, 0o400, stock.MAX_ARCHIVE)
        need(meta[0] == len(raw), 'ARCHIVE_SEED_BINDING')
        debs = stock.verified_debs(raw, archive_sha256)
        need(not any(map(os.path.lexists, (CLAIM, WORK, stock.POLICY))) and
             _inactive(deadline, *SERVICES, *stock.SERVICES), 'P_NONPRISTINE')
        need(_native(deadline, 5, '/usr/bin/dpkg', '--audit') == b'', 'DPKG_PREIMAGE')
        need(_remaining(deadline, 35) >= scaled(35), 'PACKAGE_BUDGET')
        gate()
        record({'kind': 'fork-ppp-lac-prep-intent', 'role': 'P', 'archiveSha256': archive_sha256})
        stock.owned_new(CLAIM, (runtime['challenge']+'\n').encode(), 0o400)
        from tempfile import TemporaryDirectory
        with TemporaryDirectory(prefix='lac-packages-', dir=stock.RUN) as tmp:
            paths = stock.stage({name: debs[name] for name in stock.LAC_PINS}, Path(tmp), pins=stock.LAC_PINS)
            with stock.no_daemon_autostart():
                stock.run_action(lambda **_: None, 'p-lac-packages', 110, deadline, '/usr/bin/dpkg',
                                 '--force-confold', '-i', *paths, offline=True)
        need(not os.path.lexists(stock.POLICY) and _native(deadline, 5, '/usr/bin/dpkg', '--audit') == b'', 'DPKG_POSTIMAGE')
        rows = _native(deadline, 5, '/usr/bin/dpkg-query', '-W', '-f=${Package} ${db:Status-Status} ${Version}\\n',
                       *sorted(stock.LAC_VERSIONS)).splitlines()
        need(sorted(rows) == sorted(f'{n} installed {v}'.encode() for n,v in stock.LAC_VERSIONS.items()), 'PACKAGE_VERSIONS')
        _lac_pins(Path('/'))
        for mod in ('ppp_generic', 'l2tp_ppp', 'xfrm_user'):
            gate()
            _native(deadline, 5, '/usr/sbin/modprobe', mod)
        gate()
        stock.guest_identity('P', p['boot'], p['dmi'])
        _p_device(deadline)
        need(_inactive(deadline, *SERVICES, *stock.SERVICES), 'AUTOSTART')
        got = PreparedLac(runtime, host_boot, archive_sha256, p['boot'], p['dmi'], r.boot, r.dmi, _claim_identity())
        record({'kind': 'fork-ppp-lac-prepared', 'role': 'P', 'pppOpen': True, 'archiveSha256': archive_sha256})
        return got
    except Hold:
        raise
    except (stock.Hold, OSError, ValueError, KeyError, TypeError, sp.SubprocessError):
        raise Hold('FORK_PPP_PACKAGE_PREP') from None


def _seal(fd, contents):
    os.fchmod(fd, 0o400)
    need(os.write(fd, contents) == len(contents), 'MEMFD_SIZE')
    flags = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, flags)
    need(fcntl.fcntl(fd, fcntl.F_GET_SEALS) == flags, 'MEMFD_SEALS')


@contextmanager
def _memconfigs(password, psk, *, stage=None, cleanup=None):
    with ExitStack() as stack:
        files = {}
        for name in ('ppp', 'xl2tp'):
            fd = os.memfd_create('testb-lac-' + name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            if cleanup is None:
                stack.callback(os.close, fd)
            else:
                stack.callback(cleanup.attempt, 'lac-memfd-'+name, os.close, fd)
            files[name] = (fd, f'/proc/{os.getpid()}/fd/{fd}')
        cfg = compile_lac(str(WORK), files['ppp'][1], password, psk)
        if stage is not None:
            stage(cfg)
        for name, (fd, _) in files.items():
            _seal(fd, getattr(cfg, name))
        del cfg, password, psk
        yield {name: path for name, (_, path) in files.items()}


def _remove_lac_file(path, before):
    current = path.lstat()
    need(os.path.samestat(before,current) and stat.S_ISREG(current.st_mode) and current.st_nlink == 1 and
         (current.st_uid,current.st_gid,stat.S_IMODE(current.st_mode)) == (0,0,0o600), 'P_IPSEC_FILE_OWNER')
    path.unlink()


def _remove_lac_ipsec(owned):
    for path,before in reversed(tuple(owned.items())):
        _remove_lac_file(path, before)


def _stage_lac_ipsec(cfg, *, cleanup=None, owned=None):
    """Called only after P's boot/device/fabric fence and inactive-service check."""
    owned = {} if owned is None else owned
    try:
        for path,data in ((LAC_IPSEC_CONF,cfg.ike),(LAC_IPSEC_PSK,cfg.secrets),(LAC_SWAN_DROPIN,cfg.strongswan)):
            parent = path.parent.lstat()
            need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == parent.st_gid == 0 and
                 not parent.st_mode & 0o022, 'P_IPSEC_FILES')
            owned[path] = stock.owned_new(path,data,0o600)
    except BaseException:
        if cleanup is None:
            _remove_lac_ipsec(owned)
        raise
    return owned


_LAC_IPSEC_SUPERVISOR = 'config = '+repr(str(LAC_IPSEC_CONF))+'\n'+r'''
import os, re, signal, socket, subprocess, sys, time

def main():
    stopping = False
    def stop(*_):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    deadline = time.monotonic()+float(sys.argv[1])
    child = subprocess.Popen(['/usr/lib/ipsec/starter','--daemon','charon','--nofork','--conf',config],
                             stdin=subprocess.DEVNULL, env={k:v for k,v in os.environ.items() if k != 'NOTIFY_SOCKET'})
    ready = False
    try:
        while not stopping:
            if child.poll() is not None:
                print(f'LAC IPsec: starter exited before shutdown (status {child.returncode})', flush=True)
                return 1
            if not ready:
                left = deadline-time.monotonic()
                if left <= 0:
                    print('LAC IPsec: ipsec statusall did not confirm charon and the fixture connection', flush=True)
                    return 1
                try:
                    status = subprocess.run(['/usr/sbin/ipsec','statusall'], stdin=subprocess.DEVNULL,
                                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=min(1,left))
                except subprocess.TimeoutExpired:
                    status = None
                # Debian ipsec's status exit may only reflect the starter PID.
                # The actual stroke reply must name charon and the loaded config.
                if (not stopping and status is not None and status.returncode == 0 and child.poll() is None and
                        b'Status of IKE charon daemon' in status.stdout and
                        re.search(rb'(?m)^[ \t]*testb-fork-lac:',status.stdout)):
                    addr = os.environ['NOTIFY_SOCKET']
                    if addr.startswith('@'):
                        addr = '\0'+addr[1:]
                    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as notify:
                        notify.sendto(b'READY=1',addr)
                    ready = True
            time.sleep(.15)
        return 0
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=1)

if __name__ == '__main__':
    sys.exit(main())
'''


def _systemd_argv(unit, seconds, paths):
    need(unit in SERVICES and type(seconds) is int and 5 <= seconds <= scaled(900), 'UNIT_INPUT')
    # Preserve failed unit state and its journal until the original P guest is reaped.
    common = ('/usr/bin/systemd-run', '--quiet', '--unit='+unit,
              '-p', f'RuntimeMaxSec={seconds}s', '-p', f'TimeoutStopSec={scaled(4)}s', '-p', 'KillMode=control-group',
              '-p', 'LimitCORE=0', '-p', 'UMask=0077', '-p', 'StandardOutput=journal', '-p', 'StandardError=journal')
    if unit == IPSEC_UNIT:
        return (*common, '--service-type=notify', '-p', 'NotifyAccess=main', '-p', f'TimeoutStartSec={scaled(15)}s',
                '--setenv=STRONGSWAN_CONF=/etc/strongswan.conf', '/usr/bin/python3', '-IBu', '-c',
                _LAC_IPSEC_SUPERVISOR, str(scaled(12)))
    # -c selects the request FIFO only. The stock control helper creates its
    # per-command reply FIFO under /var/run/xl2tpd regardless of that option.
    # Debian xl2tpd 1.3.18-1 exits 1 after its SIGTERM cleanup.
    return (*common, '--service-type=exec', '-p', 'RuntimeDirectory=xl2tpd', '-p', 'RuntimeDirectoryMode=0700',
            '-p', 'SuccessExitStatus=1',
            '/usr/sbin/xl2tpd', '-D', '-c', paths['xl2tp'],
            '-p', str(WORK/'pid'), '-C', str(WORK/'control'))


def _service(deadline, unit, *, run=None):
    raw = (run or _native)(deadline, 3, SYSTEMCTL, 'show', '-p', 'ActiveState,SubState,MainPID,InvocationID,ControlGroup', unit)
    rows = raw.decode('ascii').splitlines()
    fields = dict(line.split('=', 1) for line in rows)
    need(len(fields) == len(rows) == 5 and set(fields) == {'ActiveState','SubState','MainPID','InvocationID','ControlGroup'}, 'UNIT_SHAPE')
    return fields


def _invocation(row, unit):
    need(row['ActiveState'] == 'active' and row['SubState'] == 'running' and
         stock.literal(r'[1-9][0-9]{0,9}', row['MainPID']) and int(row['MainPID']) > 1 and
         stock.literal(r'[a-f0-9]{32}', row['InvocationID']) and row['ControlGroup'] == '/system.slice/'+unit,
         'UNIT_NOT_RUNNING')
    return row['InvocationID'], int(row['MainPID']), row['ControlGroup']


def _lac_kernel_status(unit):
    modules = {name: Path('/sys/module', name).is_dir()
               for name in ('ppp_generic','l2tp_ppp','l2tp_netlink','l2tp_core','xfrm_user')}
    try:
        dev = stock.DEV.lstat()
        ppp_device = stat.S_ISCHR(dev.st_mode) and dev.st_rdev == os.makedev(108, 0)
    except OSError:
        ppp_device = False
    base = Path('/sys/fs/cgroup')
    counters = {}
    for role,path in (('root',base),('system.slice',base/'system.slice'),('unit',base/'system.slice'/unit)):
        try:
            with (path/'pids.events').open('rb') as f:
                match = re.search(rb'(?m)^max ([0-9]{1,20})$', f.read(160))
        except OSError:
            match = None
        counters[role] = int(match[1]) if match is not None else None
    return {'modules':modules,'pppDevice':ppp_device,'pidsEvents':counters}


def _lac_start_diagnostic(unit, reason, deadline, private, retain):
    need(unit in SERVICES, 'UNIT_INPUT')
    journal = ('/usr/bin/journalctl','-b','--no-pager','-q','-o','short-monotonic','-n','80')
    commands = (
        (SYSTEMCTL,'show','--no-pager','--all', '-p',
         'LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,Type,MainPID,InvocationID,ControlGroup,Job',unit),
        (*journal,'-k','--grep=DENIED'),
        (*journal,'-u',unit), (*journal,'-u','xl2tpd.service','-u','strongswan*.service'),
        (IP,'link'), ('/usr/bin/ls','-la','--','/var/run/xl2tpd'),
    )
    def clean(raw, cap):
        text = raw.decode('utf-8','replace')
        for value in private:
            if value:
                text = text.replace(value, '[redacted]')
        text = re.sub(r'[^\x20-\x7e\n]|\r', '?', text)
        text = '\n'.join('[redacted]' if re.search(
            r'(?i)\b(?:password|psk|authorization|cookie|private key)\s*(?:[=:]|literal\b)|-----BEGIN', s) else s
            for s in text.split('\n'))
        return text[-cap:], len(text) > cap

    result = {}
    for name,argv in zip(vm_guest.LAC_DIAG_COMMANDS,commands,strict=True):
        try:
            run = sp.run(argv, env=stock.ENV, stdin=sp.DEVNULL, capture_output=True, timeout=_remaining(deadline,2))
            stdout, a = clean(run.stdout,3000)
            stderr, b = clean(run.stderr,384)
            result[name] = {'exit':run.returncode,'stdout':stdout,'stderr':stderr,'truncated':a or b}
        except (Hold, OSError, sp.SubprocessError):
            result[name] = {'exit':None,'stdout':'','stderr':'','truncated':False}
    proof = {'kind':'fork-ppp-unit','role':'P','unit':unit,'reason':reason,'commands':result,'kernel':_lac_kernel_status(unit)}
    raw = json.dumps(proof,sort_keys=True,separators=(',',':')).encode()
    retain(stock.sha(raw),raw)


def _esp_transport(line):
    info = re.fullmatch(rb'proto esp spi 0x([0-9a-f]{1,8}) reqid ([1-9][0-9]{0,9}) mode transport',line.strip())
    if info is not None:
        spi,reqid = int(info[1],16),int(info[2])
        if spi > 0 and reqid <= 0xffffffff:
            return spi,reqid
    return None


def _transport_sas(raw):
    """Both exact fabric endpoints have an installed ESP transport SA; no key output."""
    states = {}
    for block in filter(None, re.split(rb'(?m)(?=^src )', raw)):
        lines = block.splitlines()
        pair = re.fullmatch(rb'src (\S+) dst (\S+)',lines[0].strip())
        sa = _esp_transport(lines[1]) if len(lines)>1 else None
        if pair is None or sa is None or pair.groups() in states:
            return None
        states[pair.groups()] = sa
    if set(states) != {(P.encode(),R1.encode()),(R1.encode(),P.encode())}:
        return None
    return states


def _sa_ready(raw):
    return _transport_sas(raw) is not None


def _policy_ready(raw, outbound):
    def host(value, expected):
        return value in (expected, expected+b'/32')
    matches = []
    for line, *attrs in (part.splitlines() for part in re.split(rb'(?m)(?=^src )', raw) if part):
        words = line.split()
        if not (len(words) == 10 and words[0] == b'src' and words[2] == b'dst' and
                host(words[1], P.encode()) and host(words[3], R1.encode()) and
                words[4:] == b'proto udp sport 1701 dport 1701'.split()):
            continue
        attrs = [line.strip() for line in attrs]
        dirs = [row for row in attrs if re.match(rb'^dir out\b',row)]
        if not dirs:
            continue
        tmpls = [i for i,row in enumerate(attrs) if row.startswith(b'tmpl ')]
        if (len(dirs) != 1 or re.search(rb'\baction (?!allow\b)\S+',dirs[0]) or len(tmpls) != 1 or
                any(row.startswith(b'level ') and row.split()[:2] != [b'level',b'required'] for row in attrs)):
            return False
        i, = tmpls
        # kernel-netlink leaves the endpoint fields unset in a transport
        # template. The exact selector plus SPI and reqid prove its outbound SA.
        matches.append(attrs[i] in (f'tmpl src {P} dst {R1}'.encode(),b'tmpl src 0.0.0.0 dst 0.0.0.0') and
                       i+1 < len(attrs) and _esp_transport(attrs[i+1]) == outbound)
    return matches == [True]


def _ipsec_ready(deadline):
    states = _transport_sas(_native(deadline, 3, IP, 'xfrm', 'state', 'list', 'nokeys'))
    return states is not None and _policy_ready(_native(deadline, 3, IP, 'xfrm', 'policy', 'list', 'nosock'),
                                                states[P.encode(),R1.encode()])


def _p_routes(deadline, *, run=None):
    def query(*args):
        return json.loads((run or _native)(deadline, 3, IP, '-j', *args))
    return query('addr', 'show'), query('-4','route','show','table','all'), query('-6','route','show','table','all'), query('-4','rule','show'), query('-6','rule','show')


def _route_key(row):
    return json.dumps(row, sort_keys=True)


_ROUTE_TIMER_FIELDS = frozenset(('valid_life_time','preferred_life_time','expires'))


class FabricChanged(Hold):
    def __init__(self, tables):
        super().__init__('FORK_PPP_FABRIC_CHANGED')
        self.tables = tables


def _strip_route_timers(value):
    if isinstance(value, dict):
        return {k:_strip_route_timers(v) for k,v in value.items() if k not in _ROUTE_TIMER_FIELDS}
    if isinstance(value, list):
        return [_strip_route_timers(item) for item in value]
    return value


def _on_ppp0(row):
    return row.get('dev') == 'ppp0' or row.get('ifname') == 'ppp0'


def _fabric_changed_tables(before, after):
    result = {}
    for name, previous, current in zip(vm_guest.FABRIC_TABLES,before,after,strict=True):
        old, new = ([_route_key(_strip_route_timers(r)) for r in snapshot if not _on_ppp0(r)]
                    for snapshot in (previous,current))
        old_set, new_set = Counter(old), Counter(new)
        if old_set != new_set or (name not in ('addr','routes4') and old != new):
            order = None
            if old_set == new_set:
                order = {'before':list(map(json.loads,old)), 'after':list(map(json.loads,new))}
            result[name] = {'removed':list(map(json.loads,(old_set-new_set).elements())),
                            'added':list(map(json.loads,(new_set-old_set).elements())), 'order':order}
    return result


def _p_active_routes(before, after, local, peer):
    diff = _fabric_changed_tables(before,after)
    if diff:
        raise FabricChanged(diff)
    rows = [r for r in after[1] if _on_ppp0(r)]
    need({(r.get('table', 'main'), r.get('type', 'unicast'), r.get('dst')) for r in rows} ==
         {('main','unicast',peer), ('local','local',local)} and len(rows) == 2 and
         all(r.get('dev') == 'ppp0' and r.get('protocol') == 'kernel' and
             not r.keys() & {'gateway','via','nhid','nexthops','encap','newdst'} for r in rows), 'PPP_ROUTE_SCOPE')


def _wait(deadline, gate, query, check):
    while True:
        gate()
        _remaining(deadline, 1)
        value = query()
        if check(value):
            gate()
            return value
        time.sleep(min(.15, _remaining(deadline, .15)))


def _read_p_link():
    try:
        return observer.link('ppp0')
    except observer.Hold as exc:
        if str(exc) not in ('PPP_INTERFACE_ABSENT','PPP_INTERFACE_NOT_ACTIVE','PPP_IPCP_NOT_ACTIVE'):
            raise
        return None


def _lac_failure_item(exc, unit=None, state=None):
    code = vm_guest.five_insert_reason(exc)
    if code is None:
        code = str(exc)
        if re.fullmatch(r'PPP_[A-Z0-9_]{1,70}',code):
            code = 'FORK_'+code
        if not re.fullmatch(r'(?:FORK_PPP|SIMPLE_FORK|SUBSCRIBER|FORK_TRAFFIC|PANEL_ACTIVATION|R1)_[A-Z0-9_]+',code) or len(code)>80:
            code = 'FORK_PPP_LOCAL_OR_OBSERVATION'
    frames = traceback.extract_tb(exc.__traceback__)
    f = next((f for f in reversed(frames) if f.name != 'need'), None)
    frame = {'file':Path(f.filename).name,'function':f.name,'line':f.lineno} if f else {
        'file':'vm_fork_ppp.py','function':'_lac_unwind','line':0}
    item = {'code':code,'frame':frame,'unit':unit,'state':state}
    if isinstance(exc, observer.ObserverHold):
        item['observer'] = exc.observer
    if isinstance(exc, PrivateRouteHold):
        item['privateRoute'] = exc.detail
    if isinstance(exc, LogProbeHold):
        item['logProbe'] = exc.detail
    if isinstance(exc, ReverseInboundHold):
        item['reverseInbound'] = exc.detail
    if isinstance(exc, NoDirectConfigHold):
        item['noDirectConfig'] = exc.detail
    if unit is not None and isinstance(exc, Hold) and exc.stop_trace is not None:
        item['stop'] = exc.stop_trace
    return item


@contextmanager
def _lac_unwind(stop, snapshot, stop_state, retain, *, insert_failure=None, recovery_cleanup=None):
    """Stop the original units; recovery defers diagnostics until teardown."""
    owned, cleanup = [], []
    stop_faults = []
    cause = None
    primary = None
    try:
        yield lambda unit,identity: owned.append((unit,identity))
    except BaseException as fault:
        cause = fault
        # A nested R1/descriptor close may have replaced the caller's already
        # latched insertion refusal by the time the LAC sees the exception.
        if insert_failure is not None and isinstance(fault, Exception):
            refused = insert_failure()
            if refused is not fault and vm_guest.five_insert_reason(refused) is not None:
                cause = refused
                cleanup.append(_lac_failure_item(fault))
        primary = _lac_failure_item(cause)
        try:
            snapshot(primary)
        except Exception as diagnostic:
            cleanup.append(_lac_failure_item(diagnostic))
    finally:
        for unit,identity in reversed(owned):
            try:
                stop(unit,identity)
            except Exception as fault:
                if recovery_cleanup is not None:
                    recovery_cleanup.errors.append(('lac-stop-'+unit, fault))
                    stop_faults.append((unit, fault))
                    continue  # do not sample the first failure before stopping its sibling
                state = None
                try:
                    state = stop_state(unit)
                except Exception:
                    pass
                item = _lac_failure_item(fault,unit,state)
                if primary is None:
                    primary, cause = item, fault
                else:
                    cleanup.append(item)
        for unit, fault in stop_faults:
            item = _lac_failure_item(fault,unit)
            if primary is None:
                primary = item  # failure ledger only; boundary classifies cleanup-only HOLD
            else:
                cleanup.append(item)
        if primary is not None and retain is not None:
            try:
                raw = json.dumps({'kind':'fork-ppp-failure','primary':primary,'cleanup':cleanup},
                                 separators=(',',':'),sort_keys=True).encode()
                retain(stock.sha(raw),raw)
            except Exception:
                pass  # evidence transfer failure cannot replace the original refusal
    if cause is not None:
        raise cause.with_traceback(cause.__traceback__)


def _lac_stop_state(unit, deadline=None, *, run=None):
    raw = (run or _native)(deadline if deadline is not None else time.monotonic()+scaled(3), 3,
                           SYSTEMCTL, 'show','--no-pager','--all','-p',','.join(vm_guest.LAC_STOP_KEYS),unit)
    rows = dict(line.split('=',1) for line in raw.decode('ascii').splitlines() if '=' in line)
    return {k:v for k,v in rows.items() if k in vm_guest.LAC_STOP_KEYS and re.fullmatch(r'[A-Za-z0-9_.,/@: -]{0,170}',v)}


_UNIT_STOPPED = '9d1aaa27d60140bd96365438aad20286'  # SD_MESSAGE_UNIT_STOPPED


def _monotonic_us():
    return time.monotonic_ns()//1000


def _xl_stop_matches(identity):
    invocation,pid,_ = identity
    return (f'_SYSTEMD_UNIT={XL_UNIT}',f'_SYSTEMD_INVOCATION_ID={invocation}',f'_PID={pid}',
            f'MESSAGE=xl2tpd[{pid}]: death_handler: Fatal signal 15 received'), (
            f'UNIT={XL_UNIT}','_PID=1',f'MESSAGE_ID={_UNIT_STOPPED}')


def _xl_stop_journal(raw, identity, requested, observed):
    daemon,manager = [dict(v.split('=',1) for v in match) for match in _xl_stop_matches(identity)]
    manager.update(JOB_TYPE='stop',JOB_RESULT='done')
    rows = raw.splitlines()
    need(len(rows) <= 2, 'UNIT_STOP_JOURNAL')
    found = [None,None]
    for line in rows:
        try:
            row = json.loads(line)
        except (UnicodeError,ValueError):
            raise Hold('FORK_PPP_UNIT_STOP_JOURNAL') from None
        need(type(row) is dict and stock.literal(r'[0-9]{1,19}',row.get('__MONOTONIC_TIMESTAMP')),
             'UNIT_STOP_JOURNAL')
        at_us = int(row['__MONOTONIC_TIMESTAMP'])
        need(requested <= at_us <= observed, 'UNIT_STOP_JOURNAL')
        hit = [i for i,fields in enumerate((daemon,manager)) if all(row.get(k) == v for k,v in fields.items())]
        need(len(hit) == 1 and found[hit[0]] is None, 'UNIT_STOP_JOURNAL')
        found[hit[0]] = at_us
    return tuple(found) if None not in found else None


def _observe_xl_stop(cutoff, identity, requested, *, run=None):
    daemon,manager = _xl_stop_matches(identity)
    while True:
        raw = (run or _native)(cutoff, 3, '/usr/bin/journalctl', '-b','--no-pager','-q','-o','json','-n','3',
                      '--output-fields=MESSAGE,_PID,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,UNIT,MESSAGE_ID,JOB_TYPE,JOB_RESULT',
                      *daemon,'+',*manager)
        observed = _monotonic_us()
        need(time.monotonic() < cutoff, 'UNIT_STOP_JOURNAL')
        found = _xl_stop_journal(raw, identity, requested, observed)
        if found is not None:
            return (*found, observed)
        left = cutoff-time.monotonic()
        need(left > .05, 'UNIT_STOP_JOURNAL')
        time.sleep(.05)


_STOP_JOURNALS = {'xl2tpd': (60,4000), 'pppd': (40,2400)}
_STOP_COMM = r'[A-Za-z0-9_.+-]{1,15}'
_STOP_CLOCK = r'([0-9]{1,10})\.([0-9]{6})'
_STOP_SENDER = r'(xl2tpd|pppd|systemd)\[([0-9]{1,10})\]: '
_STOP_MESSAGES = {
    'systemd': (rf'(?:{re.escape(XL_UNIT)}: )?(?:Killing process [0-9]{{1,10}} (?:\((?:xl2tpd|pppd|n/a)\) )?'
                r'with signal SIG(?:TERM|KILL)\.|State \'stop-sigterm\' timed out\. (?:Killing|Aborting|Skipping SIGKILL)\.|'
                r'(?:Main|Control) process exited, code=(?:exited|killed), status=[0-9]{1,3}(?:/(?:KILL|TERM|FAILURE|SUCCESS))?\.?|'
                r'Failed with result \'(?:timeout|exit-code|signal)\'\.|Deactivated successfully\.)'
                rf'|(?:Stopping|Stopped) {re.escape(XL_UNIT)}(?: - {re.escape(XL_UNIT)})?\.?'),
    'xl2tpd': (r'(?:xl2tpd\[[0-9]{1,10}\]: )?(?:death_handler: Fatal signal [0-9]{1,3} received|'
               r'Terminating pppd: sending (?:TERM|KILL) signal to pid [0-9]{1,10}|'
               r'child_handler : pppd terminated for call [0-9]{1,5} by signal [0-9]{1,3})'),
    'pppd': (r'Terminating on signal [0-9]{1,3}\.?|Hangup \(SIGHUP\)|Modem hangup|Connection terminated\.|Exit\.|'
             r'Connect time [0-9]{1,10}\.[0-9]{1,3} minutes\.|Sent [0-9]{1,16} bytes, received [0-9]{1,16} bytes\.|'
             r'LCP terminated by peer|No response to [0-9]{1,4} echo-requests'),
}
_STOP_NATIVE_ROW = re.compile(r'\[\s*'+_STOP_CLOCK+r'\]\s+\S+\s+'+_STOP_SENDER+r'(.*)')
_STOP_TYPED_ROW = re.compile(r'\['+_STOP_CLOCK+r'\] '+_STOP_SENDER+r'(.*)')


def _stop_processes(cgroup, cgroups=Path('/sys/fs/cgroup'), proc=Path('/proc')):
    if cgroup != '/system.slice/'+XL_UNIT:
        return 'unavailable', [], False
    try:
        with (cgroups / cgroup.lstrip('/') / 'cgroup.procs').open('rb') as f:
            raw = f.read(513)
    except FileNotFoundError:
        return 'missing', [], False
    except OSError:
        return 'unavailable', [], False
    pids = sorted({int(row) for row in raw[:512].split(b'\n')[:-1] if re.fullmatch(rb'[1-9][0-9]{0,9}',row)})
    result = []
    for pid in pids[:32]:
        comm = None
        try:
            with (proc / str(pid) / 'comm').open('rb') as f:
                name = f.read(17).removesuffix(b'\n').decode('ascii')
            with (proc / str(pid) / 'cgroup').open('rb') as f:
                owned = b'0::'+cgroup.encode('ascii') in f.read(512).splitlines()
            if owned and re.fullmatch(_STOP_COMM,name):
                comm = name
        except (OSError, UnicodeError):
            pass
        result.append([pid,comm])
    return 'read', result, len(raw) > 512 or len(pids) > 32


def _stop_log(raw, private, lines, cap):
    # Only stock lifecycle lines with numeric operands, never free-form log data.
    rows = raw.decode('utf-8','replace').split('\n')
    kept = []
    for line in rows[-(lines+1):]:
        m = _STOP_NATIVE_ROW.fullmatch(line)
        if not m or not re.fullmatch(_STOP_MESSAGES[m[3]],m[5]) or any(x and x in line for x in private):
            continue
        kept.append(f'[{m[1]}.{m[2]}] {m[3]}[{m[4]}]: {m[5]}')
    text = '\n'.join(kept[-lines:])
    if len(text) > cap:
        # Keep complete recent rows, never a suffix whose log prefix was removed.
        text = text[-cap:].partition('\n')[2]
        return text, True
    return text, len(rows) > lines+1


def _lac_stop_snapshot(identity):
    at = _monotonic_us()
    status,processes,truncated = _stop_processes(identity[2])
    return {'atUs':at,'cgroup':status,'processes':processes,'truncated':truncated}


def _lac_stop_logs(identity, private, deadline, *, cleanup=None):
    invocation = identity[0]
    result = {}
    common = ('/usr/bin/journalctl','-b','--no-pager','-q','--truncate-newline','-o','short-monotonic')
    for name, filters in (('xl2tpd',('-u',XL_UNIT,'--invocation='+invocation)), ('pppd',('-t','pppd'))):
        lines,cap = _STOP_JOURNALS[name]
        row = {'exit':None,'text':'','truncated':False}
        try:
            argv = (*common,'-n',str(lines),*filters)
            if cleanup is None:
                out = sp.run(argv, env=stock.ENV, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
                             timeout=_remaining(deadline,.45))
                rc, raw = out.returncode, out.stdout
            else:
                rc, raw = _cleanup_command(cleanup, deadline, .45, argv, stock.ENV)
            text,trimmed = _stop_log(raw,private,lines,cap) if rc == 0 else ('',False)
            row = {'exit':rc,'text':text,'truncated':trimmed}
        except (Hold, OSError, sp.SubprocessError):
            pass
        result[name] = row
    return result


def _stop_saw_sigkill(snapshot, requested):
    for line in snapshot['xl2tpd']['text'].splitlines():
        row = _STOP_TYPED_ROW.fullmatch(line)
        if row and int(row[1])*1_000_000+int(row[2]) >= requested and (
                (row[3] == 'systemd' and row[4] == '1' and ('with signal SIGKILL.' in row[5] or
                                                         'code=killed, status=9/KILL' in row[5])) or
                (row[3] == 'xl2tpd' and ('sending KILL signal' in row[5] or row[5].endswith('by signal 9')))):
            return True
    return False


def check_lac_stop(proof):
    fail, before, after = (proof[k] for k in ('failure','before','after'))
    snapshots = proof['snapshots']
    unit = XL_UNIT
    valid_time = lambda n: type(n) is int and 0 < n < 1<<63
    valid_exit = lambda n: n is None or type(n) is int and -255 <= n <= 255
    times = [proof[k] for k in ('requestedUs','sigtermUs','stoppedUs','observedUs')]
    ok = lambda condition: vm_guest.need(condition, 'PANEL_LAC_STOP')
    def valid_state(state):
        return state is None or type(state) is dict and state.keys() <= set(vm_guest.LAC_STOP_KEYS) and all(
            stock.literal(r'[A-Za-z0-9_.,/@: -]{0,170}',v) for v in state.values())
    ok(proof['role'] == 'P' and proof['unit'] == unit and valid_exit(proof['stopExit']) and
       stock.literal(vm_guest.NONCE,proof['invocationId']) and valid_state(before) and valid_state(after) and
       type(snapshots) is dict and snapshots.keys() == {'afterStop','atFailure'})
    if times[0] is not None:
        ok(valid_time(times[0]) and type(before) is dict and before.keys() == set(vm_guest.LAC_STOP_KEYS) and
           tuple(before[k] for k in ('LoadState','ActiveState','SubState','Result','Job','ControlGroup',
                                     'InvocationID','ExecMainCode','ExecMainStatus')) ==
           ('loaded','active','running','success','','/system.slice/'+unit,proof['invocationId'],'0','0') and
           stock.literal(r'[1-9][0-9]{0,9}',before['MainPID']) and int(before['MainPID']) > 1)
        rows = [snapshots['afterStop']]
    else:
        ok(fail is not None and proof['stopExit'] is None and snapshots['afterStop'] is None and after is None)
        rows = []
    if fail is None:
        ok(type(proof['signal']) is int and proof['signal'] == 15 and proof['stopExit'] == 0 and
           vm_guest.lac_xl_stopped(after,before['InvocationID']) and snapshots['atFailure'] is None and
           all(map(valid_time,times)) and times[0] <= min(times[1:3]) <= max(times[1:3]) <= times[3])
    else:
        ok(stock.literal(r'FORK_PPP_[A-Z0-9_]{1,65}',fail) and proof['signal'] is None and times[1:] == [None]*3)
        rows.append(snapshots['atFailure'])
    previous = times[0] or 0
    for row in rows:
        ok(type(row) is dict and row.keys() == {'atUs','cgroup','processes','truncated',*_STOP_JOURNALS} and
           valid_time(row['atUs']) and row['atUs'] >= previous and type(row['truncated']) is bool and
           row['cgroup'] in ('read','missing','unavailable') and type(row['processes']) is list and
           len(row['processes']) <= 32 and (row['cgroup'] == 'read' or not row['processes']))
        previous = row['atUs']
        last = 0
        for process in row['processes']:
            ok(type(process) is list and len(process) == 2 and type(process[0]) is int and last < process[0] < 10**10 and
               (process[1] is None or stock.literal(_STOP_COMM,process[1])))
            last = process[0]
        for name,(lines,cap) in _STOP_JOURNALS.items():
            log = row[name]
            ok(type(log) is dict and log.keys() == {'exit','text','truncated'} and valid_exit(log['exit']) and
               type(log['truncated']) is bool and stock.literal(fr'[\x20-\x7e\n]{{0,{cap}}}',log['text']) and
               (log['exit'] == 0 or not log['text']) and
               len(log['text'].splitlines()) <= lines)
            for line in log['text'].splitlines():
                m = _STOP_TYPED_ROW.fullmatch(line)
                ok(m and re.fullmatch(_STOP_MESSAGES[m[3]],m[5]))
    if fail is None:
        ok(not _stop_saw_sigkill(snapshots['afterStop'],times[0]))


def _stop_lac_unit(unit, identity, retain, private=(), *, cutoff=None, observe_stopped=None, cleanup=None):
    options = {} if cleanup is None else {'cutoff':cutoff, 'observe_stopped':observe_stopped, 'cleanup':cleanup}
    if unit == XL_UNIT and retain is not None:
        with ThreadPoolExecutor(max_workers=2) as pool:
            return _stop_lac_unit_impl(unit,identity,retain,private,pool,**options)
    return _stop_lac_unit_impl(unit,identity,retain,private,None,**options)


def _stop_lac_unit_impl(unit, identity, retain, private, pool, *, cutoff=None, observe_stopped=None, cleanup=None):
    bounded = cleanup is not None
    cutoff = time.monotonic()+scaled(9) if not bounded else min(cutoff, time.monotonic()+scaled(9))
    run = partial(_native, cleanup=cleanup) if bounded else _native
    native_options = {'run':run} if bounded else {}
    trace = {'before':None,'exit':None}
    requested = after = post = None

    def sample():
        cgroup = _lac_stop_snapshot(identity)
        end = time.monotonic()+scaled(1)
        return cgroup, pool.submit(_lac_stop_logs,identity,private,min(cutoff, end) if bounded else end,
                                   **({'cleanup':cleanup} if bounded else {}))

    def finish(pair):
        cgroup, logs = pair
        return {**cgroup, **logs.result()}

    def publish(fail, after_stop, failure_snapshot=None, *, sigterm=None, stopped=None, observed=None):
        proof = {'kind':'fork-ppp-lac-stop','role':'P','unit':unit,'invocationId':identity[0],
                 'before':trace['before'],'after':after,
                 'stopExit':trace['exit'],'signal':15 if fail is None else None,'requestedUs':requested,
                 'sigtermUs':sigterm,'stoppedUs':stopped,'observedUs':observed,'failure':fail,
                 'snapshots':{'afterStop':after_stop,'atFailure':failure_snapshot}}
        raw = json.dumps(proof,sort_keys=True,separators=(',',':')).encode()
        retain(stock.sha(raw),raw)

    try:
        if not bounded or unit == XL_UNIT:
            try:
                trace['before'] = _lac_stop_state(unit, cutoff, **native_options)
            except (Hold,OSError,ValueError):
                if unit == XL_UNIT:
                    raise Hold('FORK_PPP_UNIT_STOP_PREIMAGE') from None
        if unit == XL_UNIT:
            before = trace['before']
            need(before.keys() == set(vm_guest.LAC_STOP_KEYS) and
                 tuple(before[k] for k in ('LoadState','ActiveState','SubState','Result','Job','InvocationID',
                                           'MainPID','ControlGroup','ExecMainCode','ExecMainStatus')) ==
                 ('loaded','active','running','success','',identity[0],str(identity[1]),identity[2],'0','0'),
                 'UNIT_STOP_PREIMAGE')
        else:
            row = _service(cutoff, unit, **native_options)
            need(row['InvocationID'] == identity[0] and row['ControlGroup'] == identity[2], 'UNIT_OWNER_LOST')
        requested = _monotonic_us()
        stop_error = None
        try:
            run(cutoff, 6, SYSTEMCTL, '--no-ask-password', 'stop', unit,
                observe_exit=lambda rc: trace.update(exit=rc))
        except BaseException as exc:
            stop_error = exc
            raise
        finally:
            if pool is not None:
                try:
                    post = sample()
                except Exception:
                    if not bounded or stop_error is None:
                        raise
                    BaseException.add_note(stop_error, 'Recovery cleanup: lac-stop-sample')
        if unit != XL_UNIT:
            need(_inactive(cutoff, unit, **native_options), 'UNIT_STOP_UNVERIFIED')
            if observe_stopped is not None:
                _remaining(cutoff, 1)
                observe_stopped(unit)
            return
        after = _lac_stop_state(unit, cutoff, **native_options)
        need(trace['exit'] == 0 and vm_guest.lac_xl_stopped(after, identity[0]), 'UNIT_STOP_UNVERIFIED')
        sigterm,stopped,observed = _observe_xl_stop(cutoff, identity, requested, **native_options)
        if post is not None:
            after_stop = finish(post)
            need(not _stop_saw_sigkill(after_stop,requested), 'UNIT_STOP_SIGKILL')
    except (Hold,OSError,ValueError) as exc:
        if isinstance(exc,Hold):
            exc.stop_trace = trace
        if pool is not None:
            try:
                failed = sample()
                publish(str(exc) if isinstance(exc,Hold) else 'FORK_PPP_LOCAL_OR_OBSERVATION',
                        finish(post) if post is not None else None,finish(failed))
            except (RuntimeError,OSError,ValueError,sp.SubprocessError):
                pass  # diagnostic transport cannot replace or clear the original HOLD
        raise
    if observe_stopped is not None:
        _remaining(cutoff, 1)
        observe_stopped(unit)
    if retain is not None:
        publish(None,after_stop,sigterm=sigterm,stopped=stopped,observed=observed)


@dataclass(frozen=True, slots=True)
class LacEpoch:
    pid: int
    start_ticks: int
    ifindex: int
    socket_inode: int
    ids: tuple[int, int, int, int]  # local tunnel/session, peer tunnel/session


def _lac_epoch(xl, pp, pidfd, process, index):
    """P-side complement to the stock R1 LNS reader, using the owned pppd FD."""
    p = observer.PROC/str(pp)
    with (p/'cmdline').open('rb') as f:
        args = f.read(4097)
    match = re.match(rb'/usr/sbin/pppd\0plugin\0pppol2tp\.so\0pppol2tp\0([1-9][0-9]{0,8})\0', args)
    need(len(args) <= 4096 and match is not None, 'P_KERNEL_LAC_REQUIRED')
    libc = ctypes.CDLL(None, use_errno=True)
    number = int(match[1])
    abi = '=HIii16sHHHH'  # the same packed Linux L2TPv2 IPv4 ABI as R1
    with observer.borrowed_fd(libc, pidfd, number) as fd:
        st = os.fstat(fd)
        addr = ctypes.create_string_buffer(128)
        length = ctypes.c_uint(len(addr))
        need(stat.S_ISSOCK(st.st_mode) and os.readlink(p/'fd'/str(number)) == f'socket:[{st.st_ino}]' and
             libc.getsockname(fd, ctypes.byref(addr), ctypes.byref(length)) == 0 and
             length.value == struct.calcsize(abi), 'P_L2TP_SOCKET')
        family, proto, owner, udp, address, *ids = struct.unpack_from(abi, addr)
        need((family, proto, owner) == (24, 1, xl) and udp >= 0 and
             address[:2] == b'\x02\x00' and all(ids), 'P_L2TP_SOCKET_OWNER')
    with (observer.PROC/'self/net/pppol2tp').open('rb') as f:
        raw = f.read(65537)
    rows = re.findall(rb"(?m)^  SESSION '[^'\n]*' [0-9A-F]{8}/[0-9]+ "
                      rb'([0-9A-F]{4})/([0-9A-F]{4}) -> ([0-9A-F]{4})/([0-9A-F]{4}) 3 Y\n'
                      rb'   [^\n]*\n   [^\n]*\n   interface ([^\n]+)\n', raw)
    need(len(raw) <= 65536 and raw.startswith(b'PPPoL2TP driver info, V2.0\n') and
         [iface for *fields,iface in rows if [int(k,16) for k in fields] == ids] == [b'ppp0'],
         'P_L2TP_INTERFACE_OWNER')
    observer.check_ipv4_mode(libc, p, pidfd)
    return LacEpoch(pp, process['startTicks'], index, st.st_ino, tuple(ids))


def _dispose_recovery_lac(cleanup, attempted, stopped, ipsec_files, work_id, before):
    # Configuration consumption belongs to the IPsec unit; do not let the
    # XL wait or a diagnostic publication fault gate its independent unlink.
    unknown = attempted - stopped
    if IPSEC_UNIT not in unknown:
        for path, identity in reversed(tuple(ipsec_files.items())):
            cleanup.attempt('lac-ipsec-file', _remove_lac_file, path, identity)
    if unknown:
        cleanup.attempt('lac-work-retained', need, False, 'P_TEARDOWN')
        return

    def verify_work():
        cutoff = min(cleanup.end, time.monotonic()+scaled(5))
        run = partial(_native, cleanup=cleanup)
        need(os.path.samestat(WORK.lstat(), work_id) and
             run(cutoff, 3, IP, 'xfrm', 'state', 'list', 'nokeys') == b'' and
             run(cutoff, 3, IP, 'xfrm', 'policy', 'list') == b'' and _p_routes(cutoff, run=run) == before,
             'P_TEARDOWN')
        return True

    def remove(name):
        need(os.path.samestat(WORK.lstat(), work_id), 'WORK_OWNER_LOST')
        path = WORK/name
        try:
            st = path.lstat()
        except FileNotFoundError:
            return
        need(st.st_uid == 0 and (stat.S_ISFIFO(st.st_mode) if name == 'control' else stat.S_ISREG(st.st_mode)),
             'WORK_OWNER_LOST')
        path.unlink()

    if cleanup.attempt('lac-work-proof', verify_work) is True:
        cleanup.attempt('lac-work-control', remove, 'control')
        cleanup.attempt('lac-work-pid', remove, 'pid')
        def rmdir():
            need(os.path.samestat(WORK.lstat(), work_id), 'WORK_OWNER_LOST')
            WORK.rmdir()
        cleanup.attempt('lac-work-directory', rmdir)


def _recovery_pin(stack, cleanup, name, context):
    value = context.__enter__()
    stack.callback(cleanup.attempt, name, context.__exit__, None, None, None)
    return value


@contextmanager
def _dial(prep, gate, deadline, password, psk, local, peer, record, retain=None, *, insertion=False, insert_failure=None,
          cleanup=None):
    gate()
    stock.guest_identity('P', prep.p_boot, prep.p_dmi)
    _p_device(deadline)
    _lac_pins(Path('/'))
    before = _p_routes(deadline)
    need(_inactive(deadline, *SERVICES, *stock.SERVICES) and not any(os.path.lexists(p) for p in
         (WORK, '/run/charon.pid', '/run/starter.charon.pid', '/run/charon.ctl', '/run/ppp0.pid')) and
         _native(deadline, 3, IP, 'xfrm', 'state', 'list', 'nokeys') == b'' and
         _native(deadline, 3, IP, 'xfrm', 'policy', 'list') == b'', 'P_LAC_PREIMAGE')
    gate()
    record({'kind': 'fork-ppp-dial-intent', 'role': 'P'})
    WORK.mkdir(mode=0o700)
    work_id = WORK.lstat()
    owned = {}
    private = (password, psk)
    ipsec_files = {}
    attempted, stopped = set(), set()
    in_ppp = False
    def stop(unit, identity):
        if cleanup is None:
            _stop_lac_unit(unit, identity, retain, private)
        else:
            # Leave the other original unit its own attempt within this same end.
            end = cleanup.end-scaled(2) if unit == XL_UNIT and IPSEC_UNIT in owned else cleanup.end
            _stop_lac_unit(unit, identity, deferred_retain, private, cutoff=end, observe_stopped=stopped.add, cleanup=cleanup)

    def primary_snapshot(item):
        if cleanup is None and in_ppp and retain is not None:
            _ppp_failure_snapshot(prep, time.monotonic()+scaled(17), private, item['code'], retain)

    def stage(cfg):
        if cleanup is None:
            ipsec_files.update(_stage_lac_ipsec(cfg))
        else:
            _stage_lac_ipsec(cfg, cleanup=cleanup, owned=ipsec_files)

    reports = []
    def queue_report(*args):
        reports.append(args)

    def finish_recovery():
        _dispose_recovery_lac(cleanup, attempted, stopped, ipsec_files, work_id, before)
        for args in reports:
            if cleanup.left() <= 0:
                cleanup.attempt('lac-evidence-deadline', need, False, 'DEADLINE')
                break
            cleanup.attempt('lac-evidence', retain, *args)
        if not cleanup.errors and cleanup.left() > 0:
            cleanup.attempt('lac-closed-record', record, {'kind':'fork-ppp-lac-closed','role':'P','fabricUnchanged':True})

    deferred_retain = queue_report if cleanup is not None and retain is not None else retain
    with (ExitStack() if cleanup is not None else nullcontext()) as files:
        if cleanup is not None:
            files.callback(finish_recovery)
        paths_context = _memconfigs(password, psk, stage=stage, **({'cleanup':cleanup} if cleanup is not None else {}))
        with (paths_context as paths,
              _lac_unwind(stop, primary_snapshot, _lac_stop_state, deferred_retain, insert_failure=insert_failure,
                          **({'recovery_cleanup':cleanup} if cleanup is not None else {})) as own,
              ExitStack() as pins):
            del password, psk
            def diagnose(unit, fault):
                # Recovery keeps the bounded failure ledger; a new diagnostic
                # child or a broken report must not delay original-unit stop.
                if cleanup is None and retain is not None:
                    try:
                        _lac_start_diagnostic(unit, str(fault), min(deadline, time.monotonic()+scaled(8)), private, retain)
                    except (RuntimeError, OSError, ValueError, sp.SubprocessError):
                        record({'kind':'fork-ppp-unit-diagnostic-unavailable'})

            def start(unit):
                gate()
                remaining = int(_remaining(deadline, 900))
                phase = 'ipsec' if unit == IPSEC_UNIT else 'xl2tpd'
                record({'kind':'fork-ppp-lac-unit-intent','phase':phase})
                attempted.add(unit)
                try:
                    _native(deadline, 18 if unit == IPSEC_UNIT else 5, *_systemd_argv(unit, remaining, paths))
                    identity = _invocation(_service(deadline, unit), unit)
                except Hold as fault:
                    diagnose(unit, fault)
                    raise
                own(unit, identity)
                owned[unit] = identity
                record({'kind':'fork-ppp-lac-unit-ready','phase':phase})

            start(IPSEC_UNIT)
            ike_end = min(deadline, time.monotonic()+scaled(25))
            try:
                _wait(ike_end, gate, lambda: _ipsec_ready(ike_end), bool)
            except Hold as fault:
                if cleanup is None and retain is not None and str(fault) == 'FORK_PPP_DEADLINE':
                    try:
                        _ike_timeout_snapshot(prep, min(deadline,time.monotonic()+scaled(23)), private, retain)
                    except (RuntimeError,OSError,ValueError,sp.SubprocessError):
                        record({'kind':'fork-ppp-ike-diagnostic-unavailable'})
                diagnose(IPSEC_UNIT, fault)
                raise
            in_ppp = True
            start(XL_UNIT)
            link_end = min(deadline, time.monotonic()+scaled(25))
            def fifo():
                try:
                    st = (WORK/'control').lstat()
                except FileNotFoundError:
                    return False
                need(stat.S_ISFIFO(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077, 'CONTROL_FIFO')
                return True
            _wait(link_end, gate, fifo, bool)
            need(_ipsec_ready(link_end), 'IPSEC_NOT_READY')
            record({'kind':'fork-ppp-lac-connect-intent'})
            if insertion:
                dial_started = time.monotonic()
                hard_end = _insertion_ppp_end(dial_started,deadline if cleanup is None else cleanup.end)
                if cleanup is not None:
                    cleanup.end = min(cleanup.end, hard_end)
                    link_end = min(link_end, hard_end-scaled(INSERT_CLEANUP_SECONDS))
            try:
                _native(link_end, 4, '/usr/sbin/xl2tpd-control', '-c', str(WORK/'control'), 'connect-lac', LOGIN)
            except Hold as fault:
                if str(fault) == 'FORK_PPP_NATIVE_STATUS':
                    raise Hold('FORK_PPP_LAC_CONNECT_REFUSED') from fault
                raise
            record({'kind':'fork-ppp-lac-connect-ack'})
            link = _wait(link_end, gate, _read_p_link, lambda v: v is not None)
            need(link[1] == (local, peer), 'IPCP_PEER')
            xp = owned[XL_UNIT]
            pp = observer.ppp_pid('ppp0')
            netns = os.stat('/proc/self/ns/net').st_ino
            ppp_proc = observer.process(pp, observer.PPP, xp[2], netns, parent=xp[1])
            if insertion:
                if cleanup is None:
                    events = pins.enter_context(observer.link_monitor())
                    pidfd = pins.enter_context(observer.pin_process(pp))
                else:
                    events = _recovery_pin(pins, cleanup, 'lac-link-monitor', observer.link_monitor())
                    pidfd = _recovery_pin(pins, cleanup, 'lac-pidfd', observer.pin_process(pp))
                epoch = _lac_epoch(xp[1],pp,pidfd,ppp_proc,link[0])

            def check(end=deadline):
                gate()
                end = min(end,hard_end if insertion else deadline)
                if insertion:
                    observer.drain(events, link[0], 'ppp0')
                    observer.process_live(pidfd)
                need(observer.link('ppp0') == link and observer.ppp_pid('ppp0') == pp and
                     observer.process(pp, observer.PPP, xp[2], netns, parent=xp[1]) == ppp_proc and
                     all(_invocation(_service(end, name), name) == owner for name,owner in owned.items()) and
                     _ipsec_ready(end), 'P_SESSION_CHANGED')
                try:
                    _p_active_routes(before, _p_routes(end), local, peer)
                except FabricChanged as fault:
                    if retain is not None:
                        try:
                            raw = json.dumps({'kind':'fork-ppp-fabric','reason':str(fault),'boot':prep.p_boot,
                                              'tables':fault.tables}, sort_keys=True,separators=(',',':')).encode()
                            deferred_retain(stock.sha(raw),raw)
                        except (RuntimeError,OSError,ValueError):
                            if cleanup is None:
                                record({'kind':'fork-ppp-fabric-diagnostic-unavailable'})
                    raise
                if insertion:
                    need(_lac_epoch(xp[1],pp,pidfd,ppp_proc,link[0]) == epoch, 'P_SESSION_CHANGED')
                    observer.drain(events, link[0], 'ppp0')
                    observer.process_live(pidfd)
                    _remaining(end, 1)
            work_end = hard_end-scaled(INSERT_CLEANUP_SECONDS) if cleanup is not None and insertion else deadline
            check(work_end)
            yield (check,epoch,hard_end) if insertion else check
            check(work_end)
    if cleanup is not None:
        return
    # Known local teardown only. Any missing start ACK or lost ownership is a
    # HOLD and leaves the original VM owner responsible for disposal.
    cutoff = time.monotonic()+scaled(5)
    need(os.path.samestat(WORK.lstat(), work_id) and
         _native(cutoff, 3, IP, 'xfrm', 'state', 'list', 'nokeys') == b'' and
         _native(cutoff, 3, IP, 'xfrm', 'policy', 'list') == b'' and _p_routes(cutoff) == before, 'P_TEARDOWN')
    _remove_lac_ipsec(ipsec_files)
    for name in ('control', 'pid'):
        try:
            st = (WORK/name).lstat()
        except FileNotFoundError:
            continue
        need(st.st_uid == 0 and (stat.S_ISFIFO(st.st_mode) if name == 'control' else stat.S_ISREG(st.st_mode)), 'WORK_OWNER_LOST')
        (WORK/name).unlink()
    WORK.rmdir()
    record({'kind': 'fork-ppp-lac-closed', 'role': 'P', 'fabricUnchanged': True})


# Executed only over the fixture's pinned OpenSSH handle to the exact R1.
# No credential files, shell-built operands, or mutation commands.
_R1_IDENTITY = r'''
import hashlib,json,os,stat,subprocess,sys
from pathlib import Path
from vm_timing import scaled
nonce,boot,dmi = sys.argv[1:4]
assert os.geteuid() == 0 and Path('/proc/1/comm').read_bytes() == b'systemd\n'
root = Path('/dev/vda1').lstat()
assert stat.S_ISBLK(root.st_mode) and root.st_rdev == Path('/').stat().st_dev
assert Path('/proc/sys/kernel/random/boot_id').read_text().strip() == boot
assert Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == dmi
cfg = json.loads(Path('/run/c3-testb/manifest.json').read_bytes())
assert cfg['role'] == 'R1' and cfg['mac'] == '52:54:00:77:57:03' and 'relay_debs' in cfg['files']
assert Path('/sys/class/net/test0/address').read_text().strip() == cfg['mac']
'''
_R1_READ = _R1_IDENTITY + r'''
assert len(sys.argv) == 4
units = ['xray.service','strongswan-starter.service','xl2tpd.service','celerity-rebuild-l2tp-network.service']
props = 'LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup'
rows = []
for unit in units:
    out = subprocess.run(['/usr/bin/systemctl','show','-p',props,unit], timeout=scaled(3), stdin=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True).stdout
    assert len(out) < 2048
    lines = out.decode('ascii').splitlines()
    row = dict(line.split('=',1) for line in lines)
    assert len(lines) == len(row) == 6 and row.keys() == set(props.split(','))
    rows.append(row)
main = Path('/usr/local/etc/xray/config.json')
assert not main.is_symlink() and 0 < main.stat().st_size <= 4194304
machine = Path('/etc/machine-id').read_text().strip()
with main.open('rb') as f:
    sha = hashlib.file_digest(f,'sha256').hexdigest()
print(json.dumps(dict(nonce=nonce,machine=machine,main=sha,units=rows)))
'''


def _r1_read(prep, deadline, *, installed):
    nonce = uuid4().hex
    payload = shlex.join(['/usr/bin/env', f'TCG_SLOWDOWN={scaled(1)}', '/usr/bin/python3', '-IBu', '-c', embed(_R1_READ.encode()).decode(), nonce, prep.r_boot, prep.r_dmi])
    row = json.loads(_native(deadline, 20, *vm_guest.ssh_argv('R1'), 'exec '+payload, env=vm_guest.ENV))
    need(type(row) is dict and row.keys() == {'nonce', 'machine', 'main', 'units'} and row['nonce'] == nonce and
         stock.literal(r'[a-f0-9]{32}', row['machine']) and stock.literal(HEX64, row['main']) and
         type(row['units']) is list and len(row['units']) == len(R1_UNITS), 'R1_NATIVE_READ')
    for i, (unit, status) in enumerate(zip(R1_UNITS, row['units'])):
        if i < (3 if installed else 1):
            need(status['LoadState'] == 'loaded', 'R1_NATIVE_STATE')
            _invocation(status, unit)
        elif installed:
            need((status['LoadState'], status['ActiveState'], status['SubState'], status['MainPID']) ==
                 ('loaded','active','exited','0'), 'R1_NATIVE_NETWORK')
        else:
            need((status['ActiveState'], status['SubState'], status['MainPID']) == ('inactive','dead','0'), 'R1_NATIVE_PREIMAGE')
    return row


_DIRECT_NAMES = ('rebuildRelayDirectHost.py', 'rebuildRelayStockRuntime.py',
                 '../modules/relay-l2tp/node-artifacts/l2tp/ensure-xl2tpd-unit.py')
_R1_DIAG_BODY = (
    f'unit_names = {vm_guest.R1_SNAPSHOT_UNITS!r}\nlabels = {vm_guest.R1_UNIT_LABELS!r}\n'
    f'presence = {vm_guest.R1_UNIT_PRESENCE!r}\nfiles = {vm_guest.R1_DIAGNOSTIC_FILES!r}\n'
    f'seed_unit = {vm_guest.SEED_SERVICE!r}\n' + r'''
import base64,re,time,traceback,types
wire = sys.stdin.buffer.read((1<<20)+1)
assert 0 < len(wire) <= 1<<20 and hashlib.sha256(wire).hexdigest() == sys.argv[4]
assert Path('/etc/machine-id').read_text().strip() == sys.argv[5]
sources = json.loads(wire)
assert len(sources) == len(files)
modules = []
for name, source in zip(files, sources):
    module = types.ModuleType('testb_observe_'+name.removesuffix('.py').replace('-','_'))
    module.__file__ = name
    sys.modules[module.__name__] = module
    exec(compile(base64.b64decode(source, validate=True), name, 'exec'), module.__dict__)
    modules.append(module)
host,runtime,ensure = modules
host.C3_STOCK_RUNTIME,host.C3_STOCK_ENSURE = runtime.__dict__,ensure.__dict__
host.DEADLINE = time.monotonic()+scaled(14)

# Call only the same read-only observations used by pending_native. Reject
# manager writers and any dpkg command outside the fixed query vocabulary.
def read_only(fn):
    def check(*argv, **kwargs):
        binary,*args = argv
        if binary == '/usr/bin/systemctl':
            verb = next((s for s in args if not s.startswith('-')), None)
            assert verb in ('show','list-jobs')
        else:
            assert (binary == '/usr/bin/dpkg-query' and args[0] in ('-W','-S') or
                    binary == '/usr/bin/dpkg-divert' and args[0] == '--truename')
        return fn(*argv, **kwargs)
    return check
host.command = read_only(host.command)
host.stock_runtime_command = read_only(host.stock_runtime_command)

def safe(value):
    return value if value is None or re.fullmatch(r'[-/a-zA-Z0-9_.:@]{0,170}', value) else '[nonstandard]'

units = dict.fromkeys(unit_names)
pending,ike_native,outcome,refusals = 'unobserved',None,'refused',[]
try:
    observed = {}
    for name in unit_names:
        props = host.unit(name)
        observed[name] = props
        units[name] = {**{k:safe(props.get(k)) for k in labels}, **{k:bool(props.get(k)) for k in presence}}
    xl,ike = (observed[name] for name in unit_names)
    pending = host.pending_xl(xl) or 'native'
    ike_native = bool(host.removal_native(ike, host.IKE, {'units': {host.IKE: ike}}, installed=False))
    if pending == 'native':
        outcome = 'not-needed'
    else:
        host.pending_native(xl, ike, pending)
        outcome = 'accepted'
except Exception as err:
    while err is not None and len(refusals) < 3:
        code = str(err) if isinstance(err, (host.Refusal,runtime.Refusal)) else 'NATIVE_OBSERVER_FAILED'
        frames = [[f.filename,f.lineno,f.name] for f in traceback.extract_tb(err.__traceback__) if f.filename in files]
        refusals.append({'code': code if re.fullmatch(r'[A-Z0-9_]{1,70}', code) else 'NATIVE_OBSERVER_FAILED',
                         'frames':frames[-8:]})
        err = err.__context__
seed,manager_jobs = None,None
try:
    boot_service = host.unit(seed_unit)
    seed = {**{k:safe(boot_service.get(k)) for k in ('Type','ActiveState','SubState','MainPID')},
            'Job':bool(boot_service.get('Job'))}
    jobs = runtime.ctl(host.stock_runtime_command, 'list-jobs', '--no-legend', '--plain')
    manager_jobs = dict(exit=jobs.returncode,stdoutBytes=len(jobs.stdout.encode()),stderrBytes=len(jobs.stderr.encode()),
                        empty=jobs.returncode == 0 and jobs.stdout == '' and jobs.stderr == '')
except (host.Refusal, subprocess.SubprocessError, OSError, ValueError):
    pass  # an unavailable query is evidence distinct from an empty queue
print(json.dumps(dict(nonce=nonce,units=units,pending=pending,ikeNative=ike_native,outcome=outcome,refusals=refusals,
                      ensureUnitSha256=hashlib.sha256(ensure.UNIT).hexdigest(), seedService=seed, managerJobs=manager_jobs)))
''')
_R1_UNIT_DIAG = _R1_IDENTITY + _R1_DIAG_BODY


_IKE_PROBE = (f'caps = {vm_guest.IKE_SNAPSHOT_COMMANDS!r}\n'
              f'ppp_caps = {vm_guest.PPP_SNAPSHOT_COMMANDS!r}\n' + r'''
import json, os, re, subprocess, sys
from pathlib import Path
from vm_timing import scaled
role, expected_boot = sys.argv[1:3]
assert role in ('P','R1') and Path('/proc/sys/kernel/random/boot_id').read_text().strip() == expected_boot
options = json.loads(sys.stdin.buffer.read(4096))
private = options.get('private',[])
base = options.get('nftRoot')
assert role == 'P' or not (private or base)
assert base is None or re.fullmatch(r'/var/lib/c3-testb-panel/ike-nft-[a-z0-9_]+',base)
journal = ('/usr/bin/journalctl','-b','--no-pager','-q','-o','short-monotonic','-n','120')
argvs = dict(statusall=('/usr/sbin/ipsec','statusall'),
             journal=(*journal,'-u','strongswan-starter.service','-u','c3-testb-lac-ipsec.service'),
             nft=((base or '')+'/usr/sbin/nft','-a','list','ruleset'),
             xfrmState=('/usr/sbin/ip','xfrm','state','list','nokeys'),
             xfrmPolicy=('/usr/sbin/ip','xfrm','policy','list','nosock'),
             ssUdp=('/usr/bin/ss','-uanp','( sport = :500 or sport = :4500 or dport = :500 or dport = :4500 )'),
             kernelDenied=(*journal,'-k','--grep=DENIED'))
if options.get('ppp') is True:
    assert base is None
    caps = ppp_caps
    j = (*journal[:-1],'150')
    units = ('-u','xl2tpd.service','-u','c3-testb-lac-*.service') if role == 'P' else ('-u','xl2tpd.service')
    control = ('/var/run/xl2tpd/l2tp-control', '/run/c3-testb/lac/control') if role == 'P' else ('/var/run/xl2tpd/l2tp-control',)
    argvs = dict(journal=(*j,*units), pppdJournal=(*j,'-t','pppd'), pppLinks=('/usr/sbin/ip','-d','link','show','type','ppp'),
                 ipAddr=('/usr/sbin/ip','addr'), control=('/usr/bin/stat','-c','%n %F mode=%a uid=%u gid=%g','--',*control),
                 ssUdp=('/usr/bin/ss','-uanp','( sport = :1701 or dport = :1701 )'),
                 xfrmState=('/usr/sbin/ip','-s','xfrm','state','list','nokeys'),
                 kernelJournal=(*j,'-k','--grep=DENIED|ppp|l2tp'), l2tpSessions=('/usr/sbin/ip','l2tp','show','session'),
                 pppol2tp=('/usr/bin/cat','/proc/net/pppol2tp'))

def sanitize(raw, cap):
    text = raw.decode('utf-8','replace')
    for secret in private:
        if secret:
            text = text.replace(secret, '[redacted]')
    text = re.sub(r'[^\x20-\x7e\n]', '?', text)
    lines = []
    for line in text.split('\n'):
        if re.search(r'(?i)\b(?:password|psk|authorization|cookie|private key)\s*(?:[=:]|literal\b)|'
                     r'\b(?:chap response|pap authreq)\b|-----BEGIN', line):
            line = '[redacted]'
        elif re.match(r'^\s*(?:auth(?:-trunc)?|enc|aead)\s', line):
            line = re.sub(r'(?i)\b0x[0-9a-f]+\b','[redacted]',line)
        lines.append(line)
    text = '\n'.join(lines)
    return text[-cap:], len(text)>cap

commands = {}
for key, argv in argvs.items():
    env = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','HOME':'/root'}
    if key == 'nft' and base:
        env['LD_LIBRARY_PATH'] = base+'/usr/lib/x86_64-linux-gnu'
    try:
        p = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=scaled(1.75))
        out, a = sanitize(p.stdout, caps[key]); err, b = sanitize(p.stderr, 256)
        commands[key] = {'exit':p.returncode,'stdout':out,'stderr':err,'truncated':a or b}
    except (OSError, subprocess.SubprocessError):
        commands[key] = {'exit':None,'stdout':'','stderr':'','truncated':False}
print(json.dumps(dict(boot=expected_boot, commands=commands, error=None), separators=(',',':')))
''')
_R1_IKE_PROBE = _R1_IDENTITY + r'''
assert len(sys.argv) == 4
sys.argv[1:] = ['R1',boot]
''' + _IKE_PROBE


@contextmanager
def _p_nft_reader(prep, deadline):
    # P deliberately does not install or start nftables. Reopen pinned
    # Debian payloads only in private guest scratch to read the live ruleset.
    if Path('/usr/sbin/nft').is_file():
        yield None
        return
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(prefix='ike-nft-', dir=vm_guest.PANEL_RUNTIME) as tmp:
        try:
            raw = stock.read_owned(LAC_ARCHIVE, 0o400, stock.MAX_ARCHIVE)
            debs = stock.verified_debs(raw, prep.archive_sha256)
            pins = {k:v for k,v in stock.PINS.items() if k not in stock.LAC_PINS}
            files = stock.stage({k:debs[k] for k in pins}, Path(tmp), pins=pins)
            for path in files:
                _native(deadline, 2, '/usr/bin/dpkg-deb', '-x', path, tmp)
        except (Hold, stock.Hold, OSError):
            yield None  # still collect every other diagnostic independently
        else:
            yield tmp


def _peer_failure_snapshot(prep, deadline, private, retain, *, kind, reason):
    from contextlib import nullcontext
    ppp_snapshot = kind == 'fork-ppp-ppp'
    def sample(role, boot):
        try:
            if role == 'P':
                with (nullcontext(None) if ppp_snapshot else _p_nft_reader(prep, deadline)) as base:
                    data = json.dumps({'private':private,'nftRoot':base,'ppp':ppp_snapshot}).encode()
                    raw = _native(deadline, 18, '/usr/bin/python3', '-IBu', '-c', embed(_IKE_PROBE.encode()).decode(), role, boot,
                                  data=data, env={**stock.ENV, **timing_env()})
            else:
                args = ['/usr/bin/env', f'TCG_SLOWDOWN={scaled(1)}','/usr/bin/python3','-IBu','-c',
                        embed(_R1_IKE_PROBE.encode()).decode(),uuid4().hex,boot,prep.r_dmi]
                data = json.dumps({'ppp':ppp_snapshot}).encode()
                raw = _native(deadline, 18, *vm_guest.ssh_argv('R1'), 'exec '+shlex.join(args), env=vm_guest.ENV, data=data)
            result = json.loads(raw)
            need(type(result) is dict and result.get('boot') == boot, 'IKE_OBSERVER')
            return result
        except (Hold, OSError, ValueError, TypeError):
            return {'boot':boot,'commands':{},'error':'OBSERVER_UNAVAILABLE'}

    with ThreadPoolExecutor(max_workers=2) as tasks:
        p = tasks.submit(sample,'P',prep.p_boot)
        r = tasks.submit(sample,'R1',prep.r_boot)
        receipt = {'kind':kind,'reason':reason,'sides':{'P':p.result(),'R1':r.result()}}
    raw = json.dumps(receipt,sort_keys=True,separators=(',',':')).encode()
    if len(raw) > vm_guest.EVIDENCE_MAX:
        for side in receipt['sides'].values():
            for command in side['commands'].values():
                if len(command['stdout']) > 768:
                    command['stdout'] = command['stdout'][-768:]
                    command['truncated'] = True
        raw = json.dumps(receipt,sort_keys=True,separators=(',',':')).encode()
    retain(stock.sha(raw),raw)


def _ike_timeout_snapshot(prep, deadline, private, retain):
    _peer_failure_snapshot(prep, deadline, private, retain, kind='fork-ppp-ike', reason='FORK_PPP_DEADLINE')


def _ppp_failure_snapshot(prep, deadline, private, reason, retain):
    _peer_failure_snapshot(prep, deadline, private, retain, kind='fork-ppp-ppp', reason=reason)


def _direct_unit_sources(app=Path('/app')):
    services = app/'src/services'
    manifest = json.loads((services/'rebuildRelayDirectPayload.json').read_bytes())
    named = {row['path']: row for row in manifest['sources']}
    need(len(named) == len(manifest['sources']), 'R1_UNIT_SOURCE')
    sources = []
    for path in _DIRECT_NAMES:
        enrolled = named[path]
        source = (services/path).read_bytes()
        need(len(source) == enrolled['size'] and stock.sha(source) == enrolled['sha256'], 'R1_UNIT_SOURCE')
        sources.append(base64.b64encode(source).decode('ascii'))
    raw = json.dumps(sources, separators=(',', ':')).encode()
    need(0 < len(raw) <= 1 << 20, 'R1_UNIT_SOURCE')
    return raw


def _r1_unit_snapshot(prep, deadline, binding, retain, record):
    nonce = uuid4().hex
    raw = _direct_unit_sources()
    payload = shlex.join(['/usr/bin/env', f'TCG_SLOWDOWN={scaled(1)}', '/usr/bin/python3', '-IBu', '-c',
                          embed(_R1_UNIT_DIAG.encode()).decode(), nonce, prep.r_boot, prep.r_dmi,
                          stock.sha(raw), binding['machineId']])
    row = json.loads(_native(deadline, 22, *vm_guest.ssh_argv('R1'), 'exec '+payload, env=vm_guest.ENV, data=raw))
    need(type(row) is dict and row.pop('nonce', None) == nonce and
         not row.keys() & {'kind','bootId','nodeId'}, 'R1_UNIT_SNAPSHOT')
    raw = json.dumps({**row, 'kind':'r1-unit-snapshot', 'nodeId':binding['nodeId'], 'bootId':prep.r_boot},
                     sort_keys=True, separators=(',', ':')).encode()
    pin = stock.sha(raw)
    retain(pin, raw)
    record({'kind':'fork-ppp-r1-units-before-install', 'evidenceSha256':pin})
    # Keep the non-empty/unavailable observation, but never dispatch Install
    # on anything other than the exact successful empty query.
    need(row.get('managerJobs') == {'exit':0,'stdoutBytes':0,'stderrBytes':0,'empty':True}, 'R1_MANAGER_JOBS')


def _host_pin():
    lines = stock.read_owned(stock.RUN/'known_hosts', 0o600, 4096).splitlines()
    matches = [line.split() for line in lines if line.split() and line.split()[0] == R1.encode()]
    need(len(matches) == 1 and len(matches[0]) == 3 and matches[0][1] == b'ssh-ed25519', 'HOST_KEY')
    raw = base64.b64decode(matches[0][2], validate=True)
    need(len(raw) == 51 and raw.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'), 'HOST_KEY')
    return stock.sha(raw)


def _r1_receipt(receipt, prep):
    need(type(receipt) is dict and receipt.get('kind') == 'r1-stock-prep-receipt' and
         receipt.get('role') == 'R1' and receipt.get('status') == stock.PREPARED and receipt.get('sshExit') == 0 and
         receipt.get('sshInterrupted') is False and receipt.get('reason') is None and
         receipt.get('boot') == prep.r_boot and receipt.get('dmi') == prep.r_dmi and
         receipt.get('archiveSha256') == prep.archive_sha256 and stock.literal(HEX64, receipt.get('sourceSha256')) and
         type(receipt.get('actorFrames')) is list, 'R1_PACKAGE_RECEIPT')
    epoch = stock.Epoch(receipt.get('nonce'), prep.r_boot, prep.r_dmi, prep.archive_sha256)
    stock.actor_args(epoch, stock.MAX_SECONDS)
    raw = b''.join(json.dumps(row).encode()+b'\n' for row in receipt['actorFrames'])
    rows = stock.frames(raw, epoch)
    need(rows and rows[-1]['kind'] == 'prepared' and rows[-1]['pppOpen'] in ('guest-node-created','kernel-node-present'),
         'R1_DEVICE_RECEIPT')


def _state_view(row, binding, previous=None):
    key = {'node': binding['nodeId'], 'machineId': binding['machineId'], 'status': 'installed',
           'desiredState': 'installed', 'routingMode': 'follow-relay', 'routingVersion': 1, 'secretRevision': 1}
    need(type(row) is dict and set(row) == key.keys() | {'owner', 'local', 'cidr', 'fwmark', 'routeTable'} and
         all(type(row[k]) is type(value) and row[k] == value for k,value in key.items()) and
         row['owner'] is True, 'INSTALL_MAJORITY')
    network = ipaddress.IPv4Network(row['cidr'])
    local = ipaddress.IPv4Address(row['local'])
    need(network.prefixlen == 24 and network.network_address.packed[:2] == b'\x0a\xff' and
         16 <= network.network_address.packed[2] <= 239 and str(network) == row['cidr'] and str(local) == row['local'],
         'INSTALL_POOL')
    need(local == network.network_address+1 and (previous is None or row == previous), 'INSTALL_MAJORITY')
    return network


def _account(row, login, binding, network):
    need(type(row) is dict and set(row) == {'login','node','ip','enabled','synced'} and row['login'] == login and
         row['node'] == binding['nodeId'] and row['enabled'] is True and row['synced'] is True, 'ACCOUNT_MAJORITY')
    ip = ipaddress.IPv4Address(row['ip'])
    need(str(ip) == row['ip'] and network.network_address+10 <= ip <= network.network_address+250, 'ACCOUNT_IP')
    return str(ip)


def _stock_calls(session, readback, binding, deadline, gate, native, record, password, *, before_install,
                 continuation=False, after_install=None, observe_install=None):
    """Execute stock wire and compare independently read opening/grant/install/account stages."""
    need(observe_install is None or session._five_fixed and not continuation, 'FIVE_INSTALL_SCOPE')
    base = RELAY_ROUTE.format(node=binding['nodeId'])
    discovery = {k:v for k,v in binding.items() if k != 'machineId'}
    def read():
        gate()
        row = readback(min(_remaining(deadline, 8), session.check()))
        gate()
        need(type(row) is dict and row.keys() == {'cards','grants','states','accounts','locks','pending'}
             and all(type(row[k]) is list for k in ('cards','grants','states','accounts'))
             and row['cards'] == [binding] and type(row['locks']) is int and row['locks'] == 0
             and type(row['pending']) is int and row['pending'] == 0, 'MAJORITY_SCOPE')
        return row
    def post(label, path, body, *, status=200, cap=18):
        gate()
        record({'kind': 'fork-ppp-panel-intent', 'phase': label, 'nodeId': binding['nodeId']})
        try:
            reply = session.request('POST', path, expect=status, json_body=body,
                                    timeout=min(_remaining(deadline, cap), session.check()),
                                    **({'install_continuation': True} if continuation and label == 'confirm' else {}))
        except Exception:
            raise Hold('FORK_PPP_'+label.upper()+'_NO_ACK') from None
        gate()
        need(type(reply) is dict, label.upper()+'_ACK')
        return reply

    def exact(reply, expected, phase):
        need(reply == expected and all(type(reply[k]) is type(v) for k,v in expected.items()), phase+'_ACK')

    @contextmanager
    def ack_boundary(phase):
        try:
            yield
        except Exception:
            session._unknown = True
            status = 'inconclusive'
            # Best effort, under the existing clock. A durable row is not a
            # substitute for the lost ACK or native proof, even when observed.
            with suppress(Exception):
                observed = read()
                need(observed['grants'] == [binding], 'UNCERTAIN_GRANT')
                if phase == 'confirm':
                    need(not (observed['states'] or observed['accounts']), 'UNCERTAIN_GRANT')
                else:
                    need(len(observed['states']) == len(observed['accounts']) == 1, 'UNCERTAIN_INSTALL')
                    owner = observed['states'][0]
                    _account(observed['accounts'][0], 'relay-bootstrap', binding, _state_view(owner, binding))
                    TproxyPolicy(owner['cidr'], owner['fwmark'], owner['routeTable'])
                status = 'majority-observed'
            with suppress(Exception):
                record({'kind': 'fork-ppp-uncertain-read', 'phase': phase+'-'+status})
            raise

    opening = read()
    need(not (opening['grants'] or opening['states'] or opening['accounts']), 'NONPRISTINE_MAJORITY')
    first = post('probe', base+'/admission/probe', {})
    one = first.get('challenge')
    need(stock.literal(HEX64, one), 'PROBE_ACK')
    exact(first, {**discovery, 'challenge': one, 'sshHostKeyType': 'ssh-ed25519'}, 'PROBE')
    second = post('verify', base+'/admission/verify', {'challenge': one})
    two = second.get('challenge')
    need(stock.literal(HEX64, two) and two != one, 'VERIFY_ACK')
    exact(second, {**binding, 'challenge': two, 'sshHostKeyType': 'ssh-ed25519'}, 'VERIFY')
    install_body = {}
    with ack_boundary('confirm'):
        confirmed = post('confirm', base+'/admission/confirm', {'challenge': two})
        if continuation:
            ticket = confirmed.get('continuationTicket')
            need(stock.literal(HEX64, ticket), 'CONFIRM_ACK')
            install_body = {'continuationTicket': ticket}
            del ticket
        exact(confirmed, {**binding, **install_body}, 'CONFIRM')
    del first, second, one, two, confirmed
    grant = read()
    need(grant['grants'] == [binding] and not (grant['states'] or grant['accounts']), 'GRANT_MAJORITY')
    record({'kind': 'fork-ppp-grant-verified', 'nodeId': binding['nodeId']})
    node = binding['nodeId']
    before_install()
    record({'kind': 'fork-ppp-install-path', 'phase': 'continuation' if continuation else 'existing-grant', 'nodeId': node})
    with ack_boundary('install'):
        exact(post('install', base+'/install', install_body, cap=150),
              {'executionMode':'rebuild','status':'installed','nodeId':node}, 'INSTALL')
    del install_body
    def installed_majority():
        installed = read()
        need(installed['grants'] == [binding] and len(installed['states']) == len(installed['accounts']) == 1, 'INSTALL_ROSTER')
        owner = installed['states'][0]
        network = _state_view(owner, binding)
        try:
            tproxy = TproxyPolicy(owner['cidr'], owner['fwmark'], owner['routeTable'])
        except TrafficRefused:
            raise Hold('FORK_PPP_INSTALL_POLICY') from None
        default = _account(installed['accounts'][0], 'relay-bootstrap', binding, network)
        return owner, network, tproxy, default
    def installed_native():
        target = native()
        need(target['machine'] == binding['machineId'], 'R1_INSTALL_IDENTITY')
        return target
    if observe_install is None:
        majority, target = installed_majority(), installed_native()
    else:
        # Both readers have the exact Install ACK and original R1 binding;
        # neither remaining proof is a substitute for the other.
        majority = observe_install(installed_majority,'install-majority')
        target = observe_install(installed_native,'install-native')
        need(majority is not None and target is not None, 'FIVE_READ_HOLD')
    owner, network, tproxy, default = majority
    record({'kind': 'fork-ppp-install-verified', 'nodeId': node, 'mainSha256': target['main'],
            'network': asdict(tproxy)})
    if after_install is not None:
        after_install(owner, default)
    need(post('account', ACCOUNT, {'login': LOGIN, 'password': password}, status=201, cap=70) ==
         {'executionMode':'rebuild','status':'created','login':LOGIN,'relayCount':1}, 'ACCOUNT_ACK')
    accounts = read()
    need(accounts['grants'] == [binding] and accounts['states'] == [owner] and len(accounts['accounts']) == 2, 'ACCOUNT_ROSTER')
    roster = {row['login']: row for row in accounts['accounts']}
    need(set(roster) == {'relay-bootstrap', LOGIN} and _account(roster['relay-bootstrap'], 'relay-bootstrap', binding, network) == default,
         'ACCOUNT_ROSTER')
    local = _account(roster[LOGIN], LOGIN, binding, network)
    need(local != default, 'ACCOUNT_ALIAS')
    record({'kind': 'fork-ppp-account-verified', 'nodeId': node})
    reveal = post('psk', base+'/psk/reveal', {})
    need(reveal.keys() == {'secret'} and stock.literal(SECRET, reveal['secret']), 'PSK_ACK')
    return local, owner['local'], reveal['secret'], tproxy


class _FiveOrdinary:
    """Keep failed observations separate from write uncertainty and cleanup authority.

    Reuse the stock five-relay seed, Install join and native/CHAP readers. The
    continuation policy lives here, where the original LAC lifetime is owned.
    """
    def __init__(self, wire):
        self.wire = wire
        self.held = False
        self.active_native_verified = False
        self.active_verified = False

    def fail(self, phase, *, kind='five-read-hold'):
        self.held = True
        self.wire.record({'kind':kind,'phase':phase})

    def observe(self, operation, phase=None):
        self.wire.gate()
        try:
            result = operation()
        except (RuntimeError, OSError, ValueError, TypeError, KeyError, sp.SubprocessError):
            # An observer refusal isn't a loss of the enclosing live gate.
            # Recheck it rather than treating all errors as permission to proceed.
            self.wire.gate()
            if phase is not None:
                self.fail(phase)
            return None
        self.wire.gate()
        return result

    def require_clean(self):
        need(not self.held, 'FIVE_READ_HOLD')

    @staticmethod
    def bounded_count(value):
        return value if type(value) is int and 0 <= value <= 2048 else None

    def count_hold(self, phase, reason, observed, expected):
        value = self.bounded_count(observed)
        # PANEL_EVENT projects closed labels only. vm.py validates this
        # vocabulary and reconstructs the typed fields in the durable log.
        self.fail(f'{phase}-{reason}-o{"null" if value is None else value}-e{expected}',kind='five-ppp-count-hold')

    def census(self, phase, sample, expected):
        from acceptance_170 import check_ppp_reply
        wire = self.wire
        boot = wire.prep.r_boot
        observed = None
        try:
            first = sample()
            reply = self.observe(lambda: wire.session.five_read(wire.owner,'census',timeout=wire.left(30)))
            bound = type(reply) is dict and reply.keys() == {'nodeId','activeSessions'} and reply['nodeId'] == wire.node
            if bound:
                observed = reply['activeSessions']
            last = sample()
        except Exception:
            self.count_hold(phase,'native-unproved',observed,expected)
            raise  # a failed held checkpoint poisons its particular window
        # Samples come from exact native readers: zero supplies the empty
        # tuple, and one supplies a validated checkpoint plus roster match.
        native = first is not None and first == last and first[0] == boot and len(first[1]) == expected
        if phase == 'one':
            self.active_native_verified = native
        if not bound or (observed is not None and self.bounded_count(observed) is None):
            reason = 'ack-unreadable'
        elif observed is None:
            reason = 'count-unavailable'
        elif observed != expected:
            reason = 'count-mismatch'
        else:
            if native and self.observe(lambda: check_ppp_reply(wire.node,first,last,reply) == expected):
                return True
            if phase == 'one':
                self.active_native_verified = False
            reason = 'native-unproved'
        self.count_hold(phase,reason,observed,expected)
        return False

    def census_ok(self, phase, expected):
        wire = self.wire
        wire.record({'kind':'five-ppp-census','phase':phase,'nodeId':wire.node,
                     'boot':wire.prep.r_boot,'activeSessions':expected})

    def before_dial(self, password, local):
        from vm_five_relay import chap_rows
        wire = self.wire
        need(wire.stage == 'installed', 'FIVE_DIAL_STAGE')
        wire.stage = 'dial-check-spent'
        login = LOGIN.encode()
        wire.enabled = {**wire.bootstrap,login:(f'"{LOGIN}" l2tpd "{password}" {local}\n'.encode(),local.encode())}
        def chap():
            sample = wire.target('chap')
            need(chap_rows(wire.old,sample) == wire.enabled, 'FIVE_CHAP_ACCOUNT_CREATED')
            return sample
        wire.before = self.observe(chap,'dial-chap')
        zero = self.census('zero',lambda: self.observe(lambda: wire.target('zero')),0)
        self.require_clean()  # no dial without the original zero and CHAP proofs
        need(zero and wire.before is not None, 'FIVE_DIAL_STAGE')
        wire.stage = 'zero'
        self.census_ok('zero',0)

    def one(self, window, check):
        wire = self.wire
        need(wire.stage == 'zero', 'FIVE_CENSUS_STAGE')
        wire.stage = 'one-check-spent'
        names = iter(('census-before','census-after'))
        def sample():
            check()
            frame = window.checkpoint(next(names))
            identity = frame['identity']
            if self.observe(lambda: wire.target('ppp-links')) != identity['ifindex']:
                return None
            return frame['boot'], ((identity['ifindex'],*identity['l2tp']['ids'][:2]),)
        self.active_verified = self.census('one',sample,1)
        if self.active_verified:
            self.census_ok('one',1)

    def write(self, phase, path, body, ack, *, cap):
        wire = self.wire
        timeout = wire.left(cap)
        need(not wire.session._unknown, 'FIVE_WRITE_FENCED')
        reply = None
        try:
            reply = wire.session.request('POST',path,expect=200,json_body=body,timeout=timeout)
            need(not wire.session._unknown and type(reply) is dict and reply == ack and
                 all(type(reply[k]) is type(v) for k,v in ack.items()), 'FIVE_WRITE_ACK')
        except Exception:
            wire.session._unknown = True
            if phase == 'disable':
                # Don't project data from an unrelated or malformed envelope.
                bound = type(reply) is dict and reply.keys() == ack.keys() and all(
                    type(reply[k]) is type(v) and reply[k] == v for k,v in ack.items() if k != 'sessionsTerminated')
                count = self.bounded_count(reply['sessionsTerminated']) if bound else None
                self.count_hold('disable','count-mismatch' if count else 'ack-unreadable',count or None,0)
            self.fail(phase,kind='five-write-unknown')
            raise Hold('FORK_PPP_FIVE_'+phase.upper()+'_UNKNOWN') from None

    def finish(self, password, local):
        from vm_five_relay import _five_chap_join, _five_remove_ticket, chap_rows, r1
        wire = self.wire
        need(wire.stage in ('zero','one-check-spent') and not wire.session._unknown, 'FIVE_REMOVE_STAGE')
        wire.stage = 'finish-spent'
        # Only after the original P LAC's positively checked close. The R1
        # reads below aren't cleanup and do not grant it on partial proof.
        cutoff = min(wire.deadline,time.monotonic()+scaled(24))
        def drain():
            sample = _wait(cutoff,wire.gate,lambda: r1(wire.prep,cutoff,wire.gate,wire.binding,'zero'),bool)
            need(sample == (wire.prep.r_boot,()),'FIVE_DRAIN_IDENTITY')
            return True
        drained = self.observe(drain,'drain-native')
        zero = self.census('drain',lambda: self.observe(lambda: wire.target('zero')),0)
        def roster(data):
            need(data['grants'] == [wire.binding] and data['states'] == [wire.state] and
                 data['installPin'] == wire.pin and data['retired'] is False and len(data['accounts']) == 2,
                 'FIVE_DISABLE_ROSTER')
            for row in data['accounts']:
                need(row['synced'] is True and type(row['enabled']) is bool,'FIVE_DISABLE_ROSTER')
            return {row['login']:row for row in data['accounts']}
        def before_accounts():
            accounts = roster(wire.read())
            need(accounts == {login:{'node':wire.node,'login':login,'ip':ip,'enabled':True,'synced':True}
                              for login,ip in (('relay-bootstrap',wire.default),(LOGIN,local))},'FIVE_DISABLE_ACCOUNTS')
            return accounts
        def chap(expected):
            sample = wire.target('chap')
            need(chap_rows(wire.old,sample) == expected, 'FIVE_DISABLE_CHAP')
            return sample
        enabled = self.observe(before_accounts,'disable-majority-preimage')
        before = self.observe(lambda: chap(wire.enabled),'disable-chap-preimage')
        if not (self.active_verified and drained and zero and enabled is not None and before is not None):
            return
        disabled = {**enabled,LOGIN:{**enabled[LOGIN],'enabled':False}}
        self.write('disable',PREFIX+'/l2tp/accounts/disable',{'login':LOGIN},
                   {'executionMode':'rebuild','status':'disabled','login':LOGIN,'relayCount':1,'sessionsTerminated':0},cap=75)
        def after_accounts():
            need(roster(wire.read()) == disabled,'FIVE_DISABLE_POSTIMAGE')
            return True
        projected = self.observe(after_accounts,'disable-majority-postimage')
        after = self.observe(lambda: chap(wire.bootstrap),'disable-chap-postimage')
        if not projected or after is None:
            return
        ticket = self.observe(lambda: _five_remove_ticket(
            wire.session.five_read(wire.owner,'remove-preview',timeout=wire.left(30)),wire.node),'remove-eligibility')
        if ticket is None:
            return
        self.write('remove',RELAY_ROUTE.format(node=wire.node)+'/remove',{'decision':'confirm','ticket':ticket},
                   {'executionMode':'rebuild','status':'not_installed','nodeId':wire.node},cap=150)
        del ticket
        def gone():
            data = wire.read()
            need(data['retired'] is True and data['grants'] == [wire.binding] and data['installPin'] is None and
                 data['accounts'] == [] and len(data['states']) == 1 and data['states'][0]['node'] == wire.node,
                 'FIVE_REMOVE_MAJORITY')
            return True
        removed = self.observe(gone,'remove-majority')
        proof = self.observe(lambda: _five_chap_join(wire.old,wire.before,after,wire.target('chap'),
                                                    password,local,wire.default),'remove-chap')
        native = self.observe(lambda: _r1_read(wire.prep,wire.deadline,installed=False),'remove-native')
        if removed and proof is not None and native is not None:
            wire.record({'kind':'five-chap-complete','nodeId':wire.node,**proof})


INSERT_PPP_PHASES = (('save-priority','apply-priority'),('save-tail','apply-tail'),
                     ('save-middle','apply-middle'),(None,'delete-old'))
INSERT_CHECKPOINT_SECONDS = 8
INSERT_CLEANUP_SECONDS = 15
INSERT_PPP_LABELS = ('census-before','census-after','before-capture','after-capture',
                     *(label for save,phase in INSERT_PPP_PHASES for label in
                       (('dispatch-'+save,) if save else ()) +
                       ('dispatch-preview-'+phase,'before-'+phase,'dispatch-'+phase,'after-'+phase)),
                     'cut-during','cut-restored','verified')


def _insertion_ppp_end(dial_started,deadline):
    # Observer lifetime, not the preparation/installer timeout. Capture once
    # at the original dial; starting SSH cannot renew PPP's local deadline.
    return min(deadline,dial_started+scaled(observer.MAX_SECONDS))


class _InsertionWatch:
    """Owner-thread fences only. Neither the panel nor the R1 pipe is lent to a sampler."""
    def __init__(self, check, epoch, r1, wire, end, accounts):
        self.check, self.epoch, self.r1, self.wire = check, epoch, r1, wire
        self.end, self.accounts = end, accounts
        self.identity_sha256 = None

    def checkpoint(self, label, deadline):
        end = min(deadline, self.end, time.monotonic()+scaled(INSERT_CHECKPOINT_SECONDS))
        self.check(end)
        ids = self.r1.checkpoint(label,deadline=end)['identity']['l2tp']['ids']
        need(tuple(ids) == self.epoch.ids[2:] + self.epoch.ids[:2], 'INSERT_RECIPROCAL_L2TP')
        self.check(end)

    def inventory(self, deadline):
        end = min(deadline,self.end)
        data = self.wire.read(_remaining(end,8))
        need(data['grants'] == [self.wire.binding] and data['states'] == [self.wire.state] and
             data['installPin'] == self.wire.pin and data['retired'] is False and
             {r['login']:r for r in data['accounts']} == self.accounts and len(data['accounts']) == 2,
             'INSERT_RELAY_DRIFT')
        _remaining(end,1)


@contextmanager
def _recovery_cleanup_boundary(cleanup):
    try:
        yield
    except BaseException as primary:
        cleanup.finish(primary)
        raise
    if cleanup.left() <= 0:
        cleanup.attempt('lac-cleanup-deadline', need, False, 'DEADLINE')
    if cleanup.errors:
        fault = RuntimeError('FIVE_RECOVERY_CLEANUP_UNKNOWN')
        cleanup.finish(fault)
        raise fault


@contextmanager
def active(session, baseline, prep, r1_preparation, *, readback, r1_source, r1_source_sha256, deadline, record, retain,
           continuation=False, ordinary=False, insertion=False, recovery=None):
    """Use the same acknowledged baseline session; hold LAC across the caller's work.

    readback must be the independent majority_reader below (separate original
    mongod owner gate). Yield the LAC checker and the frozen R1 install policy.
    Insertion instead yields the original two-ended watch through Capture and
    insertion, cut and restoration; no product teardown writes follow.
    Caller's reaction to failure is HOLD + guest disposal.
    Secrets stay in local process memory, stock HTTPS/HTTP loopback request or
    guest-only IPC; the R1 installer has its own stock credential store.
    """
    from simple_fork_baseline import Baseline
    from vm_panel import PanelSession
    recovering = recovery is not None
    if recovering:
        need(ordinary and not insertion and not continuation and isinstance(session, PanelSession) and
             getattr(session, '_recovery_panel', None) is not None and type(recovery) is tuple and
             callable(getattr(session, '_recovery_remaining', None)), 'RECOVERY_SCOPE')
        from vm_five_recovery import ppp_labels
        need(any(recovery == ppp_labels(kind) for kind in ('apply','delete')), 'RECOVERY_LABELS')
    long_watch = insertion or recovering
    need(type(continuation) is bool and type(ordinary) is bool and type(insertion) is bool and
         (not insertion or ordinary) and isinstance(session, PanelSession) and
         (not ordinary or getattr(session,'_five_owner',None) is baseline and not continuation) and
         type(baseline) is Baseline and type(prep) is PreparedLac and
         getattr(session, '_simple_fork_baseline_ack', None) is baseline and not baseline.snapshot_verified and
         not getattr(session, '_fork_ppp_spent', False) and not session._unknown and
         type(r1_source) is bytes and 0 < len(r1_source) <= 32768 and stock.literal(HEX64, r1_source_sha256) and
         stock.sha(r1_source) == r1_source_sha256 and callable(readback) and callable(record) and callable(retain), 'OPERATOR_INPUT')
    session._fork_ppp_spent = True
    caller_failure = None
    try:
        # Keep local teardown separate from the owner's remaining panel budget.
        deadline = min(deadline, time.monotonic()+session.check()-scaled(12), time.monotonic()+scaled(900))
        def gate():
            (session._recovery_remaining if recovering else session.check)()
            _remaining(deadline, 1)
        need(_remaining(deadline, 75) >= scaled(75), 'OPERATOR_BUDGET')
        stock.guest_identity('P', prep.p_boot, prep.p_dmi)
        need(_claim_identity() == prep.claim, 'PACKAGE_CLAIM')
        _r1_receipt(r1_preparation, prep)
        native_start = time.time_ns()
        opening = _r1_read(prep, deadline, installed=False)
        native_read = [native_start, time.time_ns()]
        node = baseline.plan.primary
        # Link pins are for the panel's logical source (wire listener on reverse links).
        # R1 dialing P is the anchor, whose pin belongs to P, not to R1.
        relay_links = [(dialer, lid, sha) for dialer, listener, _, lid, sha in baseline.links if listener == 'R1']
        panel_read = baseline.settled_read_unix_ns
        need(stock.literal(OID, node) and panel_read is not None and len(relay_links) == 2 and
             {dialer for dialer, _, _ in relay_links} == {'A', 'B'} and
             len({lid for _, lid, _ in relay_links}) == 2, 'R1_BASELINE_MAIN')
        assert panel_read is not None
        panel_pins = {dialer: sha for dialer, _, sha in relay_links}
        record({'kind': 'fork-ppp-r1-baseline-main', 'operationId': baseline.apply_operation_id,
                'panelMainSha256ByDialer': panel_pins, 'nativeMainSha256': opening['main'],
                'panelReadUnixNs': list(panel_read), 'nativeReadUnixNs': native_read})
        need(set(panel_pins.values()) == {opening['main']}, 'R1_BASELINE_MAIN')
        binding = {'nodeId':node, 'host':R1, 'port':22, 'username':'root',
                   'sshHostKeySha256':_host_pin(), 'machineId':opening['machine']}
        password = secrets.token_urlsafe(24)
        lifecycle = five = None
        if ordinary:
            from vm_five_relay import Lifecycle
            lifecycle = Lifecycle(session,baseline,prep,binding,deadline,gate,readback,record)
            five = _FiveOrdinary(lifecycle)
        def preinstall():
            _r1_unit_snapshot(prep,deadline,binding,retain,record)
            if lifecycle is not None:
                lifecycle.seed()
        local, peer, psk, tproxy = _stock_calls(session, readback if lifecycle is None else lifecycle.standard_read,
                                                binding, deadline, gate,
                                                lambda: _r1_read(prep, deadline, installed=True), record, password,
                                                before_install=preinstall,
                                                after_install=None if lifecycle is None else lifecycle.installed,
                                                continuation=continuation,
                                                **({'observe_install':five.observe} if five is not None else {}))
        if five is not None:
            five.before_dial(password,local)
        with ExitStack() as cleanup:
            cleanup_options = {}
            if recovering:
                from vm_recovery_panel import Cleanup
                disposal = Cleanup(deadline)
                cleanup.enter_context(_recovery_cleanup_boundary(disposal))
                cleanup_options = {'cleanup':disposal}
            dial_deadline = deadline-scaled(INSERT_CLEANUP_SECONDS) if recovering else deadline
            dial = cleanup.enter_context(_dial(prep, gate, dial_deadline, password, psk, local, peer, record, retain,
                                               **({'insertion':True, 'insert_failure':lambda: caller_failure}
                                                  if long_watch else {}),
                                               **cleanup_options))
            del psk
            if long_watch:
                check, epoch, hard_end = dial
                watch_end = hard_end-scaled(INSERT_CLEANUP_SECONDS)
                seconds = runner.bounded_window_seconds(hard_end-time.monotonic())
                need(seconds > scaled(INSERT_CLEANUP_SECONDS), 'INSERT_WINDOW_BUDGET')
                # Bind before the active census, including its HTTP POST and
                # the two stock R1 target reads, not only before Window.run.
                # Enter after the dial so this cap unwinds before local LAC
                # cleanup needs the original owner gate to retain its receipt.
                cleanup.enter_context(session.five_insert_work(owner=baseline,deadline=watch_end))
                lifecycle.deadline = min(lifecycle.deadline,watch_end)
                with runner.window_from_substrate(gate, r1_source, r1_source_sha256, prep.runtime,
                                                  labels=recovery if recovering else INSERT_PPP_LABELS,
                                                  seconds=seconds, deadline=watch_end, **cleanup_options) as r1:
                    five.one(r1,lambda: check(watch_end))
                    five.require_clean()
                    need(five.active_verified, 'INSERT_CENSUS')
                    accounts = {login:{'node':node,'login':login,'ip':ip,'enabled':True,'synced':True}
                                for login,ip in (('relay-bootstrap',lifecycle.default),(LOGIN,local))}
                    watch = _InsertionWatch(check,epoch,r1,lifecycle,watch_end,accounts)
                    watch.inventory(watch_end)
                    try:
                        yield watch, tproxy
                    except BaseException as exc:
                        session._unknown = True
                        caller_failure = exc
                        raise
                    watch.checkpoint('verified', watch_end)
                check(watch_end)
                receipt = r1.receipt()
                checkpoints = receipt['checkpoints']
                from dataclasses import asdict
                r1_epoch = checkpoints[0]['identity']
                proof = dict(kind='five-insert-ppp-identity', pBoot=prep.p_boot, r1Boot=checkpoints[0]['boot'],
                             p=asdict(epoch), r1=r1_epoch, r1SourceSha256=receipt['sourceSha256'],
                             sshExit=receipt['sshExit'], callerIntentNs=receipt['callerIntentNs'],
                             callerJoinedNs=receipt['callerJoinedNs'],
                             checkpoints=[{k:row[k] for k in ('label','guestNs','callerBeforeNs','callerAfterNs')}
                                          for row in checkpoints])
                raw = json.dumps(proof,sort_keys=True,separators=(',', ':')).encode()
                watch.identity_sha256 = stock.sha(raw)
                if recovering:
                    watch.recovery_identity = {k:v for k,v in proof.items() if k != 'kind'}
                else:
                    retain(watch.identity_sha256,raw)
                record({'kind':'fork-ppp-r1-opening-verified','nodeId':node,'observation':receipt})
                return  # local LAC cleanup only; no five.finish()/Remove/re-dial
            check = dial
            # Separate R1 read-only process: validate stock xl2tpd/pppd and the
            # kernel socket+interface+IPV4 PASS link. Never infer it from P.
            def opening_receipt():
                with runner.window_from_substrate(gate, r1_source, r1_source_sha256, prep.runtime,
                                                  labels=('lac-bound',) if five is None else ('census-before','census-after'),
                                                  seconds=int(_remaining(deadline,45 if five is None else 70))) as r1:
                    check()
                    if five is None:
                        r1.checkpoint('lac-bound')
                    else:
                        five.one(r1,check)
                return r1.receipt()
            receipt = opening_receipt() if five is None else five.observe(opening_receipt,'active-window')
            # An HTTP count refusal doesn't invalidate a joined native R1/P
            # window. A missing native proof still fences the caller's Capture.
            if receipt is not None and (five is None or five.active_native_verified):
                record({'kind':'fork-ppp-r1-opening-verified','nodeId':node,'observation':receipt})
                try:
                    yield check, tproxy
                except Exception as exc:
                    # The ordinary caller includes a stock snapshot POST. It
                    # latches unknown itself; don't treat that failure as a read.
                    if five is None or session._unknown:
                        caller_failure = exc
                        raise
                    five.fail('caller-observation')
            elif five is not None:
                five.active_verified = False
        if five is not None:
            five.finish(password,local)
            five.require_clean()
    except Exception as exc:
        session._unknown = True
        if recovering:
            if caller_failure is not None and exc is not caller_failure:
                raise caller_failure from None
            if vm_guest.recovery_reason(str(exc)):
                raise
        if insertion and vm_guest.five_insert_reason(caller_failure) is not None:
            if exc is caller_failure:
                raise
            raise caller_failure
        if isinstance(exc, Hold) or (insertion and vm_guest.five_insert_reason(exc) is not None):
            raise
        if isinstance(exc, observer.Hold):
            code = str(exc)
            need(stock.literal(r'PPP_[A-Z0-9_]{1,70}', code), 'OBSERVATION')
            raise Hold('FORK_'+code) from None
        if caller_failure is not None:
            raise caller_failure from None
        raise Hold('FORK_PPP_LOCAL_OR_OBSERVATION') from None


# Dedicated observer: independently attest the original single-primary replica
# on both sides of one majority-committed snapshot. No writer service calls.
_READ_MAJORITY = r'''
const { MongoClient, ObjectId } = require('mongodb');
const { uri, name, replica, member, node, ordinary } = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const client = new MongoClient(uri, { retryReads: false, readPreference: 'primary',
    readConcern: { level:'majority' }, maxPoolSize: 2, serverSelectionTimeoutMS: 2500 * Number(process.env.TCG_SLOWDOWN || 1) });
const project = cols => Object.fromEntries(cols.split(' ').map(k => [k, 1]));
const binding = ({ nodeId, host, port, username, machineId, sshHostKeySha256 }) =>
    ({ nodeId, host, port, username, machineId, sshHostKeySha256 });
const hex = (v, re) => typeof v === 'string' && re.test(v);
const generation = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
(async () => {
    try {
        const db = client.db(name), admin = db.admin();
        const check = async () => {
            const h = await admin.command({hello:1});
            const c = await admin.command({replSetGetConfig:1,commitmentStatus:true});
            if (!h.isWritablePrimary || h.me !== member || h.primary !== member || h.hosts?.length !== 1 ||
                h.hosts[0] !== member || c.commitmentStatus !== true || c.config?._id !== h.setName ||
                String(c.config.settings.replicaSetId) !== replica) throw Error();
        };
        await check();
        const session = client.startSession({causalConsistency:false});
        let out;
        try {
            session.startTransaction({readPreference:'primary',readConcern:{level:'snapshot'},
                writeConcern:{w:'majority'},maxCommitTimeMS:2500});
            const find = (collection, fields, limit, filter={}) => db.collection(collection)
                .find(filter,{session,maxTimeMS:2000,limit,projection:project(fields)}).toArray();
            const cards = await find('hynodes','_id name type cascadeRole active ip ssh.port ssh.username machineId sshHostKeySha256',
                2,{_id:new ObjectId(node),name:'R1',type:'xray',cascadeRole:'relay',active:true});
            const grants = await find('c3_rebuild_l2tp_relay_grants','nodeId host port username machineId sshHostKeySha256 generation',2);
            const states = await find('relayl2tpstates','node rebuildMachineId status desiredState routingMode routingVersion secretRevision rebuildInstallToken backupId localAddress clientCidr fwmark routeTable routeGroup activePathKey',2);
            const users = await find('l2tpusers','relayNode login ip enabled syncStatus appliedRevision desiredRevision rebuildExit',3);
            const locks = await find('c3_rebuild_locks','_id',1);
            const pending = await find('c3_rebuild_relay_accounts','_id',1,{_id:'pending'});
            const directory = await find('c3_rebuild_relay_accounts','version generation accounts.login accounts.enabled',1,{_id:'directory'});
            const retired = ordinary && states.length === 1 && states[0].status === 'not_installed' &&
                states[0].desiredState === 'absent' && states[0].backupId == null && states[0].rebuildInstallToken == null &&
                states[0].rebuildMachineId == null;
            const expected = retired ? [{login:'relay-bootstrap',enabled:true},{login:'testb-fork-lac',enabled:false}] : users;
            if (directory.length !== (expected.length ? 1 : 0) || directory.some(d => d.version !== 1 ||
                !hex(d.generation,generation) || !Array.isArray(d.accounts) || d.accounts.length !== expected.length ||
                expected.some(u => d.accounts.filter(a => a.login === u.login && a.enabled === (ordinary ? u.enabled : true)).length !== 1))) throw Error();
            out = {
                cards: cards.map(r => binding({...r,nodeId:String(r._id),host:r.ip,port:r.ssh?.port,username:r.ssh?.username})),
                grants: grants.map(r => hex(r.generation,generation) ? binding(r) : null),
                states: states.map(r => ({node:String(r.node),machineId:r.rebuildMachineId,status:r.status,
                    desiredState:r.desiredState,routingMode:r.routingMode,routingVersion:r.routingVersion,
                    secretRevision:r.secretRevision,local:r.localAddress,cidr:r.clientCidr,fwmark:r.fwmark,routeTable:r.routeTable,
                    owner: hex(r.rebuildInstallToken,generation) && hex(r.backupId,/^[a-f0-9]{32}$/) &&
                        r.routeGroup == null && (r.activePathKey == null || r.activePathKey === '')})),
                accounts: users.map(r => ({node:String(r.relayNode),login:r.login,ip:r.ip,enabled:r.enabled,
                    synced:r.syncStatus === 'synced' && Number.isInteger(r.appliedRevision) && r.appliedRevision > 0 &&
                        r.appliedRevision === r.desiredRevision && r.rebuildExit == null})),
                locks:locks.length,pending:pending.length,
                ...(ordinary && {installPin: states.length === 1 && hex(states[0].backupId,/^[a-f0-9]{32}$/) ? states[0].backupId : null,
                                 retired: Boolean(retired)}),
            };
            await session.commitTransaction();
        } finally { await session.endSession(); }
        await check();
        process.stdout.write(JSON.stringify(out));
    } finally { await client.close(); }
})().catch(() => { process.exitCode = 1; });
'''


def majority_reader(runtime, app, env, uid, *, uri, db, replica, node_id, verify, ordinary=False):
    """Return readback(timeout) bound to the original panel worker's Mongo child."""
    from vm_panel import LO, PORTS
    member = f'{LO}:{PORTS["mongo"]}'
    need(stock.literal(r'c3_testb_[a-f0-9]{24}', db) and stock.literal(OID, replica)
         and stock.literal(OID, node_id) and callable(verify) and type(ordinary) is bool and
         uri == f'mongodb://{member}/{db}?replicaSet=testb_{db.rsplit("_",1)[1]}&w=majority', 'MONGO_BINDING')
    payload = json.dumps({'uri':uri, 'name':db, 'replica':replica, 'member':member, 'node':node_id, 'ordinary':ordinary}).encode()
    def readback(timeout):
        verify()
        try:
            proc = sp.run([runtime/'bin/node','-e',_READ_MAJORITY], cwd=app,env={**env, **timing_env()},user=uid,group=uid,
                          extra_groups=() if uid is not None else None, input=payload, stdout=sp.PIPE,
                          stderr=sp.DEVNULL,timeout=timeout,umask=0o077)
            need(proc.returncode == 0 and 0 < len(proc.stdout) <= 8192, 'MONGO_READ')
            result = json.loads(proc.stdout)
        except (sp.SubprocessError, OSError, ValueError):
            raise Hold('FORK_PPP_MONGO_READ') from None
        verify()
        return result
    return readback
