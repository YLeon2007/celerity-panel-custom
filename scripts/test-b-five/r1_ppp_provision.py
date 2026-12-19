"""One-shot stock Debian package prep inside the seeded, disposable TEST B R1.

Call provision_from_substrate() from the original, still-joined P guest owner,
with the source and its independent harness pin, live SSH-substrate frame,
controller host boot ID, and archive SHA-256 from vm_prepare.relay_debs().
Load the pinned vm_guest harness as a module in the P caller for its SSH argv.
The owner must persist the write intent/receipt and reserve guest disposal time.
Run strictly before card setup, stock panel install and the PPP opening sample.

Handoff (not dispatched by this module): use the enrolled TEST panel session,
same-origin X-CSRF-Token header, application/json, and no query strings.
After the exact R1 card and admitted native MAIN/BRIDGE topology are ready,
stock POST /panel/rebuild/relays/:id/l2tp/
admission/{probe,verify,confirm} takes {} then {challenge} with the immediately
previous reply's one-use challenge. Bind host, port, root, SSH key and machine
ID to R1; corroborate the confirm by independent primary/majority grant read.
POST .../l2tp/install takes {} (no foreignCleanup) and must return exactly
{executionMode:'rebuild',status:'installed',nodeId:<same id>}; independently
verify installed/follow-relay state, native services, MAIN and zero locks.
Keep the session, CSRF, challenges, PSK and account material out of receipts.
The current readiness-only launch does not set C3_REBUILD_L2TP_INSTALL_ENABLED=true
or retain a joined writer. Neither an HTTP ACK nor a device open proves a PPP session.

No LAC role is enrolled by this helper. A separately authorized disposable
TEST LAC must connect over the private fabric with the stock IPsec/L2TP/PPP
client and an enrolled TEST account before opening r1_ppp_runner.window().
Use stock POST /panel/rebuild/relays/l2tp/accounts/create with {login,password}
and confirm the enrolled account with primary/majority readback. Keep any PSK
reveal and client credentials in the owner, not in a prep command or receipt.
No R1 install, reload or cleanup may run after that baseline; disconnect the
LAC only after closing the window. A missing LAC/stock install stays a HOLD.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import errno
from vm_timing import embed, scaled
import base64
from contextvars import ContextVar
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time
from uuid import uuid4

RUN = Path('/run/c3-testb')
CLAIM = RUN/'r1-stock-prepare.claim'
POLICY = Path('/usr/sbin/policy-rc.d')
ARCHIVE = Path('/var/lib/c3-testb-relay-debs.tar')
DEV = Path('/dev/ppp')
SYS_PPP = Path('/sys/devices/virtual/ppp/ppp/dev')
PARTUUID = 'e5b360c3-4138-4035-a368-ffead1d5b2df'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}
UUID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
MAX_ARCHIVE = 8 << 20
MAX_SECONDS = 180
MAX_FRAME = 16384
MACS = {'P': '52:54:00:77:57:02', 'R1': '52:54:00:77:57:03'}
IPS = {'P': '10.77.57.2', 'R1': '10.77.57.3'}
MODULES = ('ppp_generic', 'l2tp_ppp', 'l2tp_netlink', 'inet_diag', 'tcp_diag',
           'udp_diag', 'nfnetlink', 'nf_tables', 'xfrm_user')
PINS = {
    'libstrongswan_6.0.1-6+deb13u7_amd64.deb': '647b6591db08aa37bc95b849717e82279260419a368cc6902ad6c769ef4d6e24',
    'strongswan_6.0.1-6+deb13u7_all.deb': '40c5a40bdb95f71dc412222aaa061d16cd943bc46b796aa0714e5732cfe1462a',
    'strongswan-libcharon_6.0.1-6+deb13u7_amd64.deb': '6285c01d7288018610b2c2a88975a67a50b8de590705c687ea05db3fad9bbf18',
    'ppp_2.5.2-1+1_amd64.deb': '571ec978a4958e04da89779864b56faceb274081805973b18b43f551864fcd4b',
    'xl2tpd_1.3.18-1+b1_amd64.deb': 'dd6fdf32b90f9f7d516f5251e1abdb65851156c80163a41aab60cf94dcff16da',
    'libpcap0.8t64_1.10.5-2_amd64.deb': '6a756d536a5b0cd3ef92f19ff9f22ed80c66baadbc0fe55d599f4aa0c27d3f86',
    'strongswan-charon_6.0.1-6+deb13u7_amd64.deb': '732e382c607023e782fe985298dc2b676619566b5c05c51cfc1a4fccaeab2c46',
    'strongswan-starter_6.0.1-6+deb13u7_amd64.deb': '48e56ab137c1a5197115c4195576cd0333725f594e96c65938a0bdf9d175cd3d',
}
VERSIONS = {name: version for name, version, _ in (n[:-4].split('_') for n in PINS)}

STOCK = {
    'usr/sbin/xl2tpd': '48bd1fd6a7b9d4cdd3a5f20386654b2fa03ee19a9abdc9a1012ddf605290654b',
    'usr/sbin/pppd': 'eb93a25616854a7bdeeff5e6317601eac9f33c69d68bc5a1d127a9eb4530c3bf',
    'usr/lib/pppd/2.5.2/pppol2tp.so': 'e5bbd060e4bfd87661f14f9a766a0b2fcf17c7f4eb352127e8da9210b52fc3b8',
}
SERVICES = ('xl2tpd.service', 'strongswan-starter.service')
ACTIONS = ('audit-before', 'packages', 'audit-after', 'package-versions', 'stock-packages',
           *(f'module-{name}' for name in MODULES), 'ppp-device', 'xfrm', 'manager-reload', 'manager-show', 'vpn-inactive')
PREPARED = 'R1_STOCK_PREREQUISITES_READY'
LAST_ACTION = ContextVar('r1-last-action', default=None)
DIAGNOSTIC_BYTES = 4096
DPKG_FORMAT = r'-f=${Package} ${db:Status-Status} ${Version}\n'
MANAGER_TIMEOUTS = {'manager-reload': 4, 'manager-show': 1}  # harness seconds at factor 1


def command_diagnostic(action=None, out=b'', err=b''):
    # Share one cap between both streams, keeping room for short stderr.
    first = min(len(out), DIAGNOSTIC_BYTES - min(len(err), DIAGNOSTIC_BYTES//2))
    second = min(len(err), DIAGNOSTIC_BYTES-first)
    return dict(action=action, stdoutB64=base64.b64encode(out[:first]).decode('ascii'),
                stderrB64=base64.b64encode(err[:second]).decode('ascii'),
                truncated=first+second < len(out)+len(err))


def validate_diagnostic(d):
    need(type(d) is dict and d.keys() == {'action','stdoutB64','stderrB64','truncated'} and
         (d['action'] is None or d['action'] in (*ACTIONS, 'preimage-xl2tpd', 'preimage-strongswan-starter')) and
         type(d['truncated']) is bool and all(type(d[k]) is str and len(d[k]) <= 5464 for k in ('stdoutB64','stderrB64')),
         'R1_WIRE_DIAGNOSTIC')
    try:
        raw = [base64.b64decode(d[k], validate=True) for k in ('stdoutB64','stderrB64')]
    except ValueError:
        raise Hold('R1_WIRE_DIAGNOSTIC') from None
    need(sum(map(len,raw)) <= DIAGNOSTIC_BYTES and (d['action'] is not None or not any(raw)), 'R1_WIRE_DIAGNOSTIC')


def pinned_postimage(raw):
    actual = raw.splitlines()
    expected = {f'{n} installed {v}'.encode('ascii') for n,v in VERSIONS.items()}
    need(len(actual) == len(expected) and set(actual) == expected, 'R1_DPKG_POSTIMAGE')
    return dict(VERSIONS)


def stock_postimage(raw):
    if not raw:
        return None
    match = re.fullmatch(rb'nftables ([a-z-]{1,32}) ([0-9A-Za-z.:+~\-]{0,128})\n', raw)
    need(match is not None, 'R1_STOCK_DPKG_OBSERVATION')
    assert match is not None
    return {'status':match[1].decode('ascii'), 'version':match[2].decode('ascii') or None}


def stock_observation(row):
    return row is None or (type(row) is dict and row.keys() == {'status','version'} and
           literal(r'[a-z-]{1,32}', row['status']) and
           (row['version'] is None or literal(r'[0-9A-Za-z.:+~\-]{1,128}', row['version'])))


class Hold(RuntimeError):
    """Fixed reason, with a separate bounded diagnostic on the actor wire."""


def need(ok, code):
    if not ok:
        raise Hold(code)


def literal(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def sha(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Epoch:
    nonce: str
    boot: str
    dmi: str
    archive_sha: str


def actor_args(epoch, seconds):
    need(literal(r'[a-f0-9]{32}', epoch.nonce) and literal(UUID, epoch.boot) and literal(UUID, epoch.dmi) and
         literal(r'[a-f0-9]{64}', epoch.archive_sha) and type(seconds) is int and 10 <= seconds <= scaled(MAX_SECONDS),
         'R1_INPUT')
    return [epoch.nonce, epoch.boot, epoch.dmi, epoch.archive_sha, str(seconds)]


def verified_debs(raw, expected):
    """Verify fixed enclosed bytes, not archive paths to later reopen."""
    need(0 < len(raw) <= MAX_ARCHIVE and literal(r'[a-f0-9]{64}', expected) and sha(raw) == expected,
         'R1_ARCHIVE_PIN')
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        for m in archive:
            need(m.name in PINS and m.name not in result and m.type == tarfile.REGTYPE and not m.sparse and
                 not m.pax_headers and m.mode == 0o400 and 0 < m.size < (1 << 20), 'R1_DEB_MEMBER')
            stream = archive.extractfile(m)
            need(stream is not None, 'R1_DEB_MEMBER')
            assert stream is not None
            data = stream.read()
            need(len(data) == m.size and sha(data) == PINS[m.name], 'R1_DEB_PIN')
            result[m.name] = data
        end = archive.offset
    need(result.keys() == PINS.keys(), 'R1_DEB_ROSTER')
    need(len(raw) == ((end+1024+10239)//10240)*10240 and not any(raw[end:]), 'R1_ARCHIVE_TRAILING')
    return result


def owned_new(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        actual = os.fstat(fd)
        # Explicit mode also covers callers with a restrictive umask.
        os.fchmod(fd, mode)
        with os.fdopen(os.dup(fd), 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        return actual
    except BaseException:
        if os.path.samestat(os.fstat(fd), path.lstat()):
            path.unlink()
        raise
    finally:
        os.close(fd)


def stage(debs, work):
    paths = []
    for name in sorted(PINS):
        path = work/name
        owned_new(path, debs[name], 0o400)
        paths.append(str(path))
    return paths


def stock_pins(root):
    result = {}
    for name in STOCK:
        with (root/name).open('rb') as data:
            need(stat.S_ISREG(os.fstat(data.fileno()).st_mode), 'R1_STOCK_BINARY')
            result[name] = hashlib.file_digest(data, 'sha256').hexdigest()
    need(result == STOCK, 'R1_STOCK_BINARY')
    return result


def extract_only(raw, expected, destination):
    """Offline rehearsal: real dpkg-deb -x, never dpkg or maintainer scripts."""
    need(os.geteuid() != 0 and destination.is_absolute() and destination.parent.resolve() == destination.parent,
         'R1_EXTRACT_OWNER')
    parent = destination.parent.stat()
    need(parent.st_uid == os.geteuid() and not parent.st_mode & 0o077 and not os.path.lexists(destination),
         'R1_EXTRACT_OWNER')
    debs = verified_debs(raw, expected)
    with tempfile.TemporaryDirectory(prefix='r1-debs-', dir=destination.parent) as work:
        root = Path(work)/'root'
        root.mkdir(mode=0o700)
        for path in stage(debs, Path(work)):
            result = sp.run(['/usr/bin/dpkg-deb', '-x', path, str(root)], env=ENV,
                            stdin=sp.DEVNULL, capture_output=True, timeout=scaled(10))
            need(result.returncode == 0, 'R1_EXTRACT_DEB')
        files = stock_pins(root)
        need(not os.path.lexists(destination), 'R1_EXTRACT_OWNER')
        root.rename(destination)
    return {'status': 'R1_STOCK_PAYLOADS_EXTRACTED_ONLY', 'archives': len(debs), 'stockFiles': files}


def read_owned(path, mode, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) == (0, 0, mode) and
             s.st_nlink == 1 and 0 < s.st_size <= limit, 'R1_SEED_FILE')
        data = f.read(limit+1)
        end = os.fstat(f.fileno())
        need(len(data) == s.st_size and (s.st_mtime_ns, s.st_ctime_ns) == (end.st_mtime_ns, end.st_ctime_ns),
             'R1_SEED_FILE')
        return data


def checked_query(*cmd):
    p = sp.run(cmd, env=ENV, stdin=sp.DEVNULL, capture_output=True, timeout=scaled(3))
    need(p.returncode == 0 and len(p.stdout) <= 65536, 'R1_GUEST_NETWORK')
    return json.loads(p.stdout)


def network(role):
    ip = '/usr/sbin/ip'
    links = checked_query(ip, '-j', 'addr', 'show')
    address = IPS[role]
    need(len(links) == 2 and {r['ifname'] for r in links} == {'lo', 'test0'}, 'R1_GUEST_NETWORK')
    eth = next(r for r in links if r['ifname'] == 'test0')
    need(eth['address'] == MACS[role] and 'UP' in eth['flags'] and
         [(a['family'], a['local'], a['prefixlen']) for a in eth['addr_info']] == [('inet', address, 24)],
         'R1_GUEST_NETWORK')
    routes = checked_query(ip, '-j', '-4', 'route', 'show', 'table', 'all')
    allowed = {('main', 'unicast', '10.77.57.0/24', 'test0'), ('local', 'local', address, 'test0'),
               ('local', 'broadcast', '10.77.57.255', 'test0'), ('local', 'broadcast', '10.77.57.0', 'test0'),
               ('local', 'local', '127.0.0.0/8', 'lo'), ('local', 'local', '127.0.0.1', 'lo'),
               ('local', 'broadcast', '127.255.255.255', 'lo')}
    shape = {(r.get('table', 'main'), r.get('type', 'unicast'), r.get('dst'), r.get('dev')) for r in routes}
    need(shape <= allowed and ('main', 'unicast', '10.77.57.0/24', 'test0') in shape and
         ('local', 'local', address, 'test0') in shape and
         all(r.get('protocol') == 'kernel' and not r.keys() & {'gateway', 'via', 'nhid', 'nexthops', 'encap', 'newdst'}
             for r in routes) and not checked_query(ip, '-j', '-6', 'route', 'show', 'table', 'all'), 'R1_GUEST_NETWORK')


def guest_identity(role, boot, dmi):
    try:
        need(role in MACS and os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd' and
             Path('/proc/sys/kernel/random/boot_id').read_text().strip() == boot and
             Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower() == dmi and
             'root=PARTUUID='+PARTUUID in Path('/proc/cmdline').read_text().split(), 'R1_GUEST_IDENTITY')
        root = Path('/dev/vda1').lstat()
        run = RUN.lstat()
        need(stat.S_ISBLK(root.st_mode) and root.st_rdev == Path('/').stat().st_dev and
             stat.S_ISDIR(run.st_mode) and (run.st_uid, run.st_gid, stat.S_IMODE(run.st_mode)) == (0, 0, 0o700),
             'R1_GUEST_IDENTITY')
        disks = [disk for disk in Path('/sys/block').glob('vd*') if (disk/'serial').exists() and
                 (disk/'serial').read_text().strip() == 'c3-testb-'+role]
        need(len(disks) == 1 and (disks[0]/'ro').read_text().strip() == '1', 'R1_GUEST_IDENTITY')
        manifest = json.loads(read_owned(RUN/'manifest.json', 0o600, 16384))
        need(manifest['role'] == role and manifest['mac'] == MACS[role] and
             ('relay_debs' in manifest['files']) == (role == 'R1'), 'R1_GUEST_IDENTITY')
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Hold('R1_GUEST_IDENTITY') from None
    network(role)
    return manifest


@contextmanager
def no_daemon_autostart():
    try:
        owner = owned_new(POLICY, b'#!/bin/sh\nexit 101\n', 0o755)
    except FileExistsError:
        raise Hold('R1_POLICY_OCCUPIED') from None
    try:
        yield
    finally:
        try:
            observed = POLICY.lstat()
            need(stat.S_ISREG(observed.st_mode) and os.path.samestat(owner, observed), 'R1_POLICY_CHANGED')
            POLICY.unlink()
        except FileNotFoundError:
            raise Hold('R1_POLICY_CHANGED') from None


def registered_kernel_ppp():
    registered = Path('/sys/dev/char/108:0').resolve()
    need(registered == SYS_PPP.parent and SYS_PPP.read_bytes() == b'108:0\n', 'R1_PPP_KERNEL_DEVICE')
    # Never write a substitute node onto an ordinary or bind-mounted /dev.
    mounts = [line.split(' - ', 1) for line in Path('/proc/self/mountinfo').read_text().splitlines()]
    rows = [(a.split(), b.split()) for a, b in mounts if a.split()[4] == '/dev']
    need(len(rows) == 1 and rows[0][0][3] == '/' and rows[0][1][0] == 'devtmpfs', 'R1_PPP_DEV_MOUNT')


def open_ppp(epoch, deadline):
    guest_identity('R1', epoch.boot, epoch.dmi)
    need(time.monotonic() < deadline, 'R1_ACTOR_DEADLINE')
    registered_kernel_ppp()
    created = False
    try:
        st = DEV.lstat()
    except FileNotFoundError:
        try:
            os.mknod(DEV, stat.S_IFCHR | 0o600, os.makedev(108, 0))
            created = True
        except FileExistsError:  # udev may have supplied the native node concurrently
            pass
        st = DEV.lstat()
    need(stat.S_ISCHR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o007 and
         st.st_rdev == os.makedev(108, 0) and st.st_dev == DEV.parent.stat().st_dev, 'R1_PPP_DEVICE_IDENTITY')
    try:
        fd = os.open(DEV, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise Hold('R1_PPP_DEVICE_OPEN_' + errno.errorcode.get(exc.errno, 'UNKNOWN')) from None
    try:
        need(os.path.samestat(st, os.fstat(fd)) and os.path.samestat(st, DEV.lstat()), 'R1_PPP_DEVICE_IDENTITY')
    finally:
        os.close(fd)
    return 'guest-node-created' if created else 'kernel-node-present'


def run_action(emit, action, limit, deadline, *cmd, offline=False):
    started = time.monotonic()
    LAST_ACTION.set(command_diagnostic(action))
    timeout = min(scaled(limit), deadline-started)
    need(timeout > 0, 'R1_ACTOR_DEADLINE')
    env = {**ENV, 'DEBIAN_FRONTEND': 'noninteractive', 'SYSTEMD_OFFLINE': '1'} if offline else ENV
    rc, timed_out, out, err = None, False, b'', b''
    try:
        with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.PIPE, env=env, start_new_session=True) as proc:
            try:
                out, err = proc.communicate(timeout=timeout)
                rc = proc.returncode
            except BaseException as exc:
                timed_out = isinstance(exc, sp.TimeoutExpired)
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                rc = proc.wait(timeout=scaled(2))
                if isinstance(exc, sp.TimeoutExpired):
                    out, err = exc.output or b'', exc.stderr or b''
                    raise Hold('R1_NATIVE_TIMEOUT') from None
                raise
    finally:
        LAST_ACTION.set(command_diagnostic(action, out, err))
        emit(kind='action', action=action, guestMs=int((time.monotonic()-started)*1000),
             timeoutMs=int(timeout*1000), exit=rc, timedOut=timed_out)
    absent = (action == 'stock-packages' and rc == 1 and not out and
              err.strip() == b'dpkg-query: no packages found matching nftables')
    need((rc == 0 or absent) and len(out) <= 65536, 'R1_NATIVE_REFUSED')
    return out


def install(epoch, deadline, emit):
    def fence():
        return guest_identity('R1', epoch.boot, epoch.dmi)
    manifest = fence()
    raw = read_owned(ARCHIVE, 0o400, MAX_ARCHIVE)
    need(manifest['files']['relay_debs'] == [len(raw), epoch.archive_sha], 'R1_ARCHIVE_SEED_BINDING')
    debs = verified_debs(raw, epoch.archive_sha)
    emit(kind='preflight', archiveSha256=epoch.archive_sha, archiveCount=len(debs))
    need(not os.path.lexists(POLICY) and not os.path.lexists('/etc/celerity-rebuild-l2tp') and
         not os.path.lexists('/etc/systemd/system/celerity-rebuild-l2tp-network.service'), 'R1_NONPRISTINE')
    for service in SERVICES:
        action = 'preimage-'+service.removesuffix('.service')
        LAST_ACTION.set(command_diagnostic(action))
        try:
            state = sp.run(['/usr/bin/systemctl', 'show', '--value', '-p', 'ActiveState', service],
                           env=ENV, stdin=sp.DEVNULL, capture_output=True, timeout=scaled(3))
        except sp.TimeoutExpired as exc:
            LAST_ACTION.set(command_diagnostic(action, exc.output or b'', exc.stderr or b''))
            raise Hold('R1_NATIVE_TIMEOUT') from None
        LAST_ACTION.set(command_diagnostic(action, state.stdout, state.stderr or b''))
        need(state.returncode == 0 and state.stdout == b'inactive\n', 'R1_NONPRISTINE')
    def do(action, seconds, *cmd, offline=False):
        return run_action(emit, action, seconds, deadline, *cmd, offline=offline)
    need(do('audit-before', 5, '/usr/bin/dpkg', '--audit') == b'', 'R1_DPKG_DIRTY_PREIMAGE')
    fence()
    need(time.monotonic() < deadline, 'R1_ACTOR_DEADLINE')
    try:
        owned_new(CLAIM, (epoch.nonce+'\n').encode(), 0o400)
    except FileExistsError:
        raise Hold('R1_CLAIM_SPENT') from None
    emit(kind='claim')
    work = None
    try:
        # Scratch and the autostart block are the actor's only transient writes.
        with tempfile.TemporaryDirectory(prefix='r1-packages-', dir=RUN) as work:
            paths = stage(debs, Path(work))
            with no_daemon_autostart():
                do('packages', 110, '/usr/bin/dpkg', '--force-confold', '-i', *paths, offline=True)
    finally:
        removed = (work is None or not os.path.lexists(work)) and not os.path.lexists(POLICY)
        emit(kind='cleanup', transient='removed' if removed else 'not-confirmed')
    need(removed, 'R1_TRANSIENT_CLEANUP')
    need(do('audit-after', 5, '/usr/bin/dpkg', '--audit') == b'', 'R1_DPKG_DIRTY_POSTIMAGE')
    versions = pinned_postimage(do('package-versions', 8, '/usr/bin/dpkg-query', '-W', DPKG_FORMAT, *sorted(VERSIONS)))
    nftables = stock_postimage(do('stock-packages', 8, '/usr/bin/dpkg-query', '-W', DPKG_FORMAT, 'nftables'))
    emit(kind='package-postimage', versions=versions, nftables=nftables)
    files = stock_pins(Path('/'))
    for mod in MODULES:
        do('module-'+mod, 5, '/usr/sbin/modprobe', mod)
    ppp_started = time.monotonic()
    ppp = open_ppp(epoch, deadline)
    emit(kind='ppp-device', result=ppp, guestMs=int((time.monotonic()-ppp_started)*1000))
    need(do('xfrm', 4, '/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys') == b'', 'R1_XFRM_NONPRISTINE')
    # These calls belong to fixture prep. Product Setup keeps its own deadlines.
    do('manager-reload', MANAGER_TIMEOUTS['manager-reload'], '/usr/bin/systemctl', '--no-pager', '--no-ask-password', 'daemon-reload')
    xray = do('manager-show', MANAGER_TIMEOUTS['manager-show'], '/usr/bin/systemctl', '--no-pager', '--no-ask-password', 'show',
              '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', '-p', 'NRestarts', 'xray.service')
    pristine = {b'LoadState=loaded', b'ActiveState=inactive', b'SubState=dead', b'MainPID=0', b'NRestarts=0'}
    need(set(xray.splitlines()) == pristine and len(xray.splitlines()) == len(pristine), 'R1_XRAY_NONPRISTINE')
    vpn = do('vpn-inactive', 4, '/usr/bin/systemctl', 'show', '--value', '-p', 'ActiveState', *SERVICES)
    need(vpn.split() == [b'inactive', b'inactive'], 'R1_VPN_AUTOSTART')
    fence()
    need(time.monotonic() < deadline, 'R1_ACTOR_DEADLINE')
    emit(kind='prepared', status=PREPARED, versions=VERSIONS, stockFiles=files, pppOpen=ppp,
         panelInstall='not-attempted', activeLac='not-enrolled')


def main(args):
    nonce = ''
    def emit(**row):
        print(json.dumps({'nonce': nonce, **row}, separators=(',', ':'), sort_keys=True), flush=True)
    def cancel(_signum, _frame):
        raise Hold('R1_ACTOR_CANCELED')
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, cancel)
    token = LAST_ACTION.set(None)
    try:
        candidate, boot, dmi, pin, budget = args
        need(literal(r'[1-9][0-9]{0,3}', budget), 'R1_INPUT')
        seconds = int(budget)
        epoch = Epoch(candidate, boot, dmi, pin)
        actor_args(epoch, seconds)
        nonce = candidate
        install(epoch, time.monotonic()+seconds, emit)
        return 0
    except Hold as exc:
        emit(kind='hold', reason=str(exc), diagnostic=LAST_ACTION.get() or command_diagnostic())
    except OSError as exc:
        emit(kind='hold', reason='R1_ACTOR_' + errno.errorcode.get(exc.errno, 'UNKNOWN'),
             diagnostic=LAST_ACTION.get() or command_diagnostic())
    except (ValueError, KeyError, TypeError, AttributeError, tarfile.TarError, sp.SubprocessError):
        emit(kind='hold', reason='R1_ACTOR_INVALID', diagnostic=LAST_ACTION.get() or command_diagnostic())
    finally:
        LAST_ACTION.reset(token)
    return 78


def runtime_epoch(runtime, host_boot, archive_sha):
    need(runtime.get('status') == 'VM_PRIVATE_STOCK_SSH_SUBSTRATE' and runtime.get('sshFrom') == 'P' and
         literal(r'[a-f0-9]{32}', runtime.get('challenge')) and literal(UUID, host_boot), 'R1_SUBSTRATE')
    rows = runtime.get('ssh', {})
    need(set(rows) == {'P', 'R1', 'R2', 'A', 'B'}, 'R1_SUBSTRATE')
    p, r1 = rows['P'], rows['R1']
    boots = [r.get('boot') for r in rows.values()]
    dmis = [r.get('dmi') for r in rows.values()]
    need(all(literal(UUID, x) for x in (*boots, *dmis)) and len(set(boots)) == len(set(dmis)) == len(rows)
         and host_boot not in boots, 'R1_SUBSTRATE')
    for role, row in (('P', p), ('R1', r1)):
        need(row.get('role') == role and row.get('nonce') == runtime['challenge'] and row.get('pid1') == 'systemd' and
             row.get('address') == IPS[role] and row.get('mac') == MACS[role], 'R1_SUBSTRATE')
    epoch = Epoch(uuid4().hex, r1['boot'], r1['dmi'], archive_sha)
    actor_args(epoch, MAX_SECONDS)
    return p, epoch


def ssh_command(source, source_sha, epoch, seconds):
    # Import the existing harness transport on the P side only. The actor is standalone.
    from vm_guest import ssh_argv
    need(0 < len(source) <= 40960 and sha(source) == source_sha, 'R1_ACTOR_PIN')
    payload = shlex.join(['/usr/bin/env', f'TCG_SLOWDOWN={scaled(1)}', '/usr/bin/python3', '-IBu', '-c', embed(source).decode(), *actor_args(epoch, seconds)])
    return [*ssh_argv('R1'), 'exec '+payload]


def frames(raw, epoch, *, interrupted=False):
    """Accept only the enrolled actor's closed evidence vocabulary and order."""
    need(len(raw) <= MAX_FRAME and (interrupted or not raw or raw.endswith(b'\n')), 'R1_WIRE_FRAME')
    expected = ['preflight', ACTIONS[0], 'claim', ACTIONS[1], 'cleanup', *ACTIONS[2:5], 'package-postimage', *ACTIONS[5:], 'prepared']
    cursor, rows, failure, device = 0, [], False, None
    for line in raw.split(b'\n')[:-1]:
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            raise Hold('R1_WIRE_FRAME') from None
        need(type(row) is dict and row.get('nonce') == epoch.nonce, 'R1_WIRE_CHALLENGE')
        kind = row.get('kind')
        need(kind in ('action', 'preflight', 'claim', 'cleanup', 'package-postimage', 'ppp-device', 'prepared', 'hold') and
             (not rows or rows[-1]['kind'] not in ('prepared', 'hold')), 'R1_WIRE_ORDER')
        keys = set(row) - {'kind', 'nonce'}
        if kind == 'hold':
            need(keys == {'reason','diagnostic'} and literal(r'R1_[A-Z0-9_]{1,64}', row['reason']), 'R1_WIRE_FRAME')
            validate_diagnostic(row['diagnostic'])
        else:
            current = row.get('action') if kind == 'action' else kind
            need(kind != 'action' or (current in ACTIONS and current != 'ppp-device'), 'R1_WIRE_ORDER')
            if current == 'cleanup' and expected[cursor] == 'packages':
                cursor += 1  # staging/policy can refuse before starting dpkg
                failure = True
            need(current == expected[cursor] and (not failure or current == 'cleanup'), 'R1_WIRE_ORDER')
            cursor += 1
            if kind == 'preflight':
                need(keys == {'archiveSha256', 'archiveCount'} and row['archiveSha256'] == epoch.archive_sha and
                     type(row['archiveCount']) is int and row['archiveCount'] == len(PINS), 'R1_WIRE_PREFLIGHT')
            elif kind == 'action':
                need(keys == {'action', 'exit', 'guestMs', 'timeoutMs', 'timedOut'} and type(row['guestMs']) is int and
                     0 <= row['guestMs'] <= scaled(MAX_SECONDS+5)*1000 and type(row['timedOut']) is bool and
                     type(row['timeoutMs']) is int and 0 <= row['timeoutMs'] <=
                     scaled(MANAGER_TIMEOUTS.get(current, MAX_SECONDS))*1000 and
                     (row['exit'] is None or type(row['exit']) is int and -255 <= row['exit'] <= 255), 'R1_WIRE_ACTION')
                failure |= (row['exit'] != 0 and not (current == 'stock-packages' and row['exit'] == 1)) or row['timedOut']
            elif kind == 'package-postimage':
                need(keys == {'versions','nftables'} and row['versions'] == VERSIONS and
                     stock_observation(row['nftables']), 'R1_WIRE_POSTIMAGE')
            elif kind == 'claim':
                need(not keys, 'R1_WIRE_CLAIM')
            elif kind == 'cleanup':
                need(keys == {'transient'} and row['transient'] in ('removed', 'not-confirmed'), 'R1_WIRE_CLEANUP')
                failure |= row['transient'] != 'removed'
            elif kind == 'ppp-device':
                device = row.get('result')
                need(keys == {'result', 'guestMs'} and device in ('guest-node-created', 'kernel-node-present') and
                     type(row['guestMs']) is int and 0 <= row['guestMs'] <= 10000, 'R1_WIRE_DEVICE')
            elif kind == 'prepared':
                need(keys == {'status', 'versions', 'stockFiles', 'pppOpen', 'panelInstall', 'activeLac'} and
                     row['status'] == PREPARED and row['versions'] == VERSIONS and row['stockFiles'] == STOCK and
                     row['pppOpen'] == device and
                     row['panelInstall'] == 'not-attempted' and row['activeLac'] == 'not-enrolled', 'R1_WIRE_POSTIMAGE')
        rows.append(row)
    return rows


def provision_from_substrate(gate, source, source_sha, runtime, *, host_boot, relay_archive_sha256, deadline, record, retain=None):
    """One source-pinned request; no retries, no panel or LAC writes.

    `deadline` is the local P monotonic cutoff (already excludes VM teardown).
    `record` must durably persist separate intent and joined/no-ACK receipts
    in the original book; an interrupted dispatch fences further attempts.
    Both monotonic clocks are reported independently, never subtracted.
    """
    from vm_guest import ENV as SSH_ENV
    gate()
    p, epoch = runtime_epoch(runtime, host_boot, relay_archive_sha256)
    guest_identity('P', p['boot'], p['dmi'])
    started = time.monotonic()
    # Reserve connection establishment, possible actor reaping, and the local wait.
    seconds = min(scaled(MAX_SECONDS), int(deadline-started)-scaled(32))
    need(seconds >= 10, 'R1_CALLER_DEADLINE')
    argv = ssh_command(source, source_sha, epoch, seconds)
    identity = {'role': 'R1', 'nonce': epoch.nonce, 'boot': epoch.boot, 'dmi': epoch.dmi,
                'archiveSha256': epoch.archive_sha, 'sourceSha256': source_sha}
    gate()
    record({'kind': 'r1-stock-prep-intent', **identity, 'callerNs': time.monotonic_ns(), 'guestBudgetSeconds': seconds})
    raw, rc, reason, interrupted, ssh_start, ssh_end = b'', None, None, False, None, None
    rows = []
    try:
        gate()
        ssh_start = time.monotonic()
        with sp.Popen(argv, env=SSH_ENV, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL) as proc:
            try:
                while True:
                    gate()
                    remaining = min(deadline, started+seconds+scaled(32))-time.monotonic()
                    need(remaining > 0, 'R1_CALLER_DEADLINE')
                    try:
                        raw, _ = proc.communicate(timeout=min(remaining, .25))
                        break
                    except sp.TimeoutExpired as exc:
                        raw = exc.stdout or b''
                        need(len(raw) <= MAX_FRAME, 'R1_WIRE_FRAME')
            finally:
                if proc.poll() is None:
                    interrupted = True
                    proc.kill()  # only this original SSH child; never kill a guest service
                rc = proc.wait(timeout=scaled(2))
                ssh_end = time.monotonic()
        rows = frames(raw, epoch, interrupted=interrupted)
        reason = rows[-1].get('reason', 'R1_UNACKNOWLEDGED') if rows else 'R1_UNACKNOWLEDGED'
        need(rc == 0 and rows and rows[-1]['kind'] == 'prepared' and not interrupted, reason)
        gate()
        reason = None
    except BaseException as exc:
        reason = str(exc) if type(exc) is Hold and literal(r'R1_[A-Z0-9_]{1,64}', str(exc)) else 'R1_CALLER_INTERRUPTED'
        if interrupted and not rows:
            try:
                rows = frames(raw, epoch, interrupted=True)
            except Hold:
                pass  # never store raw SSH data
        raise Hold(reason) from None
    finally:
        if retain is not None:
            post = next(({'versions':r['versions'], 'nftables':r['nftables']} for r in rows
                         if r['kind'] == 'package-postimage'), None)
            diagnostic = (rows[-1].get('diagnostic') if rows and rows[-1]['kind'] == 'hold' else None)
            body = json.dumps({'kind':'r1-provision', 'reason':reason, 'postimage':post,
                               'diagnostic':(diagnostic or command_diagnostic()) if reason else None},
                              separators=(',',':'), sort_keys=True).encode('ascii')
            retain(sha(body), body)
        receipt = {'kind': 'r1-stock-prep-receipt', **identity, 'status': PREPARED if reason is None else 'HOLD',
                   'reason': reason, 'sshExit': rc,
                   'sshRoundTripMs': int((ssh_end-ssh_start)*1000) if ssh_end is not None and ssh_start is not None else None,
                   'callerElapsedMs': int((time.monotonic()-started)*1000),
                   'sshInterrupted': interrupted, 'actorFrames': rows,
                   'panelInstall': 'not-attempted', 'activeLac': 'not-enrolled',
                   'vmDisposal': 'original-owner-required'}
        for row in rows:
            if row.get('action') in ('manager-reload', 'manager-show'):
                record({'kind':'r1-stock-timing', 'phase':row['action'],
                        **{k: row[k] for k in ('timeoutMs','guestMs','timedOut','exit') if row.get(k) is not None}})
        record(receipt)
    return receipt


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
