# DIRECT TEST install and owned removal. This private endpoint accepts only the fixed
# actions/paths below. Package preparation is a separate guarded prerequisite.
import base64
import contextlib
import ctypes
import errno
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import select
import selectors
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, cast

# Injected by the DIRECT payload, not loaded from the remote disk.
C3_STOCK_RUNTIME: dict[str, Any]
C3_STOCK_ENSURE: dict[str, Any]
C3_PACKAGE_GUARD: dict[str, Any]
C3_REPLACEMENT: dict[str, Any]

MAIN = '/usr/local/etc/xray/config.json'
XRAY_CONFIG_WRITABLE = 'XRAY_CONFIG_WRITABLE'
BRIDGE = '/usr/local/etc/xray-bridge/config.json'
XRAY = '/usr/local/bin/xray'
SYSTEM = '/etc/systemd/system'
NET_UNIT = 'celerity-rebuild-l2tp-network.service'
NET = SYSTEM + '/' + NET_UNIT
NETWORKD_DIRS = tuple(prefix + '/systemd/networkd.conf.d' for prefix in ('/etc', '/run', '/usr/local/lib', '/usr/lib'))
NETWORKD_NAME = '90-celerity-rebuild-l2tp.conf'
NETWORKD_PATH = NETWORKD_DIRS[0] + '/' + NETWORKD_NAME
NETWORKD_KEYS = (b'ManageForeignRoutingPolicyRules', b'ManageForeignRoutes')
NETWORKD_DIR_CREATOR = 'user.celerity-rebuild-l2tp-created'
NETWORKD_PRELUDE = 'networkd-prelude.json'
DROP_DIR = SYSTEM + '/xl2tpd.service.d'
DROP = DROP_DIR + '/50-celerity-rebuild-l2tp.conf'
NFT_DIR = '/etc/celerity-rebuild-l2tp'
NFT_FILE = NFT_DIR + '/ingress.nft'
VAULT = '/var/lib/celerity-rebuild-l2tp-direct'
XL, IKE, X, B = 'xl2tpd.service', 'strongswan-starter.service', 'xray.service', 'xray-bridge.service'
XRAY_DROPIN_NAME = '10-donot_touch_single_conf.conf'
ACCOUNT_GUARD_DROPIN = '95-celerity-account-ingress.conf'
# Exact files emitted by prepareAccessCommand in xraySetupRuntime.js.
XRAY_SETUP_DROPINS = {
    '90-celerity-config-access.conf': b'# Managed by Celerity Xray setup\n[Service]\nSupplementaryGroups=xray\n',
    '90-celerity-logs-directory.conf': b'# Managed by Celerity Xray setup\n[Service]\nLogsDirectory=xray\n',
}
XRAY_DROPIN_UNSUPPORTED = 'XRAY_DROPIN_UNSUPPORTED'
# Exact native unit emitted by the stock prerequisite installer.
NATIVE_XL_SHA = '20e9c67838fa8072a5378839fc729a1123d1580879fbf20f9121d558fd0fe0df'
XL_BOOT = SYSTEM + '/multi-user.target.wants/' + XL
XL_DEFAULT = '/etc/default/xl2tpd'
XL2TPD_CONFIG_MISSING = 'XL2TPD_CONFIG_MISSING'
# Extracted from signed Debian trixie/main xl2tpd_1.3.18-1+b1_amd64.deb
# (archive SHA256 dd6fdf32b90f9f7d516f5251e1abdb65851156c80163a41aab60cf94dcff16da).
STOCK_XL_DEFAULT_SHA = '37b5938f462ec60b4f8c179b34f70b548c09da4691c938e88ce111ce41268833'
STOCK_XL_DEFAULT_MD5 = b'fadc31f26078d8c3fb033d7d4516500b'
REQUIRED_PACKAGES = ('strongswan', 'strongswan-starter', 'strongswan-charon', 'xl2tpd', 'ppp', 'nftables')
PACKAGE_AUTOSTART_UNSAFE = 'RUNTIME_PACKAGE_AUTOSTART_UNSAFE'
PACKAGE_PENDING = 'package-preparation.pending'
INSTALL_ABSENT = 'reconciled-absent.json'
PACKAGE_MAX_OUTPUT = 256 * 1024  # per stream
# Per runner; preflight has its own runner. A host observation takes up to 36
# commands: 2 quiet sweeps (3 each), 4 dpkg, layout (1 + up to 4 SysV conffiles)
# and 21 unit shows. A fully observed plan adds 2 APT checks/simulations and up
# to 48 metadata reads. Prepare with populated indexes uses 3 full observations.
# Starting empty instead uses 2 host-only observations, 1 update and 2 full
# observations. Both paths also use 1 pinned simulation and 132 commands for
# containment/install/readback (early cleanup replaces later phases).
# Empty: 2*36 + 1 + 2*86 + 1 + 132 = 378; populated is still the maximum.
PACKAGE_MAX_COMMANDS = 391      # 3*86 + 1 + 4*26 + 3*4 + 4*3 + 3 + 1
NATIVE_MAX_OUTPUT = 128 * 1024
NATIVE_UNIT_REQUIRED = 'RUNTIME_NATIVE_UNIT_REQUIRED'
STOCK_IKE_INCLUDE = b'include /etc/ipsec.d/*.conf'
# Original Debian strongswan-starter 6.0.1-6+deb13u7 conffile, before
# install-runtime.sh adds its wildcard. DIRECT adds only the owned include.
STOCK_IKE_STARTER_SHA = '6a54e39267b981ca3239cd93579f26b5699983021a0d636408fdd5c70f3024d1'
SWAN_CONF = '/etc/strongswan.conf'
SWAN_DIR = '/etc/strongswan.d'
SWAN_PROFILE = SWAN_DIR + '/celerity-rebuild-l2tp.conf'
SWAN_SETTINGS = b'charon {\n    routing_table = 0\n    install_routes = no\n}\n'
SWAN_START_UNITS = (XL, IKE, NET_UNIT)
# Base and optional conffile sets from authenticated Debian trixie-security
# amd64 strongSwan 6.0.1-6+deb13u7. Each pin is the SHA256 of that set's
# canonical {path relative to /etc: [mode, gid, SHA256 of bytes]} projection.
STOCK_SWAN_SHA = 'ddc103e3bab4b312ab390428dd64ec6606ea6793d715d536d2fa2c0025e5d77e'
STOCK_SWAN_ADDONS = (
    # charon-systemd
    ('charon-systemd.conf', 'ae3da3badf12f70aba2c90e6ada3e68106ae37e281722292a44af467306a9c16'),
    # strongswan-swanctl
    ('swanctl.conf charon/vici.conf', '281f18aaf17874e2eab779b1a12516a4d67fc6e2909897dddec30a94b824a132'),
    # libcharon-extra-plugins
    ('tnc.conf charon/addrblock.conf charon/certexpire.conf charon/dhcp.conf '
     'charon/eap-aka.conf charon/eap-gtc.conf charon/eap-identity.conf charon/eap-md5.conf '
     'charon/eap-radius.conf charon/eap-tls.conf charon/eap-tnc.conf charon/eap-ttls.conf '
     'charon/error-notify.conf charon/farp.conf charon/forecast.conf charon/ha.conf '
     'charon/kernel-libipsec.conf charon/led.conf charon/lookip.conf charon/tnc-tnccs.conf '
     'charon/unity.conf charon/xauth-eap.conf charon/xauth-pam.conf',
     '9217d22d0b888e08f27e4df29a871e8dd459822d312b57bde761508161a307cf'),
)
UNITS = (XL, IKE, X, B, NET_UNIT)
TABLE = 'celerity_rebuild_l2tp'
PRIORITY = 10077
LEGACY_NFT = '/etc/nftables.d/celerity-l2tp.nft'
LEGACY_MODULES = '/etc/modules-load.d/c3-l2tp.conf'
# The classic default; also check the selected routing mark when one is known.
LEGACY_FWMARK = 100
NAMES = {
    'main': MAIN, 'lns': '/etc/xl2tpd/xl2tpd.conf', 'options': '/etc/ppp/options.xl2tpd',
    'chap': '/etc/ppp/chap-secrets', 'secrets': '/etc/ipsec.secrets', 'ike': '/etc/ipsec.d/celerity-rebuild-l2tp.conf',
    'starter': '/etc/ipsec.conf', 'nft': NFT_FILE, 'net': NET, 'drop': DROP,
}
# Install files in this order; all are joined before daemon-reload or starts.
ORDER = ('nft', 'net', 'drop', 'ike', 'starter', 'secrets', 'chap', 'options', 'lns', 'main')
FRESH_VPN_UNITS = (XL, IKE, 'ipsec.service', 'strongswan.service', 'strongswan-swanctl.service',
                   'charon.service', 'charon-systemd.service', 'charon-nm.service')
FRESH_VPN_COMM = {name[:-8].encode() for name in FRESH_VPN_UNITS} | {b'starter', b'pluto'}
FOREIGN_CONFIG = 'L2TP_FOREIGN_CONFIG'
FOREIGN_CHANGED = FOREIGN_CONFIG + '_CHANGED'
FOREIGN_PENDING = 'foreign-cleanup.pending'
FRESH_ACTIONS = ('preflight', 'prepare', 'check', 'install')
FRESH_CONFLICTS = (FOREIGN_CONFIG, FOREIGN_CHANGED, 'L2TP_DAEMON_ACTIVE', 'L2TP_UDP_BOUND', 'L2TP_PPP_ACTIVE')
# Canonical wire order; mirror in rebuildRelayInstallDiagnostics.js.
FOREIGN_REASONS = ('SWAN_PROFILE_PRESENT', 'IKE_PROFILE_PRESENT', 'OPTIONS_PRESENT', 'STARTER_NOT_STOCK',
                   'SECRETS_NOT_EMPTY', 'CHAP_NOT_EMPTY', 'LNS_NOT_STOCK', 'XRAY_UNIT_0666', 'XRAY_BRIDGE_UNIT_0666',
                   'UNIT_WRITABLE', 'NFT_DIR_PRESENT', 'DROPIN_PRESENT', 'MODULES_LOAD_FOREIGN',
                   'NETWORK_UNIT_ORPHANED', 'LEGACY_NFT_PRESENT', 'IPSEC_D_FOREIGN_CONF',
                   'SWAN_TREE_NOT_STOCK', 'CONFFILE_UNKNOWN', 'INCLUDE_FOREIGN')
MAX_FILE = 16 * 1024 * 1024
MAX_REQUEST = 25 * 1024 * 1024
HOST_STARTED = time.monotonic()
DEADLINE = HOST_STARTED + 115
# Two 78s APT children plus up to 54s total for stdin admission, observation,
# planning, containment, cleanup and receipt readback. The shell is 220s.
PACKAGE_PREPARE_DEADLINE = HOST_STARTED + 210
STAGE = 'PREREQUISITE'
REMOVE_ENTERED = False
CHAP_ENTERED = False
NETWORK_UPGRADE_ENTERED = False
NO_INSTALL_WRITES = False
PPP_PREPARING = False
NATIVE_PREPARING = False
CLEANUP_ENTERED = False
PPP_MODULES = ('ppp_generic', 'l2tp_ppp')
SOCKET_OBSERVERS = ('inet_diag', 'tcp_diag', 'udp_diag')
NFT_OBSERVERS = ('nfnetlink', 'nf_tables')
OBSERVERS = (*SOCKET_OBSERVERS, *NFT_OBSERVERS, 'xfrm_user')
PPP_DIRS = ('/etc/modules-load.d', '/run/modules-load.d', '/usr/local/lib/modules-load.d',
            '/usr/lib/modules-load.d', '/lib/modules-load.d')
PPP_CONF = '70-celerity-rebuild-l2tp.conf'
PPP_PATH = PPP_DIRS[0] + '/' + PPP_CONF
PPP_REQUIRED = 'PPP_MODULES_REQUIRED'
PPP_CONFLICT = 'PPP_MODULES_PERSISTENCE_CONFLICT'
PPP_FAILED = 'PPP_MODULES_LOAD_FAILED'
OBSERVATION_REQUIRED = 'NETWORK_OBSERVATION_REQUIRED'
MODULE_BLACKLISTED = 'KERNEL_MODULE_BLACKLISTED'
MODPROBE = '/usr/sbin/modprobe'


class Refusal(Exception):
    pass


class MainReattestRefusal(Refusal):
    pass


class FreshInstallConflict(Refusal):
    def __init__(self, check, keys=(), fingerprint=None, cleanable=()):
        super().__init__(check)
        self.keys, self.fingerprint, self.cleanable = keys, fingerprint, cleanable


class PackageDiagnostic(Refusal):
    def __init__(self, suffix, *, uncertain=False):
        super().__init__(suffix)
        self.suffix = suffix
        self.uncertain = uncertain


def need(condition, code):
    if not condition:
        raise Refusal(code)


def command(*args, data=None, wait=6, unit_show=False, quiet=False, negative=None, refusal=None):
    limit = min(wait, DEADLINE - time.monotonic())
    if limit <= 0:
        raise subprocess.TimeoutExpired([], 0)
    result = subprocess.run(args, input=data, stdin=subprocess.DEVNULL if data is None else None,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE if quiet else subprocess.DEVNULL, timeout=limit,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}, cwd='/')
    need(result.returncode >= 0, 'IN_FLIGHT')
    why = refusal or STAGE
    need(len(result.stdout) <= MAX_FILE, why)
    need(not quiet or not result.stderr, why)
    # Some systemd versions exit 1 for a structured not-found unit.
    if negative is not None:
        need(result.returncode == 1 and result.stdout == negative, why)
    else:
        need(result.returncode == 0 or (unit_show and result.returncode == 1
             and result.stdout.splitlines().count(b'LoadState=not-found') == 1), why)
    return result.stdout


@contextlib.contextmanager
def package_child_scope():
    # This one-shot helper is single-threaded and has no other child waiters.
    # Adopt orphaned descendants, including ones that call setsid() and close
    # both pipes. Once the original child is reaped, ECHILD proves there is
    # nothing left to join here; an adopted child of any status is uncertain.
    libc = ctypes.CDLL(None, use_errno=True)
    prior = ctypes.c_int()
    need(libc.prctl(37, ctypes.byref(prior), 0, 0, 0) == 0, 'IN_FLIGHT')  # PR_GET_CHILD_SUBREAPER
    need(libc.prctl(36, 1, 0, 0, 0) == 0, 'IN_FLIGHT')  # PR_SET_CHILD_SUBREAPER
    try:
        yield
        try:
            os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError as error:
            need(error.errno == errno.ECHILD, 'IN_FLIGHT')
        else:
            raise Refusal('IN_FLIGHT')
    finally:
        need(libc.prctl(36, prior.value, 0, 0, 0) == 0, 'IN_FLIGHT')


def install_progress(mark):
    # Only fixed marks, never child bytes. Don't block the host writer on UI.
    try:
        fd = sys.stderr.fileno()
        blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
        try:
            os.write(fd, ('DIRECT_PROGRESS ' + mark + '\n').encode('ascii'))
        finally:
            os.set_blocking(fd, blocking)
    except Exception:
        pass


class AptProgress:
    def __init__(self):
        self.line = b''
        self.overflow = False
        self.phase = 0

    def feed(self, chunk):
        for i, part in enumerate(chunk.split(b'\n')):
            if i:
                self.finish_line()
            if not self.overflow:
                if len(part) + len(self.line) <= 256:
                    self.line += part
                else:
                    self.overflow = True

    def finish_line(self):
        if not self.overflow and self.phase < 2:
            prefix = re.match(rb'^(Unpacking|Setting up) [a-z0-9][a-z0-9+.:\-]* \([^\r\n]+\) \.\.\.\r?$', self.line)
            if prefix:
                phase = 1 if prefix[1] == b'Unpacking' else 2
                if phase > self.phase:
                    self.phase = phase
                    install_progress('unpacking' if phase == 1 else 'settingUp')
        self.line = b''
        self.overflow = False


def bounded_status(argv, end, maximum, *, may_write=False, progress=None, stock_stage=False,
                   stock_cwd=None, stock_config=None, stock_owner=None):
    """Join bounded pipe EOF and original reap, plus writer descendant settlement."""
    with package_child_scope() if may_write or stock_stage else contextlib.nullcontext():
        result = _bounded_child_status(argv, end, maximum, may_write, progress,
                                       stock_stage=stock_stage, stock_cwd=stock_cwd, stock_config=stock_config,
                                       stock_owner=stock_owner)
    if time.monotonic() >= end:
        raise subprocess.TimeoutExpired((), 0)
    return result


def _bounded_child_status(argv, end, maximum, may_write, progress=None, *, stock_stage=False,
                          stock_cwd=None, stock_config=None, stock_owner=None):
    def left():
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired((), 0)
        return remaining

    left()
    # With SIGCHLD ignored, Popen.wait() can turn ECHILD into a false zero.
    need(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, 'IN_FLIGHT')
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'DEBIAN_FRONTEND': 'noninteractive'}
    options = {'start_new_session': True} if stock_stage else {}
    if stock_config is not None:
        # Launch APT itself unprivileged. APT invoked as root
        # can disable its own sandbox when a destination probe fails.
        need(stock_stage and stock_cwd and stock_owner is not None and stock_owner[0] > 0, 'CONFFILE_UNKNOWN')
        env['APT_CONFIG'] = stock_config
        env['TMPDIR'] = stock_cwd
        options.update(user=stock_owner[0], group=stock_owner[1], extra_groups=[])
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             cwd=stock_cwd or '/', env=env, **options)
    try:
        assert child.stdout is not None and child.stderr is not None
        with child.stdout as stdout, child.stderr as stderr, selectors.DefaultSelector() as pipes:
            out, err = bytearray(), bytearray()
            pipes.register(stdout, selectors.EVENT_READ, out)
            pipes.register(stderr, selectors.EVENT_READ, err)
            while pipes.get_map():
                for key, _ in pipes.select(left()):
                    buf = key.data
                    data = os.read(key.fd, min(16384, maximum + 1 - len(buf)))
                    if not data:
                        pipes.unregister(key.fileobj)
                    else:
                        buf.extend(data)
                        if progress is not None and buf is out:
                            try:
                                progress.feed(data)
                            except Exception:
                                progress = None
                        if len(buf) > maximum:
                            raise subprocess.TimeoutExpired((), 0)
            status = child.wait(timeout=left())
        left()
        if status < 0:
            if stock_stage:
                raise subprocess.CalledProcessError(status, argv)
            raise subprocess.TimeoutExpired((), 0)
        return status, bytes(out), bytes(err)
    except BaseException:
        # Do not interrupt a package writer to manufacture settlement. The
        # durable pending fence survives us even if descendants remain live.
        if not may_write:
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                if stock_stage:
                    os.killpg(child.pid, signal.SIGKILL)
                else:
                    child.kill()
                child.wait(timeout=0.25)
        raise


def sc(*args, wait=6):
    return command('/usr/bin/systemctl', '--no-pager', *args, wait=wait)


def ip(*args):
    return json.loads(command('/usr/sbin/ip', '-j', '-N', '-4', *args))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def b64(data):
    return base64.b64encode(data).decode('ascii')


@contextlib.contextmanager
def directory(path, private=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    try:
        for component in path.strip('/').split('/') if path != '/' else []:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            need(st.st_uid == 0 and not st.st_mode & 0o022, 'PREREQUISITE')
        if private:
            st = os.fstat(fd)
            need(stat.S_IMODE(st.st_mode) == 0o700 and st.st_gid == 0, 'PREREQUISITE')
        yield fd
    finally:
        os.close(fd)


def read(path, maximum=MAX_FILE, *, diagnose_main_mode=False, diagnose_profile_owner=False):
    parent, name = os.path.split(path)
    try:
        with directory(parent) as fd:
            with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as handle:
                st = os.fstat(handle.fileno())
                owner_ok = st.st_uid == 0 or (path in (MAIN, BRIDGE) and st.st_uid == pwd.getpwnam('nobody').pw_uid)
                writable = bool(st.st_mode & 0o022)
                diagnose_writable = diagnose_main_mode and path == MAIN
                owner_refusal = (diagnose_profile_owner and path in (MAIN, BRIDGE)
                                 and stat.S_ISREG(st.st_mode) and not owner_ok)
                need(stat.S_ISREG(st.st_mode) and owner_ok and st.st_nlink == 1
                     and not st.st_mode & 0o7000 and (not writable or diagnose_writable)
                     and not os.listxattr(handle.fileno()),
                     'XRAY_PROFILE_OWNER_UNSUPPORTED' if owner_refusal else 'PREREQUISITE')
                # Only install observation distinguishes this mode; do not read the payload.
                need(not writable, XRAY_CONFIG_WRITABLE)
                data = handle.read(maximum + 1)
                need(len(data) <= maximum and len(data) == st.st_size, 'PREREQUISITE')
                return entry(data, stat.S_IMODE(st.st_mode), st.st_gid, st.st_uid)
    except FileNotFoundError:
        return None


def raw(record):
    return base64.b64decode(record['data'], validate=True)


def entry(data, mode=0o600, gid=0, uid=0):
    record = {'data': b64(data), 'mode': mode, 'gid': gid}
    if uid:
        record['uid'] = uid
    return record


def mkdir(path, mode, exist_ok=False):
    parent, name = os.path.split(path)
    with directory(parent) as fd:
        try:
            os.mkdir(name, mode, dir_fd=fd)
            os.fsync(fd)
        except FileExistsError:
            need(exist_ok, 'ROLLBACK_DRIFT')
    with directory(path, private=mode == 0o700):
        pass


def directory_pin(st):
    return [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid]


def rmdir(path, *, pin=None):
    parent, name = os.path.split(path)
    with directory(parent) as fd:
        if pin is not None:
            need(directory_pin(os.stat(name, dir_fd=fd, follow_symlinks=False)) == pin, 'ROLLBACK_DRIFT')
        os.rmdir(name, dir_fd=fd)
        os.fsync(fd)


def write(path, before, after, *, generation=None, witness=False, reader=None, mtime_ns=None, staged_check=None):
    get = reader if reader is not None else lambda path: read(path, 2 * MAX_FILE)
    need(get(path) == before, 'ROLLBACK_DRIFT')
    parent, name = os.path.split(path)

    def check_generation(fd):
        if generation is not None:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need([st.st_dev, st.st_ino, st.st_ctime_ns] == generation, 'ROLLBACK_DRIFT')

    published = None
    with directory(parent) as fd:
        if after is None:
            if generation is not None:
                need(get(path) == before, 'ROLLBACK_DRIFT')
                check_generation(fd)
            os.unlink(name, dir_fd=fd)
        else:
            scratch = '.direct-' + uuid.uuid4().hex
            if staged_check is not None:
                check_generation(fd)
                need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
            handle = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                with os.fdopen(handle, 'wb') as output:
                    output.write(raw(after))
                    output.flush()
                    uid = after.get('uid', 0)
                    need(uid == 0 or (path in (MAIN, BRIDGE) and uid == pwd.getpwnam('nobody').pw_uid), 'ROLLBACK_DRIFT')
                    os.fchown(output.fileno(), uid, after['gid'])
                    os.fchmod(output.fileno(), after['mode'])
                    if mtime_ns is not None:
                        os.utime(output.fileno(), ns=(mtime_ns, mtime_ns))
                    os.fsync(output.fileno())
                    if path == PPP_PATH or witness or staged_check is not None:
                        st = os.fstat(output.fileno())
                        published = [st.st_dev, st.st_ino]
                need(get(path) == before, 'ROLLBACK_DRIFT')
                if staged_check is not None:
                    staged_check(fd, scratch)
                check_generation(fd)
                if staged_check is not None:
                    live = os.stat(scratch, dir_fd=fd, follow_symlinks=False)
                    need((live.st_dev, live.st_ino, live.st_ctime_ns) ==
                         (st.st_dev, st.st_ino, st.st_ctime_ns), 'ROLLBACK_DRIFT')
                    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
                if before is None:
                    os.link(scratch, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                else:
                    os.replace(scratch, name, src_dir_fd=fd, dst_dir_fd=fd)
            finally:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(scratch, dir_fd=fd)
        os.fsync(fd)
        installed = None
        if published is not None:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            need([st.st_dev, st.st_ino] == published, 'ROLLBACK_DRIFT')
            installed = [*published, st.st_ctime_ns]
    need(get(path) == after, 'RUNTIME_UNPROVED')
    if installed is not None:
        need(remove_generation(path) == installed, 'ROLLBACK_DRIFT')
    return installed


UNIT_DEPENDENCIES = ('Requires', 'After', 'RequiredBy', 'BoundBy', 'ConsistsOf', 'PropagatesStopTo',
                     'Conflicts', 'ConflictedBy', 'Wants', 'BindsTo', 'PartOf', 'Upholds',
                     'Before', 'WantedBy', 'Triggers', 'TriggeredBy')


# Order/conflict edges do not activate BRIDGE (the stock validator already
# checks the latter). Include reverse event triggers as well as pull-in edges.
ORDINARY_REVERSE_EDGES = ('UpheldBy', 'RequisiteOf', 'OnFailureOf', 'OnSuccessOf', 'StopPropagatedFrom', 'ReloadPropagatedFrom')
ORDINARY_UNIT_VIEW = ('BindPaths', 'BindReadOnlyPaths', *ORDINARY_REVERSE_EDGES)


def unit(name, *, raw_dependencies=False, ordinary=False):
    keys = ('LoadState', 'ActiveState', 'SubState', 'UnitFileState', 'MainPID', 'InvocationID',
            'NeedDaemonReload', 'FragmentPath', 'DropInPaths', 'ExecStart', 'User', 'Group', 'Job',
            'Environment', 'EnvironmentFiles', 'RootDirectory', 'RootImage', 'PrivateNetwork',
            'KillMode', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'WorkingDirectory',
            'Restart', 'Type', 'ControlGroup',
            'SourcePath', 'ExecCondition', 'ExecReload', 'PassEnvironment', 'UnsetEnvironment')
    # `systemctl show` returns nonzero for some not-found units. LoadState is
    # inspected explicitly; do not treat arbitrary command failures as absence.
    if ordinary:
        keys += ORDINARY_UNIT_VIEW
    deps = UNIT_DEPENDENCIES[:-4] if raw_dependencies else UNIT_DEPENDENCIES
    text = command('/usr/bin/systemctl', '--no-pager', 'show', '--all', '--property=' + ','.join((*keys, *deps)), name,
                   unit_show=True).decode('utf-8')
    pairs = [line.split('=', 1) for line in text.splitlines() if '=' in line]
    if name == NET_UNIT:
        starts = [value for key, value in pairs if key == 'ExecStart']
        if len(starts) > 1:
            # systemctl show emits a row per command for our three-command
            # oneshot. Preserve order and keep every other property unique.
            need(len(starts) == 3 and ['Type', 'oneshot'] in pairs
                 and ['LoadState', 'loaded'] in pairs
                 and all(re.fullmatch(r'\{ path=/[^ ;{}]+ ; argv\[\]=[^{}]+ \}', value) for value in starts),
                 'PREREQUISITE')
            pairs = [(key, value) for key, value in pairs if key != 'ExecStart']
            pairs.append(('ExecStart', ' '.join(starts)))
    info = dict(pairs)
    if len(pairs) != len(info):
        raise Refusal(XRAY_DROPIN_UNSUPPORTED if name == X and
                      any(key == 'DropInPaths' and value for key, value in pairs) else 'PREREQUISITE')
    need(info.get('LoadState') in ('loaded', 'masked', 'not-found') and
         info.get('ActiveState') in ('active', 'inactive', 'failed', 'activating', 'deactivating', 'reloading'), 'PREREQUISITE')
    if not raw_dependencies:
        for key in info.keys() & set(deps):
            info[key] = ' '.join(sorted(set(info[key].split())))
    return info


def no_jobs(units):
    # Systemd can continue executing jobs after its client has exited. Check
    # actual manager jobs before interpreting runtime or permitting restoration.
    jobs = sc('list-jobs', '--no-legend', '--plain').decode().splitlines()
    need(not any(set(line.split()) & set(units) for line in jobs), 'IN_FLIGHT')


def ppp_device():
    try:
        dev = os.lstat('/dev/ppp')
        return stat.S_ISCHR(dev.st_mode) and os.major(dev.st_rdev) == 108 and os.minor(dev.st_rdev) == 0
    except FileNotFoundError:
        return None


def ppp_registered():
    # Opening the device (or a PPPoX socket) could trigger kernel autoload.
    with open('/proc/devices', 'rb') as stream:
        registered = stream.read(65536).partition(b'Block devices:')[0]
    return re.search(rb'^\s*108\s+ppp\s*$', registered, re.M) is not None


def require_runtime_packages(refusal):
    for package in REQUIRED_PACKAGES:
        status = command('/usr/bin/dpkg-query', '-W', '-f=${db:Status-Abbrev}', package, refusal=refusal)
        need(status.startswith(b'ii '), refusal)


def require_machine(machine):
    with open('/etc/machine-id', 'rb') as source:
        match = re.fullmatch(rb'([a-f0-9]{32})\n?', source.read(34))
    if match is None:
        raise Refusal('PREREQUISITE')
    machine_id = match[1].decode('ascii')
    need(machine_id == machine, 'IDENTITY')
    return machine_id


def preflight(machine, *, fresh=False):
    machine_id = require_machine(machine)
    if fresh:
        package_no_pending()
        # A missing runtime package can start IKE/LNS in its maintainer
        # scripts. Check dpkg before interpreting unit state or preparing PPP;
        # Never change service policy or stop an existing service here.
        require_runtime_packages(PACKAGE_AUTOSTART_UNSAFE)
    ppp = ppp_device() is True and ppp_registered()
    xl, ike = (unit(name) for name in (XL, IKE))
    units = [xl['LoadState'], ike['LoadState']]
    if not fresh and units == ['loaded'] * 2:
        require_runtime_packages('PREREQUISITE')
    masked = 'masked' in units or (fresh and any(u.get('UnitFileState') in ('masked', 'masked-runtime') for u in (xl, ike)))
    return dict(machineId=machine_id, ppp=ppp, masked=masked, unitsLoaded=units == ['loaded'] * 2)


def fresh_udp_bound():
    # /proc/net avoids loading udp_diag and includes connected UDP sockets.
    bound = False
    for leaf, width in (('udp', 8), ('udp6', 32)):
        try:
            with open('/proc/net/' + leaf, 'rb') as stream:
                data = stream.read(2**20 + 1)
        except FileNotFoundError:
            if leaf == 'udp6':  # IPv6 may not be registered.
                continue
            raise
        need(0 < len(data) <= 2**20 and data.endswith(b'\n'), 'PREREQUISITE')
        header, *rows = data.splitlines()
        fields = header.split()
        need(fields[:2] == [b'sl', b'local_address'] and len(fields) >= 4
             and fields[2] in (b'rem_address', b'remote_address') and fields[3] == b'st', 'PREREQUISITE')
        for row in rows:
            match = re.match(rb'\s*[0-9]+:\s+[0-9A-F]{%d}:([0-9A-F]{4})\s' % width, row)
            need(match is not None, 'PREREQUISITE')
            bound |= int(match[1], 16) in (500, 4500, 1701)
    return bound


def fresh_runtime_conflict():
    units = {name: unit(name) for name in FRESH_VPN_UNITS}
    # Keep the existing rule-220 and unmanaged starter refusals (including the
    # more specific idle IKE diagnosis). This never authorizes stopping IKE.
    if units[IKE]['ActiveState'] == 'active':
        fresh_ike_guard(units[IKE], inspect_runtime=not missing_network_observers())
    # not-found/inactive includes the stock dangling strongswan.service alias.
    # A missing fragment is not evidence that a live invocation has stopped.
    if any(info['ActiveState'] == 'active' for info in units.values()):
        return 'L2TP_DAEMON_ACTIVE'
    tasks = command('/usr/bin/ps', '-ww', '-e', '-o', 'pid=', '-o', 'comm=', quiet=True)
    pairs = [row.strip().split(None, 1) for row in tasks.splitlines()]
    need(all(len(pair) == 2 and re.fullmatch(rb'[1-9][0-9]*', pair[0]) and pair[1] not in (b'-', b'?')
             for pair in pairs) and len({pair[0] for pair in pairs}) == len(pairs), 'PREREQUISITE')
    names = {pair[1] for pair in pairs}
    need(b'ps' in names, 'PREREQUISITE')
    if names & FRESH_VPN_COMM:
        return 'L2TP_DAEMON_ACTIVE'
    no_jobs(FRESH_VPN_UNITS)
    need(all(info['ActiveState'] == 'inactive' for info in units.values()), 'PREREQUISITE')
    if fresh_udp_bound():
        return 'L2TP_UDP_BOUND'
    if b'pppd' in names:
        return 'L2TP_PPP_ACTIVE'
    # link_type is independent of the interface name (pppd can rename it).
    links = json.loads(command('/usr/sbin/ip', '-j', '-details', 'link', 'show', quiet=True))
    need(type(links) is list and all(type(row) is dict and type(row.get('ifname')) is str
         and type(row.get('link_type')) is str for row in links)
         and any(row['ifname'] == 'lo' and row['link_type'] == 'loopback' for row in links), 'PREREQUISITE')
    if any(row['link_type'] == 'ppp' for row in links):
        return 'L2TP_PPP_ACTIVE'
    fresh_ike_guard(units[IKE], inspect_runtime=False)
    return None


def foreign_leaf(path, *, folder=False, unit_mode=False, read_unit=False):
    def stamp(st):
        return [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns]

    parent, name = os.path.split(path)
    # Use the original trusted ancestor walk; never use this observer for writes.
    with contextlib.ExitStack() as stack:
        try:
            fd = stack.enter_context(directory(parent))
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        mode = stat.S_IMODE(st.st_mode)
        need(st.st_uid == st.st_gid == 0 and not mode & 0o7000, 'PREREQUISITE')
        need(stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
             'PREREQUISITE')
        need(unit_mode or not mode & 0o022, 'PREREQUISITE')
        pin = stamp(st)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if folder else 0)
        leaf = os.open(name, flags, dir_fd=fd)
        try:
            need(stamp(os.fstat(leaf)) == pin and not os.listxattr(leaf), 'PREREQUISITE')
            data = None
            # A directory and an unsafe non-0666 unit are diagnosis only.
            # For an ordinary unit there is no reason to read its contents.
            if not folder and (not unit_mode or mode == 0o666 or read_unit):
                with os.fdopen(leaf, 'rb', closefd=False) as stream:
                    data = stream.read(1024 * 1024 + 1)
                need(len(data) == st.st_size and len(data) <= 1024 * 1024, 'PREREQUISITE')
            need(stamp(os.fstat(leaf)) == pin and stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == pin,
                 'BASELINE_CHANGED')
            return mode, pin, data
        finally:
            os.close(leaf)


def foreign_conffiles(package):
    output = command('/usr/bin/dpkg-query', '-W', r'-f=${Status}\n${Conffiles}', package, quiet=True, refusal='PREREQUISITE')
    status, separator, rows = output.partition(b'\n')
    need(separator and status == b'install ok installed' and len(rows) <= 65536, 'PREREQUISITE')
    hashes = {}
    for row in rows.split(b'\n'):
        if row:
            match = re.fullmatch(rb' (/[^\s]+) ([a-f0-9]{32})( obsolete)?', row)
            need(match is not None and match[1] not in hashes, 'PREREQUISITE')
            hashes[match[1]] = None if match[3] else match[2]
    return hashes


def old_network_idle(has_unit, fwmark, *, vacant=True, unlinked=False):
    if vacant and recovery_stat(VAULT) is not None:
        return False
    try:
        net = unit(NET_UNIT)
        if net['ActiveState'] != 'inactive' or net.get('Job') or net.get('DropInPaths'):
            return False
        if has_unit:
            if not (net['LoadState'] == 'loaded' and net.get('FragmentPath') == NET
                    and (net.get('UnitFileState') in ('static', 'disabled')
                         or unlinked and net.get('UnitFileState') in ('', None))
                    and net.get('DropInPaths') == '' and net.get('MainPID') == '0'):
                return False
        elif not (net['LoadState'] == 'not-found' and not net.get('FragmentPath') and not net.get('UnitFileState')
                  and (vacant or net.get('MainPID') == '0')):
            return False
        no_jobs((NET_UNIT,))
        marks = {LEGACY_FWMARK} if fwmark is None else {LEGACY_FWMARK, fwmark}
        for rows in swan_rule_dumps():
            for row in rows:
                if number(row['priority']) == PRIORITY:
                    return False
                if 'fwmark' in row:
                    mark, mask = number(row['fwmark']), number(row.get('fwmask', 0xffffffff))
                    if row.get('not') or row.get('invert') or any(mark == value & mask for value in marks):
                        return False
        routes = json.loads(command('/usr/sbin/ip', '-j', '-N', '-4', 'route', 'show', 'table', 'all', quiet=True))
        need(type(routes) is list and all(type(row) is dict for row in routes), 'NETWORK_CONFLICT')
        routes = cast(list[dict[str, Any]], routes)
        if any(row.get('type') in ('local', '2', 2) and row.get('dev') == 'lo'
               and row.get('dst') in ('default', '0.0.0.0/0') for row in routes):
            return False
        # Do not autoload a provider or infer safety from failed observation.
        if set(NFT_OBSERVERS).intersection(missing_network_observers()):
            return False
        return not any(row['name'] in (TABLE, 'celerity_l2tp') for row in nft_tables(strict=True))
    except (OSError, Refusal, ValueError, KeyError, TypeError):
        return False


def foreign_config_observation(fwmark=None, *, detailed=False, vacant=True):
    """Return fixed reasons and a private sample fingerprint, never write authority."""
    found = {}
    contents = {}
    metadata = {}
    diagnostic = set()

    def record(reason, path, leaf, stock=None):
        found[reason] = [path, leaf[1], digest(leaf[2]), stock.decode() if stock else None]
        contents[reason] = leaf[2]

    for reason, path in (('SWAN_PROFILE_PRESENT', SWAN_PROFILE), ('IKE_PROFILE_PRESENT', NAMES['ike']),
                         ('OPTIONS_PRESENT', NAMES['options']), ('MODULES_LOAD_FOREIGN', LEGACY_MODULES)):
        leaf = foreign_leaf(path)
        if leaf is not None:
            record(reason, path, leaf)

    def included(parent):
        try:
            with directory(parent) as fd, os.scandir(fd) as entries:
                for i, row in enumerate(entries):
                    need(i < 4096, 'PREREQUISITE')
                    yield row.name
        except FileNotFoundError:
            pass

    # A basename in a glob is not a cleanup candidate. Keep the existing
    # Debian strongSwan tree proof when there are other inputs in that tree.
    if any(name != os.path.basename(NAMES['ike']) and not name.startswith('.') and name.endswith('.conf')
           for name in included(os.path.dirname(NAMES['ike']))):
        diagnostic.add('IPSEC_D_FOREIGN_CONF')
    if set(included(SWAN_DIR)) - {os.path.basename(SWAN_PROFILE)} or recovery_stat(SWAN_CONF) is not None:
        try:
            swan_inputs('SWAN_PROFILE_PRESENT' in found, 'SWAN_TREE_NOT_STOCK')
        except Refusal as error:
            if str(error) != 'SWAN_TREE_NOT_STOCK':
                raise
            diagnostic.add('SWAN_TREE_NOT_STOCK')

    for reason, name, package in (('STARTER_NOT_STOCK', 'starter', 'strongswan-starter'),
                                  ('SECRETS_NOT_EMPTY', 'secrets', 'strongswan-starter'),
                                  ('LNS_NOT_STOCK', 'lns', 'xl2tpd')):
        path = NAMES[name]
        leaf = foreign_leaf(path)
        if leaf is None:
            continue
        if package not in metadata:
            try:
                metadata[package] = foreign_conffiles(package)
            except Refusal as error:
                if str(error) != 'PREREQUISITE':
                    raise
                metadata[package] = {}
        stock = metadata[package].get(path.encode())
        data = leaf[2]
        active = uncomment(data)
        if name != 'lns':
            # An include outside the reviewed starter glob is not a known leaf.
            if any(line.split(None, 1)[0].lower() == b'include' and not (name == 'starter' and line == STOCK_IKE_INCLUDE)
                   for line in active):
                diagnostic.add('INCLUDE_FOREIGN')
                continue
        if stock is None:
            diagnostic.add('CONFFILE_UNKNOWN')
            continue
        stock_bytes = hashlib.md5(data, usedforsecurity=False).hexdigest().encode() == stock
        if name == 'starter':
            # Also accept the exact wildcard append performed by install-runtime.sh.
            append = b'\n' + STOCK_IKE_INCLUDE + b'\n'
            stock_bytes |= (data.endswith(append) and
                            hashlib.md5(data[:-len(append)], usedforsecurity=False).hexdigest().encode() == stock)
        if (bool(active) if name == 'secrets' else not stock_bytes):
            record(reason, path, leaf, stock)

    path = NAMES['chap']
    chap = foreign_leaf(path)
    if chap is not None and any(line.strip() and not line.lstrip().startswith(b'#') for line in chap[2].split(b'\n')):
        record('CHAP_NOT_EMPTY', path, chap)
    for reason, name in (('XRAY_UNIT_0666', X), ('XRAY_BRIDGE_UNIT_0666', B)):
        path = SYSTEM + '/' + name
        leaf = foreign_leaf(path, unit_mode=True)
        if leaf is not None and leaf[0] & 0o022:
            if leaf[0] == 0o666:
                record(reason, path, leaf)
            else:
                diagnostic.add('UNIT_WRITABLE')
    for reason, path in (('NFT_DIR_PRESENT', NFT_DIR), ('DROPIN_PRESENT', DROP_DIR)):
        folder = foreign_leaf(path, folder=True)
        if folder is not None:
            diagnostic.add(reason)
            if detailed:
                leaf_path = NFT_FILE if path == NFT_DIR else DROP
                with directory(path) as fd, os.scandir(fd) as names:
                    inventory = []
                    for i, member in enumerate(names):
                        need(i < 128, 'PREREQUISITE')
                        st = member.stat(follow_symlinks=False)
                        inventory.append([member.name, st.st_ino, st.st_mode, st.st_size, st.st_ctime_ns])
                sample = [path, folder[1], sorted(inventory)]
                if len(inventory) == 1 and inventory[0][0] == os.path.basename(leaf_path):
                    try:
                        leaf = foreign_leaf(leaf_path)
                    except (OSError, Refusal):
                        leaf = None
                    if leaf is not None:
                        sample.append([leaf[1], digest(leaf[2])])
                        contents[reason] = leaf[2]
                need(foreign_leaf(path, folder=True) == folder, 'BASELINE_CHANGED')
                if reason == 'NFT_DIR_PRESENT':
                    sample.append(cleanup_nft_base())
                found[reason] = sample
    net_exists = recovery_stat(NET) is not None
    if net_exists or recovery_stat(LEGACY_NFT) is not None:
        if not old_network_idle(net_exists, fwmark, **({} if vacant else {'vacant': False})):
            raise FreshInstallConflict('L2TP_DAEMON_ACTIVE')
        net = foreign_leaf(NET)
        legacy_nft = foreign_leaf(LEGACY_NFT)
        need((net is not None) == net_exists and (net is not None or legacy_nft is not None), 'BASELINE_CHANGED')
        if net is not None:
            record('NETWORK_UNIT_ORPHANED', NET, net)
        if legacy_nft is not None:
            record('LEGACY_NFT_PRESENT', LEGACY_NFT, legacy_nft)
    keys = tuple(reason for reason in FOREIGN_REASONS if reason in found or reason in diagnostic)
    if detailed:
        for reason in diagnostic:
            found.setdefault(reason, None)
        return keys, digest(encode(['foreign-config-v2', found])) if keys else None, found, contents
    return keys, digest(encode(['foreign-config-v2', found])) if found and not diagnostic else None


@contextlib.contextmanager
def stock_workspace():
    # This is not the cleanup VAULT. Nothing from here is ever published.
    with directory('/run'), tempfile.TemporaryDirectory(prefix='c3-conffile-', dir='/run') as path:
        yield Path(path)


def cleanup_stock_inputs(keys, found, contents):
    planner = C3_REPLACEMENT
    bad = 'CONFFILE_UNKNOWN'
    release = read('/usr/lib/os-release', 8192)
    need(release is not None and os.uname().machine == 'x86_64', bad)
    lines = raw(release).split(b'\n')
    for k, v in ((b'ID', b'debian'), (b'VERSION_ID', b'13'), (b'VERSION_CODENAME', b'trixie')):
        need([line.split(b'=', 1)[1] for line in lines if line.startswith(k + b'=')] in ([v], [b'"' + v + b'"']), bad)
    need(all(native_vpn(unit(name), name) for name in (XL, IKE)), bad)
    sample = {key: found[key] for key in keys}
    wanted = planner['stock_requirements'](keys, digest(encode(['foreign-config-v2', sample])),
                                           sample, {key: contents[key] for key in keys})
    packages = sorted({planner['STOCK'][key][1] for key in keys})
    installed = {p: command('/usr/bin/dpkg-query', '-W',
                            r'-f=${binary:Package}\t${Status}\t${Architecture}\t${Version}\n${Conffiles}',
                            p, quiet=True, refusal=bad) for p in packages}
    need(all(row[2] == 'amd64' for row in planner['stock_identities'](wanted, installed).values()), bad)
    return wanted, installed


def cleanup_stage_stock(wanted, installed):
    bad = 'CONFFILE_UNKNOWN'
    end = min(DEADLINE, time.monotonic() + 28)
    planner = C3_REPLACEMENT
    def run(argv, maximum, *, stderr_ok=False, failure='STOCK_CHILD_FAILED', **options):
        try:
            rc, out, err = bounded_status(argv, end, maximum, stock_stage=True, **options)
        except subprocess.CalledProcessError:
            raise planner['Refusal'](failure) from None
        if time.monotonic() >= end:
            raise subprocess.TimeoutExpired((), 0)
        planner['need'](rc == 0 and (stderr_ok or not err), failure)
        return out
    try:
        staged = planner['stage_host_stock'](wanted, installed=installed, directory=directory,
                                             workspace=stock_workspace, run=run)
    except planner['Refusal'] as error:
        planner['stock_log'](str(error))  # only fixed codes; never child output
        raise
    except subprocess.TimeoutExpired:
        planner['stock_log']('STOCK_STAGE_TIMEOUT')
        raise
    except (OSError, ValueError, KeyError, OverflowError):
        planner['stock_log']('REPLACEMENT_ARCHIVE_IO')
        raise
    need(staged.keys() == wanted.keys() and time.monotonic() < end, bad)
    if 'STARTER_NOT_STOCK' in staged:
        data = staged['STARTER_NOT_STOCK'].data
        need(uncomment(data) in ([STOCK_IKE_INCLUDE], [b'config setup', STOCK_IKE_INCLUDE]) or
             digest(data) == STOCK_IKE_STARTER_SHA, bad)
    if 'SECRETS_NOT_EMPTY' in staged:
        need(not uncomment(staged['SECRETS_NOT_EMPTY'].data), bad)
    return staged


def fresh_install_conflicts(machine, lock_fd, fwmark=None, *, cleanup=None, detailed=False):
    def scope():
        need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
        current = (require_machine(machine), boot(), install_lock_identity(lock_fd))
        need(bool(current[1]) and time.monotonic() < DEADLINE, 'IN_FLIGHT')
        return current

    original = scope()
    def observe_runtime():
        try:
            return fresh_runtime_conflict()
        except Refusal as error:
            if str(error) in ('IKE_ACTIVE_RULE_220', 'RULE_220_CONFLICT', 'IKE_ACTIVE_UNMANAGED'):
                need(scope() == original, 'BASELINE_CHANGED')
            raise

    runtime = observe_runtime()
    keys = ()
    if runtime is None:
        try:
            if detailed:
                keys, fingerprint, found, contents = foreign_config_observation(fwmark, detailed=True)
            else:
                keys, _ = foreign_config_observation(fwmark)
        except FreshInstallConflict:
            need(scope() == original, 'BASELINE_CHANGED')
            raise
        if keys:
            # Runtime vetoes take precedence. The digest is private protocol
            # data; never return file content or the sample itself.
            runtime = observe_runtime()
            if runtime is None and 'xfrm_user' not in missing_network_observers():
                if (command('/usr/sbin/ip', 'xfrm', 'policy', 'list', 'nosock', quiet=True).strip()
                        or command('/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys', quiet=True).strip()):
                    runtime = 'L2TP_DAEMON_ACTIVE'
    need(scope() == original, 'BASELINE_CHANGED')
    if runtime is not None:
        raise FreshInstallConflict(runtime)
    if not detailed:
        if keys:
            raise FreshInstallConflict(FOREIGN_CONFIG, keys)
        return
    if not keys:
        if cleanup is not None:
            raise FreshInstallConflict(FOREIGN_CHANGED)
        return
    if cleanup is None and 'C3_REPLACEMENT' not in globals():
        raise FreshInstallConflict(FOREIGN_CONFIG, keys)
    try:
        edits = cleanup_edits(found, contents, fwmark, machine=machine, cleanup_at=cleanup['at'] if cleanup else None)
    except FreshInstallConflict:
        need(scope() == original, 'BASELINE_CHANGED')
        raise
    need(scope() == original, 'BASELINE_CHANGED')
    cleanable = tuple(key for key in keys if key in edits)
    if cleanup is not None and cleanup['digest'] != fingerprint:
        raise FreshInstallConflict(FOREIGN_CHANGED, keys, fingerprint, cleanable)
    planner = globals().get('C3_REPLACEMENT')
    stock_keys = tuple(key for key in cleanable if key in planner['STOCK']) if planner else ()
    if stock_keys:
        # First request proves intrinsic eligibility only. Do not touch cache,
        # APT indexes or staging until the authenticated consent is joined.
        try:
            wanted, installed = cleanup_stock_inputs(stock_keys, found, contents)
        except (planner['Refusal'], Refusal, OSError, ValueError, subprocess.TimeoutExpired):
            need(scope() == original, 'BASELINE_CHANGED')
            raise FreshInstallConflict(FOREIGN_CONFIG, ('CONFFILE_UNKNOWN',)) from None
        need(scope() == original, 'BASELINE_CHANGED')
    mode_keys = {'XRAY_UNIT_0666', 'XRAY_BRIDGE_UNIT_0666'}
    if cleanup is None or cleanable != keys or (mode_keys.intersection(keys) and not cleanup['fixXrayUnitMode']):
        raise FreshInstallConflict(FOREIGN_CONFIG, keys, fingerprint, cleanable)
    if stock_keys:
        try:
            staged = cleanup_stage_stock(wanted, installed)
            need(cleanup_stock_inputs(stock_keys, found, contents) == (wanted, installed), 'CONFFILE_UNKNOWN')
        except (planner['Refusal'], Refusal, OSError, ValueError, KeyError, OverflowError, subprocess.TimeoutExpired):
            need(scope() == original, 'BASELINE_CHANGED')
            raise FreshInstallConflict(FOREIGN_CONFIG, ('CONFFILE_UNKNOWN',)) from None
        need(foreign_config_observation(fwmark, detailed=True) == (keys, fingerprint, found, contents), 'BASELINE_CHANGED')
        edits = cleanup_edits(found, contents, fwmark, machine=machine, cleanup_at=cleanup['at'], staged=staged)
        need(scope() == original, 'BASELINE_CHANGED')
        need(edits.keys() == set(keys) and all(edits.values()), 'BASELINE_CHANGED')
    return [edit for key in keys for edit in edits[key]]



# These are projections of observed fixed paths, not a writable overlay.
def cleanup_paths():
    return {'SWAN_PROFILE_PRESENT': SWAN_PROFILE, 'IKE_PROFILE_PRESENT': NAMES['ike'],
            'OPTIONS_PRESENT': NAMES['options'], 'MODULES_LOAD_FOREIGN': LEGACY_MODULES,
            'STARTER_NOT_STOCK': NAMES['starter'], 'SECRETS_NOT_EMPTY': NAMES['secrets'], 'LNS_NOT_STOCK': NAMES['lns'],
            'CHAP_NOT_EMPTY': NAMES['chap'], 'XRAY_UNIT_0666': SYSTEM + '/' + X,
            'XRAY_BRIDGE_UNIT_0666': SYSTEM + '/' + B, 'NFT_DIR_PRESENT': NFT_DIR,
            'NFT_MEMBER': NFT_FILE, 'DROPIN_PRESENT': DROP_DIR, 'DROP_MEMBER': DROP,
            'NETWORK_UNIT_ORPHANED': NET, 'LEGACY_NFT_PRESENT': LEGACY_NFT}


CLEANUP_FOLDERS = ('NFT_DIR_PRESENT', 'DROPIN_PRESENT')
CLEANUP_MANAGER = ('DROPIN_PRESENT', 'NETWORK_UNIT_ORPHANED')
CLEANUP_XRAY_SHA = {
    'XRAY_UNIT_0666': '535cc050a1b1a0dfd209cdec45a43938d578a06ef5d05cec44a7a15e62253d9b',
    'XRAY_BRIDGE_UNIT_0666': '8419e3b8dc8345ed8f7c1ce585a1e8bd6300134d040fef2de70535aee773696a',
}


def cleanup_xray_identity():
    no_jobs((X, B))
    result = {}
    for name in (X, B):
        info = unit(name)
        if info['LoadState'] == 'not-found' and info['ActiveState'] == 'inactive' and info.get('MainPID') == '0' and name == B:
            result[name] = {k: info.get(k) for k in INSTALL_UNIT_FIELDS}
        else:
            path = MAIN if name == X else BRIDGE
            need(info.get('NeedDaemonReload') == 'no', 'BASELINE_CHANGED')
            pid = xray_argv(info, path)
            result[name] = [info['InvocationID'], pid, reattest_process(pid, info)]
    return result


def cleanup_runtime(fwmark, *, has_unit=False, unlinked=False):
    require_network_observers()
    conflict = fresh_runtime_conflict()
    if conflict is not None:
        raise FreshInstallConflict(conflict)
    if (command('/usr/sbin/ip', 'xfrm', 'policy', 'list', quiet=True).strip()
            or command('/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys', quiet=True).strip()):
        raise FreshInstallConflict('L2TP_DAEMON_ACTIVE')
    need(old_network_idle(has_unit, fwmark, vacant=False, unlinked=unlinked), OBSERVATION_REQUIRED)


def cleanup_nft_base():
    """Absent, proven stock without includes, or unqualified (False)."""
    path = '/etc/nftables.conf'
    try:
        leaf = foreign_leaf(path)
        if leaf is None:
            return None
        _, pin, data = leaf
        if (data is not None and len(data) <= 65536 and not any(re.search(rb'\binclude\b', line, re.I)
                                           for line in data.splitlines() if not line.lstrip().startswith(b'#'))
                and foreign_conffiles('nftables').get(path.encode()) == hashlib.md5(data, usedforsecurity=False).hexdigest().encode()):
            return [pin, digest(data)]
    except (OSError, Refusal, subprocess.TimeoutExpired):
        pass
    return False


def cleanup_nft(data, *, classic, machine=None):


    try:
        if classic:
            cidr, port, mark = re.search(rb'ip saddr ([0-9./]+) meta l4proto tcp tproxy ip to :([0-9]+) meta mark set ([0-9]+) accept', data).groups()
            cidr, port, mark = cidr.decode(), int(port), int(mark)
            need(str(ipaddress.IPv4Network(cidr)) == cidr and 1 <= port <= 65535 and 1 <= mark <= 0xffffffff, 'PREREQUISITE')
            lines = ''.join(f'        iifname "ppp*" ip saddr {cidr} meta l4proto {proto} tproxy ip to :{port} meta mark set {mark} accept\n'
                            for proto in ('tcp', 'udp'))
            return data == ('table inet celerity_l2tp {\n    chain prerouting {\n'
                            '        type filter hook prerouting priority mangle; policy accept;\n' + lines +
                            '    }\n\n    chain forward {\n        type filter hook forward priority filter; policy accept;\n'
                            f'        iifname "ppp*" ip saddr {cidr} drop comment "block non-TPROXY PPP egress"\n'
                            '    }\n}\n').encode()
        token, cidr, port, mark = re.search(
            rb'\A(?:create )?table inet celerity_rebuild_l2tp \{\n    comment "([a-f0-9]{32})"\n.*?ip saddr ([0-9./]+) meta l4proto \{ tcp, udp \} tproxy ip to :([0-9]+) meta mark set ([0-9]+)',
            data, re.S).groups()
        cidr, port, mark = cidr.decode(), int(port), int(mark)
        need(str(ipaddress.IPv4Network(cidr)) == cidr and 1 <= port <= 65535 and 1 <= mark <= 0xffffffff, 'PREREQUISITE')
        rendered = managed_nft_bytes(dict(clientCidr=cidr, tproxyPort=port, fwmark=mark), token.decode())
        return data == rendered or (token.decode() == machine and mark == LEGACY_FWMARK
                                    and data == rendered.removeprefix(b'create '))
    except (AttributeError, Refusal, ValueError):
        return False


def cleanup_record(data, pin):
    return entry(data, stat.S_IMODE(pin[2]), pin[4], pin[3])


def cleanup_net_bytes(data):
    try:
        table, cidr, mark = re.search(rb'route add local 0\.0\.0\.0/0 dev lo table ([0-9]+)\n'
                                     rb'[^\n]+ from ([0-9./]+) fwmark ([0-9]+) table ', data).groups()
        table, cidr, mark = int(table), cidr.decode(), int(mark)
        if (str(ipaddress.IPv4Network(cidr)) == cidr and 1 <= table <= 0xffffffff
                and mark == LEGACY_FWMARK):
            d = dict(clientCidr=cidr, routeTable=table, fwmark=mark)
            return any(data == network_unit(d, sidecar, legacy=legacy)
                       for sidecar in (False, True) for legacy in (False, True))
    except (AttributeError, ValueError):
        pass
    return False


def cleanup_edits(found, contents, fwmark, *, machine=None, cleanup_at=None, staged=None):
    planner = globals().get('C3_REPLACEMENT')
    if planner is None:
        return {}
    try:
        cleanup_runtime(fwmark, has_unit='NETWORK_UNIT_ORPHANED' in found)
    except FreshInstallConflict:

        raise
    except Refusal as error:
        if str(error) != OBSERVATION_REQUIRED:
            raise
        return {}
    result = {}
    paths = cleanup_paths()
    for key, item in found.items():
        data = contents.get(key)
        if key not in paths or data is None:
            continue
        if key in CLEANUP_FOLDERS:
            member = item[3]
            mode = stat.S_IMODE(item[1][2])
            if mode not in (0o700, 0o755) or stat.S_IMODE(member[0][2]) != 0o644:
                continue
            if key == 'NFT_DIR_PRESENT':

                qualified = item[4] is not False and cleanup_nft(data, classic=False, machine=machine)
                leaf = 'NFT_MEMBER'
            else:
                info = unit(XL)
                qualified = (info.get('DropInPaths') == DROP and info.get('NeedDaemonReload') == 'no'
                             and info['ActiveState'] == 'inactive' and info.get('MainPID') == '0'
                             and data == f'[Unit]\nRequires={NET_UNIT} {IKE}\nAfter={NET_UNIT} {IKE}\n'.encode())
                leaf = 'DROP_MEMBER'
            if qualified:
                result[key] = [[leaf, cleanup_record(data, member[0]), None, member[0]], [key, mode, None, item[1]]]
            continue
        if key == 'NETWORK_UNIT_ORPHANED' and (stat.S_IMODE(item[1][2]) != 0o644 or not cleanup_net_bytes(data)):
            continue
        if key == 'LEGACY_NFT_PRESENT':
            base_nft = read('/etc/nftables.conf', 65536)

            if base_nft is None and (
                    item[0] == paths[key] and stat.S_IMODE(item[1][2]) == 0o644 and cleanup_nft(data, classic=True)):
                result[key] = [[key, cleanup_record(data, item[1]), None, item[1]]]
            continue
        if key in CLEANUP_XRAY_SHA:
            name = X if key == 'XRAY_UNIT_0666' else B
            info = unit(name)
            if digest(data) != CLEANUP_XRAY_SHA[key] or info.get('FragmentPath') != paths[key]:
                continue
            try:
                cleanup_xray_identity()
            except (OSError, Refusal):
                continue
        try:
            sample = {key: item}
            args = ((key,), digest(encode(['foreign-config-v2', sample])), sample, {key: data})
            if key in planner['STOCK'] and staged is None:
                planner['stock_requirements'](*args)
                result[key] = ()  # intrinsic eligibility, not a materialized edit
                continue
            plan = planner['plan_replacement'](*args, staged={key: staged[key]} if key in planner['STOCK'] else None,
                                                allow_xray_mode=True, cleanup_at=cleanup_at)
        except planner['Refusal']:
            continue
        if plan.set_aside or len(plan.edits) != 1:
            continue
        edit, = plan.edits
        need(edit.key == key and edit.path == paths[key] and edit.before == data and list(edit.pin) == item[1], 'PREREQUISITE')
        before = cleanup_record(data, item[1])
        after = None if edit.after is None else {**before, 'data': b64(edit.after), 'mode': before['mode'] if edit.mode is None else edit.mode}
        result[key] = [[key, before, after, item[1]]]
    return result


def cleanup_view(edits):
    paths = cleanup_paths()
    return {paths[key]: after for key, _, after, _ in edits}


def foreign_no_pending():
    need(recovery_stat(VAULT + '/' + FOREIGN_PENDING) is None, 'IN_FLIGHT')


def stock_runtime_root():
    return Path('/')


def stock_runtime_command(*argv):
    status, stdout, stderr = bounded_status(argv, min(DEADLINE, time.monotonic() + 12), NATIVE_MAX_OUTPUT)
    return subprocess.CompletedProcess(argv, status, stdout.decode(), stderr.decode())


def pending_xl(info):
    if info['LoadState'] == 'not-found':
        return 'missing'
    if (info.get('UnitFileState') == 'generated' or info.get('SourcePath')
            or info.get('FragmentPath', '').startswith('/run/systemd/generator')):
        return 'generated'
    return None


def stock_runtime_observation(expected):
    runtime = globals().get('C3_STOCK_RUNTIME')
    helper = globals().get('C3_STOCK_ENSURE')
    if runtime is None or helper is None or digest(helper['UNIT']) != NATIVE_XL_SHA:
        raise Refusal(NATIVE_UNIT_REQUIRED)
    try:
        observed = runtime['observe'](stock_runtime_root(), stock_runtime_command, helper)
    except (runtime['Refusal'], OSError, ValueError):
        raise Refusal(NATIVE_UNIT_REQUIRED) from None
    need(observed['state'] == expected, NATIVE_UNIT_REQUIRED)
    return observed


def pending_native(xl, ike, state):

    for info in (xl, ike):
        need((info['ActiveState'], info['SubState'], info.get('MainPID'), info.get('Job'),
              info.get('NeedDaemonReload'), info.get('DropInPaths')) == ('inactive', 'dead', '0', '', 'no', ''),
             NATIVE_UNIT_REQUIRED)
    need(ike['UnitFileState'] in ('enabled', 'disabled') and not ike.get('ExecCondition')
         and not ike.get('PassEnvironment') and removal_native(ike, IKE, {'units': {IKE: ike}}, installed=False),
         NATIVE_UNIT_REQUIRED)
    if state == 'generated':
        need((xl['LoadState'], xl.get('UnitFileState'), xl.get('FragmentPath'), xl.get('SourcePath')) == (
            'loaded', 'generated', '/run/systemd/generator.late/' + XL, '/etc/init.d/xl2tpd'), NATIVE_UNIT_REQUIRED)
    return stock_runtime_observation(state)


def ppp_config(observers=()):
    return entry(('# Managed by Celerity rebuild L2TP\n' + '\n'.join((*PPP_MODULES, *observers)) + '\n').encode(), mode=0o644)


def module_name(name):
    return name.replace('-', '_')


def ppp_boot_file(dependencies, installed=None, *, drop_legacy=False):


    def modules(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) and os.readlink(path) == '/dev/null':
            return set()
        value = read(path, 65536)
        need(value is not None, PPP_CONFLICT)
        return {module_name(line.partition('#')[0].strip()) for line in raw(value).decode().splitlines()}

    try:
        selected = {}
        generation = remove_generation(PPP_PATH)
        own = read(PPP_PATH, 4096)
        need((own is None) == (generation is None) and generation == remove_generation(PPP_PATH), PPP_CONFLICT)
        need(own == installed if installed is not None else own in (None, ppp_config()), PPP_CONFLICT)
        for parent in PPP_DIRS:
            if parent.startswith('/lib/') and os.path.lexists('/lib') and stat.S_ISLNK(os.lstat('/lib').st_mode):
                need(os.readlink('/lib') in ('usr/lib', '/usr/lib'), PPP_CONFLICT)
                continue  # merged-/usr alias
            try:
                with directory(parent) as fd:
                    names = [name for name in os.listdir(fd) if name.endswith('.conf')]
            except FileNotFoundError:
                continue
            for name in names:
                path = parent + '/' + name
                if drop_legacy and path == LEGACY_MODULES:
                    continue
                if name == PPP_CONF:
                    need(path == PPP_PATH and own is not None, PPP_CONFLICT)
                elif name in {PPP_CONF[:-5] + '-' + observer + '.conf' for observer in OBSERVERS}:

                    raise Refusal(PPP_CONFLICT)
                elif name in selected:
                    suppressed = modules(path) & dependencies
                    need(not suppressed or suppressed <= modules(selected[name]), PPP_CONFLICT)
                else:
                    selected[name] = path
        return {'record': own, 'generation': generation}
    except (OSError, UnicodeError, Refusal):
        raise Refusal(PPP_CONFLICT) from None


def ppp_policy(observers=(), *, include_ppp=True):
    try:
        with open('/proc/cmdline') as stream:
            cmdline = stream.read(65537)
        need(len(cmdline) <= 65536, PPP_REQUIRED)
        boot_args = [arg.partition('=') for arg in shlex.split(cmdline)]
        blocked = {module_name(name) for key, _, value in boot_args
                   if key in ('module_blacklist', 'modprobe.blacklist', 'rd.driver.blacklist')
                   for name in value.split(',')}
        boot_unit = 'systemd-modules-load.service'
        need(not any(key in ('systemd.mask', 'rd.systemd.mask') and value == boot_unit for key, _, value in boot_args), PPP_CONFLICT)
        try:
            loader = unit(boot_unit)
            need(loader['LoadState'] == 'loaded' and loader['UnitFileState'] == 'static'
                 and loader.get('FragmentPath') in ('/lib/systemd/system/' + boot_unit, '/usr/lib/systemd/system/' + boot_unit)
                 and not loader.get('DropInPaths') and loader.get('NeedDaemonReload') == 'no', PPP_CONFLICT)
        except (OSError, Refusal):
            raise Refusal(PPP_CONFLICT) from None
        config = command(MODPROBE, '--showconfig', quiet=True, refusal=PPP_REQUIRED)
        hooks = set()
        for line in config.decode().splitlines():
            words = line.split()
            if len(words) >= 2 and words[0] == 'blacklist':
                blocked.add(module_name(words[1]))
            if len(words) >= 2 and words[0] == 'install':
                hooks.add(module_name(words[1]))
        ppp = PPP_MODULES if include_ppp else ()
        deps, builtin, listings, observer_policy = set(ppp), set(), [], {}
        for name in (*ppp, *observers):
            observer = name in OBSERVERS
            need(name not in blocked, MODULE_BLACKLISTED if observer else PPP_REQUIRED)
            need(name not in hooks, OBSERVATION_REQUIRED if observer else PPP_REQUIRED)



            bad = OBSERVATION_REQUIRED if observer else PPP_REQUIRED
            flags = () if observer else ('--use-blacklist',)
            listing = command(MODPROBE, '--show-depends', *flags, '--', name, quiet=True, refusal=bad).decode()
            found = set()
            for fields in map(str.split, listing.splitlines()):
                if len(fields) == 2 and fields[0] == 'builtin':
                    found.add(module_name(fields[1]))
                    if not observer:
                        builtin.add(module_name(fields[1]))
                    continue
                need(len(fields) >= 2 and fields[0] == 'insmod', bad)
                match = re.fullmatch(r'/(?:usr/)?lib/modules/[^\s]+/([A-Za-z0-9_-]+)\.ko(?:\.(?:xz|zst|gz))?', fields[1])
                need(match, bad)
                found.add(module_name(cast(re.Match, match)[1]))
            need(name in found, bad)
            need(not (found & blocked), MODULE_BLACKLISTED if observer else PPP_REQUIRED)
            need(not (found & hooks), bad)
            deps.update(found)
            if observer:
                observer_policy[name] = digest(encode(listing))
            else:
                listings.append(listing)
        return deps, sorted(builtin), digest(encode(listings)), observer_policy
    except (OSError, ValueError):
        raise Refusal(PPP_REQUIRED) from None


def live_modules(refusal):
    with open('/proc/modules') as stream:
        data = stream.read(262145)
    need(len(data) <= 262144, refusal)
    return {fields[0] for line in data.splitlines() if len(fields := line.split()) >= 6 and fields[4] == 'Live'}


def ppp_loaded(builtin):
    return dict(ppp_generic=ppp_registered(), l2tp_ppp='l2tp_ppp' in live_modules(PPP_REQUIRED) or 'l2tp_ppp' in builtin)


def missing_network_observers():



    try:
        active = live_modules(OBSERVATION_REQUIRED)
        missing = []
        for name in OBSERVERS:
            if name not in active:
                proof = command(MODPROBE, '--show-depends', '--', name,
                                quiet=True, refusal=OBSERVATION_REQUIRED)
                if b'builtin ' + name.encode() not in proof.splitlines():
                    missing.append(name)
        return missing
    except (OSError, ValueError):
        raise Refusal(OBSERVATION_REQUIRED) from None


def require_network_observers():
    need(not missing_network_observers(), OBSERVATION_REQUIRED)


def check_package_observer_policy():



    try:
        ppp_host_scope()
    except (OSError, ValueError):
        raise Refusal(PPP_REQUIRED) from None
    missing = missing_network_observers()
    if missing:
        ppp_policy(missing, include_ppp=False)


def ppp_host_scope():
    detect = '/usr/bin/systemd-detect-virt'


    need(command(detect, '--container', quiet=True, negative=b'none\n', refusal=PPP_REQUIRED) == b'none\n', PPP_REQUIRED)
    need(command(detect, '--chroot', quiet=True, negative=b'', refusal=PPP_REQUIRED) == b'', PPP_REQUIRED)


    need(os.readlink('/proc/self/ns/user') == 'user:[4026531837]', PPP_REQUIRED)
    with open('/proc/self/status') as stream:
        caps = re.search(r'^CapEff:\s*([0-9a-f]+)$', stream.read(65536), re.M)
    need(caps is not None and int(caps[1], 16) & (1 << 16), PPP_REQUIRED)  # CAP_SYS_MODULE
    with open('/proc/sys/kernel/modules_disabled') as stream:
        need(stream.read(8).strip() == '0', PPP_REQUIRED)


def observe_ppp_preparation(required_observers=(), *, installed=None, fresh=True, drop_legacy=False, precheck=False):
    """Observe boot policy separately from the modules needing a live load."""
    try:
        if precheck:
            ppp_host_scope()  # Fresh Install always persists boot policy.
        absent = missing_network_observers()



        canonical = fresh and installed is None
        observers = OBSERVERS if canonical else tuple(name for name in OBSERVERS
                                                       if name in absent or name in required_observers)
        deps, builtin, policy, observer_policy = ppp_policy(observers)
        loaded, device = ppp_loaded(builtin), ppp_device()
        need(device is not False and (not loaded['ppp_generic'] or device is True), PPP_REQUIRED)
        if precheck:


            ppp_boot_file(deps, drop_legacy=True)
            return
        before = ppp_boot_file(deps, installed, **({'drop_legacy': True} if drop_legacy else {}))
        persist = installed is None and (canonical or before['record'] is None or bool(absent))
        missing = [name for name in PPP_MODULES if not loaded[name]] + absent
        if missing or persist:
            ppp_host_scope()
        plan: dict[str, Any] = dict(missing=missing, persist=persist, builtin=builtin, policy=policy)
        if observers:
            plan['observers'] = observer_policy
        if persist:
            plan['bootFile'] = {'before': before, 'after': ppp_config(observers)}
        return plan
    except (OSError, ValueError):
        raise Refusal(PPP_REQUIRED) from None


def apply_ppp_preparation(expected):
    """Reserved Install only, under the same host flock and durable applying receipt."""
    need(observe_ppp_preparation() == expected, 'BASELINE_CHANGED')
    observers = expected.get('observers', {})

    def loaded(name):
        if name in OBSERVERS:
            return name in live_modules(PPP_FAILED)
        return ppp_loaded(expected['builtin'])[name]

    for name in expected['missing']:
        if not loaded(name):

            command(MODPROBE, '--use-blacklist', '--', name, wait=10, quiet=True, refusal=PPP_FAILED)
            need(loaded(name), PPP_FAILED)
    if 'ppp_generic' in expected['missing']:

        ready_by = min(DEADLINE, time.monotonic() + 2)
        while ppp_device() is None and time.monotonic() < ready_by:
            time.sleep(0.05)
    need(all(ppp_loaded(expected['builtin']).values()) and ppp_device() is True, PPP_FAILED)
    planned = expected.get('bootFile')
    generation = None
    if planned:
        deps, _, policy, observer_policy = ppp_policy(observers)
        previous = planned['before']
        need(policy == expected['policy'] and observer_policy == observers and ppp_boot_file(deps) == previous, PPP_CONFLICT)
        try:
            mkdir(PPP_DIRS[0], 0o755, exist_ok=True)
            generation = write(PPP_PATH, previous['record'], planned['after'], generation=previous['generation'])
        except (FileExistsError, PermissionError):
            raise Refusal(PPP_CONFLICT) from None
    ready = observe_ppp_preparation(observers, installed=planned['after'] if planned else None)
    need(not ready['missing'] and not ready['persist'] and ready['policy'] == expected['policy']
         and ready.get('observers', {}) == observers, PPP_FAILED)
    return generation


def module_boot_owner(backup, *, unwritten=False):
    """The private manifest binds one canonical file to this install generation."""
    plan = backup['before'].get('pppModules', {})
    if 'bootFile' not in plan:

        need('modulePersistence' not in backup and not plan.get('observers'), 'ROLLBACK_DRIFT')
        return None
    images, generation = plan['bootFile'], backup.get('modulePersistence')
    if unwritten and 'modulePersistence' not in backup:
        previous = images['before']
        need(read(PPP_PATH, 4096) == previous['record'] and remove_generation(PPP_PATH) == previous['generation'],
             'ROLLBACK_DRIFT')
        return None
    checked = set(plan.get('observers', {}))
    legacy = set(plan['missing']) & set(OBSERVERS)


    need(checked in (set(OBSERVERS), legacy), 'ROLLBACK_DRIFT')
    names = [name for name in OBSERVERS if name in checked]
    need(plan['persist'] is True and set(images) == {'before', 'after'}
         and set(images['before']) == {'record', 'generation'} and images['after'] == ppp_config(names)
         and type(generation) is list and len(generation) == 3 and all(type(v) is int and v > 0 for v in generation),
         'ROLLBACK_DRIFT')
    previous = images['before']['record']
    need(previous is None or (previous == ppp_config() and bool(names)), 'ROLLBACK_DRIFT')
    return previous, images['after'], generation


def check_module_boot_owner(owner):
    if owner is not None:
        _, after, generation = owner
        need(read(PPP_PATH, 4096) == after and remove_generation(PPP_PATH) == generation, 'ROLLBACK_DRIFT')


def release_module_boot(owner):
    if owner is not None:
        before, after, generation = owner
        write(PPP_PATH, after, before, generation=generation)


def networkd_protection_record(token):
    need(type(token) is str and re.fullmatch(r'[a-f0-9]{32}', token), 'ROLLBACK_DRIFT')
    return entry(f'# Celerity Rebuild L2TP backup {token}\n[Network]\n'.encode() +
                 b''.join(key + b'=no\n' for key in NETWORKD_KEYS), 0o644)


def networkd_protection_owner(token=None, *, fresh=False):
    """Bind the exact root-owned file to the authenticated Install backup ID."""
    bad = 'PREREQUISITE' if fresh else 'ROLLBACK_DRIFT'
    try:
        generation = remove_generation(NETWORKD_PATH)
        record = read(NETWORKD_PATH, 4096)
        need(remove_generation(NETWORKD_PATH) == generation, bad)
        if record is None:
            need(generation is None, bad)
            return None
        need(not fresh and record == networkd_protection_record(token) and generation is not None, bad)
        return generation
    except (OSError, Refusal):
        raise Refusal(bad) from None


def check_networkd_dropin(data, bad):
    """Admit later drop-ins only if they cannot re-enable either setting."""
    whitespace = b' \t\n\r'
    bom_seen, continued = False, b''
    need(b'\x00' not in data, bad)
    for physical in data.splitlines() + [b'']:
        if physical.lstrip(whitespace).startswith((b'#', b';')):
            continue
        if not bom_seen and physical.startswith(b'\xef\xbb\xbf'):
            physical = physical[3:]
            bom_seen = True
        line = continued + physical
        if (len(line) - len(line.rstrip(b'\\'))) % 2:
            continued = line[:-1] + b' '
            continue
        continued = b''
        line = line.strip(whitespace)
        # Treat a conflicting directive in any section as ambiguous rather
        # than relying on the rest of networkd's configuration grammar.
        key, sep, value = line.partition(b'=')
        if sep and key.strip(whitespace) in NETWORKD_KEYS:
            need(value.strip(whitespace).lower() in (b'no', b'false', b'off', b'0'), bad)


def networkd_protection_check(token=None, *, fresh=False):
    bad = 'PREREQUISITE' if fresh else 'ROLLBACK_DRIFT'
    owner = networkd_protection_owner(token, fresh=fresh)
    # networkd.conf(5): an earlier directory wins for the same basename,
    # then remaining files are processed in lexical order across directories.
    seen = set()
    try:
        for index, folder in enumerate(NETWORKD_DIRS):
            try:
                with directory(folder) as fd, os.scandir(fd) as rows:
                    # Debian networkd runs as systemd-network. An unreadable
                    # higher-priority directory must not hide a lower entry.
                    need(os.fstat(fd).st_mode & 0o005 == 0o005, bad)
                    for row in rows:
                        name = row.name
                        need(index == 0 or name != NETWORKD_NAME, bad)
                        if name in seen or name <= NETWORKD_NAME or not name.endswith('.conf'):
                            continue
                        seen.add(name)
                        if row.is_symlink():
                            need(os.readlink(name, dir_fd=fd) == '/dev/null', bad)
                        else:
                            record = read(folder + '/' + name, 65536)
                            need(record is not None and record['mode'] & 0o004, bad)
                            check_networkd_dropin(raw(record), bad)
            except FileNotFoundError:
                # An absent drop-in directory is valid. A disappearing entry
                # during inspection leaves precedence unproved.
                need(remove_generation(folder) is None, bad)
    except (OSError, Refusal):
        raise Refusal(bad) from None
    return owner


def networkd_directory_proof(token, pin):
    return encode([1, token, *pin])


def make_networkd_directory(token, *, install):
    path = NETWORKD_DIRS[0]
    if not install:
        # Runtime repair is not the original Install, even with its backup ID.
        mkdir(path, 0o755, exist_ok=True)
        return
    parent, name = os.path.split(path)
    with directory(parent) as parent_fd:
        try:
            os.mkdir(name, 0o755, dir_fd=parent_fd)
        except FileExistsError:
            # Never tag a pre-existing leaf, including an interrupted mkdir
            # for which we did not commit a witness.
            return
        observed = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(name, flags, dir_fd=parent_fd)
        try:
            pin = directory_pin(os.fstat(fd))
            if pin != directory_pin(observed) or pin[2:] != [stat.S_IFDIR | 0o755, 0, 0]:
                return
            try:
                # Conservatively keep inherited ACLs and other extensions
                # rather than claiming ownership of their access policy.
                if os.listxattr(fd):
                    return
                os.setxattr(fd, NETWORKD_DIR_CREATOR, networkd_directory_proof(token, pin), os.XATTR_CREATE)
            except OSError:
                # A filesystem without usable xattrs still supports the old
                # Install; its directory is intentionally not reclaimable.
                return
            os.fsync(fd)
            os.fsync(parent_fd)
        finally:
            os.close(fd)


def release_networkd_directory(token, *, rejoin_unlink):
    parent, name = os.path.split(NETWORKD_DIRS[0])
    with directory(parent) as parent_fd:
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        except FileNotFoundError:
            # Rejoin a prior rmdir whose parent sync may have been interrupted.
            os.fsync(parent_fd)
            return
        except OSError:
            if rejoin_unlink:
                raise
            return
        try:
            if rejoin_unlink:
                # A prior process may have unlinked the drop-in before its
                # directory sync, even in an administrator-owned directory.
                os.fsync(fd)
            try:
                pin = directory_pin(os.fstat(fd))
                if (pin[2:] != [stat.S_IFDIR | 0o755, 0, 0]
                        or os.listxattr(fd) != [NETWORKD_DIR_CREATOR]
                        or os.getxattr(fd, NETWORKD_DIR_CREATOR) != networkd_directory_proof(token, pin)):
                    return
                # Parent is root-owned/non-writable and the DIRECT flock is
                # held. Compare the name to the still-held inode at the effect
                # boundary. rmdir itself refuses nonempty directories.
                if directory_pin(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)) != pin:
                    return
            except OSError:
                return
            try:
                os.rmdir(name, dir_fd=parent_fd)
            except (FileNotFoundError, NotADirectoryError):
                return
            except OSError as error:
                if error.errno in (errno.ENOTEMPTY, errno.EEXIST, errno.EBUSY):
                    return
                raise
            os.fsync(parent_fd)
        finally:
            os.close(fd)


def ensure_networkd_protection(backup, *, fresh=False):
    """Use only on a mutating path under the DIRECT host flock and a bound manifest."""
    token = backup['backupId']
    owner = networkd_protection_check(token, fresh=fresh)
    try:
        if owner is None:
            old_umask = os.umask(0o022)
            try:
                make_networkd_directory(token, install=fresh)
            finally:
                os.umask(old_umask)
            networkd_protection_check(fresh=True)
            owner = write(NETWORKD_PATH, None, networkd_protection_record(token), witness=True)
        with directory(NETWORKD_DIRS[0]) as fd:
            os.fsync(fd)
        # An earlier attempt may have lost its acknowledgement during mkdir
        # or publication. Rejoin only the exact image with this backup ID.
        with directory(os.path.dirname(NETWORKD_DIRS[0])) as fd:
            os.fsync(fd)
        need(owner is not None and networkd_protection_check(token) == owner, 'IN_FLIGHT')
    except (OSError, Refusal):
        raise Refusal('IN_FLIGHT') from None
    return owner


def release_networkd_protection(token, owner):
    need(networkd_protection_owner(token) == owner, 'ROLLBACK_DRIFT')
    if owner is not None:
        write(NETWORKD_PATH, networkd_protection_record(token), None, generation=owner)
    # The xattr is independent of the drop-in: a crash before publication
    # or after unlink can still reclaim the same proven empty directory.
    if not directory_absent(os.path.dirname(NETWORKD_DIRS[0])):
        release_networkd_directory(token, rejoin_unlink=owner is None)


def networkd_prelude(path, backup):
    record = entry(encode({**backup, 'phase': 'preparing-native'}))
    marker = entry(encode({'beforeFiles': digest(raw(record))}))
    return os.path.join(os.path.dirname(path), NETWORKD_PRELUDE), marker, record


def ss_listen_endpoint(value, *, peer=False):
    address, sep, port = value.rpartition(':')
    if not sep or not address:
        return False
    if peer and port != '*':
        return False
    if not peer and (not re.fullmatch(r'[0-9]{1,5}', port) or not 0 < int(port) <= 65535):
        return False
    if address.startswith('['):
        inside, close, suffix = address[1:].partition(']')
        if not close or (suffix and (not suffix.startswith('%') or '%' in inside)):
            return False
        address = inside + suffix
    host, zone, interface = address.partition('%')
    if zone and not re.fullmatch(r'[^%\s\x00\[\]]+', interface):
        return False
    if host == '*':
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not peer or ip.is_unspecified


def sock_rows(*, framed=False):
    rows = []
    text = command('/usr/bin/ss', '-H', '-lntup').decode()
    if framed:
        need((not text or text.endswith('\n')) and not any(ch in text for ch in '\x00\r\v\f'), 'RUNTIME_UNPROVED')
    for line in (text.removesuffix('\n').split('\n') if framed and text else text.splitlines()):
        cols = line.split(maxsplit=6)
        need(len(cols) >= 6 and cols[0] in ('tcp', 'udp') and ':' in cols[4], 'RUNTIME_UNPROVED')
        address, port = cols[4].rsplit(':', 1)
        need(port.isdecimal(), 'RUNTIME_UNPROVED')
        users = cols[6] if len(cols) == 7 else ''
        if framed:
            # Do not infer a foreign owner from a PID token in an incomplete
            # users field, or from a token inside a quoted process name.
            record = r'\("(?:[^"\\\r\n]|\\[^\r\n])*",pid=([1-9][0-9]*),fd=[0-9]+\)'
            need((cols[0], cols[1]) in (('tcp', 'LISTEN'), ('udp', 'UNCONN'))
                 and all(re.fullmatch(r'[0-9]+', n) for n in cols[2:4])
                 and ss_listen_endpoint(cols[4]) and ss_listen_endpoint(cols[5], peer=True)
                 and (not users or re.fullmatch(r'users:\(' + record + '(?:,' + record + r')*\)', users)),
                 'RUNTIME_UNPROVED')
            pids = re.findall(record, users)
        else:
            pids = re.findall(r'\bpid=(\d+),', users)
        rows.append((cols[0], address, int(port), sorted(set(pids))))
    return rows


def owned_sockets(rows, pid):
    return sorted([p, a, n] for p, a, n, owners in rows if pid in owners and pid != '0')


def verify_socks_handoff(rows, port, handoff_pid, *, active=True):
    bad = 'RUNTIME_UNPROVED'
    need(type(port) is int and 1 <= port <= 65535 and type(handoff_pid) is str
         and re.fullmatch(r'[1-9][0-9]*', handoff_pid), bad)
    loopback = '127.0.0.1'
    protocols = []
    for proto, address, number, owners in rows:
        if number == port:
            need(proto in ('tcp', 'udp') and address == loopback and owners == [handoff_pid], bad)
            protocols.append(proto)
    layout = sorted(protocols)
    need(layout in (['tcp'], ['tcp', 'udp']), bad)
    if not active or layout == ['tcp', 'udp']:
        return  # An exact fixed bind is the legacy proof. Invalid rows are not absence.




    until = min(DEADLINE, time.monotonic() + 1)

    def remaining():
        seconds = until - time.monotonic()
        need(seconds > 0, bad)
        return seconds

    def receive(sock, size):
        data = bytearray()
        while len(data) < size:
            sock.settimeout(remaining())
            chunk = sock.recv(size - len(data))
            need(bool(chunk), bad)
            data.extend(chunk)
        return bytes(data)

    try:
        remaining()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(remaining())
            sock.connect((loopback, port))
            sock.settimeout(remaining())
            sock.sendall(b'\x05\x01\x00')  # SOCKS5, offer only no authentication.
            need(receive(sock, 2) == b'\x05\x00', bad)
            sock.settimeout(remaining())
            sock.sendall(b'\x05\x03\x00\x01' + bytes(6))  # UDP ASSOCIATE, no client UDP endpoint yet.
            need(receive(sock, 4) == b'\x05\x00\x00\x01', bad)
            bound = receive(sock, 6)
            need(bound[:4] == b'\x7f\x00\x00\x01' and bound[4:] != b'\x00\x00', bad)
        remaining()
    except OSError:
        raise Refusal(bad) from None


def working(info):
    return (info.get('LoadState') == 'loaded' and info.get('ActiveState') == 'active'
            and info.get('NeedDaemonReload') == 'no' and info.get('MainPID', '0').isdigit()
            and int(info.get('MainPID', '0')) > 0 and bool(info.get('InvocationID', '').strip('0')))


def no_hooks(info, *, account_guard=False):
    return (all(not info.get(k) for k in ('ExecStartPost', 'ExecStop', 'ExecStopPost', 'RootDirectory', 'RootImage'))
            and info.get('PrivateNetwork') == 'no'
            and (not info.get('ExecStartPre') or account_guard and account_guard_loaded(info)))


def xray_dropin(info, path, argv):
    loaded = info.get('DropInPaths')
    bad = XRAY_DROPIN_UNSUPPORTED
    if path != MAIN:
        need(not loaded, bad)  # No exception for the separate xray-bridge service.
        return
    folder = SYSTEM + '/' + X + '.d'
    try:
        with directory(folder) as fd:
            names = sorted(n for n in os.listdir(fd) if n.endswith('.conf'))
    except FileNotFoundError:
        names = []
    except (OSError, Refusal):
        raise Refusal(bad) from None

    need(isinstance(loaded, str) and all(n in (XRAY_DROPIN_NAME, ACCOUNT_GUARD_DROPIN) or n in XRAY_SETUP_DROPINS for n in names)
         and sorted(loaded.split(' ') if loaded else []) == [folder + '/' + n for n in names], bad)
    if not names:
        return
    need(info.get('LoadState') == 'loaded' and info.get('NeedDaemonReload') == 'no', bad)

    prefix = '{ path=' + XRAY + ' ; argv[]=' + ' '.join(argv) + ' ; '
    need(re.fullmatch(re.escape(prefix) + r'ignore_errors=no ; start_time=\[[^\[\]{};\r\n]+\] ; '
                      r'stop_time=\[[^\[\]{};\r\n]+\] ; pid=[0-9]+ ; code=[^ ;{}\r\n]+ ; status=[^ ;{}\r\n]+ \}',
                      info.get('ExecStart', '')) is not None and no_hooks(info, account_guard=True)
         and not any(info.get(k) for k in ('ExecCondition', 'ExecReload', 'Environment', 'EnvironmentFiles',
                                           'PassEnvironment', 'UnsetEnvironment'))
         and info.get('WorkingDirectory') in ('', '/') and info.get('KillMode') == 'control-group', bad)
    try:
        for name in names:
            record = read(folder + '/' + name, 65536 if name == ACCOUNT_GUARD_DROPIN else 16384)
            need(record is not None and record['mode'] == 0o644 and record['gid'] == 0, bad)
            data = raw(record)
            if name == ACCOUNT_GUARD_DROPIN:
                need(account_guard_loaded(info), bad)
                continue
            if name != XRAY_DROPIN_NAME:
                need(data == XRAY_SETUP_DROPINS[name], bad)
                continue

            lines = [line.removesuffix(b'\r').strip(b' \t') for line in data.split(b'\n')]
            need(all(not any(c in line for c in (b'\0', b'\r')) and not line.endswith(b'\\') for line in lines)
                 and [line for line in lines if line and not line.startswith((b'#', b';'))]
                     == [b'[Service]', b'ExecStart=', b'ExecStart=' + ' '.join(argv).encode()], bad)
    except (OSError, Refusal):
        raise Refusal(bad) from None


def same_xray_dropin(info, original):

    need((info.get('DropInPaths') or '') == (original.get('DropInPaths') or ''), XRAY_DROPIN_UNSUPPORTED)


def retained_xray_dropin(info, original):
    same_xray_dropin(info, original)
    xray_dropin(info, MAIN, (XRAY, 'run', '-config', MAIN))


def xray_argv(info, path=MAIN):
    argv = [XRAY, 'run', '-config', path]
    xray_dropin(info, path, argv)
    prefix = '{ path=' + XRAY + ' ; argv[]=' + ' '.join(argv) + ' ;'
    need(working(info) and info.get('ExecStart', '').startswith(prefix) and no_hooks(info, account_guard=path == MAIN)
         and not info.get('Environment') and not info.get('EnvironmentFiles')
         and info.get('WorkingDirectory') in ('', '/') and info.get('KillMode') == 'control-group', 'PREREQUISITE')
    pid = info['MainPID']
    with open('/proc/' + pid + '/cmdline', 'rb') as handle:
        need(handle.read(4096) == b'\0'.join(arg.encode() for arg in argv) + b'\0', 'RUNTIME_UNPROVED')
    need(os.path.realpath('/proc/' + pid + '/exe') == XRAY, 'RUNTIME_UNPROVED')
    return pid


def transit_inbounds(data: dict[str, Any], transit: Any) -> dict[str, int]:


    need(type(transit) is list and len(transit) <= 32, 'PROFILE_USERS')
    owned: dict[str, int] = {}
    for edge in transit:
        need(type(edge) is dict and set(edge) == {'linkId', 'mode', 'port', 'uuid'}
             and type(edge['linkId']) is str and re.fullmatch(r'[a-f0-9]{24}', edge['linkId'])
             and edge['mode'] in ('forward', 'reverse') and type(edge['port']) is int and 1 <= edge['port'] <= 65535
             and type(edge['uuid']) is str and re.fullmatch(r'\S{1,128}', edge['uuid']), 'PROFILE_USERS')
        suffix = edge['linkId'][-8:]
        reverse = edge['mode'] == 'reverse'
        tag = ('rebuild-rp-conn-' if reverse else 'fwd-hop-') + suffix
        client = {'id': edge['uuid']}
        if reverse:
            client['reverse'] = {'tag': 'rebuild-rp-egress-' + suffix}
        matching = [i for i in data['inbounds'] if i.get('tag') == tag]
        need(tag not in owned and len(matching) == 1, 'PROFILE_USERS')
        row = matching[0]
        settings, stream = row.get('settings', {}), row.get('streamSettings', {})
        clients = settings.get('clients') if type(settings) is dict else None
        if (reverse and type(clients) is list and len(clients) == 1 and type(clients[0]) is dict
                and 'email' in clients[0] and type(stream) is dict and stream.get('network') == 'tcp'
                and stream.get('security') == 'reality' and settings.get('decryption') == 'none'
                and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', edge['uuid'].lower())):
            digest = hashlib.sha256(edge['uuid'].lower().encode('ascii')).hexdigest()
            client['email'] = 'rproof-' + edge['linkId'] + '-' + digest + '@rebuild.invalid'
        need(row.get('protocol') == 'vless' and row.get('listen') == '0.0.0.0'
             and type(row.get('port')) is int and row['port'] == edge['port']
             and clients == [client], 'PROFILE_USERS')
        owned[tag] = int(row['port'])
    return owned


def xray_users(config, info, rows, transit=None):
    pid = xray_argv(info)
    data = unique_profile(config) if transit else json.loads(raw(config))
    ib = data['inbounds']
    api = [row for row in ib if row.get('tag') == 'API_INBOUND']
    targets = [row for row in ib if row.get('protocol') == 'vless']
    need(all(row.get('protocol') in ('vless', 'dokodemo-door', 'socks') for row in ib)
         and 1 <= len(targets) <= 32 and len(api) == 1, 'PROFILE_USERS')
    port = api[0].get('port')
    need(api[0].get('listen') == '127.0.0.1' and api[0].get('protocol') == 'dokodemo-door'
         and type(port) is int and 1 <= port <= 65535
         and data.get('api', {}).get('tag') == 'API' and 'HandlerService' in data['api'].get('services', [])
         and any(p == 'tcp' and a == '127.0.0.1' and n == port and owners == [pid] for p, a, n, owners in rows),
         'PROFILE_USERS')
    owned = transit_inbounds(data, transit) if transit is not None else {}
    for row in targets:
        tag = row.get('tag', '')
        clients = row.get('settings', {}).get('clients')
        need(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', tag) and isinstance(clients, list), 'PROFILE_USERS')
        if tag in owned:
            listeners = [(address, owners) for p, address, n, owners in rows if p == 'tcp' and n == owned[tag]]

            need(any(address in ('0.0.0.0', '*') for address, _ in listeners)
                 and all(owners == [pid] for _, owners in listeners), 'RUNTIME_UNPROVED')
            if not clients[0].get('email'):
                continue  # Legacy anonymous transit is not listed by HandlerService.




        result = json.loads(command(XRAY, 'api', 'inbounduser', '--server=127.0.0.1:' + str(port), '-tag=' + tag,
                                    wait=4, quiet=True))


        need(type(result) is dict and set(result) <= {'users'} and type(result.get('users', [])) is list, 'PROFILE_USERS')
        actual = []
        for u in result.get('users', []):
            account = u.get('account', {})
            need(not (set(u) - {'email', 'level', 'account'}) and
                 not (set(account) - {'id', 'flow', '_TypedMessage_', 'reverse'}) and
                 account.get('_TypedMessage_') == 'xray.proxy.vless.Account', 'PROFILE_USERS')
            actual.append(encode([u.get('email', ''), u.get('level', 0), account['id'], account.get('flow', ''), account.get('reverse')]))
        expected = []
        for u in clients:
            need(not (set(u) - {'email', 'level', 'id', 'flow', 'reverse'}), 'PROFILE_USERS')
            expected.append(encode([u.get('email', ''), u.get('level', 0), u['id'], u.get('flow', ''), u.get('reverse')]))
        need(sorted(actual) == sorted(expected), 'PROFILE_USERS')
    return owned_sockets(rows, pid)


def routing(arg):
    need(isinstance(arg, dict) and set(arg) == {'clientCidr', 'tproxyPort', 'fwmark', 'routeTable'}, 'CANDIDATE_INVALID')
    net = ipaddress.IPv4Network(arg['clientCidr'])
    need(str(net) == arg['clientCidr'] and 16 <= net.prefixlen <= 30 and
         any(net.subnet_of(ipaddress.IPv4Network(n)) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')),
         'CANDIDATE_INVALID')
    for k, lo, hi in [('tproxyPort', 1024, 65535), ('fwmark', 1, 0x7fffffff), ('routeTable', 1, 0x7fffffff)]:
        need(type(arg[k]) is int and lo <= arg[k] <= hi, 'CANDIDATE_INVALID')
    need(arg['tproxyPort'] not in (1701, 4500) and arg['routeTable'] not in (253, 254, 255), 'CANDIDATE_INVALID')
    return arg


def nft_tables(*, strict=False):
    output = command('/usr/sbin/nft', '-j', 'list', 'tables', **({'quiet': True} if strict else {}))
    rows = json.loads(output)['nftables']
    if strict:
        need(type(rows) is list and all(type(row) is dict and (
            set(row) == {'metainfo'} and type(row['metainfo']) is dict or
            set(row) == {'table'} and type(row['table']) is dict and
            all(type(row['table'].get(key)) is str and row['table'][key] for key in ('family', 'name'))
        ) for row in rows), 'NETWORK_CONFLICT')
    return [row['table'] for row in rows if 'table' in row]


def nft_projection(token):
    tables = [row for row in nft_tables() if row.get('family') == 'inet' and row.get('name') == TABLE]
    if not tables:
        return None
    rows = json.loads(command('/usr/sbin/nft', '-j', '-s', 'list', 'table', 'inet', TABLE))['nftables']
    own = [row['table'] for row in rows if 'table' in row]
    need(len(own) == 1 and own[0].get('comment') == token and own[0].get('name') == TABLE, 'ROLLBACK_DRIFT')
    return digest(encode(rows))


def number(value):
    return int(value, 0) if isinstance(value, str) and value.isdecimal() is False else int(value)


def network_projection(d, token, removing=False, *, inspect_nft=True, exact_flags=False, pinned=False):
    if pinned:
        return pinned_network_projection(d, token, removing)
    rules = ip('rule', 'show')
    routes = ip('route', 'show', 'table', 'all')


    own_rules = [r for r in rules if r.get('priority') == PRIORITY]
    others = [r for r in rules if r.get('priority') != PRIORITY]
    names = {0: ('local', '255', 255), 32766: ('main', '254', 254), 32767: ('default', '253', 253)}
    table = d['routeTable']
    if removing:
        need(all(str(r.get('table')) != str(table) for r in others), 'NETWORK_CONFLICT')
    else:
        need(len(others) == 3 and all(type(r.get('priority')) is int for r in others)
             and {r['priority'] for r in others} == set(names) and all(
            r.get('src') == 'all' and r.get('table') in names[r['priority']]
            and not (set(r) - {'priority', 'src', 'table', 'protocol'}) for r in others), 'NETWORK_CONFLICT')
    own_routes = [r for r in routes if str(r.get('table')) == str(table)]



    cidr = d['clientCidr']
    address, length = cidr.split('/')
    need(len(own_rules) <= 1 and all(
         type(r['priority']) is int and str(r.get('table')) == str(table)
         and ((r.get('src') == cidr and 'srclen' not in r)
              or (r.get('src') == address and type(r.get('srclen')) is int and r['srclen'] == int(length)))
         and type(r.get('fwmark')) in (int, str) and number(r['fwmark']) == d['fwmark']
         and not (set(r) - {'priority', 'src', 'srclen', 'table', 'fwmark', 'protocol'}) for r in own_rules),
         'NETWORK_CONFLICT')
    need(len(own_routes) <= 1 and all(r.get('type') in ('local', 2, '2') and r.get('dst') in ('default', '0.0.0.0/0') and r.get('dev') == 'lo'
         and r.get('scope') in ('host', 254, '254') and not (set(r) - {'type', 'dst', 'dev', 'table', 'scope', 'flags', 'protocol'})
         and (not exact_flags or r.get('flags', []) == [])
         for r in own_routes), 'NETWORK_CONFLICT')
    return dict(rule=bool(own_rules), route=bool(own_routes), nft=nft_projection(token) if inspect_nft else None)


def ppp_empty():
    return not any(line.split(':', 1)[0].strip().startswith('ppp')
                   for line in open('/proc/net/dev').read(65536).splitlines()[2:])


def vpn_empty(allow_socket_policies=False):


    options = ('nosock',) if allow_socket_policies else ()
    return (ppp_empty() and not command('/usr/sbin/ip', 'xfrm', 'policy', 'list', *options).strip()
            and not command('/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys').strip())


def is_stock_lns(record):
    data = raw(record)
    if not uncomment(data):
        return True
    info = command('/usr/bin/dpkg-query', '-W', '-f=${Conffiles}', 'xl2tpd')
    match = re.search(rb'^ /etc/xl2tpd/xl2tpd\.conf ([a-f0-9]{32})\s*$', info, re.M)
    return match is not None and hashlib.md5(data, usedforsecurity=False).hexdigest().encode() == match[1]


def uncomment(data):
    return [line.strip() for line in data.split(b'\n') if line.strip() and not line.lstrip().startswith((b'#', b';'))]


def native_vpn(info, name):

    paths = ['/usr/lib/systemd/system/' + name, '/lib/systemd/system/' + name]
    fragment = info.get('FragmentPath')
    if name == XL and fragment == SYSTEM + '/' + XL:
        config = read(fragment, 4096)
        if config is not None and config['mode'] == 0o644 and config['gid'] == 0 and digest(raw(config)) == NATIVE_XL_SHA:
            paths.append(fragment)
    expected = [('/usr/sbin/xl2tpd', '-D'), ('/usr/bin/xl2tpd', '-D')] if name == XL else [('/usr/sbin/ipsec', 'start', '--nofork')]
    return (info.get('LoadState') == 'loaded' and fragment in paths
            and any(info.get('ExecStart', '').startswith('{ path=' + argv[0] + ' ; argv[]=' + ' '.join(argv) + ' ;')
                    for argv in expected)
            and info.get('NeedDaemonReload') == 'no' and info.get('PrivateNetwork') == 'no'
            and info.get('KillMode') == 'control-group' and info.get('User') in ('', 'root')
            and not any(info.get(k) for k in ('Environment', 'EnvironmentFiles', 'RootDirectory', 'RootImage', 'ExecStartPre', 'ExecStartPost')))


def xl_defaults_admitted(record, info):

    if record is None:
        return True
    metadata = command('/usr/bin/dpkg-query', '-W', r'-f=${Version}\n${Architecture}\n${Conffiles}', 'xl2tpd', quiet=True)
    version, arch, *rows = metadata.split(b'\n')
    need(version and arch, 'PREREQUISITE')
    conffiles = [fields[1:] for row in rows if (fields := row.split()) and fields[0] == XL_DEFAULT.encode()]
    data = raw(record)
    if (version, arch) != (b'1.3.18-1+b1', b'amd64'):

        return not conffiles and not uncomment(data)




    return (conffiles == [[STOCK_XL_DEFAULT_MD5]] and record['mode'] == 0o644 and record['gid'] == 0
            and digest(data) == STOCK_XL_DEFAULT_SHA and info['FragmentPath'] == SYSTEM + '/' + XL
            and no_hooks(info) and info.get('Group', '') in ('', 'root')
            and not any(info.get(k) for k in ('SourcePath', 'ExecCondition', 'ExecReload', 'PassEnvironment', 'UnsetEnvironment'))
            and re.fullmatch(r'\{ path=/usr/sbin/xl2tpd ; argv\[\]=/usr/sbin/xl2tpd -D ;[^{}]*\}', info.get('ExecStart', '')) is not None)


def directory_absent(path):
    parent, name = os.path.split(path)
    with directory(parent) as fd:
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
            return False
        except FileNotFoundError:
            return True


def boot_link_at(fd, name):
    def identity(st):
        need(stat.S_ISLNK(st.st_mode) and st.st_uid == 0, 'ROLLBACK_DRIFT')
        return [st.st_dev, st.st_ino, st.st_ctime_ns]

    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    pin = identity(st)
    target = os.readlink(name, dir_fd=fd)
    need(identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == pin, 'ROLLBACK_DRIFT')
    return [target, *pin]


def boot_link():
    parent, name = os.path.split(XL_BOOT)
    with directory(parent) as fd:
        return boot_link_at(fd, name)


def enroll_boot(target, expected=None):
    parent, name = os.path.split(XL_BOOT)
    with directory(parent) as fd:
        if expected is None:
            os.symlink(target, name, dir_fd=fd)  # no replacement or broad systemctl disable
        else:


            need(expected[0] == target and boot_link_at(fd, name) == expected, 'ROLLBACK_DRIFT')
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)


def ike_include_matches(starter, expected, *, check_tree=False, removed=False):
    if check_tree or STOCK_IKE_INCLUDE in uncomment(raw(starter)):

        with directory('/etc/ipsec.d') as fd:
            return sorted(name for name in os.listdir(fd) if not name.startswith('.') and name.endswith('.conf')
                          and not (removed and name == os.path.basename(NAMES['ike']))) == expected
    return True


def swan_conffile_sha(path, record, bad):
    data = raw(record)
    sha = digest(data)
    if path != '/etc/strongswan.d/charon.conf' or sha != '2c0fa4d43768c3dec9c49d81688743d1bbf147794cc63a63555752a87de81f9b':
        return sha
    # These two Debian updates ship the same charon.conf. Project its hash
    # only after proving the installed package still claims these exact bytes.
    need(record['mode'] == 0o644 and record['gid'] == 0 and record.get('uid', 0) == 0, bad)
    reply = command('/usr/bin/dpkg-query', '-W', r'-f=${Package}\t${Status}\t${Version}\n${Conffiles}',
                    'strongswan-charon', quiet=True, refusal=bad)
    heading, separator, entries = reply.partition(b'\n')
    need(separator and len(entries) <= 65536 and heading in (
        b'strongswan-charon\tinstall ok installed\t6.0.1-6+deb13u8',
        b'strongswan-charon\tinstall ok installed\t6.0.1-6+deb13u9'), bad)
    owned = [line.split() for line in entries.splitlines() if line.split()[:1] == [os.fsencode(path)]]
    md5 = hashlib.md5(data, usedforsecurity=False).hexdigest().encode('ascii')
    need(owned == [[os.fsencode(path), md5]], bad)
    return 'ba9ed7bfda96859009390d88454035d8f4d297b32fc5eb3543df0374a342c348'


def swan_inputs(present, bad, *, removed=False):



    profile = os.path.basename(SWAN_PROFILE)
    rows = {}
    try:
        with directory(SWAN_DIR) as fd:
            top = set(os.listdir(fd))
        if removed:
            top.discard(profile)
        need('charon' in top and (profile in top) == present, bad)
        top -= {'charon', profile}
        plugins = SWAN_DIR + '/charon'
        with directory(plugins) as fd:
            names = os.listdir(fd)
        need(len(top) + len(names) <= 50 and all(n.endswith('.conf') for n in (*top, *names)), bad)
        paths = [SWAN_CONF, *(SWAN_DIR + '/' + n for n in top), *(plugins + '/' + n for n in names)]
        for path in paths:
            record = read(path, 262144)
            if record is None or record.get('uid', 0) != 0:
                raise Refusal(bad)
            rows[path.removeprefix('/etc/')] = [record['mode'], record['gid'], swan_conffile_sha(path, record, bad)]
    except (OSError, Refusal):
        raise Refusal(bad) from None

    base = rows.copy()
    for leaves, expected in STOCK_SWAN_ADDONS:
        keys = [SWAN_DIR.removeprefix('/etc/') + '/' + name for name in leaves.split()]
        addon = {key: base.pop(key) for key in keys if key in base}
        need(not addon or (len(addon) == len(keys) and digest(encode(addon)) == expected), bad)
    need(digest(encode(base)) == STOCK_SWAN_SHA, bad)
    # Include every enrolled optional leaf in the receipt's canonical tree.
    return digest(encode(rows))


def swan_rule_dumps() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rules4 = ip('rule', 'show')
    rules6 = json.loads(command('/usr/sbin/ip', '-j', '-N', '-6', 'rule', 'show'))
    need(type(rules4) is list and type(rules6) is list and all(
        isinstance(row, dict) for row in (*rules4, *rules6)), 'NETWORK_CONFLICT')
    return cast(list[dict[str, Any]], rules4), cast(list[dict[str, Any]], rules6)


def no_swan_rule():
    # Keep the existing guard for owned startup, verification and teardown.
    need(not any(row.get('priority') == 220 and str(row.get('table')) == '220'
                 for rules in swan_rule_dumps() for row in rules), 'NETWORK_CONFLICT')


def swan_default_environment(bad):
    # Environment/PassEnvironment on the unit alone do not cover the manager's
    # global service environment. Never expose the other variable values.
    env = command('/usr/bin/systemctl', '--no-pager', 'show-environment', quiet=True)
    need(not any(line.startswith(b'STRONGSWAN_CONF=') for line in env.splitlines()), bad)


def idle_ike(info, rows):
    sockets = [(p, a, n, owners) for p, a, n, owners in rows if n in (500, 4500)]
    if not working(info) or {n for _, _, n, _ in sockets} != {500, 4500} or not all(
        p == 'udp' and owners and all(in_cgroup(pid, info) for pid in owners) for p, _, _, owners in sockets
    ):
        raise Refusal('PREREQUISITE')
    status = command('/usr/sbin/ipsec', 'statusall')
    need(re.search(rb'^Connections:[ \t]*\nSecurity Associations \(0 up, 0 connecting\):\s+none\s*\Z', status, re.M), 'PREREQUISITE')
    return sorted([p, a, n] for p, a, n, _ in sockets)


def fresh_ike_guard(info, *, inspect_runtime=True):
    # Diagnose before the generic IPv4 projector (and before rejecting loaded
    # connection files). Even an exact lookalike predates our owned invocation.
    # Charon's stop may delete an indistinguishable foreign rule. Neither the
    # shape nor a native, idle socket owner gives us permission to stop it.
    matches = [[row for row in rules if row.get('priority') in (220, '220') or row.get('table') in (220, '220')]
               for rules in swan_rule_dumps()]
    active = info['ActiveState'] == 'active'
    if any(matches):
        need(active and all(len(rows) <= 1 and all(
            set(row) == {'priority', 'src', 'table'} and type(row['priority']) is int and row['priority'] == 220
            and row['src'] == 'all' and type(row['table']) in (str, int) and row['table'] in ('220', 220)
            for row in rows) for rows in matches), 'RULE_220_CONFLICT')
        if (inspect_runtime and working(info) and info['SubState'] == 'running' and info['UnitFileState'] in ('enabled', 'disabled')
                and not any(info.get(k) for k in ('DropInPaths', 'PassEnvironment', 'ExecCondition', 'SourcePath'))
                and removal_native(info, IKE, {'units': {IKE: info}}, installed=False)):
            try:
                idle_ike(info, sock_rows())
                idle = vpn_empty(allow_socket_policies=True)
            except Refusal as error:
                if str(error) == 'IN_FLIGHT':
                    raise
                idle = False
            except OSError:
                idle = False
            if idle:
                raise Refusal('IKE_ACTIVE_RULE_220')
    need(not active, 'IKE_ACTIVE_UNMANAGED')


def boot():
    return open('/proc/sys/kernel/random/boot_id').read(64).strip()


INSTALL_UNIT_FIELDS = ('LoadState', 'ActiveState', 'SubState', 'UnitFileState', 'MainPID', 'InvocationID',
                       'FragmentPath', 'DropInPaths')
XRAY_ACCOUNT_FIELDS = ('User', 'Group')


def install_unit_pins(units):
    # ExecStart includes runtime timestamps. Record only the stable projection
    # and the original invocation/PID needed by same-boot rollback.
    pins = {name: {key: units[name].get(key) for key in INSTALL_UNIT_FIELDS} for name in UNITS}
    for name in (X, B):
        info = units[name]
        # An absent BRIDGE has no account to pin; Apply can create it later.
        if name == X or info['LoadState'] != 'not-found':
            need(all(type(info.get(k)) is str for k in XRAY_ACCOUNT_FIELDS), 'PREREQUISITE')
            pins[name].update({k: info[k] for k in XRAY_ACCOUNT_FIELDS})
    return pins


def xray_accounts_match(info, original):
    # Old Install receipts omitted these keys. An explicit empty systemd
    # property is a pin, not an omission. Check User and Group independently.
    return all(k not in original or (k in info and info[k] == original[k]) for k in XRAY_ACCOUNT_FIELDS)


def cleanup_project_units(units, projection):
    # Project only the known manager edges of the authenticated local files.
    # The plain observation after daemon-reload must match this prediction.
    units = {name: dict(info) for name, info in units.items()}
    if DROP in projection:
        xl = units[XL]
        need(xl.get('DropInPaths') == DROP and xl.get('NeedDaemonReload') == 'no', 'PREREQUISITE')
        xl['DropInPaths'] = ''
        for field in ('Requires', 'After'):
            xl[field] = ' '.join(n for n in xl[field].split() if n not in (IKE, NET_UNIT))
        ike = units[IKE]
        ike['RequiredBy'] = ' '.join(n for n in ike['RequiredBy'].split() if n != XL)
    if NET in projection:
        old = units[NET_UNIT]
        need(old['LoadState'] == 'loaded' and old['ActiveState'] == 'inactive'
             and old.get('MainPID') == '0' and old.get('FragmentPath') == NET
             and old.get('UnitFileState') in ('static', 'disabled') and old.get('DropInPaths') == ''
             and set(old.get('RequiredBy', '').split()) <= ({XL} if DROP in projection else set())
             and not any(old.get(k) for k in ('BoundBy', 'ConsistsOf', 'PropagatesStopTo')), 'PREREQUISITE')
        units[NET_UNIT] = dict.fromkeys(INSTALL_UNIT_FIELDS, '') | dict(
            LoadState='not-found', ActiveState='inactive', SubState='dead', MainPID='0')
    return units


def observe(machine, d, transit=None, *, diagnose_profile_owner=False, deferred=(), projection=None) -> dict[str, Any]:
    global STAGE
    STAGE = 'PREREQUISITE'
    projection = projection or {}
    ready = preflight(machine)
    need(not ready['masked'], 'PREREQUISITE')
    no_jobs(UNITS)
    units = {name: unit(name) for name in UNITS}
    if NET in projection or DROP in projection:
        units = cleanup_project_units(units, projection)
    inspect_sockets = not any(name in deferred for name in SOCKET_OBSERVERS)
    inspect_nft = not any(name in deferred for name in NFT_OBSERVERS)
    inspect_xfrm = 'xfrm_user' not in deferred
    fresh_ike_guard(units[IKE], inspect_runtime=inspect_sockets and inspect_xfrm)
    pending = pending_xl(units[XL])
    if pending == 'missing':
        require_runtime_packages(PACKAGE_AUTOSTART_UNSAFE)
    preparation = pending_native(units[XL], units[IKE], pending) if pending else None
    need(preparation is not None or ready['unitsLoaded'], 'PREREQUISITE')
    vpn = (IKE,) if preparation is not None else (XL, IKE)
    for name in vpn:
        info = units[name]
        stopped = info['ActiveState'] == 'inactive' and info['SubState'] == 'dead' and info['MainPID'] == '0'
        need(native_vpn(info, name) and stopped and not info.get('DropInPaths')
             and info['UnitFileState'] in ('enabled', 'disabled'), 'PREREQUISITE')
    # Enroll only the exact helper unit via its single WantedBy symlink.
    install_boot = units[XL]['UnitFileState'] == 'disabled'
    need(not install_boot or (units[XL]['FragmentPath'] == SYSTEM + '/' + XL and boot_link() is None), 'PREREQUISITE')
    need(preparation is None or boot_link() is None, 'PREREQUISITE')
    need(units[NET_UNIT]['LoadState'] == 'not-found'
         and units[B]['ActiveState'] in ('active', 'inactive'), 'PREREQUISITE')
    for path in (NFT_DIR, DROP_DIR):
        need(path in projection or directory_absent(path), 'PREREQUISITE')
    need(not any(p not in projection and os.path.lexists(p) for p in (LEGACY_NFT, '/etc/ipsec.d/celerity-l2tp.conf')),
         'PREREQUISITE')
    files = {key: read(path, diagnose_main_mode=True, diagnose_profile_owner=diagnose_profile_owner)
             if key == 'main' else projection[path] if path in projection else read(path)
             for key, path in NAMES.items()}
    need(all(files[k] is None for k in ('ike', 'options', 'nft', 'net', 'drop'))
         and all(files[k] is not None for k in ('main', 'starter', 'chap', 'secrets')), 'PREREQUISITE')
    starter = uncomment(raw(files['starter']))
    need(starter in ([], [b'config setup'], [STOCK_IKE_INCLUDE], [b'config setup', STOCK_IKE_INCLUDE])
         and not uncomment(raw(files['secrets']))
         and not uncomment(raw(files['chap'])), 'PREREQUISITE')
    if files['lns'] is None:
        # read() also returns None for a missing parent. Diagnose only an absent
        # leaf under the trusted directory, without following symlinks.
        if directory_absent(NAMES['lns']):
            raise Refusal(XL2TPD_CONFIG_MISSING)
        raise Refusal('PREREQUISITE')
    need(is_stock_lns(files['lns']), 'PREREQUISITE')
    stock_starter = digest(raw(files['starter'])) == STOCK_IKE_STARTER_SHA
    need(ike_include_matches(files['starter'], [], **({'check_tree': True} if stock_starter else {}),
                             **({'removed': True} if NAMES['ike'] in projection else {})), 'PREREQUISITE')
    bridge_generation = remove_generation(BRIDGE)
    bridge = read(BRIDGE, diagnose_profile_owner=diagnose_profile_owner)
    need(bridge is not None or units[B]['ActiveState'] == 'inactive', 'PREREQUISITE')
    placeholder = canonical_empty_bridge(bridge) and bridge_unit_absent(units[B])
    if placeholder:
        need(bridge_generation is not None and remove_generation(BRIDGE) == bridge_generation, 'BASELINE_CHANGED')
    global_paths = ('/etc/ppp/options', SWAN_CONF, XL_DEFAULT)
    for path in global_paths:
        # Fingerprint stock/default inputs that this installer never edits.
        if os.path.lexists(path):
            need(read(path, 262144) is not None, 'PREREQUISITE')
    globals_before = {path: read(path, 262144) for path in global_paths}
    if preparation is None:
        need(xl_defaults_admitted(globals_before[XL_DEFAULT], units[XL]), 'PREREQUISITE')
    else:
        # The strict package proof admitted exactly these SysV defaults. Only
        # the verified native postimage may use the ordinary native predicate.
        default = globals_before[XL_DEFAULT]
        need(default is not None and default['mode'] == 0o644 and default['gid'] == 0
             and default.get('uid', 0) == 0 and digest(raw(default)) == STOCK_XL_DEFAULT_SHA, 'PREREQUISITE')
    rows = sock_rows() if inspect_sockets else None
    net = ipaddress.IPv4Network(d['clientCidr'])
    for addr in ip('addr', 'show'):
        for item in addr.get('addr_info', []):
            host = ipaddress.IPv4Interface(item['local'] + '/' + str(item['prefixlen']))
            need(not net.overlaps(host.network), 'NETWORK_CONFLICT')
    for route in ip('route', 'show', 'table', 'all'):
        dst = route.get('dst', 'default')
        need(dst == 'default' or not net.overlaps(ipaddress.IPv4Network(dst)), 'NETWORK_CONFLICT')
    reserved = (500, 4500, 1701, d['tproxyPort'])
    need((rows is None or not any(n in reserved for _, _, n, _ in rows))
         and (vpn_empty() if inspect_xfrm else ppp_empty())
         and network_projection(d, '', **({} if inspect_nft else {'inspect_nft': False}))
         == {'nft': None, 'rule': False, 'route': False}, 'NETWORK_CONFLICT')
    need(not inspect_nft or not any(row.get('name') in ('celerity_l2tp', TABLE) for row in nft_tables()), 'NETWORK_CONFLICT')
    no_swan_rule()
    need(not units[IKE].get('PassEnvironment') and (STOCK_IKE_INCLUDE in starter or stock_starter), 'PREREQUISITE')
    need(all(removal_native(units[n], n, {'units': units}, installed=False)
             and not units[n].get('ExecCondition') for n in vpn), 'PREREQUISITE')
    removal_dependencies({n: units[n] for n in vpn}, installed=False)
    swan_default_environment('PREREQUISITE')
    files['swan'] = None if SWAN_PROFILE in projection else read(SWAN_PROFILE, 8192)
    need(files['swan'] is None, 'PREREQUISITE')
    swan = swan_inputs(False, 'PREREQUISITE', **({'removed': True} if SWAN_PROFILE in projection else {}))
    STAGE = 'PROFILE_USERS'
    sockets = xray_users(files['main'], units[X], rows, transit) if rows is not None else None
    need(rows is None or sockets, 'RUNTIME_UNPROVED')
    return dict(boot=boot(), files=files, units=install_unit_pins(units), bridge=bridge, sockets=sockets, globalFiles=globals_before,
                installBoot=install_boot, ikeSockets=[], swanInputs=swan,
                **({'nativePreparation': preparation} if preparation is not None else {}),
                **({'transit': transit} if transit is not None else {}),
                **({'emptyBridgeGeneration': bridge_generation} if placeholder else {}))


def candidate(request, before, *, active_probe=False):
    files = request['files']
    sidecar = 'bridge' in files
    need(set(files) - {'bridge'} == {'main', 'nft', 'ike', 'lns', 'options', 'secrets', 'chap'}, 'CANDIDATE_INVALID')
    bytes_ = {k: base64.b64decode(value, validate=True) for k, value in files.items()}
    need(all(0 < len(value) <= (MAX_FILE if k in ('main', 'bridge') else 1024 * 1024) for k, value in bytes_.items()), 'CANDIDATE_INVALID')
    d, token = request['network'], request['backupId']
    main = unique_profile({'data': files['main']}) if 'transit' in before else json.loads(bytes_['main'])
    if 'transit' in before:
        protected = transit_inbounds(main, before['transit'])
        original_main = unique_profile(before['files']['main'])
        need(encode([i for i in main['inbounds'] if i.get('tag') in protected])
             == encode([i for i in original_main['inbounds'] if i.get('tag') in protected]), 'CANDIDATE_INVALID')
    ppp = [i for i in main['inbounds'] if i.get('tag', '').startswith('relay-l2tp-')]
    owner = json.loads(bytes_['bridge']) if sidecar else main
    handoff = [i for i in owner['inbounds'] if i.get('tag') == 'rebuild-relay-ingress']
    need(len(ppp) == 1 and ppp[0].get('port') == d['tproxyPort'] and len(handoff) == 1
         and handoff[0].get('listen') == '127.0.0.1' and type(handoff[0].get('port')) is int, 'CANDIDATE_INVALID')
    rows = sock_rows() if before.get('sockets', []) is not None else None
    if sidecar:
        need(before['bridge'] is not None and not any(i.get('tag') == handoff[0]['tag'] for i in main['inbounds']), 'CANDIDATE_INVALID')
        side = unit(B)
        original_side = json.loads(raw(before['bridge']))
        # An existing managed sidecar only, with no separate dynamic-user API.
        need(not original_side.get('api') and not owner.get('api') and side.get('User') == 'nobody'
             and xray_accounts_match(side, before['units'][B])
             and side.get('UnitFileState') == 'enabled', 'PREREQUISITE')
        pid = xray_argv(side, BRIDGE)
        if rows is not None:
            try:
                verify_socks_handoff(rows, handoff[0]['port'], pid, active=active_probe)
            except Refusal:
                raise Refusal('NETWORK_CONFLICT') from None
    elif rows is not None:
        need(not any(n == handoff[0]['port'] for _, _, n, _ in rows), 'NETWORK_CONFLICT')
    drop = f'[Unit]\nRequires={NET_UNIT} {IKE}\nAfter={NET_UNIT} {IKE}\n'.encode()
    original = before['files']
    after = {key: entry(data, 0o644 if key in ('lns', 'ike', 'nft') else 0o600) for key, data in bytes_.items()}
    after['main'] = {**original['main'], 'data': b64(bytes_['main'])}
    if sidecar:
        after['bridge'] = {**before['bridge'], 'data': b64(bytes_['bridge'])}
    after['starter'] = original['starter'] if STOCK_IKE_INCLUDE in uncomment(raw(original['starter'])) else entry(
        raw(original['starter']) + b'\ninclude ' + NAMES['ike'].encode() + b'\n', original['starter']['mode'], original['starter']['gid'])
    for k in ('chap', 'secrets'):
        after[k] = entry(raw(original[k]) + b'\n' + bytes_[k])
    need(network_witness_absent(network_witness_path(token)), 'NETWORK_CONFLICT')
    after['net'], after['drop'] = entry(network_unit(d, sidecar, backup_id=token,
                                                   nft_sha256=digest(bytes_['nft'])), 0o644), entry(drop, 0o644)
    if 'swan' in original:
        after['swan'] = entry(SWAN_SETTINGS, 0o644)
    need(nft_marker(bytes_['nft'], token), 'CANDIDATE_INVALID')
    return after


NETWORK_START_CHECK = '/usr/bin/systemctl is-active --quiet ' + X
NETWORK_RUN = '/run'


def network_witness_path(token):
    need(isinstance(token, str) and re.fullmatch(r'[a-f0-9]{32}', token), 'CANDIDATE_INVALID')
    return NETWORK_RUN + '/celerity-rebuild-l2tp-network-' + token


# The same fixed observer runs in the packed DIRECT helper and in the unit.
# No /run receipt is created. A token alone is not proof of ownership: bind
# the full ordered rules in each chain, plus the complete route and RPDB rows.
# Keep the serialized source byte-exact for installed pinned units. The nft
# digest omits handles and library version, which do not identify a policy
# across a kernel boot. iproute2 omits table 254 for main-table routes.
# The -N flag avoids arbitrary rt_tables aliases on other rows.
NETWORK_POLICY_SOURCE = r'''import hashlib
import json
import os

def require(ok):
    if not ok:
        raise ValueError('unexpected policy state')

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def witness_absent(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    return False

def nft_rows(run, *args):
    rows = json.loads(run('/usr/sbin/nft', '-j', *args))['nftables']
    require(type(rows) is list and all(type(row) is dict and len(row) == 1 for row in rows))
    return rows

def firewall(run, d, token, name):
    tables = nft_rows(run, 'list', 'tables')
    require(all('table' in row or 'metainfo' in row for row in tables))
    own = [row['table'] for row in tables if 'table' in row and row['table']['name'] == name]
    if not own:
        return None
    require(len(own) == 1 and own[0]['family'] == 'inet' and own[0]['comment'] == token)
    common = dict(family='inet', table=name)
    hooks = dict(prerouting=-150, input=0, forward=0)
    address, prefix = d['clientCidr'].split('/')
    mark, port = d['fwmark'], d['tproxyPort']

    def match(left, right):
        return dict(match=dict(op='==', left=left, right=right))

    def meta(key, value):
        return match(dict(meta=dict(key=key)), value)

    def payload(protocol, field, value):
        return match(dict(payload=dict(protocol=protocol, field=field)), value)

    ppp = meta('iifname', 'ppp*')
    src = payload('ip', 'saddr', dict(prefix=dict(addr=address, len=int(prefix))))
    l4 = meta('l4proto', dict(set=['tcp', 'udp']))
    l2tp = payload('udp', 'dport', 1701)
    accept, drop = dict(accept=None), dict(drop=None)
    expected = dict(
        prerouting=[[ppp, src, l4, dict(tproxy=dict(family='ip', port=port)),
                     dict(mangle=dict(key=dict(meta=dict(key='mark')), value=mark)), accept]],
        input=[[ppp, src, meta('mark', mark), accept], [ppp, drop],
               [l4, payload('th', 'dport', port), drop], [l2tp, meta('ipsec', True), accept], [l2tp, drop]],
        forward=[[ppp, drop]])
    chains, rules, table = {}, {key: [] for key in hooks}, None
    for row in nft_rows(run, '-s', '-a', 'list', 'table', 'inet', name):
        key, value = next(iter(row.items()))
        if key == 'metainfo':
            require(value['json_schema_version'] == 1)
            continue
        handle = value['handle']
        require(type(handle) is int and handle > 0)
        value = {k: v for k, v in value.items() if k != 'handle'}
        if key == 'table':
            require(table is None and handle == own[0]['handle'])
            table = value
        elif key == 'chain':
            chain = value['name']
            require(chain in hooks and chain not in chains)
            chains[chain] = value
        elif key == 'rule':
            chain = value['chain']
            expr = value['expr']
            require(value == dict(common, chain=chain, expr=expr))
            rules[chain].append(expr)
        else:
            require(False)
    require(table == dict(family='inet', name=name, comment=token)
            and canonical(chains) == canonical({key: dict(common, name=key, type='filter', hook=key,
                                                          prio=prio, policy='accept') for key, prio in hooks.items()})
            and canonical(rules) == canonical(expected))
    return sha(canonical([table, chains, rules]))

def observe_policy(run, d, token, name, priority, *, removing=False):
    def observe(kind, *opts):
        rows = json.loads(run('/usr/sbin/ip', '-j', '-N', '-4', kind, 'show', *opts))
        require(type(rows) is list and all(type(r) is dict and
                r.get('family', 'inet') in ('inet', '2', 2) for r in rows))
        for r in rows:
            r.pop('family', None)
        return rows

    def table_id(value):
        names = dict(local=255, main=254, default=253)
        if type(value) is str and value in names:
            return names[value]
        require(type(value) is int or (type(value) is str and value.isascii() and value.isdecimal()))
        return int(value)

    rules, routes = observe('rule'), observe('route', 'table', 'all')
    require(all(type(r['priority']) is int for r in rules))
    table = d['routeTable']
    others = [r for r in rules if r['priority'] != priority]
    own = [r for r in rules if r['priority'] == priority]
    if removing:
        require(all(table_id(r['table']) != table for r in others if 'table' in r))
    else:
        stock = {0: 255, 32766: 254, 32767: 253}
        require(len(others) == 3 and {r['priority'] for r in others} == set(stock)
                and all(r['src'] == 'all' and table_id(r['table']) == stock[r['priority']]
                        and not (set(r) - {'priority', 'src', 'table', 'protocol'}) for r in others))
    selected = [r for r in routes if table_id(r.get('table', 254)) == table]
    cidr = d['clientCidr']
    address, length = cidr.split('/')
    require(len(own) <= 1 and all(table_id(r['table']) == table and
            ((r['src'] == cidr and 'srclen' not in r) or
             (r['src'] == address and type(r.get('srclen')) is int and r['srclen'] == int(length))) and
            type(r['fwmark']) in (int, str) and
            (int(r['fwmark'], 10 if r['fwmark'].isdecimal() else 0) if type(r['fwmark']) is str else r['fwmark']) == d['fwmark'] and
            not (set(r) - {'priority', 'src', 'srclen', 'table', 'fwmark', 'protocol'}) for r in own))
    require(len(selected) <= 1 and all(r.get('type') in ('local', 2, '2') and r.get('dst') in ('default', '0.0.0.0/0')
            and r['dev'] == 'lo' and r['scope'] in ('host', 254, '254') and r.get('flags', []) == []
            and not (set(r) - {'type', 'dst', 'dev', 'scope', 'table', 'flags', 'protocol'}) for r in selected))
    return dict(nft=firewall(run, d, token, name), rule=bool(own), route=bool(selected))
'''

_NETWORK_POLICY: dict[str, Any] = {}
exec(NETWORK_POLICY_SOURCE, _NETWORK_POLICY)
network_witness_absent = _NETWORK_POLICY['witness_absent']


def pinned_network_projection(d, token, removing):
    try:
        need(network_witness_absent(network_witness_path(token)), 'ROLLBACK_DRIFT')
        return _NETWORK_POLICY['observe_policy'](command, d, token, TABLE, PRIORITY, removing=removing)
    except (KeyError, TypeError, ValueError, IndexError) as error:
        raise Refusal('ROLLBACK_DRIFT') from error


# Start may create policy after a boot has emptied the kernel. It must refuse
# a partial policy. Creation begins with an atomic, exclusive nft batch.
def network_unit_start(*, pre_1653=False):
    # The boot-time unit cannot depend on the transient DIRECT payload or
    # take its host flock (Install already holds it while starting XL).
    source = NETWORK_POLICY_SOURCE + r'''
import stat
import subprocess
import sys

def run(*args, data=None):
    result = subprocess.run(args, input=data, stdin=subprocess.DEVNULL if data is None else None,
                            capture_output=True, timeout=3, cwd='/',
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
    require(result.returncode == 0 and not result.stderr and len(result.stdout) <= 16 * 1024 * 1024)
    return result.stdout

def read(path, mode, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        s = os.fstat(f.fileno())
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == s.st_gid == 0
                and stat.S_IMODE(s.st_mode) == mode)
        data = f.read(limit + 1)
        require(len(data) <= limit)
        return data

def main():
    token, source_sha, nft_file, name, cidr, mark, table, priority, port, witness = sys.argv[1:]
    nft, ip = '/usr/sbin/nft', '/usr/sbin/ip'
    require(witness_absent(witness))
    policy = read(nft_file, 0o644, 1024 * 1024)
    require(sha(policy) == source_sha and
            policy.startswith(f'create table inet {name} {{\n    comment "{token}"\n'.encode()))
    d = dict(clientCidr=cidr, fwmark=int(mark), routeTable=int(table), tproxyPort=int(port))
    live = observe_policy(run, d, token, name, int(priority))
    require(witness_absent(witness))
    if all(live.values()):
        return
    require(not any(live.values()))
    run(nft, '-f', '-', data=policy)
    created = firewall(run, d, token, name)
    require(created is not None)
    run(ip, '-4', 'route', 'add', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', table)
    run(ip, '-4', 'rule', 'add', 'priority', priority, 'from', cidr, 'fwmark', mark, 'table', table)
    require(observe_policy(run, d, token, name, int(priority)) == dict(nft=created, rule=True, route=True))
    require(witness_absent(witness))

try:
    main()
except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError):
    raise SystemExit('Celerity L2TP policy missing, conflicting or unverified') from None
'''
    if pre_1653:
        # The shipped renderer at 380021f6 (also v1.6.38) serialized these
        # comments. Only rebuild the known template, never transform disk bytes.
        for anchor, comment in (
            ('    return sha(canonical([table, chains, rules]))\n',
             '    # Handles and library version are not an identity across a kernel boot.\n'),
            (NETWORK_ROUTE_SELECTION, NETWORK_ROUTE_COMMENT),
            ('    require(not any(live.values()))\n',
             '    # Never repair a partial policy on start. An empty kernel after boot is\n'
             '    # legitimate; creation starts with the atomic, exclusive nft batch.\n'),
        ):
            source = replace_map_source(source, anchor, comment + anchor)
    return source.encode()


NETWORK_ROUTE_SELECTION = "    selected = [r for r in routes if table_id(r.get('table', 254)) == table]"
NETWORK_ROUTE_COMMENT = ('    # iproute2 omits the table on main-table routes; their absence does not\n'
                         '    # mean table 0. -N avoids arbitrary rt_tables aliases on other rows.\n')


def managed_nft_bytes(d, backup_id):
    return f'''create table inet {TABLE} {{
    comment "{backup_id}"
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        iifname "ppp*" ip saddr {d['clientCidr']} meta l4proto {{ tcp, udp }} tproxy ip to :{d['tproxyPort']} meta mark set {d['fwmark']} accept
    }}
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "ppp*" ip saddr {d['clientCidr']} meta mark {d['fwmark']} accept
        iifname "ppp*" drop
        meta l4proto {{ tcp, udp }} th dport {d['tproxyPort']} drop
        udp dport 1701 meta ipsec exists accept
        udp dport 1701 drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "ppp*" drop
    }}
}}
'''.encode()


def network_unit(d, sidecar, *, legacy=False, backup_id=None, nft_sha256=None, pre_1653=False):
    """Render historical bytes, or explicitly construct a new install generation.

    Without install pins, legacy=True is the original Requires template and
    legacy=False is the c83c995 Wants template (also its old Apply replacement).
    Do not render pinned bytes as a replacement for either historical receipt.
    """
    prerequisite = X + (' ' + B if sidecar else '')
    dependency = 'Requires' if legacy else 'Wants'
    # Xray is needed to bring the network up, but a routine restart must not
    # stop the resident policy or the LNS. PPP can't fall back to forwarding:
    # that is denied by the resident nft table even with no Xray listener.
    startup = '' if legacy else f'ExecStartPre={NETWORK_START_CHECK}\n'
    header = f'''[Unit]
Description=Celerity rebuild L2TP TPROXY policy
Before={XL}
{dependency}={X}
After={prerequisite} nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=20s
{startup}'''
    if backup_id is not None or nft_sha256 is not None:
        need(not legacy and isinstance(backup_id, str) and re.fullmatch(r'[0-9a-f]{32}', backup_id)
             and isinstance(nft_sha256, str) and re.fullmatch(r'[0-9a-f]{64}', nft_sha256), 'CANDIDATE_INVALID')
        d = routing(d)
        # Bind this version to buildFiles' single exclusive NEWTABLE. Even an
        # already pinned file must not smuggle another nft command into startup.
        policy = managed_nft_bytes(d, backup_id)
        need(digest(policy) == nft_sha256, 'CANDIDATE_INVALID')
        code = network_unit_start(pre_1653=pre_1653).hex()
        # No ExecStop or ExecStopPost: Remove stops the unit before it tears
        # down the still-resident policy. Only host Remove/rollback delete it.
        return (header + f'ExecStart=/usr/bin/python3 -I -B -S -c "exec(bytes.fromhex(\'{code}\'))" '
                f'{backup_id} {nft_sha256} {NFT_FILE} {TABLE} {d["clientCidr"]} {d["fwmark"]} {d["routeTable"]} '
                f'{PRIORITY} {d["tproxyPort"]} {network_witness_path(backup_id)}\n').encode()
    return (header + f'''ExecStart=/usr/sbin/nft -f {NFT_FILE}
ExecStart=/usr/sbin/ip -4 route add local 0.0.0.0/0 dev lo table {d['routeTable']}
ExecStart=/usr/sbin/ip -4 rule add priority {PRIORITY} from {d['clientCidr']} fwmark {d['fwmark']} table {d['routeTable']}
''').encode()


# Only the new layout uses this codec. Leave the historical renderers and
# their boot sources byte-exact. Guard ports come from the installed listener
# roster, never from the mutable element contents.
ACCOUNT_MAP_CODEC = r'''
import ipaddress
import re

MAX_ACCOUNT_ROWS = 2048

def map_ports(d, ports):
    require(type(ports) is list and 0 < len(ports) <= 768
            and all(type(p) is int and 32000 <= p < 32768 and p != d['tproxyPort'] for p in ports)
            and ports == sorted(set(ports)))
    return ports

def map_rows(d, ports, rows):
    require(type(rows) is list and len(rows) <= MAX_ACCOUNT_ROWS)
    network = ipaddress.IPv4Network(d['clientCidr'])
    result = {}
    for row in rows:
        require(type(row) is list and len(row) == 2 and type(row[0]) is str
                and len(row[0]) <= 15 and type(row[1]) is int and row[1] in ports)
        ip = ipaddress.IPv4Address(row[0])
        require(str(ip) == row[0] and network.network_address < ip < network.broadcast_address and ip not in result)
        result[ip] = row
    return [result[ip] for ip in sorted(result)]

def replace_one(text, old, new):
    require(text.count(old) == 1)
    return text.replace(old, new)

def map_image(stock, d, ports, rows):
    entries = ', '.join('%s : %d' % (ip, p) for ip, p in rows)
    elements = '        elements = { ' + entries + ' }\n' if entries else ''
    text = replace_one(stock.decode('ascii'), '    chain prerouting {',
                       '    map acct {\n        type ipv4_addr : inet_service;\n' + elements + '    }\n    chain prerouting {')
    scope = '        iifname "ppp*" ip saddr %s meta l4proto { tcp, udp } ' % d['clientCidr']
    action = ' meta mark set %d accept' % d['fwmark']
    fallback = scope + 'tproxy ip to :%d' % d['tproxyPort'] + action
    text = replace_one(text, fallback, scope + 'fib saddr . iif oif exists tproxy ip to :ip saddr map @acct'
                       + action + '\n' + scope + 'ip saddr @acct drop\n' + fallback)
    return replace_one(text, 'th dport %d drop' % d['tproxyPort'],
                       'th dport { ' + ', '.join(map(str, sorted([d['tproxyPort'], *ports]))) + ' } drop').encode('ascii')

def map_disk_rows(stock, d, ports, policy):
    prefix = b'        elements = { '
    found = [line for line in policy.splitlines() if line.startswith(prefix)]
    rows = []
    if found:
        line, = found
        require(len(line) <= 30 * MAX_ACCOUNT_ROWS and line.endswith(b' }'))
        for item in line[len(prefix):-2].decode('ascii').split(', '):
            ip, port = item.split(' : ')
            require(0 < len(port) <= 5 and port.isdecimal())
            rows.append([ip, int(port)])
    rows = map_rows(d, ports, rows)
    require(policy == map_image(stock, d, ports, rows))
    return rows

def map_stage(leaf, name):
    return name.startswith(leaf + '.rebuild-')


def map_settled(backup):
    require(re.fullmatch(r'installed(?:-chap-v2:[a-f0-9]{32})?', backup['phase']) is not None
            and not {'applyPending', 'networkUpgrade'}.intersection(backup))
    if 'foreignJournal' in backup:
        j = backup['foreignJournal']
        require(j['installSettled'] is True and not {'reloadPending', 'rollbackTail'}.intersection(j))


def map_main_pin(backup):
    if 'currentApply' in backup:
        return backup['currentApply']['files']['main']
    return [backup['after']['main'], backup['runtime']['files']['main']]

def map_nft_pin(backup):
    return [backup['after']['nft'], backup['runtime']['files']['nft']]
'''


def account_map_policy_source(*, classify_rows=False):
    pre, _, rest = NETWORK_POLICY_SOURCE.partition('    tables = nft_rows(run,')
    table_check, _, rest = rest.partition('    common = dict(')
    grammar, _, rest = rest.partition('    chains, rules, table =')
    walk, _, tail = rest.partition('    require(table == dict(family=')
    observe = '\ndef observe_policy(' + tail.split('\ndef observe_policy(', 1)[1]
    # The original account-map renderer kept this comment and discarded the
    # other two. NET and its Xray guard have one exact format across releases.
    observe = replace_map_source(observe, NETWORK_ROUTE_SELECTION, NETWORK_ROUTE_COMMENT + NETWORK_ROUTE_SELECTION)
    walk = replace_map_source(walk, "        elif key == 'chain':", """        elif key == 'map':
            require(account_map is None)
            account_map = value
        elif key == 'chain':""")
    source = pre + '    common = dict(' + grammar + '''    ports, rows = d['accountMapPorts'], d['accountRows']
    selected = dict(map=dict(key=src['match']['left'], data='@acct'))
    rpf = match(dict(fib=dict(result='oif', flags=['saddr', 'iif'])), True)
    expected['prerouting'][:0] = [
        [ppp, src, l4, rpf, dict(tproxy=dict(family='ip', port=selected)), expected['prerouting'][0][-2], accept],
        [ppp, src, l4, payload('ip', 'saddr', '@acct'), drop],
    ]
    expected['input'][2][1] = payload('th', 'dport', dict(set=sorted([port, *ports])))
    table_image = dict(family='inet', name=name, comment=token)
    chain_image = {key: dict(common, name=key, type='filter', hook=key, prio=prio, policy='accept')
                   for key, prio in hooks.items()}
    digest = sha(canonical([table_image, chain_image, expected, rows]))
    if run is None:
        return digest
''' + '    tables = nft_rows(run,' + table_check + '    account_map = None\n    chains, rules, table =' + walk + '''    require(type(account_map) is dict)
    elements = account_map.pop('elem', [])
    # libnftables can print protocol numbers without /etc/protocols.
    numeric_l4 = canonical(meta('l4proto', dict(set=[6, 17])))
    rules = {c: [[l4 if canonical(e) == numeric_l4 else e for e in r] for r in rs] for c, rs in rules.items()}
    require(canonical(account_map) == canonical(dict(common, name='acct', type='ipv4_addr', map='inet_service'))
            and canonical(map_rows(d, ports, elements)) == canonical(rows)
            and table == table_image and canonical(chains) == canonical(chain_image) and canonical(rules) == canonical(expected))
    return digest
''' + observe + ACCOUNT_MAP_CODEC
    if classify_rows:
        # Only a disagreement between validated row sets is a typed mismatch.
        # The installed boot scripts still use the original source bytes.
        source = replace_map_source(source, '            and canonical(map_rows(d, ports, elements)) == canonical(rows)\n', '')
        source = replace_map_source(source, 'and canonical(rules) == canonical(expected))\n    return digest',
                                    'and canonical(rules) == canonical(expected))\n'
                                    '    check_account_map_rows(canonical(map_rows(d, ports, elements)), canonical(rows))\n'
                                    '    return digest')
    return source


def replace_map_source(text, old, new):
    assert text.count(old) == 1
    return text.replace(old, new)


class AccountMapRowsMismatch(ValueError):
    pass


def check_account_map_rows(observed, expected):
    if observed != expected:
        raise AccountMapRowsMismatch('unexpected policy state')


_ACCOUNT_MAP: dict[str, Any] = {}
exec(account_map_policy_source(), _ACCOUNT_MAP)


def journal_policy_observer(source):
    # The stock boot and ordinary readback accept a projection with separately
    # missing rule/route. The staged writer needs both proved before nft can
    # signal a typed disagreement, including when two observations fail.
    source = replace_map_source(source, '    return dict(nft=firewall(',
                                '    require(bool(own) and bool(selected))\n    return dict(nft=firewall(')
    scope = {'check_account_map_rows': check_account_map_rows}
    exec(source, scope)
    return scope['observe_policy']


_JOURNAL_STOCK_POLICY = journal_policy_observer(NETWORK_POLICY_SOURCE)
_JOURNAL_MAPPED_POLICY = journal_policy_observer(account_map_policy_source(classify_rows=True))


ACCOUNT_MAP_BOOT = r'''
import fcntl
from contextlib import ExitStack

def safe_dir(path, private):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open('/', flags)
    try:
        for leaf in path[1:].split('/'):
            child = os.open(leaf, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            require(st.st_uid == 0 and not st.st_mode & 0o022)
        require(not private or (st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o700))
        return fd
    except BaseException:
        os.close(fd)
        raise

def pinned_file(fd, leaf, maximum):
    with os.fdopen(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not st.st_mode & 0o7022
                and not os.listxattr(f.fileno()))
        data = f.read(maximum + 1)
        generation = [st.st_dev, st.st_ino, st.st_ctime_ns]
        end = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
        require(0 < len(data) == st.st_size <= maximum and os.fstat(f.fileno()).st_ctime_ns == st.st_ctime_ns
                and generation == [end.st_dev, end.st_ino, end.st_ctime_ns])
        pin = dict(data=sha(data), mode=stat.S_IMODE(st.st_mode), gid=st.st_gid)
        if st.st_uid:
            pin['uid'] = st.st_uid
        return data, [pin, generation]

def main():
    import shlex
    token, vault_path, nft_file, net_file, main_file, name, cidr, mark, table, priority, port, witness, roster = sys.argv[1:]
    d = dict(clientCidr=cidr, fwmark=int(mark), routeTable=int(table), tproxyPort=int(port))
    early = roster.startswith('/')
    system, net_leaf = os.path.split(net_file)
    nft_dir, nft_leaf = os.path.split(nft_file)
    main_dir, main_leaf = os.path.split(main_file)
    owner = vault_path + '/' + token
    specs = [(system, False), (vault_path, True), (owner, True), (nft_dir, False), (main_dir, False)]
    with ExitStack() as stack:
        fds = []
        for path, private in specs:
            fd = safe_dir(path, private)
            stack.callback(os.close, fd)
            fds.append(fd)
        system_fd, vault, owner_fd, directory, profile_dir = fds
        locked = True
        try:
            fcntl.flock(system_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            require(early)
            locked = False  # The Apply writer holds it while restarting MAIN.
        if early:
            folder, leaf = os.path.split(roster)
            guard_fd = safe_dir(folder, False)
            stack.callback(os.close, guard_fd)

        def snapshot():
            require(witness_absent(witness))
            for idx, (fd, (path, private)) in enumerate(zip(fds, specs)):
                checked = safe_dir(path, private)
                try:
                    require(os.path.samestat(os.fstat(fd), os.fstat(checked)))
                finally:
                    os.close(checked)
                with os.scandir(fd) as entries:
                    for count, item in enumerate(entries):
                        require(count < 4096 and not item.name.startswith('.direct-')
                                and (idx != 1 or item.name not in ('foreign-cleanup.pending', 'package-preparation.pending'))
                                and (idx != 2 or item.name == 'manifest.json')
                                and (idx != 4 or not locked or not map_stage(main_leaf, item.name)))
            manifest, gen = pinned_file(owner_fd, 'manifest.json', 32 * 1024 * 1024)
            require(gen[0] == dict(data=sha(manifest), mode=0o600, gid=0))
            backup = json.loads(manifest)
            require(canonical(backup) == manifest and backup['backupId'] == token
                    and canonical(backup['network']) == canonical(d))
            with open('/etc/machine-id', 'rb') as f:
                machine = re.fullmatch(rb'([a-f0-9]{32})\n?', f.read(34))
            require(machine is not None and machine[1].decode('ascii') == backup['machineId'])
            policy, nft_pin = pinned_file(directory, nft_leaf, 1024 * 1024)
            net, net_pin = pinned_file(system_fd, net_leaf, 65536)
            _, main_pin = pinned_file(profile_dir, main_leaf, 16 * 1024 * 1024)
            if early:
                guard, guard_pin = pinned_file(guard_fd, leaf, 65536)
                path_info = os.stat(roster, follow_symlinks=False)
                require(guard_pin[1] == [path_info.st_dev, path_info.st_ino, path_info.st_ctime_ns])
                starts = [line.removeprefix('ExecStartPre=+') for line in guard.decode('ascii').splitlines()
                          if line.startswith('ExecStartPre=+/')]
            else:
                guard_pin = None
                starts = [line[10:] for line in net.decode('ascii').splitlines() if line.startswith('ExecStart=')]
            require(len(starts) == 1 and shlex.split(starts[0]) == sys.orig_argv)
            require(nft_pin[0] == dict(data=sha(policy), mode=0o644, gid=0)
                    and canonical(net_pin) == canonical([backup['after']['net'], backup['runtime']['files']['net']])
                    and net_pin[0] == dict(data=sha(net), mode=0o644, gid=0))
            if not locked:
                require(backup['phase'] == 'apply-profiles-pending')
                pending = backup['applyPending']
                # Contention alone is not a controlled restart. Reuse the
                # existing durable attempt marker written before systemctl.
                require(pending['accountRestart'] is None)
                account = pending['accountMap']
                require(canonical(main_pin) == canonical(pending['files']['main'])
                        and canonical(nft_pin) == canonical(account['nft'])
                        and canonical(guard_pin) == canonical(account['guard']))
                ports = map_ports(d, sorted(set(backup.get('accountMapPorts', [])) | set(account['ports'])))
            else:
                map_settled(backup)
                ports = map_ports(d, backup['accountMapPorts'])
                require(early or roster == ','.join(map(str, ports)))
                require(not early or canonical(guard_pin) == canonical(backup['accountGuard']))
                require(canonical(main_pin) == canonical(map_main_pin(backup))
                        and canonical(nft_pin) == canonical(map_nft_pin(backup)))
            rows = map_disk_rows(STOCK_POLICY, d, ports, policy)
            require(locked or canonical(rows) == canonical(account['before']))
            projected = dict(d, accountMapPorts=ports, accountRows=rows)
            digest = firewall(None, projected, token, name)
            require(not locked or backup['runtime']['nft'] == digest)
            return gen, nft_pin, net_pin, main_pin, guard_pin, policy, projected, digest

        durable = snapshot()
        policy, projected, digest = durable[-3:]
        desired = dict(nft=digest, route=True, rule=True)
        def observe():
            return observe_policy(run, projected, token, name, int(priority))
        live = observe()
        require(snapshot() == durable)
        if live != desired:
            require(locked and not any(live.values()))
            run('/usr/sbin/nft', '-f', '-', data=policy)
            require(firewall(run, projected, token, name) == digest and snapshot() == durable)
            run('/usr/sbin/ip', '-4', 'route', 'add', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', table)
            run('/usr/sbin/ip', '-4', 'rule', 'add', 'priority', priority, 'from', cidr, 'fwmark', mark, 'table', table)
        require(observe() == desired and snapshot() == durable)
'''


def account_map_unit(d, sidecar, token, ports):
    stock = managed_nft_bytes(d, token)
    stock_unit = network_unit(d, sidecar, backup_id=token, nft_sha256=digest(stock))
    header = stock_unit.split(b'ExecStart=', 1)[0]
    return header + b'ExecStart=' + account_boot_command(d, token, ','.join(map(str, ports))) + b'\n'


def account_boot_command(d, token, selector):
    start = network_unit_start().decode()
    common = start[start.index('\nimport stat\n'):start.index('\ndef read(path, mode, limit):')]
    footer = start[start.index('\ntry:\n    main()\n'):]
    code = (account_map_policy_source() + common + '\nSTOCK_POLICY = ' + repr(managed_nft_bytes(d, token)) + '\n' + ACCOUNT_MAP_BOOT + footer).encode().hex()
    args = (token, VAULT, NFT_FILE, NET, MAIN, TABLE, d['clientCidr'], d['fwmark'], d['routeTable'],
            PRIORITY, d['tproxyPort'], network_witness_path(token), selector)
    return (f'/usr/bin/python3 -I -B -S -c "exec(bytes.fromhex(\'{code}\'))" ' + ' '.join(map(str, args))).encode()


def account_guard_path():
    return f'{SYSTEM}/{X}.d/{ACCOUNT_GUARD_DROPIN}'


def account_guard_record(d, token):
    return entry(b'[Unit]\nAfter=nftables.service\n[Service]\nExecStartPre=+' +
                 account_boot_command(d, token, account_guard_path()) + b'\n', 0o644)


def account_guard_loaded(info, expected=None):
    path = account_guard_path()
    if path not in (info.get('DropInPaths') or '').split() or 'nftables.service' not in info.get('After', '').split():
        return False
    record = read(path, 65536)
    if record is None:
        return False
    try:
        line = raw(record).decode('ascii').splitlines()[-1].removeprefix('ExecStartPre=+')
        argv = shlex.split(line)
        token, cidr, mark, table, port = (argv[i] for i in (6, 12, 13, 14, 16))
        d = routing(dict(clientCidr=cidr, fwmark=int(mark), routeTable=int(table), tproxyPort=int(port)))
        match = re.fullmatch(r'\{ path=/usr/bin/python3 ; argv\[\]=([^{}]+) ; ignore_errors=no ;[^{}]*\}',
                             info.get('ExecStartPre', ''))
        return (re.fullmatch(r'[0-9a-f]{32}', token) is not None and record == account_guard_record(d, token)
                and (expected is None or expected == file_pin(record, remove_generation(path)))
                and match is not None and match[1] in (' '.join(argv), line))
    except (ValueError, KeyError, IndexError, Refusal):
        return False


def render_account_map_layout(d, token, sidecar, ports, rows):
    """Render a policy with the validated MAIN roster, even with no elements."""
    d = routing(d)
    ports = _ACCOUNT_MAP['map_ports'](d, ports)
    rows = _ACCOUNT_MAP['map_rows'](d, ports, rows)
    policy = _ACCOUNT_MAP['map_image'](managed_nft_bytes(d, token), d, ports, rows)
    return policy, account_map_unit(d, sidecar, token, ports), account_map_hash(d, token, ports, rows)


def account_map_hash(d, token, ports, rows):
    return _ACCOUNT_MAP['firewall'](None, dict(d, accountMapPorts=ports, accountRows=rows), token, TABLE)


def account_wire_rows(d, ports, value):
    invalid = 'CANDIDATE_INVALID'
    need(type(value) is list and len(value) <= _ACCOUNT_MAP['MAX_ACCOUNT_ROWS'] and
         all(type(r) is dict and set(r) == {'ipAddress', 'port'} for r in value), invalid)
    pairs = [[r['ipAddress'], r['port']] for r in value]
    try:
        need(_ACCOUNT_MAP['map_rows'](d, ports, pairs) == pairs, invalid)
    except ValueError:
        raise Refusal(invalid) from None
    return pairs


def account_policy(d, token, backup, nft):
    bad = 'ROLLBACK_DRIFT'
    record, generation = nft
    ports = _ACCOUNT_MAP['map_ports'](d, backup['accountMapPorts'])
    need(record is not None and record == entry(raw(record), 0o644)
         and encode(file_pin(record, generation)) == encode(_ACCOUNT_MAP['map_nft_pin'](backup)), bad)
    rows = _ACCOUNT_MAP['map_disk_rows'](managed_nft_bytes(d, token), d, ports, raw(record))
    need(backup['runtime']['nft'] == account_map_hash(d, token, ports, rows), bad)
    return ports, rows


def account_policy_live(d, token, ports, rows, run=None):
    need(network_witness_absent(network_witness_path(token)), 'ROLLBACK_DRIFT')
    observed = _ACCOUNT_MAP['observe_policy'](command if run is None else run, dict(d, accountMapPorts=ports, accountRows=rows),
                                              token, TABLE, PRIORITY)
    need(observed == dict(nft=account_map_hash(d, token, ports, rows), rule=True, route=True), 'ROLLBACK_DRIFT')


def nft_marker(data, token):
    return data.startswith(f'create table inet {TABLE} {{\n    comment "{token}"\n'.encode())


def validate_profiles(after):
    for key, name, path in (('main', X, MAIN), ('bridge', B, BRIDGE)):
        if key not in after:
            continue
        info = unit(name)
        uid = pwd.getpwnam(info.get('User') or 'root')
        gid = grp.getgrnam(info['Group']).gr_gid if info.get('Group') else uid.pw_gid
        st = os.stat('/proc/' + info['MainPID'])
        need(st.st_uid == uid.pw_uid and st.st_gid == gid, 'PREREQUISITE')
        as_user = ('/usr/bin/setpriv', '--reuid=' + str(uid.pw_uid), '--regid=' + str(gid), '--init-groups')
        command(*as_user, XRAY, 'run', '-test', '-format', 'json', '-config', path, wait=8)
        command(*as_user, XRAY, 'run', '-test', '-format', 'json', '-config', 'stdin:', data=raw(after[key]), wait=8)



def manifest_path(token):
    return VAULT + '/' + token + '/manifest.json'


def read_manifest(token):
    with directory(VAULT, private=True), directory(VAULT + '/' + token, private=True):
        path = manifest_path(token)
        record = read(path, 2 * MAX_FILE)
        need(record is not None and record['mode'] == 0o600 and record['gid'] == 0, 'ROLLBACK_DRIFT')
        value = json.loads(raw(record))
    return path, record, value


def bound_manifest(request):
    path, record, value = read_manifest(request['backupId'])
    # Install verification/inversion is not the map-layout lifecycle.
    need('accountMapPorts' not in value, 'ROLLBACK_DRIFT')
    need(value['machineId'] == request['machineId'] and value['backupId'] == request['backupId'] and
         value['network'] == request['network'] and digest(encode(value['before'])) == request['baseline']
         and value['before'].get('boot') == boot(), 'ROLLBACK_DRIFT')
    return path, record, value


def runtime_before(backup, *, preparing_modules=False):
    before = backup['before']
    if not preparing_modules and before.get('sockets', []) is None:
        sockets = backup.get('preparedSockets')
        need(type(sockets) is list and bool(sockets), 'ROLLBACK_DRIFT')
        before = {**before, 'sockets': sockets}
    prepared = backup.get('nativePrepared')
    if prepared is None:
        need('nativePreparation' not in before, 'ROLLBACK_DRIFT')
        return before
    # Keep the true checked baseline immutable for bound_manifest(). Existing
    # teardown restores the proven *native* prerequisite, not the SysV view.
    return {**before, 'units': {**before['units'], XL: prepared['unit']},
            'installBoot': True, 'nativeGeneration': prepared['generation']}


def check_prepared_native(before):
    if 'nativeGeneration' in before:
        need(remove_generation(SYSTEM + '/' + XL) == before['nativeGeneration'], 'ROLLBACK_DRIFT')


def operation_files(records):
    return {**NAMES, **({'swan': SWAN_PROFILE} if 'swan' in records else {}),
            **({'bridge': BRIDGE} if 'bridge' in records else {})}


def operation_order(records):
    return (*(('swan',) if 'swan' in records else ()), *ORDER, *(('bridge',) if 'bridge' in records else ()))


def original_files(before, records):
    return {**before['files'], **({'bridge': before['bridge']} if 'bridge' in records else {})}


def neighbors(before, sidecar=False):
    check_prepared_native(before)
    b = unit(B)
    # Verify/rollback (and owned removal below) pin the admitted bytes and
    # metadata, rather than rerunning the pristine-unit defaults admission.
    need(all(read(path, 262144) == value for path, value in before['globalFiles'].items()), 'ROLLBACK_DRIFT')
    if sidecar:
        need(all(b.get(k) == before['units'][B][k] for k in ('LoadState', 'UnitFileState', 'FragmentPath', 'DropInPaths'))
             and b.get('User') == 'nobody' and xray_accounts_match(b, before['units'][B]), 'ROLLBACK_DRIFT')
    else:
        need(read(BRIDGE) == before['bridge'] and all(b.get(k) == v for k, v in before['units'][B].items()), 'ROLLBACK_DRIFT')
        if 'emptyBridgeGeneration' in before:
            need(bridge_unit_absent(b) and remove_generation(BRIDGE) == before['emptyBridgeGeneration'], 'ROLLBACK_DRIFT')


def file_generations(records=None, *, include_chap=True):
    result = {}
    for k, path in operation_files(records or {}).items():
        if k == 'chap' and not include_chap:
            continue
        st = os.lstat(path)
        need(stat.S_ISREG(st.st_mode), 'ROLLBACK_DRIFT')
        result[k] = [st.st_dev, st.st_ino, st.st_ctime_ns]
    return result


def in_cgroup(pid, unit_info):
    group = unit_info.get('ControlGroup')
    if not group or not re.fullmatch(r'[1-9][0-9]*', pid):
        return False
    with open('/proc/' + pid + '/cgroup') as handle:
        return '0::' + group in handle.read(65536).splitlines()


def installed_runtime(d, token, before, after):
    global STAGE
    STAGE = 'RUNTIME_UNPROVED'
    no_jobs(UNITS)
    sidecar = 'bridge' in after
    neighbors(before, sidecar)
    x, lns, ike, net_unit = (unit(name) for name in (X, XL, IKE, NET_UNIT))
    kind = network_kind(after['net'], d, sidecar, token, digest(raw(after['nft'])))
    need(network_unit_loaded(net_unit, kind == 'requires', after['net'] if kind == 'pinned' else None), 'RUNTIME_UNPROVED')
    need(native_vpn(lns, XL) and native_vpn(ike, IKE) and working(lns) and working(ike)
         and lns['UnitFileState'] == 'enabled'
         and ike['UnitFileState'] == before['units'][IKE]['UnitFileState']
         and lns['DropInPaths'] == DROP and NET_UNIT in lns['Requires'].split() and NET_UNIT in lns['After'].split()
         and net_unit.get('ActiveState') == 'active' and net_unit.get('SubState') == 'exited' and net_unit.get('FragmentPath') == NET,
         'RUNTIME_UNPROVED')
    rows = sock_rows()
    pid = xray_argv(x)
    same_xray_dropin(x, before['units'][X])
    need(xray_accounts_match(x, before['units'][X]), 'RUNTIME_UNPROVED')
    sockets = xray_users(after['main'], x, rows, before.get('transit'))
    need(set(tuple(s) for s in before['sockets']) <= set(tuple(s) for s in sockets)
         and x['InvocationID'] != before['units'][X]['InvocationID'], 'RUNTIME_UNPROVED')
    bridge_info = unit(B) if sidecar else None
    handoff_pid = xray_argv(bridge_info, BRIDGE) if bridge_info is not None else pid
    need(bridge_info is None or (bridge_info['InvocationID'] != before['units'][B]['InvocationID']
                                and xray_accounts_match(bridge_info, before['units'][B])), 'RUNTIME_UNPROVED')
    config = json.loads(raw(after['bridge' if sidecar else 'main']))
    handoff = next(i['port'] for i in config['inbounds'] if i['tag'] == 'rebuild-relay-ingress')
    need(all(any(p == proto and n == d['tproxyPort'] and owners == [pid] for p, _, n, owners in rows)
             for proto in ('tcp', 'udp')), 'RUNTIME_UNPROVED')
    verify_socks_handoff(rows, handoff, handoff_pid)
    l2tp_sockets = [owners for p, a, n, owners in rows if p == 'udp' and n == 1701]
    need(l2tp_sockets and all(owners == [lns['MainPID']] for owners in l2tp_sockets), 'RUNTIME_UNPROVED')
    for port in (500, 4500):
        ike_sockets = [owners for p, a, n, owners in rows if p == 'udp' and n == port]
        need(ike_sockets and all(owners and all(in_cgroup(pid, ike) for pid in owners) for owners in ike_sockets),
             'RUNTIME_UNPROVED')
    status = command('/usr/sbin/ipsec', 'statusall')
    need(re.search(rb'^\s*celerity-l2tp\s*:\s+[^\n]+', status, re.M), 'RUNTIME_UNPROVED')
    policy = network_projection(d, token, pinned=kind == 'pinned')
    need(policy['rule'] and policy['route'] and policy['nft'] is not None, 'RUNTIME_UNPROVED')
    need(all(read(path) == after[k] for k, path in operation_files(after).items()), 'RUNTIME_UNPROVED')
    need(ike_include_matches(after['starter'], [os.path.basename(NAMES['ike'])]), 'RUNTIME_UNPROVED')
    if 'swan' in after:
        need(not ike.get('PassEnvironment') and swan_inputs(True, STAGE) == before['swanInputs'], STAGE)
        no_swan_rule()
    return {'nft': policy['nft'], 'invocations': [u['InvocationID'] for u in (x, lns, ike, net_unit)]
            + ([bridge_info['InvocationID']] if bridge_info is not None else []),
            'files': file_generations(after), 'bootEnrollment': boot_link() if before.get('installBoot') else None}


def write_swan_profile(path, old_manifest, backup, after, *, pin=False):
    before = backup['before']
    need(before['files']['swan'] is None and not before['ikeSockets']
         and after['swan'] == entry(SWAN_SETTINGS, 0o644)
         and swan_inputs(False, 'ROLLBACK_DRIFT') == before['swanInputs'], 'ROLLBACK_DRIFT')
    no_swan_rule()
    generation = write(SWAN_PROFILE, None, after['swan'], witness=pin)
    backup['swanGeneration'] = generation if pin else remove_generation(SWAN_PROFILE)
    check_swan_profile(backup, read(SWAN_PROFILE))
    updated = entry(encode(backup))
    write(path, old_manifest, updated)
    return updated


def swan_unstarted(info, before, name):
    old = before['units'][name].get('InvocationID') or '0' * 32
    return (info.get('ActiveState'), info.get('SubState'), info.get('MainPID'), info.get('InvocationID') or '0' * 32) == (
        'inactive', 'dead', '0', old)


def swan_started_units(before):
    units = {n: unit(n) for n in SWAN_START_UNITS}
    removal_dependencies(units, installed=True)
    births = [units[n].get('InvocationID') for n in SWAN_START_UNITS]
    need(len(set(births)) == len(SWAN_START_UNITS) and all(isinstance(i, str) and re.fullmatch(r'[0-9a-f]{32}', i) and i != '0' * 32
             and i != before['units'][n].get('InvocationID') and units[n]['ActiveState'] == 'active'
             for n, i in zip(SWAN_START_UNITS, births)), 'RUNTIME_UNPROVED')
    return births


def prepare_native_install(request, before, after, lock_fd):
    created = C3_STOCK_RUNTIME['create_native'](stock_runtime_root(), stock_runtime_command, C3_STOCK_ENSURE)
    strict = stock_runtime_observation('native')
    old = before['nativePreparation']
    need(strict['inputs'] == old['inputs'] and strict['unitPath'] == old['unitPath']
         and strict['layout'] == {SYSTEM + '/' + XL: created}, 'BASELINE_CHANGED')
    # Fresh full observation on the very same flock. Only the XL fragment,
    # physical load/file state and eligibility for the owned boot link change.
    live = observe_install(request['machineId'], routing(request['network']), before.get('transit'), lock_fd)
    expected = dict(before)
    del expected['nativePreparation']
    native = {**before['units'][XL], 'LoadState': 'loaded', 'UnitFileState': 'disabled', 'FragmentPath': SYSTEM + '/' + XL}
    expected.update(units={**before['units'], XL: native}, installBoot=True)
    need(live == expected and candidate(request, live) == after
         and stock_runtime_observation('native') == strict, 'BASELINE_CHANGED')
    return dict(unit=live['units'][XL], generation=created)




def cleanup_current(key):
    path = cleanup_paths()[key]
    folder = key in CLEANUP_FOLDERS
    leaf = foreign_leaf(path, folder=folder, unit_mode=key in CLEANUP_XRAY_SHA, read_unit=True)
    if leaf is None:
        return None, None
    mode, pin, data = leaf
    return (mode if folder else cleanup_record(data, pin)), pin


def cleanup_fence(backup):
    before = backup['before']
    need('boot' in before, 'IN_FLIGHT')
    return entry(encode({k: backup[k] for k in ('backupId', 'machineId', 'network')} | {
        'boot': before['boot'], 'installLock': before['installLock'], 'digest': before['foreignCleanup']['digest']}))


def cleanup_guard(backup, fd, identity, *, file_net=False, legacy_net=False):
    scope = package_scope(backup['machineId'], fd)
    before = backup['before']
    need(scope['boot'] == before.get('boot') and scope['installLock'] == before['installLock']
         and read(VAULT + '/' + FOREIGN_PENDING, 2048) == cleanup_fence(backup), 'IN_FLIGHT')
    package_no_pending()
    has_unit = (file_net or legacy_net) and unit(NET_UNIT)['LoadState'] == 'loaded'
    cleanup_runtime(backup['network']['fwmark'], has_unit=has_unit, unlinked=legacy_net and recovery_stat(NET) is None)
    need(identity is None or cleanup_xray_identity() == identity, 'IN_FLIGHT')
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')


def cleanup_reload(edits):
    return any(e[0] in (*CLEANUP_XRAY_SHA, *CLEANUP_MANAGER) for e in edits)


def cleanup_manager_ready(edits):
    keys = {e[0] for e in edits}
    if 'DROPIN_PRESENT' in keys:
        xl = unit(XL)
        need(xl.get('DropInPaths') in ('', DROP) and xl.get('MainPID') == '0', 'IN_FLIGHT')
        if xl['DropInPaths'] != DROP or xl.get('NeedDaemonReload') != 'no':
            return False
    return 'NETWORK_UNIT_ORPHANED' not in keys or unit(NET_UNIT)['LoadState'] == 'loaded'


def cleanup_no_remove(path):
    need(removal_intent_matches(os.path.dirname(path) + '/remove-attempt.json', None), 'IN_FLIGHT')


def restore_unit_mode(path, key, current, pin, original, identity):
    # The forward replacement rotates away pre-existing writable FDs. On
    # undo never publish a world-writable temporary unit before its final name.
    parent, name = os.path.split(path)
    with directory(parent) as held:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=held)
        try:
            name_unit = X if key == 'XRAY_UNIT_0666' else B
            need(cleanup_xray_identity() == identity and unit(name_unit)['FragmentPath'] == path, 'IN_FLIGHT')
            live = os.fstat(fd)
            need(pin is not None and [live.st_dev, live.st_ino, live.st_ctime_ns] == [pin[0], pin[1], pin[8]]
                 and cleanup_current(key) == (current, pin) and current is not None
                 and current['mode'] == 0o644 and original == {**current, 'mode': 0o666}, 'IN_FLIGHT')
            os.fchmod(fd, original['mode'])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(held)


def cleanup_transition(path, record, backup, fd, *, restore=False, preinstall=False):
    journal = backup['foreignJournal']
    edits, done = journal['edits'], journal['done']
    need(journal.get('editsSha256') == digest(encode(edits)), 'IN_FLIGHT')
    paths = cleanup_paths()
    need(edits and len(edits) <= len(paths) and len({e[0] for e in edits}) == len(edits)
         and len(done) <= len(edits) and all(e[0] in paths for e in edits), 'IN_FLIGHT')
    identity = journal.get('rollbackXray', journal['xray']) if restore else journal['xray']
    need((identity is not None) == any(e[0] in CLEANUP_XRAY_SHA for e in edits), 'IN_FLIGHT')
    legacy_net = any(e[0] == 'NETWORK_UNIT_ORPHANED' for e in edits)
    cleanup_guard(backup, fd, identity, legacy_net=legacy_net)
    validated = {}
    for i, (key, before, after, pin) in enumerate(edits):
        live, live_pin = cleanup_current(key)
        if i < len(done):
            need(live == after and ((not preinstall and restore and key not in CLEANUP_XRAY_SHA)
                                    or live_pin == done[i]), 'IN_FLIGHT')
            validated[key] = live_pin
        else:
            # A tracked member deletion changes its parent timestamps. Never
            # infer a replacement directory from a pathname or from emptiness.
            need(live == before and live_pin is not None and (live_pin[:6] == pin[:6]
                 if key in CLEANUP_FOLDERS and i and i == len(done) else live_pin == pin), 'IN_FLIGHT')
    if restore and backup['phase'] != 'restoring-foreign':
        backup['phase'] = 'restoring-foreign'
        nxt = entry(encode(backup))
        write(path, record, nxt)
        record = nxt
    order = list(reversed(edits[:len(done)])) if restore else edits
    if restore:
        # Restore the manager before any Xray fragment returns to mode 0666.
        order.sort(key=lambda e: e[0] in CLEANUP_XRAY_SHA)

    def restore_manager():
        nonlocal record
        if not restore or cleanup_manager_ready(edits):
            return
        for key in CLEANUP_XRAY_SHA:
            current, _ = cleanup_current(key)
            need(current is None or not current['mode'] & 0o022, 'IN_FLIGHT')
        journal['reloadPending'] = True
        intent = entry(encode(backup))
        write(path, record, intent)
        sc('daemon-reload', wait=12)
        cleanup_guard(backup, fd, identity, legacy_net=legacy_net)
        need(cleanup_manager_ready(edits), 'IN_FLIGHT')
        del journal['reloadPending']
        record = entry(encode(backup))
        write(path, intent, record)

    for key, before, after, pin in order:
        if restore and key in CLEANUP_XRAY_SHA:
            restore_manager()
        cleanup_guard(backup, fd, identity, legacy_net=legacy_net)
        if not restore and key == 'NFT_MEMBER':
            need(cleanup_nft_base() is not False, 'IN_FLIGHT')
        if not restore and key == 'DROP_MEMBER':
            need(cleanup_manager_ready([['DROPIN_PRESENT']]), 'IN_FLIGHT')
        leaf = paths[key]
        publication = None
        current, live_pin = cleanup_current(key)
        need(current == (after if restore else before), 'IN_FLIGHT')
        if restore:
            need(live_pin == validated[key], 'IN_FLIGHT')
        if key in CLEANUP_FOLDERS:
            if restore:
                mkdir(leaf, before)
                with directory(leaf) as held:
                    os.fchmod(held, before)
                    os.fsync(held)
            else:
                need(live_pin is not None and live_pin[:6] == pin[:6], 'IN_FLIGHT')
                rmdir(leaf)  # never recurse or erase an unobserved member
        elif restore and key in CLEANUP_XRAY_SHA:
            restore_unit_mode(leaf, key, current, live_pin, before, identity)
        else:
            if not restore:
                need(live_pin == pin, 'IN_FLIGHT')
            generation = [live_pin[0], live_pin[1], live_pin[8]] if live_pin is not None else None
            publication = write(leaf, current, before if restore else after, generation=generation,
                                reader=lambda _: cleanup_current(key)[0], witness=key in CLEANUP_XRAY_SHA,
                                mtime_ns=pin[7] if key in CLEANUP_XRAY_SHA else None)
        observed, observed_pin = cleanup_current(key)
        need(observed == (before if restore else after), 'IN_FLIGHT')
        if key in CLEANUP_XRAY_SHA:
            need(observed_pin is not None, 'IN_FLIGHT')
            if restore:
                need(observed_pin[:2] == live_pin[:2], 'IN_FLIGHT')
                journal.setdefault('restoredXray', {})[key] = observed_pin
            else:
                need([observed_pin[0], observed_pin[1], observed_pin[8]] == publication, 'IN_FLIGHT')
        if not restore:
            done.append(observed_pin)
            nxt = entry(encode(backup))
            write(path, record, nxt)
            record = nxt
    restore_manager()
    cleanup_guard(backup, fd, identity, legacy_net=legacy_net)
    expected = {key: before if restore else after for key, before, after, _ in edits}
    need(all(cleanup_current(key)[0] == value for key, value in expected.items()), 'IN_FLIGHT')
    return record


def clear_cleanup_fence(backup):
    pending = VAULT + '/' + FOREIGN_PENDING
    fence = cleanup_fence(backup)
    st = recovery_stat(pending)
    if st is not None:
        write(pending, fence, None, generation=[st.st_dev, st.st_ino, st.st_ctime_ns])
    # A previous unlink can be visible even though its parent fsync failed.
    with directory(VAULT, private=True) as held:
        foreign_no_pending()
        os.fsync(held)
        foreign_no_pending()


def sync_rollback_receipt(path, record):
    token_dir, name = os.path.split(path)
    with directory(token_dir, private=True) as held:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=held)
        with os.fdopen(fd, 'rb') as handle:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
                 and (st.st_uid, st.st_gid, st.st_nlink) == (0, 0, 1) and not os.listxattr(fd)
                 and handle.read(2 * MAX_FILE + 1) == raw(record), 'IN_FLIGHT')
            os.fsync(fd)
            os.fsync(held)
            live = os.stat(name, dir_fd=held, follow_symlinks=False)
            need((live.st_dev, live.st_ino, live.st_ctime_ns) == (st.st_dev, st.st_ino, st.st_ctime_ns)
                 and read(path, 2 * MAX_FILE) == record, 'IN_FLIGHT')
    for parent in (VAULT, os.path.dirname(VAULT)):
        with directory(parent, private=parent == VAULT) as held:
            os.fsync(held)


def complete_cleanup_rollback(path, record, backup):
    cleanup_no_remove(path)
    need(record == entry(encode(backup)) and backup['phase'] == 'rolled-back', 'IN_FLIGHT')
    sync_rollback_receipt(path, record)
    clear_cleanup_fence(backup)
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')


def verify_retained_cleanup_edits(backup):
    journal = backup['foreignJournal']
    managed = set(operation_files(backup['after']).values()) | {NFT_DIR, DROP_DIR}
    need(len(journal['edits']) == len(journal['done']) and all(
        cleanup_paths()[key] in managed or cleanup_current(key) == (after, pin)
        for (key, _, after, _), pin in zip(journal['edits'], journal['done'])), 'IN_FLIGHT')


def cleanup_rollback(request, path, record, backup, fd, *, file_undo=None, file_net=False):
    global CLEANUP_ENTERED, ROLLBACK_STEP
    if backup['phase'] != 'rolled-back':
        ROLLBACK_STEP = 'guard'
    before = backup['before']
    need(install_lock_identity(fd) == before['installLock'] and backup['machineId'] == request['machineId']
         and backup['backupId'] == request['backupId'] and encode(backup['network']) == encode(request['network'])
         and boot() == before.get('boot'), 'IN_FLIGHT')
    CLEANUP_ENTERED = True
    cleanup_no_remove(path)
    package_no_pending()
    journal = backup['foreignJournal']
    need(not journal.get('reloadPending'), 'IN_FLIGHT')
    if backup['phase'] == 'rolled-back':
        verify_cleanup_rollback(request, backup)
        complete_cleanup_rollback(path, record, backup)
        return
    if not package_entry_exists(FOREIGN_PENDING):
        need(installed_phase(backup['phase']), 'IN_FLIGHT')
        write(VAULT + '/' + FOREIGN_PENDING, None, cleanup_fence(backup))
    need(read(VAULT + '/' + FOREIGN_PENDING, 2048) == cleanup_fence(backup), 'IN_FLIGHT')
    pristine_phase = backup['phase'] == 'cleaning-foreign'
    if file_undo is not None:
        need(backup['phase'] == 'applying' and not backup.get('swanStart'), 'IN_FLIGHT')
        cleanup_guard(backup, fd, journal['xray'], file_net=file_net)
        verify_retained_cleanup_edits(backup)
        need(read(path, 2 * MAX_FILE) == record, 'IN_FLIGHT')
        backup['phase'] = 'restoring-foreign'
        restoring = entry(encode(backup))
        write(path, record, restoring)
        record = restoring
        file_undo()
        verify_cleanup_original_runtime(request, backup, projection={})
    elif not pristine_phase and backup['phase'] != 'projected-rollback':
        # Join stock rollback as before. It proves the projected baseline;
        # publish a distinct phase before attempting to restore foreign bytes.
        settled = journal.get('installSettled')
        need(settled is True or 'installSettled' not in journal and backup.get('swanStart'), 'IN_FLIGHT')
        tail = journal.get('rollbackTail')
        rolling = backup['phase'] == 'rolling-back'
        files = rolling and (tail is None or type(tail) is dict and tail.get('step') == 'files')
        if rolling and not files:
            record = resume_rollback_tail(request, path, record, backup)
        else:
            if settled is True and (backup['phase'] == 'applying' or files):
                for n in (X, B):
                    expected = journal.get('xrayBirths', {}).get(n, before['units'][n]['InvocationID'])
                    need(unit(n).get('InvocationID') == expected, 'IN_FLIGHT')
            verify_retained_cleanup_edits(backup)
            if journal['xray'] is not None:
                need(cleanup_xray_identity() == journal.get('installXray', journal['xray']), 'IN_FLIGHT')
            rollback(request, path, record, backup, cleanup=True)
            record = entry(encode(backup))
    ROLLBACK_STEP = 'verify'
    if not pristine_phase and file_undo is None:
        verify_rollback(request['network'], request['backupId'], backup)
    ROLLBACK_STEP = 'foreign'
    record = cleanup_transition(path, record, backup, fd, restore=True, preinstall=pristine_phase)
    # The foreign transition already restored the idle manager view before
    # returning any Xray fragment to 0666. No further reload is permitted.
    journal['preinstallRollback'] = pristine_phase or file_undo is not None
    verify_cleanup_rollback(request, backup)
    backup['phase'] = 'rolled-back'
    terminal = entry(encode(backup))
    write(path, record, terminal)
    complete_cleanup_rollback(path, terminal, backup)


def verify_cleanup_original_runtime(request, backup, *, projection):
    before = backup['before']
    live = observe(request['machineId'], request['network'], before.get('transit'), projection=projection)
    need(encode(live) == encode({k: v for k, v in before.items() if k not in
                                 ('pppModules', 'installLock', 'foreignCleanup')}), 'IN_FLIGHT')


def verify_cleanup_rollback(request, backup):
    journal = backup['foreignJournal']
    edits = journal['edits']
    need(journal.get('editsSha256') == digest(encode(edits)), 'IN_FLIGHT')
    need(all(cleanup_current(key)[0] == original for key, original, _, _ in edits), 'IN_FLIGHT')
    for i, (key, _, _, pin) in enumerate(edits):
        if key in CLEANUP_XRAY_SHA:
            expected = journal.get('restoredXray', {}).get(key) if i < len(journal['done']) else pin
            need(expected is not None and cleanup_current(key)[1] == expected, 'IN_FLIGHT')
    for key, member in (('NFT_DIR_PRESENT', NFT_FILE), ('DROPIN_PRESENT', DROP)):
        if any(edit[0] == key for edit in edits):
            with directory(cleanup_paths()[key]) as held, os.scandir(held) as rows:
                need(next(rows).name == os.path.basename(member) and next(rows, None) is None, 'IN_FLIGHT')
    need(cleanup_manager_ready(edits), 'IN_FLIGHT')
    cleanup_runtime(request['network']['fwmark'], has_unit=any(e[0] == 'NETWORK_UNIT_ORPHANED' for e in edits))
    identity = journal.get('rollbackXray', journal['xray'])
    need(identity is None or cleanup_xray_identity() == identity, 'IN_FLIGHT')
    if journal['preinstallRollback']:
        verify_cleanup_original_runtime(request, backup, projection=cleanup_view(edits))
        plan = backup['before'].get('pppModules', {}).get('bootFile')
        if 'modulePersistence' in backup:
            need(plan is not None and read(PPP_PATH, 4096) == plan['before']['record'], 'IN_FLIGHT')
    else:
        verify_rollback(request['network'], request['backupId'], backup, projection=cleanup_view(edits))


def cleanup_install_files(request, path, record, backup, fd, after, *, can_undo_modules):
    """Join only this helper's synchronous, acknowledged file prefix."""
    global CLEANUP_ENTERED
    before = backup['before']
    paths, originals = operation_files(after), original_files(before, after)
    expected = {k: (originals[k], remove_generation(p)) for k, p in paths.items()}
    dirs = {}
    identity = backup['foreignJournal']['xray']

    def verify_prefix():
        for key, leaf in paths.items():
            image, pin = expected[key]
            need((image is None) == (pin is None) and read(leaf) == image
                 and remove_generation(leaf) == pin, 'IN_FLIGHT')
        for leaf in (NFT_DIR, DROP_DIR):
            if leaf not in dirs:
                need(directory_absent(leaf), 'IN_FLIGHT')
                continue
            live, own = recovery_stat(leaf), os.fstat(dirs[leaf])
            need(live is not None and stat.S_ISDIR(live.st_mode)
                 and (live.st_dev, live.st_ino, live.st_mode, live.st_uid, live.st_gid)
                 == (own.st_dev, own.st_ino, own.st_mode, 0, 0), 'IN_FLIGHT')
            with os.scandir(dirs[leaf]) as rows:
                members = {os.path.basename(p) for k, p in paths.items()
                           if os.path.dirname(p) == leaf and expected[k][0] is not None}
                for row in rows:
                    need(row.name in members, 'IN_FLIGHT')
                    members.remove(row.name)
                need(not members, 'IN_FLIGHT')

    verify_prefix()
    touched_parent = os.path.dirname(SWAN_PROFILE)
    with contextlib.ExitStack() as held:
        try:
            if 'swan' in after:
                record = write_swan_profile(path, record, backup, after, pin=True)
                expected['swan'] = after['swan'], backup['swanGeneration']
            for folder in (NFT_DIR, DROP_DIR):
                touched_parent = os.path.dirname(folder)
                mkdir(folder, 0o755)
                dirs[folder] = held.enter_context(directory(folder))
            for key in operation_order(after):
                if key == 'swan' or originals[key] == after[key]:
                    continue
                leaf = paths[key]
                touched_parent = os.path.dirname(leaf)
                pin = write(leaf, originals[key], after[key], generation=expected[key][1], witness=True)
                expected[key] = after[key], pin
        except OSError as error:
            # No boot enrollment or service command was admitted in this
            # region. An unacknowledged publication (even byte-identical), a
            # left-over stage or a changed neighbor invalidates the whole join.
            need(not isinstance(error, BlockingIOError) and can_undo_modules, 'IN_FLIGHT')
            need(read(path, 2 * MAX_FILE) == record, 'IN_FLIGHT')
            with directory(touched_parent) as parent:
                recovery_scan(touched_parent, lambda name: name.startswith('.direct-'))
                os.fsync(parent)
            verify_prefix()
            owner = module_boot_owner(backup)
            check_module_boot_owner(owner)
            if 'swan' in after:
                check_swan_profile(backup, expected['swan'][0])
            file_net = expected['net'][0] != originals['net']

            def undo():
                for key in reversed(operation_order(after)):
                    image, pin = expected[key]
                    if image != originals[key]:
                        cleanup_guard(backup, fd, identity, file_net=file_net)
                        if key == 'swan':
                            check_swan_profile(backup, read(SWAN_PROFILE))
                        write(paths[key], image, originals[key], generation=pin)
                for folder in reversed(dirs):
                    h = os.fstat(dirs[folder])
                    live = recovery_stat(folder)
                    need(live is not None and (live.st_dev, live.st_ino) == (h.st_dev, h.st_ino), 'IN_FLIGHT')
                    rmdir(folder)
                release_module_boot(owner)
                if file_net or expected['drop'][0] != originals['drop']:
                    # The manager may have loaded a fragment on observation,
                    # even though our forward daemon-reload never ran.
                    sc('daemon-reload', wait=12)
                    cleanup_guard(backup, fd, identity)

            cleanup_rollback(request, path, record, backup, fd, file_undo=undo, file_net=file_net)
        else:
            return record
    # The existing typed rollback/reconcile reply still has to be read back
    # by the caller. This refusal is settled, but is never a no-write frame.
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    CLEANUP_ENTERED = False
    raise Refusal('COMMAND_FAILED')


def install(request, before, after, lock_fd=None, *, cleanup_edits=None):
    global STAGE, PPP_PREPARING, NATIVE_PREPARING, NO_INSTALL_WRITES, CLEANUP_ENTERED
    STAGE = 'COMMAND_FAILED'
    token, d = request['backupId'], request['network']
    pending = 'nativePreparation' in before
    backup: dict[str, Any] = dict(machineId=request['machineId'], backupId=token, before=before, network=d,
                  after={k: {**r, 'data': digest(raw(r))} for k, r in after.items()},
                  phase='preparing-native' if pending else 'applying')
    if cleanup_edits:
        need(before.get('boot') == boot(), 'BASELINE_CHANGED')
        backup['phase'] = 'cleaning-foreign'
        xray = cleanup_xray_identity() if any(e[0] in CLEANUP_XRAY_SHA for e in cleanup_edits) else None
        backup['foreignJournal'] = dict(edits=cleanup_edits, editsSha256=digest(encode(cleanup_edits)), done=[], xray=xray)
        need(not pending and lock_fd is not None, 'PREREQUISITE')
        cleanup_runtime(d['fwmark'], has_unit=any(e[0] == 'NETWORK_UNIT_ORPHANED' for e in cleanup_edits))
    payload = encode(backup)
    need(len(payload) <= 2 * MAX_FILE, 'CANDIDATE_INVALID')
    if cleanup_edits:
        # Include VAULT creation in the uncertain boundary. The manifest and
        # global pending marker are independently durable before host edits.
        NO_INSTALL_WRITES = False
        CLEANUP_ENTERED = True
    mkdir(VAULT, 0o700, exist_ok=True)
    mkdir(VAULT + '/' + token, 0o700)
    path = manifest_path(token)
    old_manifest = entry(payload)
    NATIVE_PREPARING = pending
    write(path, None, old_manifest)
    if cleanup_edits:
        with directory(os.path.dirname(VAULT)) as parent:
            os.fsync(parent)
        write(VAULT + '/' + FOREIGN_PENDING, None, cleanup_fence(backup))
        _, live_digest, _, _ = foreign_config_observation(d['fwmark'], detailed=True, vacant=False)
        need(live_digest == request['foreignCleanup']['digest'], 'IN_FLIGHT')
        if request.get('progress') is True:
            install_progress('foreignCleanup')
        old_manifest = cleanup_transition(path, old_manifest, backup, lock_fd)
        if cleanup_reload(cleanup_edits):
            journal = backup['foreignJournal']
            journal['reloadPending'] = True
            intent = entry(encode(backup))
            write(path, old_manifest, intent)
            sc('daemon-reload', wait=12)
            cleanup_guard(backup, lock_fd, journal['xray'])
            del journal['reloadPending']
            old_manifest = entry(encode(backup))
            write(path, intent, old_manifest)
        live = observe_install(request['machineId'], d, before.get('transit'), lock_fd)
        if any(e[0] == 'NETWORK_UNIT_ORPHANED' for e in cleanup_edits):
            # A never-started not-found unit may report a null invocation ID.
            net = live['units'][NET_UNIT]
            if net['InvocationID'] == '0' * 32:
                net['InvocationID'] = ''
        need({**live, 'foreignCleanup': request['foreignCleanup']} == before
             and candidate(request, live) == after, 'BASELINE_CHANGED')
        backup['phase'] = 'applying'
        backup['foreignJournal']['installSettled'] = True
        start = entry(encode(backup))
        write(path, old_manifest, start)
        old_manifest = start

    def checkpoint(settled):
        nonlocal old_manifest
        if cleanup_edits:
            # A client can outlive the helper's flock. Require its durable acknowledgement.
            backup['foreignJournal']['installSettled'] = settled
            nxt = entry(encode(backup))
            write(path, old_manifest, nxt)
            old_manifest = nxt

    def install_service(*args, wait, capture_xray=False, capture_swan=False):
        nonlocal old_manifest
        checkpoint(False)
        sc(*args, wait=wait)
        if cleanup_edits and capture_xray:
            journal = backup['foreignJournal']
            journal.setdefault('xrayBirths', {})[args[1]] = unit(args[1])['InvocationID']
            if journal['xray'] is not None:
                journal['installXray'] = cleanup_xray_identity()
        if capture_swan:
            backup['swanStart'] = swan_started_units(before)
            if not cleanup_edits:
                started = entry(encode(backup))
                write(path, old_manifest, started)
                old_manifest = started
        checkpoint(True)

    if pending:
        need(lock_fd is not None and observe_install(request['machineId'], routing(d), before.get('transit'), lock_fd) == before,
             'BASELINE_CHANGED')
        backup['nativePrepared'] = prepare_native_install(request, before, after, lock_fd)
        confirmed = entry(encode({**backup, 'phase': 'applying'}))
        write(path, old_manifest, confirmed)
        old_manifest = confirmed
        backup['phase'] = 'applying'
        before = runtime_before(backup, preparing_modules=True)
        NATIVE_PREPARING = False
    modules = before.get('pppModules')
    can_undo_modules = not modules or not modules['missing']
    if modules is not None:
        # The live kernel loads are shared and irreversible. Only the exact
        # boot-file generation published here can be released later.
        PPP_PREPARING = True
        need(lock_fd is not None and install_lock_identity(lock_fd) == before['installLock']
             and boot() == before['boot'] and preflight(request['machineId'])['masked'] is False, 'BASELINE_CHANGED')
        if cleanup_edits and 'bootFile' in modules:
            # Rollback owns the receipted boot file, not a newly created parent.
            can_undo_modules = can_undo_modules and recovery_stat(PPP_DIRS[0]) is not None
        if modules['missing'] or 'bootFile' in modules:
            checkpoint(False)
        generation = apply_ppp_preparation(modules)
        if 'bootFile' in modules:
            backup['modulePersistence'] = generation
            check_module_boot_owner(module_boot_owner(backup))
            current = entry(encode(backup))
            write(path, old_manifest, current)
            old_manifest = current
        if any(name in OBSERVERS for name in modules['missing']):
            # Re-run the full baseline and candidate under the reservation,
            # before any VPN config, policy or service changes.
            require_network_observers()
            live = observe(request['machineId'], routing(d), before.get('transit'))
            expected = {k: v for k, v in before.items() if k not in
                        ('installLock', 'pppModules', 'nativeGeneration', 'nativePreparation')}
            if expected['sockets'] is None:
                expected['sockets'] = live['sockets']
            need(live == expected and candidate(request, live, active_probe=True) == after
                 and install_lock_identity(lock_fd) == before['installLock'], 'BASELINE_CHANGED')
            if before['sockets'] is None:
                backup['preparedSockets'] = live['sockets']
                current = entry(encode(backup))
                write(path, old_manifest, current)
                old_manifest = current
                before = runtime_before(backup)
        elif 'bridge' in after:
            # TCP-only SOCKS handoff may allocate a UDP association on the
            # existing daemon. The read-only candidate checks only its bind.
            need(candidate(request, before, active_probe=True) == after, 'BASELINE_CHANGED')
        # Even check-only nft can autoload expression modules. Run it only
        # after the durable host intent and under the reserved host lock.
        command('/usr/sbin/nft', '-c', '-f', '-', data=raw(after['nft']))
        PPP_PREPARING = False
        checkpoint(True)
    if cleanup_edits:
        old_manifest = cleanup_install_files(request, path, old_manifest, backup, lock_fd, after,
                                             can_undo_modules=can_undo_modules)
        networkd_owner = ensure_networkd_protection(backup, fresh=True)
    else:
        # Preparations above have joined their children; none of the Install
        # config files or service jobs below have been dispatched. Keep old
        # helpers fenced by their existing preparing-native phase as well.
        prelude, witness, preparing = networkd_prelude(path, backup)
        write(path, old_manifest, preparing)
        sync_rollback_receipt(path, preparing)
        write(prelude, None, witness)
        networkd_owner = ensure_networkd_protection(backup, fresh=True)
        # Retire recovery authority durably before entering any later stage.
        write(prelude, witness, None)
        write(path, preparing, old_manifest)
        if 'swan' in after:
            old_manifest = write_swan_profile(path, old_manifest, backup, after)
        mkdir(NFT_DIR, 0o755)
        mkdir(DROP_DIR, 0o755)
        paths, originals = operation_files(after), original_files(before, after)
        for key in (*ORDER, 'bridge') if 'bridge' in after else ORDER:
            if originals[key] != after[key]:
                write(paths[key], originals[key], after[key])
    # The drop-in protects the shipped NET rule/route on networkd startup.
    # Leave the running manager alone.
    if before.get('installBoot'):
        target = before['units'][XL]['FragmentPath']
        checkpoint(False)
        enroll_boot(target)
        receipt = boot_link()
        need(receipt and receipt[0] == target, 'ROLLBACK_DRIFT')
        backup['bootEnrollment'] = receipt
        current = entry(encode(backup))
        write(path, old_manifest, current)
        old_manifest = current
        checkpoint(True)
    if request.get('progress') is True:
        install_progress('restart')
    install_service('daemon-reload', wait=12)
    if 'bridge' in after:
        need(xray_accounts_match(unit(B), before['units'][B]), 'ROLLBACK_DRIFT')
        install_service('restart', B, wait=22, capture_xray=True)
    x = unit(X)
    retained_xray_dropin(x, before['units'][X])
    need(xray_accounts_match(x, before['units'][X]), 'ROLLBACK_DRIFT')
    install_service('restart', X, wait=22, capture_xray=True)
    if before.get('ikeSockets'):
        install_service('restart', IKE, wait=22)
    no_jobs(UNITS)
    if 'swan' in after:
        check_swan_profile(backup, read(SWAN_PROFILE))
        units = {n: unit(n) for n in SWAN_START_UNITS}
        ike = units[IKE]
        removal_dependencies(units, installed=True)
        need(all(swan_unstarted(units[n], before, n) for n in SWAN_START_UNITS)
             and not any(port in (500, 4500, 1701) for _, _, port, _ in sock_rows()), 'ROLLBACK_DRIFT')
        need(removal_native(ike, IKE, before, installed=False) and not ike.get('PassEnvironment')
             and not ike.get('ExecCondition') and all(ike.get(k) == v for k, v in before['units'][IKE].items()),
             'ROLLBACK_DRIFT')
        swan_default_environment('ROLLBACK_DRIFT')
    if 'swan' in after and pinned_network_manifest(d, token, backup):
        # Settle the policy start before XL's parallel Requires jobs can start
        # IKE. A failed policy start can then be rolled back without claiming
        # ownership of an unrecorded VPN daemon invocation.
        install_service('start', NET_UNIT, wait=24)
    # A settled start and named invocations must be durable together.
    install_service('start', XL, wait=26, capture_swan='swan' in after)
    # Type=simple may be active before its API/UDP listeners are present.
    ready_by = min(DEADLINE, time.monotonic() + 6)
    while True:
        try:
            runtime = installed_runtime(d, token, before, after)
            break
        except Refusal as error:
            if str(error) not in ('RUNTIME_UNPROVED', 'PROFILE_USERS') or time.monotonic() >= ready_by:
                raise
            time.sleep(0.2)
    need(runtime.get('bootEnrollment') == backup.get('bootEnrollment'), 'ROLLBACK_DRIFT')
    if 'swan' in after:
        need(runtime['files']['swan'] == backup['swanGeneration']
             and runtime['invocations'][1:4] == backup['swanStart'], 'ROLLBACK_DRIFT')
    if cleanup_edits:
        verify_retained_cleanup_edits(backup)
    need(networkd_protection_check(token) == networkd_owner, 'IN_FLIGHT')
    backup.update(phase='installed', runtime=runtime)
    write(path, old_manifest, entry(encode(backup)))
    if cleanup_edits:
        clear_cleanup_fence(backup)
        need(time.monotonic() < DEADLINE, 'IN_FLIGHT')


def after_match(record, expected):
    return record is not None and {**record, 'data': digest(raw(record))} == expected


CHAP_ACTIONS = ('check-chap', 'sync-chap', 'inspect-chap', 'read-chap-generation', 'fence-chap')
CHAP_GENERATION_PREFIX = 'installed-chap-v2:'
APPLY_NETWORK_ACTIONS = ('check-apply-network', 'prepare-apply-network', 'verify-apply-network', 'restart-apply-network',
                         'publish-apply-profiles', 'finalize-apply-profiles')
ACCOUNT_LAYOUT_CHECKS = ('check-apply-network', 'prepare-apply-network')
ACCOUNT_EXIT_LAYOUT_LEGACY = 'ACCOUNT_EXIT_LAYOUT_LEGACY'
APPLY_PROFILES_PHASE = 'apply-profiles-pending'
# The old receiver gates pending restart/finalize on this inner phase.
ORDINARY_APPLY_PHASE = 'ordinary-apply-recovery-v1'
ORDINARY_APPLY_OBSERVE = 'observe-apply-recovery'
ORDINARY_APPLY_RETURN = 'return-apply-recovery'
ORDINARY_APPLY_COMPLETE = 'complete-apply-recovery'
ORDINARY_APPLY_RESTART = 'restart-apply-recovery'
ORDINARY_RECOVERY_ACTIONS = (ORDINARY_APPLY_OBSERVE, ORDINARY_APPLY_RETURN, ORDINARY_APPLY_COMPLETE, ORDINARY_APPLY_RESTART)
ORDINARY_TAIL = 'direct-only-v1:'
ORDINARY_PREIMAGE_KEYS = ('priorFiles', 'priorBridgeUnit', 'priorBridge', 'priorMain', 'mainInvocation', 'vpn')
APPLY_UUID4 = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
# generateBridgeSystemdService at 5adbf1e5 (427 bytes): only this exact fragment may be created.
APPLY_BRIDGE_UNIT_SHA = '8419e3b8dc8345ed8f7c1ce585a1e8bd6300134d040fef2de70535aee773696a'
# generateBridgeSystemdService at 4615c511 (426 bytes): recognize existing units only.
LEGACY_BRIDGE_UNIT_SHA_426 = 'e3e4a2fc725adb19510cbc971cd9e20c87813850b359a97eb0fc506a89c1e14c'
CHAP_BEGIN = b'# BEGIN CELERITY MANAGED L2TP USERS'
CHAP_END = b'# END CELERITY MANAGED L2TP USERS'
CHAP_LOGIN = rb'[A-Za-z0-9._@-]{1,64}'
CHAP_QUOTED_BYTE = rb'(?:[ !#-\[\]-~]|\\["\\])'
CHAP_ROW = re.compile(rb'"(' + CHAP_LOGIN + rb')" l2tpd "(' + CHAP_QUOTED_BYTE + rb'{1,255}|[A-Za-z0-9_-]{256})" ([0-9.]{7,15})')
CHAP_FOREIGN_TOKEN = re.compile(rb'(?:"' + CHAP_QUOTED_BYTE + rb'''*"|'[ -&(-\[\]-~]*'|[!$-&(-\[\]-~]+)''')


def chap_generation(phase):
    match = re.fullmatch(CHAP_GENERATION_PREFIX + r'([a-f0-9]{32})', phase) if type(phase) is str else None
    return match[1] if match else None


def installed_phase(phase):
    # Keep the real phase in the parsed backup. In particular, when Apply
    # rewrites its receipt it must not publish the legacy 'installed' again.
    return phase == 'installed' or chap_generation(phase) is not None


def chap_pool(lns, cidr):
    bounds = re.findall(rb'^ip range = ([0-9.]{7,15})-([0-9.]{7,15})$', lns, re.M)
    need(len(bounds) == 1, 'ROLLBACK_DRIFT')
    first, last = (ipaddress.IPv4Address(v.decode('ascii')) for v in bounds[0])
    network = ipaddress.IPv4Network(cidr)
    need(network.network_address < first <= last < network.broadcast_address, 'ROLLBACK_DRIFT')
    return first, last


def chap_user_rows(users: Any, pool):
    bad = 'CANDIDATE_INVALID'
    need(type(users) is list and len(users) <= 2048, bad)
    rows, logins, addresses = {}, set(), set()
    for row in cast(list[dict[str, Any]], users):
        need(type(row) is dict and set(row) == {'login', 'password', 'ipAddress', 'enabled'}
             and type(row['enabled']) is bool and all(type(row[k]) is str for k in ('login', 'password', 'ipAddress')), bad)
        login, password, address = (row[k].encode('ascii') for k in ('login', 'password', 'ipAddress'))
        need(re.fullmatch(CHAP_LOGIN, login) and (re.fullmatch(rb'[ -~]{1,255}', password)
             or re.fullmatch(rb'[A-Za-z0-9_-]{256}', password))
             and not password.startswith(b'@') and login not in logins and address not in addresses
             and pool[0] <= ipaddress.IPv4Address(row['ipAddress']) <= pool[1], bad)
        logins.add(login)
        addresses.add(address)
        if row['enabled']:
            quoted = password.replace(b'\\', b'\\\\').replace(b'"', b'\\"')
            rows[login] = b'"' + login + b'" l2tpd "' + quoted + b'" ' + address + b'\n'
    return rows, logins


def chap_markers(data):
    markers, offset = [], 0
    for line in data.split(b'\n'):
        if line.strip(b' \t\r\v\f') in (CHAP_BEGIN, CHAP_END):
            markers.append((line, offset))
        offset += len(line) + 1
    return markers


def chap_parts(record, backup):
    bad = 'ROLLBACK_DRIFT'
    need(record is not None and (record['mode'], record['gid'], record.get('uid', 0)) == (0o600, 0, 0), bad)
    original = backup['before']['files'].get('chap')
    need(original is not None, bad)
    preimage = raw(original)
    old_markers = chap_markers(preimage)
    data = raw(record)
    markers = chap_markers(data)
    marker_lines = [line for line, _ in markers]
    pair = [CHAP_BEGIN, CHAP_END]
    legacy = bool(old_markers)
    if legacy:
        # Only the Install preimage selects this layout. A surviving pair
        # alone cannot prove which block went missing, even for empty rows.
        need([line for line, _ in old_markers] == pair and marker_lines == pair * 2
             and data[:markers[2][1]] == preimage + b'\n', bad)
        body = preimage[old_markers[0][1] + len(CHAP_BEGIN) + 1:old_markers[1][1]]
        for line in body.split(b'\n'):
            line = line.removesuffix(b'\r').lstrip(b' \t')
            need(not line or line.startswith(b'#'), bad)
        markers = markers[2:]
    else:
        need(marker_lines == pair, bad)
    start, end = markers[0][1], markers[1][1] + len(CHAP_END) + 1
    need(data[end-1:end] == b'\n' and (not legacy or end == len(data)), bad)
    block = data[start:end]
    lines = block.split(b'\n')[1:-2]
    need(len(lines) <= 2048, bad)
    rows, addresses = {}, set()
    for line in lines:
        match = CHAP_ROW.fullmatch(line)
        if match is None:
            raise Refusal(bad)
        login, password, address = match.groups()
        # Legacy Install allowed a 256-byte base64url secret; its original
        # block remains removable even without a DB projection on the wire.
        need(not password.startswith(b'@') and login not in rows and address not in addresses, bad)
        rows[login] = line + b'\n'
        addresses.add(address)
    return data[:start], block, data[end:], rows


def check_chap_neighbors(data, logins):
    for source in data.split(b'\n'):
        line = source.removesuffix(b'\r').lstrip(b' \t')
        if not line or line.startswith(b'#'):
            continue
        # Do not interpret a continuation, escaped name or ambiguous active
        # line as unrelated. Inline and full-line comments remain opaque.
        names, count = [], 0
        need(len(line) <= 8192, 'ROLLBACK_DRIFT')
        while line and not line.startswith(b'#'):
            match = CHAP_FOREIGN_TOKEN.match(line)
            if not match:
                raise Refusal('ROLLBACK_DRIFT')
            if count < 2:
                word = match.group()
                need(b'\\' not in word and len(word) <= 255, 'ROLLBACK_DRIFT')
                names.append(word[1:-1] if word.startswith((b'"', b"'")) else word)
            count += 1
            tail = line[match.end():]
            need(not tail or tail[:1] in (b' ', b'\t', b'#'), 'ROLLBACK_DRIFT')
            line = tail.lstrip(b' \t')
        need(count >= 3, 'ROLLBACK_DRIFT')
        login, server = names
        need(login not in logins and not (logins and login == b'*' and server in (b'*', b'l2tpd')), 'ROLLBACK_DRIFT')


def owned_chap(record, backup, expected=None):
    prefix, block, suffix, rows = chap_parts(record, backup)
    if expected is None:
        # Released Install appended LF + managed block to the saved preimage.
        # Authenticate against that install receipt, never the current prefix.
        original = backup['before']['files']['chap']
        need(original is not None and after_match(entry(raw(original) + b'\n' + block), backup['after']['chap']), 'ROLLBACK_DRIFT')
        logins = rows.keys()
    else:
        expected_rows, logins = expected
        need(rows == expected_rows, 'ROLLBACK_DRIFT')
    check_chap_neighbors(prefix, logins)
    check_chap_neighbors(suffix, logins)
    return prefix, suffix, rows


def chap_expected(request, lns):
    if 'currentUsers' in request:
        need(lns is not None, 'ROLLBACK_DRIFT')
        return chap_user_rows(request['currentUsers'], chap_pool(raw(lns), request['network']['clientCidr']))
    return None


def chap_rows_digest(rows):
    return digest(b''.join(rows[key] for key in sorted(rows)))


def remove_chap(record, backup, expected):
    prefix, suffix, rows = owned_chap(record, backup, expected)
    need(record is not None, 'ROLLBACK_DRIFT')
    # Install added one LF. The exact saved prefix proves which byte it owns;
    # never trim an edited prefix. Keep that LF if dropping it would join the
    # original unterminated line to an independently appended suffix.
    # The proved two-pair layout keeps its whole prefix, including that LF.
    original = backup['before']['files']['chap']
    original_bytes = raw(original) if original is not None else None
    if original_bytes is not None and prefix == original_bytes + b'\n' and CHAP_BEGIN not in prefix.split(b'\n'):
        if not suffix:
            return original, chap_rows_digest(rows)
        if not original_bytes or original_bytes.endswith(b'\n') or suffix.startswith(b'\n'):
            prefix = original_bytes
    return {**record, 'data': b64(prefix + suffix)}, chap_rows_digest(rows)


def check_swan_profile(backup, record, bad='ROLLBACK_DRIFT'):
    before = backup['before']
    if 'swan' not in before['files']:
        # No enrollment or rebinding of an older manifest.
        need('swan' not in backup['after'] and 'swanGeneration' not in backup, bad)
        return
    generation = backup.get('swanGeneration')
    need('swan' in backup['after'] and before['files']['swan'] is None
         and before['units'][IKE]['ActiveState'] == 'inactive' and not before.get('ikeSockets')
         and swan_inputs(record is not None, bad) == before['swanInputs'], bad)
    if record is None:
        need(backup['phase'] == 'applying' and generation is None, bad)
    else:
        need(generation is not None and record == entry(SWAN_SETTINGS, 0o644)
             and after_match(record, backup['after']['swan']) and remove_generation(SWAN_PROFILE) == generation, bad)
    no_swan_rule()


def load_after(backup, require_all=False, restored_swan=False):
    current = {key: read(path) for key, path in operation_files(backup['after']).items()}
    if restored_swan and current['swan'] is None:
        need(swan_inputs(False, 'ROLLBACK_DRIFT') == backup['before']['swanInputs'], 'ROLLBACK_DRIFT')
        no_swan_rule()
    else:
        check_swan_profile(backup, current.get('swan'))
    original = original_files(backup['before'], current)
    for key, value in current.items():
        need(after_match(value, backup['after'][key]) or (not require_all and value == original[key]),
             'ROLLBACK_DRIFT')
    return current


def rollback_xray_pin(info, *, legacy=False):
    pid = xray_argv(info)
    fragment = read(info['FragmentPath'], 262144)
    need(info['NeedDaemonReload'] == 'no' and fragment is not None, 'ROLLBACK_DRIFT')
    if not legacy:
        # Our NET unit contributes these reverse edges until the rollback reload.
        info = {**info, **{k: ' '.join(n for n in info[k].split() if n != NET_UNIT)
                           for k in ('Before', 'WantedBy') if k in info}}
    return digest(encode([info, fragment, remove_generation(info['FragmentPath']), reattest_process(pid, info)]))


def rollback_checkpoint(path, record, backup, tail, step):
    backup['foreignJournal']['rollbackTail'] = {**tail, 'step': step}
    updated = entry(encode(backup))
    write(path, record, updated)
    return updated


def rollback_dirs(current):
    pins = {}
    for path, leaf, key in ((DROP_DIR, DROP, 'drop'), (NFT_DIR, NFT_FILE, 'nft')):
        if not directory_absent(path):
            with directory(path) as fd:
                expected = [os.path.basename(leaf)] if current[key] is not None else []
                pin = directory_pin(os.fstat(fd))
                need(stat.S_IMODE(pin[2]) in (0o700, 0o755) and pin[3:] == [0, 0]
                     and os.listdir(fd) == expected, 'ROLLBACK_DRIFT')
                pins[path] = pin
    return pins


def resume_rollback_tail(request, path, record, backup):
    global ROLLBACK_STEP
    journal = backup['foreignJournal']
    tail = journal.get('rollbackTail')
    before = backup['before']
    need(journal.get('installSettled') is True and 'swanStart' not in backup and not before.get('ikeSockets')
         and 'bridge' not in backup['after'] and read(path, 2 * MAX_FILE) == record
         and 'modulePersistence' not in backup and type(tail) is dict
         and (set(tail) == {'pin', 'sockets'} or set(tail) == {'pin', 'sockets', 'step'}
              and tail['step'] in ('reloaded', 'restarted')) and type(tail['pin']) is str, 'IN_FLIGHT')
    sync_rollback_receipt(path, record)
    module_boot_owner(backup, unwritten=True)
    verify_retained_cleanup_edits(backup)
    d, token = request['network'], request['backupId']
    ROLLBACK_STEP = 'verify'
    x = unit(X)
    retained_xray_dropin(x, before['units'][X])
    need(xray_accounts_match(x, before['units'][X]) and x['FragmentPath'] == before['units'][X]['FragmentPath']
         and all(swan_unstarted(unit(n), before, n) for n in SWAN_START_UNITS), 'ROLLBACK_DRIFT')
    restart = tail['sockets'] is not None
    verify_rollback(d, token, backup, pending_main_pid=x['MainPID'] if restart else None)
    if 'step' not in tail:
        raw_unit = unit(X, raw_dependencies=True)
        need(all(x.get(k) == (' '.join(sorted(set(v.split()))) if k in UNIT_DEPENDENCIES else v)
                 for k, v in raw_unit.items())
             and rollback_xray_pin(raw_unit, legacy=True) == tail['pin'], 'ROLLBACK_DRIFT')
        tail = {**tail, 'pin': rollback_xray_pin(x), 'step': 'reloaded'}
    need(rollback_xray_pin(x) == tail['pin'], 'ROLLBACK_DRIFT')
    if restart:
        ROLLBACK_STEP = 'xray'
        sockets = xray_users(before['files']['main'], x, sock_rows(), before.get('transit'))
        need(digest(encode(sockets)) == tail['sockets'] and rollback_xray_pin(unit(X)) == tail['pin'], 'ROLLBACK_DRIFT')
        if DEADLINE - time.monotonic() < 22:
            raise subprocess.TimeoutExpired([], 0)
        # Never re-enter an unacknowledged restart, even if it appears to have landed.
        pending = rollback_checkpoint(path, record, backup, tail, 'restart-pending')
        sc('restart', X, wait=22)
        after = unit(X)
        need(working(after) and after['InvocationID'] != x['InvocationID'], 'ROLLBACK_DRIFT')
        tail = dict(pin=rollback_xray_pin(after), sockets=None)
        record = rollback_checkpoint(path, pending, backup, tail, 'restarted')
    ROLLBACK_STEP = 'verify'
    verify_rollback(d, token, backup)
    need(rollback_xray_pin(unit(X)) == tail['pin'], 'ROLLBACK_DRIFT')
    if journal['xray'] is not None:
        journal['rollbackXray'] = cleanup_xray_identity()
    del journal['rollbackTail']
    backup['phase'] = 'projected-rollback'
    projected = entry(encode(backup))
    write(path, record, projected)
    return projected


def rollback(request, path, old_manifest, backup, *, cleanup=False):
    global STAGE, ROLLBACK_STEP
    STAGE = 'COMMAND_FAILED'
    if cleanup:
        cleanup_no_remove(path)
    rolling = cleanup and backup['phase'] == 'rolling-back'
    journal = backup['foreignJournal'] if cleanup else {}
    saved = journal.get('rollbackTail') if rolling else None
    legacy = rolling and 'rollbackTail' not in journal
    if rolling:
        need('swanStart' not in backup and 'modulePersistence' not in backup
             and 'bridge' not in backup['after'] and journal.get('installSettled') is True
             and (legacy and 'swanGeneration' in backup and 'xrayBirths' not in journal
                  or type(saved) is dict and saved.get('step') == 'files'), 'IN_FLIGHT')
        sync_rollback_receipt(path, old_manifest)
    was_installed = installed_phase(backup['phase'])
    need(rolling or backup['phase'] == 'applying' or was_installed, 'ROLLBACK_DRIFT')
    # Reattestation does not transfer the original Install rollback authority,
    # even if only a service (not the machine boot) changed generation.
    need(not was_installed or 'boot' not in backup['runtime'], 'ROLLBACK_DRIFT')
    unwritten = cleanup and not was_installed and backup['foreignJournal'].get('installSettled') is True
    module_owner = module_boot_owner(backup, unwritten=True) if unwritten else module_boot_owner(backup)
    check_module_boot_owner(module_owner)
    before, d, token = runtime_before(backup), request['network'], request['backupId']
    networkd_owner = networkd_protection_owner(token)
    no_jobs(UNITS)
    sidecar = 'bridge' in backup['after']
    neighbors(before, sidecar)
    current = load_after(backup, require_all=was_installed or legacy, restored_swan=rolling and not legacy)
    need(ike_include_matches(current['starter'], [os.path.basename(NAMES['ike'])] if current['ike'] is not None else []),
         'ROLLBACK_DRIFT')
    boot_enrollment = boot_link() if before.get('installBoot') else None
    boot_removed = rolling and not legacy and 'bootEnrollment' in backup and boot_enrollment is None and all(
        current[k] == v for k, v in original_files(before, current).items())
    need(boot_enrollment == backup.get('bootEnrollment') or boot_removed, 'ROLLBACK_DRIFT')
    need(vpn_empty(allow_socket_policies=True), 'ROLLBACK_DRIFT')
    pinned = pinned_network_manifest(d, token, backup)
    policy = network_projection(d, token, pinned=pinned)
    if pinned:
        # A partial start only adds nft -> route -> rule. Refuse non-prefix
        # states and never remove policy without an installed unit postimage.
        need((not policy['rule'] or policy['route']) and
             (not policy['route'] or policy['nft'] is not None) and
             (not any(policy.values()) or current['net'] is not None and current['nft'] is not None), 'ROLLBACK_DRIFT')
    watched = (X, XL, IKE, NET_UNIT, B) if sidecar else (X, XL, IKE, NET_UNIT)
    swan_units = None
    started = None
    partial_start = False
    if 'swan' in current:
        swan_units = {n: unit(n) for n in SWAN_START_UNITS}
        started = backup.get('swanStart')
        if started is None:
            net = swan_units[NET_UNIT]
            net_unstarted = swan_unstarted(net, before, NET_UNIT)
            if not net_unstarted and pinned:
                # The pinned oneshot is now started separately, before the VPN
                # daemons. Admit only a settled, exact managed NET generation.
                need(current['net'] is not None and current['nft'] is not None
                     and network_unit_loaded(net, False, current['net'])
                     and ((net['ActiveState'], net['SubState']) == ('failed', 'failed')
                          or (net['ActiveState'], net['SubState']) == ('active', 'exited') and all(policy.values())),
                     'ROLLBACK_DRIFT')
                removal_dependencies(swan_units, installed=True)
                net_unstarted = True
            need(not was_installed and net_unstarted and all(swan_unstarted(swan_units[n], before, n) for n in (XL, IKE))
                 and not any(port in (500, 4500, 1701) for _, _, port, _ in sock_rows()), 'ROLLBACK_DRIFT')
        else:
            need(current['swan'] is not None and started == [swan_units[n].get('InvocationID') for n in SWAN_START_UNITS]
                 and (not was_installed or started == backup['runtime']['invocations'][1:4]), 'ROLLBACK_DRIFT')
            removal_dependencies(swan_units, installed=True)
            ike = swan_units[IKE]
            need(removal_native(ike, IKE, before, installed=True) and not ike.get('PassEnvironment'), 'ROLLBACK_DRIFT')
            partial_start = not was_installed
            if partial_start:
                need(removal_native(swan_units[XL], XL, before, installed=True), 'ROLLBACK_DRIFT')
                applying_vpn_ownership(sock_rows(), swan_units)
            else:
                removal_vpn_runtime(sock_rows(), swan_units)
    if was_installed:
        expected = backup['runtime']
        need(policy == {'nft': expected['nft'], 'rule': True, 'route': True}
             and file_generations(current) == expected['files']
             and [unit(n).get('InvocationID') for n in watched] == expected['invocations'], 'ROLLBACK_DRIFT')

    # Do not stop an administrator replacement or unmask a unit. Failed
    # first start can leave a failed (but never active at baseline) stock unit.
    tail = None
    for n in watched:
        info = unit(n)
        need(info['ActiveState'] in ('inactive', 'active', 'failed') and info['LoadState'] != 'masked', 'ROLLBACK_DRIFT')
        if n in (XL, IKE):
            need(native_vpn(info, n) or (info['NeedDaemonReload'] == 'yes' and info['ActiveState'] == 'inactive' and
                 info.get('FragmentPath') == before['units'][n]['FragmentPath']), 'ROLLBACK_DRIFT')
            allowed = ('enabled', 'disabled') if n == XL and (boot_enrollment or boot_removed) else (before['units'][n]['UnitFileState'],)
            need(info['UnitFileState'] in allowed and
                 info.get('DropInPaths') in (('', DROP) if n == XL else ('',)), 'ROLLBACK_DRIFT')
        if n == NET_UNIT:
            need(info['LoadState'] == 'not-found' or info.get('FragmentPath') == NET, 'ROLLBACK_DRIFT')
        if n == X:
            need(info['FragmentPath'] == before['units'][n]['FragmentPath']
                 and xray_accounts_match(info, before['units'][n]), 'ROLLBACK_DRIFT')
            retained_xray_dropin(info, before['units'][n])
            if working(info):
                original_invocation = info['InvocationID'] == before['units'][n]['InvocationID']
                sockets = xray_users(before['files']['main'] if original_invocation else current['main'], info, sock_rows(), before.get('transit'))
                if (cleanup and unwritten and started is None and not sidecar and not before.get('ikeSockets')
                        and not any(policy.values()) and 'modulePersistence' not in backup
                        and swan_units is not None and all(swan_unstarted(swan_units[k], before, k) for k in SWAN_START_UNITS)):
                    restart = not original_invocation and (current['main'] != before['files']['main']
                                                           or saved is not None and saved.get('sockets') is not None)
                    tail = dict(pin=rollback_xray_pin(info), sockets=digest(encode(sockets)) if restart else None)
        if n == B:
            need(xray_accounts_match(info, before['units'][n]), 'ROLLBACK_DRIFT')
            if working(info):
                xray_argv(info, BRIDGE)
    if swan_units is not None and partial_start:
        no_jobs(UNITS)
        need(all(unit(n) == info for n, info in swan_units.items()), 'ROLLBACK_DRIFT')

    paths, originals = operation_files(current), original_files(before, current)
    order = tuple(reversed(operation_order(current)))
    undo = {k: remove_generation(paths[k]) for k in order if current[k] != originals[k]} if tail else {}
    dirs = rollback_dirs(current) if tail else {}
    need(all(v is not None for v in undo.values()), 'ROLLBACK_DRIFT')
    if rolling:
        # A legacy install postimage still includes the pinned SWAN file, the
        # last rollback unlink before reload. No forward Xray receipt means
        # Install did not reach either VPN start. Do not adopt a lost native ACK.
        need(tail is not None and (not legacy or current['swan'] is not None and not restart), 'IN_FLIGHT')
        if not legacy:
            need(set(saved) == {'pin', 'sockets', 'step', 'undo', 'dirs'}
                 and type(saved['undo']) is dict and type(saved['dirs']) is dict
                 and set(saved['undo']) <= paths.keys() and set(saved['dirs']) <= {DROP_DIR, NFT_DIR}
                 and list(undo) == [k for k in order if k in saved['undo']][len(saved['undo']) - len(undo):]
                 and all(v == saved['undo'].get(k) for k, v in undo.items())
                 and all(pin == saved['dirs'].get(p) for p, pin in dirs.items())
                 and all(tail[k] == saved[k] for k in tail), 'ROLLBACK_DRIFT')
            tail.update(undo=saved['undo'], dirs=saved['dirs'])
    ROLLBACK_STEP = 'files'
    backup['phase'] = 'rolling-back'
    if cleanup:
        if tail:
            tail.setdefault('undo', undo)
            tail.setdefault('dirs', dirs)
        rolling = rollback_checkpoint(path, old_manifest, backup, tail or {}, 'files' if tail else 'blocked')
    else:
        rolling = entry(encode(backup))
        write(path, old_manifest, rolling)
    for n in SWAN_START_UNITS:
        info = unit(n)
        if swan_units is not None:
            if started is None:
                if n == NET_UNIT and pinned:
                    no_jobs(UNITS)
                    need(info == swan_units[n] and unit(n) == info
                         and all(swan_unstarted(unit(k), before, k) for k in (XL, IKE))
                         and not any(port in (500, 4500, 1701) for _, _, port, _ in sock_rows()), 'ROLLBACK_DRIFT')
                else:
                    need(swan_unstarted(info, before, n), 'ROLLBACK_DRIFT')
            else:
                initial = swan_units[n]
                need(info.get('InvocationID') == initial.get('InvocationID'), 'ROLLBACK_DRIFT')
                if partial_start:
                    # Do not rebaseline ownership after recording rollback intent.
                    need(all(info.get(k) == initial.get(k) for k in ('MainPID', 'ControlGroup')), 'ROLLBACK_DRIFT')
                removal_dependencies({n: info}, installed=True)
        if swan_units is not None and partial_start and n == XL:
            ike = unit(IKE)
            need(ike == swan_units[IKE] and removal_native(info, XL, before, installed=True), 'ROLLBACK_DRIFT')
            check_swan_profile(backup, read(SWAN_PROFILE))
            applying_vpn_ownership(sock_rows(), {IKE: ike, XL: info})
            no_jobs(UNITS)
            need(unit(IKE) == ike and unit(n) == info, 'ROLLBACK_DRIFT')
        if n == IKE and 'swan' in current:
            if current['swan'] is None:
                need(read(SWAN_PROFILE) is None and swan_inputs(False, 'ROLLBACK_DRIFT') == before['swanInputs'],
                     'ROLLBACK_DRIFT')
                no_swan_rule()
            else:
                check_swan_profile(backup, read(SWAN_PROFILE))
            if started is not None:
                need(removal_native(info, IKE, before, installed=True) and not info.get('PassEnvironment'), 'ROLLBACK_DRIFT')
                xl = unit(XL)
                if partial_start:
                    need(rollback_quiescent(xl), 'ROLLBACK_DRIFT')
                removal_vpn_runtime(sock_rows(), {IKE: info, XL: xl})
                if partial_start:
                    no_jobs(UNITS)
                    need(unit(XL) == xl and unit(n) == info, 'ROLLBACK_DRIFT')
        if partial_start and n == NET_UNIT:
            # Stopping this dependency must not stop a new dependent generation.
            dependents = {name: unit(name) for name in (XL, IKE)}
            need(all(rollback_quiescent(u) for u in dependents.values()), 'ROLLBACK_DRIFT')
            removal_vpn_runtime(sock_rows(), dependents)
            no_jobs(UNITS)
            need(all(unit(name) == u for name, u in dependents.items()) and unit(n) == info, 'ROLLBACK_DRIFT')
        if info['LoadState'] == 'loaded' and info['ActiveState'] != 'inactive':
            need(tail is None, 'ROLLBACK_DRIFT')
            sc('stop', n, wait=14)
            no_jobs(UNITS)
            if unit(n)['ActiveState'] == 'failed':
                sc('reset-failed', n)
    need(vpn_empty() and not any(p == 'udp' and port in (500, 4500, 1701) for p, a, port, owners in sock_rows()),
         'RUNTIME_UNPROVED')
    if pinned:
        need(network_projection(d, token, pinned=True) == policy, 'ROLLBACK_DRIFT')
    if policy['rule']:
        command('/usr/sbin/ip', '-4', 'rule', 'del', 'priority', str(PRIORITY), 'from', d['clientCidr'],
                'fwmark', str(d['fwmark']), 'table', str(d['routeTable']))
    if pinned:
        need(network_projection(d, token, pinned=True) == {**policy, 'rule': False}, 'ROLLBACK_DRIFT')
    if policy['route']:
        command('/usr/sbin/ip', '-4', 'route', 'del', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', str(d['routeTable']))
    if policy['nft'] is not None:
        if pinned:
            need(network_projection(d, token, pinned=True) == {**policy, 'rule': False, 'route': False}, 'ROLLBACK_DRIFT')
        else:
            need(nft_projection(token) == policy['nft'], 'ROLLBACK_DRIFT')
        command('/usr/sbin/nft', 'delete', 'table', 'inet', TABLE)
    release_networkd_protection(token, networkd_owner)
    for k in order:
        if current[k] != originals[k]:
            if k == 'swan':
                check_swan_profile(backup, read(SWAN_PROFILE))
            write(paths[k], current[k], originals[k], generation=undo.get(k))
    if boot_enrollment:
        enroll_boot(before['units'][XL]['FragmentPath'], boot_enrollment)
    for p in (DROP_DIR, NFT_DIR):
        if not directory_absent(p):
            if tail:
                need(p in dirs, 'ROLLBACK_DRIFT')
                rmdir(p, pin=dirs[p])
            else:
                rmdir(p)
    ROLLBACK_STEP = 'reload'
    if tail:
        if saved is not None:
            # A visible rename/unlink may precede its original parent fsync.
            parents = {os.path.dirname(paths[k]) for k in saved['undo']} - {DROP_DIR, NFT_DIR}
            parents.update(os.path.dirname(p) for p in saved['dirs'])
            if boot_removed:
                parents.add(os.path.dirname(XL_BOOT))
            for parent in sorted(parents):
                with directory(parent) as fd:
                    os.fsync(fd)
        tail.pop('undo')
        tail.pop('dirs')
        if DEADLINE - time.monotonic() < 12:
            raise subprocess.TimeoutExpired([], 0)
        rolling = rollback_checkpoint(path, rolling, backup, tail, 'reload-pending')
    sc('daemon-reload', wait=12)
    if tail:
        reloaded = rollback_checkpoint(path, rolling, backup, tail, 'reloaded')
        resume_rollback_tail(request, path, reloaded, backup)
        return
    ROLLBACK_STEP = 'xray'
    if sidecar:
        b = unit(B)
        if not working(b) or (current['bridge'] != originals['bridge'] and
                              (not cleanup or b['InvocationID'] != before['units'][B]['InvocationID'])):
            need(xray_accounts_match(b, before['units'][B]), 'ROLLBACK_DRIFT')
            sc('restart', B, wait=22)
    x = unit(X)
    retained_xray_dropin(x, before['units'][X])
    need(xray_accounts_match(x, before['units'][X]), 'ROLLBACK_DRIFT')
    if not working(x) or (current['main'] != before['files']['main'] and
                          (not cleanup or x['InvocationID'] != before['units'][X]['InvocationID'])):
        sc('restart', X, wait=22)
    if before.get('ikeSockets'):
        sc('start', IKE, wait=22)
    identity = None
    if cleanup and backup['foreignJournal']['xray'] is not None:
        identity = cleanup_xray_identity()
    ROLLBACK_STEP = 'verify'
    verify_rollback(d, token, backup)
    if identity is not None:
        need(cleanup_xray_identity() == identity, 'IN_FLIGHT')
        backup['foreignJournal']['rollbackXray'] = identity
    need(read(path, 2 * MAX_FILE) == rolling, 'ROLLBACK_DRIFT')
    release_module_boot(module_owner)
    backup['phase'] = 'projected-rollback' if cleanup else 'rolled-back'
    if cleanup:
        del journal['rollbackTail']
    write(path, rolling, entry(encode(backup)))


def verify_rollback(d, token, backup, *, projection=None, pending_main_pid=None):
    projection = projection or {}
    need(networkd_protection_owner(token) is None, 'ROLLBACK_DRIFT')
    before = runtime_before(backup)
    paths = operation_files(backup['after'])
    originals = original_files(before, paths)
    sidecar = 'bridge' in paths
    no_jobs(UNITS)
    neighbors(before, sidecar)
    if 'swan' in paths:
        need(swan_inputs(False, STAGE, **({'removed': True} if SWAN_PROFILE in projection else {})) == before['swanInputs'], STAGE)
    if sidecar:
        bpid = xray_argv(unit(B), BRIDGE)
        handoff = next(i['port'] for i in json.loads(raw(originals['bridge']))['inbounds'] if i['tag'] == 'rebuild-relay-ingress')
        verify_socks_handoff(sock_rows(), handoff, bpid)
    need(all(p in projection or directory_absent(p) for p in (DROP_DIR, NFT_DIR)) and
         {key: projection[p] if p in projection else read(p) for key, p in paths.items()} == originals and
         (not before.get('installBoot') or boot_link() is None) and
         network_projection(d, token, pinned=pinned_network_manifest(d, token, backup))
         == {'nft': None, 'rule': False, 'route': False}
         and vpn_empty(allow_socket_policies=bool(before.get('ikeSockets'))), 'RUNTIME_UNPROVED')
    vpn_units = {n: unit(n) for n in (XL, IKE, NET_UNIT)}
    if NET in projection or DROP in projection:
        vpn_units = cleanup_project_units(vpn_units, projection)
    for n, info in vpn_units.items():
        fields = ('LoadState', 'ActiveState', 'SubState', 'UnitFileState', 'DropInPaths', 'FragmentPath')
        need(all(info.get(k) == before['units'][n][k] for k in fields), 'RUNTIME_UNPROVED')
        need((n == IKE and before.get('ikeSockets')) or info.get('MainPID') == before['units'][n]['MainPID'], 'RUNTIME_UNPROVED')
    rows = sock_rows()
    restored_ike = before.get('ikeSockets')
    if restored_ike:
        need(idle_ike(unit(IKE), rows) == restored_ike, 'RUNTIME_UNPROVED')
    reserved = (1701, d['tproxyPort']) if restored_ike else (500, 4500, 1701, d['tproxyPort'])
    x = unit(X)
    same_xray_dropin(x, before['units'][X])
    need(xray_accounts_match(x, before['units'][X]) and not any(port in reserved and
         (port != d['tproxyPort'] or pending_main_pid is None or owners != [pending_main_pid])
         for p, a, port, owners in rows) and
         (x['MainPID'] == pending_main_pid if pending_main_pid is not None else
          xray_users(before['files']['main'], x, rows, before.get('transit')) == before['sockets']), 'RUNTIME_UNPROVED')
    no_jobs(UNITS)


def unique_profile(record):
    def unique(pairs):
        result = dict(pairs)
        # Go's struct parser folds Unicode aliases too (e.g. long s → s).
        need(len({k.casefold() for k, _ in pairs}) == len(pairs), 'CANDIDATE_INVALID')
        return result

    def invalid(_):
        raise Refusal('CANDIDATE_INVALID')

    value = json.loads(raw(record).decode('utf-8'), object_pairs_hook=unique, parse_constant=invalid)
    need(all(type(rows) is list and all(type(row) is dict for row in rows)
             for rows in (value['inbounds'], value['outbounds'], value['routing']['rules'])), 'CANDIDATE_INVALID')
    return value


FOLLOW_RELAY_SOCKS = 'rebuild-relay-ingress'
FOLLOW_RELAY_HOP = 'rebuild-l2tp-handoff'
FOLLOW_RELAY_BLOCK = 'rebuild-l2tp-block'
FOLLOW_RELAY_ACCOUNT = 'relay-l2tp-x-'
FOLLOW_RELAY_ACCOUNT_RULE = 'rebuild-account-exit-'


def follow_relay_reserved(value, shared=False):
    return isinstance(value, str) and (value.startswith(('relay-l2tp-', FOLLOW_RELAY_ACCOUNT_RULE))
        or value in (FOLLOW_RELAY_HOP, FOLLOW_RELAY_BLOCK) or (not shared and value == FOLLOW_RELAY_SOCKS))


def follow_relay_refs(value, shared=False):
    if type(value) is dict:
        return any(follow_relay_reserved(k, shared) or follow_relay_refs(v, shared) for k, v in value.items())
    if type(value) is list:
        return any(follow_relay_refs(v, shared) for v in value)
    return follow_relay_reserved(value, shared)


def follow_relay_port_conflict(inbounds, ports):
    for inbound in inbounds:
        for part in str(inbound.get('port', '')).split(','):
            m = re.fullmatch(r'\s*(\d+)(?:-(\d+))?\s*', part)
            if m is None:
                raise Refusal('CANDIDATE_INVALID')
            if any(int(m[1]) <= p <= int(m[2] or m[1]) for p in ports):
                return True
    return False


def follow_relay_tproxy(tag, port):
    return dict(tag=tag, listen='0.0.0.0', port=port, protocol='dokodemo-door',
                settings=dict(network='tcp,udp', followRedirect=True), streamSettings={'sockopt': {'tproxy': 'tproxy'}})


def follow_relay_hop(port):
    return dict(tag=FOLLOW_RELAY_HOP, protocol='socks', settings={'servers': [dict(address='127.0.0.1', port=port)]})


def follow_relay_account_ports(inbounds, tproxy, handoff, *, bad='CANDIDATE_INVALID') -> list[int]:
    """Validate the account inlet rows and return their sorted fixed port roster."""
    tags, ports = set(), set()
    for inbound in inbounds:
        tag, port = inbound.get('tag'), inbound.get('port')
        need(type(tag) is str and re.fullmatch(FOLLOW_RELAY_ACCOUNT + r'[a-f0-9]{24}(?:-no-geo)?', tag)
             and tag not in tags and type(port) is int and 32000 <= port < 32768
             and port not in (tproxy, handoff) and port not in ports, bad)
        expected = follow_relay_tproxy(tag, port)
        expected['sniffing'] = dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=True)
        need(encode(inbound) == encode(expected), bad)
        tags.add(tag)
        ports.add(port)
    return sorted(ports)


def follow_relay_guard(rule, scope):
    if rule.get('inboundTag') != [scope] or rule.get('outboundTag') != FOLLOW_RELAY_BLOCK:
        return None
    bad = 'CANDIDATE_INVALID'
    keys = set(rule) - {'type', 'inboundTag', 'outboundTag'}
    need(keys in ({'domain'}, {'ip'}) and rule.get('type') == 'field', bad)
    selector = next(iter(keys))
    values = rule[selector]
    need(type(values) is list and values and all(type(v) is str and v for v in values)
         and values == sorted(set(values)), bad)
    values = cast(list[str], values)
    if selector == 'domain':
        need(all(re.fullmatch(r'full:[a-z0-9.-]+', v) for v in values), bad)
    else:
        need('geoip:private' in values, bad)
        for value in values:
            if value != 'geoip:private':
                ipaddress.ip_network(value, strict=False) if '/' in value else ipaddress.ip_address(value)
    return selector, values


def validate_portal_rules(current, rules, shared_scope, targets):
    # Same narrow shape as the stock install validator. None of these rules
    # may lose a scope or otherwise change during subtraction.
    bad = 'CANDIDATE_INVALID'
    seen = set()
    pending = None
    for rule in rules:
        label = rule['ruleTag']
        match = re.fullmatch(r'rebuild-policy-(portal|transit)-([0-9a-f]{8})-(?:default|geo-(?:0|[1-9][0-9]*)-(ip|domain))', label)
        need(match is not None, bad)
        kind_label, suffix, geo = match.groups()
        prefix = f'rebuild-policy-{kind_label}-{suffix}-'
        scope, out = rule.get('inboundTag'), rule.get('outboundTag')
        keys = {'type', 'ruleTag', 'inboundTag', 'outboundTag'}
        if geo:
            keys.add(geo)
            values = rule.get(geo)
            need(type(values) is list and values and all(type(v) is str and v for v in values), bad)
        need(rule.get('type') == 'field' and set(rule) == keys and type(scope) is list and len(scope) == 1
             and (scope[0] in shared_scope) == (kind_label == 'portal') and type(out) is str and not follow_relay_refs(rule), bad)

        forward_tag, native_tag = 'fwd-hop-' + suffix, 'rebuild-rp-ingress-' + suffix
        forward = next((i for i in current['inbounds'] if i['tag'] == forward_tag), None)
        native = [o for o in current['outbounds'] if o.get('settings', {}).get('reverse', {}).get('tag') == native_tag]
        if scope == [forward_tag] and forward is not None:
            clients = forward.get('settings', {}).get('clients')
            need(not native and forward.get('protocol') in ('vless', 'vmess') and type(clients) is list
                 and len(clients) == 1 and type(clients[0]) is dict and set(clients[0]) == {'id'}
                 and type(clients[0]['id']) is str and re.fullmatch(r'\S+', clients[0]['id']), bad)
        else:
            need(scope == [native_tag] and forward is None and all(i['tag'] != native_tag for i in current['inbounds'])
                 and len(native) == 1 and native[0].get('protocol') == 'vless'
                 and native[0]['tag'] == 'rebuild-rp-dial-' + suffix, bad)
        if kind_label == 'transit':
            row = forward if forward is not None else native[0]
            need(row.get('streamSettings', {}).get('network') == 'tcp', bad)

        kind = targets.get(out)
        reverse = re.fullmatch(r'rebuild-rp-egress-([0-9a-f]{8})', out)
        need((geo and out == 'block' and kind == 'blackhole')
             or (kind in ('vless', 'vmess') and re.fullmatch(r'fwd-[0-9a-f]{8}', out)
                 and 'reverse' not in next(o for o in current['outbounds'] if o['tag'] == out).get('settings', {}))
             or (kind == 'native' and reverse and any(i['tag'] == 'rebuild-rp-conn-' + reverse[1]
                 and i.get('protocol') == 'vless' and len(i.get('settings', {}).get('clients', [])) == 1
                 and i['settings']['clients'][0].get('reverse', {}).get('tag') == out for i in current['inbounds'])), bad)
        need(pending in (None, prefix) and label not in seen and prefix + 'default' not in seen, bad)
        seen.add(label)
        pending = prefix if geo else None
    need(pending is None, bad)


def validate_account_rules(accounts, rules, guards, denies, targets):
    # attachAccountExits emits one contiguous block per inlet, immediately
    # before shared policy: exact copies, scoped geo, then one default.
    bad = 'CANDIDATE_INVALID'
    cursor = 0
    for tag in accounts:
        key = tag.removeprefix(FOLLOW_RELAY_ACCOUNT)
        prefix = FOLLOW_RELAY_ACCOUNT_RULE + key + '-'
        for kind, originals in (('guard', guards), ('deny', denies)):
            for i, original in enumerate(originals):
                need(cursor < len(rules) and encode(rules[cursor]) == encode({
                    **original, 'inboundTag': [tag], 'ruleTag': f'{prefix}{kind}-{i}'}), bad)
                cursor += 1
        previous = (-1, '')
        while cursor < len(rules):
            rule = rules[cursor]
            cursor += 1
            label = rule['ruleTag']
            need(label.startswith(prefix) and rule.get('inboundTag') == [tag] and rule.get('type') == 'field', bad)
            target = rule.get('outboundTag')
            need(type(target) is str and targets.get(target) in ('blackhole', 'vless', 'vmess', 'native'), bad)
            fields = set(rule) - {'type', 'ruleTag', 'inboundTag', 'outboundTag'}
            suffix = label[len(prefix):]
            if suffix == 'default':
                need(not fields, bad)
                break
            geo = re.fullmatch(r'geo-(0|[1-9][0-9]{0,8})-(domain|ip)', suffix)
            need(geo is not None and not key.endswith('-no-geo'), bad)
            index, selector = int(geo[1]), geo[2]
            values = rule.get(selector)
            need((index == previous[0] + 1 or (index, previous[1], selector) == (previous[0], 'domain', 'ip'))
                 and fields == {selector} and type(values) is list and values
                 and all(type(v) is str and v and not follow_relay_reserved(v) for v in values), bad)
            previous = (index, selector)
        else:
            raise Refusal(bad)
    need(cursor == len(rules), bad)


def subtract_follow_relay(main, current, side, node_id, tproxy) -> tuple[dict, int, str, list[int]]:
    # Inverse of attachLocalFollowRelay, against CURRENT, not the install
    # preimage. Remove only canonical account listeners and their own rule
    # blocks in addition to the stock fragments. Only canonical shared policy
    # and subscriber denies may lose an inboundTag entry.
    ppp, socks, hop, block = ('relay-l2tp-' + node_id, FOLLOW_RELAY_SOCKS, FOLLOW_RELAY_HOP, FOLLOW_RELAY_BLOCK)
    port = 18000 + int(digest(f'cascade-path-ingress:{node_id}:follow-relay-v1'.encode())[:8], 16) % 2000
    bad = 'CANDIDATE_INVALID'
    need(port != tproxy, bad)
    rules = current['routing']['rules']
    reserved = follow_relay_reserved
    ppp_in = follow_relay_tproxy(ppp, tproxy)
    own_in = [i for i in current['inbounds'] if reserved(i.get('tag'))]
    need([i.get('tag') for i in own_in[:2]] == [ppp, socks] and encode(own_in[0]) == encode(ppp_in), bad)
    route_only = own_in[1].get('sniffing', {}).get('routeOnly')
    need(type(route_only) is bool, bad)
    socks_in = dict(tag=socks, port=port, listen='127.0.0.1', protocol='socks',
                    settings=dict(auth='noauth', udp=True, ip='127.0.0.1'),
                    sniffing=dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=route_only))
    need(encode(own_in[1]) == encode(socks_in), bad)
    accounts = own_in[2:]
    account_ports = follow_relay_account_ports(accounts, tproxy, port)
    if accounts:
        need(current['inbounds'][-len(own_in):] == own_in, bad)
    current['inbounds'] = [i for i in current['inbounds'] if not reserved(i.get('tag'))]
    need(not follow_relay_port_conflict(current['inbounds'] + (side['inbounds'] if side else []), (port, tproxy, *account_ports))
         and not follow_relay_refs(side), bad)

    outbounds = current['outbounds']
    need(outbounds[0].get('protocol') == 'blackhole' and not reserved(outbounds[0].get('tag')), bad)
    need(encode([o for o in outbounds if reserved(o.get('tag'))]) ==
         encode([dict(tag=block, protocol='blackhole'), follow_relay_hop(port)]), bad)
    current['outbounds'] = [o for o in outbounds if not reserved(o.get('tag'))]

    def strings(values):
        return type(values) is list and bool(values) and all(type(v) is str and v for v in values)

    guards = {ppp: [], socks: []}
    policy = {}
    portal = []
    kept = []
    account_rules, deny_rules, socks_guards = [], [], []
    first_account = first_shared = None
    handoff = 0
    plain = {'type', 'inboundTag', 'outboundTag'}
    tags = [i.get('tag') for i in current['inbounds']]
    need(strings(tags) and len(set(tags)) == len(tags), bad)
    subscribers = {t for t in tags if t != 'API_INBOUND' and not t.startswith(('fwd-hop-', 'rebuild-rp-conn-'))}
    transit = {t for t in tags if t.startswith('fwd-hop-')}
    targets = {}
    for o in current['outbounds']:
        need(type(o.get('tag')) is str and o['tag'] not in targets, bad)
        targets[o['tag']] = o.get('protocol')
        tag = o.get('settings', {}).get('reverse', {}).get('tag')
        if tag is not None:
            need(type(tag) is str and tag not in tags and tag not in transit, bad)
            transit.add(tag)
    for i in current['inbounds']:
        for client in i.get('settings', {}).get('clients', []):
            tag = client.get('reverse', {}).get('tag')
            if tag is not None:
                need(type(tag) is str and tag not in targets and i.get('protocol') == 'vless', bad)
                targets[tag] = 'native'
    for position, rule in enumerate(rules):
        scope, target = rule.get('inboundTag', []), rule.get('outboundTag')
        need(scope == [] or strings(scope), bad)
        label = rule.get('ruleTag', '')
        need(type(label) is str, bad)
        if label.startswith(FOLLOW_RELAY_ACCOUNT_RULE):
            need(accounts and not policy, bad)
            if first_account is None:
                first_account = position
            account_rules.append(rule)
        elif label.startswith(('rebuild-policy-portal-', 'rebuild-policy-transit-')):
            need(not policy, bad)
            portal.append(rule)
            kept.append(rule)
        elif scope == [ppp] and target == hop:
            need(set(rule) == plain and rule['type'] == 'field', bad)
            handoff += 1
        elif scope in ([ppp], [socks]) and target == block:
            guards[scope[0]].append(follow_relay_guard(rule, scope[0]))
            if scope == [socks]:
                socks_guards.append(rule)
        elif label.startswith('rebuild-policy-'):
            if first_shared is None:
                first_shared = position
            selector = re.fullmatch(r'rebuild-policy-geo-\d+-(ip|domain)', label)
            keys = plain | {'ruleTag'}
            if selector:
                keys.add(selector[1])
                need(strings(rule.get(selector[1])), bad)
            need((selector or label == 'rebuild-policy-default') and label not in policy and set(rule) == keys
                 and rule['type'] == 'field' and len(scope) > 1 and scope[-1] == socks and len(set(scope)) == len(scope)
                 and set(scope[:-1]) <= subscribers | transit and targets.get(target) in ('blackhole', 'vless', 'vmess', 'native'), bad)
            policy[label] = scope[:-1]
            kept.append({**rule, 'inboundTag': scope[:-1]})
        elif socks in scope:
            # The only unlabelled shared rules are subscriber ACLs targeting
            # the original blackhole. Do not strip from API or tunnel rules.
            need(len(scope) > 1 and scope[-1] == socks and set(scope[:-1]) <= subscribers
                 and set(rule) <= plain | {'ip', 'domain', 'ruleTag'} and rule.get('type') == 'field'
                 and all(strings(rule[k]) for k in ('ip', 'domain') if k in rule)
                 and len(set(scope)) == len(scope) and targets.get(target) == 'blackhole', bad)
            deny_rules.append(rule)
            kept.append({**rule, 'inboundTag': scope[:-1]})
        else:
            kept.append(rule)
    need(handoff == 1 and guards[ppp] == guards[socks] and [key for key, _ in guards[ppp]] in (['ip'], ['domain', 'ip'])
         and 'rebuild-policy-default' in policy and all(v == policy['rebuild-policy-default'] for v in policy.values()), bad)
    if accounts:
        need(first_account is not None and first_shared == first_account + len(account_rules), bad)
        validate_account_rules([row['tag'] for row in accounts], account_rules, socks_guards, deny_rules, targets)
    if portal:
        # Match the install suffix after removing the appended PPP handoff.
        need(list(policy)[-1] == 'rebuild-policy-default'
             and [rule.get('ruleTag') for rule in kept[-len(policy):]] == list(policy), bad)
        validate_portal_rules(current, portal, policy['rebuild-policy-default'], targets)
    current['routing']['rules'] = kept
    # Also catch reserved tag references outside the routing rules, e.g.
    # dialerProxy, native reverse tags, or other inbounds with a PPP tag.
    need(not follow_relay_refs(current) and not any(k in current for k in ('observatory', 'burstObservatory'))
         and not current['routing'].get('balancers'), bad)
    candidate = (json.dumps(current, allow_nan=False, separators=(',', ':')) + '\n').encode()
    need(len(candidate) <= MAX_FILE, bad)
    return {'main': {**main, 'data': b64(candidate)}}, port, X, account_ports


def invert_installed_split(main, side, node_id, tproxy, backup):
    # This is deliberately not a structural inverse for a changed split pair.
    # The caller has already proved both installed file and service generations.
    # Check that the exact original bytes undo only the split composer's delta,
    # including its changes to the pre-existing SOCKS listener and DNS strategy.
    bad = 'CANDIDATE_INVALID'
    orig_main, orig_side = (unique_profile(backup['before']['files']['main']), unique_profile(backup['before']['bridge']))
    ppp, socks, hop, block = ('relay-l2tp-' + node_id, FOLLOW_RELAY_SOCKS, FOLLOW_RELAY_HOP, FOLLOW_RELAY_BLOCK)
    need(not follow_relay_refs(orig_main) and not follow_relay_refs(orig_side, shared=True)
         and not orig_side.get('api') and not side.get('api'), bad)
    listeners = [i for i in orig_side['inbounds'] if i.get('tag') == socks]
    need(len(listeners) == 1, bad)
    listener = listeners[0]
    port = listener.get('port')
    need(type(port) is int and 1 <= port <= 65535 and port not in (tproxy, 500, 4500, 1701)
         and listener.get('listen') == '127.0.0.1' and listener.get('protocol') == 'socks'
         and all(listener['settings'].get(k) == v for k, v in (('auth', 'noauth'), ('ip', '127.0.0.1')))
         and listener['settings'].get('udp') is True, bad)
    need(not follow_relay_port_conflict(orig_main['inbounds'] + [i for i in orig_side['inbounds'] if i is not listener],
                                       (port, tproxy)), bad)
    need(encode(main['inbounds']) == encode(orig_main['inbounds'] + [follow_relay_tproxy(ppp, tproxy)]), bad)
    main['inbounds'].pop()
    sniffing = dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=True)
    need(encode(side['inbounds']) == encode([{**i, 'sniffing': sniffing} if i is listener else i
                                            for i in orig_side['inbounds']]), bad)
    side['inbounds'] = orig_side['inbounds']
    need(side['routing'].pop('domainStrategy', None) == 'IPOnDemand', bad)
    if 'domainStrategy' in orig_side['routing']:
        side['routing']['domainStrategy'] = orig_side['routing']['domainStrategy']
    handoff_rule = dict(type='field', inboundTag=[ppp], outboundTag=hop)
    guards = []
    for cfg, scope, additions in ((main, ppp, [follow_relay_hop(port)]), (side, socks, [])):
        owned = [dict(tag=block, protocol='blackhole'), *additions]
        need(encode(cfg['outbounds'][-len(owned):]) == encode(owned), bad)
        del cfg['outbounds'][-len(owned):]
        rules = cfg['routing']['rules']
        if cfg is main:
            need(rules.count(handoff_rule) == 1, bad)
            rules.remove(handoff_rule)
        scoped, kept = [], []
        for rule in rules:
            guard = follow_relay_guard(rule, scope)
            if guard is None:
                kept.append(rule)
            else:
                scoped.append(guard)
        guards.append(scoped)
        cfg['routing']['rules'] = kept
    need(guards[0] == guards[1] and [k for k, _ in guards[0]] in (['ip'], ['domain', 'ip'])
         and encode(main) == encode(orig_main) and encode(side) == encode(orig_side), bad)
    return port


def remove_generation(path):
    try:
        st = os.lstat(path)
        return [st.st_dev, st.st_ino, st.st_ctime_ns]
    except FileNotFoundError:
        return None


REMOVE_STOCK_DEPS = {'-.mount', 'system.slice', 'sysinit.target', 'basic.target', 'network.target',
                     'network-online.target', 'nss-lookup.target'}


def removal_dependencies(units, installed):
    # No start/stop propagation to an unrelated unit, including current BRIDGE.
    forward = {X: set(), IKE: set(), NET_UNIT: {X}, XL: {NET_UNIT, IKE}}
    reverse = {X: {NET_UNIT}, IKE: {XL}, NET_UNIT: {XL}, XL: set()}
    for name in units.keys() & forward.keys():
        info = units[name]
        if not installed and name == NET_UNIT and info['LoadState'] == 'not-found':
            continue
        permitted = reverse[name] if installed else set()
        deps = REMOVE_STOCK_DEPS | (forward[name] if installed else set())
        need(all(set(info[k].split()) <= permitted for k in ('RequiredBy', 'BoundBy', 'ConsistsOf', 'PropagatesStopTo'))
             and all(set(info[k].split()) <= {'shutdown.target'} for k in ('Conflicts', 'ConflictedBy'))
             and all(set(info[k].split()) <= deps for k in ('Requires', 'Wants', 'BindsTo', 'Upholds')), 'ROLLBACK_DRIFT')


def removal_native(info, name, before, installed):
    original = before['units'][name]
    boot_added = name == XL and before.get('installBoot') and installed
    return (native_vpn(info, name) and info['FragmentPath'] == original['FragmentPath']
            and info['UnitFileState'] == ('enabled' if boot_added else original['UnitFileState'])
            and info['DropInPaths'] == (DROP if name == XL and installed else original['DropInPaths'])
            and info.get('Group') in ('', 'root') and not info.get('ExecStopPost')
            and (not info.get('ExecStop') or (name == IKE and re.fullmatch(
                 r'\{ path=/usr/sbin/ipsec ; argv\[\]=/usr/sbin/ipsec stop ; [^{}]*\}', info['ExecStop']))))


def removal_profiles(main, side, node_id, tproxy, backup, units, main_generation, side_generation):
    current = unique_profile(main)
    bridge = unique_profile(side) if side is not None else None
    # Current MAIN owns the handoff after canonical Apply, even with a split
    # install receipt. Do not use that receipt to restore BRIDGE in this case.
    if any(i.get('tag') == FOLLOW_RELAY_SOCKS for i in current['inbounds']):
        profiles, port, owner, account_ports = subtract_follow_relay(main, current, bridge, node_id, tproxy)
        # Stock removal does not own an account-map layout.
        need(not account_ports, 'CANDIDATE_INVALID')
        if (backup.get('currentApply') is None and main_generation == backup['runtime']['files']['main']
                and after_match(main, backup['after']['main'])):
            # The subtraction edits current in place. Only when it is exactly
            # the saved preimage modulo JSON serialization, reuse those bytes
            # (not its metadata) to preserve the panel's exact Apply digest.
            original = backup['before']['files']['main']
            try:
                preimage = unique_profile(original)
            except (Refusal, ValueError, KeyError, TypeError):
                pass  # An ambiguous preimage cannot prove byte reuse.
            else:
                if encode(current) == encode(preimage):
                    profiles['main']['data'] = original['data']
        return profiles, port, owner

    after, runtime = backup['after'], backup['runtime']
    if side is None:
        raise Refusal('ROLLBACK_DRIFT')
    need('bridge' in after and len(runtime['invocations']) == 5
         and after_match(main, after['main']) and after_match(side, after['bridge'])
         and main_generation == runtime['files']['main'] and side_generation == runtime['files']['bridge']
         and units[B]['User'] == 'nobody' and units[B]['UnitFileState'] == 'enabled', 'ROLLBACK_DRIFT')
    check_runtime_unit_epoch(runtime, X, units[X])
    check_runtime_unit_epoch(runtime, B, units[B])
    need(units[X]['InvocationID'] == runtime['invocations'][0]
         and units[B]['InvocationID'] == runtime['invocations'][4], 'ROLLBACK_DRIFT')
    port = invert_installed_split(current, bridge, node_id, tproxy, backup)
    original = backup['before']
    return {'main': {**main, 'data': original['files']['main']['data']},
            'bridge': {**side, 'data': original['bridge']['data']}}, port, B


def stock_network_units(d, sidecar, token, nft_sha):
    for legacy, kind in ((True, 'requires'), (False, 'wants')):
        yield kind, entry(network_unit(d, sidecar, legacy=legacy), 0o644)
    for pre_1653 in (False, True):
        yield 'pinned', entry(network_unit(d, sidecar, backup_id=token, nft_sha256=nft_sha, pre_1653=pre_1653), 0o644)


def match_stock_network(record, d, sidecar, token, nft_sha, *, manifest=False):
    for kind, expected in stock_network_units(d, sidecar, token, nft_sha):
        if manifest:
            pin = {**expected, 'data': digest(raw(expected))}
            matches = encode(pin) == encode(record)
        else:
            matches = expected == record
        if matches:
            return kind, expected
    raise Refusal('ROLLBACK_DRIFT')


def network_kind(record, d, sidecar, token, nft_sha, *, manifest=False):
    kind, _ = match_stock_network(record, d, sidecar, token, nft_sha, manifest=manifest)
    return kind


def pinned_network_manifest(d, token, backup):
    after = backup['after']
    return network_kind(after['net'], d, 'bridge' in after, token, after['nft']['data'], manifest=True) == 'pinned'


def network_loaded_starts(info, record):
    commands = [line.removeprefix('ExecStart=') for line in raw(record).decode().splitlines()
                if line.startswith('ExecStart=')]
    text = info.get('ExecStart', '')
    loaded = re.findall(r'\{ path=([^ ;{}]+) ; argv\[\]=([^{}]+?) ; ignore_errors=no ;[^{}]*\}', text)
    if not commands or len(loaded) != len(commands) or not re.fullmatch(r'\{[^{}]+\}(?: \{[^{}]+\})*', text):
        return False
    for (path, value), line in zip(loaded, commands):
        argv = shlex.split(line)
        if path != argv[0]:
            return False
        # Native systemctl show joins argv literally. Also admit an equivalent
        # shell-quoted presentation without discarding Python's literal quotes.
        if value != ' '.join(argv):
            try:
                if shlex.split(value) != argv:
                    return False
            except ValueError:
                return False
    return True


def network_unit_loaded(net, legacy, record=None):
    pre = net.get('ExecStartPre', '')
    return (net['LoadState'] == 'loaded' and net['FragmentPath'] == NET and not net['DropInPaths']
            and net['UnitFileState'] == 'static' and net['NeedDaemonReload'] == 'no'
            and no_hooks({**net, 'ExecStartPre': ''})
            and not any(net.get(k) for k in ('Environment', 'EnvironmentFiles', 'ExecCondition', 'ExecReload'))
            and net.get('User') in ('', 'root') and net.get('Group') in ('', 'root') and net.get('Type') == 'oneshot'
            and net['MainPID'] == '0' and X in net['After'].split()
            and (X in net['Requires'].split()) == legacy and (X in net['Wants'].split()) != legacy
            and not any(net.get(k) for k in ('BindsTo', 'PartOf', 'Upholds'))
            and (record is None or network_loaded_starts(net, record))
            and (not pre if legacy else re.fullmatch(
                r'\{ path=/usr/bin/systemctl ; argv\[\]=' + re.escape(NETWORK_START_CHECK)
                + r' ; ignore_errors=no ;[^{}]*\}', pre)))


def removal_units(units, before, runtime, restart_bridge, legacy, net_record=None):
    bad = 'ROLLBACK_DRIFT'
    x, xl, ike, net = (units[name] for name in (X, XL, IKE, NET_UNIT))
    need(x['FragmentPath'] == before['units'][X]['FragmentPath'] and working(x)
         and xray_accounts_match(x, before['units'][X])
         and xray_accounts_match(units[B], before['units'][B]), bad)
    need(network_unit_loaded(net, legacy, net_record), bad)
    for name, info, sub in zip((XL, IKE, NET_UNIT), (xl, ike, net), ('running', 'running', 'exited')):
        if name != NET_UNIT:
            need(removal_native(info, name, before, installed=True), bad)
        if info['ActiveState'] == 'active':
            need(info['SubState'] == sub and (name == NET_UNIT or working(info)), bad)
            check_runtime_unit_epoch(runtime, name, info)
        else:
            # Apply restarts MAIN. systemd can stop its dependents or fail to
            # restart the oneshot (which attempts to add existing policy).
            # Accept only a quiescent service here; the kernel policy still
            # has to match the original installed receipt below.
            need(x['InvocationID'] != runtime['invocations'][0] and info['MainPID'] == '0'
                 and (info['ActiveState'], info['SubState']) in (('inactive', 'dead'), ('failed', 'failed')), bad)
    need(set(xl['Requires'].split()) >= {NET_UNIT, IKE} and set(xl['After'].split()) >= {NET_UNIT, IKE}, bad)
    removal_dependencies(units, installed=True)
    if restart_bridge:
        info = units[B]
        need(all(not info[k] for k in ('RequiredBy', 'BoundBy', 'ConsistsOf', 'PropagatesStopTo'))
             and all(set(info[k].split()) <= {'shutdown.target'} for k in ('Conflicts', 'ConflictedBy'))
             and all(set(info[k].split()) <= REMOVE_STOCK_DEPS for k in ('Requires', 'Wants', 'BindsTo', 'Upholds')), bad)


def removal_boot(before, backup, runtime):
    check_prepared_native(before)
    receipt = backup.get('bootEnrollment')
    if before['units'][XL]['UnitFileState'] == 'disabled':
        target = before['units'][XL]['FragmentPath']
        need(before.get('installBoot') is True and target == SYSTEM + '/' + XL
             and type(receipt) is list and len(receipt) == 4 and receipt[0] == target
             and runtime.get('bootEnrollment') == receipt and boot_link() == receipt, 'ROLLBACK_DRIFT')
        return receipt
    need(before['units'][XL]['UnitFileState'] == 'enabled' and not before.get('installBoot')
         and receipt is None and runtime.get('bootEnrollment') is None, 'ROLLBACK_DRIFT')
    return None


def rollback_quiescent(info):
    return (info['ActiveState'], info['SubState'], info['MainPID']) == ('inactive', 'dead', '0')


def removal_vpn_runtime(rows, units):
    vpn_stop_checks(rows, units, require_xl_listener=True)


def applying_vpn_ownership(rows, units):
    # The caller already matched the persisted start receipt. An active XL
    # invocation still needs a proven PID; it need not have bound UDP/1701.
    xl = units[XL]
    need(xl['ActiveState'] != 'active' or working(xl), 'RUNTIME_UNPROVED')
    vpn_stop_checks(rows, units, require_xl_listener=False)


def vpn_listener_ownership(rows, units, *, require_xl_listener):
    xl, ike = units[XL], units[IKE]
    lns_active, ike_active = (info['ActiveState'] == 'active' for info in (xl, ike))
    lns_rows = [(p, owners) for p, _, n, owners in rows if n == 1701]
    ike_rows = [(p, n, owners) for p, _, n, owners in rows if n in (500, 4500)]
    lns_ready = bool(lns_rows) == lns_active or (not require_xl_listener and not lns_rows)
    need(lns_ready and all(p == 'udp' and owners == [xl['MainPID']] for p, owners in lns_rows)
         and {n for _, n, _ in ike_rows} == ({500, 4500} if ike_active else set())
         and all(p == 'udp' and owners and all(in_cgroup(pid, ike) for pid in owners) for p, _, owners in ike_rows),
         'RUNTIME_UNPROVED')


def vpn_stop_checks(rows, units, *, require_xl_listener):
    vpn_listener_ownership(rows, units, require_xl_listener=require_xl_listener)
    ike_active = units[IKE]['ActiveState'] == 'active'
    need(vpn_empty(allow_socket_policies=ike_active), 'ROLLBACK_DRIFT')
    if ike_active:
        # Don't stop a foreign connection or an in-flight negotiation.
        status = command('/usr/sbin/ipsec', 'statusall')
        match = re.search(rb'^Connections:[ \t]*\n(.*?)^Security Associations \(0 up, 0 connecting\):\s*(?:none\s*)?\Z',
                          status, re.M | re.S)
        need(match is not None and set(re.findall(rb'^\s*([^\s:]+):', match[1], re.M)) == {b'celerity-l2tp'},
             'ROLLBACK_DRIFT')


def removal_sockets(rows, units, d, handoff, handoff_unit):
    tproxy = d['tproxyPort']
    need(handoff != tproxy and sorted((p, owners) for p, _, n, owners in rows if n == tproxy)
         == [(p, [units[X]['MainPID']]) for p in ('tcp', 'udp')], 'RUNTIME_UNPROVED')
    verify_socks_handoff(rows, handoff, units[handoff_unit]['MainPID'])
    return {tproxy, 500, 4500, 1701} | ({handoff} if handoff_unit == X else set())


def removal_xray_sockets(rows, pid):
    need(all(owners == [pid] for _, _, _, owners in rows if pid in owners), 'RUNTIME_UNPROVED')
    return owned_sockets(rows, pid)


def removal_udp_endpoints(profile):
    # Read the admitted post-Remove profile, not a port range or the current
    # socket inventory. TPROXY and the handoff are checked separately.
    bad = 'CANDIDATE_INVALID'

    def fields(obj):
        # unique_profile has already rejected case-folded duplicate keys.
        need(type(obj) is dict, bad)
        return {k.casefold(): v for k, v in obj.items()}

    def string_list(value):
        if type(value) is str:
            return value.split(',')
        need(type(value) is list and all(type(v) is str for v in value), bad)
        return value

    config = unique_profile(profile)
    need(not fields(config).get('transport'), bad)
    endpoints = set()
    for row in config['inbounds']:
        inbound = fields(row)
        stream = fields(inbound.get('streamsettings', {}))
        transport = stream.get('network', 'tcp')
        need(stream.get('method') is None and type(transport) is str, bad)
        transport = transport.lower()
        if transport in ('xhttp', 'splithttp'):
            # Xray's splithttp listener uses UDP for TLS ALPN ["h3"].
            # Do not project an unreviewed transport as TCP-only.
            security = stream.get('security', 'none')
            need(type(security) is str and security.lower() in ('', 'none', 'reality', 'tls'), bad)
            if security.lower() == 'tls':
                alpn = string_list(fields(stream.get('tlssettings', {})).get('alpn', []))
                need('h3' not in alpn, bad)
        else:
            need(transport in ('tcp', 'raw', 'ws', 'websocket', 'grpc', 'httpupgrade'), bad)

        protocol = inbound.get('protocol')
        if protocol == 'vless':
            continue  # proxied UDP over a stream does not imply a UDP bind
        settings = fields(inbound.get('settings', {}))
        if protocol == 'socks':
            # UDP ASSOCIATE is a fixed bind in older cores but per-session
            # in newer cores. Only the separately guarded handoff is supported.
            need(settings.get('udp', False) is False, bad)
            continue
        need(protocol == 'dokodemo-door', bad)
        # DokodemoConfig.Network overrides AllowedNetwork; nil defaults to TCP.
        networks = settings.get('network')
        if networks is None:
            networks = settings.get('allowednetwork')
        networks = ['tcp'] if networks is None else [v.lower() for v in string_list(networks)]
        need(networks and set(networks) <= {'tcp', 'udp'}, bad)
        if 'udp' in networks:
            port, listen = inbound.get('port'), inbound.get('listen', '0.0.0.0')
            need(type(port) is int and 1 <= port <= 65535 and type(listen) is str and '%' not in listen, bad)
            try:
                address = ipaddress.ip_address(listen)
            except ValueError:
                raise Refusal(bad) from None
            endpoint = (str(address) if address.version == 4 else f'[{address}]', port)
            need(endpoint not in endpoints, bad)
            endpoints.add(endpoint)
    return endpoints


def removal_main_sockets(rows, pid, reserved, udp_endpoints):
    # ss -lu reports unconnected outbound sockets too. Their tuples can
    # change between preview, restart and readback; keep only proved binds.
    tcp = [row for row in removal_xray_sockets(rows, pid) if row[0] == 'tcp' and row[2] not in reserved]
    need(all(port not in reserved for _, port in udp_endpoints), 'RUNTIME_UNPROVED')
    seen, udp = set(), []
    for proto, address, port, owners in rows:
        if proto != 'udp':
            continue
        matches = [(address, port)] if address != '*' else [('0.0.0.0', port), ('[::]', port)]
        matches = udp_endpoints.intersection(matches)
        if matches:
            need(len(matches) == 1 and not seen.intersection(matches) and owners == [pid], 'RUNTIME_UNPROVED')
            seen.update(matches)
            udp.append([proto, address, port])
    need(seen == udp_endpoints, 'RUNTIME_UNPROVED')
    return sorted(tcp + udp)


def removal_intent_matches(path, expected):
    return directory_absent(path) if expected is None else read(path, 128) == expected


RUNTIME_REATTEST_REQUIRED = 'RUNTIME_REATTEST_REQUIRED'
RUNTIME_FOREIGN_CHANGE = 'RUNTIME_FOREIGN_CHANGE'
RUNTIME_EPOCH_READS = ('session-count', 'retirement-count', 'inspect-chap', 'check-chap', 'read-chap-generation', 'prepare-remove',
                       'check-apply-network', 'verify-apply-network')
REATTEST_ENTERED = False
RUNTIME_UNITS = (X, XL, IKE, NET_UNIT, B)
BOOT_ID_PATTERN = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'


def installed_boot(backup):
    # c83c995 receipts predate the separate installed runtime boot pin.
    return backup['runtime'].get('boot', backup['before']['boot'])


def check_runtime_boot(backup):
    current, recorded = boot(), installed_boot(backup)
    need(type(recorded) is str and bool(recorded) and bool(current), 'ROLLBACK_DRIFT')
    if current != recorded:
        need(re.fullmatch(BOOT_ID_PATTERN, current) and re.fullmatch(BOOT_ID_PATTERN, recorded), 'ROLLBACK_DRIFT')
        raise Refusal(RUNTIME_REATTEST_REQUIRED)
    return current


def check_runtime_unit_epoch(runtime, name, info):
    # Compare positive generations only. Inactivity/failure was never proof
    # of a replacement, and some Apply layouts deliberately leave units idle.
    i = RUNTIME_UNITS.index(name)
    if info.get('ActiveState') != 'active':
        return
    invocation, recorded = info.get('InvocationID', ''), runtime['invocations'][i]
    need(invocation and invocation.strip('0') and recorded and recorded.strip('0'), 'ROLLBACK_DRIFT')
    if invocation != recorded:
        need(all(re.fullmatch(r'[a-f0-9]{32}', inv) for inv in (invocation, recorded)), 'ROLLBACK_DRIFT')
        raise Refusal(RUNTIME_REATTEST_REQUIRED)
    if 'pids' in runtime:
        pid = info.get('MainPID', '')
        need(re.fullmatch(r'0' if name == NET_UNIT else r'[1-9][0-9]*', pid), 'ROLLBACK_DRIFT')
        need(pid == runtime['pids'][i], RUNTIME_REATTEST_REQUIRED)


def owned_installation(request, *, remove_intent=None, reattest=False, pending_apply=False):
    bad = 'ROLLBACK_DRIFT'
    token = request['backupId']
    path, manifest, backup = read_manifest(token)
    need((installed_phase(backup['phase']) or pending_apply and backup['phase'] == APPLY_PROFILES_PHASE)
         and backup['machineId'] == request['machineId']
         and backup['backupId'] == token and encode(backup['network']) == encode(request['network']), bad)
    intent = os.path.join(os.path.dirname(path), 'remove-attempt.json')
    need(removal_intent_matches(intent, remove_intent), bad)
    if not reattest:
        check_runtime_boot(backup)
    return path, manifest, backup, intent


def reattest_process(pid, info):
    need(in_cgroup(pid, info), RUNTIME_FOREIGN_CHANGE)
    with open('/proc/' + pid + '/stat', 'rb') as task:
        data = task.read(4097)
    prefix, separated, fields = data.rpartition(b') ')
    need(separated and prefix.startswith(pid.encode() + b' (') and len(data) <= 4096, RUNTIME_FOREIGN_CHANGE)
    state = fields.split()
    need(len(state) > 19 and state[0] not in (b'Z', b'X', b'x') and state[19].isdigit(), RUNTIME_FOREIGN_CHANGE)
    return int(state[19])


def reattest_files(backup):
    bad = RUNTIME_FOREIGN_CHANGE
    after, generations = backup['after'], backup['runtime']['files']
    paths = operation_files(after)
    need(set(paths) == set(after) == set(generations), bad)
    applied = backup.get('currentApply')
    if applied is not None:
        paths['bridge'] = BRIDGE
    records = {}
    for key, path in paths.items():
        generation = remove_generation(path)
        record = read(path)
        if key == 'nft' and 'accountMapPorts' in backup:
            _ACCOUNT_MAP['map_settled'](backup)
            account_policy(backup['network'], backup['backupId'], backup, (record, generation))
            need(remove_generation(path) == generation, bad)
            records[key] = record
            continue
        if applied is not None and key in ('main', 'bridge'):
            expected = applied['files'][key]
        else:
            expected = backup.get('currentChap', [after[key], generations[key]]) if key == 'chap' else [after[key], generations[key]]
        need(encode(file_pin(record, generation)) == encode(expected) and remove_generation(path) == generation, bad)
        records[key] = record
    return records


def reattest_account_policy(backup, record=None):
    d, token = backup['network'], backup['backupId']
    nft = apply_profile_read(NFT_FILE)
    need(record is None or nft[0] == record, RUNTIME_FOREIGN_CHANGE)
    ports, rows = account_policy(d, token, backup, nft)
    account_policy_live(d, token, ports, rows)
    need(apply_profile_read(NFT_FILE) == nft, RUNTIME_FOREIGN_CHANGE)
    return file_pin(*nft)


def checked_installed_policy(backup, kind, *, removing=False, exact_flags=False):
    d, token = backup['network'], backup['backupId']
    def current():
        return network_projection(d, token, removing=removing, exact_flags=exact_flags, pinned=kind == 'pinned')
    live = current()
    need(live['nft'] is not None and live['rule'] is True and live['route'] is True, 'ROLLBACK_DRIFT')
    if live['nft'] != backup['runtime']['nft']:
        # Older receipts hash nft JSON including boot-local handles. The opaque
        # hash cannot be normalized retrospectively. Prove the immutable input
        # and every live rule against the same known template instead. Retain
        # the new raw observation for this Remove's strict same-boot checks.
        need(kind in ('wants', 'requires') and boot() != backup['before']['boot'] and
             backup['after']['nft']['data'] == digest(managed_nft_bytes(d, token)), 'ROLLBACK_DRIFT')
        semantic = pinned_network_projection(d, token, removing)
        need(semantic['nft'] is not None and semantic['rule'] is True and semantic['route'] is True
             and current() == live, 'ROLLBACK_DRIFT')
    return live


def reattest_sample(request, backup, *, observe_main_tcp=None, observe_pinned_policy=None):
    bad = RUNTIME_FOREIGN_CHANGE
    d, token = request['network'], request['backupId']
    epoch = boot()
    need(re.fullmatch(BOOT_ID_PATTERN, epoch), bad)
    before, runtime = runtime_before(backup), backup['runtime']
    after = backup['after']
    records = reattest_files(backup)
    need(nft_marker(raw(records['nft']), token), bad)
    removal_boot(before, backup, runtime)
    check_module_boot_owner(module_boot_owner(backup))
    check_swan_profile(backup, records.get('swan'), bad)
    need(ike_include_matches(records['starter'], [os.path.basename(NAMES['ike'])], check_tree=True), bad)
    need(all(read(name, 262144) == value for name, value in before['globalFiles'].items()), bad)

    no_jobs(UNITS)
    applied = backup.get('currentApply')
    sidecar = applied['bridgeActive'] if applied is not None else 'bridge' in after
    names = RUNTIME_UNITS if sidecar else RUNTIME_UNITS[:-1]
    need(re.fullmatch(BOOT_ID_PATTERN, installed_boot(backup)) and type(runtime['invocations']) is list
         and (len(runtime['invocations']) in (4, 5) if applied is not None else len(runtime['invocations']) == len(names))
         and all(re.fullmatch(r'[a-f0-9]{32}', inv) and inv != '0' * 32 for inv in runtime['invocations'])
         and ('pids' not in runtime and 'boot' not in runtime or type(runtime.get('pids')) is list and 'boot' in runtime
              and len(runtime['pids']) == len(runtime['invocations'])
              and all(re.fullmatch(r'0' if n == NET_UNIT else r'[1-9][0-9]*', p) for n, p in zip(RUNTIME_UNITS, runtime['pids']))), bad)
    infos = {name: unit(name) for name in names}
    old = before['units']
    x, xl, ike, net = (infos[name] for name in RUNTIME_UNITS[:-1])
    ports = backup.get('accountMapPorts', [])
    kind = 'mapped' if ports else network_kind(records['net'], d, 'bridge' in after, token, after['nft']['data'])
    if ports:
        need(applied is not None and records['net'] == entry(account_map_unit(d, 'bridge' in after, token, ports), 0o644)
             and account_guard_loaded(x, backup['accountGuard']), bad)
    need(network_unit_loaded(net, kind == 'requires', records['net']), bad)
    need(removal_native(xl, XL, before, installed=True) and removal_native(ike, IKE, before, installed=True)
         and set(xl['Requires'].split()) >= {NET_UNIT, IKE} and set(xl['After'].split()) >= {NET_UNIT, IKE}, bad)
    removal_dependencies(infos, installed=True)
    check_idle_bridge = not sidecar and any(k in old[B] for k in XRAY_ACCOUNT_FIELDS)
    b = infos[B] if sidecar else unit(B) if check_idle_bridge or applied is not None else None
    need(b is None or xray_accounts_match(b, old[B]), bad)
    if applied is not None:
        need(applied['nodeId'] == request['nodeId'] and apply_bridge_state(b, sidecar) == applied['bridgeUnit'], bad)
    for name in (X, B) if sidecar and applied is None else (X,):
        info = infos[name]
        enabled = 'enabled' if applied is not None else old[name].get('UnitFileState')
        dropins = (info.get('DropInPaths') or '').split()
        if ports and name == X:
            dropins.remove(account_guard_path())
        need(info.get('UnitFileState') == enabled and info.get('FragmentPath') == old[name].get('FragmentPath')
             and sorted(dropins) == sorted((old[name].get('DropInPaths') or '').split())
             and (xray_accounts_match(info, old[X]) if name == X else info.get('User') == 'nobody')
             and not any(info.get(key) for key in ('ExecCondition', 'PassEnvironment', 'UnsetEnvironment')), bad)
    need(all(info.get('ActiveState') == 'active' and info.get('SubState') == ('exited' if name == NET_UNIT else 'running')
             and re.fullmatch(r'[a-f0-9]{32}', info.get('InvocationID', '')) and info['InvocationID'] != '0' * 32
             and (name == NET_UNIT or working(info)) for name, info in infos.items()), bad)
    invocations = [infos[name]['InvocationID'] for name in names]
    pids = [infos[name]['MainPID'] for name in names]
    need(len(set(invocations)) == len(names) and len(set(pids)) == len(names)
         and all(re.fullmatch(r'0' if name == NET_UNIT else r'[1-9][0-9]*', pid) for name, pid in zip(names, pids)), bad)
    processes = {pid: reattest_process(pid, infos[name]) for name, pid in zip(names, pids) if name != NET_UNIT}

    rows = sock_rows()
    xpid = xray_argv(x)
    sockets = xray_users(records['main'], x, rows, before.get('transit') if applied is None else apply_transit(records['main']))
    if sidecar:
        xray_argv(infos[B], BRIDGE)
    if applied is None:
        need(set(map(tuple, before['sockets'])) <= set(map(tuple, sockets)), bad)
    else:
        tcp = apply_tcp_pin(rows, x, infos.get(B))
        if observe_main_tcp is None:
            need(tcp == applied['tcp'], bad)
        apply_udp_check(records, rows, x, infos.get(B), d['tproxyPort'])
    split = sidecar and applied is None
    handoff_pid = infos[B]['MainPID'] if split else xpid
    profile = unique_profile(records['main'])
    tproxy = [i for i in profile['inbounds'] if i.get('tag', '').startswith('relay-l2tp-')
              and not (ports and i['tag'].startswith('relay-l2tp-x-'))]
    # The c83c995 manifest did not store a separate panel node ID. Bind the
    # request to the node tag in the authenticated installed MAIN profile.
    need(len(tproxy) == 1 and tproxy[0]['tag'] == 'relay-l2tp-' + request['nodeId']
         and tproxy[0].get('port') == d['tproxyPort'], bad)
    owner_profile = unique_profile(records['bridge']) if split else profile
    handoff = [i for i in owner_profile['inbounds'] if i.get('tag') == FOLLOW_RELAY_SOCKS]
    need(len(handoff) == 1 and handoff[0].get('protocol') == 'socks' and handoff[0].get('listen') == '127.0.0.1', bad)
    port = handoff[0]['port']
    verify_socks_handoff(rows, port, handoff_pid)
    listeners = [(proto, address, owners) for proto, address, number, owners in rows if number == d['tproxyPort']]
    need({proto for proto, _, _ in listeners} == {'tcp', 'udp'}
         and all(address in ('0.0.0.0', '*', '[::]') and owners == [xpid] for _, address, owners in listeners), bad)
    if ports:
        account_map_listeners(d, ports, records['main'], records.get('bridge'))
        verify_account_tproxy_listeners(rows, xpid, ports, bad=bad)
        main_loaded_after_file(x, processes[xpid], applied['files']['main'][1])
    vpn_listener_ownership(rows, infos, require_xl_listener=True)
    for _, _, number, owners in rows:
        if number in (500, 4500):
            for pid in owners:
                processes[pid] = reattest_process(pid, ike)
    status = command('/usr/sbin/ipsec', 'statusall')
    connections = re.search(rb'^Connections:[ \t]*\n(.*?)^Security Associations ', status, re.M | re.S)
    need(connections is not None and connections[1].strip()
         and all(line.lstrip().startswith(b'celerity-l2tp:') for line in connections[1].splitlines() if line.strip()), bad)
    if observe_pinned_policy is not None:
        need(kind == 'pinned', bad)
        policy = observe_pinned_policy()
    else:
        policy = (reattest_account_policy(backup, records['nft']) if ports else
                  checked_installed_policy(backup, kind, exact_flags=True))
    no_jobs(UNITS)
    need(all(unit(name) == info for name, info in infos.items()) and epoch == boot(), bad)
    if check_idle_bridge or applied is not None:
        confirmed_bridge = unit(B)
        need(xray_accounts_match(confirmed_bridge, old[B])
             and (applied is None or apply_bridge_state(confirmed_bridge, sidecar) == applied['bridgeUnit']), bad)
        if applied is not None and observe_main_tcp is not None:
            need(confirmed_bridge == b, bad)
            if tcp != applied['tcp'] and not sidecar:
                # Inactivity alone does not account for an escaped BRIDGE process.
                need(all(owners for _, _, _, owners in rows), bad)
                for pid in {p for _, _, _, owners in rows for p in owners} - {xpid}:
                    need(os.readlink('/proc/' + pid + '/exe').removesuffix(' (deleted)') != XRAY, bad)
            observe_main_tcp(tcp, confirmed_bridge)
    return (dict(boot=epoch, invocations=invocations, pids=pids), infos, processes, connections[1], policy,
            sorted((proto, addr, number, owners) for proto, addr, number, owners in rows
                   if number in (port, d['tproxyPort'], 1701, 500, 4500) or number in ports))


SCOPED_AUTHORITY_READ = 'observe-ordinary-scoped-authority'
SCOPED_RUNTIME_COMPLETE = 'complete-ordinary-scoped-runtime'
SCOPED_RUNTIME_REFUSED = 'SCOPED_RUNTIME_OBSERVATION_REFUSED'


class ScopedRuntimeIO(Exception):
    pass


def scoped_preimage_metadata(request, pin):
    bad = 'ROLLBACK_DRIFT'
    need(type(pin) is dict and set(pin) == {'sha256', 'generation'} and
         type(pin['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}', pin['sha256']) and
         type(pin['generation']) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}',
                                                        pin['generation']), 'CANDIDATE_INVALID')
    generation = [int(leaf) for leaf in pin['generation'].split(':')]
    expected = manifest_path(request['backupId'])

    def sample():
        require_machine(request['machineId'])
        foreign_no_pending()
        package_no_pending()
        removal_owned_dirs()
        with directory(VAULT, private=True) as vault, directory(os.path.dirname(expected), private=True) as owner:
            dirs = [directory_pin(os.fstat(fd)) for fd in (vault, owner)]
            stamp = remove_generation(expected)
            path, manifest, backup, _ = owned_installation(request)
            need(path == expected and stamp is not None and manifest == entry(encode(backup)), bad)
            recovery_scan(os.path.dirname(path), lambda name: name != 'manifest.json', private=True)
            applied = backup['currentApply']
            need(set(applied) == {'nodeId', 'files', 'bridgeActive', 'bridgeUnit', 'tcp'} and
                 set(applied['files']) == {'main', 'bridge'} and type(applied['bridgeActive']) is bool and
                 applied['nodeId'] == request['nodeId'] and 'bridge' not in backup['after'] and
                 'applyPending' not in backup and 'accountMapPorts' not in backup, bad)
            record, incoming = applied['files']['main']
            mode, uid, gid = record['mode'], record.get('uid', 0), record['gid']
            need(set(record) in ({'data', 'mode', 'gid'}, {'data', 'mode', 'uid', 'gid'}) and
                 all(type(n) is int and 0 <= n < 2**32 for n in (mode, uid, gid)) and mode <= 0o777 and not mode & 0o022 and
                 record['data'] == pin['sha256'] and encode(incoming) == encode(generation), bad)
            need(remove_generation(path) == stamp and read(path, 2 * MAX_FILE) == manifest and
                 remove_generation(path) == stamp, bad)
        return dirs, stamp, digest(raw(manifest)), [mode, uid, gid]

    # The receipt may still pin the historical MAIN after the forward publish.
    # Read its exact predecessor only. The held inverse performs its own CAS.
    first = sample()
    need(first == sample() and time.monotonic() < DEADLINE, bad)
    return {'sha256': pin['sha256'], 'generation': pin['generation'], 'metadata': first[3]}


def scoped_settled_runtime(backup, observed):
    bad = 'ROLLBACK_DRIFT'
    runtime = backup['runtime']
    epoch, units, processes, *_ = observed
    need(('boot' in runtime) == ('pids' in runtime), bad)
    recorded_boot = runtime['boot'] if 'boot' in runtime else installed_boot(backup)
    need(epoch['boot'] == recorded_boot and epoch['invocations'][1:] == runtime['invocations'][1:], bad)
    if 'pids' in runtime:
        need(epoch['pids'][1:] == runtime['pids'][1:], bad)
        return runtime
    # A stock Install predates PID and boot pins. Preserve every non-MAIN
    # invocation, and prove the live MAIN loaded the exact published file.
    x = units[X]
    main_loaded_after_file(x, processes[x['MainPID']], backup['currentApply']['files']['main'][1])
    return {**runtime, 'boot': epoch['boot'], 'pids': epoch['pids']}


def observe_ordinary_scoped_authority(request, lock_fd=None):
    bad = 'ROLLBACK_DRIFT'
    fields = {'action', 'machineId', 'backupId', 'nodeId', 'network'}
    need(set(request) in (fields, fields | {'preimage'}, fields | {'settledLegacy'})
         and ('settledLegacy' not in request or request['settledLegacy'] is True)
         and all(type(request[key]) is str and re.fullmatch(pattern, request[key])
                 for key, pattern in (('machineId', r'[a-f0-9]{32}'), ('backupId', r'[a-f0-9]{32}'),
                                      ('nodeId', r'[a-f0-9]{24}'))), 'CANDIDATE_INVALID')
    routing(request['network'])
    if 'preimage' in request:
        return scoped_preimage_metadata(request, request['preimage'])

    # Ordinary MAIN may already hold the exclusive lock. Only the busy
    # reserve admission must exclude an unfinished legacy receipt writer.
    def sample(system):
        require_machine(request['machineId'])
        foreign_no_pending()
        package_no_pending()
        removal_owned_dirs()
        require_network_observers()
        need(ppp_device() is True and ppp_registered(), bad)
        token = request['backupId']
        with directory(VAULT, private=True) as vault, directory(os.path.dirname(manifest_path(token)), private=True) as owner:
            vault_pin = [directory_pin(os.fstat(fd)) for fd in (vault, owner)]
        expected_path = manifest_path(token)
        generation = remove_generation(expected_path)
        path, manifest, backup, _ = owned_installation(request)
        need(path == expected_path and generation is not None and manifest == entry(encode(backup)), bad)
        recovery_scan(os.path.dirname(path), lambda name: name != 'manifest.json', private=True)
        applied = backup['currentApply']
        need(set(applied) == {'nodeId', 'files', 'bridgeActive', 'bridgeUnit', 'tcp'}
             and set(applied['files']) == {'main', 'bridge'} and type(applied['bridgeActive']) is bool
             and applied['nodeId'] == request['nodeId'] and 'bridge' not in backup['after']
             and 'accountMapPorts' not in backup, bad)
        records = reattest_files(backup)
        kind = network_kind(records['net'], request['network'], False, token, backup['after']['nft']['data'])
        need(kind != 'requires', bad)
        observed = reattest_sample(request, backup)
        epoch, units, processes, connections, policy, listeners = observed
        x = units[X]
        need('boot' in backup['runtime'] or request.get('settledLegacy') is True, 'PREREQUISITE')
        runtime = scoped_settled_runtime(backup, observed)
        bridge = unit(B)
        need(apply_bridge_state(bridge, applied['bridgeActive']) == applied['bridgeUnit'], bad)
        bridge_tcp = apply_tcp_pin(sock_rows(), bridge)
        framework = (*(units[name]['FragmentPath'] for name in (X, XL, IKE)), *x['DropInPaths'].split())
        framework_files = {p: file_pin(*apply_profile_read(p)) for p in framework}
        binary = remove_generation(XRAY)
        need(binary is not None, bad)
        # MAIN's profile generation and current TCP projection were checked by
        # the stock sample. The held step may advance those receipt slots and
        # the MAIN process epoch. Preserve every other receipt slot, the
        # current framework, and the live independent DIRECT observations.
        stable = {**backup, 'currentApply': {k: v for k, v in applied.items() if k not in ('files', 'tcp')},
                  'runtime': {**runtime, 'invocations': runtime['invocations'][1:], 'pids': runtime['pids'][1:]}}
        stable['currentApply']['bridge'] = applied['files']['bridge']
        # ExecStart includes the per-invocation PID and start time. The stock
        # sample already proved the actual argv against the pinned framework.
        fixed_main_unit = {k: x[k] for k in ('FragmentPath', 'DropInPaths', 'User', 'Group', 'UnitFileState',
                                            'Type', 'ControlGroup', 'KillMode', 'PrivateNetwork')}
        filtered_units = {**units, B: bridge, X: fixed_main_unit}
        non_main = (filtered_units, {p: v for p, v in processes.items() if p != x['MainPID']},
                    [row for row in listeners if x['MainPID'] not in row[3]], bridge_tcp)
        stable_pin = digest(encode([stable, install_lock_identity(system), vault_pin, framework_files, binary,
                                    non_main, digest(connections), policy]))
        need(remove_generation(path) == generation and read(path, 2 * MAX_FILE) == manifest
             and remove_generation(path) == generation, bad)
        completion = None if 'boot' in backup['runtime'] else digest(encode({**backup, 'runtime': {**runtime, **epoch}}))
        return stable_pin, generation, digest(raw(manifest)), epoch['invocations'][0], processes[x['MainPID']], completion

    with (directory(SYSTEM) if lock_fd is None else contextlib.nullcontext(lock_fd)) as system:
        if lock_fd is None and request.get('settledLegacy') is True:
            fcntl.flock(system, fcntl.LOCK_SH | fcntl.LOCK_NB)
        first = sample(system)
        need(first == sample(system) and time.monotonic() < DEADLINE, bad)
    result = {'authority': first[0], 'receipt': first[2], 'generation': ':'.join(map(str, first[1]))}
    if first[5] is not None:
        result['completion'] = first[5]
    return result


def complete_scoped_runtime(request, lock_fd, opening):
    """Perform one stock receipt re-attestation while the caller owns SYSTEM."""
    bad = 'ROLLBACK_DRIFT'
    scope_request = {**request, 'action': SCOPED_AUTHORITY_READ, 'settledLegacy': True}
    need(observe_ordinary_scoped_authority(scope_request, lock_fd) == opening and 'completion' in opening, bad)
    path, record, backup, _ = owned_installation(scope_request)
    generation = remove_generation(path)
    need(generation is not None and ':'.join(map(str, generation)) == opening['generation']
         and digest(raw(record)) == opening['receipt'] and 'boot' not in backup['runtime'] and 'pids' not in backup['runtime'], bad)
    observed = reattest_sample(scope_request, backup)

    def confirm(first):
        need(first == observed and first == reattest_sample(scope_request, backup), bad)
        runtime = scoped_settled_runtime(backup, first)
        need(digest(encode({**backup, 'runtime': {**runtime, **first[0]}})) == opening['completion'], bad)

    reattest_runtime(scope_request, lock_fd, repair_witness=(record, generation, confirm), complete_legacy=True)
    closing = observe_ordinary_scoped_authority({k: v for k, v in scope_request.items() if k != 'settledLegacy'}, lock_fd)
    need(set(closing) == {'authority', 'receipt', 'generation'} and closing['authority'] == opening['authority']
         and closing['receipt'] == opening['completion'] and closing['generation'] != opening['generation'], bad)
    return closing


def reattest_runtime(request, lock_fd, *, repair_witness=None, complete_legacy=False):
    global REATTEST_ENTERED
    bad = RUNTIME_FOREIGN_CHANGE
    try:
        lock_id = install_lock_identity(lock_fd)
        manifest_generation = remove_generation(manifest_path(request['backupId']))
        path, record, backup, intent = owned_installation(request, reattest=True)
        confirm = None
        if repair_witness is not None:
            expected_record, expected_generation, confirm = repair_witness
            need((record, manifest_generation) == (expected_record, expected_generation), bad)
        require_network_observers()
        need(ppp_device() is True and ppp_registered(), bad)
        first = reattest_sample(request, backup)
        need(first == reattest_sample(request, backup), bad)
        epoch = first[0]
        require_machine(request['machineId'])
        reattest_files(backup)
        removal_boot(runtime_before(backup), backup, backup['runtime'])
        need(epoch['boot'] == boot() and install_lock_identity(lock_fd) == lock_id and directory_absent(intent)
             and manifest_generation is not None and read(path, 2 * MAX_FILE) == record
             and remove_generation(path) == manifest_generation, bad)
        need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
        if confirm is not None:
            confirm(first)
        runtime = backup['runtime']
        # Unless this confirmed scoped operation must complete the layout,
        # there is no publication for an already-attested legacy epoch. In particular
        # do not replace the original Install rollback witness for a no-op.
        if (complete_legacy and 'pids' not in runtime or
                (installed_boot(backup), runtime['invocations'], runtime.get('pids', epoch['pids'])) != (
                    epoch['boot'], epoch['invocations'], epoch['pids'])):
            replacement = entry(encode({**backup, 'runtime': {**runtime, **epoch}}))
            need(len(raw(replacement)) <= 2 * MAX_FILE, bad)
            REATTEST_ENTERED = True
            def mapped_boundary(*_):
                need(reattest_account_policy(backup) == first[4] and unit(X) == first[1][X]
                     and account_guard_loaded(first[1][X], backup['accountGuard'])
                     and boot() == epoch['boot'] and install_lock_identity(lock_fd) == lock_id, bad)

            # Refresh only runtime identity; never adopt a new table file pin.
            generation = write(path, record, replacement, generation=manifest_generation, witness=confirm is not None,
                               staged_check=(lambda *_: confirm(first)) if confirm is not None else
                               mapped_boundary if 'accountMapPorts' in backup else None)
            if confirm is not None:
                record, manifest_generation = replacement, generation
            need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
        if confirm is not None:
            confirm(first)
            need(manifest_generation is not None and read(path, 2 * MAX_FILE) == record
                 and remove_generation(path) == manifest_generation, bad)
    except (BlockingIOError, subprocess.TimeoutExpired):
        raise
    except (Refusal, OSError, ValueError, KeyError, TypeError, IndexError) as error:
        if REATTEST_ENTERED or str(error) in ('IDENTITY', 'IN_FLIGHT', OBSERVATION_REQUIRED, XRAY_BUSCTL_FAILED):
            raise
        raise Refusal(bad) from None
    return {'ok': True, 'backupId': request['backupId']}


RULE_REPAIR = 'repair-missing-rule'
RULE_REPAIR_REFUSED = 'RULE_REPAIR_REFUSED'
RULE_REPAIR_ENTERED = False


def rule_repair_policy(d, token):
    # Reuse the pinned NET predicate verbatim. On this writer's path also
    # demand quiet, unambiguous output and retain the protected live rows.
    observed = {}

    def unique(pairs):
        row = dict(pairs)
        need(len(row) == len(pairs), RULE_REPAIR_REFUSED)
        return row

    def invalid_constant(_):
        raise Refusal(RULE_REPAIR_REFUSED)

    def run(*args):
        data = command(*args, quiet=True, refusal=RULE_REPAIR_REFUSED)
        rows = json.loads(data, object_pairs_hook=unique, parse_constant=invalid_constant)
        if args[0] == '/usr/sbin/ip':
            kind = args[4]
            need(type(rows) is list and all(type(row) is dict for row in rows), RULE_REPAIR_REFUSED)
            if kind == 'route':
                need(all(type(row.get('dst')) is str and row['dst'] for row in rows), RULE_REPAIR_REFUSED)
                rows = [row for row in rows if str(row.get('table', '')).lstrip('0') == str(d['routeTable'])]
            for row in rows:
                protocol = row.get('protocol', 0)
                need((type(protocol) is int and 0 <= protocol <= 255) or
                     (type(protocol) is str and re.fullmatch(r'[0-9]{1,3}', protocol) and int(protocol) <= 255),
                     RULE_REPAIR_REFUSED)
            observed[kind] = [row for row in rows if row.get('priority') != PRIORITY] if kind == 'rule' else rows
        elif 'table' in args:
            observed['nft'] = rows
        return data

    path = network_witness_path(token)
    need(network_witness_absent(path), RULE_REPAIR_REFUSED)
    policy = _NETWORK_POLICY['observe_policy'](run, d, token, TABLE, PRIORITY)
    need(network_witness_absent(path), RULE_REPAIR_REFUSED)
    return policy, encode(observed)


def repair_missing_rule(request):
    global RULE_REPAIR_ENTERED
    bad = RULE_REPAIR_REFUSED
    need(set(request) == {'action', 'machineId', 'backupId', 'nodeId'}
         and all(type(request[key]) is str and re.fullmatch(pattern, request[key])
                 for key, pattern in (('machineId', r'[a-f0-9]{32}'), ('backupId', r'[a-f0-9]{32}'),
                                      ('nodeId', r'[a-f0-9]{24}'))), bad)
    machine, token = request['machineId'], request['backupId']
    with directory(SYSTEM) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_machine(machine)
        lock = install_lock_identity(fd)
        owner = os.path.dirname(manifest_path(token))

        def vault_pins():
            with directory(VAULT, private=True) as root, directory(owner, private=True) as leaf:
                return [directory_pin(os.fstat(v)) for v in (root, leaf)]

        dirs = vault_pins()
        stamp = remove_generation(manifest_path(token))
        path, record, backup = read_manifest(token)
        d = routing(backup['network'])
        request = {**request, 'network': d}
        owned_path, owned_record, _, intent = owned_installation(request, reattest=True)
        journal = backup.get('foreignJournal')
        need(path == owned_path and stamp is not None and record == owned_record == entry(encode(backup))
             and not {'accountMapPorts', 'applyPending', 'networkUpgrade'}.intersection(backup)
             and ('foreignJournal' not in backup or journal.get('installSettled') is True
                  and not {'reloadPending', 'rollbackTail'}.intersection(journal))
             and pinned_network_manifest(d, token, backup)
             and backup['after']['nft']['data'] == digest(managed_nft_bytes(d, token)), bad)
        nft = backup['runtime']['nft']
        need(type(nft) is str and re.fullmatch(r'[a-f0-9]{64}', nft), bad)

        def boundary():
            require_machine(machine)
            foreign_no_pending()
            package_no_pending()
            removal_owned_dirs()
            recovery_scan(VAULT, lambda name: name.startswith('.direct-'), private=True)
            recovery_scan(owner, lambda name: name != 'manifest.json', private=True)
            reattest_files(backup)
            removal_boot(runtime_before(backup), backup, backup['runtime'])
            need(directory_absent(intent) and install_lock_identity(fd) == lock and vault_pins() == dirs
                 and remove_generation(path) == stamp and read(path, 2 * MAX_FILE) == record
                 and remove_generation(path) == stamp, bad)
            need(time.monotonic() < DEADLINE, 'IN_FLIGHT')

        def pre_policy():
            policy, witness = rule_repair_policy(d, token)
            need(policy == dict(nft=nft, rule=False, route=True), bad)
            return policy, witness

        def sample():
            require_network_observers()
            need(ppp_device() is True and ppp_registered(), bad)
            return reattest_sample(request, backup, observe_pinned_policy=pre_policy)

        boundary()
        first = sample()
        need(first == sample(), bad)
        boundary()
        need(first[0]['boot'] == boot() and first[4] == pre_policy(), bad)
        postimage = dict(nft=nft, rule=True, route=True)

        def confirm(observed):
            require_machine(machine)
            foreign_no_pending()
            package_no_pending()
            reattest_files(backup)
            removal_boot(runtime_before(backup), backup, backup['runtime'])
            no_jobs(UNITS)
            need(observed[:4] == first[:4] and observed[4] == postimage and observed[5:] == first[5:]
                 and networkd_protection_check(token) == protection
                 and rule_repair_policy(d, token) == (postimage, first[4][1])
                 and boot() == first[0]['boot'] and all(unit(name) == info for name, info in first[1].items())
                 and install_lock_identity(fd) == lock and vault_pins() == dirs, bad)

        # Validate precedence before the first possible write. A failure after
        # that boundary requires reconciliation of both the drop-in and rule.
        networkd_protection_check(token)
        RULE_REPAIR_ENTERED = True
        protection = ensure_networkd_protection(backup)
        boundary()
        need(networkd_protection_check(token) == protection and first[4] == pre_policy(), bad)
        need(command('/usr/sbin/ip', '-4', 'rule', 'add', 'priority', str(PRIORITY), 'from', d['clientCidr'],
                     'fwmark', str(d['fwmark']), 'table', str(d['routeTable']), quiet=True) == b'', bad)
        boundary()
        need(rule_repair_policy(d, token) == (postimage, first[4][1]), bad)
        need(reattest_runtime(request, fd, repair_witness=(record, stamp, confirm)) ==
             {'ok': True, 'backupId': token}, bad)
        need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return {'ok': True, 'backupId': token, 'repaired': True}


XRAY_BUSCTL_FAILED = 'XRAY_BUSCTL_FAILED'


def main_loaded_after_file(x, ticks, generation):
    # Bound proc birth from both the live clocks and systemd's timestamp at
    # launch. A later forward clock step must not make an old process new.
    try:
        stamp = command('/usr/bin/busctl', '--no-pager', 'get-property', 'org.freedesktop.systemd1',
                        '/org/freedesktop/systemd1/unit/xray_2eservice', 'org.freedesktop.systemd1.Service',
                        'ExecMainStartTimestamp', 'ExecMainStartTimestampMonotonic', refusal=XRAY_BUSCTL_FAILED)
    except BlockingIOError:
        raise
    except OSError:
        raise Refusal(XRAY_BUSCTL_FAILED) from None
    words = re.fullmatch(rb't ([1-9][0-9]{0,19})\nt ([1-9][0-9]{0,19})\n', stamp)
    hz = os.sysconf('SC_CLK_TCK')
    need(words is not None and hz > 0 and ticks > 0, 'RUNTIME_UNPROVED')
    now, mono, elapsed = time.time_ns(), time.monotonic_ns(), time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    start = ticks * 10**9 // hz
    lag = int(words[2]) * 1000 - (start - (elapsed - mono))
    need(0 <= lag < 10**9, 'RUNTIME_UNPROVED')
    born = min(now - elapsed + start, int(words[1]) * 1000 - lag)
    st = os.lstat('/proc/' + x['MainPID'] + '/root' + MAIN)
    need(stat.S_ISREG(st.st_mode) and [st.st_dev, st.st_ino, st.st_ctime_ns] == generation
         and 0 < st.st_ctime_ns <= born <= now
         and reattest_process(x['MainPID'], x) == ticks, 'RUNTIME_UNPROVED')


def reattest_main(request):
    global REATTEST_ENTERED
    bad = 'ROLLBACK_DRIFT'
    try:
        need(set(request) == {'action', 'machineId', 'backupId', 'nodeId', 'network', 'appliedMain'}
             and all(type(request[k]) is str and re.fullmatch(r'[a-f0-9]{%d}' % size, request[k])
                     for k, size in (('machineId', 32), ('backupId', 32), ('nodeId', 24), ('appliedMain', 64))), bad)
        routing(request['network'])
        machine, token = request['machineId'], request['backupId']
        with directory(SYSTEM) as lock_fd:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require_machine(machine)
            lock = install_lock_identity(lock_fd)
            owner = VAULT + '/' + token

            def vault_pins():
                with directory(VAULT, private=True) as root, directory(owner, private=True) as leaf:
                    return [directory_pin(os.fstat(fd)) for fd in (root, leaf)]

            dirs = vault_pins()
            generation = remove_generation(manifest_path(token))
            path, record, backup, _ = owned_installation(request, reattest=True)
            applied, runtime = backup['currentApply'], backup['runtime']
            journal = backup.get('foreignJournal')
            need(generation is not None and record == entry(encode(backup))
                 and not {'applyPending', 'networkUpgrade'}.intersection(backup)
                 and ('foreignJournal' not in backup or journal.get('installSettled') is True
                      and not {'reloadPending', 'rollbackTail'}.intersection(journal))
                 and set(applied) == {'nodeId', 'files', 'bridgeActive', 'bridgeUnit', 'tcp'}
                 and set(applied['files']) == {'main', 'bridge'} and type(applied['bridgeActive']) is bool
                 and re.fullmatch(r'[a-f0-9]{64}', applied['tcp'])
                 and type(runtime['pids']) is list and runtime['boot'] == boot(), bad)
            prior, old_generation = applied['files']['main']
            current = file_pin(*apply_profile_read(MAIN))
            # appliedMain is the panel's independent settled/composed digest;
            # an observed file is never authority to change the stored digest.
            need(re.fullmatch(r'[a-f0-9]{64}', prior['data']) and type(old_generation) is list
                 and len(old_generation) == 3 and all(type(n) is int and n >= 0 for n in old_generation)
                 and encode(current[0]) == encode({**prior, 'data': request['appliedMain']}), bad)
            candidate = {**backup, 'currentApply': {**applied, 'files': {**applied['files'], 'main': current}}}
            parents = {os.path.dirname(p) for p in (*operation_files(backup['after']).values(), BRIDGE, PPP_PATH, XL_BOOT)}
            prefixes = {os.path.dirname(p): os.path.basename(p) + '.rebuild-' for p in (MAIN, BRIDGE)}

            def boundary(expected, gen, stage=None):
                require_machine(machine)
                foreign_no_pending()
                package_no_pending()
                recovery_scan(VAULT, lambda name: name.startswith('.direct-'), private=True)
                recovery_scan(owner, lambda name: name not in ('manifest.json', stage), private=True)
                for parent in parents:
                    if recovery_stat(parent) is not None:
                        stages = ('.direct-', prefixes[parent]) if parent in prefixes else ('.direct-',)
                        recovery_scan(parent, lambda name: name.startswith(stages))
                need(read(path, 2 * MAX_FILE) == expected and remove_generation(path) == gen, bad)
                bridge = unit(B)
                need(encode(apply_bridge_state(bridge, applied['bridgeActive'])) == encode(applied['bridgeUnit']), bad)
                reattest_files(candidate)
                need(boot() == runtime['boot'] and install_lock_identity(lock_fd) == lock and vault_pins() == dirs
                     and remove_generation(path) == gen, bad)
                need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
                return bridge

            def sample():
                require_network_observers()
                need(ppp_device() is True and ppp_registered(), bad)
                tcp = []
                observed = reattest_sample(request, candidate, observe_main_tcp=lambda pin, b: tcp.append((pin, b)))
                epoch, infos, starts = observed[:3]
                policy = observed[4]
                nft_matches = (encode(policy) == encode(_ACCOUNT_MAP['map_nft_pin'](candidate))
                               if 'accountMapPorts' in candidate else policy['nft'] == runtime['nft'])
                need(epoch['boot'] == runtime['boot'] and epoch['invocations'][1:] == runtime['invocations'][1:]
                     and epoch['pids'][1:] == runtime['pids'][1:] and nft_matches
                     and len(tcp) == 1, bad)
                return observed, tcp[0]

            def confirm_tcp(witness):
                observed, (pin, b) = witness
                if pin != applied['tcp']:
                    if applied['bridgeActive'] or b['ActiveState'] == 'active':
                        raise MainReattestRefusal('BRIDGE_ACTIVE')
                    # No process/cgroup of the pinned BRIDGE unit can own a
                    # listener. Never replace a combined pin with BRIDGE live.
                    need(rollback_quiescent(b) and b.get('ControlGroup') == '' and b.get('Job') == '', bad)
                    x = observed[1][X]
                    main_loaded_after_file(x, observed[2][x['MainPID']], current[1])

            bridge = boundary(record, generation)
            first = sample()
            need(first[1][1] == bridge and boundary(record, generation) == bridge, bad)
            confirm_tcp(first)
            updated = entry(encode({**candidate, 'currentApply': {**candidate['currentApply'], 'tcp': first[1][0]}}))
            need(len(raw(updated)) <= 2 * MAX_FILE, bad)

            def confirm_sample():
                observed = sample()
                need(observed == first, bad)
                confirm_tcp(observed)

            if updated == record:
                confirm_sample()
                # Matching bytes may be visible after a lost directory fsync.
                sync_rollback_receipt(path, record)
                need(boundary(record, generation) == bridge, bad)
            else:
                def staged_check(fd, stage):
                    need(directory_pin(os.fstat(fd)) == dirs[1], bad)
                    confirm_sample()
                    need(boundary(record, generation, stage) == bridge, bad)

                # The stage itself is a possible write. No refusal frame is
                # allowed from this point, even if the CAS never renames it.
                REATTEST_ENTERED = True
                installed = write(path, record, updated, generation=generation, witness=True, staged_check=staged_check)
                need(installed is not None, bad)
                confirm_sample()
                need(boundary(updated, installed) == bridge, bad)
    except (Refusal, OSError, ValueError, KeyError, TypeError, IndexError) as error:
        if REATTEST_ENTERED or isinstance(error, (BlockingIOError, MainReattestRefusal)) or time.monotonic() >= DEADLINE:
            raise
        raise MainReattestRefusal() from None
    return {'ok': True, 'backupId': token}


def verify_apply_handoff(rows, units, xpid, *, main_only=False):
    bad = 'RUNTIME_UNPROVED'

    def listeners(path):
        record = read(path)
        need(record is not None, bad)
        return [i for i in json.loads(raw(record)).get('inbounds', []) if i.get('tag') == FOLLOW_RELAY_SOCKS]

    main = listeners(MAIN)
    if main_only and not main:
        return  # BRIDGE is started by the caller after the fenced MAIN restart.
    side = []
    if not main_only and units[B]['ActiveState'] == 'active':
        side = listeners(BRIDGE)
    need(len(main) + len(side) == 1, bad)
    handoff = (main or side)[0]
    need(handoff.get('protocol') == 'socks' and handoff.get('listen') == '127.0.0.1', bad)
    verify_socks_handoff(rows, handoff.get('port'), xpid if main else xray_argv(units[B], BRIDGE))


def apply_network_snapshot(d, token, backup, record, generation, *, listeners_required=True, handoff_check=True,
                           account_layout=False):
    bad = 'ROLLBACK_DRIFT'
    before, runtime = runtime_before(backup), backup['runtime']
    mapped = 'accountMapPorts' in backup
    account = backup.get('applyPending', {}).get('accountMap')
    if mapped:
        need(record == entry(account_map_unit(d, 'bridge' in backup['after'], token, backup['accountMapPorts']), 0o644), bad)
        kind = 'mapped'
    else:
        kind = network_kind(record, d, 'bridge' in backup['after'], token, backup['after']['nft']['data'])
    legacy = kind == 'requires'
    need(read(NET, 65536) == record and remove_generation(NET) == generation, bad)
    for key in ('drop', 'nft'):
        if (mapped or account is not None) and key == 'nft':
            continue
        p = NAMES[key]
        need(after_match(read(p), backup['after'][key]) and remove_generation(p) == runtime['files'][key], bad)
    removal_boot(before, backup, runtime)
    no_jobs(UNITS)
    units = {n: unit(n) for n in UNITS}
    removal_units(units, before, runtime, False, legacy,
                  record if kind in ('pinned', 'mapped') or (account_layout and legacy) else None)
    xpid = xray_argv(units[X])
    guard = account['guard'] if account is not None else backup.get('accountGuard')
    if mapped or account is not None:
        need(guard is not None and account_guard_loaded(units[X], guard), bad)
    else:
        need(ACCOUNT_GUARD_DROPIN not in units[X].get('DropInPaths', '') and read(account_guard_path(), 65536) is None, bad)
    # A sidecar may be stopped by putPair even if its replacement will be
    # empty. Neither it nor MAIN may propagate stop outside the old exact edge.
    for name in (X, B):
        info = units[name]
        if name == B and info['LoadState'] == 'not-found':
            continue
        need(info['LoadState'] == 'loaded' and info['NeedDaemonReload'] == 'no' and no_hooks(info, account_guard=name == X)
             and not any(info.get(k) for k in ('ExecCondition', 'ExecReload'))
             and (name == X or not info.get('DropInPaths'))
             and set(info['RequiredBy'].split()) == ({NET_UNIT} if name == X and legacy else set())
             and not any(info[k] for k in ('BoundBy', 'ConsistsOf', 'PropagatesStopTo'))
             and all(set(info[k].split()) <= {'shutdown.target'} for k in ('Conflicts', 'ConflictedBy')), bad)
    need(set(units[NET_UNIT]['RequiredBy'].split()) == {XL}
         and not any(units[n][k] for n in (NET_UNIT, XL, IKE) for k in ('BindsTo', 'PartOf', 'PropagatesStopTo')), bad)
    # Unlike Remove, a negotiated IPsec SA and a live PPP session are allowed.
    # Check their supervisor generations and listener ownership, not emptiness.
    vpn = (XL, IKE, NET_UNIT)
    need(all(units[n]['ActiveState'] == 'active' for n in vpn), bad)
    rows = sock_rows()
    lns = [owners for proto, _, port, owners in rows if proto == 'udp' and port == 1701]
    need(lns and all(owners == [units[XL]['MainPID']] for owners in lns), bad)
    listeners = [(proto, addr, owners) for proto, addr, port, owners in rows if port == d['tproxyPort']]
    need(all(addr in ('0.0.0.0', '*', '[::]') and owners == [xpid] for _, addr, owners in listeners), bad)
    ready = {proto for proto, _, _ in listeners} == {'tcp', 'udp'}
    need(ready or not listeners_required, 'RUNTIME_UNPROVED')
    if ready and handoff_check:
        try:
            verify_apply_handoff(rows, units, xpid, main_only=not listeners_required)
        except Refusal as error:
            if listeners_required or str(error) != 'RUNTIME_UNPROVED':
                raise
            ready = False
    if mapped or account is not None:
        nft = apply_profile_read(NFT_FILE)
        ports, elements = (pending_account_policy(d, token, backup, account, nft) if account is not None
                           else account_apply_preimage(d, token, backup, nft))
        account_policy_live(d, token, ports, elements)
        need(apply_profile_read(NFT_FILE) == nft, bad)
    else:
        checked_installed_policy(backup, kind, removing=True)
    no_jobs(UNITS)
    return legacy, [[units[n][key] for key in ('InvocationID', 'MainPID', 'ControlGroup')] for n in vpn], units[X]['InvocationID'], ready


def apply_profile_read(path):
    generation = remove_generation(path)
    record = read(path)
    need(remove_generation(path) == generation, 'ROLLBACK_DRIFT')
    return record, generation


# The compact JSON.stringify bytes of rebuildTopologyComposer.blackholeProfile
# after composeXrayConfig (the non-exit BRIDGE). Do not admit equivalent JSON.
EMPTY_BRIDGE_BYTES = (b'{"log":{"loglevel":"warning","access":"none"},"inbounds":[],"outbounds":'
                      b'[{"tag":"block","protocol":"blackhole"}],"routing":{"domainStrategy":"IPIfNonMatch","rules":[]}}')
BRIDGE_PLACEHOLDER_UNPROVED = 'BRIDGE_PLACEHOLDER_UNPROVED'


def canonical_empty_bridge(record):
    if record is None:
        return False
    try:
        group = grp.getgrnam('nogroup').gr_gid
        # Ordinary putPair uses the primary group of nobody on creation.
        return group == pwd.getpwnam('nobody').pw_gid and record == entry(EMPTY_BRIDGE_BYTES, 0o640, group)
    except KeyError:
        return False


def bridge_unit_absent_pin(info):
    # Only the stable systemd projection was recorded at Install.
    return (type(info) is dict and info.get('LoadState') == 'not-found'
            and tuple(info.get(key) for key in ('ActiveState', 'SubState', 'MainPID')) == ('inactive', 'dead', '0')
            and all(info.get(key) == '' for key in ('FragmentPath', 'DropInPaths', 'UnitFileState'))
            and info.get('InvocationID') in ('', '0' * 32))


def bridge_unit_absent(info):
    return (bridge_unit_absent_pin(info) and info.get('NeedDaemonReload') == 'no'
            and not any(info.get(key) for key in ('Job', 'ControlGroup', 'SourcePath', 'ExecCondition', 'ExecStart',
                                                  'ExecStartPre', 'ExecStartPost', 'ExecReload', 'ExecStop', 'ExecStopPost'))
            and directory_absent(SYSTEM + '/' + B))


def apply_bridge_state(info, active):
    bad = 'RUNTIME_UNPROVED'
    if info['LoadState'] == 'not-found':
        need(not active and rollback_quiescent(info) and directory_absent(SYSTEM + '/' + B), bad)
        return None
    need(info['FragmentPath'] == SYSTEM + '/' + B and not info['DropInPaths'] and info['User'] == 'nobody'
         and info['NeedDaemonReload'] == 'no' and no_hooks(info)
         and not any(info.get(k) for k in ('Environment', 'EnvironmentFiles', 'ExecCondition', 'ExecReload',
                                          'PassEnvironment', 'UnsetEnvironment')), bad)
    if active:
        need(info['UnitFileState'] == 'enabled' and xray_argv(info, BRIDGE) == info['MainPID'], bad)
    else:
        need(info['UnitFileState'] == 'disabled' and rollback_quiescent(info), bad)
    return file_pin(*apply_profile_read(SYSTEM + '/' + B))


def classic_bridge_pin(info, original):
    bad = BRIDGE_PLACEHOLDER_UNPROVED
    # The old Install projection did not retain jobs, cgroup or reload state.
    need(type(original) is dict and info.get('LoadState') == 'loaded' and info.get('DropInPaths') == ''
         and all(type(original.get(k)) is str and info.get(k) == original[k] for k in INSTALL_UNIT_FIELDS)
         and xray_accounts_match(info, original) and info.get('Job') == ''
         and info.get('ControlGroup') == '', bad)
    # Dependency links need not appear in either the fragment or DropInPaths.
    need(set(info['Requires'].split()) <= {'sysinit.target', 'system.slice', '-.mount'}
         and not any(info[k] for k in ('Wants', 'BindsTo', 'Upholds')), bad)
    need(rollback_quiescent(info) and info['UnitFileState'] == 'disabled'
         and info['FragmentPath'] == SYSTEM + '/' + B and info.get('NeedDaemonReload') == 'no', bad)
    pin = apply_bridge_state(info, False)
    need(pin[0]['data'] in {APPLY_BRIDGE_UNIT_SHA, LEGACY_BRIDGE_UNIT_SHA_426}, bad)
    return pin


def apply_tcp_pin(rows, *units):
    # UDP SS rows may be outbound ephemeral sockets. The managed fixed VPN,
    # TPROXY and SOCKS UDP endpoints are separately proved by their consumers.
    tcp = [row for row in rows if row[0] == 'tcp']
    return digest(encode([removal_xray_sockets(tcp, u['MainPID']) if u is not None and working(u) else [] for u in units]))


def verify_account_tproxy_listeners(rows, pid, ports, *, bad='RUNTIME_UNPROVED'):
    if not ports:
        return
    need(type(pid) is str and re.fullmatch(r'[1-9][0-9]*', pid), bad)
    ports = set(ports)
    expected = {(proto, port) for port in ports for proto in ('tcp', 'udp')}
    seen = set()
    for proto, address, port, owners in rows:
        if port in ports:
            pair = (proto, port)
            need(pair in expected and pair not in seen and owners == [pid]
                 and address in ('0.0.0.0', '*', '[::]'), bad)
            seen.add(pair)
    need(seen == expected, bad)


def apply_udp_check(records, rows, main, bridge, tproxy):
    # Do not pin outbound ephemeral UDP tuples. Require every supported fixed
    # endpoint from the authenticated config, in addition to the separate
    # VPN, TPROXY and SOCKS listener checks.
    profile = unique_profile(records['main'])
    handoff = next(i['port'] for i in profile['inbounds'] if i['tag'] == FOLLOW_RELAY_SOCKS)
    accounts = [i for i in profile['inbounds'] if i['tag'].startswith(FOLLOW_RELAY_ACCOUNT)]
    account_ports = follow_relay_account_ports(accounts, tproxy, handoff)
    verify_account_tproxy_listeners(rows, main['MainPID'], account_ports)
    profile['inbounds'] = [i for i in profile['inbounds'] if not follow_relay_reserved(i['tag'])]
    reserved = {500, 4500, 1701, tproxy, handoff, *account_ports}
    endpoints = removal_udp_endpoints(entry(encode(profile)))
    removal_main_sockets(rows, main['MainPID'], reserved, endpoints)
    if bridge is not None and working(bridge):
        removal_main_sockets(rows, bridge['MainPID'], reserved, removal_udp_endpoints(records['bridge']))


def apply_transit(record):
    # Derive only from the exact staged/current Apply bytes, not foreign live files.
    result: list[dict[str, Any]] = []
    for inbound in unique_profile(record)['inbounds']:
        match = re.fullmatch(r'(fwd-hop-|rebuild-rp-conn-)([a-f0-9]{8})', inbound.get('tag', ''))
        if match:
            clients: Any = inbound['settings']['clients']
            need(type(clients) is list and len(clients) == 1, 'PROFILE_USERS')
            email = clients[0].get('email', '')
            label = re.fullmatch(r'rproof-([a-f0-9]{24})-[a-f0-9]{64}@rebuild\.invalid', email) if email else None
            need(not email or label is not None and label[1][-8:] == match[2], 'PROFILE_USERS')
            result.append(dict(linkId=label[1] if label else '0' * 16 + match[2],
                               mode='forward' if match[1] == 'fwd-hop-' else 'reverse',
                               port=inbound['port'], uuid=clients[0]['id']))
    return result


def read_apply_profiles(pins):
    records = {}
    for key, target in (('main', MAIN), ('bridge', BRIDGE)):
        record, generation = apply_profile_read(target)
        need(encode(file_pin(record, generation)) == encode(pins[key]), 'ROLLBACK_DRIFT')
        records[key] = record
    return records


def apply_account_ports(record, side, node, d):
    profile = unique_profile(record)
    expects = any(i['tag'].startswith('relay-l2tp-x-') for i in profile['inbounds'])
    validated = subtract_follow_relay(record, profile, side, node, d['tproxyPort'])
    # The MAIN validator appends its sorted owned ports to its legacy return.
    # The old validator is sufficient only where there are no account inlets.
    need(len(validated) == 4 or not expects, 'CANDIDATE_INVALID')
    ports = validated[3] if len(validated) == 4 else []
    if ports:
        _ACCOUNT_MAP['map_ports'](d, ports)
    need(type(ports) is list and bool(ports) == expects, 'CANDIDATE_INVALID')
    return ports


def account_apply_preimage(d, token, backup, nft):
    if 'accountMapPorts' in backup:
        return account_policy(d, token, backup, nft)
    stock = managed_nft_bytes(d, token)
    need(nft[0] == entry(stock, 0o644) and nft[1] == backup['runtime']['files']['nft'], 'ROLLBACK_DRIFT')
    return [], []


def pending_account_policy(d, token, backup, account, nft):
    ports = sorted(set(backup.get('accountMapPorts', [])) | set(account['ports']))
    rows = account['before']
    policy = _ACCOUNT_MAP['map_image'](managed_nft_bytes(d, token), d, ports, rows)
    need(nft[0] == entry(policy, 0o644) and file_pin(*nft) == account['nft'], 'ROLLBACK_DRIFT')
    return ports, rows


def account_stock_network(backup, pin):
    d, token = backup['network'], backup['backupId']
    stock_sha = digest(managed_nft_bytes(d, token))
    kind, record = match_stock_network(pin, d, 'bridge' in backup['after'], token, stock_sha, manifest=True)
    need(kind != 'requires', 'ROLLBACK_DRIFT')
    return kind, record


def account_original_network(backup):
    if 'accountStockNet' in backup:
        return account_stock_network(backup, backup['accountStockNet'])
    # Pre-1.6.55 mapped receipts never stored the pre-map unit. Preserve the
    # shipped unmap operation for these receipts: install the current stock NET.
    d, token = backup['network'], backup['backupId']
    data = network_unit(d, 'bridge' in backup['after'], backup_id=token, nft_sha256=digest(managed_nft_bytes(d, token)))
    return 'pinned', entry(data, 0o644)


class ApplyJournalDrift(Refusal):
    """Positive mismatch observed by the first Apply journal's staged check."""


def journal_policy_command(token, *args):
    data = command(*args)
    if args in (('/usr/sbin/ip', '-j', '-N', '-4', 'rule', 'show'),
                ('/usr/sbin/ip', '-j', '-N', '-4', 'route', 'show', 'table', 'all')):
        key = 'src' if args[4] == 'rule' else 'dst'
        rows = json.loads(data)
        need(type(rows) is list and all(type(row) is dict and type(row.get(key)) is str and row[key]
                                        for row in rows), 'RUNTIME_UNPROVED')
        # Validate selectors before the observer discards unrelated tables.
        # iproute2 emits IPv4 addresses/prefixes or the two special labels.
        default = 'all' if key == 'src' else 'default'
        for row in rows:
            if row[key] != default:
                value, _, prefix = row[key].partition('/')
                ipaddress.IPv4Address(value)
                need('/' not in row[key] or (re.fullmatch(r'[0-9]{1,2}', prefix) and int(prefix) <= 32),
                     'RUNTIME_UNPROVED')
        return data
    detail = args == ('/usr/sbin/nft', '-j', '-s', '-a', 'list', 'table', 'inet', TABLE)
    if not detail and args != ('/usr/sbin/nft', '-j', 'list', 'tables'):
        return data
    rows = json.loads(data)['nftables']
    # Confirm a native chain record, not an observer's generic parse refusal.
    # Leave the ordinary observer responsible for all other policy validation.
    need(type(rows) is list and bool(rows)
         and all(type(row) is dict and len(row) == 1 and type(next(iter(row.values()))) is dict for row in rows)
         and type(rows[0].get('metainfo', {}).get('json_schema_version')) is int
         and rows[0]['metainfo']['json_schema_version'] == 1, 'RUNTIME_UNPROVED')
    if not detail:
        # A partial inventory is not evidence that the managed table is gone.
        need(all('table' in row and type(row['table'].get('family')) is str
                 and row['table']['family'] in ('inet', 'ip', 'ip6', 'arp', 'bridge', 'netdev')
                 and type(row['table'].get('name')) is str and bool(row['table']['name'])
                 and type(row['table'].get('handle')) is int and row['table']['handle'] > 0
                 for row in rows[1:]), 'RUNTIME_UNPROVED')
        return data
    tables = [row['table'] for row in rows if 'table' in row]
    need(len(tables) == 1 and tables[0].get('family') == 'inet' and tables[0].get('name') == TABLE
         and type(tables[0].get('handle')) is int and tables[0]['handle'] > 0
         and tables[0].get('comment') == token, 'RUNTIME_UNPROVED')
    for row in rows:
        chain = row.get('chain')
        if chain is None or set(chain) != {'family', 'table', 'name', 'handle'}:
            continue
        if (chain['family'] == 'inet' and chain['table'] == TABLE
                and type(chain['handle']) is int and chain['handle'] > 0
                and type(chain['name']) is str and re.fullmatch(r'[A-Za-z0-9_]+', chain['name'])
                and chain['name'] not in ('prerouting', 'input', 'forward')):
            raise ApplyJournalDrift('ROLLBACK_DRIFT')
    return data


def account_apply_owner(d, ports, excluded, invocation, main=None, *, wait=False, journal=False):
    bad = 'RUNTIME_UNPROVED'
    x = unit(X)
    need(x['InvocationID'] == invocation and x['PrivateNetwork'] == 'no' and working(x), bad)
    pid = xray_argv(x)
    ticks = reattest_process(pid, x)
    need(unit(X) == x, bad)
    sockets = sock_rows(framed=True) if journal else sock_rows()
    if journal and any(owners and (n in excluded or (n in (d['tproxyPort'], *ports) and owners != [pid]))
                       for _, _, n, owners in sockets):
        raise ApplyJournalDrift('ROLLBACK_DRIFT')
    if not account_socket_ready(sockets, [d['tproxyPort'], *ports], excluded, pid):
        need(wait, bad)
        return None
    if main is not None:
        main_loaded_after_file(x, ticks, main)
    need(unit(X) == x and reattest_process(pid, x) == ticks, bad)
    return [invocation, pid, ticks]


def ordinary_recovery_path():
    # Same-boot generation evidence, not a writer fence. The old vault has a
    # closed file inventory, so keep this outside it and off the boot path.
    return '/run/celerity-rebuild-ordinary-apply.json'


def ordinary_boot_receipt():
    path = ordinary_recovery_path()
    generation = remove_generation(path)
    record = read(path, 4096)
    need(remove_generation(path) == generation, 'ROLLBACK_DRIFT')
    if record is None:
        need(generation is None, 'ROLLBACK_DRIFT')
        return None, None, {}
    value = json.loads(raw(record))
    need(type(value) is dict and record == entry(encode(value)) and generation is not None, 'ROLLBACK_DRIFT')
    return record, generation, value


def ordinary_receipt(backup, binding, manifest, generation, state, applied_units=None, launch_proof=None):
    value = dict(backupId=backup['backupId'], operationId=binding['operationId'], stageId=binding['stageId'],
                 boot=binding['boot'], manifest=file_pin(manifest, generation), state=state)
    if state == 'returned':
        value['preimage'] = {key: binding[key] for key in ORDINARY_PREIMAGE_KEYS}
    if state == 'applied':
        value['units'] = applied_units
        if launch_proof is not None:
            value['launchProof'] = launch_proof
    return value


def record_ordinary_receipt(backup, binding, manifest, generation, state, *, predecessor=None, applied_units=None,
                            launch_proof=None):
    path = manifest_path(backup['backupId'])
    need(remove_generation(path) == generation and read(path, 2 * MAX_FILE) == manifest and boot() == binding['boot'],
         'ROLLBACK_DRIFT')
    value = ordinary_receipt(backup, binding, manifest, generation, state, applied_units, launch_proof)
    old, old_gen, _ = ordinary_boot_receipt()
    if predecessor is not None:
        need((old, old_gen) == predecessor, 'ROLLBACK_DRIFT')
    write(ordinary_recovery_path(), old, entry(encode(value)), generation=old_gen, witness=True)


def ordinary_file_pin(path):
    record, generation = apply_profile_read(path)
    if record is None:
        need(generation is None, 'ROLLBACK_DRIFT')
        return None
    return file_pin(record, generation)


def ordinary_profile_pins():
    return {key: ordinary_file_pin(path) for key, path in (('main', MAIN), ('bridge', BRIDGE))}


def ordinary_unit_pin(name, expected=None):
    info = unit(name)
    need(expected is None or info == expected, 'RUNTIME_UNPROVED')
    need(info['ActiveState'] == 'active' or rollback_quiescent(info), 'RUNTIME_UNPROVED')
    ticks = None
    if info['ActiveState'] == 'active':
        need(re.fullmatch(r'[1-9][0-9]*', info['MainPID']) and re.fullmatch(r'[a-f0-9]{32}', info['InvocationID'])
             and info['InvocationID'].strip('0'), 'RUNTIME_UNPROVED')
        ticks = reattest_process(info['MainPID'], info)
        need(ticks > 0, 'RUNTIME_UNPROVED')
    return [digest(encode(info)), ticks]


def ordinary_unit_view(name, info):
    extended = unit(name, ordinary=True)
    need({k: v for k, v in extended.items() if k not in ORDINARY_UNIT_VIEW} == info, 'RUNTIME_UNPROVED')
    return extended


def ordinary_quiet_bridge(backup, expected, info=None):
    info = unit(B) if info is None else info
    check = ordinary_unit_view(B, info)
    no_jobs((B,))
    need(all(check.get(k) == '' for k in ('Job', 'ControlGroup', 'WantedBy', 'RequiredBy', 'TriggeredBy',
                                        'BoundBy', 'ConsistsOf', *ORDINARY_REVERSE_EDGES)),
         'RUNTIME_UNPROVED')
    if expected is None:
        need(bridge_unit_absent(info), 'RUNTIME_UNPROVED')
    else:
        need(rollback_quiescent(info) and xray_accounts_match(info, backup['before']['units'][B])
             and all(check.get(k) == '' for k in ORDINARY_UNIT_VIEW)
             and apply_bridge_state(info, False) == expected
             and expected[0]['data'] in (APPLY_BRIDGE_UNIT_SHA, LEGACY_BRIDGE_UNIT_SHA_426), 'RUNTIME_UNPROVED')
        argv = XRAY + ' run -config ' + BRIDGE
        need(info['ExecStart'].startswith('{ path=' + XRAY + ' ; argv[]=' + argv + ' ;'), 'RUNTIME_UNPROVED')
    need(ordinary_unit_view(B, info) == check, 'RUNTIME_UNPROVED')
    return ORDINARY_TAIL + info['LoadState']


def ordinary_main_unit_files(backup, info):
    extended = ordinary_unit_view(X, info)
    need(info['UnitFileState'] == 'enabled' and working(info) and info.get('Job') == ''
         and all(extended.get(k) == '' for k in ('BindPaths', 'BindReadOnlyPaths', 'RootDirectory', 'RootImage'))
         and info['FragmentPath'] == backup['before']['units'][X]['FragmentPath'], 'RUNTIME_UNPROVED')
    xray_argv(info)
    paths = [info['FragmentPath'], *info['DropInPaths'].split()]
    pins = [[path, ordinary_file_pin(path)] for path in paths]
    need(all(pin is not None for _, pin in pins) and unit(X) == info, 'RUNTIME_UNPROVED')
    return pins


def ordinary_namespace(pid, kind):
    st = os.stat('/proc/' + pid + '/ns/' + kind)
    return st.st_dev, st.st_ino


def ordinary_main_view(info, ticks, generation):
    pid = info['MainPID']
    for kind in ('mnt', 'time'):
        host = ordinary_namespace('1', kind)
        need(ordinary_namespace('self', kind) == host == ordinary_namespace(pid, kind), 'RUNTIME_UNPROVED')
    for p in ('1', pid):
        st = os.lstat('/proc/' + p + '/root' + MAIN)
        need(stat.S_ISREG(st.st_mode) and [st.st_dev, st.st_ino, st.st_ctime_ns] == generation, 'RUNTIME_UNPROVED')
    with open('/proc/' + pid + '/environ', 'rb') as environ:
        data = environ.read((1 << 20) + 1)
    need(len(data) <= 1 << 20 and (not data or data.endswith(b'\0'))
         and not any(v.split(b'=', 1)[0] in (b'XRAY_LOCATION_CONFDIR', b'xray.location.confdir')
                     for v in data.split(b'\0')), 'RUNTIME_UNPROVED')
    need(reattest_process(pid, info) == ticks and unit(X) == info, 'RUNTIME_UNPROVED')


def ordinary_preimage(backup, pending, binding):
    prior = {**backup, 'phase': binding['priorPhase']}
    del prior['applyPending']
    pin = binding['priorManifest']
    need(installed_phase(prior['phase']) and pending['phase'] == ORDINARY_APPLY_PHASE
         and encode(file_pin(entry(encode(prior)), pin[1])) == encode(pin), 'ROLLBACK_DRIFT')
    return prior


def ordinary_preimage_state(backup, binding):
    if encode(ordinary_profile_pins()) != encode(binding['priorFiles']):
        return 'PREIMAGE_CHANGED'
    if encode(ordinary_file_pin(SYSTEM + '/' + B)) != encode(binding['priorBridgeUnit']):
        return 'BRIDGE_UNIT_CHANGED'
    if ordinary_unit_pin(B) != binding['priorBridge'] or ordinary_unit_pin(X) != binding['priorMain']:
        return 'RUNTIME_CHANGED'
    record, generation = apply_profile_read(NET)
    need(after_match(record, backup['after']['net']) and generation == backup['runtime']['files']['net'], 'ROLLBACK_DRIFT')
    networkd_protection_check(backup['backupId'])
    legacy, stable, main, _ = apply_network_snapshot(backup['network'], backup['backupId'], backup, record, generation)
    if legacy or stable != binding['vpn'] or main != binding['mainInvocation']:
        return 'RUNTIME_CHANGED'
    if (encode(ordinary_profile_pins()) != encode(binding['priorFiles'])
            or encode(ordinary_file_pin(SYSTEM + '/' + B)) != encode(binding['priorBridgeUnit'])
            or ordinary_unit_pin(B) != binding['priorBridge'] or ordinary_unit_pin(X) != binding['priorMain']):
        return 'PREIMAGE_CHANGED'
    return None


def ordinary_return_bridge(backup, binding):
    try:
        ordinary_quiet_bridge(backup, binding['priorBridgeUnit'])
        return ordinary_unit_pin(B) == binding['priorBridge']
    except (Refusal, OSError):
        return False


def ordinary_staging_residue(path, own_stage, *, profile_stages=False):
    journal = os.path.dirname(path)
    locations = (journal, os.path.dirname(MAIN), os.path.dirname(BRIDGE), SYSTEM,
                 os.path.dirname(ordinary_recovery_path()))
    for parent in dict.fromkeys(locations):
        with directory(parent, private=parent == journal) as fd, os.scandir(fd) as rows:
            for count, row in enumerate(rows):
                need(count < 4096 and time.monotonic() < DEADLINE, 'IN_FLIGHT')
                if row.name.startswith('.direct-') and (parent != journal or row.name != own_stage):
                    return True
                if profile_stages and any(parent == os.path.dirname(target)
                        and row.name.startswith(os.path.basename(target) + '.rebuild-') for target in (MAIN, BRIDGE)):
                    return True
    return False


def ordinary_applied_state(backup, pinned_units, launch_proof=None):
    current = backup['currentApply']
    unit_path = SYSTEM + '/' + B
    if encode(ordinary_file_pin(unit_path)) != encode(current['bridgeUnit']):
        return 'BRIDGE_UNIT_CHANGED'
    if encode(pinned_units) != encode([ordinary_unit_pin(n) for n in (X, B)]):
        return 'RUNTIME_CHANGED'
    records = read_apply_profiles(current['files'])
    token, d = backup['backupId'], backup['network']
    networkd_protection_check(token)
    record, generation = apply_profile_read(NET)
    need(after_match(record, backup['after']['net']) and generation == backup['runtime']['files']['net'], 'ROLLBACK_DRIFT')
    legacy, stable, invocation, _ = apply_network_snapshot(d, token, backup, record, generation)
    x, b = unit(X), unit(B)
    need(not legacy and x['InvocationID'] == invocation
         and apply_bridge_state(b, current['bridgeActive']) == current['bridgeUnit'], 'RUNTIME_UNPROVED')
    rows = sock_rows()
    xray_users(records['main'], x, rows, apply_transit(records['main']))
    apply_udp_check(records, rows, x, b, d['tproxyPort'])
    if (apply_tcp_pin(rows, x, b) != current['tcp']
            or encode(pinned_units) != encode([ordinary_unit_pin(X, x), ordinary_unit_pin(B, b)])):
        return 'RUNTIME_CHANGED'
    read_apply_profiles(current['files'])
    if launch_proof is not None:
        launch = launch_proof['launch']
        need(stable == launch_proof['vpn'] and ordinary_quiet_bridge(backup, current['bridgeUnit'], b) == launch['tail']
             and ordinary_main_unit_files(backup, x) == launch['mainUnitFiles'] and apply_profile_read(NET) == (record, generation),
             'RUNTIME_UNPROVED')
        ordinary_main_view(x, pinned_units[0][1], current['files']['main'][1])
    return None


def ordinary_i2_runtime(backup):
    """Same-lock observation of an exact direct-only I2, without any writes."""
    pending = backup['applyPending']
    binding = pending['recovery']
    launch = pending['launch']
    token, d = backup['backupId'], backup['network']
    bad = 'RUNTIME_UNPROVED'
    need(boot() == binding['boot'] == installed_boot(backup), bad)
    profiles = read_apply_profiles(pending['files'])
    x, b = unit(X), unit(B)
    main = ordinary_unit_pin(X, x)
    bridge = ordinary_unit_pin(B, b)
    need(ordinary_quiet_bridge(backup, pending['bridgeUnit'], b) == launch['tail']
         and bridge == binding['priorBridge'] and pending['bridgeUnit'] == binding['priorBridgeUnit']
         and ordinary_main_unit_files(backup, x) == launch['mainUnitFiles'], bad)
    ordinary_main_view(x, main[1], pending['files']['main'][1])
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    hz = os.sysconf('SC_CLK_TCK')
    need(type(hz) is int and hz > 0 and 0 < launch['boottimeNs'] <= now and main[1] * 10**9 <= now * hz, bad)
    predecessor = x['InvocationID'] == binding['mainInvocation']
    if predecessor:
        need(main == binding['priorMain'], bad)
    elif main[1] * 10**9 <= launch['boottimeNs'] * hz:
        return 'START_NOT_AFTER_PUBLICATION', None

    networkd_protection_check(token)
    record, generation = apply_profile_read(NET)
    need(after_match(record, backup['after']['net']) and generation == backup['runtime']['files']['net'], bad)
    expected = (False, binding['vpn'], x['InvocationID'])
    need(apply_network_snapshot(d, token, backup, record, generation, handoff_check=not predecessor)[:3] == expected, bad)
    tcp = None
    if not predecessor:
        # Stock Finalize's listener and ownership checks; retain a second
        # network and socket observation around the Xray user check.
        originals = backup['before']['units']
        need(xray_accounts_match(x, originals[X]) and xray_accounts_match(b, originals[B]), bad)
        rows = sock_rows()
        xray_users(profiles['main'], x, rows, apply_transit(profiles['main']))
        apply_udp_check(profiles, rows, x, b, d['tproxyPort'])
        tcp = apply_tcp_pin(rows, x, b)
        need(apply_network_snapshot(d, token, backup, record, generation)[:3] == expected, bad)
        rows = sock_rows()
        apply_udp_check(profiles, rows, x, b, d['tproxyPort'])
        need(apply_tcp_pin(rows, x, b) == tcp, bad)

    need(read_apply_profiles(pending['files']) == profiles and apply_profile_read(NET) == (record, generation)
         and ordinary_quiet_bridge(backup, pending['bridgeUnit'], b) == launch['tail']
         and ordinary_main_unit_files(backup, x) == launch['mainUnitFiles']
         and ordinary_unit_pin(B, b) == bridge and ordinary_unit_pin(X, x) == main, bad)
    ordinary_main_view(x, main[1], pending['files']['main'][1])
    no_jobs(UNITS)
    need(boot() == binding['boot'] and time.monotonic() < DEADLINE, bad)
    return ('MAIN_PREDECESSOR' if predecessor else 'LAUNCH_PROVED'), ([main, bridge], tcp)


def ordinary_i2_context(backup, path, manifest, generation, witness, witness_gen, state):
    need(read(path, 2 * MAX_FILE) == manifest and remove_generation(path) == generation
         and ordinary_boot_receipt()[:2] == (witness, witness_gen), 'ROLLBACK_DRIFT')
    return path, manifest, generation, backup, witness, witness_gen, state


def inspect_ordinary_recovery(request, *, own_stage=None):
    def result(reason, state='stop', context=None):
        return {'state': state, 'reason': reason}, context

    token = request['backupId']
    path = manifest_path(token)
    generation = remove_generation(path)
    path, manifest, backup = read_manifest(token)
    if backup['machineId'] != request['machineId'] or backup['backupId'] != token or encode(backup['network']) != encode(request['network']):
        return result('INSTALLATION_MISMATCH')
    if not removal_intent_matches(os.path.dirname(path) + '/remove-attempt.json', None):
        return result('REMOVE_PENDING')
    if 'accountMapPorts' in backup:
        return result('OUT_OF_SCOPE')
    if generation is None or remove_generation(path) != generation or manifest != entry(encode(backup)):
        return result('JOURNAL_GENERATION')
    pending = backup.get('applyPending')
    if backup['phase'] == APPLY_PROFILES_PHASE:
        if type(pending) is not dict or pending.get('phase') != ORDINARY_APPLY_PHASE or 'recovery' not in pending:
            return result('LEGACY_PENDING')
        if 'accountMap' in pending:
            return result('OUT_OF_SCOPE')
        binding = pending['recovery']
        if any(request[k] != binding[k] for k in ('operationId', 'stageId')):
            return result('OPERATION_MISMATCH')
        if boot() != binding['boot'] or installed_boot(backup) != binding['boot']:
            return result('BOOT_CHANGED')
    elif installed_phase(backup['phase']) and pending is None:
        binding = None
    else:
        return result('OUT_OF_SCOPE')
    if ordinary_staging_residue(path, own_stage):
        return result('JOURNAL_RESIDUE')
    witness, witness_gen, value = ordinary_boot_receipt()
    if binding is None:
        if witness is None:
            return result('NO_BOUND_OUTCOME')
        if value.get('backupId') != token:
            return result('INSTALLATION_MISMATCH')
        foreign = request['operationId'] != value.get('operationId')
        if (foreign or request['stageId'] != value.get('stageId')) and not (
                foreign and request['action'] == ORDINARY_APPLY_OBSERVE
                and all(type(value.get(k)) is str and re.fullmatch(APPLY_UUID4, value[k]) for k in ('operationId', 'stageId'))):
            return result('OPERATION_MISMATCH')
        if boot() != value.get('boot') or installed_boot(backup) != value.get('boot'):
            return result('BOOT_CHANGED')
        state = value.get('state')
        if state not in ('applied', 'returned'):
            return result('JOURNAL_GENERATION')
        pinned_units = value.get('units')
        if state == 'applied' and (type(pinned_units) is not list or len(pinned_units) != 2):
            return result('JOURNAL_GENERATION')
        receipt_binding = value
        if state == 'returned':
            if type(value.get('preimage')) is not dict or set(value['preimage']) != set(ORDINARY_PREIMAGE_KEYS):
                return result('JOURNAL_GENERATION')
            receipt_binding = {**value, **value['preimage']}
        launch_proof = value.get('launchProof')
        if encode(value) != encode(ordinary_receipt(backup, receipt_binding, manifest, generation, state, pinned_units, launch_proof)):
            return result('JOURNAL_GENERATION')
        reason = (ordinary_applied_state(backup, pinned_units, launch_proof) if state == 'applied'
                  else ordinary_preimage_state(backup, receipt_binding))
        if reason:
            return result(reason)
        if state == 'returned' and not ordinary_return_bridge(backup, receipt_binding):
            return result('BRIDGE_TRANSITION_UNFENCED')
        if foreign and ordinary_staging_residue(path, None, profile_stages=True):
            return result('JOURNAL_RESIDUE')
        if (boot() != value['boot'] or remove_generation(path) != generation
                or ordinary_boot_receipt()[:2] != (witness, witness_gen)):
            return result('JOURNAL_GENERATION')
        # This receipt attests an idle host, not this operation. Only a
        # separate, exact preimage observation can use it for a peer census.
        if foreign:
            return result('FOREIGN_TERMINAL_RECEIPT')
        return result('APPLIED_LOCALLY' if state == 'applied' else 'RETURNED_LOCALLY', 'completed')
    state = value.get('state')
    if state not in ('intent', 'pair', 'restart-attempt', 'restart-settled') or encode(value) != encode(ordinary_receipt(backup, binding, manifest, generation, state)):
        return result('JOURNAL_GENERATION')
    prior = ordinary_preimage(backup, pending, binding)
    if state != 'intent':
        if (encode(ordinary_profile_pins()) != encode(pending['files'])
                or encode(ordinary_file_pin(SYSTEM + '/' + B)) != encode(pending['bridgeUnit'])):
            return result('POSTIMAGE_CHANGED')
        if pending['bridgeActive'] is not False:
            return result('ACTIVE_BRIDGE_OUT_OF_SCOPE')
        if 'launch' not in pending:
            return result('ORDINARY_TAIL_UNFENCED')
        launch = pending['launch']
        if (type(launch) is not dict or set(launch) != {'tail', 'boottimeNs', 'mainUnitFiles'}
                or type(launch['boottimeNs']) is not int or launch['boottimeNs'] <= 0):
            return result('PUBLICATION_BOUNDARY_UNPROVED')
        if state == 'restart-attempt':
            # The client can survive our receiver and enqueue its request
            # after a new process or an empty manager job queue was observed.
            return result('RESTART_OUTCOME_UNKNOWN')
        reason, runtime = ordinary_i2_runtime(backup)
        context = ordinary_i2_context(backup, path, manifest, generation, witness, witness_gen, state)
        if reason == 'LAUNCH_PROVED':
            return result(reason, 'can-complete', (context, runtime))
        if reason == 'MAIN_PREDECESSOR':
            return (result(reason, 'can-restart', (context, runtime)) if state == 'pair'
                    else result('RESTART_OUTCOME_UNKNOWN'))
        return result(reason)
    reason = ordinary_preimage_state(prior, binding)
    if reason:
        return result(reason)
    if (boot() != binding['boot'] or remove_generation(path) != generation
            or read(path, 2 * MAX_FILE) != manifest or ordinary_boot_receipt()[:2] != (witness, witness_gen)):
        return result('JOURNAL_GENERATION')
    if not ordinary_return_bridge(prior, binding):
        return result('BRIDGE_TRANSITION_UNFENCED')
    return result('EXACT_PREIMAGE', 'can-return', (path, manifest, generation, prior, binding, witness, witness_gen))


def return_ordinary_apply(request, original):
    global NETWORK_UPGRADE_ENTERED
    path, manifest, generation, prior, binding, receipt, receipt_generation = original
    replacement = entry(encode(prior))

    def before_replace(_fd, stage):
        require_machine(request['machineId'])
        foreign_no_pending()
        response, fresh = inspect_ordinary_recovery(request, own_stage=stage)
        need(response['state'] == 'can-return' and fresh == original, 'ROLLBACK_DRIFT')

    # The lock is held by the caller. The preimage must still be exact at the
    # actual staged rename, not merely when the transition was selected.
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    NETWORK_UPGRADE_ENTERED = True
    installed = write(path, manifest, replacement, generation=generation, witness=True, staged_check=before_replace)
    require_machine(request['machineId'])
    foreign_no_pending()
    need(ordinary_preimage_state(prior, binding) is None and ordinary_return_bridge(prior, binding)
         and time.monotonic() < DEADLINE, 'ROLLBACK_DRIFT')
    record_ordinary_receipt(prior, binding, replacement, installed, 'returned', predecessor=(receipt, receipt_generation))
    response, _ = inspect_ordinary_recovery(request)
    need(response == {'state': 'completed', 'reason': 'RETURNED_LOCALLY'} and time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return response


def restart_ordinary_apply(request, observed):
    global NETWORK_UPGRADE_ENTERED
    context, runtime = observed
    path, manifest, generation, backup, receipt, receipt_gen, state = context
    binding = backup['applyPending']['recovery']
    need(state == 'pair', 'ROLLBACK_DRIFT')
    require_machine(request['machineId'])
    foreign_no_pending()
    need(ordinary_i2_runtime(backup) == ('MAIN_PREDECESSOR', runtime), 'RUNTIME_UNPROVED')
    NETWORK_UPGRADE_ENTERED = True
    # Spend before dispatch. Losing this receipt's ACK or the systemctl reply
    # never licenses a second restart, even if MAIN still looks unchanged.
    record_ordinary_receipt(backup, binding, manifest, generation, 'restart-attempt', predecessor=(receipt, receipt_gen))
    require_machine(request['machineId'])
    foreign_no_pending()
    need(ordinary_i2_runtime(backup) == ('MAIN_PREDECESSOR', runtime)
         and not ordinary_staging_residue(path, None), 'RUNTIME_UNPROVED')
    saved, saved_gen, value = ordinary_boot_receipt()
    need(encode(value) == encode(ordinary_receipt(backup, binding, manifest, generation, 'restart-attempt')), 'ROLLBACK_DRIFT')
    ordinary_i2_context(backup, path, manifest, generation, saved, saved_gen, 'restart-attempt')
    no_jobs(UNITS)
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    sc('restart', X, wait=45)
    # systemctl is synchronous (no --no-block). Only a known successful
    # return, not a start or empty job queue, discharges the pending client.
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    record_ordinary_receipt(backup, binding, manifest, generation, 'restart-settled', predecessor=(saved, saved_gen))
    return {'state': 'dispatched', 'reason': 'RESTART_DISPATCHED'}


def complete_ordinary_apply(request, observed):
    global NETWORK_UPGRADE_ENTERED
    context, runtime = observed
    path, manifest, generation, backup, receipt, receipt_gen, _ = context
    units, tcp = runtime
    pending = backup['applyPending']
    binding = pending['recovery']
    finished = ordinary_preimage(backup, pending, binding)
    finished['currentApply'] = {k: pending[k] for k in ('nodeId', 'files', 'bridgeActive', 'bridgeUnit')}
    finished['currentApply']['tcp'] = tcp
    replacement = entry(encode(finished))
    need(len(raw(replacement)) <= 2 * MAX_FILE and time.monotonic() < DEADLINE, 'ROLLBACK_DRIFT')

    def before_replace(_fd, stage):
        require_machine(request['machineId'])
        foreign_no_pending()
        result, fresh = inspect_ordinary_recovery(request, own_stage=stage)
        need(result['state'] == 'can-complete' and fresh == observed, 'RUNTIME_UNPROVED')

    NETWORK_UPGRADE_ENTERED = True
    installed = write(path, manifest, replacement, generation=generation, witness=True, staged_check=before_replace)
    require_machine(request['machineId'])
    foreign_no_pending()
    need(ordinary_i2_runtime(backup) == ('LAUNCH_PROVED', runtime), 'RUNTIME_UNPROVED')
    record_ordinary_receipt(finished, binding, replacement, installed, 'applied', predecessor=(receipt, receipt_gen),
                            applied_units=units, launch_proof={'launch': pending['launch'], 'vpn': binding['vpn']})
    result, _ = inspect_ordinary_recovery(request)
    need(result == {'state': 'completed', 'reason': 'APPLIED_LOCALLY'} and time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return result


def ordinary_recovery_wire(request):
    need(set(request) == {'action', 'machineId', 'backupId', 'network', 'operationId', 'stageId'}
         and all(type(request[k]) is str and re.fullmatch(pattern, request[k]) for k, pattern in
                 (('machineId', r'[a-f0-9]{32}'), ('backupId', r'[a-f0-9]{32}'),
                  ('operationId', APPLY_UUID4), ('stageId', APPLY_UUID4))), 'CANDIDATE_INVALID')
    routing(request['network'])
    action = request['action']
    try:
        with directory(SYSTEM) as fd:
            lock = fcntl.LOCK_SH if action == ORDINARY_APPLY_OBSERVE else fcntl.LOCK_EX
            try:
                fcntl.flock(fd, lock | fcntl.LOCK_NB)
            except BlockingIOError:
                return {'state': 'stop', 'reason': 'WRITER_BUSY'}
            require_machine(request['machineId'])
            foreign_no_pending()
            response, context = inspect_ordinary_recovery(request)
            need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
            if action == ORDINARY_APPLY_RETURN:
                if response['state'] == 'can-return':
                    return return_ordinary_apply(request, context)
                if response['reason'] == 'APPLIED_LOCALLY':
                    return {'state': 'stop', 'reason': 'ALREADY_APPLIED'}
                if response['state'] in ('can-restart', 'can-complete'):
                    return {'state': 'stop', 'reason': 'PAIR_ALREADY_PUBLISHED'}
            if action == ORDINARY_APPLY_COMPLETE:
                if response['state'] == 'can-complete':
                    return complete_ordinary_apply(request, context)
                if response['state'] == 'can-restart':
                    return {'state': 'stop', 'reason': 'MAIN_PREDECESSOR'}
                if response['state'] == 'can-return':
                    return {'state': 'stop', 'reason': 'RETURN_NOT_REQUESTED'}
                if response['reason'] == 'RETURNED_LOCALLY':
                    return {'state': 'stop', 'reason': 'ALREADY_RETURNED'}
            if action == ORDINARY_APPLY_RESTART:
                if response['state'] == 'can-restart':
                    return restart_ordinary_apply(request, context)
                if response['state'] in ('can-return', 'can-complete', 'completed'):
                    return {'state': 'stop', 'reason': response['reason']}
            return response
    except (Refusal, OSError, ValueError, TypeError, KeyError, IndexError, subprocess.TimeoutExpired):
        if NETWORK_UPGRADE_ENTERED:
            raise Refusal('IN_FLIGHT') from None
        return {'state': 'stop', 'reason': 'OBSERVATION_UNPROVED'}


def publish_apply_profiles(request, path, manifest, backup, live, stable):
    global NETWORK_UPGRADE_ENTERED
    bad = 'ROLLBACK_DRIFT'
    after, runtime = backup['after'], backup['runtime']
    original = backup['before']
    original_unit = original['units'].get(B)
    installed = backup.get('currentApply')
    before, replacements, plan = {}, {}, {}
    placeholder = classic = False
    for key, target in (('main', MAIN), ('bridge', BRIDGE)):
        unpinned = installed is None and key not in after
        try:
            record, generation = apply_profile_read(target)
        except (Refusal, OSError):
            if not unpinned or key != 'bridge':
                raise
            raise Refusal(BRIDGE_PLACEHOLDER_UNPROVED) from None
        if not unpinned:
            expected = installed['files'][key] if installed is not None else [after[key], runtime['files'][key]]
            need(encode(file_pin(record, generation)) == encode(expected), bad)
        elif key == 'bridge':
            pinned = 'emptyBridgeGeneration' in original
            if record is not None or original['bridge'] is not None or pinned:
                need(generation is not None and record == original['bridge'] and canonical_empty_bridge(record),
                     BRIDGE_PLACEHOLDER_UNPROVED)
                # Never infer a historical generation pin from a live file.
                if pinned:
                    need(generation == original['emptyBridgeGeneration'], BRIDGE_PLACEHOLDER_UNPROVED)
                else:
                    classic = not bridge_unit_absent_pin(original_unit)
                    if classic:
                        need(encode(record) == encode(original['bridge']), BRIDGE_PLACEHOLDER_UNPROVED)
                placeholder = True
        else:
            raise Refusal(bad)
        stage = read(target + '.rebuild-' + request['stageId'] + '.json')
        if stage is None:
            raise Refusal(bad)
        need(stage['mode'] == 0o600 and digest(raw(stage)) == request['profiles'][key], bad)
        before[key] = (record, generation)
        replacements[key] = {**(record or entry(b'', 0o640, pwd.getpwnam('nobody').pw_gid)), 'data': stage['data']}
        plan[key] = file_pin(replacements[key], [10**20 - 1] * 3)
    node = request['nodeId']
    pins = unique_profile(before['main'][0])['inbounds']
    need([i.get('tag') for i in pins if i.get('tag', '').startswith('relay-l2tp-')
          and not ('accountMap' in request and i['tag'].startswith('relay-l2tp-x-'))] == ['relay-l2tp-' + node], bad)
    side = unique_profile(replacements['bridge'])
    d, token = request['network'], request['backupId']
    ports = apply_account_ports(replacements['main'], side, node, d)
    # Stock Apply must not expose account listeners through stock nft.
    need('accountMap' in request or not ports and 'accountMapPorts' not in backup, 'CANDIDATE_INVALID')
    transit_inbounds(unique_profile(replacements['main']), apply_transit(replacements['main']))
    active = bool(side['inbounds'] or any(o.get('protocol') == 'vless' and o.get('settings', {}).get('reverse', {}).get('tag')
                                         for o in side['outbounds']))
    info = unit(B)
    if classic:
        old_unit = classic_bridge_pin(info, original_unit)
    else:
        if placeholder:
            need(bridge_unit_absent(info), BRIDGE_PLACEHOLDER_UNPROVED)
        need(xray_accounts_match(info, original['units'][B]), bad)
        old_unit = apply_bridge_state(info, installed is not None and installed['bridgeActive'])
        need(old_unit == (None if installed is None else installed['bridgeUnit']), bad)
    bridge_unchanged = classic and not active
    account = None
    if 'accountMap' in request:
        # Scope this writer to a MAIN-only listener transition, not a topology
        # or BRIDGE change. The panel binds the full images to approved Preview.
        need(not active and before['bridge'][0] == replacements['bridge'], bad)
        bridge_unchanged = True
        nft = apply_profile_read(NFT_FILE)
        old_ports, rows = account_apply_preimage(d, token, backup, nft)
        need(old_ports == apply_account_ports(before['main'][0], side, node, d), bad)
        account_map_listeners(d, old_ports, before['main'][0], before['bridge'][0])
        account_map_listeners(d, ports, replacements['main'], replacements['bridge'])
        frame = request['accountMap']
        prior = account_wire_rows(d, old_ports, frame['before'])
        desired = account_wire_rows(d, ports, frame['after'])
        missing = sorted(set(old_ports) - set(ports))
        added = sorted(set(ports) - set(old_ports))
        need((bool(added) != bool(missing)) and rows == prior
             and not any(p in missing for _, p in rows) and sorted({p for _, p in desired}) == ports, bad)
        if not old_ports:
            account_stock_network(backup, after['net'])
        elif 'accountStockNet' in backup:
            account_original_network(backup)
        def predecessor_policy():
            if old_ports:
                # The mapped observer compares the live policy with the exact
                # pinned port roster and rows, including the rule and route.
                account_policy_live(d, token, old_ports, rows)
                return dict(nft=account_map_hash(d, token, old_ports, rows), rule=True, route=True)
            observed = pinned_network_projection(d, token, False)
            need(all(observed.values()), bad)
            return observed

        policy = predecessor_policy()
        owner = account_apply_owner(d, old_ports, added, live, before['main'][1])
        need(apply_profile_read(NFT_FILE) == nft, bad)
        account = dict(before=prior, after=desired, ports=ports, nft=file_pin(*nft), owner=owner)
    else:
        need(not ports and 'accountMapPorts' not in backup, 'CANDIDATE_INVALID')
    if bridge_unchanged:
        need(replacements['bridge'] == before['bridge'][0], BRIDGE_PLACEHOLDER_UNPROVED)
        plan['bridge'] = file_pin(*before['bridge'])

    def same_placeholder():
        info = unit(B)
        return classic_bridge_pin(info, original_unit) == old_unit if classic else bridge_unit_absent(info)

    unit_path = SYSTEM + '/' + B
    new_unit = entry(request['bridgeUnit'].encode(), 0o644) if active and old_unit is None else None
    need(new_unit is None or digest(raw(new_unit)) == APPLY_BRIDGE_UNIT_SHA, bad)
    pending: dict[str, Any] = dict(phase=backup['phase'], nodeId=node, bridgeActive=active, bridgeUnit=old_unit,
                   mainInvocation=live, files=plan)
    if account is not None:
        pending['accountMap'] = account
    if new_unit is not None:
        pending['bridgeUnit'] = file_pin(new_unit, [10**20 - 1] * 3)
    generation = remove_generation(path)
    binding = None
    tail = None
    if 'operationId' in request:
        current_boot = boot()
        _, _, previous = ordinary_boot_receipt()
        need(current_boot == installed_boot(backup) and re.fullmatch(BOOT_ID_PATTERN, current_boot)
             and entry(encode(backup)) == manifest and generation is not None, bad)
        need(not (previous.get('backupId') == token and previous.get('operationId') == request['operationId']
                  and previous.get('boot') == current_boot), bad)
        binding = dict(operationId=request['operationId'], stageId=request['stageId'], boot=current_boot,
                       priorPhase=backup['phase'], priorManifest=file_pin(manifest, generation),
                       priorFiles={k: file_pin(*v) if v[0] is not None else None for k, v in before.items()},
                       priorBridgeUnit=old_unit, priorBridge=ordinary_unit_pin(B), priorMain=ordinary_unit_pin(X),
                       mainInvocation=live, vpn=stable)
        pending.update(phase=ORDINARY_APPLY_PHASE, recovery=binding)

    def tail_footprint(main_generation):
        no_jobs(UNITS)
        x = unit(X)
        need(x['InvocationID'] == live and ordinary_unit_pin(X, x) == binding['priorMain']
             and ordinary_unit_pin(B) == binding['priorBridge'], 'RUNTIME_UNPROVED')
        files = ordinary_main_unit_files(backup, x)
        ordinary_main_view(x, binding['priorMain'][1], main_generation)
        return ordinary_quiet_bridge(backup, old_unit, info), files

    if binding is not None and not active and new_unit is None:
        try:
            tail, main_unit_files = tail_footprint(before['main'][1])
        except (Refusal, OSError):
            # Before I1 no mutation has entered. Leave the ineligible Apply
            # on the legacy tail; do not confer recovery authority on its I2.
            pass
    journal = {**backup, 'phase': APPLY_PROFILES_PHASE, 'applyPending': pending}
    proof = entry(encode(journal))
    if placeholder:
        need(same_placeholder() and apply_profile_read(BRIDGE) == before['bridge'], BRIDGE_PLACEHOLDER_UNPROVED)
    need(generation is not None and len(raw(proof)) <= 2 * MAX_FILE and time.monotonic() < DEADLINE, bad)

    def guard_absent(x):
        guard_path = account_guard_path()
        return (ACCOUNT_GUARD_DROPIN not in x['DropInPaths'] and read(guard_path, 65536) is None
                and remove_generation(guard_path) is None)

    def journal_require(ok):
        if not ok:
            raise ApplyJournalDrift(bad)

    def check_journal_guard(x):
        need(all(type(x.get(key)) is str for key in ('DropInPaths', 'After', 'ExecStartPre')), 'RUNTIME_UNPROVED')
        need(all(re.fullmatch(r'/[^\x00\r\n]+\.conf', path) for path in x['DropInPaths'].split())
             and all(re.fullmatch(r'[^\x00\r\n]+\.(?:service|socket|target|device|mount|automount|swap|timer|path|slice|scope)', name)
                     for name in x['After'].split()), 'RUNTIME_UNPROVED')
        start = x['ExecStartPre']
        need(not start or re.fullmatch(r'\{ path=/[^ ;{}\r\n]+ ; argv\[\]=[^{}\r\n]+ ; '
                                       r'ignore_errors=(?:yes|no) ;[^{}\r\n]*\}', start), 'RUNTIME_UNPROVED')
        journal_require(account_guard_loaded(x, backup['accountGuard']) if old_ports else guard_absent(x))

    def journal_unit():
        x = unit(X)
        need(re.fullmatch(r'(?:[0-9a-f]{32})?', x['InvocationID']) is not None
             and re.fullmatch(r'[0-9]+', x['MainPID']) is not None
             and x['NeedDaemonReload'] in ('yes', 'no') and x['PrivateNetwork'] in ('yes', 'no'), 'RUNTIME_UNPROVED')
        journal_require(working(x) and x['PrivateNetwork'] == 'no' and [x['InvocationID'], x['MainPID']] == owner[:2])
        return x

    def owner_cgroup_changed():
        # RUNTIME_FOREIGN_CHANGE also covers a failed /proc/PID/stat check.
        # Require a positive, complete observation of a different cgroup.
        x = unit(X)
        invocation, pid, _ = owner
        group = x.get('ControlGroup', '')
        if (x.get('MainPID') != pid or x.get('InvocationID') != invocation or not working(x)
                or not re.fullmatch(r'/[^\x00\r\n]*', group)):
            return False
        with open('/proc/' + pid + '/cgroup', 'rb') as handle:
            data = handle.read(65537)
        if len(data) > 65536 or not data.endswith(b'\n'):
            return False
        paths = [line[3:] for line in data.split(b'\n') if line.startswith(b'0::')]
        return (len(paths) == 1 and re.fullmatch(rb'/[^\x00\r\n]*', paths[0]) is not None
                and paths[0] != os.fsencode(group) and unit(X) == x)

    def before_journal_publish(*_):
        journal_require(network_witness_absent(network_witness_path(token)))
        # Do not use the stock wrapper here: it maps malformed observations
        # onto the same refusal as drift. The raw observers keep them apart.
        observe = _JOURNAL_MAPPED_POLICY if old_ports else _JOURNAL_STOCK_POLICY
        layout = dict(d, accountMapPorts=old_ports, accountRows=rows) if old_ports else d
        try:
            run = lambda *args: journal_policy_command(token, *args)
            observed = observe(run, layout, token, TABLE, PRIORITY)
        except AccountMapRowsMismatch:
            raise ApplyJournalDrift(bad) from None
        journal_require(observed['nft'] == policy['nft'])
        x = journal_unit()
        check_journal_guard(x)
        try:
            journal_require(account_apply_owner(d, old_ports, added, live, before['main'][1], journal=True) == owner)
        except Refusal as error:
            if str(error) != RUNTIME_FOREIGN_CHANGE or not owner_cgroup_changed():
                raise
            raise ApplyJournalDrift(bad) from None
        journal_require(apply_profile_read(NFT_FILE) == nft and apply_profile_read(MAIN) == before['main'])
        y = journal_unit()
        check_journal_guard(y)
        need(y == x, 'RUNTIME_UNPROVED')

    def check_ordinary(*_):
        need(boot() == binding['boot'] and ordinary_preimage_state(backup, binding) is None, bad)

    already_entered = NETWORK_UPGRADE_ENTERED
    NETWORK_UPGRADE_ENTERED = True
    try:
        journal_generation = write(path, manifest, proof, generation=generation, witness=True,
                                   staged_check=before_journal_publish if account is not None else
                                   check_ordinary if binding is not None else None)
    except ApplyJournalDrift:
        # This exception can only originate in the staged check, before the
        # rename. It escapes write() only if staged-file cleanup did not fail.
        # Do not clear uncertainty for I/O errors, timeouts or later failures.
        if (read(path, 2 * MAX_FILE) == manifest and remove_generation(path) == generation
                and time.monotonic() < DEADLINE):
            NETWORK_UPGRADE_ENTERED = already_entered
        raise Refusal(bad) from None
    if binding is not None:
        record_ordinary_receipt(backup, binding, proof, journal_generation, 'intent')
    if account is not None:
        guard_path = account_guard_path()
        guard = account_guard_record(d, token)
        if not old_ports:
            # Only account-enabled MAIN needs an early ingress hook. Do not
            # move or rewrite the stock NET unit or its :12345 boot ordering.
            # A stale manager can report this drop-in even with no file. Check
            # that preimage again before creating it after the journal rename.
            need(guard_absent(unit(X)), bad)
            mkdir(os.path.dirname(guard_path), 0o755, exist_ok=True)
            guard_gen = write(guard_path, None, guard, witness=True, staged_check=lambda *_: need(guard_absent(unit(X)), bad))
            sc('daemon-reload', wait=12)
        else:
            guard_gen = remove_generation(guard_path)
            need(file_pin(guard, guard_gen) == backup['accountGuard'], bad)
        account['guard'] = file_pin(guard, guard_gen)
        need(account_guard_loaded(unit(X), account['guard']), bad)
    if account is not None and added:
        # Block direct ingress to new wildcard sockets before MAIN can read
        # the file. Keep the old elements until successor ownership is proved.
        need(apply_profile_read(NFT_FILE) == nft, bad)
        need(account_apply_owner(d, old_ports, added, live, before['main'][1]) == owner, bad)
        guarded = _ACCOUNT_MAP['map_image'](managed_nft_bytes(d, token), d, ports, rows)
        candidate = entry(guarded, 0o644)
        guard_nft_gen = write(NFT_FILE, nft[0], candidate, generation=nft[1], witness=True)
        account['nft'] = file_pin(candidate, guard_nft_gen)
        replace_account_policy(guarded)
        account_policy_live(d, token, ports, rows)
    for key, target in (('bridge', BRIDGE), ('main', MAIN)):
        record, generation = before[key]
        if placeholder and key == 'bridge':
            need(same_placeholder() and time.monotonic() < DEADLINE, bad)
        if key == 'bridge' and bridge_unchanged:
            need(apply_profile_read(target) == before[key], bad)
            continue
        def check_guard(*_):
            current = apply_profile_read(NFT_FILE)
            guarded_ports, guarded_rows = pending_account_policy(d, token, backup, account, current)
            need(account_guard_loaded(unit(X), account['guard']), bad)
            account_policy_live(d, token, guarded_ports, guarded_rows)
            need(apply_profile_read(NFT_FILE) == current, bad)

        observed = write(target, record, replacements[key], generation=generation, witness=True,
                         staged_check=check_guard if account is not None and key == 'main' else None)
        pending['files'][key] = file_pin(replacements[key], observed)
    if new_unit is not None:
        pending['bridgeUnit'] = file_pin(new_unit, write(unit_path, None, new_unit, witness=True))
    read_apply_profiles(pending['files'])
    if tail is not None:
        need(tail_footprint(pending['files']['main'][1]) == (tail, main_unit_files), bad)
        boundary = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        need(type(boundary) is int and boundary > 0, bad)
        pending['launch'] = dict(tail=tail, boottimeNs=boundary, mainUnitFiles=main_unit_files)
    final = entry(encode(journal))

    def before_i2(*_):
        require_machine(request['machineId'])
        foreign_no_pending()
        read_apply_profiles(pending['files'])
        need(boot() == binding['boot'] and tail_footprint(pending['files']['main'][1]) == (tail, main_unit_files)
             and time.monotonic() < DEADLINE, bad)

    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    final_generation = write(path, proof, final, generation=journal_generation, witness=binding is not None,
                             staged_check=before_i2 if tail is not None else None)
    if binding is not None:
        record_ordinary_receipt(backup, binding, final, final_generation, 'pair')
    return final, bridge_unchanged, tail


def apply_network(request, action):
    global NETWORK_UPGRADE_ENTERED
    token, d = request['backupId'], request['network']
    finalizing = action == 'finalize-apply-profiles'
    path, manifest, backup, _ = owned_installation(request, pending_apply=finalizing or action == 'restart-apply-network')
    networkd_protection_check(token)
    pending = backup.get('applyPending')
    # A pre-publication verify/prepare proof is not restart authority, even
    # when an I1 return restored those exact installed manifest bytes.
    need(action != 'restart-apply-network' or pending is not None, 'ROLLBACK_DRIFT')
    binding = None
    pending_phase = None
    bound_generation = None
    if pending is not None:
        pending_phase = pending['phase']
        if pending_phase == ORDINARY_APPLY_PHASE:
            need('accountMap' not in pending and 'accountMapPorts' not in backup, 'ROLLBACK_DRIFT')
            binding = pending['recovery']
            pending_phase = ordinary_preimage(backup, pending, binding)['phase']
            bound_generation = remove_generation(path)
            _, _, witness = ordinary_boot_receipt()
            allowed = ('pair', 'restart-attempt', 'restart-settled') if 'launch' in pending else ('pair',)
            need(bound_generation is not None and binding['boot'] == boot() and
                 any(encode(witness) == encode(ordinary_receipt(backup, binding, manifest, bound_generation, phase))
                     for phase in allowed),
                 'ROLLBACK_DRIFT')
        need(backup['phase'] == APPLY_PROFILES_PHASE and installed_phase(pending_phase), 'ROLLBACK_DRIFT')
        read_apply_profiles(pending['files'])
    record, generation = read(NET, 65536), remove_generation(NET)
    need(after_match(record, backup['after']['net']) and generation == backup['runtime']['files']['net'], 'ROLLBACK_DRIFT')
    # At restart entry the new files are already published, but MAIN still
    # runs the old generation and BRIDGE may be stopped. The caller checked
    # the old handoff before publishing; check MAIN after its restart and the
    # effective pair in the final verify, never join new files to old sockets.
    account_layout = request.get('account') is True
    legacy, stable, main_invocation, _ = apply_network_snapshot(
        d, token, backup, record, generation, handoff_check=action != 'restart-apply-network',
        account_layout=account_layout)
    if legacy and account_layout:
        # Requires is a specific read-only refusal, not an alias for a stale
        # or unknown generation. Account preparation never upgrades NET.
        require_machine(request['machineId'])
        check_runtime_boot(backup)
        need(read(path, 2 * MAX_FILE) == manifest and apply_profile_read(NET) == (record, generation), 'ROLLBACK_DRIFT')
        need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
        raise Refusal(ACCOUNT_EXIT_LAYOUT_LEGACY)
    account = pending.get('accountMap') if pending is not None else None
    need('accountMapPorts' not in backup or account is not None
         or action not in ('restart-apply-network', 'finalize-apply-profiles'), 'RUNTIME_UNPROVED')
    nft = None
    old_ports, added, removed = [], [], []
    if account is not None or 'accountMapPorts' in backup:
        nft = apply_profile_read(NFT_FILE)
        if account is not None:
            pending_account_policy(d, token, backup, account, nft)
            old_ports = backup.get('accountMapPorts', [])
            if not account['ports']:
                account_original_network(backup)
            added = sorted(set(account['ports']) - set(old_ports))
            removed = sorted(set(old_ports) - set(account['ports']))
        else:
            old_ports, rows = account_apply_preimage(d, token, backup, nft)
            _ACCOUNT_MAP['map_settled'](backup)
            main = apply_profile_read(MAIN)
            need(encode(file_pin(*main)) == encode(_ACCOUNT_MAP['map_main_pin'](backup)), 'ROLLBACK_DRIFT')
            account_map_listeners(d, old_ports, main[0], None)
            check_runtime_unit_epoch(backup['runtime'], X, unit(X))
            account_apply_owner(d, old_ports, [], main_invocation, main[1])
        need(apply_profile_read(NFT_FILE) == nft, 'ROLLBACK_DRIFT')
    if action == 'prepare-apply-network':
        ensure_networkd_protection(backup)
    if legacy and action == 'prepare-apply-network':
        replacement = entry(network_unit(d, 'bridge' in backup['after']), 0o644)
        pin = digest(raw(replacement))
        # Do not adopt a partial file/manager/receipt transition on replay.
        # The intent retains the exact old receipt and the intended new bytes.
        pending = entry(encode({**backup, 'phase': 'network-upgrading', 'networkUpgrade': pin}))
        need(apply_network_snapshot(d, token, backup, record, generation)[:3]
             == (True, stable, main_invocation), 'ROLLBACK_DRIFT')
        NETWORK_UPGRADE_ENTERED = True
        write(path, manifest, pending)
        need(remove_generation(NET) == generation, 'ROLLBACK_DRIFT')
        write(NET, record, replacement)
        generation = remove_generation(NET)
        sc('daemon-reload', wait=12)
        need(apply_network_snapshot(d, token, backup, replacement, generation)[:3]
             == (False, stable, main_invocation), 'ROLLBACK_DRIFT')
        backup['after']['net'] = {**replacement, 'data': pin}
        backup['runtime']['files']['net'] = generation
        manifest = entry(encode(backup))
        write(path, pending, manifest)
        need(read(path, 2 * MAX_FILE) == manifest, 'ROLLBACK_DRIFT')
        legacy = False
    need(action != 'prepare-apply-network' or not legacy, 'RUNTIME_UNPROVED')
    def apply_proof(receipt, attempted=False):
        payload = raw(receipt)
        if attempted:
            # Bind the exact successor separately in the existing pending
            # receipt while preserving the caller's publication proof.
            value = json.loads(payload)
            del value['applyPending']['accountRestart']
            payload = encode(value)
        pins = [digest(payload), generation, stable]
        if nft is not None:
            pins.append(file_pin(*nft))
        return digest(encode(pins))

    attempted = account is not None and 'accountRestart' in pending
    successor = pending['accountRestart'] if attempted else None
    proof = apply_proof(manifest, attempted)
    if finalizing or action in ('verify-apply-network', 'restart-apply-network', 'publish-apply-profiles'):
        need(not legacy and proof == request['proof'], 'RUNTIME_UNPROVED')
    ordinary_tail = None
    bridge_unchanged = False
    if action == 'publish-apply-profiles':
        manifest, bridge_unchanged, ordinary_tail = publish_apply_profiles(request, path, manifest, backup, main_invocation, stable)
        if 'accountMap' in request:
            nft = apply_profile_read(NFT_FILE)
        proof = apply_proof(manifest)
    direct_only = binding is not None and 'launch' in pending
    if direct_only:
        selector = {**request, **{k: binding[k] for k in ('operationId', 'stageId')}}
        status, observed = inspect_ordinary_recovery(selector)
        if finalizing:
            need(status['state'] == 'can-complete', 'RUNTIME_UNPROVED')
            complete_ordinary_apply(selector, observed)
            return {'ok': True, 'backupId': token, 'proof': proof}
        need(action == 'restart-apply-network' and status['state'] == 'can-restart', 'RUNTIME_UNPROVED')
        restart_ordinary_apply(selector, observed)
    if action == 'restart-apply-network':
        # Final effective-graph observation and the actual restart share the
        # DIRECT flock; no manager reload or separate SSH channel intervenes.
        need(pending is None or main_invocation == pending['mainInvocation'], 'RUNTIME_UNPROVED')
        if pending is not None:
            read_apply_profiles(pending['files'])
        if account is not None:
            need(not attempted, 'RUNTIME_UNPROVED')
            predecessor = account_apply_owner(d, old_ports, added, main_invocation)
            need(predecessor == account['owner'], 'RUNTIME_UNPROVED')
            manifest_generation = remove_generation(path)
            need(manifest_generation is not None and time.monotonic() < DEADLINE, 'ROLLBACK_DRIFT')
        NETWORK_UPGRADE_ENTERED = True
        if account is not None:
            pending['accountRestart'] = None
            attempt_receipt = entry(encode(backup))
            manifest_generation = write(path, manifest, attempt_receipt, generation=manifest_generation, witness=True)
            manifest = attempt_receipt
            read_apply_profiles(pending['files'])
            need(account_apply_owner(d, old_ports, added, main_invocation) == predecessor
                 and apply_profile_read(NFT_FILE) == nft and time.monotonic() < DEADLINE, 'RUNTIME_UNPROVED')
        if not direct_only:
            sc('restart', X, wait=45)
        until = min(DEADLINE, time.monotonic() + 6)
        while True:
            new_legacy, new_stable, active_invocation, ready = apply_network_snapshot(
                d, token, backup, record, generation, listeners_required=False)
            need(not new_legacy and new_stable == stable and active_invocation != main_invocation, 'RUNTIME_UNPROVED')
            need(time.monotonic() < until, 'RUNTIME_UNPROVED')
            if account is not None and ready:
                successor = account_apply_owner(d, account['ports'], removed, active_invocation,
                                                pending['files']['main'][1], wait=True)
                ready = successor is not None
            if ready:
                break
            time.sleep(0.2)
        if account is not None:
            need(successor is not None and predecessor is not None and successor[1:] != predecessor[1:], 'RUNTIME_UNPROVED')
            pending['accountRestart'] = successor
            read_apply_profiles(pending['files'])
            need(apply_profile_read(NFT_FILE) == nft, 'ROLLBACK_DRIFT')
            write(path, manifest, entry(encode(backup)), generation=manifest_generation, witness=True)
    if finalizing:
        if pending is None:
            raise Refusal('ROLLBACK_DRIFT')
        NETWORK_UPGRADE_ENTERED = True  # The earlier publication has entered.
        need(main_invocation != pending['mainInvocation'], 'RUNTIME_UNPROVED')
        manifest_generation = remove_generation(path)
        x, b = unit(X), unit(B)
        old_units = backup['before']['units']
        need(xray_accounts_match(x, old_units[X]) and xray_accounts_match(b, old_units[B]), 'ROLLBACK_DRIFT')
        b_state = apply_bridge_state(b, pending['bridgeActive'])
        need(b_state == pending['bridgeUnit'], 'ROLLBACK_DRIFT')
        profiles = read_apply_profiles(pending['files'])
        rows = sock_rows()
        xray_users(profiles['main'], x, rows, apply_transit(profiles['main']))
        apply_udp_check(profiles, rows, x, b, d['tproxyPort'])
        tcp = apply_tcp_pin(rows, x, b)
        snapshot = apply_network_snapshot(d, token, backup, record, generation)
        confirmed_rows = sock_rows()
        apply_udp_check(profiles, confirmed_rows, x, b, d['tproxyPort'])
        need(snapshot[:3] == (False, stable, main_invocation) and x['InvocationID'] == main_invocation
             and x['UnitFileState'] == 'enabled'
             and apply_tcp_pin(confirmed_rows, x, b) == tcp and apply_bridge_state(b, pending['bridgeActive']) == b_state
             and unit(X) == x and unit(B) == b and manifest_generation is not None
             and time.monotonic() < DEADLINE, 'RUNTIME_UNPROVED')
        read_apply_profiles(pending['files'])
        finished = {**backup, 'phase': pending_phase, 'currentApply': {
            'nodeId': pending['nodeId'], 'files': pending['files'], 'bridgeActive': pending['bridgeActive'],
            'bridgeUnit': b_state, 'tcp': tcp}}
        del finished['applyPending']
        if account is not None:
            need(nft is not None and successor is not None, 'RUNTIME_UNPROVED')
            def owner():
                need(account_apply_owner(d, account['ports'], removed, main_invocation,
                                         pending['files']['main'][1]) == successor, 'RUNTIME_UNPROVED')

            owner()
            need(read(path, 2 * MAX_FILE) == manifest and remove_generation(path) == manifest_generation
                 and apply_profile_read(NFT_FILE) == nft, 'ROLLBACK_DRIFT')
            publish_account_network(backup, finished, account, nft, record, generation, stable, successor, owner)
            read_apply_profiles(pending['files'])
        replacement = entry(encode(finished))
        need(len(raw(replacement)) <= 2 * MAX_FILE, 'ROLLBACK_DRIFT')
        if binding is not None:
            need(bound_generation == manifest_generation, 'ROLLBACK_DRIFT')
            applied_units = [ordinary_unit_pin(X, x), ordinary_unit_pin(B, b)]
            generation = write(path, manifest, replacement, generation=bound_generation, witness=True)
            record_ordinary_receipt(backup, binding, replacement, generation, 'applied', applied_units=applied_units)
        elif account is None:
            write(path, manifest, replacement, generation=manifest_generation)
        else:
            write(path, manifest, replacement, generation=manifest_generation, witness=True,
                  staged_check=lambda *_: owner())
    return {'ok': True, 'backupId': token, 'proof': proof, **({'bridgeUnchanged': True} if bridge_unchanged else {}),
            **({'ordinaryTail': ordinary_tail} if ordinary_tail is not None else {})}


def replace_account_policy(policy):
    batch = f'delete table inet {TABLE}\n'.encode() + policy
    command('/usr/sbin/nft', '-f', '-', data=batch, quiet=True)


def publish_account_network(backup, finished, account, nft, record, generation, stable, successor, owner):
    bad = 'ROLLBACK_DRIFT'
    d, token = backup['network'], backup['backupId']
    ports, rows = account['ports'], account['after']
    sidecar = 'bridge' in backup['after']
    stock = managed_nft_bytes(d, token)
    if ports:
        policy, unit_bytes, mapped_hash = render_account_map_layout(d, token, sidecar, ports, rows)
        net = entry(unit_bytes, 0o644)
        if 'accountMapPorts' not in backup:
            pin = backup['after']['net']
            need(account_stock_network(backup, pin)[1] == record, bad)
            finished['accountStockNet'] = pin
        finished['accountMapPorts'] = ports
        finished['accountGuard'] = account['guard']
    else:
        policy = stock
        stock_kind, net = account_original_network(backup)
        finished.pop('accountMapPorts')
        finished.pop('accountGuard', None)
        finished.pop('accountStockNet', None)
    candidate = entry(policy, 0o644)
    need(time.monotonic() < DEADLINE and apply_profile_read(NET) == (record, generation)
         and apply_profile_read(NFT_FILE) == nft, bad)
    # MAIN now runs the successor and withdrawn sockets have gone. Only now
    # narrow either copy of the guard. The resident NET invocation stays put.
    owner()
    replace_account_policy(policy)

    def observe():
        if ports:
            account_policy_live(d, token, ports, rows)
            return mapped_hash
        live = pinned_network_projection(d, token, False)
        need(all(live.values()), bad)
        if stock_kind == 'wants':
            live = network_projection(d, token, removing=True)
            need(all(live.values()), bad)
        return live['nft']

    live_hash = observe()
    nft_generation = write(NFT_FILE, nft[0], candidate, generation=nft[1], witness=True)
    net_generation = write(NET, record, net, generation=generation, witness=True)
    if not ports:
        write(account_guard_path(), account_guard_record(d, token), None, generation=account['guard'][1])
    sc('daemon-reload', wait=12)
    after = dict(backup['after'], nft=file_pin(candidate, nft_generation)[0], net=file_pin(net, net_generation)[0])
    runtime = {**backup['runtime'], 'files': dict(backup['runtime']['files'], nft=nft_generation, net=net_generation),
               'nft': live_hash}
    invocation, pid, _ = successor
    runtime['invocations'] = [invocation, *runtime['invocations'][1:]]
    if 'pids' in runtime:
        runtime['pids'] = [pid, *runtime['pids'][1:]]
    finished.update(after=after, runtime=runtime)
    need(apply_network_snapshot(d, token, finished, net, net_generation)[:3] == (False, stable, invocation)
         and apply_profile_read(NFT_FILE) == (candidate, nft_generation) and observe() == live_hash
         and time.monotonic() < DEADLINE, bad)
    owner()


def file_pin(record: Any, generation):
    need(record is not None and generation is not None, 'ROLLBACK_DRIFT')
    return [{**record, 'data': digest(raw(record))}, generation]


ACCOUNT_MAP_ACTIONS = ('observe-apply-account-map', 'apply-account-map')


def account_socket_ready(rows, ports, excluded, pid):
    need(not any(port in excluded for _, _, port, _ in rows), 'RUNTIME_UNPROVED')
    sockets = [(p, a, port, owners) for p, a, port, owners in rows if port in ports]
    pairs = {(p, port) for p, _, port, _ in sockets}
    need(len(sockets) == len(pairs) and all(p in ('tcp', 'udp') and a in ('0.0.0.0', '*', '[::]')
                                         and owners == [pid] for p, a, _, owners in sockets), 'RUNTIME_UNPROVED')
    return pairs == {(p, port) for p in ('tcp', 'udp') for port in ports}


def account_map_listeners(d, ports, main, bridge):
    bad = 'ACCOUNT_MAP_UNPROVED'
    owned, other, stock = {}, [], []
    for inbound in unique_profile(main)['inbounds']:
        tag, port = inbound['tag'], inbound['port']
        if not tag.startswith('relay-l2tp-x-'):
            other.append(inbound)
            if tag.startswith('relay-l2tp-'):
                stock.append(inbound)
            continue
        need(re.fullmatch(r'relay-l2tp-x-[a-f0-9]{24}(?:-no-geo)?', tag) and type(port) is int
             and port in ports and port not in owned, bad)
        expected = follow_relay_tproxy(tag, port)
        expected['sniffing'] = dict(enabled=True, destOverride=['http', 'tls', 'quic'], routeOnly=True)
        need(encode(inbound) == encode(expected), bad)
        owned[port] = tag
    need(sorted(owned) == ports and len(set(owned.values())) == len(ports)
         and len(stock) == 1 and re.fullmatch(r'relay-l2tp-[a-f0-9]{24}', stock[0]['tag'])
         and encode(stock[0]) == encode(follow_relay_tproxy(stock[0]['tag'], d['tproxyPort'])), bad)
    other.remove(stock[0])
    if bridge is not None:
        side = unique_profile(bridge)['inbounds']
        need(not any(i['tag'].startswith('relay-l2tp-') for i in side), bad)
        other.extend(side)
    need(not follow_relay_port_conflict(other, [d['tproxyPort'], *ports]), bad)


def account_map_wire(request):
    global NETWORK_UPGRADE_ENTERED
    bad, invalid = 'ACCOUNT_MAP_UNPROVED', 'CANDIDATE_INVALID'
    changing = request['action'] == 'apply-account-map'
    keys = {'action', 'machineId', 'backupId', 'network', 'profileSha256'}
    pins = (('machineId', 32), ('backupId', 32), ('profileSha256', 64))
    if changing:
        keys |= {'before', 'after', 'generation'}
        pins += (('generation', 64),)
    need(set(request) == keys and all(type(request[k]) is str and re.fullmatch(r'[a-f0-9]{%d}' % size, request[k])
                                     for k, size in pins), invalid)
    d = routing(request['network'])
    token, machine = request['backupId'], request['machineId']
    path = manifest_path(token)
    owner = os.path.dirname(path)
    bridge_dir = os.path.dirname(BRIDGE)
    folders = (SYSTEM, VAULT, owner, NFT_DIR, os.path.dirname(MAIN), bridge_dir)
    profile_stages = [(os.path.dirname(p), os.path.basename(p) + '.rebuild-') for p in (MAIN, BRIDGE)]

    with directory(SYSTEM) as fd:
        fcntl.flock(fd, (fcntl.LOCK_EX if changing else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        lock_id = install_lock_identity(fd)
        require_machine(machine)
        _, original, backup, _ = owned_installation(request)
        need('accountMapPorts' in backup, 'ACCOUNT_MAP_UNSUPPORTED')
        _ACCOUNT_MAP['map_settled'](backup)
        ports = _ACCOUNT_MAP['map_ports'](d, backup['accountMapPorts'])
        runtime = backup['runtime']
        applied = backup.get('currentApply')
        bridge_pin = (applied['files']['bridge'] if applied is not None else
                      [backup['after']['bridge'], runtime['files']['bridge']] if 'bridge' in backup['after'] else None)

        def files(stage=None):
            require_machine(machine)
            check_runtime_boot(backup)
            foreign_no_pending()
            package_no_pending()
            dirs = []
            for folder in dict.fromkeys(folders):
                private = folder in (VAULT, owner)
                if folder == bridge_dir and folder != os.path.dirname(MAIN) and directory_absent(folder):
                    need(bridge_pin is None, bad)
                    dirs.append(None)
                    continue
                recovery_scan(folder, lambda n: (folder, n) != stage and (
                    n != 'manifest.json' if folder == owner else n.startswith('.direct-') or
                    any(parent == folder and n.startswith(prefix) for parent, prefix in profile_stages)), private=private)
                with directory(folder, private=private) as held:
                    dirs.append(directory_pin(os.fstat(held)))
            pinned = []
            for target, limit in ((path, 2 * MAX_FILE), (NFT_FILE, 1024 * 1024), (NET, 65536),
                                  (MAIN, MAX_FILE), (BRIDGE, MAX_FILE)):
                gen = remove_generation(target)
                rec = read(target, limit)
                need((gen is None) == (rec is None) and remove_generation(target) == gen, bad)
                pinned.append((rec, gen))
            need(install_lock_identity(fd) == lock_id and time.monotonic() < DEADLINE, bad)
            return dirs, pinned

        first = files()
        dirs, (manifest, nft, net, main, bridge) = first
        need(manifest[0] == original == entry(encode(backup)), bad)
        need(encode(file_pin(*net)) == encode([backup['after']['net'], runtime['files']['net']]), bad)
        need(net[0] == entry(account_map_unit(d, 'bridge' in backup['after'], token, ports), 0o644)
             and encode(file_pin(*main)) == encode(_ACCOUNT_MAP['map_main_pin'](backup))
             and digest(raw(main[0])) == request['profileSha256'], bad)
        if bridge_pin is not None:
            need(encode(file_pin(*bridge)) == encode(bridge_pin), bad)
        else:
            need(bridge[0] is None or bridge[0] == backup['before'].get('bridge') and canonical_empty_bridge(bridge[0]), bad)
            if 'emptyBridgeGeneration' in backup['before']:
                need(encode(bridge[1]) == encode(backup['before']['emptyBridgeGeneration']), bad)
        account_map_listeners(d, ports, main[0], bridge[0])
        stock = managed_nft_bytes(d, token)
        _, rows = account_policy(d, token, backup, nft)

        if changing:
            before, after = (account_wire_rows(d, ports, request[k]) for k in ('before', 'after'))
            old, new = dict(before), dict(after)
            delta = [ip for ip in old.keys() | new.keys() if old.get(ip) != new.get(ip)]
            need(len(delta) == 1, invalid)
            need(before == rows, bad)
            ip, = delta
            batch = ''
            if ip in old:
                batch += f'delete element inet {TABLE} acct {{ {ip} }}\n'
            if ip in new:
                batch += f'add element inet {TABLE} acct {{ {ip} : {new[ip]} }}\n'

        def live(elements):
            no_jobs(UNITS)
            x, n = unit(X), unit(NET_UNIT)
            need(n['PrivateNetwork'] == 'no' and (n['ActiveState'], n['SubState']) == ('active', 'exited')
                 and network_unit_loaded(n, False, net[0]) and working(x) and x['SubState'] == 'running'
                 and x['PrivateNetwork'] == 'no', bad)
            check_runtime_unit_epoch(runtime, NET_UNIT, n)
            check_runtime_unit_epoch(runtime, X, x)
            pid = xray_argv(x)
            ticks = reattest_process(pid, x)
            main_loaded_after_file(x, ticks, main[1])
            sockets = sorted((p, a, port, owners) for p, a, port, owners in sock_rows()
                             if port == d['tproxyPort'] or port in ports)
            need(account_socket_ready(sockets, [d['tproxyPort'], *ports], [], pid), bad)
            handles = []

            def run(*args):
                data = command(*args, quiet=True)
                if args == ('/usr/sbin/nft', '-j', '-s', '-a', 'list', 'table', 'inet', TABLE):
                    handles.extend((k, v['handle']) for row in json.loads(data)['nftables']
                                   for k, v in row.items() if k != 'metainfo')
                return data

            account_policy_live(d, token, ports, elements, run)
            need(handles, bad)
            no_jobs(UNITS)
            need(unit(X) == x and unit(NET_UNIT) == n and reattest_process(pid, x) == ticks, bad)
            return x, n, ticks, sockets, handles

        anchor = live(rows)

        def map_generation(receipt, table):
            # Bind both installed generations, including the manifest written
            # by this Apply, even when later publications restore the same rows.
            return digest(encode(['apply-account-map-v1', machine, token, installed_boot(backup), lock_id, dirs,
                                  receipt[1], net[1], main[1], bridge[1], file_pin(*table), anchor]))

        generation = map_generation(manifest, nft)
        need(files() == first, bad)
        if not changing:
            need(live(rows) == anchor and files() == first, bad)
        else:
            new_nft = entry(_ACCOUNT_MAP['map_image'](stock, d, ports, after), 0o644)
            mapped_hash = account_map_hash(d, token, ports, after)

            def receipt(table_gen):
                pin, _ = file_pin(new_nft, table_gen)
                return entry(encode({**backup, 'after': {**backup['after'], 'nft': pin},
                                     'runtime': {**runtime, 'nft': mapped_hash,
                                                 'files': {**runtime['files'], 'nft': table_gen}}}))

            # Bound the successor receipt before effects (three 64-bit stat fields).
            need(len(raw(receipt([10**20 - 1] * 3))) <= 2 * MAX_FILE, bad)

            def boundary(receipt, table, stage=None):
                need(files(stage) == (dirs, [receipt, table, net, main, bridge]), bad)

            need(live(rows) == anchor, bad)
            boundary(manifest, nft)
            need(generation == request['generation'], bad)
            NETWORK_UPGRADE_ENTERED = True
            command('/usr/sbin/nft', '-f', '-', data=batch.encode('ascii'), quiet=True)
            need(live(after) == anchor, bad)

            def before_table_rename(_, name):
                need(live(after) == anchor, bad)
                boundary(manifest, nft, (NFT_DIR, name))

            table_gen = write(NFT_FILE, nft[0], new_nft, generation=nft[1],
                              staged_check=before_table_rename)
            table = (new_nft, table_gen)
            successor = receipt(table_gen)

            # The file is fsynced first. Until this exact receipt is published,
            # no settled observer or boot reader may accept the new file.
            def before_manifest_rename(_, name):
                need(live(after) == anchor, bad)
                boundary(manifest, table, (owner, name))

            receipt_gen = write(path, manifest[0], successor, generation=manifest[1],
                                staged_check=before_manifest_rename)
            settled = (successor, receipt_gen)
            need(live(after) == anchor, bad)
            boundary(settled, table)
            rows = after
            generation = map_generation(settled, table)
            need(generation != request['generation'], bad)
        return dict(ok=True, backupId=token, profileSha256=request['profileSha256'],
                    rows=[dict(ipAddress=ip, port=p) for ip, p in rows], generation=generation)


def chap_preconditions(request):
    bad = 'ROLLBACK_DRIFT'
    path, manifest, backup, intent = owned_installation(request)
    before, runtime = runtime_before(backup), backup['runtime']
    no_jobs(UNITS)
    removal_boot(before, backup, runtime)
    records = {}
    for key, file in operation_files(backup['after']).items():
        if key in ('main', 'bridge', 'chap'):
            continue
        generation = remove_generation(file)
        if key == 'nft' and 'accountMapPorts' in backup:
            _ACCOUNT_MAP['map_settled'](backup)
            records[key] = read(file, 1024 * 1024)
            ports, rows = account_policy(backup['network'], backup['backupId'], backup, (records[key], generation))
            account_policy_live(backup['network'], backup['backupId'], ports, rows)
            need(remove_generation(file) == generation
                 and read(file, 1024 * 1024) == records[key] and remove_generation(file) == generation, bad)
        else:
            records[key] = read(file)
            need(after_match(records[key], backup['after'][key]) and generation == runtime['files'][key]
                 and remove_generation(file) == generation, bad)
    check_swan_profile(backup, records.get('swan'), bad)
    pool = chap_pool(raw(records['lns']), request['network']['clientCidr'])
    current_rows, current_logins = chap_user_rows(request['currentUsers'], pool)
    desired_rows, desired_logins = chap_user_rows(request['desiredUsers'], pool)
    revoked = request.get('revokedLogin')
    if 'revokedLogin' in request:
        need(type(revoked) is str and re.fullmatch(CHAP_LOGIN, revoked.encode('ascii'))
             and revoked != 'relay-bootstrap', 'CANDIDATE_INVALID')
        current = {u['login']: u for u in request['currentUsers']}
        desired = {u['login']: u for u in request['desiredUsers']}
        need(revoked in current and (revoked not in desired or desired[revoked] == {**current[revoked], 'enabled': False})
             and {k: u for k, u in desired.items() if k != revoked} ==
                 {k: u for k, u in current.items() if k != revoked}, 'CANDIDATE_INVALID')
    xl = unit(XL)
    need(all(read(p, 262144) == record for p, record in before['globalFiles'].items())
         and removal_native(xl, XL, before, installed=True), bad)
    need(working(xl) or rollback_quiescent(xl) or (xl['ActiveState'], xl['SubState'], xl['MainPID']) == ('failed', 'failed', '0'), bad)
    check_runtime_unit_epoch(runtime, XL, xl)
    return path, manifest, backup, intent, xl, current_rows, desired_rows, current_logins | desired_logins


def sync_chap(request, *, write_changes):
    global CHAP_ENTERED
    bad = 'ROLLBACK_DRIFT'
    path, manifest, backup, intent, xl, current_rows, desired_rows, logins = chap_preconditions(request)
    generation = chap_generation(backup['phase'])
    # Omission belongs only to a genuinely unfenced install. In particular a
    # previously valid CHAP preimage does not authorize an obsolete command.
    need(not write_changes or request.get('generation') == generation, bad)
    target = NAMES['chap']
    manifest_generation, old_generation = remove_generation(path), remove_generation(target)
    record = read(target)
    prefix, suffix, rows = owned_chap(record, backup, (current_rows, logins))
    need(record is not None, bad)
    after = record
    if rows != desired_rows:
        data = prefix + CHAP_BEGIN + b'\n' + b''.join(desired_rows[k] for k in sorted(desired_rows)) + CHAP_END + b'\n' + suffix
        need(len(data) <= MAX_FILE, bad)
        after = {**record, 'data': b64(data)}
    need(manifest_generation is not None and old_generation is not None and read(path, 2 * MAX_FILE) == manifest
         and remove_generation(path) == manifest_generation and directory_absent(intent) and read(target) == record
         and remove_generation(target) == old_generation, bad)
    changed = after != record
    if write_changes and changed:
        # The control-plane intent owns DB settlement. Do not accept the desired
        # projection in place of current, or attempt a physical retry/rollback.
        # A valid managed DB projection does not authorize unrelated neighbor
        # bytes or an historical replacement inode for reboot reattestation.
        tracked = file_pin(record, old_generation) == backup.get('currentChap', [
            backup['after']['chap'], backup['runtime']['files']['chap']])
        if tracked:
            upper = entry(encode({**backup, 'currentChap': file_pin(after, [10**20-1]*3)}))
            need(len(raw(upper)) <= 2 * MAX_FILE, bad)
        CHAP_ENTERED = True
        actual = write(target, record, after, generation=old_generation, witness=True)
        if tracked:
            replacement = entry(encode({**backup, 'currentChap': file_pin(after, actual)}))
            need(len(raw(replacement)) <= 2 * MAX_FILE and remove_generation(target) == actual
                 and time.monotonic() < DEADLINE, bad)
            write(path, manifest, replacement, generation=manifest_generation)
            manifest = replacement
    reply = {'ok': True, 'backupId': request['backupId'], 'changed': changed}
    if not write_changes and generation is not None:
        reply['generation'] = generation
    if write_changes and 'revokedLogin' in request:
        # Even a previously disabled row can have surviving authenticated calls.
        CHAP_ENTERED = True
        reply.update(revoke_ppp(request, {**request, 'currentUsers': request['desiredUsers']}, after, path, manifest, xl))
    return reply


def chap_projection(record, backup, current_rows, desired_rows, logins):
    prefix, _, suffix, rows = chap_parts(record, backup)
    original, desired = rows == current_rows, rows == desired_rows
    need(original or desired, 'ROLLBACK_DRIFT')
    check_chap_neighbors(prefix, logins)
    check_chap_neighbors(suffix, logins)
    return original, desired


def fence_chap(request):
    global CHAP_ENTERED
    bad = 'ROLLBACK_DRIFT'
    path, manifest, backup, intent, xl, current_rows, desired_rows, logins = chap_preconditions(request)
    predecessor = chap_generation(backup['phase'])
    need(request['generation'] == predecessor, bad)
    target = NAMES['chap']
    generation = remove_generation(target)
    record = read(target)
    chap_projection(record, backup, current_rows, desired_rows, logins)
    no_jobs(UNITS)
    need(unit(XL) == xl and directory_absent(intent) and generation is not None
         and read(target) == record and remove_generation(target) == generation, bad)
    # The exclusive SYSTEM flock spans the preimage and exact manifest CAS.
    # Old in-flight helpers accept only 'installed'; neither this action nor
    # a late replay of it can re-publish the predecessor phase.
    successor = uuid.uuid4().hex
    need(successor != predecessor, bad)
    session_need(time.monotonic() < DEADLINE)
    updated = entry(encode({**backup, 'phase': CHAP_GENERATION_PREFIX + successor}))
    CHAP_ENTERED = True
    write(path, manifest, updated)
    session_need(time.monotonic() < DEADLINE)
    return {'ok': True, 'backupId': request['backupId'], 'fenced': True}


class InspectUnproved(Refusal):
    pass


class PidfdGetfdDenied(Refusal):
    pass


@contextlib.contextmanager
def inspect_stage(stage):
    try:
        yield
    except (InspectUnproved, subprocess.TimeoutExpired, BlockingIOError):
        raise
    except Exception as error:
        if isinstance(error, Refusal) and str(error) in ('IN_FLIGHT', RUNTIME_REATTEST_REQUIRED):
            raise
        if time.monotonic() >= DEADLINE:
            raise subprocess.TimeoutExpired([], 0) from None
        # Only identify EPERM from this exact syscall, not a security policy.
        raise InspectUnproved('PIDFD_GETFD_EPERM' if isinstance(error, PidfdGetfdDenied) else stage) from None


def inspect_chap(request):
    bad = 'ROLLBACK_DRIFT'
    target = NAMES['chap']
    with inspect_stage('CHAP_PROJECTION_UNPROVED'):
        manifest_generation = remove_generation(manifest_path(request['backupId']))
        path, manifest, backup, intent, xl, current_rows, desired_rows, logins = chap_preconditions(request)
        # A failed daemon does not establish that its sessions are gone.
        need(xl['ActiveState'] != 'failed', bad)
        generation = remove_generation(target)
        record = read(target)
        original, desired = chap_projection(record, backup, current_rows, desired_rows, logins)

    def unchanged():
        no_jobs(UNITS)
        check_runtime_boot(backup)
        need(unit(XL) == xl and directory_absent(intent) and read(path, 2 * MAX_FILE) == manifest
             and manifest_generation is not None and remove_generation(path) == manifest_generation
             and read(target) == record and generation is not None and remove_generation(target) == generation, bad)
        session_need(time.monotonic() < DEADLINE)

    revoked = request.get('revokedLogin')
    count = 0  # No target on a non-revoke; this does not assert PPP idleness.
    with inspect_stage('READBACK_UNPROVED'), contextlib.ExitStack() as stack:
        watch = None
        if revoked is not None:
            with inspect_stage('PPP_UNPROVED'):
                session_need(os.uname().machine == 'x86_64')
                # The owner reads the live CHAP projection. Authenticated sessions
                # are joined to the original users, including the removed login.
                observed = {**request, 'currentUsers': request['currentUsers' if original else 'desiredUsers']}
                if rollback_quiescent(xl):
                    quiet = quiescent_session_sample(observed)
                    session_need(quiet == quiescent_session_sample(observed))
                else:
                    owner = session_owner(observed)
                    session_need((owner[1], str(owner[2])) == (xl['InvocationID'], xl['MainPID']))
                    users = {u['login']: u['ipAddress'] for u in request['currentUsers']}
                    sample, _, watch = stack.enter_context(revoke_ppp_view(owner))
                    before = sample()
                    peers = revoke_peer_logins(before[1], users)
                    session_need(owner == session_owner(observed) and before == sample()
                                 and peers == revoke_peer_logins(before[1], users) and before == sample())
                    count = sum(login == revoked for login in peers.values())
        unchanged()
        if watch is not None:
            watch()
    if time.monotonic() >= DEADLINE:
        raise subprocess.TimeoutExpired([], 0)
    projection = 'both' if original and desired else 'original' if original else 'desired'
    reply = {'ok': True, 'backupId': request['backupId'], 'projection': projection, 'activeTargetSessions': count}
    if (epoch := chap_generation(backup['phase'])) is not None:
        reply['generation'] = epoch
    return reply


def observe_removal(request, *, quiescent=False, active=False, remove_intent=None):
    bad = 'ROLLBACK_DRIFT'
    token, d = request['backupId'], request['network']
    path, manifest, backup, intent = owned_installation(request, remove_intent=remove_intent)
    need('accountMapPorts' not in backup, bad)
    networkd_owner = networkd_protection_owner(token)
    module_owner = module_boot_owner(backup)
    check_module_boot_owner(module_owner)
    before, runtime = runtime_before(backup), backup['runtime']
    no_jobs(UNITS)
    boot_enrollment = removal_boot(before, backup, runtime)
    original_ike = before.get('ikeSockets', [])
    need(bool(original_ike) == (before['units'][IKE]['ActiveState'] == 'active'), bad)
    paths = operation_files({'swan': None} if 'swan' in backup['after'] else {})
    current = {k: read(p) for k, p in paths.items()}
    check_swan_profile(backup, current.get('swan'), bad)
    main = current['main']
    if main is None:
        raise Refusal(bad)
    generations = file_generations(current, include_chap=False)
    # Apply can replace Xray profiles; CHAP owns only its managed rows. Other
    # owned files must still be the exact installed generation and bytes.
    need(all(after_match(current[k], backup['after'][k]) and generations[k] == runtime['files'][k]
             for k in paths if k not in ('main', 'chap')), bad)
    expected_chap = chap_expected(request, current['lns'])
    chap_after, chap_digest = remove_chap(current['chap'], backup, expected_chap)
    removal_owned_dirs()
    need(ike_include_matches(current['starter'], [os.path.basename(NAMES['ike'])]), bad)
    side, side_generation = read(BRIDGE), remove_generation(BRIDGE)
    need(all(read(p, 262144) == r for p, r in before['globalFiles'].items()), bad)
    units = {n: unit(n) for n in UNITS}
    b = units[B]
    if (applied := backup.get('currentApply')) is not None:
        need(applied['nodeId'] == request['nodeId']
             and encode(file_pin(main, generations['main'])) == encode(applied['files']['main'])
             and encode(file_pin(side, side_generation)) == encode(applied['files']['bridge'])
             and apply_bridge_state(b, applied['bridgeActive']) == applied['bridgeUnit'], bad)
    need(b['ActiveState'] in ('active', 'inactive') and b['NeedDaemonReload'] == 'no'
         and (working(b) and side is not None if b['ActiveState'] == 'active' else b['MainPID'] == '0'), bad)
    profiles, handoff, handoff_unit = removal_profiles(current['main'], side, request['nodeId'], d['tproxyPort'],
                                                       backup, units, generations['main'], side_generation)
    if b['ActiveState'] == 'active':
        xray_argv(b, BRIDGE)
    kind = network_kind(current['net'], d, 'bridge' in backup['after'], token, backup['after']['nft']['data'])
    pinned = kind == 'pinned'
    removal_units(units, before, runtime, 'bridge' in profiles, kind == 'requires', current['net'] if pinned else None)
    if quiescent:
        # An inactive unit alone does not prove the supported Apply layout.
        session_need(rollback_quiescent(units[XL])
                     and units[X]['InvocationID'] != runtime['invocations'][0])
    policy = checked_installed_policy(backup, kind, removing=True)
    rows = sock_rows()
    if applied is not None:
        need(apply_tcp_pin(rows, units[X], b) == applied['tcp'], bad)
        apply_udp_check({'main': main, 'bridge': side}, rows, units[X], b, d['tproxyPort'])
    if quiescent:
        # PPP absence does not require IKE/XFRM to be idle. Keep listener
        # ownership and the PPP guard; Remove still requires full VPN idleness.
        vpn_listener_ownership(rows, units, require_xl_listener=True)
        need(ppp_empty(), bad)
    elif active:
        vpn_listener_ownership(rows, units, require_xl_listener=True)
    else:
        removal_idle(request, rows, units)
    reserved = removal_sockets(rows, units, d, handoff, handoff_unit)
    transit = request.get('transit', before.get('transit'))
    xray_users(current['main'], units[X], rows, transit)
    udp_endpoints = removal_udp_endpoints(profiles['main'])
    sockets = removal_main_sockets(rows, units[X]['MainPID'], reserved, udp_endpoints)
    bridge_sockets = removal_xray_sockets(rows, b['MainPID'])
    binary = remove_generation(XRAY)
    need(binary is not None, bad)
    manifest_generation = remove_generation(path)
    baseline_inputs = [request['nodeId'], digest(raw(manifest)), manifest_generation, generations, boot_enrollment,
                       current['main'], {k: digest(raw(v)) for k, v in profiles.items()}, binary,
                       side, side_generation, units, policy, sockets, bridge_sockets, sorted(reserved),
                       handoff, handoff_unit, transit, chap_digest]
    if networkd_owner is not None:
        baseline_inputs.append(networkd_owner)
    baseline = digest(encode(baseline_inputs))
    return dict(baseline=baseline, intent=intent, path=path, manifest=manifest, before=before, current=current,
                runtime_boot=installed_boot(backup),
                profiles=profiles, units=units, side=side, side_generation=side_generation, sockets=sockets,
                udp_endpoints=udp_endpoints,
                bridge_sockets=bridge_sockets, retained_handoff=handoff if handoff_unit == B else None,
                reserved=reserved, policy=policy, pinned_network=pinned, generations=generations, binary=binary,
                boot_enrollment=boot_enrollment, ike_sockets=original_ike, manifest_generation=manifest_generation,
                transit=transit, chap_after=chap_after, chap_digest=chap_digest, chap_expected=expected_chap, chap_backup=backup,
                module_owner=module_owner, networkd_owner=networkd_owner,
                **({'swanBackup': backup} if 'swan' in current else {}))


def removal_owned_dirs():
    for folder, owned in ((NFT_DIR, NFT_FILE), (DROP_DIR, DROP)):
        with directory(folder) as fd:
            need(os.listdir(fd) == [os.path.basename(owned)], 'ROLLBACK_DRIFT')


def removal_neighbors(state):
    check_prepared_native(state['before'])
    # BRIDGE is checked separately against the selected layout and invocation.
    need(all(read(p, 262144) == r for p, r in state['before']['globalFiles'].items())
         and read(state['path'], 2 * MAX_FILE) == state['manifest']
         and remove_generation(state['path']) == state['manifest_generation']
         and boot() == state['runtime_boot'] and remove_generation(XRAY) == state['binary'], 'RUNTIME_UNPROVED')


def removal_units_after(state, restore_ike=False):
    before = state['before']
    units = {n: unit(n) for n in (X, XL, IKE, NET_UNIT)}
    keys = ('LoadState', 'UnitFileState', 'DropInPaths', 'FragmentPath')
    for n in (XL, IKE, NET_UNIT):
        after, original = units[n], before['units'][n]
        need(all(after.get(k) == original[k] for k in keys)
             and after['NeedDaemonReload'] == 'no', 'RUNTIME_UNPROVED')
        if n != NET_UNIT:
            need(removal_native(after, n, before, installed=False), 'RUNTIME_UNPROVED')
        if n == IKE and restore_ike:
            need(working(after) and after['SubState'] == original['SubState']
                 and after['InvocationID'] not in (original['InvocationID'], state['units'][IKE]['InvocationID']),
                 'RUNTIME_UNPROVED')
        else:
            need((after['ActiveState'], after['SubState'], after['MainPID']) == ('inactive', 'dead', '0'),
                 'RUNTIME_UNPROVED')
    x = units[X]
    # Compare against the fresh Remove snapshot even when the historical
    # Install did not record accounts.
    need(all(x.get(k) == state['units'][X].get(k) for k in ('FragmentPath', 'UnitFileState', 'User', 'Group', 'DropInPaths'))
         and xray_accounts_match(x, before['units'][X]) and working(x), 'RUNTIME_UNPROVED')
    removal_dependencies(units, installed=False)
    return units


def removal_files_after(state):
    before = state['before']
    paths = operation_files(state['current'])
    expected = {**before['files'], 'main': state['profiles']['main'], 'chap': state['chap_after']}
    need(all(read(p) == expected[k] for k, p in paths.items())
         and all(directory_absent(p) for p in (DROP_DIR, NFT_DIR))
         and (state['boot_enrollment'] is None or boot_link() is None)
         and ike_include_matches(before['files']['starter'], []), 'RUNTIME_UNPROVED')
    if 'swan' in paths:
        need(swan_inputs(False, 'RUNTIME_UNPROVED') == before['swanInputs'], 'RUNTIME_UNPROVED')


def removal_bridge_unit(state, restarted=False):
    b, old = unit(B), state['units'][B]
    keys = ('LoadState', 'ActiveState', 'SubState', 'UnitFileState', 'DropInPaths', 'FragmentPath', 'NeedDaemonReload', 'User', 'Group')
    need(all(b.get(k) == old.get(k) for k in keys), 'RUNTIME_UNPROVED')
    if restarted:
        need(b['InvocationID'] != old['InvocationID'], 'RUNTIME_UNPROVED')
    else:
        need(all(b[k] == old[k] for k in ('InvocationID', 'MainPID')), 'RUNTIME_UNPROVED')
    if b['ActiveState'] == 'active':
        xray_argv(b, BRIDGE)
    return b


def removal_bridge_sockets(state, rows, b):
    need(removal_xray_sockets(rows, b['MainPID']) == state['bridge_sockets'], 'RUNTIME_UNPROVED')
    port = state['retained_handoff']
    if port is not None:
        verify_socks_handoff(rows, port, b['MainPID'])


def removal_xray_ready(state, split):
    until = min(DEADLINE, time.monotonic() + 6)
    while True:
        no_jobs(UNITS)
        rows, x = sock_rows(), unit(X)
        need(not any(n in state['reserved'] for _, _, n, _ in rows), 'RUNTIME_UNPROVED')
        try:
            need(x['InvocationID'] != state['units'][X]['InvocationID']
                 and xray_accounts_match(x, state['units'][X]), 'RUNTIME_UNPROVED')
            xray_users(state['profiles']['main'], x, rows, state.get('transit'))
            need(removal_main_sockets(rows, x['MainPID'], state['reserved'], state['udp_endpoints'])
                 == state['sockets'], 'RUNTIME_UNPROVED')
            b = removal_bridge_unit(state, restarted=split)
            removal_bridge_sockets(state, rows, b)
            return x, b
        except Refusal as error:
            if str(error) not in ('PROFILE_USERS', 'RUNTIME_UNPROVED') or time.monotonic() >= until:
                raise
            time.sleep(0.2)


def removal_ike_ready(state):
    until = min(DEADLINE, time.monotonic() + 6)
    while True:
        no_jobs(UNITS)
        ike = unit(IKE)
        try:
            need(idle_ike(ike, sock_rows()) == state['ike_sockets'], 'RUNTIME_UNPROVED')
            return ike['InvocationID']
        except Refusal as error:
            if str(error) not in ('PREREQUISITE', 'RUNTIME_UNPROVED') or time.monotonic() >= until:
                raise
            time.sleep(0.2)


def discard_removed_cleanup_backup(state, intent_record):
    if 'foreignCleanup' not in state['before']:
        return
    path, record = state['path'], state['manifest']
    backup = json.loads(raw(record))
    journal = backup.get('foreignJournal')
    need(installed_phase(backup['phase']) and type(journal) is dict
         and journal.get('editsSha256') == digest(encode(journal['edits']))
         and removal_intent_matches(state['intent'], intent_record), 'ROLLBACK_DRIFT')
    # Retire all private preimages, not the no-replay generation. Older
    # receive helpers still collide with its exact existing token directory.
    tombstone = entry(encode({'phase': 'removed', 'backupId': backup['backupId']}))
    write(path, record, tombstone)
    need(read(path, 2 * MAX_FILE) == tombstone, 'ROLLBACK_DRIFT')


def remove_installation(request, state, *, drain=None):
    global REMOVE_ENTERED, STAGE
    token, d = request['backupId'], request['network']
    before, current, profiles, units = (state[k] for k in ('before', 'current', 'profiles', 'units'))
    policy, reserved, sockets = (state[k] for k in ('policy', 'reserved', 'sockets'))

    def observe_policy():
        return network_projection(d, token, removing=True, pinned=state.get('pinned_network', False))

    boot_enrollment, restore_ike = state['boot_enrollment'], bool(state['ike_sockets'])
    split = 'bridge' in profiles
    STAGE = 'RUNTIME_UNPROVED'
    no_jobs(UNITS)
    need(boot_enrollment is None or boot_link() == boot_enrollment, 'ROLLBACK_DRIFT')
    if 'swan' in current:
        check_swan_profile(state['swanBackup'], read(SWAN_PROFILE))

    def live_chap():
        record = read(NAMES['chap'])
        restored, chap_digest = remove_chap(record, state['chap_backup'], state['chap_expected'])
        need(chap_digest == state['chap_digest'], 'ROLLBACK_DRIFT')
        return record, restored

    live_chap()
    if drain is not None:
        drain[0]()  # Last full observation; retains the original pidfd and VICI peer.
    elif 'expectedCensus' in request:
        # Still under the exclusive DIRECT flock. A panel recount and prepare
        # snapshot cannot authorize a write against a busy or unknown census.
        census = relay_session_census(request, state['baseline'] if rollback_quiescent(units[XL]) else None)
        if census['activeIpsec'] is not None and not request.get('retirement'):
            need(census['activeIpsec'] == 0, 'REMOVE_IPSEC_BUSY')
        session_need(census['activeSessions'] == census['activeIpsec'] == 0
                     and census['census'] == request['expectedCensus'])
    else:
        # Older trusted callers don't supply a PPP census token. They still
        # need a positive IPsec zero, not an unreadable/unrecognized status.
        count, _ = ipsec_session_sample(request)
        need(count == 0, 'REMOVE_IPSEC_BUSY')
    # Keep the original residual guards, including unscoped/foreign state.
    if drain is None:
        removal_idle(request, sock_rows(), units)
    check_module_boot_owner(state.get('module_owner'))
    networkd_owner = state.get('networkd_owner')
    need(networkd_protection_owner(token) == networkd_owner, 'ROLLBACK_DRIFT')
    # Retain the install manifest unchanged. Durable no-replace intent
    # prevents blind replay even if the first stop's result is unknown.
    intent_record = entry(encode({'baseline': state['baseline']}))
    REMOVE_ENTERED = True
    write(state['intent'], None, intent_record)
    if drain is not None:
        drain[1](intent_record)
    for name in (XL, IKE, NET_UNIT):
        fresh = {n: unit(n) for n in (X, XL, IKE, NET_UNIT)}
        removal_dependencies(fresh, installed=True)
        info = fresh[name]
        need(info == units[name], 'ROLLBACK_DRIFT')
        if name in (XL, IKE):
            need(removal_native(info, name, before, installed=True), 'ROLLBACK_DRIFT')
        if info['ActiveState'] == 'active':
            if name in (XL, IKE):
                removal_vpn_runtime(sock_rows(), fresh)
            if name == XL and drain is not None:
                drain[2](1)  # No second pppd can be born while XL is still live.
            if name == IKE and drain is not None:
                drain[3]()
            if name == IKE and 'swan' in current:
                check_swan_profile(state['swanBackup'], read(SWAN_PROFILE))
            sc('stop', name, wait=14)
            no_jobs(UNITS)
        elif info['ActiveState'] == 'failed':
            sc('reset-failed', name)
            no_jobs(UNITS)
        after = unit(name)
        # xl2tpd exits 1 on SIGTERM even when systemctl stop itself succeeds.
        if (name == XL and info['ActiveState'] == 'active'
                and (after['ActiveState'], after['SubState'], after['MainPID']) == ('failed', 'failed', '0')):
            sc('reset-failed', name)
            no_jobs(UNITS)
            after = unit(name)
        need((after['ActiveState'], after['SubState'], after['MainPID']) == ('inactive', 'dead', '0'), STAGE)
    need(vpn_empty() and not any(n in (500, 4500, 1701) for _, _, n, _ in sock_rows())
         and observe_policy() == policy, STAGE)
    removal_neighbors(state)
    removal_owned_dirs()
    need(file_generations(current, include_chap=False) == state['generations'] and (boot_enrollment is None or boot_link() == boot_enrollment),
         'ROLLBACK_DRIFT')
    live_chap()
    # Keep the ingress firewall in place until the owned listeners are gone.
    x = unit(X)
    need(all(x[k] == units[X][k] for k in ('InvocationID', 'MainPID')), STAGE)
    removal_bridge_unit(state)
    need(read(BRIDGE) == state['side'] and remove_generation(BRIDGE) == state['side_generation'], STAGE)
    side_generation = state['side_generation']
    if split:
        write(BRIDGE, state['side'], profiles['bridge'])
        side_generation = remove_generation(BRIDGE)
    paths = operation_files(current)
    for k in reversed(operation_order(current)):
        if k == 'chap':
            # Re-read the foreign bytes at the actual write boundary; only the
            # owned rows are bound by the preview and the census.
            record, state['chap_after'] = live_chap()
            write(paths[k], record, state['chap_after'])
            continue
        need(remove_generation(paths[k]) == state['generations'][k], STAGE)
        restored = profiles[k] if k == 'main' else before['files'][k]
        if current[k] != restored:
            if k == 'swan':
                check_swan_profile(state['swanBackup'], read(SWAN_PROFILE))
            write(paths[k], current[k], restored, generation=state['generations'][k] if k == 'main' else None)
    if boot_enrollment is not None:
        enroll_boot(before['units'][XL]['FragmentPath'], boot_enrollment)
    main_generation = remove_generation(MAIN)

    def profiles_unchanged():
        need(read(MAIN) == profiles['main'] and remove_generation(MAIN) == main_generation
             and read(BRIDGE) == profiles.get('bridge', state['side'])
             and remove_generation(BRIDGE) == side_generation, STAGE)

    for folder in (DROP_DIR, NFT_DIR):
        rmdir(folder)
    sc('daemon-reload', wait=12)
    no_jobs(UNITS)
    removal_neighbors(state)
    removal_files_after(state)
    pre_restart = removal_units_after(state)[X]
    need(all(pre_restart[k] == units[X][k] for k in ('InvocationID', 'MainPID')), STAGE)
    xray_argv(pre_restart)
    profiles_unchanged()
    removal_bridge_unit(state)
    need(remove_generation(XRAY) == state['binary'], STAGE)
    sc('restart', X, wait=22)
    if split:
        no_jobs(UNITS)
        removal_bridge_unit(state)
        profiles_unchanged()
        need(remove_generation(XRAY) == state['binary'], STAGE)
        sc('restart', B, wait=22)
    x, b = removal_xray_ready(state, split)
    profiles_unchanged()
    need(remove_generation(XRAY) == state['binary'] and observe_policy() == policy, STAGE)
    command('/usr/sbin/ip', '-4', 'rule', 'del', 'priority', str(PRIORITY), 'from', d['clientCidr'], 'fwmark',
            str(d['fwmark']), 'table', str(d['routeTable']))
    need(observe_policy() == {**policy, 'rule': False}, STAGE)
    command('/usr/sbin/ip', '-4', 'route', 'del', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', str(d['routeTable']))
    need(observe_policy() == {**policy, 'rule': False, 'route': False}, STAGE)
    command('/usr/sbin/nft', 'delete', 'table', 'inet', TABLE)
    empty_policy = {'nft': None, 'rule': False, 'route': False}
    restored_invocation = None
    if restore_ike:
        # Only restart a previously running starter, after its original
        # inputs/dependencies are back and every install-only port is empty.
        no_jobs(UNITS)
        removal_neighbors(state)
        removal_files_after(state)
        removal_units_after(state)
        need(vpn_empty() and not any(n in reserved for _, _, n, _ in sock_rows())
             and observe_policy() == empty_policy, STAGE)
        sc('start', IKE, wait=22)
        restored_invocation = removal_ike_ready(state)
    no_jobs(UNITS)
    after = removal_units_after(state, restore_ike=restore_ike)
    rows, final_x = sock_rows(), after[X]
    if restore_ike:
        need(after[IKE]['InvocationID'] == restored_invocation
             and idle_ike(after[IKE], rows) == state['ike_sockets'], STAGE)
    absent = reserved - ({500, 4500} if restore_ike else set())
    final_b = removal_bridge_unit(state, restarted=split)
    removal_bridge_sockets(state, rows, final_b)
    profiles_unchanged()
    need(all(final_x[k] == x[k] and final_b[k] == b[k] for k in ('InvocationID', 'MainPID')), STAGE)
    xray_users(profiles['main'], final_x, rows, state.get('transit'))
    need(removal_main_sockets(rows, final_x['MainPID'], reserved, state['udp_endpoints']) == sockets
         and not any(n in absent for _, _, n, _ in rows)
         and observe_policy() == empty_policy
         and vpn_empty(allow_socket_policies=restore_ike) and read(state['path'], 2 * MAX_FILE) == state['manifest'] and state['runtime_boot'] == boot()
         and remove_generation(XRAY) == state['binary'], STAGE)
    removal_files_after(state)
    removal_neighbors(state)
    release_module_boot(state.get('module_owner'))
    release_networkd_protection(token, networkd_owner)
    discard_removed_cleanup_backup(state, intent_record)


SESSION_UNKNOWN = 'SESSION_COUNT_UNPROVED'
SESSION_GROUP = '/system.slice/xl2tpd.service'
SESSION_XL = '/usr/sbin/xl2tpd'
SESSION_PPP = '/usr/sbin/pppd'
# Debian trixie amd64 xl2tpd 1.3.18-1+b1 and ppp 2.5.2-1+1 (dpkg-deb -x).
SESSION_STOCK = {
    SESSION_XL: '48bd1fd6a7b9d4cdd3a5f20386654b2fa03ee19a9abdc9a1012ddf605290654b',
    SESSION_PPP: 'eb93a25616854a7bdeeff5e6317601eac9f33c69d68bc5a1d127a9eb4530c3bf',
    '/usr/lib/pppd/2.5.2/pppol2tp.so': 'e5bbd060e4bfd87661f14f9a766a0b2fcf17c7f4eb352127e8da9210b52fc3b8',
}
SESSION_GLOBAL = {
    '/etc/ppp/options': '5ec5ff67de7a81f6fedb5a32ef06b839f543a410a42055da169c8d2ef3d04246',
    '/etc/ppp/ip-pre-up': '4c94ffad8f1eed66bdccd9456f50a1f0aae54978cf6c1e84f439bcb46a32db57',
    '/etc/ppp/ip-up': '3a7c1bf309a3fa4ea4b324fccc5ca2c5d907ada04c6b3b7c35ef9893f0e0eab1',
    '/etc/ppp/ip-down': '57c4112f686ce228078d964555dec9ebf6f07f5dbf77daae01a7ba8e717cfb3f',
    '/etc/ppp/ip-up.d/0000usepeerdns': 'c6642e9baa8a2a489eb0ba1bdac1289aafa5e8e58aa5e46c078eece4eaa8cc4d',
    '/etc/ppp/ip-down.d/0000usepeerdns': 'a2f8eff7abd676b154d11b89522a5556263fdbc0cd43d3474a6122cf983ae492',
}


def session_need(ok):
    need(ok, SESSION_UNKNOWN)


def require_census_machine(machine):
    identity = read('/etc/machine-id', 34)
    match = None if identity is None else re.fullmatch(rb'([a-f0-9]{32})\n?', raw(identity))
    if match is None:
        raise Refusal(SESSION_UNKNOWN)
    need(match[1] == machine.encode('ascii'), 'IDENTITY')


def session_fs(libc, fd, magic):
    # x86_64 Linux: struct statfs begins with a native long f_type.
    buf = (ctypes.c_long * 32)()
    session_need(libc.fstatfs(fd, ctypes.byref(buf)) == 0 and buf[0] == magic)


def session_read(fd, name, maximum):
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
        data = f.read(maximum + 1)
    session_need(len(data) <= maximum)
    return data


def session_generation(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns


def session_binary(path):
    # pppd is legitimately setuid in the stock archive; don't weaken read().
    folder, name = os.path.split(path)
    with directory(folder) as fd:
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), 'rb') as f:
            st = os.fstat(f.fileno())
            session_need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1 and not st.st_mode & 0o022
                         and 0 < st.st_size <= 2**21)
            data = f.read(2**21 + 1)
            generation = session_generation(st)
            session_need(len(data) == st.st_size and digest(data) == SESSION_STOCK[path]
                         and generation == session_generation(os.fstat(f.fileno()))
                         == session_generation(os.stat(name, dir_fd=fd, follow_symlinks=False)))
    return generation


def session_profile(lns, options, network):
    addr = rb'([0-9.]{7,15})'
    match = re.fullmatch(rb'\[global\]\nport = 1701\n\n\[lns default\]\nip range = ' + addr + rb'-' + addr
                         + rb'\nlocal ip = ' + addr + rb'\nrequire authentication = yes\n'
                         rb'pppoptfile = /etc/ppp/options\.xl2tpd\nlength bit = yes\n', lns)
    if match is None:
        raise Refusal(SESSION_UNKNOWN)
    start, end, local = (ipaddress.IPv4Address(item.decode('ascii')) for item in match.groups())
    cidr = ipaddress.IPv4Network(network['clientCidr'])
    session_need(cidr.network_address < start <= end < cidr.broadcast_address
                 and cidr.network_address < local < cidr.broadcast_address and not start <= local <= end)
    match = re.fullmatch(rb'auth\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrequire-mschap-v2\nrefuse-eap\nname l2tpd\n'
                         rb'mtu ([0-9]{3,4})\nmru ([0-9]{3,4})\nnoipv6\nnodefaultroute\n'
                         rb'(ms-dns [0-9.]{7,15}\n){1,4}', options)
    session_need(match is not None and all(576 <= int(n) <= 1500 for n in match.groups()[:2]))
    for line in options.split(b'\n'):
        if line.startswith(b'ms-dns '):
            ipaddress.IPv4Address(line[7:].decode('ascii'))
    return local, start, end


def session_owner(request, *, remove_intent=None):
    token, machine, network = (request[k] for k in ('backupId', 'machineId', 'network'))
    require_census_machine(machine)
    path, manifest, backup = read_manifest(token)
    before, runtime = runtime_before(backup), backup['runtime']
    session_need(installed_phase(backup['phase']) and backup['backupId'] == token and backup['machineId'] == machine
                 and encode(backup['network']) == encode(network)
                 and removal_intent_matches(os.path.dirname(path) + '/remove-attempt.json', remove_intent))
    epoch = check_runtime_boot(backup)
    no_jobs((XL, NET_UNIT, IKE))
    info = unit(XL)
    session_need(info['FragmentPath'] == SYSTEM + '/' + XL and removal_native(info, XL, before, installed=True)
                 and working(info) and info['SubState'] == 'running' and info['Type'] == 'simple'
                 and re.fullmatch(r'[a-f0-9]{32}', info['InvocationID']) and info['ControlGroup'] == SESSION_GROUP
                 and re.fullmatch(r'[1-9][0-9]*', info['MainPID'])
                 and re.fullmatch(r'\{ path=/usr/sbin/xl2tpd ; argv\[\]=/usr/sbin/xl2tpd -D ;[^{}]*\}', info['ExecStart'])
                 and not any(info.get(k) for k in ('SourcePath', 'ExecCondition', 'ExecReload', 'PassEnvironment', 'UnsetEnvironment'))
                 and set(info['Requires'].split()) >= {NET_UNIT, IKE} and set(info['After'].split()) >= {NET_UNIT, IKE})
    check_runtime_unit_epoch(runtime, XL, info)
    rows = [owners for proto, _, port, owners in sock_rows() if proto == 'udp' and port == 1701]
    session_need(rows and all(owners == [info['MainPID']] for owners in rows))
    records, generations = {}, {}
    for k in ('lns', 'options', 'drop', 'net', 'nft'):
        file = NAMES[k]
        generation = remove_generation(file)
        record = read(file, 65536)
        if record is None:
            raise Refusal(SESSION_UNKNOWN)
        records[k] = record
        session_need(encode({**record, 'data': digest(raw(record))}) == encode(backup['after'][k])
                     and encode(generation) == encode(runtime['files'][k]) and generation == remove_generation(file))
        generations[k] = generation
    session_need(nft_marker(raw(records['nft']), token))
    for folder, leaves in (('/etc/ppp/ip-pre-up.d', []), ('/etc/ppp/ip-up.d', ['0000usepeerdns']),
                           ('/etc/ppp/ip-down.d', ['0000usepeerdns'])):
        with directory(folder) as fd:
            session_need(os.listdir(fd) == leaves)
    session_need(pwd.getpwuid(0).pw_dir == '/root')
    for p in ('/root/.ppprc', '/etc/ppp/auth-up', '/etc/ppp/auth-down', '/etc/ppp/net-init', '/etc/ppp/net-pre-up',
              '/etc/ppp/net-down', '/etc/ppp/ip-pre-up.local', '/etc/ppp/ip-up.local', '/etc/ppp/ip-down.local'):
        session_need(directory_absent(p))
    for p, sha in SESSION_GLOBAL.items():
        current = read(p, 65536)
        session_need(current is not None and digest(raw(current)) == sha
                     and (p != '/etc/ppp/options' or current == before['globalFiles'][p]))
    profile = session_profile(raw(records['lns']), raw(records['options']), network)
    _, _, chap_rows = owned_chap(read(NAMES['chap']), backup, chap_expected(request, records['lns']))
    generations['chapRows'] = chap_rows_digest(chap_rows)
    return (epoch, info['InvocationID'], int(info['MainPID']), remove_generation(path), digest(raw(manifest)),
            generations, {p: session_binary(p) for p in SESSION_STOCK}, profile)


def session_cgroup(fd):
    data = session_read(fd, 'cgroup.procs', 32768)
    counts = session_read(fd, 'cgroup.stat', 65536).split(b'\n')
    session_need(re.fullmatch(rb'(?:[1-9][0-9]{0,9}\n)+', data) and b'nr_descendants 0' in counts
                 and b'nr_dying_descendants 0' in counts)
    pids = [int(p) for p in data.split()]
    session_need(len(pids) <= 2049 and len(pids) == len(set(pids)))
    return sorted(pids)


@contextlib.contextmanager
def session_process(proc, pid, main, binaries, watch):
    with contextlib.ExitStack() as stack:
        task = os.open(str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=proc)
        stack.callback(os.close, task)
        data = session_read(task, 'stat', 4096)
        fields = data.rsplit(b') ', 1)[1].split()
        session_need(data.startswith(str(pid).encode() + b' (') and fields[0] in (b'R', b'S')
                     and (pid == main or int(fields[1]) == main) and int(fields[19]) > 0
                     and session_read(task, 'cgroup', 4096) == ('0::' + SESSION_GROUP + '\n').encode())
        for name in ('ns/net', 'ns/mnt', 'ns/pid', 'ns/user', 'ns/cgroup', 'root'):
            ours, theirs = os.stat('self/' + name, dir_fd=proc), os.stat(name, dir_fd=task)
            session_need((ours.st_dev, ours.st_ino) == (theirs.st_dev, theirs.st_ino))
        exe = SESSION_XL if pid == main else SESSION_PPP
        session_need(os.fstat(task).st_uid == 0 and os.readlink('exe', dir_fd=task) == exe
                     and session_generation(os.stat('exe', dir_fd=task)) == binaries[exe])
        argv = session_read(task, 'cmdline', 4096)
        watch()
        yield task, int(fields[19]), argv


def session_ppp_argv(argv, pool):
    # xl2tpd 1.3.18 control.c:ICCN -> start_pppd(), kernel LNS path.
    match = re.fullmatch(rb'/usr/sbin/pppd\0plugin\0pppol2tp\.so\0pppol2tp\0([1-9][0-9]{0,8})\0'
                         rb'pppol2tp_lns_mode\0pppol2tp_tunnel_id\0([1-9][0-9]{0,4})\0'
                         rb'pppol2tp_session_id\0([1-9][0-9]{0,4})\0passive\0nodetach\0'
                         rb'([0-9.]{7,15}):([0-9.]{7,15})\0auth\0file\0/etc/ppp/options\.xl2tpd\0', argv)
    if match is None:
        raise Refusal(SESSION_UNKNOWN)
    fd, tid, sid = map(int, match.groups()[:3])
    local, peer = (ipaddress.IPv4Address(row.decode()) for row in match.groups()[3:])
    session_need(tid <= 65535 and sid <= 65535 and local == pool[0] and pool[1] <= peer <= pool[2])
    return fd, tid, sid, str(local), str(peer)


@contextlib.contextmanager
def session_dup(libc, pidfd, fd):
    # Getters only; never open /dev/ppp, attach a channel, or open the control FIFO.
    dup = libc.pidfd_getfd(pidfd, fd, 0)
    if dup < 0 and ctypes.get_errno() == errno.EPERM:
        raise PidfdGetfdDenied(SESSION_UNKNOWN)
    session_need(dup >= 0)
    try:
        yield dup
    finally:
        os.close(dup)


def session_kernel(libc, task, pidfd, l2fd, main, tid, sid):
    with session_dup(libc, pidfd, l2fd) as fd:
        st = os.fstat(fd)
        session_need(stat.S_ISSOCK(st.st_mode) and os.readlink('fd/' + str(l2fd), dir_fd=task) == f'socket:[{st.st_ino}]')
        data = ctypes.create_string_buffer(128)
        length = ctypes.c_uint(len(data))
        abi = '=HIii16sHHHH'  # linux/if_pppox.h: packed v2 IPv4 sockaddr_pppol2tp
        session_need(libc.getsockname(fd, ctypes.byref(data), ctypes.byref(length)) == 0
                     and length.value == struct.calcsize(abi))
        family, proto, owner, tunnel_fd, address, t, s, remote_t, remote_s = struct.unpack_from(abi, data)
        session_need((family, proto, owner, t, s) == (24, 1, main, tid, sid) and address[:2] == b'\x02\x00'
                     and tunnel_fd >= 0 and remote_t > 0 and remote_s > 0)
    with contextlib.ExitStack() as stack:
        fds = os.open('fd', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=task)
        stack.callback(os.close, fds)
        entries = os.listdir(fds)
        session_need(len(entries) <= 128 and all(re.fullmatch(r'[0-9]{1,10}', x) for x in entries))
        ppp_fds = [int(x) for x in entries if os.readlink(x, dir_fd=fds) == '/dev/ppp']
        session_need(len(ppp_fds) == 2)
        units = []
        for number in ppp_fds:
            with session_dup(libc, pidfd, number) as fd:
                dev = os.fstat(fd)
                session_need(stat.S_ISCHR(dev.st_mode) and (os.major(dev.st_rdev), os.minor(dev.st_rdev)) == (108, 0))
                try:
                    index, = struct.unpack('=i', fcntl.ioctl(fd, 0x80047456, b'\0' * 4))  # PPPIOCGUNIT
                except OSError as error:
                    if error.errno != errno.ENOTTY:  # channel ENOIOCTLCMD is mapped by vfs_ioctl
                        raise
                    continue
                mode = fcntl.ioctl(fd, 0xc008744c, struct.pack('=ii', 0x21, -1))  # PPPIOCGNPMODE IPv4
                flags, = struct.unpack('=I', fcntl.ioctl(fd, 0x8004745a, b'\0' * 4))  # PPPIOCGFLAGS
                session_need(index >= 0 and mode == struct.pack('=ii', 0x21, 0)  # NPMODE_PASS
                             and not flags & 0x200)  # SC_LOOP_TRAFFIC
                units.append(index)
        session_need(len(units) == 1)
    return units[0], (t, s, remote_t, remote_s), st.st_ino


SESSION_L2TP_HEADER = (b'PPPoL2TP driver info, V2.0\nTUNNEL name, user-data-ok session-count\n'
                       b' debug tx-pkts/bytes/errs rx-pkts/bytes/errs\n'
                       b'  SESSION name, addr/port src-tid/sid dest-tid/sid state user-data-ok\n'
                       b'   mtu/mru/rcvseq/sendseq/lns debug reorderto\n'
                       b'   nr/ns tx-pkts/bytes/errs rx-pkts/bytes/errs\n')
SESSION_TUNNEL_ROW = re.compile(rb"\nTUNNEL 'tunl ([0-9]{1,5})', [YN] -?[0-9]+\n [0-9a-f]{8} (?:-?[0-9]+/){2}-?[0-9]+ "
                                rb'(?:-?[0-9]+/){2}-?[0-9]+\n')
SESSION_L2TP_ROW = re.compile(rb"  SESSION '[^'\n]*' [0-9A-F]{8}/([0-9]+) ([0-9A-F]{4})/([0-9A-F]{4}) -> "
                              rb'([0-9A-F]{4})/([0-9A-F]{4}) ([0-9]+) ([YN])\n'
                              rb'   0/0/[R-]/[S-]/(LNS|LAC) [0-9a-f]{8} [0-9]+\n'
                              rb'   [0-9]+/[0-9]+ (?:-?[0-9]+/){2}-?[0-9]+ (?:-?[0-9]+/){2}-?[0-9]+\n'
                              rb'(?:   interface ([^\n]*)\n)?')


def session_l2tp_interfaces(data, keys):
    # Linux 6.12 l2tp_ppp.c resolves the channel's current netdev. Parse to
    # EOF, including foreign rows, so an unsupported format is not absence.
    session_need(data.startswith(SESSION_L2TP_HEADER))
    rows = {}
    offset = len(SESSION_L2TP_HEADER)
    tunnel_id = 0
    while offset < len(data):
        tunnel = SESSION_TUNNEL_ROW.match(data, offset)
        if tunnel is not None:
            next_id = int(tunnel[1])
            session_need(tunnel_id < next_id <= 65535)
            tunnel_id = next_id
            offset = tunnel.end()
            continue
        match = SESSION_L2TP_ROW.match(data, offset)
        if match is None:
            raise Refusal(SESSION_UNKNOWN)
        offset = match.end()
        port, *ids, state, associated, role, iface = match.groups()
        key = tuple(int(x, 16) for x in ids)
        session_need(key[0] == tunnel_id and tunnel_id > 0)
        if key not in keys and port != b'1701':
            continue
        # l2tp_v2_session_get_next() skips the synthetic session 0 used by
        # the tunnel's control socket. A TUNNEL row alone isn't a call.
        if iface is None:
            raise Refusal(SESSION_UNKNOWN)
        session_need(key in keys and key not in rows and all(key) and port == b'1701' and state == b'3'
                     and associated == b'Y' and role == b'LNS' and re.fullmatch(rb'ppp[0-9]+', iface))
        rows[key] = iface.decode('ascii')
    session_need(set(rows) == keys)
    return rows


def session_links(rows, name, local, peer):
    session_need(type(rows) is list)
    selected = [row for row in rows if row['ifname'] == name]
    session_need(len(selected) == 1)
    link = selected[0]
    session_need(link.get('link_type') == 'ppp' and {'UP', 'POINTOPOINT', 'LOWER_UP'} <= set(link['flags'])
                 and type(link['ifindex']) is int and link['ifindex'] > 0
                 and len([row for row in rows if row['ifindex'] == link['ifindex']]) == 1)
    (addr,) = link['addr_info']
    session_need(addr.get('family') == 'inet' and addr.get('local') == local and (peer is None or addr.get('address') == peer)
                 and addr.get('prefixlen') == 32 and addr.get('scope') == 'global')
    if peer is None:
        return link['ifindex'], str(ipaddress.IPv4Address(addr['address']))
    return link['ifindex']


def session_pid_stamp(name, pid):
    path = '/run/' + name + '.pid'
    st = remove_generation(path)
    stamp = read(path, 32)
    session_need(st is not None and stamp is not None and raw(stamp) == (str(pid) + '\n').encode()
                 and st == remove_generation(path))
    return st


def session_sample(libc, proc, group, owner, held, watch, *, revoke=False):
    _, _, main, _, _, _, binaries, pool = owner
    pids = session_cgroup(group)
    session_need(main in pids)
    sample = {}
    main_start = 0
    for pid in pids:
        pfd = held(pid)
        with session_process(proc, pid, main, binaries, watch) as (task, start, argv):
            if pid == main:
                session_need(argv == b'/usr/sbin/xl2tpd\0-D\0')
                main_start = start
            else:
                l2fd, tid, sid, local, offered = session_ppp_argv(argv, pool)
                number, key, inode = session_kernel(libc, task, pfd, l2fd, main, tid, sid)
                name = 'ppp' + str(number)
                generation = session_pid_stamp(name, pid)
                session_need(key not in sample)
                sample[key] = pid, start, inode, name, local, offered, generation
    # No LNS/debug command; read even for zero to distinguish missing inventory.
    native = session_l2tp_interfaces(session_read(proc, 'self/net/pppol2tp', 2**20), set(sample))
    result = []
    if sample:
        # session_links needs named link types and scopes; the RPDB ip()
        # deliberately uses -N. Keep this dump separate and refuse warnings.
        links = json.loads(command('/usr/sbin/ip', '-j', '-4', '-details', 'addr', 'show', quiet=True))
        seen_names, seen_offers, seen_inodes = set(), set(), set()
        for key, (pid, start, inode, name, local, offered, generation) in sample.items():
            session_need(native[key] == name and name not in seen_names
                         and (revoke or offered not in seen_offers) and inode not in seen_inodes)
            seen_names.add(name)
            seen_offers.add(offered)
            seen_inodes.add(inode)
            # The argv slot attests the stock xl2tpd launch, not the IPCP
            # address after CHAP. Count proven calls, not distinct addresses.
            ifindex, peer = session_links(links, name, local, None)
            session_need(pool[1] <= ipaddress.IPv4Address(peer) <= pool[2])
            result.append((key, local, peer, pid, start, inode, ifindex, generation))
    session_need(pids == session_cgroup(group))
    watch()
    return main_start, result


REVOKE_DB_NAME = 'pppd2.tdb'
# Built-in TDB in Debian trixie amd64 ppp 2.5.2-1+1 (SESSION_STOCK),
# pppd/tdb.h and tdb.c: little-endian default header, 131 hash buckets.
REVOKE_DB_BUCKETS = 131
REVOKE_DB_HEADER = struct.pack('<32sII', b'TDB file\n', 0x2601196d, REVOKE_DB_BUCKETS) + bytes(128)
REVOKE_DB_DATA = len(REVOKE_DB_HEADER) + 4 * (1 + REVOKE_DB_BUCKETS)
# pppd 2.5.2 update_db_entry stores a NUL terminator, not a trailing semicolon.
REVOKE_ENV = re.compile(rb'ORIG_UID=0;PPPLOGNAME=(?:' + CHAP_LOGIN + rb'|\(unknown\));'
                        rb'PPPD_PID=([1-9][0-9]{0,9});IFNAME=(ppp(?P<unit>0|[1-9][0-9]{0,9}));'
                        rb'UNIT=(?P=unit);PEERNAME=(' + CHAP_LOGIN + rb');'
                        rb'IPLOCAL=([0-9.]{7,15});IPREMOTE=([0-9.]{7,15})\x00')


def revoke_db_fetch(fd, size, key):
    def at(offset, count):
        data = os.pread(fd, count, offset)
        session_need(len(data) == count)
        return data

    hsize = len(REVOKE_DB_HEADER)
    value = 0x238f13af * len(key) + sum(byte << (i * 5 % 24) for i, byte in enumerate(key))
    full_hash = (1103515243 * value + 12345) & 0xffffffff
    bucket = full_hash % REVOKE_DB_BUCKETS
    offset, = struct.unpack('<I', at(hsize + 4 * (1 + bucket), 4))
    seen, found = set(), None
    while offset:
        session_need(REVOKE_DB_DATA <= offset <= size - 24 and offset % 4 == 0 and offset not in seen
                     and len(seen) < 4096 and time.monotonic() < DEADLINE)
        seen.add(offset)
        following, length, klen, vlen, hashed, magic = struct.unpack('<6I', at(offset, 24))
        end = offset + 24 + length
        session_need(klen + vlen + 4 <= length and end <= size and length % 4 == 0
                     and hashed % REVOKE_DB_BUCKETS == bucket and magic in (0x26011999, 0xfee1dead)
                     and struct.unpack('<I', at(end - 4, 4))[0] == 24 + length)
        if magic == 0x26011999 and full_hash == hashed and klen == len(key) and at(offset + 24, klen) == key:
            session_need(found is None and 0 < vlen <= 4096)
            found = at(offset + 24 + klen, vlen)
        offset = following
    if found is None:
        raise Refusal(SESSION_UNKNOWN)
    return found


def revoke_db_writer(proc, pid, identity):
    # Match the inode already opened by the attested child. No process env,
    # memory, fd contents or journal are read, and no writer FD is duplicated.
    fd = os.open(f'{pid}/fd', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=proc)
    try:
        fds = os.listdir(fd)
        session_need(len(fds) <= 128 and all(re.fullmatch(r'[0-9]{1,10}', leaf) for leaf in fds))
        matches = 0
        for leaf in fds:
            if os.readlink(leaf, dir_fd=fd).rsplit('/', 1)[-1] == REVOKE_DB_NAME:
                st = os.stat(leaf, dir_fd=fd)
                matches += (st.st_dev, st.st_ino) == identity
        session_need(matches == 1)
    finally:
        os.close(fd)


def revoke_db_identity(st):
    session_need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                 and not st.st_mode & 0o7022)
    return st.st_dev, st.st_ino


def revoke_peer_logins(rows, users):
    if not rows:
        return {}
    observed = {}
    with directory('/run') as run, directory('/proc') as proc:
        fd = os.open(REVOKE_DB_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=run)
        try:
            # Stock tdb_open(O_RDONLY) disables locking. Instead take a
            # nonblocking POSIX read lock covering init/alloc/hash-chain locks.
            identity = revoke_db_identity(os.fstat(fd))
            fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            size = os.fstat(fd).st_size
            header = REVOKE_DB_HEADER
            session_need(REVOKE_DB_DATA <= size <= MAX_FILE and os.pread(fd, len(header), 0) == header)
            for _, local, peer, pid, _, _, _, stamp in rows:
                revoke_db_writer(proc, pid, identity)
                pid_bytes = str(pid).encode('ascii')
                key = b'pppd' + pid_bytes
                # main.c writes this process' script_env under pppd<PID> at
                # startup and on updates. auth_peer_success() sets PEERNAME;
                # ipcp_up() sets IPLOCAL/IPREMOTE before kernel activation.
                # Require exact field order: values are not escaped, so a
                # permissive split(';') could truncate a foreign peer name.
                env = REVOKE_ENV.fullmatch(revoke_db_fetch(fd, size, key))
                if env is None:
                    raise Refusal(SESSION_UNKNOWN)
                db_pid, name, number, login, db_local, db_peer = env.groups()
                login = login.decode('ascii')
                session_need(pid not in observed and db_pid == pid_bytes
                             and (db_local, db_peer) == (local.encode('ascii'), peer.encode('ascii'))
                             and users.get(login) == peer and session_pid_stamp(name.decode('ascii'), pid) == stamp)
                # IPREMOTE is not a unique alias (two calls can share it).
                for alias in (b'PPPD_PID=' + pid_bytes, b'IFNAME=' + name, b'UNIT=' + number):
                    session_need(revoke_db_fetch(fd, size, alias) == key)
                observed[pid] = login
            session_need(revoke_db_identity(os.stat(REVOKE_DB_NAME, dir_fd=run, follow_symlinks=False)) == identity)
        finally:
            os.close(fd)  # releases the read lock before any signal/wait
    return observed


@contextlib.contextmanager
def revoke_ppp_view(owner):
    with owned_ppp_view(owner) as (sample, held, watch, _):
        yield sample, held, watch


@contextlib.contextmanager
def owned_ppp_view(owner, *, retirement=False):
    libc = ctypes.CDLL(None, use_errno=True)
    path = '/sys/fs/cgroup' + SESSION_GROUP
    with directory('/proc') as proc, directory(path) as group, contextlib.ExitStack() as stack, contextlib.ExitStack() as events:
        session_fs(libc, proc, 0x9fa0)
        session_fs(libc, group, 0x63677270)
        poll = select.poll()

        def route_watch(scope):
            sock = scope.enter_context(socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 0))
            sock.bind((0, 1 | 16))  # RTMGRP_LINK | RTMGRP_IPV4_IFADDR; overflow also refuses.
            poll.register(sock, select.POLLIN)
            return sock

        route = route_watch(events)
        pids, exited = {}, set()

        def held(pid):
            session_need(pid not in exited)
            if pid not in pids:
                fd = os.pidfd_open(pid)
                stack.callback(os.close, fd)
                poll.register(fd, select.POLLIN)
                pids[pid] = fd
            return pids[pid]

        def watch():
            session_need(not poll.poll(0) and time.monotonic() < DEADLINE)

        def sample():
            value = session_sample(libc, proc, group, owner, held, watch, revoke=True)
            session_need(session_generation(os.fstat(group)) == session_generation(os.lstat(path)))
            return value

        def advance(pid):
            nonlocal route
            # Only after the selected original pidfd reported exit. Its link
            # removal makes the old route watch unusable. Arm the replacement
            # before resampling; never drop a surviving pidfd or allow reuse of
            # an exited PID. The caller must prove the exact shrinking set.
            session_need(pid in pids and pid not in exited and pid != owner[2])
            with contextlib.ExitStack() as next_events:
                fresh = route_watch(next_events)
                poll.unregister(route)
                events.close()
                events.enter_context(next_events.pop_all())
                route = fresh
            poll.unregister(pids[pid])
            exited.add(pid)
            watch()

        yield (sample, held, watch, group, advance) if retirement else (sample, held, watch, group)


def wait_ppp_exit(pfd):
    exited = select.poll()
    exited.register(pfd, select.POLLIN)
    session_need(any(fd == pfd and flags & select.POLLIN for fd, flags in
                     exited.poll(max(0, int((DEADLINE - time.monotonic()) * 1000)))))


def revoke_ppp(request, blocked, chap, path, manifest, xl):
    global DEADLINE
    count, completed = 0, False
    outer_deadline = DEADLINE
    DEADLINE = min(outer_deadline, time.monotonic() + 25)
    try:
        session_need(os.uname().machine == 'x86_64' and hasattr(signal, 'pidfd_send_signal'))
        chap_generation = remove_generation(NAMES['chap'])
        manifest_generation = remove_generation(path)

        def unchanged():
            session_need(chap_generation is not None and manifest_generation is not None and read(NAMES['chap']) == chap
                         and remove_generation(NAMES['chap']) == chap_generation and read(path, 2 * MAX_FILE) == manifest
                         and remove_generation(path) == manifest_generation and time.monotonic() < DEADLINE)

        unchanged()
        if rollback_quiescent(xl):
            quiet = quiescent_session_sample(blocked)
            session_need(quiet == quiescent_session_sample(blocked) and unit(XL) == xl)
            unchanged()
            return {'sessionsTerminated': 0, 'complete': True}
        owner = session_owner(blocked)
        session_need((owner[1], str(owner[2])) == (xl['InvocationID'], xl['MainPID']))
        users = {u['login']: u['ipAddress'] for u in request['currentUsers']}
        closed_call = None
        main_start = None
        while True:
            with revoke_ppp_view(owner) as (sample, held, watch):
                before = sample()
                if main_start is None:
                    main_start = before[0]
                session_need(main_start == before[0])
                session_need(owner == session_owner(blocked) and before == sample())
                unchanged()
                watch()
                if closed_call is not None:
                    key, index = closed_call
                    session_need(all(row[0] != key and row[6] != index for row in before[1]))
                    count += 1
                    closed_call = None
                logins = revoke_peer_logins(before[1], users)
                session_need(before == sample() and logins == revoke_peer_logins(before[1], users))
                unchanged()
                selected = next((row for row in before[1] if logins[row[3]] == request['revokedLogin']), None)
                watch()
                if selected is None:
                    completed = True
                    break
                key, _, _, pid, _, _, index, _ = selected
                pfd = held(pid)
                watch()
                try:
                    signal.pidfd_send_signal(pfd, signal.SIGTERM)
                except ProcessLookupError:
                    # Natural exit before delivery, not an operation closure.
                    continue
                wait_ppp_exit(pfd)
                # A count requires an accepted signal to the pinned instance,
                # its exit, and absence of both call and interface on readback.
                # It does not distinguish a concurrent natural disconnect as
                # the cause of that same targeted call's confirmed closure.
                closed_call = key, index
    except (Refusal, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        # A checked partial reply is not authority to publish or replay. Never
        # return state contents, PID, address or guessed count over the wire.
        completed = False
    finally:
        DEADLINE = outer_deadline
    return {'sessionsTerminated': count, 'complete': completed}


def session_census(request):
    # Caller holds the shared (preview) or exclusive (Remove) DIRECT flock.
    global DEADLINE
    session_need(os.uname().machine == 'x86_64')
    outer_deadline = DEADLINE
    DEADLINE = min(outer_deadline, time.monotonic() + 7)
    try:
        return collect_session_census(request)
    finally:
        DEADLINE = outer_deadline


def quiescent_session_sample(request):
    ready = preflight(request['machineId'])
    session_need(ready['machineId'] == request['machineId'] and ready['ppp'])
    state = observe_removal(request, quiescent=True)
    xl = state['units'][XL]
    session_need(xl['ControlGroup'] in ('', SESSION_GROUP))
    # KillMode and systemd's PID zero are not an inventory. Prove the actual
    # kernel group absent, or recursively empty. ps can omit cgroup metadata.
    group = '/sys/fs/cgroup' + SESSION_GROUP
    parent, name = os.path.split(group)
    session_need(command('/usr/bin/stat', '-f', '--format=%T', parent, quiet=True) == b'cgroup2fs\n')
    group_type = command('/usr/bin/find', '-P', parent, '-mindepth', '1', '-maxdepth', '1',
                         '-name', name, '-printf', '%y\n', quiet=True)
    session_need(group_type in (b'', b'd\n'))
    if group_type:
        events = command('/usr/bin/head', '-c', '1024', group + '/cgroup.events', quiet=True)
        session_need(events == b'populated 0\nfrozen 0\n')
    # Also refuse stray stock processes outside the native service cgroup.
    tasks = command('/usr/bin/ps', '-ww', '-e', '-o', 'pid=', '-o', 'comm=', quiet=True)
    has_observer = False
    for line in tasks.splitlines():
        fields = line.strip().split(None, 1)
        session_need(len(fields) == 2 and fields[0].isdigit() and fields[1] not in (b'xl2tpd', b'pppd', b'-', b'?'))
        has_observer |= fields[1] == b'ps'
    session_need(has_observer and all(remove_generation(p) is None for p in (
        '/run/xl2tpd.pid', '/run/xl2tpd/l2tp-control'))
        and not any(re.fullmatch(r'ppp.*\.pid', name) for name in os.listdir('/run')))
    # Unlike the Remove listener check, examine connected UDP sockets too.
    session_need(not command('/usr/bin/ss', '-H', '-aun', 'sport = :1701', quiet=True).strip())
    links = json.loads(command('/usr/sbin/ip', '-j', '-details', 'link', 'show', quiet=True))
    link_types = set()
    session_need(type(links) is list)
    for row in links:
        session_need(isinstance(row, dict) and type(row.get('link_type')) is str)
        link_types.add(row['link_type'])
    session_need('loopback' in link_types and 'ppp' not in link_types)  # includes renamed PPP netdevs
    # Require the actual empty kernel table, not ENOENT or a filtered empty
    # set of sessions: even a leftover tunnel without a call blocks Remove.
    native = command('/usr/bin/head', '-c', '1048577', '/proc/self/net/pppol2tp', quiet=True)
    session_need(native == SESSION_L2TP_HEADER)
    session_need(all(unit(name) == info for name, info in state['units'].items()))
    no_jobs(UNITS)
    return state['baseline'], group_type


def quiescent_session_token(baseline):
    return digest(encode(['ppp-quiescent-v1', baseline]))


def ipsec_status_inventory(status, *, joined=False):
    # strongSwan starter/stroke statusall prints each CHILD under its parent
    # IKE SA. Count managed IKEv1 connections, never ESP directions, overlapping
    # CHILD rekeys, address pairs or kernel policy templates.
    session_need(len(status) <= 2**20 and status.endswith(b'\n'))
    match = re.search(rb'^Connections:[ \t]*\n(.*?)^Security Associations '
                      rb'\(([0-9]{1,5}) up, 0 connecting\):[ \t]*\n([^\r]*)\Z', status, re.M | re.S)
    if match is None:
        raise Refusal(SESSION_UNKNOWN)
    config, up, body = match.groups()
    session_need(config.strip() and all(line.lstrip().startswith(b'celerity-l2tp:')
                                       for line in config.split(b'\n') if line.strip()))
    if int(up) == 0:
        session_need(body.strip() == b'none')
        return []
    inventory, children, parent, last_child = {}, set(), None, None
    installed = {}
    for line in body.split(b'\n')[:-1]:
        # stroke uses %12s, a minimum width; celerity-l2tp needs no padding.
        row = re.fullmatch(rb'[ \t]*celerity-l2tp(?:\[([1-9][0-9]{0,9})\]|\{([1-9][0-9]{0,9})\}):[ \t]+([^\x00-\x1f]+)', line)
        if row is None:
            raise Refusal(SESSION_UNKNOWN)
        ike, child, detail = row.groups()
        if ike and detail.startswith(b'ESTABLISHED '):
            parent = int(ike)
            session_need(parent not in inventory)
            inventory[parent] = None
            last_child = None
        elif ike:
            session_need(parent == int(ike) and last_child is None)
            spi = re.fullmatch(rb'IKEv1 SPIs: ([a-f0-9]{16})_i\*? ([a-f0-9]{16})_r\*?(?:, .+)?', detail)
            if spi:
                session_need(inventory[parent] is None)
                inventory[parent] = tuple(value.decode('ascii') for value in spi.groups())
            else:
                session_need(detail.startswith(b'IKE proposal: '))
        else:
            child = int(child)
            session_need(parent is not None)
            transform = re.fullmatch(rb'INSTALLED, TRANSPORT, reqid ([0-9]+), ESP( in UDP)? SPIs: ([a-f0-9]{8})_i ([a-f0-9]{8})_o', detail)
            if transform or (not joined and re.fullmatch(
                    rb'(?:REKEYING|REKEYED), TRANSPORT, reqid [0-9]+, expires in [0-9]+ (?:second|minute|hour|day)s?'
                    rb'|DELETING, TRANSPORT, reqid [0-9]+', detail)):
                session_need(child not in children)
                children.add(child)
                last_child = child
                if joined:
                    session_need(transform is not None and len(transform[1]) <= 10 and parent not in installed)
                    installed[parent] = child, int(transform[1]), transform[3].decode(), transform[4].decode(), bool(transform[2])
            else:
                session_need(last_child == child and (b' === ' in detail or b' bytes_i' in detail))
    identities = set(inventory.values())
    session_need(len(inventory) == len(identities) == int(up) and None not in identities)
    if joined:
        session_need(installed.keys() == inventory.keys())
        return sorted((ike_id, spis, installed[ike_id]) for ike_id, spis in inventory.items())
    return sorted(inventory.items())


def ipsec_session_sample(request):
    require_census_machine(request['machineId'])
    path, manifest, backup, _ = owned_installation(request)
    before, runtime = runtime_before(backup), backup['runtime']
    # Match installed configuration and starter include, not just a connection
    # name. No IPsec secrets are needed in the census.
    generations = []
    for key in ('ike', 'starter'):
        generation = remove_generation(NAMES[key])
        record = read(NAMES[key], 65536)
        session_need(generation == runtime['files'][key] and after_match(record, backup['after'][key])
                     and generation == remove_generation(NAMES[key]))
        if key == 'starter':
            session_need(ike_include_matches(record, [os.path.basename(NAMES['ike'])]))
        generations.append(generation)
    check_swan_profile(backup, read(SWAN_PROFILE) if 'swan' in backup['after'] else None)
    no_jobs((IKE,))
    ike = unit(IKE)
    session_need(removal_native(ike, IKE, before, installed=True))
    sockets = sorted((proto, address, port, sorted(owners)) for proto, address, port, owners in sock_rows()
                     if port in (500, 4500))
    if rollback_quiescent(ike):
        session_need(not sockets)
        inventory = []
    else:
        session_need(working(ike) and ike['SubState'] == 'running'
                     and {port for _, _, port, _ in sockets} == {500, 4500}
                     and all(proto == 'udp' and owners and all(in_cgroup(pid, ike) for pid in owners)
                             for proto, _, _, owners in sockets))
        check_runtime_unit_epoch(runtime, IKE, ike)
        inventory = ipsec_status_inventory(command('/usr/sbin/ipsec', 'statusall', quiet=True))
    if not inventory:
        # A stale child in the kernel or a failed dump is not a known zero.
        session_need(not command('/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys', quiet=True).strip())
    session_need(ike == unit(IKE))
    no_jobs((IKE,))
    return len(inventory), digest(encode([check_runtime_boot(backup), remove_generation(path), digest(raw(manifest)),
                                         generations, ike['InvocationID'], ike['MainPID'], sockets, inventory]))


# Only bounded one-call-per-peer IPv4 cohorts are drainable. Plain ESP and
# common ESP-in-UDP are supported; shared addresses/transport selectors and
# rekey overlap are not. No raw keys or client identities leave the helper.
RETIRE_MAX_CLIENTS = 32  # Keep in sync with validRetirementCensus in JS.
RETIRE_CHANGED = 'REMOVE_PREVIEW_CHANGED'
RETIRE_ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, struct.error)
RETIRE_IP4 = rb'([0-9.]{7,15})'
RETIRE_SA = 'celerity-l2tp'
RETIRE_IKE_GROUP = '/system.slice/' + IKE


def retire_addresses(local, peer):
    pair = tuple(ipaddress.IPv4Address(value.decode('ascii')) for value in (local, peer))
    session_need(pair[0] != pair[1] and all(not (a.is_unspecified or a.is_multicast or a.is_loopback) for a in pair))
    return tuple(map(str, pair))


def retire_l2tp_endpoints():
    # Generic netlink reports the tunnel UDP tuple, independently of IPCP.
    data = command('/usr/sbin/ip', 'l2tp', 'show', 'tunnel', quiet=True)
    pattern = re.compile(rb'Tunnel ([0-9]{1,5}), encap UDP[ \t]*\n[ \t]+From ' + RETIRE_IP4 + rb' to ' + RETIRE_IP4
                         + rb'[ \t]*\n[ \t]+Peer tunnel ([0-9]{1,5})[ \t]*\n[ \t]+UDP source / dest ports:'
                         + rb'[ \t]+1701[ \t]*/[ \t]*1701[ \t]*\n'
                         + rb'(?:[ \t]+UDP checksum: (?:enabled|disabled)[ \t]*\n)?')
    tunnels, local_ids, peers = {}, set(), set()
    offset = 0
    while offset < len(data):
        row = pattern.match(data, offset)
        session_need(row is not None and len(tunnels) < RETIRE_MAX_CLIENTS)
        ids = int(row[1]), int(row[4])
        endpoints = retire_addresses(row[2], row[3])
        session_need(all(0 < n <= 65535 for n in ids) and ids[0] not in local_ids and endpoints[1] not in peers)
        tunnels[ids] = endpoints
        local_ids.add(ids[0])
        peers.add(endpoints[1])
        offset = row.end()
    return tunnels


def retire_xfrm(sas):
    states = command('/usr/sbin/ip', 'xfrm', 'state', 'list', 'nokeys', quiet=True)
    policies = command('/usr/sbin/ip', 'xfrm', 'policy', 'list', 'nosock', quiet=True)
    expected_states, expected_policies = {}, {}
    for endpoints, _, _, _, _, reqid, spi_in, spi_out, ports in sas:
        local, peer = endpoints
        expected_states[local, peer, spi_out, reqid] = ports
        expected_states[peer, local, spi_in, reqid] = ports[::-1] if ports else None
        expected_policies[local, peer, 'out'] = expected_policies[peer, local, 'in'] = reqid, endpoints
    session_need(len({(dst, spi) for _, dst, spi, _ in expected_states}) == len(expected_states))

    state_start = re.compile(rb'^src ' + RETIRE_IP4 + rb' dst ' + RETIRE_IP4 + rb'[ \t]*\n', re.M)
    chunks = list(state_start.finditer(states))
    session_need(len(chunks) == len(expected_states) and (chunks[0].start() == 0 if chunks else not states))
    for i, row in enumerate(chunks):
        data = states[row.end():chunks[i + 1].start() if i + 1 < len(chunks) else len(states)]
        head, *tail = data.splitlines()
        sa = re.fullmatch(rb'[ \t]+proto esp spi 0x([a-f0-9]{8}) reqid ([0-9]{1,10}) mode transport[ \t]*', head)
        session_need(sa is not None)
        item = (row[1].decode(), row[2].decode(), sa[1].decode(), int(sa[2]))
        session_need(item in expected_states)
        ports = expected_states.pop(item)
        encap = None
        # Closed grammar: marks, if_id, offload and unsupported selectors
        # cannot project as one of these transport ESP transforms.
        for line in tail:
            udp = re.fullmatch(rb'[ \t]+encap type espinudp sport ([0-9]{1,5}) dport ([0-9]{1,5}) addr 0\.0\.0\.0[ \t]*', line)
            if udp:
                session_need(encap is None)
                encap = int(udp[1]), int(udp[2])
            else:
                session_need(re.fullmatch(rb'[ \t]+(?:replay-window [0-9]+(?: flag (?:af-unspec|noecn))?|'
                                          rb'(?:auth(?:-trunc)?|enc|aead) [^\x00-\x1f]+|'
                                          rb'anti-replay context: seq 0x[a-f0-9]+, oseq 0x[a-f0-9]+, bitmap 0x[a-f0-9]+)[ \t]*', line))
        session_need(encap == ports)
    session_need(not expected_states)

    policy = re.compile(rb'src ' + RETIRE_IP4 + rb'(?:/32)? dst ' + RETIRE_IP4
                        + rb'(?:/32)? proto udp sport 1701 dport 1701[ \t]*\n[ \t]+dir (in|out) priority ([0-9]{1,10})'
                        + rb'(?: ptype main)?[ \t]*\n[ \t]+tmpl src ' + RETIRE_IP4 + rb' dst ' + RETIRE_IP4
                        + rb'[ \t]*\n[ \t]+proto esp reqid ([0-9]{1,10}) mode transport(?: level required)?[ \t]*\n')
    by_tunnel = {sa[0]: [] for sa in sas}
    offset = 0
    while offset < len(policies):
        row = policy.match(policies, offset)
        session_need(row is not None)
        s, d, direction, priority, ts, td, req = row.groups()
        item = tuple(x.decode() for x in (s, d, direction))
        session_need(item in expected_policies)
        reqid, endpoints = expected_policies.pop(item)
        # StrongSwan can leave transport template endpoints at INADDR_ANY.
        session_need((ts, td) in ((s, d), (b'0.0.0.0', b'0.0.0.0')) and int(req) == reqid)
        by_tunnel[endpoints].append((*item, int(priority), ts.decode(), td.decode()))
        offset = row.end()
    session_need(not expected_policies)
    return tuple((sa, tuple(sorted(by_tunnel[sa[0]]))) for sa in sas)


def retire_vici_message(data):
    # VICI element stream: sections, byte values and lists. Reject duplicate
    # names and any truncation; don't include unrecognized data in diagnostics.
    root, stack, items, offset = {}, [], None, 0
    node = root

    def take(n):
        nonlocal offset
        part = data[offset:offset + n]
        session_need(len(part) == n)
        offset += n
        return part

    while offset < len(data):
        tag = take(1)[0]
        if tag in (1, 3, 4) and items is None:
            key = take(take(1)[0]).decode('ascii')
            session_need(key and key not in node)
            if tag == 1:
                session_need(len(stack) < 6)
                stack.append(node)
                node[key] = child = {}
                node = child
            elif tag == 3:
                node[key] = take(int.from_bytes(take(2), 'big'))
            else:
                node[key] = items = []
        elif tag == 2 and stack and items is None:
            node = stack.pop()
        elif tag == 5 and items is not None:
            items.append(take(int.from_bytes(take(2), 'big')))
        elif tag == 6 and items is not None:
            items = None
        else:
            raise Refusal(SESSION_UNKNOWN)
    session_need(not stack and items is None)
    return root


def retire_udp_rows():
    # Include connected UDP sockets, which ordinary listener checks omit.
    data = command('/usr/bin/ss', '-H', '-aunp', '--cgroup', '-A', 'udp', quiet=True)
    for line in data.decode('utf-8').splitlines():
        cols = line.split(maxsplit=6)
        if cols and cols[0] == 'udp':
            _, state, rx, _, local, remote, *rest = cols
        else:  # ss may omit Netid for a single explicitly selected protocol.
            state, rx, _, local, remote, *rest = line.split(maxsplit=5)
        _, port = local.rsplit(':', 1)
        session_need(port.isdecimal())
        if int(port) not in (500, 4500, 1701):
            continue
        (details,) = rest
        yield (int(port), state, rx, local, remote, set(re.findall(r'\bpid=(\d+),', details)),
               re.findall(r'\bcgroup:(\S+)', details))


def retire_ike_sockets(pid):
    # Check both families; a distinct IPv6 bind is fine, a duplicate bind or
    # another owner is not. No queued UDP inputs at the fenced recheck.
    sockets = set()
    for port, state, rx, local, remote, owners, groups in retire_udp_rows():
        if port == 1701:
            continue
        session_need(state == 'UNCONN' and rx == '0' and (port, local, remote) not in sockets
                     and owners == {str(pid)} and groups == [RETIRE_IKE_GROUP])
        sockets.add((port, local, remote))
    session_need({port for port, _, _ in sockets} == {500, 4500})
    return tuple(sorted(sockets))


def retire_l2tp_sockets(main, tunnels, live):
    # Join each connected socket to exactly one observed tunnel. Only an
    # already closed call may have a tunnel without a connected socket.
    expected = {tuple(a + ':1701' for a in endpoints): live.get(ids) for ids, endpoints in tunnels.items()}
    rows, bound = {}, None
    for port, state, _, local, remote, owners, groups in retire_udp_rows():
        if port != 1701:
            continue
        session_need(groups == [SESSION_GROUP] and main in owners)
        if state == 'UNCONN':
            session_need(owners == {main} and bound is None)
            bound = local, remote
        else:
            key = local, remote
            session_need(state == 'ESTAB' and key in expected and key not in rows)
            pid = expected[key]
            session_need(owners <= ({main, str(pid)} if pid else {main}))
            rows[key] = tuple(sorted(owners))
    session_need(bound is not None and all(key in rows for key, pid in expected.items() if pid is not None))
    return bound, tuple(sorted(rows.items()))


@contextlib.contextmanager
def retire_vici(ike, held):
    # Use one peer-authenticated connection through census and exact delete.
    # A reused uniqueid on a newly started daemon cannot receive our request.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        def bounded():
            left = DEADLINE - time.monotonic()
            session_need(left > 0)
            channel.settimeout(min(left, 4))

        bounded()
        channel.connect('/run/charon.vici')
        pid, uid, _ = struct.unpack('=iII', channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        session_need(pid > 1 and uid == 0)
        pfd = held(pid)
        poll = select.poll()
        poll.register(pfd, select.POLLIN)

        sockets = None

        def peer_check():
            session_need(not poll.poll(0) and unit(IKE) == ike and in_cgroup(str(pid), ike)
                         and os.readlink(f'/proc/{pid}/exe') == '/usr/lib/ipsec/charon')
            current = retire_ike_sockets(pid)
            session_need(sockets is None or sockets == current)
            return current

        def send(tag, name, data=b''):
            name = name.encode('ascii')
            packet = bytes((tag, len(name))) + name + data
            bounded()
            channel.sendall(struct.pack('!I', len(packet)) + packet)

        def recv():
            def read_full(n):
                value = bytearray()
                while len(value) < n:
                    bounded()
                    chunk = channel.recv(n - len(value))
                    session_need(chunk)
                    value.extend(chunk)
                return bytes(value)
            size, = struct.unpack('!I', read_full(4))
            session_need(0 < size <= 65536)
            return read_full(size)

        def list_sas():
            peer_check()
            send(3, 'list-sa')
            session_need(recv() == b'\x05')
            send(0, 'list-sas')
            prefix = b'\x07\x07list-sa'
            rows = []
            while (row := recv()) != b'\x01':
                session_need(row.startswith(prefix) and len(rows) < RETIRE_MAX_CLIENTS)
                rows.append(retire_ike_identity(retire_vici_message(row[len(prefix):])))
            send(4, 'list-sa')
            session_need(recv() == b'\x05')
            peer_check()
            # Independently reject duplicate peer, IKE ID, cookie pair, CHILD
            # ID and reqid; none may authorize two calls or two deletions.
            for values in ([r[0][1] for r in rows], [r[1] for r in rows], [r[2:4] for r in rows],
                           [r[4] for r in rows], [r[5] for r in rows]):
                session_need(len(set(values)) == len(rows))
            return tuple(sorted(rows))

        def terminate(ike_id):
            peer_check()
            value = str(ike_id).encode('ascii')
            send(0, 'terminate', b'\x03\x06ike-id' + struct.pack('!H', len(value)) + value
                 + b'\x03\x07timeout\x00\x042000')
            reply = recv()
            session_need(reply[:1] == b'\x01')
            props = retire_vici_message(reply[1:])
            session_need(all(props.get(k) == v for k, v in (('success', b'yes'), ('matches', b'1'), ('terminated', b'1'))))
            peer_check()

        with directory('/proc') as proc:
            start = int(session_read(proc, f'{pid}/stat', 4096).rsplit(b') ', 1)[1].split()[19])
        sockets = peer_check()
        yield (pid, start, sockets), list_sas, terminate, peer_check


def retire_ike_identity(info):
    session_need(set(info) == {RETIRE_SA})
    ike = info[RETIRE_SA]
    session_need(type(ike) is dict and (ike['version'], ike['state']) == (b'1', b'ESTABLISHED'))
    local, peer = ike['local-host'], ike['remote-host']
    endpoints = retire_addresses(local, peer)
    children = ike['child-sas']
    session_need(type(children) is dict and len(children) == 1)
    (child,) = children.values()
    session_need(type(child) is dict and (child['name'], child['state'], child['mode'], child['protocol']) ==
                 (RETIRE_SA.encode(), b'INSTALLED', b'TRANSPORT', b'ESP'))
    encap = child.get('encap')
    session_need(encap in (None, b'no', b'yes'))
    for who, address in (('local', local), ('remote', peer)):
        selector = child[who + '-ts']
        session_need(selector in ([address + b'/32[udp/1701]'], [address + b'/32[udp/l2f]']))

    def number(value):
        session_need(re.fullmatch(rb'[1-9][0-9]{0,9}', value) and int(value) <= 0xffffffff)
        return int(value)

    def spi(value, width):
        session_need(len(value) == width and re.fullmatch(rb'[a-f0-9]+', value) and int(value, 16))
        return value.decode('ascii')

    ports = None
    if encap == b'yes':
        ports = number(ike['local-port']), number(ike['remote-port'])
        session_need(ports[0] == 4500 and 0 < ports[1] <= 65535)
    return (endpoints, number(ike['uniqueid']), spi(ike['initiator-spi'], 16), spi(ike['responder-spi'], 16),
            number(child['uniqueid']), number(child['reqid']), spi(child['spi-in'], 8), spi(child['spi-out'], 8), ports)


def retire_ppp_links(expected):
    links = json.loads(command('/usr/sbin/ip', '-j', '-details', 'link', 'show', quiet=True))
    kinds = [row['link_type'] for row in links]
    session_need('loopback' in kinds and sorted(row['ifindex'] for row in links if row['link_type'] == 'ppp') == expected)


def retire_pids_input(group):
    limit = session_read(group, 'pids.max', 32)
    session_need(re.fullmatch(rb'(?:max|[1-9][0-9]{0,18})\n', limit))
    return limit


def retire_write_pids(group, value):
    fd = os.open('pids.max', os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=group)
    try:
        session_need(os.write(fd, value) == len(value))
    finally:
        os.close(fd)


def retire_group_same(group):
    path = '/sys/fs/cgroup' + SESSION_GROUP
    return session_generation(os.fstat(group)) == session_generation(os.lstat(path))


def retire_ike_gate(request):
    return 'celerity_retire_' + request['backupId']


def retire_ike_gate_absent(name):
    return not any(row.get('family') == 'inet' and row.get('name') == name for row in nft_tables())


@contextlib.contextmanager
def retire_ike_admission(name, peer_check):
    # Only drop ingress addressed to the owned service's sockets, even if an
    # unrelated application starts listening on the same ports elsewhere.
    # UDP/4500 carries both IKE (the four zero-byte Non-ESP Marker after
    # the UDP header) and live ESP (nonzero SPI). Do not drop data or short
    # NAT keepalives while the gate is still classifying pre-intent drift.
    peer_check()
    session_need(retire_ike_gate_absent(name))
    path = RETIRE_IKE_GROUP.lstrip('/')
    scope = f'socket cgroupv2 level 2 "{path}" drop'
    rules = (f'udp dport 500 {scope}', f'udp dport 4500 @th,64,32 0x0 {scope}')
    batch = (f'create table inet {name}\n'
             f'add chain inet {name} ingress {{ type filter hook input priority -10; policy accept; }}\n'
             + ''.join(f'add rule inet {name} ingress {rule}\n' for rule in rules)).encode()
    # Unsupported socket expression or missing cgroup: no installed rule.
    command('/usr/sbin/nft', '-c', '-f', '-', data=batch, quiet=True)

    def project():
        data = command('/usr/sbin/nft', '-a', '-s', '-y', 'list', 'table', 'inet', name, quiet=True)
        template = (rb'table inet ' + name.encode() + rb' \{ # handle ([1-9][0-9]*)\s+'
                    rb'chain ingress \{ # handle ([1-9][0-9]*)\s+'
                    rb'type filter hook input priority -10; policy accept;\s+'
                    + b''.join(re.escape(rule.encode()).replace(b'0x0', rb'(?:0|0x0{1,8})')
                               + rb' # handle ([1-9][0-9]*)\s+' for rule in rules)
                    + rb'\}\s+\}\s*')
        row = re.fullmatch(template, data)
        if row is None:
            raise Refusal(SESSION_UNKNOWN)
        return tuple(x.decode('ascii') for x in row.groups())

    try:
        command('/usr/sbin/nft', '-f', '-', data=batch, quiet=True)
        created = project()
    except (Refusal, *RETIRE_ERRORS, subprocess.TimeoutExpired) as error:
        # The atomic write might have landed, but we have no owned readback.
        raise Refusal('IN_FLIGHT') from error

    def checked():
        session_need(project() == created)
        peer_check()

    try:
        yield checked
    finally:
        try:
            # No auto-thaw/retry after a potentially partial drain. The exact
            # gate may be released after IKE stop or on a clean pre-effect veto.
            if not REMOVE_ENTERED:
                session_need(project() == created)
            if not REMOVE_ENTERED or rollback_quiescent(unit(IKE)):
                # The socket cgroup can already be gone, so nft may no longer
                # render its name. Delete the original handle, not a successor
                # table at the same pathname. DIRECT and other host writers
                # must be serialized as for ordinary Remove.
                command('/usr/sbin/nft', 'delete', 'table', 'inet', 'handle', created[0], quiet=True)
                session_need(retire_ike_gate_absent(name))
        except (Refusal, *RETIRE_ERRORS, subprocess.TimeoutExpired) as error:
            raise Refusal('IN_FLIGHT') from error


@contextlib.contextmanager
def retire_admission(group, original):
    # cgroup v2 pids.max=0 does not suspend or kill existing tasks. Already
    # charged forks must be visible/accounted in pids.current before the
    # fenced sample is admitted. No network path or other unit is changed.
    session_need(retire_group_same(group) and retire_pids_input(group) == original)

    def checked(tasks):
        session_need(retire_group_same(group) and session_read(group, 'pids.max', 32) == b'0\n'
                     and session_read(group, 'pids.current', 32) == f'{tasks}\n'.encode())

    complete = False
    try:
        retire_write_pids(group, b'0\n')
        yield checked
        complete = True
    finally:
        if complete or not REMOVE_ENTERED:
            try:
                try:
                    same = retire_group_same(group)
                except FileNotFoundError:
                    # systemd normally removes the original empty cgroup.
                    session_need(complete and rollback_quiescent(unit(XL)))
                else:
                    session_need(same)
                    if complete:
                        session_need(rollback_quiescent(unit(XL)))
                        checked(0)
                    value = session_read(group, 'pids.max', 32)
                    session_need(value in (b'0\n', original))
                    if value != original:
                        retire_write_pids(group, original)
                    session_need(retire_group_same(group) and retire_pids_input(group) == original)
            except (Refusal, *RETIRE_ERRORS) as error:
                raise Refusal('IN_FLIGHT') from error


@contextlib.contextmanager
def retire_active_view(request, state):
    session_need(os.uname().machine == 'x86_64' and hasattr(signal, 'pidfd_send_signal'))
    # Do not autoload the generic-netlink L2TP provider in a read-only preview.
    session_need('l2tp_netlink' in live_modules(SESSION_UNKNOWN))
    backup = state['chap_backup']
    xl, ike = (state['units'][n] for n in (XL, IKE))
    session_need(working(xl) and working(ike) and not state['ike_sockets']
                 and ike['ControlGroup'] == RETIRE_IKE_GROUP and retire_ike_gate_absent(retire_ike_gate(request)))
    owner = session_owner(request)
    session_need((owner[1], str(owner[2])) == (xl['InvocationID'], xl['MainPID']))
    _, _, rows = owned_chap(state['current']['chap'], backup, state['chap_expected'])
    users = {login.decode(): line.rstrip(b'\n').rsplit(b' ', 1)[1].decode() for login, line in rows.items()}
    # Reuse the stock pppd process/PPPoX/netdev watcher and TDB join from Disable.
    with owned_ppp_view(owner, retirement=True) as (ppp, held, watch, group, advance), \
            retire_vici(ike, held) as (charon, list_sas, terminate, peer_check):
        limit = retire_pids_input(group)

        def ike_snapshot():
            sas = list_sas()
            inventory = ipsec_status_inventory(command('/usr/sbin/ipsec', 'statusall', quiet=True), joined=True)
            stroke = sorted((sa[1], sa[2:4], (sa[4], sa[5], sa[6], sa[7], sa[8] is not None)) for sa in sas)
            session_need(inventory == stroke)  # No foreign config, negotiating IKE or extra CHILD.
            return retire_xfrm(sas)

        def ppp_snapshot(fence):
            def capacity():
                current = session_read(group, 'pids.current', 32)
                session_need(re.fullmatch(rb'[1-9][0-9]?\n', current) and int(current) <= 1 + RETIRE_MAX_CLIENTS)
                if fence:
                    fence(int(current))
                else:
                    session_need(retire_group_same(group) and retire_pids_input(group) == limit)
                return int(current)

            n = capacity()
            start, rows = ppp()
            rows = sorted(rows)
            logins = revoke_peer_logins(rows, users)
            for values in ([r[2] for r in rows], [r[3] for r in rows], [r[6] for r in rows], list(logins.values())):
                session_need(len(set(values)) == len(rows))
            retire_ppp_links(sorted(row[6] for row in rows))
            session_need(n == capacity() == 1 + len(rows))
            return start, tuple((row, logins[row[3]]) for row in rows)

        def l2tp_snapshot(native, allowed=None):
            live = {}
            for (key, _, _, pid, *_), _ in native[1]:
                ids = key[0], key[2]
                session_need(ids not in live)  # Never share a transport tunnel.
                live[ids] = pid
            tunnels = retire_l2tp_endpoints()
            session_need(live.keys() <= tunnels.keys())
            if allowed is None:
                session_need(live.keys() == tunnels.keys())
            else:
                session_need(all(allowed.get(ids) == peer for ids, peer in tunnels.items()))
            return tunnels, retire_l2tp_sockets(xl['MainPID'], tunnels, live)

        def witnessed():
            peer_check()
            require_census_machine(request['machineId'])
            watch()

        def sample(fence=None, *, remove_intent=None):
            def read_join():
                native = ppp_snapshot(fence)
                session_need(native[1])
                tunnels, sockets = l2tp_snapshot(native)
                generation = ike_snapshot()
                session_need(sorted(tunnels.values()) == [sa[0] for sa, _ in generation])
                return native, tuple(sorted(tunnels.items())), sockets, generation

            snapshot = read_join()
            session_need(owner == session_owner(request, remove_intent=remove_intent)
                         and observe_removal(request, active=True, remove_intent=remove_intent)['baseline'] == state['baseline'])
            session_need(snapshot == read_join())
            witnessed()
            return snapshot

        def token(snapshot):
            return digest(encode(['retirement-active-v2', state['baseline'], owner[:6], charon, limit.decode(),
                                  session_generation(os.fstat(group)), snapshot]))

        def disconnect(snapshot, fence, ike_fence):
            native, tunnels, (listener, sockets), generation = snapshot
            start, cohort = native
            live, sas = list(cohort), list(generation)
            tunnels, sockets = dict(tunnels), dict(sockets)

            def survivors():
                ike_fence()
                expected = start, tuple(live)
                session_need(ppp_snapshot(fence) == expected)
                observed, (bound, connected) = l2tp_snapshot(expected, tunnels)
                session_need(bound == listener)
                connected = dict(connected)
                for (key, *_), _ in live:
                    ids = key[0], key[2]
                    endpoints = tuple(a + ':1701' for a in tunnels[ids])
                    session_need(observed[ids] == tunnels[ids] and connected[endpoints] == sockets[endpoints])
                session_need(ike_snapshot() == tuple(sas))
                ike_fence()
                witnessed()

            # After each acknowledged effect, only the exact prior set minus
            # that identity is admissible. Do not chase arrivals or rekeys.
            survivors()
            for client in cohort:
                pid = client[0][3]
                pfd = held(pid)
                watch()
                signal.pidfd_send_signal(pfd, signal.SIGTERM)
                wait_ppp_exit(pfd)
                advance(pid)
                live.remove(client)
                survivors()
            for sa in generation:
                watch()
                terminate(sa[0][1])
                sas.remove(sa)
                survivors()
            return survivors

        yield group, limit, sample, token, disconnect, peer_check


def removal_idle(request, rows, units):
    try:
        removal_vpn_runtime(rows, units)
    except Refusal as error:
        # Classify a proven managed SA without accepting anything that the
        # original Remove guard refused. Foreign/unknown remain refusals.
        if str(error) != 'IN_FLIGHT':
            ipsec = census_observation(ipsec_session_sample, request)
            if ipsec and ipsec[0] > 0:
                raise Refusal('REMOVE_IPSEC_BUSY') from None
        raise


def census_observation(probe, request):
    try:
        return probe(request)
    except Refusal as error:
        if str(error) in ('IN_FLIGHT', 'IDENTITY', RUNTIME_REATTEST_REQUIRED):
            raise
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        pass  # Unreadable or unsupported, never a count of zero.
    return None


def relay_session_census(request, quiescent_baseline=None):
    global DEADLINE
    outer_deadline = DEADLINE
    DEADLINE = min(outer_deadline, time.monotonic() + 7)
    try:
        ipsec = census_observation(ipsec_session_sample, request)
        ppp = census_observation(session_census, {k: v for k, v in request.items()
                                                 if k not in ('action', 'baseline', 'expectedCensus')})
        if ipsec is not None and ipsec != census_observation(ipsec_session_sample, request):
            ipsec = None
        if ppp and quiescent_baseline is not None:
            session_need(ppp['census'] == quiescent_session_token(quiescent_baseline))
        session_need(ppp is not None or ipsec is not None)
        if time.monotonic() >= DEADLINE:
            raise subprocess.TimeoutExpired([], 0)
        return {'activeSessions': ppp['activeSessions'] if ppp else None,
                'activeIpsec': ipsec[0] if ipsec else None,
                'census': digest(encode(['vpn-census-v1', ppp['census'], ipsec[1]])) if ppp and ipsec else None}
    finally:
        DEADLINE = outer_deadline


def collect_session_census(request):
    if rollback_quiescent(unit(XL)):
        snapshot = quiescent_session_sample(request)
        session_need(quiescent_session_sample(request) == snapshot)
        if time.monotonic() >= DEADLINE:
            raise subprocess.TimeoutExpired([], 0)
        return {'activeSessions': 0, 'census': quiescent_session_token(snapshot[0])}
    libc = ctypes.CDLL(None, use_errno=True)
    owner = session_owner(request)
    group_path = '/sys/fs/cgroup' + SESSION_GROUP
    with directory('/proc') as proc, directory(group_path) as group, contextlib.ExitStack() as stack:
        session_fs(libc, proc, 0x9fa0)  # PROC_SUPER_MAGIC
        session_fs(libc, group, 0x63677270)  # CGROUP2_SUPER_MAGIC
        route = stack.enter_context(socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 0))
        route.bind((0, 1 | 16))  # RTMGRP_LINK | RTMGRP_IPV4_IFADDR; overflow also refuses.
        poll = select.poll()
        poll.register(route, select.POLLIN)
        pids = {}

        def held(pid):
            if pid not in pids:
                fd = os.pidfd_open(pid)
                stack.callback(os.close, fd)
                poll.register(fd, select.POLLIN)
                pids[pid] = fd
            return pids[pid]

        def watch():
            session_need(not poll.poll(0) and time.monotonic() < DEADLINE)

        sample = session_sample(libc, proc, group, owner, held, watch)
        session_need(owner == session_owner(request))
        session_need(sample == session_sample(libc, proc, group, owner, held, watch)
                     and session_generation(os.fstat(group)) == session_generation(os.lstat(group_path)))
        watch()
    session_need(time.monotonic() < DEADLINE)
    # Include the authenticated managed rows, not the surrounding file/inode.
    return {'activeSessions': len(sample[1]), 'census': digest(encode([
        'ppp-census-v2', request['nodeId'], request['backupId'], owner[:4], owner[5], sample[0],
        [row[3:] for row in sample[1]]]))}


@contextlib.contextmanager
def retirement_observation():
    try:
        yield
    except Refusal as error:
        if str(error) in ('IDENTITY', 'IN_FLIGHT', RUNTIME_REATTEST_REQUIRED) or REMOVE_ENTERED:
            raise
        raise Refusal(RETIRE_CHANGED) from None
    except RETIRE_ERRORS:
        if REMOVE_ENTERED:
            raise
        raise Refusal(RETIRE_CHANGED) from None


def retirement_prepare_or_remove(request):
    active = request.get('drain', False)
    prepare = request['action'] == 'prepare-remove'
    with retirement_observation():
        state = observe_removal(request, active=True) if active else observe_removal(request)
        session_need(retire_ike_gate_absent(retire_ike_gate(request)))
        if not prepare:
            session_need(state['baseline'] == request['baseline'])
        if active:
            with retire_active_view(request, state) as (group, limit, sample, token, disconnect, peer_check):
                session_need(token(sample()) == request['expectedCensus'])
                if not prepare:
                    with retire_ike_admission(retire_ike_gate(request), peer_check) as ike_fence, retire_admission(group, limit) as fence:
                        rechecked = None

                        def check():
                            nonlocal rechecked
                            ike_fence()
                            rechecked = sample(fence)
                            session_need(token(rechecked) == request['expectedCensus'])
                            ike_fence()

                        drained = None

                        def finish(intent_record):
                            nonlocal drained
                            # Intent publication/fsync is itself a race window.
                            # The held proof must still match before signalling;
                            # reread ownership against our own intent rather
                            # than skipping the install/CHAP proof. Any
                            # failure here retains the published intent.
                            ike_fence()
                            session_need(rechecked == sample(fence, remove_intent=intent_record))
                            ike_fence()
                            drained = disconnect(rechecked, fence, ike_fence)

                        def before_xl_stop(tasks):
                            if drained is None or tasks != 1:
                                raise Refusal('IN_FLIGHT')
                            drained()

                        def before_ike_stop():
                            session_need(not retire_l2tp_endpoints() and all(row[0] != 1701 for row in retire_udp_rows()))
                            ike_fence()

                        remove_installation(request, state, drain=(check, finish, before_xl_stop, before_ike_stop))
        elif prepare:
            census = relay_session_census(request, state['baseline'] if rollback_quiescent(state['units'][XL]) else None)
            session_need(census['activeSessions'] == census['activeIpsec'] == 0 and census['census'] == request['expectedCensus'])
        else:
            remove_installation(request, state)
    if prepare:
        validate_profiles(state['profiles'])
        return {'ok': True, 'backupId': request['backupId'], 'machineId': request['machineId'], 'baseline': state['baseline']}
    return {'ok': True, 'backupId': request['backupId'], 'removed': True}


def read_session_count(request):
    keys = {'action', 'machineId', 'nodeId', 'backupId', 'network'}
    session_need(keys <= set(request) <= keys | {'transit', 'currentUsers'}
                 and ('transit' not in request or type(request['transit']) is list)
                 and re.fullmatch(r'[a-f0-9]{32}', request['machineId']) and re.fullmatch(r'[a-f0-9]{24}', request['nodeId'])
                 and re.fullmatch(r'[a-f0-9]{32}', request['backupId']))
    routing(request['network'])
    with directory(SYSTEM) as lock:
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        require_census_machine(request['machineId'])
        if request['action'] == 'retirement-count':
            # Try the joined positive shape first. An independently reported
            # pair of nonzero counts is never a positive retirement receipt.
            try:
                with retirement_observation():
                    state = observe_removal(request, active=True)
                    with retire_active_view(request, state) as (_, _, sample, token, _, _):
                        snapshot = sample()
                        count = len(snapshot[0][1])
                        return {'activeSessions': count, 'activeIpsec': count, 'census': token(snapshot), 'activeClients': count}
            except Refusal as error:
                if str(error) != RETIRE_CHANGED:
                    raise
        census = relay_session_census(request)
        require_census_machine(request['machineId'])
        if request['action'] == 'retirement-count':
            census['activeClients'] = 0 if census['activeSessions'] == census['activeIpsec'] == 0 else None
        return census


def install_lock_identity(lock_fd):
    st = os.fstat(lock_fd)
    lock_id = [st.st_dev, st.st_ino]
    with directory(SYSTEM) as current:
        live = os.fstat(current)
        need(lock_id == [live.st_dev, live.st_ino], 'BASELINE_CHANGED')
    return lock_id


class PackageRunner:
    def __init__(self):
        self.remaining = PACKAGE_MAX_COMMANDS
        self.entered = False
        self.failed = False
        self.update_dispatched = False
        self.update_settled = False
        self.apt_dispatched = False
        self.apt_settled = False
        self.check_profile = lambda: None
        self.emit_progress = False

    def __call__(self, argv: tuple[str, ...], timeout: int) -> tuple[int, bytes, bytes]:
        try:
            need(not self.failed and self.remaining > 0, 'IN_FLIGHT')
            # Only bundled guard code supplies argv. A closed executable set,
            # empty stdin and fixed environment keep this from being a shell seam.
            need(type(argv) is tuple and 1 < len(argv) <= 128 and all(
                type(arg) is str and 0 < len(arg) <= 4096 and '\0' not in arg for arg in argv)
                 and type(timeout) is int and timeout > 0, 'IN_FLIGHT')
            end = min(DEADLINE, time.monotonic() + timeout)
            already_updated = self.update_dispatched
            already_dispatched = self.apt_dispatched
            read_only = self.admit(argv)
            self.remaining -= 1
            apt_install = not already_dispatched and self.apt_dispatched
            if apt_install or (not already_updated and self.update_dispatched):
                self.check_profile()
            status = bounded_status(argv, end, PACKAGE_MAX_OUTPUT, may_write=not read_only,
                                    **({'progress': AptProgress()} if apt_install and self.emit_progress else {}))
            need(time.monotonic() < end and type(status[0]) is int and status[0] >= 0, 'IN_FLIGHT')
            if not already_updated and self.update_dispatched:
                # Like the guard's strict update check, reject warnings even on zero.
                self.update_settled = status[0] == 0 and status[2] == b''
            if not already_dispatched and self.apt_dispatched:
                self.apt_settled = status[0] == 0
            return status
        except Exception:
            # An ordinary nonzero status is returned to the guard and may
            # permit checked cleanup. A timeout, signal or broken status
            # channel must never be treated as a settled package command.
            self.failed = True
            raise subprocess.TimeoutExpired((), 0) from None

    def admit(self, argv):
        binary, *args = argv
        if binary == '/usr/bin/env':
            # The guard gives only this sandboxed APT prefix, with its own
            # sealed configuration descriptor. Do not forward arbitrary env.
            need(len(argv) >= 9 and argv[:6] == ('/usr/bin/env', '-i', 'PATH=/usr/sbin:/usr/bin:/sbin:/bin',
                 'LC_ALL=C', 'DEBIAN_FRONTEND=noninteractive', 'UCF_FORCE_CONFFOLD=1') and
                 re.fullmatch(rf'APT_CONFIG=/proc/{os.getpid()}/fd/[0-9]{{1,10}}', argv[6]), 'IN_FLIGHT')
            binary, verb, *args = argv[7:]
            spec = r'[a-z0-9][a-z0-9+.-]+(?:=[0-9][A-Za-z0-9.+:~\-]*)?'
            if binary == '/usr/bin/apt-cache' and verb == 'show':
                need(len(args) == 1 and re.fullmatch(spec, args[0]), 'IN_FLIGHT')
                return True
            if binary == '/usr/bin/apt-get' and verb == '-s' and args == ['check']:
                return True
            if binary == '/usr/bin/apt-get' and verb == '--error-on=any' and args == ['update']:
                need(self.entered and not self.update_dispatched and not self.apt_dispatched, 'IN_FLIGHT')
                self.update_dispatched = True
                return False
            need(binary == '/usr/bin/apt-get' and len(args) > 5 and
                 args[:5] == ['--no-install-recommends', '--no-install-suggests', '--no-remove', '--no-upgrade', 'install']
                 and all(re.fullmatch(spec, arg) for arg in args[5:]), 'IN_FLIGHT')
            if verb == '-s':
                return True
            need(verb == '-y' and self.entered and not self.apt_dispatched
                 and (not self.update_dispatched or self.update_settled), 'IN_FLIGHT')
            self.apt_dispatched = True
            return False
        if binary == '/usr/bin/systemctl':
            need(argv[1:5] == ('--system', '--no-pager', '--no-ask-password', '--full') and len(argv) >= 6,
                 'IN_FLIGHT')
            if argv[5] in ('show', 'list-jobs'):
                return True
            need(self.entered and argv[5:] == ('daemon-reload',), 'IN_FLIGHT')
            return False

        need((binary == '/usr/bin/dpkg' and len(args) == 1 and args[0] in (
              '--print-architecture', '--print-foreign-architectures', '--audit')) or
             (binary == '/usr/bin/dpkg-query' and args[0] == '-W') or
             (binary == '/usr/bin/ps' and args == ['-e', '-o', 'pid=,comm=']),
             'IN_FLIGHT')
        return True


def package_entry_exists(name):
    try:
        with directory(VAULT, private=True) as fd:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def package_no_pending():
    need(not package_entry_exists(PACKAGE_PENDING), 'IN_FLIGHT')


def package_scope(machine, fd):
    machine_id = require_machine(machine)
    boot_id = boot()
    need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot_id), PACKAGE_AUTOSTART_UNSAFE)
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return {'machineId': machine_id, 'boot': boot_id, 'installLock': install_lock_identity(fd)}


def package_diagnostic(error):
    # Only the bundled guard's exact domain checks qualify. A cleanup note,
    # even on an otherwise known refusal, makes the diagnostic ambiguous.
    if getattr(error, '__notes__', None) or len(error.args) != 1 or type(error.args[0]) is not str:
        return None
    return {
        'PACKAGE_SOURCES_CONFIG': 'PACKAGE_SOURCES_UNSUPPORTED',
        'PACKAGE_APT_UPDATE_REJECTED': 'PACKAGE_INDEXES_UNVERIFIED',
        'PACKAGE_APT_INDEXES': 'PACKAGE_INDEXES_UNVERIFIED',
        'PACKAGE_APT_PLAN': 'PACKAGE_APT_PLAN',
        'PACKAGE_UNIT_OWNER_FOREIGN': 'PACKAGE_SERVICES_UNSAFE',
        'PACKAGE_UNIT_ACTIVE': 'PACKAGE_SERVICES_UNSAFE',
        'PACKAGE_UNIT_ENABLED': 'PACKAGE_SERVICES_UNSAFE',
        'PACKAGE_SYSV_ENABLED': 'PACKAGE_SERVICES_UNSAFE',
    }.get(error.args[0])


def package_observation(guard, machine, fd, run):
    scope = package_scope(machine, fd)
    try:
        plan = guard['observe'](stock_runtime_root(), run)
    except guard['Refusal'] as error:
        need(not run.failed, 'IN_FLIGHT')
        diagnostic = package_diagnostic(error)
        if diagnostic is not None:
            try:
                need(package_scope(machine, fd) == scope, 'IN_FLIGHT')
            except Exception:
                raise Refusal('IN_FLIGHT') from None
            raise PackageDiagnostic(diagnostic) from None
        raise Refusal(PACKAGE_AUTOSTART_UNSAFE) from None
    need(not run.failed, 'IN_FLIGHT')
    need(type(plan) is dict and type(plan.get('missing')) is list and bool(plan['missing']), PACKAGE_AUTOSTART_UNSAFE)
    need(package_scope(machine, fd) == scope, 'BASELINE_CHANGED')
    commit = encode({'version': 'direct-package-preparation-v1', 'scope': scope, 'plan': plan})
    need(len(commit) <= PACKAGE_MAX_OUTPUT and time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return plan, scope, digest(commit)


def package_preflight(machine):
    guard = globals().get('C3_PACKAGE_GUARD')
    need(guard is not None, PACKAGE_AUTOSTART_UNSAFE)
    with directory(SYSTEM) as fd:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        require_machine(machine)
        package_no_pending()
        foreign_no_pending()
        try:
            fresh_install_conflicts(machine, fd)
        except FreshInstallConflict as error:
            if str(error) == FOREIGN_CONFIG:
                # Package preparation may autostart VPN units and cannot be
                # combined with cleanup. Keep runtime vetoes unchanged.
                raise Refusal(PACKAGE_AUTOSTART_UNSAFE) from None
            raise
        check_package_observer_policy()
        _, _, commit = package_observation(guard, machine, fd, PackageRunner())
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return {'machineId': machine, 'packagePreparation': commit}


def applied_main_matches(machine, expected):
    # Join the exact Apply bytes to the service actually running the fixed
    # MAIN path. No package, nft or module observer is needed for this read.
    require_machine(machine)
    try:
        generation = remove_generation(MAIN)
        main = read(MAIN, diagnose_main_mode=True, diagnose_profile_owner=True)
        need(generation is not None and main is not None and digest(raw(main)) == expected, 'BASELINE_CHANGED')
        no_jobs((X,))
        info = unit(X)
        pid = xray_argv(info)
        current = unit(X)
        need(pid == xray_argv(current) and info['InvocationID'] == current['InvocationID']
             and read(MAIN) == main and generation == remove_generation(MAIN),
             'BASELINE_CHANGED')
        no_jobs((X,))
        need(time.monotonic() < DEADLINE, 'BASELINE_CHANGED')
    except Refusal as error:
        if str(error) in (XRAY_CONFIG_WRITABLE, 'XRAY_PROFILE_OWNER_UNSUPPORTED', XRAY_DROPIN_UNSUPPORTED):
            raise
        return False
    except OSError:
        return False
    require_machine(machine)
    return True


def prepare_packages(request):
    keys = {'action', 'machineId', 'backupId', 'packagePreparation', 'appliedMain'}
    need(keys <= set(request) <= keys | {'progress'} and request.get('progress', True) is True and all(
        type(request[key]) is str and re.fullmatch(pattern, request[key])
        for key, pattern in (('machineId', r'[a-f0-9]{32}'), ('backupId', r'[a-f0-9]{32}'),
                             ('packagePreparation', r'[a-f0-9]{64}'), ('appliedMain', r'[a-f0-9]{64}'))), 'CANDIDATE_INVALID')
    guard = globals().get('C3_PACKAGE_GUARD')
    if guard is None:
        raise Refusal(PACKAGE_AUTOSTART_UNSAFE)
    machine, token = request['machineId'], request['backupId']
    receipt_name = 'packages-' + token + '.json'
    receipt_path, pending_path = VAULT + '/' + receipt_name, VAULT + '/' + PACKAGE_PENDING
    journaling = refused = False
    diagnostic = None
    try:
        with directory(SYSTEM) as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require_machine(machine)
            package_no_pending()
            foreign_no_pending()
            need(not package_entry_exists(receipt_name) and not package_entry_exists(token), 'BASELINE_CHANGED')
            try:
                require_runtime_packages(PACKAGE_AUTOSTART_UNSAFE)
            except Refusal as error:
                if str(error) != PACKAGE_AUTOSTART_UNSAFE:
                    raise
            else:
                raise Refusal('BASELINE_CHANGED')

            def check_profile():
                need(applied_main_matches(machine, request['appliedMain']), 'BASELINE_CHANGED')

            check_profile()
            fresh_install_conflicts(machine, fd)
            run = PackageRunner()
            run.check_profile = check_profile
            run.emit_progress = request.get('progress') is True
            plan, scope, commit = package_observation(guard, machine, fd, run)
            need(commit == request['packagePreparation'], 'BASELINE_CHANGED')
            check_package_observer_policy()
            binding = {**scope, 'backupId': token, 'packagePreparation': commit}
            intent = entry(encode({**binding, 'phase': 'preparing'}))
            journaling = True
            # Do not create VAULT/<backupId>: stock Install still owns the
            # creation and no-replace publication of that directory/manifest.
            mkdir(VAULT, 0o700, exist_ok=True)
            with directory(os.path.dirname(VAULT)) as parent:
                os.fsync(parent)
            write(receipt_path, None, intent)
            write(pending_path, None, intent)

            def recheck(receipt=intent):
                need(not run.failed and package_scope(machine, fd) == scope and
                     read(receipt_path, 1024) == receipt and read(pending_path, 1024) == intent, 'IN_FLIGHT')
                need(time.monotonic() < DEADLINE, 'IN_FLIGHT')

            def enter():
                need(not run.entered, 'IN_FLIGHT')
                recheck()
                check_profile()
                run.entered = True

            try:
                result = guard['prepare'](stock_runtime_root(), run, plan, enter)
            except guard['Refusal'] as error:
                need(not run.failed, 'IN_FLIGHT')
                diagnostic = package_diagnostic(error)
                need(not run.entered or diagnostic is not None, 'IN_FLIGHT')
                refused = not run.entered
            else:
                # Only the guard's normal post-cleanup return proves packages
                # installed, with no owned masks/policy, and services idle.
                need(run.entered and run.apt_settled and result is None, 'IN_FLIGHT')
            recheck()
            # Even an authenticated refusal after entry is only a diagnostic;
            # do not advance the operation receipt or touch the pending fence.
            if refused or diagnostic is None:
                receipt = entry(encode({**binding, 'phase': 'refused' if refused else 'ready'}))
                write(receipt_path, intent, receipt)
                recheck(receipt)
                write(pending_path, intent, None)
                package_no_pending()
        need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    except Exception:
        if journaling:
            raise Refusal('IN_FLIGHT') from None
        raise
    if diagnostic is not None:
        raise PackageDiagnostic(diagnostic, uncertain=not refused)
    if refused:
        raise Refusal(PACKAGE_AUTOSTART_UNSAFE)
    return {'ok': True, 'backupId': token, 'packagesReady': True}


def recovery_stat(path):
    parent, leaf = os.path.split(path)
    try:
        with directory(parent) as fd:
            return os.stat(leaf, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def recovery_scan(path, refused, *, private=False):
    with directory(path, private=private) as fd, os.scandir(fd) as rows:
        for count, row in enumerate(rows):
            need(count < 4096 and time.monotonic() < DEADLINE and not refused(row.name), 'IN_FLIGHT')


def recovery_package_receipt(request, scope):
    token = request['backupId']
    path = VAULT + '/packages-' + token + '.json'
    package_no_pending()
    if not package_entry_exists(os.path.basename(path)):
        need('packagePreparation' not in request, 'IN_FLIGHT')
        return None
    record = read(path, 1024)
    value = json.loads(raw(record))
    plan, phase = value['packagePreparation'], value['phase']
    need(type(plan) is str and re.fullmatch(r'[a-f0-9]{64}', plan) and
         request.get('packagePreparation', plan) == plan and phase in ('refused', 'ready') and
         record == entry(encode({**scope, 'backupId': token, 'packagePreparation': plan, 'phase': phase})), 'IN_FLIGHT')
    return value


def recovery_package_artifacts():
    guard = C3_PACKAGE_GUARD
    # The terminal receipt proves the package writer joined. Independently
    # refuse leftover containment; recovery never removes it.
    need(recovery_stat(guard['POLICY']) is None, 'IN_FLIGHT')
    mask_dir = '/var/lib/systemd/deb-systemd-helper-masked'
    for name in guard['UNITS']:
        state = recovery_stat(SYSTEM + '/' + name)
        need((state is None or not stat.S_ISLNK(state.st_mode)) and
             recovery_stat(mask_dir + '/' + name) is None, 'IN_FLIGHT')
    for path in ('/usr/sbin', SYSTEM, guard['ARCHIVE_PARENT']):
        if recovery_stat(path) is not None:
            recovery_scan(path, lambda name: name.startswith('.relay-package-'))


def recovery_cold_vpn():
    # Corroborate the no-DIRECT-write proof without NETLINK_XFRM. These
    # reads do not claim that arbitrary foreign XFRM policies are absent.
    tasks = command('/usr/bin/ps', '-ww', '-e', '-o', 'pid=', '-o', 'comm=', quiet=True)
    pids = {}
    for row in tasks.splitlines():
        match = re.fullmatch(rb'\s*([1-9][0-9]*) +([^\t]+)', row)
        need(match is not None, 'IN_FLIGHT')
        pid, name = cast(re.Match, match).groups()
        need(pid not in pids and name not in (b'-', b'?')
             and name.decode().lower() not in C3_PACKAGE_GUARD['DAEMONS'], 'IN_FLIGHT')
        pids[pid] = name
    need(pids.get(b'1') == b'systemd' and b'ps' in pids.values(), 'IN_FLIGHT')
    # A plain RTM_GETLINK dump needs no link-kind provider. Check the named
    # link type as well as the PPP name prefix: interfaces can be renamed.
    result: Any = json.loads(command('/usr/sbin/ip', '-j', '-details', 'link', 'show', quiet=True))
    need(type(result) is list, 'IN_FLIGHT')
    links = cast(list[dict[str, Any]], result)
    need(all(
        isinstance(row, dict) and type(row.get('ifname')) is str and not row['ifname'].startswith('ppp')
        and type(row.get('link_type')) is str and row['link_type'] != 'ppp'
        and isinstance(row.get('linkinfo', {}), dict)
        and row.get('linkinfo', {}).get('info_kind') not in ('xfrm', 'vti', 'vti6')
        for row in links) and any(row['ifname'] == 'lo' and row['link_type'] == 'loopback' for row in links), 'IN_FLIGHT')
    no_swan_rule()


def recovery_empty(request):
    d, token = request['network'], request['backupId']
    fixed = (NFT_DIR, DROP_DIR, SWAN_PROFILE, PPP_PATH, NETWORKD_PATH, XL_BOOT, SYSTEM + '/' + XL,
             '/etc/nftables.d/celerity-l2tp.nft', NAMES['ike'], NAMES['options'], NET)
    need(all(recovery_stat(path) is None for path in fixed), 'IN_FLIGHT')
    for path in {SYSTEM, SWAN_DIR, *(os.path.dirname(p) for p in (*NAMES.values(), BRIDGE, PPP_PATH, NETWORKD_PATH, XL_BOOT))}:
        if recovery_stat(path) is not None:
            recovery_scan(path, lambda name: name.startswith('.direct-'))
    for path in (MAIN, BRIDGE):
        record = read(path)
        need((path == BRIDGE or record is not None) and
             (record is None or not follow_relay_refs(unique_profile(record), shared=path == BRIDGE)), 'IN_FLIGHT')
    for key in ('chap', 'secrets', 'starter', 'lns'):
        record = read(NAMES[key])
        if record is None:
            continue
        data = raw(record)
        if key == 'lns':
            need(is_stock_lns(record), 'IN_FLIGHT')
        elif key == 'starter':
            need(uncomment(data) in ([], [b'config setup'], [STOCK_IKE_INCLUDE], [b'config setup', STOCK_IKE_INCLUDE]), 'IN_FLIGHT')
        else:
            need(not uncomment(data) and CHAP_BEGIN not in data and CHAP_END not in data, 'IN_FLIGHT')
    watched = (*UNITS, *C3_PACKAGE_GUARD['UNITS'])
    no_jobs(watched)
    for name in (XL, IKE, NET_UNIT):
        info = unit(name)
        need(info['LoadState'] in (('not-found',) if name == NET_UNIT else ('not-found', 'loaded'))
             and info.get('ActiveState') == 'inactive' and info.get('SubState') == 'dead'
             and info.get('MainPID') == '0' and not info.get('DropInPaths'), 'IN_FLIGHT')
    missing = missing_network_observers()
    # This exception is only for the unentered Install branch. Without socket
    # or nft observers there is no independent proof here; never autoload.
    need(not missing or missing == ['xfrm_user'], 'IN_FLIGHT')
    need(not any(row[2] in (500, 4500, 1701, d['tproxyPort']) for row in sock_rows())
         and network_projection(d, token) == {'nft': None, 'rule': False, 'route': False}, 'IN_FLIGHT')
    if missing:
        recovery_cold_vpn()
    else:
        need(vpn_empty(), 'IN_FLIGHT')
    no_jobs(watched)


def recovery_manifest(request, scope, *, networkd_preparing=False):
    path, record, backup = read_manifest(request['backupId'])
    keys = {'phase', 'backupId', 'machineId', 'network', 'before', 'after'}
    need(type(backup) is dict and keys <= backup.keys(), 'IN_FLIGHT')
    phase, before, after = (backup[k] for k in ('phase', 'before', 'after'))
    # A legacy preimage missing the original boot cannot be rebound to this one.
    need(type(before) is dict and before.get('boot') == scope['boot'] and type(after) is dict, 'IN_FLIGHT')
    baseline_keys = {'boot', 'installLock', 'pppModules', 'files', 'units', 'bridge', 'sockets',
                     'globalFiles', 'installBoot', 'ikeSockets', 'swanInputs'}
    unit_keys = set(INSTALL_UNIT_FIELDS)
    account_keys = set(XRAY_ACCOUNT_FIELDS)
    need(set(backup) <= keys | {'runtime', 'nativePrepared', 'bootEnrollment', 'swanStart', 'swanGeneration',
                                      'preparedSockets', 'modulePersistence', 'foreignJournal'}
         and ('foreignJournal' in backup) == ('foreignCleanup' in before)
         and record == entry(encode(backup)) and backup['backupId'] == request['backupId']
         and backup['machineId'] == scope['machineId'] and encode(backup['network']) == encode(request['network'])
         and baseline_keys <= set(before) <= baseline_keys | {'transit', 'nativePreparation', 'emptyBridgeGeneration', 'foreignCleanup'}
         and before['installLock'] == scope['installLock']
         and type(before['installBoot']) is bool and type(before['ikeSockets']) is list
         and ((type(before['sockets']) is list and 'preparedSockets' not in backup)
              or (before['sockets'] is None and type(backup.get('preparedSockets')) is list
                  and bool(backup['preparedSockets']) and any(name in before['pppModules'].get('missing', ())
                                                            for name in SOCKET_OBSERVERS)))
         and set(before['units']) == set(UNITS)
         and all(set(info) == unit_keys or (name in (X, B) and unit_keys <= set(info) <= unit_keys | account_keys
                                           and all(type(info[k]) is str for k in account_keys & info.keys()))
                 for name, info in before['units'].items())
         and set(before['globalFiles']) == {'/etc/ppp/options', SWAN_CONF, XL_DEFAULT}
         and set(before['files']) == set(NAMES) | {'swan'} and before['files']['swan'] is None
         and set(after) - {'bridge'} == set(NAMES) | {'swan'}
         and all(type(item) is dict and set(item) in ({'data', 'mode', 'gid'}, {'data', 'mode', 'gid', 'uid'})
                 and isinstance(item['data'], str) and re.fullmatch(r'[a-f0-9]{64}', item['data'])
                 for item in after.values()), 'IN_FLIGHT')
    need(phase in ('installed', 'applying', 'rolled-back')
         or phase == 'preparing-native' and networkd_preparing and 'foreignJournal' not in backup
         or phase in ('cleaning-foreign', 'projected-rollback', 'rolling-back') and 'foreignJournal' in backup, 'IN_FLIGHT')
    # The legacy applying manifest precedes all native effects. The flock
    # alone doesn't join an orphaned systemctl client. The stock swanStart
    # receipt is written *after* the last native writer returns.
    if phase == 'installed' or phase == 'applying' and (
            backup.get('foreignJournal', {}).get('installSettled') is not True or 'swanStart' in backup):
        started = backup.get('swanStart')
        need(type(started) is list and len(started) == len(SWAN_START_UNITS)
             and all(isinstance(birth, str) and re.fullmatch(r'[a-f0-9]{32}', birth) and int(birth, 16) for birth in started)
             and len(set(started)) == len(started), 'IN_FLIGHT')
        # swanStart follows all file writes; a mixed set now means drift, not
        # an earlier stock applying transition that recovery may adopt.
        main = load_after(backup, require_all=True)['main'] if phase == 'applying' else read(MAIN)
        need(after_match(main, after['main']), 'IN_FLIGHT')
        tag = 'relay-l2tp-' + request['nodeId']
        need([row.get('tag') for row in unique_profile(main)['inbounds'] if
              str(row.get('tag', '')).startswith('relay-l2tp-')] == [tag], 'IN_FLIGHT')
    return path, record, backup


def recovery_package_quiescence(request, scope):
    package = recovery_package_receipt(request, scope)
    recovery_package_artifacts()
    recovery_scan(VAULT, lambda name: name.startswith('.direct-'), private=True)
    return package


def recover_networkd_prelude(d, token, path, record, backup):
    marker_path, expected, preparing = networkd_prelude(path, backup)
    live = read(marker_path, 1024)
    need(live == expected and 'foreignJournal' not in backup and 'swanStart' not in backup
         and 'swanGeneration' not in backup and 'bootEnrollment' not in backup
         and backup['phase'] in ('preparing-native', 'rolled-back'), 'IN_FLIGHT')
    foreign_no_pending()
    owner = module_boot_owner(backup)
    if backup['phase'] == 'preparing-native':
        need(record == preparing, 'IN_FLIGHT')
        sync_rollback_receipt(path, record)
        release_networkd_protection(token, networkd_protection_owner(token))
        verify_rollback(d, token, backup)
        if owner is not None and read(PPP_PATH, 4096) != owner[0]:
            release_module_boot(owner)
        backup['phase'] = 'rolled-back'
        terminal = entry(encode(backup))
        write(path, record, terminal)
    else:
        verify_rollback(d, token, backup)
        terminal = record
    if owner is not None:
        need(read(PPP_PATH, 4096) == owner[0], 'IN_FLIGHT')
        with directory(PPP_DIRS[0]) as fd:
            os.fsync(fd)
    sync_rollback_receipt(path, terminal)
    write(marker_path, live, None)


def reconcile_install(request):
    keys = {'action', 'machineId', 'nodeId', 'backupId', 'network', 'challenge'}
    need(keys <= set(request) <= keys | {'packagePreparation'} and all(
        type(request[k]) is str and re.fullmatch(r'[a-f0-9]{%d}' % length, request[k])
        for k, length in (('machineId', 32), ('backupId', 32), ('nodeId', 24), ('challenge', 32))) and
        ('packagePreparation' not in request or re.fullmatch(r'[a-f0-9]{64}', request['packagePreparation'])), 'IN_FLIGHT')
    token, machine, node = (request[k] for k in ('backupId', 'machineId', 'nodeId'))
    d = request['network']
    need(type(d) is dict and set(d) == {'clientCidr', 'tproxyPort', 'fwmark', 'routeTable'}, 'IN_FLIGHT')
    routing(d)
    token_dir = VAULT + '/' + token
    with directory(SYSTEM) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        scope = package_scope(machine, fd)
        package = recovery_package_quiescence(request, scope)
        token_exists = package_entry_exists(token)
        if not token_exists or recovery_stat(manifest_path(token)) is None:
            foreign_no_pending()
            need(package is not None, 'IN_FLIGHT')
            marker_path = token_dir + '/' + INSTALL_ABSENT
            fence = entry(encode({**scope, 'backupId': token, 'nodeId': node, 'network': d, 'package': package}))
            if token_exists:
                recovery_scan(token_dir, lambda name: name != INSTALL_ABSENT, private=True)
                need(read(marker_path, 2048) == fence, 'IN_FLIGHT')
            # Under the writer flock, a terminal package receipt plus ENOENT
            # for the exact token (or our exact sole tombstone) proves that
            # stock Install never reached its durable backup / first effect.
            # A journal-less partial directory is NOT an empty preimage.
            recovery_empty(request)
            if not token_exists:
                # Old Install exclusively creates this same directory before its
                # first physical effect. A sidecar alone would not fence it.
                mkdir(token_dir, 0o700)
                write(marker_path, None, fence)
            with directory(VAULT, private=True) as vault, directory(token_dir, private=True) as held:
                os.fsync(held)
                os.fsync(vault)
            recovery_scan(token_dir, lambda name: name != INSTALL_ABSENT, private=True)
            need(read(marker_path, 2048) == fence, 'IN_FLIGHT')
            result = 'absent'
        else:
            require_network_observers()  # A manifest requires full rollback/readback proof.
            need(package is None or package['phase'] == 'ready', 'IN_FLIGHT')
            recovery_scan(token_dir, lambda name: name not in ('manifest.json', NETWORKD_PRELUDE), private=True)
            prelude = recovery_stat(token_dir + '/' + NETWORKD_PRELUDE) is not None
            path, record, backup = (recovery_manifest(request, scope, networkd_preparing=True) if prelude
                                    else recovery_manifest(request, scope))
            if prelude:
                recover_networkd_prelude(d, token, path, record, backup)
            elif 'foreignJournal' in backup:
                cleanup_rollback(request, path, record, backup, fd)
            elif backup['phase'] == 'rolled-back':
                foreign_no_pending()
                verify_rollback(d, token, backup)
                owner = module_boot_owner(backup)
                need(owner is None or read(PPP_PATH, 4096) == owner[0], 'IN_FLIGHT')
            else:
                foreign_no_pending()
                rollback(request, path, record, backup)
            terminal = entry(encode(backup))
            need(backup['phase'] == 'rolled-back' and read(path, 2 * MAX_FILE) == terminal, 'IN_FLIGHT')
            if not prelude and 'foreignJournal' not in backup:
                sync_rollback_receipt(path, terminal)
            result = 'rolled_back'
        need(package_scope(machine, fd) == scope and recovery_package_receipt(request, scope) == package, 'IN_FLIGHT')
    need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    return {'nodeId': node, 'backupId': token, 'machineId': machine, 'challenge': request['challenge'], 'result': result}


def observe_install(machine, network, transit, lock_fd, *, diagnose_profile_owner=False, edits=None):
    lock_id = install_lock_identity(lock_fd)
    networkd_protection_check(fresh=True)
    projection = cleanup_view(edits) if edits else {}
    if edits is None:
        fresh_install_conflicts(machine, lock_fd, network['fwmark'], detailed=True)
    modules = observe_ppp_preparation(**({'drop_legacy': True} if LEGACY_MODULES in projection else {}))
    deferred = tuple(name for name in modules['missing'] if name in OBSERVERS)
    before = observe(machine, network, transit, diagnose_profile_owner=diagnose_profile_owner,
                     **({'deferred': deferred} if deferred else {}), **({'projection': projection} if projection else {}))
    need(install_lock_identity(lock_fd) == lock_id, 'BASELINE_CHANGED')
    return {**before, 'pppModules': modules, 'installLock': lock_id}


def cleanup_observe(request, d, transit, fd, *, diagnose_profile_owner=False):
    machine = request['machineId']
    cleanup = request.get('foreignCleanup')
    edits = (fresh_install_conflicts(machine, fd, d['fwmark'], cleanup=cleanup, detailed=True)
             if cleanup is not None else None)
    before = observe_install(machine, d, transit, fd, **({'diagnose_profile_owner': True} if diagnose_profile_owner else {}),
                             **({'edits': edits} if edits else {}))
    if edits:
        # Do not project a pending native service activation or absent observer.
        need('nativePreparation' not in before and not set(before['pppModules']['missing']).intersection(OBSERVERS)
             and before['sockets'] is not None, 'PREREQUISITE')
        before['foreignCleanup'] = cleanup
    return before, edits


def dispatch(request: dict[str, Any]):
    global STAGE, NO_INSTALL_WRITES, CLEANUP_ENTERED
    need(os.geteuid() == 0 and type(request) is dict, 'PREREQUISITE')
    action = request['action']
    NO_INSTALL_WRITES = action == 'install'
    CLEANUP_ENTERED = False
    if action == 'reattest-main':
        return reattest_main(request)
    if action == RULE_REPAIR:
        return repair_missing_rule(request)
    if action in ORDINARY_RECOVERY_ACTIONS:
        return ordinary_recovery_wire(request)
    if action == SCOPED_AUTHORITY_READ:
        return observe_ordinary_scoped_authority(request)
    if action == SCOPED_RUNTIME_COMPLETE:
        need(set(request) == {'action', 'machineId', 'backupId', 'nodeId', 'network', 'opening'}, 'CANDIDATE_INVALID')
        opening = request.get('opening')
        need(type(opening) is dict and set(opening) == {'authority', 'receipt', 'generation', 'completion'} and
             all(type(opening[k]) is str and re.fullmatch(r'[a-f0-9]{64}', opening[k]) for k in ('authority', 'receipt', 'completion')) and
             type(opening['generation']) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}', opening['generation']),
             'CANDIDATE_INVALID')
        try:
            with directory(SYSTEM) as fd:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return complete_scoped_runtime({k: v for k, v in request.items() if k != 'opening'}, fd, opening)
        except BlockingIOError:
            raise
        except OSError as error:
            # Even after rename, EIO cannot acknowledge this action.
            raise ScopedRuntimeIO from error
    if action in ACCOUNT_MAP_ACTIONS:
        return account_map_wire(request)
    cleanup = request.get('foreignCleanup')
    if 'foreignCleanup' in request:
        need(action in FRESH_ACTIONS and type(cleanup) is dict and set(cleanup) == {'digest', 'fixXrayUnitMode', 'at'}
             and type(cleanup['digest']) is str and re.fullmatch(r'[a-f0-9]{64}', cleanup['digest'])
             and type(cleanup['fixXrayUnitMode']) is bool and type(cleanup['at']) is str
             and re.fullmatch(r'[0-9]{4}(?:-[0-9]{2}){2}T[0-9]{2}(?::[0-9]{2}){2}\.[0-9]{3}Z', cleanup['at']), 'CANDIDATE_INVALID')
    if action == 'reconcile-install':
        return reconcile_install(request)
    if action == 'prove-applied-main':
        need(set(request) == {'action', 'machineId', 'appliedMain'}
             and all(type(request[k]) is str and re.fullmatch(p, request[k]) for k, p in
                     (('machineId', r'[a-f0-9]{32}'), ('appliedMain', r'[a-f0-9]{64}'))), 'CANDIDATE_INVALID')
        with directory(SYSTEM) as fd:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return {'applied': applied_main_matches(request['machineId'], request['appliedMain'])}
    if action == 'prepare-packages':
        NO_INSTALL_WRITES = False
        return prepare_packages(request)
    if action == 'reattest-runtime':
        NO_INSTALL_WRITES = False
        need(set(request) == {'action', 'machineId', 'backupId', 'nodeId', 'network'}
             and all(type(request[key]) is str and re.fullmatch(pattern, request[key])
                     for key, pattern in (('machineId', r'[a-f0-9]{32}'), ('backupId', r'[a-f0-9]{32}'),
                                          ('nodeId', r'[a-f0-9]{24}'))), 'CANDIDATE_INVALID')
        routing(request['network'])
        with directory(SYSTEM) as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require_machine(request['machineId'])
            foreign_no_pending()
            return reattest_runtime(request, fd)
    machine = request['machineId']
    if action in ('session-count', 'retirement-count'):
        return read_session_count(request)
    need(re.fullmatch(r'[a-f0-9]{32}', machine) and action in
         ('preflight', 'prepare', 'check', 'install', 'verify', 'rollback', 'prepare-remove', 'remove')
         + CHAP_ACTIONS + APPLY_NETWORK_ACTIONS, 'PREREQUISITE')
    if action == 'preflight':
        need(set(request) <= {'action', 'machineId', 'foreignCleanup'}, 'CANDIDATE_INVALID')
        try:
            with directory(SYSTEM) as fd:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                ready = preflight(machine, fresh=True)
                foreign_no_pending()
                if not ready['masked']:
                    networkd_protection_check(fresh=True)
                    observe_ppp_preparation(precheck=True)
                    xl = unit(XL)
                    pending = pending_xl(xl)
                    fresh_install_conflicts(machine, fd, cleanup=cleanup, detailed=True)
                    if pending:
                        need(cleanup is None, NATIVE_UNIT_REQUIRED)
                        pending_native(xl, unit(IKE), pending)
                        ready = {**ready, 'unitsLoaded': False, 'nativePreparation': True}
                package_no_pending()
                return {**ready, 'pppPreparation': True}
        except Refusal as error:
            if cleanup is None and str(error) == PACKAGE_AUTOSTART_UNSAFE:
                return package_preflight(machine)
            raise
    fresh = action in FRESH_ACTIONS
    ready = preflight(machine, fresh=True) if fresh else preflight(machine)
    d = routing(request['network'])
    # Lock a stable system directory without creating a lock file in prepare.
    # This only serializes DIRECT invocations; the caller must exclude other
    # administrative writers. No locks from the old runners are consulted.
    with directory(SYSTEM) as fd:
        fcntl.flock(fd, (fcntl.LOCK_SH if action in ('inspect-chap', 'read-chap-generation') else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        require_machine(machine)
        if fresh:
            package_no_pending()
        if action != 'rollback':
            foreign_no_pending()
        if action in APPLY_NETWORK_ACTIONS:
            keys = {'action', 'machineId', 'backupId', 'network'}
            if action in ACCOUNT_LAYOUT_CHECKS and 'account' in request:
                keys.add('account')
                need(request['account'] is True, 'CANDIDATE_INVALID')
            if action in ('verify-apply-network', 'restart-apply-network', 'publish-apply-profiles', 'finalize-apply-profiles'):
                keys.add('proof')
                need(re.fullmatch(r'[a-f0-9]{64}', request['proof']), 'CANDIDATE_INVALID')
            if action == 'publish-apply-profiles':
                keys |= {'nodeId', 'stageId', 'profiles', 'bridgeUnit'}
                if 'operationId' in request:
                    keys.add('operationId')
                    need('accountMap' not in request and type(request['operationId']) is str
                         and re.fullmatch(APPLY_UUID4, request['operationId']), 'CANDIDATE_INVALID')
                if 'accountMap' in request:
                    keys.add('accountMap')
                    need(type(request['accountMap']) is dict and set(request['accountMap']) == {'before', 'after'}, 'CANDIDATE_INVALID')
                need(re.fullmatch(r'[a-f0-9]{24}', request['nodeId'])
                     and re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', request['stageId'])
                     and type(request['profiles']) is dict and set(request['profiles']) == {'main', 'bridge'}
                     and all(isinstance(value, str) and re.fullmatch(r'[a-f0-9]{64}', value) for value in request['profiles'].values())
                     and type(request['bridgeUnit']) is str and 1 <= len(request['bridgeUnit']) <= 4096, 'CANDIDATE_INVALID')
            need(set(request) == keys and re.fullmatch(r'[a-f0-9]{32}', request['backupId']), 'CANDIDATE_INVALID')
            need(ready['ppp'] and ready['unitsLoaded'] and not ready['masked'], 'PREREQUISITE')
            return apply_network(request, action)
        if action in CHAP_ACTIONS:
            token = request['backupId']
            keys = {'action', 'machineId', 'backupId', 'network', 'nodeId'}
            need(re.fullmatch(r'[a-f0-9]{32}', token) and re.fullmatch(r'[a-f0-9]{24}', request['nodeId']), 'CANDIDATE_INVALID')
            need(ready['ppp'] and ready['unitsLoaded'] and not ready['masked'], 'PREREQUISITE')
            if action == 'read-chap-generation':
                need(set(request) == keys, 'CANDIDATE_INVALID')
                _, _, backup, _ = owned_installation(request)
                check_runtime_unit_epoch(backup['runtime'], XL, unit(XL))
                return {'ok': True, 'backupId': token, 'generation': chap_generation(backup['phase'])}
            keys |= {'currentUsers', 'desiredUsers'}
            optional = {'revokedLogin'}
            if action == 'fence-chap':
                keys.add('generation')
            if action == 'sync-chap':
                optional.add('generation')
            need(keys <= set(request) <= keys | optional, 'CANDIDATE_INVALID')
            if 'generation' in request:
                generation = request['generation']
                need((action == 'fence-chap' and generation is None)
                     or (type(generation) is str and re.fullmatch(r'[a-f0-9]{32}', generation)), 'CANDIDATE_INVALID')
            if action == 'fence-chap':
                return fence_chap(request)
            if action == 'inspect-chap':
                return inspect_chap(request)
            return sync_chap(request, write_changes=action == 'sync-chap')
        if action in ('prepare-remove', 'remove'):
            require_network_observers()
            token = request['backupId']
            keys = {'action', 'machineId', 'backupId', 'network', 'nodeId'}
            keys |= {'baseline'} if action == 'remove' else set()
            optional = {'transit', 'currentUsers'} | ({'expectedCensus'} if action == 'remove' else set())
            if request.get('retirement') is True:
                keys |= {'retirement', 'expectedCensus'}
                optional.add('drain')
            need(re.fullmatch(r'[a-f0-9]{32}', token) and re.fullmatch(r'[a-f0-9]{24}', request['nodeId'])
                 and keys <= set(request) <= keys | optional
                 and ('drain' not in request or request['drain'] is True)
                 and ('expectedCensus' not in request or re.fullmatch(r'[a-f0-9]{64}', request['expectedCensus']))
                 and ('transit' not in request or type(request['transit']) is list), 'CANDIDATE_INVALID')
            if request.get('retirement') is True:
                return retirement_prepare_or_remove(request)
            state = observe_removal(request)
            if action == 'prepare-remove':
                STAGE = 'CANDIDATE_INVALID'
                validate_profiles(state['profiles'])
                return {'ok': True, 'backupId': token, 'machineId': machine, 'baseline': state['baseline']}
            need(state['baseline'] == request['baseline'], 'BASELINE_CHANGED')
            remove_installation(request, state)
            return {'ok': True, 'backupId': token, 'removed': True}
        transit = request.get('transit')
        need('transit' not in request or type(transit) is list, 'CANDIDATE_INVALID')
        need('progress' not in request or (action == 'install' and request['progress'] is True), 'CANDIDATE_INVALID')
        if action == 'prepare':
            before, _ = cleanup_observe(request, d, transit, fd, diagnose_profile_owner=True)
            if 'nativePreparation' in before:
                ready = {**ready, 'unitsLoaded': False}
            main = raw(before['files']['main'])
            bridge = raw(before['bridge']) if before['bridge'] is not None else None
            return {**ready, 'baseline': digest(encode(before)), 'main': main.decode(), 'mainSha256': digest(main),
                    'bridge': bridge.decode() if bridge is not None else None, 'bridgeSha256': digest(bridge) if bridge is not None else None}
        token = request['backupId']
        need(re.fullmatch(r'[a-f0-9]{32}', token) and re.fullmatch(r'[a-f0-9]{64}', request['baseline']), 'CANDIDATE_INVALID')
        if action in ('check', 'install'):
            before, edits = cleanup_observe(request, d, transit, fd)
            need(digest(encode(before)) == request['baseline'], 'BASELINE_CHANGED')
            after = candidate(request, before)
            validate_profiles(after)
            if action == 'install':
                need(cleanup_observe(request, d, transit, fd) == (before, edits), 'BASELINE_CHANGED')
                if edits:
                    try:
                        install(request, before, after, fd, cleanup_edits=edits)
                    except Refusal as error:
                        if not CLEANUP_ENTERED or str(error) == 'IN_FLIGHT':
                            raise
                        path, record, backup = bound_manifest(request)
                        need(not installed_phase(backup['phase']), 'IN_FLIGHT')
                        cleanup_rollback(request, path, record, backup, fd)
                        CLEANUP_ENTERED = False
                        raise Refusal('COMMAND_FAILED') from None
                else:
                    NO_INSTALL_WRITES = False
                    install(request, before, after, fd)
        else:
            require_network_observers()
            path, record, backup = bound_manifest(request)
            if action == 'verify':
                need(installed_phase(backup['phase']), 'RUNTIME_UNPROVED')
                if 'pppModules' in backup['before']:
                    owner = module_boot_owner(backup)
                    check_module_boot_owner(owner)
                    observers = backup['before']['pppModules'].get('observers', {})
                    modules = observe_ppp_preparation(observers, installed=owner[1]) if owner else observe_ppp_preparation(fresh=False)
                    need(not modules['missing'] and not modules['persist'], 'RUNTIME_UNPROVED')
                files = load_after(backup, require_all=True)
                need(installed_runtime(d, token, runtime_before(backup), files) == backup['runtime'], 'RUNTIME_UNPROVED')
            elif backup['phase'] == 'preparing-native':
                try:
                    scope = package_scope(machine, fd)
                    need(backup['before'].get('installLock') == scope['installLock'], 'IN_FLIGHT')
                    package = recovery_package_quiescence(request, scope)
                    need(package is None or package['phase'] == 'ready', 'IN_FLIGHT')
                    recovery_scan(os.path.dirname(path), lambda name: name not in ('manifest.json', NETWORKD_PRELUDE), private=True)
                    recover_networkd_prelude(d, token, path, record, backup)
                except Exception:
                    # A partially joined cleanup (including an unproved sync)
                    # cannot be reported as a settled command refusal.
                    raise Refusal('IN_FLIGHT') from None
            else:
                if 'foreignJournal' in backup:
                    cleanup_rollback(request, path, record, backup, fd)
                else:
                    foreign_no_pending()
                    rollback(request, path, record, backup)
        return {'ok': True, 'backupId': token}


def main():
    global DEADLINE, ROLLBACK_STEP, RULE_REPAIR_ENTERED
    ROLLBACK_STEP = None
    RULE_REPAIR_ENTERED = False
    os.umask(0o077)
    action = None
    original_deadline = DEADLINE

    def unknown_rollback(reason):
        if action in ('install', 'reconcile-install') and CLEANUP_ENTERED and ROLLBACK_STEP is not None:
            print(f'DIRECT_UNCERTAIN_ROLLBACK_{reason} {ROLLBACK_STEP}', file=sys.stderr, flush=True)
        return 75
    try:
        wire = sys.stdin.buffer.read(MAX_REQUEST + 1)
        need(0 < len(wire) <= MAX_REQUEST, 'CANDIDATE_INVALID')
        request = json.loads(wire)
        action = request.get('action') if type(request) is dict else None
        account_publication = action == 'publish-apply-profiles' and 'accountMap' in request
        account_layout = action in ACCOUNT_LAYOUT_CHECKS and 'account' in request
        if action in ('preflight', 'prove-applied-main', 'prepare-packages', 'reconcile-install', 'reattest-runtime', 'reattest-main',
                      SCOPED_AUTHORITY_READ, SCOPED_RUNTIME_COMPLETE, RULE_REPAIR) + ORDINARY_RECOVERY_ACTIONS + ACCOUNT_MAP_ACTIONS \
                or account_publication or account_layout or type(request) is dict and 'foreignCleanup' in request \
                or action == 'publish-apply-profiles' and 'operationId' in request:
            def exact(condition):
                if not condition and action == 'reattest-main':
                    raise MainReattestRefusal()
                need(condition, 'CANDIDATE_INVALID')

            if action in ACCOUNT_MAP_ACTIONS or account_publication:
                exact(len(wire) <= 256 * 1024)
            elif action == 'publish-apply-profiles':
                exact(len(wire) <= 8192)
            elif action not in ('prepare', 'check', 'install'):
                exact(len(wire) <= 1024)

            def unique_fields(pairs):
                value = dict(pairs)
                exact(len(value) == len(pairs))
                return value

            request = json.loads(wire, object_pairs_hook=unique_fields)
            if action == 'prepare-packages':
                DEADLINE = PACKAGE_PREPARE_DEADLINE
            need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
        result = dispatch(request)
        if action in ACCOUNT_MAP_ACTIONS:
            need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
        if action in ('prepare-packages', 'reconcile-install', 'reattest-runtime', 'reattest-main', SCOPED_RUNTIME_COMPLETE) or action == 'preflight' and 'packagePreparation' in result:
            need(time.monotonic() < DEADLINE, 'IN_FLIGHT')
    except ScopedRuntimeIO:
        print('DIRECT_SCOPED_RUNTIME_IO', file=sys.stderr)
        return 70
    except subprocess.TimeoutExpired as error:
        if action == SCOPED_RUNTIME_COMPLETE:
            why = XRAY_BUSCTL_FAILED if isinstance(error.cmd, (list, tuple)) and error.cmd[:1] in (
                ['/usr/bin/busctl'], ('/usr/bin/busctl',)) else SCOPED_RUNTIME_REFUSED
            print('DIRECT_' + why, file=sys.stderr)
            return 70
        return unknown_rollback('TIMEOUT')
    except BlockingIOError:
        if action == SCOPED_RUNTIME_COMPLETE:
            print('DIRECT_' + SCOPED_RUNTIME_REFUSED, file=sys.stderr)
            return 70
        return unknown_rollback('UNPROVED')
    except Refusal as error:
        if action == SCOPED_RUNTIME_COMPLETE:
            why = str(error) if str(error) in ('IDENTITY', XRAY_BUSCTL_FAILED) else SCOPED_RUNTIME_REFUSED
            print('DIRECT_' + why, file=sys.stderr)
            return 70
        if action == 'reattest-main':
            if REATTEST_ENTERED or type(error) is not MainReattestRefusal or time.monotonic() >= DEADLINE:
                return 75
            print('DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE' if str(error) == 'BRIDGE_ACTIVE'
                  else 'DIRECT_MAIN_REATTEST_REFUSED', file=sys.stderr)
            return 70
        if (action == 'reconcile-install' or RULE_REPAIR_ENTERED or REATTEST_ENTERED or REMOVE_ENTERED or CHAP_ENTERED
                or NETWORK_UPGRADE_ENTERED or NATIVE_PREPARING or CLEANUP_ENTERED or str(error) == 'IN_FLIGHT'):
            return unknown_rollback('DRIFT' if str(error) == 'ROLLBACK_DRIFT' else 'UNPROVED')
        if action == RULE_REPAIR:
            if time.monotonic() >= DEADLINE:
                return 75
            print('DIRECT_' + RULE_REPAIR_REFUSED, file=sys.stderr)
            return 70
        if (str(error) in (RUNTIME_REATTEST_REQUIRED, RUNTIME_FOREIGN_CHANGE) or
                action == 'reattest-runtime' and str(error) == OBSERVATION_REQUIRED) and time.monotonic() >= DEADLINE:
            return 75
        if PPP_PREPARING and str(error) not in (PPP_REQUIRED, PPP_CONFLICT, PPP_FAILED, MODULE_BLACKLISTED, OBSERVATION_REQUIRED):
            return 75
        if isinstance(error, FreshInstallConflict):
            if time.monotonic() >= DEADLINE:
                return 75
            if (action not in FRESH_ACTIONS or str(error) not in FRESH_CONFLICTS
                    or (str(error) == FOREIGN_CONFIG and not error.keys)
                    or (error.keys and str(error) not in (FOREIGN_CONFIG, FOREIGN_CHANGED))
                    or tuple(k for k in FOREIGN_REASONS if k in error.keys) != error.keys
                    or tuple(k for k in error.keys if k in error.cleanable) != error.cleanable
                    or (error.fingerprint is not None and (not error.keys
                        or not re.fullmatch(r'[a-f0-9]{64}', error.fingerprint)))):
                print('DIRECT_PREREQUISITE', file=sys.stderr)
                return 70
            prefix = 'DIRECT_NO_WRITE_' if NO_INSTALL_WRITES else 'DIRECT_'
            detail = ' ' + ','.join(error.keys) if error.keys else ''
            if error.fingerprint is not None:
                detail += ' ' + error.fingerprint + ' ' + (','.join(error.cleanable) or '-')
            print(prefix + str(error) + detail, file=sys.stderr)
            return 70
        if isinstance(error, PackageDiagnostic):
            if time.monotonic() >= DEADLINE:
                return 75
            if error.uncertain:
                if action == 'prepare-packages':
                    print('DIRECT_UNCERTAIN_' + error.suffix, file=sys.stderr)
                return 75
            suffix = error.suffix if action in ('preflight', 'prepare-packages') else PACKAGE_AUTOSTART_UNSAFE
            print('DIRECT_' + suffix, file=sys.stderr)
            return 70
        print(('DIRECT_NO_WRITE_' if NO_INSTALL_WRITES else 'DIRECT_') + (
              'IDENTITY' if str(error) == 'IDENTITY' else
              RUNTIME_REATTEST_REQUIRED if action in RUNTIME_EPOCH_READS and str(error) == RUNTIME_REATTEST_REQUIRED else
              RETIRE_CHANGED if action in ('prepare-remove', 'remove') and str(error) == RETIRE_CHANGED else
              'REMOVE_IPSEC_BUSY' if action in ('prepare-remove', 'remove') and str(error) == 'REMOVE_IPSEC_BUSY' else
              'REMOVE_REFUSED' if action == 'remove' else
              'INSPECT_' + str(error) if action == 'inspect-chap' and isinstance(error, InspectUnproved)
              and str(error) in ('CHAP_PROJECTION_UNPROVED', 'PPP_UNPROVED', 'PIDFD_GETFD_EPERM', 'READBACK_UNPROVED') else
              'CHAP_REFUSED' if action in CHAP_ACTIONS else
              SESSION_UNKNOWN if action in ('session-count', 'retirement-count') else
              'ROLLBACK_DRIFT' if str(error) == RUNTIME_REATTEST_REQUIRED else str(error)), file=sys.stderr)
        return 70
    except Exception:
        # Trap parser failures without ever echoing file contents/child stderr.
        if (action in ('reconcile-install', 'reattest-main') or RULE_REPAIR_ENTERED or REATTEST_ENTERED or REMOVE_ENTERED
                or CHAP_ENTERED or NETWORK_UPGRADE_ENTERED or PPP_PREPARING or NATIVE_PREPARING or CLEANUP_ENTERED):
            return unknown_rollback('UNPROVED')
        if action == RULE_REPAIR:
            if time.monotonic() >= DEADLINE:
                return 75
            print('DIRECT_' + RULE_REPAIR_REFUSED, file=sys.stderr)
            return 70
        print(('DIRECT_NO_WRITE_' if NO_INSTALL_WRITES else 'DIRECT_') + ('REMOVE_REFUSED' if action == 'remove' else
              'CHAP_REFUSED' if action in CHAP_ACTIONS else
              SESSION_UNKNOWN if action in ('session-count', 'retirement-count') else STAGE), file=sys.stderr)
        return 70
    finally:
        DEADLINE = original_deadline
    print(json.dumps(result, ensure_ascii=True, separators=(',', ':')), flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
