"""Five independent Debian TEST B kernels with a private stock SSH and P app probe."""
from contextlib import ExitStack, contextmanager
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import socket
import stat
import struct
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import traceback
import uuid

import launcher as l
from vm_timing import KVM, environment as timing_env, kvm_rw, scaled
from vm_fabric import (Fabric, INSERT_MIDDLE_CARRIER, INSERT_OLD_CARRIER, INSERT_POST_DELETE_CARRIERS,
                       MAX_CUT_SECONDS, TEST_TUNNEL_PORTS, mac)
from vm_guest import (ACTIVATION_EVENT_LIMIT, EVIDENCE_COUNT, INSERT_CARD_EVENTS, INSERT_DELETE_CONFIRMED, INSERT_EVIDENCE_KINDS,
                       INSERT_TIMING_KINDS, LOG_CHUNK, EVIDENCE_MAX, RECOVERY_KINDS,
                       MAX_ACTIVATION_SECONDS, MAX_PANEL_SECONDS, SERIAL_LIMIT, SEED_SERVICE, check_evidence,
                       check_insert_timing, evidence_bytes, five_case, r1_baseline_fields, recovery_case,
                       recovery_object, recovery_reason, serial_frame, timing_fields,
                       valid_insert_card_event, valid_insert_delete)
import vm_panel as panel_runtime
import vm_panel_seed as panel_seed
import vm_prepare as prep

PY = '/usr/bin/python3.13'
WORK = Path('/work')
TOOLS = Path('/home/leon/c3-1661-pinned-link-testb/debian-tools-XhdkkOHO/tools/usr')
RETAINED = Path('/home/leon/c3-tools/testb-boot-6.12.117')
BASE = Path('/home/leon/c3-1664-testb/inputs/debian-13-generic-amd64.qcow2')
FILES = {'/input/base.qcow2': BASE, '/input/vmlinuz': RETAINED/'vmlinuz', '/input/initrd.img': RETAINED/'initrd.img',
         prep.XRAY_ZIP: l.INPUTS['xray'][0]}
PINS = {
    '/input/base.qcow2': ('sha512', 'e53a93ef33f828ceed0e7278c2cc2753bdc7d5098fbfae15bd64b6d878db350ea3744247763a1c8ecb6b4019a0f623c38caf6038ad6f9c357fb4e01493ddf1a3'),
    '/input/vmlinuz': ('sha256', '14159c607ad9762133db41e479dafecde1d6a5fe715a8d65d292a3262e4b6bed'),
    '/input/initrd.img': ('sha256', '9f53e08ae91e036ef782b2054b1e964f67d51baf949acf61c361103903132a45'),
    prep.XRAY_ZIP: ('sha256', l.INPUTS['xray'][1]),
    '/tools/bin/qemu-system-x86_64': ('sha256', 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'),
    '/tools/bin/qemu-img': ('sha256', '77a92b0ca43516403064a4d0939f91c38b9ab2447b32e8f66709dcf29432d626'),
    '/tools/share/seabios/bios-256k.bin': ('sha256', 'fc6d2ea888862e6b26d53fb877ab712324726eb8f44eb6baf076c64a31f1c3fb'),
}
RELEASE = '6.12.117+deb13-amd64'
PARTUUID = 'e5b360c3-4138-4035-a368-ffead1d5b2df'
VM_NS = ('net', 'mnt', 'pid', 'user')
PRODUCT_HOLD = 'TEST_B_VM_STOCK_PANEL_READINESS_UNOBSERVED'
PANEL_HOLD = 'TEST_B_VM_STOCK_PANEL_READINESS_REFUSED'
OWNER_HOLD = 'TEST_B_VM_NATIVE_ENROLLMENT_AND_ORIGINAL_OWNER_UNREADY'
PANEL_INPUTS = {'/panel-input/'+key: value for key, value in panel_seed.INPUTS.items()}
RELAY_INPUTS = {str(prep.RELAY_ROOT/key): prep.RELAY_DONOR/key for key in prep.RELAY_PINS}
SUBSTRATE = 'VM_PRIVATE_STOCK_SSH_SUBSTRATE'
DISPOSAL_SECONDS = 90
RUNTIME_CUTOFF_SECONDS = 194
PANEL_RETURN_SECONDS = 26  # Two child shutdown groups plus the post-probe guest route check.
PANEL_ADMISSION_SECONDS = 15
PANEL_PHASES = ('ACCEPTED', 'NETWORK', 'WORKER', 'PAYLOAD', 'UNPACK', 'EXTRACTED_PINS', *panel_runtime.PROBE_PHASES,
                'NETWORK_AFTER')
ACTIVATION_PHASES = (*PANEL_PHASES[:PANEL_PHASES.index('CLEANUP')], 'EXERCISE',
                     *PANEL_PHASES[PANEL_PHASES.index('CLEANUP'):])
QEMU_SECCOMP = ['-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny']
# P writes panel state; R1 installs DEBs, Xray and cc-agent before Preview.
# Their disposable COW images need separate headroom, not a higher global cap.
VM_FILE_CAP = {role: (1024 if role in ('P', 'R1') else 96) << 20 for role in l.ROLES}
SANDBOX_PASSWD = b'c3-test-b:x:1000:1000:TEST B fixture:/work:/usr/sbin/nologin\n'


def five_tree_digest(root):
    """Inventory all entries without dereferencing links or opening special files."""
    l.need(root.resolve() == root and root.is_dir(), 'FIVE_INPUT_TREE:'+root.name)
    result = hashlib.sha256()
    def onerror(exc):
        raise exc

    for parent, dirs, files in os.walk(root, onerror=onerror):
        dirs.sort()
        for name in sorted(dirs+files):
            path = Path(parent)/name
            st = path.lstat()
            kind = stat.S_IFMT(st.st_mode)
            if stat.S_ISREG(st.st_mode):
                value = l.digest(path)
            elif stat.S_ISLNK(st.st_mode):
                value = os.readlink(path)
            else:
                l.need(stat.S_ISDIR(st.st_mode), 'FIVE_INPUT_TREE_ENTRY:'+name)
                value = None
            l.need(_five_stamp(path.lstat()) == _five_stamp(st), 'FIVE_INPUT_CHANGED:'+name)
            result.update(json.dumps([str(path.relative_to(root)), kind, stat.S_IMODE(st.st_mode), value],
                                     ensure_ascii=True, separators=(',', ':')).encode()+b'\n')
    return result.hexdigest()


def _five_stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def five_files():
    files = FILES | {name: TOOLS/name.removeprefix('/tools/') for name in PINS if name.startswith('/tools/')}
    files.update({name: path for name, path in PANEL_INPUTS.items() if name != '/panel-input/node_modules'})
    files.update(RELAY_INPUTS)
    files.update({str(prep.AGENT_ROOT/name): prep.AGENT_DONOR/name for name in prep.guest.AGENT_KIT_FILES.values()})
    files[prep.XKEYGEN] = Path(prep.XKEYGEN)
    return files


def five_input_pins(exercise, *, mounted=False):
    l.need(exercise in l.VM_FIVE_EXERCISES, 'VM_EXERCISE_MODE')
    files = five_files()
    if not mounted:
        l.need(all(path.resolve() == path and not path.is_relative_to(l.SCRATCH)
                   for path in (*files.values(), TOOLS, panel_seed.DEPS)), 'FIVE_INPUT_LOCATION')
    pins = {}
    stock = PINS | {'/panel-input/'+k: ('sha256', v) for k,v in panel_seed.INPUT_PINS.items()}
    stock |= {str(prep.RELAY_ROOT/k): ('sha256', v) for k,v in prep.RELAY_PINS.items()}
    stock[prep.XKEYGEN] = ('sha256', prep.KEYGEN_SHA)
    manifest_name = str(prep.AGENT_ROOT/'SHA256SUMS')
    manifest = Path(manifest_name) if mounted else files[manifest_name]
    raw = manifest.read_bytes()
    l.need(0 < len(raw) <= 1024 and hashlib.sha256(raw).hexdigest() == prep.AGENT_MANIFEST_SHA256,
           'VM_AGENT_KIT_MANIFEST')
    rows = [line.split() for line in raw.decode('ascii').splitlines()]
    l.need(all(len(row) == 2 for row in rows) and len(rows) == 2 and
           {row[1] for row in rows} == set(prep.guest.AGENT_KIT_FILES.values())-{'SHA256SUMS'}, 'VM_AGENT_KIT_ROSTER')
    stock.update({str(prep.AGENT_ROOT/name): ('sha256', pin) for pin, name in rows})
    stock[manifest_name] = ('sha256', prep.AGENT_MANIFEST_SHA256)
    l.need(set(stock) == set(files), 'FIVE_INPUT_ROSTER')
    for name, source in sorted(files.items()):
        path = Path(name) if mounted else source
        before = path.lstat()
        l.need(stat.S_ISREG(before.st_mode), 'FIVE_INPUT_TYPE:'+name)
        alg, pin = stock[name]
        with path.open('rb') as stream:
            l.need(_five_stamp(os.fstat(stream.fileno())) == _five_stamp(before), 'FIVE_INPUT_CHANGED:'+name)
            actual = hashlib.file_digest(stream, alg).hexdigest()
            l.need(actual == pin, 'FIVE_INPUT_PIN:'+name)
            if alg != 'sha256':
                stream.seek(0)
                actual = hashlib.file_digest(stream, 'sha256').hexdigest()
            l.need(_five_stamp(os.fstat(stream.fileno())) == _five_stamp(before) == _five_stamp(path.lstat()),
                   'FIVE_INPUT_CHANGED:'+name)
        pins[name] = actual
    if mounted:
        with tarfile.open(prep.ARCHIVE, 'r:') as archive:
            item = archive.getmember('package-lock.json')
            l.need(item.isreg() and 0 < item.size <= 2**22, 'FIVE_LOCKFILE')
            lock = json.load(archive.extractfile(item))
    else:
        lock = l.load(l.REPO/'package-lock.json')
    deps = Path('/panel-input/node_modules') if mounted else panel_seed.DEPS
    pins['/panel-input/node_modules:payload'] = panel_seed.dependencies(deps, lock)
    l.need(pins['/panel-input/node_modules:payload'] == panel_seed.DEPENDENCY_PIN, 'PANEL_DEPS_PIN')
    pins['/panel-input/node_modules:tree'] = five_tree_digest(deps)
    pins['/tools:tree'] = five_tree_digest(Path('/tools') if mounted else TOOLS)
    return pins


def owner_holds_lock(owner):
    # No nested flock, not even a test acquisition. Check the original
    # creator's actual open description and the kernel's owned FLOCK record.
    fd = Path(f'/proc/{owner["pid"]}/fd/{owner["lockFd"]}')
    fdinfo = fd.parent.with_name('fdinfo') / fd.name
    current = l.LOCK.lstat()
    l.need(stat.S_ISREG(current.st_mode) and l.ident(current) == l.LOCK_ID, 'SHARED_LOCK_CHANGED')
    major, minor, inode = os.major(current.st_dev), os.minor(current.st_dev), current.st_ino
    expected = ['FLOCK', 'ADVISORY', 'WRITE', str(owner['pid']), f'{major:02x}:{minor:02x}:{inode}', '0', 'EOF']
    try:
        held = l.ident(fd.stat()) == l.LOCK_ID and any(row.split()[2:] == expected
               for row in fdinfo.read_text().splitlines() if row.startswith('lock:'))
    except FileNotFoundError:
        held = False
    l.need(held, 'OUTER_SHARED_FLOCK_NOT_HELD')


def fence(work, owner):
    l.kernel_guard(owner['watch'])
    l.absent(work/'stop', 'SUPERVISOR_STOP')
    l.absent(work/'tmp'/l.STOP.name, 'INNER_KERNEL_STOP_MARKER')
    st = work.lstat()
    l.need(os.getuid() == os.geteuid() == st.st_uid == 1000 and stat.S_IMODE(st.st_mode) == 0o700 and
           l.ident(st) == tuple(owner['inode']) and os.environ.get('TMPDIR') == str(work/'tmp'), 'VM_OWNER')
    pulse = l.load(work/'pulse.json')
    l.need(all(pulse[k] == owner[k] for k in ('pid', 'start', 'boot')) and l.start(owner['pid']) == owner['start'] and
           0 <= time.monotonic_ns() - pulse['atNs'] <= 9_000_000_000, 'SUPERVISOR_HEARTBEAT')
    l.need(l.boot() == owner['boot'] and l.ns(fields=VM_NS) == owner['vmHostNamespaces'] == l.ns(owner['pid'], VM_NS) and
           all(pulse['ns'][key] == owner['ns'][key] for key in ('net', 'mnt')), 'VM_CREATOR_NAMESPACES')
    owner_holds_lock(owner)
    s = Path('/proc/self/cgroup').read_text().strip().removeprefix('0::')
    s = Path(s)
    delegated = s.name == 'supervisor'
    parent = s.parent if delegated else s
    l.need(re.fullmatch(l.SCOPERE, str(parent)) and parent.name == owner['scope'], 'OWNED_SCOPE')
    cg = Path('/sys/fs/cgroup' + str(parent))
    if delegated:
        l.need((cg/'supervisor/pids.max').read_text().strip() == str(l.VM_SUPERVISOR_PIDS), 'VM_SUPERVISOR_LIMIT')
    l.need((cg/'cgroup.type').read_text().strip() == 'domain' and
           {k: (cg/k).read_text().strip() for k in l.VM_CAPS} == l.VM_CAPS, 'VM_SCOPE_LIMITS')
    return cg


def sandbox_args(work, output, owner, source, deadline=0, *, accel):
    l.need(accel in ('kvm', 'tcg'), 'VM_ACCEL')
    agent_files = {str(prep.AGENT_ROOT/name): prep.AGENT_DONOR/name for name in prep.guest.AGENT_KIT_FILES.values()}
    relay_files = {} if owner.get('exercise') in l.VM_IDENTITY_EXERCISES else RELAY_INPUTS
    inputs = FILES | PANEL_INPUTS | relay_files | (agent_files if owner.get('exercise') else {})
    if 'vm_fork_managed.py' in source['harness']:
        l.need(owner.get('exercise') == l.VM_MANAGED_FORK, 'VM_MANAGED_MODE')
        inputs.update(l.managed_inputs(work))
    for path in (*inputs.values(), TOOLS):
        l.need(path.resolve() == path, 'VM_INPUT_PATH:' + path.name)
    return ['/usr/bin/bwrap', '--unshare-all', '--unshare-user', '--disable-userns', '--die-with-parent',
            '--cap-drop', 'ALL', '--clearenv', '--setenv', 'LC_ALL', 'C', '--setenv', 'HOME', '/work',
            '--setenv', 'TMPDIR', '/work',
            *(item for key, value in timing_env().items() for item in ('--setenv', key, value)), '--setenv', 'LD_LIBRARY_PATH', '/tools/lib/x86_64-linux-gnu',
            '--setenv', 'QEMU_MODULE_DIR', '/tools/lib/x86_64-linux-gnu/qemu',
            '--proc', '/proc', '--dev', '/dev',
            *(['--dev-bind', str(KVM), str(KVM)] if accel == 'kvm' else []),
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64',
            '--ro-bind', '/usr/lib/x86_64-linux-gnu', '/usr/lib/x86_64-linux-gnu',
            '--ro-bind', '/usr/lib64', '/usr/lib64', '--ro-bind', '/usr/lib/python3.13', '/usr/lib/python3.13',
            '--ro-bind', PY, PY, '--ro-bind', '/usr/sbin/ip', '/usr/sbin/ip', '--ro-bind', TOOLS, '/tools',
            '--ro-bind', prep.XKEYGEN, prep.XKEYGEN, '--ro-bind', work/'candidate.tar', prep.ARCHIVE,
            '--ro-bind', work/'vm-passwd', '/etc/passwd',
            '--ro-bind', work/'harness', '/staged/harness',
            *(arg for name, path in inputs.items() for arg in ('--ro-bind', path, name)),
            '--bind', output, '/work', '--chdir', '/work', '--', PY, '-Bs', '/staged/harness/vm.py', 'inner',
            json.dumps(owner['vmHostNamespaces']), owner['boot'], json.dumps(source['harness']), source['archiveSha256'], str(deadline),
            owner.get('nonce', '-'), accel, owner.get('exercise', '-')]


PID_SOCKET = 'vm-cgroup.sock'


def proc_parent(pid):
    return int(Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[1])


def proc_descends(pid, ancestor):
    for _ in range(128):
        pid = proc_parent(pid)
        if pid <= 1 or pid == ancestor:
            return pid == ancestor
    return False


class VmCgroups:
    """Delegate only task accounting; bwrap/QEMU never see a cgroup mount."""
    def __init__(self, cg, five_pin=None):
        self.five_pin, self.five_joined = five_pin, False
        members = {int(pid) for pid in (cg/'cgroup.procs').read_text().split()}
        ours, pid = set(), os.getpid()
        while pid in members:
            ours.add(pid)
            pid = proc_parent(pid)
        l.need(bool(ours) and ours == members, 'VM_CGROUP_SCOPE_OWNERS')
        self.supervisor = cg/'supervisor'
        self.supervisor.mkdir()
        for pid in ours:
            (self.supervisor/'cgroup.procs').write_text(str(pid))
        l.need(not (cg/'cgroup.procs').read_text().strip(), 'VM_CGROUP_SCOPE_NOT_EMPTY')
        (cg/'cgroup.subtree_control').write_text('+pids')
        (self.supervisor/'pids.max').write_text(str(l.VM_SUPERVISOR_PIDS))
        self.groups, self.joined = {}, {}
        for role, limit in l.VM_PID_LIMITS.items():
            group = cg/('vm-'+role)
            group.mkdir()
            (group/'pids.max').write_text(str(limit))
            l.need((group/'pids.max').read_text().strip() == str(limit), 'VM_CGROUP_LIMIT:'+role)
            self.groups[role] = group

    def handle(self, listener, child_pid):
        try:
            conn, _ = listener.accept()
        except BlockingIOError:
            return
        with conn:
            conn.settimeout(scaled(2))
            try:
                pid, uid, _ = struct.unpack('3i', conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                role = conn.recv(16).decode('ascii', 'replace')
                if role == 'five-admission':
                    l.need(self.five_pin is not None and not self.five_joined and uid == os.getuid() and pid > 1,
                           'VM_FIVE_HANDOFF')
                    ticks = l.start(pid)
                    l.need(proc_descends(pid, child_pid) and l.start(pid) == ticks and
                           str(pid) in (self.supervisor/'cgroup.procs').read_text().split(), 'VM_FIVE_PEER')
                    self.five_joined = True
                    conn.sendall(self.five_pin.encode('ascii'))
                    return
                l.need(self.five_pin is None or self.five_joined, 'VM_FIVE_HANDOFF')
                l.need(uid == os.getuid() and role in self.groups and role not in self.joined and pid > 1,
                       'VM_CGROUP_HANDOFF')
                ticks = l.start(pid)
                parent = proc_parent(pid)
                while parent > 1 and parent != child_pid:
                    parent = proc_parent(parent)
                l.need(parent == child_pid and l.start(pid) == ticks and
                       str(pid) in (self.supervisor/'cgroup.procs').read_text().split(), 'VM_CGROUP_PEER')
                group = self.groups[role]
                (group/'cgroup.procs').write_text(str(pid))
                l.need(l.start(pid) == ticks and (group/'cgroup.procs').read_text().split() == [str(pid)],
                       'VM_CGROUP_READBACK:'+role)
                self.joined[role] = {'pid': pid, 'start': ticks}
                conn.sendall(b'OK')
            except (l.Hold, OSError, UnicodeError):
                try:
                    conn.sendall(b'NO')
                except OSError:
                    pass  # the pre-exec handshake fails closed on EOF too
                raise

    def readback(self):
        return {role: {'limit': int((group/'pids.max').read_text()), **self.joined.get(role, {}),
                       'events': dict((k, int(v)) for k, v in (row.split() for row in
                                         (group/'pids.events').read_text().splitlines())),
                       'remaining': int((group/'pids.current').read_text())}
                for role, group in self.groups.items()}


def join_vm_cgroup(role):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(scaled(4))
        conn.connect(str(WORK/PID_SOCKET))
        conn.sendall(role.encode('ascii'))
        l.need(conn.recv(2) == b'OK', 'VM_CGROUP_JOIN:'+role)


def join_five_cgroup():
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
        conn.settimeout(scaled(4))
        conn.connect(str(WORK/PID_SOCKET))
        conn.sendall(b'five-admission')
        reply = conn.recv(65)
    l.need(re.fullmatch(rb'[a-f0-9]{64}', reply), 'VM_FIVE_HANDOFF')
    return reply.decode('ascii')


def vm_exec_argv(role, args):
    # The fabric runs a Python thread. Do not run Python in preexec_fn.
    code = ('import os,sys; sys.path.insert(0,sys.argv.pop(1)); '
            'from vm import join_vm_cgroup; join_vm_cgroup(sys.argv.pop(1)); '
            'os.execv(sys.argv[1],sys.argv[1:])')
    return [sys.executable, '-IB', '-c', code, str(l.HERE), role, *args]


def recovery_sandbox(work, output, owner, args, groups, deadline, stopped):
    from vm_recovery_panel import Cleanup

    # Anchor the creator's reap reserve before birth; it does not renew the
    # original inner deadline or the cancellation window.
    cleanup = Cleanup(deadline+scaled(5))
    listener = log = child = rc = cancel = primary = None
    bound = False
    try:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        old_dir = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.chdir(output)
            listener.bind(PID_SOCKET)
            bound = True
        finally:
            cleanup.attempt('restore-cwd', os.fchdir, old_dir)
            cleanup.attempt('cwd-close', os.close, old_dir)
        cleanup.finish()
        listener.listen(len(l.ROLES))
        listener.setblocking(False)
        log = (work/'vm-sandbox.log').open('xb')
        child = sp.Popen(args, stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT)
        while child.poll() is None:
            try:
                problem = stopped()
                l.need(problem is None and time.monotonic() < deadline, problem or 'VM_CONTROLLER_DEADLINE')
                fence(work, owner)
                before = len(groups.joined)
                groups.handle(listener, child.pid)
                if len(groups.joined) != before:
                    live = work/'vm-pids-live.next'
                    l.save(live, groups.readback())
                    live.replace(work/'vm-pids-live.json')
            except (l.Hold, OSError) as exc:
                primary = exc
                cancel = str(exc) if isinstance(exc, l.Hold) else f'{type(exc).__name__}:{exc.errno}'
                cutoff = min(time.monotonic()+scaled(9), cleanup.end-scaled(2))
                cleanup.attempt('cancel-save', l.save, output/'cancel', {'reason': cancel})
                while cleanup.left(cutoff-time.monotonic()) and cleanup.attempt(
                        'sandbox-cancel-poll', lambda: child.poll() is None) is True:
                    time.sleep(min(.15, cleanup.left(cutoff-time.monotonic())))
                break
            time.sleep(min(.15, max(0, deadline-time.monotonic())))
    except BaseException as exc:
        if primary is None:
            primary = exc
    finally:
        if child is not None:
            if cleanup.attempt('sandbox-poll', lambda: child.poll() is None) is not False:
                cleanup.attempt('sandbox-kill', child.kill)
            rc = cleanup.attempt('sandbox-wait', child.wait, timeout=cleanup.left(scaled(5)))
        if log is not None:
            cleanup.attempt('sandbox-log-close', log.close)
        if listener is not None:
            cleanup.attempt('controller-listener-close', listener.close)
        if bound:
            cleanup.attempt('controller-socket-unlink', (output/PID_SOCKET).unlink)
        if child is not None and type(rc) is int:
            cleanup.attempt('sandbox-wait-save', l.save, work/'vm-sandbox-wait.json', {'code': rc, 'cancel': cancel, 'pid': child.pid})
        if child is not None and type(rc) is not int:
            cleanup.attempt('sandbox-wait-unproved', l.need, False, 'FIVE_RECOVERY_CLEANUP_UNKNOWN')
    signalled = stopped()
    if primary is None and signalled is not None:
        primary = l.Hold(signalled)
    cleanup.finish(primary)
    if primary is not None:
        raise primary
    return rc


def scope_run(work, owner, cg, source, five_pin):
    exercise = source.get('exercise')
    accel = owner['accel']
    l.need(accel in ('kvm', 'tcg') and (accel != 'kvm' or (timing_env() == {'TCG_SLOWDOWN': '1'} and kvm_rw())),
           'VM_ACCEL')
    l.need(source['backend'] == 'vm' and exercise == owner.get('exercise') and
           (exercise is None or exercise in l.VM_EXERCISES) and
           (exercise is None or re.fullmatch(r'[a-f0-9]{32}', owner.get('nonce', ''))), 'VM_SOURCE')
    check_harness(source['harness'], exercise is not None, exercise or l.VM_EXERCISE)
    for name, digest in source['harness'].items():
        l.verify(work/'harness'/name, digest)
    l.verify(work/'candidate.tar', source['archiveSha256'])
    output = work/'vm'
    controller_cap = l.vm_seconds(bool(exercise))[0]
    controller_seconds = int(os.environ.get('TESTB_VM_CONTROLLER_SECONDS', controller_cap))
    l.need(0 < controller_seconds <= controller_cap, 'VM_CONTROLLER_BUDGET')
    deadline = time.monotonic() + controller_seconds
    args = sandbox_args(work, output, owner, source, deadline, accel=accel)
    output.mkdir(mode=0o700)
    stopped = None

    def interrupt(signum, _frame):
        nonlocal stopped
        stopped = f'VM_CONTROLLER_SIGNAL_{signum}'

    for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(s, interrupt)
    cancel = None
    fence(work, owner)
    groups = VmCgroups(cg, five_pin)
    with (work/'vm-passwd').open('xb') as passwd:
        passwd.write(SANDBOX_PASSWD)  # only for ssh-keygen getpwuid; never expose host NSS or credentials
    if exercise in l.VM_FIVE_RECOVERY:
        rc = recovery_sandbox(work, output, owner, args, groups, deadline, lambda: stopped)
        pids = groups.readback()
        l.save(work/'vm-pids.json', pids)
    else:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener, ExitStack() as stack:
            # Avoid sockaddr_un's path bound: the new owned output dir and cwd are
            # fixed, and the same socket inode is visible inside bwrap at /work.
            old_dir = os.open('.', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.chdir(output)
                listener.bind(PID_SOCKET)
            finally:
                os.fchdir(old_dir)
                os.close(old_dir)
            listener.listen(len(l.ROLES))
            listener.setblocking(False)
            log = stack.enter_context((work/'vm-sandbox.log').open('xb'))
            child = stack.enter_context(sp.Popen(args, stdin=sp.DEVNULL, stdout=log, stderr=sp.STDOUT))
            while child.poll() is None:
                if cancel is None:
                    try:
                        l.need(stopped is None and time.monotonic() < deadline, stopped or 'VM_CONTROLLER_DEADLINE')
                        fence(work, owner)
                        before = len(groups.joined)
                        groups.handle(listener, child.pid)
                        if len(groups.joined) != before:
                            live = work/'vm-pids-live.next'
                            l.save(live, groups.readback())
                            live.replace(work/'vm-pids-live.json')
                    except (l.Hold, OSError) as exc:
                        cancel = str(exc) if isinstance(exc, l.Hold) else f'{type(exc).__name__}:{exc.errno}'
                        l.save(output/'cancel', {'reason': cancel})
                        deadline = time.monotonic() + scaled(9)
                elif time.monotonic() >= deadline:
                    child.kill()
                    break
                time.sleep(.15)
            rc = child.wait(timeout=scaled(5))
        (output/PID_SOCKET).unlink()
        pids = groups.readback()
        l.save(work/'vm-pids.json', pids)
        l.save(work/'vm-sandbox-wait.json', {'code': rc, 'cancel': cancel, 'pid': child.pid})
    counters = {k: (cg/k).read_text().strip() for k in ('cpu.stat', 'memory.events', 'pids.events', 'memory.peak')}
    l.save(work/'vm-scope-counters.json', counters)
    l.need(cancel is None and stopped is None, cancel or stopped)
    fence(work, owner)
    attempt = output/'panel-attempt-error.json'
    l.need(rc == 0 or attempt.exists(), 'VM_SANDBOX_EXIT_' + str(rc))
    l.need(dict(x.split() for x in counters['memory.events'].splitlines())['oom_kill'] == '0' and
           dict(x.split() for x in counters['pids.events'].splitlines())['max'] == '0' and
           all(row['events']['max'] == 0 and row['remaining'] == 0 for row in pids.values()) and
           int(counters['memory.peak']) < int(l.VM_CAPS['memory.max']), 'VM_SCOPE_CAP_HIT')
    l.need(set(groups.joined) == set(l.ROLES), 'VM_CGROUP_ROSTER')
    waits = l.load(output/'waits.json')
    l.need(clean_disposal(waits) and
           not any(p.suffix in ('.qcow2', '.qmp', '.serial', '.seed') for p in output.iterdir()), 'VM_DISPOSAL')
    if rc != 0:
        error = l.load(attempt)
        l.need(set(error) == {'reason', 'phase', 'atNs'} and re.fullmatch(r'[A-Za-z0-9_:]{1,80}', error['reason']) and
               error['phase'] in (None, *ACTIVATION_PHASES) and error['atNs'] < waits['powerdownStartedNs'] and
               not any((output/name).exists() for name in ('panel-readiness.json', 'live-admission.json')),
               'VM_PANEL_INCOMPLETE_RECEIPT')
        raise l.Hold('VM_PANEL_INCOMPLETE:' + error['reason'])
    plan = l.load(output/'panel-seed.json')
    l.need(plan['candidateSha256'] == source['archiveSha256'] and plan['tools'] == panel_seed.INPUT_PINS and
           plan['dependenciesSha256'] == panel_seed.DEPENDENCY_PIN, 'VM_PANEL_SOURCE')
    admission = l.load(output/'live-admission.json')
    runtime = l.load(output/'runtime-substrate.json')
    panel = l.load(output/'panel-readiness.json')
    intent = l.load(output/'panel-probe-intent.json')
    keys = {'nonce', 'boot', 'payloadSha256'}
    catalogue = ACTIVATION_PHASES if exercise else PANEL_PHASES
    limit = scaled(min(MAX_ACTIVATION_SECONDS, panel_runtime.MAX_EXERCISE_SECONDS) if exercise else MAX_PANEL_SECONDS)
    l.need(set(intent) == keys | {'atNs', 'budgetSeconds'} and all(intent[k] == panel[k] for k in keys) and
           type(intent['budgetSeconds']) is int and 1 <= intent['budgetSeconds'] <= limit and
           runtime['atNs'] < intent['atNs'] < panel['atNs'], 'VM_PANEL_PROBE_INTENT')
    frames = (output/'panel-progress.jsonl').read_text().splitlines()
    phases = tuple(json.loads(frame) for frame in frames)
    labels = tuple(row['phase'] for row in phases)
    ats = (intent['atNs'], *(row['atNs'] for row in phases), panel['atNs'])
    l.need(bool(labels) and labels[0] == 'ACCEPTED' and all(set(row) == {'phase', 'atNs'} for row in phases) and
           len(labels) == len(set(labels)) and labels == tuple(p for p in catalogue if p in labels) and
           all(type(a) is int and a < b for a, b in zip(ats, ats[1:])) and
           (panel['status'] != panel_runtime.READY or labels == catalogue), 'VM_PANEL_PROGRESS_RECEIPT')
    check_receipts(l.load(output/'simultaneous.json'), runtime, admission,
                   waits, l.load(output/'seed-plan.json'), owner['boot'], panel, plan, activation=bool(exercise))
    if exercise:
        joined = l.load(output/'activation-receipt.json')
        identity = exercise in l.VM_IDENTITY_EXERCISES
        witness_path = output/(f'{exercise}-witness.json' if identity else 'fabric-control.json')
        ledger = l.load(witness_path)
        opening = l.load(output/'activation-live.json')
        l.need(opening['nonce'] == intent['nonce'] == joined['nonce'] == ledger['nonce'] == owner['nonce'] and
               opening['guests'] == admission['guests'] and
               runtime['atNs'] < opening['atNs'] < intent['atNs'] < joined['atNs'] <= panel['atNs'], 'VM_ACTIVATION_EPOCH')
        l.need(joined['reason'] is None and joined['case'] is not None and panel['status'] == panel_runtime.READY,
               joined['reason'] or (panel.get('reason') if panel['status'] != panel_runtime.READY else None) or 'VM_NATIVE_CASE_MISSING')
        result = {'status': 'NATIVE_CASE_JOINED', 'accel': accel, 'nonce': owner['nonce'],
                  'archiveSha256': source['archiveSha256'], 'originalWaitsSha256': l.digest(output/'waits.json')}
        if exercise == l.VM_ONBOARDING:
            from vm_onboarding_wizard import check_case as check_wizard_case
            progress_path = output/'activation-progress.jsonl'
            try:
                check_wizard_case(joined['case'], ledger['witnesses'], runtime['ssh'],
                                  [json.loads(line) for line in progress_path.read_text().splitlines()],
                                  nonce=owner['nonce'], after=intent['atNs'], before=joined['atNs'])
            except (RuntimeError, ValueError, KeyError, TypeError):
                raise l.Hold('VM_WIZARD_CASE') from None
            case_path = output/'onboarding-wizard-case.json'
            l.save(case_path, joined['case'])
            result.update(exercise=exercise, caseSha256=l.digest(case_path),
                          witnessSha256=l.digest(witness_path), progressSha256=l.digest(progress_path))
        elif identity:
            from vm_setup_identity import check_case as check_identity_case
            try:
                check_identity_case(joined['case'], ledger['witnesses'], runtime['ssh'],
                                    after=intent['atNs'], before=joined['atNs'])
                dispatches = [json.loads(line) for line in (output/'activation-progress.jsonl').read_text().splitlines()]
                marks = {r['phase']: r['atNs'] for r in ledger['witnesses']}
                order = ('tofu-before', 'no-consent', 'stale', 'tofu', 'expected-before', 'wrong-fingerprint')
                l.need(len(dispatches) == len(order) and all(
                    (event['phase'], event['operationId']) == (op['phase'], op['operationId']) and
                    marks[previous] < event['atNs'] < marks[op['phase']]
                    for event, op, previous in zip(dispatches, joined['case']['operations'], order)), 'VM_SETUP_IDENTITY_INTENTS')
            except (RuntimeError, ValueError, KeyError, TypeError):
                raise l.Hold('VM_SETUP_IDENTITY_CASE') from None
            case_path = output/'setup-identity-case.json'
            l.save(case_path, joined['case'])
            result.update(exercise=exercise, caseSha256=l.digest(case_path),
                          witnessSha256=l.digest(output/'setup-identity-witness.json'))
        else:
            progress_path = output/'activation-progress.jsonl'
            progress = [json.loads(line) for line in progress_path.read_text().splitlines()]
            errors = [json.loads(line) for line in (output/'panel-http-errors.jsonl').read_text().splitlines()]
            managed = 'vm_fork_managed.py' in source['harness']
            if exercise in l.VM_FIVE_EXERCISES:
                if exercise == l.VM_FIVE_INSERT:
                    check_insert_case(joined['case'],ledger,output/'native-evidence',progress,runtime['ssh'],
                                      source['harness']['r1_ppp.py'])
                elif exercise in l.VM_FIVE_RECOVERY:
                    check_recovery_case(joined['case'], ledger, output/'native-evidence', joined['recoveryEvidence'],
                                        boots=(opening['guests']['P']['boot'], opening['guests']['R1']['boot']),
                                        ppp_source=source['harness']['r1_ppp.py'], operation=exercise.rsplit('-',1)[-1])
                else:
                    check_five_case(joined['case'], ledger, output/'native-evidence', progress, runtime['ssh'])
                case_path = output/f'{exercise}-case.json'
                l.save(case_path, joined['case'])
                result.update(exercise=exercise, caseSha256=l.digest(case_path), progressSha256=l.digest(progress_path))
            else:
                check_case(joined['case'], ledger, output/'native-evidence', progress, errors, roles=runtime['ssh'], managed=managed)
                result.update(caseSha256=joined['case']['caseSha256'], r2PreparationSha256=joined['case']['r2PreparationSha256'])
                if managed:
                    result.update(exercise=l.VM_MANAGED_FORK)
                else:
                    mode = 'continuation' if exercise == l.VM_FORK_CONTINUATION else 'existing-grant'
                    check_l2tp_install_progress(progress, mode)
                    result.update(exercise=exercise, l2tpInstallPath=mode, progressSha256=l.digest(progress_path))
        l.save(work/'vm-joined.json', result)
        return
    raise l.Hold(admission['reason'])


def checked(*args, deadline=None):
    timeout = scaled(12) if deadline is None else min(scaled(12), deadline-time.monotonic())
    l.need(timeout > 0, 'VM_OBSERVATION_DEADLINE')
    return sp.run(args, stdin=sp.DEVNULL, capture_output=True, check=True, timeout=timeout).stdout


def gate():
    l.absent(WORK/'cancel', 'VM_SANDBOX_CANCELLED')


def connected(path, proc, deadline):
    while time.monotonic() < deadline:
        gate()
        l.need(proc.poll() is None, 'VM_EXIT_BEFORE_SOCKET:' + path.name)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(scaled(.25))
            sock.connect(str(path))
            pid, uid, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            l.need((pid, uid) == (proc.pid, os.getuid()) and proc.poll() is None, 'VM_SOCKET_PEER:' + path.name)
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            time.sleep(.12)
        except BaseException:
            sock.close()
            raise
    raise l.Hold('VM_SOCKET_TIMEOUT:' + path.name)


def qmp(path, proc, deadline=None):
    deadline = time.monotonic() + scaled(3) if deadline is None else min(deadline, time.monotonic()+scaled(3))
    with connected(path, proc, deadline) as sock, sock.makefile('rwb', buffering=0) as stream:
        sock.settimeout(scaled(1))
        l.need('QMP' in json.loads(stream.readline(32768)), 'VM_QMP_GREETING')
        out = []
        for command in ('qmp_capabilities', 'query-status', 'query-uuid', 'query-pci'):
            sock.sendall(json.dumps({'execute': command, 'id': command}).encode()+b'\n')
            while True:
                gate()
                l.need(time.monotonic() < deadline, 'VM_QMP_DEADLINE')
                row = json.loads(stream.readline(32768))
                if row.get('id') == command:
                    l.need('return' in row, 'VM_QMP_REFUSED:' + command)
                    out.append(row['return'])
                    break
        return out[1:]


def serial_line(vm, deadline, *, exiting=False):
    while time.monotonic() < deadline:
        if not exiting:
            gate()
        # The final queued ACK may still be on the already-pinned serial peer
        # after QEMU exits; live-attestation reads continue to require it live.
        l.need(exiting or vm['proc'].poll() is None, 'VM_EXIT_BEFORE_SERIAL:' + vm['role'])
        if b'\n' in vm['buffer']:
            line, vm['buffer'] = vm['buffer'].split(b'\n', 1)
            l.need(len(line) < SERIAL_LIMIT, 'VM_SERIAL_OVERSIZE:' + vm['role'])
            return line.decode('ascii')
        try:
            data = vm['socket'].recv(1024)
            l.need(data, 'VM_SERIAL_DISCONNECTED:' + vm['role'])
            vm['buffer'] += data
            l.need(len(vm['buffer'].split(b'\n', 1)[0]) < SERIAL_LIMIT, 'VM_SERIAL_OVERSIZE:' + vm['role'])
        except TimeoutError:
            pass
    raise l.Hold('VM_SERIAL_DEADLINE:' + vm['role'])


def guest_cmdline(command):
    # systemd-run-generator creates a oneshot. Its only job is to queue the
    # exec service; the serial worker owns POWEROFF and its exit actions.
    starter = ('/usr/bin/systemd-run --system --quiet --no-block '
               f'--unit={SEED_SERVICE} --service-type=exec --property=DefaultDependencies=no '
               '--property=SuccessAction=poweroff --property=FailureAction=poweroff -- ')
    line = (f'root=PARTUUID={PARTUUID} rw console=ttyS0,115200n8 loglevel=5 panic=-1 '
            'fstab=no cloud-init=disabled ip=none systemd.mask=ssh.socket '
            'systemd.mask=systemd-resolved.service systemd.mask=systemd-timesyncd.service '
            'systemd.mask=apparmor.service systemd.mask=apt-daily.timer systemd.mask=apt-daily-upgrade.timer '
            f'systemd.run_success_action=none systemd.run_failure_action=poweroff systemd.run="{starter}{command}"')
    l.need(len(line) < 2000, 'VM_CMDLINE_BOUND')
    return line


def compute_args(role, accel):
    l.need(role in l.ROLES, 'VM_COMPUTE_ROLE')
    l.need(accel in ('kvm', 'tcg'), 'VM_ACCEL')
    thread, cpus = ('multi', '2') if role == 'P' else ('single', '1')
    if accel == 'kvm':
        return ['-accel', 'kvm', '-cpu', 'host', '-smp', cpus]
    return ['-accel', f'tcg,thread={thread},tb-size=32', '-cpu', 'max', '-smp', cpus]


def qemu_file_caps(*, managed):
    # Managed R2 keeps its old ELF, a staged candidate and rollback scratch.
    return VM_FILE_CAP | ({'R2': 320 << 20} if managed else {})


def start_guest(role, overlays, seed, fabric, accel, *, file_cap, recovery=None):
    overlay = WORK/(role+'.qcow2')
    l.absent(overlay, 'VM_OVERLAY_EXISTS')
    try:
        checked('/tools/bin/qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', '/input/base.qcow2', str(overlay))
    finally:
        if os.path.lexists(overlay):
            overlays[overlay] = l.ident(overlay.lstat())
    chain = json.loads(checked('/tools/bin/qemu-img', 'info', '--backing-chain', '--output=json', str(overlay)))
    l.need(len(chain) == 2 and all(x['format'] == 'qcow2' and x['virtual-size'] == 3221225472 for x in chain) and
           chain[0]['full-backing-filename'] == chain[1]['filename'] == '/input/base.qcow2', 'VM_DISK_CHAIN:' + role)
    gid = str(uuid.uuid4())
    serial, qmp_path = WORK/(role+'.serial'), WORK/(role+'.qmp')
    args = ['/tools/bin/qemu-system-x86_64', '-no-user-config', '-nodefaults', '-name', 'testb-vm-'+role,
            '-machine', 'pc,smm=off', *compute_args(role, accel), '-m', f'{l.VM_RAM_MIB[role]}M', '-uuid', gid,
            '-nic', 'none', '-display', 'none', '-monitor', 'none', '-no-reboot',
            '-L', '/tools/share/qemu', '-L', '/tools/lib/qemu', '-bios', '/tools/share/seabios/bios-256k.bin',
            '-kernel', '/input/vmlinuz', '-initrd', '/input/initrd.img', '-append', guest_cmdline(seed['boot']),
            '-drive', f'file={overlay},if=none,id=osdisk,format=qcow2,cache=writeback',
            '-device', 'virtio-blk-pci,drive=osdisk,addr=0x6',
            '-drive', f'file={seed["disk"]},if=none,id=seed,format=raw,readonly=on',
            '-device', f'virtio-blk-pci,drive=seed,addr=0x7,serial=c3-testb-{role}',
            '-chardev', f'socket,id=att,path={serial},server=on,wait=off', '-serial', 'stdio', '-serial', 'chardev:att',
            '-qmp', f'unix:{qmp_path},server=on,wait=off', *QEMU_SECCOMP]
    l.verify(seed['disk'], seed['diskSha256'])
    if recovery is not None:
        cleanup, guests = recovery
        guest = dict(role=role, dmi=gid, serial=serial, qmp=qmp_path, buffer=b'', overlay=overlays[overlay])
        endpoint = fabric.take(role)
        log = None
        try:
            log = (WORK/(role+'.console')).open('xb')
            args += [*fabric.backend(endpoint), '-device', f'virtio-net-pci,id=fixture-nic,netdev=fixture,addr=0x8,romfile=,mac={mac(role)}']
            limits = resource.getrlimit(resource.RLIMIT_FSIZE)
            try:
                resource.setrlimit(resource.RLIMIT_FSIZE, (file_cap, limits[1]))
                guest['proc'] = sp.Popen(vm_exec_argv(role, args), stdin=sp.DEVNULL, stdout=log, stderr=log,
                                         pass_fds=(endpoint.fileno(),))
                guests.append(guest)
            finally:
                cleanup.attempt('restore-file-limit', resource.setrlimit, resource.RLIMIT_FSIZE, limits)
        finally:
            if log is not None:
                cleanup.attempt('close-guest-log', log.close)
            cleanup.attempt('close-guest-endpoint', endpoint.close)
        cleanup.finish()  # a cleanup-only failure stops further starts
        return
    with fabric.take(role) as endpoint, (WORK/(role+'.console')).open('xb') as log:
        args += [*fabric.backend(endpoint), '-device', f'virtio-net-pci,id=fixture-nic,netdev=fixture,addr=0x8,romfile=,mac={mac(role)}']
        limits = resource.getrlimit(resource.RLIMIT_FSIZE)
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_cap, limits[1]))
            proc = sp.Popen(vm_exec_argv(role, args), stdin=sp.DEVNULL, stdout=log, stderr=log,
                            pass_fds=(endpoint.fileno(),))
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, limits)
    return dict(role=role, proc=proc, dmi=gid, serial=serial, qmp=qmp_path, buffer=b'', overlay=overlays[overlay])


def check_inventory(row, role, nonce, dmi, seed, host_boot):
    l.need(row == {'role': role, 'nonce': nonce, 'boot': row.get('boot'), 'dmi': dmi, 'release': RELEASE,
                   'pid1': 'systemd', 'address': l.ROLES[role], 'mac': mac(role), 'slot': seed['slot'],
                   'filesSha256': seed['filesSha256']} and row['boot'] != host_boot and
           str(uuid.UUID(row['boot'], version=4)) == row['boot'], 'VM_ATTESTATION:' + role)


def serial_record(vm, tag, deadline):
    tag_actual, sep, record = serial_line(vm, deadline).partition(' ')
    l.need(tag_actual == tag and sep, 'VM_SERIAL_RECORD:' + vm['role'])
    return json.loads(record)


def attest(vms, seeds, host_boot, deadline):
    for vm in vms:
        vm['socket'] = connected(vm['serial'], vm['proc'], deadline)
    for vm in vms:
        l.need(serial_line(vm, deadline) == 'READY', 'VM_SERIAL_GREETING:' + vm['role'])
    for vm in vms:
        vm['challenge'] = uuid.uuid4().hex
        vm['socket'].sendall(vm['challenge'].encode()+b'\n')
    rows = {}
    for vm in vms:
        role = vm['role']
        row = serial_record(vm, 'ATTEST', deadline)
        check_inventory(row, role, vm['challenge'], vm['dmi'], seeds[role], host_boot)
        status, qid, pci = qmp(vm['qmp'], vm['proc'])
        devices = [(dev['qdev_id'], dev['class_info']['class']) for bus in pci for dev in bus['devices']]
        l.need(qid['UUID'] == vm['dmi'] and status['running'] is True and status['status'] == 'running' and
               [(device, cls) for device, cls in devices if cls >> 8 == 2] == [('fixture-nic', 0x0200)], 'VM_QMP_IDENTITY:' + role)
        rows[role] = {**row, 'pidInSandbox': vm['proc'].pid, 'overlayInode': vm['overlay'], 'pci': devices, 'qmpRunning': True}
    return rows


def qualify_runtime(vms, rows, seeds, host_boot, fabric, deadline):
    before = fabric.snapshot()
    portal, = (vm for vm in vms if vm['role'] == 'P')
    nonce = uuid.uuid4().hex
    gate()
    portal['socket'].sendall(f'SSH {nonce}\n'.encode())
    remote = serial_record(portal, 'SSH', deadline)
    after = fabric.snapshot()
    check_stock_ssh(rows, seeds, host_boot, nonce, remote, before, after)
    return {'status': SUBSTRATE, 'challenge': nonce, 'sshFrom': 'P', 'ssh': remote,
            'before': before, 'after': after, 'atNs': time.monotonic_ns()}


def check_stock_ssh(rows, seeds, host_boot, nonce, remote, before, after):
    l.need(set(remote) == set(before) == set(after) == set(seeds) == set(rows) == set(l.ROLES) and
           re.fullmatch(r'[0-9a-f]{32}', nonce) and nonce not in {r['nonce'] for r in rows.values()}, 'VM_SSH_ROSTER')
    for role, result in remote.items():
        check_inventory(result, role, nonce, rows[role]['dmi'], seeds[role], host_boot)
        l.need(result['boot'] == rows[role]['boot'] and
               all(type(book[role][k]) is int and book[role][k] >= 0 for book in (before, after)
                   for k in ('rx', 'tx', 'undelivered', 'rejected')) and
               all(after[role][k] > before[role][k] for k in ('rx', 'tx')) and
               after[role]['undelivered'] == before[role]['undelivered'], 'VM_SSH_BOOKENDS:' + role)


def check_panel(reply, plan, boot, nonce):
    base = {'nonce', 'boot', 'payloadSha256', 'status', 'waits', 'disposed'}
    l.need(isinstance(reply, dict) and base <= set(reply) and isinstance(reply['waits'], dict), 'VM_PANEL_SHAPE')
    l.need(reply['nonce'] == nonce and re.fullmatch(r'[a-f0-9]{32}', nonce) and reply['boot'] == boot and
           reply['payloadSha256'] == plan['payloadSha256'] and type(reply['disposed']) is bool and
           set(reply['waits']) <= set(panel_runtime.PORTS) and all(type(rc) is int for rc in reply['waits'].values()),
           'VM_PANEL_IDENTITY')
    if reply['status'] == 'HOLD':
        l.need(set(reply) == base | {'reason'} and isinstance(reply['reason'], str) and
               re.fullmatch(r'[A-Za-z0-9_]{1,80}', reply['reason']), 'VM_PANEL_HOLD')
        return
    l.need(set(reply) == base | {'candidateSha256', 'indexSha256', 'version', 'replicaSetId', 'majoritySeedVerified',
                               'checks', 'openingCensus'} and
           reply['status'] == panel_runtime.READY and all(reply[k] == plan[k] for k in ('candidateSha256', 'indexSha256', 'version')) and
           reply['disposed'] is True and reply['majoritySeedVerified'] is True and re.fullmatch(r'[a-f0-9]{24}', reply['replicaSetId']) and
           reply['waits'] == dict.fromkeys(panel_runtime.PORTS, 0) and reply['checks'] == panel_runtime.HTTP_CHECKS and
           all(type(status) is int for status in reply['checks'].values()) and panel_runtime.opening_empty(reply['openingCensus']),
           'VM_PANEL_READINESS')


def panel_phase(line, nonce, previous, catalogue=PANEL_PHASES):
    fields = line.split(' ')
    l.need(len(fields) == 3 and fields[:2] == ['PANEL_PHASE', nonce] and fields[2] in catalogue,
           'VM_PANEL_PHASE_FRAME')
    phase = fields[2]
    l.need(phase == 'ACCEPTED' if previous is None else catalogue.index(phase) > catalogue.index(previous),
           'VM_PANEL_PHASE_ORDER')
    return phase


def decode_panel(line):
    try:
        reply = json.loads(line[6:])
    except (ValueError, RecursionError):
        raise l.Hold('VM_PANEL_TERMINAL_FRAME') from None
    l.need(isinstance(reply, dict), 'VM_PANEL_TERMINAL_FRAME')
    return reply


def decode_frame(line, tag, *, unique_keys=False):
    def unique(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError('duplicate frame key')
        return value

    try:
        row = json.loads(line[len(tag)+1:], object_pairs_hook=unique if unique_keys else None)
    except (ValueError, RecursionError):
        raise l.Hold('VM_ACTIVATION_JSON') from None
    l.need(type(row) is dict, 'VM_ACTIVATION_JSON')
    return row


def receive_panel_log(first, nonce, next_line, *, http_seq=None):
    tag = 'PANEL_LOG' if http_seq is None else 'PANEL_HTTP_ERROR'
    name, count, sha = (first.get(k) for k in ('name', 'count', 'sha256'))
    limit = panel_runtime.LOG_LIMIT if http_seq is None else panel_runtime.HTTP_ERROR_LIMIT
    l.need((name in ('panel', 'bootstrap', 'health-ps', 'fork-ppp-ike', 'fork-ppp-ppp', 'fork-ppp-fabric',
                     'fork-ppp-lac-stop') if http_seq is None else name == str(http_seq)) and
           type(count) is int and 1 <= count <= (limit + LOG_CHUNK - 1) // LOG_CHUNK and
           type(sha) is str and re.fullmatch(r'[a-f0-9]{64}', sha), 'VM_PANEL_LOG_HEADER')
    raw = bytearray()
    row = first
    for index in range(count):
        if index:
            line = next_line()
            l.need(line.startswith(tag+' '), 'VM_PANEL_LOG_INCOMPLETE')
            row = decode_frame(line, tag)
        l.need(row.keys() == {'nonce','name','count','sha256','index','body'} and
               (row['nonce'], row['name'], row['count'], row['sha256'], row['index']) == (nonce,name,count,sha,index) and
               type(row['count']) is type(row['index']) is int and type(row['body']) is str, 'VM_PANEL_LOG_SEQUENCE')
        try:
            part = base64.b64decode(row['body'], validate=True)
        except (ValueError, binascii.Error):
            raise l.Hold('VM_PANEL_LOG_ENCODING') from None
        l.need(len(part) <= LOG_CHUNK and (index == count-1 or len(part) == LOG_CHUNK), 'VM_PANEL_LOG_CHUNK')
        raw.extend(part)
    l.need(len(raw) <= limit and len(raw.splitlines()) <= panel_runtime.LOG_LINES and
           hashlib.sha256(raw).hexdigest() == sha, 'VM_PANEL_LOG_CONTENT')
    return name, bytes(raw)


def receive_recovery_evidence(first, nonce, sequence, next_line):
    tag = 'PANEL_EVIDENCE'
    pin, kind, count = (first.get(k) for k in ('sha256', 'kind', 'count'))
    l.need(type(pin) is str and re.fullmatch(r'[a-f0-9]{64}', pin) and
           type(kind) is str and kind in RECOVERY_KINDS and type(count) is int and
           1 <= count <= (EVIDENCE_MAX+LOG_CHUNK-1)//LOG_CHUNK, 'FIVE_RECOVERY_EVIDENCE_CHUNK')
    raw = bytearray()
    row = first
    for index in range(count):
        if index:
            line = next_line()
            l.need(line.startswith(tag+' '), 'FIVE_RECOVERY_EVIDENCE_CHUNK')
            row = decode_frame(line, tag, unique_keys=True)
        l.need(row.keys() == {'nonce','seq','kind','sha256','count','index','body'} and
               (row['nonce'], row['seq'], row['kind'], row['sha256'], row['count'], row['index']) ==
               (nonce, sequence, kind, pin, count, index) and
               type(row['seq']) is type(row['count']) is type(row['index']) is int and type(row['body']) is str,
               'FIVE_RECOVERY_EVIDENCE_CHUNK')
        try:
            part = base64.b64decode(row['body'], validate=True)
        except (ValueError, binascii.Error):
            raise l.Hold('FIVE_RECOVERY_EVIDENCE_CHUNK') from None
        l.need(0 < len(part) <= LOG_CHUNK and (index == count-1 or len(part) == LOG_CHUNK),
               'FIVE_RECOVERY_EVIDENCE_CHUNK')
        raw.extend(part)
    data = bytes(raw)
    return data, check_evidence(pin, data, recovery=True)


def panel_http_error(raw):
    try:
        row = json.loads(raw)
    except (ValueError, RecursionError):
        raise l.Hold('VM_PANEL_HTTP_ERROR_JSON') from None
    fixed = type(row) is dict and row.get('fixed') is True
    keys = {'method','path','status','operationId','error','message','truncated'}
    l.need(type(row) is dict and row.keys() == (keys | {'fixed'} if fixed else keys) and
           row['method'] in ('GET','POST','PUT','DELETE') and
           (row['path'] is None or type(row['path']) is str and re.fullmatch(panel_runtime.HTTP_ERROR_PATH, row['path'])) and
           ((fixed and row['status'] is None) or (type(row['status']) is int and 100 <= row['status'] <= 599 and
                                                (fixed or not 200 <= row['status'] < 300))) and
           (row['operationId'] is None or type(row['operationId']) is str and
            re.fullmatch(panel_runtime.OPERATION_ID, row['operationId'])) and
           type(row['error']) is dict and row['error'].keys() == {'code','check'} and
           all(row['error'][k] is None or type(row['error'][k]) is str and re.fullmatch(pattern, row['error'][k])
               for k, pattern in (('code', panel_runtime.HTTP_ERROR_CODE), ('check', panel_runtime.HTTP_ERROR_CHECK))) and
           (row['message'] is None or type(row['message']) is str and not panel_runtime.HTTP_ERROR_PRIVATE.search(row['message'])) and
           type(row['truncated']) is bool, 'VM_PANEL_HTTP_ERROR_SHAPE')
    if fixed:
        try:
            panel_runtime._five_json(raw)  # Refuse duplicate keys on fixed diagnostic frames as well.
        except (ValueError, RuntimeError):
            raise l.Hold('VM_PANEL_HTTP_ERROR_JSON') from None
        code = row['error']['code']
        l.need(code in panel_runtime.FIXED_HTTP_CODES and row['message'] is None and row['error']['check'] is None and
               row['truncated'] == (code == 'PANEL_HTTP_TRUNCATED') and
               (row['status'] is not None or code not in ('PANEL_HTTP_JSON', 'PANEL_HTTP_METADATA')),
               'VM_PANEL_HTTP_ERROR_SHAPE')
    return row


def check_harness(harness, activation, exercise=l.VM_EXERCISE):
    expected = set(l.harness_modules(exercise))
    if activation:
        expected.update(l.exercise_modules(harness, exercise))
    l.need(type(harness) is dict and set(harness) == expected and all(type(v) is str and
           re.fullmatch(r'[a-f0-9]{64}', v) for v in harness.values()), 'VM_HARNESS_ROSTER')


def carrier_roster():
    from simple_fork_baseline import EDGES
    from simple_fork_scenario import PAIRS
    ports = {(dst, src): port for src,dst,port in EDGES}
    l.need(set(ports) == set(PAIRS) and len(ports) == len(EDGES) == 3 and len(set(ports.values())) == 3 and
           all(type(p) is int and p in TEST_TUNNEL_PORTS for p in ports.values()), 'VM_FAULT_ROSTER')
    return tuple((*pair, ports[pair]) for pair in PAIRS)


def same_carrier(carrier, row):
    return all(row.get(k) == carrier[k] for k in ('dialer', 'listener', 'port'))


class FaultBridge:
    """Serial RPC server for one existing Fabric and one original owner."""

    def __init__(self, fabric, nonce, deadline, record=lambda _: None, *, allow_cuts=True, exercise=None):
        self.fabric, self.nonce, self.deadline, self.record = fabric, nonce, deadline, record
        self.insert = exercise == l.VM_FIVE_INSERT
        self.roster = (INSERT_MIDDLE_CARRIER,) if self.insert else carrier_roster()
        self.current, self.seq, self.snapshots = None, 0, 0
        self.spent, self.receipts, self.unwound = [], [], False
        self.allow_cuts = allow_cuts
        self.exercise = exercise
        self.insert_inventory = (None,None)
        self.insert_deleted = None
        self.insert_no_direct = None
        self.insert_points, self.insert_observed = {}, []

    def __enter__(self):
        return self

    def close_current(self):
        assert self.current is not None
        carrier, ctx, observe = self.current
        self.current = None
        ctx.__exit__(None, None, None)  # physically restore before serial acknowledgement
        result = observe()
        l.need(same_carrier(carrier, result) and result['active'] is False, 'VM_FAULT_RESTORE')
        self.receipts.append(result)
        self.record({'kind': 'restored', 'carrier': carrier, 'receipt': result, 'unwound': self.unwound})
        return result

    def __exit__(self, *_):
        if self.current is not None:
            self.unwound = True
            self.close_current()

    def confirm_insert_delete(self, operation_id):
        # Called only after qualify_panel accepts and fsyncs the nonce-bound event.
        l.need(self.insert and self.insert_deleted is None and all(self.insert_inventory),
               'VM_INSERT_CUT_UNARMED')
        self.insert_deleted = operation_id, self.insert_inventory

    def handle(self, row, *, evidence_root=None):
        gate()
        l.need(type(row) is dict and row.get('nonce') == self.nonce and type(row.get('seq')) is int and
               row['seq'] == self.seq+1 and row['seq'] <= 24 and time.monotonic() < self.deadline, 'VM_FAULT_FRAME')
        self.seq += 1
        op = row.get('op')
        keys = {'nonce', 'seq', 'op'}
        if op == 'snapshot':
            l.need(row.keys() == keys and self.snapshots == 0 and not self.spent, 'VM_FAULT_SNAPSHOT')
            self.snapshots += 1
            result = self.fabric.snapshot()
        else:
            l.need(self.allow_cuts and op in ('cut', 'observe', 'restore') and row.keys() == keys | {'carrier'} |
                   ({'seconds'} if op == 'cut' else set()), 'VM_FAULT_COMMAND')
            carrier = row['carrier']
            pin_field = 'armEvidenceSha256' if self.insert else 'listenerProofSha256'
            carrier_keys = {'dialer','listener','port','linkId',pin_field} | ({'operationId'} if self.insert else set())
            l.need(type(carrier) is dict and carrier.keys() == carrier_keys and
                   type(carrier['port']) is int and all(type(carrier[k]) is str for k in carrier_keys - {'port'}) and
                   re.fullmatch(r'[a-f0-9]{24}', carrier['linkId']) and re.fullmatch(r'[a-f0-9]{64}', carrier[pin_field]) and
                   (not self.insert or re.fullmatch(panel_runtime.OPERATION_ID, carrier['operationId'])),
                   'VM_FAULT_CARRIER')
            if op == 'cut':
                seconds = row['seconds']
                l.need(self.current is None and len(self.spent) < len(self.roster) and
                       (carrier['dialer'], carrier['listener'], carrier['port']) == self.roster[len(self.spent)] and
                       all(carrier['linkId'] != prior['linkId'] for prior in self.spent), 'VM_FAULT_CARRIER')
                l.need(type(seconds) in (int, float) and .01 <= seconds <= min(MAX_CUT_SECONDS, self.deadline-time.monotonic()),
                       'VM_FAULT_BOUND')
                if self.insert:
                    l.need(evidence_root is not None and self.insert_deleted is not None and
                           self.insert_deleted == (carrier['operationId'], self.insert_inventory), 'VM_INSERT_CUT_UNARMED')
                    check_insert_cut_evidence(evidence_root, carrier, self.insert_inventory)
                    if self.insert_no_direct is not None:
                        direct = read_evidence(evidence_root,self.insert_no_direct,'five-insert-no-direct-b')
                        after = read_evidence(evidence_root,self.insert_inventory[-1],'five-insert-inventory')
                        check_insert_no_direct(direct,after)
                self.spent.append(carrier)
                self.record({'kind': 'intent', 'seq': self.seq, 'carrier': carrier, 'seconds': seconds})
                gate()
                l.need(seconds <= self.deadline-time.monotonic(), 'VM_FAULT_BOUND')
                ctx = self.fabric.cut_carrier(carrier['dialer'], carrier['listener'], carrier['port'], seconds=seconds)
                observe = ctx.__enter__()
                self.current = (carrier, ctx, observe)
                result = observe()
                l.need(same_carrier(carrier, result) and result['active'] is True, 'VM_FAULT_ACTIVATE')
            else:
                l.need(self.current is not None and self.current[0] == carrier, 'VM_FAULT_CARRIER')
                assert self.current is not None
                result = self.current[2]() if op == 'observe' else self.close_current()
                l.need(same_carrier(carrier, result), 'VM_FAULT_RECEIPT')
                if self.insert and op=='observe':
                    self.insert_observed.append(result)
        return {'nonce': self.nonce, 'seq': self.seq, 'op': op, 'result': result}

    def receipt(self):
        return {'nonce': self.nonce, 'carriers': self.spent, 'restores': self.receipts,
                'snapshots': self.snapshots, 'unwound': self.unwound, 'atNs': time.monotonic_ns()} | (
                {'cutPoints':self.insert_points,'cutObserved':self.insert_observed,'noDirectBSha256':self.insert_no_direct}
                if self.insert else {})


def activation_fault_bridge(fabric, nonce, deadline, exercise, *, record):
    return FaultBridge(fabric, nonce, deadline, record=record,
                       allow_cuts=exercise not in (l.VM_FIVE_ORDINARY, *l.VM_FIVE_RECOVERY), exercise=exercise)


def read_evidence(root, pin, kind):
    l.need(type(pin) is str and re.fullmatch(r'[a-f0-9]{64}', pin), 'VM_NATIVE_EVIDENCE_PIN')
    path = root/(pin+'.json')
    l.verify(path, pin)
    row = l.load(path)
    l.need(type(row) is dict and row.get('kind') == kind, 'VM_NATIVE_EVIDENCE_KIND')
    return row


def check_recovery_case(case, ledger, evidence_root, evidence, *, boots=None, ppp_source=None, operation):
    l.need(ledger['carriers'] == ledger['restores'] == [] and ledger['unwound'] is False, 'FIVE_RECOVERY_FABRIC')
    l.need(type(evidence) is dict and 1 <= len(evidence) <= EVIDENCE_COUNT and all(
        type(pin) is str and re.fullmatch(r'[a-f0-9]{64}', pin) and type(kind) is str and kind in RECOVERY_KINDS
        for pin, kind in evidence.items()),
        'FIVE_RECOVERY_EVIDENCE_ROSTER')
    loaded = set()

    def load(pin, kind=None):
        l.need(type(pin) is str and pin in evidence and (kind is None or evidence[pin] == kind),
               'FIVE_RECOVERY_EVIDENCE_REFERENCE')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        path = evidence_root/(pin+'.json')
        fd = os.open(path, flags)
        with os.fdopen(fd, 'rb') as stream:
            before = os.fstat(stream.fileno())
            l.need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600 and
                   before.st_uid == os.getuid() and before.st_nlink == 1 and
                   0 < before.st_size <= EVIDENCE_MAX, 'FIVE_RECOVERY_EVIDENCE_FILE')
            raw = stream.read(EVIDENCE_MAX+1)
            l.need(len(raw) == before.st_size and
                   _five_stamp(os.fstat(stream.fileno())) == _five_stamp(before) == _five_stamp(path.lstat()),
                   'FIVE_RECOVERY_EVIDENCE_FILE')
        l.need(check_evidence(pin, raw, recovery=True) == evidence[pin], 'FIVE_RECOVERY_EVIDENCE_KIND')
        loaded.add(pin)
        return recovery_object(raw)

    try:
        from vm_five_recovery import validate_book

        recovery_case(case, evidence, operation=operation)
        book = load(case['bookSha256'], 'five-recovery-book')
        if boots is not None or ppp_source is not None:
            ppp = book['ppp']
            l.need((ppp['pBoot'], ppp['r1Boot']) == boots and ppp['r1SourceSha256'] == ppp_source,
                   'FIVE_RECOVERY_GUEST_GENERATION')
        l.need(validate_book(case, load) is not False, 'FIVE_RECOVERY_CASE')
        l.need(loaded == evidence.keys(), 'FIVE_RECOVERY_EVIDENCE_ROSTER')
    except (RuntimeError, OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, ImportError) as exc:
        raise l.Hold(str(exc) if recovery_reason(str(exc)) else 'FIVE_RECOVERY_EVIDENCE_READBACK') from None


def check_insert_cut_evidence(root, carrier, inventory_pins):
    """Bind the typed DELETE arm to the old wire and four surviving stock wires."""
    code = 'VM_INSERT_CUT_EVIDENCE'
    try:
        before_pin, after_pin = inventory_pins
        arm = read_evidence(root, carrier['armEvidenceSha256'], 'five-insert-cut-arm')
        l.need((arm['operationId'], arm['middleLinkId'], arm['inventorySha256']) ==
               (carrier['operationId'], carrier['linkId'], after_pin), code)
        before = read_evidence(root, before_pin, 'five-insert-inventory')
        inventory = read_evidence(root, after_pin, 'five-insert-inventory')
        native, links, settings = (inventory[k] for k in ('native','links','cardSettings'))
        def hex_value(value, width):
            return type(value) is str and re.fullmatch(r'[a-f0-9]{%d}' % width, value)
        l.need(type(settings) is dict and len(settings) == 5 and
               all(hex_value(k,24) and hex_value(v,64) for k,v in settings.items()) and
               type(native) is dict and native.keys() == l.ROLES.keys() and
               type(links) is dict and len(links) == 4 and arm['deletedLinkId'] not in links and carrier['linkId'] in links and
               all(hex_value(k,24) and type(v) is dict and v.keys() == {'sha256','epoch'} and
                   hex_value(v['sha256'],64) and hex_value(v['epoch'],32) for k,v in links.items()), code)
        old = arm['deletedLinkId']
        dialer, listener, port = INSERT_OLD_CARRIER
        dial, listen = before['native'][dialer]['bridge'], before['native'][listener]['main']
        bind = l.ROLES[listener]
        # Only settings commitments are carried by the two inventories. A
        # telemetry tick cannot move the host's before/after arm or hide drift.
        l.need(before['cardSettings'] == settings and before['pppIdentity'] == inventory['pppIdentity'] and
               before['links'].keys() == links.keys() | {old} and hex_value(before['links'][old]['epoch'],32) and
               [bind,port,'rebuild-rp-ingress-'+old[-8:]] in dial['out'] and
               any([port,'rebuild-rp-egress-'+old[-8:],addr] in listen['in'] for addr in ('0.0.0.0',bind)) and
               str(port) in listen['owners'], code)
        suffixes = {k[-8:] for k in links}
        l.need(len(suffixes) == 4 and arm['deletedLinkId'][-8:] not in suffixes, code)
        expected = {r: {'in':set(), 'out':set(), 'refs':set(), 'owners':set()} for r in native}
        def active_slot(role):
            return 'bridge' if role in ('A','B') else 'main'
        seen = set()
        for dialer,listener,port in INSERT_POST_DELETE_CARRIERS:
            row, = (r for r in native[listener][active_slot(listener)]['in'] if r[0] == port)
            suffix = row[1].removeprefix('rebuild-rp-egress-')
            l.need(suffix in suffixes - seen and (port != INSERT_MIDDLE_CARRIER[2] or suffix == carrier['linkId'][-8:]) and
                   row[2] in ('0.0.0.0',l.ROLES[listener]), code)
            seen.add(suffix)
            rx, tx = expected[listener], expected[dialer]
            rx['in'].add((port,'rebuild-rp-egress-'+suffix,row[2]))
            rx['owners'].add(str(port))
            rx['refs'].update(('rebuild-rp-conn-'+suffix,'rebuild-rp-egress-'+suffix))
            tx['out'].add((l.ROLES[listener],port,'rebuild-rp-ingress-'+suffix))
            tx['refs'].update(('rebuild-rp-dial-'+suffix,'rebuild-rp-ingress-'+suffix))
        for role,slots in native.items():
            l.need(type(slots) is dict and slots.keys() == {'main','bridge'}, code)
            for name,slot in slots.items():
                l.need(type(slot) is dict and slot.keys() == {'profile','epoch','unit','in','out','refs','owners'}, code)
                wanted = expected[role] if name == active_slot(role) else {k:set() for k in expected[role]}
                for k in ('in','out','refs'):
                    rows = slot[k]
                    l.need(type(rows) is list and len(rows) == len(wanted[k]) and
                           set(map(tuple, rows) if k != 'refs' else rows) == wanted[k], code)
                owners = slot['owners']
                l.need(type(owners) is dict and owners.keys() == wanted['owners'] and
                       all(type(v) is list and len(v) == 2 and v[0] in ('::','0.0.0.0',l.ROLES[role]) and
                           type(v[1]) is int and v[1] > 0 for v in owners.values()), code)
                if name == active_slot(role):
                    epoch, unit = slot['epoch'], slot['unit']
                    l.need(hex_value(slot['profile'],64) and type(epoch) is list and len(epoch) == 2 and
                           type(epoch[0]) is int and epoch[0] > 1 and type(epoch[1]) is str and epoch[1].isdigit() and
                           unit['ActiveState'] == 'active' and unit['SubState'] == 'running' and
                           unit['MainPID'] == str(epoch[0]) and hex_value(unit['InvocationID'],32) and
                           unit['InvocationID'] != '0'*32, code)
    except (l.Hold, OSError, AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise l.Hold(code) from None


def check_insert_no_direct(direct, inventory):
    from vm_fork_traffic import insert_wires
    wires = direct['wires']
    rows = inventory['native']
    l.need(direct['r1Main']==rows['R1']['main'] and insert_wires(wires) and
           {(b,a,p) for a,b,p,_ in wires}==set(INSERT_POST_DELETE_CARRIERS) and
           {short for *_,short in wires}=={lid[-8:] for lid in inventory['links']} and all(
               [l.ROLES[a],port,'rebuild-rp-ingress-'+short] in rows[b]['bridge' if b in ('A','B') else 'main']['out']
               for a,b,port,short in wires), 'VM_INSERT_CUT_EVIDENCE')


def check_insert_case(case, ledger, root, progress, roles, observer_pin):
    """Independently join the retained P observations and host fabric receipt."""
    import vm_guest as guest
    import vm_five_insert as ins
    from vm_fork_ppp import INSERT_PPP_LABELS
    from r1_ppp_runner import validate_identity
    from vm_fork_traffic import LANES as targets
    code = 'VM_INSERT_CASE_PROOF'
    def read(pin, kind):
        return read_evidence(root,pin,kind)
    def need(ok):
        l.need(ok,code)
    def ns(n):
        return type(n) is int and 0 < n < 2**63
    try:
        expected_pins = {'armSha256':'five-insert-cut-arm','noDirectBSha256':'five-insert-no-direct-b',
                         'blockedSha256':'five-insert-point','recoveredSha256':'five-insert-point',
                         'pppIdentitySha256':'five-insert-ppp-identity'}
        evidence = {case[k]:read(case[k],kind)['kind'] for k,kind in expected_pins.items()}
        evidence.update({pin:read(pin,'five-insert-write')['kind'] for pin in case['writes'].values()})
        guest.insert_case(case,evidence)
        need(not any(row.get('kind') == 'insert-card-drift' for row in progress))
        need(ledger['unwound'] is False and len(ledger['carriers'])==len(ledger['restores'])==len(ledger['cutObserved'])==1 and
             ledger['cutPoints']=={'cut-during':case['blockedSha256'],'cut-restored':case['recoveredSha256']} and
             ledger['noDirectBSha256']==case['noDirectBSha256'])
        carrier, = ledger['carriers']
        restore, = ledger['restores']
        observed, = ledger['cutObserved']
        need(carrier['armEvidenceSha256']==case['armSha256'] and ins.cut_row(restore,active=False,require_drops=True) and
             ins.cut_row(observed,active=True,require_drops=True) and
             all(observed[k]==restore[k] for k in ('activatedNs','expiresNs')) and
             all(restore['drops'][k]>=n for k,n in observed['drops'].items()) and
             ins.traffic.digest(ins.traffic.encode(restore))==case['cutReceiptSha256'])
        arm = read(case['armSha256'],'five-insert-cut-arm')
        native = read(arm['inventorySha256'],'five-insert-inventory')
        direct = read(case['noDirectBSha256'],'five-insert-no-direct-b')
        check_insert_no_direct(direct,native)
        need(direct['boot']==roles['R1']['boot'] and
             (carrier['operationId'],carrier['linkId'])==(arm['operationId'],arm['middleLinkId']))
        identity = read(case['pppIdentitySha256'],'five-insert-ppp-identity')
        p, r1, checks = identity['p'], identity['r1'], identity['checkpoints']
        validate_identity(r1,'ppp0')
        need((identity['pBoot'],identity['r1Boot'])==(roles['P']['boot'],roles['R1']['boot']) and
             identity['r1SourceSha256']==observer_pin and type(identity['sshExit']) is int and identity['sshExit']==0 and
             p==native['pppIdentity'] and set(p)=={'pid','start_ticks','ifindex','socket_inode','ids'} and
             all(ns(p[k]) for k in ('pid','start_ticks','ifindex','socket_inode')) and
             p['ids']==r1['l2tp']['ids'][2:]+r1['l2tp']['ids'][:2] and
             [r['label'] for r in checks]==['opening',*INSERT_PPP_LABELS,'closing'])
        q = {}
        previous, guest_ns = identity['callerIntentNs'], 0
        for row in checks:
            start, finish, stamp = (row[k] for k in ('callerBeforeNs','callerAfterNs','guestNs'))
            need(set(row)=={'label','callerBeforeNs','callerAfterNs','guestNs'} and
                 all(ns(v) for v in (previous,start,finish,stamp)) and previous<=start<=finish and guest_ns<stamp)
            q[row['label']] = (start,finish)
            previous, guest_ns = finish, stamp
        need(previous<=identity['callerJoinedNs']<=identity['callerIntentNs']+600_000_000_000)
        seen_nonce, seen_pin = set(), set()
        def point(pin, label, paths, blocked=False):
            row = read(pin,'five-insert-point')
            samples = row['samples']
            need(row['label']==label and set(samples)==set(ins.LANES))
            last = 0
            for lane in ins.LANES:
                entry = samples[lane]
                n, ep, start, stop = (entry[k] for k in ('nonce','evidenceSha256','startedNs','observedNs'))
                negative = blocked and lane!='geo'
                kind = 'five-insert-blocked' if negative else 'five-insert-ppp' if lane=='ppp' else 'five-insert-subscriber'
                proof = read(ep,kind)
                need(set(entry)=={'nonce','evidenceSha256','startedNs','observedNs'} and guest.literal(guest.NONCE,n) and
                     n not in seen_nonce and ep not in seen_pin and ns(start) and ns(stop) and last<=start<=stop and
                     proof['nonce']==n and proof['lane']==lane and tuple(proof['path'])==paths[lane] and
                     proof['epoch'].keys()==roles.keys() and all(proof['epoch'][r][0]==roles[r]['boot'] for r in roles))
                if lane=='ppp':
                    settings = proof['rpFilter']
                    need(settings.keys()=={'before','after'} and all(set(v)=={'all','ppp0'} and
                         all(type(x) is int and x in (0,1,2) for x in v.values()) for v in settings.values()) and
                         not any(settings['after'].values()))
                if negative:
                    attempt = proof['attempt']
                    finishes = proof['finish']
                    need(finishes.keys()=={'A','B'} and all(type(f) is dict and
                         f.keys()=={'accepted','nonceSeen','receipt','error'} and f['accepted'] is False and
                         f['nonceSeen'] is False and f['receipt'] is f['error'] is None for f in finishes.values()) and
                         type(attempt['tlsPayloadSent']) is int and attempt['tlsPayloadSent']>0 and
                         attempt['stage']=='tls' and attempt['refusal'] is not None)
                else:
                    origin = proof['origin']
                    want = 'A' if lane=='geo' else 'B'
                    host, addr = targets['geo' if lane=='geo' else 'default']
                    need((origin['gateway'],origin['nonce'],origin['host'],origin['local'][0])==(want,n,host,addr) and
                         (lane!='ppp' or bool(proof['access']['R1'])))
                seen_nonce.add(n)
                seen_pin.add(ep)
                last = stop
            return samples

        operations, last = {}, 0
        paths = dict(default=ins.OLD_DEFAULT,geo=ins.GEO,ppp=ins.OLD_PPP)
        final = dict(default=ins.NEW_DEFAULT,geo=ins.GEO,ppp=ins.NEW_PPP)
        for phase in ins.PHASES:
            row = read(case['writes'][phase],'five-insert-write')
            op = row['operationId']
            before = point(row['beforeSha256'],'before-'+phase,paths)
            if phase=='apply-middle':
                paths = final
            after = point(row['afterSha256'],'after-'+phase,paths)
            sequence = [last,q['before-'+phase][1],before['default']['startedNs'],before['ppp']['observedNs'],
                        q['dispatch-'+phase][0],q['dispatch-'+phase][1],
                        *(row[k] for k in ('dispatchNs','sentNs','replyReadNs','settledNs')),
                        after['default']['startedNs'],after['ppp']['observedNs'],q['after-'+phase][0]]
            need(row['phase']==phase and guest.literal(guest.INSERT_DELETE_OPERATION,op) and op not in operations and
                 guest.literal(r'[a-f0-9]{24}',row['linkId']) and sequence==sorted(sequence) and
                 row['upperBoundNs']=={lane:after[lane]['observedNs']-before[lane]['observedNs'] for lane in ins.LANES})
            operations[op] = (phase,row['linkId'])
            last = q['after-'+phase][1]
        need(operations[arm['operationId']]==('delete-old',arm['deletedLinkId']) and
             {link for phase,link in operations.values() if phase=='apply-middle'}=={arm['middleLinkId']})
        reported = [(r.get('kind'),r.get('phase'),r.get('operationId')) for r in progress
                    if r.get('operationId') in operations and r.get('kind') in ('intent','ack','journal','insert-delete-confirmed')]
        expected = [(kind,phase if kind!='journal' else None,op) for op,(phase,_) in operations.items()
                    for kind in ('intent','ack','journal')]+[('insert-delete-confirmed','delete-old',arm['operationId'])]
        need(reported==expected)
        cut = point(case['blockedSha256'],'cut-during',dict(default=(),geo=ins.GEO,ppp=()),blocked=True)
        recovery = point(case['recoveredSha256'],'cut-restored',final)
        need(last<=q['cut-during'][0]<=q['cut-during'][1]<=cut['default']['startedNs']<=cut['ppp']['observedNs']<=
             recovery['default']['startedNs']<=recovery['ppp']['observedNs']<=q['cut-restored'][0] and
             q['cut-restored'][1]<=q['verified'][0])
    except (RuntimeError, OSError, AttributeError, TypeError, KeyError, ValueError, IndexError):
        raise l.Hold(code) from None


def five_hold_fields(row, exercise):
    """Decode the ordinary worker's closed diagnostic labels, never a panel DTO."""
    kind, phase = row.get('kind'), row.get('phase')
    if kind not in ('five-ppp-count-hold','five-read-hold','five-write-unknown','five-ordinary-flow-hold'):
        return {}
    l.need(exercise in l.VM_FIVE_EXERCISES and type(phase) is str and
           row.keys() == {'nonce','seq','sha256','kind','phase'}, 'VM_FIVE_HOLD_EVENT')
    if kind == 'five-ordinary-flow-hold':
        l.need(phase in ('main','geo'), 'VM_FIVE_HOLD_EVENT')
        return {'check':phase,'reason':'flow-unproved'}
    if kind == 'five-write-unknown':
        l.need(phase in ('disable','remove'), 'VM_FIVE_HOLD_EVENT')
        return {'check':phase,'reason':'write-unknown'}
    if kind == 'five-read-hold':
        l.need(phase in ('install-majority','install-native','dial-chap','active-window','caller-observation','drain-native',
                         'disable-majority-preimage','disable-chap-preimage','disable-majority-postimage',
                         'disable-chap-postimage','remove-eligibility','remove-majority','remove-chap','remove-native'),
               'VM_FIVE_HOLD_EVENT')
        return {'check':phase,'reason':'read-unproved'}
    match = re.fullmatch(r'(zero|one|drain|disable)-(ack-unreadable|count-unavailable|count-mismatch|native-unproved)'
                         r'-o(null|0|[1-9][0-9]{0,3})-e([01])', phase)
    l.need(match is not None, 'VM_FIVE_HOLD_EVENT')
    check, reason, value, expected = match.groups()
    expected = int(expected)
    observed = None if value == 'null' else int(value)
    l.need(expected == int(check == 'one') and (observed is None or observed <= 2048) and
           (check != 'disable' or reason in ('ack-unreadable','count-mismatch')) and
           (reason != 'count-unavailable' or observed is None) and
           (reason != 'count-mismatch' or observed is not None and observed != expected) and
           (reason != 'ack-unreadable' or observed is None), 'VM_FIVE_HOLD_EVENT')
    return {'check':check,'reason':reason,'observed':observed,'expected':expected}


def check_five_case(case, ledger, evidence_root, progress, roles):
    from subscriber_flow import ORIGIN_PORTS
    from vm_fork_traffic import LANES

    five_case(case)
    l.need(ledger['carriers'] == ledger['restores'] == [] and ledger['unwound'] is False, 'VM_FIVE_UNEXPECTED_CUT')
    check_l2tp_install_progress(progress, 'existing-grant')
    node = case['relayNodeId']
    expected = [{'kind':'five-chap-install-preimage-joined', 'nodeId':node},
                *({'kind':'five-ppp-census', 'phase':phase, 'nodeId':node, 'boot':roles['R1']['boot'], 'activeSessions':n}
                  for n,phase in enumerate(('zero','one'))),
                {'kind':'five-ordinary-subscription', **{k:case[k] for k in ('operationId','batchId','flows')}},
                {'kind':'five-chap-complete', 'nodeId':node, 'inactivePrefixPreserved':True,
                 'workingBlockChanged':True, 'workingBlockRemoved':True}]
    def event_fields(row):
        return tuple(row.get(k) for k in ('kind','phase','operationId','sha256'))
    l.need([event_fields(row) for row in progress if row.get('kind','').startswith('five-')] == [
        event_fields({**row, 'sha256':hashlib.sha256(json.dumps(row,sort_keys=True,separators=(',',':')).encode()).hexdigest()})
        for row in expected], 'VM_FIVE_PROGRESS')
    branches = {'main':('default','B'), 'geo':('geo','A')}
    nonces = set()
    for label, (lane, exit_role) in branches.items():
        try:
            row = read_evidence(evidence_root, case['flows'][label], 'subscriber')
            req, origin, epoch = (row[k] for k in ('request','origin','epoch'))
            nonce, (host, addr) = req['nonce'], LANES[lane]
            target = row['target']
            l.need(req == {'phase':'baseline', 'lane':lane, 'nonce':nonce,
                           'target':{'host':host, 'tls_sha256':row['tlsSha256']}} and
                   re.fullmatch(r'[a-f0-9]{32}', nonce) and nonce not in nonces and
                   re.fullmatch(r'[a-f0-9]{64}', row['tlsSha256']) and type(target) is list and
                   len(target) == 2 and target[0] == addr and type(target[1]) is int and target[1] in ORIGIN_PORTS and
                   origin.keys() == {'gateway','host','nonce','local','peer','pid'} and
                   (origin['gateway'],origin['host'],origin['nonce'],origin['local']) == (exit_role,host,nonce,target) and
                   type(origin['pid']) is int and origin['pid'] > 1 and
                   origin['pid'] == epoch[exit_role][1]['epoch'][0] and row['path'] == ['P','R1',exit_role] and
                   epoch.keys() == roles.keys() and all(epoch[r][0] == spec['boot'] for r,spec in roles.items()),
                   'VM_FIVE_TRAFFIC_BINDING')
        except (AttributeError, IndexError, OSError, ValueError, KeyError, TypeError):
            raise l.Hold('VM_FIVE_TRAFFIC_BINDING') from None
        nonces.add(nonce)


def check_listener_evidence(carrier, root):
    l.need(type(carrier) is dict and carrier.keys() == {'dialer','listener','port','linkId','listenerProofSha256'} and
           type(carrier['port']) is int and (carrier['dialer'], carrier['listener'], carrier['port']) in carrier_roster() and
           type(carrier['linkId']) is str and re.fullmatch(r'[a-f0-9]{24}', carrier['linkId']), 'VM_FAULT_CARRIER')
    try:
        proof = read_evidence(root, carrier['listenerProofSha256'], 'listener')
        port, link, addr = carrier['port'], carrier['linkId'], l.ROLES[carrier['listener']]
        ingress, egress = 'rebuild-rp-ingress-'+link[-8:], 'rebuild-rp-egress-'+link[-8:]
        owner = proof['listener']['owners'][str(port)]
        l.need(proof['linkId'] == link and proof['leg'] == [port,egress,ingress] and
               [addr,port,ingress] in proof['dialer']['out'] and
               any(p == port and tag == egress and bind in ('0.0.0.0',addr) for p,tag,bind in proof['listener']['in']) and
               len(owner) == 2 and owner[0] in ('0.0.0.0','::',addr) and type(owner[1]) is int and owner[1] > 0,
               'VM_FAULT_LISTENER_EVIDENCE')
    except (OSError, ValueError, KeyError, TypeError):
        raise l.Hold('VM_FAULT_LISTENER_EVIDENCE') from None


def check_reserve_preparation(reserve, case, carriers, progress, errors, roles, *, managed=False):
    from simple_fork_baseline import RESERVE_BRIDGE_MISSING
    from simple_fork_scenario import PREVIEW
    baseline_op, observation, preview, apply = (reserve[k] for k in
        ('baselineOperationId','observationOperationId','previewOperationId','operationId'))
    add = case['addOperationId']
    tail = (case['previewOperationId'], *case['updates'].values()) if managed else (case['removeOperationId'],)
    ids = (baseline_op, observation, preview, apply, add, *tail)
    l.need(len(set(ids)) == len(ids) and carriers and
           reserve['anchorLinkId'] == carriers[0]['linkId'] and all(
               (row['boot'],row['dmi']) == (roles[role]['boot'],roles[role]['dmi'])
               for role,row in (('R1',reserve['r1']),('R2',reserve['before']),('R2',reserve['after']))),
           'VM_RESERVE_CARD_PREPARATION')
    order = ('baseline-settled','profile-snapshot-verified','baseline','r2-observation-intent','r2-observation-refused',
             'r2-card-preview-intent','r2-card-preview-verified','r2-card-apply-intent','r2-card-apply-ack',
             'r2-card-prepared','add-draft','add-preview','add-apply','add')
    suffix = () if managed else (tail[0], tail[0])
    if not managed:
        order += ('remove-apply','remove')
    rows = [r for r in progress if r.get('phase') in order and
            (r['phase'] not in ('baseline','add-draft','add-preview','add-apply','add','remove-apply','remove') or
             r.get('kind') == ({'baseline':'traffic','add':'settled','remove':'settled'}.get(r['phase'],'intent')))]
    add_preview = rows[11].get('operationId') if len(rows) == len(order) else None
    l.need(tuple(r['phase'] for r in rows) == order and
           tuple(r.get('operationId') for r in rows) == (baseline_op,baseline_op,None,observation,observation,
                 preview,preview,apply,apply,apply,None,add_preview,add,add,*suffix) and
           type(add_preview) is str and re.fullmatch(panel_runtime.OPERATION_ID, add_preview) and
           add_preview not in ids, 'VM_RESERVE_CARD_PHASE_ORDER')
    prepared = {'phase':'r2-card-prepared','operationId':apply,'evidenceSha256':case['r2PreparationSha256']}
    l.need(rows[9]['sha256'] == hashlib.sha256(json.dumps(prepared,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
           'VM_RESERVE_CARD_PHASE_EVIDENCE')
    refusals = [r for r in errors if r.get('operationId') == observation]
    l.need(len(refusals) == 1 and (refusal := refusals[0]).get('phase') == 'EXERCISE' and
           (refusal['method'],refusal['path'],refusal['status'],refusal['error']['code']) ==
           ('POST',PREVIEW,409,RESERVE_BRIDGE_MISSING) and rows[3]['atNs'] < refusal['atNs'] < rows[4]['atNs'],
           'VM_RESERVE_CARD_OBSERVATION')


def check_managed_progress(case, progress):
    from simple_fork_scenario import FAULT_LABELS
    from vm_fork_managed import r2_runtime_fields

    add, preview, updates = (case[k] for k in ('addOperationId','previewOperationId','updates'))
    expected = (
        ('settled','add',add), ('managed-progress','opening',add),
        ('managed-progress','fault',updates['fault']), ('managed-progress','rollback-verified',updates['fault']),
        ('managed-progress','xray',updates['xray']), ('managed-progress','reattested',updates['xray']),
        ('managed-progress','agent-upgrade',updates['agent-upgrade']),
        ('managed-progress','agent-current',updates['agent-current']),
        ('managed-progress','agent-no-restart',updates['agent-current']),
        ('intent','remove-draft',None), ('intent','remove-preview',preview),
        ('managed-progress','preview',preview), ('traffic','added',None),
        *(row for leg in FAULT_LABELS for row in (('intent',leg,None), ('traffic',leg+'-cut',None),
                                                ('traffic',leg+'-returned',None), ('fault-settled',leg,None))),
    )
    tracked = {row[:2] for row in expected}
    rows = [r for r in progress if r.get('kind') in ('managed-progress','managed-terminal') or
            (r.get('kind'), r.get('phase')) in tracked or r.get('phase') in ('remove-apply','remove','removed')]
    l.need(tuple((r.get('kind'),r.get('phase'),r.get('operationId')) for r in rows) == expected, 'VM_MANAGED_PROGRESS')
    r2 = []
    for row in rows:
        if row['kind'] == 'managed-progress' or row['phase'] == 'remove-preview':
            try:
                fields = r2_runtime_fields(row)
            except RuntimeError:
                raise l.Hold('VM_MANAGED_R2_PROGRESS') from None
            payload = {k: row[k] for k in ('kind','phase','operationId')} | fields
            l.need(row['sha256'] == hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
                   'VM_MANAGED_PROGRESS')
            if fields:
                r2.append(fields['r2Runtime'])
    rolled, updated = r2
    l.need(rolled['epoch'][0] != updated['epoch'][0] and int(rolled['epoch'][1]) < int(updated['epoch'][1]) and
           rolled['invocation'] != updated['invocation'] and rolled['runtime'] == updated['runtime'], 'VM_MANAGED_R2_PROGRESS')


def check_case(case, ledger, evidence_root, progress, errors, *, roles, managed=False):
    from simple_fork_scenario import FAULT_LABELS, PPP_LABELS, _Book
    from simple_fork_baseline import STOCK_DWELL_SECONDS
    from types import SimpleNamespace
    schema, last, extra = 'c3-test-b-simple-fork/v1', 'removeOperationId', set()
    if managed:
        from vm_fork_managed import MANAGED_PPP_LABELS, SCHEMA
        schema, last, extra, PPP_LABELS = SCHEMA, 'previewOperationId', {'updates'}, MANAGED_PPP_LABELS
    l.need(type(case) is dict and case.keys() == {'schema', 'addOperationId', last, 'faults',
           'caseSha256','pppSha256','pppCheckpoints','traffic','settled','restores','r2PreparationSha256'} | extra and
           case['schema'] == schema and case['faults'] == list(FAULT_LABELS) and
           case['pppCheckpoints'] == ['opening', *PPP_LABELS, 'closing'] and
           all(type(case[k]) is str and re.fullmatch(r'[a-f0-9]{64}', case[k]) for k in ('caseSha256','pppSha256')),
           'VM_NATIVE_CASE')
    ids = [case['addOperationId'], case[last]]
    settled = {'add': case['addOperationId']}
    if managed:
        updates = case['updates']
        l.need(type(updates) is dict and updates.keys() == {'fault','xray','agent-upgrade','agent-current'}, 'VM_NATIVE_CASE')
        ids.extend(updates.values())
    else:
        settled['remove'] = case[last]
    l.need(all(type(op) is str and re.fullmatch(panel_runtime.OPERATION_ID, op) for op in ids) and
           len(set(ids)) == len(ids) and case['settled'] == settled, 'VM_NATIVE_CASE')
    reserve = read_evidence(evidence_root, case['r2PreparationSha256'], 'r2-card-preparation')
    check_reserve_preparation(reserve, case, ledger['carriers'], progress, errors, roles, managed=managed)
    if managed:
        check_managed_progress(case, progress)
    phases = {'baseline', 'added', *(f'{leg}-{phase}' for leg in FAULT_LABELS for phase in ('cut','returned'))}
    if not managed:
        phases.add('removed')
    traffic = case['traffic']
    l.need(type(traffic) is dict and traffic.keys() == phases and
           all(type(rows) is list and len(rows) == 2 and all(type(x) is str and re.fullmatch(r'[a-f0-9]{64}', x)
               for x in rows) for rows in traffic.values()) and len({x for rows in traffic.values() for x in rows}) == 2*len(phases),
           'VM_NATIVE_TRAFFIC')
    for phase, pins in traffic.items():
        for lane, gateway, pin in zip(('geo','default'), ('A','B'), pins):
            proof = read_evidence(evidence_root, pin, 'subscriber')
            l.need(proof['request']['phase'] == phase and proof['request']['lane'] == lane and
                   proof['path'] == ['P','R2' if phase.endswith('-cut') else 'R1',gateway], 'VM_NATIVE_TRAFFIC_JOIN')
    l.need(ledger['unwound'] is False and ledger['snapshots'] == 1 and
           len(ledger['restores']) == len(ledger['carriers']) == len(case['restores']) == 3 and
           tuple((r['dialer'], r['listener'], r['port']) for r in ledger['carriers']) == carrier_roster(), 'VM_NATIVE_RESTORES')
    for label, carrier, restored, child in zip(FAULT_LABELS, ledger['carriers'], ledger['restores'], case['restores']):
        check_listener_evidence(carrier, evidence_root)
        if carrier['listener'] == 'R1':
            listener = read_evidence(evidence_root, carrier['listenerProofSha256'], 'listener')['listener']
            l.need(listener['profile'] == reserve['r1']['mainSha256'], 'VM_RESERVE_PRIMARY_MAIN_PIN')
        _Book.cut_receipt(lambda: restored, SimpleNamespace(**carrier), active=False)
        sha = hashlib.sha256(json.dumps(restored, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        clocks = ('reserveSwitchedNs', 'dwellLowerBoundNs', 'primaryHealthyOnReserveNs', 'primarySwitchedNs')
        l.need(sum(restored['drops'].values()) > 0 and type(child) is dict and
               child.keys() == {'label','linkId','receiptSha256', *clocks} and
               (child['label'], child['linkId'], child['receiptSha256']) == (label, carrier['linkId'], sha) and
               all(type(child[k]) is int and child[k] > 0 for k in clocks) and
               child[clocks[0]] < child[clocks[1]] < child[clocks[2]] and
               child[clocks[3]] >= child[clocks[2]] + STOCK_DWELL_SECONDS*1_000_000_000, 'VM_NATIVE_RESTORE_JOIN')


def check_l2tp_install_progress(progress, mode):
    intent = 'fork-ppp-panel-intent'
    expected = ((intent, 'probe'), (intent, 'verify'), (intent, 'confirm'),
                ('fork-ppp-grant-verified', None), ('fork-ppp-r1-units-before-install', None),
                ('fork-ppp-install-path', mode), (intent, 'install'), ('fork-ppp-install-verified', None),
                (intent, 'account'), ('fork-ppp-account-verified', None), (intent, 'psk'),
                ('fork-ppp-r1-opening-verified', None))
    kinds = {kind for kind, _ in expected} | {'fork-ppp-uncertain-read'}
    l.need(mode in ('existing-grant', 'continuation') and
           tuple((row.get('kind'), row.get('phase')) for row in progress if row.get('kind') in kinds) == expected,
           'VM_L2TP_INSTALL_PROGRESS')


def activation_command(nonce, budget, rows, seeds, runtime, relay, host_boot, *, continuation=False, recovery=None):
    l.need(recovery is None or recovery in ('apply','delete'), 'FIVE_RECOVERY_SCOPE')
    fields = ('role','nonce','boot','dmi','release','pid1','address','mac','slot','filesSha256')
    return serial_frame('ACTIVATE', {'nonce': nonce, 'budget': budget,
        'roles': {r: {k: row[k] for k in fields} for r,row in rows.items()}, 'seeds': seeds,
        'hostBoot': host_boot, 'sshChallenge': runtime['challenge'],
        'relay': None if relay is None else {k: relay[k] for k in ('role','archiveSha256')},
        **({'l2tpInstallContinuation': True} if continuation else {}),
        **({'fiveRecovery': recovery} if recovery else {})})


class SetupIdentityBridge:
    """Host-owned, read-only witness on the original joined serial channels."""
    def __init__(self, vms, rows, nonce, deadline, exercise=l.VM_SETUP_IDENTITY):
        self.vms, self.rows, self.nonce, self.deadline = {vm['role']: vm for vm in vms}, rows, nonce, deadline
        self.witnesses = []
        self.exercise = exercise

    def handle(self, row):
        if self.exercise == l.VM_ONBOARDING:
            from vm_onboarding_wizard import WITNESSES, validate_snapshot
        else:
            from vm_setup_identity import WITNESSES, validate_snapshot
        gate()
        seq = len(self.witnesses)+1
        l.need(row.keys() == {'nonce', 'seq', 'op', 'role', 'phase'} and row['nonce'] == self.nonce and
               type(row['seq']) is int and row['seq'] == seq <= len(WITNESSES) and row['op'] == 'setup-witness' and
               (row['role'], row['phase']) == WITNESSES[seq-1], 'VM_SETUP_WITNESS_REQUEST')
        role, phase = row['role'], row['phase']
        vm = self.vms[role]
        bound = min(self.deadline, time.monotonic()+scaled(7))
        l.need(time.monotonic() < bound and vm['proc'].poll() is None, 'VM_SETUP_WITNESS_LIVE')
        vm['setupWitnessPending'] = {'nonce': self.nonce, 'role': role, 'phase': phase}
        vm['socket'].sendall(f'SETUP_WITNESS {self.nonce} {phase}\n'.encode('ascii'))
        reply = decode_frame(serial_line(vm, bound), 'SETUP_WITNESS')
        l.need(reply.keys() == {'nonce', 'role', 'phase', 'snapshot'} and
               {k: reply[k] for k in ('nonce', 'role', 'phase')} == vm['setupWitnessPending'], 'VM_SETUP_WITNESS_FRAME')
        del vm['setupWitnessPending']
        try:
            validate_snapshot(reply['snapshot'], role, self.rows[role]['boot'])
        except (RuntimeError, ValueError, TypeError, KeyError):
            raise l.Hold('VM_SETUP_WITNESS_REFUSED:' + phase.replace('-', '_')) from None
        gate()
        self.witnesses.append({'role': role, 'phase': phase, 'atNs': time.monotonic_ns(), 'snapshot': reply['snapshot']})
        return {'nonce': self.nonce, 'seq': seq, 'op': row['op'], 'result': reply['snapshot']}


def recovery_hold_reason(reason):
    return recovery_reason(reason) or (type(reason) is str and re.fullmatch(
        r'(?:SIMPLE_FORK|PANEL|PPP|R1|SUBSCRIBER|FORK_PPP|FORK_TRAFFIC|SETUP_IDENTITY|WIZARD|FIVE_TOPOLOGY|FIVE_CLIENT)_[A-Z0-9_]{1,74}', reason) is not None)


def retain_recovery_hold(nonce, reason):
    try:
        l.save(WORK/'recovery-hold.json', {'nonce': nonce, 'reason': reason, 'atNs': time.monotonic_ns()})
    except OSError as exc:
        raise l.Hold(reason) from exc


def qualify_panel(vms, rows, plan, deadline, *, activation=None, bridge=None, managed=False, continuation=False):
    portal, = (vm for vm in vms if vm['role'] == 'P')
    l.need((activation is None) == (bridge is None), 'VM_ACTIVATION_BRIDGE')
    nonce = uuid.uuid4().hex if bridge is None else bridge.nonce
    gate()
    cap = scaled(MAX_PANEL_SECONDS if activation is None else min(MAX_ACTIVATION_SECONDS, panel_runtime.MAX_EXERCISE_SECONDS))
    budget = min(cap, int(deadline-time.monotonic())-scaled(PANEL_RETURN_SECONDS))
    l.need(budget >= 1, 'VM_PANEL_NO_STARTUP_BUDGET')
    progress = portal['panelProgress'] = {'nonce': nonce, 'phase': None, 'pending': True}
    catalogue = PANEL_PHASES
    joined = {'nonce': nonce, 'case': None, 'reason': None}
    identity = isinstance(bridge, SetupIdentityBridge)
    insert = getattr(bridge, 'exercise', None) == l.VM_FIVE_INSERT
    exercise = getattr(bridge, 'exercise', None)
    recovery = exercise in l.VM_FIVE_RECOVERY
    recovery_kind = exercise.rsplit('-',1)[-1] if recovery else None
    l.need(not recovery or (activation is not None and not (identity or managed or continuation)), 'FIVE_RECOVERY_SCOPE')
    l.need(not managed or (activation is not None and not identity), 'VM_MANAGED_MODE')
    l.need(not continuation or (activation is not None and not identity and not managed), 'VM_L2TP_INSTALL_PATH')
    if activation is not None:
        catalogue = ACTIVATION_PHASES
        progress['catalogue'] = catalogue
    l.save(WORK/'panel-probe-intent.json', {'nonce': nonce, 'boot': rows['P']['boot'],
           'payloadSha256': plan['payloadSha256'], 'atNs': time.monotonic_ns(), 'budgetSeconds': budget})
    phases = []
    events = 0
    proof_count = 0
    recovery_evidence = {}
    http_seq = 0
    exported_logs = set()
    exercise_log = False
    evidence_root = WORK/'native-evidence'
    if activation is not None:
        evidence_root.mkdir(mode=0o700)
    with ExitStack() as stack:
        log = stack.enter_context((WORK/'panel-progress.jsonl').open('x', encoding='ascii'))
        event_log = stack.enter_context((WORK/'activation-progress.jsonl').open('x', encoding='ascii')) if activation is not None else None
        directory = stack.enter_context(l.directory_fd(WORK))
        http_fd = os.open('panel-http-errors.jsonl', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        http_log = stack.enter_context(os.fdopen(http_fd, 'w', encoding='utf-8'))
        os.fsync(directory)
        gate()
        portal['socket'].sendall(f'PANEL {nonce} {budget}\n'.encode() if activation is None else
                                 activation_command(nonce, budget, rows, *activation,
                                                    **({'recovery': recovery_kind} if recovery else {}),
                                                    **({'continuation': True} if continuation else {})))
        while not (line := serial_line(portal, deadline)).startswith('PANEL '):
            if line.startswith('PANEL_PHASE '):
                phase = panel_phase(line, nonce, progress['phase'], catalogue)
                if phase == 'EXERCISE':
                    l.need(tuple(phases) == catalogue[:catalogue.index(phase)], 'VM_ACTIVATION_BEFORE_MAJORITY')
                progress['phase'] = phase
                phases.append(phase)
                log.write(json.dumps({'phase': phase, 'atNs': time.monotonic_ns()})+'\n')
                log.flush()
                os.fsync(log.fileno())
                continue
            if line.startswith('PANEL_HTTP_ERROR '):
                l.need(not identity, 'VM_SETUP_IDENTITY_FRAME')
                http_seq += 1
                l.need(http_seq <= panel_runtime.HTTP_ERROR_COUNT and progress['phase'] in ('HEALTH', 'AUTH_HTTP', 'EXERCISE'),
                       'VM_PANEL_HTTP_ERROR_PHASE')
                _, raw = receive_panel_log(decode_frame(line, 'PANEL_HTTP_ERROR'), nonce,
                                           lambda: serial_line(portal, deadline), http_seq=http_seq)
                row = panel_http_error(raw)
                http_log.write(json.dumps({'seq': http_seq, 'atNs': time.monotonic_ns(), 'phase': progress['phase'], **row},
                                          ensure_ascii=False, separators=(',', ':'))+'\n')
                http_log.flush()
                os.fsync(http_log.fileno())
                continue
            if line.startswith('PANEL_LOG '):
                l.need(not identity, 'VM_SETUP_IDENTITY_FRAME')
                l.need(progress['phase'] in ('BOOTSTRAP', 'HEALTH', 'EXERCISE'), 'VM_PANEL_LOG_PHASE')
                name, raw = receive_panel_log(decode_frame(line, 'PANEL_LOG'), nonce, lambda: serial_line(portal, deadline))
                l.need(name != 'health-ps' or progress['phase'] == 'HEALTH', 'VM_PANEL_PS_PHASE')
                l.need(name not in exported_logs, 'VM_PANEL_LOG_REPLAY')
                if name in ('fork-ppp-ike','fork-ppp-ppp'):
                    l.need(activation is not None and bridge is not None and progress['phase'] == 'EXERCISE' and
                           check_evidence(hashlib.sha256(raw).hexdigest(), raw) == name, 'VM_IKE_SNAPSHOT')
                    assert bridge is not None
                    data = json.loads(raw)
                    l.need(all(data['sides'][role]['boot'] == rows[role]['boot'] for role in ('P','R1')),
                           'VM_IKE_SNAPSHOT_BOOT')
                    if name == 'fork-ppp-ike':
                        l.save(WORK/'fork-ppp-ike-fabric.json', {'nonce':nonce, 'snapshotSha256':hashlib.sha256(raw).hexdigest(),
                             'atNs':time.monotonic_ns(), **(bridge.fabric.ipsec_snapshot() if insert else
                                                           {'udp':bridge.fabric.ike_snapshot()})})
                    elif insert:
                        bridge.record({'kind':'ipsec-counters','stage':name, **bridge.fabric.ipsec_snapshot()})
                elif name == 'fork-ppp-fabric':
                    l.need(activation is not None and progress['phase'] == 'EXERCISE' and
                           check_evidence(hashlib.sha256(raw).hexdigest(), raw) == name and
                           json.loads(raw)['boot'] == rows['P']['boot'], 'VM_FABRIC_DIFF')
                elif name == 'fork-ppp-lac-stop':
                    l.need(activation is not None and progress['phase'] == 'EXERCISE' and
                           check_evidence(hashlib.sha256(raw).hexdigest(), raw) == name, 'VM_LAC_STOP')
                elif progress['phase'] == 'EXERCISE':
                    l.need(activation is not None and name == 'panel' and
                           all(row.startswith(panel_runtime.TRACE_MARKERS) for row in raw.splitlines()), 'VM_PANEL_TRACE_LOG')
                    exercise_log = True
                exported_logs.add(name)
                filename = {'fork-ppp-ike':'fork-ppp-ike.json','fork-ppp-ppp':'fork-ppp-unit.json',
                            'fork-ppp-fabric':'fork-ppp-fabric.json','fork-ppp-lac-stop':'fork-ppp-lac-stop.json'}.get(name,name+'.log')
                fd = os.open(filename,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                with os.fdopen(fd, 'wb') as out:
                    out.write(raw)
                    out.flush()
                    os.fsync(out.fileno())
                if name == 'fork-ppp-lac-stop':
                    l.save(WORK/'fork-ppp-lac-stop.sha256.json', {'sha256':hashlib.sha256(raw).hexdigest()})
                os.fsync(directory)
                continue
            l.need(activation is not None and progress['phase'] == 'EXERCISE' and
                   joined['case'] is None and joined['reason'] is None, 'VM_ACTIVATION_FRAME')
            tag = line.partition(' ')[0]
            l.need(not identity or tag in ('FABRIC_REQUEST', 'PANEL_CASE', 'PANEL_CASE_HOLD', 'PANEL_EVENT'),
                   'VM_SETUP_IDENTITY_FRAME')
            row = decode_frame(line, tag, unique_keys=insert or recovery)
            if tag == 'FABRIC_REQUEST':
                assert bridge is not None
                if insert:
                    l.need(not (identity or managed or continuation), 'VM_ACTIVATION_INSERT_SCOPE')
                    l.need(row.get('op')!='cut' or bridge.insert_no_direct is not None, 'VM_INSERT_CUT_EVIDENCE')
                    l.need(row.get('op')!='observe' or 'cut-during' in bridge.insert_points, 'VM_INSERT_CUT_PROOF')
                    reply = bridge.handle(row, evidence_root=evidence_root)
                else:
                    if not (identity or recovery) and row.get('op') == 'cut':
                        check_listener_evidence(row.get('carrier'), evidence_root)
                    reply = bridge.handle(row)
                portal['socket'].sendall(serial_frame('FABRIC_REPLY', reply))
            elif tag == 'PANEL_EVIDENCE':
                proof_count += 1
                paged = recovery and type(row.get('kind')) is str and row['kind'] in RECOVERY_KINDS
                l.need(row.keys() == {'nonce','seq','kind','sha256','body'} | ({'index','count'} if paged else set()) and
                       row['nonce'] == nonce and
                       type(row['seq']) is int and row['seq'] == proof_count <= EVIDENCE_COUNT, 'VM_NATIVE_EVIDENCE_FRAME')
                if paged:
                    l.need('five-recovery-book' not in recovery_evidence.values(), 'FIVE_RECOVERY_EVIDENCE_ORDER')
                try:
                    if paged:
                        raw, kind = receive_recovery_evidence(row, nonce, proof_count, lambda: serial_line(portal, deadline))
                    else:
                        raw, kind = evidence_bytes(row['sha256'], row['body'])
                except Exception as exc:
                    raise l.Hold(str(exc) if recovery and recovery_reason(str(exc)) else 'VM_NATIVE_EVIDENCE_REFUSED') from None
                l.need(kind == row['kind'] and kind != 'fork-ppp-lac-stop', 'VM_NATIVE_EVIDENCE_KIND')
                if kind in INSERT_EVIDENCE_KINDS:
                    l.need(insert and not (identity or managed or continuation), 'VM_ACTIVATION_INSERT_SCOPE')
                fixed = {'fork-ppp-unit':'fork-ppp-start-unit.json','fork-ppp-failure':'fork-ppp-failure.json'}.get(kind)
                target = WORK/fixed if fixed else evidence_root/(row['sha256']+'.json')
                with open(target, 'xb', opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW, 0o600)) as out:
                    out.write(raw)
                    out.flush()
                    os.fsync(out.fileno())
                with l.directory_fd(target.parent) as fd:
                    os.fsync(fd)
                if kind in RECOVERY_KINDS:
                    recovery_evidence[row['sha256']] = kind
                if kind == 'five-insert-inventory':
                    bridge.insert_inventory = (bridge.insert_inventory[1], row['sha256'])
                if kind == 'five-insert-no-direct-b':
                    l.need(bridge.insert_no_direct is None and not bridge.spent and json.loads(raw)['boot']==rows['R1']['boot'],
                           'VM_INSERT_CUT_EVIDENCE')
                    bridge.insert_no_direct = row['sha256']
                if kind == 'five-insert-point':
                    label = json.loads(raw)['label']
                    if label == 'before-apply-priority':
                        bridge.record({'kind':'ipsec-counters','stage':label,'pointSha256':row['sha256'],
                                       **bridge.fabric.ipsec_snapshot()})
                    if label in ('cut-during','cut-restored'):
                        l.need(label not in bridge.insert_points and len(bridge.spent)==1 and
                               ((bridge.current is not None and not bridge.receipts) if label=='cut-during' else
                                (bridge.current is None and len(bridge.receipts)==1)), 'VM_INSERT_CUT_PROOF')
                        bridge.insert_points[label] = row['sha256']
            elif tag == 'PANEL_EVENT':
                assert event_log is not None
                events += 1
                envelope = {'nonce','seq','sha256'}
                insert_delete = row.get('kind') == INSERT_DELETE_CONFIRMED
                insert_card = type(row.get('kind')) is str and row['kind'] in INSERT_CARD_EVENTS
                if insert_delete or insert_card or row.get('kind') in INSERT_TIMING_KINDS:
                    l.need(insert and not (identity or managed or continuation), 'VM_ACTIVATION_INSERT_SCOPE')
                    body = {k:v for k,v in row.items() if k not in envelope}
                    if insert_delete:
                        l.need(valid_insert_delete(body), 'VM_ACTIVATION_INSERT_DELETE')
                    elif insert_card:
                        l.need(valid_insert_card_event(body), 'VM_ACTIVATION_INSERT_CARD_EVENT')
                    else:
                        try:
                            check_insert_timing(body, path_type=list)
                        except RuntimeError:
                            raise l.Hold('VM_ACTIVATION_INSERT_TIMING') from None
                    raw = json.dumps(body, sort_keys=True, separators=(',', ':')).encode()
                    l.need(row.get('sha256') == hashlib.sha256(raw).hexdigest(), 'VM_ACTIVATION_INSERT_DIGEST')
                    allowed = envelope | body.keys()
                else:
                    allowed = envelope | {'kind','phase','operationId'} | timing_fields(row).keys() | r1_baseline_fields(row).keys()
                    if row.get('kind') == 'managed-terminal':
                        l.need(managed, 'VM_ACTIVATION_MANAGED_EVENT')
                        from vm_fork_broadcast import Hold as BroadcastHold, terminal_fields
                        try:
                            allowed.update(terminal_fields(row))
                        except BroadcastHold:
                            raise l.Hold('VM_ACTIVATION_MANAGED_EVENT') from None
                    if row.get('kind') == 'managed-progress' or 'r2Runtime' in row:
                        l.need(managed, 'VM_ACTIVATION_MANAGED_EVENT')
                        from vm_fork_managed import r2_runtime_fields
                        try:
                            allowed.update(r2_runtime_fields(row))
                        except RuntimeError:
                            raise l.Hold('VM_MANAGED_R2_PROGRESS') from None
                l.need(envelope <= row.keys() <= allowed and row['nonce'] == nonce and
                       type(row['seq']) is int and row['seq'] == events <= ACTIVATION_EVENT_LIMIT and
                       all(type(row[k]) is str and re.fullmatch(pattern, row[k]) for k,pattern in
                           (('sha256', r'[a-f0-9]{64}'), ('kind', r'[a-z][a-z0-9-]{0,62}'),
                            ('phase', r'[a-z][a-z0-9-]{0,62}'), ('operationId', panel_runtime.OPERATION_ID)) if k in row),
                       'VM_ACTIVATION_EVENT')
                if identity and bridge.exercise == l.VM_ONBOARDING:
                    from vm_onboarding_wizard import check_event
                    check_event(row, events, nonce)
                elif identity:
                    from vm_setup_identity import OPERATIONS
                    l.need(row.keys() == {'nonce', 'seq', 'sha256', 'kind', 'phase', 'operationId'} and
                           row['kind'] == 'setup-identity-intent' and events <= len(OPERATIONS) and
                           row['phase'] == OPERATIONS[events-1][1], 'VM_SETUP_IDENTITY_INTENT')
                fields = five_hold_fields(row, getattr(bridge,'exercise',None))
                event_log.write(json.dumps({**row, **fields, 'atNs': time.monotonic_ns()})+'\n')
                event_log.flush()
                os.fsync(event_log.fileno())
                if insert_delete:
                    bridge.confirm_insert_delete(row['operationId'])
            elif tag == 'PANEL_CASE':
                l.need(row.keys() == {'nonce','case'} and row['nonce'] == nonce and type(row['case']) is dict, 'VM_NATIVE_CASE_FRAME')
                if identity and bridge.exercise == l.VM_ONBOARDING:
                    from vm_onboarding_wizard import check_projection
                    check_projection(row['case'])
                elif recovery:
                    try:
                        recovery_case(row['case'], recovery_evidence, operation=recovery_kind)
                    except RuntimeError as exc:
                        raise l.Hold('FIVE_RECOVERY_CASE') from exc
                joined['case'] = row['case']
            else:
                l.need(tag == 'PANEL_CASE_HOLD' and row.keys() == {'nonce','reason'} and row['nonce'] == nonce and
                       type(row['reason']) is str and re.fullmatch(r'[A-Z0-9_]{1,80}', row['reason']), 'VM_NATIVE_CASE_FRAME')
                joined['reason'] = row['reason']
                if recovery and recovery_hold_reason(row['reason']):
                    # Preserve the first functional refusal even if the panel
                    # terminal is lost or a later owner/cleanup check fails.
                    retain_recovery_hold(nonce, row['reason'])
    l.need(line.startswith('PANEL ') and progress['phase'] is not None, 'VM_PANEL_TERMINAL_FRAME')
    progress['pending'] = False
    reply = decode_panel(line)
    check_panel(reply, plan, rows['P']['boot'], nonce)
    if recovery and reply['status'] == 'HOLD' and recovery_hold_reason(reply['reason']) and not recovery_hold_reason(joined['reason']):
        retain_recovery_hold(nonce, reply['reason'])
    l.need(not exported_logs or exercise_log or reply['status'] == 'HOLD', 'VM_PANEL_LOG_WITH_READY')
    l.need(reply['status'] != panel_runtime.READY or tuple(phases) == catalogue, 'VM_PANEL_PHASE_ROSTER')
    if activation is not None:
        if recovery:
            joined['recoveryEvidence'] = recovery_evidence
        l.save(WORK/'activation-receipt.json', {**joined, 'atNs': time.monotonic_ns()})
    return {**reply, 'atNs': time.monotonic_ns()}


def admission_reason(panel):
    if panel is None:
        return PRODUCT_HOLD
    return OWNER_HOLD if panel['status'] == panel_runtime.READY else PANEL_HOLD


def live_admission(vms, rows, host_boot, substrate, panel=None, deadline=None, *, activation=False):
    gate()
    l.need(len(vms) == len(l.ROLES) and {vm['role'] for vm in vms} == set(l.ROLES) and l.independent_boots(rows, host_boot) and
           all(len({r[k] for r in rows.values()}) == len(vms) for k in ('pidInSandbox', 'dmi', 'nonce', 'overlayInode')) and
           all((rows[vm['role']]['pidInSandbox'], rows[vm['role']]['dmi'], rows[vm['role']]['nonce'], rows[vm['role']]['overlayInode']) ==
               (vm['proc'].pid, vm['dmi'], vm['challenge'], vm['overlay']) and vm['proc'].poll() is None for vm in vms), 'VM_LIVE_IDENTITY')
    for vm in vms:
        status, uid, _ = qmp(vm['qmp'], vm['proc'], deadline)
        l.need(uid['UUID'] == vm['dmi'] and status['running'] is True and status['status'] == 'running', 'VM_LIVE_QMP:' + vm['role'])
    gate()
    l.need(deadline is None or time.monotonic() < deadline, 'VM_OBSERVATION_DEADLINE')
    l.need(all(vm['proc'].poll() is None for vm in vms), 'VM_LIVE_LOST_AT_ADMISSION')
    l.need(substrate['status'] == SUBSTRATE and 0 < substrate['atNs'] < time.monotonic_ns(), 'VM_SUBSTRATE_MISSING')
    if panel is not None:
        l.need(substrate['atNs'] < panel['atNs'] < time.monotonic_ns() and
               panel['nonce'] not in {substrate['challenge'], *(r['nonce'] for r in rows.values())}, 'VM_PANEL_EPOCH')
    if activation:
        l.need(panel is not None, 'VM_ACTIVATION_LIVE_PANEL')
        return {'status': 'VM_POST_EXERCISE_LIVE', 'admission': 'after-original-panel-join', 'allFiveAlive': True,
                'atNs': time.monotonic_ns(), 'guests': rows}
    # Readiness has already joined and closed. It supplies neither an enrolled
    # native construction nor a still-held original product owner.
    return {'status': 'HOLD', 'reason': admission_reason(panel), 'admission': 'before-product-enrollment', 'allFiveAlive': True,
            'atNs': time.monotonic_ns(), 'productDispatches': 0, 'finalFaultDispatches': 0,
            'productPhases': dict.fromkeys(l.PRODUCT_PHASES, 'not-exercised'), 'guests': rows}


def clean_disposal(receipt):
    waits = receipt['waits']
    expected = {'exit': 0, 'forcedTeardown': False, 'kernelPoweredDown': True, 'qemuSocketsRemoved': True}
    return (receipt['powerdownAcknowledgedByAll'] is True and receipt['allOverlaysRemoved'] is True and
            receipt['allSeedsRemoved'] is True and
            set(waits) == set(l.ROLES) and all(row == expected for row in waits.values()))


def check_receipts(proof, runtime, admission, waits, seeds, host_boot, panel=None, plan=None, *, activation=False):
    # This is an audit of the fresh run, not input to the live decision.
    l.need(proof['status'] == 'VM_BACKEND_SEEDED_BOOT' and proof['hostBoot'] == host_boot and proof['allFiveAlive'] is True and
           l.independent_boots(proof['guests'], host_boot) and proof['guests'] == admission['guests'] and
           admission['allFiveAlive'] is True and
           runtime['status'] == SUBSTRATE and runtime['sshFrom'] == 'P' and
           0 < runtime['atNs'] < admission['atNs'] < waits['powerdownStartedNs'] <= waits['atNs'], 'VM_ADMISSION_RECEIPT')
    if activation:
        l.need(panel is not None and admission['status'] == 'VM_POST_EXERCISE_LIVE' and
               admission['admission'] == 'after-original-panel-join', 'VM_ACTIVATION_LIVE_PANEL')
    else:
        l.need(admission['status'] == 'HOLD' and admission['reason'] == admission_reason(panel) and
               admission['admission'] == 'before-product-enrollment' and
               admission['productDispatches'] == admission['finalFaultDispatches'] == 0 and
               admission['productPhases'] == dict.fromkeys(l.PRODUCT_PHASES, 'not-exercised'), 'VM_ADMISSION_RECEIPT')
    check_stock_ssh(proof['guests'], seeds, host_boot, runtime['challenge'], runtime['ssh'], runtime['before'], runtime['after'])
    if panel is not None:
        check_panel({k: v for k, v in panel.items() if k != 'atNs'}, plan, proof['guests']['P']['boot'], panel['nonce'])
        l.need(runtime['atNs'] < panel['atNs'] < admission['atNs'] and
               panel['nonce'] not in {runtime['challenge'], *(r['nonce'] for r in proof['guests'].values())}, 'VM_PANEL_RECEIPT_ORDER')


def powerdown_ack(vm, deadline):
    while (line := serial_line(vm, deadline, exiting=True)) != 'POWERDOWN':
        if 'setupWitnessPending' in vm:
            reply = decode_frame(line, 'SETUP_WITNESS')
            expected = vm.pop('setupWitnessPending')
            l.need({k: reply.get(k) for k in expected} == expected, 'VM_SETUP_POWEROFF_FRAME')
            continue  # observe neither this late reply nor another request
        # In-flight, nonce-bound P frames do not acknowledge poweroff and
        # can never become readiness evidence after powerdown was sent.
        progress = vm.get('panelProgress')
        l.need(progress is not None and progress['pending'], 'VM_POWEROFF_ACK:' + vm['role'])
        if line.startswith('PANEL_PHASE '):
            progress['phase'] = panel_phase(line, progress['nonce'], progress['phase'], progress.get('catalogue', PANEL_PHASES))
        elif line.startswith('PANEL_HTTP_ERROR ') or ('catalogue' in progress and line.startswith((
                'FABRIC_REQUEST ', 'PANEL_CASE ', 'PANEL_CASE_HOLD ', 'PANEL_EVENT ', 'PANEL_EVIDENCE '))):
            # Discard in-flight activation work without serving any request.
            l.need(decode_frame(line, line.partition(' ')[0]).get('nonce') == progress['nonce'], 'VM_POWEROFF_ACK:' + vm['role'])
        else:
            l.need(line.startswith('PANEL ') and decode_panel(line).get('nonce') == progress['nonce'],
                   'VM_POWEROFF_ACK:' + vm['role'])
            progress['pending'] = False


def dispose(vms, overlays, seeds, attested):
    acknowledged, errors = set(), {}
    started = time.monotonic_ns()
    if attested:
        try:
            sent = []
            for vm in vms:
                try:
                    vm['socket'].sendall(b'POWEROFF\n')
                    sent.append(vm)
                except OSError as exc:
                    errors[vm['role']] = type(exc).__name__
            deadline = time.monotonic() + scaled(12)
            # P may still be canceling its probe. Collect the four unrelated
            # acknowledgements first against the same finite cutoff.
            for vm in sorted(sent, key=lambda vm: vm['role'] == 'P'):
                try:
                    powerdown_ack(vm, deadline)
                    acknowledged.add(vm['role'])
                except (l.Hold, OSError, UnicodeError) as exc:
                    errors[vm['role']] = str(exc) if isinstance(exc, l.Hold) else type(exc).__name__
            deadline = time.monotonic() + scaled(65)
            while time.monotonic() < deadline and any(vm['proc'].poll() is None for vm in sent):
                time.sleep(.1)
        except (l.Hold, OSError) as exc:
            errors['gate'] = str(exc) if isinstance(exc, l.Hold) else type(exc).__name__
    waits = {}
    for vm in vms:
        if sock := vm.get('socket'):
            sock.close()
        p = vm['proc']
        forced = p.poll() is None
        if forced:
            p.terminate()
        waits[vm['role']] = {'forcedTeardown': forced}
    deadline = time.monotonic() + scaled(3)
    while time.monotonic() < deadline and any(vm['proc'].poll() is None for vm in vms):
        time.sleep(.05)
    for vm in vms:
        if vm['proc'].poll() is None:
            vm['proc'].kill()
    deadline = time.monotonic() + scaled(2)
    for vm in vms:
        p = vm['proc']
        rc = p.wait(timeout=max(0, deadline-time.monotonic()))
        with (WORK/(vm['role']+'.console')).open('rb') as console:
            console.seek(max(0, os.fstat(console.fileno()).st_size-262144))
            down = b'reboot: Power down' in console.read(262144)
        waits[vm['role']].update(exit=rc, kernelPoweredDown=down,
                                 qemuSocketsRemoved=not any(os.path.lexists(vm[k]) for k in ('serial', 'qmp')))
    overlay_sizes = {}
    with l.directory_fd(WORK) as fd:
        for path, identity in (*overlays.items(), *seeds.items()):
            st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            l.need(stat.S_ISREG(st.st_mode) and l.ident(st) == identity, 'VM_MEDIA_REPLACED:' + path.name)
            if path in overlays:
                overlay_sizes[path.stem] = st.st_size
            os.unlink(path.name, dir_fd=fd)
        os.fsync(fd)
    result = {'waits': waits, 'overlayBytesBeforeDisposal': overlay_sizes,
              'powerdownAcknowledgedByAll': acknowledged == set(l.ROLES) and not errors,
              'powerdownError': next(iter(errors.values()), None), 'powerdownErrors': errors,
              'allOverlaysRemoved': not any(os.path.lexists(path) for path in overlays),
              'allSeedsRemoved': not any(os.path.lexists(path) for path in seeds),
              'powerdownStartedNs': started, 'atNs': time.monotonic_ns()}
    l.save(WORK/'waits.json', result)
    return result


class RecoveryFabric(Fabric):
    def __init__(self, cleanup, *, exercise):
        super().__init__(exercise=exercise)
        self._cleanup = cleanup

    def close(self):
        cleanup = self._cleanup
        self._stop.set()
        if self._thread.ident is not None:
            cleanup.attempt('fabric-join', self._thread.join, cleanup.left(2))
        cleanup.attempt('fabric-stopped', lambda: l.need(not self._thread.is_alive(), 'FABRIC_SWITCH_DID_NOT_REAP'))
        ends = (*self._guest.values(), *self._ports.values())
        self._guest.clear()
        self._ports.clear()
        for end in ends:
            cleanup.attempt('fabric-close', end.close)


def dispose_recovery(vms, overlays, seeds, attested, cleanup):
    from vm_recovery_panel import reap_owned

    started = time.monotonic_ns()
    sent, acknowledged = [], set()
    ack_end = time.monotonic()+cleanup.left(scaled(12))
    io_cap = scaled(.25)

    def poweroff(vm):
        left = cleanup.left(min(io_cap, ack_end-time.monotonic()))
        l.need(left > 0, 'FIVE_RECOVERY_POWEROFF_DEADLINE')
        vm['socket'].settimeout(left)
        vm['socket'].sendall(b'POWEROFF\n')
        return True

    if attested:
        for vm in vms:
            if cleanup.attempt('poweroff-'+vm['role'], poweroff, vm):
                sent.append(vm)
        for vm in sorted(sent, key=lambda vm: vm['role'] == 'P'):
            # serial_line may already be inside its final recv when its
            # deadline expires. Reserve the per-socket timeout within ack_end.
            count = len(cleanup.errors)
            cleanup.attempt('poweroff-ack-'+vm['role'], powerdown_ack, vm, ack_end-io_cap)
            if len(cleanup.errors) == count:
                acknowledged.add(vm['role'])
        cutoff = min(time.monotonic()+scaled(65), cleanup.end-scaled(5))
        pending = {vm['role']: vm['proc'] for vm in sent}
        while pending:
            left = cleanup.left(cutoff-time.monotonic())
            if not left:
                break
            pending = {role: proc for role, proc in pending.items()
                       if cleanup.attempt('poweroff-poll-'+role, lambda: proc.poll() is None) is True}
            if pending:
                time.sleep(min(.1, cleanup.left(cutoff-time.monotonic())))
    for vm in vms:
        if sock := vm.pop('socket', None):
            cleanup.attempt('serial-close-'+vm['role'], sock.close)
    procs = {vm['role']: vm['proc'] for vm in vms}
    forced, reaped = reap_owned(cleanup, procs, min(scaled(3), max(0, cleanup.left()-scaled(2))))

    def console_down(role):
        with (WORK/(role+'.console')).open('rb') as console:
            console.seek(max(0, os.fstat(console.fileno()).st_size-262144))
            return b'reboot: Power down' in console.read(262144)

    waits = {}
    for vm in vms:
        role = vm['role']
        row = waits[role] = {'forcedTeardown': forced[role]}
        if role in reaped:
            row['exit'] = reaped[role]
        row['kernelPoweredDown'] = cleanup.attempt('console-'+role, console_down, role) is True
        row['qemuSocketsRemoved'] = cleanup.attempt('socket-status-'+role, lambda: not any(
            os.path.lexists(vm[k]) for k in ('serial', 'qmp'))) is True

    overlay_sizes = {}

    def remove(fd, path, identity, overlay):
        st = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        l.need(stat.S_ISREG(st.st_mode) and l.ident(st) == identity, 'VM_MEDIA_REPLACED:' + path.name)
        if overlay:
            overlay_sizes[path.stem] = st.st_size
        os.unlink(path.name, dir_fd=fd)

    unreaped = procs.keys() - reaped.keys()
    if unreaped:
        cleanup.attempt('media-retained', l.need, False, 'FIVE_RECOVERY_CLEANUP_UNKNOWN')
    fd = cleanup.attempt('media-open', os.open, WORK, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    if fd is not None:
        for path, identity in (*overlays.items(), *seeds.items()):
            # The constructor owns one role-named overlay and seed per guest.
            # Leave any still-unproved guest's media, not its reaped siblings'.
            if path.stem not in unreaped and (not unreaped or path.stem in l.ROLES):
                cleanup.attempt('media-remove', remove, fd, path, identity, path in overlays)
        cleanup.attempt('media-sync', os.fsync, fd)
        cleanup.attempt('media-close', os.close, fd)

    def gone(paths):
        return not any(os.path.lexists(path) for path in paths)

    overlays_gone = cleanup.attempt('overlays-status', gone, overlays) is True
    seeds_gone = cleanup.attempt('seeds-status', gone, seeds) is True
    errors = {step: 'FIVE_RECOVERY_CLEANUP_UNKNOWN' for step, _ in cleanup.errors}
    result = {'waits': waits, 'overlayBytesBeforeDisposal': overlay_sizes,
              'powerdownAcknowledgedByAll': acknowledged == set(l.ROLES) and not errors,
              'powerdownError': next(iter(errors.values()), None), 'powerdownErrors': errors,
              'allOverlaysRemoved': overlays_gone, 'allSeedsRemoved': seeds_gone,
              'powerdownStartedNs': started, 'atNs': time.monotonic_ns()}
    cleanup.attempt('waits-save', l.save, WORK/'waits.json', result)
    return result


@contextmanager
def recovery_disposal(fabric, vms, overlays, seeds, attested, end, *, cleanup=None, nonce=None):
    from vm_recovery_panel import Cleanup

    cleanup = Cleanup(end) if cleanup is None else cleanup
    primary = None
    try:
        entered = fabric.__enter__()
        try:
            yield entered
        except BaseException as exc:
            primary = exc
        finally:
            cleanup.limit(scaled(DISPOSAL_SECONDS))
            receipt = cleanup.attempt('vm-dispose', dispose_recovery, vms, overlays, seeds, attested(), cleanup)
            if receipt is not None and primary is None and not cleanup.errors:
                cleanup.attempt('vm-waits-clean', l.need, clean_disposal(receipt), 'VM_ORIGINAL_WAITS_NOT_CLEAN')
            cleanup.attempt('fabric-exit', fabric.__exit__, type(primary) if primary is not None else None,
                            primary, primary.__traceback__ if primary is not None else None)
    except BaseException as exc:
        if primary is None:
            primary = exc
    if nonce is not None and (primary is not None or cleanup.errors):
        first = primary if primary is not None else cleanup.errors[0][1]
        cleanup_only = primary is None or any(first is exc for _, exc in cleanup.errors)
        code = str(first) if isinstance(first, l.Hold) and re.fullmatch(r'[A-Z0-9_:.]{1,120}', str(first)) else (
            'FIVE_RECOVERY_CLEANUP_UNKNOWN' if cleanup_only else f'FIVE_RECOVERY_SANDBOX_{type(first).__name__.upper()}')
        cleanup.attempt('failure-save', l.save, WORK/'recovery-disposal.json', {
            'nonce': nonce, 'reason': code, 'cleanup': bool(cleanup.errors), 'atNs': time.monotonic_ns()})
    cleanup.finish(primary)
    if primary is not None:
        raise primary


@contextmanager
def recovery_context(cleanup, label, context):
    """Use an existing resource's exit, but never let it replace the body fault."""
    value = context.__enter__()
    try:
        yield value
    except BaseException as exc:
        cleanup.attempt(label, context.__exit__, type(exc), exc, exc.__traceback__)
        raise
    else:
        cleanup.attempt(label, context.__exit__, None, None, None)


def check_sandbox_routes(links, routes):
    # bwrap may bring up lo. Admit only its intrinsic kernel-local routes,
    # never a gateway or other entry in any routing table.
    base = {'dev': 'lo', 'table': 'local', 'protocol': 'kernel', 'flags': []}
    v4 = [{**base, 'type': kind, 'dst': dest, 'scope': scope, 'prefsrc': '127.0.0.1'} for kind, dest, scope in (
        ('local', '127.0.0.0/8', 'host'), ('local', '127.0.0.1', 'host'), ('broadcast', '127.255.255.255', 'link'))]
    v6 = {**base, 'type': 'local', 'dst': '::1', 'metric': 0, 'pref': 'medium'}
    l.need(links == ['lo'] and set(routes) == {'-4', '-6'} and all(row in v4 for row in routes['-4']) and
           routes['-6'] in ([], [v6]), 'VM_NAMESPACE_NOT_ROUTE_FREE')


def host_routes(deadline=None):
    links = [r['ifname'] for r in json.loads(checked('/usr/sbin/ip', '-j', 'link', deadline=deadline))]
    routes = {af: json.loads(checked('/usr/sbin/ip', '-j', af, 'route', 'show', 'table', 'all', deadline=deadline))
              for af in ('-4', '-6')}
    check_sandbox_routes(links, routes)
    return links, routes


def check_sandbox_mounts(accel, *, setup_identity=False, managed=False):
    l.need(not any(os.path.lexists(p) for p in ('/sys', '/home', '/run', '/dev/net/tun')) and
           os.getuid() == os.geteuid() == 1000 and set(os.listdir('/etc')) == {'passwd'} and
           Path('/etc/passwd').read_bytes() == SANDBOX_PASSWD, 'VM_UNEXPECTED_EXPOSURE')
    if accel == 'kvm':
        l.need(kvm_rw() and not (os.statvfs(KVM).f_flag & (os.ST_RDONLY | os.ST_NODEV)), 'VM_KVM_MOUNT_ACCESS')
    else:
        l.need(accel == 'tcg' and not os.path.lexists(KVM), 'VM_UNEXPECTED_EXPOSURE')
    relay_files = () if setup_identity else RELAY_INPUTS
    l.need(all(os.statvfs(p).f_flag & os.ST_RDONLY for p in (*FILES, *PANEL_INPUTS, *relay_files, '/tools', '/staged/harness', prep.ARCHIVE,
                                                          prep.XKEYGEN, '/etc/passwd')) and
           not os.statvfs(WORK).f_flag & os.ST_RDONLY, 'VM_MOUNT_ACCESS')
    if managed:
        l.need(all(os.statvfs(p).f_flag & os.ST_RDONLY for p in l.managed_inputs(WORK)), 'VM_MANAGED_MOUNT_ACCESS')


def inner(host_ns, host_boot, harness, archive_sha, deadline, nonce, accel, exercise):
    # The staged inner CLI cannot self-admit; the host controller issues this
    # once to its own bwrap child after verifying the durable MAIN claim.
    five = exercise in l.VM_FIVE_EXERCISES
    if exercise in (l.VM_FIVE_INSERT, *l.VM_FIVE_RECOVERY):
        l.need(nonce is not None and accel == 'kvm',
               'VM_ACTIVATION_INSERT_SCOPE' if exercise == l.VM_FIVE_INSERT else 'FIVE_RECOVERY_SCOPE')
        check_harness(harness,True,exercise)
    l.need(five == ('five_admission.py' in harness or 'vm_five_client.py' in harness), 'VM_FIVE_ROSTER')
    five_pin = join_five_cgroup() if five else None
    resource.setrlimit(resource.RLIMIT_FSIZE, (320*1024**2, 1024*1024**2))
    private = l.ns(fields=VM_NS)
    l.need(all(private[k] != host_ns[k] for k in private), 'VM_HOST_NAMESPACES_VISIBLE')
    identity = l.VM_SETUP_MODULE in harness
    managed = 'vm_fork_managed.py' in harness
    activation = nonce is not None
    l.need(not managed or (activation and not identity), 'VM_MANAGED_MODE')
    check_sandbox_mounts(accel, setup_identity=identity, managed=managed)
    opening = host_routes()
    if activation:
        l.need(all(os.statvfs(prep.AGENT_ROOT/name).f_flag & os.ST_RDONLY for name in prep.guest.AGENT_KIT_FILES.values()),
               'VM_AGENT_KIT_MOUNT_ACCESS')
    l.need(not activation or re.fullmatch(r'[a-f0-9]{32}', nonce), 'VM_ACTIVATION_NONCE')
    l.need(not identity or activation, 'VM_SETUP_IDENTITY_ACTIVATION')
    seeded_mode = (l.VM_ONBOARDING if l.VM_WIZARD_MODULE in harness else
                   l.VM_SETUP_IDENTITY if identity else l.VM_MANAGED_FORK if managed else
                   l.VM_FIVE_INSERT if 'vm_five_insert.py' in harness else
                   exercise if 'vm_five_recovery.py' in harness and exercise in l.VM_FIVE_RECOVERY else
                   l.VM_FIVE_ORDINARY if 'vm_five_client.py' in harness else l.VM_EXERCISE)
    l.need(exercise is None if not activation else (exercise == seeded_mode or
           (exercise == l.VM_FORK_CONTINUATION and seeded_mode == l.VM_EXERCISE)), 'VM_EXERCISE_MODE')
    check_harness(harness, activation, exercise or l.VM_EXERCISE)
    for name, digest in harness.items():
        l.verify(l.HERE/name, digest)
    if activation:
        exercise_sources = prep.exercise_sources(harness, l.HERE, exercise)
        if not identity:
            carrier_roster()  # refuse incompatible baseline constants before opening any guest
    else:
        exercise_sources = None
    l.verify(Path(prep.ARCHIVE), archive_sha)
    if five_pin is not None:
        gate()
        pins = five_input_pins(exercise, mounted=True)
        raw = json.dumps(pins, sort_keys=True, separators=(',', ':')).encode('ascii')
        l.need(hashlib.sha256(raw).hexdigest() == five_pin, 'FIVE_INPUTS_MISMATCH')
        gate()
    else:
        for path, (alg, pin) in PINS.items():
            gate()
            with open(path, 'rb') as file:
                l.need(hashlib.file_digest(file, alg).hexdigest() == pin, 'VM_INPUT_PIN:' + path)
    file_caps = qemu_file_caps(managed=managed)
    l.save(WORK/'inputs.json', {'pins': PINS, 'partUUID': PARTUUID, 'release': RELEASE, 'privateNamespaces': private,
                               'links': opening[0], 'routes': opening[1], 'hostMountsInGuest': False, 'hostDevicesInGuest': False,
                               'nic': 'one explicit virtio per guest; default NIC disabled', 'accel': accel,
                               'qemuFileLimitBytes': file_caps,
                               'compute': {role: compute_args(role, accel) for role in l.ROLES}})
    vms, overlays, media = [], {}, {}
    attested = False
    started = time.monotonic()
    l.need(started < deadline <= started+l.vm_seconds(activation)[0],
           'VM_INNER_DEADLINE')
    # Reserve time for the original shutdown ACKs/waits, even on a slow probe.
    observation_end = deadline-scaled(DISPOSAL_SECONDS)
    cleanup = None
    if exercise in l.VM_FIVE_RECOVERY:
        from vm_recovery_panel import Cleanup

        cleanup = Cleanup(deadline)
        fabric_scope = recovery_disposal(RecoveryFabric(cleanup, exercise=exercise),
                                         vms, overlays, media, lambda: attested, deadline, cleanup=cleanup, nonce=nonce)
    else:
        fabric_scope = Fabric(exercise=exercise)

    def resource_scope(label, context):
        return context if cleanup is None else recovery_context(cleanup, label, context)

    with fabric_scope as fabric:
        try:
            with resource_scope('seed-stage-close', tempfile.TemporaryDirectory(prefix='p-payload-', dir=WORK)) as staging:
                payload = Path(staging)/'P.zip'
                plan = panel_seed.build(payload, Path(prep.ARCHIVE),
                                        {key: Path('/panel-input')/key for key in panel_seed.INPUTS}, l.HERE, gate,
                                        setup_identity=identity, onboarding_wizard=exercise == l.VM_ONBOARDING)
                l.need(plan['candidateSha256'] == archive_sha, 'VM_PANEL_ARCHIVE')
                l.save(WORK/'panel-seed.json', plan)
                relay = relay_plan = None
                if not identity:
                    relay = Path(staging)/'R1.tar'
                    relay_plan = prep.relay_debs(relay, {key: prep.RELAY_ROOT/key for key in prep.RELAY_PINS}, gate)
                    l.save(WORK/'relay-seed.json', relay_plan)
                selected = prep.exercise_inputs(Path(prep.ARCHIVE), exercise_sources) if exercise_sources is not None else None
                seeds = prep.prepare(WORK, Path(prep.ARCHIVE), Path(prep.XRAY_ZIP), media, gate, panel=payload, relay=relay,
                                     exercise=selected, **({'managed': True} if managed else {}))
            if cleanup is not None:
                cleanup.finish()
            resource.setrlimit(resource.RLIMIT_FSIZE, (96*1024**2, 1024*1024**2))
            seed_pins = {role: {k: seed[k] for k in ('diskSha256', 'slot', 'filesSha256')} for role, seed in seeds.items()}
            l.save(WORK/'seed-plan.json', seed_pins)
            for role in l.ROLES:
                gate()
                fabric.snapshot()
                if cleanup is not None:
                    start_guest(role, overlays, seeds[role], fabric, accel, file_cap=file_caps[role], recovery=(cleanup, vms))
                else:
                    vms.append(start_guest(role, overlays, seeds[role], fabric, accel, file_cap=file_caps[role]))
            rows = attest(vms, seeds, host_boot, started+149)
            l.need(l.independent_boots(rows, host_boot) and all(v['proc'].poll() is None for v in vms), 'VM_BOOT_ROSTER')
            attested = True
            l.save(WORK/'simultaneous.json', {'status': 'VM_BACKEND_SEEDED_BOOT', 'allFiveAlive': True, 'hostBoot': host_boot,
                                             'elapsedMs': round((time.monotonic()-started)*1000), 'guests': rows})
            runtime = qualify_runtime(vms, rows, seeds, host_boot, fabric, min(observation_end, started+scaled(RUNTIME_CUTOFF_SECONDS)))
            l.need(host_routes(observation_end-scaled(PANEL_ADMISSION_SECONDS)) == opening, 'VM_NAMESPACE_FABRIC_ESCAPE')
            l.save(WORK/'runtime-substrate.json', runtime)
            try:
                panel_deadline = observation_end-scaled(PANEL_ADMISSION_SECONDS)
                if identity:
                    initial = live_admission(vms, rows, host_boot, runtime, deadline=panel_deadline)
                    l.save(WORK/'activation-live.json', {'nonce': nonce, 'guests': rows, 'atNs': initial['atNs']})
                    bridge = SetupIdentityBridge(vms, rows, nonce, panel_deadline, exercise)
                    try:
                        panel = qualify_panel(vms, rows, plan, panel_deadline,
                                             activation=(seed_pins, runtime, None, host_boot), bridge=bridge)
                    finally:
                        l.save(WORK/f'{exercise}-witness.json', {'nonce': nonce, 'witnesses': bridge.witnesses})
                elif activation:
                    initial = live_admission(vms, rows, host_boot, runtime, deadline=panel_deadline)
                    l.save(WORK/'activation-live.json', {'nonce': nonce, 'guests': rows, 'atNs': initial['atNs']})
                    with resource_scope('fabric-log-close', (WORK/'fabric-progress.jsonl').open('x', encoding='ascii')) as log, \
                         resource_scope('fabric-dir-close', l.directory_fd(WORK)) as directory:
                        os.fsync(directory)
                        def record(event):
                            log.write(json.dumps({'nonce': nonce, 'atNs': time.monotonic_ns(), **event})+'\n')
                            log.flush()
                            os.fsync(log.fileno())
                        bridge = activation_fault_bridge(fabric, nonce, panel_deadline, exercise, record=record)
                        try:
                            with resource_scope('bridge-close', bridge):
                                panel = qualify_panel(vms, rows, plan, panel_deadline,
                                                     activation=(seed_pins, runtime, relay_plan, host_boot), bridge=bridge,
                                                     managed=managed, continuation=exercise == l.VM_FORK_CONTINUATION)
                        finally:
                            if cleanup is None:
                                l.save(WORK/'fabric-control.json', bridge.receipt())
                            else:
                                cleanup.attempt('fabric-control-save', lambda: l.save(WORK/'fabric-control.json', bridge.receipt()))
                    if cleanup is not None:
                        cleanup.finish()
                else:
                    panel = qualify_panel(vms, rows, plan, panel_deadline)
            except (l.Hold, OSError, UnicodeError) as exc:
                portal, = (vm for vm in vms if vm['role'] == 'P')
                error = {'reason': str(exc) if isinstance(exc, l.Hold) else type(exc).__name__,
                         'phase': portal.get('panelProgress', {}).get('phase'), 'atNs': time.monotonic_ns()}
                if cleanup is not None:
                    cleanup.attempt('panel-attempt-save', l.save, WORK/'panel-attempt-error.json', error)
                else:
                    l.save(WORK/'panel-attempt-error.json', error)
                raise
            l.need(host_routes(observation_end) == opening, 'VM_NAMESPACE_PANEL_ESCAPE')
            l.save(WORK/'panel-readiness.json', panel)
            admission = live_admission(vms, rows, host_boot, runtime, panel, observation_end, activation=activation)
            l.save(WORK/'live-admission.json', admission)
            gate()
        finally:
            if cleanup is None:
                receipt = dispose(vms, overlays, media, attested)
    if cleanup is None:
        l.need(clean_disposal(receipt), 'VM_ORIGINAL_WAITS_NOT_CLEAN')


def failure_receipt(work, code, frames, *, recovery_nonce=None):
    outer = {'code':code,'frame':frames[-1] if frames else {'file':'vm.py','function':'controller','line':0},
             'unit':None,'state':None}
    if recovery_nonce is not None:
        inner = None
        try:
            candidate = l.load(work/'vm'/'recovery-disposal.json')
            l.need(candidate.keys() == {'nonce', 'reason', 'cleanup', 'atNs'} and candidate['nonce'] == recovery_nonce and
                   type(candidate['reason']) is str and re.fullmatch(r'[A-Z0-9_:.]{1,120}', candidate['reason']) and
                   type(candidate['cleanup']) is bool and type(candidate['atNs']) is int and
                   0 < candidate['atNs'] <= time.monotonic_ns(), 'FIVE_RECOVERY_DISPOSAL_RECEIPT')
            inner = candidate
        except (RuntimeError, OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
        try:
            saved = l.load(work/'vm'/'recovery-hold.json')
            l.need(saved.keys() == {'nonce', 'reason', 'atNs'} and saved['nonce'] == recovery_nonce and
                   recovery_hold_reason(saved['reason']) and type(saved['atNs']) is int and
                   0 < saved['atNs'] <= time.monotonic_ns(), 'FIVE_RECOVERY_HOLD_RECEIPT')
        except (RuntimeError, OSError, ValueError, KeyError, TypeError, AttributeError):
            saved = None
        if saved is None and inner is None:
            return {'error':code,'frames':frames,'primary':outer,'cleanup':[]}
        function = 'qualify_panel' if saved is not None else 'recovery_disposal'
        primary = {**outer, 'code':(saved or inner)['reason'], 'frame':{'file':'vm.py','function':function,'line':0}}
        cleanup = [] if code == primary['code'] else [outer]
        if inner is not None and inner['cleanup'] and primary['code'] != 'FIVE_RECOVERY_CLEANUP_UNKNOWN':
            cleanup.append({**outer, 'code':'FIVE_RECOVERY_CLEANUP_UNKNOWN',
                            'frame':{'file':'vm.py','function':'recovery_disposal','line':0}})
        return {'error':primary['code'],'frames':[primary['frame']],'primary':primary,
                'cleanup':cleanup}
    path = work/'vm'/'fork-ppp-failure.json'
    if not path.is_file():
        return {'error':code,'frames':frames,'primary':outer,'cleanup':[]}
    try:
        raw = path.read_bytes()
        l.need(check_evidence(hashlib.sha256(raw).hexdigest(), raw) == 'fork-ppp-failure', 'VM_LAC_FAILURE')
        ledger = json.loads(raw)
    except (RuntimeError,OSError,ValueError,KeyError,TypeError):
        return {'error':code,'frames':frames,'primary':outer,'cleanup':[]}
    primary, cleanup = ledger['primary'], ledger['cleanup']
    if code != primary['code'] and not any(row['code'] == code for row in cleanup):
        cleanup.append(outer)
    return {'error':primary['code'],'frames':[primary['frame']],'primary':primary,'cleanup':cleanup}


def controller(work, mode, launch_exercise=None):
    l.need(mode == 'test-b', 'VM_TEST_B_ONLY')
    l.need(work.parent == l.SCRATCH and work.resolve() == work and re.fullmatch(r'test-b-five-[a-z0-9_]{8}', work.name), 'WORK_PATH')
    owner = l.load(work/'owner.json')
    source = l.load(work/'source.json')
    five_pin = None
    modes = (launch_exercise, owner.get('exercise'), source.get('exercise'))
    if launch_exercise is not None or any(which in l.VM_FIVE_EXERCISES for which in modes):
        l.need(launch_exercise in l.VM_FIVE_EXERCISES and modes==(launch_exercise,)*3, 'VM_FIVE_CONTROLLER_MODE')
        import five_admission as admission
        try:
            five_pin = admission.require_controller(owner, source, is_creator_ancestor=
                                                    lambda pid: proc_descends(os.getpid(), pid), receive=
                                                    lambda pid: admission.receive_creator(work, pid))
        except admission.Refusal as exc:
            raise l.Hold(str(exc)) from exc
        if owner['exercise'] in (l.VM_FIVE_INSERT, *l.VM_FIVE_RECOVERY):
            check_harness(source['harness'], True, owner['exercise'])
    cg = fence(work, owner)
    l.save(work/'isolation.json', {'backend': 'vm', 'scope': str(cg), 'limits': l.VM_CAPS,
                                  'lock': l.LOCK_ID, 'lockOwnerPid': owner['pid'], 'hostNamespaces': owner['vmHostNamespaces'],
                                  'inputSources': {name: str(path) for name, path in FILES.items()}, 'toolsSource': str(TOOLS)})
    try:
        scope_run(work, owner, cg, source, five_pin)
    except Exception as exc:
        code = str(exc) if isinstance(exc, l.Hold) else f'{type(exc).__name__}:{getattr(exc, "errno", None)}'
        frames = [{'file': Path(f.filename).name, 'function': f.name, 'line': f.lineno} for f in traceback.extract_tb(exc.__traceback__)]
        receipt = failure_receipt(work, code, frames, **(
            {'recovery_nonce': owner['nonce']} if launch_exercise in l.VM_FIVE_RECOVERY else {}))
        l.save(work/'failure.json', receipt)
        print('HOLD', receipt['error'], receipt['frames'], flush=True)
        return 78
    l.need(owner.get('exercise') in l.VM_EXERCISES, 'VM_CONTROLLER_UNEXPECTED_SUCCESS')
    return 0


if __name__ == '__main__':
    os.umask(0o077)
    if sys.argv[1] == 'inner':
        inner(json.loads(sys.argv[2]), sys.argv[3], json.loads(sys.argv[4]), sys.argv[5], float(sys.argv[6]),
              None if sys.argv[7] == '-' else sys.argv[7], sys.argv[8], None if sys.argv[9] == '-' else sys.argv[9])
    else:
        try:
            l.need(len(sys.argv) in (3,4), 'VM_CONTROLLER_ARGS')
            sys.exit(controller(Path(sys.argv[1]), *sys.argv[2:]))
        except (l.Hold, OSError) as exc:
            print('HOLD', exc, flush=True)
            sys.exit(78)
