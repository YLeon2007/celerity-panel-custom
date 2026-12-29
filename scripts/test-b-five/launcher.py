#!/usr/bin/python3
"""Creator, boundary fences and input enrollment for the five-role TEST B fixture."""
import argparse
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess as sp
import sys
import tempfile
import time

import vm_timing as timing

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCRATCH = Path('/home/leon/.hermes/cache/scratch')
STOP = SCRATCH / 'c3-7447-kstop.txt'
LOCK = Path('/home/leon/c3-release-1.6.55-test/ab/dispatch.lock')
LOCK_ID = (2050, 2637359)
WATCH_UNIT = 'c3-kernel-watch.service'
WATCH_ARGV = [b'/bin/bash', b'/home/leon/.hermes/scripts/c3-kernel-watch.sh', b'']
MAP = ['0', '1000', '1', '1', '100000', '65536']
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'HOME': '/nonexistent'}
GIT = ('/usr/bin/git', '--no-optional-locks', '--no-replace-objects', '-C', str(REPO))
GIT_ENV = {**ENV, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null',
           'GIT_NO_LAZY_FETCH': '1', 'GIT_ALLOW_PROTOCOL': '', 'GIT_TERMINAL_PROMPT': '0'}
ROLES = {'P': '10.77.57.2', 'R1': '10.77.57.3', 'R2': '10.77.57.4', 'A': '10.77.57.5', 'B': '10.77.57.6'}
PRODUCT_PHASES = ('opening-topology', 'r1-ppp', 'add', 'baseline', 'fault-p-r1', 'fault-r1-a', 'fault-r1-b',
                  'geo-preservation', 'continuous-return', 'remove', 'withdrawn-readback')
DONOR = Path('/home/leon/c3-1658-qualification-mMFqCXsB/return-card58/packet-s99w3hjr')
INPUTS = {
    'base': (Path('/home/leon/c3-1664-testb/inputs/guest-base.tar'), 'a50feffac9a1fb23b0d7aa34b0710db01362323d98de835116f6f9b2227b7fc4'),
    'guestnet': (DONOR/'guestnet3.py', '862a05e8d86a46786d6fd5d856dec5ae7f5fa2ac158f52871ec8893845d19fdf'),
    'oci': (DONOR/'template/config.json', 'b730b77535ddf5621c992aa076feaaca695b5fc8fd19634c9fc2b0bbcf4c9367'),
    'xray': (Path('/home/leon/c3-tools/xray-26.11.9/Xray-linux-64.zip'), 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'),
}
CAPS = {'cpu.max': '600000 100000', 'memory.high': '10737418240', 'memory.max': '12884901888', 'memory.swap.max': '536870912'}
VM_RAM_MIB = {'P': 3072, 'R1': 1024, 'R2': 1024, 'A': 1024, 'B': 1024}
VM_PID_LIMITS = {'P': 512, 'R1': 256, 'R2': 256, 'A': 256, 'B': 256}
VM_SUPERVISOR_PIDS = 64
# Leave 2 GiB for TCG, disk cache and the supervisor before soft reclaim.
VM_CAPS = {'cpu.max': '500000 100000', 'memory.high': str(9 << 30), 'memory.max': str(10 << 30),
           'memory.swap.max': '0', 'pids.max': str(sum(VM_PID_LIMITS.values()) + VM_SUPERVISOR_PIDS)}
VM_CONTROLLER_SECONDS = 1210
VM_WATCHDOG_SECONDS = VM_CONTROLLER_SECONDS + 20
VM_SCOPE_SECONDS = VM_WATCHDOG_SECONDS + 10
VM_HARNESS = ('launcher.py', 'vm_timing.py', 'native.py', 'vm.py', 'vm_fabric.py', 'vm_guest.py', 'vm_prepare.py',
              'vm_panel.py', 'vm_panel_seed.py', 'vm_panel_bootstrap.cjs', 'vm_panel_opening.cjs')
VM_EXERCISE = 'simple-fork'
VM_FORK_CONTINUATION = 'simple-fork-continuation'
VM_SIMPLE_FORKS = (VM_EXERCISE, VM_FORK_CONTINUATION)
VM_FIVE_ORDINARY = 'five-ordinary'
VM_FIVE_INSERT = 'five-insert'
VM_FIVE_RECOVERY = ('five-recovery-apply', 'five-recovery-delete')
VM_FIVE_EXERCISES = (VM_FIVE_ORDINARY, VM_FIVE_INSERT, *VM_FIVE_RECOVERY)
VM_MANAGED_FORK = 'managed-fork'
VM_SETUP_IDENTITY = 'setup-identity'
VM_ONBOARDING = 'onboarding-wizard'
VM_IDENTITY_EXERCISES = (VM_SETUP_IDENTITY, VM_ONBOARDING)
VM_EXERCISES = (*VM_SIMPLE_FORKS, *VM_FIVE_EXERCISES, VM_MANAGED_FORK, *VM_IDENTITY_EXERCISES)
VM_SETUP_MODULE = 'vm_setup_identity.py'
VM_WIZARD_MODULE = 'vm_onboarding_wizard.py'
VM_EXERCISE_MODULES = ('vm_fork_entry.py', 'simple_fork_baseline.py', 'simple_fork_scenario.py',
                       'subscriber_flow.py', 'r1_ppp.py', 'r1_ppp_runner.py', 'r1_ppp_provision.py',
                       'vm_fork_ppp.py', 'vm_fork_traffic.py')
VM_FIVE_MODULES = (*VM_EXERCISE_MODULES, 'vm_five_client.py', 'vm_five_relay.py', 'acceptance_170.py')
VM_INSERT_MODULES = (*VM_FIVE_MODULES, 'topology_window.py', 'vm_five_insert.py')
VM_RECOVERY_MODULES = (*VM_FIVE_MODULES, 'vm_five_recovery.py', 'vm_recovery_wire.py', 'vm_recovery_panel.py')
VM_MANAGED_MODULE = 'vm_fork_managed.py'
VM_MANAGED_MODULES = (*VM_EXERCISE_MODULES, VM_MANAGED_MODULE, 'vm_fork_snapshot.py',
                      'vm_fork_broadcast.py', 'vm_fork_release.py')
VM_OLD_XRAY = (Path('/home/leon/xray-v26.3.27/xray'),
               '8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed')
VM_OLD_XRAY_INPUT = Path('/input/xray-old')
VM_EXERCISE_CONTROLLER_SECONDS = 1980
VM_EXERCISE_WATCHDOG_SECONDS = VM_EXERCISE_CONTROLLER_SECONDS + 20
VM_EXERCISE_SCOPE_SECONDS = VM_EXERCISE_WATCHDOG_SECONDS + 10
VM_RECOVERY_RUN_SECONDS = 34 * 60
VM_RECOVERY_OUTER_RESERVE = 12  # original scope/gateway/watch readback and result publication
SCOPERE = r'/[^\s]+/hermes-testb-five-[a-f0-9]{16}\.scope'
NS = ('net', 'mnt', 'pid', 'uts', 'cgroup', 'ipc')


def vm_seconds(exercise, factor=None, cap=timing.MAX_RUN_SECONDS):
    factor = timing.factor() if factor is None else factor
    base = VM_EXERCISE_CONTROLLER_SECONDS if exercise else VM_CONTROLLER_SECONDS
    scope = min((base + 30) * factor, cap)
    return scope - 30 * factor, scope - 10 * factor, scope


def recovery_scope_cap(started):
    return VM_RECOVERY_RUN_SECONDS - VM_RECOVERY_OUTER_RESERVE - int(time.monotonic()-started+.999999)


class Hold(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Hold(code)


def absent(path, code):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise Hold(code)


def ident(s):
    return (s.st_dev, s.st_ino)


def start(pid):
    row = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    need(row[0] not in ('Z', 'X'), 'PROCESS_DEAD')
    return row[19]


def ns(pid='self', fields=NS):
    return {k: os.readlink(f'/proc/{pid}/ns/{k}') for k in fields}


def boot():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def enroll_kernel_watch():
    absent(STOP, 'KERNEL_STOP_MARKER')
    result = sp.run(['/usr/bin/systemctl', '--user', 'show', WATCH_UNIT, '-p', 'MainPID', '--value'],
                    capture_output=True, timeout=5)
    raw = result.stdout.strip()
    need(result.returncode == 0 and re.fullmatch(rb'[1-9][0-9]*', raw), 'KERNEL_WATCH_ABSENT')
    pid = int(raw)
    try:
        watch = (pid, start(pid))
    except FileNotFoundError as e:
        raise Hold('KERNEL_WATCH_ABSENT') from e
    kernel_guard(watch)
    return watch


def kernel_guard(watch):
    absent(STOP, 'KERNEL_STOP_MARKER')
    p, ticks = watch
    try:
        need(start(p) == ticks and Path(f'/proc/{p}/cmdline').read_bytes().split(b'\0') == WATCH_ARGV,
             'KERNEL_WATCH_CHANGED')
    except FileNotFoundError as e:
        raise Hold('KERNEL_WATCH_ABSENT') from e


def flock_file():
    fd = os.open(LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        lock = os.fstat(fd)
        need(stat.S_ISREG(lock.st_mode) and ident(lock) == LOCK_ID == ident(LOCK.lstat()), 'SHARED_LOCK_CHANGED')
        return fd
    except BaseException:
        os.close(fd)
        raise


def save(path, obj):
    with path.open('x', encoding='utf-8') as out:
        json.dump(obj, out, indent=2, sort_keys=True)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())
    with directory_fd(path.parent) as fd:
        os.fsync(fd)


@contextmanager
def directory_fd(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


def load(path):
    return json.loads(path.read_bytes())


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def verify(path, sha):
    need(path.resolve() == path and stat.S_ISREG(path.lstat().st_mode) and digest(path) == sha, 'INPUT_PIN:' + path.name)


def slot(role):
    need(role in ROLES, 'INVALID_ROLE')
    return 'xray-bridge' if role in ('A', 'B') else 'xray'


def independent_boots(rows, host):
    return set(rows) == set(ROLES) and len({host, *(x['boot'] for x in rows.values())}) == 6


def check_routes(rows, iface, family):
    allowed = [ipaddress.ip_network(x) for x in (('127.0.0.0/8', '10.77.57.0/24') if family == 4 else ('::1/128',))]
    for row in rows:
        need(not (row.keys() & {'gateway', 'via', 'nhid', 'nexthops', 'encap', 'newdst'}) and row.get('dst') not in (None, 'default') and
             row.get('dev') in ('lo', iface), 'ROUTE_NEXTHOP_OR_INTERFACE')
        net = ipaddress.ip_network(row['dst'], strict=False)
        def contains(parent):
            return (net.version == parent.version and int(parent.network_address) <= int(net.network_address) and
                    int(net.broadcast_address) <= int(parent.broadcast_address))
        need(any(contains(x) for x in allowed) and (row['dev'] != iface or contains(allowed[-1])), 'ROUTE_OUTSIDE_FABRIC')


def check_execstart(raw, argv, pid):
    # Native systemd 257 show(ExecStart) for an active simple service.
    prefix = '{ path=' + argv[0] + ' ; argv[]=' + ' '.join(argv) + ' ; ignore_errors=no ; start_time=['
    tail = f'] ; stop_time=[n/a] ; pid={pid} ; code=(null) ; status=0/0 }}'
    need(type(pid) is int and pid > 1 and re.fullmatch(re.escape(prefix) + r'[^\[\]{};\n]+' + re.escape(tail), raw), 'LOADED_EXECSTART')


def check_opening_profile(before, after, started_us):
    need(before == after, 'PROFILE_DRIFT')
    need(type(started_us) is int and max(before['mtimeNs'], before['ctimeNs']) < started_us * 1000, 'PROFILE_NOT_BEFORE_EXEC')


def gateway():
    out = sp.check_output(['/usr/bin/systemctl', '--user', 'show', 'hermes-gateway.service', '-p', 'MainPID,NRestarts,OOMPolicy'], timeout=5, text=True)
    props = dict(row.split('=', 1) for row in out.splitlines())
    need(props.get('OOMPolicy') == 'continue' and props.get('MainPID', '0').isdigit() and int(props['MainPID']) > 1, 'GATEWAY_NOT_PROTECTED')
    return props


def room(path):
    s = os.statvfs(path)
    need(s.f_bavail * s.f_frsize >= 12 * (1 << 30) and s.f_favail >= 200000, 'SCRATCH_CAPACITY')


def harness_modules(exercise):
    # Host/controller only: the guest imports launcher.py but never MAIN.
    return (*VM_HARNESS, 'five_admission.py') if exercise in VM_FIVE_EXERCISES else VM_HARNESS


def exercise_modules(harness, exercise=VM_EXERCISE):
    if exercise in VM_FIVE_EXERCISES:
        names = (VM_RECOVERY_MODULES if exercise in VM_FIVE_RECOVERY else
                 VM_INSERT_MODULES if exercise == VM_FIVE_INSERT else VM_FIVE_MODULES)
        need(set(harness) <= {*harness_modules(exercise), *names}, 'VM_FIVE_ROSTER')
        return names
    if exercise in VM_IDENTITY_EXERCISES:
        names = (VM_SETUP_MODULE, VM_WIZARD_MODULE) if exercise == VM_ONBOARDING else (VM_SETUP_MODULE,)
        need(set(harness) <= {*VM_HARNESS, *names}, 'VM_EXERCISE_ROSTER')
        return names
    if exercise == VM_MANAGED_FORK:
        need(set(harness) <= {*VM_HARNESS, *VM_MANAGED_MODULES}, 'VM_MANAGED_ROSTER')
        return VM_MANAGED_MODULES
    need(exercise in VM_SIMPLE_FORKS and VM_MANAGED_MODULE not in harness, 'VM_EXERCISE_MODE')
    extra = set(harness) - set(VM_HARNESS) - set(VM_EXERCISE_MODULES)
    need(len(extra) <= 6 and all(re.fullmatch(r'(?:simple_fork|vm_fork)_[a-z_]{1,30}\.py', n) for n in extra),
         'VM_EXERCISE_ROSTER')
    return (*VM_EXERCISE_MODULES, *sorted(extra))


def managed_inputs(run):
    """Additional individual read-only bwrap inputs for managed-fork only."""
    from vm_panel_seed import managed_release_inputs
    return {str(VM_OLD_XRAY_INPUT): VM_OLD_XRAY[0], **managed_release_inputs(run)}


def _source_check(commit, tree, factor):
    need(all(re.fullmatch(r'[0-9a-f]{40}', x) for x in (commit, tree)), 'LITERAL_COMMIT_AND_TREE_REQUIRED')
    def git(*args):
        return sp.check_output([*GIT, *args], env=GIT_ENV, timeout=30 * factor)
    need(git('rev-parse', f'{commit}^{{commit}}', f'{commit}^{{tree}}').decode().split() == [commit, tree], 'SOURCE_PAIR')
    return git


def _committed_blob(git, commit, name):
    path = HERE/name
    need(path.is_file(), 'VM_HARNESS_MISSING:' + name)
    blob = git('show', f'{commit}:scripts/test-b-five/{name}')
    need(blob == path.read_bytes(), 'LAUNCHER_GIT_DRIFT:' + name)
    return blob


def _five_source_blobs(commit, tree, exercise, factor):
    git = _source_check(commit, tree, factor)
    return {name: _committed_blob(git, commit, name) for name in
            (*harness_modules(exercise), *exercise_modules({}, exercise))}


def bind_source(run, commit, tree, backend='oci', *, exercise=None, pins=None, factor=1, _five_blobs=None):
    need(exercise is None or (exercise in VM_EXERCISES and backend == 'vm'), 'VM_EXERCISE_MODE')
    need(pins is None or (exercise in VM_EXERCISES and type(pins) is dict and all(
         type(k) is str and type(v) is str and re.fullmatch(r'[a-f0-9]{64}', v) for k,v in pins.items())), 'VM_EXERCISE_PINS')
    pins = {} if pins is None else pins
    git = _source_check(commit, tree, factor)
    names = ('launcher.py', 'vm_timing.py', 'native.py', 'observe.py') if backend == 'oci' else harness_modules(exercise)
    if exercise:
        names += exercise_modules(pins, exercise)
    if _five_blobs is not None:
        need(exercise in VM_FIVE_EXERCISES and not pins and set(_five_blobs) == set(names), 'VM_FIVE_ROSTER')
    staged = run/'harness'
    staged.mkdir(mode=0o700)
    for name in names:
        path = HERE/name
        if _five_blobs is not None:
            blob = _five_blobs[name]
        elif name in pins:
            need(path.resolve() == path and stat.S_ISREG(path.lstat().st_mode), 'VM_EXERCISE_PIN_PATH:' + name)
            blob = path.read_bytes()
            need(hashlib.sha256(blob).hexdigest() == pins[name], 'VM_EXERCISE_PIN:' + name)
        else:
            blob = _committed_blob(git, commit, name)
        with (staged/name).open('xb') as out:
            out.write(blob)
        (staged/name).chmod(0o400)
    archive = run/'candidate.tar'
    with archive.open('xb') as out:
        sp.run([*GIT, 'archive', '--format=tar', commit], env=GIT_ENV, stdout=out, timeout=45 * factor, check=True)
    archive.chmod(0o400)
    harness = ({name: hashlib.sha256(blob).hexdigest() for name, blob in _five_blobs.items()}
               if _five_blobs is not None else {p.name: digest(p) for p in sorted(staged.iterdir())})
    source = {'commit': commit, 'tree': tree, 'archiveSha256': digest(archive), 'backend': backend,
              'exercise': exercise, 'harnessOverlay': pins, 'harness': harness,
              'inputs': {k: [str(path), sha] for k, (path, sha) in INPUTS.items()} if backend == 'oci' else {}}
    save(run/'source.json', source)
    return source


def scope_state(name):
    need(re.fullmatch(r'hermes-testb-five-[a-f0-9]{16}\.scope', name), 'SCOPE_NAME')
    candidates = list(Path(f'/sys/fs/cgroup/user.slice/user-{os.getuid()}.slice').glob(f'**/{name}'))
    need(len(candidates) <= 1, 'SCOPE_NOT_UNIQUE')
    if not candidates:
        return 'absent'
    return 'empty' if 'populated 0' in (candidates[0]/'cgroup.events').read_text().splitlines() else 'populated'


def pulse(run):
    new = run/'pulse.next'
    save(new, {'pid': os.getpid(), 'start': start(os.getpid()), 'ns': ns(fields=('net','mnt')),
               'boot': boot(), 'atNs': time.monotonic_ns()})
    new.replace(run/'pulse.json')


def scope_command(work, name, mode, backend, exercise=None, *, factor=None, cap=timing.MAX_RUN_SECONDS):
    need(backend in ('oci', 'vm'), 'UNKNOWN_BACKEND')
    need(exercise is None or (exercise in VM_EXERCISES and backend == 'vm' and mode == 'test-b'), 'VM_EXERCISE_MODE')
    if backend == 'vm':
        need(mode == 'test-b', 'VM_TEST_B_ONLY')
        factor = timing.factor() if factor is None else factor
        controller, watchdog, scope = vm_seconds(bool(exercise), factor, cap)
        need(controller > 0, 'VM_RUN_BUDGET')
        scoped_env = {timing.KEY: str(factor), 'TESTB_VM_CONTROLLER_SECONDS': str(controller)}
        limits = ['CPUQuota=500%', f'MemoryHigh={VM_CAPS["memory.high"]}', f'MemoryMax={VM_CAPS["memory.max"]}',
                  f'MemorySwapMax={VM_CAPS["memory.swap.max"]}', f'TasksMax={VM_CAPS["pids.max"]}', 'Delegate=pids',
                  f'RuntimeMaxSec={scope}s', f'TimeoutStopSec={5 * factor}s']
        timeout = f'{watchdog}s'
        # The VM controller can see the outer watcher/creator and starts bwrap
        # inside the same scope. The guest creator itself sees no host fabric.
        isolation = []
        entry = work/'harness/vm.py'
    else:
        scoped_env = {}
        limits = ['CPUQuota=600%', 'MemoryHigh=10G', 'MemoryMax=12G', 'MemorySwapMax=512M']
        timeout = '12m'
        isolation = ['/usr/bin/unshare', '-Urnm', '--propagation', 'private',
                     '--map-users=1:100000:65536', '--map-groups=1:100000:65536', '--']
        entry = work/'harness/native.py'
    return ['/usr/bin/systemd-run', '--user', '--scope', '--collect', '--quiet', '--unit='+name,
            '-p', 'OOMPolicy=stop', *(arg for limit in limits for arg in ('-p', limit)),
            '--', '/usr/bin/nice', '-n', '10', '/usr/bin/timeout', '--foreground', timeout, *isolation,
            '/usr/bin/env', '-i', *(f'{k}={v}' for k,v in {**ENV, **scoped_env, 'HOME': str(work/'home'), 'TMPDIR': str(work/'tmp')}.items()),
            '/usr/bin/python3', '-Bs', entry, work, mode, *([exercise] if exercise in VM_FIVE_EXERCISES else [])]


def _five_preflight(commit, tree, exercise, factor, admission, opening):
    current = admission.read_main(commit, tree, 'vm', exercise)
    need(current == opening, 'FIVE_MAIN_CHANGED')
    admission.ensure_unspent(current)
    blobs = _five_source_blobs(commit, tree, exercise, factor)
    import vm
    reader = getattr(vm, 'five_input_pins', None)
    need(callable(reader), 'FIVE_INPUT_READER_MISSING')
    current.check_inputs(reader(exercise))
    return blobs


def launch(commit, tree, mode, backend='oci', *, exercise=None, pins=None):
    if exercise not in VM_FIVE_EXERCISES:
        return _launch(commit, tree, mode, backend, exercise=exercise, pins=pins)
    need(backend == 'vm' and mode == 'test-b', 'VM_EXERCISE_MODE')
    need(pins is None, 'FIVE_HARNESS_OVERLAY_FORBIDDEN')
    import five_admission as admission
    recovery_clock = {'recovery_started': time.monotonic()} if exercise in VM_FIVE_RECOVERY else {}
    try:
        opening = admission.read_main(commit, tree, backend, exercise)
        # _launch reopens the same MAIN file and checks the full committed
        # source roster and exact input pins before creating a one-shot claim.
        return _launch(commit, tree, mode, backend, exercise=exercise, five=(admission, opening), **recovery_clock)
    except admission.Refusal as exc:
        raise Hold(str(exc)) from exc


def _print_scope_hold(run, rc):
    detail = run/'failure.json'
    print('HOLD:', load(detail)['error'] if detail.exists() else f'NATIVE_SCOPE_EXIT_{rc}', flush=True)


def _launch(commit, tree, mode, backend, *, exercise, pins=None, five=None, recovery_started=None):
    need((five is not None) == (exercise in VM_FIVE_EXERCISES), 'FIVE_ADMISSION_REQUIRED')
    started = time.monotonic()
    recovery = exercise in VM_FIVE_RECOVERY
    if recovery and recovery_started is not None:
        started = recovery_started
    accel = timing.host_accel() if backend == 'vm' else None
    factor = timing.host_factor(accel=accel) if accel is not None else 1
    need(five is None or (accel == 'kvm' and factor == 1), 'FIVE_KVM_REQUIRED')
    need(backend != 'vm' or mode == 'test-b', 'VM_TEST_B_ONLY')
    need(exercise is None or (exercise in VM_EXERCISES and backend == 'vm' and mode == 'test-b'), 'VM_EXERCISE_MODE')
    need(pins is None or exercise is not None, 'VM_EXERCISE_PINS')
    need(os.getuid() == os.geteuid() == 1000 and os.environ.get('TMPDIR') == str(SCRATCH) and SCRATCH.resolve() == SCRATCH, 'OUTER_CONTEXT')
    watch = enroll_kernel_watch() if five is None else None
    fd = flock_file()
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise Hold('SHARED_DISPATCH_BUSY') from e
        five_blobs = None
        if five is not None:
            admission, opening = five
            five_blobs = _five_preflight(commit, tree, exercise, factor, admission, opening)
            watch = enroll_kernel_watch()
        kernel_guard(watch)
        room(SCRATCH)
        before = gateway()
        if recovery:
            need(vm_seconds(True, factor, recovery_scope_cap(started))[0] > 0, 'FIVE_RECOVERY_RUN_BUDGET')
        if five is not None:
            # No run directory, log, scope, or boot media before a durable use.
            pid = os.getpid()
            owner_epoch = {'pid': pid, 'start': start(pid), 'boot': boot(), 'nonce': os.urandom(16).hex()}
            need(ident(os.fstat(fd)) == LOCK_ID == ident(LOCK.lstat()) and not LOCK.is_symlink(), 'SHARED_LOCK_CHANGED')
            claimed = admission.claim(opening, owner_epoch)
        run = Path(tempfile.mkdtemp(prefix='test-b-five-', dir=SCRATCH))
        print('Evidence:', run, flush=True)
        name = 'hermes-testb-five-' + os.urandom(8).hex() + '.scope'
        owner = {'inode': list(ident(run.lstat())), 'scope': name, 'pid': os.getpid(), 'start': start(os.getpid()),
                 'ns': ns(), 'boot': boot(), 'watch': watch}
        if backend == 'vm':
            owner.update(lockFd=fd, vmHostNamespaces=ns(fields=('net', 'mnt', 'pid', 'user')), accel=accel)
            if exercise:
                owner.update(exercise=exercise)
                owner.update(owner_epoch if five is not None else {'nonce': os.urandom(16).hex()})
        save(run/'owner.json', owner)
        save(run/'host-before.json', {'watch': watch, 'lock': LOCK_ID, 'gateway': before})
        source = bind_source(run, commit, tree, backend, exercise=exercise, pins=pins, factor=factor, _five_blobs=five_blobs)
        if exercise == VM_MANAGED_FORK:
            from vm_panel_seed import build_managed_release
            verify(*VM_OLD_XRAY)
            build_managed_release(run, lambda: kernel_guard(watch))
        kernel_guard(watch)
        pulse(run)
        for d in ('home', 'tmp'):
            (run/d).mkdir(mode=0o700)
        env = {**ENV, 'HOME': '/home/leon', 'TMPDIR': str(SCRATCH)}
        for var in ('XDG_RUNTIME_DIR', 'DBUS_SESSION_BUS_ADDRESS'):
            if var in os.environ:
                env[var] = os.environ[var]
        def prepare_scope_argv():
            cap = recovery_scope_cap(started) if recovery else timing.MAX_RUN_SECONDS - int(time.monotonic()-started+.999999)
            command = scope_command(run, name, mode, backend, exercise, factor=factor, cap=cap)
            if backend == 'vm':
                controller, watchdog, scope = vm_seconds(bool(exercise), factor, cap)
                save(run/'timing.json', {'TCG_SLOWDOWN': factor, 'accel': accel, 'hostKvmPresent': timing.KVM.exists(),
                                         'controllerSeconds': controller, 'watchdogSeconds': watchdog, 'scopeSeconds': scope,
                                         'runCapSeconds': VM_RECOVERY_RUN_SECONDS if recovery else timing.MAX_RUN_SECONDS})
            return command

        if not recovery:
            argv = prepare_scope_argv()
        interrupted = False
        def interrupt(*_):
            nonlocal interrupted
            interrupted = True
        originals = {s: signal.signal(s, interrupt) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        stop = None
        try:
            with ExitStack() as stack:
                creator = None
                if five is not None:
                    from vm import proc_descends
                    packet = admission.creator_packet(claimed, opening, source)
                    for module, pin in source['harness'].items():
                        verify(run/'harness'/module, pin)
                    verify(run/'candidate.tar', source['archiveSha256'])
                    creator = stack.enter_context(admission.CreatorHandoff(run, packet))
                out = stack.enter_context((run/'native.log').open('xb'))
                if recovery:
                    # Charge staged archive and helper re-reads before
                    # arming the finite scope, without renewing the clock.
                    argv = prepare_scope_argv()
                proc = sp.Popen(argv, env=env, cwd=run, stdin=sp.DEVNULL, stdout=out, stderr=sp.STDOUT)
                while proc.poll() is None:
                    if stop is None:
                        try:
                            need(not interrupted, 'OPERATOR_STOP')
                            need(not recovery or time.monotonic() < started+VM_RECOVERY_RUN_SECONDS,
                                 'FIVE_RECOVERY_RUN_BUDGET')
                            kernel_guard(watch)
                            need(ident(os.fstat(fd)) == LOCK_ID == ident(LOCK.lstat()) and not LOCK.is_symlink(), 'SHARED_LOCK_CHANGED')
                            room(run)
                            pulse(run)
                            if creator is not None:
                                try:
                                    creator.offer(lambda pid: proc_descends(pid, proc.pid))
                                except admission.Refusal as exc:
                                    raise Hold(str(exc)) from exc
                        except (Hold, OSError) as exc:
                            stop = str(exc) if isinstance(exc, Hold) else type(exc).__name__
                            if not os.path.lexists(run/'stop'):
                                save(run/'stop', {'reason': stop})
                    time.sleep(.35)
                rc = proc.wait()
        finally:
            for sig, handler in originals.items():
                signal.signal(sig, handler)
        save(run/'creator-wait.json', {'code': rc})
        if rc != 0 and exercise in (VM_FIVE_INSERT, *VM_FIVE_RECOVERY):
            # Report the controller's refusal before outer validation can
            # separately refuse cleanup, gateway, or watch evidence.
            try:
                _print_scope_hold(run, rc)
            except (OSError, ValueError, KeyError, TypeError):
                print(f'HOLD: NATIVE_SCOPE_EXIT_{rc}', flush=True)
        closed = scope_state(name)
        after = gateway()
        try:
            kernel_guard(watch)
        except (Hold, OSError) as exc:
            stop = stop or str(exc)
        save(run/'host-after.json', {'gateway': after, 'sameGateway': before == after, 'scope': closed, 'stop': stop})
        need(closed in ('absent', 'empty') and before == after and stop is None, 'OUTER_TEARDOWN_OR_WATCH_HOLD')
        if rc == 0:
            if backend == 'vm':
                need(exercise in VM_EXERCISES, 'VM_SCOPE_UNEXPECTED_SUCCESS')
                result = load(run/'vm-joined.json')
                need(result['status'] == 'NATIVE_CASE_JOINED' and result['nonce'] == owner['nonce'] and
                     result['accel'] == accel == load(run/'vm'/'inputs.json')['accel'] and
                     result['archiveSha256'] == load(run/'source.json')['archiveSha256'] and
                     result['originalWaitsSha256'] == digest(run/'vm'/'waits.json'), 'VM_SCOPE_UNEXPECTED_SUCCESS')
                if exercise in VM_IDENTITY_EXERCISES:
                    need(result['exercise'] == exercise, 'VM_IDENTITY_EXERCISE')
                if exercise == VM_MANAGED_FORK:
                    need(result.get('exercise') == exercise, 'VM_MANAGED_EXERCISE')
                if exercise in VM_SIMPLE_FORKS:
                    need(result.get('exercise') == exercise and result.get('l2tpInstallPath') ==
                         ('continuation' if exercise == VM_FORK_CONTINUATION else 'existing-grant') and
                         result.get('progressSha256') == digest(run/'vm'/'activation-progress.jsonl'), 'VM_L2TP_INSTALL_PATH')
                if exercise in VM_FIVE_EXERCISES:
                    need(result.get('exercise') == exercise and
                         result.get('caseSha256') == digest(run/'vm'/f'{exercise}-case.json') and
                         result.get('progressSha256') == digest(run/'vm'/'activation-progress.jsonl'), 'VM_FIVE_RECEIPTS')
                if exercise == VM_SETUP_IDENTITY:
                    need(result['exercise'] == exercise and
                         result['witnessSha256'] == digest(run/'vm'/'setup-identity-witness.json') and
                         result['caseSha256'] == digest(run/'vm'/'setup-identity-case.json'), 'VM_SETUP_IDENTITY_RECEIPTS')
                elif exercise == VM_ONBOARDING:
                    need(result['witnessSha256'] == digest(run/'vm'/'onboarding-wizard-witness.json') and
                         result['caseSha256'] == digest(run/'vm'/'onboarding-wizard-case.json') and
                         result['progressSha256'] == digest(run/'vm'/'activation-progress.jsonl'), 'VM_WIZARD_RECEIPTS')
                need(not recovery or time.monotonic() < started+VM_RECOVERY_RUN_SECONDS, 'FIVE_RECOVERY_RUN_BUDGET')
                save(run/'result.json', {**result, 'status': 'PASS', 'scope': closed})
                print(f'PASS: joined five-VM {exercise} TEST B', flush=True)
            else:
                result = load(run/'bootstrap.json')
                need(mode == 'bootstrap' and result['status'] == 'BOOTSTRAP_ONLY' and set(result['roles']) == set(ROLES) and
                     all(not os.path.lexists(run/r/'root') for r in ROLES), 'BOOTSTRAP_RECEIPTS')
                print('BOOTSTRAP_ONLY: five private native systemd/Xray roles; not TEST B', flush=True)
        elif exercise not in (VM_FIVE_INSERT, *VM_FIVE_RECOVERY):
            _print_scope_hold(run, rc)
        return rc
    finally:
        os.close(fd)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=['bootstrap', 'test-b'])
    p.add_argument('commit')
    p.add_argument('tree')
    p.add_argument('--backend', choices=['oci', 'vm'], default='oci')
    p.add_argument('--exercise', choices=VM_EXERCISES)
    p.add_argument('--exercise-pins', type=Path, help='JSON exact SHA-256 map of approved harness-only worktree overlays')
    a = p.parse_args()
    os.umask(0o077)
    try:
        need(a.exercise not in VM_FIVE_EXERCISES or a.exercise_pins is None, 'FIVE_HARNESS_OVERLAY_FORBIDDEN')
        return launch(a.commit, a.tree, a.mode, a.backend, exercise=a.exercise,
                      pins=load(a.exercise_pins) if a.exercise_pins else None)
    except (Hold, OSError, ValueError, sp.SubprocessError) as e:
        print('HOLD:', str(e) if isinstance(e, Hold) else f'{type(e).__name__}:{getattr(e, "errno", None)}', file=sys.stderr)
        return 78


if __name__ == '__main__':
    # Keep the outer seed builder's imported launcher and its Hold type shared.
    sys.modules.setdefault('launcher', sys.modules[__name__])
    sys.exit(main())
