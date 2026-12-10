"""Fixed one-end receiver. No stdin-free action may change files or units."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

MAIN = Path('/usr/local/etc/xray/config.json')
BRIDGE = Path('/usr/local/etc/xray-bridge/config.json')
XRAY = Path('/usr/local/bin/xray')
SYSTEM = Path('/etc/systemd/system')  # the actual DIRECT/held MAIN flock inode
VAULT = Path('/var/lib/celerity-rebuild-l2tp-direct')
PROC = Path('/proc')
MACHINE = Path('/etc/machine-id')
CGROUP = Path('/sys/fs/cgroup/system.slice/xray-bridge.service')
UNIT = 'xray-bridge.service'
SYSTEMCTL = '/usr/bin/systemctl'
FILESYSTEM_ROOT = Path('/')
LIMIT = 1 << 20
END = 0.0
check = 'bridge-input'
EMPTY = ('DropInPaths SourcePath ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost ExecReload '
         'PropagatesStopTo PropagatesReloadTo RequiredBy RequisiteOf BoundBy ConsistsOf UpheldBy '
         'TriggeredBy Triggers OnFailure OnSuccess PartOf StopPropagatedFrom').split()
OMITTABLE = set(k for k in EMPTY if k.startswith('Exec'))
NONE = 'FailureAction SuccessAction StartLimitAction JobTimeoutAction'.split()
PROPS = ('Id LoadState NeedDaemonReload ActiveState SubState Job MainPID ControlPID InvocationID ExecStart '
         'FragmentPath Type KillMode User PrivateNetwork RootDirectory RootImage').split() + EMPTY + NONE
NEIGHBOR = 'Id LoadState ActiveState SubState Job MainPID InvocationID'.split()


def need(condition):
    if not condition:
        raise ValueError('unproved')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def remaining(cap):
    left = END - time.monotonic()
    need(left > 0)
    return min(left, cap)


def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True, ensure_ascii=True).encode('ascii')


def generation(s):
    return [s.st_dev, s.st_ino, s.st_ctime_ns, s.st_mtime_ns, s.st_uid, s.st_gid, s.st_mode, s.st_size, s.st_nlink]


def directories(path):
    rows = []
    root = FILESYSTEM_ROOT
    parts = path.relative_to(root).parts
    for parent in (root.joinpath(*parts[:i]) for i in range(len(parts) + 1)):
        s = parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022)
        rows.append([s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode])
    return rows


def read_profile(path, bound=LIMIT):
    parents = directories(path.parent)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_NOATIME), 'rb') as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and not s.st_mode & 0o7022
             and 0 < s.st_size <= bound)
        raw = f.read(s.st_size + 1)
        pin = generation(s)
        need(len(raw) == s.st_size and generation(os.fstat(f.fileno())) == pin == generation(path.lstat())
             and directories(path.parent) == parents)
        return raw, [pin, parents, digest(raw)], s, sorted(os.listxattr(f.fileno()))


def bounded(path, limit):
    with path.open('rb') as f:
        raw = f.read(limit + 1)
    need(len(raw) <= limit)
    return raw


def command(argv, timeout=3):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            check=True, timeout=remaining(timeout), env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    need(not result.stderr and len(result.stdout) <= 32768)
    return result.stdout.decode('ascii')


def unit(name, keys):
    out = command([SYSTEMCTL, 'show', '--all', *('-p' + k for k in keys), '--', name])
    row = {}
    for line in out.splitlines():
        key, value = line.split('=', 1)
        need(key in keys and key not in row)
        row[key] = value
    need(set(keys) - row.keys() <= OMITTABLE and row['Id'] == name and row['Job'] in ('', '0'))
    return row


def idle():
    need(command([SYSTEMCTL, 'list-jobs', '--no-legend', '--plain', '--no-pager']) == '')


def bridge_unit(running):
    row = unit(UNIT, PROPS)
    need(all(not row.get(key) for key in EMPTY) and all(row[key] == 'none' for key in NONE))
    need(row['LoadState'] == 'loaded' and row['NeedDaemonReload'] == 'no' and row['ControlPID'] == '0'
         and row['FragmentPath'] == str(SYSTEM / UNIT) and row['Type'] == 'simple'
         and row['KillMode'] == 'control-group' and row['User'] == 'nobody' and row['PrivateNetwork'] == 'no'
         and not row['RootDirectory'] and not row['RootImage'])
    # Only canonical argv (systemd appends per-invocation diagnostics).
    start = '{ path=' + str(XRAY) + ' ; argv[]=' + str(XRAY) + ' run -config ' + str(BRIDGE) + ' ; ignore_errors=no ;'
    need(row['ExecStart'].startswith(start) and row['ExecStart'].endswith('}') and row['ExecStart'].count('{') == 1
         and row['ExecStart'].count('}') == 1)
    if running:
        need((row['ActiveState'], row['SubState']) == ('active', 'running')
             and re.fullmatch('[1-9][0-9]{0,9}', row['MainPID']) and int(row['MainPID']) > 1
             and re.fullmatch('[0-9a-f]{32}', row['InvocationID']) and int(row['InvocationID'], 16) != 0)
    else:
        need((row['ActiveState'], row['SubState'], row['MainPID']) == ('inactive', 'dead', '0'))
    return row


def process(pid, bridge_info, binary_info):
    proc = PROC / str(pid)
    network = (proc / 'ns/net').stat()
    host_network = (PROC / 'self/ns/net').stat()
    need((proc / 'exe').readlink() == XRAY and generation((proc / 'exe').stat()) == generation(binary_info)
         and bounded(proc / 'cmdline', 4096) == b'\0'.join(map(os.fsencode, (XRAY, 'run', '-config', BRIDGE, '')))
         and generation((proc / 'root' / BRIDGE.relative_to('/')).stat()) == generation(bridge_info)
         and (network.st_dev, network.st_ino) == (host_network.st_dev, host_network.st_ino)
         and bounded(proc / 'cgroup', 4096) == b'0::/system.slice/xray-bridge.service\n')
    ticks = bounded(proc / 'stat', 4096).rsplit(b') ', 1)[1].split()
    need(ticks[0] not in (b'T', b't', b'Z', b'X') and ticks[19].isdigit())
    need(bounded(CGROUP / 'cgroup.procs', 4096).split() == [str(pid).encode()])
    return int(ticks[19])


def sockets(port, pid=None):
    # Host netns, both families. For a running bridge all its TCP listeners
    # must be the one wildcard forward endpoint; no owner ambiguity (reuseport).
    owned = set()
    if pid is not None:
        for i, fd in enumerate((PROC / str(pid) / 'fd').iterdir()):
            need(i < 16384)
            try:
                match = re.fullmatch(r'socket:\[([0-9]+)\]', str(fd.readlink()))
            except FileNotFoundError:
                continue
            if match:
                owned.add(match[1].encode())
    listener = []
    for name in ('tcp', 'tcp6', 'udp', 'udp6'):
        for line in bounded(PROC / 'net' / name, 8 << 20).splitlines()[1:]:
            fields = line.split()
            local, num = fields[1].split(b':')
            if name.startswith('tcp') and fields[3] != b'0A':
                continue
            if int(num, 16) == port or fields[9] in owned:
                need(pid is not None and name.startswith('tcp') and fields[9] in owned
                     and int(num, 16) == port and local in (b'0' * 8, b'0' * 32))
                listener.append(name)
    if pid is not None:
        need(1 <= len(listener) <= 2 and len(set(listener)) == len(listener))


def unpopulated():
    try:
        events = bounded(CGROUP / 'cgroup.events', 4096)
    except FileNotFoundError:
        need(not CGROUP.exists())
    else:
        need(b'populated 0' in events.splitlines() and b'populated 1' not in events.splitlines())


def observe(lock, machine, unit_hash, port, running) -> dict[str, Any]:
    global check
    check = 'bridge-lock'
    need(directories(SYSTEM)[-1][:2] == [os.fstat(lock).st_dev, os.fstat(lock).st_ino])
    check = 'bridge-machine'
    need(bounded(MACHINE, 34) in (machine, machine + b'\n'))
    check = 'bridge-vault'
    need(not os.path.lexists(VAULT))
    check = 'bridge-boot'
    boot = bounded(PROC / 'sys/kernel/random/boot_id', 37)
    need(re.fullmatch(rb'[0-9a-f-]{36}\n', boot))
    check = 'bridge-manager-idle'
    idle()
    check = 'bridge-unit'
    row = bridge_unit(running)
    check = 'bridge-neighbor-units'
    neighbors = [unit(name, NEIGHBOR) for name in ('xray.service', 'cc-agent.service')]
    check = 'bridge-fragment'
    fragment, frag, _, _ = read_profile(SYSTEM / UNIT, 16384)
    need(digest(fragment) == unit_hash)
    # No need to read or hash the full executable; inode/proc identity pins it.
    check = 'bridge-binary'
    directories(XRAY.parent)
    binary = XRAY.lstat()
    need(stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and not binary.st_mode & 0o7022)
    check = 'bridge-main-file'
    main, main_pin, _, _ = read_profile(MAIN)
    check = 'bridge-file'
    bridge, bridge_pin, info, attrs = read_profile(BRIDGE)
    need(not attrs and stat.S_IMODE(info.st_mode) in (0o640, 0o644))
    pid = int(row['MainPID'])
    if running:
        check = 'bridge-process'
        pid_fd = os.pidfd_open(pid)
        try:
            ticks = process(pid, info, binary)
            check = 'bridge-listeners'
            sockets(port, pid)
            check = 'bridge-process'
            poll = select.poll()
            poll.register(pid_fd, select.POLLIN)
            need(not poll.poll(0))
        finally:
            os.close(pid_fd)
    else:
        ticks = 0
        check = 'bridge-cgroup'
        unpopulated()
        check = 'bridge-listeners'
        sockets(port)
    check = 'bridge-unit-resample'
    need(row == bridge_unit(running))
    check = 'bridge-manager-idle'
    idle()
    check = 'bridge-observation'
    immutable = [boot.decode('ascii'), frag, generation(binary), neighbors, main_pin]
    identity = [pid, row['InvocationID'], ticks]
    return dict(generation=digest(encode([immutable, bridge_pin, identity])), identity=identity,
                immutable=immutable, bridgePin=bridge_pin, profiles=dict(main=main.decode(), bridge=bridge.decode()))


def stage_and_publish(lock, machine, unit_hash, port, request):
    global check
    before = observe(lock, machine, unit_hash, port, True)
    check = 'bridge-preimage'
    need(request.keys() == {'generation', 'bytes', 'sha256'} and before['generation'] == request['generation'])
    check = 'bridge-request'
    raw = request['bytes'].encode('utf-8')
    need(0 < len(raw) <= LIMIT and digest(raw) == request['sha256'])
    # Scope defense in depth: the only publication this receiver handles is
    # the listener-free BRIDGE subtraction (no new API/routing or dialer).
    check = 'bridge-candidate'
    candidate = json.loads(raw)
    need(candidate.keys() == {'log', 'inbounds', 'outbounds', 'routing'} and candidate['inbounds'] == []
         and candidate['outbounds'] == [{'tag': 'block', 'protocol': 'blackhole'},
             {'tag': 'freedom', 'protocol': 'freedom', 'settings': {'domainStrategy': 'UseIPv4',
                 'finalRules': [{'action': 'block', 'ip': ['geoip:private']}, {'action': 'allow'}]}}]
         and candidate['log'] == {'loglevel': 'warning', 'access': 'none'}
         and candidate['routing'] == {'domainStrategy': 'IPIfNonMatch', 'rules': []})
    pid = before['identity'][0]
    check = 'bridge-file'
    dir_fd = os.open(BRIDGE.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        s = os.fstat(dir_fd)
        need([s.st_dev, s.st_ino] == before['bridgePin'][1][-1][:2])
        check = 'bridge-process'
        pid_fd = os.pidfd_open(pid)
        try:
            return publish(lock, machine, unit_hash, port, before, raw, dir_fd, pid_fd)
        finally:
            os.close(pid_fd)
    finally:
        os.close(dir_fd)


def publish(lock, machine, unit_hash, port, before, raw, directory, pid_fd):
    global check
    check = 'bridge-process'
    poll = select.poll()
    poll.register(pid_fd, select.POLLIN)
    need(not poll.poll(0))
    check = 'bridge-stage'
    remaining(1)
    fd, name = tempfile.mkstemp(prefix='.config.rebuild-unreachable-', suffix='.json', dir=BRIDGE.parent)
    stage = Path(name)
    own = None
    try:
        with os.fdopen(fd, 'wb') as stream:
            s = os.fstat(stream.fileno())
            own = (s.st_dev, s.st_ino)
            stream.write(raw)
            stream.flush()
            os.fchown(stream.fileno(), 0, before['bridgePin'][0][5])
            os.fchmod(stream.fileno(), stat.S_IMODE(before['bridgePin'][0][6]))
            os.fsync(stream.fileno())
        staged, stage_pin, _, attrs = read_profile(stage)
        need(staged == raw and not attrs and tuple(stage_pin[0][:2]) == own)
        # Same native parser/argv as stock stagePair, but stage only one file
        # inside the DIRECT lock. Never call pair publication or enable units.
        check = 'bridge-validator'
        subprocess.run([str(XRAY), 'run', '-test', '-config', name], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=remaining(12), check=True,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        resampled = observe(lock, machine, unit_hash, port, True)
        check = 'bridge-stage-resample'
        need(resampled['generation'] == before['generation']
             and not poll.poll(0) and read_profile(stage)[1] == stage_pin)
        # Last exact file and digest CAS immediately before the only rename.
        check = 'bridge-preimage'
        need(read_profile(BRIDGE)[1] == before['bridgePin'])
        check = 'bridge-publish'
        remaining(1)
        os.replace(stage.name, BRIDGE.name, src_dir_fd=directory, dst_dir_fd=directory)
        own = None
        os.fsync(directory)
        published = observe(lock, machine, unit_hash, port, True)
        check = 'bridge-publication-proof'
        need(published['bridgePin'][0][:2] == list(stage_pin[0][:2]) and published['bridgePin'][2] == digest(raw)
             and published['immutable'] == before['immutable'] and published['identity'] == before['identity']
             and not poll.poll(0))
        # Stop just the retired invocation. No restart, disable, or daemon-reload.
        check = 'bridge-stop'
        remaining(1)
        need(command([SYSTEMCTL, 'stop', '--job-mode=fail', '--', UNIT], timeout=25) == '')
        check = 'bridge-process-death'
        need(poll.poll(0) in ([(pid_fd, select.POLLIN)], [(pid_fd, select.POLLIN | select.POLLHUP)]))
        after = observe(lock, machine, unit_hash, port, False)
        check = 'bridge-readback-proof'
        need(after['immutable'] == before['immutable'] and after['bridgePin'] == published['bridgePin'])
        return {'generation': after['generation']}
    finally:
        if own is not None:
            try:
                s = os.stat(stage.name, dir_fd=directory, follow_symlinks=False)
                need((s.st_dev, s.st_ino) == own)
                os.unlink(stage.name, dir_fd=directory)
            except Exception:
                check = 'bridge-cleanup'
                raise


def main():
    global END, check
    check = 'bridge-input'
    action, machine, unit_hash, port = sys.argv[1:]
    END = time.monotonic() + (75 if action == 'apply' else 15)
    need(os.geteuid() == 0 and re.fullmatch('[0-9a-f]{32}', machine) and re.fullmatch('[0-9a-f]{64}', unit_hash)
         and re.fullmatch('[1-9][0-9]{0,4}', port) and int(port) <= 65535)
    machine, port = machine.encode('ascii'), int(port)
    request = None
    if action == 'apply':
        check = 'bridge-request'
        data = sys.stdin.buffer.read(6 * LIMIT + 4097)
        need(0 < len(data) <= 6 * LIMIT + 4096)
        request = json.loads(data)
    check = 'bridge-lock'
    directories(SYSTEM)
    fd = os.open(SYSTEM, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if action == 'apply' else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        if action == 'apply':
            reply = stage_and_publish(fd, machine, unit_hash, port, request)
        else:
            check = 'bridge-input'
            need(action in ('observe', 'readback'))
            state = observe(fd, machine, unit_hash, port, action == 'observe')
            reply = dict(generation=state['generation'], profiles=state['profiles'])
    finally:
        os.close(fd)
    check = 'bridge-reply'
    remaining(1)
    sys.stdout.buffer.write(encode(reply) + b'\n')


def run():
    try:
        main()
    except Exception:
        # Emit only a source-defined label. Preserve refusal on a closed pipe.
        try:
            os.write(1, ('STEP:' + check + '\n').encode('ascii'))
        except OSError:
            pass
        sys.exit(70)


if __name__ == '__main__':
    run()
