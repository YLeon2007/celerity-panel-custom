"""Execute actual SSH receiver source against disposable inodes and a modeled manager/procfs."""
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
from typing import Any

root = Path(sys.argv[1])
pid = int(sys.argv[2])  # an original disposable child, for actual pidfd death
wire = json.load(sys.stdin)
words = shlex.split(wire['command'])
assert words[:3] == ['/usr/bin/python3', '-IB', '-c'] and len(words) == 8
source, action, machine, unit_hash, port = words[3:]
sys.argv = ['fixture', action, machine, unit_hash, port]
ns: dict[str, Any] = {'__name__': 'fixture'}
exec(compile(source, '<actual-receiver>', 'exec'), ns)
ns.update(FILESYSTEM_ROOT=root, SYSTEM=root/'system', VAULT=root/'vault', MAIN=root/'main/config.json',
          BRIDGE=root/'bridge/config.json', XRAY=root/'xray', PROC=root/'proc', MACHINE=root/'machine',
          CGROUP=root/'cgroup')
fault = wire.get('fault')


def record(label):
    with (root/'trace').open('a') as out:
        out.write(label + '\n')


def manager(argv, timeout=3):
    running = not (root/'stopped').exists()
    if argv[1] == 'list-jobs':
        return 'pending\n' if fault == 'job' else ''
    if argv[1] == 'stop':
        assert argv == [ns['SYSTEMCTL'], 'stop', '--job-mode=fail', '--', ns['UNIT']]
        assert timeout == 25 and running
        record('stop')
        if fault == 'no-death':
            return ''
        os.kill(pid, signal.SIGKILL)
        # Wait for the actual process to exit. The Node parent will reap.
        with os.fdopen(os.pidfd_open(pid), 'rb') as fd:
            poll = ns['select'].poll()
            poll.register(fd.fileno(), ns['select'].POLLIN)
            assert poll.poll(1000)
        (root/'stopped').touch()
        (root/'cgroup/cgroup.events').write_text('populated 0\nfrozen 0\n')
        if fault != 'lingering':
            (root/'proc/net/tcp6').write_text('header\n')
        return ''
    assert argv[1:3] == ['show', '--all'] and argv[-2] == '--'
    name = argv[-1]
    asked = [key[2:] for key in argv[3:-2]]
    row = {key: '' for key in asked}
    xray, bridge = ns['XRAY'], ns['BRIDGE']
    if name == ns['UNIT']:
        row.update(Id=name, LoadState='loaded', ActiveState='active' if running else 'inactive',
                   SubState='running' if running else 'dead', NeedDaemonReload='no',
                   MainPID=str(pid) if running else '0', ControlPID='0', InvocationID='a'*32 if running else '',
                   Type='simple', KillMode='control-group', User='nobody', PrivateNetwork='no',
                   FragmentPath=str(ns['SYSTEM']/name), ExecStart=f'{{ path={xray} ; argv[]={xray} run -config {bridge} ; ignore_errors=no ; }}')
        row.update({key: 'none' for key in ns['NONE']})
        row = {key: value for key, value in row.items() if key not in ns['OMITTABLE']}
        if fault == 'dependency':
            row['BoundBy'] = 'neighbor.service'
    else:
        assert name in ('xray.service', 'cc-agent.service') and asked == ns['NEIGHBOR']
        row.update(Id=name, LoadState='loaded', ActiveState='active', SubState='running', MainPID='403', InvocationID='b'*32)
    return ''.join(f'{key}={value}\n' for key, value in row.items())


def validator(argv, **kwargs):
    assert argv[:4] == [str(ns['XRAY']), 'run', '-test', '-config']
    assert kwargs['check'] is True and kwargs['timeout'] == 12
    # The actual stage exists; an independent DIRECT-style contender must not
    # acquire its original lock while this function (and its validator) runs.
    fd = os.open(ns['SYSTEM'], os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            ns['fcntl'].flock(fd, ns['fcntl'].LOCK_EX | ns['fcntl'].LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('DIRECT flock not held at validation')
    finally:
        os.close(fd)
    assert json.loads(Path(argv[4]).read_bytes())['inbounds'] == []
    record('validate')
    if fault == 'validator':
        raise subprocess.CalledProcessError(1, argv)
    if fault == 'during-validate':
        live = ns['BRIDGE']
        copy = live.with_name('replaced')
        copy.write_bytes(live.read_bytes())
        copy.chmod(0o640)
        copy.replace(live)
    if fault == 'stage-drift':
        with open(argv[4], 'ab') as output:
            output.write(b'\n')


ns['command'] = manager
ns['subprocess'].run = validator
if fault == 'directory-sync':
    fsync = os.fsync
    def sync(fd):
        if ns['stat'].S_ISDIR(os.fstat(fd).st_mode):
            raise OSError('synthetic loss before durable directory acknowledgment')
        return fsync(fd)
    os.fsync = sync
if fault == 'pidfd-unsupported':
    def unsupported(pid):
        raise OSError('synthetic unsupported pidfd')
    os.pidfd_open = unsupported
if fault == 'lock-contended':
    other = os.open(ns['SYSTEM'], os.O_RDONLY | os.O_DIRECTORY)
    ns['fcntl'].flock(other, ns['fcntl'].LOCK_EX | ns['fcntl'].LOCK_NB)

with (root/'receiver-stdin').open('w+') as request:
    # stdin-free read paths never receive any application data.
    if action == 'apply':
        request.write(wire['stdin'])
        request.seek(0)
    else:
        assert wire.get('stdin') is None
    sys.stdin = request
    try:
        ns['main']()
    except Exception:
        if wire.get('diagnose'):
            raise
        sys.exit(70)
