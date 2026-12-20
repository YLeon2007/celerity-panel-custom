"""Pinned, stdin-driven host lifecycle for the Rebuild path controller.

The panel injects the exact shipped runtime and unit for each supported release.
No paths or shell commands are taken from stdin.
"""
from datetime import datetime
from hashlib import sha256
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from rebuildPathControllerRuntime import (DIRECTORY, FRESH_SEC, HEX24, HEX32, ISO, MAX_CONFIG, RUNTIME, XRAY,
                                          atomic_write, config_for, decode, encode, group_probe_ports, has_relay_ids, keys, matches,
                                          probe_bindings, status_for, sync_dir)

# The SSH bootstrap supplies only pairs from the panel package.
SHIPPED_ARTIFACTS: dict
LEGACY_RELEASES: list
GROUPED_PROBE_RELEASES: list


UNIT_NAME = 'c3-path-controller.service'
SYSTEMD = Path('/etc/systemd/system')
UNIT = SYSTEMD / UNIT_NAME
WANTS = SYSTEMD / 'multi-user.target.wants'
WANT = WANTS / UNIT_NAME
MANIFEST = DIRECTORY / 'owner.json'
INTENT = DIRECTORY / 'intent.json'
CONFIG = DIRECTORY / 'config.json'
PROGRAM = DIRECTORY / 'controller.py'
MACHINE_ID = Path('/etc/machine-id')
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
BOOT = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
OWNER = 'c3-rebuild-path-controller'
PROPERTIES = ('LoadState', 'ActiveState', 'SubState', 'FragmentPath', 'DropInPaths',
              'NeedDaemonReload', 'UnitFileState', 'InvocationID', 'MainPID', 'ControlPID', 'Job')


class Refused(Exception):
    pass


class Unknown(Exception):
    pass


def require(condition, reason='foreign'):
    if not condition:
        raise Refused(reason)


def metadata(path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None


def directory(path, mode=None, uid=0):
    info = metadata(path)
    require(info is not None and stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and stat.S_IMODE(info.st_mode) & 0o022 == 0
            and (mode is None or stat.S_IMODE(info.st_mode) == mode))


def read_fixed(path, mode, maximum, uid=0):
    # Check the pathname before opening (including FIFOs/devices), then the fd.
    info = metadata(path)
    require(info is not None and stat.S_ISREG(info.st_mode))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        current = os.fstat(stream.fileno())
        require(stat.S_ISREG(current.st_mode) and current.st_uid == uid
                and (uid != 0 or current.st_gid == 0)
                and current.st_nlink == 1 and stat.S_IMODE(current.st_mode) == mode
                and (info.st_dev, info.st_ino) == (current.st_dev, current.st_ino)
                and current.st_size <= maximum)
        data = stream.read(maximum + 1)
    require(len(data) <= maximum)
    return data


def identity(machine):
    require(matches(HEX32, machine) and machine != '0' * 32, 'identity')
    with MACHINE_ID.open('rb') as stream:
        require(stream.read(34) in (machine.encode(), (machine + '\n').encode()), 'identity')
    with BOOT_ID.open('rb') as stream:
        boot = stream.read(38).decode('ascii').removesuffix('\n')
    require(matches(BOOT, boot), 'identity')
    return boot


def command(program, *args, timeout=4):
    return subprocess.run([program, *args], timeout=timeout, check=False, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={'LC_ALL': 'C', 'SYSTEMD_PAGER': ''})


def systemctl(*args, timeout=4):
    return command('/usr/bin/systemctl', '--no-pager', *args, timeout=timeout)


def write_manager(verb, *args):
    result = systemctl(verb, *args, timeout=38 if verb in ('stop', 'start') else 8)
    require(result.returncode == 0, 'service')


def manager():
    result = systemctl('show', '--all', *('-p' + name for name in PROPERTIES), '--', UNIT_NAME)
    lines = result.stdout.decode('utf-8').splitlines()
    rows = dict(line.split('=', 1) for line in lines)
    require(rows.keys() == set(PROPERTIES) and len(lines) == len(PROPERTIES)
            and (result.returncode == 0 or (result.returncode == 1 and rows['LoadState'] == 'not-found'))
            and not result.stderr, 'service')
    return rows


def quiescent(properties):
    require(properties['Job'] in ('', '0') and properties['ControlPID'] == '0', 'busy')


def unit_paths():
    result = command('/usr/bin/systemd-analyze', 'unit-paths')
    require(result.returncode == 0 and not result.stderr, 'service')
    paths = {Path(line) for line in result.stdout.decode('utf-8').splitlines()}
    require(SYSTEMD in paths and all(path.is_absolute() for path in paths), 'service')
    return paths


def check_layout(paths):
    for parent in (SYSTEMD.parent.parent, SYSTEMD.parent, SYSTEMD):
        directory(parent)
    if metadata(WANTS) is not None:
        directory(WANTS)
    for base in paths:
        if base != SYSTEMD:
            require(metadata(base / UNIT_NAME) is None)
        for prefix in ('c3-path-controller.service', 'c3-path-', 'c3-'):
            # Systemd truncates dash-separated unit names while looking for drop-ins.
            require(metadata(base / (prefix + '.d')) is None)
        if base.is_dir():
            for dependency in base.iterdir():
                if dependency.name.endswith(('.wants', '.requires', '.upholds')) and dependency != WANTS:
                    require(metadata(dependency / UNIT_NAME) is None)
    if metadata(WANT) is not None:
        info = WANT.lstat()
        require(stat.S_ISLNK(info.st_mode) and info.st_uid == info.st_gid == 0
                and os.readlink(WANT) == str(UNIT))


def artifacts_for(release, reason='foreign'):
    require(type(release) is str and release in SHIPPED_ARTIFACTS, reason)
    return SHIPPED_ARTIFACTS[release]


def manifest(generation, config, release):
    raw = dict(owner=OWNER, version=1, generation=generation,
               configSha256=sha256(encode(config)).hexdigest() if config is not None else None)
    if release not in (None, 'legacy'):
        raw.update(version=2, release=release)
    return raw


def empty_state(boot, generation=None):
    return dict(bootId=boot, generation=generation, config=None, running=False, enabled=False, release=None)


def runtime_uid(pid):
    require(re.fullmatch(r'[1-9][0-9]{0,9}', pid))
    with (Path('/proc') / pid / 'status').open(encoding='utf-8') as stream:
        row = next((line for line in stream if line.startswith('Uid:')), '')
    uids = {int(uid) for uid in row.split()[1:]}
    require(len(uids) == 1 and 61184 <= next(iter(uids)) <= 65519)
    return next(iter(uids))


def runtime_layout(properties):
    directory(RUNTIME.parent)
    private = RUNTIME.parent / 'private' / RUNTIME.name
    if (properties['ActiveState'], properties['SubState']) == ('active', 'running'):
        uid = runtime_uid(properties['MainPID'])
        info = metadata(RUNTIME)
        if info is not None and stat.S_ISLNK(info.st_mode):
            require(info.st_uid == info.st_gid == 0 and os.readlink(RUNTIME) in (str(private), 'private/' + RUNTIME.name))
            directory(private.parent, 0o700)
            owned = metadata(private)
            require(owned is not None and owned.st_uid in (uid, 65534))
            path, uid = private, owned.st_uid
        else:
            require(metadata(private) is None)
            path = RUNTIME
        directory(path, 0o755, uid)
        require(all(entry.name == 'status.json' or re.fullmatch(r'\.status\.json\.[a-z0-9_]{8}', entry.name)
                    for entry in path.iterdir()))
        return path, uid
    else:
        require(metadata(RUNTIME) is None and metadata(private) is None)


def inspect(boot, paths, staged=False):
    check_layout(paths)
    properties = manager()
    quiescent(properties)
    require(not properties['DropInPaths'] and properties['NeedDaemonReload'] == 'no')
    config, generation, release = None, None, None
    if metadata(DIRECTORY) is not None:
        directory(DIRECTORY, 0o755)
        names = {entry.name for entry in DIRECTORY.iterdir()}
        if 'intent.json' in names and not staged:
            raise Refused('unsettled')
        if staged:
            names.discard('intent.json')
        if names:
            require('owner.json' in names)
            manifest_bytes = read_fixed(MANIFEST, 0o600, 1024)
            try:
                raw = decode(manifest_bytes)
            except (ValueError, RecursionError) as error:
                raise Refused('foreign') from error
            require(type(raw) is dict and 'configSha256' in raw and matches(HEX32, raw.get('generation')))
            generation = raw['generation']
            if raw['configSha256'] is not None:
                require(names == {'owner.json', 'controller.py', 'config.json'})
                release = raw.get('release', 'legacy')
                expected_runtime, expected_unit = artifacts_for(release)
                config_bytes = read_fixed(CONFIG, 0o644, MAX_CONFIG)
                try:
                    config = config_for(decode(config_bytes), allow_relay=release not in LEGACY_RELEASES,
                                        allow_grouped=release in GROUPED_PROBE_RELEASES)
                except (ValueError, RecursionError) as error:
                    raise Refused('foreign') from error
                require(config_bytes == encode(config) and read_fixed(PROGRAM, 0o644, 65536) == expected_runtime)
            else:
                require(names == {'owner.json'})
            require(manifest_bytes == encode(manifest(generation, config, release)))
        else:
            require(staged)
    if config is None:
        require(metadata(UNIT) is None and metadata(WANT) is None and properties['LoadState'] == 'not-found'
                and properties['FragmentPath'] == '' and properties['UnitFileState'] in ('', 'not-found')
                and properties['ActiveState'] == 'inactive' and properties['MainPID'] == '0')
        runtime_layout(properties)
        return empty_state(boot, generation), properties
    require(read_fixed(UNIT, 0o644, 65536) == expected_unit and properties['LoadState'] == 'loaded'
            and properties['FragmentPath'] == str(UNIT))
    enabled = metadata(WANT) is not None
    require(properties['UnitFileState'] == ('enabled' if enabled else 'disabled'))
    running = (properties['ActiveState'], properties['SubState']) == ('active', 'running')
    if running:
        require(matches(HEX32, properties['InvocationID']) and int(properties['MainPID']) > 0, 'service')
    else:
        require(properties['ActiveState'] in ('inactive', 'failed') and properties['MainPID'] == '0', 'service')
    runtime_layout(properties)
    return dict(bootId=boot, generation=generation, config=config, running=running, enabled=enabled,
                release=release), properties


def guard_binary():
    for parent in (Path('/usr'), Path('/usr/local'), Path('/usr/local/bin')):
        directory(parent)
    info = metadata(Path(XRAY))
    require(info is not None and stat.S_ISREG(info.st_mode) and info.st_uid == 0
            and not (info.st_mode & 0o022) and info.st_mode & 0o001, 'prerequisite')
    version = systemctl('show', '--property=Version', '--value')
    found = re.fullmatch(rb'(?:systemd )?(\d+)[^\r\n]*\n', version.stdout)
    require(version.returncode == 0 and not version.stderr and found and int(found[1]) >= 247, 'prerequisite')
    require(sys.version_info >= (3, 9), 'prerequisite')
    # Query NSS as DynamicUser does. The unit name resolves while our service
    # runs, so only allow its already verified transient identity on update.
    properties = manager()
    uid = runtime_uid(properties['MainPID']) if properties['ActiveState'] == 'active' else None
    for database in ('passwd', 'group'):
        files = command('/usr/bin/getent', '-s', 'files', database, 'c3-path-controller')
        require(files.returncode == 2 and not files.stdout and not files.stderr, 'prerequisite')
        result = command('/usr/bin/getent', database, 'c3-path-controller')
        fields = result.stdout.split(b':')
        require(not result.stderr and ((result.returncode == 2 and not result.stdout) or
                (uid is not None and result.returncode == 0 and fields[:1] == [b'c3-path-controller'] and
                 len(fields) >= 3 and fields[2] == str(uid).encode())), 'prerequisite')
    for verb in ('bi', 'bo'):
        result = command(XRAY, 'api', verb, '-help')
        require(result.returncode == 2 and not result.stdout and
                result.stderr.startswith(('usage: xray api ' + verb + ' ').encode()), 'prerequisite')


def preflight():
    try:
        guard_binary()
    except (OSError, subprocess.SubprocessError) as error:
        raise Refused('prerequisite') from error


def main_owned_bindings(config, group):
    names = ('LoadState', 'ActiveState', 'MainPID', 'InvocationID')

    def generation():
        result = systemctl('show', *('-p' + name for name in names), '--', 'xray.service')
        lines = result.stdout.decode('ascii').splitlines()
        rows = dict(line.split('=', 1) for line in lines)
        require(result.returncode == 0 and not result.stderr and rows.keys() == set(names) and len(lines) == len(names))
        require(rows['LoadState'] == 'loaded' and rows['ActiveState'] == 'active' and
                re.fullmatch(r'[1-9][0-9]{0,9}', rows['MainPID']) and matches(HEX32, rows['InvocationID']))
        return rows['MainPID'], rows['InvocationID']

    generation_before = generation()
    process = Path('/proc') / generation_before[0]
    require(os.path.samefile(process / 'exe', XRAY))
    table = probe_bindings(config)
    ports = group_probe_ports(group)
    require(all(port in table for port in ports))
    expected = [table[port] for port in ports]
    necessary = {'socket:[%d]' % inode for pair in expected for inode in pair}
    for fd in (process / 'fd').iterdir():
        try:
            necessary.discard(os.readlink(fd))
        except FileNotFoundError:
            continue
        if not necessary:
            break
    require(not necessary and generation() == generation_before and probe_bindings(config) == table)
    return expected


def unlink(path):
    if metadata(path) is not None:
        path.unlink()
        sync_dir(path.parent)


def verify_intermediate(before, after, paths):
    # The inverse may only replace canonical bytes from this transition.
    check_layout(paths)
    directory(DIRECTORY, 0o755)
    pairs = [artifacts_for(state['release']) for state in (before, after) if state['config'] is not None]
    permitted = {
        UNIT: (0o644, {unit for _, unit in pairs}), PROGRAM: (0o644, {source for source, _ in pairs}),
        CONFIG: (0o644, {encode(state['config']) for state in (before, after) if state['config'] is not None}),
        MANIFEST: (0o600, {encode(manifest(state['generation'], state['config'], state['release'])) for state in (before, after)
                          if state['generation'] is not None}),
    }
    require(read_fixed(INTENT, 0o600, 1024) == encode(dict(owner=OWNER, generation=after['generation'])))
    require({entry.name for entry in DIRECTORY.iterdir()} <= {INTENT.name, CONFIG.name, MANIFEST.name, PROGRAM.name})
    for path, (mode, known) in permitted.items():
        if metadata(path) is not None:
            require(read_fixed(path, mode, MAX_CONFIG) in known)
    properties = manager()
    quiescent(properties)
    require(not properties['DropInPaths'] and properties['FragmentPath'] in ('', str(UNIT)))
    require(properties['LoadState'] in ('loaded', 'not-found'))
    if properties['ActiveState'] not in ('inactive', 'failed'):
        require(metadata(UNIT) is not None and properties['FragmentPath'] == str(UNIT))
        require(properties['NeedDaemonReload'] == 'no')


def set_state(state):
    properties = manager()
    quiescent(properties)
    if properties['ActiveState'] not in ('inactive', 'failed'):
        write_manager('stop', '--', UNIT_NAME)
        properties = manager()
        quiescent(properties)
    require(properties['MainPID'] == '0' and properties['ActiveState'] in ('inactive', 'failed'), 'service')
    runtime_layout(properties)
    if properties['ActiveState'] == 'failed':
        write_manager('reset-failed', '--', UNIT_NAME)
    config = state['config']
    if not state['enabled']:
        unlink(WANT)
    if config is None:
        for path in (UNIT, PROGRAM, CONFIG):
            unlink(path)
    else:
        source, unit = artifacts_for(state['release'])
        atomic_write(PROGRAM, source, 0o644, durable=True)
        atomic_write(CONFIG, encode(config), 0o644, durable=True)
        atomic_write(UNIT, unit, 0o644, durable=True)
    if state['enabled'] and metadata(WANT) is None:
        if metadata(WANTS) is None:
            WANTS.mkdir(mode=0o755)
            sync_dir(WANTS.parent)
        WANT.symlink_to(UNIT)
        sync_dir(WANTS)
    if state['generation'] is None:
        unlink(MANIFEST)
    else:
        atomic_write(MANIFEST, encode(manifest(state['generation'], config, state['release'])), 0o600, durable=True)
    write_manager('daemon-reload')
    properties = manager()
    require(not properties['DropInPaths'] and properties['NeedDaemonReload'] == 'no', 'service')
    if state['running']:
        require(properties['LoadState'] == 'loaded' and properties['FragmentPath'] == str(UNIT), 'service')
        write_manager('start', '--', UNIT_NAME)


def transition(boot, paths, before, after):
    try:
        if metadata(DIRECTORY) is None:
            DIRECTORY.mkdir(mode=0o755)
            sync_dir(DIRECTORY.parent)
        atomic_write(INTENT, encode(dict(owner=OWNER, generation=after['generation'])), 0o600, durable=True)
        verify_intermediate(before, after, paths)
        set_state(after)
        require(inspect(boot, paths, staged=True)[0] == after, 'service')
    except (Refused, OSError, ValueError, subprocess.SubprocessError):
        try:
            verify_intermediate(before, after, paths)
            set_state(before)
            require(inspect(boot, paths, staged=True)[0] == before, 'service')
            finish_transition(before)
        except (Refused, OSError, ValueError, subprocess.SubprocessError) as error:
            raise Unknown() from error
        raise Refused('restored') from None
    # A missing final ACK, including a failed commit barrier, is uncertain.
    try:
        finish_transition(after)
    except OSError as error:
        raise Unknown() from error
    return after


def finish_transition(state):
    unlink(INTENT)
    if state['generation'] is None:
        DIRECTORY.rmdir()
        sync_dir(DIRECTORY.parent)


def status(boot, paths, group_id, opening=None):
    require(matches(HEX24, group_id), 'invalid')
    before, properties = opening if opening is not None else inspect(boot, paths)
    config = before['config']
    group = next((g for g in config['groups'] if g['groupId'] == group_id), None) if config else None
    if not group:
        return status_for(None, 'unknown')
    if not before['running']:
        return status_for(group, 'stopped')
    stale = status_for(group, 'running')
    try:
        pid = properties['MainPID']
        path, uid = runtime_layout(properties)
        state = decode(read_fixed(path / 'status.json', 0o600, MAX_CONFIG, uid))
        require(keys(state, 'version', 'invocation', 'configSha256', 'groups') and state['version'] == 1
                and state['invocation'] == properties['InvocationID']
                and state['configSha256'] == sha256(encode(config)).hexdigest() and type(state['groups']) is dict)
        sample = state['groups'][group_id]
        require(keys(sample, 'status', 'bindings') and sample['bindings'] == main_owned_bindings(config, group))
        data = sample['status']
        relay = has_relay_ids(group['paths'])
        status_fields = ('activeFamily', 'lastSwitchAt', 'observedAt', 'paths', 'controller')
        path_fields = ('family', 'ok')
        if relay:
            status_fields += ('activePathId',)
            path_fields += ('pathId',)
        require(keys(data, *status_fields)
                and data['controller'] == 'running' and matches(ISO, data['observedAt'])
                and (data['lastSwitchAt'] is None or matches(ISO, data['lastSwitchAt'])) and type(data['paths']) is list
                and len(data['paths']) == len(group['paths']))
        for observed, expected in zip(data['paths'], group['paths']):
            require(keys(observed, *path_fields) and type(observed['family']) is int
                    and observed['family'] == expected['family']
                    and (not relay or observed['pathId'] == expected['pathId'])
                    and (type(observed['ok']) is bool or observed['ok'] is None))
        family = data['activeFamily']
        if family is None:
            require(not relay or data['activePathId'] is None)
        else:
            require(type(family) is int and any(family == p['family'] and
                    (not relay or data['activePathId'] == p['pathId']) for p in group['paths']))
        age = time.time() - datetime.fromisoformat(data['observedAt'].replace('Z', '+00:00')).timestamp()
        require(-1 <= age <= FRESH_SEC)
        current = manager()
        if (current['InvocationID'], current['MainPID'], current['ActiveState'], current['SubState']) != (
                properties['InvocationID'], pid, 'active', 'running'):
            return status_for(group, 'unknown')
        return data
    except (OSError, Refused, ValueError, KeyError, StopIteration, subprocess.SubprocessError):
        return stale


def request(frame):
    require(type(frame) is dict, 'invalid')
    op, machine_id = frame.get('op'), frame.get('machineId')
    boot = identity(machine_id)
    if op == 'observe-status':
        require(keys(frame, 'op', 'machineId', 'groupId') and matches(HEX24, frame['groupId']), 'invalid')
        paths = unit_paths()
        # An interrupted advisory SSH read can outlive its socket. Use stable
        # opening and closing generations without acquiring a writer flock.
        opening = inspect(boot, paths)
        result = status(boot, paths, frame['groupId'], opening)
        require(identity(machine_id) == boot, 'identity')
        require(inspect(boot, paths) == opening, 'stale')
        return dict(groupId=frame['groupId'], status=result)
    require(op in ('inspect', 'preflight', 'change', 'status'), 'invalid')
    paths = unit_paths()
    directory(SYSTEMD)
    fd = os.open(SYSTEMD, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            access = fcntl.LOCK_EX if op == 'change' else fcntl.LOCK_SH
            fcntl.flock(fd, access | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused('busy') from error
        require(identity(machine_id) == boot, 'identity')
        if op in ('inspect', 'preflight'):
            require(keys(frame, 'op', 'machineId'), 'invalid')
            before, _ = inspect(boot, paths)
            if op == 'preflight':
                preflight()
            return before
        if op == 'status':
            require(keys(frame, 'op', 'machineId', 'groupId'), 'invalid')
            return dict(groupId=frame['groupId'], status=status(boot, paths, frame['groupId']))
        require(keys(frame, 'op', 'machineId', 'expected', 'target'), 'invalid')
        before, _ = inspect(boot, paths)
        require(frame['expected'] == before, 'stale')
        to = frame['target']
        require(keys(to, 'config', 'running', 'enabled', 'generation', 'release')
                and matches(HEX32, to['generation']) and to['generation'] != before['generation']
                and type(to['running']) is bool and type(to['enabled']) is bool, 'invalid')
        if to['config'] is None:
            require(not to['running'] and not to['enabled'] and to['release'] is None, 'invalid')
        else:
            artifacts_for(to['release'], 'invalid')
            try:
                to = dict(to, config=config_for(to['config'], allow_relay=to['release'] not in LEGACY_RELEASES,
                                                allow_grouped=to['release'] in GROUPED_PROBE_RELEASES))
            except ValueError as error:
                raise Refused('invalid') from error
            preflight()
        return transition(boot, paths, before, dict(to, bootId=boot))
    finally:
        os.close(fd)


def host_main():
    os.umask(0o022)
    try:
        require(os.geteuid() == os.getegid() == 0, 'prerequisite')
        frame = sys.stdin.buffer.read(2 * MAX_CONFIG + 1025)
        require(len(frame) <= 2 * MAX_CONFIG + 1024 and frame.endswith(b'\n'), 'invalid')
        result = request(decode(frame))
    except Refused as refusal:
        print('REFUSED:' + refusal.args[0])
        return 70
    except Unknown:
        print('OUTCOME:unknown')
        return 71
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, RecursionError):
        print('OUTCOME:unknown')
        return 71
    sys.stdout.buffer.write(encode(result))
    return 0
