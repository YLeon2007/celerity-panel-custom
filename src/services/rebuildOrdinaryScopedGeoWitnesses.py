"""Read the serving stock Xray IPv4 GeoIP projection without opening a socket."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import struct
import subprocess
import sys
import time
import zlib

XRAY = '/usr/local/bin/xray'
PROFILES = {'main': ('xray.service', '/usr/local/etc/xray/config.json'),
            'bridge': ('xray-bridge.service', '/usr/local/etc/xray-bridge/config.json')}
ASSET_DIRS = ('/usr/local/share/xray', '/usr/share/xray', '/opt/share/xray')
INSTALLER_ASSET_DIR = ('usr', 'local', 'share', 'xray')
MAX_ASSET = 64 << 20
PAGE = 48000  # base64 plus the receipt fits the stock observer's 64 KiB
ROOT = Path('/')
OWNER = 0


def digest(data):
    return hashlib.sha256(data).hexdigest()


def generation(info):
    return f'{info.st_dev}:{info.st_ino}:{info.st_ctime_ns}'


def read(path, maximum):
    with open(path, 'rb') as stream:
        data = stream.read(maximum + 1)
    assert len(data) <= maximum
    return data


class AssetOwnerUnproved(AssertionError):
    pass


def require_owner(condition, asset=True):
    if not condition:
        raise AssetOwnerUnproved() if asset else AssertionError()


def pinned_file(path, maximum, birth, mark, asset=False, package_owner=None):
    mark('geo-asset-file-open' if asset else 'geo-config-file-open')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        mark('geo-asset-file-kind' if asset else 'geo-config-file-kind')
        assert stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        if not asset:
            mark('geo-config-file-owner')  # Asset ownership uses the historical refusal.
        if package_owner is None:
            require_owner(info.st_uid == OWNER, asset)
        else:
            require_owner(asset and (info.st_uid, info.st_gid) == package_owner)
        mark('geo-asset-file-mode' if asset else 'geo-config-file-mode')
        assert not info.st_mode & 0o7022
        mark('geo-asset-file-ctime' if asset else 'geo-config-file-ctime')
        assert info.st_ctime_ns <= birth
        mark('geo-asset-file-mode' if asset else 'geo-config-file-mode')
        assert not asset or info.st_mode & 0o004
        mark('geo-asset-file-size' if asset else 'geo-config-file-size')
        assert 0 < info.st_size <= maximum
        mark('geo-asset-file-read' if asset else 'geo-config-file-read')
        data = stream.read(info.st_size + 1)
        pin = generation(info)
        mark('geo-asset-file-generation' if asset else 'geo-config-file-generation')
        assert len(data) == info.st_size and pin == generation(os.fstat(stream.fileno())) == generation(path.lstat())
    return [digest(data), pin], data


def unit(name, mark):
    keys = ('ActiveState', 'SubState', 'MainPID', 'InvocationID', 'Job', 'NeedDaemonReload')
    mark('geo-unit-exec')
    result = subprocess.run(['/usr/bin/systemctl', 'show', '--all', *['-p' + k for k in keys], '--', name],
                            stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=2)
    mark('geo-unit-reply')
    assert not result.stderr and len(result.stdout) <= 8192
    mark('geo-unit-properties')
    pairs = [line.split('=', 1) for line in result.stdout.decode().splitlines()]
    row = dict(pairs)
    assert len(pairs) == len(keys) and set(row) == set(keys)
    mark('geo-unit-state')
    assert (row['ActiveState'], row['SubState'], row['NeedDaemonReload']) == ('active', 'running', 'no')
    mark('geo-unit-job')
    assert row['Job'] in ('', '0')
    mark('geo-unit-invocation')
    assert re.fullmatch(r'[a-f0-9]{32}', row['InvocationID']) and int(row['InvocationID'], 16)
    mark('geo-unit-pid')
    assert re.fullmatch(r'[1-9][0-9]{0,9}', row['MainPID']) and 1 < int(row['MainPID']) < 2**31
    return row


def running(pid, config, mark):
    proc = Path(f'/proc/{pid}')
    mark('geo-proc-exe')
    assert os.readlink(proc / 'exe') == XRAY
    mark('geo-proc-cmdline')
    assert read(proc / 'cmdline', 4096) in [b'\0'.join(map(os.fsencode, (XRAY, 'run', flag, config, '')))
                                           for flag in ('-c', '-config')]
    mark('geo-proc-exe-generation')
    assert generation((proc / 'exe').stat()) == generation(Path(XRAY).lstat())
    for name, check in (('root', 'geo-proc-root'), ('ns/mnt', 'geo-proc-mount-ns')):
        mark(check)
        assert os.path.samestat((proc / name).stat(), (Path('/proc/self') / name).stat())
    mark('geo-proc-start-ticks')
    ticks = int(read(proc / 'stat', 4096).rsplit(b') ', 1)[1].split()[19])
    # Realtime sampled first gives a lower bound on the clock translation.
    mark('geo-proc-birth')
    offset = time.clock_gettime_ns(time.CLOCK_REALTIME) - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    birth = offset + ticks * 10**9 // os.sysconf('SC_CLK_TCK')
    aliases = {}
    mark('geo-proc-environ')
    for field in read(proc / 'environ', 1 << 18).split(b'\0'):
        key, _, value = field.partition(b'=')
        if key in (b'xray.location.asset', b'XRAY_LOCATION_ASSET'):
            mark('geo-proc-asset-alias')
            assert key not in aliases
            aliases[key] = os.fsdecode(value)
    return ticks, birth, aliases


def asset_candidates(env, mark):
    # cc-agent/go.mod's Xray common/platform/{platform,others}.go. A set
    # override replaces the executable-directory default. Dotted wins.
    mark('geo-asset-override')
    first = env.get(b'xray.location.asset', env.get(b'XRAY_LOCATION_ASSET', str(Path(XRAY).parent)))
    assert re.fullmatch(r'/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+/?', first)
    assert not {'.', '..'}.intersection(first.split('/'))
    return tuple(dict.fromkeys(str(Path(directory) / 'geoip.dat') for directory in (first, *ASSET_DIRS)))


def installer_asset_owner():
    # The official installer provisions local accounts. Avoid NSS lookups
    # because this observer must not open sockets or resolve remote accounts.
    ids = []
    for name in ('passwd', 'group'):
        entries = [line.split(b':') for line in read(ROOT / 'etc' / name, 1 << 20).splitlines()
                   if line.startswith(b'xray:')]
        assert len(entries) == 1 and len(entries[0]) >= 4
        identifier = entries[0][2]
        assert re.fullmatch(rb'[1-9][0-9]{0,9}', identifier) and int(identifier) < 2**32 - 1
        ids.append(int(identifier))
    return tuple(ids)


def select_asset(env, birth, mark):
    missing = []
    for candidate in asset_candidates(env, mark):
        parts = Path(candidate).parts[1:]
        parent = ROOT
        package_owner = None
        for index, part in enumerate(parts[:-1]):
            path = parent / part
            mark('geo-asset-dir-stat')
            try:
                info = path.lstat()
            except FileNotFoundError:
                break
            mark('geo-asset-dir-mode')
            assert stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022 and info.st_mode & 0o001
            if info.st_uid != OWNER:
                # Xray-install owns this leaf and geoip.dat as xray:xray.
                # Its ancestors, override paths and profile files remain root-owned.
                require_owner(parts[:-1] == INSTALLER_ASSET_DIR and index == len(parts) - 2)
                try:
                    package_owner = installer_asset_owner()
                except Exception:
                    raise AssetOwnerUnproved() from None
                require_owner((info.st_uid, info.st_gid) == package_owner)
            mark('geo-asset-dir-ctime')
            assert info.st_ctime_ns <= birth
            parent = path
        else:
            path = parent / parts[-1]
            mark('geo-asset-file-stat')
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                pin, data = pinned_file(path, MAX_ASSET, birth, mark, asset=True, package_owner=package_owner)
                return [candidate, *pin, missing], data
        # A removed higher-priority entry can otherwise make the fallback
        # file look like the one loaded at startup.
        mark('geo-asset-fallback-stat')
        info = parent.lstat()
        mark('geo-asset-fallback-ctime')
        assert info.st_ctime_ns <= birth
        missing.append(generation(info))
    mark('geo-asset-missing')
    raise ValueError('asset missing')


def fields(data, mark):
    pos = 0

    def varint():
        nonlocal pos
        mark('geo-project-varint')
        value = 0
        for shift in range(0, 64, 7):
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                assert value < 2**64 and (not shift or byte)
                return value
        raise ValueError('varint overflow')

    while pos < len(data):
        tag = varint()
        mark('geo-project-field-tag')
        assert 0 < tag >> 3 < 2**29
        wire = tag & 7
        if wire == 0:
            yield tag, varint()
        else:
            mark('geo-project-field-wire')
            length = varint() if wire == 2 else {1: 8, 5: 4}[wire]
            mark('geo-project-field-length')
            end = pos + length
            assert end <= len(data)
            yield tag, data[pos:end]
            pos = end


def project(raw, code, mark):
    for tag, body in fields(memoryview(raw), mark):
        mark('geo-project-group')
        assert tag == 10
        entry = fields(body, mark)
        mark('geo-project-group-name')
        key, name = next(entry)
        # Xray's streaming lookup requires the code at the start and takes
        # the first matching entry. Country comes from the selector.
        mark('geo-project-group-name')
        assert isinstance(body, memoryview) and isinstance(name, memoryview)
        assert key == 10 and len(name) < 128 and body[0] == 10
        if name != code.encode('ascii'):
            continue
        ranges = []
        for key, value in entry:
            mark('geo-project-group-name')
            assert key != 10
            if key != 18:
                continue
            mark('geo-project-cidr')
            assert isinstance(value, memoryview)
            pairs = list(fields(value, mark))
            mark('geo-project-cidr')
            cidr = dict(pairs)
            assert len(cidr) == len(pairs)
            ip, prefix = cidr[10], cidr.get(16, 0)
            assert isinstance(ip, memoryview) and isinstance(prefix, int)
            assert len(ip) in (4, 16) and 0 <= prefix <= len(ip) * 8
            if len(ip) == 4:
                span = 1 << (32 - prefix)
                start = int.from_bytes(ip, 'big') // span * span
                ranges.append((start, start + span - 1))
        mark('geo-project-ranges')
        merged = []
        for low, high in sorted(ranges):
            if merged and low <= merged[-1][1] + 1:
                merged[-1][1] = max(high, merged[-1][1])
            else:
                merged.append([low, high])
        return b''.join(struct.pack('>II', *pair) for pair in merged)
    mark('geo-project-country')
    raise ValueError('country absent')


def observe(profile, opening, mark):
    mark('geo-request-profile')
    service, config = PROFILES[profile]
    manager = unit(service, mark)
    pid = int(manager['MainPID'])
    mark('geo-pidfd')
    fd = os.pidfd_open(pid)
    try:
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        ticks, birth, env = running(pid, config, mark)
        config_pin = pinned_file(Path(config), 8 << 20, birth, mark)[0]
        mark('geo-config-opening-pin')
        assert config_pin == opening
        asset, raw = select_asset(env, birth, mark)
        ticks_after, birth_after, env_after = running(pid, config, mark)
        mark('geo-proc-resample')
        assert (ticks, env) == (ticks_after, env_after)
        config_pin = pinned_file(Path(config), 8 << 20, birth_after, mark)[0]
        mark('geo-config-resample')
        assert config_pin == opening
        asset_after = select_asset(env_after, birth_after, mark)[0]
        mark('geo-asset-resample')
        assert asset_after == asset
        manager_after = unit(service, mark)
        mark('geo-unit-resample')
        assert manager_after == manager
        mark('geo-pidfd-state')
        assert not poll.poll(0)
        return [manager['InvocationID'], pid, ticks, asset], raw
    finally:
        os.close(fd)


def main(mark):
    mark('geo-request-entry')
    assert os.geteuid() == OWNER and len(sys.argv) == 2
    mark('geo-request-decode')
    binding, profile, opening, code, page = json.loads(base64.b64decode(sys.argv[1], validate=True))
    mark('geo-request-binding')
    assert re.fullmatch(r'[a-f0-9]{32}', binding)
    mark('geo-request-country')
    assert re.fullmatch(r'(?:[A-Z]{2}|PRIVATE)', code)
    mark('geo-request-page')
    assert type(page) is int and 0 <= page < 8
    pin, raw = observe(profile, opening, mark)
    projection = project(raw, code, mark)
    mark('geo-reply-compress')
    compressed = zlib.compress(projection)
    assert 0 < len(compressed) <= 8 * PAGE
    mark('geo-reply-chunk')
    chunk = compressed[page * PAGE:(page + 1) * PAGE]
    assert chunk
    mark('geo-reply-encode')
    print(json.dumps([binding, digest(json.dumps(pin).encode()), len(compressed), base64.b64encode(chunk).decode()],
                     separators=(',', ':')))


def run():
    check = 'geo-request-entry'

    def mark(step):
        nonlocal check
        check = step

    try:
        main(mark)
    except AssetOwnerUnproved:
        print('geo-asset-owner')
        sys.exit(70)
    except Exception:
        # Only source-defined labels cross the wire. Never print the exception.
        print(check)
        sys.exit(70)


if __name__ == '__main__':
    run()
