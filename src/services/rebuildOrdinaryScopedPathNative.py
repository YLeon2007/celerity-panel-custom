"""Host bookends and a private executable cache for ordinary scoped path proofs."""
import base64
import fcntl
import hashlib
import json
import os
import re
import select
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

XRAY = '/usr/local/bin/xray'
LOCK = Path('/etc/systemd/system')
PROFILES = {'main': ('xray.service', '/usr/local/etc/xray/config.json'),
            'bridge': ('xray-bridge.service', '/usr/local/etc/xray-bridge/config.json')}
MAX_PROOF = 32 << 20
MAX_TABLE = 8 << 20
CACHE_ROOT = '/'
CACHE = 'celerity-rebuild-scoped-path'
DIGEST = re.compile(r'[a-f0-9]{64}')
TAG = re.compile(r'[A-Za-z0-9_.:-]{1,128}')
DECIMAL = re.compile(r'[1-9][0-9]{0,24}')


def read(path, size):
    with open(path, 'rb') as stream:
        return bounded(stream, size)


def bounded(stream, size):
    data = stream.read(size + 1)
    assert len(data) <= size
    return data


def unique(pairs):
    result = dict(pairs)
    assert len(result) == len(pairs)
    return result


def decode(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def generation(info):
    return ':'.join(map(str, (info.st_dev, info.st_ino, info.st_ctime_ns)))


def offset():
    # Realtime first gives a lower bound on the boot-to-real offset.
    return time.clock_gettime_ns(time.CLOCK_REALTIME) - time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def proc_stat(pid):
    return read(f'/proc/{pid}/stat', 4096).rsplit(b') ', 1)[1].split()


class SystemdUnproved(AssertionError):
    pass


def require_unit(condition):
    if not condition:
        raise SystemdUnproved()


def checked_unit(reader, name):
    try:
        return reader(name)
    except Exception:
        raise SystemdUnproved() from None


def unit(name):
    keys = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'InvocationID', 'Job', 'ExecStart', 'NeedDaemonReload')
    result = subprocess.run(['/usr/bin/systemctl', 'show', '--all', *['-p' + k for k in keys], '--', name],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=2)
    assert not result.stderr and len(result.stdout) <= 16384
    row = unique([line.split('=', 1) for line in result.stdout.decode().splitlines()])
    assert set(row) <= set(keys) and set(keys) - row.keys() <= {'ExecStart'}
    row.setdefault('ExecStart', '')
    assert row['Job'] in ('', '0') and row['NeedDaemonReload'] == 'no'
    assert (row['LoadState'], result.returncode) in (('loaded', 0), ('not-found', 0), ('not-found', 1))
    return row


def lock_owner():
    lock = LOCK.lstat()
    assert stat.S_ISDIR(lock.st_mode) and lock.st_uid == 0 and not lock.st_mode & 0o022
    matches = []
    for line in read('/proc/locks', MAX_TABLE).splitlines():
        fields = line.split()
        if len(fields) != 8 or fields[1:4] != [b'FLOCK', b'ADVISORY', b'WRITE']:
            continue
        major, minor, inode = fields[5].split(b':')
        if (int(major, 16), int(minor, 16), int(inode)) == (os.major(lock.st_dev), os.minor(lock.st_dev), lock.st_ino):
            matches.append(int(fields[4]))
    assert len(matches) == 1 and matches[0] > 0
    pid = matches[0]
    command = read(f'/proc/{pid}/cmdline', 32768).split(b'\0')
    assert command[:4] == [b'/usr/bin/python3', b'-I', b'-B', b'-c'] and len(command) == 6
    assert b'rc=sys.modules["rebuildTransitMainReceiver"].serve(boot,proof,host,deadline=start+1800)' in command[4]
    # OpenSSH exec channels on a single pinned connection share their session parent.
    proc = proc_stat(pid)
    parent = int(proc[1])
    timeout = os.getppid()
    assert os.readlink(f'/proc/{timeout}/exe') == '/usr/bin/timeout'
    assert parent == int(proc_stat(timeout)[1]) and parent > 1
    return [pid, proc[19].decode(), str(lock.st_dev), str(lock.st_ino), parent, proc_stat(parent)[19].decode()]


def file_pin(path, executable=False, proc_fd=False):
    flags = os.O_RDONLY | os.O_NONBLOCK | (0 if proc_fd else os.O_NOFOLLOW)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1 and not before.st_mode & 0o7022
        assert not executable or before.st_mode & 0o111
        data = bounded(stream, 64 << 20 if executable else 8 << 20)
        pin = generation(before)
        assert len(data) == before.st_size > 0 and generation(os.fstat(stream.fileno())) == pin
        assert generation(os.stat(path, follow_symlinks=proc_fd)) == pin
        return {'sha256': hashlib.sha256(data).hexdigest(), 'generation': pin}, data, before.st_ctime_ns


def load_process(stack, row, path, xray, installed, offsets):
    require_unit(row['LoadState'] == 'loaded' and row['ActiveState'] == 'active' and row['SubState'] == 'running')
    try:
        pid = int(row['MainPID'])
    except (TypeError, ValueError):
        raise SystemdUnproved() from None
    invocation = row['InvocationID']
    require_unit(0 < pid < 2**31 and re.fullmatch(r'[a-f0-9]{32}', invocation) and int(invocation, 16))
    proc = f'/proc/{pid}'
    assert os.readlink(proc + '/exe') == xray
    assert read(proc + '/cmdline', 4096).split(b'\0') in [list(map(os.fsencode, (xray, 'run', flag, path, '')))
                                                        for flag in ('-c', '-config')]
    require_unit(any(row['ExecStart'].startswith(f'{{ path={xray} ; argv[]={xray} run {flag} {path} ; ')
                     for flag in ('-c', '-config')) and row['ExecStart'].count('{') == 1)
    ticks = proc_stat(pid)[19].decode()
    assert DECIMAL.fullmatch(ticks)
    netns = os.stat(proc + '/ns/net').st_ino
    assert netns == os.stat('/proc/self/ns/net').st_ino
    fd = os.pidfd_open(pid)
    stack.callback(os.close, fd)
    running = os.stat(proc + '/exe')
    assert generation(running) == installed['generation']
    pin, data, ctime = file_pin(path)
    assert ctime - max(offsets, offset()) <= int(ticks) * 10**9 // os.sysconf('SC_CLK_TCK')
    runtime = dict(pid=pid, invocation=invocation, startTicks=ticks, executable=installed['sha256'], netns=str(netns))
    return pin, runtime, decode(data), fd


def load_profile(stack, profile, row, path, xray, installed, offsets):
    pin, data, _ = file_pin(path)
    config = decode(data)
    if profile == 'bridge' and not config['inbounds'] and not any(
            outbound['protocol'] == 'vless' and outbound.get('settings', {}).get('reverse', {}).get('tag')
            for outbound in config['outbounds']):
        require_unit(row['LoadState'] in ('loaded', 'not-found'))
        require_unit((row['ActiveState'], row['SubState'], row['MainPID']) == ('inactive', 'dead', '0'))
        require_unit(row['InvocationID'] in ('', '0' * 32))
        if row['LoadState'] == 'not-found':
            require_unit(not row['ExecStart'])
        return pin, None, config, None
    observed = load_process(stack, row, path, xray, installed, offsets)
    assert observed[0] == pin
    return observed


def socket_fds(pid):
    out = set()
    directory = f'/proc/{pid}/fd'
    with os.scandir(directory) as entries:
        for number, entry in enumerate(entries):
            assert number < 65536
            try:
                link = os.readlink(entry.path)
            except FileNotFoundError:
                continue
            match = re.fullmatch(r'socket:\[([1-9][0-9]{0,24})\]', link)
            if match:
                out.add(match[1])
    return out


def listeners(checks, runtime, api_port):
    assert type(api_port) is int and 0 < api_port <= 65535 and type(checks) is list and len(checks) <= 192
    wanted = {}
    for row in checks:
        profile, tag, port, network, present = (row[k] for k in ('profile', 'tag', 'port', 'network', 'present'))
        assert len(row) == 5 and profile in PROFILES and TAG.fullmatch(tag) and network in ('tcp', 'udp')
        assert type(port) is int and 0 < port <= 65535 and type(present) is bool and (network, port) not in wanted
        wanted[network, port] = row
    api = wanted['tcp', api_port]
    assert api['profile'] == 'main' and api['tag'] == 'API_INBOUND' and api['present']
    found = {}
    loopback = f'{int.from_bytes(bytes([127, 0, 0, 1]), sys.byteorder):08X}'
    for network in ('tcp', 'udp'):
        for suffix in ('', '6'):
            raw = read(f'/proc/thread-self/net/{network}{suffix}', MAX_TABLE)
            lines = raw.decode('ascii').splitlines()
            assert raw.endswith(b'\n') and lines[0].split()[:2] == ['sl', 'local_address']
            for line in lines[1:]:
                fields = line.split()
                address, port = fields[1].split(':')
                key = network, int(port, 16)
                if key not in wanted or network == 'tcp' and fields[3] != '0A':
                    continue
                row = wanted[key]
                assert row['present'] and key not in found and DECIMAL.fullmatch(fields[9])
                if row is api:
                    assert not suffix and address == loopback
                found[key] = fields[9]
    owners = {profile: socket_fds(row['pid']) for profile, row in runtime.items() if row is not None}
    result = []
    for key, row in wanted.items():
        if row['present']:
            inode = found[key]
            assert [p for p, sockets in owners.items() if inode in sockets] == [row['profile']]
            result.append(dict(row, inode=inode))
    assert len({row['inode'] for row in result}) == len(result)
    return result


def observe(request, proof_fd, *, profiles=PROFILES, xray=XRAY, unit_reader=unit, lock_reader=lock_owner,
            mark=lambda _: None):
    with ExitStack() as stack:
        mark('path-lock')
        opening_lock = lock_reader() if request['held'] else None
        mark('path-xray-pin')
        boot = offset()
        opening_units = {profile: checked_unit(unit_reader, name) for profile, (name, _) in profiles.items()}
        installed, _, _ = file_pin(xray, executable=True)
        rows = {}
        for profile, (_, path) in profiles.items():
            mark('path-profile-main' if profile == 'main' else 'path-profile-bridge')
            rows[profile] = load_profile(stack, profile, opening_units[profile], path, xray, installed, boot)
        pins = {profile: row[0] for profile, row in rows.items()}
        runtime = {profile: row[1] for profile, row in rows.items()}
        main, bridge = runtime['main'], runtime['bridge']
        mark('path-profile-main')
        assert main is not None and pins['main'] == request['pins']['main']
        mark('path-profile-bridge')
        assert pins == request['pins'] and (bridge is None or main['pid'] != bridge['pid'])
        mark('path-listeners')
        scoped = listeners(request['listeners'], runtime, request['apiPort'])
        payload = dict(pins=pins, **runtime, listeners=scoped)
        if proof_fd is not None:
            mark('path-profile-main')
            assert request['runtime'] == runtime['main']
            cfg = rows['main'][2]
            mark('path-routing')
            routing = cfg['routing']
            assert routing['domainStrategy'] in ('AsIs', 'IPOnDemand', 'IPIfNonMatch') and not routing.get('balancers')
            assert all('balancerTag' not in rule for rule in routing['rules'])
            check_route_inputs(request['contexts'], routing['domainStrategy'])
            mark('path-api')
            api = [r for r in cfg['inbounds'] if r['tag'] == 'API_INBOUND']
            assert len(api) == 1 and api[0]['port'] == request['apiPort'] and api[0]['listen'] == '127.0.0.1'
            assert {'RoutingService', 'HandlerService'} <= set(cfg['api']['services'])
            payload = prove(proof_fd, request, mark)
            mark('path-outbounds')
            check_outbounds(cfg, payload)
        mark('path-resample')
        assert scoped == listeners(request['listeners'], runtime, request['apiPort'])
        for profile, (name, path) in profiles.items():
            require_unit(opening_units[profile] == checked_unit(unit_reader, name))
            assert pins[profile]['generation'] == generation(os.lstat(path))
            process = runtime[profile]
            if process is None:
                continue
            pid = process['pid']
            assert process['startTicks'] == proc_stat(pid)[19].decode()
            assert os.readlink(f'/proc/{pid}/exe') == xray
            assert generation(os.stat(f'/proc/{pid}/exe')) == installed['generation'] == generation(os.lstat(xray))
            assert os.stat(f'/proc/{pid}/ns/net').st_ino == int(process['netns'])
            poll = select.poll()
            descriptor = rows[profile][3]
            assert descriptor is not None
            poll.register(descriptor, select.POLLIN)
            assert not poll.poll(0)
        assert not request['held'] or opening_lock == lock_reader()
        return dict(binding=request['binding'], flock=opening_lock, **payload)


def check_route_inputs(contexts, strategy):
    assert type(contexts) is list and len(contexts) <= 32
    for row in contexts:
        if 'targetDomain' in row:
            assert strategy == 'AsIs'
        assert ('targetDomain' in row) != ('targetIP' in row)


def check_outbounds(config, payload):
    configured = [row['tag'] for row in config['outbounds']]
    # VLESS registers reverse egress handlers when the worker connects. The
    # configured inventory must be exact, and a live extra can only be a
    # reverse handler authorized by this exact inbound image.
    reverse = [client['reverse']['tag'] for inbound in config['inbounds'] if inbound['protocol'] == 'vless'
               for client in inbound['settings']['clients'] if client.get('reverse')]
    assert all(re.fullmatch(r'rebuild-rp-egress-[a-f0-9]{8}', tag) for tag in reverse)
    expected = configured + reverse
    observed = payload['configuredOutbounds']
    assert len(expected) == len(set(expected)) and len(observed) == len(set(observed))
    assert set(configured) <= set(observed) <= set(expected)
    payload['configuredOutbounds'] = [tag for tag in observed if tag in configured]


def proof_memfd(stack):
    fd = os.memfd_create('celerity-scoped-path', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    stack.callback(os.close, fd)
    return fd


def seal_proof(fd):
    assert os.pread(fd, 6, 0) == b'\x7fELF\x02\x01'
    os.fchmod(fd, 0o500)
    seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
    return fd


def receive_proof(stack, stream, packed_length, length, expected_sha256):
    import lzma

    assert 64 < packed_length < length
    fd = proof_memfd(stack)
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_PROOF)
    digest = hashlib.sha256()
    remaining = packed_length
    size = 0
    while not decoder.eof:
        data = b''
        if decoder.needs_input:
            assert remaining > 0
            data = stream.read(min(remaining, 64 << 10))
            assert data
            remaining -= len(data)
        chunk = decoder.decompress(data, max_length=min(1 << 20, length - size + 1))
        size += len(chunk)
        assert size <= length and os.write(fd, chunk) == len(chunk)
        digest.update(chunk)
    assert remaining == 0 and not decoder.unused_data and stream.read(1) == b''
    assert size == length and digest.hexdigest() == expected_sha256
    return seal_proof(fd)


def open_dir(stack, name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def cache_dirs(root, run, cache=None):
    for fd, name, parent in ((root, CACHE_ROOT, None), (run, 'run', root), (cache, CACHE, run)):
        if fd is None:
            continue
        info = os.fstat(fd)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        assert (named.st_dev, named.st_ino, named.st_mode, named.st_uid) == (info.st_dev, info.st_ino, info.st_mode, info.st_uid)
        if fd == cache:
            assert stat.S_IMODE(info.st_mode) == 0o700 and info.st_dev == os.fstat(run).st_dev
            assert generation(named) == generation(info)
            return generation(info)


def open_cache(stack, create):
    root = open_dir(stack, CACHE_ROOT)
    run = open_dir(stack, 'run', root)
    cache_dirs(root, run)
    try:
        cache = open_dir(stack, CACHE, run)
    except FileNotFoundError:
        if not create:
            return None
        try:
            os.mkdir(CACHE, 0o700, dir_fd=run)
        except FileExistsError:
            pass
        cache = open_dir(stack, CACHE, run)
    fcntl.flock(cache, fcntl.LOCK_EX if create else fcntl.LOCK_SH)
    cache_dirs(root, run, cache)
    return root, run, cache


def cache_file(cache, name):
    try:
        info = os.stat(name, dir_fd=cache, follow_symlinks=False)
    except FileNotFoundError:
        return None
    assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
    assert stat.S_IMODE(info.st_mode) == 0o400 and info.st_dev == os.fstat(cache).st_dev
    return info


def read_cached(cache, name, length):
    info = cache_file(cache, name)
    if info is None:
        return None, None
    pin = generation(info)
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=cache), 'rb') as stream:
        assert generation(os.fstat(stream.fileno())) == pin
        data = bounded(stream, length) if info.st_size == length else None
        assert generation(os.fstat(stream.fileno())) == pin
    assert generation(cache_file(cache, name)) == pin
    if data is None or len(data) != length or hashlib.sha256(data).hexdigest() != name:
        return pin, None
    return pin, data


def publish_proof(dirs, directory_pin, name, stale, data):
    cache = dirs[-1]
    # An interrupted upload leaves no staging name. Publication never follows
    # a pathname symlink or overwrites a competing publisher's file.
    with os.fdopen(os.open('.', os.O_TMPFILE | os.O_RDWR, 0o600, dir_fd=cache), 'wb') as stream:
        assert stream.write(data) == len(data)
        stream.flush()
        fd = stream.fileno()
        os.fchmod(fd, 0o400)
        assert cache_dirs(*dirs) == directory_pin
        current = cache_file(cache, name)
        if stale is None:
            assert current is None
        else:
            assert current is not None and generation(current) == stale
            os.unlink(name, dir_fd=cache)
        info = os.fstat(fd)
        assert info.st_nlink == 0 and info.st_size == len(data)
        os.link(f'/proc/self/fd/{fd}', name, dst_dir_fd=cache, follow_symlinks=True)
        published = cache_file(cache, name)
        assert generation(published) == generation(os.fstat(fd))
        assert (published.st_dev, published.st_ino) == (info.st_dev, info.st_ino)


def cached_proof(stack, stream, packed_length, length, expected_sha256, verify_upload):
    assert 64 < length <= MAX_PROOF and DIGEST.fullmatch(expected_sha256)
    uploaded = None
    if packed_length:
        uploaded = receive_proof(stack, stream, packed_length, length, expected_sha256)
        verify_upload()
    else:
        marker = (expected_sha256 + '\n').encode('ascii')
        assert stream.read(len(marker) + 1) == marker
    dirs = open_cache(stack, uploaded is not None)
    if dirs is None:
        return None, lambda: None
    cache = dirs[-1]
    dir_pin = cache_dirs(*dirs)
    pin, data = read_cached(cache, expected_sha256, length)
    assert cache_dirs(*dirs) == dir_pin
    if data is None:
        if uploaded is None:
            return None, lambda: None
        data = os.pread(uploaded, length, 0)
        assert len(data) == length
        verify_upload()
        publish_proof(dirs, dir_pin, expected_sha256, pin, data)
        dir_pin = cache_dirs(*dirs)
        pin, data = read_cached(cache, expected_sha256, length)
        assert data is not None

    def verify_cache():
        assert generation(cache_file(cache, expected_sha256)) == pin
        assert cache_dirs(*dirs) == dir_pin

    # /run can be noexec. Execute only from a sealed memfd whose bytes have
    # been checked against the bundled SHA-256, never from the writable cache.
    fd = uploaded if uploaded is not None else proof_memfd(stack)
    if uploaded is None:
        assert os.write(fd, data) == length
        seal_proof(fd)
    verify_cache()
    return fd, verify_cache


def prove(fd, request, mark):
    mark('path-proof-exec')
    data = json.dumps(dict(Contexts=request['contexts'], Tags=request['tags']), separators=(',', ':')).encode()
    assert len(data) <= 32768
    result = subprocess.run([f'/proc/self/fd/{fd}', str(request['apiPort'])], pass_fds=(fd,), input=data,
                            capture_output=True, timeout=30)
    mark('path-proof-reply')
    result.check_returncode()
    assert not result.stderr and len(result.stdout) <= 64000
    return decode(result.stdout)


def main(mark):
    mark('path-request-entry')
    assert os.geteuid() == 0 and len(sys.argv) in (2, 5)
    mark('path-request-decode')
    request = decode(base64.b64decode(sys.argv[1], validate=True))
    assert DIGEST.fullmatch(request['binding']) and type(request['held']) is bool
    with ExitStack() as stack:
        if len(sys.argv) == 2:
            result = observe(request, None, lock_reader=lock_owner, mark=mark)
        else:
            mark('path-lock')
            opening_lock = lock_owner() if request['held'] else None

            def verify_upload():
                mark('path-lock')
                assert not request['held'] or lock_owner() == opening_lock
                mark('path-proof-xz')

            mark('path-proof-xz')
            proof_fd, verify_cache = cached_proof(stack, sys.stdin.buffer, int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], verify_upload)
            if proof_fd is None:
                result = dict(binding=request['binding'], flock=opening_lock, proofCache='miss')
            else:
                result = observe(request, proof_fd, lock_reader=lock_owner, mark=mark)
                mark('path-proof-xz')
                verify_cache()
            mark('path-lock')
            assert result['flock'] == opening_lock and (not request['held'] or lock_owner() == opening_lock)
    mark('path-reply-encode')
    print(json.dumps(result, separators=(',', ':')))


def run():
    check = 'path-request-entry'

    def mark(step):
        nonlocal check
        check = step

    try:
        main(mark)
    except SystemdUnproved:
        print('path-systemd')
        sys.exit(70)
    except Exception:
        print(check)
        sys.exit(70)


if __name__ == '__main__':
    run()
