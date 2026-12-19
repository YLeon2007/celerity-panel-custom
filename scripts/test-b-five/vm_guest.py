"""Guest-only seed installer and fixed inventory command (no product writes)."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess as sp
import sys
import time
import tty
import types

RUN = Path('/run/c3-testb')
ROLES = dict(zip(('P', 'R1', 'R2', 'A', 'B'), (f'10.77.57.{i}' for i in range(2, 7))))
ASSETS = {'bin': ('/usr/local/bin/xray', 0o755), 'geoip': ('/usr/local/share/xray/geoip.dat', 0o644),
          'geosite': ('/usr/local/share/xray/geosite.dat', 0o644)}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}
PANEL_WORKER = RUN/'panel.py'
PANEL_PAYLOAD = Path('/var/lib/c3-testb-panel.zip')
PANEL_RUNTIME = Path('/var/lib/c3-testb-panel')
RELAY_DEBS = Path('/var/lib/c3-testb-relay-debs.tar')
MAX_PANEL_SECONDS = 370  # Also bounded by the pinned panel worker.
PANEL_CANCEL_SECONDS = 6
OPTIONS = ('IdentitiesOnly=yes', 'IdentityAgent=none', 'BatchMode=yes', 'StrictHostKeyChecking=yes',
           f'UserKnownHostsFile={RUN}/known_hosts', 'GlobalKnownHostsFile=/dev/null', 'UpdateHostKeys=no',
           'HostKeyAlgorithms=ssh-ed25519', 'PreferredAuthentications=publickey',
           'PasswordAuthentication=no', 'KbdInteractiveAuthentication=no', 'ConnectionAttempts=1',
           'ConnectTimeout=25', 'ServerAliveInterval=20', 'ServerAliveCountMax=3',
           'ClearAllForwardings=yes', 'ControlPath=none', 'VerifyHostKeyDNS=no', 'CheckHostIP=yes',
           'CanonicalizeHostname=no', 'ForwardAgent=no', 'ForwardX11=no', 'LogLevel=ERROR')


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def ssh_argv(role):
    need(role in ROLES, 'SSH_ROLE')
    return ['/usr/bin/ssh', '-F', '/dev/null', '-T', '-i', str(RUN/'client'),
            *(flag for option in OPTIONS for flag in ('-o', option)), f'root@{ROLES[role]}']


def slot(role):
    need(role in ROLES, 'ROLE')
    return 'xray-bridge' if role in ('A', 'B') else 'xray'


def destinations(role, panel=False, relay=False):
    need(not panel or role == 'P', 'SEED_PANEL_ROLE')
    need(not relay or role == 'R1', 'SEED_RELAY_ROLE')
    return {**ASSETS, 'unit': (f'/etc/systemd/system/{slot(role)}.service', 0o644),
            'host_key': (str(RUN/'host_key'), 0o600), 'authorized': (str(RUN/'authorized'), 0o600),
            **({'client': (str(RUN/'client'), 0o600), 'known_hosts': (str(RUN/'known_hosts'), 0o600)} if role == 'P' else {}),
            **({'panel_worker': (str(PANEL_WORKER), 0o600), 'panel_payload': (str(PANEL_PAYLOAD), 0o400)} if panel else {}),
            **({'relay_debs': (str(RELAY_DEBS), 0o400)} if relay else {})}


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def put(path, chunks, mode, expected=None):
    need(path.parent.resolve() == path.parent, 'SEED_PATH')
    for parent in reversed(path.parents):
        if not parent.exists():
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)  # stock User=nobody must be able to traverse the runtime asset paths
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    written = hashlib.sha256() if expected is not None else None
    with os.fdopen(fd, 'wb') as out:
        os.fchmod(out.fileno(), mode)
        for chunk in chunks:
            out.write(chunk)
            if written is not None:
                written.update(chunk)
        out.flush()
        os.fsync(out.fileno())
    need(written is None or written.hexdigest() == expected, 'SEED_DIGEST:'+path.name)


def member(tar, name, limit, exact=None):
    entry = tar.next()
    need(entry is not None and entry.name == name and entry.isfile() and not entry.sparse and
         0 < entry.size <= limit and (exact is None or entry.size == exact), 'SEED_MEMBER:' + name)
    stream = tar.extractfile(entry)
    need(stream is not None, 'SEED_STREAM:' + name)
    return stream


def install(tar, manifest, worker, root=Path('/')):
    role = manifest['role']
    metadata = manifest['files']
    files = destinations(role, panel='panel_payload' in metadata, relay='relay_debs' in metadata)
    need(set(metadata) == set(files), 'SEED_ROSTER')
    runtime = root/str(RUN).lstrip('/')
    need(runtime.parent.resolve() == runtime.parent, 'SEED_RUNTIME_PATH')
    runtime.mkdir(mode=0o700)
    for name, (target, mode) in files.items():
        size, sha = metadata[name]
        path = root/target.lstrip('/')
        ceiling = {'panel_payload': 180, 'relay_debs': 8}.get(name, 48)*1024**2
        with member(tar, name, ceiling, size) as data:
            put(path, iter(lambda: data.read(262144), b''), mode, sha if name == 'panel_payload' else None)
        need(name == 'panel_payload' or digest(path) == sha, 'SEED_DIGEST:' + name)
    need(tar.next() is None, 'SEED_TRAILING_MEMBER')
    put(root/str(RUN/'worker.py').lstrip('/'), (worker,), 0o600)
    put(root/str(RUN/'manifest.json').lstrip('/'), (json.dumps(manifest).encode(),), 0o600)


def cmd(*args, timeout=20):
    return sp.run(args, env=ENV, stdin=sp.DEVNULL, capture_output=True, check=True, timeout=timeout).stdout


def net():
    def ip(*args):
        return json.loads(cmd('/usr/sbin/ip', '-j', *args, timeout=3))
    return ip('addr', 'show'), ip('-4', 'route', 'show', 'table', 'all'), ip('-6', 'route', 'show', 'table', 'all')


def network_ok(role, mac, links, v4, v6):
    need(len(links) == 2 and {r['ifname'] for r in links} == {'test0', 'lo'}, 'GUEST_LINKS')
    eth = next(r for r in links if r['ifname'] == 'test0')
    need(eth['address'] == mac and 'UP' in eth['flags'] and
         [(a['family'], a['local'], a['prefixlen']) for a in eth['addr_info']] == [('inet', ROLES[role], 24)],
         'GUEST_ADDRESS')
    allowed = {('main', 'unicast', '10.77.57.0/24', 'test0'), ('local', 'local', ROLES[role], 'test0'),
               ('local', 'broadcast', '10.77.57.255', 'test0'), ('local', 'broadcast', '10.77.57.0', 'test0'),
               ('local', 'local', '127.0.0.0/8', 'lo'), ('local', 'local', '127.0.0.1', 'lo'),
               ('local', 'broadcast', '127.255.255.255', 'lo')}
    rows = {(r.get('table', 'main'), r.get('type', 'unicast'), r.get('dst'), r.get('dev')) for r in v4}
    need(not v6 and rows <= allowed and ('main', 'unicast', '10.77.57.0/24', 'test0') in rows and
         ('local', 'local', ROLES[role], 'test0') in rows and all(r.get('protocol') == 'kernel' and
          not r.keys() & {'gateway', 'via', 'nhid', 'nexthops', 'encap', 'newdst'} for r in v4), 'GUEST_ROUTES')


def configure(role, mac):
    ip = '/usr/sbin/ip'
    sysctl = '/usr/sbin/sysctl'
    cmd(sysctl, '-qw', 'net.ipv6.conf.all.disable_ipv6=1', 'net.ipv6.conf.default.disable_ipv6=1',
        'net.ipv4.ip_forward=0')
    links, _, _ = net()
    need(len(links) == 2, 'GUEST_NIC_COUNT')
    nic, = (r['ifname'] for r in links if r.get('address') == mac and r['ifname'] != 'lo')
    need(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', nic), 'GUEST_NIC_NAME')
    # Manage only this NIC in the disposable guest, with no gateway or DNS.
    put(Path('/run/systemd/network/05-c3-testb.network'),
        (f'[Match]\nMACAddress={mac}\n[Network]\nAddress={ROLES[role]}/24\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n'.encode(),), 0o644)
    cmd(ip, 'link', 'set', 'dev', nic, 'down')
    if nic != 'test0':
        cmd(ip, 'link', 'set', 'dev', nic, 'name', 'test0')
    cmd(ip, 'link', 'set', 'dev', 'lo', 'up')
    cmd(ip, 'link', 'set', 'dev', 'test0', 'up')
    cmd(ip, 'addr', 'replace', ROLES[role]+'/24', 'dev', 'test0')
    network_ok(role, mac, *net())
    sshd = Path('/etc/ssh/sshd_config')
    need(not sshd.is_symlink() and sshd.is_file(), 'STOCK_SSHD_CONFIG')
    config = f'''AddressFamily inet
ListenAddress {ROLES[role]}
HostKey {RUN}/host_key
AllowUsers root
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
AuthorizedKeysFile {RUN}/authorized
DisableForwarding yes
PermitTunnel no
PrintMotd no
PrintLastLog no
Subsystem sftp internal-sftp
'''
    staged = sshd.with_name('sshd_config.c3-testb')
    put(staged, (config.encode(),), 0o600)
    staged.replace(sshd)
    cmd('/usr/bin/systemctl', 'daemon-reload')
    cmd('/usr/bin/systemctl', 'restart', 'ssh.service')


def observe(nonce):
    need(os.geteuid() == 0 and re.fullmatch(r'[a-f0-9]{32}', nonce), 'INVENTORY_CHALLENGE')
    manifest = json.loads((RUN/'manifest.json').read_bytes())
    role, mac = manifest['role'], manifest['mac']
    network_ok(role, mac, *net())
    files = {}
    for name, (path, mode) in destinations(role, panel='panel_payload' in manifest['files'],
                                             relay='relay_debs' in manifest['files']).items():
        path = Path(path)
        st = path.lstat()
        need(stat.S_ISREG(st.st_mode) and (st.st_uid, stat.S_IMODE(st.st_mode)) == (0, mode), 'GUEST_FILE_MODE:' + name)
        # This large sealed member was verified while installing and is hashed
        # again before unpack. The SSH witness checks identity/metadata here.
        files[name] = manifest['files'][name][1] if name == 'panel_payload' else digest(path)
        need([st.st_size, files[name]] == manifest['files'][name], 'GUEST_FILE_DRIFT:' + name)
    xray = slot(role)
    props = cmd('/usr/bin/systemctl', 'show', '-p', 'LoadState,FragmentPath,ActiveState,MainPID', f'{xray}.service')
    need(dict(line.split('=', 1) for line in props.decode().splitlines()) == {
        'LoadState': 'loaded', 'FragmentPath': f'/etc/systemd/system/{xray}.service', 'ActiveState': 'inactive', 'MainPID': '0',
    }, 'STOCK_XRAY_NOT_INACTIVE')
    need(cmd('/usr/bin/systemctl', 'is-active', 'ssh.service') == b'active\n', 'STOCK_SSH_NOT_ACTIVE')
    need(os.stat('/').st_dev == os.stat('/dev/vda1').st_rdev, 'GUEST_ROOT')
    return {'role': role, 'nonce': nonce, 'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'dmi': Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower(),
            'release': os.uname().release, 'pid1': Path('/proc/1/comm').read_text().strip(),
            'address': ROLES[role], 'mac': mac, 'slot': xray, 'filesSha256': hashlib.sha256(
                json.dumps(files, sort_keys=True).encode()).hexdigest()}


def ssh_inventory(nonce):
    need(re.fullmatch(r'[a-f0-9]{32}', nonce), 'SSH_CHALLENGE')
    def one(role):
        reply = cmd(*ssh_argv(role), f'/usr/bin/python3 -IB {RUN}/worker.py observe {nonce}', timeout=38)
        need(0 < len(reply) < 1024, 'SSH_INVENTORY_BOUND')
        return role, json.loads(reply)
    with ThreadPoolExecutor(max_workers=len(ROLES)) as pool:
        return dict(pool.map(one, ROLES))


def panel_args(line, manifest):
    parsed = re.fullmatch(rb'PANEL ([0-9a-f]{32}) ([0-9]{1,3})', line)
    need(parsed is not None and manifest['role'] == 'P' and 'panel_payload' in manifest['files'], 'PANEL_COMMAND')
    assert parsed is not None
    nonce, timeout = parsed[1].decode(), int(parsed[2])
    need(1 <= timeout <= MAX_PANEL_SECONDS, 'PANEL_TIMEOUT_BOUND')
    return nonce, timeout


def panel_identity(nonce, manifest):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    return {'nonce': nonce, 'boot': boot, 'payloadSha256': manifest['files']['panel_payload'][1]}


def panel_probe(nonce, timeout, manifest, report, cancelled):
    # Only the original P worker runs this once, after the stock SSH challenge.
    deadline = time.monotonic() + timeout
    receipt = panel_identity(nonce, manifest)
    worker_sha = manifest['files']['panel_worker'][1]
    phase = 'NETWORK'
    result = None

    def check():
        need(not cancelled(), 'PANEL_CANCELLED')
        need(time.monotonic() < deadline, 'PANEL_TIMEOUT_'+phase)

    def progress(label):
        nonlocal phase
        phase = label
        report(label)

    try:
        progress('NETWORK')
        check()
        network_ok('P', manifest['mac'], *net())
        progress('WORKER')
        check()
        raw = PANEL_WORKER.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == worker_sha, 'PANEL_WORKER_PIN')
        panel = types.ModuleType('panel_probe')
        exec(compile(raw, 'panel_probe', 'exec'), panel.__dict__)
        progress('PAYLOAD')
        check()
        with PANEL_PAYLOAD.open('rb') as media:
            digest = hashlib.sha256()
            while data := media.read(1 << 20):
                check()
                digest.update(data)
            need(digest.hexdigest() == receipt['payloadSha256'], 'PANEL_PAYLOAD_PIN')
            media.seek(0)
            progress('UNPACK')
            plan = panel.unpack(media, PANEL_RUNTIME, Path('/app'), check=check, progress=progress)
        check()
        remaining = deadline-time.monotonic()
        need(remaining >= 1, 'PANEL_UNPACK_DEADLINE')
        try:
            result = panel.probe(PANEL_RUNTIME, plan, nonce, timeout=remaining, app=Path('/app'),
                                 progress=progress, cancelled=cancelled)
        except panel.Refusal as exc:
            return {**receipt, 'status': 'HOLD', 'reason': str(exc), 'waits': exc.waits, 'disposed': exc.disposed}
        progress('NETWORK_AFTER')
        network_ok('P', manifest['mac'], *net())
        return {**result, **receipt}
    except Exception as exc:
        code = (str(exc) if type(exc) is RuntimeError and re.fullmatch(r'PANEL_[A-Z0-9_]+', str(exc))
                else 'PANEL_'+phase+'_'+type(exc).__name__.upper())
        return {**receipt, 'status': 'HOLD', 'reason': code, 'waits': result['waits'] if result else {},
                'disposed': result['disposed'] if result else False}
    finally:
        PANEL_PAYLOAD.unlink(missing_ok=True)


def start_panel(nonce, timeout):
    return sp.Popen(['/usr/bin/python3', '-IB', RUN/'worker.py', 'panel', nonce, str(timeout)],
                    env=ENV, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0, start_new_session=True)


def cancel_panel(child):
    if child.returncode is None:
        child.terminate()
        try:
            child.wait(timeout=PANEL_CANCEL_SECONDS)
        except sp.TimeoutExpired:
            # No other waiter can reap this process group leader while we
            # address its original group; never signal the serial worker.
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=2)


def serial_frame(tag, record=None):
    data = (tag + ('' if record is None else ' '+json.dumps(record, separators=(',', ':'))) + '\n').encode()
    need(len(data) < 3900, 'GUEST_SERIAL_FRAME')
    return data


def supervise_panel(wire, send, request, manifest):
    nonce, timeout = panel_args(request, manifest)
    prefix = f'PANEL_PHASE {nonce} '.encode()
    send(prefix + b'ACCEPTED\n')
    child = start_panel(nonce, timeout)
    out = child.stdout
    assert out is not None
    command, buffer, terminal = b'', b'', None
    try:
        while True:
            selected, _, _ = select.select([wire, out], [], [])
            if wire in selected:
                data = os.read(wire.fileno(), 128)
                need(data, 'GUEST_SERIAL_READ')
                command += data
                # The only admitted command while the probe is pending.
                need(b'POWEROFF\n'.startswith(command), 'GUEST_POWEROFF_COMMAND')
                if command == b'POWEROFF\n':
                    return b'POWEROFF'
            if out not in selected:
                continue
            data = os.read(out.fileno(), 4096)
            if not data:
                # Publish a terminal receipt only after its original worker
                # exits normally. No result can be produced by cancel_panel.
                if child.wait(timeout=1) != 0 or buffer or terminal is None:
                    terminal = serial_frame('PANEL', {**panel_identity(nonce, manifest), 'status': 'HOLD',
                                            'reason': 'PANEL_WORKER_EXIT', 'waits': {}, 'disposed': False})
                send(terminal)
                return (command + wire.readline(128)).strip()
            buffer += data
            while b'\n' in buffer:
                row, buffer = buffer.split(b'\n', 1)
                need(terminal is None and len(row) < 3899, 'PANEL_WORKER_FRAME')
                if row.startswith(prefix) and re.fullmatch(rb'[A-Z_]{1,32}', row[len(prefix):]):
                    send(row+b'\n')
                else:
                    need(row.startswith(b'PANEL '), 'PANEL_WORKER_FRAME')
                    terminal = row+b'\n'
            need(len(buffer) < 3899, 'PANEL_WORKER_FRAME')
    finally:
        cancel_panel(child)
        out.close()


def main(tar, manifest, worker):
    role, mac = manifest['role'], manifest['mac']
    os.umask(0o077)
    install(tar, manifest, worker)
    configure(role, mac)
    with open('/dev/ttyS1', 'r+b', buffering=0) as wire:
        tty.setraw(wire.fileno())
        def send(data):
            while data:
                n = wire.write(data)
                need(n is not None and n > 0, 'GUEST_SERIAL_WRITE')
                data = data[n:]
        send(serial_frame('READY'))
        send(serial_frame('ATTEST', observe(wire.readline(128).strip().decode())))
        line = wire.readline(128).strip()
        if role == 'P' and line.startswith(b'SSH '):
            send(serial_frame('SSH', ssh_inventory(line[4:].decode())))
            line = wire.readline(128).strip()
            if line.startswith(b'PANEL '):
                line = supervise_panel(wire, send, line, manifest)
        need(line == b'POWEROFF', 'GUEST_POWEROFF_COMMAND')
        send(serial_frame('POWERDOWN'))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'observe':
        print(json.dumps(observe(sys.argv[2]), separators=(',', ':')))
    else:
        need(len(sys.argv) == 4 and sys.argv[1] == 'panel' and os.geteuid() == 0, 'GUEST_FIXED_COMMAND')
        manifest = json.loads((RUN/'manifest.json').read_bytes())
        nonce, timeout = panel_args(('PANEL '+' '.join(sys.argv[2:])).encode(), manifest)
        cancelled = False
        def stop(*_):
            global cancelled
            cancelled = True
        signal.signal(signal.SIGTERM, stop)
        def emit(data):
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        result = panel_probe(nonce, timeout, manifest, lambda phase: emit(f'PANEL_PHASE {nonce} {phase}\n'.encode()),
                             lambda: cancelled)
        emit(serial_frame('PANEL', result))
