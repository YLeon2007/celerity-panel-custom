'use strict';

const {isIP} = require('node:net');

// No config or API response crosses SSH. Match the handler and both owned
// sockets in the same MAIN generation. TCP alone can precede registration.
const probe = String.raw`import ipaddress, json, os, subprocess, sys, time
from pathlib import Path

CORE = '/usr/local/bin/xray'
def current_pid():
    raw = subprocess.check_output(['/usr/bin/systemctl','show','--value','-p','MainPID','--','xray.service'],timeout=2)
    pid = int(raw)
    assert pid > 1 and os.path.samefile(CORE, '/proc/%d/exe' % pid)
    return pid

def owns(pid, address, port, api):
    handles = set()
    for fd in Path('/proc/%d/fd' % pid).iterdir():
        try: handles.add(os.readlink(fd))
        except FileNotFoundError: pass
    found = set()
    for table in ('tcp','tcp6'):
        for line in Path('/proc/net/' + table).read_text().splitlines()[1:]:
            parts = line.split()
            if 'socket:[' + parts[9] + ']' not in handles: continue
            host, number = parts[1].split(':')
            value = bytes.fromhex(host)
            if sys.byteorder == 'little': value = b''.join(value[i:i+4][::-1] for i in range(0,len(value),4))
            ip = ipaddress.ip_address(value)
            ip = getattr(ip,'ipv4_mapped',None) or ip
            if parts[3] == '0A' and int(number,16) == api and str(ip) == '127.0.0.1': found.add('api')
            if parts[3] == '01' and int(number,16) == port and ip == address: found.add('tunnel')
    return len(found) == 2

def ready():
    address, port, api, tag = sys.argv[1:]
    address, port, api = ipaddress.ip_address(address), int(port), int(api)
    pid = current_pid()
    deadline = time.monotonic()+7
    while time.monotonic() < deadline:
        if owns(pid,address,port,api):
            data = subprocess.check_output([CORE,'api','lso','--server=127.0.0.1:%d'%api,'-t=1'],stderr=subprocess.DEVNULL,timeout=2)
            tags = [row.get('tag') for row in json.loads(data).get('outbounds',[])]
            if tags.count(tag) == 1 and current_pid() == pid and owns(pid,address,port,api): return True
        time.sleep(0.2)
    return False

if __name__ == '__main__':
    try:
        if ready():
            print('READY')
            sys.exit(0)
    except Exception: pass
    sys.exit(70)`;

function command({address, port, apiPort, tag}) {
    if (!isIP(address) || address.includes('%') || ![port,apiPort].every(n=>Number.isInteger(n) && n>0 && n<=65535) ||
        typeof tag !== 'string' || !/^rebuild-rp-egress-[0-9a-f]{8}(?![\s\S])/.test(tag))
        throw Object.assign(new Error('REBUILD_INVALID_PROFILE'),{code:'REBUILD_INVALID_PROFILE'});
    return `exec /usr/bin/timeout -k 1s 11s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c '${probe.replaceAll("'", "'\\''")}' ${address} ${port} ${apiPort} ${tag}`;
}

// Check detached primary transport and the surviving loopback data probe.
const reserveCarrier = String.raw`import ipaddress, json, os, re, socket, subprocess, sys, time
from pathlib import Path

profile, direction, port, peer, expected, mode, api_port, reverse_tag, health_port, alternate = sys.argv[1:]
port = int(port)
service = 'xray' if profile == 'main' else 'xray-bridge'
config = Path('/usr/local/etc') / service / 'config.json'

def generation():
    row = config.stat(follow_symlinks=False)
    return '%s:%s:%s' % (row.st_dev, row.st_ino, row.st_ctime_ns)

def process():
    output = subprocess.check_output(['/usr/bin/systemctl', 'show', '-p', 'MainPID', '--value', '--', service + '.service'], timeout=2)
    pid = int(output)
    assert pid > 1
    root = Path('/proc') / str(pid)
    assert os.path.samefile('/usr/local/bin/xray', root / 'exe')
    start = (root / 'stat').read_bytes().rsplit(b') ', 1)[1].split()[19]
    return root, start

def address(raw):
    data = bytes.fromhex(raw)
    if sys.byteorder == 'little':
        data = b''.join(data[i:i+4][::-1] for i in range(0, len(data), 4))
    value = ipaddress.ip_address(data)
    return getattr(value, 'ipv4_mapped', None) or value

def owned_sockets(root):
    handles = set()
    for fd in (root / 'fd').iterdir():
        try:
            handles.add(os.readlink(fd))
        except FileNotFoundError:
            pass
    for name in ('tcp', 'tcp6'):
        with (root / 'net' / name).open() as entries:
            next(entries)
            for line in entries:
                fields = line.split()
                if 'socket:[' + fields[9] + ']' in handles:
                    yield fields

def established(root, targets):
    for fields in owned_sockets(root):
        if fields[3] != '01':
            continue
        if direction != 'dialer' and int(fields[1].split(':')[1], 16) == port:
            return True
        if direction == 'dialer':
            remote, number = fields[2].split(':')
            if int(number, 16) == port and address(remote) in targets:
                return True
    return False

def loopback_listener(root, port):
    inodes = []
    for fields in owned_sockets(root):
        host, number = fields[1].split(':')
        if fields[3] == '0A' and int(number, 16) == int(port) and str(address(host)) == '127.0.0.1':
            inodes.append(fields[9])
    return inodes[0] if len(inodes) == 1 else None

def healthy(root):
    if direction != 'listener':
        return True
    inode = loopback_listener(root, health_port)
    if inode is None:
        return False
    deadline = time.monotonic() + 1.0
    try:
        with socket.create_connection(('127.0.0.1', int(health_port)), timeout=1.0) as conn:
            conn.sendall(b'GET /health HTTP/1.1\r\nHost: 192.0.2.60:25400\r\nConnection: close\r\n\r\n')
            reply = b''
            while b'\r\n' not in reply and len(reply) < 256:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                conn.settimeout(remaining)
                chunk = conn.recv(256 - len(reply))
                if not chunk:
                    return False
                reply += chunk
    except OSError:
        return False
    return (b'\r\n' in reply and re.fullmatch(rb'HTTP/1\.[01] 403 [\x20-\x7e]*', reply.split(b'\r\n', 1)[0])
            and loopback_listener(root, health_port) == inode)

def registered(root):
    if direction == 'dialer':
        return True
    api = loopback_listener(root, api_port)
    if api is None:
        return False
    # This handler is registered only after the reverse VLESS account is authenticated.
    reply = subprocess.check_output(['/usr/local/bin/xray', 'api', 'lso', '--server=127.0.0.1:' + api_port, '-t=1'],
                                    stderr=subprocess.DEVNULL, timeout=1.5)
    rows = json.loads(reply).get('outbounds', [])
    return sum(row.get('tag') == reverse_tag for row in rows) == 1 and loopback_listener(root, api_port) == api

def ready():
    assert generation() == expected
    identity = process()
    targets = {ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(peer, port, type=socket.SOCK_STREAM)} if peer else set()
    if alternate:
        targets.add(ipaddress.IPv6Address(alternate))
    deadline = time.monotonic() + 7
    while True:
        if established(identity[0], targets) and registered(identity[0]) and healthy(identity[0]):
            return identity == process() and generation() == expected and established(identity[0], targets)
        if mode == 'sample' or time.monotonic() >= deadline:
            return False
        time.sleep(0.2)

try:
    if ready():
        print('READY')
        sys.exit(0)
except (AssertionError, OSError, ValueError, subprocess.SubprocessError):
    pass
sys.exit(70)`;

function reserveCarrierCommand({profile, direction, peer, alternatePeer, port, generation, apiPort, reverseTag, healthPort, waitForReady = true}) {
    const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
    const endpoint = typeof peer === 'string' && (isIP(peer) || /^[a-z0-9][a-z0-9.-]{0,252}(?![\s\S])/i.test(peer));
    const validPort = value => Number.isInteger(value) && value > 0 && value <= 65535;
    const receiver = profile === 'main' && peer === undefined && alternatePeer === undefined && validPort(apiPort) && port !== apiPort &&
        typeof reverseTag === 'string' &&
        /^rebuild-rp-egress-[0-9a-f]{8}(?![\s\S])/.test(reverseTag);
    const listener = receiver && direction === 'listener' && Number.isInteger(healthPort) && healthPort >= 20000 && healthPort < 26000 &&
        healthPort !== port && healthPort !== apiPort;
    const registration = receiver && direction === 'registration' && healthPort === undefined;
    const dialer = profile === 'bridge' && direction === 'dialer' && endpoint && apiPort === undefined && reverseTag === undefined &&
        healthPort === undefined && (alternatePeer === undefined || isIP(peer) === 4 && isIP(alternatePeer) === 6 && !alternatePeer.includes('%'));
    if (!(listener || registration || dialer) || !validPort(port) ||
        typeof waitForReady !== 'boolean' || typeof generation !== 'string' ||
        !/^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/.test(generation)) {
        throw Object.assign(new Error('REBUILD_INVALID_PROFILE'),{code:'REBUILD_INVALID_PROFILE'});
    }
    const args = [profile, direction, String(port), peer ?? '', generation, waitForReady ? 'wait' : 'sample',
        String(apiPort ?? ''), reverseTag ?? '', String(healthPort ?? ''), alternatePeer ?? ''].map(quote).join(' ');
    return `exec /usr/bin/timeout -k 1s ${waitForReady ? '10s' : '3s'} /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(reserveCarrier)} ${args}`;
}

module.exports = {command,probe,reserveCarrierCommand,reserveCarrier};
