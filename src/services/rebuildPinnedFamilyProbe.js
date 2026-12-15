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

// Detached profiles no longer have controller probes. Check the primary
// carriers on the same MAIN and BRIDGE generations that replaced them.
const reserveCarrier = String.raw`import ipaddress, os, socket, subprocess, sys, time
from pathlib import Path

profile, direction, port, peer, expected, mode = sys.argv[1:]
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

def established(root, targets):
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
                if fields[3] != '01' or 'socket:[' + fields[9] + ']' not in handles:
                    continue
                if direction == 'listener' and int(fields[1].split(':')[1], 16) == port:
                    return True
                if direction == 'dialer':
                    remote, number = fields[2].split(':')
                    if int(number, 16) == port and address(remote) in targets:
                        return True
    return False

def ready():
    assert generation() == expected
    identity = process()
    targets = {ipaddress.ip_address(row[4][0]) for row in socket.getaddrinfo(peer, port, type=socket.SOCK_STREAM)} if peer else set()
    deadline = time.monotonic() + 7
    while True:
        if established(identity[0], targets):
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

function reserveCarrierCommand({profile, direction, peer, port, generation, waitForReady = true}) {
    const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
    const endpoint = typeof peer === 'string' && (isIP(peer) || /^[a-z0-9][a-z0-9.-]{0,252}(?![\s\S])/i.test(peer));
    if (!((profile === 'main' && direction === 'listener' && peer === undefined) ||
            (profile === 'bridge' && direction === 'dialer' && endpoint)) || !Number.isInteger(port) || port < 1 || port > 65535 ||
        typeof waitForReady !== 'boolean' || typeof generation !== 'string' ||
        !/^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/.test(generation)) {
        throw Object.assign(new Error('REBUILD_INVALID_PROFILE'),{code:'REBUILD_INVALID_PROFILE'});
    }
    const args = [profile, direction, String(port), peer ?? '', generation, waitForReady ? 'wait' : 'sample'].map(quote).join(' ');
    return `exec /usr/bin/timeout -k 1s ${waitForReady ? '10s' : '3s'} /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(reserveCarrier)} ${args}`;
}

module.exports = {command,probe,reserveCarrierCommand};
