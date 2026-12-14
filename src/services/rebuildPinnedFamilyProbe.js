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

module.exports = {command,probe};
