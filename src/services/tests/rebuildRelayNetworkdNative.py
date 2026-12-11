"""Run Debian networkd and the shipped NET policy commands in private namespaces."""
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import time
from typing import Any


SERVICES = Path(__file__).resolve().parents[1]
TOKEN = 'a' * 32
NETWORK = dict(clientCidr='10.60.0.0/24', fwmark=805, routeTable=210, tproxyPort=12456)


def checked(*argv):
    return subprocess.check_output(argv, timeout=6)


def inside(parent_namespaces):
    assert os.getuid() == 0 and os.getpid() == 1
    assert set(parent_namespaces) == {'user', 'net', 'mnt', 'pid'}
    assert all(os.readlink(f'/proc/self/ns/{kind}') != original for kind, original in parent_namespaces.items())
    for path in ('/run', '/etc/systemd', '/usr/lib/systemd/network'):
        checked('/usr/bin/mount', '-t', 'tmpfs', 'tmpfs', path)
    checked('/usr/bin/mount', '-t', 'sysfs', 'sysfs', '/sys')
    for path in ('/etc/systemd/network', '/run/systemd', '/run/udev/data'):
        Path(path).mkdir(parents=True)
    Path('/run/udev/data/n1').write_text('I:1\nE:ID_NET_DRIVER=loopback\n')
    Path('/etc/systemd/network/00-test.network').write_text('[Match]\nName=lo\n[Network]\nLinkLocalAddressing=no\n')

    bundle = json.loads((SERVICES / 'rebuildRelayDirectPayload.json').read_bytes())
    packed = (SERVICES / 'rebuildRelayDirectPayload.xz').read_bytes()[:bundle['directSize']]
    assert hashlib.sha256(packed).hexdigest() == bundle['sha256']
    dictionary = {int(k): v.encode() for k, v in bundle['dictionary'].items()}
    shipped: dict[str, Any] = {'__name__': 'shipped_net_fixture'}
    exec(b''.join(dictionary.get(byte, bytes([byte])) for byte in lzma.decompress(packed)), shipped)
    candidate = runpy.run_path(str(SERVICES / 'rebuildRelayDirectHost.py'))
    nft_sha = shipped['digest'](shipped['managed_nft_bytes'](NETWORK, TOKEN))
    args = dict(backup_id=TOKEN, nft_sha256=nft_sha)
    net = shipped['network_unit'](NETWORK, False, **args)
    assert candidate['network_unit'](NETWORK, False, **args) == net
    embedded = re.search(rb"bytes.fromhex\('([a-f0-9]+)'\)", net)
    assert embedded is not None
    source = bytes.fromhex(embedded[1].decode())
    commands = [line.strip() for line in source.decode().splitlines() if line.strip().startswith("run(ip, '-4',")]
    assert len(commands) == 2
    for command in commands:
        print(command, flush=True)

    ip = '/usr/sbin/ip'
    cidr, mark, table = map(str, (NETWORK['clientCidr'], NETWORK['fwmark'], NETWORK['routeTable']))
    priority = str(shipped['PRIORITY'])
    path = Path(candidate['NETWORKD_PATH'])
    owned = candidate['raw'](candidate['networkd_protection_record'](TOKEN))
    for name, retain_rule, retain_route in (('defaults', False, False), ('rule-only', True, False),
                                           ('route-only', False, True), ('both', True, True)):
        checked(ip, 'link', 'set', 'lo', 'up')
        for command in commands:
            eval(compile(command, '<shipped NET argv>', 'eval'), {'__builtins__': {}},
                 dict(run=checked, ip=ip, cidr=cidr, mark=mark, table=table, priority=priority))
        path.unlink(missing_ok=True)
        if name != 'defaults':
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(owned.replace(b'ManageForeignRoutingPolicyRules=no\n', b'') if not retain_rule else
                             owned.replace(b'ManageForeignRoutes=no\n', b'') if not retain_route else owned)
        for start in range(1, 3 if name == 'both' else 2):
            with Path('/run/proof.log').open('w+b') as log:
                process = subprocess.Popen(['/usr/lib/systemd/systemd-networkd'], stdout=log, stderr=log,
                                           env={**os.environ, 'SYSTEMD_LOG_LEVEL': 'debug'})
                try:
                    end = time.monotonic() + 4
                    while b'State changed: configuring -> configured' not in Path(log.name).read_bytes():
                        assert process.poll() is None and time.monotonic() < end, Path(log.name).read_text()
                        time.sleep(0.025)
                    rule = json.loads(checked(ip, '-4', '-j', '-d', 'rule', 'show', 'priority', priority))
                    route = [row for row in json.loads(checked(ip, '-4', '-j', '-d', 'route', 'show', 'table', 'all'))
                             if row.get('table') == table]
                    assert bool(rule) == retain_rule and bool(route) == retain_route, (name, rule, route)
                    assert not rule or len(rule) == 1 and rule[0]['protocol'] == 'unspec', rule
                    assert not route or len(route) == 1 and route[0]['protocol'] == 'boot', route
                    print(f'{name} start {start}: rule={rule} route={route}', flush=True)
                finally:
                    process.terminate()
                    assert process.wait(timeout=3) == 0
        if retain_rule:
            checked(ip, '-4', 'rule', 'del', 'priority', priority)
        if retain_route:
            checked(ip, '-4', 'route', 'del', 'local', '0.0.0.0/0', 'dev', 'lo', 'table', table)


if __name__ == '__main__':
    if len(sys.argv) == 2:
        inside(json.loads(sys.argv[1]))
    else:
        assert len(sys.argv) == 1 and os.getuid() != 0
        parents = {kind: os.readlink(f'/proc/self/ns/{kind}') for kind in ('user', 'net', 'mnt', 'pid')}
        subprocess.run(['/usr/bin/unshare', '--map-root-user', '--map-auto', '--net', '--mount', '--pid',
                        '--fork', '--kill-child', '--mount-proc', sys.executable, '-I', '-B', __file__,
                        json.dumps(parents)], check=True, timeout=30)
