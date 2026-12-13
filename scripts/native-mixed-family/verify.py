"""Isolated TCP transfers on stock Rebuild MAIN and BRIDGE configurations."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import time

if not __debug__:
    raise RuntimeError('Assertions must be enabled')


def command(*args):
    return sp.check_output(args, text=True, timeout=5).strip()


assert os.readlink('/proc/self/ns/net') != sys.argv[1]
assert [link['ifname'] for link in json.loads(command('ip', '-j', 'link'))] == ['lo']
assert all(not command('ip', family, 'route', 'show', 'default') for family in ('-4', '-6'))
versions = {'portal': '26.3.27', 'relay': '26.11.9', 'bridge': '26.3.27'}
cores = {role: '/tools/xray-' + ('old' if ver == '26.3.27' else 'new') for role, ver in versions.items()}
for role, core in cores.items():
    assert command(core, 'version').split()[1] == versions[role]
addresses = {role: {'v4': '127.0.0.' + str(n), **({'v6': '2001:db8:58::' + str(n)} if n > 1 else {})}
             for n, role in enumerate(versions, 1)}
ports = {name: 26000 + n for n, name in enumerate(('portal', 'relay', 'v4', 'v6', 'extra', 'api-portal', 'api-relay', 'api-bridge'))}


def compose(mode):
    data = json.dumps(dict(addresses=addresses, ports=ports, versions=versions, mode=mode))
    child = sp.run(['node', '/app/compose.cjs'], input=data, text=True, stdout=sp.PIPE, timeout=6, check=True)
    return json.loads(child.stdout)


# Tiny GeoIPList. Keep the generated private-address blocks enabled.
def field(tag, data):
    assert len(data) < 128
    return bytes((tag, len(data))) + data


private = field(10, b'PRIVATE')
for block in ('127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'):
    network = ipaddress.ip_network(block)
    private += field(18, field(10, network.network_address.packed) + bytes((16, network.prefixlen)))
Path('assets').mkdir()
Path('assets/geoip.dat').write_bytes(field(10, private))


def wait_until(check, reason):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(reason)


@contextlib.contextmanager
def daemon(role, cfg):
    core = cores.get(role, cores['portal'])
    path = Path(role + '.json')
    path.write_text(json.dumps(cfg))
    sp.run([core, 'run', '-test', '-config', path], check=True, timeout=4, stdout=sp.DEVNULL)
    child = sp.Popen([core, 'run', '-config', path], stdout=sp.DEVNULL)
    try:
        wait_until(lambda: os.path.samefile('/proc/%d/exe' % child.pid, core), role + ' binary')
        yield child
        assert child.poll() is None, role + ' stopped'
    finally:
        if child.poll() is None:
            child.terminate()
        try:
            code = child.wait(timeout=2)
        except sp.TimeoutExpired:
            child.kill()
            child.wait()
            raise
        assert code == 0, (role, code)


def listening(proc, port):
    listing = command('ss', '-Hltpn', 'sport = :%d' % port)
    return 'pid=%d,' % proc.pid in listing


def connected(proc, address, port, family):
    listing = command('ss', '-Hntp' + str(family), 'state', 'established', 'dport = :%d' % port)
    dest = ('[%s]:%d' if family == 6 else '%s:%d') % (address, port)
    return any(line.split()[3] == dest and 'pid=%d,' % proc.pid in line for line in listing.splitlines())


def receive(sock, size):
    buf = bytearray()
    while len(buf) < size:
        part = sock.recv(size - len(buf))
        assert part, 'early EOF'
        buf.extend(part)
    return buf


def transfer(mode, entry, data, running, route=None):
    origin_ip = '192.0.2.58'
    with socket.socket() as server:
        server.bind((origin_ip, 0))
        server.listen(1)
        server.settimeout(5)
        port = server.getsockname()[1]
        user = {'id': data['routed'][route] if route else data['uuid'], 'encryption': 'none'}
        client = {'inbounds': [{'listen': '127.0.0.1', 'port': 26010, 'protocol': 'dokodemo-door',
                                'settings': {'address': origin_ip, 'port': port, 'network': 'tcp'}}],
                  'outbounds': [{'protocol': 'vless', 'settings': {'vnext': [
                      {'address': '127.0.0.1', 'port': ports[entry], 'users': [user]}]}}]}
        log = Path('/var/log/xray/access.log')
        offset = log.stat().st_size if log.exists() else 0
        with daemon('client', client) as subscriber:
            wait_until(lambda: listening(subscriber, 26010), 'client startup')
            with socket.create_connection(('127.0.0.1', 26010), 5) as conn:
                request, response = os.urandom(128), os.urandom(4096)
                conn.sendall(request)
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(4)
                    assert receive(peer, len(request)) == request
                    if mode.startswith('publication-'):
                        if entry == 'extra':
                            route = 'b'
                        owners = [key for key in ('relay', 'bridge') if connected(running[key], origin_ip, port, 4)]
                        assert len(owners) == 1, 'origin must receive from exactly one gateway'
                        selected = 'a' if owners[0] == 'relay' else 'b'
                        assert not route or route == selected, ('wrong exit', route, selected)
                        suffix = selected * 8
                    else:
                        assert connected(running['portal'], addresses['relay']['v4'], ports['v4'], 4), 'portal IPv4 hop'
                        source, target = ('relay', 'bridge') if mode == 'forward' else ('bridge', 'relay')
                        assert connected(running[source], addresses[target]['v6'], ports['v6'], 6), 'IPv6 hop'
                        assert connected(running['bridge'], origin_ip, port, 4), 'wrong exit'
                    peer.sendall(response)
                    assert receive(conn, len(response)) == response
        expected = [(data['inbounds']['primary' if entry == 'portal' else 'extra'], 'fwd-aaaaaaaa'),
                    ('fwd-hop-aaaaaaaa', 'fwd-bbbbbbbb' if mode == 'forward' else 'rebuild-rp-egress-bbbbbbbb'),
                    ('fwd-hop-bbbbbbbb' if mode == 'forward' else 'rebuild-rp-ingress-bbbbbbbb', 'freedom')]

        if mode.startswith('publication-'):
            expected = [(data['inbounds']['primary' if entry == 'portal' else 'extra'], 'rebuild-rp-egress-' + suffix),
                        ('rebuild-rp-ingress-' + suffix, 'freedom')]

        def attributed():
            lines = log.read_bytes()[offset:].decode().splitlines()
            return all(any('%s:%d' % (origin_ip, port) in line and re.search(r'\[%s (?:->|>>) %s\]' % pair, line)
                           for line in lines) for pair in expected)
        wait_until(attributed, 'route tags')
    if mode.startswith('publication-'):
        print('PASS', mode, entry, route or 'balanced', '4096 bytes via', selected)
        return
    print('PASS', mode, 'primary' if entry == 'portal' else entry, 'portal → relay IPv4', source, '→', target, 'IPv6', '4096 bytes via bridge')


if sys.argv[2] == 'publication':
    versions.update(portal='26.11.9', relay='26.3.27', bridge='26.11.9')
    cores.update(portal='/tools/xray-new', relay='/tools/xray-old', bridge='/tools/xray-new')
    for strategy in ('leastPing', 'leastLoad', 'random'):
        mode = 'publication-' + strategy
        data = compose(mode)
        with contextlib.ExitStack() as stack:
            running = {}
            for role in ('portal', 'relay', 'bridge'):
                cfg = data['configs'][role]
                running[role] = proc = stack.enter_context(daemon(role, cfg))
                for inbound in cfg['inbounds']:
                    wait_until(lambda: listening(proc, inbound['port']), role + ' startup')
            for role, tunnel in [('relay', 'v4'), ('bridge', 'v6')]:
                wait_until(lambda: connected(running[role], addresses['portal']['v4'], ports[tunnel], 4), 'reverse registration')
            time.sleep(2)
            for route in ('a', 'b'):
                transfer(mode, 'portal', data, running, route)
            if strategy == 'random':
                transfer(mode, 'portal', data, running)
                transfer(mode, 'extra', data, running)
        assert not command('ss', '-Hltpn'), 'leftover listener'
    sys.exit(0)

for mode in ('forward', 'reverse'):
    data = compose(mode)
    with contextlib.ExitStack() as stack:
        running = {}
        for role in (('bridge', 'relay', 'portal') if mode == 'forward' else ('relay', 'bridge', 'portal')):
            cfg = data['configs'][role]
            proc = stack.enter_context(daemon(role, cfg))
            running[role] = proc
            for inbound in cfg['inbounds']:
                wait_until(lambda: listening(proc, inbound['port']), role + ' startup')
        if mode == 'reverse':
            wait_until(lambda: connected(running['bridge'], addresses['relay']['v6'], ports['v6'], 6), 'reverse carrier')
            # A newly established carrier may still be negotiating its reverse worker.
            # Allow the native worker to start before a single transfer per entrance.
            time.sleep(2)
        for entry in ('portal', 'extra'):
            transfer(mode, entry, data, running)
    assert not command('ss', '-Hltpn'), 'leftover listener'
