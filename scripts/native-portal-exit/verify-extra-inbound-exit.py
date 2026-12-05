#!/usr/bin/python3
"""Offline C³ 1.6.52 variant 1: two extra VLESS inbounds, two direct edges.

Run with an offline Xray 26.11.9, the pinned cached geoip.dat and node_modules:
  TMPDIR=<private-dir> /usr/bin/python3 -IBSu <this-file> <xray> <geoip.dat> <node_modules>
HEAD is the default product source (git archive); use --ref for the exact base.
Exit 1 with RED_EXTRA_INBOUND_INHERITED is the witnessed stock failure; exit 2
is an inconclusive fixture/setup failure. Exit 0 requires native split traffic.
"""

import argparse
import contextlib
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

LO = '127.0.0.1'
# Namespace-only origin in the IETF protocol assignments block. This literal
# is outside PRIVATE in the pinned geoip.dat; TEST-NET/198.18/15 are not.
ORIGIN = '192.0.0.11'
SOURCES = {'A': '127.0.0.2', 'B': '127.0.0.3'}
XRAY = '/tools/xray'
XRAY_SHA = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
GEOIP_SHA = '283119b5c7679d3cc9a750e1b6da693ecfd42e5d5036b57f0c2d0505f76e36f4'
COMPOSER = '/source/src/modules/relay-l2tp/services/rebuildTopologyComposer.js'
TAGS = {'A': ('fwd-aaaaaaaa', 'fwd-hop-aaaaaaaa'),
        'B': ('rebuild-rp-egress-bbbbbbbb', 'rebuild-rp-ingress-bbbbbbbb')}
WITNESSED_RED = 42  # Reserved inner status, separate from launcher/setup failures.

# Both graphs go through the actual composer. In the calibration only, make B
# the shared default and omit the selection, so stock can qualify B independently.
COMPOSE = r'''
const { composeRebuildProfiles } = require('/source/src/modules/relay-l2tp/services/rebuildTopologyComposer');
const { randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const p = JSON.parse(readFileSync(0, 'utf8'));
const node = (id, cascadeRole, apiPort, ip) => ({
    _id: id.repeat(24), cascadeRole, ip, type: 'xray', active: true,
    xray: { apiPort, transport: 'tcp', security: 'none' },
});
const portal = node('1', 'portal', p.apiP, '127.0.0.1');
const bridgeA = node('2', 'bridge', p.apiA, '127.0.0.2');
const bridgeB = node('3', 'bridge', p.apiB, '127.0.0.3');
portal.port = p.primary;
portal.xray.extraInbounds = [
    { inboundTag: 'fixture-inherited', port: p.inherited, transport: 'tcp', security: 'none', exitLinkId: null },
    { inboundTag: 'fixture-selected', port: p.selected, transport: 'tcp', security: 'none', exitLinkId: 'b'.repeat(24) },
];
const link = (id, bridge, mode, tunnelPort, priority) => ({
    _id: id.repeat(24), portalNode: portal._id, bridgeNode: bridge._id, mode, tunnelPort, priority,
    active: true, tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none',
    tunnelEncryption: 'none', tunnelUuid: randomUUID(),
});
const links = [link('a', bridgeA, 'forward', p.tunnelA, 10), link('b', bridgeB, 'reverse', p.tunnelB, 20)];
const nodes = [portal, bridgeA, bridgeB];
const usersByNode = { [portal._id]: [{ userId: 'fixture-subscriber', xrayUuid: randomUUID() }] };
const compose = (nodes, links) => composeRebuildProfiles({ nodes, links, usersByNode });
const pick = (profiles, node, profile) => profiles.find(p => p.nodeId === node._id && p.profile === profile).config;
const candidate = compose(nodes, links);
const calibration = compose(nodes.map(n => {
    if (n !== portal) return n;
    const copy = structuredClone(n);
    delete copy.xray.extraInbounds[1].exitLinkId;
    return copy;
}), links.map(l => ({ ...l, priority: l.priority === 10 ? 20 : 10 })));
const bridges = profiles => ({ A: pick(profiles, bridgeA, 'bridge'), B: pick(profiles, bridgeB, 'bridge') });
process.stdout.write(JSON.stringify({
    portal: pick(candidate, portal, 'main'), control: pick(calibration, portal, 'main'),
    bridges: bridges(candidate), controlBridges: bridges(calibration),
}));
'''


class Failure(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Failure(message)


def output(argv, data=None, timeout=5):
    run = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    need(run.returncode == 0, f'{Path(argv[0]).name} exited {run.returncode} (raw output withheld)')
    return run.stdout


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def net_check(ip, parent, *, up):
    current = os.readlink('/proc/self/ns/net')
    need(current != parent, 'missing fresh network namespace')
    links = json.loads(output([ip, '-j', 'link', 'show']))
    need([link['ifname'] for link in links] == ['lo'] and ('UP' in links[0]['flags']) == up,
         'expected only lo in its designated state')
    for family in ('-4', '-6'):
        need(not json.loads(output([ip, '-j', family, 'route', 'show', 'default'])), 'unexpected default route')
    return current


def enter_net(parent, stage, deps, node, xray, geoip, ref):
    ip = '/usr/sbin/ip'
    net = net_check(ip, parent, up=False)
    output([ip, 'link', 'set', 'dev', 'lo', 'up'])
    output([ip, 'address', 'add', ORIGIN + '/32', 'dev', 'lo'])
    script = str(Path(__file__).resolve())
    ss = str(Path('/usr/bin/ss').resolve(strict=True))
    python = str(Path('/usr/bin/python3').resolve(strict=True))
    argv = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
            '--disable-userns', '--new-session', '--die-with-parent', '--cap-drop', 'ALL',
            '--ro-bind', '/usr/lib', '/usr/lib', '--symlink', 'usr/lib', '/lib',
            '--ro-bind', '/usr/lib64', '/usr/lib64', '--symlink', 'usr/lib64', '/lib64',
            '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp', '--chdir', '/tmp', '--clearenv',
            '--setenv', 'PATH', '/tools', '--setenv', 'HOME', '/tmp', '--setenv', 'LC_ALL', 'C',
            '--setenv', 'GOMAXPROCS', '2', '--setenv', 'XRAY_LOCATION_ASSET', '/assets',
            '--setenv', 'NODE_PATH', '/deps', '--ro-bind', stage, '/source', '--ro-bind', deps, '/deps',
            '--ro-bind', script, '/fixture.py', '--ro-bind', python, '/usr/bin/python3',
            '--ro-bind', node, '/tools/node', '--ro-bind', xray, XRAY,
            '--ro-bind', geoip, '/assets/geoip.dat', '--ro-bind', ip, '/tools/ip', '--ro-bind', ss, '/tools/ss',
            '--', '/usr/bin/python3', '-IBSu', '/fixture.py', '_inside', parent, net, ref]
    os.execv(argv[0], argv)


def reserve_ports():
    names = ('primary', 'inherited', 'selected', 'apiP', 'apiA', 'apiB', 'tunnelA', 'tunnelB',
             'clientA', 'clientB', 'origin')
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in names]
        for sock in sockets:
            sock.bind((LO, 0))
        return dict(zip(names, [sock.getsockname()[1] for sock in sockets]))


def wait_for(predicate, cores, message):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        for core in cores:
            core.alive()
        value = predicate()
        if value:
            return value
        time.sleep(0.05)
    raise Failure(message)


class Core:
    def __init__(self, stack, work, name, config, ports=()):
        self.name = name
        self.access = work / (name + '.access')
        self.debug = work / (name + '.debug')
        self.access.touch()
        cfg = {**config, 'log': {'loglevel': 'info', 'access': str(self.access)}}
        path = work / (name + '.json')
        path.write_text(json.dumps(cfg))
        output([XRAY, 'run', '-test', '-c', path])
        self.access.write_text('')
        with self.debug.open('wb') as stream:
            self.child = subprocess.Popen([XRAY, 'run', '-c', path], stdin=subprocess.DEVNULL,
                                          stdout=stream, stderr=subprocess.STDOUT)
        stack.callback(self.close)
        for port in ports:
            wait_for(lambda: self.owns(port), [self], f'{name}: missing PID-owned listener :{port}')
        self.alive()

    def alive(self):
        need(self.child.poll() is None and os.path.samefile(f'/proc/{self.child.pid}/exe', XRAY),
             f'{self.name}: pinned Xray process not running')

    def owns(self, port):
        rows = output(['/tools/ss', '-Hlnpt', f'sport = :{port}']).decode().splitlines()
        return len(rows) == 1 and re.findall(r'\bpid=(\d+)', rows[0]) == [str(self.child.pid)]

    def close(self):
        if self.child.poll() is None:
            self.child.terminate()
        try:
            need(self.child.wait(timeout=3) == 0, f'{self.name}: unexpected Xray exit')
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait(timeout=3)
            raise Failure(f'{self.name}: Xray did not stop on SIGTERM') from None

    def routes(self, offset, address, port):
        with self.access.open('rb') as stream:
            stream.seek(offset)
            lines = stream.read().decode().split('\n')[:-1]  # Don't accept partially flushed lines.
        needle = f' accepted tcp:{address}:{port} '
        return [m.groups() for line in lines if needle in line
                if (m := re.search(r'\[([^\s]+) (?:->|>>) ([^\s\]]+)\]', line))]


class Origin(http.server.HTTPServer):
    def __init__(self, address, port):
        self.receipts = []
        self.accepted = 0
        super().__init__((address, port), Handler)

    def get_request(self):
        conn, peer = super().get_request()
        self.accepted += 1
        conn.settimeout(2)
        return conn, peer


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        marker = {addr: name for name, addr in SOURCES.items()}.get(self.client_address[0], 'foreign')
        if not isinstance(self.server, Origin):
            raise RuntimeError('expected fixture origin')
        self.server.receipts.append((self.path, self.client_address[0]))
        payload = f'{marker}:{self.path}'.encode('ascii')
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def start_origin(stack, address, port):
    origin = stack.enter_context(Origin(address, port))
    worker = threading.Thread(target=origin.serve_forever, kwargs={'poll_interval': 0.05})
    worker.start()
    stack.callback(worker.join)
    stack.callback(origin.shutdown)
    return origin


def read_exact(conn, size):
    data = b''
    while len(data) < size:
        part = conn.recv(size - len(data))
        need(part, 'SOCKS exchange ended before reply')
        data += part
    return data


def probe(socks, address, port, path):
    with socket.create_connection((LO, socks), timeout=3) as conn:
        conn.sendall(b'\x05\x01\x00')
        need(read_exact(conn, 2) == b'\x05\x00', 'SOCKS negotiation failed')
        conn.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(address) + struct.pack('!H', port))
        need(read_exact(conn, 10)[:4] == b'\x05\x00\x00\x01', 'SOCKS CONNECT failed')
        conn.sendall(f'GET {path} HTTP/1.1\r\nHost: {address}:{port}\r\nConnection: close\r\n\r\n'.encode('ascii'))
        with contextlib.closing(http.client.HTTPResponse(conn)) as response:
            try:
                response.begin()
            except http.client.RemoteDisconnected:
                return None
            return response.status, response.read(256)


def client_config(inbounds, ports):
    config = {'inbounds': [], 'outbounds': [], 'routing': {'rules': []}}
    for name, local in (('inherited', 'clientA'), ('selected', 'clientB')):
        tag = 'fixture-' + name
        sub = next(i for i in inbounds if i['tag'] == tag)
        need(sub['port'] == ports[name] and sub['protocol'] == 'vless'
             and sub['settings']['decryption'] == sub['streamSettings']['security'] == 'none'
             and len(sub['settings']['clients']) == 1, f'{tag}: unexpected subscriber handler')
        config['inbounds'].append({'listen': LO, 'port': ports[local], 'tag': tag, 'protocol': 'socks'})
        config['outbounds'].append({'tag': tag, 'protocol': 'vless', 'streamSettings': sub['streamSettings'],
                                   'settings': {'address': LO, 'port': sub['port'], 'encryption': 'none',
                                                'id': sub['settings']['clients'][0]['id']}})
        config['routing']['rules'].append({'type': 'field', 'inboundTag': [tag], 'outboundTag': tag})
    return config


def exercise(work, stack, profiles, ports):
    need(profiles['bridges'] == profiles['controlBridges']
         and profiles['portal']['inbounds'] == profiles['control']['inbounds']
         and profiles['portal']['outbounds'] == profiles['control']['outbounds'],
         'calibration must not change the tunnels or client handlers')
    dest = ports['origin']
    origin = start_origin(stack, ORIGIN, dest)
    negative = start_origin(stack, LO, dest)
    bridges = {}
    for name, config in profiles['bridges'].items():
        # Log location and Freedom's source bind are the only native profile
        # projections. Both generated private-destination guards stay intact.
        freedom = next(out for out in config['outbounds'] if out['tag'] == 'freedom')
        need(freedom['protocol'] == 'freedom' and 'sendThrough' not in freedom, 'unexpected Freedom shape')
        freedom['sendThrough'] = SOURCES[name]
        bridges[name] = Core(stack, work, 'bridge-' + name, config, (ports['tunnelA'],) if name == 'A' else ())
    client = Core(stack, work, 'client', client_config(profiles['portal']['inbounds'], ports),
                  (ports['clientA'], ports['clientB']))

    def read_flow(label, portal, name, *, blocked=False):
        socks = ports['clientA' if name == 'inherited' else 'clientB']
        path = '/' + secrets.token_hex(16)
        server = negative if blocked else origin
        live = [client, portal, *bridges.values()]
        all_routers = [portal, *bridges.values()]
        offsets = {core: core.access.stat().st_size for core in all_routers}
        origin_offset = len(server.receipts)
        accepted = server.accepted
        response = probe(socks, server.server_address[0], dest, path)
        portal_rows = wait_for(lambda: portal.routes(offsets[portal], server.server_address[0], dest), live,
                               f'{label}/{name}: no fresh portal access attribution')
        portal_tag = 'fixture-' + name
        need(len(portal_rows) == 1 and portal_rows[0][0] == portal_tag, f'{label}/{name}: wrong portal inbound')
        portal_out = portal_rows[0][1]
        bridge = next((edge for edge, (egress, _) in TAGS.items() if egress == portal_out), None)
        if bridge is None:
            raise Failure(f'{label}/{name}: not routed to either direct edge')
        target = bridges[bridge]
        rows = wait_for(lambda: target.routes(offsets[target], server.server_address[0], dest), live,
                        f'{label}/{name}: no fresh bridge {bridge} access attribution')
        expected_output = 'block' if blocked else 'freedom'
        incoming = TAGS[bridge][1]
        need(rows == [(incoming, expected_output)], f'{label}/{name}: wrong bridge route')
        other = bridges['A' if bridge == 'B' else 'B']
        need(not other.routes(offsets[other], server.server_address[0], dest), f'{label}/{name}: alternate bridge logged request')
        if blocked:
            need(response is None and server.accepted == accepted and server.receipts[origin_offset:] == [],
                 f'{label}/{name}: private origin was reached')
        else:
            need(response == (200, f'{bridge}:{path}'.encode('ascii'))
                 and server.accepted == accepted + 1 and server.receipts[origin_offset:] == [(path, SOURCES[bridge])],
                 f'{label}/{name}: response marker/origin peer does not match bridge {bridge}')
        print(f'{label}/{name}: [{portal_tag} -> {portal_out}] / {bridge} [{incoming} -> {expected_output}]; '
              + ('private origin hits=0' if blocked else f'HTTP 200, marker={bridge}, fresh nonce and peer={SOURCES[bridge]}'), flush=True)
        return bridge

    def start_portal(phase, label, config):
        portal = Core(phase, work, label, config, (ports['inherited'], ports['selected'], ports['tunnelB']))
        wait_for(lambda: 'proxy/vless/inbound: received request for tcp:v1.rvs.cool:0' in portal.debug.read_text(),
                 [portal, *bridges.values()], f'{label}: bridge B reverse dial never authenticated')
        return portal

    with contextlib.ExitStack() as calibration:
        portal = start_portal(calibration, 'calibration', profiles['control'])
        need(read_flow('calibration', portal, 'selected') == 'B', 'calibration did not prove the B path')
        need(read_flow('private-guard-B', portal, 'selected', blocked=True) == 'B', 'private control did not go via B')
    with contextlib.ExitStack() as target:
        portal = start_portal(target, 'target', profiles['portal'])
        need(read_flow('private-guard-A', portal, 'inherited', blocked=True) == 'A', 'private control did not go via A')
        need(read_flow('target', portal, 'inherited') == 'A', 'inherited route changed')
        return read_flow('target', portal, 'selected')


def inside(parent, created, ref):
    need(net_check('/tools/ip', parent, up=True) == created, 'wrong sandbox network namespace')
    routes = json.loads(output(['/tools/ip', '-j', '-4', 'route', 'get', ORIGIN]))
    need(len(routes) == 1 and routes[0]['type'] == 'local' and routes[0]['dev'] == 'lo', 'origin is not local to lo')
    need(digest(XRAY) == XRAY_SHA and output([XRAY, 'version']).startswith(b'Xray 26.11.9 '), 'Xray pin mismatch')
    need(digest('/assets/geoip.dat') == GEOIP_SHA, 'geoip.dat pin mismatch')
    print(f'ISOLATED {created}, only lo up, no default routes; local origin={ORIGIN}; source={ref}', flush=True)
    print(f'Xray 26.11.9 sha256={XRAY_SHA}; geoip.dat sha256={GEOIP_SHA}; composer sha256={digest(COMPOSER)}', flush=True)
    ports = reserve_ports()
    profiles = json.loads(output(['/tools/node', '-e', COMPOSE], json.dumps(ports).encode(), timeout=10))
    with tempfile.TemporaryDirectory(dir='/tmp') as work, contextlib.ExitStack() as stack:
        selected = exercise(Path(work), stack, profiles, ports)
    need(not output(['/tools/ss', '-Hlnpt']), 'listener remained after fixture cleanup')
    print('CLEANUP: all owned Xray children reaped; no TCP listeners', flush=True)
    if selected == 'A':
        print('RED_EXTRA_INBOUND_INHERITED: fixture-selected exitLinkId=B expected bridge B; '
              'both extra inbounds returned bridge A via fwd-aaaaaaaa', flush=True)
        return WITNESSED_RED
    need(selected == 'B', 'selected route was not to B')
    print('PASS_EXTRA_INBOUND_SPLIT: inherited -> A (forward); selected -> B (reverse)', flush=True)
    return 0


def launch():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ref', default='HEAD', help='local product Git commit/ref (default: HEAD)')
    parser.add_argument('xray', type=Path)
    parser.add_argument('geoip', type=Path)
    parser.add_argument('node_modules', type=Path)
    args = parser.parse_args()
    root = str(Path(__file__).resolve().parents[2])
    node = shutil.which('node')
    if os.geteuid() == 0 or node is None or not os.environ.get('TMPDIR'):
        raise Failure('requires ordinary user, Node and private TMPDIR')
    paths = [str(path.resolve(strict=True)) for path in (args.node_modules, Path(node), args.xray, args.geoip)]
    # The local commit/objects must already be available, even in a partial clone.
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    git = ['/usr/bin/git', '-C', root]
    ref = output([*git, 'rev-parse', '--verify', '--end-of-options', args.ref + '^{commit}']).decode().strip()
    parent = os.readlink('/proc/self/ns/net')
    with tempfile.TemporaryDirectory(prefix='extra-inbound-native.') as tmp:
        stage = Path(tmp) / 'source'
        stage.mkdir()
        archive = Path(tmp) / 'source.tar'
        output([*git, 'archive', '--format=tar', f'--output={archive}', ref, 'src', 'package.json', 'config.js'], timeout=20)
        with tarfile.open(archive) as source:
            source.extractall(stage, filter='data')
        run = subprocess.run(['/usr/bin/timeout', '-k', '5s', '65s', '/usr/bin/unshare', '-Urn', '--fork',
                              '--kill-child=SIGKILL', '/usr/bin/python3', '-IBSu', str(Path(__file__).resolve()),
                              '_net', parent, str(stage), *paths, ref],
                             env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'}, stdin=subprocess.DEVNULL)
    if run.returncode == WITNESSED_RED:
        return 1
    if run.returncode:
        raise Failure(f'sandbox exited {run.returncode} without a terminal traffic result')
    return 0


if __name__ == '__main__':
    try:
        os.umask(0o077)
        if len(sys.argv) == 5 and sys.argv[1] == '_inside':
            sys.exit(inside(*sys.argv[2:]))
        if len(sys.argv) == 9 and sys.argv[1] == '_net':
            enter_net(*sys.argv[2:])
        sys.exit(launch())
    except Failure as exc:
        print(f'FIXTURE_FAILURE: {exc}', file=sys.stderr)
        sys.exit(2)
    except (OSError, subprocess.SubprocessError, ValueError, LookupError, http.client.HTTPException) as exc:
        print(f'FIXTURE_FAILURE: {type(exc).__name__} (raw diagnostics withheld)', file=sys.stderr)
        sys.exit(2)
