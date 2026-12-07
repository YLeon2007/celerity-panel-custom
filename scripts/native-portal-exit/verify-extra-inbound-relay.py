#!/usr/bin/python3
"""Exercise two subscriber inbounds via one relay, offline on pinned native Xray.

Uses Git archive bytes of --ref (default HEAD), and only existing local tools.
--control-only exercises stock inherited routing with both default priorities.
Exit 0: requested matrix passed; 1: attributed routing RED; 2: no verdict.
"""

import argparse
from contextlib import ExitStack, closing
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

LO = '127.0.0.1'
TARGETS = {'other': '198.51.100.42', 'ru': '198.51.100.43'}
TLS_NAME = 'https.fixture.invalid'
XRAY = '/tools/xray'
XRAY_SHA = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
COMPOSER = '/source/src/modules/relay-l2tp/services/rebuildTopologyComposer.js'
PORT_NAMES = ('portal', 'relay', 'sub-A', 'sub-B', 'socks-A', 'socks-B', 'origin', 'link-relay',
              'link-A', 'link-B', 'link-RU', 'api-portal', 'api-relay', 'api-A', 'api-B', 'api-RU')
IP = '/usr/sbin/ip'
SS = '/tools/ss'
WITNESSED_RED = 42


class FixtureError(Exception):
    pass


def need(condition, message):
    if not condition:
        raise FixtureError(message)


def invoke(argv, *, data=None, timeout=8, label=None):
    run = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    if run.returncode:
        # Keep synthetic profile bytes, UUIDs and raw logs out of the receipt.
        code = re.search(rb'^Error: ([A-Z][A-Z0-9_]{2,80})$', run.stderr, re.MULTILINE)
        reason = f' ({code[1].decode()})' if code else ''
        raise FixtureError(f'{label or Path(argv[0]).name} exited {run.returncode}{reason}')
    return run.stdout


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_net(ip, parent, *, up):
    live = os.readlink('/proc/self/ns/net')
    need(live != parent, 'not a fresh netns')
    (link,) = json.loads(invoke([ip, '-j', 'link', 'show']))
    need(link['ifname'] == 'lo' and ('UP' in link['flags']) == up, 'not a lo-only netns')
    for family in ('-4', '-6'):
        need(not json.loads(invoke([ip, '-j', family, 'route', 'show'])), 'unexpected non-local routes')
    return live


def enter_net(parent, stage, xray, node, deps, script, adapter, ref, mode):
    created = check_net(IP, parent, up=False)
    invoke([IP, 'link', 'set', 'dev', 'lo', 'up'])
    for target in TARGETS.values():
        invoke([IP, 'address', 'add', target + '/32', 'dev', 'lo'])
    argv = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
            '--disable-userns', '--new-session', '--die-with-parent', '--cap-drop', 'ALL',
            '--ro-bind', '/usr/lib', '/usr/lib', '--symlink', 'usr/lib', '/lib',
            '--ro-bind', '/usr/lib64', '/usr/lib64', '--symlink', 'usr/lib64', '/lib64',
            '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp', '--chdir', '/tmp', '--clearenv',
            '--setenv', 'PATH', '/tools', '--setenv', 'HOME', '/tmp', '--setenv', 'LC_ALL', 'C',
            '--setenv', 'NODE_ENV', 'production', '--setenv', 'NODE_PATH', '/deps',
            '--setenv', 'GOMAXPROCS', '2', '--setenv', 'XRAY_LOCATION_ASSET', '/tmp/assets',
            '--ro-bind', stage, '/source', '--ro-bind', deps, '/deps', '--tmpfs', '/source/logs',
            '--ro-bind', script, '/fixture.py', '--ro-bind', adapter, '/compose.cjs',
            '--ro-bind', node, '/tools/node', '--ro-bind', xray, XRAY]
    for name, path in {'python': '/usr/bin/python3', 'ip': IP, 'ss': '/usr/bin/ss',
                       'openssl': '/usr/bin/openssl'}.items():
        argv += ['--ro-bind', str(Path(path).resolve(strict=True)), f'/tools/{name}']
    argv += ['--', '/tools/python', '-IBSu', '/fixture.py', '_inside', parent, created, ref, mode]
    os.execv(argv[0], argv)


def reserve_ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in PORT_NAMES]
        for sock in sockets:
            sock.bind((LO, 0))
        return dict(zip(PORT_NAMES, [sock.getsockname()[1] for sock in sockets]))


def write_geoip():
    # GeoIPList -> GeoIP -> CIDR protobuf; all fixture lengths fit one byte.
    def field(number, value):
        return bytes([number << 3 | 2, len(value)]) + value

    data = b''
    for code, cidr in [(b'PRIVATE', '127.0.0.0/8'), (b'RU', TARGETS['ru'] + '/32')]:
        net = ipaddress.ip_network(cidr)
        data += field(1, field(1, code) + field(2, field(1, net.network_address.packed) + bytes([16, net.prefixlen])))
    assets = Path('/tmp/assets')
    assets.mkdir()
    (assets / 'geoip.dat').write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def wait_for(predicate, cores, message):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        for core in cores:
            core.alive()
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise FixtureError(message)


def pids(row):
    return [int(pid) for pid in re.findall(r'\bpid=(\d+)', row)]


class Core:
    def __init__(self, stack, work, name, config):
        self.name, self.config = name, config
        self.access = work / (name + '.access')
        path = work / (name + '.json')
        # Only the private log sink/verbosity differs from composer output.
        path.write_text(json.dumps({**config, 'log': {'access': str(self.access), 'loglevel': 'info'}}))
        invoke([XRAY, 'run', '-test', '-c', path], label=f'{name} syntax')
        self.access.write_text('')
        with (work / (name + '.debug')).open('wb') as log:
            self.child = subprocess.Popen([XRAY, 'run', '-c', path], stdin=subprocess.DEVNULL,
                                          stdout=log, stderr=subprocess.STDOUT)
        stack.callback(self.close)
        self.pid = self.child.pid
        for inbound in config['inbounds']:
            port = inbound['port']
            wait_for(lambda: self.owns(port), [self], f'{name}: missing PID-owned TCP listener :{port}')

    def owns(self, port):
        rows = invoke([SS, '-Hlnpt', f'sport = :{port}']).decode().splitlines()
        return len(rows) == 1 and pids(rows[0]) == [self.pid]

    def alive(self):
        need(self.child.poll() is None and os.path.samefile(f'/proc/{self.pid}/exe', XRAY),
             f'{self.name}: checked Xray not running (exit={self.child.returncode})')

    def close(self):
        if self.child.poll() is None:
            self.child.terminate()
        try:
            need(self.child.wait(timeout=3) == 0, f'{self.name}: unexpected shutdown status')
        except subprocess.TimeoutExpired:
            self.child.kill()
            self.child.wait(timeout=3)
            raise FixtureError(f'{self.name}: teardown required SIGKILL') from None

    def routes(self, offset, address, port):
        with self.access.open('rb') as stream:
            stream.seek(offset)
            lines = stream.read().decode().split('\n')[:-1]  # complete fresh access rows only
        pattern = rf' accepted tcp:{re.escape(address)}:{port} \[([^\s]+) (?:->|>>) ([^\s\]]+)\]'
        return [m.groups() for line in lines if (m := re.search(pattern, line))]


def endpoint(text):
    host, port = text.rsplit(':', 1)
    ip = ipaddress.ip_address(host.strip('[]'))
    return str(getattr(ip, 'ipv4_mapped', None) or ip), int(port)


class Origin(http.server.HTTPServer):
    def __init__(self, address, port, tls):
        self.tls, self.receipts = tls, []
        super().__init__((address, port), OriginHandler)

    def get_request(self):
        conn, peer = super().get_request()
        try:
            conn.settimeout(3)
            return self.tls.wrap_socket(conn, server_side=True), peer
        except OSError:
            conn.close()
            raise


class OriginHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_GET(self):
        server = self.server
        if not isinstance(server, Origin):
            raise FixtureError('unexpected TLS origin')
        # Reverse the exact accepted TCP tuple and join it to an Xray owner
        # while the TLS connection is still open, before returning the nonce.
        result = invoke([SS, '-Htnp', 'state', 'established', f'dport = :{server.server_port}'])
        owners = []
        for row in result.decode().splitlines():
            local, remote = row.split()[2:4]
            if endpoint(local) == self.client_address and endpoint(remote) == server.server_address:
                owners.extend(pids(row))
        server.receipts.append((self.path, owners))
        body = self.path.encode('ascii')
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def origins(stack, port):
    work = Path('/tmp')
    (work / 'openssl.cnf').write_text('[req]\ndistinguished_name=dn\n[dn]\n')
    cert, key = work / 'origin.crt', work / 'origin.key'
    invoke(['/tools/openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-days', '1', '-config', work / 'openssl.cnf', '-subj', f'/CN={TLS_NAME}',
            '-addext', f'subjectAltName=DNS:{TLS_NAME}', '-keyout', key, '-out', cert])
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert, key)
    client_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_tls.load_verify_locations(cafile=cert)  # private trust, hostname validation stays enabled
    servers = {}
    for target, address in TARGETS.items():
        server = stack.enter_context(Origin(address, port, server_tls))
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05})
        worker.start()
        stack.callback(worker.join, 5)
        stack.callback(server.shutdown)
        servers[target] = server
    return servers, client_tls


def client_config(portal, ports, uuid):
    inbounds, outbounds, rules = [], [], []
    for entrance in ('A', 'B'):
        tag = f'fixture-sub-{entrance}'
        (entry,) = [item for item in portal['inbounds'] if item['tag'] == tag]
        need(entry['protocol'] == 'vless' and entry['port'] == ports[f'sub-{entrance}']
             and [row['id'] for row in entry['settings']['clients']] == [uuid], 'unexpected subscriber inbound/roster')
        inbounds.append({'tag': tag, 'port': ports[f'socks-{entrance}'], 'listen': LO, 'protocol': 'socks'})
        outbounds.append({'tag': tag, 'protocol': 'vless', 'streamSettings': entry['streamSettings'],
                          'settings': {'address': LO, 'port': entry['port'], 'id': uuid, 'encryption': 'none'}})
        rules.append({'type': 'field', 'inboundTag': [tag], 'outboundTag': tag})
    return {'inbounds': inbounds, 'outbounds': outbounds, 'routing': {'rules': rules}}


def recv_exact(conn, length):
    data = b''
    while len(data) < length:
        more = conn.recv(length - len(data))
        need(more, 'incomplete SOCKS reply')
        data += more
    return data


def https_probe(tls, socks_port, address, port, path):
    with socket.create_connection((LO, socks_port), timeout=4) as conn:
        conn.sendall(b'\x05\x01\x00')
        need(recv_exact(conn, 2) == b'\x05\x00', 'SOCKS authentication failed')
        conn.sendall(b'\x05\x01\x00\x01' + socket.inet_aton(address) + struct.pack('!H', port))
        need(recv_exact(conn, 10)[:4] == b'\x05\x00\x00\x01', 'SOCKS CONNECT failed')
        with tls.wrap_socket(conn, server_hostname=TLS_NAME) as secure:
            secure.sendall(f'GET {path} HTTP/1.1\r\nHost: {TLS_NAME}\r\nConnection: close\r\n\r\n'.encode())
            with closing(http.client.HTTPResponse(secure)) as response:
                response.begin()
                return (response.status, response.read(256))


def handoff(source, outbound_tag, receiver, inbound_tag, address):
    (outbound,) = [row for row in source.config['outbounds'] if row['tag'] == outbound_tag]
    (inbound,) = [row for row in receiver.config['inbounds'] if row['tag'] == inbound_tag]
    # Join observed tags using the generated physical/derived VLESS pair; do
    # not predict implementation-specific scoped tags or rewrite the router.
    settings = outbound['settings']
    dial = settings['vnext'][0] if 'vnext' in settings else settings
    users = dial['users'] if 'users' in dial else [dial]
    need(outbound['protocol'] == inbound['protocol'] == 'vless' and dial['address'] == address
         and dial['port'] == inbound['port'] and [row['id'] for row in users] ==
         [row['id'] for row in inbound['settings']['clients']], f'{source.name}→{receiver.name}: incoherent tunnel pair')
    return inbound['port']


def flow(phase, entry, dest, cores, origin, tls, ports, addresses, expected):
    portal, relay = cores['portal'], cores['relay']
    bridges = {name: cores[name] for name in ('A', 'B', 'RU') if name in cores}
    address, port = origin.server_address
    offsets = {core: core.access.stat().st_size for core in cores.values()}
    cursor = len(origin.receipts)
    nonce = '/' + secrets.token_hex(16)
    label = f'{phase}/{entry}/{dest}'
    need(https_probe(tls, ports[f'socks-{entry}'], address, port, nonce) == (200, nonce.encode()),
         f'{label}: wrong HTTPS nonce/status')
    (path, owners), = origin.receipts[cursor:]
    need(path == nonce and len(owners) == 1, f'{label}: no exclusive origin peer PID')
    bridge_name = next((name for name, core in bridges.items() if core.pid == owners[0]), None)
    if bridge_name is None:
        raise FixtureError(f'{label}: origin peer was not a bridge')
    bridge = bridges[bridge_name]

    def rows(core):
        return core.routes(offsets[core], address, port)

    for core in (portal, relay, bridge):
        wait_for(lambda: rows(core), cores.values(), f'{label}: {core.name} lacks fresh access attribution')
    (portal_in, portal_out), = rows(portal)
    (relay_in, relay_out), = rows(relay)
    (bridge_in, bridge_out), = rows(bridge)
    need(portal_in == f'fixture-sub-{entry}' and bridge_out == 'freedom', f'{label}: wrong endpoint tags')
    need(not any(rows(core) for core in bridges.values() if core != bridge), f'{label}: alternate bridge received flow')
    first = handoff(portal, portal_out, relay, relay_in, addresses['relay'])
    second = handoff(relay, relay_out, bridge, bridge_in, addresses[bridge_name])
    print(f'{label} portal[{portal_in}->{portal_out}] :{first} relay[{relay_in}->{relay_out}] '
          f':{second} bridge-{bridge_name}[{bridge_in}->{bridge_out}] '
          f'HTTPS=200 verified-host nonce-match origin-peer-pid={bridge.pid} expected={expected}', flush=True)
    return bridge_name


def inside(parent, created, ref, mode):
    need(check_net('/tools/ip', parent, up=True) == created and not Path('/etc/resolv.conf').exists(),
         'wrong sandbox netns or mounted resolver')
    for address in TARGETS.values():
        (route,) = json.loads(invoke(['/tools/ip', '-j', '-4', 'route', 'get', address]))
        need(route['type'] == 'local' and route['dev'] == 'lo', 'synthetic origin is not local')
    need(os.environ.get('NODE_ENV') == 'production' and 'C3_REBUILD_ENABLED' not in os.environ, 'runtime flag drift')
    need(digest(XRAY) == XRAY_SHA and invoke([XRAY, 'version']).startswith(b'Xray 26.11.9 '), 'Xray pin mismatch')
    print(f'ISOLATED {created}, only lo/no non-local routes; NODE_ENV=production/C3_REBUILD_ENABLED unset; '
          f'product={ref} composer={digest(COMPOSER)} Xray=26.11.9 sha256={XRAY_SHA} geoip={write_geoip()}', flush=True)
    ports = reserve_ports()
    control_only = mode == 'control'
    cfg = json.loads(invoke(['/tools/node', '/compose.cjs'], label='stock composer',
                            data=json.dumps({'ports': ports, 'controlOnly': control_only}).encode()))
    planned = ['control-A', 'control-B'] + ([] if control_only else [
        'selected-no-geo', 'selected-geo', 'selected-geo-flipped'])
    need(list(cfg['profiles']) == planned, 'wrong phase roster')
    selected = {}
    with ExitStack() as outer:
        servers, tls = origins(outer, ports['origin'])
        for phase, configs in cfg['profiles'].items():
            geo = phase != 'selected-no-geo'
            names = ['A', 'B', *(['RU'] if geo else []), 'relay', 'portal']
            need(set(configs) == set(names), 'wrong router roster')
            with tempfile.TemporaryDirectory(dir='/tmp') as tmp, ExitStack() as phase_stack:
                work = Path(tmp)
                cores = {name: Core(phase_stack, work, name, configs[name]) for name in names}
                cores['client'] = Core(phase_stack, work, 'client', client_config(configs['portal'], ports, cfg['uuid']))
                for entry in ('A', 'B'):
                    for dest, origin in servers.items():
                        fallback = phase[-1] if phase.startswith('control-') else entry
                        expected = 'RU' if geo and dest == 'ru' else fallback
                        actual = flow(phase, entry, dest, cores, origin, tls, ports, cfg['addresses'], expected)
                        if phase.startswith('control-'):
                            need(actual == expected, f'{phase}/{entry}/{dest}: calibration failed')
                        else:
                            selected[(phase, entry, dest)] = (expected, actual)
    need(not invoke([SS, '-Hlnpt']), 'TCP listener remained after teardown')
    print('CLEANUP all native children reaped; no TCP listeners', flush=True)
    wrong = [key for key, (expected, actual) in selected.items() if expected != actual]
    if wrong:
        inherited = all(actual == ('RU' if phase != 'selected-no-geo' and dest == 'ru'
                                   else 'B' if phase == 'selected-geo-flipped' else 'A')
                        for (phase, _, dest), (_, actual) in selected.items())
        print(('RED_INHERITED_RELAY_EXIT' if inherited else 'RED_WRONG_RELAY_EXIT') + ': '
              + ', '.join(f'{"/".join(key)} expected={selected[key][0]} actual={selected[key][1]}' for key in wrong), flush=True)
        return WITNESSED_RED
    result = 'PASS_RELAY_EXIT_CONTROL' if control_only else 'PASS_RELAY_EXIT_SPLIT'
    print(f'{result} ({len(planned) * 4} HTTPS rows)', flush=True)
    return 0


def launch():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ref', default='HEAD', help='candidate or baseline product Git ref')
    parser.add_argument('--control-only', action='store_true')
    parser.add_argument('xray', type=Path)
    parser.add_argument('node_modules', type=Path)
    args = parser.parse_args()
    script = Path(__file__).resolve(strict=True)
    node = shutil.which('node')
    if os.geteuid() == 0 or node is None or not os.environ.get('TMPDIR'):
        raise FixtureError('requires ordinary user, Node and private TMPDIR')
    xray, node, deps, adapter = (str(path.resolve(strict=True)) for path in (
        args.xray, Path(node), args.node_modules, script.with_name('compose-extra-inbound-relay.cjs')))
    need(Path(deps).is_dir() and digest(xray) == XRAY_SHA, 'missing dependencies or Xray pin mismatch')
    os.environ['GIT_NO_LAZY_FETCH'] = '1'
    git = ['/usr/bin/git', '-C', str(script.parents[2])]
    ref = invoke([*git, 'rev-parse', '--verify', '--end-of-options', args.ref + '^{commit}']).decode().strip()
    with tempfile.TemporaryDirectory(prefix='extra-inbound-relay.') as tmp:
        stage = Path(tmp) / 'source'
        stage.mkdir()
        archive = Path(tmp) / 'source.tar'
        invoke([*git, 'archive', '--format=tar', f'--output={archive}', ref, 'src', 'package.json', 'config.js'], timeout=20)
        with tarfile.open(archive) as source:
            source.extractall(stage, filter='data')
        (stage / 'logs').mkdir(exist_ok=True)
        run = subprocess.run(['/usr/bin/timeout', '-k', '5s', '90s', '/usr/bin/unshare', '-Urn', '--fork',
                              '--kill-child=SIGKILL', '/usr/bin/python3', '-IBSu', str(script), '_net',
                              os.readlink('/proc/self/ns/net'), str(stage), xray, node, deps, str(script), adapter,
                              ref, 'control' if args.control_only else 'full'], stdin=subprocess.DEVNULL,
                             env={'PATH': '/usr/bin:/usr/sbin', 'LC_ALL': 'C'})
    if run.returncode == WITNESSED_RED:
        return 1
    need(run.returncode == 0, f'sandbox exited {run.returncode} without a clean traffic verdict')
    return 0


if __name__ == '__main__':
    try:
        os.umask(0o077)
        if len(sys.argv) == 6 and sys.argv[1] == '_inside':
            sys.exit(inside(*sys.argv[2:]))
        if len(sys.argv) == 11 and sys.argv[1] == '_net':
            enter_net(*sys.argv[2:])
        sys.exit(launch())
    except (FixtureError, OSError, subprocess.SubprocessError, ValueError, LookupError, http.client.HTTPException) as exc:
        print(f'FIXTURE_FAILURE: {exc if isinstance(exc, FixtureError) else type(exc).__name__}', file=sys.stderr)
        sys.exit(2)
