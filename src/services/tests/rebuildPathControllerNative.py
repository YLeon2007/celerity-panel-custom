"""Opt-in private stock-Xray test driven by rebuildSimpleForkReserveProfiles.test.js."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import cast

ROOT = Path('/fixture')
XRAY = '/xray'
INVOCATION = 'a' * 32
XRAY_SHA256 = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'
SANDBOX = ['bwrap', '--unshare-user', '--unshare-pid', '--die-with-parent', '--ro-bind', '/usr', '/usr',
           '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc',
           '--clearenv', '--setenv', 'LC_ALL', 'C']
PYTHON = ['/usr/bin/python3', '-I', '-B', '-S']


def command(*args, input=None):
    result = subprocess.run(args, input=input, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8)
    assert result.returncode == 0, (args, result.stdout)
    return result.stdout


def report(message):
    print(message, flush=True)


def until(fn, name, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.04)
    raise AssertionError('timed out: ' + name)


def start(stack, label, argv):
    output = stack.enter_context((ROOT / (label + '.stdout')).open('wb'))
    child = subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT)

    def stop():
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(4)

    stack.callback(stop)
    return child


def cert(name):
    certificate, key = ROOT / (name + '.pem'), ROOT / (name + '.key')
    command('openssl', 'req', '-x509', '-noenc', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
            '-subj', '/CN=' + name, '-addext', 'subjectAltName=DNS:' + name,
            '-keyout', str(key), '-out', str(certificate), '-days', '1')
    return certificate, key


class OriginServer(ThreadingHTTPServer):
    def __init__(self, address, name, context):
        self.name = name
        self.checked = threading.Event()
        self.redirect = False
        self.requests = []
        super().__init__((address, 443), Origin)
        self.socket = context.wrap_socket(self.socket, server_side=True)


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        server = cast(OriginServer, self.server)
        request = (self.path, self.headers['Host'], getattr(self.connection, 'sni', None))
        server.requests.append(request)
        if request != ('/', server.name, server.name):
            self.send_error(404)
            return
        server.checked.set()
        if server.redirect:
            self.send_response(302)
            self.send_header('Location', 'https://' + server.name + '/not-followed')
        else:
            self.send_response(200)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def main():
    assert len(sys.argv) == 2 and sys.argv[1] != os.readlink('/proc/self/ns/net')
    assert [r['ifname'] for r in json.loads(command('ip', '-j', 'link'))] == ['lo']
    for version in ('-4', '-6'):
        assert json.loads(command('ip', '-j', version, 'route')) == []
    command('ip', 'link', 'set', 'lo', 'up')
    assert hashlib.sha256(Path(XRAY).read_bytes()).hexdigest() == XRAY_SHA256
    report(f'{command(XRAY, "version").splitlines()[0]} sha256={XRAY_SHA256}; loopback-only namespace')

    fixture = json.load(sys.stdin)
    config, probes = fixture['controller'], fixture['probes']
    group, = config['groups']
    primary, reserve = group['paths']
    assert [row['probePort'] for row in probes] == primary['probePorts'] + reserve['probePorts']
    roles = {node: role for role, node in fixture['ids'].items()}
    profiles = {(roles[row['nodeId']], row['profile']): row['config'] for row in fixture['profiles']}
    for row in fixture['previousProfiles']:
        if roles[row['nodeId']] == 'R1':
            assert profiles['R1', row['profile']] == row['config']
    assert [b['tag'] for b in profiles['P', 'main']['routing']['balancers']] == [group['balancerTag']]
    fault_listeners = [next(row['port'] for row in profiles['R1', 'main']['inbounds']
                            if any(client.get('reverse', {}).get('tag') == tag for client in row['settings'].get('clients', [])))
                       for tag in fixture['primaryExitTags']]
    upstream = next(row['port'] for row in profiles['P', 'main']['inbounds']
                    if any(client.get('reverse', {}).get('tag') == primary['tag'] for client in row['settings'].get('clients', [])))
    assert len({upstream, *fault_listeners}) == 3

    # Minimal synthetic GeoIPList (private 127/8 only) and isolated name resolution.
    def field(index, value):
        return bytes([index << 3 | 2, len(value)]) + value
    cidr = field(1, socket.inet_aton('127.0.0.0')) + b'\x10\x08'
    (ROOT / 'geoip.dat').write_bytes(field(1, field(1, b'PRIVATE') + field(2, cidr)))
    (ROOT / 'nsswitch.conf').write_text('hosts: files\n')
    expected_hosts = ['probe-a.fixture.invalid', 'probe-b.fixture.invalid']
    assert group['probeHosts'] == expected_hosts
    addresses = ['198.51.100.42', '198.51.100.43']
    (ROOT / 'hosts').write_text(''.join(f'{address} {name}\n' for address, name in zip(addresses, expected_hosts)))
    trust = ROOT / 'trust.pem'
    package, status_dir = ROOT / 'package', ROOT / 'status'
    package.mkdir()
    status_dir.mkdir()
    config_bytes = (json.dumps(config, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    (package / 'config.json').write_bytes(config_bytes)

    with ExitStack() as stack:
        origins, certs = [], []
        for address, name in zip(addresses, expected_hosts):
            command('ip', 'addr', 'add', address + '/32', 'dev', 'lo')
            certificate, key = cert(name)
            certs.append(certificate)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate, key)
            def record_sni(conn, hostname, _context):
                conn.sni = hostname
            context.set_servername_callback(record_sni)
            origin = stack.enter_context(OriginServer(address, name, context))
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            stack.callback(origin.shutdown)
            origins.append(origin)
        trust.write_bytes(b''.join(certificate.read_bytes() for certificate in certs))

        for role, profile in [('P', 'main'), ('R1', 'main'), ('R2', 'main'), ('A', 'bridge'), ('B', 'bridge')]:
            label = f'{role}-{profile}'
            (ROOT / (label + '.json')).write_text(json.dumps(profiles[role, profile]))
            argv = SANDBOX + ['--ro-bind', str(ROOT), '/data', '--ro-bind', XRAY, XRAY,
                              '--ro-bind', str(ROOT / 'hosts'), '/etc/hosts', '--ro-bind', str(ROOT / 'nsswitch.conf'), '/etc/nsswitch.conf',
                              '--setenv', 'XRAY_LOCATION_ASSET', '/data', '--setenv', 'GODEBUG', 'netdns=go',
                              '--setenv', 'GOMAXPROCS', '2', '--', XRAY, 'run', '-config', f'/data/{label}.json']
            assert 'Configuration OK' in command(*argv, '-test')
            start(stack, label, argv)

        def worker(ca):
            return SANDBOX + ['--ro-bind', '/controller.py', '/etc/c3-path-controller/controller.py',
                              '--ro-bind', str(ca), '/etc/ssl/certs/ca-certificates.crt']

        def probe_legs(rows=probes, ca=trust):
            code = '''import asyncio, json, runpy, sys
m = runpy.run_path('/etc/c3-path-controller/controller.py')
async def main():
    trust = m['probe_tls_context']()
    print(json.dumps(await asyncio.gather(*(m['probe_https'](p['probePort'], p['host'], context=trust)
                                            for p in json.load(sys.stdin)))))
asyncio.run(main())
'''
            return json.loads(command(*worker(ca), '--', *PYTHON, '-c', code, input=json.dumps(rows)))

        until(lambda: probe_legs() == [True] * 4, 'all four Xray-routed HTTPS checks', 20)
        assert all(o.checked.is_set() for o in origins)
        prior_requests = len(origins[0].requests)
        assert probe_legs([dict(probes[0], host='wrong.fixture.invalid')]) == [False]
        assert probe_legs([probes[0]], ca=certs[1]) == [False]
        assert len(origins[0].requests) == prior_requests  # Neither failed handshake sent HTTP.
        origins[0].redirect = True
        assert probe_legs([probes[0]]) == [False]
        origins[0].redirect = False
        assert origins[0].requests[prior_requests:] == [('/', expected_hosts[0], expected_hosts[0])]
        report(f'trust, SNI and Host verified on four ports {[p["probePort"] for p in probes]}; wrong name, wrong trust and redirect refused')

        argv = SANDBOX + ['--uid', '61184', '--gid', '61184',
                          '--ro-bind', str(package / 'config.json'), '/etc/c3-path-controller/config.json',
                          '--ro-bind', '/controller.py', '/etc/c3-path-controller/controller.py',
                          '--ro-bind', str(trust), '/etc/ssl/certs/ca-certificates.crt',
                          '--tmpfs', '/usr/local/bin', '--ro-bind', XRAY, '/usr/local/bin/xray',
                          '--bind', str(status_dir), '/run/c3-path-controller',
                          '--setenv', 'INVOCATION_ID', INVOCATION, '--', *PYTHON, '/etc/c3-path-controller/controller.py', 'run']
        controller = start(stack, 'controller', argv)

        def bind_status():
            assert controller.poll() is None, (ROOT / 'controller.stdout').read_text()
            try:
                state = json.loads((status_dir / 'status.json').read_bytes())
            except FileNotFoundError:
                return None
            assert state['invocation'] == INVOCATION and state['configSha256'] == hashlib.sha256(config_bytes).hexdigest()
            assert list(state['groups']) == [group['groupId']]
            row = state['groups'][group['groupId']]
            assert len(row['bindings']) == 4
            assert len({pair[0] for pair in row['bindings']}) == 1
            assert len({pair[1] for pair in row['bindings']}) == 4
            return row['status']

        def status(active, checks):
            row = bind_status()
            if row and row['observedAt'] and row['activePathId'] == active and [p['ok'] for p in row['paths']] == checks:
                return row
            return None

        def override(tag):
            readback = command(XRAY, 'api', 'bi', '--server=127.0.0.1:' + str(config['apiPort']), '-t=1', group['balancerTag'])
            assert readback.split() == ['-', 'Selecting', 'Override:', '1', tag, '-', 'Selects:', '1', primary['tag']], readback

        until(lambda: status('primary', [True, True]), 'healthy primary', 10)
        override(primary['tag'])
        for label, port, passed in [('P–R1', upstream, [False, False, True, True]),
                                    ('R1–Geo', fault_listeners[0], [False, True, True, True]),
                                    ('R1–default', fault_listeners[1], [True, False, True, True])]:
            # Drop one exact fixture transport, leaving both reserve probes up.
            command('nft', '-f', '-', input=f'''table inet fixture {{
                chain output {{ type filter hook output priority 0; policy accept;
                    oifname "lo" tcp sport {port} reject with tcp reset
                    oifname "lo" tcp dport {port} reject with tcp reset
                }}
            }}\n''')
            until(lambda: probe_legs() == passed, f'isolated outage {label}', 8)
            until(lambda: status('reserve', [False, True]), f'reserve after outage {label}', 12)
            override(reserve['tag'])
            restored_at = time.monotonic()
            command('nft', 'delete', 'table', 'inet', 'fixture')
            healthy = until(lambda: status('reserve', [True, True]), f'healthy pair still held on reserve {label}', 18)
            override(reserve['tag'])
            returned = until(lambda: status('primary', [True, True]), f'delayed primary return {label}', group['returnDelaySec'] + 5)
            delay = time.monotonic() - restored_at
            assert delay >= group['returnDelaySec'], delay
            held = (datetime.fromisoformat(returned['lastSwitchAt']) - datetime.fromisoformat(healthy['observedAt'])).total_seconds()
            assert held >= group['returnDelaySec'] - 0.625, held  # Readback stamps are not sample-start timestamps.
            override(primary['tag'])
            report(f'{label} only (TCP {port}): HTTPS {passed}; '
                   f'override {reserve["tag"]} then {primary["tag"]}; recovery {delay:.3f}s >= {group["returnDelaySec"]}s; '
                   f'{held:.3f}s from first both-healthy reserve receipt to switch')

        events = [json.loads(line) for line in (ROOT / 'controller.stdout').read_text().splitlines()]
        assert {event['groupId'] for event in events} == {group['groupId']}
        assert [event['pathId'] for event in events] == ['primary', 'reserve', 'primary', 'reserve', 'primary', 'reserve', 'primary'], events
        report(f'one balancer {group["balancerTag"]}; seven expected switch events')


if __name__ == '__main__':
    main()
