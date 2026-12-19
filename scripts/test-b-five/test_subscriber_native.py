"""Opt-in native test: TEST_SUBSCRIBER_XRAY=/absolute/pinned/xray python3 -B test_subscriber_native.py."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from uuid import uuid4

from simple_fork_scenario import FlowRequest, Target
from subscriber_flow import (AccessLog, Destination, Hops, OriginReceipt, Refused, ROLES, Subscriber,
                             XRAY_SHA256, access_rows, https, receive, sample, subscriber)

HERE = Path(__file__).resolve().parent
SS = '/usr/bin/ss'
IP = '/usr/sbin/ip' if Path('/usr/sbin/ip').exists() else '/usr/bin/ip'


def run(*argv, data=None, env=None):
    result = subprocess.run(argv, input=data, capture_output=True, text=True, timeout=9, env=env)
    if result.returncode != 0:
        # Don't include commands, source/config JSON or subscriber credentials.
        raise AssertionError(f'{Path(argv[0]).name}: exit {result.returncode}')
    return result.stdout


def until(predicate, label):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if value := predicate():
            return value
        time.sleep(.025)
    raise AssertionError(label)


def certificate(work, name):
    crt, key = work / (name + '.pem'), work / (name + '.key')
    run('/usr/bin/openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-noenc', '-days', '1', '-subj', f'/CN={name}', '-addext', f'subjectAltName=DNS:{name}',
        '-keyout', key, '-out', crt)
    return crt, key


def tuples(value):
    return tuple(map(tuples, value)) if isinstance(value, list) else value


def syntax_and_start(work, xray, config, role, stack):
    directory = work / role
    directory.mkdir()
    profile = directory / 'profile.json'
    profile.write_text(json.dumps(config))
    assert config['log']['access'] == '/var/log/xray/access.log'
    output = stack.enter_context((directory / 'stdout').open('w+b'))
    argv = ['/usr/bin/bwrap', '--unshare-pid', '--die-with-parent', '--ro-bind', '/usr', '/usr',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc',
            '--ro-bind', str(work / 'assets'), '/assets', '--ro-bind', str(profile), '/profile.json',
            '--ro-bind', str(work / 'hosts'), '/etc/hosts', '--ro-bind', str(work / 'nsswitch.conf'), '/etc/nsswitch.conf',
            '--bind', str(directory), '/var/log/xray', '--ro-bind', str(xray), '/xray',
            '--clearenv', '--setenv', 'XRAY_LOCATION_ASSET', '/assets', '--setenv', 'GOMAXPROCS', '2',
            '--setenv', 'GODEBUG', 'netdns=go',
            '--', '/xray', 'run', '-c', '/profile.json']
    assert 'Configuration OK' in run(*argv, '-test')
    process = subprocess.Popen(argv, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    owner = None
    pidfd = None

    def close():
        try:
            if process.poll() is None:
                if pidfd is None:
                    process.terminate()
                else:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
            status = process.wait(timeout=4)
            if pidfd is not None:
                assert status == 0, f'{role}: unexpected native wait {status}'
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
            raise
        finally:
            if pidfd is not None:
                os.close(pidfd)
    stack.callback(close)

    listeners = [r['port'] for r in config['inbounds']]
    def descendants(pid):
        try:
            kids = Path(f'/proc/{pid}/task/{pid}/children').read_text().split()
        except FileNotFoundError:
            return
        for child in map(int, kids):
            yield child
            yield from descendants(child)

    def same_exe(pid):
        try:
            return os.path.samefile(f'/proc/{pid}/exe', xray)
        except FileNotFoundError:
            return False

    def ready():
        assert process.poll() is None, f'{role}: serving process exited'
        if not listeners:
            found = [pid for pid in (process.pid, *descendants(process.pid)) if same_exe(pid)]
            return found[0] if len(found) == 1 else None
        found = []
        for port in listeners:
            rows = run(SS, '-Hltnp', f'sport = :{port}').splitlines()
            pids = re.findall(r'\bpid=(\d+),fd=\d+', ''.join(rows))
            if len(rows) != 1 or len(pids) != 1:
                return None
            found.append(int(pids[0]))
        assert len(set(found)) == 1
        return found[0]

    # A/B bridge processes are dialers only; their owned procfs generation is
    # enrolled by the full caller below when there is no listening inbound.
    owner = until(ready, f'{role}: missing PID-owned TCP listeners')
    pidfd = os.pidfd_open(owner)
    assert os.path.samefile(f'/proc/{owner}/exe', xray)
    return AccessLog(str(directory / 'access.log'), owner)


def native(parent, xray, node, work):
    assert re.fullmatch(r'net:\[\d+\]', parent) and os.readlink('/proc/self/ns/net') != parent
    assert [r['ifname'] for r in json.loads(run(IP, '-j', 'link'))] == ['lo']
    assert all(json.loads(run(IP, '-j', family, 'route')) == [] for family in ('-4', '-6'))
    run(IP, 'link', 'set', 'lo', 'up')
    for address in ('198.51.100.52', '198.51.100.53'):
        run(IP, 'addr', 'add', address + '/32', 'dev', 'lo')
        assert json.loads(run(IP, '-4', '-j', 'route', 'get', address))[0]['type'] == 'local'
    assert hashlib.sha256(xray.read_bytes()).hexdigest() == XRAY_SHA256
    assert run(xray, 'version').splitlines()[0].startswith('Xray 26.11.9 ')
    print(f'STOCK Xray 26.11.9 {XRAY_SHA256}; private no-route lo-only network', flush=True)

    (work / 'assets').mkdir()
    # Only a synthetic PRIVATE matcher (loopback); no product guard changed.
    (work / 'assets' / 'geoip.dat').write_bytes(b'\x0a\x13\x0a\x07PRIVATE\x12\x08\x0a\x04\x7f\x00\x00\x00\x10\x08')
    (work / 'hosts').write_text('198.51.100.52 geo.fixture.invalid\n198.51.100.53 default.fixture.invalid\n')
    (work / 'nsswitch.conf').write_text('hosts: files\n')
    p_cert, p_key = certificate(work, 'portal.fixture.invalid')
    uid = str(uuid4())
    fixture = json.loads(run(node, HERE / 'test_subscriber_fixture.cjs', data=json.dumps({
        'parent': parent, 'uid': uid, 'cert': p_cert.read_text(), 'key': p_key.read_text()})))
    hops = Hops(**{k: tuples(v) for k, v in fixture['hops'].items()})
    settings = Subscriber('127.0.0.1', 18001, uid, 'portal.fixture.invalid', p_cert.read_text())
    origin_certs = {lane: certificate(work, lane + '.fixture.invalid') for lane in ('geo', 'default')}
    targets = {lane: Target(lane + '.fixture.invalid', hashlib.sha256(
        ssl.PEM_cert_to_DER_cert(files[0].read_text())).hexdigest()) for lane, files in origin_certs.items()}
    assert len(set(x.tls_sha256 for x in targets.values())) == 2
    saved = {}
    next_port = iter(range(24101, 24180))
    with ExitStack() as stack:
        sources = {role: syntax_and_start(work, xray, fixture['serving'][role], role, stack) for role in ROLES}
        bridges = {k: sources[k].pid for k in ('A', 'B')}

        def registered(port, tags):
            reply = run(xray, 'api', 'lso', f'--server=127.0.0.1:{port}')
            return all(f'"{tag}"' in reply for tag in tags)

        until(lambda: registered(19001, hops.portal_egress) and registered(19002, hops.relay_egress[0]) and
              registered(19003, hops.relay_egress[1]), 'both reverse forks must register')
        assert len(fixture['probePorts']) == 4 and all(p != settings.port for p in fixture['probePorts'])

        def one(phase, lane, negative=None):
            target = targets[lane]
            address = '198.51.100.52' if lane == 'geo' else '198.51.100.53'
            assert (port := next(next_port)) not in fixture['probePorts']
            req = FlowRequest(phase, lane, target, uuid4().hex)
            destination = Destination(target, address, port)
            cert, key = origin_certs[lane]
            with socket.socket() as listener, ThreadPoolExecutor(1) as executor:
                listener.bind(destination.endpoint)
                listener.listen(1)
                server = executor.submit(receive, listener, destination, req.nonce, cert, key,
                                         bridges, time.monotonic() + (3 if negative else 8))

                def dial(dest, nonce, deadline):
                    with subscriber(xray, replace(settings, uuid=str(uuid4())) if negative == 'UUID' else settings,
                                    deadline) as socks:
                        trust = p_cert if negative == 'TLS_VERIFY' else cert
                        return https(socks, dest, nonce, trust.read_text(), deadline)

                def read_receipt(nonce, deadline):
                    assert nonce == req.nonce
                    result = server.result(timeout=deadline - time.monotonic())
                    assert isinstance(result, OriginReceipt)
                    return result

                def retain(digest, receipt):
                    assert hashlib.sha256(receipt).hexdigest() == digest and digest not in saved
                    assert uid.encode() not in receipt and b'PRIVATE KEY' not in receipt
                    saved[digest] = json.loads(receipt)

                if negative:
                    marks = {k: v.mark() for k, v in sources.items()}
                    if negative == 'LEAF_PIN':
                        target = replace(target, tls_sha256='0' * 64)
                    reason = 'HTTPS_IO' if negative == 'UUID' else negative
                    with unittest.TestCase().assertRaisesRegex(Refused, reason):
                        dial(replace(destination, target=target), req.nonce, time.monotonic() + 2)
                    # Distinguish rejection before the origin TCP SYN, during
                    # TLS, and after TLS but before the first HTTP byte.
                    if negative == 'LEAF_PIN':
                        with unittest.TestCase().assertRaisesRegex(Refused, 'TRUNCATED'):
                            server.result(timeout=4)
                    else:
                        with unittest.TestCase().assertRaises(TimeoutError if negative == 'UUID' else ssl.SSLError):
                            server.result(timeout=4)
                    if negative == 'UUID':
                        assert not any(access_rows(v.window(marks[k]), destination) for k, v in sources.items())
                    print(f'REFUSED {negative}: no accepted origin nonce', flush=True)
                    return None

                result = sample(req, destination, hops, sources, dial, read_receipt, retain, 6)
                print(f'{phase}/{lane}: HTTPS nonce and DER pin; native tags {saved[result.evidence_sha256]["tags"]}; '
                      f'origin peer owned by {result.path[-1]}', flush=True)
                return result.path

        def both(phase, relay):
            assert one(phase, 'geo') == ('P', relay, 'A')
            assert one(phase, 'default') == ('P', relay, 'B')

        both('primary', 'R1')
        run(xray, 'api', 'bo', '--server=127.0.0.1:19001', '-b', fixture['balancer'], hops.portal_egress[1])
        both('forced-reserve', 'R2')
        run(xray, 'api', 'bo', '--server=127.0.0.1:19001', '-b', fixture['balancer'], '-r')
        both('returned', 'R1')
        one('negative', 'geo', 'LEAF_PIN')
        one('negative', 'geo', 'TLS_VERIFY')
        one('negative', 'default', 'UUID')
        assert len(saved) == 6
    assert run(SS, '-Hltn') == ''
    print('PASS 6 distinct pinned subscriber HTTPS receipts; 3 negatives; no leftover TCP listeners', flush=True)


class NativeSubscriber(unittest.TestCase):
    @unittest.skipUnless(os.getenv('TEST_SUBSCRIBER_XRAY'), 'requires opt-in stock Xray binary')
    def test_stock_composed_subscriber(self):
        xray = Path(os.environ['TEST_SUBSCRIBER_XRAY']).resolve(strict=True)
        node = shutil.which('node')
        assert node is not None, 'requires Node.js'
        self.assertTrue(os.environ.get('TMPDIR'), 'set TMPDIR to private fixture scratch')
        with tempfile.TemporaryDirectory(prefix='testb-subscriber-') as temp:
            child = subprocess.run(['/usr/bin/unshare', '-Urn', '--fork', '--kill-child=SIGKILL', sys.executable,
                '-B', __file__, '_native', os.readlink('/proc/self/ns/net'), str(xray), node, temp],
                capture_output=True, text=True, timeout=75)
            print(child.stdout, end='')
            self.assertEqual(child.returncode, 0, child.stderr)
            self.assertIn('PASS 6 distinct pinned subscriber HTTPS receipts; 3 negatives;', child.stdout)


if __name__ == '__main__':
    if len(sys.argv) == 6 and sys.argv[1] == '_native':
        os.umask(0o077)
        native(sys.argv[2], Path(sys.argv[3]), sys.argv[4], Path(sys.argv[5]))
    else:
        unittest.main()
