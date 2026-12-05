"""Private data-plane witness for the composed REALITY + encrypted reverse row."""
from contextlib import contextmanager, suppress
import copy
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
from threading import Thread
import time
from unittest import TestCase
from uuid import uuid4

from rebuildMembershipPlan import NamedUser, PLAN, VISION
from rebuildTransitMainWindowNative import ROOT, publish
from rebuildTransitMainWindow import WindowError

XRAY = Path('/usr/local/bin/xray')
COVER, SOCKS, ORIGIN = 19106, 19107, 19108
TARGETS = ('192.0.2.38', '192.0.2.20')
ORIGIN_NAME = 'origin.fixture.invalid'


def retained_plan_negatives(plan, make, after, agent, enrolled):
    """Use real composer bytes on both sides so shape refusal is not just drift."""
    def select(doc, prefix):
        return next(r for r in doc['inbounds'] if r['tag'].startswith(prefix))

    def reality(doc):
        return select(doc, 'vless-in')['streamSettings']['realitySettings']

    def reverse(doc):
        return select(doc, 'rebuild-rp-conn-')['settings']

    malformed = (
        lambda m: reality(m).update(dest='http://127.0.0.1:19106'),
        lambda m: reality(m).update(dest='127.0.0.1:65536'),
        lambda m: reality(m).update(dest='127.0.0.1:19103'),
        lambda m: reality(m).update(dest='127.0.0.1:19105'),
        lambda m: reality(m).update(serverNames=['*.fixture.invalid']),
        lambda m: reality(m).update(shortIds=['', '00']),
        lambda m: reality(m).update(shortIds=['a']),
        lambda m: reality(m).update(privateKey=reality(m)['privateKey'] + '='),
        lambda m: reality(m).update(spiderX='/fixture'),
        lambda m: reverse(m).update(decryption=reverse(m)['decryption'].replace('.600s.', '.0s.')),
        lambda m: reverse(m).update(decryption=reverse(m)['decryption'] + '='),
        lambda m: reverse(m)['clients'][0].update(email='tunnel@fixture.invalid'),
    )
    tc = TestCase()
    before = json.loads(plan.main_before)
    for mutate in malformed:
        old, new = copy.deepcopy(before), copy.deepcopy(after)
        mutate(old)
        mutate(new)
        with tc.assertRaisesRegex(WindowError, PLAN):
            make(json.dumps(old).encode(), plan.agent_before, json.dumps(new).encode(), plan.agent_after)
    for drift in (lambda m: reality(m).update(shortIds=['ff']),
                  lambda m: reverse(m).update(decryption='none')):
        new = copy.deepcopy(after)
        drift(new)
        with tc.assertRaisesRegex(WindowError, PLAN):
            make(plan.main_before, plan.agent_before, json.dumps(new).encode(), plan.agent_after)
        drained = copy.deepcopy(before)
        drift(drained)
        with tc.assertRaisesRegex(WindowError, PLAN):
            plan.frozen_main(json.dumps(drained).encode(), (NamedUser(enrolled['email'], enrolled['id']),))
    # REALITY is retained primary only; even a matching Vision agent entry
    # cannot use this opt-in to introduce a second REALITY listener.
    new, cfg = copy.deepcopy(after), copy.deepcopy(agent)
    select(new, 'vless-extra-fixture')['streamSettings'] = copy.deepcopy(select(new, 'vless-in')['streamSettings'])
    cfg['inbounds'][-1]['flow'] = VISION
    with tc.assertRaisesRegex(WindowError, PLAN):
        make(plan.main_before, plan.agent_before, json.dumps(new).encode(), json.dumps(cfg).encode())
    _event('retained-plan-negatives', refused=len(malformed) + 5)


def _event(event, **kwargs):
    print(json.dumps(dict(event=event, **kwargs)), flush=True)


def _wait(check):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.05)
    raise AssertionError('retained transport witness timed out')


def _cert(name, *, rsa=False):
    cert, key = ROOT / (name + '.pem'), ROOT / (name + '.key')
    algorithm = ['-newkey', 'rsa:2048'] if rsa else ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1']
    sp.run(['/usr/bin/openssl', 'req', '-config', '/dev/null', '-x509', *algorithm, '-nodes', '-days', '1',
            '-subj', '/CN=' + name, '-addext', 'subjectAltName=DNS:' + name, '-out', cert, '-keyout', key],
           check=True, capture_output=True, timeout=5)
    return cert, key


def _tcp4(address, port):
    return socket.inet_aton(address)[::-1].hex().upper() + f':{port:04X}'


def _owned_origin_socket(proc, peer, local):
    """Check the server's actual TCP peer is an FD of the expected BRIDGE."""
    assert proc.poll() is None and Path(f'/proc/{proc.pid}/exe').resolve() == XRAY
    endpoints = (_tcp4(*peer), _tcp4(*local), '01')
    rows = [r.split() for r in Path('/proc/net/tcp').read_text().splitlines()[1:]]
    matches = [r[9] for r in rows if tuple(r[1:4]) == endpoints]
    assert len(matches) == 1
    for fd in Path(f'/proc/{proc.pid}/fd').iterdir():
        with suppress(FileNotFoundError):
            if os.readlink(fd) == f'socket:[{matches[0]}]':
                return proc.poll() is None
    return False


class Traffic:
    def __init__(self, stack, composed):
        self.composed = composed
        self.stack = stack
        self.targets = TARGETS[:len(composed['bridges'])]
        self.bridges = []
        self.profiles = []
        self.origins = []
        cert, key = _cert(composed['client']['serverName'], rsa=True)
        cover = self._child('/tools/cover', str(COVER), cert, key, name='cover')
        trust = ssl.create_default_context(cafile=str(cert))
        trust.minimum_version = ssl.TLSVersion.TLSv1_3
        trust.set_alpn_protocols(['h2'])

        def cover_ready():
            assert cover.poll() is None
            try:
                with socket.create_connection(('127.0.0.1', COVER), timeout=.4) as raw:
                    with trust.wrap_socket(raw, server_hostname=composed['client']['serverName']) as wire:
                        return wire.selected_alpn_protocol() == 'h2'
            except ConnectionRefusedError:
                return False

        _wait(cover_ready)
        _event('cover-ready', tls='TLSv1.3', alpn='h2', verified=True)
        cert, key = _cert(ORIGIN_NAME)
        self.trust = ssl.create_default_context(cafile=str(cert))
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(cert, key)
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                local = self.connection.getsockname()
                index = owner.targets.index(local[0])
                owner.origins.append((index, self.path))
                if index >= len(owner.bridges) or not _owned_origin_socket(owner.bridges[index], self.client_address, local):
                    self.send_error(502)
                    return
                body = f'{index}:{self.path}'.encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        for address in self.targets:
            server = http.server.HTTPServer((address, ORIGIN), Handler, bind_and_activate=False)
            stack.callback(server.server_close)
            server.socket = server_tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
            server.server_bind()
            server.server_activate()
            worker = Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
            worker.start()
            def stop_origin(server=server, worker=worker):
                server.shutdown()
                worker.join(timeout=4)
                assert not worker.is_alive()
            stack.callback(stop_origin)

    def _child(self, *argv, name):
        # Keep raw daemon output in private tmpfs only, never publish it as evidence.
        with (ROOT / (name + '.log')).open('xb') as log:
            proc = sp.Popen(argv, stdin=sp.DEVNULL, stdout=log, stderr=log)
        self.stack.callback(self._stop, proc, name)
        return proc

    @staticmethod
    def _stop(proc, name):
        if proc.poll() is None:
            proc.terminate()
        rc = proc.wait(timeout=5)
        assert rc == (-15 if name == 'cover' else 0), f'{name} child failed'
        _event('traffic-child-wait', role=name, status=rc)

    def _bridge(self, profile, label):
        path = ROOT / (label + '.json')
        publish(path, profile)
        proc = self._child(XRAY, 'run', '-config', path, name=label)
        return proc, path, hashlib.sha256(path.read_bytes()).hexdigest()

    def attach(self, subscriber):
        """Wrong X25519 reverse key control, then boot the untouched BRIDGEs."""
        profiles = self.composed['bridges']
        dialers = [next(o for o in p['outbounds'] if o['tag'].startswith('rebuild-rp-dial-')) for p in profiles]
        encryptions = [d['settings']['encryption'] for d in dialers]
        assert all(x.startswith('mlkem768x25519plus.native.0rtt.') for x in encryptions)
        assert len(set(encryptions)) == len(profiles)
        if len(profiles) == 2:
            bad = copy.deepcopy(profiles[0])
            next(o for o in bad['outbounds'] if o['tag'] == dialers[0]['tag'])['settings']['encryption'] = encryptions[1]
            wrong, _, _ = self._bridge(bad, 'wrong-key')
            # Keep the carrier, UUID, port and route fixed; change only the key.
            time.sleep(.6)
            assert wrong.poll() is None
            offset = len(self.origins)
            try:
                self.probe(subscriber, 0, 0)
            except OSError:
                pass
            else:
                raise AssertionError('wrong reverse key carried HTTPS')
            assert len(self.origins) == offset and wrong.poll() is None
            wrong.terminate()
            assert wrong.wait(timeout=4) == 0
            _event('wrong-reverse-key', origin_requests=0, rejected=True)
        for index, profile in enumerate(profiles):
            proc, path, digest = self._bridge(profile, f'bridge-{index}')
            self.bridges.append(proc)
            self.profiles.append((path, digest))

    @contextmanager
    def _subscriber(self, user, inbound):
        vless = dict(id=user['id'], encryption='none', **({'flow':'xtls-rprx-vision'} if inbound == 0 else {}))
        conf = ROOT / 'subscriber.json'
        publish(conf, dict(log=dict(loglevel='warning', access='none'),
                    inbounds=[dict(listen='127.0.0.1', port=SOCKS, protocol='socks', settings=dict(udp=False))],
                    outbounds=[dict(protocol='vless', settings=dict(vnext=[dict(address='127.0.0.1',
                                    port=19101 + inbound, users=[vless])]), streamSettings=dict(network='tcp',
                                    security='reality' if inbound == 0 else 'none',
                                    **({'realitySettings':self.composed['client']} if inbound == 0 else {})))]))
        proc = sp.Popen([XRAY, 'run', '-config', conf], stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        def ready():
            assert proc.poll() is None, 'subscriber failed to boot'
            try:
                with socket.create_connection(('127.0.0.1', SOCKS), timeout=.25):
                    return True
            except ConnectionRefusedError:
                return False
        try:
            _wait(ready)
            yield
        finally:
            if proc.poll() is None:
                proc.terminate()
            assert proc.wait(timeout=4) == 0

    def probe(self, user, inbound, target):
        # Fresh SOCKS/VLESS connection and new HTTPS request each time. Numeric
        # destination + independently verified SNI; never consult DNS.
        nonce = '/' + uuid4().hex
        offset = len(self.origins)
        with self._subscriber(user, inbound), socket.create_connection(('127.0.0.1', SOCKS), timeout=2) as conn:
            with conn.makefile('rb') as reader:
                conn.sendall(b'\5\1\0')
                assert reader.read(2) == b'\5\0'
                conn.sendall(b'\5\1\0\1' + socket.inet_aton(self.targets[target]) + ORIGIN.to_bytes(2, 'big'))
                reply = reader.read(10)
                if len(reply) != 10 or reply[:2] != b'\5\0':
                    raise ConnectionError('SOCKS destination not connected')
            with self.trust.wrap_socket(conn, server_hostname=ORIGIN_NAME) as tls:
                tls.sendall(f'GET {nonce} HTTP/1.1\r\nHost: {ORIGIN_NAME}\r\nConnection: close\r\n\r\n'.encode())
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    assert response.status == 200 and response.read(256) == f'{target}:{nonce}'.encode()
        assert self.origins[offset:] == [(target, nonce)], 'wrong origin or duplicate request'

    def stage(self, stage, core, users, inbounds):
        # Worker registration is a readiness prerequisite, not the success
        # signal. Establish work via per-request origin socket ownership + TLS.
        def ready():
            assert core.poll() is None
            assert all(p.poll() is None for p in self.bridges)
            out = sp.run([XRAY, 'api', 'lso', '--server=127.0.0.1:61000', '-t=1'],
                         capture_output=True, timeout=3)
            return out.returncode == 0 and all(f'rebuild-rp-egress-{i}'.encode() in out.stdout
                                               for i in ('44444444', '55555555')[:len(self.targets)])
        _wait(ready)
        for user in users:
            for inbound in inbounds:
                for target in range(len(self.targets)):
                    self.probe(user, inbound, target)
        assert all(p.poll() is None for p in self.bridges)
        assert all(hashlib.sha256(p.read_bytes()).hexdigest() == h for p, h in self.profiles)
        _event('subscriber-https', phase=stage, users=len(users), inbounds=len(inbounds),
               branches=len(self.targets), requests=len(users) * len(inbounds) * len(self.targets),
               status=200, tls_verified=True, bridge_peer_pid_owned=True,
               bridge_bytes_and_generation_retained=True)
