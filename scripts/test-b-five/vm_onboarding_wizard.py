"""One-node clean onboarding through stock authenticated HTTP and the original VM join."""
from contextlib import contextmanager
import hashlib
import http.client
import json
from html.parser import HTMLParser
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import vm_setup_identity as native
from vm_timing import environment, scaled

WIZARD = '/panel/wizard'
SELF_HOST = WIZARD + '/self-host'
SCHEMA = 'c3-test-b-onboarding-wizard/v1'
ROLE, ROLE_IP = 'R1', native.ROLES['R1']
PANEL_IP = native.PORTAL
VLESS_PORT, API_PORT = 8443, 61000
TAG, FLOW = 'vless-in', 'xtls-rprx-vision'
COVER, COVER_SNI = PANEL_IP + ':443', 'cover.testb.invalid'
NODE_NAME = 'Local Xray'
SUB_PATH = r'/api/files/[a-f0-9]{16}'
USER_ID = r'[A-Za-z0-9_.@-]{1,96}'
FORM_FIELDS = {'_csrf', 'installXray', 'hy.port', 'hy.domain', 'xray.port', 'xray.transport', 'xray.fingerprint',
               'xray.flow', 'xray.realityDest', 'xray.realitySni', 'xray.realityShortIds',
               'ssh.ip', 'ssh.port', 'ssh.username', 'ssh.password', 'ssh.privateKey', 'selfHostAction'}
PHASES = ('opening', 'scenario', 'stage', 'awaiting', 'no-consent', 'refused', 'approve', 'f5-running',
          'terminal', 'subscription', 'repeat-setup', 'repeat-form', 'unchanged')
WITNESSES = tuple((ROLE, phase) for phase in ('opening', 'awaiting', 'refused', 'terminal', 'unchanged'))
REFUSAL = 'SETUP_IDENTITY_APPROVAL_REQUIRED'
STEPS = frozenset(('snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config', 'service-start',
                   'agent-install', 'verify', 'finish', 'stage-cards', 'starter-access', 'verify-access', 'complete-onboarding'))


def need(ok, stage):
    if not ok:
        raise RuntimeError('WIZARD_' + stage)


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()


class WizardWire:
    """Same loopback connector, owner and unknown-write latch; no redirects or retry."""
    actions = ('scenario', 'form', 'setup', 'setup', 'setup', 'form')

    def __init__(self, session):
        self.session = session
        self.task = self.member = self.sub_path = self.form_pin = self.setup_pin = None
        self.writes = 0

    def request(self, method, path, *, form=None, approval=None, if_match=None, timeout=None, anonymous=False):
        from vm_panel import _http_request, LO, PORTS
        remaining = self.session.check()
        need(type(path) is str and len(path) <= 180, 'ROUTE')
        base = f'{WIZARD}/progress/{self.task}' if self.task else None
        node = f'{base}/nodes/{self.member}' if self.member else None
        state_get = base is not None and path == base+'/status'
        identity_get = node is not None and path == node+'/identity'
        subscription = self.sub_path is not None and path == self.sub_path+'?format=uri'
        action, body = None, None
        timeout = scaled(8) if timeout is None else timeout
        need(type(timeout) in (float, int) and 0 < timeout <= scaled(45), 'WIRE_BUDGET')
        headers = {'Connection': 'close', 'Sec-Fetch-Site': 'same-origin', 'Origin': f'http://{LO}:{PORTS["panel"]}'}
        if not (anonymous or subscription):
            headers['Cookie'] = self.session._cookie
        headers['Accept'] = 'application/json' if state_get or identity_get else 'text/html'
        if method == 'GET':
            need(form is approval is if_match is None and
                 (path in (WIZARD, SELF_HOST, base) or state_get or identity_get or subscription) and
                 (not anonymous or state_get), 'ROUTE')
            if subscription:
                headers.update({'Accept': 'text/plain', 'User-Agent': 'C3-TestB-Wizard/1'})
        else:
            need(method == 'POST' and not anonymous and (path in (WIZARD+'/scenario', SELF_HOST) or
                 node is not None and path == node+'/setup'), 'ROUTE')
            action = 'scenario' if path.endswith('/scenario') else 'form' if path == SELF_HOST else 'setup'
            ix = self.writes
            need(not self.session._unknown, 'WRITE_UNKNOWN')
            need(ix < len(self.actions) and action == self.actions[ix] and (ix < 4 or self.sub_path), 'REPLAY')
            if action in ('scenario', 'form'):
                need(approval is if_match is None and type(form) is list and len(form) <= len(FORM_FIELDS) and
                     all(type(pair) is tuple and len(pair) == 2 and all(type(s) is str and len(s) <= 8192 for s in pair)
                         for pair in form), 'FORM')
                fields = dict(form)
                expected = scenario_fields(self.session._csrf) if action == 'scenario' else \
                    setup_fields(self.session._csrf, fields.get('ssh.privateKey'))
                need(len(fields) == len(form) and fields == dict(expected) and
                     (action == 'scenario' or bool(fields['ssh.privateKey'])), 'FORM')
                body = urlencode(form).encode('ascii')
                pin = hashlib.sha256(body).digest()
                if ix == 1:
                    self.form_pin = pin
                if ix == 5:
                    need(pin == self.form_pin, 'REPLAY_FORM')
                headers['Content-Type'] = 'application/x-www-form-urlencoded'
            else:
                need(form is None and native.matches(if_match, native.TAG) and
                     (approval is None if ix == 2 else type(approval) is dict and approval.keys() == {'fingerprint'} and
                      native.matches(approval['fingerprint'], r'SHA256:[A-Za-z0-9+/]{43}')), 'APPROVAL')
                headers.update({'Accept': 'application/json', 'Content-Type': 'application/json',
                                'X-CSRF-Token': self.session._csrf, 'If-Match': if_match})
                body = json.dumps({} if approval is None else {'identity': approval}, separators=(',', ':')).encode()
                setup_pin = hashlib.sha256(if_match.encode() + body).digest()
                if ix == 3:
                    self.setup_pin = setup_pin
                if ix == 4:
                    need(setup_pin == self.setup_pin, 'REPLAY_SETUP')
            self.writes += 1  # consume before transport, including explicit replay controls
        try:
            rc, meta, raw = _http_request(method, path, min(remaining, timeout, self.session.check()), headers, body, wizard=True)
            self.session.check()
            if action:
                self.session._unknown |= rc >= 500
            if action == 'form' and ix == 1:
                match = re.fullmatch(f'{WIZARD}/progress/({native.BOOT})', meta.get('location') or '')
                need(rc == 303 and match is not None, 'STAGE_REDIRECT')
                self.task = match[1]
            if state_get and not anonymous and rc == 200:
                view = status_view(raw, self.task, self.member)
                self.member = view['nodes'][0]['id']
                if view['state'] == 'succeeded':
                    sub = subscription_path(view['subscription']['url'])
                    need(self.sub_path in (None, sub), 'SUBSCRIPTION_DRIFT')
                    self.sub_path = sub
            return rc, meta, raw
        except (OSError, http.client.HTTPException, ValueError, TypeError, KeyError, AttributeError, RecursionError, RuntimeError):
            self.session._unknown |= action is not None
            raise RuntimeError('WIZARD_HTTP_REPLY') from None


def scenario_fields(csrf):
    return [('_csrf', csrf), ('scenario', 'self-host')]


def setup_fields(csrf, private_key):
    # Stock successful controls: hidden-by-CSS fields still serialize. The
    # unselected Hysteria checkbox and the unclicked save-cards button do not.
    return [('_csrf', csrf), ('installXray', 'on'), ('hy.port', '443'), ('hy.domain', 'panel.testb.invalid'),
            ('xray.port', '8443'), ('xray.transport', 'tcp'), ('xray.fingerprint', 'chrome'),
            ('xray.flow', FLOW), ('xray.realityDest', COVER), ('xray.realitySni', COVER_SNI),
            ('xray.realityShortIds', ''), ('ssh.ip', ROLE_IP), ('ssh.port', '22'), ('ssh.username', 'root'),
            ('ssh.password', ''), ('ssh.privateKey', private_key), ('selfHostAction', 'setup')]


class StockForm(HTMLParser):
    def __init__(self, raw, path):
        super().__init__(convert_charrefs=True)
        self.path, self.active, self.forms = path, False, 0
        self.fields, self.submitters = {}, []
        self.feed(raw.decode('utf-8'))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'form':
            self.active = attrs.get('action') == self.path and attrs.get('method', '').lower() == 'post'
            self.forms += self.active
        name = attrs.get('name')
        if self.active and name and tag in ('input', 'textarea', 'select', 'button') and 'disabled' not in attrs:
            if tag == 'button' or attrs.get('type') == 'submit':
                self.submitters.append((name, attrs.get('value')))
            else:
                previous = self.fields.setdefault(name, [])
                previous.append(attrs.get('value', ''))

    def handle_endtag(self, tag):
        if tag == 'form':
            self.active = False


def subscription_path(value):
    need(type(value) is str and 0 < len(value) <= 180, 'SUBSCRIPTION_URL')
    u = urlsplit(value)
    need(native.matches(u.path, SUB_PATH) and value == 'https://panel.testb.invalid'+u.path, 'SUBSCRIPTION_URL')
    return u.path


def status_view(raw, task, member=None):
    view = json.loads(raw)
    states = ('awaiting', 'running', 'succeeded', 'failed', 'unknown')
    need(type(view) is dict and {'taskId', 'state', 'nodes', 'progress'} <= view.keys() <=
         {'taskId', 'state', 'nodes', 'progress', 'subscription', 'finishRetryAllowed'} and view['taskId'] == task and
         view['state'] in states and type(view['nodes']) is list and len(view['nodes']) == 1, 'STATUS')
    node = view['nodes'][0]
    need(type(node) is dict and {'id', 'name', 'type', 'state'} <= node.keys() <= {'id', 'name', 'type', 'state', 'code'} and
         native.hexd(node['id'], 24) and member in (None, node['id']) and node['name'] == NODE_NAME and
         node['type'] == 'xray' and node['state'] in states and
         ('code' not in node or native.matches(node['code'], r'(?:SETUP_IDENTITY|REBUILD|WIZARD)_[A-Z0-9_]{1,64}')), 'STATUS_NODE')
    progress = view['progress']
    need(type(progress) is dict and progress.get('operationId') == task and progress.get('kind') == 'onboarding-wizard' and
         progress.get('status') == ('running' if view['state'] == 'awaiting' else view['state']), 'STATUS_PROGRESS')
    current, events = progress.get('current'), progress.get('events')
    need(type(current) is dict and type(events) is list and 1 <= len(events) <= 16, 'STATUS_EVENTS')
    for row in [current, *events]:
        need(type(row) is dict and type(row.get('step')) is str and row['step'] in STEPS and
             type(row.get('index')) is int and type(row.get('count')) is int and
             1 <= row['index'] <= row['count'] <= 16, 'STATUS_STEP')
    need(events[-1]['step'] == current['step'], 'STATUS_CURRENT')
    if view['state'] == 'succeeded':
        sub = view.get('subscription')
        need(node['state'] == 'succeeded' and type(sub) is dict and sub.keys() == {'userId', 'url'} and
             native.matches(sub['userId'], USER_ID), 'SUBSCRIPTION_RESULT')
        subscription_path(sub['url'])
    else:
        need('subscription' not in view, 'EARLY_SUBSCRIPTION')
    return view


def outcome_hold(row):
    node = row['nodes'][0]
    if row['state'] not in ('failed', 'unknown') and node['state'] != 'unknown':
        return None
    states = {'awaiting': 'A', 'running': 'R', 'succeeded': 'S', 'failed': 'F', 'unknown': 'U'}
    codes = {None: 'NONE', 'WIZARD_SETUP_OUTCOME_UNKNOWN': 'SETUP',
             'WIZARD_SETUP_XRAY_UNVERIFIED': 'HEALTH', 'WIZARD_SETUP_XRAY_OFFLINE': 'OFFLINE',
             'SETUP_IDENTITY_OUTCOME_UNKNOWN': 'IDENTITY', 'SETUP_IDENTITY_FENCE_LOST': 'FENCE'}
    step = row['progress']['current']['step']
    step = step.replace('-', '_').upper() if step in STEPS else 'OTHER'
    retry = '_RETRY' if row.get('finishRetryAllowed') is True else ''
    return f"OUTCOME_{states[row['state']]}_{states[node['state']]}_{step}_{codes.get(node.get('code'), 'OTHER')}{retry}"


def parse_subscription(raw):
    need(0 < len(raw) < 4096, 'SUBSCRIPTION_BODY')
    lines = raw.decode('ascii').splitlines()
    need(len(lines) == 1, 'SUBSCRIPTION_ROSTER')
    u = urlsplit(lines[0])
    q = parse_qs(u.query, keep_blank_values=True, strict_parsing=True)
    need(u.scheme == 'vless' and u.hostname == ROLE_IP and u.port == VLESS_PORT and u.password is None and
         native.matches(u.username, native.BOOT) and not u.path and
         q.keys() <= {'type', 'security', 'flow', 'sni', 'fp', 'pbk', 'sid', 'spx', 'encryption'} and
         all(len(v) == 1 for v in q.values()) and q.get('spx', ['/']) == ['/'] and
         q.get('type') == ['tcp'] and q.get('security') == ['reality'] and
         q.get('flow') == [FLOW] and q.get('sni') == [COVER_SNI] and q.get('fp') == ['chrome'] and
         q.get('encryption', ['none']) == ['none'] and native.matches(q.get('pbk', [None])[0], r'[A-Za-z0-9_-]{43}') and
         native.hexd(q.get('sid', [None])[0], 16), 'SUBSCRIPTION_VLESS')
    return u.username, q['pbk'][0], q['sid'][0]


def client_config(account, socks_port):
    uid, public_key, short_id = account
    return {'log': {'loglevel': 'none'}, 'inbounds': [{'listen': '127.0.0.1', 'port': socks_port,
              'protocol': 'socks', 'settings': {'auth': 'noauth', 'udp': False}}], 'outbounds': [{
              'protocol': 'vless', 'settings': {'vnext': [{'address': ROLE_IP, 'port': VLESS_PORT,
              'users': [{'id': uid, 'encryption': 'none', 'flow': FLOW}]}]}, 'streamSettings': {
              'network': 'tcp', 'security': 'reality', 'realitySettings': {'serverName': COVER_SNI,
              'fingerprint': 'chrome', 'publicKey': public_key, 'shortId': short_id, 'spiderX': '/'}}}]}


def client_argv(binary):
    # Xray 26.11.9 checks the config suffix even with -format json; stdin:
    # is its supported in-memory input and leaves subscription data off disk.
    return [binary, 'run', '-format', 'json', '-config', 'stdin:']


def https_probe(account, run_dir, verify):
    """One native REALITY client and one cert-verified fixture HTTPS payload, no DNS.

    The P fixture serves the REALITY cover and HTTPS origin on separate
    addresses. The origin is only reachable through the isolated TEST fabric.
    """
    from vm_guest import ENV, WIZARD_ORIGIN, cmd, digest, net, network_ok
    deadline = time.monotonic() + min(verify(), scaled(28))
    pid_binary = '/usr/local/bin/xray'
    manifest = json.loads((run_dir/'manifest.json').read_bytes())
    need(manifest['role'] == 'P' and digest(Path(pid_binary)) == manifest['files']['bin'][1], 'CLIENT_PIN')
    network_ok('P', manifest['mac'], *net(), wizard_origin=True)

    def remaining():
        left = min(verify(), deadline-time.monotonic())
        need(left > 0, 'CLIENT_DEADLINE')
        return left

    def recv(sock, count):
        body = b''
        while len(body) < count:
            sock.settimeout(remaining())
            data = sock.recv(count-len(body))
            need(data, 'CLIENT_EOF')
            body += data
        return body

    with tempfile.TemporaryDirectory(prefix='wizard-probe-', dir=run_dir) as tmp:
        cert, key = Path(tmp)/'cert.pem', Path(tmp)/'key.pem'
        cmd('/usr/bin/openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc',
            '-days', '1', '-subj', '/CN='+COVER_SNI, '-addext', 'subjectAltName=DNS:'+COVER_SNI,
            '-keyout', str(key), '-out', str(cert), timeout=4)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        server_tls.load_cert_chain(cert, key)
        server_tls.set_alpn_protocols(['h2', 'http/1.1'])
        client_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_tls.minimum_version = ssl.TLSVersion.TLSv1_3
        pem = cert.read_text()
        client_tls.load_verify_locations(cadata=pem)
        client_tls.set_alpn_protocols(['http/1.1'])
        challenge = secrets.token_hex(16).encode()
        req = b'GET /onboarding/'+challenge+b' HTTP/1.1\r\nHost: '+COVER_SNI.encode()+b'\r\nConnection: close\r\n\r\n'
        reply = b'HTTP/1.1 200 OK\r\nContent-Length: 32\r\nConnection: close\r\n\r\n'+challenge
        accepted = threading.Event()
        # Cover and forwarded TLS may overlap. At most four accepted peers,
        # all from R1, each in the original bounded client window.
        class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
            def verify_request(self, _sock, address):
                self.admitted += 1
                return self.admitted <= 4 and address[0] == ROLE_IP

        class Cover(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(min(scaled(5), max(.01, deadline-time.monotonic())))
                    with server_tls.wrap_socket(self.request, server_side=True):
                        pass  # The cover has no application endpoint.
                except (OSError, ValueError):
                    pass

        class Origin(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(min(scaled(5), max(.01, deadline-time.monotonic())))
                    with server_tls.wrap_socket(self.request, server_side=True) as conn:
                        if conn.selected_alpn_protocol() != 'http/1.1':
                            return
                        raw = conn.makefile('rb')
                        with raw:
                            if raw.read(len(req)) != req or accepted.is_set():
                                return
                            conn.sendall(reply)
                            accepted.set()
                except (OSError, ValueError):
                    pass  # local bounded cover connection; never export handshake bytes/errors

        @contextmanager
        def serve(address, handler):
            with Server((address, 443), handler) as service:
                service.admitted = 0
                th = threading.Thread(target=service.serve_forever, kwargs={'poll_interval': .05})
                th.start()
                try:
                    yield
                finally:
                    service.shutdown()
                    th.join(timeout=scaled(2))
                    need(not th.is_alive(), 'ORIGIN_WAIT')

        phase = 'ORIGIN_LISTEN'
        try:
            with serve(PANEL_IP, Cover), serve(WIZARD_ORIGIN, Origin):
                with socket.socket() as hold:
                    hold.bind(('127.0.0.1', 0))
                    socks_port = hold.getsockname()[1]
                data = json.dumps(client_config(account, socks_port)).encode()
                need(0 < len(data) <= 4096, 'CLIENT_CONFIG')
                child = subprocess.Popen(client_argv(pid_binary), env=ENV, stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    phase = 'CLIENT_CONFIG'
                    with child.stdin as pipe:
                        need(pipe.write(data) == len(data), 'CLIENT_CONFIG')
                    # Inspect the owned loopback listener before dialing once.
                    wait = time.monotonic() + min(remaining(), scaled(5))
                    while True:
                        need(child.poll() is None, 'CLIENT_BOOT_EXIT')
                        need(time.monotonic() < wait, 'CLIENT_LISTEN_TIMEOUT')
                        try:
                            listener(child.pid, socks_port)
                        except (FileNotFoundError, RuntimeError):
                            time.sleep(min(.05, remaining()))
                        else:
                            break
                    phase = 'CLIENT_SOCKS'
                    with socket.create_connection(('127.0.0.1', socks_port), timeout=remaining()) as sock:
                        sock.sendall(b'\x05\x01\x00')
                        need(recv(sock, 2) == b'\x05\x00', 'CLIENT_SOCKS')
                        phase = 'CLIENT_CONNECT'
                        sock.sendall(b'\x05\x01\x00\x01'+socket.inet_aton(WIZARD_ORIGIN)+(443).to_bytes(2, 'big'))
                        head = recv(sock, 4)
                        need(head[:3] == b'\x05\x00\x00' and head[3] in (1, 4), 'CLIENT_CONNECT')
                        recv(sock, (4 if head[3] == 1 else 16)+2)
                        phase = 'CLIENT_TLS'
                        sock.settimeout(remaining())
                        with client_tls.wrap_socket(sock, server_hostname=COVER_SNI) as conn:
                            tls = conn.version()
                            need(tls == 'TLSv1.3' and conn.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(pem) and
                                 conn.selected_alpn_protocol() == 'http/1.1', 'CLIENT_TLS')
                            phase = 'CLIENT_HTTPS'
                            conn.settimeout(remaining())
                            conn.sendall(req)
                            need(recv(conn, len(reply)) == reply and accepted.wait(min(.2, remaining())), 'CLIENT_HTTPS')
                finally:
                    if child.poll() is None:
                        child.terminate()
                    try:
                        rc = child.wait(timeout=scaled(2))
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait(timeout=scaled(2))
                        raise RuntimeError('WIZARD_CLIENT_CLEANUP') from None
                need(rc in (0, -15), 'CLIENT_EXIT')
        except TimeoutError:
            raise RuntimeError('WIZARD_'+phase+'_TIMEOUT') from None
        except ssl.SSLCertVerificationError:
            raise RuntimeError('WIZARD_CLIENT_TLS_VERIFY') from None
        except OSError:
            raise RuntimeError('WIZARD_'+phase+'_IO') from None
    network_ok('P', manifest['mac'], *net(), wizard_origin=True)
    return {'peer': ROLE, 'tls': tls, 'http': 200, 'clientWait': rc}


# Read-only external driver on the exact replica, not the panel's query/cache.
# Keep the returned private leaves in P only and project/digest before framing.
READ_MAJORITY = native.READ_MAJORITY.split('        const projection =', 1)[0] + r'''
        const read = (col, fields) => db.collection(col).find({}, {...opts, limit: 2,
            projection: Object.fromEntries(fields.split(' ').map(k => [k,1]))}).toArray();
        const [admins, settings, cards, groups, users] = await Promise.all([
            read('admins', '_id username lastLogin twoFactor.enabled'),
            read('settings', '_id deployment'),
            read('hynodes', '_id name ip type port active cascadeRole status agentStatus agentVersion groups machineId sshHostKeySha256 setupIdentityTrustSource ssh.port ssh.username xray.realityPublicKey xray.realityShortIds'),
            read('servergroups', '_id name active'),
            read('hyusers', '_id userId username enabled groups nodes xrayUuid subscriptionToken')]);
        for (const col of ['cascadelinks','c3_rebuild_locks','c3_rebuild_membership_operations','c3_rebuild_main_recovery',
            'c3_rebuild_applied_profile_snapshots','c3_rebuild_l2tp_relay_grants','relayl2tpstates','l2tpusers']) {
            if (await db.collection(col).findOne({}, {...opts, projection: {_id: 1}})) throw Error();
        }
        await check();
        process.stdout.write(JSON.stringify({admins, settings, cards, groups, users}));
    } finally { await client.close(); }
})().catch(() => { process.exitCode = 1; });
'''


def majority_reader(runtime, app, env, uid, *, uri, db, replica, verify):
    member = '127.0.0.1:27157'
    need(native.matches(db, r'c3_testb_[a-f0-9]{24}') and native.hexd(replica, 24) and callable(verify) and
         uri == f'mongodb://{member}/{db}?replicaSet=testb_{db[-24:]}&w=majority', 'MONGO_BINDING')
    data = json.dumps(dict(uri=uri, name=db, replica=replica, member=member)).encode()

    def read(timeout):
        verify()
        proc = subprocess.run([runtime/'bin/node', '-e', READ_MAJORITY], cwd=app, env={**env, **environment()},
                              user=uid, group=uid, extra_groups=() if uid is not None else None,
                              input=data, capture_output=True, timeout=timeout, umask=0o077)
        verify()
        need(proc.returncode == 0 and not proc.stderr and 0 < len(proc.stdout) < 16384, 'MONGO_READ')
        return json.loads(proc.stdout)
    return read


def principal_and_deployment(state):
    need(type(state) is dict and state.keys() == {'admins', 'settings', 'cards', 'groups', 'users'} and
         all(type(v) is list for v in state.values()) and len(state['admins']) == 1 and len(state['settings']) <= 1,
         'MONGO_CENSUS')
    admin = state['admins'][0]
    settings = state['settings'][0] if state['settings'] else {'_id': 'settings'}
    need(native.hexd(admin['_id'], 24) and admin['username'] == 'testb-admin' and
         type(admin.get('lastLogin')) is str and admin.get('twoFactor', {}).get('enabled') is not True and
         settings['_id'] == 'settings', 'OPERATOR')
    return admin, settings.get('deployment', {})


def staged_card(state, member):
    need(not state['groups'] and not state['users'] and len(state['cards']) == 1, 'STAGED_CENSUS')
    card = state['cards'][0]
    check_card(card, member, False)
    native.check_unbound_card(card)
    return card


def check_card(card, member, active):
    expected = {'_id': member, 'name': NODE_NAME, 'ip': ROLE_IP, 'type': 'xray', 'port': VLESS_PORT,
                'active': active, 'cascadeRole': 'standalone', 'ssh': {'port': 22, 'username': 'root'}}
    need(all(card.get(k) == v for k, v in expected.items()) and card['active'] is active, 'MONGO_CARD')


def settled(state, actor, task, member, subscription, account, pin):
    admin, deployment = principal_and_deployment(state)
    store = deployment.get('setupTask', {})
    need(admin == actor and deployment.get('completed') is True and deployment.get('profile') == 'self-host' and
         type(deployment.get('completedAt')) is str and store.get('id') == task and store.get('phase') == 'succeeded' and
         store.get('subscription') == subscription and native.hexd(store.get('owner'), 64) and
         [(r.get('id'), r.get('state')) for r in store.get('nodes', [])] == [(member, 'succeeded')], 'MONGO_SETTLED')
    need(all(len(state[k]) == 1 for k in ('cards', 'groups', 'users')), 'MONGO_SETTLED_CENSUS')
    card, group, user = (state[k][0] for k in ('cards', 'groups', 'users'))
    check_card(card, member, True)
    need(native.hexd(group['_id'], 24) and native.hexd(user['_id'], 24) and group['active'] is True and
         group['name'] == 'Celerity Primary Access' and user['enabled'] is True and user['nodes'] == [] and
         user['userId'] == 'admin' and user['username'] == 'Administrator' and
         card['groups'] == user['groups'] == [group['_id']] and user['userId'] == subscription['userId'] and
         user['xrayUuid'] == account[0] and card['xray']['realityPublicKey'] == account[1] and
         card['xray']['realityShortIds'] == ['', account[2]] and
         subscription_path(subscription['url']) == '/api/files/'+user['subscriptionToken'], 'MONGO_STARTER')
    need(card['sshHostKeySha256'] == pin['keySha256'] and card['machineId'] == pin['machineId'] and
         card['setupIdentityTrustSource'] == 'fingerprint' and card['status'] == card['agentStatus'] == 'online' and
         card['agentVersion'] == '1.5.1', 'MONGO_PINNED')
    return {'actorId': admin['_id'], 'groupId': group['_id'], 'userObjectId': user['_id'], 'cardId': member,
            'accountSha256': sha([user['userId'], account[0], FLOW])}


def listener(pid, port):
    # Exact fixed guest TCP port; require every listening inode at that port to
    # be owned by the enrolled service PID, not just a successful RPC reply.
    proc = Path('/proc')/str(pid)
    owned = {f.readlink().as_posix() for f in (proc/'fd').iterdir() if f.is_symlink()}
    rows = [row.split() for family in ('tcp', 'tcp6') for row in (proc/'net'/family).read_text().splitlines()[1:]]
    sockets = {row[9] for row in rows if row[3] == '0A' and int(row[1].split(':')[1], 16) == port}
    need(bool(sockets) and all(f'socket:[{inode}]' in owned for inode in sockets), 'NATIVE_LISTENER')
    return sockets


def account_roster(cmd):
    def rpc(verb):
        raw = cmd('/usr/local/bin/xray', 'api', verb, f'--server=127.0.0.1:{API_PORT}', '-t=2', '-tag='+TAG, timeout=3)
        need(len(raw) < 4096, 'NATIVE_ACCOUNT_SIZE')
        return json.loads(raw)
    need(rpc('inboundusercount') == {'count': 1}, 'NATIVE_ACCOUNT_COUNT')
    row, = rpc('inbounduser')['users']
    account = row['account']
    need(account['_TypedMessage_'] == 'xray.proxy.vless.Account' and native.matches(account['id'], native.BOOT) and
         native.matches(row['email'], USER_ID) and account['flow'] == FLOW and row.get('level', 0) == 0 and
         rpc('inboundusercount') == {'count': 1}, 'NATIVE_ACCOUNT')
    return sha([row['email'], account['id'], FLOW])


def file_generation(st):
    return f'{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_ctime_ns}'


def main_account(path):
    # All bytes stay in the guest. Bind the digest and account to the same
    # opened inode, and detect replacement even when the new bytes are equal.
    limit = 128 * 1024
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        st = os.fstat(file.fileno())
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size < limit, 'MAIN_FILE')
        raw = file.read(limit)
        current = file_generation(st)
        if not (len(raw) == st.st_size and current == file_generation(os.fstat(file.fileno())) ==
                file_generation(path.lstat())):
            return None
    inbound, = (i for i in json.loads(raw)['inbounds'] if i.get('tag') == TAG)
    need(inbound['protocol'] == 'vless', 'MAIN_INBOUND')
    clients = inbound['settings']['clients']
    need(type(clients) is list, 'MAIN_CLIENTS')
    account = None
    if len(clients) == 1:
        row = clients[0]
        if (native.matches(row.get('email'), USER_ID) and native.matches(row.get('id'), native.BOOT) and
                row.get('flow') == FLOW and row.get('level', 0) == 0):
            account = sha([row['email'], row['id'], FLOW])
    return {'mainSha256': hashlib.sha256(raw).hexdigest(), 'accountSha256': account, 'generation': current}


def wait_main_account(path, account, seconds):
    end = time.monotonic() + seconds
    while True:
        persisted = main_account(path)
        if persisted is not None and persisted['accountSha256'] == account:
            return persisted
        remaining = end - time.monotonic()
        need(remaining > 0, 'MAIN_ACCOUNT_TIMEOUT')
        time.sleep(min(.1, remaining))


def guest_snapshot(manifest, phase):
    from vm_guest import cmd
    need(manifest['role'] == ROLE, 'NATIVE_ROLE')
    row = native.guest_snapshot(manifest)
    account = persisted = None
    if phase in ('terminal', 'unchanged'):
        pid = row['xray']['pid']
        def epoch():
            return (Path('/proc')/str(pid)/'stat').read_text().rsplit(')', 1)[1].split()[19]
        start = epoch()
        before = [listener(pid, port) for port in (API_PORT, VLESS_PORT)]
        account = account_roster(cmd)
        # The agent ACKs the in-memory update before its debounced MAIN flush.
        # Take the terminal/replay baseline only after the full account lands
        # on disk. The closing witness must observe immediately, not wait.
        path = Path(native.MAIN)
        persisted = wait_main_account(path, account, scaled(3) if phase == 'terminal' else 0)
        if persisted['mainSha256'] != row['mainSha256'] and phase == 'terminal':
            reread = native.guest_snapshot(manifest)
            need(reread == {**row, 'mainSha256': persisted['mainSha256']}, 'MAIN_BASELINE_DRIFT')
            row = reread
        need(persisted.pop('mainSha256') == row['mainSha256'] and persisted['generation'] ==
             file_generation(path.lstat()), 'MAIN_BASELINE_DRIFT')
        need([listener(pid, port) for port in (API_PORT, VLESS_PORT)] == before and epoch() == start,
             'NATIVE_GENERATION')
    return {'native': row, 'accountSha256': account, 'persisted': persisted}


def validate_snapshot(row, role, boot):
    need(role == ROLE and type(row) is dict and row.keys() == {'native', 'accountSha256', 'persisted'} and
         (row['accountSha256'] is None or native.hexd(row['accountSha256'], 64)), 'WITNESS_DTO')
    persisted = row['persisted']
    need((row['accountSha256'] is None and persisted is None) or
         (row['accountSha256'] is not None and type(persisted) is dict and
          persisted.keys() == {'accountSha256', 'generation'} and persisted['accountSha256'] == row['accountSha256'] and
          native.matches(persisted['generation'], r'[0-9]{1,20}(?::[0-9]{1,20}){3}')), 'WITNESS_DTO')
    native.validate_snapshot(row['native'], role, boot)


def check_event(row, seq, nonce):
    fields = {'nonce', 'seq', 'sha256', 'kind', 'phase'} | ({'operationId'} if seq > 2 else set())
    need(row.keys() == fields and row['nonce'] == nonce and
         type(seq) is int and 1 <= seq <= len(PHASES) and row['seq'] == seq and
         row['kind'] == 'onboarding-wizard' and row['phase'] == PHASES[seq-1] and
         (seq <= 2 or native.matches(row['operationId'], native.BOOT)) and native.hexd(row['sha256'], 64), 'EVENT')


def check_projection(case):
    need(type(case) is dict and case.keys() == {'schema', 'taskId', 'majority', 'http', 'midRun', 'dataPlane'} and
         case['schema'] == SCHEMA and native.matches(case['taskId'], native.BOOT), 'CASE_DTO')
    db, http, mid = (case[k] for k in ('majority', 'http', 'midRun'))
    need(type(db) is dict and db.keys() == {'actorId', 'groupId', 'userObjectId', 'cardId', 'accountSha256'} and
         all(native.hexd(db[k], 24) for k in ('actorId', 'groupId', 'userObjectId', 'cardId')) and
         native.hexd(db['accountSha256'], 64), 'CASE_DB')
    need(type(http) is dict and http.keys() == {'noConsent', 'anonymous', 'start', 'setupReplay', 'formReplay', 'subscription'} and
         http['noConsent'] in (409, 202) and http['anonymous'] in (302, 401, 403, 404) and http['start'] == 202 and
         http['setupReplay'] == 409 and http['formReplay'] in (302, 303) and http['subscription'] == 200,
         'CASE_HTTP')
    need(type(mid) is dict and mid.keys() == {'shell', 'status', 'step', 'state', 'nodeState'} and
         mid['shell'] == mid['status'] == 200 and
         mid['state'] == mid['nodeState'] == 'running' and isinstance(mid['step'], str) and mid['step'] in STEPS,
         'CASE_F5')
    data = case['dataPlane']
    need(type(data) is dict and data.keys() == {'peer', 'tls', 'http', 'clientWait'} and data['peer'] == ROLE and
         data['tls'] == 'TLSv1.3' and data['http'] == 200 and type(data['clientWait']) is int and
         data['clientWait'] in (0, -15), 'CASE_DATA_PLANE')


def check_case(case, witnesses, runtime, events, *, nonce, after, before):
    check_projection(case)
    need(len(witnesses) == len(WITNESSES) and len(events) == len(PHASES), 'RECEIPT_ROSTER')
    times, opened = {}, after
    for seq, row in enumerate(events, 1):
        visible = {k: v for k, v in row.items() if k != 'atNs'}
        check_event(visible, seq, nonce)
        need((seq <= 2 or visible['operationId'] == case['taskId']) and
             visible['sha256'] == sha({k: v for k, v in visible.items() if k in ('kind', 'phase', 'operationId')}) and
             type(row['atNs']) is int and after < row['atNs'] < before, 'EVENT_JOIN')
        times[row['phase']] = after = row['atNs']
    snapshots = {}
    for row, (role, phase) in zip(witnesses, WITNESSES):
        need(row.keys() == {'role', 'phase', 'atNs', 'snapshot'} and (row['role'], row['phase']) == (role, phase), 'WITNESS_ORDER')
        i = PHASES.index(phase)
        need(type(row['atNs']) is int and (times[PHASES[i-1]] if i else opened) < row['atNs'] < times[phase], 'WITNESS_TIME')
        snap = row['snapshot']
        validate_snapshot(snap, role, runtime[role]['boot'])
        snapshots[phase] = snap
    initial, final = snapshots['opening'], snapshots['terminal']
    need(initial == snapshots['awaiting'] == snapshots['refused'] and initial['accountSha256'] is None, 'ZERO_SSH')
    native.check_transition(ROLE, 'tofu-before', initial['native'], initial['native'])
    native.check_transition(ROLE, 'expected', final['native'], initial['native'])
    need(final == snapshots['unchanged'] and final['accountSha256'] == case['majority']['accountSha256'], 'REPLAY_NATIVE_JOIN')


def run(session, context):
    from vm_guest import RUN
    end = time.monotonic() + scaled(430)
    read = session.bind_observer(majority_reader)
    request = session.wizard_request
    http = {}
    task = None

    def left(cap, *, full=False):
        remaining = min(session.check(), end-time.monotonic())
        need(remaining >= scaled(cap) if full else remaining > 0, 'BUDGET')
        return min(remaining, scaled(cap))

    def record(phase):
        context.record({'kind': 'onboarding-wizard', 'phase': phase, **({'operationId': task} if task else {})})

    def witness(phase):
        return context._rpc('setup-witness', {'role': ROLE, 'phase': phase}, left(8))

    def get_form(path, action):
        code, meta, raw = request('GET', path, timeout=left(8))
        need(code == 200 and no_store(meta), 'FORM_PAGE')
        result = StockForm(raw, action)
        need(result.forms == 1 and result.fields.get('_csrf') == [session._csrf], 'FORM_CSRF')
        return result

    def status(timeout=None):
        code, meta, raw = request('GET', base+'/status', timeout=left(8) if timeout is None else timeout)
        need(code == 200 and no_store(meta) and content_type(meta, 'application/json'), 'STATUS_HTTP')
        return status_view(raw, task, member)

    def progress_shell():
        code, meta, raw = request('GET', base, timeout=left(8))
        need(code == 200 and no_store(meta) and content_type(meta, 'text/html') and
             b'id="wizard-setup"' in raw and f'data-task-id="{task}"'.encode() in raw and
             b'/js/wizard-setup.js' in raw and b'/api/files/' not in raw and b'vless://' not in raw, 'PROGRESS_SHELL')
        return code

    def identity():
        code, meta, raw = request('GET', node+'/identity', timeout=left(8))
        need(code == 200 and no_store(meta) and content_type(meta, 'application/json'), 'IDENTITY_HTTP')
        result = json.loads(raw)
        need(type(result) is dict and native.matches(result.get('cardTag'), native.TAG) and
             result == {'endpoint': {'host': ROLE_IP, 'port': 22, 'username': 'root'}, 'status': 'unbound',
                        'cardTag': result['cardTag']}, 'IDENTITY')
        return result['cardTag']

    def poll(accept, cap):
        until = time.monotonic() + left(cap)
        while (remaining := until-time.monotonic()) > 0:
            row = status(min(remaining, left(8)))
            reason = outcome_hold(row)
            if reason:
                need(False, reason)
            if accept(row):
                return row
            time.sleep(min(scaled(.4), max(0, until-time.monotonic())))
        raise RuntimeError('WIZARD_STATUS_TIMEOUT')

    opening = read(left(15))
    actor, deployment = principal_and_deployment(opening)
    need(deployment.get('completed') is not True and 'setupTask' not in deployment and
         not opening['users'] and not opening['groups'] and not opening['cards'], 'NOT_CLEAN')
    initial = witness('opening')
    native.check_transition(ROLE, 'tofu-before', initial['native'], initial['native'])
    need(initial['accountSha256'] is None, 'NATIVE_OPENING')
    record('opening')
    scenario = get_form(WIZARD, WIZARD+'/scenario')
    need(scenario.fields.get('scenario', []).count('self-host') == 1, 'SCENARIO_FORM')
    code, meta, _ = request('POST', WIZARD+'/scenario', form=scenario_fields(session._csrf), timeout=left(12))
    need(code == 303 and meta.get('location') == SELF_HOST, 'SCENARIO_REDIRECT')
    record('scenario')
    stock = get_form(SELF_HOST, SELF_HOST)
    need(set(stock.fields) == (FORM_FIELDS-{'selfHostAction'}) | {'installHysteria'} and
         all(len(v) == 1 for v in stock.fields.values()) and
         [value for name, value in stock.submitters if name == 'selfHostAction'] == ['setup', 'save-cards'], 'STOCK_FORM')
    form = setup_fields(session._csrf, (RUN/'client').read_text())
    code, meta, _ = request('POST', SELF_HOST, form=form, timeout=left(25))
    base = meta.get('location')
    match = re.fullmatch(f'{WIZARD}/progress/({native.BOOT})', base or '')
    need(code == 303 and match is not None, 'STAGE_REDIRECT')
    task = match[1]
    record('stage')

    member = None
    awaiting = status()
    member = awaiting['nodes'][0]['id']
    node = f'{base}/nodes/{member}'
    need(awaiting['state'] == awaiting['nodes'][0]['state'] == 'awaiting', 'AWAITING')
    for path in (WIZARD, SELF_HOST):
        code, meta, _ = request('GET', path, timeout=left(8))
        need(code == 303 and meta.get('location') == base, 'READ_ONLY_REENTRY')
    progress_shell()
    staged = read(left(15))
    admin, deployment = principal_and_deployment(staged)
    task_row = deployment.get('setupTask', {})
    need(admin == actor and deployment.get('completed') is not True and task_row.get('id') == task and
         task_row.get('phase') == 'ready' and native.hexd(task_row.get('owner'), 64) and
         [(r.get('id'), r.get('state')) for r in task_row.get('nodes', [])] == [(member, 'awaiting')], 'STAGED_MAJORITY')
    card = staged_card(staged, member)
    tag = identity()
    need(witness('awaiting') == initial, 'STAGE_SSH')
    record('awaiting')

    record('no-consent')
    code, meta, raw = request('POST', node+'/setup', if_match=tag, timeout=left(30))
    http['noConsent'] = code
    need(code in (409, 202) and no_store(meta) and content_type(meta, 'application/json'), 'NO_CONSENT_HTTP')
    reply = json.loads(raw)
    if code == 409:
        need(reply.get('code') == REFUSAL and 'subscription' not in reply, 'NO_CONSENT_CODE')
        refused = status()
    else:
        need(reply == {'taskId': task}, 'NO_CONSENT_ACK')
        refused = poll(lambda row: row['state'] == 'awaiting' and row['nodes'][0].get('code') == REFUSAL, 30)
    need(refused['state'] == 'awaiting' and refused['nodes'][0]['state'] in ('awaiting', 'failed') and
         refused['nodes'][0].get('code') in (None, REFUSAL), 'NO_CONSENT_STATE')
    need(identity() == tag and staged_card(read(left(15)), member) == card and witness('refused') == initial,
         'NO_CONSENT_EFFECT')
    record('refused')

    approval = {'fingerprint': native.fingerprint(initial['native']['keySha256'])}
    left(240, full=True)
    record('approve')
    code, meta, raw = request('POST', node+'/setup', if_match=tag, approval=approval, timeout=left(40))
    http['start'] = code
    need(code == 202 and no_store(meta) and content_type(meta, 'application/json') and json.loads(raw) == {'taskId': task},
         'START_ACK')
    # Reload semantics on the real panel: shell GET followed by status GET on
    # the exact accepted task while the real executor is active. No browser claim.
    shell = progress_shell()
    running = status()
    need(running['state'] == running['nodes'][0]['state'] == 'running', 'F5_NOT_RUNNING')
    mid = {'shell': shell, 'status': 200, 'step': running['progress']['current']['step'],
           'state': running['state'], 'nodeState': running['nodes'][0]['state']}
    record('f5-running')
    final = poll(lambda row: row['state'] == 'succeeded', 190)
    sub = final['subscription']
    installed = witness('terminal')
    native.check_transition(ROLE, 'expected', installed['native'], initial['native'])
    record('terminal')

    code, meta, raw = request('GET', base+'/status', anonymous=True, timeout=left(8))
    http['anonymous'] = code
    need(code in (302, 401, 403, 404) and (code != 302 or meta.get('location') == '/panel/login') and
         b'/api/files/' not in raw and b'vless://' not in raw and b'"subscription"' not in raw, 'OWNER_ONLY')
    code, meta, raw = request('GET', subscription_path(sub['url'])+'?format=uri', timeout=left(8))
    http['subscription'] = code
    need(code == 200 and content_type(meta, 'text/plain'), 'SUBSCRIPTION_HTTP')
    account = parse_subscription(raw)
    data_plane = https_probe(account, RUN, lambda: left(30))
    before = read(left(15))
    db = settled(before, actor, task, member, sub, account, installed['native'])
    need(before['settings'][0]['deployment']['setupTask']['owner'] == task_row['owner'] and
         db['accountSha256'] == installed['accountSha256'], 'ACCOUNT_JOIN')
    record('subscription')

    record('repeat-setup')
    code, meta, raw = request('POST', node+'/setup', if_match=tag, approval=approval, timeout=left(20))
    http['setupReplay'] = code
    need(code == 409 and no_store(meta) and json.loads(raw).get('code') == 'WIZARD_SETUP_BUSY', 'REPLAY_SETUP')
    record('repeat-form')
    code, meta, _ = request('POST', SELF_HOST, form=form, timeout=left(20))
    http['formReplay'] = code
    need(code in (302, 303) and meta.get('location') == '/panel', 'REPLAY_FORM')
    progress_shell()
    closing = status()
    need(closing['state'] == 'succeeded' and closing['subscription'] == sub, 'REPLAY_STATUS')
    need(read(left(15)) == before, 'REPLAY_MAJORITY')
    need(witness('unchanged') == installed, 'REPLAY_NATIVE')
    record('unchanged')
    result = {'schema': SCHEMA, 'taskId': task, 'majority': db, 'http': http, 'midRun': mid, 'dataPlane': data_plane}
    check_projection(result)
    return result


def content_type(meta, expected):
    return (meta.get('content-type') or '').partition(';')[0].strip().lower() == expected


def no_store(meta):
    return 'no-store' in [part.strip().lower() for part in (meta.get('cache-control') or '').split(',')]
