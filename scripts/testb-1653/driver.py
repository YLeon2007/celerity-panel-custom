"""Finite TEST B driver. Import into the approved guarded TEST B runner.

The caller binds the transport and independent observers. No live CLI or
implicit host, credentials, inventory discovery, recovery or restore.
"""

import ast
import base64
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
import fcntl
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import stat
import time
from types import SimpleNamespace
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit
import uuid

BASE = '/api/cascade'
REBUILD = BASE + '/rebuild'
CARD = '/panel/nodes/'
LOCK, PREVIEW, DEPLOY = REBUILD + '/lock', REBUILD + '/preview', BASE + '/topology/deploy'
OPERATIONS = REBUILD + '/operations/'
FORM_FIELD = 'xray_extra_exitLinkId'
STOCK_SOURCE_SHA = '4f7d4f6fa3b91b749adefd56e9844ace7113e9ea6a140bbbf855f299e8d0fe1a'
STOCK_WIRE_SHA = 'b8a84f31144443495d087838586e708d4c7df74a3d34eeb28b80055b678a3949'
OID, SHA, OP = r'[a-f0-9]{24}', r'[a-f0-9]{64}', r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
LEGS = ('main:bts', 'extra:bts', 'main:ru', 'extra:ru')
PREREQUISITES = ('bridge6', 'bridge7', 'add')


class Stop(RuntimeError):
    def __init__(self, code, state='stopped'):
        self.code, self.state = code, state
        super().__init__(code)


def need(value, code):
    if not value:
        raise Stop(code)


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return sha256(canonical(value)).hexdigest()


def unique_json(raw):
    def pairs(entries):
        obj = dict(entries)
        need(len(obj) == len(entries), 'AMBIGUOUS_JSON')
        return obj
    return json.loads(raw, object_pairs_hook=pairs)


@dataclass(frozen=True)
class Form:
    fields: tuple


def pinned_tree(source, sha):
    raw = Path(source).read_bytes()
    need(sha256(raw).hexdigest() == sha, 'STOCK_SOURCE_PIN')
    return ast.parse(raw)


def private_input(path):
    """Read an operator-owned 0600 JSON file without following the leaf."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_nlink == 1
             and stat.S_IMODE(meta.st_mode) == 0o600 and 0 < meta.st_size <= 262144, 'PRIVATE_INPUT')
        return unique_json(stream.read(262145))


class StockHTTP:
    """Execute only the original, checksum-pinned request function.

    The request-local connection wrapper adds the journal opt-in and stock
    form framing. The supplied guarded connector owns endpoint admission.
    """

    def __init__(self, source, *, host, target, port, connection):
        nodes = [node for node in pinned_tree(source, STOCK_SOURCE_SHA).body
                 if isinstance(node, ast.FunctionDef) and node.name == 'request']
        need(len(nodes) == 1, 'STOCK_REQUEST_SOURCE')
        self._request = compile(ast.Module(body=nodes, type_ignores=[]), '<pinned stock request>', 'exec')
        need(matches(r'[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?', host), 'PANEL_HOST')
        need(isinstance(target, str) and target and type(port) is int and 0 < port < 65536 and callable(connection), 'CONNECTOR')
        self.host, self._target, self._port, self._connection = host, target, port, connection

    def send(self, method, path, credentials, *, payload=None, operation=None, accept='application/json'):
        form = payload if isinstance(payload, Form) else None
        location = None

        def connect(target, port, *, timeout):
            conn = self._connection(target, port, timeout=timeout)

            def request(method, path, body=None, headers=None):
                headers = dict(headers or {})
                if operation:
                    headers['X-Rebuild-Operation-Journal'] = '1'
                if form:
                    headers['Content-Type'] = 'application/x-www-form-urlencoded'
                    body = urlencode(form.fields).encode('ascii')
                return conn.request(method, path, body=body, headers=headers)

            def getresponse():
                nonlocal location
                result = conn.getresponse()
                if form:
                    location = result.getheader('Location')
                return result

            return SimpleNamespace(request=request, getresponse=getresponse, close=conn.close)

        scope = dict(HOST=self.host, IP=self._target, PORT=self._port, need=need,
                     http=SimpleNamespace(client=SimpleNamespace(HTTPConnection=connect)),
                     json=SimpleNamespace(dumps=json.dumps, loads=unique_json))
        exec(self._request, scope)
        timeout = 595 if operation else 180 if path == PREVIEW else 55 if form else 20
        status, reply = scope['request'](method, path, credentials, body={} if form else payload, op=operation,
                                         timeout=timeout, accept='text/html' if form else accept)
        return status, location if form else reply


class Panel:
    def __init__(self, http, credentials):
        need(type(credentials) is dict and set(credentials) == {'cookie', 'csrf'}
             and matches(r'connect\.sid=[!-~]{1,2048}', credentials['cookie'])
             and matches(r'[!-~]{1,2048}', credentials['csrf']), 'SESSION')
        self.http, self._credentials = http, credentials.copy()

    def get(self, path):
        need(path in (LOCK, REBUILD + '/mode', BASE + '/topology')
             or matches(OPERATIONS + OP + r'(?:/journal)?', path)
             or matches('/api/nodes/' + OID, path), 'GET_ROUTE')
        return self.http.send('GET', path, self._credentials)

    def free(self):
        need(self.get(LOCK) == (200, {'locked': False}), 'LOCK_NOT_FREE')

    def preview(self, portal):
        need(matches(OID, portal), 'PORTAL')
        return self.preview_selector({'nodeId': portal})

    def preview_selector(self, selector):
        need(type(selector) is dict and len(selector) == 1 and set(selector) <= {'linkId', 'nodeId'}
             and matches(OID, next(iter(selector.values()))), 'PREVIEW_SELECTOR')
        self.free()
        return self.http.send('POST', PREVIEW, self._credentials, payload=selector)

    def apply(self, portal, preview, operation, *, consent=None, link=None):
        # The driver obtains the final lock GET before persisting dispatch intent.
        need(matches(OP, operation) and matches(r'[a-f0-9]{128}', preview) and matches(OID, portal), 'APPLY_SELECTOR')
        if link is not None:
            need(matches(OID, link) and consent is None, 'APPLY_SELECTOR')
        payload = {'expectedPreview': preview}
        if link is None:
            payload = {'nodeId': portal, **payload}
        if consent is not None:
            need(matches(SHA, consent), 'APPLY_CONSENT')
            payload['acceptClientChanges'] = consent
        path = DEPLOY if link is None else BASE + '/links/' + link + '/deploy'
        return self.http.send('POST', path, self._credentials, payload=payload, operation=operation)

    def save_link_desired(self, anchor, bridge):
        """Stock wire primitive. A guarded caller owns intent and raw readback."""
        need(matches(OID, anchor) and (bridge is None or matches(OID, bridge)), 'LINK_SELECTOR')
        self.free()
        return self.http.send('PUT', BASE + '/links/' + anchor, self._credentials,
                              payload={'rebuildExit': None if bridge is None else {'nodeId': bridge, 'relayGeo': False}})

    def save_card(self, portal, fields):
        need(matches(OID, portal), 'PORTAL')
        return self.http.send('POST', CARD + portal, self._credentials,
                              payload=Form((('_csrf', self._credentials['csrf']), *fields)))

    def save_new_link(self, fields):
        return self.http.send('POST', BASE + '/links', self._credentials, payload=fields)

    def subscription(self, token):
        need(matches(r'[A-Za-z0-9_-]{8,256}', token), 'SUBSCRIBER_TOKEN')
        return self.http.send('GET', '/api/files/' + token + '?format=raw', None, accept='text/plain')


def validate_scope(scope):
    need(type(scope) is dict and scope.get('stand') == 'TEST B' and matches(r'[a-f0-9]{40}', scope.get('deployment')), 'SCOPE')
    names = ('portal', 'relay', 'b6', 'b7', 'ru', 'anchor')
    need(all(matches(OID, scope.get(key)) for key in names) and len({scope[key] for key in names}) == len(names), 'IDENTITIES')
    need(all(matches(r'[a-zA-Z0-9_.-]{1,64}', scope.get(key)) for key in ('extraId', 'extraTag'))
         and matches(r'[a-z0-9.-]{1,253}', scope.get('subscriberHost'))
         and scope.get('mainPort') == 18443 and scope.get('extraPort') == 18444, 'INBOUND_IDENTITIES')
    need(set(scope['origins']) == {'bts', 'ru'}, 'ORIGINS')
    for origin in scope['origins'].values():
        url = urlsplit(origin)
        need(url.scheme == 'https' and url.hostname and not url.username and not url.password and not url.fragment
             and not any(ch.isspace() for ch in origin), 'ORIGINS')
    need(len(set(scope['origins'].values())) == 2, 'ORIGINS')
    cohort = scope.get('cohort', [scope[key] for key in ('portal', 'relay', 'b6', 'b7', 'ru')])
    need(type(cohort) is list and 5 <= len(cohort) <= 32 and all(matches(OID, node) for node in cohort)
         and len(set(cohort)) == len(cohort) and {scope[key] for key in names[:-1]} <= set(cohort), 'COHORT')
    for phase, extra in (('baselineRoutes', 'b6'), ('selectedRoutes', 'b7')):
        routes = scope[phase]
        need(set(routes) == set(LEGS), 'EXPECTED_ROUTES')
        for leg, terminal in zip(LEGS, ('b6', extra, 'ru', 'ru'), strict=True):
            row = routes[leg]
            nodes = row['nodes']
            need(set(row) == {'nodes', 'egressIp'} and type(nodes) is list and 3 <= len(nodes) <= len(cohort)
                 and len(nodes) == len(set(nodes)) and set(nodes) <= set(cohort)
                 and nodes[:2] == [scope['portal'], scope['relay']] and nodes[-1] == scope[terminal], 'EXPECTED_ROUTES')
            need(str(ip_address(row['egressIp'])) == row['egressIp'], 'EXPECTED_EXIT_ADDRESS')
    for leg in set(LEGS) - {'extra:bts'}:
        need(scope['baselineRoutes'][leg] == scope['selectedRoutes'][leg], 'PRESERVED_ROUTES')
    need(scope['baselineRoutes']['extra:bts'] == scope['baselineRoutes']['main:bts'], 'BASELINE_ROUTE')


def stock_profile(source, portal_dial_address):
    """Reuse the prior stock subscriber serializer with the pinned TEST address."""
    need(str(ip_address(portal_dial_address)) == portal_dial_address, 'PORTAL_DIAL_ADDRESS')
    functions = [node for node in pinned_tree(source, STOCK_WIRE_SHA).body
                 if isinstance(node, ast.FunctionDef) and node.name == 'profile']
    need(len(functions) == 1, 'STOCK_PROFILE_SOURCE')
    scope = dict(MAIN=18443, P=portal_dial_address, need=need, WireError=Stop, canonical=canonical,
                 urlsplit=urlsplit, parse_qsl=parse_qsl, unquote=unquote, re=re, uuid=uuid)
    exec(compile(ast.Module(body=functions, type_ignores=[]), '<pinned stock profile>', 'exec'), scope)
    return scope['profile']


class StockProbe:
    """Pass the built stock profile to the held probe and carrier sampler."""

    def __init__(self, source, portal_dial_address, extra_port, observed_transfer):
        self.profile = stock_profile(source, portal_dial_address)
        self.extra_port = extra_port
        self.observed_transfer = observed_transfer

    def __call__(self, inlet, traffic, uri, origin):
        port, config = self.profile(uri, self.extra_port)
        need(port == (18443 if inlet == 'main' else self.extra_port), 'PROBE_INBOUND')
        # One transfer per call. The held runner performs the native readback,
        # brackets the exact flow with read-only captures, and joins cleanup.
        return self.observed_transfer(inlet, traffic, port, config, origin)


def edit_form(fields, ident, before, after):
    """Preserve ordered stock successful controls and change one selector."""
    need(type(fields) in (tuple, list) and len(fields) <= 512 and all(
        type(row) in (tuple, list) and len(row) == 2 and all(type(v) is str for v in row) for row in fields), 'FORM_FIELDS')
    fields = [tuple(row) for row in fields]
    need(all(key != '_csrf' for key, _ in fields), 'FORM_CSRF')
    ids = [value for key, value in fields if key == 'xray_extra_id']
    positions = [index for index, (key, _) in enumerate(fields) if key == FORM_FIELD]
    need(len(ids) == len(set(ids)) == len(positions) and ident in ids, 'FORM_ROSTER')
    index = positions[ids.index(ident)]
    need(fields[index] == (FORM_FIELD, before), 'FORM_PREIMAGE')
    fields[index] = (FORM_FIELD, after)
    return tuple(fields)


def profiles(raw, scope, subscriber):
    """Find exactly the two published TCP/REALITY profiles from the private token."""
    try:
        text = raw.decode('utf-8').strip()
        if matches(r'[A-Za-z0-9+/]+={0,2}', text):
            text = base64.b64decode(text + '=' * (-len(text) % 4), validate=True).decode('utf-8')
        ports = (scope['mainPort'], scope['extraPort'])
        rows = {port: [] for port in ports}
        for line in text.splitlines():
            if not line.startswith('vless://'):
                continue
            u = urlsplit(line)
            if u.hostname != scope['subscriberHost'] or u.port not in rows:
                continue
            need(len(line) <= 8192 and not any(ch.isspace() for ch in line) and u.password is None and not u.path
                 and u.username == subscriber['user'], 'SUBSCRIPTION_ROWS')
            index = ports.index(u.port)
            need(unquote(u.fragment) == subscriber['labels'][index], 'SUBSCRIPTION_ROWS')
            pairs = parse_qsl(u.query, keep_blank_values=True, strict_parsing=True, max_num_fields=24)
            query = dict(pairs)
            need(len(pairs) == len(query) and query.get('security') == 'reality' and query.get('type') in ('tcp', 'raw')
                 and matches(r'[A-Za-z0-9_-]{43}', query.get('pbk')) and matches(r'[A-Za-z0-9.-]{1,253}', query.get('sni'))
                 and matches(r'(?:[a-fA-F0-9]{2}){1,8}', query.get('sid')), 'SUBSCRIPTION_ROWS')
            rows[u.port].append(line)
        need(all(len(values) == 1 for values in rows.values()), 'SUBSCRIPTION_ROWS')
        return dict(zip(('main', 'extra'), (rows[port][0] for port in ports), strict=True))
    except (ValueError, UnicodeError, AttributeError):
        raise Stop('SUBSCRIPTION_ROWS') from None


class Receipts:
    """No-replace, fsynced receipts in one private per-campaign directory."""

    def __init__(self, path):
        self._path = Path(path)

    @contextmanager
    def exclusive(self):
        fd = os.open(self._path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            meta = os.fstat(fd)
            need(meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == 0o700, 'EVIDENCE_DIRECTORY')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Stop('CAMPAIGN_BUSY') from None
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def read(fd, name):
        try:
            leaf = os.open(name + '.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        except FileNotFoundError:
            return None
        with os.fdopen(leaf, 'rb') as stream:
            meta = os.fstat(stream.fileno())
            need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and meta.st_uid == os.geteuid()
                 and stat.S_IMODE(meta.st_mode) == 0o600 and 0 < meta.st_size <= 32768, 'EVIDENCE_FILE')
            return unique_json(stream.read(32769))

    @staticmethod
    def append(fd, name, data):
        try:
            leaf = os.open(name + '.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        except FileExistsError:
            raise Stop('NO_REPLAY') from None
        with os.fdopen(leaf, 'wb') as stream:
            stream.write(canonical(data) + b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(fd)


class Scenario:
    """Run one separately authorized leg under an existing operator fence.

    Observe(operation_id, get) must independently perform live read-only
    majority and native observations. Probe receives one exact stock VLESS URI.
    Neither callback receives the writer, session secrets, or a recovery hook.
    """

    def __init__(self, scope, panel, evidence, observe, probe, *, subscriber, fence, uuid_factory=uuid.uuid4,
                 journal_reads=5, wait=time.sleep):
        validate_scope(scope)
        need(panel.http.host == scope['host'], 'PANEL_HOST')
        need(all(callable(fn) for fn in (observe, probe, fence, uuid_factory, wait)), 'CALLBACKS')
        need(type(journal_reads) is int and 1 <= journal_reads <= 12, 'POLL_BOUND')
        need(set(subscriber) == {'user', 'token', 'labels'} and matches(r'[A-Za-z0-9_-]{8,256}', subscriber['token'])
             and matches(r'[a-fA-F0-9-]{36}', subscriber['user']) and str(uuid.UUID(subscriber['user'])) == subscriber['user']
             and type(subscriber['labels']) is list and len(subscriber['labels']) == 2
             and all(isinstance(label, str) and label for label in subscriber['labels']), 'SUBSCRIBER_INPUT')
        self.scope, self.panel, self.receipts = deepcopy(scope), panel, Receipts(evidence)
        self.observe, self.probe, self.subscriber, self.fence = observe, probe, deepcopy(subscriber), fence
        self.uuid_factory, self.journal_reads, self.wait = uuid_factory, journal_reads, wait
        self.binding = digest({'scope': scope, 'subscriber': subscriber})

    def run_prerequisite(self, phase, target, draft, observe, verify, *, membership=None):
        """Submit one pre-admitted desired edit and one stock normal Apply.

        `observe(target, operation, get)` independently reads the raw phase
        state. `verify(stage, opening, observed, target)` checks its typed
        transition. `draft` is a full stock card form for Add or a stock
        link draft body for the direct relay-to-bridge phases.
        """
        s = self.scope
        need(phase in PREREQUISITES and callable(observe) and callable(verify), 'PREREQUISITE')
        is_add = phase == 'add'
        fields = ()
        if is_add:
            need(target == s['portal'] and membership == 'added', 'ADD_SCOPE')
            fields = edit_form(draft, s['extraId'], '', '')
            ids = [v for k, v in fields if k == 'xray_extra_id']
            ports = [v for k, v in fields if k == 'xray_extra_port']
            tags = [v for k, v in fields if k == 'xray_extra_inboundTag']
            need(len(ids) == len(ports) == len(tags) and
                 (ports[ids.index(s['extraId'])], tags[ids.index(s['extraId'])]) == (str(s['extraPort']), s['extraTag']), 'ADD_SCOPE')
        else:
            bridge = s['b6'] if phase == 'bridge6' else s['b7']
            allowed = {'name', 'portalNodeId', 'bridgeNodeId', 'mode', 'tunnelPort', 'tunnelProtocol', 'tunnelSecurity',
                       'tunnelEncryption', 'tunnelTransport', 'tunnelDomain', 'muxEnabled', 'priority', 'geoRouting', 'autoDeploy'}
            need(target is None or matches(OID, target), 'LINK_SCOPE')
            need(type(draft) is dict and set(draft) <= allowed and draft.get('portalNodeId') == s['relay']
                 and draft.get('bridgeNodeId') == bridge and draft.get('autoDeploy') is False
                 and type(draft.get('tunnelPort')) is int and 1 <= draft['tunnelPort'] <= 65535
                 and draft.get('mode') in ('forward', 'reverse') and draft.get('tunnelProtocol') == 'vless', 'LINK_SCOPE')
        with self.receipts.exclusive() as fd:
            read, save = self.receipts.read, self.receipts.append
            need(not read(fd, 'forward-claim'), 'SCENARIO_ALREADY_ENTERED')
            for predecessor in PREREQUISITES[:PREREQUISITES.index(phase)]:
                need((read(fd, predecessor + '-verified') or {}).get('binding') == self.binding, 'PREREQUISITE_ORDER')
            save(fd, phase + '-claim', {'binding': self.binding, 'leg': phase})
            boundary = 'opening'
            try:
                self.fence()
                need(self.panel.get(REBUILD + '/mode') == (200, {'mode': 'rebuild'}), 'REBUILD_MODE')

                def readback(operation=None):
                    self.fence()
                    value = observe(target, operation, self.panel.get)
                    self.fence()
                    self.check_observation_scope(value)
                    expected_op = {'id': operation, 'kind': 'apply', 'status': 'succeeded'} if operation else None
                    need(value.get('operation') == expected_op, 'INDEPENDENT_OPERATION')
                    return value

                opening = readback()
                need(verify('opening', opening, opening, target) is True, 'PREREQUISITE_OPENING')
                if is_add or target is None:
                    self.panel.free()
                    save(fd, phase + '-draft-intent', {'opening': digest(opening)})
                    boundary = 'draft'
                    self.fence()
                    if is_add:
                        need(self.panel.save_card(target, fields) == (302, '/panel/nodes'), 'CARD_ACK')
                    else:
                        status, ack = self.panel.save_new_link(draft)
                        target = ack.get('linkId') if type(ack) is dict else None
                        need(status == 200 and matches(OID, target) and ack == {
                            'executionMode': 'rebuild', 'desiredSaved': True, 'linkId': target, 'status': 'saved'}, 'LINK_SAVE_ACK')
                self.fence()
                saved = readback()
                need(verify('draft', opening, saved, target) is True, 'PREREQUISITE_DRAFT')
                save(fd, phase + '-draft-ack', {'target': target, 'draft': digest(saved)})
                boundary = 'preview'
                self.fence()
                selector = {'nodeId' if is_add else 'linkId': target}
                status, report = self.panel.preview_selector(selector)
                need(status == 200 and type(report) is dict and matches(r'[a-f0-9]{128}', report.get('previewId'))
                     and 'error' not in report and not any(report.get(key) for key in
                         ('noChanges', 'transitBlocked', 'routingServiceRequired', 'accountExitPreviewOnly')), 'PREVIEW_REFUSED')
                consent = None
                if is_add:
                    expected = [{'tag': s['extraTag'], 'port': s['extraPort'], 'changes': [{'field': 'added'}]}]
                    rows = report.get('clientChanges', [])
                    need(report.get('allowed') is False and report.get('clientChangesConfirmable') is True
                         and matches(SHA, report.get('acceptClientChanges')) and type(rows) is list and len(rows) == 1
                         and rows[0].get('nodeId') == target and rows[0].get('inbounds') == expected, 'ADD_CONSENT')
                    consent = report['acceptClientChanges']
                else:
                    need(report.get('allowed') is True and not report.get('clientChanges')
                         and not report.get('clientChangesConfirmable') and 'acceptClientChanges' not in report, 'PREVIEW_REFUSED')
                boundary = 'apply'

                def independent(operation):
                    value = readback(operation)
                    need(verify('applied', opening, value, target) is True, 'PREREQUISITE_APPLIED')
                    return value

                operation, settled = self.confirm(fd, phase, report['previewId'], independent, consent=consent,
                                                  link=None if is_add else target)
                traffic = self.traffic(False) if is_add else None
                self.fence()
                need(independent(operation) == settled, 'PREREQUISITE_DRIFT')
                self.panel.free()
                self.fence()
                result = {'state': 'verified', 'phase': phase, 'binding': self.binding, 'operationId': operation,
                          'target': target, 'settledSha256': digest(settled), 'traffic': traffic}
                save(fd, phase + '-verified', result)
                return result
            except Exception as exc:
                self.stop(fd, phase, boundary, exc)

    def check_observation_scope(self, raw):
        s = self.scope
        need(type(raw) is dict and raw.get('stand') == 'TEST B' and raw.get('deployment') == s['deployment']
             and raw.get('productionMode') is True and raw.get('chainFlag') == 'unset'
             and raw.get('lockFree') is True, 'DEPLOYMENT_READBACK')

    def snapshot(self, operation=None):
        self.fence()
        raw = self.observe(operation, self.panel.get)
        self.fence()
        self.check_observation_scope(raw)
        s = self.scope
        cohort = s.get('cohort', [s[key] for key in ('portal', 'relay', 'b6', 'b7', 'ru')])
        need(raw.get('anchor') == s['anchor'] and raw.get('mainExit') == s['b6']
             and isinstance(raw.get('nodes'), list) and len(raw['nodes']) == len(cohort)
             and set(raw['nodes']) == set(cohort), 'INDEPENDENT_SCOPE')
        keys = ('desired', 'applied', 'profileImage', 'generations', 'unchangedScope', 'clientInbounds', 'operation')
        need(all(key in raw for key in keys) and all(matches(SHA, raw[key]) for key in keys[2:6]), 'INDEPENDENT_READBACK')
        desired = raw['desired']
        need(type(desired) is dict and set(desired) <= {'relayExitNodeId', 'exitLinkId'}
             and desired.get('exitLinkId') is None and desired.get('relayExitNodeId') in (None, s['b7'])
             and raw['applied'] in (None, s['b7']), 'INDEPENDENT_SELECTORS')
        expected = {'id': operation, 'kind': 'apply', 'status': 'succeeded'} if operation else None
        need(raw['operation'] == expected, 'INDEPENDENT_OPERATION')
        return {key: deepcopy(raw[key]) for key in keys}

    def traffic(self, selected):
        self.fence()
        status, raw = self.panel.subscription(self.subscriber['token'])
        need(status == 200 and type(raw) is bytes, 'SUBSCRIPTION_HTTP')
        rows = profiles(raw, self.scope, self.subscriber)
        expected_routes = self.scope['selectedRoutes' if selected else 'baselineRoutes']
        def edges(path):
            return {a + '/' + b for a, b in zip(path, path[1:])}
        cohort_edges = set().union(*(edges(route['nodes']) for phase in ('baselineRoutes', 'selectedRoutes')
                                    for route in self.scope[phase].values()))
        proofs = {}
        for leg in LEGS:
            inlet, kind = leg.split(':')
            self.fence()
            row = self.probe(inlet, kind, rows[inlet], self.scope['origins'][kind])
            self.fence()
            expected = {'route': expected_routes[leg], 'port': self.scope[inlet + 'Port'], 'https': 200,
                        'tlsVerify': 0, 'curl': 0, 'bytes': 3_000_000, 'clientStopped': True,
                        'portClosed': True, 'socks5h': True, 'attributed': True}
            need(type(row) is dict and all(type(row.get(key)) is type(value) and row[key] == value
                                          for key, value in expected.items()), 'PROBE_ROUTE')
            selected_edges = edges(expected_routes[leg]['nodes'])
            deltas = row.get('carrierDeltas')
            need(type(deltas) is dict and set(deltas) == cohort_edges and matches(SHA, row.get('captureSha256'))
                 and all(type(count) is int and (count >= 3_000_000 if edge in selected_edges else 0 <= count <= 65_536)
                         for edge, count in deltas.items()), 'PROBE_CARRIERS')
            proofs[leg] = {'captureSha256': row['captureSha256'], 'payloadHops': len(selected_edges),
                           'competingHops': len(cohort_edges - selected_edges), 'https': 200, 'bytes': 3_000_000}
        return {'profilesSha256': digest(rows), 'rows': len(rows), 'verifiedRoutes': proofs}

    def preview_id(self, forward):
        status, report = self.panel.preview(self.scope['portal'])
        need(status == 200 and type(report) is dict and report.get('allowed') is True and 'error' not in report
             and 'acceptClientChanges' not in report and not any(report.get(key) for key in
                 ('noChanges', 'transitBlocked', 'routingServiceRequired', 'accountExitPreviewOnly',
                  'clientChanges', 'clientChangesConfirmable')) and matches(r'[a-f0-9]{128}', report.get('previewId')), 'PREVIEW_REFUSED')
        rows = report.get('extraInboundRelayPaths', [])
        expected = [(self.scope['portal'], self.scope['extraTag'], [self.scope['relay'], self.scope['b7']])] if forward else []
        try:
            got = [(row['nodeId'], row['inboundTag'], [hop['nodeId'] for hop in row['path']]) for row in rows]
            changed = any(type(row.get('mainRestartCount')) is int and row['mainRestartCount'] > 0 for row in report['nodes'])
        except (KeyError, TypeError, AttributeError):
            raise Stop('PREVIEW_REFUSED') from None
        need(got == expected and changed, 'PREVIEW_REFUSED')
        return report['previewId']

    def observe_apply(self, operation, ack_ok, independent):
        status, journal, settled = None, None, None
        def get(path):
            try:
                self.fence()
                status, reply = self.panel.get(path)
                self.fence()
                return reply if status == 200 and type(reply) is dict and reply.get('operationId') == operation else None
            except Exception:
                return None

        for attempt in range(self.journal_reads):
            status = get(OPERATIONS + operation)
            journal = get(OPERATIONS + operation + '/journal')
            if status and status.get('status') == 'unknown' or journal and journal.get('status') in ('failed', 'unknown', 'succeeded'):
                break
            if attempt + 1 < self.journal_reads:
                self.wait(0.2)
        try:
            self.fence()
            settled = independent(operation)
            self.fence()
        except Exception:
            pass
        status_ok = status == {'operationId': operation, 'status': 'succeeded'}
        events = journal.get('events') if journal else None
        journal_ok = bool(journal and journal.get('kind') == 'apply' and journal.get('status') == 'succeeded'
                          and type(events) is list and events and type(events[-1]) is dict
                          and events[-1].get('step') == 'finish' and events[-1].get('result') == 'succeeded')
        return ({'ack': ack_ok, 'status': status_ok, 'journal': journal_ok, 'independent': settled is not None,
                 'notDispatched': status == {'operationId': operation, 'status': 'not-dispatched'}}, settled)

    def confirm(self, fd, phase, preview, independent, *, consent=None, link=None):
        operation = str(self.uuid_factory())
        need(matches(OP, operation), 'OPERATION_ID')
        for other in (*PREREQUISITES, 'forward', 'inverse'):
            seen = self.receipts.read(fd, other + '-apply-intent')
            need(not seen or seen.get('operationId') != operation, 'OPERATION_ID')
        self.fence()
        self.panel.free()
        self.receipts.append(fd, phase + '-apply-intent', {'operationId': operation, 'previewSha256': digest(preview)})
        self.fence()
        status, ack = None, {}
        try:
            status, ack = self.panel.apply(self.scope['portal'], preview, operation, consent=consent, link=link)
        except Exception:
            pass
        ack_ok = (status == 200 and type(ack) is dict and ack.get('executionMode') == 'rebuild'
                  and ack.get('allowed') is True and ack.get('status') == 'succeeded'
                  and ack.get('operationId') == operation and ack.get('previewId') == preview and 'error' not in ack)
        observations, settled = self.observe_apply(operation, ack_ok, independent)
        if type(ack) is not dict:
            ack = {}
        code = ack.get('error', {}).get('code') if isinstance(ack.get('error'), dict) else None
        safe_codes = {'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', 'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN',
                      'REBUILD_PREVIEW_CHANGED', 'REBUILD_LOCK_RELEASE_UNCONFIRMED', 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED'}
        self.receipts.append(fd, phase + '-apply-observed', {'operationId': operation, 'http': status, 'observation': observations,
                             'panelCode': code if isinstance(code, str) and code in safe_codes else None})
        if status == 409 and observations['notDispatched'] and ack.get('operationId') == operation and ack.get('applyOutcome') == 'not-dispatched':
            raise Stop('APPLY_409')
        if not ack_ok:
            raise Stop('APPLY_UNKNOWN', 'unknown')
        if not all(observations[key] for key in ('status', 'journal', 'independent')) or settled is None:
            raise Stop('APPLY_SETTLEMENT', 'unknown')
        return operation, settled

    def stop(self, fd, name, boundary, exc):
        intent = self.receipts.read(fd, name + '-apply-intent')
        possibly_dispatched = boundary in ('card', 'draft') or intent is not None
        err = exc if isinstance(exc, Stop) else Stop('UNCONFIRMED')
        if possibly_dispatched and err.state == 'stopped' and err.code != 'APPLY_409':
            err = Stop(err.code, 'unknown')
        self.receipts.append(fd, name + '-stop', {'phase': boundary, 'state': err.state, 'code': err.code})
        raise err from None

    def run_leg(self, leg, card_fields):
        need(leg in ('forward', 'inverse'), 'LEG')
        forward = leg == 'forward'
        with self.receipts.exclusive() as fd:
            read, save = self.receipts.read, self.receipts.append
            prior = None if forward else read(fd, 'forward-verified')
            if not forward:
                need(prior and prior.get('binding') == self.binding and prior.get('state') == 'verified', 'FORWARD_REQUIRED')
            for step in PREREQUISITES:
                claim, verified = read(fd, step + '-claim'), read(fd, step + '-verified')
                if claim or self.scope.get('requirePrerequisites') is True:
                    need(verified and verified.get('binding') == self.binding and verified.get('state') == 'verified', 'PREREQUISITE_REQUIRED')
            save(fd, leg + '-claim', {'binding': self.binding, 'leg': leg})
            phase = 'opening'
            try:
                s = self.scope
                before, after = (None, s['b7']) if forward else (s['b7'], None)
                selected_before, selected_after = (('' if value is None else 'relay:' + value) for value in (before, after))
                fields = edit_form(card_fields, s['extraId'], selected_before, selected_after)
                self.fence()
                need(self.panel.get(REBUILD + '/mode') == (200, {'mode': 'rebuild'}), 'REBUILD_MODE')
                self.panel.free()
                opening = self.snapshot()
                need(opening['desired'].get('relayExitNodeId') == opening['applied'] == before, 'OPENING_SELECTOR')
                if prior:
                    need(digest(opening) == prior['settledSha256'], 'FORWARD_READBACK_DRIFT')
                opening_traffic = self.traffic(not forward)
                need(self.snapshot() == opening, 'OPENING_PROBE_DRIFT')
                self.panel.free()
                save(fd, leg + '-card-intent', {'binding': self.binding, 'opening': digest(opening), 'traffic': opening_traffic})
                phase = 'card'
                self.fence()
                try:
                    status, location = self.panel.save_card(s['portal'], fields)
                except Exception:
                    raise Stop('CARD_ACK', 'unknown') from None
                self.fence()
                if (status, location) != (302, '/panel/nodes'):
                    raise Stop('CARD_ACK', 'unknown')
                draft = self.snapshot()
                expected_draft = opening['desired'] | {'relayExitNodeId': after}
                if draft != opening | {'desired': expected_draft}:
                    raise Stop('DRAFT_READBACK', 'unknown')
                save(fd, leg + '-card-ack', {'http': status, 'draft': digest(draft)})
                phase = 'preview'
                self.fence()
                preview = self.preview_id(forward)
                phase = 'apply'
                operation, settled = self.confirm(fd, leg, preview, self.snapshot)
                need(settled['desired'] == expected_draft and settled['applied'] == after
                     and settled['profileImage'] != opening['profileImage'] and settled['generations'] != opening['generations']
                     and all(settled[key] == opening[key] for key in ('unchangedScope', 'clientInbounds')), 'APPLIED_READBACK')
                if prior:
                    need(settled['profileImage'] == prior['baselineProfileSha256'], 'INVERSE_PROFILE_IMAGE')
                final_traffic = self.traffic(forward)
                need(final_traffic['profilesSha256'] == opening_traffic['profilesSha256'], 'SUBSCRIPTION_CHANGED')
                need(self.snapshot(operation) == settled, 'SETTLED_PROBE_DRIFT')
                self.panel.free()
                self.fence()
                result = {'state': 'verified', 'leg': leg, 'binding': self.binding, 'operationId': operation,
                          'baselineProfileSha256': prior['baselineProfileSha256'] if prior else opening['profileImage'],
                          'settledSha256': digest(settled | {'operation': None}), 'traffic': final_traffic}
                save(fd, leg + '-verified', result)
                return result
            except Exception as exc:
                self.stop(fd, leg, phase, exc)
