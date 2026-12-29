"""One-shot stock baseline for the owning P worker, before the R1 PPP window.

No VM, shell, database writes, account creation or reserve activation. Identity
observations, independent Mongo readback and native Witness come from the
owner; none is inferred from an HTTP response. Do not serialize inputs or
reuse a session after a HOLD. Only the closed progress receipts are exportable.
"""
import base64
from dataclasses import dataclass, replace
import hashlib
import http.client
import json
import re
import subprocess
import time
from uuid import uuid4

import simple_fork_scenario as scenario
import vm_guest
import vm_panel
from vm_timing import environment as timing_env, scaled

ADDRESSES = vm_guest.ROLES
ROLES = ('P', 'R1', 'R2', 'A', 'B')
KINDS = dict(zip(ROLES, ('portal', 'relay', 'relay', 'bridge', 'bridge')))
EDGES = (('P', 'R1', 25101), ('R1', 'B', 25102), ('R1', 'A', 25103))
STOCK_DWELL_SECONDS = 10  # stock single-family fork composer fallback
CHAIN = '/api/cascade/rebuild/chain-drafts'
SNAPSHOT = '/api/cascade/rebuild/applied-profile-snapshot'
RESERVE_BRIDGE_MISSING = 'REBUILD_RELAY_RESERVE_BRIDGE_MISSING'
RESERVE_PREPARE_SECONDS = 160
TAG = r'"[a-f0-9]{64}"'
BOOT = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
SAFE_CODES = frozenset(('PORTAL_IDENTITY_UNAVAILABLE', 'PORTAL_IDENTITY_KEY_MISMATCH',
    'PORTAL_IDENTITY_ENDPOINT_CHANGED', 'PORTAL_IDENTITY_INELIGIBLE', 'PORTAL_IDENTITY_DISABLED',
    'REBUILD_BUSY', 'REBUILD_INVALID_REQUEST', 'REBUILD_INVALID_GEO', 'REBUILD_LISTENER_COLLISION',
    'REBUILD_CHAIN_DRAFT_UNAVAILABLE', 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN',
    'REBUILD_CHAIN_DRAFT_DEFAULT_CONFLICT', 'REBUILD_CHAIN_DRAFT_EDGE_EXISTS',
    'REBUILD_CLIENT_CHANGE', 'REBUILD_PREVIEW_CHANGED', 'REBUILD_MAIN_AUTHORITY_UNPROVED',
    'REBUILD_PATHS_UNAVAILABLE', 'REBUILD_XRAY_VERSION_UNKNOWN', 'REBUILD_LINK_NOT_FOUND',
    'REBUILD_SHORT_LINK_SCOPE_UNPROVED', 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED',
    'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED', 'REBUILD_MAIN_CUTOVER_ROLLED_BACK'))


class Hold(RuntimeError):
    pass


def need(condition, phase):
    if not condition:
        raise Hold('SIMPLE_FORK_BASELINE_' + phase)


def matches(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def oid(value):
    return scenario.hexstr(value, 24)


def error_code(body):
    if type(body) is not dict:
        return None
    for key in ('error', 'transitRefusal'):
        row = body.get(key)
        code = row.get('code') if type(row) is dict else None
        if type(code) is str and code in SAFE_CODES:
            return code
    return None


@dataclass(frozen=True, slots=True, repr=False)
class Identity:
    """Independently challenged over the owner's strict pinned SSH transport."""
    role: str
    challenge: str
    address: str
    machine_id: str
    host_key_sha256: str  # SHA-256 of the OpenSSH public key wire blob
    boot_id: str
    dmi: str


@dataclass(frozen=True, slots=True)
class ListenerProof:
    """One independently sampled native PID-owned IPv4/TCP listener and source MAIN."""
    link_id: str
    dialer: str
    listener: str
    port: int
    main_sha256: str
    evidence_sha256: str


@dataclass(frozen=True, slots=True)
class Baseline:
    plan: scenario.Plan
    # Scenario order: anchor, R1→A, R1→B (not the draft's default-first order).
    links: tuple[tuple[str, str, int, str, str], ...]  # dialer, listener, port, link id, source MAIN SHA
    preview_operation_id: str
    apply_operation_id: str
    batch_id: str
    snapshot_verified: bool = False
    settled_read_unix_ns: tuple[int, int] | None = None

    def enrollment(self, challenge, listeners, evidence_sha256, *, dwell_seconds, portal_restart):
        """Build Enrollment only after native observation; invoke on each Witness.enroll challenge."""
        need(self.snapshot_verified and scenario.hexstr(challenge, 32) and scenario.hexstr(evidence_sha256, 64)
             and type(listeners) is tuple and len(listeners) == len(self.links)
             and type(dwell_seconds) is int and dwell_seconds == self.plan.dwell_seconds
             and portal_restart is self.plan.portal_restart, 'NATIVE_ENROLLMENT')
        carriers = []
        for row, expected in zip(listeners, self.links):
            need(type(row) is ListenerProof and (row.dialer, row.listener, row.port,
                 row.link_id, row.main_sha256) == expected and scenario.hexstr(row.evidence_sha256, 64), 'NATIVE_LISTENER')
            carriers.append(scenario.Carrier(row.dialer, row.listener, row.port, row.link_id, row.evidence_sha256))
        return scenario.Enrollment(challenge, (carriers[0], carriers[1], carriers[2]), dwell_seconds,
                                   evidence_sha256, portal_restart)


def chain_request(cards, batch, geo_target, dwell_seconds):
    """Exact chain wizard shape: ordered default B, then A matched by full domain."""
    need(type(dwell_seconds) is int and dwell_seconds == STOCK_DWELL_SECONDS, 'STOCK_DWELL')
    links = []
    for source, dest, port in EDGES:
        row = {'portalNodeId': cards[source], 'bridgeNodeId': cards[dest], 'tunnelPort': port,
               'mode': 'reverse', 'tunnelProtocol': 'vless', 'tunnelTransport': 'tcp', 'ipVersion': 4,
               'tunnelSecurity': 'none', 'tunnelEncryption': 'vless-enc', 'dualStack': False,
               'priority': 50 if dest != 'A' else 100, 'active': True, 'autoDeploy': False,
               'tcpFastOpen': False, 'muxEnabled': False}
        if dest == 'A':
            row['geoRouting'] = {'enabled': True, 'domains': ['full:' + geo_target.host], 'geoip': []}
        links.append(row)
    return {'batchId': batch, 'portalId': cards['P'], 'relayIds': [cards['R1']],
            'gatewayIds': [cards['B'], cards['A']], 'links': links}


class _Book:
    def __init__(self, session, timeout, readback, record):
        need(isinstance(session, vm_panel.PanelSession) and callable(readback) and callable(record), 'INPUTS')
        self.session, self.observe, self.record = session, readback, record
        try:
            self.end = time.monotonic() + min(timeout, session.check())
        except Exception:
            raise Hold('SIMPLE_FORK_BASELINE_SESSION') from None
        self.cards = {}
        self.batch = str(uuid4())
        self.committed_anchor = None
        self.access_logs = False

    def left(self, cap):
        left = min(cap, self.session.check(), self.end - time.monotonic())
        need(left > 0, 'TIMEOUT')
        return left

    def note(self, phase, **public):
        self.record({'phase': phase, **public})

    def _wire(self, phase, method, path, *, expect=200, body=None, operation=None, tag=None, cap=10,
              before_dispatch=None):
        """Reuse the original P connector/owner/ledger without widening PanelSession.

        Header extension is only If-Match on a previously enrolled card's first
        identity write. No redirect, dynamic headers, arbitrary target or retry.
        This method is private to the finite book and never handed to callbacks.
        """
        lookup = {f'/panel/nodes/{n}/portal-identity' for n in self.cards.values()}
        setups = {f'/api/nodes/{n}/setup' for n in self.cards.values()}
        narrow = (method == 'GET' and path in lookup | {f'{CHAIN}/{self.batch}'}
                  or method == 'POST' and path in lookup | {p+'/probe' for p in lookup} | setups | {CHAIN})
        ordinary = (method == 'GET' and (path == '/api/nodes' or path in
                    {f'/api/nodes/{n}' for n in self.cards.values()} or
                    path == scenario.RESERVE+self.cards.get('R1', '') or
                    matches(scenario.OPERATIONS+vm_panel.OPERATION_ID+r'(?:/journal)?', path))
                    or method == 'POST' and path in ('/api/nodes', scenario.PREVIEW, scenario.DEPLOY)
                    or method == 'POST' and path == SNAPSHOT and type(body) is dict and set(body) == {'linkId'}
                    and body['linkId'] == getattr(self, 'committed_anchor', None))
        managed_node = getattr(self, '_managed_agent_wire', None)
        managed_sync = oid(managed_node) and managed_node in (self.cards.get('P'), self.cards.get('R2')) and body is None and (
            (method, path) in (('POST', f'/api/nodes/{managed_node}/sync'), ('GET', f'/api/nodes/{managed_node}/status')))
        need(narrow or ordinary or managed_sync, 'WIRE_SCOPE')
        need((method == 'POST' and path in lookup and matches(TAG, tag)) if tag is not None
             else not (method == 'POST' and path in lookup), 'WIRE_TAG')
        journaled = method == 'POST' and path in (scenario.PREVIEW, scenario.DEPLOY)
        need(matches(vm_panel.OPERATION_ID, operation) if journaled else operation is None, 'WIRE_OPERATION')
        write = method != 'GET'
        if write:
            self.note(phase+'-intent', **({'operationId': operation} if operation else {}))
        # A closed status/code projection is needed for the actual first stock
        # admission refusal. PanelSession.request intentionally hides all HTTP
        # statuses on mismatch; use its exact loopback connector and same ledger.
        session = self.session
        budget = self.left(scaled(cap))
        try:
            raw = json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode() if body is not None else None
            need(raw is None or write and len(raw) <= vm_panel.HTTP_LIMIT, 'WIRE_BODY')
            headers = {'Connection': 'close', 'Accept': 'application/json', 'Cookie': session._cookie,
                       'Sec-Fetch-Site': 'same-origin', 'Origin': f'http://{vm_panel.LO}:{vm_panel.PORTS["panel"]}'}
            if raw is not None:
                headers['Content-Type'] = 'application/json'
            if tag is not None:
                headers['If-Match'] = tag
            if operation is not None:
                headers.update({'X-Rebuild-Operation-Id': operation, 'X-Rebuild-Operation-Journal': '1'})
            if write:
                need(not session._unknown, 'WIRE_UNKNOWN')
                sent = method, path, hashlib.sha256(raw or b'').digest()
                need(sent not in session._spent and operation not in session._operations, 'WIRE_REPLAY')
                if before_dispatch is not None:
                    need(phase == 'profile-snapshot' and path == SNAPSHOT, 'WIRE_SCOPE')
                    before_dispatch()
                    budget = self.left(scaled(cap))
                session._spent.add(sent)
                if operation is not None:
                    session._operations.add(operation)
                headers['X-CSRF-Token'] = session._csrf
            opts = {'fixed': True, 'complete': True} if session._five_fixed else {}
            status, _, response = vm_panel._http_request(method, path, budget, headers, raw, **opts)
            self.left(scaled(cap))
        except (OSError, ValueError, http.client.HTTPException, RuntimeError, RecursionError):
            session._unknown |= write
            raise Hold('SIMPLE_FORK_BASELINE_'+phase.upper().replace('-', '_')+'_WIRE') from None
        try:
            if session._five_fixed:
                if status != expect:
                    vm_panel.capture_http_error(method, path, headers, status, fixed_code='PANEL_HTTP_STATUS')
                    reply = None
                else:
                    reply = vm_panel._fixed_json_reply(method, path, headers, status, response)
            else:
                reply = json.loads(response) if response else None
        except (ValueError, RecursionError, RuntimeError):
            reply = None
        if status != expect or reply is None:
            session._unknown |= write
            self.note(phase+'-http', status=status, **({'code': code} if (code := error_code(reply)) else {}))
            raise Hold('SIMPLE_FORK_BASELINE_'+phase.upper().replace('-', '_')+f'_HTTP_{status}')
        if write and type(reply) is dict and (reply.get('applyOutcome') == 'unknown' or
                type(reply.get('error')) is dict and reply['error'].get('outcome') == 'unknown'):
            session._unknown = True
            need(False, phase.upper().replace('-', '_')+'_UNKNOWN')
        return reply

    def snapshot(self):
        try:
            result = self.observe(self.left(scaled(10)))
            self.left(scaled(10))
        except Exception:
            raise Hold('SIMPLE_FORK_BASELINE_MAJORITY_READ') from None
        need(type(result) is dict and set(result) == {'cards', 'links', 'locks', 'profileSnapshots'}
             and type(result['cards']) is list and len(result['cards']) <= 5
             and type(result['links']) is list and len(result['links']) <= 3
             and type(result['locks']) is int and result['locks'] == 0
             and type(result['profileSnapshots']) is list and len(result['profileSnapshots']) <= 1, 'MAJORITY_SCOPE')
        return result

    def card(self, role, identity, key):
        xray = {'transport': 'tcp', 'security': 'none', 'flow': '',
                'inboundTag': 'vless-in', 'apiPort': 61000, 'agentPort': 62080, 'agentTls': True,
                'extraInbounds': []}
        public = {'name': role, 'type': 'xray', 'ip': identity.address, 'port': 443,
                  'cascadeRole': KINDS[role], 'groups': []}
        label = role.lower()
        log_access = self.access_logs
        card_xray = {**xray, **({'accessLogs': {'enabled': True}} if log_access else {})}
        created = self._wire('card-'+label, 'POST', '/api/nodes', expect=201,
                    body={**public, 'xray': card_xray, 'ssh': {'port': 22, 'username': 'root', 'privateKey': key}})
        node = created.get('_id') if type(created) is dict else None
        need(oid(node) and node not in self.cards.values(), 'CARD_ACK_'+role)
        self.cards[role] = node
        read = self._wire('card-read-'+label, 'GET', '/api/nodes/'+node)
        for row in (created, read):
            need(type(row) is dict and row.get('_id') == node and row.get('active') is True
                 and all(row.get(k) == v for k,v in public.items())
                 and type(row.get('xray')) is dict and all(row['xray'].get(k) == v for k,v in xray.items())
                 and (not log_access or row['xray'].get('accessLogs', {}).get('enabled') is True), 'CARD_READ_'+role)
        path = '/panel/nodes/'+node+'/portal-identity'
        before = self._wire('identity-read-'+label, 'GET', path)
        endpoint = {'host': identity.address, 'port': 22, 'username': 'root'}
        need(type(before) is dict and before.get('nodeId') == node and before.get('status') == 'unbound'
             and before.get('endpoint') == endpoint and matches(TAG, before.get('endpointTag')), 'IDENTITY_OPEN_'+role)
        fingerprint = 'SHA256:'+base64.b64encode(bytes.fromhex(identity.host_key_sha256)).decode().rstrip('=')
        probe = self._wire('identity-probe-'+label, 'POST', path+'/probe', body={}, cap=15)
        need(type(probe) is dict and probe.get('fingerprint') == fingerprint and probe.get('pinnedFingerprint') is None
             and probe.get('endpointTag') == before['endpointTag'] and probe.get('changed') is False, 'IDENTITY_PROBE_'+role)
        ack = self._wire('identity-pin-'+label, 'POST', path, body={'sshHostKeySha256': fingerprint},
                         tag=before['endpointTag'], cap=25)
        need(ack == {'nodeId': node, 'status': 'pinned'}, 'IDENTITY_ACK_'+role)
        after = self._wire('identity-read-'+label, 'GET', path)
        need(after == {**before, 'status': 'pinned', 'pinnedFingerprint': fingerprint}, 'IDENTITY_READ_'+role)
        self._cards(self.snapshot(), {role: identity}, exact=False)
        self.note('card-verified', role=role, nodeId=node)

    def _cards(self, snapshot, identities, *, exact=True):
        by_id = {row.get('id'): row for row in snapshot['cards'] if type(row) is dict}
        need(len(by_id) == len(snapshot['cards']) and
             (not exact or set(by_id) == set(self.cards.values())), 'CARD_MAJORITY_SCOPE')
        for role, i in identities.items():
            row = by_id.get(self.cards[role])
            need(type(row) is dict and {k: row.get(k) for k in ('id','name','address','kind','active','machineId','pin','port','username')}
                 == {'id': self.cards[role], 'name': role, 'address': i.address, 'kind': KINDS[role],
                     'active': True, 'machineId': i.machine_id, 'pin': i.host_key_sha256, 'port': 22, 'username': 'root'},
                 'CARD_MAJORITY_'+role)

    def setup(self, role):
        start = KINDS[role] != 'bridge'
        path = '/api/nodes/'+self.cards[role]
        ack = self._wire('setup-'+role.lower(), 'POST', path+'/setup',
                         body={'installHysteria': False, 'setupPortHopping': False, 'restartService': start}, cap=95)
        need(type(ack) is dict and ack.get('success') is True and 'error' not in ack and
             (not start or ack.get('xray_status') == 'online'), 'SETUP_ACK_'+role)
        read = self._wire('setup-read-'+role.lower(), 'GET', path)
        need(type(read) is dict and read.get('_id') == self.cards[role] and
             (read.get('status') == 'offline' if not start else read.get('agentVersion') == '1.5.1'), 'SETUP_READ_'+role)
        self.note('setup-verified', role=role, nodeId=self.cards[role])

    def sync_managed_agents(self, observe):
        """Initialize a missing stock agent store before any chain publication."""
        session = self.session
        need(not session._unknown and not getattr(session, '_managed_agent_opening_spent', False), 'AGENT_SYNC_SCOPE')
        session._managed_agent_opening_spent = True
        for role in ('P', 'R2'):
            phase = 'managed-agent-'+role.lower()
            state = observe(role, self.left(scaled(8)))
            need(state in ('ready', 'absent'), 'AGENT_SYNC_PREIMAGE')
            self.note(phase+'-'+state)
            if state == 'ready':
                continue
            opening = self.snapshot()
            node = self.cards[role]
            need(oid(node) and not opening['links'] and not opening['profileSnapshots'] and
                 any(card['id'] == node and card['name'] == role and card['kind'] == KINDS[role] and card['active'] is True
                     for card in opening['cards']), 'AGENT_SYNC_SCOPE')
            path = '/api/nodes/'+node
            self._managed_agent_wire = node
            spent = False
            try:
                initial = self._wire(phase+'-status', 'GET', path+'/status')
                need(type(initial) is dict and initial.get('name') == role, 'AGENT_SYNC_STATUS')
                spent = True
                ack = self._wire(phase+'-sync', 'POST', path+'/sync', cap=15)
                need(type(ack) is dict and ack.get('success') is True and 'error' not in ack, 'AGENT_SYNC_ACK')
                end = time.monotonic()+self.left(scaled(45))
                while (left := end-time.monotonic()) > 0:
                    row = self._wire(phase+'-verify', 'GET', path+'/status', cap=min(5, left/scaled(1)))
                    need(type(row) is dict and row.get('name') == role, 'AGENT_SYNC_STATUS')
                    last = row.get('lastSync')
                    first = initial.get('lastSync')
                    if (row.get('status') == 'online' and matches(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', last) and
                            (first is None or type(first) is str and last > first) and not row.get('lastError')):
                        current = observe(role, self.left(min(scaled(8),end-time.monotonic())))
                        need(current in ('absent','ready'), 'AGENT_SYNC_POSTIMAGE')
                        if current == 'ready' and self.observe(self.left(min(scaled(8),end-time.monotonic()))) == opening:
                            need(observe(role, self.left(min(scaled(8),end-time.monotonic()))) == 'ready', 'AGENT_SYNC_POSTIMAGE')
                            self.note(phase+'-synced')
                            break
                    time.sleep(min(.25,max(0,end-time.monotonic())))
                else:
                    need(False,'AGENT_SYNC_SETTLEMENT')
            except Exception:
                session._unknown |= spent
                raise
            finally:
                self._managed_agent_wire = None

    def prepare_reserve(self, captured, observe, observe_primary, retain):
        """Observe the unlinked candidate under the applied anchor, then prepare its card."""
        panel = self.session
        need(not getattr(panel, '_simple_fork_reserve_spent', False) and not panel._unknown,
             'RESERVE_CARD_ALREADY_SPENT')
        panel._simple_fork_reserve_spent = True
        p = captured.plan
        node = p.reserve
        applied = panel._simple_fork_baseline_ack

        def scope():
            snap = self.snapshot()
            by_id = {row['id']: row for row in snap['links']}
            need(len(snap['links']) == len(by_id) == 3 and set(by_id) == {r[3] for r in applied.links} and
                 all(by_id[lid].get('source') == self.cards[listener] and by_id[lid].get('target') == self.cards[dialer]
                     and by_id[lid].get('tunnelPort') == port and by_id[lid].get('mainSha256') == pin
                     and by_id[lid].get('active') is True and by_id[lid].get('reserved') is False
                     and by_id[lid].get('applied') is not None and scenario.hexstr(by_id[lid].get('businessSha256'), 64)
                     and by_id[lid].get('status') in ('deployed','online','offline')
                     for dialer,listener,port,lid,pin in applied.links)
                 and len(snap['profileSnapshots']) == 1, 'RESERVE_CARD_UNLINKED')
            # The minute health sweep can change status without editing a link.
            return {**snap, 'links': [{k:v for k,v in row.items() if k != 'status'} for _,row in sorted(by_id.items())]}

        def read(stage):
            try:
                row = observe(stage, self.left(scaled(10)))
                self.left(scaled(10))
            except Exception:
                raise Hold('SIMPLE_FORK_BASELINE_RESERVE_CARD_NATIVE_'+stage.upper()) from None
            need(vm_guest.valid_r2_profile_sample(row, stage), 'RESERVE_CARD_NATIVE_'+stage.upper())
            return row

        def post(phase, path, body, operation, *, expect=200, cap=30):
            self.note(phase+'-intent', operationId=operation)
            try:
                return panel.request('POST', path, expect=expect, json_body=body, operation_id=operation,
                                     timeout=self.left(scaled(cap)))
            except vm_panel._ExerciseRefusal as exc:
                # The connector already saved the bounded public error, if any.
                step = phase.removeprefix('r2-').upper().replace('-', '_')
                raise Hold('SIMPLE_FORK_BASELINE_RESERVE_'+step+'_WIRE') from exc

        try:
            self.reserve_opening(p)
            opening = scope()
            before = read('before')
            r1 = observe_primary('before', self.left(scaled(10)))
            need(vm_guest.valid_r1_preparation_sample(r1) and r1['mainSha256'] == captured.links[1][4],
                 'RESERVE_PRIMARY_NATIVE')
            observation = str(uuid4())
            refusal = post('r2-observation', scenario.PREVIEW,
                           {'intent':'reserve-add-observation','linkId':p.anchor,'reserveNodeId':node}, observation, expect=409)
            need(type(refusal) is dict and refusal.keys() == {'error'} and type(refusal['error']) is dict and
                 refusal['error'].get('code') == RESERVE_BRIDGE_MISSING and not panel._unknown, 'RESERVE_OBSERVATION')
            self.journal(observation, 'preview', terminal='failed', error='refused')
            need(scope() == opening, 'RESERVE_OBSERVATION_WRITE')
            self.note('r2-observation-refused', operationId=observation)
            preview_id = str(uuid4())
            selector = {'nodeId': node}
            preview = post('r2-card-preview', scenario.PREVIEW, selector, preview_id)
            need(type(preview) is dict and preview.keys() == {'allowed', 'nodes', 'previewId', 'idleRelayPreparation'} and
                 type(preview['idleRelayPreparation']) is dict and preview['idleRelayPreparation'].keys() == {'nodeId','mainRestart'} and
                 preview['idleRelayPreparation']['nodeId'] == node and preview['idleRelayPreparation']['mainRestart'] is True and
                 preview['allowed'] is True and scenario.hexstr(preview['previewId'], 128), 'RESERVE_CARD_PREVIEW')
            nodes = preview['nodes']
            need(type(nodes) is list and len(nodes) == 1 and type(nodes[0]) is dict and
                 nodes[0].keys() == {'nodeId', 'profiles'} and nodes[0]['nodeId'] == node, 'RESERVE_CARD_SCOPE')
            profiles = nodes[0]['profiles']
            need(type(profiles) is list and len(profiles) == 2 and all(type(row) is dict for row in profiles),
                 'RESERVE_CARD_SCOPE')
            main, bridge = profiles
            change = main.get('change')
            need(change in ('unchanged', 'replace') and main == {
                     'profile': 'main', 'change': change, 'protectedChanged': False,
                     'sections': [] if change == 'unchanged' else ['outbounds', 'routing']} and bridge == {
                     'profile': 'bridge', 'change': 'create', 'protectedChanged': False,
                     'sections': ['inbounds', 'log', 'outbounds', 'routing']} and
                 main['protectedChanged'] is False and bridge['protectedChanged'] is False, 'RESERVE_CARD_PROFILE_DELTA')
            self.journal(preview_id, 'preview')
            need(scope() == opening, 'RESERVE_CARD_PREVIEW_WRITE')
            self.note('r2-card-preview-verified', operationId=preview_id)
            need(self.left(scaled(90)) >= scaled(90), 'RESERVE_CARD_APPLY_BUDGET')
            apply_id = str(uuid4())
            ack = post('r2-card-apply', scenario.DEPLOY, {**selector, 'expectedPreview': preview['previewId']}, apply_id, cap=60)
            need(ack == {**preview, 'operationId': apply_id, 'status': 'succeeded', 'executionMode': 'rebuild'} and
                 ack['allowed'] is True, 'RESERVE_CARD_APPLY_ACK')
            self.note('r2-card-apply-ack', operationId=apply_id)
            need(self._wire('r2-card-status', 'GET', scenario.OPERATIONS+apply_id)
                 == {'operationId': apply_id, 'status': 'succeeded'}, 'RESERVE_CARD_APPLY_STATUS')
            self.journal(apply_id, 'apply')
            after = read('after')
            need(after['mainChange'] == change and (after['boot'],after['dmi']) == (before['boot'],before['dmi']) and
                 observe_primary('after', self.left(scaled(10))) == r1 and scope() == opening, 'RESERVE_CARD_READBACK')
            self.reserve_opening(p)
            proof = {'kind': 'r2-card-preparation', 'nodeId': node, 'anchorLinkId': p.anchor,
                     'baselineOperationId': applied.apply_operation_id, 'observationOperationId': observation,
                     'previewOperationId': preview_id, 'operationId': apply_id, 'before': before, 'after': after, 'r1': r1}
            raw = json.dumps(proof, sort_keys=True, separators=(',', ':')).encode()
            pin = hashlib.sha256(raw).hexdigest()
            retain(pin, raw)
            self.note('r2-card-prepared', operationId=apply_id, evidenceSha256=pin)
        except Exception:
            panel._unknown = True
            raise

    def _links(self, snapshot, draft, ids, applied):
        by_id = {r.get('id'): r for r in snapshot['links'] if type(r) is dict}
        need(len(by_id) == len(snapshot['links']) == len(ids) and set(by_id) == set(ids), 'LINK_SCOPE')
        for lid, wanted in zip(ids, draft['links']):
            row = by_id[lid]
            need(row.get('source') == wanted['portalNodeId'] and row.get('target') == wanted['bridgeNodeId']
                 and row.get('active') is True and row.get('autoDeploy') is False and
                 all(row.get(k) == wanted[k] for k in ('mode', 'tunnelProtocol', 'tunnelTransport', 'tunnelPort',
                                                       'ipVersion', 'priority', 'tunnelSecurity', 'tunnelEncryption')) and
                 row.get('dualStack') is not True and row.get('reserved') is False, 'LINK_MAJORITY_SHAPE')
            if lid == ids[0]:
                need(row.get('returnDelaySec', STOCK_DWELL_SECONDS) == STOCK_DWELL_SECONDS, 'LINK_DWELL')
            geo = row.get('geoRouting')
            need(geo == wanted['geoRouting'] if 'geoRouting' in wanted else
                 geo is None or type(geo) is dict and geo.get('enabled') is not True and
                 not geo.get('domains') and not geo.get('geoip'), 'LINK_GEO')
            if not applied:
                need(row.get('status') == 'pending' and 'applied' in row and row['applied'] is None and
                     row.get('epoch') is None and row.get('mainSha256') is None, 'LINK_DRAFT_SETTLEMENT')
            else:
                need(row.get('status') in ('deployed', 'online', 'offline') and scenario.hexstr(row.get('epoch'), 32)
                     and scenario.hexstr(row.get('mainSha256'), 64) and matches(BOOT, row.get('tunnelUuid')) and
                     row.get('applied') == {'listener': row['source'], 'mode': 'reverse', 'protocol': 'vless',
                                           'port': row['tunnelPort'], 'uuid': row['tunnelUuid']}, 'LINK_APPLIED_SETTLEMENT')
        if applied:
            need(by_id[ids[1]]['mainSha256'] == by_id[ids[2]]['mainSha256'], 'LINK_SOURCE_PIN')
        return by_id

    def journal(self, operation, kind, *, terminal='succeeded', error=None):
        path = scenario.OPERATIONS+operation+'/journal'
        end = time.monotonic()+self.left(scaled(10))
        while True:
            left = end-time.monotonic()
            need(left > 0, 'JOURNAL_TIMEOUT')
            row = self._wire(kind+'-journal', 'GET', path, cap=left / scaled(1))
            need(type(row) is dict and row.get('operationId') == operation and row.get('kind') == kind
                 and row.get('status') in ('running', terminal), 'JOURNAL')
            if row['status'] == terminal:
                need(row.get('error') == error, 'JOURNAL')
                return
            time.sleep(max(0, min(.15, end-time.monotonic())))

    def reserve_opening(self, p):
        rows = self._wire('reserve-opening', 'GET', scenario.RESERVE+p.primary)
        chains = rows.get('chains') if type(rows) is dict else None
        need(type(chains) is list and len(chains) == 1 and type(chains[0]) is dict, 'RESERVE_OPENING')
        row = chains[0]
        need(all(k in row and row[k] == v for k,v in {'linkId':p.anchor, 'gatewayId':p.default,
             'geoGatewayId':p.geo, 'reserveNodeId':None, 'appliedReserveNodeId':None}.items())
             and type(row.get('options')) is list and len(row['options']) == 1 and type(row['options'][0]) is dict
             and row['options'][0].get('nodeId') == p.reserve, 'RESERVE_OPENING')

    def deploy(self, inputs, dw, targets, limits, portal_restart):
        draft = chain_request(self.cards, self.batch, targets[0], dw)
        ack = self._wire('chain-save', 'POST', CHAIN, body=draft, cap=30)
        ids = ack.get('linkIds') if type(ack) is dict else None
        need(type(ids) is list and len(ids) == 3 and all(map(oid, ids)) and len(set(ids)) == 3
             and not (set(ids) & set(self.cards.values())) and ack == {
                 'batchId': self.batch, 'linkId': ids[0], 'linkIds': ids, 'reserveRelayId': None, 'desiredSaved': True}, 'CHAIN_ACK')
        need(self._wire('chain-read', 'GET', CHAIN+'/'+self.batch) == ack, 'CHAIN_READ')
        staged = self.snapshot()
        self._cards(staged, inputs)
        need(staged['profileSnapshots'] == [], 'CHAIN_NOT_PRISTINE')
        self._links(staged, draft, ids, False)
        self.note('chain-draft-verified', batchId=self.batch, linkIds=ids.copy())
        preview_op, apply_op = str(uuid4()), str(uuid4())
        selector = {'linkId': ids[0]}
        preview = self._wire('preview', 'POST', scenario.PREVIEW, body=selector, operation=preview_op, cap=120)
        if type(preview) is dict and preview.get('allowed') is not True:
            self.note('preview-refused', operationId=preview_op, **({'code': code} if (code := error_code(preview)) else {}))
        ticket = preview.get('previewId') if type(preview) is dict else None
        need(type(preview) is dict and preview.get('allowed') is True and 'error' not in preview and
             scenario.hexstr(ticket, 128) and not any(preview.get(k) for k in ('transitBlocked', 'noChanges',
                 'clientChanges', 'clientChangesConfirmable', 'acceptClientChanges', 'portalRestart', 'reserveRestart')),
             'PREVIEW_REFUSED')
        rows = preview.get('nodes')
        expected = {self.cards[k] for k in ('P','R1','A','B')}
        covered, changed = set(), set()
        need(type(rows) is list and len(rows) == len(expected), 'PREVIEW_SCOPE')
        for row in rows:
            need(type(row) is dict and oid(row.get('nodeId')) and row['nodeId'] in expected - covered and
                 not row.get('routingServiceRequired'), 'PREVIEW_SCOPE')
            nid, profiles = row['nodeId'], row.get('profiles')
            need(type(profiles) is list and len(profiles) == 2 and all(type(p) is dict and
                 p.get('profile') in ('main','bridge') and p.get('change') in ('create','replace','unchanged') and
                 p.get('protectedChanged') is False for p in profiles) and
                 {p['profile'] for p in profiles} == {'main', 'bridge'}, 'PREVIEW_PROTECTED')
            changed.update((nid, p['profile']) for p in profiles if p['change'] != 'unchanged')
            covered.add(nid)
        need({(self.cards[k], slot) for k, slot in (('P','main'),('R1','main'),('A','bridge'),('B','bridge'))}
             <= changed, 'PREVIEW_PROFILE_DELTA')
        self.journal(preview_op, 'preview')
        need(self.left(scaled(180)) >= scaled(20), 'APPLY_BUDGET')
        self.note('preview-verified', operationId=preview_op)
        result = self._wire('apply', 'POST', scenario.DEPLOY, body={**selector, 'expectedPreview': ticket},
                            operation=apply_op, cap=180)
        need(type(result) is dict and {k: result.get(k) for k in ('allowed', 'executionMode', 'status', 'operationId', 'previewId')}
             == {'allowed': True, 'executionMode': 'rebuild', 'status': 'succeeded', 'operationId': apply_op, 'previewId': ticket}
             and result.get('allowed') is True and 'error' not in result, 'APPLY_ACK')
        self.note('apply-ack', operationId=apply_op)
        need(self._wire('apply-status', 'GET', scenario.OPERATIONS+apply_op)
             == {'operationId': apply_op, 'status': 'succeeded'}, 'APPLY_STATUS')
        self.journal(apply_op, 'apply')
        plan = scenario.Plan(ids[0], *(self.cards[r] for r in ROLES), *targets, dw, limits, portal_restart)
        self.reserve_opening(plan)
        # Bracket the majority observation on P's clock, after Apply status and journal.
        read_start = time.time_ns()
        settled = self.snapshot()
        settled_read_unix_ns = read_start, time.time_ns()
        self._cards(settled, inputs)
        links = self._links(settled, draft, ids, True)
        result = Baseline(plan,
            tuple((dst, src, port, lid, links[lid]['mainSha256']) for (src,dst,port), lid in
                  ((EDGES[i], ids[i]) for i in (0,2,1))), preview_op, apply_op, self.batch,
            settled_read_unix_ns=settled_read_unix_ns)
        self.note('baseline-settled', operationId=apply_op, previewOperationId=preview_op, batchId=self.batch, linkIds=ids.copy())
        return result


def prepare(session, identify, private_key, readback, *, geo_target, default_target, dwell_seconds=10,
            portal_restart=True, limits=scenario.Limits(), timeout=240, record=lambda _: None,
            before_setup=None, access_logs=False, managed_agent_store=None):
    """Prepare once inside vm_panel.probe(exercise=...). Return Baseline, not a live claim.

    identify(challenge, timeout) returns tuple[Identity,...] in ROLES order from
    exact guest-owner observations. readback(timeout) performs an independent
    primary-majority read (see snapshot/_cards/_links for the safe projection).
    The owner retains the corresponding original serial boots and checks that
    the challenged DMI and boot IDs match the original guest generations.
    Optional owner hook before_setup(portal_id, timeout) admits the fixture's
    subscriber before stock P Setup freezes the protected starting MAIN;
    the baseline hands it neither credentials nor the HTTP session.
    """
    targets = (geo_target, default_target)
    host = r'(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}'
    need(all(type(t) is scenario.Target and matches(host, t.host) and len(t.host) <= 253 and
             scenario.hexstr(t.tls_sha256, 64) for t in targets) and geo_target.host != default_target.host
         and type(portal_restart) is bool and type(dwell_seconds) is int and dwell_seconds == STOCK_DWELL_SECONDS
         and type(limits) is scenario.Limits and type(timeout) in (int,float) and 1 <= timeout <= scaled(vm_panel.MAX_PANEL_SECONDS)
         and callable(identify)
         and (before_setup is None or callable(before_setup)) and type(access_logs) is bool
         and (managed_agent_store is None or portal_restart is True and callable(managed_agent_store))
         and type(private_key) is str and 64 <= len(private_key) <= 16384
         and private_key.startswith('-----BEGIN OPENSSH PRIVATE KEY-----\n') and
         private_key.endswith('-----END OPENSSH PRIVATE KEY-----\n'), 'INPUTS')
    book = _Book(session, timeout, readback, record)
    book.access_logs = access_logs
    challenge = uuid4().hex
    try:
        need(not getattr(session, '_simple_fork_baseline_spent', False), 'ALREADY_SPENT')
        session._simple_fork_baseline_spent = True
        try:
            observed = identify(challenge, book.left(scaled(40)))
            book.left(scaled(40))
        except Exception:
            raise Hold('SIMPLE_FORK_BASELINE_PINNED_SSH') from None
        need(type(observed) is tuple and len(observed) == 5, 'IDENTITY_ROSTER')
        for role, row in zip(ROLES, observed):
            need(type(row) is Identity and row.role == role and row.challenge == challenge and row.address == ADDRESSES[role]
                 and scenario.hexstr(row.machine_id, 32) and scenario.hexstr(row.host_key_sha256, 64)
                 and matches(BOOT, row.boot_id) and matches(BOOT, row.dmi), 'IDENTITY_'+role)
        need(all(len({getattr(row,k) for row in observed}) == 5 for k in ('machine_id','host_key_sha256','boot_id','dmi')),
             'IDENTITY_ALIAS')
        inputs = dict(zip(ROLES, observed))
        need(book.snapshot() == {'cards': [], 'links': [], 'locks': 0, 'profileSnapshots': []}, 'OPENING_MAJORITY')
        need(book._wire('opening-cards', 'GET', '/api/nodes') == [], 'OPENING_CARDS')
        for role in ROLES:
            book.card(role, inputs[role], private_key)
        private_key = None
        if before_setup is not None:
            try:
                before_setup(book.cards['P'], book.left(scaled(30)))
                book.left(scaled(30))
            except Exception:
                raise Hold('SIMPLE_FORK_BASELINE_BEFORE_SETUP') from None
        for role in ROLES:
            book.setup(role)
        if managed_agent_store is not None:
            book.sync_managed_agents(managed_agent_store)
        outcome = book.deploy(inputs, dwell_seconds, targets, limits, portal_restart)
        session._simple_fork_baseline_ack = outcome
        return outcome
    except Hold:
        session._unknown = True
        raise
    except Exception:
        session._unknown = True
        raise Hold('SIMPLE_FORK_BASELINE_LOCAL') from None


def capture_snapshot(session, baseline, readback, *, timeout=100, record=lambda _: None, before_dispatch=None):
    """Stock applied-profile capture after R1 setup; insertion may fence the send.

    The returned Baseline may issue Enrollment. Only the same acknowledged
    session and exact anchor may submit the capture; no repair or retry.
    """
    need(type(baseline) is Baseline and getattr(session, '_simple_fork_baseline_ack', None) is baseline
         and not baseline.snapshot_verified and not getattr(session, '_simple_fork_profile_capture_spent', False),
         'SNAPSHOT_SCOPE')
    book = _Book(session, timeout, readback, record)
    p = baseline.plan
    book.committed_anchor = p.anchor
    session._simple_fork_profile_capture_spent = True
    try:
        hooks = {} if before_dispatch is None else {'before_dispatch':before_dispatch}
        ack = book._wire('profile-snapshot', 'POST', SNAPSHOT, body={'linkId': p.anchor}, cap=90, **hooks)
        need(ack == {'status': 'prepared'}, 'SNAPSHOT_ACK')
        read = book.snapshot()
        by_id = {r.get('id'): r for r in read['links'] if type(r) is dict}
        need(set(by_id) == {link[3] for link in baseline.links} and len(read['links']) == 3
             and all(by_id[link[3]].get('mainSha256') == link[4] and by_id[link[3]].get('reserved') is False
                     and by_id[link[3]].get('applied') is not None for link in baseline.links), 'SNAPSHOT_LINKS')
        need(len(read['profileSnapshots']) == 1 and type(read['profileSnapshots'][0]) is dict, 'SNAPSHOT_READ')
        saved = read['profileSnapshots'][0]
        profiles = saved.get('profiles')
        roster = {p.portal, p.primary, p.geo, p.default}
        need(type(saved.get('nodeIds')) is list and sorted(saved['nodeIds']) == sorted(roster)
             and type(saved.get('linkIds')) is list and sorted(saved['linkIds']) == sorted(by_id)
             and type(profiles) is list and len(profiles) == 8, 'SNAPSHOT_ROSTER')
        rows = {}
        for row in profiles:
            need(type(row) is dict and row.get('nodeId') in roster and row.get('profile') in ('main', 'bridge')
                 and scenario.hexstr(row.get('sha256'), 64), 'SNAPSHOT_PROFILE')
            slot = row['nodeId'], row['profile']
            need(slot not in rows and ('installBaseMainSha256' not in row or slot == (p.primary, 'main')),
                 'SNAPSHOT_PROFILE_SCOPE')
            rows[slot] = row
        portal_main, relay_main = rows[p.portal, 'main'], rows[p.primary, 'main']
        need(portal_main['sha256'] == baseline.links[0][4] and
             relay_main.get('installBaseMainSha256', relay_main['sha256']) == baseline.links[1][4], 'SNAPSHOT_PINS')
        effective = (baseline.links[0], *(row[:4]+(relay_main['sha256'],) for row in baseline.links[1:]))
        book.note('profile-snapshot-verified', operationId=baseline.apply_operation_id)
        captured = replace(baseline, links=effective, snapshot_verified=True)
        session._simple_fork_captured = captured
        return captured
    except Hold:
        session._unknown = True
        raise
    except Exception:
        session._unknown = True
        raise Hold('SIMPLE_FORK_BASELINE_SNAPSHOT_LOCAL') from None


def prepare_reserve(session, captured, readback, *, timeout, reserve_observe, primary_observe, retain, record=lambda _: None):
    need(type(captured) is Baseline and captured.snapshot_verified and timeout > 0 and
         getattr(session, '_simple_fork_captured', None) is captured, 'RESERVE_CARD_BASELINE')
    book = _Book(session, timeout, readback, record)
    p = captured.plan
    book.cards = dict(zip(ROLES, (p.portal,p.primary,p.reserve,p.geo,p.default)))
    book.prepare_reserve(captured, reserve_observe, primary_observe, retain)


_INSERT_CARD_PROJECTOR = r'''
// Start with rebuildMainPublicationEvidence.nodeTelemetry. This test pins
// the user-editable maxOnlineUsers capacity and splits traffic by writer.
const topTelemetry = new Set(['status','lastError','lastSync','xrayVersion','agentVersion','agentStatus',
    'agentLastSeen','onlineUsers','healthFailures','updatedAt']);
const nestedTelemetry = new Set([
    'traffic.tx','traffic.rx','traffic.lastUpdate', // syncService.collectXrayTrafficStats
    'xray.accessLogs.lastBatchAt','xray.accessLogs.status', // accessLogsIngest.touchNode
    'xray.accessLogs.lastError','xray.accessLogs.lastReconcileAt', // accessLogs/provisionService
]);
const ordered = o => Object.fromEntries(Object.keys(o).sort().map(k => [k,o[k]]));
const cardHash = (value, encoding='hex') => createHash('sha256').update(JSON.stringify(value)).digest(encoding);
const keyText = new TextDecoder('utf-8', {fatal:true,ignoreBOM:true});
function insertCardEntry(raw) {
    const settings = Object.create(null), telemetry = Object.create(null);
    const branches = ['xray','xray.accessLogs','ssh','traffic'];
    let id;
    function scan(doc, parent='') {
        const unusual = Object.create(null), seen = new Set();
        // Use the locked driver's raw BSON; decoding and reserializing can
        // silently change valid BSON (e.g. regex flags, scalar subtypes).
        for (const [type,keyAt,keySize,at,size] of BSON.onDemand.parseToElements(doc)) {
            const key = keyText.decode(doc.subarray(keyAt,keyAt+keySize));
            if (seen.has(key)) throw Error('INSERT_CARD_DUPLICATE_KEY');
            seen.add(key);
            const value = doc.subarray(at,at+size);
            const pin = () => cardHash([type,value.toString('base64')],'base64url');
            if (!parent && key === '_id') {
                if (type !== BSON.BSONType.objectId || size !== 12) throw Error('INSERT_CARD_ID_TYPE');
                id = value.toString('hex');
            }
            if (key.length > 48 || !/^[A-Za-z_]/.test(key) || /[^A-Za-z0-9_-]/.test(key)) {
                unusual[key] = pin();
                continue;
            }
            const name = parent ? parent+'.'+key : key;
            if ((!parent && topTelemetry.has(key)) || nestedTelemetry.has(name)) {
                telemetry[name] = pin();
            } else if (branches.includes(name) && type === BSON.BSONType.object) {
                // Fresh fixture cards already carry these containers. Pin
                // presence/type separately, including explicitly empty BSON.
                settings[name] = cardHash([type],'base64url');
                scan(value,name);
            } else {
                settings[name] = pin();
            }
        }
        // No unbounded/map keys on the wire. Still bind their names and values.
        if (Object.keys(unusual).length) settings[parent ? parent+'.$other' : '$other'] = cardHash(ordered(unusual),'base64url');
    }
    if (!(raw instanceof Uint8Array)) throw Error('INSERT_CARD_NOT_RAW');
    scan(Buffer.from(raw.buffer,raw.byteOffset,raw.byteLength));
    if (!id) throw Error('INSERT_CARD_ID_MISSING');
    if (Object.keys(settings).length > 160) throw Error('INSERT_CARD_FIELD_BOUND');
    return [id,{settingsSha256:cardHash(ordered(settings)),telemetrySha256:cardHash(ordered(telemetry)),settings,telemetry}];
}
'''

_READ_MAJORITY = r'''
const { MongoClient } = require('mongodb');
const { createHash } = require('node:crypto');
const { BSON } = require('mongodb');
''' + _INSERT_CARD_PROJECTOR + r'''
const { uri, name, replica, member, wiresOnly, insert } = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const client = new MongoClient(uri, { retryReads: false, readPreference: 'primary',
    readConcern: { level: 'majority' }, maxPoolSize: 2, serverSelectionTimeoutMS: 2500 * Number(process.env.TCG_SLOWDOWN || 1) });
const pick = (object, keys) => Object.fromEntries(keys.filter(key => Object.hasOwn(object, key))
    .map(key => [key, object[key]]));
(async () => {
    try {
        const db = client.db(name), admin = db.admin();
        const check = async () => {
            const hello = await admin.command({ hello: 1 });
            const cfg = await admin.command({ replSetGetConfig: 1, commitmentStatus: true });
            if (!hello.isWritablePrimary || hello.me !== member || hello.primary !== member ||
                hello.hosts?.length !== 1 || hello.hosts[0] !== member || cfg.commitmentStatus !== true ||
                cfg.config?._id !== hello.setName || String(cfg.config.settings.replicaSetId) !== replica) throw Error();
        };
        await check();
        const session = client.startSession({ causalConsistency: false });
        let out;
        try {
            session.startTransaction({ readPreference: 'primary', readConcern: { level: 'snapshot' },
                writeConcern: { w: 'majority' }, maxCommitTimeMS: 2500 });
            const base = { session, maxTimeMS: 2500 };
            const find = (collection, limit, projection, opts) => db.collection(collection)
                .find({}, { ...base, limit, projection, ...opts }).toArray();
            const cols = fields => Object.fromEntries(fields.split(' ').map(k => [k, 1]));
            if (wiresOnly) {
                const rows = await find('cascadelinks', 7, cols('_id portalNode bridgeNode active mode ipVersion dualStack tunnelProtocol tunnelTransport tunnelPort rebuildApplied.port rebuildApplied.mode rebuildApplied.protocol rebuildApplied.listener rebuildRelayReserveFor rebuildAppliedRelayReserve'));
                out = rows.map(r => ({id: String(r._id), source: String(r.portalNode), target: String(r.bridgeNode),
                    active: r.active, mode: r.mode, ipVersion: r.ipVersion, dualStack: r.dualStack,
                    protocol: r.tunnelProtocol, transport: r.tunnelTransport, port: r.tunnelPort,
                    applied: r.rebuildApplied && {...r.rebuildApplied, listener: String(r.rebuildApplied.listener)},
                    owner: r.rebuildRelayReserveFor == null ? null : String(r.rebuildRelayReserveFor),
                    selection: r.rebuildAppliedRelayReserve == null ? null : Object.fromEntries(
                        Object.entries(pick(r.rebuildAppliedRelayReserve, ['nodeId','inboundLinkId','outboundLinkId','geoOutboundLinkId']))
                            .map(([k,v]) => [k,String(v)]))}));
            } else {
            const cards = await find('hynodes', 6, cols('_id name ip cascadeRole active machineId sshHostKeySha256 ssh.port ssh.username'));
            const links = await find('cascadelinks', insert ? 6 : 4);
            const { linkSnapshotBytes } = require('./src/services/rebuildLinkSnapshot');
            const locks = await find('c3_rebuild_locks', 1, { _id: 1 });
            const snapshots = await find('c3_rebuild_applied_profile_snapshots', 2, cols('nodes links profiles.nodeId profiles.profile profiles.sha256 profiles.installBaseMainSha256'));
            out = {
                cards: cards.map(r => ({ id: String(r._id), name: r.name, address: r.ip, kind: r.cascadeRole,
                    active: r.active, machineId: r.machineId, pin: r.sshHostKeySha256, port: r.ssh?.port,
                    username: r.ssh?.username })),
                links: links.map(r => ({ id: String(r._id), source: String(r.portalNode), target: String(r.bridgeNode),
                    businessSha256: createHash('sha256').update(linkSnapshotBytes(r))
                        .update(linkSnapshotBytes({ editBadge: r.rebuildDesiredEdited })).digest('hex'),
                    ...pick(r, ['active', 'status', 'autoDeploy', 'mode', 'ipVersion', 'priority', 'tunnelProtocol',
                        'tunnelTransport', 'tunnelPort', 'tunnelSecurity', 'tunnelEncryption', 'dualStack', 'returnDelaySec',
                        'geoRouting', 'tunnelUuid']), epoch: r.rebuildApplyEpoch, mainSha256: r.rebuildAppliedMainSha256,
                    applied: r.rebuildApplied && { ...r.rebuildApplied, listener: String(r.rebuildApplied.listener) },
                    reserved: [r.rebuildRelayReserve, r.rebuildAppliedRelayReserve, r.rebuildRelayReserveFor, r.lifecycle]
                        .some(value => value != null) || r.rebuildDelete === true })),
                locks: locks.length,
                profileSnapshots: snapshots.map(r => ({nodeIds: r.nodes.map(([id]) => id),
                    linkIds: r.links.map(([id]) => id), profiles: r.profiles})),
            };
            if (insert) {
                const forbidden = ['relayl2tpstates', 'l2tpusers', 'l2tpoperations', 'nodeoperationlocks'];
                const counts = [];
                for (const c of forbidden) counts.push((await find(c, 1, {_id: 1})).length);
                out.insert = {
                    forbidden: counts,
                    // Full BSON read. Only commitments leave the Mongo reader.
                    cardPins: (await find('hynodes', 6, undefined, {raw:true})).map(insertCardEntry),
                };
            }
            }
            await session.commitTransaction();
        } finally { await session.endSession(); }
        await check();
        process.stdout.write(JSON.stringify(out));
    } finally { await client.close(); }
})().catch(() => { process.exitCode = 1; });
'''


def majority_reader(runtime, app, env, uid, *, uri, db, replica, verify, wires_only=False, insert=False):
    """Bind the read-only observer to vm_panel's original probe identity.

    Use original bootstrap uri/db/replica and an owner callback checking the
    exact mongod child and panel session. Node connects only to the fixed
    enrolled loopback member. The private Mongo input travels only on stdin.
    """
    member = f'{vm_panel.LO}:{vm_panel.PORTS["mongo"]}'
    need(matches(r'c3_testb_[a-f0-9]{24}', db) and scenario.hexstr(replica, 24) and callable(verify)
         and uri == f'mongodb://{member}/{db}?replicaSet=testb_{db.rsplit("_",1)[1]}&w=majority', 'MONGO_BINDING')
    need(type(insert) is bool and not (insert and wires_only), 'MONGO_READER_SCOPE')
    wire = json.dumps({'uri': uri, 'name': db, 'replica': replica, 'member': member,
                       'wiresOnly': wires_only, 'insert': insert}).encode()

    def readback(timeout):
        verify()
        proc = subprocess.run([runtime/'bin/node', '-e', _READ_MAJORITY], cwd=app, env={**env, **timing_env()}, user=uid, group=uid,
            extra_groups=() if uid is not None else None, input=wire, capture_output=True,
            timeout=timeout, umask=0o077)
        verify()
        cap = 128*1024 if insert else 32768  # insert adds bounded per-field commitments, not documents
        need(proc.returncode == 0 and not proc.stderr and 0 < len(proc.stdout) <= cap, 'MONGO_READ')
        return json.loads(proc.stdout)

    return readback
