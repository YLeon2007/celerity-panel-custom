"""Joined TEST B simple-fork book, called inside vm_panel.probe(exercise=...).

The caller owns the five guests, installs the baseline and an active R1 PPP
client, and connects two independent read/control adapters. This module does
not enroll cards, start guests, manufacture observations, or accept a fixture
file. Neither adapter receives the panel session, cookie or CSRF token.
"""
from contextlib import AbstractContextManager, contextmanager, suppress
from dataclasses import dataclass
import re
import time
from typing import Callable, Literal, NoReturn, Protocol
from uuid import uuid4

import r1_ppp_runner
import vm_panel
from vm_timing import TEST_TUNNEL_PORTS, max_cut_seconds, scaled

MAX_CUT_SECONDS = max_cut_seconds()
NS = 1_000_000_000
RECOVERY_SAMPLE_GAP_NS = 1_250_000_000  # two periods of the stock grouped controller
ROLES = {'P', 'R1', 'R2', 'A', 'B'}
CASCADE = '/api/cascade'
RESERVE = CASCADE + '/rebuild/relay-reserve/'
PREVIEW = CASCADE + '/rebuild/preview'
DEPLOY = CASCADE + '/topology/deploy'
OPERATIONS = CASCADE + '/rebuild/operations/'
PAIRS = (('R1', 'P'), ('A', 'R1'), ('B', 'R1'))  # reverse carrier dialer, listener
FAULT_LABELS = ('p-r1', 'r1-a', 'r1-b')
PPP_LABELS = ('baseline', 'before-add', 'after-add', *(
    f'{leg}-{stage}' for leg in FAULT_LABELS for stage in ('before', 'reserve', 'released', 'returned')
), 'before-remove', 'after-remove', 'verified')


class Hold(RuntimeError):
    """Closed reason, never an upstream exception or a body containing a ticket."""


def need(ok, code):
    if not ok:
        refuse(code)


def refuse(code) -> NoReturn:
    raise Hold('SIMPLE_FORK_' + code)


def hexstr(value, size):
    return type(value) is str and re.fullmatch(r'[0-9a-f]{%d}' % size, value) is not None


def integer(value):
    return type(value) is int and value > 0


@dataclass(frozen=True, slots=True)
class Target:
    host: str
    tls_sha256: str


@dataclass(frozen=True, slots=True)
class Limits:
    cut: int = 22
    recover: int = 24
    read: int = 6
    apply_wire: int = 28  # tune from the actual scoped service budget before dispatch
    preview_wire: int = 30

    def scaled(self):
        return Limits(*(scaled(x) for x in (self.cut, self.recover, self.read, self.apply_wire, self.preview_wire)))

    @property
    def draft_budget(self):
        return 3 * self.read  # preimage GET, draft PUT, independent postimage GET

    @property
    def apply_reserve(self):
        return self.apply_wire + 3 * self.read  # status, journal, selector readback

    @property
    def change_phase(self):
        # One absolute deadline in both directions; allow the Preview journal
        # its own read, and one read-sized margin for local/PPP checkpoints.
        return self.draft_budget + self.preview_wire + self.read + self.apply_reserve + self.read

    @property
    def remaining_after_baseline(self):
        return 2 * self.change_phase + 3 * (self.cut + self.recover) + 6 * self.read


@dataclass(frozen=True, slots=True)
class Plan:
    anchor: str
    portal: str
    primary: str
    reserve: str
    geo: str
    default: str
    geo_target: Target
    default_target: Target
    dwell_seconds: int  # exact installed grouped controller returnDelaySec
    limits: Limits = Limits()
    portal_restart: bool = True  # independently qualified native P mode; false is the hot P cohort

    @property
    def add_order(self):
        return ((self.reserve, 'main'), (self.default, 'bridge'), (self.geo, 'bridge'), (self.portal, 'main'))


@dataclass(frozen=True, slots=True)
class Carrier:
    dialer: str
    listener: str
    port: int
    link_id: str
    listener_proof_sha256: str


@dataclass(frozen=True, slots=True)
class Enrollment:
    challenge: str
    carriers: tuple[Carrier, Carrier, Carrier]
    dwell_seconds: int
    evidence_sha256: str
    portal_restart: bool


@dataclass(frozen=True, slots=True)
class FlowRequest:
    phase: str
    lane: Literal['geo', 'default']
    target: Target
    nonce: str


@dataclass(frozen=True, slots=True)
class Flow:
    # Same verified TLS exchange: response echoed nonce and matched pinned TLS
    # peer. The evidence digest names origin and carrier observations joined
    # to that exact fresh subscriber socket (not a path-controller probe).
    nonce: str
    host: str
    tls_sha256: str
    path: tuple[str, str, str]
    evidence_sha256: str


@dataclass(frozen=True, slots=True)
class RouteSample:
    # Read from the running P controller and actual Xray selector. Timestamps
    # are P CLOCK_REALTIME ns, not SSH receipt time or the fabric clock.
    group_id: str
    generation_sha256: str
    observed_ns: int
    switched_ns: int
    active: Literal['primary', 'reserve'] | None
    primary_healthy: bool
    reserve_healthy: bool


class Witness(Protocol):
    """Trusted, bounded independent native readers; fail closed on missing evidence.

    enroll verifies native stock topology and exact live listener PID/ports,
    baseline/origin bindings, and checks in advance that P's native selector
    reader is usable and that the source policy has the intended dwell/mode.
    route verifies the effective dwell when reading the installed
    group and the native Xray override, not an inferred route from HTTP success.
    flow opens one new subscriber connection and positively attributes both
    carrier legs, using socket/access evidence and a verified HTTPS origin
    nonce. It must not fall back to a synthetic response or a controller probe.
    Retain the underlying evidence named by the returned digests independently.
    """

    def enroll(self, plan: Plan, challenge: str, timeout: float) -> Enrollment: ...
    def route(self, group_id: str, dwell_seconds: int, timeout: float) -> RouteSample: ...
    def flow(self, request: FlowRequest, timeout: float) -> Flow: ...


class Faults(Protocol):
    """Bind to the existing owner of vm_fabric.Fabric, never to an arbitrary NIC.

    cut_carrier is exactly Fabric's context shape (local or joined remotely).
    Exit releases only that cut even on HOLD; snapshot remains callable after
    exit. For a remote adapter, keep all fabric timestamps on its own clock.
    """

    def snapshot(self) -> dict: ...

    def cut_carrier(self, dialer: str, listener: str, port: int, *, seconds: float
                    ) -> AbstractContextManager[Callable[[], dict]]: ...


@dataclass(frozen=True, slots=True)
class PppInput:
    substrate: dict   # already checked by the still-owning five-VM controller
    source: bytes
    digest: str       # independent pin of r1_ppp.py
    interface: str = 'ppp0'


def validate(plan, witness, faults, ppp):
    need(isinstance(plan, Plan) and isinstance(ppp, PppInput)
         and all(callable(getattr(witness, key, None)) for key in ('enroll', 'route', 'flow'))
         and all(callable(getattr(faults, key, None)) for key in ('snapshot', 'cut_carrier')), 'INPUTS')
    ids = (plan.anchor, plan.portal, plan.primary, plan.reserve, plan.geo, plan.default)
    need(all(hexstr(value, 24) for value in ids) and len(set(ids)) == len(ids), 'IDENTITY')
    targets = (plan.geo_target, plan.default_target)
    need(all(isinstance(t, Target) and isinstance(t.host, str) and len(t.host) <= 253 and
             re.fullmatch(r'(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}', t.host) and
             hexstr(t.tls_sha256, 64) for t in targets) and targets[0].host != targets[1].host, 'TARGETS')
    limits = plan.limits
    need(isinstance(limits, Limits) and all(integer(v) for v in
          (limits.cut, limits.recover, limits.read, limits.apply_wire, limits.preview_wire, plan.dwell_seconds)) and
         type(plan.portal_restart) is bool and 3 <= plan.dwell_seconds <= 300 and 1 <= limits.read <= scaled(20) and
          1 <= limits.apply_wire <= scaled(180) and 1 <= limits.preview_wire <= scaled(180) and
         3 <= limits.cut <= MAX_CUT_SECONDS and limits.recover > plan.dwell_seconds + 2 and
         limits.remaining_after_baseline <= scaled(vm_panel.MAX_EXERCISE_SECONDS), 'BUDGET')
    need(isinstance(ppp.substrate, dict) and type(ppp.source) is bytes and hexstr(ppp.digest, 64), 'PPP_INPUT')


class _Book:
    def __init__(self, panel, plan, witness, faults, record, clock):
        self.panel, self.plan, self.witness, self.faults = panel, plan, witness, faults
        self.record, self.clock = record, clock
        self.diagnostic = record
        self.deadline = None
        self.operations = set()
        self.flow_evidence = set()
        self.generation = None
        self.consent = None

    def phase(self, seconds):
        need(self.panel.check() >= seconds, 'PANEL_BUDGET')
        self.deadline = self.clock.monotonic_ns() + seconds * NS

    def left(self, cap=None):
        left = min(scaled(180) if cap is None else cap, self.panel.check(), (self.deadline - self.clock.monotonic_ns()) / NS)
        need(left > 0, 'PHASE_TIMEOUT')
        return left

    def request(self, method, path, *, body=None, operation=None, cap=None):
        return self.panel.request(method, path, expect=200, json_body=body, operation_id=operation,
                                  timeout=self.left(self.plan.limits.read if cap is None else cap))

    def operation(self, label):
        operation = str(uuid4())
        need(operation not in self.operations, 'OPERATION_ID')
        self.operations.add(operation)
        self.record({'kind': 'intent', 'phase': label, 'operationId': operation})
        return operation

    @contextmanager
    def timed_change(self, phase, budget, operation=None):
        started = self.clock.monotonic_ns()
        def emit(completed):
            row = {'kind': 'reserve-change-timing', 'phase': phase, 'budgetMs': budget * 1000,
                   'elapsedMs': (self.clock.monotonic_ns() - started) // 1_000_000, 'completed': completed}
            if operation is not None:
                row['operationId'] = operation
            self.record(row)
        try:
            yield started
        except Exception:
            # Preserve the original refusal if the receipt channel also failed.
            with suppress(Exception):
                emit(False)
            raise
        else:
            emit(True)

    def selector(self, desired, applied, row=None):
        p = self.plan
        if row is None:
            # GET takes R1's relay id. PUT takes the P--R1 anchor link id.
            result = self.request('GET', RESERVE + p.primary)
            chains = result.get('chains') if type(result) is dict else None
            if type(chains) is not list or len(chains) != 1:
                refuse('DRAFT_SCOPE')
            row = chains[0]
        need(type(row) is dict and row.get('linkId') == p.anchor and row.get('geoGatewayId') == p.geo and
             row.get('gatewayId') == p.default and 'reserveNodeId' in row and 'appliedReserveNodeId' in row and
             row['reserveNodeId'] == desired and row['appliedReserveNodeId'] == applied, 'DRAFT_READBACK')
        if desired is None and applied is None:
            options = row.get('options')
            need(type(options) is list and any(type(opt) is dict and opt.get('nodeId') == p.reserve
                                               for opt in options), 'RESERVE_NOT_ELIGIBLE')

    def journal(self, operation, kind):
        # Stock watch.finish is asynchronous. Only read this exact operation;
        # never retry or replace its original Preview or Apply dispatch.
        end = self.clock.monotonic_ns() + int(self.left(self.plan.limits.read) * NS)
        while True:
            left = (end - self.clock.monotonic_ns()) / NS
            need(left > 0, 'JOURNAL_TIMEOUT')
            row = self.request('GET', OPERATIONS + operation + '/journal', cap=left)
            need(type(row) is dict and row.get('operationId') == operation and row.get('kind') == kind and
                 row.get('status') in ('running', 'succeeded'), 'JOURNAL')
            if row['status'] == 'succeeded':
                return
            need(self.clock.monotonic_ns() < end, 'JOURNAL_TIMEOUT')
            self.clock.sleep(min(.15, self.left(), (end - self.clock.monotonic_ns()) / NS))

    def preview(self, adding, operation, *, portal_restart=None):
        p = self.plan
        if portal_restart is None:
            portal_restart = p.portal_restart
        # Baseline spent {linkId}; Add selects the exact saved anchor/reserve pair.
        # Remove uses explicit remove:false, not deletion of the primary anchor.
        # Keep all three intent bodies distinct without changing the replay guard.
        body = ({'intent': 'reserve-add-preview', 'linkId': p.anchor, 'reserveNodeId': p.reserve}
                if adding else {'linkId': p.anchor, 'remove': False})
        label = 'add-preview' if adding else 'remove-preview'
        with self.timed_change(label, p.limits.preview_wire, operation) as started:
            reply = self.request('POST', PREVIEW, body=body, operation=operation, cap=p.limits.preview_wire)
            need(self.clock.monotonic_ns() - started < p.limits.preview_wire * NS, 'PREVIEW_WIRE_TIMEOUT')
        need(type(reply) is dict and reply.get('allowed') is True and 'error' not in reply and
             hexstr(reply.get('previewId'), 128) and 'portalRestart' not in reply and
             'acceptClientChanges' not in reply and 'acceptPortalRestart' not in reply, 'PREVIEW')
        if adding:
            need(reply.get('reserveAddNodeId') == p.reserve, 'PREVIEW_RESERVE_ADD')
        order = p.add_order if adding else p.add_order[::-1]
        nodes = reply.get('nodes')
        need(type(nodes) is list and len(nodes) == len(order), 'PREVIEW_SCOPE')
        for node, (node_id, profile) in zip(nodes, order):
            profiles = node.get('profiles') if type(node) is dict else None
            need(type(profiles) is list and len(profiles) == 1 and node.get('nodeId') == node_id, 'PREVIEW_SCOPE')
            value = profiles[0]
            need(type(value) is dict and value.get('profile') == profile and value.get('change') == 'replace' and
                 value.get('protectedChanged') is False, 'PREVIEW_PROTECTED')
        restart = reply.get('reserveRestart')
        if type(restart) is not dict or not hexstr(restart.get('consentToken'), 64) or restart['consentToken'] == self.consent:
            refuse('RESTART_CONSENT')
        restarts = restart.get('nodes')
        restart_order = tuple(slot for slot in order if portal_restart or slot[0] != p.portal)
        need(type(restarts) is list and len(restarts) == len(restart_order), 'RESTART_SCOPE')
        for value, (node, profile) in zip(restarts, restart_order):
            need(type(value) is dict and value.keys() == {'nodeId', 'profile', 'estimatedSeconds', 'ppp'} and
                 value['nodeId'] == node and value['profile'] == profile and value['ppp'] is False and
                 value['estimatedSeconds'] == [5, 10], 'RESTART_SCOPE')
        self.journal(operation, 'preview')
        return reply['previewId'], restart['consentToken']

    def draft_preview(self, adding, *, portal_restart=None):
        """Save and reread the desired selector; join only the stock Preview."""
        p = self.plan
        label = 'add' if adding else 'remove'
        with self.timed_change(label + '-draft', p.limits.draft_budget):
            self.selector(None if adding else p.reserve, None if adding else p.reserve)
            self.record({'kind': 'intent', 'phase': label + '-draft'})
            desired, applied = (p.reserve, None) if adding else (None, p.reserve)
            draft = self.request('PUT', RESERVE + p.anchor, body={'nodeId': desired})
            need(type(draft) is dict, 'DRAFT_ACK')
            self.selector(desired, applied, draft)
            self.selector(desired, applied)
        preview = self.operation(label + '-preview')
        preview_id, self.consent = self.preview(adding, preview, portal_restart=portal_restart)
        return preview, preview_id, desired

    def change(self, adding, ppp):
        p = self.plan
        label = 'add' if adding else 'remove'
        self.phase(p.limits.change_phase)
        ppp.checkpoint('before-' + label)
        preview, preview_id, desired = self.draft_preview(adding)
        need(self.left() >= p.limits.apply_wire + 3 * p.limits.read, 'APPLY_BUDGET')
        operation = self.operation(label + '-apply')
        body = {'linkId': p.anchor, 'expectedPreview': preview_id, 'acceptPortalRestart': self.consent}
        ack = self.request('POST', DEPLOY, body=body, operation=operation, cap=p.limits.apply_wire)
        need(type(ack) is dict and ack.get('operationId') == operation and ack.get('allowed') is True and
             ack.get('status') == 'succeeded' and ack.get('executionMode') == 'rebuild' and
             ack.get('previewId') == preview_id and 'error' not in ack, 'APPLY_ACK')
        need(self.request('GET', OPERATIONS + operation) == {'operationId': operation, 'status': 'succeeded'},
             'APPLY_STATUS')
        self.journal(operation, 'apply')
        self.selector(desired, desired)
        ppp.checkpoint('after-' + label)
        self.record({'kind': 'settled', 'phase': label, 'previewOperationId': preview, 'operationId': operation})
        return operation

    def enroll(self):
        nonce = uuid4().hex
        row = self.witness.enroll(self.plan, nonce, self.left(self.plan.limits.read))
        self.left()
        need(type(row) is Enrollment and row.challenge == nonce and type(row.carriers) is tuple and
             len(row.carriers) == len(PAIRS) and type(row.dwell_seconds) is int and
             row.dwell_seconds == self.plan.dwell_seconds and row.portal_restart is self.plan.portal_restart and
             hexstr(row.evidence_sha256, 64), 'ENROLLMENT')
        for carrier, pair in zip(row.carriers, PAIRS):
            need(type(carrier) is Carrier and (carrier.dialer, carrier.listener) == pair and
                 type(carrier.port) is int and carrier.port in TEST_TUNNEL_PORTS and hexstr(carrier.link_id, 24) and
                 hexstr(carrier.listener_proof_sha256, 64), 'CARRIER')
        need(row.carriers[0].link_id == self.plan.anchor and len({c.link_id for c in row.carriers}) == 3 and
             len({(c.listener, c.port) for c in row.carriers}) == 3, 'CARRIER_SCOPE')
        self.record({'kind': 'enrolled', 'evidenceSha256': row.evidence_sha256,
                     'primaryLinks': [c.link_id for c in row.carriers],
                     'listenerEvidenceSha256': [c.listener_proof_sha256 for c in row.carriers]})
        return row.carriers

    def check_fabric(self):
        self.left()
        rows = self.faults.snapshot()
        self.left()
        need(type(rows) is dict and rows.keys() == ROLES and all(
             type(row) is dict and row.keys() == {'rx', 'tx', 'rejected', 'undelivered'} and
             all(type(n) is int and n >= 0 for n in row.values()) for row in rows.values()), 'FABRIC_OPENING')

    def traffic(self, phase, relay):
        p = self.plan
        rows = []
        for lane, target, gateway in (('geo', p.geo_target, 'A'), ('default', p.default_target, 'B')):
            nonce = uuid4().hex
            flow = self.witness.flow(FlowRequest(phase, lane, target, nonce), self.left(p.limits.read))
            self.left()
            need(type(flow) is Flow and flow.nonce == nonce and flow.host == target.host and
                 flow.tls_sha256 == target.tls_sha256 and flow.path == ('P', relay, gateway) and
                 hexstr(flow.evidence_sha256, 64) and flow.evidence_sha256 not in self.flow_evidence, 'FLOW')
            self.flow_evidence.add(flow.evidence_sha256)
            rows.append({'lane': lane, 'path': flow.path, 'evidenceSha256': flow.evidence_sha256})
        self.record({'kind': 'traffic', 'phase': phase, 'flows': rows})

    def route(self):
        p = self.plan
        row = self.witness.route(p.anchor, p.dwell_seconds, self.left(p.limits.read))
        self.left()
        now = self.clock.time_ns()
        need(type(row) is RouteSample and row.group_id == p.anchor and hexstr(row.generation_sha256, 64) and
             integer(row.observed_ns) and integer(row.switched_ns) and row.switched_ns <= row.observed_ns and
             0 <= now - row.observed_ns <= 5 * NS and row.active in (None, 'primary', 'reserve') and
             type(row.primary_healthy) is bool and type(row.reserve_healthy) is bool, 'ROUTE_READBACK')
        if self.generation is None:
            self.generation = row.generation_sha256
        need(self.generation == row.generation_sha256, 'ROUTE_GENERATION')
        return row

    def wait_primary(self, label=None):
        first = True
        while True:
            row = self.route()
            if row.active == 'primary' and row.primary_healthy and row.reserve_healthy:
                return row
            if label is not None and first:
                self.diagnostic({'kind':'switch-timing', 'phase':label+'-before-cut',
                                 'activePath':row.active or 'none', 'primaryOK':row.primary_healthy,
                                 'reserveOK':row.reserve_healthy})
            first = False
            self.clock.sleep(min(.2, self.left()))

    @staticmethod
    def cut_receipt(read, carrier, *, active):
        row = read()
        need(type(row) is dict and row.keys() == {'active', 'dialer', 'listener', 'port', 'ambiguousTCP',
             'activatedNs', 'expiresNs', 'releaseRequestedNs', 'drops'} and
             row.get('active') is active and row.get('dialer') == carrier.dialer and
             row.get('listener') == carrier.listener and row.get('port') == carrier.port and
             type(row.get('ambiguousTCP')) is int and row['ambiguousTCP'] == 0 and
             integer(row.get('activatedNs')) and integer(row.get('expiresNs')) and
             row['activatedNs'] < row['expiresNs'] <= row['activatedNs'] + MAX_CUT_SECONDS * NS, 'FABRIC')
        drops = row.get('drops')
        need(type(drops) is dict and drops.keys() == {'dialerToListener', 'listenerToDialer'} and
             all(type(n) is int and n >= 0 for n in drops.values()), 'FABRIC_DROPS')
        released = row.get('releaseRequestedNs')
        need(released is None if active else integer(released) and
             row['activatedNs'] <= released < row['expiresNs'], 'FABRIC_RELEASE')
        return row

    def fault(self, label, carrier, ppp):
        p = self.plan
        self.phase(p.limits.cut)
        before = self.wait_primary(label)
        ppp.checkpoint(label + '-before')
        self.record({'kind': 'intent', 'phase': label, 'linkId': carrier.link_id})
        opened = self.clock.time_ns()
        with self.faults.cut_carrier(carrier.dialer, carrier.listener, carrier.port, seconds=self.left()) as read:
            first = self.cut_receipt(read, carrier, active=True)
            while True:
                row = self.route()
                if row.active == 'reserve' and not row.primary_healthy and row.reserve_healthy:
                    self.diagnostic({'kind':'switch-timing', 'phase':label+'-failover',
                                     'elapsedMs':(row.switched_ns-opened)//1_000_000,
                                     'budgetMs':p.limits.cut//scaled(1)*1000})
                    need(row.switched_ns > max(opened, before.switched_ns), 'FAILOVER_STALE')
                    break
                self.clock.sleep(min(.2, self.left()))
            ppp.checkpoint(label + '-reserve')
            self.traffic(label + '-cut', 'R2')
            still = self.route()
            need(still.active == 'reserve' and not still.primary_healthy and still.reserve_healthy and
                 still.switched_ns == row.switched_ns and still.observed_ns >= row.observed_ns, 'FAILOVER_NOT_HELD')
            during = self.cut_receipt(read, carrier, active=True)
            need(sum(during['drops'].values()) > 0, 'FABRIC_NO_DROPS')
            release_wall, release_mono = self.clock.time_ns(), self.clock.monotonic_ns()
        # Release is physically complete before taking any recovery evidence.
        released = self.cut_receipt(read, carrier, active=False)
        for key in ('activatedNs', 'expiresNs'):
            need(first[key] == during[key] == released[key], 'FABRIC_IDENTITY')
        need(all(first['drops'][k] <= during['drops'][k] <= released['drops'][k]
                 for k in released['drops']), 'FABRIC_COUNTERS')
        self.phase(p.limits.recover)
        ppp.checkpoint(label + '-released')
        last, healthy, dwell_lower_bound = still, None, release_wall
        while True:
            current = self.route()
            need(abs((self.clock.time_ns() - release_wall) - (self.clock.monotonic_ns() - release_mono)) <=
                 50_000_000 and current.observed_ns >= last.observed_ns, 'RECOVERY_CLOCK')
            gap = current.observed_ns - last.observed_ns
            if current.active == 'primary' or gap > RECOVERY_SAMPLE_GAP_NS or not current.reserve_healthy:
                timing = {'kind':'switch-timing', 'phase':label+'-return',
                          'elapsedMs':(current.switched_ns-release_wall)//1_000_000,
                          'sampleGapMs':gap//1_000_000, 'budgetMs':p.limits.recover//scaled(1)*1000,
                          'dwellMs':p.dwell_seconds*1000, 'activePath':current.active or 'none',
                          'primaryOK':current.primary_healthy, 'reserveOK':current.reserve_healthy}
                if healthy is not None:
                    timing['switchAfterHealthyMs'] = (current.switched_ns-healthy)//1_000_000
                self.diagnostic(timing)
            if current.active == 'primary':
                # Require dwell after a positively observed grouped healthy
                # round on reserve, not merely time since the fault ended.
                # A reader that misses the onset can HOLD conservatively.
                need(healthy is not None and current.primary_healthy and current.reserve_healthy and
                     current.observed_ns - last.observed_ns <= RECOVERY_SAMPLE_GAP_NS and
                     current.switched_ns >= healthy + p.dwell_seconds * NS,
                     'EARLY_RETURN')
                break
            need(current.active == 'reserve' and current.reserve_healthy and
                 current.switched_ns == row.switched_ns and
                 current.observed_ns - last.observed_ns <= RECOVERY_SAMPLE_GAP_NS,
                 'RECOVERY_NOT_HELD')
            if not current.primary_healthy:
                healthy = None
                dwell_lower_bound = max(dwell_lower_bound, current.observed_ns)
            elif current.observed_ns > max(last.observed_ns, dwell_lower_bound) and healthy is None:
                healthy = current.observed_ns
            last = current
            self.clock.sleep(min(.2, self.left()))
        self.traffic(label + '-returned', 'R1')
        ppp.checkpoint(label + '-returned')
        self.record({'kind': 'fault-settled', 'phase': label, 'linkId': carrier.link_id,
                     'fabric': released, 'reserveSwitchedNs': row.switched_ns,
                     'dwellLowerBoundNs': dwell_lower_bound, 'primaryHealthyOnReserveNs': healthy,
                     'primarySwitchedNs': current.switched_ns})


def _run(panel, plan, witness, faults, open_ppp, record, *, clock=time, prepare_add=None):
    events = []

    def keep(row):
        events.append(row)
        record(row)

    book = _Book(panel, plan, witness, faults, keep, clock)
    book.diagnostic = record
    limits = plan.limits
    book.phase(3 * limits.read)
    with open_ppp(book.left) as ppp:
        carriers = book.enroll()
        book.check_fabric()
        book.traffic('baseline', 'R1')
        ppp.checkpoint('baseline')
        if prepare_add is not None:
            prepare_add()
        need(panel.check() >= limits.remaining_after_baseline, 'PANEL_BUDGET_BEFORE_ADD')
        add = book.change(True, ppp)
        # Preserve a separate post-Add read/traffic gate before any fault.
        book.phase(3 * limits.read)
        book.wait_primary()
        book.traffic('added', 'R1')
        for label, carrier in zip(FAULT_LABELS, carriers):
            book.fault(label, carrier, ppp)
        remove = book.change(False, ppp)
        book.phase(2 * limits.read)
        book.traffic('removed', 'R1')
        ppp.checkpoint('verified')
        book.phase(limits.read)  # allow the original PPP observer to close/join
    receipt = ppp.receipt()
    need(type(receipt) is dict and receipt.get('sshExit') == 0 and
         tuple(row['label'] for row in receipt.get('checkpoints', ())) ==
         ('opening', *PPP_LABELS, 'closing'), 'PPP_JOIN')
    return {'schema': 'c3-test-b-simple-fork/v1', 'addOperationId': add, 'removeOperationId': remove,
            'faults': FAULT_LABELS, 'events': events, 'ppp': receipt}


def run(panel: vm_panel.PanelSession, plan: Plan | None = None, *, witness: Witness | None = None,
        faults: Faults | None = None, ppp: PppInput | None = None,
        prepare_add: Callable[[], None] | None = None,
        record: Callable[[dict], None] = lambda _: None):
    """Run once inside the original P callback. Persist result in the caller.

    record receives bounded sanitized evidence/intent, including UUIDs before
    dispatch. On failure the runner unwinds the active cut and PPP observer;
    it never guesses an inverse, retries an effect, or advances after a lost
    acknowledgement. The original owner remains responsible for out-of-band
    cleanup and reading any retained uncertain deployment.
    """
    if (not isinstance(panel, vm_panel.PanelSession) or not callable(record) or not callable(prepare_add) or
            any(value is None for value in (plan, witness, faults, ppp))):
        refuse('INPUTS')
    assert plan is not None and witness is not None and faults is not None and ppp is not None
    validate(plan, witness, faults, ppp)

    def open_ppp(gate):
        return r1_ppp_runner.window_from_substrate(
            gate, ppp.source, ppp.digest, ppp.substrate, labels=PPP_LABELS,
            iface=ppp.interface, seconds=r1_ppp_runner.bounded_window_seconds(panel.check()))

    try:
        return _run(panel, plan, witness, faults, open_ppp, record, prepare_add=prepare_add)
    except Hold as exc:
        reason = str(exc)
        record({'kind': 'hold', 'reason': reason if re.fullmatch(r'SIMPLE_FORK_[A-Z_]{1,40}', reason)
                else 'SIMPLE_FORK_ADAPTER_HOLD'})
        raise
