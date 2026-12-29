"""Finite five-role topology exercise. Stock HTTP fallback, not browser evidence.

No entry point, credential discovery, guest setup, or recovery/retry writer.
See topology-window.md for the independent observation and session contract.
"""
from contextlib import suppress
from dataclasses import dataclass, replace
import hashlib
import http.client
import json
import re
from threading import Condition, Event, Thread
import time
from uuid import uuid4

import vm_panel as panel_wire

CASCADE = '/api/cascade'
LINKS = CASCADE + '/links'
PREVIEW = CASCADE + '/rebuild/preview'
OPERATIONS = CASCADE + '/rebuild/operations/'
PRECHECK = '/panel/delete-precheck/link/'


class Hold(RuntimeError):
    def __init__(self, code, missing=()):
        super().__init__('FIVE_TOPOLOGY_' + code)
        self.missing = missing


def need(ok, code):
    if not ok:
        raise Hold(code)


def hexstr(s, n):
    return type(s) is str and re.fullmatch(f'[a-f0-9]{{{n}}}', s) is not None


class _WireHookError(Exception):
    def __init__(self, error):
        self.error = error


def _run_hook(hook, *args):
    try:
        hook(*args)
    except Exception as exc:
        raise _WireHookError(exc) from None


class _StockWire:
    """Same scoped operator as PanelSession; no generic route/host override.

    The base PanelSession lacks precheck and strict framing for ordinary links.
    Borrow its lease, CSRF/session binding and write fence, not its transport.
    """
    def __init__(self, session, *, fixed_precheck=False, absolute_budget=False):
        self.session = session
        self.operations = set()
        self.wrote = False
        self.check = session.check
        self.fixed_precheck = fixed_precheck
        self.absolute_budget = absolute_budget

    def fence(self):
        self.session._unknown |= self.wrote

    def request(self, method, path, *, body, op, timeout, wire_hooks=None):
        s = self.session
        allowed = {'POST': (LINKS, PREVIEW, LINKS + '/[a-f0-9]{24}/deploy'),
                   'PUT': (LINKS + '/[a-f0-9]{24}',), 'DELETE': (LINKS + '/[a-f0-9]{24}',),
                   'GET': (PRECHECK + '[a-f0-9]{24}', OPERATIONS + panel_wire.OPERATION_ID + '/journal')}
        need(any(re.fullmatch(pattern, path) for pattern in allowed.get(method, ())), 'WIRE_SCOPE')
        write = method != 'GET'
        need((type(body) is dict and re.fullmatch(panel_wire.OPERATION_ID, op or '') is not None) if write
             else body is None and op is None, 'WIRE_INPUT')
        need(not path.startswith(OPERATIONS) or path[len(OPERATIONS):-len('/journal')] in self.operations, 'JOURNAL_SCOPE')
        origin = f"http://{panel_wire.LO}:{panel_wire.PORTS['panel']}"
        headers = {'Connection': 'close', 'Accept': 'application/json', 'Cookie': s._cookie,
                   'Origin': origin, 'Sec-Fetch-Site': 'same-origin'}
        data = None
        if write:
            data = json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
            intent = method, path, hashlib.sha256(data).digest()
            need(not s._unknown and intent not in s._spent and op not in s._operations, 'WIRE_NO_REPLAY')
            headers.update({'Content-Type': 'application/json', 'X-CSRF-Token': s._csrf,
                            'X-Rebuild-Operation-Id': op, 'X-Rebuild-Operation-Journal': '1'})
        timeout = min(timeout, self.check())
        need(timeout > 0, 'DEADLINE')
        deadline = time.monotonic() + timeout
        if self.fixed_precheck and method == 'GET' and path.startswith(PRECHECK):
            # The actual mounted report streams chunked identity JSON. Reuse
            # the closed reader (limits, terminal chunk, trailers and EOF).
            # Do not change the write or operation-journal wire contract.
            try:
                status, _, raw = panel_wire._fixed_http_request(
                    method, path, timeout, headers, None, wizard=False, identity_json=True)
            except panel_wire._FixedHTTPRefusal as exc:
                code = str(exc).removeprefix('PANEL_')
                raise Hold('HTTP_CONTENT_TYPE' if code == 'HTTP_JSON' else code) from None
            need(bool(raw), 'HTTP_FRAMING')
            need(time.monotonic() < deadline, 'HTTP_DEADLINE')
            need(status == 200, 'HTTP_STATUS_' + str(status))
            return json.loads(raw, object_pairs_hook=self.unique, parse_constant=self.bad_constant)
        after_send = after_reply = None
        if wire_hooks is not None:
            before_send, after_send, after_reply = wire_hooks
            need(self.fixed_precheck and write and callable(before_send) and
                 ((after_send is after_reply is None) or callable(after_send) and callable(after_reply)), 'WIRE_HOOK_SCOPE')
            _run_hook(before_send)
            timeout = deadline - time.monotonic()
            need(timeout > 0, 'DEADLINE')
        if write:
            # Spend the exact original request before connect. No generic recovery.
            s._spent.add(intent)
            s._operations.add(op)
            self.operations.add(op)
            self.wrote = True
        if self.absolute_budget:
            # Native insertion keeps length-only JSON for links and journals;
            # reuse the fixed reader so each socket operation uses time left.
            try:
                status, _, raw = panel_wire._fixed_http_request(method,path,timeout,headers,data,wizard=False,
                    identity_json=True,length_only=True,deadline=deadline,
                    on_dispatch=None if after_send is None else lambda:_run_hook(after_send),
                    on_reply=None if after_reply is None else lambda start:_run_hook(after_reply,start))
            except panel_wire._FixedHTTPRefusal as exc:
                code = str(exc).removeprefix('PANEL_')
                raise Hold('HTTP_CONTENT_TYPE' if code=='HTTP_JSON' else code) from None
            need(status==200,'HTTP_STATUS_'+str(status))
            reply = json.loads(raw,object_pairs_hook=self.unique,parse_constant=self.bad_constant)
            need(time.monotonic()<deadline,'HTTP_DEADLINE')
            return reply
        conn = http.client.HTTPConnection(panel_wire.LO, panel_wire.PORTS['panel'], timeout=timeout)
        try:
            conn.request(method, path, data, headers)
            if after_send is not None:
                _run_hook(after_send)
            with conn.getresponse() as response:
                lengths = response.headers.get_all('Content-Length', [])
                need(len(lengths) == 1 and re.fullmatch(r'[1-9][0-9]{0,6}', lengths[0])
                     and int(lengths[0]) <= panel_wire.HTTP_LIMIT and response.length == int(lengths[0])
                     and 'Transfer-Encoding' not in response.headers and 'Content-Encoding' not in response.headers,
                     'HTTP_FRAMING')
                try:
                    # read() can finish the body before it returns to us. Use
                    # its entry for in-flight credit and its return for recovery.
                    body_read_start = time.monotonic() if after_reply is not None else None
                    raw = response.read()  # no size argument: premature EOF raises IncompleteRead
                except http.client.IncompleteRead:
                    raise Hold('HTTP_FRAMING') from None
                need(len(raw) == int(lengths[0]), 'HTTP_FRAMING')
                if after_reply is not None:
                    _run_hook(after_reply, body_read_start)
                need(time.monotonic() < deadline, 'HTTP_DEADLINE')
                need(response.status == 200, 'HTTP_STATUS_' + str(response.status))
                need(len(response.headers.get_all('Content-Type', [])) == 1
                     and response.headers.get_content_type() == 'application/json', 'HTTP_CONTENT_TYPE')
                return json.loads(raw, object_pairs_hook=self.unique, parse_constant=self.bad_constant)
        finally:
            conn.close()

    @staticmethod
    def unique(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), 'HTTP_DUPLICATE_KEY')
        return obj

    @staticmethod
    def bad_constant(_):
        raise Hold('HTTP_NON_JSON')


@dataclass(frozen=True)
class Edge:
    id: str
    source: str
    target: str
    port: int
    priority: int = 100

    def save_body(self):
        return dict(portalNodeId=self.source, bridgeNodeId=self.target, mode='reverse',
                    tunnelPort=self.port, tunnelProtocol='vless', tunnelTransport='tcp',
                    tunnelSecurity='none', tunnelEncryption='vless-enc', ipVersion=4,
                    active=True, dualStack=False, priority=self.priority, autoDeploy=False)


@dataclass(frozen=True)
class Route:
    portal: str
    subscriber: str  # opaque pin, never the subscription URI or account credential
    origin: str     # opaque pin of the distinct owned destination, including endpoint
    leaf: str


@dataclass(frozen=True)
class Plan:
    p: str
    r: str
    q: str
    a: str
    b: str
    main: tuple[Edge, ...]  # insert: P→A; delete: P→R, R→A (head first)
    control: Edge         # Q→B, never written
    routes: tuple[Route, Route]
    ports: tuple[int, ...] = ()  # insert: downstream then upstream

    def roles(self):
        return dict(zip((self.p, self.r, self.q, self.a, self.b),
                        ('portal', 'relay', 'portal', 'bridge', 'bridge')))

    def check(self, mode):
        nodes = (self.p, self.r, self.q, self.a, self.b)
        need(all(hexstr(n, 24) for n in nodes) and len(set(nodes)) == 5, 'ROLE_ALLOCATION')
        pairs = ((self.p, self.a),) if mode == 'insert' else ((self.p, self.r), (self.r, self.a))
        edges = (*self.main, self.control)
        need(all(type(e) is Edge and hexstr(e.id, 24) and type(e.priority) is int and e.priority == 100 for e in edges)
             and tuple((e.source, e.target) for e in edges) == (*pairs, (self.q, self.b))
             and len({e.id for e in edges}) == len(edges), 'EDGE_ALLOCATION')
        ports = (*(e.port for e in edges), *self.ports)
        need(len(self.ports) == (2 if mode == 'insert' else 0) and
             all(type(p) is int and 25000 <= p < 25200 for p in ports) and len(set(ports)) == len(ports), 'PORT_ALLOCATION')
        need(len(self.routes) == 2 and all(type(r) is Route and all(hexstr(x, 64) for x in (r.subscriber, r.origin, r.leaf))
             for r in self.routes) and tuple(r.portal for r in self.routes) == (self.p, self.q)
             and self.routes[0].subscriber != self.routes[1].subscriber
             and self.routes[0].origin != self.routes[1].origin, 'ROUTE_ALLOCATION')


@dataclass(frozen=True)
class LinkState:
    desired: Edge
    epoch: str | None  # original rebuildApplyEpoch, None only for a new desired-only row
    digest: str       # stable business row incl. receipt and joined MAIN pin; excludes telemetry


@dataclass(frozen=True)
class Host:
    role: str
    boot: str         # SHA-256 of independent boot/card/physical binding
    profiles: str     # joined exact MAIN/BRIDGE bytes, generations, invocation and owned sockets


@dataclass(frozen=True)
class State:
    hosts: dict[str, Host]
    links: dict[str, LinkState]
    listeners: frozenset[str]  # complete topology footprint: applied link IDs only
    locks: int
    digest: str              # locator/digest of separately retained state evidence


@dataclass(frozen=True)
class Sample:
    nonce: str
    route: Route
    status: str              # 'ok', 'failed', or positively attributed 'withdrawn'
    path: tuple[str, ...]    # ordered actual link IDs; empty on failed/withdrawn
    digest: str              # separately retained native evidence, including failures


@dataclass(frozen=True)
class Hooks:
    qualify: object = None   # (mode, plan, deadline) -> exact tuple of missing native capabilities
    read: object = None      # (deadline) -> State
    probe: object = None     # (route, nonce, deadline) -> Sample; safe on two worker threads
    approve: object = None   # (credential-free intent, deadline) -> exact bool
    retain: object = None    # (credential-free record) -> None; durable before returning


class _Flow:
    def __init__(self, run, mode, period, budget, gap):
        self.run, self.period, self.budget, self.gap = run, period, budget, gap
        self.cv, self.stop = Condition(), Event()
        self.queue, self.last, self.healthy, self.longest = [], [None, None], [None, None], [0., 0.]
        self.require_target = mode == 'insert'
        self.paths = {tuple(e.id for e in run.plan.main)}
        self.withdrawal = False
        self.target_rule = None
        self.error = None
        self.workers = [Thread(target=self.worker, args=(i, route), daemon=True)
                        for i, route in enumerate(run.plan.routes)]
        for worker in self.workers:
            worker.start()

    def worker(self, lane, route):
        while not self.stop.is_set():
            start, nonce = time.monotonic(), uuid4().hex
            end = min(start + self.budget, self.run.end)
            try:
                sample = self.run.hooks.probe(route, nonce, end)
                finish = time.monotonic()
                need(type(sample) is Sample and sample.nonce == nonce and sample.route == route
                     and sample.status in ('ok', 'failed', 'withdrawn') and hexstr(sample.digest, 64)
                     and type(sample.path) is tuple and len(sample.path) <= 2
                     and all(hexstr(x, 24) for x in sample.path) and bool(sample.path) == (sample.status == 'ok')
                     and finish < end, 'PROBE_REPLY')
            except Exception:
                with self.cv:
                    self.error = 'PROBE_UNAVAILABLE'
                    self.cv.notify_all()
                return
            with self.cv:
                self.queue.append((lane, start, finish, sample))
                self.cv.notify_all()
            self.stop.wait(max(0, start + self.period - time.monotonic()))

    def drain(self):
        with self.cv:
            queue, self.queue, error = self.queue, [], self.error
        for lane, start, finish, sample in queue:
            self.run.record(kind='probe', lane=('target', 'control')[lane], nonce=sample.nonce,
                            started=start, finished=finish, status=sample.status, path=sample.path, digest=sample.digest)
            self.last[lane] = (start, finish, sample)
            if sample.status == 'ok':
                if self.healthy[lane] is not None:
                    self.longest[lane] = max(self.longest[lane], finish - self.healthy[lane])
                self.healthy[lane] = finish
            if lane == 1 and (sample.status != 'ok' or sample.path != (self.run.plan.control.id,)):
                error = 'CONTROL_ROUTE'
            if lane == 0 and (sample.status == 'ok' and sample.path not in self.paths or
                              sample.status == 'withdrawn' and not self.withdrawal):
                error = 'TARGET_ROUTE'
            if lane == 0 and self.target_rule is not None:
                since, status, path = self.target_rule
                if start >= since and sample.status != 'failed' and (sample.status, sample.path) != (status, path):
                    error = 'TARGET_ROUTE'
        need(error is None, error)
        for lane in ((0, 1) if self.require_target else (1,)):
            last = self.healthy[lane]
            need(last is None or max(self.longest[lane], time.monotonic() - last) <= self.gap,
                 'TARGET_GAP' if lane == 0 else 'CONTROL_GAP')

    def checkpoint(self, phase, since, path, withdrawn=False):
        status = 'withdrawn' if withdrawn else 'ok'
        self.target_rule = since, status, path
        end = min(self.run.end, time.monotonic() + self.gap)
        while True:
            self.drain()
            target, control = self.last
            if target is not None and target[0] >= since and target[2].status != 'failed':
                need((target[2].status, target[2].path) == (status, path), 'TARGET_ROUTE')
                if control is not None and control[0] >= since:
                    self.run.record(kind='checkpoint', phase=phase, target=target[2].digest, control=control[2].digest,
                                    maxSuccessGapMs=tuple(round(x * 1000) for x in self.longest))
                    return
            with self.cv:
                wait = end - time.monotonic()
                need(wait > 0, 'CHECKPOINT_TIMEOUT')
                if not self.queue and self.error is None:
                    self.cv.wait(wait)

    def gate(self):
        self.drain()
        need(self.last[0] is not None and self.last[0][2].status != 'failed', 'TARGET_NOT_SETTLED')

    def close(self):
        self.stop.set()
        deadline = time.monotonic() + self.budget
        for worker in self.workers:
            worker.join(max(0, deadline - time.monotonic()))
        self.drain()
        need(not any(w.is_alive() for w in self.workers), 'PROBE_DISPOSAL')


class TopologyWindow:
    def __init__(self, session):
        self.session = session
        self.spent = False

    def run(self, mode, plan, hooks, *, timeout, period=.25, probe_timeout=2., max_gap=8.):
        need(not self.spent, 'NO_REPLAY')
        self.spent = True
        need(mode in ('insert', 'delete'), 'MODE')
        hooks = hooks if type(hooks) is Hooks else Hooks()
        missing = tuple(name for yes, name in (
            (type(plan) is Plan, 'five-owned-cards-and-listener-ports'),
            (callable(hooks.qualify), 'owned-opening-and-port-path-attestation'),
            (callable(hooks.read), 'primary-majority-and-native-readback'),
            (callable(hooks.probe), 'two-attributed-subscriber-probes'),
            (callable(hooks.approve), 'explicit-step-approval'),
            (callable(hooks.retain), 'owned-evidence-sink'),
            (type(self.session) is panel_wire.PanelSession, 'scoped-stock-panel-session'),
        ) if not yes)
        if missing:
            raise Hold('MISSING_INPUTS', missing)
        plan.check(mode)
        s = self.session
        need(not (s._setup_identity or s._onboarding_wizard or s._broadcast_wire is not None or s._unknown)
             and type(s._cookie) is str and bool(s._cookie) and type(s._csrf) is str and bool(s._csrf), 'PANEL_SESSION')
        need(not getattr(s, '_topology_window_spent', False), 'NO_REPLAY')
        self.panel = _StockWire(s)
        need(all(type(x) in (int, float) for x in (timeout, period, probe_timeout, max_gap))
             and 0.05 <= period <= probe_timeout < max_gap <= 60 and max_gap < timeout <= 1980, 'BUDGET')
        self.plan, self.hooks, self.window = plan, hooks, str(uuid4())
        self.end = time.monotonic() + min(timeout, self.panel.check())
        s._topology_window_spent = True
        self.ids, self.tickets = set(), set()
        self.read_cap, self.change_cap = 8, 120
        missing = ()
        try:
            self.record(kind='opening', scenario=mode, transport='stock-http-fallback')
            missing = hooks.qualify(mode, plan, self.end)
            need(type(missing) is tuple and set(missing) <= {'owned-opening-and-port-path-attestation',
                 'two-portal-allocation', 'candidate-listener-reservations', 'private-carrier-reachability',
                 'subscriber-profiles-from-applied', 'disposable-route-withdrawal-witness'}, 'FIXTURE_CAPABILITY')
            if missing:
                raise Hold('MISSING_INPUTS', missing)
            edges = {e.id: (e, True) for e in (*plan.main, plan.control)}
            self.read(edges)
            monitor = _Flow(self, mode, period, probe_timeout, max_gap)
            try:
                monitor.checkpoint('opening', time.monotonic(), tuple(e.id for e in plan.main))
                if mode == 'insert':
                    self.insert(edges, monitor)
                else:
                    self.delete(edges, monitor)
            except BaseException:
                with suppress(Exception):
                    monitor.close()
                raise
            monitor.close()
            self.left(self.read_cap)
            self.record(kind='complete', state=self.current.digest)
            return self.window
        except BaseException as error:
            self.panel.fence()
            with suppress(Exception):
                self.record(kind='hold', code=str(error) if type(error) is Hold else 'FIVE_TOPOLOGY_INPUT_UNAVAILABLE',
                            missing=missing if type(missing) is tuple else ())
            if type(error) is Hold:
                raise
            if not isinstance(error, Exception):
                raise
            raise Hold('INPUT_UNAVAILABLE') from None

    def record(self, **row):
        self.hooks.retain(dict(windowId=self.window, **row))

    def left(self, cap):
        left = min(cap, self.end - time.monotonic(), self.panel.check())
        need(left > 0, 'DEADLINE')
        return left

    def request(self, method, path, *, body=None, op=None, cap=None, wire_hooks=None):
        try:
            reply = self.panel.request(method, path, body=body, op=op,
                                       timeout=self.left(cap or self.read_cap),
                                       **({'wire_hooks':wire_hooks} if wire_hooks is not None else {}))
        except _WireHookError as exc:
            raise exc.error from None
        except Hold:
            raise
        except Exception:
            raise Hold('HTTP_UNCONFIRMED') from None
        need(type(reply) is dict, 'HTTP_REPLY')
        self.left(self.read_cap)
        return reply

    def read(self, expected, before=None, same=False, unchanged=()):
        self.left(self.read_cap)
        s = self.hooks.read(min(self.end, time.monotonic() + self.read_cap))
        self.left(self.read_cap)
        need(type(s) is State and type(s.hosts) is dict and type(s.links) is dict and type(s.listeners) is frozenset
             and type(s.locks) is int and s.locks == 0 and hexstr(s.digest, 64)
             and s.hosts.keys() == self.plan.roles().keys() and s.links.keys() == expected.keys()
             and s.listeners == frozenset(k for k, (_, applied) in expected.items() if applied), 'STATE_SCOPE')
        s = replace(s, hosts=dict(s.hosts), links=dict(s.links))
        for node, role in self.plan.roles().items():
            h = s.hosts[node]
            need(type(h) is Host and h.role == role and hexstr(h.profiles, 64) and hexstr(h.boot, 64)
                 and (before is None or h.boot == before.hosts[node].boot), 'HOST_SCOPE')
        need(len({h.boot for h in s.hosts.values()}) == 5, 'HOST_ALIAS')
        for k, (edge, applied) in expected.items():
            row = s.links[k]
            need(type(row) is LinkState and row.desired == edge and hexstr(row.digest, 64)
                 and (hexstr(row.epoch, 32) if applied else row.epoch is None), 'LINK_READBACK')
        if before is not None:
            protected = set(unchanged) | {self.plan.q, self.plan.b}
            need(all(s.hosts[n] == before.hosts[n] for n in protected)
                 and s.links[self.plan.control.id] == before.links[self.plan.control.id], 'NEIGHBOR_DRIFT')
            if same:
                need(s.hosts == before.hosts and s.links == before.links, 'UNEXPECTED_EFFECT')
        self.current = s
        self.record(kind='state', digest=s.digest)
        return s

    def intent(self, phase, link=None):
        op = str(uuid4())
        need(op not in self.ids, 'ID_REUSE')
        self.ids.add(op)
        self.record(kind='intent', phase=phase, linkId=link, operationId=op)
        return op

    def journal(self, op, kind):
        end = time.monotonic() + self.left(self.read_cap)
        while True:
            cap = end - time.monotonic()
            need(cap > 0, 'JOURNAL_TIMEOUT')
            row = self.request('GET', OPERATIONS + op + '/journal', cap=cap)
            need(row.get('operationId') == op and row.get('kind') == kind and 'error' not in row
                 and row.get('status') in ('running', 'succeeded'), 'JOURNAL_UNCONFIRMED')
            if row['status'] == 'succeeded':
                need(time.monotonic() < end, 'JOURNAL_TIMEOUT')
                self.record(kind='journal', operationId=op, operationKind=kind, status='succeeded')
                return
            time.sleep(min(.1, max(0, end - time.monotonic())))  # only this exact read is repeatable

    @staticmethod
    def graph(rows, expected, removed=None):
        need(type(rows) is list and len(rows) == len(expected) and all(type(r) is dict for r in rows), 'GRAPH_SCOPE')
        seen = {(r.get('id'), r.get('source'), r.get('target'), r.get('state') if removed else None) for r in rows}
        need(seen == {(e.id, e.source, e.target, ('removed' if e.id == removed else 'retained') if removed else None)
                      for e in expected}, 'GRAPH_SCOPE')

    def save(self, edge, expected, monitor, path, phase):
        monitor.drain()
        old = edge.id or None
        op = self.intent(phase, old)
        before = self.current
        body = {'priority': edge.priority, 'autoDeploy': False} if old else edge.save_body()
        self.approve(dict(phase=phase, linkId=old, operationId=op, source=edge.source,
                          target=edge.target, port=edge.port, priority=edge.priority))
        self.read(expected, before, same=True)
        monitor.gate()
        reply = self.request('PUT' if old else 'POST', LINKS + ('/' + old if old else ''),
                             body=body, op=op)
        new = reply.get('linkId')
        need(reply.get('executionMode') == 'rebuild' and reply.get('desiredSaved') is True
             and reply.get('status') == 'saved' and 'error' not in reply
             and 'preview' not in reply and 'priorityAdjusted' not in reply
             and hexstr(new, 24) and (new == old if old else new not in expected), 'SAVE_UNCONFIRMED')
        self.record(kind='ack', phase=phase, linkId=new, operationId=op, status='saved')
        self.journal(op, 'link-draft')
        edge = replace(edge, id=new)
        expected[new] = (edge, old is not None)
        state = self.read(expected, before, unchanged=self.plan.roles())
        need(all(state.links[k] == row for k, row in before.links.items() if k != new)
             and (old is None or state.links[old].epoch == before.links[old].epoch), 'SAVE_FOREIGN_EFFECT')
        monitor.checkpoint(phase, time.monotonic(), path)
        return edge

    def approve(self, intent):
        need(self.hooks.approve(dict(windowId=self.window, **intent), self.end) is True, 'CANCELLED')
        self.record(kind='approved', **intent)

    def change(self, edge, expected, monitor, phase, *, remove=False, preserve=False, switch=None):
        monitor.drain()
        before = self.current
        component = tuple(e for e, _ in expected.values() if e.id != self.plan.control.id)
        node_ids = {n for e in component for n in (e.source, e.target)}
        preview_op = self.intent(phase + ':preview', edge.id)
        report = self.request('POST', PREVIEW, body={'linkId': edge.id, **({'remove': True} if remove else {})},
                              op=preview_op, cap=30)
        ticket, nodes = report.get('previewId'), report.get('nodes')
        def ordinary(node):
            return (type(node) is dict and 'accountExitChange' not in node and type(node.get('profiles')) is list
                    and len(node['profiles']) == 2 and all(type(p) is dict and p.get('protectedChanged') is False
                        and p.get('change') in ('create', 'replace', 'unchanged') and 'tunnelMigration' not in p
                        for p in node['profiles']) and {p.get('profile') for p in node['profiles']} == {'main', 'bridge'})
        need(report.get('allowed') is True and (hexstr(ticket, 64) or hexstr(ticket, 128)) and ticket not in self.tickets
             and type(nodes) is list and len(nodes) == len(node_ids)
             and all(ordinary(n) for n in nodes)
             and {n.get('nodeId') for n in nodes} == node_ids
             and all(key not in report for key in ('error', 'removalRefusal', 'acceptClientChanges', 'portalRestart',
                 'idleRelayPreparation', 'extraInboundExitChanges', 'accountExitPreviewOnly', 'transitBlocked',
                 'cascadePublications', 'familyRestarts', 'pathControllers', 'removalFallbacks'))
             and report.get('clientChanges', []) == [], 'PREVIEW_REFUSED')
        if remove:
            graph = report.get('previewGraph')
            need(report.get('removal') is True and type(graph) is dict and graph.get('version') == 1
                 and graph.get('kind') == 'remove-link', 'REMOVAL_PREVIEW_SCOPE')
            self.graph(graph.get('edges'), component, edge.id)
            portal = next(n for n in nodes if n['nodeId'] == self.plan.p)
            if preserve:
                need(portal.get('exitImpact') is None and all(k not in portal for k in (
                    'portalExitChange', 'portalExitGeoChange', 'portalExitPath', 'portalExitGeoPaths')), 'REMOVAL_EXIT_LOSS')
        self.tickets.add(ticket)
        intent = dict(phase=phase, linkId=edge.id, previewOperationId=preview_op,
                      previewDigest=hashlib.sha256(ticket.encode('ascii')).hexdigest())
        self.record(kind='preview', **intent)
        self.journal(preview_op, 'preview')
        operation = self.intent(phase, edge.id)
        self.approve(dict(**intent, operationId=operation))
        self.read(expected, before, same=True)
        monitor.gate()
        if switch is not None:
            monitor.target_rule = None
            monitor.paths.add(switch)
        if remove and not preserve:
            monitor.target_rule = None
            monitor.withdrawal = True
        # This is the only confirmation attempt, even if a later journal says succeeded.
        reply = self.request('DELETE' if remove else 'POST', LINKS + '/' + edge.id + ('' if remove else '/deploy'),
                             body={'expectedPreview': ticket}, op=operation, cap=self.change_cap)
        need(reply.get('allowed') is True and reply.get('operationId') == operation and reply.get('previewId') == ticket
             and reply.get('executionMode') == 'rebuild' and 'error' not in reply and 'removalRefusal' not in reply
             and reply.get('noChanges') is not True and reply.get('transitBlocked') is not True
             and reply.get('applyOutcome', 'applied') == 'applied'
             and (reply.get('deleted') == edge.id and reply.get('kind') == 'delete' and reply.get('deleteOutcome') == 'applied'
                  and reply.get('status') in (None, 'applied', 'succeeded')
                  if remove else reply.get('status') == 'succeeded'), 'EFFECT_UNCONFIRMED')
        self.record(kind='ack', operationId=operation, status='applied' if remove else 'succeeded', **intent)
        self.journal(operation, 'delete' if remove else 'apply')
        if remove:
            del expected[edge.id]
        else:
            expected[edge.id] = (edge, True)
        state = self.read(expected, before, unchanged=set(self.plan.roles()) - node_ids)
        if not remove:
            need(state.links[edge.id].epoch != before.links[edge.id].epoch, 'APPLY_EPOCH_UNCHANGED')
        return time.monotonic()

    def insert(self, edges, monitor):
        p = self.plan
        old, = p.main
        path = (old.id,)
        old = self.save(replace(old, priority=200), edges, monitor, path, 'save-priority')
        monitor.checkpoint('apply-priority', self.change(old, edges, monitor, 'apply-priority'), path)
        lower = self.save(Edge('', p.r, p.a, p.ports[0]), edges, monitor, path, 'save-downstream')
        monitor.checkpoint('apply-downstream', self.change(lower, edges, monitor, 'apply-downstream'), path)
        upper = self.save(Edge('', p.p, p.r, p.ports[1]), edges, monitor, path, 'save-upstream')
        path = (upper.id, lower.id)
        monitor.checkpoint('apply-upstream', self.change(upper, edges, monitor, 'apply-upstream', switch=path), path)
        # A fresh probe after upstream Apply and before the next write must use the new default.
        monitor.paths = {path}
        monitor.checkpoint('delete-old', self.change(old, edges, monitor, 'delete-old', remove=True, preserve=True), path)

    def delete(self, edges, monitor):
        head, tail = self.plan.main
        for step, remaining, phase in ((tail, (tail, head), 'delete-tail'), (head, (head,), 'delete-head')):
            monitor.drain()
            report = self.request('GET', PRECHECK + head.id)  # selected head, then the still-present head
            selection, chain, actions = (report.get(k) for k in ('target', 'chain', 'actions'))
            need(report.get('version') == 1 and report.get('coverage') == 'complete' and 'error' not in report
                 and 'operation' not in report and not report.get('exitRefusals')
                 and type(report.get('blockers')) is list and set(report['blockers']) <= {'unreachable-dependencies'}
                 and type(selection) is dict and (selection.get('id'), selection.get('kind'), selection.get('presence'))
                 == (head.id, 'link', 'present') and type(chain) is dict and type(actions) is dict
                 and (chain.get('state') == 'ordered' and chain.get('steps') == [e.id for e in remaining]
                      and actions.get('chain') is True if step is tail
                      else chain.get('state') == 'none' and chain.get('steps') == [] and actions.get('standard') is True),
                 'PRECHECK_REFUSED')
            self.graph(report.get('links'), remaining)
            self.record(kind='precheck', phase=phase, linkId=head.id, nextLinkId=step.id,
                        orderedRemaining=tuple(e.id for e in remaining))
            stamp = self.change(step, edges, monitor, phase, remove=True)
            monitor.checkpoint(phase, stamp, (), withdrawn=True)
            monitor.paths.clear()
