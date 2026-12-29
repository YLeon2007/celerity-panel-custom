"""One-shot TEST B insertion on the ordinary, already applied five-role fork."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import time
from uuid import uuid4

import simple_fork_baseline as baseline
from topology_window import Edge, LINKS, PRECHECK, PREVIEW, TopologyWindow, _StockWire, hexstr
import vm_fork_ppp as ppp
import vm_fork_traffic as traffic
from vm_guest import CARD_FIELD, INSERT_CARD_EVENT_FIELDS, INSERT_CARD_SETTING_FIELDS, five_insert_reason
from vm_timing import max_cut_seconds, scaled

EXERCISE = 'five-insert'
STOCK = (('P','R1'), ('R1','B'), ('R1','A'))
TAIL, MIDDLE = ('R2','B'), ('R1','R2')
INSERT_TAIL_PORT, INSERT_MIDDLE_PORT = (traffic.INSERT_PORTS[pair] for pair in (TAIL, MIDDLE))
OLD_DEFAULT, NEW_DEFAULT, GEO = ('P','R1','B'), ('P','R1','R2','B'), ('P','R1','A')
OLD_PPP, NEW_PPP = ('R1','B'), ('R1','R2','B')
LANES = ('default','geo','ppp')
PHASES = ('apply-priority','apply-tail','apply-middle','delete-old')
SCHEMA = 'c3-test-b-five-insert/v1'
SCOPE = ('insert','delete-old','cut','restore')
POINT_SECONDS = 14
CHECKPOINT_SECONDS = ppp.INSERT_CHECKPOINT_SECONDS


class Hold(RuntimeError):
    pass


def need(ok, check):
    if not ok:
        raise Hold('FIVE_INSERT_'+check)


class CardDrift(Hold):
    def __init__(self):
        super().__init__('FIVE_INSERT_CARD_DRIFT')


@contextmanager
def preserve_insert_refusal(context):
    """Run fixture cleanup, but do not let its exception erase a typed STOP."""
    primary = None
    try:
        with context as owned:
            try:
                yield owned
            except Exception as exc:
                if five_insert_reason(exc) is not None:
                    primary = exc
                raise
    except Exception:
        if primary is None:
            raise
    if primary is not None:
        raise primary.with_traceback(primary.__traceback__) from None


def card_pin(row):
    if type(row) is not dict or row.keys() != {'settings','telemetry','settingsSha256','telemetrySha256'}:
        return False
    for key, cap in (('settings',INSERT_CARD_SETTING_FIELDS),('telemetry',INSERT_CARD_EVENT_FIELDS)):
        fields = row[key]
        if not (type(fields) is dict and len(fields)<=cap and all(
                type(k) is str and CARD_FIELD.fullmatch(k) and type(v) is str and len(v)==43 and
                all(c.isascii() and (c.isalnum() or c in '-_') for c in v) for k,v in fields.items()) and
                row[key+'Sha256']==traffic.digest(traffic.encode(fields)[:-1])):
            return False
    return bool(row['settings']) and not row['settings'].keys() & row['telemetry'].keys()


def card_changes(before, after, key):
    return sorted(k for k in before[key].keys() | after[key].keys() if before[key].get(k)!=after[key].get(k))


def compare_cards(before, after, record, phase):
    """Same role order at both ends. Only settings block the next dispatch."""
    pairs = tuple(zip(baseline.ROLES, before, after, strict=True))
    drifts = [(role,card_changes(a,b,'settings')) for role,a,b in pairs if a['settingsSha256']!=b['settingsSha256']]
    def emit(kind, role, fields):
        for i in range(0,len(fields),INSERT_CARD_EVENT_FIELDS):  # fit the original serial line bound
            record(dict(kind=kind,phase=phase,role=role,fields=fields[i:i+INSERT_CARD_EVENT_FIELDS]))
    if drifts:
        try:
            for role, fields in drifts:
                emit('insert-card-drift',role,fields)
        finally:
            raise CardDrift() from None
    for role, a, b in pairs:
        if a['telemetrySha256']!=b['telemetrySha256']:
            emit('insert-card-telemetry',role,card_changes(a,b,'telemetry'))


def keep(retain, **proof):
    raw = traffic.encode(proof)
    pin = traffic.digest(raw)
    retain(pin, raw)
    return pin


def cut_row(row, *, active, require_drops):
    return (type(row) is dict and row.keys() == {'dialer','listener','port','activatedNs','expiresNs',
            'releaseRequestedNs','active','drops','ambiguousTCP'} and
            (row['dialer'],row['listener'],row['port']) == ('R2','R1',INSERT_MIDDLE_PORT) and
            row['active'] is active and type(row['ambiguousTCP']) is int and row['ambiguousTCP'] == 0 and
            all(type(row[k]) is int for k in ('activatedNs','expiresNs')) and
            0 < row['activatedNs'] < row['expiresNs'] and
            (row['releaseRequestedNs'] is None if active else type(row['releaseRequestedNs']) is int and
             row['activatedNs'] <= row['releaseRequestedNs'] < row['expiresNs']) and
            type(row['drops']) is dict and row['drops'].keys() == {'dialerToListener','listenerToDialer'} and
            all(type(n) is int and n >= 0 for n in row['drops'].values()) and
            (not require_drops or sum(row['drops'].values()) > 0))


class Points:
    """Owner-thread observations. There is no miss retry or background reader."""
    def __init__(self, sample, check, retain, gate):
        self.sample, self.check, self.retain, self.gate = sample, check, retain, gate
        self.nonces, self.labels = set(), set()

    def point(self, label, wires, paths, deadline, *, blocked=False):
        need(label not in self.labels, 'POINT_REPLAY')
        self.labels.add(label)
        pre = label.startswith('before-') or label == 'cut-during'
        if pre:
            self.check(label, deadline)
        rows = {}
        for lane in LANES:
            nonce = uuid4().hex
            need(nonce not in self.nonces, 'POINT_REPLAY')
            self.nonces.add(nonce)
            self.gate()
            start = time.monotonic_ns()
            cap = min(deadline, time.monotonic()+scaled(POINT_SECONDS))
            path, pin = self.sample(wires,lane,nonce,cap,blocked=blocked and lane!='geo')
            stop = time.monotonic_ns()
            need(stop < int(cap*1e9) and hexstr(pin,64), 'FLOW_NOT_RESTORED')
            need(type(path) is tuple and path == paths[lane], 'FLOW_WRONG_PATH')
            rows[lane] = dict(nonce=nonce, evidenceSha256=pin, startedNs=start, observedNs=stop)
        if not pre:
            self.check(label,deadline)
        return keep(self.retain,kind='five-insert-point',label=label,samples=rows), rows

    def around(self, phase, before, after, write, deadline):
        before_pin, opening = self.point('before-'+phase,*before(),deadline)
        stamps = {}
        def mark(key):
            def event(body_read_start=None):
                need(key not in stamps, 'WRITE_MARK_REPLAY')
                stamps[key] = time.monotonic_ns() if body_read_start is None else int(body_read_start*1e9)
            return event
        write(before_dispatch=mark('dispatchNs'),on_dispatch=mark('sentNs'),on_reply=mark('replyReadNs'))
        stamps['settledNs'] = time.monotonic_ns()
        need(tuple(stamps)==('dispatchNs','sentNs','replyReadNs','settledNs') and
             list(stamps.values())==sorted(stamps.values()), 'WRITE_MARKS')
        after_pin, closing = self.point('after-'+phase,*after(),deadline)
        return dict(beforeSha256=before_pin,afterSha256=after_pin, **stamps,
                    upperBoundNs={lane:closing[lane]['observedNs']-opening[lane]['observedNs'] for lane in LANES})


@dataclass(frozen=True)
class State:
    cards: tuple           # separate settings and telemetry commitments in role order
    edges: dict            # id -> (Edge, applied epoch or None, business digest)
    native: dict           # role -> both profile/runtime digests, see Native.read
    digest: str            # separately retained source evidence


class NativeRead:
    """Join the pinned majority view with both native profile slots and listeners."""

    def __init__(self, session, fixture, captured, retain, *, owner, watch, tproxy, record):
        self.read = session.bind_observer(baseline.majority_reader,insert=True)
        self.fixture, self.retain = fixture, retain
        self.watch, self.tproxy = watch, tproxy
        self.record = record
        self.plan = captured.plan
        p = self.plan
        self.cards = dict(zip(baseline.ROLES,(p.portal,p.primary,p.reserve,p.geo,p.default)))
        self.initial = {(a,b):Edge(lid,self.cards[a],self.cards[b],port,100 if b=='A' else 50)
                        for b,a,port,lid,_ in captured.links}
        original = {row[:4]:row[4] for row in owner.links if row[1]=='R1'}
        self.install_transition = {row[3]:(original[row[:4]],row[4]) for row in captured.links if row[1]=='R1'}
        self.install_main, = {after for _,after in self.install_transition.values()}
        self.r1_advanced = False
        self.retained = set()

    def __call__(self, expected, deadline):
        def read():
            return self.read(traffic.left(deadline))
        self.watch.inventory(deadline)
        data = read()
        # These are capped existence bits. The separate owned PPP read checks
        # the exact Install, grant and both accounts on either side.
        need(data.get('locks')==0 and data.get('insert',{}).get('forbidden')==[1,1,0,0], 'MAJORITY_SCOPE')
        role_ids = self.cards
        cards = {r['id']:r for r in data['cards']}
        def read_cards(raw):
            rows = raw['insert']['cardPins']
            pins = dict(rows)
            need(len(pins)==len(rows)==5 and pins.keys()==set(role_ids.values()) and all(map(card_pin,pins.values())),
                 'CARD_ROSTER')
            return tuple(pins[role_ids[r]] for r in baseline.ROLES)
        card_pins = read_cards(data)
        need(len(cards)==len(data['cards'])==5 and cards.keys()==set(role_ids.values()), 'CARD_ROSTER')
        for role, kind in zip(baseline.ROLES,('portal','relay','relay','bridge','bridge')):
            row = cards[role_ids[role]]
            names = sorted(key for key, check in (('name',row.get('name')==role),
                ('ip',row.get('address')==traffic.ADDRESSES[role]),('cascadeRole',row.get('kind')==kind),
                ('active',row.get('active') is True)) if not check)
            if names:
                try:
                    self.record(dict(kind='insert-card-drift',phase='bookend',role=role,fields=names))
                finally:
                    raise CardDrift() from None
        observed = {r['id']:r for r in data['links']}
        need(len(observed)==len(data['links']) and observed.keys()==expected.keys(), 'LINK_ROSTER')
        roles = {v:k for k,v in role_ids.items()}
        rows, wires = {}, []
        for lid, (e, applied) in expected.items():
            r = observed[lid]
            opts = e.save_body()
            need((r['source'],r['target'],r.get('reserved'))==(e.source,e.target,False) and
                 all(r.get(k)==opts[k] for k in ('mode','active','ipVersion','priority','autoDeploy','tunnelPort',
                                                'tunnelProtocol','tunnelTransport','tunnelSecurity','tunnelEncryption')) and
                 r.get('dualStack') is not True, 'LINK_DESIRED')
            a,b = roles[e.source],roles[e.target]
            geo = r.get('geoRouting')
            need(geo == {'enabled':True,'domains':['full:'+self.plan.geo_target.host],'geoip':[]}
                 if b=='A' else geo is None or type(geo) is dict and geo.get('enabled') is not True and
                 not geo.get('domains') and not geo.get('geoip'), 'LINK_GEO')
            if applied:
                need(r.get('applied')=={'listener':e.source,'mode':'reverse','protocol':'vless','port':e.port,
                                        'uuid':r.get('tunnelUuid')} and baseline.matches(baseline.BOOT,r.get('tunnelUuid')) and
                     hexstr(r.get('epoch'),32) and hexstr(r.get('mainSha256'),64), 'LINK_APPLIED')
                wires.append([a,b,e.port,lid[-8:]])
            else:
                need(r.get('status')=='pending' and all(r.get(k) is None for k in ('applied','epoch','mainSha256')), 'LINK_DRAFT')
            rows[lid] = (e,r.get('epoch'),r.get('businessSha256'))
        native = self.fixture.insertion_inventory(wires,deadline,tproxy=self.tproxy)
        self.r1_advanced |= native['R1']['main']['profile'] != self.install_main
        for lid,(edge,applied) in expected.items():
            if not applied:
                continue
            stored = observed[lid]['mainSha256']
            live = native[roles[edge.source]]['main']['profile']
            # Install can change MAIN before any subsequent Apply refreshes
            # the original links. Only the already verified Capture's exact
            # pre/post pair for those original R1 links can bridge the gap.
            need(stored == live or not self.r1_advanced and self.install_transition.get(lid) == (stored,live),
                 'LIVE_MAIN_PIN')
        follow = read()
        settled_pins = read_cards(follow)
        compare_cards(card_pins,settled_pins,self.record,'bookend')

        def projection(raw):
            return (raw['insert']['forbidden'],raw['cards'],raw['locks'],raw['profileSnapshots'],
                    {r['id']:{k:v for k,v in r.items() if k!='status'} for r in raw['links']})
        need(projection(data)==projection(follow), 'MAJORITY_DRIFT')
        self.watch.inventory(deadline)
        self.watch.check(deadline)
        proof = dict(kind='five-insert-inventory', cardSettings={role_ids[r]:pin['settingsSha256']
                     for r,pin in zip(baseline.ROLES,settled_pins,strict=True)}, native=native,
                     links={lid:{'sha256':r[2],'epoch':r[1]} for lid,r in rows.items()},
                     pppIdentity=asdict(self.watch.epoch))
        raw = traffic.encode(proof)
        pin = traffic.digest(raw)
        if pin not in self.retained:
            self.retain(pin,raw)
            self.retained.add(pin)
        return State(settled_pins,rows,native,pin)


def choose(report, anchor, edges, *, single=False):
    """Consume the stock window's actual next choice; never plan a substitute.

    The shipped chain UI won't open a passage for a partial ordered suffix
    or any exit-in-use refusal, even when some other link is deletable.
    """
    component = {anchor}
    nodes = {edges[anchor].source, edges[anchor].target}
    for _ in edges:
        for lid, e in edges.items():
            if nodes.intersection((e.source,e.target)):
                component.add(lid)
                nodes.update((e.source,e.target))
    need(type(report) is dict and report.get('version') == 1 and report.get('coverage') == 'complete'
         and not any(k in report for k in ('error','operation')) and not report.get('exitRefusals')
         and type(report.get('blockers')) is list and all(x=='unreachable-dependencies' for x in report['blockers']),
         'PRECHECK_REFUSED')
    target, action, chain = (report.get(k) for k in ('target','actions','chain'))
    need(type(target) is dict and (target.get('kind'),target.get('id'),target.get('presence')) == ('link',anchor,'present')
         and type(action) is dict and type(chain) is dict and type(chain.get('steps')) is list, 'PRECHECK_TARGET')
    rows = report.get('links')
    need(type(rows) is list and len(rows)==len(component) and
         all(type(r) is dict and hexstr(r.get('id'),24) for r in rows) and
         {(r['id'],r.get('source'),r.get('target')) for r in rows} ==
         {(lid,edges[lid].source,edges[lid].target) for lid in component}, 'PRECHECK_SCOPE')
    steps = chain['steps']
    if single:
        need(action.get('standard') is True and action.get('chain') is False and
             chain.get('state') == 'ambiguous' and not steps, 'PRECHECK_REFUSED')
        return anchor, ()
    if len(component) == 1:
        need(action.get('standard') is True and action.get('chain') is False and
             chain.get('state') == 'none' and not steps, 'PRECHECK_REFUSED')
        return anchor, ()
    need(action.get('chain') is True and chain.get('state') == 'ordered' and len(steps)==len(component)
         and all(hexstr(s,24) for s in steps) and set(steps)==component and
         all(edges[a].source==edges[b].target for a,b in zip(steps,steps[1:])), 'PRECHECK_ORDER')
    return steps[0], tuple(steps)


def applied_wires(expected, cards):
    roles = {node:role for role,node in cards.items()}
    return [[roles[e.source],roles[e.target],e.port,lid[-8:]] for lid,(e,applied) in expected.items() if applied]


class Window(TopologyWindow):
    """Stock sequential HTTP wire, with a fork-specific state and sample join."""
    def __init__(self, session, *, read, probes, retain, timeout, ppp_fence=None, deadline=None, keep_proof=None):
        super().__init__(session)
        self.observe, self.probes, self.retain = read, probes, retain
        self.end = time.monotonic()+min(timeout, session.check())
        if deadline is not None:
            self.end = min(self.end, deadline)
        self.window, self.ids, self.tickets = str(uuid4()), set(), set()
        self.read_cap, self.change_cap = scaled(18), scaled(120)
        self.panel = _StockWire(session, fixed_precheck=True, absolute_budget=ppp_fence is not None)
        self.ppp_fence = ppp_fence
        self.keep_proof = keep_proof
        self.current = None
        self.operations = []
        self.writes = {}

    def record(self, **row):
        self.retain(dict(windowId=self.window, **row))

    def dispatch_budget(self, cap, *, following=None):
        reserve = 2*self.read_cap if following is None else following
        # self.end is already inside the original dial's cleanup reserve.
        total = cap + reserve
        need(min(self.end-time.monotonic(),self.panel.check()) >= total, 'DISPATCH_BUDGET')

    def wire_hooks(self, phase, *, cap, before_dispatch=None, on_dispatch=None, on_reply=None):
        if self.ppp_fence is None:
            return None

        following = (2*self.read_cap+scaled(3*POINT_SECONDS+CHECKPOINT_SECONDS)
                     if phase in PHASES else None)
        def before_send():
            self.dispatch_budget(cap,following=following)
            self.ppp_fence('dispatch-'+phase, self.end)
            self.dispatch_budget(cap,following=following)
            if before_dispatch is not None:
                before_dispatch()

        return before_send, on_dispatch or (lambda:None), on_reply or (lambda _:None)

    def state(self, expected, *, unchanged=False, outside=()):
        cap = self.left(self.read_cap)
        state = self.observe(expected.copy(), min(self.end,time.monotonic()+cap))
        self.left(self.read_cap)
        need(type(state) is State and hexstr(state.digest,64) and len(state.cards)==5 and all(map(card_pin,state.cards)) and
             set(state.native)==set(baseline.ROLES) and state.edges.keys()==expected.keys() and
             all(row[0]==edge and (hexstr(row[1],32) if applied else row[1] is None) and hexstr(row[2],64)
                 for lid,(edge,applied) in expected.items() for row in (state.edges[lid],)), 'STATE_SCOPE')
        if self.current is not None:
            compare_cards(self.current.cards,state.cards,self.retain,'state')
            need(all(state.native[r]==self.current.native[r] for r in outside), 'OUTSIDE_DRIFT')
            if unchanged:
                need(state.edges==self.current.edges and state.native==self.current.native, 'UNEXPECTED_EFFECT')
        self.current = state
        self.record(kind='state', digest=state.digest)
        return state

    def save(self, edge, expected, phase):
        before = self.state(expected, unchanged=True)
        op = self.intent(phase, edge.id or None)
        body = {'priority':edge.priority,'autoDeploy':False} if edge.id else edge.save_body()
        ack = self.request('PUT' if edge.id else 'POST', LINKS+('/'+edge.id if edge.id else ''),
                           body=body, op=op, cap=scaled(20), wire_hooks=self.wire_hooks(phase,cap=scaled(20)))
        lid = ack.get('linkId')
        need(hexstr(lid,24) and (lid==edge.id if edge.id else lid not in expected) and
             ack.get('executionMode')=='rebuild' and ack.get('desiredSaved') is True and ack.get('status')=='saved'
             and not {'error','preview','priorityAdjusted'}.intersection(ack), 'SAVE_ACK')
        self.record(kind='ack',phase=phase,operationId=op,linkId=lid,status='saved')
        self.journal(op,'link-draft')
        edge = replace(edge,id=lid)
        expected[lid] = (edge,lid in before.edges)
        after = self.state(expected,outside=baseline.ROLES)
        need(all(after.edges[k]==v for k,v in before.edges.items() if k!=lid) and
             (lid not in before.edges or before.edges[lid][1]==after.edges[lid][1]), 'SAVE_SIDE_EFFECT')
        return edge

    def precheck(self, selected, edges, *, single=False):
        report = self.request('GET',PRECHECK+selected)
        lid, order = choose(report,selected,edges,single=single)
        self.record(kind='precheck',linkId=selected,nextLinkId=lid,orderedRemaining=order,
                    reportSha256=traffic.digest(traffic.encode(report)))
        return lid

    def change(self, edge, expected, phase, *, before_paths=None, after_paths=None, remove=False):
        sampling = before_paths is not None
        need(sampling == (after_paths is not None) and (sampling or remove), 'FLOW_SCOPE')
        before = self.state(expected,unchanged=True)
        component = {edge.source,edge.target}
        for _ in expected:
            for other,_ in expected.values():
                if component.intersection((other.source,other.target)):
                    component.update((other.source,other.target))
        preview = self.intent(phase+'-preview',edge.id)
        report = self.request('POST',PREVIEW,body={'linkId':edge.id,**({'remove':True} if remove else {})},
                              op=preview,cap=scaled(30),wire_hooks=self.wire_hooks('preview-'+phase,cap=scaled(30)))
        ticket, nodes = report.get('previewId'), report.get('nodes')
        need(report.get('allowed') is True and report.get('noChanges') is not True and
             (hexstr(ticket,64) or hexstr(ticket,128)) and ticket not in self.tickets and
             type(nodes) is list and len(nodes)==len(component) and
             all(type(n) is dict and type(n.get('profiles')) is list and len(n['profiles'])==2 and
                 all(type(p) is dict and p.get('change') in ('create','replace','unchanged') and
                     p.get('protectedChanged') is False and 'tunnelMigration' not in p for p in n['profiles']) and
                 {p.get('profile') for p in n['profiles']}=={'main','bridge'} and 'accountExitChange' not in n for n in nodes) and
             {n.get('nodeId') for n in nodes}==component and report.get('clientChanges',[])==[] and
             not {'error','removalRefusal','acceptClientChanges','portalRestart','transitBlocked','pathControllers',
                  'familyRestarts','cascadePublications','removalFallbacks','idleRelayPreparation','accountExitPreviewOnly',
                  'extraInboundExitChanges'}.intersection(report), 'PREVIEW_REFUSED')
        if remove:
            g = report.get('previewGraph')
            need(report.get('removal') is True and type(g) is dict and g.get('version')==1 and
                 g.get('kind')=='remove-link', 'DELETE_PREVIEW')
            self.graph(g.get('edges'),[e for e,_ in expected.values() if e.source in component],edge.id)
        p = next((n for n in nodes if n['nodeId']==self.portal),None)
        if p is not None and sampling:
            need(p.get('exitImpact') not in ('lost','blocked','default-lost') and
                 not {'portalExitGeoPaths','portalExitGeoChange'}.intersection(p), 'PREVIEW_EXIT_DRIFT')
            edges_by_pair = {(e.source,e.target):e.id for e,_ in expected.values()}
            if before_paths==after_paths and before_paths['geo']:
                # A scoped multi-hop DTO may show the same path on both sides.
                need(not {'exitImpact','portalExitChange'}.intersection(p), 'PREVIEW_EXIT_DRIFT')
            else:
                change = p.get('portalExitChange')
                need(type(change) is dict and change.keys()=={'before','after'} and all(
                    type(change[k]) is dict and (change[k].get('nodeId'),change[k].get('linkId')) ==
                    (self.cards[path[-1]],edges_by_pair[(self.cards[path[-2]],self.cards[path[-1]])])
                    for k,path in (('before',before_paths['default']),('after',after_paths['default']))),
                    'PREVIEW_WRONG_EXIT')
            if 'portalExitPath' in p:
                dto = p['portalExitPath']

                def check_path(name, path):
                    actual = dto.get(name)
                    if not path:
                        return actual is None or type(actual) is list and actual[-1:]==[None]
                    ids = [self.cards[r] for r in path]
                    return type(actual) is list and len(actual)==len(ids)-1 and all(
                        type(hop) is dict and (hop.get('nodeId'),hop.get('linkId'))==(b,edges_by_pair.get((a,b)))
                        for hop,a,b in zip(actual,ids,ids[1:]))

                need(type(dto) is dict and dto.keys()=={'before','after'} and
                     check_path('before',before_paths['default']) and check_path('after',after_paths['default']),
                     'PREVIEW_WRONG_PATH')
        self.tickets.add(ticket)
        self.record(kind='preview',phase=phase,linkId=edge.id,operationId=preview,
                    previewDigest=sha256(ticket.encode('ascii')).hexdigest())
        self.journal(preview,'preview')
        self.state(expected,unchanged=True)
        operation = self.intent(phase,edge.id)
        path = LINKS+'/'+edge.id+('' if remove else '/deploy')
        # The native sampler owns the interval, not the request. It must call
        # this exactly once, on this owner thread. Lost ACK is never read as success.
        attempted = settled = False
        from threading import get_ident
        owner = get_ident()

        def write(*, before_dispatch=None, on_dispatch=None, on_reply=None):
            nonlocal attempted, settled
            need(not attempted and active and get_ident()==owner, 'NO_REPLAY')
            if self.ppp_fence is not None:
                need(all(callable(hook) for hook in (before_dispatch,on_dispatch,on_reply)), 'FLOW_WIRE_SCOPE')
            attempted = True
            ack = self.request('DELETE' if remove else 'POST',path,body={'expectedPreview':ticket},
                               op=operation,cap=self.change_cap,wire_hooks=self.wire_hooks(
                                   phase,cap=self.change_cap,before_dispatch=before_dispatch,on_dispatch=on_dispatch,on_reply=on_reply))
            need(ack.get('allowed') is True and ack.get('operationId')==operation and ack.get('previewId')==ticket and
                 ack.get('executionMode')=='rebuild' and not {'error','removalRefusal'}.intersection(ack) and
                 ack.get('noChanges') is not True and ack.get('transitBlocked') is not True and
                 ack.get('applyOutcome','applied')=='applied' and
                 ((ack.get('kind'),ack.get('deleted'),ack.get('deleteOutcome'))==('delete',edge.id,'applied')
                  and ack.get('status') in (None,'applied','succeeded')
                  if remove else ack.get('status')=='succeeded'), 'EFFECT_ACK')
            self.record(kind='ack',phase=phase,linkId=edge.id,operationId=operation,status='applied')
            self.journal(operation,'delete' if remove else 'apply')
            if remove:
                del expected[edge.id]
            else:
                expected[edge.id] = (edge,True)
            after = self.state(expected,outside=tuple(r for r,nid in self.cards.items() if nid not in component))
            need(remove or after.edges[edge.id][1]!=before.edges[edge.id][1], 'APPLY_EPOCH')
            settled = True

        active = True
        try:
            if sampling:
                if self.ppp_fence is None:
                    self.probes(phase, before_paths, after_paths, write, self.end)  # historical offline model only
                else:
                    timing = self.probes.around(phase,
                        lambda:(applied_wires(expected,self.cards),before_paths),
                        lambda:(applied_wires(expected,self.cards),after_paths),write,self.end)
                    self.writes[phase] = keep(self.keep_proof,kind='five-insert-write',phase=phase,
                        operationId=operation,linkId=edge.id, **timing)
            else:
                # Withdrawal checks the removed wire's projected config and
                # listener inventory, not whether a Geo hostname can fall
                # through the still-present default path.
                write()
        finally:
            active = False
        need(settled, 'EFFECT_UNCONFIRMED')
        self.operations.append((phase,edge.id,operation))

    def run(self, cards, edges, *, exercise_cut=None):
        s = self.session
        need(not self.spent and not getattr(s,'_topology_window_spent',False) and not s._unknown and
             not s._setup_identity and not s._onboarding_wizard and s._broadcast_wire is None and
             bool(s._csrf) and bool(s._cookie), 'PANEL_SESSION')
        self.spent = s._topology_window_spent = True
        self.cards = dict(cards)
        need(set(cards)==set(baseline.ROLES) and len(set(cards.values()))==5 and
             all(hexstr(x,24) for x in cards.values()) and edges.keys()==set(STOCK) and
             all((e.source,e.target,e.port,e.priority)==(cards[a],cards[b],port,100 if b=='A' else 50)
                 and hexstr(e.id,24) for a,b,port in baseline.EDGES for e in (edges[a,b],)) and
             len({e.id for e in edges.values()})==3, 'OPENING')
        self.portal = cards['P']
        anchor, old, geo = (edges[k] for k in STOCK)
        expected = {e.id:(e,True) for e in (anchor,old,geo)}
        stock = dict(default=OLD_DEFAULT,geo=GEO,ppp=OLD_PPP)
        inserted = dict(default=NEW_DEFAULT,geo=GEO,ppp=NEW_PPP)
        try:
            self.state(expected)
            old = self.save(replace(old,priority=200),expected,'save-priority')
            self.change(old,expected,'apply-priority',before_paths=stock,after_paths=stock)
            tail = self.save(Edge('',cards['R2'],cards['B'],INSERT_TAIL_PORT),expected,'save-tail')
            self.change(tail,expected,'apply-tail',before_paths=stock,after_paths=stock)
            middle = self.save(Edge('',cards['R1'],cards['R2'],INSERT_MIDDLE_PORT),expected,'save-middle')
            self.change(middle,expected,'apply-middle',before_paths=stock,after_paths=inserted)
            self.precheck(old.id,{lid:e for lid,(e,_) in expected.items()},single=True)
            self.change(old,expected,'delete-old',before_paths=inserted,after_paths=inserted,remove=True)
            if self.ppp_fence is not None:
                need(callable(exercise_cut), 'CUT_MISSING')
                _, deleted, operation = self.operations[-1]
                return exercise_cut(operation,deleted,middle.id,applied_wires(expected,self.cards),self.current,inserted)
            self.precheck(geo.id,{lid:e for lid,(e,_) in expected.items()},single=True)
            self.change(geo,expected,'delete-geo',remove=True)
            remaining = {e.id:e for e in (anchor,middle,tail)}
            while remaining:
                # Same selection as the shipped Firefox exercise. The fresh
                # report, not this selection, decides what we may delete.
                selected = middle.id if len(remaining)==3 else anchor.id
                lid = self.precheck(selected,remaining)
                self.change(remaining[lid],expected,'delete-chain',remove=True)
                del remaining[lid]
            self.record(kind='complete',digest=self.current.digest)
            return {'windowId':self.window,'operations':self.operations,'evidenceSha256':self.current.digest}
        except BaseException:
            self.panel.fence()
            raise


def activate(session, context):
    """Native P exercise on the original PPP and existing fabric owner."""
    need(context is not None and context._insert_scope(), 'ACTIVATION_SCOPE')
    need(set(context.roles)==set(baseline.ROLES) and not context.l2tp_install_continuation, 'ACTIVATION_SCOPE')
    from vm_fork_entry import identify, subscriber, RESERVE_LIMITS
    from vm_five_client import issue
    from r1_ppp_provision import provision_from_substrate, read_owned
    from vm_guest import RUN

    gate, record = context.remaining, context.record

    def budget(cap):
        value = min(scaled(cap),gate()-scaled(15),session.check()-scaled(15))
        need(value>=1, 'BUDGET')
        return value

    def deadline(cap):
        return time.monotonic()+budget(cap)

    session.start_five()
    try:
        context.source('vm_five_insert.py')
        context.source('topology_window.py')
        context.source('vm_five_client.py')
        context.source('vm_five_relay.py')
        actor, actor_sha = context.source('r1_ppp_provision.py')
        observer, observer_sha = context.source('r1_ppp.py')
        controller, _ = context.source('vm_fork_controller.py')
        read = session.bind_observer(baseline.majority_reader)
        opening = session.bind_observer(baseline.majority_reader,insert=True)(budget(12))
        need(opening.get('insert')=={'forbidden':[0]*4,'cardPins':[]} and opening.get('locks')==0 and
             not opening.get('links') and not opening.get('cards'), 'ACTIVATION_OPENING')
        archive = context.relay['archiveSha256']
        r1 = provision_from_substrate(gate,actor,actor_sha,context.substrate,
            host_boot=context.host_boot,relay_archive_sha256=archive,deadline=deadline(155),
            record=record,retain=context.retain)
        lac = ppp.prepare_lac(context.substrate,host_boot=context.host_boot,archive_sha256=archive,
                              gate=gate,deadline=deadline(145),record=record)
        with preserve_insert_refusal(traffic.provision(context.roles,gate=gate,retain=context.retain,controller_source=controller,
                               timeout=budget(790),exercise=EXERCISE)) as fixture:
            assignments = []
            owner = baseline.prepare(session,lambda nonce,timeout:identify(context,nonce,timeout),
                                     read_owned(RUN/'client',0o600,16384).decode('ascii'),read,
                                     geo_target=fixture.geo_target,default_target=fixture.default_target,
                                     timeout=budget(350),limits=RESERVE_LIMITS.scaled(),record=record,access_logs=True,
                                     before_setup=lambda portal,timeout:assignments.append(
                                         subscriber(session,portal,timeout,ordinary=True)))
            session.bind_five(owner)
            relay_read = session.bind_observer(ppp.majority_reader,node_id=owner.plan.primary,ordinary=True)
            with ppp.active(session,owner,lac,r1,readback=relay_read,r1_source=observer,
                            r1_source_sha256=observer_sha,deadline=min(fixture.end,deadline(790)),
                            record=record,retain=context.retain,ordinary=True,insertion=True) as (watch,tproxy):
                watch.checkpoint('before-capture',watch.end)
                def capture_budget():
                    need(min(traffic.left(watch.end),gate(),session.check()) >=
                         scaled(90+10+CHECKPOINT_SECONDS), 'DISPATCH_BUDGET')
                capture_budget()
                captured = baseline.capture_snapshot(session,owner,read,
                    timeout=min(scaled(110),gate(),traffic.left(watch.end)-scaled(CHECKPOINT_SECONDS)),
                    record=record,before_dispatch=capture_budget)
                watch.checkpoint('after-capture',watch.end)
                assignment, = assignments
                login = issue(session,owner,captured,assignment,context)
                observe = NativeRead(session,fixture,captured,context.retain,owner=owner,watch=watch,tproxy=tproxy,record=record)
                points = Points(fixture.insertion_probe(captured,login),watch.checkpoint,context.retain,gate)
                window = Window(session,read=observe,probes=points,keep_proof=context.retain,
                                retain=record,timeout=min(scaled(790),gate(),traffic.left(watch.end)),
                                ppp_fence=watch.checkpoint,deadline=watch.end)

                def exercise_cut(op,deleted,middle,wires,state,paths):
                    end = window.end
                    direct = fixture.insertion_no_direct_b(wires,state.native,min(end,time.monotonic()+window.read_cap))
                    arm = keep(context.retain,kind='five-insert-cut-arm',operationId=op,deletedLinkId=deleted,
                               middleLinkId=middle,inventorySha256=state.digest)
                    record(dict(kind='insert-delete-confirmed',phase='delete-old',operationId=op))
                    context.arm_insert(op,deleted,middle,arm)
                    seconds = max_cut_seconds()
                    window.dispatch_budget(seconds,following=scaled(3*POINT_SECONDS+CHECKPOINT_SECONDS+10))
                    with context.cut_carrier('R2','R1',INSERT_MIDDLE_PORT,seconds=seconds) as counter:
                        opening = counter()
                        need(cut_row(opening,active=True,require_drops=False), 'CUT_OPENING')
                        cut_end = min(end,time.monotonic()+seconds-scaled(10))
                        blocked, _ = points.point('cut-during',wires,dict(default=(),geo=GEO,ppp=()),cut_end,blocked=True)
                        observed = counter()
                        need(cut_row(observed,active=True,require_drops=True), 'CUT_PROOF')
                    restored = counter()
                    need(cut_row(restored,active=False,require_drops=True) and
                         all(restored[k]==observed[k]==opening[k] for k in ('activatedNs','expiresNs')) and
                         all(restored['drops'][k]>=observed['drops'][k] for k in observed['drops']), 'CUT_RESTORE')
                    recovered, _ = points.point('cut-restored',wires,paths,end)
                    return dict(armSha256=arm,noDirectBSha256=direct,blockedSha256=blocked,recoveredSha256=recovered,
                                cutReceiptSha256=traffic.digest(traffic.encode(restored)))

                proof = window.run(observe.cards,observe.initial,exercise_cut=exercise_cut)
            need(hexstr(watch.identity_sha256,64) and tuple(window.writes)==PHASES, 'CASE_PROOF')
            case = dict(schema=SCHEMA,scope=list(SCOPE),teardownVerified=False,writes=window.writes,
                        pppIdentitySha256=watch.identity_sha256, **proof)
        return case
    except BaseException:
        session._unknown = True
        raise
