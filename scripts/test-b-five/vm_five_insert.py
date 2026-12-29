"""One-shot TEST B insertion on the ordinary, already applied five-role fork."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from queue import Empty
import time
from uuid import uuid4

import simple_fork_baseline as baseline
from topology_window import Edge, LINKS, PRECHECK, PREVIEW, TopologyWindow, _StockWire, hexstr
import vm_fork_ppp as ppp
import vm_fork_traffic as traffic
from vm_timing import scaled

EXERCISE = 'five-insert'
STOCK = (('P','R1'), ('R1','B'), ('R1','A'))
TAIL, MIDDLE = ('R2','B'), ('R1','R2')
INSERT_TAIL_PORT, INSERT_MIDDLE_PORT = (traffic.INSERT_PORTS[pair] for pair in (TAIL, MIDDLE))
OLD_DEFAULT, NEW_DEFAULT, GEO = ('P','R1','B'), ('P','R1','R2','B'), ('P','R1','A')
OLD_PPP, NEW_PPP = ('R1','B'), ('R1','R2','B')


class Hold(RuntimeError):
    pass


def need(ok, check):
    if not ok:
        raise Hold('FIVE_INSERT_'+check)


@dataclass(frozen=True)
class State:
    cards: tuple           # tuple of complete projected card pins in role order
    edges: dict            # id -> (Edge, applied epoch or None, business digest)
    native: dict           # role -> both profile/runtime digests, see Native.read
    digest: str            # separately retained source evidence


@dataclass(frozen=True)
class Sample:
    nonce: str
    path: tuple            # actual roles, never the scheduled path
    status: str            # ok or miss (completed on the owned wire)
    digest: str
    ppp_epoch: ppp.LacEpoch | None = None  # private join; not a published row field


class NativeRead:
    """Join the pinned majority view with both native profile slots and listeners."""

    def __init__(self, session, fixture, captured, retain, *, owner, watch, tproxy):
        self.read = session.bind_observer(baseline.majority_reader,insert=True)
        self.fixture, self.retain = fixture, retain
        self.watch, self.tproxy = watch, tproxy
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
        card_pins = dict(data['insert']['cardPins'])
        need(len(cards)==len(data['cards'])==len(card_pins)==len(data['insert']['cardPins'])==5 and
             cards.keys()==card_pins.keys()==set(role_ids.values()), 'CARD_ROSTER')
        for role, kind in zip(baseline.ROLES,('portal','relay','relay','bridge','bridge')):
            row = cards[role_ids[role]]
            need((row.get('name'),row.get('address'),row.get('kind'),row.get('active'))==
                 (role,traffic.ADDRESSES[role],kind,True) and hexstr(card_pins[row['id']],64), 'CARD_IDENTITY')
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

        def projection(raw):
            return (raw['insert'],raw['cards'],raw['locks'],raw['profileSnapshots'],
                    {r['id']:{k:v for k,v in r.items() if k!='status'} for r in raw['links']})
        need(projection(data)==projection(follow), 'MAJORITY_DRIFT')
        self.watch.inventory(deadline)
        self.watch.check(deadline)
        proof = dict(kind='five-insert-inventory', cards=card_pins, native=native,
                     links={lid:{'sha256':r[2],'epoch':r[1]} for lid,r in rows.items()},
                     pppIdentity=asdict(self.watch.epoch))
        raw = traffic.encode(proof)
        pin = traffic.digest(raw)
        if pin not in self.retained:
            self.retain(pin,raw)
            self.retained.add(pin)
        return State(tuple(card_pins[role_ids[r]] for r in baseline.ROLES),rows,native,pin)


class ProbeWindow:
    """Join subscriber Main/Geo and an independently attributed PPP lane.

    open_samples(phase, deadline) enters a bounded context yielding a queue of
    (lane, observation_monotonic, Sample) or a producer exception. The producers
    run while the P owner is in HTTP; they never use the owner's PanelSession.
    For a native window, successful context exit must join the original producer.
    """

    def __init__(self, open_samples, record, *, ppp_epoch=None):
        self.open_samples, self.record = open_samples, record
        need(ppp_epoch is None or type(ppp_epoch) is ppp.LacEpoch, 'PPP_SCOPE')
        self.ppp_epoch = ppp_epoch
        self.nonces = set()

    @contextmanager
    def _joined_samples(self, phase, deadline):
        failure = None
        with self.open_samples(phase, deadline) as receipts:
            try:
                yield receipts
            except BaseException as exc:
                failure = exc
                raise
        # The producer owns its cleanup, not the consumer's STOP decision.
        if failure is not None:
            raise failure

    def __call__(self, phase, before, after, write, deadline):
        lanes = ('default','geo','ppp')
        need(set(before)==set(after)==set(lanes) and all(before[lane] and after[lane] for lane in lanes),
             'FLOW_SCOPE')
        last_ok, interruptions, stamps, switched = {}, {}, {}, set()
        ppp_during = False
        receipt_floor = None
        opening = time.monotonic()
        with self._joined_samples(phase,deadline) as receipts:
            def next_one(writing=None, settled=None, *, ready_only=False):
                nonlocal ppp_during
                left = deadline-time.monotonic()
                need(left>0, 'FLOW_NOT_RESTORED')
                try:
                    item = receipts.get(timeout=0 if ready_only else min(.25,left))
                except Empty:
                    return
                if isinstance(item,BaseException):
                    raise item
                lane, at, s = item
                need(lane in lanes and type(at) in (int,float) and opening<=at<=time.monotonic() and
                     at>stamps.get(lane,0) and type(s) is Sample and hexstr(s.nonce,32) and
                     s.nonce not in self.nonces and hexstr(s.digest,64), 'FLOW_RECEIPT')
                # An observer/generation loss is a STOP, even if the payload
                # producer also reports a completed miss on the old socket.
                epoch = self.ppp_epoch if lane == 'ppp' else None
                need(type(s.ppp_epoch) is type(epoch) and s.ppp_epoch == epoch, 'PPP_SESSION_CHANGED')
                self.nonces.add(s.nonce)
                stamps[lane] = at
                b,a = before[lane],after[lane]
                paths = (b,) if writing is None or at<writing else (a,) if at>=settled or lane in switched else (b,a)
                if s.status=='ok':
                    need(type(s.path) is tuple and s.path and s.path in paths, 'FLOW_WRONG_PATH')
                    if a!=b and s.path==a:
                        switched.add(lane)
                    if interruptions.get(lane) and interruptions[lane][-1][-1] is None:
                        interruptions[lane][-1][-1] = at
                    last_ok[lane] = at
                else:
                    need(s.status=='miss' and s.path==(), 'FLOW_UNPROVED')
                    need(writing is not None and at>=writing, 'FLOW_OPENING')
                    episodes = interruptions.setdefault(lane,[])
                    if episodes and episodes[-1][-1] is None:
                        episodes[-1][2] = at
                    else:
                        episodes.append([last_ok.get(lane),at,at,None])
                if epoch is not None and writing is not None and writing < at < receipt_floor:
                    ppp_during = True
                self.record(dict(kind='insert-flow',phase=phase,lane=lane,status=s.status,path=s.path,
                                 evidenceSha256=s.digest,observedNs=round(at*1e9)))
                target = b if writing is None else a
                ready = s.status=='ok' and s.path==target and (
                    settled is None or at>=settled)
                return lane, ready

            def collect(writing=None, settled=None):
                ready = set()
                while len(ready)<len(lanes):
                    result = next_one(writing,settled)
                    if result is not None:
                        lane, valid = result
                        if valid:
                            ready.add(lane)
                        else:
                            ready.discard(lane)

            collect()
            writing = settled = None

            def before_dispatch():
                if self.ppp_epoch is not None:
                    # The original R1/P fence can take time. Do not submit
                    # while an already delivered sampler failure is pending.
                    for _ in range(64):
                        if next_one(ready_only=True) is None:
                            break
                    else:
                        raise Hold('FIVE_INSERT_FLOW_BACKLOG')

            def dispatch():
                nonlocal writing
                # Timestamp only after the original request bytes were sent.
                need(writing is None and time.monotonic() < deadline, 'FLOW_DISPATCH')
                writing = time.monotonic()

            def reply(body_read_start):
                nonlocal settled, receipt_floor
                now = time.monotonic()
                need(writing is not None and settled is None and type(body_read_start) in (int,float) and
                     writing <= body_read_start <= now < deadline, 'FLOW_REPLY')
                receipt_floor, settled = body_read_start, now

            if self.ppp_epoch is None:
                dispatch()
                write()
                reply(time.monotonic())
            else:
                write(before_dispatch=before_dispatch, on_dispatch=dispatch, on_reply=reply)
                need(settled is not None, 'FLOW_REPLY')
            collect(writing,settled)
        # The original context has joined its producer. Consume its final
        # queued frames, including a STOP queued after the first three OKs.
        # No tail may leave an open interruption or advance the writer.
        if self.ppp_epoch is not None:
            for _ in range(64):
                if next_one(writing,settled,ready_only=True) is None:
                    break
            else:
                raise Hold('FIVE_INSERT_FLOW_BACKLOG')
            need(all(row[-1] is not None for episodes in interruptions.values() for row in episodes),
                 'FLOW_NOT_RESTORED')
            need(ppp_during, 'PPP_DURING_UNPROVED')
        for lane in lanes:
            self.record(dict(kind='insert-interruption',phase=phase,lane=lane,
                             boundsNs=[[None if t is None else round(t*1e9) for t in row]
                                       for row in interruptions.get(lane,[])]))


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


class Window(TopologyWindow):
    """Stock sequential HTTP wire, with a fork-specific state and sample join."""
    def __init__(self, session, *, read, probes, retain, timeout, ppp_fence=None, deadline=None):
        super().__init__(session)
        self.observe, self.probes, self.retain = read, probes, retain
        self.end = time.monotonic()+min(timeout, session.check())
        if deadline is not None:
            self.end = min(self.end, deadline)
        self.window, self.ids, self.tickets = str(uuid4()), set(), set()
        self.read_cap, self.change_cap = scaled(18), scaled(120)
        self.panel = _StockWire(session, fixed_precheck=True)
        self.ppp_fence = ppp_fence
        self.current = None
        self.operations = []

    def record(self, **row):
        self.retain(dict(windowId=self.window, **row))

    def wire_hooks(self, phase, *, before_dispatch=None, on_dispatch=None, on_reply=None):
        if self.ppp_fence is None:
            return None

        def before_send():
            self.ppp_fence('before-'+phase, self.end)
            if before_dispatch is not None:
                before_dispatch()

        return before_send, on_dispatch, on_reply

    def state(self, expected, *, unchanged=False, outside=()):
        cap = self.left(self.read_cap)
        state = self.observe(expected.copy(), min(self.end,time.monotonic()+cap))
        self.left(self.read_cap)
        need(type(state) is State and hexstr(state.digest,64) and len(state.cards)==5 and
             set(state.native)==set(baseline.ROLES) and state.edges.keys()==expected.keys() and
             all(row[0]==edge and (hexstr(row[1],32) if applied else row[1] is None) and hexstr(row[2],64)
                 for lid,(edge,applied) in expected.items() for row in (state.edges[lid],)), 'STATE_SCOPE')
        if self.current is not None:
            need(state.cards==self.current.cards, 'CARD_DRIFT')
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
                           body=body, op=op, cap=scaled(20), wire_hooks=self.wire_hooks(phase))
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
                              op=preview,cap=scaled(30),wire_hooks=self.wire_hooks('preview-'+phase))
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
                                   phase,before_dispatch=before_dispatch,on_dispatch=on_dispatch,on_reply=on_reply))
            need(ack.get('allowed') is True and ack.get('operationId')==operation and ack.get('previewId')==ticket and
                 ack.get('executionMode')=='rebuild' and not {'error','removalRefusal'}.intersection(ack) and
                 ack.get('noChanges') is not True and ack.get('transitBlocked') is not True and
                 ack.get('applyOutcome','applied')=='applied' and
                 ((ack.get('kind'),ack.get('deleted'),ack.get('deleteOutcome'))==('delete',edge.id,'applied')
                  and ack.get('status') in (None,'applied','succeeded')
                  if remove else ack.get('status')=='succeeded'), 'EFFECT_ACK')
            if self.ppp_fence is not None:
                self.ppp_fence('after-'+phase, self.end)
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
                self.probes(phase, before_paths, after_paths, write, self.end)
            else:
                # Withdrawal checks the removed wire's projected config and
                # listener inventory, not whether a Geo hostname can fall
                # through the still-present default path.
                write()
        finally:
            active = False
        need(settled, 'EFFECT_UNCONFIRMED')
        self.operations.append((phase,edge.id,operation))

    def run(self, cards, edges):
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
                # The native scope joins only this prefix; active() closes
                # the original witness and refuses the unqualified teardown.
                return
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


def activate(session, context, *, sampler=None, inventory_sink=None):
    """Native P activation seam; never fall back to an offline or sequential probe.

    sampler(session, context, fixture, captured, login, ppp_epoch=...) must
    return a qualified open_samples for ProbeWindow. The epoch is an expected
    identity, not sampled evidence. No built-in producer qualifies. The sink
    retains insertion evidence only (no subscription or credentials).
    """
    need(callable(sampler) and callable(inventory_sink), 'NATIVE_SAMPLER_NOT_QUALIFIED')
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
        with traffic.provision(context.roles,gate=gate,retain=inventory_sink,controller_source=controller,
                               timeout=budget(790),exercise=EXERCISE) as fixture:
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
                captured = baseline.capture_snapshot(session,owner,read,
                    timeout=min(budget(110),traffic.left(watch.end)),record=record)
                watch.checkpoint('after-capture',watch.end)
                assignment, = assignments
                login = issue(session,owner,captured,assignment,context)
                observe = NativeRead(session,fixture,captured,inventory_sink,owner=owner,watch=watch,tproxy=tproxy)
                open_samples = sampler(session,context,fixture,captured,login,ppp_epoch=watch.epoch)
                need(callable(open_samples), 'NATIVE_SAMPLER_NOT_QUALIFIED')
                window = Window(session,read=observe,probes=ProbeWindow(open_samples,record,ppp_epoch=watch.epoch),
                                retain=record,timeout=min(budget(790),traffic.left(watch.end)),
                                ppp_fence=watch.checkpoint,deadline=watch.end)
                window.run(observe.cards,observe.initial)
    except BaseException:
        session._unknown = True
        raise
