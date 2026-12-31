"""Each admitted recovery worker runs one cut on one original PPP session."""
from concurrent.futures import Future, TimeoutError as JoinTimeout
import json
from threading import Thread, get_ident
import time
from uuid import uuid4

from vm_recovery_panel import Cleanup, valid_pin
from vm_recovery_wire import PHASES, Wire, encode, sha, literal, UUID, SHA, OID
from vm_timing import scaled
from vm_guest import RECOVERY_SCHEMA as SCHEMA

PHASE_STEPS = ('preview','down','restarted','action','released','new-preview','settled')
EPISODE_SECONDS = {'apply':449, 'delete':353}
PPP_RESERVE = 30


def steps_for(kind):
    need(kind in EPISODE_SECONDS, 'CASE_OPERATION')
    prefix = ('opening','edited') if kind=='apply' else ('opening',)
    return (*prefix, *(kind+'-'+step for step in PHASE_STEPS))


def ppp_step(label):
    return 'scenario-opening' if label=='opening' else label


def ppp_labels(kind):
    return ('census-before','census-after','before-capture','after-capture',
            *(ppp_step(label) for label in steps_for(kind)), 'verified')


def admit_window(operations, remaining):
    need(len(operations) in (1,2) and all(k in EPISODE_SECONDS for k in operations), 'CASE_OPERATION')
    need(remaining >= scaled(PPP_RESERVE+sum(EPISODE_SECONDS[k] for k in operations)),
         'BUDGET_BEFORE_SECOND_CUT' if len(operations)==2 else 'BUDGET_BEFORE_CUT')


LANES = ('default','geo','ppp')
PROBE_STEPS = ('opening','down','action','settled')
EFFECTS = {'opening':set(),'edited':{'edit'},'preview':{'preview'},'down':{'cut','journal','eof','sentNs','eofNs','cutBeforeNs','cutAfterNs'},
           'restarted':{'panel','report'},'action':{'actions','seen','unlock'},'released':{'release'},
           'new-preview':{'preview'},'settled':{'ack'}}


def need(ok, code):
    if not ok:
        raise RuntimeError('FIVE_RECOVERY_'+code)


def form(label):
    return label if label in ('opening','edited') else label.split('-',1)[1]


def path_guard(lane, path, listener):
    expected = (('R1','B') if lane=='ppp' else ('P','R1','A' if lane=='geo' and listener=='main' else 'B'))
    need(type(path) in (list,tuple) and tuple(path)==expected, 'DIRECT_EXIT')


def require_retained(state):
    need(state.get('lock',{}).get('locked') is True, 'EARLY_UNLOCK')


def ack(value, kind, op, status):
    need(value==dict(operationId=op,kind=kind,status=status), 'RECEIPT_LOST')
    return value


def kill_guard(value, expected):
    need(type(value) is dict and value.keys()=={'old','signal','wait','signalNs'} and value['old']==expected and
         valid_pin(expected) and type(value['signal']) is type(value['wait']) is int and
         (value['signal'],value['wait'])==(9,-9) and timed(value['signalNs']), 'CUT_UNPROVED')
    return value


def result_of(future, remaining=None):
    try:
        return future.result(timeout=remaining)
    except (RuntimeError,OSError,ValueError,JoinTimeout):
        raise RuntimeError('FIVE_RECOVERY_RECEIPT_LOST') from None


def dispatch_worker(handle):
    result = Future()

    def work():
        try:
            result.set_result(handle())
        except BaseException as exc:
            result.set_exception(exc)

    thread = Thread(target=work, name='five-recovery-http', daemon=True)
    thread.start()
    return result, thread


def cancel_dispatch(handle, thread, deadline, primary=None):
    # Closing the original socket is never an EOF witness. No executor exit
    # waiting on the transport's much longer default HTTP timeout.
    cleanup=Cleanup(deadline)
    cleanup.attempt('original-http-abort',handle.abort)
    cleanup.attempt('original-http-join',thread.join,min(scaled(2),cleanup.left()))
    cleanup.attempt('original-http-reaped',need,not thread.is_alive(),'CLEANUP_UNKNOWN')
    cleanup.finish(primary)


def expect_pending(handle, received):
    need(getattr(handle,'eof_ns',None) is None, 'CUT_UNPROVED')
    if received.done():
        reply = result_of(received)
        need(type(reply) is dict and reply.get('status')=='succeeded','RECEIPT_LOST')
        need(False,'FINISHED_BEFORE_CUT')


def acquire_journal(wire, handle, received, gate, end):
    while True:
        gate()
        expect_pending(handle, received)
        if time.monotonic() >= end:
            need(False,'JOURNAL_MISSING')
        if handle.sent_ns is not None:
            proof = wire.journal(handle.operation_id)
            if proof is not None and proof['state'] in PHASES[:4] and proof.get('writer') is not None:
                expect_pending(handle, received)
                return proof
        time.sleep(.035)


def timed(row):
    return type(row) is list and len(row)==2 and all(type(x) is int and x>0 for x in row) and row[0]<row[1]


def wire_ns(pair):
    need(type(pair) is list and len(pair)==2 and all(literal('[1-9][0-9]{1,21}',x) for x in pair), 'CLOCK')
    out = [int(x) for x in pair]
    need(timed(out), 'CLOCK')
    return out


def check_state(row):
    need(type(row) is dict and row.keys()=={'journal','lock','status','link','neighbors','xray','readNs'},'STATE_SHAPE')
    wire_ns(row['readNs'])
    j,lock,status,link,peers,xray = (row[k] for k in ('journal','lock','status','link','neighbors','xray'))
    need(type(lock) is dict and type(lock.get('locked')) is bool and type(status) is dict and
         literal(UUID,status.get('operationId')) and type(peers) is dict and len(peers)==2 and
         all(literal(OID,k) for k in peers),'STATE_SHAPE')
    if j is not None:
        need(type(j) is dict and j.get('operationId')==status['operationId'] and literal(UUID,j.get('stageId')) and
             j['stageId']==status.get('stageId') and j.get('state') in PHASES and
             type(j.get('originalWriterGone')) is bool and literal(SHA,j.get('manifestSha256')) and
             literal(SHA,j.get('journalSha256')), 'JOURNAL_SHAPE')
    need(link is None or type(link) is dict and literal(OID,link.get('id')) and link['id'] not in peers,'LINK_SHAPE')
    r = xray.get('main',{}) if type(xray) is dict else {}
    need(xray.get('geoListener') in ('main','absent') and type(r.get('pid')) is int and r['pid']>1 and
         literal('[1-9][0-9]{0,20}',r.get('startTicks')) and literal(SHA,r.get('profileSha256')),'XRAY_SHAPE')


def check_traffic(rows, xray, read_end, geo):
    need(type(rows) is list and len(rows)==3,'TRAFFIC_ROSTER')
    last = read_end
    nonces = set()
    for lane,row in zip(LANES,rows):
        need(type(row) is dict and row.keys()=={'lane','nonce','proof','r1Epoch','r1ProfileSha256','atNs'} and
             row['lane']==lane and literal('[0-9a-f]{32}',row['nonce']) and row['nonce'] not in nonces and
             timed(row['atNs']) and last<=row['atNs'][0] and type(row['proof']) is dict,'TRAFFIC_SHAPE')
        nonces.add(row['nonce'])
        last = row['atNs'][1]
        path_guard(lane,row['proof'].get('path'),geo)
        orig = row['proof'].get('origin',{})
        need(orig.get('nonce')==row['nonce'] and orig.get('gateway')==row['proof']['path'][-1] and
             literal(SHA,row['proof'].get('tlsSha256')) and
             type(row['proof'].get('access')) is dict and set(row['proof']['access'])=={'P','R1','R2','A','B'} and
             all(bool(events)==(role in row['proof']['path']) for role,events in row['proof']['access'].items()) and
             all(literal(SHA,h) for h in row['proof'].get('rawWindowSha256',{}).values()) and
             set(row['proof']['rawWindowSha256'])==set(row['proof']['access']) and
             row['r1Epoch']==[xray['main']['pid'],xray['main']['startTicks']] and
             row['r1ProfileSha256']==xray['main']['profileSha256'],'TRAFFIC_EPOCH')
    return last


def validate_proof(row):
    need(type(row) is dict,'EVIDENCE_SHAPE')
    if row.get('kind')=='five-recovery-book':
        need(row.keys()=={'kind','schema','steps','ppp','target','r1','operation'} and row['schema']==SCHEMA and
             row['operation'] in EPISODE_SECONDS and
             literal(OID,row['target']) and literal(OID,row['r1']) and row['r1']!=row['target'] and
             type(row['steps']) is list and len(row['steps'])==len(steps_for(row['operation'])) and
             all(literal(SHA,x) for x in row['steps']) and len(set(row['steps']))==len(row['steps']),'BOOK_SHAPE')
        return True
    need(row.get('kind')=='five-recovery-step' and row.keys()=={'kind','label','state','effect','traffic','atNs'} and
         any(row['label'] in steps_for(k) for k in EPISODE_SECONDS) and type(row['effect']) is dict and row['effect'].keys()==EFFECTS[form(row['label'])] and
         timed(row['atNs']),'STEP_SHAPE')
    check_state(row['state'])
    times = wire_ns(row['state']['readNs'])
    last = times[1]
    if form(row['label']) in PROBE_STEPS:
        # DELETE publishes P first, so Geo already uses the default exit before R1 restarts.
        geo = 'absent' if row['label'].startswith('delete-') else row['state']['xray']['geoListener']
        last = check_traffic(row['traffic'],row['state']['xray'],last,geo)
    else:
        need(row['traffic']==[], 'TRAFFIC_ROSTER')
    need(row['atNs'][0]<=times[0] and last<=row['atNs'][1],'STEP_ORDER')
    return True


def validate_book(case, load):
    from r1_ppp_runner import validate_identity
    need(type(case) is dict and case.keys()=={'schema','bookSha256','operation'} and case['schema']==SCHEMA and
         case['operation'] in EPISODE_SECONDS and
         literal(SHA,case['bookSha256']),'CASE_SHAPE')
    book=load(case['bookSha256'],'five-recovery-book')
    validate_proof(book)
    kind = case['operation']
    need(book['operation']==kind, 'CASE_OPERATION')
    rows=[load(pin,'five-recovery-step') for pin in book['steps']]
    nonces=set(); last=0
    for name,row in zip(steps_for(kind),rows):
        validate_proof(row)
        need(row['label']==name and last<row['atNs'][0] and not any(x['nonce'] in nonces for x in row['traffic']), 'STEP_ORDER')
        last=row['atNs'][1]
        nonces.update(x['nonce'] for x in row['traffic'])
        if row['state']['link'] is not None:
            need(row['state']['link']['id']==book['target'] and row['state']['link']['source']==book['r1'],'LINK_SCOPE')
    opening=rows[0]
    need(opening['effect']=={} and opening['state']['link'] and opening['state']['link']['edited'] is False and
         opening['state']['lock']=={'locked':False} and opening['state']['status']['status']=='succeeded', 'OPENING_JOIN')
    prior=opening
    if kind=='apply':
        prior=rows[1]
        need(prior['effect']['edit']['operationId']==prior['state']['status']['operationId'] and
             prior['state']['link']['edited'] is True and opening['state']['xray']==prior['state']['xray'],'EDIT_JOIN')
    ppp=book['ppp']; checkpoints=ppp['checkpoints']
    preview,down,restart,action,release,new,final=rows[-len(PHASE_STEPS):]
    effect=down['effect']; kill=effect['cut']; old=kill['old']; current=restart['effect']['panel']
    kill_guard(kill,old)
    need(valid_pin(current) and old['boot']==current['boot']==ppp['pBoot'] and
         old['data']==current['data'] and old['lock']==current['lock'] and
         all(old[k]!=current[k] for k in ('pid','namespace')) and old['start']<current['start'], 'SUCCESSOR')
    op=down['state']['status']['operationId']; end_op=final['state']['status']['operationId']; j=effect['journal']
    if down['state']['lock']['locked'] is not True:
        need(False,'EARLY_UNLOCK')
    need(effect['sentNs']<effect['cutBeforeNs']<=kill['signalNs'][0]<kill['signalNs'][1]<=effect['eofNs']<=down['atNs'][0],
         'CUT_UNPROVED')
    need(j['operationId']==op and j['stageId']==down['state']['journal']['stageId'] and
         j['boot']==down['state']['journal']['boot']==ppp['r1Boot'] and j['state'] in PHASES[:4] and j['writer'] and
         kill['signalNs'][1]<=effect['cutAfterNs']<=down['atNs'][0] and
         down['state']['status']['status'] in ('running','unknown') and
         restart['state']['journal']['originalWriterGone'] is True and
         restart['effect']['report']['operationId']==op and
         all(x['state']['status']['operationId']==op for x in (restart,action,release,new)), 'CUT_JOIN')
    ack(effect['eof'],kind,op,'eof'); ack(final['effect']['ack'],kind,end_op,'succeeded')
    further={op,end_op,preview['effect']['preview']['operationId'],new['effect']['preview']['operationId']}
    need(len(further)==4 and opening['state']['status']['operationId'] not in further
         and prior['state']['status']['operationId'] not in further and
         all(literal(UUID,x) for x in further) and all(x['effect']['preview']['linkId']==book['target'] for x in (preview,new)), 'PREVIEW_JOIN')
    need(action['effect']['actions'] and len(action['effect']['actions'])<=2 and
         len(action['effect']['seen'])==len(action['effect']['actions']) and
         all(x['operationId']==op and x['nodeId']==book['r1'] for x in action['effect']['actions']) and
         action['state']['journal']['state'] in PHASES[4:] and
         release['state']['lock']==new['state']['lock']==final['state']['lock']=={'locked':False} and
         final['state']['status']['status']=='succeeded','ACTION_RELEASE_JOIN')
    need(all(x['state']['link']==prior['state']['link'] for x in (preview,down,restart,action,release,new)), 'EARLY_LINK_CHANGE')
    if kind=='delete':
        lock=down['state']['lock']; require_retained(action['state'])
        need(lock.get('kind')=='online-delete' and lock.get('operationId')==op and lock.get('linkId')==book['target'] and
             all(x['lock']==action['state']['lock'] for x in action['effect']['seen']) and
             action['state']['lock']['ownerSha256']==restart['state']['lock']['ownerSha256']==lock['ownerSha256'] and
             release['effect']['release']==dict(operationId=op,state='released',linkState='not-committed') and
             final['state']['link'] is None and final['state']['xray']['geoListener']=='absent','DELETE_JOIN')
    else:
        need(release['effect']['release']==dict(operationId=op,state='locally-settled') and
             action['effect']['unlock']=={'locked':False} and final['state']['link']['edited'] is False,'APPLY_JOIN')
    labels=('opening',*ppp_labels(kind),'closing')
    need(tuple(x['label'] for x in checkpoints)==labels and type(ppp['sshExit']) is int and ppp['sshExit']==0 and
         literal(SHA,ppp['r1SourceSha256']) and ppp['callerIntentNs']<checkpoints[0]['callerBeforeNs'] and
         checkpoints[-1]['callerAfterNs']<=ppp['callerJoinedNs'],'PPP_BOOK')
    validate_identity(ppp['r1'],'ppp0')
    need(ppp['p']['ids'][2:]+ppp['p']['ids'][:2]==ppp['r1']['l2tp']['ids'] and
         all(a['guestNs']<b['guestNs'] and a['callerBeforeNs']<=a['callerAfterNs']<b['callerBeforeNs']
             for a,b in zip(checkpoints,checkpoints[1:])), 'PPP_ORDER')
    for x,y in zip(rows,checkpoints[5:-2]):
        need(ppp_step(x['label'])==y['label'] and x['atNs'][0]<=y['callerBeforeNs']<=y['callerAfterNs']<=x['atNs'][1],'PPP_STEP')
    return True


def recovery_probe(traffic, fixture, captured, login, tproxy):
    from simple_fork_baseline import Baseline
    need(fixture.exercise=='five-recovery' and type(captured) is Baseline and captured.snapshot_verified and
         type(login) is traffic.Login and type(tproxy) is traffic.TproxyPolicy and not fixture.bound, 'TRAFFIC_SCOPE')
    fixture.bound = True
    fixture._insert_tproxy = tproxy
    w = traffic.Witness(fixture,captured,login,tproxy=tproxy,wires=[],read_wires=None)
    owner = get_ident()

    def sample(wires,lane,nonce,deadline):
        need(get_ident()==owner and traffic.recovery_wires(wires) and lane in LANES and
             literal('[0-9a-f]{32}',nonce) and nonce not in w.spent and w.next in traffic.sf.ORIGIN_PORTS,
             'TRAFFIC_SCOPE')
        w.spent.add(nonce)
        end = min(deadline,fixture.end,time.monotonic()+fixture.gate())
        w.wires = wires
        marks = w._read_marks(end,ppp=lane=='ppp')
        w.enrolled = True
        target = 'default' if lane=='ppp' else lane
        dest = w._destination(target,fixture.targets[target])
        if lane=='ppp':
            data = w._observe_insertion(lane,marks,dest,nonce,end,blocked=False)
        else:
            data = w._observe_subscriber(lane,marks,dest,nonce,end,opening=marks)
            data.pop('windows')
        return {'lane':lane,'nonce':nonce,'proof':data,
                'r1Epoch':marks['R1']['epoch'],'r1ProfileSha256':marks['R1']['profile']}
    return sample


class Scenario:
    def __init__(self, wire, panel, watch, sample, context, wires, operation):
        self.wire,self.panel,self.watch,self.sample,self.context = wire,panel,watch,sample,context
        self.wires=wires
        self.operation=operation
        self.steps=steps_for(operation)
        self.end=self.watch.end
        self.episode_started=False
        self.pins=[]; self.local={}

    def gate(self):
        remain=min(self.context.recovery_remaining(),self.end-time.monotonic())
        need(remain>0,'BUDGET')
        return remain

    def wait_for_traffic(self):
        # Wait before reading the Xray generation that the probes must match.
        pause=scaled(8)
        need(self.gate()>=pause,'BUDGET')
        time.sleep(pause)
        self.gate()

    def point(self,label,kind,op,effect,*,state=None):
        self.gate(); start=time.monotonic_ns() if state is None else int(state['readNs'][0])
        need(len(self.pins)<len(self.steps) and self.steps[len(self.pins)]==label, 'STEP_ORDER')
        status=self.wire.observe(kind,op) if state is None else state
        if form(label) in ('down','restarted') or label=='delete-action':
            require_retained(status)
        # Until the final DELETE, A must still run with its own Geo link.
        roster=self.wires if label!='delete-settled' else [r for r in self.wires if r[:2]!=['R1','A']]
        samples=[]
        for lane in LANES if form(label) in PROBE_STEPS else ():
            before=time.monotonic_ns()
            try:
                datum=self.sample(roster,lane,uuid4().hex,min(self.end,time.monotonic()+min(scaled(9),self.gate())))
            except RuntimeError as exc:
                if str(exc) in ('SIMPLE_FORK_TRAFFIC_SUBSCRIBER_ROUTE','SIMPLE_FORK_TRAFFIC_FLOW_TAG_PEER',
                                'SIMPLE_FORK_TRAFFIC_INSERT_PPP_CARRIER'):
                    need(False,'DIRECT_EXIT')
                raise RuntimeError('FIVE_RECOVERY_TRAFFIC_UNPROVED') from None
            samples.append(dict(datum,atNs=[before,time.monotonic_ns()]))
        self.watch.checkpoint(ppp_step(label),self.end)
        self.gate()
        if form(label)=='down':
            self.panel.down()
        row=dict(kind='five-recovery-step',label=label,state=status,effect=effect,traffic=samples,atNs=[start,time.monotonic_ns()])
        validate_proof(row)
        self.pins.append(self.keep(row))
        return status

    def keep(self,row):
        raw=encode(row); pin=sha(raw)
        self.context.retain(pin,raw); self.local[pin]=json.loads(raw)
        return pin

    def join_report(self,kind,op):
        watch_end=min(self.end,time.monotonic()+scaled(45))
        while True:
            state=self.wire.observe(kind,op)
            require_retained(state)
            if state['journal'] and state['journal']['originalWriterGone']:
                return self.wire.recovery(kind,op),state
            need(time.monotonic()<watch_end,'NODE_WRITER_STILL_LIVE')
            time.sleep(.10)

    def episode(self,kind,parent_kind,parent_op):
        wire = self.wire
        need(kind==self.operation and not self.episode_started,'CASE_OPERATION')
        admit_window((kind,),self.gate())
        self.episode_started=True
        self.end=min(self.end,time.monotonic()+scaled(EPISODE_SECONDS[kind]))
        wire.deadline=self.end
        first=wire.preview(kind)
        self.point(kind+'-preview',parent_kind,parent_op,{'preview':first})
        old=self.panel.pin()
        cut_end=min(self.end,time.monotonic()+scaled(30))
        send=wire.dispatch(kind,first,deadline=cut_end)
        op=send.operation_id
        future,thread=dispatch_worker(send)
        primary=None
        try:
            j=acquire_journal(wire,send,future,self.gate,cut_end)
            need(time.monotonic()<cut_end,'JOURNAL_MISSING')
            cut_before=time.monotonic_ns()

            def still_pending():
                expect_pending(send,future)
                send.require_pending()

            cut=kill_guard(self.panel.cut(old,pending=still_pending),old)
            cut_after=time.monotonic_ns()
            try:
                response=future.result(timeout=max(0,min(scaled(5),cut_end-time.monotonic())))
            except (RuntimeError,OSError,ValueError,JoinTimeout):
                need(False,'CUT_UNPROVED')
            if type(response) is dict and response.get('status')=='succeeded':
                need(False,'FINISHED_BEFORE_CUT')
            if send.eof_ns is None:
                need(False,'CUT_UNPROVED')
            eof_ns=send.require_cut(cut['signalNs'])
            ack(response,kind,op,'eof')
            need(send.sent_ns<cut_before<=cut['signalNs'][0]<cut['signalNs'][1]<=eof_ns,'CUT_UNPROVED')
        except BaseException as exc:
            primary=exc
            raise
        finally:
            cancel_dispatch(send,thread,min(self.end,cut_end),primary)
        self.wait_for_traffic()
        after=wire.observe(kind,op)
        require_retained(after)
        wire.confirm_cut(kind,op,kill=cut,journal=j,after=after)
        self.point(kind+'-down',kind,op,dict(cut=cut,journal=j,eof=response,sentNs=send.sent_ns,
                   eofNs=eof_ns,cutBeforeNs=cut_before,cutAfterNs=cut_after),state=after)
        new=self.panel.restart()
        wire.rebind(wire.session)
        report,restarted=self.join_report(kind,op)
        self.point(kind+'-restarted',kind,op,dict(panel=new,report=report),state=restarted)
        unlock=None
        if kind=='apply':
            wait_end=min(self.end,time.monotonic()+scaled(124))
            while unlock is None:
                need(time.monotonic()<wait_end,'ORDINARY_UNLOCK_TIMEOUT')
                unlock=wire.unlock(kind,op,report)
                if unlock is None:
                    time.sleep(.5)
                    report=wire.recovery(kind,op)
            report=wire.recovery(kind,op)
        actions=[]; seen=[]
        for _ in range(2):
            action=wire.action(kind,op,report)
            actions.append(action)
            native=wire.observe(kind,op)
            if kind=='delete':
                require_retained(native)
            seen.append(native)
            report=wire.recovery(kind,op)
            if action['action']!='restart':
                break
        need(actions[-1]['action']!='restart','NODE_ACTION_UNSETTLED')
        self.wait_for_traffic()
        self.point(kind+'-action',kind,op,dict(actions=actions,seen=seen,unlock=unlock))
        receipt=wire.release(kind,op,report)
        self.point(kind+'-released',kind,op,{'release':receipt})
        fresh=wire.preview(kind)
        self.point(kind+'-new-preview',kind,op,{'preview':fresh})
        second=wire.dispatch(kind,fresh,deadline=min(self.end,time.monotonic()+scaled(30 if kind=='apply' else 35)))
        try:
            reply=second()
        except RuntimeError:
            raise RuntimeError('FIVE_RECOVERY_RECEIPT_LOST') from None
        ack(reply,kind,second.operation_id,'succeeded')
        self.wait_for_traffic()
        post=wire.settle(kind,second.operation_id)
        self.point(kind+'-settled',kind,second.operation_id,{'ack':reply},state=post)
        return second.operation_id

    def run(self, opening_op):
        self.wire.deadline=self.watch.end
        # Refuse before the scenario's draft/dispatch if the independent window is too small.
        admit_window((self.operation,),self.gate())
        parent_kind,parent_op='apply',opening_op
        self.point('opening',parent_kind,parent_op,{},state=self.wire.preflight())
        if self.operation=='apply':
            edited=self.wire.edit()
            parent_kind,parent_op='link-draft',edited['operationId']
            self.point('edited',parent_kind,parent_op,{'edit':edited})
        return self.episode(self.operation,parent_kind,parent_op)

    def seal(self, target, r1):
        # The observer publishes recovery_identity only after its closing
        # checkpoint, original wait and PPP shutdown have been joined.
        book=dict(kind='five-recovery-book',schema=SCHEMA,steps=self.pins,ppp=self.watch.recovery_identity,target=target,
                  r1=r1,operation=self.operation)
        raw=encode(book); pin=sha(raw); self.local[pin]=json.loads(raw)
        case=dict(schema=SCHEMA,bookSha256=pin,operation=self.operation)
        validate_book(case,lambda h,k:self.local[h])
        need(self.wire.settled(),'WIRE_UNSETTLED')
        self.keep(book)
        return case


def activate(session, context, operation):
    import simple_fork_baseline as baseline
    import vm_fork_ppp as ppp
    import vm_fork_traffic as traffic
    from vm_fork_entry import identify, subscriber, RESERVE_LIMITS
    from vm_five_client import issue
    from r1_ppp_provision import provision_from_substrate, read_owned
    from vm_guest import RUN

    need(context._recovery_verified and set(context.roles)==set(baseline.ROLES) and
         not context.l2tp_install_continuation and getattr(session,'_recovery_panel',None) is not None, 'SCOPE')
    gate, record = context.recovery_remaining, context.record

    def budget(cap):
        remain=min(scaled(cap),gate()-scaled(15))
        need(remain>=1,'BUDGET')
        return remain

    def deadline(cap):
        return time.monotonic()+budget(cap)

    session.start_five()
    actor,actor_sha=context.source('r1_ppp_provision.py'); observer,observer_sha=context.source('r1_ppp.py')
    controller,_=context.source('vm_fork_controller.py')
    read=session.bind_observer(baseline.majority_reader)
    archive=context.relay['archiveSha256']
    r1=provision_from_substrate(gate,actor,actor_sha,context.substrate,host_boot=context.host_boot,
                              relay_archive_sha256=archive,deadline=deadline(155),record=record,retain=context.retain)
    lac=ppp.prepare_lac(context.substrate,host_boot=context.host_boot,archive_sha256=archive,
                        gate=gate,deadline=deadline(145),record=record)
    with traffic.provision(context.roles,gate=gate,retain=context.retain,controller_source=controller,
                           timeout=budget(790),exercise='five-recovery') as fixture:
        assignments=[]
        owner=baseline.prepare(session,lambda nonce,timeout:identify(context,nonce,timeout),
                               read_owned(RUN/'client',0o600,16384).decode('ascii'),read,
                               geo_target=fixture.geo_target,default_target=fixture.default_target,
                               timeout=budget(350),limits=RESERVE_LIMITS.scaled(),record=record,access_logs=True,
                               before_setup=lambda portal,t:assignments.append(subscriber(session,portal,t,ordinary=True)))
        session.bind_five(owner)
        relay_read=session.bind_observer(ppp.majority_reader,node_id=owner.plan.primary,ordinary=True)
        with ppp.active(session,owner,lac,r1,readback=relay_read,r1_source=observer,r1_source_sha256=observer_sha,
                        deadline=min(fixture.end,deadline(790)),record=record,retain=context.retain,
                        ordinary=True,recovery=ppp_labels(operation)) as (watch,tproxy):
            watch.checkpoint('before-capture',watch.end)
            captured=baseline.capture_snapshot(session,owner,read,timeout=min(scaled(110),budget(110),
                watch.end-time.monotonic()-scaled(4)),record=record)
            watch.checkpoint('after-capture',watch.end)
            login=issue(session,owner,captured,assignments[0],context)
            target,=(lid for dial,listen,_,lid,_ in captured.links if (listen,dial)==('R1','A'))
            wire=Wire(session,context,captured,target,operation=operation)
            wires=[[listen,dial,port,lid[-8:]] for dial,listen,port,lid,_ in captured.links]
            need(traffic.recovery_wires(wires) and len(wires)==3,'CARRIER_SCOPE')
            s=Scenario(wire,session._recovery_panel,watch,recovery_probe(traffic,fixture,captured,login,tproxy),
                       context,wires,operation)
            s.run(captured.apply_operation_id)
    case=s.seal(target,owner.plan.primary)
    session._recovery_settled=True
    return case
