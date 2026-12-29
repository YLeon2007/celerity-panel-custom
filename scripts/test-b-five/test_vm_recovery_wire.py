import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import vm_recovery_wire as wire
from vm_recovery_wire import ACTIONS, Hold, preview_body, recovery_report

OP = 'aaaa0000-0000-4000-8000-000000000001'
TICKET = 'aaaa0000-0000-4000-8000-000000000002'
R1 = '1' * 24
LINK = '2' * 24

COMPOSER = r'''
const {composeRebuildProfiles,syntheticTunnelSettings} = require('./src/modules/relay-l2tp/tests/helpers/rebuildComposerFixture');
const {createTransport} = require('./src/services/rebuildTransport');
const {removalPreviewGraph} = require('./src/services/rebuildRemovalPreviewGraph');
const {addExitImpacts} = require('./src/services/rebuildPreviewExitImpact');
const {profilePreview} = require('./src/services/rebuildCoordinator');
const id = n => String(n).padStart(24,'0');
const uuid = n => `00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
const [p,r,a,b] = ['portal','relay','bridge','bridge'].map((cascadeRole,i)=>({_id:id(i+1),cascadeRole,
    name:`synthetic-${i}`,type:'xray',active:true,ip:`192.0.2.${i+1}`,port:24443,
    xray:{inboundTag:`client-${i}`,transport:'tcp',security:'none',apiPort:23000+i}}));
const edge = (n,source,target,geoRouting) => ({_id:id(20+n),portalNode:source._id,bridgeNode:target._id,
    tunnelPort:25100+n,tunnelUuid:uuid(n),_rebuildVless:syntheticTunnelSettings(n),mode:'reverse',
    priority:geoRouting?100:50,active:true,...(geoRouting&&{geoRouting})});
const links=[edge(1,p,r),edge(2,r,b),edge(3,r,a,{enabled:true,domains:['full:geo.testb.invalid'],geoip:[]})];
const nodes=[p,r,a,b], names=new Map(nodes.map(n=>[n._id,n.name])), roles=new Map(nodes.map(n=>[n._id,n.cascadeRole]));
const pair = rows => rows.filter(row=>row.nodeId===r._id);
const relay = (rows,slot) => pair(rows).find(row=>row.profile===slot).config;
function compose(links){return composeRebuildProfiles({nodes,links});}
function exercise(anchorMode){
    const beforeLinks=structuredClone(links);beforeLinks[0].mode=anchorMode;
    const edited=structuredClone(beforeLinks);edited[2].geoRouting.domains.push('full:recovery-unused.testb.invalid');
    const usersByNode = {[p._id]:[{userId:'reader',xrayUuid:uuid(50)}]};
    const compile = links => composeRebuildProfiles({nodes,links,usersByNode,
        followRelayStates:[{node:r._id,desiredState:'installed',status:'installed',routingMode:'follow-relay',
            routingVersion:1,secretRevision:1,tproxyPort:32120}],controlPlaneAddresses:['panel.invalid']});
    const before=compile(beforeLinks), after=compile(edited), removed=compile(edited.slice(0,2));
    const priorityEdit=structuredClone(beforeLinks);priorityEdit[2].priority++;
    const t=createTransport({_id:r._id,cascadeRole:'relay'},class {},{installation:{}});
    const exitReport = (from,to,rows,remove) => {
        const report=nodes.map(n=>({nodeId:n._id,profiles:to.filter(q=>q.nodeId===n._id).map(q=>
            profilePreview(from.find(o=>o.nodeId===n._id&&o.profile===q.profile).config,q.config,q.profile))}));
        addExitImpacts(report,rows,new Map(from.filter(p=>p.profile==='main').map(p=>[p.nodeId,p.config])),to,
            id=>roles.get(id),id=>names.get(id),remove);
        return report;
    };
    const graph=removalPreviewGraph({kind:'remove-link',nodes:nodes.map(n=>n._id),links:edited,removedIds:[links[2]._id],
        changedIds:[r._id,a._id], nameFor:id=>names.get(id)});
    const nativeStage = rows => typeof t.ordinaryRecoveryStage(pair(rows))==='string';
    return {candidateStage:nativeStage(after),preimageStage:nativeStage(before),removeStage:nativeStage(removed),
        sameBridge:JSON.stringify(relay(before,'bridge'))===JSON.stringify(relay(after,'bridge')),
        mainChanged:JSON.stringify(relay(before,'main'))!==JSON.stringify(relay(after,'main')),
        changedSlots:after.filter((row,i)=>JSON.stringify(row.config)!==JSON.stringify(before[i].config)).map(row=>[row.nodeId,row.profile]),
        priorityOnlyChanged:JSON.stringify(relay(before,'main'))!==JSON.stringify(relay(compile(priorityEdit),'main')),
        defaultRoute: [before,after,removed].map(rows=>relay(rows,'main').routing.rules.find(row=>row.ruleTag==='rebuild-policy-default').outboundTag),
        applyReport:exitReport(before,after,edited,false),removeReport:exitReport(after,removed,edited,true),graph};
}
process.stdout.write(JSON.stringify({reverse:exercise('reverse'),forward:exercise('forward')}));
'''


class RecoveryWireModel(unittest.TestCase):
    def test_mongo_reader_requires_primary_majority_and_keeps_only_safe_fields(self):
        node=shutil.which('node')
        if not node or not (os.getenv('NODE_PATH') or (Path(__file__).resolve().parents[2]/'node_modules').is_dir()):
            self.skipTest('stock Node dependencies are not mounted')
        pins=dict(uri='mongodb://127.0.0.1:27157/testb_model',name='testb_model',replica='a'*24,
                  member='127.0.0.1:27157',op=OP,r1=R1,target='3'*24,ids=['2'*24,'3'*24,'4'*24],ms=900)
        mongo_model=r'''
const a=require('node:assert/strict'),mod=require('node:module'),seen=[];
const {ObjectId}=require('mongoose').mongo;
const targetId='3'.repeat(24), r='1'.repeat(24), stage='aaaa0000-0000-4000-8000-000000000002';
const modelIds=['2','3','4'].map(v=>v.repeat(24));
const lock={_id:'apply',token:'bbbb0000-0000-4000-8000-000000000003',heartbeat:new Date(1000),allowStaleUnlock:true};
function majority(o){a.equal(o.readConcern.level,'majority');a.equal(o.readPreference,'primary');a.equal(o.timeoutMS,900);}
const model={MongoClient:class{
    constructor(uri,o){majority(o);a.equal(o.retryReads,false);a.equal(o.retryWrites,false);}
    db(name){a.equal(name,'testb_model');return {admin:()=>({async command(doc){
        const member='127.0.0.1:27157';
        if(doc.hello===1)return {isWritablePrimary:true,me:member,primary:member,hosts:[member],setName:name};
        a.deepEqual(doc,{replSetGetConfig:1,commitmentStatus:true});
        return {commitmentStatus:true,config:{_id:name,settings:{replicaSetId:new ObjectId('a'.repeat(24))}}};
    }}),collection:c=>({async findOne(q,o){
        majority(o);seen.push(c);if(c==='c3_rebuild_locks'){a.deepEqual(q,{_id:'apply'});return lock;}
        a.equal(c,'rebuild_operations');
        return {_id:q._id,kind:'apply',status:'running',current:{step:'publish'},updatedAt:new Date(1000),
            ordinaryRecoveryStages:[{stageId:stage,nodeId:r,authority:'e'.repeat(64)}]};
    },find(q,o){majority(o);seen.push(c);a.deepEqual(q,{});a.equal(o.limit,4);a.equal(c,'cascadelinks');
        return {sort(key){a.deepEqual(key,{_id:1});return {async toArray(){return modelIds.map((id,i)=>({
            _id:new ObjectId(id),portalNode:new ObjectId(r),bridgeNode:new ObjectId('5'.repeat(24)),
            active:true,status:'online',priority:50,mode:'reverse',tunnelProtocol:'vless',tunnelPort:25101+i,tunnelUuid:stage,
            rebuildApplied:{listener:new ObjectId(r),mode:'reverse',protocol:'vless',port:25101+i,uuid:stage},
            rebuildApplyEpoch:'b'.repeat(32),privateField:'SYNTHETIC_MATERIAL_NOT_OUTPUT',
            ...(id===targetId&&{geoRouting:{enabled:true,domains:['full:geo.testb.invalid'],geoip:[]}}),
        }));}}; }};
    }})};}
    async close(){a.deepEqual(seen,Array(2).fill(['c3_rebuild_locks','rebuild_operations','cascadelinks']).flat());}
}};
const old=mod._load;
mod._load=function(name,...args){return name==='mongodb'?model:old.call(this,name,...args);};
'''
        proc=subprocess.run([node,'-e',mongo_model+wire._MONGO],input=wire.encode(pins),
                            cwd=Path(__file__).resolve().parents[2],
                            env={'PATH':'/usr/bin:/bin','NODE_PATH':os.getenv('NODE_PATH','')},
                            capture_output=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr.decode())
        result=json.loads(proc.stdout)
        self.assertEqual((result['status']['operationId'],result['status']['stageId']),(OP,TICKET))
        self.assertEqual(result['lock']['kind'],'ordinary')
        self.assertEqual([link['id'] for link in result['links']],pins['ids'])
        self.assertNotIn(b'SYNTHETIC_MATERIAL_NOT_OUTPUT',proc.stdout)
        self.assertNotIn(b'bbbb0000-0000-4000-8000-000000000003',proc.stdout)

    def test_receipt_requires_stock_stage_manifest_and_original_birth(self):
        product=runpy.run_path(str(Path(__file__).resolve().parents[2]/'src/services/rebuildRelayDirectHost.py'))
        reader={'__name__':'recovery_reader_model'}
        exec(compile(wire._NATIVE,'<R1 journal read>','exec'),reader)
        boot='1a0d345a-7c6f-4ceb-a898-123400000001'
        bid='3'*32
        digest=wire.sha(b'synthetic')
        backup={'backupId':bid,'phase':'apply-profiles-pending','before':{'boot':boot},'runtime':{},
                'applyPending':{'phase':'ordinary-apply-recovery-v1','nodeId':R1,'bridgeActive':False,
                                'recovery':{'operationId':OP,'stageId':TICKET,'boot':boot}},
                'privateOnly':digest}
        make=product['ordinary_receipt']
        stat=SimpleNamespace(st_dev=4,st_ino=8,st_ctime_ns=1234567890123456789,st_mtime_ns=5,st_size=1,
                             st_nlink=1,st_uid=0,st_gid=0,st_mode=0o100600)
        generation=(stat.st_dev,stat.st_ino,stat.st_ctime_ns)
        manifest_path=reader['VAULT']+'/'+bid+'/manifest.json'
        previous={'pid':21,'startTicks':'781'}
        reader['args']={'boot':boot,'node':R1,'writer':previous}
        reader['lock_writer']=lambda: None
        reader['secure_dir']=lambda _path: None
        reader['start']=lambda _pid: previous['startTicks']
        files={}
        reader['file']=lambda path,*_args,**_kw: (stat,files[path])
        def publish(state='intent'):
            manifest=product['encode'](backup)
            row=make(backup,backup['applyPending']['recovery'],product['entry'](manifest),generation,state)
            files.update({manifest_path:manifest,reader['JOURNAL']:product['encode'](row)})
            return row
        publish()
        with patch.object(reader['os'],'stat',return_value=stat):
            self.assertIsNone(reader['native'](TICKET))  # foreign, otherwise valid receipt
            seen=reader['native'](OP)
            self.assertEqual((seen['operationId'],seen['stageId'],seen['boot'],seen['state']), (OP,TICKET,boot,'intent'))
            self.assertNotIn(digest, repr(seen))
            self.assertFalse(seen['originalWriterGone'])
            reader['start']=lambda _pid: '782'  # original birth gone, number reused
            self.assertTrue(reader['native'](OP)['originalWriterGone'])
            reader['lock_writer']=lambda: {'pid':23,'startTicks':'977'}
            self.assertFalse(reader['native'](OP)['originalWriterGone'])
            files[manifest_path]+=b' '
            self.assertIsNone(reader['native'](OP))  # no positive during manifest transition
            publish()
            reader['args']['boot']='foreign'
            with self.assertRaises(ValueError):
                reader['native'](OP)

    def test_real_http_frame_reader_distinguishes_empty_eof_from_partial_json(self):
        for prefix, expected in ((b'', 'eof'), (b'HTTP/1.1 200 O', 'partial'),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Type: application/json\r\n\r\n{}','partial')):
            client,peer=socket.socketpair()
            with self.subTest(expected=expected,length=len(prefix)), client, peer:
                peer.sendall(prefix)
                peer.shutdown(socket.SHUT_WR)
                stub=SimpleNamespace(sock=client,connect=lambda:None,close=lambda:None,send=client.sendall)
                stub.request=lambda *_args: stub.send(b'one request')
                with patch.object(wire.http.client,'HTTPConnection',return_value=stub):
                    with self.assertRaises(wire._WireReply) as got:
                        wire._http('POST','/synthetic',{'Connection':'close'},b'{}',time.monotonic()+1,lambda:None)
                self.assertEqual(got.exception.code,expected)
                peer.settimeout(1)
                self.assertEqual(peer.recv(100),b'one request')

    def test_stock_composer_reverse_fork_has_r1_stage_and_safe_geo_edit(self):
        node = shutil.which('node')
        if not node or not (os.getenv('NODE_PATH') or (Path(__file__).resolve().parents[2] / 'node_modules').is_dir()):
            self.skipTest('stock Node dependencies are not mounted')
        env = {'PATH':'/usr/bin:/bin', 'NODE_PATH':os.getenv('NODE_PATH','')}
        run = subprocess.run([node, '-e', COMPOSER],cwd=Path(__file__).resolve().parents[2],env=env,
                             capture_output=True,timeout=20)
        self.assertEqual(run.returncode,0,run.stderr.decode())
        rows=json.loads(run.stdout)
        reverse=rows['reverse']
        for key in ('preimageStage','candidateStage','removeStage','mainChanged','sameBridge'):
            self.assertIs(reverse[key],True,key)
        self.assertIs(reverse['priorityOnlyChanged'],False)
        self.assertEqual(reverse['changedSlots'],[['0'*23+'2','main']])
        self.assertEqual(reverse['defaultRoute'],['rebuild-rp-egress-00000022']*3)
        self.assertEqual([edge['id'] for edge in reverse['graph']['edges'] if edge['state']=='removed'],['0'*22+'23'])
        book=wire.Wire.__new__(wire.Wire)
        book.node_id='0'*23+'2'; book.geo_id='0'*23+'3'; book.target='0'*22+'23'
        book._portal_id='0'*23+'1'; book._port=25103
        book._nodes={row['nodeId'] for row in reverse['applyReport']}
        book._links={row['id']:(row['source'],row['target'],25100+i) for i,row in enumerate(reverse['graph']['edges'],1)}
        before=dict(allowed=True,previewId='0'*128,nodes=reverse['applyReport'])
        removal=dict(allowed=True,previewId='0'*128,nodes=reverse['removeReport'],removal=True,previewGraph=reverse['graph'])
        book._validate_preview('apply',before,1)
        book._validate_preview('delete',removal,1)
        p = next(p for n in removal['nodes'] if n['nodeId']==book._portal_id
                 for p in n['profiles'] if p['profile']=='main')
        self.assertEqual(p['sections'],['inbounds'])
        p['sections'].append('routing')
        with self.assertRaisesRegex(Hold,'PREVIEW_DELETE_PORTAL_DELTA'):
            book._validate_preview('delete',removal,1)

    def test_expected_eof_keeps_one_shot_handle_and_session_fenced(self):
        book=wire.Wire.__new__(wire.Wire)
        session=wire.panel.PanelSession(lambda:1,'test-cookie','test-csrf')
        book._session,book._thread=session,wire.get_ident()
        session._five_recovery_wire=book
        book._lease,book._spent,book._pending=lambda:1,set(),None
        book._baseline_fenced=book._wire_error=False
        book._op,book._dispatches,book.target,book._phase={}, {}, LINK, 'apply-ready'
        preview=dict(kind='apply',linkId=LINK)
        book._preview=preview,'apply',1,'0'*128,wire.encode(preview)

        def no_reply(method,path,headers,data,end,sent):
            self.assertEqual((method,path), ('POST',f'{wire.LINKS}/{LINK}/deploy'))
            self.assertEqual(json.loads(data),{'expectedPreview':'0'*128})
            self.assertEqual(headers['X-Rebuild-Operation-Id'],OP)
            self.assertGreater(end,time.monotonic())
            sent()
            raise wire._WireReply('eof')

        with patch.object(wire,'_http',side_effect=no_reply) as connector, patch.object(wire,'uuid4',return_value=OP):
            handle=book.dispatch('apply',preview)
            self.assertTrue(session._unknown)
            self.assertEqual(handle(),{'operationId':OP,'kind':'apply','status':'eof'})
            self.assertLessEqual(handle.sent_ns,handle.returned_ns)
            with self.assertRaisesRegex(Hold,'DISPATCH_REPLAY'):
                handle()
            with self.assertRaisesRegex(Hold,'WRITE_UNKNOWN'):
                book._send(('unlock',OP),'POST',f'{wire.REBUILD}/unlock',{'token':TICKET})
            self.assertEqual(connector.call_count,1)
            self.assertIn(OP,session._operations)

    def test_lost_release_ack_cannot_open_a_fresh_write(self):
        book=wire.Wire.__new__(wire.Wire)
        session=wire.panel.PanelSession(lambda:1,'test-cookie','test-csrf')
        book._session,book._thread=session,wire.get_ident()
        session._five_recovery_wire=book
        book._lease,book._spent,book._pending=lambda:1,set(),None
        book._baseline_fenced=book._wire_error=False
        path=f'{wire.REBUILD}/operations/{OP}/delete-recovery/release'
        with patch.object(wire,'_http',side_effect=wire._WireReply('eof')) as connector:
            with self.assertRaisesRegex(Hold,'HTTP_EOF'):
                book._send(('release',OP),'POST',path,{'confirmed':True,'confirmation':TICKET})
            with self.assertRaisesRegex(Hold,'WRITE_UNKNOWN'):
                book._send(('preview','delete',2),'POST',f'{wire.REBUILD}/preview',preview_body('delete',LINK))
            self.assertEqual(connector.call_count,1)

    def test_acknowledged_request_waits_for_the_async_terminal_journal_using_only_reads(self):
        book=wire.Wire.__new__(wire.Wire)
        session=wire.panel.PanelSession(lambda:1,'test-cookie','test-csrf')
        book._session,book._thread=session,wire.get_ident()
        session._five_recovery_wire=book
        book._lease,book._op,book._pending=lambda:1,{OP:'preview'},None
        book._baseline_fenced=book._wire_error=False
        replies=iter(('running','succeeded'))
        def get(method,path,_headers,body,_deadline,_sent):
            self.assertEqual((method,path,body),('GET',f'{wire.REBUILD}/operations/{OP}/journal',None))
            return 200,dict(operationId=OP,kind='preview',status=next(replies))
        with patch.object(wire,'_http',side_effect=get) as connector:
            self.assertEqual(book._terminal_journal('preview',OP)['status'],'succeeded')
            self.assertEqual(connector.call_count,2)
            self.assertEqual((session._spent,session._operations),(set(),set()))

    def test_claimed_native_action_is_a_typed_no_action_view(self):
        result=recovery_report('apply',OP,{R1},{'operationId':OP,'status':'running','nodes':[
            {'nodeId':R1,'state':'unknown','reason':'ACTION_ALREADY_CLAIMED'}]})
        self.assertEqual(result['nodes'],[{'nodeId':R1,'state':'unknown','reason':'ACTION_ALREADY_CLAIMED'}])

    def test_active_reverse_sidecar_is_a_no_send_precondition(self):
        view = {'bridge':{'active':'active','sub':'running','pid':42,'job':0,'reload':False}}
        with self.assertRaisesRegex(Hold,'FIVE_RECOVERY_ACTIVE_R1_BRIDGE'):
            wire.admit_native(view)
        view['bridge'].update(active='inactive', sub='dead', pid=0)
        wire.admit_native(view)

    def test_observe_rejects_both_sources_agreeing_on_a_replacement_cut_stage(self):
        book=wire.Wire.__new__(wire.Wire)
        book._op={OP:'apply'}
        book._role={'boot':'1a0d345a-7c6f-4ceb-a898-123400000001'}
        book._port,book.target,book.node_id=25103,LINK,R1
        book._links={k:(R1,'6'*24,port) for k,port in zip((LINK,'4'*24,'5'*24),(25103,25101,25102))}
        book._lease,book._observed=lambda:1,{}
        writer={'pid':21,'startTicks':'781'}
        initial=dict(operationId=OP,stageId=TICKET,boot=book._role['boot'],writer=writer)
        book._cut={OP:{'journal':initial}}
        next_stage='aaaa0000-0000-4000-8000-000000000003'
        journal=dict(initial,stageId=next_stage,writer=None,originalWriterGone=True)
        status=dict(operationId=OP,kind='apply',status='running',nodeIds=[R1],stageId=next_stage)
        links=[dict(id=id,source=s,destination=d,port=p) for id,(s,d,p) in book._links.items()]
        book._mongo=lambda *_a:dict(status=status,lock={'locked':False},links=links)
        with patch.object(wire,'_native_read',side_effect=[dict(journal=journal,xray={'geoPort':25103,'geoListener':'main'}),
                                                          dict(journal=journal)]):
            with self.assertRaisesRegex(Hold,'JOIN_CUT_STAGE'):
                book.observe('apply',OP)

    def test_stock_preview_selects_only_exact_link(self):
        self.assertEqual(preview_body('apply', LINK), {'linkId': LINK})
        self.assertEqual(preview_body('delete', LINK), {'linkId': LINK, 'remove': True})
        with self.assertRaises(Hold):
            preview_body('delete', LINK+'\n')

    def test_typed_recovery_projection_excludes_confirmation(self):
        result = recovery_report('apply', OP, {R1}, {
            'operationId': OP, 'status': 'running', 'nodes': [
                {'nodeId': R1, 'nodeName': 'R1', 'state': 'can-return',
                 'reason': 'EXACT_PREIMAGE', 'action': 'return', 'confirmation': TICKET}]})
        self.assertEqual(result['nodes'], [dict(nodeId=R1, state='can-return', reason='EXACT_PREIMAGE', action='return')])
        self.assertNotIn(TICKET, repr(result))
        self.assertEqual(ACTIONS['can-restart','MAIN_PREDECESSOR'], 'restart')
        with self.assertRaises(Hold):
            recovery_report('apply', OP, {R1}, {
                'operationId': OP, 'status': 'running', 'nodes': [
                    {'nodeId': R1, 'state': 'can-return', 'reason': 'EXACT_PREIMAGE',
                     'action': 'complete', 'confirmation': TICKET}]})
