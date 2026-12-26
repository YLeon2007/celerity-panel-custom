'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const express=require('express'), mongoose=require('mongoose');
const {fixture}=require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const {routerForRebuild}=require('../../routes/cascadeRebuild');
const {createRebuildService}=require('../rebuildService');
const {generateXrayConfigWithApi}=require('../configGenerator');
const {randomUUID,createHash}=require('node:crypto');
const {bindProfileWire,pin}=require('./helpers/rebuildBoundProfileWire');

test('public rebuild actions use the DB component; read-only preview, user guard, explicit AutoDeploy, bridged DELETE retry',async t=>{
    const f=fixture();t.after(()=>f.stop());await f.start();
    const {HyNode:Node,CascadeLink:Link,RelayL2tpState:State}=f.models;
    const User=require('../../models/hyUserModel'), sync=require('../syncService');
    const nodes=[], files=new Map(), writes=[], stages=[];
    const group=new mongoose.Types.ObjectId();
    for(const [i,role] of ['portal','relay','bridge','bridge','bridge','portal','bridge'].entries()){
        const n={_id:new mongoose.Types.ObjectId(),name:`local-${i}`,cascadeRole:role,type:'xray',active:true,ip:`192.0.2.${i+1}`,port:21000+i,groups:[group],xray:{transport:'tcp',security:'none',apiPort:33000+i,inboundTag:'client',extraInbounds:[{inboundTag:'second',port:28000+i,transport:'tcp',security:'none'}]}};
        await Node.collection.insertOne(n);nodes.push(n);
    }
    const [portal,relay,exit,geo,replacement,x,y]=nodes, id=n=>String(n._id);
    relay.ssh={port:22,username:'root',password:'fixture-ssh-auth'};await Node.collection.updateOne({_id:relay._id},{$set:{ssh:relay.ssh}});
    const uuid=randomUUID();await User.collection.insertOne({userId:'local-user',enabled:true,xrayUuid:uuid,nodes:[],groups:[group]});
    const retainedGroup=new mongoose.Types.ObjectId();const groups=f.models.CascadeRouteGroup.collection;
    const oldGroup={_id:retainedGroup,name:'local-legacy',mode:'reverse',strategy:'priority-failover',paths:[{pathKey:'old',priority:1,enabled:true,linkIds:[new mongoose.Types.ObjectId()]}]}; await groups.insertOne(oldGroup);
    for(const n of nodes){files.set(id(n),{main:JSON.parse(generateXrayConfigWithApi(n,await sync._getUsersForNode(n))),bridge:null});}
    const tproxy={tag:`relay-l2tp-${retainedGroup}`,port:31081,protocol:'dokodemo-door',listen:'0.0.0.0',settings:{network:'tcp,udp',followRedirect:true},streamSettings:{sockopt:{tproxy:'tproxy'}}};
    files.get(id(relay)).main.inbounds.push(tproxy);
    const installed={node:relay._id,routeGroup:retainedGroup,status:'installed',desiredState:'installed',secretRevision:1,tproxyPort:tproxy.port};await State.collection.insertOne({...installed});
    let interrupt=null;
    const versions=new Map();
    const connect=node=>{const key=id(node),row=files.get(key),requireSupportedCore=async()=>versions.get(key)??'26.3.27';return {requireSupportedCore,
        async requireSupportedCoreIdentity(){const version=await requireSupportedCore();return {version,buildDigest:createHash('sha256').update(version).digest('hex')};},
        read:async p=>structuredClone(row[p]),close:async()=>{},stagePair:async()=>{stages.push(key)},putPair:async pair=>{if(interrupt===key)throw new Error('interrupted');for(const p of pair)row[p.profile]=structuredClone(p.config);writes.push(key);}};};
    const machine='b'.repeat(32);
    bindProfileWire(t.mock.method.bind(t.mock),relay.ip,machine,()=>connect(relay));
    const service=createRebuildService({env:{C3_REBUILD_ENABLED:'true',PANEL_DOMAIN:'fixture.invalid',ENCRYPTION_KEY:process.env.ENCRYPTION_KEY,
        C3_REBUILD_L2TP_INSTALL_ENABLED:'true',C3_REBUILD_L2TP_RELAY_ID:id(relay),C3_REBUILD_L2TP_RELAY_MACHINE_ID:machine,C3_REBUILD_L2TP_SSH_SHA256:pin},
        cache:{async invalidateAllSubscriptions(){}},connect});
    const admin = require('./helpers/panelAdminFixture').panelAdminFixture('fixture');
    admin.mockLookup(t);
    const csrf=randomUUID(),app=express();app.use(express.json());
    app.use((req,_res,next)=>{req.session={...admin.session,panelCsrfToken:csrf};req.sessionID='rebuild-http-fixture';next()});
    app.use('/api/cascade',routerForRebuild({service,Link,Node}));
    const server=await new Promise(resolve=>{const s=app.listen(0,'127.0.0.1',()=>resolve(s));});t.after(()=>new Promise(resolve=>server.close(resolve)));
    const request=async(method,path,body,token=csrf)=>{const result=await fetch(`http://127.0.0.1:${server.address().port}/api/cascade${path}`,{method,headers:{...(body&&{'content-type':'application/json'}),'x-csrf-token':token},...(body?{body:JSON.stringify(body)}:{})});return {status:result.status,body:await result.json()};};
    const ok=async(...args)=>{const r=await request(...args);assert.equal(r.status,200,r.body.error?.code);return r.body;};
    const edge=(a,b,n,other={})=>({portalNodeId:id(a),bridgeNodeId:id(b),tunnelPort:41000+n,name:`link-${n}`,priority:10*n,...other});
    const applied=async linkId=>(await Link.findById(linkId).select('+rebuildApplied').lean()).rebuildApplied;
    const evidence=async linkId=>Link.findById(linkId).select('+rebuildApplyEpoch +rebuildReverseObservation').lean();
    const seedEvidence=async linkId=>Link.collection.updateOne({_id:new mongoose.Types.ObjectId(linkId)},
        {$set:{rebuildReverseObservation:{version:1,generation:'b'.repeat(64),established:true,observedAt:new Date()}}});
    const make=async(b)=>{
        const result=await ok('POST','/links',b);
        assert.equal(await applied(result.linkId),null);
        return result;
    };
    assert.equal((await request('POST','/links',edge(portal,relay,1),'missing')).status,403);
    assert.equal(await Link.countDocuments(),0);
    const neighbor=await make(edge(x,y,9)), g=await make(edge(relay,geo,3,{geoRouting:{enabled:true,domains:['full:geo.invalid'],geoip:['ru']}}));
    // Auto-name: a blank or missing name becomes "Source - Target"; a given name is kept (trimmed).
    {
        const auto=await make({...edge(x,exit,21),name:'  '});
        assert.equal((await Link.findById(auto.linkId).lean()).name,`${x.name} - ${exit.name}`);
        const {name:_omit,...noName}=edge(portal,geo,22);
        const missing=await make(noName);
        assert.equal((await Link.findById(missing.linkId).lean()).name,`${portal.name} - ${geo.name}`);
        const kept=await make({...edge(x,replacement,23),name:' Своё имя '});
        assert.equal((await Link.findById(kept.linkId).lean()).name,'Своё имя');
        await ok('PUT',`/links/${kept.linkId}`,{tunnelPort:41024});
        assert.equal((await Link.findById(kept.linkId).lean()).name,'Своё имя');
        await ok('PUT',`/links/${kept.linkId}`,{name:''});
        assert.equal((await Link.findById(kept.linkId).lean()).name,`${x.name} - ${replacement.name}`);
        assert.equal((await request('POST','/links',{...edge(x,exit,25),name:5})).status>=400,true);
        await Link.deleteMany({_id:{$in:[auto.linkId,missing.linkId,kept.linkId].map(v=>new mongoose.Types.ObjectId(v))}});
    }
    const b=await make(edge(relay,exit,2)); assert.equal(writes.length,0);
    const pr=await make(edge(portal,relay,1,{autoDeploy:true,realityFingerprint:'random'}));assert.equal(pr.status,'awaiting_preview');assert.equal(pr.preview.allowed,true);assert.equal(stages.length,0);
    const deploy='/topology/deploy';
    const blind=await request('POST',deploy,{linkId:pr.linkId});assert.equal(blind.status,428);assert.equal(blind.body.error.code,'REBUILD_PREVIEW_REQUIRED');assert.equal(stages.length,0);
    versions.set(id(relay),'26.11.9');
    for(const [path,body] of [['/rebuild/preview',{linkId:pr.linkId}],[deploy,{linkId:pr.linkId,expectedPreview:pr.preview.previewId}]]){
        const start=f.commands.length;
        const refusal=await request('POST',path,body);
        assert.equal(refusal.status,409);
        assert.deepEqual(Object.keys(refusal.body).sort(),['error','fingerprintIssue']);
        assert.deepEqual(refusal.body.error,{code:'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED'});
        const {allowed,...issue}=refusal.body.fingerprintIssue;
        assert.deepEqual(issue,{endpointId:id(relay),endpointRole:'dialer',version:'26.11.9',fingerprint:'random'});
        assert.ok(allowed.includes('chrome'));assert.ok(!allowed.includes('random'));
        assert.equal(f.commands.slice(start).some(c=>['insert','update','delete','commitTransaction'].includes(c.name)&&c.collection!=='c3_rebuild_locks'),false);
        assert.equal(stages.length,0);assert.equal(writes.length,0);assert.equal(await applied(pr.linkId),null);
    }
    versions.delete(id(relay));
    // Previously saved health is not evidence for the just-applied generation.
    await Link.collection.updateOne({_id:new mongoose.Types.ObjectId(pr.linkId)},{$set:{lastHealthCheck:new Date(),latencyMs:12,lastError:'old'}});
    await seedEvidence(pr.linkId); // Within the same Preview confirmation window.
    const result=await ok('POST',deploy,{linkId:pr.linkId,expectedPreview:pr.preview.previewId});assert.deepEqual([...new Set(writes)].sort(),[portal,relay,exit,geo].map(id).sort());
    assert.equal(result.previewId,pr.preview.previewId,'Apply used the same REALITY endpoint identities and candidates as Preview');
    const dialer=files.get(id(relay)).main.outbounds.find(o=>o.tag===`rebuild-rp-dial-${pr.linkId.slice(-8)}`);
    assert.equal(dialer.streamSettings.security,'reality');
    assert.equal(dialer.streamSettings.realitySettings.fingerprint,'random');
    assert.equal((await Link.findById(pr.linkId).lean()).realityFingerprint,'random','Apply does not rewrite the draft');
    const health=await Link.findById(pr.linkId).select('status lastError lastHealthCheck latencyMs').lean();
    assert.deepEqual(health,{_id:new mongoose.Types.ObjectId(pr.linkId),status:'deployed',lastError:'',lastHealthCheck:null,latencyMs:null});
    const firstEpoch=(await evidence(pr.linkId)).rebuildApplyEpoch;
    assert.match(firstEpoch,/^[a-f0-9]{32}$/);
    assert.equal((await evidence(pr.linkId)).rebuildReverseObservation,undefined);
    assert.equal((await State.findOne({node:relay._id}).lean()).routingMode,'follow-relay');
    const r=files.get(id(relay));const socks=()=>r.main.inbounds.find(i=>i.tag==='rebuild-relay-ingress');const port=socks().port;
    const policy=()=>r.main.routing.rules.filter(i=>i.ruleTag?.startsWith('rebuild-policy-'));assert.ok(policy().every(i=>['client','second',socks().tag].every(tag=>i.inboundTag.includes(tag))));
    for(const tag of ['client','second'])assert.deepEqual(r.main.inbounds.find(i=>i.tag===tag).settings.clients.map(c=>c.id),[uuid]);
    const oldApplied=await applied(pr.linkId);
    assert.equal(oldApplied.port,41001);assert.equal(String(oldApplied.listener),id(portal));
    assert.equal(Object.hasOwn((await Link.findById(pr.linkId)).toJSON(),'rebuildApplied'),false);
    assert.equal((await Link.findById(pr.linkId).lean()).rebuildApplied,undefined);
    await seedEvidence(pr.linkId);
    const before=writes.length;await ok('PUT',`/links/${pr.linkId}`,{name:'renamed',tunnelPort:41011,rebuildApplied:null});
    assert.equal((await evidence(pr.linkId)).rebuildReverseObservation,undefined);
    assert.equal(writes.length,before,'saved AutoDeploy metadata is not a new request');
    const edited=await Link.findById(pr.linkId).lean();assert.equal(edited.status,'pending');assert.equal(edited.tunnelPort,41011);
    assert.deepEqual(await applied(pr.linkId),oldApplied);
    const newer=await make(edge(relay,replacement,4,{priority:1,autoDeploy:true,interactivePreview:true}));assert.equal(newer.status,'awaiting_preview');assert.equal(writes.length,before);
    const preview=await ok('POST','/rebuild/preview',{linkId:newer.linkId});assert.equal(preview.allowed,true);assert.equal(writes.length,before);assert.equal(JSON.stringify(preview).includes(uuid),false);
    const changed=await request('POST',deploy,{linkId:newer.linkId,expectedPreview:'1'.repeat(64)});assert.equal(changed.body.error.code,'REBUILD_PREVIEW_CHANGED');assert.deepEqual(changed.body.preview,preview);assert.equal(writes.length,before);
    assert.equal(await applied(newer.linkId),null);assert.deepEqual(await applied(pr.linkId),oldApplied);
    await ok('POST','/topology/deploy',{linkId:newer.linkId,expectedPreview:preview.previewId});assert.equal(socks().port,port);assert.equal(policy().at(-1).outboundTag,`rebuild-rp-egress-${newer.linkId.slice(-8)}`);
    assert.equal((await applied(pr.linkId)).port,41011);
    assert.notEqual((await evidence(pr.linkId)).rebuildApplyEpoch,firstEpoch);
    const ticket=async(linkId,remove=false)=>({expectedPreview:(await ok('POST','/rebuild/preview',{linkId,remove})).previewId});
    const deletedPath=`/links/${b.linkId}`,priorStages=stages.length;assert.equal((await request('DELETE',deletedPath)).status,428);assert.notEqual((await Link.findById(b.linkId)).rebuildDelete,true);assert.equal(stages.length,priorStages);
    assert.equal((await request('DELETE',deletedPath,await ticket(b.linkId))).body.error.code,'REBUILD_PREVIEW_CHANGED');
    await ok('DELETE',deletedPath,await ticket(b.linkId,true));assert.equal(socks().port,port);assert.ok(!files.get(id(exit)).bridge.reverse);
    const prior=await ticket(pr.linkId);files.get(id(portal)).main.inbounds.find(i=>i.tag==='client').port++;const stageCount=stages.length;const refusal=await request('POST',deploy,{linkId:pr.linkId,...prior});assert.equal(refusal.body.error.code,'REBUILD_CLIENT_CHANGE');assert.equal(stages.length,stageCount);files.get(id(portal)).main.inbounds.find(i=>i.tag==='client').port--;
    // A saved pre-upgrade tombstone remains eligible for explicit reconciliation.
    const marked=await Link.collection.updateOne({_id:new mongoose.Types.ObjectId(pr.linkId)},{$set:{rebuildDelete:true}});
    assert.equal(marked.modifiedCount,1);
    assert.equal((await Link.findById(pr.linkId)).rebuildDelete,true);
    const retried=await ok('POST',deploy,{linkId:pr.linkId,...await ticket(pr.linkId)});assert.deepEqual(retried.nodes.map(n=>n.nodeId).sort(),[portal,relay,replacement,geo].map(id).sort());assert.ok(!files.get(id(portal)).main.reverse);assert.equal(files.get(id(portal)).main.outbounds[0].protocol,'blackhole');
    assert.equal(await Link.exists({_id:pr.linkId}),null);assert.ok(await Link.exists({_id:neighbor.linkId}));assert.ok(await Link.exists({_id:g.linkId}));assert.ok(!writes.includes(id(x))&&!writes.includes(id(y)));assert.deepEqual(await groups.findOne({_id:retainedGroup}),oldGroup);
    // An interrupted exact DELETE retains the owner, not a retryable tombstone.
    const path=`/links/${g.linkId}`, confirmation=await ticket(g.linkId,true);
    assert.ok(confirmation.expectedPreview);
    const saved=await Link.findById(g.linkId).lean();
    interrupt=id(relay);
    const lost=await request('DELETE',path,confirmation);
    assert.equal(lost.status,409);
    assert.equal(lost.body.error.code,'REBUILD_DELETE_OUTCOME_UNKNOWN');
    assert.deepEqual(await Link.findById(g.linkId).lean(),saved);
    const locks=mongoose.connection.collection('c3_rebuild_locks');
    const owner=await locks.findOne({_id:'apply'});
    assert.equal(owner.allowStaleUnlock,false);
    const after=[writes.length,stages.length];
    const retry=await request('DELETE',path,confirmation);
    assert.equal(retry.status,409);
    assert.equal(retry.body.error.code,'REBUILD_BUSY');
    assert.deepEqual([writes.length,stages.length],after);
    assert.ok((await locks.findOne({_id:'apply'})).token===owner.token);
    assert.deepEqual(await Link.findById(g.linkId).lean(),saved);
});
