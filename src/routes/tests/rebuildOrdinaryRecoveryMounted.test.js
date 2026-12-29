'use strict';

const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const test=require('node:test');
const {mount,persistence,pathFor,base}=require('../../services/tests/helpers/rebuildOperationFixture');
const {sessionBinding}=require('../../services/rebuildOperationProgress');
const {createOrdinaryRecoveryPanel,stageWriters}=require('../../services/rebuildOrdinaryRecovery');
const {applyOperationIds}=require('../../services/rebuildOrdinaryApplyObservation');
const {withIdleNodes,withNode,nodeLockVerifier}=require('../../services/rebuildLocks');
const deferred=require('../../../scripts/test-helpers/with-resolvers.cjs');

const owner=sessionBinding('fixture-private-session-same','fixture-private-actor','fixture-private-signing-secret');
const row=n=>({nodeId:String(n).repeat(24),stageId:randomUUID(),authority:String(n).repeat(64)});
const path=id=>pathFor(id)+'/ordinary-recovery';
const read=(app,id,opts={})=>app.send(path(id),opts).result;
const act=(app,id,node,action,confirmation,opts={})=>app.send(`${path(id)}/${node}/${action}`,
    {method:'POST',body:{confirmed:true,confirmation},...opts}).result;
const refused=code=>Object.assign(new Error(code),{code});
const canComplete={state:'can-complete',reason:'LAUNCH_PROVED'};
const localComplete={state:'completed',reason:'APPLIED_LOCALLY'};

async function seed(store,nodes,kind='apply') {
    const id=randomUUID(), progress=store.operations.track(id,owner,kind);
    if(nodes)assert.equal(await progress.saveOrdinaryStages(nodes),true);
    await progress.finish('unknown');
    return id;
}
function fake(get,options={}) {
    return createOrdinaryRecoveryPanel({readStages:get,unlocked:async()=>true,idle:withIdleNodes,
        probe:async()=>canComplete,run:async(_id,r,_action,verify,send)=>{
            assert.equal(nodeLockVerifier(r.nodeId)(),true);
            await verify();send();return localComplete;
        },...options});
}

test('private majority binding is insert-owned, immutable, and available only on unknown original Apply',async()=>{
    const data=persistence(), id=randomUUID(), nodes=[row(1),row(2)];
    const handle=data.operations.track(id, owner,'apply');
    assert.equal(await handle.saveOrdinaryStages(nodes),true);
    assert.equal(await handle.saveOrdinaryStages([row(3)]),false);
    assert.equal(await data.newStore().getOrdinaryRecoveryStages(id,owner),null);
    const foreign=data.operations.track(id,owner,'apply');
    assert.equal(await foreign.saveOrdinaryStages([row(4)]),false);
    await foreign.finish('unknown');
    await handle.finish('unknown');
    const {nodes:privateNodes}=await data.newStore().getOrdinaryRecoveryStages(id,owner);
    assert.deepEqual(privateNodes,nodes);
    assert.deepEqual(await data.newStore().getOrdinaryRecoveryStages(id,'other-binding'),null);
    const publicRow=await data.operations.get(id,owner);
    assert.equal(publicRow.status,'unknown');
    assert.equal(Object.hasOwn(publicRow,'ordinaryRecoveryStages'),false);
    assert.ok(nodes.every(r=>!JSON.stringify(publicRow).includes(r.stageId)));
    const orphan=randomUUID(), original=data.operations.track(orphan,owner,'apply');
    assert.equal(await original.saveOrdinaryStages([row(3)]),true);
    data.advance(3600000);
    assert.equal((await data.newStore().getOrdinaryRecoveryStages(orphan,owner)).nodes.length,1);
    await original.finish('succeeded');
    assert.equal(await data.newStore().getOrdinaryRecoveryStages(orphan,owner),null);
});

test('native replica set persists and reads the exact private stage before publication', {skip:!process.env.C3_MONGOD}, async t=>{
    const mongo=require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    t.after(()=>mongo.stop());
    await mongo.start();
    const model=require('../../models/rebuildOperationModel');
    const {createRebuildOperationStore}=require('../../services/rebuildOperationStore');
    await model.init();
    const id=randomUUID(), nodes=[row(1),row(2)], reader=createRebuildOperationStore();
    const writer=createRebuildOperationStore().track(id,owner,'apply');
    assert.equal(await writer.saveOrdinaryStages(nodes),true);
    assert.equal(await writer.saveOrdinaryStages([row(3)]),false);
    const bindingWrite=mongo.commands.findIndex(c=>c.collection===model.collection.name&&c.name==='update'&&
        c.updateFields?.some(fields=>fields.includes('ordinaryRecoveryStages')));
    assert.notEqual(bindingWrite,-1);
    assert.equal(mongo.commands[bindingWrite].writeConcern?.w,'majority');
    assert.equal(mongo.commands[bindingWrite].writeConcern?.j,true);
    assert.ok(mongo.commands.slice(bindingWrite+1).some(c=>c.name==='find'&&c.collection===model.collection.name&&
        c.projection?.ordinaryRecoveryStages===1&&c.readConcern?.level==='majority'));
    assert.equal(await reader.getOrdinaryRecoveryStages(id,owner),null);
    await writer.finish('unknown');
    const persisted=await mongo.connection.db.collection(model.collection.name).findOne({_id:id},{readConcern:{level:'majority'}});
    assert.equal(model.hydrate(persisted).validateSync(),undefined);
    assert.deepEqual(persisted.ordinaryRecoveryStages,nodes);
    const app=await mount(t,{ordinaryRecoveryPanel:get=>fake(get)},reader);
    const observed=await read(app,id);
    assert.equal(observed.status,200);
    assert.deepEqual(observed.body.nodes.map(row=>row.nodeId),nodes.map(row=>row.nodeId));
    assert.ok(!JSON.stringify(observed.body).includes(nodes[0].stageId));
    assert.equal(Object.hasOwn(await reader.get(id,owner),'ordinaryRecoveryStages'),false);
    assert.equal(await reader.getOrdinaryRecoveryStages(id,'fixture-foreign'),null);
});

test('Apply route attaches the same ID and refuses a durable stage write with lost acknowledgement',async t=>{
    const data=persistence(), id=randomUUID(), nodes=[row(2)];
    let effects=0;
    data.faults.afterUpdate=async value=>{
        if(value.ordinaryRecoveryStages)throw Error('fixture: lost stage ACK');
    };
    const app=await mount(t,{async execute(req){
        assert.equal(applyOperationIds.get(req),id);
        try{if(await stageWriters.get(req)(nodes)===true)effects++;}catch{}
        if(!effects)throw refused('REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED');
    }},data.operations);
    const reply=await app.send(`${base}/topology/deploy`,{method:'POST',id,
        body:{linkId:'a'.repeat(24),expectedPreview:'b'.repeat(64)}}).result;
    assert.equal(reply.body.error.code,'REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED');
    assert.equal(reply.body.applyOutcome,'not-dispatched');
    assert.equal(effects,0);
    assert.deepEqual(data.rows.get(id).ordinaryRecoveryStages,nodes); // loss is not a rollback
    assert.equal((await read(app,id)).status,404);
});

test('mounted read and POST enforce permissions, CSRF, exact session, operation, node and action',async t=>{
    const data=persistence(), a=row(1), b=row(2), id=await seed(data,[a,b]), older=await seed(data), other=await seed(data,[a]);
    let calls=0;
    const service={ordinaryRecoveryPanel:get=>fake(get,{probe:async(_id,r)=>r.nodeId===a.nodeId?canComplete:{state:'stop',reason:'NO_BOUND_OUTCOME'},
        run:async(op,r,action,verify,send)=>{
            calls++;
            assert.deepEqual([op,r,action],[id,a,'complete']);
            await verify(); send();return localComplete;
        }})};
    const app=await mount(t,service,data.newStore()), original=structuredClone(data.rows.get(id));
    for(const opts of [{session:'other'},{session:'actor'},{session:'api'},{session:'api-read'},{session:'anonymous'},{origin:'http://alien.invalid'}])
        assert.notEqual((await read(app,id,opts)).status,200);
    const opened=await read(app,id);
    assert.equal(opened.status,200);
    assert.equal(opened.headers['cache-control'],'no-store');
    assert.equal(opened.headers['access-control-allow-origin'],undefined);
    const [first,second]=opened.body.nodes;
    assert.equal(first.action,'complete');
    assert.deepEqual(second,{nodeId:b.nodeId,state:'stop',reason:'NO_BOUND_OUTCOME'});
    assert.ok(!JSON.stringify(opened.body).includes(a.stageId)&&!JSON.stringify(opened.body).includes(a.authority));
    assert.equal((await read(app,older)).status,404);
    assert.equal((await act(app,older,a.nodeId,'complete',first.confirmation)).status,404);
    for(const opts of [{csrf:''},{csrf:'wrong'},{session:'api-read'},{session:'api'},{session:'anonymous'},{origin:'http://alien.invalid'}]){
        const denied=await act(app,id,a.nodeId,'complete',first.confirmation,opts);
        assert.ok([401,403].includes(denied.status),JSON.stringify(denied.body));
    }
    assert.equal((await act(app,id,a.nodeId,'complete',first.confirmation,{body:{confirmed:true,confirmation:first.confirmation,stageId:b.stageId}})).status,400);
    assert.equal((await act(app,id,a.nodeId,'complete',first.confirmation,{body:{confirmed:false,confirmation:first.confirmation}})).status,400);
    for(const [target,node,action] of [[other,a.nodeId,'complete'],[id,b.nodeId,'complete'],[id,a.nodeId,'return']])
        assert.equal((await act(app,target,node,action,first.confirmation)).body.reason,'CONFIRMATION_STALE');
    assert.equal((await act(app,id,a.nodeId,'complete',first.confirmation,{session:'other',csrf:''})).status,403);
    assert.equal(calls,0);
    const [pageOne,pageTwo]=await Promise.all([read(app,id),read(app,id)]);
    assert.equal(pageOne.body.nodes[0].confirmation,pageTwo.body.nodes[0].confirmation);
    const results=await Promise.all([act(app,id,a.nodeId,'complete',first.confirmation),act(app,id,a.nodeId,'complete',first.confirmation)]);
    assert.deepEqual(results.map(reply=>reply.body.reason).sort(),['APPLIED_LOCALLY','CONFIRMATION_STALE']);
    assert.equal(calls,1);
    assert.deepEqual(data.rows.get(id),original);
});

test('fresh panel does not accept old confirmation; a busy node refuses rather than queues',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]);
    const service={ordinaryRecoveryPanel:get=>fake(get)};
    const first=await mount(t,service,data.operations), second=await mount(t,service,data.newStore());
    const old=(await read(first,id)).body.nodes[0];
    assert.equal((await act(second,id,a.nodeId,'complete',old.confirmation)).body.reason,'CONFIRMATION_STALE');
    const current=(await read(second,id)).body.nodes[0];
    assert.notEqual(old.confirmation,current.confirmation);
    const entered=deferred(), leave=deferred();
    const held=withNode(a.nodeId,async()=>{entered.resolve();await leave.promise;});
    await entered.promise;
    try{assert.equal((await act(second,id,a.nodeId,'complete',current.confirmation)).body.reason,'WRITER_BUSY');}
    finally{leave.resolve();await held;}
    assert.equal((await act(second,id,a.nodeId,'complete',current.confirmation)).body.reason,'CONFIRMATION_STALE');
});

test('a slow first read cannot issue a ticket across another tab’s POST',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]);
    const entered=deferred(), leave=deferred();
    let probes=0, attempts=0;
    const app=await mount(t,{ordinaryRecoveryPanel:get=>fake(get,{
        probe:async()=>{if(!probes++){entered.resolve();await leave.promise;}return canComplete;},
        run:async()=>{attempts++;return {state:'stop',reason:'WRITER_BUSY'};},
    })},data.operations);
    const slow=read(app,id);
    try{
        await entered.promise;
        const fresh=(await read(app,id)).body.nodes[0];
        assert.equal((await act(app,id,a.nodeId,'complete',fresh.confirmation)).body.reason,'WRITER_BUSY');
    }finally{leave.resolve();}
    assert.equal((await slow).body.nodes[0].confirmation,undefined);
    assert.equal(attempts,1);
    assert.equal((await read(app,id)).body.nodes[0].action,'complete');
});

test('confirmation expiring during the pre-send checks cannot authorize stdin',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]);
    let at=Date.now(), dispatched=0, expire=true;
    const service={ordinaryRecoveryPanel:get=>fake(get,{now:()=>at,run:async(_id,_r,_action,verify,send)=>{
        await verify();
        if(expire)at+=120000;
        send();dispatched++;
        return localComplete;
    }})};
    const app=await mount(t,service,data.operations);
    const first=(await read(app,id)).body.nodes[0];
    assert.equal((await act(app,id,a.nodeId,'complete',first.confirmation)).body.reason,'CONFIRMATION_STALE');
    assert.equal(dispatched,0);
    expire=false;
    const fresh=(await read(app,id)).body.nodes[0];
    assert.notEqual(fresh.confirmation,first.confirmation);
    assert.equal((await act(app,id,a.nodeId,'complete',fresh.confirmation)).body.reason,'APPLIED_LOCALLY');
    assert.equal(dispatched,1);
});

test('no false success on a foreign ACK, unrecognized frame or changed durable stage',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]);
    let mode='other-action', calls=0;
    const service={ordinaryRecoveryPanel:get=>fake(get,{run:async(op,r,action,verify,send)=>{
        calls++;
        if(mode==='changed')data.rows.get(op).ordinaryRecoveryStages=[{...r,stageId:randomUUID()}];
        await verify();send();
        return mode==='other-action'?{state:'completed',reason:'RETURNED_LOCALLY'}:{...localComplete,secret:'/fixture/private'};
    }})};
    for(const next of ['other-action','extra-field','changed']){
        mode=next;
        const app=await mount(t,service,data.newStore());
        const offer=(await read(app,id)).body.nodes[0];
        const reply=await act(app,id,a.nodeId,'complete',offer.confirmation);
        assert.deepEqual(reply.body,{operationId:id,nodeId:a.nodeId,...(next==='changed'
            ?{state:'stop',reason:'OPERATION_MISMATCH'}:{state:'unknown',reason:'ACTION_OUTCOME_UNKNOWN'})});
        if(next!=='changed')assert.equal((await read(app,id)).body.nodes[0].action,undefined);
    }
    assert.equal(calls,3);
});
