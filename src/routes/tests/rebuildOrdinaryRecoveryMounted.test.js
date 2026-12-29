'use strict';

const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const test=require('node:test');
const {mount,persistence,pathFor,base}=require('../../services/tests/helpers/rebuildOperationFixture');
const {sessionBinding}=require('../../services/rebuildOperationProgress');
const {createOrdinaryRecoveryPanel,stageWriters}=require('../../services/rebuildOrdinaryRecovery');
const {applyOperationIds}=require('../../services/rebuildOrdinaryApplyObservation');
const {deleteRecoveryWriters,deleteReleaseTickets}=require('../../services/rebuildOnlineDeleteRecovery');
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
test('another administrator can discover an interrupted ordinary Apply without the old tab',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]);
    const app=await mount(t,{ordinaryRecoveryPanel:get=>fake(get)},data.newStore(),{},{},undefined,{realRecoveryAuth:true});
    const listing=`${base}/rebuild/ordinary-recovery`;
    const reply=await app.send(listing,{session:'second'}).result;
    assert.equal(reply.status,200);
    assert.deepEqual(reply.body.operations.map(item=>item.operationId),[id]);
    assert.deepEqual(reply.body.operations[0].nodes,[{nodeId:a.nodeId,nodeName:'Relay 1'}]);
    assert.deepEqual(Object.keys(reply.body.operations[0]).sort(),['nodes','operationId','status','updatedAt']);
    assert.equal((await read(app,id,{session:'other'})).status,200); // new login, same admin
    assert.equal((await read(app,id,{session:'second'})).status,200); // second admin
    assert.equal((await app.poll(id,'second')).status,404);
    assert.equal((await app.poll(id,'actor')).status,404);
    for(const session of ['revoked','loggedout','api','api-read','mixed','anonymous']){
        assert.ok([401,403].includes((await app.send(listing,{session}).result).status));
        assert.ok([401,403].includes((await read(app,id,{session})).status));
        assert.ok([401,403].includes((await act(app,id,a.nodeId,'complete',randomUUID(),{session})).status));
    }
    for(const value of [owner,a.stageId,a.authority,'fixture-private-actor','events'])assert.ok(!JSON.stringify(reply.body).includes(value));
});

test('bound unknown Apply survives 60 terminal operations in the same history',async()=>{
    const data=persistence(), id=await seed(data,[row(1)]);
    for(let i=0;i<60;i++){data.advance(1);await seed(data);}
    assert.ok(data.rows.has(id));
    assert.equal(data.rows.size,51);
});

test('mounted DELETE recovery uses its own journal, admin sessions and explicit confirmation',async t=>{
    const data=persistence(), a=row(1), id=randomUUID(), applyId=await seed(data,[a]);
    const linkId='a'.repeat(24), target=`${base}/links/${linkId}`, route=`${pathFor(id)}/delete-recovery`;
    let released=false, sent=0;
    const app=await mount(t,{
        async execute(input){
            const writer=deleteRecoveryWriters.get(input);
            assert.equal(writer.operationId,id);
            assert.equal(await writer.save([a]),true);
            throw refused('REBUILD_DELETE_OUTCOME_UNKNOWN');
        },
        onlineDeleteRecoveryPanel(get,claim){
            const panel=fake(get,{claimDispatch:claim});
            const tickets=deleteReleaseTickets({
                async inspect(id,binding){
                    const status=await panel.inspect(id,binding);
                    if(!status)return null;
                    return {...status,kind:'delete',linkState:'not-committed',
                        ...(released?{released:true,nodes:[]}:{proof:{linkId}})};
                },
                async release(operation,proof,current,isCurrent){
                    assert.equal(operation,id);
                    assert.deepEqual(proof,{linkId});
                    assert.equal(await current(),true);
                    assert.equal(isCurrent(),true);
                    sent++;
                    released=true;
                    return {state:'released',linkState:'not-committed'};
                },
            });
            return {...tickets,release:tickets.act,act:panel.act};
        },
    },data.newStore(),{},{},undefined,{realRecoveryAuth:true});
    const response=await app.send(target,{method:'DELETE',id,body:{expectedPreview:'b'.repeat(64)}}).result;
    assert.equal(response.body.deleteOutcome,'unknown');
    assert.equal(response.body.operationId,id);
    const get=(opts={})=>app.send(route,opts).result;
    const post=(suffix,confirmation,opts={})=>app.send(`${route}/${suffix}`,
        {method:'POST',body:{confirmation,confirmed:true},...opts}).result;
    const seen=await get({session:'second'});
    assert.equal(seen.status,200);
    assert.equal(seen.headers['cache-control'],'no-store');
    assert.equal(seen.body.nodes[0].nodeName,'Relay 1');
    for(const secret of [a.authority,a.stageId,owner,'events','proof'])assert.equal(JSON.stringify(seen.body).includes(secret),false);
    assert.equal((await read(app,id)).status,404);
    assert.equal((await app.send(`${pathFor(applyId)}/delete-recovery`).result).status,404);
    const catalog=(await app.send(`${base}/rebuild/ordinary-recovery`,{session:'second'}).result).body.operations;
    assert.deepEqual(catalog.filter(entry=>entry.kind==='delete').map(entry=>entry.operationId),[id]);
    const release=seen.body.releaseConfirmation;
    for(const session of ['api','api-read','revoked','loggedout','mixed','anonymous']){
        assert.ok([401,403].includes((await get({session})).status));
        assert.ok([401,403].includes((await post('release',release,{session})).status));
    }
    for(const opts of [{csrf:'bad'},{origin:null},{origin:'http://other.invalid'}])
        assert.equal((await post('release',release,{session:'second',...opts})).status,403);
    assert.equal((await post('release',release,{session:'second',body:{confirmation:release,confirmed:true,stageId:a.stageId}})).status,400);
    assert.equal((await post('release',release)).body.reason,'CONFIRMATION_STALE');
    const {confirmation}=seen.body.nodes[0];
    assert.equal((await post(`${a.nodeId}/complete`,confirmation)).body.reason,'CONFIRMATION_STALE');
    assert.equal((await post(`${a.nodeId}/complete`,confirmation,{session:'second'})).body.reason,'APPLIED_LOCALLY');
    assert.equal((await post('release',release,{session:'second'})).body.state,'released');
    assert.equal((await post('release',release,{session:'second'})).body.reason,'CONFIRMATION_STALE');
    assert.equal((await get({session:'second'})).body.released,true);
    assert.equal((await app.poll(id,'second')).status,404);
    assert.equal(data.rows.get(id).status,'unknown');
    assert.equal(sent,1);
});

test('credential rotation retaining the SID invalidates an earlier recovery confirmation',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]);
    const app=await mount(t,{ordinaryRecoveryPanel:(get,claimDispatch)=>fake(get,{claimDispatch})},
        data.newStore(),{},{},undefined,{realRecoveryAuth:true});
    const first=(await read(app,id)).body.nodes[0];
    assert.ok(first.confirmation);
    app.rotateOwnerVersion();
    const stale=await act(app,id,a.nodeId,'complete',first.confirmation);
    assert.equal(stale.status,200);
    assert.equal(stale.body.reason,'CONFIRMATION_STALE');
    assert.equal(data.rows.get(id).ordinaryRecoveryDispatch,undefined);
    const fresh=(await read(app,id)).body.nodes[0];
    assert.ok(fresh.confirmation);
    assert.notEqual(fresh.confirmation,first.confirmation);
    assert.equal((await act(app,id,a.nodeId,'complete',fresh.confirmation)).body.reason,'APPLIED_LOCALLY');
});

function fake(get,options={}) {
    return createOrdinaryRecoveryPanel({readStages:get,unlocked:async()=>true,idle:withIdleNodes,
        probe:async()=>canComplete,run:async(_id,r,_action,verify,send,reserve)=>{
            assert.equal(nodeLockVerifier(r.nodeId)(),true);
            await verify();if(!await reserve())return {state:'stop',reason:'ACTION_ALREADY_CLAIMED'};
            send();return localComplete;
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
    const {productionSchemaConnectionOptions}=require('../../modules/l2tpRuntimeLifecycleHook');
    const {PRODUCTION_TOPOLOGY_EXECUTION_CONTEXT:prod}=require('../../modules/relay-l2tp/domain/topologyExecutionContext');
    const connectionOptions=productionSchemaConnectionOptions({PANEL_DOMAIN:prod.hostIdentity});
    assert.deepEqual(connectionOptions,{autoIndex:false,autoCreate:false});
    const mongo=require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture({connectionOptions,registerModels:false});
    t.after(()=>mongo.stop());
    await mongo.start();
    const model=require('../../models/rebuildOperationModel');
    const {createRebuildOperationStore}=require('../../services/rebuildOperationStore');
    const rows=mongo.connection.db.collection(model.collection.name), write={writeConcern:{w:'majority',j:true}};
    const original=randomUUID();
    await rows.insertOne({_id:original,kind:'preview',status:'succeeded'},write);
    assert.deepEqual((await rows.listIndexes().toArray()).map(i=>i.name),['_id_']);
    const ddl=[];
    mongo.connection.getClient().on('commandStarted',({commandName,command})=>{
        if(['createIndexes','dropIndexes','collMod','create','drop'].includes(commandName))ddl.push(command);
    });
    const id=randomUUID(), nodes=[row(1),row(2)], reader=createRebuildOperationStore();
    const writer=createRebuildOperationStore().track(id,owner,'apply');
    assert.equal(await writer.saveOrdinaryStages(nodes),true,'first ordinary Apply must bind with automatic schema creation disabled');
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
    const app=await mount(t,{ordinaryRecoveryPanel:(get,claimDispatch)=>fake(get,{claimDispatch})},reader);
    const observed=await read(app,id);
    assert.equal(observed.status,200);
    assert.deepEqual(observed.body.nodes.map(row=>row.nodeId),nodes.map(row=>row.nodeId));
    assert.ok(!JSON.stringify(observed.body).includes(nodes[0].stageId));
    assert.equal(Object.hasOwn(await reader.get(id,owner),'ordinaryRecoveryStages'),false);
    assert.equal(await reader.getOrdinaryRecoveryStages(id,'fixture-foreign'),null);
    const result=await act(app,id,nodes[0].nodeId,'complete',observed.body.nodes[0].confirmation);
    assert.equal(result.body.reason,'APPLIED_LOCALLY');
    const claims=await Promise.all([reader.claimOrdinaryRecovery(id,nodes[1],'return'),
        createRebuildOperationStore().claimOrdinaryRecovery(id,nodes[1],'return')]);
    assert.deepEqual(claims.sort(),[false,true]);
    assert.equal(await reader.claimOrdinaryRecovery(id,nodes[1],'complete'),false);
    const raw=await mongo.connection.db.collection(model.collection.name).findOne({_id:id},{readConcern:{level:'majority'}});
    assert.equal(raw.status,'unknown');
    assert.deepEqual(raw.ordinaryRecoveryDispatch,{[nodes[0].nodeId]:{complete:true},[nodes[1].nodeId]:{return:true}});
    assert.equal(Object.hasOwn(await reader.get(id,owner),'ordinaryRecoveryDispatch'),false);
    const legacy=randomUUID();
    const {ordinaryRecoverySlot:_slot,...legacyDocument}=persisted;
    await rows.insertOne({...legacyDocument,_id:legacy,ordinaryRecoveryStages:[row(3)]},write);
    // Give the other slotted rows a later expiration than the first (slot 0).
    const later=createRebuildOperationStore({now:()=>new Date(+persisted.updatedAt+10_000)});
    for(let i=0;i<254;i++){
        const another=later.track(randomUUID(),owner,'apply');
        assert.equal(await another.saveOrdinaryStages([row(3)]),true);
        await another.finish('unknown');
    }
    const limited=createRebuildOperationStore().track(randomUUID(),owner,'apply');
    assert.equal(await limited.saveOrdinaryStages([row(4)]),false);
    await limited.finish('refused');
    const before=await rows.countDocuments({ordinaryRecoveryStages:{$exists:true}},{readConcern:{level:'majority'}});
    assert.equal(before,256);
    const expires=persisted.expiresAt;
    const reopened=createRebuildOperationStore({now:()=>new Date(+expires)});
    assert.equal(await reopened.readOrdinaryRecovery(id),null);
    assert.equal(await reopened.readOrdinaryRecovery(legacy),null);
    assert.equal(+await rows.findOne({_id:legacy}).then(row=>row.expiresAt)-+persisted.updatedAt,30*24*60*60*1000);
    const extraId=randomUUID(),extra=reopened.track(extraId,owner,'apply');
    assert.equal(await extra.saveOrdinaryStages([row(4)]),true);
    await extra.finish('unknown');
    assert.equal(await rows.findOne({_id:id}),null);
    assert.equal((await rows.findOne({_id:extraId})).ordinaryRecoverySlot,0);
    assert.equal(await rows.countDocuments({ordinaryRecoverySlot:{$exists:true}}),255);
    const lastId=randomUUID(),last=reopened.track(lastId,owner,'apply');
    assert.equal(await last.saveOrdinaryStages([row(4)]),true);
    await last.finish('unknown');
    assert.equal((await rows.findOne({_id:lastId})).ordinaryRecoverySlot,255);
    const overflow=reopened.track(randomUUID(),owner,'apply');
    assert.equal(await overflow.saveOrdinaryStages([row(4)]),false);
    await overflow.finish('refused');
    assert.equal(await rows.countDocuments({ordinaryRecoverySlot:{$exists:true}}),256);
    assert.ok(await rows.findOne({_id:original}));
    assert.deepEqual((await rows.listIndexes().toArray()).map(i=>i.name),['_id_','ordinary_recovery_slot_unique']);
    assert.equal(ddl.length,1);
    assert.equal(ddl[0].createIndexes,rows.collectionName);
    assert.deepEqual(ddl[0].indexes,[{name:'ordinary_recovery_slot_unique',key:{ordinaryRecoverySlot:1},unique:true,
        partialFilterExpression:{ordinaryRecoverySlot:{$exists:true}},collation:{locale:'simple'}}]);
    assert.equal(ddl[0].writeConcern.w,'majority');
    assert.equal(ddl[0].writeConcern.j,true);
    await rows.dropIndex('ordinary_recovery_slot_unique');
    await rows.createIndex({binding:1},{name:'ordinary_recovery_slot_unique'});
    const wrongIndex=await rows.listIndexes().toArray(),ddlBeforeRefusal=ddl.length;
    const refusedId=randomUUID(),conflict=reopened.track(refusedId,owner,'apply');
    assert.equal(await conflict.saveOrdinaryStages([row(4)]),false);
    await conflict.finish('refused');
    assert.equal((await rows.findOne({_id:refusedId})).ordinaryRecoveryStages,undefined);
    assert.deepEqual(await rows.listIndexes().toArray(),wrongIndex);
    assert.equal(ddl.length,ddlBeforeRefusal);
});

test('two administrators race once; revocation at the last stdin gate closes a live authorization',async t=>{
    const data=persistence(), a=row(1), id=await seed(data,[a]), id2=await seed(data,[a]);
    const entered=deferred(), release=deferred();
    let calls=0;
    const app=await mount(t,{ordinaryRecoveryPanel:(get,claimDispatch)=>fake(get,{claimDispatch,
        async run(operation,_row,_action,verify,send,reserve){
            await verify();assert.equal(await reserve(),true);
            if(operation===id){entered.resolve();await release.promise;}
            else require('../../services/panelAdminSessions').revokeAdmin('a00000000000000000000002');
            send();calls++;return localComplete;
        }})},data.newStore(),{},{},undefined,{realRecoveryAuth:true});
    const first=(await read(app,id)).body.nodes[0], second=(await read(app,id,{session:'second'})).body.nodes[0];
    assert.notEqual(first.confirmation,second.confirmation);
    assert.equal((await act(app,id,a.nodeId,'complete',first.confirmation,{session:'second'})).body.reason,'CONFIRMATION_STALE');
    const initial=act(app,id,a.nodeId,'complete',first.confirmation);
    try{
        await entered.promise;
        assert.equal((await act(app,id,a.nodeId,'complete',second.confirmation,{session:'second'})).body.reason,'ACTION_ALREADY_CLAIMED');
    }finally{release.resolve();}
    assert.equal((await initial).body.reason,'APPLIED_LOCALLY');
    const late=(await read(app,id2,{session:'second'})).body.nodes[0];
    assert.equal((await act(app,id2,a.nodeId,'complete',late.confirmation,{session:'second'})).status,403);
    assert.equal((await read(app,id2)).body.nodes[0].reason,'ACTION_ALREADY_CLAIMED');
    assert.equal(calls,1);
    assert.equal(data.rows.get(id2).status,'unknown');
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
    for(const opts of [{session:'api'},{session:'api-read'},{session:'anonymous'},{origin:'http://alien.invalid'}])
        assert.notEqual((await read(app,id,opts)).status,200);
    const opened=await read(app,id);
    assert.equal(opened.status,200);
    assert.equal(opened.headers['cache-control'],'no-store');
    assert.equal(opened.headers['access-control-allow-origin'],undefined);
    const [first,second]=opened.body.nodes;
    assert.equal(first.action,'complete');
    assert.deepEqual(second,{nodeId:b.nodeId,nodeName:'Relay 2',state:'stop',reason:'NO_BOUND_OUTCOME'});
    assert.ok(!JSON.stringify(opened.body).includes(a.stageId)&&!JSON.stringify(opened.body).includes(a.authority));
    assert.equal((await read(app,older)).status,404);
    assert.equal((await act(app,older,a.nodeId,'complete',first.confirmation)).status,404);
    for(const opts of [{csrf:''},{csrf:'wrong'},{session:'api-read'},{session:'api'},{session:'anonymous'},{origin:'http://alien.invalid'},{origin:null},{origin:'null'}]){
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
    const another=(await read(app,id,{session:'second'})).body.nodes[0];
    assert.notEqual(another.confirmation,first.confirmation);
    assert.equal((await act(app,id,a.nodeId,'complete',first.confirmation,{session:'second'})).body.reason,'CONFIRMATION_STALE');
    const results=await Promise.all([act(app,id,a.nodeId,'complete',first.confirmation),
        act(app,id,a.nodeId,'complete',another.confirmation,{session:'second'})]);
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
