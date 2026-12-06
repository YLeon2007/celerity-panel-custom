'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { createRequire } = require('node:module');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { compileFunction } = require('node:vm');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { buildAgentConfig } = require('../buildAgentConfig');
const { publicationField } = require('../rebuildExtraInboundPublication');
const { digest } = require('../rebuildOrdinaryLifecycle');
const { nodeLockVerifier, makeLocks, noDispatchHandedBack } = require('../rebuildLocks');
const { isOrdinaryMembershipConsent } = require('../rebuildCoordinator');
const { activateOrdinaryMembership } = require('../rebuildOrdinaryMembershipApply');

const [P,B,Q,L,K] = ['1','2','3','4','5'].map(c => c.repeat(24));
const ids = [P,B,Q], token = 'synthetic-test-only-agent';
const extra = { inboundTag:'fixture-extra', port:8443, security:'none' };
const client = { userId:'fixture-user', xrayUuid:'00000000-0000-4000-8000-000000000010' };
const lateClient = { userId:'fixture-late', xrayUuid:'00000000-0000-4000-8000-000000000011' };
const ok = (stdout='') => ({code:0,stderr:'',stdout});
const unconfirmed = {code:'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN',retryAllowed:false};
function load(t, name, mock) {
    const filename = require.resolve(name), prior = require.cache[filename];
    require.cache[filename] = {exports:mock};
    t.after(()=>{ if(prior)require.cache[filename]=prior;else delete require.cache[filename]; });
}
function source(name, dependencies) {
    const filename=require.resolve(name), real=createRequire(filename), mod={exports:{}};
    compileFunction(readFileSync(filename,'utf8'),['require','module','exports'],{filename})(id=>
        Object.hasOwn(dependencies,id)?dependencies[id]:real(id),mod,mod.exports);
    return mod.exports;
}
function query(value) {
    return {read(){return this;},readConcern(){return this;},select(){return this;},maxTimeMS(){return this;},
        async lean(){return structuredClone(value);},async exec(){return this.lean();}};
}

// Run the actual service/coordinator, stock transport and stock authenticated
// sync, with no listeners or live SSH/Mongo. File, manager and commit effects
// are explicit state transitions at the wire and model boundaries.
function fixture(t, {fault, flag, edited=false}={}) {
    const env={C3_REBUILD_ENABLED:'true',ENCRYPTION_KEY:'fixture-root'.repeat(4)};
    if(flag!==undefined)env.C3_REBUILD_CHAIN_APPLY=flag;
    const cards=ids.map((_id,i)=>({_id,active:true,type:'xray',cascadeRole:i===1?'bridge':'portal',
        ip:`192.0.2.${i+1}`,port:443,xray:{security:'none',extraInbounds:[],agentToken:token}}));
    const card=cards[0], links=[P,Q].map((portalNode,i)=>({_id:i===0?L:K,portalNode,bridgeNode:B,active:true,mode:'reverse',status:'deployed',
        tunnelProtocol:'vless',tunnelTransport:'tcp',tunnelEncryption:'none',tunnelSecurity:'none',tunnelPort:44000+i,
        tunnelUuid:`00000000-0000-4000-8000-00000000000${i+1}`}));
    const users=[client];
    const compose=()=>composeRebuildProfiles({nodes:cards,links,controlPlaneAddresses:cards.map(n=>n.ip),
        usersByNode:new Map([[P,users]])});
    const files=new Map(compose().map(({nodeId,profile,config})=>[`${nodeId}:${profile}`,{
        bytes:JSON.stringify(config,null,nodeId===Q?2:undefined),generation:1}]));
    const file=(n,p='main')=>files.get(`${n}:${p}`);
    const pin=(n,p='main')=>[digest(file(n,p).bytes),['1','2',String(file(n,p).generation)]];
    const replace=(n,p,bytes)=>files.set(`${n}:${p}`,{bytes,generation:file(n,p).generation+1});
    for(const row of links){
        row.rebuildApplyEpoch='a'.repeat(32);row.rebuildApplied=appliedLink(row);
        row.rebuildAppliedMainSha256=pin(row.portalNode)[0];
    }
    let config=JSON.stringify(buildAgentConfig(card,token,62080,61000,true),null,2);
    const initialConfig=config;
    const oldMain=file(P).bytes, events=[], acquisitions=[], stages=new Map();
    let active=true, agent=13, xray=14, configGen=3, held=false, lost=false, retained=false, session, writes;
    const owns=()=>{assert.ok(held);assert.ok(ids.every(n=>nodeLockVerifier(n)()));};
    const originalPeer=[...files].filter(([name])=>!name.startsWith(`${P}:`)).map(([key,value])=>[key,{...value}]);
    const ports={main:'/usr/local/etc/xray/config.json',bridge:'/usr/local/etc/xray-bridge/config.json'};
    const profile=cmd=>cmd.includes('xray-bridge')?'bridge':'main';
    class FixtureSSH {
        constructor(node){this.id=String(node._id);}
        async connect(){owns();}
        async connectApplyOnce(){owns();return Object.assign((cmd,opts)=>this.exec(cmd,opts,true),{verifyConnection:()=>true});}
        async exec(cmd, opts, reader=false){
            owns();const n=this.id;
            assert.ok(!cmd.includes(token));
            if(cmd==='/usr/local/bin/xray version')return ok('Xray 25.12.8 fixture\n');
            if(cmd.includes('/usr/local/bin/xray api lsrules'))return ok('{}');
            if(cmd.startsWith('if test -f '))return ok(file(n,profile(cmd)).bytes);
            if(cmd.includes('from contextlib import ExitStack'))return ok(JSON.stringify(cmd.endsWith(` ${ports.main} ${ports.bridge}`)?
                [pin(n),pin(n,'bridge')]:[pin(n,'bridge')]));
            if(cmd.endsWith(' 62080 agent-config-pin')){
                assert.ok(reader&&active);const [main,generation]=pin(n), agentConfig=['1','2',String(configGen)];
                return ok(JSON.stringify({main,generation,xray:[xray,'a'.repeat(32)],agent:[agent,'b'.repeat(32),100+agent],
                    agentConfig,agentConfigPin:{sha256:digest(config),generation:agentConfig,metadata:[384,0,0]},
                    metadata:[416,0,0],tls:true,token:digest(token),flows:JSON.parse(config).inbounds.map(({tag,flow})=>[tag,flow])}));
            }
            if(cmd.endsWith('exec /usr/bin/sha256sum -- /etc/cc-agent/config.json')){
                assert.ok(reader&&!active);return ok(`${digest(config)}  /etc/cc-agent/config.json\n`);
            }
            assert.ok(!reader&&(!edited?n===P:true),'only the selected stock writer may write');
            if(cmd.includes(' stop cc-agent.service;')){
                events.push('stop');active=false;
                replace(P,'main',JSON.stringify(JSON.parse(file(P).bytes),null,2));
                if(fault==='owner-loss')lost=true;
                return ok();
            }
            if(cmd.includes(' start cc-agent.service;')){events.push('start');active=true;agent++;return ok();}
            if(cmd.includes('cc-agent/config.json.rebuild-')){
                assert.equal(active,false);assert.ok(Buffer.isBuffer(opts.stdin));
                assert.ok(cmd.includes(digest(config)));
                assert.equal(opts.stdin.toString(),JSON.stringify(buildAgentConfig(card,token,62080,61000,true),null,2));
                events.push('agent-config');if(fault==='config-cas')return {code:1};
                config=opts.stdin.toString();configGen++;return ok();
            }
            const p=profile(cmd);
            if(cmd.startsWith('systemctl show -p LoadState'))return ok('loaded\n');
            if(cmd.startsWith('systemctl show -p ExecStart'))return ok(`{ path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${ports[p]} ; }`);
            if(cmd.includes('xray run -test -config')){
                assert.ok(edited||!active);events.push(`stage-${p}`);
                stages.set(`${n}:${p}`,String(opts.stdin));
                return ok();
            }
            if(cmd.startsWith('systemctl stop xray-bridge')){
                events.push('put');if(fault==='put-lost')throw Error('synthetic lost first live reply');return ok();
            }
            if(cmd.includes('mv -fT')){replace(n,p,stages.get(`${n}:${p}`));return ok();}
            if(cmd.startsWith('systemctl enable xray.service')){xray++;return ok();}
            if(cmd.startsWith('systemctl enable xray-bridge')||cmd.startsWith('systemctl disable xray-bridge'))return ok();
            if(cmd.startsWith('rm -f -- ')){
                stages.delete(`${n}:main`);stages.delete(`${n}:bridge`);events.push('dispose');return ok();
            }
            assert.fail('unexpected fixture SSH command');
        }
        disconnect(){}
    }
    load(t,'../nodeSSH',FixtureSSH);
    const storage=require('../rebuildMainStorage'), directory=mkdtempSync(join(tmpdir(),'ordinary-membership-'));
    t.after(()=>rmSync(directory,{recursive:true,force:true}));
    storage.initializeRebuildMainStorage(directory);
    load(t,'../rebuildMainAuthority',source('../rebuildMainAuthority',{'./rebuildMainStorage':{...storage,
        PATHS:Object.fromEntries(Object.keys(storage.PATHS).map(key=>[key,join(directory,'rebuild-main',key)]))}}));
    load(t,'../../models/settingsModel',{findById:()=>query(null)});
    load(t,'../cascadeService',{_invalidateTopologyCache(){events.push('topology');}});
    const db={
        async startSession(){
            writes=[];let inTransaction=false;
            return session={startTransaction(){inTransaction=true;},inTransaction:()=>inTransaction,
                transaction:{transition(){inTransaction=false;}},async abortTransaction(){inTransaction=false;},async endSession(){}};
        },
        getClient(){return {db:()=>({async command(cmd,options){
            owns();assert.equal(cmd.commitTransaction,1);assert.equal(options.session,session);
            events.push('commit');for(const write of writes)write();
            if(fault==='lost-commit')throw Error('lost synthetic commit reply');
            if(fault==='receipt-drift')delete card[publicationField];
            return {ok:1};
        }})};},
    };
    const update=(rows,record)=>(filter, delta, options)=>{
        owns();assert.equal(options.session,session);assert.equal(session.inTransaction(),true);
        const row=rows.find(row=>row._id===filter._id);assert.ok(row);
        if(record==='stamp-source'){
            assert.equal(filter.rebuildApplyEpoch,row.rebuildApplyEpoch);
            assert.equal(filter.rebuildAppliedMainSha256,row.rebuildAppliedMainSha256);
            assert.equal(filter.lifecycle,null);
        }
        const prior=filter[publicationField];
        if(prior){assert.equal(Object.hasOwn(row,publicationField),prior.$exists);assert.deepEqual(row[publicationField],prior.$eq);}
        events.push(record);
        writes.push(()=>{Object.assign(row,structuredClone(delta.$set??{}));for(const key of Object.keys(delta.$unset??{}))delete row[key];});
        return {acknowledged:true,matchedCount:1};
    };
    const lock={async run(fn, options){
        assert.equal(held,false);assert.equal(retained,false);held=true;acquisitions.push(options);
        try{return await fn(()=>{assert.ok(held);return !lost;},()=>{retained=true;});}finally{held=false;}
    }};
    const Node={db,find:()=>query(cards),findOne:({_id})=>query(cards.find(n=>n._id===_id)),
        findById:id=>query(cards.find(n=>n._id===id)),updateOne:update(cards,'save-receipt')};
    const sync=source('../syncService',{'../models/hyUserModel':{find:()=>query(users)},'../models/hyNodeModel':Node,
        './rebuildMode':{isRebuildEnabled:()=>true},'../utils/logger':{warn(){}},
        axios:async options=>{
            owns();assert.ok(active);assert.equal(options.proxy,false);
            assert.equal(options.headers.Authorization,`Bearer ${token}`);
            if(options.url.endsWith('/health')){
                events.push('health');assert.equal(options.method,'GET');return {status:fault==='health'?204:200};
            }
            assert.equal(options.url,`https://${card.ip}:62080/sync`);assert.equal(options.method,'POST');
            assert.deepEqual(options.data.users,users.map(u=>({id:u.xrayUuid,email:u.userId,flow:''})));events.push('sync');
            if(fault==='sync-lost')throw Error('lost synthetic sync reply');
            const main=JSON.parse(file(P).bytes);
            if(fault==='readback')main.inbounds.find(row=>row.tag==='vless-in').settings.clients=[];
            replace(P,'main',JSON.stringify(main,null,2)); // independent post-sync byte pin, not compact candidate
            return {status:200,data:JSON.stringify({added:0,removed:0,errors:0,total:users.length})};
        }});
    sync._getUsersForNode=async node=>String(node._id)===P?users:[];
    const service=require('../rebuildService').createRebuildService({env,locks:lock,Node,sync,
        Link:{db,find:()=>query(links),updateOne:update(links,'stamp-source')},State:{db,find:()=>query([])},L2tpUser:{db},
        assertNoRelayAccountIntent:async()=>{},cache:{async invalidateNodes(){events.push('nodes');},
            async invalidateAllSubscriptions(){events.push('subscriptions');}}});
    const run=(preview,consent={})=>service.execute({nodeId:P,nodeSelection:true,preview,...consent});
    const consent=preview=>({expectedPreview:preview.previewId,acceptClientChanges:preview.acceptClientChanges});
    if(edited)card.port=444;else card.xray.extraInbounds=[extra];
    return {run,consent,card,links,events,acquisitions,originalPeer,oldMain,initialConfig,file,pin,stages,users,
        peer:()=>[...files].filter(([name])=>!name.startsWith(`${P}:`)),config:()=>config,retained:()=>retained,active:()=>active};
}

const lifecycle=['stop','stage-main','stage-bridge','put','agent-config','start','health','sync','dispose',
    'stamp-source','save-receipt','commit','nodes','subscriptions','topology'];
test('unset: stock Add then actual-receipt Drop; unchanged peers keep bytes and epochs',async t=>{
    const f=fixture(t), other=structuredClone(f.links[1]);
    for(const drop of [false,true]){
        const p=await f.run(true);assert.equal(p.allowed,false);assert.equal(p.clientChangesConfirmable,true);
        assert.deepEqual(p.clientChanges[0].inbounds,[{tag:extra.inboundTag,port:extra.port,changes:[{field:drop?'removed':'added'}]}]);
        assert.deepEqual(f.events,[]);
        assert.equal(isOrdinaryMembershipConsent({nodeId:P,...f.consent(p)}),true);
        const oldEpoch=f.links[0].rebuildApplyEpoch;
        const result=await f.run(false,f.consent(p));assert.equal(result.allowed,true);
        assert.deepEqual(f.events.splice(0),lifecycle);
        assert.deepEqual(f.acquisitions.at(-1),{allowStaleUnlock:false,ordinaryMembership:true});
        assert.deepEqual(f.peer(),f.originalPeer);assert.deepEqual(f.links[1],other);
        assert.notEqual(f.links[0].rebuildApplyEpoch,oldEpoch);
        assert.equal(f.links[0].rebuildAppliedMainSha256,f.pin(P)[0]);
        assert.equal(f.retained(),false);assert.equal(f.stages.size,0);
        assert.equal(Object.hasOwn(f.card,publicationField),!drop);
        if(!drop){
            f.card.xray.extraInbounds=[];
            // Stock agent persistence can advance the raw source hash
            // without changing listener provenance or topology.
            f.file(P).bytes+='\n';
            assert.notEqual(f.links[0].rebuildAppliedMainSha256,f.pin(P)[0]);
        }
    }
    assert.equal(f.config(),f.initialConfig);
});

test('unset Drop after agent flush: accept retained account order only, reject a changed account field',async t=>{
    const f=fixture(t), add=await f.run(true);
    await f.run(false,f.consent(add));
    f.events.length=0;
    const added=JSON.parse(f.file(P).bytes);
    f.users.push(lateClient);
    f.card.xray.extraInbounds=[];
    for(const inbound of added.inbounds.filter(row=>['vless-in',extra.inboundTag].includes(row.tag))){
        inbound.settings.clients.unshift({id:lateClient.xrayUuid,email:lateClient.userId,level:0});
    }
    const primary=added.inbounds.find(row=>row.tag==='vless-in');
    f.file(P).bytes=JSON.stringify(added);
    const drop=await f.run(true);
    assert.equal(drop.clientChangesConfirmable,true);
    assert.deepEqual(f.events,[]);
    primary.settings.clients[0].level=1;
    f.file(P).bytes=JSON.stringify(added);
    const drift=await f.run(true);
    assert.equal(drift.clientChangesConfirmable,undefined);
    await assert.rejects(f.run(false,f.consent(drop)),{code:'REBUILD_CLIENT_CHANGE'});
    assert.deepEqual(f.events,[]);
    primary.settings.clients[0].level=0;
    f.file(P).bytes=JSON.stringify(added);
    const restored=await f.run(true);
    assert.equal(restored.previewId,drop.previewId);
    assert.equal((await f.run(false,f.consent(restored))).allowed,true);
    assert.deepEqual(f.events,lifecycle);
    const remaining=JSON.parse(f.file(P).bytes).inbounds;
    assert.equal(remaining.some(row=>row.tag===extra.inboundTag),false);
    assert.deepEqual(remaining.find(row=>row.tag==='vless-in').settings.clients.map(row=>row.email),
        [client.userId,lateClient.userId]);
});

test('ordinary membership not-dispatched requires exact majority lock handback',async()=>{
    for(const ack of [true,false]){
        let inserted, deletes=0;
        const locks=makeLocks({
            async insertOne(row){inserted=row;return {acknowledged:true};},
            async deleteMany(filter, options){
                deletes++;
                assert.deepEqual(filter,{_id:inserted._id,token:inserted.token,allowStaleUnlock:false,cutover:{$exists:false}});
                assert.equal(options.writeConcern.w,'majority');
                return {acknowledged:ack,deletedCount:1};
            },
        });
        const result={status:'not-dispatched'};
        const run=locks.run(async()=>result,{allowStaleUnlock:false,ordinaryMembership:true});
        if(ack)assert.equal(await run,result);
        else await assert.rejects(run,{code:'REBUILD_LOCK_RELEASE_UNCONFIRMED'});
        assert.equal(noDispatchHandedBack(result),ack);
        assert.equal(deletes,1);
    }
});

test('explicit zero flag is unchanged; forged consent cannot select the membership owner',async t=>{
    const f=fixture(t,{flag:'0'}), p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,undefined);
    await assert.rejects(f.run(false,{expectedPreview:p.previewId,acceptClientChanges:'a'.repeat(64)}),{code:'REBUILD_CLIENT_CHANGE'});
    assert.deepEqual(f.acquisitions,[undefined,undefined]);assert.deepEqual(f.events,[]);
});

test('unset same-tag client edit retains the original consent and lock lane',async t=>{
    const f=fixture(t,{edited:true}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    assert.equal(isOrdinaryMembershipConsent({nodeId:P,...f.consent(p)}),false);
    await assert.rejects(f.run(false,{...f.consent(p),acceptClientChanges:'a'.repeat(64)}),{code:'REBUILD_CLIENT_CHANGE'});
    assert.deepEqual(f.acquisitions,[undefined,undefined]);assert.deepEqual(f.events,[]);
});

test('unset Drop does not infer applied receipt from MAIN alone',async t=>{
    const f=fixture(t),add=await f.run(true);
    assert.equal((await f.run(false,f.consent(add))).allowed,true);
    delete f.card[publicationField];f.card.xray.extraInbounds=[];f.events.length=0;
    const p=await f.run(true);
    assert.equal(p.allowed,false);
    assert.equal(p.clientChangesConfirmable,undefined);
    assert.deepEqual(p.clientChanges[0].inbounds,[{tag:extra.inboundTag,port:extra.port,changes:[{field:'removed'}]}]);
    assert.deepEqual(f.events,[]);
});

for(const [fault,expected] of [
    ['owner-loss',['stop']],['put-lost',['stop','stage-main','stage-bridge','put','dispose']],
    ['config-cas',['stop','stage-main','stage-bridge','put','agent-config','dispose']],
    ['health',lifecycle.filter(e=>e!=='sync').slice(0,8)],['sync-lost',lifecycle.slice(0,9)],
    ['readback',lifecycle.slice(0,9)],['lost-commit',lifecycle.slice(0,12)],['receipt-drift',lifecycle.slice(0,12)],
]) test(`unset ${fault}: retained, no recovery or retry after uncertainty`,async t=>{
    const f=fixture(t,{fault}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(p)),unconfirmed);
    assert.deepEqual(f.events,expected);assert.equal(f.retained(),true);
    assert.deepEqual(f.peer(),f.originalPeer);
});

// The sibling transport supplies restoreMembershipAgent. Model its receipt
// separately from the stock transport ledger above.
for(const fault of ['stop-lost','drained-drift','stage-failed','restore-unconfirmed','recovery-health'])
    test(`prepublication ${fault}: hand back only after confirmed recovery and cleanup`,async()=>{
        const events=[],config={inbounds:[]},hash=digest('{}'),pin=[hash,['1','2','3']];
        const obs={agentConfigPin:{sha256:hash},flows:[]};
        const noop=async()=>{};
        const attempt=()=>activateOrdinaryMembership({
            pair:[{profile:'main',config},{profile:'bridge',config}],before:config,observed:obs,
            agentConfig:{beforeSha256:hash,after:Buffer.from('{}')},card:{},target:{nodeId:P},
            writer:{
                async stopMembershipAgent(){events.push('stop');if(fault==='stop-lost')throw Error('lost reply');},
                async stagePair(){events.push('stage');throw Error('stage refused');},
                async restoreMembershipAgent(){events.push('restore');if(fault==='restore-unconfirmed')throw Error('unconfirmed');},
                putPair(){assert.fail('no live pair dispatch');},
            },
            reader:{verifyMainConnection:async()=>true,readExact:async()=>config,
                observeMain:async()=>ok(`${hash}  /etc/cc-agent/config.json\n`)},
            sync:{async _sendAgentRequest(_card,method,path){
                assert.equal(method,'GET');assert.equal(path,'/health');events.push('health');
                return {status:fault==='recovery-health'?204:200};
            }},
            observeMain:async()=>obs,observeProfilePins:async()=>[pin,pin],verifyProfiles:noop,verifyTrust:noop,verifyOptions:noop,
            verify:noop,verifyOwner:noop,readMain:async()=>fault==='drained-drift'?{inbounds:[{}]}:config,
            closeWriter:async()=>events.push('close-writer'),closeReaders:async()=>events.push('close-readers'),
            retain:()=>events.push('retain'),finish:()=>assert.fail('no settlement'),
        });
        const prefix=['stop',...(['stop-lost','drained-drift'].includes(fault)?[]:['stage']),'restore'];
        if(['restore-unconfirmed','recovery-health','drained-drift'].includes(fault)){
            await assert.rejects(attempt(),unconfirmed);
            assert.deepEqual(events,[...prefix,...(fault==='restore-unconfirmed'?[]:['health']),'retain']);
        }else{
            assert.equal(await attempt(),'not-dispatched');
            assert.deepEqual(events,[...prefix,'health','close-writer','close-readers']);
        }
    });
