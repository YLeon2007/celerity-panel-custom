'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const { createHash } = require('node:crypto');
const { mongo: { BSON } } = require('mongoose');
const express = require('express');
const auth = require('../../middleware/auth');
const { routerForRebuild } = require('../cascadeRebuild');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { dbModel, copy } = require('../../services/tests/helpers/scopedBusinessModel');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { prepareLinks } = require('../../services/rebuildLinkKeys');
const { appliedLink } = require('../../services/rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot, COLLECTION } = require('../../services/rebuildShortLinkScope');
const { CONTROLLER_RELEASE } = require('../../services/rebuildPathController');
const { nodeLockVerifier } = require('../../services/rebuildLocks');
const stockTransport = require('../../services/rebuildTransport');
test.after(() => require('../../services/sshPoolService').closeAll());
const id = n => n.toString(16).padStart(24, '0');
const [P, M, R, G, S, T, Q] = [1,2,3,4,5,6,7].map(id);
const [INGRESS, EGRESS, ANCHOR, EXIT, SIBLING, SIBLING_EXIT] = [7,8,9,10,11,12].map(id);
const marker = { nodeId:R, inboundLinkId:INGRESS, outboundLinkId:EGRESS };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const slot = (nodeId, profile) => `${nodeId}:${profile}`;
const plainCopy = value => BSON.deserialize(BSON.serialize(value));
const env = { NODE_ENV:'production', C3_REBUILD_ENABLED:'true', C3_REBUILD_RELAY_RESERVE:'1', ENCRYPTION_KEY:'x'.repeat(32) };

async function fixture(t, fault = {}) {
    const nodes = [P,M,R,G,S,T,Q].map((_id,i)=>({ _id, name:`Fixture ${i}`, type:'xray', active:true,
        ip:`192.0.2.${i+1}`, port:24000+i, machineId:String(i+1).repeat(32), sshHostKeySha256:'a'.repeat(64),
        cascadeRole:['portal','relay','relay','bridge','relay','bridge','portal'][i],
        xray:{ inboundTag:`client-${i}`, transport:'tcp', security:'none', apiPort:23000+i } }));
    const edge = (_id,portalNode,bridgeNode,priority,extra) => ({ _id, portalNode, bridgeNode, priority, active:true,
        status:'deployed', mode:'reverse', tunnelProtocol:'vless', tunnelTransport:'tcp', tunnelSecurity:'none',
        tunnelEncryption:'vless-enc', tunnelPort:13000+parseInt(_id,16), tunnelUuid:`00000000-0000-4000-8000-${_id.slice(-12)}`, ...extra });
    const base = [edge(ANCHOR,P,M,10),edge(EXIT,M,G,100),edge(SIBLING,fault.sharedPortal ? P : Q,S,100,{ geoRouting:{enabled:true,domains:['domain:sibling.invalid']} }),
        edge(SIBLING_EXIT,S,T,100)];
    const owned = [edge(INGRESS,P,R,200), edge(EGRESS,R,G,100)].map(row=>({...row,status:'pending',rebuildApplied:null,rebuildRelayReserveFor:ANCHOR}));
    const state = { node:S, status:'installed', desiredState:'installed', routingMode:'follow-relay', routingVersion:1,
        tproxyPort:39000, secretRevision:1, routeGroup:null, activePathKey:null };
    const store = dbModel(nodes, [...base,...owned], fault.commit ? 'commit' : undefined);
    const { db } = store.Link;
    const query = cb => ({ select(){return this;}, read(mode){assert.equal(mode,'primary');return this;},
        readConcern(level){assert.equal(level,'majority');return this;}, maxTimeMS(){return this;},
        session(tx){assert.equal(tx,store.session); assert.ok(tx.active); this.tx=tx;return this;}, async lean(){return cb(this.tx);} });
    const matches = (row,filter) => Object.entries(filter).every(([key,value]) => {
        if (key === '$or') return value.some(clause => matches(row,clause));
        const actual = key.split('.').reduce((part,field)=>part?.[field],row);
        if (value instanceof RegExp) return typeof actual === 'string' && value.test(actual);
        return value?.$in ? value.$in.includes(actual) : actual === value;
    });
    const table = (name,filter={},tx) => [...(tx?.rows??store.current)[name].values()].map(plainCopy)
        .filter(row=>matches(row,filter));
    const Link = { ...store.Link, find: f=>query(tx=>table('links',f,tx)) };
    const NodeModel = require('../../models/hyNodeModel');
    const Node = { ...store.Node, find: f=>query(tx=>{
        // Exercise the production query caster before matching the fixture rows.
        NodeModel.find(f).cast(NodeModel);
        return table('nodes',f,tx);
    }), findOne: f=>query(tx=>table('nodes',f,tx)[0]) };
    const State = { db, find: f=>query(()=>f.node.$in.includes(S)?[plainCopy(state)]:[]) };
    const snapshotStore = db.collection(COLLECTION);
    const insert = snapshotStore.insertOne.bind(snapshotStore);
    snapshotStore.insertOne = async (row,opts) => ({...await insert(row,opts),insertedId:row._id});
    const replace = snapshotStore.replaceOne.bind(snapshotStore);
    snapshotStore.replaceOne = async (...args) => ({...await replace(...args),modifiedCount:1});
    const getSnapshot = () => [...store.current[COLLECTION].values()].map(plainCopy)[0];
    const clear = () => { store.current.links.get(ANCHOR).rebuildRelayReserve=null; };
    const composition = { nodes, links:await prepareLinks(Link,base,{env,privateInventory:true}),
        followRelayStates:[state], controlPlaneAddresses:nodes.map(row=>row.ip) };
    const profiles = composeRebuildProfiles(composition);
    const runtime = new Map(profiles.map(row=>[slot(row.nodeId,row.profile),{bytes:Buffer.from(JSON.stringify(row.config)),generation:1}]));
    const rawPin = (node,profile) => sha(runtime.get(slot(node,profile)).bytes);
    const settled = base.map(row=>({...row,rebuildApplied:appliedLink(row),rebuildAppliedMainSha256:rawPin(row.portalNode,'main'),rebuildApplyEpoch:'e'.repeat(32)}));
    for(const row of settled) store.current.links.set(row._id, copy(row));
    const scoped = fault.sharedPortal ? new Set([P,M,G,S,T]) : new Set([P,M,G]);
    const snapshotNodes = nodes.filter(row=>scoped.has(row._id));
    const snapshotLinks = settled.filter(row=>scoped.has(row.portalNode) && scoped.has(row.bridgeNode));
    const snapshotProfiles = profiles.filter(row=>scoped.has(row.nodeId));
    store.current[COLLECTION].set(ANCHOR,copy({ ...createAppliedLinkScopeSnapshot({ nodes:snapshotNodes, links:snapshotLinks,
        observed:snapshotProfiles.map(({nodeId,profile})=>({nodeId,profile,sha256:rawPin(nodeId,profile)})),
        composition:{...composition,nodes:snapshotNodes,links:composition.links.filter(row=>scoped.has(row.portalNode) && scoped.has(row.bridgeNode)),
            followRelayStates:fault.sharedPortal?[state]:[]},candidates:snapshotProfiles }), testMetadata:{ retained:'yes' } }));
    store.current.links.get(ANCHOR).rebuildRelayReserve=marker;
    const original = new Map([...runtime].map(([key,row])=>[key,Buffer.from(row.bytes)]));
    const sibling = [SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(store.current.links.get(key)));
    const contacts = [], effects = [];
    const active = new Set();
    const bootId = '11111111-1111-1111-1111-111111111111';
    let controller = { bootId, config:null, generation:null, running:false, enabled:false, release:null };
    let nextGeneration = 50;
    const generation = n => ['1','2',String(n)];
    const assertOwner = () => {
        assert.ok(store.owner);
        for (const id of [P,M,R,G]) assert.ok(nodeLockVerifier(id)());
    };
    function transport(node, _identity, verifyCard) {
        const key = node._id;
        assert.ok([P,R,G].includes(key), `unexpected SSH ${key}`);
        contacts.push(key);
        return {
            async attest(){assertOwner();await verifyCard();},
            async close(){},
            async verifyMainConnection(){await verifyCard();return true;},
            async requireSupportedCoreIdentity(){assertOwner();return {version:'26.5.9',buildDigest:'b'.repeat(64)};},
            async checkReservePrimaryCarrier({waitForReady = true, ...operand}) {
                assertOwner();
                assert.ok([P,G].includes(key));
                const [profile, direction, linkId] = key === P ? ['main','listener',ANCHOR] : ['bridge','dialer',EXIT];
                const health = JSON.parse(runtime.get(slot(key,profile)).bytes).inbounds.find(row =>
                    row.tag === `rebuild-path-probe-${ANCHOR}-primary`);
                assert.deepEqual(operand, { profile, direction, ...(key === G ? {peer:'192.0.2.2'} :
                    {apiPort:23000, reverseTag:`rebuild-rp-egress-${ANCHOR.slice(-8)}`, healthPort:health.port}), port: 13000+parseInt(linkId,16),
                    generation: generation(runtime.get(slot(key,profile)).generation).join(':') });
                effects.push(`carrier:${direction}${waitForReady ? '' : ':final'}`);
                return fault.carrierDown !== direction && (waitForReady || fault.carrierLateFailure !== direction);
            },
            async observeMain(command){
                assertOwner();
                const selected = [...command.matchAll(/\/usr\/local\/etc\/xray(-bridge)?\/config\.json/g)].map(value=>value[1]?'bridge':'main');
                assert.ok(selected.length);
                if (key === R && selected.includes('bridge') && fault.missingReserveBridge) {
                    return { code:70, stdout:'STEP:profile-pins-open\n', stderr:'' };
                }
                return { code:0, stdout:JSON.stringify(selected.map(profile=>{
                    const row=runtime.get(slot(key,profile));
                    return [sha(row.bytes),generation(row.generation)];
                }))+'\n',stderr:'' };
            },
            async readOrdinaryScopedProfile(profile,sha256){
                const {bytes}=runtime.get(slot(key,profile));
                assert.equal(sha(bytes),sha256);return Buffer.from(bytes);
            },
            async inspectFamilyProfile({profile,before,generation:stamp}){
                const row=runtime.get(slot(key,profile));
                assert.deepEqual(before,row.bytes);assert.equal(stamp,generation(row.generation).join(':'));
                if(row.generation>1) active.add(slot(key,profile));
                return true;
            },
            async replaceFamilyProfile({profile,before,after,generation:stamp,verify,onDispatch,scope,beforeDispatch}){
                assert.equal((await verify()),true);assert.equal(store.owner.allowStaleUnlock,false);
                const selected=slot(key,profile), row=runtime.get(selected);
                assert.deepEqual(before,row.bytes);assert.equal(stamp,generation(row.generation).join(':'));
                assert.deepEqual(scope,{kind:'relay-reserve',role:key===P?'portal':key===R?'reserve':'gateway',direction:scope.direction,
                    anchorLinkId:ANCHOR,primaryExitLinkId:EXIT,reserveIngressLinkId:INGRESS,reserveExitLinkId:EGRESS});
                if (fault.primaryFailsAtHandoff && beforeDispatch) fault.primaryDown = true;
                await beforeDispatch?.();
                onDispatch();
                if (fault.primaryProbeRefused && beforeDispatch) {
                    effects.push('receiver:primary-probe');
                    throw Object.assign(Error('receiver refusal'), { code:'REBUILD_FAMILY_PROFILE_REFUSED', detail:'STEP:primary-probe' });
                }
                if(fault.refuse===key && scope.direction==='add') throw Object.assign(Error('receiver refusal'),{code:'REBUILD_FAMILY_PROFILE_REFUSED'});
                active.delete(selected);
                effects.push(`${scope.direction}:${scope.role}`);
                const acknowledged = ++nextGeneration;
                runtime.set(selected,{bytes:Buffer.from(after),generation:fault.sameBytesDrift === key ? ++nextGeneration : acknowledged});
                if (fault.idleBridgeDrift && key === G && scope.direction === 'add') {
                    runtime.get(slot(R, 'bridge')).generation = ++nextGeneration;
                }
                return {generation:generation(acknowledged).join(':')};
            },
            pathController({verify,onDispatch}){
                assert.equal(key,P);
                const inspect=async()=>{assert.equal(await verify(),true);return plainCopy(controller);};
                return { inspect, preflight:inspect, async apply(plan){
                    assert.deepEqual(await inspect(),plan.before);
                    for (const [nodeId,profile] of [[P,'main'],[R,'main'],[G,'bridge']]) assert.ok(active.has(slot(nodeId,profile)));
                    onDispatch();
                    effects.push(`controller:${plan.action}`);
                    const before=controller;
                    controller={bootId,config:plan.config,generation:(++nextGeneration).toString(16).padStart(32,'0'),
                        running:!!plan.config,enabled:!!plan.config,release:plan.config?CONTROLLER_RELEASE:null};
                    return {action:plan.action,before,after:controller};
                }, async rollback(receipt){
                    assert.deepEqual(await inspect(),receipt.after);onDispatch();effects.push('controller:rollback');
                    controller={...receipt.before,generation:(++nextGeneration).toString(16).padStart(32,'0')};return controller;
                }, async status(groupId){
                    assert.equal(groupId,ANCHOR);
                    for (const [nodeId,profile] of [[P,'main'],[R,'main'],[G,'bridge']]) assert.ok(active.has(slot(nodeId,profile)));
                    effects.push('status'); if(fault.status) throw Error('status unavailable');
                    return {controller:'running',observedAt:new Date().toISOString(),activeFamily:4,
                        activePathId:fault.primaryDown?'reserve':'primary',
                        paths:[{pathId:'primary',family:4,ok:!fault.primaryDown},{pathId:'reserve',family:4,ok:true}]};
                }};
            },
        };
    }
    const load=Module._load;
    t.mock.method(Module,'_load',function(name,parent,main){
        if(parent?.filename.endsWith('/rebuildService.js')) {
            if(name==='./rebuildTransport') return {...stockTransport,createMainApplyTransport:transport,
                createTransport(){assert.fail('ordinary fallback opened a transport');}};
            if(name==='./cascadeService') return {_invalidateTopologyCache(){}};
            if(name==='./rebuildRelayAccountInventory') return {...load.call(this,name,parent,main),async hasStoredAccountExit(){return false;}};
        }
        return load.call(this,name,parent,main);
    });
    const serviceFile=require.resolve('../../services/rebuildService');
    const cached=require.cache[serviceFile];
    delete require.cache[serviceFile];
    const {createRebuildService}=require(serviceFile);
    if(cached) require.cache[serviceFile]=cached; else delete require.cache[serviceFile];
    t.mock.method(require('../../services/configGenerator'),'buildPanelInlineCertificate',()=>null);
    const service=createRebuildService({Link,Node,State,env,locks:store.locks,assertNoRelayAccountIntent:async()=>{},
        sync:{async _getUsersForNode(){return [];}}, L2tpUser:{db}, cache:{async invalidateAllSubscriptions(){}}});
    const app=express();
    app.use((req,_res,next)=>{ req.sessionID = 'reserve-fixture-session'; next(); });
    app.use('/api/cascade',auth,routerForRebuild({env,service,Link,Node,State}));
    const session={authenticated:true,adminUsername:'fixture'};
    const headers={'x-csrf-token':issuePanelCsrfToken({session}),'content-type':'application/json','content-length':'1'};
    const send=async(path,body,operationId)=>{
        const method = body === undefined ? 'GET' : 'POST';
        const requestHeaders = operationId ? {...headers, 'x-rebuild-operation-id':operationId} : headers;
        const response=await request(app,`/api/cascade${path}`,{method,headers:requestHeaders,session,body});
        return {status:response.status,body:JSON.parse(response.body)};
    };
    const preview=(linkId=ANCHOR)=>send('/rebuild/preview',{linkId});
    const apply=(expectedPreview, operationId)=>send(`/links/${ANCHOR}/deploy`,{expectedPreview},operationId);
    const applyTopology=(expectedPreview, operationId)=>send('/topology/deploy',{linkId:ANCHOR,expectedPreview},operationId);
    const status=operationId=>send(`/rebuild/operations/${operationId}`);
    return {preview,apply,applyTopology,status,clear,effects,contacts,store,getSnapshot,runtime,original,sibling};
}

const allowed = result => {
    assert.equal(result.status,200,JSON.stringify(result));
    assert.equal(result.body.allowed,true);
    assert.match(result.body.previewId,/^[a-f0-9]{128}$/);
    assert.deepEqual(result.body.nodes.map(({ nodeId, profiles }) => {
        assert.equal(profiles?.length, 1);
        assert.equal(profiles[0].change, 'replace');
        assert.equal(profiles[0].protectedChanged, false);
        return slot(nodeId, profiles[0].profile);
    }).sort(), [slot(P, 'main'), slot(R, 'main'), slot(G, 'bridge')].sort());
    return result.body.previewId;
};

test('another chain with a separate card for the selected physical host refuses before SSH',async t=>{
    const f=await fixture(t);
    const portal=f.store.current.nodes.get(P);
    const alias=f.store.current.nodes.get(Q);
    alias.ssh={ machineId:portal.machineId };
    delete alias.machineId;
    const report=await f.preview();
    assert.equal(report.status,409);
    assert.equal(report.body.error?.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(f.contacts,[]);
    assert.deepEqual(f.effects,[]);
});

test('an alias with a noncanonical IPv6 address in its management field refuses before SSH', async t => {
    const f = await fixture(t);
    const portal = f.store.current.nodes.get(P);
    const alias = f.store.current.nodes.get(Q);
    portal.ipv6 = '2001:4860:4860::8844';
    alias.type = 'hysteria';
    alias.ip = '2001:4860:4860:0000:0000:0000:0000:8844';
    delete alias.machineId;
    const result = await f.preview();
    assert.equal(result.status, 409);
    assert.equal(result.body.error.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(f.contacts, []);
});

test('an Xray card with implicit active state and no machine identity leaves physical isolation unproved', async t => {
    const f = await fixture(t);
    delete f.store.current.nodes.get(Q).machineId;
    delete f.store.current.nodes.get(Q).active;
    const result = await f.preview();
    assert.equal(result.status, 409);
    assert.equal(result.body.error.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(f.contacts, []);
    assert.deepEqual(f.effects, []);
});

test('mounted Preview and Apply settle reserve Add and inverse across node telemetry without sibling writes',async t=>{
    const f=await fixture(t);
    const sample = tick => {
        for (const nodeId of [P,M,R,G]) {
            Object.assign(f.store.current.nodes.get(nodeId), {
                onlineUsers: tick, agentLastSeen: new Date(tick), updatedAt: new Date(tick),
                traffic: { upload: tick, download: 2 * tick },
            });
        }
    };
    assert.equal((await f.preview(SIBLING)).status,409);
    assert.deepEqual(f.contacts,[]);
    const add=allowed(await f.preview());
    assert.deepEqual(f.effects,[]);
    assert.equal(f.store.commits.length,0);
    sample(1);
    assert.equal(allowed(await f.applyTopology(add)),add);
    assert.deepEqual(f.effects,['add:gateway','add:reserve','add:portal','controller:install','status']);
    assert.equal(f.getSnapshot()._id,INGRESS);
    assert.deepEqual(f.getSnapshot().testMetadata,{retained:'yes'});
    assert.equal(f.getSnapshot().relayReserveSourcePins,undefined);
    assert.deepEqual(plainCopy(f.store.current.links.get(ANCHOR)).rebuildAppliedRelayReserve,marker);
    assert.ok(f.store.current.links.get(INGRESS).rebuildApplied);
    f.clear();
    const remove=allowed(await f.preview());
    sample(2);
    assert.equal(allowed(await f.applyTopology(remove)),remove);
    assert.deepEqual(f.effects.slice(5),['status','remove:portal','remove:reserve','remove:gateway','controller:remove',
        'carrier:listener','carrier:dialer','carrier:listener:final','carrier:dialer:final']);
    assert.equal(f.getSnapshot()._id,ANCHOR);
    assert.equal(f.getSnapshot().relayReserveSourcePins,undefined);
    assert.deepEqual(f.getSnapshot().testMetadata,{retained:'yes'});
    assert.equal(f.store.current.links.has(INGRESS),false);
    assert.equal(f.store.current.links.has(EGRESS),false);
    assert.equal(f.store.current.links.get(ANCHOR).rebuildAppliedRelayReserve,null);
    assert.equal(f.store.current.links.get(ANCHOR).rebuildRelayPrimaryProbe,EXIT);
    assert.deepEqual([SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(f.store.current.links.get(key))),f.sibling);
    assert.deepEqual(new Set(f.contacts),new Set([P,R,G]));
    for (const [key,original] of f.original) {
        const config = JSON.parse(f.runtime.get(key).bytes);
        if (key === slot(P, 'main')) {
            const tag = `rebuild-path-probe-${ANCHOR}-primary`;
            assert.equal(config.inbounds.find(row => row.tag === tag).listen, '127.0.0.1');
            config.inbounds = config.inbounds.filter(row => row.tag !== tag);
            assert.equal(config.routing.rules.find(row => row.ruleTag === tag).outboundTag, `rebuild-rp-egress-${ANCHOR.slice(-8)}`);
            config.routing.rules = config.routing.rules.filter(row => row.ruleTag !== tag);
        }
        if (key === slot(G, 'bridge')) {
            const tag = `rebuild-path-detached-sentinel-${ANCHOR}`;
            assert.equal(config.routing.rules[0].ruleTag, tag);
            assert.match(config.routing.rules[0].domain[0], /^full:health-[a-f0-9]{48}\.invalid$/);
            assert.equal(config.routing.rules[0].outboundTag, 'rebuild-path-probe-response');
            config.routing.rules = config.routing.rules.filter(row => row.ruleTag !== tag);
            config.outbounds = config.outbounds.filter(row => row.tag !== 'rebuild-path-probe-response');
        }
        assert.deepEqual(Buffer.from(JSON.stringify(config)),original);
    }
    assert.equal(f.store.commits.length,2);
    assert.equal(f.store.owner,undefined);
});

test('a node card edit still invalidates the mounted reserve confirmation', async t => {
    const f = await fixture(t);
    const token = allowed(await f.preview());
    f.store.current.nodes.get(R).name = 'Renamed reserve';
    const result = await f.applyTopology(token);
    assert.equal(result.status, 409);
    assert.equal(result.body.error.code, 'REBUILD_PREVIEW_CHANGED');
    assert.deepEqual(f.effects, []);
    assert.equal(f.store.commits.length, 0);
    assert.equal(f.store.owner, undefined);
});

test('mounted Add refuses a neighboring chain on the same Xray before SSH',async t=>{
    const f=await fixture(t, {sharedPortal:true});
    const result=await f.preview();
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(f.contacts,[]);
    assert.deepEqual(f.effects,[]);
    assert.equal(f.store.commits.length,0);
});

test('same-byte idle reserve BRIDGE generation drift refuses the mounted confirmation',async t=>{
    const f=await fixture(t);
    const token=allowed(await f.preview());
    f.runtime.get(slot(R,'bridge')).generation++;
    const result=await f.apply(token);
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_PREVIEW_CHANGED');
    assert.deepEqual(f.effects,[]);
    assert.equal(f.store.commits.length,0);
});

test('a Setup-only reserve with no BRIDGE file gives a scoped Preview refusal', async t => {
    const f = await fixture(t, { missingReserveBridge:true });
    const result = await f.preview();
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(f.effects,[]);
    assert.equal(f.store.commits.length,0);
    assert.equal(f.store.owner,undefined);
});

test('reserve removal refuses before any write if primary fails at the portal handoff', async t => {
    const fault = {};
    const f = await fixture(t, fault);
    const add = allowed(await f.preview());
    assert.equal(allowed(await f.apply(add)), add);
    f.clear();
    const remove = allowed(await f.preview());
    f.effects.length = 0;
    fault.primaryFailsAtHandoff = true;
    const operationId = '3e6ec556-b7e8-4b59-9cd9-ced919eef5a1';
    const reply = await f.apply(remove, operationId);
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED');
    assert.equal(reply.body.error.handbackConfirmed, true);
    assert.equal(reply.body.error.reason, 'REBUILD_PATHS_UNAVAILABLE');
    assert.equal(reply.body.applyOutcome, 'not-dispatched');
    assert.deepEqual(await f.status(operationId), { status:200, body:{ operationId, status:'not-dispatched' } });
    assert.deepEqual(f.effects, ['status']);
    assert.equal(f.store.commits.length, 1);
    assert.ok(f.store.current.links.has(INGRESS));
    assert.equal(f.store.owner, undefined);
});

test('an acknowledged receiver primary-probe refusal ends Remove before any profile write', async t => {
    const fault = {};
    const f = await fixture(t, fault);
    assert.equal((await f.apply(allowed(await f.preview()))).status, 200);
    const attached = [...f.runtime].map(([key, row]) => [key, Buffer.from(row.bytes)]);
    f.clear();
    const remove = allowed(await f.preview());
    f.effects.length = 0;
    fault.primaryProbeRefused = true;
    const operationId = 'a497ec05-03da-4144-843a-8113b1dfc606';
    const reply = await f.apply(remove, operationId);
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_MAIN_CUTOVER_NOT_DISPATCHED');
    assert.equal(reply.body.error.reason, 'REBUILD_PATHS_UNAVAILABLE');
    assert.equal(reply.body.error.handbackConfirmed, true);
    assert.equal(reply.body.applyOutcome, 'not-dispatched');
    assert.deepEqual(await f.status(operationId), { status:200, body:{ operationId, status:'not-dispatched' } });
    assert.deepEqual(f.effects, ['status','receiver:primary-probe']);
    for (const [key, bytes] of attached) assert.deepEqual(f.runtime.get(key).bytes, bytes);
    assert.equal(f.store.commits.length, 1);
    assert.ok(f.store.current.links.has(INGRESS));
    assert.equal(f.store.owner, undefined);
});

test('same-byte drift after the family receiver acknowledgement retains the owner without rollback', async t => {
    const f = await fixture(t, {sameBytesDrift:G});
    const token = allowed(await f.preview());
    const reply = await f.apply(token);
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_MAIN_CUTOVER_UNRESOLVED');
    assert.deepEqual(f.effects, ['add:gateway']);
    assert.equal(f.store.commits.length, 0);
    assert.equal(f.store.owner.allowStaleUnlock, false);
});

test('a drifted read-only reserve BRIDGE still permits inverse of the confirmed gateway write', async t => {
    const f = await fixture(t, {idleBridgeDrift:true});
    const reply = await f.apply(allowed(await f.preview()));
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_MAIN_CUTOVER_UNRESOLVED');
    assert.deepEqual(f.effects, ['add:gateway', 'remove:gateway']);
    for (const [key, bytes] of f.original) assert.deepEqual(f.runtime.get(key).bytes, bytes);
    assert.equal(f.store.commits.length, 0);
    assert.equal(f.store.owner.allowStaleUnlock, false);
});

test('lost primary carrier after restart compensates the mounted removal before committing', async t => {
    const fault = {};
    const f = await fixture(t, fault);
    assert.equal((await f.apply(allowed(await f.preview()))).status, 200);
    const attached = [...f.runtime].map(([key, row]) => [key, Buffer.from(row.bytes)]);
    f.clear();
    const token = allowed(await f.preview());
    fault.carrierDown = 'dialer';
    f.effects.length = 0;
    const operationId = '1c470151-cb99-4acc-b78d-f291113911ba';
    const reply = await f.apply(token, operationId);
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.equal(reply.body.applyOutcome, 'rolled-back');
    assert.deepEqual(await f.status(operationId), {status:200, body:{operationId, status:'rolled-back'}});
    assert.deepEqual(f.effects, ['status','remove:portal','remove:reserve','remove:gateway','controller:remove',
        'carrier:listener','carrier:dialer','add:gateway','add:reserve','add:portal','controller:rollback','status']);
    for (const [key, bytes] of attached) assert.deepEqual(f.runtime.get(key).bytes, bytes);
    assert.equal(f.store.commits.length, 1);
    assert.ok(f.store.current.links.has(INGRESS));
    assert.equal(f.store.owner, undefined);
});

test('a primary carrier lost after initial readiness aborts removal and rolls back', async t => {
    const fault = {};
    const f = await fixture(t, fault);
    assert.equal((await f.apply(allowed(await f.preview()))).status, 200);
    const attached = [...f.runtime].map(([key, row]) => [key, Buffer.from(row.bytes)]);
    f.clear();
    const token = allowed(await f.preview());
    f.effects.length = 0;
    fault.carrierLateFailure = 'listener';
    const reply = await f.apply(token);
    assert.equal(reply.status, 409);
    assert.equal(reply.body.error.code, 'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.deepEqual(f.effects, ['status','remove:portal','remove:reserve','remove:gateway','controller:remove',
        'carrier:listener','carrier:dialer','carrier:listener:final','carrier:dialer:final',
        'add:gateway','add:reserve','add:portal','controller:rollback','status']);
    for (const [key, bytes] of attached) assert.deepEqual(f.runtime.get(key).bytes, bytes);
    assert.equal(f.store.commits.length, 1);
    assert.ok(f.store.current.links.has(INGRESS));
    assert.equal(f.store.owner, undefined);
});

test('independent snapshot metadata drift invalidates the mounted confirmation',async t=>{
    const f=await fixture(t);
    const token=allowed(await f.preview());
    f.store.current[COLLECTION].get(ANCHOR).testMetadata={ retained:'drifted' };
    const result=await f.apply(token);
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_PREVIEW_CHANGED');
    assert.deepEqual(f.effects,[]);
    assert.equal(f.store.commits.length,0);
    assert.equal(f.store.owner,undefined);
});

test('a sibling added on the selected portal invalidates the mounted confirmation',async t=>{
    const f=await fixture(t);
    const token=allowed(await f.preview());
    f.contacts.length=0;
    f.store.current.links.get(SIBLING).portalNode=P;
    assert.equal((await f.apply(token)).status,409);
    assert.ok(f.contacts.every(key=>[P,R,G].includes(key)));
    assert.deepEqual(f.effects,[]);
    assert.equal(f.store.commits.length,0);
});

test('certified reserve refusal restores only the independently confirmed gateway prefix',async t=>{
    const f=await fixture(t,{refuse:R});
    const token=allowed(await f.preview());
    const result=await f.apply(token);
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.deepEqual(f.effects,['add:gateway','remove:gateway']);
    assert.equal(f.store.commits.length,0);
    assert.equal(f.store.owner,undefined);
    assert.deepEqual(f.runtime.get(slot(G,'bridge')).bytes,f.original.get(slot(G,'bridge')));
});

test('failed controller status restores the exact profile prefix and the independently confirmed controller',async t=>{
    const f=await fixture(t,{status:true});
    const token=allowed(await f.preview());
    const result=await f.apply(token);
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.deepEqual(f.effects,['add:gateway','add:reserve','add:portal','controller:install','status',
        'remove:portal','remove:reserve','remove:gateway','controller:rollback']);
    assert.equal(f.store.owner,undefined);
    assert.equal(f.store.commits.length,0);
    for (const [key,original] of f.original) assert.deepEqual(f.runtime.get(key).bytes,original);
});

test('lost majority commit acknowledgement retains the non-stale lock and never inverts',async t=>{
    const f=await fixture(t,{commit:true});
    const token=allowed(await f.preview());
    const result=await f.apply(token);
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_UNRESOLVED');
    assert.equal(result.body.error.outcome,'unknown');
    assert.equal(result.body.error.retryAllowed,false);
    assert.equal(f.store.owner.allowStaleUnlock,false);
    assert.equal(f.store.commits.length,1);
    assert.deepEqual(f.effects,['add:gateway','add:reserve','add:portal','controller:install','status']);
});
