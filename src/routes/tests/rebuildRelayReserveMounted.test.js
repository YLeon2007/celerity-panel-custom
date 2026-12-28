'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const test = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const { createHash, randomUUID } = require('node:crypto');
const { persistence } = require('../../services/tests/helpers/rebuildOperationFixture');
const { Resolver } = require('node:dns/promises');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { runInNewContext, runInContext, createContext } = require('node:vm');
const { mongo: { BSON } } = require('mongoose');
const ejs = require('ejs');
const express = require('express');
const auth = require('../../middleware/auth');
const { t: translate } = require('../../middleware/i18n');
const { routerForRebuild } = require('../cascadeRebuild');
const { panelAdminFixture } = require('../../services/tests/helpers/panelAdminFixture');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const { dbModel, copy } = require('../../services/tests/helpers/scopedBusinessModel');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { prepareLinks } = require('../../services/rebuildLinkKeys');
const { appliedLink } = require('../../services/rebuildAppliedLink');
const { createAppliedLinkScopeSnapshot, COLLECTION } = require('../../services/rebuildShortLinkScope');
const { CONTROLLER_RELEASE } = require('../../services/rebuildPathController');
const { pathGroupFor } = require('../../services/rebuildPathGroup');
const { groupReceipt } = require('../../services/rebuildPathCutover');
const { createIpv6PairProof } = require('../../services/rebuildIpv6Wire');
const { nodeLockVerifier } = require('../../services/rebuildLocks');
const stockTransport = require('../../services/rebuildTransport');
test.after(() => require('../../services/sshPoolService').closeAll());
const id = n => n.toString(16).padStart(24, '0');
const [P, M, R, G, S, T, Q] = [1,2,3,4,5,6,7].map(id);
const [INGRESS, EGRESS, ANCHOR, EXIT, SIBLING, SIBLING_EXIT] = [0x9ab,0x9ac,0x9ad,0x9ae,0x9af,0x9b0].map(id);
const marker = { nodeId:R, inboundLinkId:INGRESS, outboundLinkId:EGRESS };
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const slot = (nodeId, profile) => `${nodeId}:${profile}`;
const plainCopy = value => BSON.deserialize(BSON.serialize(value));
const root = resolve(__dirname, '../../..');
const env = { NODE_ENV:'production', C3_REBUILD_ENABLED:'true', C3_REBUILD_RELAY_RESERVE:'1', ENCRYPTION_KEY:'x'.repeat(32) };

async function fixture(t, fault = {}) {
    const { dualPrimary = false, sharedPortal = dualPrimary, anchorFamily = 4, primarySecurity = 'none' } = fault;
    const fixtureEnv = { ...env };
    const nodes = [P,M,R,G,S,T,Q].map((_id,i)=>({ _id, name:`Fixture ${i}`, type:'xray', active:true,
        ip:`192.0.2.${i+1}`, port:24000+i, machineId:String(i+1).repeat(32), sshHostKeySha256:'a'.repeat(64),
        ...(dualPrimary && { ipv6:`2001:db8::${i+1}` }),
        ...(_id === S && fault.siblingFlag && { flag: fault.siblingFlag }),
        cascadeRole:['portal','relay','relay','bridge','relay','bridge','portal'][i],
        xray:{ inboundTag:`client-${i}`, transport:'tcp', security:'none', apiPort:23000+i } }));
    if (fault.reserveGrant || fault.grantMismatch) {
        const reserve = nodes.find(row => row._id === R);
        reserve.ssh = { port:22, username:'root' };
        const binding = { nodeId:R, host:reserve.ip, port:22, username:reserve.ssh.username,
            machineId:fault.grantMismatch ? 'f'.repeat(32) : reserve.machineId, sshHostKeySha256:reserve.sshHostKeySha256 };
        fixtureEnv.C3_REBUILD_L2TP_INSTALL_ENABLED = 'true';
        fixtureEnv.C3_REBUILD_L2TP_RELAYS_JSON = JSON.stringify([binding]);
    }
    const edge = (_id,portalNode,bridgeNode,priority,extra) => ({ _id, portalNode, bridgeNode, priority, active:true,
        status:'deployed', mode:'reverse', tunnelProtocol:'vless', tunnelTransport:'tcp', tunnelSecurity:'none',
        tunnelEncryption:'vless-enc', tunnelPort:13000+parseInt(_id,16), tunnelUuid:`00000000-0000-4000-8000-${_id.slice(-12)}`, ...extra });
    const base = [edge(ANCHOR,P,M,10,dualPrimary ? { ipVersion:anchorFamily } : {}),
        edge(EXIT,M,G,100,dualPrimary ? { ipVersion:6, dualStack:true, returnDelaySec:17 } : {}),
        edge(SIBLING,sharedPortal ? P : Q,S,100,{ geoRouting:{enabled:true,domains:['domain:sibling.invalid']} }),
        edge(SIBLING_EXIT,S,T,100)];
    for (const row of base.slice(0, 2)) {
        row.tunnelSecurity = primarySecurity;
        if (primarySecurity === 'tls') row.rebuildTlsServerName = 'panel.example.test';
        if (primarySecurity === 'reality') Object.assign(row, {
            realityDest: '127.0.0.1:9443', realitySni: ['cover.example.test'],
            realityPrivateKey: 'A'.repeat(43), realityPublicKey: 'B'.repeat(43),
            realityShortIds: ['aabbccddeeff1122'],
        });
    }
    const dialerVersions = primarySecurity === 'reality' ? new Map([P,M,G].map(id => [id, '26.5.9'])) : undefined;
    if (fault.legacyCoreVersions) {
        base[0].priority = 100;
        base[2].priority = 50;
        nodes[0].rebuildExtraInboundRelayExitPins = [ANCHOR, EXIT];
        delete base[2].geoRouting;
        for (const row of base.slice(2)) {
            row.tunnelSecurity = 'reality';
            for (const field of ['realityDest','realitySni','realityPrivateKey','realityPublicKey','realityShortIds']) row[field] = base[0][field];
        }
        for (const [nodeId, version] of fault.legacyCoreVersions) dialerVersions.set(nodeId, version);
        if (fault.siblingFingerprint) base[2].realityFingerprint = fault.siblingFingerprint;
    }
    const panelTls = primarySecurity === 'tls' ? {
        domain: 'panel.example.test', serverName: 'panel.example.test',
        certificate: ['fixture-cert'], key: ['fixture-key'],
    } : undefined;
    if (dualPrimary) {
        base[1].pathGroup = pathGroupFor(base[1]);
        nodes[0].xray.extraInbounds = [{ port:8443, inboundTag:'pinned-gateway', security:'none', relayExitNodeId:G }];
    }
    const owned = [edge(INGRESS,P,R,200,dualPrimary ? { ipVersion:anchorFamily } : {}),
        edge(EGRESS,R,G,100,dualPrimary ? { ipVersion:6 } : {})]
        .map(row=>({...row,status:'pending',rebuildApplied:null,rebuildRelayReserveFor:ANCHOR}));
    const state = { node:S, status:'installed', desiredState:'installed', routingMode:'follow-relay', routingVersion:1,
        tproxyPort:39000, secretRevision:1, routeGroup:null, activePathKey:null };
    const hasInstalledSibling = !dualPrimary || Boolean(fault.installedSibling);
    const store = dbModel(nodes, [...base,...owned], fault.commit ? 'commit' : undefined);
    const { db } = store.Link;
    db.transaction = async (fn, options) => {
        const session = store.session;
        session.startTransaction(options);
        try {
            const result = await fn(session);
            assert.ok(fault.autoStock, 'a reserve prerequisite refusal must not commit');
            const { ok } = await db.getClient().db('admin').command({ commitTransaction:1,
                writeConcern:{w:'majority',wtimeout:5000} }, { session });
            assert.equal(ok,1);
            session.transaction.transition('TRANSACTION_COMMITTED');
            return result;
        } finally {
            if (session.inTransaction()) await session.abortTransaction();
            await session.endSession();
        }
    };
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
    const CascadeLink = require('../../models/cascadeLinkModel');
    const Link = Object.assign(function FixtureLink(row) { return new CascadeLink(row); }, store.Link, {
        find: f=>query(tx=>table('links',f,tx)),
        async insertMany(docs, { session }) {
            assert.equal(session, store.session);
            const insertedIds = {};
            for (const [index, doc] of docs.entries()) {
                await doc.validate();
                session.rows.links.set(String(doc._id), copy(doc.toObject({ transform:false })));
                insertedIds[index] = doc._id;
            }
            return { acknowledged:true, insertedCount:docs.length, insertedIds };
        },
        async updateOne(filter, delta, options) { return store.Link.collection.updateOne(filter,delta,options); },
    });
    const NodeModel = require('../../models/hyNodeModel');
    const Node = { ...store.Node, find: f=>query(tx=>{
        // Exercise the production query caster before matching the fixture rows.
        NodeModel.find(f).cast(NodeModel);
        return table('nodes',f,tx);
    }), findOne: f=>query(tx=>table('nodes',f,tx)[0]) };
    const State = { db, find: f=>query(()=>[
        ...(hasInstalledSibling ? [state] : []),
        ...(fault.reserveState === 'absent' ? [{node:R,status:'not_installed',desiredState:'absent'}]
            : fault.reserveState || fault.reserveDirectState ? [{...state,node:R,...fault.reserveDirectState}] : []),
        ...(fault.accountMap ? [{...state,node:M,rebuildAppliedAccountMap:[{ipAddress:'192.0.2.120',port:32120}]}] : []),
    ].filter(row=>matches(row,f)).map(plainCopy)) };
    const snapshotStore = db.collection(COLLECTION);
    const findSnapshot = snapshotStore.findOne.bind(snapshotStore);
    snapshotStore.findOne = async (filter, options) => {
        assert.ok(options.session === store.session || options.readPreference === 'primary' && options.readConcern.level === 'majority');
        if (fault.snapshotDBFailure) throw Error('private database connection details');
        await fault.beforeSnapshotRead?.(filter, options);
        return findSnapshot(filter, options);
    };
    const insert = snapshotStore.insertOne.bind(snapshotStore);
    snapshotStore.insertOne = async (row,opts) => ({...await insert(row,opts),insertedId:row._id});
    const replace = snapshotStore.replaceOne.bind(snapshotStore);
    snapshotStore.replaceOne = async (...args) => ({...await replace(...args),modifiedCount:1});
    const businessWrites = [];
    if (dualPrimary) for (const collection of [Link.collection, Node.collection, snapshotStore]) {
        for (const method of ['insertOne','replaceOne','updateMany','deleteMany']) {
            const mutate = collection[method];
            t.mock.method(collection, method, function (...args) {
                businessWrites.push([collection.name,method]);
                return mutate.apply(this,args);
            });
        }
    }
    const getSnapshot = key => key === undefined ? [...store.current[COLLECTION].values()].map(plainCopy)[0]
        : plainCopy(store.current[COLLECTION].get(key));
    const clear = () => { store.current.links.get(ANCHOR).rebuildRelayReserve=null; };
    const scoped = sharedPortal ? new Set([P,M,G,S,T]) : new Set([P,M,G]);
    const snapshotNodes = nodes.filter(row=>scoped.has(row._id));
    const controlCards = fault.autoStock ? snapshotNodes : fault.installedSibling
        ? nodes.filter(row=>scoped.has(row._id) || fault.siblingKnowsReserve && row._id===R) : nodes;
    const composition = { nodes, links:await prepareLinks(Link,base,{env,privateInventory:true}),
        followRelayStates:hasInstalledSibling?[state]:[], controlPlaneAddresses:controlCards.map(row=>row.ip), dialerVersions, panelTls };
    const profiles = composeRebuildProfiles(composition);
    const runtime = new Map(profiles.map(row=>[slot(row.nodeId,row.profile),{bytes:Buffer.from(JSON.stringify(row.config)),generation:1}]));
    let installBaseMainSha256;
    if (fault.installedSibling === 'direct') {
        const siblingMain = runtime.get(slot(S,'main'));
        siblingMain.bytes = Buffer.concat([siblingMain.bytes,Buffer.from('\n')]);
        const baseMain = composeRebuildProfiles({...composition,followRelayStates:[]})
            .find(row=>row.nodeId===S && row.profile==='main');
        installBaseMainSha256 = sha(JSON.stringify(baseMain.config));
    }
    const rawPin = (node,profile) => sha(runtime.get(slot(node,profile)).bytes);
    const settled = base.map(row=>({...row,rebuildApplied:appliedLink(row),
        rebuildAppliedMainSha256:row.portalNode===S && installBaseMainSha256 || rawPin(row.portalNode,'main'),
        rebuildApplyEpoch:'e'.repeat(32), ...(row.pathGroup && { rebuildAppliedPathGroup:groupReceipt(row) })}));
    for(const row of settled) store.current.links.set(row._id, copy(row));
    const snapshotLinks = settled.filter(row=>scoped.has(row.portalNode) && scoped.has(row.bridgeNode));
    const snapshotProfiles = profiles.filter(row=>scoped.has(row.nodeId));
    store.current[COLLECTION].set(ANCHOR,copy({ ...createAppliedLinkScopeSnapshot({ nodes:snapshotNodes, links:snapshotLinks,
        observed:snapshotProfiles.map(({nodeId,profile})=>({nodeId,profile,sha256:rawPin(nodeId,profile)})),
        composition:{...composition,nodes:snapshotNodes,links:composition.links.filter(row=>scoped.has(row.portalNode) && scoped.has(row.bridgeNode)),
            followRelayStates:sharedPortal && hasInstalledSibling?[state]:[]},candidates:snapshotProfiles }), testMetadata:{ retained:'yes' } }));
    store.current.links.get(ANCHOR).rebuildRelayReserve=marker;
    const original = new Map([...runtime].map(([key,row])=>[key,Buffer.from(row.bytes)]));
    const sibling = [SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(store.current.links.get(key)));
    const contacts = [], effects = [], dispatches = [], probes = [], publications = [];
    const readers = new WeakMap();
    const proveIpv6Pair = createIpv6PairProof(readers);
    const pendingProbes = new Map();
    const active = new Set();
    const bootId = '11111111-1111-1111-1111-111111111111';
    let controller = { bootId, config:null, generation:null, running:false, enabled:false, release:null };
    let statusReads = 0;
    let nextGeneration = 50;
    const generation = n => ['1','2',String(n)];
    const loadingStock = () => Boolean(fault.autoStock);
    const assertOwner = () => {
        assert.ok(store.owner);
        for (const id of [P,M,G,...(loadingStock() ? [] : [R]),...(sharedPortal?[S,T]:[])]) assert.ok(nodeLockVerifier(id)());
    };
    function transport(node, _identity, verifyCard) {
        const key = node._id;
        assert.ok((loadingStock() ? [P,M,R,G,S,T] : [P,R,G]).includes(key), `unexpected SSH ${key}`);
        contacts.push(key);
        const connected = {
            async attest(){assertOwner();await verifyCard();},
            async close(){},
            async verifyMainConnection(){await verifyCard();return true;},
            async read(profile) { assertOwner(); return JSON.parse(runtime.get(slot(key,profile)).bytes); },
            async requireSupportedCore() { return (await connected.requireSupportedCoreIdentity()).version; },
            async requireSupportedCoreIdentity(){
                assertOwner();
                if (key===P && store.session.active) {
                    if (fault.portalBuildDigestAtSettlement) fault.portalBuildDigest = fault.portalBuildDigestAtSettlement;
                    if (fault.primaryDropsOnCoreCheck) fault.carrierLateFailure = 'listener';
                }
                return { version: (key===P ? fault.portalVersion : undefined) ?? fault.legacyCoreVersions?.get(key) ?? '26.5.9',
                    buildDigest: (key===P ? fault.portalBuildDigest : undefined) ?? 'b'.repeat(64) };
            },
            async checkReservePrimaryCarrier({waitForReady = true, ...operand}) {
                assertOwner();
                assert.ok([P,G].includes(key));
                const registration = operand.direction === 'registration';
                const sibling = registration && operand.reverseTag === `rebuild-rp-egress-${SIBLING.slice(-8)}`;
                if (registration) assert.ok(dualPrimary && sharedPortal && key === P);
                const [profile, direction, linkId] = key === P ? ['main',registration?'registration':'listener',sibling?SIBLING:ANCHOR] : ['bridge','dialer',EXIT];
                const health = JSON.parse(runtime.get(slot(key,profile)).bytes).inbounds.find(row =>
                    row.tag === `rebuild-path-probe-${ANCHOR}-primary`);
                assert.deepEqual(operand, { profile, direction, ...(key === G ? {peer:'192.0.2.2', ...(dualPrimary && { alternatePeer:'2001:db8::2' }) } :
                    {apiPort:23000, reverseTag:`rebuild-rp-egress-${linkId.slice(-8)}`, ...(!registration && { healthPort:health.port })}), port: 13000+parseInt(linkId,16),
                    generation: generation(runtime.get(slot(key,profile)).generation).join(':') });
                effects.push(`carrier:${direction}${registration && !sibling ? ':primary' : ''}${waitForReady ? '' : ':final'}`);
                if (direction === 'listener' && fault.coldPrimaryDown) return false;
                if (registration && !sibling && fault.restoredPrimaryDown) return false;
                return fault.carrierDown !== direction && (waitForReady || fault.carrierLateFailure !== direction);
            },
            async observeMain(command){
                assertOwner();
                if (command.endsWith(' -- xray-bridge.service')) {
                    assert.equal(key,R);
                    return {code:0, stderr:'', stdout:'Id=xray-bridge.service\nLoadState=not-found\n'
                        +`ActiveState=${fault.activeBridge?'active':'inactive'}\nSubState=dead\nMainPID=0\nJob=\nFragmentPath=\nDropInPaths=\n`};
                }
                await fault.onPinRead?.(key);
                const selected = [...command.matchAll(/\/usr\/local\/etc\/xray(-bridge)?\/config\.json/g)].map(value=>value[1]?'bridge':'main');
                assert.ok(selected.length);
                if (key === (fault.pinReadNode ?? R) && fault.pinReadFailure) {
                    return { code:70, stdout:`STEP:${fault.pinReadFailure}\n`, stderr:fault.pinReadStderr ?? '' };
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
            async inspectFamilyProfile({profile,before,generation:stamp,scope,onRefusal}){
                const row=runtime.get(slot(key,profile));
                assert.deepEqual(before,row.bytes);assert.equal(stamp,generation(row.generation).join(':'));
                if (dualPrimary && key === P) {
                    assert.equal(Boolean(scope?.hotPortal) !== Boolean(scope?.restartPortal),true);
                    if (fault.portalMode === 'unknown') {
                        onRefusal('STEP:hot-portal-core');
                        return false;
                    }
                    if (scope.hotPortal && fault.portalMode === 'restart') return 'restart-portal';
                    if (scope.restartPortal && fault.portalMode !== 'restart') return false;
                } else assert.equal(scope,undefined);
                if(row.generation>1) active.add(slot(key,profile));
                return true;
            },
            async replaceFamilyProfile({profile,before,after,generation:stamp,verify,onDispatch,scope,beforeDispatch}){
                dispatches.push(slot(key,profile));
                assert.equal((await verify()),true);assert.equal(store.owner.allowStaleUnlock,false);
                const selected=slot(key,profile), row=runtime.get(selected);
                assert.deepEqual(before,row.bytes);assert.equal(stamp,generation(row.generation).join(':'));
                assert.deepEqual(scope,{kind:'relay-reserve',role:key===P?'portal':key===R?'reserve':'gateway',direction:scope.direction,
                    anchorLinkId:ANCHOR,primaryExitLinkId:EXIT,reserveIngressLinkId:INGRESS,reserveExitLinkId:EGRESS,
                    ...(dualPrimary && { primaryDual:true }), ...(dualPrimary && key === P &&
                        (fault.portalMode === 'restart' ? { restartPortal:true } : { hotPortal:true }))});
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
                    dispatches.push('controller');
                    assert.deepEqual(await inspect(),plan.before);
                    for (const [nodeId,profile] of [[P,'main'],[R,'main'],[G,'bridge']]) assert.ok(active.has(slot(nodeId,profile)));
                    onDispatch();
                    effects.push(`controller:${plan.action}`);
                    const before=controller;
                    controller={bootId,config:plan.config,generation:(++nextGeneration).toString(16).padStart(32,'0'),
                        running:!!plan.config,enabled:!!plan.config,release:plan.config?CONTROLLER_RELEASE:null};
                    return {action:plan.action,before,after:controller};
                }, async rollback(receipt){
                    dispatches.push('controller:rollback');
                    assert.deepEqual(await inspect(),receipt.after);onDispatch();effects.push('controller:rollback');
                    controller={...receipt.before,generation:(++nextGeneration).toString(16).padStart(32,'0')};return controller;
                }, async status(groupId){
                    assert.equal(groupId,ANCHOR);
                    for (const [nodeId,profile] of [[P,'main'],[R,'main'],[G,'bridge']]) assert.ok(active.has(slot(nodeId,profile)));
                    effects.push('status'); if(fault.status) throw Error('status unavailable');
                    const {paths} = controller.config.groups.find(group=>group.groupId===groupId);
                    const primaryFamily = paths.find(path=>path.pathId==='primary').family;
                    const reserveFamily = paths.find(path=>path.pathId==='reserve').family;
                    statusReads += 1;
                    const reserveActive = fault.primaryDown || fault.reserveAtSettlement && statusReads > 1;
                    return {controller:'running',observedAt:new Date().toISOString(),activeFamily:reserveActive ? reserveFamily : primaryFamily,
                        activePathId:reserveActive?'reserve':'primary',
                        paths:[{pathId:'primary',family:primaryFamily,ok:!fault.primaryDown},{pathId:'reserve',family:reserveFamily,ok:true}]};
                }};
            },
        };
        // Exercise the stock challenge and TCP classification without a socket or host command.
        readers.set(connected, async (verify, run) => {
            await verify();
            return run(async (_command, { stdin, observeStderr }) => {
                assertOwner();
                const [action, address, port, ...challenge] = JSON.parse(stdin);
                const pair = owned.find(row => row.tunnelPort === port);
                assert.equal(pair?.ipVersion, 6, 'only owned IPv6 pairs may use the probe');
                assert.equal(address, nodes.find(row => row._id === pair.portalNode).ipv6);
                probes.push({ action, nodeId:key, linkId:pair._id, address, port });
                if (action === 'listen') {
                    assert.equal(key, pair.portalNode);
                    assert.equal(challenge.length, 2);
                    assert.ok(challenge.every(value => /^[a-f0-9]{64}$/.test(value)));
                    assert.equal(pendingProbes.has(port), false);
                    const terminal = new Promise(resolve => pendingProbes.set(port, { challenge, resolve }));
                    observeStderr(Buffer.from('LISTENING\n'));
                    return terminal;
                }
                const pending = pendingProbes.get(port);
                assert.ok(pending);
                pendingProbes.delete(port);
                const denied = fault.tcpDenied === pair._id;
                pending.resolve({ code:denied?73:0, stdout:denied?'':'OK\n', stderr:'LISTENING\n' });
                assert.equal(action, 'dial');
                assert.equal(key, pair.bridgeNode);
                assert.deepEqual(challenge, pending.challenge);
                return { code:denied?72:0, stdout:denied?'':'OK\n', stderr:'' };
            });
        });
        return connected;
    }
    const load=Module._load;
    t.mock.method(Module,'_load',function(name,parent,main){
        if(parent?.filename.endsWith('/rebuildService.js')) {
            if(name==='./rebuildTransport') return {...stockTransport,createMainApplyTransport:transport,
                createTransport(){assert.fail('ordinary fallback opened a transport');}};
            if(name==='./cascadeService') return {_invalidateTopologyCache(){publications.push('topology');}};
            if(name==='./rebuildRelayAccountInventory') return {...load.call(this,name,parent,main),async hasStoredAccountExit(){return fault.accountExit === true;}};
        }
        return load.call(this,name,parent,main);
    });
    const serviceFile=require.resolve('../../services/rebuildService');
    const cached=require.cache[serviceFile];
    delete require.cache[serviceFile];
    const {createRebuildService}=require(serviceFile);
    if(cached) require.cache[serviceFile]=cached; else delete require.cache[serviceFile];
    t.mock.method(require('../../services/configGenerator'), 'buildPanelInlineCertificate', () => panelTls ?? null);
    const service=createRebuildService({Link,Node,State,env:fixtureEnv,locks:store.locks,proveIpv6Pair,assertNoRelayAccountIntent:async()=>{},
        sync:{async _getUsersForNode(){return [];}}, L2tpUser:{db}, cache:{async invalidateAllSubscriptions(){publications.push('subscriptions');}}});
    const journal = persistence();
    const app=express();
    // Mount the entrypoint's actual response sanitizer without starting its services.
    const sanitizer = readFileSync(resolve(root, 'index.js'), 'utf8')
        .split('// Sanitize error details from 500 responses in production\n')[1]?.split('\n\n')[0];
    assert.ok(sanitizer?.startsWith('app.use('));
    runInNewContext(sanitizer, { app, process:{ env:{ NODE_ENV:'production' } } });
    const admin = panelAdminFixture('fixture');
    const { startPanelOperation: admitPanel } = require('../../services/panelAdminAdmission').createAdminAdmission({ readAdmin: admin.readAdmin });
    app.use('/api/cascade',auth,routerForRebuild({env:fixtureEnv,service,Link,Node,State,operations:journal.operations,operationSessionSecret:'fixture-only',admitPanel}));
    const session = { ...admin.session };
    const headers={'x-csrf-token':issuePanelCsrfToken({session}),origin:'http://panel.fixture.invalid',
        'content-type':'application/json','content-length':'1'};
    const send=async(path,body,operationId,{session:requestSession=session,sessionID='reserve-fixture-session',headers:extraHeaders,
        method = body === undefined ? 'GET' : 'POST'}={})=>{
        const requestHeaders = {...headers, ...(operationId && {'x-rebuild-operation-id':operationId}), ...extraHeaders};
        const response=await request(app,`/api/cascade${path}`,{method,headers:requestHeaders,session:requestSession,sessionID,body});
        return {status:response.status, body:response.headers['content-type']?.includes('application/json')
            ? JSON.parse(response.body) : response.body};
    };
    const preview=(linkId=ANCHOR,options)=>send('/rebuild/preview',{linkId},undefined,options);
    const apply=(expectedPreview, operationId)=>send(`/links/${ANCHOR}/deploy`,{expectedPreview},operationId);
    const applyTopology=(expectedPreview, operationId)=>send('/topology/deploy',{linkId:ANCHOR,expectedPreview},operationId);
    const status=(operationId,options)=>send(`/rebuild/operations/${operationId}`,undefined,undefined,options);
    return {preview,apply,applyTopology,status,send,csrfToken:headers['x-csrf-token'],clear,effects,contacts,store,getSnapshot,runtime,original,sibling,dispatches,
        probes,publications,businessWrites,pendingProbes,journal,readController:()=>plainCopy(controller)};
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

const fixedIpv6Probe = (linkId, listener, dialer, address) => ['listen', 'dial'].map((action, index) => ({
    action, nodeId:index === 0 ? listener : dialer, linkId, address, port:13000+parseInt(linkId,16),
}));
const reserveEstate = f => ({
    links:[...f.store.current.links.values()].map(row=>BSON.serialize(row)),
    nodes:[...f.store.current.nodes.values()].map(row=>BSON.serialize(row)),
    snapshots:[...f.store.current[COLLECTION].values()].map(row=>BSON.serialize(row)),
    profiles:structuredClone(f.runtime), controller:f.readController(),
});

const reserveDraftRequest = (f, options) => f.send(`/rebuild/relay-reserve/${ANCHOR}`, { nodeId:R }, undefined,
    { ...options, method:'PUT' });
const reserveDraftList = (f, options) => f.send(`/rebuild/relay-reserve/${M}`, undefined, undefined, options);
const observation = { intent:'reserve-add-observation', linkId:ANCHOR, reserveNodeId:R };
const boundAdd = { ...observation, intent:'reserve-add-preview' };
test('fresh reserve Add Preview proves the selected draft and cannot select another action', async t => {
    const f = await fixture(t);
    const before = reserveEstate(f);
    const preview = await f.send('/rebuild/preview', boundAdd);
    const expectedPreview = allowed(preview);
    assert.equal(preview.body.reserveAddNodeId, R);
    const wrong = await f.send('/rebuild/preview', {...boundAdd,reserveNodeId:M});
    assert.equal(wrong.status,409);
    assert.equal(wrong.body.error?.code,'REBUILD_PREVIEW_CHANGED');
    const writer = await f.send('/topology/deploy', {...boundAdd,expectedPreview},randomUUID());
    assert.equal(writer.status,400);
    assert.equal(writer.body.error?.code,'REBUILD_INVALID_REQUEST');
    assert.deepEqual(reserveEstate(f),before);
    detachDraft(f);
    const detached = reserveEstate(f);
    const absent = await f.send('/rebuild/preview', boundAdd);
    assert.equal(absent.status,409);
    assert.equal(absent.body.error?.code,'REBUILD_PREVIEW_CHANGED');
    assert.deepEqual(reserveEstate(f),detached);
    assert.deepEqual([f.dispatches,f.publications,f.store.commits],[[],[],[]]);
});
function detachDraft(f) {
    const rows = f.store.current.links;
    const saved = [rows.get(INGRESS), rows.get(EGRESS)];
    rows.delete(INGRESS);
    rows.delete(EGRESS);
    delete rows.get(ANCHOR).rebuildRelayReserve;
    return () => {
        for (const row of saved) rows.set(row._id, row);
        rows.get(ANCHOR).rebuildRelayReserve = marker;
    };
}

for (const [name, missing, hasSnapshot] of [
    ['missing BRIDGE without a snapshot', true, false],
    ['missing BRIDGE with a snapshot', true, true],
    ['prepared BRIDGE without a snapshot', false, false],
]) test(`reserve preparation observation is read-only: ${name}`, async t => {
    const fault = {autoStock:true, ...(missing && {pinReadFailure:'profile-pins-bridge-missing'})};
    const f = await fixture(t, fault);
    detachDraft(f);
    if (!hasSnapshot) f.store.current[COLLECTION].clear();
    const before = reserveEstate(f);
    const result = await f.send('/rebuild/preview', observation);
    if (missing) {
        assert.equal(result.status,409);
        assert.equal(result.body.error?.code,'REBUILD_RELAY_RESERVE_BRIDGE_MISSING');
        assert.deepEqual(Object.keys(result.body),['error']);
    } else {
        assert.deepEqual(result,{status:200,body:{allowed:true,reserveNodeId:R}});
    }
    assert.ok(f.contacts.includes(R));
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
    assert.equal(f.store.owner,undefined);
});

test('reserve observation cannot reuse a saved selection or become an Apply', async t => {
    const f = await fixture(t);
    const before = reserveEstate(f);
    const ignored = await f.send('/rebuild/preview', observation);
    assert.equal(ignored.status,409);
    assert.notEqual(ignored.body.error?.code,'REBUILD_RELAY_RESERVE_BRIDGE_MISSING');
    assert.deepEqual(f.contacts,[]);
    const expectedPreview = allowed(await f.preview());
    const result = await f.send('/topology/deploy', {...observation,expectedPreview},randomUUID());
    assert.equal(result.status,400);
    assert.equal(result.body.error?.code,'REBUILD_INVALID_REQUEST');
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
});

test('reserve preparation observation refuses a non-stock or active existing BRIDGE', async t => {
    for (const activeBridge of [false,true]) await t.test(activeBridge?'active':'non-stock', async t => {
        const f = await fixture(t,{autoStock:true,activeBridge});
        detachDraft(f);
        if (!activeBridge) f.runtime.get(slot(R,'bridge')).bytes = Buffer.from('{}');
        const before = reserveEstate(f);
        const observed = await f.send('/rebuild/preview',observation);
        assert.equal(observed.status,409);
        assert.equal(observed.body.error?.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        assert.deepEqual(reserveEstate(f),before);
        assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
    });
});

const busyReserve = 'R2 не свободен: его нельзя использовать как резерв для этой цепочки.';
const grantCode = 'REBUILD_RELAY_RESERVE_L2TP_GRANT_PRESENT';
const grantedReserve = {
    en: 'An L2TP grant on a participating node blocks this reserve preview. A grant is allowed only on R2 with a supported L2TP DIRECT/follow-relay installation.',
    ru: 'Предпросмотр резерва заблокирован разрешением L2TP на одном из задействованных узлов. Разрешение допустимо только на R2 с поддерживаемой установкой L2TP DIRECT/follow-relay.',
    'zh-CN': '参与节点上的 L2TP 授权阻止了此次备用中继预览。只有采用受支持的 L2TP DIRECT/follow-relay 安装方式的 R2 才可持有此授权。',
};

test('new reserve flow explains the refusal for an existing L2TP state or own chain', async t => {
    for (const reason of ['L2TP state', 'own chain', 'saved selector with L2TP state', 'leftover state row without BRIDGE']) await t.test(reason, async t => {
        const saved = reason.startsWith('saved');
        const leftover = reason.startsWith('leftover');
        const f = await fixture(t, { autoStock:!saved, reserveState:leftover ? 'absent' : reason !== 'own chain', pinReadFailure:'profile-pins-bridge-missing' });
        if (!saved) detachDraft(f);
        if (reason === 'own chain') {
            const link = f.store.current.links.get(SIBLING_EXIT);
            f.store.current.links.set(SIBLING_EXIT, { ...link, portalNode:R });
        }
        const before = reserveEstate(f);
        const reply = await f.send('/rebuild/preview', saved ? boundAdd : observation, undefined, { headers:{'accept-language':'ru'} });
        assert.deepEqual(reply, { status:409, body:{ error:{ code:'REBUILD_RELAY_RESERVE_R2_NOT_IDLE', message:busyReserve } } });
        assert.deepEqual(reserveEstate(f),before);
        assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
        if (!leftover) assert.deepEqual(f.contacts,[]);
        assert.equal(f.store.owner,undefined);
    });
});

test('busy DIRECT reserve rejects IPv6 before any stock capture or host access', async t => {
    const f = await fixture(t, { autoStock:true, dualPrimary:true, sharedPortal:false, anchorFamily:6,
        reserveDirectState:{ installedAt:new Date('2026-01-01T00:00:00.000Z'), backupId:'b'.repeat(32),
            rebuildMachineId:'3'.repeat(32), rebuildInstallToken:'00000000-0000-4000-8000-000000000001' } });
    const restoreDraft = detachDraft(f);
    const row = f.store.current.links.get(SIBLING_EXIT);
    f.store.current.links.set(SIBLING_EXIT, { ...row, portalNode:R });
    const code = 'REBUILD_RELAY_RESERVE_BUSY_IPV4_ONLY';
    for (const [lang,message] of [
        ['ru','Для R2 с L2TP резервная связь пока только по IPv4; выберите IPv4 в мастере'],
        ['en','Reserve links for R2 with L2TP currently support IPv4 only. Select IPv4 in the wizard.'],
        ['zh-CN','使用 L2TP 的 R2 暂仅支持 IPv4 备用链路，请在向导中选择 IPv4。'],
    ]) {
        const options = { headers:{ 'accept-language':lang } };
        const before = reserveEstate(f);
        for (const result of [await f.send('/rebuild/preview',observation,undefined,options), await reserveDraftRequest(f,options)]) {
            assert.deepEqual(result, { status:409, body:{ error:{ code, message } } });
        }
        assert.deepEqual(reserveEstate(f),before);
    }
    restoreDraft();
    const before = reserveEstate(f);
    const result = await f.send('/rebuild/preview',boundAdd,undefined,{ headers:{ 'accept-language':'ru' } });
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,code);
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.contacts,f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[],[]]);
});

test('reserve preparation observation refuses a grant and a link added during its pin read', async t => {
    for (const grant of [true,false]) await t.test(grant ? 'grant' : 'link drift', async t => {
        const fault = {autoStock:true, reserveGrant:grant, pinReadFailure:'profile-pins-bridge-missing'};
        const f = await fixture(t, fault);
        const restoreDraft = detachDraft(f);
        const before = reserveEstate(f);
        if (!grant) fault.onPinRead = node => { if (node === R) restoreDraft(); };
        const result = await f.send('/rebuild/preview', observation, undefined, {headers:{'accept-language':'ru'}});
        assert.equal(result.status,409);
        assert.equal(result.body.error?.code,grant ? grantCode : 'REBUILD_PREVIEW_CHANGED');
        if (grant) assert.equal(result.body.error.message,grantedReserve.ru);
        const after = reserveEstate(f);
        assert.deepEqual(after,{ ...before, ...(!grant && {links:after.links}) });
        assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
        assert.equal(f.store.owner,undefined);
    });
});

test('reserve diagnostic: Save and Preview identify only missing pinned stock cards in every locale', async t => {
    const f = await fixture(t);
    const restoreDraft = detachDraft(f);
    const primary = f.store.current.nodes.get(M), gateway = f.store.current.nodes.get(G);
    primary.name = 'Релей nic.ru';
    gateway.name = '📃Польша📃';
    delete primary.machineId;
    delete gateway.sshHostKeySha256;
    const locales = [['ru', /закрепите.+карточк/i], ['en', /pin.+node cards/i], ['zh-CN', /节点卡片.+固定/]];
    const check = ({status, body}, instruction) => {
        assert.equal(status,409);
        assert.deepEqual(Object.keys(body),['error']);
        assert.deepEqual(Object.keys(body.error).sort(),['code','message']);
        assert.equal(body.error.code,'REBUILD_RESERVE_IDENTITY_UNPINNED');
        assert.match(body.error.message,instruction);
        for (const node of [primary,gateway]) assert.ok(body.error.message.includes(node.name));
        assert.doesNotMatch(body.error.message, /[a-f0-9]{24,}|192\.0\.2/);
    };
    const beforeSave = reserveEstate(f);
    await t.test('Save', async () => {
        for (const [lang,instruction] of locales) check(await reserveDraftRequest(f,{headers:{'accept-language':lang}}),instruction);
        primary.machineId = '';
        gateway.sshHostKeySha256 = null;
        try { check(await reserveDraftRequest(f,{headers:{'accept-language':'ru'}}),locales[0][1]); }
        finally { delete primary.machineId; delete gateway.sshHostKeySha256; }
    });
    assert.deepEqual(reserveEstate(f),beforeSave);
    restoreDraft();
    const beforePreview = reserveEstate(f);
    await t.test('Preview', async () => {
        for (const [lang,instruction] of locales) check(await f.preview(ANCHOR,{headers:{'accept-language':lang}}),instruction);
        primary.machineId = '';
        gateway.sshHostKeySha256 = null;
        try { check(await f.preview(ANCHOR,{headers:{'accept-language':'ru'}}),locales[0][1]); }
        finally { delete primary.machineId; delete gateway.sshHostKeySha256; }
    });
    assert.deepEqual(reserveEstate(f),beforePreview);
    assert.deepEqual([f.contacts,f.dispatches,f.publications],[[],[],[]]);
});

test('reserve Add Preview captures the missing stock baseline while its pending branch stays untouched', async t => {
    for (const log of [false,true]) await t.test(log ? 'journal on' : 'journal off', async t => {
        const f = await fixture(t, {autoStock:true});
        allowed(await f.preview());
        assert.deepEqual(f.store.commits, []);
        const { testMetadata, ...snapshot } = f.getSnapshot();
        f.store.current[COLLECTION].clear();
        const other = { _id:SIBLING, version:'unrelated' };
        f.store.current[COLLECTION].set(SIBLING,copy(other));
        const before = reserveEstate(f);
        const id = randomUUID();
        const options = log ? { headers:{'x-rebuild-operation-id':id,'x-rebuild-operation-journal':'1'} } : {};
        allowed(await f.preview(ANCHOR,options));
        assert.deepEqual(f.store.current[COLLECTION].get(SIBLING),other);
        const { generation, ...captured } = f.getSnapshot(ANCHOR);
        assert.match(generation, /^[a-f0-9]{32}$/);
        assert.deepEqual(captured, snapshot);
        assert.deepEqual(reserveEstate(f), { ...before, snapshots: reserveEstate(f).snapshots });
        assert.equal(f.store.commits.length, 1);
        assert.deepEqual([f.effects,f.dispatches,f.publications],[[],[],[]]);
        assert.equal(f.store.owner, undefined);
        if (log) {
            const terminal = await waitJournal(f,id,'succeeded');
            assert.equal(terminal.kind,'preview');
            assert.equal(terminal.percent,100);
            assert.ok(terminal.events.some(row=>row.step==='applied-profile-snapshot'&&row.result==='succeeded'));
            assert.equal(f.journal.rows.size,1);
        } else assert.equal(f.journal.rows.size,0);
    });
});

test('reserve Save keeps a present stock snapshot unchanged and makes no SSH reads', async t => {
    const f = await fixture(t,{autoStock:true});
    detachDraft(f);
    const { testMetadata, ...snapshot } = f.getSnapshot();
    f.store.current[COLLECTION].set(ANCHOR,copy(snapshot));
    const {status,body} = await reserveDraftRequest(f);
    assert.equal(status,200,JSON.stringify(body));
    assert.equal(body.reserveNodeId,R);
    assert.deepEqual(f.getSnapshot(),snapshot);
    assert.equal(f.store.commits.length,1);
    assert.deepEqual([f.contacts,f.effects,f.dispatches,f.publications],[[],[],[],[]]);
});

test('reserve Save captures only exact absence and then commits the original draft, journal off and on', async t => {
    for (const log of [false,true]) await t.test(log ? 'journal on' : 'journal off', async t => {
        const f = await fixture(t,{autoStock:true});
        detachDraft(f);
        const { testMetadata, ...stock } = f.getSnapshot();
        f.store.current[COLLECTION].clear();
        const before = reserveEstate(f);
        const id = randomUUID();
        const options = log ? { headers:{ 'x-rebuild-operation-id':id, 'x-rebuild-operation-journal':'1' } } : {};
        const saved = await reserveDraftRequest(f,options);
        assert.equal(saved.status,200,JSON.stringify(saved));
        assert.equal(saved.body.reserveNodeId,R);
        assert.equal(saved.body.appliedReserveNodeId,null);
        assert.equal(f.store.commits.length,2);
        const captured = f.getSnapshot();
        const { generation, ...profiles } = captured;
        assert.match(generation, /^[a-f0-9]{32}$/);
        assert.deepEqual(profiles,stock);
        const rows = [...f.store.current.links.values()].map(plainCopy);
        const branch = rows.filter(row => String(row.rebuildRelayReserveFor) === ANCHOR);
        assert.deepEqual(branch.map(row => [String(row.portalNode),String(row.bridgeNode),row.status,row.rebuildApplied]),
            [[P,R,'pending',null],[R,G,'pending',null]]);
        assert.deepEqual(rows.filter(row => !row.rebuildRelayReserveFor && row._id !== ANCHOR).map(row => BSON.serialize(row)),
            before.links.filter(bytes => BSON.deserialize(bytes)._id !== ANCHOR));
        assert.deepEqual(reserveEstate(f).nodes,before.nodes);
        assert.deepEqual(reserveEstate(f).profiles,before.profiles);
        assert.deepEqual([...new Set(f.contacts)].sort(),[P,M,G]);
        assert.deepEqual([f.effects,f.dispatches,f.publications],[[],[],[]]);
        assert.equal(f.store.owner,undefined);
        if (log) {
            const terminal = await waitJournal(f,id,'succeeded');
            assert.equal(terminal.kind,'reserve-draft');
            assert.equal(terminal.percent,100);
            assert.ok(terminal.events.some(row=>row.step==='applied-profile-snapshot'&&row.result==='succeeded'));
            assert.equal(f.journal.rows.size,1);
        } else assert.equal(f.journal.rows.size,0);
        f.contacts.length = 0;
        const again = await reserveDraftRequest(f);
        assert.deepEqual(again,saved);
        assert.deepEqual(f.getSnapshot(),captured);
        assert.deepEqual(f.contacts,[]);
    });
});

async function waitJournal(f,id,verdict) {
    const deadline = performance.now()+1500;
    do {
        const result = await f.send(`/rebuild/operations/${id}/journal`);
        if (result.status===200 && result.body.status===verdict) return result.body;
        await new Promise(resolve=>setTimeout(resolve,10));
    } while (performance.now()<deadline);
    assert.fail(`missing ${verdict} original-operation journal`);
}

test('reserve diagnostics: match typed profile drift and account refusal in each locale without effects', async t => {
    for (const kind of ['Save','Preview']) await t.test(kind, async t => {
        const fault = {autoStock:true};
        const f = await fixture(t,fault);
        if (kind === 'Save') detachDraft(f);
        f.store.current[COLLECTION].clear();
        const action = options => kind === 'Save' ? reserveDraftRequest(f,options) : f.preview(ANCHOR,options);
        const run = async (key, code) => {
            const before = reserveEstate(f);
            for (const lang of ['en','ru','zh-CN']) {
                const expected = translate(`network.relayReserve.${key}`, lang);
                assert.notEqual(expected,`network.relayReserve.${key}`);
                assert.deepEqual(await action({headers:{'accept-language':lang}}),{status:409,body:{error:{code,message:expected}}});
                assert.deepEqual(reserveEstate(f),before);
            }
            assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
            assert.equal(f.store.owner,undefined);
        };
        fault.accountExit = true;
        await run('snapshotAccountState','REBUILD_APPLIED_SNAPSHOT_ACCOUNT_STATE');
        assert.deepEqual(f.contacts,[]);
        fault.accountExit = false;
        fault.accountMap = true;
        await run('snapshotAccountState','REBUILD_APPLIED_SNAPSHOT_ACCOUNT_STATE');
        assert.deepEqual(f.contacts,[]);
        fault.accountMap = false;
        const live = f.runtime.get(slot(G,'bridge'));
        live.bytes = Buffer.concat([live.bytes,Buffer.from(' ')]);
        await run('snapshotProfileMismatch','REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH');
        assert.deepEqual([...new Set(f.contacts)].sort(),[P,M,G]);
    });
});

test('reserve diagnostics: DB read failure and malformed presence never trigger capture', async t => {
    const fault = {};
    const f = await fixture(t,fault);
    const restoreDraft = detachDraft(f);
    async function check(action) {
        const refuse = expected => assert.deepEqual(expected,{status:409,body:{error:{code:'REBUILD_SHORT_LINK_SCOPE_UNPROVED'}}});
        f.store.current[COLLECTION].clear();
        fault.snapshotDBFailure = true;
        const before = reserveEstate(f);
        refuse(await action());
        fault.snapshotDBFailure = false;
        assert.deepEqual(reserveEstate(f),before);
        f.store.current[COLLECTION].set(ANCHOR,{_id:ANCHOR,version:'unknown'});
        const malformed = reserveEstate(f);
        refuse(await action());
        assert.deepEqual(reserveEstate(f),malformed);
        f.store.current[COLLECTION].clear();
    }
    await check(() => reserveDraftRequest(f));
    restoreDraft();
    await check(() => f.preview());
    assert.deepEqual([f.contacts,f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[],[]]);
});

test('automatic Save stays parked in its original journal through exact majority readback', async t => {
    const fault = {autoStock:true};
    const f = await fixture(t,fault);
    detachDraft(f);
    const before = reserveEstate(f);
    f.store.current[COLLECTION].clear();
    const reached = withResolversForTest(), release = withResolversForTest();
    let reads = 0;
    fault.beforeSnapshotRead = async (_filter, options) => {
        if (!options.session && f.store.commits.length === 1) {
            for (const node of [P,M,G,R]) assert.ok(nodeLockVerifier(node)());
            reads++;
            reached.resolve();
            await release.promise;
        }
    };
    const id = randomUUID();
    const post = reserveDraftRequest(f,{headers:{'x-rebuild-operation-id':id,'x-rebuild-operation-journal':'1'}});
    try {
        assert.equal(await Promise.race([post,reached.promise]),undefined);
        const running = await waitJournal(f,id,'running');
        assert.equal(running.current.step,'applied-profile-snapshot');
        assert.equal(running.kind,'reserve-draft');
        assert.equal(running.operationId,id);
        assert.ok(f.store.owner);
        assert.deepEqual(reserveEstate(f).links,before.links);
        assert.equal((await f.preview()).body.error?.code,'REBUILD_BUSY');
        assert.ok([404,503].includes((await f.send(`/rebuild/operations/${id}/journal`,undefined,undefined,{sessionID:'other-fixture-session'})).status));
    } finally {
        release.resolve();
        await post;
    }
    assert.equal((await post).status,200);
    assert.equal(reads,1);
    assert.equal(f.store.commits.length,2);
    assert.equal((await waitJournal(f,id,'succeeded')).percent,100);
});

test('reserve Add Preview does not replace a competing component snapshot', async t => {
    const fault = {autoStock:true};
    const f = await fixture(t,fault);
    const winner = { ...f.getSnapshot(), testMetadata:{ winner:true } };
    f.store.current[COLLECTION].clear();
    fault.onPinRead = () => {
        fault.onPinRead = undefined;
        f.store.current[COLLECTION].set(ANCHOR,copy(winner));
    };
    const before = reserveEstate(f);
    const refused = await f.preview();
    assert.deepEqual(refused,{status:409,body:{error:{code:'REBUILD_SHORT_LINK_SCOPE_UNPROVED'}}});
    assert.deepEqual(f.getSnapshot(),winner);
    assert.deepEqual(reserveEstate(f),{...before,snapshots:reserveEstate(f).snapshots});
    assert.deepEqual([f.effects,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
});

test('automatic snapshot commit or readback uncertainty never resumes the original request', async t => {
    for (const effects of ['lost-commit','lost-readback']) await t.test(effects, async t => {
        const fault = { autoStock:true, commit:effects === 'lost-commit' };
        const f = await fixture(t,fault);
        if (effects === 'lost-readback') detachDraft(f);
        f.store.current[COLLECTION].clear();
        const before = reserveEstate(f);
        let confirmationReads = 0;
        fault.beforeSnapshotRead = (_filter,options) => {
            if (!options.session && f.store.commits.length) {
                confirmationReads++;
                throw Error('private failed majority confirmation');
            }
        };
        const id = randomUUID();
        const options = { headers:{'x-rebuild-operation-id':id,'x-rebuild-operation-journal':'1'} };
        const response = effects === 'lost-readback' ? await reserveDraftRequest(f,options) : await f.preview(ANCHOR,options);
        assert.deepEqual(response,{status:409,body:{error:{code:'REBUILD_SHORT_LINK_SCOPE_UNPROVED'}}});
        assert.equal(f.store.commits.length,1);
        assert.equal(confirmationReads,effects === 'lost-readback' ? 1 : 0);
        assert.deepEqual(reserveEstate(f),{...before,snapshots:reserveEstate(f).snapshots});
        assert.deepEqual(f.getSnapshot().nodes.map(([id])=>id),[P,M,G]);
        assert.deepEqual([...new Set(f.contacts)].sort(),[P,M,G]);
        assert.deepEqual([f.effects,f.dispatches,f.publications],[[],[],[]]);
        const receipt = await waitJournal(f,id,'unknown');
        assert.equal(receipt.current.step,'applied-profile-snapshot');
        assert.equal(receipt.error,'unconfirmed');
        assert.equal(f.journal.rows.size,1);
    });
});

test('reserve GET has no snapshot advisory or snapshot-store dependency', async t => {
    const fault = {};
    const f = await fixture(t,fault);
    const restoreDraft = detachDraft(f);
    const snapshots = f.store.current[COLLECTION];
    const get = async options => {
        const {status,body} = await reserveDraftList(f,options);
        assert.equal(status,200);
        assert.deepEqual(body.chains.map(row=>row.linkId),[ANCHOR]);
        return body.chains[0];
    };
    const original = await get();
    assert.equal(Object.hasOwn(original,'snapshotMissing'),false);
    snapshots.set(ANCHOR,{_id:ANCHOR,version:'unknown'});
    assert.deepEqual(await get(),original);
    snapshots.clear();
    assert.deepEqual(await get(),original);
    fault.snapshotDBFailure = true;
    assert.deepEqual(await get(),original);
    fault.snapshotDBFailure = false;
    const gateway = f.store.current.nodes.get(G), hostKey = gateway.sshHostKeySha256;
    delete gateway.sshHostKeySha256;
    assert.deepEqual(await get(),original);
    gateway.sshHostKeySha256 = ['invalid pin'];
    assert.deepEqual(await get(),original);
    gateway.sshHostKeySha256 = hostKey;
    const exit = f.store.current.links.get(EXIT);
    const epoch = exit.rebuildApplyEpoch;
    delete exit.rebuildApplyEpoch;
    assert.deepEqual(await get(),original);
    exit.rebuildApplyEpoch = epoch;
    exit.rebuildDesiredEdited = true;
    assert.deepEqual(await get(),original);
    delete exit.rebuildDesiredEdited;
    assert.equal((await reserveDraftList(f,{session:{}})).status,401);
    restoreDraft();
    assert.equal(Object.hasOwn(await get(),'snapshotMissing'),false);
    assert.deepEqual([f.contacts,f.dispatches,f.publications,f.store.commits],[[],[],[],[]]);
});

async function legacyRemoval(t, extra) {
    const old = '26.3.27', fresh = '26.11.9';
    const fault = { dualPrimary:true, primarySecurity:'reality', installedSibling:'ordinary',
        legacyCoreVersions:new Map([[P,old],[M,fresh],[G,fresh],[S,extra?.siblingFingerprint?old:fresh],[T,fresh]]), ...extra };
    const f = await fixture(t,fault);
    const add = allowed(await f.preview());
    assert.equal(allowed(await f.applyTopology(add)),add);
    f.clear();
    assert.deepEqual(f.store.current.links.get(ANCHOR).rebuildAppliedRelayReserve,marker);
    assert.equal(new Map(f.getSnapshot().versions).get(P),old);
    f.contacts.length=f.dispatches.length=f.effects.length=f.businessWrites.length=0;
    return { f, fault, old, fresh };
}

test('legacy portal Xray refresh: Preview is read-only and Apply removes just the owned pair', async t => {
    const { f, fault, old, fresh } = await legacyRemoval(t, { siblingFlag: '🇩🇪' });
    const sibling = f.store.current.nodes.get(S);
    const before = reserveEstate(f), snapshot = f.getSnapshot();
    const matching = await f.preview();
    allowed(matching);
    fault.portalVersion = fresh;
    const refreshed = await f.preview();
    const token = allowed(refreshed);
    assert.notEqual(token,matching.body.previewId);
    assert.deepEqual(refreshed.body.nodes,matching.body.nodes);
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.businessWrites],[[],[],[]]);
    const edge = (id, source, target, state = 'retained') => ({ id, source, target, state });
    assert.deepEqual(refreshed.body.previewGraph, {
        version: 1, kind: 'remove-reserve',
        nodes: [P,M,R,G,S,T].map((id, i) => ({ id, label: `Fixture ${i}`, state: [P,R,G].includes(id) ? 'changed' : 'retained',
            role: ['portal','relay','relay','bridge','relay','bridge'][i], flag: id === S ? '🇩🇪' : '', status: 'unknown' })),
        edges: [edge(INGRESS,P,R,'reserve-removed'), edge(EGRESS,R,G,'reserve-removed'),
            edge(ANCHOR,P,M), edge(EXIT,M,G), edge(SIBLING,P,S), edge(SIBLING_EXIT,S,T)],
    });
    sibling.status = 'syncing';
    const withStatus = reserveEstate(f);
    assert.deepEqual(await f.preview(), { ...refreshed, body: { ...refreshed.body, previewGraph: { ...refreshed.body.previewGraph,
        nodes: refreshed.body.previewGraph.nodes.map(node => node.id === S ? { ...node, status: 'syncing' } : node),
    } } });
    assert.deepEqual(reserveEstate(f),withStatus);
    assert.deepEqual([f.effects,f.dispatches,f.businessWrites],[[],[],[]]);
    delete sibling.status;

    // A new build with the same version must not consume the old confirmation.
    fault.portalBuildDigest = 'c'.repeat(64);
    const denied = await f.applyTopology(token);
    assert.equal(denied.status,409);
    assert.equal(denied.body.error.code,'REBUILD_PREVIEW_CHANGED');
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.businessWrites],[[],[],[]]);

    const current = allowed(await f.preview());
    assert.notEqual(current,token);
    assert.equal(allowed(await f.applyTopology(current)),current);
    assert.deepEqual([...f.store.current.links.keys()].sort(),[ANCHOR,EXIT,SIBLING,SIBLING_EXIT].sort());
    assert.deepEqual([SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(f.store.current.links.get(key))),f.sibling);
    assert.equal(f.store.current.links.get(ANCHOR).rebuildAppliedRelayReserve,null);
    assert.deepEqual(reserveEstate(f).nodes,before.nodes);
    const writes = [slot(P,'main'),slot(R,'main'),slot(G,'bridge')];
    assert.deepEqual(f.dispatches,[...writes,'controller']);
    assert.equal(f.readController().config,null);
    const successor = f.getSnapshot();
    for (const [key, row] of f.runtime) {
        if (!writes.includes(key)) assert.deepEqual(structuredClone(row),before.profiles.get(key));
        else if (key===slot(R,'main')) assert.deepEqual(row.bytes,f.original.get(key));
        else assert.equal(sha(row.bytes),successor.profiles.find(pin=>slot(pin.nodeId,pin.profile)===key).sha256);
    }
    assert.deepEqual(new Set(f.contacts),new Set([P,R,G]));
    assert.deepEqual(f.getSnapshot().versions,snapshot.versions.map(([id,version])=>[id,id===P?fresh:version]));
    assert.equal(new Map(snapshot.versions).get(P),old);
    assert.equal(f.store.current[COLLECTION].size,1);
});

test('ordinary Rebuild and snapshot preparation do not refresh a settled legacy reserve', async t => {
    const { f, fault, fresh } = await legacyRemoval(t);
    f.store.current.links.get(ANCHOR).rebuildRelayReserve = marker;
    fault.portalVersion = fresh;
    const before = reserveEstate(f);
    for (const result of [await f.preview(),await f.send('/rebuild/applied-profile-snapshot',{linkId:ANCHOR})]) {
        assert.equal(result.status,409);
        assert.equal(result.body.error.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    }
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.contacts,f.effects,f.dispatches,f.businessWrites],[[],[],[],[]]);
});

test('legacy portal Xray refresh: build drift before commit rolls back without replacing the snapshot', async t => {
    const { f, fault, fresh } = await legacyRemoval(t);
    fault.portalVersion = fresh;
    const token = allowed(await f.preview());
    const before = reserveEstate(f);
    fault.portalBuildDigestAtSettlement = 'c'.repeat(64);
    const result = await f.applyTopology(token);
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.equal(fault.portalBuildDigest,fault.portalBuildDigestAtSettlement);
    const after = reserveEstate(f);
    assert.deepEqual([after.links,after.nodes,after.snapshots],[before.links,before.nodes,before.snapshots]);
    for (const [key, row] of after.profiles) assert.deepEqual(row.bytes,before.profiles.get(key).bytes);
    assert.deepEqual({...after.controller,generation:before.controller.generation},before.controller);
    assert.equal(f.store.commits.length,1);
    assert.equal(f.store.owner,undefined);
});

test('legacy portal Xray refresh: the final carrier check follows the settlement core check', async t => {
    const { f, fault, fresh } = await legacyRemoval(t);
    fault.portalVersion = fresh;
    const token = allowed(await f.preview());
    const before = reserveEstate(f);
    fault.primaryDropsOnCoreCheck = true;
    const result = await f.applyTopology(token);
    assert.equal(fault.carrierLateFailure,'listener');
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    const after = reserveEstate(f);
    assert.deepEqual([after.links,after.nodes,after.snapshots],[before.links,before.nodes,before.snapshots]);
    for (const [key, row] of after.profiles) assert.deepEqual(row.bytes,before.profiles.get(key).bytes);
    assert.equal(f.store.commits.length,1);
});

test('legacy portal Xray refresh: a stale gateway version does not use the portal exception', async t => {
    const { f, fault, fresh } = await legacyRemoval(t);
    fault.portalVersion = fresh;
    fault.legacyCoreVersions.set(G,'26.11.10');
    const before = reserveEstate(f);
    const denied = await f.preview();
    assert.equal(denied.status,409);
    assert.equal(denied.body.error.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.businessWrites],[[],[],[]]);
});

test('legacy portal Xray refresh: a changed live profile still refuses', async t => {
    const { f, fault, fresh } = await legacyRemoval(t);
    fault.portalVersion = fresh;
    const main = f.runtime.get(slot(P,'main'));
    main.bytes = Buffer.concat([main.bytes,Buffer.from('\n')]);
    const before = reserveEstate(f);
    const denied = await f.preview();
    assert.equal(denied.status,409);
    assert.equal(denied.body.error.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.businessWrites],[[],[],[]]);
});

test('legacy portal Xray refresh: REALITY must still be supported on the shared portal', async t => {
    const { f, fault, fresh } = await legacyRemoval(t,{ siblingFingerprint:'random' });
    allowed(await f.preview()); // The same fingerprint was supported on both old endpoints.
    fault.portalVersion = fresh;
    const before = reserveEstate(f);
    const denied = await f.preview();
    assert.equal(denied.status,409);
    assert.equal(denied.body.error.code,'REBUILD_REALITY_FINGERPRINT_UNSUPPORTED');
    assert.deepEqual(reserveEstate(f),before);
    assert.deepEqual([f.effects,f.dispatches,f.businessWrites],[[],[],[]]);
});

for (const [installedSibling,siblingKnowsReserve] of [['direct',false],['ordinary',false],['direct',true]]) {
    test(`mounted reserve preserves ${installedSibling} follow-relay MAIN (reserve address already present: ${siblingKnowsReserve})`,async t=>{
        const f = await fixture(t,{dualPrimary:true,primarySecurity:'reality',installedSibling,siblingKnowsReserve});
        const key = slot(S,'main');
        const opening = { ...f.runtime.get(key), bytes:Buffer.from(f.runtime.get(key).bytes) };
        const readPin = () => f.getSnapshot().profiles.find(row=>row.nodeId===S && row.profile==='main');
        const pin = readPin();
        const rules = JSON.parse(opening.bytes).routing.rules.filter(row=>row.ip?.includes('192.0.2.5'));
        assert.equal(rules.length,2);
        assert.ok(rules.every(rule=>rule.ip.includes('192.0.2.3')===siblingKnowsReserve));
        assert.equal(pin.sha256,sha(opening.bytes));
        assert.equal(Boolean(pin.installBaseMainSha256),installedSibling==='direct');
        for (const [action,operation] of [['add','e251ab5c-7fb0-4129-a6d4-98eae34c358b'],['remove','e1057315-0d3c-4bb5-ab80-a7cf878ab849']]) {
            if (action==='remove') f.clear();
            const token = allowed(await f.preview());
            assert.equal(allowed(await f.apply(token,operation)),token);
            assert.deepEqual(await f.status(operation),{status:200,body:{operationId:operation,status:'succeeded'}});
            assert.deepEqual(f.runtime.get(key),opening);
            assert.deepEqual(readPin(),pin);
            assert.deepEqual(new Set(f.contacts),new Set([P,R,G]));
        }
        assert.deepEqual([SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(f.store.current.links.get(key))),f.sibling);
    });
}

test('mounted reserve refuses an unproved installed sibling MAIN without writing',async t=>{
    const f = await fixture(t,{dualPrimary:true,installedSibling:'direct'});
    f.store.current[COLLECTION].get(ANCHOR).profiles.find(row=>row.nodeId===S && row.profile==='main').sha256 = 'b'.repeat(64);
    const opening = reserveEstate(f);
    const result = await f.preview();
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(reserveEstate(f),opening);
    assert.deepEqual(f.dispatches,[]);
    assert.deepEqual(f.businessWrites,[]);
});

test('mounted restart-only shared portal binds separate consent to Add and Remove', async t => {
    const fault={dualPrimary:true,installedSibling:'direct',portalVersion:'26.3.27',portalMode:'restart'};
    const f=await fixture(t,fault);
    const send=(expectedPreview,acceptPortalRestart)=>f.send('/topology/deploy',{
        linkId:ANCHOR,expectedPreview,...(acceptPortalRestart===undefined?{}:{acceptPortalRestart})});
    let previousConsent;
    for (const removing of [false,true]) {
        if (removing) f.clear();
        const before=reserveEstate(f), seen=f.dispatches.length;
        const preview=await f.preview();
        const expectedPreview=allowed(preview);
        if (!removing) {
            const { previewGraph: graph } = preview.body;
            assert.equal(graph?.kind, 'add-reserve');
            assert.deepEqual(graph.nodes.map(({id,state})=>[id,state]), [
                [P,'restarting'],[M,'retained'],[R,'restarting'],[G,'updated'],[S,'retained'],[T,'retained'],
            ]);
            assert.deepEqual(graph.edges.map(({id,state})=>[id,state]),[
                [INGRESS,'reserve-added'],[EGRESS,'reserve-added'],[ANCHOR,'retained'],[EXIT,'retained'],
                [SIBLING,'retained'],[SIBLING_EXIT,'retained'],
            ]);
        }
        const {portalRestart}=preview.body;
        assert.deepEqual(portalRestart,{nodeId:P,version:'26.3.27',consentToken:portalRestart?.consentToken});
        assert.match(portalRestart.consentToken,/^[a-f0-9]{64}$/);
        assert.notEqual(portalRestart.consentToken,previousConsent);
        for (const token of [undefined,previousConsent ?? 'e'.repeat(64)]) {
            const refused=await send(expectedPreview,token);
            assert.equal(refused.status,409,JSON.stringify(refused));
            assert.equal(refused.body.error.code,'REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED');
        }
        fault.portalMode='hot';
        const stale=await send(expectedPreview,portalRestart.consentToken);
        assert.equal(stale.status,409,JSON.stringify(stale));
        assert.equal(stale.body.error.code,'REBUILD_PREVIEW_CHANGED');
        assert.equal(stale.body.previewGraph,undefined);
        if (!removing) {
            const hot=await f.preview();
            assert.notEqual(allowed(hot),expectedPreview);
            assert.equal(hot.body.previewGraph.nodes.find(node=>node.id===P).state,'updated');
            assert.deepEqual(hot.body.previewGraph.edges,preview.body.previewGraph.edges);
        }
        fault.portalMode='restart';
        assert.equal(f.dispatches.length,seen);
        assert.deepEqual(reserveEstate(f),before);
        assert.equal(allowed(await send(expectedPreview,portalRestart.consentToken)),expectedPreview);
        if (!removing) {
            const order = f.effects;
            assert.ok(order.indexOf('add:portal') < order.indexOf('carrier:listener'));
            assert.ok(order.indexOf('carrier:listener') < order.indexOf('controller:install'));
        }
        assert.deepEqual(structuredClone(f.runtime.get(slot(S,'main'))),before.profiles.get(slot(S,'main')));
        assert.equal(f.dispatches.slice(seen).filter(key=>key===slot(P,'main')).length,1);
        previousConsent=portalRestart.consentToken;
    }
});

test('cold Add rolls back before starting controller if primary has not recovered', async t => {
    const f=await fixture(t,{dualPrimary:true,portalVersion:'26.3.27',portalMode:'restart',coldPrimaryDown:true});
    const preview=await f.preview();
    const result=await f.send('/topology/deploy',{
        linkId:ANCHOR,expectedPreview:allowed(preview),acceptPortalRestart:preview.body.portalRestart.consentToken,
    });
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.ok(f.effects.includes('carrier:listener'));
    assert.ok(!f.effects.includes('controller:install'));
    assert.ok(f.effects.includes('carrier:registration:primary'));
    assert.equal(Boolean(f.store.owner),false);
    for (const [key,original] of f.original) assert.deepEqual(f.runtime.get(key).bytes,original);
});

test('cold Add rolls back if reserve is selected at settlement', async t => {
    const f=await fixture(t,{dualPrimary:true,portalVersion:'26.3.27',portalMode:'restart',reserveAtSettlement:true});
    const preview=await f.preview();
    const result=await f.send('/topology/deploy',{
        linkId:ANCHOR,expectedPreview:allowed(preview),acceptPortalRestart:preview.body.portalRestart.consentToken,
    });
    assert.equal(result.status,409);
    assert.equal(result.body.error.code,'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
    assert.ok(f.effects.includes('controller:rollback'));
    assert.equal(Boolean(f.store.owner),false);
    for (const [key,original] of f.original) assert.deepEqual(f.runtime.get(key).bytes,original);
});

test('mounted unknown portal binary reports the observed version without dispatch', async t => {
    const f=await fixture(t,{dualPrimary:true,portalVersion:'26.3.27',portalMode:'unknown'});
    const before=reserveEstate(f);
    const refused=await f.preview();
    assert.equal(refused.status,409,JSON.stringify(refused));
    assert.equal(refused.body.error.code,'REBUILD_RELAY_RESERVE_PORTAL_CORE_UNSUPPORTED');
    assert.equal(refused.body.previewGraph,undefined);
    assert.match(refused.body.error.message,/26\.3\.27/);
    assert.deepEqual(f.dispatches,[]);
    assert.deepEqual(reserveEstate(f),before);
});

for (const restoredPrimaryDown of [false,true]) {
    test(`cold Add compensation verifies original primary registration (down: ${restoredPrimaryDown})`, async t => {
        const f=await fixture(t,{dualPrimary:true,portalVersion:'26.3.27',portalMode:'restart',status:true,restoredPrimaryDown});
        const preview=await f.preview();
        const result=await f.send('/topology/deploy',{
            linkId:ANCHOR,expectedPreview:allowed(preview),acceptPortalRestart:preview.body.portalRestart.consentToken,
        });
        assert.equal(result.status,409);
        assert.equal(result.body.error.code,restoredPrimaryDown?'REBUILD_MAIN_CUTOVER_UNRESOLVED':'REBUILD_MAIN_CUTOVER_ROLLED_BACK');
        assert.ok(f.effects.includes('carrier:registration:primary'));
        assert.equal(Boolean(f.store.owner),restoredPrimaryDown);
        for (const [key,original] of f.original) assert.deepEqual(f.runtime.get(key).bytes,original);
    });
}

test('mounted reserve Add and Remove preserve the settled dual exit and P sibling', async t => {
    const f = await fixture(t, { dualPrimary:true, anchorFamily:6 });
    const { mainDriftWriterFixture } = require('../../services/tests/helpers/mainDriftWriterFixture');
    const marks = [];
    let priorDispatches = 0;
    const { events: driftEvents } = mainDriftWriterFixture(t, {
        beforeMark(id) { marks.push([id, f.dispatches.length - priorDispatches]); },
    });
    const assertMainCoverage = () => {
        assert.deepEqual(marks.splice(0).sort(), [[P, 0], [R, 0]]);
        const events = driftEvents.splice(0);
        assert.deepEqual(events.filter(event => event.kind === 'mark').map(({id, source}) => [id, source]).sort(),
            [[P, 'reserve'], [R, 'reserve']]);
        assert.deepEqual(events.filter(event => event.kind === 'confirm').map(({id, basis}) => [id, basis]).sort(),
            [[P, 'readback'], [R, 'readback']]);
        priorDispatches = f.dispatches.length;
    };
    const before = reserveEstate(f);
    const add = allowed(await f.preview());
    const probes = [...fixedIpv6Probe(INGRESS,P,R,'2001:db8::1'), ...fixedIpv6Probe(EGRESS,R,G,'2001:db8::3')];
    assert.deepEqual(f.probes, probes);
    assert.deepEqual(reserveEstate(f), before);
    assert.deepEqual(f.dispatches, []);
    assert.deepEqual(f.publications, []);
    assert.deepEqual(f.businessWrites, []);

    const addId = 'bc51ab5c-7fb0-4129-a6d4-98eae34c358b';
    const added = await f.applyTopology(add, addId);
    assert.equal(allowed(added), add);
    assertMainCoverage();
    assert.equal(added.body.operationId, addId);
    assert.deepEqual(await f.status(addId), { status:200, body:{ operationId:addId, status:'succeeded' } });
    assert.equal((await f.status(addId, {sessionID:'other-session'})).status, 404);
    assert.equal((await f.status(addId, {session:{authenticated:true,adminUsername:'other-actor'}})).status, 404);
    assert.deepEqual(f.probes, [...probes,...probes]);
    assert.deepEqual(f.effects, ['carrier:registration:final','add:gateway','add:reserve','add:portal',
        'controller:install','status','carrier:registration','carrier:registration:final']);
    assert.deepEqual(f.readController().config.groups[0].paths.map(({pathId,family})=>[pathId,family]), [['primary',6],['reserve',6]]);
    const primaryDialerTag = `rebuild-rp-dial-${EXIT.slice(-8)}`;
    const primaryDialers = bytes => JSON.parse(bytes).outbounds.filter(row =>
        [primaryDialerTag, `v6-${primaryDialerTag}`].includes(row.tag));
    const originalDialers = primaryDialers(f.original.get(slot(G,'bridge')));
    assert.deepEqual(originalDialers.map(row=>row.settings.address), ['2001:db8::2','192.0.2.2']);
    assert.deepEqual(primaryDialers(f.runtime.get(slot(G,'bridge')).bytes), originalDialers);
    assert.deepEqual(plainCopy(f.store.current.links.get(ANCHOR)).rebuildAppliedRelayReserve, marker);
    for (const [linkId, nodeId] of [[INGRESS,P],[EGRESS,R]]) {
        const row = plainCopy(f.store.current.links.get(linkId));
        assert.equal(row.status, 'deployed');
        assert.deepEqual(row.rebuildApplied, appliedLink(row));
        assert.equal(row.rebuildAppliedMainSha256, sha(f.runtime.get(slot(nodeId,'main')).bytes));
    }
    assert.equal(f.getSnapshot()._id, INGRESS);
    assert.deepEqual(f.getSnapshot().relayReserveSourcePins, [[SIBLING,sha(f.original.get(slot(P,'main')))]]);

    f.clear();
    const withdrawn = reserveEstate(f);
    const remove = allowed(await f.preview());
    assert.deepEqual(reserveEstate(f), withdrawn);
    const removeId = '30057315-0d3c-4bb5-ab80-a7cf878ab849';
    assert.equal(allowed(await f.apply(remove, removeId)), remove);
    assertMainCoverage();
    assert.deepEqual(await f.status(removeId), { status:200, body:{ operationId:removeId, status:'succeeded' } });
    assert.deepEqual(f.probes, [...probes,...probes]);
    assert.deepEqual(f.dispatches, [slot(G,'bridge'),slot(R,'main'),slot(P,'main'),'controller',
        slot(P,'main'),slot(R,'main'),slot(G,'bridge'),'controller']);
    assert.deepEqual(f.effects.slice(8), ['carrier:registration:final','status','remove:portal','remove:reserve','remove:gateway',
        'controller:remove','carrier:listener','carrier:dialer','carrier:registration',
        'carrier:listener:final','carrier:dialer:final','carrier:registration:final']);
    assert.equal(f.readController().config, null);
    assert.deepEqual(f.publications, ['subscriptions','topology','subscriptions','topology']);
    assert.equal(f.getSnapshot()._id, ANCHOR);
    assert.equal(f.store.current.links.has(INGRESS), false);
    assert.equal(f.store.current.links.has(EGRESS), false);
    assert.equal(f.store.current.links.get(ANCHOR).rebuildAppliedRelayReserve, null);
    assert.deepEqual([SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(f.store.current.links.get(key))), f.sibling);
    assert.deepEqual(primaryDialers(f.runtime.get(slot(G,'bridge')).bytes), originalDialers);
    for (const [key,row] of f.runtime) {
        if (![slot(P,'main'),slot(R,'main'),slot(G,'bridge')].includes(key)) {
            assert.deepEqual(row, { bytes:f.original.get(key), generation:1 });
        }
    }
    const retainedPortalRoute = config => JSON.parse(config).routing.rules.find(row=>row.domain?.includes('domain:sibling.invalid'));
    assert.deepEqual(retainedPortalRoute(f.runtime.get(slot(P,'main')).bytes), retainedPortalRoute(f.original.get(slot(P,'main'))));
    assert.deepEqual(new Set(f.contacts), new Set([P,R,G]));
    assert.equal(f.store.commits.length, 2);
    assert.equal(f.store.owner, undefined);
});

test('mounted fixed IPv6 TCP denial refuses Preview and a previously allowed Confirm without mutation', async t => {
    const fault = { dualPrimary:true };
    const f = await fixture(t, fault);
    const original = reserveEstate(f);
    const authFailed = await f.preview(ANCHOR, { session:{} });
    assert.equal(authFailed.status, 401);
    const csrfFailed = await f.preview(ANCHOR, { headers:{'x-csrf-token':'invalid'} });
    assert.equal(csrfFailed.status, 403);
    assert.equal(csrfFailed.body.code, 'CSRF_TOKEN_INVALID');
    assert.deepEqual(f.contacts, []);

    const token = allowed(await f.preview());
    const probes = fixedIpv6Probe(EGRESS,R,G,'2001:db8::3');
    assert.deepEqual(f.probes, probes);
    fault.tcpDenied = EGRESS;
    const denied = await f.preview();
    assert.equal(denied.status, 409, JSON.stringify(denied));
    assert.equal(denied.body.error.code, 'REBUILD_IPV6_TCP_UNAVAILABLE');
    assert.equal(denied.body.previewId, undefined);
    assert.deepEqual(f.probes, [...probes,...probes]);

    const confirm = await f.apply(token);
    assert.equal(confirm.status, 409);
    assert.equal(confirm.body.error.code, 'REBUILD_IPV6_TCP_UNAVAILABLE');
    assert.deepEqual(f.probes, [...probes,...probes,...probes]);
    assert.equal(f.pendingProbes.size, 0);
    assert.deepEqual(reserveEstate(f), original);
    assert.deepEqual(f.effects, []);
    assert.deepEqual(f.dispatches, []);
    assert.deepEqual(f.publications, []);
    assert.deepEqual(f.businessWrites, []);
    assert.equal(f.store.commits.length, 0);
    assert.equal(f.store.owner, undefined);
    assert.ok([P,M,R,G,S,T].every(nodeId=>!nodeLockVerifier(nodeId)()));
});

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

for (const primarySecurity of ['reality', 'tls']) {
    test(`mounted ${primarySecurity} primary preserves both hops across Add and Remove`, async t => {
        const f = await fixture(t, { dualPrimary:true, anchorFamily:6, primarySecurity });
        for (let i = 1; i <= 16; i++) legacyCard(f, i);
        const primarySuffixes = new Set([ANCHOR, EXIT].map(id => id.slice(-8)));
        const primary = profiles => [...profiles].flatMap(([key, bytes]) => {
            const config = JSON.parse(bytes);
            return [...config.inbounds, ...config.outbounds]
                .filter(row => /^(v6-)?rebuild-rp-(conn|dial)-/.test(row.tag) && primarySuffixes.has(row.tag.slice(-8)))
                .map(row => [key, row.tag, JSON.stringify(row.streamSettings)]);
        });
        const expected = primary(f.original);
        assert.equal(expected.length, 6);
        for (const [, , stream] of expected) assert.equal(JSON.parse(stream).security, primarySecurity);
        const current = () => primary([...f.runtime].map(([key, value]) => [key, value.bytes]));
        const addId = '92764b77-45fb-400a-aef5-d18ed67a83a1';
        const add = allowed(await f.preview());
        assert.equal(allowed(await f.apply(add, addId)), add);
        assert.equal((await f.status(addId)).body.status, 'succeeded');
        for (const id of [INGRESS, EGRESS]) {
            const row = f.store.current.links.get(id);
            assert.equal(row.tunnelSecurity, 'none');
            assert.equal(row.tunnelEncryption, 'vless-enc');
        }
        assert.deepEqual(current(), expected);
        f.clear();
        const removeId = '799755e5-89a5-4735-926c-76969643585f';
        const remove = allowed(await f.preview());
        assert.equal(allowed(await f.apply(remove, removeId)), remove);
        assert.equal((await f.status(removeId)).body.status, 'succeeded');
        assert.deepEqual(current(), expected);
        assert.deepEqual([SIBLING,SIBLING_EXIT,EXIT].map(key=>plainCopy(f.store.current.links.get(key))), f.sibling);
        assert.ok(f.effects.includes('carrier:listener:final'));
        assert.ok(f.effects.includes('carrier:dialer:final'));
    });
}

test('a secured primary does not admit TLS on its owned reserve link', async t => {
    const f = await fixture(t, { dualPrimary:true, anchorFamily:6, primarySecurity:'reality' });
    f.store.current.links.get(EGRESS).tunnelSecurity = 'tls';
    const before = reserveEstate(f);
    const denied = await f.preview();
    assert.equal(denied.status, 409);
    assert.equal(denied.body.error.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
    assert.deepEqual(reserveEstate(f), before);
    assert.deepEqual(f.contacts, []);
    assert.deepEqual(f.effects, []);
});

function legacyCard(f, i, fields = {}) {
    const card = {type:'xray', active:true, ip:`198.51.100.${i}`, ...fields, _id:id(100+i)};
    f.store.current.nodes.set(card._id, card);
    return card;
}

function dnsAnswers(t, v4, v6) {
    const resolve = answer => async () => {
        if (typeof answer === 'string') throw Object.assign(new Error('private resolver output'), {code:answer});
        return answer;
    };
    return [t.mock.method(Resolver.prototype, 'resolve4', resolve(v4)),
        t.mock.method(Resolver.prototype, 'resolve6', resolve(v6))];
}

test('pinned 8443 reserve Preview permits 17 active legacy Xray cards on unrelated addresses', async t => {
    const f = await fixture(t, {dualPrimary:true, anchorFamily:6});
    for (let i = 1; i <= 16; i++) legacyCard(f, i);
    legacyCard(f, 17, {ip:'unrelated.example.test'});
    const queries = dnsAnswers(t, ['198.51.100.17'], 'ENODATA');
    allowed(await f.preview());
    assert.ok(queries.every(query => query.mock.callCount() >= 1));
    assert.deepEqual(new Set(f.contacts), new Set([P,R,G]));
    assert.deepEqual(f.effects, []);
});

for (const [label, fields, answers] of [
    ['IPv4 address', {ip:'192.0.2.3'}],
    ['mapped IPv4 address', {ipv6:'::FFFF:c000:203'}],
    ['A record', {ip:'alias.example.test'}, [['198.51.100.42', '192.0.2.3'], 'ENODATA']],
    ['AAAA record', {ipv6:'alias.example.test'}, ['ENODATA', ['2001:0db8:0:0:0:0:0:3']]],
    ['unresolvable hostname', {ip:'missing.example.test'}, ['ENOTFOUND','ENOTFOUND']],
    ['incomplete DNS proof', {ip:'partial.example.test'}, [['198.51.100.42'],'ESERVFAIL']],
    ['top-level machineId', {machineId:'3'.repeat(32)}],
    ['nested machineId even with a different top-level value', {machineId:'b'.repeat(32), ssh:{machineId:'3'.repeat(32)}}],
]) {
    test(`reserve Preview rejects outside card with ${label} before SSH`, async t => {
        const f = await fixture(t, {dualPrimary:true, anchorFamily:6});
        legacyCard(f, 1, fields);
        if (answers) dnsAnswers(t, ...answers);
        const result = await f.preview();
        assert.equal(result.status, 409);
        assert.equal(result.body.error.code, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        assert.deepEqual(f.contacts, []);
        assert.deepEqual(f.effects, []);
    });
}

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

async function openReservePreviewDialog(f, lang) {
    const html = await ejs.renderFile(resolve(root, 'views/partials/rebuild-preview.ejs'), {
        t: key => translate(key, lang), locales: require(`../../locales/${lang}.json`), canEditRelayReserve:true,
    });
    const ids = new Map([...html.matchAll(/\bid="([\w-]+)"/g)].map(([, id]) => [id, {}]));
    const get = suffix => ids.get(`rebuildPreview${suffix}`);
    const dialog = get('');
    const shown = withResolversForTest();
    dialog.showModal = () => { dialog.open = true; shown.resolve(); };
    dialog.close = () => { dialog.open = false; dialog.onclose(); };
    const opener = { dataset:{ relayReserve:M, nodeName:'Fixture relay' }, addEventListener(_name, callback) { this.click = callback; } };
    const field = () => ({ dataset:{}, focus() {}, setAttribute(key, value) { this[key] = value; },
        removeAttribute(key) { delete this[key]; } });
    const control = field();
    const formFields = new Map(), reserveFields = new Map();
    const from = fields => selector => {
        assert.match(html, new RegExp(`\\b${selector.slice(1,-1)}\\b`));
        if (!fields.has(selector)) fields.set(selector, field());
        return fields.get(selector);
    };
    formFields.set('[data-reserve-preview]', control);
    formFields.set('[data-reserve-live]', { replaceChildren() {} });
    reserveFields.set('[data-reserve-chains]', { replaceChildren() {}, append() {} });
    reserveFields.set('[data-reserve-preparation]', { querySelector:from(new Map()) });
    reserveFields.set('[data-reserve-row]', { content:{ firstElementChild:{ cloneNode: () => ({
        dataset:{}, elements:{ nodeId:{ replaceChildren() {} } }, querySelector:from(formFields),
    }) } } });
    const reserve = ids.get('rebuildRelayReserve');
    Object.assign(reserve, { querySelector:from(reserveFields), addEventListener() {}, showModal() { this.open = true; } });
    const origin = 'http://panel.fixture.invalid';
    const requests = [], replies = [];
    const context = createContext({ location:{ origin }, _networkCsrfToken:f.csrfToken, URL, AbortController, AbortSignal,
        setTimeout, clearTimeout, Option:class {}, document:{ getElementById:id => ids.get(id),
            querySelectorAll:selector => selector === '[data-relay-reserve]' ? [opener] : [] },
        async fetch(url, init) {
            const path = new URL(url).pathname;
            const body = init.body && JSON.parse(init.body);
            requests.push([init.method, path, body]);
            const reply = await f.send(path.slice('/api/cascade'.length), body, undefined,
                { headers:{ ...Object.fromEntries(new Headers(init.headers)), 'accept-language':lang } });
            replies.push(reply);
            const response = Response.json(reply.body, { status:reply.status });
            Object.defineProperty(response, 'url', { value:url });
            return response;
        },
    });
    context.window = context;
    const [, labels] = html.match(/<script>\s*(window\._networkRebuildPreviewI18n = [\s\S]*?)<\/script>/);
    const [, asset, hash] = html.match(/<script src="(\/js\/rebuild-preview\.js)\?v=([a-f0-9]+)"/);
    const script = readFileSync(resolve(root, `public${asset}`), 'utf8');
    assert.equal(hash, sha(script).slice(0, 16));
    runInContext(labels, context);
    runInContext(script, context);
    await opener.click();
    assert.equal(control['aria-disabled'], 'false', JSON.stringify(replies));
    const action = control.onclick();
    await Promise.race([shown.promise, action.then(() => assert.fail('Preview did not open its refusal dialog'))]);
    return { get, dialog, action, requests, result:replies[1] };
}

for (const [label, fault, code] of [
    ['an L2TP grant without an eligible DIRECT installation', { reserveGrant:true }, grantCode],
    ['a missing reserve BRIDGE', { pinReadFailure:'profile-pins-bridge-missing' }, 'REBUILD_RELAY_RESERVE_BRIDGE_MISSING'],
]) test(`mounted reserve Preview gives manual guidance for ${label}`, async t => {
    const f = await fixture(t, fault);
    const before = reserveEstate(f);
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const message = require(`../../locales/${lang}.json`).network.rebuildPreview.operationErrors[code];
        const { get, dialog, action, requests, result } = await openReservePreviewDialog(f, lang);
        const warning = get('Warning');
        const displayed = { text:warning.textContent, hidden:warning.hidden, applyHidden:get('Apply').hidden };
        get('Apply').onclick();
        const stillOpen = dialog.open;
        if (stillOpen) dialog.close();
        await action;
        assert.equal(result.status,409);
        assert.equal(result.body.error?.code, code);
        assert.ok(message);
        if (code === grantCode) assert.equal(message, grantedReserve[lang]);
        else if (lang === 'ru') assert.match(message, /свободный релей.*черновик/);
        assert.deepEqual(result.body, { error:{ code, message } });
        assert.deepEqual(displayed, { text:message, hidden:false, applyHidden:true });
        assert.equal(stillOpen, true);
        assert.deepEqual(requests, [['GET', `/api/cascade/rebuild/relay-reserve/${M}`, undefined],
            ['POST', '/api/cascade/rebuild/preview', { linkId:ANCHOR }]]);
    }
    assert.deepEqual(new Set(f.contacts), new Set(fault.reserveGrant ? [] : [P,R,G]));
    assert.deepEqual(reserveEstate(f), before);
    for (const writes of [f.effects, f.dispatches, f.publications, f.store.commits]) assert.deepEqual(writes, []);
    assert.equal(f.store.owner, undefined);
});

for (const [label, fault, code] of [
    ['a mismatched grant identity', { grantMismatch:true }, 'REBUILD_FAILED'],
    ['an ambiguous reserve open error', { pinReadFailure:'profile-pins-open' }, 'REBUILD_SHORT_LINK_SCOPE_UNPROVED'],
    ['a different profile PIN failure', { pinReadFailure:'profile-pins-json' }, 'REBUILD_FAILED'],
    ['foreign stderr alongside the marker', { pinReadFailure:'profile-pins-bridge-missing', pinReadStderr:'private detail' }, 'REBUILD_FAILED'],
    ['a missing gateway BRIDGE', { pinReadNode:G, pinReadFailure:'profile-pins-open' }, 'REBUILD_FAILED'],
]) test(`mounted reserve Preview preserves the refusal for ${label}`, async t => {
    const f = await fixture(t, fault);
    const result = await f.preview();
    assert.equal(result.status,409);
    assert.equal(result.body.error?.code, code);
    const message = require('../../locales/ru.json').network.rebuildPreview.operationErrors[code];
    assert.deepEqual(result.body, { error:{ code, ...(message && { message }) } });
    assert.deepEqual(f.dispatches, []);
});

test('losing reserve BRIDGE after Preview preserves the Confirm refusal without dispatch', async t => {
    const fault = {};
    const f = await fixture(t, fault);
    const token = allowed(await f.preview());
    fault.pinReadFailure = 'profile-pins-bridge-missing';
    const before = reserveEstate(f);
    const result = await f.apply(token);
    assert.deepEqual(result, { status:409, body:{ error:{ code:'REBUILD_SHORT_LINK_SCOPE_UNPROVED' } } });
    assert.deepEqual(reserveEstate(f), before);
    for (const writes of [f.dispatches, f.publications, f.store.commits]) assert.deepEqual(writes, []);
    assert.equal(f.store.owner, undefined);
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
