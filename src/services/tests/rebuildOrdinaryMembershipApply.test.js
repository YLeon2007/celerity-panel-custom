'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { createRequire } = require('node:module');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { compileFunction } = require('node:vm');
const { isDeepStrictEqual } = require('node:util');
const { randomUUID } = require('node:crypto');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { buildAgentConfig } = require('../buildAgentConfig');
const { publicationField, prepareExtraPublication } = require('../rebuildExtraInboundPublication');
const { digest } = require('../rebuildOrdinaryLifecycle');
const { nodeLockVerifier, makeLocks, noDispatchHandedBack } = require('../rebuildLocks');
const { isOrdinaryMembershipConsent } = require('../rebuildCoordinator');
const { activateOrdinaryMembership } = require('../rebuildOrdinaryMembershipApply');
const { READ_CHAIN, VERIFY_CHAIN } = require('../rebuildTunnelTls');
const { PIN_FIELD, hasPossiblyAppliedRelayExitPins } = require('../rebuildExtraInboundExitStore');
const { publicFromPrivate } = require('../rebuildClientChanges');

const [P,B,Q,L,K] = ['1','2','3','4','5'].map(c => c.repeat(24));
const [A,G,West,PA,PB,BG,AW] = ['6','7','8','9','a','b','c'].map(c => c.repeat(24));
const BW = 'd'.repeat(24);
const ids = [P,B,Q], token = 'synthetic-test-only-agent';
const extra = { inboundTag:'fixture-extra', port:8443, security:'none' };
const client = { userId:'fixture-user', xrayUuid:'00000000-0000-4000-8000-000000000010' };
const lateClient = { userId:'fixture-late', xrayUuid:'00000000-0000-4000-8000-000000000011' };
const ok = (stdout='') => ({code:0,stderr:'',stdout});
const unconfirmed = {code:'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN',retryAllowed:false};
const recoveryPermit='c3-membership-recovery-start\n';
const tunnelName='sni.fixture.invalid';
// Public fixture leaves only. The real X509 parser checks the SAN; SSH and
// trust-store verification are modeled. No keys or network are needed.
const [matchingLeaf, differentLeaf] = [
    `-----BEGIN CERTIFICATE-----
MIIBmTCCAT+gAwIBAgIUGc0gMZ3SEZoDyeBqSKneRZMZkNcwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHZml4dHVyZTAeFw0yNjEyMDcwNjMxNTFaFw0zNjEyMDQwNjMx
NTFaMBIxEDAOBgNVBAMMB2ZpeHR1cmUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AASRm/bgbe+4npL0o6RWwnMAAjEhH1BaUxFZ7BLWNylQCo7NKIy1fwQYtr1dZuf2
cfp0KHkNWjq05VqRGmohc5vHo3MwcTAdBgNVHQ4EFgQU4bGW/osSxxwOBs6djXaa
fX3jECEwHwYDVR0jBBgwFoAU4bGW/osSxxwOBs6djXaafX3jECEwDwYDVR0TAQH/
BAUwAwEB/zAeBgNVHREEFzAVghNzbmkuZml4dHVyZS5pbnZhbGlkMAoGCCqGSM49
BAMCA0gAMEUCIQDQiC3XMK6T9GqqdUBh8V8Cl/wLiSCDDHdNAdVrkm+VDgIgO5uU
Tz8H0bAu/pa1ilMTor1AdpvPCP+key/ExyxQB6Y=
-----END CERTIFICATE-----\n`,
    `-----BEGIN CERTIFICATE-----
MIIBnjCCAUOgAwIBAgIUaQcxtkPplaicv8EfNlzM4dGeW/gwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHZml4dHVyZTAeFw0yNjEyMDcwNjMxNTFaFw0zNjEyMDQwNjMx
NTFaMBIxEDAOBgNVBAMMB2ZpeHR1cmUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AARkPbkotNoPO4Iw+WdzxXLaK7H93uuU5xX0JFJC6IOi67LfsQFY/xQYVdhjr7L5
Xqb/UDbRH3XDQkZU7GkU09Bqo3cwdTAdBgNVHQ4EFgQUHgwqZFRO83BtpYnMOTsg
IMgwPc0wHwYDVR0jBBgwFoAUHgwqZFRO83BtpYnMOTsgIMgwPc0wDwYDVR0TAQH/
BAUwAwEB/zAiBgNVHREEGzAZghdjaGFuZ2VkLmZpeHR1cmUuaW52YWxpZDAKBggq
hkjOPQQDAgNJADBGAiEAgT6eR8/Rr+lhI7HgRLp5hMcoH8yt7m40qXoQ8tY3XmgC
IQDka5MLfaTPwsKGOcAWscftFVtMOnTRqHaA1Oa78o6qvw==
-----END CERTIFICATE-----\n`,
];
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
    return {read(){return this;},readConcern(){return this;},select(){return this;},sort(){return this;},maxTimeMS(){return this;},session(){return this;},
        async lean(){return structuredClone(value);},async exec(){return this.lean();}};
}

// Run the actual service/coordinator, stock transport and stock authenticated
// sync, with no listeners or live SSH/Mongo. File, manager and commit effects
// are explicit state transitions at the wire and model boundaries.
function fixture(t, {fault, flag, edited=false, unchanged=false, healthProbe, durable=false, productionTopology=false, retainedScoped=false,
    dedicatedCarrier=retainedScoped, onRelayConnect, removal=false, ordinaryLock=false}={}) {
    const env={C3_REBUILD_ENABLED:'true',ENCRYPTION_KEY:'fixture-root'.repeat(4)};
    if(flag!==undefined)env.C3_REBUILD_CHAIN_APPLY=flag;
    // Do not load the panel's dotenv or log files from the fixture.
    load(t,'../../../config',{ENCRYPTION_KEY:env.ENCRYPTION_KEY,PANEL_DOMAIN:'offline.invalid',BASE_URL:'https://offline.invalid'});
    t.mock.method(require('../configGenerator'),'buildPanelInlineCertificate',()=>null);
    const topologyIds=removal?[P,B]:productionTopology?[P,A,B,G,West]:ids;
    const machineId='f'.repeat(32);
    const realityPrivateKey=Buffer.alloc(32,8).toString('base64url');
    const reality={security:'reality',transport:'tcp',flow:'xtls-rprx-vision',realityPrivateKey,
        realityPublicKey:publicFromPrivate(realityPrivateKey),realityDest:'sni.fixture.invalid:443',
        realityServerNames:['sni.fixture.invalid'],realityShortIds:['0123456789abcdef']};
    const addedExtra=productionTopology?{...reality,id:'row-1',inboundTag:'vless-extra-1',port:8443}:extra;
    const retainedExtra={...addedExtra,id:'retained-row',inboundTag:'retained-extra',port:9443,relayExitNodeId:G};
    const relayState={node:B,status:'installed',desiredState:'installed',routingMode:'follow-relay',routingVersion:1,
        rebuildMachineId:machineId,secretRevision:1,tproxyPort:12345,fwmark:1,routeTable:99};
    if(productionTopology)Object.assign(env,{NODE_ENV:'production',C3_REBUILD_L2TP_INSTALL_ENABLED:'true',
        C3_REBUILD_L2TP_RELAY_ID:B,C3_REBUILD_L2TP_RELAY_MACHINE_ID:machineId,C3_REBUILD_L2TP_SSH_SHA256:'e'.repeat(64)});
    const cards=topologyIds.map((_id,i)=>({_id,active:true,type:'xray',cascadeRole:i===1?'bridge':'portal',
        ip:`192.0.2.${i+1}`,port:443,xray:{security:'none',extraInbounds:[],agentToken:token}}));
    const card=cards[0];
    if(removal){
        cards[1].cascadeRole='relay';
        for(const node of cards)node.ssh={port:22,username:'root',hostKeySha256:'e'.repeat(64),machineId};
        card.xray.extraInbounds=[extra];
    }
    if(productionTopology){
        for(const row of cards.slice(1))row.cascadeRole=[A,B].includes(row._id)?'relay':'bridge';
        cards.find(row=>row._id===B).ssh={port:22,username:'root'};
        Object.assign(card.xray,reality);
        card[PIN_FIELD]=retainedScoped?[PB,BG]:[PB,BG,`draft:${PB}`,`draft:${BG}`];
        if(retainedScoped)card.xray.extraInbounds=[retainedExtra];
    }
    const topology=removal?[[L,P,B]]:productionTopology?[[PA,P,A,50],[PB,P,B,100],[BG,B,G,50],[AW,A,West,50]]:[[L,P,B],[K,Q,B]];
    if(dedicatedCarrier)topology.push([BW,B,West,25]);
    const links=topology.map(([_id,portalNode,bridgeNode,priority],i)=>({_id,portalNode,bridgeNode,
        ...(priority!==undefined&&{priority}),active:true,mode:'reverse',status:'deployed',
        tunnelProtocol:'vless',tunnelTransport:'tcp',tunnelEncryption:'none',tunnelSecurity:'none',tunnelPort:44000+i,
        tunnelUuid:`00000000-0000-4000-8000-00000000000${i+1}`}));
    const sniDrift=fault==='repeat-sni-drift', stockHealth=fault==='post-node-health'||fault==='same-tag-health-drift';
    const trust=[], stageRoster=[];
    let servedLeaf=matchingLeaf;
    if(sniDrift||removal)Object.assign(links[0],{tunnelSecurity:'tls',rebuildTlsServerName:tunnelName});
    if(stockHealth)Object.assign(card,{status:'online',onlineUsers:4,healthFailures:2});
    let settings=null;
    if(fault==='post-options'){
        const ingest='fixture-only-access-log-token';
        card.xray.accessLogs={ingestTokenHash:digest(ingest),ingestTokenEncrypted:require('../cryptoService').encrypt(ingest)};
    }
    const users=[client];
    const composition={nodes:cards,links,controlPlaneAddresses:cards.map(n=>n.ip),
        followRelayStates:productionTopology?[relayState]:[],
        usersByNode:new Map([[P,users]])};
    const files=new Map(composeRebuildProfiles(composition).map(({nodeId,profile,config})=>[`${nodeId}:${profile}`,{
        bytes:JSON.stringify(config,null,nodeId===Q?2:undefined),generation:1}]));
    const file=(n,p='main')=>files.get(`${n}:${p}`);
    const pin=(n,p='main')=>[digest(file(n,p).bytes),['1','2',String(file(n,p).generation)]];
    const replace=(n,p,bytes)=>files.set(`${n}:${p}`,{bytes,generation:file(n,p).generation+1});
    for(const row of links){
        row.rebuildApplyEpoch='a'.repeat(32);row.rebuildApplied=appliedLink(row);
        row.rebuildAppliedMainSha256=pin(row.portalNode)[0];
    }
    let config=JSON.stringify(buildAgentConfig(card,token,62080,61000,true),null,2);
    if(removal)Object.assign(card,prepareExtraPublication(card,JSON.parse(file(P).bytes),
        {nodeId:P,added:[extra.inboundTag],removed:[],edited:[]}).update.$set);
    if(retainedScoped)Object.assign(card,prepareExtraPublication(card,JSON.parse(file(P).bytes),
        {nodeId:P,added:[retainedExtra.inboundTag],removed:[],edited:[]}).update.$set);
    const initialConfig=config;
    const oldMain=file(P).bytes, events=[], acquisitions=[], stages=new Map(), publishedMain=[];
    let active=true, agent=13, xray=14, configGen=3, held=false, lost=false, retained=false, session, writes, mainPublished=false, readerLost=false;
    const warnings=[];
    load(t,'../../utils/logger',{debug(){},info(){},error(){},warn(message){
        if(message.startsWith('{"event":"rebuild.membership.unknown",'))warnings.push(JSON.parse(message));
    }});
    let recoveringPanel=false, carrier=false, recoveryProbe;
    const journalRows=new Map(), lockRows=new Map(), legacyRows=new Map(), legacyOplog=[];
    let pendingCard;
    const carrierPin=['acbd1f83-4512-43c8-a319-587e58866577','1','2','100','20','3'];
    const owns=()=>{assert.ok(held||durable||removal&&lockRows.has('apply')||recoveringPanel);if(!recoveringPanel)assert.ok(topologyIds.every(n=>nodeLockVerifier(n)()));};
    const originalPeer=[...files].filter(([name])=>!name.startsWith(`${P}:`)).map(([key,value])=>[key,{...value}]);
    const ports={main:'/usr/local/etc/xray/config.json',bridge:'/usr/local/etc/xray-bridge/config.json'};
    const profile=cmd=>cmd.includes('xray-bridge')?'bridge':'main';
    class FixtureSSH {
        constructor(node,options){this.id=String(node._id);this.options=options;}
        async connect(){owns();}
        async connectDirectOnce(timeout){
            owns();assert.ok(productionTopology&&this.id===B);
            onRelayConnect?.(timeout);
            return Object.assign((cmd,opts)=>this.exec(cmd,opts,true),{verifyConnection:()=>true});
        }
        async connectApplyOnce(){owns();
            if(removal)assert.equal(this.options.expectedHostKeySha256,'e'.repeat(64));
            return Object.assign((cmd,opts)=>this.exec(cmd,opts,true),{
            verifyConnection:()=>!readerLost&&!(fault==='post-reader-lost'&&mainPublished),
            ...((durable||removal)&&{async openHeld(cmd,{verifyBeforeFrame}){
                assert.ok(cmd.includes("'hold'"));assert.equal(carrier,false);carrier=true;
                return {async request(x){assert.deepEqual(x,['ready']);assert.equal(await verifyBeforeFrame(),true);return carrierPin;},
                    async finish(){carrier=false;},async abortAndDrain(){carrier=false;}};
            }}),
        });}
        async execMembershipRecovery(cmd,opts,verify,verifyCurrent){
            assert.equal(typeof verify,'function');
            assert.ok(cmd.startsWith('set -eu; c3_recovery_wire='));
            assert.ok(Buffer.isBuffer(opts.stdin)||typeof opts.stdin==='string');
            assert.equal(opts.stdin.toString(),recoveryPermit);
            // Model the permit being handed over only after the opened
            // channel's authority check. Do not run the remote shell here.
            if(fault==='recovery-owner-lost')lost=true;
            if(fault==='recovery-binding-lost')card.xray.agentPort=62081;
            assert.equal(await verify(),true);
            if(fault==='recovery-reader-at-handoff')readerLost=true;
            if(verifyCurrent()!==true){events.push('recovery-handoff-refused');throw new Error('handoff refused');}
            return this.exec(cmd,opts,false,true);
        }
        async exec(cmd, opts, reader=false, recovering=false){
            owns();const n=this.id;
            assert.ok(!cmd.includes(token));
            if((durable||removal)&&cmd.includes('def proc_birth(pid):')){
                if(cmd.includes("'drained' '")&&reader){await recoveryProbe?.();return carrier?{code:75,stderr:'',stdout:''}:ok('drained\n');}
                assert.equal(carrier,true);
                if(durable)assert.equal(journalRows.get(lockRows.get('apply').membershipOperation)?.status,'unknown',
                    'intent precedes each mutation');
                else assert.equal(lockRows.get('apply').allowStaleUnlock,false);
                const marker=`'${carrierPin.at(-1)}' '`;
                cmd=cmd.slice(cmd.indexOf(marker)+marker.length,-1).replaceAll("'\\''", "'");
            }
            if(cmd===READ_CHAIN){
                assert.ok((sniDrift||removal&&reader)&&n===P&&active);assert.equal(opts.stdin,undefined);
                if(fault==='remove-trust')servedLeaf=differentLeaf;
                trust.push(servedLeaf===matchingLeaf?'listener':'listener-different-san');
                return ok(servedLeaf);
            }
            if(cmd===VERIFY_CHAIN){
                assert.ok((sniDrift||removal&&reader)&&n===B&&active);
                assert.equal(opts.stdin,`DNS\n${tunnelName}\n${matchingLeaf}`);
                trust.push('dialer');return ok();
            }
            if(cmd==='/usr/local/bin/xray version')return ok('Xray 25.12.8 fixture\n');
            if((productionTopology&&n===B||removal&&reader)&&cmd.includes('/etc/machine-id'))return ok(`${machineId}\n`);
            if(cmd.includes('/usr/local/bin/xray api lsrules'))return ok('{}');
            if(cmd.startsWith('if test -f '))return ok(file(n,profile(cmd)).bytes);
            if(cmd.includes('from contextlib import ExitStack'))return ok(JSON.stringify(cmd.endsWith(` ${ports.main} ${ports.bridge}`)?
                [pin(n),pin(n,'bridge')]:[pin(n,'bridge')]));
            if(removal&&cmd.includes('rebuild-removal-listeners')){
                assert.ok(reader&&n===P&&active);
                const live=JSON.parse(file(P).bytes);
                const installed=live.inbounds.some(row=>row.tag===extra.inboundTag&&row.port===8443);
                assert.ok(live.inbounds.some(row=>row.port===443));
                assert.ok(cmd.endsWith(` ${xray} 8443 ${Number(installed)} 443`));
                return ok('verified\n');
            }
            if(cmd.endsWith(' 62080 agent-config-pin')||cmd.endsWith(' 62080 membership-recovery')){
                assert.ok(reader&&active);const [main,generation]=pin(n), agentConfig=['1','2',String(configGen)];
                if(fault==='runtime-proof'&&mainPublished)return ok('{}');
                return ok(JSON.stringify({main,generation,xray:[xray,'a'.repeat(32)],agent:[agent,'b'.repeat(32),100+agent],
                    agentConfig,agentConfigPin:{sha256:digest(config),generation:agentConfig,metadata:[384,0,0]},
                    ...(cmd.endsWith(' membership-recovery')&&{xrayLoadedMain:true}),
                    metadata:[416,0,0],tls:true,token:digest(token),flows:JSON.parse(config).inbounds.map(({tag,flow})=>[tag,flow])}));
            }
            if(cmd.endsWith('exec /usr/bin/sha256sum -- /etc/cc-agent/config.json')){
                assert.ok(reader&&!active);
                const sha=mainPublished&&['post-config-pin','post-recovery-failed','recovery-owner-lost','recovery-binding-lost','recovery-reader-at-handoff',
                    'recovery-health-refused'].includes(fault)?'0'.repeat(64):digest(config);
                return ok(`${sha}  /etc/cc-agent/config.json\n`);
            }
            assert.ok(!recoveringPanel&&!reader&&(removal||edited||unchanged||n===P),'only the stock writers may write');
            if(cmd.includes(' stop cc-agent.service;')){
                if(fault==='stop-unconfirmed-before-effect')throw Error('modeled lost unexecuted STOP');
                events.push('stop');active=false;
                if(!removal)replace(P,'main',JSON.stringify(JSON.parse(file(P).bytes),null,2));
                if(fault==='owner-loss')lost=true;
                return ok();
            }
            if(cmd.includes(' start cc-agent.service;')){
                if(fault==='stop-unconfirmed-before-effect')return {code:1};
                if(!recovering){
                    assert.equal(opts.stdin,undefined);
                    assert.ok(cmd.startsWith('set -eu; state=$('));
                }
                events.push('start');
                if(['post-recovery-failed','start-lost'].includes(fault))return {code:1};
                active=true;agent++;return ok();
            }
            if(cmd.includes('cc-agent/config.json.rebuild-')){
                assert.equal(active,false);assert.ok(Buffer.isBuffer(opts.stdin));
                assert.ok(cmd.includes(digest(config)));
                assert.equal(opts.stdin.toString(),JSON.stringify(buildAgentConfig(card,token,62080,61000,true),null,2));
                events.push('agent-config');if(fault==='config-cas')return {code:1};
                config=opts.stdin.toString();configGen++;
                if(fault==='config-reply-lost')throw Error('lost synthetic config reply after rename');
                if(fault==='post-written-node-edit')card.name='changed non-telemetry field';
                return ok();
            }
            const p=profile(cmd);
            if(cmd.startsWith('systemctl show -p LoadState'))return ok('loaded\n');
            if(cmd.startsWith('systemctl show -p ExecStart'))return ok(`{ path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${ports[p]} ; }`);
            if(cmd.includes('xray run -test -config')){
                assert.ok(edited||unchanged||!active||removal&&n===B);events.push(`stage-${p}`);
                if(removal&&n===P&&fault==='remove-stage')return {code:1};
                stages.set(`${n}:${p}`,String(opts.stdin));
                if(fault==='same-tag-health-drift'){
                    stageRoster.push(`${n}:${p}`);
                    // Publish via stock Sync after validation of the final
                    // stage, before the repeated authority read or any put.
                    if(stages.size===ids.length*2)await sync.getXrayOnlineUsers(card);
                }
                return ok();
            }
            if(cmd.startsWith('systemctl stop xray-bridge')){
                events.push('put');if(fault==='put-lost')throw Error('synthetic lost first live reply');return ok();
            }
            if(cmd.includes('mv -fT')){
                replace(n,p,stages.get(`${n}:${p}`));
                if(n===P&&p==='main')publishedMain.push(JSON.parse(file(n,p).bytes));
                return ok();
            }
            if(cmd.startsWith('systemctl enable xray.service')){
                if(!removal||n===P){xray++;mainPublished=true;}
                if(fault==='post-options')settings={accessLogs:{enabled:true,ingestUrl:'https://log.offline.invalid/fixture'}};
                if(fault==='post-snapshot')links[0].tunnelPort++;
                if(fault==='post-node-edit')card.name='changed non-telemetry field';
                if(fault==='post-binding')card.xray.agentPort=62081;
                if(fault==='post-node-health')await sync.getXrayOnlineUsers(card);
                return ok();
            }
            if(cmd.startsWith('systemctl enable xray-bridge')||cmd.startsWith('systemctl disable xray-bridge'))return ok();
            if(cmd.startsWith('rm -f -- ')){
                if(fault==='mark-cleanup-lost'&&n===P)throw Error('private stage cleanup reply lost');
                stages.delete(`${n}:main`);stages.delete(`${n}:bridge`);events.push('dispose');return ok();
            }
            assert.fail('unexpected fixture SSH command');
        }
        disconnect(){}
    }
    load(t,'../nodeSSH',FixtureSSH);
    if(productionTopology){
        const direct=require('../rebuildRelayDirect');
        load(t,'../rebuildRelayDirect',{...direct,async applyRelayNetwork(_run,id,state,action){
            owns();assert.equal(id,machineId);assert.deepEqual(state,relayState);assert.equal(action,'check-apply-network');return true;
        }});
    }
    const storage=require('../rebuildMainStorage'), directory=mkdtempSync(join(tmpdir(),'ordinary-membership-'));
    t.after(()=>rmSync(directory,{recursive:true,force:true}));
    storage.initializeRebuildMainStorage(directory);
    load(t,'../rebuildMainAuthority',source('../rebuildMainAuthority',{'./rebuildMainStorage':{...storage,
        PATHS:Object.fromEntries(Object.keys(storage.PATHS).map(key=>[key,join(directory,'rebuild-main',key)]))}}));
    load(t,'../../models/settingsModel',{findById:()=>query(settings)});
    load(t,'../cascadeService',{_invalidateTopologyCache(){events.push('topology');}});
    const collection=rows=>{
        const readRow=filter=>{
            const row=rows.get(filter._id);
            return row&&Object.entries(filter).every(([key,value])=>key==='$expr'
                ? isDeepStrictEqual(row,value.$eq[1].$literal):value?.$exists===false
                    ? !Object.hasOwn(row,key):isDeepStrictEqual(row[key],value))?row:null;
        };
        const stage=(action,options)=>options?.session?writes.push(action):action();
        async function updateOne(filter,update,options){
            const row=readRow(filter);
            if(row)stage(()=>{Object.assign(row,structuredClone(update.$set??{}));for(const key of Object.keys(update.$unset??{}))delete row[key];},options);
            return {acknowledged:true,matchedCount:Number(!!row),modifiedCount:Number(!!row)};
        }
        return {async findOne(filter){return structuredClone(readRow(filter));},updateOne,updateMany:updateOne,
            async insertOne(row, options){
                if(rows.has(row._id))throw Object.assign(new Error('duplicate'),{code:11000});
                stage(()=>rows.set(row._id,structuredClone(row)),options);return {acknowledged:true};
            },async deleteMany(filter,options){
                const row=readRow(filter);if(row)stage(()=>rows.delete(row._id),options);
                return {acknowledged:true,deletedCount:Number(!!row)};
            }};
    };
    const lockCollection=collection(lockRows), journalCollection=collection(journalRows), legacyCollection=collection(legacyRows);
    const release=lockCollection.deleteMany;
    lockCollection.deleteMany=async (filter,options)=>{
        if(fault==='mark-release-lost'){
            assert.equal(stages.size,0);
            assert.equal(carrier,false);
            await release(filter,options); // Release can land without an ACK.
            throw Error('private lost release ACK');
        }
        return release(filter,options);
    };
    const mainRecoveryCollection=collection(new Map());
    const chainDraftCollection=collection(new Map());
    const db={
        collection(name){assert.equal(name,'c3_rebuild_locks');return lockCollection;},
        db:{databaseName:'fixture',collection(name){
            if(name==='rebuild_operations')return legacyCollection;
            if(name==='c3_rebuild_main_recovery')return mainRecoveryCollection;
            if(name==='c3_rebuild_chain_drafts')return chainDraftCollection;
            assert.equal(name,'c3_rebuild_membership_operations');return journalCollection;
        },client:{db(name){
            if(name==='admin')return {async command(){return {optimes:{lastCommittedOpTime:{ts:legacyOplog.at(-1).ts}}};}};
            assert.equal(name,'local');
            return {collection(){return {
                async findOne({op}){return legacyOplog.find(row=>row.op===op)??null;},
                find(){return {sort(){return this;},limit(){return this;},async toArray(){return legacyOplog;}};},
            };}};
        }}},
        async startSession(){
            writes=[];pendingCard=undefined;let inTransaction=false;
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
        if(record==='stamp-source'&&!removal){
            assert.equal(filter.rebuildApplyEpoch,row.rebuildApplyEpoch);
            assert.equal(filter.rebuildAppliedMainSha256,row.rebuildAppliedMainSha256);
            assert.equal(filter.lifecycle,null);
        }
        const prior=filter[publicationField];
        if(prior){assert.equal(Object.hasOwn(row,publicationField),prior.$exists);assert.deepEqual(row[publicationField],prior.$eq);}
        const patch=structuredClone(delta.$set??{});
        if(delta.$set?.[PIN_FIELD]){
            assert.equal(record,'save-receipt');
            assert.deepEqual(filter[PIN_FIELD],{$eq:row[PIN_FIELD],$exists:true});
            if(fault==='pin-write-missed')delete patch[PIN_FIELD];
            pendingCard={...structuredClone(row),...patch};
        }
        if(removal&&prior){
            pendingCard={...structuredClone(row),...patch};
            for(const key of Object.keys(delta.$unset??{}))delete pendingCard[key];
        }
        events.push(record);
        writes.push(()=>{Object.assign(row,patch);for(const key of Object.keys(delta.$unset??{}))delete row[key];});
        return {acknowledged:true,matchedCount:1,modifiedCount:1};
    };
    let ownerRow;
    const realLock=ordinaryLock?makeLocks(lockCollection):sniDrift&&makeLocks({
        async insertOne(row){assert.equal(ownerRow,undefined);ownerRow=row;return {acknowledged:true};},
        async findOne(filter){return ownerRow?._id===filter._id&&ownerRow.token===filter.token?ownerRow:null;},
        async deleteMany(filter,options){
            const {_id,token,allowStaleUnlock}=ownerRow;
            if(allowStaleUnlock)assert.deepEqual(filter,{_id,token});
            else{
                assert.deepEqual(filter,{_id,token,allowStaleUnlock:false,cutover:{$exists:false}});
                assert.equal(options.writeConcern.w,'majority');
            }
            ownerRow=undefined;return {acknowledged:true,deletedCount:1};
        },
    });
    const lock={async run(fn, options){
        assert.equal(held,false);assert.equal(retained,false);held=true;acquisitions.push(options);
        const invoke=(verify,retain)=>fn(verify,()=>{retained=true;retain?.();});
        try{return realLock?await realLock.run(invoke,options):await invoke(()=>{assert.ok(held);return !lost;});}
        finally{held=false;}
    }};
    const Node={db,find:()=>query(cards),findOne:({_id})=>{
        const read=query(cards.find(n=>n._id===_id));
        return {...read,select(fields){if(fields.includes(`+${PIN_FIELD}`)||removal&&fields===`+${publicationField}`)this.readPins=true;return this;},
            session(current){assert.equal(current,session);this.inTransaction=true;return this;},
            async lean(){
                if(this.readPins&&this.inTransaction){
                    assert.equal(pendingCard?._id,_id);
                    events.push('read-pins');
                    return structuredClone(pendingCard);
                }
                if(removal&&this.readPins){
                    events.push('publication-readback');
                    if(fault==='drop-readback')return null;
                }
                return read.lean();
            }};
    },
        findById:id=>query(cards.find(n=>n._id===id)),updateOne:update(cards,'save-receipt'),
        async findOneAndUpdate(filter,delta){
            owns();assert.ok(stockHealth);assert.equal(active,fault==='same-tag-health-drift');assert.equal(filter._id,P);
            if(filter.status==='online'){
                assert.deepEqual(delta,{$set:{status:'offline',onlineUsers:0}});
                const old={...card};Object.assign(card,delta.$set,{updatedAt:new Date(2)});
                events.push('online-publication');return old;
            }
            assert.deepEqual(Object.keys(delta.$set).sort(),['agentStatus','lastError']);
            assert.equal(delta.$set.agentStatus,'offline');assert.deepEqual(delta.$inc,{healthFailures:1});
            const old={...card};Object.assign(card,delta.$set,{healthFailures:card.healthFailures+1,updatedAt:new Date(1)});
            events.push('health-publication');
            return old;
        }};
    const sync=source('../syncService',{'../models/hyUserModel':{find:()=>query(users)},'../models/hyNodeModel':Node,
        './rebuildMode':{isRebuildEnabled:()=>true},'../utils/logger':{warn(){}},
        '../utils/helpers':{invalidateNodesCache:async()=>{}},
        axios:async options=>{
            if(stockHealth&&['/xray-health','/info'].some(path=>options.url.endsWith(path))){
                owns();assert.equal(active,fault==='same-tag-health-drift');assert.equal(options.method,'GET');
                throw Object.assign(new Error('synthetic health probe refusal'),{code:'ECONNREFUSED'});
            }
            owns();assert.ok(active);assert.equal(options.proxy,false);
            assert.equal(options.headers.Authorization,`Bearer ${token}`);
            if(options.url.endsWith('/health')){
                events.push('health');assert.equal(options.method,'GET');
                assert.equal(options.url,`https://${card.ip}:62080/health`);
                if(healthProbe)return healthProbe(options);
                return {status:fault==='recovery-health-refused'?401:fault==='health'?204:200};
            }
            assert.equal(options.url,`https://${card.ip}:62080/sync`);assert.equal(options.method,'POST');
            assert.deepEqual(options.data.users,users.map(u=>({id:u.xrayUuid,email:u.userId,
                flow:productionTopology?'xtls-rprx-vision':''})));events.push('sync');
            if(fault==='sync-lost')throw Error('lost synthetic sync reply');
            const main=JSON.parse(file(P).bytes);
            if(fault==='readback')main.inbounds.find(row=>row.tag==='vless-in').settings.clients=[];
            // The resolver requires the exact original target bytes. The
            // dedicated pin-write fault leaves a byte-stable no-op sync.
            if(fault!=='pin-write-missed')replace(P,'main',JSON.stringify(main,null,2));
            return {status:200,data:JSON.stringify({added:0,removed:0,errors:0,total:users.length})};
        }});
    sync._getUsersForNode=async node=>String(node._id)===P?users:[];
    const newService=()=>require('../rebuildService').createRebuildService({env,locks:durable||removal?makeLocks(lockCollection):lock,Node,sync,
        Link:{db,find:()=>query(links),updateOne:update(links,'stamp-source'),async deleteMany(filter,options){
            assert.ok(removal);owns();assert.equal(options.session,session);assert.equal(session.inTransaction(),true);
            assert.deepEqual(filter,{_id:{$in:[L]}});assert.deepEqual(links.map(row=>row._id),[L]);
            events.push('delete');writes.push(()=>links.splice(0,1));
            return {acknowledged:true,deletedCount:1};
        }},
        State:{db,find:()=>query(productionTopology?[relayState]:[])},L2tpUser:{db},
        assertNoRelayAccountIntent:async()=>{},cache:{async invalidateNodes(){events.push('nodes');},
            async invalidateAllSubscriptions(){events.push('subscriptions');}}});
    const service=newService(), context={id:randomUUID(),binding:'fixture-session-binding'};
    const run=(preview,consent={})=>service.execute({nodeId:P,nodeSelection:true,preview,...consent,
        ...(durable&&!preview&&{membershipRecovery:context}),
        ...(sniDrift&&!preview&&{progress:{advance(phase){
            // The coordinator has rebuilt and accepted the real consent and
            // completed admission. Change only the ensuing listener reply.
            if(phase==='prepare'){trust.push('rotate');servedLeaf=differentLeaf;}
        }}})});
    const consent=preview=>({expectedPreview:preview.previewId,acceptClientChanges:preview.acceptClientChanges});
    if(removal)card.xray.extraInbounds=[];
    else if(edited)card.port=444;else if(!unchanged)card.xray.extraInbounds.push(addedExtra);
    return {run,consent,card,cards,links,events,acquisitions,originalPeer,oldMain,initialConfig,file,pin,stages,publishedMain,users,warnings,trust,stageRoster,
        context,journalRows,lockRows,lockCollection,legacyRows,legacyOplog,liveService:service,setProbe:fn=>{recoveryProbe=fn;},setFault:value=>{fault=value;},composition,
        restart:()=>{recoveringPanel=true;return newService();},
        peer:()=>[...files].filter(([name])=>!name.startsWith(`${P}:`)),config:()=>config,retained:()=>retained,active:()=>active};
}

for(const scenario of ['all ACKs','peer mark lost','release ACK lost']){
    test(`mounted exact Membership DELETE MAIN roster: ${scenario}`,async t=>{
        const {configureMainDrift}=require('../mainDrift');
        const {base,mount,persistence}=require('./helpers/rebuildOperationFixture');
        const f=fixture(t,{removal:true});
        const app=await mount(t,f.liveService,persistence().operations);
        const preview=await app.send(`${base}/rebuild/preview`,{method:'POST',body:{linkId:L,remove:true}}).result;
        assert.equal(preview.status,200);
        assert.equal(preview.body.clientChangesConfirmable,true);
        const roster=[P,B].sort(), attempts=[], confirmed=[], revisions=new Map();
        const preimages=roster.map(id=>[f.pin(id),f.pin(id,'bridge')]);
        configureMainDrift({collection(){return {
            async findOne(){return null;},
            async updateMany({_id,$expr},{$set},options){
                if(!options.upsert){
                    confirmed.push([_id,$expr.$eq[1].$literal,$set.basis]);
                    return {acknowledged:true,matchedCount:1,modifiedCount:1,upsertedCount:0,upsertedId:null};
                }
                attempts.push([_id,[...f.events],options.writeConcern.w]);
                revisions.set(_id,$set.revision);
                if(_id===B&&scenario!=='all ACKs')throw Error('private lost peer mark ACK');
                return {acknowledged:true,matchedCount:0,modifiedCount:0,upsertedCount:1,upsertedId:_id};
            },
        };}},{enabled:true});
        t.after(()=>configureMainDrift());
        if(scenario==='release ACK lost')f.setFault('mark-release-lost');
        const response=await app.send(`${base}/links/${L}`,{method:'DELETE',id:randomUUID(),body:f.consent(preview.body)}).result;
        assert.deepEqual(attempts.sort(([a],[b])=>a.localeCompare(b)),roster.map(id=>[id,[],'majority']));
        assert.equal(new Set(revisions.values()).size,1);
        assert.equal(f.lockRows.size,0);
        assert.equal(f.stages.size,0);
        if(scenario==='all ACKs'){
            assert.equal(response.status,200);
            assert.equal(response.body.deleteOutcome,'applied');
            assert.deepEqual(confirmed, [B,P].map(id=>[id,revisions.get(id),'readback']));
            assert.deepEqual(f.links,[]);
        }else{
            assert.deepEqual(f.events,[]);
            assert.deepEqual(confirmed,[]);
            assert.deepEqual(roster.map(id=>[f.pin(id),f.pin(id,'bridge')]),preimages);
            assert.deepEqual(f.links.map(row=>row._id),[L]);
            assert.equal(response.status,409);
            assert.deepEqual([response.body.error.code,response.body.deleteOutcome,response.body.error.handbackConfirmed],scenario==='peer mark lost'
                ?['C3_MAIN_DRIFT_MARK_UNCONFIRMED','not-dispatched',true]:['REBUILD_LOCK_RELEASE_UNCONFIRMED','unknown',undefined]);
        }
    });
}

for(const scenario of ['acknowledged handback','unconfirmed handback','unconfirmed cleanup','borrowed lock']){
    test(`mounted ordinary Apply MAIN mark refusal: ${scenario}`,async t=>{
        const {configureMainDrift}=require('../mainDrift');
        const {base,mount,persistence}=require('./helpers/rebuildOperationFixture');
        const borrowed=scenario==='borrowed lock',cleanupLost=scenario==='unconfirmed cleanup';
        const f=fixture(t,{edited:!borrowed,unchanged:borrowed,ordinaryLock:true});
        const app=await mount(t,f.liveService,persistence().operations,{find:()=>query(f.links)});
        const selector=borrowed?{}:{nodeId:P};
        const preview=await app.send(`${base}/rebuild/preview`,{method:'POST',body:selector}).result;
        assert.equal(preview.status,200,preview.body.error?.code);
        if(borrowed)assert.equal(preview.body.allowed,true);
        else assert.equal(preview.body.clientChangesConfirmable,true);
        const attempts=[];
        configureMainDrift({collection(){return {
            async findOne(){return null;},
            async updateMany({_id}){
                attempts.push(_id);
                if(_id===P)throw Error('private lost mark ACK');
                return {acknowledged:true,matchedCount:0,modifiedCount:0,upsertedCount:1,upsertedId:_id};
            },
        };}},{enabled:true});
        t.after(()=>configureMainDrift());
        if(scenario==='unconfirmed handback')f.setFault('mark-release-lost');
        if(cleanupLost)f.setFault('mark-cleanup-lost');
        const response=await app.send(`${base}/topology/deploy`,{method:'POST',id:randomUUID(),
            body:{...selector,...(borrowed?{expectedPreview:preview.body.previewId}:f.consent(preview.body))}}).result;
        assert.equal(response.status,409);
        assert.deepEqual(attempts.sort(),[...ids].sort(),JSON.stringify([response.body.error?.code,f.events]));
        const uncertainCode=scenario==='unconfirmed handback'?'REBUILD_LOCK_RELEASE_UNCONFIRMED':cleanupLost?'REBUILD_TRANSPORT_CLEANUP_FAILED':null;
        assert.deepEqual([response.body.error.code,response.body.applyOutcome,response.body.error.handbackConfirmed],uncertainCode
            ?[uncertainCode,'unknown',undefined]:['C3_MAIN_DRIFT_MARK_UNCONFIRMED','not-dispatched',true]);
        assert.deepEqual(f.events,[...ids.flatMap(()=>['stage-main','stage-bridge']),...ids.filter(id=>!cleanupLost||id!==P).map(()=>'dispose')]);
        assert.deepEqual([...f.stages.keys()],cleanupLost?[`${P}:main`,`${P}:bridge`]:[]);
        assert.equal(f.lockRows.size,0);
    });
}

for(const fault of [undefined,'remove-stage','put-lost','lost-commit','drop-readback']){
    test(`protected P→R removal with stock service: ${fault??'applied'}`,async t=>{
        const f=fixture(t,{removal:true,fault});
        const request={linkId:L,remove:true}, execute=input=>f.liveService.execute({...request,...input});
        const original=structuredClone(f.links);
        assert.deepEqual(f.card.xray.extraInbounds,[]);
        assert.ok(JSON.parse(f.file(P).bytes).inbounds.some(row=>row.port===8443));
        const preview=await execute({preview:true});
        assert.equal(preview.clientChangesConfirmable,true,JSON.stringify(preview));
        assert.match(preview.acceptClientChanges,/^[a-f0-9]{64}$/);
        assert.deepEqual(f.trust,['listener','dialer']);
        assert.deepEqual(f.events,[]);
        assert.equal(f.lockRows.size,0);
        const steps=[], plans=[];
        const progress={advance:step=>steps.push(step), plan:plan=>plans.push(plan)};
        const apply=()=>execute({preview:false,...f.consent(preview),progress});
        if(['put-lost','lost-commit','drop-readback'].includes(fault)){
            await assert.rejects(apply(),{code:'REBUILD_DELETE_OUTCOME_UNKNOWN',retryAllowed:false});
            assert.equal(f.lockRows.get('apply').allowStaleUnlock,false);
            await assert.rejects(apply(),{code:'REBUILD_BUSY'});
        }else{
            const result=await apply();
            if(fault==='remove-stage')assert.equal(result.status,'not-dispatched');
            else {
                assert.equal(result.allowed,true);
                assert.deepEqual(steps, ['servers','profiles','recheck','prepare','agent-stop','prepare','publish',
                    'main-publication','agent-start','agent-reconcile','verify','prepare','publish','verify','verify','settle','finish']);
                assert.deepEqual(plans,[steps.slice(2)]);
            }
            assert.equal(f.lockRows.size,0);
        }
        if(!fault||fault==='lost-commit'||fault==='drop-readback'){
            assert.deepEqual(f.links,[]);
            assert.equal(Object.hasOwn(f.card,publicationField),false);
            assert.deepEqual(JSON.parse(f.config()).inbounds.map(row=>row.tag),['vless-in']);
            const target=composeRebuildProfiles({...f.composition,links:[]});
            for(const {nodeId,profile,config} of target)assert.deepEqual(JSON.parse(f.file(nodeId,profile).bytes),config);
            const transaction=f.events.filter(event=>['save-receipt','read-pins','delete','commit',
                'publication-readback','nodes','subscriptions','topology'].includes(event));
            assert.deepEqual(transaction,['save-receipt','read-pins','delete','commit',
                ...(fault==='lost-commit'?[]:['publication-readback']),...(fault?[]:['nodes','subscriptions','topology'])]);
        }else{
            assert.deepEqual(f.links,original);
            assert.equal(f.card[publicationField].extras[0].client.port,8443);
            assert.equal(f.file(P).bytes,f.oldMain);
            assert.deepEqual(f.peer(),f.originalPeer);
            assert.equal(f.config(),f.initialConfig);
            assert.equal(f.active(),fault==='remove-stage');
            assert.equal(f.events.includes('commit'),false);
        }
    });
}

test('protected P→R removal refuses certificate drift before any effects',async t=>{
    const f=fixture(t,{removal:true});
    const request={linkId:L,remove:true};
    const preview=await f.liveService.execute({...request,preview:true});
    assert.equal(preview.clientChangesConfirmable,true);
    f.setFault('remove-trust');
    await assert.rejects(f.liveService.execute({...request,preview:false,...f.consent(preview)}),
        {code:'REBUILD_CLIENT_CHANGE'});
    assert.deepEqual(f.trust,['listener','dialer','listener-different-san']);
    assert.deepEqual(f.events,[]);
    assert.equal(f.lockRows.size,0);
    assert.deepEqual(f.links.map(row=>row._id),[L]);
    assert.equal(f.file(P).bytes,f.oldMain);
    assert.equal(f.config(),f.initialConfig);
});

test('production Default Add and Drop with installed relay, draft pin pairs and a TCP REALITY extra', async t => {
    const f=fixture(t,{productionTopology:true});
    assert.equal(hasPossiblyAppliedRelayExitPins(f.card[PIN_FIELD]),false);
    assert.equal(JSON.parse(f.oldMain).routing.rules.at(-1).outboundTag,`rebuild-rp-egress-${PA.slice(-8)}`);
    const preview=await f.run(true);
    assert.equal(preview.transitBlocked,undefined);
    assert.equal(preview.clientChangesConfirmable,true);
    assert.equal(isOrdinaryMembershipConsent({nodeId:P,...f.consent(preview)}),true);
    assert.deepEqual(f.events,[]);
    assert.equal((await f.run(false,f.consent(preview))).allowed,true);
    assert.deepEqual(JSON.parse(f.config()).inbounds,[{tag:'vless-in',flow:'xtls-rprx-vision'},
        {tag:'vless-extra-1',flow:'xtls-rprx-vision'}]);
    assert.deepEqual(f.card[publicationField].extras.map(row=>row.tag),['vless-extra-1']);
    assert.deepEqual(f.peer(),f.originalPeer);
    // The next Save reuses the installed tag and the membership writer's
    // actual publication and source SHA. Qualify the scoped plan without
    // executing any of its native windows in this fixture.
    const previousExtras=f.card.xray.extraInbounds;
    f.card.xray.extraInbounds=previousExtras.map(row=>({...row,relayExitNodeId:G}));
    const composition={...f.composition,links:f.links.map(({rebuildApplied,rebuildAppliedExit,...row})=>row)};
    const current=f.cards.flatMap(({_id:nodeId})=>['main','bridge'].map(profile=>{
        const [sha256,generation]=f.pin(nodeId,profile);
        return {nodeId,profile,sha256,generation:generation.join(':'),bytes:Buffer.from(f.file(nodeId,profile).bytes)};
    }));
    const target=composeRebuildProfiles(composition).map(({config,...slot})=>({...slot,bytes:Buffer.from(JSON.stringify(config))}));
    const { deriveOrdinaryScopedStageImages }=require('../rebuildOrdinaryScopedStageImages');
    const images=deriveOrdinaryScopedStageImages({portalId:P,inboundTag:'vless-extra-1',admissionSha256:'a'.repeat(64),
        previousExtras,links:f.links,composition,current,before:current.map(({bytes,...pin})=>pin),target,
        nodes:f.cards.map(({_id:id,cascadeRole:role})=>({id,role,...(id===B&&{direct:'b'.repeat(64)})}))});
    assert.ok(images,'qualify the actual Add readback as the scoped predecessor');
    const plan=require('../rebuildOrdinaryScopedApply').planOrdinaryScopedActivation(images.plannerInput);
    assert.deepEqual(plan?.steps.map(({nodeId,phase})=>({nodeId,phase})),[{nodeId:P,phase:'cutover'}]);
    assert.equal(images.cutover.after.outboundTag,`rebuild-rp-egress-${PB.slice(-8)}`);
    f.card.xray.extraInbounds=[];
    const drop=await f.run(true);
    assert.equal(drop.clientChangesConfirmable,true);
    assert.equal((await f.run(false,f.consent(drop))).allowed,true);
    assert.equal(Object.hasOwn(f.card,publicationField),false);
    assert.deepEqual(JSON.parse(f.file(P).bytes),JSON.parse(f.oldMain));
    assert.deepEqual(f.peer(),f.originalPeer);
});

for(const dedicatedCarrier of [false,true]){
    test(`production Default Add and Drop preserve the installed ${dedicatedCarrier?'dedicated':'shared'} relay route`, async t => {
        const f=fixture(t,{productionTopology:true,retainedScoped:true,dedicatedCarrier,durable:true});
        const relayMain=JSON.parse(f.file(B).bytes);
        assert.equal(relayMain.routing.rules.some(row=>row.ruleTag?.startsWith('rebuild-policy-transit-')),dedicatedCarrier);
        const priorReceipt=structuredClone(f.card[publicationField]);
        const add=await f.run(true);
        assert.equal(add.transitBlocked,undefined);
        assert.equal(add.clientChangesConfirmable,true);
        assert.deepEqual(f.events,[]);
        assert.equal((await f.run(false,f.consent(add))).allowed,true);
        assert.deepEqual(f.peer(),f.originalPeer);
        assert.deepEqual(f.card[publicationField].extras[0],priorReceipt.extras[0]);
        f.card.xray.extraInbounds.pop();
        f.context.id=randomUUID();
        const drop=await f.run(true);
        assert.equal(drop.clientChangesConfirmable,true);
        assert.equal((await f.run(false,f.consent(drop))).allowed,true);
        assert.deepEqual(JSON.parse(f.file(P).bytes),JSON.parse(f.oldMain));
        assert.deepEqual(f.peer(),f.originalPeer);
        assert.deepEqual(f.card[publicationField],priorReceipt);
        assert.deepEqual(f.card[PIN_FIELD],[PB,BG]);
        assert.deepEqual([...f.journalRows.values()].map(row=>row.status),['succeeded','succeeded']);
    });
}

// Feed the complete HTTP report to the shipped EJS labels and controller.
// Only the browser dialog and its two explicit button clicks are modeled.
async function reviewRelayAdd(report,lang) {
    const root=join(__dirname,'../../..');
    const locales=require(`../../locales/${lang}.json`);
    const html=await require('ejs').renderFile(join(root,'views/partials/rebuild-preview.ejs'),{
        lang,locales,t:key=>key.split('.').reduce((row,k)=>row?.[k],locales)??key,
    });
    const elements=new Map([...html.matchAll(/\bid="(rebuildPreview\w*)"/g)].map(([,id])=>[id,{}]));
    const dialog=elements.get('rebuildPreview'), apply=elements.get('rebuildPreviewApply');
    const labels=JSON.parse(html.match(/window\._networkRebuildPreviewI18n = ([^\n]+);/)[1]);
    const window={_networkRebuildPreviewI18n:labels};
    const prompts=[];
    dialog.showModal=()=>{
        dialog.open=true;
        assert.equal(apply.hidden,false);
        const details=elements.get('rebuildPreviewDetails').textContent;
        assert.match(details,/vless-extra-1/);
        assert.match(details,/8443/);
        assert.match(details,/ → /);
        prompts.push(apply.textContent);
        queueMicrotask(()=>apply.onclick({detail:1}));
    };
    dialog.close=()=>{dialog.open=false;dialog.onclose();};
    require('node:vm').runInNewContext(readFileSync(join(root,'public/js/rebuild-preview.js'),'utf8'),{
        window,document:{getElementById:id=>elements.get(id)},
    });
    const consent=await window.C3RebuildPreview.confirmDeploy({report,removing:false,lookupNode:()=>null});
    assert.deepEqual(prompts,[labels.clientChanges.review,labels.clientChanges.apply]);
    return {...consent};
}

test('production Add with gateway publishes 8443 directly over the applied shared carrier', async t => {
    const f=fixture(t,{productionTopology:true,durable:true});
    f.card.xray.extraInbounds[0].relayExitNodeId=G;
    const linkPreview=await f.run(true,{nodeId:undefined,nodeSelection:false,linkId:PB});
    assert.equal(linkPreview.transitBlocked,true);
    assert.equal(linkPreview.clientChangesConfirmable,undefined);
    const {base,mount,persistence}=require('./helpers/rebuildOperationFixture');
    const app=await mount(t,f.liveService,persistence().operations);
    const response=await app.send(base+'/rebuild/preview',{method:'POST',body:{nodeId:P}}).result;
    assert.equal(response.status,200);
    const preview=response.body;
    assert.equal(preview.clientChangesConfirmable,true);
    assert.equal(isOrdinaryMembershipConsent({nodeId:P,...f.consent(preview)}),true);
    assert.deepEqual(preview.extraInboundRelayPaths,[{nodeId:P,inboundTag:'vless-extra-1',
        path:[{nodeId:B,name:''},{nodeId:G,name:''}]}]);
    await assert.rejects(f.run(false,{expectedPreview:preview.previewId}),{code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
    assert.deepEqual(f.events,[]);
    const consent=await reviewRelayAdd(preview,'ru');
    assert.deepEqual(consent,f.consent(preview));
    assert.deepEqual(await reviewRelayAdd(preview,'en'),consent);
    const reply=await app.send(base+'/topology/deploy',{
        method:'POST',id:f.context.id,body:{nodeId:P,...consent},
    }).result;
    assert.equal(reply.status,200);
    assert.equal(reply.body.allowed,true);
    const before=JSON.parse(f.oldMain), after=JSON.parse(f.file(P).bytes);
    const extraTag='vless-extra-1';
    assert.deepEqual(after.inbounds.find(row=>row.tag==='vless-in'),before.inbounds.find(row=>row.tag==='vless-in'));
    assert.equal(after.inbounds.find(row=>row.tag===extraTag).port,8443);
    assert.deepEqual(after.routing.rules.findLast(row=>row.inboundTag?.includes('vless-in')).outboundTag,
        `rebuild-rp-egress-${PA.slice(-8)}`);
    assert.equal(after.routing.rules.find(row=>row.ruleTag&&row.inboundTag?.includes(extraTag)).outboundTag,
        `rebuild-rp-egress-${PB.slice(-8)}`);
    assert.deepEqual(f.publishedMain,[after]); // no intermediate MAIN with 8443 on Default
    assert.deepEqual(f.peer(),f.originalPeer);
    assert.equal(f.events.filter(event=>event==='put').length,1);
    assert.deepEqual(f.card[publicationField].extras.map(row=>row.tag),[extraTag]);
    assert.deepEqual(f.card[PIN_FIELD],[PB,BG]);
    assert.equal(f.events.filter(event=>event==='read-pins').length,1);
    assert.deepEqual([...f.journalRows.values()].map(row=>row.status),['succeeded']);
});

test('production Add retries only the initial relay dial and publishes once', async t => {
    let armed=false, attempts=0;
    const f=fixture(t,{productionTopology:true,durable:true,onRelayConnect(timeout){
        if(!armed)return;
        assert.equal(f.journalRows.size,0);
        assert.deepEqual(f.events,[]);
        assert.ok(timeout>0&&timeout<=30000);
        if(++attempts<3)throw Object.assign(new Error('dial'),{code:'ECONNRESET'});
        armed=false;
    }});
    f.card.xray.extraInbounds[0].relayExitNodeId=G;
    const preview=await f.run(true);
    armed=true;
    assert.equal((await f.run(false,f.consent(preview))).allowed,true);
    assert.equal(attempts,3);
    assert.equal(f.events.filter(event=>event==='put').length,1);
    assert.deepEqual(f.card[PIN_FIELD],[PB,BG]);
    assert.deepEqual([...f.journalRows.values()].map(row=>row.status),['succeeded']);
});

for(const fault of ['sync-lost','pin-write-missed']){
    test(`production Add with gateway resolves ${fault} with atomic applied pins`, async t => {
        const f=fixture(t,{productionTopology:true,durable:true,fault});
        f.card.xray.extraInbounds[0].relayExitNodeId=G;
        const draft=structuredClone(f.card[PIN_FIELD]);
        const preview=await f.run(true);
        await assert.rejects(f.run(false,f.consent(preview)),unconfirmed);
        assert.equal(f.journalRows.get(f.context.id).status,'unknown');
        assert.equal(f.lockRows.get('apply').membershipOperation,f.context.id);
        assert.deepEqual(f.card[PIN_FIELD],draft);
        assert.equal(Object.hasOwn(f.card,publicationField),false);
        const resolution=f.restart();
        const resolve=()=>resolution.resolveMembershipOperation(f.context.id,f.context.binding);
        if(fault==='pin-write-missed'){
            // Even a positive write ACK does not establish a committed pin.
            // Reproduce the failure during Resolve before permitting recovery.
            const unresolved=await resolve();
            assert.equal(unresolved.status,'unknown');
            assert.equal(unresolved.reason,'unconfirmed');
            assert.deepEqual(f.card[PIN_FIELD],draft);
            assert.ok(f.lockRows.has('apply'));
            f.setFault(undefined);
        }
        assert.equal((await resolve()).status,'succeeded');
        assert.deepEqual(f.card[PIN_FIELD],[PB,BG]);
        assert.deepEqual(f.card[publicationField].extras.map(row=>row.tag),['vless-extra-1']);
        assert.equal(f.events.filter(event=>event==='read-pins').length,fault==='pin-write-missed'?3:1);
        assert.equal(f.events.filter(event=>event==='put').length,1);
        assert.equal(f.lockRows.size,0);
        assert.deepEqual(f.peer(),f.originalPeer);
    });
}

test('production Add can reuse the confirmed pins of an existing extra', async t => {
    const f=fixture(t,{productionTopology:true,retainedScoped:true,dedicatedCarrier:false,durable:true});
    const retained=structuredClone(f.card[publicationField].extras[0]);
    f.card.xray.extraInbounds.at(-1).relayExitNodeId=G;
    const preview=await f.run(true);
    assert.equal(preview.clientChangesConfirmable,true);
    assert.equal((await f.run(false,f.consent(preview))).allowed,true);
    assert.deepEqual(f.card[publicationField].extras[0],retained);
    assert.deepEqual(f.card[PIN_FIELD],[PB,BG]);
    assert.deepEqual(f.peer(),f.originalPeer);
});

for(const scenario of ['peer MAIN drift','selected BRIDGE drift','portal route drift','edited link','pending link',
    'stale relay source receipt','missing draft pin','wrong draft pin','unapplied link','no journal']){
    test(`production Add with gateway refuses ${scenario} before dispatch`, async t => {
        const f=fixture(t,{productionTopology:true,durable:scenario!=='no journal'});
        f.card.xray.extraInbounds[0].relayExitNodeId=G;
        const bg=f.links.find(row=>row._id===BG), pa=f.links.find(row=>row._id===PA);
        if(scenario==='stale relay source receipt')bg.rebuildAppliedMainSha256='0'.repeat(64);
        if(scenario==='pending link')bg.status='pending';
        if(scenario==='edited link')pa.rebuildDesiredEdited=true;
        if(scenario==='missing draft pin')f.card[PIN_FIELD].pop();
        if(scenario==='wrong draft pin')f.card[PIN_FIELD].push(PA,`draft:${PA}`);
        const slot=scenario==='peer MAIN drift'?f.file(B):scenario==='selected BRIDGE drift'?f.file(P,'bridge'):
            scenario==='portal route drift'?f.file(P):null;
        if(slot){
            const config=JSON.parse(slot.bytes);
            if(scenario==='portal route drift')config.routing.rules.at(-1).outboundTag=`rebuild-rp-egress-${PB.slice(-8)}`;
            else config.log={loglevel:'warning'};
            slot.bytes=JSON.stringify(config);
        }
        if(scenario==='unapplied link'){
            bg.rebuildApplied=null;
            await assert.rejects(f.run(true),{code:'REBUILD_EXTRA_INBOUND_RELAY_EXIT_UNREACHABLE'});
        }else{
            const preview=await f.run(true);
            assert.equal(preview.clientChangesConfirmable,scenario==='no journal'?true:undefined);
            await assert.rejects(f.run(false,{expectedPreview:preview.previewId,acceptClientChanges:preview.acceptClientChanges??'0'.repeat(64)}),
                {code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
        }
        assert.deepEqual(f.events,[]);
        assert.equal(f.journalRows.size,0);
        assert.equal(f.stages.size,0);
    });
}

// The new node-selected approval does not authorize the older link selector.
test('production membership refuses Add with gateway with no dispatch', async t => {
    const f=fixture(t,{productionTopology:true});
    f.card.xray.extraInbounds[0].relayExitNodeId=G;
    const selector={nodeId:undefined,nodeSelection:false,linkId:PB};
    const preview=await f.run(true,selector);
    assert.equal(preview.allowed,false);
    assert.equal(preview.transitBlocked,true);
    assert.equal(preview.clientChangesConfirmable,undefined);
    assert.equal(preview.acceptClientChanges,undefined);
    const nodePreview=await f.run(true);
    assert.equal(nodePreview.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(nodePreview)),{code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
    assert.deepEqual(f.events,[]);
    assert.equal(f.journalRows.size,0);
    assert.equal(f.stages.size,0);
});

for(const scenario of ['Add requiring a new carrier', 'Drop of gateway', 'orphan draft marker', 'peer MAIN drift', 'selected BRIDGE drift',
    'primary inbound edit', 'orphan live carrier', 'stale relay source receipt']){
    test(`production membership refuses ${scenario} with no dispatch`, async t => {
        const retainedScoped=['Drop of gateway','peer MAIN drift','selected BRIDGE drift'].includes(scenario);
        const f=fixture(t,{productionTopology:true,retainedScoped,dedicatedCarrier:retainedScoped||scenario==='Add requiring a new carrier'});
        if(scenario==='Add requiring a new carrier')f.card.xray.extraInbounds[0].relayExitNodeId=G;
        if(scenario==='Drop of gateway')f.card.xray.extraInbounds=[];
        if(scenario==='orphan draft marker')f.card[PIN_FIELD]=[`draft:${PB}`];
        if(scenario==='primary inbound edit')f.card.port=444;
        if(scenario==='stale relay source receipt')f.links.find(row=>row._id===BG).rebuildAppliedMainSha256='0'.repeat(64);
        const changedSlot=scenario==='peer MAIN drift'?f.file(B):scenario==='selected BRIDGE drift'?f.file(P,'bridge'):
            scenario==='orphan live carrier'?f.file(P):null;
        if(changedSlot){
            const current=JSON.parse(changedSlot.bytes);
            if(scenario==='orphan live carrier')current.routing.rules.push({type:'field',ruleTag:'rebuild-policy-transit-01234567-default',
                inboundTag:['orphan'],outboundTag:'block'});
            else current.log={loglevel:'warning'};
            changedSlot.bytes=JSON.stringify(current);
        }
        const preview=await f.run(true);
        assert.equal(preview.allowed,false);
        assert.equal(preview.clientChangesConfirmable,undefined);
        assert.equal(preview.acceptClientChanges,undefined);

        await assert.rejects(f.run(false,{expectedPreview:preview.previewId,acceptClientChanges:'0'.repeat(64)}),
            {code:preview.transitBlocked?'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE':'REBUILD_CLIENT_CHANGE'});
        assert.deepEqual(f.events,[]);
        assert.equal(f.stages.size,0);
    });
}

test('legacy recovery independently composes the exact stock Add and Drop targets', async t => {
    const f = fixture(t);
    const verify = async () => true;
    const transports = new Map(ids.map(id => [id, {
        requireSupportedCore: async () => '26.3.27',
        async read(profile) { return JSON.parse(f.file(id,profile).bytes); },
        async readExact(profile,sha) {
            assert.equal(f.pin(id,profile)[0],sha);
            return this.read(profile);
        },
    }]));
    const recompose = () => f.liveService.recomposeLegacy({cards:f.cards, links:f.links, states:new Map(),
        transports, bindings:new Map(), verify, nodeId:P});
    const observe = () => ({ reader:transports.get(P), pair:[f.pin(P),f.pin(P,'bridge')],
        peers:[B,Q].map(id=>[id,[f.pin(id),f.pin(id,'bridge')]]), observed:{
        agentConfigPin:{sha256:digest(f.config())}, flows:JSON.parse(f.config()).inbounds.map(({tag,flow}) => [tag,flow]),
    }});
    const add = await recompose();
    assert.equal(add.publication.kind,'add');
    assert.deepEqual(await add.compare(observe()),['main','agent']);
    assert.deepEqual(f.events,[]);
    assert.deepEqual(f.acquisitions,[]);
    assert.equal((await recompose()).fingerprint,add.fingerprint);
    f.users.push(lateClient);
    assert.notEqual((await recompose()).fingerprint,add.fingerprint);
    f.users.pop();
    f.card.xray.extraInbounds.push({...extra,inboundTag:'another-extra',port:9443});
    await assert.rejects(recompose(),{code:'REBUILD_MEMBERSHIP_LEGACY_UNSUPPORTED'});
    f.card.xray.extraInbounds.pop();
    const preview = await f.run(true);
    await f.run(false,f.consent(preview));
    assert.deepEqual(await add.compare(observe()),['main']); // the fixture reformats MAIN after publication
    f.file(P).bytes=JSON.stringify(JSON.parse(f.file(P).bytes)); // exact publisher bytes
    assert.deepEqual(await add.compare(observe()),[]);
    assert.deepEqual(add.update.$set[publicationField],f.card[publicationField]);
    const explicitDisabled = observe();
    explicitDisabled.observed.agentConfigPin.sha256 = digest(JSON.stringify(buildAgentConfig(f.card,token,62080,61000,true,{enabled:false}),null,2));
    assert.deepEqual(await add.compare(explicitDisabled),[]);
    const post = observe();
    post.observed.agentConfigPin.sha256 = digest('synthetic-secret-never-in-result');
    assert.deepEqual(await add.compare(post),['agent']);
    for (const [id,profile,mismatch] of [[P,'main','main'],[P,'bridge','bridge'],[B,'bridge','peer']]) {
        const file = f.file(id,profile), {bytes} = file;
        const changed = JSON.parse(bytes);
        if(profile==='main') changed.inbounds.find(row=>row.tag==='vless-in').settings.clients[0].id=lateClient.xrayUuid;
        else changed.synthetic = 'fixture-only-secret';
        file.bytes = JSON.stringify(changed);
        assert.deepEqual(await add.compare(observe()),[mismatch]);
        file.bytes = bytes;
    }
    f.card.xray.extraInbounds = [];
    const drop = await recompose();
    assert.equal(drop.publication.kind,'drop');
    assert.deepEqual(drop.update,{$unset:{[publicationField]:''}});
    assert.deepEqual(await drop.compare(observe()),['main','agent']);
    const dropPreview = await f.run(true);
    await f.run(false,f.consent(dropPreview));
    assert.deepEqual(await drop.compare(observe()),['main']);
    f.file(P).bytes=JSON.stringify(JSON.parse(f.file(P).bytes));
    assert.deepEqual(await drop.compare(observe()),[]);
});

const lifecycle=['stop','stage-main','stage-bridge','put','agent-config','start','health','sync','dispose',
    'stamp-source','save-receipt','commit','nodes','subscriptions','topology'];

for(const [fault,expected,drift] of [
    ['sync-lost','succeeded'], ['stop-unconfirmed-before-effect','not-dispatched'],
    ['sync-lost','unknown','main'], ['sync-lost','unknown','peer'],
])test(`durable restart resolves ${fault} as ${expected}${drift?` (${drift})`:''}`,async t=>{
    const f=fixture(t,{fault,durable:true});
    const preview=await f.run(true);
    await assert.rejects(f.run(false,f.consent(preview)),unconfirmed);
    const {id,binding}=f.context;
    const journal=f.journalRows.get(id);
    assert.equal(journal.status,'unknown');
    assert.equal(f.pin(P)[0],fault==='sync-lost'?journal.evidence.target.main:journal.evidence.before.main);
    assert.ok(!JSON.stringify(journal).includes(token));
    assert.equal(f.lockRows.get('apply').membershipOperation,id);
    if(drift==='main')f.file(P).bytes+='\n';
    if(drift==='peer')f.file(Q).generation++;
    const restarted=f.restart();
    assert.equal((await restarted.getMembershipOperation(id,binding)).status,'unknown');
    const storedBinding=journal.binding;
    assert.equal(await restarted.getMembershipOperation(id,'different-session'),null);
    const oldEpoch=f.links[0].rebuildApplyEpoch;
    if(expected==='succeeded'){
        const pending=withResolversForTest(), resume=withResolversForTest();
        f.setProbe(async()=>{pending.resolve();await resume.promise;});
        const resolving=restarted.resolveMembershipOperation(id,'different-session');
        await Promise.race([pending.promise,resolving.then(result=>assert.fail(JSON.stringify(result)))]);
        assert.equal((await restarted.resolveMembershipOperation(id,binding)).reason,'busy');
        await assert.rejects(restarted.locks.run(()=>assert.fail('competing writer entered')),{code:'REBUILD_BUSY'});
        resume.resolve();
        assert.equal((await resolving).status,expected);
    }else {
        const result=await restarted.resolveMembershipOperation(id,'different-session');
        assert.equal(result.status,expected);
        if(drift==='main')assert.equal(result.reason,'mismatch');
        if(drift==='peer')assert.notEqual(result.reason,'evidence-missing');
    }
    assert.equal(f.journalRows.get(id).binding,storedBinding);
    assert.equal((await restarted.getMembershipOperation(id,binding)).status,expected);
    assert.equal(f.lockRows.has('apply'),expected==='unknown');
    assert.equal(Object.hasOwn(f.card,publicationField),expected==='succeeded');
    assert.equal(f.links[0].rebuildApplyEpoch===oldEpoch,expected!=='succeeded');
    assert.equal(f.events.filter(event=>event==='save-receipt').length,expected==='succeeded'?1:0);
    assert.equal((await restarted.resolveMembershipOperation(id,binding)).status,expected);
    assert.equal(f.events.filter(event=>event==='save-receipt').length,expected==='succeeded'?1:0);
});

for(const [fault,expected] of [['sync-lost','succeeded'], ['stop-unconfirmed-before-effect','not-dispatched']])
test(`durable Drop after a successful Add preserves publication according to ${expected} on restart`,async t=>{
    const f=fixture(t,{durable:true});
    const add=await f.run(true);
    assert.equal((await f.run(false,f.consent(add))).allowed,true);
    assert.equal(f.journalRows.get(f.context.id).status,'succeeded');
    assert.equal(f.lockRows.size,0);
    assert.ok(f.card[publicationField]);
    const other=structuredClone(f.links[1]);
    f.context.id=randomUUID();
    f.card.xray.extraInbounds=[];
    f.setFault(fault);
    const drop=await f.run(true);
    assert.deepEqual(drop.clientChanges[0].inbounds[0].changes,[{field:'removed'}]);
    await assert.rejects(f.run(false,f.consent(drop)),unconfirmed);
    assert.equal(f.journalRows.get(f.context.id).evidence.publication.kind,'drop');
    assert.ok(f.card[publicationField]);
    assert.equal((await f.restart().resolveMembershipOperation(f.context.id,'different-session')).status,expected);
    assert.equal(Object.hasOwn(f.card,publicationField),expected==='not-dispatched');
    assert.equal(f.lockRows.size,0);
    assert.deepEqual(f.links[1],other);
});

test('mounted membership resolution survives a fresh service and keeps its session and CSRF boundary',async t=>{
    const f=fixture(t,{fault:'sync-lost',durable:true});
    const {base,pathFor,mount,persistence,waitForResolution}=require('./helpers/rebuildOperationFixture');
    const advisory=persistence(), id=randomUUID();
    const app=await mount(t,f.liveService,advisory.operations);
    const preview=await f.run(true);
    const write=await app.send(base+'/topology/deploy',{method:'POST',id,body:{nodeId:P,...f.consent(preview)}}).result;
    assert.equal(write.status,409);
    assert.equal(write.body.applyOutcome,'unknown');
    assert.equal(f.journalRows.get(id).status,'unknown');
    const restarted=await mount(t,f.restart(),advisory.newStore());
    const lockPath=base+'/rebuild/lock';
    assert.deepEqual((await restarted.send(lockPath,{session:'other'}).result).body,
        {locked:true,stale:false,membershipOperation:{operationId:id}});
    assert.deepEqual((await restarted.send(lockPath,{session:'api'}).result).body,{locked:true,stale:false});
    assert.deepEqual((await restarted.send(lockPath,{session:'other',origin:'https://external.invalid'}).result).body,
        {locked:true,stale:false});
    const resolve=(options={})=>restarted.send(pathFor(id)+'/resolve',{method:'POST',body:{},...options}).result;
    assert.equal((await resolve({csrf:'bad'})).status,403);
    assert.equal((await resolve({session:'api'})).status,403);
    assert.equal((await resolve({origin:'https://external.invalid'})).status,403);
    assert.equal((await resolve({body:{nodeId:P}})).status,400);
    assert.equal((await resolve({body:new URLSearchParams({value:'junk'})})).status,400);
    assert.equal((await restarted.poll(id,'other')).status,404);
    assert.equal((await restarted.status(id)).body.status,'unknown');
    const csrfFor=async session=>(await restarted.send(base+'/rebuild/csrf-token',{session}).result).body.csrfToken;
    const result=await resolve({session:'other',csrf:await csrfFor('other')});
    assert.equal(result.status,202);
    assert.equal(result.headers['cache-control'],'no-store');
    assert.equal(result.headers['access-control-allow-origin'],undefined);
    assert.deepEqual(result.body,{operationId:id,status:'running'});
    assert.deepEqual(await waitForResolution(restarted,id,'other'),{
        operationId:id,kind:'apply',recovery:'resolve',status:'succeeded',applyOutcome:'applied',
    });
    const polled=(await restarted.poll(id)).body;
    assert.equal(polled.status,'succeeded');
    assert.equal(polled.recovery,'ordinary-membership');
    assert.equal(f.lockRows.size,0);
    assert.ok(f.card[publicationField]);
    assert.equal((await restarted.poll(id,'other')).status,404);
    const events=[...f.events];
    assert.equal((await resolve({session:'actor',csrf:await csrfFor('actor')})).status,202);
    assert.equal((await waitForResolution(restarted,id,'actor')).status,'succeeded');
    assert.deepEqual(f.events.slice(events.length).filter(event=>!['nodes','subscriptions','topology'].includes(event)),[]);
    const absentId=randomUUID();
    const legacy=await restarted.send(pathFor(absentId)+'/resolve',{method:'POST',body:{}}).result;
    assert.deepEqual([legacy.status,legacy.body],[202,{operationId:absentId,status:'running'}]);
    assert.deepEqual(await waitForResolution(restarted,absentId),{
        operationId:absentId,kind:'apply',recovery:'resolve',status:'unknown',applyOutcome:'unknown',reason:'evidence-missing',
    });
});

test('mounted stock Add remains resolvable by another admin after the initiator is deleted', { timeout: 10000 }, async t => {
    const f = fixture(t, { fault: 'sync-lost', durable: true });
    const express = require('express');
    const session = require('express-session');
    const RedisStore = require('connect-redis').default;
    const { sign } = createRequire(require.resolve('express-session'))('cookie-signature');
    const { once } = require('node:events');
    const { request } = require('node:http');
    const bcrypt = require('bcryptjs');
    const Admin = require('../../models/adminModel');
    const requireAuth = require('../../middleware/auth');
    const { routerForRebuild } = require('../../routes/cascadeRebuild');
    const { createAdminAccountsRouter } = require('../../routes/panel/admins');
    const { createAdminAccounts } = require('../panelAdminAccounts');
    const { createAdminAdmission } = require('../panelAdminAdmission');
    const { guardPanelSessionWrites, readAdmin, validatePanelSession } = require('../panelAdminSessions');
    const { panelSessionSerializer } = require('../panelSessionRollback');
    const { sessionBinding } = require('../rebuildOperationProgress');
    const { base, pathFor, persistence, waitForResolution } = require('./helpers/rebuildOperationFixture');

    const id = randomUUID(), sidA = randomUUID(), sidB = randomUUID();
    const a = 'a00000000000000000000001', b = 'b00000000000000000000002';
    const adminPath = `/panel/settings/admins/${a}`;
    const secret = 'membership-admin-fixture-session-secret';
    const currentPassword = 'fixture-admin-b-password';
    const adminRows = new Map([[a, 'initiator'], [b, 'successor']].map(([key, username]) => [key, {
        _id: new Admin.base.Types.ObjectId(key), username, authVersion: 3,
        passwordHash: bcrypt.hashSync(key === b ? currentPassword : 'fixture-admin-a-password', 4),
        twoFactor: { enabled: false },
    }]));
    const adminReads = [], admissionReads = [], deleted = [];
    const currentPrimary = options => {
        assert.equal(options.readPreference?.mode ?? options.readPreference, 'primary');
        assert.equal(options.readConcern.level, 'majority');
    };
    t.mock.method(Admin.collection, 'findOne', async (filter, options) => {
        currentPrimary(options);
        const key = String(filter._id);
        adminReads.push(key);
        const row = adminRows.get(key);
        return row ? { ...row } : null;
    });
    t.mock.method(Admin.collection, 'countDocuments', async (filter, options) => {
        currentPrimary(options);
        assert.deepEqual(filter, {});
        return adminRows.size;
    });
    t.mock.method(Admin.collection, 'deleteOne', async (filter, options) => {
        assert.equal(options.writeConcern.w, 'majority');
        assert.equal(String(filter._id), a);
        const row = adminRows.get(a);
        assert.ok(row);
        assert.deepEqual(filter, { _id: row._id, username: row.username, passwordHash: row.passwordHash, authVersion: row.authVersion });
        deleted.push(a);
        adminRows.delete(a);
        return { acknowledged: true, deletedCount: 1 };
    });
    const admission = createAdminAdmission({
        async readAdmin(principal) {
            const current = await readAdmin(principal);
            admissionReads.push(current && String(current._id));
            return current;
        },
        readLock: () => f.lockCollection.findOne({ _id: 'apply' }, { readPreference: 'primary', readConcern: { level: 'majority' } }),
    });
    function assertCurrentReads(since, key) {
        const reads = adminReads.slice(since);
        // A response may also revalidate a Redis touch. That is not admission.
        assert.ok(reads.length >= 2 && reads.every(id => id === key), 'session ingress and admission reread the current admin');
    }

    // Keep real RedisStore, cookie signatures, session validation and account
    // revocation. Only the disposable session rows are pre-enrolled.
    const sessionRows = new Map([[sidA, a], [sidB, b]].map(([sid, key]) => {
        const row = adminRows.get(key);
        return [`sess:${sid}`, panelSessionSerializer.stringify({ cookie: { path: '/', httpOnly: true },
            authenticated: true, adminId: key, adminUsername: row.username, authVersion: row.authVersion })];
    }));
    const cookies = new Map([sidA, sidB].map(sid => [sid, `connect.sid=${encodeURIComponent('s:' + sign(sid, secret))}`]));
    const store = new RedisStore({ prefix: 'sess:', serializer: panelSessionSerializer, client: {
        status: 'ready',
        async get(key) { return sessionRows.get(key); },
        async set(key, value) { sessionRows.set(key, value); },
        async del(keys) { keys.forEach(key => sessionRows.delete(key)); },
        async expire() {},
        async *scanIterator() { yield* [...sessionRows.keys()]; },
    } });
    guardPanelSessionWrites(store);
    const requests = [];
    async function mountAuthenticated(service, operations) {
        const app = express();
        app.use(express.json(), session({ store, secret, resave: false, saveUninitialized: false }), validatePanelSession);
        app.use((req, _res, next) => { requests.push([req.method, req.path, req.session?.adminId]); next(); });
        app.use(base, requireAuth, routerForRebuild({ service, operations, Link: {}, Node: {}, State: {},
            env: { C3_REBUILD_ENABLED: 'true' }, admitPanel: admission.startPanelOperation, operationSessionSecret: secret }));
        app.use('/panel/settings/admins', requireAuth,
            createAdminAccountsRouter({ accounts: createAdminAccounts({ admission }) }));
        const dir = mkdtempSync(join(tmpdir(), 'rjad-'));
        const socketPath = join(dir, 'p');
        const server = app.listen(socketPath);
        t.after(async () => {
            try { if (server.listening) await new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve())); }
            finally { rmSync(dir, { recursive: true, force: true }); }
        });
        await once(server, 'listening');
        const send = (path, { sid, method = 'GET', csrf, operation, body } = {}) => new Promise((resolve, reject) => {
            const bytes = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
            const headers = { host: 'panel.test', origin: 'http://panel.test', 'sec-fetch-site': 'same-origin',
                cookie: cookies.get(sid),
                ...(csrf && { 'x-csrf-token': csrf }),
                ...(operation && { 'x-rebuild-operation-id': operation, 'x-rebuild-operation-journal': '1' }),
                ...(bytes && { 'content-type': 'application/json', 'content-length': bytes.length }) };
            const req = request({ socketPath, agent: false, path, method, headers }, async res => {
                try {
                    let text = '';
                    for await (const chunk of res) text += chunk;
                    resolve({ status: res.statusCode, headers: res.headers,
                        body: res.headers['content-type']?.includes('json') ? JSON.parse(text) : text });
                } catch (error) { reject(error); }
            });
            req.on('error', reject).end(bytes);
        });
        return { send, status: (operation, sid) => send(pathFor(operation), { sid }) };
    }
    async function csrfFor(app, sid) {
        const reply = await app.send(base + '/rebuild/csrf-token', { sid });
        assert.equal(reply.status, 200);
        assert.equal(reply.headers['cache-control'], 'no-store');
        assert.equal(reply.body.csrfRequired, true);
        assert.match(reply.body.csrfToken, /^[A-Za-z0-9_-]{43}$/);
        assert.equal(panelSessionSerializer.parse(sessionRows.get(`sess:${sid}`)).panelCsrfToken, reply.body.csrfToken);
        return reply.body.csrfToken;
    }

    const advisory = persistence();
    const original = await mountAuthenticated(f.liveService, advisory.operations);
    const csrfA = await csrfFor(original, sidA);
    const preview = await original.send(base + '/rebuild/preview', { sid: sidA, csrf: csrfA, method: 'POST', body: { nodeId: P } });
    assert.equal(preview.status, 200);
    assert.deepEqual(preview.body.clientChanges[0].inbounds[0].changes, [{ field: 'added' }]);
    const applyPath = base + '/topology/deploy';
    const beforeAddReads = adminReads.length;
    const write = await original.send(applyPath, { sid: sidA, csrf: csrfA, method: 'POST', operation: id,
        body: { nodeId: P, ...f.consent(preview.body) } });
    assert.equal(write.status, 409);
    assert.equal(write.body.operationId, id);
    assert.equal(write.body.applyOutcome, 'unknown');
    assert.equal(write.body.error.code, 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN');
    assert.equal(write.body.error.retryAllowed, false);
    assertCurrentReads(beforeAddReads, a);
    assert.deepEqual(admissionReads, [a]);
    const binding = sessionBinding(sidA, adminRows.get(a).username, secret);
    const unknown = structuredClone(f.journalRows.get(id));
    const lock = structuredClone(f.lockRows.get('apply'));
    assert.equal(unknown.status, 'unknown');
    assert.equal(unknown.binding, binding);
    assert.equal(unknown.evidence.publication.kind, 'add');
    assert.equal(lock.membershipOperation, id);
    assert.equal(lock.allowStaleUnlock, false);
    assert.equal((await original.send(pathFor(id) + '/journal', { sid: sidA })).body.status, 'unknown');

    const replacement = await mountAuthenticated(f.restart(), advisory.newStore());
    const csrfB = await csrfFor(replacement, sidB);
    assert.notEqual(csrfA, csrfB);
    const lockPath = base + '/rebuild/lock';
    const pendingLock = { locked: true, stale: false, membershipOperation: { operationId: id } };
    assert.deepEqual((await replacement.send(lockPath, { sid: sidB })).body, pendingLock);
    const deleteReply = await replacement.send(adminPath, { sid: sidB, csrf: csrfB, method: 'DELETE', body: { currentPassword } });
    assert.equal(deleteReply.status, 200);
    assert.deepEqual(deleteReply.body, { ok: true, _id: a });
    assert.deepEqual(deleted, [a]);
    assert.deepEqual([...adminRows.keys()], [b]);
    assert.equal(sessionRows.has(`sess:${sidA}`), false);
    assert.equal(sessionRows.has(`sess:${sidB}`), true);
    assert.deepEqual(f.journalRows.get(id), unknown);
    assert.deepEqual(f.lockRows.get('apply'), lock);

    const resolvePath = pathFor(id) + '/resolve';
    const resolve = (sid, csrf) => replacement.send(resolvePath, { sid, csrf, method: 'POST', body: {} });
    const denied = await resolve(sidA, csrfA);
    assert.equal(denied.status, 401, 'the old signed cookie cannot Resolve');
    assert.equal((await replacement.send(pathFor(id) + '/journal', { sid: sidA })).status, 401);
    assert.equal((await replacement.send(pathFor(id) + '/journal', { sid: sidB })).status, 404,
        'B cannot read A’s private journal even though B can recover the exact operation via the lock');
    assert.deepEqual((await replacement.send(lockPath, { sid: sidB })).body, pendingLock);
    assert.deepEqual(f.journalRows.get(id), unknown);
    const beforeResolveReads = adminReads.length;
    const beforeResolveEvents = f.events.length;
    assert.equal(f.events.filter(event => event === 'commit').length, 1, 'only the unknown receipt and lock have committed');
    assert.equal(f.events.includes('save-receipt'), false);
    const accepted = await resolve(sidB, csrfB);
    assert.equal(accepted.status, 202);
    assert.equal(accepted.headers['cache-control'], 'no-store');
    assert.deepEqual(accepted.body, { operationId: id, status: 'running' });
    assertCurrentReads(beforeResolveReads, b);
    assert.deepEqual(admissionReads, [a, b]);
    assert.deepEqual(await waitForResolution(replacement, id, sidB), {
        operationId: id, kind: 'apply', recovery: 'resolve', status: 'succeeded', applyOutcome: 'applied',
    });
    const terminal = f.journalRows.get(id);
    assert.equal(f.journalRows.size, 1);
    assert.equal(terminal.status, 'succeeded');
    assert.equal(terminal.binding, binding);
    assert.equal(terminal.ownerDigest, unknown.ownerDigest);
    assert.equal(Object.hasOwn(terminal, 'evidence'), false);
    assert.ok(terminal.finishedAt instanceof Date);
    assert.equal(f.lockRows.size, 0);
    assert.deepEqual((await replacement.send(lockPath, { sid: sidB })).body, { locked: false });
    assert.ok(f.card[publicationField]);
    assert.deepEqual(f.events.slice(0, beforeResolveEvents).filter(event => event === 'stop' || event === 'sync'), ['stop', 'sync']);
    assert.deepEqual(f.events.slice(beforeResolveEvents).filter(event =>
        ['stop', 'stage-main', 'stage-bridge', 'put', 'agent-config', 'start', 'sync', 'dispose'].includes(event)), []);
    assert.equal(f.events.slice(beforeResolveEvents).filter(event => event === 'commit').length, 1, 'Resolve commits only settlement');
    assert.equal(f.events.filter(event => event === 'save-receipt').length, 1);
    assert.deepEqual(requests.filter(([method]) => method !== 'GET'), [
        ['POST', base + '/rebuild/preview', a], ['POST', applyPath, a], ['DELETE', adminPath, b],
        ['POST', resolvePath, undefined], ['POST', resolvePath, b],
    ]);
});

for (const change of ['id','ownerDigest','evidence']) test(`new session cannot settle membership with changed ${change}`,async t=>{
    const f=fixture(t,{fault:'sync-lost',durable:true});
    const preview=await f.run(true);
    await assert.rejects(f.run(false,f.consent(preview)),unconfirmed);
    const row=f.journalRows.get(f.context.id);
    const owner=structuredClone(f.lockRows.get('apply'));
    const events=[...f.events];
    let id=f.context.id;
    if(change==='id'){
        id=randomUUID();
        f.journalRows.set(id,{...structuredClone(row),_id:id});
    }else if(change==='ownerDigest'){
        f.journalRows.set(id,{...row,ownerDigest:'f'.repeat(64)});
    }else{
        f.journalRows.set(id,{...row,evidence:{...row.evidence,business:'f'.repeat(64)}});
    }
    const outcome=await f.restart().resolveMembershipOperation(id,'different-session');
    assert.equal(outcome.status,'unknown');
    assert.deepEqual(f.lockRows.get('apply'),owner);
    assert.equal(f.journalRows.get(id).status,'unknown');
    assert.equal(f.events.slice(events.length).includes('save-receipt'),false);
});

test('mounted legacy membership Resolve observes a slow authenticated 200 before handing back',async t=>{
    const timeouts=[];
    const f=fixture(t,{durable:true,healthProbe:({timeout})=>{
        timeouts.push(timeout);
        if(timeout<=1600)throw Object.assign(new Error('modeled request deadline'),{code:'AGENT_OBSERVATION_TIMEOUT'});
        return {status:200};
    }});
    const {pathFor,mount,persistence,waitForResolution}=require('./helpers/rebuildOperationFixture');
    const id=randomUUID(), t0=Date.now()-180_000;
    const owner={_id:'apply',token:randomUUID(),allowStaleUnlock:false,heartbeat:new Date(t0+3)};
    const phase=step=>({step,nodeName:null,index:1,count:1});
    const steps=['snapshot','servers','prepare','publish'];
    const events=steps.flatMap((step,i)=>['started',i===3?'unknown':'succeeded'].map((result,j)=>({
        ...phase(step),at:new Date(t0+(2*i+2*j)),result,...(result==='unknown'&&{error:'unconfirmed'}),
    })));
    f.legacyRows.set(id,{_id:id,binding:'a'.repeat(64),kind:'apply',status:'unknown',error:'unconfirmed',total:0,completed:0,
        current:phase('publish'),events,revision:7,finishedAt:new Date(t0+8),expiresAt:new Date(t0+360_000),
        preimage:{nodeId:P,main:f.pin(P)[0],bridge:f.pin(P,'bridge')[0],agent:digest(f.config())}});
    f.lockRows.set('apply',owner);
    const ts=value=>({value,compare:other=>value-other.value});
    f.legacyOplog.push({op:'i',o:{...owner,heartbeat:new Date(t0+1)},ts:ts(1)},
        {op:'u',o2:{_id:'apply'},o:{$v:2,diff:{u:{heartbeat:owner.heartbeat}}},ts:ts(2)});
    const restarted=await mount(t,f.restart(),persistence().operations);
    const result=await restarted.send(pathFor(id)+'/resolve',{method:'POST',body:{}}).result;
    assert.equal(result.status,202);
    assert.deepEqual(result.body,{operationId:id,status:'running'});
    const terminal=await waitForResolution(restarted,id);
    assert.deepEqual(timeouts,[4000],JSON.stringify(terminal));
    assert.deepEqual(terminal,{operationId:id,kind:'apply',recovery:'resolve',status:'not-dispatched',applyOutcome:'not-dispatched'});
    assert.deepEqual(f.events,['health','commit']);
    assert.equal(f.lockRows.size,0);
});

test('unset Add waits for an agent listener that needs six seconds',async t=>{
    let listenerReady,probes=0;
    const f=fixture(t,{healthProbe:({timeout})=>{
        const now=performance.now();
        listenerReady??=now+6000;
        assert.equal(timeout,4000);
        probes++;
        if(now<listenerReady)throw Object.assign(new Error('listener has not bound'),{code:'ECONNREFUSED'});
        return {status:200};
    }}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    try { assert.equal((await f.run(false,f.consent(p))).allowed,true); }
    catch(error) { assert.fail(`${error.code} ${JSON.stringify(f.warnings)}`); }
    assert.ok(probes>1);
    const firstProbe=lifecycle.indexOf('health');
    assert.deepEqual(f.events,[...lifecycle.slice(0,firstProbe),...Array(probes).fill('health'),...lifecycle.slice(firstProbe+1)]);
    assert.equal(f.retained(),false);
    assert.deepEqual(f.warnings,[]);
});

test('unset Add retains uncertainty when health answers but runtime proof is unavailable',async t=>{
    const f=fixture(t,{fault:'runtime-proof'}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(p)),unconfirmed);
    assert.deepEqual(f.events,[...lifecycle.slice(0,7),'dispose']);
    assert.equal(f.retained(),true);
    assert.deepEqual(f.warnings,[{event:'rebuild.membership.unknown',phase:'agent-health',reason:'agent-connection'}]);
});

test('unset Add retries an Axios readiness timeout with no HTTP reply',async t=>{
    let probes=0;
    const f=fixture(t,{healthProbe:()=>{
        if(++probes===1)throw new (require('axios').AxiosError)('synthetic timeout','ECONNABORTED',{},{});
        return {status:200};
    }}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    try { assert.equal((await f.run(false,f.consent(p))).allowed,true); }
    catch(error) { assert.fail(`${error.code} ${JSON.stringify(f.warnings)}`); }
    assert.deepEqual(f.events,[...lifecycle.slice(0,7),'health',...lifecycle.slice(7)]);
    assert.deepEqual(f.warnings,[]);
});

test('unset Add reaches ready after two ECONNRESETs without an HTTP reply',async t=>{
    let probes=0;
    const f=fixture(t,{healthProbe:({timeout})=>{
        assert.equal(timeout,4000);
        if(++probes<=2)throw new (require('axios').AxiosError)(
            'Client network socket disconnected before secure TLS connection was established','ECONNRESET',{},{});
        return {status:200};
    }}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    assert.equal((await f.run(false,f.consent(p))).allowed,true);
    assert.equal(probes,3);
    assert.deepEqual(f.events,[...lifecycle.slice(0,7),'health','health',...lifecycle.slice(7)]);
    assert.equal(f.retained(),false);
    assert.deepEqual(f.warnings,[]);
});

test('mounted Add reports the last health error when the readiness budget expires',async t=>{
    let now=0,probes=0;
    t.mock.method(performance,'now',()=>now);
    const f=fixture(t,{durable:true,healthProbe:()=>{
        const code=++probes===1?'ECONNREFUSED':'EPIPE';
        now=probes===1?29_750:30_000;
        throw new (require('axios').AxiosError)('private transport message',code,{},{});
    }});
    const {base,mount,persistence}=require('./helpers/rebuildOperationFixture');
    const id=randomUUID();
    const app=await mount(t,f.liveService,persistence().operations);
    const preview=await f.run(true);
    const write=await app.send(base+'/topology/deploy',{method:'POST',id,body:{nodeId:P,...f.consent(preview)}}).result;
    assert.equal(probes,2);
    assert.equal(write.status,409);
    assert.equal(write.body.applyOutcome,'unknown');
    assert.equal(write.body.error.reason,'agent-health:EPIPE');
    assert.equal(write.body.error.retryAllowed,false);
    assert.equal(JSON.stringify(write.body).includes('private transport message'),false);
    assert.deepEqual(f.warnings,[{event:'rebuild.membership.unknown',phase:'agent-health',reason:'agent-health:EPIPE'}]);
    assert.equal(f.journalRows.get(id).status,'unknown');
    assert.equal(f.lockRows.has('apply'),true);
});

test('readiness retries only allowlisted transport failures without an HTTP reply',async()=>{
    const {observeAgentHealth}=require('../rebuildAgentHealth');
    const disconnected='Client network socket disconnected before secure TLS connection was established';
    const cases=[
        [{code:'EPIPE'},true],
        [{code:'ECONNABORTED'},true],
        [{message:disconnected},true],
        [{code:'ECONNRESET',response:{}},false],
        [{code:'EPIPE',request:{res:{}}},false],
        [{message:disconnected,httpStatus:503},false],
        [{code:'ERR_TLS_CERT_ALTNAME_INVALID'},false],
    ];
    for(const [fields,retry] of cases){
        let probes=0,guards=0;
        const error=Object.assign(new Error(),fields);
        const sync={async _sendAgentRequest(){
            if(++probes===1)throw error;
            return {status:200};
        }};
        const result=observeAgentHealth(sync,{}, {guard:async()=>{guards++;},deadline:performance.now()+30_000});
        if(retry)assert.equal(await result,true);
        else await assert.rejects(result,actual=>actual===error);
        assert.equal(probes,retry?2:1);
        assert.equal(guards,probes);
    }
});

test('unset Add gets a slow HTTP 200 on the first authenticated health request',async t=>{
    const timeouts=[];
    const f=fixture(t,{healthProbe:({timeout,signal,maxRedirects})=>{
        timeouts.push(timeout);
        assert.ok(signal instanceof AbortSignal);
        assert.equal(maxRedirects,0);
        if(timeout<=1600)throw Object.assign(new Error('modeled request deadline'),{code:'AGENT_OBSERVATION_TIMEOUT'});
        return {status:200};
    }}),p=await f.run(true);
    // A one-second timeout on every attempt would only burn the readiness budget.
    const realNow=performance.now.bind(performance);
    t.mock.method(performance,'now',()=>realNow()+timeouts.length*16_000);
    const result=await f.run(false,f.consent(p)).catch(error=>error.code);
    assert.deepEqual(timeouts,[4000]);
    assert.equal(result.allowed,true);
    assert.deepEqual(f.events,lifecycle);
});

test('unset Add refuses to retry an HTTP authentication failure',async t=>{
    const f=fixture(t,{healthProbe:()=>({status:401})}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(p)),unconfirmed);
    assert.deepEqual(f.events,[...lifecycle.slice(0,7),'dispose']);
    assert.equal(f.retained(),true);
    assert.deepEqual(f.warnings,[{event:'rebuild.membership.unknown',phase:'agent-health',reason:'agent-health:AGENT_HTTP_ERROR'}]);
});

test('unset Add clips the final health probe to the 30-second deadline and rejects a late 200',async t=>{
    let now=0;
    t.mock.method(performance,'now',()=>now);
    const timeouts=[];
    const f=fixture(t,{healthProbe:({timeout})=>{
        timeouts.push(timeout);
        if(timeouts.length===1){
            now=29_750;
            throw Object.assign(new Error('listener has not bound'),{code:'ECONNREFUSED'});
        }
        now=30_000;
        return {status:200};
    }}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(p)),unconfirmed);
    assert.deepEqual(timeouts,[4000,250]);
    assert.deepEqual(f.events,[...lifecycle.slice(0,7),'health','dispose']);
    assert.equal(f.retained(),true);
    assert.deepEqual(f.warnings,[{event:'rebuild.membership.unknown',phase:'agent-health',reason:'agent-health:ECONNREFUSED'}]);
});

test('unset Add completes after stock health and online publication while the agent is stopped',async t=>{
    const f=fixture(t,{fault:'post-node-health'}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    assert.equal((await f.run(false,f.consent(p))).allowed,true);
    assert.deepEqual(f.events,[...lifecycle.slice(0,4),'health-publication','online-publication',...lifecycle.slice(4)]);
    assert.equal(f.card.status,'offline');assert.equal(f.card.onlineUsers,0);
    assert.equal(f.retained(),false);assert.deepEqual(f.warnings,[]);
    assert.equal(f.links[0].rebuildAppliedMainSha256,f.pin(P)[0]);
    assert.ok(Object.hasOwn(f.card,publicationField));assert.deepEqual(f.peer(),f.originalPeer);
});

test('unset Add refuses a changed listener draft before any effect',async t=>{
    const f=fixture(t),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    f.card.xray.extraInbounds=[{...extra,port:extra.port+1}];
    await assert.rejects(f.run(false,f.consent(p)),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.deepEqual(f.events,[]);
});

test('unset Add refuses wrong SAN at the repeated membership trust check before stop',async t=>{
    const f=fixture(t,{fault:'repeat-sni-drift'}), links=structuredClone(f.links);
    const pins=ids.map(id=>[f.pin(id),f.pin(id,'bridge')]);
    const p=await f.run(true), consent=f.consent(p);
    assert.equal(p.clientChangesConfirmable,true);
    assert.equal(isOrdinaryMembershipConsent({nodeId:P,...consent}),true);
    assert.deepEqual(f.trust.splice(0),['listener','dialer','listener','dialer']);
    const outcome=await f.run(false,consent);
    assert.deepEqual(outcome,{status:'not-dispatched'});
    assert.equal(noDispatchHandedBack(outcome),true);
    assert.deepEqual(f.trust,['listener','dialer','listener','dialer','rotate','listener-different-san']);
    assert.deepEqual(f.events,[]);assert.equal(f.active(),true);assert.equal(f.retained(),false);
    assert.deepEqual(f.warnings,[]);assert.equal(f.stages.size,0);
    assert.deepEqual(ids.map(id=>[f.pin(id),f.pin(id,'bridge')]),pins);
    assert.equal(f.config(),f.initialConfig);assert.deepEqual(f.links,links);
    assert.equal(Object.hasOwn(f.card,publicationField),false);
});

test('unset: stock Add then actual-receipt Drop; unchanged peers keep bytes and epochs',async t=>{
    const f=fixture(t), other=structuredClone(f.links[1]);
    for(const drop of [false,true]){
        const p=await f.run(true);assert.equal(p.allowed,false);assert.equal(p.clientChangesConfirmable,true);
        assert.deepEqual(p.clientChanges[0].inbounds,[{tag:extra.inboundTag,port:extra.port,changes:[{field:drop?'removed':'added'}]}]);
        assert.deepEqual(f.events,[]);
        assert.equal(isOrdinaryMembershipConsent({nodeId:P,...f.consent(p)}),true);
        const oldEpoch=f.links[0].rebuildApplyEpoch;
        const steps=[], plans=[];
        const progress={advance:step=>steps.push(step), plan:plan=>plans.push(plan)};
        const result=await f.run(false,{...f.consent(p),progress});assert.equal(result.allowed,true);
        assert.deepEqual(f.events.splice(0),lifecycle);
        assert.deepEqual(steps,['servers','profiles','recheck','prepare','agent-stop','prepare','publish',
            'main-publication','agent-start','agent-reconcile','verify','settle','finish']);
        assert.deepEqual(plans,[steps.slice(3)]);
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

test('unset same-tag Apply refuses stock health drift after staging and before live publication',async t=>{
    const f=fixture(t,{edited:true,fault:'same-tag-health-drift'}), links=structuredClone(f.links);
    const pins=ids.map(id=>[f.pin(id),f.pin(id,'bridge')]);
    const p=await f.run(true), consent=f.consent(p);
    assert.equal(p.clientChangesConfirmable,true);
    assert.equal(isOrdinaryMembershipConsent({nodeId:P,...consent}),false);
    assert.deepEqual(f.events,[]);
    await assert.rejects(f.run(false,consent),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.deepEqual(f.acquisitions,[undefined,undefined]);
    assert.deepEqual(f.stageRoster,ids.flatMap(id=>[`${id}:main`,`${id}:bridge`]));
    assert.deepEqual(f.events,[...ids.flatMap(()=>['stage-main','stage-bridge']),
        'health-publication','online-publication',...ids.map(()=>'dispose')]);
    assert.equal(f.card.status,'offline');assert.equal(f.card.healthFailures,3);assert.equal(f.card.onlineUsers,0);
    assert.equal(f.active(),true);assert.equal(f.retained(),false);assert.equal(f.stages.size,0);
    assert.deepEqual(ids.map(id=>[f.pin(id),f.pin(id,'bridge')]),pins);
    assert.equal(f.config(),f.initialConfig);assert.deepEqual(f.links,links);
    assert.equal(Object.hasOwn(f.card,publicationField),false);
});

test('ordinary Apply refuses a partial MAIN drift mark after staging and disposes every native stage',async t=>{
    const {configureMainDrift}=require('../mainDrift');
    const f=fixture(t,{edited:true}), p=await f.run(true);
    const links=structuredClone(f.links), pins=ids.map(id=>[f.pin(id),f.pin(id,'bridge')]);
    const durable=new Set(), attempts=[];
    configureMainDrift({collection(){return {
        async findOne(){return null;},
        async updateMany({_id},{$set},options){
            assert.equal(options.writeConcern.w,'majority');
            assert.equal(options.upsert,true);
            assert.equal($set.source,'apply');
            assert.equal(f.stages.size,ids.length*2);
            assert.ok(!f.events.includes('put'));
            attempts.push(_id);
            durable.add(_id);
            if(_id===P)throw Error('private lost majority ACK after update');
            return {acknowledged:true,matchedCount:0,modifiedCount:0,upsertedCount:1,upsertedId:_id};
        },
    };}},{enabled:true});
    t.after(()=>configureMainDrift());
    await assert.rejects(f.run(false,f.consent(p)),{code:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',message:'C3_MAIN_DRIFT_MARK_UNCONFIRMED'});
    assert.deepEqual(attempts.sort(),[...ids].sort());
    assert.deepEqual([...durable].sort(),[...ids].sort());
    assert.deepEqual(f.events,[...ids.flatMap(()=>['stage-main','stage-bridge']),...ids.map(()=>'dispose')]);
    assert.equal(f.stages.size,0);
    assert.deepEqual(f.links,links);
    assert.deepEqual(ids.map(id=>[f.pin(id),f.pin(id,'bridge')]),pins);
});

test('membership MAIN drift refusal never sends STOP and settles the durable no-dispatch journal',async t=>{
    const {configureMainDrift}=require('../mainDrift');
    const f=fixture(t,{durable:true}), p=await f.run(true);
    const pins=ids.map(id=>[f.pin(id),f.pin(id,'bridge')]);
    const attempts=[];
    configureMainDrift({collection(){return {
        async findOne(){return null;},
        async updateMany({_id},{$set},options){
            attempts.push([_id,$set.source,$set.operationId,options.upsert,options.writeConcern.w]);
            throw Error('private lost mark ACK');
        },
    };}},{enabled:true});
    t.after(()=>configureMainDrift());
    await assert.rejects(f.run(false,f.consent(p)),{code:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',message:'C3_MAIN_DRIFT_MARK_UNCONFIRMED'});
    assert.deepEqual(attempts,[[P,'membership',f.context.id,true,'majority']]);
    assert.ok(!f.events.some(e=>['stop','stage-main','put','start'].includes(e)));
    assert.equal(f.journalRows.get(f.context.id).status,'not-dispatched');
    assert.equal(f.lockRows.size,0);
    assert.equal(f.stages.size,0);
    assert.deepEqual(ids.map(id=>[f.pin(id),f.pin(id,'bridge')]),pins);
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
    ['config-reply-lost',['stop','stage-main','stage-bridge','put','agent-config','dispose']],
    ['start-lost',['stop','stage-main','stage-bridge','put','agent-config','start','dispose']],
    ['health',lifecycle.filter(e=>e!=='sync').slice(0,8)],['sync-lost',lifecycle.slice(0,9)],
    ['readback',lifecycle.slice(0,9)],['lost-commit',lifecycle.slice(0,12)],['receipt-drift',lifecycle.slice(0,12)],
]) test(`unset ${fault}: retained, no recovery or retry after uncertainty`,async t=>{
    const f=fixture(t,{fault}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(p)),unconfirmed);
    assert.deepEqual(f.events,expected);assert.equal(f.retained(),true);
    if(fault==='config-reply-lost'){
        assert.equal(f.active(),false);
        assert.ok(JSON.parse(f.config()).inbounds.some(row=>row.tag===extra.inboundTag));
        assert.equal(Object.hasOwn(f.card,publicationField),false);
    }
    assert.deepEqual(f.peer(),f.originalPeer);
});

for(const [fault,reason,tail,active] of [
    ['post-config-pin','agent-config-sha',['start','health','dispose'],true],
    ['post-options','options',['start','health','dispose'],true],
    ['post-snapshot','snapshot',['start','health','dispose'],true],
    ['post-node-edit','snapshot',['start','health','dispose'],true],
    ['post-written-node-edit','snapshot',['agent-config','start','health','dispose'],true],
    ['post-binding','agent-connection',['dispose'],false],
    ['post-reader-lost','agent-connection',['dispose'],false],
    ['recovery-owner-lost','agent-config-sha',['dispose'],false],
    ['recovery-reader-at-handoff','agent-config-sha',['recovery-handoff-refused','dispose'],false],
    ['recovery-binding-lost','agent-config-sha',['dispose'],false],
    ['recovery-health-refused','agent-config-sha',['start','health','dispose'],true],
    ['post-recovery-failed','agent-config-sha',['start','dispose'],false],
]) test(`unset ${fault}: recover agent on disk config but retain original unknown`,async t=>{
    const f=fixture(t,{fault}),p=await f.run(true);
    assert.equal(p.clientChangesConfirmable,true);
    await assert.rejects(f.run(false,f.consent(p)),unconfirmed);
    assert.equal(f.retained(),true);
    assert.equal(f.active(),active);
    if(fault==='post-written-node-edit')assert.ok(JSON.parse(f.config()).inbounds.some(row=>row.tag===extra.inboundTag));
    else assert.equal(f.config(),f.initialConfig);
    assert.ok(JSON.parse(f.file(P).bytes).inbounds.some(row=>row.tag===extra.inboundTag));
    assert.equal(Object.hasOwn(f.card,publicationField),false);
    assert.deepEqual(f.events,['stop','stage-main','stage-bridge','put',...tail]);
    assert.deepEqual(f.warnings,[{event:'rebuild.membership.unknown',phase:'agent-config',reason}]);
    assert.deepEqual(f.peer(),f.originalPeer);
});

// The sibling transport supplies restoreMembershipAgent. Model its receipt
// separately from the stock transport ledger above.
for(const fault of ['stop-lost','drained-drift','stage-failed','restore-unconfirmed','recovery-health'])
    test(`prepublication ${fault}: hand back only after confirmed recovery and cleanup`,async t=>{
        load(t,'../../utils/logger',{warn(){}});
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
