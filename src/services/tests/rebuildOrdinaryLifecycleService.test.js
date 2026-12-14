'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync, mkdtempSync, rmSync } = require('node:fs');
const { createRequire } = require('node:module');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { compileFunction } = require('node:vm');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { admitLifecycle } = require('../rebuildClientChanges');
const { appliedLink } = require('../rebuildAppliedLink');
const { buildAgentConfig } = require('../buildAgentConfig');
const { publicationField, prepareExtraPublication } = require('../rebuildExtraInboundPublication');
const { digest } = require('../rebuildOrdinaryLifecycle');
const { nodeLockVerifier } = require('../rebuildLocks');
const [P,B,L] = ['1','2','3'].map(c => c.repeat(24));
const token = 'synthetic-fixture-agent';
const extra = { inboundTag:'fixture-extra', port:8443, security:'none' };
const ok = stdout => ({ code:0, stderr:'', stdout });
const query = value => ({ read() { return this; }, readConcern() { return this; }, select() { return this; },
    async lean() { return structuredClone(value); }, async exec() { return structuredClone(value); } });

function fixture(t, { drop = false, enabled = true, injected = false, noMembership = false, joined = false, directPeer = false,
    installedAgentConfig = false, unexpectedAgentConfig = false } = {}) {
    const machineId = 'f'.repeat(32);
    const nodes = [P,B], cards = nodes.map((_id,i) => ({ _id, type:'xray', cascadeRole:i ? directPeer?'relay':'bridge':'portal', active:true,
        ip:`192.0.2.${i+1}`, port:443, xray:{ security:'none', extraInbounds:[], agentToken:token } }));
    const card = cards[0];
    const anchor = { _id:L, portalNode:P, bridgeNode:B, active:true, mode:'reverse', status:'deployed',
        tunnelProtocol:'vless', tunnelTransport:'tcp', tunnelEncryption:'none', tunnelSecurity:'none', tunnelPort:44000,
        tunnelUuid:'00000000-0000-4000-8000-000000000001' };
    anchor.rebuildApplied = appliedLink(anchor);
    anchor.rebuildApplyEpoch = 'a'.repeat(32);
    const links = [anchor], env = { C3_REBUILD_ENABLED:'true', C3_REBUILD_CHAIN_APPLY:enabled?'1':'0', ENCRYPTION_KEY:'fixture-root'.repeat(4) };
    const installed = directPeer ? [{node:B,status:'installed',desiredState:'installed',routingMode:'follow-relay',routingVersion:1,
        rebuildMachineId:machineId,secretRevision:1,tproxyPort:12345,fwmark:1,routeTable:99}] : [];
    if (directPeer) {
        cards[1].ssh = {port:22,username:'root'};
        Object.assign(env,{C3_REBUILD_L2TP_INSTALL_ENABLED:'true',C3_REBUILD_L2TP_RELAY_ID:B,
            C3_REBUILD_L2TP_RELAY_MACHINE_ID:machineId,C3_REBUILD_L2TP_SSH_SHA256:'e'.repeat(64)});
    }
    if (drop) card.xray.extraInbounds = [extra];
    const preimages = composeRebuildProfiles({ nodes:cards, links, controlPlaneAddresses:cards.map(n=>n.ip), followRelayStates:installed });
    const slot = (nodeId,profile) => preimages.find(row=>row.nodeId===nodeId&&row.profile===profile).config;
    const agentBefore = buildAgentConfig(card,token,62080,61000,true,installedAgentConfig ? undefined : {enabled:false});
    if (unexpectedAgentConfig) agentBefore.listen = '127.0.0.1:62080';
    if (drop) card[publicationField] = prepareExtraPublication(card,slot(P,'main'),{nodeId:P,added:[extra.inboundTag],removed:[],edited:[]}).update.$set[publicationField];
    const raw = (n,p) => JSON.stringify(slot(n,p));
    anchor.rebuildAppliedMainSha256 = digest(raw(P,'main'));
    card.xray.extraInbounds = drop||noMembership?[]:[extra];
    const flows = agentBefore.inbounds.map(({tag,flow})=>[tag,flow]);
    const configPin = { sha256:digest(JSON.stringify(agentBefore,null,2)), generation:['1','2','3'], metadata:[384,0,0] };
    const gen = (n,p) => ['1', n===P?'2':'3',p==='main'?'4':'5'];
    let held = false, forceLateDrift = false, lateDrift = false, hostCommands = 0, pinned = 0, closed = 0, runs = 0, activations = 0;
    const proof = n => ({ main:digest(raw(n,'main')), generation:gen(n,'main'),xray:[14,'a'.repeat(32)],agent:[13,'b'.repeat(32),100],
        agentConfig:configPin.generation,agentConfigPin:configPin, metadata:[416,0,0], tls:true, token:digest(token), flows });
    const fingerprintCommand = require('../rebuildRelayDirect').bundledMainFingerprintCommand();
    const expectHeld = () => { assert.equal(held,true); assert.ok(nodes.every(n=>nodeLockVerifier(n)())); };
    class FixtureSSH {
        constructor(node) { this.id = String(node._id); }
        async connect() { expectHeld(); }
        async connectApplyOnce() {
            expectHeld(); pinned++;
            return Object.assign((cmd,opts)=>this.exec(cmd,opts),{verifyConnection:()=>true});
        }
        async connectDirectOnce() {
            assert.equal(this.id,B);
            expectHeld();
            return Object.assign((cmd,opts)=>this.exec(cmd,opts),{verifyConnection:()=>true});
        }
        async exec(cmd,opts) {
            expectHeld();
            const n = this.id;
            assert.equal(opts?.stdin,undefined);
            assert.ok(!cmd.includes(token));
            if (directPeer&&n===B&&cmd.includes('/etc/machine-id')) return ok(`${machineId}\n`);
            if (cmd==='/usr/local/bin/xray version') return ok('Xray 25.12.8 fixture\n');
            if (cmd===fingerprintCommand) return ok(`${digest(raw(n,'main'))}\n`);
            if (cmd.includes('/usr/local/bin/xray api lsrules')) return ok('{}');
            if (cmd.startsWith('if test -f ')) return ok(raw(n,cmd.includes('xray-bridge')?'bridge':'main'));
            if (cmd.includes('from contextlib import ExitStack')) {
                hostCommands++;
                const profiles = cmd.endsWith(' /usr/local/etc/xray/config.json /usr/local/etc/xray-bridge/config.json')?['main','bridge']:['bridge'];
                return ok(JSON.stringify(profiles.map(p=>[digest(raw(n,p)),p==='bridge'&&n===B&&lateDrift?['1','3','9']:gen(n,p)])));
            }
            if (cmd.endsWith(' 62080 agent-config-pin')) return ok(JSON.stringify(proof(n)));
            assert.fail('unexpected command (would include any attempted writer)');
        }
        disconnect() { closed++; }
    }
    const install = (name,exports) => {
        const filename = require.resolve(name), prior = require.cache[filename];
        require.cache[filename] = { exports };
        t.after(()=>{ if (prior) require.cache[filename] = prior; else delete require.cache[filename]; });
    };
    install('../nodeSSH',FixtureSSH);
    if (directPeer) {
        const direct = require('../rebuildRelayDirect');
        install('../rebuildRelayDirect',{...direct,async applyRelayNetwork(_run,id,row,action,_proof,_merged,repair) {
            expectHeld();
            assert.equal(id,machineId);
            assert.deepEqual(row,installed[0]);
            assert.equal(action,'check-apply-network');
            assert.equal(repair,undefined);
            return true;
        }});
    }
    const storage = require('../rebuildMainStorage');
    const directory = mkdtempSync(join(tmpdir(),'ordinary-main-'));
    t.after(()=>rmSync(directory,{recursive:true,force:true}));
    storage.initializeRebuildMainStorage(directory);
    const paths = Object.fromEntries(Object.keys(storage.PATHS).map(name=>[name,join(directory,'rebuild-main',name)]));
    const authorityFile = require.resolve('../rebuildMainAuthority'), authorityRequire = createRequire(authorityFile);
    const authorityModule = { exports:{} };
    compileFunction(readFileSync(authorityFile,'utf8'),['require','module','exports'],{filename:authorityFile})(path=>
        path==='./rebuildMainStorage'?{ ...storage,PATHS:paths }:authorityRequire(path),authorityModule,authorityModule.exports);
    install('../rebuildMainAuthority',authorityModule.exports);
    install('../../models/settingsModel',{findById(key) { assert.equal(key,'settings'); return query(null); },
        get(){ assert.fail('settings create-capable API'); }});
    const actualCoordinator = require('../rebuildCoordinator');
    const filename = require.resolve('../rebuildService'), stockRequire = createRequire(filename);
    const coordinator = { ...actualCoordinator, runRebuild: (d,request)=>d.global(verify=>d.withNodes(nodes,async()=>{
        const frozenLinks = await d.links();
        const { ordinaryMain,lifecycleCard,candidates }=await d.build(nodes,frozenLinks,null,false,undefined,undefined,[]);
        const lifecycle = admitLifecycle({ request, nodes, links:frozenLinks, preimages,candidates,card:lifecycleCard,
            membershipChanged:!noMembership,ordinaryMain });
        if (!lifecycle?.change) return;
        const inspection = await d.inspectOrdinaryLifecycle({ nodes, links:frozenLinks, preimages,candidates,lifecycle,
            anchor:frozenLinks[0],singleton:false,checkSnapshot:async()=>expectHeld() });
        if (!inspection||request.preview) return inspection?.binding;
        if (forceLateDrift) lateDrift = true;
        return d.activateSerial({ ids:nodes,before:preimages,after:candidates,lifecycle,anchorId:L,selectedMainTransition:inspection.transition },verify);
    })) };
    const invalidations = [];
    install('../cascadeService',{ _invalidateTopologyCache(){invalidations.push('topology');} });
    const serial = { createSerialApply: ({admit,invalidate})=> async (linkId,{run,confirmation,selectedMainTransition})=>{
        assert.equal(linkId,L); assert.equal(selectedMainTransition,confirmation.selectedMainTransition);
        return run(async (verify,retain)=>{
            if (forceLateDrift) lateDrift = true;
            expectHeld(); assert.equal(typeof retain,'function');
            const authority = await admit({ ids:nodes,nodes:cards,links,states:new Map(installed.map(row=>[row.node,row])),verify });
            const { beforeSha256,after } = authority.peers.get(P).agentConfig;
            assert.equal(beforeSha256,configPin.sha256);
            assert.ok(after.equals(Buffer.from(JSON.stringify(buildAgentConfig(card,token,62080,61000,true,
                installedAgentConfig ? undefined : {enabled:false}),null,2))));
            assert.equal(authority.peers.get(B).agentConfig,undefined);
            if(directPeer) {
                const untouched = authority.peers.get(B);
                assert.equal(await untouched.verify(B,untouched.authoritySha256),true);
                assert.equal(await untouched.readMainSha256(),digest(raw(B,'main')));
                assert.deepEqual(confirmation.after.filter(row=>row.nodeId===B),preimages.filter(row=>row.nodeId===B));
            }
            await invalidate({subscriberPublication:true});
            activations++;
            return { status:'applied' }; // consumer sentinel; no writer or settlement fixture here
        });
    } };
    const mod = { exports:{} };
    compileFunction(readFileSync(filename,'utf8'),['require','module','exports'],{filename})(path=>
        path==='./rebuildCoordinator'&&!joined?coordinator:path==='./rebuildSerialApply'?serial:stockRequire(path),mod,mod.exports);
    const acquisitions = [];
    const db = {}, locks = { async run(fn, options) { assert.equal(held,false); held=true; runs++; acquisitions.push(options);
        try { return await fn(()=>assert.ok(held),()=>assert.fail('no retained writer in a read fixture')); }
        finally { held=false; }
    } };
    const service = mod.exports.createRebuildService({ env, locks,
        Link:{db,find:()=>query(links)}, Node:{db,find:()=>query(cards),findOne:({_id})=>query(cards.find(n=>n._id===_id))},
        State:{db,find:()=>query(installed)}, L2tpUser:{db}, assertNoRelayAccountIntent:async()=>{}, sync:{async _getUsersForNode(){ return []; }},
        cache:{async invalidateNodes(){invalidations.push('nodes');},async invalidateAllSubscriptions(){invalidations.push('subscriptions');}},
        ...(injected&&{connect:async node=>require('../rebuildTransport').createTransport(node)}) });
    return { configPin, acquisitions, invalidations, changeGeneration(){configPin.generation=['1','2','7'];}, driftAtHandoff(){forceLateDrift=true;},
        rotateRelayPin(){env.C3_REBUILD_L2TP_SSH_SHA256='d'.repeat(64);},
        counts:()=>({pinned,closed,runs,activations,hostCommands}), run(preview, confirmation){ return service.execute({
            nodeId:P,nodeSelection:true,preview,...(!preview&&(confirmation??{expectedPreview:'a'.repeat(128),acceptClientChanges:'b'.repeat(64)})) }); } };
}

for (const drop of [false,true]) test(`ordinary ${drop?'Drop':'Add'} accepts the exact installed config and preserves the absent logging block`, async t => {
    const f = fixture(t,{drop,installedAgentConfig:true});
    assert.match(await f.run(true),/^[a-f0-9]{64}$/);
    assert.deepEqual(await f.run(false),{status:'applied'});
    assert.equal(f.counts().activations,1);
});

test('ordinary Add refuses unknown agent config even without access_logs', async t => {
    const f = fixture(t,{installedAgentConfig:true,unexpectedAgentConfig:true});
    assert.equal(await f.run(true),undefined);
    assert.equal(f.counts().activations,0);
});

for (const drop of [false,true]) test(`stock constructor ${drop?'Drop':'Add'} reads and joins the original owner`,async t=>{
    const f=fixture(t,{drop});
    const preview=await f.run(true);
    assert.match(preview,/^[a-f0-9]{64}$/);
    assert.deepEqual(f.counts(),{pinned:2,closed:4,runs:1,activations:0,hostCommands:4});
    assert.equal(await f.run(true),preview);
    f.changeGeneration();
    assert.notEqual(await f.run(true),preview);
    assert.deepEqual(await f.run(false),{status:'applied'});
    assert.deepEqual(f.counts(),{pinned:8,closed:16,runs:4,activations:1,hostCommands:18});
});

for (const controls of [{enabled:false},{injected:true},{noMembership:true}]) test(`no alternate reader authority: ${JSON.stringify(controls)}`,async t=>{
    const f=fixture(t,controls);
    assert.equal(await f.run(true),undefined);
    assert.equal(f.counts().pinned,0);
    assert.equal(f.counts().activations,0);
});

test('same-byte peer BRIDGE replacement after refreshed inspection cannot reach serial handoff',async t=>{
    const f=fixture(t);
    f.driftAtHandoff();
    await assert.rejects(f.run(false),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.equal(f.counts().activations,0);
    assert.equal(f.counts().closed,4);
});

for (const drop of [false,true]) test(`ordinary coordinator and stock service join ${drop?'Drop':'Add'} only with matching consent`,async t=>{
    const f=fixture(t,{drop,joined:true});
    const preview=await f.run(true);
    assert.equal(preview.allowed,false);
    assert.equal(preview.clientChangesConfirmable,true);
    assert.deepEqual(preview.clientChanges[0].inbounds,[{tag:extra.inboundTag,port:extra.port,changes:[{field:drop?'removed':'added'}]}]);
    const expectedPreview=preview.previewId;
    await assert.rejects(f.run(false,{expectedPreview}),{code:'REBUILD_CLIENT_CHANGE'});
    await assert.rejects(f.run(false,{expectedPreview,acceptClientChanges:'0'.repeat(64)}),{code:'REBUILD_CLIENT_CHANGE'});
    f.changeGeneration();
    await assert.rejects(f.run(false,{expectedPreview,acceptClientChanges:preview.acceptClientChanges}),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.equal(f.counts().activations,0);
    const fresh=await f.run(true);
    assert.notEqual(fresh.previewId,preview.previewId);
    assert.equal((await f.run(false,{expectedPreview:fresh.previewId,acceptClientChanges:fresh.acceptClientChanges})).allowed,true);
    assert.equal(f.counts().activations,1);
    assert.deepEqual(f.acquisitions.at(-1),{allowStaleUnlock:false});
    assert.deepEqual(f.invalidations,['nodes','subscriptions','topology']);
});

for (const drop of [false,true]) test(`ordinary ${drop?'Drop':'Add'} retains an installed DIRECT relay without writing to it`,async t=>{
    const f=fixture(t,{drop,joined:true,directPeer:true});
    const preview=await f.run(true);
    assert.equal(preview.clientChangesConfirmable,true);
    f.rotateRelayPin();
    const confirm = p => f.run(false,{expectedPreview:p.previewId,acceptClientChanges:p.acceptClientChanges});
    await assert.rejects(confirm(preview),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.equal(f.counts().activations,0);
    assert.equal((await confirm(await f.run(true))).allowed,true);
    assert.equal(f.counts().activations,1);
});
