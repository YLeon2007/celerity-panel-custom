'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, readFileSync, writeFileSync, statSync, renameSync, rmSync } = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { generateX25519KeysLocal } = require('../../services/cryptoService');
const { publicationField, managedInboundSha256 } = require('../../services/rebuildExtraInboundPublication');
const { mount, PUBLIC, P, R, B, L, M, oldSni, newSni, extra, uuid } = require('./helpers/rebuildClientConsentFixture');

test.after(() => require.cache[require.resolve('../../services/sshPoolService')]?.exports.closeAll());

for(const [label,selector,path] of [
    ['node',{nodeId:R},'/topology/deploy'],
    ['link',{linkId:M},`/links/${M}/deploy`],
])for(const [change,description] of [
    ['heartbeat','tolerates healthy agent tick'],['client SNI','rejects card edit'],
    ['onlineUsers','tolerates node online count'],['traffic','tolerates node traffic accounting'],
    ['node revision','rejects node revision drift'],['health status','rejects health transition'],
])test(`mounted client consent: ${label} activation ${description}`,async t=>{
    const f=mount(t,{installed:true});
    const node=f.edit(R), before=structuredClone(f.profiles);
    const {status,body:report}=await f.preview(selector);
    assert.equal(status,200);
    assert.ok(report.acceptClientChanges);
    f.hooks.activation=()=>{
        assert.ok(f.owner);
        delete f.hooks.activation;
        node.agentLastSeen=new Date(1000);
        node.updatedAt=new Date(1000);
        if(change==='onlineUsers')f.cards.find(x=>x._id===P).onlineUsers=1;
        if(change==='traffic')node.traffic={tx:8192,rx:8192,lastUpdate:new Date(1000)};
        if(change==='client SNI')node.xray.realitySni=['different.fixture.invalid'];
        if(change==='node revision')node.__v=(node.__v??0)+1;
        if(change==='health status')node.status='offline';
    };
    const applied=await f.confirm(report,selector,{},path);
    assert.equal(f.hooks.activation,undefined);
    assert.equal(f.owner,undefined);
    if(['client SNI','node revision','health status'].includes(change)){
        assert.equal(applied.status,409);
        assert.equal(applied.body.error.code,'REBUILD_PREVIEW_CHANGED');
        assert.deepEqual(f.trace,[]);
        assert.deepEqual(f.profiles,before);
    }else{
        assert.equal(applied.status,200);
        assert.ok(f.trace.includes('publish-apply-profiles'));
        assert.deepEqual(f.profile(R).inbounds.find(row=>row.tag==='clients').streamSettings.realitySettings.serverNames,[newSni]);
    }
});

for(const [label,options,changed,selector] of [
    ['portal via confirmed link',{subscription:true},P,{linkId:L}],
    ['relay with installed DIRECT and active component',{installed:true},R,{nodeId:R}],
    ['bridge MAIN via confirmed link',{},B,{linkId:M}],
    ['installed DIRECT with no links',{installed:true,empty:true},R,{nodeId:R}],
    ['installed DIRECT with only drafts',{installed:true,draft:true},R,{nodeId:R}],
])test(`mounted guarded client Apply: ${label}`,async t=>{
    const f=mount(t,options);
    const subscriber=async()=>{
        const out=await f.send('/api/files/fixture-token?format=raw');assert.equal(out.status,200,out.body);
        return new URL(out.body.split('\n').find(row=>row.startsWith('vless://'))).searchParams.get('sni');
    };
    if(options.subscription)assert.equal(await subscriber(),oldSni);
    const original=structuredClone(f.profiles), oldRows=structuredClone(f.rows);
    const node=f.edit(changed), {status,body:report}=await f.preview(selector);
    assert.equal(status,200,JSON.stringify(report));
    assert.equal(report.allowed,false);
    assert.equal(report.clientChangesConfirmable,true,JSON.stringify(report));
    assert.match(report.acceptClientChanges,/^[a-f0-9]{64}$/);
    assert.deepEqual(report.clientChanges,[{nodeId:changed,nodeName:node.name,inbounds:[{
        tag:'clients',port:node.port,changes:[{field:'sni',before:[oldSni],after:[newSni]}],
    }]}]);
    assert.deepEqual(f.trace,[]);
    if(options.subscription)assert.equal(await subscriber(),oldSni,'warm cache before successful Apply');
    assert.deepEqual(report.nodes.map(n=>n.nodeId),options.empty||options.draft?[R]:[P,R,B]);
    const declined=await f.confirm({...report,acceptClientChanges:null},selector);
    assert.equal(declined.body.error.code,'REBUILD_CLIENT_CHANGE');
    assert.equal((await f.confirm({...report,acceptClientChanges:'f'.repeat(64)},selector)).status,409);
    assert.equal((await f.confirm(report,selector,{token:'bad'})).status,403);
    assert.deepEqual(f.trace,[]);
    const deployed=await f.confirm(report,selector,{},changed===P?`/links/${L}/deploy`:undefined);
    assert.equal(deployed.status,200,JSON.stringify(deployed.body));
    assert.equal(deployed.body.previewId,report.previewId);
    assert.equal(deployed.body.allowed,true);
    assert.equal(deployed.body.acceptClientChanges,undefined);
    assert.equal(f.owner,undefined);
    const main=f.profile(changed);
    assert.deepEqual(main.inbounds.find(i=>i.tag==='clients').streamSettings.realitySettings.serverNames,[newSni]);
    if(options.installed){
        assert.ok(f.trace.includes('direct-candidate-validated'));
        assert.ok(f.trace.includes('prepare-apply-network'));
        assert.ok(f.trace.includes('restart-apply-network'));
        assert.ok(f.trace.includes('finalize-apply-profiles'));
        assert.ok(main.inbounds.some(i=>i.tag===`relay-l2tp-${R}`));
    }
    if(options.empty||options.draft){
        assert.deepEqual(f.rows,oldRows);
        assert.deepEqual([...new Set(f.connections)],[R]);
        for(const [name,bytes] of original)if(!name.startsWith(R))assert.equal(f.profiles.get(name),bytes);
    }
    if(options.subscription){
        assert.ok(f.trace.indexOf('nodes:invalidate')>f.trace.indexOf('commit'));
        assert.ok(f.trace.indexOf('sub:invalidate')>f.trace.indexOf('nodes:invalidate'));
        assert.equal(await subscriber(),newSni);
    }
    const n=f.trace.length;
    assert.equal((await f.confirm(report,selector)).status,409);
    assert.equal(f.trace.length,n);
});

test('mounted admission rejects mismatch, roster drift, stale private patch, scoped and retirement routes',async t=>{
    const f=mount(t), selector={linkId:L}, node=f.edit(P);
    const report=(await f.preview(selector)).body;
    assert.equal(report.clientChangesConfirmable,true);
    const prior=structuredClone(node.xray);
    node.xray.realityPublicKey=generateX25519KeysLocal().publicKey;
    const mismatch=(await f.preview(selector)).body;
    assert.equal(mismatch.clientChangesConfirmable,undefined);
    assert.deepEqual(mismatch.clientChanges[0].inbounds[0].changes.at(-1),{field:'publicKey',before:'changed',after:'changed'});
    assert.ok(!JSON.stringify(mismatch).includes(node.xray.realityPublicKey));
    assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_CLIENT_CHANGE');
    Object.assign(node.xray,prior);
    const {privateKey,publicKey}=generateX25519KeysLocal();
    Object.assign(node.xray,{realityPrivateKey:privateKey,realityPublicKey:publicKey});
    const rotation=(await f.preview(selector)).body;
    assert.equal(rotation.clientChangesConfirmable,true);
    assert.ok(!JSON.stringify(rotation).includes(privateKey)&&!JSON.stringify(rotation).includes(publicKey));
    assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_PREVIEW_CHANGED');
    assert.equal((await f.confirm({...rotation,acceptClientChanges:report.acceptClientChanges},selector)).status,409);
    assert.equal((await f.confirm(rotation,{linkId:M})).status,409);
    assert.equal((await f.confirm(rotation,selector,{method:'DELETE'},`/links/${L}`)).status,400);
    f.users.get(P)[0].xrayUuid=uuid(123);
    assert.equal((await f.preview(selector)).body.clientChangesConfirmable,undefined);
    f.users.get(P)[0].xrayUuid=uuid(81);
    const main=f.profile(R);main.routing.rules.push({ruleTag:'rebuild-policy-transit-abcdef01-default'});
    f.profiles.set(`${R}:main`,JSON.stringify(main));
    const scoped=(await f.preview(selector)).body;
    assert.equal(scoped.clientChangesConfirmable,undefined);
    assert.equal((await f.confirm(rotation,selector)).body.error.code,'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE');
    assert.deepEqual(f.trace,[]);
});

test('post-stage preimage drift prevents publication',async t=>{
    const f=mount(t), selector={nodeId:P}; f.edit(P);
    const report=(await f.preview(selector)).body;
    f.hooks.stage=()=>{
        const cfg=f.profile(R);cfg.outbounds[0].tag='changed-while-staging';f.profiles.set(`${R}:main`,JSON.stringify(cfg));
    };
    assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_PREVIEW_CHANGED');
    assert.ok(f.trace.every(item=>item.startsWith('stage:')));
    assert.equal(f.owner,undefined);
});


test('post-restart readback mismatch prevents settlement and cache invalidation',async t=>{
    const f=mount(t), selector={nodeId:P}; f.edit(P);
    const report=(await f.preview(selector)).body;
    f.hooks.restart=node=>{
        if(node!==P)return;
        const cfg=f.profile(P);cfg.inbounds.find(i=>i.tag==='clients').streamSettings.realitySettings.serverNames=[oldSni];
        f.profiles.set(`${P}:main`,JSON.stringify(cfg));
    };
    assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_READBACK_MISMATCH');
    assert.ok(f.trace.includes(`put:${P}:main`));
    assert.ok(!f.trace.includes('commit')&&!f.trace.includes('invalidate'));
});

test('DIRECT singleton refuses orphaned profile or changed draft scope before writing',async t=>{
    const f=mount(t,{installed:true,draft:true}), selector={nodeId:R}; f.edit(R);
    const report=(await f.preview(selector)).body;
    f.rows[0].tunnelPort++;
    assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_LINK_CHANGED');
    const main=f.profile(R);main.outbounds.push({tag:'fwd-cafebabe',protocol:'vless'});
    f.profiles.set(`${R}:main`,JSON.stringify(main));
    const blocked=(await f.preview(selector)).body;
    assert.equal(blocked.clientChangesConfirmable,undefined);
    assert.equal(blocked.allowed,false);
    assert.deepEqual(f.trace,[]);
});

const subscribeRaw=async f=>{
    const out=await f.send('/api/files/fixture-token?format=raw');
    assert.equal(out.status,200,out.body);
    return out.body;
};

for(const kind of ['added','removed'])test(`mounted portal membership ${kind} is reported but cannot dispatch`,async t=>{
    t.mock.method(require('../../services/rebuildMode'),'isRebuildEnabled',()=>true);
    const dropping=kind==='removed';
    const f=mount(t,{subscription:true,extraInstalled:dropping}), node=f.cards[0], selector={nodeId:P};
    const baseline=await subscribeRaw(f);
    assert.equal(/:45001\?/.test(baseline),dropping);
    assert.ok(f.redisEntries.size>=2);
    node.xray.extraInbounds=dropping?[]:[{...extra}];
    const original=structuredClone(f.profiles), cards=structuredClone(f.cards), rows=structuredClone(f.rows);
    const cached=structuredClone(f.redisEntries);
    const {status,body:report}=await f.preview(selector);
    assert.equal(status,200);
    assert.equal(report.allowed,false);
    assert.deepEqual(report.clientChanges,[{nodeId:P,nodeName:node.name,inbounds:[{
        tag:extra.inboundTag,port:extra.port,changes:[{field:kind}],
    }]}]);
    assert.equal(Object.hasOwn(report,'clientChangesConfirmable'),false);
    assert.equal(Object.hasOwn(report,'acceptClientChanges'),false);
    assert.doesNotMatch(JSON.stringify(report),/inboundSha256|rebuildAppliedExtraInbounds/);
    // A well-formed but unissued consent cannot arm the default writer.
    const operationId=uuid(45);
    const refused=await f.confirm({...report,acceptClientChanges:'a'.repeat(64)},selector,{operationId});
    assert.deepEqual([refused.status,refused.body.error?.code,refused.body.operationId,refused.body.applyOutcome],
        [409,'REBUILD_CLIENT_CHANGE',operationId,'not-dispatched']);
    assert.deepEqual(refused.body.preview,report);
    const statusReply=await f.send(`${PUBLIC}/rebuild/operations/${operationId}`);
    assert.deepEqual(statusReply,{status:200,body:{operationId,status:'not-dispatched'}});
    assert.equal((await f.confirm(report,selector)).body.error?.code,'REBUILD_CLIENT_CHANGE');
    assert.equal(await subscribeRaw(f),baseline);
    assert.deepEqual(f.profiles,original);
    assert.deepEqual(f.cards,cards);
    assert.deepEqual(f.rows,rows);
    assert.deepEqual(f.redisEntries,cached);
    assert.deepEqual(f.hostEffects,[]);
    assert.deepEqual(f.trace,[]);
    assert.equal(f.owner,undefined);
    t.diagnostic('No consent; Confirm 409 REBUILD_CLIENT_CHANGE; matching operation GET not-dispatched; zero effects');
});

const sha = bytes => createHash('sha256').update(bytes).digest('hex');

for (const dropping of [false,true]) test(`scoped selected MAIN ${dropping?'Drop':'Add'} binds native file preimages but cannot dispatch`,async t=>{
    const root=mkdtempSync(join(tmpdir(),'selected-main-'));
    t.after(()=>rmSync(root,{recursive:true,force:true}));
    const preflight=require('../../services/rebuildSelectedMainPreflight');
    const inspect=preflight.inspectSelectedMainPreflight, inspections=[];
    t.mock.method(preflight,'inspectSelectedMainPreflight',async input=>{
        const proof=await inspect(input);
        inspections.push({input,proof});
        return proof;
    });
    const selector={nodeId:P}, selected=`${P}:main`;
    let census=0, drift=false, missingHistory=false;
    const file=key=>join(root,key);
    const reader={
        async observeProfiles({nodeId,nodeIds}){
            assert.equal(nodeId,P);
            assert.deepEqual(nodeIds,f.cards.map(row=>row._id).sort());
            assert.ok(f.owner);
            if(++census===2&&drift){
                const path=file(`${B}:bridge`);
                writeFileSync(`${path}.next`,readFileSync(path),{flag:'wx',mode:0o600});
                renameSync(`${path}.next`,path);
            }
            return [...f.profiles.keys()].map(key=>{
                const [nodeId,profile]=key.split(':');
                const {dev,ino,ctimeNs}=statSync(file(key),{bigint:true});
                return {nodeId,profile,bytes:readFileSync(file(key)),generation:sha(`${dev}:${ino}:${ctimeNs}`)};
            });
        },
        async previousExtras({nodeId,mainSha256}){
            assert.ok(f.owner);
            assert.equal(nodeId,P);
            if(missingHistory)return;
            const archive=JSON.parse(readFileSync(file('history')));
            assert.equal(mainSha256,archive.mainSha256);
            return archive.extras;
        },
        apply(){assert.fail('an observation seam must never be used as a writer');},
    };
    const f=mount(t,{scopedMembership:true,extraInstalled:dropping,selectedMainReader:reader});
    const node=f.cards[0], prior=structuredClone(node);
    for(const [key,bytes] of f.profiles)writeFileSync(file(key),bytes,{flag:'wx',mode:0o600});
    writeFileSync(file('history'),JSON.stringify({mainSha256:sha(f.profiles.get(selected)),extras:prior.xray.extraInbounds}),{mode:0o600});
    const untouched=await f.preview(selector);
    assert.deepEqual([untouched.status,untouched.body.noChanges,untouched.body.allowed,census],[200,true,true,0]);
    node.xray.extraInbounds=dropping?[]:[{...extra}];
    const cards=structuredClone(f.cards), links=structuredClone(f.rows), profiles=structuredClone(f.profiles);

    const response=await f.preview(selector), report=response.body;
    assert.equal(response.status,200,JSON.stringify(report));
    assert.equal(report.allowed,false);
    assert.equal(report.acceptClientChanges,undefined);
    assert.equal(report.clientChangesConfirmable,undefined);
    assert.equal(census,2,JSON.stringify({report,inspections:inspections.length}));
    assert.equal(inspections.length,1);
    const {input,proof}=inspections[0];
    assert.ok(proof,'expected the exact composed delta to pass read-side qualification');
    assert.doesNotMatch(JSON.stringify(report),new RegExp(proof.beforeMainSha256+'|'+proof.templateMainSha256));

    // Invoke the real host plan on the mounted composer's exact bytes, not a
    // canned successor. The drained client image is synthetic; no host writer
    // or daemon is invoked here. Native roundtrip is a separate integration test.
    const {buildAgentConfig}=require('../../services/nodeSetup');
    const agent=card=>JSON.stringify(buildAgentConfig(card,'fixture-membership-token',19105,61000,true));
    const template=JSON.stringify(input.candidates.find(row=>row.nodeId===P&&row.profile==='main').config);
    assert.equal(proof.templateMainSha256,sha(template));
    const native=spawnSync('/usr/bin/python3',['-I','-B','-c',`
import hashlib, json, sys
sys.path.insert(0, sys.argv[1])
from rebuildMembershipPlan import MembershipPlan, NamedUser
d = json.load(sys.stdin)
images = {key: value.encode() for key, value in d['images'].items()}
plan = MembershipPlan(tag=d['tag'], **images)
drained = json.loads(images['main_before'])
account = NamedUser(*d['account'])
for row in drained['inbounds']:
    if row['tag'] in plan.before:
        flow = plan.before[row['tag']]
        row['settings']['clients'] = [dict(id=account.uuid, email=account.email, level=0, **({'flow':flow} if flow else {}))]
final = plan.frozen_main(json.dumps(drained).encode(), (account,))
print(hashlib.sha256(final).hexdigest())
`,join(__dirname,'../../services')],{env:{},timeout:4000,encoding:'utf8',input:JSON.stringify({
        tag:extra.inboundTag,account:['subscriber@example.invalid',f.users.get(P)[0].xrayUuid],images:{
            main_before:readFileSync(file(selected),'utf8'),main_after:template,agent_before:agent(prior),agent_after:agent(node),
        },
    })});
    assert.equal(native.status,0,native.stderr);
    assert.match(native.stdout,/^[a-f0-9]{64}\n$/);
    assert.notEqual(native.stdout.trim(),proof.templateMainSha256);

    const optAttempt={...report,acceptClientChanges:'b'.repeat(64)};
    const exactId=uuid(dropping?63:62);
    const exact=await f.confirm(optAttempt,selector,{operationId:exactId});
    assert.deepEqual([exact.status,exact.body.error.code,exact.body.operationId,exact.body.applyOutcome],
        [409,'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE',exactId,'not-dispatched']);
    assert.deepEqual(exact.body.preview,report);
    assert.equal(census,4);
    assert.deepEqual(inspections[1].proof,proof);

    // A second census with the same bytes but a replaced peer inode cannot
    // qualify (including during a forged Confirm on the mounted route).
    drift=true;census=0;
    const operationId=uuid(dropping?61:60);
    const refused=await f.confirm(optAttempt,selector,{operationId});
    assert.equal(census,2);
    assert.equal(inspections.length,3);
    assert.equal(inspections[2].proof,undefined);
    assert.deepEqual([refused.status,refused.body.operationId,refused.body.applyOutcome],[409,operationId,'not-dispatched']);
    assert.notEqual(refused.body.preview.previewId,report.previewId);
    assert.deepEqual(await f.send(`${PUBLIC}/rebuild/operations/${operationId}`),{status:200,body:{operationId,status:'not-dispatched'}});
    if(dropping){
        // A historical publication row alone is not the previous descriptor.
        drift=false;census=0;missingHistory=true;
        const out=await f.preview(selector);
        assert.equal(out.status,200);
        assert.equal(out.body.acceptClientChanges,undefined);
        assert.equal(census,1);
        assert.equal(inspections[3].proof,undefined);
    }
    assert.deepEqual(f.cards,cards);
    assert.deepEqual(f.rows,links);
    assert.deepEqual(f.profiles,profiles);
    for(const [key,bytes] of profiles)assert.equal(readFileSync(file(key),'utf8'),bytes);
    assert.deepEqual(f.trace,[]);
    assert.deepEqual(f.hostEffects,[]);
    assert.equal(f.owner,undefined);
});

test('confirmed same-tag portal edit refreshes an installed extra with both caches warm',async t=>{
    t.mock.method(require('../../services/rebuildMode'),'isRebuildEnabled',()=>true);
    const f=mount(t,{subscription:true,extraInstalled:true}), node=f.cards[0], selector={nodeId:P};
    const original=structuredClone(f.profiles);
    const applied=await subscribeRaw(f);
    assert.match(applied,/:45001\?/);
    node.xray.extraInbounds[0].port=45002;
    assert.equal(await subscribeRaw(f),applied);
    const {body:linkEdit}=await f.preview({linkId:L});
    assert.equal(linkEdit.allowed,false);
    assert.equal(linkEdit.acceptClientChanges,undefined);
    const {body:edit}=await f.preview(selector);
    assert.equal(edit.clientChangesConfirmable,true,JSON.stringify(edit));
    const changed=await f.confirm(edit,selector);
    assert.equal(changed.status,200,JSON.stringify(changed.body));
    assert.equal(f.owner,undefined);
    const ordered=[`readback:${P}:main`,'extra:settle','commit','nodes:invalidate','sub:invalidate'].map(value=>f.trace.indexOf(value));
    assert.ok(ordered[0]>=0&&ordered.every((value,index)=>index===0||value>ordered[index-1]),f.trace.join(','));
    for(const [key,bytes] of original)if(key!==`${P}:main`)assert.equal(f.profiles.get(key),bytes);
    const edited=await subscribeRaw(f);
    assert.match(edited,/:45002\?/);
    assert.doesNotMatch(edited,/:45001\?/);
    const live=f.profile(P).inbounds.find(row=>row.tag===extra.inboundTag);
    assert.equal(node[publicationField].extras[0].inboundSha256,managedInboundSha256(live));
});

test('same-tag portal extra readback mismatch leaves the original publication and caches',async t=>{
    t.mock.method(require('../../services/rebuildMode'),'isRebuildEnabled',()=>true);
    const f=mount(t,{subscription:true,extraInstalled:true}), node=f.cards[0], selector={nodeId:P};
    const receipt=structuredClone(node[publicationField]);
    node.xray.extraInbounds[0].port=45002;
    const baseline=await subscribeRaw(f);
    const {body:report}=await f.preview(selector);
    assert.equal(report.clientChangesConfirmable,true,JSON.stringify(report));
    f.hooks.restart=id=>{
        if(id!==P)return;
        const main=f.profile(P);
        main.inbounds.find(row=>row.tag===extra.inboundTag).port++;
        f.profiles.set(`${P}:main`,JSON.stringify(main));
    };
    assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_READBACK_MISMATCH');
    assert.deepEqual(node[publicationField],receipt);
    assert.ok(!f.trace.some(event=>['extra:settle','commit','nodes:invalidate','sub:invalidate'].includes(event)));
    assert.equal(await subscribeRaw(f),baseline);
});
