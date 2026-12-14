'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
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

test('node-selected Apply localizes a failed machine-id command after Preview without writing',async t=>{
    const f=mount(t,{installed:true}), selector={nodeId:R};
    f.edit(R);
    const {status,body:report}=await f.preview(selector);
    assert.equal(status,200);
    assert.ok(report.acceptClientChanges);
    const before=structuredClone(f.profiles), reads=[];
    f.hooks.machineRead=node=>{reads.push(node);throw new Error('private SSH diagnostic');};
    const result=await f.confirm(report,selector);
    const code='REBUILD_APPLY_MACHINE_ID_UNAVAILABLE';
    assert.deepEqual(result.body.error,{code,message:require('../../services/rebuildOperationErrors').operationErrorMessage(code,'ru')});
    assert.deepEqual(reads,[R]);
    assert.deepEqual(f.trace,[]);
    assert.deepEqual(f.profiles,before);
    assert.equal(f.owner,undefined);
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

for (const dropping of [false,true]) test(`scoped selected MAIN ${dropping?'Drop':'Add'} refuses before ordinary writer admission`,async t=>{
    const reader={async observeProfiles(){assert.fail('scoped membership must not open an alternate reader');},
        apply(){assert.fail('a scoped membership change must never dispatch');}};
    const selector={nodeId:P};
    const f=mount(t,{scopedMembership:true,extraInstalled:dropping,selectedMainReader:reader});
    const untouched=await f.preview(selector);
    assert.deepEqual([untouched.status,untouched.body.noChanges,untouched.body.allowed],[200,true,true]);
    f.cards[0].xray.extraInbounds=dropping?[]:[{...extra}];
    const cards=structuredClone(f.cards), links=structuredClone(f.rows), profiles=structuredClone(f.profiles);

    const response=await f.preview(selector), report=response.body;
    assert.equal(response.status,200);
    assert.deepEqual([report.allowed,report.transitBlocked,report.transitRefusal],
        [false,true,'portal-scoped-lifecycle-unavailable']);
    assert.deepEqual(report.clientChanges[0].inbounds,
        [{tag:extra.inboundTag,port:extra.port,changes:[{field:dropping?'removed':'added'}]}]);
    assert.equal(report.acceptClientChanges,undefined);
    assert.equal(report.clientChangesConfirmable,undefined);
    const operationId=uuid(dropping?63:62);
    const refused=await f.confirm({...report,acceptClientChanges:'b'.repeat(64)},selector,{operationId});
    assert.deepEqual([refused.status,refused.body.error.code,refused.body.operationId,refused.body.applyOutcome],
        [409,'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE',operationId,'not-dispatched']);
    assert.deepEqual(refused.body.preview,report);
    assert.deepEqual(await f.send(`${PUBLIC}/rebuild/operations/${operationId}`),{status:200,body:{operationId,status:'not-dispatched'}});
    assert.deepEqual(f.cards,cards);
    assert.deepEqual(f.rows,links);
    assert.deepEqual(f.profiles,profiles);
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

const oldLabel='Старый вход';
for (const [label, uniqueName] of [['🚀 Новый вход', true], ['🚀 Новый вход', false], [oldLabel, true]]) {
    test(`subscriber naming draft needs exact consent (${label}, ${uniqueName})`, async t=>{
        t.mock.method(require('../../services/rebuildMode'),'isRebuildEnabled',()=>true);
        const f=mount(t,{subscription:true,extraInstalled:true,extraNaming:{label:oldLabel,uniqueName:false}});
        const node=f.cards[0], selector={nodeId:P};
        const original=structuredClone(f.profiles), links=structuredClone(f.rows);
        const publication=structuredClone(node[publicationField]);
        const name=body=>decodeURIComponent(new URL(body.split('\n').find(row=>row.includes(`:${extra.port}?`))).hash.slice(1));
        const baseline=await subscribeRaw(f);
        assert.match(name(baseline), /Portal \(Старый вход\)$/);
        Object.assign(node.xray.extraInbounds[0],{label,uniqueName});
        // A subscriber-only setting absent from Xray must not ride along.
        node.xray.extraInbounds[0].fingerprint='chrome';
        const {status,body:report}=await f.preview(selector);
        assert.equal(status,200,JSON.stringify(report));
        assert.equal(report.allowed,false);
        assert.equal(report.clientChangesConfirmable,true);
        assert.deepEqual(report.clientChanges[0].inbounds,[{tag:extra.inboundTag,port:extra.port,changes:[
            ...(label!==oldLabel?[{field:'label',before:oldLabel,after:label}]:[]),
            ...(uniqueName?[{field:'uniqueName',before:false,after:true}]:[]),
        ]}]);
        assert.equal((await f.confirm({...report,acceptClientChanges:null},selector)).status,409);
        assert.equal((await f.confirm({...report,acceptClientChanges:'f'.repeat(64)},selector)).status,409);
        node.xray.extraInbounds[0].label='🧭 Другое имя';
        assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_PREVIEW_CHANGED');
        assert.deepEqual(node[publicationField],publication);
        assert.deepEqual(f.trace,[]);
        assert.equal(await subscribeRaw(f),baseline);
        node.xray.extraInbounds[0].label=label;
        f.hooks.refusePublication=true;
        assert.equal((await f.confirm(report,selector)).body.error.code,'REBUILD_LINK_CHANGED');
        assert.deepEqual(node[publicationField],publication);
        assert.deepEqual(f.trace,[]);
        assert.equal(await subscribeRaw(f),baseline);
        delete f.hooks.refusePublication;
        const result=await f.confirm(report,selector);
        assert.equal(result.status,200,JSON.stringify(result.body));
        assert.deepEqual(f.profiles,original);
        assert.deepEqual(f.rows,links);
        assert.deepEqual(f.trace,['extra:settle','commit','nodes:invalidate','sub:invalidate']);
        assert.deepEqual(node[publicationField].extras[0].client,{...publication.extras[0].client,label,uniqueName});
        const expected=uniqueName?label:`${node.name} (${label})`;
        assert.equal(name(await subscribeRaw(f)),`${node.flag || ''} ${expected}`.trim());
    });
}

test('an extra inbound flag is a subscriber naming change that publishes with consent and falls back to the node flag', async t=>{
    t.mock.method(require('../../services/rebuildMode'),'isRebuildEnabled',()=>true);
    const f=mount(t,{subscription:true,extraInstalled:true,extraNaming:{label:oldLabel,uniqueName:true}});
    const node=f.cards[0], selector={nodeId:P};
    node.flag='🇺🇸';
    const original=structuredClone(f.profiles), links=structuredClone(f.rows);
    const publication=structuredClone(node[publicationField]);
    const name=body=>decodeURIComponent(new URL(body.split('\n').find(row=>row.includes(`:${extra.port}?`))).hash.slice(1));
    assert.equal(name(await subscribeRaw(f)),`🇺🇸 ${oldLabel}`);
    node.xray.extraInbounds[0].flag='🇱🇻';
    const {status,body:report}=await f.preview(selector);
    assert.equal(status,200,JSON.stringify(report));
    assert.equal(report.allowed,false);
    assert.equal(report.clientChangesConfirmable,true);
    assert.deepEqual(report.clientChanges[0].inbounds,[{tag:extra.inboundTag,port:extra.port,
        changes:[{field:'flag',before:'',after:'🇱🇻'}]}]);
    assert.deepEqual(node[publicationField],publication);
    const result=await f.confirm(report,selector);
    assert.equal(result.status,200,JSON.stringify(result.body));
    assert.deepEqual(f.profiles,original);
    assert.deepEqual(f.rows,links);
    assert.deepEqual(f.trace,['extra:settle','commit','nodes:invalidate','sub:invalidate']);
    assert.equal(node[publicationField].extras[0].client.flag,'🇱🇻');
    assert.equal(name(await subscribeRaw(f)),`🇱🇻 ${oldLabel}`);
});

const fingerprintDraft = 'rebuildSubscriberFingerprintDraft';

for (const failure of [null, 'stale-draft', 'version-changed', 'settlement-refused']) {
    test(`mounted REALITY subscription update preserves prior publication until confirmed (${failure ?? 'success and inverse'})`, async t => {
        const f = mount(t, { subscription: true, extraInstalled: true,
            extraNaming: { security: 'reality', fingerprint: 'random', ...(() => {
                const { privateKey, publicKey } = generateX25519KeysLocal();
                return { realityPrivateKey: privateKey, realityPublicKey: publicKey };
            })() } });
        const node = f.cards.find(card => card._id === P), selector = { nodeId: P };
        node.xray.fingerprint = 'random';
        node.xrayVersion = '26.3.27'; // Actual core observation takes precedence.
        const request = async () => {
            const response = await f.send('/api/files/fixture-token?format=raw');
            assert.equal(response.status, 200);
            return response.body.split('\n').filter(line => line.startsWith('vless://')).map(line => new URL(line))
                .filter(url => [String(node.port), String(extra.port)].includes(url.port)).map(url => url.searchParams.get('fp'));
        };
        const old = ['random', 'random'];
        assert.deepEqual(await request(), old);
        node[fingerprintDraft] = [
            { id: null, tag: 'clients', choice: { fingerprint: 'chrome', fingerprintPool: ['safari'] } },
            { id: extra.id, tag: extra.inboundTag, choice: { fingerprint: 'firefox', fingerprintPool: [] } },
        ];
        const { status, body } = await f.preview(selector);
        assert.equal(status, 200);
        assert.ok(body.acceptClientChanges, JSON.stringify(body));
        assert.equal(body.subscriberFingerprints.version, '26.11.9');
        assert.deepEqual(body.subscriberFingerprints.warnings.map(row => row.tag), ['clients', extra.inboundTag]);
        assert.deepEqual(body.clientChanges[0].inbounds.flatMap(row => row.changes), [
            { field: 'fingerprint', before: 'random', after: ['safari'] },
            { field: 'fingerprint', before: 'random', after: 'firefox' },
        ]);
        assert.deepEqual(await request(), old, 'warm subscription body is unchanged before consent');
        assert.equal((await f.confirm({ ...body, acceptClientChanges: undefined }, selector)).status, 409);
        assert.deepEqual(await request(), old);
        assert.deepEqual(f.trace, []);
        if (failure === 'stale-draft') node[fingerprintDraft][1].choice.fingerprint = 'safari';
        if (failure === 'version-changed') f.hooks.coreVersion = '26.3.27';
        if (failure === 'settlement-refused') f.hooks.refusePublication = true;
        const applied = await f.confirm(body, selector);
        if (failure) {
            assert.equal(applied.status, 409);
            assert.deepEqual(await request(), old);
            assert.ok(node[fingerprintDraft]);
            assert.deepEqual(f.trace, []);
            return;
        }
        assert.equal(applied.status, 200, JSON.stringify(applied.body));
        assert.deepEqual(await request(), ['safari', 'firefox']);
        assert.equal(Object.hasOwn(node, fingerprintDraft), false);
        assert.ok(!f.trace.some(row => row.startsWith('stage:') || row.startsWith('put:')));
        assert.ok(f.trace.indexOf('nodes:invalidate') > f.trace.indexOf('commit'));
        assert.equal((await f.confirm(body, selector)).status, 409);
        f.hooks.coreVersion = '26.3.27';
        node[fingerprintDraft] = [{ id: null, tag: 'clients', choice: { fingerprint: 'random', fingerprintPool: [] } }];
        const inverse = (await f.preview(selector)).body;
        assert.equal(inverse.subscriberFingerprints.version, '26.3.27');
        assert.equal((await f.confirm(inverse, selector)).status, 200);
        assert.deepEqual(await request(), ['random', 'firefox']);
    });
}

test('mounted Preview withholds consent for a mixed pool on observed 26.11.9', async t => {
    const f = mount(t), card = f.cards.find(row => row._id === P);
    card.xrayVersion = '26.3.27';
    card[fingerprintDraft] = [{ id: null, tag: 'clients', choice: { fingerprint: 'chrome', fingerprintPool: ['safari', 'random'] } }];
    const { status, body } = await f.preview({ nodeId: P });
    assert.equal(status, 200);
    assert.equal(body.allowed, false);
    assert.equal(body.acceptClientChanges, undefined);
    assert.equal(body.subscriberFingerprints.blocked, true);
    assert.deepEqual(f.trace, []);
});

test('mounted Preview checks an added extra with implicit REALITY against the observed core', async t => {
    const f = mount(t), portal = f.cards[0], selector = { nodeId: P };
    const keys = generateX25519KeysLocal();
    portal.xray.extraInbounds = [{ ...extra, security: undefined, fingerprint: 'random',
        realityPrivateKey: keys.privateKey, realityPublicKey: keys.publicKey }];
    const current = await f.preview(selector);
    assert.equal(current.status, 200);
    assert.equal(current.body.subscriberFingerprints.version, '26.11.9');
    assert.equal(current.body.subscriberFingerprints.blocked, true);
    assert.deepEqual(current.body.subscriberFingerprints.warnings, [{ tag: extra.inboundTag, port: extra.port }]);
    assert.equal(current.body.acceptClientChanges, undefined);
    f.hooks.coreVersion = '26.3.27';
    const legacy = await f.preview(selector);
    assert.equal(legacy.status, 200);
    assert.equal(legacy.body.subscriberFingerprints.version, '26.3.27');
    assert.equal(legacy.body.subscriberFingerprints.blocked, false);
    assert.deepEqual(legacy.body.subscriberFingerprints.warnings, current.body.subscriberFingerprints.warnings);
    assert.deepEqual(f.trace, []);
});

test('the shipped Preview renders mounted fingerprint changes and cancellation leaves both versions pending', async t => {
    const { readFileSync } = require('node:fs');
    const { join } = require('node:path');
    const { createHash } = require('node:crypto');
    const vm = require('node:vm'), ejs = require('ejs');
    const f = mount(t), card = f.cards.find(row => row._id === P);
    card.xray.fingerprint = 'random';
    card[fingerprintDraft] = [{ id: null, tag: 'clients', choice: { fingerprint: 'chrome', fingerprintPool: ['chrome', 'safari'] } }];
    const report = (await f.preview({ nodeId: P })).body;
    assert.ok(report.acceptClientChanges);
    const root = join(__dirname, '../../..');
    const asset = readFileSync(join(root, 'public/js/rebuild-preview.js'));
    const locale = require('../../locales/ru.json');
    const html = await ejs.renderFile(join(root, 'views/partials/rebuild-preview.ejs'), {
        lang: 'ru', t: key => require('../../middleware/i18n').t(key, 'ru'), locales: locale,
    });
    assert.ok(html.includes(`/js/rebuild-preview.js?v=${createHash('sha256').update(asset).digest('hex').slice(0, 16)}`));
    const slots = Object.fromEntries(['Title', 'Details', 'Warning', 'Apply', 'Cancel', 'Body'].map(key => [key, {}]));
    const seen = [];
    const dialog = {
        open: false,
        showModal() {
            this.open = true;
            seen.push({ details: slots.Details.textContent, warning: slots.Warning.textContent, applyHidden: slots.Apply.hidden });
            queueMicrotask(() => (seen.length === 1 ? slots.Apply : slots.Cancel).onclick({ detail: 1 }));
        },
        close() { this.open = false; this.onclose(); },
    };
    const window = {}, document = { getElementById: id => id === 'rebuildPreview' ? dialog : slots[id.slice('rebuildPreview'.length)] };
    const context = vm.createContext({ window, document });
    vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
    vm.runInContext(asset.toString(), context);
    const approval = await window.C3RebuildPreview.confirmDeploy({ report, removing: false, lookupNode: () => ({ label: 'Portal', role: 'portal' }) });
    assert.equal(approval, null);
    assert.equal(seen.length, 2);
    for (const view of seen) {
        assert.equal(view.applyHidden, false);
        assert.match(view.details, /clients/);
        assert.match(view.details, /random → .*chrome, safari/);
        assert.ok(view.warning.includes(locale.nodes.xrayFingerprintRandomWarning));
        assert.ok(view.warning.includes(locale.network.rebuildPreview.clientChanges.fingerprintWarning));
        assert.match(view.warning, /26\.11\.9/);
    }
    assert.equal(card.xray.fingerprint, 'random');
    assert.ok(card[fingerprintDraft]);
    assert.deepEqual(f.trace, []);
});

test('a naming-only Preview cannot publish a fingerprint draft saved after review', async t => {
    const keys = generateX25519KeysLocal();
    const f = mount(t, { extraInstalled: true, extraNaming: { security: 'reality', fingerprint: 'random',
        realityPrivateKey: keys.privateKey, realityPublicKey: keys.publicKey } });
    const portal = f.cards.find(card => card._id === P), selector = { nodeId: P };
    portal.xray.extraInbounds[0].label = 'Renamed';
    const naming = (await f.preview(selector)).body;
    assert.ok(naming.acceptClientChanges);
    assert.deepEqual(naming.clientChanges[0].inbounds[0].changes.map(change => change.field), ['label']);
    portal[fingerprintDraft] = [{id: extra.id, tag: extra.inboundTag, choice: {fingerprint: 'safari', fingerprintPool: []}}];
    const refused = await f.confirm(naming, selector);
    assert.equal(refused.status, 409);
    assert.equal(refused.body.error.code, 'REBUILD_PREVIEW_CHANGED');
    assert.equal(portal[publicationField].extras[0].client.fingerprint, 'random');
    assert.notEqual(portal[publicationField].extras[0].client.label, 'Renamed');
    assert.deepEqual(f.trace, []);
});
