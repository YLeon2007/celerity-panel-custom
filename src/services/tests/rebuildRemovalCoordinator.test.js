'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {runRebuild, previewForError, deleteRefusedBeforeDispatch} = require('../rebuildCoordinator');

const [P, R, G, PR, RG] = ['1', '2', '3', '4', '5'].map(hex => hex.repeat(24));
const fallback = {nodeId:P, nodeName:'Portal', tag:'vless-extra', label:'Extra'};
const extra = {tag:'vless-extra', port:8443, protocol:'vless', settings:{clients:[]}, streamSettings:{security:'none'}};
const primary = {tag:'vless-in', port:443, protocol:'vless', settings:{clients:[]}};

function fixture({drop = false, outcome = 'applied'} = {}) {
    const links = [{_id:PR, portalNode:P, bridgeNode:R}, {_id:RG, portalNode:R, bridgeNode:G}];
    const req = {linkId:RG, remove:true};
    const live = new Map(), effects = [];
    let version = 1;
    const config = (id, profile, before) => ({
        inbounds:profile==='main'&&id===P ? [primary, ...(!drop||before?[extra]:[])] : [],
        outbounds:[], routing:{rules:[]}, log:{loglevel:before ? 'info' : 'warning'},
    });
    for (const nodeId of [P,R,G]) for (const profile of ['main','bridge']) {
        live.set(`${nodeId}:${profile}`, config(nodeId,profile,true));
    }
    const d = {
        global: fn => fn(async () => {}), withNodes: (_ids,fn) => fn(), links: async () => links,
        async assertExitsUnused(ids, retired, {ordinaryRemoval}) {
            assert.deepEqual(ids,[RG]); assert.equal(retired,undefined); assert.equal(ordinaryRemoval,true);
            return {rows:[links[1]], project() { assert.fail('projection is built from full service cards'); }};
        },
        async build(ids, desired, _retirement, _singleton, _anchor, plan) {
            assert.deepEqual(desired,[links[0]]); assert.deepEqual(plan.rows,[links[1]]);
            return {
                candidates:ids.flatMap(nodeId => ['main','bridge'].map(profile => ({nodeId,profile,config:config(nodeId,profile,false)}))),
                removal:{fallbacks:[fallback],binding:['fallback-plan',version]},
            };
        },
        nodeName: () => 'Portal', read: async (id,p) => live.get(`${id}:${p}`),
        markDelete: () => assert.fail('exact delete must not write a legacy tombstone'),
        async inspectRemovalMembership({memberships}) {
            assert.equal(memberships.length,1);
            assert.equal(memberships[0].change.tag,'vless-extra');
            return {
                binding:['publication',version], clientPatch:[P,'removed','vless-extra',extra],
                async activate({publishPeers,finish}) {
                    effects.push('portal');
                    if(outcome!=='applied')return {status:outcome};
                    await publishPeers();
                    await finish({mainSha256:'a'.repeat(64)});
                    return {status:'applied'};
                },
                settle() { assert.fail('settlement belongs to service'); },
            };
        },
        async activateRemoval({publishPeers, finish}) { await publishPeers(); await finish(); },
        async putPair(id,pair) {
            effects.push(id);
            for(const {profile,config} of pair)live.set(`${id}:${profile}`,config);
        },
        async finish({removal,removalMembership,mainSha256}) {
            assert.deepEqual(removal.fallbacks,[fallback]);
            assert.equal(!!removalMembership,drop);
            assert.equal(mainSha256,drop?'a'.repeat(64):undefined);
            effects.push('finish');
        },
    };
    return {d, req, effects, links, live, drift:() => version++};
}

test('untyped read failures preserve their identity before removal dispatch', async () => {
    const {d,req,effects} = fixture();
    const preview = await runRebuild(d,{...req,preview:true});
    const cause = new Error('inventory read failed');
    d.links = async () => { throw cause; };
    await assert.rejects(runRebuild(d,{...req,preview:true}), error => error === cause);
    const confirm = {...req,preview:false,expectedPreview:preview.previewId};
    await assert.rejects(runRebuild(d,confirm), error => error === cause && deleteRefusedBeforeDispatch(error,confirm));
    assert.deepEqual(effects,[]);
});

test('ordinary deletion shows fallbacks and hashes the exact plan before atomic settlement', async () => {
    const {d,req,effects,drift} = fixture();
    const preview = await runRebuild(d,{...req,preview:true});
    assert.equal(preview.removal,true);
    assert.deepEqual(preview.removalFallbacks,[fallback]);
    assert.equal(preview.allowed,true);
    assert.deepEqual(effects,[]);
    drift();
    const stale={...req,preview:false,expectedPreview:preview.previewId};
    await assert.rejects(runRebuild(d,stale),error=>
        error.code==='REBUILD_PREVIEW_CHANGED'&&deleteRefusedBeforeDispatch(error,stale));
    const fresh = await runRebuild(d,{...req,preview:true});
    await runRebuild(d,{...req,preview:false,expectedPreview:fresh.previewId});
    assert.deepEqual(effects,[P,R,G,'finish']);
});

test('ordinary deletion binds fallback details discovered only after MAIN observation', async () => {
    const {d,req,effects} = fixture();
    const build = d.build, read = d.read;
    let rows, label = 'First';
    d.build = async (...args) => {
        const built = await build(...args);
        rows = built.removal.fallbacks = [];
        return built;
    };
    d.read = async (nodeId, profile, before) => {
        if (before && nodeId === P && profile === 'main') rows.push({...fallback,label});
        return read(nodeId,profile);
    };
    const preview = await runRebuild(d,{...req,preview:true});
    assert.equal(preview.removalFallbacks[0].label,'First');
    label = 'Second';
    const next = await runRebuild(d,{...req,preview:true});
    assert.equal(next.removalFallbacks[0].label,'Second');
    assert.notEqual(next.previewId,preview.previewId);
    const stale = {...req,preview:false,expectedPreview:preview.previewId};
    await assert.rejects(runRebuild(d,stale),error =>
        error.code==='REBUILD_PREVIEW_CHANGED' && deleteRefusedBeforeDispatch(error,stale));
    assert.deepEqual(effects,[]);
});

test('ordinary deletion of a published inlet binds consent and delegates only its portal to the membership writer', async () => {
    const {d,req,effects} = fixture({drop:true});
    const preview = await runRebuild(d,{...req,preview:true});
    assert.equal(preview.allowed,false);
    assert.equal(preview.clientChangesConfirmable,true);
    assert.deepEqual(preview.clientChanges[0].inbounds,[{tag:'vless-extra',port:8443,changes:[{field:'removed'}]}]);
    const apply={...req,preview:false,expectedPreview:preview.previewId};
    await assert.rejects(runRebuild(d,apply),error=>error.code==='REBUILD_CLIENT_CHANGE'&&
        previewForError(error).acceptClientChanges===preview.acceptClientChanges&&deleteRefusedBeforeDispatch(error,apply));
    await assert.rejects(runRebuild(d,{...apply,acceptClientChanges:'0'.repeat(64)}));
    assert.deepEqual(effects,[]);
    await runRebuild(d,{...apply,acceptClientChanges:preview.acceptClientChanges});
    assert.deepEqual(effects,['portal',R,G,'finish']);
});

test('an exact removal may not sweep another pending tombstone', async () => {
    const {d,req,links,effects} = fixture();
    links[0].rebuildDelete = true;
    d.assertExitsUnused = () => assert.fail('never authorize multiple removals');
    const preview = await runRebuild(d,{...req,preview:true});
    assert.equal(preview.allowed,false);
    assert.equal(preview.removal,true);
    assert.equal(preview.removalRefusal.code,'REBUILD_CONFLICTING_LINK_LIFECYCLE');
    assert.deepEqual(effects,[]);
});

test('a positively rolled-back portal leaves the link and peer profiles available for a fresh review', async () => {
    const {d,req,effects} = fixture({drop:true,outcome:'rolled-back'});
    const preview = await runRebuild(d,{...req,preview:true});
    const result = await runRebuild(d,{...req,preview:false,expectedPreview:preview.previewId,
        acceptClientChanges:preview.acceptClientChanges});
    assert.equal(result.status,'rolled-back');
    assert.equal(result.allowed,false);
    assert.deepEqual(effects,['portal']);
    const fresh = await runRebuild(d,{...req,preview:true});
    assert.deepEqual(fresh,preview);
});

test('an unexplained live scoped rule continues to veto the projected default fallback', async () => {
    const {d,req,live,effects} = fixture();
    live.get(`${P}:main`).routing.rules.push({ruleTag:'rebuild-policy-transit-abcdef01-default'});
    const preview = await runRebuild(d,{...req,preview:true});
    assert.equal(preview.allowed,false);
    assert.equal(preview.removalRefusal.code,'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE');
    await assert.rejects(runRebuild(d,{...req,preview:false,expectedPreview:preview.previewId}),
        {code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
    assert.deepEqual(effects,[]);
});