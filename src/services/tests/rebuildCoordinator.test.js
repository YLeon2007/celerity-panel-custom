'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');
const test=require('node:test'), assert=require('node:assert/strict');
const {runRebuild,componentFor,profilePreview,previewForError}=require('../rebuildCoordinator');
const links=[['l','p','r'],['m','r','b'],['n','b','c'],['x','x','y']].map(([_id,portalNode,bridgeNode])=>({_id,portalNode,bridgeNode}));
const client={tag:'custom',protocol:'vless',port:443,settings:{clients:[{id:'not-a-public-value',email:'foo'}]},streamSettings:{realitySettings:{serverNames:['private.invalid'],privateKey:'private-config-text'}}};
function fixture(){const trace=[], store=new Map(),configs=new Map();let locked=false;
 const pair=id=>['main','bridge'].map(profile=>({nodeId:id,profile,config:{inbounds:profile==='main'?[structuredClone(client)]:[],outbounds:[{tag:id,protocol:'blackhole'}],routing:{rules:[]}}}));
 for(const id of ['p','r','b','c','x','y']) {configs.set(id,pair(id));store.set(id,pair(id).map(p=>({...p,config:{...p.config,outbounds:[{tag:'old',protocol:'blackhole'}]}})));}
 return { trace,store,configs, d:{global:async(fn)=>{assert.equal(locked,false);locked=true;try{return await fn()}finally{locked=false}},withNodes:async(ids,fn)=>{assert.ok(locked);return fn()},links:async()=>links,build:async(ids,desired)=>{trace.push('build:'+desired.map(l=>l._id));return {candidates:ids.flatMap(id=>configs.get(id))}},read:async(id,profile)=>structuredClone(store.get(id).find(p=>p.profile===profile).config),putPair:async(id,pair)=>{trace.push('put:'+id);store.set(id,structuredClone(pair))},finish:async()=>trace.push('finish')}};
}
test('node card can prepare only an unlinked idle relay with a bound Preview and fresh proof', async t => {
    const req={nodeId:'r',nodeSelection:true,clientConfirmationOnly:true};
    const setup=()=>{
        const f=fixture(), {d,store,configs}=f;
        const main=configs.get('r')[0];
        const bridge={nodeId:'r',profile:'bridge',config:{log:{loglevel:'warning',access:'none'},inbounds:[],
            outbounds:[{tag:'block',protocol:'blackhole'}],routing:{domainStrategy:'IPIfNonMatch',rules:[]}}};
        configs.set('r',[main,bridge]);
        store.set('r',[structuredClone(main),{...bridge,config:null}]);
        d.links=async()=>[];
        d.nodeRole=()=>'relay';
        const state={eligible:true,generation:'17',checks:0};
        d.observeIdleRelayPreparation=async()=>{
            state.checks++;
            return state.eligible?{mainSha256:'a'.repeat(64),mainGeneration:state.generation}:null;
        };
        d.checkIdleRelayBridgeInactive=async id=>{assert.equal(id,'r');assert.ok(store.get(id)[1].config);};
        d.stagePair=async id=>f.trace.push('stage:'+id);
        return {...f,state};
    };
    const effects=trace=>trace.filter(row=>!row.startsWith('build:'));
    await t.test('admitted Preview and matching Apply write the only pair', async()=>{
        const {d,trace,store,state}=setup();
        const main=structuredClone(store.get('r')[0]);
        const see=await runRebuild(d,{...req,preview:true});
        assert.equal(see.allowed,true);
        assert.deepEqual(see.nodes.map(n=>[n.nodeId,n.profiles.map(({profile,change})=>[profile,change])]),
            [['r',[['main','unchanged'],['bridge','create']]]]);
        assert.deepEqual(effects(trace),[]);
        await assert.rejects(runRebuild(d,req),{code:'REBUILD_PREVIEW_REQUIRED'});
        state.generation='18';
        await assert.rejects(runRebuild(d,{...req,expectedPreview:see.previewId}),{code:'REBUILD_PREVIEW_CHANGED'});
        state.generation='17';
        const before=state.checks;
        assert.deepEqual(await runRebuild(d,{...req,expectedPreview:see.previewId}),see);
        assert.ok(state.checks>before+1);
        assert.deepEqual(effects(trace),['stage:r','put:r','finish']);
        assert.deepEqual(store.get('r')[0],main);
    });
    for (const [name,edit] of [
        ['linked relay', ({d})=>{d.links=async()=>[{...links[0],active:true}];}],
        ['unapplied incident draft', ({d})=>{d.links=async()=>[{...links[0],active:false,rebuildApplied:null}];}],
        ['portal', ({d})=>{d.nodeRole=()=>'portal';}],
        ['BRIDGE already installed', ({store,configs})=>{store.get('r')[1]=structuredClone(configs.get('r')[1]);}],
        ['L2TP record or unproved BRIDGE absence', ({state})=>{state.eligible=false;}],
        ['nonempty BRIDGE', ({configs})=>{configs.get('r')[1].config.inbounds.push({tag:'unexpected',protocol:'dokodemo-door'});}],
        ['non-client MAIN drift', ({configs})=>{configs.get('r')[0].config.outbounds[0].tag='drift';}],
    ]) await t.test(name,async()=>{
        const f=setup(); edit(f);
        await assert.rejects(runRebuild(f.d,{...req,preview:true}),{code:'REBUILD_NODE_SELECTION_DISABLED'});
        assert.deepEqual(effects(f.trace),[]);
    });
    await t.test('changed client inbound retains existing consent veto',async()=>{
        const {d,trace,configs}=setup();
        configs.get('r')[0].config.inbounds[0].port++;
        const see=await runRebuild(d,{...req,preview:true});
        assert.equal(see.allowed,false);
        await assert.rejects(runRebuild(d,{...req,expectedPreview:see.previewId}),{code:'REBUILD_CLIENT_CHANGE'});
        assert.deepEqual(effects(trace),[]);
    });
    await t.test('drift under the owner vetoes before stage',async()=>{
        const {d,trace,state}=setup();
        const see=await runRebuild(d,{...req,preview:true});
        d.checkActivation=async()=>{state.eligible=false;};
        await assert.rejects(runRebuild(d,{...req,expectedPreview:see.previewId}),{code:'REBUILD_PREVIEW_CHANGED'});
        assert.deepEqual(effects(trace),[]);
    });
    await t.test('incident draft inserted during staging vetoes publication',async()=>{
        const {d,trace}=setup();
        const see=await runRebuild(d,{...req,preview:true});
        const stage=d.stagePair;
        d.stagePair=async id=>{await stage(id);d.links=async()=>[{...links[0],active:false,rebuildApplied:null}];};
        await assert.rejects(runRebuild(d,{...req,expectedPreview:see.previewId}),{code:'REBUILD_LINK_CHANGED'});
        assert.deepEqual(effects(trace),['stage:r']);
    });
    await t.test('postimage with unproved service inactivity does not settle',async()=>{
        const {d,trace}=setup();
        const see=await runRebuild(d,{...req,preview:true});
        d.checkIdleRelayBridgeInactive=async()=>{throw Object.assign(new Error('active'),{code:'REBUILD_READBACK_MISMATCH'});};
        await assert.rejects(runRebuild(d,{...req,expectedPreview:see.previewId}),{code:'REBUILD_READBACK_MISMATCH'});
        assert.deepEqual(effects(trace),['stage:r','put:r']);
    });
});

test('DELETE scope includes both old components, never a neighbour; restarted Apply replays both halves including already written nodes',async()=>{const {d,trace}=fixture();let fail=true;const put=d.putPair;d.putPair=async(id,p)=>{if(id==='r'&&fail){fail=false;throw Error('transport interruption')}await put(id,p)};
 assert.deepEqual(componentFor(links,['p']),['b','c','p','r']);const request={linkId:'m',remove:true};await assert.rejects(runRebuild(d,request));assert.ok(!trace.includes('finish'));trace.length=0;const {nodes}=await runRebuild(d,request);assert.deepEqual(nodes.map(n=>n.nodeId),['b','c','p','r']);assert.ok(trace.includes('build:l,n'));assert.deepEqual(trace.slice(1),['put:b','put:c','put:p','put:r','finish']);});
test('one changed or removed portal credential vetoes ALL writes before dispatch, returned preview never contains its value',async()=>{const {d,configs,trace}=fixture();configs.get('r')[0].config.inbounds[0].streamSettings.realitySettings.privateKey+='changed';const res=await runRebuild(d,{linkId:'m',preview:true});assert.equal(res.allowed,false);assert.equal(JSON.stringify(res).includes('private-config-text'),false);await assert.rejects(runRebuild(d,{linkId:'m'}),{code:'REBUILD_CLIENT_CHANGE'});assert.equal(trace.some(z=>z.startsWith('put')),false);
 for(const prop of ['port','users','sni','drop']){let after=structuredClone(client);if(prop==='port')after.port++;if(prop==='users')after.settings.clients=[];if(prop==='sni')after.streamSettings.realitySettings.serverNames=[];const row=profilePreview({inbounds:[client]}, {inbounds:prop==='drop'?[]:[after]},'main');assert.ok(row.protectedChanged);}
});
test('readback mismatch is not success; next apply writes every node afresh',async()=>{const {d,trace,store}=fixture();const put=d.putPair;d.putPair=async(id,p)=>{await put(id,p);store.get(id)[0].config.routing.rules.push({tag:'drift'})};await assert.rejects(runRebuild(d,{linkId:'m'}),{code:'REBUILD_READBACK_MISMATCH'});assert.ok(!trace.includes('finish'));d.putPair=put;await runRebuild(d,{linkId:'m'});assert.ok(trace.includes('finish'));});

test('ordinary Apply projects only its proved new links and the actual pair restart roster',async()=>{
    const {d,trace}=fixture();
    const [p,r,b,a,z]=['1','2','3','a','b'].map(x=>x.repeat(24));
    const added={_id:a,portalNode:p,bridgeNode:r,active:true,mode:'forward',rebuildApplied:null};
    const kept={_id:z,portalNode:r,bridgeNode:b,active:true,mode:'forward',rebuildApplied:{
        listener:b,mode:'forward',protocol:'vless',port:15000,uuid:'00000000-0000-4000-8000-000000000100'}};
    let rows=[kept,added], refused=false;
    const config={inbounds:[],outbounds:[],routing:{rules:[]}};
    d.links=async()=>rows;
    d.nodeName=id=>`Node ${id[0]}`;
    d.nodeRole=()=> 'relay';
    function profileConfig(nodeId,profile,installed,deny=false){
        const inbounds=[],outbounds=[];
        for(const row of installed){
            const short=row._id.slice(-8);
            if(row.portalNode===nodeId&&profile==='main')outbounds.push({tag:`fwd-${short}`,protocol:'vless'});
            if(row.bridgeNode===nodeId&&profile===(nodeId===r?'main':'bridge'))inbounds.push({tag:`fwd-hop-${short}`,protocol:'vless',settings:{clients:[]}});
        }
        if(deny&&nodeId===p&&profile==='main')inbounds.push(structuredClone(client));
        return {...config,inbounds,outbounds};
    }
    d.build=async(ids,links)=>{
        assert.deepEqual(links,rows);
        return {candidates:ids.flatMap(nodeId=>['main','bridge'].map(profile=>({nodeId,profile,config:profileConfig(nodeId,profile,links,refused)})))};
    };
    const published=new Map();
    d.read=async(nodeId,profile,before)=>before?profileConfig(nodeId,profile,rows.includes(kept)?[kept]:[]):
        published.get(nodeId).find(p=>p.profile===profile).config;
    d.putPair=async(nodeId,pair)=>{published.set(nodeId,pair);trace.push(nodeId);};
    const request={linkId:a,preview:true};
    const preview=await runRebuild(d,request);
    assert.equal(preview.allowed,true);
    assert.deepEqual(preview.nodes.flatMap(n=>n.profiles.map(p=>p.change)),['replace','unchanged','replace','unchanged','unchanged','unchanged']);
    assert.deepEqual(preview.previewGraph?.nodes.map(({id,state})=>[id,state]),[[p,'restarting'],[r,'restarting'],[b,'restarting']]);
    assert.deepEqual(preview.previewGraph.edges,[
        {id:a,source:p,target:r,state:'added'}, {id:z,source:r,target:b,state:'retained'}]);
    assert.deepEqual(trace,[]);

    const apply={linkId:a,preview:false,expectedPreview:preview.previewId};
    rows=[{...kept,rebuildApplied:undefined},added];
    const incomplete=await runRebuild(d,request);
    assert.equal(incomplete.allowed,true);
    assert.equal(incomplete.previewGraph,undefined);
    await assert.rejects(runRebuild(d,apply),{code:'REBUILD_LINK_CHANGED'});
    rows=[added];
    const changed=await runRebuild(d,request);
    assert.notEqual(changed.previewId,preview.previewId);
    assert.deepEqual(changed.previewGraph.edges,[{id:a,source:p,target:r,state:'added'}]);
    await assert.rejects(runRebuild(d,apply),{code:'REBUILD_LINK_CHANGED'});
    assert.deepEqual(trace,[]);
    rows=[kept,added];
    refused=true;
    const denied=await runRebuild(d,request);
    assert.equal(denied.allowed,false);
    assert.equal(denied.previewGraph,undefined);
    refused=false;
    const result=await runRebuild(d,apply);
    assert.equal(result.previewId,preview.previewId);
    assert.equal(result.previewGraph,undefined);
    assert.deepEqual(trace,[p,r,b,'finish']);
});

test('ordinary Preview omits the graph after an unsettled full or partial pair publication',async()=>{
    const {d,trace}=fixture();
    const [r,b,linkId]=['1','2','a'].map(x=>x.repeat(24));
    const uuid='00000000-0000-4000-8000-000000000101';
    const link={_id:linkId,portalNode:r,bridgeNode:b,active:true,status:'pending',mode:'forward',
        tunnelProtocol:'vless',tunnelPort:15000,tunnelUuid:uuid,rebuildApplied:null};
    const config={inbounds:[],outbounds:[],routing:{rules:[]}};
    const after=ids=>ids.flatMap(nodeId=>['main','bridge'].map(profile=>({nodeId,profile,config:
        nodeId===r&&profile==='main'?{...config,outbounds:[{tag:'fwd-aaaaaaaa',protocol:'vless',
            settings:{vnext:[{address:'192.0.2.9',port:15000,users:[{id:uuid}]}]}}]}:
        nodeId===b&&profile==='bridge'?{...config,inbounds:[{tag:'fwd-hop-aaaaaaaa',protocol:'vless',port:15000,
            settings:{clients:[{id:uuid}]}}]}:config})));
    const installed=new Map();
    d.links=async()=>[link];
    d.nodeName=id=>`Node ${id[0]}`;
    d.build=async ids=>({candidates:after(ids)});
    d.read=async (id,profile)=>installed.get(id)?.find(row=>row.profile===profile).config??config;
    d.putPair=async (id,pair)=>{installed.set(id,pair);trace.push(id);};
    d.finish=async()=>{throw new Error('settlement interrupted');};
    const req={linkId,preview:true};
    const first=await runRebuild(d,req);
    assert.equal(first.previewGraph?.edges[0].state,'added');
    await assert.rejects(runRebuild(d,{...req,preview:false,expectedPreview:first.previewId}),/settlement interrupted/);
    assert.deepEqual(trace,[r,b]);
    assert.equal(link.rebuildApplied,null);
    const full=await runRebuild(d,req);
    assert.equal(full.allowed,true);
    assert.deepEqual(full.nodes.flatMap(row=>row.profiles.map(profile=>profile.change)),Array(4).fill('unchanged'));
    assert.equal(full.previewGraph,undefined);
    installed.delete(b);
    const partial=await runRebuild(d,req);
    assert.equal(partial.allowed,true);
    assert.equal(partial.previewGraph,undefined);
    installed.clear();
    d.read=async (id,profile)=>id===r&&profile==='main'?{...config,outbounds:[{
        tag:'portal-down-aaaaaaaa',protocol:'vless',settings:{vnext:[{address:'192.0.2.9',port:15000,users:[{id:uuid}]}]},
    }]}:config;
    const legacy=await runRebuild(d,req);
    assert.equal(legacy.allowed,true);
    assert.equal(legacy.previewGraph,undefined);
    assert.deepEqual(trace,[r,b]);
});

test('ordinary Apply awaits group mark after last preimages and before keys; confirmation failure is advisory',async t=>{
    const {configureMainDrift}=require('../mainDrift');
    const {d,trace}=fixture(), nodes=['b','c','p','r'];
    const read=d.read;
    d.read=async(id,profile,before,expected)=>{
        trace.push(`${before?'pre':'post'}:${id}:${profile}`);
        return read(id,profile,before,expected);
    };
    d.stagePair=async id=>trace.push(`stage:${id}`);
    d.persistKeys=async()=>trace.push('keys');
    const revisions=new Map(), confirms=[];
    const lastMark=withResolversForTest(), marking=withResolversForTest();
    configureMainDrift({collection(){return {async findOne(){return null;},async updateMany(query,{$set},opts){
        assert.equal(opts.writeConcern.w,'majority');
        const id=query._id;
        if(opts.upsert){
            assert.equal($set.source,'apply');
            trace.push(`mark:${id}`); revisions.set(id,$set.revision);
            if(id==='r'){marking.resolve();await lastMark.promise;}
            return {acknowledged:true,matchedCount:0,modifiedCount:0,upsertedCount:1,upsertedId:id};
        }
        trace.push(`confirm:${id}`);
        confirms.push([id,query.$expr.$eq[1].$literal===revisions.get(id),$set.basis,$set.status,typeof $set.expected]);
        throw Error('private diagnostic outage');
    }};}},{enabled:true});
    t.after(()=>configureMainDrift());
    const req={linkId:'m'};
    const preview=await runRebuild(d,{...req,preview:true});
    assert.equal(revisions.size,0);
    trace.length=0;
    const apply=runRebuild(d,{...req,expectedPreview:preview.previewId});
    try{
        await Promise.race([marking.promise,apply]);
        assert.ok(trace.includes('mark:r'));
        assert.ok(!trace.some(s=>s==='keys'||s.startsWith('put:')));
    }finally{lastMark.resolve();await apply;}
    assert.equal((await apply).allowed,true);
    assert.deepEqual([...revisions.keys()],nodes);
    assert.equal(new Set(revisions.values()).size,1);
    const firstMark=trace.findIndex(s=>s.startsWith('mark:'));
    const lastRead=trace.findLastIndex(s=>s.startsWith('pre:'));
    assert.ok(lastRead<firstMark&&trace.lastIndexOf('stage:r')<firstMark);
    assert.ok(trace.indexOf('mark:r')<trace.indexOf('keys')&&trace.indexOf('keys')<trace.indexOf('put:b'));
    assert.deepEqual(confirms,nodes.map(id=>[id,true,'readback','awaiting','string']));
    for(const id of nodes)assert.ok(trace.indexOf(`post:${id}:main`)<trace.indexOf(`confirm:${id}`));
    assert.equal(trace.at(-1),'finish');
});

test('ordinary Apply never persists keys or dispatches a pair after a partial mark ACK',async t=>{
    const {configureMainDrift}=require('../mainDrift');
    const {d,trace}=fixture(), req={linkId:'m'};
    const {previewId:expectedPreview}=await runRebuild(d,{...req,preview:true});
    trace.length=0;
    d.stagePair=async id=>trace.push(`stage:${id}`);
    d.persistKeys=async()=>trace.push('keys');
    const landed=[];
    configureMainDrift({collection(){return {async findOne(){return null;},async updateMany({_id}){
        landed.push(_id);
        if(_id==='r')throw new Error('private ACK loss');
        return {acknowledged:true,matchedCount:0,modifiedCount:0,upsertedCount:1,upsertedId:_id};
    }};}},{enabled:true});
    t.after(()=>configureMainDrift());
    await assert.rejects(runRebuild(d,{...req,expectedPreview}),{
        code:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',message:'C3_MAIN_DRIFT_MARK_UNCONFIRMED',
    });
    assert.deepEqual(landed.sort(),['b','c','p','r']);
    assert.deepEqual(trace,['build:l,m,n','stage:b','stage:c','stage:p','stage:r']);
});

test('a confirmed snapshot distinguishes null, undefined and absence in nested working fields',async()=>{
    const {d,trace}=fixture();
    const inventory=structuredClone(links);
    d.links=async()=>inventory;
    inventory[1].extra={nested:[{status:undefined}]};
    const ticket=await runRebuild(d,{linkId:'m',preview:true});
    trace.length=0;
    inventory[1].extra.nested[0].status=null;
    await assert.rejects(runRebuild(d,{linkId:'m',expectedPreview:ticket.previewId}),{code:'REBUILD_LINK_CHANGED'});
    delete inventory[1].extra.nested[0].status;
    await assert.rejects(runRebuild(d,{linkId:'m',expectedPreview:ticket.previewId}),{code:'REBUILD_LINK_CHANGED'});
    assert.deepEqual(trace,[]);
});

test('the link fingerprint depends on values, not array layout or object identity',()=>{
    const {linkSnapshotBytes}=require('../rebuildLinkSnapshot');
    const packed=['x','y','z'];
    const holey=Array(3);
    for(let i=0;i<packed.length;i++)holey[i]=packed[i];
    const sample=Buffer.from([1,2]);
    const a={items:packed,binary:[sample,sample]}, b={binary:[Buffer.from(sample),Buffer.from(sample)],items:holey};
    assert.deepEqual(a,b);
    assert.ok(linkSnapshotBytes(a).equals(linkSnapshotBytes(b)));
});

test('account exit Preview binds the network candidate but cannot dispatch either transition',async()=>{
    const {d,store,configs,trace}=fixture();
    for(const id of ['b','c','p','r'])store.set(id,structuredClone(configs.get(id)));
    const readOnly=[];
    d.checkActivation=async(_ids,_retirement,options)=>readOnly.push(options);
    for(const effect of ['stagePair','prepareActivation','persistKeys','markDelete','activateSerial'])
        d[effect]=async()=>assert.fail(effect);
    const config=configs.get('r')[0].config;
    config.inbounds.push({tag:'relay-l2tp-x-'+'a'.repeat(24),port:32001,protocol:'dokodemo-door'});
    let accountNetwork=new Map([['r',[1,'nftCandidate','netCandidate','splitNetCandidate']]]);
    const build=d.build;
    d.build=async(...args)=>({...await build(...args),accountNetwork});
    const req={linkId:'m'};
    const see=async expected=>{
        const preview=await runRebuild(d,{...req,preview:true});
        assert.equal(preview.allowed,false);
        assert.equal(preview.accountExitPreviewOnly,true);
        assert.equal(preview.nodes.find(n=>n.nodeId==='r').accountExitChange,expected);
        assert.ok(!JSON.stringify(preview).includes('nftCandidate'));
        await assert.rejects(runRebuild(d,{...req,expectedPreview:preview.previewId}),e=>
            e.code==='REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY'&&previewForError(e).previewId===preview.previewId);
        return preview.previewId;
    };
    await see('xray-restart');
    store.set('r',structuredClone(configs.get('r')));
    const old=await see(undefined); // same JSON is not active ownership
    accountNetwork=new Map([['r',[1,'nftCandidateOther','netCandidate','splitNetCandidate']]]);
    assert.notEqual(await see(undefined),old);
    configs.get('b')[1].config.routing.rules.push({tag:'non-map-change'});
    await see('xray-restart');
    configs.get('b')[1].config.routing.rules.pop();
    config.inbounds.pop();
    accountNetwork=new Map();
    await see('xray-restart');
    assert.deepEqual(trace.filter(e=>!e.startsWith('build:')),[]);
    assert.equal(readOnly.length,5);
    assert.ok(readOnly.every(options=>options.accountExitPreviewOnly===true));
});

test('live scoped removal with no desired channels can join a proven serial plan only with authority and confirmation', async () => {
    const {d,store,configs,trace}=fixture();
    for(const id of ['b','c','p','r']) store.set(id,structuredClone(configs.get(id)));
    const old=store.get('r')[0].config;
    old.routing.rules.push({ruleTag:'rebuild-policy-transit-abcdef01-default'});
    const step={nodeId:'r',phase:'prepare',kind:'fixture-retirement',before:old,after:configs.get('r')[0].config};
    let steps=[];
    const transit={after:[],serial:false,planRestarts(before){
        assert.equal(before.length,8);
        assert.deepEqual(before.find(p=>p.nodeId==='r'&&p.profile==='main').config,old);
        return steps;
    }};
    const build=d.build;
    d.build=async(...args)=>({...await build(...args),transit});
    d.activateSerial=async({before,after},verify)=>{
        await verify();
        assert.deepEqual(before.find(p=>p.nodeId==='r'&&p.profile==='main').config,step.before);
        assert.deepEqual(after.find(p=>p.nodeId==='r'&&p.profile==='main').config,step.after);
        trace.push('serial');
        return {status:'applied'};
    };
    const req={linkId:'m'};
    const blocked=await runRebuild(d,{...req,preview:true});
    assert.equal(blocked.transitRefusal,'live-scoped-transition-unavailable');
    steps=[step];
    await assert.rejects(runRebuild(d,{...req,expectedPreview:blocked.previewId}),{code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
    transit.serial=true;
    const nodeReq={nodeId:'r',nodeSelection:true};
    const byNode=await runRebuild(d,{...nodeReq,preview:true});
    assert.equal(byNode.allowed,false);
    assert.ok(byNode.nodes.every(n=>n.mainRestartCount===undefined));
    await assert.rejects(runRebuild(d,{...nodeReq,expectedPreview:byNode.previewId}),{code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
    const preview=await runRebuild(d,{...req,preview:true});
    assert.equal(preview.allowed,true);
    assert.equal(preview.nodes.find(n=>n.nodeId==='r').mainRestartCount,1);
    await assert.rejects(runRebuild(d,req),{code:'REBUILD_PREVIEW_REQUIRED'});
    await assert.rejects(runRebuild(d,{...req,expectedPreview:blocked.previewId}),{code:'REBUILD_PREVIEW_CHANGED'});
    assert.deepEqual(await runRebuild(d,{...req,expectedPreview:preview.previewId}),preview);
    assert.deepEqual(trace.filter(e=>!e.startsWith('build:')),['serial']);
});

test('an unexplained managed pair without a scoped rule cannot be dropped by legacy putPair',async()=>{
    const {d,store,trace}=fixture();
    store.get('p')[0].config.inbounds.push({tag:'rebuild-rp-conn-abcdef01',protocol:'vless',settings:{
        clients:[{id:'fixture-pair',reverse:{tag:'rebuild-rp-egress-abcdef01'}}],
    }});
    store.get('r')[0].config.outbounds.push({tag:'rebuild-rp-dial-abcdef01',protocol:'vless'});
    const req={linkId:'m'};
    const preview=await runRebuild(d,{...req,preview:true});
    assert.equal(preview.transitRefusal,'live-scoped-transition-unavailable');
    await assert.rejects(runRebuild(d,{...req,expectedPreview:preview.previewId}),{code:'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE'});
    assert.deepEqual(trace.filter(e=>!e.startsWith('build:')),[]);
});

test('blocked desired transit without a live channel or an ordinary scope has a safe fallback', async () => {
    const { d, trace } = fixture();
    const build = d.build;
    d.build = async (...args) => ({ ...await build(...args), transit: { after: [{ id: 'fixture' }], blocked: true } });
    d.inspectOrdinaryScoped = async () => assert.fail('unrelated transit must not enter ordinary scoped inspection');
    const request = { linkId: 'm' };
    const preview = await runRebuild(d, { ...request, preview: true });
    assert.deepEqual([preview.allowed, preview.transitBlocked, preview.transitRefusal], [false, true, 'guarded-preflight']);
    await assert.rejects(runRebuild(d, { ...request, expectedPreview: preview.previewId }), {
        code: 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE', preview,
    });
    assert.deepEqual(trace.filter(event => !event.startsWith('build:')), []);
});


test('Preview and ordinary Apply observe the same ordered reads and writes as untracked Rebuild', async () => {
    async function run(observed) {
        const { d, store } = fixture();
        const calls = [], stages = [], plans = [];
        const progress = { advance: (...stage) => stages.push(stage), plan: plan => plans.push(plan),
            start() {}, success() {} };
        d.progressNodeName = id => ({ b: 'Bridge', c: 'Gateway', p: 'Portal', r: 'Relay' })[id];
        for (const fn of ['checkActivation', 'stagePair', 'prepareActivation', 'persistKeys']) d[fn] = async () => {};
        for (const fn of ['links', 'build', 'read', 'checkActivation', 'stagePair', 'prepareActivation', 'persistKeys', 'putPair', 'finish']) {
            const original = d[fn];
            d[fn] = (...args) => {
                calls.push([fn, ...args.map(arg => typeof arg === 'function' ? '<callback>' : structuredClone(arg))]);
                return original(...args);
            };
        }
        const req = { linkId: 'm', ...(observed && { progress }) };
        const preview = await runRebuild(d, { ...req, preview: true });
        const previewStages = stages.splice(0), previewPlans = plans.splice(0);
        const applied = await runRebuild(d, { ...req, preview: false, expectedPreview: preview.previewId });
        return { effects: { calls, store, preview, applied }, previewStages, previewPlans, stages, plans };
    }
    const plain = await run(false), observed = await run(true);
    assert.deepEqual(observed.effects, plain.effects);
    assert.deepEqual(observed.previewStages.map(([step]) => step), ['servers', 'profiles', 'recheck', 'finish']);
    assert.deepEqual(observed.previewPlans, [['recheck', 'finish']]);
    const peers = ['Bridge', 'Gateway', 'Portal', 'Relay'];
    assert.deepEqual(observed.stages, [['servers'], ['profiles'], ['recheck'],
        ...peers.map((name, i) => ['prepare', name, i + 1, 4]), ['prepare'], ['keys'],
        ...peers.map((name, i) => ['publish', name, i + 1, 4]),
        ...peers.map((name, i) => ['verify', name, i + 1, 4]), ['settle'], ['finish']]);
    assert.deepEqual(observed.plans, [observed.stages.slice(2).map(([step]) => step)]);
});
