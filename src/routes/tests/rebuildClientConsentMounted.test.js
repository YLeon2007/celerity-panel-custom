'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { IncomingMessage, ServerResponse } = require('node:http');
const { Duplex } = require('node:stream');
const express = require('express');
const auth = require('../../middleware/auth');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { routerForRebuild } = require('../cascadeRebuild');
const { createRebuildService } = require('../../services/rebuildService');
const { makeLocks } = require('../../services/rebuildLocks');
const { createTransport, profileSha256 } = require('../../services/rebuildTransport');
const { MAIN, BRIDGE } = require('../../services/classicAppliedConfig');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { generateX25519KeysLocal } = require('../../services/cryptoService');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const { appliedLink } = require('../../services/rebuildAppliedLink');
const { unframeDirectStdin } = require('../../services/tests/helpers/unframeDirectStdin');
const generator = require('../../services/configGenerator');
const cache = require('../../services/cacheService');
const { publicationField, managedInboundSha256, prepareExtraPublication } = require('../../services/rebuildExtraInboundPublication');
const [P, R, B, L, M] = ['1', '2', '3', '4', '5'].map(c => c.repeat(24));
const PUBLIC = '/api/cascade';
const oldSni = 'old-cover.fixture.invalid', newSni = 'new-cover.fixture.invalid';
const uuid = n => `00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
const machineId = 'a'.repeat(32), backupId = 'b'.repeat(32);
const extra = { id:'extra-card', inboundTag:'managed-extra', port:45001, security:'none', transport:'tcp' };
const query = get => ({ select() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; },
    lean: async () => structuredClone(get()) });

test.after(() => require.cache[require.resolve('../../services/sshPoolService')]?.exports.closeAll());

function mount(t, { installed = false, draft = false, empty = false, subscription = false, extraInstalled = false } = {}) {
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    const key = generateX25519KeysLocal();
    const cards = [P,R,B].map((_id, i) => ({ _id, name: ['Portal','Relay','Bridge'][i], active: true, type:'xray',
        ip: `192.0.2.${i+1}`, status:'online', domain: `entry-${i}.fixture.invalid`, groups: ['group'], port: 20001+i,
        cascadeRole: ['portal','relay','bridge'][i], ssh: { username:'root', port:22 }, xray:{
            inboundTag:'clients', apiPort: 61000, security:'reality', transport:'tcp', realitySni:[oldSni],
            realityDest:'old-target.fixture.invalid:443', realityShortIds:['0123456789abcdef'],
            realityPrivateKey:key.privateKey, realityPublicKey:key.publicKey,
        } }));
    if(extraInstalled)cards[0].xray.extraInbounds=[{...extra}];
    const states=installed?[{_id:R,node:R,clientCidr:'10.99.0.0/24',tproxyPort:12345,fwmark:1,routeTable:100,
        status:'installed',desiredState:'installed',secretRevision:1,routingMode:'follow-relay',routingVersion:1,
        backupId,rebuildMachineId:machineId,rebuildInstallToken:uuid(1)}]:[];
    const users=new Map(cards.map((n,i)=>[n._id,[{userId:`subscriber-${i}`,xrayUuid:uuid(81+i)}]]));
    const rows=empty?[]:[[L,P,R],[M,R,B]].map(([_id,portalNode,bridgeNode],i)=>({
        _id,portalNode,bridgeNode,active:true,mode:'reverse',tunnelProtocol:'vless',tunnelTransport:'tcp',
        tunnelPort:41001+i,tunnelSecurity:'none',tunnelEncryption:'none',tunnelUuid:uuid(95+i),rebuildApplied:null,
    }));
    const env={C3_REBUILD_ENABLED:'true',PANEL_DOMAIN:'panel.fixture.invalid', ...(installed&&{
        C3_REBUILD_L2TP_INSTALL_ENABLED:'true', C3_REBUILD_L2TP_RELAY_ID:R, C3_REBUILD_L2TP_RELAY_MACHINE_ID:machineId,
        C3_REBUILD_L2TP_SSH_SHA256:'c'.repeat(64),
    })};
    const addresses=nodes=>[env.PANEL_DOMAIN,...nodes.flatMap(n=>[n.ip,n.domain])];
    const make=({nodes,links})=>composeRebuildProfiles({nodes,links,usersByNode:users,
        followRelayStates:states,controlPlaneAddresses:addresses(nodes)});
    const profiles = new Map();
    for(const n of cards)for(const pair of make({nodes:[n],links:[]}))profiles.set(`${pair.nodeId}:${pair.profile}`,JSON.stringify(pair.config));
    if(!draft&&!empty){
        for(const row of rows)row.rebuildApplied=appliedLink(row);
        for(const pair of make({nodes:cards,links:rows}))profiles.set(`${pair.nodeId}:${pair.profile}`,JSON.stringify(pair.config));
    }
    if(extraInstalled){
        // Seed a historically installed extra with the actual composed preimage.
        const oldMain=JSON.parse(profiles.get(`${P}:main`));
        const {update}=prepareExtraPublication(cards[0],oldMain,{nodeId:P,added:[extra.inboundTag],removed:[],edited:[]});
        Object.assign(cards[0],update.$set);
    }
    const trace=[], connections=[], hostEffects=[], hooks={};
    let owner;
    const held=()=>assert.ok(owner);
    const locks=makeLocks({async insertOne(row){assert.equal(owner,undefined);owner=row;},
        async findOne({token}){return owner?.token===token?owner:null;},async deleteMany({_id,token}){
            assert.equal(owner?._id,_id);assert.equal(owner?.token,token);owner=undefined;return {acknowledged:true,deletedCount:1};
        }});
    let settling;
    const model={find:filter=>query(()=>filter._id?cards.filter(n=>filter._id.$in.includes(n._id)):cards),
        async updateOne(filter,update,options){
            assert.ok(settling);
            assert.equal(options.session,settling);
            assert.equal(options.timestamps,false);
            const card=cards.find(n=>n._id===filter._id);
            assert.deepEqual([filter._id,filter.active,filter.type,filter.ip,filter.cascadeRole],
                [P,card.active,card.type,card.ip,card.cascadeRole]);
            assert.deepEqual(filter[publicationField],Object.hasOwn(card,publicationField)
                ? {$eq:card[publicationField],$exists:true} : {$exists:false});
            assert.ok(trace.includes(`readback:${P}:main`));
            assert.deepEqual(Object.keys(update.$set ?? update.$unset),[publicationField]);
            if(update.$set)card[publicationField]=structuredClone(update.$set[publicationField]);
            else delete card[publicationField];
            trace.push('extra:settle');
            return {acknowledged:true,matchedCount:1};
        }};
    const Link={find:filter=>query(()=>filter._id?rows.filter(row=>filter._id.$in.includes(row._id)):rows),
        db:{async transaction(fn,options){
            held();settling={};
            try {await fn(settling);} finally {settling=undefined;}
            if(trace.includes('extra:settle'))assert.deepEqual(options,{writeConcern:{w:'majority'}});
            trace.push('commit');
        }},
        async updateOne({_id},update){held();Object.assign(rows.find(row=>row._id===_id),update.$set);trace.push(`link:${_id}`);
            return {acknowledged:true,matchedCount:1};}, deleteMany:()=>assert.fail('unexpected deletion')};
    const State={find:({node})=>query(()=>states.filter(s=>node.$in.includes(s.node))),
        async updateOne(){held();trace.push('state');return {matchedCount:1};}};
    const readArgs={find:()=>query(()=>[])};
    const readFile=(node,profile)=>profiles.get(`${node}:${profile}`);
    const profile=(node,kind='main')=>JSON.parse(readFile(node,kind));
    function ssh(node, bound) {
        connections.push(node);
        const staged=new Map();
        const applyProfile=p=>{profiles.set(`${node}:${p}`,staged.get(p));trace.push(`put:${node}:${p}`);};
        let pending=false, restarted=false;
        const ok=(stdout='')=>({code:0,stdout,stderr:''});
        return class {
            async connect() { held(); }
            async connectDirectOnce(){held();return (cmd,opts,verify)=>this.exec(cmd,opts,verify);}
            disconnect() {}
            async exec(cmd,opts={},verify){
                held();await verify?.();
                const {stdin}=opts;
                if(cmd==='/usr/bin/head -c 34 /etc/machine-id')return ok(`${machineId}\n`);
                if(cmd==='/usr/local/bin/xray version')return ok('Xray 26.11.9 (fixture)\n');
                if(cmd.startsWith('if test -f ')){
                    const p=cmd.includes(BRIDGE)?'bridge':'main';
                    if(restarted)trace.push(`readback:${node}:${p}`);
                    return ok(readFile(node,p));
                }
                if(cmd.startsWith('systemctl show -p LoadState'))return ok(cmd.includes('bridge')?'not-found\n':'loaded\n');
                if(cmd.startsWith('systemctl show -p ExecStart'))return ok(`path=/usr/local/bin/xray ; -config ${MAIN} ;`);
                if(cmd.includes(' run -test -config ')){
                    hostEffects.push('stage');
                    const p=cmd.includes(BRIDGE)?'bridge':'main';staged.set(p,stdin);trace.push(`stage:${node}:${p}`);
                    await hooks.stage?.();return ok();
                }
                if(cmd.includes('mv -fT')){hostEffects.push('publish');assert.equal(bound,false);applyProfile(cmd.includes(BRIDGE)?'bridge':'main');return ok();}
                if(cmd.includes('systemctl')||cmd.includes('rm -f --')){
                    hostEffects.push('manager-or-cleanup');
                    if(cmd.includes('restart xray.service')){restarted=true;await hooks.restart?.(node);}
                    return ok();
                }
                if(bound&&stdin!==undefined){
                    const frame=JSON.parse(unframeDirectStdin(cmd,stdin));
                    const {action}=frame;
                    assert.equal(frame.machineId,machineId);assert.equal(frame.backupId,backupId);
                    assert.ok(!Object.hasOwn(frame,'accountMap') && !Object.hasOwn(frame,'account'));
                    const digest=(pending?'e':'d').repeat(64);
                    if(action==='publish-apply-profiles'){
                        assert.equal(frame.proof,digest);assert.equal(frame.nodeId,node);
                        for(const p of ['bridge','main']){assert.equal(frame.profiles[p],profileSha256(staged.get(p)));applyProfile(p);}
                        pending=true;
                        // Execute the stock Python receiver's real candidate
                        // validator on the exact staged bytes. No host paths,
                        // systemctl, Xray, nft or socket observations run here.
                        const checked=spawnSync('/usr/bin/python3',['-I','-B','-c',`
import json, runpy, sys
h = runpy.run_path(sys.argv[1]); doc = json.load(sys.stdin)
record = h['entry'](doc['main'].encode(), 0o640, 1000)
assert h['apply_account_ports'](record, json.loads(doc['bridge']), doc['node'], {'tproxyPort':12345}) == []
h['transit_inbounds'](h['unique_profile'](record), h['apply_transit'](record))
`,join(__dirname,'../../services/rebuildRelayDirectHost.py')],{
                            input:JSON.stringify({main:staged.get('main'),bridge:staged.get('bridge'),node}),
                            timeout:4000,encoding:'utf8',
                        });
                        assert.equal(checked.status,0,checked.stderr);
                        trace.push('direct-candidate-validated');
                    }else if(frame.proof)assert.equal(frame.proof,digest);
                    if(action!=='check-apply-network'){trace.push(action);hostEffects.push(action);}
                    return ok(`${JSON.stringify({ok:true,backupId,proof:(pending?'e':'d').repeat(64)})}\n`);
                }
                assert.fail('unexpected transport command');
            }
        };
    }
    const redisEntries=new Map();
    if(subscription){
        t.mock.method(cache,'isConnected',()=>true);
        const previous=cache.redis;
        cache.redis={async get(key){return redisEntries.get(key)??null;},async setex(key,_ttl,data){redisEntries.set(key,data);},
            async del(...keys){trace.push('nodes:invalidate');for(const key of keys)redisEntries.delete(key);},
            async unlink(...keys){trace.push('sub:invalidate');for(const key of keys)redisEntries.delete(key);},
            async scan(_cursor,_match,pattern){return ['0',[...redisEntries.keys()].filter(k=>k.startsWith(pattern.slice(0,-1)))];}};
        t.after(()=>{cache.redis=previous;});
        t.mock.method(require('../../models/hyNodeModel'),'find',()=>query(()=>cards));
        t.mock.method(require('../../models/settingsModel'),'get',async()=>({subscription:{}}));
        const viewer={...users.get(P)[0],username:'fixture',subscriptionToken:'fixture-token',enabled:true,hwidMode:'off',
            groups:[{_id:'group',name:'Fixture'}],traffic:{tx:0,rx:0},expireAt:new Date('2099-01-01T00:00:00Z')};
        t.mock.method(require('../../models/hyUserModel'),'findOne',()=>({populate(){return this;},then(fn){return fn(viewer);}}));
        t.mock.method(require('../../services/uaStatsService'),'track',()=>{});
    }
    const service=createRebuildService({env,Node:model,Link,State,L2tpUser:readArgs,locks,
        assertNoRelayAccountIntent:async()=>held(),sync:{_getUsersForNode:async node=>structuredClone(users.get(node._id))},
        cache:subscription?cache:{async invalidateAllSubscriptions(){held();trace.push('invalidate');}},
        connect:node=>createTransport(node,ssh(node._id,false)),
        connectBoundRelay:(node,fence,verify,installation,verifyBinding)=>{
            const transport=createTransport(node,ssh(node._id,true),{
                machineId:fence.binding.machineId,verify:async()=>{await verify();await verifyBinding();},installation,relay:true,
            });
            const check=transport.checkActivation;
            if(check)transport.checkActivation=async options=>{await check(options);await hooks.activation?.();};
            return transport;
        },
    });
    const session={authenticated:true,adminUsername:'fixture'}, csrf=issuePanelCsrfToken({session}), app=express();
    app.use(express.json(),(req,res,next)=>{
        if(req.headers['x-csrf-token']!=='anonymous')Object.assign(req,{session,sessionID:'fixture-session'});
        next();
    });
    app.use(PUBLIC,auth,routerForRebuild({env,Link,Node:model,service}));
    if(subscription)app.use('/api',require('../subscription'));
    function send(url,body,{token=csrf,method=body?'POST':'GET',operationId}={}){
        return new Promise((resolve,reject)=>{
            const wire=new Duplex({read(){},write(_bytes,_encoding,done){done();}});
            const req=new IncomingMessage(wire),res=new ServerResponse(req);
            const bytes=body?Buffer.from(JSON.stringify(body)):null;
            Object.assign(req,{url,method,complete:true,headers:{host:env.PANEL_DOMAIN,origin:`http://${env.PANEL_DOMAIN}`,
                'x-csrf-token':token,'user-agent':'Fixture/1',...(operationId&&{'x-rebuild-operation-id':operationId}),
                ...(bytes&&{'content-type':'application/json','content-length':String(bytes.length)})}});
            if(bytes)req.push(bytes);req.push(null);
            res.on('error',reject);res.end=value=>{const text=String(value??'');resolve({status:res.statusCode,body:text.startsWith('{')?JSON.parse(text):text});};
            app(req,res);
        });
    }
    const preview=selector=>send(`${PUBLIC}/rebuild/preview`,selector);
    const confirm=(report,selector,opts={},path='/topology/deploy')=>send(PUBLIC+path,{...selector,expectedPreview:report.previewId,
        ...(report.acceptClientChanges&&{acceptClientChanges:report.acceptClientChanges})},opts);
    const edit=(id)=>{const n=cards.find(x=>x._id===id);n.xray.realitySni=[newSni];return n;};
    return {cards,rows,profiles,profile,trace,connections,hostEffects,hooks,preview,confirm,edit,send,users,states,redisEntries,get owner(){return owner;}};
}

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
    assert.equal(report.clientChanges[0].inbounds[0].changes[0].field,kind);
    assert.doesNotMatch(JSON.stringify(report),/inboundSha256|rebuildAppliedExtraInbounds/);
    // RED reaches Apply with its genuine consent; GREEN tries a well-formed
    // token against the non-confirmable report.
    const operationId=uuid(45);
    const refused=await f.confirm({...report,acceptClientChanges:report.acceptClientChanges??'a'.repeat(64)},selector,{operationId});
    assert.deepEqual([refused.status,refused.body.error?.code,refused.body.applyOutcome],
        [409,'REBUILD_CLIENT_CHANGE','not-dispatched']);
    assert.equal(report.clientChangesConfirmable,undefined);
    assert.equal(report.acceptClientChanges,undefined);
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
