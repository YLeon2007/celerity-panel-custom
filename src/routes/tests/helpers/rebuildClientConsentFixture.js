'use strict';

const assert = require('node:assert/strict');
const { IncomingMessage, ServerResponse } = require('node:http');
const { Duplex } = require('node:stream');
const express = require('express');
const auth = require('../../../middleware/auth');
const { issuePanelCsrfToken } = require('../../panel/csrf');
const { routerForRebuild } = require('../../cascadeRebuild');
const { panelAdminFixture } = require('../../../services/tests/helpers/panelAdminFixture');
const { createRebuildService } = require('../../../services/rebuildService');
const { makeLocks } = require('../../../services/rebuildLocks');
const { createTransport, profileSha256 } = require('../../../services/rebuildTransport');
const { MAIN, BRIDGE } = require('../../../services/classicAppliedConfig');
const { composeRebuildProfiles } = require('../../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { generateX25519KeysLocal } = require('../../../services/cryptoService');
const { spawnSync } = require('node:child_process');
const { join } = require('node:path');
const { appliedLink } = require('../../../services/rebuildAppliedLink');
const { unframeDirectStdin } = require('../../../services/tests/helpers/unframeDirectStdin');
const generator = require('../../../services/configGenerator');
const cache = require('../../../services/cacheService');
const { publicationField, prepareExtraPublication } = require('../../../services/rebuildExtraInboundPublication');
const [P, R, B, L, M] = ['1', '2', '3', '4', '5'].map(c => c.repeat(24));
const PUBLIC = '/api/cascade';
const oldSni = 'old-cover.fixture.invalid', newSni = 'new-cover.fixture.invalid';
const uuid = n => `00000000-0000-4000-8000-${String(n).padStart(12,'0')}`;
const machineId = 'a'.repeat(32), backupId = 'b'.repeat(32);
const extra = { id:'extra-card', inboundTag:'managed-extra', port:45001, security:'none', transport:'tcp' };
const query = get => ({ select() { return this; }, read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; }, session() { return this; },
    lean: async () => structuredClone(get()) });

function mount(t, { installed = false, draft = false, empty = false, subscription = false, extraInstalled = false,
    extraNaming = {}, observe = (_req,res,next) => next(), operations, scopedMembership = false, selectedMainReader, publicationModels } = {}) {
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    const key = generateX25519KeysLocal();
    const cards = [P,R,B].map((_id, i) => ({ _id, name: ['Portal','Relay','Bridge'][i], active: true, type:'xray',
        ip: `192.0.2.${i+1}`, status:'online', domain: `entry-${i}.fixture.invalid`, groups: ['group'], port: 20001+i,
        cascadeRole: ['portal','relay','bridge'][i], ssh: { username:'root', port:22 }, xray:{
            inboundTag:'clients', apiPort: 61000, security:'reality', transport:'tcp', realitySni:[oldSni],
            realityDest:'old-target.fixture.invalid:443', realityShortIds:['0123456789abcdef'],
            realityPrivateKey:key.privateKey, realityPublicKey:key.publicKey,
        } }));
    if(extraInstalled)cards[0].xray.extraInbounds=[{...extra,...extraNaming}];
    if(scopedMembership)cards[0].xray={inboundTag:'vless-in',apiPort:61000,security:'tls',tlsSource:'self-signed',
        transport:'tcp',extraInbounds:extraInstalled?[{...extra}]:[]};
    const downstream='7'.repeat(24);
    if(scopedMembership)cards.push({...cards[1],_id:downstream,name:'Downstream',ip:'192.0.2.4',domain:'downstream.fixture.invalid'});
    const states=installed?[{_id:R,node:R,clientCidr:'10.99.0.0/24',tproxyPort:12345,fwmark:1,routeTable:100,
        status:'installed',desiredState:'installed',secretRevision:1,routingMode:'follow-relay',routingVersion:1,
        backupId,rebuildMachineId:machineId,rebuildInstallToken:uuid(1)}]:[];
    const users=new Map(cards.map((n,i)=>[n._id,[{userId:`subscriber-${i}`,xrayUuid:uuid(81+i)}]]));
    const rows=empty?[]:[[L,P,R],[M,R,B]].map(([_id,portalNode,bridgeNode],i)=>({
        _id,portalNode,bridgeNode,active:true,mode:'reverse',tunnelProtocol:'vless',tunnelTransport:'tcp',
        tunnelPort:41001+i,tunnelSecurity:'none',tunnelEncryption:'none',tunnelUuid:uuid(95+i),rebuildApplied:null,
    }));
    if(publicationModels){
        cards[1].cascadeRole='bridge';
        rows[1].portalNode=P;
        rows[0].priority=100;
        rows[1].priority=200;
    }
    if(scopedMembership){
        rows[0].rebuildExit=rows[0].rebuildAppliedExit={nodeId:B,relayGeo:false};
        rows.push({...rows[1],_id:'8'.repeat(24),portalNode:downstream,tunnelPort:41003,tunnelUuid:uuid(97),priority:100},
            {...rows[1],_id:'6'.repeat(24),portalNode:downstream,tunnelPort:41004,tunnelUuid:uuid(98),priority:200,
                geoRouting:{enabled:true,domains:['domain:geo.fixture.invalid'],geoip:[]}});
        rows[1].bridgeNode=downstream;
    }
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
    if(scopedMembership)for(const row of rows)Object.assign(row,{status:'deployed',rebuildApplyEpoch:'d'.repeat(32),
        rebuildAppliedMainSha256:profileSha256(profiles.get(`${row.portalNode}:main`))});
    if(extraInstalled){
        // Seed a historically installed extra with the actual composed preimage.
        const oldMain=JSON.parse(profiles.get(`${P}:main`));
        const {update}=prepareExtraPublication(cards[0],oldMain,{nodeId:P,added:[extra.inboundTag],removed:[],edited:[]});
        Object.assign(cards[0],update.$set);
    }
    const trace=[], connections=[], hostEffects=[], hooks={};
    let owner;
    const held=()=>assert.ok(owner);
    const storage=publicationModels?.Node.db.collection('c3_rebuild_locks');
    const locks=makeLocks(storage?{
        async insertOne(row,options){const ack=await storage.insertOne(row,options);owner=row;return ack;},
        findOne:(...args)=>storage.findOne(...args),updateMany:(...args)=>storage.updateMany(...args),
        async deleteMany(...args){const ack=await storage.deleteMany(...args);if(ack.deletedCount===1)owner=undefined;return ack;},
    }:{async insertOne(row){assert.equal(owner,undefined);owner=row;},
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
            if(filter.rebuildSubscriberFingerprintDraft)assert.deepEqual(filter.rebuildSubscriberFingerprintDraft,
                {$eq:card.rebuildSubscriberFingerprintDraft,$exists:true});
            assert.ok([...Object.keys(update.$set ?? {}),...Object.keys(update.$unset ?? {})].every(field=>
                [publicationField,'rebuildSubscriberFingerprintDraft','rebuildSubscriberFingerprintPublished',
                    'xray.fingerprint','xray.fingerprintPool'].includes(field)||/^xray\.extraInbounds\.\d+\.fingerprint(?:Pool)?$/.test(field)));
            if (update.$set?.[publicationField]?.extras.some(row =>
                !card[publicationField]?.extras.some(old => old.tag === row.tag && old.inboundSha256 === row.inboundSha256))) {
                assert.ok(trace.includes(`readback:${P}:main`));
            }
            if (hooks.refusePublication) return {acknowledged:true,matchedCount:0};
            const slot = field => {
                const parts = field.split('.'), key = parts.pop();
                return [parts.reduce((target,segment)=>target[segment],card),key];
            };
            for(const [field,value] of Object.entries(update.$set ?? {})){
                const [target,key]=slot(field); target[key]=structuredClone(value);
            }
            for(const field of Object.keys(update.$unset ?? {})){
                const [target,key]=slot(field); delete target[key];
            }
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
    model.db=Link.db;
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
                if(cmd==='/usr/bin/head -c 34 /etc/machine-id'){
                    hooks.machineRead?.(node);
                    return ok(`${machineId}\n`);
                }
                if(cmd==='/usr/local/bin/xray version')return ok(`Xray ${hooks.coreVersion ?? '26.11.9'} (fixture)\n`);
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
`,join(__dirname,'../../../services/rebuildRelayDirectHost.py')],{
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
        if(!publicationModels)t.mock.method(require('../../../models/hyNodeModel'),'find',()=>query(()=>cards));
        t.mock.method(require('../../../models/settingsModel'),'get',async()=>({subscription:{}}));
        const viewer={...users.get(P)[0],username:'fixture',subscriptionToken:'fixture-token',enabled:true,hwidMode:'off',
            groups:[{_id:'group',name:'Fixture'}],traffic:{tx:0,rx:0},expireAt:new Date('2099-01-01T00:00:00Z')};
        t.mock.method(require('../../../models/hyUserModel'),'findOne',()=>({populate(){return this;},then(fn){return fn(viewer);}}));
        t.mock.method(require('../../../services/uaStatsService'),'track',()=>{});
    }
    const models=publicationModels??{Node:model,Link};
    const service=createRebuildService({env,...models,State,L2tpUser:readArgs,locks,selectedMainReader,
        assertNoRelayAccountIntent:async()=>held(),sync:{_getUsersForNode:async node=>structuredClone(users.get(String(node._id)))},
        cache:subscription?cache:{async invalidateAllSubscriptions(){held();trace.push('invalidate');}},
        connect:node=>createTransport(node,ssh(String(node._id),false)),
        connectBoundRelay:(node,fence,verify,installation,verifyBinding)=>{
            const transport=createTransport(node,ssh(node._id,true),{
                machineId:fence.binding.machineId,verify:async()=>{await verify();await verifyBinding();},installation,relay:true,
            });
            const check=transport.checkActivation;
            if(check)transport.checkActivation=async options=>{await check(options);await hooks.activation?.();};
            return transport;
        },
    });
    const admin=panelAdminFixture('fixture');
    admin.mockLookup(t);
    const session={...admin.session}, csrf=issuePanelCsrfToken({session}), app=express();
    app.use(express.json(),(req,res,next)=>{
        if(req.headers['x-csrf-token']!=='anonymous')Object.assign(req,{session,sessionID:'fixture-session'});
        next();
    });
    app.use(PUBLIC,observe,auth,routerForRebuild({env,...models,service,operations}));
    if(subscription)app.use('/api',require('../../subscription'));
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
    return {app,csrf,cards,rows,profiles,profile,trace,connections,hostEffects,hooks,preview,confirm,edit,send,users,states,redisEntries,get owner(){return owner;}};
}

module.exports = { mount, PUBLIC, P, R, B, L, M, oldSni, newSni, extra, uuid };
