'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {createRequire} = require('node:module');
const {compileFunction} = require('node:vm');
const {composeRebuildProfiles} = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const {appliedLink} = require('../rebuildAppliedLink');
const {PIN_FIELD} = require('../rebuildExtraInboundExitStore');
const {prepareExtraPublication,publicationField} = require('../rebuildExtraInboundPublication');

const [P, R, G, PR, RG] = ['1', '2', '3', '4', '5'].map(hex => hex.repeat(24));
const link = (_id,portalNode,bridgeNode,i) => ({_id,portalNode,bridgeNode,active:true,mode:'reverse',
    tunnelProtocol:'vless',tunnelSecurity:'none',tunnelTransport:'tcp',tunnelEncryption:'none',tunnelPort:44000+i,
    tunnelUuid:`00000000-0000-4000-8000-00000000000${i}`});
const cards = ['portal','relay','bridge'].map((cascadeRole,i) => ({_id:[P,R,G][i],cascadeRole,active:true,type:'xray',
    name:`Test ${cascadeRole}`,ip:`192.0.2.${10+i}`,port:443,xray:{security:'none',transport:'tcp'}}));
const extra = {id:'extra',inboundTag:'vless-extra',label:'Extra',port:8443,security:'none',transport:'tcp'};
const fallbacks = [{nodeId:P,nodeName:'Test portal',tag:'vless-extra',label:'Extra'}];

function loadService(deps) {
    const filename = require.resolve('../rebuildService');
    const localRequire = createRequire(filename), mod = {exports:{}};
    compileFunction(readFileSync(filename,'utf8'),['require','module','exports'],{filename})(
        id => Object.hasOwn(deps,id) ? deps[id] : localRequire(id),mod,mod.exports);
    return mod.exports.createRebuildService;
}

function fixture({loseCommit = false, stockPlan = false, stalePin = false} = {}) {
    const projected = structuredClone(cards);
    projected[0].xray.extraInbounds = [extra];
    const original = structuredClone(projected);
    original[0].xray.extraInbounds[0].relayExitNodeId = G;
    const inventory = [link(PR,P,R,1),link(RG,R,G,2)];
    let business = {links:inventory,nodes:original};
    const compose = nodes => composeRebuildProfiles({nodes,links:inventory,controlPlaneAddresses:nodes.map(n=>n.ip)});
    const live = new Map(compose(original).map(row=>[`${row.nodeId}:${row.profile}`,row.config]));
    if(stockPlan){
        for(const row of inventory)row.rebuildApplied=appliedLink(row);
        inventory[0].rebuildAppliedExit=null;
        original[0][PIN_FIELD]=[PR,RG,...(stalePin?['8'.repeat(24)]:[])];
        Object.assign(original[0],prepareExtraPublication(original[0],live.get(`${P}:main`),
            {nodeId:P,added:[extra.inboundTag],removed:[],edited:[]}).update.$set);
    }
    const trace = [];
    let held = false, retained = false;
    const db = {
        async startSession(){
            return {active:false,draft:null,inTransaction(){return this.active;},
                startTransaction(){this.active=true;this.draft=structuredClone(business);trace.push('begin');},
                async abortTransaction(){this.active=false;trace.push('abort');},async endSession(){},
                transaction:{transition(){}}};
        },
        getClient:()=>({db:()=>({async command(_cmd,{session}){
            trace.push('commit');
            business=session.draft;
            session.active=false;
            if(loseCommit)throw new Error('lost commit acknowledgement');
            return {ok:1};
        }})}),
    };
    const data = session => session ? session.draft : business;
    const query = read => ({s:undefined,select(){return this;},maxTimeMS(){return this;},limit(){return this;},read(){return this;},readConcern(){return this;},session(s){this.s=s;return this;},
        async lean(){ return structuredClone(read(data(this.s))); }});
    const byId = (rows,id) => id ? rows.filter(row => (id.$in??[id]).includes(row._id)) : rows;
    const Link = {db,find:({ _id }={}) => query(rows=>byId(rows.links,_id)),
        async updateOne({_id},{$set,$unset},{session}) {
            assert.ok(session.inTransaction());
            assert.ok(!Object.hasOwn($set,'rebuildDelete'));
            const row=data(session).links.find(link=>link._id===_id);
            Object.assign(row,$set);
            for(const key of Object.keys($unset))delete row[key];
            trace.push('receipt');
            return {acknowledged:true,matchedCount:1};
        },
        async deleteMany({_id},{session}) {
            assert.ok(session.inTransaction());
            assert.deepEqual(_id.$in,[RG]);
            data(session).links=data(session).links.filter(row=>row._id!==RG);
            trace.push('delete');
            return {acknowledged:true,deletedCount:1};
        },
    };
    const Node = {db,find:({_id}={})=>query(rows=>byId(rows.nodes,_id)),
        async updateOne(filter,{$set},{session}){
            assert.ok(session.inTransaction());
            assert.equal(filter._id,P);
            assert.deepEqual($set,{[PIN_FIELD]:[],'xray.extraInbounds.0.relayExitNodeId':null});
            const card=data(session).nodes[0];
            card[PIN_FIELD]=$set[PIN_FIELD];
            card.xray.extraInbounds[0].relayExitNodeId=null;
            trace.push('fallback');
            return {acknowledged:true,matchedCount:1,modifiedCount:1};
        }};
    const State = {db,find:()=>query(()=>[])};
    const locks = {async run(fn,options){
        if(retained)throw Object.assign(new Error('locked'),{code:'REBUILD_BUSY'});
        held=true;
        try {return await fn(async()=>assert.equal(held,true),()=>{retained=true;trace.push('retain');});}
        finally{held=false;if(trace.includes('delete'))assert.equal(options.allowStaleUnlock,false);}
    }};
    const createService=loadService({
        './configGenerator':{buildPanelInlineCertificate:()=>null},
        './cascadeService':{_invalidateTopologyCache:()=>{}},
        './rebuildRemovalPlan':stockPlan?require('../rebuildRemovalPlan'):{async planRemoval({removedIds}){
            assert.ok(held);assert.deepEqual(removedIds,[RG]);
            return {rows:[inventory[1]],async project(nodes,desired){
                assert.deepEqual(nodes[0].xray.extraInbounds[0].relayExitNodeId,G);
                assert.deepEqual(desired.map(row=>row._id),[PR]);
                return {nodes:projected,fallbacks,binding:'proof',
                    verifyObserved(){assert.ok(held);},recheck(){assert.ok(held);},
                    async settle(session){
                        assert.ok(session.inTransaction());
                        delete data(session).nodes[0].xray.extraInbounds[0].relayExitNodeId;
                        trace.push('fallback');
                    },
                    async verifySettled(){assert.equal(business.nodes[0].xray.extraInbounds[0].relayExitNodeId,undefined);},
                };
            }};
        }},
    });
    const service = createService({Link,Node,State,L2tpUser:{},locks,sync:{_getUsersForNode:async()=>[]},
        assertNoRelayAccountIntent:async()=>{},env:{C3_REBUILD_ENABLED:'true'},cache:{invalidateAllSubscriptions:async()=>{}},
        connect:({_id})=>({async requireSupportedCore(){},async close(){},
            async checkActivation({readOnly,reattestRuntime}) {assert.equal(readOnly,true);assert.equal(reattestRuntime,false);},
            async read(profile){return structuredClone(live.get(`${_id}:${profile}`));},
            async stagePair(){trace.push('stage');},
            async putPair(pair){trace.push('write');for(const p of pair)live.set(`${_id}:${p.profile}`,structuredClone(p.config));},
        }),
    });
    return {service,trace,business:()=>business};
}

test('stock plan removes a proven shared exit while preserving publication and refusing unrelated pins', async () => {
    for(const stalePin of [false,true]){
        const f=fixture({stockPlan:true,stalePin}), request={linkId:RG,remove:true};
        const publication=structuredClone(f.business().nodes[0][publicationField]);
        const preview=await f.service.execute({...request,preview:true});
        assert.deepEqual(f.trace,[]);
        assert.equal(preview.allowed,!stalePin,preview.removalRefusal?.code);
        if(stalePin)continue;
        assert.deepEqual(preview.removalFallbacks,fallbacks);
        await f.service.execute({...request,preview:false,expectedPreview:preview.previewId});
        const portal=f.business().nodes[0];
        assert.equal(portal.xray.extraInbounds[0].relayExitNodeId,null);
        assert.deepEqual(portal[PIN_FIELD],[]);
        assert.deepEqual(portal[publicationField],publication);
        assert.deepEqual(f.business().links.map(row=>row._id),[PR]);
        assert.deepEqual(f.trace.slice(-5),['begin','fallback','receipt','delete','commit']);
    }
});

test('service settles fallback, receipts and link deletion together after profile readback', async () => {
    const f=fixture(), request={linkId:RG,remove:true};
    const preview=await f.service.execute({...request,preview:true});
    assert.equal(preview.allowed,true);
    assert.deepEqual(preview.removalFallbacks,fallbacks);
    assert.deepEqual(f.trace,[]);
    await f.service.execute({...request,preview:false,expectedPreview:preview.previewId});
    assert.deepEqual(f.trace,['stage','stage','stage','write','write','write','begin','fallback','receipt','delete','commit']);
    assert.deepEqual(f.business().links.map(row=>row._id),[PR]);
    assert.deepEqual(f.business().links[0].rebuildApplied,appliedLink(link(PR,P,R,1)));
    assert.equal(f.business().nodes[0].xray.extraInbounds[0].relayExitNodeId,undefined);
});

test('service retains the writer on a lost commit acknowledgement without replaying DELETE', async () => {
    const f=fixture({loseCommit:true}), request={linkId:RG,remove:true};
    const preview=await f.service.execute({...request,preview:true});
    const apply={...request,preview:false,expectedPreview:preview.previewId};
    await assert.rejects(f.service.execute(apply),{code:'REBUILD_DELETE_OUTCOME_UNKNOWN',retryAllowed:false});
    await assert.rejects(f.service.execute(apply),{code:'REBUILD_BUSY'});
    assert.deepEqual(f.trace.filter(x=>['begin','commit','retain'].includes(x)),['begin','commit','retain']);
});