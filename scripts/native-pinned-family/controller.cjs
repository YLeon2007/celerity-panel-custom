'use strict';

// A private test worker. Run the panel coordinator and original family Apply
// under a BSON lock model. The host adapter maps only two checked file swaps
// to the real isolated cores. Data traffic is checked independently in Python.
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {createInterface} = require('node:readline');
const {readFileSync,statSync} = require('node:fs');
const {BSON} = require('mongoose').mongo;
const {preparedLink} = require('./compose.cjs');
const {runRebuild} = require('../../src/services/rebuildCoordinator');
const {inspectPinnedFamily} = require('../../src/services/rebuildPinnedFamily');
const {probe} = require('../../src/services/rebuildPinnedFamilyProbe');
const {dbModel,raw} = require('../../src/services/tests/helpers/scopedBusinessModel');
const {appliedLink} = require('../../src/services/rebuildAppliedLink');
const {planIpv6Pairs,inspectIpv6Admission} = require('../../src/services/rebuildIpv6Admission');
const {withNodes} = require('../../src/services/rebuildLocks');
const {PIN_FIELD,confirmedRelayExitPins} = require('../../src/services/rebuildExtraInboundExitStore');
const {compileRebuildGraph} = require('../../src/modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {composeRebuildProfiles} = require('../../src/modules/relay-l2tp/services/rebuildTopologyComposer');
const sha = value => createHash('sha256').update(value).digest('hex');
const send = row => process.stdout.write(JSON.stringify(row)+'\n');
const lines = createInterface({input:process.stdin})[Symbol.asyncIterator]();
async function read() {
    const {value,done} = await lines.next();
    assert.ok(!done);
    return JSON.parse(value);
}
async function request(row) {
    send(row);
    const result = await read();
    assert.equal(result.ok,true);
    return true;
}
async function main() {
    const {ids,changingId:linkId,stages} = await read();
    const role = id => Object.keys(ids).find(key=>ids[key] === id);
    const {nodes,links,usersByNode,dialerVersions} = stages[0].input;
    for (const node of nodes) node.ssh = {machineId:sha(node.ip).slice(0,32),hostKeySha256:sha(node.ip)};
    const graph = compileRebuildGraph({nodes,links});
    nodes[0][PIN_FIELD] = confirmedRelayExitPins(graph,ids.portal);
    const originalPins = [...nodes[0][PIN_FIELD]];
    const current = key => ['portal-bridge','relay-bridge'].includes(key) ? Buffer.from(stages[0].images[key]) : readFileSync(key+'.json');
    const pin = key => {
        const generation = ['portal-bridge','relay-bridge'].includes(key) ? ['0','1','0'] :
            (({dev,ino,ctimeNs})=>[dev,ino,ctimeNs].map(String))(statSync(key+'.json',{bigint:true}));
        return [sha(current(key)),generation];
    };
    for (const link of links) Object.assign(link,{rebuildApplied:appliedLink(link),status:'deployed',
        rebuildApplyEpoch:'1'.repeat(32),rebuildAppliedMainSha256:pin(role(link.portalNode)+'-main')[0]});
    const store = dbModel(nodes,links);
    const inventory = session => [...(session?.rows ?? store.current).links.values()].map(row=>BSON.deserialize(raw(row)));
    const Link = {...store.Link,find:({_id})=>({select(){return this;},read(){return this;},readConcern(){return this;},
        session(s){this.s=s;return this;},async lean(){return inventory(this.s).filter(row=>_id.$in.includes(row._id));}})};
    const own = async()=>{assert.ok(store.owner);return true;};
    const transports = new Map(nodes.map(({_id})=>{
        const name = profile => `${role(_id)}-${profile}`;
        return [_id,{
            verifyMainConnection:own,
            async observeMain(){return {code:0,stderr:'',stdout:JSON.stringify(['main','bridge'].map(p=>pin(name(p))))};},
            async readOrdinaryScopedProfile(p,expected){const bytes=current(name(p));assert.equal(sha(bytes),expected);return bytes;},
            async inspectFamilyProfile({profile,before,generation}){
                return before.equals(current(name(profile))) && generation===pin(name(profile))[1].join(':');
            },
            async checkFamilyReadiness(check){return request({action:'ready',key:name('main'),check});},
            async replaceFamilyProfile({profile,before,after,generation,verify,onDispatch}){
                await verify();
                assert.ok(await this.inspectFamilyProfile({profile,before,generation}));
                onDispatch();
                return request({action:'replace',key:name(profile),before:sha(before),after:sha(after)});
            },
        }];
    }));
    send({action:'probe',probe});
    for (const stage of stages.slice(1)) {
        assert.equal((await read()).name,stage.name);
        const target = store.current.links.get(linkId);
        Object.assign(target,{ipVersion:new BSON.Int32(stage.family),rebuildDesiredEdited:true,status:'pending'});
        const composition = {nodes,links:inventory().map(preparedLink),usersByNode,dialerVersions:new Map(Object.entries(dialerVersions))};
        const candidates = composeRebuildProfiles(composition);
        for (const row of candidates) assert.equal(sha(JSON.stringify(row.config)),sha(stage.images[role(row.nodeId)+'-'+row.profile]));
        const pairs = planIpv6Pairs(composition,{accountExitsByRelay:{},chainApply:false});
        const invoke = async previewId => {
            let retain;
            const preview = !previewId;
            return runRebuild({
                global:fn=>store.locks.run((verify,keep)=>{retain=keep;return fn(verify);},{allowStaleUnlock:false,ordinaryMembership:true}),
                withNodes, links:async session=>inventory(session),
                read:async (id,p)=>JSON.parse(current(`${role(id)}-${p}`)),
                async build(){return {candidates,extraRelayScoped:true,ipv6Admission:{binding:pairs,recheck:own,
                    inspect:preimages=>inspectIpv6Admission({pairs,candidates,preimages,transports,
                        prove:({address,port,previousIpv4Profile})=>request({action:'ipv6',address,port,previousIpv4Profile})})}};},
                async inspectOrdinaryScoped(input){return inspectPinnedFamily({...input,composition,transports,Link,Node:store.Node,
                    coreIdentities:composition.dialerVersions,verify:own,verifyOwner:own,retain,preview,recheckCores:own,invalidate:own});},
            },{linkId,preview,...previewId&&{expectedPreview:previewId}});
        };
        const view = await invoke();
        assert.ok(view.allowed,view.transitRefusal || view.ipv6Refusal);
        assert.ok(!view.clientChanges?.length);
        const result = await invoke(view.previewId);
        assert.ok(result.allowed && !result.clientChanges?.length && !store.owner);
        assert.deepEqual(result.familyRestarts,view.familyRestarts);
        assert.equal(inventory().find(link=>link._id===linkId).status,'deployed');
        assert.deepEqual(nodes[0][PIN_FIELD],originalPins);
        assert.equal(store.commits.length,stage.family===6?1:2);
        send({action:'applied',name:stage.name,preview:view.allowed,apply:result.allowed,plan:result.familyRestarts,
            probes:[view,result].map(row=>row.ipv6Checks??[]),locks:0,clientChanges:result.clientChanges??[],commits:store.commits.length});
    }
    process.stdin.destroy();
}
main().catch(e=>{console.error(e.code || e.name, e.stack.split('\n').filter(line=>line.startsWith('    at ')).slice(0,6));
    process.exitCode=1;process.stdin.destroy();});
