'use strict';

const {isDeepStrictEqual: equal} = require('node:util');
const {setTimeout: wait} = require('node:timers/promises');
const {composeRebuildProfiles} = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {compileRebuildGraph} = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {PIN_FIELD, matchesConfirmedRelayExitPins} = require('./rebuildExtraInboundExitStore');
const {appliedLink} = require('./rebuildAppliedLink');
const {pathGroupFor, validReturnDelay} = require('./rebuildPathGroup');
const {controllerConfigs} = require('./rebuildPathProfiles');
const {planPathController} = require('./rebuildPathController');
const {measure} = require('./rebuildOperationTiming');

const id = row => String(row._id);
const slot = row => `${row.nodeId}:${row.profile}`;
const need = (condition, code='REBUILD_PATH_GROUP_INVALID') => {
    if (!condition) throw Object.assign(new Error(code), {code});
};
function groupReceipt(row) {
    if (row.dualStack !== true) return undefined;
    const group=pathGroupFor(row);
    need(equal(row.pathGroup,group) && validReturnDelay(row.returnDelaySec));
    return {...group,returnDelaySec:row.returnDelaySec};
}

// Recreate the applied estate, never splicing observed fragments into the candidate.
// Pre-1.6.60 receipts omit the family. Exactly one full composition must match.
function pathPredecessor({composition,anchor,links,preimages,candidates}) {
    const linkId=id(anchor), listener=String(anchor.portalNode), target=String(anchor.bridgeNode);
    const receipt=groupReceipt(anchor), applied=anchor.rebuildAppliedPathGroup;
    need(receipt || applied);
    const graph=compileRebuildGraph({...composition,refuseAmbiguousDefault:true});
    const edge=graph.byLinkId.get(linkId);
    need(edge.source===listener && edge.target===target);
    const checks=new Map();
    for(const [nodeId,entry] of graph.byNodeId){
        need(matchesConfirmedRelayExitPins(graph,nodeId,entry.node[PIN_FIELD]));
        for(const [, {path}] of entry.extraInboundRelayExits??[]) {
            if(path.some(item=>item.id===linkId)) for(const item of path) checks.set(item.id,graph.byLinkId.get(item.id));
        }
    }
    checks.set(linkId,edge);
    for(const row of links){
        const old=row.rebuildApplied, current=appliedLink(row);
        need(row.active===true && !row.rebuildDelete && !row.lifecycle && (row.tunnelTransport??'tcp')==='tcp' &&
            old && equal({...old,listener:String(old.listener)},{...current,listener:String(current.listener)}) &&
            equal(row.rebuildAppliedExit??null,row.rebuildExit??null) && /^[a-f0-9]{32}$/.test(row.rebuildApplyEpoch));
        if(id(row)!==linkId) need(equal(groupReceipt(row),row.rebuildAppliedPathGroup));
    }
    const from=new Map(preimages.map(row=>[slot(row),row.config]));
    const to=new Map(candidates.map(row=>[slot(row),row.config]));
    const possible=[];
    for(const family of applied?[null]:[4,6]) {
        const prior=composition.links.map(row=>{
            if(id(row)!==linkId) return row;
            const copy={...row};
            if(applied){
                const {returnDelaySec,...pathGroup}=applied;
                Object.assign(copy,{dualStack:true,pathGroup,returnDelaySec});
                need(equal(groupReceipt(copy),applied));
            }else{
                copy.ipVersion=family;
                for(const key of ['dualStack','pathGroup','returnDelaySec']) delete copy[key];
            }
            if(Object.hasOwn(row,'_rebuildVless')) Object.defineProperty(copy,'_rebuildVless',{value:row._rebuildVless});
            return copy;
        });
        const old=composeRebuildProfiles({...composition,links:prior});
        if(old.length===from.size && old.every(row=>equal(row.config,from.get(slot(row))))) possible.push({old,prior,family});
    }
    need(possible.length===1 && from.size===to.size);
    const {old,prior,family}=possible[0];
    const sourceStep={nodeId:listener,profile:'main'};
    const targetStep={nodeId:target,profile:graph.byNodeId.get(target).isExit?'bridge':'main'};
    const familyRestarts=edge.mode==='forward'?[targetStep,sourceStep]:[sourceStep,targetStep];
    const changes=old.filter(row=>!equal(row.config,to.get(slot(row))));
    need(changes.length===(!!receipt===!!applied?0:2) && changes.every(row=>familyRestarts.some(step=>slot(step)===slot(row))));
    const readiness=[];
    for(const item of checks.values()) {
        if(item.mode!=='reverse') continue;
        const node=graph.byNodeId.get(item.source).node;
        const api=to.get(`${item.source}:main`).inbounds.find(row=>row.tag==='API_INBOUND');
        need(api?.listen==='127.0.0.1' && Number.isInteger(api.port));
        const oldFamily=item.id===linkId?family:item.link.ipVersion;
        const address=version=>version===6?node.ipv6:node.ip;
        readiness.push({nodeId:item.source,profile:'main',port:item.link.tunnelPort,apiPort:api.port,
            tag:`rebuild-rp-egress-${item.id.slice(-8)}`,address:address(item.link.ipVersion),previousAddress:address(oldFamily),
            beforeDual:item.id===linkId?!!applied:!!item.link.dualStack,afterDual:!!item.link.dualStack});
    }
    return {from,to,linkId,listener,familyRestarts:changes.length?familyRestarts:[],checks:readiness,
        path:{receipt,applied,prior:controllerConfigs(old,prior),desired:controllerConfigs(candidates,links)}};
}

// Node Preview can maintain the controller that owns this node's applied
// groups. It cannot confirm a group edit on behalf of a link selector.
function pathMaintenanceAnchor(links,nodeId) {
    return links.filter(row=>String(row.portalNode)===nodeId && row.active===true && !row.rebuildDelete &&
        row.dualStack===true && row.rebuildAppliedPathGroup && equal(groupReceipt(row),row.rebuildAppliedPathGroup))
        .sort((a,b)=>id(a).localeCompare(id(b)))[0];
}

// Only the selected, already installed edge needs the guarded in-place
// cutover. A fresh link has no previous pair. A settled sibling is not a
// request to switch the anchor. Never demote an unconfirmed group edit.
function needsCutover(links, anchor) {
    return links.some(row => {
        if (!row.dualStack && row.rebuildAppliedPathGroup === undefined) return false;
        if (row.dualStack && row.rebuildApplied === null && !row.rebuildAppliedPathGroup &&
            !row.rebuildApplyEpoch && !row.rebuildAppliedMainSha256 && !row.rebuildKcpApplied &&
            !row.rebuildAppliedExit && !row.rebuildDelete && !row.lifecycle) return false;
        return id(row) === String(anchor?._id) || row.rebuildDelete || row.active === false ||
            !equal(groupReceipt(row), row.rebuildAppliedPathGroup);
    });
}

async function preparePairControllers({links,preimages,candidates,transports,verify,retain}) {
    const priorLinks=links.filter(row=>row.rebuildAppliedPathGroup !== undefined);
    const desired=controllerConfigs(candidates,links);
    // After a failed first install the ordinary writer can already have
    // published MAIN. Only accept an exact candidate as that retry image.
    // Uncommitted groups must still be absent from the host controller.
    const retrySources=new Set(links.filter(row=>row.dualStack && row.rebuildApplied===null)
        .map(row=>String(row.portalNode)));
    const previous=preimages.filter(row=>row.config).map(row=>{
        if(row.profile!=='main' || !retrySources.has(String(row.nodeId)) ||
            !equal(row.config,candidates.find(item=>slot(item)===slot(row))?.config)) return row;
        const existing=new Set(priorLinks.map(id));
        const config=structuredClone(row.config);
        config.routing.balancers=config.routing.balancers.filter(balancer=>
            !links.some(link=>!existing.has(id(link)) && link.dualStack &&
                balancer.tag===`rebuild-path-group-${id(link)}`));
        return {...row,config};
    });
    const prior=controllerConfigs(previous,priorLinks);
    for (const link of links) if (link.dualStack) {
        need(groupReceipt(link) && desired.has(String(link.portalNode)));
        if (link.rebuildAppliedPathGroup) need(equal(groupReceipt(link),link.rebuildAppliedPathGroup));
    }
    need(typeof retain === 'function' && desired.size > 0,'REBUILD_PATH_CONTROLLER_UNAVAILABLE');
    const controls=await prepareControllers({prior,desired},transports,verify);
    return {
        binding: controls.binding, summary: controls.summary, inspect: controls.inspect,
        async publish(finish) {
            let settling=false;
            try {
                await controls.inspect();
                await controls.apply();
                await controls.ready();
                await verify();
                settling=true;
                return await finish();
            } catch (error) {
                let uncertain=error?.remoteOutcomeUncertain===true || settling;
                if (!uncertain && controls.changed) {
                    try { await controls.rollback(); await controls.inspect(); }
                    catch { uncertain=true; }
                }
                if (!uncertain) throw error;
                retain();
                throw Object.assign(new Error('REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN'), {
                    code:'REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN',remoteOutcomeUncertain:true,retryAllowed:false,
                });
            }
        },
    };
}

async function readyController(client,config) {
    for(const group of config?.groups??[]){
        const deadline=performance.now()+12500;
        for(;;){
            const status=await client.status(group.groupId);
            const age=Date.now()-Date.parse(status.observedAt);
            if(status.controller==='running' && age>=-5000 && age<=10000 &&
                status.paths.some(item=>item.family===status.activeFamily && item.ok===true)) break;
            need(performance.now()<deadline,'REBUILD_PATHS_UNAVAILABLE');
            await wait(300);
        }
    }
}

async function prepareControllers(path,transports,verify,selectedNode){
    const plans=[], completed=[];
    for(const nodeId of [...new Set([...path.prior.keys(),...path.desired.keys()])].sort()){
        const prior=path.prior.get(nodeId)??null;
        const desired=path.desired.get(nodeId)??null;
        const selected=nodeId===selectedNode;
        // The pair writer admits new groups. Only the scoped selector may
        // maintain an existing controller without a group change.
        const mutable=selected || selectedNode===undefined && !equal(prior,desired);
        if(!mutable) need(equal(prior,desired));
        need(typeof transports.get(nodeId)?.pathController==='function','REBUILD_PATH_CONTROLLER_UNAVAILABLE');
        const client=transports.get(nodeId).pathController({verify});
        const before=await (mutable&&desired?client.preflight():client.inspect());
        const plan=planPathController(before,desired);
        // Inspect/preflight authenticate absence, including the controller's
        // own empty tombstone after compensation. The complete before state
        // still binds both the Preview token and the receiver's mutation CAS.
        need(equal(plan.before.config,prior) || selected&&plan.action==='install',
            'REBUILD_PATH_CONTROLLER_UNAVAILABLE');
        plans.push({nodeId,client,plan,mutable,expected:before});
    }
    const inspect=async()=>{
        for(const entry of plans) need(equal(await entry.client.inspect(),entry.expected),'REBUILD_PREVIEW_CHANGED');
    };
    return {
        binding:plans.map(({nodeId,plan,mutable})=>[nodeId,plan,mutable]),
        summary:plans.map(({nodeId,plan,mutable})=>({nodeId,action:mutable?plan.action:'keep'})),
        inspect,
        get changed(){return completed.length>0;},
        async apply(){
            for(const entry of plans){
                if(!entry.mutable) continue;
                const receipt=await entry.client.apply(entry.plan);
                if(receipt){entry.expected=receipt.after;completed.push({entry,receipt});}
            }
        },
        async ready(){
            await inspect();
            for(const {nodeId,expected,client} of plans) if(expected.running)
                await measure('native-readiness',nodeId,()=>readyController(client,expected.config));
            await inspect();
        },
        async rollback(){
            for(const {entry,receipt} of completed.reverse()) entry.expected=await entry.client.rollback(receipt);
        },
    };
}

module.exports={pathPredecessor,prepareControllers,groupReceipt,needsCutover,preparePairControllers,pathMaintenanceAnchor};
