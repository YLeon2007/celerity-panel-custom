'use strict';

const {isDeepStrictEqual: equal} = require('node:util');
const {isIP} = require('node:net');
const {setTimeout: wait} = require('node:timers/promises');
const {composeRebuildProfiles} = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {compileRebuildGraph} = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {PIN_FIELD, matchesConfirmedRelayExitPins} = require('./rebuildExtraInboundExitStore');
const {appliedLink} = require('./rebuildAppliedLink');
const {pathGroupFor, validReturnDelay} = require('./rebuildPathGroup');
const {controllerConfigs,egressTag} = require('./rebuildPathProfiles');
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

const validPort = value => Number.isInteger(value) && value > 0 && value <= 65535;
const wireUuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/i;
const realityFingerprints = new Set(['chrome','firefox','safari','ios','android','edge','360','qq','random','randomized']);
const dnsLabel = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?![\s\S])/;
const validSni = name => typeof name === 'string' && name.length <= 253 && !/^[0-9.]+$/.test(name) &&
    name.split('.').every(label=>dnsLabel.test(label));
const validSniList = names => Array.isArray(names) && names.length > 0 && names.length <= 64 &&
    names.every(validSni) && new Set(names.map(name=>name.toLowerCase())).size === names.length;
const normalizedReceipt = receipt => ({...receipt, listener:String(receipt.listener)});
const profileMap = rows => new Map(rows.map(row=>[slot(row),row.config]));
function tagged(rows, tag) {
    const matches = rows.filter(row=>row.tag === tag);
    need(matches.length === 1);
    return matches[0];
}

// Recompose the entire estate using the applied port and the two REALITY
// settings absent from legacy receipts. The observed fragments are only
// inputs to reconstruction. Compare every resulting profile before use.
function connectionPredecessor({composition,anchor,links,preimages,candidates}) {
    const linkId = id(anchor), listener = String(anchor.portalNode), target = String(anchor.bridgeNode);
    const graph = compileRebuildGraph({...composition,refuseAmbiguousDefault:true});
    const edge = graph.byLinkId.get(linkId);
    const relay = graph.byNodeId.get(listener)?.node;
    const gateway = graph.byNodeId.get(target);
    need(edge?.source === listener && edge.target === target && edge.mode === 'reverse' &&
        relay?.cascadeRole === 'relay' && gateway?.node.cascadeRole === 'bridge' && gateway.isExit &&
        typeof anchor.tunnelUuid === 'string' && wireUuid.test(anchor.tunnelUuid));
    const receipt = groupReceipt(anchor), applied = anchor.rebuildAppliedPathGroup;
    need(equal(receipt,applied));
    const pathEdges = new Map();
    for (const [nodeId, entry] of graph.byNodeId) {
        need(matchesConfirmedRelayExitPins(graph,nodeId,entry.node[PIN_FIELD]));
        for (const [, {path}] of entry.extraInboundRelayExits ?? []) {
            if (!path.some(item=>item.id === linkId)) continue;
            need(path.at(-1).id === linkId);
            for (const item of path) pathEdges.set(item.id,graph.byLinkId.get(item.id));
        }
    }
    need(pathEdges.has(linkId));
    for (const row of links) {
        const selected = id(row) === linkId;
        const old = row.rebuildApplied;
        const desired = appliedLink(row);
        need(row.active === true && !row.rebuildDelete && !row.lifecycle && (row.tunnelTransport ?? 'tcp') === 'tcp' &&
            old && validPort(old.port) && equal(normalizedReceipt(old),normalizedReceipt(selected ? {...desired,port:old.port} : desired)) &&
            equal(row.rebuildAppliedExit ?? null,row.rebuildExit ?? null) && /^[a-f0-9]{32}$/.test(row.rebuildApplyEpoch) &&
            equal(groupReceipt(row),row.rebuildAppliedPathGroup));
    }
    const from = profileMap(preimages), to = profileMap(candidates);
    const main = {nodeId:listener,profile:'main'}, bridge = {nodeId:target,profile:'bridge'};
    const suffix = linkId.slice(-8);
    const incomingTag = `rebuild-rp-conn-${suffix}`, outgoingTag = `rebuild-rp-dial-${suffix}`;
    const incoming = tagged(from.get(slot(main)).inbounds,incomingTag);
    const outgoing = tagged(from.get(slot(bridge)).outbounds,outgoingTag);
    const previousPort = anchor.rebuildApplied.port;
    const portEdit = previousPort !== anchor.tunnelPort;
    need(incoming.port === previousPort && outgoing.settings.port === previousPort);
    const reality = anchor.tunnelSecurity === 'reality';
    let priorReality;
    if (reality) {
        const {serverNames} = incoming.streamSettings.realitySettings;
        const {serverName,fingerprint} = outgoing.streamSettings.realitySettings;
        need(Array.isArray(serverNames) && serverNames.length > 0 && serverNames.every(name=>typeof name === 'string' && name.length > 0) &&
            serverName === serverNames[0] && typeof fingerprint === 'string' && fingerprint.length > 0);
        priorReality = {realitySni:serverNames,realityFingerprint:fingerprint};
    }
    const prior = composition.links.map(row=>{
        if (id(row) !== linkId) return row;
        const copy = {...row,tunnelPort:previousPort,...priorReality};
        if (Object.hasOwn(row,'_rebuildVless')) Object.defineProperty(copy,'_rebuildVless',{value:row._rebuildVless});
        return copy;
    });
    const old = composeRebuildProfiles({...composition,links:prior});
    need(old.length === preimages.length && from.size === old.length && to.size === old.length && candidates.length === old.length &&
        old.every(row=>equal(row.config,from.get(slot(row)))));
    const familyRestarts = [main,bridge].filter(step=>!equal(from.get(slot(step)),to.get(slot(step))));
    need(familyRestarts.length > 0);
    // Only these leaves on these exact objects may differ. This also vetoes
    // probe port reallocations, derived tunnels, and other changes elsewhere.
    const allowed = profileMap(structuredClone(old));
    for (const prefix of receipt ? ['', 'v6-'] : ['']) {
        const beforeIn = tagged(allowed.get(slot(main)).inbounds,prefix+incomingTag);
        const afterIn = tagged(to.get(slot(main)).inbounds,prefix+incomingTag);
        const beforeOut = tagged(allowed.get(slot(bridge)).outbounds,prefix+outgoingTag);
        const afterOut = tagged(to.get(slot(bridge)).outbounds,prefix+outgoingTag);
        need(beforeIn.port === previousPort && beforeOut.settings.port === previousPort &&
            afterIn.port === anchor.tunnelPort && afterOut.settings.port === anchor.tunnelPort);
        beforeIn.port = afterIn.port;
        beforeOut.settings.port = afterOut.settings.port;
        // The receiver selects either a port edit or a REALITY negotiation
        // edit in one profile activation. Do not grant Preview for both.
        if (!portEdit && reality) {
            const oldIn = beforeIn.streamSettings.realitySettings;
            const oldOut = beforeOut.streamSettings.realitySettings;
            const newIn = afterIn.streamSettings.realitySettings;
            const newOut = afterOut.streamSettings.realitySettings;
            need(validSniList(oldIn.serverNames) && validSniList(newIn.serverNames) &&
                oldOut.serverName === oldIn.serverNames[0] && newOut.serverName === newIn.serverNames[0] &&
                realityFingerprints.has(oldOut.fingerprint) && realityFingerprints.has(newOut.fingerprint));
            oldIn.serverNames = newIn.serverNames;
            oldOut.serverName = newOut.serverName;
            oldOut.fingerprint = newOut.fingerprint;
        }
    }
    need([...allowed].every(([key,config])=>equal(config,to.get(key))));
    const controllers = {receipt,applied,prior:controllerConfigs(old,prior),desired:controllerConfigs(candidates,links)};
    need(equal(controllers.prior,controllers.desired));
    const checks = [];
    for (const item of pathEdges.values()) {
        if (item.mode !== 'reverse') continue;
        const node = graph.byNodeId.get(item.source).node;
        const api = tagged(to.get(`${item.source}:main`).inbounds,'API_INBOUND');
        const family = item.link.ipVersion ?? 4;
        const address = family === 6 ? node.ipv6 : node.ip;
        need(api.listen === '127.0.0.1' && validPort(api.port) && (item.link.dualStack || isIP(address) === family));
        checks.push({nodeId:item.source,profile:'main',port:item.link.tunnelPort,apiPort:api.port,
            tag:`rebuild-rp-egress-${item.id.slice(-8)}`,address,
            ...(item.id === linkId && {previousPort}),beforeDual:!!item.link.dualStack,afterDual:!!item.link.dualStack});
    }
    return {from,to,linkId,listener,familyRestarts,checks,linkEdit:true,
        ...(controllers.desired.size && {path:controllers})};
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

async function preparePairControllers({links,preimages,candidates,transports,verify,retain,progress}) {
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
                progress?.advance?.('controller');
                await controls.inspect();
                await controls.apply();
                progress?.advance?.('wait-paths');
                await controls.ready();
                await verify();
                settling=true;
                progress?.advance?.('settle');
                return await finish();
            } catch (error) {
                let uncertain=error?.remoteOutcomeUncertain===true || settling;
                if (!uncertain && controls.changed) {
                    progress?.inverse?.(undefined,1,1);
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

function pathControllerReady(group,status,now=Date.now()) {
    const age=now-Date.parse(status.observedAt);
    if(status.controller!=='running'||!(age>=-5000&&age<=10000)) return false;
    const relay=group.paths[0]?.pathId==='primary';
    if(!relay) return !Object.hasOwn(status,'activePathId')&&
        status.paths.some(path=>path.family===status.activeFamily&&path.ok===true);
    return Object.hasOwn(status,'activePathId')&&status.paths.length===group.paths.length&&
        group.paths.every((path,index)=>status.paths[index].pathId===path.pathId&&status.paths[index].family===path.family)&&
        status.paths.some(path=>path.pathId===status.activePathId&&path.family===status.activeFamily&&path.ok===true);
}

async function readyController(client,config) {
    for(const group of config?.groups??[]){
        const deadline=performance.now()+12500;
        for(;;){
            if(pathControllerReady(group,await client.status(group.groupId))) break;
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
        async ready({groupId}={}){
            await inspect();
            let found=false;
            for(const {nodeId,expected,client} of plans){
                const groups=expected.config?.groups;
                const selected=groupId === undefined ? groups : groups?.filter(group=>group.groupId===groupId);
                if (groupId !== undefined && selected?.length) {
                    need(!found && expected.enabled && expected.running,'REBUILD_PATH_CONTROLLER_UNAVAILABLE');
                    found=true;
                }
                if(expected.running && selected?.length)
                    await measure('native-readiness',nodeId,()=>readyController(client,{groups:selected}));
            }
            need(groupId === undefined || found,'REBUILD_PATH_CONTROLLER_UNAVAILABLE');
            await inspect();
        },
        async rollback(){
            for(const {entry,receipt} of completed.reverse()) entry.expected=await entry.client.rollback(receipt);
        },
    };
}

// On remove apply the controller plan before removing the portal profile.
// Restore prior profiles before the inverse restarts a prior controller.
async function prepareRelayReserveControllers({prior,desired,nodeId,scope,transports,verify}) {
    const {anchorLinkId,reserveIngressLinkId,direction}=scope??{};
    const groupId=anchorLinkId;
    need(scope?.kind==='relay-reserve'&&scope.role==='portal'&&['add','remove'].includes(direction)&&
        [groupId,reserveIngressLinkId,nodeId].every(value=>typeof value==='string'&&/^[a-f0-9]{24}(?![\s\S])/.test(value))&&
        groupId.slice(-8)!==reserveIngressLinkId.slice(-8));
    const [without,withReserve]=direction==='add'?[prior,desired]:[desired,prior];
    const detached=without.get(nodeId)??null, attached=withReserve.get(nodeId);
    const groups=attached?.groups;
    const matches=groups?.filter(group=>group.groupId===groupId)??[];
    need(matches.length===1);
    const [group]=matches;
    const [primary,reserve]=group.paths;
    need(group.balancerTag===`rebuild-path-group-${groupId}`&&group.paths.length===2&&
        primary.pathId==='primary'&&reserve.pathId==='reserve'&&primary.priority===0&&reserve.priority===1&&
        primary.family===reserve.family&&primary.tag===egressTag({mode:'reverse',id:groupId})&&
        reserve.tag===egressTag({mode:'reverse',id:reserveIngressLinkId}));
    const others=groups.filter(item=>item!==group);
    need(equal(detached,others.length?{...attached,groups:others}:null));
    for(const id of new Set([...prior.keys(),...desired.keys()]))
        if(id!==nodeId) need(equal(prior.get(id),desired.get(id)));
    // Other controller configs are outside this transition's transport roster.
    const controls=await prepareControllers({prior:new Map([[nodeId,prior.get(nodeId)??null]]),
        desired:new Map([[nodeId,desired.get(nodeId)??null]])},transports,verify);
    return {...controls,get changed(){return controls.changed;},
        readyPrior:()=>controls.ready(direction==='remove'?{groupId}:undefined),
        ready:()=>controls.ready(direction==='add'?{groupId}:undefined),
    };
}

module.exports={connectionPredecessor,pathPredecessor,prepareControllers,groupReceipt,needsCutover,preparePairControllers,
    pathMaintenanceAnchor,pathControllerReady,prepareRelayReserveControllers};
