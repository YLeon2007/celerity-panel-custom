'use strict';

const { measure } = require('./rebuildOperationTiming');

const {createHash, randomBytes} = require('node:crypto');
const {isDeepStrictEqual: equal} = require('node:util');
const {isIP} = require('node:net');
const {composeRebuildProfiles} = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {compileRebuildGraph} = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const {PIN_FIELD, matchesConfirmedRelayExitPins} = require('./rebuildExtraInboundExitStore');
const {appliedLink} = require('./rebuildAppliedLink');
const {unverified} = require('./rebuildReverseLinkHealth');
const {observeSelectedProfilePins} = require('./rebuildOrdinaryLifecycle');
const {linkSnapshotBytes} = require('./rebuildLinkSnapshot');
const {transactOnce} = require('./rebuildRelayInstallTransaction');
const {cutoverOwner} = require('./rebuildLocks');
const {mainCardIdentity, mainCardBinding} = require('./rebuildMainAuthority');
const {ordinaryScopedReasons: reason} = require('./rebuildOrdinaryScopedRefusals');
const {beginMainWrite,confirmMainWrite,readMainForDrift} = require('./mainDrift');

const digest = value => createHash('sha256').update(value).digest('hex');
const error = code => Object.assign(new Error(code), {code});
const need = (condition, code='REBUILD_PREVIEW_CHANGED') => { if (!condition) throw error(code); };
const slot = row => `${row.nodeId}:${row.profile}`;
const id = row => String(row._id);
const normalizedReceipt = receipt => ({...receipt,listener:String(receipt.listener)});
const unique = (rows, tag) => {
    const matches = rows.filter(row => row.tag === tag);
    need(matches.length === 1);
    return matches[0];
};

// The receipt has no address family. Rebuild the only possible predecessor
// with the same prepared keys and validate ALL observed images against it.
function predecessor({composition, anchor, preimages, candidates, links}) {
    const linkId = id(anchor), listener = String(anchor.portalNode), dialer = String(anchor.bridgeNode);
    const family = anchor.ipVersion;
    need([4,6].includes(family) && anchor.mode === 'reverse' && (anchor.tunnelTransport ?? 'tcp') === 'tcp');
    const graph = compileRebuildGraph({...composition, refuseAmbiguousDefault:true});
    const relay = graph.byNodeId.get(listener).node;
    need(relay.cascadeRole === 'relay' && graph.byNodeId.get(dialer).node.cascadeRole === 'bridge');
    need(isIP(relay.ip) === 4 && isIP(relay.ipv6) === 6);
    const paths = [];
    for (const [nodeId, entry] of graph.byNodeId) {
        need(matchesConfirmedRelayExitPins(graph,nodeId,entry.node[PIN_FIELD]));
        for (const [, {path}] of entry.extraInboundRelayExits ?? []) {
            if (path.some(edge=>edge.id === linkId)) paths.push(path);
        }
    }
    need(paths.length > 0 && paths.every(path=>path.at(-1).id === linkId));
    for (const link of links) {
        const receipt = link.rebuildApplied;
        need(link.active === true && !link.rebuildDelete && !link.lifecycle && link.tunnelTransport !== 'kcp' &&
            receipt && equal({...receipt,listener:String(receipt.listener)},
                {...appliedLink(link),listener:String(appliedLink(link).listener)}) &&
            equal(link.rebuildAppliedExit ?? null,link.rebuildExit ?? null) &&
            /^[0-9a-f]{32}$/.test(link.rebuildApplyEpoch));
    }
    const previous = family === 4 ? 6 : 4;
    const prior = composition.links.map(link => {
        if (id(link) !== linkId) return link;
        const copy = {...link, ipVersion:previous};
        if (Object.hasOwn(link,'_rebuildVless')) Object.defineProperty(copy,'_rebuildVless',{value:link._rebuildVless});
        return copy;
    });
    const old = composeRebuildProfiles({...composition, links:prior});
    const from = new Map(preimages.map(row=>[slot(row),row.config]));
    need(old.length === from.size && candidates.length === old.length && old.every(row=>equal(row.config,from.get(slot(row)))));
    const familyRestarts = [{nodeId:listener, profile:'main'}, {nodeId:dialer,profile:'bridge'}];
    const to = new Map(candidates.map(row=>[slot(row),row.config]));
    const suffix = linkId.slice(-8);
    const incoming = unique(old.find(row=>slot(row) === `${listener}:main`).config.inbounds,`rebuild-rp-conn-${suffix}`);
    const outgoing = unique(old.find(row=>slot(row) === `${dialer}:bridge`).config.outbounds,`rebuild-rp-dial-${suffix}`).settings;
    need(incoming.listen === (previous === 6 ? relay.ipv6 : '0.0.0.0') && incoming.port === anchor.tunnelPort &&
        outgoing.address === (previous === 6 ? relay.ipv6 : relay.ip) && outgoing.port === anchor.tunnelPort);
    incoming.listen = family === 6 ? relay.ipv6 : '0.0.0.0';
    outgoing.address = family === 6 ? relay.ipv6 : relay.ip;
    need(old.every(row=>equal(row.config,to.get(slot(row)))));
    const checks = new Map();
    for (const edge of paths.flat()) {
        if (edge.mode !== 'reverse') continue;
        const api = unique(to.get(`${edge.source}:main`).inbounds,'API_INBOUND');
        need(api.listen === '127.0.0.1' && Number.isInteger(api.port) && api.port > 0 && api.port <= 65535);
        const node = graph.byNodeId.get(edge.source).node, {link} = graph.byLinkId.get(edge.id);
        checks.set(edge.id,{nodeId:edge.source, profile:'main', port:link.tunnelPort, apiPort:api.port,
            tag:`rebuild-rp-egress-${edge.id.slice(-8)}`, address:link.ipVersion === 6 ? node.ipv6 : node.ip,
            previousAddress:edge.id === linkId ? (previous === 6 ? relay.ipv6 : relay.ip) : undefined});
    }
    need(checks.has(linkId));
    return {familyRestarts,checks:[...checks.values()],to,from,listener,linkId};
}

function planPinnedFamily(input) {
    const {connectionPredecessor,pathPredecessor} = require('./rebuildPathCutover');
    if (!input.controllerMaintenance && input.anchor.rebuildDesiredEdited === true) {
        try { return connectionPredecessor(input); }
        catch { /* The family and path transitions prove their own predecessors. */ }
    }
    return input.pathMode ? pathPredecessor(input) : predecessor(input);
}

async function inspectPinnedFamily(input) {
    const {composition, links, Node, Link, verify, verifyOwner, transports, retain, checkSnapshot, invalidate,
        coreIdentities, linkVersion, preview, recheckCores, controllerMaintenance} = input;
    let refusal = reason.PREDECESSOR;
    try {
        const {prepareControllers} = require('./rebuildPathCutover');
        const transition = planPinnedFamily(input);
        const {familyRestarts,to,from,listener,linkId,linkEdit} = transition;
        let {checks,path} = transition;
        need(input.canInspectPinnedScope?.({familyRestarts,checks,path,listener,linkEdit}) !== false);
        const short = input.shortScope;
        const profileKinds = ['main', 'bridge'];
        const changedSlots = short && new Set(short.changedProfiles.map(slot));
        const liveProfiles = nodeId => profileKinds.filter(profile => !short || changedSlots.has(slot({ nodeId, profile })));
        if (short) {
            const active = new Set(short.nodeIds);
            need(equal([...transports.keys()].sort(), short.nodeIds));
            need(changedSlots.size === familyRestarts.length && familyRestarts.every(step => changedSlots.has(slot(step))));
            checks = checks.filter(check => active.has(check.nodeId));
            if (path) {
                for (const nodeId of new Set([...path.prior.keys(),...path.desired.keys()])) {
                    if (!active.has(nodeId)) need(equal(path.prior.get(nodeId), path.desired.get(nodeId)));
                }
                const filter = rows => new Map([...rows].filter(([nodeId]) => active.has(nodeId)));
                path = {...path,prior:filter(path.prior),desired:filter(path.desired)};
                if (!path.prior.size && !path.desired.size) path = undefined;
            }
        }
        const settledPath = path && equal(path.receipt, path.applied) && familyRestarts.length === 0;
        if (controllerMaintenance) need(settledPath);
        // An unchanged link can also repair or update its installed controller.
        const controllerOnly = controllerMaintenance || (settledPath && !input.anchor.rebuildDesiredEdited);
        refusal = reason.RELAY_PEERS;
        need(preview || cutoverOwner(retain)?.nonStale === true);
        for (const card of composition.nodes) {
            const identity = mainCardIdentity(card);
            need(identity.machineId && identity.sshHostKeySha256);
        }
        for (const {nodeId} of familyRestarts) need(typeof transports.get(nodeId).replaceFamilyProfile === 'function');
        refusal = reason.BUSINESS_READINESS;
        const badges = async session => {
            const query = Link.find({_id:{$in:links.map(row=>row._id)}}).select('_id status +rebuildDesiredEdited').read('primary');
            const rows = await (session ? query.session(session) : query.readConcern('majority')).lean();
            const expected = new Set(links.map(id));
            need(rows.length === expected.size && rows.every(row=>expected.delete(id(row)) &&
                (!controllerOnly && id(row)===linkId && row.rebuildDesiredEdited===true ||
                    (id(row)!==linkId || path && equal(path.receipt,path.applied)) &&
                    !row.rebuildDesiredEdited && ['online','offline','deployed'].includes(row.status))));
        };
        await verify();
        await badges();
        const expected = new Map();
        const images = new Map();
        refusal = reason.PROFILE_PREIMAGE;
        for (const card of composition.nodes) {
            const nodeId = id(card), transport = transports.get(nodeId);
            const live = liveProfiles(nodeId);
            const pins = live.length ? await observeSelectedProfilePins(transport, live) : [];
            for (const profile of profileKinds) {
                const key = `${nodeId}:${profile}`;
                const index = live.indexOf(profile);
                if (index === -1) {
                    expected.set(key, [input.shortScope?.retainedRawProfiles?.[key] ?? digest(JSON.stringify(from.get(key))), null]);
                    continue;
                }
                const [sha,gen] = pins[index];
                const read = () => transport.readOrdinaryScopedProfile(profile,sha);
                const bytes = await (profile === 'main' ? readMainForDrift(nodeId,read) : read());
                need(Buffer.isBuffer(bytes) && digest(bytes) === sha && equal(JSON.parse(bytes),from.get(key)));
                if (profile === 'main' && (nodeId === listener || linkEdit)) need(links.filter(row=>String(row.portalNode) === nodeId)
                    .every(row=>row.rebuildAppliedMainSha256 === sha));
                expected.set(key,[sha,gen.join(':')]);
                if (familyRestarts.some(step=>slot(step) === key)) images.set(key,{before:bytes,after:Buffer.from(JSON.stringify(to.get(key)))});
            }
        }
        const observe = async (nodeId,changed) => {
            const live = liveProfiles(nodeId);
            const pins = await observeSelectedProfilePins(transports.get(nodeId), live);
            for (const [index,profile] of live.entries()) {
                const key = `${nodeId}:${profile}`, [sha,generation] = pins[index];
                const pair = [sha,generation.join(':')];
                if (key === changed?.key) {
                    need(sha === changed.sha && pair[1] !== expected.get(key)[1]);
                    expected.set(key,pair);
                } else need(equal(pair,expected.get(key)));
            }
        };
        const estate = async () => {
            await verify();
            for (const nodeId of transports.keys()) await observe(nodeId);
            await verifyOwner();
        };
        const ready = async previous => {
            for (const check of checks) {
                if (previous ? check.beforeDual : check.afterDual) continue;
                const transport = transports.get(check.nodeId);
                need(await measure('native-readiness',check.nodeId,
                    ()=>transport.checkFamilyReadiness({...check,
                        address:previous ? check.previousAddress ?? check.address : check.address,
                        port:previous ? check.previousPort ?? check.port : check.port}),
                    {success:value=>value===true}) === true,
                    'REBUILD_READBACK_MISMATCH');
            }
        };
        refusal = reason.PROFILE_GENERATION;
        await estate();
        refusal = reason.WINDOW_READINESS;
        for (const step of familyRestarts) {
            const key = slot(step);
            const inspection = await transports.get(step.nodeId).inspectFamilyProfile({profile:step.profile,
                before:images.get(key).before,generation:expected.get(key)[1]});
            need(inspection === true);
        }
        const controllers=path && await prepareControllers(path,transports,verifyOwner,linkEdit ? undefined : listener);
        refusal = reason.PATH_READINESS;
        await ready(true);
        if (linkEdit && path?.receipt) await controllers.ready({groupId:linkId});
        const binding = digest(linkSnapshotBytes({kind:linkEdit?'reverse-link-edit-v1':path?'path-group-v1':'reverse-family-v1', linkId, linkVersion, familyRestarts,
            ...(controllerOnly && { controllerOnly: true }),
            ...(controllers&&{controllers:controllers.binding}),
            roster:composition.nodes.map(card=>[id(card),mainCardBinding(card)]).sort(), cores:[...coreIdentities].sort(),
            pins:[...expected].sort(),targets:[...images].map(([key,image])=>[key,digest(image.after)]).sort()}));
        return {binding, familyRestarts, ...(controllers&&{pathControllers:controllers.summary}), steps:familyRestarts.filter(step=>step.profile === 'main'), async activate() {
            need(!preview && cutoverOwner(retain)?.nonStale === true,'REBUILD_LOCK_LOST');
            const done = [];
            let uncertain = false, committing = false;
            const epoch = randomBytes(16).toString('hex');
            const markOnce = steps => {
                const ids = steps.filter(step => step.profile === 'main').map(step => step.nodeId);
                let mark;
                // Fence the complete MAIN batch before the first replacement,
                // even when that step itself writes only BRIDGE.
                return () => mark ??= beginMainWrite(ids, {source:'direct',operationId:epoch});
            };
            const markForward = markOnce(familyRestarts);
            const replace = async (step, mark, inverse=false) => {
                const key = slot(step), transport = transports.get(step.nodeId);
                const image = images.get(key), [before,after] = inverse ? [image.after,image.before] : [image.before,image.after];
                await verify();
                await observe(step.nodeId);
                const generation = expected.get(key)[1];
                const ticket = await mark();
                let dispatched = false, failure;
                try {
                    need(await transport.replaceFamilyProfile({profile:step.profile,before,after,generation,verify:verifyOwner,
                        ...(linkEdit ? {linkEditId:linkId} : path && {pathLinkId:linkId}),
                        onDispatch(){ dispatched=true; }}) === true && dispatched);
                } catch (e) {
                    if (e.remoteOutcomeUncertain || dispatched && !e.remoteProfilePublished && e.code !== 'REBUILD_FAMILY_PROFILE_REFUSED') uncertain = true;
                    if (!e.remoteProfilePublished || uncertain) throw e;
                    failure = e;
                }
                uncertain = true;
                await observe(step.nodeId,{key,sha:digest(after)});
                uncertain = false;
                if (!inverse) done.push(step);
                if (failure) throw failure;
                if (ticket && step.profile === 'main') await confirmMainWrite(ticket,step.nodeId,after,'readback');
            };
            const changedSources=new Set(familyRestarts.filter(step=>step.profile==='main').map(step=>step.nodeId));
            if (!linkEdit) changedSources.add(listener);
            const affected = links.filter(row=>id(row) === linkId || changedSources.has(String(row.portalNode)));
            const mainDigest=link=>expected.get(`${link.portalNode}:main`)[0];
            const settledLink = appliedLink(input.anchor);
            try {
                await estate();
                await recheckCores();
                await badges();
                await controllers?.inspect();
                if (linkEdit && path?.receipt) await controllers.ready({groupId:linkId});
                for (const step of familyRestarts) await replace(step,markForward);
                await estate();
                await controllers?.apply();
                await controllers?.ready(linkEdit && path?.receipt ? {groupId:linkId} : undefined);
                await ready(false);
                await estate();
                if(controllerOnly){
                    await badges();
                    return {status:'applied'};
                }
                await transactOnce(Link,Node,async session=>{
                    await checkSnapshot(session);
                    await verify({session});
                    await badges(session);
                    for (const link of affected) {
                        const mainSha=mainDigest(link);
                        const update = id(link) === linkId ? {$set:{...unverified,rebuildApplyEpoch:epoch,rebuildApplied:settledLink,
                            ...(path?.receipt && {rebuildAppliedPathGroup:path.receipt}),
                            rebuildAppliedMainSha256:mainSha},$unset:{rebuildDesiredEdited:'',rebuildReverseObservation:'',
                                ...(path&&!path.receipt&&{rebuildAppliedPathGroup:''})}}
                            : {$set:{rebuildAppliedMainSha256:mainSha}};
                        const result = await Link.collection.updateOne({_id:link._id,active:true,rebuildApplyEpoch:link.rebuildApplyEpoch,
                            rebuildAppliedMainSha256:link.rebuildAppliedMainSha256},update,{session});
                        need(result.acknowledged === true && result.matchedCount === 1,'REBUILD_LINK_CHANGED');
                    }
                    await input.stageSnapshot?.(session, [...expected].map(([key,[sha256]]) => {
                        const [nodeId,profile] = key.split(':');
                        return {nodeId,profile,sha256};
                    }));
                    await verifyOwner();
                },()=>{committing=true;});
                await verifyOwner();
                const saved = await Link.find({_id:{$in:affected.map(row=>row._id)}})
                    .select('+rebuildApplied +rebuildAppliedMainSha256 +rebuildApplyEpoch +rebuildDesiredEdited +rebuildAppliedPathGroup').read('primary').readConcern('majority').lean();
                need(saved.length === affected.length && saved.every(row=>row.rebuildAppliedMainSha256 === mainDigest(row)) &&
                    saved.some(row=>id(row) === linkId && row.rebuildApplyEpoch === epoch && !row.rebuildDesiredEdited &&
                        row.rebuildApplied && equal(normalizedReceipt(row.rebuildApplied),normalizedReceipt(settledLink)) &&
                        (!path||equal(row.rebuildAppliedPathGroup,path.receipt))));
                await invalidate();
                return {status:'applied'};
            } catch (cause) {
                uncertain ||= cause?.remoteOutcomeUncertain===true;
                const changed=done.length>0||controllers?.changed;
                if (!uncertain && !committing && changed) {
                    try {
                        const markInverse = markOnce(done);
                        for (const step of done.reverse()) await replace(step,markInverse,true);
                        await controllers?.rollback();
                        await controllers?.ready(linkEdit && path?.receipt ? {groupId:linkId} : undefined);
                        await ready(true);
                        await estate();
                    } catch { uncertain=true; }
                }
                if (uncertain || committing) {
                    retain();
                    throw Object.assign(error('REBUILD_ORDINARY_SCOPED_OUTCOME_UNKNOWN'),{remoteOutcomeUncertain:true,retryAllowed:false});
                }
                if (changed) return {status:'rolled-back',allowed:false,retryAllowed:false};
                throw cause;
            }
        }};
    } catch { return refusal; }
}

module.exports = {inspectPinnedFamily,planPinnedFamily};
