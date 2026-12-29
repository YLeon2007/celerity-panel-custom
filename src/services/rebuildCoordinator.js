'use strict';
const { isDeepStrictEqual: equal } = require('node:util');
const {createHmac,randomBytes,timingSafeEqual}=require('node:crypto');
const {beginMainWrite,confirmMainWrite}=require('./mainDrift');
const {linkSnapshotBytes}=require('./rebuildLinkSnapshot');
const {isIpv6Link}=require('../utils/cascadeTransport');
const {publishObservers,projectObservation,targetDigest}=require('./rebuildOrdinaryApplyObservation');
const {addExitImpacts,hasObservedScopedTransit,extraInboundExitDiff}=require('./rebuildPreviewExitImpact');
const {removalPreviewGraph,plannedPreviewGraph}=require('./rebuildRemovalPreviewGraph');
const {hasReverseObservationEmail}=require('./rebuildReverseIdentity');
const {refuseStaleKcpPreview}=require('./rebuildKcpAdmission');
const {hasAccountProfile,planAccountApply}=require('./rebuildAccountApply');
const {summarize,matchesMembership,proveManagedMembership,admitLifecycle}=require('./rebuildClientChanges');
const {isExtraInboundExitRefusal,plainName}=require('./rebuildExit');
const {defaultExitError,isDefaultExitRefusal}=require('../modules/relay-l2tp/domain/rebuildDefaultExit');
const {REBUILD_POLICY_RULE_PREFIX,ingressTag,egressTag}=require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const {ordinaryScopedReasons:scopedReason,isOrdinaryScopedRefusal,portalIdentityRequired,peerIdentityRequired,
    projectNativeTransitRefusal}=require('./rebuildOrdinaryScopedRefusals');
// The preview fingerprint is opaque and expires when the panel restarts.
const previewKey=randomBytes(32);
// Only a real unset-membership Preview selects the non-stale Apply owner.
// This discriminator is not consent: the locked coordinator still compares
// the complete, independently rebuilt Preview and patch token.
const membershipConsentTag=(nodeId,previewId,tail)=>createHmac('sha256',previewKey)
    .update(`rebuild-ordinary-membership-lock-v1\0${nodeId}:${previewId}:${tail}`).digest('hex').slice(0,32);
function isOrdinaryMembershipConsent({nodeId,expectedPreview,acceptClientChanges}) {
    if(typeof nodeId!=='string'||!/^[a-f0-9]{24}(?![\s\S])/.test(nodeId)||
        typeof expectedPreview!=='string'||!/^[a-f0-9]{128}(?![\s\S])/.test(expectedPreview)||
        typeof acceptClientChanges!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(acceptClientChanges))return false;
    const tag=membershipConsentTag(nodeId,expectedPreview,acceptClientChanges.slice(32));
    return timingSafeEqual(Buffer.from(tag,'hex'),Buffer.from(acceptClientChanges.slice(0,32),'hex'));
}
// The authenticated part of the existing Preview ID selects acquisition.
// Confirmation still recomputes the entire token under the original owner.
const ordinaryScopedTag=(selector,linkVersion,tail,naming)=>createHmac('sha256',previewKey)
    .update(JSON.stringify([naming?'ordinary-scoped-naming-lock-v1':'ordinary-scoped-lock-v1',selector,linkVersion,tail])).digest('hex').slice(0,32);
const ordinaryScopedSelector=req=>req.nodeSelection===true?['node',req.nodeId]:['link',req.linkId];
function isOrdinaryScopedPreview(req,naming=false) {
    const selector=ordinaryScopedSelector(req), token=req.expectedPreview;
    if(!/^[a-f0-9]{24}(?![\s\S])/.test(selector[1]??'')||typeof token!=='string'||
        !/^[a-f0-9]{128}(?![\s\S])/.test(token))return false;
    if(naming&&selector[0]!=='node')return false;
    const tag=ordinaryScopedTag(selector,token.slice(0,64),token.slice(96),naming);
    return timingSafeEqual(Buffer.from(tag,'hex'),Buffer.from(token.slice(64,96),'hex'));
}
const publicationTag=(linkId,linkVersion,tail)=>createHmac('sha256',previewKey)
    .update(JSON.stringify(['cascade-publication-lock-v1',linkId,linkVersion,tail])).digest('hex').slice(0,32);
// This only selects the non-stale owner. Apply must still rederive both tokens.
function isCascadePublicationPreview({linkId,expectedPreview:token,nodeId,nodeSelection,remove}) {
    if(nodeId!==undefined||nodeSelection===true||remove||typeof linkId!=='string'||
        !/^[a-f0-9]{24}(?![\s\S])/.test(linkId)||typeof token!=='string'||!/^[a-f0-9]{128}(?![\s\S])/.test(token))return false;
    const tag=publicationTag(linkId,token.slice(0,64),token.slice(96));
    return timingSafeEqual(Buffer.from(tag,'hex'),Buffer.from(token.slice(64,96),'hex'));
}
const fail = code => Object.assign(new Error(code), {code});
const liveScopedTransitionUnavailable = 'live-scoped-transition-unavailable';
const guardedTransitRefusal = 'guarded-preflight';
// Only coordinator-generated refusal reports are safe to send over HTTP.
const publicPreviews = new WeakMap();
function previewRefusal(code, preview) {
    const error = Object.assign(fail(code), { preview });
    publicPreviews.set(error, preview);
    return error;
}
const previewForError = error => publicPreviews.get(error);
const incidentLinkHints = new WeakMap();
const incidentLinkHintForError = error => incidentLinkHints.get(error);
const exactScopedPreviews = new WeakSet();
const exactScopedPreview = report => exactScopedPreviews.has(report);
// The same error codes can also escape after publishing or settling DELETE.
// Only these coordinator branches can attest the phase for this exact input.
const deleteRefusals = new WeakMap();
const deleteRefusedBeforeDispatch = (error, request) => !!request && deleteRefusals.get(error) === request;
const exactRemovalRequest = req => req.remove === true && typeof req.preview === 'boolean' &&
    req.nodeId === undefined && req.nodeSelection !== true && typeof req.linkId === 'string' &&
    /^[a-f0-9]{24}(?![\s\S])/.test(req.linkId);
const defaultExitRefusals = new WeakMap();
const defaultExitRefusedBeforeDispatch = (error, request) => !!request && defaultExitRefusals.get(error) === request;
function sharedDefaultLost(before, after, removedExitTags) {
    const shared = config => (config?.routing?.rules ?? []).find(rule => rule.ruleTag === `${REBUILD_POLICY_RULE_PREFIX}default`);
    const previous = shared(before), next = shared(after);
    if (next?.outboundTag !== 'block' || !previous?.inboundTag?.some(tag => next.inboundTag?.includes(tag))) return false;
    const tag = previous.outboundTag;
    // Checked Remove already previews this explicit withdrawal. A remaining
    // geo-only route is valid once the operator removes the old default.
    if (removedExitTags?.has(tag)) return false;
    if (/^fwd-[a-f0-9]{8}$/.test(tag)) {
        return before.outbounds?.some(out => out.tag === tag && ['vless','vmess'].includes(out.protocol));
    }
    const reverse = /^rebuild-rp-egress-([a-f0-9]{8})$/.exec(tag);
    return reverse && before.inbounds?.some(inbound => inbound.tag === `rebuild-rp-conn-${reverse[1]}` &&
        inbound.protocol === 'vless' && inbound.settings?.clients?.some(client => client.reverse?.tag === tag));
}
const id = obj => String(obj?._id ?? obj);
const ends = row => [id(row.portalNode), id(row.bridgeNode)];
const incidentTo = (row, nodeId) => [...ends(row), ...[row.source,row.target,row.rebuildApplied?.listener]
    .filter(value=>value!=null).map(id)].includes(nodeId);
function uniqueIncidentLink(rows, nodeId) {
    const incident = rows.filter(row => incidentTo(row, nodeId));
    if (incident.length !== 1) return;
    const [link] = incident, [source, target] = ends(link);
    if (link.active !== true || link.rebuildDelete || link.lifecycle || source === target ||
        ![source, target].includes(nodeId) || ![id(link), source, target].every(value => /^[a-f0-9]{24}$/.test(value))) return;
    return link;
}
const mentionsRelay = (row, nodeId) => incidentTo(row,nodeId) || [row.rebuildRelayReserve?.nodeId,
    row.rebuildAppliedRelayReserve?.nodeId,row.rebuildExit?.nodeId,row.rebuildAppliedExit?.nodeId].some(value=>value!=null&&id(value)===nodeId);
const idleBridge = {log:{loglevel:'warning',access:'none'},inbounds:[],outbounds:[{tag:'block',protocol:'blackhole'}],
    routing:{domainStrategy:'IPIfNonMatch',rules:[]}};
const unappliedDraft = row => row.rebuildApplied===null && !row.lifecycle && !row.rebuildDelete &&
    !row.rebuildApplyEpoch && !row.rebuildAppliedMainSha256 && !row.rebuildKcpApplied && !row.rebuildAppliedExit;
const knownEdgePredecessor = row => {
    const applied=row.rebuildApplied;
    return !!applied&&row.rebuildDesiredEdited!==true&&['forward','reverse'].includes(applied.mode)&&
        applied.mode===(row.mode??'reverse')&&id(applied.listener)===ends(row)[applied.mode==='forward'?1:0]&&
        ['vless','vmess'].includes(applied.protocol)&&Number.isInteger(applied.port)&&applied.port>=1&&applied.port<=65535&&
        typeof applied.uuid==='string'&&/^\S+$/.test(applied.uuid);
};
function proveOrdinaryAdditions(desired,preimages,candidates){
    const tunnel=item=>['vless','vmess'].includes(item?.protocol);
    if(preimages.length>256||desired.length>256)return;
    const rows=desired.map(row=>({row,id:id(row),mode:row.mode??'reverse',fresh:unappliedDraft(row)}));
    if(!rows.some(edge=>edge.fresh))return;
    const after=new Map(candidates.map(p=>[`${p.nodeId}:${p.profile}`,p.config]));
    const newWires=new Set(), allTags=new Set(), added=[];
    for(const edge of rows){
        const {row,mode,fresh}=edge, [source,target]=ends(row);
        if(!/^[a-f0-9]{24}$/.test(edge.id)||!['forward','reverse'].includes(mode)||
            (fresh?row.rebuildDesiredEdited===true:!knownEdgePredecessor(row)))return;
        const reverse=mode==='reverse', suffix=edge.id.slice(-8);
        // Match the actual compiled listener and dialer, not the draft alone.
        const specs=[[reverse?source:target,'inbounds',reverse?`rebuild-rp-conn-${suffix}`:ingressTag(edge)],
            [reverse?target:source,'outbounds',reverse?`rebuild-rp-dial-${suffix}`:egressTag(edge)]];
        for(const [nodeId,section,tag] of specs){
            if(allTags.has(tag))return;
            allTags.add(tag);
            const wire=['main','bridge'].flatMap(profile=>after.get(`${nodeId}:${profile}`)?.[section]??[])
                .filter(item=>item?.tag===tag);
            if(wire.length!==1||!tunnel(wire[0]))return;
            if(fresh)newWires.add(wire[0]);
        }
        if(fresh)added.push(edge.id);
    }
    // Ordinary publication can leave one or both installed profiles ahead of
    // the store. Prove an additions-only transport delta in the very preimages
    // used by Preview; any existing half, retag or legacy migration stays text.
    for(const {nodeId,profile,config} of preimages){
        const next=after.get(`${nodeId}:${profile}`);
        if(!next||config!==null&&(!config||!Array.isArray(config.inbounds)||!Array.isArray(config.outbounds))||
            !equal(config?.reverse,next.reverse))return;
        for(const key of ['inbounds','outbounds']){
            if(!Array.isArray(next[key]))return;
            const before=(config?.[key]??[]).filter(tunnel);
            const kept=next[key].filter(item=>tunnel(item)&&!newWires.has(item));
            if(!equal(before,kept))return;
        }
    }
    return added;
}
function pathGroupReferencesDraft(group, nodeIds, linkId) {
    if (!group) return false;
    return nodeIds.includes(id(group.sourceNodeId)) || nodeIds.includes(id(group.gatewayNodeId)) ||
        id(group.groupId) === linkId || (Array.isArray(group.paths) && group.paths.some(path =>
            Array.isArray(path?.hops) && path.hops.some(hop => id(hop?.linkId) === linkId)));
}
function installDraftLink(rows, nodeId) {
    const link = uniqueIncidentLink(rows, nodeId);
    if (!link || link.status !== 'pending' || link.tunnelTransport !== 'tcp' || !unappliedDraft(link) ||
        link.rebuildAppliedPathGroup != null || link.rebuildRelayPrimaryProbe != null || link.rebuildExit != null ||
        id(link.portalNode) !== nodeId ||
        (link.source != null && id(link.source) !== nodeId) ||
        (link.target != null && id(link.target) !== id(link.bridgeNode))) return;
    const target = id(link.bridgeNode), linkId = id(link), nodeIds = [nodeId, target];
    if (componentFor(rows, [nodeId]).length !== 2 || rows.some(row => row !== link && (
        incidentTo(row, target) || id(row.rebuildRelayPrimaryProbe) === linkId ||
        // Stored selectors and receipts can refer outside the row's own endpoints.
        nodeIds.includes(id(row.rebuildExit?.nodeId)) || nodeIds.includes(id(row.rebuildAppliedExit?.nodeId)) ||
        [row.pathGroup, row.rebuildAppliedPathGroup].some(group => pathGroupReferencesDraft(group, nodeIds, linkId))))) return;
    return link;
}
function installDraftEndpoints(link, nodes) {
    return nodes.length === 2 && ['portalNode', 'bridgeNode'].every((key, index) => nodes.some(node =>
        id(node) === id(link[key]) && node.type === 'xray' && node.active === true && !node.useCustomConfig &&
        node.cascadeRole === (index ? 'bridge' : 'relay')));
}
function fingerprintLinks(links) {
    const digest=createHmac('sha256',previewKey).update('rebuild-link-rows\0');
    for(const row of [...links].sort((a,b)=>id(a).localeCompare(id(b)))) {
        const bytes=linkSnapshotBytes(row);
        digest.update(String(bytes.length)).update(':').update(bytes);
    }
    return digest.digest('hex');
}
const reservePreviewTag = (linkId, tail) => createHmac('sha256', previewKey)
    .update(`relay-reserve-preview-v1\0${linkId}:${tail}`).digest('hex');
const portalRestartToken = (previewId, { nodeId, version }) => createHmac('sha256', previewKey)
    .update(JSON.stringify(['relay-reserve-portal-restart-v1', previewId, nodeId, version])).digest('hex');
const reserveRestartToken = (previewId, nodes) => createHmac('sha256', previewKey)
    .update(linkSnapshotBytes(['simple-fork-restart-v1', previewId, nodes])).digest('hex');
function isRelayReservePreview(req) {
    const token = req.expectedPreview;
    return typeof token === 'string' && /^[a-f0-9]{128}(?![\s\S])/.test(token) && typeof req.linkId === 'string' &&
        token.slice(0, 64) === reservePreviewTag(req.linkId, token.slice(64));
}

async function reserveSelection(d, req, inventory, explicitAnchor, verify, retire, originalInventory) {
    const knownPreview = isRelayReservePreview(req);
    const seeds = explicitAnchor ? ends(explicitAnchor) : req.nodeId ? [req.nodeId] : [];
    const ids = componentFor(inventory, seeds);
    const scope = new Set(ids);
    const rows = inventory.filter(row => ends(row).some(nodeId => scope.has(nodeId)));
    const expectedAdd = req.reserveAddExpected;
    if (expectedAdd !== undefined && (req.preview !== true || !explicitAnchor?.rebuildRelayReserve ||
        explicitAnchor.rebuildAppliedRelayReserve != null || id(explicitAnchor.rebuildRelayReserve.nodeId) !== expectedAdd)) {
        throw fail('REBUILD_PREVIEW_CHANGED');
    }
    if (!knownPreview && !rows.some(row => row.rebuildRelayReserve != null || row.rebuildAppliedRelayReserve != null ||
        Object.hasOwn(row, 'rebuildRelayReserveFor'))) return;
    const unproved = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
    if (!d.relayReserve || retire || req.nodeId !== undefined || req.nodeSelection !== undefined ||
        req.remove !== undefined && req.remove !== false || typeof req.preview !== 'boolean' ||
        Reflect.ownKeys(req).some(key => !['linkId', 'preview', 'remove', 'expectedPreview', 'acceptPortalRestart', 'progress', 'reserveProposal', 'reserveAddExpected'].includes(key)) ||
        req.preview === true && (req.expectedPreview !== undefined || Object.hasOwn(req, 'acceptPortalRestart')) || !explicitAnchor ||
        (explicitAnchor.rebuildRelayReserve == null) === (explicitAnchor.rebuildAppliedRelayReserve == null)) {
        throw fail(knownPreview ? 'REBUILD_PREVIEW_CHANGED' : unproved);
    }
    if (!req.preview && !knownPreview) throw fail('REBUILD_PREVIEW_REQUIRED');
    return d.withNodes(ids, async () => {
        const lane = await d.relayReserve({ rows, ids, req, verify, originalInventory });
        if (originalInventory) {
            req.progress?.advance?.('finish');
            return { allowed: true, reserveNodeId: req.reserveProposal };
        }
        const tail = createHmac('sha256', previewKey).update(linkSnapshotBytes({ linkId: req.linkId, binding: lane.binding })).digest('hex');
        const previewId = reservePreviewTag(req.linkId, tail) + tail;
        const result = { allowed: true, nodes: lane.nodes, previewId,
            ...(lane.reserveDnsStrategy && { reserveDnsStrategy: lane.reserveDnsStrategy }) };
        const consentToken = lane.reserveRestart ? reserveRestartToken(previewId, lane.reserveRestart.nodes) :
            lane.portalRestart && portalRestartToken(previewId, lane.portalRestart);
        if (req.preview) {
            req.progress?.advance?.('finish');
            return { ...result, ...(expectedAdd && { reserveAddNodeId: expectedAdd }),
                ...(lane.previewGraph && { previewGraph: lane.previewGraph }),
                ...(lane.reserveRestart ? { reserveRestart: { ...lane.reserveRestart, consentToken } } :
                consentToken && { portalRestart: { ...lane.portalRestart, consentToken } }) };
        }
        if (previewId !== req.expectedPreview) throw previewRefusal('REBUILD_PREVIEW_CHANGED', { ...result, allowed: false });
        if (consentToken && req.acceptPortalRestart !== consentToken) {
            throw fail('REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED');
        }
        if (!consentToken && Object.hasOwn(req, 'acceptPortalRestart')) throw fail('REBUILD_INVALID_REQUEST');
        const outcome = await lane.activate();
        return outcome.status === 'applied' ? result : { ...result, ...outcome };
    });
}

function componentFor(links, seeds) {
    const seen = new Set(seeds.map(id)), todo = [...seen], adjacent = new Map();
    for (const row of links) {
        if (row.active === false && !row.rebuildDelete) continue;
        const [a,b] = ends(row);
        for (const [x,y] of [[a,b],[b,a]]) { if (!adjacent.has(x)) adjacent.set(x, []); adjacent.get(x).push(y); }
    }
    for (let i=0;i<todo.length;i++) for (const next of adjacent.get(todo[i]) || []) {
        if (!seen.has(next)) { seen.add(next); todo.push(next); }
    }
    return [...seen].sort();
}
const tunnelIdentity = value => typeof value === 'string' && value
    ? (/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(value) ? value.toLowerCase() : value) : null;
const tunnelIdentities = row => [row.tunnelUuid, row.rebuildApplied?.uuid].map(tunnelIdentity).filter(Boolean);

// Retirement is rooted in the old graph, not the resulting components. An
// inactive row can still own runtime artifacts; only an explicitly unapplied
// inactive non-incident draft can be left out of that closure.
function retirementScope(inventory, target) {
    const adjacent = new Map();
    for (const row of inventory) {
        const refs = new Set([...ends(row), ...[row.source, row.target, row.rebuildApplied?.listener]
            .filter(ref => ref != null).map(id)]);
        if (!refs.has(target) && row.active === false && !row.rebuildDelete && !row.lifecycle && row.rebuildApplied === null) continue;
        for (const ref of refs) {
            if (!adjacent.has(ref)) adjacent.set(ref, []);
            adjacent.get(ref).push([row, refs]);
        }
    }
    const nodes = new Set([target]), scoped = new Set();
    for (const node of nodes) for (const [row, refs] of adjacent.get(node) || []) {
        if (scoped.has(row)) continue;
        scoped.add(row);
        for (const ref of refs) nodes.add(ref);
    }
    const links = [...scoped];
    const incident = links.filter(row => ends(row).includes(target));
    // Removing an edge is not revocation if another edge retains its identity.
    // Include the last applied UUID (which can differ from the draft), and
    // inventory outside this component: retirement will not rewrite those hosts.
    const dropping = new Set(incident);
    const retiringIdentities = new Set(incident.flatMap(tunnelIdentities));
    if (retiringIdentities.size && inventory.some(row => !dropping.has(row)
        && tunnelIdentities(row).some(value => retiringIdentities.has(value)))) {
        throw fail('REBUILD_RETIRE_TUNNEL_CREDENTIAL_CONFLICT');
    }
    return { nodes: [...nodes].sort(), links, incident };
}
function checkRetirementLinks(links) {
    const seen = new Set();
    for (const row of links) {
        const [source, target] = ends(row);
        if (![id(row), source, target].every(v => /^[a-f0-9]{24}$/.test(v)) || seen.has(id(row)) || source === target
            || (row.source != null && id(row.source) !== source) || (row.target != null && id(row.target) !== target)
            || (Object.hasOwn(row, 'active') && typeof row.active !== 'boolean')) throw fail('REBUILD_INVALID_LINK');
        seen.add(id(row));
        // The receipt only names the old listener. If an endpoint moved, the
        // old dialer cannot be reconstructed from this row; refuse, not prune.
        const applied = row.rebuildApplied;
        if (applied != null && (typeof applied!=='object' || Object.keys(applied).length!==5
            || !['forward','reverse'].includes(applied.mode) || !['vless','vmess'].includes(applied.protocol)
            || (applied.mode==='reverse' && applied.protocol!=='vless')
            || id(applied.listener)!==(applied.mode==='reverse'?source:target)
            || !Number.isInteger(applied.port) || applied.port<1 || applied.port>65535
            || typeof applied.uuid!=='string' || !/^\S+$/.test(applied.uuid))) throw fail('REBUILD_L2TP_APPLIED_LINK_UNPROVED');
    }
}
// Only managed transport/control interfaces may disappear without a client diff.
// A named subscriber on a purported tunnel makes it a client for this check.
function protectedInterfaces(config, reserveAnchor, admittedProbes) {
    if (!Array.isArray(config?.inbounds)) throw fail('REBUILD_BASELINE_INVALID');
    const projected = config.inbounds.filter(i => {
        if (!i || typeof i !== 'object') throw fail('REBUILD_BASELINE_INVALID');
        if (admittedProbes?.some(probe => equal(i, probe))) return false;
        if (['dokodemo-door','socks'].includes(i.protocol) && (i.tag==='API_INBOUND'|| /^(?:cascade-|relay-l2tp-|rebuild-relay-ingress$)/.test(i.tag))) return false;
        if (/^rebuild-path-probe-[a-f0-9]{24}-v[46]$/.test(i.tag) && i.listen==='127.0.0.1' &&
            i.protocol==='dokodemo-door' && equal(i.settings,{address:'192.0.2.60',port:25400,network:'tcp'})) return false;
        const detachedAddress = i.settings?.address;
        if (Number.isInteger(i.port) && i.port >= 20000 && i.port < 26000 &&
            /^rebuild-path-probe-[a-f0-9]{24}-primary$/.test(i.tag) &&
            typeof detachedAddress === 'string' && /^health-[a-f0-9]{48}\.invalid$/.test(detachedAddress) &&
            equal(i, { tag:i.tag, port:i.port, listen:'127.0.0.1', protocol:'dokodemo-door',
                settings:{address:detachedAddress,port:25400,network:'tcp'} })) return false;
        if (reserveAnchor && Number.isInteger(i.port) && i.port >= 20000 && i.port < 26000 &&
            (i.tag === `rebuild-path-probe-${reserveAnchor}-primary` ||
            i.tag === `rebuild-path-probe-${reserveAnchor}-reserve`) &&
            equal(i, { tag:i.tag, port:i.port, listen:'127.0.0.1', protocol:'dokodemo-door',
                settings:{address:'192.0.2.60',port:25400,network:'tcp'} })) return false;
        const native=/^(v6-)?rebuild-rp-conn-([a-f0-9]{8})$/.exec(i.tag);
        const account = i.settings?.clients?.length === 1 ? i.settings.clients[0] : null;
        if (native && i.protocol === 'vless' && account?.reverse?.tag === `${native[1]??''}rebuild-rp-egress-${native[2]}`
            && (!account.email || hasReverseObservationEmail(i, native[2], account))) return false;
        return !(/^(?:bridge-conn-|conn-down-|(?:v6-)?fwd-hop-|cascade-in-)[\w-]+$/.test(i.tag) && ['vless','vmess'].includes(i.protocol) && Array.isArray(i.settings?.clients) && i.settings.clients.every(c=>!c.email));
    }).map(i=>{
        const {sniffing, ...copy}=structuredClone(i); // changes how to route, not how to connect
        if (Array.isArray(copy.settings?.clients)) copy.settings.clients.sort((a,b)=>String(a.id).localeCompare(String(b.id))||String(a.email).localeCompare(String(b.email)));
        return copy;
    });
    return projected.sort((a,b)=>String(a.tag).localeCompare(String(b.tag)));
}
function hasProtectedClientInbound(main, tag) {
    if (!main) throw fail('REBUILD_MAIN_UNREADABLE');
    return protectedInterfaces(main).some(i => i.protocol === 'vless' && i.tag === tag);
}
function profilePreview(before, after, profile, protectBridge = false, reserveAnchor, admittedProbes) {
    if (!before && profile==='main') throw fail('REBUILD_MAIN_UNREADABLE');
    const sections=[...new Set([...Object.keys(before||{}),...Object.keys(after)])].filter(k=>!equal(before?.[k],after[k]));
    const legacy=Boolean(before?.reverse?.portals?.length || before?.reverse?.bridges?.length);
    const native=after.inbounds?.some(i=>i.settings?.clients?.some(c=>c.reverse?.tag)) || after.outbounds?.some(o=>o.settings?.reverse?.tag);
    const protectedChanged = (profile === 'main' || protectBridge)
        && !equal(protectedInterfaces(before ?? { inbounds: [] }, reserveAnchor, admittedProbes), protectedInterfaces(after, reserveAnchor, admittedProbes));
    return {profile, change:!before?'create':sections.length?'replace':'unchanged', ...(legacy&&native&&!after.reverse?{tunnelMigration:'legacy-to-vless-reverse'}:{}),sections:sections.filter(k=>['inbounds','outbounds','routing','reverse','log','api','stats','policy','dns','observatory'].includes(k)).sort(),protectedChanged};
}
// Exact DELETE keeps the original link until verified settlement. Legacy
// tombstones are still included when reconciling the original component.
const runRebuild = (d, req) => runGraph(d, req);
const runRetireGraph = (d, req) => runGraph(d, req, true);
async function runGraph(d, req, retire = false) {
    const progress = !retire ? req.progress : undefined;
    const exactRemoval = !retire && exactRemovalRequest(req);
    const publicationPreview=!retire&&!req.preview&&isCascadePublicationPreview(req);
    let removalStarted = false;
    const removalBlock = (code, nodeId = req.linkId, nodeName = '') => ({code,nodeId,nodeName:plainName(nodeName)});
    const refuseRemoval = (refusal, nodes = []) => {
        const preview = {allowed:false,nodes,removal:true,removalRefusal:refusal};
        if (req.preview) return preview;
        throw beforeDeleteDispatch(previewRefusal(refusal.code,preview));
    };
    const beforeDeleteDispatch = error => {
        if (!retire && !req.preview && req.remove === true) deleteRefusals.set(error, req);
        return error;
    };
    const refuseDefaultBeforeDispatch = error => {
        defaultExitRefusals.set(error, req);
        return beforeDeleteDispatch(error);
    };
    const checkDefaultBeforeDispatch = async read => {
        try { return await read(); }
        catch (error) { throw isDefaultExitRefusal(error) ? refuseDefaultBeforeDispatch(error) : error; }
    };
    const checkExtraExitBeforeDispatch = async read => {
        try { return await read(); }
        catch (error) { throw isExtraInboundExitRefusal(error) ? beforeDeleteDispatch(error) : error; }
    };
    const progressNodeName = d.progressNodeName ?? d.nodeName;
    // The public node selector is narrower than the trusted internal node seed.
    const nodeSelected=!retire&&req.nodeSelection===true;
    const incidentNodeId=req.incidentNodeId;
    if(incidentNodeId!==undefined&&(req.preview!==true||retire||req.remove||nodeSelected||!req.linkId))
        throw fail('REBUILD_INVALID_REQUEST');
    const ownLinkNodeId=req.ownLinkNodeId;
    if(ownLinkNodeId!==undefined&&(req.preview!==true||retire||req.remove||nodeSelected||!req.linkId))
        throw fail('REBUILD_INVALID_REQUEST');
    const installLinkObservation = req.installLinkObservation === true;
    if(installLinkObservation && incidentNodeId===undefined)throw fail('REBUILD_INVALID_REQUEST');
    const checkIncident = async rows => {
        if(ownLinkNodeId!==undefined){
            const own=rows.find(row=>id(row)===req.linkId);
            if(!own||id(own.portalNode)!==ownLinkNodeId||!own.rebuildApplied||own.rebuildDesiredEdited===true||
                !require('./rebuildRelayReserveDraft').isStockReserveEdge(own))throw fail('REBUILD_LINK_CHANGED');
        }
        if(incidentNodeId===undefined)return;
        const link=installLinkObservation?installDraftLink(rows,incidentNodeId):uniqueIncidentLink(rows,incidentNodeId);
        if(!link||id(link)!==req.linkId)throw fail('REBUILD_LINK_CHANGED');
        if(installLinkObservation){
            // Include foreign/inactive owner rows, not just the incident component.
            await require('./rebuildRelayReserveAdmission').assertRelayReserveFree(null,{
                nodeIds:ends(link), linkIds:[id(link)], rows, code:'REBUILD_LINK_CHANGED',
            });
            if(!installDraftEndpoints(link,await d.readInstallDraftEndpoints(ends(link))))throw fail('REBUILD_LINK_CHANGED');
        }
    };
    if(nodeSelected&&(!req.nodeId||req.linkId!==undefined||req.remove))throw fail('REBUILD_INVALID_REQUEST');
    if(nodeSelected&&!req.preview&&req.expectedPreview?.length!==128)throw fail('REBUILD_PREVIEW_REQUIRED');
    const accepts=Object.hasOwn(req,'acceptClientChanges');
    if(!retire&&req.remove===true&&typeof req.preview==='boolean'&&!exactRemoval)throw beforeDeleteDispatch(fail('REBUILD_INVALID_REQUEST'));
    if(exactRemoval&&!req.preview&&req.expectedPreview===undefined)throw beforeDeleteDispatch(fail('REBUILD_PREVIEW_REQUIRED'));
    if(exactRemoval&&req.expectedPreview!==undefined&&(typeof req.expectedPreview!=='string'||
        !/^(?:[a-f0-9]{64}|[a-f0-9]{128})(?![\s\S])/.test(req.expectedPreview)))
        throw beforeDeleteDispatch(fail('REBUILD_INVALID_REQUEST'));
    if(accepts&&(retire||req.preview||req.remove&&!exactRemoval||req.expectedPreview?.length!==128||
        (!nodeSelected&&!req.linkId)||typeof req.acceptClientChanges!=='string'||
        !/^[a-f0-9]{64}(?![\s\S])/.test(req.acceptClientChanges)))throw beforeDeleteDispatch(fail('REBUILD_INVALID_REQUEST'));
    try { return await d.global(async(verify = async()=>{})=>{
        const original=await d.links();
        const proposed=req.reserveProposal!==undefined;
        if(proposed&&(!d.proposeRelayReserve||req.preview!==true||!req.linkId||req.nodeId!==undefined||req.remove))
            throw fail('REBUILD_INVALID_REQUEST');
        const inventory=proposed?await d.proposeRelayReserve(original,req.linkId,req.reserveProposal):original;
        const explicitAnchor=inventory.find(row=>id(row)===req.linkId);
        if(incidentNodeId!==undefined||ownLinkNodeId!==undefined)await checkIncident(inventory);
        const reserve = await reserveSelection(d, req, inventory, explicitAnchor, verify, retire, proposed?original:undefined);
        if (reserve !== undefined) return reserve;
        if(proposed)throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
        if (Object.hasOwn(req, 'acceptPortalRestart')) throw fail('REBUILD_INVALID_REQUEST');
        const confirmedLinks=!req.preview && req.expectedPreview?.length===128;
        if (!explicitAnchor && !req.nodeId) {
            if(req.remove&&req.linkId)await checkExtraExitBeforeDispatch(()=>d.assertExitsUnused?.([req.linkId]));
            throw beforeDeleteDispatch(fail(publicationPreview?'REBUILD_PUBLICATION_STALE':confirmedLinks?'REBUILD_LINK_CHANGED':'REBUILD_LINK_NOT_FOUND'));
        }
        const retirement=retire?retirementScope(inventory,req.nodeId):null;
        const seeds=explicitAnchor?ends(explicitAnchor):[req.nodeId];
        const singletonFor=async rows=>nodeSelected&&rows.filter(row=>incidentTo(row,req.nodeId)).every(unappliedDraft)
            && !!(await d.installedDirectSingleton?.(req.nodeId));
        const singleton=await singletonFor(inventory);
        const scopeFor=(rows,one)=>one?[req.nodeId]:componentFor(rows,seeds);
        const lockedNodes=retirement?.nodes ?? scopeFor(inventory,singleton);
        const nodes=retire&&req.mode==='abandon'?lockedNodes.filter(n=>n!==req.nodeId):lockedNodes;
        const observation=req.ordinaryObservation;
        if(observation&&!equal(nodes,observation.nodes))return false;
        return d.withNodes(lockedNodes,async()=>{
            let idleRelayProof, idleMain;
            const scope=new Set(nodes), scopedRows=rows=>rows.filter(row=>ends(row).every(n=>scope.has(n))&&
                (!nodeSelected||row.active!==false||row.rebuildDelete));
            const inputs=rows=>singleton?rows.filter(row=>incidentTo(row,req.nodeId)):scopedRows(rows);
            const links=retirement?.links ?? (singleton?[]:scopedRows(inventory));
            const checkInactive=(rows, capture=false)=>{
                if((capture||observation||req.captureAppliedProfileScope||nodeSelected&&!singleton)&&rows.some(row=>row.active===false&&!unappliedDraft(row)&&
                    nodes.some(node=>incidentTo(row,node))))throw fail('REBUILD_CONFLICTING_LINK_LIFECYCLE');
            };
            checkInactive(inventory);
            // Resolve an existing anchor from the selected component under the
            // original Apply owner, not via the router's Full Sync lock/reentry.
            const anchor=nodeSelected?links.filter(row=>row.active===true&&!row.rebuildDelete)
                .sort((a,b)=>id(a).localeCompare(id(b)))[0]:explicitAnchor;
            const removed=retirement?.incident ?? links.filter(row=>row.rebuildDelete===true || req.remove && id(row)===req.linkId);
            if(exactRemoval&&(removed.length!==1||removed[0]!==explicitAnchor))
                return refuseRemoval(removalBlock('REBUILD_CONFLICTING_LINK_LIFECYCLE',ends(explicitAnchor)[0]));
            const removalPlan=!nodeSelected&&removed.length ? await checkExtraExitBeforeDispatch(()=>d.assertExitsUnused?.(
                removed.map(id),retire?req.nodeId:undefined,exactRemoval?{ordinaryRemoval:true}:undefined)) : undefined;
            const removedSet=new Set(removed);
            const desired=links.filter(row=>!removedSet.has(row)&&row.active!==false&&(!retire||row.rebuildDelete!==true));
            const needsIpv6=!observation&&desired.some(row=>row.dualStack===true||isIpv6Link(row));
            const withdrawal=req.remove&&explicitAnchor;
            const removedExitTags=withdrawal&&new Set(['forward','reverse'].map(mode=>egressTag({id:id(withdrawal),mode})));
            // Bind both the working rows and the profiles to the opaque token.
            // Separate digests let Apply identify row drift before composing.
            const linkVersion=fingerprintLinks(retirement?links:inputs(inventory));
            if(retirement)retirement.version=linkVersion;
            if(confirmedLinks && !req.expectedPreview.startsWith(linkVersion)) {
                if(publicationPreview)throw fail('REBUILD_PUBLICATION_STALE');
                // A stale confirmation still cannot arm a writer. Surface a
                // current duplicate when a fresh read proves the conflict.
                if(!retire&&!req.remove&&d.checkDefaultExitConflict)
                    await checkDefaultBeforeDispatch(()=>d.checkDefaultExitConflict(nodes,desired));
                throw beforeDeleteDispatch(fail('REBUILD_LINK_CHANGED'));
            }
            if(links.some(row=>row.lifecycle||nodeSelected&&row.rebuildDelete)) throw fail('REBUILD_CONFLICTING_LINK_LIFECYCLE');
            if(retire)checkRetirementLinks(links);
            if(needsIpv6&&!req.preview&&!confirmedLinks)throw beforeDeleteDispatch(fail('REBUILD_PREVIEW_REQUIRED'));
            progress?.advance?.('servers');
            const isolatedRelaySelection=req.clientConfirmationOnly&&nodeSelected&&!accepts&&!singleton&&
                !observation&&nodes.length===1&&nodes[0]===req.nodeId&&!inventory.some(row=>mentionsRelay(row,req.nodeId));
            const {candidates,coreIdentities,kcpVersions,transit,extraRelayScoped:relayGuard,extraRelayPaths,accountNetwork,accountMaps,clientAuthority,extraClientRoster,extraNamingChanges,subscriberFingerprints,
                ordinaryMain,ordinaryMembership,mayPreserveScopedMembership,relayMembership,lifecycleCard,scopedInputRefusal,survivingExits,removal,
                ipv6Admission,ipv6Refusal,cascadePublication,shortLinkScope}=
                await checkDefaultBeforeDispatch(()=>d.build(nodes,desired,retirement,singleton,explicitAnchor,removalPlan,removed,isolatedRelaySelection,
                    session => checkGraphSnapshot(session, true)));
            const publicationChanges=cascadePublication?.changes??[];
            const publicationChanged=publicationChanges.length>0;
            if (req.captureAppliedProfileScope) {
                if (!req.preview || !explicitAnchor || removed.length || publicationChanged ||
                    !d.captureAppliedProfileScope) throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
                return d.captureAppliedProfileScope(session => checkSnapshot(true, session));
            }
            if(publicationPreview&&!publicationChanged&&!ipv6Refusal)throw fail('REBUILD_PUBLICATION_STALE');
            function refuseIpv6({code,checks},nodes=[]){
                const result={allowed:false,nodes,ipv6Refusal:code,ipv6Checks:checks,...(exactRemoval&&{removal:true})};
                if(req.preview&&!retire)return result;
                throw beforeDeleteDispatch(previewRefusal(code,result));
            }
            if(needsIpv6&&ipv6Refusal)return refuseIpv6(ipv6Refusal);
            if(needsIpv6&&!ipv6Admission)throw fail('REBUILD_IPV6_PROBE_UNAVAILABLE');
            if(candidates.length!==2*nodes.length) throw fail('REBUILD_INCOMPLETE_PROFILES');
            const pairs=new Map(), report=[], observedMain=new Map(), fingerprint=createHmac('sha256',previewKey);
            const survivor=retire?createHmac('sha256',previewKey):null;
            const binding=[linkVersion,nodeSelected?(anchor?id(anchor):null):req.linkId,!!req.remove,removed.map(id).sort(),desired.map(id).sort()];
            if(retire)binding.push('retire',req.nodeId,req.mode);
            if(nodeSelected)binding.push('node',req.nodeId,lockedNodes,singleton);
            fingerprint.update(JSON.stringify(binding));
            if(cascadePublication)fingerprint.update(linkSnapshotBytes({cascadePublication:cascadePublication.binding}));
            if(shortLinkScope)fingerprint.update(linkSnapshotBytes({shortLinkScope}));

            survivor?.update(JSON.stringify(['retire-survivors',binding]));
            // Even if the profiles are byte-identical, both REALITY endpoints
            // must still be the builds checked by the confirmed Preview.
            if(coreIdentities?.size){
                const identities=nodes.filter(id=>coreIdentities.has(id)).map(id=>[id,...coreIdentities.get(id)]);
                fingerprint.update(JSON.stringify(identities));
                survivor?.update(JSON.stringify(identities.filter(([id])=>id!==req.nodeId)));
            }
            // Stored endpoint versions are not configuration fields: bind them
            // independently even when supported upgrades leave identical JSON.
            if(kcpVersions?.length){
                fingerprint.update(JSON.stringify(['mkcp-health-versions',kcpVersions]));
                survivor?.update(JSON.stringify(['mkcp-health-versions',kcpVersions]));
            }
            const preimages=[], clientChanges=[], clientPatch=[];
            let safeClients=true, singletonCompatible=true;
            const memberships=[];
            let accountScope=false;
            let exactProfiles=true;
            if(nodes.length)progress?.advance?.('profiles');
            for(const nodeId of nodes){
                const pair=candidates.filter(p=>p.nodeId===nodeId); pairs.set(nodeId,pair);
                if(pair.length!==2||new Set(pair.map(p=>p.profile)).size!==2||!pair.every(p=>['main','bridge'].includes(p.profile)))throw fail('REBUILD_INCOMPLETE_PROFILES');
                const profiles=[], inbounds=[];
                for(const p of pair){
                    const before=await checkExtraExitBeforeDispatch(()=>d.read(nodeId,p.profile,true));
                    if(p.profile==='main'&&survivingExits?.has(nodeId)&&sharedDefaultLost(before,p.config,
                        withdrawal&&ends(withdrawal)[0]===nodeId?removedExitTags:undefined))
                        throw refuseDefaultBeforeDispatch(defaultExitError());
                    preimages.push({nodeId,profile:p.profile,config:before});
                    if(p.profile==='main')observedMain.set(nodeId,before);
                    exactProfiles&&=equal(before,p.config);
                    // Unlike ordinary Apply, retirement replaces every peer
                    // pair even if its links split off or all disappear.
                    const diff=profilePreview(before,p.config,p.profile,retire);
                    if(p.publishedKeyMismatch||p.publishedKeyMismatchTags?.length)diff.protectedChanged=true;
                    // BRIDGE drift cannot ride on the new MAIN exception.
                    const clients=summarize(protectedInterfaces(before??{inbounds:[]}),protectedInterfaces(p.config),p.publishedKeyMismatchTags);
                    if(clients.membershipChanged&&p.profile==='main')memberships.push({nodeId,before,after:p.config,change:clients.membership});
                    if(singleton&&!clients.membership){
                        // A node selection may ignore never-applied draft edges,
                        // but cannot erase old topology or migrate an unknown
                        // DIRECT layout. The ordinary writer still stages both.
                        singletonCompatible&&=p.profile==='main' ? clients.matchesProfile(before,p.config)
                            : equal(before,p.config)||before===null&&!p.config.inbounds.length&&p.config.outbounds.every(o=>o.protocol==='blackhole');
                    }
                    inbounds.push(...clients.inbounds);
                    if(p.profile==='main'&&clients.patch.length)clientPatch.push([nodeId,clients.patch]);
                    const agentApi=config=>[config?.api,config?.inbounds?.filter(i=>i.tag==='API_INBOUND')];
                    // A structural row gets no authority from the projection.
                    // Only the node-scoped complete profile proof below can admit it.
                    safeClients&&=(clients.admissible||p.profile==='main'&&!!clients.membership)&&!p.publishedKeyMismatch&&(p.profile==='main'
                        ? equal(agentApi(before),agentApi(p.config))
                        : !clients.inbounds.length);
                    profiles.push(diff);
                    const proof=[nodeId,p.profile,before,p.config,diff.protectedChanged];
                    fingerprint.update(JSON.stringify(proof));
                    if(survivor){
                        if(nodeId!==req.nodeId)survivor.update(JSON.stringify(proof));
                        else if(p.profile==='main')survivor.update(JSON.stringify([nodeId,p.profile,
                            protectedInterfaces(before),protectedInterfaces(p.config),diff.protectedChanged]));
                    }
                }
                const publication=publicationChanges.find(change=>change.nodeId===nodeId);
                if(publication){
                    const primary=pair.find(p=>p.profile==='main').config.inbounds.filter(inbound=>
                        inbound.tag===publication.tag&&inbound.protocol==='vless');
                    safeClients&&=primary.length===1;
                    if(primary.length===1){
                        let row=inbounds.find(inbound=>inbound.tag===publication.tag);
                        if(!row){row={tag:publication.tag,port:primary[0].port,changes:[]};inbounds.push(row);}
                        const {before,after}=publication;
                        row.changes.push({field:'cascadePublication',before:JSON.stringify(before),after:JSON.stringify(after)});
                        clientPatch.push([nodeId,'cascade-publication-v1',before,after]);
                    }
                }
                if(inbounds.length)clientChanges.push({nodeId,nodeName:d.nodeName?.(nodeId)??'',inbounds});
                const entry={nodeId,profiles};
                const network=accountNetwork?.get(nodeId);
                if(network || accountMaps?.has(nodeId) || pair.some(p=>hasAccountProfile(p.config)) ||
                    preimages.some(p=>p.nodeId===nodeId&&hasAccountProfile(p.config))){
                    accountScope=true;
                    fingerprint.update(JSON.stringify(['l2tp-account-network-v1',nodeId,network??null]));
                    entry.accountExitChange='xray-restart';
                }
                report.push(entry);
            }

            // Separate the tuple binding from the live probe so a stale Apply
            // cannot dial a different endpoint or bind a newly selected port.
            const ipv6=needsIpv6?ipv6Admission.inspect(preimages):undefined;
            let ipv6Checks;
            if(ipv6){
                fingerprint.update(linkSnapshotBytes({ipv6:[ipv6Admission.binding,ipv6.ownership]}));
                survivor?.update(linkSnapshotBytes({ipv6:[ipv6Admission.survivorBinding,ipv6.ownership]}));
                if(req.preview){
                    progress?.advance?.('traffic');
                    await checkIpv6Fresh();
                    const proof=await ipv6.probe(verify);
                    if(proof.code)return refuseIpv6(proof,report);
                    ipv6Checks=proof.checks;
                }
            }

            // The last MAIN observation completes the public fallback roster.
            if(exactRemoval)fingerprint.update(linkSnapshotBytes({removal:{binding:removal?.binding,fallbacks:removal?.fallbacks}}));
            const profileClientsChanged=report.some(n=>n.profiles.some(p=>p.protectedChanged));
            const naming=extraNamingChanges?.length ? extraNamingChanges : undefined;
            if(naming){
                let row=clientChanges.find(change=>change.nodeId===req.nodeId);
                if(!row){
                    row={nodeId:req.nodeId,nodeName:d.nodeName?.(req.nodeId)??'',inbounds:[]};
                    clientChanges.push(row);
                }
                for(const {tag,port,changes,patch} of naming){
                    const inbound=row.inbounds.find(value=>value.tag===tag);
                    if(inbound)inbound.changes.push(...changes);
                    else row.inbounds.push({tag,port,changes});
                    clientPatch.push([req.nodeId,'extra-naming',patch]);
                }
            }
            const fingerprintChanged=!!subscriberFingerprints?.changes.length;
            let fingerprintBlocked=subscriberFingerprints?.blocked===true;
            if(fingerprintChanged){
                let row=clientChanges.find(change=>change.nodeId===req.nodeId);
                if(!row){
                    row={nodeId:req.nodeId,nodeName:d.nodeName?.(req.nodeId)??'',inbounds:[]};
                    clientChanges.push(row);
                }
                for(const {tag,port,before,after} of subscriberFingerprints.changes){
                    let inbound=row.inbounds.find(value=>value.tag===tag);
                    if(!inbound){inbound={tag,port,changes:[]};row.inbounds.push(inbound);}
                    inbound.changes.push({field:'fingerprint',before,after});
                }
                const {version,applied}=subscriberFingerprints;
                clientPatch.push([req.nodeId,'subscriber-fingerprint',version,applied]);
                fingerprint.update(linkSnapshotBytes({subscriberFingerprints:{version,applied,blocked:fingerprintBlocked}}));
            }
            const protectedChanged=profileClientsChanged||!!naming||publicationChanged||fingerprintChanged;
            let clientExtraChange;
            if(nodeSelected&&memberships.length===1&&memberships[0].nodeId===req.nodeId&&
                extraClientRoster?.nodeId===req.nodeId&&typeof d.prepareExtraClientPublication==='function'&&
                typeof d.checkClientAuthority==='function'){
                const {nodeId,before,after,change}=memberships[0];
                if(change&&preimages.every(p=>p.nodeId===nodeId&&p.profile==='main'||
                    equal(p.config,pairs.get(p.nodeId).find(row=>row.profile===p.profile).config))){
                    const {kind,tag}=change;
                    const inbound=(kind==='added'?after:before).inbounds.find(row=>row.tag===tag);
                    const bridge=preimages.find(p=>p.nodeId===nodeId&&p.profile==='bridge').config;
                    const exact={kind,tag,inbound};
                    const managedTags=ordinaryMembership===true ? new Set([extraClientRoster.primaryTag,
                        ...(extraClientRoster.applied?.extras??[]).map(row=>row.tag)]) : undefined;
                    if(matchesMembership(before,after,bridge,exact,extraClientRoster.primaryTag,managedTags,relayMembership)&&
                        proveManagedMembership(extraClientRoster,exact,relayMembership)){
                        fingerprint.update(linkSnapshotBytes({clientMembership:extraClientRoster}));
                        clientPatch.push([nodeId,kind,tag,inbound]);
                        clientExtraChange={nodeId,added:kind==='added'?[tag]:[],removed:kind==='removed'?[tag]:[],edited:[]};
                        if(d.allowsExtraClientPublication?.(clientExtraChange)===false){
                            fingerprintBlocked=true;
                            clientExtraChange=undefined;
                        }
                    }
                }
            }
            const liveScoped=hasObservedScopedTransit(observedMain,links);
            const desiredScoped=transit?.after?.length>0;
            const hasPaths=links.some(row=>row.dualStack===true||row.rebuildAppliedPathGroup!==undefined);
            const controllerAnchor=hasPaths&&nodeSelected&&exactProfiles&&
                require('./rebuildPathCutover').pathMaintenanceAnchor(links,req.nodeId);
            const pathScope=hasPaths && (removed.some(row=>row.rebuildAppliedPathGroup) ||
                !!controllerAnchor || require('./rebuildPathCutover').needsCutover(links,explicitAnchor));
            const extraRelayScoped=pathScope||relayGuard&&!(exactRemoval&&!extraRelayPaths?.length&&removal?.releasesAllAppliedPins?.()===true);
            const scoped=liveScoped||desiredScoped||!!transit?.blocked||extraRelayScoped===true;
            const firstPath=desired.some(row=>row.dualStack===true && unappliedDraft(row));
            if(firstPath && (scoped || retire || req.remove || removed.length || accountScope || memberships.length || nodeSelected))
                throw fail('REBUILD_PATH_GROUP_INVALID');
            let pairControllers;
            if(hasPaths&&!scoped&&!retire&&!req.remove&&!removed.length&&!memberships.length&&!accountScope){
                progress?.advance?.('controller');
                pairControllers=await d.inspectPairControllers({links:desired,preimages,candidates});
            }
            if(pairControllers)fingerprint.update(linkSnapshotBytes({pairControllers:pairControllers.binding}));
            let removalMembership;
            if(exactRemoval&&removal&&memberships.length===1&&memberships[0].change?.kind==='removed'&&safeClients&&
                !scoped&&!accountScope&&!kcpVersions?.length&&clientAuthority!==false&&!clientPatch.length){
                await verify();
                removalMembership=await d.inspectRemovalMembership?.({nodes,links,desired,removed,preimages,candidates,memberships,
                    checkSnapshot:()=>checkSnapshot(true)});
                if(removalMembership){
                    fingerprint.update(linkSnapshotBytes({removalMembership:removalMembership.binding}));
                    clientPatch.push(removalMembership.clientPatch);
                }
            }
            if(memberships.length&&!clientExtraChange&&!removalMembership){
                safeClients=false;
                if(singleton)singletonCompatible=false;
            }
            if(observation){
                // Compare both profiles on every original node and the original
                // desired image. A clean Preview of a different draft is not proof.
                if(!exactProfiles||scoped||accountScope||memberships.length||removed.length||
                    protectedChanged||!safeClients||!singletonCompatible||clientChanges.length||
                    targetDigest(desired,candidates)!==observation.target)return false;
                await verify();
                await d.checkActivation?.(nodes,undefined);
                await checkSnapshot(true);
                if(await d.checkOrdinarySettlement?.({desired,candidates})!==true)return false;
                await verify();
                return true;
            }
            const scopedNamingConfirmation=!req.preview&&isOrdinaryScopedPreview(req,true);
            const scopedConfirmation=!req.preview&&(scopedNamingConfirmation||isOrdinaryScopedPreview(req));
            const lifecycle=memberships.length&&!retire&&!exactRemoval ? admitLifecycle({request:req,nodes,links,preimages,candidates,
                card:lifecycleCard,transit,extraRelayScoped,membershipChanged:true,ordinaryMain,ordinaryMembership,mayPreserveScopedMembership,relayMembership}) : undefined;
            const lifecycleRefusal=lifecycle?.refusal;
            let ordinaryLifecycle;
            if(lifecycle?.change&&!naming&&equal(lifecycle.change,clientExtraChange)&&protectedChanged&&safeClients&&anchor&&!singleton&&
                (!scoped||lifecycle.preservesScoped)&&!scopedConfirmation&&!accountScope&&!removed.length&&!kcpVersions?.length&&!req.remove&&clientAuthority!==false&&d.activateSerial){
                ordinaryLifecycle=await d.inspectOrdinaryLifecycle?.({nodes,links,preimages,candidates,lifecycle,anchor,singleton,checkSnapshot});
                if(scoped&&!ordinaryLifecycle?.activateMembership)ordinaryLifecycle=undefined;
                if(ordinaryLifecycle)fingerprint.update(JSON.stringify(['ordinary-main-lifecycle-v1',lifecycle.binding,ordinaryLifecycle.binding]));
            }
            // An account transition cannot borrow scoped activation, removal
            // or retirement authority. File equality alone is not preparation.
            const accountPlan=accountScope&&!scoped&&!protectedChanged&&!retire&&!nodeSelected&&!req.remove&&!removed.length&&!kcpVersions?.length
                ? planAccountApply(preimages,candidates,accountMaps) : undefined;
            let accountActivation;
            if(accountPlan){
                fingerprint.update(JSON.stringify(['l2tp-account-apply-v1',accountPlan]));
                if(d.admitAccountApply){
                    await verify();
                    accountActivation=await d.admitAccountApply({plan:accountPlan,links,nodes,linkVersion,preimages,candidates});
                    if(accountActivation)fingerprint.update(JSON.stringify(['l2tp-account-proof-v1',accountActivation.generation]));
                }
            }
            if(accountScope&&req.preview&&!retire&&!req.remove)await d.checkAccountPorts?.(
                accountActivation ? accountPlan : undefined);
            if(accountScope&&exactProfiles){
                for(const entry of report)if(entry.accountExitChange){
                    if(accountActivation&&entry.nodeId===accountPlan.nodeId)entry.accountExitChange='xray-unchanged';
                    else delete entry.accountExitChange; // no claim of live listener ownership
                }
            }
            const accountExitPreviewOnly=accountScope&&!accountActivation;
            const namingOnly=(!!naming||fingerprintChanged)&&exactProfiles&&!profileClientsChanged&&!retire&&!req.remove&&!removed.length&&
                !accountScope&&!kcpVersions?.length&&!scopedConfirmation&&typeof d.publishExtraNaming==='function';
            let ordinaryScoped, scopedRefusal;
            if((extraRelayScoped||scopedConfirmation)&&!lifecycleRefusal&&!ordinaryLifecycle&&!namingOnly){
                if(!extraRelayScoped)scopedRefusal=scopedReason.SCOPE_MISSING;
                else if(retire||req.remove||accepts&&!scopedNamingConfirmation)scopedRefusal=scopedReason.REQUEST;
                else if(!req.preview&&!scopedConfirmation)scopedRefusal=scopedReason.CONFIRMATION_REQUIRED;
                else if(!anchor)scopedRefusal=scopedReason.ANCHOR;
                else if(singleton)scopedRefusal=scopedReason.COMPONENT_SCOPE;
                else if(removed.length)scopedRefusal=scopedReason.REMOVED_LINKS;
                else if(memberships.length)scopedRefusal=scopedReason.MEMBERSHIP;
                else if(profileClientsChanged)scopedRefusal=scopedReason.PROTECTED_CLIENTS;
                else if(!safeClients)scopedRefusal=scopedReason.CLIENT_SAFETY;
                else if(accountScope){
                    scopedRefusal=scopedInputRefusal===scopedReason.ACCOUNT_EXITS ? scopedReason.ACCOUNT_EXITS
                        : accountMaps?.size ? scopedReason.ACCOUNT_MAPS : scopedReason.ACCOUNT_SCOPE;
                }else if(clientAuthority===false)scopedRefusal=scopedReason.CLIENT_AUTHORITY;
                else if(exactProfiles&&!pathScope)scopedRefusal=scopedReason.EXACT_PROFILES;
                else if(typeof d.inspectOrdinaryScoped!=='function')scopedRefusal=scopedReason.INSPECTION;
                else {
                    const inspection=await d.inspectOrdinaryScoped({nodes,links,preimages,candidates,
                        anchor:controllerAnchor||anchor,controllerMaintenance:!!controllerAnchor,
                        linkVersion,naming,checkSnapshot:session=>checkSnapshot(true,session)});
                    const nativeRefusal=projectNativeTransitRefusal(inspection);
                    if(isOrdinaryScopedRefusal(inspection))scopedRefusal=inspection;
                    else if(nativeRefusal)scopedRefusal=nativeRefusal;
                    else if(typeof inspection?.activate!=='function')scopedRefusal=scopedReason.INSPECTION;
                    else ordinaryScoped=inspection;
                }
                if(ordinaryScoped){
                    fingerprint.update(JSON.stringify(['ordinary-scoped-v1',ordinaryScoped.binding]));
                    const counts=new Map();
                    for(const {nodeId} of ordinaryScoped.steps)counts.set(nodeId,(counts.get(nodeId)??0)+1);
                    for(const entry of report)if(counts.has(entry.nodeId))entry.mainRestartCount=counts.get(entry.nodeId);
                }
            }
            if(shortLinkScope&&!ordinaryScoped&&!scopedRefusal)throw fail('REBUILD_SHORT_LINK_SCOPE_UNPROVED');
            // An empty planner delta is not evidence: a planner may have
            // refused, or a handler/rule/BRIDGE may have drifted. Compare the
            // complete observed profile roster to the composed desired image.
            // These selectors do not grant authority to either legacy scoped
            // Apply or the broad pair writer, even over a reused physical wire.
            const scopedNoOp=!extraRelayScoped&&!lifecycleRefusal&&liveScoped&&desiredScoped&&exactProfiles&&!protectedChanged&&!retire&&!req.remove&&!removed.length;
            const transitPreimages=!extraRelayScoped&&!nodeSelected&&!accountScope&&scoped&&!scopedNoOp&&typeof transit?.planRestarts==='function' ? preimages : null;
            let mainSteps=[];
            if(transitPreimages&&!protectedChanged&&!lifecycleRefusal){
                const counts=new Map();
                // Trusted caller seam: this may prove an additive or reverse
                // transition, even when transit.after is empty. [] cannot arm
                // a writer. The joined executor must independently re-prove
                // the schedule under its existing authority and store fences.
                mainSteps=transit.planRestarts(transitPreimages);
                for(const {nodeId} of mainSteps)counts.set(nodeId,(counts.get(nodeId)||0)+1);
                for(const entry of report)if(counts.has(entry.nodeId))entry.mainRestartCount=counts.get(entry.nodeId);
            }
            const serial=scoped&&transit?.serial===true&&!!d.activateSerial&&!retire&&!req.remove
                &&!removed.length&&!kcpVersions?.length&&mainSteps.length>0;
            const routingRequired=transitPreimages&&!protectedChanged&&d.checkSerialRouting
                ? await d.checkSerialRouting(transitPreimages,candidates,mainSteps) : [];
            const routingNodes=new Set(routingRequired);
            for(const entry of report)if(routingNodes.has(entry.nodeId))entry.routingServiceRequired=true;
            const transitBlocked=!!lifecycleRefusal||(scoped||scopedConfirmation)&&!ordinaryLifecycle&&!ordinaryScoped&&!serial&&!scopedNoOp&&!namingOnly;
            if(serial)fingerprint.update(JSON.stringify(['scoped-main-v1',mainSteps.map(({nodeId,phase,kind})=>[nodeId,phase,kind])]));
            if(scopedNoOp)fingerprint.update('scoped-no-op-v1');
            const extra=d.nodeRole&&extraInboundExitDiff(links,observedMain,candidates,d.nodeRole,d.nodeName);
            // Admit only the selected connected portal's composed override
            // delta. Both BRIDGEs and every peer profile must still match.
            const nodeRoutingOnly=req.clientConfirmationOnly&&nodeSelected&&!singleton&&anchor&&!removed.length&&
                !scoped&&!accountScope&&!profileClientsChanged&&extra?.routingOnlyNodes.has(req.nodeId)&&
                preimages.every(({nodeId,profile,config})=>nodeId===req.nodeId&&profile==='main'||
                    equal(config,pairs.get(nodeId).find(p=>p.profile===profile).config));
            if(isolatedRelaySelection&&!protectedChanged&&!scoped&&!scopedConfirmation&&!accountScope&&!memberships.length&&
                !clientPatch.length&&!routingNodes.size&&safeClients&&!fingerprintBlocked&&d.nodeRole?.(req.nodeId)==='relay'){
                const main=preimages.find(row=>row.profile==='main').config;
                const bridge=preimages.find(row=>row.profile==='bridge').config;
                const after=pairs.get(req.nodeId).find(row=>row.profile==='main').config;
                if(main&&bridge===null&&equal(main.inbounds,after.inbounds)&&equal(main.api,after.api)&&
                    equal(pairs.get(req.nodeId).find(row=>row.profile==='bridge').config,idleBridge)){
                    await verify();
                    idleMain={before:main,after};
                    idleRelayProof=await d.observeIdleRelayPreparation?.(req.nodeId,idleMain);
                    if(idleRelayProof&&!equal(main,after)&&idleRelayProof.normalizeMain!==true)idleRelayProof=undefined;
                    if(idleRelayProof)fingerprint.update(linkSnapshotBytes({idleRelayPreparation:idleRelayProof}));
                }
            }
            const nodeSelectionDisabled=req.clientConfirmationOnly&&!protectedChanged&&!scoped&&!scopedConfirmation&&!accountScope&&!nodeRoutingOnly&&!idleRelayProof;
            if(extra?.changes.length)fingerprint.update(JSON.stringify(['rebuild-extra-inbound-exits-v1',extra.changes]));
            if(extraRelayPaths?.length)fingerprint.update(JSON.stringify(['rebuild-extra-inbound-relay-paths-v1',extraRelayPaths]));
            if(clientPatch.length&&clientAuthority!==undefined)fingerprint.update(linkSnapshotBytes({clientAuthority}));
            if(ordinaryLifecycle)report.find(row=>row.nodeId===req.nodeId).mainRestartCount=1;
            // The fixed-roster pair writer is never a fallback for Add/Drop.
            const publicationSupported=!publicationChanged||cascadePublication.enabled&&!!explicitAnchor&&!nodeSelected&&
                !retire&&!req.remove&&!removed.length&&!scoped&&!scopedConfirmation&&!accountScope&&!memberships.length;
            const admissible=publicationSupported&&!fingerprintBlocked&&(!fingerprintChanged||!memberships.length&&!ordinaryScoped)&&
                (!!removalMembership||(!memberships.length||!!ordinaryLifecycle)&&protectedChanged&&safeClients&&clientPatch.length>0&&!retire&&!req.remove&&!removed.length&&
                (!naming||namingOnly||profileClientsChanged||nodeRoutingOnly||!!ordinaryScoped)&&
                (!scoped||!!ordinaryLifecycle?.activateMembership||namingOnly||ordinaryScoped&&!!naming)&&
                !accountScope&&!routingNodes.size&&singletonCompatible&&(nodeSelected||!!explicitAnchor)&&clientAuthority!==false);
            // Bind exactly the safe detail shown to the operator, including
            // node names, alongside the private patch (which binds previewId).
            if(admissible)fingerprint.update(JSON.stringify(['rebuild-client-changes-v1',clientChanges]));
            const detail=fingerprint.digest('hex');
            const previewId=linkVersion+(publicationChanged&&explicitAnchor&&!nodeSelected
                ? publicationTag(req.linkId,linkVersion,detail.slice(32))+detail.slice(32)
                : ordinaryScoped?ordinaryScopedTag(ordinaryScopedSelector(req),linkVersion,detail.slice(32),!!naming)+detail.slice(32):detail);
            let consent=admissible?createHmac('sha256',previewKey).update('rebuild-client-patch-v1\0')
                .update(previewId).update(linkSnapshotBytes({clientPatch})).digest('hex'):undefined;
            if(consent&&ordinaryLifecycle?.activateMembership){
                const tail=consent.slice(32);
                consent=membershipConsentTag(req.nodeId,previewId,tail)+tail;
            }
            const stale=req.expectedPreview!==undefined&&req.expectedPreview!==previewId;
            const clientAccepted=accepts&&!stale&&consent!==undefined&&req.acceptClientChanges===consent;
            const result={allowed:!fingerprintBlocked&&(!memberships.length||!!ordinaryLifecycle||!!removalMembership)&&!accountExitPreviewOnly&&!transitBlocked&&singletonCompatible&&
                (!protectedChanged||clientAccepted)&&!routingNodes.size&&(!exactRemoval||safeClients),nodes:report,previewId};
            if(ordinaryScoped?.familyRestarts){
                result.familyRestarts=ordinaryScoped.familyRestarts;
                for(const step of ordinaryScoped.familyRestarts)if(step.profile==='bridge')
                    report.find(node=>node.nodeId===step.nodeId).bridgeRestartCount=1;
            }
            if(ordinaryScoped?.pathControllers)result.pathControllers=ordinaryScoped.pathControllers;
            if(pairControllers)result.pathControllers=pairControllers.summary;
            if(ipv6Checks)result.ipv6Checks=ipv6Checks;
            if(exactRemoval){
                result.removal=true;
                if(removal?.fallbacks?.length)result.removalFallbacks=removal.fallbacks;
                if(!result.allowed&&!admissible){
                    const nodeId=memberships[0]?.nodeId??ends(explicitAnchor)[0];
                    result.removalRefusal=removalBlock(accountExitPreviewOnly?'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY':
                        transitBlocked?'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE':
                        routingNodes.size?'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED':'REBUILD_CLIENT_CHANGE',nodeId,d.nodeName?.(nodeId));
                }
            }
            if(extra?.changes.length)result.extraInboundExitChanges=extra.changes;
            if(extraRelayPaths?.length)result.extraInboundRelayPaths=extraRelayPaths;
            if(clientChanges.length)result.clientChanges=clientChanges;
            if(subscriberFingerprints&&(fingerprintChanged||fingerprintBlocked||subscriberFingerprints.warnings.length)){
                result.subscriberFingerprints={nodeId:req.nodeId,version:subscriberFingerprints.version,
                    warnings:subscriberFingerprints.warnings,blocked:fingerprintBlocked};
            }
            if(publicationChanged){
                result.cascadePublications=publicationChanges.map(({nodeId,before,after})=>({nodeId,before,after}));
                if(!publicationSupported)result.cascadePublicationRefusal='REBUILD_PUBLICATION_UNSUPPORTED';
            }
            if(admissible&&!clientAccepted)Object.assign(result,{clientChangesConfirmable:true,acceptClientChanges:consent});
            if(accountExitPreviewOnly)result.accountExitPreviewOnly=true;
            if(transitBlocked){
                result.transitBlocked=true;
                result.transitRefusal=lifecycleRefusal??scopedRefusal??(liveScoped?liveScopedTransitionUnavailable:guardedTransitRefusal);
            }
            if((scopedNoOp&&!accountScope)||accountActivation&&accountPlan.kind==='unchanged')result.noChanges=true;
            if(survivor)result.survivorPreview=linkVersion+survivor.digest('hex');
            if(d.nodeRole&&!scopedNoOp&&(req.preview||!result.allowed||stale))addExitImpacts(report,links,observedMain,candidates,d.nodeRole,d.nodeName,!!req.remove,transit);
            async function checkGraphSnapshot(session, capture=false){
                const fresh=await d.links(session,needsIpv6,capture);
                if(incidentNodeId!==undefined||ownLinkNodeId!==undefined)await checkIncident(fresh);
                if(idleRelayProof&&fresh.some(row=>mentionsRelay(row,req.nodeId)))throw fail('REBUILD_LINK_CHANGED');
                checkInactive(fresh,capture);
                const freshRetirement=retire?retirementScope(fresh,req.nodeId):null;
                const singletonNow=await singletonFor(fresh);
                const scopeNow=freshRetirement?.nodes??scopeFor(fresh,singletonNow);
                const rows=freshRetirement?.links??inputs(fresh);
                if(singletonNow!==singleton||!equal(scopeNow,lockedNodes)||fingerprintLinks(rows)!==linkVersion)
                    throw fail(!capture&&publicationChanged?'REBUILD_PUBLICATION_STALE':'REBUILD_LINK_CHANGED');
                return rows;
            }
            async function checkSnapshot(scopedRead=false,session){
                if(!exactRemoval&&!scopedRead&&!nodeSelected&&incidentNodeId===undefined&&ownLinkNodeId===undefined&&
                    !kcpVersions?.length&&!clientAccepted)return;
                const rows=await checkGraphSnapshot(session);
                if(publicationChanged)await cascadePublication.recheck(session,rows.filter(row=>row.active!==false&&!row.rebuildDelete));
                if(kcpVersions?.length)await d.checkKcpAdmission();
            }
            async function checkIpv6Fresh(){
                if(!needsIpv6)return;
                await verify();
                await checkSnapshot(true);
                for(const {nodeId,profile,config} of preimages){
                    if(!equal(await d.read(nodeId,profile,true),config))throw fail('REBUILD_PREVIEW_CHANGED');
                }
                await ipv6Admission.recheck();
                await checkSnapshot(true);
                await verify();
            }
            async function checkIdleRelayPreparation(){
                if(!idleRelayProof)return;
                await verify();
                await checkSnapshot();
                if(!equal(idleRelayProof,await d.observeIdleRelayPreparation(req.nodeId,idleMain)))
                    throw fail('REBUILD_PREVIEW_CHANGED');
                await verify();
            }
            if(req.preview){
                if(nodeSelectionDisabled){
                    const refusal=fail('REBUILD_NODE_SELECTION_DISABLED');
                    // This is only navigation. Never reuse the component's
                    // internal (first sorted) anchor as an incident link.
                    const link=uniqueIncidentLink(inventory,req.nodeId);
                    if(link)try{
                        if(await verify()!==false){
                            const rows=await d.links(), fresh=uniqueIncidentLink(rows,req.nodeId);
                            if(fresh&&fingerprintLinks([link])===fingerprintLinks([fresh])&&
                                equal(scopeFor(rows,false),lockedNodes)&&fingerprintLinks(inputs(rows))===linkVersion&&await verify()!==false)
                                incidentLinkHints.set(refusal,{nodeId:req.nodeId,linkId:id(link)});
                        }
                    }catch{/* A failed advisory read leaves the original refusal unchanged. */}
                    throw refusal;
                }
                progress?.advance?.('recheck');
                progress?.plan?.(['recheck','finish']);
                await checkSnapshot(publicationChanged);
                if(d.checkActivation&&!accountActivation&&!ordinaryScoped&&!namingOnly&&!(transitBlocked&&scopedRefusal)){await verify(); await d.checkActivation(nodes,retirement,{transitBlocked:scoped,
                    ...((admissible||publicationChanged)&&{clientConsentPreview:true}),
                    ...(accountExitPreviewOnly&&{accountExitPreviewOnly:true})});}
                await checkSnapshot(publicationChanged);
                await checkIpv6Fresh();
                await checkIdleRelayPreparation();
                if(idleRelayProof&&result.allowed)result.idleRelayPreparation={nodeId:req.nodeId,mainRestart:true};
                if(scopedNoOp)await verify();
                if(scopedRefusal===scopedReason.EXACT_PROFILES&&exactProfiles&&!pathScope&&!shortLinkScope&&
                    result.transitRefusal===scopedRefusal&&result.transitBlocked===true&&result.allowed===false&&
                    !protectedChanged&&!publicationChanged&&preimages.length&&
                    preimages.every(({config})=>config&&typeof config==='object'&&!Array.isArray(config)))try{
                    // Missing or drifted evidence suppresses just the verdict,
                    // not the original transit refusal or its HTTP disposition.
                    if(await verify()!==false){
                        await checkGraphSnapshot();
                        if(await verify()!==false)exactScopedPreviews.add(result);
                    }
                }catch{/* Keep the original refusal. */}
                const confirmableRemoval=removalMembership&&admissible&&!transitBlocked&&!routingNodes.size;
                if(exactRemoval&&(result.allowed===true||confirmableRemoval)){
                    const graph=removalPreviewGraph({kind:'remove-link',nodes,links:removal?.beforeLinks,
                        removedIds:removed.map(id),nameFor:d.nodeName,cardFor:d.removalPreviewCard,
                        changedIds:report.filter(row=>row.profiles.some(profile=>profile.change!=='unchanged')).map(row=>row.nodeId)});
                    if(graph)result.previewGraph=graph;
                }
                if(result.allowed===true&&req.preview===true&&!stale){
                    if(retire&&retirement.links.length===desired.length+removed.length){
                        const graph=plannedPreviewGraph({kind:'retire-node',nodes:lockedNodes,links:retirement.links,
                            affectedIds:removed.map(id),target:req.nodeId,restartIds:[...pairs.keys()],
                            nameFor:d.nodeName,cardFor:d.plannedPreviewCard});
                        if(graph)result.previewGraph=graph;
                    }else if(!retire&&req.linkId&&!req.remove&&!removed.length&&!shortLinkScope&&!scoped&&!scopedConfirmation&&
                        !ordinaryScoped&&!namingOnly&&!accountScope&&!accountActivation&&!scopedNoOp&&!ordinaryLifecycle&&!serial&&
                        !publicationChanged&&!needsIpv6&&!pairControllers&&!observation&&!req.captureAppliedProfileScope&&
                        incidentNodeId===undefined&&ownLinkNodeId===undefined){
                        const added=proveOrdinaryAdditions(desired,preimages,candidates);
                        if(added){
                            const graph=plannedPreviewGraph({kind:'apply',nodes,links:desired,affectedIds:added,
                                restartIds:[...pairs.keys()],nameFor:d.nodeName,cardFor:d.plannedPreviewCard});
                            if(graph)result.previewGraph=graph;
                        }
                    }
                }
                if(result.allowed===true)progress?.advance?.('finish');
                return result;
            }
            if(nodeSelectionDisabled&&!accepts)throw fail('REBUILD_NODE_SELECTION_DISABLED');
            if((publicationPreview&&stale)||(publicationChanged&&accepts&&!clientAccepted&&publicationSupported))
                throw previewRefusal('REBUILD_PUBLICATION_STALE',{...result,allowed:false});
            if(!publicationSupported)throw beforeDeleteDispatch(previewRefusal('REBUILD_PUBLICATION_UNSUPPORTED',result));
            if(needsIpv6&&stale){
                if(kcpVersions?.length)refuseStaleKcpPreview();
                throw beforeDeleteDispatch(previewRefusal('REBUILD_PREVIEW_CHANGED',{
                    allowed:false,nodes:report,...(exactRemoval&&{removal:true}),
                }));
            }
            if((admissible||fingerprintChanged||fingerprintBlocked)&&accepts&&stale){
                if(kcpVersions?.length)refuseStaleKcpPreview();
                throw previewRefusal('REBUILD_PREVIEW_CHANGED',result);
            }
            if(lifecycleRefusal)throw beforeDeleteDispatch(previewRefusal('REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE',result));
            if(!result.allowed)throw previewRefusal(accountExitPreviewOnly?'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY':transitBlocked&&liveScoped?'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE':
                routingNodes.size?'REBUILD_MAIN_ROUTING_SERVICE_REQUIRED':
                transitBlocked?'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE':
                !protectedChanged&&!singletonCompatible?'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED':'REBUILD_CLIENT_CHANGE',result);
            if(accepts&&!clientAccepted)throw previewRefusal('REBUILD_PREVIEW_CHANGED',{...result,allowed:false});
            if(stale&&kcpVersions?.length)refuseStaleKcpPreview();
            if(stale)throw beforeDeleteDispatch(previewRefusal('REBUILD_PREVIEW_CHANGED',result));
            if(ipv6){
                progress?.advance?.('traffic');
                await checkIpv6Fresh();
                const proof=await ipv6.probe(verify);
                if(proof.code)return refuseIpv6(proof,report);
                result.ipv6Checks=proof.checks;
            }
            progress?.advance?.('recheck');
            await verify();
            if(exactRemoval||ordinaryScoped||namingOnly||accountActivation||scopedNoOp||ordinaryLifecycle||serial)await checkIpv6Fresh();
            await d.protectChainDraftsFromCancellation?.(links);
            if(exactRemoval){
                const memberId=removalMembership&&memberships[0].nodeId;
                const peers=new Map([...pairs].filter(([nodeId])=>nodeId!==memberId));
                const membership=memberId&&require('./rebuildOrdinaryMembershipApply');
                progress?.plan?.(['recheck',...(membership?['prepare',...membership.membershipWriteSteps]:[]),
                    'prepare',...Array(peers.size).fill('publish'),...Array(peers.size).fill('verify'),
                    ...(membership?['verify']:[]),'settle','finish']);
                let publishing=false, published=false, finished=false, peerMarkRefusal;
                const recheck=async()=>{
                    await verify();
                    await checkSnapshot();
                    if(needsIpv6)await ipv6Admission.recheck();
                    await d.checkRemoval?.();
                    await d.checkClientAuthority?.();
                };
                await d.checkActivation?.(nodes,undefined,{clientAccepted});
                await recheck();
                await checkIpv6Fresh();
                for(const {nodeId,profile,config} of preimages)
                    if(!equal(await d.read(nodeId,profile,true),config))throw fail('REBUILD_PREVIEW_CHANGED');
                await recheck();
                if(!memberId&&!accepts&&!scoped&&!accountScope&&!publicationChanged&&!pairControllers&&!needsIpv6&&!kcpVersions?.length&&
                    !removal?.binding?.affected?.length&&!links.some(row=>row.rebuildRelayReserve!=null||
                        row.rebuildAppliedRelayReserve!=null||Object.hasOwn(row,'rebuildRelayReserveFor')))
                    await d.bindOnlineDelete?.({pairs,preimages,links});
                const publishPeers=async({driftTicket}={})=>{
                    if(publishing||finished)throw fail('REBUILD_LINK_CHANGED');
                    // The selected MAIN may already have changed through the
                    // membership writer. Its peers must still be the preimage.
                    if(needsIpv6){
                        await recheck();
                        for(const {nodeId,profile,config} of preimages){
                            if(nodeId!==memberId&&!equal(await d.read(nodeId,profile,true),config))throw fail('REBUILD_PREVIEW_CHANGED');
                        }
                    }
                    publishing=true;
                    progress?.advance?.('prepare');
                    if(d.stagePair)for(const [nodeId,pair] of peers){await verify(); await d.stagePair(nodeId,pair);}
                    await recheck();
                    for(const {nodeId,profile,config} of preimages)
                        if(nodeId!==memberId&&!equal(await d.read(nodeId,profile,true),config))throw fail('REBUILD_PREVIEW_CHANGED');
                    // Membership's forward ticket already covers these peers.
                    if(!membership)try { driftTicket=await beginMainWrite([...peers.keys()],{source:'apply'}); }
                    catch(error){peerMarkRefusal=error;throw error;}
                    if(driftTicket)await verify();
                    await d.prepareActivation?.([...peers.keys()]);
                    await recheck();
                    let index=0;
                    for(const [nodeId,pair] of peers){
                        progress?.advance?.('publish',progressNodeName?.(nodeId),++index,peers.size);
                        await verify();
                        await d.putPair(nodeId,pair);
                    }
                    index=0;
                    for(const [nodeId,pair] of peers){
                        progress?.advance?.('verify',progressNodeName?.(nodeId),++index,peers.size);
                        await verifyAppliedPair(d,nodeId,pair,driftTicket,progress);
                    }
                    published=true;
                };
                const finish=async({mainSha256}={})=>{
                    if(!published||finished||memberId&&!/^[a-f0-9]{64}$/.test(mainSha256??''))throw fail('REBUILD_LINK_CHANGED');
                    progress?.advance?.('settle');
                    await recheck();
                    await d.finish({nodes,desired,removed,candidates,removal,removalMembership,memberId,mainSha256,
                        checkRemovalSnapshot:session=>checkSnapshot(true,session)});
                    finished=true;
                };
                removalStarted=true;
                const activate=()=>(removalMembership?.activate??d.activateRemoval)({publishPeers,finish,verify:recheck});
                if(membership)progress?.advance?.('prepare',progressNodeName?.(memberId));
                let outcome;
                try { outcome=await (membership?membership.withRemovalMembershipProgress(progress,activate,d.noteMainMarkRefusal):activate()); }
                catch(error){
                    if(!peerMarkRefusal||error!==peerMarkRefusal||!d.notePairMarkRefusal?.(error))throw error;
                    await verify();
                    return {...result,allowed:false,status:'not-dispatched'};
                }
                const status=typeof outcome==='string'?outcome:outcome?.status;
                if(status==='rolled-back'){
                    if(d.removalPeersAttempted?.()??publishing)throw fail('REBUILD_DELETE_OUTCOME_UNKNOWN');
                    return {...result,allowed:false,status};
                }
                if(status==='not-dispatched'&&!publishing)return {...result,allowed:false,status};
                if(status==='unknown')return {...result,allowed:false,status};
                if(!finished||status!==undefined&&status!=='applied')throw fail('REBUILD_DELETE_OUTCOME_UNKNOWN');
                progress?.advance?.('finish');
                return result;
            }
            if(ordinaryScoped){
                if(!confirmedLinks||!scopedConfirmation||naming&&!clientAccepted)throw fail('REBUILD_PREVIEW_REQUIRED');
                progress?.advance?.('prepare');
                const outcome=await ordinaryScoped.activate({desired,removed,retirement,candidates},verify);
                // Preserve an outcome object whose identity the lock may attest.
                return outcome.status==='applied'?result:outcome;
            }
            if(namingOnly){
                if(!confirmedLinks||!clientAccepted)throw fail('REBUILD_PREVIEW_REQUIRED');
                progress?.plan?.(['recheck','settle','finish']);
                progress?.advance?.('settle');
                await d.publishExtraNaming(async()=>{
                    await verify();
                    await checkSnapshot();
                    for(const {nodeId,profile,config} of preimages){
                        if(!equal(await d.read(nodeId,profile,true),config))throw fail('REBUILD_PREVIEW_CHANGED');
                    }
                });
                progress?.advance?.('finish');
                return result;
            }
            if(accountActivation){
                if(!confirmedLinks)throw fail('REBUILD_PREVIEW_REQUIRED');
                const changed=accountPlan.kind!=='unchanged';
                progress?.plan?.(['recheck',...(changed?['account-activation']:[]),'finish']);
                if(changed){
                    progress?.advance?.('account-activation',progressNodeName?.(accountPlan.nodeId));
                    await accountActivation.activate();
                }
                progress?.advance?.('finish');
                return result;
            }
            if(scopedNoOp){
                if(!confirmedLinks)throw fail('REBUILD_PREVIEW_REQUIRED');
                progress?.plan?.(['recheck',...(explicitAnchor&&d.clearRevertedDraft?['settle']:[]),'finish']);
                // No legacy activation check (it can repair runtime metadata),
                // staging, key persistence, settlement, or cache invalidation.
                // The token was rebuilt from fresh reads under the same locks.
                await checkSnapshot();
                await verify();
                if(explicitAnchor){
                    if(d.clearRevertedDraft)progress?.advance?.('settle');
                    await d.clearRevertedDraft?.(explicitAnchor);
                }
                progress?.advance?.('finish');
                return result;
            }
            if(ordinaryLifecycle?.activateMembership){
                if(!confirmedLinks||!clientAccepted)throw fail('REBUILD_PREVIEW_REQUIRED');
                progress?.advance?.('prepare');
                await d.prepareExtraClientPublication(lifecycle.change,lifecycle.relayMembership);
                const status=await ordinaryLifecycle.activateMembership({desired,removed,retirement,candidates,clientAccepted},d.finish);
                // The owning Apply callback must return normally and dispose
                // its transports before the lock can attest handback.
                return status==='applied'?result:{status};
            }
            if(serial||ordinaryLifecycle){
                if(!confirmedLinks)throw fail('REBUILD_PREVIEW_REQUIRED');
                progress?.advance?.('prepare');
                const outcome=await d.activateSerial({ids:nodes,linkVersion,before:ordinaryLifecycle?preimages:transitPreimages,after:candidates,coreIdentities,
                    ...(ordinaryLifecycle&&{lifecycle,anchorId:id(anchor),selectedMainTransition:ordinaryLifecycle.transition})},verify);
                // Return even a confirmed inverse normally through the owning
                // lock callback. The route classifies it only after handback.
                return outcome.status==='applied'?result:{...result,allowed:false,status:outcome.status,failure:outcome.failure,
                    ...(outcome.fencePredicate&&{fencePredicate:outcome.fencePredicate})};
            }
            const writeKeys=(!publicationChanged&&d.persistKeys)||(req.remove&&!explicitAnchor?.rebuildDelete&&d.markDelete);
            progress?.plan?.(['recheck',...Array(d.stagePair?pairs.size:0).fill('prepare'),'prepare',
                ...(writeKeys?['keys']:[]),...Array(pairs.size).fill('publish'),...Array(pairs.size).fill('verify'),
                ...(pairControllers?['controller','wait-paths']:[]),'settle','finish']);
            await checkSnapshot();
            if(!idleRelayProof&&!retire&&!req.remove&&!accepts&&!scoped&&!accountScope&&!removed.length&&!publicationChanged&&!pairControllers){
                await verify();
                await d.bindOrdinaryRecoveryStages?.(pairs);
            }
            await d.checkActivation?.(nodes,retirement,clientAccepted?{clientAccepted:true}:undefined);
            const checkConfirmedPreimages=async()=>{
                if(!clientAccepted&&!nodeRoutingOnly)return;
                await verify();
                await d.checkClientAuthority?.();
                for(const {nodeId,profile,config} of preimages){
                    if(!equal(await d.read(nodeId,profile,true),config))
                        throw fail(publicationChanged?'REBUILD_PUBLICATION_STALE':'REBUILD_PREVIEW_CHANGED');
                }
            };
            // Re-read after potentially slow host checks, before stage writes.
            await checkSnapshot();
            if(publicationChanged)await cascadePublication.preflight(session=>checkSnapshot(true,session));
            await checkConfirmedPreimages();
            await checkIpv6Fresh();
            await checkIdleRelayPreparation();
            if(publicationChanged){
                await checkSnapshot();
                await verify();
            }
            let index=0;
            await pairControllers?.inspect();
            if(d.stagePair) for(const [nodeId,pair] of pairs) {
                progress?.advance?.('prepare',progressNodeName?.(nodeId),++index,pairs.size);
                await verify(); await d.stagePair(nodeId,pair);
            }
            progress?.advance?.('prepare');
            if(nodeSelected||clientAccepted)await checkSnapshot();
            await checkConfirmedPreimages();
            await checkIpv6Fresh();
            await d.prepareActivation?.(nodes);
            if(nodeSelected||clientAccepted)await checkSnapshot();
            await checkConfirmedPreimages();
            await checkIpv6Fresh();
            if(writeKeys)progress?.advance?.('keys');
            await verify();
            // Every putPair rewrites MAIN, even when the generated JSON is unchanged.
            // Await the entire group's majority ACKs before keys or any live pair.
            let driftTicket;
            try { driftTicket=await beginMainWrite([...pairs.keys()],{source:'apply'}); }
            catch(error){
                if(!d.notePairMarkRefusal?.(error))throw error;
                await verify();
                return {...result,allowed:false,status:'not-dispatched'};
            }
            if(driftTicket)await verify();
            if(!publicationChanged)await d.persistKeys?.(verify);
            if(req.remove && !explicitAnchor?.rebuildDelete) await d.markDelete?.(req.linkId);
            // A connection loss is reported as failure even if only a restart
            // was missed. Never skip an unchanged profile pair on a retry.
            // The ordinary recovery observation does not attest BRIDGE inactivity.
            const observePublish=!idleRelayProof&&!retire&&!req.remove&&!accepts&&!scoped&&!accountScope&&!removed.length&&publishObservers.get(req);
            index=0;
            for(const [nodeId,pair] of pairs) {
                // Keep the original optional provenance capture gated by the
                // journal; do not add its pre-publication reads to opt-out Apply.
                if(progress)++index;
                progress?.advance?.('publish',progressNodeName?.(nodeId),index,pairs.size);
                await verify();
                await checkIdleRelayPreparation();
                if(index===1&&observePublish&&nodes.length<=128){
                    // Optional recovery provenance must not veto the admitted writer.
                    try{
                        const evidence=projectObservation({selector:req,nodes,target:targetDigest(desired,candidates)});
                        if(evidence)observePublish(evidence);
                    }catch{/* The original Apply proceeds without observation provenance. */}
                }
                await d.putPair(nodeId,pair);
            }
            index=0;
            for(const [nodeId,pair] of pairs) {
                progress?.advance?.('verify',progressNodeName?.(nodeId),++index,pairs.size);
                await verifyAppliedPair(d,nodeId,pair,driftTicket,progress);
                if(idleRelayProof)await d.checkIdleRelayBridgeInactive(nodeId);
            }
            if(!pairControllers)progress?.advance?.('settle');
            await verify();
            const finish=()=>d.finish({nodes,desired,removed,retirement,candidates,clientAccepted,
                ...(publicationChanged&&{publicationAccepted:true,checkPublicationSnapshot:session=>checkSnapshot(true,session)})});
            if(pairControllers)await pairControllers.publish(finish);
            else await finish();
            if(idleRelayProof)result.idleRelayPreparation={nodeId:req.nodeId,mainRestart:true};
            progress?.advance?.('finish');
            return result;
        });
    }); } catch (error) {
        if(!exactRemoval||removalStarted)throw error;
        const detail=error?.removalRefusal;
        if(typeof detail?.code==='string'&&detail.code===error.code&&typeof detail.nodeId==='string'&&/^[a-f0-9]{24}$/.test(detail.nodeId))
            return refuseRemoval(removalBlock(detail.code,detail.nodeId,detail.nodeName));
        throw beforeDeleteDispatch(error);
    }
}
async function verifyAppliedPair(d,nodeId,pair,driftTicket,progress) {
    let installedMain;
    for(const p of pair){
        const current=await d.read(nodeId,p.profile,false,p.config);
        if(!equal(current,p.config)){
            progress?.readbackMismatch?.();
            throw fail('REBUILD_READBACK_MISMATCH');
        }
        if(p.profile==='main')installedMain=current;
    }
    if(driftTicket)await confirmMainWrite(driftTicket,nodeId,installedMain,'readback');
}
module.exports={runRebuild,runRetireGraph,retirementScope,fingerprintLinks,componentFor,profilePreview,hasProtectedClientInbound,previewForError,deleteRefusedBeforeDispatch,defaultExitRefusedBeforeDispatch,exactRemovalRequest,liveScopedTransitionUnavailable,guardedTransitRefusal,portalIdentityRequired,peerIdentityRequired,isOrdinaryMembershipConsent,isOrdinaryScopedPreview,isCascadePublicationPreview,isRelayReservePreview,incidentLinkHintForError,exactScopedPreview,uniqueIncidentLink,unappliedDraft,installDraftLink,installDraftEndpoints};
