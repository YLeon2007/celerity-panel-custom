'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { appliedLink } = require('./rebuildAppliedLink');
const { keyEnvelopeField, linkSnapshot, linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { coreSnapshotReasonForScope, CORE_SNAPSHOT_UNKNOWN } = require('./rebuildCoreSnapshotStatus');

const VERSION = 'rebuild-short-link-scope-v2';
const COLLECTION = 'c3_rebuild_applied_profile_snapshots';
const UNPROVED = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
const reserveIdentityUnpinned = 'REBUILD_RESERVE_IDENTITY_UNPINNED';
const reserveSnapshotMissing = 'REBUILD_RESERVE_SNAPSHOT_MISSING';
const snapshotProfileMismatch = 'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH';
const snapshotAccountState = 'REBUILD_APPLIED_SNAPSHOT_ACCOUNT_STATE';
const reserveRefusals = new WeakMap();
const scopeRefusals = new WeakMap();
const predecessorProfileMismatch = 'predecessor-profile-mismatch';
const snapshotUnknowns = new WeakSet();
const PROFILES = ['main', 'bridge'];
const MAX = 128;
const TIMEOUT = 5000;
const confirmed = new Set(['deployed', 'online', 'offline']);
// Recompose these sparse fields exactly, including omission. Everything else
// must still match the settled working row. V1 is a single-path wire edit.
const EDIT_FIELDS = ['ipVersion', 'tunnelPort', 'dualStack', 'pathGroup', 'returnDelaySec',
    'realityDest', 'realitySni', 'realityShortIds', 'realityFingerprint'];
const fail = () => Object.assign(new Error(UNPROVED), { code: UNPROVED });
const need = condition => { if (!condition) throw fail(); };
const shortLinkScopeReason = error => scopeRefusals.get(error);
const digest = value => createHash('sha256').update(value).digest('hex');
const hex = (value, length) => typeof value === 'string' && value.length === length && /^[a-f0-9]+$/.test(value);
const rowId = row => String(row?._id);
const slot = ({ nodeId, profile }) => `${nodeId}:${profile}`;
const json = value => JSON.stringify(value);
const fingerprint = value => digest(linkSnapshotBytes(value));
const port = value => Number.isInteger(value) && value >= 1 && value <= 65535;
const byId = ([a], [b]) => a.localeCompare(b);

function index(rows, getKey) {
    need(Array.isArray(rows) && rows.length > 0 && rows.length <= MAX * 2);
    const result = new Map();
    for (const row of rows) {
        const key = getKey(row);
        need(!result.has(key));
        result.set(key, row);
    }
    return result;
}

function inspectCardIdentity(card) {
    // An explicitly empty legacy field is also unpinned. Do not normalize a
    // conflicting nonempty alternate, and never use this view as authority.
    const blank = value => value == null || value === '';
    const ssh = { ...card.ssh };
    const inspected = { ...card, ssh };
    if (blank(card.machineId) && blank(ssh.machineId)) inspected.machineId = ssh.machineId = null;
    if (blank(card.sshHostKeySha256) && blank(ssh.hostKeySha256)) inspected.sshHostKeySha256 = ssh.hostKeySha256 = null;
    return mainCardIdentity(inspected);
}

function inventory(nodes, links, inspectMissing = false) {
    const cards = index(nodes, rowId), edges = index(links, rowId);
    need(cards.size <= MAX && edges.size <= MAX);
    const machines = new Set(), addresses = new Set(), unpinned = [];
    const nodePins = [...cards].sort(byId).map(([id, card]) => {
        need(hex(id, 24) && card.type === 'xray' && card.active === true && card.useCustomConfig !== true &&
            ['portal', 'relay', 'bridge'].includes(card.cascadeRole) && typeof card.ip === 'string' && card.ip.trim() === card.ip && card.ip);
        const { machineId, sshHostKeySha256 } = inspectMissing ? inspectCardIdentity(card) : mainCardIdentity(card);
        const address = card.ip.toLowerCase().replace(/\.$/, '');
        // Card-level aliases would allow a purportedly skipped member to
        // share the changed host's writer. Host admission still checks live identity.
        need(!machines.has(machineId) && !addresses.has(address));
        addresses.add(address);
        if (machineId) machines.add(machineId);
        if (!machineId || !sshHostKeySha256) {
            need(inspectMissing);
            unpinned.push(card);
            return [id];
        }
        return [id, fingerprint({ ip: card.ip, ipv6: card.ipv6, sshPort: card.ssh?.port ?? 22,
            sshUser: card.ssh?.username ?? 'root', machineId, sshHostKeySha256, role: card.role, cascadeRole: card.cascadeRole })];
    });
    const peers = new Map([...cards.keys()].map(id => [id, []]));
    for (const [id, row] of edges) {
        const source = String(row.portalNode), target = String(row.bridgeNode);
        need(hex(id, 24) && source !== target && peers.has(source) && peers.has(target) && row.active === true &&
            (row.rebuildDelete == null || row.rebuildDelete === false) && row.lifecycle == null &&
            row.source === undefined && row.target === undefined);
        peers.get(source).push(target);
        peers.get(target).push(source);
    }
    const connected = new Set([nodePins[0][0]]);
    for (const id of connected) for (const peer of peers.get(id)) connected.add(peer);
    need(connected.size === cards.size);
    return { cards, edges, nodePins, unpinned, scopeId: [...edges.keys()].sort()[0] };
}

// This projection is display only. Do not turn arbitrary stored text (or an
// exception's message) into a label. The stock inventory already caps the list.
function reserveNodeName(value) {
    return typeof value === 'string' && value.length <= 80 && value.trim() === value &&
        /[\p{L}\p{Extended_Pictographic}]/u.test(value) &&
        /^(?:[\p{L}\p{M}\p{N}\p{Extended_Pictographic}\p{Emoji_Modifier} _().-]|\p{Regional_Indicator})+$/u.test(value) &&
        !/[a-f0-9]{24,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|\d{1,3}(?:\.\d{1,3}){3}/i.test(value) ? value : undefined;
}

async function checkReserveStock({ cards, edges }, proveStock) {
    // Other unusable DB evidence is not proof that pinning or capture will help.
    for (const row of edges.values()) {
        need(confirmed.has(row.status) && (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
        applied(row);
        options(row);
    }
    relayComposition(await proveStock(cards) ?? [], cards);
}

async function reserveRefusal(code, scope, proveStock) {
    await checkReserveStock(scope, proveStock);
    if (code !== reserveIdentityUnpinned) return snapshotRefusal(code);
    const error = Object.assign(new Error(code), { code });
    reserveRefusals.set(error, { code, names: [...new Set(scope.unpinned.map(card => reserveNodeName(card.name)).filter(Boolean))] });
    return error;
}

const reserveSnapshotRefusalFor = error => reserveRefusals.get(error);
function snapshotRefusal(code) {
    const error = Object.assign(new Error(code), { code });
    reserveRefusals.set(error, { code, names: [] });
    return error;
}
function snapshotWriteUnknown() {
    const error = fail();
    snapshotUnknowns.add(error);
    return error;
}
const isSnapshotWriteUnknown = error => snapshotUnknowns.has(error);

// Preview also has an earlier all-card machine gate. Diagnose that refusal
// without looking up a snapshot for an unpinned component.
async function reserveIdentityRefusal({ nodes, links }, proveStock) {
    try {
        const scope = inventory(nodes, links, true);
        if (scope.unpinned.length) return await reserveRefusal(reserveIdentityUnpinned, scope, proveStock);
    } catch { /* Corruption and other failed proof stay generic. */ }
    return fail();
}

function applied(row, { editingPort = false } = {}) {
    const expected = appliedLink(row), receipt = row.rebuildApplied;
    if (editingPort && receipt) expected.port = receipt.port;
    need(receipt && ['reverse', 'forward'].includes(expected.mode) && ['vless', 'vmess'].includes(expected.protocol) &&
        port(expected.port) && typeof expected.uuid === 'string' && /^\S+$/.test(expected.uuid) &&
        equal({ ...receipt, listener: String(receipt.listener) }, { ...expected, listener: String(expected.listener) }) &&
        equal(row.rebuildAppliedExit ?? null, row.rebuildExit ?? null) && hex(row.rebuildApplyEpoch, 32) &&
        hex(row.rebuildAppliedMainSha256, 64));
    return [rowId(row), row.rebuildApplyEpoch, row.rebuildAppliedMainSha256,
        fingerprint({ receipt, exit: row.rebuildAppliedExit, paths: row.rebuildAppliedPathGroup, kcp: row.rebuildKcpApplied })];
}

function options(row) {
    const entries = EDIT_FIELDS.filter(field => Object.hasOwn(row, field)).map(field => [field, row[field]]);
    for (const [field, value] of entries) {
        if (field === 'ipVersion') need(value === 4 || value === 6);
        else if (field === 'tunnelPort') need(port(value));
        else if (field === 'dualStack') need(typeof value === 'boolean');
        else if (field === 'returnDelaySec') need(Number.isInteger(value));
        else if (field === 'pathGroup') need(equal(value, require('./rebuildPathGroup').pathGroupFor(row)));
        else if (field === 'realitySni' || field === 'realityShortIds') {
            need(Array.isArray(value) && value.length <= MAX && value.every(s => typeof s === 'string' && s.length <= 1024));
        } else need(typeof value === 'string' && value.length <= 1024);
    }
    return entries;
}

// The applied tuple proves the old port, not family, path or REALITY options.
// Reuse other inputs only if the complete stock output matches observed bytes.
function appliedPortPredecessor(links, linkId) {
    need(links.filter(row => rowId(row) === linkId).length === 1);
    return links.map(row => {
        if (rowId(row) !== linkId) return row;
        const previous = row.rebuildApplied?.port;
        need(row.rebuildDesiredEdited === true && (row.status === 'pending' || confirmed.has(row.status)) &&
            row.mode === 'reverse' && ['none', 'reality'].includes(row.tunnelSecurity ?? 'none') &&
            (row.tunnelTransport ?? 'tcp') === 'tcp' && port(previous) && port(row.tunnelPort) && previous !== row.tunnelPort);
        applied(row, { editingPort: true });
        need(equal(require('./rebuildPathCutover').groupReceipt(row), row.rebuildAppliedPathGroup));
        return { ...row, tunnelPort: previous };
    });
}

function restore(row, entries) {
    need(Array.isArray(entries) && entries.every(pair => Array.isArray(pair) && pair.length === 2 && EDIT_FIELDS.includes(pair[0])));
    const previous = { ...row };
    for (const field of EDIT_FIELDS) delete previous[field];
    for (const [key, value] of entries) previous[key] = structuredClone(value);
    need(equal(options(previous), entries));
    if (Object.hasOwn(row, '_rebuildVless')) Object.defineProperty(previous, '_rebuildVless', { value: row._rebuildVless });
    return previous;
}

function workingSnapshot(row) {
    // Mongoose may increment __v on an array edit. The current full DB
    // snapshot still fences it, but it is not part of the applied wire input.
    const { __v, ...working } = linkSnapshot(row);
    return working;
}

function profileIndex(rows, cards) {
    const profiles = index(rows, row => {
        need(cards.has(row?.nodeId) && PROFILES.includes(row.profile));
        return slot(row);
    });
    need(profiles.size === cards.size * PROFILES.length);
    return profiles;
}

function observedProfiles(rows, cards) {
    const profiles = profileIndex(rows, cards);
    return [...profiles.values()].sort((a, b) => slot(a).localeCompare(slot(b))).map(({ nodeId, profile, sha256 }) => {
        need(hex(sha256, 64));
        return { nodeId, profile, sha256 };
    });
}

function relayComposition(rows, cards) {
    need(Array.isArray(rows) && rows.length <= cards.size);
    const seen = new Set();
    return rows.map(state => {
        const node = String(state.node);
        const { tproxyPort, secretRevision, activePathKey } = state;
        const routeGroup = state.routeGroup == null ? null : String(state.routeGroup);
        need(cards.get(node)?.cascadeRole === 'relay' && !seen.has(node) &&
            state.status === 'installed' && state.desiredState === 'installed' &&
            state.routingMode === 'follow-relay' && state.routingVersion === 1 &&
            port(tproxyPort) && Number.isSafeInteger(secretRevision) && secretRevision >= 1 &&
            (routeGroup === null || hex(routeGroup, 24)) &&
            (activePathKey == null || typeof activePathKey === 'string' && activePathKey.length <= 1024));
        seen.add(node);
        return { node, status: 'installed', desiredState: 'installed', routingMode: 'follow-relay',
            routingVersion: 1, tproxyPort, secretRevision, routeGroup, activePathKey: activePathKey ?? null };
    }).sort((a, b) => a.node.localeCompare(b.node));
}

function compositionHints({ dialerVersions = new Map(), bridgesWithClientInbound = new Set(), followRelayStates = [] } = {}, cards) {
    need(dialerVersions instanceof Map && [...dialerVersions].every(([id, version]) => cards.has(id) &&
        typeof version === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(version) && version.trim() === version));
    need(bridgesWithClientInbound instanceof Set && [...bridgesWithClientInbound].every(id => cards.get(id)?.cascadeRole === 'bridge'));
    return { versions: [...dialerVersions].sort(byId), bridgeClientIds: [...bridgesWithClientInbound].sort(),
        followRelayStates: relayComposition(followRelayStates, cards) };
}

// DIRECT Install can leave a source link's pre-Install MAIN receipt in Mongo.
// Reproduce the one stock MAIN-only transformation from that pinned image.
// Both the normal composer and the installer must describe the same result.
function proveInstalledMain({ row, cards, sourcePins, composition, candidates, rawPins }) {
    const { nodeId, profile, sha256 } = row;
    const states = composition.followRelayStates ?? [];
    const state = states.find(entry => String(entry.node) === nodeId);
    const priorPins = sourcePins.get(nodeId);
    need(profile === 'main' && cards.get(nodeId)?.cascadeRole === 'relay' && state &&
        state.routeGroup == null && state.activePathKey == null && priorPins?.length);

    const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    const { composeRebuildProfiles } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
    const { composeRebuildRelayPair } = require('./rebuildRelayInstallSteps');
    try {
        const graph = compileRebuildGraph(composition);
        const baseline = profileIndex(composeRebuildProfiles({ ...composition,
            followRelayStates: states.filter(entry => entry !== state) }), cards);
        const bridgeSlot = `${nodeId}:bridge`;
        const main = json(baseline.get(slot(row)).config), bridge = json(baseline.get(bridgeSlot).config);
        const mainSha256 = digest(main), bridgeSha256 = digest(bridge);
        need(priorPins.every(pin => pin === mainSha256) && rawPins.get(bridgeSlot) === bridgeSha256);
        const installed = composeRebuildRelayPair({ main, bridge }, {
            nodeId, tproxyPort: state.tproxyPort, carryDomain: graph.byNodeId.get(nodeId).carryDomain,
            controlPlaneAddresses: [...composition.controlPlaneAddresses].sort(), mainSha256, bridgeSha256,
        });
        need(installed.bridge === undefined && digest(installed.main) === sha256 &&
            installed.main === `${json(candidates.get(slot(row)).config)}\n`);
        return mainSha256;
    } catch {
        throw fail();
    }
}

// Call at verified settlement with complete independent readback pins and
// settled DB rows under the component fence. Never infer pins from candidates.
function createAppliedLinkScopeSnapshot({ nodes, links, observed, composition, candidates, retainedSourcePins = new Map(),
    priorPortLinkId, diagnoseMismatch = false }) {
    if (priorPortLinkId !== undefined) links = appliedPortPredecessor(links, priorPortLinkId);
    const { cards, edges, nodePins, scopeId } = inventory(nodes, links);
    for (const row of edges.values()) {
        need(rowId(row) === priorPortLinkId || confirmed.has(row.status) &&
            (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
        applied(row);
        options(row);
    }
    const profiles = observedProfiles(observed, cards);
    const pins = new Map(profiles.map(row => [slot(row), row.sha256]));
    const candidateBySlot = candidates && profileIndex(candidates, cards);
    const sourcePins = new Map();
    for (const row of edges.values()) {
        const source = String(row.portalNode);
        if (!sourcePins.has(source)) sourcePins.set(source, []);
        sourcePins.get(source).push(row.rebuildAppliedMainSha256);
    }
    const installed = new Map();
    if (candidateBySlot) for (const row of profiles) {
        if (digest(json(candidateBySlot.get(slot(row)).config)) === row.sha256) continue;
        let base;
        try {
            base = proveInstalledMain({ row, cards, sourcePins, composition, candidates: candidateBySlot, rawPins: pins });
        } catch (error) {
            // Both the ordinary image and the only supported installed MAIN
            // predecessor failed to match the independently observed bytes.
            if (diagnoseMismatch) throw snapshotRefusal(snapshotProfileMismatch);
            throw error;
        }
        row.installBaseMainSha256 = base;
        installed.set(row.nodeId, base);
    }
    const linkPins = [...edges].sort(byId).map(([, row]) => {
        const descriptor = applied(row);
        need((retainedSourcePins.get(rowId(row)) ?? installed.get(String(row.portalNode)) ?? pins.get(`${row.portalNode}:main`)) === descriptor[2]);
        return [...descriptor, fingerprint(workingSnapshot(row)), options(row)];
    });
    return structuredClone({ _id: scopeId, version: VERSION, nodes: nodePins, links: linkPins, profiles,
        ...compositionHints(composition, cards), ...(priorPortLinkId !== undefined && { capturedPredecessor: true }) });
}

function linkScopeCompositionHints(snapshot) {
    need(snapshot?.version === VERSION && Array.isArray(snapshot.versions) && Array.isArray(snapshot.bridgeClientIds) &&
        Array.isArray(snapshot.followRelayStates));
    return { dialerVersions: new Map(snapshot.versions), bridgesWithClientInbound: new Set(snapshot.bridgeClientIds),
        followRelayStates: snapshot.followRelayStates };
}

// The caller runs the stock composer with the same prepared settings and
// private keys. A reconstructed input gains authority only if its complete
// output matches the separately stored profile pins in planShortLinkScope.
function priorLinkScopeComposition({ snapshot, composition, linkId }) {
    try {
        const receipt = snapshot?.version === VERSION && snapshot.links?.find(row => row[0] === linkId);
        need(receipt && composition.links.filter(row => rowId(row) === linkId).length === 1);
        return { ...composition, links: composition.links.map(row => rowId(row) === linkId ? restore(row, receipt[5]) : row) };
    } catch {
        throw fail();
    }
}

function samePrepared(raw, prepared) {
    const { [keyEnvelopeField]: envelope, rebuildApplied, rebuildAppliedExit, classicLifecycleGrant, ...working } = workingSnapshot(raw);
    return equal(working, workingSnapshot(prepared));
}

function onlyArtifact(before, after, section, tag) {
    const a = before[section], b = after[section];
    need(Array.isArray(a) && Array.isArray(b) && a.length === b.length);
    const i = a.findIndex(row => row.tag === tag);
    need(i >= 0 && b[i]?.tag === tag && a.filter(row => row.tag === tag).length === 1 &&
        b.filter(row => row.tag === tag).length === 1);
    const projected = { ...before, [section]: a.map((row, index) => index === i ? b[i] : row) };
    need(json(projected) === json(after));
}

// Pure planning seam. Pass the entire DB/lock component and both complete
// stock compositions. Consumers may open transports only for plan.nodeIds.
// Guards and rollback on those hosts still consume independently read bytes.
function planShortLinkScope({ nodes, links, linkId, previous, current, before, after, snapshot, transition }) {
    try {
        const { cards, edges, nodePins, scopeId } = inventory(nodes, links);
        const anchor = edges.get(linkId);
        need(anchor && snapshot?.version === VERSION && snapshot._id === scopeId && equal(snapshot.nodes, nodePins) &&
            (anchor.rebuildDesiredEdited === true || anchor.rebuildDesiredEdited === undefined && anchor.status === 'pending'));
        const source = String(anchor.portalNode), target = String(anchor.bridgeNode);
        need(['portal', 'relay'].includes(cards.get(source).cascadeRole) && cards.get(target).cascadeRole === 'bridge' &&
            appliedLink(anchor).mode === 'reverse' && (anchor.tunnelTransport ?? 'tcp') === 'tcp' &&
            ['none', 'tls', 'reality'].includes(anchor.tunnelSecurity ?? 'none') &&
            (transition || anchor.dualStack !== true && anchor.rebuildAppliedPathGroup === undefined) &&
            !links.some(row => String(row.portalNode) === target));
        need(snapshot.links?.length === edges.size && equal(nodePins, inventory(previous.nodes, previous.links).nodePins) &&
            equal(nodePins, inventory(current.nodes, current.links).nodePins));
        const past = index(previous.links, rowId), desired = index(current.links, rowId);
        need(past.size === edges.size && desired.size === edges.size);
        const hints = { versions: snapshot.versions, bridgeClientIds: snapshot.bridgeClientIds,
            followRelayStates: snapshot.followRelayStates };
        need(equal(hints, compositionHints(previous, cards)) && equal(hints, compositionHints(current, cards)));
        for (const [i, [id, row]] of [...edges].sort(byId).entries()) {
            const evidence = snapshot.links[i];
            const selected = id === linkId;
            need(evidence?.length === 6 && equal(evidence.slice(0, 4), applied(row,{editingPort:selected&&!!transition})));
            const pastRaw = selected ? restore(row, evidence[5]) : row;
            if (!selected) need(confirmed.has(row.status) && (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
            if (selected && row.tunnelSecurity !== 'reality') {
                const realityOptions = settings => options(settings).filter(([key]) => key.startsWith('reality'));
                need(equal(realityOptions(pastRaw), realityOptions(row)));
            }
            need(fingerprint(workingSnapshot(pastRaw)) === evidence[4] && equal(options(pastRaw), evidence[5]) &&
                samePrepared(pastRaw, past.get(id)) && samePrepared(row, desired.get(id)) &&
                equal(past.get(id)._rebuildVless, desired.get(id)._rebuildVless));
        }
        const old = profileIndex(before, cards), next = profileIndex(after, cards);
        const snapshotProfiles = profileIndex(snapshot.profiles, cards);
        const profilePins = observedProfiles(snapshot.profiles, cards);
        const retainedRawProfiles = {};
        const changedProfiles = [], targets = [];
        const listener = `${source}:main`, dialer = `${target}:bridge`, suffix = linkId.slice(-8);
        for (const row of profilePins) {
            const key = slot(row), a = old.get(key).config, b = next.get(key).config;
            const installBase = snapshotProfiles.get(key).installBaseMainSha256;
            if (installBase !== undefined) {
                const outgoing = [...edges.values()].filter(edge => String(edge.portalNode) === row.nodeId);
                need(row.profile === 'main' && hex(installBase, 64) && installBase !== row.sha256 &&
                    cards.get(row.nodeId).cascadeRole === 'relay' && hints.followRelayStates.some(state => state.node === row.nodeId) &&
                    outgoing.length && outgoing.every(edge => edge.rebuildAppliedMainSha256 === installBase) &&
                    digest(`${json(a)}\n`) === row.sha256 && json(a) === json(b));
                retainedRawProfiles[key] = row.sha256;
                continue;
            }
            need(a && b);
            if (digest(json(a)) !== row.sha256) {
                const error = fail();
                scopeRefusals.set(error, predecessorProfileMismatch);
                throw error;
            }
            const sha256 = digest(json(b));
            if (sha256 === row.sha256) continue;
            if (transition) need(transition.familyRestarts.some(step => slot(step) === key));
            else if (key === listener) onlyArtifact(a, b, 'inbounds', `rebuild-rp-conn-${suffix}`);
            else if (key === dialer) onlyArtifact(a, b, 'outbounds', `rebuild-rp-dial-${suffix}`);
            else throw fail();
            changedProfiles.push(Object.freeze({ nodeId: row.nodeId, profile: row.profile }));
            targets.push([key, sha256]);
        }
        const nodeIds = [...new Set(changedProfiles.map(row => row.nodeId))].sort();
        if (transition) need(nodeIds.length && changedProfiles.length === transition.familyRestarts.length);
        const binding = fingerprint({ version: VERSION, linkId, snapshot, targets });
        return Object.freeze({ nodeIds: Object.freeze(nodeIds), changedProfiles: Object.freeze(changedProfiles),
            retainedRawProfiles: Object.freeze(retainedRawProfiles), binding });
    } catch (error) {
        if (shortLinkScopeReason(error)) throw error;
        throw fail();
    }
}

// Reattestation cannot reconstruct arbitrary desired edits or infer a legacy
// applied edge. Reserve Save is the one proven projection: its draft marker
// and owned pending rows are not installed inputs (stock reserve uses it too).
function coreScopeLinks(snapshot, nodes, links) {
    need(snapshot?.version === VERSION && snapshot.capturedPredecessor === undefined);
    const scope = inventory(nodes, links);
    need(snapshot._id === scope.scopeId && equal(snapshot.nodes, scope.nodePins) && snapshot.links?.length === scope.edges.size);
    const hints = linkScopeCompositionHints(snapshot);
    need(equal(compositionHints(hints, scope.cards), { versions: snapshot.versions,
        bridgeClientIds: snapshot.bridgeClientIds, followRelayStates: snapshot.followRelayStates }));
    observedProfiles(snapshot.profiles, scope.cards);
    return [...scope.edges].sort(byId).map(([id, live], index) => {
        const variants = [live];
        if (live.rebuildRelayReserve != null || live.rebuildAppliedRelayReserve != null) {
            const appliedRow = { ...live };
            if (live.rebuildAppliedRelayReserve != null) appliedRow.rebuildRelayReserve = live.rebuildAppliedRelayReserve;
            else delete appliedRow.rebuildRelayReserve;
            variants.push(appliedRow);
            if (live.rebuildAppliedRelayReserve == null) variants.push({ ...appliedRow, rebuildRelayReserve: null });
        }
        const receipt = snapshot.links[index];
        need(receipt?.length === 6 && equal(receipt.slice(0, 4), applied(live)));
        const settled = variants.find(row => fingerprint(workingSnapshot(row)) === receipt[4] && equal(options(row), receipt[5]));
        need(settled);
        return settled;
    });
}

function snapshotProfileEvidence(snapshot) {
    const { generation, coreIdentities, ...evidence } = snapshot;
    if (Object.hasOwn(snapshot, 'generation')) need(hex(generation, 32));
    if (Object.hasOwn(snapshot, 'coreIdentities')) {
        need(hex(generation, 32) && Array.isArray(coreIdentities) && Array.isArray(snapshot.nodes) &&
            coreIdentities.length === snapshot.nodes.length && Array.isArray(snapshot.versions));
        const versions = new Map(snapshot.versions);
        need(coreIdentities.every((row, i) => {
            if (!Array.isArray(row) || row.length !== 2) return false;
            const [id, core] = row;
            return hex(id, 24) && id === snapshot.nodes[i]?.[0] && core && Object.getPrototypeOf(core) === Object.prototype &&
                Object.keys(core).length === 2 && hex(core.digest, 64) && typeof core.version === 'string' &&
                /^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(core.version) && (!versions.has(id) || versions.get(id) === core.version);
        }));
    }
    return evidence;
}

// The held reserve planner must first prove both stock preimages (or the
// current shared preimage on Remove) and build the successors with the normal
// snapshot constructor and exact profile bytes. This is the independent
// membership/receipt check at the atomic persistence boundary, not a composer.
function checkBusyReserveSnapshotPartition({ records, nodes, links, profiles, plan, split, predecessor }) {
    const cards = index(nodes, rowId), edges = index(links, rowId);
    const pins = profileIndex(profiles, cards);
    need(Array.isArray(records) && records.length === (split ? 2 : 1));
    const seenNodes = new Set(), seenLinks = new Set();
    for (const record of records) {
        need(record?.version === VERSION && Array.isArray(record.nodes) && Array.isArray(record.links));
        const take = (tuples, source, seen) => tuples.map(tuple => {
            need(Array.isArray(tuple) && source.has(tuple[0]) && !seen.has(tuple[0]));
            seen.add(tuple[0]);
            return source.get(tuple[0]);
        });
        const componentNodes = take(record.nodes, cards, seenNodes);
        const componentLinks = take(record.links, edges, seenLinks);
        const scope = inventory(componentNodes, componentLinks);
        const anchor = scope.edges.get(plan.linkId);
        need(record._id === scope.scopeId && equal(record.nodes, scope.nodePins));
        if (split) {
            // Exactly one component contains the portal anchor and the other
            // contains the busy DIRECT relay. Neither is a detached idle card.
            need(Boolean(anchor) !== scope.cards.has(plan.directNodeId));
            if (!anchor) need(componentLinks.some(row => String(row.portalNode) === plan.directNodeId));
        }
        const observed = profileIndex(record.profiles, scope.cards);
        need(equal(record.profiles.map(slot), [...observed.keys()].sort((a, b) => a.localeCompare(b))));
        for (const [key, pin] of observed) {
            need(hex(pin.sha256, 64) && pin.sha256 === pins.get(key).sha256);
            if (pin.installBaseMainSha256 !== undefined) need(pin.profile === 'main' &&
                hex(pin.installBaseMainSha256, 64) && pin.installBaseMainSha256 !== pin.sha256 &&
                scope.cards.get(pin.nodeId).cascadeRole === 'relay');
        }
        const hints = linkScopeCompositionHints(record);
        need(equal(compositionHints(hints, scope.cards), { versions: record.versions, bridgeClientIds: record.bridgeClientIds,
            followRelayStates: record.followRelayStates }));
        if (scope.cards.has(plan.directNodeId)) need(record.followRelayStates.some(row => row.node === plan.directNodeId &&
            row.routeGroup === null && (row.activePathKey === null || row.activePathKey === '')));
        need([...scope.edges].sort(byId).every(([id, row], i) => {
            let variants = [row];
            const source = observed.get(`${row.portalNode}:main`);
            // Detached records have the ordinary source-MAIN receipt. The
            // shared image may retain an untouched link's old source receipt
            // while the reserve overlay changes MAIN; its exact row pin is
            // still compared below. Owned reserve artifacts have no such gap.
            if (split || id === plan.linkId || plan.ownedLinkIds.includes(id)) {
                need(row.rebuildAppliedMainSha256 === (source.installBaseMainSha256 ?? source.sha256));
            }
            if (predecessor && id === plan.linkId) {
                need(confirmed.has(row.status) && row.rebuildDesiredEdited !== true ||
                    row.status === 'pending' && row.rebuildDesiredEdited === true);
                const projected = { ...row };
                delete projected.rebuildRelayReserve;
                variants = split ? [projected, { ...projected, rebuildRelayReserve: null }]
                    : [{ ...projected, rebuildRelayReserve: row.rebuildAppliedRelayReserve }];
            } else {
                need(confirmed.has(row.status) && (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
            }
            return variants.some(candidate => equal(record.links[i], [...applied(candidate),
                fingerprint(workingSnapshot(candidate)), options(candidate)]));
        }));
    }
    need(seenNodes.size === cards.size && seenLinks.size === edges.size);
}

function createLinkScopeSnapshotStore({ Link }) {
    const db = Link.db;
    const store = () => db.collection(COLLECTION);
    const checkSession = session => need(session?.inTransaction() === true && session.client === db.getClient());
    const majority = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: TIMEOUT };
    return Object.freeze({
        // Called with the whole component's DB snapshot while the component
        // lock is held. A missing row leaves legacy evidence unavailable.
        async read({ nodes, links, session, proveReserveStock }) {
            let scope, record;
            try {
                scope = inventory(nodes, links, Boolean(proveReserveStock));
                if (session) checkSession(session);
                if (!scope.unpinned.length) record = await store().findOne({ _id: scope.scopeId },
                    session ? { session, timeoutMS: TIMEOUT } : majority);
            } catch {
                throw fail();
            }
            // An update may have refused precisely because there was no
            // previous snapshot. Do not allow missing-snapshot capture to
            // conceal that generation-bound refusal.
            if (!scope.unpinned.length && db.db) {
                const reason = await coreSnapshotReasonForScope(db, { _id: scope.scopeId, generation: record?.generation }, session)
                    .catch(() => CORE_SNAPSHOT_UNKNOWN);
                if (reason) throw snapshotRefusal(reason);
            }
            // A rejected lookup (or a result other than native Mongo's null)
            // is never evidence of absence. Existing callers keep their shape.
            let refusal;
            try {
                if (scope.unpinned.length) refusal = await reserveRefusal(reserveIdentityUnpinned, scope, proveReserveStock);
                else if (record === null && proveReserveStock) refusal = await reserveRefusal(reserveSnapshotMissing, scope, proveReserveStock);
            } catch (error) {
                if (record === null && reserveSnapshotRefusalFor(error)?.code === snapshotAccountState) throw error;
                throw fail();
            }
            if (refusal) throw refusal;
            need(record === null || record && typeof record === 'object' && !Array.isArray(record));
            return record;
        },
        // The existing settlement owns verification, fencing and commit.
        // observed must be independent host or authorized archive readback.
        async stage({ nodes, links, observed, composition, candidates, session, insertOnly = false, priorPortLinkId,
            appliedPredecessor }) {
            try {
                checkSession(session);
                const evidence = createAppliedLinkScopeSnapshot({ nodes, links, observed, composition, candidates, priorPortLinkId });
                const filter = { _id: evidence._id }, read = { session, timeoutMS: TIMEOUT };
                const previous = await store().findOne(filter, read);
                need(previous === null || previous && typeof previous === 'object' && !Array.isArray(previous));
                if (appliedPredecessor !== undefined) {
                    need(!insertOnly && priorPortLinkId === undefined && previous && equal(previous, appliedPredecessor));
                }
                if (db.db) {
                    const reason = await coreSnapshotReasonForScope(db, { ...filter, generation: previous?.generation }, session)
                        .catch(() => CORE_SNAPSHOT_UNKNOWN);
                    if (reason) throw snapshotRefusal(reason);
                }
                if (!insertOnly && previous) {
                    const oldEvidence = snapshotProfileEvidence(previous);
                    if (previous.generation && equal(oldEvidence, evidence)) {
                        // A repeated observation does not supersede an existing core proof.
                        need(equal(await store().findOne(filter, read), previous));
                        checkSession(session);
                        return previous;
                    }
                    // Capture must not discard a core proof. A guarded Apply
                    // may publish a successor from its exact admitted preimage,
                    // but changed profiles do not inherit the old attestation.
                    need(!Object.hasOwn(previous, 'coreIdentities') || appliedPredecessor !== undefined);
                }
                const snapshot = { ...evidence, generation: randomBytes(16).toString('hex') };
                if (insertOnly) {
                    need(previous === null);
                    const ack = await store().insertOne(snapshot, read);
                    need(ack.acknowledged === true && ack.insertedId === snapshot._id);
                } else {
                    const ack = await store().replaceOne(filter, snapshot, { ...read, upsert: true });
                    need(ack.acknowledged === true && (ack.matchedCount === 1 && ack.upsertedCount === 0 ||
                        ack.matchedCount === 0 && ack.upsertedCount === 1 && ack.upsertedId === snapshot._id));
                }
                need(equal(await store().findOne(filter, read), snapshot));
                checkSession(session);
                return snapshot;
            } catch (error) {
                if (reserveSnapshotRefusalFor(error)) throw error;
                throw fail();
            }
        },
    });
}

module.exports = { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, linkScopeCompositionHints,
    priorLinkScopeComposition, planShortLinkScope, checkBusyReserveSnapshotPartition, reserveIdentityRefusal, reserveSnapshotRefusalFor, reserveSnapshotMissing,
    snapshotProfileMismatch, snapshotAccountState, snapshotRefusal, snapshotWriteUnknown, isSnapshotWriteUnknown, appliedPortPredecessor,
    shortLinkScopeReason, predecessorProfileMismatch, coreScopeLinks, snapshotProfileEvidence, COLLECTION, UNPROVED };
