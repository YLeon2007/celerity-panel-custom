'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { appliedLink } = require('./rebuildAppliedLink');
const { keyEnvelopeField, linkSnapshot, linkSnapshotBytes } = require('./rebuildLinkSnapshot');

const VERSION = 'rebuild-short-link-scope-v2';
const COLLECTION = 'c3_rebuild_applied_profile_snapshots';
const UNPROVED = 'REBUILD_SHORT_LINK_SCOPE_UNPROVED';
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

function inventory(nodes, links) {
    const cards = index(nodes, rowId), edges = index(links, rowId);
    need(cards.size <= MAX && edges.size <= MAX);
    const machines = new Set(), addresses = new Set();
    const nodePins = [...cards].sort(byId).map(([id, card]) => {
        need(hex(id, 24) && card.type === 'xray' && card.active === true && card.useCustomConfig !== true &&
            ['portal', 'relay', 'bridge'].includes(card.cascadeRole) && typeof card.ip === 'string' && card.ip.trim() === card.ip && card.ip);
        const { machineId, sshHostKeySha256 } = mainCardIdentity(card);
        const address = card.ip.toLowerCase().replace(/\.$/, '');
        // Card-level aliases would allow a purportedly skipped member to
        // share the changed host's writer. Host admission still checks live identity.
        need(machineId && sshHostKeySha256 && !machines.has(machineId) && !addresses.has(address));
        machines.add(machineId);
        addresses.add(address);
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
    return { cards, edges, nodePins, scopeId: [...edges.keys()].sort()[0] };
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

// Call at verified settlement with complete independent readback pins and
// settled DB rows under the component fence. Never infer pins from candidates.
function createAppliedLinkScopeSnapshot({ nodes, links, observed, composition }) {
    const { cards, edges, nodePins, scopeId } = inventory(nodes, links);
    const profiles = observedProfiles(observed, cards);
    const pins = new Map(profiles.map(row => [slot(row), row.sha256]));
    const linkPins = [...edges].sort(byId).map(([, row]) => {
        need(confirmed.has(row.status) && (row.rebuildDesiredEdited === undefined || row.rebuildDesiredEdited === false));
        const descriptor = applied(row);
        need(pins.get(`${row.portalNode}:main`) === descriptor[2]);
        return [...descriptor, fingerprint(workingSnapshot(row)), options(row)];
    });
    return structuredClone({ _id: scopeId, version: VERSION, nodes: nodePins, links: linkPins, profiles,
        ...compositionHints(composition, cards) });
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
        const profilePins = observedProfiles(snapshot.profiles, cards);
        const changedProfiles = [], targets = [];
        const listener = `${source}:main`, dialer = `${target}:bridge`, suffix = linkId.slice(-8);
        for (const row of profilePins) {
            const key = slot(row), a = old.get(key).config, b = next.get(key).config;
            need(a && b && digest(json(a)) === row.sha256);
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
        return Object.freeze({ nodeIds: Object.freeze(nodeIds), changedProfiles: Object.freeze(changedProfiles), binding });
    } catch {
        throw fail();
    }
}

function createLinkScopeSnapshotStore({ Link }) {
    const db = Link.db;
    const store = () => db.collection(COLLECTION);
    const checkSession = session => need(session?.inTransaction() === true && session.client === db.getClient());
    const majority = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: TIMEOUT };
    return Object.freeze({
        // Called with the whole component's DB snapshot while the component
        // lock is held. A missing row leaves legacy evidence unavailable.
        async read({ nodes, links, session }) {
            try {
                const { scopeId } = inventory(nodes, links);
                if (session) checkSession(session);
                return await store().findOne({ _id: scopeId }, session ? { session, timeoutMS: TIMEOUT } : majority) ?? null;
            } catch {
                throw fail();
            }
        },
        // The existing settlement owns verification, fencing and commit.
        // observed must be independent host or authorized archive readback.
        async stage({ nodes, links, observed, composition, session }) {
            try {
                checkSession(session);
                const snapshot = createAppliedLinkScopeSnapshot({ nodes, links, observed, composition });
                const filter = { _id: snapshot._id }, read = { session, timeoutMS: TIMEOUT };
                const ack = await store().replaceOne(filter, snapshot, { ...read, upsert: true });
                need(ack.acknowledged === true && (ack.matchedCount === 1 && ack.upsertedCount === 0 ||
                    ack.matchedCount === 0 && ack.upsertedCount === 1 && ack.upsertedId === snapshot._id));
                need(equal(await store().findOne(filter, read), snapshot));
                checkSession(session);
                return snapshot;
            } catch {
                throw fail();
            }
        },
    });
}

module.exports = { createAppliedLinkScopeSnapshot, createLinkScopeSnapshotStore, linkScopeCompositionHints,
    priorLinkScopeComposition, planShortLinkScope, COLLECTION, UNPROVED };
