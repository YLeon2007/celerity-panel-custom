'use strict';

const { isDeepStrictEqual: equal } = require('node:util');

const cascadePublicationField = 'rebuildAppliedCascadePortal';
const id = row => String(row?._id ?? row);
const fail = code => Object.assign(new Error(code), { code });
const invalid = () => fail('REBUILD_PUBLICATION_INVALID');
const stale = () => fail('REBUILD_PUBLICATION_STALE');
const unsupported = () => fail('REBUILD_PUBLICATION_UNSUPPORTED');
const configuredForPublication = node => Object.hasOwn(node, 'cascadePortal') || Object.hasOwn(node, cascadePublicationField);
const objectId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const exactKeys = (row, keys) => row && Object.getPrototypeOf(row) === Object.prototype &&
    Object.keys(row).length === keys.length && keys.every(key => Object.hasOwn(row, key));
const safeString = (text, max) => typeof text === 'string' && text.length > 0 && text.length <= max &&
    !/[\p{Cc}\p{Bidi_Control}\p{Cs}\u2028\u2029]/u.test(text) && text === text.trim();

// Apply checks the public projection independently. A malformed persisted
// preimage must neither be displayed nor silently treated as legacy absence.
function validateSnapshot(value) {
    if (!exactKeys(value, ['schema', 'settings', 'exits']) || value.schema !== 1 || !Array.isArray(value.exits)) throw invalid();
    const { settings, exits } = value;
    if (!exactKeys(settings, ['publishMode', 'balancerStrategy', 'fallback', 'probeUrl', 'probeInterval']) ||
        !['single', 'perExit', 'both'].includes(settings.publishMode) ||
        !['random', 'leastPing', 'leastLoad'].includes(settings.balancerStrategy) ||
        !['direct', 'block'].includes(settings.fallback) || !safeString(settings.probeUrl, 255) ||
        !safeString(settings.probeInterval, 7) || !/^\d{1,5}(ms|s|m|h)$/.test(settings.probeInterval)) throw invalid();
    const url = URL.parse(settings.probeUrl);
    if (!url || !settings.probeUrl.startsWith('https://') || url.username || url.password) throw invalid();
    const linkIds = new Set();
    let previous = 0;
    for (const exit of exits) {
        if (!exactKeys(exit, ['linkId', 'bridgeId', 'routeId', 'label', 'publishInSubscription', 'includeInBalancer']) ||
            !objectId(exit.linkId) || !objectId(exit.bridgeId) || linkIds.has(exit.linkId) ||
            !Number.isInteger(exit.routeId) || exit.routeId <= previous || exit.routeId > 4095 || !safeString(exit.label, 64) ||
            typeof exit.publishInSubscription !== 'boolean' || typeof exit.includeInBalancer !== 'boolean') throw invalid();
        linkIds.add(exit.linkId);
        previous = exit.routeId;
    }
    return structuredClone(value);
}

// Keep the peer planner lazy so a legacy estate has no publication dependency.
function captureCascadePublication(nodes, links, { removing = false, plan } = {}) {
    if (!nodes.some(configuredForPublication)) return;
    if (removing) throw unsupported();
    const cards = [...nodes].sort((a, b) => id(a).localeCompare(id(b)));
    const binding = [], changes = [];
    for (const node of cards.filter(configuredForPublication)) {
        const nodeId = id(node), tag = node.xray?.inboundTag || 'vless-in';
        if (!objectId(nodeId) || node.type !== 'xray' || node.active !== true || node.cascadeRole !== 'portal' ||
            (node.role ?? 'portal') !== 'portal' || node.useCustomConfig) throw unsupported();
        const before = Object.hasOwn(node, cascadePublicationField) ? validateSnapshot(node[cascadePublicationField]) : null;
        let after = null;
        if (Object.hasOwn(node, 'cascadePortal')) {
            if (!node.cascadePortal) throw invalid();
            plan ??= require('./rebuildCascadePublication').planCascadePublication;
            after = validateSnapshot(plan(node, nodes, links));
        }
        const draft = Object.hasOwn(node, 'cascadePortal') ? structuredClone(node.cascadePortal) : null;
        binding.push({ nodeId, tag, draft, before, after });
        if (!equal(before, after)) changes.push({ nodeId, tag, before, after, card: node });
    }
    const roster = cards.map(node => [id(node), node.name, node.cascadeRole, node.role, node.type, node.active, node.useCustomConfig]);
    return { binding: [binding, roster], changes };
}

function publicationQuery(Node, filter, session) {
    // With only _id and a +path, Mongoose drops the forced field.
    const query = Node.find(filter).select(`_id active type cascadeRole +${cascadePublicationField}`).read('primary').maxTimeMS(5000);
    return (session ? query.session(session) : query.readConcern('majority')).lean();
}

async function verifyCascadePublication(Node, changes, session) {
    const rows = await publicationQuery(Node, { _id: { $in: changes.map(change => change.card._id) } }, session);
    const byId = new Map(rows.map(row => [id(row), row]));
    for (const { nodeId, after } of changes) {
        const row = byId.get(nodeId);
        if (row?.active !== true || row.type !== 'xray' || row.cascadeRole !== 'portal' ||
            (after === null ? Object.hasOwn(row, cascadePublicationField) : !equal(row[cascadePublicationField], after))) throw stale();
    }
}

async function settleCascadePublication(Node, changes, session) {
    if (!session?.inTransaction() || !changes.length) throw unsupported();
    for (const { card, after } of changes) {
        const exact = key => Object.hasOwn(card, key) ? { $exists: true, $eq: card[key] } : { $exists: false };
        const filter = { _id: card._id, active: true, type: 'xray', cascadeRole: 'portal', useCustomConfig: { $ne: true },
            cascadePortal: exact('cascadePortal'), [cascadePublicationField]: exact(cascadePublicationField) };
        const update = after === null ? { $unset: { [cascadePublicationField]: '' } } : { $set: { [cascadePublicationField]: after } };
        // The captured lean BSON value is the preimage. Avoid casting nested
        // defaults into the comparison or using a public card-update path.
        const result = await Node.collection.updateOne(filter, update, { session });
        if (result?.acknowledged !== true || result.matchedCount !== 1 || result.modifiedCount !== 1) throw stale();
    }
    await verifyCascadePublication(Node, changes, session);
}

async function preflightCascadePublication(db, inspect) {
    const session = await db.startSession();
    try {
        if (typeof session.transaction?.transition !== 'function') throw unsupported();
        session.startTransaction({ readConcern: { level: 'snapshot' }, readPreference: 'primary' });
        await inspect(session);
    } catch (error) {
        if (error?.code === 'REBUILD_PUBLICATION_STALE' || error?.code === 'REBUILD_LOCK_LOST') throw error;
        throw unsupported();
    } finally {
        await session.endSession();
    }
}

module.exports = { cascadePublicationField, configuredForPublication, captureCascadePublication,
    preflightCascadePublication, settleCascadePublication, verifyCascadePublication };
