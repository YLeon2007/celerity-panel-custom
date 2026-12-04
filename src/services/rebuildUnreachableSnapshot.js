'use strict';

const { createHmac, randomBytes } = require('node:crypto');
const { mongo: { BSON, ObjectId } } = require('mongoose');

const MAX_LINKS = 2048, MAX_NODES = 128, MAX_BYTES = 16 * 1024 * 1024;
const ID = /^[a-f0-9]{24}(?![\s\S])/;
const id = value => value instanceof ObjectId ? value.toHexString() : value;
const validId = value => typeof value === 'string' && ID.test(value);
const fail = (code = 'REBUILD_UNREACHABLE_SCOPE_UNPROVED') => Object.assign(new Error(code), { code });
const need = condition => { if (!condition) throw fail(); };
const refProjection = { portalNode: 1, bridgeNode: 1, source: 1, target: 1, tunnelUuid: 1, rebuildApplied: 1 };
const cardProjection = Object.fromEntries([
    'name', 'ip', 'type', 'active', 'role', 'cascadeRole', 'useCustomConfig', 'port', 'aclRules', 'ssh',
    'machineId', 'sshHostKeySha256', 'xray.apiPort', 'xray.inboundTag', 'xray.extraInbounds.inboundTag', 'xray.extraInbounds.port',
].map(field => [field, 1]));

function consentLink(raw, row) {
    // Exact raw authority is kept separately. Across operator think time,
    // only the documented health publications may change without re-consent.
    // Never equate pending/error/retiring with the applied display statuses.
    if (row.active !== true || row.rebuildDelete === true || row.lifecycle != null ||
        row.tunnelTransport === 'kcp' || Object.hasOwn(row, 'rebuildKcpApplied') ||
        !['deployed', 'online', 'offline'].includes(row.status) ||
        !(row.mode == null || row.mode === 'reverse' || row.mode === 'forward')) return raw;
    const link = BSON.deserialize(raw, { promoteValues: false, bsonRegExp: true });
    // Canonicalize only health-owned top-level fields. Keep dates used by
    // business writers (including updatedAt), key order, BSON types and unknown fields.
    link.status = 'deployed';
    delete link.lastHealthCheck;
    delete link.latencyMs;
    delete link.lastError;
    if (row.mode === 'reverse') delete link.rebuildReverseObservation;
    return BSON.serialize(link);
}

function adjacency(row) {
    const pair = [id(row.portalNode), id(row.bridgeNode)];
    need(pair.every(validId) && pair[0] !== pair[1]);
    const refs = [...new Set([...pair, row.source, row.target, row.rebuildApplied?.listener].filter(value => value != null).map(id))];
    need(refs.every(validId));
    return refs;
}

// Never include observed health or arbitrary node secrets in the pin. Only
// scoped card/credential inputs and raw links needed by the planner are read.
// The complete link reference projection covers shared UUIDs and hidden
// incident/applied edges even when an ordinary active-only graph omits them.
function createUnreachableSnapshot({ Link, Node }) {
    const pinKey = randomBytes(32);
    return async function snapshot(linkId, { session } = {}) {
        const db = Link.db;
        need(validId(linkId) && db?.db && db === Node.db);
        const opts = { raw: true, collation: { locale: 'simple' }, timeoutMS: 5000,
            ...(session ? { session } : { readPreference: 'primary', readConcern: { level: 'majority' } }) };
        if (session) need(session.inTransaction() === true && session.client === db.getClient());
        let size = 0;
        async function read(model, filter, projection, limit) {
            const native = db.db.collection(model.collection.name);
            const rows = [];
            const cursor = native.find(filter, { ...opts, ...(projection && { projection }), sort: { _id: 1 }, limit: limit + 1, batchSize: 64 });
            for await (const raw of cursor) {
                need(Buffer.isBuffer(raw) && rows.length < limit && raw.length <= 1024 * 1024);
                size += raw.length;
                need(size <= MAX_BYTES);
                // Refuse deprecated Undefined, duplicate elements and other
                // images that would lose authority fields on default decoding.
                need(BSON.serialize(BSON.deserialize(raw, { promoteValues: false, bsonRegExp: true })).equals(raw));
                rows.push({ raw, row: BSON.deserialize(raw) });
            }
            need(rows.every(({ row }) => row._id instanceof ObjectId) && new Set(rows.map(({ row }) => id(row._id))).size === rows.length);
            return rows;
        }
        try {
            const inventory = await read(Link, {}, refProjection, MAX_LINKS);
            const anchor = inventory.find(({ row }) => id(row._id) === linkId)?.row;
            if (!anchor) throw fail('REBUILD_LINK_NOT_FOUND');
            const pair = [id(anchor.portalNode), id(anchor.bridgeNode)];
            const scope = new Set(adjacency(anchor)), links = new Set();
            const index = new Map();
            for (const { row } of inventory) {
                const entry = { row, refs: adjacency(row) };
                for (const ref of entry.refs) {
                    if (!index.has(ref)) index.set(ref, []);
                    index.get(ref).push(entry);
                }
            }
            for (const ref of scope) {
                for (const entry of index.get(ref) ?? []) {
                    if (links.has(entry.row._id)) continue;
                    links.add(entry.row._id);
                    for (const other of entry.refs) scope.add(other);
                    need(scope.size <= MAX_NODES);
                }
            }
            const rawLinks = await read(Link, { _id: { $in: [...links] } }, null, links.size);
            const rawNodes = await read(Node, { _id: { $in: [...scope].map(value => new ObjectId(value)) } }, cardProjection, scope.size);
            need(rawLinks.length === links.size && rawNodes.length === scope.size);
            const current = new Map(rawLinks.map(record => [id(record.row._id), record]));
            const cards = new Map(rawNodes.map(({ row }) => [id(row._id), row]));
            for (const { row } of inventory) {
                const live = current.get(id(row._id));
                if (live) need(JSON.stringify(adjacency(live.row)) === JSON.stringify(adjacency(row)) &&
                    live.row.tunnelUuid === row.tunnelUuid && live.row.rebuildApplied?.uuid === row.rebuildApplied?.uuid);
            }
            const before = current.get(linkId)?.raw;
            need(before && pair.every(key => cards.has(key)));
            // The digest is bound to private BSON bytes, via a process-local
            // key, so a ticket/intent never stores any credentials or profiles.
            const pin = createHmac('sha256', pinKey).update('unreachable-snapshot-v1\0');
            const consent = createHmac('sha256', pinKey).update('unreachable-consent-v1\0');
            for (const rows of [inventory, rawLinks, rawNodes]) {
                pin.update(`${rows.length}:`);
                consent.update(`${rows.length}:`);
                for (const { raw, row } of rows) {
                    pin.update(`${raw.length}:`).update(raw);
                    const bytes = rows === rawLinks ? consentLink(raw, row) : raw;
                    consent.update(`${bytes.length}:`).update(bytes);
                }
            }
            return { linkId, before, nodeIds: [...scope].sort(), inputDigest: pin.digest('hex'),
                consentDigest: consent.digest('hex'),
                graph: { links: inventory.map(({ row }) => current.get(id(row._id))?.row ?? row), nodes: [...cards.values()] },
                ends: pair.map((nodeId, index) => ({ nodeId, name: cards.get(nodeId).name, side: index === 0 ? 'source' : 'target', node: cards.get(nodeId) })) };
        } catch (error) {
            throw fail(error?.code === 'REBUILD_LINK_NOT_FOUND' ? error.code : undefined);
        }
    };
}

module.exports = { createUnreachableSnapshot };
