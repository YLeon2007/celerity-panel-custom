'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { mongo: { BSON }, Types: { ObjectId } } = require('mongoose');
const { prepareRebuildDraft, isChainDraftField } = require('./rebuildDraftLink');
const { assertRelayExitDraftsAllowed } = require('./rebuildExtraInboundExitStore');
const { id, assertExitsUnused } = require('./rebuildExit');
const { componentFor } = require('./rebuildCoordinator');
const { applyWriterVerifier } = require('./rebuildLocks');
const { mongoOnlyWriter } = require('./rebuildMongoOnlyLocks');
const { transactOnce } = require('./rebuildRelayInstallTransaction');
const { isRelayReserveEnabled } = require('./rebuildMode');
const { requireAvailableReserveRelay, isStockReserveEdge } = require('./rebuildRelayReserveDraft');
const { assertRelayReserveFree } = require('./rebuildRelayReserveAdmission');
const { compileRebuildGraph } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { listenerCollisionError } = require('../modules/relay-l2tp/domain/rebuildListenerCollision');

const collection = 'c3_rebuild_chain_drafts';
const invalid = 'REBUILD_INVALID_REQUEST';
const invalidGeo = 'REBUILD_INVALID_GEO';
const notFound = 'REBUILD_CHAIN_DRAFT_NOT_FOUND';
const inUse = 'REBUILD_CHAIN_DRAFT_ID_IN_USE';
const changed = 'REBUILD_CHAIN_DRAFT_CHANGED';
const unknown = 'REBUILD_CHAIN_DRAFT_OUTCOME_UNKNOWN';
const unavailable = 'REBUILD_CHAIN_DRAFT_UNAVAILABLE';
const reserveUnsupported = 'REBUILD_CHAIN_DRAFT_RESERVE_UNSUPPORTED';
const reserveMultipleGateways = 'REBUILD_CHAIN_DRAFT_RESERVE_MULTIPLE_GATEWAYS';
const reserveUnavailable = 'REBUILD_CHAIN_DRAFT_RESERVE_UNAVAILABLE';
const edgeExists = 'REBUILD_CHAIN_DRAFT_EDGE_EXISTS';
const defaultConflict = 'REBUILD_CHAIN_DRAFT_DEFAULT_CONFLICT';
const maxLinks = 32;
const inventoryLimit = 4096;
const lockOptions = { allowStaleUnlock: false, reclaimHealthOrphan: false };
const bounded = { maxTimeMS: 5000, timeoutMS: 5000 };
const collation = { locale: 'simple' };
const read = session => ({ ...bounded, collation, ...(session ? { session } : {
    readPreference: 'primary', readConcern: { level: 'majority' },
}) });
const fail = code => Object.assign(new Error(code), { code });
const need = (predicate, code = invalid) => { if (!predicate) throw fail(code); };
const allowed = (value, allow) => value && Object.getPrototypeOf(value) === Object.prototype
    && Reflect.ownKeys(value).every(key => allow.has(key));
const sha256 = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])$/.test(value);
const batchIdValid = value => typeof value === 'string'
    && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])$/.test(value);
const fields = new Set(['batchId', 'portalId', 'relayIds', 'gatewayIds', 'links', 'reserveRelayId']);
const geoFields = new Set(['enabled', 'domains', 'geoip']);
const requestId = value => typeof value === 'string' && id(value);

function parse(body) {
    need(allowed(body, fields) && batchIdValid(body.batchId) && requestId(body.portalId)
        && Array.isArray(body.relayIds) && Array.isArray(body.gatewayIds) && body.gatewayIds.length
        && Array.isArray(body.links) && body.links.length <= maxLinks
        && body.links.length === body.relayIds.length + body.gatewayIds.length);
    const spine = [body.portalId, ...body.relayIds].map(requestId);
    const gateways = body.gatewayIds.map(requestId);
    const ids = [...spine, ...gateways];
    need(ids.every(Boolean) && new Set(ids).size === ids.length);
    const reserveRelayId = body.reserveRelayId == null ? null : requestId(body.reserveRelayId);
    need(reserveRelayId === null || reserveRelayId && !ids.includes(reserveRelayId));
    const pairs = [...spine.slice(1).map((target, i) => [spine[i], target]), ...gateways.map(target => [spine.at(-1), target])];
    const links = body.links.map((row, i) => {
        const [from, to] = pairs[i];
        need(row && Object.getPrototypeOf(row) === Object.prototype && Reflect.ownKeys(row).every(isChainDraftField)
            && requestId(row.portalNodeId) === from && requestId(row.bridgeNodeId) === to
            && (!Object.hasOwn(row, 'active') || row.active === true)
            && (!Object.hasOwn(row, 'autoDeploy') || typeof row.autoDeploy === 'boolean')
            && (!Object.hasOwn(row, 'name') || typeof row.name === 'string'));
        const alternative = i >= spine.length;
        if (Object.hasOwn(row, 'geoRouting')) {
            const geo = row.geoRouting;
            need(allowed(geo, geoFields) && (!Object.hasOwn(geo, 'enabled') || typeof geo.enabled === 'boolean')
                && ['domains', 'geoip'].every(key => !Object.hasOwn(geo, key) || Array.isArray(geo[key])
                    && geo[key].length <= 128 && geo[key].every(v => typeof v === 'string' && v.trim()
                        && v.length <= 512 && !/[\p{Cc}]/u.test(v))), invalidGeo);
            if (!alternative) need(geo.enabled !== true);
        }
        if (alternative) need(row.geoRouting?.enabled === true
            && (row.geoRouting.domains?.length || row.geoRouting.geoip?.length), invalidGeo);
        return row;
    });
    need(reserveRelayId === null || gateways.length === 1 || gateways.length === 2 && spine.length === 2, reserveMultipleGateways);
    return { batchId: body.batchId, ids, spine, gateways, links, reserveRelayId };
}

const projection = fields => Object.fromEntries(fields.split(' ').map(key => [key, 1]));
const nodeFields = projection('_id name type role cascadeRole active useCustomConfig port xray.apiPort xray.agentPort xray.inboundTag '
    + 'xray.extraInbounds.port xray.extraInbounds.inboundTag xray.extraInbounds.exitLinkId xray.extraInbounds.relayExitNodeId '
    + 'rebuildExtraInboundRelayExitPins');
const linkFields = projection('_id portalNode bridgeNode source target active mode name priority tunnelProtocol tunnelTransport tunnelPort geoRouting '
    + 'rebuildApplied rebuildKcpApplied rebuildExit rebuildRelayReserve rebuildRelayReserveFor rebuildDelete lifecycle');
const related = row => [id(row.portalNode), id(row.bridgeNode), id(row.source), id(row.target)].filter(Boolean);
const desiredRow = row => row.active !== false && row.rebuildDelete !== true && row.lifecycle == null;
const socketProtocol = transport => transport === 'kcp' ? 'udp' : 'tcp';
const listenerId = row => row.mode === 'forward' ? id(row.bridgeNode) : id(row.portalNode);

function checkListeners(existing, proposed, cards) {
    const occupied = new Map();
    const key = (nodeId, protocol, port) => `${nodeId}:${protocol}:${port}`;
    const occupy = (nodeId, protocol, port, tag) => occupied.set(key(nodeId, protocol, port), tag);
    for (const [nodeId, node] of cards) {
        occupy(nodeId, 'tcp', node.port ?? 443, node.xray?.inboundTag);
        occupy(nodeId, 'tcp', node.xray?.apiPort ?? 61000, 'API_INBOUND');
        occupy(nodeId, 'tcp', node.xray?.agentPort ?? 62080);
        for (const extra of node.xray?.extraInbounds ?? []) occupy(nodeId, 'tcp', extra.port, extra.inboundTag);
    }
    for (const row of existing) {
        if (desiredRow(row)) occupy(listenerId(row), socketProtocol(row.tunnelTransport), row.tunnelPort ?? 10086);
        const applied = row.rebuildApplied;
        if (applied != null) {
            // The desired transport may have changed since Apply. A retained
            // KCP proof occupies UDP; keep TCP reserved too until stock Preview.
            occupy(id(applied.listener), 'tcp', applied.port);
            if (row.rebuildKcpApplied != null || row.tunnelTransport === 'kcp') occupy(id(applied.listener), 'udp', applied.port);
        }
    }
    for (const row of proposed) {
        const nodeId = listenerId(row), protocol = socketProtocol(row.tunnelTransport);
        const socket = key(nodeId, protocol, row.tunnelPort);
        if (occupied.has(socket)) throw listenerCollisionError(row.tunnelPort, cards.get(nodeId).name, occupied.get(socket));
        occupy(nodeId, protocol, row.tunnelPort);
    }
}

async function checkGraph(models, input, proposed, session) {
    const { Link, Node, env } = models;
    const reserveEnabled = isRelayReserveEnabled(env);
    // Match the selected ordinary Preview's census. Separately include the
    // known applied/lifecycle rows used for conservative collision checks.
    const ordinaryActive = reserveEnabled ? { active: { $ne: false } } : { active: true };
    const existing = await Link.collection.find({ $or: [ordinaryActive, { rebuildDelete: true },
        { lifecycle: { $ne: null } }, { rebuildApplied: { $ne: null } }] }, { ...read(session), projection: linkFields })
        .limit(inventoryLimit + 1).toArray();
    need(existing.length <= inventoryLimit, unavailable);
    const [portalId] = input.spine;
    const stockVisible = row => reserveEnabled || row.active === true || row.rebuildDelete === true;
    const fused = [...existing.filter(stockVisible), ...proposed];
    const scope = componentFor(fused, [portalId]);
    const selected = new Set(scope);
    const connected = existing.filter(row => related(row).some(nodeId => selected.has(nodeId)));
    need(!connected.some(row => row.rebuildDelete === true || row.lifecycle != null), 'REBUILD_CONFLICTING_LINK_LIFECYCLE');
    need(scope.every(requestId), 'REBUILD_INVALID_EDGE_ROLE');
    const cards = await Node.collection.find({ _id: { $in: scope.map(nodeId => new ObjectId(nodeId)) } },
        { ...read(session), projection: nodeFields }).toArray();
    const byId = new Map(cards.map(row => [id(row._id), row]));
    need(scope.every(nodeId => {
        const card = byId.get(nodeId);
        return card?.active === true && card.type === 'xray' && !card.useCustomConfig;
    }), 'REBUILD_INVALID_EDGE_ROLE');
    need(input.ids.every((nodeId, i) => {
        const card = byId.get(nodeId);
        const role = i === 0 ? 'portal' : i < input.spine.length ? 'relay' : 'bridge';
        return card.cascadeRole === role && (card.role ?? role) === role;
    }), 'REBUILD_INVALID_EDGE_ROLE');
    const pairs = new Set(connected.map(row => `${id(row.source ?? row.portalNode)}:${id(row.target ?? row.bridgeNode)}`));
    need(!proposed.some(row => pairs.has(`${id(row.portalNode)}:${id(row.bridgeNode)}`)), edgeExists);
    await assertRelayExitDraftsAllowed({ Link, Node, links: proposed, session });
    const graph = compileRebuildGraph({ nodes: cards, links: [...connected.filter(row => stockVisible(row) && desiredRow(row)), ...proposed],
        affectedNodeIds: scope, refuseAmbiguousDefault: true });
    need(proposed.slice(0, input.spine.length).every(row => graph.byNodeId.get(id(row.portalNode)).defaultLink?.id === id(row._id)),
        defaultConflict);
    checkListeners(existing, proposed, byId);
    if (input.reserveRelayId) {
        const [ingress, fallback, geo] = proposed;
        need(reserveEnabled && input.spine.length === 2 && graph.byLinkId.size === proposed.length &&
            isStockReserveEdge(ingress) && isStockReserveEdge(fallback) && (!geo || isStockReserveEdge(geo, false, true)), reserveUnsupported);
        if (geo) {
            need(connected.length === 0 && cards.every(card => !card.rebuildExtraInboundRelayExitPins?.length &&
                !(card.xray?.extraInbounds ?? []).some(extra => extra?.exitLinkId != null || extra?.relayExitNodeId != null)), reserveUnsupported);
        }
        await requireAvailableReserveRelay(models, { nodeId: input.reserveRelayId, portalId, gatewayId: input.gateways[0],
            ingressFamily: ingress.ipVersion ?? 4, exitFamily: fallback.ipVersion ?? 4,
            ...(geo && { geoGatewayId: input.gateways[1], geoFamily: geo.ipVersion ?? 4 }) }, session);
    }
}

function storeFor({ Link, Node, State }, owner, batchId) {
    need(sha256(owner) && batchIdValid(batchId));
    need(Link.db?.db && Link.db === Node.db && Link.db === State.db && typeof Link.db.startSession === 'function', unavailable);
    return Link.db.db.collection(collection);
}

function owned(row, owner) {
    need(row?.owner === owner && row.state !== 'cancelled', notFound);
    need(row.version === 1 && row.state === 'saved' && (row.reserveRelayId === null || requestId(row.reserveRelayId))
        && Array.isArray(row.members) && row.members.length && row.members.length <= maxLinks
        && row.members.every(m => m?._id instanceof ObjectId && sha256(m.digest))
        && new Set(row.members.map(m => id(m._id))).size === row.members.length, changed);
    return row;
}

function receipt(row) {
    const linkIds = row.members.map(member => id(member._id));
    return { batchId: row._id, linkId: linkIds[0], linkIds, reserveRelayId: row.reserveRelayId, desiredSaved: true };
}

async function readMembers(Link, members, session) {
    const filter = { _id: { $in: members.map(m => m._id) } };
    return Link.collection.find(filter, { ...read(session), raw: true }).toArray();
}

// Use the complete on-disk BSON, not a hydrated link, public DTO, or the
// Apply hash (which intentionally ignores certain edits and state changes).
function memberProof(rows) {
    return new Map(rows.map(bytes => {
        const row = BSON.deserialize(bytes);
        need(row.rebuildApplied === null && row.status === 'pending' && row.active === true && row.autoDeploy === false
            && row.rebuildDesiredEdited === undefined && row.rebuildDelete === undefined && row.lifecycle === undefined
            && ['rebuildApplyEpoch', 'rebuildAppliedMainSha256', 'rebuildAppliedExit', 'rebuildAppliedPathGroup',
                'rebuildKcpApplied', 'rebuildAppliedRelayReserve', 'rebuildRelayReserve', 'rebuildRelayReserveFor'].every(key => !Object.hasOwn(row, key)), changed);
        return [id(row._id), createHash('sha256').update(bytes).digest('hex')];
    }));
}

async function checkExact(Link, row, session) {
    const proof = memberProof(await readMembers(Link, row.members, session));
    need(proof.size === row.members.length && row.members.every(m => proof.get(id(m._id)) === m.digest), changed);
}

async function mutate(models, heldOperation, mongoOnly, work, observe) {
    const { service, Link, Node, progress } = models;
    progress?.advance?.('draft-save');
    progress?.plan?.(['draft-save', 'verify', 'finish']);
    let committing = false;
    try {
        return await service.locks.run(async (stockVerify, retain) => {
            const proof = mongoOnlyWriter(retain);
            if (mongoOnly && !proof) throw fail(unavailable);
            const verify = applyWriterVerifier(Link.db);
            let proposed;
            try {
                const expected = await transactOnce(Link, Node, async session => {
                    await verify();
                    proposed = await work(session, verify, stockVerify);
                    await verify();
                    if (proof) await proof.seal(Link.db, session);
                    return proposed;
                }, () => { committing = true; }, proof?.committed);
                progress?.advance?.('verify');
                const result = await observe(expected);
                await verify();
                require('./cascadeService')._invalidateTopologyCache();
                progress?.advance?.('finish');
                return result;
            } catch (error) {
                if (!committing) throw error;
                // Leave the exact Mongo-only generation for explicit Resolve.
                // A readback is neither the original COMMIT nor a delete ACK.
                if (proof) {
                    retain();
                    throw fail(unknown);
                }
                // Missing rows don't prove that an already sent COMMIT will
                // not complete. Retain the existing writer in that case.
                // Only exact majority readback can permit normal handback.
                try {
                    await observe(proposed);
                    await verify();
                    require('./cascadeService')._invalidateTopologyCache();
                } catch {
                    retain();
                }
                throw fail(unknown);
            }
        }, { ...lockOptions, heldOperation, mongoOnly });
    } catch (error) {
        if (committing) throw fail(unknown);
        if (error?.name === 'ValidationError' || error?.name === 'CastError') throw fail(invalid);
        throw error;
    }
}

async function saveRebuildChainDraft(models, owner, body) {
    const input = parse(body), { Link } = models;
    const { batchId, reserveRelayId } = input;
    const batches = storeFor(models, owner, batchId);
    // TLS/REALITY (including the non-KCP default) can contact a host via
    // verifyAdmission. Keep their original writer and read-only diagnosis.
    const mongoOnly = input.links.every(row => row.tunnelSecurity === 'none' ||
        !Object.hasOwn(row, 'tunnelSecurity') && row.tunnelTransport === 'kcp');
    return mutate(models, { kind: 'draft-save', operationId: mongoOnly ? randomUUID() : batchId }, mongoOnly,
        async (session, verify, stockVerify) => {
        const prior = await batches.findOne({ _id: batchId }, read(session));
        if (prior) throw fail(prior.owner === owner ? inUse : notFound);
        await assertRelayReserveFree(Link, { nodeIds: input.ids, session });
        const prepared = [];
        for (const row of input.links) prepared.push(await prepareRebuildDraft({ ...models, body: row, verify: stockVerify, session, chain: true }));
        for (const { link } of prepared) await link.validate();
        need(!mongoOnly || prepared.every(({ link }) => link.tunnelSecurity === 'none'), unavailable);
        await checkGraph(models, input, prepared.map(({ link }) => link.toObject({ transform: false })), session);
        for (const draft of prepared) await draft.verifyAdmission();
        await verify();
        for (const { link } of prepared) await link.save({ session });
        const members = prepared.map(({ link }) => ({ _id: link._id }));
        const proof = memberProof(await readMembers(Link, members, session));
        need(proof.size === members.length && members.every(m => proof.has(id(m._id))), changed);
        for (const m of members) m.digest = proof.get(id(m._id));
        const row = { _id: batchId, owner, version: 1, state: 'saved', reserveRelayId, members };
        const inserted = await batches.insertOne(row, { session, ...bounded });
        need(inserted.acknowledged === true && inserted.insertedId === batchId, changed);
        return row;
    }, async expected => {
        const row = owned(await batches.findOne({ _id: batchId }, read()), owner);
        need(equal(row, expected), changed);
        await checkExact(Link, row);
        return receipt(row);
    });
}

async function readRebuildChainDraft(models, owner, batchId) {
    const { Link } = models;
    const batches = storeFor(models, owner, batchId);
    const session = await Link.db.startSession();
    try {
        session.startTransaction({ readConcern: { level: 'snapshot' }, readPreference: 'primary' });
        const row = owned(await batches.findOne({ _id: batchId }, read(session)), owner);
        // A saved receipt survives ordinary Preview, Apply and edits. Only
        // cancellation uses the original full-row proof as deletion authority.
        const count = await Link.collection.countDocuments({ _id: { $in: row.members.map(m => m._id) } }, read(session));
        need(count === row.members.length, changed);
        return receipt(row);
    } finally {
        await session.endSession();
    }
}

async function cancelRebuildChainDraft(models, owner, batchId) {
    const { Link, Node } = models;
    const batches = storeFor(models, owner, batchId);
    return mutate(models, { kind: 'draft-cancel', operationId: randomUUID() }, true, async (session, verify) => {
        const row = owned(await batches.findOne({ _id: batchId }, read(session)), owner);
        need(!Object.hasOwn(row, 'admittedApply'), changed);
        await checkExact(Link, row, session);
        await assertExitsUnused({ Link, Node, removedIds: row.members.map(m => m._id), session });
        await verify();
        const removed = await Link.collection.deleteMany({ _id: { $in: row.members.map(m => m._id) },
            rebuildApplied: { $eq: null, $exists: true }, active: true, status: 'pending' }, { session, ...bounded });
        need(removed.acknowledged === true && removed.deletedCount === row.members.length, changed);
        need(!(await readMembers(Link, row.members, session)).length, changed);
        // Retain a minimal tombstone so a repeated POST cannot recreate the
        // cancelled draft, even after process restart or a lost response.
        const tombstone = { _id: batchId, owner, version: 1, state: 'cancelled' };
        const closed = await batches.replaceOne({ _id: batchId, owner, state: 'saved' }, tombstone, { session, ...bounded, collation });
        need(closed.acknowledged === true && closed.matchedCount === 1 && closed.modifiedCount === 1, changed);
        return { tombstone, members: row.members };
    }, async ({ tombstone, members }) => {
        const row = await batches.findOne({ _id: batchId }, read());
        need(equal(row, tombstone) && !(await readMembers(Link, members)).length, changed);
        return { batchId, deleted: true };
    });
}

// Once ordinary Apply is admitted, exact desired BSON is no longer proof of
// "never applied": profile publication may succeed before a lost reply or
// before link settlement. Burn cancellation authority before any dispatch;
// never add a profile operation or change the desired link as part of this.
async function protectChainDraftsFromCancellation(Link, links) {
    const ids = links.map(row => row._id instanceof ObjectId ? row._id : id(row._id)).filter(Boolean)
        .map(value => value instanceof ObjectId ? value : new ObjectId(value));
    if (!ids.length) return;
    const batches = Link.db.db.collection(collection);
    const query = { 'members._id': { $in: ids }, state: 'saved', admittedApply: { $exists: false } };
    if (!await batches.findOne(query, { ...read(), projection: { _id: 1 } })) return;
    const verify = applyWriterVerifier(Link.db);
    await verify();
    const result = await batches.updateMany(query, { $set: { admittedApply: true } }, {
        ...bounded, collation, writeConcern: { w: 'majority' }, upsert: false,
    });
    need(result.acknowledged === true && !(await batches.findOne(query, { ...read(), projection: { _id: 1 } })), unavailable);
    await verify();
}

module.exports = { saveRebuildChainDraft, readRebuildChainDraft, cancelRebuildChainDraft, protectChainDraftsFromCancellation,
    chainDraftCodes: { notFound, inUse, changed, unavailable, unknown, reserveUnsupported, reserveMultipleGateways,
        reserveUnavailable, edgeExists, defaultConflict } };
