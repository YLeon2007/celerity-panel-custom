'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { mongo: { BSON, ObjectId } } = require('mongoose');
const { componentFor } = require('./rebuildCoordinator');
const { readMainCutover } = require('./rebuildTransitCutoverJournal');

const COLLECTION = 'c3_rebuild_main_publications';
const VERSION = 'rebuild-main-publication-v1';
const NODE_VERSION = 'rebuild-main-publication-v2';
const TERMINAL_VERSION = 'rebuild-panel-main-v1';
const NODE_TERMINAL_VERSION = 'rebuild-panel-main-v2';
const MAX_RECEIPT_BYTES = 64 * 1024;
const MAX_SCOPE_BYTES = 16 * 1024 * 1024;
const MAX_INVENTORY = 2048;
const MAX = 128;
const ID = /^[a-f0-9]{24}(?![\s\S])/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/;
const SHA = /^[a-f0-9]{64}(?![\s\S])/;
const EPOCH = /^[a-f0-9]{32}(?![\s\S])/;
const match = (regex, value) => typeof value === 'string' && regex.test(value);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const refused = () => Object.assign(new Error('REBUILD_MAIN_PUBLICATION_UNPROVED'), { code: 'REBUILD_MAIN_PUBLICATION_UNPROVED' });
const need = ok => { if (!ok) throw refused(); };
const read = session => ({ raw: true, timeoutMS: 5000, ...(session ? { session } : {
    readPreference: 'primary', readConcern: { level: 'majority' },
}) });
const receiptRead = session => ({ ...read(session), collation: { locale: 'simple' } });
const typed = { promoteValues: false, bsonRegExp: true };

// Same v1 business image as serial Apply: sort top-level keys only. Nested
// field order and types are material. Only independent health samples vary.
const telemetry = ['status', 'lastError', 'lastHealthCheck', 'latencyMs', 'updatedAt', 'rebuildReverseObservation', 'rebuildPathObservation'];
function mainPublicationImage(row, written = []) {
    return BSON.serialize(Object.fromEntries(Object.keys(row).sort().filter(key =>
        !telemetry.includes(key) || written.includes(key)).map(key => [key, row[key]])));
}

// Only top-level samples independently written by ordinary node health and
// traffic collection may vary. Never project out the private applied receipt,
// draft settings, config/endpoint authority or unknown fields.
const nodeTelemetry = new Set(['status', 'lastError', 'lastSync', 'xrayVersion', 'agentVersion', 'agentStatus',
    'agentLastSeen', 'onlineUsers', 'maxOnlineUsers', 'healthFailures', 'traffic', 'updatedAt']);
function withoutNodeTelemetry(row) {
    return Object.fromEntries(Object.entries(row).filter(([key]) => !nodeTelemetry.has(key)));
}
function mainPublicationNodeImage(row, exact = false) {
    return BSON.serialize(Object.fromEntries(Object.keys(row).sort().filter(key => exact || !nodeTelemetry.has(key))
        .map(key => [key, row[key]])));
}

// Exact installedStates projection, including Mongo's implicit _id and the
// two otherwise hidden install owner fields. Persist only typed commitments.
const stateProjection = Object.freeze(Object.fromEntries([
    '_id', 'node', 'status', 'desiredState', 'routingMode', 'routingVersion', 'routeGroup', 'activePathKey',
    'clientCidr', 'tproxyPort', 'fwmark', 'routeTable', 'backupId', 'secretRevision', 'rebuildMachineId', 'rebuildInstallToken',
].map(key => [key, 1])));

function roster(ids) {
    need(Array.isArray(ids) && ids.length > 0 && ids.length <= MAX && new Set(ids).size === ids.length &&
        ids.every(id => match(ID, id)));
    return [...ids].sort();
}

async function scan(cursor, limit, visit) {
    let size = 0, count = 0;
    for await (const bytes of cursor) {
        need(Buffer.isBuffer(bytes) && ++count <= limit && (size += bytes.length) <= MAX_SCOPE_BYTES);
        visit(bytes, BSON.deserialize(bytes));
    }
}

function exactRow(bytes) {
    const row = BSON.deserialize(bytes, typed);
    need(BSON.serialize(row).equals(bytes));
    return row;
}

async function readMainPublicationNode(Node, nodeId, session) {
    need(match(ID, nodeId));
    const bytes = await Node.collection.findOne({ _id: new ObjectId(nodeId) }, read(session));
    need(Buffer.isBuffer(bytes) && bytes.length <= MAX_SCOPE_BYTES);
    const row = exactRow(bytes);
    need(row._id instanceof ObjectId && String(row._id) === nodeId);
    return row;
}

function mainTerminalManifest(direction, rows, selectedNode) {
    return selectedNode === undefined ? [TERMINAL_VERSION, direction, rows] : [NODE_TERMINAL_VERSION, direction, rows, selectedNode];
}

function openTerminal(journal, artifacts, identity, expectedHead, nodes) {
    need(identity && identity.scope === identity.operationId && match(UUID, identity.operationId) &&
        match(UUID, identity.fenceId) && match(SHA, identity.planDigest) &&
        (expectedHead === undefined || match(SHA, expectedHead)));
    // The stock reader enforces native v3, validates the exact retained plan
    // identity and fsyncs the journal before it can be authority for handback.
    const tail = readMainCutover(journal, identity, true);
    need(tail.phase === 'applied' && (expectedHead === undefined || tail.head === expectedHead));
    const state = journal.read(identity.scope);
    need(state?.head === tail.head && state.status === 'applied' && !state.pending && state.terminalProof);
    const ctx = { plan: state.plan, step: { id: 'terminal-forward' }, direction: 'forward' };
    const bytes = artifacts.read(ctx, 'confirmed', state.terminalProof);
    need(Buffer.isBuffer(bytes));
    const eol = bytes.indexOf(10);
    need(eol > 0 && eol <= MAX_RECEIPT_BYTES && eol + 1 < bytes.length);
    const header = bytes.subarray(0, eol);
    const manifest = JSON.parse(header.toString('utf8'));
    need(Array.isArray(manifest) && manifest[1] === 'forward' && Buffer.from(JSON.stringify(manifest)).equals(header));
    const selectedNode = manifest[3];
    need((manifest[0] === TERMINAL_VERSION && manifest.length === 3) ||
        (manifest[0] === NODE_TERMINAL_VERSION && manifest.length === 4 && nodes.includes(selectedNode)));
    const rows = manifest[2];
    need(Array.isArray(rows) && rows.length === nodes.length && rows.every((entry, i) => Array.isArray(entry) &&
        entry.length === 3 && entry[0] === nodes[i] && match(SHA, entry[1]) && match(SHA, entry[2])));
    return { head: tail.head, proof: { ...state.terminalProof, plaintextSha256: digest(bytes) }, selectedNode,
        pins: new Map(rows.map(([id, , main]) => [id, main])) };
}

function pack(row) {
    const bytes = BSON.serialize(row);
    need(bytes.length <= MAX_RECEIPT_BYTES);
    return bytes;
}

function createMainPublicationEvidence({ Link, Node, State }) {
    const db = Link?.db;
    need(db && db === State?.db);
    const store = () => db.collection(COLLECTION);
    const checkSession = session => need(session?.inTransaction?.() === true && session.client === db.getClient());

    async function states(nodes, session) {
        const rows = new Map(), seen = new Set(), scope = new Set(nodes);
        const cursor = State.collection.find({ node: { $in: nodes.map(id => new ObjectId(id)) } }, {
            ...read(session), projection: stateProjection, limit: nodes.length + 1, batchSize: 16,
        });
        await scan(cursor, nodes.length, (bytes, row) => {
            const node = String(row.node);
            need(row._id instanceof ObjectId && row.node instanceof ObjectId && scope.has(node) && !seen.has(node));
            seen.add(node);
            // Keep the admission's distinction between installed and dormant.
            if (row.status === 'not_installed' && row.desiredState !== 'installed') return;
            need(row.status === 'installed' && row.desiredState === 'installed' &&
                row.routingMode === 'follow-relay' && row.routingVersion === 1);
            const exact = exactRow(bytes);
            const projected = Object.fromEntries(Object.keys(exact).sort().map(key => [key, exact[key]]));
            rows.set(node, digest(BSON.serialize(projected)));
        });
        return [...rows].sort(([a], [b]) => a.localeCompare(b));
    }

    async function links(linkId, nodes, pins, session, business) {
        need(match(ID, linkId));
        const all = [];
        const cursor = Link.collection.find({ $or: [{ active: true }, { rebuildDelete: true }] }, {
            ...read(session), limit: MAX_INVENTORY + 1, batchSize: 16,
        });
        await scan(cursor, MAX_INVENTORY, (bytes, row) => all.push({ bytes, row }));
        const anchor = all.find(({ row }) => String(row._id) === linkId)?.row;
        need(anchor?.active === true && !anchor.rebuildDelete);
        need(equal(componentFor(all.map(({ row }) => row), [anchor.portalNode, anchor.bridgeNode]), nodes));
        const rows = new Map();
        for (const { bytes, row } of all) {
            const source = String(row.portalNode);
            if (!pins.has(source) || !pins.has(String(row.bridgeNode))) continue;
            const id = String(row._id);
            need(rows.size < MAX && !rows.has(id) && row.active === true && !row.rebuildDelete &&
                [row._id, row.portalNode, row.bridgeNode].every(value => value instanceof ObjectId) &&
                row.rebuildAppliedMainSha256 === pins.get(source) && match(EPOCH, row.rebuildApplyEpoch));
            const image = mainPublicationImage(exactRow(bytes));
            if (business) need(Buffer.isBuffer(business.get(id)?.bytes) && image.equals(business.get(id).bytes));
            rows.set(id, digest(image));
        }
        need(rows.has(linkId) && (!business || rows.size === business.size));
        return [...rows].sort(([a], [b]) => a.localeCompare(b));
    }

    async function selectedCard(terminal, session, expected) {
        const nodeId = terminal.selectedNode;
        if (nodeId === undefined) { need(expected === undefined); return; }
        need(Node?.db === db && (!session || Buffer.isBuffer(expected)));
        const bytes = mainPublicationNodeImage(await readMainPublicationNode(Node, nodeId, session));
        if (expected !== undefined) need(bytes.equals(expected));
        return [nodeId, digest(bytes)];
    }

    function receipt(identity, terminal, linkId, nodes, linkRows, stateRows, card) {
        return { _id: identity.operationId, version: card ? NODE_VERSION : VERSION, fenceId: identity.fenceId, planDigest: identity.planDigest,
            head: terminal.head, proof: terminal.proof, linkId, nodes, links: linkRows, states: stateRows, ...(card && { card }) };
    }

    return Object.freeze({
        // Call at original serial admission (before native dispatch).
        async snapshotStates(nodeIds) {
            return Object.freeze((await states(roster(nodeIds))).map(pair => Object.freeze(pair)));
        },
        // Call ONLY from original serial settlement, after the expected link
        // postimage was verified and before the transaction's last authority
        // fence. Never call to fill a missing receipt during recovery.
        async stage({ session, journal, artifacts, plan, head, proofSha256, linkId, nodeIds, business, stateSnapshot, cardBusiness }) {
            try {
                checkSession(session);
                need(match(SHA, head) && match(SHA, proofSha256) && business instanceof Map && Array.isArray(stateSnapshot));
                const nodes = roster(nodeIds);
                const terminal = openTerminal(journal, artifacts, plan, head, nodes);
                need(terminal.proof.plaintextSha256 === proofSha256);
                const linkRows = await links(linkId, nodes, terminal.pins, session, business);
                const stateRows = await states(nodes, session);
                need(equal(stateRows, stateSnapshot));
                const card = await selectedCard(terminal, session, cardBusiness);
                const document = receipt(plan, terminal, linkId, nodes, linkRows, stateRows, card);
                const expected = pack(document);
                checkSession(session);
                const collection = store();
                // Insert-only, unique _id. No independent write concern, commit,
                // upsert or retry: transactOnce owns the same majority commit.
                const ack = await collection.insertOne(document, { session, timeoutMS: 5000 });
                need(ack?.acknowledged === true && ack.insertedId === document._id);
                const stored = await collection.findOne({ _id: document._id }, receiptRead(session));
                need(Buffer.isBuffer(stored) && stored.equals(expected));
                checkSession(session);
                return true;
            } catch { throw refused(); }
        },
        // Read-only; the caller must hold the exact retained generation and
        // independently prove no writers before handback. No receipt is minted.
        async verify({ identity, journal, artifacts, head, nodeIds }) {
            try {
                const nodes = roster(nodeIds);
                const terminal = openTerminal(journal, artifacts, identity, head, nodes);
                const selector = { _id: identity.operationId };
                const collection = store();
                const stored = await collection.findOne(selector, receiptRead());
                need(Buffer.isBuffer(stored) && stored.length <= MAX_RECEIPT_BYTES);
                const { linkId, _id, version, fenceId, planDigest, head: storedHead, proof } = BSON.deserialize(stored);
                need(_id === identity.operationId && version === (terminal.selectedNode === undefined ? VERSION : NODE_VERSION) && fenceId === identity.fenceId &&
                    planDigest === identity.planDigest && storedHead === terminal.head && equal(proof, terminal.proof));
                const linkRows = await links(linkId, nodes, terminal.pins);
                const stateRows = await states(nodes);
                const card = await selectedCard(terminal);
                need(stored.equals(pack(receipt(identity, terminal, linkId, nodes, linkRows, stateRows, card))));
                const last = await collection.findOne(selector, receiptRead());
                need(Buffer.isBuffer(last) && last.equals(stored));
                need(equal(openTerminal(journal, artifacts, identity, terminal.head, nodes).proof, terminal.proof));
                return true;
            } catch { throw refused(); }
        },
    });
}

module.exports = { createMainPublicationEvidence, mainPublicationImage, mainTerminalManifest,
    readMainPublicationNode, mainPublicationNodeImage, withoutNodeTelemetry, COLLECTION };
