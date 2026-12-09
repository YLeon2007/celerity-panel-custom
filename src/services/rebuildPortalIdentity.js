'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { connection, Types } = require('mongoose');
const Node = require('../models/hyNodeModel');
const { validateRebuildMode } = require('./rebuildMode');
const { makeLocks, withNode, nodeLockVerifier } = require('./rebuildLocks');
const { assertNoPendingRelayAccounts } = require('./rebuildRelayAccountsStore');
const { normalizeRelayBinding } = require('./rebuildRelayAuthorization');
const sshProbe = require('./rebuildRelayIdentityProbe');

const fail = code => Object.assign(new Error(code), { code });
const invalid = () => fail('PORTAL_IDENTITY_INVALID');
const ineligible = () => fail('PORTAL_IDENTITY_INELIGIBLE');
const changed = () => fail('PORTAL_IDENTITY_ENDPOINT_CHANGED');
const mismatch = () => fail('PORTAL_IDENTITY_KEY_MISMATCH');
const unavailable = () => fail('PORTAL_IDENTITY_UNAVAILABLE');
const validId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const validEndpointTag = value => typeof value === 'string' && /^"[a-f0-9]{64}"(?![\s\S])/.test(value);
const validMachine = value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value);
const validPin = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const pinFields = ['machineId', 'sshHostKeySha256', 'ssh.machineId', 'ssh.hostKeySha256'];
const endpointFields = ['ip', 'ssh.port', 'ssh.username', 'type', 'active', 'cascadeRole', 'role', 'useCustomConfig'];
const credentialFields = ['ssh.password', 'ssh.privateKey'];
const field = (row, key) => key.startsWith('ssh.') ? row.ssh?.[key.slice(4)] : row[key];
const snapshot = (row, fields) => fields.map(key => field(row, key));
const hasIdentity = row => pinFields.some(key => field(row, key) !== undefined);
const readOptions = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const writeOptions = { collation: { locale: 'simple' }, writeConcern: { w: 'majority' }, timeoutMS: 5000 };

function fingerprintHex(value) {
    if (typeof value !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}(?![\s\S])/.test(value)) throw invalid();
    const digest = Buffer.from(value.slice(7), 'base64');
    if (digest.length !== 32 || `SHA256:${digest.toString('base64').slice(0, -1)}` !== value) throw invalid();
    return digest.toString('hex');
}

const identityRoles = new Set(['portal', 'bridge', 'relay']);
const eligible = row => row?.type === 'xray' && row.active === true && identityRoles.has(row.cascadeRole)
    && (row.role == null || row.role === row.cascadeRole) && (row.useCustomConfig == null || row.useCustomConfig === false);

function endpointFor(row, nodeId) {
    if (!eligible(row) || String(row._id) !== nodeId) throw ineligible();
    const { ip: host, ssh } = row;
    const port = ssh?.port ?? 22;
    const username = ssh?.username ?? 'root';
    // Reuse relay endpoint validation. Retain the literal stored address for
    // the displayed target, SSH, and CAS instead of using DNS canonicalization.
    normalizeRelayBinding({ nodeId, host, port, username,
        machineId: '0'.repeat(32), sshHostKeySha256: '0'.repeat(64) }, ineligible);
    return { host, port, username };
}

function endpointTag(nodeId, row) {
    const fields = Object.fromEntries(endpointFields.map(key => [key, field(row, key)]));
    return `"${createHash('sha256').update(JSON.stringify(['portal-identity-v1', nodeId, fields]))
        .digest('hex')}"`;
}

function exactField(row, key) {
    const value = field(row, key);
    // Match exact BSON scalar values, without Mongo's scalar/array equality
    // or its conflation of an absent field and explicit null in find queries.
    return value === undefined
        ? { $eq: [{ $type: `$${key}` }, 'missing'] }
        : { $eq: [`$${key}`, { $literal: value }] };
}

function validateTarget(nodeId) {
    if (!validId(nodeId)) throw invalid();
    try { if (validateRebuildMode()) return new Types.ObjectId(nodeId); }
    catch { /* Unavailable in incompatible modes. */ }
    throw fail('PORTAL_IDENTITY_DISABLED');
}

function readCard(cards, _id, credentials = false) {
    const fields = [...endpointFields, ...pinFields, ...(credentials ? credentialFields : [])];
    const projection = Object.fromEntries(fields.map(key => [key, 1]));
    return cards.findOne({ _id }, { ...readOptions, projection });
}

async function readPortalIdentity(nodeId) {
    const _id = validateTarget(nodeId);
    const row = await readCard(connection.collection(Node.collection.name), _id);
    const endpoint = endpointFor(row, nodeId);
    const machineId = row.machineId ?? row.ssh?.machineId;
    const pin = row.sshHostKeySha256 ?? row.ssh?.hostKeySha256;
    const consistent = (row.ssh?.machineId == null || row.ssh.machineId === machineId)
        && (row.ssh?.hostKeySha256 == null || row.ssh.hostKeySha256 === pin);
    const status = !hasIdentity(row) ? 'unbound' : validMachine(machineId) && validPin(pin) && consistent ? 'pinned' : 'review';
    return { nodeId, endpoint, endpointTag: endpointTag(nodeId, row), status };
}

async function enrollPortalIdentity(nodeId, tag, fingerprint) {
    const _id = validateTarget(nodeId);
    if (!validEndpointTag(tag)) throw invalid();
    const pin = fingerprintHex(fingerprint);
    return makeLocks().run(verify => withNode(nodeId, async () => {
        const ownsNode = nodeLockVerifier(nodeId);
        const verifyHeld = async () => {
            if (!ownsNode() || await verify() === false || !ownsNode()) throw fail('REBUILD_LOCK_LOST');
        };
        await verifyHeld();
        await assertNoPendingRelayAccounts(connection);
        const cards = connection.collection(Node.collection.name);
        const initial = await readCard(cards, _id);
        const { host, port, username } = endpointFor(initial, nodeId);
        if (hasIdentity(initial)) throw fail('PORTAL_IDENTITY_ALREADY_SET');
        if (endpointTag(nodeId, initial) !== tag) throw changed();
        await verifyHeld();

        const probe = sshProbe.createRelayIdentityProbe();
        const transport = { ip: host, ssh: { port, username } };
        const candidate = await probe.probeKey(transport);
        if (candidate?.sshHostKeySha256 !== pin) throw mismatch();
        const current = await readCard(cards, _id, true);
        if (!current || !isDeepStrictEqual(snapshot(current, endpointFields), snapshot(initial, endpointFields))) throw changed();
        if (hasIdentity(current)) throw fail('PORTAL_IDENTITY_ALREADY_SET');
        const { privateKey, password } = current.ssh ?? {};
        if ((privateKey != null && typeof privateKey !== 'string') || (password != null && typeof password !== 'string')
            || (!privateKey && !password)) throw unavailable();
        await verifyHeld();

        let machineId;
        try {
            machineId = await probe.readMachine({ ...transport, ssh: { ...transport.ssh, privateKey, password } }, pin);
        } catch (error) {
            if (error?.code === 'REBUILD_L2TP_IDENTITY_CHANGED') throw mismatch();
            throw unavailable();
        }
        if (!validMachine(machineId)) throw unavailable();
        await verifyHeld();

        // The existing writer excludes cooperating edits. Also fence all raw
        // endpoint, credential and legacy identity fields in the atomic write.
        const predicate = { _id, $expr: { $and: [...endpointFields, ...credentialFields, ...pinFields]
            .map(key => exactField(current, key)) } };
        const ack = await cards.updateOne(predicate, { $set: { machineId, sshHostKeySha256: pin } }, writeOptions);
        if (ack?.acknowledged === true && ack.matchedCount === 0) throw changed();
        if (ack?.acknowledged !== true || ack.matchedCount !== 1 || ack.modifiedCount !== 1) throw unavailable();
        const persisted = await readCard(cards, _id);
        if (!persisted || persisted.machineId !== machineId || persisted.sshHostKeySha256 !== pin
            || persisted.ssh?.machineId !== undefined || persisted.ssh?.hostKeySha256 !== undefined
            || endpointTag(nodeId, persisted) !== tag) throw unavailable();
        await verifyHeld();
        return { nodeId, status: 'pinned' };
    }), { allowStaleUnlock: false });
}

module.exports = { eligible, readPortalIdentity, enrollPortalIdentity };
