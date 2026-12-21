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
const alreadySet = () => fail('PORTAL_IDENTITY_ALREADY_SET');
const validId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const validEndpointTag = value => typeof value === 'string' && /^"[a-f0-9]{64}"(?![\s\S])/.test(value);
const validMachine = value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value);
const validPin = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const legacyPinFields = ['ssh.machineId', 'ssh.hostKeySha256'];
const pinFields = ['machineId', 'sshHostKeySha256', ...legacyPinFields];
const endpointFields = ['ip', 'ssh.port', 'ssh.username', 'type', 'active', 'cascadeRole', 'role', 'useCustomConfig'];
const credentialFields = ['ssh.password', 'ssh.privateKey'];
const trustSourceField = 'setupIdentityTrustSource';
const cardFields = [...endpointFields, ...pinFields, trustSourceField];
const writeFields = [...cardFields, ...credentialFields];
const field = (row, key) => key.startsWith('ssh.') ? row.ssh?.[key.slice(4)] : row[key];
const sameFields = (left, right, fields) => fields.every(key => isDeepStrictEqual(field(left, key), field(right, key)));
const readOptions = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const writeOptions = { collation: { locale: 'simple' }, writeConcern: { w: 'majority' }, timeoutMS: 5000 };

const fingerprint = pin => `SHA256:${Buffer.from(pin, 'hex').toString('base64').slice(0, -1)}`;
function fingerprintHex(value) {
    if (typeof value !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}(?![\s\S])/.test(value)) throw invalid();
    const digest = Buffer.from(value.slice(7), 'base64');
    const pin = digest.toString('hex');
    if (digest.length !== 32 || fingerprint(pin) !== value) throw invalid();
    return pin;
}

function enrollmentInput(input) {
    if (typeof input === 'string') return { confirmedPin: fingerprintHex(input) };
    if (!input || Object.getPrototypeOf(input) !== Object.prototype) throw invalid();
    const keys = Reflect.ownKeys(input);
    const read = key => {
        const descriptor = Object.getOwnPropertyDescriptor(input, key);
        if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw invalid();
        return descriptor.value;
    };
    if (keys.length === 0) return {};
    if (keys.length === 1 && keys[0] === 'sshHostKeySha256') {
        return { confirmedPin: fingerprintHex(read('sshHostKeySha256')) };
    }
    if (keys.length !== 3 || read('replace') !== true) throw invalid();
    return { replace: true, expectedPin: fingerprintHex(read('expectedPin')),
        confirmedPin: fingerprintHex(read('sshHostKeySha256')) };
}

const identityRoles = new Set(['portal', 'bridge', 'relay']);
const eligible = row => row?.type === 'xray' && row.active === true && identityRoles.has(row.cascadeRole)
    && (row.role == null || row.role === row.cascadeRole) && (row.useCustomConfig == null || row.useCustomConfig === false);

// Match the physical card shapes accepted by Auto Setup. Shape alone is only
// a hint to render the initially hidden rotation control, not admission.
const setupCandidate = row => !!row && ['xray', 'hysteria'].includes(row.type ?? 'hysteria')
    && (row.cascadeRole == null || row.cascadeRole === 'standalone' || identityRoles.has(row.cascadeRole))
    && (row.role == null || row.role === row.cascadeRole)
    && (row.active == null || typeof row.active === 'boolean')
    && (row.useCustomConfig == null || typeof row.useCustomConfig === 'boolean');
const setupTrustSources = new Set(['tofu', 'fingerprint', 'rotated']);
const setupEnrolled = row => setupCandidate(row) && setupTrustSources.has(row[trustSourceField])
    && validMachine(row.machineId) && validPin(row.sshHostKeySha256)
    && legacyPinFields.every(key => field(row, key) === undefined)
    && row.ssh?.port !== null && row.ssh?.username !== null;

function endpointFor(row, nodeId, allowSetup = false) {
    if ((!eligible(row) && !(allowSetup && setupEnrolled(row))) || String(row._id) !== nodeId) throw ineligible();
    const { ip: host, ssh } = row;
    if (ssh != null && Object.getPrototypeOf(ssh) !== Object.prototype) throw ineligible();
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

async function readCard(cards, _id, fields = cardFields) {
    const projection = Object.fromEntries(fields.map(key => [key, 1]));
    try { return await cards.findOne({ _id }, { ...readOptions, projection }); }
    catch { throw unavailable(); }
}

function readIdentity(row) {
    if (pinFields.every(key => field(row, key) === undefined)) return { status: 'unbound' };
    const machineId = row.machineId ?? row.ssh?.machineId;
    const pin = row.sshHostKeySha256 ?? row.ssh?.hostKeySha256;
    const consistent = (row.ssh?.machineId == null || row.ssh.machineId === machineId)
        && (row.ssh?.hostKeySha256 == null || row.ssh.hostKeySha256 === pin);
    return validMachine(machineId) && validPin(pin) && consistent
        ? { status: 'pinned', machineId, pin } : { status: 'review' };
}

async function readPortalIdentity(nodeId) {
    const _id = validateTarget(nodeId);
    const row = await readCard(connection.collection(Node.collection.name), _id);
    const endpoint = endpointFor(row, nodeId, true);
    const { status, pin } = readIdentity(row);
    return { nodeId, endpoint, endpointTag: endpointTag(nodeId, row), status,
        ...(status === 'pinned' && { pinnedFingerprint: fingerprint(pin) }) };
}

function probeTransport({ host, port, username }) {
    return { ip: host, ssh: { port, username } };
}

async function probePin(probe, transport) {
    let pin;
    try { pin = (await probe.probeKey(transport))?.sshHostKeySha256; }
    catch { throw unavailable(); }
    if (!validPin(pin)) throw unavailable();
    return pin;
}

async function probePortalIdentity(nodeId) {
    const _id = validateTarget(nodeId);
    const cards = connection.collection(Node.collection.name);
    const initial = await readCard(cards, _id);
    const endpoint = endpointFor(initial, nodeId, true);
    const identity = readIdentity(initial);
    if (identity.status === 'review') throw alreadySet();

    const observed = await probePin(sshProbe.createRelayIdentityProbe(), probeTransport(endpoint));
    const current = await readCard(cards, _id);
    if (!current || !sameFields(initial, current, cardFields)) throw changed();
    return { fingerprint: fingerprint(observed), endpointTag: endpointTag(nodeId, initial),
        pinnedFingerprint: identity.pin ? fingerprint(identity.pin) : null,
        changed: Boolean(identity.pin && identity.pin !== observed) };
}

async function enrollPortalIdentity(nodeId, tag, input) {
    const _id = validateTarget(nodeId);
    if (!validEndpointTag(tag)) throw invalid();
    const { replace, expectedPin, confirmedPin } = enrollmentInput(input);
    const enrollHeld = async verify => {
        const ownsNode = nodeLockVerifier(nodeId);
        const verifyHeld = async () => {
            if (!ownsNode() || await verify() === false || !ownsNode()) throw fail('REBUILD_LOCK_LOST');
        };
        const cards = connection.collection(Node.collection.name);
        const assertStillCurrent = async initial => {
            const current = await readCard(cards, _id, writeFields);
            if (!current || !sameFields(initial, current, writeFields)) throw changed();
        };
        await verifyHeld();
        await assertNoPendingRelayAccounts(connection);
        const initial = await readCard(cards, _id, writeFields);
        const endpoint = endpointFor(initial, nodeId, replace === true);
        if (endpointTag(nodeId, initial) !== tag) throw changed();
        const identity = readIdentity(initial);
        if (replace && (identity.status !== 'pinned' || identity.pin !== expectedPin)) throw mismatch();
        if (identity.status === 'review') throw alreadySet();

        await verifyHeld();
        const probe = sshProbe.createRelayIdentityProbe();
        const transport = probeTransport(endpoint);
        const pin = await probePin(probe, transport);
        await assertStillCurrent(initial);
        if (!replace && identity.status === 'pinned') {
            if (identity.pin === pin) throw alreadySet();
            throw Object.assign(fail('PORTAL_IDENTITY_KEY_CHANGED'), { detail: {
                pinnedFingerprint: fingerprint(identity.pin), observedFingerprint: fingerprint(pin),
            } });
        }
        if (confirmedPin && pin !== confirmedPin) throw mismatch();
        if (replace && pin === identity.pin) throw alreadySet();

        let assertReplaceAllowed, invalidateIdentityConnections;
        const oldIdentity = { nodeId, machineId: identity.machineId, sshHostKeySha256: identity.pin };
        if (replace) {
            ({ assertReplaceAllowed } = require('./rebuildPortalIdentityReferences'));
            ({ invalidateIdentityConnections } = require('./nodeSSH'));
            if (typeof assertReplaceAllowed !== 'function' || typeof invalidateIdentityConnections !== 'function') throw unavailable();
            await verifyHeld();
            await assertReplaceAllowed(connection, oldIdentity, endpoint.host);
            await assertStillCurrent(initial);
        }
        const { privateKey, password } = initial.ssh ?? {};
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
        // `replace` confirms the old and new SSH keys, not a change of host.
        // A different machine must use a separately authorized workflow.
        if (replace && machineId !== identity.machineId) throw fail('PORTAL_IDENTITY_MACHINE_MISMATCH');

        // The existing writer excludes cooperating edits. Also fence all raw
        // endpoint, credential and legacy identity fields in the atomic write.
        const predicate = { _id, $expr: { $and: writeFields.map(key => exactField(initial, key)) } };
        const update = { $set: { machineId, sshHostKeySha256: pin } };
        const aliases = legacyPinFields.filter(key => field(initial, key) !== undefined);
        // Preserve Setup provenance, not the trust method of the old key.
        // Mark only replacements of complete pairs actually enrolled by Setup.
        const trustSource = replace && setupEnrolled(initial) ? 'rotated' : undefined;
        if (trustSource) update.$set[trustSourceField] = trustSource;
        else if (initial[trustSourceField] !== undefined) aliases.push(trustSourceField);
        if (aliases.length) update.$unset = Object.fromEntries(aliases.map(key => [key, '']));
        await verifyHeld();
        await assertNoPendingRelayAccounts(connection);
        if (replace) await assertReplaceAllowed(connection, oldIdentity, endpoint.host);
        await verifyHeld();
        let ack;
        try { ack = await cards.updateOne(predicate, update, writeOptions); }
        catch { /* The server may have committed before the reply was lost. */ }
        if (ack?.acknowledged === true && ack.matchedCount === 0) throw changed();
        const acknowledged = ack?.acknowledged === true && ack.matchedCount === 1 && ack.modifiedCount === 1;
        if (!acknowledged && !replace) throw unavailable();
        // Invalidate before a fallible readback once acknowledged. After a lost
        // ACK a failed read cannot establish that the old session is still safe.
        if (replace && acknowledged) await invalidateIdentityConnections(nodeId, identity.pin);
        let persisted;
        try { persisted = await readCard(cards, _id, writeFields); }
        catch (error) {
            if (replace && !acknowledged) await invalidateIdentityConnections(nodeId, identity.pin);
            throw error;
        }
        if (replace && !acknowledged && (!persisted || readIdentity(persisted).pin !== identity.pin)) {
            await invalidateIdentityConnections(nodeId, identity.pin);
        }
        if (!persisted || persisted.machineId !== machineId || persisted.sshHostKeySha256 !== pin
            || persisted.ssh?.machineId !== undefined || persisted.ssh?.hostKeySha256 !== undefined
            || persisted[trustSourceField] !== trustSource
            || !sameFields(initial, persisted, [...endpointFields, ...credentialFields])) throw unavailable();
        // Keep an ambiguous write response even when the readback proves the new pin.
        if (!acknowledged) throw unavailable();
        await verifyHeld();
        return { nodeId, status: 'pinned' };
    };
    try { return await makeLocks().run(verify => withNode(nodeId, () => enrollHeld(verify)), { allowStaleUnlock: false }); }
    catch (error) {
        if (replace && ['REBUILD_BUSY', 'REBUILD_AGENT_WRITER_BLOCKED'].includes(error?.code)) throw fail('PORTAL_IDENTITY_BUSY');
        throw error;
    }
}

module.exports = { eligible, setupCandidate, readPortalIdentity, probePortalIdentity, enrollPortalIdentity };
