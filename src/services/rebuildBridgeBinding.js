'use strict';

const { isIP } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { mongo: { ObjectId } } = require('mongoose');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { applyWriterVerifier, nodeLockVerifier } = require('./rebuildLocks');
const { createBridgeBindingTransport, profileSha256 } = require('./rebuildTransport');
const { TOPOLOGY_EXECUTION_CONTEXTS } = require('../modules/relay-l2tp/domain/topologyExecutionContext');
const { checkedEnrollment } = require('../modules/relay-l2tp/repositories/topologyExecutionBindingStore');

const read = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 5000 };
const cardProjection = { ip: 1, type: 1, active: 1, cascadeRole: 1, role: 1, useCustomConfig: 1,
    machineId: 1, sshHostKeySha256: 1, 'ssh.port': 1, 'ssh.username': 1,
    'ssh.machineId': 1, 'ssh.hostKeySha256': 1, 'ssh.privateKey': 1, 'ssh.password': 1 };
const fail = (code = 'REBUILD_BRIDGE_BINDING_UNPROVED') => Object.assign(new Error(code), { code });
const need = yes => { if (!yes) throw fail(); };
const hex = (value, size) => typeof value === 'string' && value.length === size && /^[a-f0-9]+$/.test(value) && /[1-9a-f]/.test(value);

// Private read-only admission sample for a future ordinary Apply. The caller
// must hold the stock Apply verifier and this node's local lock throughout.
// This authenticates the SSH endpoint, not BRIDGE ownership, config or runtime.
// No connector, credentials, command executor or permission to write escapes.
async function observeVerifiedBridgeBinding({ Node, nodeId }) {
    const checkNode = nodeLockVerifier(nodeId);
    const context = process.env.PANEL_DOMAIN;
    let transport, finish;
    try {
        need(typeof nodeId === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(nodeId)
            && TOPOLOGY_EXECUTION_CONTEXTS.some(row => row.hostIdentity === context));
        const verifyLock = applyWriterVerifier(Node.db);
        const writer = async () => {
            need(checkNode() && process.env.PANEL_DOMAIN === context);
            await verifyLock();
            need(checkNode() && process.env.PANEL_DOMAIN === context);
        };
        const db = Node.db.db, nodes = db.collection(Node.collection.name);
        // This is the immutable native enrollment produced by preEnroll, not
        // the config owner or a DIRECT grant (admission is relay-only).
        const enrollments = db.collection('topologyexecutionenrollments');
        const capture = async () => {
            await writer();
            const card = await nodes.findOne({ _id: new ObjectId(nodeId) }, { ...read, projection: cardProjection });
            const rows = await enrollments.find({ nodeId }, { ...read, limit: 2 }).toArray();
            await writer();
            need(card?._id instanceof ObjectId && card._id.toHexString() === nodeId && card.type === 'xray'
                && card.active === true && card.cascadeRole === 'bridge' && (card.role === undefined || card.role === 'bridge')
                && (card.useCustomConfig === undefined || card.useCustomConfig === false));
            const { ip, ssh } = card;
            const { port, username, privateKey, password } = ssh ?? {};
            need(typeof ip === 'string' && !ip.includes('%') && isIP(ip) && Number.isInteger(port) && port > 0 && port <= 65535
                && typeof username === 'string' && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}[$]?(?![\s\S])/.test(username)
                && [privateKey, password].every(value => value === undefined || typeof value === 'string') && (privateKey || password));
            need(Array.isArray(rows) && rows.length === 1);
            const enrollment = checkedEnrollment(rows[0]), { nodeIdentity: identity } = enrollment;
            need(enrollment.nodeId === nodeId && enrollment.targetProfile === 'xray-bridge' && enrollment.executionContext === context
                && equal(enrollment.endpoint, { ip, port, username }) && hex(identity.machineId, 32) && hex(identity.sshHostKeySha256, 64));
            const cardIdentity = mainCardIdentity(card);
            need(Object.keys(cardIdentity).every(key => cardIdentity[key] === null || cardIdentity[key] === identity[key]));
            return { card, enrollment };
        };
        const initial = await capture();
        const verify = async () => {
            need(equal(await capture(), initial));
            return true;
        };
        const { card: { ip, ssh }, enrollment } = initial;
        const target = { _id: nodeId, ip, ssh: { port: ssh.port, username: ssh.username, privateKey: ssh.privateKey, password: ssh.password } };
        transport = createBridgeBindingTransport(target, enrollment.nodeIdentity, verify);
        await transport.attest();
        need(await transport.verify() === true);
        finish = async () => {
            await verify();
            const { _id, ownerGeneration, proofId, endpoint: { port, username }, nodeIdentity: { machineId, sshHostKeySha256 } } = enrollment;
            return Object.freeze({ generation: profileSha256(JSON.stringify(['rebuild-bridge-binding-v1', context, nodeId,
                _id, ownerGeneration, proofId, ip, port, username, machineId, sshHostKeySha256])) });
        };
    } catch { /* Do not leak card, commands or native diagnostics. */ }
    try { if (transport) need(await transport.close() === true); }
    catch { throw fail('REBUILD_BRIDGE_BINDING_CLOSE_UNCONFIRMED'); }
    if (finish) try { return await finish(); } catch { /* Closing read was not confirmed. */ }
    throw fail();
}

module.exports = { observeVerifiedBridgeBinding };
