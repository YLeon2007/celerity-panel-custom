'use strict';

const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { BlockList, isIP } = require('node:net');
const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual } = require('node:util');
const { Types: { ObjectId } } = require('mongoose');
const { cascadeListenRole } = require('../utils/cascadeTransport');
const { canonicalIpv6, isGlobalIpv6 } = require('../utils/netAddress');

const SSH_PORT = 22; // Only the existing, standard management service; never choose another port.
const ids = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const portNumber = value => Number.isSafeInteger(value) && value > 0 && value <= 65535;
const nonzero = value => typeof value === 'string' && /[1-9a-f]/.test(value);
const credential = value => typeof value === 'string' && value.length > 0;
const projection = Object.freeze({ _id: 1, active: 1, type: 1, role: 1, cascadeRole: 1, useCustomConfig: 1,
    ip: 1, ipv6: 1, machineId: 1, sshHostKeySha256: 1, ssh: 1 });
const special = new BlockList();
for (const [address, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]]) {
    special.addSubnet(address, bits, 'ipv6');
}
const hostProgram = readFileSync(join(__dirname, 'rebuildWizardIpv6Observer.py'), 'utf8');
const command = `exec /usr/bin/timeout -k 1s 3s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -S -c '${hostProgram.replaceAll("'", "'\\''")}'`;

function validSelection(value) {
    return value && Object.getPrototypeOf(value) === Object.prototype && Reflect.ownKeys(value).length === 3
        && ['sourceId', 'targetId', 'mode'].every(key => Object.hasOwn(value, key))
        && ids(value.sourceId) && ids(value.targetId) && value.sourceId !== value.targetId
        && ['forward', 'reverse'].includes(value.mode);
}

function connection(row, id, roles) {
    if (!row || String(row._id) !== id || row.active !== true || row.type !== 'xray' || row.useCustomConfig
        || !roles.includes(row.cascadeRole) || (row.role ?? row.cascadeRole) !== row.cascadeRole
        || typeof row.ip !== 'string' || !isIP(row.ip) || row.ip.includes('%')) return null;
    const { machineId, sshHostKeySha256 } = require('./rebuildMainAuthority').mainCardIdentity(row);
    const { port = SSH_PORT, username = 'root', privateKey, password } = row.ssh ?? {};
    if (!nonzero(machineId) || !nonzero(sshHostKeySha256) || !portNumber(port)
        || typeof username !== 'string' || !/^[A-Za-z_][A-Za-z0-9_.-]{0,63}(?![\s\S])/.test(username)
        || (privateKey != null && typeof privateKey !== 'string') || (password != null && typeof password !== 'string')
        || (!credential(privateKey) && !credential(password))) return null;
    return { node: { _id: row._id, ip: row.ip, ssh: { port, username, privateKey, password } }, machineId,
        pins: { expectedHostKeySha256: sshHostKeySha256, expectedEndpoint: { ip: row.ip, port, username } } };
}

// Internal entry point for MAIN and the guarded HTTP ingress. The latter adds
// session authorization only; no authority, host, port or command comes from it.
function createWizardIpv6AddressProbe({ Node, SSH } = {}) {
    const pending = new Set();
    return async function checkWizardIpv6Address(input, { live: admitted = () => true, verify = admitted } = {}) {
        if (!validSelection(input)) return 'not-checked';
        const { sourceId, targetId, mode } = input;
        if (pending.size >= 8 || pending.has(sourceId) || pending.has(targetId)) return 'not-checked';
        pending.add(sourceId); pending.add(targetId);
        try {
            const deadline = performance.now() + 24000;
            const live = () => performance.now() < deadline && admitted() === true;
            const read = id => (Node ?? require('../models/hyNodeModel')).collection.findOne({ _id: new ObjectId(id) }, {
                projection, readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 1500,
            });
            const snapshot = () => Promise.all([read(sourceId), read(targetId)]);
            const authorized = async () => live() === true && await verify() === true && live() === true;
            if (!await authorized()) return 'not-checked';
            const initial = await snapshot();
            const [source, target] = initial;
            const from = connection(source, sourceId, ['portal', 'relay']);
            const to = connection(target, targetId, ['bridge', 'relay']);
            if (!from || !to || from.machineId === to.machineId || from.pins.expectedHostKeySha256 === to.pins.expectedHostKeySha256
                || (from.node.ip === to.node.ip && from.node.ssh.port === to.node.ssh.port)) return 'not-checked';
            const forward = cascadeListenRole(mode) === 'bridge';
            const [dialer, peer] = forward ? [from, to] : [to, from];
            const { ipv6: address } = forward ? target : source;
            if (peer.node.ssh.port !== SSH_PORT || !isGlobalIpv6(address) || canonicalIpv6(address) !== address
                || special.check(address, 'ipv6')) return 'not-checked';
            const current = async () => live() === true && isDeepStrictEqual(await snapshot(), initial) && await authorized();
            const Observer = SSH ?? require('./nodeSSH');
            const observe = async ({ node, pins, machineId }, stage) => {
                if (!await current() || live() !== true) return null;
                const timeout = Math.min(5000, Math.floor(deadline - performance.now()));
                if (timeout <= 0) return null;
                const reply = await new Observer(node, pins).execObserverOnce(`${command} ${stage} ${machineId} ${address}`,
                    { timeout, maxOutputBytes: 128, allow: live, verify: current });
                return reply?.code === 0 && reply.stderr === '' && typeof reply.stdout === 'string' ? reply.stdout : null;
            };
            const before = await observe(peer, 'peer');
            if (before === null || !/^[a-f0-9]{64}\n(?![\s\S])/.test(before)) return 'not-checked';
            if (await observe(dialer, 'dial') !== '') return 'not-checked';
            if (await observe(peer, 'peer') !== before || !await current()) return 'not-checked';
            return 'address-reachable';
        } catch { return 'not-checked'; }
        finally { pending.delete(sourceId); pending.delete(targetId); }
    };
}

const checkWizardIpv6Address = createWizardIpv6AddressProbe();
module.exports = { checkWizardIpv6Address, createWizardIpv6AddressProbe, validSelection };
