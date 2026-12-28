'use strict';

const { isIP } = require('node:net');
const { Types: { ObjectId } } = require('mongoose');
const { CASCADE_TRANSPORTS, cascadeListenRole, tunnelSocketProtocol } = require('../utils/cascadeTransport');
const { SS_COMMAND, MAX_SS_BYTES, parseListenerInventory } = require('./rebuildAccountPortPreview');

const fields = ['sourceId', 'targetId', 'mode', 'tunnelTransport', 'tunnelPort', 'candidates'];
const maxCandidates = 12;
const validPort = n => Number.isSafeInteger(n) && n >= 1 && n <= 65535;
const validId = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/i.test(id);
const invalid = () => Object.assign(new Error('REBUILD_INVALID_REQUEST'), { code: 'REBUILD_INVALID_REQUEST' });

function parseChainPortCheck(body) {
    if (!body || Object.getPrototypeOf(body) !== Object.prototype || Reflect.ownKeys(body).length !== fields.length
        || !fields.every(key => Object.hasOwn(body, key))) throw invalid();
    const { sourceId, targetId, mode, tunnelTransport, tunnelPort, candidates } = body;
    if (!validId(sourceId) || !validId(targetId) || sourceId.toLowerCase() === targetId.toLowerCase()
        || !['reverse', 'forward'].includes(mode) || !CASCADE_TRANSPORTS.includes(tunnelTransport) || !validPort(tunnelPort)
        || !Array.isArray(candidates) || candidates.length > maxCandidates
        || ![...candidates].every(port => validPort(port) && port !== tunnelPort)
        || new Set(candidates).size !== candidates.length) throw invalid();
    return { sourceId: sourceId.toLowerCase(), targetId: targetId.toLowerCase(), mode, tunnelTransport, tunnelPort,
        candidates: [...candidates] };
}

const membership = Object.freeze({ _id: 1, active: 1, type: 1, role: 1, cascadeRole: 1, useCustomConfig: 1 });
const connection = Object.freeze({ ...membership, ip: 1, ssh: 1, sshHostKeySha256: 1, machineId: 1 });
const eligible = (row, id, roles) => row && String(row._id) === id && row.active === true && row.type === 'xray'
    && !row.useCustomConfig && roles.includes(row.cascadeRole) && (row.role ?? row.cascadeRole) === row.cascadeRole;

async function checkChainPort(Node, input) {
    const { sourceId, targetId, mode, tunnelPort, candidates } = input;
    const forward = cascadeListenRole(mode) === 'bridge';
    const listenerId = forward ? targetId : sourceId;
    const protocol = tunnelSocketProtocol(input);
    const result = (state, suggestedPort = null) => ({ listenerId, protocol, tunnelPort, state, suggestedPort });
    const read = (id, projection) => Node.collection.findOne({ _id: new ObjectId(id) }, {
        projection, readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: 1500,
    });
    let source, target;
    try { [source, target] = await Promise.all([read(sourceId, membership), read(targetId, membership)]); }
    catch { return result('not-checked'); }
    if (!eligible(source, sourceId, ['portal', 'relay']) || !eligible(target, targetId, ['relay', 'bridge'])) throw invalid();

    try {
        // Only the chosen listener supplies connection material, never the
        // peer or any request field. The stock finite observer requires a pin;
        // no unpinned/pool/reconnect fallback or raw SSH results on the wire.
        const node = await read(listenerId, connection);
        if (!eligible(node, listenerId, [forward ? target.cascadeRole : source.cascadeRole])) return result('not-checked');
        const { sshHostKeySha256 } = require('./rebuildMainAuthority').mainCardIdentity(node);
        const { ip } = node;
        if (!sshHostKeySha256 || typeof ip !== 'string' || !isIP(ip)
            || (!node.ssh?.privateKey && !node.ssh?.password)) return result('not-checked');
        const port = node.ssh.port || 22, username = node.ssh.username || 'root';
        const NodeSSH = require('./nodeSSH');
        const ssh = new NodeSSH({ ...node, ssh: { ...node.ssh, port, username } }, {
            expectedHostKeySha256: sshHostKeySha256, expectedEndpoint: { ip, port, username },
        });
        const inventory = parseListenerInventory(await ssh.execObserverOnce(SS_COMMAND, { timeout: 5000, maxOutputBytes: MAX_SS_BYTES }));
        const occupied = inventory[protocol];
        // One complete snapshot, not a reservation or proof of future Apply.
        return occupied.has(tunnelPort) ? result('occupied', candidates.find(candidate => !occupied.has(candidate))) : result('free');
    } catch { return result('not-checked'); }
}

module.exports = { checkChainPort, parseChainPortCheck };
