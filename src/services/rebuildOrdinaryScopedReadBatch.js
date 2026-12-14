'use strict';

const { isIP } = require('node:net');

const maxNodes = 3;
const machineId = value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value);

function address(host) {
    const family = isIP(host);
    if (family === 4) return host;
    if (family !== 6 || host.includes('%')) return undefined;
    const ipv6 = new URL(`http://[${host}]/`).hostname.slice(1, -1);
    const mapped = /^::ffff:([a-f0-9]{1,4}):([a-f0-9]{1,4})$/.exec(ipv6);
    if (!mapped) return ipv6;
    return mapped.slice(1).flatMap(word => {
        const number = parseInt(word, 16);
        return [number >>> 8, number & 255];
    }).join('.');
}

async function readNodesSerial(ids, read) {
    const results = [];
    for (const id of ids) results.push(await read(id));
    return results;
}

// Only use this after the original transports have attested their endpoints.
// The card and the effective DIRECT endpoint may differ. Use the latter when
// bound and treat a shared IP as one host even across SSH ports or accounts.
function createOrdinaryScopedReadBatch(cards, transports, bindings) {
    const hosts = new Map(cards.map(card => {
        const id = String(card._id), bound = bindings.get(id)?.binding, transport = transports.get(id);
        const machine = bound?.machineId ?? card.machineId ?? card.ssh?.machineId;
        const ip = address(bound ? bound.host : card.ip);
        const proved = machineId(machine) && ip && transport && (card.machineId == null || card.machineId === machine) &&
            (card.ssh?.machineId == null || card.ssh.machineId === machine);
        return [id, proved ? { machine, ip, transport } : undefined];
    }));
    const conflict = (a, b) => a.machine === b.machine || a.ip === b.ip || a.transport === b.transport;
    return async function readNodes(ids, read) {
        const roster = [...ids];
        if (roster.some(id => !hosts.has(id) || !hosts.get(id) || hosts.get(id).transport !== transports.get(id)))
            return readNodesSerial(roster, read);
        const results = [];
        for (let i = 0; i < roster.length;) {
            const batch = [roster[i++]];
            while (i < roster.length && batch.length < maxNodes &&
                batch.every(id => !conflict(hosts.get(id), hosts.get(roster[i])))) batch.push(roster[i++]);
            // Wait for each started read before surfacing an error or letting
            // the caller advance its phase, release leases or drain windows.
            const settled = await Promise.allSettled(batch.map(async id => read(id)));
            for (const result of settled) {
                if (result.status === 'rejected') throw result.reason;
                results.push(result.value);
            }
        }
        return results;
    };
}

module.exports = { createOrdinaryScopedReadBatch, readNodesSerial };
