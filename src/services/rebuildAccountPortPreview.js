'use strict';

const { isIP } = require('node:net');

const SS_COMMAND = '/usr/bin/ss -Hltnu';
const MAX_SS_BYTES = 1024 * 1024;
const unconfirmed = 'REBUILD_L2TP_ACCOUNT_PORTS_UNCONFIRMED';
const collision = 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION';
const refusals = new WeakMap();
function refuse(code, fields) {
    const error = Object.assign(new Error(code), { code });
    refusals.set(error, Object.freeze({ code, ...fields }));
    return error;
}
const portRefusalForError = error => refusals.get(error);
const validPort = n => Number.isSafeInteger(n) && n >= 1 && n <= 65535;

function endpointPort(endpoint, peer) {
    const colon = endpoint.lastIndexOf(':');
    if (colon < 1) return;
    const address = endpoint.slice(0, colon), service = endpoint.slice(colon + 1);
    if (address !== '*') {
        // ss can put the IPv6 device qualifier inside or outside the brackets.
        // Validate the literal without the qualifier: isIP alone accepts loose IPv6 zones.
        const outside = /^\[([^%\[\]]+)\]%(.*)$/.exec(address);
        const bracketed = address.startsWith('[') && address.endsWith(']');
        const literal = bracketed ? address.slice(1, -1) : address;
        const zone = literal.indexOf('%');
        const ip = outside ? outside[1] : zone === -1 ? literal : literal.slice(0, zone);
        const device = outside ? outside[2] : zone === -1 ? null : literal.slice(zone + 1);
        const family = isIP(ip);
        if (!family) return;
        if (device !== null) {
            // IFNAMSIZ counts bytes and includes the NUL terminator. Reject Unicode whitespace too.
            if (device === '' || Buffer.byteLength(device) > 15 || /[\s\p{White_Space}/%[\]:\x00]/u.test(device)) return;
            if ((bracketed || outside) && family !== 6) return;
        }
    }
    if (peer && (service === '*' || service === '0')) return 0;
    if (/^[1-9][0-9]{0,4}$/.test(service) && validPort(Number(service))) return Number(service);
}

// All rows must be accounted for, even if a row concerns an unrelated port.
// Never turn a partial/malformed census into a definitive absence.
function parseListenerInventory(reply) {
    if (reply?.code !== 0 || reply.stderr !== '' || typeof reply.stdout !== 'string'
        || Buffer.byteLength(reply.stdout) > MAX_SS_BYTES) throw refuse(unconfirmed);
    const inventory = { tcp: new Set(), udp: new Set() };
    if (reply.stdout === '') return inventory;
    if (!reply.stdout.endsWith('\n')) throw refuse(unconfirmed);
    for (const line of reply.stdout.slice(0, -1).split('\n')) {
        const row = /^(tcp[ \t]+LISTEN|udp[ \t]+UNCONN)[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+(\S+)[ \t]+(\S+)[ \t]*$/.exec(line);
        if (!row) throw refuse(unconfirmed);
        const port = endpointPort(row[2], false);
        if (port === undefined || endpointPort(row[3], true) === undefined) throw refuse(unconfirmed);
        inventory[row[1].slice(0, 3)].add(port);
    }
    return inventory;
}

async function checkAccountPorts(accountMap, transport) {
    let inventory;
    try { inventory = parseListenerInventory(await transport.observeAccountPorts()); }
    catch { throw refuse(unconfirmed); }
    // This snapshot is not ownership or a reservation. Even a matching MAIN
    // config/tag is not grounds to exempt a live socket. Compare only the map
    // already emitted by the allocator, never feed observed ports back into it.
    for (const port of [...new Set(accountMap.map(row => row.port))].sort((a, b) => a - b)) {
        for (const protocol of ['tcp', 'udp']) {
            if (inventory[protocol].has(port)) throw refuse(collision, { protocol, port });
        }
    }
}

module.exports = { SS_COMMAND, MAX_SS_BYTES, parseListenerInventory, checkAccountPorts, portRefusalForError };
