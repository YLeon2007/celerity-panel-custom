'use strict';

const { isIPv4 } = require('node:net');

const ACCOUNT_EXIT_ASSIGNED = 'REBUILD_ACCOUNT_EXIT_ASSIGNED';
const ACCOUNT_EXIT_ASSIGNED_KEY = 'rebuildL2tp.messages.accountExitAssigned';
const APPLIED_ACCOUNT_MAP = 'rebuildAppliedAccountMap';
class AccountExitAssignedError extends Error {
    constructor() {
        super(ACCOUNT_EXIT_ASSIGNED);
        this.code = ACCOUNT_EXIT_ASSIGNED;
    }
}

// Do not interpret malformed persisted data as inheritance. An absent field
// is the stock legacy path; an explicit empty array is also safe to retire.
const hasAppliedAccountExits = state => !!state && Object.hasOwn(state, APPLIED_ACCOUNT_MAP)
    && (!Array.isArray(state[APPLIED_ACCOUNT_MAP]) || state[APPLIED_ACCOUNT_MAP].length !== 0);
const hasDesiredAccountExit = row => row?.rebuildExit != null;
function assertRelayAccountExitsClear(states, accounts) {
    if (states.some(hasAppliedAccountExits) || accounts.some(hasDesiredAccountExit)) throw new AccountExitAssignedError();
}

function validAppliedAccountMap(map) {
    if (!Array.isArray(map) || map.length > 2048) return false;
    const ips = new Set();
    for (const row of map) {
        if (!row || typeof row !== 'object' || Object.keys(row).length !== 2 || !Object.hasOwn(row, 'ipAddress')
            || !Object.hasOwn(row, 'port') || !isIPv4(row.ipAddress) || ips.has(row.ipAddress)
            || !Number.isInteger(row.port) || row.port < 1 || row.port > 65535) return false;
        ips.add(row.ipAddress);
    }
    return true;
}

// A caller must use the full State roster, not just installed/eligible relays.
// No attempt to reconstruct applied state from desired replicas or host data.
function collectAppliedAccountIps(states, invalid) {
    const ips = new Set();
    for (const state of states) {
        if (!Object.hasOwn(state, APPLIED_ACCOUNT_MAP)) continue;
        const map = state[APPLIED_ACCOUNT_MAP];
        if (!validAppliedAccountMap(map)) throw invalid();
        for (const { ipAddress } of map) ips.add(ipAddress);
    }
    return ips;
}

module.exports = { ACCOUNT_EXIT_ASSIGNED, ACCOUNT_EXIT_ASSIGNED_KEY, APPLIED_ACCOUNT_MAP, AccountExitAssignedError,
    hasAppliedAccountExits, hasDesiredAccountExit, assertRelayAccountExitsClear, validAppliedAccountMap, collectAppliedAccountIps };
