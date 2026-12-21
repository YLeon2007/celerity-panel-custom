'use strict';

const codes = Object.freeze([
    'ssh-opening', 'ssh-ready', 'core-xray-prepare', 'core-xray-fetch-installer', 'core-xray-run-installer', 'core-xray-ready',
    'core-hysteria-install', 'core-hysteria-ready', 'node-config-begin', 'node-config-ready', 'service-start-begin', 'service-start-ready',
    'agent-ssh-opening', 'agent-ssh-ready', 'agent-fetch', 'agent-transfer', 'agent-binary-ready', 'agent-config-begin', 'agent-config-ready',
    'agent-unit-ready', 'agent-start-begin', 'agent-start-ready', 'verify-begin', 'verify-ready',
]);
const allowed = new Set(codes);
const maxSetupLog = 64;

function isoTime(value) {
    if (typeof value !== 'string' || value.length !== 24) return;
    const ms = Date.parse(value);
    if (Number.isFinite(ms) && new Date(ms).toISOString() === value) return value;
}

function projectSetupLog(value) {
    if (!Array.isArray(value)) return [];
    return value.slice(-maxSetupLog).flatMap(row => {
        const at = isoTime(row?.at), code = row?.code;
        return at && allowed.has(code) ? [{ at, code }] : [];
    }).sort((a, b) => a.at.localeCompare(b.at));
}

function createSetupLog(now, previous) {
    const rows = projectSetupLog(previous);
    return {
        append(code) {
            if (!allowed.has(code)) return false;
            const at = now().toISOString();
            const last = rows.at(-1)?.at;
            // Keep emission order across equal timestamps and clock steps.
            rows.push({ at: last > at ? last : at, code });
            if (rows.length > maxSetupLog) rows.shift();
            return true;
        },
        snapshot: () => rows.slice(),
    };
}

module.exports = { codes, maxSetupLog, isoTime, projectSetupLog, createSetupLog };
