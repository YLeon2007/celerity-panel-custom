'use strict';

const codes = Object.freeze([
    'ssh-opening', 'ssh-ready', 'identity-begin', 'identity-ready',
    'core-xray-prepare', 'core-xray-fetch-installer', 'core-xray-run-installer', 'core-xray-already-installed', 'core-xray-ready',
    'core-hysteria-install', 'core-hysteria-ready', 'node-config-begin', 'node-tls-begin', 'node-tls-ready', 'node-config-ready',
    'node-firewall-attempt', 'service-start-begin', 'service-start-ready',
    'agent-ssh-opening', 'agent-ssh-ready', 'agent-fetch', 'agent-transfer', 'agent-binary-install', 'agent-binary-ready',
    'agent-config-begin', 'agent-config-ready', 'agent-tls-begin', 'agent-tls-ready', 'agent-unit-ready',
    'agent-firewall-attempt', 'agent-firewall-skipped', 'agent-start-begin', 'agent-start-ready', 'verify-begin', 'verify-ready',
]);
const allowed = new Set(codes);
const maxSetupLog = 64;
// The verified offline kit admits agent binaries up to 32 MiB.
const maxFileBytes = 32 * 1024 * 1024;
const validSetupFileBytes = (code, value) => code === 'agent-transfer' &&
    Number.isSafeInteger(value) && value > 0 && value <= maxFileBytes;

function entry(at, code, fileBytes) {
    return { at, code, ...(validSetupFileBytes(code, fileBytes) && { fileBytes }) };
}

function isoTime(value) {
    if (typeof value !== 'string' || value.length !== 24) return;
    const ms = Date.parse(value);
    if (Number.isFinite(ms) && new Date(ms).toISOString() === value) return value;
}

function projectSetupLog(value) {
    if (!Array.isArray(value)) return [];
    return value.slice(-maxSetupLog).flatMap(row => {
        const at = isoTime(row?.at), code = row?.code;
        return at && allowed.has(code) ? [entry(at, code, row.fileBytes)] : [];
    }).sort((a, b) => a.at.localeCompare(b.at));
}

function createSetupLog(now, previous) {
    const rows = projectSetupLog(previous);
    return {
        append(code, fileBytes) {
            if (!allowed.has(code)) return false;
            const at = now().toISOString();
            const last = rows.at(-1)?.at;
            // Keep emission order across equal timestamps and clock steps.
            rows.push(entry(last > at ? last : at, code, fileBytes));
            if (rows.length > maxSetupLog) rows.shift();
            return true;
        },
        snapshot: () => rows.slice(),
    };
}

module.exports = { codes, maxSetupLog, isoTime, projectSetupLog, createSetupLog, validSetupFileBytes };
