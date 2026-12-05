'use strict';

// Unmounted. The caller must already own the live host-key- and machine-attested
// direct session. No dialing, arbitrary exec parameters, or release authority.
const { createHash } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { bundledMembershipReceiverCommand } = require('./rebuildRelayDirect');

const MAX_FRAME = 24 * 1024 * 1024; // includes LF
const MAX_TIME = 30 * 60 * 1000;
const MAIN = 8 * 1024 * 1024;
const AGENT = 65536;
const AGENT_SHA = 'e4d1f39f3b61b5007f1c13b97edced139af5604f135746254c73ad803b593580';
const XRAY_SHA = new Set(['8255dd939c34cf966cc91517b6324dd3c8d0bcf49ffac8beca049a38c46845ed',
    'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d']);
const TAG = /^[A-Za-z0-9_.:-]{1,128}$/;
const ID = /^[0-9a-f]{32}$/;
const SHA = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const used = new WeakSet();
const unknown = () => Object.assign(new Error('REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN'), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN' });
const need = value => { if (!value) throw unknown(); };
const sha = value => createHash('sha256').update(value).digest('hex');
const exact = (pattern, text) => typeof text === 'string' && pattern.exec(text)?.[0] === text;
const id = text => exact(ID, text) && text !== '0'.repeat(32);
const tuple = (value, n) => { need(Array.isArray(value) && value.length === n); return value; };
const rows = (value, n) => { need(Array.isArray(value) && value.length > 0 && value.length <= n); return value; };
const number = (value, min = 0n, max = (1n << 64n) - 1n) => {
    need(exact(/^(?:0|[1-9][0-9]{0,19})$/, value));
    const n = BigInt(value);
    need(n >= min && n <= max);
    return n;
};
function generation(value) {
    tuple(value, 3).forEach((part, i) => number(part, i === 0 ? 0n : 1n));
}
function metadata(value) {
    const [mode, uid, gid] = tuple(value, 3);
    number(uid, 0n, 0n);
    number(gid, 0n, 0xffffffffn);
    return number(mode, 0n, 0o777n);
}
function processPin(value) {
    const [pid, invocation, start, executable, net] = tuple(value, 5);
    number(pid, 1n, 0x7fffffffn);
    need(id(invocation));
    number(start, 1n);
    const [gen, meta] = tuple(executable, 2);
    generation(gen);
    const mode = metadata(meta);
    need((mode & 0o111n) !== 0n && (mode & 0o022n) === 0n);
    const [dev, ino] = tuple(net, 2);
    number(dev);
    number(ino, 1n);
}
function imageBytes(value, limit) {
    need(typeof value === 'string' && value.length > 0 && value.length <= 4 * Math.ceil(limit / 3));
    const bytes = Buffer.from(value, 'base64');
    need(bytes.length > 0 && bytes.length <= limit && bytes.toString('base64') === value);
}
function validate(value, proofSha) {
    const [tag, old, next, processes, binaries, accounts, routes] = tuple(value, 7);
    need(exact(TAG, tag));
    const limits = [MAIN, AGENT];
    tuple(old, 2).forEach((image, i) => {
        const [bytes, meta, gen] = tuple(image, 3);
        imageBytes(bytes, limits[i]);
        need([0o600n, 0o640n, 0o644n].includes(metadata(meta)));
        generation(gen);
    });
    tuple(next, 2).forEach((bytes, i) => imageBytes(bytes, limits[i]));
    const [x, a] = tuple(processes, 2);
    processPin(x);
    processPin(a);
    need(x[0] !== a[0] && x[1] !== a[1] && x[4][0] === a[4][0] && x[4][1] === a[4][1]);
    const [xray, agent, proof] = tuple(binaries, 3);
    need(XRAY_SHA.has(xray) && agent === AGENT_SHA && proof === proofSha);
    const ids = new Set();
    let previous = '';
    for (const row of rows(accounts, 5000)) {
        const [email, uuid] = tuple(row, 2);
        need(exact(/^[!-~]{1,254}$/, email) && email === email.toLowerCase() && email > previous && exact(UUID, uuid) && !ids.has(uuid));
        previous = email;
        ids.add(uuid);
    }
    for (const phase of tuple(routes, 2)) {
        const contexts = new Set();
        for (const row of rows(phase, 32)) {
            const [inbound, network, port, outbound, ip] = tuple(row, 5);
            need(exact(TAG, inbound) && (network === 'tcp' || network === 'udp') && exact(TAG, outbound) && typeof ip === 'string' && ip.length <= 15);
            number(port, 1n, 65535n);
            const parts = ip.split('.');
            need(parts.length === 4);
            for (const part of parts) number(part, 0n, 255n);
            const context = `${inbound}/${network}/${port}/${ip}`;
            need(!contexts.has(context));
            contexts.add(context);
        }
    }
}

async function runMembershipTransport(exec, options) {
    let held, timer, failed = false;
    try {
        const { operationId, plan, proof, proofSha256, deadline, verifyOwner } = options;
        need(exec && typeof exec.verifyConnection === 'function' && typeof exec.openHeld === 'function' && !used.has(exec));
        used.add(exec); // includes uncertain setup, never reopen the same direct endpoint
        need(Number.isFinite(deadline));
        const remaining = () => {
            const left = deadline - performance.now();
            need(Number.isFinite(left) && left >= 1 && left <= MAX_TIME);
            return Math.floor(left);
        };
        timer = setTimeout(() => { failed = true; held?.abort(); }, remaining());
        const wait = async promise => {
            let timeout;
            try {
                return await Promise.race([promise, new Promise((_, reject) => { timeout = setTimeout(() => reject(unknown()), remaining()); })]);
            } finally { clearTimeout(timeout); }
        };
        const live = () => { remaining(); need(!failed && exec.verifyConnection() === true); };
        const owner = async () => { live(); need(await wait(verifyOwner()) === true); live(); return true; };
        need(typeof verifyOwner === 'function' && id(operationId) && exact(SHA, proofSha256));
        // Round-trip once into an exclusively owned plan snapshot. Never reread
        // the caller's object after verification or across an async boundary.
        const serialized = JSON.stringify(['prepare', operationId, plan]);
        need(Buffer.byteLength(serialized) < MAX_FRAME);
        const frame = JSON.parse(serialized);
        validate(frame[2], proofSha256);
        const digest = sha(serialized + '\n');
        const { command, preamble } = bundledMembershipReceiverCommand(proof, proofSha256);
        await owner(); // before either opening an exec or sending its preamble
        const opening = Promise.resolve(exec.openHeld(command, { preamble, timeout: remaining(), maxFrameBytes: MAX_FRAME, maxReplyBytes: 512,
            verifyBeforeFrame: owner, attestExit: true }));
        void opening.then(channel => { if (failed) channel.abort(); }).catch(() => {});
        held = await wait(opening);
        const prepared = await wait(held.request(frame));
        const [kind, op, pin, nonce, mode] = tuple(prepared, 5);
        need(kind === 'prepared' && op === operationId && pin === digest && id(nonce) && mode === 'disabled');
        const receipt = await wait(held.request(['close', op, pin, nonce]));
        need(JSON.stringify(tuple(receipt, 4)) === JSON.stringify(['disabled', op, pin, nonce]));
        await wait(held.finish()); // intentional EOF, explicit remote exit zero, stdout/stderr EOF, then channel close
        await owner(); // still the original pinned connection and owner
        return Object.freeze({ outcome: 'DISABLED' });
    } catch {
        failed = true;
        try { held?.abort(); } catch { /* no release or replay on revocation */ }
    } finally { clearTimeout(timer); }
    throw unknown();
}

module.exports = { runMembershipTransport, MAX_FRAME };
