'use strict';

const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { isDeepStrictEqual: equal } = require('node:util');

const SOURCE_SHA256 = 'c64f09e673c5277a1e6d02546ec975af10c9092383c3115323d234a400116723';
const ARCH = new Map([['x86_64\n', ['amd64', 62]], ['aarch64\n', ['arm64', 183]]]);
const digest = data => createHash('sha256').update(data).digest('hex');
const quote = string => `'${string.replaceAll("'", "'\\''")}'`;
const ordinary = () => process.env.NODE_ENV === 'production' && process.env.C3_REBUILD_CHAIN_APPLY === undefined;
const failure = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_PATH_UNPROVED'), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
const need = condition => { if (!condition) throw failure(); };
const isDigest = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const isNode = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(id);
const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535;
const decimal = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(value);
const pid = value => Number.isInteger(value) && value > 1 && value < 2 ** 31;
const types = ['main', 'bridge'];
const phases = ['prepared', 'cutover', 'final', 'restored'];
const maxReply = 65536;
const maxProof = 32 << 20;
const validPin = pin => isDigest(pin?.sha256) && typeof pin.generation === 'string' &&
    pin.generation.split(':').length === 3 && pin.generation.split(':').every(decimal);

function bundledProof(architecture) {
    const [arch, machine] = architecture;
    const bytes = readFileSync(join(__dirname, '../../libexec', `rebuild-scoped-path-proof-linux-${arch}`));
    need(bytes.length > 64 && bytes.length <= maxProof && bytes.subarray(0, 6).equals(Buffer.from([127, 69, 76, 70, 2, 1])) &&
        bytes.readUInt16LE(18) === machine);
    return bytes;
}

// The caller supplies original authenticated transports, the set of hosts with
// operation-held MAIN windows, and its current writer-exclusion check. The
// selected flock owner is retained across all callbacks on each touched host.
function createOrdinaryScopedPathNative({ transports, touched, verify }) {
    need(ordinary() && transports instanceof Map && touched instanceof Set && typeof verify === 'function');
    const hosts = new Map([...transports].map(([id, transport]) => {
        need(isNode(id) && typeof transport?.verifyMainConnection === 'function' && typeof transport.observeMain === 'function');
        return [id, { transport, held: touched.has(id) }];
    }));
    need(hosts.size > 0 && hosts.size <= 128 && [...touched].every(id => hosts.has(id)) &&
        new Set([...hosts.values()].map(host => host.transport)).size === hosts.size);
    const source = readFileSync(join(__dirname, 'rebuildOrdinaryScopedPathNative.py'));
    need(source.length <= 24576 && digest(source) === SOURCE_SHA256);
    const prefix = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(source.toString('utf8'))}`;
    let occupied = false, invalid = false;
    const check = async transport => {
        need(ordinary() && !invalid && await verify() === true && await transport.verifyMainConnection() === true && ordinary() && !invalid);
    };
    const execute = async (transport, command, stdin) => {
        await check(transport);
        const result = stdin === undefined ? await transport.observeMain(command) : await transport.observeMain(command, { stdin });
        await check(transport);
        need(result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string' && Buffer.byteLength(result.stdout) <= maxReply);
        return result.stdout;
    };
    async function observe({ nodeId, phase, binding, pins, checks, runtime }, rpc) {
        if (occupied) { invalid = true; throw failure(); }
        occupied = true;
        try {
            const host = hosts.get(nodeId);
            need(host && phases.includes(phase) && isDigest(binding) && types.every(profile => validPin(pins?.[profile])) &&
                checks?.nodeId === nodeId && validPort(checks.apiPort) && Array.isArray(checks.listeners) && checks.listeners.length <= 192);
            const { transport, held } = host;
            const wire = { binding, pins, held, apiPort: checks.apiPort, listeners: checks.listeners };
            let proof;
            if (rpc) {
                need(runtime && Array.isArray(checks.routes) && checks.routes.length <= 32 && Array.isArray(checks.named) && checks.named.length <= 16);
                const architecture = host.architecture ??= ARCH.get(await execute(transport, 'exec /usr/bin/uname -m'));
                need(architecture);
                proof = host.proof ??= bundledProof(architecture);
                Object.assign(wire, { runtime, contexts: checks.routes.map(({ context }) => context), tags: checks.named.map(({ tag }) => tag) });
            }
            const encoded = Buffer.from(JSON.stringify(wire)).toString('base64');
            need(encoded.length <= 49152);
            const raw = await execute(transport, `${prefix} ${encoded}${proof ? ` ${proof.length} ${digest(proof)}` : ''}`, proof);
            const { flock, ...receipt } = JSON.parse(raw);
            if (held) {
                need(Array.isArray(flock) && flock.length === 6 && pid(flock[0]) && pid(flock[4]) &&
                    [flock[1], flock[2], flock[3], flock[5]].every(decimal));
                host.flock ??= flock;
                need(equal(host.flock, flock));
            } else need(flock === null);
            need(receipt.binding === binding);
            if (!rpc) need(equal(receipt.pins, pins));
            return receipt;
        } catch {
            invalid = true;
            throw failure();
        } finally {
            occupied = false;
        }
    }
    return Object.freeze({ readHost: request => observe(request, false), testMain: request => observe(request, true) });
}

module.exports = { createOrdinaryScopedPathNative };
