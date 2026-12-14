'use strict';

const { measure } = require('./rebuildOperationTiming');

const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { isDeepStrictEqual: equal } = require('node:util');
const { markNativeFailure, pathReplyChecks } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { execFailureReason } = require('./sshExecFailure');
const { MAX_MAIN_PROOF_BYTES: maxProof, SCOPED_PATH_RPC_TIMEOUT_MS } = require('./rebuildSshLimits');

const SOURCE_SHA256 = '963e7864013a9ed2bccc89d24444d087f6935f2cc48d8e6c31dd8dd9e0f4975d';
const pathRefusals = new Map(pathReplyChecks.map(check => [`${check}\n`, `PATH_REPLY:${check}`]));
pathRefusals.set('path-systemd\n', 'PATH_SYSTEMD');
const ARCH = new Map([['x86_64\n', ['amd64', 62]], ['aarch64\n', ['arm64', 183]]]);
const digest = data => createHash('sha256').update(data).digest('hex');
const quote = string => `'${string.replaceAll("'", "'\\''")}'`;
const python = '/usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c';
const architectureProbe = `exec /usr/bin/timeout -k 1s 10s ${python} ${quote(`import os
try:
    import lzma
except ImportError:
    print('path-proof-xz')
    raise SystemExit(70)
print(os.uname().machine)`)}`;
const { scopedMode: ordinary } = require('./rebuildMode');
const failure = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_PATH_UNPROVED'), { code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED' });
const refuse = (code, nodeId, cause) => markNativeFailure(failure(), code, nodeId, cause);
const need = (condition, code, nodeId) => { if (!condition) throw refuse(code, nodeId); };
const isDigest = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const isNode = id => typeof id === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(id);
const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535;
const decimal = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(value);
const pid = value => Number.isInteger(value) && value > 1 && value < 2 ** 31;
const types = ['main', 'bridge'];
const phases = ['prepared', 'cutover', 'final', 'restored'];
const maxReply = 65536;
const xzMagic = Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
const validPin = pin => isDigest(pin?.sha256) && typeof pin.generation === 'string' &&
    pin.generation.split(':').length === 3 && pin.generation.split(':').every(decimal);

function bundledProof(architecture) {
    const [arch, machine] = architecture;
    const path = join(__dirname, '../../libexec', `rebuild-scoped-path-proof-linux-${arch}`);
    const bytes = readFileSync(path);
    need(bytes.length > 64 && bytes.length <= maxProof && bytes.subarray(0, 6).equals(Buffer.from([127, 69, 76, 70, 2, 1])) &&
        bytes.readUInt16LE(18) === machine);
    const packed = readFileSync(`${path}.xz`);
    need(packed.length > 64 && packed.length < bytes.length && packed.subarray(0, xzMagic.length).equals(xzMagic));
    return { packed, length: bytes.length, sha256: digest(bytes) };
}

// The caller supplies original authenticated transports, the set of hosts with
// operation-held MAIN windows, and its current writer-exclusion check. The
// selected flock owner is retained across all callbacks on each touched host.
function createOrdinaryScopedPathNative({ transports, touched, verify, portalId }) {
    need(ordinary() && transports instanceof Map && touched instanceof Set && typeof verify === 'function', 'PATH_INPUT', portalId);
    const hosts = new Map([...transports].map(([id, transport]) => {
        need(isNode(id) && typeof transport?.verifyMainConnection === 'function' && typeof transport.observeOrdinaryScopedPath === 'function', 'PATH_PEER', id);
        return [id, { transport, held: touched.has(id) }];
    }));
    need(hosts.size > 0 && hosts.size <= 128 && [...touched].every(id => hosts.has(id)) &&
        new Set([...hosts.values()].map(host => host.transport)).size === hosts.size, 'PATH_INPUT', portalId);
    let source;
    try { source = readFileSync(join(__dirname, 'rebuildOrdinaryScopedPathNative.py')); }
    catch (error) { throw markNativeFailure(error, 'PATH_SOURCE', portalId); }
    need(source.length <= 24576 && digest(source) === SOURCE_SHA256, 'PATH_SOURCE', portalId);
    const observer = `${python} ${quote(source.toString('utf8'))}`;
    let occupied = false, invalid = false;
    const check = async transport => {
        need(ordinary() && !invalid && await verify() === true && await transport.verifyMainConnection() === true && ordinary() && !invalid);
    };
    const execute = async (nodeId, transport, stage, command, stdin, rpcTimeout) => {
        let step = 'PATH_AUTHORITY';
        const execFailure = reason => markNativeFailure(failure(), 'PATH_EXEC', nodeId, undefined, { reason, stage });
        try {
            await check(transport);
            step = 'PATH_EXEC';
            const result = await measure('python-probe', nodeId,
                () => transport.observeOrdinaryScopedPath(command, stdin, rpcTimeout), { success: reply => reply?.code === 0 });
            step = 'PATH_AUTHORITY';
            await check(transport);
            step = 'PATH_REPLY';
            if (result?.code === 70 && result.stderr === '') {
                const refusal = pathRefusals.get(result.stdout);
                if (refusal) throw refuse(refusal, nodeId);
            }
            if (result?.code !== 0 && result?.code !== 70) {
                const status = result?.code;
                throw execFailure(Number.isInteger(status) && status > 0 && status <= 255 ? `exit:${status}` : 'ssh');
            }
            need(result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string' && Buffer.byteLength(result.stdout) <= maxReply);
            return result.stdout;
        } catch (error) {
            if (step === 'PATH_EXEC') throw execFailure(execFailureReason(error) ?? 'ssh');
            throw refuse(step, nodeId, error);
        }
    };
    const proofs = new Map();
    async function observe({ nodeId, phase, binding, pins, checks, runtime }, rpc) {
        if (occupied) { invalid = true; throw refuse('PATH_REQUEST', nodeId); }
        occupied = true;
        let step = 'PATH_REQUEST';
        try {
            const host = hosts.get(nodeId);
            need(host && phases.includes(phase) && isDigest(binding) && types.every(profile => validPin(pins?.[profile])) &&
                checks?.nodeId === nodeId && validPort(checks.apiPort) && Array.isArray(checks.listeners) && checks.listeners.length <= 192);
            const { transport, held } = host;
            const wire = { binding, pins, held, apiPort: checks.apiPort, listeners: checks.listeners };
            let proof;
            if (rpc) {
                need(runtime && Array.isArray(checks.routes) && checks.routes.length <= 32 && Array.isArray(checks.named) && checks.named.length <= 16);
                step = 'PATH_ARCH';
                const architecture = host.architecture ??= ARCH.get(await execute(nodeId, transport, 'arch', architectureProbe));
                need(architecture);
                step = 'PATH_PROOF';
                if (!proofs.has(architecture)) proofs.set(architecture, bundledProof(architecture));
                proof = proofs.get(architecture);
                Object.assign(wire, { runtime, contexts: checks.routes.map(({ context }) => context), tags: checks.named.map(({ tag }) => tag) });
            }
            step = 'PATH_WIRE';
            const encoded = Buffer.from(JSON.stringify(wire)).toString('base64');
            need(encoded.length <= 49152);
            const rpcTimeout = rpc ? SCOPED_PATH_RPC_TIMEOUT_MS : undefined;
            const remoteSeconds = rpc ? rpcTimeout / 1000 : 10;
            const read = async upload => {
                step = 'PATH_WIRE';
                const packedLength = upload ? proof.packed.length : 0;
                const proofArgs = proof ? ` ${packedLength} ${proof.length} ${proof.sha256}` : '';
                // The existing long RPC budget uses a bounded binary stdin.
                // Cache reads send only the ASCII digest plus newline.
                const stdin = proof && (upload ? proof.packed : Buffer.from(`${proof.sha256}\n`, 'ascii'));
                const raw = await execute(nodeId, transport, rpc ? 'rpc' : 'host',
                    `exec /usr/bin/timeout -k 1s ${remoteSeconds}s ${observer} ${encoded}${proofArgs}`, stdin, rpcTimeout);
                step = 'PATH_DECODE';
                const { flock, ...receipt } = JSON.parse(raw);
                step = 'PATH_FLOCK';
                if (held) {
                    need(Array.isArray(flock) && flock.length === 6 && pid(flock[0]) && pid(flock[4]) &&
                        [flock[1], flock[2], flock[3], flock[5]].every(decimal));
                    host.flock ??= flock;
                    need(equal(host.flock, flock));
                } else need(flock === null);
                step = 'PATH_BINDING';
                need(receipt.binding === binding);
                return receipt;
            };
            let receipt = await read(false);
            if (Object.hasOwn(receipt, 'proofCache')) {
                step = 'PATH_PROOF';
                need(rpc && equal(receipt, { binding, proofCache: 'miss' }));
                receipt = await read(true);
                step = 'PATH_PROOF';
                need(!Object.hasOwn(receipt, 'proofCache'));
            }
            step = 'PATH_PIN';
            if (!rpc) need(equal(receipt.pins, pins));
            return receipt;
        } catch (error) {
            invalid = true;
            throw refuse(step, nodeId, error);
        } finally {
            occupied = false;
        }
    }
    return Object.freeze({ readHost: request => measure('native-readiness', request.nodeId, () => observe(request, false)),
        testMain: request => measure('route-proof', request.nodeId, () => observe(request, true)) });
}

module.exports = { createOrdinaryScopedPathNative };
