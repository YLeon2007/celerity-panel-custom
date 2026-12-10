'use strict';

const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { isIP } = require('node:net');
const { isDeepStrictEqual: equal } = require('node:util');
const { generateBridgeSystemdService } = require('./configGenerator');
const { mainCardIdentity } = require('./rebuildMainAuthority');
const { createUnreachableTransport, profileSha256, profileBytes } = require('./rebuildTransport');
const { buildUnreachableProfilePlan, verifyUnreachableProfilePlan } = require('./rebuildUnreachableProfiles');
const { markNativeFailure } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { bridgeReplyChecks } = require('./rebuildUnreachableBridgeReplyChecks');

const LIMIT = 1 << 20;
const UNIT_HASH = profileSha256(generateBridgeSystemdService());
// The receiver independently admits only this exact listener-free shape.
const idleBridge = {
    log: { access: 'none', loglevel: 'warning' },
    inbounds: [],
    outbounds: [{ tag: 'block', protocol: 'blackhole' }, {
        tag: 'freedom', protocol: 'freedom', settings: { domainStrategy: 'UseIPv4',
            finalRules: [{ action: 'block', ip: ['geoip:private'] }, { action: 'allow' }] },
    }],
    routing: { domainStrategy: 'IPIfNonMatch', rules: [] },
};
const SHA = /^[a-f0-9]{64}(?![\s\S])/;
const ID = /^[a-f0-9]{24}(?![\s\S])/;
const id = value => value?.toHexString?.() ?? value?._id?.toHexString?.() ?? value?._id ?? value;
const port = value => Number.isInteger(value) && value > 0 && value <= 65535;
const quote = text => `'${text.replaceAll("'", "'\\''")}'`;
const error = reason => Object.assign(new Error(`REBUILD_UNREACHABLE_${reason}`), { code: `REBUILD_UNREACHABLE_${reason}` });
const need = (condition, reason) => { if (!condition) throw error(reason); };
const hash = value => typeof value === 'string' && SHA.test(value);
const text = value => typeof value === 'string' && value.isWellFormed() && Buffer.byteLength(value) <= LIMIT;
const keys = (value, expected) => value && equal(Object.keys(value).sort(), expected);
const plannerCodes = new Set(['SCOPE_UNPROVED', 'DEPENDENCY', 'UNSUPPORTED_ROLES', 'APPLIED_UNPROVED', 'SHARED_TOPOLOGY',
    'SHARED_CREDENTIAL', 'PROJECTION_UNPROVED', 'PROFILE_UNPROVED', 'REFERENCE_REMAINS', 'OBSERVATION_MISMATCH',
    'ARTIFACT_UNPROVED', 'LISTENER_SHARED', 'RULE_UNPROVED']);
const bridgeRefusals = new Map(bridgeReplyChecks.map(check => [`STEP:${check}\n`, `BRIDGE_REPLY:${check}`]));

async function guarded(verify) {
    let result;
    try { result = await verify(); } catch { throw error('HOST_AUTHORITY_UNPROVED'); }
    need(result === true || result === undefined, 'HOST_AUTHORITY_UNPROVED');
}

/**
 * Private stock adapter. `SSH` is the optional NodeSSH constructor test seam;
 * otherwise use the original non-pooled, pinned dedicated Rebuild transport.
 * `prepareLink(rawRow)` optionally returns that row's stock prepareLinks
 * result (read-only key preparation, never remote); `panelTls` is the private
 * stock composer input. Neither is needed for ordinary unencrypted wire.
 *
 * open(node,{verify,graph,linkId}) is read-only. Caller supplies ONLY the
 * admitted reachable card, with independent stored machine/key pins, and a
 * complete private graph (nodes with enrolled machine IDs on both sides, raw
 * links, independently cleared dependencies array). `verify` checks the
 * original panel writer exclusion (including classic/access-log writers),
 * card/physical binding and scope.
 * Pin plan.generation as well as baseline/candidate in Preview confirmation.
 * No probe, version request or transport is constructed for another node.
 *
 * apply({beforeEffect,verify}) is single use. The caller holds writer exclusion
 * continuously (including through settlement), calls this on a fresh confirmed
 * open and persists intent inside awaited beforeEffect. resolve true means an
 * acknowledged, independently read back publication and retired runtime.
 * After intent handoff any failure must retain intent; never retry or invert.
 * close() disconnects only. No independent root/admin schedulers are in the
 * stock writer contract. The DIRECT directory flock only excludes its consumers.
 */
function createUnreachableHost({ SSH, prepareLink, panelTls } = {}) {
    async function open(node, { verify, graph, linkId } = {}) {
        const nodeId = id(node);
        need(typeof nodeId === 'string' && ID.test(nodeId) && typeof linkId === 'string' && ID.test(linkId)
            && typeof verify === 'function', 'HOST_AUTHORITY_UNPROVED');
        const role = node.role ?? node.cascadeRole;
        // HostMainWindow/Receiver use a joined DIRECT flock *and* drain/stop
        // cc-agent, prove RoutingService and other runtime invariants, then
        // restart MAIN. There is no no-agent-stop equivalent: the independent
        // persister (including delayed startup/shutdown work) renames MAIN
        // without this flock and the agent can independently restart MAIN.
        if (role === 'relay') throw error('MAIN_HOST_AUTHORITY_UNPROVED');
        need(role === 'bridge' && node.type === 'xray' && node.active === true && !node.useCustomConfig,
            'UNSUPPORTED_ROLES');
        need(Array.isArray(graph?.dependencies) && graph.dependencies.length === 0, 'DEPENDENCY');
        need(Array.isArray(graph.nodes) && Array.isArray(graph.links), 'SCOPE_UNPROVED');
        const links = graph.links.filter(row => id(row) === linkId);
        need(links?.length === 1 && id(links[0].bridgeNode) === nodeId, 'SCOPE_UNPROVED');
        const raw = links[0];
        // A forward fixed-port listener has independent kernel absence proof.
        // Reverse BRIDGE dialers have no such proof and aren't supported here.
        need(raw.mode === 'forward' && port(raw.tunnelPort), 'BRIDGE_RUNTIME_UNSUPPORTED');
        const listener = raw.tunnelPort;
        const sourceCards = graph.nodes.filter(row => id(row) === id(raw.portalNode));
        const targetCards = graph.nodes.filter(row => id(row) === nodeId);
        need(sourceCards.length === 1 && targetCards.length === 1 && id(raw.portalNode) !== nodeId, 'SCOPE_UNPROVED');
        let identity, sourceMachine, graphMachine;
        try {
            identity = mainCardIdentity(node);
            sourceMachine = mainCardIdentity(sourceCards[0]).machineId;
            graphMachine = mainCardIdentity(targetCards[0]).machineId;
        } catch { throw error('HOST_AUTHORITY_UNPROVED'); }
        need(identity.machineId && !/^0+$/.test(identity.machineId) && hash(identity.sshHostKeySha256)
            && sourceMachine && !/^0+$/.test(sourceMachine) && sourceMachine !== identity.machineId
            && graphMachine === identity.machineId && targetCards[0].ip === node.ip
            && !/^0+$/.test(identity.sshHostKeySha256) && isIP(node.ip) && port(node.ssh?.port ?? 22)
            && (node.ssh?.username ?? 'root') === 'root', 'HOST_AUTHORITY_UNPROVED');
        await guarded(verify);

        let transport, used = false, closed = false, closing;
        const close = async () => {
            if (!closed) {
                closed = true;
                closing = Promise.resolve().then(() => transport?.close()).catch(() => { throw error('HOST_CLOSE_UNCONFIRMED'); });
            }
            return closing;
        };
        let source;
        const rpc = async (action, options = {}, hooks) => {
            const argv = `/usr/bin/python3 -IB -c ${quote(source)} ${action} ${identity.machineId} ${UNIT_HASH} ${listener}`;
            const reply = await transport.unreachableExec(argv, { timeout: action === 'apply' ? 90000 : 18000,
                maxOutputBytes: action === 'apply' ? 1024 : 12 * LIMIT + 8192, ...options }, hooks);
            if (reply?.code === 70 && reply.stderr === '') {
                const detail = bridgeRefusals.get(reply.stdout);
                if (detail) throw markNativeFailure(error('HOST_PREFLIGHT_UNPROVED'), detail, nodeId);
            }
            need(reply?.code === 0 && reply.stderr === '' && typeof reply.stdout === 'string', 'HOST_PREFLIGHT_UNPROVED');
            return JSON.parse(reply.stdout);
        };
        const observation = reply => {
            need(keys(reply, ['generation', 'profiles']) && hash(reply.generation)
                && keys(reply.profiles, ['bridge', 'main']) && ['main', 'bridge'].every(name => text(reply.profiles[name])),
            'HOST_PREFLIGHT_UNPROVED');
            const { profiles, generation } = reply;
            return { generation, profiles, observedAuthority: {
                nodeId, mainSha256: profileSha256(profiles.main), bridgeSha256: profileSha256(profiles.bridge),
            } };
        };
        let original, subtraction;
        try {
            source = readFileSync(join(__dirname, 'rebuildUnreachableBridge.py'), 'utf8');
            transport = createUnreachableTransport(node, identity, () => guarded(verify), SSH);
            await transport.attest();
            original = observation(await rpc('observe'));
            const preparedLink = prepareLink ? await prepareLink(raw) : graph.preparedLink;
            subtraction = buildUnreachableProfilePlan({ linkId, nodeId, graph, dependencies: graph.dependencies,
                ...original, preparedLink, panelTls });
            const candidate = JSON.parse(subtraction.candidate.bridge.bytes);
            const before = JSON.parse(subtraction.baseline.bridge.bytes);
            need(subtraction.changes[0].profile === 'bridge' && subtraction.changes[0].type === 'inbound'
                && before.inbounds.length === 1 && before.inbounds[0].port === listener
                && ['tcp', 'grpc'].includes(before.inbounds[0].streamSettings?.network)
                && before.inbounds[0].listen === '0.0.0.0'
                && equal(candidate, idleBridge)
                && profileBytes(candidate) === subtraction.candidate.bridge.bytes, 'BRIDGE_RUNTIME_UNSUPPORTED');
            await guarded(verify);
        } catch (cause) {
            // No caller owns this channel yet. Preserve unconfirmed disposal
            // as the outcome so Confirm keeps its original writer fence.
            await close();
            const ownReason = cause?.code?.startsWith?.('REBUILD_UNREACHABLE_') && cause.code.slice('REBUILD_UNREACHABLE_'.length);
            const known = plannerCodes.has(ownReason) || ['HOST_AUTHORITY_UNPROVED', 'BRIDGE_RUNTIME_UNSUPPORTED'].includes(ownReason);
            throw markNativeFailure(error(known ? ownReason : 'HOST_PREFLIGHT_UNPROVED'), undefined, nodeId, cause);
        }
        const plan = Object.freeze(Object.defineProperties({ changes: subtraction.changes }, {
            nodeId: { value: subtraction.nodeId }, baseline: { value: subtraction.baseline },
            candidate: { value: subtraction.candidate }, generation: { value: original.generation },
        }));
        return Object.freeze({ plan, close, async apply({ beforeEffect, verify: verifyApply } = {}) {
            need(!closed && !used && typeof beforeEffect === 'function' && typeof verifyApply === 'function', 'HOST_SESSION_UNAVAILABLE');
            used = true;
            let handedOff = false;
            const revalidate = () => guarded(verifyApply);
            try {
                // A changed generation before handoff is a clean refusal. The
                // receiver also checks under LOCK_EX, and at the actual rename.
                const fresh = observation(await rpc('observe', {}, { verify: revalidate }));
                need(equal(fresh, original), 'HOST_PREIMAGE_CHANGED');
                const { bytes, sha256 } = subtraction.candidate.bridge;
                const ack = await rpc('apply', { stdin: JSON.stringify({ generation: original.generation, bytes, sha256 }) }, {
                    verify: revalidate,
                    async beforeEffect() {
                        await beforeEffect();
                        handedOff = true;
                    },
                });
                need(keys(ack, ['generation']) && hash(ack.generation) && ack.generation !== original.generation, 'HOST_READBACK_UNPROVED');
                const final = observation(await rpc('readback', {}, { verify: revalidate }));
                need(final.generation === ack.generation && verifyUnreachableProfilePlan(subtraction, final), 'HOST_READBACK_UNPROVED');
                return true;
            } catch (cause) {
                if (handedOff) {
                    const outcome = Object.assign(error('HOST_OUTCOME_UNKNOWN'), { remoteOutcomeUncertain: true });
                    throw markNativeFailure(outcome, undefined, nodeId, cause);
                }
                const reason = cause?.code === 'REBUILD_UNREACHABLE_HOST_PREIMAGE_CHANGED' ? 'HOST_PREIMAGE_CHANGED' : 'HOST_PREFLIGHT_UNPROVED';
                throw markNativeFailure(error(reason), undefined, nodeId, cause);
            }
        } });
    }
    return Object.freeze({ open });
}

module.exports = { createUnreachableHost };
