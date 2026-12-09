'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { deriveRoutes, mainCardBinding, mainCardIdentity, observeMain } = require('./rebuildMainAuthority');
const { openMainRollbackWire } = require('./rebuildMainRollbackWire');

const LIMIT = 8 << 20;
const sha = data => createHash('sha256').update(data).digest('hex');
const validBytes = bytes => Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= LIMIT;
const imageMatches = (snapshot, image) => equal(snapshot.metadata, image.metadata) &&
    snapshot.data === image.bytes.toString('base64');
const fail = () => Object.assign(new Error('REBUILD_MAIN_RECOVERY_BRIDGE_UNPROVED'), {
    code: 'REBUILD_MAIN_RECOVERY_BRIDGE_UNPROVED', retryAllowed: false,
});
function need(condition) { if (!condition) throw fail(); }

// The resolver owns the durable intent and retained owner. This request-local
// bridge owns the original SSH transports and the stock receiver lifetimes.
function createMainRecoveryBridge({ stepNodes, nodes, transports, bindings, verify, verifyAuthority, closeTransports, agentHealthy }) {
    need(Array.isArray(nodes) && transports instanceof Map && bindings instanceof Map &&
        [verify, verifyAuthority, closeTransports, agentHealthy].every(fn => typeof fn === 'function'));
    const roster = Object.freeze({ ...stepNodes });
    const entries = new Map(nodes.map(card => [String(card._id), { card, cardPin: mainCardBinding(card) }]));
    need(entries.size === nodes.length);
    let state = 'observing', close, verifyGroup, inFlight, drainUnknown = false;
    let ordered = [], position = 0;
    const windows = new Map();

    async function fence(entry) {
        need(state !== 'closed' && await verify() === true);
        if (verifyGroup && verifyGroup !== verify) need(await verifyGroup() === true);
        need(await verifyAuthority() === true);
        const id = String(entry.card._id);
        need(equal(mainCardBinding(entry.card), entry.cardPin) && transports.get(id) === entry.transport &&
            bindings.get(id) === entry.binding && await entry.transport.verifyMainConnection() === true);
        need(await verify() === true && state !== 'closed');
        return true;
    }

    function getEntry(nodeId) {
        const entry = entries.get(nodeId), transport = transports.get(nodeId);
        need(entry && transport);
        if (!entry.transport) {
            entry.transport = transport;
            entry.binding = bindings.get(nodeId);
        }
        return entry;
    }

    async function stockProof(entry) {
        return observeMain(entry.transport, entry.card, false, false, true);
    }

    async function sample(entry) {
        await fence(entry);
        const proof = await stockProof(entry);
        const bytes = await entry.transport.readOrdinaryScopedProfile('main', proof.main);
        need(validBytes(bytes) && sha(bytes) === proof.main);
        const snapshot = { data: bytes.toString('base64'), metadata: proof.metadata, generation: proof.generation, xray: proof.xray };
        const agent = proof.agent === null ? 'stopped' : 'ready';
        if (agent === 'ready') need(await agentHealthy(entry.card) === true);
        need(equal(await stockProof(entry), proof));
        await fence(entry);
        return { proof, snapshot, agent };
    }

    async function observe(nodeId) {
        need(['observing', 'held'].includes(state));
        const entry = getEntry(nodeId);
        const current = await sample(entry);
        if (entry.observed) need(equal(current, entry.observed));
        else entry.observed = current;
        return { nodeId, snapshot: structuredClone(current.snapshot), agent: current.agent, loaded: true, canStart: false };
    }

    function planWork(steps) {
        need(Array.isArray(steps) && steps.length > 0);
        const perNode = new Map(), used = new Set();
        ordered = steps.map(step => {
            // The receiver has no start-only action and cannot roll back DIRECT
            // or an agent-config change. The caller proves no DIRECT ownership.
            need(step?.kind === 'restore' && Object.hasOwn(roster, step.stepId) && roster[step.stepId] === step.nodeId &&
                !used.has(step.stepId) && validBytes(step.expected?.bytes) && validBytes(step.target?.bytes) &&
                !step.expected.bytes.equals(step.target.bytes) && equal(step.expected.metadata, step.target.metadata));
            used.add(step.stepId);
            const sequence = perNode.get(step.nodeId) ?? [];
            const entry = getEntry(step.nodeId);
            if (sequence.length) need(equal(sequence.at(-1).target, step.expected));
            else need(entry.observed && imageMatches(entry.observed.snapshot, step.expected));
            const pin = value => ({ bytes: Buffer.from(value.bytes), metadata: [...value.metadata] });
            const bound = { kind: step.kind, stepId: step.stepId, nodeId: step.nodeId, expected: pin(step.expected), target: pin(step.target) };
            sequence.push(bound);
            perNode.set(step.nodeId, sequence);
            return bound;
        });
        return [...perNode].map(([id, sequence]) => {
            const entry = getEntry(id);
            const card = mainCardIdentity(entry.card), binding = entry.binding?.binding;
            need(!entry.binding || (binding && typeof binding.machineId === 'string' && /^[a-f0-9]{32}$/.test(binding.machineId) &&
                (card.machineId === null || card.machineId === binding.machineId)));
            const managed = entry.observed.proof.flows.map(([tag]) => tag).sort();
            const images = [sequence[0].expected, ...sequence.map(step => step.target)].map(({ bytes }) => JSON.parse(bytes.toString('utf8')));
            need(images.every(image => Array.isArray(image.inbounds) && managed.every(tag => {
                const rows = image.inbounds.filter(inbound => inbound.tag === tag);
                return rows.length === 1 && rows[0].protocol === 'vless';
            })));
            const bootstrap = { machineId: binding?.machineId ?? card.machineId, managed, direct: null, routes: deriveRoutes(images, managed) };
            const steps = sequence.map(({ stepId, expected, target }) => ({ stepId, current: expected.bytes, before: target.bytes }));
            return { id, entry, bootstrap, steps };
        });
    }

    async function openGroup(steps) {
        for (const { id, entry, bootstrap, steps: local } of planWork(steps)) {
            await fence(entry);
            const wire = await openMainRollbackWire({ transport: entry.transport, bootstrap, steps: local,
                verifyOwner: () => fence(entry),
                async verifyBeforeFrame({ action }) {
                    await fence(entry);
                    if (action === 'stop' || action === 'release') {
                        need(equal(await stockProof(entry), entry.observed.proof) && await fence(entry));
                    }
                    return true;
                },
                async verify({ action, stepId, value }) {
                    await fence(entry);
                    if (stepId !== null) need(ordered[position]?.nodeId === id && ordered[position]?.stepId === stepId);
                    if (action === 'hold') need(equal(await stockProof(entry), entry.observed.proof) && await fence(entry));
                    if (action === 'read') need(equal(value, entry.observed.snapshot) &&
                        equal(await stockProof(entry), entry.observed.proof) && await fence(entry));
                    if (action === 'verify') {
                        const after = await sample(entry);
                        const before = entry.observed.proof;
                        need(after.agent === 'ready' && equal(after.snapshot, value) && !equal(after.proof.agent, before.agent) &&
                            equal(after.proof.agentConfigPin, before.agentConfigPin) && equal(after.proof.flows, before.flows));
                        entry.settled = after;
                    }
                    return true;
                },
            });
            windows.set(id, wire);
        }
        state = 'held';
        return Object.freeze({ apply });
    }

    async function applyStep(step, currentSnapshot, currentAgent) {
        const expected = ordered[position];
        need(expected && equal(step, expected));
        const entry = getEntry(expected.nodeId);
        need(equal(currentSnapshot, entry.observed.snapshot) && currentAgent === entry.observed.agent &&
            imageMatches(entry.observed.snapshot, expected.expected));
        await fence(entry);
        const receipt = await windows.get(expected.nodeId).rollback(expected.stepId);
        need(entry.settled && equal(receipt.snapshot, entry.settled.snapshot) && imageMatches(receipt.snapshot, expected.target));
        entry.observed = entry.settled;
        entry.settled = undefined;
        position++;
        return true;
    }

    async function run(effect) {
        inFlight = effect();
        try { return await inFlight; }
        catch (error) {
            if (error?.code === 'SSH_HELD_DRAIN_UNCONFIRMED') drainUnknown = true;
            state = 'failed';
            throw error;
        }
        finally { inFlight = undefined; }
    }

    async function apply(step, currentSnapshot, currentAgent) {
        need(state === 'held' && !inFlight && !close);
        return run(() => applyStep(step, currentSnapshot, currentAgent));
    }

    return Object.freeze({ stepNodes: roster, observe,
        async open(steps, owner) {
            need(state === 'observing' && !close && typeof owner === 'function');
            state = 'opening';
            verifyGroup = owner;
            return run(() => openGroup(steps));
        },
        close() {
            close ??= (async () => {
                try { await inFlight; } catch { /* Drain the retained receivers below. */ }
                let joined = !drainUnknown;
                const finish = state === 'held' && position === ordered.length;
                for (const wire of windows.values()) {
                    if (finish) {
                        try { if (await wire.finish() === true) continue; }
                        catch { /* A failed release can still require a drain. */ }
                        joined = false;
                    }
                    try { await wire.abort(); } catch { joined = false; }
                }
                state = 'closed';
                try { if (await closeTransports(transports) === false) joined = false; }
                catch { joined = false; }
                return joined;
            })();
            return close;
        },
    });
}

module.exports = { createMainRecoveryBridge };
