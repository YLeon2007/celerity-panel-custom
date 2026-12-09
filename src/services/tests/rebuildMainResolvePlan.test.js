'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { planSerialScopedTransition } = require('../rebuildTransitActivationPlan');
const { createFileCutoverJournal, createScopedCutoverExecutor } = require('../rebuildTransitCutoverJournal');
const { createCutoverArtifactStore } = require('../rebuildTransitCutoverArtifacts');
const { bindLegacyMainPlan } = require('../rebuildMainResolvePlan');

const id = n => n.toString(16).padStart(24, '0');
const bytes = data => Buffer.from(JSON.stringify(data));
const sha = data => createHash('sha256').update(data).digest('hex');
const row = (n, cascadeRole) => ({ _id: id(n), cascadeRole, type: 'xray', active: true,
    ip: `192.0.2.${n}`, port: 22100 + n, xray: { security: 'none', apiPort: 23100 + n } });
const link = (n, from, to, opts) => ({ _id: id(100 + n), portalNode: id(from), bridgeNode: id(to), active: true,
    priority: n, mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelPort: 24100 + n,
    tunnelUuid: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`, tunnelEncryption: 'none', ...opts });
const refusal = { code: 'REBUILD_MAIN_PLAN_UNPROVED' };
const fileSnapshot = config => ({ data: bytes(config).toString('base64'), metadata: [384, 0, 0], generation: ['1', '2', '3'] });
const openingSnapshot = config => ({ ...fileSnapshot(config), xray: [17, 'a'.repeat(32)] });

async function fixture(t, { interrupted = 0, beforeCapture, desiredCapture, alterManifest } = {}) {
    const nodes = [row(1, 'portal'), row(2, 'portal'), row(3, 'relay'), row(4, 'relay'), row(5, 'relay'), row(6, 'bridge'), row(7, 'bridge')];
    const links = [link(1, 1, 3, { rebuildExit: { nodeId: id(7), relayGeo: false } }),
        link(2, 2, 3), link(3, 3, 4, { mode: 'forward' }), link(4, 4, 5), link(5, 5, 6), link(6, 5, 7)];
    const appliedLinks = links.map(({ rebuildExit, ...edge }) => ({ ...edge }));
    const composition = { nodes, links, affectedNodeIds: nodes.map(node => node._id) };
    const before = composeRebuildProfiles({ ...composition, links: appliedLinks });
    const portal = before.find(p => p.nodeId === id(2) && p.profile === 'main');
    const after = composeRebuildProfiles(composition);
    const targetPortal = after.find(p => p.nodeId === id(2) && p.profile === 'main');
    portal.config.inbounds.find(i => i.tag === 'vless-in').sniffing.routeOnly =
        !targetPortal.config.inbounds.find(i => i.tag === 'vless-in').sniffing.routeOnly;
    const planned = planSerialScopedTransition({ before, after, composition, appliedLinks, allowMainRestart: true });
    const heldNodeIds = [...composition.affectedNodeIds].reverse();
    const peers = new Map(heldNodeIds.map(node => [node, { authoritySha256: sha(node), managed: ['vless-in'] }]));
    const manifest = planned.map(({ id, nodeId, phase, before, after }) =>
        [id, nodeId, phase, sha(bytes(before)), sha(bytes(after)), ['vless-in'], sha(nodeId)]);
    alterManifest?.(manifest);
    const scope = randomUUID();
    const identity = { scope, operationId: scope, fenceId: randomUUID(), planDigest: sha(bytes([[...heldNodeIds].sort(), manifest])) };
    const plan = { ...identity, steps: planned.map(({ id, phase }) => ({ id, phase, window: 'main-agent' })) };
    const directory = fs.mkdtempSync(path.join(tmpdir(), 'rebuild-main-resolve-plan-'));
    t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
    const journal = createFileCutoverJournal({ directory });
    const artifacts = createCutoverArtifactStore({ directory, key: randomBytes(32) });
    const current = structuredClone(before), find = step => planned.find(row => row.id === step.id);
    const executor = createScopedCutoverExecutor({ journal, adapter: {
        verifyFence: () => true,
        capture(ctx) {
            const step = find(ctx.step);
            return { before: artifacts.seal(ctx, 'before', bytes(openingSnapshot(beforeCapture?.(step) ?? step.before))),
                desired: artifacts.seal(ctx, 'desired', bytes(desiredCapture?.(step) ?? step.after)) };
        },
        captureMainPublication(ctx) {
            const step = find(ctx.step);
            return { before: artifacts.seal(ctx, 'publication-forward-before', bytes(fileSnapshot(step.before))),
                desired: artifacts.seal(ctx, 'publication-forward-desired', bytes(step.after)) };
        },
        dispatch(ctx, submit) {
            return submit(async checkpoint => {
                let receipt = null;
                for (const phase of ['agent-stop', 'main-publication', 'xray-restart', 'agent-start', 'agent-reconcile']) {
                    receipt = await checkpoint(phase, receipt, () => {
                        const step = find(ctx.step);
                        if (phase === 'main-publication') current.find(row => row.nodeId === step.nodeId && row.profile === 'main').config = step.after;
                        if (phase === 'agent-start' && planned[interrupted].id === step.id) throw Error('lost agent-start reply');
                        return {};
                    });
                }
                return receipt;
            });
        },
        verify(ctx) { return artifacts.seal(ctx, 'confirmed', bytes(openingSnapshot(find(ctx.step).after))); },
        prove: () => true,
        verifyTerminal: () => assert.fail('fixture is interrupted'),
        observe: () => assert.fail('fixture has no live observer'),
    } });
    assert.equal((await executor.execute(plan)).status, 'unknown');
    assert.equal(journal.read(scope).pending.step.id, planned[interrupted].id);
    const head = journal.read(scope).head;
    return { journal, artifacts, identity, head, heldNodeIds, composition, appliedLinks, before: current, historical: before, peers, planned };
}

const expectedNodes = planned => Object.fromEntries(planned.map(({ id, nodeId }) => [id, nodeId]));

test('binds all v3 steps after replacing the current MAIN with the authenticated opening', async t => {
    const f = await fixture(t);
    const { planned } = f;
    assert.throws(() => planSerialScopedTransition({ before: f.before, after: composeRebuildProfiles(f.composition),
        composition: f.composition, appliedLinks: f.appliedLinks, allowMainRestart: true }), { reason: 'channel_conflict' });
    const resolved = bindLegacyMainPlan(f);
    assert.deepEqual(resolved, { ...f.identity, head: f.head, stepNodes: expectedNodes(planned) });
    assert(Object.isFrozen(resolved.stepNodes));
    assert.equal(f.journal.read(f.identity.scope).head, f.head);
    assert.equal(new Set(planned.filter(s => s.phase === 'prepare').map(s => s.nodeId)).size, 3);
});

test('uses the first captured opening per node across confirmed and pending steps', async t => {
    const f = await fixture(t, { interrupted: 4 });
    const { planned } = f;
    const openingStepNodes = expectedNodes(planned);
    assert.equal(planned[0].nodeId, planned[4].nodeId);
    assert.equal(f.journal.read(f.identity.scope).confirmed.length, 4);
    assert.deepEqual(bindLegacyMainPlan(f).stepNodes, openingStepNodes);
    assert.deepEqual(bindLegacyMainPlan({ ...f, openingStepNodes }).stepNodes, openingStepNodes);
});

test('refuses drift in the roster, checkpoint head, authority, managed tags, and ordered manifest', async t => {
    const f = await fixture(t);
    const writer = f.planned[0].nodeId;
    const swapped = await fixture(t, { alterManifest: manifest => { [manifest[1][1], manifest[2][1]] = [manifest[2][1], manifest[1][1]]; } });
    for (const input of [
        { ...f, heldNodeIds: f.heldNodeIds.slice(1) },
        { ...f, head: 'b'.repeat(64) },
        { ...f, identity: { ...f.identity, fenceId: randomUUID() } },
        { ...f, peers: new Map(f.peers).set(writer, { ...f.peers.get(writer), authoritySha256: sha('wrong authority') }) },
        { ...f, peers: new Map(f.peers).set(writer, { ...f.peers.get(writer), managed: ['other'] }) },
        { ...f, openingStepNodes: { ...expectedNodes(f.planned), [f.planned[0].id]: id(3) } },
        swapped,
    ]) assert.throws(() => bindLegacyMainPlan(input), refusal);
});

test('requires exact planned target artifact bytes, including property order', async t => {
    const f = await fixture(t, { desiredCapture: ({ after }) => Object.fromEntries(Object.entries(after).reverse()) });
    assert.throws(() => bindLegacyMainPlan(f), refusal);
});

test('rejects an artifact store from another operation even with the historical profiles', async t => {
    const f = await fixture(t);
    const other = await fixture(t);
    assert.throws(() => bindLegacyMainPlan({ ...f, before: f.historical, artifacts: other.artifacts }), refusal);
});

test('a captured opening with moved managed clients needs an exact historical planner preimage', async t => {
    const f = await fixture(t, { beforeCapture: ({ before }) => {
        const changed = structuredClone(before);
        changed.inbounds.find(row => row.tag === 'vless-in').settings.clients.push({ id: randomUUID() });
        return changed;
    } });
    assert.throws(() => bindLegacyMainPlan(f), refusal);
    assert.deepEqual(bindLegacyMainPlan({ ...f, before: f.historical }).stepNodes, expectedNodes(f.planned));
});
