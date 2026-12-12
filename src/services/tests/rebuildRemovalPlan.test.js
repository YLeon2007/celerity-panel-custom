'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { planRemoval, removalError, removalRefusalForError } = require('../rebuildRemovalPlan');
const { PIN_FIELD } = require('../rebuildExtraInboundExitStore');
const { publicationField, prepareExtraPublication } = require('../rebuildExtraInboundPublication');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');

const id = i => i.toString(16).padStart(24, '0');
const [portal, relay, bridge, alternate, first, downstream, other] = [1, 2, 3, 4, 11, 12, 13].map(id);
const session = { inTransaction: () => true };
const tag = 'extra-a';

function fixture({ draft = false, dropped = false, tombstone = false } = {}) {
    const cards = ['portal', 'relay', 'bridge', 'bridge'].map((cascadeRole, index) => ({
        _id: id(index + 1), name: `Card ${index + 1}`, ip: `192.0.2.${index + 1}`, type: 'xray', active: true,
        cascadeRole, xray: { security: 'none', inboundTag: 'vless-in', extraInbounds: [] },
    }));
    const card = cards[0];
    const extras = ['extra-a', 'extra-b'].map((inboundTag, index) => ({ id: `stable-${index}`, inboundTag,
        label: `Extra ${index}`, port: 444 + index, security: 'none', transport: 'tcp', relayExitNodeId: bridge }));
    card.xray.extraInbounds = extras;
    const tunnelUuid = 'bdecd6a5-7989-4baa-80e8-8bbad7f6d376';
    const links = [[first, portal, relay], [downstream, relay, bridge], [other, relay, alternate]].map(
        ([_id, portalNode, bridgeNode], index) => ({ _id, portalNode, bridgeNode, active: true, mode: 'reverse',
            priority: 10 + index, tunnelPort: 9500 + index, tunnelUuid, tunnelEncryption: 'none',
            rebuildApplied: { mode: 'reverse', protocol: 'vless', port: 9500 + index, uuid: tunnelUuid, listener: portalNode },
        }));
    const compose = () => new Map(composeRebuildProfiles({ nodes: cards, links }).filter(p => p.profile === 'main')
        .map(p => [p.nodeId, p.config]));
    const applied = compose();
    const publication = prepareExtraPublication(card, applied.get(portal), { nodeId: portal,
        added: extras.map(e => e.inboundTag), edited: [], removed: [] }).update.$set[publicationField];
    card[publicationField] = publication;
    card[PIN_FIELD] = [first, downstream];
    if (draft) {
        for (const extra of extras) extra.relayExitNodeId = null;
        for (const [nodeId, main] of compose()) applied.set(nodeId, main);
        for (const extra of extras) extra.relayExitNodeId = bridge;
        card[PIN_FIELD].push(`draft:${first}`, `draft:${downstream}`);
    }
    if (dropped) card.xray.extraInbounds = [];
    if (tombstone) links[1].rebuildDelete = true;
    const calls = [];
    const model = rows => ({ find(filter) {
        let selected = rows;
        if (filter._id?.$in) selected = selected.filter(row => filter._id.$in.includes(row._id));
        const query = { select: () => query, read: () => query, readConcern: () => query, session: () => query,
            maxTimeMS: () => query, limit: () => query, lean: async () => structuredClone(selected) };
        return query;
    } });
    const db = {};
    const Node = { ...model(cards), db, async updateOne(filter, update, options) {
        calls.push({ filter, update, options });
        return { acknowledged: true, matchedCount: 1 };
    } };
    const Link = { ...model(links), db };
    return { cards, card, links, applied, publication, calls, Node, Link,
        async plan(removedId) {
            const plan = await planRemoval({ Node, Link, removedIds: [removedId] });
            return plan.project(structuredClone(cards), links.filter(row => row._id !== removedId));
        },
    };
}

async function observe(plan, applied) {
    for (const [nodeId, main] of applied) await plan.verifyObserved(nodeId, main);
}

for (const removedId of [first, downstream]) test(`shared applied path settles both extras when removing ${removedId}`, async () => {
    const f = fixture();
    const plan = await f.plan(removedId);
    assert.deepEqual(f.card.xray.extraInbounds.map(e => e.relayExitNodeId), [bridge, bridge]);
    assert.deepEqual(plan.nodes[0].xray.extraInbounds.map(e => e.relayExitNodeId), [null, null]);
    await observe(plan, f.applied);
    assert.deepEqual(plan.fallbacks.map(row => row.tag), [tag, 'extra-b']);
    await plan.recheck();
    await plan.settle(session);
    assert.equal(f.calls.length, 1);
    assert.equal(f.calls[0].options.session, session);
    assert.deepEqual(f.calls[0].update, { $set: { 'xray.extraInbounds.0.relayExitNodeId': null,
        'xray.extraInbounds.1.relayExitNodeId': null, [PIN_FIELD]: [] } });
});

test('draft marker pairs and a dropped draft use different proofs', async () => {
    for (const options of [{ draft: true }, { dropped: true }]) {
        const f = fixture(options);
        const plan = await f.plan(downstream);
        assert.equal(plan.permitsDropped(portal, tag), false);
        await observe(plan, f.applied);
        assert.equal(plan.permitsDropped(portal, tag), options.dropped === true);
        assert.equal(plan.permitsDropped(portal, 'unproved'), false);
        assert.deepEqual(plan.fallbacks.map(row => row.tag), [tag, 'extra-b']);
        await plan.settle(session);
        assert.deepEqual(f.calls[0].update.$set[PIN_FIELD], []);
        assert.equal(Object.hasOwn(f.calls[0].update.$set, publicationField), false);
    }
});

test('an unowned rule and an unproved dropped inbound veto the operation', async () => {
    const unknown = fixture({ dropped: true });
    unknown.applied.get(portal).inbounds.find(i => i.tag === tag).port++;
    await assert.rejects(async () => observe(await unknown.plan(downstream), unknown.applied),
        { code: 'REBUILD_EXIT_IN_USE' });
    const direct = fixture({ dropped: true });
    const route = direct.applied.get(relay).routing.rules;
    route.push({ type: 'field', ruleTag: 'rebuild-extra-inbound-0-default', inboundTag: ['foreign'],
        outboundTag: `rebuild-rp-egress-${downstream.slice(-8)}` });
    await assert.rejects(async () => observe(await direct.plan(downstream), direct.applied),
        { code: 'REBUILD_EXIT_IN_USE' });
});

test('targeted fallback retains independent direct selectors and shared pins used by a different draft', async () => {
    const f = fixture();
    const direct = id(14);
    f.links.push({ _id: direct, portalNode: portal, bridgeNode: alternate, active: true, mode: 'forward', priority: 99 });
    f.card.xray.extraInbounds.push({ id: 'direct', inboundTag: 'extra-direct', exitLinkId: direct });
    f.card.xray.extraInbounds.push({ id: 'draft', inboundTag: 'extra-draft', relayExitNodeId: alternate });
    f.card[PIN_FIELD].push(other, `draft:${other}`);
    const plan = await f.plan(downstream);
    assert.equal(plan.nodes[0].xray.extraInbounds[2].exitLinkId, direct);
    assert.equal(plan.nodes[0].xray.extraInbounds[3].relayExitNodeId, alternate);
    await observe(plan, f.applied);
    await plan.settle(session);
    assert.deepEqual(f.calls[0].update.$set[PIN_FIELD], [first, other, `draft:${other}`]);
    assert.equal(Object.hasOwn(f.calls[0].update.$set, 'xray.extraInbounds.3.relayExitNodeId'), false);
    await assert.rejects(() => f.plan(direct), { code: 'REBUILD_EXIT_IN_USE' });
});

test('a tombstone retry requires a fresh proof and uses the same transaction', async () => {
    const f = fixture({ tombstone: true });
    const plan = await f.plan(downstream);
    await assert.rejects(() => plan.recheck(), { code: 'REBUILD_EXIT_IN_USE' });
    const next = composeRebuildProfiles({ nodes: plan.nodes, links: f.links.filter(row => row._id !== downstream) });
    await observe(plan, new Map(next.filter(p => p.profile === 'main').map(p => [p.nodeId, p.config])));
    assert.deepEqual(plan.fallbacks.map(row => row.tag), [tag, 'extra-b']);
    await assert.rejects(() => plan.settle(), { code: 'REBUILD_LINK_CHANGED' });
    assert.deepEqual(f.calls, []);
    await plan.recheck(session);
    await plan.settle(session);
    assert.equal(f.calls[0].options.session, session);
    assert.deepEqual(f.calls[0].update.$set[PIN_FIELD], []);
});

test('out-of-scope, malformed and ambiguous or Geo relay claims fail closed', async () => {
    for (const alter of [
        f => f.cards.push({ ...f.card, _id: id(90) }),
        f => f.card[PIN_FIELD].push(`draft:${other}`),
        f => { f.card.xray.extraInbounds[0].relayExitNodeId = 'malformed'; },
        f => { f.links[1].geoRouting = { enabled: true, domains: ['selected'] }; },
        f => f.links.push({ ...f.links[0], _id: id(20) }),
        f => { f.links[0].rebuildExit = { nodeId: bridge }; },
    ]) {
        const f = fixture();
        alter(f);
        await assert.rejects(() => f.plan(downstream), error => error.code === 'REBUILD_EXIT_IN_USE'
            && removalRefusalForError(error)?.code === error.code);
        assert.deepEqual(f.calls, []);
    }
});

test('an applied relay path with missing pins cannot borrow explicit deletion authority', async () => {
    const f = fixture({ dropped: true });
    delete f.card[PIN_FIELD];
    const plan = await f.plan(downstream);
    await assert.rejects(() => observe(plan, f.applied), { code: 'REBUILD_EXIT_IN_USE' });
    assert.equal(plan.permitsDropped(portal, tag), false);
    assert.deepEqual(f.calls, []);
});

test('an unrelated deletion is a no-op; stale cards and missing observation cannot settle', async () => {
    const f = fixture();
    const unrelated = await f.plan(other);
    await observe(unrelated, f.applied);
    assert.deepEqual(unrelated.fallbacks, []);
    await unrelated.settle(session);
    assert.deepEqual(f.calls, []);
    const plan = await f.plan(downstream);
    await assert.rejects(() => plan.settle(session), { code: 'REBUILD_EXIT_IN_USE' });
    await observe(plan, f.applied);
    f.card.xray.extraInbounds[0].label = 'new';
    await assert.rejects(() => plan.recheck(), { code: 'REBUILD_LINK_CHANGED' });
    assert.deepEqual(f.calls, []);
});

test('removal refusals use private error identity and safe card metadata', () => {
    const error = removalError('REBUILD_EXIT_IN_USE', portal, '<Portal>');
    assert.deepEqual(removalRefusalForError(error), { code: 'REBUILD_EXIT_IN_USE', nodeId: portal, nodeName: 'Portal' });
    assert.equal(removalRefusalForError(Object.assign(new Error(error.message), error)), undefined);
});