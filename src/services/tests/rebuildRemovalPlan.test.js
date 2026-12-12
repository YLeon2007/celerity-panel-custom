'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { planRemoval, removalError, removalRefusalForError } = require('../rebuildRemovalPlan');
const { PIN_FIELD } = require('../rebuildExtraInboundExitStore');
const { publicationField, prepareExtraPublication } = require('../rebuildExtraInboundPublication');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');
const { runRebuild } = require('../rebuildCoordinator');
const { isDeepStrictEqual: equal } = require('node:util');
const HyNode = require('../../models/hyNodeModel');
const CascadeLink = require('../../models/cascadeLinkModel');

const id = i => i.toString(16).padStart(24, '0');
const [portal, relay, bridge, alternate, first, downstream, other] = [1, 2, 3, 4, 11, 12, 13].map(id);
const session = { inTransaction: () => true };
const tag = 'extra-a';

function fixture({ draft = false, dropped = false, tombstone = false, mode = 'reverse', alternateDefault = false } = {}) {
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
        ([_id, portalNode, bridgeNode], index) => ({ _id, portalNode, bridgeNode, active: true, mode,
            priority: 10 + index, tunnelPort: 9500 + index, tunnelUuid, tunnelEncryption: 'none',
        }));
    for (const link of links) link.rebuildApplied = appliedLink(link);
    links[0].rebuildAppliedExit = null;
    if (alternateDefault) links[2].priority = 1;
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
    const calls = [], reads = [];
    const model = (rows, SchemaModel) => ({ find(filter) {
        const real = SchemaModel.find(filter);
        const record = { model: SchemaModel.modelName };
        const query = { select(value) { real.select(value); return query; },
            read(value) { record.read = value; return query; },
            readConcern(value) { record.concern = value; return query; },
            session(value) { record.session = value; return query; },
            maxTimeMS: () => query, limit: () => query, async lean() {
                real.cast();
                real._applyPaths();
                const fields = (record.projection = real.projection());
                reads.push(record);
                return rows.filter(row => matches(row, filter)).map(row => {
                    const cloned = structuredClone(row);
                    const result = Object.fromEntries(Object.keys(fields).filter(path => Object.hasOwn(cloned, path))
                        .map(path => [path, cloned[path]]));
                    if (fields['xray.inboundTag'] && cloned.xray) {
                        result.xray = {};
                        if (Object.hasOwn(cloned.xray, 'inboundTag')) result.xray.inboundTag = cloned.xray.inboundTag;
                        if (Object.hasOwn(cloned.xray, 'extraInbounds')) {
                            result.xray.extraInbounds = cloned.xray.extraInbounds.map(extra => Object.fromEntries(
                                Object.entries(extra).filter(([key]) => fields[`xray.extraInbounds.${key}`])));
                        }
                    }
                    return result;
                });
            } };
        return query;
    } });
    const db = {};
    const Node = { ...model(cards, HyNode), db, async updateOne(filter, update, options) {
        calls.push({ filter, update, options });
        const real = HyNode.updateOne(filter, update);
        real.cast();
        assert.deepEqual(real._castUpdate(real.getUpdate()), update);
        const target = cards.find(card => matches(card, filter));
        if (!target) return { acknowledged: true, matchedCount: 0 };
        for (const [path, value] of Object.entries(update.$set)) {
            const parts = path.split('.'), key = parts.pop();
            parts.reduce((obj, part) => obj[part], target)[key] = structuredClone(value);
        }
        return { acknowledged: true, matchedCount: 1 };
    } };
    const Link = { ...model(links, CascadeLink), db };
    return { cards, card, links, applied, publication, calls, reads, Node, Link,
        async plan(removedId) {
            const plan = await planRemoval({ Node, Link, removedIds: [removedId] });
            return plan.project(structuredClone(cards), links.filter(row => row._id !== removedId));
        },
    };
}

function matches(row, filter) {
    return Object.entries(filter).every(([path, value]) => {
        if (path === '$or') return value.some(clause => matches(row, clause));
        const actual = path.split('.').reduce((obj, key) => obj?.[key], row);
        if (value?.$in) return (Array.isArray(actual) ? actual : [actual]).some(item => value.$in.includes(item));
        if (Object.hasOwn(value ?? {}, '$exists') && (actual !== undefined) !== value.$exists) return false;
        if (Object.hasOwn(value ?? {}, '$eq')) return equal(actual, value.$eq);
        if (Object.hasOwn(value ?? {}, '$exists')) return true;
        if (Object.hasOwn(value ?? {}, '$ne')) return value.$ne === null ? actual != null : !equal(actual, value.$ne);
        return equal(actual, value);
    });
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

test('a fresh plan can prove the stock post-delete image without a tombstone', async () => {
    for (const mode of ['reverse', 'forward']) for (const removedId of [first, downstream]) {
        const f = fixture({ mode });
        const plan = await f.plan(removedId);
        const next = composeRebuildProfiles({ nodes: plan.nodes, links: f.links.filter(row => row._id !== removedId) });
        const mains = new Map(next.filter(p => p.profile === 'main').map(p => [p.nodeId, p.config]));
        await observe(plan, mains);
        assert.deepEqual(plan.fallbacks, ['extra-a', 'extra-b'].map((tag, i) => ({
            nodeId: portal, nodeName: 'Card 1', tag, label: `Extra ${i}`,
        })));
        await plan.settle(session);
        await plan.verifySettled();
        assert.equal(f.reads.at(-1).read, 'primary');
        assert.equal(f.reads.at(-1).concern, 'majority');
        assert.equal(f.reads.at(-1).session, undefined);
        f.card.xray.extraInbounds[0].relayExitNodeId = bridge;
        await assert.rejects(() => plan.verifySettled(), { code: 'REBUILD_LINK_CHANGED' });
    }
});

test('a paired draft requires an observed default rule for its installed inbound', async () => {
    const f = fixture({ draft: true });
    const main = f.applied.get(portal);
    main.routing.rules.find(rule => rule.ruleTag === 'rebuild-policy-default').inboundTag = ['vless-in'];
    await assert.rejects(async () => observe(await f.plan(downstream), f.applied), { code: 'REBUILD_EXIT_IN_USE' });
});

test('clears two draft gateway picks while the installed default uses a different gateway', async () => {
    const f = fixture({ draft: true, alternateDefault: true });
    const plan = await f.plan(downstream);
    const shared = f.applied.get(relay).routing.rules.find(row => row.ruleTag === 'rebuild-policy-default');
    assert.equal(shared.outboundTag, `rebuild-rp-egress-${other.slice(-8)}`);
    await observe(plan, f.applied);
    assert.deepEqual(plan.fallbacks.map(row => row.tag), [tag, 'extra-b']);
    await plan.settle(session);
    await plan.verifySettled();
    assert.deepEqual(f.card.xray.extraInbounds.map(extra => extra.relayExitNodeId), [null, null]);
});

test('partial publication still containing the removed wire cannot prove a retry', async () => {
    const f = fixture();
    const plan = await f.plan(downstream);
    const next = composeRebuildProfiles({ nodes: plan.nodes, links: f.links.filter(row => row._id !== downstream) });
    const mains = new Map(next.filter(p => p.profile === 'main').map(p => [p.nodeId, p.config]));
    const stale = f.applied.get(relay).inbounds.find(row => row.tag === `rebuild-rp-conn-${downstream.slice(-8)}`);
    mains.get(relay).inbounds.push(stale);
    await assert.rejects(() => observe(plan, mains), { code: 'REBUILD_EXIT_IN_USE' });
    assert.deepEqual(f.calls, []);
});

test('real plan and composer join Preview, stale refusal and transactional finish', async () => {
    for (const draft of [true, false]) {
        const f = fixture({ draft });
        const live = new Map(composeRebuildProfiles({ nodes: f.cards, links: f.links })
            .map(({ nodeId, profile, config }) => [`${nodeId}:${profile}`, config]));
        for (const [nodeId, config] of f.applied) live.set(`${nodeId}:main`, config);
        let projection, published = 0;
        const deps = {
            global: fn => fn(), withNodes: (_ids, fn) => fn(), links: async () => f.links,
            assertExitsUnused: removedIds => planRemoval({ Node: f.Node, Link: f.Link, removedIds }),
            async build(ids, links, _retirement, _singleton, _anchor, plan) {
                projection = plan.project(structuredClone(f.cards), links);
                return { removal: projection, candidates: composeRebuildProfiles({ nodes: projection.nodes, links, affectedNodeIds: ids }) };
            },
            async read(nodeId, profile, before) {
                const config = live.get(`${nodeId}:${profile}`);
                if (before && profile === 'main') await projection.verifyObserved(nodeId, config);
                return config;
            },
            checkRemoval: () => projection.recheck(),
            async activateRemoval({ publishPeers, finish }) { await publishPeers(); await finish(); },
            async putPair(nodeId, pair) {
                published++;
                for (const { profile, config } of pair) live.set(`${nodeId}:${profile}`, config);
            },
            async finish({ removal, checkRemovalSnapshot, removed }) {
                await checkRemovalSnapshot(session);
                await removal.settle(session);
                f.links.splice(f.links.indexOf(removed[0]), 1);
                await removal.verifySettled();
            },
        };
        const req = { linkId: downstream, remove: true };
        const preview = await runRebuild(deps, { ...req, preview: true });
        assert.equal(preview.allowed, true);
        assert.deepEqual(preview.removalFallbacks.map(row => row.tag), [tag, 'extra-b']);
        assert.equal(published, 0);
        f.card.xray.extraInbounds[1].label = 'Updated label';
        await assert.rejects(() => runRebuild(deps, { ...req, preview: false, expectedPreview: preview.previewId }),
            { code: 'REBUILD_PREVIEW_CHANGED' });
        assert.equal(published, 0);
        const fresh = await runRebuild(deps, { ...req, preview: true });
        assert.equal(fresh.removalFallbacks[1].label, 'Updated label');
        await runRebuild(deps, { ...req, preview: false, expectedPreview: fresh.previewId });
        assert.equal(published, f.cards.length);
        assert.equal(f.calls.length, 1);
        assert.equal(f.links.some(row => row._id === downstream), false);
        assert.deepEqual(f.card.xray.extraInbounds.map(extra => extra.relayExitNodeId), [null, null]);
    }
});

test('late old pins and link tombstones change the transaction census', async () => {
    for (const mutate of [f => f.cards.push({ ...f.card, _id: id(92), [PIN_FIELD]: [downstream] }),
        f => { f.links[1].rebuildDelete = true; }]) {
        const f = fixture();
        const plan = await f.plan(downstream);
        await observe(plan, f.applied);
        mutate(f);
        await assert.rejects(() => plan.settle(session), { code: 'REBUILD_LINK_CHANGED' });
        assert.deepEqual(f.calls, []);
    }
});

test('CAS checks the existing selector and exact pins even after a successful recheck', async () => {
    const f = fixture();
    const plan = await f.plan(downstream);
    await observe(plan, f.applied);
    const update = f.Node.updateOne;
    f.Node.updateOne = (filter, write, options) => {
        f.card.xray.extraInbounds[0].relayExitNodeId = alternate;
        assert.deepEqual(filter[PIN_FIELD], { $exists: true, $eq: [first, downstream] });
        assert.deepEqual(filter['xray.extraInbounds.0.relayExitNodeId'], { $exists: true, $eq: bridge });
        return update(filter, write, options);
    };
    await assert.rejects(() => plan.settle(session), { code: 'REBUILD_LINK_CHANGED' });
    assert.equal(f.card.xray.extraInbounds[0].relayExitNodeId, alternate);
    assert.equal(f.card.xray.extraInbounds[1].relayExitNodeId, bridge);
    assert.deepEqual(f.card[PIN_FIELD], [first, downstream]);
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