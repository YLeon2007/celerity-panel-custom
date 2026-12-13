'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { createRebuildService } = require('../rebuildService');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { appliedLink } = require('../rebuildAppliedLink');

const id = number => number.toString(16).padStart(24, '0');
const tunnelPort = 29358;
const clone = structuredClone;
const key = ({ nodeId, profile }) => `${nodeId}/${profile}`;
const oldReceipt = link => ({ ...appliedLink(link) });

function fixture(mode, useDefaultProof = false) {
    const nodes = ['portal', 'bridge'].map((cascadeRole, index) => ({
        _id: id(index + 1), cascadeRole, type: 'xray', active: true,
        ip: `192.0.2.${index + 1}`, ipv6: `2001:db8:58::${index + 1}`, port: 23358 + index,
        xray: { inboundTag: 'client', transport: 'tcp', security: 'none' },
    }));
    const listenerId = id(mode === 'forward' ? 2 : 1);
    const listenerProfile = mode === 'forward' ? 'bridge' : 'main';
    const dialerId = id(mode === 'forward' ? 1 : 2);
    const link = {
        _id: id(10), portalNode: id(1), bridgeNode: id(2), mode, active: true, ipVersion: 4,
        tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelPort,
        tunnelUuid: '00000000-0000-4000-8000-000000000010',
    };
    link.rebuildApplied = oldReceipt(link);
    const usersByNode = new Map([[id(1), [{ userId: 'fixture-subscriber', xrayUuid: '00000000-0000-4000-8000-000000000001' }]]]);
    const compose = link => composeRebuildProfiles({ nodes, links: link ? [link] : [], usersByNode, affectedNodeIds: nodes.map(n => n._id) });
    const live = new Map(compose(link).map(profile => [key(profile), clone(profile.config)]));
    const effects = [], proofs = [];
    const f = { nodes, listenerId, listenerProfile, dialerId, link, live, effects, proofs, compose };
    let held = false;
    const model = rows => ({ find({ _id } = {}) {
        return { select() { return this; }, read() { return this; }, readConcern() { return this; },
            lean: async () => clone(_id?.$in ? rows.filter(row => _id.$in.includes(row._id)) : rows) };
    }, updateOne: async (filter, update) => {
        assert.equal(held, true);
        assert.equal(filter._id, link._id);
        effects.push('settle');
        Object.assign(link, clone(update.$set));
        for (const field of Object.keys(update.$unset ?? {})) delete link[field];
        return { acknowledged: true, matchedCount: 1 };
    }, db: { transaction: fn => fn({}) } });
    const service = createRebuildService({
        Node: model(nodes), Link: model([link]), State: model([]), assertNoRelayAccountIntent: async () => {},
        locks: { async run(fn) {
            assert.equal(held, false);
            held = true;
            try { return await fn(async () => held); }
            finally { held = false; }
        } },
        env: { C3_REBUILD_ENABLED: 'true' }, cache: { invalidateAllSubscriptions: async () => {} },
        sync: { _getUsersForNode: async node => usersByNode.get(String(node._id)) ?? [] },
        proveIpv6Pair: useDefaultProof ? undefined : async function (input) {
            assert.equal(held, true);
            await input.verify();
            proofs.push([input.listener.id, input.dialer.id, input.address, input.port, input.existing, input.previousIpv4Profile]);
            if (f.occupied) throw Object.assign(new Error('fixture port occupied'), { code: 'REBUILD_IPV6_TCP_UNAVAILABLE' });
            return true;
        },
        connect(node) {
            const nodeId = node._id;
            return {
                id: nodeId, requireSupportedCore: async () => {}, close: async () => {},
                read: async profile => clone(live.get(key({ nodeId, profile }))),
                stagePair: async () => { assert.equal(held, true); effects.push(`stage:${nodeId}`); },
                putPair: async pair => {
                    assert.equal(held, true);
                    effects.push(`publish:${nodeId}`);
                    for (const p of pair) live.set(key(p), clone(p.config));
                },
            };
        },
    });
    f.preview = () => service.execute({ linkId: link._id, preview: true });
    f.apply = expectedPreview => service.execute({ linkId: link._id, preview: false, expectedPreview });
    return f;
}

for (const mode of ['forward', 'reverse']) test(`${mode}: compose and apply IPv4 → IPv6 → IPv4 with the same listener`, async () => {
    const f = fixture(mode);
    const baseline = clone(f.live);
    const listener = f.nodes.find(node => node._id === f.listenerId);
    f.link.ipVersion = 6;
    const preview = await f.preview();
    assert.equal(preview.allowed, true);
    assert.deepEqual(f.proofs, [[f.listenerId, f.dialerId, listener.ipv6, tunnelPort, false, f.listenerProfile]]);
    assert.deepEqual(f.effects, []);
    const applied = await f.apply(preview.previewId);
    assert.equal(applied.allowed, true);
    const switched = f.live.get(key({ nodeId: f.listenerId, profile: f.listenerProfile }));
    assert.equal(switched.inbounds.find(row => row.port === tunnelPort).listen, listener.ipv6);
    const subscribers = map => map.get(`${id(1)}/main`).inbounds.find(row => row.tag === 'client');
    assert.ok(subscribers(baseline).settings.clients.length);
    assert.deepEqual(subscribers(f.live), subscribers(baseline));
    const settled = await f.preview();
    assert.equal(settled.allowed, true);
    assert.deepEqual(f.proofs.map(proof => proof.slice(4)), [[false, f.listenerProfile], [false, f.listenerProfile], [true, undefined]]);
    f.link.ipVersion = 4;
    const inverse = await f.preview();
    assert.equal(inverse.allowed, true);
    assert.equal((await f.apply(inverse.previewId)).allowed, true);
    assert.equal(f.proofs.length, 3);
    assert.deepEqual(f.live, baseline);
});

test('default admission uses the enrolled transport proof and refuses an unenrolled transport before writes', async () => {
    const f = fixture('forward', true);
    f.link.ipVersion = 6;
    const preview = await f.preview();
    assert.equal(preview.allowed, false);
    assert.equal(preview.ipv6Refusal, 'REBUILD_IPV6_PROBE_UNAVAILABLE');
    assert.deepEqual(f.effects, []);
});

test('a port conflict and a protected client mutation cannot publish an IPv6 transition', async () => {
    const f = fixture('reverse');
    f.link.ipVersion = 6;
    const baseline = clone(f.live);
    f.occupied = true;
    const refused = await f.preview();
    assert.equal(refused.allowed, false);
    assert.equal(refused.ipv6Refusal, 'REBUILD_IPV6_TCP_UNAVAILABLE');
    assert.deepEqual(f.effects, []);
    assert.deepEqual(f.live, baseline);
    f.occupied = false;
    const accepted = await f.preview();
    assert.equal(accepted.allowed, true);
    const liveSubscriber = f.live.get(`${id(1)}/main`).inbounds.find(row => row.tag === 'client');
    liveSubscriber.protocol = 'vmess';
    const protectedPreview = await f.preview();
    assert.equal(protectedPreview.allowed, false);
    await assert.rejects(f.apply(accepted.previewId), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.deepEqual(f.effects, []);
});
