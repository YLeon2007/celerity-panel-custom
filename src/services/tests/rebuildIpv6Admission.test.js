'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createRebuildService } = require('../rebuildService');
const { runRebuild, previewForError } = require('../rebuildCoordinator');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { compileRebuildGraph } = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { buildTransitChannels } = require('../../modules/relay-l2tp/services/rebuildTransitChannels');
const { planIpv6Pairs, inspectIpv6Admission } = require('../rebuildIpv6Admission');
const { normalizeIpv6Input } = require('../../utils/netAddress');

const id = n => n.toString(16).padStart(24, '0');
const failure = (code, message = code) => Object.assign(new Error(message), { code });
const tcpUnavailable = 'REBUILD_IPV6_TCP_UNAVAILABLE';
const nodesFor = () => ['portal', 'bridge'].map((cascadeRole, i) => ({
    _id: id(i + 1), cascadeRole, type: 'xray', active: true,
    ip: `192.0.2.${i + 1}`, ipv6: `2001:db8::${i + 1}`, port: 23301 + i,
    xray: { inboundTag: 'client', transport: 'tcp', security: 'none' },
}));
const edge = (mode, ipVersion) => ({
    _id: id(10), portalNode: id(1), bridgeNode: id(2), mode, active: true, ipVersion,
    tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelPort: 29000,
    tunnelUuid: '00000000-0000-4000-8000-000000000010',
});

// Use the stock composer for the whole topology, with a synthetic v6 wire
// projection so these tests can run independently of the composer patch.
function compose(options) {
    const profiles = composeRebuildProfiles({ ...options,
        links: options.links.map(link => ({ ...link, ipVersion: 4 })) });
    const graph = compileRebuildGraph(options);
    for (const entry of [...graph.byLinkId.values(), ...buildTransitChannels(graph).artifacts]) {
        const { mode, source, target, link } = entry;
        if (link.ipVersion !== 6) continue;
        const [listenerId, dialerId] = mode === 'reverse' ? [source, target] : [target, source];
        const {value: address} = normalizeIpv6Input(options.nodes.find(node => node._id === listenerId).ipv6);
        for (const p of profiles) {
            if (p.nodeId === listenerId) for (const inbound of p.config.inbounds) {
                if (inbound.port === link.tunnelPort && /^(rebuild-rp-conn|fwd-hop)-/.test(inbound.tag)) inbound.listen = address;
            }
            if (p.nodeId === dialerId) for (const outbound of p.config.outbounds) {
                if (!/^(rebuild-rp-dial|fwd)-/.test(outbound.tag)) continue;
                const endpoint = outbound.settings.vnext?.[0] ?? outbound.settings;
                if (endpoint.port === link.tunnelPort) endpoint.address = address;
            }
        }
    }
    return profiles;
}

function fixture(mode = 'forward', ipVersion = 6) {
    const nodes = nodesFor(), link = edge(mode, ipVersion), calls = [], effects = [];
    const configs = compose({ nodes, links: [link] });
    let held = false;
    const fixture = { nodes, link, calls, effects, configs, onProbe: async () => true, onCheck: async () => {} };
    const model = rows => ({ find({ _id } = {}) {
        return { select() { return this; }, read() { return this; }, readConcern() { return this; },
            lean: async () => structuredClone(_id?.$in ? rows.filter(row => _id.$in.includes(row._id)) : rows) };
    }, updateOne: async () => { effects.push('db'); return { acknowledged: true, matchedCount: 1 }; },
    db: { transaction: fn => fn({}) } });
    const service = createRebuildService({ Node: model(nodes), Link: model([link]), State: model([]),
        locks: { async run(fn) {
            assert.equal(held, false);
            held = true;
            try { return await fn(async () => held && !fixture.lockLost); }
            finally { held = false; }
        } },
        assertNoRelayAccountIntent: async () => {},
        env: { C3_REBUILD_ENABLED: 'true' }, cache: { invalidateAllSubscriptions: async () => {} },
        sync: { _getUsersForNode: async () => [] }, compose,
        async proveIpv6Pair(pair) {
            assert.ok(held);
            assert.notEqual(pair.listener, pair.dialer);
            await pair.verify();
            calls.push(pair);
            return fixture.onProbe(pair);
        },
        connect(node) {
            return { id: node._id, requireSupportedCore: async () => {}, close: async () => {},
                read: async profile => structuredClone(configs.find(p => p.nodeId === node._id && p.profile === profile).config),
                checkActivation: async options => fixture.onCheck(options),
                stagePair: async () => effects.push('stage'),
                putPair: async () => effects.push('put'),
                prepareActivation: async () => effects.push('prepare') };
        } });
    return Object.assign(fixture, { execute: options => service.execute({ linkId: link._id, ...options }) });
}

for (const mode of ['forward', 'reverse']) test(`${mode} Preview and Apply prove the exact IPv6 listener/dialer under lock`, async () => {
    const f = fixture(mode);
    const listenerId = id(mode === 'forward' ? 2 : 1), dialerId = id(mode === 'forward' ? 1 : 2);
    const preview = await f.execute({ preview: true });
    assert.equal(preview.allowed, true);
    assert.deepEqual(preview.ipv6Checks, [{ linkId: f.link._id, dialerId, listenerId, port: 29000, mode, ok: true }]);
    assert.match(preview.previewId, /^[a-f0-9]{128}$/);
    assert.equal(f.calls.length, 1);
    const pair = f.calls[0];
    assert.deepEqual([pair.listener.id, pair.dialer.id, pair.address, pair.port, pair.existing],
        [listenerId, dialerId, f.nodes.find(node => node._id === listenerId).ipv6, 29000, true]);
    assert.deepEqual(f.effects, []);
    await assert.rejects(f.execute({ preview: false }), { code: 'REBUILD_PREVIEW_REQUIRED' });
    assert.deepEqual(f.effects, []);
    const applied = await f.execute({ preview: false, expectedPreview: preview.previewId });
    assert.deepEqual(applied.ipv6Checks, preview.ipv6Checks);
    assert.equal(f.calls.length, 2);
    assert.ok(f.effects.includes('db'));
});

test('TCP refusal emits the failing tuple and no confirmation or secret', async () => {
    const f = fixture();
    const confirmed = await f.execute({ preview: true });
    f.onProbe = async () => { throw failure(tcpUnavailable, 'private fixture exception'); };
    const preview = await f.execute({ preview: true });
    assert.equal(preview.allowed, false);
    assert.equal(preview.ipv6Refusal, tcpUnavailable);
    for (const key of ['previewId', 'acceptClientChanges', 'clientChangesConfirmable']) assert.equal(Object.hasOwn(preview, key), false);
    assert.deepEqual(preview.ipv6Checks, [{ linkId: id(10), dialerId: id(1), listenerId: id(2), port: 29000, mode: 'forward', ok: false, code: tcpUnavailable }]);
    assert.doesNotMatch(JSON.stringify(preview), /private fixture exception|2001:db8/);
    await assert.rejects(f.execute({ preview: false, expectedPreview: confirmed.previewId }), error => {
        assert.equal(error.code, tcpUnavailable);
        assert.deepEqual(previewForError(error).ipv6Checks, preview.ipv6Checks);
        return true;
    });
    assert.deepEqual(f.effects, []);
});

test('a previously proved tuple fails on card and preimage drift before staging', async () => {
    const f = fixture();
    const preview = await f.execute({ preview: true });
    f.onProbe = async () => { f.nodes[0].ip = '192.0.2.41'; return true; };
    await assert.rejects(f.execute({ preview: false, expectedPreview: preview.previewId }), { code: 'REBUILD_PREVIEW_CHANGED' });
    f.nodes[0].ip = '192.0.2.1';
    f.onProbe = async () => true;
    f.onCheck = async () => { f.configs[0].config.outbounds[0].tag = 'drift'; };
    await assert.rejects(f.execute({ preview: false, expectedPreview: preview.previewId }), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.deepEqual(f.effects, []);
});

test('a stale endpoint, family or port never dispatches another wire probe', async () => {
    const f = fixture();
    const preview = await f.execute({ preview: true });
    f.nodes[1].ipv6 = '2001:db8::41';
    await assert.rejects(f.execute({ expectedPreview: preview.previewId }), { code: 'REBUILD_PREVIEW_CHANGED' });
    f.nodes[1].ipv6 = '2001:db8::2';
    f.link.tunnelPort++;
    await assert.rejects(f.execute({ expectedPreview: preview.previewId }), { code: 'REBUILD_LINK_CHANGED' });
    f.link.tunnelPort--;
    f.link.ipVersion = 4;
    await assert.rejects(f.execute({ expectedPreview: preview.previewId }), { code: 'REBUILD_LINK_CHANGED' });
    assert.equal(f.calls.length, 1);
    assert.deepEqual(f.effects, []);
});

test('no IPv6 address produces a public tuple refusal without probing', async () => {
    const f = fixture();
    delete f.nodes[1].ipv6;
    const preview = await f.execute({ preview: true });
    assert.deepEqual(preview, { allowed: false, nodes: [], ipv6Refusal: 'REBUILD_IPV6_ADDRESS_REQUIRED', ipv6Checks: [
        { linkId: id(10), listenerId: id(2), dialerId: id(1), port: 29000, mode: 'forward', ok: false,
            code: 'REBUILD_IPV6_ADDRESS_REQUIRED' },
    ] });
    assert.deepEqual(f.calls, []);
    assert.deepEqual(f.effects, []);
});

test('IPv6 proof takes only the canonical address and requires a positive wire result', async () => {
    const f = fixture();
    f.nodes[1].ipv6 = '2001:0DB8:0000:0000:0000:0000:0000:0002';
    f.onProbe = async () => undefined;
    const preview = await f.execute({ preview: true });
    assert.equal(f.calls[0].address, '2001:db8::2');
    assert.equal(preview.allowed, false);
    assert.equal(Object.hasOwn(preview, 'previewId'), false);
    assert.equal(preview.ipv6Checks[0].code, 'REBUILD_IPV6_PROBE_UNAVAILABLE');
    assert.deepEqual(f.effects, []);
});

test('lock loss escapes the probe as lock loss before any Apply writes', async () => {
    const f = fixture();
    const preview = await f.execute({ preview: true });
    f.onProbe = async ({verify}) => { f.lockLost = true; await verify(); };
    await assert.rejects(f.execute({ expectedPreview: preview.previewId }), { code: 'REBUILD_LOCK_LOST' });
    assert.deepEqual(f.effects, []);
});

test('a wildcard, other profile, other tag or mismatched client cannot prove an existing listener', async () => {
    for (const prior of ['wildcard', 'profile', 'tag', 'client']) {
        const f = fixture();
        const owner = f.configs.find(p => p.nodeId === id(2) && p.profile === 'bridge');
        const inbound = owner.config.inbounds.find(row => row.port === 29000);
        if (prior === 'wildcard') inbound.listen = '::';
        if (prior === 'profile') {
            owner.config.inbounds.splice(owner.config.inbounds.indexOf(inbound), 1);
            f.configs.find(p => p.nodeId === id(2) && p.profile === 'main').config.inbounds.push(inbound);
        }
        if (prior === 'tag') inbound.tag = 'fwd-hop-0000000b';
        if (prior === 'client') inbound.settings.clients[0].id = 'other-client';
        const preview = await f.execute({ preview: true });
        assert.equal(preview.ipv6Checks[0].ok, true);
        assert.equal(f.calls[0].existing, false, prior);
        assert.deepEqual(f.effects, []);
    }
});

test('Remove probes the complete surviving topology, including a derived reverse channel', async () => {
    const nodes = ['portal', 'relay', 'relay', 'bridge', 'bridge', 'bridge'].map((cascadeRole, i) => ({
        ...nodesFor()[0], _id: id(i + 1), cascadeRole, ip: `192.0.2.${i + 1}`, ipv6: `2001:db8::${i + 1}`,
    }));
    const link = (n, p, b, overrides) => ({ ...edge('forward', 4), _id: id(n), portalNode: id(p), bridgeNode: id(b),
        priority: 1, tunnelPort: 29000 + n, ...overrides });
    const links = [link(10, 1, 2, { rebuildExit: { nodeId: id(5), relayGeo: false } }),
        link(11, 2, 3, { ipVersion: 6, mode: 'reverse' }), link(12, 3, 4), link(13, 3, 5, {priority: 30}),
        link(14, 3, 6, { ipVersion: 6, priority: 40 })];
    const before = compose({nodes, links}), calls = [];
    const transports = new Map(nodes.map(node => [node._id, {id: node._id}]));
    const deps = {
        global: fn => fn(async () => {}), withNodes: (_ids, fn) => fn(), links: async () => links,
        build: async (ids, desired) => {
            assert.deepEqual(ids, nodes.map(node => node._id));
            assert.deepEqual(desired, links.slice(0, -1));
            const composition = {nodes, links: desired, affectedNodeIds: ids};
            const candidates = compose(composition);
            const pairs = planIpv6Pairs(composition, {accountExitsByRelay: {}});
            return { candidates, ipv6Admission: { binding: ids, recheck: async () => {},
                inspect: preimages => inspectIpv6Admission({pairs, candidates, preimages, transports,
                    prove: async pair => { calls.push(pair); return true; }}) } };
        },
        read: async (id, profile) => before.find(row => row.nodeId === id && row.profile === profile).config,
    };
    const result = await runRebuild(deps, { linkId: id(14), remove: true, preview: true });
    assert.equal(result.ipv6Checks.length, 2);
    const physical = result.ipv6Checks.find(row => row.linkId === id(11));
    assert.deepEqual(physical, { linkId: id(11), dialerId: id(3), listenerId: id(2), port: 29011, mode: 'reverse', ok: true });
    const derived = result.ipv6Checks.find(row => row !== physical);
    assert.notEqual(derived.linkId, id(14));
    assert.ok(derived.port >= 26000 && derived.port < 32000);
    assert.deepEqual([derived.dialerId, derived.listenerId, derived.mode, derived.ok], [id(3), id(2), 'reverse', true]);
    assert.deepEqual(calls.map(pair => [pair.dialer.id, pair.listener.id, pair.address, pair.existing]),
        [[id(3), id(2), '2001:db8::2', true], [id(3), id(2), '2001:db8::2', true]]);
});

test('legacy IPv4 Preview and unconfirmed Apply need no wire probe', async () => {
    const f = fixture('forward', 4);
    const preview = await f.execute({ preview: true });
    assert.equal(preview.allowed, true);
    assert.equal(Object.hasOwn(preview, 'ipv6Checks'), false);
    await f.execute({ preview: false });
    assert.deepEqual(f.calls, []);
    assert.ok(f.effects.includes('db'));
});
