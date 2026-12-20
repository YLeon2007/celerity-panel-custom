'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createRebuildService } = require('../rebuildService');
const { runRebuild, previewForError } = require('../rebuildCoordinator');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const { planIpv6Pairs, ipv6AddressRefusal, inspectIpv6Admission } = require('../rebuildIpv6Admission');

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

const compose = composeRebuildProfiles;

function fixture(mode = 'forward', ipVersion = 6, dual) {
    const nodes = dual?.nodes ?? nodesFor(), link = dual?.links[0] ?? edge(mode, ipVersion), calls = [], effects = [];
    const configs = dual?.preimages ?? compose({ nodes, links: [link] });
    let held = false;
    const fixture = { nodes, link, calls, effects, configs, onProbe: async () => true, onCheck: async () => {} };
    const model = rows => ({ find({ _id } = {}) {
        return { select() { return this; }, read() { return this; }, readConcern() { return this; },
            lean: async () => structuredClone(_id?.$in ? rows.filter(row => _id.$in.includes(row._id)) : rows) };
    }, updateOne: async (query, update) => {
        effects.push('db');
        Object.assign(rows.find(row => row._id === query._id), update.$set);
        return { acknowledged: true, matchedCount: 1 };
    },
    db: { transaction: fn => fn({}) } });
    const service = createRebuildService({ Node: model(nodes), Link: model([link]), State: model([]),
        locks: { async run(fn) {
            assert.equal(held, false);
            held = true;
            try { return await fn(async () => held && !fixture.lockLost, () => effects.push('retain')); }
            finally { held = false; }
        } },
        assertNoRelayAccountIntent: async () => {},
        env: { C3_REBUILD_ENABLED: 'true' }, cache: { invalidateAllSubscriptions: async () => {} },
        sync: { _getUsersForNode: async () => [] }, compose: dual ? () => structuredClone(dual.candidates) : compose,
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
                pathController: options => fixture.controller(node, options),
                stagePair: async () => effects.push('stage'),
                async putPair(pair) {
                    effects.push('put');
                    for (const {profile, config} of pair) {
                        configs.find(row => row.nodeId === node._id && row.profile === profile).config = structuredClone(config);
                    }
                },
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

function dualFixture(mode, previousFamily = 4) {
    const nodes = nodesFor(), link = edge(mode, previousFamily);
    const listener = nodes[mode === 'reverse' ? 0 : 1];
    const dialer = nodes.find(node => node !== listener);
    const profiles = family => compose({ nodes, links: [{ ...link, ipVersion: family }] });
    const preimages = profiles(previousFamily), candidates = profiles(4), v6 = profiles(6);
    const listenerTag = mode === 'reverse' ? 'rebuild-rp-conn-0000000a' : 'fwd-hop-0000000a';
    const dialerTag = mode === 'reverse' ? 'rebuild-rp-dial-0000000a' : 'fwd-0000000a';
    const inbound = candidates.flatMap(row => row.config.inbounds).find(row => row.tag === listenerTag);
    inbound.listen = listener.ip;
    const addV6 = (direction, tag) => {
        const owner = v6.find(row => row.config[direction].some(artifact => artifact.tag === tag));
        const artifact = owner.config[direction].find(artifact => artifact.tag === tag);
        artifact.tag = `v6-${tag}`;
        candidates.find(row => row.nodeId === owner.nodeId && row.profile === owner.profile).config[direction].push(artifact);
        return artifact;
    };
    const otherId = '00000000-0000-4000-8000-000000000016';
    const v6Inbound = addV6('inbounds', listenerTag);
    v6Inbound.settings.clients[0].id = otherId;
    const v6Outbound = addV6('outbounds', dialerTag);
    const v6User = mode === 'reverse' ? v6Outbound.settings : v6Outbound.settings.vnext[0].users[0];
    v6User.id = otherId;
    const transports = new Map(nodes.map(node => [node._id, { id: node._id }]));
    const input = { nodes, links: [{ ...link, dualStack: true }] };
    const pairs = () => planIpv6Pairs(input, { accountExitsByRelay: {} });
    const inspect = prove => inspectIpv6Admission({ pairs: pairs(), candidates, preimages, transports, prove });
    return { ...input, pairs, inspect, listener, dialer, listenerTag, candidates, preimages, v6User };
}

for (const [mode, previousFamily] of [['forward', 4], ['reverse', 6]]) {
    test(`dual ${mode} expands IPv6 and IPv4 and recognizes a previous IPv${previousFamily} tunnel`, async () => {
        const f = dualFixture(mode, previousFamily);
        const calls = [];
        const rows = f.pairs();
        assert.deepEqual(rows.map(row => [row.check.family, row.listenerTag]), [[6, `v6-${f.listenerTag}`], [4, f.listenerTag]]);
        const result = await f.inspect(async pair => { calls.push(pair); return true; }).probe(async () => true);
        assert.deepEqual(result, { checks: [6, 4].map(family => ({ linkId: id(10), dialerId: f.dialer._id,
            listenerId: f.listener._id, port: 29000, mode, family, dualStack: true, ok: true })) });
        assert.deepEqual(calls.map(({ family, address, sourceAddress, previousBindings }) => [family, address, sourceAddress, previousBindings]), [
            [6, f.listener.ipv6, f.dialer.ipv6, [[mode === 'forward' ? 'bridge' : 'main', previousFamily === 4 ? '0.0.0.0' : f.listener.ipv6]]],
            [4, f.listener.ip, f.dialer.ip, previousFamily === 4 ? [['bridge', '0.0.0.0']] : []],
        ]);
    });
}

test('degraded admission requires one physical proof per dual link and does not hide authorization failures', async () => {
    const f = dualFixture('forward');
    const tcp4 = 'REBUILD_IPV4_TCP_UNAVAILABLE';
    for (const [bad, code] of [[6, tcpUnavailable], [4, tcp4]]) {
        const result = await f.inspect(async ({ family }) => {
            if (family === bad) throw failure(code);
            return true;
        }).probe(async () => true);
        assert.equal(result.code, undefined);
        assert.deepEqual(result.checks.map(row => [row.family, row.ok, row.code]), [6, 4]
            .map(family => [family, family !== bad, family === bad ? code : undefined]));
    }
    const both = await f.inspect(async ({ family }) => { throw failure(family === 6 ? tcpUnavailable : tcp4); })
        .probe(async () => true);
    assert.equal(both.code, 'REBUILD_PATHS_UNAVAILABLE');
    assert.deepEqual(both.checks.map(row => [row.family, row.ok, row.code]), [[6, false, tcpUnavailable], [4, false, tcp4]]);
    const noProof = await f.inspect(async ({ family }) => family === 4).probe(async () => true);
    assert.equal(noProof.code, 'REBUILD_PATH_PROBE_UNAVAILABLE');
    for (const code of ['REBUILD_MACHINE_ID_MISMATCH', 'REBUILD_PREVIEW_CHANGED', 'REBUILD_LOCK_LOST']) {
        const original = failure(code);
        await assert.rejects(f.inspect(async () => { throw original; }).probe(async () => true), error => error === original);
    }
    f.v6User.id = 'wrong';
    const mismatch = await f.inspect(async ({ family }) => { assert.equal(family, 4); return true; }).probe(async () => true);
    assert.equal(mismatch.code, 'REBUILD_PATH_PROBE_UNAVAILABLE');
});

test('a missing dialer address or an untrusted overlapping preimage blocks dual admission', async () => {
    const f = dualFixture('forward');
    delete f.dialer.ipv6;
    const absent = ipv6AddressRefusal(f.pairs());
    assert.equal(absent.code, 'REBUILD_IPV6_ADDRESS_REQUIRED');
    assert.equal(absent.checks[0].family, 6);
    f.dialer.ipv6 = '2001:db8::1';
    const prior = f.preimages.flatMap(row => row.config.inbounds).find(inbound => inbound.tag === f.listenerTag);
    prior.settings.clients[0].id = 'foreign';
    const result = await f.inspect(async () => assert.fail('an untrusted wildcard must not be probed')).probe(async () => true);
    assert.equal(result.code, 'REBUILD_PATH_PROBE_UNAVAILABLE');
    assert.deepEqual(result.checks.map(row => row.ok), [false, false]);
});

for (const mode of ['forward', 'reverse']) test(`real ${mode} composer admits dual reapply and requires TCP on dual to IPv6`, async () => {
    const nodes = nodesFor();
    const link = { ...edge(mode, 6), dualStack: true, returnDelaySec: 10 };
    const applied = { version: 1, groupId: link._id, sourceNodeId: link.portalNode, gatewayNodeId: link.bridgeNode,
        paths: [6, 4].map((family, priority) => ({ pathId: `v${family}`, priority, hops: [{ linkId: link._id, family }] })),
        returnDelaySec: 10 };
    const make = row => compose({ nodes, links: [row] });
    const preimages = make(link);
    const transports = new Map(nodes.map(node => [node._id, { id: node._id }]));
    const prove = [];
    const inspect = (row, prior = preimages, deny = false) => inspectIpv6Admission({
        pairs: planIpv6Pairs({ nodes, links: [row] }, { accountExitsByRelay: {} }),
        candidates: make(row), preimages: prior, transports,
        async prove(pair) {
            prove.push(pair);
            if (deny) throw failure(tcpUnavailable);
            return true;
        },
    }).probe(async () => true);
    const reapply = { ...link, rebuildAppliedPathGroup: applied };
    const listener = nodes[mode === 'forward' ? 1 : 0];
    const profile = mode === 'forward' ? 'bridge' : 'main';
    assert.equal((await inspect(reapply)).code, undefined);
    assert.deepEqual(prove.splice(0).map(pair => [pair.family, pair.previousBindings]),
        [[6, [[profile, listener.ipv6]]], [4, [[profile, listener.ip]]]]);
    const single = { ...reapply, dualStack: false };
    assert.equal((await inspect(single, preimages, true)).code, tcpUnavailable);
    assert.deepEqual(prove.splice(0).map(pair => [pair.family, pair.previousBindings]), [[6, [[profile, listener.ipv6]]]]);
    const stranger = structuredClone(preimages);
    const foreign = stranger.find(row => row.nodeId === listener._id && row.profile === profile).config.inbounds
        .find(row => row.port === link.tunnelPort && row.listen === listener.ipv6);
    foreign.settings.clients[0].id = link.tunnelUuid;
    assert.equal((await inspect(single, stranger)).code, 'REBUILD_IPV6_PROBE_UNAVAILABLE');
    assert.equal(prove.length, 0);
    const missing = structuredClone(preimages);
    const inboundRows = missing.find(row => row.nodeId === listener._id && row.profile === profile).config.inbounds;
    inboundRows.splice(inboundRows.findIndex(row => row.port === link.tunnelPort && row.listen === listener.ip), 1);
    assert.equal((await inspect(reapply, missing)).code, 'REBUILD_PATH_PROBE_UNAVAILABLE');
    assert.equal(prove.length, 0);
    assert.equal((await inspect(link)).code, 'REBUILD_PATH_PROBE_UNAVAILABLE');
    assert.deepEqual(prove.map(pair => pair.family), [4]);
    prove.length = 0;
    const explicit4 = make({ ...link, dualStack: false, ipVersion: 4 });
    explicit4.find(row => row.nodeId === listener._id && row.profile === profile).config.inbounds
        .find(row => row.port === link.tunnelPort).listen = listener.ip;
    assert.equal((await inspect(link, explicit4)).code, undefined);
    assert.deepEqual(prove.map(pair => [pair.family, pair.previousBindings]), [[6, []], [4, [[profile, listener.ip]]]]);
});

function firstDual(mode) {
    const { pathGroupFor } = require('../rebuildPathGroup');
    const nodes = nodesFor();
    const link = { ...edge(mode, 4), dualStack: true, returnDelaySec: 10, rebuildApplied: null };
    link.pathGroup = pathGroupFor(link);
    const preimages = compose({nodes,links:[edge(mode,4)]});
    for (const { config } of preimages) {
        config.inbounds = config.inbounds.filter(row => row.port !== link.tunnelPort);
    }
    const f = fixture(mode, 4, { nodes, links: [link], preimages, candidates: compose({nodes, links:[link]}) });
    f.host = { bootId:'00000000-0000-4000-8000-000000000001', generation:null, config:null, enabled:false, running:false };
    f.controller = (node, {verify}) => {
        assert.equal(node._id, link.portalNode);
        return {
            preflight: async () => f.host, inspect: async () => f.host,
            async apply(plan) {
                await verify();
                assert.deepEqual(plan.before, f.host);
                f.effects.push(plan.action);
                const before = f.host;
                f.host = { ...before, generation:'a'.repeat(32), config:plan.config, enabled:true, running:true };
                return { before, after:f.host };
            },
            async status() {
                if (f.failReady) throw failure('REBUILD_PATH_CONTROLLER_UNAVAILABLE');
                return { controller:'running', activeFamily:6, paths:[{family:6,ok:true}], observedAt:new Date().toISOString() };
            },
            async rollback(receipt) {
                f.effects.push('rollback'); f.host=receipt.before; return f.host;
            },
        };
    };
    return f;
}

for (const mode of ['forward','reverse']) test(`first dual ${mode} publishes controller and the applied group`, async () => {
    const f = firstDual(mode);
    const preview = await f.execute({preview:true});
    assert.equal(preview.allowed,true,preview.transitRefusal ?? preview.ipv6Refusal);
    assert.deepEqual(preview.pathControllers,[{nodeId:f.link.portalNode,action:'install'}]);
    assert.deepEqual(f.effects,[]);
    await f.execute({expectedPreview:preview.previewId});
    assert.deepEqual(f.effects.slice(-2),['install','db']);
    assert.deepEqual(f.link.rebuildAppliedPathGroup,{...f.link.pathGroup,returnDelaySec:10});
});

test('first dual readiness refusal restores the controller before settlement', async () => {
    const f = firstDual('forward');
    const preview = await f.execute({preview:true});
    f.failReady = true;
    await assert.rejects(f.execute({expectedPreview:preview.previewId}),{code:'REBUILD_PATH_CONTROLLER_UNAVAILABLE'});
    assert.deepEqual(f.effects.slice(-2),['install','rollback']);
    assert.equal(f.host.config,null);
    assert.ok(!f.effects.includes('db'));
    f.failReady = false;
    const listener = f.configs.find(row=>row.nodeId===f.link.bridgeNode && row.profile==='bridge');
    listener.config.foreign = true;
    const refused = await f.execute({preview:true});
    assert.equal(refused.ipv6Refusal,'REBUILD_PATH_PROBE_UNAVAILABLE');
    delete listener.config.foreign;
    const retry = await f.execute({preview:true});
    assert.equal(retry.allowed,true,retry.ipv6Refusal ?? retry.transitRefusal);
    assert.deepEqual(retry.pathControllers,[{nodeId:f.link.portalNode,action:'install'}]);
    await f.execute({expectedPreview:retry.previewId});
    assert.deepEqual(f.effects.slice(-2),['install','db']);
});

test('settled dual sibling does not force cutover for an ordinary anchor, pending edits do', () => {
    const {groupReceipt,needsCutover} = require('../rebuildPathCutover');
    const ordinary = {...edge('forward',4),_id:id(11)};
    const {link} = firstDual('forward');
    link.rebuildApplied = {};
    link.rebuildAppliedPathGroup = groupReceipt(link);
    assert.equal(needsCutover([ordinary,link],ordinary),false);
    assert.equal(needsCutover([ordinary,link],link),true);
    link.returnDelaySec = 15;
    assert.equal(needsCutover([ordinary,link],ordinary),true);
});

test('only the selected source can repair a settled controller', async () => {
    const {prepareControllers} = require('../rebuildPathCutover');
    const {controllerConfigs} = require('../rebuildPathProfiles');
    const {nodes,link} = firstDual('forward');
    const nodeId = link.portalNode;
    const desired = controllerConfigs(compose({nodes,links:[link]}),[link]);
    let host = {bootId:'00000000-0000-4000-8000-000000000001',generation:'a'.repeat(32),
        config:desired.get(nodeId),running:false,enabled:true};
    const effects = [];
    const transports = new Map([[nodeId,{pathController:()=>({
        inspect:async()=>host,preflight:async()=>host,
        async apply({action}) {effects.push(action); return null;},
    })}]]);
    const path = {prior:desired,desired};
    const verify = async()=>true;
    const ordinary = await prepareControllers(path,transports,verify);
    assert.deepEqual(ordinary.summary,[{nodeId,action:'keep'}]);
    await ordinary.apply();
    assert.deepEqual(effects,[]);
    const selected = await prepareControllers(path,transports,verify,nodeId);
    assert.deepEqual(selected.summary,[{nodeId,action:'update'}]);
    await selected.apply();
    assert.deepEqual(effects,['update']);
    host = {...host,generation:null,config:null,enabled:false};
    await assert.rejects(prepareControllers(path,transports,verify),{code:'REBUILD_PATH_CONTROLLER_UNAVAILABLE'});
    assert.deepEqual((await prepareControllers(path,transports,verify,nodeId)).summary,[{nodeId,action:'install'}]);
});

test('dual Preview and Apply report degraded TCP and Apply rechecks both families before its first write', async () => {
    const f = firstDual('forward');
    let down = 6;
    f.onProbe = async ({ family }) => {
        if (down === 'both' || down === family) throw failure(`REBUILD_IPV${family}_TCP_UNAVAILABLE`);
        return true;
    };
    const preview = await f.execute({ preview: true });
    assert.equal(preview.allowed, true);
    assert.deepEqual(preview.ipv6Checks.map(row => [row.family, row.ok]), [[6, false], [4, true]]);
    assert.deepEqual(f.effects, []);

    down = 'both';
    await assert.rejects(f.execute({ expectedPreview: preview.previewId }), error => {
        assert.equal(error.code, 'REBUILD_PATHS_UNAVAILABLE');
        assert.deepEqual(previewForError(error).ipv6Checks.map(row => [row.family, row.ok]), [[6, false], [4, false]]);
        return true;
    });
    assert.deepEqual(f.effects, []);

    down = 4;
    const applied = await f.execute({ expectedPreview: preview.previewId });
    assert.deepEqual(applied.ipv6Checks.map(row => [row.family, row.ok]), [[6, true], [4, false]]);
    assert.deepEqual(f.calls.map(row => row.family), [6, 4, 6, 4, 6, 4]);
    assert.ok(f.effects.includes('db'));
});


test('path-group progress follows existing controller mutation and readiness before DB settlement', async () => {
    async function run(observe, failReady) {
        const f = firstDual('forward');
        const stages = [], plans = [], controller = [];
        const makeController = f.controller;
        f.controller = (...args) => {
            const c = makeController(...args);
            for (const name of ['preflight', 'inspect', 'apply', 'status', 'rollback']) {
                const original = c[name];
                c[name] = (...args) => { controller.push(name); return original(...args); };
            }
            return c;
        };
        const progress = observe ? { advance: step => stages.push(step), plan: plan => plans.push(plan) } : undefined;
        const preview = await f.execute({ preview: true, progress });
        const previewStages = stages.splice(0);
        plans.length = 0;
        f.failReady = failReady;
        const apply = f.execute({ expectedPreview: preview.previewId, progress });
        if (failReady) await assert.rejects(apply, { code: 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' });
        else await apply;
        return { effects: [f.effects, f.calls.map(({ check }) => check), controller, f.host, f.configs, f.link.rebuildAppliedPathGroup],
            previewStages, stages, plans };
    }
    for (const failReady of [false, true]) {
        const untracked = await run(false, failReady), tracked = await run(true, failReady);
        assert.deepEqual(tracked.effects, untracked.effects);
        assert.deepEqual(tracked.previewStages, ['servers', 'profiles', 'traffic', 'controller', 'recheck', 'finish']);
        assert.deepEqual(tracked.stages.slice(failReady ? -2 : -4), failReady ? ['controller', 'wait-paths'] :
            ['controller', 'wait-paths', 'settle', 'finish']);
        assert.deepEqual(tracked.plans[0].slice(-4), ['controller', 'wait-paths', 'settle', 'finish']);
    }
});
