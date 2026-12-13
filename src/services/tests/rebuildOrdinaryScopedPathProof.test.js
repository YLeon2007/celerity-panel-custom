'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { stockFixture, id, EAST, THIRD, WEST, GEO, LOCAL, P, R, S, tag, sha } = require('./helpers/stockOrdinaryScoped');
const { deriveOrdinaryScopedStageImages } = require('../rebuildOrdinaryScopedStageImages');
const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver } = require('../rebuildOrdinaryScopedPathProof');

const inputs = (prior = EAST, next = THIRD) => deriveOrdinaryScopedStageImages(stockFixture(prior, next, {
    first: 'reverse', middle: 'forward', edit({ links }) { links[8].geoRouting.geoip = ['ru']; },
})).plannerInput;
const options = { fallbackIP: '192.0.2.1', geoIPs: { 'geoip:ru': '198.51.100.7' } };
const phases = { prepared: 'prepared', cutover: 'switched', final: 'after', restored: 'before' };
const view = (plan, phase, nodeId) => plan[phase].hosts.find(h => h.nodeId === nodeId);

for (const [prior, next, oldExit, newExit] of [[EAST, THIRD, EAST, THIRD], [null, EAST, WEST, EAST], [EAST, null, EAST, WEST]]) {
    test(`derive stock selected, prepare suffix, and retained routes ${prior} -> ${next}`, () => {
        const plan = planOrdinaryScopedPathObservations(inputs(prior, next), options);
        assert.equal(plan.prepared.activeExit, oldExit);
        assert.equal(plan.prepared.preparedExit, newExit);
        assert.equal(plan.cutover.activeExit, newExit);
        assert.equal(plan.final.activeExit, newExit);
        assert.equal(plan.restored.activeExit, oldExit);
        assert.deepEqual(plan.cutover.activeCarrier, plan.final.activeCarrier);
        for (const phase of Object.keys(phases)) {
            const p = view(plan, phase, P);
            const selected = p.routes.filter(row => row.context.inboundTag === tag);
            assert(selected.some(rx => rx.context.targetIP === options.fallbackIP));
            assert(selected.some(rx => rx.context.targetIP === options.geoIPs['geoip:ru'] && rx.outboundTag === 'fwd-0000006d'));
            assert(selected.some(rx => rx.context.targetIP === '127.0.0.1' && rx.outboundTag === 'block'));
            assert.equal(plan[phase].portalGeoExit, LOCAL);
            const s = view(plan, phase, S);
            const ppp = `relay-l2tp-${S}`;
            assert(s.routes.some(rx => rx.context.inboundTag === ppp && rx.outboundTag === 'rebuild-l2tp-handoff'));
            assert(s.routes.some(rx => rx.context.inboundTag === 'rebuild-relay-ingress' && rx.outboundTag === 'fwd-0000006a'));
            assert(plan[phase].hosts.some(h => h.nodeId === GEO));
        }
        if (prior) assert(plan.final.hosts.some(h => h.listeners.some(ln => ln.present === false)));
        assert(plan.prepared.activeCarrier.some(hop => hop.mode === 'reverse'));
    });
}

test('requires a planner-issued byte estate and an explicit GeoIP witness', () => {
    const images = inputs();
    assert.throws(() => planOrdinaryScopedPathObservations({ ...images }, options), /PATH_UNPROVED/);
    assert.throws(() => planOrdinaryScopedPathObservations(images, { ...options, geoIPs: {} }), /PATH_UNPROVED/);
    assert.throws(() => planOrdinaryScopedPathObservations(images, { ...options, fallbackIP: 'localhost' }), /PATH_UNPROVED/);
    images.prepared[0].bytes[0] = 0;
    assert.throws(() => planOrdinaryScopedPathObservations(images, options), /PATH_UNPROVED/);
});

test('prepared forward route verifies the receiver before installing the portal dialer', () => {
    const { plannerInput } = deriveOrdinaryScopedStageImages(stockFixture(null, EAST, { first: 'forward' }));
    const plan = planOrdinaryScopedPathObservations(plannerInput, options);
    const [hop] = plan.prepared.preparedCarrier;
    assert.equal(hop.mode, 'forward');
    assert.equal(plan.prepared.preparedExit, EAST);
    assert.deepEqual(plan.prepared.preparedCarrier, plan.cutover.activeCarrier);
    assert(!view(plan, 'prepared', P).configuredOutbounds.includes(hop.dialerTag));
    assert(view(plan, 'cutover', P).configuredOutbounds.includes(hop.dialerTag));
    assert(view(plan, 'prepared', hop.receiver.split(':')[0]).listeners.some(row =>
        row.tag === hop.listenerTag && row.port === hop.port && row.present));
});

test('withdrawal refuses an ambiguous fallback and samples the ranked fallback and retained Geo branch', () => {
    assert.throws(() => stockFixture(EAST, null, { edit({ links }) {
        links.find(row => row._id === id(108)).priority = links[0].priority;
        links[8].geoRouting.geoip = ['ru'];
    } }), { code: 'REBUILD_DEFAULT_EXIT_AMBIGUOUS' });
    const images = deriveOrdinaryScopedStageImages(stockFixture(EAST, null, { edit({ links }) {
        links[8].geoRouting.geoip = ['ru'];
    } })).plannerInput;
    const plan = planOrdinaryScopedPathObservations(images, options);
    assert.equal(plan.prepared.preparedExit, WEST);
    assert.equal(plan.cutover.activeExit, WEST);
    assert.equal(plan.cutover.portalGeoExit, LOCAL);
    assert(view(plan, 'cutover', P).routes.some(rx => rx.context.inboundTag === tag &&
        rx.context.targetIP === options.fallbackIP && rx.outboundTag === 'fwd-00000065'));
    assert(view(plan, 'cutover', P).routes.some(rx => rx.context.inboundTag === tag &&
        rx.context.targetIP === '127.0.0.1' && rx.outboundTag === 'block'));
});

function fixture(images = inputs()) {
    const plan = planOrdinaryScopedPathObservations(images, options);
    const { planDigest } = plan;
    const identity = Object.freeze({ scope: '00800000-8000-4000-8000-000000000001', operationId: '00800000-8000-4000-8000-000000000001',
        fenceId: '00800000-8000-4000-8000-000000000002', planDigest });
    const faults = {};
    const calls = [];
    const observer = createOrdinaryScopedPathObserver({ plan, deadline: performance.now() + 18000,
        verify: async () => !faults.authority,
        async readHost(request) {
            calls.push(['read', request]);
            const { nodeId, phase, pins, checks, binding } = request;
            const base = Number.parseInt(nodeId.slice(-2), 16);
            const runtime = profile => ({ pid: base * 1000 + (profile === 'main' ? 1 : 2),
                invocation: sha(`${nodeId}/${profile}/${pins[profile].generation}`).slice(0, 32),
                startTicks: `${base}56`, executable: sha('native-xray'), netns: '4026531993' });
            return { binding, pins: structuredClone(pins), main: runtime('main'), bridge: checks.bridgeActive ? runtime('bridge') : null,
                listeners: checks.listeners.filter(row => row.present).map((row, i) => ({ ...row, inode: `${base * 1000 + i + 1}` })),
                ...(faults.sample?.(nodeId, phase, calls) ?? {}) };
        },
        async testMain(request) {
            calls.push(['rpc', request]);
            const { binding, checks } = request;
            return { binding, routes: structuredClone(checks.routes), named: structuredClone(checks.named),
                orderedRules: structuredClone(checks.orderedRules), configuredOutbounds: structuredClone(checks.configuredOutbounds),
                ...(faults.rpc?.(request) ?? {}) };
        },
    });
    const pins = phase => Object.fromEntries(images[phases[phase]].map(({ nodeId, profile, bytes }) => {
        const key = `${nodeId}:${profile}`;
        return [key, { sha256: sha(bytes), generation: phase === 'restored' && profile === 'main' && [P, R, S].includes(nodeId)
            ? `inverse:${key}` : `${sha(bytes).slice(0, 16)}:${key}` }];
    }));
    return { observer, plan, identity, faults, calls, pins };
}

test('observes all live phase bookends and seals only scoped RPC/topology evidence', async () => {
    const f = fixture();
    for (const phase of ['prepared', 'cutover', 'final']) {
        const result = await f.observer.observePath(phase, f.identity, f.pins(phase));
        assert.equal(result.phase, phase);
        assert.equal(result.evidenceKind, 'serving-router-observations');
        assert.equal(result.hosts.length, f.plan[phase].hosts.length);
        assert.equal(result.binding.length, 64);
        assert.doesNotMatch(JSON.stringify(result), /fixture-subscriber|00000000-0000-4000-8000-000000000042/);
    }
    assert.equal(f.observer.proveRoute, undefined);
    const inverse = fixture();
    await inverse.observer.observePath('prepared', inverse.identity, inverse.pins('prepared'));
    await inverse.observer.observePath('cutover', inverse.identity, inverse.pins('cutover'));
    assert.equal((await inverse.observer.observePath('restored', inverse.identity, inverse.pins('restored'))).phase, 'restored');
});

test('rejects wrong outbound, named census, lost authority, and recycled replies', async () => {
    for (const fault of [
        f => { f.faults.rpc = ({ checks }) => ({ routes: checks.routes.map(row => ({ ...row, outboundTag: 'block' })) }); },
        f => { f.faults.rpc = () => ({ named: [] }); },
        f => { f.faults.rpc = ({ checks }) => ({ orderedRules: checks.orderedRules.slice().reverse() }); },
        f => { f.faults.rpc = ({ checks }) => ({ configuredOutbounds: [...checks.configuredOutbounds, 'obsolete-carrier'] }); },
        f => { f.faults.rpc = () => { f.faults.authority = true; }; },
        f => { f.faults.sample = () => ({ binding: sha('stale phase reply') }); },
        f => { f.faults.sample = () => ({ extra: true }); },
    ]) {
        const f = fixture();
        fault(f);
        await assert.rejects(f.observer.observePath('prepared', f.identity, f.pins('prepared')), /PATH_UNPROVED/);
        await assert.rejects(f.observer.observePath('prepared', f.identity, f.pins('prepared')), /PATH_UNPROVED/);
    }
});

test('rejects generation drift and premature retirement checks', async () => {
    const f = fixture();
    const bad = f.pins('prepared');
    bad[`${P}:main`].sha256 = 'b'.repeat(64);
    await assert.rejects(f.observer.observePath('prepared', f.identity, bad), /PATH_UNPROVED/);
    assert.deepEqual(f.calls, []);
    const g = fixture();
    await assert.rejects(g.observer.observePath('final', g.identity, g.pins('final')), /PATH_UNPROVED/);
    const h = fixture();
    await assert.rejects(h.observer.observePath('prepared', { ...h.identity, planDigest: sha('another plan') }, h.pins('prepared')), /PATH_UNPROVED/);
    assert.deepEqual(h.calls, []);
});

test('route RPC is limited to hosts whose expected view changes or carries route assertions', async () => {
    const { unaffectedHosts } = require('../rebuildOrdinaryScopedPathProof');
    const f = fixture();
    const fixed = unaffectedHosts(f.plan);
    for (const nodeId of fixed) {
        const host = view(f.plan, 'restored', nodeId);
        assert.equal(host.routes.length, 0);
        assert.equal(host.named.length, 0);
        for (const phase of ['prepared', 'cutover', 'final']) {
            const { gaps: _a, ...other } = view(f.plan, phase, nodeId), { gaps: _b, ...base } = host;
            assert.deepEqual(other, base);
        }
    }
    for (const phase of ['prepared', 'cutover', 'final']) {
        const result = await f.observer.observePath(phase, f.identity, f.pins(phase));
        assert.equal(result.hosts.length, f.plan[phase].hosts.length);
    }
    const rpcHosts = new Set(f.calls.filter(([kind]) => kind === 'rpc').map(([, request]) => request.nodeId));
    for (const nodeId of fixed) assert(!rpcHosts.has(nodeId), `static host ${nodeId} received a route RPC`);
    for (const { nodeId } of f.plan.prepared.hosts) if (!fixed.has(nodeId)) assert(rpcHosts.has(nodeId), `changed host ${nodeId} skipped`);
    const reads = f.calls.filter(([kind]) => kind === 'read').map(([, request]) => request.nodeId);
    for (const { nodeId } of f.plan.prepared.hosts) assert(reads.includes(nodeId), `host ${nodeId} lost its bookend reads`);
    console.log('# fixture static hosts', fixed.size, 'of', f.plan.prepared.hosts.length);
});

test('mixed family routes keep the two host reads and only dispatch required RPCs per phase', async () => {
    const { unaffectedHosts } = require('../rebuildOrdinaryScopedPathProof');
    const { plannerInput } = deriveOrdinaryScopedStageImages(stockFixture(EAST, THIRD, {
        first: 'reverse', middle: 'forward', edit({ nodes, links }) {
            links[8].geoRouting.geoip = ['ru'];
            for (const index of [3, 4]) {
                const edge = links[index];
                edge.ipVersion = 6;
                const owner = edge.mode === 'reverse' ? edge.portalNode : edge.bridgeNode;
                nodes.find(n => n._id === owner).ipv6 = `2001:db8:58::${index}`;
            }
        },
    }));
    const f = fixture(plannerInput);
    assert(f.plan.prepared.activeCarrier.some(h => h.mode === 'reverse' && h.listenerAddress === '2001:db8:58::3'));
    assert(f.plan.final.activeCarrier.some(h => h.mode === 'forward' && h.listenerAddress === '2001:db8:58::4'));
    const fixed = unaffectedHosts(f.plan);
    assert(fixed.size > 0 && fixed.size < f.plan.prepared.hosts.length);
    for (const phase of ['prepared', 'cutover', 'final']) {
        f.calls.length = 0;
        await f.observer.observePath(phase, f.identity, f.pins(phase));
        for (const { nodeId } of f.plan[phase].hosts) {
            assert.deepEqual(f.calls.filter(([, req]) => req.nodeId === nodeId).map(([kind]) => kind),
                fixed.has(nodeId) ? ['read', 'read'] : ['read', 'rpc', 'read'], `${phase} ${nodeId}`);
        }
    }
});

test('a host is static only when every phase view is identical', () => {
    const { unaffectedHosts } = require('../rebuildOrdinaryScopedPathProof');
    const host = (nodeId, extra = {}) => ({ nodeId, pins: { main: 'a', bridge: 'b' }, listeners: [], routes: [], named: [],
        orderedRules: [['', 'API']], configuredOutbounds: ['block'], gaps: [], apiPort: 61000, bridgeActive: false, direct: null, ...extra });
    const plan = phase => ({ hosts: [host('x'), host('y', phase === 'cutover' ? { pins: { main: 'c', bridge: 'b' } } : {}),
        host('z', { routes: [{ context: {}, outboundTag: 'out' }] })] });
    const fixed = unaffectedHosts({ restored: plan('restored'), prepared: plan('prepared'), cutover: plan('cutover'), final: plan('final') });
    assert.deepEqual([...fixed], ['x']);
    // A phase-only observation gap (e.g. a carrier now transiting the bridge router) does not create an RPC assertion.
    const gapped = phase => ({ hosts: [host('x', phase === 'cutover' ? { gaps: [{ profile: 'bridge', inboundTag: 't', observation: 'bridge-router-no-api' }] } : {})] });
    assert.deepEqual([...unaffectedHosts({ restored: gapped('restored'), prepared: gapped('prepared'), cutover: gapped('cutover'), final: gapped('final') })], ['x']);
    // Any listener, pin, rule or outbound change keeps the RPC.
    for (const change of [{ listeners: [{ profile: 'main', tag: 't', port: 1, network: 'tcp', present: true }] }, { orderedRules: [['', 'API'], ['r', 'o']] },
        { configuredOutbounds: ['block', 'new'] }, { apiPort: 61001 }, { bridgeActive: true }]) {
        const changed = phase => ({ hosts: [host('x', phase === 'final' ? change : {})] });
        assert.deepEqual([...unaffectedHosts({ restored: changed('restored'), prepared: changed('prepared'), cutover: changed('cutover'), final: changed('final') })], []);
    }
});
