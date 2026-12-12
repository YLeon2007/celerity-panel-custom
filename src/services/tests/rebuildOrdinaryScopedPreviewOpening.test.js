'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const Module = require('node:module');
const { scopeFailureDetail, projectTransitRefusal } = require('../rebuildOrdinaryScopedRefusals');
const { markScopedReceiverRefusal } = require('../rebuildOrdinaryScopedNativeDiagnostics');

const nodeIds = ['1', '2', '3'].map(value => value.repeat(24));
const [first, second, untouched] = nodeIds;
const planDigest = 'f'.repeat(64);
const direct = 'e'.repeat(64);
const profiles = { main: 'a'.repeat(64), bridge: 'b'.repeat(64) };
const generation = ['1', '2', '1700000000000000001'];
const plan = { planDigest };
const before = nodeIds.map(nodeId => ({ nodeId, main: { executable: 'xray', netns: 'private' }, bridge: null, listeners: [] }));
const openingPins = nodeIds.flatMap(nodeId => Object.entries(profiles).map(([profile, sha256]) =>
    ({ nodeId, profile, sha256, generation: generation.join(':') })));
const bootstraps = new Map([[second, { service: 'fixture' }], [first, { service: 'fixture' }]]);

function fixture(t, fault) {
    const events = [], held = [], transports = new Map(), peers = new Map();
    for (const nodeId of nodeIds) {
        const transport = {
            nodeId,
            async verifyMainConnection() { return true; },
            async openOrdinaryScopedReadWindow(options) {
                assert.equal(await options.verifyOwner(), true);
                assert.equal(options.bootstrap.scopedStop.planDigest, planDigest);
                assert.equal(options.bootstrap.scopedStop.nodeId, nodeId);
                events.push(['open', nodeId]);
                if (fault === 'open' && nodeId === second) throw Error('fixture private cause');
                if (fault === 'runtime' && nodeId === second) throw markScopedReceiverRefusal(Error('private'), {
                    ok: false, reason: 'REBUILD_MAIN_RUNTIME_UNPROVED', checkId: 'runtime-proof-route' });
                if (fault === 'manager' && nodeId === second) throw markScopedReceiverRefusal(Error('private'), {
                    ok: false, reason: 'REBUILD_MAIN_AUTHORITY_UNPROVED', checks: ['cc-agent.service:UnitFile'] });
                held.push(nodeId);
                return { async release() {
                    assert.equal(held.pop(), nodeId);
                    events.push(['release', nodeId]);
                    if (fault === 'release' && nodeId === second) throw Error('fixture private cause');
                } };
            },
        };
        transports.set(nodeId, transport);
        peers.set(nodeId, { transport, direct: nodeId === untouched ? direct : null });
    }
    const mocks = {
        './rebuildOrdinaryScopedStageImages': { getOrdinaryScopedStageProof: () => ({ openingPins }) },
        './rebuildOrdinaryScopedNativeAdmission': { prepareOrdinaryScopedNativeAdmission: async () => ({ bootstraps }) },
        './rebuildOrdinaryScopedGeoWitnesses': { prepareOrdinaryScopedGeoWitnesses: async () => ({}) },
        './rebuildOrdinaryScopedPathNative': { createOrdinaryScopedPathNative: ({ touched }) => ({ touched, async readHost() {} }) },
        './rebuildOrdinaryScopedPathProof': {
            planOrdinaryScopedPathObservations: () => plan,
            createOrdinaryScopedPathObserver: ({ touched }) => ({ async observePath(phase) {
                assert.equal(phase, 'restored');
                if (!touched) {
                    assert.deepEqual(held, [first, second]);
                    events.push(['held observer']);
                } else assert.equal(touched.size, 0);
                return { hosts: before };
            } }),
        },
        './rebuildOrdinaryLifecycle': { async observeProfilePins({ nodeId }, bridgeOnly) {
            assert.deepEqual(held, [first, second]);
            const profile = bridgeOnly ? 'bridge' : 'main';
            events.push([profile, nodeId]);
            return [[profiles[profile], fault === 'generation' && nodeId === untouched && bridgeOnly ? ['1', '2', '1700000000000000002'] : generation]];
        } },
    };
    const file = require.resolve('../rebuildOrdinaryScopedNative');
    const load = Module._load;
    const override = t.mock.method(Module, '_load', function (name, parent, isMain) {
        if (parent?.filename === file && Object.hasOwn(mocks, name)) return mocks[name];
        return load.call(this, name, parent, isMain);
    });
    const cached = require.cache[file];
    delete require.cache[file];
    let prepare;
    try { ({ prepareOrdinaryScopedNative: prepare } = require(file)); }
    finally {
        override.mock.restore();
        if (cached) require.cache[file] = cached;
        else delete require.cache[file];
    }
    return { events, held, prepare: () => prepare({ images: { plannerInput: {} }, plan, transports, peers,
        verify: async () => true, timeout: 5000, portalId: first,
        async readDirectAuthority(nodeId, transport) {
            assert.equal(transport, transports.get(nodeId));
            events.push(['direct', nodeId, held.length]);
            return fault === 'direct' && held.length && nodeId === untouched ? null : peers.get(nodeId).direct;
        } }) };
}

test('Preview opens only the scheduled MAIN windows and samples DIRECT and estate on every peer', async t => {
    const f = fixture(t);
    const native = await f.prepare();
    assert.deepEqual(f.events, []);
    await native.verifyPreviewOpening(plan);
    assert.deepEqual(f.held, []);
    assert.deepEqual(f.events, [
        ...nodeIds.map(nodeId => ['direct', nodeId, 0]), ['open', first], ['open', second], ['held observer'],
        ...nodeIds.map(nodeId => ['direct', nodeId, 2]), ...nodeIds.flatMap(nodeId => [['main', nodeId], ['bridge', nodeId]]),
        ...nodeIds.map(nodeId => ['direct', nodeId, 2]), ['release', second], ['release', first],
    ]);
});

for (const [fault, detail, released] of [
    ['runtime', { code: 'SCOPE:ACQUIRE', nodeId: second, reason: 'OPEN', checkId: 'runtime-proof-route' }, [first]],
    ['manager', { code: 'SCOPE:ACQUIRE', nodeId: second, reason: 'OPEN', check: 'cc-agent.service:UnitFile',
        checks: ['cc-agent.service:UnitFile'] }, [first]],
    ['open', { code: 'SCOPE:ACQUIRE', nodeId: second, reason: 'OPEN' }, [first]],
    ['direct', { code: 'SCOPE:DIRECT', nodeId: untouched }, [second, first]],
    ['generation', { code: 'SCOPE:OPENING', nodeId: untouched }, [second, first]],
    ['release', { code: 'SCOPE:OPENING', nodeId: second }, [second, first]],
]) test(`Preview refuses ${fault} and releases every acquired MAIN window`, async t => {
    const f = fixture(t, fault);
    const native = await f.prepare();
    await assert.rejects(native.verifyPreviewOpening(plan), error => {
        assert.deepEqual(scopeFailureDetail(error), detail);
        const code = 'REBUILD_ORDINARY_SCOPED_WINDOW_READINESS';
        assert.deepEqual(projectTransitRefusal({ code, detail: scopeFailureDetail(error) }), { code, detail });
        return true;
    });
    assert.deepEqual(f.held, []);
    assert.deepEqual(f.events.filter(([event]) => event === 'release').map(([, nodeId]) => nodeId), released);
});

test('public scope projection rejects untrusted checks and unrelated phases without invoking getters', () => {
    const code = 'REBUILD_ORDINARY_SCOPED_WINDOW_READINESS';
    const detail = { code: 'SCOPE:ACQUIRE', reason: 'OPEN', nodeId: first };
    let calls = 0;
    const getter = Object.defineProperty([], '0', { get() { calls++; return 'list-jobs'; } });
    for (const extra of [{ check: 'private' }, { checks: ['list-jobs', 'private'] }, { checks: getter },
        { checks: ['list-jobs'], check: 'agent-config' }, { checks: new Array(100000) }]) {
        assert.deepEqual(projectTransitRefusal({ code, detail: { ...detail, ...extra } }), { code, detail });
    }
    assert.equal(calls, 0);
    const other = { ...detail, reason: 'CHANNEL' };
    assert.deepEqual(projectTransitRefusal({ code, detail: { ...other, check: 'agent-config' } }), { code, detail: other });
});
