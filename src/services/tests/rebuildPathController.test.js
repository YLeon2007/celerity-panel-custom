'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { appendFileSync, cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { inflateSync } = require('node:zlib');
const { CONTROLLER_RELEASE, createPathController, planPathController } = require('../rebuildPathController');
const { pathControllerReady, prepareRelayReserveControllers } = require('../rebuildPathCutover');
const panelRelease = require('../../../package.json').version;
const machineId = 'a'.repeat(32);
const groupId = 'b'.repeat(24);
const bootId = '12345678-1234-4321-abcd-123456789abc';
const config = { version: 1, apiPort: 9010, groups: [{
    groupId, balancerTag: 'balanced', returnDelaySec: 10, paths: [
        { pathId: 'v6', tag: 'v6-legacy', family: 6, priority: 0, probePort: 30006 },
        { pathId: 'v4', tag: 'legacy', family: 4, priority: 1, probePort: 30004 },
    ],
}] };
const absent = { bootId, generation: null, config: null, running: false, enabled: false, release: null };
const ok = value => ({ code: 0, stdout: JSON.stringify(value) + '\n', stderr: '' });
const relayConfig = (family = 4) => ({ version: 1, apiPort: config.apiPort, groups: [{
    groupId, balancerTag: 'relay-balancer', returnDelaySec: 10, paths: [
        { pathId: 'primary', tag: 'relay-primary', family, priority: 0, probePort: 31000 },
        { pathId: 'reserve', tag: 'relay-reserve', family, priority: 1, probePort: 31001 },
    ],
}] });
const groupedConfig = (family = 4) => {
    const desired = relayConfig(family);
    desired.groups[0].probeHosts = ['geo.fixture.invalid', 'default.fixture.invalid'];
    desired.groups[0].paths = desired.groups[0].paths.map(({ probePort, ...path }) => ({
        ...path, probePorts: [probePort + 2, probePort],
    }));
    return desired;
};

test('Preview preserves legacy bytes and accepts only consistent, independent relay probe pairs', () => {
    assert.equal(JSON.stringify(planPathController(absent, config).config), JSON.stringify(config));
    for (const family of [4, 6]) {
        const desired = groupedConfig(family);
        const unordered = structuredClone(desired);
        unordered.groups[0].paths.reverse();
        unordered.groups.push({ ...config.groups[0], groupId: 'e'.repeat(24) });
        const plan = planPathController(absent, unordered);
        assert.deepEqual(plan.config.groups, [...desired.groups, unordered.groups[1]]);
    }
    for (const edit of [
        ([primary]) => { primary.probePort = 31005; },
        ([primary]) => { delete primary.probePorts; primary.probePort = 31005; },
        ([primary]) => { delete primary.probePorts; },
        ([primary]) => { primary.probePorts = primary.probePorts.slice(0, 1); },
        ([primary]) => { primary.probePorts = [31000, 31002, 31005]; },
        ([primary]) => { primary.probePorts = [31000, 31000]; },
        ([primary]) => { primary.probePorts = [31000, config.apiPort]; },
        ([primary, reserve]) => { reserve.probePorts[0] = primary.probePorts[0]; },
        ([primary]) => { primary.probePorts[0] = 0; },
        ([primary]) => { primary.probePorts[0] = '31002'; },
        ([primary]) => { delete primary.probePorts[0]; },
        ([primary, reserve]) => { primary.pathId = 'v4'; reserve.pathId = 'v6'; reserve.family = 6; },
    ]) {
        const desired = groupedConfig();
        edit(desired.groups[0].paths);
        assert.throws(() => planPathController(absent, desired), { code: 'REBUILD_PATH_GROUP_INVALID' });
    }
    for (const hosts of [undefined, null, 'geo.fixture.invalid', ['geo.fixture.invalid'],
        ['geo.fixture.invalid', 'default.fixture.invalid', 'other.fixture.invalid'],
        ['geo.fixture.invalid', 'geo.fixture.invalid'], ['https://geo.fixture.invalid', 'default.fixture.invalid'],
        ['geo.fixture.invalid:443', 'default.fixture.invalid'], ['127.0.0.1', 'default.fixture.invalid'],
        ['geo.fixture.invalid\r\n', 'default.fixture.invalid'], ['Geo.fixture.invalid', 'default.fixture.invalid'],
        ['-geo.fixture.invalid', 'default.fixture.invalid'], ['geo.fixture.invalid.', 'default.fixture.invalid'],
        [, 'default.fixture.invalid']]) {
        const desired = groupedConfig();
        if (hosts === undefined) delete desired.groups[0].probeHosts;
        else desired.groups[0].probeHosts = hosts;
        assert.throws(() => planPathController(absent, desired), { code: 'REBUILD_PATH_GROUP_INVALID' });
    }
    const old = relayConfig();
    old.groups[0].probeHosts = groupedConfig().groups[0].probeHosts;
    assert.throws(() => planPathController(absent, old), { code: 'REBUILD_PATH_GROUP_INVALID' });
    for (const release of ['legacy', '1.6.67', '1.6.70', '1.6.71', '1.6.72', '1.6.73', '1.6.74', '1.6.75', '1.6.76']) {
        const before = { ...absent, generation: '1'.repeat(32), config: groupedConfig(),
            running: true, enabled: true, release };
        assert.throws(() => planPathController(before, null), { code: 'REBUILD_PATH_GROUP_INVALID' });
    }
    const duplicate = groupedConfig();
    const sibling = structuredClone(config.groups[0]);
    sibling.groupId = 'e'.repeat(24);
    sibling.paths[0].probePort = duplicate.groups[0].paths[0].probePorts[0];
    duplicate.groups.push(sibling);
    assert.throws(() => planPathController(absent, duplicate), { code: 'REBUILD_PATH_GROUP_INVALID' });
});

test('inspect, install, keep, update, remove and inverse use exact fenced generations', async () => {
    let state = absent;
    const frames = [];
    const client = createPathController({ machineId, verify: async () => true, async execPinned(command, options, handoff) {
        assert.match(command, /^exec \/usr\/bin\/timeout /);
        assert.ok(Buffer.byteLength(command) < 65536);
        assert.ok(!command.includes(machineId));
        const frame = JSON.parse(options.stdin);
        assert.equal(frame.machineId, machineId);
        frames.push(frame);
        if (frame.op === 'inspect') return ok(state);
        assert.ok(await handoff());
        assert.deepEqual(frame.expected, state);
        state = { bootId, ...frame.target };
        return ok(state);
    } });
    const before = await client.inspect();
    const plan = planPathController(before, config);
    assert.equal(plan.action, 'install');
    const receipt = await client.apply(plan);
    assert.equal(receipt.after.release, panelRelease);
    assert.equal(planPathController(receipt.after, config).action, 'keep');
    assert.equal(await client.apply(planPathController(receipt.after, config)), null);
    const changed = structuredClone(config);
    changed.groups[0].returnDelaySec = 20;
    const update = await client.apply(planPathController(receipt.after, changed));
    assert.equal(update.action, 'update');
    assert.deepEqual(update.after.config, changed);
    const remove = await client.apply(planPathController(update.after, null));
    assert.equal(remove.action, 'remove');
    assert.equal(remove.after.config, null);
    assert.equal(remove.after.release, null);
    const restored = await client.rollback(remove);
    assert.deepEqual(restored.config, changed);
    assert.notEqual(restored.generation, update.after.generation);
    assert.deepEqual(frames.map(frame => frame.op), ['inspect', 'change', 'inspect', 'change', 'change', 'change']);
});

test('Preview upgrades a healthy legacy controller with unchanged config and rollback selects the legacy release', async () => {
    assert.equal(CONTROLLER_RELEASE, panelRelease);
    const legacy = { bootId, generation: '1'.repeat(32), config, running: true, enabled: true, release: 'legacy' };
    let state = legacy;
    const frames = [];
    const client = createPathController({ machineId, verify: async () => true, async execPinned(_command, { stdin }, handoff) {
        const frame = JSON.parse(stdin);
        frames.push(frame);
        if (frame.op === 'preflight') return ok(state);
        assert.equal(await handoff(), true);
        assert.deepEqual(frame.expected, state);
        state = { bootId, ...frame.target };
        return ok(state);
    } });
    const plan = planPathController(await client.preflight(), config);
    assert.equal(plan.action, 'update');
    assert.equal(plan.release, panelRelease);
    await assert.rejects(client.apply({ ...plan, release: 'legacy' }), { code: 'REBUILD_PATH_GROUP_INVALID' });
    assert.deepEqual(frames.map(frame => frame.op), ['preflight']);
    const receipt = await client.apply(plan);
    assert.equal(receipt.after.release, panelRelease);
    assert.deepEqual(receipt.after.config, legacy.config);
    assert.equal(planPathController(receipt.after, config).action, 'keep');
    const restored = await client.rollback(receipt);
    assert.equal(restored.release, 'legacy');
    assert.notEqual(restored.generation, legacy.generation);
    assert.deepEqual({ ...restored, generation: legacy.generation }, legacy);
    assert.deepEqual(frames.map(frame => frame.op), ['preflight', 'change', 'change']);
});

test('a stock 1.6.96 grouped controller previews an unchanged-config upgrade and supports inverse', async () => {
    const config = groupedConfig();
    const before = { bootId, generation: '1'.repeat(32), config, running: true, enabled: true, release: '1.6.96' };
    const plan = planPathController(before, config);
    assert.deepEqual(plan, { action: 'update', before, config, release: panelRelease });

    let state = before;
    const client = createPathController({ machineId, verify: async () => true, async execPinned(_command, { stdin }, handoff) {
        const frame = JSON.parse(stdin);
        if (frame.op === 'preflight') return ok(state);
        assert.equal(await handoff(), true);
        assert.deepEqual(frame.expected, state);
        state = { bootId, ...frame.target };
        return ok(state);
    } });
    assert.deepEqual(await client.preflight(), before);
    const applied = await client.apply(plan);
    assert.equal(applied.after.release, panelRelease);
    assert.equal(planPathController(applied.after, config).action, 'keep');
    const restored = await client.rollback(applied);
    assert.notEqual(restored.generation, before.generation);
    assert.deepEqual({ ...restored, generation: before.generation }, before);
});

test('versionless synthetic plans remain compatible and real replies require an explicit release', async () => {
    const { release, ...oldAbsent } = absent;
    const oldInstalled = { ...oldAbsent, generation: '1'.repeat(32), config, running: true, enabled: true };
    assert.deepEqual(planPathController(oldAbsent, config), { action: 'install', before: oldAbsent, config });
    assert.deepEqual(planPathController(oldInstalled, config), { action: 'keep', before: oldInstalled, config });
    let state = oldInstalled;
    const client = createPathController({ machineId, verify: async () => true, async execPinned() { return ok(state); } });
    for (const snapshot of [oldInstalled, { ...oldInstalled, release: null }, { ...oldInstalled, release: '99.0.0' },
        { ...absent, release: panelRelease }]) {
        state = snapshot;
        await assert.rejects(client.inspect(), { code: 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' });
    }
});

for (const installedRelease of ['1.6.67', '1.6.68', '1.6.69', '1.6.70', '1.6.71', '1.6.72', '1.6.73', '1.6.74', '1.6.75', '1.6.76']) test(`a controller installed by ${installedRelease} retains dual and reserve compatibility on upgrade`, async () => {
    for (const installedConfig of [config, relayConfig()]) {
        const before = { bootId, generation: '1'.repeat(32), config: installedConfig,
            running: true, enabled: true, release: installedRelease };
        const client = createPathController({ machineId, verify: async () => true, async execPinned(command) {
            assert.ok(Buffer.byteLength(command) < 65536);
            return ok(before);
        } });
        assert.deepEqual(await client.inspect(), before);
        assert.deepEqual(planPathController(before, installedConfig), {
            action: 'update', before, config: installedConfig, release: panelRelease,
        });
    }
});

test('a successor panel retains legacy and grouped config capabilities and rejects a corrupted package asset', t => {
    const root = mkdtempSync(join(tmpdir(), 'c3-path-controller-'));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const services = join(root, 'src', 'services');
    mkdirSync(services, { recursive: true });
    for (const name of ['rebuildPathController.js', 'rebuildPathControllerRuntime.py', 'rebuildPathControllerHost.py',
        'c3-path-controller.service', 'rebuildPathControllerCompat']) {
        cpSync(join(__dirname, '..', name), join(services, name), { recursive: true });
    }
    const release = '9.0.0-test.1+fixture';
    writeFileSync(join(root, 'package.json'), JSON.stringify({ version: release }));
    appendFileSync(join(services, 'rebuildPathControllerRuntime.py'), '\n# successor fixture\n');
    const path = join(services, 'rebuildPathController.js');
    const historical = join(services, 'rebuildPathControllerCompat', 'legacy', 'controller.py');
    const successor = require(path);
    assert.equal(successor.CONTROLLER_RELEASE, release);
    for (const predecessor of ['1.6.60', '1.6.63']) {
        const before = { bootId, generation: '1'.repeat(32), config, running: true, enabled: true, release: predecessor };
        assert.deepEqual(successor.planPathController(before, config), { action: 'update', before, config, release });
        assert.throws(() => successor.planPathController({ ...before, config: relayConfig() }, config),
            { code: 'REBUILD_PATH_GROUP_INVALID' });
    }
    const grouped = groupedConfig();
    const before = { bootId, generation: '1'.repeat(32), config: grouped, running: true, enabled: true, release: '1.6.77' };
    assert.deepEqual(successor.planPathController(before, grouped), { action: 'update', before, config: grouped, release });
    delete require.cache[path];
    appendFileSync(historical, '\n# corrupted fixture\n');
    assert.throws(() => require(path), /Invalid path controller compatibility artifact/);
});

test('reserve readiness requires the selected healthy path ID in the attested family', () => {
    for (const family of [4, 6]) {
        const [group] = relayConfig(family).groups;
        const observedAt = '2026-12-14T00:00:01.000Z';
        const status = { controller: 'running', activeFamily: family, activePathId: 'reserve', observedAt,
            paths: [{ pathId: 'primary', family, ok: true }, { pathId: 'reserve', family, ok: false }] };
        const now = Date.parse(observedAt);
        assert.equal(pathControllerReady(group, status, now), false);
        assert.equal(pathControllerReady(group, { ...status, activePathId: 'primary' }, now), true);
        assert.equal(pathControllerReady(group, { ...status, activePathId: 'primary', paths: status.paths.slice().reverse() }, now), false);
        assert.equal(pathControllerReady(group, { ...status, activePathId: 'primary' }, now + 10001), false);
        const { activePathId, ...legacy } = status;
        assert.equal(pathControllerReady(group, legacy, now), false);
    }
});

test('reserve controller workflow checks physical egress tags and uses stock CAS receipts for removal and rollback', async () => {
    const nodeId = 'a'.repeat(24), reserveIngressLinkId = 'c'.repeat(24);
    const scope = { kind: 'relay-reserve', role: 'portal', direction: 'remove', anchorLinkId: groupId, reserveIngressLinkId,
        primaryExitLinkId: 'd'.repeat(24), reserveExitLinkId: 'e'.repeat(24) };
    const selected = relayConfig(6);
    const [group] = selected.groups;
    group.balancerTag = `rebuild-path-group-${groupId}`;
    group.paths.forEach((path, index) => { path.tag = `rebuild-rp-egress-${[groupId, reserveIngressLinkId][index].slice(-8)}`; });
    let state = { ...absent, generation: '1'.repeat(32), config: selected, release: panelRelease, running: true, enabled: true };
    const frames = [];
    const client = createPathController({ machineId, verify: async () => true, async execPinned(_command, { stdin }, handoff) {
        const frame = JSON.parse(stdin);
        frames.push(frame.op);
        if (frame.op === 'change') {
            assert.deepEqual(frame.expected, state);
            assert.equal(await handoff(), true);
            state = { ...frame.target, bootId };
        } else if (frame.op === 'status') {
            assert.equal(frame.groupId, groupId);
            assert.deepEqual(state.config, selected);
            const observedAt = new Date().toISOString();
            return ok({ groupId, status: { controller: 'running', activeFamily: 6, activePathId: 'reserve', observedAt,
                lastSwitchAt: observedAt, paths: [{ pathId: 'primary', family: 6, ok: false },
                    { pathId: 'reserve', family: 6, ok: true }] } });
        }
        return ok(state);
    } });
    const input = { nodeId, scope, prior: new Map([[nodeId, selected]]), desired: new Map(),
        transports: new Map([[nodeId, { pathController: () => client }]]), verify: async () => true };
    const wrong = structuredClone(selected);
    wrong.groups[0].paths[1].tag = group.paths[0].tag;
    await assert.rejects(prepareRelayReserveControllers({ ...input, prior: new Map([[nodeId, wrong]]) }),
        { code: 'REBUILD_PATH_GROUP_INVALID' });
    assert.deepEqual(frames, []);
    const controls = await prepareRelayReserveControllers(input);
    await controls.readyPrior();
    await controls.apply();
    assert.equal(state.config, null);
    assert.equal(controls.changed, true);
    await controls.ready();
    await controls.rollback();
    assert.deepEqual(state.config, selected);
    await controls.readyPrior();
    assert.equal(frames.filter(frame => frame === 'change').length, 2);
    assert.equal(frames.filter(frame => frame === 'status').length, 2);
});

test('allowlisted remote refusals differ from ambiguous effects and a late lock loss', async () => {
    const plan = planPathController(absent, config);
    let locked = true;
    let replies = 0;
    const client = createPathController({ machineId, verify: async () => locked, async execPinned(_command, _options, handoff) {
        await handoff();
        if (replies++ === 0) return { code: 70, stdout: 'REFUSED:stale\n', stderr: '' };
        return { code: 70, stdout: 'REFUSED:unrecognized\n', stderr: '' };
    } });
    await assert.rejects(client.apply(plan), { code: 'REBUILD_PATH_CONTROLLER_FAILED', detail: 'stale' });
    await assert.rejects(client.apply(plan), { code: 'REBUILD_PATH_CONTROLLER_FAILED', remoteOutcomeUncertain: true });
    await assert.rejects(client.apply(plan), { remoteOutcomeUncertain: true });
    assert.equal(replies, 2);
    const late = createPathController({ machineId, verify: async () => locked, async execPinned(_command, _options, handoff) {
        locked = false;
        await handoff();
    } });
    await assert.rejects(late.apply(plan), { code: 'REBUILD_LOCK_LOST' });
});

test('status reply exposes only checked public fields and rejects extra or malformed output', async () => {
    const status = { activeFamily: 4, lastSwitchAt: '2026-12-14T00:00:00.000Z', observedAt: '2026-12-14T00:00:01.000Z',
        paths: [{ family: 6, ok: false }, { family: 4, ok: true }], controller: 'running' };
    let calls = 0;
    const client = createPathController({ machineId, verify: async () => true, async execPinned(_command, { stdin }) {
        assert.deepEqual(JSON.parse(stdin), { op: 'status', machineId, groupId });
        if (calls++ === 0) return ok({ groupId, status });
        if (calls === 2) return ok({ groupId: 'e'.repeat(24), status });
        return ok({ groupId, status: { ...status, paths: [{family: 6, ok: true}, {family: 6, ok: true}] } });
    } });
    assert.deepEqual(await client.status(groupId), status);
    await assert.rejects(client.status(groupId), { code: 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' });
    await assert.rejects(client.status(groupId), { code: 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' });
    await assert.rejects(client.status(groupId + '\n'), { code: 'REBUILD_PATH_GROUP_INVALID' });
});

test('Preview canonicalizes relay paths alongside a dual-stack group', () => {
    for (const family of [4, 6]) {
        const desired = relayConfig(family);
        desired.groups.unshift({ ...config.groups[0], groupId: 'e'.repeat(24) });
        desired.groups[1].paths.reverse();
        const plan = planPathController(absent, desired);
        assert.equal(plan.action, 'install');
        assert.deepEqual(plan.config.groups, [relayConfig(family).groups[0], desired.groups[0]]);
    }
});

test('Preview refuses malformed reserve manifests and historical runtime claims', () => {
    for (const change of [
        paths => { paths[1].pathId = 'v4'; },
        paths => { paths[0].pathId = 'v6'; paths[1].pathId = 'v4'; },
        paths => { paths[1].pathId = 'primary'; },
        paths => { paths[1].priority = 2; },
        paths => { paths[1].priority = 0; paths[0].priority = 1; },
        paths => { paths[1].family = 6; },
        paths => { paths[1].probePort = paths[0].probePort; },
        paths => { paths[1].tag = paths[0].tag; },
        paths => { paths.push({ pathId: 'extra', tag: 'extra', family: 4, priority: 2, probePort: 31002 }); },
    ]) {
        const desired = relayConfig();
        change(desired.groups[0].paths);
        assert.throws(() => planPathController(absent, desired), { code: 'REBUILD_PATH_GROUP_INVALID' }, change.toString());
    }
    for (const release of ['legacy', '1.6.60']) {
        const bad = { ...absent, generation: '1'.repeat(32), config: relayConfig(), running: true, enabled: true, release };
        assert.throws(() => planPathController(bad, config), { code: 'REBUILD_PATH_GROUP_INVALID' });
    }
});

test('status distinguishes primary and reserve in either family', async () => {
    let status;
    const client = createPathController({ machineId, verify: async () => true, async execPinned(_command, { stdin }) {
        assert.deepEqual(JSON.parse(stdin), { op: 'status', machineId, groupId });
        return ok({ groupId, status });
    } });
    for (const family of [4, 6]) {
        const sampled = { activeFamily: family, activePathId: 'reserve', lastSwitchAt: '2026-12-14T00:00:00.000Z',
            observedAt: '2026-12-14T00:00:01.000Z', controller: 'running',
            paths: [{ pathId: 'primary', family, ok: true }, { pathId: 'reserve', family, ok: false }] };
        for (status of [sampled, { ...sampled, activePathId: 'primary' },
            { ...sampled, activePathId: null, activeFamily: null }]) {
            assert.deepEqual(await client.status(groupId), status);
        }
        for (const controller of ['running', 'stopped', 'unknown']) {
            status = { ...sampled, controller, activePathId: null, activeFamily: null, lastSwitchAt: null,
                observedAt: null, paths: sampled.paths.map(path => ({ ...path, ok: null })) };
            assert.deepEqual(await client.status(groupId), status);
        }
        for (status of [
            { ...sampled, activeFamily: family === 4 ? 6 : 4 }, { ...sampled, activePathId: 'other' },
            { ...sampled, activePathId: null }, { ...sampled, activeFamily: null },
            { ...sampled, observedAt: null }, { ...sampled, controller: 'stopped' },
            { ...sampled, paths: [...sampled.paths].reverse() },
            { ...sampled, paths: [sampled.paths[0], sampled.paths[0]] },
            { ...sampled, paths: [sampled.paths[0], { family, ok: true }] },
            { ...sampled, paths: [sampled.paths[0], { ...sampled.paths[1], tag: 'private' }] },
            { ...sampled, paths: [sampled.paths[0], { ...sampled.paths[1], ok: 1 }] },
        ]) {
            await assert.rejects(client.status(groupId), { code: 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' });
        }
    }
});

test('the packaged receiver resolves the exact artifacts installed by supported stable releases', async t => {
    // SHA-256 of the runtime and unit blobs from each predecessor release tree.
    // Keep this roster independent of releases.json so missing aliases fail.
    const oldUnit = '33cbfd9d2abd9962bca9c9a9c0df84738439594dcac416a74cfd65003c6ba048';
    const newUnit = '25db10d1d213c2b599d17c7d80da75a8a2689bd337943d880543279a59440678';
    const pairs = [
        [60, 63, '37647cc744a45bf8f9242609462c44e28480eaa4cc1812bc32c03c25df937f8f', oldUnit],
        [64, 65, '603f8c3be52489860231ee2935fbedd0477e489dd8bfcd1e6b73fc686acb1248', newUnit],
        [66, 76, '074fc10c15053562fcda338bb43bf88a030d96bc6b17a2fef5e94b4416ef07c7', newUnit],
        [77, 86, 'c27fa23866aa4add1a666389c66088c04ffe3d742723bd7157f3efa6ded42222', newUnit],
    ];
    const expected = Object.fromEntries(pairs.flatMap(([first, last, runtime, unit]) =>
        Array.from({ length: last - first + 1 }, (_, i) => [`1.6.${first + i}`, [runtime, unit]])));
    for (const release of ['1.6.96', '1.6.97', '1.6.98']) {
        expected[release] = ['c27fa23866aa4add1a666389c66088c04ffe3d742723bd7157f3efa6ded42222', newUnit];
    }
    const refused = ['1.6.61.1', '1.6.96+unknown', '99.0.0'];
    let command;
    const client = createPathController({ machineId, verify: async () => true, async execPinned(receiver) {
        command = receiver;
        return ok(absent);
    } });
    await client.inspect();
    const payload = command.match(/[A-Za-z0-9+/]{100,}={0,2}/)?.[0];
    assert.ok(payload, 'SSH receiver payload');
    const program = inflateSync(Buffer.from(payload, 'base64')).toString('utf8');
    const entry = 'raise SystemExit(host_main())';
    assert.ok(program.endsWith(entry));
    // Invoke the real Python artifact lookup, without dispatching a host operation.
    const script = program.slice(0, -entry.length) + `
import json
result = {}
for release in sys.argv[1:]:
    try:
        result[release] = [sha256(blob).hexdigest() for blob in artifacts_for(release)]
    except Refused as error:
        result[release] = str(error)
print(json.dumps(result))
`;
    const child = spawnSync('/usr/bin/python3', ['-I', '-B', '-S', '-', ...Object.keys(expected), ...refused], {
        input: script, encoding: 'utf8', timeout: 5000,
    });
    assert.equal(child.status, 0, child.stderr);
    const actual = JSON.parse(child.stdout);
    for (const [release, pair] of Object.entries(expected)) {
        await t.test(`v${release}`, () => assert.deepEqual(actual[release], pair));
    }
    for (const release of refused) assert.equal(actual[release], 'foreign');
});

test('the exact SSH receiver loads the packaged Python and refuses an empty frame', async () => {
    const client = createPathController({ machineId, verify: async () => true, async execPinned(command) {
        const child = spawnSync('/bin/sh', ['-c', command], { input: '', encoding: 'utf8' });
        assert.equal(child.status, 70);
        assert.equal(child.stderr, '');
        assert.match(child.stdout, /^REFUSED:(prerequisite|invalid)\n$/);
        return { code: child.status, stdout: child.stdout, stderr: child.stderr };
    } });
    await assert.rejects(client.inspect(), { code: 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' });
});
