'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { appendFileSync, cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { CONTROLLER_RELEASE, createPathController, planPathController } = require('../rebuildPathController');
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

test('a successor panel loads the frozen 1.6.60 pair and rejects a corrupted package asset', t => {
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
    const before = { bootId, generation: '1'.repeat(32), config, running: true, enabled: true, release: '1.6.60' };
    const plan = successor.planPathController(before, config);
    assert.deepEqual(plan, { action: 'update', before, config, release });
    delete require.cache[path];
    appendFileSync(historical, '\n# corrupted fixture\n');
    assert.throws(() => require(path), /Invalid path controller compatibility artifact/);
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
