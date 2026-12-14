'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createPathController, planPathController } = require('../rebuildPathController');
const machineId = 'a'.repeat(32);
const groupId = 'b'.repeat(24);
const bootId = '12345678-1234-4321-abcd-123456789abc';
const config = { version: 1, apiPort: 9010, groups: [{
    groupId, balancerTag: 'balanced', returnDelaySec: 10, paths: [
        { pathId: 'v6', tag: 'v6-legacy', family: 6, priority: 0, probePort: 30006 },
        { pathId: 'v4', tag: 'legacy', family: 4, priority: 1, probePort: 30004 },
    ],
}] };
const absent = { bootId, generation: null, config: null, running: false, enabled: false };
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
    const restored = await client.rollback(remove);
    assert.deepEqual(restored.config, changed);
    assert.notEqual(restored.generation, update.after.generation);
    assert.deepEqual(frames.map(frame => frame.op), ['inspect', 'change', 'inspect', 'change', 'change', 'change']);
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
