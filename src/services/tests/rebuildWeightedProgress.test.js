'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createProgress, projectWork } = require('../rebuildOperationProgress');

function fixture() {
    const writes = [];
    let time = 1000;
    const observer = createProgress(async row => { writes.push(row); }, () => new Date(time++));
    const tick = async () => { await new Promise(setImmediate); return writes.at(-1); };
    return { observer, tick };
}

test('a real plan has weighted completed steps and a separate global ordinal', async () => {
    const { observer, tick } = fixture();
    observer.advance('profiles', 'Relay 1', 1, 2);
    const open = await tick();
    assert.equal(projectWork(open).percent, null);
    assert.equal(open.current.step, 'profiles');
    assert.ok(open.current.startedAt instanceof Date);
    observer.plan(['profiles', 'traffic', 'finish']);
    const planned = await tick();
    assert.equal(projectWork(planned).stepNumber, 2);
    assert.equal(projectWork(planned).stepCount, 4);
    assert.equal(planned.current.count, 2);
    observer.advance('traffic', 'Relay 2');
    const traffic = projectWork(await tick());
    assert.equal(traffic.stepNumber, 3);
    assert.ok(traffic.percent > 50 && traffic.percent < 100);
    assert.equal(projectWork(await tick()).percent, traffic.percent);
    await observer.finish('succeeded');
    assert.equal(projectWork(await tick()).percent, 100);
});

test('rollback, unknown and untapped success never manufacture a complete plan', async () => {
    const { observer, tick } = fixture();
    observer.plan(['snapshot', 'profiles', 'finish']);
    observer.advance('profiles');
    const before = projectWork(await tick()).percent;
    observer.inverse('Relay 1', 1, 1);
    await observer.finish('rolled-back');
    const rolled = await tick();
    assert.equal(rolled.status, 'failed');
    assert.equal(projectWork(rolled).percent, before);
    const untapped = fixture();
    await untapped.observer.finish('succeeded');
    assert.equal(projectWork(await untapped.tick()).percent, null);
});

test('mismatch in the observed stage roster makes the display indeterminate', async () => {
    const { observer, tick } = fixture();
    observer.plan(['snapshot', 'profiles', 'finish']);
    observer.advance('traffic');
    const state = await tick();
    assert.equal(state.current.step, 'traffic');
    assert.equal(projectWork(state).percent, null);
    await observer.finish('unknown');
    assert.equal(projectWork(await tick()).percent, null);
});
