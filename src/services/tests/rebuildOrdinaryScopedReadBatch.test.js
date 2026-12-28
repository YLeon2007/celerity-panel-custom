'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const assert = require('node:assert/strict');
const test = require('node:test');
const { setImmediate: tick } = require('node:timers/promises');
const { createOrdinaryScopedReadBatch } = require('../rebuildOrdinaryScopedReadBatch');

const fixture = settings => {
    const cards = settings.map(([machine, ip], i) => ({ _id: String(i), machineId: machine?.repeat(32), ip }));
    const transports = new Map(cards.map(({ _id }) => [_id, {}]));
    const ids = [...transports.keys()];
    return { ids, transports, cards };
};

test('bounds reads to three distinct hosts and returns results in roster order', async () => {
    const { ids, transports, cards } = fixture(['1', '2', '3', '4'].map(n => [n, `192.0.2.${n}`]));
    const run = createOrdinaryScopedReadBatch(cards, transports, new Map());
    const gates = ids.map(() => withResolversForTest()), admitted = [];
    const result = run(ids, async id => {
        admitted.push(id);
        await gates[id].promise;
        return `read-${id}`;
    });
    try {
        await tick();
        assert.deepEqual(admitted, ids.slice(0, 3));
        gates[2].resolve();
        gates[1].resolve();
        await tick();
        assert.deepEqual(admitted, ids.slice(0, 3));
        gates[0].resolve();
        await tick();
        assert.deepEqual(admitted, ids);
    } finally { for (const gate of gates) gate.resolve(); }
    assert.deepEqual(await result, ids.map(id => `read-${id}`));
});

test('joins admitted work on refusal, skips the next batch and throws the first error in roster order', async () => {
    const { ids, transports, cards } = fixture(['1', '2', '3', '4'].map(n => [n, `192.0.2.${n}`]));
    const run = createOrdinaryScopedReadBatch(cards, transports, new Map());
    const slow = withResolversForTest(), wrap = new Error('first host'), admitted = [];
    let settled = false;
    const result = run(ids, async id => {
        admitted.push(id);
        if (id === '0') { await slow.promise; throw wrap; }
        if (id === '1') throw new Error('second host');
    });
    const checked = assert.rejects(result, error => error === wrap).finally(() => { settled = true; });
    try {
        await tick();
        assert.deepEqual(admitted, ids.slice(0, 3));
        assert.equal(settled, false);
    } finally { slow.resolve(); }
    await checked;
    assert.deepEqual(admitted, ids.slice(0, 3));
});

test('serializes shared machine, effective endpoint and transport, and falls back without proven identity', async t => {
    for (const kind of ['machine', 'endpoint', 'transport', 'unproven']) await t.test(kind, async () => {
        const { ids, transports, cards } = fixture([
            [kind === 'unproven' ? undefined : '1', '192.0.2.1'], [kind === 'machine' ? '1' : '2', '192.0.2.2'],
        ]);
        const bindings = new Map();
        if (kind === 'endpoint') bindings.set('1', { binding: { host: '::ffff:c000:201', machineId: cards[1].machineId } });
        if (kind === 'transport') transports.set('1', transports.get('0'));
        const run = createOrdinaryScopedReadBatch(cards, transports, bindings);
        let started = 0;
        const release = withResolversForTest();
        const result = run(ids, async () => { started++; await release.promise; });
        try { await tick(); assert.equal(started, 1); }
        finally { release.resolve(); }
        await result;
        assert.equal(started, 2);
    });
});
