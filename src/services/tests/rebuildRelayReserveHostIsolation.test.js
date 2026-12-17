'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { Resolver } = require('node:dns/promises');
const { performance } = require('node:perf_hooks');
const { physicalHostConflict } = require('../rebuildRelayReserveHostIsolation');

test('all queries share one two-second deadline and pending DNS work is cancelled', async t => {
    t.mock.timers.enable({ apis:['setTimeout'] });
    const v4 = t.mock.method(Resolver.prototype, 'resolve4', () => new Promise(() => {}));
    const v6 = t.mock.method(Resolver.prototype, 'resolve6', () => new Promise(() => {}));
    const cancel = t.mock.method(Resolver.prototype, 'cancel');
    let completed = false;
    const conflict = physicalHostConflict([{_id:'target', ip:'192.0.2.3'}], [], [
        {_id:'first', ip:'Slow.example.test.'},
        {_id:'second', ipv6:'slow.example.test'},
        {_id:'third', ip:'separate.example.test'},
    ]).then(value => {
        completed = true;
        return value;
    });
    assert.equal(v4.mock.callCount(), 2);
    assert.equal(v6.mock.callCount(), 2);
    t.mock.timers.tick(1999);
    await Promise.resolve();
    assert.equal(completed, false);
    t.mock.timers.tick(1);
    assert.deepEqual(await conflict, {reason:'DNS_TIMEOUT', nodeId:'first', field:'ip'});
    assert.equal(cancel.mock.callCount(), 1);
});

test('DNS answers arriving after the monotonic deadline are refused even if the timer has not run', async t => {
    let now = 0;
    t.mock.method(performance, 'now', () => now);
    t.mock.method(Resolver.prototype, 'resolve4', async () => {
        now = 2001;
        return ['198.51.100.42'];
    });
    t.mock.method(Resolver.prototype, 'resolve6', async () => []);
    assert.deepEqual(await physicalHostConflict([{_id:'target', ip:'192.0.2.3'}], [], [
        {_id:'outside', ip:'late.example.test'},
    ]), {reason:'DNS_TIMEOUT', nodeId:'outside', field:'ip'});
});

test('a numeric IPv4 spelling that the OS may interpret as the target never goes to DNS', async t => {
    const v4 = t.mock.method(Resolver.prototype, 'resolve4', async () => ['198.51.100.42']);
    const v6 = t.mock.method(Resolver.prototype, 'resolve6', async () => []);
    for (const ip of ['0xC0000203', '0300.0.2.03', '192.0.515', '192.0.2.3.']) {
        assert.deepEqual(await physicalHostConflict([{_id:'target', ip:'192.0.2.3'}], [], [
            {_id:'outside', ip},
        ]), {reason:'ADDRESS_COLLISION', nodeId:'outside', field:'ip'});
    }
    assert.equal(v4.mock.callCount() + v6.mock.callCount(), 0);
});