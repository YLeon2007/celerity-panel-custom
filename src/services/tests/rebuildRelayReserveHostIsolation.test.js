'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { Resolver } = require('node:dns/promises');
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