'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createInFlight, localReceiptTtl } = require('../rebuildInFlight');

const id = '11111111-1111-4111-8111-111111111111';
const owner = { actor: 'admin', sessionId: 'same' };
const request = ({ actor, sessionId }) => ({ sessionID: sessionId, session: { authenticated: true, adminUsername: actor } });

test('anonymous admission is synchronous and survives until handler settlement', () => {
    const flights = createInFlight();
    const before = flights.snapshot(owner);
    const flight = flights.begin('delete');
    assert.equal(flights.snapshot(owner).code, 'operation-running');
    assert.equal(flights.snapshot(owner).own, undefined);
    flight.finish();
    flight.finish(true);
    assert.equal(flights.snapshot(owner).code, undefined);
    assert.equal(flights.snapshot(owner).generation - before.generation, 2n);
});

test('unknown cannot be cleared or identified by another session or administrator', () => {
    const flights = createInFlight();
    const flight = flights.begin('apply');
    const outsiders = [{ ...owner, sessionId: 'other' }, { ...owner, actor: 'other' }];
    flight.identify(request(owner), id, 'apply');
    assert.equal(flights.snapshot(owner).own.id, id);
    flight.finish(true);
    for (const other of outsiders) {
        flights.confirmed('apply', id, request(other));
        const result = flights.snapshot(other);
        assert.equal(result.own, undefined);
        assert.equal(result.code, 'operation-unknown');
    }
    flights.confirmed('delete', id, request(owner));
    assert.equal(flights.snapshot(owner).code, 'operation-unknown');
    flights.confirmed('apply', id, request(owner));
    assert.equal(flights.snapshot(owner).code, undefined);
});

test('expiration removes an unconfirmed outcome, not an active handler', () => {
    let now = 5_000;
    const flights = createInFlight(() => now);
    const one = flights.begin('delete');
    now += 2 * localReceiptTtl;
    assert.equal(flights.snapshot(owner).code, 'operation-running');
    one.finish(true);
    now += localReceiptTtl - 1;
    assert.equal(flights.snapshot(owner).code, 'operation-unknown');
    now++;
    assert.equal(flights.snapshot(owner).code, undefined);
});

test('a newly constructed registry after restart makes no local success claim', () => {
    const first = createInFlight();
    first.begin('delete');
    assert.equal(first.snapshot().code, 'operation-running');
    assert.deepEqual(createInFlight().snapshot(), { generation: 0n, code: undefined, own: undefined });
});

test('no receipt kind can keep an advisory unknown beyond fifteen minutes', () => {
    let at = 100;
    const flights = createInFlight(() => at);
    for (const kind of ['delete', 'apply', 'unreachable-confirm', 'l2tp-retire', 'node-delete']) {
        flights.begin(kind).finish(true, 30 * 24 * 60 * 60_000);
    }
    at += localReceiptTtl - 1;
    assert.equal(flights.snapshot().code, 'operation-unknown');
    at++;
    assert.equal(flights.snapshot().code, undefined);
});

test('an observation failure expires without claiming a settlement', () => {
    let at = 100;
    const flights = createInFlight(() => at);
    flights.confirmed('apply', id, { get apiKey() { throw new Error('read failed'); } });
    at += localReceiptTtl - 1;
    assert.equal(flights.snapshot().code, 'inventory-incomplete');
    at++;
    assert.equal(flights.snapshot().code, undefined);
});
