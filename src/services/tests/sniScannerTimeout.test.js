'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const tls = require('node:tls');
const dns = require('node:dns').promises;
const { probeHost, scanRange } = require('../sniScanner');

const ip = '192.0.2.1';
const domain = 'sni.fixture.invalid';

function fakeSocket(event) {
    const socket = new EventEmitter();
    socket.destroyed = 0;
    socket.destroy = () => { socket.destroyed++; };
    socket.setTimeout = () => socket;
    socket.getProtocol = () => 'TLSv1.3';
    socket.alpnProtocol = 'h2';
    socket.getPeerCertificate = () => ({ subjectaltname: `DNS:${domain}` });
    if (event) queueMicrotask(() => socket.emit(event, new Error('fixture')));
    return socket;
}

async function within(promise) {
    let timer;
    try {
        return await Promise.race([promise, new Promise((_, reject) => {
            timer = setTimeout(() => reject(new Error('fixture operation did not settle')), 500);
        })]);
    } finally {
        clearTimeout(timer);
    }
}

for (const event of ['silent', 'end', 'close', 'abort']) {
    test(`TLS probe settles and destroys the socket on ${event}`, async t => {
        const controller = new AbortController();
        const socket = fakeSocket(['end', 'close'].includes(event) ? event : null);
        t.mock.method(tls, 'connect', () => socket);
        const result = probeHost(ip, 443, event === 'silent' ? 10 : 2000, controller.signal);
        if (event === 'abort') controller.abort();
        assert.equal(await within(result), null);
        assert.equal(socket.destroyed, 1);
    });
}

test('a synchronous TLS error settles as a failed probe', async t => {
    t.mock.method(tls, 'connect', () => { throw new Error('fixture error'); });
    assert.equal(await probeHost(ip, 443, 10), null);
});

for (const cancel of [false, true]) {
    test(`stalled DNS releases the worker on ${cancel ? 'abort' : 'deadline'}`, async t => {
        const controller = new AbortController();
        const calls = [];
        const published = [];
        let resolveLookup;
        t.mock.method(tls, 'connect', ({ host }) => {
            calls.push(host);
            return fakeSocket(host === ip ? 'secureConnect' : 'error');
        });
        const lookup = t.mock.method(dns, 'lookup', () => {
            if (cancel) queueMicrotask(() => controller.abort());
            return new Promise(resolve => { resolveLookup = resolve; });
        });
        const scan = scanRange({ ip, threads: 1, timeout: cancel ? 2 : 0.01, signal: controller.signal,
            onProgress: done => { if (done === 2) controller.abort(); }, onResult: result => published.push(result) });
        try {
            assert.deepEqual(await within(scan), []);
            assert.equal(lookup.mock.callCount(), 1);
            assert.deepEqual(calls, cancel ? [ip] : [ip, '192.0.2.2']);
        } finally {
            controller.abort();
            resolveLookup?.({ address: ip });
        }
        await scan;
        assert.deepEqual(published, []);
    });
}
