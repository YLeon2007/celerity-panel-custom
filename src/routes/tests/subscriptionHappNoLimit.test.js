'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const sub = require('../subscription')._test;

const data = { content: 'vless://x', username: 'u', profileTitle: 'T', traffic: { tx: 0, rx: 0 }, trafficLimit: 0, expireAt: null };
const settings = noLimitIos => ({ subscription: { happProviderId: 'pid', happ: { noLimitIos } }, routing: { enabled: false } });
function send(s, ua, platform) {
    let headers = {};
    const res = { set(h) { headers = { ...headers, ...h }; return this; }, send() { return this; } };
    sub.sendCachedSubscription(res, structuredClone(data), 'uri', ua, s, null, platform);
    return headers;
}
const req = (ua, os = '') => ({ headers: { 'user-agent': ua, 'x-device-os': os } });

test('HAPP on iOS gets no-limit-enabled when the toggle is on', () => {
    const p = sub.detectClientPlatform(req('Happ/4.13.0/ios/2606221809651'));
    assert.equal(p, 'ios');
    assert.equal(send(settings(true), 'Happ/4.13.0/ios/2606221809651', p)['no-limit-enabled'], '1');
});

test('toggle off, other platforms, other clients and no Provider ID send nothing', () => {
    assert.equal(send(settings(false), 'Happ/4.13.0/ios/1', 'ios')['no-limit-enabled'], undefined);
    for (const [ua, os] of [['Happ/4.8.0/Android/1', ''], ['Happ/4.8.17/Windows/1', ''], ['Happ/4.7.2/macOS/1', 'macos']]) {
        const p = sub.detectClientPlatform(req(ua, os));
        assert.notEqual(p, 'ios');
        assert.equal(send(settings(true), ua, p)['no-limit-enabled'], undefined, ua);
    }
    assert.equal(send(settings(true), 'Streisand/1.0 iOS', 'ios')['no-limit-enabled'], undefined);
    const noPid = settings(true); noPid.subscription.happProviderId = '';
    assert.equal(send(noPid, 'Happ/4.13.0/ios/1', 'ios')['no-limit-enabled'], undefined);
});

test('legacy callers without a platform never send the flag', () => {
    let headers = {};
    const res = { set(h) { headers = h; return this; }, send() { return this; } };
    sub.sendCachedSubscription(res, structuredClone(data), 'uri', 'Happ/4.13.0/ios/1', settings(true));
    assert.equal(headers['no-limit-enabled'], undefined);
});
