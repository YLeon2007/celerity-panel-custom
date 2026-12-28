'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const path = '/api/cascade';
const origin = 'https://panel.invalid';
const batchId = '11111111-1111-4111-8111-111111111111';
const operationId = '22222222-2222-4222-8222-222222222222';
const linkId = 'a'.repeat(24), portal = 'b'.repeat(24), bridge = 'c'.repeat(24), previewId = 'd'.repeat(128);
const applyPath = `${path}/links/${linkId}/deploy`;
const checkPath = `${path}/rebuild/chain-drafts/${batchId}/checks/${operationId}`;
const key = value => `map.chainBuilder.checks.${value}`;
const base = { batchId, operationId, applied: 'settled', traffic: { main: 'unverified', geo: 'not-applicable' }, subscription: 'unverified' };

async function flow(t, { check = async () => base, progress, apply, approve = true, applyNodes = [portal, bridge] } = {}) {
    const { createActions } = await import('../public/js/network/src/core/actions.js');
    const globals = { window: global.window, fetch: global.fetch, document: global.document };
    const calls = [];
    t.after(() => Object.assign(global, globals));
    global.document = { getElementById: () => null };
    const response = (url, data) => ({ ok: true, status: 200, url,
        headers: new Headers({ 'content-type': 'application/json' }), json: async () => data });
    global.window = { location: { origin }, _networkCsrfToken: 'z'.repeat(43),
        C3RebuildPreview: { confirmReport: async () => approve ? previewId : null, beginApply: () => operationId,
            withPreviewRequest: send => send(), applySucceeded: (reply, id, pid) => reply.operationId === id && reply.previewId === pid,
            applyRefused: () => false, showApplyUnknown: async () => {} },
        ...(progress && { C3RebuildProgress: { track: progress } }),
    };
    global.fetch = async (url, opts) => {
        const { pathname } = new URL(url);
        calls.push([opts.method, pathname]);
        if (pathname === `${path}/rebuild/chain-drafts`) {
            return response(url, { batchId, desiredSaved: true, linkId, linkIds: [linkId], reserveRelayId: null });
        }
        if (pathname === `${path}/rebuild/preview`) {
            const profiles = ['main', 'bridge'].map(profile => ({ profile, change: 'replace', sections: [], protectedChanged: false }));
            return response(url, { allowed: true, previewId, nodes: [portal, bridge].map(nodeId => ({ nodeId, profiles })) });
        }
        if (pathname === applyPath) {
            if (apply) await apply();
            return response(url, { allowed: true, previewId, operationId, executionMode: 'rebuild', status: 'succeeded',
                nodes: applyNodes.map(nodeId => ({ nodeId })) });
        }
        assert.equal(pathname, checkPath);
        assert.equal(opts.method, 'GET');
        assert.equal(opts.body, undefined);
        assert.equal(opts.cache, 'no-store');
        assert.equal(opts.credentials, 'same-origin');
        assert.equal(opts.redirect, 'error');
        assert.ok(opts.signal);
        assert.deepEqual(opts.headers, { Accept: 'application/json' });
        return response(url, await check());
    };
    let refreshes = 0;
    const actions = createActions({ index: { nodes: new Map(), links: new Map() }, refreshAfterWrite: async () => { refreshes++; } });
    const result = await actions.createChainAndDeploy({ batchId, portalId: portal, relayIds: [], gatewayIds: [bridge], links: [{}] });
    assert.equal(refreshes, 1);
    return { calls, result };
}

test('an original success submits one exact read and displays independent outcomes in the wizard detail', async t => {
    const { calls, result } = await flow(t);
    assert.deepEqual(calls, [['POST', `${path}/rebuild/chain-drafts`], ['POST', `${path}/rebuild/preview`], ['POST', applyPath], ['GET', checkPath]]);
    assert.equal(result.status, 'applied');
    assert.equal(result.detail, ['settled', 'mainUnverified', 'geoNotApplicable', 'subscriptionUnverified'].map(key).join(' '));
});

for (const [name, check] of [
    ['unreadable check', async () => { throw Error('synthetic model failure'); }],
    ['wrong operation with a fake positive', async () => ({ ...base, operationId: batchId, subscription: 'verified' })],
    ['unknown positive enum on exact IDs', async () => ({ ...base, subscription: 'verified' })],
    ['session change before readback delivery', async () => { window._networkCsrfToken = 'y'.repeat(43); return base; }],
]) test(`${name} stays unverified without replay or loss of the stock Apply result`, async t => {
    const { calls, result } = await flow(t, { check });
    assert.equal(calls.filter(([method]) => method === 'GET').length, 1);
    assert.equal(calls.filter(([, pathname]) => pathname === applyPath).length, 1);
    assert.equal(result.status, 'applied');
    assert.equal(result.detail, ['settlementUnverified', 'mainUnverified', 'geoUnverified', 'subscriptionUnverified'].map(key).join(' '));
});

test('journal-only recovery does not grant a new read; the stock result remains independent', async t => {
    const { calls, result } = await flow(t, { progress: async (_id, _kind, send) => {
        try { await send(); } catch { /* The stock tracker confirmed independently. */ }
        return { recovered: true };
    }, apply: async () => { throw Error('lost Apply response'); } });
    assert.deepEqual(calls.filter(([method]) => method === 'GET'), []);
    assert.equal(result.status, 'applied');
    assert.equal(result.detail, ['settlementUnverified', 'mainUnverified', 'geoUnverified', 'subscriptionUnverified'].map(key).join(' '));
});

test('a partial, duplicate or foreign success roster cannot bind an exact chain check', async t => {
    for (const [name, applyNodes] of [['partial', [portal]], ['duplicate', [portal, portal]], ['foreign', [portal, linkId]]]) {
        await t.test(name, async st => {
            const { calls, result } = await flow(st, { applyNodes });
            assert.deepEqual(calls.filter(([method]) => method === 'GET'), []);
            assert.equal(result.status, 'applied');
            assert.equal(result.detail, ['settlementUnverified', 'mainUnverified', 'geoUnverified', 'subscriptionUnverified'].map(key).join(' '));
        });
    }
});

test('unacknowledged Apply and declined Preview do not launch a check or repeat a write', async t => {
    for (const [name, options, expected] of [
        ['unknown', { apply: async () => { throw Error('lost Apply response'); } }, 'applyUnknown'],
        ['retained', { approve: false }, 'retained'],
    ]) await t.test(name, async st => {
        const { calls, result } = await flow(st, options);
        assert.equal(calls.filter(([method]) => method === 'GET').length, 0);
        assert.equal(calls.filter(([, pathname]) => pathname === applyPath).length, expected === 'applyUnknown' ? 1 : 0);
        assert.equal(result.status, expected);
    });
});
