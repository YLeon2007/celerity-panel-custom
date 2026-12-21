const assert = require('node:assert/strict');
const test = require('node:test');

const core = () => import('../public/js/network/src/core/chain-draft.js');
const id = n => n.toString(16).padStart(24, '0');
const [P, R, S, G, H, RES] = [1, 2, 3, 4, 5, 6].map(id);
const batchId = '5b578adf-d853-42d1-bac3-2c717efddbc0';
const fields = { mode: 'reverse', tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'reality' };
const ack = { batchId, linkId: id(10), linkIds: [id(10), id(11)], desiredSaved: true, reserveRelayId: RES };
const payload = { batchId, portalId: P, relayIds: [R], gatewayIds: [G], links: [{}, {}], reserveRelayId: RES };

test('relay order and gateway default determine row order; a portal can fork directly', async () => {
    const { chainPairs, buildChainDraft } = await core();
    assert.deepEqual(chainPairs(P, [S, R], [H, G]), [[P, S], [S, R], [R, H], [R, G]]);
    assert.deepEqual(chainPairs(P, [], [H, G]), [[P, H], [P, G]]);
    const rows = [{ ...fields, tunnelPort: 10086 }, { ...fields, tunnelPort: 10087, domains: 'domain:one.test, geosite:example', geoip: 'us\nprivate' }];
    assert.deepEqual(buildChainDraft({ batchId, portalId: P, relayIds: [], gatewayIds: [H, G], rows }), {
        batchId, portalId: P, relayIds: [], gatewayIds: [H, G], links: [
            { ...fields, portalNodeId: P, bridgeNodeId: H, tunnelPort: 10086 },
            { ...fields, portalNodeId: P, bridgeNodeId: G, tunnelPort: 10087,
                geoRouting: { enabled: true, domains: ['domain:one.test', 'geosite:example'], geoip: ['us', 'private'] } },
        ],
    });
    assert.throws(() => buildChainDraft({ batchId, portalId: P, relayIds: [], gatewayIds: [H, G], rows,
        reserveRelayId: RES }), { key: 'forkReserveUnsupported' });
    assert.throws(() => buildChainDraft({ batchId, portalId: P, relayIds: [], gatewayIds: [H, G],
        rows: [rows[0], { ...fields, tunnelPort: 10087 }] }), { key: 'geoRequired' });
    assert.throws(() => buildChainDraft({ batchId, portalId: P, relayIds: [], gatewayIds: [H, G],
        rows: [rows[0], { ...rows[1], tunnelPort: 10086 }] }), { key: 'samePort' });
    const longRoute = Array.from({ length: 33 }, (_, index) => id(index + 100));
    assert.throws(() => buildChainDraft({ batchId, portalId: P, relayIds: [], gatewayIds: longRoute,
        rows: longRoute.map(() => rows[0]) }), { key: 'tooManyLinks' });
});

test('reserve evaluates both fixed reverse TCP VLESS hops, not a shared setting or family', async () => {
    const { buildChainDraft } = await core();
    const first = { ...fields, tunnelPort: 10086, ipVersion: 6 };
    const last = { ...fields, tunnelPort: 10086, ipVersion: 4 };
    const draft = rows => buildChainDraft({ batchId, portalId: P, relayIds: [R], gatewayIds: [G], rows, reserveRelayId: RES });
    assert.equal(draft([first, last]).reserveRelayId, RES);
    for (const override of [{ mode: 'forward' }, { tunnelTransport: 'grpc' }, { dualStack: true, returnDelaySec: 10 }]) {
        assert.throws(() => draft([{ ...first, ...override }, last]), { key: 'reserveUnsupported' });
        assert.throws(() => draft([first, { ...last, ...override }]), { key: 'reserveUnsupported' });
    }
});

test('simple fork reserve uses the stock request fields and keeps the default and Geo gateway ordered', async () => {
    const { buildChainDraft } = await core();
    const request = { batchId, portalId: P, relayIds: [R], gatewayIds: [G, H], reserveRelayId: RES };
    const rows = [{ ...fields, tunnelPort: 10086 }, { ...fields, tunnelPort: 10086, ipVersion: 6 },
        { ...fields, tunnelPort: 10087, domains: 'geosite:example', geoip: 'de,fr' }];
    assert.deepEqual(buildChainDraft({ ...request, rows }), { ...request, links: [
        { ...fields, portalNodeId: P, bridgeNodeId: R, tunnelPort: 10086 },
        { ...fields, portalNodeId: R, bridgeNodeId: G, tunnelPort: 10086, ipVersion: 6 },
        { ...fields, portalNodeId: R, bridgeNodeId: H, tunnelPort: 10087,
            geoRouting: { enabled: true, domains: ['geosite:example'], geoip: ['de', 'fr'] } },
    ] });
    for (const [row, change] of [[0, { domains: 'geosite:example' }], [1, { geoip: 'de' }],
        [2, { domains: ' , ', geoip: ' ' }], [2, { geoip: 'de, de' }], [2, { tunnelPort: 10086 }]]) {
        const edited = rows.map((item, i) => i === row ? { ...item, ...change } : item);
        assert.throws(() => buildChainDraft({ ...request, rows: edited }),
            { key: Object.hasOwn(change, 'tunnelPort') ? 'samePort' : 'forkReserveUnsupported' });
    }
    for (const change of [{ mode: 'forward' }, { tunnelTransport: 'grpc' }, { tunnelProtocol: 'vmess' }, { dualStack: true }]) {
        for (const row of rows.keys()) {
            const edited = rows.map((item, i) => i === row ? { ...item, ...change } : item);
            assert.throws(() => buildChainDraft({ ...request, rows: edited }), { key: 'forkReserveUnsupported' });
        }
    }
    assert.throws(() => buildChainDraft({ ...request, relayIds: [R, S], rows: [rows[0], ...rows] }),
        { key: 'forkReserveUnsupported' });
    assert.throws(() => buildChainDraft({ ...request, gatewayIds: [G, H, id(7)], rows: [...rows, rows[2]] }),
        { key: 'forkReserveUnsupported' });
    assert.throws(() => buildChainDraft({ ...request, rows, reserveRelayId: R }), { key: 'forkReserveUnsupported' });
});

test('TCP and mKCP UDP may share a numeric port at the same listener', async () => {
    const { buildChainDraft } = await core();
    const forward = { ...fields, mode: 'forward', tunnelPort: 10086 };
    const kcp = { ...fields, tunnelTransport: 'kcp', tunnelSecurity: 'none', tunnelPort: 10086,
        kcpHeader: 'none', kcpMtu: 1350, kcpTti: 20, kcpUplinkCapacity: 100, kcpDownlinkCapacity: 100 };
    const draft = rows => buildChainDraft({ batchId, portalId: P, relayIds: [R], gatewayIds: [G], rows });
    assert.deepEqual(draft([forward, kcp]).links.map(row => row.tunnelPort), [10086, 10086]);
    assert.throws(() => draft([forward, { ...fields, tunnelPort: 10086 }]), { key: 'samePort' });
});

test('REALITY serializes only explicit stock fields and refuses an incomplete key pair', async () => {
    const { buildChainDraft } = await core();
    const row = { ...fields, tunnelPort: 10086 };
    const manual = { realitySni: ' first.example, second.example ', realityFingerprint: ' firefox ', realityDest: ' cover.example:443 ',
        realityPrivateKey: ' fixture-private ', realityPublicKey: ' fixture-public ' };
    const link = overrides => buildChainDraft({ batchId, portalId: P, relayIds: [], gatewayIds: [G],
        rows: [{ ...row, ...overrides }] }).links[0];
    const stock = { ...row, portalNodeId: P, bridgeNodeId: G };
    assert.deepEqual(link(Object.fromEntries(Object.keys(manual).map(key => [key, '  ']))), stock);
    assert.deepEqual(link(manual), { ...stock, realitySni: ['first.example', 'second.example'], realityFingerprint: 'firefox',
        realityDest: 'cover.example:443', realityPrivateKey: 'fixture-private', realityPublicKey: 'fixture-public' });
    assert.deepEqual(link({ ...manual, tunnelSecurity: 'none' }), { ...stock, tunnelSecurity: 'none' });
    for (const key of ['realityPrivateKey', 'realityPublicKey']) assert.throws(() => link({ [key]: manual[key] }), { key: 'realityKeyPair' });
});

async function run({ saved = ack, read = ack, preview = 'applied', deleted = { batchId, deleted: true } } = {}) {
    const { runChainDraft } = await core();
    const calls = [];
    const result = await runChainDraft({
        assertSession() {},
        async saveChainDraft(body) { calls.push(['save', body]); if (saved instanceof Error) throw saved; return saved; },
        async getChainDraft(id) { calls.push(['read', id]); if (read instanceof Error) throw read; return read; },
        async deleteChainDraft(id) { calls.push(['delete', id]); if (deleted instanceof Error) throw deleted; return deleted; },
    }, payload, async id => { calls.push(['preview', id]); return preview; });
    return { calls, result };
}

test('a bound batch applies via its anchor and only then returns the stock reserve intent', async () => {
    assert.deepEqual(await run(), { calls: [['save', payload], ['preview', ack.linkId]], result: { status: 'applied', receipt: ack } });
    const refused = await run({ preview: 'retained' });
    assert.deepEqual(refused.calls, [['save', payload], ['preview', ack.linkId]]);
    assert.equal(refused.result.status, 'retained');
});

test('only explicit cancellation deletes the exact batch; uncertain delete is not repeated', async () => {
    const result = await run({ preview: 'cancelled' });
    assert.deepEqual(result.calls, [['save', payload], ['preview', ack.linkId], ['delete', batchId]]);
    assert.equal(result.result.status, 'cancelled');
    const unknown = await run({ preview: 'cancelled', deleted: new Error('lost') });
    assert.deepEqual(unknown.calls, result.calls);
    assert.equal(unknown.result.status, 'cancelUnknown');
    const appliedUnknown = await run({ preview: 'applyUnknown' });
    assert.deepEqual(appliedUnknown.calls, result.calls.slice(0, 2));
    assert.equal(appliedUnknown.result.status, 'applyUnknown');
});

test('an interrupted save is looked up once without retrying or deleting', async () => {
    const recovered = await run({ saved: new Error('lost'), preview: 'cancelled' });
    assert.deepEqual(recovered.calls, [['save', payload], ['read', batchId], ['preview', ack.linkId]]);
    assert.equal(recovered.result.status, 'retained');
    for (const read of [{ ...ack, batchId: 'other' }, { ...ack, reserveRelayId: null }, { ...ack, linkIds: [ack.linkId, ack.linkId] }]) {
        const uncertain = await run({ saved: new Error('lost'), read });
        assert.deepEqual(uncertain.calls, [['save', payload], ['read', batchId]]);
        assert.equal(uncertain.result.status, 'saveUnknown');
    }
});

test('only known pre-save validation refusals allow a corrected submission', async () => {
    const { RebuildRequestError } = await import('../public/js/network/src/core/api.js');
    for (const [code, reason] of [['REBUILD_CHAIN_DRAFT_EDGE_EXISTS', 'edgeExists'], ['REBUILD_CHAIN_DRAFT_DEFAULT_CONFLICT', 'defaultConflict'],
        ['REBUILD_CHAIN_DRAFT_RESERVE_MULTIPLE_GATEWAYS', 'reserveSingleGateway']]) {
        const error = { code };
        const refused = await run({ saved: new RebuildRequestError(409, { error }) });
        assert.deepEqual(refused.calls, [['save', payload]]);
        assert.deepEqual(refused.result, { status: 'inputRefused', reason });
        const unconfirmed = await run({ saved: new RebuildRequestError(409, { error, desiredSaved: true }), read: null });
        assert.deepEqual(unconfirmed.calls, [['save', payload], ['read', batchId]]);
        assert.deepEqual(unconfirmed.result, { status: 'saveUnknown' });
    }
});

test('the chain client posts, reads and deletes only the bound same-origin UUID', async t => {
    const { createRebuildClient } = await import('../public/js/network/src/core/api.js');
    const token = 'x'.repeat(43);
    const requests = [];
    const before = { window: global.window, fetch: global.fetch };
    t.after(() => Object.assign(global, before));
    global.window = { _networkCsrfToken: token, location: { origin: 'https://panel.invalid' } };
    global.fetch = async (url, options) => {
        requests.push([url, options]);
        const status = options.method === 'POST' ? 201 : 200;
        return { url, status, ok: true, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ack };
    };
    const client = createRebuildClient();
    assert.deepEqual(await client.saveChainDraft(payload), ack);
    await client.getChainDraft(batchId);
    await client.deleteChainDraft(batchId);
    const endpoint = 'https://panel.invalid/api/cascade/rebuild/chain-drafts';
    assert.deepEqual(requests.map(([url, o]) => [url, o.method, o.body, o.headers['x-csrf-token'], o.mode, o.redirect]), [
        [endpoint, 'POST', JSON.stringify(payload), token, 'same-origin', 'error'],
        [`${endpoint}/${batchId}`, 'GET', undefined, undefined, 'same-origin', 'error'],
        [`${endpoint}/${batchId}`, 'DELETE', undefined, token, 'same-origin', 'error'],
    ]);
    assert.throws(() => client.getChainDraft(`${batchId}\n`));
    window._networkCsrfToken = 'y'.repeat(43);
    await assert.rejects(client.deleteChainDraft(batchId));
    assert.equal(requests.length, 3);
});
