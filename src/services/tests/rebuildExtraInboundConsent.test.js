'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runRebuild } = require('../rebuildCoordinator');
const { managedInboundSha256 } = require('../rebuildClientChanges');
const { generateX25519KeysLocal } = require('../cryptoService');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const [P, B, L] = ['1', '2', '3'].map(c => c.repeat(24));
const node = { nodeId: P, nodeSelection: true, clientConfirmationOnly: true };
const link = { linkId: L };
const tag = 'Fixture-Extra';
const extra = (opts = {}) => ({ id: 'extra', inboundTag: tag, port: 45000, transport: 'tcp', security: 'none', ...opts });

function fixture({ installed = [] } = {}) {
    const cards = [P, B].map((_id, i) => ({ _id, type: 'xray', active: true, cascadeRole: i ? 'bridge' : 'portal',
        name: i ? 'Bridge' : 'Portal', ip: `192.0.2.${i + 1}`, port: 443, xray: {
            inboundTag: 'clients', security: 'none', tlsSource: 'acme', extraInbounds: i ? [] : structuredClone(installed),
        } }));
    const links = [{ _id: L, active: true, portalNode: P, bridgeNode: B, mode: 'reverse', tunnelProtocol: 'vless',
        tunnelTransport: 'tcp', tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelPort: 41001,
        tunnelUuid: '00000000-0000-4000-8000-000000000001' }];
    const compose = () => composeRebuildProfiles({ nodes: cards, links });
    const key = (id, profile) => `${id}:${profile}`;
    const store = new Map(compose().map(row => [key(row.nodeId, row.profile), row.config]));
    const main = () => store.get(key(P, 'main'));
    const portal = cards[0];
    const trace = [];
    const hooks = {};
    let held = false, prepared;
    const d = {
        global: async fn => { assert.equal(held, false); held = true; try { return await fn(() => assert.ok(held)); } finally { held = false; } },
        withNodes: async (ids, fn) => { assert.ok(held); assert.deepEqual(ids, [P, B]); return fn(); },
        links: async () => structuredClone(links),
        nodeRole: id => cards.find(n => n._id === id).cascadeRole,
        nodeName: id => cards.find(n => n._id === id).name,
        build: async () => {
            const candidates = compose();
            hooks.candidate?.(candidates);
            return { candidates, clientAuthority: hooks.authority ?? true,
                ...(hooks.transit && { transit: hooks.transit }),
                extraClientRoster: structuredClone({ nodeId: P, primaryTag: portal.xray.inboundTag,
                    ip: portal.ip, desired: portal.xray.extraInbounds, applied: portal.rebuildAppliedExtraInbounds }),
            };
        },
        read: async (id, profile) => structuredClone(store.get(key(id, profile))),
        checkActivation: async (_ids, _retirement, flags) => hooks.activation?.(flags),
        checkClientAuthority: async () => hooks.reread?.(),
        prepareExtraClientPublication: change => {
            assert.ok(held);
            prepared = structuredClone(change);
            trace.push('plan');
        },
        stagePair: async () => { trace.push('stage'); hooks.stage?.(); },
        putPair: async (_id, pairs) => {
            trace.push('put');
            for (const pair of pairs) store.set(key(pair.nodeId, pair.profile), structuredClone(pair.config));
        },
        finish: async ({ clientAccepted }) => {
            assert.ok(held);
            if (prepared) {
                assert.ok(clientAccepted);
                assert.equal(prepared.nodeId, P);
                const extras = prepared.added.map(tag => {
                    const installed = main().inbounds.find(i => i.tag === tag);
                    assert.ok(installed);
                    return { tag, client: { port: installed.port, security: installed.streamSettings.security },
                        inboundSha256: managedInboundSha256(installed) };
                });
                for (const tag of prepared.removed) assert.ok(!main().inbounds.some(i => i.tag === tag));
                portal.rebuildAppliedExtraInbounds = { v: 1, ip: portal.ip, extras };
                prepared = undefined;
            }
            trace.push('finish');
        },
    };
    const preview = (selector = node) => runRebuild(d, { ...selector, preview: true });
    const apply = (p, selector = node, consent = p.acceptClientChanges) => runRebuild(d, { ...selector, expectedPreview: p.previewId,
        ...(consent && { acceptClientChanges: consent }) });
    const draft = (...rows) => { portal.xray.extraInbounds = rows; };
    return { d, portal, main, store, trace, hooks, compose, preview, apply, draft };
}

const confirmable = report => {
    assert.equal(report.allowed, false);
    assert.equal(report.clientChangesConfirmable, true);
    assert.match(report.acceptClientChanges, /^[a-f0-9]{64}$/);
    return report;
};
const blocked = report => {
    assert.equal(report.allowed, false);
    assert.equal(report.clientChangesConfirmable, undefined);
    assert.equal(report.acceptClientChanges, undefined);
    return report;
};

test('real composition: node-only consent installs a saved extra, then removes the exact settled row', async () => {
    const f = fixture(), original = structuredClone(f.store);
    f.draft(extra());
    const p = confirmable(await f.preview());
    assert.deepEqual(p.clientChanges, [{ nodeId: P, nodeName: 'Portal', inbounds: [{ tag, port: 45000,
        changes: [{ field: 'added', before: null, after: 'vless' }, { field: 'security', before: null, after: 'none' }] }] }]);
    blocked(await f.preview(link));
    await assert.rejects(f.apply(p, link), { code: 'REBUILD_CLIENT_CHANGE' });
    await assert.rejects(f.apply(p, node, null), { code: 'REBUILD_CLIENT_CHANGE' });
    await assert.rejects(f.apply(p, node, 'f'.repeat(64)), { code: 'REBUILD_CLIENT_CHANGE' });
    assert.deepEqual(f.trace, []);
    assert.deepEqual(f.store, original);
    const installed = f.compose();
    assert.equal((await f.apply(p)).allowed, true);
    for (const { nodeId, profile, config } of installed) assert.deepEqual(f.store.get(`${nodeId}:${profile}`), config);
    assert.deepEqual(f.trace, ['plan', 'stage', 'stage', 'put', 'put', 'finish']);
    assert.equal(f.portal.rebuildAppliedExtraInbounds.extras[0].tag, tag);
    f.trace.length = 0;
    await assert.rejects(f.apply(p), { code: 'REBUILD_PREVIEW_CHANGED' });
    f.draft();
    const removed = confirmable(await f.preview());
    assert.deepEqual(removed.clientChanges[0].inbounds[0].changes, [
        { field: 'removed', before: 'vless', after: null }, { field: 'security', before: 'none', after: null },
    ]);
    assert.deepEqual(f.trace, []);
    assert.equal((await f.apply(removed)).allowed, true);
    assert.deepEqual(f.store, original);
    assert.deepEqual(f.portal.rebuildAppliedExtraInbounds.extras, []);
});

test('ordinary link Apply never prepares extra publication just because the hook exists', async () => {
    const f = fixture();
    const preview = await f.preview(link);
    assert.equal(preview.allowed, true);
    assert.equal(preview.clientChanges, undefined);
    assert.equal((await f.apply(preview, link)).allowed, true);
    assert.deepEqual(f.trace, ['stage', 'stage', 'put', 'put', 'finish']);
});

test('TLS and REALITY membership use the same gate and do not expose credential material', async () => {
    for (const security of ['tls', 'reality']) {
        const f = fixture();
        const keys = generateX25519KeysLocal();
        f.draft(extra({ security, realityPrivateKey: keys.privateKey, realityPublicKey: keys.publicKey }));
        const p = confirmable(await f.preview());
        assert.equal(p.clientChanges[0].inbounds[0].changes[1].after, security);
        assert.equal(JSON.stringify(p).includes(keys.privateKey), false);
        assert.equal(JSON.stringify(p).includes(keys.publicKey), false);
        assert.equal((await f.apply(p)).allowed, true);
    }
});

test('stock composer rejects collisions; core independently refuses unchecked port, tag or protocol', async () => {
    for (const port of [443, 61000, 41001]) {
        const f = fixture();
        f.draft(extra({ port }));
        await assert.rejects(f.preview(), { code: 'REBUILD_LISTENER_COLLISION' });
        assert.deepEqual(f.trace, []);
    }
    for (const changed of [{ port: 443 }, { tag: 'not a safe tag' }, { port: 65536 }, { protocol: 'trojan' }]) {
        const f = fixture();
        f.draft(extra());
        f.hooks.candidate = rows => Object.assign(rows.find(p => p.nodeId === P && p.profile === 'main')
            .config.inbounds.find(i => i.tag === tag), changed);
        blocked(await f.preview());
        assert.deepEqual(f.trace, []);
    }
});

test('raw/mismatched removals, primary replacement, more than one row, and renames never obtain consent', async () => {
    const f = fixture({ installed: [extra()] });
    const current = f.main().inbounds.find(i => i.tag === tag);
    f.draft();
    blocked(await f.preview()); // no receipt from before the saved deletion
    const receipt = (id, digest) => ({ v: 1, ip: f.portal.ip, extras: [{ tag: id,
        client: { port: current.port, security: current.streamSettings.security }, inboundSha256: digest }] });
    f.portal.rebuildAppliedExtraInbounds = receipt('foreign-tag', managedInboundSha256(current));
    blocked(await f.preview());
    f.portal.rebuildAppliedExtraInbounds = receipt(tag, '0'.repeat(64));
    blocked(await f.preview());
    f.portal.rebuildAppliedExtraInbounds = receipt(tag, managedInboundSha256(current));
    f.draft(extra({ inboundTag: 'renamed-extra' }));
    blocked(await f.preview());
    f.draft(extra(), extra({ id: 'second', inboundTag: 'extra2', port: 45001 }),
        extra({ id: 'third', inboundTag: 'extra3', port: 45002 }));
    blocked(await f.preview());
    f.draft(extra());
    f.portal.xray.inboundTag = 'changed-primary';
    blocked(await f.preview());
    assert.deepEqual(f.trace, []);
});

for (const [label, mutate] of [
    ['API_INBOUND drift', f => { f.main().inbounds.find(i => i.tag === 'API_INBOUND').port++; }],
    ['extra tag appended to the API route', f => { f.hooks.candidate = rows => {
        rows.find(p => p.nodeId === P && p.profile === 'main').config.routing.rules
            .find(rule => rule.inboundTag?.includes('API_INBOUND')).inboundTag.push(tag);
    }; }],
    ['raw extra preimage inbound', f => { f.main().inbounds.push({ tag: 'raw-unrelated', port: 45020, protocol: 'vless' }); }],
    ['hidden tunnel row drift', f => { f.main().inbounds.find(i => i.tag.startsWith('rebuild-rp-conn-')).port++; }],
    ['peer BRIDGE drift', f => { f.store.get(`${B}:bridge`).routing.domainStrategy = 'AsIs'; }],
    ['unrelated route drift', f => { f.main().routing.rules.at(-1).outboundTag = 'block'; }],
    ['protected primary edit', f => { f.portal.port++; }],
    ['false client authority', f => { f.hooks.authority = false; }],
    ['scoped transit', f => { f.hooks.transit = { blocked: true }; }],
    ['published key mismatch', f => { f.hooks.candidate = rows => { rows.find(p => p.nodeId === P && p.profile === 'main').publishedKeyMismatchTags = [tag]; }; }],
]) test(`extra membership refuses ${label}`, async () => {
    const f = fixture();
    f.draft(extra());
    mutate(f);
    const before = structuredClone(f.store);
    const p = blocked(await f.preview());
    await assert.rejects(f.apply(p, node, 'f'.repeat(64)), { code: label === 'scoped transit' ? 'REBUILD_SCOPED_TRANSIT_APPLY_UNAVAILABLE' : 'REBUILD_CLIENT_CHANGE' });
    assert.deepEqual(f.trace, []);
    assert.deepEqual(f.store, before);
});

test('receipt and complete candidate are bound again at confirm and before publication', async () => {
    const f = fixture();
    f.draft(extra());
    const p = confirmable(await f.preview());
    // A subscriber-only metadata edit leaves the composed Xray candidate unchanged.
    f.portal.xray.extraInbounds[0].label = 'changed after Preview';
    await assert.rejects(f.apply(p), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.deepEqual(f.trace, []);
    f.portal.xray.extraInbounds[0].label = undefined;
    const fresh = confirmable(await f.preview());
    let changed = false;
    f.hooks.stage = () => { changed = true; };
    f.hooks.reread = () => { if (changed) throw Object.assign(new Error('fixture drift'), { code: 'REBUILD_PREVIEW_CHANGED' }); };
    await assert.rejects(f.apply(fresh), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.deepEqual(f.trace, ['plan', 'stage', 'stage']);
    assert.equal(f.portal.rebuildAppliedExtraInbounds, undefined);
    assert.ok(!f.main().inbounds.some(i => i.tag === tag));
});
