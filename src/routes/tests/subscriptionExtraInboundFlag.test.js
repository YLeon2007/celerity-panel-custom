'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');

const HyNode = require('../../models/hyNodeModel');
const CascadeLink = require('../../models/cascadeLinkModel');
const sub = require('../subscription')._test;

const P = 'aaaaaaaaaaaaaaaaaaaaaaa1', R = 'aaaaaaaaaaaaaaaaaaaaaaa2', LV = 'aaaaaaaaaaaaaaaaaaaaaaa3', DE = 'aaaaaaaaaaaaaaaaaaaaaaa4';
const L1 = 'bbbbbbbbbbbbbbbbbbbbbbb1', L2 = 'bbbbbbbbbbbbbbbbbbbbbbb2', L3 = 'bbbbbbbbbbbbbbbbbbbbbbb3';
const query = rows => ({ select() { return this; }, maxTimeMS() { return this; }, lean: async () => structuredClone(rows) });

function mount(t, { extras, pins = [L1, L2], links, gateways }) {
    const portalCard = { _id: P, cascadeRole: 'portal', xray: { extraInbounds: extras }, rebuildExtraInboundRelayExitPins: pins };
    t.mock.method(HyNode, 'find', filter => {
        if (filter.cascadeRole === 'portal') return query([portalCard]);
        const ids = filter._id.$in.map(String);
        return query((gateways ?? [{ _id: LV, flag: '🇱🇻' }, { _id: DE, flag: '🇩🇪' }]).filter(g => ids.includes(g._id)));
    });
    t.mock.method(CascadeLink, 'find', filter => {
        const ids = filter._id.$in.map(String);
        return query((links ?? [
            { _id: L1, portalNode: P, bridgeNode: R, rebuildApplied: {} },
            { _id: L2, portalNode: R, bridgeNode: LV, rebuildApplied: {} },
            { _id: L3, portalNode: P, bridgeNode: DE, rebuildApplied: {} },
        ]).filter(l => ids.includes(l._id)));
    });
}
const node = extras => ({ _id: P, type: 'xray', cascadeRole: 'portal', name: 'США', flag: '🇺🇸', port: 443,
    xray: { inboundTag: 'vless-in', security: 'reality', extraInbounds: extras.map(e => ({ port: 8443, label: 'Латвия', uniqueName: true, ...e })) } });
const names = n => sub.getXrayPublishedInbounds(n).map(i => sub.xrayInboundName(n, i));

test('relay exit through an applied path shows the gateway flag', async t => {
    const extras = [{ inboundTag: 'vless-extra-1', relayExitNodeId: LV }];
    mount(t, { extras });
    const [n] = await sub.applyExtraExitFlags([node(extras)]);
    assert.deepEqual(names(n), ['🇺🇸 США', '🇱🇻 Латвия']);
});

test('own flag wins over the gateway flag; empty own flag inherits', async t => {
    const extras = [{ inboundTag: 'vless-extra-1', relayExitNodeId: LV, flag: '🏳️' }];
    mount(t, { extras });
    const [n] = await sub.applyExtraExitFlags([node(extras)]);
    assert.deepEqual(names(n), ['🇺🇸 США', '🏳️ Латвия']);
});

test('direct exit link from this portal shows its gateway flag', async t => {
    const extras = [{ inboundTag: 'vless-extra-1', exitLinkId: L3 }];
    mount(t, { extras, pins: [] });
    const [n] = await sub.applyExtraExitFlags([node(extras)]);
    assert.deepEqual(names(n), ['🇺🇸 США', '🇩🇪 Латвия']);
});

test('unapplied or draft selections keep the node flag', async t => {
    for (const [extras, pins, links] of [
        [[{ inboundTag: 'vless-extra-1', relayExitNodeId: LV }], [L1, L2, `draft:${L2}`], undefined],   // draft relay pin
        [[{ inboundTag: 'vless-extra-1', relayExitNodeId: LV }], [L1], undefined],                      // path not confirmed to LV
        [[{ inboundTag: 'vless-extra-1', exitLinkId: L3 }], [], [{ _id: L3, portalNode: P, bridgeNode: DE, rebuildApplied: null }]],
        [[{ inboundTag: 'vless-extra-1', exitLinkId: L3 }], [], [{ _id: L3, portalNode: R, bridgeNode: DE, rebuildApplied: {} }]], // foreign link
        [[{ inboundTag: 'vless-extra-1' }], [L1, L2], undefined],                                         // default exit
    ]) {
        t.mock.restoreAll();
        mount(t, { extras, pins, links });
        const [n] = await sub.applyExtraExitFlags([node(extras)]);
        assert.deepEqual(names(n), ['🇺🇸 США', '🇺🇸 Латвия'], JSON.stringify({ extras, pins }));
    }
});

test('a gateway without a flag keeps the node flag', async t => {
    const extras = [{ inboundTag: 'vless-extra-1', relayExitNodeId: LV }];
    mount(t, { extras, gateways: [{ _id: LV, flag: '' }] });
    const [n] = await sub.applyExtraExitFlags([node(extras)]);
    assert.deepEqual(names(n), ['🇺🇸 США', '🇺🇸 Латвия']);
});

test('non-portal and extra-less nodes are not queried', async t => {
    let calls = 0;
    t.mock.method(HyNode, 'find', () => { calls++; return query([]); });
    const standalone = { ...node([]), cascadeRole: 'standalone' };
    assert.deepEqual(await sub.applyExtraExitFlags([standalone]), [standalone]);
    assert.equal(calls, 0);
});
