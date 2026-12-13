'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { admitLifecycle } = require('../rebuildClientChanges');
const { prepareExtraPublication, appliedExtraRows, publicationField } = require('../rebuildExtraInboundPublication');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');

const [P, B, L] = ['1', '2', '3'].map(n => n.repeat(24));
const extra = (tag, port) => ({ inboundTag: tag, port, security: 'none' });
const extras = [extra('retained', 8443), extra('changed', 8444)];
const main = (rows, nodeId = P) => rows.find(row => row.nodeId === nodeId && row.profile === 'main').config;
const evaluate = input => admitLifecycle(structuredClone(input));

function fixture(drop = false, { retained = true, direction = 'reverse', aclRules } = {}) {
    const links = [{ _id: L, active: true, portalNode: P, bridgeNode: B, mode: direction,
        tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelPort: 44000,
        tunnelUuid: '00000000-0000-4000-8000-000000000001' }];
    const cards = [P, B].map((_id, i) => ({ _id, type: 'xray', active: true, cascadeRole: i ? 'bridge' : 'portal',
        ip: `192.0.2.${i + 11}`, port: 443, xray: { inboundTag: 'clients', security: 'none', extraInbounds: [] } }));
    const card = cards[0];
    card.aclRules = aclRules ? [...aclRules] : ['reject(geoip:private)', 'reject(geosite:example)', 'direct(all)', 'reject(example.invalid)'];
    card.xray.extraInbounds = structuredClone(extras.filter(row => row.inboundTag === 'changed' ? drop : retained));
    const compose = () => composeRebuildProfiles({ nodes: cards, links });
    const preimages = compose();
    const prior = card.xray.extraInbounds.map(row => row.inboundTag);
    if (prior.length) card[publicationField] = prepareExtraPublication(card, main(preimages),
        { nodeId: P, added: prior, edited: [], removed: [] }).update.$set[publicationField];
    card.xray.extraInbounds = structuredClone(extras.filter(row => row.inboundTag === 'changed' ? !drop : retained));
    return { request: { nodeId: P, nodeSelection: true, preview: true }, nodes: [P, B], links, card, preimages,
        candidates: compose(), ordinaryMain: true, membershipChanged: true };
}

for (const [name, drop] of [['add', false], ['drop', true]]) test(`${name}: real composed MAIN/BRIDGE and exact prior receipt`, () => {
    const input = fixture(drop), copy = structuredClone(input);
    const evidence = admitLifecycle(input);
    assert.deepEqual(evidence.change, { nodeId: P, added: drop ? [] : ['changed'], removed: drop ? ['changed'] : [], edited: [] });
    assert.match(evidence.binding, /^[a-f0-9]{64}$/);
    assert.deepEqual(input, copy);
    assert.deepEqual(evaluate({ ...input, request: { ...input.request, preview: false } }), evidence);
    input.card.xray.extraInbounds[0].label = 'changed display';
    assert.notEqual(evaluate(input).binding, evidence.binding);
});

test('add/drop admits exact port and BitTorrent denies with subscriber-only scope', () => {
    const aclRules = ['reject(port:25,6000-6010)', 'direct(all)', 'reject(protocol:bittorrent)'];
    for (const drop of [false, true]) {
        const input = fixture(drop, { aclRules });
        for (const preview of [true, false]) {
            input.request.preview = preview;
            assert.ok(evaluate(input)?.change);
        }
        for (const [rows, hasExtra] of [[input.preimages, drop], [input.candidates, !drop]]) {
            const inboundTag = hasExtra ? ['clients', 'retained', 'changed'] : ['clients', 'retained'];
            assert.deepEqual(main(rows).routing.rules.slice(0, 3), [
                { type: 'field', inboundTag: ['API_INBOUND'], outboundTag: 'API' },
                { type: 'field', inboundTag, outboundTag: 'block', port: '25,6000-6010' },
                { type: 'field', inboundTag, outboundTag: 'block', protocol: ['bittorrent'] },
            ]);
        }
        for (const rule of [main(input.preimages).routing.rules[1], main(input.candidates).routing.rules[1]]) {
            rule.port = '26,6000-6010';
        }
        assert.equal(evaluate(input), undefined);
        input.card.aclRules[0] = 'reject(port:0)';
        for (const rows of [input.preimages, input.candidates]) main(rows).routing.rules[1].port = '0';
        assert.equal(evaluate(input), undefined, 'a matching malformed selector is not a generated ACL');
    }
});

test('first Add and last Drop; retained and changed receipt digests exclude only agent clients', () => {
    for (const drop of [false, true]) {
        const input = fixture(drop, { retained: false, direction: 'forward' });
        assert.ok(evaluate(input)?.change);
        if (drop) {
            main(input.preimages).inbounds.find(row => row.tag === 'changed').settings.clients.push({ email: 'synthetic' });
            assert.ok(evaluate(input)?.change);
        }
    }
});

test('scoped evidence on peer MAIN, desired scope or blocked scope denies lifecycle; same refusal on removal when still observed', () => {
    const refusal = { refusal: 'portal-scoped-lifecycle-unavailable' };
    assert.deepEqual(evaluate({ ...fixture(), transit: { after: [{}] } }), refusal);
    assert.deepEqual(evaluate({ ...fixture(), transit: { blocked: true } }), refusal);
    const input = fixture();
    main(input.preimages, B).routing.rules.push({ ruleTag: 'rebuild-policy-transit-abcdefff-default' });
    assert.deepEqual(evaluate(input), refusal);
    const remove = { ...input, request: { linkId: L, preview: true, remove: true }, membershipChanged: false, ordinaryMain: false };
    assert.deepEqual(evaluate(remove), refusal);
    assert.deepEqual(evaluate({ ...remove, request: { ...remove.request, preview: false } }), refusal);
    assert.equal(evaluate({ ...remove, preimages: fixture().preimages }), undefined);
    assert.equal(evaluate({ ...input, request: { linkId: L, preview: true }, membershipChanged: false }), undefined);
});

test('remove observes the original physical links and still refuses a partly withdrawn scoped carrier', () => {
    const input = fixture();
    input.request = { linkId: L, remove: true, preview: true };
    input.membershipChanged = false;
    input.transit = { after: [] };
    const dialer = structuredClone(input.preimages.flatMap(row => row.config.outbounds)
        .find(row => row.tag === 'rebuild-rp-dial-33333333'));
    // Model leftover MAIN endpoints without their scoped routing rule. The
    // stock physical exit-only dialer lives in BRIDGE, outside this detector.
    main(input.preimages, B).outbounds.push(dialer);
    assert.equal(evaluate(input), undefined, 'the link under removal is still physical, not scoped');
    assert.deepEqual(evaluate({ ...input, links: [] }), { refusal: 'portal-scoped-lifecycle-unavailable' });
    const listener = main(input.preimages).inbounds.find(row => row.tag === 'rebuild-rp-conn-33333333');
    listener.tag = 'rebuild-rp-conn-44444444';
    dialer.tag = 'rebuild-rp-dial-44444444';
    assert.deepEqual(evaluate(input), { refusal: 'portal-scoped-lifecycle-unavailable' });
});

for (const [name, mutate] of Object.entries({
    'ordinary writer unavailable': f => { f.ordinaryMain = false; },
    'unselected': f => { f.request = { linkId: L }; },
    'standalone owner': f => { f.card.cascadeRole = 'standalone'; },
    'inactive owner': f => { f.card.active = false; },
    'custom owner': f => { f.card.useCustomConfig = true; },
    'legacy installed extra without receipt': f => { delete f.card[publicationField]; },
    'malformed receipt': f => { f.card[publicationField] = null; },
    'raw projected metadata in receipt': f => { f.card[publicationField].extras[0].client.unexpected = 'private marker'; },
    'retained receipt digest drift': f => { f.card[publicationField].extras[0].inboundSha256 = '0'.repeat(64); },
    'receipt order drift': f => { f.card[publicationField].extras.reverse(); },
    'missing peer profile': f => { f.preimages.splice(f.preimages.findIndex(row => row.nodeId === B && row.profile === 'main'), 1); },
    'published-key mismatch': f => { f.candidates.find(row => row.nodeId === P && row.profile === 'main').publishedKeyMismatchTags = ['changed']; },
    'unrelated BRIDGE drift': f => { f.candidates.find(row => row.profile === 'bridge').config.extra = true; },
    'foreign raw MAIN inbound': f => { main(f.preimages).inbounds.push({ tag: 'not-a-subscriber-receipt', protocol: 'vless', port: 9000 }); },
    'shared outbound drift': f => { main(f.preimages).routing.rules.at(-1).outboundTag = 'block'; },
    'live API membership': f => { main(f.preimages).routing.rules[0].inboundTag.push('changed'); },
    'missing changed tag in an owned ACL': f => { main(f.preimages).routing.rules[1].inboundTag.pop(); },
    'unowned but subscriber-shaped rule on both sides': f => {
        main(f.preimages).routing.rules.splice(4, 0, { type: 'field', inboundTag: ['clients', 'retained', 'changed'], outboundTag: 'block' });
        main(f.candidates).routing.rules.splice(4, 0, { type: 'field', inboundTag: ['clients', 'retained'], outboundTag: 'block' });
    },
    'drop still owns an exit rule': f => {
        main(f.preimages).routing.rules.splice(-1, 0, { type: 'field', ruleTag: 'rebuild-extra-1-default', inboundTag: ['changed'], outboundTag: 'block' });
    },
})) test(`drop refuses ${name}`, () => {
    const input = fixture(true);
    mutate(input);
    assert.equal(evaluate(input), undefined);
});

test('reserved transport and control tags never become subscriber receipts, even if card labels claim them', () => {
    const { card, candidates } = fixture(false, { retained: false });
    const nodeMain = main(candidates);
    const change = { nodeId: P, added: [], edited: [], removed: [] };
    for (const tag of ['API_INBOUND', 'API', 'bridge-conn-x', 'conn-down-x', 'fwd-x', 'tunnel-x', 'rebuild-rp-conn-x', 'relay-l2tp-x', 'cascade-in-x']) {
        nodeMain.inbounds.find(row => row.port === 8444).tag = tag;
        card.xray.extraInbounds[0].inboundTag = tag;
        assert.equal(prepareExtraPublication(card, nodeMain, { ...change, added: [tag] }), undefined);
        card[publicationField] = { v: 1, ip: card.ip, extras: [{ tag, client: { port: 8444, security: 'none' },
            endpoint: { ip: card.ip }, inboundSha256: 'a'.repeat(64) }] };
        assert.deepEqual(appliedExtraRows(card), []);
        delete card[publicationField];
    }
    assert.equal(prepareExtraPublication(card, nodeMain, { ...change, removed: ['not-original'] }), undefined);
});
