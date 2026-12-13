'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { Types } = require('mongoose');
const { planCascadePublication } = require('../rebuildCascadePublication');

const settings = { publishMode: 'both', balancerStrategy: 'leastPing', fallback: 'block',
    probeUrl: 'https://www.gstatic.com/generate_204', probeInterval: '30s' };
const oid = n => new Types.ObjectId(String(n).padStart(24, '0'));
const row = (n, cascadeRole, name) => ({ _id: oid(n), type: 'xray', cascadeRole, name, active: true });
const portal = { ...row(1, 'portal'), cascadePortal: settings };
const a = row(2, 'bridge', '  🇫🇮  Helsinki '), b = row(3, 'bridge', '\n\u0000'), c = row(4, 'bridge', 'Unused');
const relay = row(5, 'relay');
const link = (n, target = a._id, fields = {}) => ({ _id: oid(20 + n), portalNode: portal._id, bridgeNode: target,
    routeId: n, active: true, ...fields });
const inventory = [portal, a, b, c, relay];

function exit(linkNumber, bridge, label, fields = {}) {
    return { linkId: oid(20 + linkNumber).toHexString(), bridgeId: bridge._id.toHexString(), routeId: linkNumber,
        label, publishInSubscription: true, includeInBalancer: true, ...fields };
}

test('planner emits an exact deterministic credential-free snapshot from prepared raw inventory', () => {
    const links = [link(4, { _id: b._id.toHexString() }, { status: 'pending', tunnelUuid: 'fixture-secret' }),
        link(2, { _id: a._id }, { subscriptionLabel: '  Route\t\u0000 Label ', includeInBalancer: false, mode: 'reverse',
            rebuildApplied: null, realityPrivateKey: 'fixture-secret' }),
        link(1, a._id, { subscriptionLabel: '', publishInSubscription: false, status: 'offline' }),
        link(3, c._id, { mode: 'forward', routeId: 1 }), link(5, relay._id, { routeId: 1 }),
        link(6, a._id, { portalNode: relay._id, routeId: 1 })];
    const configured = { ...portal, cascadePortal: { ...settings, privateProperty: 'fixture-secret' } };
    const expected = { schema: 1, settings, exits: [exit(1, a, '🇫🇮 Helsinki', { publishInSubscription: false }),
        exit(2, a, 'Route Label', { includeInBalancer: false }), exit(4, b, b._id.toHexString())] };
    const original = JSON.stringify({ configured, inventory, links });
    assert.deepEqual(planCascadePublication(configured, inventory, links), expected);
    assert.deepEqual(planCascadePublication(configured, inventory.toReversed(), links.toReversed()), expected);
    assert.equal(JSON.stringify({ configured, inventory, links }), original);
});

test('absent draft is legacy and removed links disappear from a configured snapshot', () => {
    const links = [link(1, a._id, { active: false }), link(2, b._id, { rebuildDelete: true }),
        link(3, c._id, { lifecycle: { state: 'deleting' } })];
    assert.equal(planCascadePublication({ ...portal, cascadePortal: undefined,
        rebuildAppliedCascadePortal: { schema: 1, settings, exits: [exit(1, a, 'old')] } }, inventory, links), null);
    assert.deepEqual(planCascadePublication(portal, inventory, links), { schema: 1, settings, exits: [] });
    assert.deepEqual(planCascadePublication(portal, inventory, [...links, link(4)]), {
        schema: 1, settings, exits: [exit(4, a, '🇫🇮 Helsinki')],
    });
});

test('planner refuses unsupported nodes and stale or invalid stored link fields', () => {
    for (const extra of [{ useCustomConfig: true }, { type: 'hysteria' }, { active: false }, { cascadeRole: 'relay' }]) {
        assert.throws(() => planCascadePublication({ ...portal, ...extra }, inventory, []), { code: 'REBUILD_PUBLICATION_UNSUPPORTED' });
    }
    for (const links of [[link(1, a._id, { routeId: undefined })], [link(1), link(2, b._id, { routeId: 1 })],
        [link(1), link(2, b._id, { _id: oid(21) })]]) {
        assert.throws(() => planCascadePublication(portal, inventory, links), { code: 'REBUILD_PUBLICATION_STALE' });
    }
    for (const fields of [{ includeInBalancer: 'false' }, { publishInSubscription: null }, { subscriptionLabel: {} }]) {
        assert.throws(() => planCascadePublication(portal, inventory, [link(1, a._id, fields)]), { code: 'REBUILD_PUBLICATION_INVALID' });
    }
});

test('planner refuses unsafe probe settings before rendering or exposing them', () => {
    for (const probeUrl of ['http://www.gstatic.com/generate_204', 'https://localhost/', 'https://127.0.0.1/',
        'https://router.internal/', 'https://[::1]/', 'https://user:password@www.gstatic.com/',
        'https://www.gstatic.com/#fragment', 'https://www.gstatic.com/\u0001', 'https://www.gstatic.com/\u009f',
        'https://www.gstatic.com/\n', 'https://www.gstatic.com\\fixture', 'https://@www.gstatic.com/',
        'https:///www.gstatic.com/', 'https://www.gstatic.com/%ZZ']) {
        assert.throws(() => planCascadePublication({ ...portal, cascadePortal: { ...settings, probeUrl } }, inventory, []),
            { code: 'REBUILD_PUBLICATION_INVALID', message: 'REBUILD_PUBLICATION_INVALID' });
    }
    for (const extra of [{ probeInterval: '0s' }, { fallback: undefined }, { balancerStrategy: 'invalid' }]) {
        assert.throws(() => planCascadePublication({ ...portal, cascadePortal: { ...settings, ...extra } }, inventory, []),
            { code: 'REBUILD_PUBLICATION_INVALID' });
    }
});
