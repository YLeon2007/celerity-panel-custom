'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { Types } = require('mongoose');
const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
const { mount, PUBLIC, P, L, M, uuid } = require('./helpers/rebuildClientConsentFixture');
const { uuidWithRoute } = require('../../utils/cascadePublish');

// MongoDB and both HTTP routers are real. The SSH boundary and Redis are local fixtures.
test('reverse publication commits only with fresh consent, preserves extra and can return to legacy', async t => {
    const db = fixture();
    t.after(() => db.stop());
    await db.start();
    const { HyNode: Node, CascadeLink: Link } = db.models;
    t.mock.method(require('../../services/rebuildMode'), 'isRebuildEnabled', () => true);
    const f = mount(t, { publicationModels: { Node, Link }, subscription: true, extraInstalled: true, extraNaming: { flag: '🇱🇻' } });
    const oid = id => new Types.ObjectId(id);
    const flags = new Map([[P, '🇺🇸'], [f.rows[0].bridgeNode, '🇩🇪'], [f.rows[1].bridgeNode, '🇯🇵']]);
    for (const card of f.cards) card.flag = flags.get(card._id);
    await Node.collection.insertMany(f.cards.map(row => ({ ...row, _id: oid(row._id) })));
    await Link.collection.insertMany(f.rows.map(row => ({ ...row, _id: oid(row._id),
        portalNode: oid(row.portalNode), bridgeNode: oid(row.bridgeNode) })));
    const path = `${PUBLIC}/rebuild/portals/${P}/publication`;
    const selector = { linkId: L };
    const identity = uuid(81);
    async function entries() {
        const response = await f.send('/api/files/fixture-token?format=raw');
        assert.equal(response.status, 200);
        return response.body.trim().split('\n').filter(s => s.startsWith('vless://')).map(raw => {
            const url = new URL(raw);
            return [url.username, url.port, decodeURIComponent(url.hash.slice(1))];
        });
    }
    async function ok(request) {
        const { status, body } = await request;
        assert.equal(status, 200, body?.error?.code || 'HTTP response');
        return body;
    }
    const prior = await entries();
    assert.equal(prior.length, 2);
    assert.equal(prior[0][0], identity);
    assert.equal(prior[1][1], '45001');
    assert.match(prior[1][2], /🇱🇻/u);
    const get = () => ok(f.send(path));
    const draft = await get();
    assert.deepEqual(draft.links.map(r => r.linkId), [L, M]);
    assert.equal(draft.configured, false);
    assert.deepEqual(draft.links.map(row => row.bridgeFlag), ['🇩🇪', '🇯🇵']);
    const save = label => ok(f.send(path, { settings: { ...draft.settings, publishMode: 'both' },
        links: draft.links.map(({ linkId }, index) => ({ linkId, includeInBalancer: index === 0,
            publishInSubscription: true, subscriptionLabel: index ? 'East' : label })) }, { method: 'PUT' }));
    const preview = async () => {
        const report = await ok(f.preview(selector));
        assert.equal(report.clientChangesConfirmable, true, JSON.stringify(Object.keys(report)));
        assert.equal(report.cascadePublications.length, 1);
        return report;
    };
    const apply = report => f.confirm(report, {}, {}, `/links/${L}/deploy`);
    const originalMain = f.profile(P);
    const saved = await save('West');
    assert.deepEqual(saved, await get());
    assert.deepEqual(await entries(), prior);
    const first = await preview();
    const denied = await apply({ ...first, acceptClientChanges: undefined });
    assert.equal(denied.status, 409);
    assert.equal(denied.body.error.code, 'REBUILD_CLIENT_CHANGE');
    assert.equal(f.owner, undefined);
    await save('West 2');
    const stale = await apply(first);
    assert.equal(stale.status, 409);
    assert.equal(stale.body.error.code, 'REBUILD_PUBLICATION_STALE');
    assert.deepEqual(f.hostEffects, []);
    assert.deepEqual(await entries(), prior);
    const next = await preview();
    assert.equal((await ok(apply(next))).allowed, true);
    assert.equal(f.owner, undefined);
    const published = await entries();
    assert.deepEqual(published.map(row => row[0]), [identity, ...saved.links.map(row => uuidWithRoute(identity, row.routeId)), identity]);
    assert.deepEqual(published.at(-1), prior[1]);
    assert.deepEqual(published.slice(0, 3).map(row => row[2]),
        ['🇺🇸 Portal', '🇩🇪 Portal → West 2', '🇯🇵 Portal → East']);
    assert.deepEqual(f.profile(P).routing.rules.filter(rule => rule.vlessRoute).map(rule => rule.vlessRoute),
        saved.links.map(row => String(row.routeId)));
    const card = () => Node.collection.findOne({ _id: oid(P) });
    assert.deepEqual((await card()).rebuildAppliedCascadePortal, next.cascadePublications[0].after);
    await ok(f.send(path, { reset: true }, { method: 'PUT' }));
    assert.deepEqual(await entries(), published);
    const undo = await preview();
    assert.equal(undo.cascadePublications[0].after, null);
    assert.equal((await ok(apply(undo))).allowed, true);
    assert.deepEqual(await entries(), prior);
    assert.deepEqual(f.profile(P), originalMain);
    assert.equal(Object.hasOwn(await card(), 'rebuildAppliedCascadePortal'), false);
    assert.equal(f.owner, undefined);
});
