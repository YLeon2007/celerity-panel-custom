'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const { resolve } = require('node:path');
const express = require('express');
const nodes = require('../panel/nodes');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { requireAuth } = require('../panel/helpers');
const { i18nMiddleware } = require('../../middleware/i18n');
const HyNode = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const Settings = require('../../models/settingsModel');
const cache = require('../../services/cacheService');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');

const [portal, bridge, reverse, forward, unrelated, pending, relay, inactive, missing, other] =
    Array.from('123456789a', ch => ch.repeat(24));

test('edit GET projects only existing Rebuild portal exit options', async t => {
    const build = process.env.C3_REBUILD_ENABLED;
    t.after(() => {
        if (build === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = build;
        return require('../../services/sshPoolService').closeAll();
    });
    const from = { _id: portal, name: 'Portal fixture', type: 'xray', active: true, cascadeRole: 'portal', ip: '192.0.2.1' };
    const to = { _id: bridge, name: 'Bridge fixture', type: 'xray', active: true, cascadeRole: 'bridge' };
    const node = new HyNode({ ...from, xray: { security: 'none', extraInbounds: [{ id: 'extra', port: 444, inboundTag: 'extra', security: 'none' }] } });
    const row = (_id, fields) => ({ _id, name: 'Other link', portalNode: from, bridgeNode: to, active: true, status: 'pending', tunnelPort: 23456,
        tunnelUuid: 'fixture-private-tunnel-marker', ...fields });
    const links = [row(reverse, { name: 'Reverse & direct', mode: 'reverse' }), row(forward, { name: '', mode: 'forward' }),
        row(unrelated, { portalNode: { ...from, _id: other } }), row(pending, { lifecycle: { state: 'deleting' } }),
        row(relay, { bridgeNode: { ...to, cascadeRole: 'relay' } }), row(inactive, { active: false }), row(missing, { bridgeNode: null }),
        row(other, { rebuildApplied: null, name: 'Never-applied draft' })];
    const relayCard = { ...to, _id: 'b'.repeat(24), cascadeRole: 'relay' };
    const gateway = { ...to, _id: 'c'.repeat(24), name: 'Relay & gateway' };
    const hop = row('d'.repeat(24), { portalNode: relayCard._id, bridgeNode: gateway._id });
    const chain = value => ({ select() { return this; }, populate() { return this; }, lean() { return this; }, sort() { return this; },
        read() { return this; }, readConcern() { return this; }, maxTimeMS() { return this; }, limit() { return this; },
        then(resolve, reject) { return Promise.resolve(value).then(resolve, reject); } });
    let withRelay = false;
    t.mock.method(HyNode, 'find', filter => chain(withRelay && filter?._id?.$in ? [to, relayCard, gateway] : []));
    t.mock.method(HyNode, 'findById', () => chain(node));
    t.mock.method(Link, 'find', filter => chain(!withRelay ? links : filter.active === true
        ? [...links.slice(0, 2).map(row => ({ ...row, portalNode: portal, bridgeNode: bridge })),
            { ...links[4], portalNode: portal, bridgeNode: relayCard._id }, hop]
        : [...links.slice(0, 2), { ...links[4], bridgeNode: relayCard }]));
    t.mock.method(Settings, 'get', async () => ({}));
    t.mock.method(cache, 'getGroups', async () => []);
    const app = express();
    const session = { authenticated: true };
    app.set('views', resolve(__dirname, '../../../views'));
    app.set('view engine', 'ejs');
    app.use(i18nMiddleware);
    app.use('/panel', requireAuth, (req, res, next) => {
        res.locals.c3Rebuild = process.env.C3_REBUILD_ENABLED === 'true';
        res.locals.csrfToken = issuePanelCsrfToken(req);
        next();
    }, nodes);
    const get = () => request(app, `/panel/nodes/${portal}`, { method: 'GET', session, headers: { 'accept-language': 'en' } });
    process.env.C3_REBUILD_ENABLED = 'true';
    const enabled = await get();
    assert.equal(enabled.status, 200);
    const [select, cloned] = [...enabled.body.matchAll(/<select name="xray_extra_exitLinkId">([^]*?)<\/select>/g)].map(m => m[1]);
    assert.deepEqual([...select.matchAll(/<option value="([^"]*)"(?: selected)?>([^<]*)<\/option>/g)].map(m => m.slice(1)), [
        ['', 'Default'], [reverse, 'Reverse &amp; direct · #33333333'], [forward, 'Bridge fixture · #44444444'],
    ]);
    assert.match(select, /<optgroup label="Direct → gateway">/);
    assert.equal(cloned, select);
    assert.equal(enabled.body.includes('fixture-private-tunnel-marker'), false);

    const compiler = require('../../modules/relay-l2tp/domain/rebuildTopologyCompiler');
    if (!compiler.resolveExtraInboundRelayExit) {
        compiler.resolveExtraInboundRelayExit = (graph, source, target) => {
            const entry = graph.byLinkId.get(relay), exit = graph.byLinkId.get(hop._id);
            if (entry?.source !== source || exit?.target !== target || exit.link.rebuildApplied === null) throw new Error('fixture refusal');
            return { path: [entry, exit] };
        };
        t.after(() => { delete compiler.resolveExtraInboundRelayExit; });
    }
    withRelay = true;
    const via = await get();
    assert.match(via.body, new RegExp(`<option value="relay:${gateway._id}">Relay &amp; gateway · #cccccccc</option>`));
    assert.doesNotMatch(via.body, /fixture-private-tunnel-marker/);
    hop.rebuildApplied = null;
    node.xray.extraInbounds[0].relayExitNodeId = gateway._id;
    const stale = await get();
    assert.match(stale.body, new RegExp(`<option value="keep:relay:${gateway._id}" selected>`));

    process.env.C3_REBUILD_ENABLED = 'false';
    const classic = await get();
    assert.equal(classic.status, 200);
    assert.doesNotMatch(classic.body, /xray_extra_exitLinkId|updateExtraInboundExitUI/);
});
