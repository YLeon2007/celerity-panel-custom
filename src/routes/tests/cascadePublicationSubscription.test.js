'use strict';

const assert = require('node:assert/strict');
const { test } = require('node:test');
const yaml = require('yaml');
const HyNode = require('../../models/hyNodeModel');
const HyUser = require('../../models/hyUserModel');
const Settings = require('../../models/settingsModel');
const cache = require('../../services/cacheService');
const router = require('../subscription');

const id = n => String(n).padStart(24, '0');
const uuid = '00000000-0000-4000-8000-000000000042';
const routed = route => `00000000-0000-${route.toString(16).padStart(4, '0')}-8000-000000000042`;
const user = { userId: 'fixture', password: 'fixture', xrayUuid: uuid,
    enabled: true, hwidMode: 'off', groups: [{ _id: id(70) }], nodes: [] };
const field = 'rebuildAppliedCascadePortal';
const exit = (n, label, publishInSubscription = true) => ({ linkId: id(n), bridgeId: id(n + 10), routeId: n, label,
    publishInSubscription, includeInBalancer: n !== 1 });
const snapshot = (publishMode, exits = [exit(1, 'Exit "A" <em>'), exit(2, 'Hidden', false)]) => ({ schema: 1,
    settings: { publishMode, balancerStrategy: 'leastPing', fallback: 'block',
        probeUrl: 'https://example.com/generate_204', probeInterval: '1m' }, exits });

function fixture(t) {
    const oldFlag = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (oldFlag === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = oldFlag; });
    const node = { _id: id(50), type: 'xray', cascadeRole: 'portal', active: true, status: 'online', name: 'Portal',
        domain: 'entry.example.test', ip: '192.0.2.50', port: 443, groups: [id(70)],
        cascadePortal: { publishMode: 'perExit' },
        xray: { security: 'none', extraInbounds: [{ id: 'draft', port: 8444, security: 'none' }] },
        rebuildAppliedExtraInbounds: { v: 1, ip: '192.0.2.50', extras: [{ tag: 'settled', inboundSha256: 'a'.repeat(64),
            endpoint: { ip: '192.0.2.50', domain: 'extra.example.test' }, client: { port: 8443, security: 'none' } }] } };
    const other = { ...node, _id: id(51), name: 'Other', groups: [id(71)], [field]: snapshot('both') };
    const rows = [node, other], gateways = [];
    const bodies = new Map(), reads = [];
    let active;
    t.mock.method(cache, 'getActiveNodes', async () => active);
    t.mock.method(cache, 'setActiveNodes', async data => { active = structuredClone(data); });
    t.mock.method(cache, 'getSubscription', async (_, key) => bodies.get(key));
    t.mock.method(cache, 'setSubscription', async (_, key, value) => { bodies.set(key, value); });
    t.mock.method(cache, 'getQR', async () => 'data:image/png;base64,fixture');
    t.mock.method(cache, 'getSettings', async () => null);
    t.mock.method(Settings, 'get', async () => ({}));
    t.mock.method(require('../../services/uaStatsService'), 'track', () => {});
    t.mock.method(HyNode, 'find', filter => {
        let fields;
        const query = { select(selection) { fields = selection; return query; }, read(pref) {
            assert.equal(pref, 'primary'); return query;
        }, readConcern(level) { assert.equal(level, 'majority'); return query; }, maxTimeMS() { return query; }, async lean() {
            reads.push({ filter, fields });
            const source = filter.cascadeRole === 'bridge' ? gateways : rows;
            return structuredClone(source.filter(row => !filter._id || filter._id.$in.includes(row._id))
                .map(row => Object.fromEntries(fields.split(/\s+/).map(key => key.replace(/^\+/, '')).concat('_id')
                    .filter(key => Object.hasOwn(row, key)).map(key => [key, row[key]])))
                .map(projected => {
                    if (!fields.includes('xray.fingerprint') || projected.xray) return projected;
                    const sourceRow = source.find(row => row._id === projected._id);
                    const xray = sourceRow?.xray || {};
                    return { ...projected, xray: Object.fromEntries(['fingerprint', 'fingerprintPool']
                        .filter(key => Object.hasOwn(xray, key)).map(key => [key, xray[key]])) };
                }));
        } };
        return query;
    });
    const subscriber = structuredClone(user);
    t.mock.method(HyUser, 'findOne', () => {
        const query = { populate: () => query, then: resolve => resolve(subscriber) };
        return query;
    });
    async function request(format, ua = 'Fixture/1') {
        let body;
        const res = { locals: { lang: 'en' }, statusCode: 200, status(n) { this.statusCode = n; return this; },
            type() { return this; }, set() { return this; }, send(value) { body = value; return this; } };
        await router.serveSubscription({ query: { format }, headers: { 'user-agent': ua,
            ...(format ? {} : { accept: 'text/html' }) } }, res,
        { user: subscriber, cacheToken: 'fixture-token', baseUrl: 'https://panel.example.test/api/files/fixture-token' });
        return [res.statusCode, body];
    }
    return { node, other, gateways, reads, request, bodies, subscriber, active: () => active };
}

const uris = body => body.split('\n').filter(line => line.startsWith('vless:')).map(line => new URL(line));
const expected = [uuid, routed(1), uuid];

test('every subscription format uses the applied route UUID on the primary inbound only', async t => {
    const { node, request, gateways } = fixture(t);
    gateways.push({ _id: id(11), flag: '🇱🇻' });
    node[field] = snapshot('both');
    for (const format of ['raw', 'uri', 'shadowrocket', 'yaml', 'clash', 'singbox', 'json', 'v2ray-json', 'xray-json']) {
        const [status, body] = await request(format);
        assert.equal(status, 200, format);
        let ids, names;
        if (format === 'yaml' || format === 'clash') {
            const proxies = yaml.parse(body).proxies;
            ids = proxies.map(p => p.uuid); names = proxies.map(p => p.name);
        } else if (format === 'singbox' || format === 'json') {
            const proxies = JSON.parse(body).outbounds.filter(o => o.type === 'vless');
            ids = proxies.map(p => p.uuid); names = proxies.map(p => p.tag);
        } else if (format.endsWith('-json')) {
            const decoded = JSON.parse(body);
            const proxies = (Array.isArray(decoded) ? decoded.flatMap(p => p.outbounds) : decoded.outbounds)
                .filter(o => o.protocol === 'vless');
            ids = proxies.map(p => p.settings.vnext[0].users[0].id);
            names = Array.isArray(decoded) ? decoded.map(p => p.remarks) : proxies.map(p => p.tag);
        } else {
            const proxies = uris(format === 'shadowrocket' ? Buffer.from(body, 'base64').toString() : body);
            ids = proxies.map(p => p.username); names = proxies.map(p => decodeURIComponent(p.hash.slice(1)));
            assert.deepEqual(proxies.map(p => p.hostname), ['entry.example.test', 'entry.example.test', 'extra.example.test']);
        }
        assert.deepEqual(ids, expected, format);
        assert.deepEqual(names, ['Portal', '🇱🇻 Portal → Exit "A" <em>', 'Portal (tcp:8443)'], format);
    }
    const [status, html] = await request(undefined, 'Mozilla/5.0');
    assert.equal(status, 200);
    assert.match(html, /🇱🇻 Portal → Exit "A" &lt;em&gt;/u);
    assert.match(html, new RegExp(routed(1)));
});

test('fresh applied receipt controls warm caches, selection, rollback and empty per-exit', async t => {
    const { node, other, request, reads, bodies, active, subscriber } = fixture(t);
    const get = async () => {
        const [status, body] = await request('raw');
        assert.equal(status, 200);
        return uris(body).map(u => u.username);
    };
    assert.deepEqual(await get(), [uuid, uuid], 'Save alone keeps the legacy list');
    assert.equal(active().some(row => field in row || 'cascadePortal' in row), false);
    node[field] = snapshot('both');
    assert.deepEqual(await get(), expected, 'warm node/body caches do not suppress first apply');
    assert.ok(reads.some(({ fields, filter }) => fields.includes(`+${field}`) && filter._id.$in.length === 1));
    assert.equal(reads.some(({ filter }) => filter._id?.$in.includes(other._id)), false);
    node.cascadePortal = { publishMode: 'single' };
    assert.deepEqual(await get(), expected, 'draft changes do not enter cache key or body');
    assert.equal(bodies.size, 2);
    node[field] = snapshot('perExit', [exit(2, 'New')]);
    assert.deepEqual(await get(), [routed(2), uuid], 'superseded cached route remains unreachable');
    node[field] = snapshot('perExit', [exit(2, 'Hidden', false)]);
    assert.deepEqual(await get(), [uuid], 'empty public exit set keeps only the settled extra');
    delete node.rebuildAppliedExtraInbounds;
    assert.deepEqual(await request('raw'), [503, '# No compatible servers available']);
    node[field] = snapshot('single');
    assert.deepEqual(await get(), [uuid]);
    node[field] = snapshot('both', [exit(1, 'A'), { ...exit(2, 'B'), routeId: 1 }]);
    assert.deepEqual(await get(), [uuid], 'duplicate route invalidates the receipt');
    node[field] = snapshot('both');
    subscriber.xrayUuid = 'malformed';
    assert.deepEqual(await get(), ['malformed'], 'a malformed UUID cannot become a routed entry');
    subscriber.xrayUuid = uuid;
    delete node[field];
    assert.deepEqual(await get(), [uuid], 'unset returns to legacy with the current extra roster');
});

test('only published applied exits use fresh bridge flags across warm bodies and the probe manifest', async t => {
    const { node, gateways, reads, request, bodies, active } = fixture(t);
    node.flag = '🇺🇸';
    node.rebuildAppliedExtraInbounds.extras[0].client.flag = '🏳️';
    gateways.push({ _id: id(11), flag: ' 🇱🇻 ' }, { _id: id(12), flag: '🇩🇪' }, { _id: id(13), flag: '🇯🇵' });
    node[field] = snapshot('both', [exit(1, 'West'), exit(2, 'East'), exit(3, 'Hidden', false)]);
    const names = async () => {
        const [status, body] = await request('raw');
        assert.equal(status, 200);
        return uris(body).map(u => decodeURIComponent(u.hash.slice(1)));
    };
    const original = ['🇺🇸 Portal', '🇱🇻 Portal → West', '🇩🇪 Portal → East', '🏳️ Portal (tcp:8443)'];
    assert.deepEqual(await names(), original);
    const lookups = reads.filter(({ filter }) => filter.cascadeRole === 'bridge');
    assert.equal(lookups.length, 1);
    assert.deepEqual(lookups[0].filter._id.$in.map(String).sort(), [id(11), id(12)]);
    assert.equal(lookups[0].fields, '_id flag');
    assert.equal(JSON.stringify(active()).includes('🇱🇻'), false);
    assert.equal(Object.hasOwn(node[field].exits[0], 'flag'), false);
    node.cascadePortal = { publishMode: 'single' };
    assert.deepEqual(await names(), original);
    assert.equal(bodies.size, 1);
    gateways[0].flag = '🇪🇪';
    assert.deepEqual(await names(), [original[0], '🇪🇪 Portal → West', ...original.slice(2)]);
    assert.equal(bodies.size, 2);
    node[field].settings.publishMode = 'perExit';
    const { buildManifest } = require('../../services/probes/manifestService');
    const { nodes } = await buildManifest({ _id: id(80), name: 'Probe' }, 'fixture-token');
    const current = await names();
    assert.deepEqual(current, ['🇪🇪 Portal → West', ...original.slice(2)]);
    assert.deepEqual(nodes[0].inbounds.map(i => i.expectedTag), current);
    gateways[0].flag = '  ';
    gateways.splice(1, 1);
    assert.deepEqual(await names(), ['🇺🇸 Portal → West', '🇺🇸 Portal → East', original[3]]);
    node[field].settings.publishMode = 'single';
    reads.length = 0;
    assert.deepEqual(await names(), [original[0], original[3]]);
    assert.equal(reads.some(({ filter }) => filter.cascadeRole === 'bridge'), false);
});

test('manifest uses the subscriber roster and keeps route and settled extra IDs across label changes', async t => {
    const { node, request } = fixture(t);
    const manifest = require('../../services/probes/manifestService');
    node[field] = snapshot('both');
    const read = () => manifest.buildManifest({ _id: id(80), name: 'Probe' }, 'fixture-token');
    const first = await read();
    assert.deepEqual(first.nodes.map(n => n.nodeId), [node._id]);
    assert.deepEqual(first.nodes[0].inbounds.map(i => i.inboundId), ['main', `main@${id(1)}`, 'extra:settled']);
    const [, body] = await request('singbox');
    assert.deepEqual(first.nodes[0].inbounds.map(i => i.expectedTag), JSON.parse(body).outbounds
        .filter(o => o.type === 'vless').map(o => o.tag));
    node[field].exits[0].label = 'Renamed';
    const second = await read();
    assert.deepEqual(second.nodes[0].inbounds.map(i => i.inboundId), first.nodes[0].inbounds.map(i => i.inboundId));
    assert.equal(second.nodes[0].inbounds[1].expectedTag, 'Portal → Renamed');
    assert.equal(first.nodes[0].inbounds[2].host, 'extra.example.test');
});

test('current portal groups fence a warm body and direct grants still work', async t => {
    const { node, other, request, subscriber } = fixture(t);
    node[field] = snapshot('both');
    other.groups = node.groups.slice();
    const getNames = async () => {
        const [status, body] = await request('singbox');
        assert.equal(status, 200);
        return JSON.parse(body).outbounds.filter(o => o.type === 'vless').map(o => o.tag);
    };
    assert.ok((await getNames()).includes('Portal → Exit "A" <em>'));
    node.groups = [id(71)];
    const names = await getNames();
    assert.ok(names.includes('Other → Exit "A" <em>'));
    assert.equal(names.some(name => name.startsWith('Portal')), false);
    subscriber.nodes = [node];
    assert.ok((await getNames()).includes('Portal → Exit "A" <em>'));
    process.env.C3_REBUILD_ENABLED = 'false';
    assert.deepEqual(await getNames(), ['Portal', 'Portal (tcp:8444)']);
});

test('duplicate route labels get distinct client tags and keep their manifest IDs', async t => {
    const { node, request } = fixture(t);
    node[field] = snapshot('perExit', [exit(1, 'Same'), exit(2, 'Same')]);
    const [, body] = await request('singbox');
    const tags = JSON.parse(body).outbounds.filter(o => o.type === 'vless').map(o => o.tag);
    assert.deepEqual(tags, ['Portal → Same', `Portal → Same [${id(2)}]`, 'Portal (tcp:8443)']);
    const { buildManifest } = require('../../services/probes/manifestService');
    const { nodes } = await buildManifest({ _id: id(80), name: 'Probe' }, 'fixture-token');
    assert.deepEqual(nodes[0].inbounds.map(i => [i.inboundId, i.expectedTag]), [
        [`main@${id(1)}`, tags[0]], [`main@${id(2)}`, tags[1]], ['extra:settled', tags[2]],
    ]);
});

test('perExit subscriptions use applied primary and extra fingerprints across warm caches', async t => {
    const { node, request, bodies, active } = fixture(t);
    const draft = 'rebuildSubscriberFingerprintDraft';
    const published = 'rebuildSubscriberFingerprintPublished';
    const read = async () => {
        const [status, body] = await request('raw');
        assert.equal(status, 200);
        return uris(body).map(uri => [uri.username, uri.searchParams.get('fp')]);
    };
    node[field] = snapshot('both');
    node.xray.security = 'reality';
    node.xray.fingerprint = 'random';
    const extra = node.rebuildAppliedExtraInbounds.extras[0].client;
    extra.security = 'reality';
    extra.fingerprint = 'random';
    const original = expected.map(uuid => [uuid, 'random']);
    assert.deepEqual(await read(), original);
    node[draft] = [{ id: null, choice: { fingerprint: 'safari', fingerprintPool: [] } }];
    assert.deepEqual(await read(), original);
    assert.equal(bodies.size, 1);
    assert.equal(active()[0][draft], undefined);
    node[published] = true;
    Object.assign(node.xray, { fingerprint: 'random', fingerprintPool: ['safari'] });
    Object.assign(extra, { fingerprint: 'firefox' });
    assert.deepEqual(await read(), [[uuid, 'safari'], [routed(1), 'safari'], [uuid, 'firefox']]);
    assert.equal(active()[0].xray.fingerprint, 'random');
    assert.equal(active()[0].xray.fingerprintPool, undefined);
    assert.equal(bodies.size, 2);
});
