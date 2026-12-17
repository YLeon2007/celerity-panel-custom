'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtemp, rm } = require('node:fs/promises');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const { test, before, after } = require('node:test');
const express = require('express');
const ejs = require('ejs');
const Settings = require('../src/models/settingsModel');
const { requirePanelCsrf } = require('../src/routes/panel/csrf');

const ANDROID = 'Happ/4.2 Android';
const IOS = 'Happ/4.2 (iPhone; iOS 18.0)';
const TOKEN = 'fixture-subscription-token';
const SECRET = 'fixture-marzban-signing-secret';
const IP_URL = 'https://geo.example.test/general/ip.dat';
const SITE_URL = 'https://geo.example.test/ios/site.dat';
const NOW = 1730000000;
const nativeUrl = `/api/files/${TOKEN}`;
const encoded = Buffer.from(`tester,${NOW}`).toString('base64url');
const compatUrl = `/legacy/${encoded}${createHash('sha256').update(encoded + SECRET).digest('base64url').slice(0, 10)}`;
const user = { userId: 'tester', username: 'tester', password: 'fixture', enabled: true,
    subscriptionToken: TOKEN, groups: [], traffic: { tx: 0, rx: 0 },
    nodes: [{ type: 'hysteria', _id: 'test-node', name: 'Test node', ip: '203.0.113.10', port: 443, active: true, status: 'online' }] };
const locales = Object.fromEntries(['en', 'ru', 'zh-CN'].map(lang => [lang, require(`../src/locales/${lang}.json`)]));
const translate = (lang, key) => key.split('.').reduce((value, part) => value?.[part], locales[lang]);
const fakeSession = { authenticated: true, adminUsername: 'tester', panelCsrfToken: 'fixture-csrf' };
const logger = { debug() {}, info() {}, warn() {}, error: console.error };

let row, settingsCache, lastRead, directory, socketPath, server;
let writes = 0;
let conflicts = 0;
let fullEvictions = 0;
const bodies = new Map();
const originalLoad = Module._load;
const cache = {
    getSettings: async () => settingsCache,
    setSettings: async value => { settingsCache = value; },
    invalidateSettings: async () => { settingsCache = undefined; },
    getSubscription: async (token, format) => {
        const key = `${token}:${format}`;
        lastRead = { key, hit: bodies.has(key) };
        return bodies.get(key);
    },
    setSubscription: async (token, format, data) => { bodies.set(`${token}:${format}`, JSON.parse(JSON.stringify(data))); },
    invalidateAllSubscriptions: async () => { fullEvictions++; bodies.clear(); },
    isConnected: () => false,
};

function reset() {
    row = {
        _id: 'settings', routing: { enabled: true, rules: [] }, routingIos: { enabled: true, rules: [] },
        migration: { marzban: { enabled: true, path: 'legacy', jwtSecretEncrypted: 'fixture' } },
    };
    settingsCache = undefined;
    bodies.clear();
    writes = conflicts = fullEvictions = 0;
}

function writePath(object, field, value) {
    const parts = field.split('.');
    const leaf = parts.pop();
    for (const part of parts) object = object[part] ??= {};
    object[leaf] = Array.isArray(value) ? JSON.parse(JSON.stringify(value)) : structuredClone(value);
}

before(async () => {
    reset();
    // Exercise the stock model and Mongoose query casting up to the collection seam.
    Settings.collection.findOne = async filter => {
        assert.equal(filter._id, 'settings');
        return structuredClone(row);
    };
    Settings.collection.findOneAndUpdate = async (filter, update) => {
        for (const [key, expected] of Object.entries(filter)) {
            const actual = key.split('.').reduce((value, part) => value?.[part], row);
            if ((actual ?? null) !== expected) { conflicts++; return null; }
        }
        for (const [key, value] of Object.entries(update.$set || {})) writePath(row, key, value);
        for (const key of Object.keys(update.$unset || {})) {
            const parts = key.split('.');
            delete parts.slice(0, -1).reduce((value, part) => value[part], row)[parts.at(-1)];
        }
        writes++;
        return structuredClone(row);
    };
    const hyUser = { findOne: filter => ({ populate() { return this; }, then(resolve) {
        return Promise.resolve(filter.subscriptionToken === TOKEN || filter.userId === user.userId ? user : null).then(resolve);
    } }) };
    let marzban;
    Module._load = function (request, parent, isMain) {
        if (/\/utils\/logger$/.test(request)) return logger;
        if (/\/config(?:\.js)?$/.test(request)) return { BASE_URL: 'http://panel.example.test' };
        if (/\/services\/cacheService$/.test(request)) return cache;
        if (/\/models\/hyUserModel$/.test(request)) return hyUser;
        if (/\/services\/cryptoService$/.test(request)) return { decrypt: () => SECRET };
        if (/\/services\/uaStatsService$/.test(request)) return { track() {} };
        if (/\/utils\/rateLimiters$/.test(request)) return { subscriptionLimiter: (_req, _res, next) => next() };
        if (/\/services\/sshPoolService$/.test(request)) return { reloadSettings: async () => {} };
        if (/\/modules\/l2tpActiveHostProvider$/.test(request)) return { l2tpActiveHostProvider: { getActiveHost: () => null } };
        if (request === '../../../index') return { reloadSettings: async () => marzban.invalidate() };
        if (parent?.filename.endsWith('/routes/panel/settings.js') && request === '../../services/realityGuardService') return {};
        if (/\/services\/hwidDeviceService$/.test(request)) return { resolveMode: () => 'off', effectiveDeviceLimit: () => 0 };
        if (/\/services\/(homepageService|webhookService|syncService|updateService)$/.test(request)) return {};
        return originalLoad.call(this, request, parent, isMain);
    };
    try {
        const app = express();
        app.use(express.urlencoded({ extended: true }));
        app.use('/api', require('../src/routes/subscription'));
        marzban = require('../src/routes/marzbanCompat');
        app.use(marzban);
        app.use('/panel', (req, res, next) => {
            req.session = fakeSession;
            res.locals.t = key => translate('en', key);
            next();
        }, requirePanelCsrf, require('../src/routes/panel/settings'));
        directory = await mkdtemp(path.join(os.tmpdir(), 'happ-geo-'));
        socketPath = path.join(directory, 'http');
        server = app.listen(socketPath);
        await once(server, 'listening');
    } catch (error) {
        Module._load = originalLoad;
        throw error;
    }
});

after(async () => {
    Module._load = originalLoad;
    if (server?.listening) await new Promise(resolve => server.close(resolve));
    if (directory) await rm(directory, { recursive: true, force: true });
});

function request(url, ua, form) {
    const headers = { host: 'panel.example.test', 'user-agent': ua };
    if (form !== undefined) Object.assign(headers, {
        origin: 'http://panel.example.test', 'content-type': 'application/x-www-form-urlencoded',
        'content-length': Buffer.byteLength(form),
    });
    return new Promise((resolve, reject) => {
        const req = http.request({ socketPath, path: url, agent: false, method: form === undefined ? 'GET' : 'POST', headers }, res => {
            const body = [];
            res.on('data', chunk => body.push(chunk));
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(body).toString() }));
            res.on('error', reject);
        });
        req.on('error', reject);
        req.end(form);
    });
}

function post(prefix, fields) {
    return request('/panel/settings', 'fixture', new URLSearchParams({ _csrf: fakeSession.panelCsrfToken,
        [`_${prefix}Settings`]: '1', [`${prefix}.enabled`]: 'on', ...fields }).toString());
}

function profile(response, scheme = 'happ') {
    assert.equal(response.status, 200, response.body);
    const prefix = `${scheme}://routing/onadd/`;
    assert.ok(response.headers.routing?.startsWith(prefix));
    if (response.headers['content-type'].startsWith('text/plain')) {
        assert.equal(response.body.split('\n')[0], response.headers.routing);
    } else {
        assert.ok(Array.isArray(JSON.parse(response.body)));
    }
    return JSON.parse(Buffer.from(response.headers.routing.slice(prefix.length), 'base64').toString());
}

function assertSaved(response) {
    assert.equal(response.status, 302, response.body);
    assert.match(response.headers.location, /^\/panel\/settings\?message=/);
}

test('general and iOS geo saves version only the effective Happ profile cache', async t => {
    reset();
    t.mock.method(Date, 'now', () => NOW * 1000);
    const beforeAndroid = profile(await request(nativeUrl, ANDROID));
    const beforeIos = profile(await request(nativeUrl, IOS));
    assert.equal(lastRead.hit, false);
    assert.equal(beforeAndroid.LastUpdated, undefined);
    assert.equal(beforeIos.UseChunkFiles, undefined);
    const beforeIncy = profile(await request(nativeUrl, 'Incy/1.0 iOS'), '');
    assert.equal((await request(nativeUrl, 'curl/8')).headers.routing, undefined);

    const general = { 'routing.geoipUrl': ` ${IP_URL} `, 'routing.geositeUrl': '', 'routing.useChunkFiles': 'on',
        'routing.geoSettings': '1' };
    assertSaved(await post('routing', general));
    assert.equal(fullEvictions, 0);
    assert.equal(row.routing.geoipUrl, IP_URL);
    assert.equal(row.routing.geoLastUpdated, NOW);
    assert.equal(row.routingIos.geoLastUpdated, undefined);
    const android = profile(await request(nativeUrl, ANDROID));
    const androidKey = lastRead.key;
    assert.equal(lastRead.hit, false);
    assert.equal(android.Geoipurl, IP_URL);
    assert.equal(android.Geositeurl, undefined);
    assert.equal(android.UseChunkFiles, 'true');
    assert.equal(android.LastUpdated, String(NOW));
    assert.equal(android['routing-geo-update-interval'], undefined);
    assert.deepEqual(profile(await request(compatUrl, IOS)), beforeIos);
    assert.equal(lastRead.hit, true);
    assert.deepEqual(profile(await request(nativeUrl, 'Incy/1.0 iOS'), ''), beforeIncy);
    assert.equal(lastRead.hit, true);
    const other = await request(nativeUrl, 'curl/8');
    for (const key of ['routing', 'geoipurl', 'geositeurl', 'usechunkfiles', 'lastupdated', 'routing-geo-update-interval']) {
        assert.equal(other.headers[key], undefined);
    }
    assert.equal(lastRead.hit, true);

    assertSaved(await post('routing', general));
    assert.deepEqual(profile(await request(nativeUrl, ANDROID)), android);
    assert.deepEqual(lastRead, { hit: true, key: androidKey });

    assertSaved(await post('routingIos', { 'routingIos.geositeUrl': SITE_URL, 'routingIos.geoSettings': '1' }));
    assert.equal(row.routingIos.geoLastUpdated, NOW);
    const ios = profile(await request(compatUrl, IOS));
    assert.equal(lastRead.hit, false);
    assert.equal(ios.Geoipurl, undefined);
    assert.equal(ios.Geositeurl, SITE_URL);
    assert.equal(ios.LastUpdated, String(NOW));
    assert.equal(ios.UseChunkFiles, undefined);
    assert.deepEqual(profile(await request(nativeUrl, ANDROID)), android);
    assert.deepEqual(lastRead, { hit: true, key: androidKey });
    assert.deepEqual(profile(await request(nativeUrl, IOS)), ios);
    assert.equal(lastRead.hit, true);
    assert.deepEqual(profile(await request(`${nativeUrl}?format=xray-json`, IOS)), ios);

    assertSaved(await post('routing', { 'routing.geoipUrl': '', 'routing.useChunkFiles': 'on', 'routing.geoSettings': '1' }));
    const cleared = profile(await request(nativeUrl, ANDROID));
    assert.equal(lastRead.hit, false);
    assert.equal(cleared.Geoipurl, undefined);
    assert.equal(cleared.UseChunkFiles, 'true');
    assert.equal(cleared.LastUpdated, String(NOW + 1));
    assertSaved(await post('routing', { 'routing.geoSettings': '1' }));
    const unchecked = profile(await request(nativeUrl, ANDROID));
    assert.equal(lastRead.hit, false);
    assert.equal(unchecked.UseChunkFiles, undefined);
    assert.equal(unchecked.LastUpdated, String(NOW + 2));
    assert.deepEqual(profile(await request(nativeUrl, IOS)), ios);
    assert.equal(lastRead.hit, true);

    assertSaved(await post('routingIos', { 'routingIos.enabled': '' })); // old form, no geo controls
    assert.equal(row.routingIos.geositeUrl, SITE_URL);
    assert.equal(row.routingIos.geoLastUpdated, NOW);
    assert.deepEqual(profile(await request(nativeUrl, IOS)), unchecked);
    assert.equal(lastRead.hit, true);
    assertSaved(await post('routing', { 'routing.enabled': '' }));
    assert.equal((await request(nativeUrl, IOS)).headers.routing, 'happ://routing/off');
    assert.equal((await request(nativeUrl, 'Incy/1.0 iOS')).headers.routing, undefined);
});

test('concurrent geo changes serialize and checkbox-off on legacy is stable', async t => {
    reset();
    t.mock.method(Date, 'now', () => NOW * 1000);
    assertSaved(await post('routing', { 'routing.geoSettings': '1', 'routing.geoipUrl': '', 'routing.geositeUrl': '' }));
    assert.equal(row.routing.geoLastUpdated, undefined);
    assert.equal(row.routing.useChunkFiles, undefined);
    await Promise.all([
        Settings.update({ 'routing.geoipUrl': IP_URL }),
        Settings.update({ 'routing.geositeUrl': SITE_URL }),
        Settings.update({ 'routingIos.useChunkFiles': true }),
    ]);
    assert.ok(conflicts >= 1, 'two concurrent general writes must overlap and one must retry');
    assert.equal(row.routing.geoipUrl, IP_URL);
    assert.equal(row.routing.geositeUrl, SITE_URL);
    assert.equal(row.routing.geoLastUpdated, NOW + 1);
    assert.equal(row.routingIos.geoLastUpdated, NOW);
});

test('DNS and rule changes still refresh generated subscription bodies', async () => {
    reset();
    const clash = 'Clash.Meta/1.18.0';
    assert.equal((await request(nativeUrl, clash)).status, 200);
    const oldKey = lastRead.key;
    const oldIos = profile(await request(nativeUrl, IOS));
    const rule = { action: 'direct', type: 'domain_suffix', value: 'example.test', enabled: true };
    const fields = {
        'routing.dns.domestic': '1.1.1.1',
        'routing.dns.doh': 'https://dns.google/dns-query',
        'routing.rulesJson': JSON.stringify([rule]),
    };
    assertSaved(await post('routing', fields));
    const updated = await request(nativeUrl, clash);
    assert.equal(lastRead.hit, false);
    assert.notEqual(lastRead.key, oldKey);
    assert.equal(updated.status, 200);
    assert.equal(updated.headers.routing, undefined);
    assert.match(updated.body, /https:\/\/dns\.google\/dns-query/);
    assert.match(updated.body, /DOMAIN-SUFFIX,example\.test,DIRECT/);
    assert.equal(row.routing.geoLastUpdated, undefined);
    assert.deepEqual(profile(await request(nativeUrl, IOS)), oldIos);
    assert.equal(lastRead.hit, true);
    assertSaved(await post('routing', { ...fields, 'routing.rulesJson': JSON.stringify([{ ...rule, comment: 'UI only' }]) }));
    assert.equal((await request(nativeUrl, clash)).body, updated.body);
    assert.equal(lastRead.hit, true);
});

test('invalid geo URLs refuse the whole form without writes or cache eviction', async () => {
    reset();
    for (const value of ['http://geo.example.test/ip.dat', '/geoip.dat', 'https://', 'https:///geo.example.test/file',
        'https://a:b@geo.example.test/ip.dat', 'https://geo.example.test/with\na-break']) {
        const response = await post('routing', { 'routing.geoipUrl': value, 'routing.enabled': '' });
        assert.equal(response.status, 302);
        assert.match(decodeURIComponent(response.headers.location), /\?error=.*HTTPS/);
    }
    const duplicate = await request('/panel/settings', 'fixture', new URLSearchParams([
        ['_csrf', fakeSession.panelCsrfToken], ['_routingIosSettings', '1'],
        ['routingIos.geositeUrl', SITE_URL], ['routingIos.geositeUrl', SITE_URL],
    ]).toString());
    assert.match(decodeURIComponent(duplicate.headers.location), /\?error=.*HTTPS/);
    assert.equal(writes, 0);
    assert.equal(row.routing.enabled, true);
    assert.equal(fullEvictions, 0);
});

test('both settings partials render saved controls and labels in EN, RU and ZH', async () => {
    for (const lang of Object.keys(locales)) {
        for (const [prefix, template] of [['routing', 'routing'], ['routingIos', 'routing-ios']]) {
            const html = await ejs.renderFile(path.join(__dirname, `../views/partials/settings/${template}.ejs`), {
                settings: { [prefix]: { enabled: true, geoipUrl: `${IP_URL}?a=1&b=2`, useChunkFiles: true } },
                t: key => translate(lang, key), csrfToken: fakeSession.panelCsrfToken,
            });
            assert.ok(html.includes(`name="${prefix}.geoSettings"`));
            assert.ok(html.includes(`name="${prefix}.geoipUrl"`));
            assert.ok(html.includes(`${IP_URL}?a=1&amp;b=2`));
            assert.ok(html.includes(`name="${prefix}.geositeUrl"`));
            assert.match(html, new RegExp(`name="${prefix}\\.useChunkFiles"[^>]*\\bchecked\\b`));
            for (const key of ['settings.routingGeoTitle', 'settings.routingGeoHint', 'settings.routingUseChunkFiles']) {
                const copy = translate(lang, key);
                assert.ok(copy?.length && html.includes(ejs.escapeXML(copy)), `${lang} ${prefix} ${key}`);
            }
        }
    }
});
