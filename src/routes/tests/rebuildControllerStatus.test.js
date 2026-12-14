'use strict';

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const test = require('node:test');
const { runInNewContext } = require('node:vm');
const loggerPath = require.resolve('../../utils/logger');
require.cache[loggerPath] = { exports: { error() {}, warn() {}, info() {}, debug() {} } };
const ejs = require('ejs');
const express = require('express');
const { Types: { ObjectId } } = require('mongoose');
const applyProjection = require('mongoose/lib/helpers/projection/applyProjection');
const requireAuth = require('../../middleware/auth');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const ApiKey = require('../../models/apiKeyModel');
const { i18nMiddleware, t: translate } = require('../../middleware/i18n');
const transport = require('../../services/rebuildTransport');
const { pathGroupFor } = require('../../services/rebuildPathGroup');
const { request } = require('../../services/tests/helpers/rebuildPanelRequest');
const release = require('../../../package.json').version;
const nodes = require('../nodes');

test.after(() => require('../../services/sshPoolService').closeAll());

const [source, peer, group] = Array.from({ length: 3 }, () => new ObjectId());
const nodeId = String(source);
const path = `/api/nodes/${nodeId}/path-controller`;
const identity = { machineId: 'a'.repeat(32), sshHostKeySha256: 'b'.repeat(64) };
const privateMarker = 'synthetic-private-controller-diagnostic';
const admin = { authenticated: true };
const dto = (status, expected = true, installedRelease = null, applicable = true) =>
    ({ applicable, expected, status, release: installedRelease });

function fixture(t) {
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (previous === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = previous;
    });
    const applied = { _id: group, portalNode: source, bridgeNode: peer, active: true,
        dualStack: true, returnDelaySec: 10, rebuildApplyEpoch: 'c'.repeat(32) };
    applied.rebuildAppliedPathGroup = { ...pathGroupFor(applied), returnDelaySec: 10 };
    const state = {
        node: { _id: source, type: 'xray', active: true, cascadeRole: 'portal',
            ip: '192.0.2.10', ssh: { port: 22, username: 'root', password: privateMarker }, ...identity },
        applied,
        observed: { release, config: { private: privateMarker }, running: true, enabled: true,
            bootId: privateMarker, generation: privateMarker },
    };
    const calls = [];
    const project = (doc, options) => {
        assert.equal(options.readPreference, 'primary');
        assert.equal(options.readConcern.level, 'majority');
        return applyProjection(doc, { _id: 1, ...options.projection });
    };
    t.mock.method(Node.collection, 'findOne', async (filter, options) => {
        calls.push('node');
        assert.equal(String(filter._id), nodeId);
        return state.node && project(state.node, options);
    });
    t.mock.method(Link.collection, 'find', (filter, options) => {
        calls.push('links');
        assert.deepEqual(filter, { 'rebuildAppliedPathGroup.sourceNodeId': nodeId });
        return { toArray: async () => state.applied?.rebuildAppliedPathGroup?.sourceNodeId === nodeId
            ? [project(state.applied, options)] : [] };
    });
    for (const model of [Node, Link]) for (const method of ['insertOne', 'updateOne', 'replaceOne', 'findOneAndUpdate', 'deleteOne']) {
        t.mock.method(model.collection, method, async () => { calls.push(method); throw new Error(privateMarker); });
    }
    t.mock.method(transport, 'createMainApplyTransport', (card, pins, verify) => {
        calls.push('open');
        assert.equal(String(card._id), nodeId);
        assert.deepEqual(pins, identity);
        assert.equal(card.ssh.password, privateMarker);
        return {
            async attest() { calls.push('attest'); await verify(); if (state.attestError) throw state.attestError; },
            pathController() {
                return {
                    async inspect() {
                        calls.push('inspect');
                        await verify();
                        state.duringInspect?.();
                        if (state.inspectError) throw state.inspectError;
                        return state.observed;
                    },
                };
            },
            async close() { calls.push('close'); if (state.closeError) throw state.closeError; },
        };
    });
    const app = express();
    app.use('/api/nodes', requireAuth, nodes);
    async function get(url = path, options = { session: admin }) {
        const result = await request(app, url, { method: 'GET', ...options });
        assert.equal(result.body.includes(privateMarker), false);
        const json = result.headers['content-type']?.includes('application/json') ? JSON.parse(result.body) : undefined;
        return { status: result.status, headers: result.headers, json };
    }
    const ssh = () => calls.filter(call => !['node', 'links'].includes(call));
    return { state, calls, get, ssh };
}

const check = async (get, body) => {
    const result = await get();
    assert.equal(result.status, 200);
    assert.equal(result.headers['cache-control'], 'no-store');
    assert.deepEqual(result.json, body);
};

const failure = (code, detail) => Object.assign(new Error(privateMarker), { code, detail });

test('mounted node controller read uses the pinned source and publishes only health, release and expectation', async t => {
    const { state, get, ssh } = fixture(t);
    await check(get, dto('running', true, release));
    state.node.cascadeRole = 'relay';
    state.observed.running = false;
    await check(get, dto('stopped', true, release));
    assert.deepEqual(ssh(), ['open', 'attest', 'inspect', 'close', 'open', 'attest', 'inspect', 'close']);
});

test('legacy installs are visible without an applied group and verified absence remains distinct', async t => {
    const { state, get } = fixture(t);
    const applied = state.applied.rebuildAppliedPathGroup;
    delete state.applied.rebuildAppliedPathGroup;
    delete state.observed.release;
    await check(get, dto('running', false, 'legacy'));
    state.observed.release = 'legacy';
    await check(get, dto('running', false, 'legacy'));
    state.observed.release = '1.6.59';
    await check(get, dto('running', false, '1.6.59'));
    state.observed = { config: null, release: null, running: false, enabled: false };
    await check(get, dto('missing', false));
    state.applied.rebuildAppliedPathGroup = applied;
    state.applied.portalNode = peer;
    state.applied.rebuildDelete = true;
    await check(get, dto('missing'));
    delete state.observed.release;
    await check(get, dto('missing'));
});

test('card applicability and failures never turn missing authorization or an unsafe reply into absence', async t => {
    const { state, get, ssh } = fixture(t);
    state.node.cascadeRole = 'bridge';
    await check(get, dto('not-applicable', false, null, false));
    state.node.cascadeRole = 'portal';
    state.node.useCustomConfig = true;
    await check(get, dto('not-applicable', false, null, false));
    state.node.useCustomConfig = false;
    delete state.node.sshHostKeySha256;
    await check(get, dto('unverified'));
    assert.deepEqual(ssh(), []);
    Object.assign(state.node, identity);
    state.attestError = failure('REBUILD_L2TP_SSH_CONNECT_FAILED');
    await check(get, dto('unverified'));
    assert.deepEqual(ssh(), ['open', 'attest', 'close']);
    state.attestError = undefined;
    state.inspectError = failure('REBUILD_PATH_CONTROLLER_UNAVAILABLE', 'identity');
    await check(get, dto('unverified'));
    state.inspectError = failure('REBUILD_PATH_CONTROLLER_UNAVAILABLE', 'foreign');
    await check(get, dto('unavailable'));
    state.inspectError = undefined;
    state.observed.release = privateMarker;
    await check(get, dto('unavailable'));
    state.observed = { release: null, config: null, running: true, enabled: false };
    await check(get, dto('unavailable'));
    state.observed.running = false;
    state.closeError = failure('CLOSE_FAILED');
    await check(get, dto('unavailable'));
});

test('concurrent pin or credential changes invalidate an otherwise conclusive read', async t => {
    const { state, get, ssh } = fixture(t);
    state.duringInspect = () => { state.node.ssh = { ...state.node.ssh, password: 'changed-fixture' }; };
    await check(get, dto('unverified'));
    assert.deepEqual(ssh(), ['open', 'attest', 'inspect', 'close']);
});

test('node controller read requires authenticated nodes:read and rejects malformed IDs and Classic', async t => {
    const { state, get, calls } = fixture(t);
    assert.equal((await get(path, {})).status, 401);
    const key = { scopes: ['nodes:write'], keyPrefix: 'fixture', allowedIPs: [], rateLimit: 10 };
    t.mock.method(ApiKey, 'findByKey', async () => key);
    t.mock.method(ApiKey, 'findByIdAndUpdate', async () => {});
    t.mock.method(require('../../services/cacheService'), 'checkApiKeyRateLimit', async () => ({ allowed: true, limit: 10, remaining: 9 }));
    const options = { headers: { 'x-api-key': 'fixture-api-key' } };
    assert.equal((await get(path, options)).status, 403);
    assert.equal((await get('/api/nodes/123456789012/path-controller')).status, 400);
    process.env.C3_REBUILD_ENABLED = 'false';
    assert.equal((await get()).status, 404);
    assert.deepEqual(calls, []);
    process.env.C3_REBUILD_ENABLED = 'true';
    key.scopes = ['nodes:read'];
    assert.equal((await get(path, options)).status, 200);
    state.node = null;
    assert.equal((await get()).status, 404);
});

test('mounted node form exposes the read only on eligible Rebuild cards and performs no SSH on render', async t => {
    const { ssh } = fixture(t);
    const [settings, cache] = [require('../../models/settingsModel'), require('../../services/cacheService')];
    const node = new Node({ _id: source, type: 'xray', active: true, cascadeRole: 'portal', name: 'fixture', ip: '192.0.2.10' });
    const chain = value => ({ select() { return this; }, populate() { return this; }, lean() { return this; },
        sort() { return this; }, then(onValue, onError) { return Promise.resolve(value).then(onValue, onError); } });
    t.mock.method(Node, 'findById', () => chain(node));
    t.mock.method(Node, 'find', () => chain([]));
    t.mock.method(Link, 'find', () => chain([]));
    t.mock.method(settings, 'get', async () => ({}));
    t.mock.method(cache, 'getGroups', async () => []);
    const app = express();
    app.set('views', resolve(__dirname, '../../../views'));
    app.set('view engine', 'ejs');
    app.use(i18nMiddleware);
    app.use('/panel', require('../panel/helpers').requireAuth, (_req, res, next) => {
        res.locals.c3Rebuild = process.env.C3_REBUILD_ENABLED === 'true';
        next();
    }, require('../panel/nodes'));
    for (const [rebuild, role, visible] of [['true', 'portal', true], ['true', 'bridge', false], ['false', 'portal', false]]) {
        process.env.C3_REBUILD_ENABLED = rebuild;
        node.cascadeRole = role;
        const page = await request(app, `/panel/nodes/${nodeId}`, { method: 'GET', session: admin });
        assert.equal(page.status, 200);
        assert.equal(page.body.includes('data-path-controller data-node-id='), visible);
    }
    assert.deepEqual(ssh(), []);
});

test('rendered card refreshes legacy, current, missing and unverified status in RU and EN with English fallback', async t => {
    const { state, get, ssh } = fixture(t);
    const root = resolve(__dirname, '../../..');
    const render = (lang, enabled) => ejs.renderFile(resolve(root, 'views/node-form.ejs'), {
        t: key => translate(key, lang), lang, pathControllerEnabled: enabled, csrfToken: '',
        node: { _id: source, type: 'xray', active: true, cascadeRole: 'portal' },
        error: null, groups: [], candidateNodes: [], cascadeLinks: [], panelDomain: '', lastInitScript: '', baseUrl: '',
    });
    assert.doesNotMatch(await render('en', false), /data-path-controller/);
    for (const lang of ['ru', 'en', 'zh-CN']) {
        const copy = key => translate(`nodes.pathController.${key}`, lang === 'ru' ? 'ru' : 'en');
        const page = await render(lang, true);
        const section = page.match(/<section[^>]*data-path-controller[^>]*>[\s\S]*?<\/section>/)?.[0];
        assert.ok(section);
        const asset = page.match(/<script src="(\/js\/rebuild-path-controller-card\.js)\?v=[^"]+" defer>/)?.[1];
        assert.ok(asset);
        assert.ok(section.includes(copy('title')) && section.includes(copy('refresh')));
        assert.match(section, /<button type="button"[^>]*data-controller-refresh/);
        const attr = name => section.match(new RegExp(`\\bdata-${name}="([^"]+)"`))?.[1];
        const dataset = Object.fromEntries(['loading', 'running', 'stopped', 'missing', 'missingExpected', 'unverified',
            'unavailable', 'legacy'].map(key => [key, attr(key.replace(/[A-Z]/g, ch => `-${ch.toLowerCase()}`))]));
        assert.deepEqual(dataset, Object.fromEntries(Object.keys(dataset).map(key => [key, copy(key)])));
        const status = { dataset };
        const version = {};
        const releaseField = { querySelector: selector => selector === 'bdi' ? version : null };
        const refresh = { addEventListener(event, listener) { assert.equal(event, 'click'); this.click = listener; } };
        const children = { '[data-controller-status]': status, '[data-controller-release]': releaseField,
            '[data-controller-refresh]': refresh };
        const card = { dataset: { nodeId: attr('node-id') }, querySelector: selector => children[selector] };
        const requests = [];
        let pending;
        state.observed = { config: {}, running: true, enabled: true };
        state.attestError = undefined;
        runInNewContext(readFileSync(resolve(root, `public${asset}`), 'utf8'), {
            document: { querySelector: selector => selector === '[data-path-controller]' ? card : null },
            fetch(url, options) {
                requests.push(url);
                assert.equal(url, path);
                assert.equal(options.method, 'GET');
                assert.equal(options.cache, 'no-store');
                assert.equal(options.credentials, 'same-origin');
                return pending = get(url).then(result => ({ ok: result.status === 200, json: () => result.json }));
            },
        });
        assert.equal(status.textContent, copy('loading'));
        assert.equal(refresh.disabled, true);
        await refresh.click(); // A click during the first GET must not dispatch a second one.
        await pending;
        await new Promise(setImmediate);
        assert.equal(requests.length, 1);
        assert.equal(status.textContent, copy('running'));
        assert.equal(version.textContent, copy('legacy'));
        assert.equal(releaseField.hidden, false);

        state.observed = { ...state.observed, release, running: false };
        await refresh.click();
        assert.equal(status.textContent, copy('stopped'));
        assert.equal(version.textContent, release);
        state.observed = { config: null, release: null, running: false, enabled: false };
        await refresh.click();
        assert.equal(status.textContent, copy('missingExpected'));
        assert.equal(releaseField.hidden, true);
        assert.equal(version.textContent, '');
        state.attestError = failure('REBUILD_L2TP_SSH_CONNECT_FAILED');
        await refresh.click();
        assert.equal(status.textContent, copy('unverified'));
        assert.equal(releaseField.hidden, true);
        assert.equal(refresh.disabled, false);
        assert.equal(requests.length, 4);
    }
    assert.ok(ssh().every(call => ['open', 'attest', 'inspect', 'close'].includes(call)));
});
