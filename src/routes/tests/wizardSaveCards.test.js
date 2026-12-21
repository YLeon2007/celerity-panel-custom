'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const express = require('express');
const { escapeXML } = require('ejs');
const { issuePanelCsrfToken } = require('../panel/csrf');
const { i18nMiddleware } = require('../../middleware/i18n');
const { cards } = require('../../services/tests/helpers/setupIdentityFixture');

async function mount(t, { rebuild }) {
    const id = 'a'.repeat(24);
    const hyId = 'b'.repeat(24);
    const setTimeout = global.setTimeout;
    t.mock.method(global, 'setTimeout', (fn, ms, ...args) => {
        const timer = setTimeout(fn, ms, ...args);
        return ms === 600000 ? timer.unref() : timer;
    });
    const state = { rows: new Map(), deployment: { completed: false }, reads: [], missingReadback: false, ssh: 0 };
    const silent = { info() {}, warn() {}, error() {} };
    let underFence = false;
    const query = read => ({
        read(pref) { assert.equal(pref, 'primary'); return this; },
        readConcern(level) { assert.equal(level, 'majority'); return this; },
        maxTimeMS(ms) { assert.equal(ms, 5000); return this; },
        select() { return this; }, populate() { return this; }, sort() { return this; }, lean() { return this; },
        then(resolve, reject) { return Promise.resolve().then(read).then(resolve, reject); },
    });
    const remote = () => { state.ssh++; throw new Error('unexpected Setup or SSH'); };
    const Node = class {
        constructor(row) { Object.assign(this, row, { _id: row.type === 'hysteria' ? hyId : id }); }
        async save(options) {
            assert.equal(underFence, true);
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            state.rows.set(this._id, { ...this, updatedAt: new Date() });
            return this;
        }
        static findOne({ ip, type }) {
            return query(() => [...state.rows.values()].find(card => card.ip === ip && card.type === type));
        }
        static findById(id) {
            return query(() => { state.reads.push(id); return !state.missingReadback && state.rows.get(id); });
        }
        static find() { return query(() => [...state.rows.values()]); }
        static create() { assert.fail('unfenced card creation'); }
    };
    Object.assign(Node, cards(id => state.rows.get(id)));
    const Settings = {
        get: async () => ({ deployment: state.deployment }),
        findById: () => query(() => ({ deployment: state.deployment })),
        async update(update) {
            for (const [key, value] of Object.entries(update)) state.deployment[key.slice('deployment.'.length)] = value;
        },
        async updateOne(filter, { $set }, options) {
            assert.ok(underFence);
            assert.equal(filter._id, 'settings');
            assert.deepEqual(filter['deployment.completed'], { $ne: true });
            assert.deepEqual(options.writeConcern, { w: 'majority' });
            state.deployment = { completed: $set['deployment.completed'], profile: $set['deployment.profile'],
                completedAt: $set['deployment.completedAt'] };
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    };
    const route = require.resolve('../panel/wizard');
    const helpersPath = require.resolve('../panel/helpers');
    const nodesPath = require.resolve('../panel/nodes');
    const identityPath = require.resolve('../../services/nodeSetupIdentity');
    const previous = new Map([route, helpersPath, nodesPath, identityPath].map(key => [key, require.cache[key]]));
    for (const key of previous.keys()) delete require.cache[key];
    t.after(() => { for (const [key, prior] of previous) { delete require.cache[key]; if (prior) require.cache[key] = prior; } });
    const original = Module._load;
    const fixtures = {
        config: { BASE_URL: 'http://panel.local', SESSION_SECRET: 'fixture-only' },
        mode: { isRebuildEnabled: () => rebuild, isRelayReserveEnabled: () => false },
        crypto: { encrypt: () => 'fixture-encrypted', generateNodeSecret: () => 'fixture', generateX25519KeysLocal: () => ({}) },
        setup: { generateAgentToken: () => 'fixture', setupNode: remote },
    };
    t.mock.method(Module, '_load', function (name, parent, ...args) {
        if (name === 'ssh2') return { Client: remote };
        if (name.endsWith('/config')) return fixtures.config;
        if (name.endsWith('/logger')) return silent;
        const deps = [route, nodesPath].includes(parent?.filename) ? {
            '../../models/hyNodeModel': Node, '../../models/hyUserModel': {}, '../../models/serverGroupModel': {},
            '../../models/cascadeLinkModel': { find: () => query(() => []), countDocuments: async () => 0 },
            '../../models/settingsModel': Settings, '../../services/rebuildMode': fixtures.mode,
            '../../services/cryptoService': fixtures.crypto, '../../services/syncService': { finishXraySetup: remote },
            '../../services/sshKeyService': {}, '../../services/nodeSetup': fixtures.setup,
            '../../services/xrayNodeAutoSetup': { setupXrayForRole: remote },
            '../../services/nodeSSH': remote,
            '../../services/rebuildRelayRoleGuard': { withNodeWriterFence: async fn => {
                underFence = rebuild;
                try { return await fn(rebuild ? { writeConcern: { w: 'majority' } } : {}, async () => {}); }
                finally { underFence = false; }
            }, assertRelaySetupAllowed: async () => {}, describeRoleError: () => null },
            '../../services/rebuildLocks': { withNodes: (_ids, fn) => fn() },
            '../../utils/helpers': { getActiveGroups: async () => [], invalidateNodesCache: async () => {} },
        } : parent?.filename === helpersPath ? {
            multer: () => ({}), '../../models/settingsModel': Settings,
            '../../services/cryptoService': {}, '../../services/totpService': {}, '../../classicSettings': { stateDirectory: __dirname },
            '../../utils/helpers': {}, '../../services/rebuildMode': fixtures.mode,
        } : parent?.filename === identityPath ? { '../models/hyNodeModel': Node } : {};
        return Object.hasOwn(deps, name) ? deps[name] : original.call(this, name, parent, ...args);
    });
    const router = require(route);
    const nodes = require(nodesPath);
    const { requireAuth, requireOnboarding } = require(helpersPath);
    const session = { authenticated: true, adminUsername: 'fixture' };
    const csrf = issuePanelCsrfToken({ session });
    const app = express();
    app.set('views', path.resolve(__dirname, '../../../views'));
    app.set('view engine', 'ejs');

    app.use(express.urlencoded({ extended: false }), (req, res, next) => {
        Object.defineProperty(req, 'ip', { value: '192.0.2.10' });
        if (req.get('X-Fixture-Session')) {
            req.session = session;
            req.sessionID = 'fixture';
            res.locals.csrfToken = csrf;
        }
        res.locals.c3Rebuild = rebuild;
        next();
    });
    app.use(i18nMiddleware);
    app.use('/panel', requireAuth, router);
    app.use('/panel', requireAuth, requireOnboarding, nodes);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wizard-'));
    const socketPath = path.join(dir, 's');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => { await new Promise(resolve => server.close(resolve)); fs.rmSync(dir, { recursive: true }); });
    const request = (uri, body, { authenticated = true, origin = 'http://panel.local', lang = 'en' } = {}) => new Promise((resolve, reject) => {
        const headers = { host: 'panel.local', origin, 'accept-language': lang };
        if (authenticated) headers['X-Fixture-Session'] = 'yes';
        if (body) headers['content-type'] = 'application/x-www-form-urlencoded';
        const req = http.request({ socketPath, path: uri, method: body ? 'POST' : 'GET', headers, agent: false }, res => {
            let text = '';
            res.setEncoding('utf8');
            res.on('data', chunk => { text += chunk; });
            res.on('end', () => resolve({ text, location: res.headers.location, status: res.statusCode }));
        });
        req.setTimeout(3000, () => req.destroy(new Error('wizard fixture timed out')));
        req.on('error', reject);
        req.end(body && new URLSearchParams(body).toString());
    });
    return { id, hyId, state, csrf, request };
}

const wizard = '/panel/wizard/self-host';
const submission = { installXray: 'on', 'ssh.ip': 'node.fixture.invalid', 'ssh.password': 'synthetic' };

test('Rebuild saves inactive unpinned cards and finishes onboarding without Setup', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    const card = `/panel/nodes/${id}`;
    assert.equal((await request(card)).location, '/panel/wizard');
    const form = await request(wizard);
    assert.equal(form.status, 200);
    assert.match(form.text, /Save cards without installing/);
    assert.match(form.text, /name="selfHostAction" value="save-cards"/);
    assert.ok(form.text.includes(`name="_csrf" value="${csrf}"`));
    assert.doesNotMatch(form.text, /Install &amp; Continue/);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const { wizard: strings } = require(`../../locales/${lang}.json`);
        const translated = await request(wizard, null, { lang });
        assert.equal(translated.status, 200);
        assert.ok(translated.text.includes(escapeXML(strings.prepareCardsHint)), lang);
    }
    const body = { ...submission, selfHostAction: 'save-cards', trustOnFirstUse: 'true' };
    assert.equal((await request(wizard, body, { authenticated: false })).location, '/panel/login');
    assert.equal((await request(wizard, body)).status, 403);
    body._csrf = csrf;
    assert.equal((await request(wizard, body, { origin: 'http://other.invalid' })).status, 403);
    const retired = await request(wizard, { ...body, selfHostAction: 'setup-pinned' });
    assert.match(decodeURIComponent(retired.location), /This wizard action is unavailable/);
    assert.equal(state.rows.size, 0);
    const saved = await request(wizard, body);
    assert.equal(saved.location, card);
    assert.deepEqual(state.reads, [id]);
    assert.deepEqual([state.deployment.completed, state.deployment.profile], [true, 'self-host']);
    assert.equal(state.rows.get(id).active, false);
    for (const key of ['machineId', 'sshHostKeySha256', 'setupIdentityTrustSource']) assert.equal(state.rows.get(id)[key], undefined);
    const opened = await request(saved.location);
    assert.equal(opened.status, 200, opened.status === 500 ? opened.text.slice(0, 180) : 'open saved card');
    const setup = opened.text.match(/<button[^>]*\bid="btnSetup"[^>]*>/)?.[0] ?? '';
    assert.ok(setup.includes(`data-setup-node="${id}"`));
    assert.doesNotMatch(setup, /\bdisabled\b/);
    assert.match(opened.text, /id="setupIdentityDialog"/);
    assert.doesNotMatch(opened.text, /fixture-encrypted/);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const { errors } = require(`../../locales/${lang}.json`);
        const translated = await request(card, null, { lang });
        assert.equal(translated.status, 200);
        for (const code of ['SETUP_IDENTITY_LOCK_REQUIRED', 'SETUP_IDENTITY_LINKED', 'SETUP_IDENTITY_CLASSIC_LINKED']) {
            assert.ok(errors[code], `${lang}: explicit locale entry for ${code}`);
            assert.ok(translated.text.includes(escapeXML(JSON.stringify(code) + ':' + JSON.stringify(errors[code]))), `${lang}: ${code}`);
        }
    }
    const setupState = await request(`${card}/setup-identity`);
    assert.equal(setupState.status, 200);
    const current = JSON.parse(setupState.text);
    assert.equal(current.status, 'unbound');
    assert.deepEqual(current.endpoint, { host: submission['ssh.ip'], port: 22, username: 'root' });
    assert.match(current.cardTag, /^"[a-f0-9]{64}"$/);
    assert.equal(state.ssh, 0);
});

test('Rebuild saves both cards at the selected endpoint and redirects to the node list', async t => {
    const { request, state, id, hyId, csrf } = await mount(t, { rebuild: true });
    const result = await request(wizard, { ...submission, selfHostAction: 'save-cards', _csrf: csrf, installHysteria: 'on',
        'ssh.port': '2222', 'ssh.username': 'fixture-admin' });
    assert.equal(result.status, 303);
    assert.equal(result.location, '/panel/nodes');
    assert.deepEqual(state.reads, [hyId, id]);
    assert.deepEqual([...state.rows.values()].map(card => [card.type, card.active, card.ip, card.ssh.port, card.ssh.username]), [
        ['hysteria', false, submission['ssh.ip'], 2222, 'fixture-admin'],
        ['xray', false, submission['ssh.ip'], 2222, 'fixture-admin'],
    ]);
    assert.equal(state.deployment.completed, true);
    assert.equal(state.ssh, 0);
});

test('unconfirmed card readback leaves the wizard closed to normal cards', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    state.missingReadback = true;
    const result = await request(wizard, { ...submission, selfHostAction: 'save-cards', _csrf: csrf });
    assert.match(result.location, /^\/panel\/wizard\/self-host\?error=/);
    assert.equal(state.rows.size, 1);
    assert.equal(state.deployment.completed, false);
    assert.equal((await request(`/panel/nodes/${id}`)).location, '/panel/wizard');
    assert.equal(state.ssh, 0);
});

test('an existing card without saved SSH credentials is not presented as ready for Setup', async t => {
    const { request, state, id, csrf } = await mount(t, { rebuild: true });
    state.rows.set(id, { _id: id, type: 'xray', ip: submission['ssh.ip'], ssh: { port: 22, username: 'root' } });
    const existing = structuredClone(state.rows.get(id));
    const result = await request(wizard, { ...submission, selfHostAction: 'save-cards', _csrf: csrf });
    assert.match(decodeURIComponent(result.location), /An existing card has no saved SSH credentials/);
    assert.deepEqual(state.rows.get(id), existing);
    assert.equal(state.deployment.completed, false);
    assert.equal(state.ssh, 0);
});

test('Classic offers manual handoff and explains the shared lock prerequisite for card Auto Setup', async t => {
    const { request, state, csrf } = await mount(t, { rebuild: false });
    const form = await request('/panel/wizard');
    assert.equal(form.text.includes('name="scenario" value="self-host"'), false);
    assert.match(form.text, /Classic Auto Setup requires the shared node and cascade writer lock/);
    assert.doesNotMatch(form.text, /First-time SSH enrollment is unavailable in Classic/);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const { wizard: strings } = require(`../../locales/${lang}.json`);
        const translated = await request('/panel/wizard', null, { lang });
        assert.equal(translated.status, 200);
        assert.ok(translated.text.includes(escapeXML(strings.classicManualHint)), lang);
    }
    const classicSelfHost = await request(wizard);
    assert.equal(classicSelfHost.status, 303);
    assert.equal(classicSelfHost.location, '/panel/wizard');
    const body = { ...submission, _csrf: csrf, trustOnFirstUse: 'true' };
    for (const fields of [body, { ...body, selfHostAction: 'save-cards' }, { ...body, selfHostAction: 'setup-pinned' }]) {
        const result = await request(wizard, fields);
        assert.equal(result.status, 303);
        assert.equal(result.location, '/panel/wizard');
    }
    assert.equal(state.rows.size, 0);
    assert.equal(state.deployment.completed, false);
    assert.equal(state.ssh, 0);
    const manual = '/panel/wizard/scenario';
    assert.equal((await request(manual, { scenario: 'remote' })).status, 403);
    const continued = await request(manual, { _csrf: csrf, scenario: 'remote' });
    assert.equal(continued.status, 303);
    assert.equal(continued.location, '/panel/nodes/add');
    assert.equal(state.deployment.completed, true);
    assert.equal((await request(continued.location)).status, 200);
    assert.equal(state.rows.size, 0);
    assert.equal(state.ssh, 0);
});