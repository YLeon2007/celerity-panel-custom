'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const { runInNewContext } = require('node:vm');
const ejs = require('ejs');
const root = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');

test('frozen Classic renders no advisory and uses the unwrapped stock delete', async () => {
    const { t, getLocale } = require('../src/middleware/i18n');
    const render = (useModernMap, c3Rebuild) => ejs.renderFile(path.join(root, 'views/nodes.ejs'), {
        lang: 'en', t: key => t(key, 'en'), locales: getLocale('en'), nodes: [], groups: [], linksCount: 0,
        ipProtocolCount: {}, loadBalancingEnabled: false, csrfToken: 'a'.repeat(43),
        useModernMap, c3Rebuild, nodesMapQuery: useModernMap ? 'modern' : 'classic',
    });
    const classic = await render(false, false);
    assert.doesNotMatch(classic, /id="deleteWindow"|\/js\/delete-window\.js|window\._cascadeDelete\s*=/);
    assert.match(classic, /\/js\/network\.min\.js\?v=6c884281f57bbcce/);
    assert.match(classic, /method: 'DELETE',\s+credentials: 'include'/);
    assert.match(await render(false, true), /id="deleteWindow"/);
    assert.match(await render(true, false), /id="deleteWindow"/);
});

test('shipped node list and editor mount a common delete precheck rather than a writer', () => {
    for (const file of ['views/nodes.ejs', 'views/node-form.ejs']) {
        assert.match(read(file), /include\(['"]partials\/delete-window['"]/, file);
    }
    assert.match(read('views/partials/delete-window.ejs'), /<dialog[^>]+id="deleteWindow"/);
});

test('read-only delete precheck is mounted before settings and key-auth side effects', () => {
    const entry = read('index.js');
    const mount = entry.indexOf("require('./src/routes/panel/deletePrecheck').mount(app)");
    assert.ok(mount > entry.indexOf('app.use(cookieParser())'), 'precheck must be mounted after the panel session and cookies');
    assert.ok(mount < entry.indexOf('cascadeTopologyClients.mountClientsRoute(app)'), 'precheck must bypass the generic request pipeline');
});

test('entrypoint keeps the frozen Classic renderer untouched', () => {
    assert.equal(createHash('sha256').update(read('public/js/network.min.js')).digest('hex'),
        '6c884281f57bbccebabbfea1c1243b6e67cb112afb914aa52db75e81b601b15c');
});

for (const name of ['delete-window', 'rebuild-preview']) {
    test(`${name} pins the exact shipped script revision`, () => {
        const partial = read(`views/partials/${name}.ejs`);
        const revision = createHash('sha256').update(fs.readFileSync(path.join(root, `public/js/${name}.js`))).digest('hex').slice(0, 16);
        const urls = [...partial.matchAll(new RegExp(`src="/js/${name}\\.js\\?v=([^"]+)"`, 'g'))];
        assert.deepEqual(urls.map(match => match[1]), [revision]);
    });
}

test('node list opens the advisory before native confirmation and will not repeat an unacknowledged DELETE', async () => {
    const panelToken = 'a'.repeat(43), id = 'b'.repeat(24), other = 'c'.repeat(24);
    const source = read('views/nodes.ejs').match(/const pendingNodeDeletes = new Set\(\);[\s\S]*?\n\}(?=\n<% \} else \{ %>)/)[0];
    const requests = [], openings = [], toasts = [];
    let confirm = false, confirms = 0, reloads = 0;
    const entry = runInNewContext(ejs.render(source, { panelToken, canRebuildLinks: false }) + '\ndeleteNode', {
        window: { C3DeleteWindow: { open: value => openings.push(value) } },
        i18n: { confirmDelete: 'confirm', deleteUnconfirmed: 'unconfirmed' },
        confirm: () => { confirms++; return confirm; }, showToast: value => toasts.push(value),
        location: { reload: () => { reloads++; } },
        fetch: async (url, init) => {
            requests.push([url, init.method, init.headers['x-csrf-token'], init.redirect]);
            if (url.endsWith(id)) throw new Error('response lost');
            return { status: 200, json: async () => ({ success: true }) };
        },
    });
    await entry(id);
    assert.equal(confirms, 0);
    assert.deepEqual(requests, []);
    const proceed = openings[0].proceed;
    await proceed();
    assert.deepEqual(requests, []);
    confirm = true;
    await proceed();
    await proceed();
    await entry(id);
    assert.equal(openings.length, 1);
    assert.deepEqual(toasts, ['unconfirmed', 'unconfirmed']);
    assert.deepEqual(requests, [[`/api/nodes/${id}`, 'DELETE', panelToken, 'error']]);
    assert.equal(reloads, 0);
    await entry(other);
    await openings[1].proceed();
    assert.equal(requests.length, 2);
    assert.equal(reloads, 1);
});
