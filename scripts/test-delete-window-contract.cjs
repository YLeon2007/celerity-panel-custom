'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const { runInNewContext } = require('node:vm');
const ejs = require('ejs');
const root = path.resolve(__dirname, '..');
const read = name => fs.readFileSync(path.join(root, name), 'utf8');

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
    const crypto = require('node:crypto');
    assert.equal(crypto.createHash('sha256').update(read('public/js/network.min.js')).digest('hex'),
        '6c884281f57bbccebabbfea1c1243b6e67cb112afb914aa52db75e81b601b15c');
});

test('node list opens the advisory before native confirmation and will not repeat an unacknowledged DELETE', async () => {
    const panelToken = 'a'.repeat(43), id = 'b'.repeat(24), other = 'c'.repeat(24);
    const source = read('views/nodes.ejs').match(/const pendingNodeDeletes = new Set\(\);[\s\S]*?\n\}(?=\n\n)/)[0];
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
