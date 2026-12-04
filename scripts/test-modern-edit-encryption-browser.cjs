'use strict';

// Run in an isolated user/network namespace with only lo (down), e.g.
// unshare -Un node --test scripts/test-modern-edit-encryption-browser.cjs
// Requires installed Firefox, ejs and esbuild; no server or dist build.
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { once } = require('node:events');
const { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { test } = require('node:test');
const { buildSync } = require('esbuild');
const { render } = require('ejs');
const i18n = require('../src/middleware/i18n');

async function exercise(labels, checkApply) {
    const expect = (result, message) => { if (!result) throw new Error(message); };
    const until = async (check, message) => {
        for (let i = 0; i < 100; i++) {
            if (check()) return;
            await new Promise(resolve => setTimeout(resolve, 20));
        }
        throw new Error(message);
    };
    const [source, target, id] = ['1', '2', 'a'].map(c => c.repeat(24));
    const edgeId = `link-${id}`, detail = `/api/cascade/links/${id}`;
    const nodes = ['portal', 'bridge'].map((cascadeRole, i) => ({ data: {
        id: [source, target][i], label: cascadeRole, cascadeRole, type: 'xray', status: 'online',
    }, position: { x: i * 200, y: 0 } }));
    let row = { _id: id, portalNode: source, bridgeNode: target, active: true, name: 'Fixture', mode: 'forward',
        tunnelPort: 24443, tunnelTransport: 'tcp', tunnelProtocol: 'vless', tunnelSecurity: 'none' };
    let pending = false, operationId, checks = 0, applies = 0;
    const puts = [], mutations = [];
    // file:// has an opaque origin. Adapt only the URL base; no request goes
    // to any socket. Exercise the real API client and its reply checks.
    window.URL = class extends URL {
        constructor(input, base) { super(input, base === 'null' ? 'https://panel.invalid' : base); }
    };
    window.fetch = async (input, { method, body, headers }) => {
        const url = new URL(input, 'https://panel.invalid');
        expect(url.origin === 'https://panel.invalid', 'unexpected request origin');
        const reply = (data, status = 200) => ({ ok: status === 200, status, url: url.href,
            headers: new Headers({ 'Content-Type': 'application/json' }), json: async () => structuredClone(data) });
        if (method !== 'GET') mutations.push(`${method} ${url.pathname}`);
        if (method === 'GET' && url.pathname === '/api/cascade/topology') return reply({ nodes, edges: [{ data: {
            ...row, id: edgeId, linkId: id, source, target, label: row.name,
            status: pending ? 'pending' : 'deployed', canEdit: true, hasUnappliedChanges: pending,
        } }] });
        if (method === 'GET' && url.pathname === detail) return reply(row);
        if (method === 'PUT' && url.pathname === detail) {
            const patch = JSON.parse(body);
            puts.push(patch);
            row = { ...row, ...patch };
            pending = true;
            return reply({ executionMode: 'rebuild', desiredSaved: true, linkId: id, status: 'saved' });
        }
        if (method === 'POST' && url.pathname === '/api/cascade/rebuild/preview') return reply({
            allowed: true, previewId: 'b'.repeat(128), nodes: [source, target].map(nodeId => ({ nodeId,
                profiles: (checkApply ? ['main', 'bridge'] : ['main']).map(profile => ({ profile, change: 'replace',
                    protectedChanged: false, sections: ['routing'] })) })),
        });
        if (checkApply && method === 'POST' && url.pathname === `${detail}/deploy`) {
            operationId = new Headers(headers).get('X-Rebuild-Operation-Id');
            expect(/^[a-f0-9-]{36}$/.test(operationId), 'missing Apply operation ID');
            const { expectedPreview } = JSON.parse(body);
            expect(expectedPreview === 'b'.repeat(128), 'changed preview token');
            if (++applies === 1) return { ...reply(null), json: async () => { throw new SyntaxError('truncated JSON'); } };
            return reply({ operationId, applyOutcome: 'not-dispatched', error: { code: 'REBUILD_LISTENER_COLLISION',
                listenerCollision: { port: 24443, nodeName: 'Node 2', inboundTag: 'subscriber-in' } } }, 409);
        }
        if (checkApply && method === 'GET' && url.pathname === `/api/cascade/rebuild/operations/${operationId}`) {
            return ++checks === 1 ? reply({}, 404) : reply({ operationId, status: 'succeeded' });
        }
        throw new Error('unexpected fixture fetch');
    };
    window.startMap();
    const q = selector => document.querySelector(selector);
    const form = () => q('form[data-nm-edit]');
    const config = name => form().elements.namedItem(name);
    const checkbox = () => config('tunnelEncryption');
    const dialog = q('#rebuildPreview');
    const edit = async () => {
        const button = () => [...document.querySelectorAll('.nm-insp button')].find(el => el.textContent.trim() === labels.edit);
        await until(button, 'missing Edit action');
        button().click();
        await until(form, 'missing Modern edit form');
        expect(checkbox()?.type === 'checkbox', 'missing VLESS encryption checkbox');
    };
    const change = (name, value) => {
        const el = config(name);
        el.value = value;
        expect(el.value === value, `missing ${name} option`);
        el.dispatchEvent(new Event('change', { bubbles: true }));
    };
    const show = (visible, checked) => {
        const cb = checkbox();
        expect(cb.checkVisibility({ visibilityProperty: true }) === visible && cb.disabled !== visible,
            'incorrect encryption checkbox visibility or availability');
        if (!visible) return;
        expect(cb.checked === checked, 'incorrect encryption checkbox selection');
        expect(cb.labels[0].textContent.trim() === labels.encryption, 'missing localized checkbox label');
        expect(document.getElementById(cb.getAttribute('aria-describedby'))?.textContent === labels.hint, 'missing localized checkbox hint');
        cb.scrollIntoView({ block: 'center', behavior: 'instant' });
        const r = cb.getBoundingClientRect();
        expect(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === cb, 'checkbox is not clickable in the viewport');
    };
    const submit = () => form().querySelector('button[type="submit"]').click();
    const save = async expected => {
        const count = puts.length;
        submit();
        await until(() => dialog.open, 'changed edit did not save and reach Preview');
        expect(puts.length === count + 1, 'not exactly one PUT');
        expect(JSON.stringify(puts.at(-1)) === JSON.stringify(expected), 'wrong changed-fields PUT');
        q('#rebuildPreviewCancel').click();
        await until(() => !form() && !dialog.open, 'Preview cancel did not return to inspector');
    };
    await until(() => q(`.nmc-pill[data-link="${edgeId}"]`), 'missing Chains link');
    q(`.nmc-pill[data-link="${edgeId}"]`).click();
    if (checkApply) {
        const activate = () => {
            const button = [...document.querySelectorAll('.nm-insp button')].find(el => el.textContent.trim() === labels.deploy);
            expect(button && !button.disabled, 'missing usable Deploy action');
            button.click();
        };
        const apply = q('#rebuildPreviewApply'), lookup = q('#rebuildPreviewLookup');
        const cancel = q('#rebuildPreviewCancel'), title = q('#rebuildPreviewTitle');
        const close = async () => {
            const closed = new Promise(resolve => dialog.addEventListener('close', () => setTimeout(resolve, 0), { once: true }));
            cancel.click();
            await closed;
        };
        const visibleAction = el => {
            const r = el.getBoundingClientRect();
            return document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2) === el;
        };
        activate();
        await until(() => dialog.open && !apply.hidden, 'missing confirmable Preview');
        apply.click();
        await until(() => dialog.open && title.textContent === labels.unknown, 'no unknown Apply dialog');
        expect(visibleAction(lookup) && apply.hidden && !checks, 'unknown dialog is not read-only or checked automatically');
        expect(q('#rebuildPreviewDetails').textContent.includes(operationId), 'missing original operation ID');
        await close();
        activate();
        await until(() => dialog.open && title.textContent === labels.unknown, 're-entry did not preserve the unknown verdict');
        lookup.click();
        await until(() => checks === 1 && !lookup.disabled, 'first lookup did not finish');
        expect(title.textContent === labels.unknown && apply.hidden, 'missing status was treated as terminal');
        lookup.click();
        await until(() => title.textContent === labels.confirmed, 'matching status did not confirm Apply');
        expect(applies === 1 && apply.hidden, 'status lookup replayed Apply');
        await close();
        activate();
        await until(() => dialog.open && !apply.hidden, 'new explicit Apply did not request consent');
        apply.click();
        await until(() => dialog.open && title.textContent === labels.refused, 'typed refusal did not preserve its disposition');
        expect(q('#rebuildPreviewWarning').textContent === labels.collision && lookup.hidden && applies === 2,
            'specific collision refusal was lost');
        return;
    }
    await edit();
    // Wait out the inspector's slide-in before checking viewport hit-testing.
    await new Promise(resolve => setTimeout(resolve, 250));
    show(true, true); // Sparse row: enabled, but not an implicit write.
    submit();
    await until(() => form().querySelector('[role="alert"]').textContent === labels.unchanged, 'untouched sparse default not a no-op');
    expect(!mutations.length, 'untouched default performed a mutation');
    checkbox().click();
    for (const security of ['tls', 'reality']) {
        change('tunnelSecurity', security); show(false);
        change('tunnelSecurity', 'none'); show(true, false);
    }
    change('tunnelProtocol', 'vmess'); show(false);
    change('tunnelProtocol', 'vless'); show(true, false);
    form().querySelector('[data-mode="reverse"]').click(); show(true, false);
    form().querySelector('[data-mode="forward"]').click(); show(true, false);
    for (const transport of ['ws', 'grpc', 'xhttp', 'kcp', 'tcp']) {
        change('tunnelTransport', transport); show(true, false);
    }
    await save({ tunnelEncryption: 'none' });
    await edit(); show(true, false); // Fresh detail GET, not the old checkbox.
    checkbox().click();
    await save({ tunnelEncryption: 'vless-enc' });
    await edit(); show(true, true);
    checkbox().click();
    change('tunnelSecurity', 'tls'); show(false);
    change('tlsServerName', 'listener.fixture.invalid');
    checkbox().disabled = false; // The patch allowlist must also omit ineligible values.
    await save({ tunnelSecurity: 'tls', tlsServerName: 'listener.fixture.invalid' });
    await edit(); show(false);
    change('tunnelSecurity', 'none'); show(true, true);
    checkbox().click();
    change('tunnelProtocol', 'vmess'); show(false);
    await save({ tunnelProtocol: 'vmess', tunnelSecurity: 'none' });
    await edit(); show(false);
    expect(mutations.length === 8 && mutations.every((value, i) => value === (i % 2
        ? 'POST /api/cascade/rebuild/preview' : `PUT ${detail}`)), 'unexpected mutation or Apply');
}

for (const [feature, lang] of [['existing-link VLESS encryption, draft writes and reopen', 'ru'],
    ['unknown Apply, read-only lookup and specific refusal', 'zh-CN']]) test(`Firefox source: ${feature}`, { timeout: 20000 }, async () => {
    const checkApply = lang === 'zh-CN';
    assert.match(execFileSync('ip', ['-o', 'link', 'show'], { encoding: 'utf8' }).trim(), /^1: lo: .*state DOWN[^\n]*$/);
    for (const family of ['-4', '-6']) assert.equal(execFileSync('ip', [family, 'route', 'show', 'default'], { encoding: 'utf8' }), '');
    const scratch = mkdtempSync(path.join(tmpdir(), 'edit-encryption-'));
    const profile = path.join(scratch, 'profile');
    mkdirSync(profile);
    writeFileSync(path.join(profile, 'user.js'), 'user_pref("browser.dom.window.dump.enabled", true);\n');
    const root = path.resolve(__dirname, '..');
    const read = file => readFileSync(path.join(root, file), 'utf8');
    const tr = key => i18n.t(key, lang);
    const partial = name => {
        const file = `views/partials/${name}.ejs`;
        return render(read(file), { lang, t: tr, locales: i18n.getLocale(lang), canManageLinks: true,
            panelToken: 's'.repeat(43), c3Rebuild: true }, { filename: path.join(root, file) });
    };
    const bundle = buildSync({ absWorkingDir: root, entryPoints: ['public/js/network/src/index.js'], bundle: true,
        write: false, format: 'iife', external: ['./views/graph.js', './views/geo.js'] }).outputFiles[0].text;
    const script = js => `<script>${js.replace(/<\/script/gi, '<\\/script')}</script>`;
    const labels = { edit: tr('network.map.edit.open'), unchanged: tr('network.map.edit.noChanges'),
        encryption: tr('network.tunnelEncryption'), hint: tr('network.tunnelEncryptionHint'),
        deploy: tr('network.map.linkActions.deploy'), unknown: tr('network.rebuildPreview.applyUnknownTitle'),
        confirmed: tr('network.rebuildPreview.applyConfirmed'), refused: tr('network.rebuildPreview.refused'),
        collision: tr('network.rebuildPreview.listenerCollisionNamed').replace('{port}', 24443)
            .replace('{nodeName}', 'Node 2').replace('{inboundTag}', 'subscriber-in') };
    const fixture = path.join(scratch, 'fixture.html');
    writeFileSync(fixture, `<!doctype html><html lang="${lang}"><meta charset="utf-8">
        <style>${read('public/css/network-map.css')}</style><body><section id="viewNetwork">
        <div id="networkToolbar">${partial('network-map-toolbar')}</div>${partial('network-map')}</section>
        ${partial('rebuild-preview')}<div id="toast" class="toast"></div>
        ${script(read('public/js/app.js'))}${script(read('public/js/rebuild-preview.js'))}
        ${script(`window.startMap = () => { ${bundle}\n};`)}
        ${script(`(${exercise.toString()})(${JSON.stringify(labels)}, ${checkApply}).then(() => dump('FIXTURE PASS\\n'),
            err => dump('FIXTURE FAIL: ' + err.message + '\\n'));`)}</body></html>`);
    try {
        const child = spawn('firefox-esr', ['--headless', '--no-remote', '--profile', profile, pathToFileURL(fixture).href], {
            env: { PATH: process.env.PATH, HOME: scratch, XDG_RUNTIME_DIR: scratch, LANG: 'C.UTF-8' },
            stdio: ['ignore', 'pipe', 'ignore'],
        });
        const exit = once(child, 'exit');
        const kill = setTimeout(() => child.kill('SIGKILL'), 12000);
        let output = '';
        child.stdout.on('data', chunk => {
            output += chunk;
            if (/^FIXTURE (PASS|FAIL:.*)$/m.test(output)) child.kill();
        });
        try {
            await exit;
            assert.equal(output.split('\n').find(line => /^FIXTURE (PASS|FAIL:)/.test(line)), 'FIXTURE PASS');
        } finally { clearTimeout(kill); }
    } finally { rmSync(scratch, { recursive: true, force: true }); }
});
