'use strict';

// Run with test58.sh --test scripts/test-network-ipv6-browser.cjs.
// Firefox loads the shipped ESM entry and lazy chunks from a local file fixture.
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { pathToFileURL } = require('node:url');
const { renderFile } = require('ejs');
const i18n = require('../src/middleware/i18n');

const root = path.resolve(__dirname, '..');
const read = file => readFileSync(path.join(root, file), 'utf8');
const token = 's'.repeat(43);
const labels = i18n.getLocale('en').network;
const t = key => i18n.t(key, 'en');
const locals = { lang: 'en', t, locales: i18n.getLocale('en'), nodes: [], groups: [], linksCount: 0,
    c3Rebuild: true, csrfToken: token, useModernMap: true, nodesMapQuery: 'modern', loadBalancingEnabled: false };
const nodesPage = overrides => renderFile(path.join(root, 'views/nodes.ejs'), { ...locals, ...overrides });
const sha16 = url => createHash('sha256').update(readFileSync(path.join(root, 'public', url))).digest('hex').slice(0, 16);

for (const [label, overrides, asset] of [
    ['Rebuild fallback', { useModernMap: false }, '/js/network.js'],
    ['Classic', { useModernMap: false, c3Rebuild: false }, '/js/network.min.js'],
]) test(`${label} nodes map binds the shipped asset and gates the family control`, async () => {
    const html = await nodesPage(overrides);
    assert.equal(/<select[^>]+name="ipVersion"/.test(html), overrides.c3Rebuild !== false);
    assert.ok(html.includes(`${asset}?v=${sha16(asset)}`), `wrong asset hash for ${asset}`);
});

async function exercise(entry, labels, token) {
    const expect = (condition, message) => { if (!condition) throw new Error(message); };
    const until = async (condition, message) => {
        for (let i = 0; i < 120; i++) {
            if (condition()) return;
            await new Promise(resolve => setTimeout(resolve, 25));
        }
        throw new Error(message);
    };
    const [source, target, id] = ['1', '2', '3'].map(ch => ch.repeat(24));
    const edgeId = `link-${id}`;
    const detail = `/api/cascade/links/${id}`;
    const preview = '/api/cascade/rebuild/preview';
    const nodes = ['portal', 'bridge'].map((cascadeRole, i) => ({ data: {
        id: [source, target][i], label: cascadeRole, cascadeRole, type: 'xray', status: 'online', hasIpv6: i === 1,
    }, position: { x: i * 200, y: 100 } }));
    let row = { _id: id, portalNode: source, bridgeNode: target, active: true, name: 'Fixture', mode: 'forward',
        tunnelPort: 24443, tunnelTransport: 'tcp', tunnelProtocol: 'vless', tunnelSecurity: 'none' };
    let detailReads = 0;
    const writes = [], unexpected = [];
    window.URL = class extends URL {
        constructor(input, base) { super(input, base === 'null' ? 'https://panel.invalid' : base); }
    };
    window.fetch = async (input, { method, body, headers }) => {
        const url = new URL(input, 'https://panel.invalid');
        expect(url.origin === 'https://panel.invalid', 'unexpected request origin');
        const reply = data => ({ ok: true, status: 200, url: url.href,
            headers: new Headers({ 'Content-Type': 'application/json' }), json: async () => structuredClone(data) });
        if (method !== 'GET') writes.push({ method, path: url.pathname, body: JSON.parse(body), csrf: new Headers(headers).get('x-csrf-token') });
        if (method === 'GET' && url.pathname === '/api/cascade/topology') return reply({ nodes, edges: [{ data: {
            ...row, id: edgeId, linkId: id, source, target, label: row.name, canEdit: true,
            status: row.ipVersion === 6 ? 'pending' : 'deployed', hasUnappliedChanges: row.ipVersion === 6,
        } }] });
        if (method === 'GET' && url.pathname === detail) { detailReads++; return reply(row); }
        if (method === 'PUT' && url.pathname === detail) {
            row = { ...row, ...JSON.parse(body) };
            return reply({ executionMode: 'rebuild', desiredSaved: true, linkId: id, status: 'saved' });
        }
        if (method === 'POST' && url.pathname === preview) return reply({
            allowed: true, previewId: 'a'.repeat(64), nodes: [source, target].map(nodeId => ({ nodeId,
                profiles: ['main', 'bridge'].map(profile => ({ profile, change: 'replace', protectedChanged: false, sections: ['routing'] })),
            })),
        });
        unexpected.push(`${method} ${url.pathname}`);
        throw new Error('unexpected fixture fetch');
    };
    await import(entry);
    const q = selector => document.querySelector(selector);
    const pill = () => q(`.nmc-pill[data-link="${edgeId}"]`);
    const form = () => q('form[data-nm-edit]');
    const field = name => form().elements.namedItem(name);
    const edit = async () => {
        const button = () => q('.nm-insp .nm-edit-btn:not(:disabled)');
        if (!button()) pill().click();
        await until(button, 'missing Edit action');
        button().click();
        await until(form, 'missing shipped Edit form');
    };
    const change = (name, value) => {
        const input = field(name);
        input.value = value;
        expect(input.value === value, `missing ${name} option ${value}`);
        input.dispatchEvent(new Event('change', { bubbles: true }));
    };
    const visible = el => el && el.checkVisibility({ visibilityProperty: true });
    const alert = () => form().querySelector('[role="alert"]');
    const submit = () => form().querySelector('button[type="submit"]').click();
    const dialog = q('#rebuildPreview');
    await until(pill, 'missing Chains link');
    await edit();
    const family = field('ipVersion');
    expect(visible(family) && family.value === '4', 'missing shipped IPv4/IPv6 selector or default');
    expect(family.labels[0].querySelector('span').textContent.trim() === labels.ipVersion, 'missing template-supplied IPv6 label');
    await new Promise(resolve => setTimeout(resolve, 250)); // inspector slide-in
    family.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
    await new Promise(requestAnimationFrame);
    const rect = family.getBoundingClientRect();
    expect(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2) === family, `family select covered at ${JSON.stringify(rect)} by ${document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2)?.className}`);
    change('ipVersion', '6');
    expect(form().textContent.includes(labels.ipVersion6ForwardHint), 'missing forward IPv6 hint');
    form().querySelector('[data-mode="reverse"]').click();
    submit();
    expect(visible(alert()) && alert().textContent === labels.ipVersionNoPortalIpv6, 'wrong reverse listener was not refused');
    expect(writes.length === 0, 'reverse refusal reached the wire');
    form().querySelector('[data-mode="forward"]').click();
    submit();
    await until(() => dialog.open, 'IPv6 edit did not reach Preview');
    expect(JSON.stringify(writes) === JSON.stringify([
        { method: 'PUT', path: detail, body: { ipVersion: 6 }, csrf: token },
        { method: 'POST', path: preview, body: { linkId: id }, csrf: token },
    ]), 'expected exactly one numeric IPv6 draft PUT and one Preview');
    q('#rebuildPreviewCancel').click();
    await until(() => !dialog.open && !form(), 'Preview cancel did not return to inspector');
    await edit();
    expect(detailReads === 2 && field('ipVersion').value === '6', 'fresh edit did not reopen the saved IPv6 family');
    change('tunnelTransport', 'kcp');
    submit();
    expect(visible(alert()) && alert().textContent === labels.ipVersionKcpOnlyV4, 'IPv6/mKCP refusal is missing');
    expect(writes.length === 2 && !unexpected.length, 'IPv6/mKCP refusal reached the wire');
    expect(field('ipVersion').value === '6' && row.tunnelTransport === 'tcp', 'refusal changed the desired state');
    const code = 'REBUILD_IPV6_TCP_UNAVAILABLE';
    const refusal = window.C3RebuildPreview.confirmDeploy({ removing: false, lookupNode: nodeId => ({ label: nodeId === source ? 'Portal' : 'Bridge' }),
        report: { allowed: false, nodes: [], ipv6Refusal: code,
            ipv6Checks: [{ linkId: id, dialerId: source, listenerId: target, mode: 'forward', port: 24443, ok: false, code }] } });
    await until(() => dialog.open, 'missing IPv6 refusal dialog');
    const warning = q('#rebuildPreviewWarning');
    expect(visible(warning) && warning.textContent.includes(window._networkRebuildPreviewI18n.operationErrors[code]) &&
        warning.textContent.includes('Portal → Bridge') && warning.textContent.includes('24443'), 'missing IPv6 refusal details');
    expect(!visible(q('#rebuildPreviewApply')), 'refused IPv6 preview offered Apply');
    q('#rebuildPreviewCancel').click();
    expect(await refusal === null && writes.length === 2, 'refusal submitted a mutation');
}

test('Firefox shipped Modern editor saves and reopens IPv6 and refuses mKCP', { timeout: 20000 }, async () => {
    const ip = (...args) => execFileSync('ip', args, { encoding: 'utf8' }).trim();
    assert.match(ip('-o', 'link', 'show'), /^1: lo: [^\n]*$/);
    for (const family of ['-4', '-6']) assert.equal(ip(family, 'route', 'show', 'default'), '');
    const html = await nodesPage();
    const [, asset, version] = html.match(/script\.src = '(\/js\/network\/dist\/index\.js)\?v=([a-f0-9]+)'/) ?? [];
    assert.equal(version, sha16(asset));
    const [, css, cssVersion] = html.match(/href="(\/css\/network-map\.css)\?v=([a-f0-9]+)"/) ?? [];
    assert.equal(cssVersion, sha16(css));
    const [, preview, previewVersion] = html.match(/src="(\/js\/rebuild-preview\.js)\?v=([a-f0-9]+)"/) ?? [];
    assert.equal(previewVersion, sha16(preview));
    const scratch = mkdtempSync(path.join(tmpdir(), 'map-ipv6-'));
    try {
        const profile = path.join(scratch, 'profile');
        mkdirSync(profile);
        writeFileSync(path.join(profile, 'user.js'), [
            'user_pref("browser.dom.window.dump.enabled", true);',
            'user_pref("security.fileuri.strict_origin_policy", false);',
            'user_pref("privacy.file_unique_origin", false);',
        ].join('\n'));
        cpSync(path.join(root, 'public', path.dirname(asset)), path.join(scratch, 'dist'), { recursive: true });
        const partial = name => renderFile(path.join(root, `views/partials/${name}.ejs`), {
            ...locals, modernMap: true, canManageLinks: true, panelToken: token,
        });
        const fixture = path.join(scratch, 'fixture.html');
        const script = js => `<script>${js.replace(/<\/script/gi, '<\\/script')}</script>`;
        writeFileSync(fixture, `<!doctype html><meta charset="utf-8"><style>${read(`public${css}`)}</style>
            <div id="networkToolbar">${await partial('network-map-toolbar')}</div>
            <section id="viewNetwork">${await partial('network-map')}</section>
            ${await partial('rebuild-preview')}<div id="toast" class="toast"></div>
            ${script(read('public/js/app.js'))}${script(read(`public${preview}`))}
            ${script(`(${exercise})("./dist/index.js?v=${version}", ${JSON.stringify(Object.fromEntries(Object.entries(labels).filter(([key]) => key.startsWith('ipVersion'))))}, ${JSON.stringify(token)})
                .then(() => dump('FIXTURE PASS\\n'), err => dump('FIXTURE FAIL: ' + err.message + '\\n'));`)}`);
        const child = spawn('firefox-esr', ['--headless', '--no-remote', '--profile', profile, pathToFileURL(fixture).href], {
            env: { PATH: process.env.PATH, HOME: scratch, XDG_RUNTIME_DIR: scratch, LANG: 'C.UTF-8' },
            stdio: ['ignore', 'pipe', 'pipe'],
        });
        const exit = once(child, 'close');
        const timer = setTimeout(() => child.kill('SIGKILL'), 12000);
        let stdout = '', stderr = '';
        child.stderr.on('data', chunk => { stderr += chunk; });
        child.stdout.on('data', chunk => {
            stdout += chunk;
            if (/^FIXTURE (PASS|FAIL:.*)$/m.test(stdout)) child.kill();
        });
        try {
            await exit;
            assert.equal(stdout.match(/^FIXTURE (PASS|FAIL:.*)$/m)?.[0], 'FIXTURE PASS', stdout || stderr);
        } finally { clearTimeout(timer); }
    } finally { rmSync(scratch, { recursive: true, force: true }); }
});