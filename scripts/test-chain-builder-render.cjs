'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync, readdirSync } = require('node:fs');
const { join, dirname, resolve } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { getLocale, t } = require('../src/middleware/i18n');

const root = resolve(__dirname, '..');
const assets = join(root, 'public');
const render = (lang, overrides) => ejs.renderFile(join(root, 'views/nodes.ejs'), {
    t: key => t(key, lang), lang, locales: getLocale(lang), nodes: [], groups: [], linksCount: 0,
    ipProtocolCount: {}, loadBalancingEnabled: false, c3Rebuild: true, c3RelayReserve: true,
    csrfToken: 'A'.repeat(43), useModernMap: true, nodesMapQuery: true, ...overrides,
});

for (const lang of ['en', 'ru', 'zh-CN']) test(`${lang}: only the authorized Modern Rebuild map renders Build chain`, async () => {
    const html = await render(lang);
    const control = /<button[^>]*id="btnBuildChain"[^>]*>[^]*?<\/button>/;
    assert.ok(html.match(control)?.[0].includes(t('network.map.chainBuilder.title', lang)));
    assert.match(html, /id="btnAddLink"/);
    assert.match(html, /id="networkRoot"[^>]*data-relay-reserve-enabled="true"/);
    const i18n = JSON.parse(html.match(/id="networkI18n">([^]*?)<\/script>/)[1]);
    assert.deepEqual(i18n.map.chainBuilder, getLocale(lang).network.map.chainBuilder);
    const reserveOff = await render(lang, { c3RelayReserve: false });
    assert.match(reserveOff, control);
    assert.doesNotMatch(reserveOff, /data-relay-reserve-enabled|id="rebuildRelayReserve"/);
    for (const overrides of [{ c3Rebuild: false }, { csrfToken: '' }, { useModernMap: false }]) {
        assert.doesNotMatch(await render(lang, overrides), control);
    }
    for (const file of ['js/network/dist/index.js', 'css/network-map.css', 'js/rebuild-preview.js']) {
        const sha16 = createHash('sha256').update(readFileSync(join(assets, file))).digest('hex').slice(0, 16);
        assert.ok(['"', "'"].some(quote => html.includes(`/${file}?v=${sha16}${quote}`)), file);
    }
});

test('all shipped map chunks are reachable from the rendered entry', () => {
    const dist = join(assets, 'js/network/dist');
    const visited = new Set();
    function visit(file) {
        if (visited.has(file)) return;
        visited.add(file);
        for (const [, ref] of readFileSync(file, 'utf8').matchAll(/"(\.(?:\/chunks)?\/[A-Za-z0-9-]+\.js)"/g)) {
            visit(resolve(dirname(file), ref));
        }
    }
    visit(join(dist, 'index.js'));
    assert.deepEqual([...visited].sort(), [join(dist, 'index.js'), ...readdirSync(join(dist, 'chunks')).map(file => join(dist, 'chunks', file))].sort());
});
