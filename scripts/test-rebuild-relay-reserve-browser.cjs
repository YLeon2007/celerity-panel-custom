'use strict';

// Run in a loopback-only netns. Real EJS, bundled map and native controls with modeled API responses.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { join, resolve } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { getLocale, t } = require('../src/middleware/i18n');

const root = resolve(__dirname, '..');
const [portal, relay, gateway, reserve, prior, anchor, second, inbound, outbound, oldIn, oldOut] = '123456789ab'.split('').map(c => c.repeat(24));
const csrf = 'A'.repeat(43), ticket = 'a'.repeat(128);
const route = '/api/cascade/rebuild/relay-reserve/';
const snapshotRoute = '/api/cascade/rebuild/applied-profile-snapshot';
const nodes = [[portal, 'Portal', 'portal'], [relay, 'Relay', 'relay'], [gateway, 'Gateway <fixture>', 'bridge'],
    [reserve, 'Reserve <candidate>', 'relay'], [prior, 'Prior reserve', 'relay']].map(([_id, name, cascadeRole]) =>
    ({ _id, name, cascadeRole, active: true, type: 'xray', groups: [], status: 'deployed' }));
const primaryButton = `#nodesTable [data-relay-reserve="${relay}"]`;
const row = `[data-reserve-chain="${anchor}"]`;
const snapshotRow = `[data-reserve-chain="${second}"]`;
const select = `${row} select`;
const quote = JSON.stringify;
const valueOf = field => `document.querySelector(${quote(field)})`;
const textOf = field => `${valueOf(field)}?.textContent`;
const setChoice = (value, field = select) => `(() => { const select = ${valueOf(field)}; select.value = ${quote(value)}; select.dispatchEvent(new Event('change', { bubbles: true })); })()`;
const sha16 = bytes => createHash('sha256').update(bytes).digest('hex').slice(0, 16);
function page(lang, c3Rebuild = true, nodesMapQuery = false, useModernMap = c3Rebuild, c3RelayReserve = c3Rebuild) {
    return ejs.renderFile(join(root, 'views/nodes.ejs'), { t: key => t(key, lang), lang, locales: getLocale(lang),
        nodes, groups: [], linksCount: 5, ipProtocolCount: {}, loadBalancingEnabled: false,
        c3Rebuild, c3RelayReserve, csrfToken: csrf, useModernMap, nodesMapQuery });
}

for (const lang of ['en', 'ru', 'zh-CN']) test(`${lang} relay reserve controls and shipped assets`, async () => {
    const html = await page(lang);
    assert.equal([...html.matchAll(new RegExp(`data-relay-reserve="${relay}"`, 'g'))].length, 2);
    assert.doesNotMatch(html, new RegExp(`data-relay-reserve="${gateway}"`));
    assert.doesNotMatch(await page(lang, false), /data-relay-reserve=|id="rebuildRelayReserve"|data-rebuild="true"/);
    const featureOff = await page(lang, true, false, true, false);
    assert.doesNotMatch(featureOff, /data-relay-reserve=|id="rebuildRelayReserve"/);
    assert.match(featureOff, /data-rebuild="true"/);
    assert.match(html, new RegExp(t('network.relayReserve.title', lang).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    for (const key of ['createSnapshot', 'snapshotPrepared', 'snapshotUnconfirmed']) {
        const path = `network.relayReserve.${key}`;
        const label = t(path, lang);
        assert.notEqual(label, path);
        assert.ok(html.includes(key === 'createSnapshot' ? ejs.escapeXML(label) : quote(label)), path);
    }
    for (const file of ['js/rebuild-preview.js', 'js/network/dist/index.js', 'css/network-map.css']) {
        assert.ok(html.includes(`/${file}?v=${sha16(readFileSync(join(root, 'public', file)))}'`)
            || html.includes(`/${file}?v=${sha16(readFileSync(join(root, 'public', file)))}"`), file);
    }
});

const edge = (linkId, source, target, markers = {}) => ({ data: { id: 'link-' + linkId, linkId, source, target,
    label: 'Segment', mode: 'reverse', status: 'deployed', active: true, ...markers } });
const report = { allowed: true, previewId: ticket, nodes: [{ nodeId: relay,
    profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }] }] };

// The actual browser sends its own serialized requests to this fixture.
test('Firefox keeps chain drafts, anchor Preview and map reserve state separate', { timeout: 45000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'reserve-firefox-'));
    const browser = new Firefox();
    const requests = [], errors = [], receipts = [];
    let desired = null, applied = prior, refuse = true, refusePreview = true, rollback = true, pendingSaveAck = false;
    const snapshotGate = Promise.withResolvers();
    let snapshotMissing = true, snapshotId;
    const prerequisite = t('network.relayReserve.snapshotRequired', 'en');
    assert.notEqual(prerequisite, 'network.relayReserve.snapshotRequired');
    const chains = () => [anchor, second].map((linkId, index) => ({ linkId, gatewayId: gateway, gatewayName: nodes[2].name,
        reserveNodeId: index ? null : desired, appliedReserveNodeId: index ? null : applied,
        ...(index ? (snapshotMissing ? { snapshotMissing: true } : {}) : { snapshotMissing: 'true' }),
        options: [{ nodeId: reserve, name: nodes[3].name }] }));
    const topology = () => ({ nodes: nodes.map(({ _id, name, ...node }) => ({ data: { ...node, status: 'offline', id: _id, label: name } })),
        edges: [edge(anchor, portal, relay, { hasUnappliedChanges: desired !== applied,
            rebuildRelayReserve: desired && { nodeId: reserve, inboundLinkId: inbound, outboundLinkId: outbound },
            rebuildAppliedRelayReserve: applied && (applied === prior ? { nodeId: prior, inboundLinkId: oldIn, outboundLinkId: oldOut }
                : { nodeId: reserve, inboundLinkId: inbound, outboundLinkId: outbound }) }),
        edge(second, relay, gateway), edge(inbound, portal, reserve), edge(outbound, reserve, gateway),
        edge(oldIn, portal, prior), edge(oldOut, prior, gateway)] });
    const server = createServer(async (req, res) => {
        const url = new URL(req.url, 'http://fixture.invalid');
        const path = url.pathname;
        const send = (body, status = 200, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? quote(body) : body);
        };
        try {
            if (path === '/panel/nodes') {
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/css/style.min.css">${await page('en', true, url.searchParams.has('map'))}`, 200, 'text/html');
            }
            if (path.startsWith('/api/')) {
                let body;
                if (req.method !== 'GET') {
                    let encoded = '';
                    for await (const bytes of req) encoded += bytes;
                    body = JSON.parse(encoded);
                    assert.equal(req.headers['x-csrf-token'], csrf);
                }
                requests.push([req.method, path, body]);
                if (req.method === 'GET' && path === route + relay) {
                    pendingSaveAck = false;
                    return send({ chains: chains() });
                }
                if (req.method === 'POST' && path === snapshotRoute) {
                    assert.equal(snapshotId, undefined, 'one browser submission');
                    assert.deepEqual(body, { linkId: second });
                    assert.equal(req.headers['content-type'], 'application/json');
                    assert.equal(req.headers['x-rebuild-operation-journal'], '1');
                    snapshotId = req.headers['x-rebuild-operation-id'];
                    assert.match(snapshotId, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
                    await snapshotGate.promise;
                    snapshotMissing = false;
                    return send({ status: 'prepared' });
                }
                if (req.method === 'PUT' && path === route + anchor) {
                    assert.equal(pendingSaveAck, false);
                    if (refuse) { refuse = false; return send({ error: { code: 'FIXTURE_UNRECOGNIZED', message: '<private error>' } }, 409); }
                    assert.ok(body.nodeId === reserve || body.nodeId === null);
                    desired = body.nodeId;
                    pendingSaveAck = true;
                    if (desired === reserve) return send({ error: { code: 'REBUILD_LINK_CHANGED' } }, 409);
                    return send({ success: true });
                }
                if (path === '/api/cascade/topology' && req.method === 'GET') return send(topology());
                if (path === '/api/cascade/rebuild/preview' && req.method === 'POST') {
                    assert.deepEqual(body, { linkId: anchor });
                    if (refusePreview) {
                        refusePreview = false;
                        return send({ error: { code: 'REBUILD_RESERVE_SNAPSHOT_MISSING', message: prerequisite } }, 409);
                    }
                    return send(report);
                }
                if (path === '/api/cascade/topology/deploy' && req.method === 'POST') {
                    receipts.push(req.headers['x-rebuild-operation-id']);
                    if (rollback) {
                        rollback = false;
                        return send({ operationId: receipts.at(-1), applyOutcome: 'rolled-back',
                            error: { code: 'REBUILD_MAIN_CUTOVER_ROLLED_BACK', outcome: 'rolled-back' } }, 409);
                    }
                    applied = desired;
                    return send({ ...report, operationId: receipts.at(-1), executionMode: 'rebuild', status: 'succeeded' });
                }
                if (snapshotId && path === `/api/cascade/rebuild/operations/${snapshotId}/journal`) {
                    return send({ operationId: snapshotId, kind: 'preview', status: snapshotMissing ? 'running' : 'succeeded',
                        percent: 33, total: 3, completed: 1, current: { step: 'profiles' }, events: [] });
                }
                if (/^\/api\/cascade\/rebuild\/operations\//.test(path)) return send({}, 404);
                throw Error(`Unexpected request ${req.method} ${path}`);
            }
            if (/^\/(css|js|img|fonts|vendor)\//.test(path) && !path.includes('..')) {
                const type = path.endsWith('.js') ? 'application/javascript' : path.endsWith('.css') ? 'text/css'
                    : path.endsWith('.json') ? 'application/json; charset=utf-8' : 'application/octet-stream';
                try { return send(readFileSync(join(root, 'public', path)), 200, type); } catch (err) { if (err.code !== 'ENOENT') throw err; }
            }
            return send('', 404, 'text/plain');
        } catch (err) { errors.push(err); return send({}, 500); }
    });
    try {
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        await browser.start(scratch);
        const url = `http://127.0.0.1:${server.address().port}/panel/nodes`;
        const editStatus = '#rebuildRelayReserveStatus';
        const words = getLocale('en').network.relayReserve;
        await browser.send('browsingContext.navigate', { context: browser.context, url, wait: 'complete' });
        await browser.click(primaryButton);
        await browser.wait(`${valueOf(select)}?.options.length === 2`);
        assert.deepEqual(requests, [['GET', route + relay, undefined]], 'opening only reads the reserve list');
        const snapshotSelect = `${snapshotRow} select`;
        await browser.evaluate(setChoice(reserve, snapshotSelect));
        const snapshot = `${snapshotRow} [data-reserve-snapshot]`;
        const otherSnapshot = `${row} [data-reserve-snapshot]`;
        const meter = '#rebuildRelayReserve #rebuildOperationProgress';
        assert.equal(await browser.evaluate(`${textOf(snapshot)}`), t('network.relayReserve.createSnapshot', 'en'));
        assert.equal(await browser.evaluate(`${valueOf(otherSnapshot)}.hidden`), true);
        assert.equal(await browser.evaluate(`${valueOf(otherSnapshot)}.getClientRects().length`), 0);
        await browser.click(snapshot);
        await browser.wait(`${textOf(`${meter} [data-progress-percent]`)} === '33%'`);
        assert.equal(await browser.evaluate(`${valueOf(meter)}.hidden`), false);
        assert.equal(await browser.evaluate(`${valueOf(snapshot)}.disabled`), true);
        await browser.evaluate(`${valueOf(snapshot)}.click()`);
        snapshotGate.resolve();
        await browser.wait(`${textOf(editStatus)} === ${quote(t('network.relayReserve.snapshotPrepared', 'en'))}`);
        assert.deepEqual(requests.filter(([, path]) => !path.startsWith('/api/cascade/rebuild/operations/')), [
            ['GET', route + relay, undefined], ['POST', snapshotRoute, { linkId: second }], ['GET', route + relay, undefined],
        ]);
        assert.ok(requests.some(([method, path]) => method === 'GET' && path.endsWith(`/${snapshotId}/journal`)));
        assert.equal(await browser.evaluate(`${valueOf(snapshot)}.hidden`), true);
        assert.equal(await browser.evaluate(`${valueOf(snapshot)}.getClientRects().length`), 0);
        assert.equal(await browser.evaluate(`${valueOf(snapshotSelect)}.value`), reserve);
        assert.equal(await browser.evaluate(`!!${valueOf(meter)}`), false, 'shared meter restored outside the dialog');
        const draftStart = requests.length;
        await browser.evaluate(setChoice(reserve));
        const save = `${row} [data-reserve-save]`;
        const preview = `${row} [data-reserve-preview]`;
        await browser.click(save);
        await browser.wait(`${textOf(editStatus)} === ${quote(words.saveRefused)}`);
        assert.equal(await browser.evaluate(`${valueOf(select)}.value`), reserve);
        assert.equal(await browser.evaluate(`${valueOf(save)} === document.activeElement`), true);
        await browser.click(save);
        await browser.wait(`${textOf(editStatus)} === ${quote(words.saved)}`);
        assert.deepEqual(requests.slice(draftStart).filter(([, path]) => !path.startsWith('/api/cascade/rebuild/operations/')), [
            ['PUT', route + anchor, { nodeId: reserve }],
            ['GET', route + relay, undefined], ['PUT', route + anchor, { nodeId: reserve }], ['GET', route + relay, undefined]]);
        await browser.click(preview);
        const warning = '#rebuildPreviewWarning';
        await browser.wait(`${valueOf('#rebuildPreview')}.open && ${textOf(warning)} === ${quote(prerequisite)}`);
        assert.equal(await browser.evaluate(`${valueOf(warning)}.getClientRects().length > 0`), true);
        assert.equal(await browser.evaluate(`${valueOf('#rebuildPreviewApply')}.hidden`), true);
        assert.equal(receipts.length, 0);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`!${valueOf('#rebuildPreview')}.open && ${valueOf(preview)}.getAttribute('aria-disabled') === 'false'`);
        await browser.click(preview);
        await browser.wait('document.getElementById("rebuildPreview").open');
        assert.equal(receipts.length, 0);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`!document.getElementById("rebuildPreview").open && ${valueOf(preview)}.getAttribute('aria-disabled') === 'false'`);
        assert.deepEqual(requests.filter(([method]) => method === 'POST').at(-1), ['POST', '/api/cascade/rebuild/preview', { linkId: anchor }]);
        await browser.click(preview);
        await browser.wait('document.getElementById("rebuildPreview").open');
        await browser.click('#rebuildPreviewApply');
        await browser.wait(`${textOf(editStatus)} === ${quote(t('network.rebuildProgress.status.rolled-back', 'en'))}`);
        assert.equal(applied, prior);
        assert.equal(receipts.length, 1);
        assert.equal(requests.filter(([method, path]) => method === 'GET' && path === route + relay).length, 5);
        await browser.click(preview);
        await browser.wait('document.getElementById("rebuildPreview").open');
        await browser.click('#rebuildPreviewApply');
        await browser.wait(`${textOf(editStatus)} === ${quote(t('network.map.rebuild.applied', 'en'))}`);
        assert.equal(new Set(receipts).size, 2);
        assert.ok(requests.some(([method, path, body]) => method === 'POST' && path === '/api/cascade/topology/deploy'
            && JSON.stringify(body) === JSON.stringify({ linkId: anchor, expectedPreview: ticket })));
        await browser.evaluate(setChoice(''));
        await browser.click(save);
        await browser.wait(`${textOf(editStatus)} === ${quote(words.saved)}`);
        assert.deepEqual(requests.filter(([method]) => method === 'PUT').at(-1), ['PUT', route + anchor, { nodeId: null }]);
        assert.equal(applied, reserve);
        await browser.send('browsingContext.navigate', { context: browser.context, url: url + '?map=1', wait: 'complete' });
        await browser.wait(`${valueOf(`.nmc-card[data-node="${reserve}"] .nm-reserve.applied`)}?.textContent === 'R'`);
        assert.equal(await browser.evaluate(`!!${valueOf(`.nmc-card[data-node="${prior}"] .nm-reserve`)}`), false);
        const opens = requests.length;
        desired = reserve; applied = prior;
        await browser.click('#btnNetworkRefresh');
        await browser.wait(`${valueOf(`.nmc-card[data-node="${reserve}"] .nm-reserve.draft`)}?.textContent === 'R'`);
        assert.equal(await browser.evaluate(`!!${valueOf(`.nmc-card[data-node="${prior}"] .nm-reserve.applied`)}`), true);
        await browser.click('[data-nm-view="graph"]');
        await browser.wait(`${valueOf(`.nmg-card[data-id="${reserve}"] .nm-reserve.draft`)}?.textContent === 'R'`);
        await browser.click('[data-nm-view="geo"]');
        await browser.wait(`${valueOf(`[data-node="${reserve}"] .nm-reserve.draft`)}?.textContent === 'R'`);
        assert.ok(requests.slice(opens).every(([method]) => method === 'GET'));
        assert.deepEqual(errors, []);
    } finally {
        snapshotGate.resolve();
        await browser.close();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
    }
});
