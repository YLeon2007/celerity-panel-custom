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
const csrf = 'A'.repeat(43), ticket = 'a'.repeat(128), ordinaryLink = 'c'.repeat(24);
const route = '/api/cascade/rebuild/relay-reserve/';
const snapshotRoute = '/api/cascade/rebuild/applied-profile-snapshot';
const snapshotStage = 'applied-profile-snapshot';
const snapshotLabel = { en: 'Applied-profile snapshot', ru: 'Снимок применённых профилей', 'zh-CN': '已应用配置快照' };
const nodes = [[portal, 'Portal', 'portal'], [relay, 'Relay', 'relay'], [gateway, 'Gateway <fixture>', 'bridge'],
    [reserve, 'Reserve <candidate>', 'relay'], [prior, 'Prior reserve', 'relay']].map(([_id, name, cascadeRole]) =>
    ({ _id, name, cascadeRole, active: true, type: 'xray', groups: [], status: 'deployed' }));
const primaryButton = `#nodesTable [data-relay-reserve="${relay}"]`;
const row = `[data-reserve-chain="${anchor}"]`;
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
    assert.doesNotMatch(html, /data-reserve-snapshot/);
    assert.equal(getLocale(lang).network.rebuildProgress.stage[snapshotStage], snapshotLabel[lang]);
    assert.ok(html.includes(snapshotLabel[lang]), 'shared meter serializes the new stage');
    const labels = JSON.parse(html.match(/window\._networkRebuildPreviewI18n = (.+);/)[1]);
    const guidance = getLocale(lang).network.rebuildPreview.previewGuidance;
    assert.deepEqual(labels.previewGuidance, guidance);
    assert.match(labels.previewGuidance.openLink, /\{id\}/);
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
    let guidanceMode;
    const gates = { save: Promise.withResolvers(), reservePreview: Promise.withResolvers(), ordinaryPreview: Promise.withResolvers() };
    const journals = new Map();
    const observed = {};
    const lang = 'ru';
    const label = snapshotLabel[lang];
    const prerequisite = t('network.relayReserve.snapshotRequired', lang);
    const mismatch = t('network.relayReserve.snapshotProfileMismatch', lang);
    async function capture(req, kind, name) {
        const id = req.headers['x-rebuild-operation-id'];
        assert.match(id, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
        assert.equal(req.headers['x-rebuild-operation-journal'], '1');
        assert.equal(journals.has(id), false);
        observed[name] = id;
        const journal = { operationId: id, kind, status: 'running',
            percent: 33, total: 3, completed: 1, current: { step: snapshotStage }, events: [] };
        journals.set(id, journal);
        await gates[name].promise;
        journal.status = name === 'ordinaryPreview' ? 'failed' : 'succeeded';
    }
    const chains = () => [anchor, second].map((linkId, index) => ({ linkId, gatewayId: gateway, gatewayName: nodes[2].name,
        reserveNodeId: index ? null : desired, appliedReserveNodeId: index ? null : applied,
        snapshotMissing: index ? 'true' : true, // Stale advisory from an older server must not create a control.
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
                // The ordinary node card's stock link-selected control shares this Preview script.
                const ordinary = `<div class="cascade-link-actions"><button type="button" data-deploy-rebuild-link="${ordinaryLink}">
                    ${ejs.escapeXML(t('network.relayReserve.preview', lang))}</button><div data-link-deploy-status role="status"></div></div>`;
                const node = `<div data-node-settings-action><button type="button" data-apply-node-settings="${portal}">Portal</button>
                    <div data-node-settings-status role="status"></div></div>`;
                return send(`<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/css/style.min.css">
                    ${ordinary}${node}${await page(lang, true, url.searchParams.has('map'))}`, 200, 'text/html');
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
                assert.notEqual(path, snapshotRoute, 'no separate snapshot request');
                if (req.method === 'PUT' && path === route + anchor) {
                    assert.equal(pendingSaveAck, false);
                    if (refuse) { refuse = false; return send({ error: { code: 'FIXTURE_UNRECOGNIZED', message: '<private error>' } }, 409); }
                    assert.ok(body.nodeId === reserve || body.nodeId === null);
                    if (body.nodeId === reserve) await capture(req, 'reserve-draft', 'save');
                    desired = body.nodeId;
                    pendingSaveAck = true;
                    return send({ success: true });
                }
                if (path === '/api/cascade/topology' && req.method === 'GET') return send(topology());
                if (path === '/api/cascade/rebuild/preview' && req.method === 'POST') {
                    if (guidanceMode && body.nodeId === portal && !body.linkId) {
                        assert.deepEqual(body, { nodeId: portal });
                        return send({ error: { code: 'REBUILD_NODE_SELECTION_DISABLED', ...(guidanceMode === 'unique' && {
                            previewGuidance: { kind: 'incident-link', nodeId: portal, linkId: ordinaryLink },
                        }) } }, 409);
                    }
                    if (body.linkId === ordinaryLink) {
                        if (guidanceMode === 'unique') {
                            assert.deepEqual(body, { nodeId: portal, linkId: ordinaryLink, intent: 'incident-link-observation' });
                            return send({ allowed: true, nodes: report.nodes });
                        }
                        assert.deepEqual(body, { linkId: ordinaryLink });
                        if (guidanceMode === 'unchanged') return send({ ...report, allowed: false, transitBlocked: true,
                            transitRefusal: 'REBUILD_ORDINARY_SCOPED_EXACT_PROFILES', previewGuidance: { kind: 'no-changes' },
                            nodes: [{ nodeId: relay, profiles: [{ profile: 'main', change: 'unchanged', protectedChanged: false, sections: [] }] }],
                        });
                        if (guidanceMode === 'scope') return send({ error: { code: 'REBUILD_SHORT_LINK_SCOPE_UNPROVED',
                            message: '<private fixture error>', previewGuidance: { kind: 'short-link-scope', reason: 'predecessor-profile-mismatch' },
                        } }, 409);
                        await capture(req, 'preview', 'ordinaryPreview');
                        return send({ error: { code: 'REBUILD_APPLIED_SNAPSHOT_PROFILE_MISMATCH', message: mismatch } }, 409);
                    }
                    assert.deepEqual(body, { linkId: anchor });
                    if (refusePreview) {
                        refusePreview = false;
                        return send({ error: { code: 'REBUILD_RESERVE_SNAPSHOT_MISSING', message: prerequisite } }, 409);
                    }
                    if (!observed.reservePreview) await capture(req, 'preview', 'reservePreview');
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
                const journalId = path.match(/^\/api\/cascade\/rebuild\/operations\/([^/]+)\/journal$/)?.[1];
                if (req.method === 'GET' && journals.has(journalId)) return send(journals.get(journalId));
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
        const words = getLocale(lang).network.relayReserve;
        await browser.send('browsingContext.navigate', { context: browser.context, url, wait: 'complete' });
        await browser.click(primaryButton);
        await browser.wait(`${valueOf(select)}?.options.length === 2`);
        assert.deepEqual(requests, [['GET', route + relay, undefined]], 'opening only reads the reserve list');
        const progressId = '#rebuildOperationProgress';
        const reserveMeter = `#rebuildRelayReserve ${progressId}`;
        const initialPosition = `window.fixtureProgressParent === ${valueOf(progressId)}.parentNode &&
            window.fixtureProgressNext === ${valueOf(progressId)}.nextSibling && !${valueOf(progressId)}.hasAttribute('data-in-confirmation')`;
        await browser.evaluate(`(() => {
            window.fixtureProgressParent = ${valueOf(progressId)}.parentNode;
            window.fixtureProgressNext = ${valueOf(progressId)}.nextSibling;
        })()`);
        const visible = async selector => browser.evaluate(`(() => {
            const node = ${valueOf(selector)};
            if (!node) return false;
            const rect = node.getBoundingClientRect();
            return !!rect.width && !!rect.height && node.contains(document.elementFromPoint(rect.x + rect.width / 2, rect.y + rect.height / 2));
        })()`);
        const waitForCapture = async meter => {
            const stage = `${meter} [data-progress-text]`;
            await browser.wait(`${textOf(stage)} === ${quote(label)} && ${textOf(`${meter} [data-progress-percent]`)} === '33%'`);
            assert.equal(await visible(stage), true, 'snapshot stage text is visible, not obscured by a top layer');
        };
        assert.equal(await browser.evaluate(`!!${valueOf('[data-reserve-snapshot]')}`), false, 'legacy advisory has no action');
        const draftStart = requests.length;
        await browser.evaluate(setChoice(reserve));
        const save = `${row} [data-reserve-save]`;
        const preview = `${row} [data-reserve-preview]`;
        await browser.click(save);
        await browser.wait(`${textOf(editStatus)} === ${quote(words.saveRefused)}`);
        assert.equal(await browser.evaluate(`${valueOf(select)}.value`), reserve);
        assert.equal(await browser.evaluate(`${valueOf(save)} === document.activeElement`), true);
        const acceptedSaveStart = requests.length;
        await browser.click(save);
        await waitForCapture(reserveMeter);
        await browser.evaluate(`${valueOf(save)}.click()`);
        assert.deepEqual(requests.slice(acceptedSaveStart).filter(([method]) => method !== 'GET'),
            [['PUT', route + anchor, { nodeId: reserve }]], 'while capturing, no second PUT or snapshot POST');
        assert.ok(requests.some(([method, path]) => method === 'GET' && path.endsWith(`/${observed.save}/journal`)));
        assert.equal(await browser.evaluate(`${valueOf('#rebuildPreview')}.open`), false);
        gates.save.resolve();
        await browser.wait(`${textOf(editStatus)} === ${quote(words.saved)}`);
        assert.equal(await browser.evaluate(initialPosition), true, 'Save restores the shared meter to its exact slot');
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
        await waitForCapture(reserveMeter);
        assert.equal(await browser.evaluate(`${valueOf('#rebuildPreview')}.open`), false, 'reserve stays open while global Preview is fetched');
        assert.notEqual(observed.save, observed.reservePreview);
        assert.ok(requests.some(([method, path]) => method === 'GET' && path.endsWith(`/${observed.reservePreview}/journal`)));
        gates.reservePreview.resolve();
        await browser.wait('document.getElementById("rebuildPreview").open');
        assert.equal(await browser.evaluate(`!!${valueOf(`#rebuildPreview ${progressId}`)}`), true,
            'the existing confirmation owns the meter after original Preview finishes');
        assert.equal(receipts.length, 0);
        await browser.click('#rebuildPreviewCancel');
        await browser.wait(`!document.getElementById("rebuildPreview").open && ${valueOf(preview)}.getAttribute('aria-disabled') === 'false'`);
        assert.equal(await browser.evaluate(initialPosition), true, 'closing confirmation restores the meter');
        assert.deepEqual(requests.filter(([method]) => method === 'POST').at(-1), ['POST', '/api/cascade/rebuild/preview', { linkId: anchor }]);
        await browser.click(preview);
        await browser.wait('document.getElementById("rebuildPreview").open');
        await browser.click('#rebuildPreviewApply');
        await browser.wait(`${textOf(editStatus)} === ${quote(t('network.rebuildProgress.status.rolled-back', lang))}`);
        assert.equal(applied, prior);
        assert.equal(receipts.length, 1);
        assert.equal(requests.filter(([method, path]) => method === 'GET' && path === route + relay).length, 4,
            'one initial list and readbacks for the two Saves and rolled-back Apply');
        await browser.click(preview);
        await browser.wait('document.getElementById("rebuildPreview").open');
        await browser.click('#rebuildPreviewApply');
        await browser.wait(`${textOf(editStatus)} === ${quote(t('network.map.rebuild.applied', lang))}`);
        assert.equal(new Set(receipts).size, 2);
        assert.ok(requests.some(([method, path, body]) => method === 'POST' && path === '/api/cascade/topology/deploy'
            && JSON.stringify(body) === JSON.stringify({ linkId: anchor, expectedPreview: ticket })));
        await browser.evaluate(setChoice(''));
        await browser.click(save);
        await browser.wait(`${textOf(editStatus)} === ${quote(words.saved)}`);
        assert.deepEqual(requests.filter(([method]) => method === 'PUT').at(-1), ['PUT', route + anchor, { nodeId: null }]);
        assert.equal(applied, reserve);
        await browser.click('[data-reserve-close]');
        await browser.wait(`!${valueOf('#rebuildRelayReserve')}.open`);
        const ordinaryStart = requests.length;
        await browser.click(`[data-deploy-rebuild-link="${ordinaryLink}"]`);
        await waitForCapture(progressId);
        assert.equal(await browser.evaluate(initialPosition), true, 'standalone scoped Preview needs no modal attachment');
        gates.ordinaryPreview.resolve();
        await browser.wait(`${valueOf('#rebuildPreview')}.open && ${textOf(warning)} === ${quote(mismatch)}`);
        assert.equal(await visible(warning), true);
        assert.equal(await browser.evaluate(`${valueOf('#rebuildPreviewApply')}.hidden`), true);
        await browser.click('#rebuildPreviewCancel');
        assert.deepEqual(requests.slice(ordinaryStart).filter(([method]) => method !== 'GET'),
            [['POST', '/api/cascade/rebuild/preview', { linkId: ordinaryLink }]]);
        assert.equal(requests.some(([, path]) => path === snapshotRoute), false);

        const guidance = getLocale(lang).network.rebuildPreview.previewGuidance;
        const nodeButton = `[data-apply-node-settings="${portal}"]`, linkButton = `[data-deploy-rebuild-link="${ordinaryLink}"]`;
        const apply = '#rebuildPreviewApply', followup = '#rebuildPreviewFollowup', title = '#rebuildPreviewTitle';
        const modal = valueOf('#rebuildPreview');
        const hear = (selector, text) => browser.wait(`${modal}.open && ${textOf(selector)} === ${quote(text)}`);
        const dismiss = async opener => {
            await browser.click('#rebuildPreviewCancel');
            await browser.wait(`!${modal}.open && !${valueOf(opener)}.disabled`);
        };
        const guidanceStart = requests.length;
        guidanceMode = 'unique';
        await browser.click(nodeButton);
        await hear(warning, guidance.incidentLink);
        assert.equal(await visible(followup), true);
        assert.equal(await visible(apply), false);
        assert.equal(await browser.evaluate(textOf(followup)), guidance.openLink.replace('{id}', ordinaryLink));
        assert.deepEqual(requests.slice(guidanceStart).filter(([method]) => method !== 'GET'),
            [['POST', '/api/cascade/rebuild/preview', { nodeId: portal }]]);
        await browser.click(followup);
        await hear(title, guidance.linkPreviewTitle);
        assert.equal(await visible(apply), false, 'the follow-up remains read-only for an allowed link report');
        await dismiss(nodeButton);

        guidanceMode = 'ambiguous';
        await browser.click(nodeButton);
        await hear(warning, guidance.chooseLink);
        assert.equal(await visible(followup), false);
        await dismiss(nodeButton);

        guidanceMode = 'unchanged';
        await browser.click(linkButton);
        await hear(title, 'Нет изменений');
        assert.equal(await visible(apply), false);
        assert.equal(await visible(followup), false);
        await dismiss(linkButton);

        guidanceMode = 'scope';
        await browser.click(linkButton);
        await hear(warning, guidance.shortLinkReasons['predecessor-profile-mismatch']);
        assert.equal(await visible(warning), true);
        assert.equal(await visible(apply), false);
        await dismiss(linkButton);
        assert.deepEqual(requests.slice(guidanceStart).filter(([method]) => method !== 'GET'),
            [{ nodeId: portal }, { nodeId: portal, linkId: ordinaryLink, intent: 'incident-link-observation' },
                { nodeId: portal }, { linkId: ordinaryLink }, { linkId: ordinaryLink }]
                .map(selector => ['POST', '/api/cascade/rebuild/preview', selector]));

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
        Object.values(gates).forEach(gate => gate.resolve());
        await browser.close();
        await new Promise(resolve => server.close(resolve));
        rmSync(scratch, { recursive: true, force: true });
    }
});
