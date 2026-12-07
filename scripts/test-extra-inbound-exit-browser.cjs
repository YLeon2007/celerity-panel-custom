'use strict';

// Real node card and shared Preview assets, with only panel replies modeled.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces, tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { getLocale, t } = require('../src/middleware/i18n');

const root = join(__dirname, '..');
const [source, peer, reverse, forward, stale] = '12345'.split('').map(n => n.repeat(24));
const csrf = 'A'.repeat(43);
const list = '/panel/nodes';
const card = `${list}/${source}`;
const exitError = t('nodes.xrayExtraInboundExitInvalid', 'en');
const rejectedCard = `${card}?error=${encodeURIComponent(exitError)}`;
const preview = '/api/cascade/rebuild/preview';
const field = 'xray_extra_exitLinkId';
const tagField = 'xray_extra_inboundTag';
const picker = `[name="${field}"]`;
const row = tag => `#extraInboundsContainer > details[data-inbound-tag=${JSON.stringify(tag)}]`;
const [firstTag, secondTag] = ['extra-one', 'extra-two'];
const via = `relay:${peer}`;
const options = [
    { id: reverse, label: 'Reverse & <em data-fixture-label>first</em>' },
    { id: forward, label: 'Forward gateway' },
    { id: via, label: 'Relay gateway', viaRelay: true },
];
const node = {
    _id: source, name: 'Portal fixture', ip: '192.0.2.10', type: 'xray', cascadeRole: 'portal', active: true, groups: [], port: 443,
    xray: { security: 'none', inboundTag: 'main-in', extraInbounds: [
        { id: 'first', inboundTag: 'extra-one', port: 444, security: 'none', exitLinkId: stale },
        { id: 'second', inboundTag: 'extra-two', port: 445, security: 'none' },
    ] },
};
const bridge = { _id: peer, name: 'Gateway fixture', type: 'xray', cascadeRole: 'bridge', active: true };
const changes = [
    { nodeId: source, inboundTag: 'extra-one', before: null, after: options[0].label },
    { nodeId: source, inboundTag: 'extra-two', before: options[1].label, after: null },
    { nodeId: stale, inboundTag: 'extra-not-in-roster', before: 'Ignored', after: null },
    { nodeId: source, inboundTag: 'extra-invalid', before: { private: 'fixture-unprojected' }, after: null },
];
const report = { allowed: true, previewId: 'a'.repeat(128), nodes: [source, peer].map((nodeId, i) => ({ nodeId,
    role: i ? 'bridge' : 'portal', profiles: [{ profile: 'main', change: i ? 'unchanged' : 'replace', protectedChanged: false,
        sections: i ? [] : ['routing'] }],
})) };

test('Firefox: per-inbound exits in portal Save and node/link Preview', { timeout: 60_000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo'], 'run only inside the offline Firefox namespace');
    const scratch = mkdtempSync(join(tmpdir(), 'inbound-exit-browser-'));
    const browser = new Firefox();
    let scenario, lang, savedInbounds;
    const requests = [], saves = [], failures = [];
    const server = createServer(async (req, res) => {
        const { pathname: path, searchParams } = new URL(req.url, 'http://fixture.invalid');
        const send = (data, type = 'application/json', status = 200) => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? JSON.stringify(data) : data);
        };
        try {
            if (req.method === 'GET' && path === list) {
                return send(`<!doctype html><a href="${card}">Edit fixture portal</a>`, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && path === card) {
                let cardNode = node;
                if (scenario === 'enabled') cardNode = { ...node, xray: { ...node.xray, extraInbounds: savedInbounds } };
                if (scenario === 'create') cardNode = null;
                if (scenario === 'relay') cardNode = { ...node, cascadeRole: 'relay' };
                if (scenario === 'selected') cardNode = { ...node, xray: { ...node.xray, extraInbounds: node.xray.extraInbounds
                    .map((inbound, i) => ({ ...inbound, exitLinkId: i === 0 ? reverse : null })) } };
                const html = await ejs.renderFile(join(root, 'views/node-form.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), csrfToken: csrf,
                    c3Rebuild: scenario !== 'classic', node: cardNode,
                    ...(scenario !== 'unavailable' && { extraInboundExitOptions: scenario === 'no-links' ? [] : options }),
                    groups: [], error: searchParams.get('error'), panelDomain: '', panelAcmeEmail: '', lastInitScript: '', candidateNodes: [], baseUrl: '',
                    cascadeLinks: cardNode ? [{ _id: reverse, name: 'Direct fixture', portalNode: cardNode, bridgeNode: bridge,
                        status: 'deployed', tunnelPort: 10086 }] : [],
                });
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><link rel="stylesheet" href="/css/style.min.css">${html}`, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && /^\/(js|css|img)\//.test(path)) {
                const type = path.endsWith('.js') ? 'text/javascript' : path.endsWith('.css') ? 'text/css' : 'image/svg+xml';
                try { return send(readFileSync(join(root, 'public', path)), type); } catch { return send({}, 'application/json', 404); }
            }
            if (req.method === 'GET') return send({}, 'application/json', 404);
            const chunks = [];
            for await (const chunk of req) chunks.push(chunk);
            const raw = Buffer.concat(chunks).toString();
            if (req.method === 'POST' && path === card) {
                assert.match(req.headers['content-type'], /^application\/x-www-form-urlencoded\b/);
                const body = new URLSearchParams(raw);
                assert.equal(body.get('_csrf') === csrf, true);
                const exits = body.getAll(field);
                const tags = body.getAll(tagField);
                saves.push({ exits, tags });
                // Match the card route: stale selections return to the unmodified
                // card with an error; successful saves redirect to the listing.
                let location = list;
                if (scenario === 'enabled') {
                    const ids = body.getAll('xray_extra_id');
                    const ports = body.getAll('xray_extra_port');
                    const security = body.getAll('xray_extra_security');
                    assert.equal(exits.length, tags.length);
                    assert.equal(ids.length, tags.length);
                    if (exits.some(id => id && id !== `keep:${stale}` && !options.some(option => option.id === id))) location = rejectedCard;
                    else savedInbounds = tags.map((inboundTag, i) => ({ id: ids[i], inboundTag, port: Number(ports[i]),
                        security: security[i], ...(exits[i].startsWith('relay:') ? { relayExitNodeId: exits[i].slice(6) }
                            : { exitLinkId: exits[i].replace(/^keep:/, '') || null }) }));
                }
                res.setHeader('Location', location);
                return send('', 'text/plain', 302);
            }
            if (req.method === 'POST' && path === preview) {
                assert.equal(req.headers['x-csrf-token'] === csrf, true);
                const selector = JSON.parse(raw);
                requests.push(selector);
                if (scenario === 'remove-in-use') return send({ error: { code: 'REBUILD_EXIT_IN_USE',
                    extraInboundTags: ['extra-one', '<ignored>', 'extra-two', 'extra-one'],
                    message: 'fixture-unprojected' } }, 'application/json', 409);
                return send({ ...report, ...(scenario !== 'unchanged-preview' && { extraInboundExitChanges: changes }) });
            }
            throw new Error(`Unexpected fixture request: ${req.method} ${path}`);
        } catch (error) { failures.push(error.message); return send({}, 'application/json', 500); }
    });
    server.listen(0, '127.0.0.1');
    try {
        await once(server, 'listening');
        await browser.start(scratch);
        // Keep the whole fixture form in view; scroll restoration can move a
        // disclosure or its nested Remove button between hit-test and click.
        await browser.send('browsingContext.setViewport', { context: browser.context,
            viewport: { width: 1440, height: 6000 }, devicePixelRatio: 1 });
        const origin = `http://127.0.0.1:${server.address().port}`;
        let navigation = 0;
        const open = async (mode, language = 'en') => {
            scenario = mode; lang = language;
            savedInbounds = node.xray.extraInbounds;
            await browser.navigate(`${origin}${card}?fixture=${++navigation}`);
        };
        const query = selector => `document.querySelector(${JSON.stringify(selector)})`;
        const editLink = `a[href="${card}"]`;
        const waitForPage = (path, selector) => browser.wait(`location.href === ${JSON.stringify(origin + path)} &&
            document.readyState === 'complete' && Boolean(${query(selector)})`, 5000);
        const reveal = async tag => {
            const disclosure = row(tag), select = `${disclosure} ${picker}`;
            await browser.wait(`Boolean(${query(disclosure)})`, 5000);
            // Disclosure setup only; the selector and form are operated natively.
            await browser.evaluate(`(${query(disclosure)}.open = true)`);
            await browser.wait(`${query(disclosure)}?.open && ${query(select)}?.checkVisibility({ visibilityProperty: true }) &&
                !${query(select)}.matches(':disabled')`, 5000);
        };
        const press = async (selector, value) => {
            const focused = await browser.evaluate(`(() => {
                const control = ${query(selector)};
                control.focus();
                return document.activeElement === control;
            })()`);
            assert.equal(focused, true, `${scenario} ${lang}: cannot focus ${selector}`);
            await browser.send('input.performActions', { context: browser.context,
                actions: [{ type: 'key', id: 'keyboard', actions: [{ type: 'keyDown', value }, { type: 'keyUp', value }] }] });
        };
        const select = async (selector, key, expected) => {
            await press(selector, { Home: '\uE011', End: '\uE010' }[key]);
            assert.equal(await browser.evaluate(`${query(selector)}.value`), expected);
        };
        const formExits = () => browser.evaluate(`new FormData(${query('#nodeForm')}).getAll(${JSON.stringify(field)})`);
        const save = async (exits, tags, redirect = list) => {
            const count = saves.length;
            const start = browser.events.length;
            await browser.click('#nodeForm button[type="submit"]');
            await waitForPage(redirect, redirect === list ? editLink : '#nodeForm');
            assert.deepEqual(failures, []);
            assert.equal(saves.length, count + 1, 'native Save must submit exactly once');
            assert.deepEqual(saves.at(-1), { exits, tags });
            const wire = browser.events.slice(start).filter(e => e.method === 'network.responseCompleted' &&
                [origin + card, origin + redirect].includes(e.params.response.url));
            assert.deepEqual(wire.map(({ params }) => [params.request.method, params.response.status, params.response.url]),
                [['POST', 302, origin + card], ['GET', 200, origin + redirect]]);
        };
        const reopenSavedCard = async exits => {
            await browser.navigate(origin + card);
            await waitForPage(card, '#nodeForm');
            for (const [tag, expected] of exits) {
                assert.equal(await browser.evaluate(`${query(`${row(tag)} ${picker}`)}?.value`), expected, `saved exit for ${tag}`);
            }
            assert.deepEqual(await formExits(), exits.map(([, exit]) => exit));
        };
        const removeFirst = async () => {
            const button = `${row(firstTag)} > summary button.btn-danger`;
            await browser.evaluate(`(() => {
                const control = ${query(button)};
                window.removeHits = 0;
                window.removeClickGuard = new AbortController();
                document.addEventListener('click', e => {
                    if (e.isTrusted && control.contains(e.target)) window.removeHits++;
                    else { e.preventDefault(); e.stopImmediatePropagation(); }
                }, { capture: true, signal: window.removeClickGuard.signal });
                return true;
            })()`);
            for (let attempt = 0; attempt < 3; attempt++) {
                const start = browser.events.length;
                let activationError, completed = false;
                const activation = browser.click(button).catch(error => { activationError = error; })
                    .finally(() => { completed = true; });
                for (let i = 0; i < 60; i++) {
                    if (activationError) throw activationError;
                    const prompt = browser.events.slice(start).find(event => event.method === 'browsingContext.userPromptOpened');
                    if (prompt) {
                        assert.equal(prompt.params.type, 'confirm');
                        await browser.send('browsingContext.handleUserPrompt', { context: browser.context, accept: true });
                        await activation;
                        if (activationError) throw activationError;
                        await browser.wait(`!${query(row(firstTag))}`, 5000);
                        assert.equal(await browser.evaluate('(window.removeClickGuard.abort(), window.removeHits)'), 1);
                        return;
                    }
                    if (completed) break;
                    await sleep(50);
                }
                assert.ok(completed, 'native Remove action did not return');
                // Ignore a guarded pointer mis-hit, not a delivered action.
                // Never repeat an activation that reached the removal control.
                assert.equal(await browser.evaluate(`window.removeHits === 0 && Boolean(${query(button)})`), true,
                    'Remove was activated without its native confirmation');
            }
            assert.fail('Expected native removal confirmation');
        };

        await open('enabled');
        for (const tag of [firstTag, secondTag]) await reveal(tag);
        const first = `${row(firstTag)} ${picker}`, second = `${row(secondTag)} ${picker}`;
        assert.equal(await browser.evaluate(`${query(first)}?.tagName`), 'SELECT', 'existing portal must render a native selector');
        assert.equal(await browser.evaluate(`${query(first)}.labels[0].firstElementChild.textContent`), t('nodes.xrayExtraInboundExit', lang));
        const optionRows = selector => browser.evaluate(`Array.from(${query(selector)}.options, o => [o.value, o.textContent.trim(), o.disabled])`);
        const inherited = t('nodes.xrayExtraInboundExitDefault', lang);
        const available = [['', inherited, false], ...options.map(({ id, label }) => [id, label, false])];
        const missing = t('nodes.xrayExtraInboundExitUnavailable', lang).replace('{id}', stale);
        assert.deepEqual(await optionRows(first), [...available.slice(0, 3), [`keep:${stale}`, missing, false], available[3]]);
        assert.deepEqual(await optionRows(second), available);
        assert.equal(await browser.evaluate(`${query(first)}.selectedOptions[0].textContent.trim()`), missing);
        assert.deepEqual(await formExits(), [`keep:${stale}`, '']);
        assert.equal(await browser.evaluate("document.querySelector('[data-fixture-label]') === null"), true);
        const tags = [firstTag, secondTag];
        await save([`keep:${stale}`, ''], tags);
        await reopenSavedCard([[firstTag, `keep:${stale}`], [secondTag, '']]);
        for (const tag of tags) await reveal(tag);
        await browser.evaluate(`(() => {
            window.exitEvents = [];
            for (const type of ['keydown', 'input', 'change']) ${query('#nodeForm')}.addEventListener(type, e => {
                if (e.target.name === ${JSON.stringify(field)}) window.exitEvents.push([
                    e.target.closest('details').dataset.inboundTag, type, e.isTrusted, e.key ?? e.target.value
                ]);
            });
            return true;
        })()`);
        await select(first, 'Home', '');
        await select(second, 'End', via);
        await browser.click('#addExtraInboundBtn');
        const thirdTags = await browser.evaluate(`Array.from(document.querySelectorAll('#extraInboundsContainer > details'),
            e => e.dataset.inboundTag).filter(tag => !${JSON.stringify(tags)}.includes(tag))`);
        assert.equal(thirdTags.length, 1);
        const [thirdTag] = thirdTags;
        assert.match(thirdTag, /^vless-extra-\d+$/);
        const third = `${row(thirdTag)} ${picker}`;
        assert.deepEqual(await optionRows(third), available);
        assert.equal(await browser.evaluate(`${query(third)}.value`), '');
        assert.deepEqual(await browser.evaluate('window.exitEvents'), [
            [firstTag, 'keydown', true, 'Home'], [firstTag, 'input', true, ''], [firstTag, 'change', true, ''],
            [secondTag, 'keydown', true, 'End'], [secondTag, 'input', true, via], [secondTag, 'change', true, via],
        ]);
        await save(['', via, ''], [...tags, thirdTag]);
        await reopenSavedCard([[firstTag, ''], [secondTag, via], [thirdTag, '']]);
        await removeFirst();
        await save([via, ''], [tags[1], thirdTag]);
        await reopenSavedCard([[secondTag, via], [thirdTag, '']]);
        assert.equal(await browser.evaluate(`Boolean(${query(row(firstTag))})`), false);
        await browser.click('.role-card:has(.role-standalone)');
        assert.deepEqual(await formExits(), []);
        assert.equal(await browser.evaluate(`${query(second)}.disabled`), true);
        await browser.click('.role-card:has(.role-portal)');
        assert.deepEqual(await formExits(), [via, '']);
        await browser.click('#protoHysteriaLabel');
        assert.deepEqual(await formExits(), []);
        await browser.click('#protoXrayLabel');
        assert.deepEqual(await formExits(), [via, '']);

        await open('selected');
        assert.deepEqual(await formExits(), [reverse, ''], 'SSR reload selects the saved link and treats null as inherit');
        await open('no-links');
        assert.deepEqual(await formExits(), [`keep:${stale}`, ''], 'a valid empty roster does not discard stale choices');
        assert.deepEqual(await optionRows(second), [['', inherited, false]]);
        for (const mode of ['classic', 'unavailable', 'relay', 'create']) {
            await open(mode);
            if (mode === 'create') await browser.click('#protoXrayLabel');
            await browser.click('#addExtraInboundBtn');
            assert.equal(await browser.evaluate(`document.querySelectorAll(${JSON.stringify(picker)}).length`), 0, mode);
            assert.equal(await browser.evaluate(`${query('#extraInboundTemplate')}.content.querySelector(${JSON.stringify(picker)}) === null`), true, mode);
            assert.deepEqual(await formExits(), []);
            if (mode === 'classic') await save([], await browser.evaluate('new FormData(document.getElementById("nodeForm")).getAll("xray_extra_inboundTag")'));
        }

        const applyNode = '[data-apply-node-settings]';
        const deployLink = '[data-deploy-rebuild-link]';
        const details = `${query('#rebuildPreviewDetails')}.textContent`;
        const waitDialog = () => browser.wait(`${query('#rebuildPreview')}.open`);
        const openPreview = async (control, selector) => {
            const start = requests.length;
            // As in the offline card harness, activate the visible Preview
            // control through its DOM handler. Select and Save above are native.
            const activated = await browser.evaluate(`(() => {
                const button = ${query(control)};
                if (!button || button.disabled || !button.getClientRects().length) return false;
                button.click();
                return true;
            })()`);
            assert.equal(activated, true, `${scenario} ${lang}: ${control} unavailable`);
            await waitDialog().catch(error => assert.fail(`${lang} ${control}: ${error.message}; requests=${JSON.stringify(requests.slice(start))}`));
            assert.deepEqual(requests.slice(start), [selector]);
            return start;
        };
        const line = (template, values) => template.replace(/\{(tag|before|after)\}/g, (_, key) => values[key]);
        for (const language of ['en', 'ru', 'zh-CN']) {
            const scriptHash = createHash('sha256').update(readFileSync(join(root, 'public/js/rebuild-preview.js'))).digest('hex').slice(0, 16);
            const makeLine = t('network.rebuildPreview.extraInboundExitChange', language);
            const inherit = t('nodes.xrayExtraInboundExitInherit', language);
            assert.match(makeLine, /\{tag\}/);
            const expected = changes.slice(0, 2).map(({ inboundTag: tag, before, after }) =>
                line(makeLine, { tag, before: before ?? inherit, after: after ?? inherit }));
            for (const [control, selector] of [[applyNode, { nodeId: source }], [deployLink, { linkId: reverse }]]) {
                await open('enabled', language);
                assert.deepEqual(await browser.evaluate(`Array.from(${query(second)}.querySelectorAll('optgroup'), o => o.label)`),
                    ['Direct', 'ViaRelay'].map(group => t(`nodes.xrayExtraInboundExit${group}`, language)));
                assert.equal(await browser.evaluate(`Boolean(${query(`script[src="/js/rebuild-preview.js?v=${scriptHash}"]`)})`), true);
                const start = await openPreview(control, selector);
                const text = await browser.evaluate(details);
                for (const delta of expected) assert.ok(text.split('\n').includes(delta));
                assert.ok(!/extra-not-in-roster|extra-invalid|fixture-unprojected/.test(text));
                assert.equal(await browser.evaluate("document.querySelector('#rebuildPreviewDetails [data-fixture-label]') === null"), true);
                assert.equal(await browser.evaluate(`${query('#rebuildPreviewApply')}.hidden`), false);
                await browser.click('#rebuildPreviewCancel');
                await browser.wait(`!${query('#rebuildPreview')}.open && !${query(control)}.disabled`);
                assert.deepEqual(requests.slice(start), [selector]);
            }
            await open('remove-in-use', language);
            const beforeRemove = requests.length;
            await browser.evaluate(`(window.C3RebuildPreview.removeUnreachable({ linkId: ${JSON.stringify(reverse)}, ordinaryOnly: true }), true)`);
            await waitDialog();
            const refusal = t('network.rebuildPreview.extraInboundExitInUse', language);
            assert.match(refusal, /\{tags\}/);
            const warning = `${query('#rebuildPreviewWarning')}.textContent`;
            assert.equal(await browser.evaluate(warning), refusal.replace('{tags}', 'extra-one, extra-two'));
            assert.equal(await browser.evaluate(`${query('#rebuildPreviewApply')}.hidden`), true);
            await browser.click('#rebuildPreviewCancel');
            await browser.wait(`!${query('#rebuildPreview')}.open`);
            assert.deepEqual(requests.slice(beforeRemove), [{ linkId: reverse, remove: true }]);
        }
        await open('unchanged-preview');
        await openPreview(applyNode, { nodeId: source });
        assert.doesNotMatch(await browser.evaluate(details), /extra-one|extra-two/);
        assert.deepEqual(failures, []);
    } finally {
        try {
            if (browser.socket?.readyState === 1) {
                await browser.send('browser.close').catch(() => {});
                if (browser.child.exitCode === null) await Promise.race([once(browser.child, 'exit'), sleep(3000)]);
            }
            const closed = await browser.close();
            assert.equal(closed.profileRemoved, true);
            assert.equal(closed.exitCode, 0);
        } finally {
            server.close(); server.closeAllConnections();
            rmSync(scratch, { recursive: true, force: true });
        }
    }
});
