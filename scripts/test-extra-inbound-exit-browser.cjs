'use strict';

// Real node card and Preview assets. Save persistence is modeled; the relay
// Preview reply is replayed verbatim from the separate mounted test.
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
const { carryExtraInboundExits } = require('../src/services/rebuildExtraInboundExitStore');
const { source, direct: peer, legacyLink: reverse, forwardLink: forward, stale, relay, gateway, inlet, relayName,
    firstTag, relayTag: secondTag, previewPath: preview, applyPath } = require('./browser/extra-inbound-relay-fixture.cjs');

const root = join(__dirname, '..');

const csrf = 'A'.repeat(43);
const list = '/panel/nodes';
const card = `${list}/${source}`;
const exitError = t('nodes.xrayExtraInboundExitInvalid', 'en');
const rejectedCard = `${card}?error=${encodeURIComponent(exitError)}`;

const field = 'xray_extra_exitLinkId';
const tagField = 'xray_extra_inboundTag';
const picker = `[name="${field}"]`;
const row = tag => `#extraInboundsContainer > details[data-inbound-tag=${JSON.stringify(tag)}]`;
const via = `relay:${gateway}`;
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
const relayPeer = { ...bridge, _id: relay, name: relayName, cascadeRole: 'relay' };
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

test('Firefox: native per-inbound selector Save and stock dialog with mounted relay Preview', { timeout: 90_000 }, async () => {
    assert.equal(process.env.NODE_ENV, 'production');
    assert.equal(Object.hasOwn(process.env, 'C3_REBUILD_CHAIN_APPLY'), false);
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo'], 'run only inside the offline Firefox namespace');
    assert.ok(process.env.RELAY_PREVIEW_FILE, 'run the separate mounted fixture to produce RELAY_PREVIEW_FILE');
    const mountedPreview = readFileSync(process.env.RELAY_PREVIEW_FILE);
    const scratch = mkdtempSync(join(tmpdir(), 'inbound-exit-browser-'));
    const browser = new Firefox();
    let scenario, lang, savedInbounds;
    const requests = [], saves = [], failures = [], applyPosts = [];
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
                if (['enabled', 'classic', 'mounted-preview'].includes(scenario)) {
                    cardNode = { ...node, xray: { ...node.xray, extraInbounds: savedInbounds } };
                }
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
                        status: 'deployed', tunnelPort: 10086 }, ...(scenario === 'mounted-preview' ? [{ _id: inlet,
                        name: 'Relay ingress', portalNode: cardNode, bridgeNode: relayPeer, status: 'deployed', tunnelPort: 45000 }] : [])] : [],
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
                const encodedExits = new URLSearchParams(exits.map(value => [field, value])).toString();
                assert.equal(raw.split('&').filter(entry => entry.startsWith(`${field}=`)).join('&'), encodedExits);
                saves.push({ exits, tags });
                // Match the card route: stale selections return to the unmodified
                // card with an error; successful saves redirect to the listing.
                let location = list;
                if (['enabled', 'classic'].includes(scenario)) {
                    const ids = body.getAll('xray_extra_id');
                    const ports = body.getAll('xray_extra_port');
                    const security = body.getAll('xray_extra_security');
                    assert.equal(ids.length, tags.length);
                    const next = tags.map((inboundTag, i) => ({ id: ids[i], inboundTag, port: Number(ports[i]), security: security[i] }));
                    if (scenario === 'classic') {
                        assert.equal(body.has(field), false);
                        carryExtraInboundExits({ extraInbounds: savedInbounds }, { extraInbounds: next });
                        savedInbounds = next;
                    } else {
                        assert.equal(exits.length, tags.length);
                        if (exits.some(id => id && id !== `keep:${stale}` && !options.some(option => option.id === id))) {
                            location = rejectedCard;
                        } else savedInbounds = next.map((inbound, i) => ({ ...inbound,
                            ...(exits[i].startsWith('relay:') ? { relayExitNodeId: exits[i].slice(6) }
                                : { exitLinkId: exits[i].replace(/^keep:/, '') || null }) }));
                    }
                }
                res.setHeader('Location', location);
                return send('', 'text/plain', 302);
            }
            if (req.method === 'POST' && path === preview) {
                assert.equal(req.headers['x-csrf-token'] === csrf, true);
                assert.match(req.headers['content-type'], /^application\/json\b/);
                const selector = JSON.parse(raw);
                requests.push(selector);
                if (scenario === 'mounted-preview') {
                    assert.deepEqual(selector, { linkId: inlet });
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
                    return res.end(mountedPreview);
                }
                if (scenario === 'remove-in-use') return send({ error: { code: 'REBUILD_EXIT_IN_USE',
                    extraInboundTags: ['extra-one', '<ignored>', 'extra-two', 'extra-one'],
                    message: 'fixture-unprojected' } }, 'application/json', 409);
                return send({ ...report, ...(scenario !== 'unchanged-preview' && { extraInboundExitChanges: changes }) });
            }
            if (req.method === 'POST' && (path === applyPath || /^\/api\/cascade\/.+\/deploy$/.test(path))) applyPosts.push(path);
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
            if (mode === 'mounted-preview') savedInbounds = savedInbounds.map(inbound => inbound.inboundTag === secondTag
                ? { ...inbound, relayExitNodeId: gateway } : { ...inbound, exitLinkId: reverse });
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
            await press(selector, { Home: '\uE011', End: '\uE010', ArrowDown: '\uE015' }[key]);
            assert.equal(await browser.evaluate(`${query(selector)}.value`), expected);
        };
        const formExits = () => browser.evaluate(`new FormData(${query('#nodeForm')}).getAll(${JSON.stringify(field)})`);
        const activateFormMode = async selector => {
            // This checks the stock form's mode handler. Native gestures for
            // selecting, saving and removing an inbound are exercised separately.
            assert.equal(await browser.evaluate(`(() => {
                const control = ${query(selector)};
                if (!control?.checkVisibility({ visibilityProperty: true }) ||
                    control.getAttribute('aria-disabled') === 'true') return false;
                control.click();
                return true;
            })()`), true, `visible form mode control ${selector}`);
        };
        const save = async (exits, tags, redirect = list) => {
            const count = saves.length;
            const start = browser.events.length;
            const submit = '#nodeForm button[type="submit"]';
            await browser.evaluate(`(() => {
                // Close setup disclosures so their layout cannot move the
                // footer between the BiDi hit-test and the native pointer.
                document.querySelectorAll('#extraInboundsContainer > details[open]').forEach(e => { e.open = false; });
                sessionStorage.removeItem('fixtureSaveSubmit');
                window.saveEvents = [];
                const button = ${query(submit)};
                for (const type of ['pointerdown', 'pointerup', 'click', 'submit', 'invalid']) document.addEventListener(type, e => {
                    const hit = button.contains(e.target);
                    window.saveEvents.push([type, e.isTrusted, hit, e.target.tagName]);
                    if (type === 'click' && !hit) {
                        e.preventDefault();
                        e.stopImmediatePropagation();
                    }
                }, true);
                ${query('#nodeForm')}.addEventListener('submit', e => {
                    sessionStorage.setItem('fixtureSaveSubmit', JSON.stringify([e.isTrusted, e.submitter === button]));
                }, { once: true });
                return true;
            })()`);
            // Only resample a pointer gesture that missed the button and was
            // intercepted above. Never repeat a click delivered to Save.
            for (let attempt = 0; attempt < 3; attempt++) {
                const missedAt = await browser.evaluate('window.saveEvents.length');
                await browser.click(submit);
                const miss = await browser.evaluate(`(() => {
                    const events = window.saveEvents?.slice(${missedAt});
                    return !!events?.some(e => e[0] === 'click' && e[1] && !e[2]) && !events.some(e => e[2]);
                })()`);
                if (!miss || saves.length !== count) break;
            }
            await waitForPage(redirect, redirect === list ? editLink : '#nodeForm').catch(async error => {
                const events = await browser.evaluate('window.saveEvents ?? []');
                assert.fail(`${scenario}/${lang}: ${error.message}; Save events=${JSON.stringify(events)}, ` +
                    `POST count=${saves.length - count}, fixture errors=${JSON.stringify(failures)}`);
            });
            assert.deepEqual(await browser.evaluate("JSON.parse(sessionStorage.getItem('fixtureSaveSubmit'))"), [true, true]);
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
        // As for Save, collapse setup disclosures before measuring the native pointer target.
        await browser.evaluate(`(() => {
            document.querySelectorAll('#extraInboundsContainer > details[open]').forEach(e => { e.open = false; });
            const button = ${query('#addExtraInboundBtn')};
            window.addClicks = [];
            document.addEventListener('click', e => {
                window.addClicks.push([e.isTrusted, button.contains(e.target), e.target.tagName]);
            }, { capture: true, once: true });
            return true;
        })()`);
        await browser.click('#addExtraInboundBtn');
        const addClicks = await browser.evaluate('window.addClicks');
        assert.deepEqual(addClicks.map(([trusted, hit]) => [trusted, hit]), [[true, true]],
            `native Add events: ${JSON.stringify(addClicks)}`);
        const thirdTags = await browser.evaluate(`Array.from(document.querySelectorAll('#extraInboundsContainer > details'),
            e => e.dataset.inboundTag).filter(tag => !${JSON.stringify(tags)}.includes(tag))`);
        assert.equal(thirdTags.length, 1);
        const [thirdTag] = thirdTags;
        assert.match(thirdTag, /^vless-extra-\d+$/);
        const third = `${row(thirdTag)} ${picker}`;
        assert.deepEqual(await optionRows(third), available);
        assert.equal(await browser.evaluate(`${query(third)}.value`), '');
        await reveal(thirdTag);
        await select(third, 'ArrowDown', reverse);
        assert.deepEqual(await browser.evaluate('window.exitEvents'), [
            [firstTag, 'keydown', true, 'Home'], [firstTag, 'input', true, ''], [firstTag, 'change', true, ''],
            [secondTag, 'keydown', true, 'End'], [secondTag, 'input', true, via], [secondTag, 'change', true, via],
            [thirdTag, 'keydown', true, 'ArrowDown'], [thirdTag, 'input', true, reverse], [thirdTag, 'change', true, reverse],
        ]);
        await save(['', via, reverse], [...tags, thirdTag]);
        await reopenSavedCard([[firstTag, ''], [secondTag, via], [thirdTag, reverse]]);
        await removeFirst();
        await save([via, reverse], [tags[1], thirdTag]);
        await reopenSavedCard([[secondTag, via], [thirdTag, reverse]]);
        assert.equal(await browser.evaluate(`Boolean(${query(row(firstTag))})`), false);
        await activateFormMode('.role-card:has(.role-standalone)');
        assert.equal(await browser.evaluate(`${query('#cascadeRole')}.value`), 'standalone');
        assert.deepEqual(await formExits(), []);
        assert.equal(await browser.evaluate(`${query(second)}.disabled`), true);
        await activateFormMode('.role-card:has(.role-portal)');
        assert.equal(await browser.evaluate(`${query('#cascadeRole')}.value`), 'portal');
        assert.deepEqual(await formExits(), [via, reverse]);
        await activateFormMode('#protoHysteriaLabel');
        assert.deepEqual(await formExits(), []);
        await activateFormMode('#protoXrayLabel');
        assert.deepEqual(await formExits(), [via, reverse]);

        await open('selected');
        assert.deepEqual(await formExits(), [reverse, ''], 'SSR reload selects the saved link and treats null as inherit');
        await open('no-links');
        assert.deepEqual(await formExits(), [`keep:${stale}`, ''], 'a valid empty roster does not discard stale choices');
        assert.deepEqual(await optionRows(second), [['', inherited, false]]);
        for (const mode of ['classic', 'unavailable', 'relay', 'create']) {
            await open(mode);
            if (mode === 'create') await activateFormMode('#protoXrayLabel');
            await browser.click('#addExtraInboundBtn');
            assert.equal(await browser.evaluate(`document.querySelectorAll(${JSON.stringify(picker)}).length`), 0, mode);
            assert.equal(await browser.evaluate(`${query('#extraInboundTemplate')}.content.querySelector(${JSON.stringify(picker)}) === null`), true, mode);
            assert.deepEqual(await formExits(), []);
            if (mode === 'classic') {
                const classicTags = await browser.evaluate(`new FormData(${query('#nodeForm')}).getAll(${JSON.stringify(tagField)})`);
                await save([], classicTags);
                const [legacy, untouched] = ['first', 'second'].map(id => savedInbounds.find(inbound => inbound.id === id));
                assert.equal(legacy.exitLinkId, stale, 'legacy form omission preserves the stored link ID');
                assert.equal(Object.hasOwn(untouched, 'exitLinkId'), false, 'omission does not turn absence into null');
                assert.equal(Object.hasOwn(untouched, 'relayExitNodeId'), false);
                scenario = 'enabled';
                await reopenSavedCard(classicTags.map(tag => [tag, tag === firstTag ? `keep:${stale}` : '']));
            }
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
        const relayLines = {
            en: 'Inbound extra-two → Relay fixture → East gateway',
            ru: 'Вход extra-two → Relay fixture → East gateway',
            'zh-CN': '入站 extra-two → Relay fixture → East gateway',
        };
        for (const language of Object.keys(relayLines)) {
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

            await open('mounted-preview', language);
            assert.deepEqual(await formExits(), [reverse, via]);
            const relayDeploy = `[data-deploy-rebuild-link="${inlet}"]`;
            const start = await openPreview(relayDeploy, { linkId: inlet });
            const expectedRelay = relayLines[language];
            assert.equal(await browser.evaluate(`${query('#rebuildPreviewDetails')}.checkVisibility({visibilityProperty: true})`), true);
            assert.deepEqual((await browser.evaluate(details)).split('\n').filter(text => text.includes(secondTag)), [expectedRelay]);
            const warned = await browser.evaluate(`(() => {
                const el = ${query('#rebuildPreviewWarning')};
                return [el.checkVisibility({visibilityProperty: true}), el.textContent];
            })()`);
            const scopedMode = t('network.rebuildPreview.scopedModeIssues.development', language);
            assert.match(scopedMode, /NODE_ENV=development/);
            assert.deepEqual(warned, [true, scopedMode]);
            assert.equal(await browser.evaluate(`${query('#rebuildPreviewApply')}.hidden`), true);
            await browser.click('#rebuildPreviewCancel');
            await browser.wait(`!${query('#rebuildPreview')}.open && !${query(relayDeploy)}.disabled`);
            assert.deepEqual(requests.slice(start), [{ linkId: inlet }]);
            assert.deepEqual(applyPosts, [], 'blocked Preview must not submit Apply');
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
