'use strict';

const assert = require('node:assert/strict');
const { createHash, randomUUID } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { setImmediate: tick } = require('node:timers/promises');
const test = require('node:test');
const { runInNewContext } = require('node:vm');
const ejs = require('ejs');
const { t } = require('../../middleware/i18n');

const root = join(__dirname, '../../..');
const asset = 'rebuild-operation-progress.js';
const [named, unsafe, missing, directoryOnly] = ['1', '2', '3', '4'].map(ch => ch.repeat(24));
const participants = [{ nodeId: named, nodeName: 'Relay North' }, { nodeId: unsafe, nodeName: '<img src=x>' }, { nodeId: missing }];
const labels = `Relay North, #${unsafe}, #${missing}`;
const expected = {
    en: `Sync users on these nodes: ${labels}. User changes made while the lock was held did not reach them.`,
    ru: `Синхронизируйте пользователей на этих узлах: ${labels}. Изменения пользователей, внесённые во время блокировки, не дошли до этих узлов.`,
    'zh-CN': `请在这些节点上同步用户：${labels}。锁定期间的用户变更未同步到这些节点。`,
};
const generic = {
    en: 'Sync users on the nodes of this cascade. User changes made while the lock was held did not reach them.',
    ru: 'Синхронизируйте пользователей на узлах этого каскада. Изменения пользователей, внесённые во время блокировки, не дошли до этих узлов.',
    'zh-CN': '请在此级联的节点上同步用户。锁定期间的用户变更未同步到这些节点。',
};

async function mount(lang, mode, server = { operationId: randomUUID(), confirmation: randomUUID(), released: false }) {
    const html = await ejs.renderFile(join(root, 'views/partials/rebuild-operation-progress.ejs'), {
        t: key => t(key, lang), lang, ordinaryApplyJournal: true,
    });
    const source = readFileSync(join(root, 'public/js', asset), 'utf8');
    const pin = createHash('sha256').update(source).digest('hex').slice(0, 16);
    assert.ok(html.includes(`src="/js/${asset}?v=${pin}"`));
    function element() {
        return { children: [], events: {}, textContent: '',
            addEventListener(type, callback) { this.events[type] = callback; },
            append(...nodes) { this.children.push(...nodes); },
            replaceChildren(...nodes) { this.children = nodes; },
            showModal() { this.open = true; },
            setAttribute() {}, removeAttribute() {},
        };
    }
    const ids = new Map([...html.matchAll(/\bid="([\w-]+)"/g)].map(([, id]) => [id, element()]));
    const byId = id => ids.get(id);
    const controls = new Map([...html.matchAll(/\b(data-(?:(?:delete|recovery)-[\w-]+|ordinary-recovery|original-journal))\b/g)]
        .map(([, name]) => [`[${name}]`, element()]));
    const select = selector => controls.get(selector);
    for (const el of controls.values()) el.querySelector = select;
    const progress = byId('rebuildOperationProgress'), journal = byId('rebuildOperationJournal');
    const [, words] = html.match(/data-words="([^"]+)"/);
    assert.ok(html.includes('data-ordinary-apply-journal="1"'));
    Object.assign(progress, { lang, dataset: { ordinaryApplyJournal: '1',
        words: words.replace(/&#34;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&') },
        querySelector: key => ['progress', 'button'].includes(key) ? element() : undefined });
    journal.querySelector = select;
    const context = { document: { getElementById: byId, createElement: element }, Intl,
        _networkCsrfToken: 'fixture-csrf', confirm: () => mode !== 'cancelled', sessionStorage: { getItem: () => null } };
    context.window = context;
    runInNewContext(source, context);
    const { operationId, confirmation } = server, updatedAt = Date.now();
    const path = `/rebuild/operations/${operationId}/delete-recovery`, catalog = '/rebuild/ordinary-recovery';
    const linkState = mode === 'fence-only' ? 'unproved' : mode === 'committed' || mode === 'lost-committed' ? 'committed' : 'not-committed';
    const requestLog = [];
    const view = { operationId, kind: 'delete', status: 'unknown', updatedAt, linkState,
        nodes: participants.map(row => ({ ...row, state: 'stop' })), releaseConfirmation: confirmation,
        ...(mode === 'fence-only' && { fencePending: true }) };
    context.C3RebuildProgress.bindOrdinaryRecoveryDirectory(async (uri, options) => {
        requestLog.push([options.method || 'GET', uri]);
        if (uri === catalog) return { status: 200, data: { next: null, operations: [{ ...view,
            nodes: [{ nodeId: directoryOnly, nodeName: 'Not in the release roster' }] }] } };
        if (uri === path) return { status: 200, data: server.released
            ? { operationId, kind: 'delete', status: 'unknown', updatedAt, linkState, released: true, nodes: [] } : view };
        assert.equal(uri, `${path}/release`);
        assert.equal(options.method, 'POST');
        assert.equal(options.csrf, 'fixture-csrf');
        assert.equal(JSON.stringify(options.body), JSON.stringify({ confirmed: true, confirmation }));
        if (['committed', 'not-committed', 'lost', 'lost-committed'].includes(mode)) server.released = true;
        if (mode.startsWith('lost')) throw new Error('release reply lost after settlement');
        const data = mode === 'fence-only' ? { state: 'commit-fenced' } : mode === 'unknown'
            ? { state: 'unknown', reason: 'DELETE_RELEASE_UNKNOWN' } : { state: 'released', linkState };
        return { status: 200, data: { operationId, ...data } };
    }, async () => 'fixture-csrf');
    byId('rebuildRecoveryDirectoryRead').events.click();
    await tick();
    byId('rebuildRecoveryDirectoryRows').children[0].children[2].onclick();
    await tick();
    assert.deepEqual(requestLog, [['GET', catalog], ['GET', path]]);
    const next = select('[data-delete-next]'), status = select('[data-delete-status]');
    const read = select('[data-delete-read]'), buttons = select('[data-delete-release]').children;
    return { next, status, read, requestLog, path, buttons, server };
}

for (const [lang, mode] of [['en', 'committed'], ['ru', 'not-committed'], ['zh-CN', 'not-committed']]) {
    test(`surface: ${lang} explicit DELETE release names participants and asks to sync manually`, async () => {
        const ui = await mount(lang, mode);
        const copy = key => t(`network.ordinaryApplyRecovery.deleteRecovery.${key}`, lang);
        const guidance = copy(mode === 'committed' ? 'nextNoRepeat' : 'nextPreview');
        assert.ok(!ui.next.textContent.includes('Relay North'));
        assert.equal(ui.buttons.length, 1);
        await ui.buttons[0].onclick({ detail: 1 });
        assert.equal(ui.next.textContent, `${copy('released')} ${guidance} ${expected[lang]}`);
        assert.equal(ui.next.innerHTML, undefined);
        assert.ok(!ui.next.textContent.includes('Not in the release roster'));
        ui.read.events.click();
        await tick();
        assert.equal(ui.next.textContent, `${copy('released')} ${guidance} ${expected[lang]}`);
        assert.deepEqual(ui.requestLog.slice(2), [['POST', `${ui.path}/release`], ['GET', ui.path]]);
    });
}

for (const lang of Object.keys(expected)) {
    const copy = key => t(`network.ordinaryApplyRecovery.deleteRecovery.${key}`, lang);
    const mode = lang === 'ru' ? 'lost-committed' : 'lost';
    const beforeRelease = copy(mode === 'lost-committed' ? 'nextNoRepeat' : 'waitForRelease');
    const disposition = `${copy('released')} ${copy(mode === 'lost-committed' ? 'nextNoRepeat' : 'nextPreview')}`;

    test(`release readback: ${lang} lost POST reply shows named manual sync only after confirmed GET`, async () => {
        const ui = await mount(lang, mode);
        assert.equal(ui.next.textContent, beforeRelease);
        assert.equal(ui.buttons.length, 1);
        await ui.buttons[0].onclick({ detail: 1 });
        assert.equal(ui.next.textContent, beforeRelease);
        assert.equal(ui.status.textContent, copy('releaseUnknown'));
        assert.deepEqual(ui.requestLog.slice(2), [['POST', `${ui.path}/release`]]);
        ui.read.events.click();
        await tick();
        assert.equal(ui.status.textContent, '');
        assert.deepEqual(ui.requestLog.slice(2), [['POST', `${ui.path}/release`], ['GET', ui.path]]);
        assert.equal(ui.next.textContent, `${disposition} ${expected[lang]}`);
    });

    test(`release readback: ${lang} fresh page without inspected nodes shows generic manual sync`, async () => {
        const old = await mount(lang, mode);
        await old.buttons[0].onclick({ detail: 1 });
        assert.equal(old.status.textContent, copy('releaseUnknown'));
        assert.deepEqual(old.requestLog.slice(2), [['POST', `${old.path}/release`]]);
        const ui = await mount(lang, mode, old.server);
        assert.equal(ui.path, old.path);
        assert.equal(ui.buttons.length, 0);
        assert.deepEqual(ui.requestLog, [['GET', '/rebuild/ordinary-recovery'], ['GET', ui.path]]);
        assert.equal(ui.next.textContent, `${disposition} ${generic[lang]}`);
    });
}

for (const mode of ['cancelled', 'unknown', 'fence-only']) test(`surface: DELETE recovery ${mode} shows no sync notice`, async () => {
    const ui = await mount('en', mode);
    assert.equal(ui.buttons.length, 1);
    await ui.buttons[0].onclick({ detail: 1 });
    assert.ok(!ui.next.textContent.includes('Relay North') && !ui.status.textContent.includes('Relay North'));
    const copy = require('../../locales/en.json').network.ordinaryApplyRecovery.deleteRecovery;
    assert.equal(ui.next.textContent, mode === 'fence-only' ? copy.nextUnproved : copy.waitForRelease);
    if (mode === 'unknown') assert.equal(ui.status.textContent, copy.releaseUnknown);
    if (mode === 'fence-only') assert.equal(ui.status.textContent, copy.commitFenced);
    assert.deepEqual(ui.requestLog.slice(2), ['unknown', 'fence-only'].includes(mode) ? [['POST', `${ui.path}/release`]] : []);
});
