'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const test = require('node:test');
const ejs = require('ejs');

const root = join(__dirname, '../../../..');
const view = join(root, 'views/settings.ejs');
const languageLabels = {
    en: ['Administrators', 'Every administrator has full access to the panel.'],
    ru: ['Администраторы', 'У каждого администратора полный доступ к панели.'],
    'zh-CN': ['管理员', '每位管理员都拥有面板的完整访问权限。'],
};

for (const [lang, [tab, fullAccess]] of Object.entries(languageLabels)) {
    test(`settings renders the localized ${lang} administrators tab with a bounded native dialog`, async () => {
        const locales = require(`../../../locales/${lang}.json`);
        const t = key => key.split('.').reduce((value, segment) => value?.[segment], locales) || key;
        // Server-render the actual Settings template, including its stock sibling tabs.
        const html = await ejs.renderFile(view, {
            lang, locales, t, title: locales.settings.title, page: 'settings', message: null, error: null, appVersion: 'fixture',
            admin: { username: 'fixture', passwordHash: 'private-hash', twoFactor: { enabled: true, secretEncrypted: 'private-ciphertext' } },
            csrfToken: 'fixture-csrf', settings: {}, config: { MONGO_URI: 'mongodb://fixture/' }, ssl: {}, apiKeys: [], validScopes: [], webhookEvents: [],
            baseUrl: 'http://panel.test',
            topHwidUsers: [], homepageInfo: {}, migrationGroups: [], marzbanCfg: {}, accessLogNodes: [], realityGuardEnabled: false,
        });
        assert.match(html, /data-tab="admins"/);
        const section = html.match(/<section[^>]*id="tab-admins"[\s\S]*?<\/section>/)?.[0];
        assert.ok(section);
        assert.ok(html.includes(`data-label="${tab}"`), 'localized tab label is absent');
        assert.ok(section.includes(fullAccess));
        assert.match(section, /<dialog[^>]*aria-labelledby="panel-admin-dialog-title"/);
        assert.match(section, /name="currentPassword"[^>]*autocomplete="current-password"/);
        assert.match(section, /name="totpToken"[^>]*autocomplete="one-time-code"/);
        assert.match(section, /name="newPassword"[^>]*autocomplete="new-password"/);
        assert.match(section, /name="confirmPassword"/);
        assert.match(section, /data-csrf="fixture-csrf"/);
        assert.match(section, /\/panel\/settings\?tab=security/);
        assert.doesNotMatch(section, /private-hash|private-ciphertext|adminAccounts\.[a-z]/);
        const data = JSON.parse(section.match(/<script type="application\/json"[^>]*>([^<]+)<\/script>/)[1]);
        for (const key of ['busy', 'duplicate', 'lastAdmin', 'outcomeUnknown', 'openOperation', 'resetConfirm', 'deleteConfirm', 'rollbackRunning']) {
            assert.equal(typeof data[key], 'string');
            assert.ok(data[key].trim());
        }
        assert.ok(data.operations['l2tp-install-recovery']);
        const script = readFileSync(join(root, 'public/js/panel-admins.js'), 'utf8');
        assert.match(script, /\['rollbackRunning', 'rollbackRunning'\]/);
        const digest = createHash('sha256').update(script).digest('hex').slice(0, 16);
        assert.ok(html.includes(`/js/panel-admins.js?v=${digest}"`));
        assert.match(html, /max-height:\s*calc\(100dvh\s*-\s*2rem\)/);
        assert.match(html, /@media\s*\(max-width:\s*600px\)/);
        assert.doesNotMatch(section, /prefers-color-scheme|\bcolor-scheme\s*:/,
            'Administrators must inherit the dark panel palette regardless of the OS scheme');
        assert.match(html, /\.panel-admin-dialog\s*\{[^}]*var\(--bg-secondary\)/);
    });
}
