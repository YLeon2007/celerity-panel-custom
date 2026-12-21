'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const { escapeXML, renderFile } = require('ejs');
const { t } = require('../../middleware/i18n');

const root = join(__dirname, '../../..');
const wizard = join(root, 'views/wizard.ejs');
const taskId = '2ed74f17-6a2c-49ba-924e-8a9bbe1dda18';
const defaults = { hyPort: 443, hyDomain: 'panel.fixture.invalid', xrayPort: 8443 };

for (const lang of ['ru', 'en', 'zh-CN']) test(`shipped wizard entry, scoped progress and cache keys (${lang})`, async () => {
    const words = key => t(key, lang);
    const common = { lang, t: words, csrfToken: 'fixture-csrf', defaults, panelDomain: defaults.hyDomain };
    const form = await renderFile(wizard, { ...common, step: 'self-host', canPrepareCards: true });
    const actions = [...form.matchAll(/<button\b[^>]*name="selfHostAction" value="([^"]+)"[^>]*>([\s\S]*?)<\/button>/g)];
    assert.deepEqual(actions.map(group => group[1]), ['setup', 'save-cards']);
    for (const [group, key] of [[actions[0], 'setupInWizard'], [actions[1], 'saveCards']]) {
        assert.notEqual(words(`wizard.${key}`), `wizard.${key}`);
        assert.ok(group[2].includes(escapeXML(words(`wizard.${key}`))));
    }
    assert.doesNotMatch(form, /<input[^>]*name="selfHostAction"/);
    const classic = await renderFile(wizard, { ...common, step: 'scenario', canPrepareCards: false });
    assert.match(classic, /value="self-host"/);
    assert.doesNotMatch(classic, /name="selfHostAction"/);
    assert.ok(classic.includes(escapeXML(words('wizard.classicManualHint'))));
    const classicForm = await renderFile(wizard, { ...common, step: 'self-host', canPrepareCards: false });
    assert.deepEqual([...classicForm.matchAll(/name="selfHostAction" value="([^"]+)"/g)].map(match => match[1]), ['save-cards']);
    assert.ok(classicForm.includes(escapeXML(words('wizard.classicSaveOnlyHint'))));

    const html = await renderFile(wizard, { ...common, step: 'progress', taskId });
    assert.ok(html.includes(`data-task-id="${taskId}"`));
    assert.match(html, /id="setupIdentityDialog"/);
    assert.doesNotMatch(html, /id="setupIdentityCard"|name="ssh\./);
    assert.match(html, /id="rebuildOperationProgress"[^>]*data-maintenance="1"/s);
    const tags = [...html.matchAll(/(?:src|href)="(\/(?:js|css)\/[\w-]+?\.(?:js|css))\?v=([^"\s]+)"/g)];
    assert.deepEqual(tags.map(([, url]) => url).sort(), [
        '/css/rebuild-progress.css', '/js/maintenance-progress.js', '/js/node-setup-identity.js',
        '/js/rebuild-operation-progress.js', '/js/wizard-setup.js',
    ]);
    for (const [, url, key] of tags) assert.equal(key,
        createHash('sha256').update(readFileSync(join(root, 'public', url))).digest('hex').slice(0, 16), url);
    const hostile = '"><script>unsafe fixture</script>';
    const escaped = await renderFile(wizard, { ...common, step: 'progress', taskId: hostile, csrfToken: hostile });
    assert.ok(escaped.includes(`data-task-id="${escapeXML(hostile)}"`));
    assert.ok(!escaped.includes(hostile));
});
