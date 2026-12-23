'use strict';

// Real node form and assets in Firefox, DOM activation, modeled panel replies.
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { createServer } = require('node:http');
const { networkInterfaces } = require('node:os');
const { join, resolve } = require('node:path');
const { test } = require('node:test');
const ejs = require('ejs');
const { Firefox, sleep } = require('../browser-assets-wave8/firefox-bidi.cjs');
const { t, getLocale } = require('../src/middleware/i18n');

const root = resolve(__dirname, '..');
const source = '1'.repeat(24), peer = '2'.repeat(24), linkId = '3'.repeat(24);
const expectedPreview = 'a'.repeat(128), token = 'b'.repeat(64), csrf = 'A'.repeat(43);
const node = { _id: source, name: 'Portal fixture', type: 'xray', cascadeRole: 'portal', active: true, groups: [] };
const bridge = { ...node, _id: peer, name: 'Bridge fixture', cascadeRole: 'bridge' };
const page = `/panel/nodes/${source}`;
const api = '/api/cascade', linkPath = `${api}/links/${linkId}`;
const precheck = `/panel/delete-precheck/link/${linkId}`;
const jobId = '4'.repeat(24);
const pendingJob = { version: 2, kind: 'link.delete', jobId, linkId, desiredSaved: true, status: 'queued' };
const previewPath = `${api}/rebuild/preview`, deployPath = `${api}/topology/deploy`;
const planPath = `${api}/rebuild/links/${linkId}/remove-unreachable`;
const report = { allowed: true, previewId: expectedPreview, nodes: [source, peer].map(nodeId => ({ nodeId,
    profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }],
})) };
const row = '.cascade-links-table tbody tr';
const actions = `${row} .cascade-link-actions button`;
const approve = '#rebuildPreviewApply', close = '#rebuildPreviewCancel';
const offered = "document.querySelector('#rebuildPreview')?.open && !document.querySelector('#rebuildPreviewApply').hidden";
const warning = "document.querySelector('#rebuildPreviewWarning').textContent";

test('Firefox: node-card cascade actions are bound to the stock Rebuild Preview', { timeout: 75000 }, async () => {
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const scratch = mkdtempSync(join(process.env.TMPDIR, 'node-card-cascade-'));
    const browser = new Firefox();
    const deletionIds = new Set();
    let scenario, present, ledger, errors, pageReads = 0;
    const server = createServer(async (req, res) => {
        const path = new URL(req.url, 'http://fixture.invalid').pathname;
        const send = (data, status = 200, type = 'application/json') => {
            res.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
            res.end(type === 'application/json' ? JSON.stringify(data) : data);
        };
        try {
            if (req.method === 'GET' && path === page) {
                pageReads++;
                const lang = 'en';
                const html = await ejs.renderFile(join(root, 'views/node-form.ejs'), {
                    lang, t: key => t(key, lang), locales: getLocale(lang), csrfToken: csrf,
                    c3Rebuild: !scenario.startsWith('classic'), c3RemoveUnreachable: scenario !== 'flag-off',
                    node, groups: [], error: null, panelDomain: '', panelAcmeEmail: '', lastInitScript: '', candidateNodes: [], baseUrl: '',
                    cascadeLinks: present ? [{ _id: linkId, name: 'Cascade fixture', portalNode: node, bridgeNode: bridge,
                        status: 'deployed', tunnelPort: 10086 }] : [],
                });
                res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:");
                return send(`<!doctype html><link rel="stylesheet" href="/css/style.min.css">${html}`, 200, 'text/html; charset=utf-8');
            }
            if (req.method === 'GET' && /^\/(js|css|img)\//.test(path)) {
                const type = path.endsWith('.js') ? 'text/javascript' : path.endsWith('.css') ? 'text/css' : 'image/svg+xml';
                try { return send(readFileSync(join(root, 'public', path)), 200, type); } catch { return send({}, 404); }
            }
            if (req.method === 'GET' && path === precheck) {
                ledger.push(['GET', path]);
                return send({ version: 1, target: { kind: 'link', id: linkId, label: 'Cascade fixture', presence: 'present' },
                    coverage: 'complete', dependencies: [], blockers: [], hosts: [], links: [],
                    chain: { state: 'none', steps: [] }, clientImpact: { kind: 'unknown' },
                    actions: { standard: true, unreachable: !scenario.startsWith('classic') && scenario !== 'flag-off', retire: false, chain: false } });
            }
            if (req.method === 'GET' && path.startsWith(`${api}/links/auto-deploy-jobs/`)) {
                ledger.push(['GET', path]);
                throw new Error('Frozen Classic must not start job polling');
            }
            if (req.method === 'GET' && path === linkPath) {
                ledger.push(['GET', path]);
                return present ? send({ _id: linkId, status: 'deployed' }) : send({ error: { code: 'CASCADE_LINK_NOT_FOUND' } }, 404);
            }
            if (req.method === 'GET' && path === `${api}/links`) {
                ledger.push(['GET', path]);
                return send({ topologyRevision: 7 });
            }
            if (req.method === 'GET') return send({}, 404);
            assert.equal(req.headers['x-csrf-token'], csrf);
            assert.match(req.headers.origin, /^http:\/\/127\.0\.0\.1:/);
            const parts = [];
            for await (const part of req) parts.push(part);
            const body = JSON.parse(Buffer.concat(parts));
            ledger.push([req.method, path, body]);
            if (scenario === 'classic' && path === deployPath) return send({ success: true });
            if (path === `${planPath}/preview`) return send({ linkId, mode: scenario === 'offline-remove' ? 'one-side' : 'ordinary',
                changes: [], dependencies: [], skipped: scenario === 'offline-remove' ? [peer] : [],
                ...(scenario === 'offline-remove' && { token, applyNodeId: source, applyNodeName: node.name,
                    skippedEndpoints: [{ nodeId: peer, name: bridge.name }] }),
            });
            if (path === previewPath && scenario === 'offline-deploy') {
                return send({ error: { code: 'REBUILD_XRAY_VERSION_UNKNOWN', sshFailure: {
                    nodeId: peer, nodeName: bridge.name, removeHint: true,
                } } }, 409);
            }
            if (path === previewPath) return send(body.remove === true ? { ...report, removal: true } : report);
            if (path === deployPath) return send({ ...report, executionMode: 'rebuild', status: 'succeeded',
                operationId: req.headers['x-rebuild-operation-id'] });
            if (path === linkPath && req.method === 'DELETE') {
                if (!scenario.startsWith('classic')) {
                    const operationId = req.headers['x-rebuild-operation-id'];
                    assert.match(operationId, /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
                    assert.equal(deletionIds.has(operationId), false);
                    deletionIds.add(operationId);
                    assert.equal(body.expectedPreview, expectedPreview);
                    present = false;
                    return send({ ...report, removal: true, deleted: linkId, executionMode: 'rebuild',
                        operationId, kind: 'delete', deleteOutcome: 'applied' });
                }
                assert.equal(req.headers['idempotency-key'], undefined, 'keep the frozen Classic DELETE envelope');
                if (scenario === 'classic-pending') return send({ job: pendingJob }, 202);
                present = false;
                return send({ links: [], topologyRevision: 8 });
            }
            if (path === `${planPath}/confirm`) {
                present = false;
                return send({ outcome: 'panel-only', deleted: linkId, applyNodeId: source });
            }
            throw new Error(`Unexpected ${req.method} ${path}`);
        } catch (err) { errors?.push(err.message); send({}, 500); }
    });
    server.listen(0, '127.0.0.1');
    try {
        await once(server, 'listening');
        await browser.start(scratch);
        const origin = `http://127.0.0.1:${server.address().port}`;
        const open = async name => {
            scenario = name; present = true; ledger = []; errors = [];
            await browser.navigate(origin + page);
            assert.equal(await browser.evaluate(`document.querySelectorAll(${JSON.stringify(actions)}).length`), 2);
            await browser.evaluate(`(sessionStorage.removeItem('fixtureConfirmed'), window.fixturePrompts = 0, window.confirm = () => {
                window.fixturePrompts++;
                sessionStorage.setItem('fixtureConfirmed', String(window.fixturePrompts));
                return ${name.startsWith('classic')};
            }, true)`);
        };
        const activate = async selector => assert.equal(await browser.evaluate(`(() => {
            const button = document.querySelector(${JSON.stringify(selector)});
            if (!button || !button.getClientRects().length || button.disabled) return false;
            button.click();
            return true;
        })()`), true, `Cannot activate ${selector}`);
        const deploy = () => activate(`${actions}:first-of-type`);
        const remove = async (action = 'standard') => {
            await activate(`${actions}:last-of-type`);
            const selector = `#deleteWindow [data-delete-action="${action}"]`;
            await browser.wait(`!!document.querySelector(${JSON.stringify(selector)})`);
            expect([['GET', precheck]]);
            await activate(selector);
        };
        const noClassicPrompt = async () => assert.equal(await browser.evaluate('window.fixturePrompts'), 0);
        const expect = entries => { assert.deepEqual(errors, []); assert.deepEqual(ledger, entries); };
        const ordinary = ['POST', previewPath, { linkId, remove: true }];
        const removeWrite = ['DELETE', linkPath, { expectedPreview }];
        const deployPreview = ['POST', previewPath, { linkId }];
        const plan = ['POST', `${planPath}/preview`, {}];
        const readback = ['GET', linkPath];
        const frozenClassic = async () => {
            assert.deepEqual(await browser.evaluate(`[
                typeof window.C3DeleteWindow, typeof window.C3RebuildPreview,
                !!document.querySelector('#deleteWindow'),
                !!document.querySelector('script[src^="/js/delete-window.js"]'),
                typeof cascadeAction, typeof cascadeDelete,
            ]`), ['undefined', 'undefined', false, false, 'function', 'function']);
        };

        await open('deploy');
        await deploy();
        await noClassicPrompt();
        await browser.wait(offered, 5000);
        expect([deployPreview]);
        await activate(approve);
        await browser.wait(`document.querySelector('[data-link-deploy-status]')?.textContent === ${JSON.stringify(t('network.map.rebuild.applied', 'en'))}`);
        expect([deployPreview, ['POST', deployPath, { linkId, expectedPreview }]]);

        await open('offline-deploy');
        await deploy();
        const sshRefusal = t('network.rebuildPreview.coreSsh.unreachableRemove', 'en').replace('{nodeName}', bridge.name);
        await browser.wait("document.querySelector('#rebuildPreview')?.open");
        expect([deployPreview]);
        assert.equal(await browser.evaluate(warning), sshRefusal);
        assert.equal(await browser.evaluate(offered), false);
        await activate(close);
        expect([deployPreview]);

        for (const [name, previews, write] of [
            ['ordinary-remove', [plan, ordinary], removeWrite],
            ['offline-remove', [plan], ['POST', `${planPath}/confirm`, { token }]],
            ['flag-off', [ordinary], removeWrite],
        ]) {
            await open(name);
            await remove(name === 'flag-off' ? 'standard' : 'unreachable');
            await noClassicPrompt();
            await browser.wait(offered);
            expect([['GET', precheck], ...previews]);
            await activate(approve);
            await browser.wait(`!document.querySelector(${JSON.stringify(row)}) && document.querySelector('#rebuildPreview')?.open`);
            if (name === 'offline-remove') assert.equal(await browser.evaluate("!document.querySelector('#rebuildPreviewFollowup').hidden"), true);
            await activate(close);
            await browser.wait("!document.querySelector('#rebuildPreview').open && !C3RebuildPreview.isRemovingUnreachable()");
            assert.equal(await browser.evaluate("sessionStorage.getItem('c3.rebuild.pendingDelete') === null"), true);
            expect([['GET', precheck], ...previews, write, readback]);
        }
        assert.equal(deletionIds.size, 2);

        await open('classic');
        await frozenClassic();
        const navigation = pageReads;
        await deploy();
        for (let i = 0; i < 200 && pageReads === navigation; i++) await sleep(30);
        assert.equal(pageReads, navigation + 1);
        expect([['GET', `${api}/links`], ['POST', deployPath, { expectedTopologyRevision: 7 }]]);

        for (const [name, rowRemains] of [['classic', false], ['classic-pending', true]]) {
            await open(name);
            await frozenClassic();
            const currentPageReads = pageReads;
            await activate(`${actions}:last-of-type`);
            for (let i = 0; i < 200 && pageReads === currentPageReads; i++) await sleep(30);
            assert.equal(pageReads, currentPageReads + 1);
            // The stock 202 reloads but does not remove the real row.
            await browser.wait(`window.fixturePrompts === undefined && document.readyState === 'complete'`);
            assert.equal(await browser.evaluate(`!!document.querySelector(${JSON.stringify(row)})`), rowRemains);
            assert.equal(await browser.evaluate(`sessionStorage.getItem('fixtureConfirmed')`), '1');
            await frozenClassic();
            expect([['GET', `${api}/links`], ['DELETE', linkPath, { expectedTopologyRevision: 7 }]]);
        }
    } catch (error) {
        const view = await browser.evaluate(`({ prompts: window.fixturePrompts,
            dialog: document.querySelector('#rebuildPreview')?.open, warning: document.querySelector('#rebuildPreviewWarning')?.textContent,
            shared: typeof window.C3RebuildPreview, pending: window.C3RebuildPreview?.applyPending() })`).catch(() => ({}));
        assert.fail(`${error.message}\n${JSON.stringify({ scenario, ledger, errors, view })}`);
    } finally {
        try {
            if (browser.socket?.readyState === 1) {
                await browser.send('browser.close').catch(() => {});
                if (browser.child.exitCode === null) await Promise.race([once(browser.child, 'exit'), sleep(3000)]);
            }
            const closed = await browser.close();
            assert.equal(closed.profileRemoved, true);
        } finally {
            server.close(); server.closeAllConnections();
            rmSync(scratch, { recursive: true, force: true });
        }
    }
});
