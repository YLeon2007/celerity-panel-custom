'use strict';

const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const test = require('node:test');
const { t: translate } = require('../../middleware/i18n');
const { base, mount, persistence } = require('../../services/tests/helpers/rebuildOperationFixture');

const linkId = '1'.repeat(24), nodeId = '2'.repeat(24);
const previewId = 'a'.repeat(128), consentToken = 'b'.repeat(64);
const unsupported = 'REBUILD_RELAY_RESERVE_PORTAL_CORE_UNSUPPORTED';
const required = 'REBUILD_RELAY_RESERVE_PORTAL_RESTART_CONFIRMATION_REQUIRED';
const nodes = [{ nodeId, role: 'portal', profiles: [{ profile: 'main', change: 'replace', protectedChanged: false, sections: ['routing'] }] }];
const submit = (app, path, body, options) => app.send(base + path, { method: 'POST', body, ...options }).result;

test('only authenticated signed link Apply accepts a strict portal restart token', async t => {
    const calls = [];
    const report = { allowed: true, nodes, previewId, portalRestart: { nodeId, version: '26.3.27', consentToken } };
    const service = { async execute(input) {
        calls.push(input);
        return input.preview ? report : { allowed: true, nodes, previewId };
    }, locks: { run() { assert.fail('unscoped request reached the lock'); } } };
    const app = await mount(t, service, persistence().operations);
    const body = { linkId, expectedPreview: previewId, acceptPortalRestart: consentToken };
    const preview = await submit(app, '/rebuild/preview', { linkId });
    assert.equal(preview.status, 200);
    assert.deepEqual(preview.body, report);
    for (const options of [{}, { session: 'api' }]) {
        const result = await submit(app, '/topology/deploy', body, options);
        assert.equal(result.status, 200);
        assert.deepEqual(calls.at(-1), { ...body, preview: false, remove: false });
    }
    const count = calls.length;
    for (const [path, requestBody, options] of [
        ...[null, 42, {}, [consentToken], 'B'.repeat(64), consentToken.slice(1), `${consentToken}\n`, 'x'.repeat(64)]
            .map(value => ['/topology/deploy', { ...body, acceptPortalRestart: value }]),
        ['/topology/deploy', { ...body, expectedPreview: 'a'.repeat(64) }],
        ['/topology/deploy', { ...body, expectedPreview: `${previewId}\n` }],
        ['/topology/deploy', { ...body, expectedPreview: undefined }],
        ['/topology/deploy', { ...body, linkId: undefined }],
        ['/topology/deploy', { ...body, linkId: undefined, domainLinkId: linkId }],
        ['/topology/deploy', { ...body, domainLinkId: nodeId }],
        ['/topology/deploy', { ...body, remove: true }],
        ['/topology/deploy', { ...body, acceptClientChanges: consentToken }],
        ['/topology/deploy', { nodeId, expectedPreview: previewId, acceptPortalRestart: consentToken }],
        ['/topology/deploy', new URLSearchParams(body)],
        ['/rebuild/preview', { linkId, acceptPortalRestart: consentToken }],
        ['/rebuild/preview', { linkId, remove: true, acceptPortalRestart: consentToken }],
        ['/links/' + linkId + '/deploy', body],
        ['/chain/deploy', body],
        ['/links/' + linkId, body, { method: 'DELETE' }],
    ]) {
        const result = await submit(app, path, requestBody, options);
        assert.equal(result.status, 400, path);
        assert.equal(result.body.error.code, 'REBUILD_INVALID_REQUEST', path);
    }
    assert.equal((await submit(app, '/topology/deploy', body, { csrf: 'wrong' })).status, 403);
    assert.equal((await submit(app, '/topology/deploy', body, { session: 'api-read' })).status, 403);
    assert.equal(calls.length, count);
});

test('the portal restart refusal is an operation-bound 409 before dispatch on ordinary link Apply', async t => {
    const service = { async execute() { throw Object.assign(Error('fixture-private command'), { code: required }); } };
    const app = await mount(t, service, persistence().operations);
    for (const acceptance of [{}, { acceptPortalRestart: 'f'.repeat(64) }]) {
        const id = randomUUID();
        const reply = await submit(app, '/topology/deploy', { linkId, expectedPreview: previewId, ...acceptance }, { id, journal: false });
        assert.equal(reply.status, 409);
        assert.deepEqual(reply.body, { operationId: id, applyOutcome: 'not-dispatched',
            error: { code: required, outcome: 'not-dispatched', message: translate(`network.rebuildPreview.operationErrors.${required}`, 'ru') } });
        assert.deepEqual((await app.status(id)).body, { operationId: id, status: 'not-dispatched' });
    }
    const id = randomUUID();
    const alias = await submit(app, '/links/' + linkId + '/deploy', { expectedPreview: previewId }, { id, journal: false });
    assert.equal(alias.status, 409);
    assert.equal(alias.body.applyOutcome, 'unknown');
});

test('unsupported portal core Preview projects only a safe ID and a numeric triplet in every locale', async t => {
    let portalCore;
    const service = { async execute() {
        throw Object.assign(Error('fixture-private command'), { code: unsupported, portalCore, stderr: 'fixture-private stderr' });
    } };
    const app = await mount(t, service, persistence().operations);
    const version = '26.4.1';
    for (const lang of ['en', 'ru', 'zh-CN']) {
        portalCore = { nodeId, version, stderr: 'fixture-private shell output' };
        const safe = await submit(app, '/rebuild/preview', { linkId }, { lang });
        assert.equal(safe.status, 409);
        const key = 'network.rebuildPreview.portalRestart.unsupportedCore';
        const message = translate(key, lang).replace('{nodeId}', nodeId).replace('{version}', version);
        assert.deepEqual(safe.body, { error: { code: unsupported, message, portalCore: { nodeId, version } } });
        assert.notEqual(message, key);
        for (const invalid of [{ nodeId: `${nodeId}\n`, version }, { nodeId, version: `${version}\n` },
            { nodeId, version: 'Xray 26.4.1 (private)' }, { nodeId, version: ['26.4.1'] }, undefined]) {
            portalCore = invalid;
            const refusal = await submit(app, '/rebuild/preview', { linkId }, { lang });
            assert.equal(refusal.status, 409);
            assert.deepEqual(refusal.body, { error: { code: unsupported,
                message: translate(`network.rebuildPreview.operationErrors.${unsupported}`, lang) } });
        }
    }
});

test('the stock Preview route returns the localized public fork probe refusal without host details', async t => {
    const code = 'REBUILD_SIMPLE_FORK_PROBE_UNPROVED';
    const service = { async execute(input) {
        assert.equal(input.preview, true);
        assert.equal(input.linkId, linkId);
        throw Object.assign(Error('private host probe details'), { code, detail: { private: true } });
    } };
    const app = await mount(t, service, persistence().operations);
    for (const lang of ['en', 'ru', 'zh-CN']) {
        const reply = await submit(app, '/rebuild/preview', { linkId }, { lang });
        assert.equal(reply.status, 409);
        assert.deepEqual(reply.body, { error: { code, message: translate(`network.rebuildPreview.operationErrors.${code}`, lang) } });
    }
});
