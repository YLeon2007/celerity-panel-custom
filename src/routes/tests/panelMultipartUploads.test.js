'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs/promises');
const http = require('node:http');
const Module = require('node:module');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { randomBytes } = require('node:crypto');
const { test } = require('node:test');
const express = require('express');
const multer = require('multer');

const restorePath = '/panel/restore';
const homepagePath = '/panel/settings/homepage/upload';
const fixtureBackupLimit = 512;

function multipart(path, parts, signed = true) {
    const boundary = 'CelerityUploadFixture';
    const chunks = parts.flatMap(({ field, name, type, bytes }) => [
        Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${field}"${name ? `; filename="${name}"` : ''}\r\n${type ? `Content-Type: ${type}\r\n` : ''}\r\n`),
        Buffer.from(bytes), Buffer.from('\r\n'),
    ]);
    const body = Buffer.concat([...chunks, Buffer.from(`--${boundary}--\r\n`)]);
    return { path, method: 'POST', headers: {
        host: 'panel.fixture.invalid', origin: 'http://panel.fixture.invalid',
        cookie: signed ? 'fixture=admin' : 'fixture=guest',
        'content-type': `multipart/form-data; boundary=${boundary}`, 'content-length': body.length,
    }, body };
}

function send(socketPath, { body, ...options }) {
    return new Promise((resolve, reject) => {
        const req = http.request({ ...options, socketPath, agent: false }, async res => {
            try {
                const chunks = [];
                for await (const chunk of res) chunks.push(chunk);
                const text = Buffer.concat(chunks).toString();
                resolve({ status: res.statusCode, location: res.headers.location,
                    body: res.headers['content-type']?.startsWith('application/json') ? JSON.parse(text) : text });
            } catch (error) { reject(error); }
        });
        req.on('error', reject);
        req.setTimeout(2000, () => req.destroy(new Error('Upload fixture timed out')));
        req.end(body);
    });
}

function redirectField(response, key) {
    assert.equal(response.status, 302);
    const location = new URL(response.location, 'http://panel.fixture.invalid');
    assert.equal(location.pathname, '/panel/settings');
    assert.equal(location.searchParams.get('tab'), 'security');
    return location.searchParams.get(key);
}

test('panel upload routes accept normal multipart and reject invalid files before side effects', { timeout: 10_000 }, async t => {
    const dir = await fs.mkdtemp(join(tmpdir(), 'upload-'));
    const socketPath = join(dir, 'sock');
    const uploadDir = join(dir, 'backup-uploads');
    let server;
    t.after(async () => {
        if (server?.listening) await new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
        await fs.rm(dir, { recursive: true, force: true });
    });
    const backupCalls = [];
    const state = { deployment: { completed: true }, homepage: {} };
    const settings = {
        get: async () => state,
        update: async changes => {
            for (const [key, value] of Object.entries(changes)) state.homepage[key.split('.')[1]] = value;
        },
    };
    const logger = { info() {}, warn() {}, error() {} };
    const admin = { _id: 'a'.repeat(24), username: 'fixture', authVersion: 3 };
    const originalLoad = Module._load;
    const routeDir = join(__dirname, '../panel');
    const homepageFile = require.resolve('../../services/homepageService');
    const adminSessionsFile = require.resolve('../../services/panelAdminSessions');
    t.mock.method(Module, '_load', function (id, parent, isMain) {
        if (id === '../models/adminModel' && parent?.filename === adminSessionsFile) {
            return { findById(id) {
                assert.equal(id, admin._id);
                return {
                    read(pref) { assert.equal(pref, 'primary'); return this; },
                    readConcern(level) { assert.equal(level, 'majority'); return this; },
                    setOptions(options) { assert.deepEqual(options, { timeoutMS: 4000 }); return this; },
                    lean() { return this; },
                    async exec() { return { ...admin }; },
                };
            } };
        }
        const isPanel = parent?.filename?.startsWith(`${routeDir}/`);
        if (isPanel || parent?.filename === homepageFile) {
            if (id.endsWith('/utils/logger')) return logger;
            if (id.endsWith('/models/settingsModel')) return settings;
        }
        if (isPanel) {
            if (id.endsWith('/config')) return {};
            if (id === '../../classicSettings') return { stateDirectory: dir };
            if (id === '../../services/panelAdminAdmission' || id === '../../services/panelAdminSessions') {
                return originalLoad(id, parent, isMain);
            }
            if (id === '../../services/maintenanceProgress') return { observeMaintenance: () => undefined };
            if (id === '../../services/backupService') return {
                async restoreUploadedBackup(path, name) { backupCalls.push({ path, name, bytes: await fs.readFile(path) }); },
            };
            if (id === 'multer' && parent.filename === join(routeDir, 'helpers.js')) {
                // Exercise the stock disk adapter and parser with a small size budget.
                return options => {
                    assert.equal(options.dest, uploadDir);
                    assert.equal(options.limits.fileSize, 500 * 1024 * 1024);
                    return multer({ ...options, limits: { ...options.limits, fileSize: fixtureBackupLimit } });
                };
            }
            if (id.startsWith('../../models/') ||
                (id.startsWith('../../services/') && id !== '../../services/homepageService')) return {};
        }
        return originalLoad(id, parent, isMain);
    });

    const app = express();
    const { requireAuth, requireOnboarding } = require('../panel/helpers');
    const homepage = require('../../services/homepageService');
    app.use((req, _res, next) => {
        const stale = req.headers.cookie === 'fixture=stale';
        req.sessionID = stale ? 'fixture-stale' : 'fixture-current';
        req.session = { authenticated: stale || req.headers.cookie === 'fixture=admin',
            adminId: admin._id, adminUsername: admin.username, authVersion: stale ? 2 : admin.authVersion };
        next();
    });
    app.use('/panel', requireAuth, requireOnboarding, require('../panel/settings'), require('../panel/system'));
    app.use((err, _req, res, _next) => res.status(500).json({ error: err.message }));
    server = app.listen(socketPath);
    await once(server, 'listening');
    const post = (path, parts, signed) => send(socketPath, multipart(path, parts, signed));

    const file = join(dir, 'payload.txt');
    await fs.writeFile(file, 'ordinary test backup');
    const archive = execFileSync('tar', ['-czf', '-', '-C', dir, 'payload.txt']);
    await fs.writeFile(file, randomBytes(1024));
    const oversizedArchive = execFileSync('tar', ['-czf', '-', '-C', dir, 'payload.txt']);
    assert.ok(archive.length < fixtureBackupLimit && oversizedArchive.length > fixtureBackupLimit);
    const backup = (name, bytes = archive, field = 'backup') => ({ field, name, bytes, type: 'application/gzip' });
    const html = { field: 'file', name: 'index.html', bytes: '<html><p>Обычная страница</p></html>', type: 'text/html' };
    const empty = { field: 'note', bytes: 'No attachment' };

    for (const [path, part] of [[restorePath, backup('valid.tgz')], [homepagePath, html]]) {
        assert.equal((await post(path, [part], false)).location, '/panel/login');
    }
    assert.deepEqual(backupCalls, []);
    assert.deepEqual(state.homepage, {});

    assert.equal((await post(restorePath, [empty])).status, 400);
    assert.equal((await post(restorePath, [backup('valid.tgz', archive, 'file')])).status, 400);
    assert.deepEqual(await post(restorePath, [backup('notes.txt')]), {
        status: 400, location: undefined, body: { error: 'Only .tar.gz or .tgz files are allowed' },
    });
    assert.equal((await post(restorePath, [backup('valid.tgz'), backup('extra.tgz')])).status, 400);
    assert.deepEqual(await post(restorePath, [backup('too-large.tgz', oversizedArchive)]), {
        status: 413, location: undefined, body: { error: 'Backup file is too large.' },
    });
    const stale = multipart(restorePath, [backup('valid.tgz')]);
    stale.headers.cookie = 'fixture=stale';
    assert.deepEqual(await send(socketPath, stale), {
        status: 401, location: undefined, body: { error: 'PANEL_SESSION_REQUIRED' },
    });
    assert.deepEqual(backupCalls, []);
    assert.deepEqual(await fs.readdir(uploadDir), []);

    for (const name of ['valid.tar.gz', 'legacy.tgz']) {
        const reply = await post(restorePath, [backup(name)]);
        assert.equal(reply.status, 200);
        assert.equal(reply.body.success, true);
        assert.equal(backupCalls.at(-1).name, name);
        assert.deepEqual(backupCalls.at(-1).bytes, archive);
    }
    assert.equal(backupCalls.length, 2);
    assert.deepEqual(await fs.readdir(uploadDir), []);

    assert.equal(redirectField(await post(homepagePath, [empty]), 'error'), 'No file uploaded');
    assert.match(redirectField(await post(homepagePath, [{ ...html, field: 'backup' }]), 'error'), /unexpected/i);
    assert.match(redirectField(await post(homepagePath, [html, html]), 'error'), /too many files|unexpected/i);
    const oversizedHtml = `<html><p>${'a'.repeat(homepage.MAX_CUSTOM_BYTES)}</p></html>`;
    assert.equal(redirectField(await post(homepagePath, [{ ...html, bytes: oversizedHtml }]), 'error'),
        `File too large (max ${homepage.MAX_CUSTOM_BYTES} bytes)`);
    assert.deepEqual(state.homepage, {});
    assert.equal(redirectField(await post(homepagePath, [html]), 'message'), 'Homepage updated');
    assert.deepEqual(state.homepage, { mode: 'custom', customHtml: Buffer.from(html.bytes) });
});
