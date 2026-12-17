'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const Module = require('node:module');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { gzipSync } = require('node:zlib');
const { buffer } = require('node:stream/consumers');

const bucket = 'fixture-backups';
const prefix = 'backup folder';
const region = 'us-east-1';
const accessKeyId = 'fixture-key';
const secretAccessKey = 'fixture-secret';
const archivedName = 'hysteria-backup-old.tar.gz';
const legacyKey = `${prefix}/${archivedName}`;
const unrelatedKey = `${prefix}/unrelated.txt`;

// Model a compatible endpoint that accepts signed path-style requests and
// ordinary Content-Length uploads, but does not implement optional AWS checksums.
async function s3Fixture(t) {
    const objects = new Map([
        [legacyKey, { bytes: gzipSync('old'), modified: new Date(0).toISOString() }],
        [unrelatedKey, { bytes: Buffer.from('keep'), modified: new Date(0).toISOString() }],
    ]);
    const requests = [];
    const reply = (res, status, body) => res.writeHead(status, { 'Content-Type': 'application/xml' }).end(body);
    const server = http.createServer(async (req, res) => {
        try {
            const url = new URL(req.url, 'http://fixture.invalid');
            const pathname = decodeURIComponent(url.pathname);
            const bytes = await buffer(req);
            const headers = req.headers;
            const key = pathname.slice(bucket.length + 2);
            requests.push({ method: req.method, pathname, key });
            const signed = headers.authorization?.startsWith(`AWS4-HMAC-SHA256 Credential=${accessKeyId}/`)
                && headers.authorization.includes(`/${region}/s3/aws4_request,`);
            if (!signed || !pathname.startsWith(`/${bucket}/`)) {
                return reply(res, 403, '<Error><Code>AccessDenied</Code></Error>');
            }
            if (Object.keys(headers).some(key => key.startsWith('x-amz-checksum-') || key === 'x-amz-sdk-checksum-algorithm')
                || headers['content-encoding']?.includes('aws-chunked')) {
                return reply(res, 400, '<Error><Code>InvalidRequest</Code><Message>AWS checksum extension unsupported</Message></Error>');
            }
            if (req.method === 'HEAD' && !key) return res.writeHead(200).end();
            if (req.method === 'PUT' && key && headers['content-length'] === String(bytes.length)) {
                objects.set(key, { bytes, modified: new Date().toISOString(), type: headers['content-type'] });
                return res.writeHead(200, { ETag: '"fixture"' }).end();
            }
            if (req.method === 'GET' && url.searchParams.get('list-type') === '2') {
                const startsWith = url.searchParams.get('prefix');
                const contents = [...objects].filter(([name]) => name.startsWith(startsWith)).map(([name, object]) =>
                    `<Contents><Key>${name}</Key><LastModified>${object.modified}</LastModified><Size>${object.bytes.length}</Size></Contents>`);
                return reply(res, 200, `<ListBucketResult><IsTruncated>false</IsTruncated>${contents.join('')}</ListBucketResult>`);
            }
            if (req.method === 'GET' && objects.has(key)) {
                const object = objects.get(key);
                return res.writeHead(200, { 'Content-Length': object.bytes.length, 'Content-Type': object.type }).end(object.bytes);
            }
            if (req.method === 'DELETE' && key) {
                objects.delete(key);
                return res.writeHead(204).end();
            }
            return reply(res, 400, '<Error><Code>InvalidRequest</Code></Error>');
        } catch (err) { res.destroy(err); }
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => new Promise((resolve, reject) => server.close(err => err ? reject(err) : resolve())));
    return { endpoint: `http://127.0.0.1:${server.address().port}`, objects, requests };
}

test('backup SDK tests, uploads, lists, rotates and downloads through a compatible S3 endpoint', { timeout: 8000 }, async t => {
    const dir = fs.mkdtempSync(path.join(tmpdir(), 's3-backup-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const { endpoint, objects, requests } = await s3Fixture(t);
    const s3 = { enabled: true, endpoint, bucket, region, accessKeyId, secretAccessKey, prefix: `/${prefix}/`, keepLast: 1 };
    const settings = { backup: { s3 } };
    const filename = require.resolve('../backupService');
    const serviceDir = path.dirname(filename);
    const backupDir = path.join(dir, 'backups');
    const settingsUpdates = [];
    const originalLoad = Module._load;
    t.mock.method(Module, '_load', function (id, parent, isMain) {
        if (id.endsWith('/utils/logger')) return { info() {}, error() {}, warn() {}, debug() {} };
        if (parent?.filename !== filename) return originalLoad(id, parent, isMain);
        if (id === '../../config') return { MONGO_URI: 'fixture-only' };
        if (id === './cryptoService') return { decryptSafe: secret => secret };
        if (id === '../models/settingsModel') return { update: async change => settingsUpdates.push(change) };
        if (id === 'path') return { ...path, join: (...parts) =>
            parts[0] === serviceDir && parts[1] === '../../backups' ? backupDir : path.join(...parts) };
        if (id === 'child_process') return { execFile: (command, args, callback) => {
            if (command !== 'mongodump') return execFile(command, args, callback);
            const fixtureDb = path.join(args[args.indexOf('--out') + 1], 'fixture_db');
            fs.mkdirSync(fixtureDb, { recursive: true });
            fs.writeFileSync(path.join(fixtureDb, 'empty.bson.gz'), gzipSync(''));
            queueMicrotask(() => callback(null, '', ''));
        } };
        return originalLoad(id, parent, isMain);
    });
    const service = require('../backupService');

    assert.deepEqual(await service.testS3Connection(s3), { success: true });
    assert.deepEqual(requests.map(row => row.method), ['HEAD', 'PUT', 'DELETE']);
    assert.equal(requests[0].pathname, `/${bucket}/`);
    assert.match(requests[1].key, /^backup folder\/\.celerity-s3-test-/);
    assert.equal(requests[2].key, requests[1].key);
    assert.deepEqual([...objects.keys()], [legacyKey, unrelatedKey]);
    assert.deepEqual((await service.listS3Backups(settings)).map(row => row.name), [archivedName]);

    const backup = await service.createBackup(settings);
    const key = `${prefix}/${backup.filename}`;
    assert.deepEqual(backup.s3, { enabled: true, success: true, skipped: false, key, error: null });
    assert.deepEqual([...objects.keys()], [unrelatedKey, key]);
    const archive = fs.readFileSync(backup.path);
    assert.deepEqual(objects.get(key).bytes, archive);
    assert.equal(objects.get(key).type, 'application/gzip');
    assert.equal(settingsUpdates.length, 1);
    const listed = await service.listS3Backups(settings);
    assert.deepEqual(listed.map(row => [row.key, row.size, row.source]), [[key, archive.length, 's3']]);
    const download = await service.getS3BackupStream(settings, key);
    assert.equal(download.contentLength, archive.length);
    assert.equal(download.contentType, 'application/gzip');
    assert.deepEqual(await buffer(download.stream), archive);
});
