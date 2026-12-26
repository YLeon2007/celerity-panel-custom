'use strict';

/**
 * Tests for the panel update feature:
 *   - updateService semver parsing/comparison and release whitelist logic.
 *   - updater sidecar HMAC signing/verification, timestamp window and replay.
 *
 * Pure functions only; no network, Redis or Docker access.
 */

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// ─── updateService: semver helpers ───────────────────────────────────────────

const updateService = require('../src/services/updateService');

assert.deepStrictEqual(updateService.parseVersion('1.4.0'), [1, 4, 0, 0]);
assert.deepStrictEqual(updateService.parseVersion('v2.10.3'), [2, 10, 3, 0]);
assert.deepStrictEqual(updateService.parseVersion('1.3.3.1'), [1, 3, 3, 1]);
assert.strictEqual(updateService.parseVersion('1.4'), null);
assert.strictEqual(updateService.parseVersion('1.4.0-beta'), null);
assert.strictEqual(updateService.parseVersion('latest'), null);
assert.strictEqual(updateService.parseVersion(''), null);
assert.strictEqual(updateService.parseVersion('9007199254740993.0.0'), null);

assert.strictEqual(updateService.compareVersions('1.5.0', '1.4.0'), 1);
assert.strictEqual(updateService.compareVersions('1.4.0', '1.5.0'), -1);
assert.strictEqual(updateService.compareVersions('1.4.0', '1.4.0'), 0);
assert.strictEqual(updateService.compareVersions('2.0.0', '1.9.9'), 1);
assert.strictEqual(updateService.compareVersions('1.4.10', '1.4.2'), 1);
assert.strictEqual(updateService.compareVersions('1.3.3.1', '1.3.3'), 1);
assert.strictEqual(updateService.compareVersions('1.3.3', '1.3.3.1'), -1);
// Unknown/invalid inputs compare as equal (0) rather than throwing.
assert.strictEqual(updateService.compareVersions('bad', '1.0.0'), 0);

// Without UPDATER_URL/SECRET the sidecar must be reported as not configured.
assert.strictEqual(updateService.isUpdaterConfigured(), false);
assert.equal(updateService.applyUpdate, undefined, 'the low-level updater transport must not be a public API');

// Docker socket must be isolated to the updater sidecar, never mounted into backend.
{
    const compose = fs.readFileSync(path.join(__dirname, '..', 'docker-compose.yml'), 'utf8');
    const backendBlock = compose.split(/\n  updater:\n/)[0].split(/\n  backend:\n/)[1] || '';
    const updaterBlock = compose.split(/\n  updater:\n/)[1] || '';
    assert.ok(!backendBlock.includes('/var/run/docker.sock'), 'backend must not mount docker.sock');
    assert.ok(updaterBlock.includes('/var/run/docker.sock'), 'updater sidecar must mount docker.sock');
}

// A local Caddyfile must survive source-mode checkout and stay out of the image.
{
    const root = path.join(__dirname, '..');
    const compose = fs.readFileSync(path.join(root, 'docker-compose.yml'), 'utf8');
    const caddy = compose.match(/^  caddy:\n(?:^[ \t]+[^\n]*\n)*/m)?.[0] ?? '';
    const mounts = caddy.split('\n').filter(line => line.includes(':/etc/caddy/Caddyfile:'));
    assert.deepStrictEqual(mounts, ['      - ${CADDYFILE:-./Caddyfile}:/etc/caddy/Caddyfile:ro']);
    const dockerignore = fs.readFileSync(path.join(root, '.dockerignore'), 'utf8').split(/\r?\n/);
    for (const pattern of ['Caddyfile.local', 'Caddyfile.*.local']) assert.ok(dockerignore.includes(pattern), pattern);
}

// ─── updater: HMAC signing / verification ────────────────────────────────────

const SECRET = 'a'.repeat(48);
process.env.UPDATER_SECRET = SECRET;
process.env.UPDATE_MODE = 'hub';

const updater = require('../updater/server');

assert.strictEqual(updater.SECRET_CONFIGURED, true);

// Version regex accepts only plain semver (optionally v-prefixed).
assert.ok(updater.VERSION_RE.test('1.4.0'));
assert.ok(updater.VERSION_RE.test('v1.4.0'));
assert.ok(updater.VERSION_RE.test('1.3.3.1'));
assert.ok(!updater.VERSION_RE.test('1.4'));
assert.ok(!updater.VERSION_RE.test('latest'));
assert.ok(!updater.VERSION_RE.test('1.4.0; rm -rf /'));

function makeReq(ts, sig) {
    return { headers: { 'x-updater-ts': ts != null ? String(ts) : undefined, 'x-updater-signature': sig } };
}

// Valid signature over `${ts}.${body}` passes.
{
    const ts = Date.now().toString();
    const body = JSON.stringify({ version: '1.5.0', requestId: 'req-1' });
    const sig = updater.sign(ts, body);
    assert.deepStrictEqual(updater.verifyRequest(makeReq(ts, sig), body), { ok: true });
}

// Tampered body fails.
{
    const ts = Date.now().toString();
    const body = JSON.stringify({ version: '1.5.0', requestId: 'req-2' });
    const sig = updater.sign(ts, body);
    const tampered = JSON.stringify({ version: '9.9.9', requestId: 'req-2' });
    const res = updater.verifyRequest(makeReq(ts, sig), tampered);
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.code, 401);
}

// Wrong secret fails.
{
    const ts = Date.now().toString();
    const body = '{}';
    const badSig = crypto.createHmac('sha256', 'wrong-secret').update(`${ts}.${body}`).digest('hex');
    const res = updater.verifyRequest(makeReq(ts, badSig), body);
    assert.strictEqual(res.ok, false);
}

// Stale timestamp (outside window) fails.
{
    const ts = (Date.now() - 5 * 60 * 1000).toString();
    const body = '{}';
    const sig = updater.sign(ts, body);
    const res = updater.verifyRequest(makeReq(ts, sig), body);
    assert.strictEqual(res.ok, false);
    assert.match(res.error, /window/i);
}

// Missing headers fail.
{
    const res = updater.verifyRequest(makeReq(null, null), '{}');
    assert.strictEqual(res.ok, false);
    assert.strictEqual(res.code, 401);
}

console.log('update service tests passed');
