'use strict';
const withResolversForTest = require('../../../scripts/test-helpers/with-resolvers.cjs');

const test = require('node:test');
const assert = require('node:assert/strict');
const { mkdtempSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { EventEmitter, once } = require('node:events');
const { runInNewContext } = require('node:vm');
const express = require('express');
const ejs = require('ejs');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const NodeSSH = require('../../services/nodeSSH');
const sync = require('../../services/syncService');
const cache = require('../../services/cacheService');
const { connection } = require('mongoose');
const { nodeLockVerifier, makeLocks } = require('../../services/rebuildLocks');
const { issuePanelCsrfToken } = require('../panel/csrf');
const panel = require('../panel/nodes');
const rest = require('../nodes');
const { manageNode } = require('../../mcp/tools/nodes');
require('../../services/sshPoolService').cleanupTimer.unref();

const id = 'a'.repeat(24);
const otherId = 'b'.repeat(24);
const old = '2001:db8::1';
const next = '2001:db8::2';
const marker = 'fixture-private-diagnostic';
const panelPath = `/panel/nodes/${id}`;
const restPath = `/api/nodes/${id}`;
const session = { authenticated: true };
const csrf = issuePanelCsrfToken({ session });

function matches(row, filter) {
    return Object.entries(filter).every(([key, condition]) => {
        if (key === '$or') return condition.some(part => matches(row, part));
        if (key === '$and') return condition.every(part => matches(row, part));
        const value = key.split('.').reduce((part, prop) => part?.[prop], row);
        if (condition && typeof condition === 'object') {
            if ('$exists' in condition) return (value !== undefined) === condition.$exists;
            if ('$ne' in condition) return value !== condition.$ne;
            if ('$in' in condition) return condition.$in.includes(value);
            throw new Error(`Unmodeled fixture operator: ${Object.keys(condition)}`);
        }
        return value === condition;
    });
}

function query(read) {
    return { select() { return this; }, lean() { return this; }, read() { return this; }, readConcern() { return this; },
        maxTimeMS() { return this; }, populate() { return this; }, then(resolve, reject) { return Promise.resolve().then(read).then(resolve, reject); } };
}

async function fixture(t, { useRealObserver = false } = {}) {
    const originalMode = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => {
        if (originalMode === undefined) delete process.env.C3_REBUILD_ENABLED;
        else process.env.C3_REBUILD_ENABLED = originalMode;
    });
    const f = { row: { _id: id, type: 'xray', name: 'Fixture', ip: '192.0.2.1', ipv6: old,
        ssh: { port: 2222, username: 'ops', password: marker } }, links: [], writes: 0, execs: 0, pushes: 0 };
    let lock;
    const locks = {
        async insertOne(candidate) {
            if (lock) throw Object.assign(new Error('busy'), { code: 11000 });
            lock = candidate;
            return { acknowledged: true };
        },
        async findOne(filter) { return lock && (!filter.token || lock.token === filter.token) ? lock : null; },
        async deleteMany({ token }) { assert.equal(token, lock.token); lock = undefined; return { acknowledged: true, deletedCount: 1 }; },
    };
    f.contend = work => makeLocks(locks).run(work);
    const held = () => assert.ok(lock && nodeLockVerifier(id)(), 'stock Rebuild singleton and node lock both held');
    const collection = connection.collection;
    t.mock.method(connection, 'collection', function (name, ...args) {
        if (name === 'c3_rebuild_locks') return locks;
        if (name === require('../../services/rebuildRelayDirectory').collectionName) return { findOne: async () => null };
        return collection.call(this, name, ...args);
    });
    t.mock.method(Node, 'findById', target => {
        assert.equal(target, id);
        let lean = false;
        const read = query(() => lean ? structuredClone(f.row) : Node.hydrate(f.row));
        read.lean = () => { lean = true; return read; };
        return read;
    });
    t.mock.method(Link, 'exists', filter => query(() => {
        held();
        return f.links.some(link => matches(link, filter)) ? { _id: otherId } : null;
    }));
    t.mock.method(Link, 'find', filter => query(() => {
        held();
        return f.links.filter(link => matches(link, filter));
    }));
    const write = (filter, update, options) => query(() => {
        held();
        assert.equal(options.writeConcern.w, 'majority');
        assert.deepEqual(Object.keys(update.$set), ['ipv6']);
        f.beforeWrite?.();
        if (!matches(f.row, filter)) return null;
        f.writes++;
        Object.assign(f.row, update.$set);
        return Node.hydrate(f.row);
    });
    t.mock.method(Node, 'findOneAndUpdate', write);
    t.mock.method(Node, 'findByIdAndUpdate', (target, ...args) => write({ _id: target }, ...args));
    t.mock.method(sync, 'schedulePush', () => { f.pushes++; });
    t.mock.method(cache, 'invalidateNodes', async () => {});
    t.mock.method(cache, 'invalidateDashboardCounts', async () => {});
    t.mock.method(cache, 'invalidateAllSubscriptions', async () => {});
    if (!useRealObserver) t.mock.method(NodeSSH.prototype, 'connectObserverOnce', async function (allow) {
        assert.equal(await allow(), true);
        assert.equal(this.node.ip, f.row.ip);
        assert.equal(this.node.ssh.port, 2222);
        return async command => {
            f.execs++;
            assert.match(command, /ip -6 -o addr show scope global/);
            if (f.sshError) throw new Error(marker);
            await f.onExec?.();
            return f.output || { code: 0, stderr: marker, stdout: `2: eth0 inet6 ${next}/64 scope global dynamic\n2: eth0 inet6 2001:db8::3/64 scope global temporary\n2: eth0 inet6 fe80::2/64 scope link\n` };
        };
    });
    if (!useRealObserver) t.mock.method(NodeSSH.prototype, 'disconnect', () => {});
    const app = express();
    app.use(express.json());
    app.use((req, res, then) => {
        if (req.get('X-Fixture-Session')) req.session = session;
        if (req.get('X-Fixture-Scope')) req.apiKey = { scopes: [req.get('X-Fixture-Scope')] };
        res.locals.t = key => key;
        then();
    });
    app.use('/panel', panel);
    app.use('/api/nodes', rest);
    const dir = mkdtempSync(join(tmpdir(), 'node6-'));
    const socketPath = join(dir, 'sock');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        rmSync(dir, { recursive: true, force: true });
    });
    f.send = (method, path, body = {}, headers = { 'X-Fixture-Session': '1', 'X-CSRF-Token': csrf }) => new Promise((resolve, reject) => {
        const data = JSON.stringify(body);
        const req = request({ socketPath, method, path, agent: false, headers: { host: 'fixture.invalid', origin: 'http://fixture.invalid',
            'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), ...headers } }, res => {
            let raw = '';
            res.setEncoding('utf8');
            res.on('data', chunk => { raw += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, raw, body: res.headers['content-type']?.startsWith('application/json') ? JSON.parse(raw) : null }));
        });
        req.on('error', reject).end(data);
    });
    return f;
}

test('REST writes only the canonical IPv6 leaf with write scope and no Sync', async t => {
    const f = await fixture(t);
    const reader = { 'X-Fixture-Scope': 'nodes:read' };
    const writer = { 'X-Fixture-Scope': 'nodes:write' };
    assert.equal((await f.send('PUT', restPath, { ipv6: next }, reader)).status, 403);
    const response = await f.send('PUT', restPath, { ipv6: ' 2001:0DB8::2 ' }, writer);
    assert.equal(response.status, 200, response.raw);
    assert.deepEqual(response.body, { _id: id, ipv6: next });
    assert.equal(f.row.ipv6, next);
    assert.equal(f.row.ip, '192.0.2.1');
    assert.equal(f.writes, 1);
    assert.equal(f.pushes, 0);
});

test('panel rejects stale saves, active listener edits and withdrawn drafts with a published IPv6 listener', async t => {
    const f = await fixture(t);
    const put = body => f.send('POST', `${panelPath}/ipv6`, body);
    assert.equal((await f.send('POST', `${panelPath}/ipv6`, { ipv6: next })).status, 400);
    assert.equal((await f.send('POST', `${panelPath}/ipv6`, { ipv6: next, expectedIpv6: old }, { 'X-Fixture-Session': '1' })).status, 403);
    const stale = await put({ ipv6: '', expectedIpv6: next });
    assert.equal(stale.status, 409, stale.raw);
    f.links = [{ mode: 'forward', bridgeNode: id, portalNode: otherId, active: true, ipVersion: 6 }];
    assert.equal((await put({ ipv6: next, expectedIpv6: old })).status, 409);
    f.links = [{ mode: 'reverse', bridgeNode: id, portalNode: otherId, active: false, ipVersion: 4,
        rebuildApplied: { listener: id, ipVersion: 6 } }];
    assert.equal((await put({ ipv6: '', expectedIpv6: old })).status, 409);
    assert.equal(f.writes, 0);
    f.links[0].rebuildApplied.ipVersion = 4;
    assert.equal((await put({ ipv6: '', expectedIpv6: old })).status, 200);
    assert.equal(f.row.ipv6, '');
    assert.equal(f.pushes, 0);
});

test('IPv6 CAS rejects a changed row and permits an initial address beside a legacy IPv4 link', async t => {
    const f = await fixture(t);
    const edit = body => f.send('PUT', restPath, body);
    assert.equal((await edit({ ipv6: next, ip: '192.0.2.10' })).status, 400);
    assert.equal((await edit({ ipv6: 'fe80::1%eth0' })).status, 400);
    f.beforeWrite = () => { f.row.ipv6 = next; };
    const stale = await edit({ ipv6: '', expectedIpv6: old });
    assert.equal(stale.status, 409, stale.raw);
    assert.equal(stale.body.code, 'REBUILD_NODE_IPV6_STALE');
    assert.equal(f.writes, 0);
    f.beforeWrite = undefined;
    f.links = [{ mode: 'reverse', portalNode: id, bridgeNode: otherId, active: true, rebuildApplied: { listener: id } }];
    assert.equal((await edit({ ipv6: '' })).status, 409);
    delete f.row.ipv6;
    assert.equal((await edit({ ipv6: next, expectedIpv6: '' })).status, 200);
    assert.equal(f.writes, 1);
    process.env.C3_REBUILD_ENABLED = 'false';
    assert.equal((await edit({ ipv6: '' })).status, 404);
    assert.equal(f.writes, 1);
});

test('detection uses saved transport and returns only bounded stable global addresses', async t => {
    const f = await fixture(t);
    const path = `${panelPath}/detect-ipv6`;
    assert.equal((await f.send('POST', path, {}, {})).status, 403);
    assert.equal((await f.send('POST', path, { ip: '192.0.2.99' })).status, 400);
    const response = await f.send('POST', path);
    assert.equal(response.status, 200, response.raw);
    assert.deepEqual(response.body, { success: true, addresses: [next], toolMissing: false });
    assert.equal(f.execs, 1);
    assert.equal(f.writes, 0);
    f.sshError = true;
    const failed = await f.send('POST', path);
    assert.equal(failed.status, 502);
    assert.ok(!failed.raw.includes(marker));
    f.sshError = false;
    f.output = { code: 127, stdout: '', stderr: marker };
    assert.deepEqual((await f.send('POST', path)).body, { success: true, addresses: [], toolMissing: true });
});

test('detection drops results when the saved transport changes and refuses overlapping probes', async t => {
    const f = await fixture(t);
    const path = `${restPath}/detect-ipv6`;
    const writeScope = { 'X-Fixture-Scope': 'nodes:write' };
    assert.equal((await f.send('POST', path, {}, { 'X-Fixture-Scope': 'nodes:read' })).status, 403);
    assert.equal((await f.send('POST', path, {}, { 'X-Fixture-Session': '1' })).status, 403);
    assert.equal((await f.send('POST', `${path.replace(id, `${id}%0A`)}`, {}, writeScope)).status, 400);
    const started = withResolversForTest(), finish = withResolversForTest();
    f.onExec = () => { started.resolve(); return finish.promise; };
    const detection = f.send('POST', path, {}, writeScope);
    try {
        await started.promise;
        assert.equal((await f.send('POST', path, {}, writeScope)).status, 429);
        f.row.ip = '192.0.2.42';
    } finally {
        finish.resolve();
    }
    const stale = await detection;
    assert.equal(stale.status, 409, stale.raw);
    assert.equal(stale.body.code, 'REBUILD_NODE_IPV6_STALE');
    assert.equal(Object.hasOwn(stale.body, 'addresses'), false);
    f.onExec = undefined;
    f.output = { code: 0, stderr: '', stdout: Array.from({ length: 20 }, (_, i) =>
        `2: eth0 inet6 2001:db8::${(i + 1).toString(16)}/64 scope global`).join('\n') };
    const reply = await manageNode({ action: 'detect_ipv6', id }, () => {});
    assert.equal(reply.success, true);
    assert.equal(reply.addresses.length, 16);
    f.row.type = 'virtual';
    assert.equal((await f.send('POST', path, {}, writeScope)).status, 400);
    assert.equal(f.execs, 2);
    assert.equal(f.writes, 0);
});

test('the one-shot SSH observer closes its direct client and refuses oversized raw output', async t => {
    const f = await fixture(t, { useRealObserver: true });
    const events = [];
    let oversized = false;
    t.mock.method(NodeSSH.prototype, '_openDirectClient', async function () {
        assert.equal(this.usePool, false);
        assert.equal(this.node.ip, f.row.ip);
        events.push('open');
        return Object.assign(new EventEmitter(), {
            _sock: {},
            end() { events.push('end'); },
            exec(command, callback) {
                events.push('exec');
                assert.equal(command, '[ "$(uname -s)" = Linux ] || exit 69; PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C ip -6 -o addr show scope global');
                const stream = Object.assign(new EventEmitter(), { stderr: new EventEmitter() });
                stream.destroy = () => {};
                stream.stderr.destroy = () => {};
                stream.end = (...args) => assert.deepEqual(args, []);
                callback(null, stream);
                stream.emit('data', oversized ? Buffer.alloc(8193, 'x') : `2: eth0 inet6 ${next}/64 scope global`);
                stream.stderr.emit('end');
                stream.emit('close', 0);
            },
        });
    });
    const path = `${panelPath}/detect-ipv6`;
    assert.deepEqual((await f.send('POST', path)).body, { success: true, addresses: [next], toolMissing: false });
    oversized = true;
    assert.equal((await f.send('POST', path)).status, 502);
    assert.deepEqual(events, ['open', 'exec', 'end', 'open', 'exec', 'end']);
});

test('MCP uses the same guarded write and refuses a competing writer', async t => {
    const f = await fixture(t);
    const edit = () => manageNode({ action: 'update', id, data: { ipv6: next } }, () => {}, key => key);
    await f.contend(async () => {
        assert.equal((await edit()).code, 409);
        assert.equal(f.writes, 0);
    });
    const reply = await edit();
    assert.equal(reply.success, true);
    assert.equal(reply.node.ipv6, next);
    assert.equal(f.row.ipv6, next);
    assert.equal(f.pushes, 0);
});

test('the rendered card requires choosing a detection result and explicitly saving the IPv6 edit', async () => {
    const file = 'views/partials/node-form/basic.ejs';
    const locals = { node: { _id: id, type: 'xray', ipv6: old }, groups: [], t: key => key, c3Rebuild: true, csrfToken: csrf };
    const html = await ejs.renderFile(file, locals);
    assert.match(html, /id="nodeIpv6"/);
    assert.match(html, /data-saved-address[^>]*>2001:db8::1<\/bdi>/);
    assert.match(html, /data-detect-source[^>]*>nodes\.rebuildIpv6Source</);
    assert.doesNotMatch(html, /name="(?:ipv6|expectedIpv6)"/);
    for (const override of [{ c3Rebuild: false }, { node: { type: 'xray' } }, { node: { _id: id, type: 'hysteria' } }]) {
        assert.doesNotMatch(await ejs.renderFile(file, { ...locals, ...override }), /id="nodeIpv6"/);
    }

    const element = () => ({
        handlers: {}, children: [], textContent: '', value: '',
        addEventListener(type, handle) { this.handlers[type] = handle; },
        appendChild(child) { this.children.push(child); },
        replaceChildren() { this.children = []; },
    });
    const input = Object.assign(element(), { value: old });
    const detect = element(), save = element(), status = element(), choices = element(), source = element(), savedAddress = element();
    const editor = { dataset: { nodeId: id, csrf, checking: 'checking', choose: 'choose', saved: 'saved',
        none: 'no address', noTool: 'no tool', detectFailed: 'probe failed', detectedMatch: 'matches saved', notSet: 'not set' },
        querySelector: selector => ({ input, '[data-detect]': detect, '[data-save]': save, '[role=status]': status,
            '[data-choices]': choices, '[data-detect-source]': source, '[data-saved-address]': savedAddress })[selector] };
    const calls = [];
    let addresses = [old, next], toolMissing = false, failed = false;
    runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], {
        AbortSignal, URL,
        document: { getElementById: () => editor, createElement: element },
        async fetch(path, options) {
            calls.push({ path, method: options.method, csrf: options.headers['X-CSRF-Token'], body: JSON.parse(options.body) });
            if (path.endsWith('/detect-ipv6') && failed) return { ok: false, status: 502, json: async () => ({ success: false }) };
            const payload = path.endsWith('/detect-ipv6') ? { addresses, toolMissing } : { ipv6: next };
            return { ok: true, json: async () => ({ success: true, ...payload }) };
        },
    });
    await detect.handlers.click();
    assert.equal(input.value, old);
    assert.equal(calls.length, 1);
    assert.deepEqual(choices.children.map(c => c.textContent), [`${old} · matches saved`, next]);
    assert.equal(source.hidden, false);
    choices.children[1].handlers.click();
    assert.equal(calls.length, 1);
    await save.handlers.click();
    assert.deepEqual(calls, [
        { path: `${panelPath}/detect-ipv6`, method: 'POST', csrf, body: {} },
        { path: `${panelPath}/ipv6`, method: 'POST', csrf, body: { ipv6: next, expectedIpv6: old } },
    ]);
    assert.equal(status.textContent, 'saved');
    assert.equal(savedAddress.textContent, next);
    assert.equal(source.hidden, true);
    assert.equal(save.disabled, true);
    for (const [reply, missingTool, error, expected] of [[[], false, false, 'no address'], [[], true, false, 'no tool'],
        [[], false, true, 'probe failed']]) {
        addresses = reply; toolMissing = missingTool; failed = error;
        await detect.handlers.click();
        assert.equal(status.textContent, expected);
        assert.equal(source.hidden, true);
        assert.deepEqual(choices.children, []);
        assert.equal(savedAddress.textContent, next);
        assert.equal(input.value, next);
    }
    assert.equal(calls.filter(c => c.path.endsWith('/ipv6')).length, 1);
});
