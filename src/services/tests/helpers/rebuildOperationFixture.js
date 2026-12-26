'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { mkdtempSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { setTimeout: delay } = require('node:timers/promises');
const express = require('express');
const requireAuth = require('../../../middleware/auth');
const { issuePanelCsrfToken } = require('../../../routes/panel/csrf');
const { routerForRebuild } = require('../../../routes/cascadeRebuild');
const { panelAdminFixture } = require('./panelAdminFixture');
const { createRebuildOperationStore } = require('../../rebuildOperationStore');

const base = '/api/cascade';
const pathFor = id => base + '/rebuild/operations/' + id;

// Model only the raw Mongo boundary. A lost insert ACK can leave an advisory row;
// a lost ACK does not undo writes. Reopening the store shares just the rows.
function persistence(monotonicNow) {
    const rows = new Map(), commands = [], writes = [], maintenance = [];
    let clock = Date.now();
    const faults = {};
    const matches = (row, filter) => Object.entries(filter).every(([key, condition]) => {
        if (key === '$or') return condition.some(sub => matches(row, sub));
        if (key === '$and') return condition.every(sub => matches(row, sub));
        const value = row[key];
        if (condition instanceof Date) return value instanceof Date && +value === +condition;
        if (typeof condition !== 'object') return value === condition;
        return Object.entries(condition).every(([op, operand]) => {
            if (op === '$in') return operand.includes(value);
            if (op === '$exists') return Object.hasOwn(row, key) === operand;
            if (op === '$type' && operand === 'date') return value instanceof Date;
            if (op === '$lt') return value < operand;
            if (op === '$lte') return value <= operand;
            assert.fail('unexpected journal filter operator');
        });
    });
    const collection = {
        collectionName: 'rebuild_operations',
        async updateMany(match, update, options) {
            assert.deepEqual(options.writeConcern, { w: 'majority', j: true });
            if (Array.isArray(update)) {
                maintenance.push('backfill');
                const [field, ms] = update[0].$set.expiresAt.$add;
                assert.equal(field, '$updatedAt');
                for (const row of rows.values()) if (matches(row, match)) row.expiresAt = new Date(+row.updatedAt + ms);
                return { acknowledged: true };
            }
            const { $set } = update;
            writes.push(structuredClone($set));
            await faults.beforeUpdate?.($set);
            const row = rows.get(match._id);
            if (row?.binding === match.binding && row.status === match.status && row.revision < match.revision.$lt) {
                Object.assign(row, structuredClone($set));
                await faults.afterUpdate?.($set);
                return { acknowledged: true, matchedCount: 1 };
            }
            return { acknowledged: true, matchedCount: 0 };
        },
        async findOne(match, options) {
            assert.equal(options.readConcern.level, 'majority');
            assert.equal(options.readPreference, 'primary');
            const row = rows.get(match._id);
            return row?.binding === match.binding
                ? structuredClone(Object.fromEntries(Object.entries(row).filter(([field]) => options.projection[field] === 1))) : null;
        },
        find(match) {
            return { sort(order) { this.by = Object.keys(order)[0]; return this; }, skip(n) { this.offset = n; return this; }, limit(n) { this.count = n; return this; },
                async toArray() {
                    return [...rows.values()].filter(row => matches(row, match))
                        .sort((a, b) => +b[this.by] - +a[this.by] || (a._id < b._id ? 1 : -1))
                        .slice(this.offset, this.offset + this.count).map(row => structuredClone(row));
                } };
        },
        async deleteMany(match) {
            maintenance.push('prune');
            await faults.beforePrune?.();
            for (const [id, row] of rows) if (matches(row, match)) rows.delete(id);
        },
    };
    const db = { async command(command) {
        commands.push(structuredClone(command));
        assert.equal(command.insert, collection.collectionName);
        assert.equal(command.ordered, true);
        assert.deepEqual(command.writeConcern, { w: 'majority', j: true });
        let n = 0;
        for (const row of command.documents) {
            if (rows.has(row._id)) return { ok: 1, n, writeErrors: [{ index: n, code: 11000 }] };
            rows.set(row._id, structuredClone(row));
            n++;
        }
        if (faults.lostInsert) throw Error('fixture-private insert acknowledgement');
        if (faults.afterInsert) return faults.afterInsert({ ok: 1, n });
        return { ok: 1, n };
    } };
    const newStore = () => createRebuildOperationStore({ connect: () => ({ db, collection }), now: () => new Date(clock), monotonicNow });
    return { db, collection, rows, commands, writes, maintenance, faults, newStore, operations: newStore(),
        now: () => new Date(clock), advance: ms => { clock += ms; } };
}

async function mount(t, service, operations, Link = {}, env = {}, mountPanel) {
    const app = express();
    const owner = panelAdminFixture('fixture-private-actor');
    const foreign = panelAdminFixture('other-actor', 'a00000000000000000000002');
    const { startPanelOperation: admitPanel } = require('../../panelAdminAdmission').createAdminAdmission({
        readAdmin: async candidate => await owner.readAdmin(candidate) ?? await foreign.readAdmin(candidate),
    });
    const sessions = { same: { ...owner.session }, other: { ...owner.session }, actor: { ...foreign.session } };
    const token = issuePanelCsrfToken({ session: sessions.same });
    app.use(express.json(), express.urlencoded({ extended: true }), (req, res, next) => {
        res.set('Access-Control-Allow-Origin', 'https://other.invalid');
        const who = req.get('x-fixture-session') || 'same';
        req.session = sessions[who];
        req.sessionID = who === 'actor' ? 'fixture-private-session-same' : 'fixture-private-session-' + who;
        if (who === 'api') req.apiKey = { scopes: ['nodes:read', 'nodes:write'] };
        if (who === 'api-read') req.apiKey = { scopes: ['nodes:read'] };
        next();
    });
    app.use(base, (req, res, next) => req.apiKey ? next() : requireAuth(req, res, next),
        routerForRebuild({ service, operations, Link, env, Node: {}, admitPanel, operationSessionSecret: 'fixture-private-signing-secret' }));
    mountPanel?.(app);
    const directory = mkdtempSync(join(tmpdir(), 'rj-'));
    const socketPath = join(directory, 'http');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        rmSync(directory, { recursive: true, force: true });
    });
    const send = (path, { method = 'GET', id, csrf = token, body, session, origin = 'http://fixture.invalid', journal = !!id, lang = 'ru', ifMatch } = {}) => {
        let req;
        const result = new Promise((resolve, reject) => {
            const form = body instanceof URLSearchParams;
            const payload = body === undefined ? undefined : form ? body.toString() : JSON.stringify(body);
            req = request({ socketPath, path, method, agent: false, headers: { host: 'fixture.invalid', origin,
                'x-csrf-token': csrf, 'accept-language': lang, ...(ifMatch && { 'if-match': ifMatch }),
                ...(id !== undefined && { 'x-rebuild-operation-id': id }), ...(journal && { 'x-rebuild-operation-journal': '1' }), ...(session && { 'x-fixture-session': session }),
                ...(payload && { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json', 'content-length': Buffer.byteLength(payload) }),
            } }, async res => {
                try {
                    let text = '';
                    for await (const chunk of res) text += chunk;
                    resolve({ status: res.statusCode, headers: res.headers, body: res.headers['content-type']?.includes('json') ? JSON.parse(text) : text });
                } catch (error) { reject(error); }
            });
            req.on('error', reject).end(payload);
        });
        return { req, result };
    };
    return { send, status: (id, session) => send(pathFor(id), { session }).result,
        poll: (id, session, origin) => send(pathFor(id) + '/journal', { session, origin }).result };
}

async function waitForResolution(app, id, session) {
    const deadline = performance.now() + 5_000;
    do {
        const { status, body } = await app.status(id, session);
        if (status === 200 && body.operationId === id && body.recovery === 'resolve' && body.status !== 'running') {
            return body;
        }
        await delay(20);
    } while (performance.now() < deadline);
    assert.fail('Resolve did not return an operation-bound terminal receipt');
}

module.exports = { base, pathFor, persistence, mount, waitForResolution };
