'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { mkdtempSync, rmSync } = require('node:fs');
const { request } = require('node:http');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const express = require('express');
const requireAuth = require('../../../middleware/auth');
const { issuePanelCsrfToken } = require('../../../routes/panel/csrf');
const { routerForRebuild } = require('../../../routes/cascadeRebuild');
const { createRebuildOperationStore } = require('../../rebuildOperationStore');

const base = '/api/cascade';
const pathFor = id => base + '/rebuild/operations/' + id;

// Model only the raw Mongo boundary. A lost insert ACK can leave an advisory row;
// a lost ACK does not undo writes. Reopening the store shares just the rows.
function persistence() {
    const rows = new Map(), commands = [], writes = [];
    let clock = Date.now();
    const faults = {};
    const terminal = (row, match) => row.binding === match.binding && row.finishedAt instanceof Date && match.status.$in.includes(row.status);
    const collection = {
        collectionName: 'rebuild_operations',
        async updateMany(match, { $set }, options) {
            assert.deepEqual(options.writeConcern, { w: 'majority', j: true });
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
            return row?.binding === match.binding ? structuredClone(row) : null;
        },
        find(match) {
            return { sort() { return this; }, skip(n) { this.offset = n; return this; }, limit(n) { this.count = n; return this; },
                async toArray() {
                    return [...rows.values()].filter(row => terminal(row, match))
                        .sort((a, b) => +b.finishedAt - +a.finishedAt || b._id.localeCompare(a._id))
                        .slice(this.offset, this.offset + this.count).map(row => structuredClone(row));
                } };
        },
        async deleteMany(match) {
            const [older, tie] = match.$or;
            for (const [id, row] of rows) if (terminal(row, match) && (+row.finishedAt < +older.finishedAt.$lt ||
                (+row.finishedAt === +tie.finishedAt && id < tie._id.$lt))) rows.delete(id);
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
    const newStore = () => createRebuildOperationStore({ connect: () => ({ db, collection }), now: () => new Date(clock) });
    return { rows, commands, writes, faults, newStore, operations: newStore(), advance: ms => { clock += ms; } };
}

async function mount(t, service, operations, Link = {}, env = {}) {
    const app = express();
    const sessions = { same: { authenticated: true, adminUsername: 'fixture-private-actor' },
        other: { authenticated: true, adminUsername: 'fixture-private-actor' },
        actor: { authenticated: true, adminUsername: 'other-actor' } };
    const token = issuePanelCsrfToken({ session: sessions.same });
    app.use(express.json(), (req, res, next) => {
        res.set('Access-Control-Allow-Origin', 'https://other.invalid');
        const who = req.get('x-fixture-session') || 'same';
        req.session = sessions[who];
        req.sessionID = who === 'actor' ? 'fixture-private-session-same' : 'fixture-private-session-' + who;
        if (who === 'api') req.apiKey = { scopes: ['nodes:read', 'nodes:write'] };
        next();
    });
    app.use(base, (req, res, next) => req.apiKey ? next() : requireAuth(req, res, next),
        routerForRebuild({ service, operations, Link, env, Node: {}, operationSessionSecret: 'fixture-private-signing-secret' }));
    const directory = mkdtempSync(join(tmpdir(), 'rj-'));
    const socketPath = join(directory, 'http');
    const server = app.listen(socketPath);
    await once(server, 'listening');
    t.after(async () => {
        await new Promise(resolve => server.close(resolve));
        rmSync(directory, { recursive: true, force: true });
    });
    const send = (path, { method = 'GET', id, csrf = token, body, session, origin = 'http://fixture.invalid', journal = !!id, lang = 'ru' } = {}) => {
        let req;
        const result = new Promise((resolve, reject) => {
            const payload = body === undefined ? undefined : JSON.stringify(body);
            req = request({ socketPath, path, method, agent: false, headers: { host: 'fixture.invalid', origin,
                'x-csrf-token': csrf, 'accept-language': lang,
                ...(id !== undefined && { 'x-rebuild-operation-id': id }), ...(journal && { 'x-rebuild-operation-journal': '1' }), ...(session && { 'x-fixture-session': session }),
                ...(payload && { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }),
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
    return { send, status: id => send(pathFor(id)).result,
        poll: (id, session, origin) => send(pathFor(id) + '/journal', { session, origin }).result };
}

module.exports = { base, pathFor, persistence, mount };
