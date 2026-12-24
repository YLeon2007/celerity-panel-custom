'use strict';

// Opt in only via run-rebuild-l2tp-one-window-mongo.sh. The default test
// discovery path must never start an unattended database or listen on TCP.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { randomBytes, randomUUID } = require('node:crypto');
const { infrastructure, mounted, names, nodeId, binding, hostKey, base, install, observationHeader, write }
    = require('./helpers/rebuildL2tpOneWindowMongo');

const badTicket = 'REBUILD_L2TP_INSTALL_CONTINUATION_INVALID';
const badChallenge = 'REBUILD_L2TP_ADMISSION_CHALLENGE_INVALID';
const changed = 'REBUILD_L2TP_IDENTITY_CHANGED';
const okInstall = { executionMode: 'rebuild', status: 'installed', nodeId };
const refused = code => ({ error: { code, outcome: 'refused' } });
const observation = () => randomBytes(16).toString('hex');
const watch = value => ({ headers: { [observationHeader]: value, 'sec-fetch-site': 'same-origin' } });
const commits = commands => commands.filter(row => row.name === 'commitTransaction');
const writes = new Set(['insert', 'update', 'delete', 'findAndModify']);

function transaction(commands, tables, reply = 'ok') {
    const [commit, ...extra] = commits(commands);
    assert.ok(commit?.txn, 'real commit lsid and txnNumber');
    assert.deepEqual(extra, [], 'no repeat commit');
    assert.equal(commit.w, 'majority');
    assert.equal(commit.reply, reply);
    const scoped = commands.filter(row => row.txn === commit.txn);
    assert.equal(scoped[0]?.start, true);
    assert.equal(scoped[0]?.rc, 'snapshot');
    for (const table of tables) assert.ok(scoped.some(row => row.coll === table && writes.has(row.name)), `${table} shares the transaction`);
    assert.ok(!commands.some(row => row.name === 'abortTransaction'), 'no abort after COMMIT');
    return commit;
}

async function emptyInstall(f) {
    for (const table of ['locks', 'states', 'users', 'directory']) assert.deepEqual(await f.rows(table), [], table);
    assert.deepEqual(f.remote.effects, []);
}

async function installed(f, lockRetained = false) {
    const state = await f.rows('states');
    const users = await f.rows('users');
    assert.deepEqual(state.map(row => [row.status, row.desiredState, row.backupId]), [['installed', 'installed', f.remote.backupId]]);
    assert.deepEqual(users.map(row => [row.login, row.syncStatus]), [['relay-bootstrap', 'synced']]);
    assert.deepEqual(f.remote.effects, ['install']);
    const locks = await f.rows('locks');
    assert.equal(locks.length, Number(lockRetained));
    if (lockRetained) assert.equal(locks[0].allowStaleUnlock, false);
    const progress = f.json(await f.send(`${install}/progress`, f.owner), 200);
    assert.equal(progress.nodeId, nodeId);
    assert.deepEqual(Object.keys(progress).sort(), ['installProgress', 'nodeId']); // No client PPP proof here.
    assert.equal(progress.installProgress?.stage, 'installed');
    assert.equal(progress.installProgress?.percent, 100);
}

async function replaceGeneration(f) {
    const [a] = await f.rows('grants', { nodeId });
    assert.ok(a);
    const b = randomUUID();
    const result = await f.db.collection(names.grants).updateOne({ nodeId, generation: a.generation }, { $set: { generation: b } }, write);
    assert.deepEqual([result.acknowledged, result.matchedCount, result.modifiedCount], [true, 1, 1]);
    const [observed] = await f.rows('grants', { nodeId });
    assert.deepEqual(observed, { ...a, generation: b });
    return b;
}

async function withCommitFault(f, fn, arm = true) {
    const enable = () => f.admin.command({ configureFailPoint: 'failCommand', mode: { times: 1 }, data: {
        appName: 'l2tp-proof-panel', failCommands: ['commitTransaction'], writeConcernError: { code: 64, errmsg: 'fixture WCE' },
    } });
    if (arm) await enable();
    try { return await fn(enable); }
    finally { await f.admin.command({ configureFailPoint: 'failCommand', mode: 'off' }); }
}

test('mounted one-window L2TP over real Mongo and stock panel', {
    skip: process.env.C3_L2TP_ONE_WINDOW_MONGO !== '1' && 'use the private namespace launcher', timeout: 115_000,
}, async t => {
    const env = await infrastructure(t);
    const one = (name, fn) => t.test(name, { timeout: 20_000 }, async child => fn(await mounted(child, env), child));

    await one('legacy Confirm receipt and no-ticket Install preserve the old wire contract', async f => {
        const auth = await f.send(`${base}/admission/probe`, { method: 'POST', value: {} });
        assert.equal(auth.status, 302); assert.equal(auth.headers.location, '/panel/login');
        const blocked = f.json(await f.admission('probe', {}, { csrf: 'invalid' }), 403);
        assert.equal(blocked.code, 'CSRF_TOKEN_INVALID');
        assert.deepEqual(f.remote.contacts, []);
        assert.deepEqual(await f.rows('audit'), []);
        const [challenge, mark] = [await f.freshChallenge(), f.commands.length];
        assert.deepEqual(f.json(await f.admission('confirm', { challenge }), 200), binding);
        transaction(f.commands.slice(mark), [names.grants, names.audit]);
        const start = f.commands.length;
        // Exact unadorned request body as sent by the already-admitted UI.
        assert.deepEqual(f.json(await f.post(install, '{}'), 200), okInstall);
        const captured = f.commands.slice(start);
        assert.equal(commits(captured).length, 2);
        for (const commit of commits(captured)) {
            transaction(captured.filter(row => row.txn === commit.txn), [names.states, names.users]);
        }
        await installed(f);
    });

    await one('fresh ticket, other session, concurrent duplicate and spent replay: one install', async f => {
        const start = f.commands.length;
        const continuationTicket = await f.ticket();
        transaction(f.commands.slice(start), [names.grants, names.audit]);
        const [grant] = await f.rows('grants');
        assert.match(grant.generation, /^[a-f0-9-]{36}$/);
        assert.deepEqual(await f.rows('locks'), []);
        const body = { continuationTicket }, before = f.remote.contacts.length;
        assert.deepEqual(f.json(await f.post(install, body, f.peer), 409), refused(badTicket));
        assert.deepEqual(f.json(await f.post(install, { continuationTicket: [continuationTicket] }), 409), refused(badTicket));
        assert.equal(f.remote.contacts.length, before);
        const replies = await Promise.all([f.post(install, body), f.post(install, body)]);
        const [good, declined] = replies.sort((a, b) => a.status - b.status);
        assert.deepEqual(f.json(good, 200), okInstall);
        assert.deepEqual(f.json(declined, 409), refused(badTicket));
        assert.deepEqual(f.json(await f.post(install, body), 409), refused(badTicket));
        await installed(f);
    });

    await one('other-session and expired probe/confirm challenges never authorize a grant', async (f, child) => {
        const realNow = performance.now.bind(performance);
        let advance = 0;
        child.mock.method(performance, 'now', () => realNow() + advance);
        const one = f.json(await f.admission('probe'), 200).challenge;
        async function rejected(action, challenge, session) {
            assert.deepEqual(f.json(await f.admission(action, { challenge }, session), 409), { error: { code: badChallenge } });
        }
        await rejected('verify', one, f.peer);
        const proof = f.json(await f.admission('verify', { challenge: one }), 200).challenge;
        await rejected('confirm', proof, f.peer);
        const late = f.json(await f.admission('probe'), 200).challenge;
        const before = f.remote.contacts.length;
        const mark = f.commands.length;
        advance = 120_001;
        await rejected('verify', late, f.owner);
        await rejected('confirm', proof, f.owner);
        assert.equal(f.remote.contacts.length, before);
        assert.deepEqual(commits(f.commands.slice(mark)), []);
        assert.deepEqual(await f.rows('grants'), []);
        await emptyInstall(f);
    });

    await one('expired continuation cannot begin Install even though the grant is still valid', async (f, child) => {
        const realNow = performance.now.bind(performance);
        let advance = 0;
        child.mock.method(performance, 'now', () => realNow() + advance);
        const continuationTicket = await f.ticket();
        const [grant] = await f.rows('grants');
        const before = f.remote.contacts.length;
        advance = 120_001;
        assert.deepEqual(f.json(await f.post(install, { continuationTicket }), 409), refused(badTicket));
        assert.equal(f.remote.contacts.length, before);
        assert.deepEqual(await f.rows('grants'), [grant]);
        await emptyInstall(f);
    });

    await one('SSH key changed between Verify and Confirm: no authenticated machine read or grant', async f => {
        const challenge = await f.freshChallenge();
        const mark = f.remote.contacts.length;
        f.remote.key = hostKey('synthetic replacement SSH key');
        assert.deepEqual(f.json(await f.admission('confirm', { challenge }), 409), refused(changed));
        assert.deepEqual(f.remote.contacts.slice(mark), ['probe-peer']);
        assert.deepEqual(await f.rows('grants'), []);
        await emptyInstall(f);
    });

    await one('conflicting machine grant refuses without changing the real winner', async f => {
        const { createRelayGrantStore } = require('../../../services/rebuildRelayGrantStore');
        await createRelayGrantStore({ db: f.mongoose.connection }).mutate({ action: 'grant', actor: 'fixture-seed', binding: {
            ...binding, nodeId: 'f'.repeat(24), host: '192.0.2.9', sshHostKeySha256: 'f'.repeat(64),
        } });
        const before = await f.rows('grants');
        const challenge = await f.freshChallenge();
        const mark = f.commands.length;
        const result = f.json(await f.admission('confirm', { challenge }, {
            headers: { 'x-rebuild-l2tp-install-continuation': '1' },
        }), 409);
        assert.deepEqual(result, { error: { code: 'REBUILD_L2TP_GRANT_CONFLICT', conflict: { field: 'machineId', sources: ['db', 'db'] } } });
        assert.deepEqual(commits(f.commands.slice(mark)), []);
        assert.deepEqual(await f.rows('grants'), before);
        await emptyInstall(f);
    });

    await one('reconfirm replaces A before capture; A is refused before lock or SSH, B works', async f => {
        const a = await f.ticket();
        const [first] = await f.rows('grants');
        const b = await f.ticket();
        const [second] = await f.rows('grants');
        assert.notEqual(first.generation, second.generation);
        assert.notEqual(a, b);
        assert.equal((await f.rows('audit', { action: 'reconfirm', outcome: 'success' })).length, 1);
        const mark = f.commands.length, ssh = f.remote.contacts.length;
        assert.deepEqual(f.json(await f.post(install, { continuationTicket: a }), 409), refused(badTicket));
        assert.equal(f.remote.contacts.length, ssh);
        assert.ok(!f.commands.slice(mark).some(row => row.coll === names.locks && writes.has(row.name)));
        await emptyInstall(f);
        assert.deepEqual(f.json(await f.post(install, { continuationTicket: b }), 200), okInstall);
        await installed(f);
    });

    await one('A->B after real grant COMMIT but before HTTP receipt cannot bind the ticket to B', async (f, child) => {
        const proto = f.mongoose.mongo.Db.prototype;
        const command = proto.command;
        let raced = false, mark;
        child.mock.method(proto, 'command', async function (doc, options) {
            const reply = await command.call(this, doc, options);
            if (!raced && this.client === f.panelClient && this.databaseName === 'admin' && doc.commitTransaction === 1) {
                assert.equal(reply.ok, 1);
                raced = true;
                mark = f.commands.length;
                await replaceGeneration(f); // Separate real primary-majority observer connection.
            }
            return reply;
        });
        const continuationTicket = await f.ticket();
        assert.equal(raced, true);
        assert.ok(!f.commands.slice(mark).some(row => row.coll === names.grants), 'Confirm does not reread A/B after COMMIT');
        const before = f.remote.contacts.length;
        assert.deepEqual(f.json(await f.post(install, { continuationTicket }), 409), refused(badTicket));
        assert.equal(f.remote.contacts.length, before);
        await emptyInstall(f);
    });

    await one('A->B after capture at native writer lock insert preserves stock IDENTITY_CHANGED', async (f, child) => {
        const continuationTicket = await f.ticket();
        const proto = f.mongoose.mongo.Collection.prototype;
        const insertOne = proto.insertOne;
        let raced = false;
        child.mock.method(proto, 'insertOne', async function (doc, options) {
            const reply = await insertOne.call(this, doc, options);
            if (!raced && this.client === f.panelClient && this.collectionName === names.locks && doc._id === 'apply') {
                raced = true;
                assert.equal(reply.acknowledged, true);
                assert.equal((await f.rows('locks'))[0]?.token, doc.token);
                await replaceGeneration(f);
            }
            return reply;
        });
        const before = f.remote.contacts.length;
        assert.deepEqual(f.json(await f.post(install, { continuationTicket }), 409), refused(changed));
        assert.equal(raced, true);
        assert.equal(f.remote.contacts.length, before);
        await emptyInstall(f);
    });

    await one('foreign cleanup after A->B is refused with real durable consent left unspent', async f => {
        const continuationTicket = await f.ticket();
        f.remote.foreign = true;
        const { error } = f.json(await f.post(install, { continuationTicket }), 409);
        assert.equal(error.code, 'REBUILD_L2TP_FOREIGN_CONFIG');
        assert.match(error.cleanupToken, /^[a-f0-9]{64}$/);
        const records = await f.rows('consents');
        assert.equal(records.length, 1);
        assert.equal(records[0].owner.generation, (await f.rows('grants'))[0].generation);
        const frameCount = f.remote.frames.length;
        assert.deepEqual(f.json(await f.post(install, { continuationTicket }), 409), refused(badTicket));
        assert.equal(f.remote.frames.length, frameCount);
        await replaceGeneration(f);
        const response = f.json(await f.post(install, { foreignCleanup: { token: error.cleanupToken, fixXrayUnitMode: false } }), 409);
        assert.deepEqual(response, { error: { code: 'REBUILD_L2TP_CLEANUP_CONSENT_REQUIRED', outcome: 'refused', check: 'CLEANUP_CONSENT_REQUIRED' } });
        assert.deepEqual(await f.rows('consents'), records);
        assert.deepEqual(f.remote.frames, ['prove-applied-main', 'preflight', 'prove-applied-main', 'preflight']);
        await emptyInstall(f);
    });

    for (const cut of ['probe', 'verify', 'confirm', 'install']) {
        await one(`lost HTTP ${cut} response: one POST, read only afterwards`, async f => {
            const nonce = observation();
            let payload = {};
            const path = cut === 'install' ? install : `${base}/admission/${cut}`;
            if (cut === 'verify') payload = { challenge: f.json(await f.admission('probe'), 200).challenge };
            if (cut === 'confirm') payload = { challenge: await f.freshChallenge() };
            if (cut === 'install') payload = { continuationTicket: await f.ticket() };
            const pending = await f.status(nonce);
            assert.equal(pending.status, 200);
            assert.equal(pending.headers[observationHeader], undefined);
            const start = f.postCount(), mark = f.commands.length;
            f.dropNext(path);
            const reply = await f.post(path, payload, { headers: { ...watch(nonce).headers,
                ...(cut === 'confirm' && { 'x-rebuild-l2tp-install-continuation': '1' }) } });
            assert.equal(reply.status, 200);
            assert.equal(reply.complete, false);
            assert.ok(reply.body.length <= 1, 'not a usable acknowledgement');
            assert.ok(f.dropped.has(path));
            const after = await f.status(nonce);
            assert.equal(after.status, 200); assert.equal(after.headers['cache-control'], 'no-store');
            assert.equal(after.headers[observationHeader], cut === 'confirm' ? `${nonce}:granted` : cut === 'install' ? `${nonce}:installed` : undefined);
            assert.equal((await f.status(nonce, f.peer)).headers[observationHeader], undefined);
            assert.equal((await f.status(observation())).headers[observationHeader], undefined);
            assert.doesNotMatch(after.body, /"continuationTicket"/);
            if (cut === 'install') await installed(f);
            else {
                assert.deepEqual(f.json(await f.send(`${install}/progress`, f.owner), 200), { nodeId, installProgress: null });
                await emptyInstall(f);
            }
            if (cut === 'confirm') transaction(f.commands.slice(mark), [names.grants, names.audit]);
            else if (cut !== 'install') assert.deepEqual(commits(f.commands.slice(mark)), []);
            assert.equal((await f.rows('grants')).length, ['confirm', 'install'].includes(cut) ? 1 : 0);
            assert.equal(f.postCount(), start + 1, 'never replay a lost response');
        });
    }

    await one('native grant COMMIT write-concern error: committed row, no ticket or granted witness', async f => {
        const challenge = await f.freshChallenge();
        const nonce = observation();
        const mark = f.commands.length;
        const reply = await withCommitFault(f, () => f.admission('confirm', { challenge }, {
            headers: { ...watch(nonce).headers, 'x-rebuild-l2tp-install-continuation': '1' },
        }));
        assert.deepEqual(f.json(reply, 503), { error: 'Internal Server Error' }); // stock production sanitizer
        transaction(f.commands.slice(mark), [names.grants, names.audit], 'write-concern-error');
        assert.equal((await f.rows('grants')).length, 1);
        assert.equal((await f.rows('audit', { action: 'grant', outcome: 'success' })).length, 1);
        assert.equal((await f.rows('audit', { action: 'confirm', outcome: 'unknown' })).length, 1);
        assert.equal((await f.status(nonce)).headers[observationHeader], undefined);
        await emptyInstall(f);
    });

    await one('native reservation COMMIT write-concern error: retained reservation, zero host writes', async f => {
        const continuationTicket = await f.ticket();
        const nonce = observation();
        const mark = f.commands.length;
        const reply = await withCommitFault(f, () => f.post(install, { continuationTicket }, watch(nonce)));
        assert.deepEqual(f.json(reply, 409), { error: { code: 'REBUILD_L2TP_RESERVATION_FAILED', outcome: 'unknown', retryAllowed: false } });
        transaction(f.commands.slice(mark), [names.states, names.users, names.locks], 'write-concern-error');
        const [lock] = await f.rows('locks');
        const [state] = await f.rows('states');
        assert.equal(lock?.allowStaleUnlock, false);
        assert.equal(lock.installRecovery?.backupId, state?.backupId);
        assert.equal(state.status, 'installing');
        assert.deepEqual((await f.rows('users')).map(row => row.syncStatus), ['pending']);
        assert.deepEqual(f.remote.effects, []);
        assert.ok(!f.remote.frames.includes('install'));
        assert.equal((await f.status(nonce)).headers[observationHeader], undefined);
    });

    await one('lost SSH Install acknowledgement: no repeat, reservation retained for guarded recovery', async f => {
        const continuationTicket = await f.ticket();
        f.remote.loseSshInstall = true;
        const nonce = observation();
        const mark = f.commands.length;
        const reply = await f.post(install, { continuationTicket }, watch(nonce));
        assert.deepEqual(f.json(reply, 409), { error: { code: 'REBUILD_L2TP_INSTALL_OUTCOME_UNKNOWN', outcome: 'unknown', retryAllowed: false } });
        transaction(f.commands.slice(mark), [names.states, names.users, names.locks]);
        const [lock] = await f.rows('locks');
        const [state] = await f.rows('states');
        assert.equal(lock?.allowStaleUnlock, false);
        assert.equal(lock.installRecovery?.phase, 'ready');
        assert.equal(state?.backupId, f.remote.backupId);
        assert.equal(state.status, 'installing');
        assert.deepEqual((await f.rows('users')).map(row => row.syncStatus), ['pending']);
        assert.deepEqual(f.remote.effects, ['install']);
        assert.ok(!f.remote.frames.includes('verify') && !f.remote.frames.includes('rollback'));
        assert.equal((await f.status(nonce)).headers[observationHeader], undefined);
        const progress = f.json(await f.send(`${install}/progress`, f.owner), 200);
        assert.equal(progress.installProgress?.stage, 'unknown');
        assert.equal(f.seen.filter(row => row.method === 'POST' && row.path === install).length, 1);
    });

    await one('native final Install COMMIT write-concern error: majority shows installed but original outcome is unknown', async f => {
        const continuationTicket = await f.ticket();
        const nonce = observation();
        const mark = f.commands.length;
        const reply = await withCommitFault(f, async enable => {
            // The real reservation COMMIT already preceded the modeled host write.
            f.remote.beforeVerifyReply = enable;
            return f.post(install, { continuationTicket }, watch(nonce));
        }, false);
        const result = f.json(reply, 409);
        assert.deepEqual(result, { error: { code: 'REBUILD_L2TP_FINISH_OUTCOME_UNKNOWN', outcome: 'unknown', retryAllowed: false } });
        const captured = f.commands.slice(mark);
        assert.equal(commits(captured).length, 2);
        const [reserve, settle] = commits(captured);
        transaction(captured.filter(row => row.txn === reserve.txn), [names.states, names.users]);
        transaction(captured.filter(row => row.txn === settle.txn), [names.states, names.users, names.directory], 'write-concern-error');
        assert.equal((await f.status(nonce)).headers[observationHeader], undefined);
        await installed(f, true);
        assert.ok(!f.remote.frames.includes('rollback'));
    });

    await t.test('mounted Install and link Preview include inactive reserve owners from real Mongo', { timeout: 20_000 }, async child => {
        const f = await mounted(child, env, { cascade: true });
        f.json(await f.admission('confirm', { challenge: await f.freshChallenge() }), 200);
        const { ObjectId } = f.mongoose.Types;
        const links = f.db.collection('cascadelinks');
        const linkId = 'd'.repeat(24), doc = { _id: new ObjectId(linkId) };
        const applied = await links.findOne(doc);
        assert.ok(applied?.rebuildApplied);
        const ownerId = new ObjectId('6'.repeat(24));
        child.after(async () => {
            await links.deleteOne({ _id: ownerId }, write);
            await links.replaceOne(doc, applied, write);
        });
        assert.equal((await links.updateOne(doc, { $set: { status: 'pending', tunnelTransport: 'tcp', rebuildApplied: null },
            $unset: { rebuildApplyEpoch: '', rebuildAppliedMainSha256: '' } }, write)).modifiedCount, 1);
        // Start with a disjoint inactive claim. Only its reserve-node reference changes.
        await links.insertOne({ _id: ownerId, portalNode: new ObjectId('7'.repeat(24)), bridgeNode: new ObjectId('8'.repeat(24)),
            active: false, status: 'deployed', rebuildAppliedRelayReserve: { nodeId: new ObjectId('9'.repeat(24)) } }, write);
        const contacts = f.remote.contacts.slice();
        const installRefusal = async () => f.json(await f.post(install, '{}'), 409).error;
        const first = await installRefusal();
        assert.deepEqual([first.code, first.outcome, first.linkId], ['REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'refused', linkId]);

        assert.equal((await links.updateOne({ _id: ownerId }, { $set: {
            'rebuildAppliedRelayReserve.nodeId': new ObjectId(nodeId),
        } }, write)).modifiedCount, 1);
        const before = await links.find({}).sort({ _id: 1 }).toArray();
        const mark = f.commands.length;
        const blocked = await installRefusal();
        assert.deepEqual([blocked.code, blocked.outcome, blocked.linkId], ['REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'refused', undefined]);
        const preview = f.json(await f.post('/api/cascade/rebuild/preview', { nodeId, linkId, intent: 'l2tp-install-link-observation' }), 409);
        assert.equal(preview.error.code, 'REBUILD_LINK_CHANGED');
        assert.equal(preview.preview, undefined);
        assert.deepEqual(f.remote.contacts, contacts);
        assert.deepEqual(await links.find({}).sort({ _id: 1 }).toArray(), before);
        assert.deepEqual(f.commands.slice(mark).filter(row => writes.has(row.name) && row.coll === 'cascadelinks'), []);
        await emptyInstall(f);
    });

    await t.test('mounted Install and link Preview reject an inactive reserve tied only to the draft ID', { timeout: 20_000 }, async child => {
        const { createRebuildService } = require('../../../services/rebuildService');
        const profileReads = [];
        // Keep the real router, service, locks and Mongo reads. Model only
        // ordinary host observations, so RED can finish without SSH retries.
        const connect = node => ({
            attest: async () => {}, close: async () => {}, requireSupportedCore: async () => '26.3.27',
            read: async profile => {
                profileReads.push([String(node._id), profile]);
                return { inbounds: [], outbounds: [], routing: { rules: [] } };
            },
        });
        const f = await mounted(child, env, { cascade: true,
            cascadeService: createRebuildService({ connect, connectBoundRelay: connect }) });
        f.json(await f.admission('confirm', { challenge: await f.freshChallenge() }), 200);
        const oid = digit => new f.mongoose.Types.ObjectId(digit.repeat(24));
        const links = f.db.collection('cascadelinks');
        const doc = { _id: oid('d') }, owner = { _id: oid('6') };
        const linkId = String(doc._id);
        const applied = await links.findOne(doc);
        assert.ok(applied?.rebuildApplied);
        child.after(async () => {
            await links.deleteOne(owner, write);
            await links.replaceOne(doc, applied, write);
        });
        assert.equal((await links.updateOne(doc, { $set: { status: 'pending', tunnelTransport: 'tcp', rebuildApplied: null },
            $unset: { rebuildApplyEpoch: '', rebuildAppliedMainSha256: '' } }, write)).modifiedCount, 1);
        const reference = { ...owner, portalNode: oid('7'), bridgeNode: oid('8'), active: false, status: 'deployed' };
        assert.ok([reference.portalNode, reference.bridgeNode].every(node =>
            ![String(applied.portalNode), String(applied.bridgeNode)].includes(String(node))));
        assert.equal((await links.insertOne({ ...reference, rebuildRelayReserveFor: oid('9') }, write)).acknowledged, true);
        const installRefusal = async () => f.json(await f.post(install, '{}'), 409).error;
        const contacts = f.remote.contacts.slice();
        const control = await installRefusal();
        assert.deepEqual([control.code, control.outcome, control.linkId], ['REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'refused', linkId]);
        const observe = () => f.post('/api/cascade/rebuild/preview', { nodeId, linkId, intent: 'l2tp-install-link-observation' });
        assert.equal(f.json(await observe(), 200).previewId, undefined);
        assert.ok(profileReads.length > 0);
        const readCount = profileReads.length;

        assert.equal((await links.updateOne(owner, { $set: { rebuildRelayReserveFor: doc._id } }, write)).modifiedCount, 1);
        const before = await links.find({}).sort({ _id: 1 }).toArray();
        assert.deepEqual(await links.findOne(owner), { ...reference, rebuildRelayReserveFor: doc._id });
        const mark = f.commands.length;
        const blocked = await installRefusal();
        const reply = await observe();
        const preview = JSON.parse(reply.body);
        assert.deepEqual([blocked.code, blocked.outcome, blocked.linkId, reply.status, preview.error?.code],
            ['REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'refused', undefined, 409, 'REBUILD_LINK_CHANGED']);
        assert.equal(preview.preview, undefined);
        assert.equal(preview.previewId, undefined);
        assert.equal(profileReads.length, readCount);
        assert.deepEqual(f.remote.contacts, contacts);
        assert.deepEqual(await links.find({}).sort({ _id: 1 }).toArray(), before);
        assert.deepEqual(f.commands.slice(mark).filter(row => writes.has(row.name) && row.coll === 'cascadelinks'), []);
        await emptyInstall(f);
    });

    await t.test('mounted Install and link Preview refuse inactive neighbors and detached path receipts from Mongo', { timeout: 20_000 }, async child => {
        const { createRebuildService } = require('../../../services/rebuildService');
        let profileReads = 0;
        const connect = () => ({ attest: async () => {}, close: async () => {}, requireSupportedCore: async () => '26.3.27',
            read: async () => { profileReads++; return { inbounds: [], outbounds: [], routing: { rules: [] } }; } });
        const f = await mounted(child, env, { cascade: true,
            cascadeService: createRebuildService({ connect, connectBoundRelay: connect }) });
        f.json(await f.admission('confirm', { challenge: await f.freshChallenge() }), 200);
        const oid = digit => new f.mongoose.Types.ObjectId(digit.repeat(24));
        const links = f.db.collection('cascadelinks'), draft = { _id: oid('d') }, foreign = { _id: oid('6') };
        const applied = await links.findOne(draft), linkId = String(draft._id);
        assert.ok(applied?.rebuildApplied);
        child.after(async () => { await links.deleteOne(foreign, write); await links.replaceOne(draft, applied, write); });
        assert.equal((await links.updateOne(draft, { $set: { status: 'pending', tunnelTransport: 'tcp', rebuildApplied: null },
            $unset: { rebuildApplyEpoch: '', rebuildAppliedMainSha256: '' } }, write)).modifiedCount, 1);
        const row = { ...foreign, portalNode: oid('7'), bridgeNode: oid('8'), active: false, status: 'pending', rebuildApplied: null };
        const path = hop => ({ version: 1, returnDelaySec: 20, groupId: String(row._id), sourceNodeId: String(row.portalNode),
            gatewayNodeId: String(row.bridgeNode), paths: [6, 4].map((family, priority) => ({ pathId: `v${family}`, priority,
                hops: [{ family, linkId: hop }] })) });
        const installRefusal = async () => f.json(await f.post(install, '{}'), 409).error;
        const observe = () => f.post('/api/cascade/rebuild/preview', { nodeId, linkId, intent: 'l2tp-install-link-observation' });
        const contacts = f.remote.contacts.slice();
        assert.equal((await links.insertOne({ ...row, rebuildAppliedPathGroup: path(String(row._id)) }, write)).acknowledged, true);
        assert.equal((await installRefusal()).linkId, linkId);
        assert.equal(f.json(await observe(), 200).previewId, undefined);
        assert.ok(profileReads > 0);
        const results = [];
        const { returnDelaySec: _, ...desiredPath } = path(linkId);
        for (const [kind, stored] of [['clean inactive neighbor', { ...row, bridgeNode: applied.bridgeNode }],
            ['detached path hop', { ...row, rebuildAppliedPathGroup: path(linkId) }],
            ['detached desired path hop', { ...row, pathGroup: desiredPath }]]) {
            assert.equal((await links.replaceOne(foreign, stored, write)).modifiedCount, 1);
            const before = await links.find({}).sort({ _id: 1 }).toArray();
            assert.deepEqual(await links.findOne(foreign), stored);
            const mark = f.commands.length, reads = profileReads;
            const refusal = await installRefusal(), reply = await observe(), preview = JSON.parse(reply.body);
            results.push([kind, refusal.code, refusal.outcome, refusal.linkId, reply.status, preview.error?.code, profileReads - reads]);
            assert.equal(preview.previewId, undefined);
            assert.deepEqual(await links.find({}).sort({ _id: 1 }).toArray(), before);
            assert.deepEqual(f.commands.slice(mark).filter(row => writes.has(row.name) && row.coll === 'cascadelinks'), []);
        }
        assert.deepEqual(results, ['clean inactive neighbor', 'detached path hop', 'detached desired path hop'].map(kind =>
            [kind, 'REBUILD_L2TP_TOPOLOGY_NOT_APPLIED', 'refused', undefined, 409, 'REBUILD_LINK_CHANGED', 0]));
        assert.deepEqual(f.remote.contacts, contacts);
        await emptyInstall(f);
    });
});
