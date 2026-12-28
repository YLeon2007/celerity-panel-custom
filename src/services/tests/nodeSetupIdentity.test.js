'use strict';

const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const test = require('node:test');
const { Server, utils } = require('ssh2');
const Node = require('../../models/hyNodeModel');
const Link = require('../../models/cascadeLinkModel');
const { classicQuery } = require('./helpers/setupIdentityFixture');
const { classicWriterFixture } = require('./helpers/setupClassicFixture');
const setup = require('../nodeSetup');
const cryptoService = require('../cryptoService');

const id = 'a'.repeat(24);
const machineId = 'ab'.repeat(16);
const password = 'synthetic-not-a-real-credential';
const machineCommand = '/usr/bin/head -c 34 /etc/machine-id';

function key() {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1',
        privateKeyEncoding: { type: 'sec1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const hash = createHash('sha256').update(utils.parseKey(privateKey).getPublicSSH());
    const pin = hash.digest('hex');
    return { privateKey, pin };
}

async function peer(t, { hostKey = key(), machine = machineId, beforeRead, beforeOpen, beforeCommand, beforeSftp,
    stdinWindow, onInput, rekey = false } = {}) {
    const commands = [], files = [], writes = [], input = [], auth = [], eof = [], connections = new Set();
    let sessions = 0, handshakes = 0;
    const server = new Server({ hostKeys: [hostKey.privateKey] }, client => {
        connections.add(client);
        const session = ++sessions;
        client.on('handshake', () => { handshakes++; });
        client.on('error', () => {});
        client.on('close', () => connections.delete(client));
        client.on('authentication', ctx => {
            auth.push(ctx.method);
            if (ctx.method === 'password' && ctx.username === 'fixture' && ctx.password === password) ctx.accept();
            else ctx.reject();
        });
        let channels = 0;
        const onChannel = async accept => {
            const number = ++channels;
            await beforeOpen?.(number);
            const protocol = client._protocol;
            const confirm = protocol.channelOpenConfirm;
            // Fixture peer controls advertised credit on the second channel.
            let channel;
            if (number === 2 && stdinWindow !== undefined) {
                protocol.channelOpenConfirm = (out, local, _window, packet) => confirm.call(protocol, out, local, stdinWindow, packet);
                try { channel = accept(); }
                finally { delete protocol.channelOpenConfirm; }
            } else channel = accept();
            channel.on('exec', (allow, deny, info) => onExec(allow, deny, info, channel)).on('sftp', onSftp);
        };
        async function onExec(acceptExec, _reject, info, channel) {
            commands.push(info.command);
            const upload = info.command.includes('.config.setup.') || info.command === 'fixture-stdin';
            if (upload) await beforeCommand?.(info.command, session);
            const stream = acceptExec();
            const read = info.command === machineCommand;
            if (read && rekey) await new Promise((resolve, reject) => client.rekey(error => error ? reject(error) : resolve()));
            if (read) await beforeRead?.();
            else if (!upload) await beforeCommand?.(info.command, session);
            // Match config upload's stdin protocol; no real command runs.
            if (upload) {
                channel.once('eof', () => eof.push(info.command === 'fixture-stdin'));
                stream.on('data', chunk => {
                    input.push(chunk.length);
                    onInput?.(chunk, credit => client._protocol.channelWindowAdjust(stream.outgoing.id, credit));
                });
                await Promise.race([once(stream, 'end'), once(stream, 'close')]);
            }
            stream.exit(0);
            const observed = typeof machine === 'function' ? machine(session) : machine;
            stream.end(read ? `${observed}\n` : info.command.includes('ensure_drop_in()') ? 'XRAY_GID=401\n'
                : info.command.includes('systemctl restart cc-agent') ? 'OK: cc-agent running\n' : '');
        }
        function onSftp(acceptSftp) {
            const sftp = acceptSftp();
            const status = utils.sftp.STATUS_CODE;
            const on = (kind, reply) => sftp.on(kind, (request, ...args) => {
                files.push(kind);
                if (kind === 'WRITE') writes.push(args[2].length);
                beforeSftp?.(kind, ...args);
                reply(request, ...args);
            });
            on('LSTAT', request => sftp.status(request, status.NO_SUCH_FILE));
            on('OPEN', request => sftp.handle(request, Buffer.from('file')));
            for (const kind of ['FSETSTAT', 'WRITE', 'SETSTAT', 'CLOSE']) {
                on(kind, request => sftp.status(request, status.OK));
            }
        }
        client.on('ready', () => client.on('session', onChannel));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => {
        for (const client of connections) client.end();
        return new Promise(resolve => server.close(resolve));
    });
    return { commands, files, writes, input, eof, auth, pin: hostKey.pin, port: server.address().port, get sessions() { return sessions; },
        get handshakes() { return handshakes; } };
}

const card = (remote, extra = {}) => ({ _id: new Node.base.Types.ObjectId(id), name: 'Local peer', ip: '127.0.0.1',
    port: 8443, type: 'xray', cascadeRole: 'bridge', active: true, updatedAt: new Date(1000),
    ssh: { username: 'fixture', password: cryptoService.encrypt(password), port: remote.port }, ...extra });

function cards(t, row, { aliases = () => classicQuery([]), link = async () => null, lockStore, writePin, beforeCardRead } = {}) {
    const roster = t.mock.method(Node, 'distinct', aliases);
    t.mock.method(Link.collection, 'findOne', link);
    t.mock.method(Node.db, 'collection', name => {
        if (lockStore && name === 'c3_rebuild_locks') return lockStore;
        assert.equal(name, Node.collection.name);
        return { updateMany: writePin, findOne: async (_query, options) => {
            assert.equal(options.readPreference, 'primary');
            assert.deepEqual(options.readConcern, { level: 'majority' });
            await beforeCardRead?.();
            return { ...row, ssh: { ...row.ssh } };
        } };
    });
    return roster;
}

const runBridge = row => setup.setupXrayNode(row, { exitOnly: true, restartService: false });

test('direct Xray setup refuses an unapproved first connection without opening a socket', async t => {
    const remote = await peer(t);
    const row = card(remote);
    cards(t, row);
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_APPROVAL_REQUIRED' });
    assert.equal(remote.sessions, 0);
});

test('Classic first pinning refuses explicit approval without an original writer', async t => {
    const { withSetupIdentity, readSetupIdentity, parseSetupApproval } = require('../nodeSetupIdentity');
    const remote = await peer(t);
    const row = card(remote);
    cards(t, row);
    const { cardTag } = await readSetupIdentity(id);
    const approval = parseSetupApproval({ identity: { trustOnFirstUse: true } }, cardTag, true);
    await assert.rejects(withSetupIdentity(row, () => runBridge(row), approval), { code: 'SETUP_IDENTITY_LOCK_REQUIRED' });
    assert.equal(remote.sessions, 0);
});

test('Classic first Setup pins under the topology generation before installer commands', async t => {
    const { withSetupIdentity, readSetupIdentity, parseSetupApproval } = require('../nodeSetupIdentity');
    const locks = classicWriterFixture(t);
    let row;
    let writes = 0;
    const remote = await peer(t, { beforeCommand() {
        assert.equal(locks.size, 1);
        assert.equal(row.sshHostKeySha256, remote.pin);
        assert.equal(writes, 1);
    } });
    row = card(remote);
    cards(t, row, { async writePin(filter, update, options) {
        assert.equal(locks.get(id)?.owner, 'classic-portal-bridge');
        assert.ok(filter.$expr.$and.length);
        assert.equal(options.writeConcern.w, 'majority');
        assert.deepEqual(remote.commands, [machineCommand]);
        assert.equal(row.machineId, undefined);
        writes++;
        Object.assign(row, update.$set);
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    } });
    const { cardTag } = await readSetupIdentity(id);
    const approval = parseSetupApproval({ identity: { trustOnFirstUse: true } }, cardTag, true);
    assert.equal((await withSetupIdentity(row, () => runBridge(row), approval)).success, true);
    assert.equal(row.machineId, machineId);
    assert.equal(row.setupIdentityTrustSource, 'tofu');
    assert.equal(remote.sessions, 1);
    assert.equal(locks.size, 0);
});

test('Classic Setup repeats its link check after acquiring the shared generation', async t => {
    const locks = classicWriterFixture(t);
    const remote = await peer(t);
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    let census = 0;
    cards(t, row, { async link() {
        if (++census === 1) { assert.equal(locks.size, 0); return null; }
        assert.equal(locks.size, 1);
        return { _id: new Node.base.Types.ObjectId() };
    } });
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_CLASSIC_LINKED' });
    assert.equal(census, 2);
    assert.equal(remote.sessions, 0);
    assert.equal(locks.size, 0);
});

test('a different host key is refused before authentication', async t => {
    classicWriterFixture(t);
    const remote = await peer(t);
    const row = card(remote, { machineId, sshHostKeySha256: 'a'.repeat(64) });
    cards(t, row);
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_KEY_MISMATCH' });
    assert.equal(remote.sessions, 1);
    assert.deepEqual(remote.auth, []);
    assert.deepEqual(remote.commands, []);
});

test('machine drift is refused after the sole read and before setup commands', async t => {
    classicWriterFixture(t);
    const remote = await peer(t, { machine: 'cd'.repeat(16) });
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row);
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_MACHINE_MISMATCH' });
    assert.ok(remote.auth.includes('password'));
    assert.deepEqual(remote.commands, [machineCommand]);
});

test('the verified, nondefault SSH connection survives same-key rekey and stages the bridge', async t => {
    classicWriterFixture(t);
    const remote = await peer(t, { rekey: true });
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row);
    assert.equal((await runBridge(row)).success, true);
    assert.equal(remote.sessions, 1);
    assert.equal(remote.commands[0], machineCommand);
    assert.ok(remote.commands[1].includes('xray'), 'remote work occurs after machine read');
    assert.equal(remote.handshakes, 2);
});

for (const read of [0, 1, 2]) {
    test(`pinned Auto Setup without If-Match tolerates a timestamp advance at read ${read}`, async t => {
        const locks = classicWriterFixture(t);
        const { withSetupIdentity, connectSetupSSH, parseSetupApproval } = require('../nodeSetupIdentity');
        const remote = await peer(t);
        const row = card(remote, { machineId, sshHostKeySha256: remote.pin, setupIdentityTrustSource: 'tofu' });
        const original = Node.hydrate(row);
        let phase = 0;
        cards(t, row, { beforeCardRead() {
            if (phase++ === read) row.updatedAt = new Date(2000);
        } });
        const result = await withSetupIdentity(original, async () => setup.execSSH(await connectSetupSSH(original), 'fixture-verified'),
            parseSetupApproval(undefined, undefined, false));
        assert.equal(result.success, true);
        assert.deepEqual(remote.commands, [machineCommand, 'fixture-verified']);
        assert.equal(row.updatedAt.getTime(), 2000);
        assert.equal(locks.size, 0);
    });

    test(`pinned Auto Setup refuses connection changes with a timestamp advance at read ${read}`, async t => {
        const { withSetupIdentity, connectSetupSSH } = require('../nodeSetupIdentity');
        const changes = {
            ip: '127.0.0.2', type: 'hysteria', active: false, cascadeRole: 'standalone', role: 'bridge', useCustomConfig: true,
            'ssh.port': 222, 'ssh.username': 'other-fixture', 'ssh.privateKey': 'different-fixture-key',
            'ssh.password': 'different-fixture-password', machineId: 'cd'.repeat(16), sshHostKeySha256: '0'.repeat(64),
            'ssh.machineId': 'cd'.repeat(16), 'ssh.hostKeySha256': '0'.repeat(64), setupIdentityTrustSource: 'rotated',
        };
        for (const [field, value] of Object.entries(changes)) await t.test(field, async t => {
            const locks = classicWriterFixture(t);
            const remote = await peer(t);
            const row = card(remote, { machineId, sshHostKeySha256: remote.pin, setupIdentityTrustSource: 'tofu' });
            const original = Node.hydrate(row);
            let phase = 0;
            cards(t, row, { beforeCardRead() {
                if (phase++ !== read) return;
                row.updatedAt = new Date(2000);
                if (field.startsWith('ssh.')) row.ssh[field.slice(4)] = value;
                else row[field] = value;
            } });
            await assert.rejects(withSetupIdentity(original, () => connectSetupSSH(original)), { code: 'SETUP_IDENTITY_STALE' });
            assert.equal(remote.sessions, read < 2 ? 0 : 1);
            assert.deepEqual(remote.commands, read < 2 ? [] : [machineCommand]);
            assert.equal(locks.size, 0);
        });
    });

    for (const firstPin of [true, false]) {
        test(`${firstPin ? 'first pinning' : 'pinned Setup with If-Match'} stays strict at read ${read}`, async t => {
            const { withSetupIdentity, connectSetupSSH, readSetupIdentity, parseSetupApproval } = require('../nodeSetupIdentity');
            const locks = classicWriterFixture(t);
            const remote = await peer(t);
            const row = card(remote, firstPin ? {} : { machineId, sshHostKeySha256: remote.pin });
            const original = Node.hydrate(row);
            let phase = -1; // Read the tag before starting the three Setup reads.
            let casCalls = 0;
            let timestampPredicate;
            cards(t, row, { beforeCardRead() {
                if (phase++ === read) row.updatedAt = new Date(2000);
            }, async writePin(filter) {
                casCalls++;
                // Enrollment uses the CAS, not a third pre-write read.
                row.updatedAt = new Date(2000);
                timestampPredicate = filter.$expr.$and.find(term => term.$eq?.[0] === '$updatedAt');
                const matchedCount = timestampPredicate?.$eq[1]?.$literal?.getTime() === 1000 ? 0 : 1;
                return { acknowledged: true, matchedCount, modifiedCount: matchedCount };
            } });
            const { cardTag } = await readSetupIdentity(id);
            const request = parseSetupApproval(firstPin ? { identity: { trustOnFirstUse: true } } : undefined, cardTag, firstPin);
            await assert.rejects(withSetupIdentity(original, () => connectSetupSSH(original), request), { code: 'SETUP_IDENTITY_STALE' });
            assert.equal(casCalls, firstPin && read === 2 ? 1 : 0);
            if (casCalls) assert.deepEqual(timestampPredicate, { $eq: ['$updatedAt', { $literal: original.updatedAt }] });
            assert.equal(remote.sessions, read < 2 ? 0 : 1);
            assert.deepEqual(remote.commands, read < 2 ? [] : [machineCommand]);
            assert.equal(locks.size, 0);
        });
    }
}

test('Setup stops before the next checked exec after the pinned card changes', async t => {
    classicWriterFixture(t);
    let row;
    const remote = await peer(t, { beforeCommand() { row.ssh.password += '-changed'; } });
    row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row);
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_STALE' });
    assert.equal(remote.sessions, 1);
    assert.equal(remote.commands.length, 2, 'only machine read and the first Setup command reach SSH');
});

test('Setup checks the card after delayed CHANNEL_OPEN and before sending EXEC', async t => {
    classicWriterFixture(t);
    let row;
    const remote = await peer(t, { beforeOpen(channel) {
        if (channel === 2) row.ssh.password += '-changed';
    } });
    row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row);
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_STALE' });
    assert.equal(remote.commands.length, 1, 'no Setup EXEC after the delayed open');
    assert.equal(remote.commands[0], machineCommand);
});

test('Setup sends no Xray config stdin when the card changes during exec open', async t => {
    classicWriterFixture(t);
    let row;
    let changed = false;
    const remote = await peer(t, { beforeCommand(command) {
        if (command.includes('.config.setup.')) {
            changed = true;
            row.ssh.password += '-changed';
        }
    } });
    row = card(remote, { machineId, sshHostKeySha256: remote.pin, cascadeRole: 'standalone', xray: { security: 'none' } });
    t.mock.method(require('../syncService'), '_getUsersForNode', async () => []);
    require('../sshPoolService').cleanupTimer.unref();
    cards(t, row);
    await assert.rejects(setup.setupXrayNode(row, { restartService: false }), { code: 'SETUP_IDENTITY_STALE' });
    assert.equal(changed, true);
    assert.equal(remote.sessions, 1);
    assert.match(remote.commands.at(-1), /\.config\.setup\./);
    assert.deepEqual(remote.input, []);
});

for (const loss of [null, 'window resume', 'EOF']) {
    test(`Setup stdin ${loss ? `refuses after card drift before ${loss}` : 'resumes at granted credit and sends EOF'}`,
        { timeout: 5000 }, async t => {
            classicWriterFixture(t);
            const { withSetupIdentity, connectSetupSSH } = require('../nodeSetupIdentity');
            const stdin = Buffer.alloc(loss === 'EOF' ? 8 : 16, 65);
            let firstData;
            const received = new Promise(resolve => { firstData = resolve; });
            let row, afterExec = false, checks = 0;
            const remote = await peer(t, { stdinWindow: 8,
                beforeCommand() { afterExec = true; },
                onInput(_data, grant) {
                    firstData();
                    if (loss === 'window resume') row.ssh.password += '-changed';
                    if (loss !== 'EOF') grant(8);
                },
            });
            row = card(remote, { machineId, sshHostKeySha256: remote.pin });
            cards(t, row, { async beforeCardRead() {
                if (loss === 'EOF' && afterExec && ++checks === 2) {
                    await received;
                    row.ssh.password += '-changed';
                }
            } });
            const run = withSetupIdentity(row, async () => setup.execSSH(await connectSetupSSH(row), 'fixture-stdin', {
                stdin, timeoutMs: 3000,
            }));
            if (loss) await assert.rejects(run, { code: 'SETUP_IDENTITY_STALE' });
            else assert.equal((await run).success, true);
            assert.deepEqual(remote.input, loss ? [8] : [8, 8]);
            assert.deepEqual(remote.eof, loss ? [] : [true]);
        });
}

test('borrowed Rebuild Setup stops when the original writer is replaced between commands', async t => {
    const { makeLocks, withNode } = require('../rebuildLocks');
    const { withSetupIdentity } = require('../nodeSetupIdentity');
    const oldMode = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (oldMode === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = oldMode; });
    let lock;
    const lockStore = {
        async insertOne(row) { lock = { ...row }; return { acknowledged: true }; },
        async findOne(filter, options) {
            if (options) assert.equal(options.readConcern?.level, 'majority');
            return filter.token === lock?.token ? { ...lock } : null;
        },
        async deleteMany(filter) {
            if (filter.token !== lock?.token) return { acknowledged: true, deletedCount: 0 };
            lock = undefined;
            return { acknowledged: true, deletedCount: 1 };
        },
    };
    const remote = await peer(t, { beforeCommand() { lock = { ...lock, token: 'foreign' }; } });
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row, { lockStore });
    const locks = makeLocks(lockStore);
    await assert.rejects(locks.run(() => withNode(row._id, () => withSetupIdentity(row, () => runBridge(row))),
        { allowStaleUnlock: false }), { code: 'SETUP_IDENTITY_FENCE_LOST' });
    assert.equal(lock.token, 'foreign');
    assert.equal(remote.sessions, 1);
    assert.equal(remote.commands.length, 2);
});

test('protected Rebuild Setup refuses a borrowed admission even with retain before SSH', async t => {
    const old = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (old === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = old; });
    const guard = require('../rebuildRelayRoleGuard');
    t.mock.method(guard, 'borrowPinnedSetupWriter', () => ({ verify: async () => true, assertHeld() {}, retain() {} }));
    const remote = await peer(t);
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row);
    t.mock.method(require('../protectedMainMode'), 'isProtectedMain', value => String(value?._id ?? value) === id);
    const result = await setup.setupXrayNode(row, { exitOnly: true,
        beforeInstall() { assert.fail('protected preflight did not reject the borrowed writer'); } });
    assert.equal(result.success, false);
    assert.match(result.error, /действующий допуск Rebuild для этой ноды/);
    assert.equal(remote.sessions, 0);
    assert.deepEqual(remote.commands, []);
});

test('unknown protected MAIN outcome retains the exact Rebuild Setup admission', async t => {
    const old = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (old === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = old; });
    const guard = require('../rebuildRelayRoleGuard');
    const { withSetupIdentity, protectedSetupAdmission } = require('../nodeSetupIdentity');
    const { applyMain } = require('../xraySetupRuntime');
    const remote = await peer(t);
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    cards(t, row);
    let retained = 0;
    const original = { verify: async () => true, assertHeld() {}, retain() { assert.equal(this, original); retained++; } };
    t.mock.method(guard, 'nodeSetupIdentityFence', node => node === row ? original : assert.fail('wrong node'));
    await withSetupIdentity(row, async () => {
        const admission = protectedSetupAdmission(row);
        assert.equal(admission.refusal, null);
        await assert.rejects(applyMain(async () => { throw new Error('fixture: SSH vanished after dispatch'); },
            401, '{}', '0'.repeat(64), true, { inbound_tag: 'managed', inbounds: [{ tag: 'managed', flow: '' }] },
            admission.retain), /Не получен итог защищённой записи/);
    });
    assert.equal(retained, 1);
});

test('Classic Setup refuses a linked alias without connecting to a verified peer', async t => {
    const remote = await peer(t);
    const row = card(remote, { machineId, sshHostKeySha256: remote.pin });
    const alias = new Node.base.Types.ObjectId('b'.repeat(24));
    const roster = cards(t, row, { aliases(key, filter) {
        assert.equal(key, '_id');
        assert.equal(filter.type, undefined, 'a bridge alias can use another card type');
        assert.ok(filter.$or.some(term => term.ip === row.ip));
        assert.ok(filter.$or.some(term => term.machineId?.test(machineId)));
        return classicQuery([alias]);
    }, async link(filter) {
        assert.equal(filter.active, undefined, 'inactive rows are not proof of cleanup');
        assert.ok(filter.$or.some(branch => branch.bridgeNode?.$in.some(id => id instanceof Node.base.Types.ObjectId && id.equals(alias))));
        return { _id: alias };
    } });
    await assert.rejects(runBridge(row), { code: 'SETUP_IDENTITY_CLASSIC_LINKED' });
    assert.equal(roster.mock.callCount(), 1);
    assert.equal(remote.sessions, 0);
});

test('Rebuild refuses an ordinary cascade on a saved card before Setup opens SSH', async t => {
    const { makeLocks, withNode } = require('../rebuildLocks');
    const previous = process.env.C3_REBUILD_ENABLED;
    process.env.C3_REBUILD_ENABLED = 'true';
    t.after(() => { if (previous === undefined) delete process.env.C3_REBUILD_ENABLED; else process.env.C3_REBUILD_ENABLED = previous; });
    let lock;
    const lockStore = {
        async insertOne(row) { lock = row; return { acknowledged: true }; },
        async findOne({ token }) { return lock?.token === token ? lock : null; },
        async deleteMany({ token }) { assert.equal(token, lock.token); lock = null; return { acknowledged: true, deletedCount: 1 }; },
    };
    const remote = await peer(t);
    const row = card(remote, { cascadeRole: 'portal', machineId, sshHostKeySha256: remote.pin });
    cards(t, row, { lockStore, link: async () => ({ _id: new Node.base.Types.ObjectId() }) });
    await assert.rejects(makeLocks(lockStore).run(() => withNode(row._id, () => runBridge(row))), {
        code: 'SETUP_IDENTITY_LINKED',
    });
    assert.equal(remote.sessions, 0);
    assert.equal(lock, null);
});

test('ordinary maintenance keeps blank-card compatibility but respects pinned host and machine', async t => {
    const remote = await peer(t);
    const row = card(remote);
    cards(t, row);
    const legacy = await setup.connectSSH(row);
    legacy.end();
    await once(legacy, 'close');
    assert.deepEqual(remote.commands, []);
    Object.assign(row, { machineId, sshHostKeySha256: 'a'.repeat(64) });
    await assert.rejects(setup.connectSSH(row), { code: 'SETUP_IDENTITY_KEY_MISMATCH' });
    assert.equal(remote.sessions, 2);
    assert.equal(remote.auth.filter(method => method === 'password').length, 1);
    assert.deepEqual(remote.commands, []);
    row.sshHostKeySha256 = remote.pin;
    const pinned = await setup.connectSSH(row);
    pinned.end();
    await once(pinned, 'close');
    assert.deepEqual(remote.commands, [machineCommand]);
});

for (const loss of [null, 'OPEN', 'WRITE']) {
    test(loss ? `agent Setup refuses further SFTP effects after drift during ${loss}`
        : 'agent Setup uses one attested SSH session for Xray, exec and real SFTP', async t => {
        classicWriterFixture(t);
        let row;
        const remote = await peer(t, { beforeSftp(kind) {
            if (kind === loss) row.ssh.password += '-changed';
        } });
        row = card(remote, { cascadeRole: 'standalone', machineId, sshHostKeySha256: remote.pin,
            xray: { security: 'none', agentToken: 'x'.repeat(70 * 1024), agentTls: false } });
        const sync = require('../syncService');
        t.mock.method(sync, '_getUsersForNode', async () => []);
        require('../sshPoolService').cleanupTimer.unref();
        cards(t, row);
        t.mock.method(Node, 'updateOne', async () => ({ acknowledged: true }));
        t.mock.method(require('../offlineAgentKit'), 'loadSelectedKit', async () => undefined);
        const run = () => setup.setupXrayNodeWithAgent(row, { restartService: false });
        if (loss) {
            await assert.rejects(run(), { code: 'SETUP_IDENTITY_STALE' });
            assert.deepEqual(remote.files, loss === 'OPEN' ? ['LSTAT', 'OPEN'] : ['LSTAT', 'OPEN', 'FSETSTAT', 'WRITE']);
            assert.ok(!remote.commands.some(command => command.includes('systemctl restart cc-agent')));
            assert.equal(Node.updateOne.mock.callCount(), 0);
        } else {
            assert.equal((await run()).success, true);
            assert.deepEqual(remote.files, ['LSTAT', 'OPEN', 'FSETSTAT', 'WRITE', 'WRITE', 'WRITE', 'CLOSE', 'SETSTAT',
                'LSTAT', 'OPEN', 'FSETSTAT', 'WRITE', 'CLOSE', 'SETSTAT']);
            assert.ok(remote.writes.slice(0, 3).reduce((a, b) => a + b) > 70 * 1024);
        }
        assert.equal(remote.sessions, 1);
        assert.equal(remote.auth.filter(method => method === 'password').length, 1);
        assert.equal(remote.commands[0], machineCommand);
        assert.equal(remote.commands.filter(command => command === machineCommand).length, 1);
    });
}

const parentNetns = process.env.C3_SETUP_IDENTITY_PARENT_NETNS;
test('mounted panel enrolls under the original lock, with real Mongo majority and same SSH session', {
    skip: !parentNetns && 'requires isolated loopback namespace and local C3_MONGOD', timeout: 60_000,
}, async t => {
    const { readlinkSync, readFileSync } = require('node:fs');
    const { networkInterfaces } = require('node:os');
    const { join } = require('node:path');
    assert.notEqual(readlinkSync('/proc/self/ns/net'), parentNetns);
    assert.deepEqual(Object.keys(networkInterfaces()), ['lo']);
    const mongo = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    process.env.C3_REBUILD_ENABLED = 'true';
    let closeHttp;
    try {
        await mongo.start();
        const settings = require('../../models/settingsModel');
        t.mock.method(settings, 'get', async () => ({ deployment: { completed: true } }));
        const cache = require('../../services/cacheService');
        for (const method of ['invalidateNodes', 'invalidateAllSubscriptions', 'invalidateDashboardCounts']) {
            t.mock.method(cache, method, async () => {});
        }
        const express = require('express');
        const session = require('express-session');
        const { sign } = require('cookie-signature');
        const { issuePanelCsrfToken } = require('../../routes/panel/csrf');
        const Admin = require('../../models/adminModel');
        const operator = await new Admin({ username: 'fixture', authVersion: 1, passwordHash: 'unused-fixture-hash' }).save({ w: 'majority' });
        const secret = 'local-synthetic-session';
        const sessions = new session.MemoryStore();
        function browserSession(sid, authVersion) {
            const state = { authenticated: true, adminId: String(operator._id), adminUsername: operator.username,
                authVersion, cookie: { path: '/' } };
            const csrf = issuePanelCsrfToken({ session: state });
            sessions.set(sid, state);
            return { csrf, cookie: `connect.sid=${encodeURIComponent(`s:${sign(sid, secret)}`)}` };
        }
        const { cookie, csrf } = browserSession('fixture', operator.authVersion);
        const stale = browserSession('fixture-stale', 0);
        const app = express();
        app.use(express.json());
        app.use(session({ store: sessions, secret, resave: false, saveUninitialized: false }));
        app.use(require('../../middleware/i18n').i18nMiddleware);
        const entry = readFileSync(join(__dirname, '../../../index.js'), 'utf8');
        const start = entry.indexOf('app.use((req, res, next) => {', entry.indexOf('// Sanitize error details from 500 responses'));
        const end = entry.indexOf("app.set('view engine'", start);
        new Function('app', 'require', entry.slice(start, end))(app,
            require('node:module').createRequire(join(__dirname, '../../../index.js')));
        app.use('/panel', require('../../routes/panel').createPanelRouter());
        app.use('/api/nodes', require('../../middleware/auth'), require('../../routes/nodes'));
        app.use('/api/mcp', require('../../middleware/auth'), require('../../routes/mcp'));
        const server = app.listen(0, '127.0.0.1');
        await once(server, 'listening');
        closeHttp = () => new Promise(resolve => server.close(resolve));
        const url = `http://127.0.0.1:${server.address().port}/panel/nodes/${id}/setup`;
        const call = async ({ read = false, body, tag, token = csrf, useSession = true, sessionCookie = cookie } = {}) => {
            const res = await fetch(read ? `${url}-identity` : url, {
                method: read ? 'GET' : 'POST', redirect: 'manual',
                headers: { ...(useSession && { cookie: sessionCookie }), ...(token && { 'x-csrf-token': token }),
                    ...(body !== undefined && { 'content-type': 'application/json' }), ...(tag && { 'if-match': tag }) },
                body: body === undefined ? undefined : JSON.stringify(body),
            });
            const text = await res.text();
            assert.equal(text.includes(password) || text.includes(machineId) || text.includes('BEGIN EC PRIVATE KEY'), false);
            return { status: res.status, cache: res.headers.get('Cache-Control'),
                json: res.headers.get('Content-Type')?.includes('application/json') ? JSON.parse(text) : null };
        };
        const locks = mongo.connection.collection('c3_rebuild_locks');
        const raw = mongo.connection.collection(Node.collection.name);
        const cas = [];
        mongo.connection.getClient().on('commandStarted', ({ commandName, command }) => {
            if (commandName !== 'update' || command.update !== raw.name) return;
            for (const update of command.updates) if (update.u.$set?.setupIdentityTrustSource) {
                cas.push({ fields: update.q.$expr?.$and.map(term => term.$eq[0].$type ?? term.$eq[0]),
                    majority: command.writeConcern?.w, multi: update.multi });
            }
        });
        let originalLock;
        let machineBoundary = async () => { originalLock = await locks.findOne({ _id: 'apply' }); };
        let observedWrite;
        const remote = await peer(t, { beforeRead: () => machineBoundary(), beforeCommand: async (_command, session) => {
            observedWrite ??= [await raw.findOne({ _id: new Node.base.Types.ObjectId(id) }, { readConcern: { level: 'majority' } }),
                await locks.findOne({ _id: 'apply' }), session];
        } });
        const row = card(remote);
        await Node.create(row);
        const pin = `SHA256:${Buffer.from(remote.pin, 'hex').toString('base64').slice(0, -1)}`;
        const approval = { identity: { trustOnFirstUse: true } };
        const get = () => call({ read: true });
        const callAlternate = async (path, body, headers = {}) => {
            const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: 'POST',
                headers: { cookie, 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
            const text = await res.text();
            assert.equal(text.includes(password) || text.includes(machineId), false);
            return { status: res.status, text };
        };
        const expectCode = (reply, status, code) => {
            assert.equal(reply.status, status, JSON.stringify(reply.json));
            assert.equal(reply.json?.code, code);
        };
        // Ordinary creation cannot seed identity and does not open SSH.
        const created = await callAlternate('/api/nodes', { name: 'Another card', type: 'hysteria', ip: '127.0.0.1',
            ssh: { port: remote.port, username: 'fixture', password },
            machineId, sshHostKeySha256: remote.pin, setupIdentityTrustSource: 'tofu' });
        assert.equal(created.status, 201);
        const createdRow = await raw.findOne({ _id: new Node.base.Types.ObjectId(JSON.parse(created.text)._id) });
        for (const field of ['machineId', 'sshHostKeySha256', 'setupIdentityTrustSource']) assert.equal(createdRow[field], undefined);
        assert.equal(remote.sessions, 0);
        const initial = await get();
        assert.equal(initial.status, 200);
        assert.equal(initial.cache, 'no-store');
        assert.deepEqual(initial.json, { status: 'unbound', endpoint: { host: '127.0.0.1', port: remote.port, username: 'fixture' },
            cardTag: initial.json.cardTag });
        assert.match(initial.json.cardTag, /^"[a-f0-9]{64}"$/);
        assert.notEqual((await call({ read: true, useSession: false })).status, 200);
        expectCode(await call({ body: approval, tag: initial.json.cardTag, token: null }), 403, 'CSRF_TOKEN_INVALID');
        const revoked = await call({ body: approval, tag: initial.json.cardTag, token: stale.csrf, sessionCookie: stale.cookie });
        assert.equal(revoked.status, 401);
        assert.deepEqual(revoked.json, { success: false, error: 'PANEL_SESSION_REQUIRED' });
        const admissionReads = mongo.commands.filter(c => c.name === 'find' && c.collection === Admin.collection.name);
        assert.ok(admissionReads.length > 0);
        assert.ok(admissionReads.every(c => c.readConcern?.level === 'majority' && (!c.readPreference || c.readPreference.mode === 'primary')));
        assert.equal(await locks.findOne({ _id: 'apply' }), null);
        assert.equal(remote.sessions, 0);
        expectCode(await call(), 409, 'SETUP_IDENTITY_APPROVAL_REQUIRED');
        expectCode(await call({ body: approval }), 412, 'SETUP_IDENTITY_STALE');
        expectCode(await call({ body: { identity: { trustOnFirstUse: true, machineId } }, tag: initial.json.cardTag }), 400, 'SETUP_IDENTITY_INVALID');
        assert.equal(remote.sessions, 0);
        process.env.C3_REBUILD_ENABLED = 'false';
        try { expectCode(await call({ body: approval, tag: initial.json.cardTag }), 409, 'SETUP_IDENTITY_LOCK_REQUIRED'); }
        finally { process.env.C3_REBUILD_ENABLED = 'true'; }
        assert.equal(remote.sessions, 0);
        assert.equal(await locks.findOne({ _id: 'apply' }), null);
        // These ingress surfaces cannot turn identity input into permission.
        const restSetupPath = `/api/nodes/${id}/setup`;
        const restWithoutCsrf = await callAlternate(restSetupPath, approval);
        assert.equal(restWithoutCsrf.status, 403);
        assert.equal(JSON.parse(restWithoutCsrf.text).code, 'CSRF_TOKEN_INVALID');
        const api = await callAlternate(restSetupPath, approval, { 'x-csrf-token': csrf });
        assert.equal(api.status, 409);
        assert.equal(JSON.parse(api.text).code, 'SETUP_IDENTITY_APPROVAL_REQUIRED');
        const mcp = await callAlternate('/api/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/call',
            params: { name: 'manage_node', arguments: { action: 'setup', id, setupOptions: approval } } });
        assert.match(mcp.text, /SETUP_IDENTITY_APPROVAL_REQUIRED/);
        assert.equal(remote.sessions, 0);
        await raw.updateOne({ _id: row._id }, { $set: { updatedAt: new Date(2000) } });
        expectCode(await call({ body: approval, tag: initial.json.cardTag }), 412, 'SETUP_IDENTITY_STALE');
        assert.equal(remote.sessions, 0);
        let tag = (await get()).json.cardTag;
        expectCode(await call({ body: { identity: { fingerprint: `SHA256:${'A'.repeat(43)}` } }, tag }), 409, 'SETUP_IDENTITY_KEY_MISMATCH');
        assert.deepEqual(remote.auth, []);
        assert.deepEqual(remote.commands, []);
        assert.equal(await locks.findOne({ _id: 'apply' }), null);
        assert.equal((await get()).json.status, 'unbound');

        machineBoundary = async () => {
            originalLock = await locks.findOne({ _id: 'apply' });
            await raw.updateOne({ _id: row._id }, { $set: { updatedAt: new Date(3000) } });
        };
        expectCode(await call({ body: approval, tag }), 412, 'SETUP_IDENTITY_STALE');
        assert.deepEqual(remote.commands, [machineCommand]);
        assert.equal((await get()).json.status, 'unbound');
        assert.equal(await locks.findOne({ _id: 'apply' }), null);

        machineBoundary = async () => { originalLock = await locks.findOne({ _id: 'apply' }); };
        tag = (await get()).json.cardTag;
        const response = await call({ body: approval, tag });
        assert.equal(response.status, 200, JSON.stringify(response.json));
        assert.deepEqual(response.json.identity, { status: 'pinned', pinnedFingerprint: pin, trustSource: 'tofu' });
        const [committed, held, writeSession] = observedWrite;
        const relevantReadbacks = mongo.commands.filter(c => c.name === 'find' && c.collection === Node.collection.name &&
            c.projection?.setupIdentityTrustSource === 1);
        assert.ok(relevantReadbacks.length >= 2);
        assert.ok(relevantReadbacks.every(c => c.readConcern?.level === 'majority'));
        assert.ok(relevantReadbacks.every(c => !c.readPreference || c.readPreference.mode === 'primary'));
        assert.equal(writeSession, 3);
        assert.equal(originalLock.allowStaleUnlock, false);
        assert.equal(originalLock.token, held.token);
        assert.equal(committed.machineId, machineId);
        assert.equal(committed.sshHostKeySha256, remote.pin);
        assert.equal(remote.sessions, 3);
        assert.equal(remote.commands[1], machineCommand);
        assert.ok(remote.commands[2].includes('xray'));
        const reread = await get();
        assert.equal(reread.json.cardTag === tag, false);
        assert.deepEqual(reread.json, { ...initial.json, ...response.json.identity, cardTag: reread.json.cardTag });
        expectCode(await call({ tag }), 412, 'SETUP_IDENTITY_STALE');
        expectCode(await call({ body: approval, tag: reread.json.cardTag }), 412, 'SETUP_IDENTITY_STALE');
        assert.equal(remote.sessions, 3);
        assert.equal((await call()).status, 200);
        assert.equal(remote.sessions, 4);
        await raw.updateOne({ _id: row._id }, { $unset: { sshHostKeySha256: '', setupIdentityTrustSource: '' } });
        const incomplete = await get();
        assert.equal(incomplete.json.status, 'review');
        expectCode(await call({ body: approval, tag: incomplete.json.cardTag }), 409, 'SETUP_IDENTITY_REVIEW');
        assert.equal(remote.sessions, 4);
        const proof = mongo.commands.filter(c => c.collection === Node.collection.name && c.name === 'update' && c.updateFields?.[0].includes('sshHostKeySha256'));
        assert.equal(proof.length, 2, 'one stale CAS and one successful CAS');
        assert.equal(cas.length, 2);
        for (const write of cas) {
            assert.equal(write.majority, 'majority');
            assert.equal(write.multi, true);
            for (const field of ['$updatedAt', '$ssh.password', '$ssh.port', '$ssh.username', '$machineId', '$sshHostKeySha256', '$cascadeRole']) {
                assert.ok(write.fields.includes(field), field);
            }
        }

        // Independent fingerprint: normal successful write and public provenance.
        await raw.updateOne({ _id: row._id }, { $unset: { machineId: '' } });
        tag = (await get()).json.cardTag;
        const fixed = await call({ body: { identity: { fingerprint: pin } }, tag });
        assert.equal(fixed.status, 200);
        assert.deepEqual(fixed.json.identity, { status: 'pinned', pinnedFingerprint: pin, trustSource: 'fingerprint' });
        assert.equal((await get()).json.trustSource, 'fingerprint');
        assert.equal(remote.sessions, 5);

        // Simulate a lost acknowledgement
        // only after the real CAS returns. Never dispatch, rerun CAS, or release.
        await raw.updateOne({ _id: row._id }, { $unset: { machineId: '', sshHostKeySha256: '', setupIdentityTrustSource: '' } });
        tag = (await get()).json.cardTag;
        const writesBefore = remote.commands.filter(command => command !== machineCommand).length;
        const updateMany = raw.updateMany.bind(raw);
        let lost = 0;
        t.mock.method(raw, 'updateMany', async (...args) => {
            const ack = await updateMany(...args);
            if (args[1]?.$set?.setupIdentityTrustSource) {
                assert.equal(ack.modifiedCount, 1);
                lost++;
                throw new Error('synthetic lost acknowledgment');
            }
            return ack;
        });
        const uncertain = await call({ body: { identity: { fingerprint: pin } }, tag });
        expectCode(uncertain, 503, 'SETUP_IDENTITY_OUTCOME_UNKNOWN');
        assert.equal(uncertain.json.identity, undefined);
        assert.equal(lost, 1);
        assert.equal(remote.sessions, 6);
        assert.equal(remote.commands.filter(command => command !== machineCommand).length, writesBefore);
        assert.equal((await locks.findOne({ _id: 'apply' })).token, originalLock.token);
        assert.equal((await get()).json.trustSource, 'fingerprint');
        assert.equal((await raw.findOne({ _id: row._id })).sshHostKeySha256, remote.pin);
    } finally {
        await closeHttp?.();
        require('../sshPoolService').closeAll();
        await mongo.stop();
        delete process.env.C3_REBUILD_ENABLED;
    }
});
