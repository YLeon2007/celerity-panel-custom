'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { EventEmitter } = require('node:events');
const { IncomingMessage, ServerResponse } = require('node:http');
const { Socket } = require('node:net');
const { createHash, randomUUID } = require('node:crypto');
const ssh2 = require('ssh2');

// Stub the SSH wire, not NodeSSH or rebuildTransport. Real pin-verifier,
// direct/pool selection, exec/stdin and profile-write code stay in the join.
let openWire;
const originalClient = ssh2.Client;
ssh2.Client = class extends EventEmitter {
    connect(config) { this._sock = { writable: true, destroy: () => this.end() }; this.wire = openWire(this, config); }
    exec(command, cb) { this.wire.exec(command, cb); }
    end() { this._sock.writable = false; this.wire?.close(); }
};
const { createRebuildService } = require('../rebuildService');
const { makeLocks } = require('../rebuildLocks');
const pool = require('../sshPoolService');
const poolConnection = pool.getConnection;
const { MAIN, BRIDGE } = require('../classicAppliedConfig');
const { PIN_FIELD } = require('../rebuildExtraInboundExitStore');
const { READ_CHAIN, VERIFY_CHAIN } = require('../rebuildTunnelTls');
const { rebuildApplyMachineGuard } = require('./helpers/rebuildApplyMachineGuard');
const { unframeDirectStdin } = require('./helpers/unframeDirectStdin');
const NodeSSH = require('../nodeSSH'); // lazy in rebuildTransport; capture the simulated wire here
ssh2.Client = originalClient;

test.before(() => test.mock.method(require('node:net').Socket.prototype, 'connect', () => assert.fail('fixture must not open sockets')));
test.after(() => pool.closeAll());
const objectId = n => n.toString(16).padStart(24, '0');
const machine = n => n.toString(16).padStart(32, '0');
const wireKey = n => Buffer.from(`synthetic-public-key-blob-${n}`);
const digest = key => createHash('sha256').update(key).digest('hex');
const blank = () => ({ inbounds: [], outbounds: [], routing: { rules: [] } });
const query = fn => ({ select() { return this; }, sort() { return this; }, read() { return this; },
    maxTimeMS(ms) { assert.equal(ms, 5000); return this; },
    readConcern() { return this; }, session() { return this; }, async lean() { return structuredClone(fn()); } });
const accountNetworkOk = backupId => [0, `${JSON.stringify({ ok: true, backupId, proof: 'a'.repeat(64) })}\n`, ''];
const profileRead = path => `if test -f ${path}; then cat ${path}; elif test ! -e ${path}; then printf 'C3_CLASSIC_PROFILE_ABSENT'; else exit 1; fi`;

function fixture(t, { injected = false, relayCount = 2, ordinaryRelay = false, merged = false, accountPreview = false } = {}) {
    const nodes = ['bridge', 'relay', 'relay'].slice(0, 1 + relayCount).map((role, i) => ({
        _id: objectId(i + 1), ip: `node${i}.fixture.invalid`, active: true, type: 'xray', cascadeRole: role,
        sshHostKeySha256: 'f'.repeat(64), ssh: { port: 2222 + i, username: 'root', password: 'fixture-auth',
            hostVerifier: 'not transport authority' },
    }));
    const links = nodes.slice(1).map((n, i) => ({ _id: objectId(10 + i), active: true, portalNode: n._id,
        bridgeNode: nodes[i]._id, tunnelSecurity: 'none', mode: 'reverse', tunnelPort: 40000 + i }));
    // A standalone non-L2TP case still drives the entire writer.
    const request = links.length ? { linkId: links[0]._id } : { nodeId: nodes[0]._id };
    const states = nodes.slice(1).map(n => ({ _id: n._id, node: n._id, status: 'installed', desiredState: 'installed',
        tproxyPort: 31111, secretRevision: 2, routingMode: 'follow-relay' }));
    const bindings = nodes.slice(1).map((n, i) => ({ nodeId: n._id, host: n.ip.toUpperCase(), port: n.ssh.port,
        username: n.ssh.username, machineId: machine(i + 1), sshHostKeySha256: digest(wireKey(i + 1)) }));
    const hosts = nodes.map((n, i) => {
        const main = blank();
        if (i) main.inbounds.push({ protocol: 'dokodemo-door', tag: `relay-l2tp-${n._id}`, port: 31111,
            settings: { followRedirect: true }, streamSettings: { sockopt: { tproxy: 'tproxy' } } });
        return { id: n._id, key: wireKey(i), machine: machine(i), files: { [MAIN]: main, [BRIDGE]: blank() }, staged: new Map() };
    });
    const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', ENCRYPTION_KEY: '0'.repeat(32),
        C3_REBUILD_L2TP_RELAY_ID: bindings[0]?.nodeId, C3_REBUILD_L2TP_RELAY_MACHINE_ID: bindings[0]?.machineId,
        C3_REBUILD_L2TP_SSH_SHA256: bindings[0]?.sshHostKeySha256 };
    const setList = rows => { env.C3_REBUILD_L2TP_RELAYS_JSON = JSON.stringify(rows); };
    setList(bindings);
    const effects = [], sessions = [], probes = [], commands = [], poolRequests = [], overrides = {}, accounts = [];
    let lock;
    const locks = makeLocks({
        async insertOne(row) { assert.equal(lock, undefined); lock = row; },
        async findOne({ token }) { return lock?.token === token ? lock : null; },
        async deleteMany({ _id, token }) {
            const matched = !!lock && lock._id === _id && lock.token === token;
            if (matched) lock = undefined;
            return { acknowledged: true, deletedCount: Number(matched) };
        },
    });
    const inLock = () => assert.ok(lock, 'remote command or DB effect ran outside Apply lock');
    const effect = (...args) => { inLock(); effects.push(args); };
    openWire = (client, config) => {
        inLock();
        const i = nodes.findIndex(n => n.ip.toLowerCase() === config.host.toLowerCase());
        assert.ok(i >= 0, 'no network or unexpected host');
        const host = hosts[i], session = { host: config.host, id: host.id, pinned: !!config.hostVerifier, closed: false };
        sessions.push(session);
        assert.equal(config.port, nodes[i].ssh.port);
        assert.equal(config.username, nodes[i].ssh.username);
        const verified = !config.hostVerifier || config.hostVerifier(host.key);
        queueMicrotask(() => {
            if (overrides.onHandshake?.(host.id, client, session)) return;
            verified ? client.emit('ready') : client.emit('error', Error('fixture key mismatch'));
        });
        return {
            close() { if (!session.closed) { session.closed = true; client.emit('close'); } },
            exec(frame, cb) {
                inLock();
                if (session.closed) return cb(Error('fixture channel closed'));
                assert.ok(verified, 'no command after failed handshake');
                commands.push({ session, command: frame });
                const { command, accepts } = rebuildApplyMachineGuard(frame);
                const direct = command.startsWith("/usr/bin/timeout -k 4s 125s /usr/bin/python3 -I -B -c '");
                const sendsStdin = direct || command.includes('cat > ');
                const stream = new EventEmitter();
                // Separately model stdin and stdout directions of an ssh2 Channel.
                stream.stderr = new EventEmitter();
                const dispatch = input => {
                    const finish = (status, stdout = '', stderr = '') => {
                        stream.emit('data', Buffer.from(stdout)); stream.stderr.emit('data', Buffer.from(stderr));
                        stream.stderr.emit('end'); stream.emit('close', status);
                    };
                    if (accepts) {
                        assert.ok(session.pinned);
                        overrides.onGuard?.(host.id, command);
                        if (!accepts(host.machine)) return finish(70, '', 'REBUILD_APPLY_MACHINE_ID_MISMATCH\n');
                    }
                    if (command === '/usr/bin/head -c 34 /etc/machine-id') {
                        probes.push(session); return finish(0, `${host.machine}\n`);
                    }
                    if (command === '/usr/local/bin/xray version') return finish(0, 'Xray 26.3.27\n');
                    if (command === '/usr/bin/ss -Hltnu' && overrides.listeners) {
                        assert.equal(input, undefined);
                        assert.equal(session.pinned, true);
                        assert.equal(host.id, nodes[1]._id);
                        return finish(...overrides.listeners());
                    }
                    if (direct) {
                        inLock();
                        assert.ok(accountPreview && session.pinned && !accepts);
                        assert.equal(host.id, nodes[1]._id);
                        const payload = unframeDirectStdin(command, input);
                        assert.equal(typeof payload, 'string', 'expected manifest-framed DIRECT stdin');
                        const { backupId, rebuildMachineId, clientCidr, tproxyPort, fwmark, routeTable } = states[0];
                        assert.equal(host.machine, rebuildMachineId);
                        assert.deepEqual(JSON.parse(payload), {
                            action: 'check-apply-network', machineId: rebuildMachineId, backupId,
                            network: { clientCidr, tproxyPort, fwmark, routeTable }, account: true,
                        });
                        return finish(...(overrides.accountNetwork?.(backupId) ?? accountNetworkOk(backupId)));
                    }
                    if (command === READ_CHAIN || command === VERIFY_CHAIN) return finish(1);
                    for (const [path, unit] of [[MAIN, 'xray'], [BRIDGE, 'xray-bridge']]) {
                        if (command === profileRead(path)) {
                            overrides.onRead?.(host.id, path);
                            const profile = host.files[path];
                            return finish(0, profile === undefined ? 'C3_CLASSIC_PROFILE_ABSENT' : JSON.stringify(profile));
                        }
                        if (command === `systemctl show -p LoadState --value ${unit}.service`) return finish(0, 'loaded\n');
                        if (command === `systemctl show -p ExecStart --value ${unit}.service`) return finish(0, `path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${path} ;`);
                        if (command.includes(`cat > ${path}.rebuild-`)) {
                            effect('stage', host.id, path); host.staged.set(path, JSON.parse(input));
                            return finish(overrides.onStage?.(host.id, () => session.closed = true) ?? 0);
                        }
                        if (command.includes(`mv -fT ${path}.rebuild-`)) {
                            effect('replace', host.id, path); host.files[path] = host.staged.get(path); host.staged.delete(path);
                            return finish(0);
                        }
                    }
                    if (command.startsWith('systemctl ')) { effect('systemctl', host.id); return finish(0); }
                    if (command.startsWith('rm -f -- ')) { effect('cleanup', host.id); host.staged.clear(); return finish(0); }
                    assert.fail('unexpected SSH command in offline profile fixture');
                };
                if (sendsStdin) {
                    // DIRECT prepends a binary payload to the JSON request.
                    const chunks = [];
                    stream.write = chunk => {
                        assert.ok(Buffer.isBuffer(chunk));
                        chunks.push(chunk);
                        return true;
                    };
                    stream.end = callback => { callback(); queueMicrotask(() => dispatch(Buffer.concat(chunks))); };
                }
                cb(null, stream);
                if (!sendsStdin) queueMicrotask(() => dispatch());
            },
        };
    };
    t.mock.method(pool, 'getConnection', async function (node, options) {
        poolRequests.push(node._id);
        assert.ok(node._id === nodes[0]._id || ordinaryRelay,
            'L2TP transport must not consult the pool');
        return poolConnection.call(this, node, options);
    });

    pool.settingsLoaded = true;
    pool.config.maxRetries = 0;
    t.after(() => pool.closeAll());
    const transportOverrides = injected ? { connect(node) {
        assert.equal(node._id, nodes[0]._id, 'generic injected transport must never own an L2TP binding');
        effect('injected-stock');
        return require('../rebuildTransport').createTransport(node);
    } } : {};
    const grants = bindings.map(binding => ({ ...binding, host: binding.host.toLowerCase(), generation: randomUUID(),
        createdBy: 'fixture', confirmedBy: 'fixture', createdAt: new Date(0), confirmedAt: new Date(0) }));
    if (merged) for (const key of ['RELAYS_JSON', 'RELAY_ID', 'RELAY_MACHINE_ID', 'SSH_SHA256']) delete env[`C3_REBUILD_L2TP_${key}`];
    const grantDb = merged ? { readyState: 1, collection(name) {
        assert.equal(name, 'c3_rebuild_l2tp_relay_grants');
        return { find(filter, options) {
            inLock();
            assert.deepEqual(filter, {});
            assert.equal(options.readConcern.level, 'majority');
            return { async toArray() { overrides.onGrantRead?.(); return structuredClone(grants); } };
        } };
    } } : undefined;
    const service = createRebuildService({ env, locks, grantDb, ...transportOverrides, assertNoRelayAccountIntent: async () => inLock(),
        ...(accountPreview && { connectBoundRelay(...args) {
            const relay = require('../rebuildTransport').createBoundRelayTransport(...args);
            relay.checkActivation = async opts => {
                inLock();
                assert.equal(opts.readOnly, true);
                if (accounts.some(row => row.rebuildExit)) assert.equal(opts.reattestRuntime, false);
            };
            return relay;
        } }),
        L2tpUser: { collection: { name: 'l2tpusers' }, db: { collection(name) {
            if (name === 'c3_rebuild_relay_accounts') return { async findOne(filter, options) {
                inLock();
                assert.deepEqual(filter, { _id: 'directory' });
                assert.equal(options.readConcern.level, 'majority');
                return null;
            } };
            assert.equal(name,'l2tpusers');
            return { async findOne(filter,options) {
                inLock();
                assert.deepEqual(filter.$expr,{$not:[{$in:[{$type:'$rebuildExit'},['missing','null']]}]});
                assert.deepEqual(options.projection,{_id:1});
                return accounts.find(row => row.rebuildExit != null) ?? null;
            }, find(filter, options) {
                inLock();
                assert.deepEqual(filter.relayNode.$in.map(String), [nodes[1]._id, nodes[1]._id]);
                assert.equal(options.readConcern.level, 'majority');
                return { async toArray() { return structuredClone(accounts); } };
            } };
        } } },
        Node: { find: filter => query(() => nodes.filter(node => (filter.$or ?? [filter]).some(branch => {
            const [field] = Object.keys(branch);
            assert.ok(field === '_id' || field === PIN_FIELD);
            const { $in } = branch[field];
            return field === '_id' ? $in.includes(node._id) : node[PIN_FIELD]?.some(pin => $in.includes(pin));
        }))),
            findOne: ({ _id }) => query(() => nodes.find(n => n._id === _id)) },
        State: { find: ({ node }) => query(() => states.filter(s => node.$in.includes(s.node))),
            async updateOne() { effect('state'); return { matchedCount: 1 }; } },
        Link: { find: filter => query(() => links.filter(l => !filter._id || filter._id.$in.includes(l._id))),
            db: { async transaction(fn) { inLock(); return fn({}); } },
            async updateOne(filter, update) {
                effect(update.$set.rebuildApplied ? 'publish-link' : 'prepare-link');
                return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
            },
            async deleteMany() { effect('delete'); return { deletedCount: 1 }; } },
        sync: { async _getUsersForNode() { return []; } }, cache: { async invalidateAllSubscriptions() {} },
        compose: ({ affectedNodeIds }) => affectedNodeIds.flatMap(nodeId => [
            { nodeId, profile: 'main', config: { ...hosts.find(h => h.id === nodeId).files[MAIN], log: { loglevel: 'warning' } } },
            { nodeId, profile: 'bridge', config: blank() },
        ]),
    });
    return { service, request, nodes, states, hosts, bindings, grants, env, setList, effects, sessions, probes, commands, poolRequests, overrides, links, accounts };
}

const assertNoWrites = f => assert.deepEqual(f.effects.filter(([type]) => type !== 'injected-stock'), []);

function accountFixture(t, chained = false) {
    const f = fixture(t, { relayCount: chained ? 2 : 1, ordinaryRelay: chained, merged: true, accountPreview: true });
    const [bridge, relay] = f.nodes;
    if (chained) {
        f.links[0].bridgeNode = f.nodes[2]._id;
        f.links[1].bridgeNode = bridge._id;
        f.states.pop();
        f.grants.pop();
        f.hosts[2].files[MAIN].inbounds = [];
    }
    for (const n of f.nodes) Object.assign(n, { port: 23456, xray: { security: 'none', transport: 'tcp' } });
    for (const [i, link] of f.links.entries()) Object.assign(link, {
        tunnelUuid: `00000000-0000-4000-8000-00000000000${i + 1}`, tunnelEncryption: 'none',
    });
    Object.assign(f.states[0], { routingVersion: 1, rebuildMachineId: f.hosts[1].machine,
        rebuildInstallToken: randomUUID(), installedAt: new Date(0), secretRevision: 1,
        backupId: 'b'.repeat(32), clientCidr: '10.91.0.0/24', localAddress: '10.91.0.1',
        poolStart: '10.91.0.2', poolEnd: '10.91.0.50', fwmark: 77, routeTable: 101 });
    for (const [i, login] of ['relay-bootstrap', 'fixture-private-login'].entries()) f.accounts.push({
        _id: objectId(20 + i), relayNode: relay._id, login, ip: `10.91.0.${2 + i}`,
        enabled: true, syncStatus: 'synced', desiredRevision: 1, appliedRevision: 1,
        ...(i && { rebuildExit: { nodeId: bridge._id, relayGeo: false } }),
    });
    // Independent exact allocation witness: no other planned port is in this range.
    const offset = createHash('sha256').update(`rebuild-account-tproxy-v1:${relay._id}:${bridge._id}`).digest().readUInt32BE() % 768;
    return { ...f, port: 32000 + offset };
}

// Real Express parsing, route and CSRF; feed HTTP frames without opening a socket.
function previewRequest(f, lang = 'ru', path = '/rebuild/preview', data = f.request) {
    const express = require('express');
    const { routerForRebuild } = require('../../routes/cascadeRebuild');
    const { issuePanelCsrfToken } = require('../../routes/panel/csrf');
    const admin = require('./helpers/panelAdminFixture').panelAdminFixture('fixture-admin');
    const { startPanelOperation: admitPanel } = require('../panelAdminAdmission').createAdminAdmission({ readAdmin: admin.readAdmin });
    const session = { ...admin.session };
    const app = express();
    app.use(express.json(), (req, _res, next) => { Object.assign(req, { session, sessionID: 'fixture-session' }); next(); });
    app.use(require('../../middleware/auth'), routerForRebuild({ service: f.service, Link: {}, Node: {}, admitPanel }));
    return new Promise(resolve => {
        const bytes = JSON.stringify(data);
        const req = new IncomingMessage(new Socket());
        Object.assign(req, { url: path, method: 'POST', complete: true, headers: {
            host: 'panel.fixture.invalid', origin: 'http://panel.fixture.invalid', 'accept-language': lang,
            'content-type': 'application/json', 'content-length': String(Buffer.byteLength(bytes)),
            'x-csrf-token': issuePanelCsrfToken({ session }),
        } });
        req.push(bytes);
        req.push(null);
        const res = new ServerResponse(req);
        res.end = body => resolve({ status: res.statusCode, body: JSON.parse(body) });
        app(req, res);
    });
}

const observed = f => f.commands.filter(row => row.command === '/usr/bin/ss -Hltnu');

test('B: first forward Preview accepts the idle MAIN installed on a fresh bridge', async t => {
    const f = accountFixture(t);
    const bridge = f.nodes[0];
    Object.assign(bridge, { name: 'b7-fixture', ip: '10.218.19.2', status: 'offline' });
    Object.assign(f.links[0], { mode: 'forward', tunnelPort: 41015, tunnelTransport: 'tcp' });
    delete f.accounts[1].rebuildExit;
    f.hosts[0].files[MAIN] = { inbounds: [], outbounds: [{ tag: 'block', protocol: 'blackhole' }], routing: { rules: [] } };
    delete f.hosts[0].files[BRIDGE];
    const seen = [];
    f.overrides.onRead = (node, profile) => seen.push([node, profile]);

    const reply = await previewRequest(f);

    assert.equal(reply.status, 200, JSON.stringify(reply.body));
    assert.equal(reply.body.allowed, true);
    assert.ok(seen.some(([node, profile]) => node === bridge._id && profile === MAIN));
    assertNoWrites(f);
});

test('B: ordinary HTTP Preview blocks a stored chained Geo selector with fixed RU/EN/ZH copy', async t => {
    const f = accountFixture(t, true);
    f.accounts[1].rebuildExit.relayGeo = true;
    const before = structuredClone(f.accounts);
    for (const [lang, message] of [
        ['ru', 'Geo-разделение для выхода за другим релеем пока не поддерживается — выберите выход без Geo или прямой выход релея'],
        ['en', 'Geo splitting for an exit behind another relay is not supported yet — choose an exit without Geo or a direct exit from this relay'],
        ['zh-CN', '暂不支持经过另一中继的出口进行 Geo 分流 — 请选择不带 Geo 的出口或当前中继的直连出口'],
    ]) {
        f.env.C3_REBUILD_CHAIN_APPLY = lang === 'en' ? '1' : '0';
        assert.deepEqual(await previewRequest(f, lang), { status: 409, body: { error: {
            code: 'REBUILD_ACCOUNT_EXIT_GEO_CHAIN_UNSUPPORTED', message,
        } } });
    }
    f.accounts[1].rebuildExit.relayGeo = false;
    f.env.C3_REBUILD_CHAIN_APPLY = '1';
    assert.deepEqual(await previewRequest(f, 'en'), { status: 409, body: { error: {
        code: 'REBUILD_ACCOUNT_EXIT_PLAIN_CHAIN_UNVERIFIED',
        message: 'An exit without Geo behind another relay has not been verified — choose a direct exit from this relay or inherit its route',
    } } });
    f.accounts[1].rebuildExit.relayGeo = true;
    assert.deepEqual(f.accounts, before);
    assert.equal(observed(f).length, 0);
    assertNoWrites(f);
});
const inventory = (protocol, port, addr = '*') => `${protocol} ${protocol === 'tcp' ? 'LISTEN' : 'UNCONN'} 0 0 ${addr}:${port} *:*\n`;

test('account network: confirmed Requires refuses Preview and Apply; drift and unknown are not legacy', async t => {
    const f = accountFixture(t);
    const legacy = 'REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY';
    let refusal, reads = 0;
    f.overrides.accountNetwork = backupId => {
        reads++;
        return refusal ?? accountNetworkOk(backupId);
    };
    f.overrides.listeners = () => [0, ''];
    const before = structuredClone([f.links, f.states, f.accounts, f.hosts.map(h => h.files)]);
    const current = await previewRequest(f, 'ru');
    assert.equal(current.status, 200);
    assert.equal(reads, 1);
    const observedPorts = observed(f).length;
    refusal = [70, '', 'DIRECT_ACCOUNT_EXIT_LAYOUT_LEGACY\n'];
    for (const [lang, message] of [
        ['ru', 'Сначала выполните обычное применение релея'],
        ['en', 'Run a regular relay Apply first'],
        ['zh-CN', '请先执行常规的中继应用'],
    ]) {
        const response = { status: 409, body: { error: { code: legacy, retryAllowed: false, message } } };
        assert.deepEqual(await previewRequest(f, lang), response);
        assert.deepEqual(await previewRequest(f, lang, '/topology/deploy', { ...f.request,
            expectedPreview: current.body.previewId }), response);
    }
    assert.equal(reads, 7);
    assert.equal(observed(f).length, observedPorts, 'layout refusal precedes listener census');
    for (const reply of [[70, '', 'DIRECT_ROLLBACK_DRIFT\n'], [75, '', '']]) {
        refusal = reply;
        const confirm = await previewRequest(f, 'en', '/topology/deploy', { ...f.request, expectedPreview: current.body.previewId });
        assert.equal(confirm.status, 409);
        assert.equal(confirm.body.error.code, 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
    }
    assert.equal(reads, 9, 'both non-legacy outcomes came from the DIRECT wire');
    assert.deepEqual([f.links, f.states, f.accounts, f.hosts.map(h => h.files)], before);
    assertNoWrites(f);
    assert.ok(f.sessions.filter(session => session.id === f.nodes[1]._id).every(session => session.pinned && session.closed));
});

for (const [protocol, lang, addr] of [['tcp', 'ru', '0.0.0.0'], ['udp', 'zh-CN', '[::1]']]) {
    test(`account-port D: ordinary HTTP Preview refuses exact ${protocol} allocation`, async t => {
        const f = accountFixture(t);
        // Even an exact-looking configured account inlet is not listener ownership.
        f.hosts[1].files[MAIN].inbounds.push({ tag: `relay-l2tp-x-${f.nodes[0]._id}`,
            port: f.port, listen: '0.0.0.0', protocol: 'dokodemo-door', settings: { network: 'tcp,udp', followRedirect: true },
            streamSettings: { sockopt: { tproxy: 'tproxy' } } });
        f.overrides.listeners = () => [0, inventory(protocol, f.port, addr)];
        const { status, body } = await previewRequest(f, lang);
        assert.equal(status, 409, JSON.stringify(body));
        const copy = require(`../../locales/${lang}.json`).network.rebuildPreview.accountExitPortCollision;
        assert.equal(typeof copy, 'string');
        assert.deepEqual(body, { error: { code: 'REBUILD_L2TP_ACCOUNT_PORT_COLLISION', protocol, port: f.port,
            message: copy.replace('{protocol}', protocol.toUpperCase()).replace('{port}', f.port) } });
        assert.deepEqual(observed(f).map(({ session }) => [session.id, session.pinned, session.closed]), [[f.nodes[1]._id, true, true]]);
        assertNoWrites(f);
    });
}

test('account-port D: noncollision preserves exact plan and cannot be confirmed; no override does not observe', async t => {
    const f = accountFixture(t);
    f.overrides.listeners = () => [0, inventory('tcp', f.port + 1) + inventory('udp', 31111)];
    const first = await previewRequest(f, 'en');
    assert.equal(first.status, 200, JSON.stringify(first.body));
    assert.equal(first.body.allowed, false);
    assert.equal(first.body.accountExitPreviewOnly, true);
    assert.equal(first.body.nodes.find(node => node.nodeId === f.nodes[1]._id).accountExitChange, 'xray-restart');
    f.overrides.listeners = () => [0, ''];
    assert.deepEqual(await previewRequest(f, 'en'), first, 'unrelated sockets must not change the exact plan');
    f.accounts[1].ip = '10.91.0.4';
    const mapChanged = await previewRequest(f, 'en');
    assert.equal(mapChanged.status, 200);
    assert.notEqual(mapChanged.body.previewId, first.body.previewId, 'nft map bytes must bind the preview token');
    assert.deepEqual(mapChanged.body.nodes, first.body.nodes, 'a map-only change keeps the Xray plan');
    assert.ok(!JSON.stringify(first.body).includes('10.91.0.3'));
    const confirm = await previewRequest(f, 'en', '/topology/deploy', { ...f.request, expectedPreview: first.body.previewId });
    assert.equal(confirm.status, 409);
    assert.equal(confirm.body.error.code, 'REBUILD_L2TP_ACCOUNT_EXIT_PREVIEW_ONLY');
    assert.equal(confirm.body.preview?.allowed, false);
    assert.equal(observed(f).length, 3);
    delete f.accounts[1].rebuildExit;
    const legacy = await previewRequest(f, 'en');
    assert.equal(legacy.status, 200, JSON.stringify(legacy.body));
    assert.equal(legacy.body.allowed, true);
    assert.equal(observed(f).length, 3);
    assertNoWrites(f);
});

for (const [name, reply] of [
    ['ambiguous inventory', port => [0, inventory('tcp', port + 1) + 'private-observer-diagnostic\n']],
    ['stderr', port => [0, inventory('tcp', port + 1), 'private-observer-diagnostic']],
    ['missing exit status', () => [null, '']],
    ['nonzero exit status', () => [1, '']],
    ['excess output', () => [0, 'x'.repeat(1024 * 1024 + 1)]],
    ['machine changed during read', (port, f) => { f.hosts[1].machine = machine(9); return [0, '']; }],
]) test(`account-port D: ${name} fails closed and keeps raw evidence private`, async t => {
    const f = accountFixture(t);
    f.overrides.listeners = () => reply(f.port, f);
    const copy = require('../../locales/en.json').network.rebuildPreview.accountExitPortsUnconfirmed;
    assert.deepEqual(await previewRequest(f, 'en'), { status: 409, body: { error: {
        code: 'REBUILD_L2TP_ACCOUNT_PORTS_UNCONFIRMED', message: copy,
    } } });
    assert.equal(observed(f).length, 1);
    assertNoWrites(f);
});

test('ordinary non-L2TP Apply does not read the grant database', async t => {
    const f = fixture(t, { relayCount: 0, merged: true });
    f.overrides.onGrantRead = () => assert.fail('ordinary bridge has no L2TP effects or admission');
    assert.equal((await f.service.execute(f.request)).allowed, true);
    assert.equal(f.effects.filter(([verb]) => verb === 'replace').length, 2);
});

function disabledUninstalled(t) {
    const f = fixture(t, { relayCount: 1, merged: true, ordinaryRelay: true });
    f.env.C3_REBUILD_L2TP_INSTALL_ENABLED = 'false';
    f.states.length = 0;
    f.hosts[1].files[MAIN].inbounds = [];
    return f;
}

for (const [label, arrange, code] of [
    ['DB-only enrollment', () => {}, 'REBUILD_L2TP_INSTALL_DISABLED'],
    ['invalid registry', f => { f.grants[0].generation = 'invalid'; }, 'REBUILD_L2TP_GRANT_REGISTRY_INVALID'],
    ['unavailable registry', f => { f.overrides.onGrantRead = () => { throw Error('fixture read failure'); }; }, 'REBUILD_L2TP_GRANT_PERSISTENCE_UNAVAILABLE'],
]) {
    test(`disabled Install: ${label} refuses Apply before transport selection`, async t => {
        const f = disabledUninstalled(t);
        arrange(f);
        await assert.rejects(f.service.execute(f.request), { code });
        assertNoWrites(f);
        assert.deepEqual(f.sessions, []);
        assert.deepEqual(f.poolRequests, []);
    });
}

test('disabled Install: ordinary relay Apply follows a successful absence read', async t => {
    const f = disabledUninstalled(t);
    f.grants.length = 0;
    let reads = 0;
    f.overrides.onGrantRead = () => { assert.deepEqual(f.sessions, []); reads++; };
    assert.equal((await f.service.execute(f.request)).allowed, true);
    assert.equal(reads, 1);
    assert.deepEqual(new Set(f.poolRequests), new Set(f.nodes.map(node => node._id)));
    assert.deepEqual(f.sessions.map(s => s.pinned), [false, false]);
    assert.equal(f.effects.filter(([verb]) => verb === 'replace').length, 4);
});

test('enabled Install: Apply to a DB-only uninstalled relay uses only the pinned transport', async t => {
    const f = disabledUninstalled(t);
    f.env.C3_REBUILD_L2TP_INSTALL_ENABLED = 'true';
    const relay = f.nodes[1]._id;
    assert.equal((await f.service.execute(f.request)).allowed, true);
    assert.deepEqual(f.sessions.filter(s => s.id === relay).map(s => [s.pinned, s.closed]), [[true, true]]);
    assert.ok(!f.poolRequests.includes(relay));
    assert.equal(f.effects.filter(([verb, id]) => verb === 'replace' && id === relay).length, 2);
    assert.ok(!f.effects.some(([verb]) => verb === 'state'));
});

test('ordinary Apply rechecks the DB grant before any component write', async t => {
    const f = fixture(t, { relayCount: 1, merged: true });
    f.overrides.onRead = (nodeId, path) => {
        if (nodeId === f.nodes[1]._id && path === BRIDGE) f.grants[0].generation = randomUUID();
    };
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_IDENTITY_CHANGED' });
    assertNoWrites(f);
    assert.deepEqual(f.probes.map(p => p.id), [f.nodes[1]._id]);
});

test('ordinary Apply re-attests the DB-bound relay before staging on any member', async t => {
    const f = fixture(t, { relayCount: 1, merged: true });
    f.overrides.onRead = (nodeId, path) => {
        if (nodeId === f.nodes[1]._id && path === BRIDGE) f.hosts[1].machine = machine(9);
    };
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_IDENTITY_CHANGED' });
    assertNoWrites(f);
    assert.deepEqual(f.probes.map(p => p.id), [f.nodes[1]._id, f.nodes[1]._id]);
});

test('same-command drift refusal can leave earlier Apply effects and guarded staging files', async t => {
    const f = fixture(t, { relayCount: 1, merged: true });
    const relay = f.nodes[1]._id, bridge = f.nodes[0]._id;
    let guardRefused = false;
    f.overrides.onGuard = (id, command) => {
        if (id === relay && command.includes('mv -fT')) {
            assert.equal(guardRefused, false, 'no replay');
            f.hosts[1].machine = machine(9);
            guardRefused = true;
        }
    };
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_IDENTITY_CHANGED' });
    assert.equal(guardRefused, true);
    assert.equal(f.effects.filter(([verb, id]) => verb === 'replace' && id === bridge).length, 2);
    assert.deepEqual(f.effects.filter(([, id]) => id === relay).map(([verb]) => verb), ['stage', 'stage', 'systemctl']);
    assert.equal(f.hosts[1].staged.size, 2, 'do not clean up after identity drift');
    assert.ok(f.effects.some(([verb]) => verb === 'prepare-link'), 'earlier key persistence can remain');
    assert.ok(!f.effects.some(([verb]) => ['state', 'publish-link', 'delete'].includes(verb)), 'no final publication');
    assert.deepEqual(f.sessions.filter(s => s.id === relay).map(s => [s.pinned, s.closed]), [[true, true]]);
    assert.ok(!f.poolRequests.includes(relay));
    await f.service.locks.run(async () => {});
});

test('ordinary Apply attests A+B under its lock and both profile pairs use the actual attested wire', async t => {
    const f = fixture(t);
    const r = await f.service.execute(f.request);
    assert.equal(r.allowed, true);
    assert.deepEqual(f.probes.map(p => p.id), f.bindings.map(b => b.nodeId));
    for (const binding of f.bindings) {
        const owned = f.sessions.filter(s => s.id === binding.nodeId);
        assert.equal(owned.length, 1);
        const [session] = owned;
        assert.equal(session.host, binding.host, 'use operator spelling rather than the corroborating card');
        assert.equal(session.pinned && session.closed, true);
        const commands = f.commands.filter(x => x.session === session).map(x => x.command);
        assert.equal(commands[0], '/usr/bin/head -c 34 /etc/machine-id');
        assert.ok(commands.includes(profileRead(MAIN)));
        assert.equal(commands.filter(c => c.includes(' run -test -config ')).length, 2);
        assert.equal(commands.filter(c => c.includes('mv -fT')).length, 2);
        const guarded = commands.map(rebuildApplyMachineGuard).filter(g => g.accepts);
        assert.equal(guarded.length, 8);
        assert.ok(guarded.every(g => g.accepts(binding.machineId)));
        assert.ok(guarded.at(-1).command.startsWith('rm -f -- '));
    }
    assert.ok(f.sessions.some(s => s.id === f.nodes[0]._id && !s.pinned), 'stock non-relay still uses the ordinary pool');
    assert.equal(f.effects.filter(([verb]) => verb === 'replace').length, 6);
});

for (const [label, mutate, code] of [
    ['missing entry with valid legacy settings', f => f.setList(f.bindings.slice(1)), 'REBUILD_L2TP_INSTALL_DISABLED'],
    ['duplicate machine', f => f.setList([f.bindings[0], { ...f.bindings[1], machineId: f.bindings[0].machineId }]), 'REBUILD_L2TP_INSTALL_DISABLED'],
    ['changed card endpoint', f => f.nodes[2].ssh.port++, 'REBUILD_L2TP_BINDING_MISMATCH'],
    ['install receipt machine drift', f => { f.states[1].rebuildMachineId = machine(9); }, 'REBUILD_L2TP_BINDING_MISMATCH'],
    ['host key mismatch', f => { f.hosts[2].key = wireKey(9); }, 'REBUILD_L2TP_SSH_CONNECT_FAILED'],
    ['machine ID mismatch', f => { f.hosts[2].machine = machine(9); }, 'REBUILD_L2TP_MACHINE_ID_MISMATCH'],
]) {
    test(`Apply refuses ${label} with no writes anywhere (held reentry and injected connector)`, async t => {
        const f = fixture(t, { injected: true });
        const preview = await f.service.execute({ ...f.request, preview: true, remove: true });
        assert.equal(preview.allowed, true);
        assert.equal(preview.removal, true);
        f.effects.length = f.sessions.length = f.commands.length = f.probes.length = 0;
        mutate(f);
        const before = structuredClone(f.hosts.map(h => h.files));
        await f.service.locks.run(verify => assert.rejects(f.service.execute({ ...f.request, remove: true,
            expectedPreview: preview.previewId }, verify), { code }));
        assertNoWrites(f);
        assert.deepEqual(f.hosts.map(h => h.files), before);
        assert.ok(!f.commands.some(x => x.command !== '/usr/bin/head -c 34 /etc/machine-id'), 'attest the whole affected set before any profile/core probe');
        assert.ok(f.sessions.every(s => s.pinned && s.closed));
        if (label.endsWith('mismatch')) {
            assert.equal(f.probes[0]?.id, f.bindings[0].nodeId);
            assert.equal(f.sessions.length, 2, 'no fallback connection after mismatch');
        }
    });
}

test('unconfigured list does not change legacy singleton resolution; non-L2TP ignores even an invalid list', async t => {
    const legacy = fixture(t, { relayCount: 1 });
    delete legacy.env.C3_REBUILD_L2TP_RELAYS_JSON;
    await legacy.service.execute(legacy.request);
    assert.deepEqual(legacy.probes.map(p => p.id), [legacy.bindings[0].nodeId]);
    assert.ok(legacy.sessions.some(s => s.host === legacy.nodes[1].ip && s.pinned));
    pool.closeAll();
    const stock = fixture(t, { relayCount: 0 });
    stock.env.C3_REBUILD_L2TP_RELAYS_JSON = 'invalid fixture list';
    await stock.service.execute(stock.request);
    assert.equal(stock.probes.length, 0);
    assert.deepEqual(stock.sessions.map(s => s.pinned), [false]);
    assert.equal(stock.effects.filter(([verb]) => verb === 'replace').length, 2);
});

test('enrolled uninstalled relay uses the operator pin; a relay without a list entry stays ordinary', async t => {
    const f = fixture(t, { ordinaryRelay: true });
    f.states.length = 0;
    for (const h of f.hosts) h.files[MAIN].inbounds = [];
    f.setList(f.bindings.slice(0, 1));

    f.hosts[1].key = wireKey(9);
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_SSH_CONNECT_FAILED' });
    assertNoWrites(f);
    assert.deepEqual(f.commands, []);
    assert.deepEqual(f.sessions.map(s => [s.id, s.pinned, s.closed]), [[f.nodes[1]._id, true, true]]);

    f.hosts[1].key = wireKey(1);
    assert.equal((await f.service.execute(f.request)).allowed, true);
    assert.deepEqual(f.probes.map(s => s.id), [f.nodes[1]._id]);
    assert.ok(f.poolRequests.includes(f.nodes[2]._id));
    assert.ok(!f.poolRequests.includes(f.nodes[1]._id));
    const ordinary = f.sessions.filter(s => s.id === f.nodes[2]._id);
    assert.deepEqual(ordinary.map(s => s.pinned), [false]);
    assert.equal(f.effects.filter(([verb]) => verb === 'replace').length, 6);
    assert.ok(!f.effects.some(([verb]) => verb === 'state'), 'enrollment alone does not publish an installed state');
});

test('revoking an uninstalled relay enrollment during the handshake refuses before any command', async t => {
    const f = fixture(t, { relayCount: 1 });
    f.states.length = 0;
    f.hosts[1].files[MAIN].inbounds = [];
    f.overrides.onHandshake = () => { f.setList([]); };
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_INSTALL_DISABLED' });
    assert.deepEqual(f.sessions.map(s => [s.id, s.pinned, s.closed]), [[f.nodes[1]._id, true, true]]);
    assert.deepEqual(f.poolRequests, []);
    assert.deepEqual(f.commands, []);
    assertNoWrites(f);
});

for (const closeBeforeReady of [true, false]) {
    test(`Apply disposes a ${closeBeforeReady ? 'closed' : 'stalled'} pre-auth wire without retry or late use`, { timeout: 1000 }, async t => {
        const f = fixture(t, { relayCount: 1 });
        if (!closeBeforeReady) shortenAdmission(t);
        pool.config.maxRetries = 2;
        let lateClient;
        f.overrides.onHandshake = (id, client, session) => {
            assert.equal(id, f.nodes[1]._id);
            lateClient = client;
            if (closeBeforeReady) {
                // ssh2 can emit end/close, and clear readyTimeout, without error.
                session.closed = true;
                client._sock.writable = false;
                client.emit('end');
                client.emit('close');
            }
            return true;
        };
        await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_SSH_CONNECT_FAILED' });
        assert.deepEqual(f.sessions.map(s => [s.pinned, s.closed]), [[true, true]]);
        await f.service.locks.run(async () => {}); // The failed Apply released its lock.
        assert.equal(lateClient.listenerCount('ready'), 0);
        lateClient.emit('ready');
        lateClient.emit('error', Error('fixture late error'));
        await new Promise(resolve => setImmediate(resolve));
        assert.equal(f.sessions.length, 1);
        assert.deepEqual(f.poolRequests, []);
        assert.deepEqual(f.commands, []);
        assertNoWrites(f);
    });
}

function shortenAdmission(t) {
    const realSetTimeout = setTimeout;
    t.mock.method(global, 'setTimeout', (fn, ms, ...args) => realSetTimeout(fn, ms === 30000 ? 25 : ms, ...args));
}

test('expiry while queued never opens a late direct connection', { timeout: 1000 }, async t => {
    const f = fixture(t, { relayCount: 1 });
    shortenAdmission(t);
    const active = NodeSSH._activeDirect;
    NodeSSH._activeDirect = Infinity; // Model a fully occupied legacy semaphore.
    try {
        await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_SSH_CONNECT_FAILED' });
        assert.equal(NodeSSH._waitQueue.length, 0);
        NodeSSH._releaseDirectSlot();
        await new Promise(resolve => setImmediate(resolve));
        assert.deepEqual(f.sessions, []);
        assertNoWrites(f);
    } finally { NodeSSH._activeDirect = active; }
});

test('a changed binding after attestation vetoes the whole component before its first effect', async t => {
    const f = fixture(t);
    f.overrides.onRead = (id,path) => {
        if (id === f.nodes[2]._id && path === BRIDGE) f.setList(f.bindings.slice(0, 1));
    };
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_L2TP_INSTALL_DISABLED' });
    assertNoWrites(f);
    assert.equal(f.probes.length, 2);
});

test('staging failure on a lost bound connection cannot reconnect to clean up or write profiles', async t => {
    const f = fixture(t);
    f.overrides.onStage = (id, lose) => {
        if (id !== f.nodes[1]._id) return 0;
        lose(); return 1;
    };
    await assert.rejects(f.service.execute(f.request), { code: 'REBUILD_NODE_COMMAND_FAILED' });
    const a = f.sessions.filter(s => s.id === f.nodes[1]._id);
    assert.equal(a.length, 1);
    assert.equal(f.effects.some(([verb]) => ['replace', 'systemctl', 'state'].includes(verb)), false);
    assert.equal(f.effects.some(([verb, id]) => verb === 'cleanup' && id === f.nodes[1]._id), false);
});

test('draft TLS probes use the same pinned channel and never run on a machine mismatch', async t => {
    const f = fixture(t, { injected: true });
    const draft = { ...f.links[0], tunnelSecurity: 'tls', rebuildTlsServerName: 'tunnel.fixture.invalid' };
    await f.service.locks.run(verify => assert.rejects(f.service.verifyDraftTls(draft, verify), { code: 'REBUILD_TLS_CERT_UNREADABLE' }));
    const command = f.commands.find(c => c.command === READ_CHAIN);
    assert.ok(command?.session.pinned);
    assert.equal(command.session, f.probes[0]);
    f.hosts[1].machine = machine(9);
    f.commands.length = 0;
    await assert.rejects(f.service.verifyDraftTls(draft), { code: 'REBUILD_L2TP_MACHINE_ID_MISMATCH' });
    assert.deepEqual(f.commands.map(c => c.command), ['/usr/bin/head -c 34 /etc/machine-id']);
    assertNoWrites(f);
});

test('reentry rejects an arbitrary or expired verifier before opening a connection', async t => {
    const f = fixture(t);
    let expired;
    await f.service.locks.run(verify => { expired = verify; });
    for (const verify of [async () => true, expired]) {
        await assert.rejects(f.service.execute(f.request, verify), { code: 'REBUILD_LOCK_LOST' });
    }
    assert.equal(f.sessions.length, 0);
    assertNoWrites(f);
});
