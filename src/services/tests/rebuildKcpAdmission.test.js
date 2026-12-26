'use strict';

const { operationErrorMessage: copy } = require('../../services/rebuildOperationErrors');
const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { IncomingMessage, ServerResponse } = require('node:http');
const { Socket } = require('node:net');
const { i18nMiddleware } = require('../../middleware/i18n');
const { routerForRebuild } = require('../../routes/cascadeRebuild');
const { panelAdminFixture } = require('./helpers/panelAdminFixture');
const { createRebuildService } = require('../rebuildService');
const { createTransport } = require('../rebuildTransport');
const { makeLocks } = require('../rebuildLocks');
const { issuePanelCsrfToken } = require('../../routes/panel/csrf');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const generator = require('../configGenerator');
const Link = require('../../models/cascadeLinkModel');
const { PIN_FIELD } = require('../rebuildExtraInboundExitStore');
test.after(() => require.cache[require.resolve('../sshPoolService')]?.exports.closeAll());

const id = i => String(i).padStart(24, '0');
const [source, target, anchor, hy, exit, downstream] = [1, 2, 3, 4, 5, 6].map(id);
const port = 40123;
function fixture(t, mode = 'forward', unlink = false, useDraftModel = false) {
    t.mock.method(generator, 'buildPanelInlineCertificate', () => null);
    const inventory = [source, target, exit].map((_id, i) => ({ _id, active: true, type: 'xray',
        cascadeRole: i === 0 ? 'portal' : i === 1 ? 'relay' : 'bridge', ip: `192.0.2.${i + 1}`,
        name: i === 0 ? 'Portal A' : i === 1 ? 'Мост 乙' : 'Exit', xrayVersion: '26.6.1',
        xray: { security: 'none', apiPort: 61000 } }));
    const hyCard = { _id: hy, type: 'hysteria', active: false, name: 'Hysteria', port: 30123,
        ip: `192.0.2.${mode === 'reverse' ? 1 : 2}`, portRange: '40000-40122', portConfigs: [] };
    inventory.push(hyCard);
    const edge = (_id, portalNode, bridgeNode, extra) => ({ _id, active: true, mode,
        portalNode, bridgeNode, tunnelPort: port, tunnelSecurity: 'none', tunnelEncryption: 'none',
        tunnelUuid: `00000000-0000-4000-8000-${_id.slice(-12)}`, ...extra });
    const rows = [edge(anchor, source, target, { tunnelTransport: 'kcp' }),
        edge(downstream, target, exit, { tunnelPort: port + 1 })];
    const operations = [], reads = [], connections = [], states = [], userReads = [];
    const env = { C3_REBUILD_ENABLED: 'true' };
    const extraPortal = id(7);
    if (unlink) {
        // Replace the transit leg with a separate component that must stay untouched.
        inventory.push({ ...inventory[0], _id: extraPortal, ip: '192.0.2.7' });
        rows[1] = edge(downstream, extraPortal, exit, { tunnelPort: port + 1 });
    }
    const users = [{ userId: 'fixture', xrayUuid: '12345678-1111-4111-a111-123456789abc' }];
    const usersByNode = new Map(unlink ? [[target, users]] : []);
    let owner, onActivation;
    const locks = makeLocks({
        async insertOne(row) { assert.equal(owner, undefined); owner = row; },
        async findOne({ token }) { return owner?.token === token ? owner : null; },
        async deleteMany({ _id, token }) {
            assert.equal(owner?._id, _id); assert.equal(owner?.token, token); owner = undefined;
            return { acknowledged: true, deletedCount: 1 };
        },
    });
    const effect = (...args) => { assert.ok(owner); operations.push(args); };
    const query = (fn, hook = () => {}) => ({
        select(fields) { this.fields = fields; return this; },
        sort() { return this; },
        read() { return this; }, readConcern() { return this; },
        maxTimeMS() { return this; }, limit(count) { this.cap = count; return this; },
        async lean() {
            hook(this.fields);
            const rows = structuredClone(fn().slice(0, this.cap));
            if (!this.fields || this.fields.startsWith('+')) return rows;
            const keys = this.fields.split(' ').map(field => field.replace(/^\+/, ''));
            return rows.map(row => Object.fromEntries(keys.filter(k => Object.hasOwn(row, k)).map(k => [k, row[k]])));
        },
    });
    let onProfileRead, probeTransport;
    const nodeRows = inventory.filter(n => n.type === 'xray');
    const profiles = new Map(composeRebuildProfiles({ nodes: nodeRows, links: unlink ? rows : [], usersByNode })
        .map(p => [`${p.nodeId}:${p.profile}`, p.config]));
    const Node = { find: filter => query(() => inventory.filter(row => {
        if (filter.$or) return filter.$or.some(branch => {
            if (branch._id) return branch._id.$in.includes(row._id);
            assert.deepEqual(Object.keys(branch), [PIN_FIELD]);
            return row[PIN_FIELD]?.some(pin => branch[PIN_FIELD].$in.includes(pin));
        });
        if (filter['xray.extraInbounds.relayExitNodeId']) {
            assert.deepEqual(filter, { 'xray.extraInbounds.relayExitNodeId': { $ne: null } });
            return row.xray?.extraInbounds?.some(extra => extra.relayExitNodeId != null);
        }
        if (filter[PIN_FIELD]) return row[PIN_FIELD]?.some(pin => filter[PIN_FIELD].$in.includes(pin));
        return (!filter._id || filter._id.$in.includes(row._id))
            && (!filter.type || row.type === filter.type) && (!filter.active || row.active);
    }), fields => reads.push(fields)) };
    const linkStore = {
        find: filter => query(() => filter._id ? rows.filter(l => filter._id.$in.includes(l._id))
            : rows.filter(l => l.active === true || l.rebuildDelete === true)),
        db: { async transaction(fn) { assert.ok(unlink, 'unexpected transaction'); effect('settle'); await fn({}); } },
        updateOne: async () => assert.fail('unexpected link write'),
        deleteMany: async () => assert.fail('unexpected link deletion'),
    };
    t.mock.method(Link.collection, 'find', filter => ({ toArray: async () => rows.filter(row =>
        row.portalNode === String(filter.portalNode) && row._id !== String(filter._id?.$ne)
        && row.active === true && row.rebuildDelete !== true && row.lifecycle == null && row.geoRouting?.enabled !== true) }));
    const service = createRebuildService({
        Node, Link: linkStore,
        State: { find: filter => query(() => states.filter(row => filter.node.$in.includes(row.node))) },
        sync: { async _getUsersForNode(node) { userReads.push(node._id); return structuredClone(usersByNode.get(node._id) || []); } },
        env, locks,
        cache: { async invalidateAllSubscriptions() { effect('invalidate'); } },
        assertNoRelayAccountIntent: async () => {},
        connect: node => {
            assert.ok(owner, 'stock Apply owner must cover profile reads as well as writes');
            connections.push(node._id);
            if (probeTransport && node._id === probeTransport.nodeId) return createTransport(node, probeTransport.SSH);
            return { close() {}, requireSupportedCore: async () => '26.11.9',
                read: async profile => { onProfileRead?.(); return structuredClone(profiles.get(`${node._id}:${profile}`)); },
                async checkActivation(options) { onActivation?.(options); },
                async stagePair() { effect('stage', node._id); assert.ok(unlink, 'unexpected stage'); },
                async putPair(pair) {
                    effect('put', node._id); assert.ok(unlink, 'unexpected put');
                    for (const p of pair) profiles.set(`${node._id}:${p.profile}`, structuredClone(p.config));
                } };
        },
    });
    const app = express();
    const admin = panelAdminFixture('fixture-admin');
    admin.mockLookup(t);
    const session = { ...admin.session }, csrf = issuePanelCsrfToken({ session });
    app.use(express.json(), i18nMiddleware, (req, res, next) => {
        if (!unlink) req.apiKey = { scopes: ['nodes:write'] };
        else if (req.get('x-csrf-token') !== 'anonymous') Object.assign(req, { session, sessionID: 'fixture-session' });
        next();
    });
    const router = routerForRebuild({ service, Node, Link: unlink && !useDraftModel ? linkStore : Link, env });
    if (unlink) app.use('/api/cascade', require('../../middleware/auth'), router);
    else app.use('/api/cascade', router);
    function request(path, input, lang = 'en', method = 'POST', token = csrf) {
        const body = JSON.stringify(input);
        return new Promise(resolve => {
            const req = new IncomingMessage(new Socket());
            Object.assign(req, { url: `/api/cascade${path}`, method, complete: true,
                headers: { host: 'panel.fixture', origin: 'http://panel.fixture', 'x-csrf-token': token,
                    'accept-language': lang, 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(body)) } });
            req.push(body); req.push(null);
            const res = new ServerResponse(req);
            res.end = bytes => resolve({ status: res.statusCode, body: String(bytes).startsWith('{') ? JSON.parse(bytes) : String(bytes) });
            app(req, res);
        });
    }
    return { inventory, hyCard, rows, states, reads, operations, connections, service, request, onRead(fn) { onProfileRead = fn; },
        useProbeTransport(nodeId, SSH) { probeTransport = { nodeId, SSH }; },
        env, profiles, users, userReads, extraPortal, onActivation(fn) { onActivation = fn; }, get owner() { return owner; },
        preview: (linkId = anchor, lang, remove) => request('/rebuild/preview',
            remove ? { linkId, remove } : { linkId, remove, xrayVersion: '99.9.9' }, lang),
        apply: (expectedPreview, lang) => request('/topology/deploy', { linkId: anchor, expectedPreview }, lang) };
}
test('mounted follow-up Preview identifies a still-connected peer it cannot reach by SSH, without business writes', async t => {
    const f = fixture(t, 'forward', true);
    f.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    const before = structuredClone(f.profiles);
    const beforeRows = structuredClone(f.rows);
    const url = '/rebuild/preview';
    const selected = { nodeId: target };
    const healthy = await f.request(url, selected);
    assert.equal(healthy.status, 200);
    assert.deepEqual(healthy.body.nodes.map(n => n.nodeId), [source, target]);
    f.useProbeTransport(source, class {
        async connect() { throw Object.assign(new Error('/private/transport'), { level: 'client-timeout' }); }
        exec() { assert.fail('no SSH command before a connection'); }
    });
    assert.deepEqual(await f.request(url, selected, 'ru'), {
        status: 409, body: { error: { code: 'REBUILD_COMPONENT_SSH_UNAVAILABLE', nodeId: source } },
    });
    const error = (await f.preview(anchor, 'ru')).body.error;
    assert.deepEqual(error, { code: 'REBUILD_XRAY_VERSION_UNKNOWN', sshFailure: { nodeId: source, nodeName: 'Portal A', removeHint: true },
        message: 'Сервер «Portal A» недоступен для панели (SSH не отвечает). Проверьте сервер или удалите связь кнопкой «Удалить недоступный»' });
    assert.deepEqual((await f.preview(anchor, 'ru', true)).body.error, error);
    f.env.C3_REBUILD_REMOVE_UNREACHABLE = '0';
    assert.deepEqual((await f.preview(anchor, 'ru')).body.error.sshFailure, { nodeId: source, nodeName: 'Portal A' });
    f.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    f.inventory[0].name = 'private <server>\n/path';
    const sanitized = (await f.preview(anchor, 'zh')).body.error;
    assert.deepEqual(sanitized.sshFailure, { nodeId: source, removeHint: true });
    assert.doesNotMatch(JSON.stringify(sanitized), /private|\/path|<server>/);
    f.inventory[0].name = 'Portal A';
    const apply = await f.request('/topology/deploy', { ...selected, expectedPreview: healthy.body.previewId }, 'ru');
    assert.equal(apply.status, 409);
    assert.deepEqual(apply.body.error.sshFailure, { nodeId: source, nodeName: 'Portal A' });
    assert.doesNotMatch(apply.body.error.message, /Удалить недоступный/);
    for (const [connect, exec, code] of [
        [async () => {}, async () => ({ code: 0, stdout: 'not an Xray version' }), 'REBUILD_XRAY_VERSION_UNKNOWN'],
        [async () => {}, async () => ({ code: 0, stdout: 'Xray 25.9.10' }), 'REBUILD_XRAY_VERSION_TOO_OLD'],
        [async () => {}, async () => { throw Object.assign(new Error('/private/exec'), { code: 'ETIMEDOUT', syscall: 'connect' }); }, 'REBUILD_XRAY_VERSION_UNKNOWN'],
        [async () => { throw Object.assign(new Error('/private/auth'), { level: 'client-authentication' }); }, null, 'REBUILD_XRAY_VERSION_UNKNOWN'],
        [async () => { throw Object.assign(new Error('/private/pin'), { code: 'SSH_HOST_KEY_MISMATCH' }); }, null, 'REBUILD_XRAY_VERSION_UNKNOWN'],
    ]) {
        f.useProbeTransport(source, class { connect = connect; exec = exec; disconnect() {} });
        assert.deepEqual(await f.request(url, selected), { status: 409, body: { error: { code, message: copy(code, 'en') } } });
    }
    assert.deepEqual(f.profiles, before);
    assert.deepEqual(f.rows, beforeRows);
    assert.deepEqual(f.operations, []);
    assert.equal(f.owner, undefined);
});

test('mounted draft role copy and allowlisted error projection in RU/EN/ZH', async t => {
    const f = fixture(t, 'forward', true, true);
    const body = { portalNodeId: exit, bridgeNodeId: source };
    for (const [lang, message] of [
        ['ru-RU', 'Связь должна идти от портала или релея к релею или шлюзу. Поменяйте начало и конец местами'],
        ['en', 'Links must go from a portal or relay to a relay or gateway. Swap the source and destination'],
        ['zh', '链路必须从入口或中继指向中继或网关。请交换起点和终点'],
    ]) assert.deepEqual(await f.request('/links', body, lang), { status: 409, body: { error: { code: 'REBUILD_INVALID_EDGE_ROLE', message } } });
    assert.equal((await f.request('/links', body, 'ru', 'POST', 'anonymous')).status, 401);
    assert.equal((await f.request('/links', body, 'ru', 'POST', 'wrong')).status, 403);
    const marker = 'REBUILD_PRIVATE_SENTINEL';
    let code;
    t.mock.method(f.service, 'execute', async () => {
        throw Object.assign(new Error(marker), { code, nodeId: source, sshFailure: { nodeId: source, nodeName: marker, removeHint: true }, stderr: marker });
    });
    for (code of [marker, 'constructor', 'REBUILD_COMPONENT_SSH_UNAVAILABLE', 'REBUILD_XRAY_VERSION_UNKNOWN']) {
        const expected = code === 'REBUILD_XRAY_VERSION_UNKNOWN' ? code : 'REBUILD_FAILED';
        assert.deepEqual(await f.request('/rebuild/preview', { linkId: anchor }),
            { status: 409, body: { error: { code: expected, message: copy(expected, 'en') } } });
    }
    assert.deepEqual(f.connections, []);
    assert.deepEqual(f.operations, []);
    assert.equal(f.owner, undefined);
});

test('mounted node Preview/Apply scopes the stock writer after an isolated link is unlinked', async t => {
    const f = fixture(t, 'forward', true);
    const preview = '/rebuild/preview', deploy = '/topology/deploy';
    const refused = async (path, input, status, code, ...options) => {
        const result = await f.request(path, input, ...options);
        assert.equal(result.status, status, JSON.stringify(result.body));
        if (code) assert.equal(result.body.error?.code, code);
        assert.deepEqual(f.operations, []);
        assert.equal(f.owner, undefined);
    };
    async function checked() {
        const { status, body } = await f.request(preview, { nodeId: target });
        assert.equal(status, 200, JSON.stringify(body));
        assert.match(body.previewId, /^[a-f0-9]{128}$/);
        assert.deepEqual(f.operations, []);
        assert.equal(f.owner, undefined);
        return body;
    }
    await refused(preview, { nodeId: target }, 409, 'REBUILD_NODE_SELECTION_DISABLED');
    assert.deepEqual(f.connections.splice(0), [source, target]); // read-only client-change census
    f.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    await refused(preview, { nodeId: target }, 403, undefined, 'en', 'POST', 'wrong');
    await refused(preview, { nodeId: target }, 401, undefined, 'en', 'POST', 'anonymous');
    for (const extra of [{ linkId: anchor }, { domainLinkId: null }, { remove: true }]) {
        await refused(preview, { nodeId: target, ...extra }, 400, 'REBUILD_INVALID_REQUEST');
    }
    await refused(preview, { nodeId: `${target}\n` }, 400, 'REBUILD_INVALID_REQUEST');
    await refused(deploy, { nodeId: target }, 428, 'REBUILD_PREVIEW_REQUIRED');
    await refused('/chain/deploy', { nodeId: target }, 400, 'REBUILD_INVALID_REQUEST');
    await refused(`/links/${anchor}`, { nodeId: target }, 400, 'REBUILD_INVALID_REQUEST', 'en', 'DELETE');
    assert.deepEqual(f.connections, []);

    const connected = await checked(); // Active mKCP component, selected by its listener.
    assert.equal(connected.allowed, true);
    assert.deepEqual(connected.nodes.map(n => n.nodeId), [source, target]);
    await refused(deploy, { nodeId: source, expectedPreview: connected.previewId }, 409, 'REBUILD_PREVIEW_CHANGED');
    await refused(deploy, { linkId: anchor, expectedPreview: connected.previewId }, 409, 'REBUILD_PREVIEW_CHANGED');
    const fromLink = await f.preview();
    assert.equal(fromLink.status, 200);
    await refused(deploy, { nodeId: target, expectedPreview: fromLink.body.previewId }, 409, 'REBUILD_PREVIEW_CHANGED');
    // Row drift must also be caught when it does not change the node roster.
    f.onRead(() => { f.onRead(undefined); f.rows[0].tunnelPort++; });
    await refused(deploy, { nodeId: target, expectedPreview: connected.previewId }, 409, 'REBUILD_LINK_CHANGED');
    f.rows[0].tunnelPort--;
    f.rows[0].rebuildDelete = true;
    await refused(preview, { nodeId: target }, 409, 'REBUILD_CONFLICTING_LINK_LIFECYCLE');
    delete f.rows[0].rebuildDelete;

    // Model the acknowledged panel-only unlink, leaving both host files intact.
    const [unlinked] = f.rows.splice(0, 1);
    const untouchedLink = structuredClone(f.rows[0]);
    await refused(deploy, { nodeId: target, expectedPreview: connected.previewId }, 409, 'REBUILD_LINK_CHANGED');
    f.connections.length = f.userReads.length = 0;
    const before = structuredClone(f.profiles);
    const survivor = await checked();
    assert.equal(survivor.allowed, true);
    assert.deepEqual(survivor.nodes.map(n => n.nodeId), [target]);
    assert.deepEqual(f.profiles, before);
    const apply = { nodeId: target, expectedPreview: survivor.previewId };
    delete f.env.C3_REBUILD_REMOVE_UNREACHABLE;
    await refused(deploy, apply, 409, 'REBUILD_NODE_SELECTION_DISABLED');
    f.env.C3_REBUILD_REMOVE_UNREACHABLE = '1';
    const main = f.profiles.get(`${target}:main`);
    const client = main.inbounds.find(i => i.settings?.clients?.some(c => c.id === f.users[0].xrayUuid));
    assert.ok(client);
    client.port++;
    assert.equal((await checked()).allowed, false);
    await refused(deploy, apply, 409, 'REBUILD_CLIENT_CHANGE');
    client.port--;

    f.onActivation(options => {
        assert.equal(options.readOnly, true);
        assert.equal(options.reattestRuntime, false);
        f.rows.push(unlinked);
    });
    await refused(deploy, apply, 409, 'REBUILD_LINK_CHANGED');
    f.onActivation(undefined);
    f.rows.pop();
    const result = await f.request(deploy, apply);
    assert.equal(result.status, 200, JSON.stringify(result.body));
    assert.equal(result.body.previewId, survivor.previewId);
    assert.equal(result.body.status, 'succeeded');
    assert.deepEqual(f.operations, [['stage', target], ['put', target], ['settle'], ['invalidate']]);
    assert.ok(f.connections.length > 0 && f.connections.every(nodeId => nodeId === target));
    assert.deepEqual(f.userReads, f.connections);
    assert.deepEqual(f.profiles.get(`${target}:main`).inbounds.find(i => i.tag === client.tag), client);
    assert.notDeepEqual(f.profiles.get(`${target}:main`), before.get(`${target}:main`));
    for (const nodeId of [source, exit, f.extraPortal]) for (const profile of ['main', 'bridge']) {
        assert.deepEqual(f.profiles.get(`${nodeId}:${profile}`), before.get(`${nodeId}:${profile}`));
    }
    assert.deepEqual(f.rows, [untouchedLink]);
    assert.equal(f.owner, undefined);
});

const expectDenied = (reply, code) => {
    assert.equal(reply.status, 409);
    assert.deepEqual(Object.keys(reply.body), ['error']);
    assert.equal(reply.body.error.code, code);
    assert.ok(reply.body.error.message);
    return reply.body.error;
};

test('mounted Preview reports every failed endpoint of desired sibling links, never exposes malformed input or a token', async t => {
    const f = fixture(t);
    delete f.inventory[0].xrayVersion;
    f.inventory[0].name = '<script>fixture()</script>';
    f.inventory[1].xrayVersion = '26.3.27';
    const error = expectDenied(await f.preview(downstream, 'ru-RU'), 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED');
    assert.deepEqual(error.issues.map(i => [i.nodeId, i.nodeName, i.version, i.reason]), [
        [source, source, null, 'unknown'], [target, 'Мост 乙', '26.3.27', 'too_old'],
    ]);
    assert.match(error.message, /Нода Мост 乙: Xray 26\.3\.27, для mKCP нужен 26\.6\.1\+/);
    for (const malformed of ['Xray 99.9.9', '26.6.1-rc.1', '26.6.1\n', '26.06.1', ' 27.1.1', 27, null, '26.13.1']) {
        f.inventory[0].xrayVersion = malformed;
        const refusal = expectDenied(await f.preview(anchor, 'zh-CN'), 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED');
        assert.equal(refusal.issues[0].version, null);
        assert.match(refusal.message, /节点.*需要 Xray 26\.6\.1/);
    }
    assert.deepEqual(f.connections, []);
    assert.deepEqual(f.operations, []);
});

test('Apply recomputes and binds the stored versions even when the generated profiles do not change', async t => {
    const f = fixture(t);
    const { status, body } = await f.preview();
    assert.equal(status, 200);
    assert.equal(body.allowed, true);
    assert.match(body.previewId, /^[a-f0-9]{128}$/);
    f.connections.length = 0;
    f.inventory[0].xrayVersion = '26.6.0';
    assert.equal(expectDenied(await f.apply(body.previewId), 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED').issues[0].version, '26.6.0');
    assert.deepEqual(f.connections, []);
    f.inventory[0].xrayVersion = '26.6.2';
    const stale = expectDenied(await f.apply(body.previewId), 'REBUILD_PREVIEW_CHANGED');
    assert.match(stale.message, /Run Preview again/);
    assert.deepEqual(f.operations, []);
});

test('in-flight health drift is reread before staging, and removing an unsupported mKCP link is not gated', async t => {
    const f = fixture(t);
    const initial = await f.preview();
    assert.equal(initial.status, 200);
    assert.equal(initial.body.allowed, true);
    f.onRead(() => { f.inventory[1].xrayVersion = '26.3.27'; });
    expectDenied(await f.apply(initial.body.previewId), 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED');
    assert.deepEqual(f.operations, []);
    f.onRead(undefined);
    const invalid = await f.request('/rebuild/preview', { linkId: anchor, remove: true, xrayVersion: '99.9.9' });
    assert.equal(invalid.status, 400);
    assert.equal(invalid.body.error.code, 'REBUILD_INVALID_REQUEST');
    const remove = await f.preview(anchor, 'en', true);
    assert.equal(remove.status, 200);
    assert.equal(remove.body.allowed, true);
});

for (const mode of ['forward', 'reverse']) test(`${mode} UDP ownership: same-host Hysteria only, primary/alternate/range, checked again on Apply`, async t => {
    const f = fixture(t, mode);
    f.hyCard.portConfigs = [{ port, enabled: false, portRange: '40000-40200' }];
    const preview = await f.preview();
    assert.equal(preview.status, 200);
    assert.ok(preview.body.allowed);
    f.connections.length = 0;
    f.hyCard.portRange = '40123-40124';
    const reply = expectDenied(await f.apply(preview.body.previewId, 'ru'), 'REBUILD_KCP_UDP_PORT_CONFLICT');
    assert.deepEqual(reply.issues.map(i => [i.nodeId, i.port, i.ownerId, i.reason]),
        [[mode === 'reverse' ? source : target, port, hy, 'hysteria_hop_range']]);
    assert.deepEqual(f.connections, []);
    f.hyCard.portRange = '';
    f.hyCard.portConfigs[0].enabled = true;
    assert.equal(expectDenied(await f.preview(), 'REBUILD_KCP_UDP_PORT_CONFLICT').issues[0].reason, 'hysteria_port');
    f.hyCard.portConfigs = [];
    f.hyCard.port = port;
    expectDenied(await f.preview(), 'REBUILD_KCP_UDP_PORT_CONFLICT');
    f.hyCard.ip = f.inventory[mode === 'reverse' ? 1 : 0].ip;
    assert.equal((await f.preview()).status, 200);
    assert.deepEqual(f.operations, []);
});


test('a working mKCP field drifting after the desired snapshot cannot stage any profile', async t => {
    const f = fixture(t);
    const preview = await f.preview();
    assert.equal(preview.status, 200);
    f.onRead(() => { f.rows[0].kcpMtu = 1300; });
    const result = await f.apply(preview.body.previewId);
    assert.deepEqual(result, { status: 409, body: { error: { code: 'REBUILD_LINK_CHANGED', message: copy('REBUILD_LINK_CHANGED', 'en') } } });
    assert.deepEqual(f.operations, []);
});

test('mKCP cannot use an installed relay’s reserved L2TP or TPROXY UDP port', async t => {
    const f = fixture(t);
    f.states.push({ node: target, status: 'installed', desiredState: 'installed', tproxyPort: port });
    for (const reserved of [port, 500, 4500, 1701]) {
        f.rows[0].tunnelPort = reserved;
        const error = expectDenied(await f.preview(), 'REBUILD_KCP_UDP_PORT_CONFLICT');
        assert.deepEqual(error.issues.map(x => [x.nodeId, x.port, x.reason]), [[target, reserved, 'l2tp_reserved']]);
    }
    assert.deepEqual(f.connections, []);
});


const listenerCode = 'REBUILD_L2TP_KCP_LISTENER_UNSUPPORTED';
const directState = node => ({ node, status: 'installed', desiredState: 'installed', tproxyPort: 41000,
    rebuildInstallToken: '00000000-0000-4000-8000-000000000001' });

for (const mode of ['forward', 'reverse']) test(`${mode}: refuse an installed DIRECT mKCP listener before draft save, Preview or Apply`, async t => {
    const f = fixture(t, mode);
    if (mode === 'reverse') {
        delete f.rows[0].tunnelTransport;
        f.rows[1].tunnelTransport = 'kcp';
    }
    const link = f.rows[mode === 'reverse' ? 1 : 0];
    const initial = await f.preview(); // uninstalled relay is still allowed to use mKCP
    assert.equal(initial.body.allowed, true);
    f.connections.length = 0;
    f.states.push(directState(target));
    const save = t.mock.method(Link.prototype, 'save', async () => assert.fail('unexpected draft write'));
    const draft = { name: 'fixture mKCP', mode, tunnelTransport: 'kcp', tunnelSecurity: 'none', autoDeploy: true,
        portalNodeId: link.portalNode, bridgeNodeId: link.bridgeNode, tunnelPort: link.tunnelPort };
    const ru = expectDenied(await f.request('/links', draft, 'ru-RU'), listenerCode);
    assert.match(ru.message, /Мост 乙.*mKCP.*L2TP/);
    t.mock.method(Link, 'findById', () => ({ select: async () => new Link({ ...link, name: 'saved fixture' }) }));
    expectDenied(await f.request(`/links/${link._id}`, { kcpTti: 40 }, 'en', 'PUT'), listenerCode);
    const en = expectDenied(await f.preview(anchor, 'en'), listenerCode);
    assert.match(en.message, /Мост 乙.*L2TP.*mKCP listener/);
    assert.equal(en.issues[0].nodeId, target);
    expectDenied(await f.apply(initial.body.previewId), listenerCode);
    assert.deepEqual([f.connections, f.operations, save.mock.callCount()], [[], [], 0]);
});

test('Apply rechecks DIRECT listener ownership before staging', async t => {
    const f = fixture(t);
    const initial = await f.preview();
    assert.equal(initial.body.allowed, true);
    f.onRead(() => { if (!f.states.length) f.states.push(directState(target)); });
    expectDenied(await f.apply(initial.body.previewId), listenerCode);
    assert.deepEqual(f.operations, []);
});

test('mKCP draft remains allowed when the installed relay only dials or the listener has no DIRECT layout', async t => {
    const f = fixture(t);
    const save = t.mock.method(Link.prototype, 'save', async () => {});
    f.states.push(directState(target));
    const draft = { name: 'fixture mKCP', mode: 'forward', tunnelTransport: 'kcp', tunnelSecurity: 'none',
        portalNodeId: target, bridgeNodeId: exit, tunnelPort: port + 1 };
    assert.equal((await f.request('/links', draft)).body.status, 'saved');
    delete f.states[0].rebuildInstallToken;
    f.states[0].routingMode = 'route-group';
    assert.equal((await f.request('/links', { ...draft, portalNodeId: source, bridgeNodeId: target })).body.status, 'saved');
    assert.equal(save.mock.callCount(), 2);
    assert.deepEqual(f.connections, []);
});

test('an unsupported mKCP draft POST never saves or begins its auto-deploy Preview', async t => {
    const f = fixture(t);
    const save = t.mock.method(Link.prototype, 'save', async () => assert.fail('unexpected draft write'));
    f.inventory[1].xrayVersion = '26.3.27';
    const result = await f.request('/links', { name: 'fixture mKCP', portalNodeId: source, bridgeNodeId: target,
        tunnelPort: port, tunnelTransport: 'kcp', tunnelSecurity: 'none', autoDeploy: true, xrayVersion: '26.11.9' }, 'ru');
    assert.match(expectDenied(result, 'REBUILD_KCP_XRAY_VERSION_UNSUPPORTED').message, /Xray 26\.3\.27/);
    assert.equal(save.mock.callCount(), 0);
    assert.deepEqual(f.connections, []);
});
