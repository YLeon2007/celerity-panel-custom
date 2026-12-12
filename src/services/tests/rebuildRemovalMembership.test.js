'use strict';

const assert = require('node:assert/strict');
const { test, mock } = require('node:test');
const { prepareRemovalMembership } = require('../rebuildRemovalMembership');
const { buildAgentConfig } = require('../buildAgentConfig');
const { managedInboundSha256, publicationField } = require('../rebuildExtraInboundPublication');
const { appliedLink } = require('../rebuildAppliedLink');
const { profileBytes, profileSha256: sha } = require('../rebuildTransport');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const locks = require('../rebuildLocks');

const P = 'a'.repeat(24), R = 'b'.repeat(24), L = 'c'.repeat(24);
const PRIMARY = 'vless-in', DROP = 'vless-extra-1', KEEP = 'vless-extra-2';

function fixture(t, fault, { keepExtra = true, mode = 'reverse' } = {}) {
    const token = 'synthetic-token';
    const extra = (inboundTag, port) => ({ inboundTag, port, security: 'none' });
    const portal = { _id: P, name: 'P', ip: '192.0.2.1', port: 443, active: true, type: 'xray', cascadeRole: 'portal',
        xray: { security: 'none', agentToken: token, extraInbounds: keepExtra ? [extra(KEEP, 9443)] : [] } };
    const relay = { _id: R, name: 'R', ip: '192.0.2.2', port: 10443, active: true, type: 'xray', cascadeRole: 'relay',
        xray: { security: 'none' } };
    const uuid = '12345678-1234-4234-9234-123456789012';
    const link = { _id: L, portalNode: P, bridgeNode: R, active: true, tunnelPort: 24567, tunnelUuid: uuid,
        mode, tunnelTransport: 'tcp', tunnelEncryption: 'none', rebuildApplyEpoch: '1'.repeat(32) };
    const oldCard = { ...portal, xray: { ...portal.xray, extraInbounds: [extra(DROP, 8443), ...portal.xray.extraInbounds] } };
    const render = (card, links) => composeRebuildProfiles({ nodes: [card, relay], links,
        affectedNodeIds: [P, R], usersByNode: new Map([[P, [{ userId: 'alice', xrayUuid: uuid }]]]) });
    const preimages = render(oldCard, [link]), linkedCandidates = render(portal, [link]), candidates = render(portal, []);
    const main = rows => rows.find(row => row.nodeId === P && row.profile === 'main').config;
    const before = main(preimages), after = main(candidates);
    const dropped = before.inbounds.find(row => row.tag === DROP);
    const { sniffing, ...removed } = dropped;
    let published = portal[publicationField] = { v: 1, ip: portal.ip,
        extras: before.inbounds.filter(row => [DROP, KEEP].includes(row.tag)).map(row => ({
            tag: row.tag, client: { port: row.port, security: 'none' }, endpoint: { ip: portal.ip },
            inboundSha256: managedInboundSha256(row),
        })) };
    link.rebuildAppliedMainSha256 = sha(profileBytes(before));
    link.rebuildApplied = appliedLink(link);
    const slot = (id, profile) => `${id}:${profile}`;
    const files = new Map(preimages.map(({ nodeId, profile, config }) => [slot(nodeId, profile), config]));
    const pin = (id, profile) => [sha(profileBytes(files.get(slot(id, profile)))), ['1', '2', '3']];
    const write = pair => pair.forEach(({ nodeId, profile, config }) => files.set(slot(nodeId, profile), config));

    let agentBytes = Buffer.from(JSON.stringify(buildAgentConfig(oldCard, token, 62080, 61000, true), null, 2));
    let running = true, portalPublished = false, agentPID = 100, retained = false, finished = false;
    const events = [];
    const reader = id => ({ verifyMainConnection: async () => true, mainConnectionIssue: () => undefined,
        checkMainRoutingService: async () => true, read: async profile => files.get(slot(id, profile)),
        async readExact(profile, digest) { assert.equal(digest, pin(id, profile)[0]); return files.get(slot(id, profile)); },
        async observeMain(cmd) {
            let stdout;
            if (cmd.includes('profile-pins-open')) {
                stdout = JSON.stringify((cmd.endsWith('/usr/local/etc/xray/config.json /usr/local/etc/xray-bridge/config.json')
                    ? ['main', 'bridge'] : ['bridge']).map(profile => pin(id, profile)));
            } else if (cmd.includes('writer-fence-drained')) stdout = 'drained\n';
            else if (cmd.includes('sha256sum -- /etc/cc-agent/config.json')) stdout = `${sha(agentBytes)}  /etc/cc-agent/config.json\n`;
            else if (cmd.includes('observe-agent-config-epoch')) {
                assert.equal(running, true);
                const [main, generation] = pin(id, 'main');
                stdout = JSON.stringify({ main, generation, xray: [portalPublished ? 2 : 1, '2'.repeat(32)],
                    agent: [agentPID, '3'.repeat(32), 10], token: sha(token), tls: true, agentConfig: generation,
                    agentConfigPin: { sha256: sha(agentBytes), generation, metadata: [384, 0, 0] },
                    flows: JSON.parse(agentBytes).inbounds.map(({ tag, flow }) => [tag, flow]) });
            } else if (cmd.includes('rebuild-removal-listeners')) stdout = portalPublished && fault === 'socket' ? '' : 'verified\n';
            else assert.fail('Unexpected observer command');
            return { code: 0, stderr: '', stdout };
        },
        async openMembershipWriterFence() { events.push('hold'); return {
            fence: ['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '1', '2', '3', '4', '5'],
            close: async () => { events.push('drain'); },
        }; },
    });
    const writer = {
        bindMembershipWriterFence() { events.push('bind'); },
        async stopMembershipAgent() { events.push('stop'); running = false; if (fault === 'stop') throw Error('lost ACK'); },
        async stagePair() { events.push('stage'); if (fault === 'stage') throw Error('staging failed'); },
        async putPair(pair, onPublication) {
            assert.equal(running, false); onPublication(); events.push('put'); write(pair); portalPublished = true;
            if (fault === 'lost-ack') throw Error('lost SSH reply');
        },
        async putMembershipAgentConfig(config) {
            assert.equal(config.beforeSha256, sha(agentBytes)); events.push('agent-config'); agentBytes = config.after;
        },
        async startMembershipAgent() { events.push('start'); running = true; agentPID++; },
        async restoreMembershipAgent() { events.push('restore'); running = true; agentPID++; },
        async close() { events.push('close'); },
    };
    const db = {}, session = { inTransaction: () => true };
    const Node = { db, async updateOne(filter, change, options) {
        assert.equal(options.session, session); assert.deepEqual(filter[publicationField].$eq, published);
        events.push('settle'); published = change.$set?.[publicationField];
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    }, findOne() { return {
        select() { return this; }, session() { this.inSession = true; return this; },
        read() { return this; }, readConcern() { return this; },
        async lean() {
            if (!this.inSession && fault === 'publication-readback') return { [publicationField]: { stale: true } };
            return published ? { [publicationField]: published } : {};
        },
    }; } };
    const retain = () => { retained = true; }, verify = async () => true;
    t.after(() => owner.mock.restore());
    const owner = mock.method(locks, 'cutoverOwner', fn => fn === retain ? { nonStale: true } : undefined);
    const input = { nodes: [portal, relay], links: [link], desired: [], removed: [link], preimages, candidates, linkedCandidates,
        memberships: [{ nodeId: P, before, after, change: { kind: 'removed', tag: DROP, inbound: removed } }],
        Node, Link: { db }, req: { linkId: L, remove: true }, env: {}, roles: new Map([[P, 'portal'], [R, 'relay']]),
        transports: new Map([[P, writer]]), readers: new Map([[P, reader(P)], [R, reader(R)]]),
        retain, verify, verifyOwner: verify, verifyTrust: verify, bindings: new Map(), states: new Map(),
        readAgentOptions: async () => ({ enabled: false }), sync: {
            _sendAgentRequest: async () => ({ status: 200 }),
            async syncRebuildNodeUsersAfterResume(nodeId, { verifyFence, verifyPayload }) {
                events.push('sync');
                const target = { nodeId, ip: portal.ip, agentPort: 62080, agentTls: true };
                const { id, email } = before.inbounds.find(row => row.tag === PRIMARY).settings.clients[0];
                assert.equal(await verifyFence(target), true);
                assert.equal(await verifyPayload(target, []), false);
                assert.equal(await verifyPayload(target, [{ id, email, flow: '' }]), true);
            },
        },
    };
    return { input, events, session, get running() { return running; }, get retained() { return retained; }, get finished() { return finished; },
        get tags() { return JSON.parse(agentBytes).inbounds.map(row => row.tag); }, get publication() { return published; },
        activate: adapter => adapter.activate({ verify, async publishPeers({ nodeId }) {
            assert.equal(nodeId, P); events.push('peers');
            if (fault !== 'peer') write(candidates.filter(row => row.nodeId === R));
        }, async finish({ mainSha256 }) {
            assert.equal(mainSha256, pin(P, 'main')[0]);
            await adapter.settle(session);
            if (fault === 'commit-ack') throw Error('lost commit ACK');
            await adapter.verifySettled();
            finished = true;
        } }),
    };
}

test('withdraws one published extra with stock agent sync and transactional publication', async t => {
    const f = fixture(t), adapter = await prepareRemovalMembership(f.input);
    assert.match(adapter.binding, /^[a-f0-9]{64}$/);
    assert.deepEqual(adapter.clientPatch, [P, 'removed', DROP, 8443]);
    await assert.rejects(adapter.settle(f.session));
    assert.equal(await f.activate(adapter), 'applied');
    assert.deepEqual(f.tags, [PRIMARY, KEEP]);
    assert.deepEqual(f.events, ['hold', 'bind', 'stop', 'stage', 'put', 'agent-config', 'start', 'sync', 'close', 'drain', 'peers', 'settle']);
    assert.deepEqual(f.publication.extras.map(row => row.tag), [KEEP]);
});

test('removes the last published extra and withdraws a forward link', async t => {
    const f = fixture(t, undefined, { keepExtra: false, mode: 'forward' });
    const adapter = await prepareRemovalMembership(f.input);
    assert.equal(await f.activate(adapter), 'applied');
    assert.deepEqual(f.tags, [PRIMARY]);
    assert.equal(f.publication, undefined);
});

test('rejects absent publication, a wrong link, an unproved linked profile and changes to a retained listener', async t => {
    const f = fixture(t);
    for (const change of [
        { memberships: [] },
        { nodes: [{ ...f.input.nodes[0], [publicationField]: undefined }, f.input.nodes[1]] },
        { req: { remove: true, linkId: 'd'.repeat(24) } },
        { linkedCandidates: f.input.candidates },
        { candidates: f.input.linkedCandidates },
        { readers: new Map([...f.input.readers, ['unexpected', {}]]) },
        { transports: new Map([...f.input.transports, ['unexpected', f.input.readers.get(R)]]) },
        { verifyOwner: async () => false },
        { candidates: f.input.candidates.map(row => row.nodeId === P && row.profile === 'main'
            ? { ...row, config: { ...row.config, inbounds: row.config.inbounds.filter(i => i.tag !== PRIMARY) } } : row) },
    ]) assert.equal(await prepareRemovalMembership({ ...f.input, ...change }), undefined);
    assert.deepEqual(f.events, []);
});

test('restores and verifies the original agent after failure before pair publication', async t => {
    const f = fixture(t, 'stage'), adapter = await prepareRemovalMembership(f.input);
    assert.equal(await f.activate(adapter), 'not-dispatched');
    assert.deepEqual(f.tags, [PRIMARY, DROP, KEEP]);
    assert.deepEqual(f.events, ['hold', 'bind', 'stop', 'stage', 'restore', 'close', 'drain']);
    assert.equal(f.running, true); assert.equal(f.retained, false);
});

for (const fault of ['lost-ack', 'stop', 'socket', 'peer']) test(`retains ownership after ${fault}`, async t => {
    const f = fixture(t, fault), adapter = await prepareRemovalMembership(f.input);
    await assert.rejects(f.activate(adapter), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN', retryAllowed: false });
    assert.equal(f.retained, true); assert.equal(f.finished, false);
    assert.ok(!f.events.includes('settle') && !f.events.includes('restore'));
    assert.equal(f.events.filter(event => event === 'put').length, Number(fault !== 'stop'));
    assert.deepEqual(f.publication.extras.map(row => row.tag), [DROP, KEEP]);
});

test('a visible publication does not settle an unacknowledged transaction', async t => {
    const f = fixture(t, 'commit-ack'), adapter = await prepareRemovalMembership(f.input);
    await assert.rejects(f.activate(adapter), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN', retryAllowed: false });
    assert.equal(f.retained, true); assert.equal(f.finished, false);
    assert.deepEqual(f.publication.extras.map(row => row.tag), [KEEP]);
});

test('publication must also match the majority read after acknowledged commit', async t => {
    const f = fixture(t, 'publication-readback'), adapter = await prepareRemovalMembership(f.input);
    await assert.rejects(f.activate(adapter), { code: 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN', retryAllowed: false });
    assert.equal(f.retained, true); assert.equal(f.finished, false);
});