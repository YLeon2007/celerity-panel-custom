'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { appliedLink } = require('./rebuildAppliedLink');
const { matchesMembership, proveManagedMembership } = require('./rebuildClientChanges');
const { describeExtraNaming, exactExtraRows, matchesExtraReceipt, prepareExtraPublication, publicationField, subscriberTag }
    = require('./rebuildExtraInboundPublication');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { observeMain } = require('./rebuildMainAuthority');
const { agentConfigSuccessor, digest, observeProfilePins } = require('./rebuildOrdinaryLifecycle');
const { activateOrdinaryMembership } = require('./rebuildOrdinaryMembershipApply');
const { membershipWriterDrained } = require('./rebuildMembershipWriterFence');
const { hasObservedScopedTransit } = require('./rebuildPreviewExitImpact');
const { egressTag, ingressTag } = require('../modules/relay-l2tp/services/rebuildTopologyComposer');
const { xrayListenerProtocols } = require('../utils/cascadeTransport');
const { profileBytes } = require('./rebuildTransport');
const locks = require('./rebuildLocks');

const profiles = ['main', 'bridge'];
const writerMethods = ['bindMembershipWriterFence', 'stopMembershipAgent', 'stagePair', 'putPair',
    'putMembershipAgentConfig', 'startMembershipAgent', 'restoreMembershipAgent', 'close'];
const sha = value => typeof value === 'string' && /^[0-9a-f]{64}(?![\s\S])/.test(value);
const id = value => String(value);
const objectId = value => /^[0-9a-f]{24}(?![\s\S])/.test(value);
const port = value => Number.isInteger(value) && value >= 1 && value <= 65535;
const failure = (code = 'REBUILD_PREVIEW_CHANGED') => Object.assign(new Error(code), { code });
const need = (condition, code) => { if (!condition) throw failure(code); };
const unknown = () => Object.assign(failure('REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN'), {
    remoteOutcomeUncertain: true, retryAllowed: false,
});
const managedInbounds = config => config.inbounds.filter(row => subscriberTag(row.tag));
const api = config => [config.api, config.inbounds.filter(row => row.tag === 'API_INBOUND')];

function withdrawsAppliedEdge(edge, linked, next) {
    const id = String(edge._id), { mode, port, protocol, uuid } = edge.rebuildApplied;
    const reverse = mode === 'reverse';
    const listener = reverse ? `rebuild-rp-conn-${id.slice(-8)}` : ingressTag({ id, mode });
    const dialer = reverse ? `rebuild-rp-dial-${id.slice(-8)}` : egressTag({ id, mode });
    const profilesAt = (graph, node) => [...graph.get(String(node)).values()];
    const receive = profilesAt(linked, edge.rebuildApplied.listener).flatMap(config => config.inbounds)
        .filter(row => row.tag === listener);
    const dial = profilesAt(linked, reverse ? edge.bridgeNode : edge.portalNode).flatMap(config => config.outbounds)
        .filter(row => row.tag === dialer);
    if (receive.length !== 1 || receive[0].port !== port || receive[0].protocol !== protocol ||
        receive[0].settings?.clients?.length !== 1 || receive[0].settings.clients[0].id !== uuid ||
        dial.length !== 1 || dial[0].protocol !== protocol) return false;
    const tags = new Set([listener, dialer, ingressTag({ id, mode }), egressTag({ id, mode })]);
    return [...next.values()].every(pair => [...pair.values()].every(config =>
        [...config.inbounds, ...config.outbounds].every(row => !tags.has(row.tag)) &&
        (config.routing?.rules ?? []).every(rule => !tags.has(rule.outboundTag) && !rule.inboundTag?.some(tag => tags.has(tag)))));
}

function readProfiles(rows, ids) {
    need(Array.isArray(rows) && rows.length === ids.length * 2);
    const byNode = new Map(ids.map(nodeId => [nodeId, new Map()]));
    for (const { nodeId, profile, config, publishedKeyMismatch, publishedKeyMismatchTags } of rows) {
        const pair = byNode.get(nodeId);
        need(pair && profiles.includes(profile) && !pair.has(profile) && Array.isArray(config?.inbounds) &&
            Array.isArray(config.outbounds) && config.inbounds.every(row => typeof row?.tag === 'string') &&
            !publishedKeyMismatch && !publishedKeyMismatchTags?.length &&
            new Set(config.inbounds.map(row => row.tag)).size === config.inbounds.length);
        pair.set(profile, structuredClone(config));
    }
    return byNode;
}

// Same host and network namespace as the independently observed MAIN PID.
// Inspect both address families. A foreign or shared listener is a refusal.
const listenerProbe = String.raw`import os, sys
# rebuild-removal-listeners
try:
    pid, dropped, present, *retained = sys.argv[1:]
    proc = '/proc/' + pid
    def birth():
        with open(proc + '/stat', 'rb') as f:
            return f.read(4096).rsplit(b') ', 1)[1].split()[19]
    def net():
        return os.stat(proc + '/ns/net').st_ino
    initial = birth(), net()
    assert initial[1] == os.stat('/proc/self/ns/net').st_ino
    required = {int(value) for value in retained}
    dropped = int(dropped)
    if present == '1':
        required.add(dropped)
    observed = {p: [] for p in required | {dropped}}
    for family in ('tcp', 'tcp6'):
        with open('/proc/net/' + family) as f:
            next(f)
            for line in f:
                fields = line.split()
                local = int(fields[1].rsplit(':', 1)[1], 16)
                if local in observed and fields[3] == '0A':
                    observed[local].append('socket:[' + fields[9] + ']')
    owned = set()
    for fd in os.scandir(proc + '/fd'):
        try:
            owned.add(os.readlink(fd.path))
        except FileNotFoundError:
            pass
    assert all(observed[p] and all(s in owned for s in observed[p]) for p in required)
    assert present == '1' or not observed[dropped]
    assert initial == (birth(), net())
    print('verified')
except Exception:
    sys.exit(70)
`;
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;

async function verifyListeners(reader, runtime, dropped, retained, before) {
    const pid = runtime.xray?.[0];
    need(Number.isSafeInteger(pid) && pid > 0);
    const command = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(listenerProbe)} ` +
        [pid, dropped, Number(before), ...retained].join(' ');
    const reply = await reader.observeMain(command);
    need(reply?.code === 0 && reply.stdout === 'verified\n' && reply.stderr === '', 'REBUILD_READBACK_MISMATCH');
}

// The service supplies both stock compositions under one frozen inventory:
// linkedCandidates keeps the applied edge, candidates removes it. Both use
// the saved cards and the same users, keys, trust and composer options. The
// installed MAIN itself provides the deleted inbound, never a guessed draft.
// Readers are separate, attested MAIN transports. The caller owns disposal
// and the confirmed lock (allowStaleUnlock:false) through commit readback.
async function prepareRemovalMembership({ nodes, links, desired, removed, preimages, candidates, memberships, transports,
    Node, Link, verify, retain, env, bindings, states, roles, req, linkedCandidates, readers,
    authority, verifyOwner, verifyTrust, sync, readAgentOptions, removal } = {}) {
    try {
        need(req?.remove === true && objectId(req.linkId) && env && Node?.db && Node.db === Link?.db &&
            [verify, retain, verifyOwner, verifyTrust, readAgentOptions, sync?._sendAgentRequest,
                sync?.syncRebuildNodeUsersAfterResume].every(fn => typeof fn === 'function'));
        need(Array.isArray(nodes) && nodes.length >= 2 && nodes.length <= 128 && Array.isArray(links) && links.length <= 128 &&
            removed?.length === 1 && memberships?.length === 1);
        const ids = nodes.map(card => id(card._id)).sort();
        need(new Set(ids).size === ids.length && ids.every(objectId));
        const [edge] = removed;
        const nodeId = memberships[0].nodeId, source = id(edge.portalNode), peer = id(edge.bridgeNode);
        const firstHop = source === nodeId && roles.get(peer) === 'relay';
        need(id(edge._id) === req.linkId && roles.get(nodeId) === 'portal' && ids.includes(nodeId) &&
            source !== peer && ids.includes(source) && ids.includes(peer) && !states.has(nodeId) && !bindings.has(nodeId));
        need(new Set(links.map(row => id(row._id))).size === links.length &&
            equal(links.find(row => id(row._id) === req.linkId), edge) &&
            equal(desired, links.filter(row => id(row._id) !== req.linkId)) &&
            links.every(row => objectId(id(row._id)) && ids.includes(id(row.portalNode)) && ids.includes(id(row.bridgeNode)) &&
                row.active === true && row.rebuildDelete !== true && row.lifecycle == null &&
                (row.tunnelTransport ?? 'tcp') === 'tcp' && ['forward', 'reverse'].includes(row.rebuildApplied?.mode) &&
                equal(row.rebuildApplied, appliedLink(row)) && port(row.tunnelPort) &&
                typeof row.rebuildApplyEpoch === 'string' && /^[0-9a-f]{32}(?![\s\S])/.test(row.rebuildApplyEpoch) &&
                sha(row.rebuildAppliedMainSha256)));

        const card = nodes.find(node => id(node._id) === nodeId);
        need(card?.active === true && card.type === 'xray' && card.cascadeRole === 'portal' &&
            (card.useCustomConfig === undefined || card.useCustomConfig === false));
        const primary = card.xray?.inboundTag || 'vless-in', draft = card.xray?.extraInbounds ?? [];
        const prior = exactExtraRows(card), [membership] = memberships;
        const tag = membership.change?.tag;
        const survivors = prior?.filter(row => row.tag !== tag);
        need(membership.nodeId === nodeId && membership.change?.kind === 'removed' && subscriberTag(tag) && tag !== primary &&
            prior?.length === survivors.length + 1 && Array.isArray(draft) &&
            equal(draft.map(row => row.inboundTag), survivors.map(row => row.tag)) && !describeExtraNaming(survivors, draft).length);
        const old = readProfiles(preimages, ids), linked = readProfiles(linkedCandidates, ids), next = readProfiles(candidates, ids);
        need(withdrawsAppliedEdge(edge, linked, next));
        const before = old.get(nodeId).get('main'), after = next.get(nodeId).get('main');
        const oldBridge = old.get(nodeId).get('bridge'), linkedMain = linked.get(nodeId).get('main');
        const inbound = before.inbounds.find(row => row.tag === tag);
        const beforeTags = [primary, ...prior.map(row => row.tag)], nextTags = beforeTags.filter(name => name !== tag);
        // The coordinator reports a normalized display projection. Authenticate
        // the full, unprojected listener using the installed publication below.
        const reported = membership.change.inbound;
        // The installed listener may own one dedicated egress rule. Subtract
        // only the rule authenticated by this removal's observed path. Every
        // other byte must still match the composition with the link intact.
        let membershipBefore = before;
        if (removal?.permitsDropped(nodeId, tag)) {
            need(removal.binding?.removed === req.linkId && removal.releasesAllAppliedPins() === true);
            const rule = removal.droppedRule(nodeId, tag, before);
            need(rule && before.routing.rules.includes(rule));
            membershipBefore = { ...before, routing: { ...before.routing,
                rules: before.routing.rules.filter(row => row !== rule) } };
        } else need(firstHop);
        need(equal(before, membership.before) && equal(after, membership.after) && reported?.tag === inbound?.tag &&
            reported?.port === inbound?.port && reported?.streamSettings?.security === inbound?.streamSettings?.security &&
            prior.every(row => matchesExtraReceipt(row, before.inbounds.find(item => item.tag === row.tag))) &&
            proveManagedMembership({ primaryTag: primary, ip: card.ip, desired: draft, applied: card[publicationField] },
                { kind: 'removed', tag, inbound }) &&
            matchesMembership(membershipBefore, linkedMain, oldBridge, { kind: 'removed', tag, inbound }, primary, new Set(beforeTags)) &&
            equal(managedInbounds(before).map(row => row.tag), beforeTags) && equal(managedInbounds(after).map(row => row.tag), nextTags) &&
            equal(oldBridge, next.get(nodeId).get('bridge')));
        // The post-delete composition can change routing and physical link
        // artifacts. No other subscriber listener, clients, or API can ride along.
        for (const peerId of ids) for (const profile of profiles) {
            const live = old.get(peerId).get(profile), current = linked.get(peerId).get(profile), proposed = next.get(peerId).get(profile);
            const selected = peerId === nodeId && profile === 'main';
            need((selected || equal(live, current)) && equal(api(current), api(proposed)) &&
                equal(managedInbounds(current), managedInbounds(proposed)));
        }
        need(!hasObservedScopedTransit(new Map(ids.map(key => [key, old.get(key).get('main')])), links) &&
            !hasObservedScopedTransit(new Map(ids.map(key => [key, next.get(key).get('main')])), desired));
        const roster = managedInbounds(before);
        need(roster.every(row => row.protocol === 'vless' && port(row.port) && equal(xrayListenerProtocols(row), ['tcp'])) &&
            new Set(roster.map(row => row.port)).size === roster.length &&
            [...after.inbounds, ...oldBridge.inbounds].every(row => row.port !== inbound.port));
        const retainedPorts = roster.filter(row => row.tag !== tag).map(row => row.port);
        const change = { nodeId, added: [], removed: [tag], edited: [] };
        const publication = prepareExtraPublication(card, after, change)?.update;
        need(publication);

        const writer = transports.get(nodeId), reader = readers.get(nodeId);
        const writers = new Set(transports.values());
        need(writerMethods.every(method => typeof writer?.[method] === 'function') &&
            [reader?.openMembershipWriterFence, reader?.read, reader?.checkMainRoutingService].every(fn => typeof fn === 'function') &&
            readers.size === ids.length && ids.every(key => readers.get(key) && !writers.has(readers.get(key))) &&
            new Set(readers.values()).size === ids.length);
        const snapshot = async () => need(await verify() !== false);
        const owner = async () => need(await verifyOwner() !== false, 'REBUILD_LOCK_LOST');
        const trust = async () => {
            need(await verifyTrust() !== false);
            need(await reader.checkMainRoutingService(before) === true);
        };
        const sample = async (peerId, expected) => {
            const transport = readers.get(peerId), pins = await observeProfilePins(transport);
            for (const [index, profile] of profiles.entries())
                need(equal(await transport.readExact(profile, pins[index][0]), expected.get(profile)), 'REBUILD_READBACK_MISMATCH');
            need(equal(pins, await observeProfilePins(transport)), 'REBUILD_READBACK_MISMATCH');
            return pins;
        };
        await owner();
        await snapshot();
        await trust();
        const pins = new Map();
        for (const peerId of ids) pins.set(peerId, await sample(peerId, old.get(peerId)));
        const original = await observeMain(reader, card, true);
        need(equal([original.main, original.generation], pins.get(nodeId)[0]) &&
            equal(original.flows.map(([name]) => name), beforeTags));
        await verifyListeners(reader, original, inbound.port, retainedPorts, true);
        const agentConfig = agentConfigSuccessor(card, change, original, await readAgentOptions(card));
        need(agentConfig);
        const successor = JSON.parse(agentConfig.after).inbounds.map(({ tag: name, flow }) => [name, flow]);
        const validFlows = (rows, config) => rows.every(([name, flow]) => {
            const item = config.inbounds.find(row => row.tag === name);
            return Array.isArray(item?.settings?.clients) && item.settings.clients.every(client => (client.flow ?? '') === flow);
        });
        need(equal(successor.map(([name]) => name), nextTags) && validFlows(original.flows, before) && validFlows(successor, after));
        const nextAgentSha = digest(agentConfig.after);
        const binding = digest(linkSnapshotBytes({ version: 'removal-membership-v1', edge: req.linkId, change,
            authority, publication, pins: [...pins], original, nextAgentSha,
            after: ids.map(key => profiles.map(p => digest(profileBytes(next.get(key).get(p))))) }));
        await snapshot();
        await owner();

        const pair = profiles.map(profile => ({ nodeId, profile, config: next.get(nodeId).get(profile) }));
        const target = { nodeId, ip: card.ip, agentTls: card.xray.agentTls !== false, agentPort: card.xray.agentPort ?? 62080 };
        const verifyProfiles = async includeMain => {
            for (const peerId of ids) {
                const bridgeOnly = peerId === nodeId && !includeMain, pin = pins.get(peerId);
                need(equal(await observeProfilePins(readers.get(peerId), bridgeOnly), bridgeOnly ? pin.slice(1) : pin));
            }
        };
        const verifyOptions = async () => need(agentConfigSuccessor(card, change, original, await readAgentOptions(card))?.after.equals(agentConfig.after));
        const provePortal = async applied => {
            const wanted = applied ? next : old;
            const pairPin = await sample(nodeId, wanted.get(nodeId));
            const runtime = await observeMain(reader, card, true);
            need(equal([runtime.main, runtime.generation], pairPin[0]) &&
                runtime.agentConfigPin.sha256 === (applied ? nextAgentSha : agentConfig.beforeSha256) &&
                equal(runtime.flows, applied ? successor : original.flows));
            if (applied) need(!equal(runtime.xray, original.xray) && !equal(runtime.agent, original.agent));
            await verifyListeners(reader, runtime, inbound.port, retainedPorts, !applied);
            need(equal(await observeMain(reader, card, true), runtime));
        };

        const expectedPublication = publication.$set?.[publicationField];
        const matchesPublication = actual => actual && (expectedPublication === undefined
            ? !Object.hasOwn(actual, publicationField) : equal(actual[publicationField], expectedPublication));
        const readPublication = () => Node.findOne({ _id: card._id }).select(`+${publicationField}`);
        let used = false, committing = false, settled = false, readBack = false;
        return Object.freeze({ binding, nodeId, expectedPublication, clientPatch: [nodeId, 'removed', tag, inbound.port],
            async activate({ publishPeers, finish, verify: verifyCoordinator } = {}) {
                need(!used && req.preview !== true && locks.cutoverOwner(retain)?.nonStale === true &&
                    [publishPeers, finish, verifyCoordinator].every(fn => typeof fn === 'function'), 'REBUILD_LOCK_LOST');
                used = true;
                let fence, drain, stopped = false, stopAttempted = false;
                const verify = async () => { await owner(); await snapshot(); need(await verifyCoordinator() !== false); await owner(); };
                const closeWriter = async () => writer.close();
                const closeFence = async () => {
                    if (fence) await (drain ??= (async () => {
                        await fence.close();
                        need(await membershipWriterDrained(reader, fence.fence), 'REBUILD_MEMBERSHIP_WRITER_UNCONFIRMED');
                    })());
                };
                try {
                    const status = await activateOrdinaryMembership({
                        writer: { ...writer, async stopMembershipAgent() {
                            stopAttempted = true;
                            await writer.stopMembershipAgent();
                            stopped = true;
                        }, async restoreMembershipAgent() {
                            // An unacknowledged Stop can still be in flight.
                            need(stopped, 'REBUILD_MEMBERSHIP_WRITER_UNCONFIRMED');
                            await writer.restoreMembershipAgent();
                        } }, reader, pair, before, observed: original, agentConfig, successor, card, target, sync,
                        // A published portal pair can be out of step with its
                        // peers. Keep the availability-only restart disabled.
                        verify, verifyOwner: owner, owned: () => false, verifyBindings: () => false, verifyTrust: trust, verifyOptions,
                        verifyProfiles, observeMain, observeProfilePins, readMain: () => reader.read('main'), retain,
                        // Exact DELETE also rewrites every peer pair. Mark them
                        // together with the portal, after beforeStop's pinned checks.
                        mainWriteNodeIds: ids,
                        async beforeStop() {
                            fence = await reader.openMembershipWriterFence(owner);
                            writer.bindMembershipWriterFence(fence.fence, verify);
                            await verifyProfiles(true);
                            need(equal(await observeMain(reader, card, true), original));
                            await verifyListeners(reader, original, inbound.port, retainedPorts, true);
                        }, closeWriter, closeReaders: closeFence, settledByFinish: true,
                        async verifyPeers(driftTicket) {
                            await closeFence();
                            await provePortal(true);
                            await verify();
                            for (const peerId of ids) if (peerId !== nodeId)
                                need(equal(await sample(peerId, old.get(peerId)), pins.get(peerId)));
                            need(await publishPeers({ nodeId, driftTicket }) !== false);
                            for (const peerId of ids) if (peerId !== nodeId) await sample(peerId, next.get(peerId));
                            await provePortal(true);
                        }, async finish({ mainSha256 }) {
                            committing = true;
                            try {
                                need(await finish({ mainSha256 }) !== false && readBack);
                                await owner();
                            } finally { committing = false; }
                        },
                    });
                    if (status === 'not-dispatched' && stopAttempted) {
                        await verifyProfiles(true);
                        await provePortal(false);
                        await owner();
                    }
                    return status;
                } catch {
                    retain();
                    throw unknown();
                } finally {
                    if (fence && !drain) {
                        try { await closeWriter(); } catch { /* outcome remains uncertain */ }
                        try { await closeFence(); } catch { /* outcome remains uncertain */ }
                    }
                }
            },
            async settle(session) {
                need(committing && !settled && session?.inTransaction() === true, 'REBUILD_LINK_CHANGED');
                await owner();
                const result = await Node.updateOne({ _id: card._id, active: true, type: 'xray', cascadeRole: 'portal', ip: card.ip,
                    useCustomConfig: { $ne: true }, [publicationField]: { $eq: { v: 1, ip: card.ip, extras: prior }, $exists: true } },
                publication, { session, timestamps: false });
                need(result?.acknowledged === true && result.matchedCount === 1 && result.modifiedCount === 1, 'REBUILD_LINK_CHANGED');
                need(matchesPublication(await readPublication().session(session).lean()), 'REBUILD_LINK_CHANGED');
                await owner();
                settled = true;
            },
            async verifySettled() {
                need(committing && settled && !readBack, 'REBUILD_LINK_CHANGED');
                await owner();
                need(matchesPublication(await readPublication().read('primary').readConcern('majority').lean()),
                    'REBUILD_LINK_CHANGED');
                await owner();
                readBack = true;
            },
        });
    } catch { return undefined; }
}

module.exports = { prepareRemovalMembership };