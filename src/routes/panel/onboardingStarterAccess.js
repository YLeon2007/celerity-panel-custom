'use strict';

const { createHmac, randomBytes, randomUUID } = require('node:crypto');
const axios = require('axios');
const config = require('../../../config');
const HyNode = require('../../models/hyNodeModel');
const HyUser = require('../../models/hyUserModel');
const ServerGroup = require('../../models/serverGroupModel');
const sync = require('../../services/syncService');
const nodeSetup = require('../../services/nodeSetup');
const identity = require('../../services/nodeSetupIdentity');
const cryptoService = require('../../services/cryptoService');
const { buildAgentConfig } = require('../../services/buildAgentConfig');
const { withNodeWriterFence, assertRelaySetupAllowed } = require('../../services/rebuildRelayRoleGuard');
const { withNodes } = require('../../services/rebuildLocks');
const { CONFLICT_CODE, UserIdConflict, withUserCreation, assertNewUserId, insertUser } = require('../../services/hyUserCreation');
const { invalidateNodesCache, invalidateGroupsCache, invalidateUserCache } = require('../../utils/helpers');
const { invalidateOnboardingCache } = require('./helpers');
const tasks = require('./onboardingSetupTask');

const groupName = 'Celerity Primary Access';
const userId = 'admin';
const fields = 'type ip domain port portRange sni cascadeRole role useCustomConfig ssh xray useTlsFiles paths obfs statsPort statsSecret';
const pin = values => createHmac('sha256', config.SESSION_SECRET).update(JSON.stringify(values)).digest('hex');
const validUuid = value => typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![\s\S])/.test(value);
const tokenPattern = /^[A-Za-z0-9_-]{1,128}(?![\s\S])/;
const idOf = row => String(row?._id ?? row);
const hasId = (ids, id) => ids?.some(value => idOf(value) === idOf(id));
const requireAck = ack => { if (ack?.acknowledged !== true) throw tasks.unavailable(); };
const rosterPin = users => pin(users.map(row => JSON.stringify([row.email, row.id, row.flow])).sort());
const attemptDb = async fn => {
    for (let n = 0; n < 3; n++) {
        try { return await fn(); }
        catch (error) { if (n === 2) throw error; }
    }
};

function cardDigest(card, fingerprint) {
    return pin([idOf(card), fingerprint, ...fields.split(' ').map(field => card[field])]);
}

async function readCard(nodeId, canBeActive = false) {
    const card = await tasks.primary(HyNode.findById(nodeId)).lean();
    if (idOf(card) !== nodeId || (!canBeActive && card.active !== false) || card.status !== 'online'
        || (card.cascadeRole ?? 'standalone') !== 'standalone' || card.useCustomConfig || !['xray', 'hysteria'].includes(card.type)) {
        throw tasks.unavailable();
    }
    const bound = await identity.readSetupIdentity(nodeId);
    if (bound.status !== 'pinned' || !bound.pinnedFingerprint) throw tasks.unavailable();
    return { card, receipt: cardDigest(card, bound.pinnedFingerprint) };
}

async function readInstalledCard(nodeId) {
    return (await readCard(nodeId)).receipt;
}

const readUser = () => tasks.primary(HyUser.findOne({ userId })).lean();
const readGroup = () => tasks.primary(ServerGroup.findOne({ name: groupName, active: true })).lean();
const userPin = user => pin([idOf(user), user.userId, user.xrayUuid, user.password, user.subscriptionToken, user.enabled]);

async function prepareGroup(task, verify) {
    const ids = task.nodes.map(node => node.id);
    await verify();
    const group = await ServerGroup.findOneAndUpdate({ name: groupName }, {
        $setOnInsert: { name: groupName, description: 'Created automatically during onboarding.', color: '#6366f1', subscriptionTitle: 'C³ CELERITY' },
        $set: { active: true },
    }, { ...tasks.writing, upsert: true, new: true, setDefaultsOnInsert: true });
    if (!group?._id || idOf(await readGroup()) !== idOf(group)) throw tasks.unavailable();
    await verify();
    requireAck(await HyNode.updateMany({ _id: { $in: ids }, active: false }, { $addToSet: { groups: group._id } }, tasks.writing));
    await verify();
    return group;
}

async function prepareExistingAccess(task, verify) {
    const group = await prepareGroup(task, verify);
    const existing = await readUser();
    if (!existing) throw tasks.unavailable();
    const update = { $set: { enabled: true, username: existing.username || 'Administrator' }, $addToSet: { groups: group._id } };
    // Explicit assignments override groups. Preserve the roster and add
    // only the nodes that the wizard actually installed.
    if (existing.nodes?.length) update.$addToSet.nodes = { $each: task.nodes.map(node => node.id) };
    if (!existing.xrayUuid) update.$set.xrayUuid = randomUUID();
    if (!existing.subscriptionToken) update.$set.subscriptionToken = randomBytes(8).toString('hex');
    const result = await HyUser.updateOne({ _id: existing._id, updatedAt: existing.updatedAt }, update, tasks.writing);
    requireAck(result);
    if (result.matchedCount) sync.scheduleUserAssignmentChange(userId, existing);
    return checkedAccess(task, { groupId: idOf(group) });
}

async function checkedAccess(task, { groupId, userProof }, canBeActive = false) {
    const group = await readGroup(), user = await readUser();
    if (idOf(group) !== groupId || !user || user.userId !== userId || user.enabled !== true || !validUuid(user.xrayUuid)
        || typeof user.password !== 'string' || !user.password || typeof user.subscriptionToken !== 'string' || !tokenPattern.test(user.subscriptionToken)
        || !hasId(user.groups, groupId) || (userProof && userPin(user) !== userProof)
        || (user.expireAt && new Date(user.expireAt) <= new Date())
        || (user.trafficLimit > 0 && (user.traffic?.tx || 0) + (user.traffic?.rx || 0) >= user.trafficLimit)) throw tasks.unavailable();
    const cards = [];
    for (const row of task.nodes) {
        const { card, receipt } = await readCard(row.id, canBeActive);
        if (receipt !== row.receipt || !hasId(card.groups, groupId) || (user.nodes?.length && !hasId(user.nodes, row.id))) throw tasks.unavailable();
        cards.push(card);
    }
    return { cards, groupId, user };
}

async function verifyHysteria(user) {
    // Exercise the same configured auth URL and credential serialized into a
    // Hysteria subscription. This does not claim a client Internet flow.
    const response = await axios.post(`${config.BASE_URL}/api/auth`, {
        addr: '127.0.0.1:1', auth: `${user.userId}:${user.password}`, tx: 0,
    }, { maxRedirects: 0, proxy: false, timeout: 5000, signal: AbortSignal.timeout(5000), maxContentLength: 2048 });
    if (response.status !== 200 || response.data?.ok !== true || response.data.id !== user.userId) throw tasks.unavailable();
}

async function scopedAgentUsers(node, user, nodeLock, beforeAgent) {
    const { inbounds } = buildAgentConfig(node);
    const flow = inbounds[0].flow;
    const expected = { id: user.xrayUuid, email: user.userId, flow };
    try {
        await beforeAgent();
        const response = await sync._agentRequest(node, 'POST', '/users', expected, nodeLock);
        if (response?.status !== 200 || response.data?.status !== 'ok') throw tasks.unavailable();
    } catch (error) {
        // A stock first-boot agent has no users.json and refuses a delta. Its
        // recovery /sync takes the exact full assigned roster, only on this node.
        if (error?.code !== 'AGENT_HTTP_ERROR' || error.httpStatus !== 503) throw error;
        const rows = await sync._getUsersForNode(node, undefined, { forAssignment: true });
        const users = rows.map(row => ({ id: row.xrayUuid, email: row.userId, flow }));
        if (!users.every(row => validUuid(row.id) && typeof row.email === 'string' && row.email.length)
            || !users.some(row => row.id === expected.id && row.email === expected.email)) throw tasks.unavailable();
        await beforeAgent();
        const response = await sync._agentRequest(node, 'POST', '/sync', { users }, nodeLock);
        if (response?.status !== 200 || response.data?.errors !== 0) throw tasks.unavailable();
        return rosterPin(users);
    }
}

async function verifyXray(node, user, nodeLock, onDispatch) {
    await assertRelaySetupAllowed(node);
    return identity.withSetupIdentity(node, async () => {
        // Setup already enrolled this card. Recheck the same pinned host; this
        // session has only a bounded read-only HandlerService observation.
        const conn = await identity.connectSetupSSH(node);
        await identity.verifySetupIdentity(node);
        const apiPort = node.xray?.apiPort || 61000;
        if (!Number.isInteger(apiPort) || apiPort < 1 || apiPort > 65535) throw tasks.unavailable();
        const { inbounds } = buildAgentConfig(node);
        if (inbounds.length > 16 || !inbounds.every(({ tag }) => typeof tag === 'string' && /^[a-zA-Z0-9_.-]{1,80}(?![\s\S])/.test(tag))) throw tasks.unavailable();
        const sent = await scopedAgentUsers(node, user, nodeLock, async () => {
            await identity.verifySetupIdentity(node);
            onDispatch();
        });
        for (const { tag, flow } of inbounds) {
            const command = `/bin/bash -o pipefail -c '/usr/local/bin/xray api inbounduser --server=127.0.0.1:${apiPort} -t=2 -tag=${tag} -email=admin 2>/dev/null | /usr/bin/head -c 4097'`;
            const observed = await nodeSetup.execSSH(conn, command, { timeoutMs: 5000 });
            if (!observed?.success || observed.output.length > 4096) throw tasks.unavailable();
            const { users } = JSON.parse(observed.output);
            const got = users?.[0];
            if (!Array.isArray(users) || users.length !== 1 || got.email !== user.userId || got.account?.id !== user.xrayUuid
                || (got.account?.flow ?? '') !== flow || got.account?._TypedMessage_ !== 'xray.proxy.vless.Account') throw tasks.unavailable();
        }
        await identity.verifySetupIdentity(node);
        return sent;
    });
}

async function publish(task, verify, activating) {
    const access = await checkedAccess(task, task.starter, true);
    await verify();
    for (const card of access.cards) if (!card.active && card.type === 'xray') activating.add(idOf(card));
    requireAck(await HyNode.updateMany({ _id: { $in: task.nodes.map(row => row.id) }, active: false }, { $set: { active: true } }, tasks.writing));
    const { cards, user } = await checkedAccess(task, task.starter, true);
    if (cards.some(card => card.active !== true)) throw tasks.unavailable();
    await invalidateNodesCache();
    await verify();
    if (access.user.subscriptionToken !== user.subscriptionToken) throw tasks.unavailable();
    const subscription = { userId, url: `${config.BASE_URL}/api/files/${user.subscriptionToken}` };
    await tasks.replace(task, { ...task, phase: 'succeeded', subscription }, {
        'deployment.completed': true, 'deployment.profile': 'self-host', 'deployment.completedAt': new Date(),
    });
    invalidateOnboardingCache();
}

async function finish(task, onAdmitted) {
    let current = task, progress, issued = false, unconfirmedInsert = false;
    try {
        await withNodeWriterFence(async (options, verify) => {
            if (!options.writeConcern) throw tasks.unavailable();
            return withNodes(task.nodes.map(row => row.id), async leaseFor => {
                await verify();
                const last = (await tasks.readDeployment()).setupTask;
                if (last?.rev !== task.rev || last.id !== task.id) throw tasks.busy();
                if (task.phase !== 'publishing') {
                    const rev = randomUUID();
                    progress = tasks.monitor({ ...task, rev }, 'starter-access');
                    const { finishCode: _previousFinishCode, ...retry } = task;
                    current = await tasks.replace(task, { ...retry, phase: 'finalizing' }, {}, rev);
                    const group = await withUserCreation(async () => {
                        // Check the latest primary view for admission, then
                        // retain the strict majority proof on the access path.
                        const exact = await attemptDb(() => HyUser.findOne({ userId }).read('primary').readConcern('local').maxTimeMS(5000).lean());
                        if (exact) return null;
                        await assertNewUserId(HyUser, userId);
                        onAdmitted?.();
                        const group = await attemptDb(() => prepareGroup(current, verify));
                        const user = new HyUser({ userId, username: 'Administrator', password: cryptoService.generatePassword(userId),
                            xrayUuid: randomUUID(), subscriptionToken: randomBytes(8).toString('hex'), groups: [group._id],
                            nodes: [], enabled: true, trafficLimit: 0, maxDevices: 0 });
                        // Do not retry an insert whose outcome is not known.
                        unconfirmedInsert = true;
                        await insertUser(userId, () => user.save(tasks.writing));
                        unconfirmedInsert = false;
                        return group;
                    });
                    if (!group) onAdmitted?.();
                    const access = group ? await attemptDb(() => checkedAccess(current, { groupId: idOf(group) }))
                        : await attemptDb(() => prepareExistingAccess(current, verify));
                    await invalidateGroupsCache();
                    await invalidateUserCache(access.user.userId, access.user.subscriptionToken);
                    progress.advance('verify-access');
                    const rosters = {};
                    for (const node of access.cards) {
                        await verify();
                        if (node.type === 'xray') {
                            const sent = await verifyXray(node, access.user, leaseFor(node._id), () => { issued = true; });
                            if (sent) rosters[idOf(node)] = sent;
                        } else await verifyHysteria(access.user);
                    }
                    await verify();
                    current = await tasks.replace(current, { ...current, phase: 'publishing',
                        starter: { groupId: access.groupId, userProof: userPin(access.user), rosters } });
                    progress.close();
                    progress = tasks.monitor(current, 'complete-onboarding');
                } else {
                    // A resumed publication must win the same CAS as handoff
                    // before making any publication or agent calls.
                    const rev = randomUUID();
                    progress = tasks.monitor({ ...current, rev }, 'complete-onboarding');
                    current = await tasks.replace(task, task, {}, rev);
                }
                if (task.phase === 'publishing') onAdmitted?.();
                const activating = new Set();
                try {
                    await attemptDb(() => publish(current, verify, activating));
                } finally {
                    // Stay under the original node leases and outside DB
                    // retries: a lost agent reply is not retried.
                    for (const id of activating) {
                        const sent = current.starter.rosters?.[id];
                        await sync.syncNodeAssignments(id, { nodeLock: leaseFor(id), verify,
                            // A starter delta only proves admin, not the roster.
                            isCurrent: sent && (users => rosterPin(users) === sent),
                        });
                    }
                }
            });
        }, { allowStaleUnlock: false, heldOperation: { kind: 'wizard', operationId: task.id } });
    } catch (error) {
        if (current.phase === 'finalizing') {
            // If an agent write may have started, there is no blind retry.
            // A strictly prewrite failure can be retried without Setup.
            const conflict = error instanceof UserIdConflict;
            const unknown = issued || (unconfirmedInsert && !conflict);
            progress.finish(unknown ? 'unknown' : 'refused');
            const settled = { ...current, phase: unknown ? 'unknown' : 'ready', journal: progress.snapshot() };
            if (conflict) await tasks.replace(current, { ...settled, finishCode: CONFLICT_CODE });
            else await tasks.replace(current, settled).catch(() => {});
        }
        throw error;
    } finally { progress?.close(); }
}

module.exports = { finish, readInstalledCard };