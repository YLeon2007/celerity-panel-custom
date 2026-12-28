'use strict';

const { randomUUID } = require('node:crypto');
const { isRebuildEnabled, validateRebuildMode } = require('./rebuildMode');
const { makeLocks, withNode, nodeLockVerifier, applyWriterVerifier } = require('./rebuildLocks');
const { t: translate } = require('../middleware/i18n');
const { readAccountCount, formatRelayCounts } = require('./rebuildRelayCounts');
const { assertNoPendingRelayAccounts } = require('./rebuildRelayAccountsStore');
const { assertNoIncidentLinks, assertNoRelayEnrollment, assertRelayDeleteExitsClear, assertStockNodeDependencies,
    StockNodeDeleteRefusal, describeStockNodeDeleteError, stockNodeDeleteProofEnabled, nodeDeleteHandbackWarning } = require('./rebuildNodeDeleteGuard');
const { ACCOUNT_EXIT_ASSIGNED, ACCOUNT_EXIT_ASSIGNED_KEY, APPLIED_ACCOUNT_MAP } = require('./rebuildAccountExitGuard');
const { assertExitsUnused, assertPortalSourceExitsUnused, exitRefusalForError } = require('./rebuildExit');
const { isPristine } = require('./rebuildRelayBackendStore');
const { PROTECTED: VLESS_PROTECTED, UNAVAILABLE: VLESS_UNAVAILABLE } = require('./rebuildClientConfigOwnership');
const { PIN_FIELD, IN_USE: EXTRA_EXIT_IN_USE, assertExtraInboundEndpointsUnused } = require('./rebuildExtraInboundExitStore');
const { assertRelayReserveFree } = require('./rebuildRelayReserveAdmission');
const { isDeepStrictEqual } = require('node:util');

const BLOCKED = 'REBUILD_L2TP_ROLE_BLOCKED';
const WRITE_BLOCKED = 'REBUILD_L2TP_NODE_WRITE_BLOCKED';
const UNAVAILABLE = 'REBUILD_L2TP_ROLE_STATE_UNAVAILABLE';
const reasons = Object.freeze({
    [UNAVAILABLE]: 'nodes.rebuildRoleStateUnavailable',
    REBUILD_BUSY: 'nodes.rebuildRoleBusy',
    REBUILD_LOCK_LOST: 'nodes.rebuildRoleBusy',
    REBUILD_AGENT_WRITER_BLOCKED: 'nodes.rebuildRoleBusy',
    REBUILD_L2TP_ACCOUNTS_BLOCKED: 'nodes.rebuildNodeAccountsPending',
    REBUILD_L2TP_ACCOUNTS_PERSISTENCE_UNAVAILABLE: 'nodes.rebuildRoleStateUnavailable',
    REBUILD_NODE_HAS_LINKS: 'nodes.rebuildNodeHasLinks',
    REBUILD_NODE_RETIRE_REQUIRED: 'nodes.rebuildNodeRetireRequired',
    REBUILD_NODE_DELETE_UNAVAILABLE: 'nodes.rebuildNodeDeleteUnavailable',
    [ACCOUNT_EXIT_ASSIGNED]: ACCOUNT_EXIT_ASSIGNED_KEY,
    [VLESS_PROTECTED]: 'nodes.xrayVlessEncProtected',
    [VLESS_UNAVAILABLE]: 'nodes.xrayVlessEncOwnershipUnavailable',
});
const fail = code => Object.assign(new Error(code), { code });
const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);
const stockDeleteGuardCodes = new Set([
    WRITE_BLOCKED, 'REBUILD_LOCK_LOST', 'REBUILD_BUSY', 'REBUILD_LOCK_RELEASE_UNCONFIRMED',
    'REBUILD_NODE_HAS_LINKS', 'REBUILD_NODE_RETIRE_REQUIRED', 'REBUILD_L2TP_ACCOUNTS_BLOCKED', ACCOUNT_EXIT_ASSIGNED,
]);

async function relayRoleBlock(nodeId, preview, code = BLOCKED, bareDelete = false, session) {
    let state;
    try {
        const State = require('../modules/relay-l2tp/models/relayL2tpStateModel');
        const fields = bareDelete ? `+pskEncrypted +rebuildInstallToken +rebuildMachineId +${APPLIED_ACCOUNT_MAP}` : 'status desiredState';
        const query = State.findOne({ node: nodeId }).select(fields);
        state = await (session ? query.session(session).maxTimeMS(5000) : primary(query)).lean();
    } catch {
        return fail(UNAVAILABLE);
    }
    // No managed state row is the stock uninstalled baseline. Do not let a
    // contradictory install intent or an unknown/nonterminal status pass.
    if (bareDelete ? isPristine(state)
        : !state || (state.status === 'not_installed' && ['absent', 'not_installed', undefined].includes(state.desiredState))) return null;

    // Role writes never connect to the host just to decide a refusal. The
    // authenticated panel preview may supply a live estimate for display only.
    let estimate;
    try {
        if (preview) estimate = await preview(String(nodeId));
    } catch { /* Keep blocking on a busy, unowned, or unavailable preview. */ }
    const counts = estimate ?? Object.freeze({
        accountCount: await readAccountCount(require('../modules/relay-l2tp/models/l2tpUserModel'), nodeId),
        activeSessions: null,
        activeIpsec: null,
    });
    return Object.assign(fail(code), { counts, estimate });
}

const currentWrites = new WeakMap();
const nodeWriteVerifier = node => currentWrites.get(node);
const setupIdentityFences = new WeakMap();
const nodeSetupIdentityFence = node => setupIdentityFences.get(node);

// The wizard holds the existing singleton and per-node lease around its
// awaited dispatch. Borrow that owner for pinned Setup only (no enrollment).
function borrowPinnedSetupWriter(node) {
    const ownsNode = nodeLockVerifier(node._id);
    if (!ownsNode()) return undefined;
    let verifyWriter;
    try { verifyWriter = applyWriterVerifier(require('../models/hyNodeModel').db); }
    catch { return undefined; }
    return Object.freeze({ async verify() {
        if (!ownsNode() || !validateRebuildMode()) throw fail('REBUILD_LOCK_LOST');
        await verifyWriter();
        if (!ownsNode()) throw fail('REBUILD_LOCK_LOST');
    } });
}

async function withClassicSetupWriter(node, ids, work) {
    const { identityError, NodeSetupIdentityError } = require('./nodeSetupIdentityErrors');
    const { resolveL2tpExecutionAuthorization } = require('../modules/relay-l2tp/domain/l2tpExecutionAuthorization');
    const { withScopedClassicNodeLocks } = require('./classicPortalBridgeAdmission');
    const env = Object.freeze({ ...process.env });
    const { executionContext, enableInstallAdmission } = resolveL2tpExecutionAuthorization(env);
    // Outside this selection the legacy config writers bypass the node lock.
    // Acquiring a private lease there would only look like shared exclusion.
    if (!enableInstallAdmission || validateRebuildMode(env)) throw identityError('LOCK_REQUIRED');
    const id = String(node._id);
    const { randomUUID } = require('node:crypto');
    try {
        return await withScopedClassicNodeLocks({ nodeIds: ids, operationId: `classic:setup:${randomUUID()}` }, async held => {
            const verify = async () => {
                if (validateRebuildMode() || resolveL2tpExecutionAuthorization(process.env).executionContext !== executionContext) {
                    throw identityError('FENCE_LOST');
                }
                await held.verify();
            };
            const { topologyManagesNodeConfig } = require('./topologyConfigOwnership');
            for (const alias of held.nodeIds) {
                if (await topologyManagesNodeConfig({ _id: alias }, env)) throw identityError('CLASSIC_LINKED');
            }
            await verify();
            let dispatch = false;
            const result = await work(Object.freeze({ verify, beforeDatabaseMutation: held.beforeDatabaseMutation,
                async beforeSetupEffects() {
                    await verify();
                    await held.beforeRemoteMutation({ nodeId: id, phase: 'auto-setup' });
                    dispatch = true;
                },
            }), held.nodeIds);
            // The three surfaces return either the operation body itself or a
            // status/body envelope. A failed or missing receipt retains the
            // generation; a pre-dispatch refusal needs no remote settlement.
            const receipt = result?.body ?? result;
            if (dispatch && receipt?.success === true && receipt.xray_verification !== 'unavailable') {
                await verify();
                await held.settleVerified();
            }
            return result;
        });
    } catch (error) {
        if (error instanceof NodeSetupIdentityError) throw error;
        if (error?.code === 'NODE_OPERATION_LOCK_CONFLICT' || /^CLASSIC_CONFIG_WRITE_/.test(error?.code ?? '')) {
            throw identityError('FENCE_LOST');
        }
        throw identityError('UNAVAILABLE');
    }
}

async function withNodeWriterFence(write, lockOptions) {
    if (!isRebuildEnabled()) return write({}, async () => {});
    const Node = require('../models/hyNodeModel');
    return makeLocks().run(async (verify, retain) => {
        await verify();
        await assertNoPendingRelayAccounts(Node.db);
        return write({ writeConcern: { w: 'majority' } }, verify, retain);
    }, lockOptions);
}

const stockDeleteWriter = Symbol('stock node and user delete');
async function withStockNodeDeleteProof(nodeId, write, select, onDeleteAcknowledged, mongoOnly) {
    const unavailable = () => new StockNodeDeleteRefusal('REBUILD_NODE_DELETE_UNAVAILABLE');
    if (typeof nodeId !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/i.test(nodeId)) throw unavailable();
    const id = nodeId.toLowerCase();
    // This is the stock single-Rebuild-panel writer contract. Refuse a known
    // incompatible classic/strict writer mode. The singleton cannot exclude
    // an independent classic process, a restore, or direct writes to Mongo.
    try { if (!validateRebuildMode()) throw unavailable(); }
    catch { throw unavailable(); }

    const Node = require('../models/hyNodeModel');
    const User = require('../models/hyUserModel');
    const Link = require('../models/cascadeLinkModel');
    const State = require('../modules/relay-l2tp/models/relayL2tpStateModel');
    const L2tpUser = require('../modules/relay-l2tp/models/l2tpUserModel');
    const { transactOnce, AcknowledgedCommitCleanupError } = require('./rebuildRelayInstallTransaction');
    return withNodeWriterFence((_options, verify, retain) => withNode(id, async () => {
        const proof = require('./rebuildMongoOnlyLocks').mongoOnlyWriter(retain);
        if (mongoOnly && !proof) throw unavailable();
        const missing = Symbol('no node');
        const ownsNode = nodeLockVerifier(id);
        const verifyHeld = async () => {
            if (!ownsNode() || await verify() === false || !ownsNode()) throw fail('REBUILD_LOCK_LOST');
        };
        let committing = false, result;
        try {
            return await transactOnce(Node, User, async session => {
                await verifyHeld();
                const query = Node.findById(id).session(session).maxTimeMS(5000);
                if (select) query.select(select);
                const node = await query;
                if (!node) {
                    if (proof) throw missing;
                    return null;
                }
                // A fresh raw census in the settlement snapshot, never a card
                // link list. No nested Rebuild service invocation/reacquisition.
                await assertStockNodeDependencies({ Link, Node, State, L2tpUser }, id, session);
                if (node.cascadeRole === 'relay') await assertRelayDeleteExitsClear(State, L2tpUser, id, session);
                await assertNoIncidentLinks(Link, id, session);
                const block = await relayRoleBlock(id, undefined, WRITE_BLOCKED, true, session);
                if (block) throw block;
                await assertNoRelayEnrollment(Node, L2tpUser, id, process.env, session);
                await verifyHeld();
                result = await write({ session }, node, verifyHeld);
                await verifyHeld();
                if (proof) await proof.seal(Node.db, session);
                return result;
            }, () => { committing = true; }, () => { proof?.committed(); onDeleteAcknowledged?.(result); });
        } catch (error) {
            if (error === missing) return null;
            // Cleanup after a known majority commit cannot revoke the result.
            if (error instanceof AcknowledgedCommitCleanupError) return result;
            if (committing) {
                retain();
                throw new StockNodeDeleteRefusal('REBUILD_NODE_DELETE_COMMIT_UNKNOWN');
            }
            throw error;
        }
    }), { allowStaleUnlock: false, mongoOnly, heldOperation: { kind: 'node-delete', operationId: randomUUID() } }).catch(error => {
        if (error instanceof StockNodeDeleteRefusal || stockDeleteGuardCodes.has(error?.code)) throw error;
        throw unavailable();
    });
}

async function withNodeWrite(nodeId, write, { bareDelete = false, requireRemoval = false, fullSetup = false, select, onDeleteAcknowledged, heldOperation,
    [stockDeleteWriter]: mongoOnly = false } = {}) {
    if (!isRebuildEnabled()) return write({}, undefined, async () => {});
    if (bareDelete && stockNodeDeleteProofEnabled()) return withStockNodeDeleteProof(nodeId, write, select, onDeleteAcknowledged, mongoOnly);
    const lockOptions = fullSetup ? { allowStaleUnlock: false,
        heldOperation: heldOperation === undefined ? { kind: 'node-setup', operationId: randomUUID() } : heldOperation } : undefined;
    // Same singleton and lock ordering as Apply / Install / Remove. Never
    // admit from a route's previously loaded card or from a pending read made
    // outside the lock. Keep it held through host actions and related writes.
    const Node = require('../models/hyNodeModel');
    return withNodeWriterFence((options, verify, retain) => withNode(nodeId, async nodeLock => {
        const query = primary(Node.findById(nodeId));
        if (select) query.select(select);
        query.select(`+${PIN_FIELD}`);
        if (fullSetup) query.select(`+${require('./rebuildExtraInboundPublication').publicationField} +setupIdentityTrustSource`);
        const node = await query;
        if (bareDelete) {
            if (node?.cascadeRole === 'relay') await assertRelayDeleteExitsClear(
                require('../modules/relay-l2tp/models/relayL2tpStateModel'),
                require('../modules/relay-l2tp/models/l2tpUserModel'), nodeId);
            await assertNoIncidentLinks(require('../models/cascadeLinkModel'), nodeId);
            if (node) await assertExtraInboundEndpointsUnused(node);
        }
        if (!node) return null;
        if (fullSetup) await assertRelaySetupAllowed(node);
        else if (requireRemoval || bareDelete) await assertRelayNodeWritable(nodeId, WRITE_BLOCKED, bareDelete);
        if (requireRemoval && node.type === 'xray') await assertNodeReserveFree(nodeId);
        if (bareDelete) await assertNoRelayEnrollment(Node, require('../modules/relay-l2tp/models/l2tpUserModel'), nodeId);
        await verify();
        currentWrites.set(node, verify);
        if (fullSetup) {
            const ownsNode = nodeLockVerifier(nodeId);
            const protectedSetup = require('./protectedMainMode').isProtectedMain(node);
            const verifyWriter = protectedSetup ? applyWriterVerifier(Node.db, { requireNonStale: true }) : applyWriterVerifier(Node.db);
            setupIdentityFences.set(node, Object.freeze({ retain, async verify() {
                if (!ownsNode() || !validateRebuildMode()) throw fail('REBUILD_LOCK_LOST');
                await verifyWriter();
                if (!ownsNode()) throw fail('REBUILD_LOCK_LOST');
            }, ...(protectedSetup && { assertHeld() {
                if (!ownsNode() || !validateRebuildMode()) throw fail('REBUILD_LOCK_LOST');
                verifyWriter.assertHeld();
            } }) }));
        }
        try { return await write(options, node, verify, nodeLock); }
        finally {
            setupIdentityFences.delete(node);
            currentWrites.delete(node);
        }
    }), lockOptions);
}

async function assertRelayNodeWritable(nodeId, code = WRITE_BLOCKED, bareDelete = false) {
    const block = await relayRoleBlock(nodeId, undefined, code, bareDelete);
    if (block) throw block;
}

async function deleteStockNode(nodeId) {
    // Frozen Classic never enters the Rebuild singleton, even on a failed write.
    const flight = isRebuildEnabled() ? require('./rebuildInFlight').begin('node-delete', { requireWriterStart: true }) : undefined;
    flight?.scopeNodes([nodeId]);
    let uncertain = false;
    try {
        return await deleteStockNodeOriginal(nodeId, () => {
            // Both guarded node-delete paths reach here only under their writer.
            flight?.writerStarted();
            uncertain = true;
        });
    } catch (error) {
        // A staged transaction write followed by a stock refusal is not a
        // dispatched COMMIT. The stock guard brands that unknown separately.
        flight?.finish(error instanceof StockNodeDeleteRefusal
            ? error.code === 'REBUILD_NODE_DELETE_COMMIT_UNKNOWN' : uncertain);
        throw error;
    } finally { flight?.finish(); }
}

async function deleteStockNodeOriginal(nodeId, started) {
    const Node = require('../models/hyNodeModel');
    const User = require('../models/hyUserModel');
    let acknowledged, node, handback;
    try {
        node = await withNodeWrite(nodeId, async (options, current, verify) => {
            started();
            const deleted = await Node.findByIdAndDelete(options.session ? current._id : nodeId, options);
            if (options.session && !deleted) throw new StockNodeDeleteRefusal('REBUILD_NODE_DELETE_UNAVAILABLE');
            if (deleted) {
                await verify();
                const pull = await User.updateMany({ nodes: deleted._id }, { $pull: { nodes: deleted._id } }, options);
                if (options.session && pull?.acknowledged !== true) throw new StockNodeDeleteRefusal('REBUILD_NODE_DELETE_UNAVAILABLE');
                if (!options.session && pull?.acknowledged === true) acknowledged = deleted;
            }
            return deleted;
        }, { bareDelete: true, [stockDeleteWriter]: true, onDeleteAcknowledged: deleted => { acknowledged = deleted; } });
    } catch (error) {
        // In the transactional branch only the original majority COMMIT ACK
        // proves deletion, not a staged write, row absence or a lock error.
        // In stock Rebuild mode, both non-transactional writes must have ACKed.
        if (!acknowledged || error?.code !== nodeDeleteHandbackWarning.warning) throw error;
        node = acknowledged;
        handback = nodeDeleteHandbackWarning;
        require('../utils/logger').warn('[Node delete] Committed; Rebuild lock release unconfirmed');
    }
    if (node) {
        try { await require('../utils/helpers').invalidateNodesCache(); }
        catch {
            // A cache-side failure cannot turn a confirmed deletion into a retry.
            require('../utils/logger').error('[Node delete] Cache invalidation failed after deletion');
        }
    }
    return { node, handback };
}

async function assertRelaySetupAllowed(node) {
    if (node.type === 'xray') await assertNodeReserveFree(node._id);
    await assertRelayNodeWritable(node._id);
    // A second Xray card for the same address still writes the same service.
    if (node.type === 'xray' && node.ip) {
        const Node = require('../models/hyNodeModel');
        const siblings = await primary(Node.find({ ip: node.ip, type: 'xray', _id: { $ne: node._id } }).select('_id')).lean();
        for (const sibling of siblings) {
            await assertNodeReserveFree(sibling._id);
            await assertRelayNodeWritable(sibling._id);
        }
    }
}

const sshKeys = ['port', 'username', 'password', 'privateKey'];
function changesIdentityField(node, key, value) {
    return (value == null ? value : node.schema.path(key).cast(value)) !== node.get(key);
}

const assertNodeReserveFree = nodeId => assertRelayReserveFree(require('../models/cascadeLinkModel'), {
    nodeIds: [nodeId], code: 'REBUILD_NODE_HAS_LINKS',
});

const reserveCosmeticPaths = new Set(['name', 'description', 'flag', 'country', 'sortOrder', 'mapPosition', 'groups']);
function changesReserveSettings(node, updates) {
    const settings = Object.entries(updates).filter(([path]) => !reserveCosmeticPaths.has(path.split('.')[0]));
    if (!settings.length) return false;
    const image = doc => doc.toObject({ depopulate: true, transform: false });
    const candidate = node.constructor.hydrate(image(node));
    const before = image(candidate);
    for (const [path, value] of settings) candidate.set(path, value);
    return !isDeepStrictEqual(image(candidate), before);
}

async function assertNodeExitsUnused(node) {
    if (!node) return;
    if (node.type === 'xray') await assertNodeReserveFree(node._id);
    const Link = require('../models/cascadeLinkModel');
    const Node = require('../models/hyNodeModel');
    await assertExtraInboundEndpointsUnused(node);
    if (node.cascadeRole === 'portal') {
        await assertPortalSourceExitsUnused({ Link, Node, nodeId: node._id });
    } else if (['relay', 'bridge'].includes(node.cascadeRole)) {
        const links = await primary(Link.find({ $or: [{ portalNode: node._id }, { bridgeNode: node._id }] }).select('_id')).lean();
        await assertExtraInboundEndpointsUnused(node, links.map(link => link._id));
        await assertExitsUnused({ Link, Node, removedIds: links.map(link => link._id) });
    }
}

// Only invalidate L2TP ownership on a real change. In particular, the panel
// always resubmits the SSH port and username when saving a cosmetic edit.
async function assertNodeEditAllowed(node, updates, sshUpdates = {}) {
    if (!node) return; // Non-rebuild write.
    if (node.type === 'xray' && changesReserveSettings(node, updates)) await assertNodeReserveFree(node._id);
    const changed = key => Object.hasOwn(updates, key) && changesIdentityField(node, key, updates[key]);
    if (changed('cascadeRole')) await assertRelayNodeWritable(node._id, BLOCKED);
    if (['ip', 'type', 'active', 'useCustomConfig', ...sshKeys.map(key => `ssh.${key}`)].some(changed)
        || (Object.hasOwn(updates, 'ssh') && sshKeys.some(key => changesIdentityField(node, `ssh.${key}`, updates.ssh?.[key])))) {
        await assertRelayNodeWritable(node._id);
    }

    const invalidatesEndpoint = (changed('active') && node.schema.path('active').cast(updates.active) !== true)
        || (changed('useCustomConfig') && node.schema.path('useCustomConfig').cast(updates.useCustomConfig) === true)
        || changed('type') || changed('cascadeRole');
    if (invalidatesEndpoint) await assertNodeExitsUnused(node);
    else if (changed('ip') && ['portal', 'relay', 'bridge'].includes(node.cascadeRole)) {
        const Link = require('../models/cascadeLinkModel');
        const Node = require('../models/hyNodeModel');
        const links = await primary(Link.find({ $or: [{ portalNode: node._id }, { bridgeNode: node._id }] })
            .select('_id portalNode')).lean();
        await require('./rebuildExit').assertExtraInboundExitsUnused(Node, links, { relayOnly: true });
    }

    // A same-address edit also writes the sibling cards. Check them *before*
    // the primary edit, including when its own submitted SSH values are a no-op.
    if (node.ip && !changed('ip') && Object.keys(sshUpdates).length) {
        const Node = require('../models/hyNodeModel');
        const siblings = await primary(Node.find({ ip: node.ip, _id: { $ne: node._id } }).select('ssh'));
        for (const sibling of siblings) {
            if (Object.entries(sshUpdates).some(([key, value]) => changesIdentityField(sibling, key, value))) {
                await assertNodeReserveFree(sibling._id);
                await assertRelayNodeWritable(sibling._id);
            }
        }
    }
}

function describeRoleError(error, t = translate) {
    const stockDelete = describeStockNodeDeleteError(error, t);
    if (stockDelete) return stockDelete;
    const code = error?.code;
    if (code === EXTRA_EXIT_IN_USE) return { status: 409, code, message: t('nodes.xrayExtraInboundExitInUse') };
    const exit = exitRefusalForError(error);
    if (exit) return { status: 409, ...exit, message: `Exit is in use by: ${exit.portalNames.join(', ')}` };
    if (code === BLOCKED || code === WRITE_BLOCKED) {
        const { accountCount, activeSessions, activeIpsec } = error.counts;
        const key = code === BLOCKED ? 'nodes.rebuildRoleBlocked' : 'nodes.rebuildNodeWriteBlocked';
        return { status: 409, code, message: t(key).replace('{counts}', formatRelayCounts(error.counts, t)),
            accountCount, activeSessions, activeIpsec };
    }
    if (!Object.hasOwn(reasons, code)) return null;
    return { status: [UNAVAILABLE, 'REBUILD_NODE_DELETE_UNAVAILABLE', VLESS_UNAVAILABLE].includes(code) ? 503 : 409, code, message: t(reasons[code]),
        ...(error.retryAllowed === false && { retryAllowed: false }) };
}

module.exports = { relayRoleBlock, withNodeWriterFence, withNodeWrite, deleteStockNode, nodeWriteVerifier, nodeSetupIdentityFence, borrowPinnedSetupWriter, withClassicSetupWriter, assertNodeEditAllowed, assertNodeExitsUnused, assertRelaySetupAllowed, describeRoleError };
