'use strict';

const { Types: { ObjectId } } = require('mongoose');
const { relayListKey, parseRelayBindingList } = require('./rebuildRelayAuthorization');
const { GRANTS, RETIRED, legacyBinding } = require('./rebuildRelayGrantStore');
const { APPLIED_ACCOUNT_MAP, AccountExitAssignedError } = require('./rebuildAccountExitGuard');
const { isRebuildEnabled } = require('./rebuildMode');

const stockNodeDeleteProofEnabled = () => isRebuildEnabled() && process.env.C3_REBUILD_REMOVE_UNREACHABLE === '1';
const nodeDeleteHandbackWarning = Object.freeze({ warning: 'REBUILD_LOCK_RELEASE_UNCONFIRMED', retryAllowed: false });

const fail = code => Object.assign(new Error(code), { code });
const unavailable = () => fail('REBUILD_NODE_DELETE_UNAVAILABLE');
const readOptions = session => ({ maxTimeMS: 5000, ...(session ? { session }
    : { readPreference: 'primary', readConcern: { level: 'majority' } }) });

async function assertNoIncidentLinks(Link, id, session) {
    let link;
    try {
        const ids = [new ObjectId(id), String(id).toLowerCase()];
        link = await Link.collection.findOne({ $or: ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener',
            'rebuildRelayReserve.nodeId', 'rebuildAppliedRelayReserve.nodeId']
            .map(field => ({ [field]: { $in: ids } })) }, { ...readOptions(session), projection: { _id: 1 } });
    } catch { throw unavailable(); }
    // Never filter by active, status, or deletion intent. A persisted
    // tombstone still roots both of its endpoints until graph settlement.
    if (link !== null) throw fail('REBUILD_NODE_HAS_LINKS');
}

async function assertNoRelayEnrollment(Node, L2tpUser, id, env = process.env, session) {
    let managed;
    try {
        id = String(id).toLowerCase();
        const options = { ...readOptions(session), projection: { _id: 1 } };
        const configured = Object.hasOwn(env, relayListKey)
            ? parseRelayBindingList(env[relayListKey], unavailable, { checkUniqueness: false }).some(row => row.nodeId === id)
            : legacyBinding(env)?.nodeId === id;
        // A restored card does not resurrect the retired ENV authorization.
        // This suppresses only ENV, not any current persisted grant or replica.
        const retired = configured ? await Node.db.collection(RETIRED).findOne({ _id: id }, options) : null;
        if (retired !== null && retired?._id !== id) throw unavailable();
        managed = (configured && retired === null)
            || await Node.db.collection(GRANTS).findOne({ nodeId: id }, options)
            || await L2tpUser.collection.findOne({ relayNode: { $in: [new ObjectId(id), id] } }, options);
    } catch { throw unavailable(); }
    if (managed) throw fail('REBUILD_NODE_RETIRE_REQUIRED');
}

async function assertRelayDeleteExitsClear(State, L2tpUser, id, session, readFailed = unavailable) {
    const refs = { $in: [new ObjectId(id), String(id).toLowerCase()] };
    const options = { ...readOptions(session), collation: { locale: 'simple' }, projection: { _id: 1 } };
    const check = async (model, filter) => {
        let hit;
        try { hit = await model.collection.findOne(filter, options); }
        catch { throw readFailed(); }
        if (hit === null) return;
        if (!hit || Object.getPrototypeOf(hit) !== Object.prototype || !Object.hasOwn(hit, '_id')) throw readFailed();
        // The server already classified the stored BSON. Project only a
        // witness so BSON Undefined cannot be decoded as JS inheritance.
        throw new AccountExitAssignedError();
    };
    await check(State, { node: refs, [APPLIED_ACCOUNT_MAP]: { $exists: true },
        $expr: { $ne: [`$${APPLIED_ACCOUNT_MAP}`, []] } });
    await check(L2tpUser, { relayNode: refs,
        $expr: { $not: [{ $in: [{ $type: '$rebuildExit' }, ['missing', 'null']] }] } });
}

const blockerKinds = new Set([
    'account-applied-map', 'account-desired-exit', 'incident-link', 'l2tp-operation', 'node-operation-lock', 'portal-applied-exit',
    'portal-desired-exit', 'relay-account', 'relay-accounts-pending', 'relay-enrollment', 'relay-grant', 'relay-state',
    'remote-admission', 'route-group', 'topology-attempt', 'topology-config-owner', 'topology-execution-enrollment',
    'topology-intent', 'topology-operation', 'topology-reservation',
]);
const publicId = /^[a-f0-9]{24}(?![\s\S])/;
const publicReasons = Object.freeze({
    REBUILD_NODE_DEPENDENCIES_IN_USE: 'nodes.rebuildNodeDependenciesInUse',
    REBUILD_NODE_DELETE_UNAVAILABLE: 'nodes.rebuildNodeProofUnavailable',
    REBUILD_NODE_DELETE_COMMIT_UNKNOWN: 'nodes.rebuildNodeDeleteCommitUnknown',
});

// Only this path can publish the scanner's blockers, never arbitrary errors
// (including native errors and their causes), rows, or an actor/session ID.
class StockNodeDeleteRefusal extends Error {
    constructor(code, dependencies) {
        super(code);
        this.code = code;
        this.dependencies = dependencies;
    }
}

async function assertStockNodeDependencies(models, nodeId, session) {
    const { createUnreachableDependencies } = require('./rebuildUnreachableDependencies');
    try {
        await createUnreachableDependencies(models).assertNodeDeleteDependencies({ nodeId, session });
    } catch (error) {
        if (error?.code === 'REBUILD_NODE_DEPENDENCIES_IN_USE' && Array.isArray(error.dependencies) && error.dependencies.length &&
            error.dependencies.every(row => blockerKinds.has(row?.kind) && typeof row.id === 'string' && publicId.test(row.id))) {
            throw new StockNodeDeleteRefusal(error.code, error.dependencies.map(({ kind, id }) => ({ kind, id })));
        }
        throw new StockNodeDeleteRefusal('REBUILD_NODE_DELETE_UNAVAILABLE');
    }
}

function describeStockNodeDeleteError(error, t) {
    if (!(error instanceof StockNodeDeleteRefusal) || !Object.hasOwn(publicReasons, error.code)) return null;
    // A safety refusal, not a server crash. This typed response survives the
    // normal production 5xx sanitizer without creating an exception to it.
    return { status: 409, code: error.code, message: t(publicReasons[error.code]),
        ...(error.dependencies && { dependencies: error.dependencies }),
        ...(error.code === 'REBUILD_NODE_DELETE_COMMIT_UNKNOWN' && { retryAllowed: false }) };
}

module.exports = { assertNoIncidentLinks, assertNoRelayEnrollment, assertRelayDeleteExitsClear,
    assertStockNodeDependencies, StockNodeDeleteRefusal, describeStockNodeDeleteError,
    stockNodeDeleteProofEnabled, nodeDeleteHandbackWarning };
