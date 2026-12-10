'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { prepareOrdinaryScopedNativeAdmission } = require('./rebuildOrdinaryScopedNativeAdmission');
const { prepareOrdinaryScopedGeoWitnesses } = require('./rebuildOrdinaryScopedGeoWitnesses');
const { createOrdinaryScopedPathNative } = require('./rebuildOrdinaryScopedPathNative');
const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver } = require('./rebuildOrdinaryScopedPathProof');
const { markNativeFailure } = require('./rebuildOrdinaryScopedNativeDiagnostics');

const unproved = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_PATH_UNPROVED'), {
    code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED',
});
const runtimeOf = ({ nodeId, main, bridge, listeners }) => [nodeId, main, bridge, listeners];

async function prepareOrdinaryScopedNative(input) {
    const { images, plan, transports, verify, timeout, portalId } = input;
    let proof;
    try { proof = getOrdinaryScopedStageProof(images.plannerInput); }
    catch (error) { throw markNativeFailure(error, 'NATIVE_INPUT', portalId); }
    const deadline = performance.now() + timeout;
    const admission = await prepareOrdinaryScopedNativeAdmission(input);
    const addresses = await prepareOrdinaryScopedGeoWitnesses(input);
    let path;
    try { path = planOrdinaryScopedPathObservations(images.plannerInput, addresses); }
    catch (error) { throw markNativeFailure(error, 'GEO_PATH_PLAN', portalId); }
    const opening = createOrdinaryScopedPathNative({ transports, touched: new Set(), verify, portalId });
    const observer = createOrdinaryScopedPathObserver({ plan: path, deadline, verify, portalId, ...opening });
    const scope = randomUUID();
    const pins = Object.fromEntries(proof.openingPins.map(({ nodeId, profile, sha256, generation }) =>
        [`${nodeId}:${profile}`, { sha256, generation }]));
    // At admission there are no operation-held windows. Observe the before
    // image under the panel owner, with the same runtime checks as restoration.
    const before = await observer.observePath('restored', {
        scope, operationId: scope, fenceId: randomUUID(), planDigest: plan.planDigest,
    }, pins);
    const generations = before.hosts.map(runtimeOf);
    const openingByNode = new Map(before.hosts.map(host => [host.nodeId, host]));
    const binding = createHash('sha256').update(JSON.stringify([
        'ordinary-scoped-native-v1', admission.binding, addresses, generations,
    ])).digest('hex');
    const touched = new Set(admission.bootstraps.keys());
    const operation = createOrdinaryScopedPathNative({ transports, touched, verify, portalId });
    async function readHost(request) {
        const observed = await operation.readHost(request);
        const original = openingByNode.get(request.nodeId);
        if (observed.main?.executable !== original?.main.executable || observed.main?.netns !== original?.main.netns ||
            !equal(observed.bridge, original?.bridge)) throw markNativeFailure(unproved(), 'PATH_RUNTIME', request.nodeId);
        return observed;
    }
    const testMain = operation.testMain;
    async function verifyOpening(path, identity) {
        const heldObserver = createOrdinaryScopedPathObserver({ plan: path, deadline, verify, portalId, readHost, testMain });
        const confirmed = await heldObserver.observePath('restored', identity, pins);
        if (!equal(confirmed.hosts.map(runtimeOf), generations)) {
            const changed = confirmed.hosts.find((host, i) => !equal(runtimeOf(host), generations[i]));
            throw markNativeFailure(unproved(), 'NATIVE_OPENING', changed?.nodeId ?? portalId);
        }
        return true;
    }
    return Object.freeze({ ...admission, binding, addresses, readHost, testMain, verifyOpening });
}

module.exports = { prepareOrdinaryScopedNative };