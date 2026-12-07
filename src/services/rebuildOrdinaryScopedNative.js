'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { prepareOrdinaryScopedNativeAdmission } = require('./rebuildOrdinaryScopedNativeAdmission');
const { prepareOrdinaryScopedGeoWitnesses } = require('./rebuildOrdinaryScopedGeoWitnesses');
const { createOrdinaryScopedPathNative } = require('./rebuildOrdinaryScopedPathNative');
const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver } = require('./rebuildOrdinaryScopedPathProof');

const unproved = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_PATH_UNPROVED'), {
    code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED',
});
const runtimeOf = ({ nodeId, main, bridge, listeners }) => [nodeId, main, bridge, listeners];

async function prepareOrdinaryScopedNative(input) {
    const { images, plan, transports, verify, timeout } = input;
    const proof = getOrdinaryScopedStageProof(images.plannerInput);
    const deadline = performance.now() + timeout;
    const admission = await prepareOrdinaryScopedNativeAdmission(input);
    const addresses = await prepareOrdinaryScopedGeoWitnesses(input);
    const path = planOrdinaryScopedPathObservations(images.plannerInput, addresses);
    const opening = createOrdinaryScopedPathNative({ transports, touched: new Set(), verify });
    const observer = createOrdinaryScopedPathObserver({ plan: path, deadline, verify, ...opening });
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
    const operation = createOrdinaryScopedPathNative({ transports, touched, verify });
    async function readHost(request) {
        const observed = await operation.readHost(request);
        const original = openingByNode.get(request.nodeId);
        if (observed.main?.executable !== original?.main.executable || observed.main?.netns !== original?.main.netns ||
            !equal(observed.bridge, original?.bridge)) throw unproved();
        return observed;
    }
    const testMain = operation.testMain;
    async function verifyOpening(path, identity) {
        const heldObserver = createOrdinaryScopedPathObserver({ plan: path, deadline, verify, readHost, testMain });
        const confirmed = await heldObserver.observePath('restored', identity, pins);
        if (!equal(confirmed.hosts.map(runtimeOf), generations)) throw unproved();
        return true;
    }
    return Object.freeze({ ...admission, binding, addresses, readHost, testMain, verifyOpening });
}

module.exports = { prepareOrdinaryScopedNative };