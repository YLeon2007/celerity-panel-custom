'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { prepareOrdinaryScopedNativeAdmission } = require('./rebuildOrdinaryScopedNativeAdmission');
const { prepareOrdinaryScopedGeoWitnesses } = require('./rebuildOrdinaryScopedGeoWitnesses');
const { createOrdinaryScopedPathNative } = require('./rebuildOrdinaryScopedPathNative');
const { planOrdinaryScopedPathObservations, createOrdinaryScopedPathObserver } = require('./rebuildOrdinaryScopedPathProof');
const { markNativeFailure, holdDetailForError } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { markScopeFailure } = require('./rebuildOrdinaryScopedRefusals');
const { observeProfilePins } = require('./rebuildOrdinaryLifecycle');

const unproved = () => Object.assign(new Error('REBUILD_ORDINARY_SCOPED_PATH_UNPROVED'), {
    code: 'REBUILD_ORDINARY_SCOPED_PATH_UNPROVED',
});
const runtimeOf = ({ nodeId, main, bridge, listeners }) => [nodeId, main, bridge, listeners];
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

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
    const identity = { scope, operationId: scope, fenceId: randomUUID(), planDigest: plan.planDigest };
    const admissionRouteDigest = hosts => hash(['ordinary-scoped-unheld-admission-v1',
        admission.binding, addresses, path, pins, hosts.map(runtimeOf)]);
    const before = input.previewAdmissionRouteSha256 === undefined
        ? await observer.observePath('restored', identity, pins)
        : await observer.observeAdmission(identity, pins, hosts =>
            admissionRouteDigest(hosts) === input.previewAdmissionRouteSha256);
    const generations = before.hosts.map(runtimeOf);
    const openingByNode = new Map(before.hosts.map(host => [host.nodeId, host]));
    const binding = hash(['ordinary-scoped-native-v1', admission.binding, addresses, generations]);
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
        // The serving Xray API can change its live handler/routing state with
        // the same process, files and sockets. Always reprove here under flock.
        const heldObserver = createOrdinaryScopedPathObserver({ plan: path, deadline, verify, portalId, readHost, testMain });
        const confirmed = await heldObserver.observePath('restored', identity, pins);
        if (!equal(confirmed.hosts.map(runtimeOf), generations)) {
            const changed = confirmed.hosts.find((host, i) => !equal(runtimeOf(host), generations[i]));
            throw markNativeFailure(unproved(), 'NATIVE_OPENING', changed?.nodeId ?? portalId);
        }
        return true;
    }
    async function verifyPreviewOpening(businessPath) {
        const operationId = randomUUID();
        const identity = { scope: operationId, operationId, fenceId: randomUUID(), planDigest: businessPath.planDigest };
        const windows = [];
        const verifyOwner = async () => performance.now() < deadline && await verify() === true;
        let failure;
        async function verifyDirect() {
            for (const [nodeId, peer] of input.peers) {
                try {
                    const { transport } = peer;
                    if (await transport.verifyMainConnection() !== true ||
                        await input.readDirectAuthority(nodeId, transport) !== peer.direct ||
                        await transport.verifyMainConnection() !== true) throw unproved();
                } catch { throw markScopeFailure(unproved(), { code: 'SCOPE:DIRECT', nodeId }); }
            }
        }
        try {
            await verifyDirect();
            for (const [nodeId, { transport }] of input.peers) {
                if (!admission.bootstraps.has(nodeId)) continue;
                const bootstrap = admission.bootstraps.get(nodeId);
                const verifyWindowOwner = async () => await verifyOwner() && await transport.verifyMainConnection() === true;
                try {
                    const window = await transport.openOrdinaryScopedReadWindow({
                        bootstrap: { ...bootstrap, scopedStop: { ...identity, nodeId } },
                        // The full closed manager-check list fits in 2 KiB. Requests remain exact hold/release frames.
                        timeout: Math.floor(deadline - performance.now()), maxFrameBytes: 2048, verifyOwner: verifyWindowOwner,
                    });
                    windows.push({ nodeId, window });
                } catch (error) {
                    throw markScopeFailure(error, { code: 'SCOPE:ACQUIRE', nodeId, reason: 'OPEN', ...holdDetailForError(error) });
                }
            }
            await verifyOpening(businessPath, identity);
            await verifyDirect();
            for (const [nodeId, peer] of input.peers) {
                for (const profile of ['main', 'bridge']) try {
                    const [[sha256, generation]] = await observeProfilePins(peer.transport, profile === 'bridge');
                    if (!equal({ sha256, generation: generation.join(':') }, pins[`${nodeId}:${profile}`])) throw unproved();
                } catch { throw markScopeFailure(unproved(), { code: 'SCOPE:OPENING', nodeId }); }
            }
            await verifyDirect();
        } catch (error) { failure = error; }
        for (const { nodeId, window } of windows.reverse()) {
            try { await window.release(); }
            catch (error) { failure ??= markScopeFailure(error, { code: 'SCOPE:OPENING', nodeId }); }
        }
        if (failure) throw failure;
        if (!await verifyOwner()) throw markScopeFailure(unproved(), { code: 'SCOPE:AUTHORITY' });
        if (!before.reused) return admissionRouteDigest(before.hosts);
    }
    return Object.freeze({ ...admission, binding, addresses, readHost, testMain, verifyOpening, verifyPreviewOpening });
}

module.exports = { prepareOrdinaryScopedNative };