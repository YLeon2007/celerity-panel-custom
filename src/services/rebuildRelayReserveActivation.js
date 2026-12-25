'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { setTimeout: wait } = require('node:timers/promises');
const { isDeepStrictEqual: equal } = require('node:util');
const { linkSnapshotBytes } = require('./rebuildLinkSnapshot');
const { observeSelectedProfilePins } = require('./rebuildOrdinaryLifecycle');
const { planPathController } = require('./rebuildPathController');
const { UNPROVED } = require('./rebuildShortLinkScope');
const { beginMainWrite, confirmMainWrite } = require('./mainDrift');

const fail = code => Object.assign(new Error(code), { code });
const need = (condition, code = UNPROVED) => { if (!condition) throw fail(code); };
const digest = value => createHash('sha256').update(value).digest('hex');
const key = ({ nodeId, profile }) => `${nodeId}:${profile}`;
const knownControllerRefusals = new Set(['stale', 'restored', 'invalid']);

async function readReserveProfilePins(transports, roles, { needsIdlePins = false, preview = false, complete = false } = {}) {
    const result = [];
    for (const [nodeId, role] of roles) {
        const profiles = role === 'reserve' || complete ? ['main', 'bridge'] : [role === 'portal' ? 'main' : 'bridge'];
        const pins = await observeSelectedProfilePins(transports.get(nodeId), profiles).catch(error => {
            if (needsIdlePins && role === 'reserve' && error.code === 'REBUILD_MAIN_AUTHORITY_UNPROVED') {
                if (error.detail === 'STEP:profile-pins-bridge-missing') {
                    throw fail(preview ? 'REBUILD_RELAY_RESERVE_BRIDGE_MISSING' : UNPROVED);
                }
                if (error.detail === 'STEP:profile-pins-open') throw fail(UNPROVED);
            }
            throw error;
        });
        result.push(...profiles.map((profile, i) => ({ nodeId, profile, sha256: pins[i][0], generation: pins[i][1] })));
    }
    return result;
}

async function prepareRelayReserveActivation({ plan, pins, roles, transports, portalVersion, verify, recheck,
    verifyBusySnapshotBeforeDispatch, retain, settle, preview, progress, displayName, directAuthority }) {
    const expected = new Map(pins.map(pin => [key(pin), pin]));
    const originals = new Map();
    const changed = [];
    let location, controllerDiff, portalRestart;
    const directNodeId = plan.directNodeId;
    const directTransport = directNodeId && transports.get(directNodeId);
    const allowLegacyDirect = Boolean(directNodeId && plan.snapshotTransition);
    const directPins = () => ['main', 'bridge'].map(profile => expected.get(key({ nodeId: directNodeId, profile })));
    const observeDirect = async () => {
        await verify();
        const authority = await directTransport.readOrdinaryScopedDirectAuthority(allowLegacyDirect);
        // No runtime re-attestation, network migration, or writes in Preview.
        const proof = await directTransport.checkActivation({ readOnly: true });
        need([authority, proof].every(value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value)));
        await verify();
        return { authority, proof };
    };
    let originalDirect, operativeDirect, settledDirect;
    if (directNodeId) {
        need(plan.simple && roles.get(directNodeId) === 'reserve' && directPins().every(Boolean));
        originalDirect = await observeDirect();
        need(originalDirect.authority === directAuthority, 'REBUILD_PREVIEW_CHANGED');
        operativeDirect = originalDirect;
    }
    const inverseDirection = plan.direction === 'add' ? 'remove' : 'add';
    const replacementScope = (role, direction, nodeId) => {
        const scope = plan.replacementScope(role, direction, nodeId);
        if (!scope.hotPortal || !portalRestart) return scope;
        const { hotPortal, ...restartScope } = scope;
        return { ...restartScope, restartPortal: true };
    };
    const phase = (stage, step) => {
        location = { stage, ...(step && { role: roles.get(step.nodeId), profile: step.profile }) };
    };
    const recordFailure = cause => {
        try { progress?.reserveActivationFailure?.({ ...location, code: cause?.code, detail: cause?.detail, controllerDiff }); }
        catch { /* Diagnostics do not affect the outcome or owner retention. */ }
    };
    const attest = async () => {
        await verify();
        const fresh = await readReserveProfilePins(transports, roles, { complete: !!plan.snapshotTransition });
        need(fresh.length === expected.size);
        for (const pin of fresh) {
            need(equal(pin, expected.get(key(pin))), 'REBUILD_PREVIEW_CHANGED');
        }
        await verify();
    };
    const inspect = async (step, sha, bytes, discover = false) => {
        phase('profile-inspect-read', step);
        const transport = transports.get(step.nodeId);
        const { generation } = expected.get(key(step));
        const read = step.profile === 'main'
            ? await transport.readOrdinaryScopedProfile('main', sha, { observeMainDrift: true })
            : await transport.readOrdinaryScopedProfile(step.profile, sha);
        need(Buffer.isBuffer(read) && read.equals(bytes));
        const role = roles.get(step.nodeId);
        const direction = sha === step.beforeSha256 ? plan.direction : inverseDirection;
        const reserveScope = replacementScope(role, direction, step.nodeId);
        phase('profile-inspect-runtime', step);
        let detail;
        const inspected = await transport.inspectFamilyProfile({ profile: step.profile, before: read, generation: generation.join(':'),
            ...((reserveScope.hotPortal || reserveScope.restartPortal) && { scope: reserveScope }), onRefusal(value) { detail = value; } });
        if (discover && reserveScope.hotPortal && inspected === 'restart-portal' && portalVersion === '26.3.27') {
            portalRestart = Object.freeze({ nodeId: step.nodeId, version: portalVersion });
        } else if (inspected !== true) {
            if (preview && reserveScope.hotPortal && detail === 'STEP:hot-portal-core') {
                throw Object.assign(fail('REBUILD_RELAY_RESERVE_PORTAL_CORE_UNSUPPORTED'), {
                    detail, portalCore: { nodeId: step.nodeId, version: portalVersion },
                });
            }
            throw Object.assign(fail(UNPROVED), { detail });
        }
        return read;
    };
    for (const step of plan.startup) {
        const slot = key(step), pin = expected.get(slot);
        const transport = transports.get(step.nodeId);
        need(pin?.sha256 === step.beforeSha256);
        const bytes = plan.changedProfileBytes(step.nodeId, step.profile);
        if (step.nodeId === directNodeId) {
            need(step.profile === 'main' && ['stagePair', 'prepareActivation', 'putPair'].every(name => typeof transport[name] === 'function'));
            originals.set(slot, bytes);
            continue;
        }
        need(typeof transport.replaceFamilyProfile === 'function');
        try {
            originals.set(slot, { before: await inspect(step, pin.sha256, bytes.before, true), after: bytes.after });
        } catch (cause) {
            recordFailure(cause);
            throw cause;
        }
    }
    const portal = transports.get(plan.controller.nodeId);
    let controllerDispatch = false;
    progress?.advance?.('controller', displayName?.(plan.controller.nodeId));
    const controller = portal.pathController({ verify, onDispatch() { controllerDispatch = true; } });
    const beforeController = await (plan.controller.desired ? controller.preflight() : controller.inspect());
    const controllerPlan = planPathController(beforeController, plan.controller.desired);
    need(equal(beforeController.config, plan.controller.prior) && beforeController.enabled === !!plan.controller.prior &&
        beforeController.running === !!plan.controller.prior && controllerPlan.action !== 'keep');
    let currentController = beforeController, receipt;
    const confirmController = async () => {
        const observed = await controller.inspect();
        if (!equal(observed, currentController)) {
            controllerDiff = Object.keys(currentController).filter(field => !equal(observed[field], currentController[field]));
            throw fail('REBUILD_PREVIEW_CHANGED');
        }
    };
    await attest();
    await confirmController();
    const binding = digest(linkSnapshotBytes({ scope: plan.binding, pins, controllerPlan, ...(portalRestart && { portalRestart }),
        ...(originalDirect && { direct: originalDirect }) }));

    let coldAddPrimary;
    if (portalRestart && plan.direction === 'add' && !plan.simple) {
        const primary = plan.controller.desired.groups.find(group => group.groupId === plan.linkId)?.paths[0];
        const registration = plan.openingPrimaryRegistration;
        need(registration?.nodeId === portalRestart.nodeId && primary?.pathId === 'primary' && primary.tag === registration.reverseTag);
        coldAddPrimary = { ...registration, direction: 'listener', healthPort: primary.probePort };
    }

    const ready = async (config, requiredPathId, waitMs = 12500) => {
        await confirmController();
        const group = config?.groups.find(group => group.groupId === plan.linkId);
        if (!group) return;
        const deadline = performance.now() + waitMs;
        for (;;) {
            const status = await controller.status(group.groupId);
            const age = Date.now() - Date.parse(status.observedAt);
            const selected = group.paths.find(path => path.pathId === status.activePathId);
            if (status.controller === 'running' && age >= -5000 && age <= 10000 && selected && selected.family === status.activeFamily &&
                (requiredPathId === undefined || selected.pathId === requiredPathId) &&
                status.paths.length === group.paths.length &&
                group.paths.every(path => status.paths.some(actual =>
                    actual.pathId === path.pathId && actual.family === path.family && actual.ok === true))) break;
            need(performance.now() < deadline, 'REBUILD_PATHS_UNAVAILABLE');
            await wait(300);
        }
        await confirmController();
    };
    const requirePrimary = async () => {
        const group = plan.controller.prior?.groups.find(group => group.groupId === plan.linkId);
        const primary = group?.paths.find(path => path.pathId === 'primary');
        need(primary);
        await confirmController();
        const status = await controller.status(group.groupId);
        const age = Date.now() - Date.parse(status.observedAt);
        need(status.controller === 'running' && age >= -5000 && age <= 10000 &&
            status.activePathId === 'primary' && status.activeFamily === primary.family &&
            status.paths.some(path => path.pathId === 'primary' && path.family === primary.family && path.ok === true),
        'REBUILD_PATHS_UNAVAILABLE');
    };
    const requireCarriers = async (carriers, waitForReady) => {
        // Drain every observation before an inverse can touch any profile.
        const startedAt = performance.now();
        const checks = await Promise.allSettled(carriers.map(async ({ nodeId, ...carrier }) => {
            const generation = expected.get(key({ nodeId, profile: carrier.profile })).generation.join(':');
            return transports.get(nodeId).checkReservePrimaryCarrier({ ...carrier, generation, waitForReady });
        }));
        // Bound the age of the older sample even when the peer or SSH stalls.
        need(waitForReady || performance.now() - startedAt <= 4000, 'REBUILD_PATHS_UNAVAILABLE');
        need(checks.every(check => check.status === 'fulfilled' && check.value === true), 'REBUILD_PATHS_UNAVAILABLE');
    };
    let uncertain = false, committing = false, submitted = false, primaryProbeRefused = false, directEntered = false;
    const markOnce = (steps, operationId) => {
        const ids = steps.filter(step => step.profile === 'main').map(step => step.nodeId);
        let mark;
        // DIRECT and Family share the same held reserve operation and write set.
        return () => mark ??= beginMainWrite(ids, { source: 'reserve', operationId });
    };
    const replaceDirect = async (step, mark) => {
        phase('direct-attest-before', step);
        await attest();
        need(equal(await observeDirect(), operativeDirect), 'REBUILD_PREVIEW_CHANGED');
        const [main, bridge] = directPins();
        const image = originals.get(key(step));
        const bridgeBytes = await directTransport.readOrdinaryScopedProfile('bridge', bridge.sha256);
        const pair = [
            { profile: 'main', config: JSON.parse(image.after) },
            { profile: 'bridge', config: JSON.parse(bridgeBytes) },
        ];
        need(Buffer.from(JSON.stringify(pair[0].config)).equals(image.after) &&
            Buffer.from(JSON.stringify(pair[1].config)).equals(bridgeBytes));
        // Coordinator only calls activate after exact Preview + PPP consent.
        // stagePair writes private temporary files, not the installed pair.
        phase('direct-stage', step);
        if (!submitted && verifyBusySnapshotBeforeDispatch) await verifyBusySnapshotBeforeDispatch();
        await directTransport.stagePair(pair);
        await attest();
        need(equal(await observeDirect(), operativeDirect), 'REBUILD_PREVIEW_CHANGED');
        // No ordinary compensation can infer the outcome of this step. The
        // original DIRECT manifest owns publication, restart and finalization.
        phase('direct-publish', step);
        const ticket = await mark();
        directEntered = submitted = true;
        await directTransport.prepareActivation();
        need(equal(await observeDirect(), operativeDirect), 'REBUILD_PREVIEW_CHANGED');
        await directTransport.putPair(pair);
        phase('direct-readback', step);
        const fresh = await readReserveProfilePins(transports, new Map([[directNodeId, 'reserve']]));
        need(fresh.length === 2 && fresh[0].sha256 === step.afterSha256 && !equal(fresh[0].generation, main.generation) &&
            fresh[1].sha256 === bridge.sha256, 'REBUILD_READBACK_MISMATCH');
        // This read verifies a marked write for confirmation; it is not a
        // comparison against a previously acknowledged baseline.
        const readMain = await directTransport.readOrdinaryScopedProfile('main', fresh[0].sha256);
        need(readMain.equals(image.after) &&
            (await directTransport.readOrdinaryScopedProfile('bridge', fresh[1].sha256)).equals(bridgeBytes), 'REBUILD_READBACK_MISMATCH');
        settledDirect = await observeDirect();
        need(settledDirect.proof !== operativeDirect.proof, 'REBUILD_READBACK_MISMATCH');
        // BRIDGE can rotate even when its exact octets and role did not change.
        for (const pin of fresh) expected.set(key(pin), pin);
        await attest();
        if (ticket) await confirmMainWrite(ticket, directNodeId, readMain, 'readback');
    };
    const replace = async (step, mark, inverse = false) => {
        const slot = key(step);
        const image = originals.get(slot);
        const [before, after] = inverse ? [image.after, image.before] : [image.before, image.after];
        const prior = expected.get(slot);
        const generation = prior.generation.join(':');
        if (inverse) {
            await verify();
            await inspect(step, prior.sha256, before);
            await verify();
        } else {
            phase('profile-attest-before', step);
            await attest();
        }
        let dispatched = false;
        let reply;
        const direction = inverse ? inverseDirection : plan.direction;
        const role = roles.get(step.nodeId);
        const beforeDispatch = !inverse && direction === 'remove' && role === 'portal' ? requirePrimary : undefined;
        if (!inverse && !submitted && verifyBusySnapshotBeforeDispatch) await verifyBusySnapshotBeforeDispatch();
        phase('profile-replace', step);
        const ticket = await mark();
        try {
            reply = await transports.get(step.nodeId).replaceFamilyProfile({ profile: step.profile, before, after, generation, verify,
                beforeDispatch, onDispatch() { dispatched = submitted = true; }, scope: replacementScope(role, direction, step.nodeId) });
            need(dispatched);
        } catch (cause) {
            uncertain ||= cause?.remoteOutcomeUncertain === true || dispatched && cause?.code !== 'REBUILD_FAMILY_PROFILE_REFUSED';
            if (!uncertain && dispatched && beforeDispatch && changed.length === 0 &&
                cause?.code === 'REBUILD_FAMILY_PROFILE_REFUSED' && cause.detail === 'STEP:primary-probe') {
                // This receiver acknowledgement precedes the first profile write.
                primaryProbeRefused = true;
                throw fail('REBUILD_PATHS_UNAVAILABLE');
            }
            throw cause;
        }
        uncertain = true;
        phase('profile-readback', step);
        need(typeof reply?.generation === 'string' && reply.generation !== generation, 'REBUILD_READBACK_MISMATCH');
        await verify();
        const [[sha256, stamp]] = await observeSelectedProfilePins(transports.get(step.nodeId), [step.profile]);
        need(sha256 === (inverse ? step.beforeSha256 : step.afterSha256) &&
            stamp.join(':') === reply.generation, 'REBUILD_READBACK_MISMATCH');
        expected.set(slot, { nodeId: step.nodeId, profile: step.profile, sha256, generation: stamp });
        const checked = await inspect(step, sha256, after);
        await verify();
        uncertain = false;
        if (ticket && step.profile === 'main') await confirmMainWrite(ticket, step.nodeId, checked, 'readback');
        if (!inverse) {
            // The local ACK and readback identify this step even if an
            // independent pin has moved. Inverse may still CAS this slot.
            changed.push(step);
            phase('profile-attest-after', step);
            await attest();
        }
    };
    const compensate = async operationId => {
        await confirmController();
        const markInverse = markOnce(changed, operationId);
        for (const step of changed.slice().reverse()) await replace(step, markInverse, true);
        if (receipt) {
            currentController = await controller.rollback(receipt);
            need(equal(currentController.config, beforeController.config) && currentController.running === beforeController.running &&
                currentController.enabled === beforeController.enabled && currentController.bootId === beforeController.bootId &&
                currentController.release === beforeController.release && currentController.generation !== receipt.after.generation);
        }
        await attest();
        await ready(plan.controller.prior);
        if (plan.siblingCarrier) {
            const restoredPrimary = portalRestart && changed.some(step => step.nodeId === portalRestart.nodeId) &&
                plan.openingPrimaryRegistration;
            await requireCarriers([plan.siblingCarrier, ...(restoredPrimary ? [restoredPrimary] : [])], true);
        }
    };
    const previewMainRestarts = preview && plan.direction === 'add'
        ? plan.startup.filter(({ nodeId, profile }) => nodeId === directNodeId ||
            profile === 'main' && !replacementScope(roles.get(nodeId), plan.direction, nodeId).hotPortal).map(row => row.nodeId)
        : undefined;
    return { binding, portalRestart, previewMainRestarts, async activate() {
        need(!preview && typeof retain === 'function', 'REBUILD_LOCK_LOST');
        const operationId = randomUUID();
        try {
            const waitForPaths = plan.controller.desired?.groups.some(group => group.groupId === plan.linkId);
            const verifyCarriers = (plan.direction === 'remove' && plan.primaryCarriers?.length) || plan.siblingCarrier;
            progress?.advance?.('recheck');
            progress?.plan?.(['recheck', ...plan.startup.map(() => 'publish'), 'verify',
                ...(coldAddPrimary ? ['wait-paths'] : []), 'controller', ...(waitForPaths ? ['wait-paths'] : []),
                ...(verifyCarriers ? ['traffic'] : []), 'verify', 'settle', 'finish']);
            phase('recheck');
            await recheck();
            if (portalRestart) {
                const step = plan.startup.find(row => row.nodeId === portalRestart.nodeId && row.profile === 'main');
                await inspect(step, step.beforeSha256, originals.get(key(step)).before);
            }
            phase('controller-inspect-before');
            await confirmController();
            phase('sibling-before');
            if (plan.siblingCarrier) await requireCarriers([plan.siblingCarrier], false);
            if (allowLegacyDirect) {
                if (verifyBusySnapshotBeforeDispatch) await verifyBusySnapshotBeforeDispatch();
                phase('direct-runtime-completion');
                if (await directTransport.completeOrdinaryScopedRuntime(originalDirect.authority, verify)) {
                    // The exact ACK is required before this existing execution
                    // check. Refresh the network proof, not Preview consent.
                    const proof = await directTransport.checkActivation({ readOnly: true });
                    need(typeof proof === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(proof) && proof !== originalDirect.proof,
                        'REBUILD_PREVIEW_CHANGED');
                    await verify();
                    operativeDirect = { authority: originalDirect.authority, proof };
                }
            }
            let index = 0;
            const markForward = markOnce(plan.startup, operationId);
            for (const step of plan.startup) {
                // DIRECT pair and native replacements both own their complete host RPC.
                progress?.advance?.('publish', displayName?.(step.nodeId), ++index, plan.startup.length);
                if (step.nodeId === directNodeId) await replaceDirect(step, markForward);
                else await replace(step, markForward);
            }
            progress?.advance?.('verify');
            phase('profiles-attest');
            await attest();
            for (const step of changed) await inspect(step, step.afterSha256, originals.get(key(step)).after);
            phase('controller-inspect-after');
            await confirmController();
            if (coldAddPrimary) {
                // The new router defaults to primary. Wait for that path to
                // register and pass its own health probe before the controller
                // can mistake reverse reconnect for an outage and select reserve.
                progress?.advance?.('wait-paths', displayName?.(coldAddPrimary.nodeId));
                phase('cold-add-primary-ready');
                await requireCarriers([coldAddPrimary], true);
                await verify();
            }
            progress?.advance?.('controller', displayName?.(plan.controller.nodeId));
            phase('controller-apply');
            controllerDispatch = false;
            try {
                receipt = await controller.apply(controllerPlan);
                need(controllerDispatch && receipt?.action === controllerPlan.action && equal(receipt.before, beforeController) &&
                    equal(receipt.after?.config, plan.controller.desired) && receipt.after.bootId === beforeController.bootId &&
                    receipt.after.generation !== beforeController.generation && receipt.after.running === !!plan.controller.desired &&
                    receipt.after.enabled === !!plan.controller.desired && receipt.after.release === controllerPlan.release);
            } catch (cause) {
                uncertain ||= cause?.remoteOutcomeUncertain === true || controllerDispatch && !knownControllerRefusals.has(cause?.detail);
                throw cause;
            }
            currentController = receipt.after;
            if (waitForPaths) progress?.advance?.('wait-paths', displayName?.(plan.controller.nodeId));
            phase('controller-ready');
            await ready(plan.controller.desired, coldAddPrimary || plan.simple ? 'primary' : undefined);
            const carriers = [...(plan.direction === 'remove' ? plan.primaryCarriers ?? [] : []),
                ...(plan.siblingCarrier ? [plan.siblingCarrier] : [])];
            phase('carriers-ready');
            if (carriers.length) {
                progress?.advance?.('traffic', carriers.length === 1 ? displayName?.(carriers[0].nodeId) : undefined);
                await requireCarriers(carriers, true);
            }
            progress?.advance?.('verify');
            phase('final-attest');
            await attest();
            const observed = plan.profiles.map(pin => ({ nodeId: pin.nodeId, profile: pin.profile,
                sha256: expected.get(key(pin))?.sha256 ?? pin.beforeSha256,
                ...(pin.nodeId === directNodeId && { generation: expected.get(key(pin)).generation }) }));
            progress?.advance?.('settle');
            phase('settle');
            await settle(observed, () => { committing = true; }, carriers.length || coldAddPrimary || plan.simple
                ? async () => {
                    await attest();
                    if (directNodeId) need(equal(await observeDirect(), settledDirect), 'REBUILD_READBACK_MISMATCH');
                    if (carriers.length) await requireCarriers(carriers, false);
                    if (coldAddPrimary || plan.simple) await ready(plan.controller.desired, 'primary', 0);
                }
                : undefined);
            progress?.advance?.('finish');
            return { status: 'applied' };
        } catch (cause) {
            recordFailure(cause);
            if (location?.stage === 'direct-runtime-completion' && !submitted) {
                // The receipt write can have landed, but no profile or service
                // change was dispatched. The outer lock must acknowledge handback.
                return { status: 'not-dispatched', allowed: false, retryAllowed: false, reserveReceiptStopped: true,
                    ...(cause?.code === 'REBUILD_L2TP_XRAY_BUSCTL_FAILED' && { reason: cause.code }) };
            }
            if (!directEntered && !uncertain && !committing && changed.length) {
                progress?.inverse?.(undefined, 1, 1);
                try { await compensate(operationId); }
                catch { uncertain = true; }
            }
            if (directEntered || uncertain || committing || cause?.remoteOutcomeUncertain === true) {
                retain();
                throw Object.assign(fail('REBUILD_MAIN_CUTOVER_UNRESOLVED'), { remoteOutcomeUncertain: true, retryAllowed: false });
            }
            if (changed.length) return { status: 'rolled-back', allowed: false, retryAllowed: false };
            if (!controllerDispatch && cause?.code === 'REBUILD_PATHS_UNAVAILABLE' &&
                (!submitted || primaryProbeRefused)) {
                return { status: 'not-dispatched', allowed: false, retryAllowed: false, reason: 'REBUILD_PATHS_UNAVAILABLE' };
            }
            throw cause;
        }
    } };
}

module.exports = { readReserveProfilePins, prepareRelayReserveActivation };
