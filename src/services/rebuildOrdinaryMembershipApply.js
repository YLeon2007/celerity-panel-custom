'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { setTimeout: pause } = require('node:timers/promises');
const { profileBytes, profileSha256 } = require('./rebuildTransport');
const { stockSyncIsNoop } = require('./rebuildTransitMainApply');

const failure = code => Object.assign(new Error(code), { code });
const need = (value, code = 'REBUILD_PREVIEW_CHANGED') => { if (!value) throw failure(code); };
const configPath = '/etc/cc-agent/config.json';
const agentReadinessBudgetMs = 30_000;
const transportReasons = new Set(['ssh-timeout', 'ssh-no-reply', 'missing-exit', 'invalid-reply', 'remote-refused', 'sequence']);
const localReasons = new Map([['REBUILD_PREVIEW_CHANGED', 'preimage'], ['REBUILD_LOCK_LOST', 'lock'],
    ['REBUILD_MEMBERSHIP_AGENT_CONNECTION_CHANGED', 'agent-connection'],
    ['REBUILD_MAIN_AUTHORITY_UNPROVED', 'agent-connection'],
    ['REBUILD_L2TP_BINDING_MISMATCH', 'agent-connection'], ['REBUILD_L2TP_IDENTITY_CHANGED', 'agent-connection'],
    ['REBUILD_MEMBERSHIP_AGENT_CONFIG_SHA_CHANGED', 'agent-config-sha'],
    ['REBUILD_MEMBERSHIP_OPTIONS_CHANGED', 'options'], ['REBUILD_MEMBERSHIP_SNAPSHOT_CHANGED', 'snapshot'],
    ['REBUILD_LINK_CHANGED', 'snapshot'], ['REBUILD_MEMBERSHIP_PROFILES_CHANGED', 'profiles'],
    ['REBUILD_READBACK_MISMATCH', 'readback'], ['REBUILD_NODE_COMMAND_FAILED', 'remote-refused'],
    ['REBUILD_MEMBERSHIP_AGENT_UNREADY', 'health'], ['REBUILD_NODE_USER_SYNC_UNCONFIRMED', 'sync-ack']]);

// Label only the known preimage refusal; keep authority and transport errors
// intact. Neither their text nor the inputs are logged.
async function checked(check, code) {
    let result;
    try { result = await check(); }
    catch (error) { if (error?.code !== 'REBUILD_PREVIEW_CHANGED') throw error; throw failure(code); }
    need(result !== false, code);
    return result;
}

// One original Apply/node lease, one ordinary portal writer. The additional
// pinned transports are observation-only, never a fallback writer.
async function activateOrdinaryMembership({ writer, reader, pair, before, observed, agentConfig, successor, card, target, sync,
    verify, verifyOwner, owned, verifyBindings, verifyTrust, verifyOptions, verifyProfiles, observeMain, observeProfilePins, readMain, retain,
    verifyPeers, closeWriter, closeReaders, beforeStop, settledByFinish, finish, progress }) {
    let stopAttempted = false, liveProfiles = false, pairConfirmed = false;
    let configWriteUnconfirmed = false, startAttempted = false;
    let phase = 'preflight';
    const bridge = pair.find(row => row.profile === 'bridge').config;
    const main = pair.find(row => row.profile === 'main').config;
    const bridgeSha = profileSha256(profileBytes(bridge)), configSha = profileSha256(agentConfig.after);
    const connectionCode = 'REBUILD_MEMBERSHIP_AGENT_CONNECTION_CHANGED';
    const options = () => checked(verifyOptions, 'REBUILD_MEMBERSHIP_OPTIONS_CHANGED');
    const snapshot = () => checked(verify, 'REBUILD_MEMBERSHIP_SNAPSHOT_CHANGED');
    const owner = () => checked(verifyOwner, 'REBUILD_LOCK_LOST');
    const profilesCode = 'REBUILD_MEMBERSHIP_PROFILES_CHANGED';
    const profiles = includeMain => checked(() => verifyProfiles(includeMain), profilesCode);
    const connection = async () => need(await checked(() => reader.verifyMainConnection(), connectionCode) === true, connectionCode);
    const recoveryGuard = async () => {
        await owner();
        await checked(verifyBindings, connectionCode);
        await connection(); // original reader, current card binding and agent endpoint
        await owner();
        return true;
    };
    const recoveryCurrent = () => owned() === true && reader.mainConnectionIssue() === undefined;
    const assertAgentConfig = async () => {
        await connection();
        const reply = await reader.observeMain(`set -eu; test ! -L /etc/cc-agent; test ! -L ${configPath}; `+
            `test -f ${configPath}; test "$(stat -c %s -- ${configPath})" -le 65536; exec /usr/bin/sha256sum -- ${configPath}`);
        need(reply?.code === 0 && reply.stderr === '' && reply.stdout === `${agentConfig.beforeSha256}  ${configPath}\n`,
            'REBUILD_MEMBERSHIP_AGENT_CONFIG_SHA_CHANGED');
    };
    const assertDrained = async () => {
        // Shutdown may atomically reformat MAIN. Compare all parsed fields,
        // including every client, to the original preimage. Bind that image
        // to a stable raw-file observation while leaving peer pins exact.
        await profiles(false);
        await assertAgentConfig();
        const [pin] = await observeProfilePins(reader);
        need(equal(await readMain(), before), profilesCode);
        need(equal(await reader.readExact('main', pin[0]), before), profilesCode);
        need(equal((await observeProfilePins(reader))[0], pin), profilesCode);
        await options();
        await snapshot();
    };
    const running = async (sha256, flows) => {
        need(await reader.verifyMainConnection() === true);
        const proof = await observeMain(reader, card, true);
        need(proof.agentConfigPin.sha256 === sha256 && equal(proof.flows, flows));
        return proof;
    };
    const ready = async guard => {
        const until = performance.now() + agentReadinessBudgetMs;
        const unready = 'REBUILD_MEMBERSHIP_AGENT_UNREADY';
        while (performance.now() < until) {
            await guard();
            const timeout = Math.min(1000, Math.floor(until - performance.now()));
            need(timeout > 0, unready);
            let reply;
            try {
                reply = await sync._sendAgentRequest(card, 'GET', '/health', null, { timeout });
            } catch (error) {
                // A started Type=simple unit may not yet listen. Retry only
                // bounded readiness observations, never the start or /sync.
                // Axios can report its request timer before the AbortSignal.
                const axiosTimeout = error?.isAxiosError === true && error.request && error.code === 'ECONNABORTED';
                if (error?.response || error?.request?.res || error?.httpStatus != null ||
                    (!axiosTimeout && !['ECONNREFUSED', 'AGENT_OBSERVATION_TIMEOUT'].includes(error?.code))) throw error;
                const remaining = until - performance.now();
                if (remaining <= 0) break;
                await pause(Math.min(100, remaining));
                continue;
            }
            need(reply?.status === 200 && performance.now() < until, unready);
            await guard();
            need(performance.now() < until, unready);
            return;
        }
        throw failure(unready);
    };
    try {
        await verifyTrust();
        await options();
        await profiles(true);
        need(equal(await observeMain(reader, card, true), observed), profilesCode);
        await snapshot();
        await beforeStop?.();
        stopAttempted = true;
        phase = 'agent-stop';
        await writer.stopMembershipAgent();
        phase = 'stage';
        await assertDrained();
        await writer.stagePair(pair);
        await assertDrained();
        progress?.success();
        progress?.start('publish');
        phase = 'publish';
        await owner();
        await writer.putPair(pair, () => { liveProfiles = true; });
        need(liveProfiles, profilesCode);
        pairConfirmed = true;
        phase = 'agent-config';
        await assertAgentConfig();
        await options();
        await snapshot();
        configWriteUnconfirmed = true;
        await writer.putMembershipAgentConfig(agentConfig); // final SHA CAS lives at the atomic rename
        configWriteUnconfirmed = false;
        await snapshot();
        phase = 'agent-start';
        startAttempted = true;
        await writer.startMembershipAgent();
        phase = 'agent-health';
        await ready(snapshot);
        const resume = await running(configSha, successor);
        need(!equal(resume.agent, observed.agent));
        const verifyResume = async endpoint => {
            need(equal(target, endpoint));
            const current = await running(configSha, successor);
            need(equal(current.agent, resume.agent) && equal(current.agentConfigPin, resume.agentConfigPin) &&
                equal(current.xray, resume.xray));
            await verify();
            return true;
        };
        phase = 'agent-reconcile';
        const flows = new Map(successor);
        const staged = Buffer.from(profileBytes(main));
        // The stock agent marks MAIN dirty before returning the /sync ACK.
        // Prove the persisted client sets already match the exact payload so
        // the delayed flush cannot invalidate the source MAIN receipt.
        await sync.syncRebuildNodeUsersAfterResume(target.nodeId, { verifyFence: verifyResume,
            verifyPayload: async (endpoint, users) => await verifyResume(endpoint) &&
                stockSyncIsNoop(staged, [...flows.keys()], flows, users),
        });
        progress?.success();
        progress?.start('verify');
        phase = 'verify';
        await verifyResume(target);
        await closeWriter();
        await checked(verifyPeers, profilesCode);
        const [mainPin, bridgePin] = await observeProfilePins(reader);
        need(bridgePin[0] === bridgeSha && equal(await reader.readExact('bridge', bridgeSha), bridge), 'REBUILD_READBACK_MISMATCH');
        need(equal(await reader.readExact('main', mainPin[0]), main), 'REBUILD_READBACK_MISMATCH');
        const readback = await running(configSha, successor);
        need(equal([readback.main, readback.generation], mainPin) && equal(readback.agent, resume.agent) &&
            equal(readback.xray, resume.xray));
        await closeReaders();
        await verify();
        progress?.success();
        progress?.start('finish');
        phase = 'finish';
        await finish({ mainSha256: mainPin[0], verify, verifyOwner });
        if (!settledByFinish) await verifyOwner();
        return 'applied';
    } catch (error) {
        if (!liveProfiles) {
            try {
                await verifyOwner();
                if (stopAttempted) {
                    need(await reader.verifyMainConnection() === true);
                    await verifyOwner();
                    await writer.restoreMembershipAgent();
                    await ready(verifyOwner);
                    const restored = await running(agentConfig.beforeSha256, observed.flows);
                    need(restored.main === observed.main && equal(await readMain(), before));
                }
                await verifyOwner();
                await closeWriter();
                await closeReaders();
                await verifyOwner();
                return 'not-dispatched';
            } catch { /* Unconfirmed recovery or cleanup is not handback. */ }
        }
        retain();
        if (pairConfirmed && !configWriteUnconfirmed && !startAttempted) {
            // Restore availability, not the Apply: same writer, on-disk
            // config, no /sync or finish. The transport also rejects any
            // unconfirmed write or previously attempted start.
            try {
                await recoveryGuard();
                await writer.startMembershipAgent(recoveryGuard, recoveryCurrent);
                await ready(recoveryGuard);
            } catch { /* Best effort cannot change the original unknown. */ }
        }
        const reason = transportReasons.has(error?.membershipReason) ? error.membershipReason : localReasons.get(error?.code) ?? 'unconfirmed';
        try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.membership.unknown', phase, reason })); }
        catch { /* Do not change the outcome for a log failure. */ }
        throw Object.assign(failure('REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN'), { remoteOutcomeUncertain: true, retryAllowed: false });
    }
}

module.exports = { activateOrdinaryMembership };
