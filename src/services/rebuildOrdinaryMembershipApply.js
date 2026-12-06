'use strict';

const { isDeepStrictEqual: equal } = require('node:util');
const { setTimeout: pause } = require('node:timers/promises');
const { profileBytes, profileSha256 } = require('./rebuildTransport');

const failure = code => Object.assign(new Error(code), { code });
const need = (value, code = 'REBUILD_PREVIEW_CHANGED') => { if (!value) throw failure(code); };
const configPath = '/etc/cc-agent/config.json';

// One original Apply/node lease, one ordinary portal writer. The additional
// pinned transports are observation-only, never a fallback writer.
async function activateOrdinaryMembership({ writer, reader, pair, before, observed, agentConfig, successor, card, target, sync,
    verify, verifyOwner, verifyTrust, verifyOptions, verifyProfiles, observeMain, observeProfilePins, readMain, retain,
    verifyPeers, closeWriter, closeReaders, finish, progress }) {
    let stopAttempted = false, liveProfiles = false;
    const bridge = pair.find(row => row.profile === 'bridge').config;
    const main = pair.find(row => row.profile === 'main').config;
    const bridgeSha = profileSha256(profileBytes(bridge)), configSha = profileSha256(agentConfig.after);
    const assertAgentConfig = async () => {
        need(await reader.verifyMainConnection() === true);
        const reply = await reader.observeMain(`set -eu; test ! -L /etc/cc-agent; test ! -L ${configPath}; `+
            `test -f ${configPath}; test "$(stat -c %s -- ${configPath})" -le 65536; exec /usr/bin/sha256sum -- ${configPath}`);
        need(reply?.code === 0 && reply.stderr === '' && reply.stdout === `${agentConfig.beforeSha256}  ${configPath}\n`);
    };
    const assertDrained = async () => {
        // Shutdown may atomically reformat MAIN. Compare all parsed fields,
        // including every client, to the original preimage. Bind that image
        // to a stable raw-file observation while leaving peer pins exact.
        await verifyProfiles(false);
        await assertAgentConfig();
        const [pin] = await observeProfilePins(reader);
        need(equal(await readMain(), before));
        need(equal(await reader.readExact('main', pin[0]), before));
        need(equal((await observeProfilePins(reader))[0], pin));
        await verifyOptions();
        await verify();
    };
    const running = async (sha256, flows) => {
        need(await reader.verifyMainConnection() === true);
        const proof = await observeMain(reader, card, true);
        need(proof.agentConfigPin.sha256 === sha256 && equal(proof.flows, flows));
        return proof;
    };
    const ready = async guard => {
        const until = performance.now() + 5000;
        do {
            await guard();
            const timeout = Math.min(1000, Math.floor(until - performance.now()));
            need(timeout > 0, 'REBUILD_MEMBERSHIP_AGENT_UNREADY');
            try {
                const reply = await sync._sendAgentRequest(card, 'GET', '/health', null, { timeout });
                need(reply?.status === 200 && performance.now() < until, 'REBUILD_MEMBERSHIP_AGENT_UNREADY');
                await guard();
                return;
            } catch (error) {
                // A started Type=simple unit may not yet listen. Retry only
                // bounded readiness observations, never the start or /sync.
                if (!['ECONNREFUSED', 'AGENT_OBSERVATION_TIMEOUT'].includes(error?.code)) throw error;
                await pause(100);
            }
        } while (performance.now() < until);
        throw failure('REBUILD_MEMBERSHIP_AGENT_UNREADY');
    };
    try {
        await verifyTrust();
        await verifyOptions();
        await verifyProfiles(true);
        need(equal(await observeMain(reader, card, true), observed));
        await verify();
        stopAttempted = true;
        await writer.stopMembershipAgent();
        await assertDrained();
        await writer.stagePair(pair);
        await assertDrained();
        progress?.success();
        progress?.start('publish');
        await verifyOwner();
        await writer.putPair(pair, () => { liveProfiles = true; });
        need(liveProfiles);
        await assertAgentConfig();
        await verifyOptions();
        await verify();
        await writer.putMembershipAgentConfig(agentConfig); // final SHA CAS lives at the atomic rename
        await verify();
        await writer.startMembershipAgent();
        await ready(verify);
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
        await sync.syncRebuildNodeUsersAfterResume(target.nodeId, { verifyFence: verifyResume });
        progress?.success();
        progress?.start('verify');
        await verifyResume(target);
        await closeWriter();
        await verifyPeers();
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
        await finish({ mainSha256: mainPin[0], verify, verifyOwner });
        await verifyOwner();
        return 'applied';
    } catch {
        if (!liveProfiles) {
            try {
                await verifyOwner();
                if (stopAttempted) {
                    need(await reader.verifyMainConnection() === true);
                    await verifyOwner();
                    await writer.restoreMembershipAgent();
                    await ready(verifyOwner);
                    await running(agentConfig.beforeSha256, observed.flows);
                }
                await verifyOwner();
                await closeWriter();
                await closeReaders();
                await verifyOwner();
                return 'not-dispatched';
            } catch { /* Unconfirmed recovery or cleanup is not handback. */ }
        }
        retain();
        throw Object.assign(failure('REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN'), { remoteOutcomeUncertain: true, retryAllowed: false });
    }
}

module.exports = { activateOrdinaryMembership };
