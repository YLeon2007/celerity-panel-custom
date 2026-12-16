'use strict';

const { createHash, createHmac, randomBytes } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { isDeepStrictEqual } = require('node:util');
const { serializeLinkHealth, publishLinkHealth, publicationFailed, checkedHealthWrite } = require('./rebuildLinkHealthPublication');
const { MAIN_CARD_SELECT, mainCardBinding } = require('./rebuildMainAuthority');
const { validDialerAddress } = require('./rebuildReverseTcpRtt');
const { cascadeDialAddress, sanitizeIpVersionInput } = require('../utils/cascadeTransport');
const { projectPathObservation } = require('./rebuildPathObservation');

const appliedStatuses = ['deployed', 'online', 'offline'];
const isReverse = link => (link.mode ?? 'reverse') === 'reverse';
const isKcp = link => link.tunnelTransport === 'kcp';
const hasKcpStatus = link => isKcp(link) || link.rebuildKcpApplied !== undefined;
const hasPathGroupStatus = link => link.dualStack === true || link.rebuildAppliedPathGroup !== undefined;
const singleFamilyFilter = { dualStack: { $ne: true }, rebuildAppliedPathGroup: { $exists: false } };
const noObservation = { lastHealthCheck: null, latencyMs: null };
const unverified = Object.freeze({ status: 'deployed', ...noObservation, lastError: '' });
const observationSelect = '+rebuildApplied +rebuildApplyEpoch +rebuildReverseObservation +rebuildPathObservation +rebuildKcpApplied +rebuildAppliedPathGroup';
const maxAgeMs = 90_000;
const maxLatencyAgeMs = 180_000;
// 1.6.52 casts and compares the whole ordered proof, and its lean public
// view can copy unknown root fields. Store age and SSH affinity only here.
const latencyBindingKey = randomBytes(32);
const latencies = new Map();
const maxLatencies = 4096;
const timeoutMs = 2_000; // Mongo reads/writes.
const primary = { readPreference: 'primary' };
const rttRead = { ...primary, maxTimeMS: timeoutMs, timeoutMS: timeoutMs };
// Agent samples the native heartbeat for 11s, with a 13s handler deadline.
const observationTimeoutMs = 15_000;
const concurrency = 5;
const batchSize = 50;
const sha256 = input => createHash('sha256').update(input).digest('hex');
const id = value => String(value?._id ?? value);
const objectId = value => /^[a-f0-9]{24}$/.test(value);

// The existing applied tuple is relay authority and does not encode transport
// or security. Keep that receipt unchanged. This separate display-only stamp
// is written by Rebuild settlement, never by an observer or a draft writer.
function kcpApplyFingerprint(link, epoch) {
    return sha256(JSON.stringify(['rebuild-kcp-apply-v1', epoch, id(link._id), id(link.portalNode), id(link.bridgeNode),
        link.mode, link.tunnelProtocol ?? 'vless', link.tunnelTransport, link.tunnelSecurity ?? 'none',
        link.tunnelPort, link.tunnelUuid, link.tunnelEncryption, link.rebuildTlsServerName,
        link.kcpHeader, link.kcpMtu, link.kcpTti, link.kcpUplinkCapacity, link.kcpDownlinkCapacity]));
}

function hasCurrentKcpApply(link) {
    const { rebuildApplied: receipt, rebuildApplyEpoch: epoch, rebuildKcpApplied: stamp } = link;
    const { mode = 'reverse', tunnelPort, tunnelUuid } = link;
    const protocol = mode === 'reverse' ? 'vless' : (link.tunnelProtocol ?? 'vless');
    return isKcp(link) && link.active === true && !link.rebuildDelete && !link.lifecycle
        && ['none', 'tls'].includes(link.tunnelSecurity ?? 'none')
        && ['forward', 'reverse'].includes(mode) && ['vless', 'vmess'].includes(protocol)
        && [link._id, link.portalNode, link.bridgeNode].map(id).every(objectId) && id(link.portalNode) !== id(link.bridgeNode)
        && Number.isInteger(tunnelPort) && tunnelPort >= 1 && tunnelPort <= 65535
        && typeof tunnelUuid === 'string' && /^\S+$/.test(tunnelUuid)
        && receipt && Object.keys(receipt).length === 5 && receipt.mode === mode && receipt.protocol === protocol
        && receipt.port === tunnelPort && receipt.uuid === tunnelUuid
        && id(receipt.listener) === id(mode === 'reverse' ? link.portalNode : link.bridgeNode)
        && typeof epoch === 'string' && /^[a-f0-9]{32}$/.test(epoch) && stamp === kcpApplyFingerprint(link, epoch);
}

function projectLinkHealth(row, rebuild, now = Date.now()) {
    if (rebuild && hasPathGroupStatus(row)) {
        // A TCP or reverse-receiver sample covers only one family. Live health
        // for a path group comes from the attested source controller.
        const { rebuildAppliedPathGroup, rebuildApplied, rebuildApplyEpoch, rebuildReverseObservation, rebuildPathObservation,
            rebuildKcpApplied, observationExpiresAt, tunnelVerification, ...link } =
            typeof row.toObject === 'function' ? row.toObject() : row;
        const status = appliedStatuses.includes(link.status)
            ? row.rebuildApplied === null ? 'pending' : 'deployed' : link.status;
        return { ...link, ...noObservation, status, tunnelState: 'unknown',
            ...(['pending', 'deployed'].includes(status) && { lastError: '' }), ...projectPathObservation(row, now, maxAgeMs) };
    }
    if (!hasKcpStatus(row)) return rebuild ? projectReverseHealth(row, now) : row;
    const { rebuildKcpApplied, rebuildApplied, rebuildApplyEpoch, rebuildReverseObservation, rebuildPathObservation,
        observationExpiresAt, tunnelVerification, applicationState, routeState, clientReadiness,
        xrayReadiness, pppReadiness, ...link } = typeof row.toObject === 'function' ? row.toObject() : row;
    const applied = appliedStatuses.includes(link.status);
    const proved = applied && rebuild && hasCurrentKcpApply(row);
    // cc-agent 1.5.1's authenticated observation only supports the native
    // reverse TCP/REALITY receiver. A success applying mKCP isn't a probe.
    return { ...link, ...noObservation, tunnelState: 'unknown',
        ...(applied ? { lastError: '', status: proved ? 'deployed' : 'pending',
            tunnelVerification: proved ? 'mkcp_runtime_unsupported' : 'mkcp_apply_unconfirmed' } : {}) };
}

const tupleFilter = {
    ...singleFamilyFilter,
    active: true, mode: 'reverse', lifecycle: null, rebuildDelete: { $ne: true },
    status: { $in: appliedStatuses }, tunnelProtocol: 'vless', tunnelTransport: 'tcp', tunnelSecurity: 'reality',
    'rebuildApplied.mode': 'reverse', 'rebuildApplied.protocol': 'vless', rebuildKcpApplied: { $exists: false },
};

function subject(link) {
    const { rebuildApplied: receipt, rebuildApplyEpoch: epoch, updatedAt, tunnelUuid, tunnelPort } = link;
    const family = link.ipVersion === undefined ? 4 : sanitizeIpVersionInput({ ipVersion: link.ipVersion }).fields.ipVersion;
    const linkId = id(link._id), listener = id(link.portalNode), dialer = id(link.bridgeNode);
    if (!family || !receipt || Object.keys(receipt).length !== 5 || hasKcpStatus(link) || hasPathGroupStatus(link)
        || link.active !== true || link.rebuildDelete || link.lifecycle
        || (family === 6 && epoch === undefined)
        || !appliedStatuses.includes(link.status) || link.mode !== 'reverse'
        || link.tunnelSecurity !== 'reality' || link.tunnelProtocol !== 'vless' || link.tunnelTransport !== 'tcp'
        // The rebuild composer only enables VLESS decryption for security=none.
        || ![undefined, 'vless-enc', 'none'].includes(link.tunnelEncryption)
        || receipt.mode !== 'reverse' || receipt.protocol !== 'vless' || id(receipt.listener) !== listener
        || ![linkId, listener, dialer].every(objectId) || listener === dialer
        || !Number.isInteger(tunnelPort) || tunnelPort < 1 || tunnelPort > 65535 || receipt.port !== tunnelPort
        || typeof tunnelUuid !== 'string' || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(tunnelUuid)
        || receipt.uuid !== tunnelUuid || !(updatedAt instanceof Date) || !Number.isFinite(updatedAt.getTime())
        || (epoch !== undefined && (typeof epoch !== 'string' || !/^[a-f0-9]{32}$/.test(epoch)))) return null;
    // Older rebuild receipts are usable; legacy rows without a receipt are not.
    // New Apply always rotates the epoch, even if the desired tuple is identical.
    // Preserve the stock proof digest for IPv4, including explicit ipVersion=4.
    return { linkId, listener, dialer, family, port: receipt.port, identity: sha256(tunnelUuid.toLowerCase()),
        generation: sha256(JSON.stringify([linkId, listener, dialer, tunnelPort, tunnelUuid, link.tunnelEncryption,
            updatedAt.getTime(), epoch, ...(family === 6 ? [6] : [])])) };
}

const dateMs = date => date instanceof Date ? date.getTime() : NaN;
function latencyTime(sample, row) {
    const at = dateMs(sample?.latencyObservedAt);
    return Number.isFinite(sample?.latencyMs) && sample.latencyMs > 0 && at > +row.updatedAt ? at : NaN;
}
const freshLatency = (at, now) => at <= now && now - at <= maxLatencyAgeMs;
const sameProof = (a, b) => isDeepStrictEqual(a, b) && isDeepStrictEqual(Object.keys(a ?? {}), Object.keys(b ?? {}));

function latencyState(row, target) {
    const proof = row.rebuildReverseObservation;
    if (!target || proof?.generation !== target.generation) return;
    const rtt = latencies.get(target.linkId);
    if (rtt && sameProof(proof, rtt.proof)) return rtt;
}

function rememberedLatency(row, target) {
    const state = latencyState(row, target);
    return state?.verified ? state.rtt : undefined;
}

const bindingHash = fields => createHmac('sha256', latencyBindingKey).update(JSON.stringify(fields)).digest('hex');
function selectedIpv6(node) {
    try { return cascadeDialAddress({ ipVersion: 6 }, node); }
    catch { return null; }
}
function latencyCard(node, family) {
    if (!node?.xray?.agentToken || (!node.ssh?.password && !node.ssh?.privateKey)) return null;
    try {
        return bindingHash([mainCardBinding(node), node.xray.agentPort, node.xray.agentTls,
            node.ssh.port, node.ssh.username, node.ssh.password, node.ssh.privateKey,
            ...(family === 6 ? [selectedIpv6(node)] : [])]);
    } catch { return null; } // Invalid stored identity is a confirmed refusal for RTT only.
}

function rememberLatency(linkId, state) {
    latencies.delete(linkId);
    if (!state) return;
    latencies.set(linkId, state);
    if (latencies.size > maxLatencies) latencies.delete(latencies.keys().next().value);
}

function resolveLatency(row, target, previous, probe, checkedCard, established) {
    const { card, peer, checkedPeer, sample, boundAt } = probe;
    const changed = (before, after) => before !== undefined && after !== undefined && before !== after;
    const rebound = changed(previous?.card, card) || changed(previous?.peer, peer);
    const moved = changed(card, checkedCard) || changed(peer, checkedPeer);
    const now = Date.now();
    // A failed read cannot attest a new RTT or extend the previous timestamp.
    // A confirmed change is sticky across A -> B -> A, even with a warm cache.
    const prior = row.rebuildReverseObservation;
    const priorAt = dateMs(prior?.observedAt);
    const initialFloor = prior?.generation === target.generation && Number.isFinite(priorAt) ? priorAt : -Infinity;
    const floor = Math.max(previous?.floor ?? initialFloor, rebound ? boundAt : -Infinity, moved ? now : -Infinity);
    const verified = Boolean(card && checkedCard === card && peer && checkedPeer === peer);
    const retained = !rebound && !moved && freshLatency(previous?.rtt?.at, now) ? previous.rtt : undefined;
    const at = latencyTime(sample, row);
    const fresh = established && verified && at > floor && at > (retained?.at ?? -Infinity) && freshLatency(at, now);
    const showRetained = Boolean(retained && previous?.verified && card && card === previous.card);
    return { card: checkedCard === undefined ? card : checkedCard,
        peer: checkedPeer === undefined ? (peer === undefined ? previous?.peer : peer) : checkedPeer,
        floor, verified: verified || showRetained, rtt: fresh ? { ms: sample.latencyMs, at } : retained };
}

// Read-time expiry also covers a stopped cron, and raw legacy status is never proof.
function projectReverseHealth(row, now = Date.now()) {
    const { rebuildApplied, rebuildReverseObservation: proof, rebuildPathObservation, rebuildApplyEpoch, observationExpiresAt, ...link } = row;
    if (!isReverse(link)) {
        // Forward settlement changes the status to deployed without clearing
        // the old TCP sample. Family-aware rows need a fresh post-Apply read.
        if (link.ipVersion !== undefined && !['online', 'offline'].includes(link.status)) {
            return { ...link, ...noObservation };
        }
        return link;
    }
    if (!appliedStatuses.includes(link.status)) return { ...link, ...noObservation };
    const observedAt = proof?.observedAt instanceof Date ? proof.observedAt.getTime() : NaN;
    const expiresAt = observedAt + maxAgeMs;
    const target = subject(row);
    if (proof?.version === 1 && proof.established === true && typeof proof.generation === 'string'
        && observedAt <= now && now < expiresAt
        && proof.generation === target?.generation) {
        const rtt = rememberedLatency(row, target);
        const latencyMs = freshLatency(rtt?.at, now) ? rtt.ms : null;
        return { ...link, ...unverified, status: 'online', latencyMs, lastHealthCheck: proof.observedAt, observationExpiresAt: expiresAt };
    }
    // Explicit null (unlike a missing receipt on legacy rows) marks a draft
    // that has never been applied. A previous TCP check could overwrite it.
    return { ...link, ...unverified, status: rebuildApplied === null ? 'pending' : 'deployed' };
}

// Drawer-only projection. Do not change status, health, or client-proof contracts for a negative reply.
function reverseSample(row) {
    const proof = row.rebuildReverseObservation;
    const target = subject(row);
    if (proof?.version !== 1 || typeof proof.generation !== 'string'
        || proof.generation !== target?.generation
        || !(proof.established === true || (proof.established === false && proof.confirmed === true))) return;
    const at = proof.observedAt instanceof Date ? proof.observedAt.getTime() : NaN;
    if (!Number.isFinite(at) || at <= 0) return;
    const status = proof.established ? 'online' : 'deployed';
    const rtt = proof.established ? rememberedLatency(row, target) : undefined;
    const rttAt = rtt?.at;
    const latencyMs = rtt?.ms ?? null;
    // Late advisory RTT must not change the identity of a paused proof.
    return { id: target.linkId, key: JSON.stringify([target.generation, at, status, proof.latencyMs]),
        at, expires: at + maxAgeMs, status, latencyMs,
        ...(latencyMs !== null && { latencyAt: rttAt, latencyExpiresAt: rttAt + maxLatencyAgeMs }) };
}

function reverseDrawerEvidence(sample, now) {
    if (!sample || sample.at > now) return {};
    return { lastObservationAt: new Date(sample.at).toISOString(),
        ...(sample.status === 'deployed' && now < sample.expires && { disconnectExpiresAt: sample.expires }) };
}

async function getObservation(request, node, { linkId, port, identity }) {
    const challenge = randomBytes(16).toString('hex');
    const query = new URLSearchParams({ port: String(port), challenge, identity });
    const startedAt = Date.now();
    const start = performance.now();
    try {
        const response = await request(node, `/rebuild/reverse-observation/${linkId}?${query}`, observationTimeoutMs);
        if (response.status !== 200 || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(response.headers?.['content-type'])
            || typeof response.data !== 'string' || Buffer.byteLength(response.data) > 1024) return null;
        const body = JSON.parse(response.data);
        // All valid string values are hex. Count JSON member names as well as
        // parsed keys so a duplicate key cannot disappear into JSON.parse.
        if (!body || Object.keys(body).length !== 5 || response.data.match(/"(?:[^"\\]|\\.)*"\s*:/g)?.length !== 5
            || body.version !== 1 || body.linkId !== linkId || body.port !== port || body.challenge !== challenge
            || typeof body.established !== 'boolean') return null;
        const now = Date.now();
        return performance.now() - start < observationTimeoutMs && now >= startedAt && now - startedAt < observationTimeoutMs
            ? body.established : null;
    } catch {
        // Axios errors contain credential-bearing request config. Never export or log them.
        return null;
    }
}

function createReverseObserver({ Link, Node, request, readLatency, sweepPaths }) {
    const inFlight = new Map(), background = new Map();
    let sweeping = false, manualBusy = false, cursor;
    const receiver = (listener, options = primary) => Node.findOne({ _id: listener, active: true, type: 'xray', useCustomConfig: { $ne: true },
        cascadeRole: { $in: ['portal', 'relay'] } }, undefined, options).select(`${MAIN_CARD_SELECT} ipv6 ssh.password ssh.privateKey`)
        .maxTimeMS(timeoutMs).lean();
    async function peerIp({ dialer, family }) {
        try {
            const node = await Node.findOne({ _id: dialer, active: true }, family === 6 ? 'ipv6' : 'ip', rttRead).lean();
            if (family === 6) return selectedIpv6(node);
            const ip = node?.ip;
            return validDialerAddress(ip) ? ip : null;
        } catch { return undefined; } // Unverified, unlike an acknowledged missing/invalid peer.
    }
    async function probeLatency(node, target, measure) {
        const card = latencyCard(node, target.family);
        const local = target.family === 6 ? selectedIpv6(node) : undefined;
        const ip = card && local !== null ? await peerIp(target) : undefined;
        const boundAt = Date.now();
        if (!ip) return { card, peer: ip, boundAt };
        let sample;
        if (measure && readLatency) {
            try { sample = await readLatency(node, target.port, ip, ...(local === undefined ? [] : [local])); }
            catch { /* Advisory only. */ }
        }
        const checked = await peerIp(target);
        return { card, peer: bindingHash(ip), checkedPeer: checked ? bindingHash(checked) : checked, sample, boundAt };
    }

    function collectAfterProof(row, target, proof, node, previous, pending) {
        const { linkId, listener } = target;
        // Bound per-link continuations as well as the SSH service's separate
        // worker/slot queue. No deferred DB writes or publication lock held.
        if (background.has(linkId) || background.size >= batchSize) return;
        const work = (async () => {
            const probe = await probeLatency(node, target, proof.established);
            if (latencies.get(linkId) !== pending) return;
            let checkedCard;
            try { checkedCard = latencyCard(await receiver(listener, rttRead), target.family); } catch { /* Unverified. */ }
            const state = resolveLatency(row, target, previous, probe, checkedCard, proof.established);
            // Read the current applied subject as well as the exact proof:
            // Apply and a stock observer need not touch this process's state.
            const current = await Link.findOne({ _id: row._id, ...tupleFilter }, undefined, rttRead)
                .select(observationSelect).lean();
            if (latencies.get(linkId) === pending && current && subject(current)?.generation === target.generation
                && sameProof(current.rebuildReverseObservation, proof)) rememberLatency(linkId, { ...state, proof });
        })().catch(() => { /* RTT cannot affect health or retry a publication. */ }).finally(() => background.delete(linkId));
        background.set(linkId, work);
        return work;
    }

    async function observe(row, target, periodic, flight) {
        const observedAt = new Date(Date.now());
        const node = await receiver(target.listener);
        const local = target.family === 6 ? selectedIpv6(node) : undefined;
        let observation = local !== null && node?.xray?.agentToken ? await getObservation(request, node, target) : null;
        const prior = row.rebuildReverseObservation;
        const previous = latencyState(row, target);
        const wantsLatency = (observation === true && readLatency) || previous;
        // The manual path can include a fresh RTT in its single legacy proof.
        // Cron must not wait for any advisory reads before acknowledging health.
        const probe = !periodic && wantsLatency ? await probeLatency(node, target, observation === true) : undefined;
        let current;
        if (observation !== null) {
            current = await receiver(target.listener) ?? null;
            if (!current || current.ip !== node.ip || current.xray?.agentToken !== node.xray.agentToken
                || current.xray?.agentPort !== node.xray?.agentPort || current.xray?.agentTls !== node.xray.agentTls
                || (target.family === 6 && selectedIpv6(current) !== local)) observation = null;
        } else if (probe?.card) {
            try { current = await receiver(target.listener, rttRead) ?? null; } catch { /* Unverified. */ }
        }
        // Receipt order differs between native settlement and the ODM. Check
        // the readback by value, but use its unchanged BSON field order at CAS.
        const persisted = await Link.collection.findOne({ _id: row._id }, {
            ...primary, projection: { rebuildApplied: 1, rebuildReverseObservation: 1 }, maxTimeMS: timeoutMs,
        });
        if (!isDeepStrictEqual(persisted?.rebuildApplied, row.rebuildApplied) ||
            !isDeepStrictEqual(persisted?.rebuildReverseObservation, prior)) return false;

        const now = Date.now();
        if (now < +observedAt || now >= +observedAt + maxAgeMs) observation = null;
        const established = observation === true;
        const state = probe && resolveLatency(row, target, previous, probe,
            current === undefined ? undefined : latencyCard(current, target.family), established);
        const exact = key => Object.hasOwn(row, key) ? row[key] : { $exists: false };
        // Preserve both the legacy BSON order and the meaning of its RTT:
        // OLD cannot tell a cached/retained sample from a new measurement.
        const proof = { version: 1, generation: target.generation, observedAt, established,
            latencyMs: established && state?.verified && state.rtt?.at >= +observedAt && state.rtt !== previous?.rtt
                ? state.rtt.ms : null, ...(observation === false && { confirmed: true }) };
        const update = { rebuildReverseObservation: proof };
        const write = async () => {
            await Link.validate(update, ['rebuildReverseObservation']);
            // Bypass Mongoose filter casting and automatic timestamps.
            return Link.collection.updateOne({ ...tupleFilter,
                _id: row._id, portalNode: row.portalNode, bridgeNode: row.bridgeNode,
                updatedAt: row.updatedAt, rebuildApplyEpoch: exact('rebuildApplyEpoch'),
                tunnelPort: row.tunnelPort, tunnelUuid: row.tunnelUuid, tunnelEncryption: exact('tunnelEncryption'),
                ipVersion: exact('ipVersion'),
                rebuildReverseObservation: prior === null ? { $type: 'null' }
                    : Object.hasOwn(persisted, 'rebuildReverseObservation') ? persisted.rebuildReverseObservation : { $exists: false },
                rebuildApplied: persisted.rebuildApplied,
                // Embedded-document equality also matches an array containing
                // the same document. It must still be the receipt object.
                'rebuildApplied.0': { $exists: false },
            }, { $set: update }, { maxTimeMS: timeoutMs });
        };
        const result = serializeLinkHealth() ? await publishLinkHealth(async () => checkedHealthWrite(await write()), reverseSample(row)) : await write();
        if (result?.acknowledged !== true || result.matchedCount !== 1) return false;
        const listener = current === undefined ? node : current;
        // Bind the carried RTT to the newly acknowledged proof without
        // blanking it while SSH is pending. No timing or identity is renewed.
        const pending = periodic && ((established && readLatency) || previous)
            ? { ...previous, proof, verified: Boolean(established && previous?.verified
                && previous.card === latencyCard(listener, target.family)) }
            : undefined;
        rememberLatency(target.linkId, pending ?? (state && { ...state, proof }));
        if (pending) flight.rtt = collectAfterProof(row, target, proof, listener, previous, pending);
        return established;
    }

    const joinManual = async flight => {
        const established = await flight.work;
        await flight.rtt;
        return established;
    };
    function sample(row, periodic) {
        const target = subject(row);
        if (!target) return Promise.resolve(false);
        let flight = inFlight.get(target.linkId);
        if (!flight) {
            flight = {};
            flight.work = observe(row, target, periodic, flight).finally(() => inFlight.delete(target.linkId));
            inFlight.set(target.linkId, flight);
        }
        return periodic ? flight.work : joinManual(flight);
    }

    return {
        async manual(linkId) {
            const existing = inFlight.get(String(linkId));
            if (existing) return joinManual(existing);
            // No operator queue. Reserve one slot separate from the periodic sweep.
            if (manualBusy) return false;
            manualBusy = true;
            try {
                const row = await Link.findOne({ _id: linkId, ...tupleFilter }, undefined, primary)
                    .select(observationSelect).maxTimeMS(timeoutMs).lean();
                return row ? await sample(row) : false;
            } finally { manualBusy = false; }
        },
        async sweep() {
            if (sweeping) return;
            sweeping = true;
            const pathWork = sweepPaths?.().catch(() => { /* Advisory path observations expire independently. */ });
            const page = range => Link.find({ ...tupleFilter, ...range }, undefined, primary).sort({ _id: 1 })
                .select(observationSelect).limit(batchSize).maxTimeMS(timeoutMs).lean();
            try {
                let rows = await page(cursor ? { _id: { $gt: cursor } } : {});
                if (!rows.length && cursor) rows = await page({});
                cursor = rows.at(-1)?._id;
                for (let i = 0; i < rows.length; i += concurrency) {
                    const results = await Promise.allSettled(rows.slice(i, i + concurrency).map(row => sample(row, true)));
                    const failed = serializeLinkHealth() && results.find(result => result.status === 'rejected' && publicationFailed(result.reason));
                    if (failed) throw failed.reason;
                }
            } finally {
                await pathWork;
                sweeping = false;
            }
        },
    };
}

async function clearOldReverseHealth(Link, id) {
    // Check the CURRENT document atomically, not the snapshot used by the
    // explicit health route. Do not touch pending, retiring or error states.
    const filter = {
        ...singleFamilyFilter,
        ...(id === undefined ? {} : { _id: id }),
        mode: { $in: ['reverse', null] }, // includes old rows without a mode
        tunnelTransport: { $ne: 'kcp' }, rebuildKcpApplied: { $exists: false },
        active: true,
        rebuildDelete: { $ne: true },
        lifecycle: null,
        status: { $in: appliedStatuses },
    };
    const serialized = serializeLinkHealth();
    const options = { timestamps: false, ...(serialized && { maxTimeMS: timeoutMs }) };
    const update = id === undefined ? Link.updateMany.bind(Link) : Link.updateOne.bind(Link);
    const write = async () => {
        const oldDraft = await update({ ...filter, rebuildApplied: { $type: 'null' } },
            { $set: { ...unverified, status: 'pending' } }, options);
        if (serialized) checkedHealthWrite(oldDraft);
        const other = await update({ ...filter, rebuildApplied: { $not: { $type: 'null' } },
            $or: [{ status: { $ne: 'deployed' } }, { lastHealthCheck: { $ne: null } },
                { latencyMs: { $ne: null } }, { lastError: { $nin: ['', null] } }],
        }, { $set: unverified }, options);
        if (serialized) checkedHealthWrite(other);
        return oldDraft.modifiedCount + other.modifiedCount;
    };
    return serialized ? (await publishLinkHealth(write)) ?? 0 : write();
}

module.exports = { isReverse, isKcp, hasKcpStatus, hasPathGroupStatus, kcpApplyFingerprint, projectLinkHealth, clearOldReverseHealth, reverseDrawerEvidence, reverseSample,
    unverified, observationSelect, createReverseObserver };
