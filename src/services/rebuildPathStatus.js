'use strict';

const { isDeepStrictEqual } = require('node:util');
const { mainCardIdentity, mainCardBinding, MAIN_CARD_SELECT } = require('./rebuildMainAuthority');
const { matchesPathGroup, validReturnDelay } = require('./rebuildPathGroup');
const { reserveMarker } = require('./rebuildRelayReserveTopology');
const transport = require('./rebuildTransport');

const LINK_SELECT = '_id active lifecycle.state rebuildDelete rebuildApplyEpoch rebuildAppliedPathGroup rebuildAppliedRelayReserve rebuildApplied.mode rebuildApplied.protocol rebuildApplied.listener';
const NODE_SELECT = `${MAIN_CARD_SELECT} ssh.password ssh.privateKey`;
const READ = { maxTimeMS: 2000, timeoutMS: 2000, readPreference: 'primary', readConcern: { level: 'majority' } };
const FAMILIES = [6, 4];
const RELAY_PATHS = ['primary', 'reserve'];
const publicVersion = value => typeof value === 'string' && value.length <= 128 &&
    /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?(?![\s\S])/.test(value);
const isLinkId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const eligibleSource = node => node?.active === true && node.type === 'xray' && !node.useCustomConfig
    && ['portal', 'relay'].includes(node.cascadeRole);
const cardBinding = node => [mainCardBinding(node), node.ssh?.password, node.ssh?.privateKey];

function appliedGroupSubject(row) {
    const group = row?.rebuildAppliedPathGroup;
    if (!group) return;
    const { groupId, sourceNodeId, gatewayNodeId, returnDelaySec } = group;
    if (groupId !== String(row._id) || ![groupId, sourceNodeId, gatewayNodeId].every(isLinkId)
        || !validReturnDelay(returnDelaySec) || !matchesPathGroup({ _id: groupId, dualStack: true,
            portalNode: sourceNodeId, bridgeNode: gatewayNodeId }, group)) return;
    return { groupId, sourceNodeId, gatewayNodeId, returnDelaySec, epoch: row.rebuildApplyEpoch };
}

function appliedSubject(row) {
    if (row?.active !== true || row.rebuildDelete || row.lifecycle) return;
    if (row.rebuildAppliedRelayReserve != null) {
        return row.rebuildAppliedPathGroup == null ? appliedReserveSubject(row) : undefined;
    }
    return appliedGroupSubject(row);
}

function appliedReserveSubject(row) {
    if (row.rebuildAppliedRelayReserve == null) return;
    const groupId = String(row._id);
    const receipt = row.rebuildApplied;
    const sourceNodeId = String(receipt?.listener);
    const epoch = row.rebuildApplyEpoch;
    if (!isLinkId(groupId) || !isLinkId(sourceNodeId) || receipt?.mode !== 'reverse' || receipt.protocol !== 'vless'
        || typeof epoch !== 'string' || !/^[a-f0-9]{32}$/.test(epoch)) return;
    try {
        const reserve = reserveMarker(row.rebuildAppliedRelayReserve);
        if (new Set([groupId, reserve.inboundLinkId, reserve.outboundLinkId]).size !== 3 || reserve.nodeId === sourceNodeId) return;
        return { groupId, sourceNodeId, epoch, reserve };
    } catch { /* A malformed applied receipt has no status subject. */ }
}

function projectController(snapshot, expected) {
    const dto = (status, release = null) => ({ applicable: true, expected, status, release });
    if (typeof snapshot?.running !== 'boolean' || typeof snapshot.enabled !== 'boolean') return dto('unavailable');
    if (snapshot.config === null && !snapshot.running && !snapshot.enabled && snapshot.release == null) return dto('missing');
    if (!snapshot.config || typeof snapshot.config !== 'object' || Array.isArray(snapshot.config)) return dto('unavailable');
    // inspect() has authenticated the artifacts for the reported release.
    // The original snapshot format represented a verified unversioned install.
    const release = snapshot.release === undefined ? 'legacy' : snapshot.release;
    if (release !== 'legacy' && !publicVersion(release)) return dto('unavailable');
    return dto(snapshot.running ? 'running' : 'stopped', release);
}

async function readNodeControllerStatus({ Node, Link, nodeId }) {
    const loadNode = () => Node.findById(nodeId).select(NODE_SELECT).setOptions(READ).lean();
    const node = await loadNode();
    if (!node) return null;
    if (!eligibleSource(node)) return { applicable: false, expected: false, status: 'not-applicable', release: null };
    // Saved endpoints/mode and pending removal can differ from the applied
    // source. Keep the expectation until the applied receipt is settled.
    const links = await Link.find({ 'rebuildAppliedPathGroup.sourceNodeId': nodeId })
        .select(LINK_SELECT).setOptions(READ).lean();
    const expected = links.some(row => appliedGroupSubject(row)?.sourceNodeId === nodeId);
    const unavailable = status => ({ applicable: true, expected, status, release: null });
    const unverified = () => Object.assign(new Error('REBUILD_MAIN_AUTHORITY_UNPROVED'), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
    let pins, binding;
    try {
        pins = mainCardIdentity(node);
        if (!pins.machineId || !pins.sshHostKeySha256 || pins.machineId === '0'.repeat(32)) return unavailable('unverified');
        binding = cardBinding(node);
    } catch { return unavailable('unverified'); }
    const verify = async () => {
        const current = await loadNode();
        if (!eligibleSource(current) || !isDeepStrictEqual(cardBinding(current), binding)) throw unverified();
        return true;
    };
    let attested = false;
    try {
        const connection = transport.createMainApplyTransport(node, pins, verify);
        let snapshot;
        try {
            await connection.attest();
            attested = true;
            snapshot = await connection.pathController().inspect();
        } finally {
            await connection.close();
        }
        await verify();
        return projectController(snapshot, expected);
    } catch (error) {
        // The pinned transport deliberately groups key rejection with other
        // connection failures. Without attestation we cannot assert absence.
        const identityFailure = !attested || ['REBUILD_MAIN_AUTHORITY_UNPROVED', 'REBUILD_L2TP_MACHINE_ID_MISMATCH'].includes(error?.code)
            || (error?.code === 'REBUILD_PATH_CONTROLLER_UNAVAILABLE' && error.detail === 'identity');
        return unavailable(identityFailure ? 'unverified' : 'unavailable');
    }
}

function timestamp(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)(?![\s\S])/.test(value)) return null;
    const time = Date.parse(value);
    return Number.isFinite(time) ? new Date(time).toISOString() : null;
}

function projectPathStatus(raw, now = Date.now(), relayReserve = false) {
    const controller = ['running', 'stopped'].includes(raw?.controller) ? raw.controller : 'unknown';
    const observedAt = timestamp(raw?.observedAt);
    const age = observedAt === null ? Infinity : now - Date.parse(observedAt);
    // Same freshness and clock skew bounds as the map and link card.
    const fresh = controller === 'running' && age >= -5000 && age <= 30_000;
    const samples = fresh && Array.isArray(raw.paths) ? raw.paths : [];
    if (relayReserve) {
        const family = samples[0]?.family;
        const paths = RELAY_PATHS.map(pathId => samples.find(sample => sample?.pathId === pathId));
        const valid = samples.length === paths.length && FAMILIES.includes(family) &&
            paths.every(path => path?.family === family && [null, true, false].includes(path.ok));
        const selected = valid && raw.activeFamily === family && paths.find(path => path.pathId === raw.activePathId && path.ok === true);
        return { activePathId: selected ? selected.pathId : null, activeFamily: selected ? family : null,
            lastSwitchAt: timestamp(raw?.lastSwitchAt), observedAt, controller,
            paths: RELAY_PATHS.map((pathId, index) => ({ pathId, family: valid ? family : null,
                ok: valid ? paths[index].ok : null })) };
    }
    const paths = FAMILIES.map(family => {
        const matches = samples.filter(sample => sample?.family === family);
        const ok = matches.length === 1 ? matches[0].ok : null;
        return { family, ok: typeof ok === 'boolean' ? ok : null };
    });
    return { activeFamily: fresh && FAMILIES.includes(raw.activeFamily) ? raw.activeFamily : null,
        lastSwitchAt: timestamp(raw?.lastSwitchAt), observedAt, paths, controller };
}

async function readPathStatus({ Link, Node, linkId }) {
    const loadLink = () => Link.findById(linkId).select(LINK_SELECT).setOptions(READ).lean();
    const link = await loadLink();
    if (!link) return null;
    // A save-only draft can change families or endpoints while the old group
    // is still live. Address the controller using the settled receipt alone.
    const subject = appliedSubject(link);
    if (!subject) return projectPathStatus();
    const project = raw => projectPathStatus(raw, Date.now(), Boolean(subject.reserve));
    const eligible = node => eligibleSource(node) && (!subject.reserve || node.cascadeRole === 'portal');
    const loadNode = () => Node.findById(subject.sourceNodeId).select(NODE_SELECT).setOptions(READ).lean();
    try {
        const node = await loadNode();
        if (!eligible(node)) return project();
        const identity = mainCardIdentity(node);
        if (!identity.machineId || !identity.sshHostKeySha256) return project();
        const binding = cardBinding(node);
        const verify = async () => {
            const current = await loadNode();
            if (!eligible(current) || !isDeepStrictEqual(cardBinding(current), binding)) {
                throw new Error('REBUILD_MAIN_AUTHORITY_UNPROVED');
            }
            return true;
        };
        const connection = transport.createMainApplyTransport(node, identity, verify);
        let raw;
        try {
            await connection.attest();
            raw = await connection.pathController().status(subject.groupId);
        } finally {
            await connection.close();
        }
        const [current] = await Promise.all([loadLink(), verify()]);
        if (!isDeepStrictEqual(appliedSubject(current), subject)) return project();
        return project(raw);
    } catch {
        // Transport and credential-bearing errors never leave this read path.
        return project();
    }
}

// The scheduled reader owns a short, pinned socket. It exposes only the fixed
// machine identity read and controller status requests to the sweep.
async function readPathSource({ Node, sourceNodeId, subjects, allowed }) {
    const readings = new Map();
    try {
        if (!allowed() || !subjects.length) return readings;
        const loadNode = () => Node.findById(sourceNodeId).select(NODE_SELECT).setOptions(READ).lean();
        const node = await loadNode();
        if (!eligibleSource(node) || (subjects.some(subject => subject.reserve) && node.cascadeRole !== 'portal')) return readings;
        const { machineId, sshHostKeySha256 } = mainCardIdentity(node);
        if (!machineId || !sshHostKeySha256 || !allowed()) return readings;
        const binding = cardBinding(node);
        const verify = async () => {
            if (!allowed()) return false;
            const current = await loadNode();
            return allowed() && eligibleSource(current) && isDeepStrictEqual(cardBinding(current), binding);
        };
        const port = node.ssh?.port || 22, username = node.ssh?.username || 'root';
        const SSH = require('./nodeSSH');
        const ssh = new SSH({ ...node, ssh: { ...node.ssh, port, username } }, {
            expectedHostKeySha256: sshHostKeySha256,
            expectedEndpoint: { ip: node.ip, port, username },
        });
        ssh.usePool = false;
        const deadline = performance.now() + 6000;
        const remaining = () => Math.ceil(deadline - performance.now());
        const canRead = () => allowed() && remaining() > 0;
        let exec;
        try {
            exec = await ssh.connectDirectOnce(2500, async () => canRead() && await verify() && canRead());
            const read = (command, options) => {
                if (!canRead()) throw new Error('REBUILD_PATH_STATUS_UNAVAILABLE');
                return exec(command, { ...options, timeout: Math.min(options.timeout, remaining()) });
            };
            const id = await read('/usr/bin/head -c 34 /etc/machine-id', { timeout: 1500, maxOutputBytes: 34 });
            if (id?.code !== 0 || id.stderr !== '' || ![machineId, `${machineId}\n`].includes(id.stdout)) return readings;
            const { status } = require('./rebuildPathController').createPathController({ execPinned: read, machineId, verify: canRead });
            for (const subject of subjects) {
                if (!canRead()) break;
                const checkedAt = new Date();
                try {
                    const raw = await status(subject.groupId);
                    readings.set(subject.groupId, { status: projectPathStatus(raw, Date.now(), Boolean(subject.reserve)), checkedAt });
                } catch { /* A failed read is not a negative observation. */ }
            }
        } finally {
            try { await exec?.dispose(); }
            finally { ssh.disconnect(); }
        }
        if (await verify()) return readings;
    } catch { /* Advisory errors and SSH output stay private. */ }
    return new Map();
}

module.exports = { isLinkId, eligibleSource, appliedGroupSubject, readNodeControllerStatus, readPathStatus, readPathSource };
