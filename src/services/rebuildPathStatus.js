'use strict';

const { isDeepStrictEqual } = require('node:util');
const { mainCardIdentity, mainCardBinding, MAIN_CARD_SELECT } = require('./rebuildMainAuthority');
const { matchesPathGroup, validReturnDelay } = require('./rebuildPathGroup');
const transport = require('./rebuildTransport');

const LINK_SELECT = '_id active lifecycle.state rebuildDelete rebuildApplyEpoch rebuildAppliedPathGroup';
const NODE_SELECT = `${MAIN_CARD_SELECT} ssh.password ssh.privateKey`;
const READ = { maxTimeMS: 2000, timeoutMS: 2000, readPreference: 'primary', readConcern: { level: 'majority' } };
const FAMILIES = [6, 4];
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
    return appliedGroupSubject(row);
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

function projectPathStatus(raw, now = Date.now()) {
    const controller = ['running', 'stopped'].includes(raw?.controller) ? raw.controller : 'unknown';
    const observedAt = timestamp(raw?.observedAt);
    const age = observedAt === null ? Infinity : now - Date.parse(observedAt);
    // Same freshness and clock skew bounds as the map and link card.
    const fresh = controller === 'running' && age >= -5000 && age <= 30_000;
    const samples = fresh && Array.isArray(raw.paths) ? raw.paths : [];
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
    const loadNode = () => Node.findById(subject.sourceNodeId).select(NODE_SELECT).setOptions(READ).lean();
    try {
        const node = await loadNode();
        if (!eligibleSource(node)) return projectPathStatus();
        const identity = mainCardIdentity(node);
        if (!identity.machineId || !identity.sshHostKeySha256) return projectPathStatus();
        const binding = cardBinding(node);
        const verify = async () => {
            const current = await loadNode();
            if (!eligibleSource(current) || !isDeepStrictEqual(cardBinding(current), binding)) {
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
        if (!isDeepStrictEqual(appliedSubject(current), subject)) return projectPathStatus();
        return projectPathStatus(raw);
    } catch {
        // Transport and credential-bearing errors never leave this read path.
        return projectPathStatus();
    }
}

module.exports = { isLinkId, eligibleSource, readNodeControllerStatus, readPathStatus };
