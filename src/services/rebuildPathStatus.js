'use strict';

const { isDeepStrictEqual } = require('node:util');
const { mainCardIdentity, mainCardBinding, MAIN_CARD_SELECT } = require('./rebuildMainAuthority');
const { matchesPathGroup, validReturnDelay } = require('./rebuildPathGroup');
const transport = require('./rebuildTransport');

const LINK_SELECT = '_id active lifecycle.state rebuildDelete rebuildApplyEpoch rebuildAppliedPathGroup';
const NODE_SELECT = `${MAIN_CARD_SELECT} ssh.password ssh.privateKey`;
const READ = { maxTimeMS: 2000, timeoutMS: 2000, readPreference: 'primary', readConcern: { level: 'majority' } };
const FAMILIES = [6, 4];
const isLinkId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const eligibleSource = node => node?.active === true && node.type === 'xray' && !node.useCustomConfig
    && ['portal', 'relay'].includes(node.cascadeRole);
const cardBinding = node => [mainCardBinding(node), node.ssh?.password, node.ssh?.privateKey];

function appliedSubject(row) {
    const group = row?.rebuildAppliedPathGroup;
    if (!group || row.active !== true || row.rebuildDelete || row.lifecycle) return;
    const { groupId, sourceNodeId, gatewayNodeId, returnDelaySec } = group;
    if (groupId !== String(row._id) || ![groupId, sourceNodeId, gatewayNodeId].every(isLinkId)
        || !validReturnDelay(returnDelaySec) || !matchesPathGroup({ _id: groupId, dualStack: true,
            portalNode: sourceNodeId, bridgeNode: gatewayNodeId }, group)) return;
    return { groupId, sourceNodeId, gatewayNodeId, returnDelaySec, epoch: row.rebuildApplyEpoch };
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

module.exports = { isLinkId, readPathStatus };
