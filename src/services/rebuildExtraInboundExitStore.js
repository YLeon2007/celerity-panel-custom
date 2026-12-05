'use strict';

const { isRebuildEnabled } = require('./rebuildMode');
const { plainName } = require('./rebuildExit');
const { EXTRA_INBOUND_EXIT_INVALID, normalizeExtraInboundExitLinkId, isExtraInboundExitLink } = require('./rebuildExtraInboundExits');

const FORM_FIELD = 'xray_extra_exitLinkId';
const IN_USE = 'REBUILD_EXTRA_INBOUND_EXIT_IN_USE';
const invalid = () => Object.assign(new Error(EXTRA_INBOUND_EXIT_INVALID), { code: EXTRA_INBOUND_EXIT_INVALID });
const inUse = () => Object.assign(new Error(IN_USE), { code: IN_USE });
const primary = query => query.read('primary').readConcern('majority').maxTimeMS(5000);
const isPortalCard = node => node?.type === 'xray' && node.cascadeRole === 'portal'
    && (node.role == null || node.role === 'portal') && !node.useCustomConfig;
const extrasOf = xray => Array.isArray(xray?.extraInbounds) ? xray.extraInbounds : [];
const hasSelection = extra => extra?.exitLinkId != null;

function projectExtraInboundExitOptions(portal, links) {
    if (!isPortalCard(portal)) return [];
    return links.filter(link => isExtraInboundExitLink(portal, link, link.bridgeNode)).map(link => {
        const id = normalizeExtraInboundExitLinkId(link._id);
        const name = (plainName(link.name) || plainName(link.bridgeNode.name)).slice(0, 105);
        return { id, label: `${name ? `${name} · ` : ''}#${id.slice(-8)}` };
    });
}

// A caller that cannot write the feature still carries its stored selection
// with the same listener, even when it reorders the list. An absent property
// remains absent. The panel may intentionally remove a listener; foreign
// replacements must not implicitly clear an assigned exit by dropping its ID.
function carryExtraInboundExits(previous, next, { foreign = false } = {}) {
    const stored = extrasOf(previous).filter(extra => extra?.exitLinkId !== undefined);
    if (!stored.length) return;
    const candidates = extrasOf(next);
    for (const extra of stored) {
        const matches = candidates.filter(candidate => candidate?.id === extra.id);
        if (!matches.length) {
            if (foreign && hasSelection(extra)) throw inUse();
            continue;
        }
        if (matches.length !== 1 || stored.some(sibling => sibling !== extra && sibling.id === extra.id)) throw invalid();
        matches[0].exitLinkId = extra.exitLinkId;
    }
}

async function applyPanelExtraInboundExits(current, source, profile, extras, choices) {
    // Both the existing card and its submitted profile must be portals. An
    // inactive portal can explicitly inherit, but cannot select an edge.
    if (!isRebuildEnabled() || !isPortalCard(source) || !isPortalCard(profile)
        || extras.length !== choices.size || extras.some(extra => !choices.has(extra.id))) throw invalid();
    const verify = require('./rebuildRelayRoleGuard').nodeWriteVerifier(current);
    if (!verify) throw invalid();
    const selected = [...new Set([...choices.values()].filter(id => id !== null))];
    if (selected.length) {
        // Only the committed active portal can select an exit. In particular,
        // a hydrated default or a checkbox is not evidence of an active row.
        if (source.active !== true || profile.active !== true) throw invalid();
        const Link = require('../models/cascadeLinkModel');
        const Node = require('../models/hyNodeModel');
        await verify();
        const links = await primary(Link.find({ _id: { $in: selected } }))
            .select('portalNode bridgeNode source target active mode lifecycle rebuildDelete rebuildExit +rebuildApplied').lean();
        const peers = links.map(link => normalizeExtraInboundExitLinkId(link.target ?? link.bridgeNode)).filter(Boolean);
        const bridges = await primary(Node.find({ _id: { $in: peers } }).select('type active role cascadeRole useCustomConfig')).lean();
        const targets = new Map(bridges.map(node => [normalizeExtraInboundExitLinkId(node._id), node]));
        const eligible = new Set(links.filter(link => isExtraInboundExitLink(profile, link,
            targets.get(normalizeExtraInboundExitLinkId(link.target ?? link.bridgeNode))))
            .map(link => normalizeExtraInboundExitLinkId(link._id)));
        if (selected.some(id => !eligible.has(id))) throw invalid();
    }
    for (const extra of extras) extra.exitLinkId = choices.get(extra.id);
}

// REST/MCP schemas intentionally do not expose the panel-only write. Inspect
// the original request before allowlisting or stripping unknown properties.
function rejectForeignExtraInboundExit(body) {
    const xray = body?.xray;
    const claimsExit = key => key.split(/[.\[\]]/).includes('exitLinkId');
    if (Object.hasOwn(body ?? {}, FORM_FIELD)
        || Object.keys(body ?? {}).some(key => key.startsWith('xray') && claimsExit(key))
        || Object.keys(xray ?? {}).some(claimsExit)
        || extrasOf(xray).some(row => Object.keys(row ?? {}).some(claimsExit))) throw invalid();
}

// The ordinary graph-impacting node writers already share the Rebuild writer
// with link draft/retire/remove. Disallow a later endpoint invalidation while
// it is named by a persisted inbound; clear the selector on the portal first.
async function assertExtraInboundEndpointsUnused(node, incidentLinkIds) {
    if (extrasOf(node.xray).some(hasSelection)) throw inUse();
    if (!incidentLinkIds?.length) return;
    const Node = require('../models/hyNodeModel');
    const inUseByExtra = await primary(Node.exists({ 'xray.extraInbounds.exitLinkId': {
        $in: incidentLinkIds.map(normalizeExtraInboundExitLinkId),
    } }));
    if (inUseByExtra) throw inUse();
}

// This desired-state leaf drives the Rebuild composer, not stock Sync.
function withoutExtraInboundExits(xray) {
    if (!Array.isArray(xray?.extraInbounds)) return xray;
    return { ...xray, extraInbounds: xray.extraInbounds.map(({ exitLinkId, ...extra }) => extra) };
}

module.exports = { FORM_FIELD, IN_USE, invalid, projectExtraInboundExitOptions, carryExtraInboundExits,
    applyPanelExtraInboundExits, rejectForeignExtraInboundExit, assertExtraInboundEndpointsUnused, withoutExtraInboundExits };
