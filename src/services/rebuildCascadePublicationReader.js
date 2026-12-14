'use strict';

const publicationField = 'rebuildAppliedCascadePortal';
const appliedCascadePublication = Symbol('applied cascade publication');
const cascadeExitNames = Symbol('cascade exit names');
const settingsKeys = ['publishMode', 'balancerStrategy', 'fallback', 'probeUrl', 'probeInterval'];
const exitKeys = ['linkId', 'bridgeId', 'routeId', 'label', 'publishInSubscription', 'includeInBalancer'];
const dbId = value => typeof value === 'string' && value.length === 24 && /^[a-f0-9]{24}$/i.test(value);
const exactKeys = (value, keys) => value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

function readCascadePublication(card) {
    if (card?.type !== 'xray' || card.cascadeRole !== 'portal' || card.active !== true || card.useCustomConfig === true) return null;
    const receipt = card[publicationField];
    if (!exactKeys(receipt, ['schema', 'settings', 'exits']) || receipt.schema !== 1 ||
        !exactKeys(receipt.settings, settingsKeys) || !Array.isArray(receipt.exits)) return null;
    const { sanitizePortalSettingsInput, sanitizeSubscriptionLabel, isValidRouteId } = require('../utils/cascadePublish');
    const { fields, error } = sanitizePortalSettingsInput(receipt.settings);
    if (error || settingsKeys.some(key => typeof receipt.settings[key] !== 'string' || fields[key] !== receipt.settings[key])) return null;
    let probe;
    try { probe = new URL(fields.probeUrl); } catch { return null; }
    if (probe.protocol !== 'https:' || probe.username || probe.password) return null;

    const links = new Set();
    let lastRouteId = 0;
    const exits = [];
    for (const exit of receipt.exits) {
        if (!exactKeys(exit, exitKeys) || !dbId(exit.linkId) || !dbId(exit.bridgeId) || links.has(exit.linkId.toLowerCase()) ||
            !isValidRouteId(exit.routeId) || exit.routeId <= lastRouteId ||
            typeof exit.label !== 'string' || !exit.label || sanitizeSubscriptionLabel(exit.label) !== exit.label ||
            typeof exit.publishInSubscription !== 'boolean' || typeof exit.includeInBalancer !== 'boolean') return null;
        links.add(exit.linkId.toLowerCase());
        lastRouteId = exit.routeId;
        exits.push({ linkId: exit.linkId, bridgeId: exit.bridgeId.toLowerCase(), routeId: exit.routeId,
            label: exit.label, publishInSubscription: exit.publishInSubscription });
    }
    return { publishMode: fields.publishMode, exits };
}

function uuidForInbound(user, inbound) {
    if (!inbound.exit) return user?.xrayUuid || null;
    return require('../utils/cascadePublish').uuidWithRoute(user?.xrayUuid, inbound.exit.routeId);
}

module.exports = { publicationField, appliedCascadePublication, cascadeExitNames, readCascadePublication, uuidForInbound };
