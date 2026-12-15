'use strict';

const { isDeepStrictEqual } = require('node:util');
const { id } = require('./rebuildExit');
const { assertRelayReserveFree } = require('./rebuildRelayReserveAdmission');
const { isRelayReserveOwnedLink } = require('../modules/relay-l2tp/domain/rebuildTopologyCompiler');
const { PORTAL_DEFAULTS, ROUTE_ID_MAX, normalizePortalSettings, sanitizePortalSettingsInput,
    sanitizeLinkPublishInput, sanitizeSubscriptionLabel, isValidRouteId, pickFreeRouteId } = require('../utils/cascadePublish');

const INVALID = 'REBUILD_PUBLICATION_INVALID';
const UNSUPPORTED = 'REBUILD_PUBLICATION_UNSUPPORTED';
const STALE = 'REBUILD_PUBLICATION_STALE';
const fail = code => Object.assign(new Error(code), { code });
const settingsKeys = Object.keys(PORTAL_DEFAULTS);
const linkKeys = ['linkId', 'publishInSubscription', 'subscriptionLabel', 'includeInBalancer'];
const exact = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));

function parseDraft(body) {
    if (!exact(body, ['settings', 'links']) || !exact(body.settings, settingsKeys)
        || settingsKeys.some(key => typeof body.settings[key] !== 'string')
        || !Array.isArray(body.links) || body.links.length > ROUTE_ID_MAX) throw fail(INVALID);
    const { fields: settings, error } = sanitizePortalSettingsInput(body.settings);
    if (error) throw fail(INVALID);
    const entries = new Map();
    for (const entry of body.links) {
        if (!exact(entry, linkKeys) || typeof entry.linkId !== 'string' || !id(entry.linkId)
            || typeof entry.publishInSubscription !== 'boolean' || typeof entry.includeInBalancer !== 'boolean'
            || typeof entry.subscriptionLabel !== 'string') throw fail(INVALID);
        const linkId = id(entry.linkId);
        if (entries.has(linkId)) throw fail(INVALID);
        entries.set(linkId, sanitizeLinkPublishInput(entry).fields);
    }
    return { settings, entries };
}

const managed = (node, role) => node?.type === 'xray' && (node.role ?? node.cascadeRole) === role
    && node.active === true && !node.useCustomConfig;
const directCandidate = row => row.active === true && (row.mode === undefined || row.mode === 'reverse')
    && row.rebuildDelete !== true && row.lifecycle == null && !isRelayReserveOwnedLink(row);
const rawRead = (query, session) => (session ? query.session(session) : query.read('primary').readConcern('majority')).lean();

async function inventory({ Node, Link, portalId }, session) {
    const portal = await rawRead(Node.findById(portalId).select(`_id type role cascadeRole active useCustomConfig cascadePortal${
        session ? ' +rebuildAppliedCascadePortal' : ''}`), session);
    if (!managed(portal, 'portal')) throw fail(UNSUPPORTED);
    // Departed or ineligible rows still reserve their stored route IDs.
    const all = await rawRead(Link.find({ portalNode: portalId })
        .select('_id bridgeNode active mode rebuildDelete lifecycle routeId publishInSubscription subscriptionLabel includeInBalancer rebuildRelayReserveFor')
        .sort({ _id: 1 }), session);
    const candidates = all.filter(directCandidate);
    const bridgeIds = [...new Set(candidates.map(row => id(row.bridgeNode)).filter(value => value && value !== portalId))];
    const nodes = bridgeIds.length ? await rawRead(Node.find({ _id: { $in: bridgeIds } })
        .select('_id role cascadeRole type active useCustomConfig name flag'), session) : [];
    const bridges = new Map(nodes.filter(node => managed(node, 'bridge')).map(node => [id(node._id), node]));
    const eligible = candidates.filter(row => bridges.has(id(row.bridgeNode)));
    return { portal, all, eligible, bridges };
}

function response(portalId, { portal, eligible, bridges }) {
    const links = eligible.map(row => {
        const bridgeId = id(row.bridgeNode);
        const bridge = bridges.get(bridgeId);
        const bridgeFlag = typeof bridge.flag === 'string' ? bridge.flag.trim() : '';
        return { linkId: id(row._id), bridgeId, routeId: isValidRouteId(row.routeId) ? row.routeId : null,
            bridgeName: sanitizeSubscriptionLabel(bridge.name), ...(bridgeFlag && { bridgeFlag }),
            publishInSubscription: row.publishInSubscription !== false,
            subscriptionLabel: sanitizeSubscriptionLabel(row.subscriptionLabel), includeInBalancer: row.includeInBalancer !== false };
    }).sort((a, b) => (a.routeId ?? Infinity) - (b.routeId ?? Infinity) || a.linkId.localeCompare(b.linkId));
    return { portalId, settings: normalizePortalSettings(portal.cascadePortal), links, configured: portal.cascadePortal != null };
}

function reservedRoutes(portal, all) {
    const owners = new Map();
    const ids = new Map();
    const reserve = ({ linkId, routeId }) => {
        if (!isValidRouteId(routeId) || !linkId || (owners.has(routeId) && owners.get(routeId) !== linkId)
            || (ids.has(linkId) && ids.get(linkId) !== routeId)) throw fail(STALE);
        owners.set(routeId, linkId);
        ids.set(linkId, routeId);
    };
    for (const row of all) {
        if (row.routeId != null) reserve({ linkId: id(row._id), routeId: row.routeId });
    }
    const applied = portal.rebuildAppliedCascadePortal;
    if (applied != null) {
        if (applied.schema !== 1 || !Array.isArray(applied.exits)) throw fail(STALE);
        for (const exit of applied.exits) reserve({ linkId: id(exit?.linkId), routeId: exit?.routeId });
    }
    return { owners, ids };
}

async function readPublicationDraft(models) {
    return response(models.portalId, await inventory(models));
}

async function savePublicationDraft({ service, ...models }, body) {
    const { Node, Link, portalId } = models;
    // A reset is a draft too. Keep the applied snapshot and route IDs until
    // the operator confirms the inverse and its profiles pass readback.
    const reset = exact(body, ['reset']) && body.reset === true;
    const { settings, entries } = reset ? {} : parseDraft(body);
    if (!Node.db || Node.db !== Link.db) throw fail(UNSUPPORTED);
    return service.locks.run(async verify => {
        let expected;
        try {
            expected = await Node.db.transaction(async session => {
                if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
                const current = await inventory(models, session);
                await assertRelayReserveFree(Link, { nodeIds: [portalId], session, code: STALE });
                if (reset) {
                    if (!current.portal.cascadePortal) throw fail(STALE);
                    const result = await Node.updateOne({ _id: portalId, active: true, cascadeRole: 'portal',
                        cascadePortal: { $exists: true } }, { $unset: { cascadePortal: '' } }, { session, timestamps: false });
                    if (result?.acknowledged !== true || result.matchedCount !== 1 || result.modifiedCount !== 1) throw fail(STALE);
                    delete current.portal.cascadePortal;
                    if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
                    return response(portalId, current);
                }
                if (current.eligible.length !== entries.size || current.eligible.some(row => !entries.has(id(row._id)))) throw fail(STALE);
                if (!current.eligible.length) throw fail(UNSUPPORTED);
                const { owners, ids } = reservedRoutes(current.portal, current.all);
                const options = { session, timestamps: false, runValidators: true };
                const set = async (Model, filter, fields) => {
                    const result = await Model.updateOne(filter, { $set: fields }, options);
                    if (result?.acknowledged !== true || result.matchedCount !== 1) throw fail(STALE);
                };
                for (const row of current.eligible) {
                    const linkId = id(row._id);
                    const routeId = ids.get(linkId) ?? pickFreeRouteId(owners.keys());
                    if (routeId === null) throw fail(UNSUPPORTED);
                    owners.set(routeId, linkId);
                    const fields = { ...entries.get(linkId), routeId };
                    if (Object.keys(fields).some(key => row[key] !== fields[key])) {
                        await set(Link, { _id: linkId, portalNode: portalId, bridgeNode: row.bridgeNode, active: true,
                            mode: row.mode ?? null, rebuildDelete: { $ne: true }, lifecycle: null }, fields);
                        Object.assign(row, fields);
                    }
                }
                if (!isDeepStrictEqual(current.portal.cascadePortal, settings)) {
                    await set(Node, { _id: portalId }, { cascadePortal: settings });
                    current.portal.cascadePortal = settings;
                }
                if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
                return response(portalId, current);
            }, { readPreference: 'primary', readConcern: { level: 'snapshot' }, writeConcern: { w: 'majority' } });
        } catch (error) {
            if (error?.code === 11000 || error?.code === 112) throw fail(STALE);
            throw error;
        }
        const observed = await readPublicationDraft(models);
        if (await verify() === false) throw fail('REBUILD_LOCK_LOST');
        if (!isDeepStrictEqual(expected, observed)) throw fail(STALE);
        return observed;
    });
}

module.exports = { readPublicationDraft, savePublicationDraft, INVALID, UNSUPPORTED, STALE };
