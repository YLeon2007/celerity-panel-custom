'use strict';

const { mongo: { ObjectId } } = require('mongoose');
const { isRebuildEnabled } = require('../../services/rebuildMode');
const { checkIpWhitelist } = require('./helpers');
const { originMatchesHost } = require('./csrf');

const path = '/panel/nodes/:id/incident-links';
const limit = 100;
const incidentFields = ['portalNode', 'bridgeNode', 'source', 'target', 'rebuildApplied.listener'];
const hex = /^[a-f\d]{24}(?![\s\S])/i;
const idOf = value => {
    const id = value instanceof ObjectId ? value.toHexString() : value;
    return typeof id === 'string' && hex.test(id) ? id.toLowerCase() : null;
};

function mount(app, Link = require('../../models/cascadeLinkModel'), env = process.env) {
    app.all(path, (req, res, next) => {
        res.set('Cache-Control', 'no-store');
        res.removeHeader('Access-Control-Allow-Origin');
        res.removeHeader('Access-Control-Allow-Credentials');
        if (!isRebuildEnabled(env) || env.C3_REBUILD_REMOVE_UNREACHABLE !== '1') return res.sendStatus(404);
        if (req.method !== 'GET') return res.set('Allow', 'GET').sendStatus(405);
        if (req.session?.authenticated !== true || !req.sessionID || typeof req.session.adminUsername !== 'string' ||
            !req.session.adminUsername.trim() || req.apiKey || req.get('X-API-Key') !== undefined ||
            req.get('Authorization') !== undefined || ![undefined, 'same-origin'].includes(req.get('Sec-Fetch-Site')) ||
            !originMatchesHost(req)) return res.sendStatus(403);
        return next();
    }, checkIpWhitelist, async (req, res) => {
        const nodeId = idOf(req.params.id);
        if (!nodeId || Object.keys(req.query).length) return res.sendStatus(400);

        try {
            // Card inventory only. Include inactive, pending and legacy/applied
            // references; never use this observation as deletion authority.
            const ids = { $in: [new ObjectId(nodeId), new RegExp(`^${nodeId}$`, 'i')] };
            const rows = await Link.collection.find({
                $or: incidentFields.map(key => ({ [key]: ids })),
            }, {
                projection: { _id: 1, portalNode: 1, bridgeNode: 1, name: 1, active: 1 },
                sort: { _id: 1 }, limit: limit + 1, maxTimeMS: 5000, timeoutMS: 5000,
                collation: { locale: 'simple' }, readPreference: 'primary', readConcern: { level: 'majority' },
            }).toArray();
            const links = rows.slice(0, limit).map(row => {
                const id = idOf(row._id);
                if (!id) throw new Error('Invalid link identity');
                const source = idOf(row.portalNode), target = idOf(row.bridgeNode);
                return { id, source, target, name: typeof row.name === 'string' ? row.name.slice(0, 120) : '',
                    active: typeof row.active === 'boolean' ? row.active : null };
            });
            if (new Set(links.map(link => link.id)).size !== links.length) throw new Error('Duplicate link identity');
            return res.type('application/json').end(JSON.stringify({ nodeId, links, truncated: rows.length > limit }));
        } catch (_) {
            return res.status(503).json({ error: 'Incident links unavailable' });
        }
    });
}

module.exports = { mount };
