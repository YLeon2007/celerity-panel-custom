'use strict';

const { xrayUserKey } = require('./protectedXrayUserKey');
const { protectedMainNameError } = require('./protectedMainMode');
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

async function readProtectedXrayRoster(node, HyUser, verify) {
    await verify();
    const rows = await HyUser.find({ enabled: true, $or: [
        { nodes: node._id },
        { groups: node.groups?.length ? { $in: node.groups } : { $size: 0 },
            $or: [{ nodes: { $size: 0 } }, { nodes: { $exists: false } }] },
    ] }).select('userId xrayUuid').read('primary').readConcern('majority').maxTimeMS(5000).lean();
    await verify();
    const names = new Map(), ids = new Set();
    for (const { userId, xrayUuid } of rows) {
        // Legacy rows without an Xray UUID are skipped by both generators.
        if (!xrayUuid) continue;
        if (typeof userId !== 'string' || !userId || !userId.isWellFormed()
            || typeof xrayUuid !== 'string' || xrayUuid.length !== 36 || !uuid.test(xrayUuid)) {
            throw new Error('Could not confirm the protected panel user roster.');
        }
        const key = xrayUserKey(userId);
        if (names.has(key)) throw protectedMainNameError([names.get(key), userId]);
        const id = xrayUuid.toLowerCase();
        if (ids.has(id)) throw new Error('Could not confirm the protected panel user roster.');
        names.set(key, userId);
        ids.add(id);
    }
    return rows;
}

module.exports = { readProtectedXrayRoster };
