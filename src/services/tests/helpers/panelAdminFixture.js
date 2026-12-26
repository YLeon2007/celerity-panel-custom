'use strict';

// Test-only identity inventory for mounted routes. The authority is a fixed
// stored row, never the submitted session; a stale epoch or other actor misses.
function panelAdminFixture(username, id = 'a00000000000000000000001', authVersion = 0) {
    const admin = Object.freeze({ _id: id, username, authVersion });
    const session = Object.freeze({ authenticated: true, adminId: id, adminUsername: username, authVersion });
    async function readAdmin(candidate) {
        return candidate?.authenticated === true && candidate.adminId === id
            && candidate.adminUsername === username && candidate.authVersion === authVersion ? admin : null;
    }
    function findById(selected) {
        const query = {
            read() { return this; }, readConcern() { return this; }, setOptions() { return this; }, lean() { return this; },
            async exec() { return String(selected) === id ? admin : null; },
        };
        return query;
    }
    function mockLookup(t, ...peers) {
        t.mock.method(require('../../../models/adminModel'), 'findById', selected => {
            const peer = peers.find(row => row.admin._id === String(selected));
            return peer ? peer.findById(selected) : findById(selected);
        });
    }
    return { admin, session, readAdmin, findById, mockLookup };
}

module.exports = { panelAdminFixture };
