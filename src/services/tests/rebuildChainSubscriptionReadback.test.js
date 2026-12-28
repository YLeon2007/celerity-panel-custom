'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { BSON, ObjectId } = require('mongoose').mongo;

const batchId = '11111111-1111-4111-8111-111111111111';
const operationId = '22222222-2222-4222-8222-222222222222';
const [P, R, G, H, A, B, C] = Array.from({ length: 7 }, (_, i) => new ObjectId((i + 1).toString().padStart(24, '0')));
const owner = 'd'.repeat(64);
const ids = [A, B, C];
const pin = 'e'.repeat(64);
const epoch = 'f'.repeat(32);
const secret = 'synthetic-private-material';
const rows = () => [[A, P, R], [B, R, G], [C, R, H]].map(([_id, portalNode, bridgeNode], i) => ({
    _id, portalNode, bridgeNode, active: true, status: 'deployed', updatedAt: new Date(1005), mode: 'reverse', tunnelPort: 10086 + i, tunnelUuid: secret,
    rebuildApplied: { mode: 'reverse', protocol: 'vless', listener: portalNode, port: 10086 + i, uuid: secret },
    rebuildApplyEpoch: epoch, rebuildAppliedMainSha256: pin, ...(i === 2 && { geoRouting: { enabled: true, domains: ['example.invalid'] } }),
}));
function fixture({ mutateBatch = () => {}, mutateRows = () => {}, fail = false } = {}) {
    const calls = [];
    const Trap = methods => new Proxy(methods, { get(target, key) {
        if (!Object.hasOwn(target, key)) { calls.push(`forbidden:${String(key)}`); throw Error(secret); }
        return target[key];
    } });
    const batch = { _id: batchId, owner, version: 1, state: 'saved', admittedApply: true,
        members: ids.map(_id => ({ _id })), reserveRelayId: null };
    const db = Trap({ collection(name) {
        assert.equal(name, 'c3_rebuild_chain_drafts');
        return Trap({ async findOne(query, options) {
            calls.push('batch.findOne');
            assert.deepEqual(query, { _id: batchId, owner, state: 'saved' });
            assert.deepEqual(options.readConcern, { level: 'majority' });
            assert.equal(options.readPreference, 'primary');
            assert.ok(options.timeoutMS > 0 && options.timeoutMS <= 5000);
            const result = BSON.deserialize(BSON.serialize(batch)); mutateBatch(result); return result;
        } });
    } });
    const Link = Trap({ db: Trap({ db }), collection: Trap({ find(query, options) {
        calls.push('link.find');
        assert.deepEqual(query, { _id: { $in: ids } });
        assert.deepEqual(options.readConcern, { level: 'majority' });
        assert.equal(options.readPreference, 'primary');
        assert.equal(options.limit, ids.length + 1);
        assert.ok(options.timeoutMS > 0 && options.timeoutMS <= 5000);
        return Trap({ async toArray() {
            if (fail) throw Error(secret);
            const data = rows(); mutateRows(data); return data.reverse();
        } });
    } }) });
    const apply = { linkId: String(A), nodeIds: [P, R, G, H].map(String), startedAt: 1000, confirmedAt: 1010 };
    return { calls, input: { Link, owner, batchId, operationId, apply } };
}

const read = input => require('../rebuildChainSubscriptionReadback').readChainSubscriptionCheck(input);
const unknown = { batchId, operationId, applied: 'unverified', traffic: { main: 'unverified', geo: 'unverified' }, subscription: 'unverified' };

test('exact settled batch is distinct from traffic and subscription; only exact majority reads are available', async () => {
    const f = fixture();
    const reply = await read(f.input);
    assert.deepEqual(reply, { ...unknown, applied: 'settled' });
    assert.deepEqual(f.calls, ['batch.findOne', 'link.find']);
    assert.equal(JSON.stringify(reply).includes(secret), false);
});

test('an absent/wrong apply witness or foreign batch cannot inspect link rows', async () => {
    for (const apply of [undefined, { linkId: String(B), nodeIds: [P, R, G, H].map(String), startedAt: 1000, confirmedAt: 1010 }]) {
        const f = fixture();
        assert.deepEqual(await read({ ...f.input, apply }), unknown);
        assert.deepEqual(f.calls, apply ? ['batch.findOne'] : []);
    }
    for (const mutateBatch of [b => { b.owner = secret; }, b => { b.admittedApply = false; }, b => { b.members[1] = b.members[0]; }]) {
        const f = fixture({ mutateBatch });
        assert.deepEqual(await read(f.input), unknown);
        assert.deepEqual(f.calls, ['batch.findOne']);
    }
});

test('pending, edited, partial, swapped, foreign-scope and unreadable rows never prove settlement', async () => {
    for (const options of [
        { mutateRows: r => { r[0].rebuildApplied = null; } },
        { mutateRows: r => { r[0].status = 'pending'; } },
        { mutateRows: r => { r[0].updatedAt = new Date(999); } },
        { mutateRows: r => { r[0].updatedAt = new Date(1000); } },
        { mutateRows: r => { r[0].updatedAt = new Date(1010); } },
        { mutateRows: r => { r[0].updatedAt = new Date(1011); } },
        { mutateRows: r => { r[0].rebuildDesiredEdited = true; } },
        { mutateRows: r => { r[0].lifecycle = {}; } },
        { mutateRows: r => { r[0].rebuildApplyEpoch = [epoch]; } },
        { mutateRows: r => { r[0].dualStack = true; } },
        { mutateRows: r => { r[0].rebuildAppliedPathGroup = {}; } },
        { mutateRows: r => { r[0].tunnelTransport = 'kcp'; } },
        { mutateRows: r => { r[2].geoRouting.domains = 'not-a-geo-selector-array'; } },
        { mutateRows: r => { r[1].rebuildApplied.port = r[2].tunnelPort; } },
        { mutateRows: r => { r[1].rebuildAppliedMainSha256 = 'b'.repeat(64); } },
        { mutateRows: r => { r[2].bridgeNode = r[0].portalNode; } },
        { mutateRows: r => { r.pop(); } },
        { mutateRows: r => { r.push(r[0]); } },
        { fail: true },
    ]) {
        const f = fixture(options);
        assert.deepEqual(await read(f.input), unknown);
        assert.deepEqual(f.calls, ['batch.findOne', 'link.find']);
    }
});

test('an exact Default-only chain does not claim a Geo traffic check', async () => {
    const f = fixture({ mutateRows: r => {
        r[2].portalNode = G;
        r[2].rebuildApplied.listener = G;
        delete r[2].geoRouting;
    } });
    assert.deepEqual(await read(f.input), { ...unknown, applied: 'settled', traffic: { main: 'unverified', geo: 'not-applicable' } });
});

test('stock dual-path settlement receipt is required without claiming either family carried traffic', async () => {
    const { pathGroupFor } = require('../rebuildPathGroup');
    const f = fixture({ mutateRows: r => {
        const link = r[1];
        link.dualStack = true;
        link.returnDelaySec = 10;
        link.pathGroup = pathGroupFor(link);
        link.rebuildAppliedPathGroup = { ...link.pathGroup, returnDelaySec: 10 };
    } });
    assert.deepEqual(await read(f.input), { ...unknown, applied: 'settled' });
});
