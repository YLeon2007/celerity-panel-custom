'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { execFileSync } = require('node:child_process');
const Module = require('node:module');
const path = require('node:path');
const { Mongoose, Types } = require('mongoose');
const User = require('../models/l2tpUserModel');
const { accountExit } = require('../../../services/rebuildRelayAccountInventory');
const { encrypt } = require('../services/secretBoxService');

const root = path.resolve(__dirname, '../../../..');
const base = '39223f889df2d7c03c789cbfba0edc5ab2b7db55';
const exit = { nodeId: 'c'.repeat(24), relayGeo: false };
const oid = char => new Types.ObjectId(char.repeat(24));
const key = 'dummy-fixture-key-'.repeat(3);
const row = { _id: oid('b'), relayNode: oid('a'), login: 'fixture-account', ip: '10.66.0.11', enabled: true,
    desiredRevision: 2, appliedRevision: 2, syncStatus: 'synced', passwordEncrypted: encrypt('fixture-password', key) };

function historical(filename, mongoose) {
    const blob = execFileSync('git', ['--no-replace-objects', 'show', `${base}:${filename}`], { cwd: root, encoding: 'utf8' });
    const file = path.join(root, filename);
    const legacy = new Module(file, module);
    legacy.filename = file;
    const load = Module.createRequire(file);
    legacy.require = spec => spec === 'mongoose' && mongoose ? mongoose : load(spec);
    legacy._compile(blob, file);
    return legacy.exports;
}

test('additive account exit has no legacy default, no boolean coercion and rejects unknown members', () => {
    assert.equal(User.schema.path('rebuildExit').options.select, false);
    assert.equal(Object.hasOwn(new User(row).toObject(), 'rebuildExit'), false);
    assert.equal(accountExit({ ...row }), null);
    assert.equal(accountExit({ ...row, rebuildExit: null }), null);
    assert.deepEqual(accountExit({ ...row, rebuildExit: exit }), exit);
    for (const value of [{ ...exit, relayGeo: 'false' }, { ...exit, ip: row.ip }]) {
        assert.ok(new User({ ...row, rebuildExit: value }).validateSync()?.errors.rebuildExit);
    }
    assert.equal(new User({ ...row, rebuildExit: exit }).validateSync(), undefined);
});

test('actual Mongo-bound account projections and whole-field updates distinguish missing, null and a pin', async t => {
    const values = [row, { ...row, rebuildExit: null }, { ...row, rebuildExit: exit }];
    const find = t.mock.method(User.collection, 'find', (_filter, { projection }) => ({ toArray: async () => {
        const inclusive = Object.values(projection).includes(1);
        return values.map(value => Object.fromEntries(Object.entries(value).filter(([field]) => inclusive
            ? field === '_id' || projection[field] === 1 : projection[field] !== 0)));
    } }));
    const updates = t.mock.method(User.collection, 'updateMany', async () => ({ acknowledged: true, matchedCount: 1 }));
    const defaultRead = await User.find({}).lean();
    assert.ok(defaultRead.every(value => !Object.hasOwn(value, 'rebuildExit') && !Object.hasOwn(value, 'passwordEncrypted')));
    const overview = await User.find({}).select('_id relayNode ip rebuildExit').lean();
    assert.deepEqual(find.mock.calls[1].arguments[1].projection, { _id: 1, relayNode: 1, ip: 1, rebuildExit: 1 });
    assert.deepEqual(overview.map(value => Object.hasOwn(value, 'rebuildExit')), [false, true, true]);
    assert.deepEqual(overview.map(accountExit), [null, null, exit]);
    for (const selector of [{ ...exit, nodeId: row._id }, { ...exit, relayGeo: 'false' }, { ...exit, extra: true }]) {
        await assert.rejects(User.updateMany({ _id: row._id }, { $set: { rebuildExit: selector } }, { runValidators: true }),
            err => err.name === 'ValidationError' && !!err.errors.rebuildExit);
    }
    assert.equal(updates.mock.callCount(), 0);
    for (const selector of [null, exit]) {
        await User.updateMany({ _id: row._id }, { $set: { rebuildExit: selector } }, { runValidators: true });
    }
    assert.deepEqual(updates.mock.calls.map(call => call.arguments[1].$set.rebuildExit), [null, exit]);
});

test('actual historical v1.6.47 account model and CHAP projection ignore the additive field', () => {
    assert.equal(execFileSync('git', ['rev-parse', 'v1.6.47^{commit}'], { cwd: root, encoding: 'utf8' }).trim(), base);
    const original = historical('src/modules/relay-l2tp/models/l2tpUserModel.js', new Mongoose());
    const { projectRelayChap } = historical('src/services/rebuildRelayAccountInventory.js');
    const newerRow = { ...row, rebuildExit: exit };
    assert.equal(original.schema.path('rebuildExit'), undefined);
    assert.deepEqual(new original(newerRow).toObject(), new original(row).toObject());
    const state = { _id: oid('a'), node: row.relayNode, status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, secretRevision: 1, clientCidr: '10.66.0.0/24',
        poolStart: '10.66.0.10', poolEnd: '10.66.0.20', localAddress: '10.66.0.1', installedAt: new Date(0),
        rebuildMachineId: 'a'.repeat(32), backupId: 'b'.repeat(32), rebuildInstallToken: '00000000-0000-4000-8000-000000000001',
        pskEncrypted: 'fixture-envelope' };
    assert.ok(require('node:util').isDeepStrictEqual(projectRelayChap(state, [newerRow], key), projectRelayChap(state, [row], key)),
        'historical runtime account projection changed');
});
