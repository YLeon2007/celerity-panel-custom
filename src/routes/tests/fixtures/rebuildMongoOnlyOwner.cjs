'use strict';

// Private-loopback child for the native Resolve race. Pause the actual stock
// deletion before its same-row write or before its single raw COMMIT.
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { readlinkSync } = require('node:fs');

async function run() {
    const [uri, mode, id] = process.argv.slice(2);
    assert.match(process.env.C3_NODE_DELETE_FIXTURE_PARENT, /^net:\[\d+\]$/);
    assert.notEqual(readlinkSync('/proc/self/ns/net'), process.env.C3_NODE_DELETE_FIXTURE_PARENT);
    assert.match(uri, /^mongodb:\/\/127\.0\.0\.1:27359\/node_delete_[a-f0-9]{32}\?replicaSet=node-delete-fixture$/);
    assert.ok(['resolve-first', 'commit-first'].includes(mode));
    const mongoose = require('mongoose');
    await mongoose.connect(uri, { autoCreate: false, autoIndex: false, timeoutMS: 5000, monitorCommands: true });
    const client = mongoose.connection.getClient();
    const counts = { commit: 0, abort: 0, effects: 0 };
    const lock = 'c3_rebuild_locks';
    client.on('commandStarted', ({ commandName, command }) => {
        if (commandName === 'commitTransaction') counts.commit++;
        if (commandName === 'abortTransaction') counts.abort++;
        if (commandName === 'findAndModify' || (commandName === 'update' && command.update !== lock)) counts.effects++;
    });
    let pauses = 0;
    async function pause() {
        const resume = once(process, 'message');
        process.send({ phase: 'ready', pid: process.pid });
        const [message] = await resume;
        assert.equal(message, 'resume');
        assert.equal(++pauses, 1);
    }
    const { Collection, Db } = mongoose.mongo;
    const update = Collection.prototype.updateMany;
    const command = Db.prototype.command;
    if (mode === 'resolve-first') {
        Collection.prototype.updateMany = async function (filter, updateDoc, options) {
            if (this.client === client && this.collectionName === lock && options?.session?.inTransaction()) await pause();
            return update.call(this, filter, updateDoc, options);
        };
    } else {
        Db.prototype.command = async function (doc, options) {
            if (this.client !== client || doc.commitTransaction !== 1) return command.call(this, doc, options);
            await pause();
            const ack = await command.call(this, doc, options);
            assert.equal(ack.ok, 1);
            assert.equal(ack.writeConcernError, undefined);
            throw Error('fixture withholds the successful COMMIT reply');
        };
    }
    const helpers = require('../../../utils/helpers');
    let cache = 0;
    helpers.invalidateNodesCache = async () => { cache++; };
    const { deleteStockNode } = require('../../../services/rebuildRelayRoleGuard');
    require('../../../services/sshPoolService').cleanupTimer.unref();
    try {
        let outcome;
        try { const { node } = await deleteStockNode(id); outcome = node ? 'deleted' : 'missing'; }
        catch (e) { outcome = e.code; }
        assert.equal(pauses, 1);
        process.send({ phase: 'finished', outcome, cache, ...counts });
    } finally {
        Collection.prototype.updateMany = update;
        Db.prototype.command = command;
        await mongoose.disconnect();
        if (process.connected) process.disconnect();
    }
}

run().catch(error => {
    console.error('stock race child failed', error.name, error.code);
    if (process.connected) process.send({ phase: 'failed', type: error.name, code: error.code });
    process.exitCode = 1;
    if (process.connected) process.disconnect();
    void require('mongoose').disconnect();
});
