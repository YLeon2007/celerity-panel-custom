'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

const MARK_ERROR = { code: 'C3_MAIN_DRIFT_MARK_UNCONFIRMED' };

// Native-collection boundary model; no database, remote transport or clocks.
// Record the actual filters/options and leave durable rows in place on lost ACK.
function fixture() {
    const rows = new Map();
    const writes = [];
    const reads = [];
    const faults = {};
    const expr = (row, value) => value.$and ? value.$and.every(part => expr(row, part))
        : row[value.$eq[0].slice(1)] === value.$eq[1].$literal;
    const equal = (row, filter) => Object.entries(filter).every(([key, value]) => {
        if (key === '$expr') return expr(row, value);
        if (value && typeof value === 'object' && Object.hasOwn(value, '$in')) return value.$in.includes(row[key]);
        if (value && typeof value === 'object' && Object.hasOwn(value, '$exists')) return Object.hasOwn(row, key) === value.$exists;
        return row[key] === value;
    });
    const project = (row, options) => row && structuredClone(options.projection
        ? Object.fromEntries(Object.entries(row).filter(([key]) => key === '_id' || options.projection[key] === 1)) : row);
    const collection = {
        async updateMany(filter, update, options) {
            writes.push({ filter, update, options });
            const applyCommand = () => {
                const matches = [...rows.values()].filter(row => equal(row, filter));
                const apply = row => {
                    Object.assign(row, structuredClone(update.$set));
                    for (const key of Object.keys(update.$unset || {})) delete row[key];
                    rows.set(row._id, row);
                };
                matches.forEach(apply);
                const upsertedId = !matches.length && options.upsert ? update.$setOnInsert?._id : null;
                if (!matches.length && options.upsert) assert.equal(upsertedId, filter._id);
                if (upsertedId) {
                    if (rows.has(upsertedId)) throw Object.assign(new Error('fixture duplicate key'), { code: 11000 });
                    apply({ _id: upsertedId });
                }
                const ack = { acknowledged: true, matchedCount: matches.length, modifiedCount: matches.length,
                    upsertedId, upsertedCount: upsertedId ? 1 : 0 };
                return faults.afterWrite ? faults.afterWrite(filter, update, ack) : ack;
            };
            await faults.beforeWrite?.(filter, update, applyCommand);
            return applyCommand();
        },
        async findOne(filter, options) {
            reads.push({ filter, options });
            await faults.beforeRead?.();
            return project([...rows.values()].find(row => equal(row, filter)), options) || null;
        },
        find(filter, options) {
            reads.push({ filter, options });
            return { async toArray() {
                await faults.beforeRead?.();
                return [...rows.values()].filter(row => equal(row, filter)).map(row => project(row, options));
            } };
        },
    };
    return { rows, writes, reads, faults, db: { collection(name) {
        assert.equal(name, 'c3maindrift');
        return collection;
    } } };
}

function freshService() {
    const path = require.resolve('../mainDrift');
    delete require.cache[path];
    return require(path);
}

function deferred() {
    let resolve;
    let reject;
    const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
    return { promise, resolve, reject };
}

const statuses = async (service, ...ids) => (await service.listMainDrift(ids)).map(row => [row.nodeId, row.status]);

test('prewrite waits for every original bounded majority ACK and keeps a lost mark durable', async () => {
    const service = freshService();
    const store = fixture();
    assert.equal(service.MAIN_DRIFT_COLLECTION, 'c3maindrift');
    assert.equal(await service.beginMainWrite(['a']), null);
    service.configureMainDrift(store.db, { enabled: true });

    const blockedAck = deferred();
    const secondApplied = deferred();
    store.faults.afterWrite = async (filter, _update, ack) => {
        if (filter._id === 'b') { secondApplied.resolve(); await blockedAck.promise; }
        return ack;
    };
    let settled = false;
    const mark = service.beginMainWrite(['a', 'b', 'a'], { source: 'sync' }).finally(() => { settled = true; });
    const refusal = assert.rejects(mark, MARK_ERROR);
    await secondApplied.promise;
    assert.equal(settled, false);
    blockedAck.reject(new Error('private driver detail'));
    await refusal;
    assert.deepEqual(store.writes.map(write => write.filter._id).sort(), ['a', 'b']);
    for (const { options } of store.writes) {
        assert.deepEqual(options.writeConcern, { w: 'majority' });
        assert.ok(Number.isFinite(options.timeoutMS) && options.timeoutMS > 0);
        assert.equal(options.upsert, true);
    }

    store.faults.afterWrite = undefined;
    const reopened = freshService();
    reopened.configureMainDrift(store.db, { enabled: true });
    assert.deepEqual(await statuses(reopened, 'a', 'b', 'c'), [['a', 'unknown'], ['b', 'unknown'], ['c', 'unknown']]);
    assert.ok(await reopened.beginMainWrite(['a', 'b']));
});

test('a visible mark and a malformed/partial ACK are not a prewrite ticket', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    for (const override of [{ acknowledged: false }, { acknowledged: 1 }, { upsertedCount: 0 }, { upsertedId: 'foreign' },
        { matchedCount: 1, modifiedCount: 0, upsertedCount: 0, upsertedId: null }]) {
        store.rows.clear();
        store.writes.length = 0;
        store.faults.afterWrite = (_filter, _update, ack) => ({ ...ack, ...override });
        await assert.rejects(service.beginMainWrite(['a']), error => {
            assert.equal(error.code, MARK_ERROR.code);
            assert.equal(error.cause, undefined);
            return true;
        });
        assert.equal(store.writes.length, 1);
    }
});

const image = tag => ({ routing: { rules: [{ type: 'field', outboundTag: tag }] } });

for (const firstInsert of [true, false]) test(`an unacknowledged begin cannot overwrite a newer ${firstInsert ? 'first insert' : 'revision'}`, async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    if (!firstInsert) await service.beginMainWrite(['a'], { operationId: 'predecessor' });
    const captured = deferred(), commitLate = deferred();
    store.faults.beforeWrite = (_filter, update, applyCommand) => {
        if (update.$set.operationId !== 'timed-out') return;
        // The caller times out, then the original command executes without a new read.
        commitLate.promise.then(applyCommand).then(captured.resolve, captured.resolve);
        throw Error('transport timed out');
    };
    await assert.rejects(service.beginMainWrite(['a'], { operationId: 'timed-out' }), MARK_ERROR);
    const winner = await service.beginMainWrite(['a'], { operationId: 'winner' });
    await service.confirmMainWrite(winner, 'a', image('winner'), 'readback');
    const before = structuredClone(store.rows.get('a'));
    commitLate.resolve();
    const late = await captured.promise;
    assert.ok(late.code === 11000 || late.matchedCount === 0);
    assert.deepEqual(store.rows.get('a'), before);
    assert.equal(store.writes.filter(write => write.update.$set.operationId === 'timed-out').length, 1);
});

test('only a checked confirmation installs a baseline; reads distinguish matched, drift and failure', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const ticket = await service.beginMainWrite(['a'], { source: 'sync', operationId: 'op-a' });
    const [begin] = await service.listMainDrift(['a']);
    assert.equal(begin.operationId, 'op-a');
    assert.equal(new Date(begin.time).toISOString(), begin.time);
    await service.readMainForDrift('a', () => image('original'));
    assert.deepEqual(await statuses(service, 'a', 'missing'), [['a', 'unknown'], ['missing', 'unknown']]);
    const earlyError = new Error('read failed without a confirmed baseline');
    await assert.rejects(service.readMainForDrift('a', () => { throw earlyError; }), error => error === earlyError);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'read_failed']]);
    await service.readMainForDrift('a', () => image('original'));
    assert.deepEqual(await statuses(service, 'a'), [['a', 'unknown']]);
    await service.confirmMainWrite(ticket, 'a', image('original'));
    assert.deepEqual(await statuses(service, 'a'), [['a', 'awaiting']]);

    const envelope = { content: JSON.stringify(image('original')) };
    assert.strictEqual(await service.readMainForDrift('a', () => envelope, reply => reply.content), envelope);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'matched']]);
    await service.readMainForDrift('a', () => image('manual-change'));
    assert.deepEqual(await statuses(service, 'a'), [['a', 'drift']]);
    const originalError = new Error('private transport error');
    await assert.rejects(service.readMainForDrift('a', () => { throw originalError; }), error => error === originalError);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'read_failed']]);
    await service.readMainForDrift('a', () => Buffer.from(JSON.stringify(image('original'))));
    assert.deepEqual(await statuses(service, 'a'), [['a', 'matched']]);
    const readback = await service.beginMainWrite(['a']);
    assert.equal((await service.listMainDrift(['a']))[0].operationId, store.rows.get('a').revision);
    await service.confirmMainWrite(readback, 'a', image('new'), 'readback');
    assert.deepEqual(await statuses(service, 'a'), [['a', 'awaiting']]);
    await service.readMainForDrift('a', () => image('new'));
    assert.deepEqual(await statuses(service, 'a'), [['a', 'matched']]);
});

test('an unconfirmed write never compares against the previous baseline, even after reload', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const original = await service.beginMainWrite(['a']);
    await service.confirmMainWrite(original, 'a', image('previous'), 'readback');
    assert.deepEqual(await statuses(service, 'a'), [['a', 'awaiting']]);
    await service.beginMainWrite(['a']);

    const reopened = freshService();
    reopened.configureMainDrift(store.db, { enabled: true });
    await reopened.readMainForDrift('a', () => image('published-with-lost-reply'));
    assert.deepEqual(await statuses(reopened, 'a'), [['a', 'unknown']]);
});

test('the last actual MAIN drift remains historical across later writes and observations', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const baseline = await service.beginMainWrite(['a'], { operationId: 'previous-apply' });
    await service.confirmMainWrite(baseline, 'a', image('first'));
    await service.readMainForDrift('a', () => image('manually-edited'));
    const detected = store.rows.get('a').time;
    assert.ok(detected instanceof Date);
    assert.deepEqual(store.rows.get('a').lastDrift, { operationId: 'previous-apply', time: detected });
    assert.deepEqual(await service.listMainDrift(['a']), [{
        nodeId: 'a', status: 'drift', operationId: 'previous-apply', time: detected.toISOString(),
    }]);

    const historical = { operationId: 'previous-apply', time: detected.toISOString() };
    const next = await service.beginMainWrite(['a'], { source: 'sync', operationId: 'next-sync' });
    async function expect(current, status) {
        const [row, sibling] = await current.listMainDrift(['a', 'b']);
        assert.equal(row.status, status);
        assert.equal(row.operationId, 'next-sync');
        assert.deepEqual(row.lastDrift, historical);
        assert.deepEqual(sibling, { nodeId: 'b', status: 'unknown' });
        assert.equal(store.rows.size, 1);
        assert.deepEqual(store.rows.get('a').lastDrift, { operationId: 'previous-apply', time: detected });
    }
    await expect(service, 'unknown');
    await service.confirmMainWrite(next, 'a', image('second'), 'readback');

    const reopened = freshService();
    reopened.configureMainDrift(store.db, { enabled: true });
    await expect(reopened, 'awaiting');
    const transportFailure = new Error('private transport failure');
    await assert.rejects(reopened.readMainForDrift('a', () => { throw transportFailure; }), error => error === transportFailure);
    await expect(reopened, 'read_failed');
    const malformed = Buffer.from('not a MAIN image');
    assert.strictEqual(await reopened.readMainForDrift('a', () => malformed), malformed);
    await expect(reopened, 'read_failed');
    await reopened.readMainForDrift('a', () => image('second'));
    await expect(reopened, 'matched');
    await reopened.readMainForDrift('a', () => image('another-manual-edit'));
    assert.deepEqual(store.rows.get('a').lastDrift, { operationId: 'next-sync', time: store.rows.get('a').time });
    assert.equal((await reopened.listMainDrift(['a']))[0].lastDrift, undefined);
});

test('MAIN does not retain a detection without a safe original operation ID', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const ticket = await service.beginMainWrite(['a'], { operationId: 'valid-original' });
    await service.confirmMainWrite(ticket, 'a', image('first'));
    const row = store.rows.get('a');
    for (const invalid of [undefined, ['valid-original'], 'a'.repeat(64), 'operation\n']) {
        if (invalid === undefined) delete row.operationId;
        else row.operationId = invalid;
        await service.readMainForDrift('a', () => image('manually-edited'));
        assert.deepEqual(await service.listMainDrift(['a']), [{ nodeId: 'a', status: 'unknown' }]);
        assert.equal(row.lastDrift, undefined);
    }
});

test('historical MAIN details require a safe operation ID and native Date and omit extra fields', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const current = { _id: 'a', status: 'awaiting' };
    const operationId = 'previous-apply';
    const time = new Date('2026-12-24T11:22:33.456Z');
    store.rows.set('a', current);
    current.lastDrift = { operationId, time, expected: 'private-baseline', actual: 'private-observation' };
    assert.deepEqual(await service.listMainDrift(['a']), [{
        nodeId: 'a', status: 'awaiting', lastDrift: { operationId, time: time.toISOString() },
    }]);
    for (const bad of [[{ operationId, time }], { operationId: 'a'.repeat(64), time },
        { operationId, time: time.toISOString() }, { operationId, time: new Date(NaN) }]) {
        current.lastDrift = bad;
        assert.deepEqual(await service.listMainDrift(['a']), [{ nodeId: 'a', status: 'awaiting' }]);
    }
});

test('a failed independent read without a baseline is visible but cannot displace a first baseline', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const failure = new Error('private read failure');
    await assert.rejects(service.readMainForDrift('a', () => { throw failure; }), error => error === failure);
    const [read] = await service.listMainDrift(['a']);
    assert.equal(read.status, 'read_failed');
    assert.deepEqual(read, { nodeId: 'a', status: 'read_failed', time: store.rows.get('a').time.toISOString() });
    assert.ok(!Object.hasOwn(store.rows.get('a'), 'expected'));
    await service.readMainForDrift('a', () => image('never-adopt-this'));
    assert.deepEqual(await statuses(service, 'a'), [['a', 'unknown']]);

    const opened = deferred(), completion = deferred();
    const late = service.readMainForDrift('b', () => { opened.resolve(); return completion.promise; });
    const observedFailure = assert.rejects(late, error => error === failure);
    await opened.promise;
    const first = await service.beginMainWrite(['b']);
    await service.confirmMainWrite(first, 'b', image('first'));
    const baseline = structuredClone(store.rows.get('b'));
    completion.reject(failure);
    await observedFailure;
    assert.deepEqual(store.rows.get('b'), baseline);
});

test('stale tickets and reads cannot mutate a successor or a newer observation', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const first = await service.beginMainWrite(['a']);
    await service.confirmMainWrite(first, 'a', image('first'), 'readback');
    const snapshotOpened = deferred();
    const oldResult = deferred();
    const oldRead = service.readMainForDrift('a', () => {
        snapshotOpened.resolve();
        return oldResult.promise;
    });
    await snapshotOpened.promise;
    assert.equal(store.reads.at(-1)?.options.readConcern.level, 'majority');
    const abandoned = await service.beginMainWrite(['a']);
    const current = await service.beginMainWrite(['a', 'b']);
    await service.confirmMainWrite(abandoned, 'a', image('obsolete'), 'readback');
    await service.confirmMainWrite({ ...current }, 'a', image('forged'), 'readback');
    await service.confirmMainWrite(current, 'c', image('foreign'), 'readback');
    assert.deepEqual(await statuses(service, 'a', 'b', 'c'), [['a', 'unknown'], ['b', 'unknown'], ['c', 'unknown']]);
    await service.confirmMainWrite(current, 'a', image('current'), 'readback');
    await service.confirmMainWrite(current, 'a', image('replayed'), 'readback');
    oldResult.resolve(image('obsolete'));
    await oldRead;
    assert.deepEqual(await statuses(service, 'a', 'b'), [['a', 'awaiting'], ['b', 'unknown']]);
    assert.ok(!Object.hasOwn(store.rows.get('a'), 'lastDrift'));

    const olderOpened = deferred();
    const olderResult = deferred();
    const olderRead = service.readMainForDrift('a', () => { olderOpened.resolve(); return olderResult.promise; });
    await olderOpened.promise;
    await service.readMainForDrift('a', () => image('current'));
    olderResult.resolve(image('obsolete'));
    await olderRead;
    assert.deepEqual(await statuses(service, 'a'), [['a', 'matched']]);
    assert.ok(!Object.hasOwn(store.rows.get('a'), 'lastDrift'));
});

test('restore invalidates every row including old tickets and in-flight snapshots', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const ticket = await service.beginMainWrite(['a', 'b'], { source: 'setup', operationId: 'operation' });
    await service.confirmMainWrite(ticket, 'a', image('previous'), 'readback');
    await service.readMainForDrift('a', () => image('manual-edit'));
    assert.equal(store.rows.get('a').lastDrift?.operationId, 'operation');
    const opened = deferred();
    const result = deferred();
    const read = service.readMainForDrift('a', () => { opened.resolve(); return result.promise; });
    await opened.promise;
    await service.resetMainDrift(store.db, 'restore');
    await service.confirmMainWrite(ticket, 'b', image('late'), 'readback');
    result.resolve(image('another-manual-edit'));
    await read;
    assert.deepEqual(await statuses(service, 'a', 'b'), [['a', 'unknown'], ['b', 'unknown']]);
    assert.deepEqual([...store.rows.values()].map(row => row.source), ['restore', 'restore']);
    for (const row of store.rows.values()) {
        for (const key of ['expected', 'basis', 'observationRevision', 'operationId', 'lastDrift']) assert.ok(!Object.hasOwn(row, key));
    }
});

test('mode-disabled reset needs its original majority ACK even if invalidation is already visible', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const ticket = await service.beginMainWrite(['a', 'b']);
    await service.confirmMainWrite(ticket, 'b', image('previous'), 'readback');
    await service.readMainForDrift('b', () => image('manual-edit'));
    assert.ok(Object.hasOwn(store.rows.get('b'), 'lastDrift'));
    service.configureMainDrift(store.db, { enabled: false });
    const count = store.writes.length;
    store.faults.afterWrite = () => { throw new Error('raw reset error'); };
    await assert.rejects(service.resetMainDrift(store.db, 'mode-disabled'), MARK_ERROR);
    assert.equal(store.writes.length, count + 1);
    const { options } = store.writes.at(-1);
    assert.deepEqual(options.writeConcern, { w: 'majority' });
    assert.ok(Number.isFinite(options.timeoutMS) && options.timeoutMS > 0);
    assert.equal(options.upsert, false);

    const reopened = freshService();
    reopened.configureMainDrift(store.db, { enabled: true });
    assert.deepEqual(await statuses(reopened, 'a', 'b'), [['a', 'unknown'], ['b', 'unknown']]);
    assert.ok(!Object.hasOwn(store.rows.get('b'), 'lastDrift'));
    store.faults.afterWrite = (_filter, _update, ack) => ({ ...ack, modifiedCount: 1 });
    await assert.rejects(service.resetMainDrift(store.db, 'mode-disabled'), MARK_ERROR);
    store.faults.afterWrite = undefined;
    await service.resetMainDrift(store.db, 'mode-disabled');
    assert.equal(await service.beginMainWrite(['a']), null);
});

test('routing comparison keeps hostile JSON keys, ignores clients/logging, and never stores projected config', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const config = JSON.parse(`{"routing":{"rules":[{"outboundTag":"first"},{"outboundTag":"last"}],
        "__proto__":{"10":"a","2":"b","unique-config-key":"sensitive-route-value"}},
        "log":{"access":"private-log-path"},"inbounds":[{"tag":"ingress","settings":{"clients":[{"id":"client-secret"}]}}],
        "outbounds":[{"tag":"first","settings":{"privateKey":"some-secret-key"}},{"tag":"last"}],
        "reverse":{"bridges":[{"tag":"ingress","domain":"private-bridge-domain"}]}}`);
    const ticket = await service.beginMainWrite(['a']);
    await service.confirmMainWrite(ticket, 'a', config);
    const reordered = JSON.parse(`{"outbounds":[{"settings":{"privateKey":"some-secret-key"},"tag":"first"},{"tag":"last"}],
        "inbounds":[{"settings":{"clients":[{"id":"other-client"}]},"tag":"ingress"}],
        "routing":{"__proto__":{"unique-config-key":"sensitive-route-value","2":"b","10":"a"},
        "rules":[{"outboundTag":"first"},{"outboundTag":"last"}]},"log":{"access":"other-log-path"},
        "reverse":{"bridges":[{"domain":"private-bridge-domain","tag":"ingress"}]}}`);
    Object.defineProperty(reordered.inbounds[0].settings, 'clients', { enumerable: true, get() { throw Error('do not read clients'); } });
    await service.readMainForDrift('a', () => reordered);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'matched']]);

    const variants = [
        c => c.routing.rules.reverse(),
        c => { c.routing.__proto__['unique-config-key'] = 'changed'; },
        c => { c.inbounds[0].tag = 'other-ingress'; },
        c => c.outbounds.reverse(),
        c => { c.reverse.bridges[0].domain = 'another-bridge'; },
    ];
    for (const edit of variants) {
        const changed = structuredClone(config);
        edit(changed);
        await service.readMainForDrift('a', () => changed);
        assert.deepEqual(await statuses(service, 'a'), [['a', 'drift']]);
    }
    const visible = await service.listMainDrift(['a']);
    const row = store.rows.get('a');
    assert.deepEqual(visible, [{ nodeId: 'a', status: 'drift', operationId: row.operationId, time: row.time.toISOString() }]);
    const stored = JSON.stringify({ writes: store.writes, rows: [...store.rows.values()], visible });
    for (const secret of ['unique-config-key', 'sensitive-route-value', 'private-log-path', 'client-secret',
        'privateKey', 'some-secret-key', 'private-bridge-domain', '__proto__']) assert.ok(!stored.includes(secret));
    assert.ok(!JSON.stringify(visible).includes(store.rows.get('a').expected));
});

test('legitimate routing data named clients is not an inbound client roster', async () => {
    const service = freshService();
    const store = fixture();
    service.configureMainDrift(store.db, { enabled: true });
    const config = { inbounds: [{ settings: { clients: ['fixture-member'] } }],
        outbounds: [{ streamSettings: { wsSettings: { headers: { clients: 'fixture-header' } } } }] };
    const ticket = await service.beginMainWrite(['a']);
    await service.confirmMainWrite(ticket, 'a', config);
    config.inbounds[0].settings.clients = ['another-member'];
    await service.readMainForDrift('a', () => config);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'matched']]);
    config.outbounds[0].streamSettings.wsSettings.headers.clients = 'another-header';
    await service.readMainForDrift('a', () => config);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'drift']]);
});

test('diagnostic failures never replace business read values, read throws or checked write success', async () => {
    const service = freshService();
    const store = fixture();
    const signal = Symbol('exact failure');
    const value = { config: image('y') };
    service.configureMainDrift(store.db, { enabled: true });
    store.faults.beforeRead = () => { throw Error('raw storage read failure'); };
    assert.strictEqual(await service.readMainForDrift('a', () => value, () => assert.fail('no snapshot')), value);
    await assert.rejects(service.readMainForDrift('a', async () => { throw signal; }), error => error === signal);
    assert.deepEqual(await service.listMainDrift(['a']), [{ nodeId: 'a', status: 'unknown' }]);
    store.faults.beforeRead = undefined;

    const ticket = await service.beginMainWrite(['a']);
    store.faults.beforeWrite = () => { throw Error('raw diagnostic write failure'); };
    await service.confirmMainWrite(ticket, 'a', image('x'), 'readback');
    assert.deepEqual(await statuses(service, 'a'), [['a', 'unknown']]);
    store.faults.beforeWrite = undefined;
    await service.confirmMainWrite(ticket, 'a', image('x'), 'readback');
    assert.strictEqual(await service.readMainForDrift('a', () => value, () => { throw Error('raw select failure'); }), value);
    assert.deepEqual(await statuses(service, 'a'), [['a', 'read_failed']]);
    store.faults.beforeWrite = () => { throw Error('raw observation write failure'); };
    assert.strictEqual(await service.readMainForDrift('a', () => value, response => response.config), value);
    await assert.rejects(service.readMainForDrift('a', () => { throw signal; }), error => error === signal);
});
