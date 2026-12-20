'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runFreshRelayInstall } = require('../rebuildRelayInstall');
const { withL2tpProgress = (_kind, _observer, run) => run() } = require('../rebuildInstallProgress');

const id = 'a'.repeat(24);
const machineId = 'b'.repeat(32);

function observer(events) {
    return {
        advance(step) { events.push(step); },
        plan(steps) { events.push([...steps]); },
    };
}

function installFixture(events, beforePlan, overrides = {}, effects = []) {
    return {
        authorize: () => { effects.push('authorize'); return true; }, machineId,
        lock: work => { effects.push('lock'); return work(async () => true); },
        inventory: async () => { effects.push('inventory'); return { eligible: true, pristine: true }; },
        connect: async () => (effects.push('connect'), {
            preflight: async () => {
                effects.push('preflight');
                beforePlan.push(...events);
                return { ppp: true, masked: false, unitsLoaded: true, machineId };
            },
            install: async (_plan, _guard, mark) => { effects.push('install'); mark('restart'); return true; },
            verify: async () => { effects.push('verify'); return true; },
            close: async () => { effects.push('close'); },
        }),
        prepare: async () => { effects.push('prepare'); return { backupId: 'fixture-backup' }; },
        reserve: async () => { effects.push('reserve'); return {}; },
        verifyReservation: async () => { effects.push('verify-reservation'); },
        finish: async () => { effects.push('settle'); },
        ...overrides,
    };
}

test('fresh install starts indeterminate, prepares before reserving, then observes restart and verification', async () => {
    const events = [], beforePlan = [], effects = [], bareEffects = [];
    const bare = await runFreshRelayInstall(id, installFixture([], [], {}, bareEffects));
    const result = await withL2tpProgress('l2tp-install', observer(events), () => runFreshRelayInstall(id, installFixture(events, beforePlan, {}, effects)));
    assert.deepEqual(result, bare);
    assert.deepEqual(effects, bareEffects);
    assert.ok(effects.indexOf('prepare') < effects.indexOf('reserve'));
    assert.ok(effects.indexOf('install') < effects.indexOf('verify') && effects.indexOf('verify') < effects.indexOf('settle'));
    assert.deepEqual(beforePlan, ['l2tp-preflight']);
    assert.equal(result.status, 'installed');
    assert.deepEqual(events, ['l2tp-preflight', ['l2tp-preflight', 'l2tp-prepare', 'l2tp-reserve',
        'l2tp-install', 'l2tp-restart', 'l2tp-verify', 'settle', 'finish'],
    'l2tp-prepare', 'l2tp-reserve', 'l2tp-install', 'l2tp-restart', 'l2tp-verify', 'settle']);
});
test('package preparation is counted only on the admitted package branch; lost Install reply does not advance', async () => {
    const events = [], marks = [];
    let reserved;
    const deps = installFixture(events, [], {
        allowPackagePreparation: true,
        connect: async () => ({
            preflight: async () => ({ machineId, packagePreparation: 'c'.repeat(64) }),
            preparePackages: async (backupId, guard, mark) => {
                assert.equal(backupId, reserved);
                await guard();
                mark('unpacking');
                mark('settingUp');
                return true;
            },
            install: async () => { throw new Error('fixture reply lost'); },
            verify: async () => assert.fail('unacknowledged Install must not verify'),
            close: async () => {},
        }),
        reserve: async (_inventory, backupId) => ({ backupId: reserved = backupId }),
        prepare: async () => ({ backupId: reserved }),
        progress: async (_reservation, stage, percent) => marks.push([stage, percent]),
        finish: async () => assert.fail('unacknowledged Install must not settle'),
    });
    await assert.rejects(withL2tpProgress('l2tp-install', observer(events), () => runFreshRelayInstall(id, deps)),
        { outcome: 'unknown' });
    assert.deepEqual(events, ['l2tp-preflight', ['l2tp-preflight', 'l2tp-reserve', 'l2tp-packages', 'l2tp-prepare',
        'l2tp-install', 'l2tp-restart', 'l2tp-verify', 'settle', 'finish'],
    'l2tp-reserve', 'l2tp-packages', 'l2tp-prepare', 'l2tp-install']);
    assert.deepEqual(marks, [['preparePackages', 20], ['preparePackages', 30], ['preparePackages', 45], ['prepare', 50],
        ['install', 65], ['unknown', 65]]);
});
