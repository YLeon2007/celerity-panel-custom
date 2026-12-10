'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const { command, membershipWriterDrained, validFence } = require('../rebuildMembershipWriterFence');

const nonce = '10000000-0000-0000-0000-000000000000';
const fence = [nonce, '20000000-0000-0000-0000-000000000000', '1', '2', '3', '4', '5'];
const failure = 'REBUILD_MEMBERSHIP_WRITER_UNCONFIRMED';

test('writer fence emits one static terminal label from each native mode on open failure', t => {
    const directory = mkdtempSync(join(tmpdir(), 'writer-fence-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const missing = join(directory, 'private-name');
    for (const [mode, args] of [['hold', []], ['drained', fence.slice(1)], ['exec', [...fence.slice(1), 'exit 0']]]) {
        const result = spawnSync('/bin/sh', ['-c', command(mode, nonce, args, missing)], { encoding: 'utf8', timeout: 2000 });
        assert.ifError(result.error);
        assert.deepEqual([result.status, result.stdout, result.stderr], [70, 'STEP:writer-fence-open\n', '']);
    }
});

test('writer drain distinguishes busy, drained and exact terminal diagnostics', async () => {
    const wire = { code: 70, stdout: 'STEP:writer-fence-binding\n', stderr: '' };
    let reply = wire;
    const transport = { observeMain: async () => reply };
    await assert.rejects(membershipWriterDrained(transport, fence), { code: failure, detail: 'STEP:writer-fence-binding' });
    for (reply of [{ ...wire, code: 75 }, { ...wire, stderr: 'private' }, { ...wire, stdout: `${wire.stdout}\n` },
        { ...wire, stdout: 'STEP:writer-fence-exec-carrier\n' }, { ...wire, stdout: 'STEP:writer-fence-private\n' }]) {
        await assert.rejects(membershipWriterDrained(transport, fence), error =>
            error.code === failure && error.message === failure && !Object.hasOwn(error, 'detail'));
    }
    reply = { code: 75, stdout: '', stderr: '' };
    assert.equal(await membershipWriterDrained(transport, fence), false);
    reply = { code: 0, stdout: 'drained\n', stderr: '' };
    assert.equal(await membershipWriterDrained(transport, fence), true);
});

test('real writer lock contention keeps exit 75 and a retired carrier reports its own check', { timeout: 8000 }, async t => {
    const directory = mkdtempSync(join(tmpdir(), 'writer-fence-lock-'));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    // Substitute the owner of the scratch directory, then use the stock flock and procfs checks.
    const shell = (mode, args) => command(mode, nonce, args, directory).replace('info.st_uid == 0', `info.st_uid == ${process.geteuid()}`);
    const hold = spawn('/bin/sh', ['-c', shell('hold', [])]);
    t.after(() => hold.kill());
    const holdExit = once(hold, 'close');
    const output = createInterface({ input: hold.stdout });
    hold.stdin.write('["ready"]\n');
    const [wire] = await once(output, 'line');
    const carrier = JSON.parse(wire);
    assert.equal(validFence([nonce, ...carrier]), true);
    function run(mode, args) {
        const result = spawnSync('/bin/sh', ['-c', shell(mode, args)], { encoding: 'utf8', timeout: 2000 });
        assert.ifError(result.error);
        return [result.status, result.stdout, result.stderr];
    }
    assert.deepEqual(run('drained', carrier), [75, '', '']);
    assert.deepEqual(run('exec', [...carrier, 'printf "entered"']), [0, 'entered', '']);
    hold.stdin.end();
    assert.deepEqual(await holdExit, [0, null]);
    assert.deepEqual(run('drained', carrier), [0, 'drained\n', '']);
    assert.deepEqual(run('exec', [...carrier, 'printf "entered"']), [70, 'STEP:writer-fence-exec-carrier\n', '']);
});