'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const { Duplex } = require('node:stream');
const { spawn, execFileSync } = require('node:child_process');
const { join } = require('node:path');
const { Client, Server } = require('ssh2');
const { createRemoteUpdater, execUpdateFrame, command } = require('../nodeBinaryUpdatesRemote');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const id = '11398b12-c021-477a-973e-ff0d3340afba';
const old = { version:'26.3.27', digest:'a'.repeat(64) };
const next = { version:'26.11.9', digest:'b'.repeat(64) };
const machine = 'c'.repeat(32), pin = 'd'.repeat(64);
const artifact = Buffer.from('fixture release');
const release = { version:next.version, digest:async () => digest(artifact), artifact:async () => artifact };

function fixture(result) {
    const steps = [];
    return { steps, run: createRemoteUpdater({ open:async () => ({
        async call(action, header, bytes, permit) {
            steps.push(action);
            assert.equal(header.operationId,id);
            assert.equal(header.machine,machine);
            await permit();
            if (action === 'probe') return { arch:'amd64', current:old };
            assert.deepEqual(bytes,artifact);
            assert.deepEqual(header.expected,old);
            if (result instanceof Error) throw result;
            return result;
        }, close() { steps.push('close'); },
    }) }) };
}
const args = { operationId:id, kind:'xray', node:{ machineId:machine, sshHostKeySha256:pin }, release,
    verify:async () => {}, arm:async () => {} };

test('a lost native terminal receipt is unknown with no retry or rollback dispatch', async () => {
    const f = fixture(Object.assign(new Error('timeout secret'),{ code:'ETIMEDOUT' }));
    assert.deepEqual(await f.run(args),{ status:'unknown', reason:'REMOTE_UNCONFIRMED', currentVersion:old.version });
    assert.deepEqual(f.steps,['probe','apply','close']);
});

test('only a changed verified local receipt yields a core successor', async () => {
    const f = fixture({ status:'succeeded', reason:null, current:next });
    assert.deepEqual(await f.run(args),{ status:'succeeded', reason:null, currentVersion:next.version,
        previousCore:old, currentCore:next });
});

test('an agent asset can be verified current without uploading or restarting it', async () => {
    const steps = [];
    const run = createRemoteUpdater({ open:async () => ({ async call(action, header) {
        steps.push(action);
        return { arch:'amd64', current:{version:'1.6.2',digest:digest(artifact)} };
    }, close() {} }) });
    const actual = await run({ ...args, kind:'agent', node:{...args.node,xray:{agentToken:'a'.repeat(32)}} });
    assert.equal(actual.status,'skipped'); assert.equal(actual.reason,'ALREADY_CURRENT');
    assert.deepEqual(steps,['probe']);
});

const nativeFixture = join(__dirname,'nodeBinaryUpdatesHostFixture.py');
const env = { PATH:'/usr/bin:/bin',LC_ALL:'C' };

test('agent restart requires persisted user tuples to match MAIN and an owned loopback Xray API', () => {
    execFileSync('/usr/bin/python3',['-I','-B',nativeFixture,'agent-baseline'],{env,timeout:5000});
});

test('native unit admission accepts the managed MAIN Xray account without widening bridge or agent pairs', () => {
    execFileSync('/usr/bin/python3',['-I','-B',nativeFixture,'unit-identities'],{env,timeout:5000});
});

test('native Xray candidate validation delegates the loaded UID and effective GID for each profile', () => {
    execFileSync('/usr/bin/python3',['-I','-B',nativeFixture,'candidate-credentials'],{env,timeout:5000});
});

test('native transaction uses real executable/backup replacement and confirms rollback, not timeout replay', () => {
    const results = Object.fromEntries(['success','rollback','timeout','reject','drift','same','rollback-unknown'].map(scenario =>
        [scenario,JSON.parse(execFileSync('/usr/bin/python3',['-I','-B',nativeFixture,scenario],{env,timeout:5000}))]));
    assert.deepEqual(Object.values(results).map(o=>[o.status,o.reason]),[
        ['succeeded',null], ['rolled-back','UPDATE_REVERTED'], ['unknown','REMOTE_UNCONFIRMED'],
        ['failed','CANDIDATE_REJECTED'], ['unknown','REMOTE_UNCONFIRMED'], ['skipped','ALREADY_CURRENT'], ['unknown','ROLLBACK_UNCONFIRMED'],
    ]);
    assert.deepEqual(results.success.events,['host-lock','config-test:xray.service','config-test:xray-bridge.service','dependencies','restart-new']);
    assert.deepEqual(results.rollback.events,[...results.success.events,'restart-old']);
    assert.deepEqual(results.timeout.events,results.success.events);
    assert.deepEqual(results.drift.events,results.success.events);
    assert.deepEqual(results.same.events,['host-lock']);
    assert.ok(results.reject.events.every(event=>!event.startsWith('restart')));
});

function duplexPair() {
    const create = () => new Duplex({
        allowHalfOpen:false, read() {},
        write(chunk,_enc,callback) {
            const bytes = Buffer.from(chunk);
            setImmediate(() => { if (!this.peer.destroyed) this.peer.push(bytes); callback(); });
        }, final(callback) { setImmediate(() => { this.peer.push(null); callback(); }); },
    });
    const left=create(),right=create(); left.peer=right; right.peer=left;
    return [left,right];
}

test('actual ssh2 exec, guarded stdin, Python decoder and SSH exit join over disposable streams', { timeout:10000 }, async t => {
    // ssh2 accepts RSA PKCS#1 for host-key fixtures on all supported versions.
    const key = generateKeyPairSync('rsa',{modulusLength:2048}).privateKey.export({type:'pkcs1',format:'pem'});
    const [socket,serverSocket] = duplexPair();
    const execs = [], children = new Set();
    const server = new Server({ hostKeys:[key] },peer => {
        peer.on('error',()=>{}).on('authentication',ctx=>ctx.accept());
        peer.on('ready',()=>peer.on('session',accept=>accept().on('exec',(accept,_reject,info)=>{
            execs.push(info.command);
            const channel = accept();
            channel.on('error',()=>{});
            const child = spawn('/usr/bin/python3',['-I','-B',nativeFixture,'wire'],{ env, stdio:['pipe','pipe','pipe'] });
            children.add(child);
            child.stdin.on('error',()=>{});
            channel.pipe(child.stdin);
            child.stdout.pipe(channel,{end:false});
            child.stderr.pipe(channel.stderr,{end:false});
            child.on('close',status=>{ children.delete(child); if (status !== null) channel.exit(status); channel.end(); });
        })));
    });
    const client = new Client();
    t.after(async () => {
        const exits = [...children].map(child=>{ const closed=once(child,'close'); child.kill(); return closed; });
        client.destroy(); socket.destroy(); serverSocket.destroy();
        await Promise.all(exits);
    });
    server.injectSocket(serverSocket);
    const ready = once(client,'ready');
    client.connect({sock:socket,username:'fixture',password:'synthetic',readyTimeout:2000});
    await ready;
    const fixed = command();
    assert.ok(Buffer.byteLength(fixed) < 64 * 1024);
    const probe = await execUpdateFrame(client,fixed,{action:'probe',operationId:id,machine,kind:'xray'},null,async()=>{},3000);
    assert.equal(probe.arch,'amd64');
    assert.equal(probe.current.version,'26.3.27');
    // The exact command can open, but a rejected last-moment authorization
    // cannot send the JSON permit to the non-mutating, stdin-gated receiver.
    await assert.rejects(execUpdateFrame(client,fixed,{action:'probe',operationId:id,machine,kind:'xray'},null,
        async()=>{ throw new Error('lost lock'); },1000),/UPDATE_TRANSPORT/);
    assert.deepEqual(execs,[fixed,fixed]);
});
