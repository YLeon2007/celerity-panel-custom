'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { createInterface } = require('node:readline');
const { REBUILD_LOCK_COLLECTION, makeLocks, onlineDeleteOwner, withNodes } = require('../rebuildLocks');
const { processPin, processGone } = require('../rebuildOnlineDeleteRecovery');
const { startPanelLifetime } = require('../rebuildDeletePanelLifetime');
const { transactOnce } = require('../rebuildRelayInstallTransaction');

const ack = { writeConcern: { w: 'majority' } };
const read = { readConcern: { level: 'majority' }, readPreference: 'primary' };
const key = { _id: 'apply' };
const file = '.rebuild-online-delete-panel.lock';
const live = { code: 'DELETE_PANEL_LIFETIME_UNPROVED' };
const otherBoot = { code: 'DELETE_PANEL_BOOT_CHANGED' };
const unproved = { code: 'REBUILD_DELETE_RECOVERY_UNPROVED' };
const systemTemp = process.env.TMPDIR;
const oldClock = () => Date.now() - 3_600_000;
const ns = '/usr/bin/unshare';
const marker = 'C3_TEST ';
const say = value => console.log(marker + JSON.stringify(value));
const hold = () => new Promise(() => {});
const truth = () => true;

async function worker({ op, data, mongo, signal, intent, stop, prior }) {
    assert.equal(process.pid, 1);
    assert.match(fs.realpathSync(data), /^\/home\/leon\/\.hermes\/cache\/scratch\//);
    assert.equal(fs.existsSync(path.resolve(__dirname, '../../../.env')), false);
    // No dependency on acquisition: reach the bootstrap continuation first.
    const acquiring = startPanelLifetime(data);
    say({ started: true });
    const guarded = await acquiring;
    const own = processPin();
    if (guarded) {
        assert.ok(fs.readdirSync('/proc/self/fd').some(fd => {
            try { return fs.readlinkSync(`/proc/self/fd/${fd}`) === path.join(data, file); } catch { return false; }
        }));
        const check = spawnSync(process.execPath, ['-e', `const f=require('fs');
            for(const fd of f.readdirSync('/proc/self/fd')){let p;
                try{p=f.readlinkSync('/proc/self/fd/'+fd)}catch{continue}
                if(p===process.argv[1])process.exit(19);
            }`, path.join(data, file)], { timeout: 5000, env: {} });
        assert.equal(check.status, 0, String(check.stderr));
    }
    if (signal) {
        process.stdin.resume();
        process.on('SIGTERM', () => { say({ draining: true }); });
        process.stdin.on('data', b => {
            if (String(b).trim() === 'term') process.kill(process.pid, 'SIGTERM');
            else if (String(b).trim() === 'exit') process.exit(0);
        });
    }
    if (!mongo) { say({ guarded, own, gone: !!prior && processGone(prior) }); if (signal) await hold(); return; }
    const { port, database, replicaSet, replicaSetId } = mongo;
    const target = `127.0.0.1:${port}`;
    assert.match(database, /^c3_installed_edit_[a-f0-9]{32}$/);
    assert.match(replicaSet, /^c3_edit_\d+$/);
    assert.match(replicaSetId, /^[a-f0-9]{24}$/);
    assert.ok(Number.isInteger(port) && port > 0 && port < 65536);
    const db = await require('mongoose').createConnection(`mongodb://${target}/${database}?replicaSet=${replicaSet}`, {
        autoCreate: false, autoIndex: false, serverSelectionTimeoutMS: 5000,
    }).asPromise();
    try {
        const hello = await db.db.admin().command({ hello: 1 });
        assert.deepEqual(hello.hosts, [target]);
        assert.equal(hello.setName, replicaSet);
        const id = await db.getClient().db('local').collection('system.replset').findOne({ _id: replicaSet });
        assert.equal(String(id.settings.replicaSetId), replicaSetId);
        const locks = makeLocks(db.collection(REBUILD_LOCK_COLLECTION), op === 'own' || op === 'apply' ? oldClock : undefined);
        assert.equal(db.name, database);
        if (op === 'apply') return await locks.run(async () => {
            say({ guarded, own }); await hold();
        });
        if (op === 'own') return await locks.run((_verify, retain) => withNodes(intent.nodes.map(x => x.nodeId), async () => {
            const writer = await onlineDeleteOwner(retain)(db, { ...intent, writer: own, drained: false, db: 'open' });
            for (const entry of intent.nodes) {
                if (stop === 'ready' || stop === 'journal' && !entry.bound) continue;
                const phases = entry.bound ? ['ready','staging','staged','preparing','prepared','sending','done'] :
                    ['ready','staging','staged','sending','done'];
                if (stop === 'journal') phases.pop();
                for (let i = 1; i < phases.length; i++) await writer.step(entry.nodeId, phases[i-1], phases[i],
                    !entry.bound && phases[i] === 'done' ? 'f'.repeat(64) : undefined);
            }
            if (stop === 'committing') await writer.arm();
            say({ guarded, own });
            await hold();
        }), { onlineDelete: true, allowStaleUnlock: false });
        assert.ok(['view', 'claim', 'fence', 'fence-stay', 'delete'].includes(op));
        let result;
        try {
            result = await locks.withOnlineDeleteRecovery(db, intent.operationId, op !== 'view', async fence => {
                await fence.verify();
                if (op === 'claim') await fence.claim(truth);
                if (op === 'fence' || op === 'fence-stay') await fence.fenceCommit(truth);
                if (op === 'delete') {
                    await fence.claim(truth);
                    await transactOnce({ db }, { db }, session => fence.remove(session));
                }
                return { phase: fence.intent.db, nodes: fence.intent.nodes.map(x => x.phase) };
            });
        } catch (e) { result = { refused: e.code ?? e.name }; }
        say({ guarded, own, result });
        if (op === 'claim' || op === 'fence-stay') { process.stdin.resume(); await hold(); }
    } finally { await db.close(); }
}

if (process.argv[2] === '--disposable-panel-pid1') {
    worker(JSON.parse(process.argv[3])).catch(e => { console.error(e); process.exitCode = 1; });
} else {
    const { test, before, after } = require('node:test');
    const { fixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');
    const mongo = fixture({ registerModels: false });
    let db, store, links, disposable;
    before(async () => {
        assert.ok(systemTemp && fs.realpathSync(systemTemp).startsWith('/home/leon/.hermes/cache/scratch/'));
        disposable = fs.mkdtempSync(path.join(systemTemp, 'panels-'));
        await mongo.start();
        db = mongo.connection;
        store = db.collection(REBUILD_LOCK_COLLECTION);
        links = db.db.collection('restart_fixture_links');
        await links.insertOne({ _id: 'initialize' }, ack);
    });
    after(async () => {
        await mongo.stop();
        if (disposable) fs.rmSync(disposable, { recursive: true });
    });
    const newDir = () => fs.mkdtempSync(path.join(disposable, 'file-'));
    const fixtureId = () => {
        const hash = 'a'.repeat(64), linkId = '1'.repeat(24);
        return { operationId: randomUUID(), linkId, linkVersion: hash, stageDigest: hash,
            nodes: [false,true].map((bound,i)=>({ nodeId: String(i+2).repeat(24), bound, before: hash, after: hash,
                card: hash, phase: 'ready', ...(!bound && {peerBefore:hash}) })) };
    };
    const lifecycle = () => {
        mongo.guarded();
        const { port, database, replicaSet, replicaSetId } = mongo.lifecycle;
        return { port, database, replicaSet, replicaSetId };
    };
    function controller(request, t) {
        const child = spawn(ns, ['-Urpf', '--mount-proc', '--kill-child', process.execPath, __filename,
            '--disposable-panel-pid1', JSON.stringify(request)], {
            env: { PATH: '/usr/bin:/bin', NODE_PATH: process.env.NODE_PATH || '', HOME: systemTemp, TMPDIR: systemTemp },
            stdio: ['pipe', 'pipe', 'pipe'], timeout: 25000, killSignal: 'SIGKILL',
        });
        let stderr = '';
        child.stderr.on('data', b => { stderr = (stderr + b).slice(-4000); });
        child.stdin.on('error', () => {});
        const exiting = once(child, 'close');
        const reader = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
        const next = async () => {
            for (;;) {
                const line = await reader.next();
                assert.equal(line.done, false, stderr);
                if (line.value.startsWith(marker)) return JSON.parse(line.value.slice(marker.length));
            }
        };
        const reap = async (crash = true) => {
            let init = '';
            if (child.exitCode === null && child.signalCode === null && crash) {
                try { init = fs.readFileSync(`/proc/${child.pid}/task/${child.pid}/children`, 'ascii').trim(); }
                catch (e) { if (!['ENOENT','ESRCH'].includes(e.code)) throw e; }
                child.kill('SIGKILL'); // only our unshare process (PDEATHSIG to its own init)
            }
            const exit = await exiting;
            if (init) {
                assert.match(init, /^\d+$/);
                let exited=false;
                for (let i=0;i<100;i++) {
                    // A dead orphan may be a zombie until reaped. The parent
                    // user namespace cannot enumerate its /proc fd directory.
                    try {
                        if (fs.readFileSync(`/proc/${init}/stat`,'ascii').split(') ').at(-1).startsWith('Z ')) { exited=true; break; }
                    } catch (e) { if (['ENOENT','ESRCH'].includes(e.code)) { exited=true; break; } throw e; }
                    await new Promise(r=>setTimeout(r,10));
                }
                assert.equal(exited,true,'the exact namespace init must have exited');
            }
            return exit;
        };
        t.after(reap);
        return { child, reap, next, async ready(){ assert.deepEqual(await next(),{started:true}); return next(); } };
    }
    const panel = (data, intent, op, t, more={}) => controller({ data, intent, op, mongo:lifecycle(), ...more },t);
    async function oncePanel(c) { const r=await c.ready(); assert.deepEqual(await c.reap(false),[0,null]); return r; }
    const row = () => store.findOne(key, read);
    const clear = async () => { mongo.guarded(); await store.deleteOne(key, ack); };

    test('same inode across different PID 1 namespaces; held through SIGTERM; no leaked fd and no false claim by a contender', {timeout:30000}, async t => {
        const data=newDir(), c=controller({data,signal:true},t), a=await c.ready();
        assert.ok(a.guarded);
        const blocked=await oncePanel(controller({data,prior:a.own},t));
        assert.equal(blocked.guarded,false); assert.equal(blocked.gone,false);
        const elsewhere=await oncePanel(controller({data:newDir(),prior:a.own},t));
        assert.equal(elsewhere.guarded,true); assert.equal(elsewhere.gone,false);
        c.child.stdin.write('term\n'); assert.deepEqual(await c.next(),{draining:true});
        assert.equal((await oncePanel(controller({data,prior:a.own},t))).gone,false);
        c.child.stdin.write('exit\n'); assert.deepEqual(await c.reap(false),[0,null]);
        const b=await oncePanel(controller({data,prior:a.own},t));
        assert.ok(b.guarded && b.gone); assert.notEqual(b.own.namespace,a.own.namespace);
        assert.equal(b.own.pid,a.own.pid); assert.equal(b.own.pid,1);
        const next=await oncePanel(controller({data,prior:b.own},t));
        assert.ok(next.gone); assert.notEqual(next.own.instance,b.own.instance);
        const earlierBoot={...a.own,boot:randomUUID()};
        const differentBoot=await oncePanel(controller({data,prior:earlierBoot},t));
        assert.ok(differentBoot.guarded);
        assert.equal(differentBoot.gone,false,'different boot cannot borrow the same metadata as proof');
        fs.renameSync(path.join(data,file),path.join(data,'saved-inode'));
        assert.equal((await oncePanel(controller({data,prior:a.own},t))).gone,false);
    });

    for (const [stop, phases] of [['ready',['ready','ready']],['journal',['ready','sending']],['done',['done','done']],['committing',['done','done']]]) {
        test(`SIGKILL across PID namespaces after ${stop} preserves the exact durable phase and blocks a live owner`,{timeout:30000},async t=>{
            await clear();
            const data=newDir(), intent=fixtureId(), c=panel(data,intent,'own',t,{stop}), a=await c.ready();
            assert.equal(a.guarded,true);
            const retained=await row();
            assert.deepEqual(retained.onlineDelete.writer,a.own);
            const b=await oncePanel(panel(data,intent,'view',t));
            assert.equal(b.guarded,false); assert.deepEqual(b.result,{refused:live.code});
            assert.notEqual(a.own.namespace,b.own.namespace);
            assert.deepEqual(await row(),retained);
            assert.deepEqual(await c.reap(),[null,'SIGKILL']);
            const recovery=await oncePanel(panel(data,intent,'view',t));
            assert.ok(recovery.guarded);
            assert.deepEqual(recovery.result,{phase: stop==='committing'?'committing':'open',nodes:phases});
            assert.deepEqual(await row(),retained,'read only; no auto release');
            if(stop==='journal'){
                const first=panel(data,intent,'claim',t), claimed=await first.ready();
                assert.deepEqual((await row()).onlineDelete.recoverer,claimed.own);
                const contender=await oncePanel(panel(data,intent,'view',t));
                assert.deepEqual(contender.result,{refused:live.code});
                // A panel holding another inode can neither take over this recoverer nor original writer.
                assert.deepEqual((await oncePanel(panel(newDir(),intent,'view',t))).result,{refused:live.code});
                await first.reap();
                const reopened=await oncePanel(panel(data,intent,'view',t));
                assert.deepEqual(reopened.result,claimed.result);
            }
        });
    }

    test('unguarded panel may still write DELETE; failed lifetime acquisition never grants takeover', {timeout:30000}, async t=>{
        await clear();
        const data=newDir(), intent=fixtureId();
        fs.symlinkSync('/dev/null',path.join(data,file));
        const c=panel(data,intent,'own',t,{stop:'ready'}), a=await c.ready();
        assert.equal(a.guarded,false); assert.equal((await row()).onlineDelete.writer.lifetime,undefined);
        await c.reap(); fs.unlinkSync(path.join(data,file));
        const b=await oncePanel(panel(data,intent,'view',t));
        assert.equal(b.guarded,true); assert.deepEqual(b.result,{refused:'DELETE_PANEL_UNGUARDED'});
    });

    test('another boot with identical file metadata cannot take over the writer or the recoverer', {timeout:30000}, async t=>{
        await clear();
        const data=newDir(), intent=fixtureId(), c=panel(data,intent,'own',t,{stop:'journal'});
        assert.ok((await c.ready()).guarded);
        await c.reap();
        const original=await row();
        const foreignWriter={...original.onlineDelete,writer:{...original.onlineDelete.writer,boot:randomUUID()}};
        assert.equal((await store.updateOne(key,{$set:{onlineDelete:foreignWriter}},ack)).modifiedCount,1);
        assert.deepEqual((await oncePanel(panel(data,intent,'view',t))).result,{refused:otherBoot.code});
        assert.deepEqual((await row()).onlineDelete,foreignWriter);
        assert.equal((await store.updateOne(key,{$set:{onlineDelete:original.onlineDelete}},ack)).modifiedCount,1);
        const recovery=panel(data,intent,'claim',t), claimed=await recovery.ready();
        assert.ok(claimed.guarded); assert.deepEqual((await row()).onlineDelete.recoverer,claimed.own);
        await recovery.reap();
        const foreignRecoverer={...original.onlineDelete,recoverer:{...claimed.own,boot:randomUUID()}};
        assert.equal((await store.updateOne(key,{$set:{onlineDelete:foreignRecoverer}},ack)).modifiedCount,1);
        assert.deepEqual((await oncePanel(panel(data,intent,'view',t))).result,{refused:otherBoot.code});
        assert.deepEqual((await row()).onlineDelete,foreignRecoverer);
    });

    test('ordinary Apply keeps stale Unlock after a PID namespace restart', {timeout:30000}, async t=>{
        await clear();
        const c=panel(newDir(),fixtureId(),'apply',t), a=await c.ready();
        assert.ok(a.guarded);
        const old=await row(); assert.equal(old.allowStaleUnlock,true);
        await c.reap();
        const locks=makeLocks(store);
        assert.equal((await locks.status()).stale,true);
        assert.equal((await locks.ordinaryRecoveryBlock()).reason,'STALE_UNLOCK_REQUIRED');
        await locks.unlock(old.token);
        assert.equal(await row(),null);
        assert.equal(await locks.ordinaryRecoveryIdle(),true);
    });

    for (const point of ['before-row','open-row','lost-commit-ack']) test(`late COMMIT fence: ${point}`,{timeout:40000},async t=>{
        await clear();
        const data=newDir(), intent=fixtureId(), c=panel(data,intent,'own',t,{stop:'committing'});
        assert.ok((await c.ready()).guarded);
        const prior=await row(); assert.equal(prior.onlineDelete.db,'committing');
        const id=intent.operationId;
        await links.insertOne({_id:id},ack);
        const scope={db};
        const selector={...key,token:prior.token,$expr:{$eq:['$$ROOT',{$literal:prior}]}};
        const mark=session=>store.updateMany(selector,{$set:{onlineDelete:{...prior.onlineDelete,db:'committed'}}},{session});
        if(point==='lost-commit-ack'){
            const lost=new Error('fixture discards the real COMMIT reply');
            const losing={db:{startSession:()=>db.startSession(),getClient:()=>({db:name=>({async command(cmd,opts){
                const reply=await db.getClient().db(name).command(cmd,opts);
                assert.equal(reply.ok,1); assert.equal(reply.writeConcernError,undefined); throw lost;
            }})})}};
            await c.reap();
            await assert.rejects(transactOnce(losing,losing,async session=>{
                assert.equal((await links.deleteOne({_id:id},{session})).deletedCount,1);
                assert.equal((await mark(session)).modifiedCount,1);
            }),e=>e===lost);
            const f=await oncePanel(panel(data,intent,'fence',t));
            assert.deepEqual(f.result,{refused:unproved.code});
            assert.equal((await row()).onlineDelete.db,'committed');
            assert.equal(await links.findOne({_id:id},read),null);
        } else if(point==='open-row') {
            const abort=new Error('leave the transaction open during the opposing write, then abort');
            await assert.rejects(transactOnce(scope,scope,async session=>{
                assert.equal((await links.deleteOne({_id:id},{session})).deletedCount,1);
                assert.equal((await mark(session)).modifiedCount,1);
                await c.reap();
                const f=await oncePanel(panel(data,intent,'fence',t));
                assert.ok(f.guarded); assert.ok(f.result.refused,JSON.stringify(f));
                assert.deepEqual(await row(),prior);
                assert.deepEqual(await links.findOne({_id:id},read),{_id:id});
                throw abort;
            }),e=>e===abort);
            const f=await oncePanel(panel(data,intent,'fence',t));
            assert.equal(f.result.phase,'committing');
            assert.equal((await row()).onlineDelete.db,'commit-fenced');
            assert.deepEqual(await links.findOne({_id:id},read),{_id:id});
        } else {
            const late=new Error('old original did not write the required marker');
            await assert.rejects(transactOnce(scope,scope,async session=>{
                assert.equal((await links.deleteOne({_id:id},{session})).deletedCount,1);
                await c.reap();
                const f=await oncePanel(panel(data,intent,'fence',t));
                assert.equal(f.result.phase,'committing');
                assert.equal((await row()).onlineDelete.db,'commit-fenced');
                await assert.rejects(mark(session), e=>e.code===112 && e.hasErrorLabel('TransientTransactionError'));
                throw late;
            }),e=>e===late);
            assert.deepEqual(await links.findOne({_id:id},read),{_id:id});
        }
        assert.notEqual(await row(),null,'no automatic removal');
    });
}
