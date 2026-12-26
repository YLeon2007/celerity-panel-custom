'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { mkdtempSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const { randomUUID } = require('node:crypto');
const { classify, createMembershipResolution } = require('../rebuildMembershipResolution');
const { makeLocks, membershipOwner, withNodes } = require('../rebuildLocks');
const { command, validFence } = require('../rebuildMembershipWriterFence');

const sha = character => character.repeat(64);
const peer = ['2'.repeat(24), [['a'.repeat(64), ['1','2','3']], ['b'.repeat(64), ['1','2','4']]]];
const before = { main: sha('1'), bridge: sha('2'), agent: sha('3'), flows: sha('7') };
const target = { main: sha('4'), bridge: sha('5'), agent: sha('6'), flows: sha('8') };
const evidence = { before, target, peers: [peer], originalXray: sha('9') };

test('classifies exact before and target, and retains every mismatch', () => {
    assert.equal(classify(evidence, { image: before, peers: [peer], xray: sha('9') }), 'not-dispatched');
    assert.equal(classify(evidence, { image: target, peers: [peer], xray: sha('a'), xrayLoadedMain:true }), 'succeeded');
    assert.equal(classify(evidence, { image: target, peers: [peer], xray: sha('9'), xrayLoadedMain:true }), 'unknown');
    assert.equal(classify(evidence, { image: target, peers: [peer], xray: sha('a'), xrayLoadedMain:false }), 'unknown');
    for (const key of Object.keys(target)) {
        assert.equal(classify(evidence, { image: { ...target, [key]: sha('f') }, peers: [peer], xray: sha('a') }), 'unknown');
    }
    assert.equal(classify(evidence, { image: target, peers: [], xray: sha('a') }), 'unknown');
    assert.equal(classify({ ...evidence, target: before }, { image: before, peers: [peer], xray: sha('a') }), 'unknown');
});

test('Resolve reads the receipt once before consulting legacy evidence', async () => {
    const id = randomUUID(), binding = sha('a');
    const membership = 'c3_rebuild_membership_operations';
    for (const [name, receipt, reason, status, expectedReads] of [
        ['receipt read fails', new Error('receipt unavailable'), 'unconfirmed', 'unknown', ['owned', 'receipt']],
        ['receipt absent', null, 'evidence-missing', 'unknown', ['owned', 'receipt', 'legacy']],
        ['foreign legacy terminal', { _id: id, binding: sha('b'), legacy: true, status: 'succeeded' },
            undefined, 'succeeded', ['owned', 'receipt']],
    ]) {
        const reads = [], effects = [];
        const effect = label => () => { effects.push(label); assert.fail(label); };
        const db = { collection(collection) {
            return {
                async findOne(filter, options) {
                    assert.equal(options.readPreference, 'primary');
                    assert.equal(options.readConcern.level, 'majority');
                    if (collection === 'rebuild_operations') {
                        assert.deepEqual(filter, { _id: id });
                        reads.push('legacy');
                        return null;
                    }
                    assert.equal(collection, membership);
                    if (Object.hasOwn(filter, 'binding')) {
                        assert.deepEqual(filter, { _id: id, binding });
                        reads.push('owned');
                        return null;
                    }
                    assert.deepEqual(filter, { _id: id });
                    reads.push('receipt');
                    if (receipt instanceof Error) throw receipt;
                    return receipt;
                },
                insertOne: effect('insert'), updateOne: effect('update'), deleteOne: effect('delete'),
            };
        } };
        const model = { db: { db, startSession: effect('transaction') } };
        const resolver = createMembershipResolution({ Link: model, Node: model,
            locks: { withMembershipRecovery: effect('lock') }, invalidate: effect('invalidate'),
            observe: effect('observe'), observeLegacy: effect('observe legacy'), settle: effect('settle') });
        assert.deepEqual(await resolver.resolve(id, binding), {
            operationId: id, status, applyOutcome: status === 'succeeded' ? 'applied' : status,
            ...(reason && { reason }),
        }, name);
        assert.deepEqual(reads, expectedReads, name);
        assert.deepEqual(effects, [], name);
    }
});

test('Linux flock proves the holder and an already accepted writer both retired',
    {skip:process.getuid?.() !== 0,timeout:8000},async t=>{
    const directory=mkdtempSync(join(tmpdir(),'membership-fence-'));
    t.after(()=>rmSync(directory,{recursive:true,force:true}));
    const nonce=randomUUID(), start=(mode,args)=>spawn('/bin/sh',['-c',command(mode,nonce,args,directory)]);
    const holder=start('hold');
    const holderExit=once(holder,'close');
    t.after(()=>holder.kill());
    const opening=createInterface({input:holder.stdout});
    holder.stdin.write('["ready"]\n');
    const [wire]=await once(opening,'line');
    const fence=JSON.parse(wire);
    assert.equal(validFence([nonce,...fence]),true);
    const run=(mode,args=fence)=>spawnSync('/bin/sh',['-c',command(mode,nonce,args,directory)],{encoding:'utf8',timeout:2000});
    assert.equal(run('drained').status,75);
    const writer=start('exec',[...fence,'printf "entered\\n"; read line; test "$line" = exit']);
    const writerExit=once(writer,'close');
    t.after(()=>writer.kill());
    const writerOutput=createInterface({input:writer.stdout});
    assert.deepEqual(await once(writerOutput,'line'),['entered']);
    holder.stdin.end();
    assert.deepEqual(await holderExit,[0,null]);
    assert.equal(run('drained').status,75);
    writer.stdin.end('exit\n');
    assert.deepEqual(await writerExit,[0,null]);
    const drained=run('drained');
    assert.deepEqual([drained.status,drained.stdout,drained.stderr],[0,'drained\n','']);
    const late=run('exec',[...fence,'printf "late"']);
    assert.deepEqual([late.status,late.stdout,late.stderr],[70,'STEP:writer-fence-exec-carrier\n','']);
});

test('the stock listener probe refuses an established or closing agent connection during recovery',()=>{
    const source=readFileSync(require.resolve('../rebuildMainAuthority'),'utf8');
    const helper='def owns_port('+source.split('def owns_port(')[1].split('\ndef main():')[0];
    const check=String.raw`
import os, socket

${helper}

with socket.socket() as listener:
    listener.bind(('0.0.0.0',0))
    listener.listen(1)
    port = listener.getsockname()[1]
    owns_port(os.getpid(),port,True)
    client = socket.create_connection(('127.0.0.1',port),timeout=1)
    with listener.accept()[0] as conn:
        owns_port(os.getpid(),port)
        for closing in (False, True):
            if closing:
                client.close()
                assert conn.recv(1) == b''
            try:
                owns_port(os.getpid(),port,True)
            except AssertionError:
                continue
            raise RuntimeError('connection should prevent retirement')
    owns_port(os.getpid(),port,True)
`;
    const result=spawnSync('/usr/bin/python3',['-I','-B','-c',check],{encoding:'utf8',timeout:5000});
    assert.equal(result.status,0,result.stderr);
});

test('real replica set settles restart outcomes with publication and lock in one transaction',
    {skip:!process.env.C3_MONGOD,timeout:45_000},async t=>{
    const mongo=require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture();
    t.after(()=>mongo.stop());
    await mongo.start();
    const { CascadeLink: Link, HyNode: Node }=mongo.models;
    const db=Link.db, lock=db.collection('c3_rebuild_locks');
    const journal=db.db.collection('c3_rebuild_membership_operations');
    const published=db.db.collection('membership_fixture_publication');
    const read={readConcern:{level:'majority'},readPreference:'primary'};
    const originalLocks=makeLocks(lock);
    const original=createMembershipResolution({Link,Node,locks:originalLocks});
    const before={main:sha('a'),bridge:sha('b'),agent:sha('c'),flows:sha('d')};
    const target={...before,main:sha('e'),agent:sha('f')};
    const evidence={version:1,nodeId:'1'.repeat(24),peers:[peer],before,target,originalXray:sha('1'),
        writerFence:[randomUUID(),randomUUID(),'1','2','3','4','5'],hosts:sha('2'),business:sha('3'),preview:sha('4'),
        publication:{kind:'drop',tag:'fixture-extra',sha256:sha('5')}};
    const binding='fixture-binding';
    for(const [image,status] of [[target,'succeeded'],[before,'not-dispatched'],[{...target,agent:before.agent},'unknown']]){
        const id=randomUUID();
        let observerCalls=0, allowPublication=false;
        const fresh=()=>createMembershipResolution({Link,Node,locks:makeLocks(lock),invalidate:async()=>{},
            observe:async()=>{observerCalls++;return {image,peers:[peer],xray:sha('6'),xrayLoadedMain:true};},
            async settle({applied,session}){
                assert.equal(applied,status==='succeeded');
                if(applied){
                    assert.equal((await published.insertOne({_id:id},{session})).acknowledged,true);
                    assert.ok(allowPublication,'inject failure after staging the publication');
                }
            },
        });
        await assert.rejects(originalLocks.run((_,retain)=>withNodes([evidence.nodeId,peer[0]],async()=>{
            await original.open(membershipOwner(retain),{id,binding},evidence);
            assert.equal(await original.get(id,binding),null);
            assert.equal((await fresh().resolve(id,binding)).reason,'busy');
            retain();
            throw Error('modeled original Apply loss');
        }),{allowStaleUnlock:false,ordinaryMembership:true}),/modeled original Apply loss/);
        assert.equal(observerCalls,0);
        const retained=await lock.findOne({_id:'apply'},read);
        assert.equal(retained.membershipOperation,id);
        assert.equal((await journal.findOne({_id:id},read)).status,'unknown');
        if(status==='succeeded'){
            assert.equal((await fresh().resolve(id,binding)).reason,'unconfirmed');
            assert.equal(await published.findOne({_id:id},read),null);
            assert.deepEqual(await lock.findOne({_id:'apply'},read),retained);
            allowPublication=true;
        }
        const commandsFrom=mongo.commands.length;
        assert.equal((await fresh().resolve(id,binding)).status,status);
        assert.equal((await fresh().get(id,binding)).status,status);
        assert.equal((await journal.findOne({_id:id},read)).status,status);
        if(status==='unknown'){
            assert.deepEqual(await lock.findOne({_id:'apply'},read),retained);
            assert.equal(await published.findOne({_id:id},read),null);
            await lock.deleteOne({_id:'apply',token:retained.token},{writeConcern:{w:'majority'}}); // disposable fixture between cases
            continue;
        }
        assert.equal(await lock.findOne({_id:'apply'},read),null);
        assert.equal(Boolean(await published.findOne({_id:id},read)),status==='succeeded');
        const calls=mongo.commands.slice(commandsFrom);
        const commits=calls.filter(call=>call.name==='commitTransaction');
        assert.equal(commits.length,1);
        const [commit]=commits;
        assert.equal(commit.writeConcern.w,'majority');
        const writes=calls.filter(call=>['insert','update','delete'].includes(call.name));
        assert.deepEqual(writes.map(call=>[call.name,call.collection]),[
            ...(status==='succeeded'?[['insert',published.collectionName]]:[]),
            ['update',journal.collectionName],['delete','c3_rebuild_locks'],
        ]);
        assert.ok(writes.every(call=>call.lsid===commit.lsid&&call.txnNumber===commit.txnNumber&&call.autocommit===false));
    }

    // Use Mongo's real majority oplog and transaction for a 1.6.52-style
    // retained owner. Only the read-only host comparison is modeled here.
    for (const state of ['target','mismatch','preimage']) {
        const id=randomUUID(), token=randomUUID();
        const start=Date.now()-1, at=n=>new Date(start+n);
        const head={_id:'apply',token,heartbeat:at(1),allowStaleUnlock:false};
        await lock.insertOne(head,{writeConcern:{w:'majority'}});
        const phase=step=>({step,nodeName:null,index:1,count:1});
        const events=[
            ['snapshot','started',0],['snapshot','succeeded',100],['servers','started',100],['servers','succeeded',200],
            ['prepare','started',200],['prepare','succeeded',300],['publish','started',300],['publish','unknown',8000],
        ].map(([step,result,time])=>({...phase(step),result,at:at(time),...(result==='unknown'&&{error:'unconfirmed'})}));
        const old={_id:id,binding:sha('a'),kind:'apply',status:'unknown',error:'unconfirmed',current:phase('publish'),
            events,revision:7,completed:0,total:0,finishedAt:at(8000),updatedAt:at(8000),expiresAt:at(1_000_000),
            ...(state==='preimage'&&{preimage:{main:before.main,bridge:before.bridge,agent:before.agent,nodeId:evidence.nodeId}})};
        const oldJournal=db.db.collection('rebuild_operations');
        await oldJournal.insertOne(old,{writeConcern:{w:'majority'}});
        await lock.updateOne({_id:'apply',token},{$set:{heartbeat:at(400)}},{writeConcern:{w:'majority'}});
        let observations=0, effects=0;
        const recovery=()=>createMembershipResolution({Link,Node,locks:makeLocks(lock,()=>start+200_000),
            invalidate:async()=>{effects++;},async observeLegacy(row,verify){
                observations++;
                assert.deepEqual(row,old);
                assert.equal(await verify(),true);
                if(state==='mismatch') return {reason:'mismatch', profiles:['main','agent','private fixture sentinel']};
                return {status:state==='target'?'succeeded':'not-dispatched',async settle(session){
                    if(state==='target') await published.insertOne({_id:id},{session});
                }};
            },
        });
        const result=await recovery().resolve(id,sha('b'));
        const expected=state==='target'?'succeeded':state==='preimage'?'not-dispatched':'unknown';
        assert.equal(result.status,expected,JSON.stringify(result));
        assert.equal(observations,1);
        if (state==='mismatch') {
            assert.deepEqual(result.profiles,['main','agent']);
            assert.equal(await journal.findOne({_id:id},read),null);
            assert.deepEqual(await lock.findOne({_id:'apply'},read),{...head,heartbeat:at(400)});
            await lock.deleteOne({_id:'apply',token},{writeConcern:{w:'majority'}}); // disposable fixture between cases
        } else {
            assert.deepEqual(await recovery().resolve(id,sha('b')),result);
            assert.deepEqual(await recovery().resolve(id,sha('c')),result);
            assert.equal(observations,1);
            assert.equal(effects,state==='target'?1:0);
            assert.equal((await journal.findOne({_id:id},read)).status,expected);
            assert.equal(await lock.findOne({_id:'apply'},read),null);
        }
        assert.equal(Boolean(await published.findOne({_id:id},read)),state==='target');
        assert.deepEqual(await oldJournal.findOne({_id:id},read),old);
    }
});
