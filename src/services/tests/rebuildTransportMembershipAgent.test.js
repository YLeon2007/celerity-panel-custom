'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const {AsyncResource}=require('node:async_hooks');
const {spawnSync}=require('node:child_process');
const {EventEmitter}=require('node:events');
const {createRequire}=require('node:module');
const {compileFunction}=require('node:vm');
const {accessSync,constants,existsSync,mkdtempSync,mkdirSync,writeFileSync,readFileSync,readdirSync,statSync,symlinkSync,unlinkSync,renameSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join}=require('node:path');
// No log files or operational logger dependencies in this fixture process.
require.cache[require.resolve('../../utils/logger')]={exports:{}};
const {createTransport,profileBytes,profileSha256}=require('../rebuildTransport');
const {MAIN,BRIDGE}=require('../classicAppliedConfig');

const portal={cascadeRole:'portal'};
const before=Buffer.from('{"token":"test-only-old"}\n');
const after=Buffer.concat([Buffer.from('{ "token": "test-only-new" }\r\n'),Buffer.from([0,255])]);
const input={beforeSha256:profileSha256(before),after};
const recoveryPermit='c3-membership-recovery-start\n';
const ok=(stdout='')=>({code:0,stdout,stderr:''});
const unknown=error=>error.code==='REBUILD_MEMBERSHIP_AGENT_OUTCOME_UNKNOWN'&&error.message===error.code&&
    error.remoteOutcomeUncertain===true&&!Object.hasOwn(error,'cause');
const fake=(exec,opened)=>class {
    async connect(){opened?.();}
    async exec(...args){return exec(...args);}
    async execMembershipRecovery(command,options,verify,verifyCurrent){
        assert.equal(await verify(),true);
        assert.equal(verifyCurrent(),true);
        return this.exec(command,options);
    }
    disconnect(){}
};

function fixture(t,{failStop=false,job='',failedResult=false,failStart=false,truncate=false,losePutReply=false,drift=false,
    recoveryInput=stdin=>stdin}={}){
    const root=mkdtempSync(join(tmpdir(),'rebuild-agent-'));
    t.after(()=>rmSync(root,{recursive:true,force:true}));
    const bin=join(root,'bin'), state=join(root,'state'), log=join(root,'log'), config=join(root,'config.json');
    mkdirSync(bin);
    // The isolated runner exposes /usr, but not /etc/alternatives/awk.
    // Keep running the stock awk program with the real interpreter.
    if(!existsSync('/usr/bin/awk')&&!existsSync('/bin/awk')){
        accessSync('/usr/bin/mawk',constants.X_OK);
        symlinkSync('/usr/bin/mawk',join(bin,'awk'));
    }
    writeFileSync(state,'active');
    writeFileSync(log,'');
    writeFileSync(config,before,{mode:0o644});
    writeFileSync(join(bin,'systemctl'),`#!/bin/sh
set -eu
# Only the model may observe or alter the fixture's manager state.
test "$1" = --no-pager && test "$2" = --no-ask-password
shift 2
printf '%s\\n' "$1" >> "$FIXTURE_LOG"
case "$1" in
    stop) test "$2" = cc-agent.service; printf inactive > "$FIXTURE_STATE"; exit \${FAIL_STOP} ;;
    start) test "$2" = cc-agent.service; printf '%s' "\${START_STATE}" > "$FIXTURE_STATE" ;;
    show)
        case "$*" in *' -- cc-agent.service') ;; *) exit 93 ;; esac
        active=$(cat "$FIXTURE_STATE")
        if [ "$active" = active ]; then sub=running; pid=239; else sub=dead; pid=0; fi
        printf 'MainPID=%s\\nJob=%s\\nSubState=%s\\nResult=%s\\nLoadState=loaded\\nActiveState=%s\\n' \
            "$pid" "$JOB" "$sub" "$RESULT" "$active" ;;
    *) exit 94 ;;
esac
`,{mode:0o700});
    if(drift)writeFileSync(join(bin,'chmod'),`#!/bin/sh
set -eu
/usr/bin/chmod "$@"
printf 'intervening writer' > "$FIXTURE_CONFIG"
`,{mode:0o700});
    const commands=[];
    let connects=0;
    const transport=createTransport(portal,fake(async (command,{stdin,timeout})=>{
        assert.equal(timeout,60000);
        assert.ok(!command.includes('test-only-'));
        commands.push(command);
        const isPut=command.includes('/etc/cc-agent/config.json.rebuild-');
        assert.equal(isPut,Buffer.isBuffer(stdin));
        if(isPut)assert.deepEqual(stdin,after);
        // Fail closed on any unmodeled SSH command. Only /bin/sh and ordinary
        // local utilities run, with production paths redirected to this fixture.
        assert.match(command,/^set -eu; /);
        assert.ok(isPut||command.includes('systemctl --no-pager --no-ask-password '));
        const result=spawnSync('/bin/sh',['-c',command.replaceAll('/etc/cc-agent',root)],{
            input:isPut?(truncate?stdin.subarray(0,stdin.length-1):stdin):recoveryInput(stdin),
            env:{PATH:`${bin}:/usr/bin:/bin`,FIXTURE_STATE:state,FIXTURE_LOG:log,FIXTURE_CONFIG:config,
                FAIL_STOP:failStop?'1':'0', JOB:job, RESULT:failedResult?'timeout':'success',
                START_STATE:failStart?'inactive':'active'},encoding:'utf8',timeout:2500,
        });
        assert.ifError(result.error);
        if(isPut&&losePutReply){assert.equal(result.status,0);throw new Error('test-only-new');}
        return {code:result.status,stdout:result.stdout,stderr:result.stderr};
    },()=>connects++));
    t.after(()=>transport.close());
    return {transport,config,commands,state,root,ops:()=>readFileSync(log,'utf8').trim().split('\n'),connects:()=>connects};
}

test('ordinary portal stop → exact binary CAS → start uses the same stock SSH transport',async t=>{
    const {transport,config,ops,connects,root}=fixture(t);
    await transport.stopMembershipAgent();
    assert.deepEqual(ops(),['stop','show']);
    await transport.putMembershipAgentConfig(input);
    assert.deepEqual(readFileSync(config),after);
    assert.equal(statSync(config).mode&0o777,0o600);
    assert.ok(!readdirSync(root).some(name=>name.startsWith('config.json.')));
    await transport.startMembershipAgent();
    assert.deepEqual(ops(),['stop','show','show','show','start','show']);
    assert.equal(connects(),1);
});

test('failed stop, failed result or a queued unit job prevents all later agent effects',async t=>{
    for(const scenario of [{failStop:true},{job:'133'},{failedResult:true},{job:'0\nJob=0'}]){
        const {transport,config,commands}=fixture(t,scenario);
        await assert.rejects(transport.stopMembershipAgent(),unknown);
        await assert.rejects(transport.stopMembershipAgent(),unknown);
        await assert.rejects(transport.putMembershipAgentConfig(input),unknown);
        await assert.rejects(transport.startMembershipAgent(),unknown);
        assert.equal(commands.length,1);
        assert.deepEqual(readFileSync(config),before);
    }
});

test('CAS rejects changed current bytes, truncated stdin and a symlink; lost post-mv reply stays uncertain',async t=>{
    for(const scenario of [{drift:true},{truncate:true},{symlink:true},{losePutReply:true},{agentReactivated:true}]){
        const {transport,config,commands,root,state}=fixture(t,scenario);
        await transport.stopMembershipAgent();
        if(scenario.symlink){
            const target=join(root,'target'); writeFileSync(target,before); unlinkSync(config); symlinkSync(target,config);
        }
        if(scenario.agentReactivated)writeFileSync(state,'active');
        const inode=statSync(config).ino;
        await assert.rejects(transport.putMembershipAgentConfig(input),unknown);
        await assert.rejects(transport.putMembershipAgentConfig(input),unknown);
        await assert.rejects(transport.startMembershipAgent(),unknown);
        assert.equal(commands.length,2);
        assert.deepEqual(readFileSync(config),scenario.losePutReply?after:scenario.drift?Buffer.from('intervening writer'):before);
        assert.equal(statSync(config).ino===inode,!scenario.losePutReply);
        assert.ok(!readdirSync(root).some(name=>name.startsWith('config.json.')));
    }
});

test('start can restore the unchanged config after a confirmed stop, but an inactive readback is uncertain',async t=>{
    const good=fixture(t,{job:'0'});
    await good.transport.stopMembershipAgent();
    await good.transport.startMembershipAgent();
    assert.deepEqual(readFileSync(good.config),before);
    const bad=fixture(t,{failStart:true});
    await bad.transport.stopMembershipAgent();
    await assert.rejects(bad.transport.startMembershipAgent(),unknown);
    await assert.rejects(bad.transport.startMembershipAgent(),unknown);
    assert.deepEqual(bad.ops(),['stop','show','show','start','show']);
});

test('guarded recovery start requires the stock on-disk path to be regular, non-symlink and size-capped',async t=>{
    for(const scenario of ['regular','max','oversize','symlink','directory','missing','symlink-parent']){
        const submitted=[];
        const {transport,config,ops,root}=fixture(t,{recoveryInput:stdin=>{submitted.push(stdin);return stdin;}});
        await transport.stopMembershipAgent();
        if(scenario==='max'||scenario==='oversize')writeFileSync(config,Buffer.alloc(scenario==='max'?65536:65537));
        if(['symlink','directory','missing'].includes(scenario))unlinkSync(config);
        if(scenario==='symlink'){
            writeFileSync(join(root,'target'),before);symlinkSync(join(root,'target'),config);
        }
        if(scenario==='directory')mkdirSync(config);
        if(scenario==='symlink-parent'){
            const moved=`${root}-moved`;
            t.after(()=>rmSync(moved,{recursive:true,force:true}));
            renameSync(root,moved);symlinkSync(moved,root);
        }
        let checks=0;
        const start=()=>transport.startMembershipAgent(async()=>{checks++;return true;},()=>true);
        if(scenario==='regular'||scenario==='max'){
            await start();
            assert.deepEqual(ops(),['stop','show','show','start','show']);
        }else{
            await assert.rejects(start(),{membershipReason:'remote-refused'});
            assert.deepEqual(ops().filter(op=>op==='start'),[]);
        }
        assert.deepEqual(submitted,[undefined,recoveryPermit]);
        assert.equal(checks,1);
        await assert.rejects(start());
        assert.equal(checks,1);
    }
});

test('the generated recovery shell refuses missing or malformed input before systemctl',async t=>{
    for(const permit of [undefined,'','\n','wrong\n',` ${recoveryPermit}`,`\0${recoveryPermit}`,`${recoveryPermit}\n`,
        recoveryPermit.trimEnd()]){
        const f=fixture(t,{recoveryInput:()=>permit});
        await f.transport.stopMembershipAgent();
        await assert.rejects(f.transport.startMembershipAgent(async()=>true,()=>true),unknown,JSON.stringify(permit));
        assert.deepEqual(f.ops(),['stop','show']);
        assert.equal(readFileSync(f.state,'utf8'),'inactive');
    }
});

const deferred=()=>{
    let resolve;
    const promise=new Promise(done=>{resolve=done;});
    return {promise,resolve};
};

function recoveryChannel({direct=false}={}){
    const file=require.resolve('../nodeSSH'), localRequire=createRequire(file);
    const lookup=deferred(), invoked=deferred(), verifying=deferred(), verified=deferred();
    let lookups=0, sends=0, checks=0, destroyed=0, eof=0, clock=0, reply;
    const chunks=[];
    const pool={
        ...require('./helpers/sshPoolIdentityEpochs')(),
        hostKeyOptions:(_,options)=>options,
        getConnection(){lookups++;return lookup.promise;},exec(){assert.fail('no fallback');},
    };
    const mod={exports:{}};
    compileFunction(readFileSync(file,'utf8'),['require','module','exports'],{filename:file})(
        id=>id==='./sshPoolService'?pool:id==='node:perf_hooks'?{performance:{now:()=>clock}}:localRequire(id),mod,mod.exports);
    const node={ip:'192.0.2.1',ssh:{port:2222,username:'fixture'}};
    const client=Object.assign(new EventEmitter(),{
        config:{host:node.ip,...node.ssh},_sock:{writable:true},
        exec(command,cb){sends++;assert.equal(command,'fixed recovery');reply=cb;invoked.resolve();},
    });
    const channel=Object.assign(new EventEmitter(),{
        stderr:new EventEmitter(),
        write(chunk){chunks.push(chunk.toString());return true;},
        end(done){eof++;done();},
        destroy(){destroyed++;},
    });
    const ssh=new mod.exports(node);
    if(direct){ssh.usePool=false;ssh.directClient=client;}
    let allowed=true;
    function run(verify=()=>true,assertCurrent=()=>true){
        const result=ssh.execMembershipRecovery('fixed recovery',{timeout:1000,stdin:recoveryPermit},async()=>{
            checks++;
            if(checks===1)return allowed; // stock pre-exec check
            verifying.resolve();
            return verify(verified.promise);
        },assertCurrent);
        result.catch(()=>{});
        return result;
    }
    return {client,node,chunks,run,invoked:invoked.promise,verifying:verifying.promise,
        acquire:()=>lookup.resolve(client),open:()=>reply(null,channel),allow:value=>verified.resolve(value),
        loseOwner:()=>{allowed=false;},expire:()=>{clock=1000;},
        close:()=>{channel.stderr.emit('end');channel.emit('close',0);},
        stats:()=>({lookups,sends,checks,destroyed,eof}),noDispatch:mod.exports.execStdinWasNotAttempted};
}

test('recovery still refuses owner loss while acquiring the stock client, before invoking exec',async()=>{
    const f=recoveryChannel();
    const result=f.run();
    assert.equal(f.stats().checks,0);
    f.loseOwner();f.acquire();
    await assert.rejects(result,error=>error.code==='REBUILD_LOCK_LOST'&&!f.noDispatch(error));
    assert.deepEqual(f.stats(),{lookups:1,sends:0,checks:1,destroyed:0,eof:0});
});

test('the original stock channel gets one permit only after post-open affirmative authority',async t=>{
    for(const direct of [false,true])await t.test(direct?'direct':'pooled',{timeout:250},async()=>{
        const f=recoveryChannel({direct}), result=f.run(gate=>gate);
        f.acquire();await Promise.race([f.invoked,result]);
        assert.equal(f.stats().checks,1);
        assert.deepEqual(f.chunks,[]);
        f.open();await Promise.race([f.verifying,result]);
        assert.deepEqual(f.chunks,[]);
        f.allow(true);await new Promise(resolve=>setImmediate(resolve));
        assert.deepEqual(f.chunks,[recoveryPermit]);
        assert.equal(f.stats().eof,1);
        f.close();assert.deepEqual(await result,ok());
        assert.deepEqual(f.stats(),{lookups:direct?0:1,sends:1,checks:2,destroyed:0,eof:1});
    });
});

test('a reused connection verifies recovery in the current Apply node-lock scope',async()=>{
    const {withNodes,nodeLockVerifier}=require('../rebuildLocks');
    const id='0'.repeat(24);
    // A shared socket may be created by Preview or a different Apply. Its
    // channel-open callback does not inherit the current request's lease.
    const socketEvent=new AsyncResource('fixture-earlier-ssh-connection');
    try{
        await withNodes([id],async()=>{
            const owned=nodeLockVerifier(id);
            const f=recoveryChannel(), result=f.run(async gate=>await gate&&owned(),owned);
            assert.equal(owned(),true);
            f.acquire();await Promise.race([f.invoked,result]);
            socketEvent.runInAsyncScope(()=>{assert.equal(owned(),false);f.open();});
            await Promise.race([f.verifying,result]);
            f.allow(true);await new Promise(resolve=>setImmediate(resolve));
            assert.deepEqual(f.chunks,[recoveryPermit]);
            f.close();assert.deepEqual(await result,ok());
            assert.deepEqual(f.stats(),{lookups:1,sends:1,checks:2,destroyed:0,eof:1});
        });
    }finally{socketEvent.emitDestroy();}
});

test('loss after client.exec invocation cannot hand off a recovery permit',async t=>{
    for(const scenario of ['owner','direct-owner','binding','not-true','endpoint-before','node-endpoint-after','socket-after','reader-after','local-owner-after','deadline-after']){
        await t.test(scenario,{timeout:250},async()=>{
            const direct=scenario==='direct-owner';
            const f=recoveryChannel({direct});
            let owner=true, readerCurrent=true, localOwner=true;
            const result=f.run(async gate=>{
                if(!owner)return false;
                if(scenario==='binding')throw new Error('fixture binding lost');
                if(scenario==='not-true')return 1;
                return gate;
            },()=>readerCurrent&&localOwner);
            f.acquire();await Promise.race([f.invoked,result]);
            assert.deepEqual(f.chunks,[]);
            if(scenario==='owner'||direct)owner=false;
            if(scenario==='endpoint-before')f.client.config.host='192.0.2.9';
            f.open();
            if(scenario.endsWith('-after')){
                await Promise.race([f.verifying,result]);
                if(scenario==='node-endpoint-after')f.node.ssh.port++;
                if(scenario==='socket-after')f.client._sock={writable:true};
                if(scenario==='reader-after')readerCurrent=false;
                if(scenario==='local-owner-after')localOwner=false;
                if(scenario==='deadline-after')f.expire();
                f.allow(true);
                // A regressed handoff can acknowledge rather than time out.
                await new Promise(resolve=>setImmediate(resolve));
                if(f.chunks.length)f.close();
            }
            await assert.rejects(result,error=>!f.noDispatch(error));
            assert.deepEqual(f.chunks,[]);
            assert.deepEqual(f.stats(),{lookups:direct?0:1,sends:1,checks:scenario==='endpoint-before'?1:2,destroyed:1,eof:0});
        });
    }
});

test('timeout before the exec callback or during verification revokes late delivery',async t=>{
    t.mock.timers.enable({apis:['setTimeout']});
    for(const opened of [false,true]){
        const f=recoveryChannel(), result=f.run(gate=>gate);
        f.acquire();await Promise.race([f.invoked,result]);
        if(opened){f.open();await Promise.race([f.verifying,result]);}
        t.mock.timers.tick(1000);
        await assert.rejects(result,error=>!f.noDispatch(error));
        if(opened)f.allow(true);else f.open();
        await new Promise(resolve=>setImmediate(resolve));
        assert.deepEqual(f.chunks,[]);
        assert.deepEqual(f.stats(),{lookups:1,sends:1,checks:opened?2:1,destroyed:1,eof:0});
    }
});

test('a refused stop reply permits one recovery only from the proven inactive, idle unit',async t=>{
    const recovered=fixture(t,{failStop:true});
    await assert.rejects(recovered.transport.stopMembershipAgent(),{membershipReason:'remote-refused'});
    await recovered.transport.restoreMembershipAgent();
    assert.deepEqual(recovered.ops(),['stop','show','start','show']);
    assert.deepEqual(readFileSync(recovered.config),before);
    const pending=fixture(t,{failStop:true,job:'133'});
    await assert.rejects(pending.transport.stopMembershipAgent(),unknown);
    await assert.rejects(pending.transport.restoreMembershipAgent(),unknown);
    await assert.rejects(pending.transport.restoreMembershipAgent(),unknown);
    assert.deepEqual(pending.ops(),['stop','show']);
});

test('only an ordinary portal transport exposes the agent operations; bad input does not dispatch',async t=>{
    for(const transport of [createTransport({cascadeRole:'relay'},fake(()=>assert.fail('unexpected exec'))),
        createTransport(portal,fake(()=>assert.fail('unexpected exec')),{mainApply:true})]){
        for(const name of ['stopMembershipAgent','startMembershipAgent','putMembershipAgentConfig'])assert.equal(transport[name],undefined);
        await transport.close();
    }
    const {transport,commands}=fixture(t);
    await assert.rejects(transport.startMembershipAgent(),{code:'REBUILD_MEMBERSHIP_AGENT_SEQUENCE'});
    await transport.stopMembershipAgent();
    for(const invalid of [null,{...input,beforeSha256:`${input.beforeSha256}\n`},{...input,beforeSha256:"';exit 0;#"},
        {...input,after:after.toString()},{...input,after:Buffer.alloc(0)},{...input,after:Buffer.alloc(65537)}]){
        await assert.rejects(transport.putMembershipAgentConfig(invalid),{code:'REBUILD_MEMBERSHIP_AGENT_CONFIG_INVALID'});
    }
    assert.equal(commands.length,1);
    await transport.startMembershipAgent();
});

const pair=['main','bridge'].map(profile=>({profile,config:{inbounds:[],outbounds:[]}}));
function pairFixture({brokenStage=false,loseBridgeReply=false,bridgeMissing=false}={}){
    const trace=[];
    const transport=createTransport(portal,fake(async (command,options)=>{
        if(command.includes('LoadState'))return ok(bridgeMissing&&command.includes('xray-bridge')?'not-found':'loaded');
        if(command.includes('ExecStart'))return ok(`path=/usr/local/bin/xray ; -config ${command.includes('xray-bridge')?BRIDGE:MAIN} ;`);
        if(command.includes(' run -test -config ')){
            const profile=command.includes(`${BRIDGE}.rebuild-`)?'bridge':'main';
            trace.push(`stage:${profile}`);
            assert.equal(options.stdin,profileBytes(pair.find(row=>row.profile===profile).config));
            return brokenStage&&profile==='bridge'?{code:1}:ok();
        }
        if(command==='systemctl stop xray-bridge.service'){
            trace.push('stop:bridge');
            if(loseBridgeReply)throw new Error('lost bridge stop reply');
        }else if(command.includes('mv -fT'))trace.push(command.endsWith(` ${MAIN}`)?'mv:main':'mv:bridge');
        else if(command.startsWith('systemctl enable xray.service'))trace.push('restart:main');
        else if(command==='systemctl disable xray-bridge.service')trace.push('disable:bridge');
        else if(!command.startsWith('rm -f -- '))assert.fail('unexpected command');
        return ok();
    }));
    return {transport,trace};
}

test('putPair(pair, callback) signals once at the first live dispatch; default trace is unchanged',async t=>{
    for(const bridgeMissing of [false,true]){
        const baseline=pairFixture({bridgeMissing}), optedIn=pairFixture({bridgeMissing});
        for(const {transport} of [baseline,optedIn]){
            t.after(()=>transport.close());
            await transport.stagePair(pair);
        }
        await baseline.transport.putPair(pair);
        await optedIn.transport.putPair(pair,()=>optedIn.trace.push('signal'));
        assert.deepEqual(optedIn.trace,[...baseline.trace.slice(0,2),'signal',...baseline.trace.slice(2)]);
        assert.deepEqual(baseline.trace,bridgeMissing?['stage:main','stage:bridge','mv:bridge','mv:main','restart:main']:
            ['stage:main','stage:bridge','stop:bridge','mv:bridge','mv:main','restart:main','disable:bridge']);
    }
});

test('failed staging never signals, while a lost first live reply does',async t=>{
    const refused=pairFixture({brokenStage:true});
    t.after(()=>refused.transport.close());
    await assert.rejects(refused.transport.stagePair(pair),{code:'REBUILD_NODE_COMMAND_FAILED'});
    await assert.rejects(refused.transport.putPair(pair,()=>refused.trace.push('signal')),{code:'REBUILD_PAIR_NOT_STAGED'});
    assert.deepEqual(refused.trace,['stage:main','stage:bridge']);
    const lost=pairFixture({loseBridgeReply:true});
    t.after(()=>lost.transport.close());
    await lost.transport.stagePair(pair);
    await assert.rejects(lost.transport.putPair(pair,()=>lost.trace.push('signal')),/lost bridge stop reply/);
    assert.deepEqual(lost.trace,['stage:main','stage:bridge','signal','stop:bridge']);
});

const writerFence = ['10000000-0000-0000-0000-000000000000', '20000000-0000-0000-0000-000000000000', '1', '2', '3', '4', '5'];

test('writer-fenced agent dispatch retains its uncertain phase with advisory detail',async t=>{
    const terminal={code:70,stdout:'STEP:writer-fence-exec-carrier\n',stderr:''};
    for(const [bind,reply,detail] of [[true,terminal,'STEP:writer-fence-exec-carrier'],[false,terminal],
        [true,{...terminal,code:75}],[true,{...terminal,stderr:'private'}],[true,{...terminal,stdout:'STEP:writer-fence-hold-ready\n'}]]){
        let calls=0;
        const transport=createTransport(portal,fake(command=>{
            calls++;
            assert.equal(command.startsWith('exec /usr/bin/env -i '),bind);
            return reply;
        }));
        t.after(()=>transport.close());
        if(bind)transport.bindMembershipWriterFence(writerFence,async()=>true);
        await assert.rejects(transport.stopMembershipAgent(),error=>unknown(error)&&error.membershipReason==='remote-refused'&&
            error.detail===detail&&Object.hasOwn(error,'detail')===(detail!==undefined));
        await assert.rejects(transport.stopMembershipAgent(),unknown);
        assert.equal(calls,1);
    }
});

test('writer-fenced profile staging retains the original command failure code',async t=>{
    const transport=createTransport(portal,fake(command=>{
        if(command.includes('LoadState'))return ok('loaded');
        if(command.includes('ExecStart'))return ok(`path=/usr/local/bin/xray ; -config ${MAIN} ;`);
        assert.match(command,/^exec \/usr\/bin\/env -i /);
        return command.includes(' run -test -config ')?{code:70,stdout:'STEP:writer-fence-exec-carrier\n',stderr:''}:ok();
    }));
    t.after(()=>transport.close());
    transport.bindMembershipWriterFence(writerFence,async()=>true);
    await assert.rejects(transport.stagePair(pair),{code:'REBUILD_NODE_COMMAND_FAILED',detail:'STEP:writer-fence-exec-carrier'});
});
