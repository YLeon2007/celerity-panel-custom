'use strict';
const test=require('node:test'), assert=require('node:assert/strict');
const {spawnSync}=require('node:child_process');
const {mkdtempSync,writeFileSync,openSync,closeSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join}=require('node:path');
const {createTransport}=require('../rebuildTransport');
const {MAIN,BRIDGE}=require('../classicAppliedConfig');
const {rebuildApplyMachineGuard}=require('./helpers/rebuildApplyMachineGuard');
function fake(run){return class {async connect(){} disconnect(){} async exec(cmd,opts){return run(cmd,opts);}};}
test('version floor uses the exact unit binary and returns only its numeric triplet',async()=>{
    for(const [stdout,code,expected] of [['Xray 25.9.10 (fixture)',0,'REBUILD_XRAY_VERSION_TOO_OLD'],['Xray 25.8.30',0,'REBUILD_XRAY_VERSION_TOO_OLD'],['not a version',0,'REBUILD_XRAY_VERSION_UNKNOWN'],['Xray 26.11.9-custom',0,'REBUILD_XRAY_VERSION_UNKNOWN'],['Xray 26.11.9',1,'REBUILD_XRAY_VERSION_UNKNOWN'],['Xray 25.9.11 (fixture)',0,'25.9.11'],['Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)\nA unified platform for anti-censorship.\n',0,'26.11.9']]){
        const seen=[];const t=createTransport({},fake(async cmd=>{seen.push(cmd);return {code,stdout};}));
        try {if(expected.startsWith('REBUILD_')) await assert.rejects(t.requireSupportedCore(),{code:expected});
            else assert.equal(await t.requireSupportedCore(),expected);}
        finally{await t.close();}
        assert.deepEqual(seen,['/usr/local/bin/xray version']);
    }
});
test('core attestations use one fresh read-only probe each and never return the raw build banner',async()=>{
    let build='676eaf6';const seen=[];
    const t=createTransport({},fake(async(cmd,opts)=>{seen.push(cmd);assert.equal(opts.stdin,undefined);
        return {code:0,stdout:`Xray 26.11.9 (Xray, Penetrates Everything.) ${build} (go1.27.3 linux/amd64)\n`};}));
    try {
        const first=await t.requireSupportedCoreIdentity();
        assert.deepEqual(Object.keys(first).sort(),['buildDigest','version']);
        assert.match(first.buildDigest,/^[a-f0-9]{64}$/);
        assert.equal(first.version,'26.11.9');
        build='ffffffa';
        const second=await t.requireSupportedCoreIdentity();
        assert.equal(second.version,first.version);
        assert.notEqual(second.buildDigest,first.buildDigest);
        assert.deepEqual(await t.requireSupportedCoreIdentity(),second);
    } finally {await t.close();}
    assert.deepEqual(seen,Array(3).fill('/usr/local/bin/xray version'));
});
test('listenerless native bridge is enabled; parser failure cannot stop or restart any unit',async()=>{
    for(const broken of [true,false]){
        const ops=[];let parsed=0;
        const t=createTransport({},fake(async(cmd,opts)=>{ops.push(cmd);let stdout='',code=0;
            if(cmd.includes('LoadState'))stdout=cmd.includes('xray-bridge')?'not-found':'loaded';
            if(cmd.includes('ExecStart'))stdout='path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json ;';
            if(cmd.includes(' run -test -config ')){parsed++;assert.ok(opts.stdin);if(broken && parsed===2)code=1;}
            return {stdout,code};}));
        const pair=['main','bridge'].map(profile=>({profile,config:{inbounds:[],outbounds:profile==='bridge'?[{protocol:'vless',settings:{reverse:{tag:'fixture'}}}]:[]}}));
        try {if(broken){await assert.rejects(t.stagePair(pair),{code:'REBUILD_NODE_COMMAND_FAILED'});await assert.rejects(t.putPair(),{code:'REBUILD_PAIR_NOT_STAGED'});}else{await t.stagePair(pair);await t.putPair();}}
        finally{await t.close();}
        assert.equal(parsed,2);assert.equal(ops.some(cmd=>cmd.includes('restart xray-bridge.service')), !broken);
        if(broken) assert.ok(!ops.some(cmd=>/systemctl (?:stop|restart|enable|disable)|mv -fT/.test(cmd)));
    }
});

test('only recovery-bound DELETE staging accepts the exact BRIDGE-not-found exit 1',async()=>{
    const pair=[{profile:'bridge',config:{inbounds:[],outbounds:[]}}];
    const absent={code:1,stdout:'not-found\n',stderr:''};
    const machineId='a'.repeat(32);
    for(const [entry,reply,expected] of [
        ['stageOnlineDeletePair',absent,true],
        ['stagePair',absent,false],
        ['stageOnlineDeletePair',{...absent,code:2},false],
        ['stageOnlineDeletePair',{...absent,stdout:'loaded\n'},false],
        ['stageOnlineDeletePair',{...absent,stdout:'not-found\n\n'},false],
        ['stageOnlineDeletePair',{...absent,stderr:'manager unavailable\n'},false],
    ]){
        const commands=[];
        const execute=async (command,opts)=>{
            if(command==='/usr/bin/head -c 34 /etc/machine-id')return {code:0,stdout:`${machineId}\n`,stderr:''};
            ({command}=rebuildApplyMachineGuard(command));
            commands.push(command);
            if(command==='systemctl show -p LoadState --value xray-bridge.service')return reply;
            if(command.includes(' run -test -config '))assert.ok(opts.stdin);
            else assert.match(command,/^rm -f -- /);
            return {code:0,stdout:'',stderr:''};
        };
        class SSH {
            async connectDirectOnce(){return execute;}
            exec=execute;
            disconnect(){}
        }
        const transport=createTransport({},SSH,{machineId,verify:async()=>true});
        try{
            await transport.attest();
            if(expected)await transport[entry](pair);
            else await assert.rejects(transport[entry](pair),{code:'REBUILD_NODE_COMMAND_FAILED'});
        }finally{await transport.close();}
        assert.equal(commands.length,expected?3:1);
        assert.equal(commands.some(command=>command.includes(' run -test -config ')),expected);
    }
});

test('DIRECT DELETE stage joins the original SSH exit and stderr EOF before treating BRIDGE as absent',{timeout:10000},async t=>{
    const {EventEmitter}=require('node:events');
    const NodeSSH=require('../nodeSSH');
    t.after(()=>require('../sshPoolService').closeAll());
    const {execFailureReason}=require('../sshExecFailure');
    const node={_id:'1'.repeat(24),ip:'fixture.invalid',ssh:{port:22,username:'fixture'}};
    const machineId='a'.repeat(32), query='systemctl show -p LoadState --value xray-bridge.service';
    for(const [name,late] of [['clean EOF',null],['late stderr','manager unavailable\n'],['output limit','x'.repeat(257)]]){
        await t.test(name,async()=>{
            const client=new EventEmitter();
            client.end=()=>{};
            let open,stageWrites=0;
            const opened=new Promise(resolve=>{open=resolve;});
            let cleanupCalls=0;
            client.exec=(command,respond)=>{
                const stream=new EventEmitter();
                stream.stderr=new EventEmitter();
                stream.destroy=()=>{};
                stream.write=(_chunk,cb)=>{stageWrites++;cb?.();return true;};
                stream.end=cb=>{cb?.();queueMicrotask(()=>{stream.stderr.emit('end');stream.emit('close',0);});};
                respond(null,stream);
                if(command===query){open(stream);return;}
                if(command.includes(' run -test -config '))return;
                const cleanup=command.includes('rm -f -- ');
                if(cleanup)cleanupCalls++;
                else assert.equal(command,'/usr/bin/head -c 34 /etc/machine-id');
                queueMicrotask(()=>{
                    if(!cleanup)stream.emit('data',Buffer.from(machineId+'\n'));
                    stream.stderr.emit('end');stream.emit('close',0);
                });
            };
            class SSH extends NodeSSH {
                async _openDirectClient(){return client;}
            }
            const transport=createTransport(node,SSH,{machineId,mainApply:false,verify:async()=>true,
                sshOptions:{expectedEndpoint:{ip:node.ip,...node.ssh},expectedHostKeySha256:'a'.repeat(64)}});
            try{
                await transport.attest();
                let settled=false;
                const reply=transport.stageOnlineDeletePair([{profile:'bridge',config:{inbounds:[],outbounds:[]}}])
                    .then(()=>null,error=>error).finally(()=>{settled=true;});
                const stream=await opened;
                stream.emit('data',Buffer.from('not-found\n'));
                stream.emit('close',1);
                await new Promise(resolve=>setImmediate(resolve));
                const premature={settled,stageWrites};
                if(late)stream.stderr.emit('data',Buffer.from(late));
                stream.stderr.emit('end');
                const error=await reply;
                assert.deepEqual(premature,{settled:false,stageWrites:0});
                if(late===null)assert.equal(error,null);
                else if(name==='output limit')assert.equal(execFailureReason(error),'output-limit');
                else assert.equal(error?.code,'REBUILD_NODE_COMMAND_FAILED');
                assert.equal(stageWrites,late===null?1:0);
            }finally{await transport.close();}
            assert.equal(cleanupCalls,late===null?1:0);
        });
    }
});

test('machine-id read failures and an observed mismatch stay distinct without any retry', async t => {
    const {markExecFailure, markExecConnectionFailure}=require('../sshExecFailure');
    const {publicOperationErrorCode,operationErrorMessage}=require('../rebuildOperationErrors');
    const nodeId='1'.repeat(24), machineId='a'.repeat(32), other='b'.repeat(32);
    const unavailable='REBUILD_APPLY_MACHINE_ID_UNAVAILABLE', mismatch='REBUILD_L2TP_MACHINE_ID_MISMATCH';
    const warnings=[];
    t.mock.method(require('../../utils/logger'),'warn',message=>warnings.push(JSON.parse(message)));
    const reply=(stdout,code=0,stderr='')=>({stdout,code,stderr});
    for(const [reason, read, code] of [
        ['timeout',()=>{throw markExecFailure(new Error('private diagnostic'),'timeout');},unavailable],
        ['connection',()=>{throw markExecConnectionFailure(new Error('private diagnostic'));},unavailable],
        ['exec',()=>{throw new Error('private diagnostic');},unavailable],
        ['exit',()=>reply(other,1,'private diagnostic'),unavailable],
        ['stderr',()=>reply(machineId,0,'private diagnostic'),unavailable],
        ['invalid',()=>reply(''),unavailable],
        ['invalid',()=>reply(machineId+'\n\n'),unavailable],
        ['mismatch',()=>reply(other+'\n'),mismatch],
    ]) {
        let attempts=0, reads=0;
        const exec=async()=>{reads++;return read();};
        class SSH {
            async connectApplyOnce(){attempts++;return exec;}
            async connectDirectOnce(){attempts++;}
            exec=exec;
            disconnect(){}
        }
        const transport=createTransport({_id:nodeId, name:'private diagnostic'},SSH,
            {machineId,mainApply:reason!=='exec',verify:async()=>{}});
        try {
            await assert.rejects(transport.attest({retryInitialConnect:true}),{code});
            await assert.rejects(transport.attest(),{code:'REBUILD_L2TP_TRANSPORT_NOT_ATTESTED'});
            assert.equal(reads,1);assert.equal(attempts,1);
            assert.deepEqual(warnings.splice(0),[{event:'rebuild.machine_id.failure',nodeId,phase:'attest',reason,code}]);
        } finally {await transport.close();}
    }
    for (const lang of ['ru','en','zh-CN']) {
        for(const code of [unavailable,mismatch]) {
            assert.equal(publicOperationErrorCode(code),code);
            assert.match(operationErrorMessage(code,lang),/machine-id/);
        }
        assert.notEqual(operationErrorMessage(unavailable,lang),operationErrorMessage(mismatch,lang));
    }
});

test('a guarded write reports an unreadable machine-id separately from a mismatch', async t => {
    const warnings=[];
    t.mock.method(require('../../utils/logger'),'warn',message=>warnings.push(JSON.parse(message)));
    const nodeId='2'.repeat(24),machineId='a'.repeat(32);
    for(const [reply,code,reason] of [['UNAVAILABLE','REBUILD_APPLY_MACHINE_ID_UNAVAILABLE','unavailable'],
        ['MISMATCH','REBUILD_L2TP_MACHINE_ID_MISMATCH','mismatch']]) {
        class SSH {
            async connectDirectOnce(){}
            async exec(frame){
                if(frame.includes('head -c 34'))return {code:0,stdout:machineId,stderr:''};
                if(frame.includes('LoadState'))return {code:0,stdout:'not-found'};
                const {preamble,command}=rebuildApplyMachineGuard(frame);
                assert.ok(preamble);
                if(command.startsWith('rm -f -- '))return {code:0,stdout:'',stderr:''};
                return {code:70,stdout:'',stderr:`REBUILD_APPLY_MACHINE_ID_${reply}\n`};
            }
            disconnect(){}
        }
        const transport=createTransport({_id:nodeId},SSH,{machineId,verify:async()=>{}});
        try {
            await transport.attest();
            await assert.rejects(transport.stagePair([{profile:'bridge',config:{inbounds:[],outbounds:[]}}]),{code});
            assert.deepEqual(warnings.splice(0),[{event:'rebuild.machine_id.failure',nodeId,phase:'guard',reason,code}]);
        } finally {await transport.close();}
    }
});

test('bound shell commands check exact machine ID bytes before their effect and preserve stdin',async t=>{
    const machineId='0123456789abcdef'.repeat(2), payload='fixture payload\n';
    const dir=mkdtempSync(join(tmpdir(),'apply-machine-'));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const file=join(dir,'machine-id');
    const inputFile=join(dir,'stdin');
    writeFileSync(inputFile,payload);
    const runShell=(guard, path=file)=>{
        // Run the emitted prologue, not systemctl or the real file writes.
        assert.ok(guard?.includes(' -- /etc/machine-id '));
        const shell=guard.replace(' -- /etc/machine-id ', ' -- "$FIXTURE_MACHINE_ID" ');
        const fd=openSync(inputFile,'r');
        try {
            // A refusal may exit without consuming stdin. A file avoids a
            // pipe write race masking the host's checked refusal status.
            const result=spawnSync('/bin/sh',['-c',`${shell}printf 'effect\\n'; /bin/cat`],{
                env:{FIXTURE_MACHINE_ID:path},stdio:[fd,'pipe','pipe'],encoding:'utf8',timeout:2000,
            });
            assert.ifError(result.error);
            return {code:result.status,stdout:result.stdout,stderr:result.stderr};
        } finally {closeSync(fd);}
    };
    const seen=new Set();
    let sample;
    for(const [loaded,active] of [[true,true],[false,true],[true,false]]){
        let connects=0;
        const SSH=class {
            async connectDirectOnce(){connects++;}
            async exec(frame,options){
                if(frame==='/usr/bin/head -c 34 /etc/machine-id')return {code:0,stdout:`${machineId}\n`,stderr:''};
                for(const [unit,path] of [['xray',MAIN],['xray-bridge',BRIDGE]]){
                    if(frame===`systemctl show -p LoadState --value ${unit}.service`)return {code:0,stdout:unit==='xray'||loaded?'loaded':'not-found'};
                    if(frame===`systemctl show -p ExecStart --value ${unit}.service`)return {code:0,stdout:`path=/usr/local/bin/xray ; -config ${path} ;`};
                }
                const {preamble,command}=rebuildApplyMachineGuard(frame);
                assert.ok(preamble,'every bound shell mutation has its guard in the same exec');
                sample??=preamble;
                assert.equal(preamble,sample);
                const effect=command.includes('run -test -config')?'stage':command.includes('mv -fT')?'replace':
                    command.includes('daemon-reload')?'create-unit':command.startsWith('rm -f -- ')?'cleanup':command;
                seen.add(effect);
                assert.equal(typeof options.stdin,effect==='stage'||effect==='create-unit'?'string':'undefined');
                return {code:0,stdout:'',stderr:''};
            }
            disconnect(){}
        };
        const bound=createTransport({},SSH,{machineId,verify:async()=>{}});
        await bound.attest();
        const pair=['main','bridge'].map(profile=>({profile,config:{inbounds:profile==='bridge'&&active?[{}]:[],outbounds:[]}}));
        await bound.stagePair(pair);
        await bound.putPair();
        await bound.close();
        assert.equal(connects,1);
    }
    assert.deepEqual(seen,new Set(['stage','replace','create-unit','cleanup','systemctl stop xray-bridge.service',
        'systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service',
        'systemctl enable xray-bridge.service && systemctl restart xray-bridge.service && systemctl is-active --quiet xray-bridge.service',
        'systemctl disable xray-bridge.service']));
    for(const bytes of [machineId,`${machineId}\n`]){
        writeFileSync(file,bytes);
        assert.deepEqual(runShell(sample),{code:0,stdout:`effect\n${payload}`,stderr:''});
    }
    for(const bytes of ['', 'f'.repeat(32), `${machineId}\n\n`, `${machineId}\0`, `${machineId}\r\n`, `${machineId}\nextra`]){
        writeFileSync(file,bytes);
        assert.deepEqual(runShell(sample),{code:70,stdout:'',stderr:'REBUILD_APPLY_MACHINE_ID_MISMATCH\n'});
    }
    assert.deepEqual(runShell(sample,join(dir,'missing')),{code:70,stdout:'',stderr:'REBUILD_APPLY_MACHINE_ID_UNAVAILABLE\n'});
});
