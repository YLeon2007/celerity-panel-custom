'use strict';
const { createHash, randomUUID } = require('node:crypto');
const { scopedMode } = require('./rebuildMode');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { performance } = require('node:perf_hooks');
const { MAIN, BRIDGE, readClassicProfile }=require('./classicAppliedConfig');
const {generateBridgeSystemdService}=require('./configGenerator');
const {READ_CHAIN,VERIFY_CHAIN}=require('./rebuildTunnelTls');
const {identityChanged,isIdentityChanged,isGrantAuthorityError}=require('./rebuildRelayEffectAuthority');
const {CONNECT_TIMEOUT_MS,MAX_MAIN_PROOF_BYTES,SCOPED_PATH_RPC_TIMEOUT_MS}=require('./rebuildSshLimits');
const {heldOptions}=require('./sshHeldExec');
const {noteDirectCheckRefusal}=require('./rebuildRelayMainReattestDiagnostics');
const {SS_COMMAND,MAX_SS_BYTES}=require('./rebuildAccountPortPreview');
const {coreVersionConnectionError}=require('./rebuildOperationErrors');
const {markMainObserveFailure,markScopedReceiverRefusal}=require('./rebuildOrdinaryScopedNativeDiagnostics');
const {execFailureReason,isExecConnectionFailure}=require('./sshExecFailure');
const {createIpv6PairProof}=require('./rebuildIpv6Wire');
const ipv6Readers=new WeakMap(), proveIpv6Pair=createIpv6PairProof(ipv6Readers);
const fail=(code,detail)=>Object.assign(new Error(code),{code,...(detail&&{detail})});
const profileBytes=config=>JSON.stringify(config);
const profileSha256=bytes=>createHash('sha256').update(bytes).digest('hex');
const paths={main:MAIN,bridge:BRIDGE},services={main:'xray',bridge:'xray-bridge'};
const readMachineId='/usr/bin/head -c 34 /etc/machine-id';
const connectBackoff=[250,750];
const transientDialCodes=new Set(['ECONNRESET','ECONNREFUSED','ECONNABORTED','EHOSTUNREACH','ENETUNREACH',
    'ETIMEDOUT','EAI_AGAIN','SSH_ADMISSION_TIMEOUT','SSH_CLOSED_BEFORE_READY']);
function transientDial(error){
    if(error?.level==='client-timeout')return error.code==null||error.code==='ETIMEDOUT';
    return (error?.level==null||error.level==='client-socket'||error.level==='client-dns')&&transientDialCodes.has(error?.code);
}
const scopedSha256=/^[a-f0-9]{64}(?![\s\S])/;
const scopedProfileLimit=8<<20, scopedProfileWireLimit=Math.ceil(scopedProfileLimit/3)*4+1;
const scopedProfileChecks=new Map(['scoped-profile-open','scoped-profile-metadata','scoped-profile-read',
    'scoped-profile-generation','scoped-profile-encode'].map(check=>[`STEP:${check}\n`,`STEP:${check}`]));
// ASCII framing preserves bytes even when SSH chunks split a UTF-8 character.
// Compare the open file and its original name with the same generation
// definition used by observeProfilePins, which also brackets these reads.
const scopedProfileProbe=`import base64, os, stat, sys

def generation(st):
    return st.st_dev, st.st_ino, st.st_ctime_ns

try:
    check = "scoped-profile-open"
    path = sys.argv[1]
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        check = "scoped-profile-metadata"
        st = os.fstat(fd)
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == 0 and not st.st_mode & 0o7022
        check = "scoped-profile-read"
        data = file.read(${scopedProfileLimit + 1})
        assert 0 < len(data) == st.st_size <= ${scopedProfileLimit}
        check = "scoped-profile-generation"
        assert generation(st) == generation(os.fstat(fd)) == generation(os.stat(path, follow_symlinks=False))
    check = "scoped-profile-encode"
    print(base64.b64encode(data).decode("ascii"))
except Exception:
    print("STEP:" + check)
    sys.exit(70)`;
const readArchitecture='/usr/bin/uname -m';
const proofArchitectures=new Map([['x86_64\n',['amd64',62]],['aarch64\n',['arm64',183]]]);
const proofs=new Map();

const accountMapReceiver=()=>{
    const direct=require('./rebuildRelayDirect');
    return (direct.accountMapProtocol===1||direct.supportsAccountProfileApply?.()===true)&&typeof direct.observeApplyAccountMap==='function'&&
        typeof direct.applyAccountMap==='function'?direct:undefined;
};
const hasAccountMapReceiver=()=>Boolean(accountMapReceiver());

const applyActions={check:'check-apply-network',prepare:'prepare-apply-network',
    verify_before_restart:'verify-apply-network',publish:'publish-apply-profiles',
    restart:'restart-apply-network',verify_after_restart:'finalize-apply-profiles'};
const guardExit=70, machineUnavailable='REBUILD_APPLY_MACHINE_ID_UNAVAILABLE', machineMismatch='REBUILD_APPLY_MACHINE_ID_MISMATCH';
function guardMutation(machineId,command){
    // Read at most one byte past the longest accepted value. Encoding bytes
    // avoids shell command substitution silently dropping LF or NUL bytes.
    const expected=Buffer.from(machineId).toString('hex').replace(/../g,' $&');
    return `c3_machine_bytes=$(LC_ALL=C /usr/bin/od -An -v -N 34 -w34 -tx1 -- /etc/machine-id 2>/dev/null) || { printf '%s\\n' ${machineUnavailable} >&2; exit ${guardExit}; }; `+
        `case "$c3_machine_bytes" in '${expected}'|'${expected} 0a') ;; *) printf '%s\\n' ${machineMismatch} >&2; exit ${guardExit};; esac; ${command}`;
}
const membershipAgentConfig='/etc/cc-agent/config.json', maxMembershipAgentConfig=65536;
const membershipAgentCtl='LC_ALL=C systemctl --no-pager --no-ask-password';
const membershipRecoveryLine='c3-membership-recovery-start\n';
const membershipRecoveryBytes=Buffer.from(membershipRecoveryLine);
const membershipRecoveryHex=membershipRecoveryBytes.toString('hex').replace(/../g,' $&');
// Read the exact line and EOF before even observing systemd. Compare the
// bounded raw bytes: shell read can silently discard NULs in malformed input.
const membershipRecoveryBound=membershipRecoveryBytes.length+1;
const membershipRecoveryGuard=`c3_recovery_wire=$(LC_ALL=C /usr/bin/od -An -v -N ${membershipRecoveryBound} -w${membershipRecoveryBound} -tx1); `+
    `IFS= read -r c3_recovery_permit <<C3_RECOVERY_WIRE\n$c3_recovery_wire\nC3_RECOVERY_WIRE\n`+
    `test "$c3_recovery_permit" = '${membershipRecoveryHex}'; `;
const membershipConfigFileGuard=`test ! -L /etc/cc-agent; test ! -L ${membershipAgentConfig}; test -f ${membershipAgentConfig}; `+
    `test "$(stat -c %s -- ${membershipAgentConfig})" -le ${maxMembershipAgentConfig}`;
function requireMembershipAgentState(active){
    // Job is the selected unit's job, not a lock against other systemd users.
    // A successful stop command alone does not exclude a failed unit result.
    const state=active?'active':'inactive', sub=active?'running':'dead', pid=active?'[1-9][0-9]*':'0';
    return `state=$(${membershipAgentCtl} show --all -p LoadState -p ActiveState -p SubState -p MainPID -p Job -p Result -- cc-agent.service); `+
        `printf '%s\\n' "$state" | LC_ALL=C awk -F= '`+
        `$0 ~ /^(LoadState=loaded|ActiveState=${state}|SubState=${sub}|MainPID=${pid}|Job=0?|Result=success)$/ && !seen[$1]++ { n++; next } `+
        `{ bad=1 } END { exit (bad || n!=6) }'`;
}
// All shell strings are fixed or constructed from locally generated constants.
// Profile contents (including REALITY private keys) are only passed via stdin.
function createTransport(node, SSH=require('./nodeSSH'), authority) {
    const ssh=new SSH(node,authority?.sshOptions), token=randomUUID(), staged=new Map();
    const ordinaryPortal=!authority&&node.cascadeRole==='portal';
    let connected=false, attemptedStage=false, attestationStarted=false, attested=false, closed=false;
    let execPinned, runtimeUnsafe=false, mainWindowUsed=false, membershipWriterFence;
    // A pooled channel can reconnect between commands. A bound transport keeps
    // one direct client from machine-ID attestation through cleanup, with no replay.
    if(authority)ssh.usePool=false;
    const temp=profile=>`${paths[profile]}.rebuild-${token}.json`;
    async function attestMachine(pinned=authority.mainApply){
        let result;
        try{result=await (pinned?execPinned(readMachineId,{timeout:10000,maxOutputBytes:34}):ssh.exec(readMachineId,{timeout:10000}));}
        catch{throw fail(authority.merged?'REBUILD_L2TP_SSH_CONNECT_FAILED':'REBUILD_L2TP_MACHINE_ID_MISMATCH');}
        if(result?.code!==0 || result.stderr!==''){
            throw fail(authority.merged?'REBUILD_L2TP_SSH_CONNECT_FAILED':'REBUILD_L2TP_MACHINE_ID_MISMATCH');
        }
        if(![authority.machineId,`${authority.machineId}\n`].includes(result.stdout)){
            throw authority.merged?identityChanged():fail('REBUILD_L2TP_MACHINE_ID_MISMATCH');
        }
    }
    async function attest({retryInitialConnect=false}={}){
        if(closed||attestationStarted)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        attestationStarted=true;
        await authority.verify();
        // Only a fresh Apply opening may retry. Each one-shot attempt owns its
        // socket and slot; no command, including machine-ID, is in this loop.
        const retry=retryInitialConnect===true&&!authority.unreachable;
        const deadline=performance.now()+CONNECT_TIMEOUT_MS;
        for(let attempt=0;;attempt++){
            if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            const remaining=deadline-performance.now();
            const reserve=connectBackoff.slice(attempt).reduce((sum,ms)=>sum+ms,0);
            const timeout=retry?Math.floor((remaining-reserve)/(connectBackoff.length+1-attempt)):CONNECT_TIMEOUT_MS;
            if(timeout<1)throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
            try{
                if(authority.mainApply&&!authority.relay&&!authority.unreachable)execPinned=await ssh.connectApplyOnce(timeout);
                else execPinned=await ssh.connectDirectOnce(timeout);
            }catch(error){
                if(authority.merged&&error?.code==='SSH_HOST_KEY_MISMATCH')throw identityChanged();
                const delay=connectBackoff[attempt];
                if(!retry||delay===undefined||!transientDial(error)||closed||performance.now()+delay>=deadline)
                    throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                await new Promise(resolve=>setTimeout(resolve,delay));
                if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                if(performance.now()>=deadline)throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                if(await authority.verify()===false)throw fail('REBUILD_LOCK_LOST');
                continue;
            }
            if(retry&&performance.now()>=deadline)throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
            break;
        }
        if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        connected=true;
        await authority.verify();
        if(closed)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        if(authority.machineId!=null)await attestMachine();
        await authority.verify();attested=true;
    }
    async function verifyIdentity(){
        await authority.verify();
        await attestMachine();
        await authority.verify();
    }
    function mainStateIssue(){
        if(closed)return 'closed';
        if(!attested)return 'attested';
        if(runtimeUnsafe)return 'runtimeUnsafe';
    }
    function mainConnectionIssue(){
        const issue=mainStateIssue();
        if(issue)return issue;
        try{if(execPinned?.verifyConnection?.()===true)return;}
        catch{ /* Never expose the original SSH diagnostic. */ }
        return 'connection';
    }
    async function openMainWindow(options, scoped=false){
        const live=()=>{
            if(closed||!connected||!attested||runtimeUnsafe||typeof execPinned?.openHeld!=='function'){
                throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            }
        };
        live();
        if(mainWindowUsed)throw fail('REBUILD_MAIN_WINDOW_USED');
        const {timeout,maxFrameBytes,verifyOwner,verifyBeforeFrame,verifyCommittedRelease,bootstrap,noteFrameCheckFailure}=options??{};
        if(typeof verifyOwner!=='function'||typeof verifyBeforeFrame!=='function')throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        const rollback = Object.hasOwn(bootstrap??{},'rollbackOnly');
        if(scoped!==Object.hasOwn(bootstrap??{},'scopedStop')||scoped&&(!scopedMode()||
            options.attestExit!==true||verifyCommittedRelease!==undefined)){
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        }
        if(rollback!==Object.hasOwn(bootstrap??{},'rollbackSteps')||rollback&&(bootstrap.rollbackOnly!==true||
            (bootstrap.direct!==null)!==!!(authority.relay&&authority.installation)||
            Object.hasOwn(bootstrap,'agentConfig')||options.attestExit!==true||verifyCommittedRelease!==undefined)){
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        }
        const verify=async (frame,json)=>{
            // Only the private adapter authorizes a release on this same
            // original channel after COMMIT and independent readback. The
            // lower SSH layer still verifies its original socket at handoff.
            if(frame&&json==='{"action":"release"}'&&verifyCommittedRelease){
                const proof=await verifyCommittedRelease();
                if(proof!==undefined)return proof===true&&!closed;
            }
            let check='transport-live';
            try{
                live();
                if(scoped&&frame){
                    // The adapter records which of its own frame checks failed.
                    check=undefined;
                    if(await verifyBeforeFrame(json)!==true)return false;
                    check='transport-live';
                    if(json==='{"action":"release"}')return !closed;
                }else{
                    let owned;
                    try{owned=await verifyOwner();}catch{ /* A missing owner proof is a refusal. */ }
                    if(owned!==true)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    if(frame&&await verifyBeforeFrame()!==true)return false;
                }
                live();
                check='transport-binding';
                await authority.verifyMainBinding();
                check='transport-live';
                live();
                return true;
            }catch(error){
                if(scoped&&frame&&check)noteFrameCheckFailure?.(json,check);
                throw error;
            }
        };
        // Opening needs its own owner fence: the phase verifier may only be
        // usable once the caller has installed the returned channel.
        if(!bootstrap||bootstrap.machineId!==(authority.machineId??null))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        heldOptions(readArchitecture,{timeout,maxFrameBytes,verifyBeforeFrame:()=>verify(true)});
        mainWindowUsed=true;
        await verify(false);
        const result=await execPinned(readArchitecture,{timeout:5000,maxOutputBytes:32});
        const target=result?.code===0&&result.stderr===''&&proofArchitectures.get(result.stdout);
        if(!target)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        const [arch,machine]=target;
        let proof=proofs.get(arch);
        if(!proof){
            try{proof=readFileSync(join(__dirname,'../../libexec',`rebuild-main-proof-linux-${arch}`));}
            catch{throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');}
            if(proof.length<64||proof.length>MAX_MAIN_PROOF_BYTES||proof.readUInt16LE(18)!==machine)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
            proofs.set(arch,proof);
        }
        const {command,preamble}=require('./rebuildRelayDirect').bundledMainReceiverCommand(bootstrap,proof);
        const limits=heldOptions(command,{timeout,maxFrameBytes,preamble,attestExit:scoped||rollback,
            scopedMainDiagnostics:scoped,verifyBeforeFrame:json=>verify(true,json)});
        await verify(false);
        live();
        return execPinned.openHeld(command,limits);
    }
    async function openOrdinaryScopedReadWindow({bootstrap,timeout,maxFrameBytes,verifyOwner}){
        // Both ends restrict Preview to hold (including guarded baseline) and release.
        if(Object.hasOwn(bootstrap??{},'previewOnly')||Object.hasOwn(bootstrap??{},'rollbackOnly')||
            Object.hasOwn(bootstrap??{},'agentConfig'))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        let frame='hold';
        const channel=await openMainWindow({bootstrap:{...bootstrap,previewOnly:true},timeout,maxFrameBytes,verifyOwner,attestExit:true,
            async verifyBeforeFrame(encoded){
                return encoded===JSON.stringify({action:frame})&&await verifyOwner()===true;
            }},true);
        const exchange=async action=>{
            const reply=await channel.request({action});
            if(reply?.ok!==true||reply.value!==null||Object.keys(reply).length!==2){
                const error=fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                throw action==='hold'?markScopedReceiverRefusal(error,reply):error;
            }
        };
        try{await exchange('hold');}
        catch(error){await channel.abortAndDrain();throw error;}
        return Object.freeze({async release(){
            if(frame!=='hold')throw fail('REBUILD_MAIN_WINDOW_USED');
            frame='release';
            try{await exchange('release');await channel.finish();}
            catch(error){await channel.abortAndDrain();throw error;}
        }});
    }
    async function run(command,options,write=false,onExec,execute,noteStage){
        noteStage?.('attest');
        if(closed || runtimeUnsafe || authority && !attested)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        if(authority){
            noteStage?.('authority');
            if(authority.merged && write)await verifyIdentity();
            else await authority.verify();
            noteStage?.('attest');
            if(closed||!connected)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        }else if(!connected){await ssh.connect();connected=true;}
        const fenced=Boolean(write&&membershipWriterFence);
        if(fenced){
            await membershipWriterFence.verify();
            command=require('./rebuildMembershipWriterFence').guardMembershipCommand(membershipWriterFence.fence,command);
        }
        onExec?.(fenced);
        noteStage?.('exec');
        return execute ? execute(command,options) : authority?.mainApply ? execPinned(command,options) : ssh.exec(command,options);
    }
    // Kept private to the wire helper. No caller-facing arbitrary command or
    // second exec API is added to a Rebuild transport.
    async function openIpv6Wire(locked, use){
        const unavailable=()=>fail('REBUILD_IPV6_PROBE_UNAVAILABLE');
        const live=()=>{
            if(closed||runtimeUnsafe||authority&&(!attested||!connected))
                throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        };
        live();
        await locked();
        if(!authority){
            // Preview can start with a pooled read transport. Open a bounded
            // one-shot reader for this proof, without replacing that pool client.
            const {machineId,sshHostKeySha256}=require('./rebuildMainAuthority').mainCardIdentity(node);
            if(!sshHostKeySha256)throw unavailable();
            const ip=node.ip, port=node.ssh?.port||22, username=node.ssh?.username||'root';
            const target={...node,ip,ssh:{...node.ssh,port,username}};
            const reader=createTransport(target,SSH,{mainApply:true,machineId,verify:locked,
                sshOptions:{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}}});
            try{
                await reader.attest();
                return await ipv6Readers.get(reader)(locked,use);
            }finally{await reader.close();}
        }
        if(!authority.sshOptions?.expectedHostKeySha256||typeof execPinned?.verifyConnection!=='function')
            throw unavailable();
        return use(async(command,options)=>{
            const verify=async()=>{
                live();
                await locked();
                if(await (authority.verifyMainBinding??authority.verify)()===false)throw fail('REBUILD_LOCK_LOST');
                live();
                if(execPinned.verifyConnection()!==true)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            };
            await verify();
            let veto, stage;
            try{
                return await run(command,options,false,undefined,(command,options)=>execPinned(command,options,async()=>{
                    try{await verify();return true;}
                    catch(error){veto={error};throw error;}
                }),value=>{stage=value;});
            }catch(error){
                if(veto)throw veto.error;
                if(stage!=='exec'||isExecConnectionFailure(error)||transientDial(error)||
                    isIdentityChanged(error)||isGrantAuthorityError(error))throw error;
                // A guarded stdin refusal may sanitize the original contact
                // failure. Check that same session before classifying it.
                await verify();
                throw unavailable();
            }
        });
    }
    async function observeMain(command){
        const started=performance.now();
        let stage;
        try {
            return await run(command,{timeout:12000,maxOutputBytes:65536},false,undefined,undefined,value=>{stage=value;});
        } catch(error) {
            let cause=stage;
            if(stage==='exec'){
                const reason=execFailureReason(error);
                cause=isExecConnectionFailure(error) ? 'connection' : reason ? `exec-${reason}` : 'exec-error';
            }
            throw markMainObserveFailure(error,cause,Math.floor(performance.now()-started));
        }
    }
    const writerFenceDetail=(fenced,result)=>fenced ? require('./rebuildMembershipWriterFence').membershipExecDetail(result) : undefined;
    async function check(command,stdin,write=false,account=false,onExec) {
        const guarded=authority?.machineId!=null&&write;
        const cmd=guarded?guardMutation(authority.machineId,command):command;
        const options={timeout:60000,...(stdin===undefined?{}:{stdin})};
        let fenced;
        const result=await (account ? runAccount(cmd,options) : run(cmd,options,write,wrapped=>{
            fenced=wrapped;
            onExec?.();
        }));
        // This refusal only describes this command, not earlier Apply effects.
        if(guarded&&result?.code===guardExit&&result.stdout===''){
            if(result.stderr===`${machineMismatch}\n`)throw authority.merged?identityChanged():fail('REBUILD_L2TP_MACHINE_ID_MISMATCH');
            if(result.stderr===`${machineUnavailable}\n`)throw fail(authority.merged?'REBUILD_L2TP_SSH_CONNECT_FAILED':'REBUILD_L2TP_MACHINE_ID_MISMATCH');
        }
        if(result?.code!==0)throw fail('REBUILD_NODE_COMMAND_FAILED',writerFenceDetail(fenced,result));return result.stdout;
    }
    let membershipPhase='unused';
    const membershipUnknown=(membershipReason='sequence',detail)=>Object.assign(fail('REBUILD_MEMBERSHIP_AGENT_OUTCOME_UNKNOWN',detail),
        {remoteOutcomeUncertain:true,membershipReason});
    function requireMembershipPhase(...allowed){
        if((membershipPhase==='uncertain'||membershipPhase==='stop-unconfirmed')&&!allowed.includes(membershipPhase))throw membershipUnknown();
        if(!allowed.includes(membershipPhase))throw fail('REBUILD_MEMBERSHIP_AGENT_SEQUENCE');
    }
    async function membershipCommand(command,success,stdin,unconfirmed='uncertain',execute){
        // Reserve before awaiting dispatch. No mutation may be replayed.
        membershipPhase=unconfirmed;
        let result, fenced;
        try{result=await run(`set -eu; ${command}`,{timeout:60000,...(stdin===undefined?{}:{stdin})},true,wrapped=>{fenced=wrapped;},execute);}
        catch(error){throw membershipUnknown(['ETIMEDOUT','ESOCKETTIMEDOUT'].includes(error?.code)?'ssh-timeout':'ssh-no-reply');}
        if(result?.code===0&&result.stdout===''&&result.stderr===''){
            membershipPhase=success;
            return;
        }
        throw membershipUnknown(!Number.isInteger(result?.code)?'missing-exit':result.code===0?'invalid-reply':'remote-refused',
            writerFenceDetail(fenced,result));
    }
    async function stopMembershipAgent(){
        requireMembershipPhase('unused');
        // cc-agent may persist MAIN during shutdown; the caller must read
        // the drained MAIN before deriving/using a candidate staged pair.
        await membershipCommand(`${membershipAgentCtl} stop cc-agent.service; ${requireMembershipAgentState(false)}`, 'stopped', undefined, 'stop-unconfirmed');
    }
    async function putMembershipAgentConfig(input){
        requireMembershipPhase('stopped');
        const {beforeSha256,after}=input??{};
        if(typeof beforeSha256!=='string'||!/^[a-f0-9]{64}(?![\s\S])/.test(beforeSha256)||
            !Buffer.isBuffer(after)||after.length===0||after.length>maxMembershipAgentConfig){
            throw fail('REBUILD_MEMBERSHIP_AGENT_CONFIG_INVALID');
        }
        const bytes=Buffer.from(after), afterSha256=profileSha256(bytes), path=membershipAgentConfig;
        // Do not publish partial stdin. Check the live file's digest as the
        // last operation before rename, under the caller's writer exclusion.
        await membershipCommand(`umask 077; test ! -L /etc/cc-agent; stage=$(mktemp -- ${path}.rebuild-XXXXXXXXXX); `+
            `trap 'rm -f -- "$stage"' EXIT; cat > "$stage"; chmod 0600 -- "$stage"; `+
            `digest=$(sha256sum -- "$stage"); test "\${digest%% *}" = '${afterSha256}'; `+
            `${requireMembershipAgentState(false)}; ${membershipConfigFileGuard}; `+
            `digest=$(sha256sum -- ${path}); test "\${digest%% *}" = '${beforeSha256}'; mv -fT -- "$stage" ${path}; `+
            `digest=$(sha256sum -- ${path}); test "\${digest%% *}" = '${afterSha256}'`,'config-written',bytes);
    }
    async function startMembershipAgent(verifyRecovery,verifyRecoveryCurrent){
        requireMembershipPhase('stopped','config-written');
        const recovering=verifyRecovery!==undefined;
        const execute=recovering?(command,options)=>ssh.execMembershipRecovery(command,options,verifyRecovery,verifyRecoveryCurrent):undefined;
        await membershipCommand(`${recovering?membershipRecoveryGuard:''}${requireMembershipAgentState(false)}; `+
            `${recovering?`${membershipConfigFileGuard}; `:''}${membershipAgentCtl} start cc-agent.service; `+
            requireMembershipAgentState(true),'started',recovering?membershipRecoveryLine:undefined,'uncertain',execute);
    }
    async function restoreMembershipAgent(){
        requireMembershipPhase('stopped','stop-unconfirmed');
        // After a lost Stop reply, an active unit does not prove that the
        // original stop cannot still run. Start only from proven idle/dead.
        await membershipCommand(`${requireMembershipAgentState(false)}; ${membershipAgentCtl} start cc-agent.service; `+
            requireMembershipAgentState(true),'started');
    }
    async function read(profile,expectedSha256,exact=false,alternateSha256,observeSha256){
        if(!Object.hasOwn(paths,profile))throw fail('REBUILD_INVALID_PROFILE');
        return readClassicProfile({exec:async command=>{
            const result=await run(command,authority?{timeout:60000}:undefined);
            if((exact||profile==='main'&&expectedSha256!==undefined)&&result?.code===0){
                const sha=typeof result.stdout==='string'?profileSha256(result.stdout):null;
                if((exact&&result.stderr!=='')||sha===null||sha!==expectedSha256&&sha!==alternateSha256)throw fail('REBUILD_READBACK_MISMATCH');
                observeSha256?.(sha);
            }
            return result;
        }},paths[profile],{allowAbsent:profile==='bridge'});
    }
    async function verifyOrdinaryScopedRead(){
        if(mainConnectionIssue()||await authority.verifyMainBinding()===false||mainConnectionIssue())
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
    }
    async function runOrdinaryScopedRead(command,options){
        await verifyOrdinaryScopedRead();
        await attestMachine(true);
        await verifyOrdinaryScopedRead();
        const reply=await execPinned(command,options,options.stdin===undefined?undefined:verifyOrdinaryScopedRead);
        await attestMachine(true);
        await verifyOrdinaryScopedRead();
        return reply;
    }
    async function readOrdinaryScopedProfile(profile,sha256){
        const refused=detail=>fail('REBUILD_MAIN_AUTHORITY_UNPROVED',detail);
        if(typeof profile!=='string'||!Object.hasOwn(paths,profile)||typeof sha256!=='string'||!scopedSha256.test(sha256))
            throw refused();
        const path=paths[profile];
        const command=`exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c '${scopedProfileProbe}' ${path}`;
        const reply=await runOrdinaryScopedRead(command,{timeout:12000,maxOutputBytes:scopedProfileWireLimit});
        if(reply?.code===70&&reply.stderr==='')throw refused(scopedProfileChecks.get(reply.stdout));
        if(reply?.code!==0||reply.stderr!==''||typeof reply.stdout!=='string'||reply.stdout.length>scopedProfileWireLimit)
            throw refused();
        const data=Buffer.from(reply.stdout,'base64');
        if(!data.length||data.length>scopedProfileLimit||reply.stdout!==`${data.toString('base64')}\n`||profileSha256(data)!==sha256)
            throw refused();
        const text=data.toString('utf8');
        if(!Buffer.from(text).equals(data))throw refused();
        // Reuse the classic decoder after authenticating the raw bytes.
        await readClassicProfile({exec:()=>({code:0,stdout:text,stderr:''})},path);
        return data;
    }
    let observedDirect;
    async function readOrdinaryScopedDirectAuthority(){
        const observed=await require('./rebuildRelayDirect').observeOrdinaryScopedAuthority(runOrdinaryScopedRead,
            authority.machineId,String(node._id??''),authority.installation);
        // The held MAIN step can replace the receipt as it advances MAIN.
        // Its bytes and physical generation must advance together.
        if(observedDirect&&(observedDirect.receipt===observed.receipt)!==(observedDirect.generation===observed.generation))
            throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        observedDirect=observed;
        return observed.authority;
    }
    const readOrdinaryScopedDirectPreimage=preimage=>require('./rebuildRelayDirect').observeOrdinaryScopedAuthority(
        runOrdinaryScopedRead,authority.machineId,String(node._id??''),authority.installation,preimage);
    async function readMainSha256(){
        const command=require('./rebuildRelayDirect').bundledMainFingerprintCommand();
        const result=await run(command,{timeout:7000,maxOutputBytes:65},false,undefined,authority?execPinned:undefined);
        if(result?.code!==0||result.stderr!==''||typeof result.stdout!=='string'||
            !/^[a-f0-9]{64}\n(?![\s\S])/.test(result.stdout))throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
        if(authority)await authority.verify();
        return result.stdout.slice(0,64);
    }
    async function observeAccountPorts(){
        // Only the attested client holds the host key and endpoint. No
        // reconnection or fallback to the general-purpose SSH executor.
        const verify=async()=>{
            if(closed||!attested||runtimeUnsafe||await authority.verify()===false||execPinned.verifyConnection()!==true)
                throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        };
        await verify();
        await attestMachine(true);
        await verify();
        const reply=await execPinned(SS_COMMAND,{timeout:5000,maxOutputBytes:MAX_SS_BYTES});
        await attestMachine(true);
        await verify();
        return reply;
    }
    const accountReceiver=authority?.relay&&authority?.installation&&authority?.verifyMainBinding&&accountMapReceiver();
    const accountProfiles=accountReceiver?.supportsAccountProfileApply?.()===true;
    async function verifyAccountConnection(){
        if(mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
        await authority.verifyMainBinding();
        if(mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
    }
    async function runAccount(command,options){
        await verifyAccountConnection();
        await attestMachine(true);
        await verifyAccountConnection();
        const reply=await execPinned(command,options,Object.hasOwn(options,'stdin')?verifyAccountConnection:undefined);
        await verifyAccountConnection();
        return reply;
    }
    let accountMapBusy=false, accountMapWriteUsed=false;
    async function accountMapRpc(write,input){
        const refused=()=>fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
        if(accountMapBusy||write&&accountMapWriteUsed)throw refused();
        accountMapBusy=true;
        let active=true;
        let calls=0;
        const verify=async()=>{
            const live=()=>{
                if(!active||mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
            };
            live();
            if(await authority.verifyMainBinding()===false)throw refused();
            live();
        };
        const run=async(command,options)=>{
            if(!active||++calls!==1)throw refused();
            if(write)accountMapWriteUsed=true;
            await verify();
            await attestMachine(true);
            await verify();
            // The fixed DIRECT codec owns the request. stdin may be binary
            // compressed preamble + JSON; forward it intact on this exec.
            const result=await execPinned(command,options,verify);
            await verify();
            return result;
        };
        try{
            const reply=await (write?accountReceiver.applyAccountMap:accountReceiver.observeApplyAccountMap)(
                run,authority.machineId,authority.installation,input);
            if(calls!==1)throw refused();
            return reply;
        }finally{active=false;accountMapBusy=false;}
    }
    async function requireSupportedCoreIdentity(){
        // Probe the exact binary used by the checked units, not a cached DB
        // value or the agent's PATH. Do not include remote output in errors.
        let output;
        try {output=await check('/usr/local/bin/xray version');} catch(error) {
            if(isIdentityChanged(error)||isGrantAuthorityError(error))throw error;
            // Fresh ordinary transport has not completed ssh.connect(); no
            // version command has run. The classifier preserves the error
            // code and never grants reachability proof or authority.
            if(!authority&&!connected&&!closed&&!runtimeUnsafe)throw coreVersionConnectionError(node,error);
            throw fail('REBUILD_XRAY_VERSION_UNKNOWN');
        }
        const match=typeof output==='string' && /^Xray (\d{1,4}\.\d{1,4}\.\d{1,4})(?=\s|$)/.exec(output);
        if(!match)throw fail('REBUILD_XRAY_VERSION_UNKNOWN');
        const version=match[1], [year,month,day]=version.split('.').map(Number);
        if(year<25 || year===25 && (month<9 || month===9 && day<11))throw fail('REBUILD_XRAY_VERSION_TOO_OLD');
        // Keep revision and build metadata from this same observation without
        // making the remote banner part of a public report or error.
        return {version,buildDigest:createHash('sha256').update(output).digest('hex')};
    }
    async function requireSupportedCore(){return (await requireSupportedCoreIdentity()).version;}
    async function stagePair(pair,account=false){
        for(const {profile,config} of pair){
            const path=paths[profile],file=temp(profile),dir=path.slice(0,path.lastIndexOf('/')),unit=services[profile];
            // Never replace a custom executable, config path or symlink silently.
            const state=(await check(`systemctl show -p LoadState --value ${unit}.service`,undefined,false,account)).trim();
            if(state!=='loaded' && !(profile==='bridge'&&state==='not-found'))throw fail('REBUILD_SERVICE_LAYOUT');
            if(state==='loaded'){
                const start=await check(`systemctl show -p ExecStart --value ${unit}.service`,undefined,false,account);
                if(!start.includes('path=/usr/local/bin/xray ;') || !start.includes(` -config ${path} ;`))throw fail('REBUILD_SERVICE_LAYOUT');
            }
            const active=profile==='main'||config.inbounds.length>0||config.outbounds.some(o=>o.protocol==='vless' && o.settings?.reverse?.tag);
            attemptedStage=true;
            const bytes=profileBytes(config);
            const layout=account?`test -d ${dir}; test -f ${path}`:`if ! test -d ${dir}; then install -d -m 0755 ${dir}; fi`;
            await check(`set -eu; umask 077; test ! -L ${dir}; test ! -L ${path}; ${layout}; (set -C; cat > ${file}); /usr/local/bin/xray run -test -config ${file} >/dev/null 2>&1`,bytes,true,account);
            staged.set(profile,{active,state,sha256:profileSha256(bytes)});
        }
    }
    let networkProof;
    // DIRECT checks the machine ID within its own command under its host flock.
    async function relayNetwork(phase,proof,{readOnly=false,reattestRuntime=false,publication,account=false}={}){
        let failureClass='local_check';
        const observePinned=phase==='check'&&typeof execPinned==='function' ? execPinned : undefined;
        const observe=async(cmd,options)=>{
            const result=await (account ? runAccount(cmd,options) :
                run(cmd,options,['prepare','publish','restart','verify_after_restart'].includes(phase),()=>{failureClass='ssh_no_reply';},observePinned));
            // Record only what the caller observed, not a guess about host writes.
            // A clean exit still needs the existing DIRECT decoder's exact receipt.
            const status=result?.code;
            if(!Number.isInteger(status))failureClass='missing_exit_status';
            else if(status===70)failureClass='unrecognized_exit_70';
            else if(status===75)failureClass='remote_exit_75';
            else failureClass=status===0?'invalid_reply':'other_nonzero_exit';
            return result;
        };
        // Read-only probes default to no writes. The fenced panel Preview
        // may opt into this one metadata repair, never activation writes.
        const runtime=!account&&observePinned&&(!readOnly||reattestRuntime===true) ? {
            nodeId: String(node._id??''),
            async run(command,options){
                // This is a metadata write, not a second read. Requalify the
                // held lock and machine, and gate stdin on that same client.
                const verify=async()=>{
                    if(closed||!attested||runtimeUnsafe)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                    if(await authority.verify()===false)throw fail('REBUILD_LOCK_LOST');
                    if(closed||runtimeUnsafe)throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');
                };
                failureClass='local_check';
                await verify();
                let observed;
                try{observed=await observePinned(readMachineId,{timeout:5000,maxOutputBytes:34});}
                catch{throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');}
                if(observed?.code!==0||observed.stderr!==''||typeof observed.stdout!=='string'
                    || !/^[a-f0-9]{32}\n?(?![\s\S])/.test(observed.stdout))throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                if(observed.stdout!==authority.machineId&&observed.stdout!==`${authority.machineId}\n`)throw identityChanged();
                await verify();
                const uncertain=()=>Object.assign(fail('REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'),{remoteOutcomeUncertain:true});
                let veto;
                failureClass='ssh_no_reply';
                let result;
                try{
                    result=await observePinned(command,options,async()=>{
                        try{await verify();}
                        catch(error){veto={error};throw error;}
                    });
                }catch(error){
                    if(veto)throw veto.error;
                    if(SSH.execStdinWasNotAttempted?.(error))throw fail('REBUILD_L2TP_SSH_CONNECT_FAILED');
                    throw uncertain();
                }
                try{await verify();}catch(error){if(isIdentityChanged(error))throw error;throw uncertain();}
                failureClass=result?.code===70?'unrecognized_exit_70':'invalid_reply';
                return result;
            },
        } : undefined;
        try {
            return await require('./rebuildRelayDirect').applyRelayNetwork(observe,authority.machineId,
                authority.installation,applyActions[phase],proof,authority.merged,runtime,publication,account);
        } catch(error) {
            if(runtime&&(error?.remoteOutcomeUncertain||isIdentityChanged(error)))runtimeUnsafe=true;
            // Only the existing decoder can confirm a refusal. A guard error or an
            // unframed exit 70 cannot vouch for it, nor for any earlier Apply step.
            if(phase==='check'&&observePinned&&readOnly===true&&reattestRuntime===false&&failureClass==='unrecognized_exit_70'
                && (['REBUILD_L2TP_APPLY_NETWORK_REFUSED','REBUILD_L2TP_DIRECT_RUNTIME_REATTEST_REQUIRED'].includes(error?.code)
                    ||isIdentityChanged(error)))noteDirectCheckRefusal(error);
            if(failureClass==='unrecognized_exit_70' && (['REBUILD_L2TP_APPLY_NETWORK_REFUSED',
                'REBUILD_L2TP_APPLY_BRIDGE_PLACEHOLDER_UNPROVED','REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY'].includes(error?.code)||isIdentityChanged(error)))failureClass='direct_refusal';
            try { require('../utils/logger').warn(JSON.stringify({event:'rebuild.apply_network.failure',phase,failureClass})); }
            catch { /* Logging must never replace the original outcome. */ }
            throw error;
        }
    }
    async function prepareActivation(){
        networkProof=await relayNetwork('prepare');
    }
    async function putPair(accountMap,onMainPublication){
        if(staged.size!==2)throw fail('REBUILD_PAIR_NOT_STAGED');
        const side=staged.get('bridge');
        const account=accountMap!==undefined;
        if(account&&(!accountProfiles||side.active))throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
        let bridgeUnchanged=false;
        if(authority?.installation){
            if(!networkProof)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
            await relayNetwork('verify_before_restart',networkProof,{account});
            const published=await relayNetwork('publish',networkProof,{publication:{nodeId:String(node._id),stageId:token,
                profiles:Object.fromEntries(['main','bridge'].map(key=>[key,staged.get(key).sha256])),
                bridgeUnit:generateBridgeSystemdService(),bridgeActive:side.active,...(account&&{accountMap})},account});
            networkProof=published.proof;
            bridgeUnchanged=published.bridgeUnchanged===true;
        }
        if(account){
            if(!bridgeUnchanged)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
            // No panel-side systemctl writes in the account-only scope.
            await relayNetwork('restart',networkProof,{account});
            await relayNetwork('verify_after_restart',networkProof,{account});
            return;
        }
        // Release the previous socket owner before moving any listener between
        // services; enable both effective profiles for a normal unattended boot.
        // BRIDGE may change even if the later MAIN rename isn't dispatched.
        // Signal once before the first possible live effect of this pair.
        let firstLive=onMainPublication===undefined?undefined:()=>{
            firstLive=undefined;
            onMainPublication();
        };
        if(side.state==='loaded'&&!bridgeUnchanged)await check('systemctl stop xray-bridge.service',undefined,true,false,firstLive);
        for(const profile of authority?.installation ? [] : ['bridge','main']){
            const path=paths[profile], f=temp(profile);
            // Keep an existing profile's service readability and privileges;
            // classic freshly provisioned bridge units run as nobody.
            await check(`set -eu; if test -f ${path}; then chown --reference=${path} ${f}; chmod --reference=${path} ${f}; else chown root:$(id -gn nobody) ${f}; chmod 0640 ${f}; fi; mv -fT ${f} ${path}`,undefined,true,false,firstLive);
        }
        if(side.active && side.state==='not-found'){
            if(authority?.installation)await check('systemctl daemon-reload',undefined,true);
            else {
                const unit='/etc/systemd/system/xray-bridge.service';
                await check(`set -eu; test ! -e ${unit}; test ! -L ${unit}; (umask 022; set -C; cat > ${unit}); systemctl daemon-reload`,generateBridgeSystemdService(),true);
            }
        }
        if(authority?.installation){
            await check('systemctl enable xray.service',undefined,true);
            await relayNetwork('restart',networkProof);
        }else await check('systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service',undefined,true);
        if(side.active)await check('systemctl enable xray-bridge.service && systemctl restart xray-bridge.service && systemctl is-active --quiet xray-bridge.service',undefined,true);
        else if(side.state==='loaded'&&!bridgeUnchanged) await check('systemctl disable xray-bridge.service',undefined,true);
        if(authority?.installation)await relayNetwork('verify_after_restart',networkProof);
    }
    let accountProfileUsed=false;
    async function clearStages(account=false){
        if(!connected||!attemptedStage)return;
        await check(`rm -f -- ${temp('main')} ${temp('bridge')}`,undefined,true,account);
        attemptedStage=false;
    }
    async function applyAccountProfiles(pair,{before,after,proof}){
        if(!accountProfiles||accountProfileUsed||staged.size||attemptedStage)throw fail('REBUILD_L2TP_APPLY_NETWORK_REFUSED');
        accountProfileUsed=true;
        networkProof=await relayNetwork('prepare',undefined,{account:true});
        if(networkProof!==proof)throw fail('REBUILD_PREVIEW_CHANGED');
        await stagePair(pair,true);
        await putPair({before,after});
        // DIRECT's settled map observer rejects all remaining stage names.
        await clearStages(true);
    }
    async function checkMainRoutingService(config){
        const api=config?.inbounds?.filter(row=>row.tag==='API_INBOUND');
        const port=api?.length===1&&api[0].listen==='127.0.0.1'&&api[0].protocol==='dokodemo-door'&&api[0].port;
        const first=config?.routing?.rules?.[0];
        if(!Number.isInteger(port)||port<1||port>65535||!config.api?.services?.includes('RoutingService')||
            !config.api.tag||first?.outboundTag!==config.api.tag||first.type!=='field'||
            first.inboundTag?.length!==1||first.inboundTag[0]!=='API_INBOUND')return false;
        const result=await run(`/usr/local/bin/xray api lsrules --server=127.0.0.1:${port} --timeout=3`,{timeout:5000});
        if(result?.code!==0||result.stderr!=='')return false;
        try {
            const reply=JSON.parse(result.stdout);
            // Both supported cores return {} when there are no tagged rules.
            return !!reply&&Object.getPrototypeOf(reply)===Object.prototype&&
                (Object.keys(reply).length===0||Array.isArray(reply.rules));
        } catch {return false;}
    }
    async function close(){
        if(closed)return;
        if(authority?.unreachable){
            closed=true;
            if(execPinned)try{await execPinned.dispose();}finally{ssh.disconnect();}
            else if(attestationStarted)ssh.disconnect();
            return;
        }
        try{if(!accountProfileUsed)await clearStages();}
        finally{closed=true;if(connected||attestationStarted)ssh.disconnect();}
    }
    const transport={read,readMainSha256,requireSupportedCore,requireSupportedCoreIdentity,stagePair:pair=>stagePair(pair),putPair(_pair,onMainPublication){
        if(onMainPublication===undefined)return putPair();
        if(!ordinaryPortal||typeof onMainPublication!=='function')return Promise.reject(fail('REBUILD_MEMBERSHIP_AGENT_SEQUENCE'));
        // Synchronous phase notification, not an asynchronous authorization hook.
        return putPair(undefined,onMainPublication);
    },close,checkMainRoutingService,
        ...(ordinaryPortal&&{stopMembershipAgent,putMembershipAgentConfig,startMembershipAgent,restoreMembershipAgent,
            bindMembershipWriterFence(fence,verify){
                requireMembershipPhase('unused');
                if(membershipWriterFence||closed||!require('./rebuildMembershipWriterFence').validFence(fence)||typeof verify!=='function')
                    throw fail('REBUILD_MEMBERSHIP_AGENT_SEQUENCE');
                membershipWriterFence={fence,verify};
            },
        }),
        ...(authority&&{attest}),
        ...(authority?.unreachable&&{async unreachableExec(command,options,{verify,beforeEffect}={}){
            if(beforeEffect===undefined ? options?.stdin!==undefined
                : typeof beforeEffect!=='function'||typeof options?.stdin!=='string')throw fail('REBUILD_LOCK_LOST');
            const live=()=>{if(mainConnectionIssue())throw fail('REBUILD_L2TP_TRANSPORT_NOT_ATTESTED');};
            const guard=async()=>{
                live();
                await authority.verify();
                if(verify&&await verify()===false)throw fail('REBUILD_LOCK_LOST');
                live();
            };
            await guard();
            if(beforeEffect){await beforeEffect();live();}
            const reply=await execPinned(command,options,beforeEffect?guard:undefined);
            await guard();
            return reply;
        }}),
        ...(authority?.verifyMainBinding&&{openMainWindow:options=>openMainWindow(options),
            openOrdinaryScopedMainWindow:options=>openMainWindow(options,true),openOrdinaryScopedReadWindow}),
        ...(authority?.mainApply&&{mainConnectionIssue,async verifyMainConnection(note){
            const refuse=issue=>{note?.(issue);throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');};
            const initial=mainStateIssue();
            if(initial)refuse(initial);
            try { await authority.verifyMainBinding(); }
            catch(error) { note?.('binding'); throw error; }
            const issue=mainConnectionIssue();
            if(issue)refuse(issue);
            return true;
        }, observeMain,
            ...(!authority.relay&&{async openMembershipWriterFence(verifyOwner){
                const verify=async()=>{
                    if(mainConnectionIssue())throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    await verifyOwner();await authority.verifyMainBinding();
                    return !mainConnectionIssue();
                };
                if(!await verify())throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                return require('./rebuildMembershipWriterFence').openMembershipWriterFence(execPinned,verify);
            }}),
        }),
        ...(authority?.mainApply&&authority.verifyMainBinding&&{readOrdinaryScopedProfile,
            ...(authority.installation&&{readOrdinaryScopedDirectPreimage}),
            async observeOrdinaryScopedPath(command, stdin, rpcTimeout){
                if(stdin===undefined){
                    if(rpcTimeout!==undefined)throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                    return runOrdinaryScopedRead(command,{timeout:12000,maxOutputBytes:65536});
                }
                if(!Buffer.isBuffer(stdin)||stdin.length<65||stdin.length>MAX_MAIN_PROOF_BYTES||
                    !Number.isInteger(rpcTimeout)||rpcTimeout<1||rpcTimeout>SCOPED_PATH_RPC_TIMEOUT_MS)
                    throw fail('REBUILD_MAIN_AUTHORITY_UNPROVED');
                return runOrdinaryScopedRead(command,{timeout:rpcTimeout,maxOutputBytes:65536,stdin});
            },
            ...(authority.relay&&authority.installation&&{readOrdinaryScopedDirectAuthority})}),
        ...(authority?.merged&&{verifyIdentity}),
        ...(authority?.relay&&{observeAccountPorts}),
        readExact:(profile,sha256)=>read(profile,sha256,true),
        ...(accountReceiver&&{observeApplyAccountMap:input=>accountMapRpc(false,input),applyAccountMap:input=>accountMapRpc(true,input)}),
        ...(accountReceiver&&{checkAccountNetwork:()=>relayNetwork('check',undefined,{readOnly:true,account:true})}),
        ...(accountProfiles&&{applyAccountProfiles}),
        ...(accountProfiles&&{async readStockAccountMain(config){
            const bytes=profileBytes(config);
            let sha;
            const observed=await read('main',profileSha256(bytes),true,profileSha256(bytes+'\n'),value=>{sha=value;});
            return {observed,sha};
        }}),
        ...(authority?.installation&&{checkActivation:options=>relayNetwork('check',undefined,options),prepareActivation}),
        readTunnelCertificate:()=>check(READ_CHAIN),verifyTunnelCertificate:input=>check(VERIFY_CHAIN,input)};
    ipv6Readers.set(transport,openIpv6Wire);
    return transport;
}

function createBoundRelayTransport(node,fence,verifyLock,installation,verifyBinding=()=>fence.check(),mainApply=false){
    const {nodeId,host:ip,port,username,sshHostKeySha256,machineId}=fence.binding;
    // Same binding as DIRECT. In list mode, use the operator endpoint and
    // take only authentication material from the corroborating card.
    const target={_id:nodeId,name:nodeId,ip,ssh:{port,username,password:node.ssh.password,privateKey:node.ssh.privateKey}};
    const revalidate=async()=>{if(await verifyLock()===false)throw fail('REBUILD_LOCK_LOST');return verifyBinding();};
    return createTransport(target,undefined,{machineId,installation,merged:fence.merged,mainApply,relay:true,sshOptions:{expectedHostKeySha256:sshHostKeySha256,
        expectedEndpoint:{ip,port,username}},async verify(){await revalidate();},async verifyMainBinding(){
        if(await revalidate()===false)throw fence.merged?identityChanged():fail('REBUILD_L2TP_BINDING_MISMATCH');
    }});
}
function createMainApplyTransport(node,{machineId,sshHostKeySha256},verify){
    const {ip}=node, port=node.ssh?.port||22, username=node.ssh?.username||'root';
    const target={...node,ssh:{...node.ssh,port,username}};
    const sshOptions=sshHostKeySha256===null?undefined:{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}};
    return createTransport(target,undefined,{mainApply:true,machineId,sshOptions,verify,verifyMainBinding:verify});
}
// BRIDGE admission is not an Apply transport. Only the two fixed machine-ID
// reads and verified disposal of their original pinned session are available.
function createBridgeBindingTransport(node,{machineId,sshHostKeySha256},verify){
    const {ip,ssh:{port,username}}=node;
    const NodeSSH=require('./nodeSSH');
    const ssh=new NodeSSH(node,{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}});
    ssh.usePool=false;
    const check=async()=>{if(await verify()!==true)throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');};
    const session=ssh.bridgeBindingSession(CONNECT_TIMEOUT_MS,async()=>{await check();return true;});
    let started=false, attested=false;
    async function readIdentity(){
        const result=await session.readMachineId();
        if(result?.code!==0||result.stderr!==''||![machineId,`${machineId}\n`].includes(result.stdout))
            throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');
    }
    return Object.freeze({
        async attest(){
            if(started)throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');
            started=true;
            await check();
            await session.open();
            await check();
            await readIdentity();
            await check();
            attested=session.verifyConnection();
        },
        async verify(){
            if(!attested)throw fail('REBUILD_BRIDGE_BINDING_UNPROVED');
            session.verifyConnection();
            await check();
            await readIdentity();
            await check();
            return session.verifyConnection();
        },
        close:session.close,
    });
}
function createUnreachableTransport(node,{machineId,sshHostKeySha256},verify,SSH){
    const {ip}=node,port=node.ssh?.port??22,username=node.ssh?.username??'root';
    const target={...node,ssh:{...node.ssh,port,username}};
    const {attest,unreachableExec,close}=createTransport(target,SSH,{unreachable:true,mainApply:true,machineId,verify,
        sshOptions:{expectedHostKeySha256:sshHostKeySha256,expectedEndpoint:{ip,port,username}}});
    return Object.freeze({attest,unreachableExec,close});
}
async function prepareOrdinaryScopedNative(input){
    return require('./rebuildOrdinaryScopedNative').prepareOrdinaryScopedNative(input);
}
module.exports={createTransport,createBoundRelayTransport,createMainApplyTransport,createBridgeBindingTransport,createUnreachableTransport,
    profileBytes,profileSha256,hasAccountMapReceiver,prepareOrdinaryScopedNative,proveIpv6Pair};
