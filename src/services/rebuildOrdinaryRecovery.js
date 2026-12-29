'use strict';

const {createHash,randomUUID}=require('node:crypto');

const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/.test(value);
const digest = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const nodeId = value => typeof value === 'string' && /^[a-f0-9]{24}(?![\s\S])/.test(value);
const recoveryLimit = 16;
const stageWriters = new WeakMap();
const actions = Object.freeze({ observe:'observe-apply-recovery', complete:'complete-apply-recovery',
    restart:'restart-apply-recovery', return:'return-apply-recovery' });
const allowed = new Map([
    ['can-complete:LAUNCH_PROVED','complete'], ['can-restart:MAIN_PREDECESSOR','restart'], ['can-return:EXACT_PREIMAGE','return'],
]);
const acknowledgements = new Map([
    ['completed:APPLIED_LOCALLY','complete'], ['completed:RETURNED_LOCALLY','return'], ['dispatched:RESTART_DISPATCHED','restart'],
]);
const hostStops = new Set(`WRITER_BUSY INSTALLATION_MISMATCH REMOVE_PENDING OUT_OF_SCOPE JOURNAL_GENERATION LEGACY_PENDING
    OPERATION_MISMATCH BOOT_CHANGED JOURNAL_RESIDUE NO_BOUND_OUTCOME POSTIMAGE_CHANGED ACTIVE_BRIDGE_OUT_OF_SCOPE
    ORDINARY_TAIL_UNFENCED PUBLICATION_BOUNDARY_UNPROVED RESTART_OUTCOME_UNKNOWN START_NOT_AFTER_PUBLICATION
    PREIMAGE_CHANGED BRIDGE_UNIT_CHANGED RUNTIME_CHANGED BRIDGE_TRANSITION_UNFENCED OBSERVATION_UNPROVED
    ALREADY_APPLIED PAIR_ALREADY_PUBLISHED MAIN_PREDECESSOR RETURN_NOT_REQUESTED ALREADY_RETURNED RETURNED_LOCALLY
    APPLIED_LOCALLY EXACT_PREIMAGE LAUNCH_PROVED`.split(/\s+/));
const pair = value => `${value.state}:${value.reason}`;
const stateFor = action => [...allowed].find(([, key])=>action===key)?.[0];
const digestBinding = ({binding,listMode,source,generation}, state) => createHash('sha256').update(JSON.stringify([
    'ordinary-apply-recovery-v1',binding.nodeId,binding.host,binding.port,binding.username,binding.machineId,binding.sshHostKeySha256,
    listMode,source,generation,state.rebuildMachineId,state.backupId,state.rebuildInstallToken,
    state.clientCidr,state.tproxyPort,state.fwmark,state.routeTable,
])).digest('hex');

function projectStages(rows) {
    if (!Array.isArray(rows) || !rows.length || rows.length > recoveryLimit) return;
    const nodes = new Set(), stages = new Set(), out = [];
    for (const row of rows) {
        if (!row || Reflect.ownKeys(row).length !== 3 || !nodeId(row.nodeId) || !uuid(row.stageId) || !digest(row.authority) ||
            nodes.has(row.nodeId) || stages.has(row.stageId)) return;
        nodes.add(row.nodeId); stages.add(row.stageId);
        out.push({nodeId:row.nodeId, stageId:row.stageId, authority:row.authority});
    }
    return out;
}

function hostResult(action, value) {
    if (!value || Object.getPrototypeOf(value) !== Object.prototype || Reflect.ownKeys(value).length !== 2 ||
        typeof value.state !== 'string' || typeof value.reason !== 'string') return;
    const { state, reason } = value;
    const key = pair(value), ack = acknowledgements.get(key);
    if (state === 'stop' && hostStops.has(reason) || (action === 'observe'
        ? allowed.has(key) || state === 'completed' && !!ack : ack === action && !!ack)) return {state,reason};
}

// Confirm the last read in this panel process. Both tabs share the same ticket;
// nothing passed by the browser can supply a stage or an installation identity.
// The host's own exact-selector lock and receipts still fence the remote effect.
function createOrdinaryRecoveryPanel({readStages, probe, run, idle, unlocked, now=Date.now}) {
    const tickets=new Map(), life=120000, limit=2048;
    const sweep = at => {
        for(const [key, entry] of tickets) if(!entry.running && entry.until<=at) tickets.delete(key);
    };
    const ticketKey=(operationId,binding,node)=>JSON.stringify([operationId,binding,node.nodeId,node.stageId,node.authority]);
    const stop=reason=>({state:'stop',reason});
    const unknown=()=>({state:'unknown',reason:'ACTION_OUTCOME_UNKNOWN'});
    const answer=(operationId,id,result)=>({operationId,nodeId:id,...result});
    async function selected(id,binding) {
        const record=await readStages(id,binding);
        const nodes=projectStages(record?.nodes);
        return nodes&&Number.isSafeInteger(record.expiresAt)&&record.expiresAt>now()?{nodes,expiresAt:record.expiresAt}:null;
    }
    return {
        async inspect(operationId,binding) {
            const record=await selected(operationId,binding);
            if(!record)return null;
            const nodes=await Promise.all(record.nodes.map(async row=>{
                const key=ticketKey(operationId,binding,row), before=tickets.get(key);
                const observedBeforeSend=before?.revision;
                let proof;
                try { proof=await probe(operationId,row); }
                catch { proof=stop('OBSERVATION_UNPROVED'); }
                const result=hostResult('observe',proof)||stop('OBSERVATION_UNPROVED');
                const node={nodeId:row.nodeId,...result};
                const action=allowed.get(pair(result));
                if(action&&await unlocked(row.nodeId).catch(()=>false)!==true)
                    return {nodeId:row.nodeId,...stop('WRITER_BUSY')};
                const at=now(); sweep(at);
                const entry=tickets.get(key);
                // An older slow GET cannot mint a confirmation across a POST.
                const interveningPost=before?before!==entry||observedBeforeSend!==entry.revision:!!entry?.revision;
                if(!action||at>=record.expiresAt||entry?.running||interveningPost||
                    entry?.spent.has(action))return node;
                if(entry?.action===action&&entry.confirmation&&entry.confirmUntil>at)return {...node,action,confirmation:entry.confirmation};
                if(!entry && tickets.size>=limit)return node;
                const confirmation=randomUUID();
                tickets.set(key,{action,confirmation,spent:entry?.spent??new Set(),revision:entry?.revision??0,
                    until:entry?.spent.size?record.expiresAt:Math.min(at+life,record.expiresAt),
                    confirmUntil:Math.min(at+life,record.expiresAt)});
                return {...node,action,confirmation};
            }));
            return {operationId,status:'unknown',nodes};
        },
        async act(operationId,binding,id,action,confirmation) {
            const record=await selected(operationId,binding);
            const row=record?.nodes.find(node=>node.nodeId===id);
            if(!row)return null;
            const key=ticketKey(operationId,binding,row), at=now();
            sweep(at);
            const entry=tickets.get(key);
            if(!entry||entry.running||entry.spent.has(action)||entry.action!==action||entry.confirmation!==confirmation||
                entry.confirmUntil<=at) return answer(operationId,id,stop('CONFIRMATION_STALE'));
            entry.confirmation=undefined;
            entry.running=true;
            ++entry.revision;
            let sent=false, expired=false, result;
            const verify=async()=>{
                const fresh=await selected(operationId,binding);
                if(!fresh?.nodes.some(next=>ticketKey(operationId,binding,next)===key))
                    throw Object.assign(new Error('OPERATION_MISMATCH'),{code:'OPERATION_MISMATCH'});
            };
            try {
                result=await idle([id],()=>run(operationId,row,action,verify,()=>{
                    // SSH opens and reattests before this synchronous stdin gate.
                    // Do not authorize a late write using an expired confirmation.
                    if(entry.confirmUntil<=now()){
                        expired=true;
                        throw new Error('CONFIRMATION_STALE');
                    }
                    sent=true;
                }));
                result=hostResult(action,result);
                if(!result||!sent&&result.state!=='stop')result=sent?unknown():stop('OBSERVATION_UNPROVED');
            } catch(error) {
                result=sent?unknown():stop(expired?'CONFIRMATION_STALE':error?.code==='REBUILD_BUSY'?'WRITER_BUSY':
                    error?.code==='OPERATION_MISMATCH'?'OPERATION_MISMATCH':'OBSERVATION_UNPROVED');
            } finally {
                // A lost action response never re-enables its ticket. Known host
                // refusals allow a new read; other fresh phases can be offered.
                if(sent && result?.state!=='stop') entry.spent.add(action);
                entry.running=false;
                entry.until=entry.spent.size?record.expiresAt:Math.min(now()+life,record.expiresAt);
            }
            return answer(operationId,id,result);
        },
    };
}

module.exports={uuid,nodeId,stageWriters,projectStages,digestBinding,recoveryLimit,actions,hostResult,stateFor,createOrdinaryRecoveryPanel};
