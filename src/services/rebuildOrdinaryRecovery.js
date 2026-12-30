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
    if (action === 'observe' && key === 'stop:FOREIGN_TERMINAL_RECEIPT') return {state,reason};
    if (state === 'stop' && hostStops.has(reason) || (action === 'observe'
        ? allowed.has(key) || state === 'completed' && !!ack : ack === action && !!ack)) return {state,reason};
}

// Confirm the last read in the requesting session, with a shared per-stage
// reservation. The browser cannot supply a stage or an installation identity.
// The host's own exact-selector lock and receipts still fence the remote effect.
function createOrdinaryRecoveryPanel({readStages, claimDispatch, probe, run, idle, unlocked, block=async()=>null, now=Date.now}) {
    const tickets=new Map(), life=120000, limit=2048;
    const sweep = at => {
        for(const [key, entry] of tickets) if(!entry.running && entry.until<=at) tickets.delete(key);
    };
    const ticketKey=(operationId,node)=>JSON.stringify([operationId,node.nodeId,node.stageId,node.authority]);
    const stop=reason=>({state:'stop',reason});
    const unknown=()=>({state:'unknown',reason:'ACTION_OUTCOME_UNKNOWN'});
    const answer=(operationId,id,result)=>({operationId,nodeId:id,...result});
    async function selected(id,binding) {
        const record=await readStages(id,binding);
        const nodes=projectStages(record?.nodes);
        return nodes&&Number.isSafeInteger(record.expiresAt)&&record.expiresAt>now()?{...record,nodes}:null;
    }
    return {
        async inspect(operationId,binding) {
            const record=await selected(operationId,binding);
            if(!record)return null;
            const waiting=record.status==='running'&&record.waitUntil>now();
            const head={operationId,status:record.status??'unknown',...(Number.isSafeInteger(record.updatedAt)&&{updatedAt:record.updatedAt})};
            const obstruction=await block().catch(()=>({reason:'OBSERVATION_UNPROVED'}));
            if(obstruction)return {...head,...(waiting&&{waitUntil:record.waitUntil}),
                ...(Number.isSafeInteger(obstruction.unlockAt)&&{unlockAt:obstruction.unlockAt}),
                nodes:record.nodes.map(({nodeId})=>({nodeId,...stop(obstruction.reason)}))};
            const nodes=await Promise.all(record.nodes.map(async row=>{
                const key=ticketKey(operationId,row), before=tickets.get(key);
                const observedBeforeSend=before?.revision;
                let proof;
                try { proof=await probe(operationId,row); }
                catch { proof=stop('OBSERVATION_UNPROVED'); }
                const result=hostResult('observe',proof)||stop('OBSERVATION_UNPROVED');
                const node={nodeId:row.nodeId,...result};
                const action=allowed.get(pair(result));
                if(waiting&&result.reason==='OBSERVATION_UNPROVED')return {nodeId:row.nodeId,...stop('RUNNING_UNPROVED')};
                if(action&&await unlocked(row.nodeId).catch(()=>false)!==true)
                    return {nodeId:row.nodeId,...stop('WRITER_BUSY')};
                if(action&&record.claimed?.(row.nodeId,action))return {nodeId:row.nodeId,state:'unknown',reason:'ACTION_ALREADY_CLAIMED'};
                const at=now(); sweep(at);
                const entry=tickets.get(key);
                // An older slow GET cannot mint a confirmation across a POST.
                const interveningPost=before?before!==entry||observedBeforeSend!==entry.revision:!!entry?.revision;
                if(!action||at>=record.expiresAt||entry?.running||interveningPost||
                    entry?.spent.has(action))return node;
                if(!entry && tickets.size>=limit)return node;
                const current=entry??{sessions:new Map(),spent:new Set(),revision:0,until:at};
                for(const [session,ticket] of current.sessions)if(ticket.until<=at)current.sessions.delete(session);
                const ticket=current.sessions.get(binding);
                if(ticket?.action===action)return {...node,action,confirmation:ticket.confirmation};
                if(!ticket&&current.sessions.size>=16)return node;
                const confirmation=randomUUID();
                const until=Math.min(at+life,record.expiresAt);
                current.sessions.set(binding,{action,confirmation,until});
                current.until=Math.max(current.until,until);
                tickets.set(key,current);
                return {...node,action,confirmation};
            }));
            return {...head,...(waiting&&nodes.some(node=>['RUNNING_UNPROVED','WRITER_BUSY'].includes(node.reason))&&
                {waitUntil:record.waitUntil}),nodes};
        },
        async act(operationId,binding,id,action,confirmation,verifyAdmin=async()=>true,sessionCurrent=()=>true) {
            const record=await selected(operationId,binding);
            const row=record?.nodes.find(node=>node.nodeId===id);
            if(!row)return null;
            if(record.claimed?.(id,action))return answer(operationId,id,stop('ACTION_ALREADY_CLAIMED'));
            const key=ticketKey(operationId,row), at=now();
            sweep(at);
            const entry=tickets.get(key);
            const ticket=entry?.sessions.get(binding);
            if(!entry||entry.running||entry.spent.has(action)||ticket?.action!==action||ticket.confirmation!==confirmation||
                ticket.until<=at) return answer(operationId,id,stop('CONFIRMATION_STALE'));
            entry.sessions.clear();
            entry.running=true;
            ++entry.revision;
            let sent=false, expired=false, result;
            const verify=async()=>{
                const fresh=await selected(operationId,binding);
                if(!fresh?.nodes.some(next=>ticketKey(operationId,next)===key))
                    throw Object.assign(new Error('OPERATION_MISMATCH'),{code:'OPERATION_MISMATCH'});
                if(await verifyAdmin()!==true)throw new Error('PANEL_SESSION_REQUIRED');
            };
            let reserved=false;
            const reserve=async()=>{
                if(ticket.until<=now())throw Object.assign(new Error('CONFIRMATION_STALE'),{code:'CONFIRMATION_STALE'});
                if(claimDispatch&&await claimDispatch(operationId,row,action,()=>ticket.until>now()&&sessionCurrent()===true)!==true)return false;
                reserved=true;
                return true;
            };
            try {
                result=await idle([id],allowedNow=>run(operationId,row,action,verify,()=>{
                    // SSH opens and reattests before this synchronous stdin gate.
                    // Do not authorize a late write using an expired confirmation.
                    if(ticket.until<=now()){
                        expired=true;
                        throw new Error('CONFIRMATION_STALE');
                    }
                    if(claimDispatch&&!reserved)throw new Error('Unconfirmed dispatch claim');
                    if(sessionCurrent()!==true)throw new Error('PANEL_SESSION_REQUIRED');
                    sent=true;
                },reserve,allowedNow));
                result=result?.state==='stop'&&result.reason==='ACTION_ALREADY_CLAIMED' ? stop(result.reason) : hostResult(action,result);
                if(!result||!sent&&result.state!=='stop')result=sent?unknown():stop('OBSERVATION_UNPROVED');
            } catch(error) {
                result=sent?unknown():stop(expired||error?.code==='CONFIRMATION_STALE'?'CONFIRMATION_STALE':error?.code==='REBUILD_BUSY'?'WRITER_BUSY':
                    error?.code==='OPERATION_MISMATCH'?'OPERATION_MISMATCH':'OBSERVATION_UNPROVED');
            } finally {
                // A lost action response never re-enables its ticket. Known host
                // refusals allow a new read; other fresh phases can be offered.
                if(claimDispatch&&reserved||sent&&result?.state!=='stop') entry.spent.add(action);
                entry.running=false;
                entry.until=entry.spent.size?record.expiresAt:Math.min(now()+life,record.expiresAt);
            }
            return answer(operationId,id,result);
        },
    };
}

module.exports={uuid,nodeId,stageWriters,projectStages,digestBinding,recoveryLimit,actions,hostResult,stateFor,createOrdinaryRecoveryPanel};
