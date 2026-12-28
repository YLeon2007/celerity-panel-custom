"""Ordinary issued-profile join for the separately selected five-only exercise."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import simple_fork_baseline as baseline
from simple_fork_scenario import Flow, FlowRequest, hexstr
from vm_fork_traffic import ADDRESSES, Login
import vm_fork_traffic as traffic
from vm_timing import scaled, environment as timing_env


class Hold(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Hold('FIVE_CLIENT_'+code)


@dataclass(frozen=True, slots=True, repr=False)
class Assignment:
    portal: str
    group: str
    email: str
    uuid: str
    token: str


def applied_login(captured, owner, issued, main_bytes, *, email, expected_uuid):
    """Adapt the ordinary issued URI, not the UUID returned by admin creation."""
    need(type(captured) is baseline.Baseline and captured.snapshot_verified and len(captured.links)==3, 'BASELINE')
    need(type(owner) is baseline.Baseline and captured.plan is owner.plan and
         (captured.apply_operation_id,captured.batch_id) == (owner.apply_operation_id,owner.batch_id) and
         tuple(row[:4] for row in captured.links) == tuple(row[:4] for row in owner.links), 'CHAIN_APPLY')
    p = [row for row in captured.links if row[1]=='P']
    need(len(p)==1 and type(main_bytes) is bytes and 0<len(main_bytes)<=4*1024*1024 and
         sha256(main_bytes).hexdigest()==p[0][4], 'MAIN_PIN')
    need(type(issued) is bytes and 0<len(issued)<4096, 'ISSUED_SIZE')
    try:
        line, = issued.decode('ascii').splitlines()
        need(not any(c.isspace() or ord(c)<32 for c in line), 'ISSUED_URI')
        uri = urlsplit(line)
        q = parse_qs(uri.query, keep_blank_values=True, strict_parsing=True, max_num_fields=3)
        endpoint = ADDRESSES['P']
        need(uri.scheme=='vless' and uri.netloc==f'{uri.username}@{endpoint}:443' and not uri.path and
             uri.hostname==endpoint and uri.password is None and uri.username==expected_uuid and
             baseline.matches(baseline.BOOT,uri.username) and
             q in ({'type':['tcp'],'security':['none']},
                   {'type':['tcp'],'security':['none'],'encryption':['none']}), 'ISSUED_URI')
        login = Login(uri.username,email)
        login.check(traffic.decode(main_bytes))
        return login
    except Hold:
        raise
    except Exception:
        raise Hold('FIVE_CLIENT_ISSUED_TO_MAIN') from None


def native_main(context, session):
    """Same P boot, stock Xray process, MAIN argv and owned 443 listener."""
    end = time.monotonic()+min(scaled(8),context.remaining(),session.check())
    profile = Path('/usr/local/etc/xray/config.json')
    traffic.guest(context.roles['P'],end)
    service = traffic.service('xray.service',end)
    pid = int(service['MainPID'])
    need(pid>1 and service['ActiveState']=='active' and service['SubState']=='running' and
         hexstr(service['InvocationID'],32) and service['InvocationID']!='0'*32, 'MAIN_OWNER')
    epoch = traffic.proc_epoch(pid)
    traffic.binary(pid)
    need(Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0') ==
         [traffic.XRAY.encode(),b'run',b'-config',str(profile).encode(),b''], 'MAIN_OWNER')
    listen = traffic.listeners(pid,{443})
    data, stat = traffic.readfile(profile,4*1024*1024)
    need(traffic.service('xray.service',end)==service and traffic.proc_epoch(pid)==epoch and
         traffic.listeners(pid,{443})==listen, 'MAIN_EPOCH')
    traffic._verify_read(profile,stat,data,4*1024*1024)
    traffic.guest(context.roles['P'],end)
    session.check()
    return data


# Independently join the one ordinary subscriber, its group, and exactly one
# applicable active node. No changes, Xray/agent API, or password projections.
_READ = r'''
const { MongoClient } = require('mongodb');
const {uri, name, member, replica, email} = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
const client = new MongoClient(uri,{retryReads:false,readPreference:'primary',maxPoolSize:2});
(async () => {
  try {
    const db=client.db(name), admin=db.admin();
    const verify = async () => {
      const h=await admin.command({hello:1}), cfg=await admin.command({replSetGetConfig:1,commitmentStatus:true});
      if (!h.isWritablePrimary || h.me!==member || h.primary!==member || h.hosts?.length!==1 ||
          h.hosts[0]!==member || cfg.commitmentStatus!==true || cfg.config?._id!==h.setName ||
          String(cfg.config.settings.replicaSetId)!==replica) throw Error();
    };
    await verify();
    const session=client.startSession({causalConsistency:false});
    let result;
    try {
      session.startTransaction({readConcern:{level:'snapshot'},writeConcern:{w:'majority'}});
      const read=(c,f,p)=>db.collection(c).find(f,{projection:p,session,maxTimeMS:2000,limit:2}).toArray();
      const users=await read('hyusers',{}, {userId:1,enabled:1,groups:1,nodes:1,subscriptionToken:1,xrayUuid:1});
      const [u]=users;
      if (users.length!==1 || u.userId!==email || u.enabled!==true || u.groups?.length!==1 || u.nodes?.length!==0) throw Error();
      const [group]=u.groups;
      const nodes=await read('hynodes',{active:true,groups:group},{_id:1,name:1,ip:1,type:1,cascadeRole:1});
      const [node]=nodes;
      if (nodes.length!==1 || node.name!=='P' || node.ip!=='10.77.57.2' || node.type!=='xray' || node.cascadeRole!=='portal') throw Error();
      result={portal:String(node._id),group:String(group),email,uuid:u.xrayUuid,token:u.subscriptionToken};
      await session.commitTransaction();
    } finally { await session.endSession(); }
    await verify();
    process.stdout.write(JSON.stringify(result));
  } finally { await client.close(); }
})().catch(()=>{process.exitCode=1;});
'''


def majority_reader(runtime, app, env, uid, *, uri, db, replica, email, verify):
    from vm_panel import LO, PORTS
    member = f'{LO}:{PORTS["mongo"]}'
    need(baseline.matches(r'c3_testb_[a-f0-9]{24}',db) and baseline.oid(replica) and
         baseline.matches(r'testb-user-[a-f0-9]{12}',email) and callable(verify) and
         uri==f'mongodb://{member}/{db}?replicaSet=testb_{db.rsplit("_",1)[1]}&w=majority', 'MONGO_SCOPE')
    data=json.dumps({'uri':uri,'name':db,'replica':replica,'member':member,'email':email}).encode()

    def read(timeout):
        verify()
        try:
            args={} if uid is None else {'user':uid,'group':uid,'extra_groups':()}
            result=subprocess.run([runtime/'bin/node','-e',_READ],cwd=app,env={**env,**timing_env()},input=data,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,umask=0o077,**args)
            need(result.returncode==0 and 0<len(result.stdout)<=2048,'MONGO_READ')
            row=traffic.decode(result.stdout)
        except Exception:
            raise Hold('FIVE_CLIENT_MONGO_READ') from None
        verify()
        return row
    return read


def issue(session, owner, captured, assignment, context):
    need(getattr(session,'_simple_fork_captured',None) is captured and type(assignment) is Assignment and
         getattr(session,'_five_owner',None) is owner and captured.plan is owner.plan and
         (captured.apply_operation_id,captured.batch_id) == (owner.apply_operation_id,owner.batch_id) and
         assignment.portal==owner.plan.portal, 'ISSUE_SCOPE')
    try:
        # /topology/deploy does not publish the single-link advisory DTO. The
        # original Apply journal and majority Applied/profile capture are the join.
        read=session.bind_observer(majority_reader,email=assignment.email)
        expected={'portal':assignment.portal,'group':assignment.group,'email':assignment.email,
                  'uuid':assignment.uuid,'token':assignment.token}
        need(read(min(scaled(8),session.check()))==expected,'ASSIGNMENT')
        raw=session.five_read(owner,'subscription',token=assignment.token)
        return applied_login(captured,owner,raw,native_main(context,session),
                             email=assignment.email,expected_uuid=assignment.uuid)
    except Hold:
        raise
    except Exception:
        raise Hold('FIVE_CLIENT_ISSUE') from None


def main_geo_obs(captured, flow, *, remaining, on_hold=lambda _lane: None):
    """Require native attributed traffic from both destinations on distinct nonces."""
    plan=captured.plan
    need(type(captured) is baseline.Baseline and captured.snapshot_verified and
         plan.default_target.host!=plan.geo_target.host,'FLOW_SCOPE')
    choices={'main':('default',plan.default_target,'B'),'geo':('geo',plan.geo_target,'A')}
    flows, refused = {}, False
    for kind,(lane,destination,gateway) in choices.items():
        try:
            nonce=uuid4().hex
            cap=remaining()
            need(type(cap) in (int,float) and 0<cap<=plan.limits.read,'FLOW_BUDGET')
            row=flow(FlowRequest('baseline',lane,destination,nonce),cap)
            need(remaining()>0 and type(row) is Flow and row.nonce==nonce and
                 (row.host,row.tls_sha256,row.path)==(destination.host,destination.tls_sha256,('P','R1',gateway)) and
                 hexstr(row.evidence_sha256,64) and row.evidence_sha256 not in flows.values(),'FLOW_BINDING')
            flows[kind]=row.evidence_sha256
        except Exception:
            refused = True
            on_hold(kind)
    need(not refused,'FLOW_READ_HOLD')
    return flows
