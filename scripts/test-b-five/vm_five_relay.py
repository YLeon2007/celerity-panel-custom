"""Disposable R1 CHAP/census adapter, scoped by the original five PPP owner."""
import base64
from html.parser import HTMLParser
import json
import re
import shlex
import time
from uuid import uuid4

import vm_fork_ppp as ppp
from vm_timing import embed, scaled

FIVE_CHAP_MARKERS = (b'# BEGIN CELERITY MANAGED L2TP USERS', b'# END CELERITY MANAGED L2TP USERS')
FIVE_CHAP_OLD = b'\n'.join((FIVE_CHAP_MARKERS[0],b'# dormant TEST B five fixture',FIVE_CHAP_MARKERS[1],b''))
PPP_HEADER = (b'PPPoL2TP driver info, V2.0\nTUNNEL name, user-data-ok session-count\n'
              b' debug tx-pkts/bytes/errs rx-pkts/bytes/errs\n'
              b'  SESSION name, addr/port src-tid/sid dest-tid/sid state user-data-ok\n'
              b'   mtu/mru/rcvseq/sendseq/lns debug reorderto\n'
              b'   nr/ns tx-pkts/bytes/errs rx-pkts/bytes/errs\n')

# Original pinned TEST SSH/boot/machine fence. CHAP bytes stay in P memory;
# the actor does not return the manifest, PSK or any other file.
_R1 = ppp._R1_IDENTITY + f'old_pair={FIVE_CHAP_OLD!r}\nppp_header={PPP_HEADER!r}\n' + r'''
import base64,re
kind,machine,pin = sys.argv[4:7]
assert len(sys.argv)==7 and Path('/etc/machine-id').read_text().strip()==machine
def generation(s):
    return s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns,s.st_mtime_ns
def stable(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        assert stat.S_ISREG(s.st_mode) and s.st_nlink==1 and (stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)==(0o600,0,0)
        assert s.st_size<=maximum
        data=f.read(maximum+1)
        assert len(data)==s.st_size and generation(path.lstat())==generation(os.fstat(f.fileno()))==generation(s)
    return data,s
def bounded(path,n):
    with open(path,'rb') as f: return f.read(n+1)
def run(*args):
    return subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          timeout=scaled(3),check=True).stdout
if kind in ('zero','ppp-links'):
    def ppp_links():
        links=json.loads(run('/usr/sbin/ip','-j','-details','link','show'))
        assert type(links) is list and len(links)<=64 and all(type(row['link_type']) is str for row in links)
        assert any(row['link_type']=='loopback' for row in links)
        return sorted(row['ifindex'] for row in links if row['link_type']=='ppp')
    if kind=='zero':
        def zero():
            return (ppp_links()==[] and bounded('/proc/self/net/pppol2tp',65536)==ppp_header and
                    run('/usr/sbin/ip','xfrm','state','list','nokeys')==b'')
        result={'empty':zero() and zero()}
    else:
        indices=ppp_links()
        assert indices==ppp_links()
        result={'indices':indices}
else:
    path=Path('/etc/ppp/chap-secrets')
    data,s=stable(path,16384)
    if kind=='seed':
        assert all(not line.strip() or line.lstrip().startswith(b'#') for line in data.splitlines())
        assert all(m not in data for m in old_pair.splitlines()[::2])
        added=(b'\n' if data and not data.endswith(b'\n') else b'')+old_pair
        fd=os.open(path,os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'wb',buffering=0) as f:
            assert generation(os.fstat(f.fileno()))==generation(s)==generation(path.lstat())
            assert f.write(added)==len(added)
            os.fsync(f.fileno())
        now,ss=stable(path,16384)
        assert os.path.samestat(s,ss) and now==data+added
        data=now
    result={'sample':base64.b64encode(data).decode('ascii')}
    if kind=='installed':
        assert re.fullmatch('[0-9a-f]{32}',pin)
        folder=Path('/var/lib/celerity-rebuild-l2tp-direct')/pin
        for d in (folder.parent,folder):
            s=d.lstat()
            assert stat.S_ISDIR(s.st_mode) and (stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)==(0o700,0,0)
        raw,_=stable(folder/'manifest.json',33554432)
        doc=json.loads(raw)
        before=doc['before']['files']['chap']; after=doc['after']['chap']
        assert doc['phase']=='installed' and doc['backupId']==pin and doc['before']['boot']==boot and doc['machineId']==machine
        assert (before['mode'],before.get('uid',0),before['gid'])==(0o600,0,0)
        assert (after['mode'],after.get('uid',0),after['gid'])==(0o600,0,0)
        result['matchesAfter']=hashlib.sha256(data).hexdigest()==after['data']
        result['preimage']=before['data']
assert Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot
print(json.dumps(dict(nonce=nonce,boot=boot,**result)))
'''


def r1(prep, deadline, gate, binding, kind, *, pin='-'):
    ppp.need(kind in ('seed','installed','chap','zero','ppp-links') and
             ppp.stock.literal(r'[a-f0-9]{32}',binding['machineId']), 'FIVE_R1_SCOPE')
    gate()
    nonce=uuid4().hex
    args=shlex.join(['/usr/bin/env',f'TCG_SLOWDOWN={scaled(1)}','/usr/bin/python3','-IBu','-c',
                     embed(_R1.encode()).decode(),nonce,prep.r_boot,prep.r_dmi,kind,binding['machineId'],pin])
    row=json.loads(ppp._native(deadline,20,*ppp.vm_guest.ssh_argv('R1'),'exec '+args,env=ppp.vm_guest.ENV))
    gate()
    keys={'zero':{'empty'},'ppp-links':{'indices'},'installed':{'sample','preimage','matchesAfter'}}.get(kind,{'sample'})
    ppp.need(type(row) is dict and row.keys()==keys|{'nonce','boot'} and row['nonce']==nonce and row['boot']==prep.r_boot,
             'FIVE_R1_REPLY')
    if kind=='zero':
        ppp.need(type(row['empty']) is bool,'FIVE_R1_ZERO')
        return (prep.r_boot,()) if row['empty'] else None
    if kind=='ppp-links':
        indices=row['indices']
        ppp.need(type(indices) is list and len(indices)==1 and type(indices[0]) is int and
                 0<indices[0]<=2**31-1,'FIVE_R1_PPP_ROSTER')
        return indices[0]
    sample=(base64.b64decode(row['sample'],validate=True),(0o600,0,0))
    if kind=='installed':
        ppp.need(row['matchesAfter'] is True,'FIVE_CHAP_MANIFEST_AFTER')
        return sample,base64.b64decode(row['preimage'],validate=True)
    return sample


def _five_census(session, owner, boot, sample, expected, *, timeout=None):
    from acceptance_170 import check_ppp_reply
    first=sample()
    ppp.need(first is not None and first[0]==boot and len(first[1])==expected,'FIVE_CENSUS_OPEN')
    reply=session.five_read(owner,'census',timeout=timeout)
    last=sample()
    ppp.need(last is not None and last[0]==boot and check_ppp_reply(owner.plan.primary,first,last,reply)==expected,
             'FIVE_CENSUS_CLOSE')
    return expected


def chap_rows(old, sample):
    begin,end=FIVE_CHAP_MARKERS
    data,meta=sample
    prefix=old+b'\n'+begin+b'\n'
    ppp.need(meta==(0o600,0,0) and data.startswith(prefix) and data.endswith(end+b'\n'),'FIVE_CHAP_LAYOUT')
    lines=data[len(prefix):-len(end)-1].splitlines(keepends=True)
    rows={}
    for line in lines:
        m=re.fullmatch(rb'"([A-Za-z0-9._@-]+)" l2tpd "(?:[^"\\\r\n]|\\["\\])+" ([0-9.]+)\n',line)
        ppp.need(m is not None and m[1] not in rows,'FIVE_CHAP_ROW')
        rows[m[1]]=(line,m[2])
    return rows


def _five_chap_join(old, before, after, removed, password, local, default):
    from acceptance_170 import check_chap_lifecycle
    before_rows,after_rows=(chap_rows(old,sample) for sample in (before,after))
    bootstrap,login=b'relay-bootstrap',ppp.LOGIN.encode()
    fixture_row=f'"{ppp.LOGIN}" l2tpd "{password}" {local}\n'.encode()
    ppp.need(before_rows.keys()=={bootstrap,login} and before_rows[login]==(fixture_row,local.encode()) and
             before_rows[bootstrap][1]==default.encode() and after_rows=={bootstrap:before_rows[bootstrap]},
             'FIVE_CHAP_DISABLE')
    return check_chap_lifecycle(old,before,after,removed)


def _five_remove_ticket(raw,node):
    class Form(HTMLParser):
        active=False
        count=0
        def handle_starttag(self,tag,attrs):
            fields=dict(attrs)
            if tag=='form' and 'data-l2tp-remove' in fields:
                ppp.need(not self.active and len(fields)==len(attrs) and fields['data-l2tp-remove'] is None and
                         fields.get('action')==ppp.RELAY_ROUTE.format(node=node)+'/remove' and
                         fields.get('method')=='POST' and fields.get('data-node-id')==node,'FIVE_REMOVE_FORM')
                self.count+=1
                self.active=True
            if self.active and tag=='input' and fields.get('name')=='ticket':
                ppp.need(len(fields)==len(attrs) and fields.get('type')=='hidden' and ppp.stock.literal(ppp.HEX64,fields.get('value')),
                         'FIVE_REMOVE_TICKET')
                self.tickets.append(fields['value'])
        def handle_endtag(self,tag):
            if tag=='form':
                self.active=False
    form=Form()
    form.tickets=[]
    form.feed(raw.decode('utf-8'))
    form.close()
    ppp.need(not form.active and form.count==1 and len(form.tickets)==1,'FIVE_REMOVE_PREVIEW')
    return form.tickets[0]


class Lifecycle:
    """One guest epoch; no replay, recovery, global cleanup, or second LAC."""
    def __init__(self,session,owner,prep,binding,deadline,gate,readback,record):
        self.session,self.owner,self.prep,self.binding=session,owner,prep,binding
        self.deadline,self.gate,self.readback,self.record=deadline,gate,readback,record
        self.node=binding['nodeId']
        self.stage='opening'

    def left(self,cap):
        self.gate()
        return min(ppp._remaining(self.deadline,cap),self.session.check())

    def read(self,timeout=None):
        cap=self.left(8)
        data=self.readback(cap if timeout is None else min(cap,timeout))
        self.gate()
        ppp.need(type(data) is dict and data.keys()=={'cards','grants','states','accounts','locks','pending','installPin','retired'}
                 and data['cards']==[self.binding] and type(data['locks']) is int and data['locks']==0 and
                 type(data['pending']) is int and data['pending']==0 and type(data['retired']) is bool,'FIVE_MAJORITY')
        return data

    def standard_read(self,timeout):
        return {k:v for k,v in self.read(timeout).items() if k not in ('installPin','retired')}

    def target(self,kind,**kwargs):
        return r1(self.prep,self.deadline,self.gate,self.binding,kind,**kwargs)

    def seed(self):
        ppp.need(self.stage=='opening','FIVE_SEED_STAGE')
        self.stage='seed-spent'
        self.old=r1(self.prep,self.deadline,self.gate,self.binding,'seed')[0]
        ppp.need(self.target('chap')==(self.old,(0o600,0,0)) and self.old.endswith(FIVE_CHAP_OLD),'FIVE_CHAP_SEED')

    def installed(self,state,default):
        ppp.need(self.stage=='seed-spent','FIVE_INSTALL_STAGE')
        snap=self.read()
        ppp.need(snap['states']==[state] and ppp.stock.literal(r'[a-f0-9]{32}',snap['installPin']) and
                 snap['grants']==[self.binding],'FIVE_INSTALL_PIN')
        self.state,self.default,self.pin=state,default,snap['installPin']
        sample,preimage=self.target('installed',pin=self.pin)
        self.bootstrap=chap_rows(self.old,sample)
        ppp.need(preimage==self.old and self.bootstrap.keys()=={b'relay-bootstrap'} and
                 self.bootstrap[b'relay-bootstrap'][1]==default.encode(),'FIVE_CHAP_MANIFEST')
        self.stage='installed'
        self.record({'kind':'five-chap-install-preimage-joined','nodeId':self.node})

    def before_dial(self,password,local):
        ppp.need(self.stage=='installed','FIVE_DIAL_STAGE')
        self.before=self.target('chap')
        login=ppp.LOGIN.encode()
        self.enabled={**self.bootstrap,login:(f'"{ppp.LOGIN}" l2tpd "{password}" {local}\n'.encode(),local.encode())}
        ppp.need(chap_rows(self.old,self.before)==self.enabled,'FIVE_CHAP_ACCOUNT_CREATED')
        _five_census(self.session,self.owner,self.prep.r_boot,lambda:self.target('zero'),0,timeout=self.left(30))
        self.stage='zero'
        self.record({'kind':'five-ppp-census','phase':'zero','nodeId':self.node,'boot':self.prep.r_boot,'activeSessions':0})

    def one(self,window,check):
        ppp.need(self.stage=='zero','FIVE_CENSUS_STAGE')
        names=iter(('census-before','census-after'))
        def sample():
            check()
            frame=window.checkpoint(next(names))
            identity=frame['identity']
            ppp.need(self.target('ppp-links')==identity['ifindex'],'FIVE_R1_PPP_ROSTER')
            row=(identity['ifindex'],*identity['l2tp']['ids'][:2])
            return frame['boot'],(row,)
        _five_census(self.session,self.owner,self.prep.r_boot,sample,1,timeout=self.left(30))
        self.stage='one'
        self.record({'kind':'five-ppp-census','phase':'one','nodeId':self.node,'boot':self.prep.r_boot,'activeSessions':1})

    def finish(self,password,local):
        ppp.need(self.stage=='one','FIVE_REMOVE_STAGE')
        # Only this already-owned LAC was closed. Observe R1 PPP/IPsec drain;
        # never force-stop R1 or ask the stock writer to repair anything.
        self.stage='finish-spent'
        cutoff=min(self.deadline,time.monotonic()+scaled(24))
        ppp._wait(cutoff,self.gate,lambda:r1(self.prep,cutoff,self.gate,self.binding,'zero'),bool)
        _five_census(self.session,self.owner,self.prep.r_boot,lambda:self.target('zero'),0,timeout=self.left(30))
        data=self.read()
        ppp.need(data['grants']==[self.binding] and data['states']==[self.state] and data['installPin']==self.pin and
                 len(data['accounts'])==2 and chap_rows(self.old,self.target('chap'))==self.enabled,'FIVE_DISABLE_PREIMAGE')
        enabled={row['login']:row for row in data['accounts']}
        ppp.need(enabled.keys()=={'relay-bootstrap',ppp.LOGIN},'FIVE_DISABLE_ACCOUNTS')
        disabled={**enabled,ppp.LOGIN:{**enabled[ppp.LOGIN],'enabled':False}}
        reply=self.session.request('POST',ppp.PREFIX+'/l2tp/accounts/disable',expect=200,
                                   json_body={'login':ppp.LOGIN},timeout=self.left(75))
        ppp.need(reply=={'executionMode':'rebuild','status':'disabled','login':ppp.LOGIN,'relayCount':1,'sessionsTerminated':0} and
                 all(type(reply[k]) is int for k in ('relayCount','sessionsTerminated')),'FIVE_DISABLE_ACK')
        projected=self.read()
        after=self.target('chap')
        ppp.need(projected['grants']==[self.binding] and projected['states']==[self.state] and projected['installPin']==self.pin and
                 len(projected['accounts'])==2 and {r['login']:r for r in projected['accounts']}==disabled and
                 chap_rows(self.old,after)==self.bootstrap,'FIVE_DISABLE_POSTIMAGE')
        ticket=_five_remove_ticket(self.session.five_read(self.owner,'remove-preview',timeout=self.left(30)),self.node)
        path=ppp.RELAY_ROUTE.format(node=self.node)+'/remove'
        result=self.session.request('POST',path,expect=200,json_body={'decision':'confirm','ticket':ticket},timeout=self.left(150))
        ppp.need(result=={'executionMode':'rebuild','status':'not_installed','nodeId':self.node}, 'FIVE_REMOVE_ACK')
        del ticket
        gone=self.read()
        ppp.need(gone['retired'] is True and gone['grants']==[self.binding] and gone['installPin'] is None and
                 gone['accounts']==[] and len(gone['states'])==1 and gone['states'][0]['node']==self.node,'FIVE_REMOVE_MAJORITY')
        proof=_five_chap_join(self.old,self.before,after,self.target('chap'),password,local,self.default)
        ppp._r1_read(self.prep,self.deadline,installed=False)
        self.record({'kind':'five-chap-complete','nodeId':self.node,**proof})
