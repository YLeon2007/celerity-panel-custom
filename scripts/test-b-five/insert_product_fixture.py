"""An offline boundary model. Profile bytes come only from the product composer."""
from contextlib import ExitStack, nullcontext
from functools import lru_cache
import json
import os
from pathlib import PurePath, Path
import subprocess
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import vm_fork_traffic as traffic
import subscriber_flow as sf
from simple_fork_baseline import Baseline


@lru_cache(maxsize=24)
def _profiles(cards, wires):
    command = [os.environ.get('FIVE_FIXTURE_NODE','node'), str(Path(__file__).with_name('insert_product_profiles.cjs'))]
    [profiles] = json.loads(subprocess.check_output(command,
        input=json.dumps([dict(cards=dict(cards),wires=wires)]).encode(), timeout=10))
    return profiles


def profile_bytes(cards, wires):
    return _profiles(tuple(sorted(cards.items())), tuple(map(tuple,wires)))


def profiles(cards, wires):
    return {role:{slot:traffic.decode(raw) for slot,raw in pair.items()}
            for role,pair in profile_bytes(cards,wires).items()}


def role_inventory(role, wires, pair, *, r1_id, deadline=None):
    """Run the worker's inventory, mocking only OS files and runtime observations."""
    units = ('xray','xray-bridge')
    active = units[role in ('A','B')]
    pid = 100 + list(traffic.ADDRESSES).index(role)
    argv = (traffic.XRAY+'\0run\0-config\0/usr/local/etc/'+active+'/config.json\0').encode()
    raw = {u:pair[s].encode('utf-8') for u,s in zip(units,('main','bridge'))}
    def service(unit, *_args, **_kwargs):
        up = unit==active+'.service'
        return dict(ActiveState='active' if up else 'inactive',SubState='running' if up else 'dead',
                    MainPID=str(pid if up else 0),InvocationID=f'{pid:032x}' if up else '')
    def readfile(path, _cap):
        return raw[PurePath(path).parent.name], None
    # Independently model the kernel bind table from the fixture's wire roster.
    binds = {p:['::',100_000+p] for source,_,p,_ in wires if source==role}
    def read(path):
        if path==Path(f'/proc/{pid}/cmdline'):
            return argv
        raise AssertionError('unexpected native path')
    with ExitStack() as stack:
        for attr, fn in dict(service=service, readfile=readfile, _verify_read=lambda *_:None,
                             proc_epoch=lambda _:[pid,'123'], binary=lambda *_:None,
                             listeners=lambda actual,ports: {str(p):binds[p] for p in ports} if actual==pid else {},
                             listener_rows=lambda ports: {p:[binds[p]] for p in ports if p in binds}).items():
            stack.enter_context(patch.object(traffic,attr,fn))
        stack.enter_context(patch.object(Path,'read_bytes',read))
        return traffic.insert_inventory(role,wires,deadline or time.monotonic()+10,
                                        l2tp_tag='relay-l2tp-'+r1_id if role=='R1' else None)


def inventory(cards,wires):
    image = profile_bytes(cards,wires)
    return {r:role_inventory(r,wires,image[r],r1_id=cards['R1']) for r in cards}


class ProductProbes:
    """Stock observer over modeled TLS/socket/log I/O tied to generated rules.

    This is not a general Xray interpreter. Project only the stock selected
    policy, named reverse connector and freedom; unknown exits fail the test.
    """
    def __init__(self, cards, roles, retain, end):
        self.cards = cards
        f = self.fixture = object.__new__(traffic.Fixture)
        f.__dict__.update(exercise='five-insert',bound=False,gate=lambda:600,end=end,
            rows=roles,saved=set(),targets={k:SimpleNamespace(host=h,tls_sha256='1'*64)
            for k,(h,_) in traffic.LANES.items()},trust='unused',retain=retain,
            managed_updates=False,wires={r:Mock() for r in traffic.REMOTE})
        f._insert_tproxy = traffic.TproxyPolicy('10.255.193.0/24',100,100)
        self.sample = f.insertion_probe(Baseline(SimpleNamespace(primary=cards['R1']),(),'', '', '',
            snapshot_verified=True),traffic.Login('unused','fixture'))
        self.cut = False

    def no_direct(self, wires, image, end):
        reply = self.fixture.wires['R1'].receive
        reply.side_effect = lambda *_: {'result':role_inventory('R1',wires,profile_bytes(self.cards,wires)['R1'],
                                                                r1_id=self.cards['R1'])}
        return self.fixture.insertion_no_direct_b(wires,image,end)

    def __call__(self,wires,lane,nonce,end,*,blocked):
        config = profiles(self.cards,wires)
        native = inventory(self.cards,wires)
        active = lambda r: 'bridge' if r in traffic.EXIT_ROLES else 'main'
        marks = {r:dict(native[r][active(r)]) for r in native}
        is_ppp = lane=='ppp'
        r1 = config['R1']['main']
        if is_ppp:
            marks['R1']['ppp'] = traffic._ppp_profile(r1)
        role = 'R1' if is_ppp else 'P'
        inbound = 'vless-in'
        target = 'geo' if lane=='geo' else 'default'
        host,addr = traffic.LANES[target]
        route_host = 'geo.example.invalid' if target=='geo' else host
        peer = ('127.0.0.1',30333)
        source = ('10.255.193.22',30334) if is_ppp else peer
        logs = {r:b'' for r in self.cards}
        seen = set()
        def log(r, src, destination, tag, out):
            logs[r] += f'from tcp:{src[0]}:{src[1]} accepted tcp:{destination}:{{port}} [{tag} -> {out}]\n'.encode()
        if is_ppp:
            tag = 'relay-l2tp-'+self.cards['R1']
            ppp_rules = [r['outboundTag'] for r in r1['routing']['rules'] if r.get('inboundTag')==[tag]
                         and set(r)=={'type','inboundTag','outboundTag'}]
            assert ppp_rules==['rebuild-l2tp-handoff']
            inbound = traffic.L2TP_HANDOFF
            log(role,source,addr,tag,ppp_rules[0])
        hit = None
        while role not in seen:
            seen.add(role)
            cfg = config[role][active(role)]
            if role in traffic.EXIT_ROLES:
                routes = [r['outboundTag'] for r in cfg['routing']['rules'] if inbound in r.get('inboundTag',[]) and
                          set(r)=={'type','inboundTag','outboundTag'}]
                assert routes==['freedom'] and [r.get('protocol') for r in cfg['outbounds'] if r.get('tag')=='freedom']==['freedom']
                log(role,peer,host,inbound,'freedom')
                hit = role
                break
            rules = [r for r in cfg['routing']['rules'] if inbound in r.get('inboundTag',[]) and
                     r.get('ruleTag','').startswith('rebuild-policy-') and
                     (r['ruleTag']=='rebuild-policy-default' or r.get('domain')==['full:'+route_host])]
            chosen = rules[0]['outboundTag']
            log(role,peer,host,inbound,chosen)
            port, = [p for p,tag,_ in marks[role]['in'] if tag==chosen]
            _, next_role, _, _ = next(w for w in wires if w[:1]==[role] and w[2]==port)
            if self.cut and (role,next_role)==('R1','R2'):
                break
            inbound = traffic.edge(marks,next_role,role)[2]
            role = next_role
        assert (hit is None)==blocked, 'the selected product route must explain the modeled outcome'

        def exchange(op,_end,validate,**_opts):
            port = self.port
            if op=='arm':
                return {r:(validate(r,dict(ready=nonce,target=[addr,port],pid=marks[r]['epoch'][0])),None)
                        for r in traffic.EXIT_ROLES}
            rows = {}
            for r in traffic.EXIT_ROLES:
                found = r==hit
                receipt = dict(gateway=r,host=host,nonce=nonce,local=[addr,port],peer=[addr,32999],pid=marks[r]['epoch'][0])
                row = dict(accepted=found,nonceSeen=found,receipt=receipt if found else None,error=None)
                rows[r] = (validate(r,row),None)
            return rows

        def destination(_self,lane,target):
            self.port = next(iter(sf.ORIGIN_PORTS)) + len(self.fixture.saved) % len(sf.ORIGIN_PORTS)
            return traffic.Destination(target,traffic.LANES[lane][1],self.port)

        def https(*_args,trace,**_kwargs):
            trace.source = source
            if hit is None:
                trace.stage,trace._tls_baseline,trace._tls_failure = 'tls',0,'timeout'
                trace.tcp = dict(sent=512,received=0)
                raise sf.Refused('TEST_SUBSCRIBER_HTTPS_IO')
            return '1'*64

        def windows(*_args):
            return marks,{r:line.replace(b'{port}',str(self.port).encode()) for r,line in logs.items()}

        with patch.object(traffic.Witness,'_read_marks',return_value=marks), \
             patch.object(traffic.Witness,'_destination',destination), \
             patch.object(traffic.Witness,'_exchange_origins',side_effect=exchange), \
             patch.object(traffic.Witness,'_windows',side_effect=windows), \
             patch.object(sf,'subscriber',return_value=nullcontext(30300)), \
             patch.object(sf,'https',https), patch.object(sf,'ppp_https',https), \
             patch.object(traffic,'_ppp_rp_filter',return_value=dict.fromkeys(('before','after'),dict(all=0,ppp0=0))):
            return self.sample(wires,lane,nonce,end,blocked=blocked)
