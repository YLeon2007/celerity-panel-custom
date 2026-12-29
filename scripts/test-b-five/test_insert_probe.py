"""Offline insertion receipts; socket and guest boundaries are modeled."""
from contextlib import nullcontext
import errno
from io import BytesIO
import json
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from simple_fork_baseline import Baseline
import subscriber_flow as sf
import vm_fork_traffic as v
from test_subscriber_native import certificate


NONCE = '1' * 32
PEER = ('10.255.193.22', 39000)
HOST, ADDRESS = v.LANES['default']
LEAF = b'fixture leaf'
DEST = v.Destination(SimpleNamespace(host=HOST, tls_sha256=v.digest(LEAF)), ADDRESS, 24443)


class RpfKernel(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('FIVE_INSERT_RPF_NETNS') == '1', 'requires explicit isolated veth test')
    def test_actual_rp_filter_timeout_and_recovery_without_default_route(self):
        outer = os.environ['FIVE_OUTER_NET']
        self.assertNotEqual(outer,os.readlink('/proc/self/ns/net'))
        self.assertNotEqual(os.environ['FIVE_INSERT_OUTER_USER'],os.readlink('/proc/self/ns/user'))
        ip = '/usr/sbin/ip'
        def cmd(*args):
            return subprocess.check_output([ip,*args],text=True,timeout=3)
        self.assertEqual([x['ifname'] for x in json.loads(cmd('-j','link','show'))],['lo'])
        origin = '''
import select, socket, ssl, subprocess, sys
from subscriber_flow import _head, _request
ip, address, host, port, nonce, cert, key = sys.argv[1:]
print('private',flush=True)
if not select.select([sys.stdin],[],[],5)[0] or sys.stdin.readline() != 'start\\n':
    sys.exit(3)
def net(*argv):
    subprocess.run([ip,*argv],check=True,timeout=2)
net('link','set','ppppeer','up')
net('address','add','10.255.193.21','peer','10.255.193.22/32','dev','ppppeer')
net('address','add',address+'/32','dev','ppppeer')
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert,key)
with socket.socket() as listener:
    listener.bind((address,int(port)))
    listener.listen(2)
    listener.settimeout(6)
    print('listening',flush=True)
    raw,_=listener.accept()
    with raw:
        raw.settimeout(2)
        with ctx.wrap_socket(raw,server_side=True) as conn:
            req=b''
            while not req.endswith(b'\\r\\n\\r\\n') and len(req)<1024:
                b=conn.recv(1024)
                if not b: break
                req+=b
            assert req == _request(host,nonce)
            conn.sendall(_head(nonce)+nonce.encode())
'''
        with tempfile.TemporaryDirectory() as tmp:
            cert,key = certificate(Path(tmp),HOST)
            trust = cert.read_text()
            real_dest = v.Destination(SimpleNamespace(host=HOST,tls_sha256=v.digest(ssl.PEM_cert_to_DER_cert(trust))),
                                      ADDRESS,DEST.port)
            argv = ['/usr/bin/unshare','--net','/usr/bin/python3','-B','-c',origin,ip,ADDRESS,HOST,str(DEST.port),NONCE,cert,key]
            with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as peer:
                try:
                    def ready(word):
                        self.assertTrue(select.select([peer.stdout],[],[],4)[0],word)
                        self.assertEqual(peer.stdout.readline().strip(),word)
                    ready('private')
                    self.assertNotEqual(os.readlink('/proc/self/ns/net'),os.readlink(f'/proc/{peer.pid}/ns/net'))
                    cmd('link','add','ppp0','type','veth','peer','name','ppppeer')
                    cmd('link','set','ppppeer','netns',str(peer.pid))
                    cmd('address','add',PEER[0],'peer','10.255.193.21/32','dev','ppp0')
                    cmd('link','set','ppp0','up')
                    peer.stdin.write('start\n'); peer.stdin.flush()
                    ready('listening')
                    routes = cmd('-4','route','show','table','all')
                    self.assertNotIn('default ',routes)
                    def rpf_count():
                        lines = Path('/proc/net/netstat').read_text().splitlines()
                        headers = next(i for i,row in enumerate(lines) if 'IPReversePathFilter' in row.split())
                        return int(lines[headers+1].split()[lines[headers].split().index('IPReversePathFilter')])
                    paths = {k:Path(f'/proc/sys/net/ipv4/conf/{k}/rp_filter') for k in ('all','ppp0')}
                    for level in (1,2):
                        with self.subTest(rp_filter=level):
                            paths['all'].write_text(f'{level}\n'); paths['ppp0'].write_text('0\n')
                            dropped = rpf_count()
                            trace = sf.ClientTrace()
                            start = time.monotonic()
                            with self.assertRaisesRegex(sf.Refused,'^TEST_SUBSCRIBER_HTTPS_IO$'):
                                sf.ppp_https(real_dest,NONCE,trust,start+.30,trace=trace)
                            self.assertEqual(trace.stage,'ppp-connect')
                            self.assertGreaterEqual(time.monotonic()-start,.25)
                            self.assertGreater(rpf_count(),dropped)
                    paths['ppp0'].write_text('1\n')
                    with patch.object(v,'guest') as fixture_gate:
                        rp = v._ppp_rp_filter({'role':'P'},time.monotonic()+2)
                    self.assertEqual(fixture_gate.call_count,1)
                    self.assertEqual(rp,dict(before=dict(all=2,ppp0=1),after=dict(all=0,ppp0=0)))
                    with socket.socket() as unbound:
                        unbound.settimeout(.25)
                        with self.assertRaises(OSError):
                            unbound.connect(real_dest.endpoint)
                    self.assertEqual(sf.ppp_https(real_dest,NONCE,trust,time.monotonic()+3,trace=sf.ClientTrace()),
                                     real_dest.target.tls_sha256)
                    self.assertEqual(cmd('-4','route','show','table','all'),routes)
                    self.assertEqual(peer.wait(timeout=3),0)
                finally:
                    if peer.poll() is None:
                        peer.kill()
                        peer.wait(timeout=3)


def tcp_info(sent):
    data = bytearray(208)
    struct.pack_into('=Q', data, 200, sent)
    return bytes(data)


class BoundPppTest(unittest.TestCase):
    def dial(self, *, error=None, bind_error=None, connect_error=None, sent=128):
        trace = sf.ClientTrace()
        conn, meter, context, secure = MagicMock(), MagicMock(), Mock(), Mock()
        conn.__enter__.return_value = conn
        conn.getsockname.return_value = PEER
        conn.dup.return_value = meter
        conn.getsockopt.return_value = tcp_info(0)
        meter.getsockopt.return_value = tcp_info(sent)
        conn.setsockopt.side_effect = bind_error
        conn.connect.side_effect = connect_error
        context.wrap_socket.side_effect = error
        context.wrap_socket.return_value = nullcontext(secure)
        secure.getpeercert.return_value = LEAF
        secure.recv.side_effect = [sf._head(NONCE), NONCE.encode()]
        with patch.object(sf.socket, 'socket', return_value=conn) as factory, \
             patch.object(sf.socket, 'create_connection', side_effect=AssertionError('no SOCKS')), \
             patch.object(sf.ssl, 'SSLContext', return_value=context):
            try:
                leaf = sf.ppp_https(DEST, NONCE, 'trust', time.monotonic()+2, trace=trace)
            except sf.Refused:
                leaf = None
        factory.assert_called_once_with(sf.socket.AF_INET, sf.socket.SOCK_STREAM)
        conn.setsockopt.assert_called_once_with(sf.socket.SOL_SOCKET, sf.socket.SO_BINDTODEVICE, b'ppp0\0')
        if bind_error is None:
            conn.connect.assert_called_once_with(DEST.endpoint)
        if bind_error is None and connect_error is None:
            context.wrap_socket.assert_called_once_with(conn, server_hostname=HOST)
        return leaf, trace, secure

    def test_ppp_positive_uses_verified_leaf_and_same_nonce_get(self):
        leaf, trace, secure = self.dial()
        self.assertEqual(leaf, DEST.target.tls_sha256)
        self.assertEqual(trace.source, PEER)
        secure.sendall.assert_called_once_with(sf._request(HOST, NONCE))

    def test_kernel_tls_timeout_requires_measured_payload_after_connect(self):
        leaf, trace, secure = self.dial(error=TimeoutError(errno.ETIMEDOUT, 'kernel timeout'))
        self.assertIsNone(leaf)
        self.assertEqual(trace.refusal, 'timeout')
        self.assertEqual(trace.tls_sent, 128)
        self.assertEqual(trace.source, PEER)
        secure.sendall.assert_not_called()
        for kwargs in ({'error':TimeoutError(errno.ETIMEDOUT,'kernel'), 'sent':0},
                       {'bind_error':TimeoutError(errno.ETIMEDOUT,'bind')},
                       {'connect_error':TimeoutError(errno.ETIMEDOUT,'SYN only')},
                       {'error':sf.ssl.SSLCertVerificationError(1,'certificate')},
                       {'error':OSError(errno.ENETUNREACH,'route')}):
            with self.subTest(kwargs=kwargs):
                self.assertIsNone(self.dial(**kwargs)[1].refusal)

    def test_blocked_default_cannot_use_an_exited_local_socks_child(self):
        child = Mock()
        child.poll.return_value = 1
        reserved = MagicMock()
        reserved.__enter__.return_value = reserved
        reserved.getsockname.return_value = ('127.0.0.1',34567)
        with patch.object(sf.socket,'socket',return_value=reserved), \
             patch.object(sf,'pinned_binary',return_value=nullcontext(None)), \
             patch.object(sf,'_stock_socks_child',return_value=nullcontext(child)), patch.object(sf,'_wait_socks'):
            with self.assertRaisesRegex(sf.Refused,'^TEST_SUBSCRIBER_XRAY_EXIT$'):
                with sf.subscriber('fixture',Mock(config=lambda _port:{}),time.monotonic()+2,check_alive=True):
                    pass


class InsertionProbeTest(unittest.TestCase):
    empty = {'accepted':False,'nonceSeen':False,'receipt':None,'error':None}

    def setUp(self):
        self.wires = [['P','R1',25101,'11111111'],['R1','R2',25105,'22222222'],['R2','B',25104,'33333333']]
        self.end = time.monotonic()+5
        self.saved = []
        self.f = object.__new__(v.Fixture)
        self.f.__dict__.update(exercise='five-insert',bound=False,gate=lambda:10,end=self.end,
                               rows={r:{'role':r,'boot':r} for r in sf.ROLES}, saved=set(),
                               targets={'default':DEST.target},trust='trust',_insert_tproxy=v.TproxyPolicy('10.255.193.0/24',100,100),
                               retain=lambda pin,body:self.saved.append((pin,body)),wires={r:Mock() for r in v.REMOTE})
        baseline = Baseline(SimpleNamespace(primary='a'*24),(),'','','',snapshot_verified=True)
        self.sample = self.f.insertion_probe(baseline,v.Login('unused','test'))
        self.marks = {r:{'epoch':[10+i,'1']} for i,r in enumerate(sf.ROLES)}

    def run_probe(self, lane='ppp', *, blocked=True, finish_b=empty, sent=128, setup_error=False, logs=None):
        self.dest = [ADDRESS,sf.ORIGIN_PORTS.start]
        for role in v.EXIT_ROLES:
            ack = {'ready':NONCE,'target':self.dest,'pid':self.marks[role]['epoch'][0]}
            if not isinstance(self.f.wires[role],v.Wire):
                self.f.wires[role].receive.side_effect = [{'result':ack}, {'result':self.empty} if role=='A' else finish_b]
        conn, meter, tls = MagicMock(), MagicMock(), Mock()
        conn.__enter__.return_value = conn
        conn.getsockname.return_value = PEER if lane=='ppp' else ('127.0.0.1',PEER[1])
        conn.dup.return_value = meter
        before = 0 if lane=='ppp' else 13
        conn.getsockopt.return_value = tcp_info(before)
        meter.getsockopt.return_value = tcp_info(before+sent)
        conn.recv.side_effect = [b'\x05\x00',b'\x05\x00\x00\x01',b'\0'*6]
        if setup_error:
            conn.setsockopt.side_effect = TimeoutError(errno.ETIMEDOUT,'not a payload')
        if blocked:
            tls.wrap_socket.side_effect = TimeoutError(errno.ETIMEDOUT,'kernel TLS timeout')
        else:
            secure = Mock()
            secure.getpeercert.return_value = LEAF
            secure.recv.side_effect = [sf._head(NONCE),NONCE.encode()]
            tls.wrap_socket.return_value = nullcontext(secure)
        if logs is None:
            logs = dict.fromkeys(sf.ROLES,b'')
        clear = {'before':{'all':2,'ppp0':1},'after':{'all':0,'ppp0':0}}
        with patch.object(v.Witness,'_read_marks',return_value=self.marks), \
             patch.object(v.Witness,'_windows',side_effect=[(self.marks,logs),v.Refused('SIMPLE_FORK_TRAFFIC_DEADLINE')]), \
             patch.object(sf.ssl,'SSLContext',return_value=tls), \
             patch.object(sf,'subscriber',return_value=nullcontext(34567)) as socks, \
             patch.object(sf.socket,'create_connection',return_value=nullcontext(conn)), \
             patch.object(sf.socket,'socket',return_value=conn), \
             patch.object(v,'_ppp_rp_filter',return_value=clear,create=True) as rp_filter:
            result = self.sample(self.wires,lane,NONCE,self.end,blocked=blocked)
        self.assertEqual(tls.wrap_socket.call_count,1)
        self.assertEqual(socks.call_count,int(lane=='default'))
        self.assertEqual(rp_filter.call_count,int(lane=='ppp'))
        return result

    def test_blocked_positive_needs_one_attempt_and_two_closed_finish_receipts(self):
        for lane in ('ppp','default'):
            with self.subTest(lane=lane):
                self.setUp()
                path, pin = self.run_probe(lane, finish_b={'result':self.empty})
                self.assertEqual(path, ())
                self.assertEqual(len(self.saved),1)
                self.assertEqual(pin,v.digest(self.saved[0][1]))
                proof = v.decode(self.saved[0][1])
                self.assertEqual(proof['kind'],'five-insert-blocked')
                self.assertEqual(proof['finish'],dict.fromkeys(v.EXIT_ROLES,self.empty))
                self.assertEqual(proof['attempt']['tlsPayloadSent'],128)

    def test_blocked_absence_of_a_complete_reply_is_hold_not_negative_evidence(self):
        error = sf.error_receipt(TimeoutError())
        for args in ({'finish_b':EOFError()}, {'finish_b':{'result':{'accepted':False}}},
                     {'finish_b':{'result':dict(self.empty,error=error)}},
                     {'finish_b':{'result':dict(self.empty,accepted=True)}},
                     {'finish_b':{'result':self.empty},'sent':0},
                     {'finish_b':{'result':self.empty},'setup_error':True}):
            with self.subTest(args=args):
                self.setUp()
                with self.assertRaisesRegex(v.Refused,'^SIMPLE_FORK_TRAFFIC_INSERT_BLOCKED_UNPROVED$'):
                    self.run_probe(**args)
                self.assertEqual(self.saved,[])

    def test_truncated_closed_finish_over_real_wire_is_not_a_negative(self):
        wire = object.__new__(v.Wire)
        wire.role,wire.buf,wire.gate,wire.send = 'B',bytearray(),lambda:None,Mock()
        self.f.wires['B'] = wire
        with os.fdopen(os.memfd_create('test-finish-frame'),'w+b',buffering=0) as frame:
            wire.output = frame
            frame.write(v.encode({'result':{'ready':NONCE,'target':[ADDRESS,24000],'pid':self.marks['B']['epoch'][0]}}))
            frame.write(v.encode({'result':self.empty})[:-1])  # complete JSON without the required LF before EOF
            frame.seek(0)
            with self.assertRaisesRegex(v.Refused,'^SIMPLE_FORK_TRAFFIC_INSERT_BLOCKED_UNPROVED$'):
                self.run_probe()
        self.assertEqual(self.saved,[])

    def ppp_receipts(self, *, direct=False, handoff=True):
        if direct:
            self.wires = [self.wires[0],['R1','B',25102,'22222222']]
        for row in self.marks.values():
            row.update({'out':[],'in':[],'owners':{}})
        for a,b,port,short in self.wires:
            self.marks[a]['in'].append([port,'rebuild-rp-egress-'+short,'0.0.0.0'])
            self.marks[a]['owners'][str(port)] = ['0.0.0.0',50]
            self.marks[b]['out'].append([v.ADDRESSES[a],port,'rebuild-rp-ingress-'+short])
        in_tag = 'relay-l2tp-'+'a'*24 if handoff else 'relay-l2tp-x-'+'a'*24
        ingress = {'relay-l2tp-'+'a'*24:30300, in_tag:30300 if handoff else 32200}
        self.marks['R1']['ppp'] = {'ingress':ingress,'handoff':18700 if handoff else None}
        src = ('127.0.0.1',55555) if handoff else PEER
        def row(peer,target,inp,out):
            return f'from tcp:{peer[0]}:{peer[1]} accepted tcp:{target}:24000 [{inp} -> {out}]\n'.encode()
        r1_egress = 'rebuild-rp-egress-22222222'
        r1_ingress = 'rebuild-relay-ingress'
        primary = row(PEER,ADDRESS,in_tag,'rebuild-l2tp-handoff' if handoff else r1_egress)
        logs = dict(P=b'',R1=primary+(row(src,HOST,r1_ingress,r1_egress) if handoff else b''),A=b'',
                    B=row(src,HOST,'rebuild-rp-ingress-'+('22222222' if direct else '33333333'),'freedom'),
                    R2=b'' if direct else row(src,HOST,'rebuild-rp-ingress-22222222','rebuild-rp-egress-33333333'))
        hit = dict(gateway='B',host=HOST,nonce=NONCE,local=[ADDRESS,24000],peer=[ADDRESS,34567],pid=self.marks['B']['epoch'][0])
        return logs, {'result':dict(self.empty,accepted=True,nonceSeen=True,receipt=hit)}

    def test_ppp_success_joins_exact_source_and_carrier_with_b_origin(self):
        for direct,handoff in ((True,True),(False,True),(False,False)):
            with self.subTest(direct=direct,handoff=handoff):
                self.setUp()
                logs,b = self.ppp_receipts(direct=direct,handoff=handoff)
                path,pin = self.run_probe(blocked=False,finish_b=b,logs=logs)
                self.assertEqual(path,('R1','B') if direct else ('R1','R2','B'))
                self.assertEqual(pin,v.digest(self.saved[0][1]))
                proof = v.decode(self.saved[0][1])
                self.assertEqual(proof['kind'],'five-insert-ppp')
                self.assertEqual(proof['origin'],b['result']['receipt'])
                self.assertEqual(proof['rpFilter']['after'],{'all':0,'ppp0':0})

    def test_b_origin_cannot_replace_fresh_exact_r1_ppp_row(self):
        for change in (lambda r:b'',lambda r:r.replace(ADDRESS.encode(),HOST.encode()),
                       lambda r:r.replace(b':39000',b':39001'),lambda r:r+r,
                       lambda r:r.replace(b'127.0.0.1:55555',b'127.0.0.1:55556')):
            with self.subTest(change=change):
                self.setUp()
                logs,b = self.ppp_receipts()
                logs['R1'] = change(logs['R1'])
                with self.assertRaises(v.Refused):
                    self.run_probe(blocked=False,finish_b=b,logs=logs)
                self.assertEqual(self.saved,[])

    def test_ppp_r1_row_cannot_replace_exact_b_finish(self):
        logs,b = self.ppp_receipts()
        b['result']['receipt']['nonce'] = '2'*32
        with self.assertRaisesRegex(v.Refused,'INSERT_PPP_UNPROVED'):
            self.run_probe(blocked=False,finish_b=b,logs=logs)
        self.assertEqual(self.saved,[])

    def test_no_direct_b_requires_fresh_exact_r1_inventory(self):
        self.wires.append(['R1','A',25103,'44444444'])
        main = {'profile':'1'*64,'epoch':[3,'2'],'unit':{'ActiveState':'active','MainPID':'3'},
                'in':[[25105,'rebuild-rp-egress-22222222','0.0.0.0']],
                'out':[[v.ADDRESSES['P'],25101,'rebuild-rp-ingress-11111111']],
                'refs':['rebuild-rp-conn-22222222','rebuild-rp-dial-11111111',
                        'rebuild-rp-egress-22222222','rebuild-rp-ingress-11111111'], 'owners':{'25105':['0.0.0.0',51]}}
        r1 = {'main':main,'bridge':{}}
        wire = self.f.wires['R1']
        wire.receive.return_value = {'result':r1}
        pin = self.f.insertion_no_direct_b(self.wires,{'R1':r1},self.end)
        self.assertEqual(pin,v.digest(self.saved[0][1]))
        self.assertEqual(v.decode(self.saved[0][1])['kind'],'five-insert-no-direct-b')
        wire.receive.return_value = {'result':dict(r1,main=dict(main,profile='2'*64))}
        with self.assertRaisesRegex(v.Refused,'INSERT_NO_DIRECT_B'):
            self.f.insertion_no_direct_b(self.wires,{'R1':r1},self.end)
        with self.assertRaisesRegex(v.Refused,'INSERT_NO_DIRECT_B'):
            self.f.insertion_no_direct_b([*self.wires,['R1','B',25102,'12345678']],{'R1':r1},self.end)
        main['refs'] += ['rebuild-rp-conn-44444444','rebuild-rp-egress-44444444']
        main['refs'].sort()
        config = {'routing':{'rules':[{'outboundTag':tag} for tag in main['refs']]}}
        self.assertEqual(v.insert_refs(config,'R1',self.wires),main['refs'])
        config['routing']['rules'].append({'outboundTag':'rebuild-rp-egress-12345678'})
        with self.assertRaisesRegex(v.Refused,'INSERT_PROFILE_REFS'):
            v.insert_refs(config,'R1',self.wires)

    def test_r1_ppp_profile_projection_is_opt_in_and_stays_in_window(self):
        initial = {'op':'insert-inventory','ms':100,'wires':self.wires,
                   'l2tpTag':'relay-l2tp-'+'a'*24,
                   'tproxy':{'clientCidr':'10.255.193.0/24','routeTable':100,'fwmark':100}}
        mark = {'op':'mark','ms':100,'wires':self.wires,'ppp':True}
        window = {'op':'window','ms':100}
        close = {'op':'close'}
        for role,ops in (('R1',[initial,mark,window,close]),('R1',[mark]),('R2',[mark])):
            with self.subTest(role=role,armed=initial in ops):
                frame = {'boot':{'role':role,'boot':'b','dmi':'d'},'nonce':NONCE,'lease':3,
                         'exercise':'five-insert','materials':None}
                stdin = SimpleNamespace(buffer=BytesIO(b''.join(v.encode(op) for op in ops)))
                with patch.object(v.sys,'stdin',stdin), patch.object(v.os,'umask'), patch.object(v.signal,'signal'), \
                     patch.object(v.signal,'alarm'), patch.object(v,'guest'), patch.object(v,'insert_inventory'), \
                     patch.object(v,'emit'), patch.object(v,'snapshot',return_value={'offset':0,'ppp':{}}) as snapshot:
                    if initial in ops:
                        v.remote(frame)
                        self.assertEqual([c.kwargs.get('insert_ppp') for c in snapshot.call_args_list],[True,True])
                    else:
                        with self.assertRaises(SystemExit):
                            v.remote(frame)
                        snapshot.assert_not_called()

    def test_r1_ppp_tag_requires_a_real_tproxy_inlet_and_loopback_handoff(self):
        tag = 'relay-l2tp-'+'a'*24
        inlet = {'tag':tag,'port':30300,'listen':'0.0.0.0','protocol':'dokodemo-door',
                 'settings':{'network':'tcp,udp','followRedirect':True},'streamSettings':{'sockopt':{'tproxy':'tproxy'}}}
        handoff = {'tag':'rebuild-relay-ingress','port':18700,'protocol':'socks','listen':'127.0.0.1'}
        outbound = {'tag':'rebuild-l2tp-handoff','protocol':'socks',
                    'settings':{'servers':[{'address':'127.0.0.1','port':18700}]}}
        config = {'inbounds':[inlet,handoff],'outbounds':[outbound]}
        self.assertEqual(v._ppp_profile(config),{'ingress':{tag:30300},'handoff':18700})
        with self.assertRaisesRegex(v.Refused,'INSERT_PPP_INGRESS'):
            v._ppp_profile(dict(config,inbounds=[dict(inlet,protocol='socks'),handoff]))
        with self.assertRaisesRegex(v.Refused,'INSERT_PPP_HANDOFF'):
            v._ppp_profile(dict(config,inbounds=[inlet,dict(handoff,port=18701)]))


class RpFilterTest(unittest.TestCase):
    def check_sample(self, before, after, *, role='P', refuse=None):
        row = {'role':role, 'boot':'1'*36}
        with patch.object(v,'guest') as guest, patch.object(v.Path,'read_bytes',side_effect=[*before,*after]) as read, \
             patch.object(v.Path,'write_bytes',return_value=2,autospec=True) as write:
            if refuse:
                with self.assertRaisesRegex(v.Refused,'^SIMPLE_FORK_TRAFFIC_'+refuse+'$'):
                    v._ppp_rp_filter(row,time.monotonic()+3)
                result = None
            else:
                result = v._ppp_rp_filter(row,time.monotonic()+3)
        return result, guest, read, [tuple(map(str,call.args)) for call in write.call_args_list]

    def test_p_reads_both_operands_and_only_zeroes_nonzero(self):
        result, guest, read, writes = self.check_sample((b'0\n',b'2\n'),(b'0\n',b'0\n'))
        self.assertEqual(result,{'before':{'all':0,'ppp0':2},'after':{'all':0,'ppp0':0}})
        self.assertGreaterEqual(guest.call_count,1)
        self.assertEqual(read.call_count,4)
        self.assertEqual(writes,[('/proc/sys/net/ipv4/conf/ppp0/rp_filter', "b'0\\n'")])

    def test_nonzero_readback_and_unqualified_r1_refuse(self):
        self.check_sample((b'1\n',b'2\n'),(b'0\n',b'1\n'),refuse='INSERT_PPP_RP_FILTER')
        _, guest, read, writes = self.check_sample((),(),role='R1',refuse='INSERT_PPP_GUEST')
        guest.assert_not_called()
        read.assert_not_called()
        self.assertEqual(writes,[])

    def test_no_write_if_both_zero_or_operand_invalid(self):
        _,_,read,writes = self.check_sample((b'0\n',b'0\n'),(b'0\n',b'0\n'))
        self.assertEqual(read.call_count,4)
        self.assertEqual(writes,[])
        _,_,_,writes = self.check_sample((b'2\n',b'9\n'),(),refuse='INSERT_PPP_RP_FILTER')
        self.assertEqual(writes,[])