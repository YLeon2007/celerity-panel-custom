"""TEST witness contracts plus opt-in native controls; no VM launches."""
import asyncio
from contextlib import ExitStack, nullcontext
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4
import zipfile


import vm_fork_traffic as v
import subscriber_flow as sf
import test_subscriber_native as donor

HERE=Path(__file__).resolve().parent


class Contracts(unittest.TestCase):
    installed = {'clientCidr':'10.255.193.0/24','fwmark':115,'routeTable':144}

    def test_r2_card_profile_reads_exact_stock_pair_without_exposing_bytes(self):
        initial = {'inbounds':[{'tag':'fixture-only','settings':{'marker':'fixture-private'}},{'tag':'API_INBOUND'}],
                   'outbounds':[{'tag':'direct','protocol':'freedom'},{'tag':'block','protocol':'blackhole'}],
                   'routing':{'rules':[]}}
        normalized = {**initial, 'outbounds':initial['outbounds'][1:], 'routing':{'rules':[
            {'type':'field','ruleTag':'rebuild-policy-default','inboundTag':['fixture-only'],'outboundTag':'block'}]}}
        unit = (b'Id=xray-bridge.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\n'
                b'MainPID=0\nJob=0\nFragmentPath=\nDropInPaths=\n')
        row = {'role':'R2','boot':'12345678-1234-4234-8234-123456789abc',
               'dmi':'22345678-1234-4234-8234-123456789abc'}
        with tempfile.TemporaryDirectory(prefix='reserve-profile-') as scratch:
            main = Path(scratch)/'main.json'
            bridge = Path(scratch)/'new-unit'/'config.json'
            main.write_text(json.dumps(initial,indent=2))
            end = time.monotonic()+5
            with patch.object(v,'RESERVE_MAIN',main), patch.object(v,'RESERVE_BRIDGE',bridge), \
                 patch.object(v,'run',return_value=SimpleNamespace(stdout=unit)) as command:
                before, observed = v.reserve_profile_sample(row,'before',end)
                self.assertIsNone(observed['bridgeSha256'])
                self.assertFalse(bridge.exists())
                self.assertNotIn('fixture-private', json.dumps(observed))
                bridge.parent.mkdir()
                bridge.write_bytes(v.EMPTY_BRIDGE)
                for data, change in ((initial,'unchanged'), (normalized,'replace')):
                    main.write_bytes(v.encode(data))
                    _, post = v.reserve_profile_sample(row,'after',end,before)
                    self.assertEqual(post['mainChange'],change)
                    self.assertEqual(post['mainSha256'],v.digest(main.read_bytes()))
                    self.assertEqual(post['bridgeSha256'],v.digest(bridge.read_bytes()))
                    self.assertTrue(post['bridgeInactive'])
                    self.assertNotIn('fixture-private', json.dumps(post))
                self.assertTrue(all(call.args[0][:3] == ['/usr/bin/systemctl','show','--all'] and
                                    call.args[0][-1] == 'xray-bridge.service' for call in command.call_args_list))
                with self.assertRaisesRegex(v.Refused,'RESERVE_BRIDGE_ALREADY_PRESENT'):
                    v.reserve_profile_sample(row,'before',end)
                # A change of any protected leaf cannot masquerade as normal routing.
                main.write_bytes(v.encode({**normalized, 'api':{'changed':True}}))
                with self.assertRaisesRegex(v.Refused,'RESERVE_MAIN_NOT_STOCK_NORMALIZATION'):
                    v.reserve_profile_sample(row,'after',end,before)
                main.write_bytes(v.encode(normalized))
                bridge.write_bytes(v.EMPTY_BRIDGE[:-2]+b'xx')
                with self.assertRaisesRegex(v.Refused,'RESERVE_BRIDGE_NOT_STOCK_EMPTY'):
                    v.reserve_profile_sample(row,'after',end,before)
                bridge.unlink()
                bridge.symlink_to(main)
                with self.assertRaises(OSError):
                    v.reserve_profile_sample(row,'after',end,before)
                command.return_value = SimpleNamespace(stdout=unit.replace(b'ActiveState=inactive',b'ActiveState=active'))
                with self.assertRaisesRegex(v.Refused,'RESERVE_BRIDGE_UNIT'):
                    v.reserve_profile_sample(row,'after',end,before)

    def test_primary_preparation_sample_fences_identical_byte_replacement_and_active_unit(self):
        row = {'role':'R1','boot':'12345678-1234-4234-8234-123456789abc',
               'dmi':'22345678-1234-4234-8234-123456789abc'}
        unit = dict(MainPID='19', ActiveState='active', SubState='running', InvocationID='b'*32)
        with tempfile.TemporaryDirectory(prefix='reserve-primary-') as directory:
            main, bridge = (Path(directory)/name for name in ('main.json','bridge.json'))
            main.write_bytes(b'{"fixture":true}')
            bridge.write_bytes(v.EMPTY_BRIDGE)
            end = time.monotonic()+5
            with patch.object(v,'RESERVE_MAIN',main), patch.object(v,'RESERVE_BRIDGE',bridge), \
                 patch.object(v,'service',return_value=unit) as service, patch.object(v,'proc_epoch',return_value=[19,'18']):
                before = v.primary_preparation_sample(row,end)
                self.assertEqual(before,v.primary_preparation_sample(row,end))
                replacement = main.with_suffix('.new')
                replacement.write_bytes(main.read_bytes())
                replacement.replace(main)
                after = v.primary_preparation_sample(row,end)
                self.assertEqual(after['mainSha256'],before['mainSha256'])
                self.assertNotEqual(after['generationSha256'],before['generationSha256'])
                bridge.unlink()
                self.assertNotEqual(v.primary_preparation_sample(row,end)['generationSha256'],after['generationSha256'])
                service.side_effect = [unit,dict(unit,InvocationID='c'*32)]
                with self.assertRaisesRegex(v.Refused,'RESERVE_PRIMARY_UNIT'):
                    v.primary_preparation_sample(row,end)

    def test_reserve_profile_requests_are_one_shot_and_role_bound(self):
        before = {'op':'reserve-profile','ms':10,'stage':'before'}
        after = {**before,'stage':'after'}
        mark = {'op':'mark','ms':10,'wires':[],'tproxy':self.installed}
        for role, requests, calls in (('R2',[before,after,after],2), ('R2',[after],0), ('R1',[before],0),
                                      ('R1',[mark,before,after,after],2)):
            with self.subTest(role=role, requests=requests):
                guest = {'role':role,'boot':'a','dmi':'b'}
                frame = {'boot':guest,'nonce':'a'*32,'lease':30,'materials':None}
                stdin = SimpleNamespace(buffer=BytesIO(b''.join(v.encode(r) for r in requests)))
                with patch.object(v.sys,'stdin',stdin), patch.object(v.os,'umask'), \
                     patch.object(v.signal,'signal'), patch.object(v.signal,'alarm'), patch.object(v,'guest'), \
                     patch.object(v,'emit') as emit, patch.object(v,'snapshot',return_value={'mark':True}), \
                     patch.object(v,'primary_preparation_sample',return_value={'safe':True}) as primary, \
                     patch.object(v,'reserve_profile_sample',return_value=(b'guest-local',{'safe':True})) as sample:
                    with self.assertRaises(SystemExit):
                        v.remote(frame)
                    self.assertEqual((sample.call_count,primary.call_count),(calls,0) if role == 'R2' else (0,calls))
                    self.assertEqual([call.args[0] for call in emit.call_args_list[1:-1]],
                                     ([{'result':{'mark':True}}] if mark in requests else []) + [{'result':{'safe':True}}]*calls)
                    self.assertEqual(emit.call_args.args[0], {'refused':'SIMPLE_FORK_TRAFFIC_RESERVE_PROFILE_SEQUENCE'})
                    if sample.call_count:
                        self.assertEqual(sample.call_args_list[1].args[-1],b'guest-local')

    def test_private_route_matches_the_current_install_not_the_observed_source(self):
        route = {'type':'2','dst':'default','dev':'lo','scope':'254','table':'144'}
        rule = {'priority':10077,'src':'10.255.193.0','srclen':24,'fwmark':'0x73','table':'144'}
        policy = v.TproxyPolicy(**self.installed)
        v.check_private_routes('R1','-4',[route],lambda:[rule],tproxy=policy)
        for drift in ({'src':'10.255.44.0'}, {'fwmark':'0x64'}, {'table':'100'}):
            with self.subTest(drift=drift), self.assertRaises(v.PrivateRouteHold) as refused:
                v.check_private_routes('R1','-4',[route],lambda:[dict(rule,**drift)],tproxy=policy)
            self.assertEqual(refused.exception.detail['rows'][0]['table'],'144')
            self.assertEqual(refused.exception.detail['rows'][0]['dev'],'lo')
        with self.assertRaises(v.PrivateRouteHold):
            v.check_private_routes('R1','-4',[route],lambda:[rule])

    def test_remote_installed_policy_is_r1_only_and_cannot_be_replaced(self):
        initial = {'op':'mark','ms':10,'wires':[],'tproxy':self.installed}
        mark = {'op':'mark','ms':10,'wires':[]}
        close = {'op':'close'}
        def worker(role, requests, refuses=False):
            row = {'role':role,'boot':'a','dmi':'b'}
            frame = {'boot':row,'nonce':'a'*32,'lease':30,'materials':None}
            stdin = SimpleNamespace(buffer=BytesIO(b''.join(v.encode(r) for r in requests)))
            with patch.object(v.sys,'stdin',stdin), patch.object(v.os,'umask'), \
                 patch.object(v.signal,'signal'), patch.object(v.signal,'alarm'), \
                 patch.object(v,'guest') as guest, patch.object(v,'exit_fixture',self.fail), \
                 patch.object(v,'emit') as emit, patch.object(v,'snapshot',return_value={'offset':7}):
                if refuses:
                    with self.assertRaises(SystemExit):
                        v.remote(frame)
                    self.assertEqual(emit.call_args.args[0],{'refused':'SIMPLE_FORK_TRAFFIC_TPROXY_WIRE'})
                else:
                    v.remote(frame)
                return [c.kwargs.get('tproxy') for c in guest.call_args_list]
        accepted = v.TproxyPolicy(**self.installed)
        self.assertEqual(worker('R1',[initial,mark,close]),[None,accepted,accepted])
        self.assertEqual(worker('R1',[initial,initial],True),[None,accepted])
        self.assertEqual(worker('R2',[initial],True),[None])

    def test_witness_sends_install_policy_only_to_r1_on_first_mark(self):
        policy = v.TproxyPolicy(**self.installed)
        wires = {role:Mock() for role in v.REMOTE}
        for wire in wires.values():
            wire.receive.return_value = {'result':None}
        witness = v.Witness(SimpleNamespace(wires=wires),None,None,tproxy=policy,wires=[],read_wires=None)
        end = time.monotonic()+2
        witness._batch(v.REMOTE,'mark',end)
        self.assertEqual(wires['R1'].send.call_args.args[0]['tproxy'],self.installed)
        self.assertTrue(all('tproxy' not in wires[r].send.call_args.args[0] for r in ('R2','A','B')))
        witness.enrolled = True
        witness._batch(v.REMOTE,'mark',end)
        self.assertNotIn('tproxy',wires['R1'].send.call_args.args[0])

    def test_private_route_admits_only_the_stock_r1_tproxy_pair(self):
        route = {'type':'local','dst':'default','dev':'lo','scope':'host','table':'100','flags':[]}
        rule = {'priority':10077,'src':'10.255.44.0','srclen':24,'fwmark':'0x64','table':'100'}
        stock = [{'priority':0,'src':'all','table':'local'}, rule,
                 {'priority':32766,'src':'all','table':'main'}]
        connected = {'dst':'10.77.57.0/24','dev':'test0','protocol':'kernel'}
        for local, own in ((route, rule),
                           (dict(route, type='2', scope='254'), rule),
                           (route, dict((k,x) for k,x in dict(rule,src='10.255.44.0/24').items() if k != 'srclen'))):
            with self.subTest(local=local, own=own):
                v.check_private_routes('R1','-4',[connected,local],lambda:[stock[0],own,stock[2]],
                                       tproxy=v.TproxyPolicy('10.255.44.0/24',100,100))

    def test_private_route_tproxy_near_misses_still_hold_and_emit_the_row(self):
        route = {'type':'local','dst':'default','dev':'lo','scope':'host','table':'100','flags':[]}
        rule = {'priority':10077,'src':'10.255.44.0','srclen':24,'fwmark':'0x64','table':'100'}
        cases = [
            ('R1','-4',[dict(route,dev='ppp0')],[rule]),
            ('R1','-4',[dict(route,gateway='10.77.57.2')],[rule]),
            ('R1','-4',[route],[rule,{'priority':10078,'src':'all','table':100}]),
            ('R1','-4',[route,route],[rule]),
            ('R1','-4',[route],[]),
            ('R1','-4',[route],None),
            ('R1','-4',[dict(route,dst='0.0.0.0/0')],[rule]),
            ('R1','-4',[dict(route,table='101')],[dict(rule,table='101')]),
            ('R1','-4',[dict(route,type='unicast')],[rule]),
            ('R1','-4',[dict(route,scope='link')],[rule]),
            ('R1','-4',[dict(route,flags=['linkdown'])],[rule]),
            *[(role,'-4',[route],[rule]) for role in ('P','A','B','R2')],
            ('R1','-6',[route],[rule]),
            *[('R1','-4',[route],[dict(rule,**fields)]) for fields in (
                {'srclen':32},{'src':'10.255.43.0'},{'src':'10.255.44.0/24','srclen':24},
                {'fwmark':'0x65'},{'fwmask':'0xfe'},{'not':True},{'iif':'test0'},{'goto':10078})],
            *[('R1','-4',[dict(route,**{key:None})],[rule]) for key in ('via','nhid','nexthops','encap','newdst')],
        ]
        for role,family,rows,rules in cases:
            with self.subTest(role=role,family=family,rows=rows,rules=rules):
                with self.assertRaisesRegex(v.PrivateRouteHold,'^SIMPLE_FORK_TRAFFIC_PRIVATE_ROUTE$') as refused:
                    v.check_private_routes(role,family,rows,lambda:rules,tproxy=v.TproxyPolicy('10.255.44.0/24',100,100))
                detail = v.refusal_frame(refused.exception)['privateRoute']
                self.assertTrue(v.valid_private_route(detail))
                self.assertEqual((detail['role'],detail['family'],detail['count']),
                                 (role,'ipv4' if family=='-4' else 'ipv6',len(rows)))
                self.assertEqual([{k:r[k] for k in v.ROUTE_FIELDS} for r in detail['rows']],
                                 [{k:r.get(k) for k in v.ROUTE_FIELDS} for r in rows])
                self.assertEqual(detail['rows'][0]['blockedBy'],sorted({'default'} | (rows[0].keys() & v.ROUTE_FORBIDDEN)))

    def test_private_route_tproxy_pair_does_not_hide_a_different_offending_route(self):
        local = {'type':'local','dst':'default','dev':'lo','scope':'host','table':'100'}
        rule = {'priority':10077,'src':'10.255.44.0','srclen':24,'fwmark':'0x64','table':'100'}
        with self.assertRaises(v.PrivateRouteHold) as refused:
            v.check_private_routes('R1','-4',[local,{'dst':'192.0.2.0/24','dev':'test0','gateway':'10.77.57.2'}],
                                   lambda:[rule],tproxy=v.TproxyPolicy('10.255.44.0/24',100,100))
        self.assertEqual(refused.exception.detail['count'],1)
        self.assertEqual(refused.exception.detail['rows'][0]['gateway'],'10.77.57.2')

    def test_private_route_hold_preserves_exact_rows_and_remote_role(self):
        import vm_fork_ppp as ppp
        import vm_guest
        rows = [{'dst':'10.77.57.0/24','dev':'test0','protocol':'kernel'},
                {'type':'local','dst':'default','dev':'lo','table':'177','protocol':'boot','scope':'host'},
                {'dst':'192.0.2.0/24','dev':'test0','gateway':'10.77.57.2','protocol':'dhcp'},
                {'dst':'198.51.100.0/24','nexthops':[{'gateway':'10.77.57.2'}]}]
        rules = [{'priority':10077,'src':'10.255.44.0','srclen':24,'fwmark':'0x4d','table':'177'}]
        with self.assertRaisesRegex(v.Refused,'^SIMPLE_FORK_TRAFFIC_PRIVATE_ROUTE$') as refused:
            v.check_private_routes('R1','-4',rows,lambda:rules)
        frame = v.refusal_frame(refused.exception)
        detail = frame['privateRoute']
        self.assertEqual((detail['role'],detail['family'],detail['count']),('R1','ipv4',3))
        self.assertEqual(detail['rows'][0],{'dst':'default','dev':'lo','table':'177','type':'local',
                         'gateway':None,'protocol':'boot','scope':'host','blockedBy':['default']})
        self.assertEqual(detail['rows'][1]['gateway'],'10.77.57.2')
        self.assertEqual(detail['rows'][2]['blockedBy'],['nexthops'])
        self.assertEqual(detail['rules'],rules)
        with tempfile.TemporaryFile() as pipe:
            wire = object.__new__(v.Wire)
            wire.role,wire.buf,wire.output = 'R1',bytearray(v.encode(frame)),pipe
            with self.assertRaisesRegex(v.PrivateRouteHold,'^SIMPLE_FORK_TRAFFIC_PRIVATE_ROUTE$') as from_wire:
                wire.receive(time.monotonic()+2)
            primary = ppp._lac_failure_item(from_wire.exception)
            self.assertEqual(primary['privateRoute'],detail)
            raw = v.encode({'kind':'fork-ppp-failure','primary':primary,'cleanup':[]})
            self.assertEqual(vm_guest.check_evidence(v.digest(raw),raw),'fork-ppp-failure')
            wire.role,wire.buf = 'R2',bytearray(v.encode(frame))
            with self.assertRaisesRegex(v.Refused,'^SIMPLE_FORK_TRAFFIC_PRIVATE_ROUTE_FRAME$'):
                wire.receive(time.monotonic()+2)
        v.check_private_routes('R1','-6',[{'dst':'2001:db8::/64','dev':'test0'}],self.fail)

    def test_targets_are_fixed_and_distinct_on_both_exits(self):
        self.assertEqual(v.ADDRESSES['P'], '10.77.57.2')
        self.assertEqual(set(v.EXIT_ROLES), {'A', 'B'})
        self.assertEqual(tuple(v.LANES), ('geo', 'default'))
        self.assertEqual(len({row[0] for row in v.LANES.values()}), 2)
        self.assertEqual(len({row[1] for row in v.LANES.values()}), 2)
        for name, addr in v.LANES.values():
            self.assertTrue(name.endswith('.invalid'))
            self.assertRegex(addr, r'^192\.0\.0\.5[23]$')

    def test_closed_fixed_ssh(self):
        for role in ('R1', 'R2', 'A', 'B'):
            command = v.ssh_command(role)
            self.assertIn('StrictHostKeyChecking=yes', command)
            self.assertEqual(command[-2], 'root@'+v.ADDRESSES[role])
            self.assertRegex(command[-1], r'^exec /usr/bin/env TCG_SLOWDOWN=[1-8] /usr/bin/python3 -IBu -c ')
        for bad in ('P', 'localhost', 'A; id', '10.77.57.6'):
            with self.assertRaises(v.Refused):
                v.ssh_command(bad)

    def test_timestamp_not_rounded(self):
        self.assertEqual(v.timestamp('2026-12-19T12:00:00.001Z') -
                         v.timestamp('2026-12-19T12:00:00.000Z'), 1_000_000)
        for text in ('2026-12-19T12:00:00Z', '2026-12-19T12:00:00.1Z',
                     '2026-02-31T12:00:00.001Z'):
            with self.assertRaises((v.Refused, ValueError)):
                v.timestamp(text)

    def test_closed_observation_windows(self):
        opening = {'epoch': [22, '11'], 'log': [1, 2], 'offset': 9}
        self.assertEqual(v.window_mark(opening, dict(opening, offset=11, data='d28=')), b'wo')
        for row in [dict(opening, offset=11, data='d28=', epoch=[22, '12']),
                    dict(opening, offset=11, data='d28=', log=[1,3]),
                    dict(opening, offset=11, data='d28=\n'),
                    dict(opening, offset=11, data='d28AAAA='),
                    dict(opening, offset=8, data='')]:
            with self.assertRaises(v.Refused):
                v.window_mark(opening, row)

    def test_idle_log_needs_no_open_fd_but_needs_a_fresh_exact_probe_row(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/'access.log'
            expected = b'2026/12/20 08:00:00.000001 from 127.0.0.1:48484 accepted tcp:127.0.0.1:61000 [API_INBOUND -> API]\n'
            unrelated = expected.replace(b':48484', b':48485')
            log = sf.AccessLog(str(path),os.getpid())
            def attempt(_, end):
                self.assertFalse(any(os.path.realpath(fd) == str(path) for fd in Path('/proc/self/fd').iterdir()))
                with path.open('ab') as f:
                    f.write(self.append)
                return ('127.0.0.1',48484)
            for append, reason in ((expected,None), (b'','row-missing'), (unrelated,'row-missing'),
                                   (expected[:-1],'row-missing'), (expected*2,'row-ambiguous')):
                with self.subTest(append=append):
                    path.write_bytes(expected)  # must not accept a matching stale line
                    self.append = append
                    with patch.object(v,'api_log_probe',side_effect=attempt):
                        before = log.mark()
                        if reason:
                            with self.assertRaises(v.LogProbeHold) as refused:
                                v.prove_api_log('R1',log,before,61000,time.monotonic()+.08)
                            self.assertEqual(refused.exception.detail,{'role':'R1','missing':reason})
                        else:
                            after = v.prove_api_log('R1',log,before,61000,time.monotonic()+1)
                            self.assertEqual(after.generation,before.generation)
                            self.assertEqual(after.offset,before.offset+len(expected))

    def test_api_probe_cannot_prove_a_replaced_log(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/'access.log'
            path.touch()
            log = sf.AccessLog(str(path),os.getpid())
            before = log.mark()
            def replace(_, end):
                path.rename(path.with_suffix('.old'))
                path.touch()
                return ('127.0.0.1',48484)
            with patch.object(v,'api_log_probe',side_effect=replace), self.assertRaises(v.LogProbeHold) as refused:
                v.prove_api_log('R1',log,before,61000,time.monotonic()+1)
            self.assertEqual(refused.exception.detail,{'role':'R1','missing':'log-generation'})

    def test_log_probe_hold_keeps_only_role_and_closed_reason_end_to_end(self):
        import vm_fork_ppp as ppp
        import vm_guest
        detail = {'role':'A','missing':'row-missing'}
        body = v.encode(v.refusal_frame(v.LogProbeHold(**detail)))
        with tempfile.TemporaryFile() as pipe:
            wire = object.__new__(v.Wire)
            wire.role,wire.buf,wire.output = 'A',bytearray(body),pipe
            with self.assertRaises(v.LogProbeHold) as refused:
                wire.receive(time.monotonic()+1)
            item = ppp._lac_failure_item(refused.exception)
            self.assertEqual(item['logProbe'],detail)
            raw = v.encode({'kind':'fork-ppp-failure','primary':item,'cleanup':[]})
            self.assertEqual(vm_guest.check_evidence(v.digest(raw),raw),'fork-ppp-failure')
            wire.role,wire.buf = 'B',bytearray(body)
            with self.assertRaisesRegex(v.Refused,'LOG_PROBE_FRAME'):
                wire.receive(time.monotonic()+1)

    def test_bridge_marks_advance_only_after_both_targeted_probes(self):
        targets = {lane:SimpleNamespace(host=name,tls_sha256='e'*64) for lane,(name,_) in v.LANES.items()}
        witness = v.Witness(SimpleNamespace(targets=targets),None,None,tproxy=v.TproxyPolicy('10.255.193.0/24',115,144),wires=[],read_wires=None)
        started = {role:{'offset':0} for role in sf.ROLES}
        after_a = dict(started,A={'offset':42,'data':'opaque'})
        after_b = dict(after_a,B={'offset':57,'data':'opaque'})
        end = time.monotonic()+2
        with patch.object(witness,'_read_marks',return_value=started), \
             patch.object(witness,'_observe_subscriber',side_effect=[{'windows':after_a},{'windows':after_b}]) as probe:
            result, opening = witness._verified_marks(end)
            a,b = (c.args for c in probe.call_args_list)
        self.assertEqual(opening,started)
        self.assertEqual((a[0],b[0],a[-1],b[-1]),('geo','default','A','B'))
        self.assertNotEqual(a[2].port,b[2].port)
        self.assertNotEqual(a[3],b[3])
        self.assertEqual(b[1]['A'],{'offset':42})
        self.assertEqual((result['A'],result['B'],result['R2']),({'offset':42},{'offset':57},{'offset':0}))

    def test_bridge_https_receipt_without_fresh_access_row_holds(self):
        witness = v.Witness(SimpleNamespace(trust='test'),None,None,tproxy=v.TproxyPolicy('10.255.193.0/24',115,144),wires=[],read_wires=None)
        nonce, leaf = 'e'*32, 'f'*64
        name, addr = v.LANES['geo']
        endpoint = v.Destination(SimpleNamespace(host=name,tls_sha256=leaf),addr,24007)
        marks = {r:{'epoch':[i+20,'100']} for i,r in enumerate(sf.ROLES)}
        arm = {r:{'ready':nonce,'target':list(endpoint.endpoint),'pid':marks[r]['epoch'][0]} for r in v.EXIT_ROLES}
        close = {'A':{'gateway':'A','host':name,'nonce':nonce,'pid':marks['A']['epoch'][0],
                      'local':list(endpoint.endpoint),'peer':[addr,44007]},'B':None}
        arm = {r:(row,None) for r,row in arm.items()}
        close = {r:({'accepted':bool(row),'nonceSeen':bool(row),'receipt':row,'error':None},None) for r,row in close.items()}
        with patch.object(witness,'_exchange_origins',side_effect=[arm,close]), \
             patch.object(witness,'_windows',return_value=(marks,{r:b'' for r in sf.ROLES})), \
             patch.object(sf,'subscriber',return_value=nullcontext(12345)), \
             patch.object(sf,'https',return_value=leaf), self.assertRaises(v.LogProbeHold) as refused:
            witness._observe_subscriber('geo',marks,endpoint,nonce,time.monotonic()+.02,'A',opening=marks)
        self.assertEqual((refused.exception.detail['role'],refused.exception.detail['missing']),('A','row-missing'))
        self.assertTrue(refused.exception.detail['subscriber']['finish']['A']['nonceSeen'])

    def test_primary_error_survives_both_finishes_and_closed_receipt_validation(self):
        import errno
        import vm_fork_ppp as ppp
        import vm_guest
        nonce = 'e'*32
        host,addr = v.LANES['geo']
        dest = v.Destination(SimpleNamespace(host=host,tls_sha256='f'*64),addr,24007)
        marks = {r:{'epoch':[i+20,'100']} for i,r in enumerate(sf.ROLES)}
        events = []
        def wire(role):
            def send(row,end):
                events.append(('send',role,row['op']))
                self.assertEqual(row['nonce'],nonce)
            def receive(end):
                step = 'arm' if len(events) < 6 else 'finish'
                events.append(('receive',role,step))
                if step == 'arm':
                    return {'result':{'ready':nonce,'target':list(dest.endpoint),'pid':marks[role]['epoch'][0]}}
                if role == 'A':
                    raise TimeoutError('private worker text')
                try:
                    sf.require(False,'ORIGIN_PEER')
                except sf.Refused as exc:
                    return {'result':{'accepted':True,'nonceSeen':True,'receipt':None,'error':sf.error_receipt(exc)}}
            return SimpleNamespace(send=send,receive=receive)
        def fault(*a,trace):
            trace.stage = 'http'
            trace.tcp = {'sent':470,'received':666}
            raise OSError(errno.ECONNRESET,'do not export private payload')
        end = time.monotonic()+2
        witness = v.Witness(SimpleNamespace(trust='test',end=end,wires={r:wire(r) for r in v.EXIT_ROLES}),
                            None,None,tproxy=None,wires=[],read_wires=None)
        with patch.object(sf,'subscriber',return_value=nullcontext(12345)), \
             patch.object(sf,'https',side_effect=fault), self.assertRaises(v.LogProbeHold) as refused:
            witness._observe_subscriber('geo',marks,dest,nonce,end,'A',opening=marks)
        item = ppp._lac_failure_item(refused.exception)
        probe = item['logProbe']['subscriber']
        self.assertEqual(probe['endpoint'],[addr,24007])
        self.assertEqual(probe['host'],host)
        self.assertEqual(probe['stage'],'http')
        self.assertEqual(probe['tcp'],{'sent':470,'received':666})
        self.assertEqual(probe['error']['errno'],errno.ECONNRESET)
        self.assertEqual(probe['error']['frame']['function'],'fault')
        self.assertEqual(set(probe['arm']),{'A','B'})
        self.assertIsNone(probe['finish']['A']['nonceSeen'])
        self.assertTrue(probe['finish']['B']['nonceSeen'])
        self.assertEqual(probe['finish']['B']['error']['code'],'TEST_SUBSCRIBER_ORIGIN_PEER')
        self.assertEqual(events[-4:],[('send','A','finish'),('send','B','finish'),
                                     ('receive','A','finish'),('receive','B','finish')])
        raw = v.encode({'kind':'fork-ppp-failure','primary':item,'cleanup':[]})
        self.assertNotIn(b'private',raw)
        self.assertEqual(vm_guest.check_evidence(v.digest(raw),raw),'fork-ppp-failure')
        probe['finish']['B']['error']['payload'] = 'raw TLS'
        raw = v.encode({'kind':'fork-ppp-failure','primary':item,'cleanup':[]})
        with self.assertRaisesRegex(Exception,'PANEL_LOG_PROBE_TRACE'):
            vm_guest.check_evidence(v.digest(raw),raw)


class ReverseWiresTest(unittest.TestCase):
    def test_only_link_bound_ports_and_tags_enter_the_roster(self):
        import vm_fork_entry as entry
        ids = [f'{i:024x}' for i in range(1,12)]
        nodes = dict(zip(sf.ROLES,ids[:5]))
        pairs = [('P','R1'),('R1','A'),('R1','B'),('P','R2'),('R2','B'),('R2','A')]
        ports = [25101,25102,25103,10086,10087,10088]
        links = ids[5:]
        anchor = links[0]
        selection = dict(zip(('inboundLinkId','outboundLinkId','geoOutboundLinkId'),links[3:]),nodeId=nodes['R2'])
        baseline = SimpleNamespace(plan=SimpleNamespace(anchor=anchor,portal=nodes['P'],primary=nodes['R1'],
            reserve=nodes['R2'],geo=nodes['A'],default=nodes['B']),
            links=[(target,source,port,link,'s'*64) for (source,target),port,link in zip(pairs[:3],ports,links)])
        rows = [{'id':link,'source':nodes[source],'target':nodes[target], 'active':True,'mode':'reverse',
                 'protocol':'vless','transport':'tcp','port':port,'selection':selection if i==0 else None,
                 'owner':anchor if i>=3 else None,'applied':{'port':port,'listener':nodes[source],
                     'mode':'reverse','protocol':'vless'}} for i,((source,target),port,link) in enumerate(zip(pairs,ports,links))]
        self.assertEqual(entry.settled_wires(baseline,'added',rows),
                         [[*pair,p,link[-8:]] for pair,p,link in zip(pairs,ports,links)])
        for field,value in [('port',25188),('owner',None),('target',nodes['A'])]:
            bad = [dict(row) for row in rows]
            bad[4][field] = value
            with self.subTest(field=field),self.assertRaisesRegex(entry.Hold,'WIRE_LINK'):
                entry.settled_wires(baseline,'added',bad)
        with self.assertRaisesRegex(entry.Hold,'WIRE_ROWS'):
            entry.settled_wires(baseline,'removed',rows)
        rows[0]['selection'] = None
        self.assertEqual(len(entry.settled_wires(baseline,'removed',rows[:3])),3)

    def test_stock_allocated_port_is_not_limited_to_primary_fixture_range(self):
        row = {'protocol':'vless','port':10086,'tag':'rebuild-rp-conn-01234567',
               'listen':'0.0.0.0','settings':{'clients':[{'id':'test-secret',
                    'reverse':{'tag':'rebuild-rp-egress-01234567'}}]}}
        config = {'inbounds':[row], 'outbounds':[]}
        expected = [['P','R2',10086,'01234567']]
        call = lambda: v.project_profile(config,'P',expected)
        self.assertEqual(call(), ([[10086,'rebuild-rp-egress-01234567','0.0.0.0']], []))
        row['port'] = 25199
        with self.assertRaises(v.ReverseInboundHold) as caught:
            call()
        self.assertEqual(caught.exception.detail, {'role':'P','profile':'MAIN','port':25199,
            'clients':1,'tags':['rebuild-rp-egress-01234567'],'check':'link-port'})
        row['port'] = 10086
        row['settings']['clients'].append(dict(row['settings']['clients'][0]))
        with self.assertRaises(v.ReverseInboundHold) as caught:
            call()
        self.assertEqual(caught.exception.detail['check'], 'client-count')
        self.assertEqual(len(caught.exception.detail['tags']),2)
        self.assertNotIn(b'test-secret',v.encode(v.refusal_frame(caught.exception)))
        row['settings']['clients'] = [{'id':'test-secret','reverse':{'tag':'12345678-1234-1234-1234-123456789abc'}}]
        with self.assertRaises(v.ReverseInboundHold) as caught:
            call()
        frame = v.refusal_frame(caught.exception)
        self.assertEqual(frame['reverseInbound']['tags'],[None])
        self.assertEqual(frame['reverseInbound']['check'],'tag')
        self.assertNotIn(b'123456789abc',v.encode(frame))

    def test_remote_inbound_hold_survives_ssh_and_guest_receipt(self):
        import vm_fork_ppp as ppp
        import vm_guest
        detail = {'role':'A','profile':'BRIDGE','port':10086,'clients':1,'tags':[None],'check':'link-port'}
        row = v.refusal_frame(v.ReverseInboundHold(detail))
        # Consume one real framed SSH reply through Wire.receive's normal decoder.
        wire = v.Wire.__new__(v.Wire)
        with open(os.devnull,'rb') as wire.output:
            wire.role,wire.buf = 'A',bytearray(v.encode(row))
            with self.assertRaises(v.ReverseInboundHold) as caught:
                wire.receive(time.monotonic()+2)
            item = ppp._lac_failure_item(caught.exception)
            self.assertEqual(item['reverseInbound'],detail)
            raw = v.encode({'kind':'fork-ppp-failure','primary':item,'cleanup':[]})
            vm_guest.check_evidence(v.digest(raw),raw)
            wire.role,wire.buf = 'B',bytearray(v.encode(row))
            with self.assertRaisesRegex(v.Refused,'REVERSE_INBOUND_FRAME'):
                wire.receive(time.monotonic()+2)


def native(parent,xray,node,archive,work):
    assert os.readlink('/proc/self/ns/net')!=parent
    assert [r['ifname'] for r in json.loads(donor.run(donor.IP,'-j','link'))]==['lo']
    assert all(json.loads(donor.run(donor.IP,'-j',family,'route'))==[] for family in ('-4','-6'))
    donor.run(donor.IP,'link','set','lo','up')
    for _,addr in v.LANES.values():
        donor.run(donor.IP,'addr','add',addr+'/32','dev','lo')
    assert v.digest(xray.read_bytes())==sf.XRAY_SHA256
    (work/'assets').mkdir()
    with zipfile.ZipFile(archive) as z:
        assert v.digest(z.read('xray'))==sf.XRAY_SHA256
        for name in ('geoip.dat','geosite.dat'):
            (work/'assets'/name).write_bytes(z.read(name))
    (work/'hosts').write_text(''.join(f'{addr} {name}\n' for name,addr in v.LANES.values()))
    (work/'nsswitch.conf').write_text('hosts: files\n')
    uid=str(uuid4()); email='test-subscriber'
    trust,material=v.certificates(work,time.monotonic()+7)
    certs={lane:(work/(lane+'.pem'),work/(lane+'.key')) for lane in v.LANES}
    recipe=(HERE/'test_subscriber_fixture.cjs').read_text()
    # Fixture inputs only: stock plain VLESS P configuration and domain-only
    # Geo, as in baseline.prepare. No rewrite of any composed profile.
    recipe=recipe.replace("Object.assign(nodes[0].xray, { security: 'tls', tlsSource: 'manual', manualCert: cert, manualKey: key });",
                          "nodes[0].port = 443; nodes[0].xray.inboundTag = 'vless-in';")
    recipe=recipe.replace("assert.equal(serving.P.inbounds.find(i => i.tag === 'client-1').settings.clients[0].flow, 'xtls-rprx-vision');",'')
    recipe=recipe.replace("['full:probe-a.fixture.invalid', 'full:geo.fixture.invalid']", "['full:geo.fixture.invalid']")
    recipe=recipe.replace("geoip: ['198.51.100.42/32', '198.51.100.52/32']",'geoip: []')
    recipe=recipe.replace("{ host: 'probe-a.fixture.invalid', address: '198.51.100.42' }", "{ host: 'geo.fixture.invalid' }")
    recipe=recipe.replace("{ host: 'probe-b.fixture.invalid', address: '198.51.100.43' }", "{ host: 'default.fixture.invalid' }")
    os.chdir(HERE)
    inputs=json.dumps({'parent':parent,'uid':uid,'cert':'','key':''})
    exact=json.loads(donor.run(node,'-e',recipe,data=inputs))
    # The loopback donor shares one kernel; use a distinct configured stock
    # P port so its wildcard wouldn't collide with either origin's HTTPS 443.
    fixture=json.loads(donor.run(node,'-e',recipe.replace('nodes[0].port = 443','nodes[0].port = 18001'),data=inputs))
    # One rootless netns and five local bwrap children: only role addresses
    # and manager/SSH aren't genuine VM inputs. The stock config, binary,
    # TLS, origin's ss tuple, and independent access lines are native.
    v.ADDRESSES.update({r:f'127.0.0.{i}' for i,r in enumerate(sf.ROLES,1)})
    setattr(v,'XRAY',str(xray))
    rt=v.load_controller((HERE/'../../src/services/rebuildPathControllerRuntime.py').read_bytes())
    group={'balancerTag':fixture['balancer'],'paths':[{'tag':t} for t in fixture['hops']['portal_egress']]}
    class DonorLogin(v.Login):
        def config(self,socks):
            cfg=super().config(socks)
            cfg['outbounds'][0]['settings']['vnext'][0]['port']=18001
            return cfg
    login=DonorLogin(uid,email)
    login.check(exact['serving']['P'])
    with ExitStack() as stack:
        sources={r:donor.syntax_and_start(work,xray,fixture['serving'][r],r,stack) for r in sf.ROLES}
        for role,port in zip(('P','R1','R2'),(19001,19002,19003)):
            source = sources[role]
            before = source.mark()
            assert v.listeners(source.pid,{port})[str(port)][0] == '127.0.0.1'
            after = v.prove_api_log(role,source,before,port,time.monotonic()+3)
            assert after.generation == before.generation and after.offset > before.offset
        for p,tags in zip((19001,19002,19003),(fixture['hops']['portal_egress'],*fixture['hops']['relay_egress'])):
            donor.until(lambda: all(t in donor.run(xray,'api','lso',f'--server=127.0.0.1:{p}') for t in tags),'registration')
        def marks():
            result={}
            for role,src in sources.items():
                inc,out=v.project_profile(fixture['serving'][role],role,fixture['wireRoster']); m=src.mark()
                result[role]={'epoch':list(m.generation[:2]),'in':inc,'out':out,
                              'owners':v.listeners(src.pid,{r[0] for r in inc})}
            return result
        pid=sources['P'].pid
        api,_=v.rpc_info(pid,19001,None,rt,time.monotonic()+3)
        assert isinstance(api,dict)
        missing='rebuild-simple-fork-'+'f'*24
        try:
            assert v.rpc_info(pid,19001,None,rt,time.monotonic()+3,absent=missing)[0] is None
        except v.Refused as exc:
            observed=subprocess.run([xray,'api','bi','--server=127.0.0.1:19001','-t=1',missing],capture_output=True,timeout=2)
            raise AssertionError((observed.returncode,observed.stdout,observed.stderr)) from exc
        count=0
        for relay,override in (('R1',None),('R2',group['paths'][1]['tag'])):
            if override:
                donor.run(xray,'api','bo','--server=127.0.0.1:19001','-b',group['balancerTag'],override)
            assert v.rpc_info(pid,19001,group,rt,time.monotonic()+3)[0]==override
            for role,lane in (('A','geo'),('B','default')):
                with ExitStack() as origins:
                    origin=v.Origins(role,certs,origins); origins.callback(origin.cancel)
                    # Stock controller's HTTPS verifier sees the intended exit
                    # succeed and the other exact name/CA receive non-200.
                    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.load_verify_locations(cadata=trust)
                    ix=(0 if relay=='R1' else 2)
                    for n,(name,_) in enumerate(v.LANES.values()):
                        observed=asyncio.run(rt.probe_https(fixture['probePorts'][ix+n],name,context=ctx))
                        if observed is not (list(v.LANES)[n]==lane):
                            raise AssertionError((role,lane,n,observed,{r:Path(s.path).read_text().splitlines()[-4:]
                                                                       for r,s in sources.items()}))
                    wrong=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    assert not asyncio.run(rt.probe_https(fixture['probePorts'][ix+(lane=='default')],v.LANES[lane][0],context=wrong))
                    name,addr=v.LANES[lane]; leaf=v.digest(ssl.PEM_cert_to_DER_cert(material[lane][0]))
                    from simple_fork_scenario import Target
                    dest=v.Destination(Target(name,leaf),addr,24101+count); nonce=uuid4().hex
                    before={r:source.mark() for r,source in sources.items()}; observed=marks()
                    end=time.monotonic()+6
                    origin.arm(lane,dest.port,nonce,sources[role].pid,end)
                    trace=sf.ClientTrace()
                    with sf.subscriber(xray,login,end,trace=trace) as socks:
                        assert sf.https(socks,dest,nonce,trust,end,trace=trace)==leaf
                    finish=origin.finish(nonce,end)
                    assert finish['accepted'] and finish['nonceSeen'] and finish['error'] is None
                    assert trace.stage=='http' and trace.error is None
                    assert all(n is not None and n>13 for n in trace.tcp.values())
                    receipt=finish['receipt']
                    assert receipt['pid']==sources[role].pid
                    accepted=sf.OriginReceipt(**receipt)
                    def sample():
                        access={r:sf.access_evidence(s.window(before[r]),dest) for r,s in sources.items()}
                        return v.attributed(observed,access,accepted)
                    assert donor.until(sample,'native route logs')==('P',relay,role)
                    count+=1
    assert count==4 and not donor.run(donor.SS,'-Hltn')
    print('PASS 4 native guest-shape subscriber routes; real bi/lso; stock TLS health and wrong-exit/wrong-trust controls; zero listeners')


class Native(unittest.TestCase):
    @unittest.skipUnless(os.getenv('TEST_SUBSCRIBER_XRAY') and os.getenv('TEST_FORK_XRAY_ARCHIVE'),'opt-in stock pins')
    def test_native_stock_routes(self):
        xray=os.environ['TEST_SUBSCRIBER_XRAY']; archive=os.environ['TEST_FORK_XRAY_ARCHIVE']
        node=shutil.which('node'); assert node and os.environ.get('TMPDIR')
        with tempfile.TemporaryDirectory(prefix='testb-vm-fork-traffic-') as directory:
            out=subprocess.run(['/usr/bin/unshare','-Urn','--fork','--kill-child=SIGKILL',sys.executable,'-B',__file__,
                                '_native',os.readlink('/proc/self/ns/net'),xray,node,archive,directory],
                               capture_output=True,text=True,timeout=60)
            print(out.stdout,end=''); self.assertEqual(out.returncode,0,out.stderr)
            self.assertIn('PASS 4 native guest-shape subscriber routes;',out.stdout)


if __name__ == '__main__':
    if len(sys.argv)==7 and sys.argv[1]=='_native':
        os.umask(0o077)
        native(sys.argv[2],Path(sys.argv[3]),sys.argv[4],Path(sys.argv[5]),Path(sys.argv[6]))
    else:
        unittest.main()
