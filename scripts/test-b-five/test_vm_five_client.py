"""Offline doubles and local socket pairs, never a guest or credential file."""
import unittest
from dataclasses import replace
from hashlib import sha256
import json
import socket
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm_five_client as five
import vm_five_relay as ppp
import vm_panel
from vm_panel import PanelSession

NODE='a'*24
BOOT='34528a77-d06b-47eb-94b8-227c481ad2a4'
OP='34528a77-d06b-47eb-94b8-227c481ad2a5'
TOKEN='b'*16
EMAIL='testb-user-'+'c'*12
P=baseline.ADDRESSES['P']
RAW=f'vless://{BOOT}@{P}:443?type=tcp&security=none#P'.encode()
MAIN=json.dumps({'inbounds':[{'tag':'vless-in','protocol':'vless','port':443,'streamSettings':{'network':'tcp'},
    'settings':{'decryption':'none','clients':[{'id':BOOT,'email':EMAIL}]}}]}).encode()


def fixture():
    plan=SimpleNamespace(primary=NODE, portal='d'*24, limits=SimpleNamespace(read=8),
        default_target=scenario.Target('default.testb.invalid','d'*64),
        geo_target=scenario.Target('geo.testb.invalid','e'*64))
    return baseline.Baseline(plan,(('R1','P',3333,NODE,sha256(MAIN).hexdigest()),('A','R1',4444,NODE,'e'*64),
        ('B','R1',5555,NODE,'f'*64)),BOOT,OP,BOOT, snapshot_verified=True)


class ClientTests(unittest.TestCase):
    def test_issued_stock_config(self):
        b=fixture()
        login=five.applied_login(b,replace(b,snapshot_verified=False),RAW,MAIN,email=EMAIL,expected_uuid=BOOT)
        self.assertEqual(login.config(12345)['outbounds'][0]['settings']['vnext'][0]['address'],P)

    def test_refuses_wrong_apply_pin_and_issued_shape(self):
        b=fixture()
        for changed in [dict(owner=replace(b,apply_operation_id=BOOT)),dict(main_bytes=MAIN+b' '),
                        dict(issued=RAW+b'\n'+RAW),dict(issued=RAW.replace(P.encode(),b'127.0.0.1')),
                        dict(expected_uuid=OP),dict(issued=RAW.replace(b'none',b'tls'))]:
            with self.subTest(changed=changed.keys()), self.assertRaises(five.Hold):
                five.applied_login(**({'captured':b,'owner':replace(b,snapshot_verified=False),'issued':RAW,'main_bytes':MAIN,
                                      'email':EMAIL,'expected_uuid':BOOT}|changed))

    def test_two_stock_witness_flows_and_path_swap(self):
        b=fixture(); nonces=[]
        def flow(request,timeout):
            nonces.append(request.nonce)
            first=request.lane=='default'
            return scenario.Flow(request.nonce,request.target.host,request.target.tls_sha256,
                                 ('P','R1','B' if first else 'A'),('a' if first else 'b')*64)
        obs=five.main_geo_obs(b,flow,remaining=lambda: 7)
        self.assertEqual(set(obs),{'main','geo'})
        self.assertEqual(len(set(nonces)),2)
        with self.assertRaises(five.Hold):
            five.main_geo_obs(b,lambda q,t: replace(flow(q,t),path=('P','R1','R2')),remaining=lambda: 7)

    def test_narrow_read_wire_uses_no_cookie_for_subscription_and_counts_can_repeat(self):
        b=fixture(); s=PanelSession(lambda:100,'test-cookie','test-csrf'); s._simple_fork_baseline_ack=b
        with patch('vm_panel._http_request') as http:
            with self.assertRaises(RuntimeError): s.five_read(b,'census')
            http.assert_not_called()
            s.start_five()
            s.bind_five(b)
            with self.assertRaises(RuntimeError): s.five_read(replace(b),'census')
            http.assert_not_called()
            http.return_value=(200,{'content-type':'text/plain'},RAW)
            self.assertEqual(s.five_read(b,'subscription',token=TOKEN),RAW)
            args=http.call_args.args
            self.assertEqual(args[:2],('GET','/api/files/'+TOKEN+'?format=raw'))
            self.assertNotIn('Cookie',args[3]); self.assertNotIn('X-CSRF-Token',args[3])
            for count in (0,1,0):
                http.return_value=(200,{'content-type':'application/json','cache-control':'no-store'},
                                   json.dumps({'nodeId':NODE,'activeSessions':count}).encode())
                self.assertEqual(s.five_read(b,'census')['activeSessions'],count)
                self.assertEqual(http.call_args.args[3]['X-CSRF-Token'],'test-csrf')
            self.assertFalse(s._spent)
            s._unknown=True
            with self.assertRaises(RuntimeError): s.five_read(b,'census')
            self.assertEqual(http.call_count,4)

    def test_ordinary_bridge_uses_captured_topology_apply_and_declines_unbound_user(self):
        b=fixture(); s=Mock(); s.check.return_value=60; s.five_read.return_value=RAW; s._simple_fork_captured=b
        owner=replace(b,snapshot_verified=False); s._five_owner=owner
        a=five.Assignment(b.plan.portal,'1'*24,EMAIL,BOOT,TOKEN)
        bound=Mock(return_value={'group':a.group,'email':EMAIL,'portal':a.portal,'uuid':BOOT,'token':TOKEN})
        s.bind_observer.return_value=bound
        with patch.object(five,'native_main',return_value=MAIN):
            self.assertEqual(five.issue(s,owner,b,a,SimpleNamespace()),five.Login(BOOT,EMAIL))
        self.assertEqual([call.args[1] for call in s.five_read.call_args_list],['subscription'])
        s.five_read.reset_mock()
        bound.return_value['portal']=NODE
        with self.assertRaises(five.Hold): five.issue(s,owner,b,a,SimpleNamespace())
        s.five_read.assert_not_called()

    def test_owned_remove_never_replays_with_a_different_ticket(self):
        b=fixture(); s=PanelSession(lambda:100,'test-cookie','test-csrf'); s._simple_fork_baseline_ack=b
        path=ppp.ppp.RELAY_ROUTE.format(node=NODE)+'/remove'
        body={'decision':'confirm','ticket':'c'*64}
        with patch('vm_panel._http_request',return_value=(200,[],b'{}')) as http:
            with self.assertRaises(RuntimeError): s.request('POST',path,expect=200,json_body=body)
            s.start_five()
            s.bind_five(b)
            with self.assertRaises(RuntimeError): s.request('POST',path.replace(NODE,'b'*24),expect=200,json_body=body)
            http.assert_not_called()
            s.request('POST',path,expect=200,json_body=body)
            self.assertEqual(http.call_args.kwargs,{'complete':True,'fixed':True})
            with self.assertRaisesRegex(RuntimeError,'FIVE_REPLAY'):
                s.request('POST',path,expect=200,json_body={**body,'ticket':'e'*64})
            http.assert_called_once()


    def test_fixed_framing_fences_apply_and_remove_with_no_second_send(self):
        payload=b'{"status":"succeeded"}'
        for use_book in (True,False):
            for framing, body, ok in (
                (f'Content-Length: {len(payload)}',payload,True),
                (f'Content-Length: {len(payload)+9}',payload,False),
                ('Transfer-Encoding: chunked',f'{len(payload):x}\r\n'.encode()+payload+b'\r\n0\r\n',False),
                ('Content-Length: 13',b'{"x":1,"x":2}',False),
                *((f'Content-Length: {len(body)}', body, False) for body in (
                    b'{"status":"succeeded","extra":NaN}',
                    b'{"status":"succeeded","extra":[Infinity]}',
                    b'{"status":"succeeded","extra":{"value":-Infinity}}',
                )),
            ):
                with self.subTest(baseline=use_book,framing=framing):
                    client,peer=socket.socketpair()
                    with client,peer:
                        session=PanelSession(lambda:60,'fixture-cookie','fixture-csrf')
                        session.start_five()
                        if use_book:
                            book=baseline._Book(session,20,lambda _: {},lambda _: None)
                            send=lambda:book._wire('apply','POST',scenario.DEPLOY,body={'linkId':NODE},operation=OP)
                        else:
                            owner=fixture(); session._simple_fork_baseline_ack=owner; session.bind_five(owner)
                            path=ppp.ppp.RELAY_ROUTE.format(node=NODE)+'/remove'
                            send=lambda:session.request('POST',path,expect=200,json_body={'decision':'confirm','ticket':'c'*64})
                        peer.sendall(f'HTTP/1.1 200 OK\r\n{framing}\r\nConnection: close\r\n\r\n'.encode()+body)
                        peer.shutdown(socket.SHUT_WR)
                        conn=vm_panel.http.client.HTTPConnection('unused',timeout=2); conn.sock=client
                        client.settimeout(2)
                        with patch.object(vm_panel.http.client,'HTTPConnection',return_value=conn) as connect:
                            if ok:
                                self.assertEqual(send(),{'status':'succeeded'})
                            else:
                                with self.assertRaises(RuntimeError): send()
                                self.assertTrue(session._unknown)
                                with self.assertRaisesRegex(RuntimeError,'APPLY_WIRE' if use_book else 'WRITE_UNKNOWN'):
                                    if use_book:
                                        book._wire('apply','POST',scenario.DEPLOY,body={'linkId':'f'*24},operation=BOOT)
                                    else:
                                        session.request('POST',path,expect=200,json_body={'decision':'confirm','ticket':'d'*64})
                            connect.assert_called_once()


class PppTests(unittest.TestCase):
    def test_embedded_r1_reader_compiles_without_running(self):
        compile(ppp.embed(ppp._R1.encode()),'r1-test-actor','exec')

    def test_count_join_refuses_null_and_wrong_boot(self):
        s=Mock(); rows=(BOOT,((8,9,10),)); zero=(BOOT,())
        for sample,count in ((zero,0),(rows,1)):
            s.five_read.return_value=dict(nodeId=NODE,activeSessions=count)
            self.assertEqual(ppp._five_census(s,fixture(),BOOT,lambda:sample,count),count)
        s.five_read.return_value=dict(nodeId=NODE,activeSessions=None)
        with self.assertRaises(RuntimeError): ppp._five_census(s,fixture(),BOOT,lambda:zero,0)
        s.five_read.return_value=dict(nodeId=NODE,activeSessions=0)
        with self.assertRaises(RuntimeError): ppp._five_census(s,fixture(),OP,lambda:zero,0)

    def test_chap_exact_account_transition_and_one_extra_lf(self):
        old=ppp.FIVE_CHAP_OLD; begin,end=ppp.FIVE_CHAP_MARKERS
        default=b'"relay-bootstrap" l2tpd "fixture" 10.255.16.10\n'
        user=b'"testb-fork-lac" l2tpd "my-test-pass" 10.255.16.11\n'
        def block(rows): return (old+b'\n'+begin+b'\n'+rows+end+b'\n',(0o600,0,0))
        before,after,removed=block(default+user),block(default),(old+b'\n',(0o600,0,0))
        ppp._five_chap_join(old,before,after,removed,'my-test-pass','10.255.16.11','10.255.16.10')
        for wrong in [block(user),block(default+user),block(default.replace(b'fixture',b'edited'))]:
            with self.assertRaises(RuntimeError): ppp._five_chap_join(old,before,wrong,removed,'my-test-pass','10.255.16.11','10.255.16.10')
        with self.assertRaises(RuntimeError): ppp._five_chap_join(old,before,after,(old,(0o600,0,0)),'my-test-pass','10.255.16.11','10.255.16.10')

    def test_remove_ticket_requires_stock_form_exact_node_no_ambiguity(self):
        ticket='c'*64
        html=f'<form method="POST" action="/panel/rebuild/relays/{NODE}/l2tp/remove" data-l2tp-remove data-node-id="{NODE}"><input type="hidden" name="ticket" value="{ticket}"></form>'.encode()
        self.assertEqual(ppp._five_remove_ticket(html,NODE),ticket)
        for wrong in (html+html,html.replace(NODE.encode(),b'3'*24),html.replace(b'type="hidden"',b'type="text"')):
            with self.assertRaises(RuntimeError): ppp._five_remove_ticket(wrong,NODE)

    def test_lifecycle_uses_only_owned_disable_and_remove_after_two_mocked_bookends(self):
        owner=fixture(); binding={'nodeId':NODE}; s=Mock(); s.check.return_value=180
        default,local='10.255.16.10','10.255.16.11'
        password='fixture-only-password'
        bootstrap=f'"relay-bootstrap" l2tpd "private" {default}\n'.encode()
        fixture_row=f'"testb-fork-lac" l2tpd "{password}" {local}\n'.encode()
        old=ppp.FIVE_CHAP_OLD; begin,end=ppp.FIVE_CHAP_MARKERS; metadata=(0o600,0,0)
        def chap(rows): return old+b'\n'+begin+b'\n'+rows+end+b'\n',metadata
        def card(login,ip,enabled): return dict(login=login,ip=ip,enabled=enabled,node=NODE,synced=True)
        state={'node':NODE,'status':'installed'}
        def read(accounts,retired=False):
            return dict(cards=[binding],grants=[binding],states=[state],accounts=accounts,locks=0,pending=0,
                        installPin=None if retired else 'e'*32,retired=retired)
        rb=card('relay-bootstrap',default,True); lac=card('testb-fork-lac',local,True)
        readback=Mock(side_effect=[read([rb]),read([rb,lac]),read([rb,{**lac,'enabled':False}]),read([],True)])
        record=Mock()
        lifecycle=ppp.Lifecycle(s,owner,SimpleNamespace(r_boot=BOOT),binding,time.monotonic()+600,lambda:None,readback,record)
        lifecycle.target=Mock(side_effect=[(old,metadata),(chap(bootstrap),old),chap(bootstrap+fixture_row),
            (BOOT,()),(BOOT,()), 8,8, (BOOT,()),(BOOT,()), chap(bootstrap+fixture_row),chap(bootstrap),(old+b'\n',metadata)])
        ticket='c'*64
        html=(f'<form method="POST" action="/panel/rebuild/relays/{NODE}/l2tp/remove" data-l2tp-remove data-node-id="{NODE}">'
              f'<input type="hidden" name="ticket" value="{ticket}"></form>').encode()
        s.five_read.side_effect=[{'nodeId':NODE,'activeSessions':n} for n in (0,1,0)]+[html]
        s.request.side_effect=[dict(executionMode='rebuild',status='disabled',login='testb-fork-lac',relayCount=1,sessionsTerminated=0),
                               dict(executionMode='rebuild',status='not_installed',nodeId=NODE)]
        window=Mock(); window.checkpoint.return_value={'boot':BOOT,'identity':{'ifindex':8,'l2tp':{'ids':[9,10,11,12]}}}
        with patch.object(ppp,'r1',side_effect=[(old,metadata),(BOOT,())]), patch.object(ppp.ppp,'_r1_read') as native:
            lifecycle.seed()
            lifecycle.installed(state,default)
            lifecycle.before_dial(password,local)
            lifecycle.one(window,lambda:None)
            lifecycle.finish(password,local)
            native.assert_called_once()
            with self.assertRaises(RuntimeError): lifecycle.finish(password,local)
        self.assertEqual([call.args[0] for call in window.checkpoint.call_args_list],['census-before','census-after'])
        self.assertEqual([call.args[1].rsplit('/',1)[1] for call in s.request.call_args_list],['disable','remove'])
        self.assertEqual([call.args[1] for call in s.five_read.call_args_list],['census','census','census','remove-preview'])
        for secret in (password,ticket,'private'):
            self.assertNotIn(secret,str(record.call_args_list))

    def test_unknown_disable_does_not_preview_or_retry(self):
        owner=fixture(); s=Mock(); s.check.return_value=180
        s.five_read.return_value={'nodeId':NODE,'activeSessions':0}
        s.request.side_effect=RuntimeError('lost ACK')
        binding={'nodeId':NODE}; prep=SimpleNamespace(r_boot=BOOT)
        lifecycle=ppp.Lifecycle(s,owner,prep,binding,time.monotonic()+600,lambda:None,Mock(),Mock())
        lifecycle.stage='one'; lifecycle.state={'x':1}; lifecycle.pin='a'*32
        lifecycle.old=ppp.FIVE_CHAP_OLD
        old=ppp.FIVE_CHAP_OLD; begin,end=ppp.FIVE_CHAP_MARKERS
        row=b'"testb-fork-lac" l2tpd "fixture" 10.255.16.11\n'
        data=old+b'\n'+begin+b'\n'+row+end+b'\n'
        lifecycle.enabled={b'testb-fork-lac':(row,b'10.255.16.11')}
        lifecycle.read=Mock(return_value={'grants':[binding],'states':[lifecycle.state],'installPin':lifecycle.pin,
                                          'accounts':[{'login':'relay-bootstrap'},{'login':'testb-fork-lac'}]})
        lifecycle.target=Mock(side_effect=[(BOOT,()),(BOOT,()),(data,(0o600,0,0))])
        with patch.object(ppp,'r1',return_value=(BOOT,())), self.assertRaisesRegex(RuntimeError,'lost ACK'):
            lifecycle.finish('fixture','10.255.16.11')
        with self.assertRaisesRegex(RuntimeError,'FIVE_REMOVE_STAGE'): lifecycle.finish('fixture','10.255.16.11')
        s.request.assert_called_once()
        self.assertEqual([call.args[1] for call in s.five_read.call_args_list],['census'])
