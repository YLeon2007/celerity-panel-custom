"""Offline doubles and local socket pairs, never a guest or credential file."""
import unittest
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import json
import socket
from threading import Event, Thread
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm
import vm_five_client as five
import vm_five_relay as ppp
import vm_panel
from vm_guest import panel_log_frames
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

    def test_failed_ordinary_main_still_checks_geo_and_reports_hold(self):
        b, attempted = fixture(), []
        def flow(request, timeout):
            attempted.append(request.lane)
            if request.lane == 'default':
                raise five.Hold('FIVE_CLIENT_FLOW_BINDING')
            return scenario.Flow(request.nonce, request.target.host, request.target.tls_sha256,
                                 ('P', 'R1', 'A'), 'b' * 64)
        with self.assertRaises(five.Hold):
            five.main_geo_obs(b, flow, remaining=lambda: 7)
        self.assertEqual(attempted, ['default', 'geo'])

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
                ('Transfer-Encoding: chunked',f'{len(payload):x}\r\n'.encode()+payload+b'\r\n0\r\n\r\n',True),
                ('Transfer-Encoding: Chunked',b'1;phase="a;b"\r\n'+payload[:1]+b'\r\n'+
                 f'{len(payload)-1:X}\r\n'.encode()+payload[1:]+b'\r\n00\r\nX-Fixture: done\r\n\r\n',True),
                ('Transfer-Encoding: chunked',f'{len(payload):x}\r\n'.encode()+payload+b'\r\n0\r\n',False),
                ('Content-Length: 13',b'{"x":1,"x":2}',False),
                *((f'Content-Length: {len(body)}', body, False) for body in (
                    b'{"status":"succeeded","extra":NaN}',
                    b'{"status":"succeeded","extra":[Infinity]}',
                    b'{"status":"succeeded","extra":{"value":-Infinity}}',
                    b'{"status":"succeeded","extra":1e400}',
                    b'{"status":"succeeded","extra":-1e400}',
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


@contextmanager
def stocked_socket(raw, *, finish=True):
    """Feed actual HTTP bytes; only replace the connector's destination."""
    client, peer = socket.socketpair()
    with client, peer:
        peer.settimeout(2)
        peer.sendall(raw)
        if finish:
            peer.shutdown(socket.SHUT_WR)
        conn = vm_panel.http.client.HTTPConnection('unused')
        conn.sock = client
        with patch.object(vm_panel.http.client, 'HTTPConnection', return_value=conn) as connect:
            yield peer
            connect.assert_called_once()


def raw_reply(fields, body, status=b'200 OK'):
    return b'HTTP/1.1 ' + status + b'\r\n' + fields + b'\r\n\r\n' + body


class FixedWireTests(unittest.TestCase):
    def setUp(self):
        self.log = []
        token = vm_panel.HTTP_ERRORS.set((self.log.append, ['local-credential', TOKEN]))
        self.addCleanup(vm_panel.HTTP_ERRORS.reset, token)

    def test_rejects_malformed_headers_chunks_and_trailers(self):
        chunked = b'Transfer-Encoding: chunked'
        valid_data = b'2\r\n{}\r\n'
        for name, wire, code in (
            ('mixed', raw_reply(chunked+b'\r\nContent-Length: 2', valid_data+b'0\r\n\r\n'), 'FRAMING'),
            ('duplicate-length', raw_reply(b'Content-Length: 2\r\ncontent-length: 2', b'{}'), 'FRAMING'),
            ('duplicate-coding', raw_reply(chunked+b'\r\nTransfer-Encoding: chunked', valid_data+b'0\r\n\r\n'), 'FRAMING'),
            ('list-length', raw_reply(b'Content-Length: 2, 2', b'{}'), 'FRAMING'),
            ('leading-zero-length', raw_reply(b'Content-Length: 02', b'{}'), 'FRAMING'),
            ('signed-length', raw_reply(b'Content-Length: +2', b'{}'), 'FRAMING'),
            ('coding-list', raw_reply(b'Transfer-Encoding: gzip, chunked', valid_data), 'FRAMING'),
            ('length-extra', raw_reply(b'Content-Length: 2', b'{}!'), 'FRAMING'),
            ('chunk-extra', raw_reply(chunked, valid_data+b'0\r\n\r\n!'), 'FRAMING'),
            ('duplicate-field', raw_reply(b'Content-Length: 2\r\nX-A: x\r\nx-a: y', b'{}'), 'FRAMING'),
            ('duplicate-trailer', raw_reply(chunked, valid_data+b'0\r\nX-A: x\r\nx-a: y\r\n\r\n'), 'FRAMING'),
            ('missing-framing', raw_reply(b'X-Foo: yes', b'{}'), 'FRAMING'),
            ('bad-header-before-length', raw_reply(b'X invalid\r\nContent-Length: 2', b'{}'), 'FRAMING'),
            ('folded-length', raw_reply(b'Content-Length: 2\r\n\t2', b'{}'), 'FRAMING'),
            ('early-header-end', b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n', 'TRUNCATED'),
            ('oversize-length', raw_reply(b'Content-Length: 1048577', b''), 'SIZE'),
            ('overflow-length', raw_reply(b'Content-Length: '+b'9'*4500, b''), 'SIZE'),
            ('oversize-chunk', raw_reply(chunked, b'100001\r\n'), 'SIZE'),
            ('overflow-chunk', raw_reply(chunked, b'f'*4500+b'\r\n'), 'SIZE'),
            ('cumulative-chunks', raw_reply(chunked, b'1\r\nx\r\n100000\r\n'), 'SIZE'),
            ('bad-hex', raw_reply(chunked, b'0x2\r\n{}\r\n0\r\n\r\n'), 'FRAMING'),
            ('bad-extension', raw_reply(chunked, b'2;foo="bad\r\n{}\r\n0\r\n\r\n'), 'FRAMING'),
            ('no-data-crlf', raw_reply(chunked, b'2\r\n{}xx0\r\n\r\n'), 'FRAMING'),
            ('bare-lf', raw_reply(chunked, b'2\n{}\r\n0\r\n\r\n'), 'FRAMING'),
            ('short-chunk', raw_reply(chunked, b'3\r\n{}'), 'TRUNCATED'),
            ('no-zero', raw_reply(chunked, valid_data), 'TRUNCATED'),
            ('no-trailer-terminator', raw_reply(chunked, valid_data+b'0\r\n'), 'TRUNCATED'),
            ('lost-after-trailer', raw_reply(chunked, valid_data+b'0\r\nX-Test: local-credential\r\n'), 'TRUNCATED'),
            ('partial-trailer', raw_reply(chunked, valid_data+b'0\r\nX-Test: local-credential\r'), 'TRUNCATED'),
            ('bare-lf-trailers', raw_reply(chunked, valid_data+b'0\r\n\n'), 'FRAMING'),
            ('bad-trailer', raw_reply(chunked, valid_data+b'0\r\nX-Secret local-credential\r\n\r\n'), 'FRAMING'),
            ('framing-trailer', raw_reply(chunked, valid_data+b'0\r\nContent-Length: 2\r\n\r\n'), 'FRAMING'),
            ('oversize-trailer', raw_reply(chunked, valid_data+b'0\r\nX: '+b'a'*8192+b'\r\n\r\n'), 'SIZE'),
        ):
            with self.subTest(name=name), stocked_socket(wire):
                with self.assertRaisesRegex(RuntimeError, '^PANEL_HTTP_'+code+'$'):
                    vm_panel._http_request('GET', '/api/nodes', 1, {'Connection':'close'}, fixed=True)
                row = vm.panel_http_error(self.log.pop())
                self.assertEqual((row['status'], row['error']['code'], row['message']),
                                 (200, 'PANEL_HTTP_'+code, None))
                self.assertFalse(self.log)

    def test_legacy_complete_connector_retains_its_original_trailer_behavior(self):
        with stocked_socket(raw_reply(b'Transfer-Encoding: chunked', b'2\r\n{}\r\n0\r\n')):
            status, _, body = vm_panel._http_request('GET','/api/nodes',1,{'Connection':'close'},complete=True)
        self.assertEqual((status, body), (200, b'{}'))
        self.assertFalse(self.log)

    def test_preview_json_and_status_refusals_cross_safe_log_frames(self):
        for status, body, expect, code in (
            (200,b'{"x":{"x":1,"\\u0078":"local-credential"}}',200,'JSON'),
            (200,b'{"x":NaN}',200,'JSON'),
            (200,b'{"x":1e999}',200,'JSON'),
            (200,b'null',200,'JSON'),
            (200,b'',200,'JSON'),
            (200,b'{"message":"local-credential"}',201,'STATUS'),
            (409,b'{"error":{"code":"LOCAL_CREDENTIAL","message":"local-credential"}}',200,'STATUS'),
        ):
            with self.subTest(status=status, code=code):
                wire = raw_reply(f'Content-Length: {len(body)}'.encode(), body, f'{status} Synthetic'.encode())
                session = PanelSession(lambda: 5, 'fixture-cookie', 'fixture-csrf')
                session.start_five()
                book = baseline._Book(session, 2, lambda _: None, lambda _: None)
                with stocked_socket(wire):
                    with self.assertRaisesRegex(RuntimeError, f'^SIMPLE_FORK_BASELINE_PREVIEW_HTTP_{status}$'):
                        book._wire('preview', 'POST', scenario.PREVIEW, body={'linkId':NODE}, operation=OP, expect=expect)
                raw, = self.log
                self.log.clear()
                self.assertNotIn(b'local-credential', raw)
                self.assertNotIn(b'LOCAL_CREDENTIAL', raw)
                nonce = 'e'*32
                frames = iter(line.decode() for line in panel_log_frames(nonce, '1', raw, tag='PANEL_HTTP_ERROR'))
                _, projection = vm.receive_panel_log(vm.decode_frame(next(frames), 'PANEL_HTTP_ERROR'), nonce,
                                                    lambda: next(frames), http_seq=1)
                self.assertEqual(vm.panel_http_error(projection), {
                    'method': 'POST', 'path': scenario.PREVIEW, 'status': status, 'operationId': OP,
                    'error': {'code': 'PANEL_HTTP_'+code, 'check': None}, 'message': None,
                    'truncated': False, 'fixed': True,
                })
                self.assertTrue(session._unknown)

    def test_fixed_preview_and_anonymous_subscription_accept_stock_shapes(self):
        owner = fixture()
        for chunked in (True, False):
            session = PanelSession(lambda: 5, 'fixture-cookie', 'fixture-csrf')
            session.start_five()
            session._simple_fork_baseline_ack = owner
            session.bind_five(owner)
            book = baseline._Book(session, 2, lambda _: None, lambda _: None)
            preview = {'allowed': True, 'previewId': 'f'*128, 'nodes': []}
            for raw, content, send, expected in (
                (json.dumps(preview).encode(), b'application/json',
                 lambda: book._wire('preview', 'POST', scenario.PREVIEW, body={'linkId':NODE}, operation=OP), preview),
                (RAW, b'text/plain; charset=utf-8', lambda: session.five_read(owner,'subscription',token=TOKEN), RAW),
            ):
                wire = raw_reply(b'Content-Type: '+content+b'\r\n'+(
                    b'Transfer-Encoding: chunked' if chunked else f'Content-Length: {len(raw)}'.encode()),
                    f'{len(raw):x}\r\n'.encode()+raw+b'\r\n0\r\n\r\n' if chunked else raw)
                # Mirror the stock server's response to Connection: close.
                with stocked_socket(wire) as peer:
                    self.assertEqual(send(), expected)
                    sent = peer.recv(8192)
                    if content.startswith(b'text/plain'):
                        self.assertTrue(sent.startswith(f'GET /api/files/{TOKEN}?format=raw HTTP/1.1\r\n'.encode()))
                        self.assertNotIn(b'\r\nCookie:', sent)
                        self.assertNotIn(b'\r\nX-CSRF-Token:', sent)
                    else:
                        self.assertTrue(sent.startswith(f'POST {scenario.PREVIEW} HTTP/1.1\r\n'.encode()))
                        self.assertIn(f'\r\nX-Rebuild-Operation-Id: {OP}\r\n'.encode(), sent)
            self.assertFalse(self.log)

    def test_census_rejects_nonfinite_json_and_subscription_diagnostics_hide_token(self):
        owner = fixture()
        session = PanelSession(lambda: 5, 'fixture-cookie', 'fixture-csrf')
        session.start_five()
        session._simple_fork_baseline_ack = owner
        session.bind_five(owner)
        payload = b'{"activeSessions":Infinity}'
        with stocked_socket(raw_reply(b'Content-Type: application/json\r\nCache-Control: no-store\r\n'+
                                      f'Content-Length: {len(payload)}'.encode(), payload)):
            with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_FIVE_READ_REPLY$'):
                session.five_read(owner,'census')
        self.assertEqual(vm.panel_http_error(self.log.pop())['error']['code'], 'PANEL_HTTP_JSON')
        with stocked_socket(raw_reply(b'Content-Type: text/html\r\nContent-Length: 0', b'')):
            with self.assertRaisesRegex(RuntimeError, '^PANEL_EXERCISE_FIVE_READ_REPLY$'):
                session.five_read(owner,'subscription',token=TOKEN)
        raw, = self.log
        self.assertNotIn(TOKEN.encode(), raw)
        row = vm.panel_http_error(raw)
        self.assertIsNone(row['path'])
        self.assertEqual(row['error']['code'], 'PANEL_HTTP_METADATA')

    def test_bounded_deadline_does_not_reset_on_chunk_trickles(self):
        with stocked_socket(raw_reply(b'Transfer-Encoding: chunked', b'1\r\nx\r\n'), finish=False) as peer:
            stop = Event()
            def trickle():
                for _ in range(25):
                    if stop.wait(.02):
                        return
                    try:
                        peer.sendall(b'1\r\nx\r\n')
                    except BrokenPipeError:
                        return
                peer.sendall(b'0\r\n\r\n')
            worker = Thread(target=trickle)
            worker.start()
            try:
                with self.assertRaisesRegex(RuntimeError, '^PANEL_HTTP_TIMEOUT$'):
                    vm_panel._http_request('GET','/api/nodes',.25,{'Connection':'close'},fixed=True)
            finally:
                stop.set()
                worker.join(2)
            self.assertFalse(worker.is_alive())
        row = vm.panel_http_error(self.log.pop())
        self.assertEqual((row['status'], row['error']['code']), (200, 'PANEL_HTTP_TIMEOUT'))

    def test_consumer_rejects_untyped_200_and_fixed_untrusted_fields(self):
        with stocked_socket(b'HTTP/1.1 999 Invalid\r\nContent-Length: 0\r\n\r\n'):
            with self.assertRaisesRegex(RuntimeError, '^PANEL_HTTP_STATUS$'):
                vm_panel._http_request('GET','/api/nodes',1,{'Connection':'close'},fixed=True)
        row = vm.panel_http_error(self.log.pop())
        self.assertIsNone(row['status'])
        row['status'] = 200
        self.assertEqual(vm.panel_http_error(json.dumps(row)), row)
        for invalid in ({k:v for k,v in row.items() if k != 'fixed'}, {**row, 'fixed': 1},
                        {**row, 'message': 'unapproved'}, {**row, 'truncated': True},
                        {**row, 'error': {'code': 'ARBITRARY', 'check': None}},
                        {**row, 'error': {**row['error'], 'check': 'ARBITRARY'}},
                        {**row, 'status': None, 'error': {'code':'PANEL_HTTP_JSON','check':None}}):
            with self.assertRaisesRegex(RuntimeError, '^VM_PANEL_HTTP_ERROR_SHAPE$'):
                vm.panel_http_error(json.dumps(invalid))
        with self.assertRaisesRegex(RuntimeError, '^VM_PANEL_HTTP_ERROR_JSON$'):
            vm.panel_http_error('{"message":"hidden",'+json.dumps(row)[1:])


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
