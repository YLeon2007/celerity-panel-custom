"""Fast refusal tests; the separate stock-composer fixture exercises real sockets."""
from contextlib import nullcontext
from dataclasses import replace
import errno
import hashlib
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

import subscriber_flow as sf

from simple_fork_scenario import FlowRequest, Target
from subscriber_flow import (AccessLog, Destination, Hops, LogMark, OriginReceipt, Refused, attributed_path,
                             access_rows, ownership, sample)


class SubscriberTests(unittest.TestCase):
    def setUp(self):
        self.request = FlowRequest('baseline', 'geo', Target('geo.fixture.invalid', 'a' * 64), 'b' * 32)
        self.destination = Destination(self.request.target, '198.51.100.52', 24443)
        self.hops = Hops('subscriber', ('to-r1', 'to-r2'), ('from-p1', 'from-p2'),
                         (('r1-a', 'r1-b'), ('r2-a', 'r2-b')),
                         (('from-r1-a', 'from-r1-b'), ('from-r2-a', 'from-r2-b')))
        self.accepted = OriginReceipt(self.request.nonce, self.request.target.host,
                                      ('198.51.100.52', 24443), ('198.51.100.52', 34912), 'A', 412)
        self.rows = {'P': (('subscriber', 'to-r1'),), 'R1': (('from-p1', 'r1-a'),), 'R2': (),
                     'A': (('from-r1-a', 'freedom'),), 'B': ()}

    def test_client_reports_original_socket_and_dialer_errors_without_text(self):
        deadline = time.monotonic() + 2
        trace = sf.ClientTrace()
        with patch.object(sf.ssl.SSLContext,'load_verify_locations'), \
             patch.object(sf.socket,'create_connection',side_effect=OSError(errno.ECONNREFUSED,'private text')), \
             self.assertRaisesRegex(sf.Refused,'^TEST_SUBSCRIBER_HTTPS_IO$'):
            sf.https(12345,self.destination,self.request.nonce,'trust',deadline,trace=trace)
        self.assertEqual(trace.stage,'socks-connect')
        assert trace.error is not None
        self.assertEqual(trace.error['errno'],errno.ECONNREFUSED)
        self.assertIn(trace.error['frame']['function'],('https','_execute_mock_call'))
        self.assertEqual(trace.tcp,{'sent':0,'received':0})
        self.assertNotIn('private text',str(trace.error))
        trace = sf.ClientTrace()
        with patch('builtins.open',side_effect=PermissionError(errno.EACCES,'private path')), \
             self.assertRaises(PermissionError):
            with sf.subscriber('unused',None,deadline,trace=trace):
                self.fail('unreadable binary started')
        self.assertEqual(trace.stage,'socks-connect')
        assert trace.error is not None
        self.assertEqual(trace.error['errno'],errno.EACCES)
        self.assertNotIn('private path',str(trace.error))

    def test_client_distinguishes_socks_reply_tls_and_http_refusals(self):
        deadline = time.monotonic()+2
        connect = b'\x05\x00\x00\x01'
        for stage,code,reply in (
                ('socks-reply','SOCKS_CONNECT',[b'\x05\x00',b'\x05\x05\x00\x01']),
                ('tls','TLS_VERIFY',[b'\x05\x00',connect,b'\x00'*6]),
                ('http','HTTPS_RESPONSE',[b'\x05\x00',connect,b'\x00'*6])):
            with self.subTest(stage=stage):
                sock = Mock()
                sock.recv.side_effect = reply
                sock.dup.side_effect = OSError('meter unavailable')
                tls = Mock()
                secure = Mock()
                dest = self.destination
                if stage == 'tls':
                    tls.wrap_socket.side_effect = sf.ssl.SSLCertVerificationError(1,'raw cert text')
                elif stage == 'http':
                    dest = replace(self.destination,target=replace(self.destination.target,
                                   tls_sha256=hashlib.sha256(b'fixture leaf').hexdigest()))
                    tls.wrap_socket.return_value = nullcontext(secure)
                    secure.getpeercert.return_value = b'fixture leaf'
                    secure.recv.return_value = b'x'*len(sf._head(self.request.nonce))
                trace = sf.ClientTrace()
                with patch.object(sf.ssl,'SSLContext',return_value=tls), \
                     patch.object(sf.socket,'create_connection',return_value=nullcontext(sock)), \
                     self.assertRaisesRegex(sf.Refused,'^TEST_SUBSCRIBER_'+code+'$'):
                    sf.https(12345,dest,self.request.nonce,'trust',deadline,trace=trace)
                self.assertEqual(trace.stage,stage)
                assert trace.error is not None
                self.assertEqual(trace.error['code'],'TEST_SUBSCRIBER_'+code)
                self.assertNotIn('raw cert text',str(trace.error))

    def socks_start(self, outcomes):
        from contextlib import ExitStack
        ports = [24601,24602,24603]
        events = []
        trace = sf.ClientTrace()
        start = time.monotonic()+2
        with ExitStack() as stack:
            binary = stack.enter_context(tempfile.NamedTemporaryFile())
            stack.enter_context(patch.object(sf,'XRAY_SHA256',hashlib.sha256(b'').hexdigest()))
            reserve = []
            for port in ports:
                sock = MagicMock()
                sock.__enter__.return_value = sock
                sock.getsockname.return_value = ('127.0.0.1',port)
                reserve.append(sock)
            stack.enter_context(patch.object(sf.socket,'socket',side_effect=reserve))
            settings = Mock()
            settings.config.side_effect = lambda n: {'fixturePort':n}
            children = []
            rows = []
            def spawn(*a,**kw):
                i = len(children)
                port,mode = ports[i],outcomes[i]
                pid = 320+i
                out = stack.enter_context(tempfile.TemporaryFile())
                if mode == 'bind':
                    out.write(f'Failed to start: listen tcp 127.0.0.1:{port}: bind: address already in use\n'.encode())
                    out.seek(0)
                kid=Mock(pid=pid,stdout=out)
                kid.poll.return_value = 255 if mode in ('bind','unknown-exit') else None
                kid.wait.side_effect = lambda **_: events.append(('wait',port)) or 0
                kid.terminate.side_effect = lambda: events.append(('term',port))
                children.append(kid)
                events.append(('start',port))
                return kid
            def query(argv,**kw):
                port = int(argv[-1].rsplit(':',1)[1]); i = ports.index(port)
                mode=outcomes[i]; pid=children[i].pid
                claim=f'("xray",pid={pid},fd=5)'
                if mode == 'duplicate': claim+=f',("xray",pid={pid},fd=6)'
                if mode == 'foreign': claim='("mongo",pid=912,fd=9)'
                if mode == 'shared': claim+=',("mongo",pid=912,fd=9)'
                row=f'LISTEN 0 4096 127.0.0.1:{port} 0.0.0.0:* users:({claim})'
                if mode == 'two-rows': row+='\n'+row
                if mode in ('bind','unknown-exit'): row=''
                rows.append(row)
                return Mock(stdout=row+'\n' if row else '')
            stack.enter_context(patch.object(sf.subprocess,'Popen',side_effect=spawn))
            stack.enter_context(patch.object(sf.subprocess,'run',side_effect=query))
            try:
                with sf.subscriber(binary.name,settings,start,trace=trace) as port:
                    events.append(('yield',port))
            except sf.Refused as exc:
                events.append(('hold',str(exc)))
        return events,trace,rows

    def test_socks_foreign_pid_reaps_child_and_retries_on_new_port(self):
        events,trace,_ = self.socks_start(['foreign','own'])
        self.assertEqual(events,[('start',24601),('term',24601),('wait',24601),('start',24602),
                                 ('yield',24602),('term',24602),('wait',24602)])
        self.assertIsNone(trace.error)

    def test_socks_duplicate_pid_for_one_listener_is_allowed(self):
        events,trace,_ = self.socks_start(['duplicate'])
        self.assertIn(('yield',24601),events)
        self.assertIsNone(trace.error)

    def test_socks_three_foreign_pids_retains_only_last_full_ss_row(self):
        import vm_fork_traffic as traffic
        events,trace,rows = self.socks_start(['foreign']*3)
        self.assertEqual([e for e in events if e[0]=='start'],[('start',24601),('start',24602),('start',24603)])
        self.assertEqual(events[-2:],[('wait',24603),('hold','TEST_SUBSCRIBER_SOCKS_OWNER')])
        assert trace.error is not None
        self.assertEqual(trace.error['socksOwner']['ss'],rows[-1:])
        self.assertEqual(trace.error['socksOwner']['attempt'],3)
        self.assertTrue(traffic.valid_error(traffic.decode(traffic.encode(trace.error))))
        trace.error['socksOwner']['ss'][0] += ' config={}'
        self.assertFalse(traffic.valid_error(trace.error))

    def test_socks_never_accepts_shared_owner_or_two_rows(self):
        events,trace,_ = self.socks_start(['shared','duplicate'])
        self.assertNotIn(('yield',24601),events)
        self.assertIn(('yield',24602),events)
        self.assertIsNone(trace.error)
        events,trace,_ = self.socks_start(['two-rows'])
        self.assertEqual(events[-1],('hold','TEST_SUBSCRIBER_SOCKS_OWNER'))
        assert trace.error is not None
        self.assertEqual(trace.error['socksOwner']['rowCount'],2)

    def test_socks_retries_only_exact_bind_conflict_on_child_exit(self):
        events,trace,_ = self.socks_start(['bind','own'])
        self.assertEqual(events[:4],[('start',24601),('wait',24601),('start',24602),('yield',24602)])
        self.assertIsNone(trace.error)
        events,trace,_ = self.socks_start(['unknown-exit'])
        self.assertEqual(events,[('start',24601),('wait',24601),('hold','TEST_SUBSCRIBER_XRAY_EXIT')])

    def test_path_is_observed_and_lane_is_not_a_path_hint(self):
        self.assertEqual(attributed_path(self.hops, self.rows, self.accepted), ('P', 'R1', 'A'))
        wrong_lane = dict(self.rows, R1=(), R2=(('from-p2', 'r2-b'),), P=(('subscriber', 'to-r2'),),
                          A=(), B=(('from-r2-b', 'freedom'),))
        self.assertEqual(attributed_path(self.hops, wrong_lane, replace(self.accepted, gateway='B')), ('P', 'R2', 'B'))

    def test_missing_is_not_positive_conflict_never_hashes(self):
        self.assertIsNone(attributed_path(self.hops, dict(self.rows, R1=()), self.accepted))
        for rows, accepted in [(dict(self.rows, R2=(('from-p2', 'r2-a'),)), self.accepted),
                               (dict(self.rows, P=(('probe-port', 'to-r1'),)), self.accepted),
                               (dict(self.rows, R1=self.rows['R1'] * 2), self.accepted),
                               (dict(self.rows, A=(('from-r2-a', 'freedom'),)), self.accepted),
                               (self.rows, replace(self.accepted, gateway='B'))]:
            with self.subTest(rows=rows), self.assertRaises(Refused):
                attributed_path(self.hops, rows, accepted)

    def test_only_complete_exact_destination_rows(self):
        log = (b'2026/12/01 from 127.0.0.1:9 accepted tcp:198.51.100.52:24443 [subscriber -> to-r1]\n'
               b'2026/12/01 from 127.0.0.1:9 accepted tcp:198.51.100.52:443 [probe -> to-r2]\n'
               b'2026/12/01 from 127.0.0.1:9 accepted tcp:198.51.100.52:24443 [inside >> freedom]\n'
               b'2026/12/01 from 127.0.0.1:9 accepted tcp:198.51.100.52:24443 [in -> incomplete]')
        self.assertEqual(access_rows(log, self.destination), (('subscriber', 'to-r1'), ('inside', 'freedom')))
        with self.assertRaises(Refused):
            access_rows(log + b'\nfrom unknown accepted tcp:198.51.100.52:24443 [bad-row]\n', self.destination)
        with self.assertRaises(Refused):
            access_rows(log + b'\nfrom 127.0.0.1:9 accepted tcp:other.fixture.invalid:24443 [in -> out]\n',
                        self.destination)

    def test_matching_tags_cannot_substitute_for_matching_subscriber_peer(self):
        class Window:
            def __init__(self, data):
                self.data = data

            def mark(self):
                return LogMark((1, '2', 3, 4), 0)

            def window(self, _mark):
                return self.data

        sources = {role: Window(b''.join(
            (f'from tcp:127.0.0.1:{8 if role == "A" else 9} accepted tcp:geo.fixture.invalid:24443 '
             f'[{tag_in} -> {tag_out}]\n').encode() for tag_in, tag_out in rows)) for role, rows in self.rows.items()}
        with self.assertRaisesRegex(Refused, 'FLOW_PEER_JOIN'):
            sample(self.request, self.destination, self.hops, sources,
                   lambda *_: self.request.target.tls_sha256, lambda *_: self.accepted,
                   lambda *_: self.fail('conflicting flow escaped'), 1)

    def test_log_window_refuses_rotation_and_truncation(self):
        with tempfile.TemporaryDirectory() as temp:
            access = Path(temp) / 'access.log'
            access.write_bytes(b'prior\n')
            observer = AccessLog(str(access), os.getpid())
            mark = observer.mark()
            with access.open('ab') as out:
                out.write(b'new\n')
            self.assertEqual(observer.window(mark), b'new\n')
            access.write_bytes(b'')
            with self.assertRaisesRegex(Refused, 'LOG_GENERATION'):
                observer.window(mark)
            access.rename(access.with_suffix('.old'))
            access.write_bytes(b'replacement\n')
            with self.assertRaisesRegex(Refused, 'LOG_GENERATION'):
                observer.window(mark)

    def test_ownership_is_exact_live_reverse_tuple(self):
        row = '0 0 [::ffff:198.51.100.52]:34912 [::ffff:198.51.100.52]:24443 users:(("xray",pid=412,fd=37))'
        args = (self.accepted.local, self.accepted.peer, {'A': 412, 'B': 413})
        self.assertEqual(ownership(row, *args), ('A', 412))
        for wrong in (row.replace('34912', '34913'), row.replace('pid=412', 'pid=414'), row + '\n' + row,
                      row.replace('fd=37))', 'fd=37),("xray",pid=413,fd=42))')):
            with self.assertRaises(Refused):
                ownership(wrong, *args)

    def test_only_private_test_destinations(self):
        for address, port in [('127.0.0.1', 24443), ('198.51.100.52', 443), ('198.51.100.52', 25000),
                              ('198.51.100.255', 24443)]:
            with self.assertRaises(Refused):
                Destination(self.request.target, address, port)


if __name__ == '__main__':
    unittest.main()
