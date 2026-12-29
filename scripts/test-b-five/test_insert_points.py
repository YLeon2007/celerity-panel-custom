from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import launcher
import r1_ppp
import r1_ppp_runner as runner
import simple_fork_baseline as baseline
import topology_window as topology
import vm
import vm_five_insert as insert
import vm_fork_ppp as ppp
import vm_guest as guest
from test_insert_cut import inventory_image
from test_vm_five_insert import PanelModel
from vm_five_relay import Lifecycle


class Points(unittest.TestCase):
    def test_first_apply_uses_original_dial_deadline_not_installer_timeout(self):
        now = time.monotonic()
        hard_end = ppp._insertion_ppp_end(now-1,now+1000)
        self.assertEqual(hard_end,now-1+insert.scaled(r1_ppp.MAX_SECONDS))
        self.assertEqual(ppp._insertion_ppp_end(now-1,now+190),now+190)
        watch_end = hard_end-insert.scaled(ppp.INSERT_CLEANUP_SECONDS)
        fence = Mock()
        w = insert.Window(SimpleNamespace(check=lambda:1000),read=None,probes=None,
                          retain=Mock(),timeout=1000,ppp_fence=fence,deadline=watch_end)
        w.wire_hooks('apply-priority',cap=insert.scaled(120))[0]()
        fence.assert_called_once_with('dispatch-apply-priority',watch_end)
        self.assertEqual(w.end,watch_end)

    def test_active_census_cannot_spend_cleanup_reserve(self):
        panel = baseline.vm_panel
        node, boot = 'a'*24,'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
        session = panel.PanelSession(lambda:600,'offline-cookie','offline-csrf')
        owner = session._five_owner = SimpleNamespace(plan=SimpleNamespace(primary=node))
        session._five_fixed = True
        wire = Lifecycle(session,owner,SimpleNamespace(r_boot=boot),dict(nodeId=node),
                         time.monotonic()+45,lambda:None,Mock(),Mock())
        wire.stage = 'zero'
        original = wire.deadline
        end = time.monotonic()+1
        wire.deadline = min(wire.deadline,end)
        frame = dict(boot=boot,identity=dict(ifindex=6,l2tp=dict(ids=[11,12,13,14])))
        raw = json.dumps(dict(nodeId=node,activeSessions=1)).encode()
        with session.five_insert_work(owner,end), \
             patch.object(panel,'_fixed_http_request',return_value=(200,{
                 'content-type':'application/json','cache-control':'no-store'},raw)) as census, \
             patch('vm_five_relay.r1',return_value=6) as target:
            five = ppp._FiveOrdinary(wire)
            five.one(SimpleNamespace(checkpoint=lambda _:frame),lambda:None)
        with self.assertRaisesRegex(RuntimeError,'FIVE_BUDGET'), session.five_insert_work(owner,original):
            self.fail('a second work window cannot be entered')
        self.assertTrue(five.active_verified)
        self.assertEqual(census.call_args.kwargs['deadline'],end)
        self.assertTrue(0<census.call_args.args[2]<=1)
        self.assertEqual(len(target.call_args_list),2)
        self.assertTrue(all(call.args[1]==end for call in target.call_args_list))
        self.assertFalse(session._spent or session._operations)

    def test_work_deadline_unwinds_before_lac_cleanup_receipt_gate(self):
        panel = baseline.vm_panel
        for fail in (False,True):
            with self.subTest(fail=fail):
                clock, retained = [100.], []
                session = panel.PanelSession(lambda:115-clock[0],'offline-cookie','offline-csrf')
                owner = session._five_owner = object()
                session._five_fixed = True

                @contextmanager
                def dial():
                    try:
                        yield
                    finally:
                        retained.append(session.check())

                def run():
                    with ExitStack() as stack:
                        stack.enter_context(dial())
                        stack.enter_context(session.five_insert_work(owner,101.))
                        self.assertEqual(session.check(),1.)
                        clock[0] = 102.
                        if fail:
                            session.check()

                with patch.object(panel.time,'monotonic',side_effect=lambda:clock[0]):
                    if fail:
                        with self.assertRaisesRegex(RuntimeError,'FIVE_BUDGET'):
                            run()
                    else:
                        run()
                    self.assertEqual(retained,[13.])
                    with self.assertRaisesRegex(RuntimeError,'FIVE_BUDGET'), session.five_insert_work(owner,110.):
                        self.fail('cleanup cannot make the work window reusable')

    def test_late_r1_checkpoint_stops_within_step_and_poisons_window(self):
        inp, remote_in = os.pipe()
        out, remote_out = os.pipe()
        # The far end stays open but never provides the MARK ACK.
        try:
            with os.fdopen(remote_in,'wb',buffering=0) as commands, os.fdopen(out,'rb',buffering=0) as replies:
                end = time.monotonic()+2
                chan = runner.Checkpoints(SimpleNamespace(stdin=commands,stdout=replies),lambda:None,
                                          'a'*32,'boot','dmi','ppp0',end,('verified',),'a'*64)
                chan._rows.append({})
                w = ppp._InsertionWatch(lambda _:None,Mock(),chan,None,end,{})
                start = time.monotonic()
                with self.assertRaisesRegex(r1_ppp.Hold,'PPP_CALLER_TIMEOUT'):
                    w.checkpoint('verified',start+.18)
                self.assertLess(time.monotonic()-start,.9)
                self.assertEqual(os.read(inp,15),b'MARK verified\n')
                with self.assertRaisesRegex(r1_ppp.Hold,'PPP_CALLER_LABEL'):
                    chan.checkpoint('verified')
        finally:
            os.close(inp)
            os.close(remote_out)

    def test_slow_http_reply_cannot_extend_absolute_write_deadline(self):
        stop = threading.Event()
        started = threading.Event()
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            listener.settimeout(2)
            def origin():
                with listener.accept()[0] as peer:
                    peer.settimeout(1)
                    req = b''
                    while not req.endswith(b'\r\n\r\n{}'):
                        fragment = peer.recv(4096)
                        if not fragment:
                            return
                        req += fragment
                    started.set()
                    peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{')
                    for _ in range(18):
                        if stop.wait(.035):
                            return
                        try:
                            peer.sendall(b' ')
                        except OSError:
                            return
                    peer.sendall(b'}')
            thread = threading.Thread(target=origin)
            thread.start()
            session = SimpleNamespace(check=lambda:1000,_unknown=False,_spent=set(),_operations=set(),
                                      _cookie='offline',_csrf='offline')
            wire = topology._StockWire(session,fixed_precheck=True,absolute_budget=True)
            dispatch, reply = Mock(), Mock()
            start = time.monotonic()
            try:
                with patch.dict(baseline.vm_panel.PORTS,panel=listener.getsockname()[1]):
                    with self.assertRaisesRegex(topology.Hold,'HTTP_TIMEOUT'):
                        wire.request('POST',insert.LINKS,body={},op='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
                                     timeout=.25,wire_hooks=(lambda:None,dispatch,reply))
                self.assertLess(time.monotonic()-start,.55)
                self.assertTrue(started.is_set())
                dispatch.assert_called_once_with()
                reply.assert_not_called()
                wire.fence()
                self.assertTrue(session._unknown)
            finally:
                stop.set()
                thread.join(3)

    def test_budget_fences_send_before_the_request_is_spent(self):
        session = SimpleNamespace(check=lambda: 1000,_unknown=False,_spent=set(),_operations=set(),
                                  _cookie='offline',_csrf='offline')
        fence = Mock()
        w = insert.Window(session, read=None, probes=None, retain=Mock(), timeout=45, ppp_fence=fence)
        with patch('topology_window.http.client.HTTPConnection') as connect:
            with self.assertRaisesRegex(insert.Hold, 'DISPATCH_BUDGET'):
                w.request('POST',insert.LINKS,body={},op='aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',cap=20,
                          wire_hooks=w.wire_hooks('save-priority',cap=20))
        connect.assert_not_called()
        fence.assert_not_called()
        self.assertFalse(session._spent or session._operations)

    def test_apply_reserves_three_post_write_probes_and_identity_check(self):
        session = SimpleNamespace(check=lambda:1000)
        fence = Mock()
        w = insert.Window(session,read=None,probes=None,retain=Mock(),timeout=200,ppp_fence=fence)
        cap = insert.scaled(120)
        with self.assertRaisesRegex(insert.Hold, 'DISPATCH_BUDGET'):
            w.wire_hooks('apply-middle',cap=cap)[0]()
        fence.assert_not_called()

    def test_capture_checks_budget_at_dispatch_not_only_on_entry(self):
        session = SimpleNamespace(_unknown=False,_spent=set(),_operations=set(),_five_fixed=True,
                                  _cookie='offline',_csrf='offline')
        book = SimpleNamespace(cards={},batch='a'*24,committed_anchor='b'*24,session=session,
                               note=Mock(),left=lambda cap:cap)
        fence = Mock(side_effect=insert.Hold('FIVE_INSERT_DISPATCH_BUDGET'))
        with patch.object(baseline.vm_panel,'_http_request') as wire:
            with self.assertRaisesRegex(baseline.Hold, 'PROFILE_SNAPSHOT_WIRE'):
                baseline._Book._wire(book,'profile-snapshot','POST',baseline.SNAPSHOT,
                                    body={'linkId':book.committed_anchor},cap=90,before_dispatch=fence)
        wire.assert_not_called()
        fence.assert_called_once_with()
        self.assertFalse(session._spent or session._operations)

    def test_point_has_one_nonce_per_lane_and_no_retry_after_epoch_drift(self):
        events, samples = [], []
        def check(label, deadline):
            events.append(label)
            raise insert.Hold('STOP')
        def sample(*args, **kwargs):
            samples.append(args)
        p = insert.Points(sample, check, Mock(), Mock())
        with self.assertRaisesRegex(insert.Hold, 'STOP'):
            p.point('before-apply-priority', [], {}, 100)
        self.assertEqual(events, ['before-apply-priority'])
        self.assertFalse(samples)

    def test_zero_drop_or_ambiguous_counter_is_not_cut_proof(self):
        base = dict(dialer='R2', listener='R1', port=25105, activatedNs=10, expiresNs=100,
                    releaseRequestedNs=None, active=True,
                    drops={'dialerToListener': 3, 'listenerToDialer': 0}, ambiguousTCP=0)
        self.assertTrue(insert.cut_row(base, active=True, require_drops=True))
        self.assertFalse(insert.cut_row({**base, 'drops':dict.fromkeys(base['drops'], 0)}, active=True, require_drops=True))
        self.assertFalse(insert.cut_row({**base, 'ambiguousTCP':1}, active=True, require_drops=True))
        self.assertFalse(insert.cut_row({**base, 'port':25102}, active=True, require_drops=True))

    def test_four_original_writes_and_complete_terminal_receipt(self):
        roles = {r:{'boot':f'a0000000-0000-4000-8000-{i:012x}'} for i,r in enumerate(launcher.ROLES,1)}
        session = SimpleNamespace(check=lambda:600, _unknown=False, _spent=set(), _operations=set(),
            _setup_identity=False,_onboarding_wizard=False,_broadcast_wire=None,_cookie='offline',_csrf='offline')
        checks, progress, kinds = [], [], {}
        started = time.monotonic_ns()
        observer_pin = 'e'*64
        def checkpoint(label, _deadline=None):
            t = time.monotonic_ns()
            checks.append(dict(label=label,callerBeforeNs=t,callerAfterNs=t,guestNs=t))
        def record(row):
            progress.append({k:row[k] for k in ('kind','phase','operationId') if k in row})
        with tempfile.TemporaryDirectory() as tmp, (model := PanelModel()).serve():
            root = Path(tmp)
            def retain(pin, payload):
                self.assertNotIn(pin,kinds)
                kinds[pin] = guest.check_evidence(pin,payload)
                (root/(pin+'.json')).write_bytes(payload)
            def keep(**row):
                return insert.keep(retain,**row)
            def sample(wires, lane, nonce, _deadline, *, blocked):
                new = any(edge[:2]==['R1','R2'] for edge in wires)
                path = (() if blocked else insert.GEO if lane=='geo' else
                        (insert.NEW_DEFAULT if new else insert.OLD_DEFAULT) if lane=='default' else
                        (insert.NEW_PPP if new else insert.OLD_PPP))
                kind = 'five-insert-blocked' if blocked else 'five-insert-ppp' if lane=='ppp' else 'five-insert-subscriber'
                host, addr = insert.traffic.LANES['geo' if lane=='geo' else 'default']
                row = dict(kind=kind,lane=lane,nonce=nonce,path=path,epoch={r:[x['boot'],{}] for r,x in roles.items()})
                empty = dict(accepted=False,nonceSeen=False,receipt=None,error=None)
                if lane=='ppp' or blocked:
                    row.update(host=host,target=[addr,24001],arm={},finish={'A':empty,'B':empty},
                               attempt=dict(transport='tcp-ppp0' if lane=='ppp' else 'stock-vless-socks',
                                            source=['127.0.0.1',30000],stage='tls',tcp={'sent':512,'received':0},
                                            error=None,tlsPayloadSent=512,refusal='timeout'))
                if lane=='ppp':
                    row['rpFilter'] = dict.fromkeys(('before','after'),dict(all=0,ppp0=0))
                if not blocked:
                    row.update(origin=dict(gateway=path[-1],nonce=nonce,host=host,local=[addr,24001]),
                               tlsSha256='1'*64,access={'R1':[1]},rawWindowSha256={})
                return path,keep(**row)
            points = insert.Points(sample,checkpoint,retain,session.check)
            w = insert.Window(session,read=model.observe,probes=points,retain=record,timeout=500,
                              ppp_fence=checkpoint,keep_proof=retain)
            def exercise_cut(op,old,middle,wires,_state,paths):
                image = inventory_image()
                expected = {25101:'3'*8,25103:'4'*8,25104:'5'*8,25105:'2'*8}
                encoded = json.dumps(image['native'])
                rename = {expected[port]:short for _,_,port,short in wires}
                image['native'] = json.loads(re.sub(r'(?<=-)[2-5]{8}(?=")',lambda m:rename[m[0]],encoded))
                image['links'] = {lid:{} for lid in model.edges}
                inventory = keep(**image)
                direct = keep(kind='five-insert-no-direct-b',boot=roles['R1']['boot'],wires=wires,r1Main=image['native']['R1']['main'])
                arm = keep(kind='five-insert-cut-arm',operationId=op,deletedLinkId=old,middleLinkId=middle,inventorySha256=inventory)
                record(dict(kind='insert-delete-confirmed',phase='delete-old',operationId=op))
                blocked,_ = points.point('cut-during',wires,dict(default=(),geo=insert.GEO,ppp=()),w.end,blocked=True)
                restored,_ = points.point('cut-restored',wires,paths,w.end)
                observed = dict(dialer='R2',listener='R1',port=25105,active=True,activatedNs=100,expiresNs=1000,
                                releaseRequestedNs=None,ambiguousTCP=0,drops=dict(dialerToListener=1,listenerToDialer=0))
                counter = dict(observed,active=False,releaseRequestedNs=900)
                ledger = dict(unwound=False,carriers=[dict(operationId=op,linkId=middle,armEvidenceSha256=arm)],
                              cutObserved=[observed],restores=[counter],noDirectBSha256=direct,
                              cutPoints={'cut-during':blocked,'cut-restored':restored})
                return image['pppIdentity'],ledger,dict(armSha256=arm,noDirectBSha256=direct,blockedSha256=blocked,
                    recoveredSha256=restored,cutReceiptSha256=insert.traffic.digest(insert.traffic.encode(counter)))
            for label in ('opening',*ppp.INSERT_PPP_LABELS[:4]):
                checkpoint(label)
            p, ledger, proof = w.run(model.cards,model.opening,exercise_cut=exercise_cut)
            for label in ('verified','closing'):
                checkpoint(label)
            def process(binary, pid):
                return dict(pid=pid,startTicks=2011,exeDev=1,exeInode=4,exeSha256=ppp.observer.STOCK[binary])
            r1 = dict(ifname='ppp0',ifindex=9,netnsInode=711,
                xl2tpd=dict(process(ppp.observer.XL,102),invocation='1'*32),pppd=process(ppp.observer.PPP,103),
                l2tp=dict(socketInode=1033,ids=[3,4,1,2],ipv4Mode='pass'))
            identity = keep(kind='five-insert-ppp-identity',pBoot=roles['P']['boot'],r1Boot=roles['R1']['boot'],
                p=p,r1=r1,r1SourceSha256=observer_pin,sshExit=0,callerIntentNs=started,callerJoinedNs=time.monotonic_ns(),
                checkpoints=checks)
            case = dict(schema=insert.SCHEMA,scope=list(insert.SCOPE),teardownVerified=False,writes=w.writes,
                        pppIdentitySha256=identity,**proof)
            guest.insert_case(case,kinds)
            telemetry = dict(kind='insert-card-telemetry',phase='state',role='R1',fields=['traffic.tx'])
            vm.check_insert_case(case,ledger,root,[*progress,telemetry],roles,observer_pin)
            with self.assertRaisesRegex(launcher.Hold,'VM_INSERT_CASE_PROOF'):
                vm.check_insert_case(case,ledger,root,[*progress,dict(telemetry,kind='insert-card-drift',fields=['active'])],
                                     roles,observer_pin)
            self.assertEqual(sum(r[0]=='DELETE' for r in model.calls),1)
            for wrong in (dict(ledger,cutPoints={}), dict(ledger,cutObserved=[]), dict(ledger,noDirectBSha256='0'*64)):
                with self.assertRaisesRegex(launcher.Hold,'VM_INSERT_CASE_PROOF'):
                    vm.check_insert_case(case,wrong,root,progress,roles,observer_pin)
            with self.assertRaisesRegex(launcher.Hold,'VM_INSERT_CASE_PROOF'):
                vm.check_insert_case(case,ledger,root,progress[:-1],roles,observer_pin)
