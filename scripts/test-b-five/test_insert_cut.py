"""Five-insert cut over the existing serial bridge and disposable Ethernet switch."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import socket
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import launcher as l
import vm
import vm_guest as guest
from test_vm_fabric import ipv4
from vm_fabric import Fabric, MAX_CUT_SECONDS

NONCE, SSH, ARCHIVE = 'a'*32, 'b'*32, 'c'*64
HOST = 'f0000000-0000-4000-8000-000000000001'
OP = 'f0000000-0000-4000-8000-000000000002'
PLAN = {'payloadSha256': '1'*64}
OLD, MIDDLE = '1'*24, '2'*24
TARGET = ('R2', 'R1', 25105)
CONFIRMED = {'kind':'insert-delete-confirmed', 'phase':'delete-old', 'operationId':OP}


def raw(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':'))+'\n').encode('ascii')


def retain(context, proof):
    data = raw(proof)
    pin = sha256(data).hexdigest()
    context.retain(pin, data)
    return pin


def inventory_image(*, before=False):
    # The actual NativeRead/insert_inventory redacted shape, not a panel reply.
    wires = {('R1','P',25101):'3'*24, ('A','R1',25103):'4'*24,
             ('B','R2',25104):'5'*24, TARGET:MIDDLE}
    if before:
        wires['B','R1',25102] = OLD
    native = {}
    for pid, role in enumerate(guest.ROLES, 11):
        slot = 'bridge' if role in ('A', 'B') else 'main'
        active = dict(profile=f'{pid:064x}',epoch=[pid, '23456'],in_=[],out=[],refs=[],owners={},
                      unit=dict(ActiveState='active',SubState='running',MainPID=str(pid),
                                InvocationID=f'{pid:032x}',NeedDaemonReload='no',ControlPID='0',Job='',LoadState='loaded'))
        active['in'] = active.pop('in_')
        inactive = dict(profile=None,epoch=None,in_=[],out=[],refs=[],owners={},
                        unit=dict(LoadState='not-found',ActiveState='inactive',MainPID='0'))
        inactive['in'] = inactive.pop('in_')
        native[role] = {slot:active, ('main' if slot == 'bridge' else 'bridge'):inactive}
        for (dialer,listener,port), link in wires.items():
            tag = lambda name: 'rebuild-rp-'+name+'-'+link[-8:]
            if role == listener:
                active['in'].append([port,tag('egress'),'0.0.0.0'])
                active['owners'][str(port)] = ['::',100000+port]
                active['refs'].extend((tag('conn'),tag('egress')))
            if role == dialer:
                active['out'].append([guest.ROLES[listener],port,tag('ingress')])
                active['refs'].extend((tag('dial'),tag('ingress')))
        active['refs'].sort()
    return dict(kind='five-insert-inventory', cardSettings={f'{i:024x}':f'{i:064x}' for i in range(5)},
                native=native, links={lid:dict(sha256=f'{i:064x}',epoch=f'{i:032x}') for i,lid in enumerate(wires.values(),1)},
                pppIdentity=dict(pid=401,start_ticks=20115,ifindex=8,socket_inode=123456,ids=[1,2,3,4]))


def arm_proof(inventory, *, old=OLD, middle=MIDDLE, op=OP):
    return dict(kind='five-insert-cut-arm', operationId=op, deletedLinkId=old, middleLinkId=middle,
                inventorySha256=inventory)


def raw_cut(emit, pin, *, seq=1, carrier=TARGET, middle=MIDDLE, op=OP, seconds=1):
    dialer, listener, port = carrier
    emit(guest.serial_frame('FABRIC_REQUEST',dict(nonce=NONCE,seq=seq,op='cut',seconds=seconds,
               carrier=dict(dialer=dialer,listener=listener,port=port,linkId=middle,
                            operationId=op,armEvidenceSha256=pin))))


def settlement(context, *, post=None, old=OLD, middle=MIDDLE):
    retain(context, inventory_image(before=True))
    post = inventory_image() if post is None else post
    pin = retain(context,post)
    no_direct(context,post)
    arm = retain(context, arm_proof(pin, old=old, middle=middle))
    context.record(CONFIRMED)
    return arm


def no_direct(context, post):
    return retain(context,dict(kind='five-insert-no-direct-b',boot=context.roles['R1']['boot'],
                              r1Main=post['native']['R1']['main'],wires=[['P','R1',25101,'3'*8],['R1','A',25103,'4'*8],
                              ['R2','B',25104,'5'*8],['R1','R2',25105,'2'*8]]))


class InsertEvidence(unittest.TestCase):
    def test_native_sample_variants_allow_counts_not_payload_or_credentials(self):
        base = dict(nonce=NONCE,path=['P','R1','R2','B'],epoch={})
        positive = dict(origin={}, tlsSha256='c'*64,access={},rawWindowSha256={})
        attempt = dict(transport='tcp-ppp0',source=['10.9.0.2',27200],stage='tls',tcp={'sent':517,'received':0},
                       error=None,tlsPayloadSent=517,refusal='timeout')
        measured = dict(host='default.fixture.invalid',target=['198.51.100.1',443],arm={},finish={},attempt=attempt)
        filter_ = {'before':{'all':0,'ppp0':0},'after':{'all':0,'ppp0':0}}
        variants = (
            dict(base,**positive,kind='five-insert-subscriber',lane='default'),
            dict(base,**positive,**measured,kind='five-insert-ppp',lane='ppp',path=['R1','R2','B'],rpFilter=filter_),
            dict(base,**(measured | {'attempt':dict(attempt,transport='stock-vless-socks')}),
                 kind='five-insert-blocked',lane='default',path=[]),
            dict(base,**measured,kind='five-insert-blocked',lane='ppp',path=[],rpFilter=filter_),
        )
        def validate(row):
            data = raw(row)
            return guest.check_evidence(sha256(data).hexdigest(),data)
        for proof in variants:
            with self.subTest(kind=proof['kind'], lane=proof['lane']):
                self.assertEqual(validate(proof), proof['kind'])
                with self.assertRaisesRegex(RuntimeError,'^PANEL_ACTIVATION_EVIDENCE_PRIVATE$'):
                    validate(dict(proof,epoch={'P':{'subscriptionToken':'synthetic-not-public'}}))
        with self.assertRaisesRegex(RuntimeError,'^PANEL_ACTIVATION_EVIDENCE_SHAPE$'):
            validate(dict(variants[1],attempt=dict(attempt,tlsPayloadSent='synthetic-raw-bytes')))


class InsertCut(unittest.TestCase):
    def replay(self, produce, *, refusal=None, after_bridge=lambda _: None):
        roles, seeds = {}, {}
        for i, (role, address) in enumerate(guest.ROLES.items(), 1):
            slot, files = guest.slot(role), f'{i:064x}'
            roles[role] = dict(role=role, nonce=f'{i:032x}', address=address, slot=slot, filesSha256=files,
                               boot=f'a0000000-0000-4000-8000-{i:012x}', dmi=f'b0000000-0000-4000-8000-{i:012x}',
                               release=vm.RELEASE, pid1='systemd', mac='52:54:00:77:57:%02x' % (i+1))
            seeds[role] = dict(slot=slot, filesSha256=files, diskSha256=f'{i+5:064x}')
        files = {'lac_debs':[0,ARCHIVE], 'panel_payload':[0,PLAN['payloadSha256']]}
        files.update({'exercise-'+name:[0,'0'*64] for name in (*l.VM_INSERT_MODULES, 'vm_fork_controller.py')})
        manifest = dict(role='P', files=files)
        end = time.monotonic()+vm.PANEL_RETURN_SECONDS+8
        events = []
        with ExitStack() as stack:
            work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            host, peer = map(stack.enter_context, socket.socketpair())
            host.settimeout(.1)
            peer.settimeout(2)
            fabric = stack.enter_context(Fabric(exercise=l.VM_FIVE_INSERT))
            ends = {r:stack.enter_context(fabric.take(r)) for r in l.ROLES}
            for sock in ends.values():
                sock.settimeout(.15)
            worker_pool = stack.enter_context(ThreadPoolExecutor(1))
            stack.enter_context(patch.object(vm,'WORK',work))
            stack.enter_context(patch.object(vm,'gate',lambda:None))
            bridge = vm.activation_fault_bridge(fabric, NONCE, end, l.VM_FIVE_INSERT, record=events.append)

            def worker():
                try:
                    with peer.makefile('rb') as commands:
                        data = guest.activation_args(commands.readline(guest.SERIAL_LIMIT).rstrip(b'\n'), manifest, SSH)
                        for phase in vm.ACTIVATION_PHASES[:vm.ACTIVATION_PHASES.index('EXERCISE')+1]:
                            peer.sendall(f'PANEL_PHASE {NONCE} {phase}\n'.encode())
                        rpc = guest.WorkerRPC(NONCE,peer.sendall,commands,lambda:False)
                        session = SimpleNamespace(check=lambda:end-time.monotonic())
                        context = guest.ActivationContext(data,manifest,session,rpc,peer.sendall)
                        produce(context, ends, peer.sendall)
                        peer.sendall(guest.serial_frame('PANEL',dict(nonce=NONCE,boot=roles['P']['boot'],**PLAN,
                                     status='HOLD',waits={},disposed=True,reason='PANEL_EXERCISE_HOLD')))
                finally:
                    peer.shutdown(socket.SHUT_WR)

            future = worker_pool.submit(worker)
            portal = {'role':'P','socket':host,'buffer':b'','proc':SimpleNamespace(poll=lambda:None)}
            try:
                with bridge:
                    def activate():
                        return vm.qualify_panel([portal],roles,PLAN,end,bridge=bridge,
                                               activation=(seeds,{'challenge':SSH},dict(role='R1',archiveSha256=ARCHIVE),HOST))
                    if refusal is None:
                        self.assertEqual(activate()['status'], 'HOLD')
                    else:
                        with self.assertRaisesRegex(l.Hold,'^'+refusal+'$'):
                            activate()
            finally:
                host.shutdown(socket.SHUT_WR)
                future.result(timeout=3)
            after_bridge(ends)
            return bridge.receipt(), events

    def test_host_wont_arm_cut_over_settings_drift(self):
        def produce(context, _ends, emit):
            post = inventory_image()
            post['cardSettings'][f'{0:024x}'] = 'f'*64
            arm = settlement(context,post=post)
            raw_cut(emit,arm)
        ledger, events = self.replay(produce,refusal='VM_INSERT_CUT_EVIDENCE')
        self.assertEqual(ledger['carriers'], [])
        self.assertFalse(any(row['kind']=='cut' for row in events))

    def test_confirmed_delete_arms_one_cut_and_restores_the_exact_carrier(self):
        def produce(context, ends, _emit):
            arm = settlement(context)
            context.arm_insert(OP,OLD,MIDDLE,arm)
            dialer, listener, port = TARGET
            tx, rx = ipv4(dialer,listener,43000,port), ipv4(listener,dialer,port,43000)
            def deliver(src,dst,packet):
                ends[src].send(packet)
                self.assertEqual(ends[dst].recv(2048), packet)
            deliver(dialer,listener,tx)
            with context.cut_carrier(*TARGET, seconds=2) as observe:
                self.assertTrue(observe()['active'])
                for src,dst,packet in ((dialer,listener,tx),(listener,dialer,rx)):
                    ends[src].send(packet)
                    with self.assertRaises(TimeoutError):
                        ends[dst].recv(2048)
                deliver('B','R2',ipv4('B','R2',43100,25104))
                deliver('P','R1',ipv4('P','R1',500,500,proto=17))
                retain(context,dict(kind='five-insert-point',label='cut-during',samples={}))
                active = observe()
                self.assertTrue(active['active'])
                self.assertEqual(active['drops'], {'dialerToListener':1,'listenerToDialer':1})
                self.assertEqual(active['ambiguousTCP'], 0)
            final = observe()
            self.assertFalse(final['active'])
            self.assertEqual(final['drops'], active['drops'])
            self.assertLess(final['activatedNs'], final['releaseRequestedNs'])
            retain(context,dict(kind='five-insert-point',label='cut-restored',samples={}))
            deliver(dialer,listener,tx)
            deliver(listener,dialer,rx)
            with self.assertRaisesRegex(RuntimeError,'^PANEL_ACTIVATION_SPENT$'):
                with context.cut_carrier(*TARGET, seconds=1):
                    self.fail('guest replay')
        receipt, events = self.replay(produce)
        self.assertEqual([r['kind'] for r in events], ['intent','restored'])
        self.assertEqual(receipt['carriers'],[events[0]['carrier']])
        self.assertEqual(receipt['restores'],[events[1]['receipt']])
        self.assertFalse(receipt['unwound'])

    def test_raw_request_without_delete_refused_before_fabric_intent(self):
        def produce(context, _ends, emit):
            retain(context, inventory_image(before=True))
            post = inventory_image()
            inventory = retain(context,post)
            no_direct(context,post)
            arm = retain(context, arm_proof(inventory))
            with self.assertRaisesRegex(RuntimeError,'^PANEL_ACTIVATION_INSERT_ARM$'):
                context.arm_insert(OP,OLD,MIDDLE,arm)
            raw_cut(emit, arm)
        receipt, events = self.replay(produce, refusal='VM_INSERT_CUT_UNARMED')
        self.assertEqual(events, [])
        self.assertEqual(receipt['carriers'], [])

    def test_host_refuses_absent_foreign_id_as_the_deleted_link(self):
        def produce(context, _ends, emit):
            raw_cut(emit, settlement(context, old='a'*24))
        receipt, events = self.replay(produce, refusal='VM_INSERT_CUT_EVIDENCE')
        self.assertEqual((receipt['carriers'],events), ([],[]))

    def test_host_refuses_foreign_carrier_link_operation_pin_and_bound(self):
        cases = (
            ('tail', {'carrier':('B','R2',25104)}, {}, 'VM_FAULT_CARRIER'),
            ('reversed', {'carrier':('R1','R2',25105)}, {}, 'VM_FAULT_CARRIER'),
            ('other deployed id', {'middle':'4'*24}, {'middle':'4'*24}, 'VM_INSERT_CUT_EVIDENCE'),
            ('untied operation', {'op':HOST}, {}, 'VM_INSERT_CUT_UNARMED'),
            ('unretained pin', {}, {}, 'VM_INSERT_CUT_EVIDENCE'),
            ('oversize', {'seconds':MAX_CUT_SECONDS+.01}, {}, 'VM_FAULT_BOUND'),
        )
        for label, wire, arm_fields, refusal in cases:
            with self.subTest(label=label):
                def produce(context, _ends, emit):
                    pin = settlement(context, **arm_fields)
                    raw_cut(emit, '9'*64 if label == 'unretained pin' else pin, **wire)
                receipt, events = self.replay(produce, refusal=refusal)
                self.assertEqual((receipt['carriers'],events), ([],[]))

    def test_host_refuses_old_listener_residue_and_foreign_profile_slot(self):
        for corrupt in ('residue','slot'):
            with self.subTest(corrupt=corrupt):
                def produce(context, _ends, emit):
                    post = inventory_image()
                    if corrupt == 'residue':
                        post['native']['R1']['main']['owners']['25102'] = ['::',125102]
                    else:
                        post['native']['R2']['main'],post['native']['R2']['bridge'] = (
                            post['native']['R2']['bridge'],post['native']['R2']['main'])
                    raw_cut(emit, settlement(context,post=post))
                receipt, events = self.replay(produce, refusal='VM_INSERT_CUT_EVIDENCE')
                self.assertEqual((receipt['carriers'],events), ([],[]))

    def test_host_refuses_second_cut_and_unwinds_unrestored_cut(self):
        packet = ipv4('R2','R1',43000,25105)
        for restore in (True,False):
            with self.subTest(restore=restore):
                def produce(context, ends, emit):
                    pin = settlement(context)
                    context.arm_insert(OP,OLD,MIDDLE,pin)
                    self.assertTrue(context.request('cut',TARGET,seconds=3)['active'])
                    ends['R2'].send(packet)
                    with self.assertRaises(TimeoutError):
                        ends['R1'].recv(2048)
                    if restore:
                        self.assertFalse(context.request('restore',TARGET)['active'])
                        raw_cut(emit,pin,seq=3)  # bypasses guest-side one-shot check
                    # Otherwise send a terminal HOLD without requesting restoration.

                def restored(ends):
                    ends['R2'].send(packet)
                    self.assertEqual(ends['R1'].recv(2048), packet)

                receipt, events = self.replay(produce, refusal='VM_FAULT_CARRIER' if restore else None,
                                              after_bridge=restored)
                self.assertEqual([r['kind'] for r in events], ['intent','restored'])
                self.assertEqual(receipt['unwound'], not restore)
                final, = receipt['restores']
                self.assertFalse(final['active'])
                self.assertLess(final['releaseRequestedNs'],final['expiresNs'])
                self.assertEqual(final['drops'], {'dialerToListener':1,'listenerToDialer':0})


if __name__ == '__main__':
    unittest.main()
