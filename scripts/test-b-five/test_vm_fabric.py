"""Finite tests: no guest kernel, host route, or product dispatch."""

from contextlib import ExitStack
from itertools import permutations
import os
import socket
import struct
import subprocess as sp
import time
import unittest

import launcher as l
import vm
from vm_fabric import Fabric, MAX_CUT_SECONDS, mac


def frame(source, target, protocol=b'\x08\x00'):
    pack = lambda role: bytes.fromhex(mac(role).replace(':', ''))
    return (pack(target) if target else b'\xff'*6) + pack(source) + protocol + bytes(46)


def ipv4(source, target, sport, dport, proto=6, fragment=0, source_ip=None):
    head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 7, fragment, 64, proto, 0,
                       socket.inet_aton(source_ip or l.ROLES[source]), socket.inet_aton(l.ROLES[target]))
    payload = struct.pack('!HHHH12x', sport, dport, 20, 0) if proto == 17 else struct.pack('!HH8xB7x', sport, dport, 0x50)
    return frame(source, target)[:14] + head + payload


def esp_frame(src, dst, *, payload_size=1400):
    # PPP MTU is the inner IP size. Conservatively include a 14-byte L2TP
    # header (L/S/O with zero gap) and four PPP header bytes. ESP transport
    # AES-CBC pads the protected UDP datagram plus trailer to 16 bytes;
    # SHA-256-128 adds a 16-byte ICV. Only the outer headers are interpreted.
    protected = 8 + 14 + 4 + payload_size + 2
    encrypted = ((protected + 15) // 16) * 16
    esp = struct.pack('!II', 0x10203040, 1) + bytes(16 + encrypted + 16)
    head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(esp), 7, 0x4000, 64, 50, 0,
                       socket.inet_aton(l.ROLES[src]), socket.inet_aton(l.ROLES[dst]))
    words = sum(struct.unpack('!10H',head))
    checksum = ~((words & 0xffff)+(words >> 16)) & 0xffff
    return frame(src,dst)[:14] + head[:10] + struct.pack('!H',checksum) + head[12:] + esp


class FabricTests(unittest.TestCase):
    def test_actual_pair_matrix_compares_stock_and_insert_on_local_sockets(self):
        # Independent roster: logical arrows are not the TCP dial direction.
        by_port = {25101:('R1','P'),25102:('B','R1'),25103:('A','R1'),
                   25104:('B','R2'),25105:('R2','R1'),25106:None}
        for exercise in (None,l.VM_FIVE_ORDINARY,l.VM_FIVE_INSERT):
            strict = exercise == l.VM_FIVE_INSERT
            with self.subTest(exercise=exercise), Fabric(exercise=exercise) as fabric, ExitStack() as stack:
                ends = {role: stack.enter_context(fabric.take(role)) for role in l.ROLES}
                for end in ends.values():
                    end.settimeout(.6)
                for src,dst in permutations(l.ROLES,2):
                    pr1 = {src,dst} == {'P','R1'}
                    echo = ipv4(src,dst,0,0,proto=1)
                    cases = [(frame(src,dst,b'\x08\x06'),True),(echo,True),(ipv4(src,dst,43000,22),True),
                             (ipv4(src,dst,43000,24001),True),(ipv4(src,dst,43000,22,fragment=0x2000),False),
                             (ipv4(src,dst,500,500,proto=17),pr1),(ipv4(src,dst,4500,4500,proto=17),pr1),
                             (ipv4(src,dst,1701,1701,proto=17),False),(esp_frame(src,dst),pr1)]
                    for port, pair in by_port.items():
                        cases.extend(((ipv4(src,dst,43000,port),pair==(src,dst)),
                                      (ipv4(src,dst,port,43000),pair==(dst,src))))
                    tx,rx = ends[src],ends[dst]
                    # The same-source FIFO control drains every rejected case
                    # without waiting on a timeout or mocking the switch.
                    for packet, admissible in cases:
                        with self.subTest(src=src,dst=dst,packet=packet[23],port=packet[34:38].hex()):
                            tx.send(packet)
                            tx.send(echo)
                            if admissible or not strict:
                                self.assertEqual(rx.recv(2048),packet)
                            self.assertEqual(rx.recv(2048),echo)
                    self.assertEqual(len(esp_frame(src,dst)),1514)
                arp = frame('P',None,b'\x08\x06')
                ends['P'].send(arp)
                self.assertTrue(all(ends[r].recv(2048)==arp for r in l.ROLES if r!='P'))

    def test_insert_rejects_spoofed_malformed_and_fragmented_esp(self):
        with Fabric(exercise=l.VM_FIVE_INSERT) as fabric, ExitStack() as stack:
            ends = {r:stack.enter_context(fabric.take(r)) for r in l.ROLES}
            for r,end in ends.items():
                end.settimeout(.6)
            for src,dst in (('P','R1'),('R1','P')):
                packet = esp_frame(src,dst)
                echo = ipv4(src,dst,0,0,proto=1)
                foreign = frame('A','B')
                before = fabric.snapshot()[src]['rejected']
                for bad,count in (
                    (packet[:6]+foreign[6:12]+packet[12:],1),             # wrong source MAC
                    (b'\x04'*6+packet[6:],1),                             # unknown destination MAC
                    (foreign[:6]+packet[6:],1),                           # wrong enrolled destination MAC
                    (b'\xff'*6+packet[6:],len(ends)-1),                   # no ESP broadcast
                    (packet[:26]+socket.inet_aton(l.ROLES['A'])+packet[30:],1),
                    (packet[:30]+socket.inet_aton(l.ROLES['B'])+packet[34:],1),
                    (packet[:20]+b'\x20\x00'+packet[22:],1),             # first fragment (MF)
                    (packet[:20]+b'\x00\x01'+packet[22:],1),             # subsequent fragment
                    (packet[:14]+b'\x44'+packet[15:],1),                 # invalid IHL
                    (packet[:16]+b'\x00\x1b'+packet[18:],1),             # not enough declared ESP bytes
                    (packet[:-1],1), (packet+b'\x00',1),
                    (ipv4(src,dst,1701,1701,proto=17),1)):
                    ends[src].send(bad)
                    ends[src].send(echo)
                    self.assertEqual(ends[dst].recv(2048),echo)
                    before += count
                    self.assertEqual(fabric.snapshot()[src]['rejected'],before)
                ends[src].send(packet)
                self.assertEqual(ends[dst].recv(2048),packet)
            self.assertEqual(fabric.ipsec_snapshot()['esp'],{
                direction:{'forwarded':1,'undelivered':0} for direction in ('P>R1','R1>P')})

    def test_insert_esp_send_failure_is_counted_but_not_forwarded(self):
        with (Fabric(exercise=l.VM_FIVE_INSERT) as fabric, fabric.take('P') as p,
              fabric.take('R1') as r, fabric.take('A') as a):
            a.settimeout(.6)
            r.close()
            p.send(esp_frame('P','R1'))
            sentinel = ipv4('P','A',43000,22)
            p.send(sentinel)
            self.assertEqual(a.recv(2048),sentinel)
            self.assertEqual(fabric.ipsec_snapshot()['esp']['P>R1'],{'forwarded':0,'undelivered':1})
            self.assertEqual(fabric.snapshot()['R1']['undelivered'],1)
            self.assertEqual(fabric.snapshot()['P']['rejected'],0)

    def test_insert_watchdog_expires_with_scope_still_open_and_counts_ambiguous_tcp(self):
        with (Fabric(exercise=l.VM_FIVE_INSERT) as fabric, fabric.take('R2') as r2,
              fabric.take('R1') as r1):
            r1.settimeout(.5)
            target = ipv4('R2','R1',43105,25105)
            for dialer,listener,port,seconds in (('R1','R2',25105,1), ('B','R2',25104,1),
                                                   ('R2','R1',25105,MAX_CUT_SECONDS+.01)):
                with self.assertRaisesRegex(l.Hold,'^FABRIC_CUT_SCOPE$'):
                    with fabric.cut_carrier(dialer,listener,port,seconds=seconds):
                        self.fail('wrong insertion cut')
            with self.assertRaisesRegex(RuntimeError,'^caller abort$'):
                with fabric.cut_carrier('R2','R1',25105,seconds=.25) as observe:
                    start = observe()
                    self.assertTrue(start['active'])
                    # Invalid TCP header size, but valid enough for the ordinary
                    # insert allowlist; pass it and mark the cut count ambiguous.
                    invalid = target[:46] + b'\x40' + target[47:]
                    r2.send(target)
                    r2.send(invalid)
                    self.assertEqual(r1.recv(2048),invalid)
                    self.assertEqual(observe()['ambiguousTCP'],1)
                    self.assertEqual(observe()['drops']['dialerToListener'],1)
                    time.sleep(max(0,(start['expiresNs']-time.monotonic_ns())/1e9))
                    self.assertFalse(observe()['active'])
                    self.assertIsNone(observe()['releaseRequestedNs'])
                    r2.send(target)
                    self.assertEqual(r1.recv(2048),target)
                    raise RuntimeError('caller abort')
            self.assertGreaterEqual(observe()['releaseRequestedNs'],start['expiresNs'])
            with self.assertRaisesRegex(l.Hold,'^FABRIC_CUT_SPENT$'):
                with fabric.cut_carrier('R2','R1',25105,seconds=.25):
                    self.fail('watchdog expiry reopened authority')

    def test_ordinary_fabric_does_not_admit_cuts(self):
        with Fabric(exercise=l.VM_FIVE_ORDINARY) as fabric:
            with self.assertRaisesRegex(l.Hold,'^FABRIC_CUT_SCOPE$'):
                with fabric.cut_carrier('R1','P',25101,seconds=1):
                    self.fail('ordinary must not admit a physical cut')

    def test_insert_forwards_only_stock_p_r1_ike_tuples(self):
        with Fabric(exercise=l.VM_FIVE_INSERT) as fabric, fabric.take('P') as p, fabric.take('R1') as r, fabric.take('A') as a:
            for endpoint in (p, r, a):
                endpoint.settimeout(.5)
            for sender, receiver, src, dst in ((p, r, 'P', 'R1'), (r, p, 'R1', 'P')):
                for port in (500, 4500):
                    pkt = ipv4(src, dst, port, port, proto=17)
                    sender.send(pkt)
                    self.assertEqual(receiver.recv(2048), pkt)
            for packet in (ipv4('P','R1',1234,500,proto=17), ipv4('P','R1',500,4500,proto=17),
                           ipv4('P','R1',1701,1701,proto=17), ipv4('P','R1',500,500,proto=17,fragment=1),
                           ipv4('P','R1',500,500,proto=17,source_ip=l.ROLES['A']),
                           ipv4('P','R1',500,500,proto=17)[:-1]):
                self.assertFalse(fabric._insert_packet('P','R1',packet))
            self.assertFalse(fabric._insert_packet('P','A',ipv4('P','A',500,500,proto=17)))
            self.assertEqual(fabric.ike_snapshot(), {f'{src}>{dst}':{
                str(port):{'forwarded':1,'undelivered':0} for port in (500,4500)}
                for src,dst in (('P','R1'),('R1','P'))})

    def test_ike_udp_crosses_fixed_pair_and_is_counted_separately(self):
        with Fabric() as fabric, fabric.take('P') as p, fabric.take('R1') as r, fabric.take('A') as a:
            for endpoint in (p,r,a):
                endpoint.settimeout(.5)
            for a_end,b_end,source,target,port in ((p,r,'P','R1',500),(r,p,'R1','P',4500),(p,a,'P','A',500)):
                pkt = ipv4(source,target,port,port,proto=17)
                a_end.send(pkt)
                self.assertEqual(b_end.recv(2048),pkt)
            tcp = ipv4('P','R1',500,500,proto=6)
            p.send(tcp)
            self.assertEqual(r.recv(2048),tcp)
            self.assertEqual(fabric.ike_snapshot(),{
                'P>R1':{'500':{'forwarded':1,'undelivered':0},'4500':{'forwarded':0,'undelivered':0}},
                'R1>P':{'500':{'forwarded':0,'undelivered':0},'4500':{'forwarded':1,'undelivered':0}},
            })

    def test_three_independent_tcp_carrier_cuts_leave_control_paths_and_restore(self):
        with Fabric() as fabric:
            ends = {r: fabric.take(r) for r in l.ROLES}
            try:
                for sock in ends.values():
                    sock.settimeout(.12)

                def deliver(source, target, packet):
                    ends[source].send(packet)
                    self.assertEqual(ends[target].recv(2048), packet)

                # Exercise both physical dial directions independently of
                # the logical graph arrows.
                for pair in (('P', 'R1'), ('A', 'R1'), ('R1', 'B')):
                    dial, listen = pair
                    target, source = 25103, 43103
                    tx, rx = ipv4(dial, listen, source, target), ipv4(listen, dial, target, source)
                    deliver(dial, listen, tx)
                    deliver(listen, dial, rx)
                    with fabric.cut_carrier(dial, listen, target, seconds=5) as observe:
                        start = observe()
                        self.assertTrue(start['active'])
                        self.assertEqual(start['drops'], {'dialerToListener': 0, 'listenerToDialer': 0})
                        for a, b, packet in ((dial, listen, tx), (listen, dial, rx)):
                            ends[a].send(packet)
                            with self.assertRaises(TimeoutError):
                                ends[b].recv(2048)
                        deliver('P', 'R1', ipv4('P', 'R1', source, 22))
                        deliver(dial, listen, ipv4(dial, listen, source, target, proto=17))
                        deliver('R2', listen, ipv4('R2', listen, source, target))
                        deliver(dial, listen, ipv4(dial, listen, source, target, source_ip='10.77.57.7'))
                        deliver(dial, listen, ipv4(dial, listen, source, target, fragment=0x2000))
                        with self.assertRaisesRegex(l.Hold, 'FABRIC_CUT_ACTIVE'):
                            with fabric.cut_carrier('R1', 'B', target, seconds=5):
                                self.fail('overlapping cut')
                    end = observe()
                    self.assertFalse(end['active'])
                    self.assertTrue(end['activatedNs'] < end['releaseRequestedNs'] < end['expiresNs'])
                    self.assertEqual(end['drops'], {'dialerToListener': 1, 'listenerToDialer': 1})
                    # Ambiguous IPv4 fragments are forwarded, but explicitly
                    # invalidate this capture as exact-port fault evidence.
                    self.assertEqual(end['ambiguousTCP'], 1)
                    deliver(dial, listen, tx)
                    deliver(listen, dial, rx)
                    with self.assertRaisesRegex(l.Hold, 'FABRIC_CUT_SPENT'):
                        with fabric.cut_carrier(listen, dial, target+1, seconds=1):
                            self.fail('replayed role pair')
                for dial, listen, port in (('R2', 'B', 25103), ('P', 'R1', 22), ('P', 'R1', True)):
                    with self.assertRaisesRegex(l.Hold, 'FABRIC_CUT_SCOPE'):
                        with fabric.cut_carrier(dial, listen, port, seconds=1):
                            self.fail('unexpected role pair or port')
            finally:
                for sock in ends.values():
                    sock.close()

    def test_tcp_cut_expires_and_restores_when_caller_raises(self):
        with Fabric() as fabric, fabric.take('P') as p, fabric.take('R1') as r, fabric.take('A') as a:
            packet = ipv4('P', 'R1', 43000, 25001)
            r.settimeout(.5)
            with self.assertRaisesRegex(ValueError, 'caller error'):
                with fabric.cut_carrier('P', 'R1', 25001, seconds=.02) as observe:
                    while time.monotonic_ns() < observe()['expiresNs']:
                        time.sleep(.01)
                    self.assertFalse(observe()['active'])
                    p.send(packet)
                    self.assertEqual(r.recv(2048), packet)
                    raise ValueError('caller error')
            self.assertIsNotNone(observe()['releaseRequestedNs'])
            packet = ipv4('R1', 'A', 43000, 25002)
            a.settimeout(.5)
            with self.assertRaisesRegex(ValueError, 'early abort'):
                with fabric.cut_carrier('R1', 'A', 25002, seconds=5) as aborted:
                    raise ValueError('early abort')
            self.assertLess(aborted()['releaseRequestedNs'], aborted()['expiresNs'])
            r.send(packet)
            self.assertEqual(a.recv(2048), packet)

    def test_private_pairs_unicast_broadcast_and_drop(self):
        with Fabric() as fabric:
            ends = {r: fabric.take(r) for r in l.ROLES}
            try:
                for sock in ends.values():
                    self.assertEqual(sock.family, socket.AF_UNIX)
                    self.assertEqual(sock.type, socket.SOCK_DGRAM)
                    self.assertFalse(sock.get_inheritable())
                    sock.settimeout(.1)
                packet = frame('P', 'R2')
                ends['P'].send(packet)
                self.assertEqual(ends['R2'].recv(2048), packet)
                for role in ('P', 'R1', 'A', 'B'):
                    with self.assertRaises(TimeoutError):
                        ends[role].recv(2048)
                for bad in (frame('A', 'R2'), frame('P', 'R2', b'\x86\xdd'), b'x'*2048):
                    ends['P'].send(bad)
                    with self.assertRaises(TimeoutError):
                        ends['R2'].recv(2048)
                packet = frame('P', None, b'\x08\x06')
                ends['P'].send(packet)
                for role in ('R1', 'R2', 'A', 'B'):
                    self.assertEqual(ends[role].recv(2048), packet)
                self.assertEqual(fabric.snapshot()['P']['rejected'], 3)
                with self.assertRaisesRegex(l.Hold, 'FABRIC_ENDPOINT'):
                    fabric.take('P')
            finally:
                for sock in ends.values():
                    sock.close()

    @unittest.skipUnless(os.environ.get('TESTB_ALLOW_QEMU_MACHINE_NONE') == '1' and
                         (vm.TOOLS/'bin/qemu-system-x86_64').is_file(), 'QEMU process not explicitly enabled')
    def test_native_qemu_backend_bidirectional_without_machine_or_kernel(self):
        binary = vm.TOOLS/'bin/qemu-system-x86_64'
        l.verify(binary, vm.PINS['/tools/bin/qemu-system-x86_64'][1])
        env = {'LD_LIBRARY_PATH': str(vm.TOOLS/'lib/x86_64-linux-gnu'),
               'QEMU_MODULE_DIR': str(vm.TOOLS/'lib/x86_64-linux-gnu/qemu')}
        with Fabric() as fabric, fabric.take('R1') as end, fabric.take('P') as p, fabric.take('B') as b:
            raw, witness = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            with raw, witness:
                test_args = [str(binary), '-no-user-config', '-nodefaults', '-machine', 'none', '-display', 'none',
                             '-nic', 'none', '-monitor', 'none', '-qmp', 'stdio', *fabric.backend(end),
                             '-netdev', 'hubport,id=h0,hubid=0,netdev=fixture',
                             '-netdev', f'socket,id=witness,fd={witness.fileno()}',
                             '-netdev', 'hubport,id=h1,hubid=0,netdev=witness', *vm.QEMU_SECCOMP]
                with sp.Popen(test_args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, env=env,
                              pass_fds=(end.fileno(), witness.fileno())) as qemu:
                    end.close()
                    witness.close()
                    try:
                        raw.settimeout(4)
                        b.settimeout(4)
                        sent = frame('P', 'R1')
                        p.send(sent)
                        self.assertEqual(raw.recv(2048), sent)
                        reply = frame('R1', 'B')
                        raw.send(reply)
                        self.assertEqual(b.recv(2048), reply)
                        out, _ = qemu.communicate(b'{"execute":"qmp_capabilities"}\n{"execute":"quit"}\n', timeout=4)
                        self.assertIn(b'"event": "SHUTDOWN"', out)
                        self.assertEqual(qemu.returncode, 0)
                    finally:
                        if qemu.poll() is None:
                            qemu.kill()
                            qemu.wait(timeout=3)
