import copy
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

import vm_fork_ppp as ppp
import vm_panel
import vm_prepare


class CompileTest(unittest.TestCase):
    def test_fixed_stock_lac(self):
        plan = ppp.compile_lac('/run/c3-testb/lac', '/proc/12/fd/3', '/proc/12/fd/4',
                               'a'*32, 'b'*32)
        self.assertIn(b'right=10.77.57.3\n', plan.ike)
        self.assertIn(b'left=10.77.57.2\n', plan.ike)
        self.assertIn(b'type=transport\n', plan.ike)
        self.assertIn(b'install_routes = no\n', plan.strongswan)
        self.assertIn(b'pppoptfile = /proc/12/fd/3\n', plan.xl2tp)
        self.assertIn(b'nodefaultroute\n', plan.ppp)
        self.assertIn(b'noresolvconf\n', plan.ppp)
        self.assertNotIn(b'usepeerdns', plan.ppp)
        self.assertIn(b'nopersist\n', plan.ppp)
        self.assertNotIn('a'*32, repr(plan))
        self.assertNotIn('b'*32, repr(plan))

    def test_rejects_mutable_or_injected_input(self):
        for args in [('/tmp/lac', '/proc/12/fd/3', '/proc/12/fd/4', 'a'*32, 'b'*32),
                     ('/run/c3-testb/lac', '/tmp/options', '/proc/12/fd/4', 'a'*32, 'b'*32),
                     ('/run/c3-testb/lac', '/proc/12/fd/3', '/proc/12/fd/4', 'a'*31+'\n', 'b'*32)]:
            with self.subTest(args=args), self.assertRaises(ppp.Hold):
                ppp.compile_lac(*args)

    def test_memory_config_and_exact_transient_argv(self):
        password, psk = 'e'*32, 'f'*32
        with ppp._memconfigs(password, psk) as paths:
            self.assertIn(password.encode(), Path(paths['ppp']).read_bytes())
            self.assertIn(psk.encode(), Path(paths['secrets']).read_bytes())
            self.assertEqual(Path(paths['ppp']).stat().st_mode & 0o777, 0o400)
            fd = int(paths['ppp'].rsplit('/', 1)[1])
            with self.assertRaises(PermissionError):
                os.pwrite(fd, b'overwrite', 0)
            ike, xl = [ppp._systemd_argv(unit, 30, paths) for unit in ppp.SERVICES]
            self.assertEqual(ike[-6:], ('/usr/lib/ipsec/starter','--daemon','charon','--nofork','--conf',paths['ike']))
            self.assertEqual(xl[-8:], ('/usr/sbin/xl2tpd','-D','-c',paths['xl2tp'],'-p',str(ppp.WORK/'pid'),'-C',str(ppp.WORK/'control')))
            for argv in (ike, xl):
                self.assertIn('KillMode=control-group', argv)
                self.assertIn('RuntimeMaxSec=30s', argv)
                self.assertNotIn(password, repr(argv))
                self.assertNotIn(psk, repr(argv))
        self.assertFalse(any(Path(name).exists() for name in paths.values()))

    def test_exact_donor_native_extraction_and_ike_config_parser(self):
        donor = vm_prepare.RELAY_DONOR
        files = {name:donor/name for name in vm_prepare.RELAY_PINS}
        if not all(path.is_file() for path in files.values()):
            self.skipTest('pinned stock Debian donor not present')
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            archive = work/'vpn.tar'
            pin = vm_prepare.relay_debs(archive, files, lambda: None)['archiveSha256']
            raw = archive.read_bytes()
            dest = work/'extract'
            got = ppp.stock.extract_only(raw, pin, dest)
            self.assertEqual(got['archives'], len(ppp.stock.PINS))
            self.assertEqual(got['stockFiles'], ppp.stock.STOCK)
            ppp._lac_pins(dest)
            self.assertTrue((dest/'usr/sbin/xl2tpd-control').is_file())
            with self.assertRaises(ppp.stock.Hold):
                ppp.stock.verified_debs(raw[:-1]+b'X', pin)
            ike = work/'test-only-ipsec.conf'
            ike.write_bytes(ppp.compile_lac(str(ppp.WORK), '/proc/12/fd/3','/proc/12/fd/4', 'a'*32, 'b'*32).ike)
            # Native parser-only path (no daemon, /dev/ppp, key or network).
            env = {**ppp.stock.ENV, 'LD_LIBRARY_PATH':str(dest/'usr/lib/ipsec')}
            result = subprocess.run([dest/'usr/lib/ipsec/starter','--conftest','--conf',ike],
                                    env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'config OK', result.stderr+result.stdout)

    def test_fabric_must_be_identical_except_negotiated_peer_and_local(self):
        before = ([{'ifname':'lo'},{'ifname':'test0'}], [{'dev':'test0','dst':'10.77.57.0/24'}], [], [], [])
        rows = [{'dev':'ppp0','dst':'10.255.40.1','protocol':'kernel'},
                {'dev':'ppp0','dst':'10.255.40.11','protocol':'kernel','table':'local','type':'local'}]
        after = ([*before[0], {'ifname':'ppp0'}], [*before[1], *rows], *before[2:])
        ppp._p_active_routes(before, after, '10.255.40.11', '10.255.40.1')
        for bad in ({'dst':'default','dev':'ppp0'}, {'dst':'default','dev':'test0'},
                    {'dst':'10.77.57.3','dev':'ppp0','protocol':'kernel'}):
            with self.subTest(bad=bad), self.assertRaises(ppp.Hold):
                ppp._p_active_routes(before, (after[0], [*after[1], bad], *after[2:]), '10.255.40.11', '10.255.40.1')

    def test_ike_ack_is_not_sas_and_policies(self):
        block = 'src {} dst {}\n\tproto esp spi 0x4 reqid 1 mode transport\n\treplay-window 32 flag af-unspec\n'
        state = (block.format(ppp.P, ppp.R1)+block.format(ppp.R1, ppp.P)).encode()
        policy = (f'src {ppp.P}/32 dst {ppp.R1}/32 proto udp sport 1701 dport 1701\n'
                  f'\tdir out priority 355711\n\ttmpl src {ppp.P} dst {ppp.R1}\n'
                  '\t\tproto esp reqid 1 mode transport\n').encode()
        self.assertTrue(ppp._sa_ready(state))
        self.assertFalse(ppp._sa_ready(block.format(ppp.P, ppp.R1).encode()))
        self.assertFalse(ppp._sa_ready(state.replace(b'transport', b'tunnel')))
        self.assertTrue(ppp._policy_ready(policy))
        self.assertFalse(ppp._policy_ready(policy.replace(b'dir out', b'dir in')))
        self.assertFalse(ppp._policy_ready(policy.replace(b'dport 1701', b'dport 0')))


class NativeBoundaryTest(unittest.TestCase):
    def test_unenrolled_p_archive_is_not_opened_and_dpkg_cannot_dispatch(self):
        runtime = {'challenge':'f'*32}
        with (patch.object(ppp.stock,'runtime_epoch',return_value=({'boot':'p','dmi':'p'},None)),
              patch.object(ppp.stock,'guest_identity',return_value={'files':{}}),
              patch.object(ppp.stock,'read_owned') as read, patch.object(ppp,'_native') as native):
            with self.assertRaisesRegex(ppp.Hold, 'ARCHIVE_SEED_BINDING'):
                ppp.prepare_lac(runtime,host_boot='unneeded',archive_sha256='9'*64,gate=lambda:None,
                                deadline=time.monotonic()+60,record=self.fail)
            read.assert_not_called()
            native.assert_not_called()

    def test_missing_ike_readback_never_starts_xl2tp_or_dials(self):
        calls = []
        identity = dict(ActiveState='active',SubState='running',MainPID='123',InvocationID='a'*32,
                        ControlGroup='/system.slice/'+ppp.IPSEC_UNIT)
        def native(deadline,timeout,*args,**kwargs):
            calls.append(args)
            return b''
        def wait(deadline,gate,query,check):
            self.assertFalse(check(query()))
            raise ppp.Hold('FORK_PPP_DEADLINE')
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(ppp,'WORK',Path(tmp)/'lac'),
            patch.object(ppp.stock,'guest_identity'),
            patch.object(ppp,'_p_device'), patch.object(ppp,'_lac_pins'), patch.object(ppp,'_p_routes'),
            patch.object(ppp,'_inactive',return_value=True), patch.object(ppp.os.path,'lexists',return_value=False),
            patch.object(ppp,'_native',side_effect=native), patch.object(ppp,'_service',return_value=identity),
            patch.object(ppp,'_wait',side_effect=wait),
        ):
            with self.assertRaisesRegex(ppp.Hold,'DEADLINE'):
                with ppp._dial(SimpleNamespace(p_boot='p',p_dmi='p'),lambda:None,time.monotonic()+80,
                               'a'*32,'b'*32,'10.255.40.11','10.255.40.1',lambda _:None):
                    self.fail('caller ran with no observed IKE state')
        systemd = [arg for arg in calls if arg[0].endswith('/systemd-run')]
        self.assertEqual(len(systemd), 1)
        self.assertIn('--unit='+ppp.IPSEC_UNIT, systemd[0])
        self.assertIn((ppp.SYSTEMCTL,'--no-ask-password','stop',ppp.IPSEC_UNIT), calls)
        self.assertFalse(any('connect-lac' in argv for argv in calls))


class WireTest(unittest.TestCase):
    def setUp(self):
        self.password, self.psk = 'e'*32, 'f'*32
        self.node = 'a'*24
        self.binding = dict(nodeId=self.node,host=ppp.R1,port=22,username='root',
                            sshHostKeySha256='b'*64,machineId='c'*32)
        self.base = ppp.RELAY_ROUTE.format(node=self.node)
        self.events = []
        self.intents = []
        a, b = 'd'*64, 'e'*64
        discovery = {k:v for k,v in self.binding.items() if k != 'machineId'}
        state = dict(node=self.node,machineId=self.binding['machineId'],status='installed',desiredState='installed',
                     routingMode='follow-relay',routingVersion=1,secretRevision=1,owner=True,
                     local='10.255.40.1',cidr='10.255.40.0/24')
        bootstrap = dict(login='relay-bootstrap',node=self.node,ip='10.255.40.10',enabled=True,synced=True)
        lac = dict(bootstrap,login=ppp.LOGIN,ip='10.255.40.11')
        opening = dict(cards=[self.binding],grants=[],states=[],accounts=[],locks=0,pending=0)
        grant = dict(opening,grants=[self.binding])
        installed = dict(grant,states=[state],accounts=[bootstrap])
        self.reads: list[dict[str, Any]] = [opening,grant,installed,dict(installed,accounts=[bootstrap,lac])]
        self.calls: list[tuple[str, dict[str, Any], int, dict[str, Any]]] = [
            (self.base+'/admission/probe', {}, 200, dict(discovery,challenge=a,sshHostKeyType='ssh-ed25519')),
            (self.base+'/admission/verify', {'challenge':a}, 200, dict(self.binding,challenge=b,sshHostKeyType='ssh-ed25519')),
            (self.base+'/admission/confirm', {'challenge':b}, 200, self.binding),
            (self.base+'/install', {}, 200, dict(executionMode='rebuild',status='installed',nodeId=self.node)),
            (ppp.ACCOUNT, {'login':ppp.LOGIN,'password':self.password}, 201,
             dict(executionMode='rebuild',status='created',login=ppp.LOGIN,relayCount=1)),
            (self.base+'/psk/reveal', {}, 200, {'secret':self.psk}),
        ]
        self.session = vm_panel.PanelSession(lambda: 180, 'synthetic-session', 'z'*43)

    def stock(self, *, drops=None):
        existing = vm_panel.EXERCISE_ROUTES
        post = dict(existing,POST=tuple(existing['POST'])+ppp.EXERCISE_ROUTES['POST'])
        todo = iter(self.calls)
        reads = iter(self.reads)
        def wire(method,path,timeout,headers,body):
            expected, payload, code, response = next(todo)
            self.assertEqual((method,path,json.loads(body)), ('POST',expected,payload))
            self.assertEqual(headers['X-CSRF-Token'], 'z'*43)
            self.events.append(path)
            if path == drops:
                raise TimeoutError(self.password)
            return code, [], json.dumps(response).encode()
        def read(timeout):
            self.events.append('majority')
            return copy.deepcopy(next(reads))
        def native():
            self.events.append('native-r1')
            return {'machine':self.binding['machineId'],'main':'9'*64}
        with patch.object(vm_panel,'EXERCISE_ROUTES',post), patch.object(vm_panel,'_http_request',wire):
            return ppp._stock_calls(self.session,read,self.binding,time.monotonic()+180,lambda:None,native,
                                    self.intents.append,self.password)

    def test_actual_panel_session_uses_fresh_challenges_and_reads_each_boundary(self):
        self.assertEqual(self.stock(), ('10.255.40.11','10.255.40.1',self.psk))
        probe, verify, confirm, install, create, reveal = (row[0] for row in self.calls)
        self.assertEqual(self.events, ['majority',probe,verify,confirm,'majority',install,'majority',
                                       'native-r1',create,'majority',reveal])
        blob = json.dumps(self.intents)
        for secret in (self.password,self.psk,'d'*64,'e'*64):
            self.assertNotIn(secret, blob)

    def test_missing_grant_blocks_install(self):
        self.reads[1]['grants'] = []
        with self.assertRaisesRegex(ppp.Hold, 'GRANT_MAJORITY'):
            self.stock()
        self.assertNotIn(self.base+'/install', self.events)

    def test_lost_install_ack_never_reveals_or_retries(self):
        install = self.base+'/install'
        with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_INSTALL_NO_ACK$'):
            self.stock(drops=install)
        self.assertEqual(self.events.count(install), 1)
        self.assertNotIn(ppp.ACCOUNT,self.events)
        self.assertTrue(self.session._unknown)

    def test_wrong_account_witness_never_reveals(self):
        self.reads[3]['accounts'][1]['synced'] = False
        with self.assertRaisesRegex(ppp.Hold, 'ACCOUNT_MAJORITY'):
            self.stock()
        self.assertNotIn(self.base+'/psk/reveal',self.events)

    def test_replayed_challenge_never_confirms(self):
        self.calls[1][3]['challenge'] = self.calls[0][3]['challenge']
        with self.assertRaisesRegex(ppp.Hold, 'VERIFY_ACK'):
            self.stock()
        self.assertNotIn(self.base+'/admission/confirm',self.events)

    def test_allowlist_is_exact_and_post_only(self):
        self.assertEqual(set(ppp.EXERCISE_ROUTES), {'POST'})
        for path in (self.base+'/admission/revoke',self.base+'/install/recover', self.base+'/install?retry=1',
                     self.base.replace(self.node,'A'*24)+'/install',ppp.ACCOUNT+'/',ppp.ACCOUNT.replace('create','delete')):
            self.assertFalse(any(re.fullmatch(rule,path) for rule in ppp.EXERCISE_ROUTES['POST']))


if __name__ == '__main__':
    unittest.main()
