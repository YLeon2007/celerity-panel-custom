import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

import vm_fork_ppp as ppp
import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm_guest
import vm_panel
import vm_prepare


class CompileTest(unittest.TestCase):
    def test_fixed_stock_lac(self):
        plan = ppp.compile_lac('/run/c3-testb/lac', '/proc/12/fd/3', 'a'*32, 'b'*32)
        self.assertIn(b'right=10.77.57.3\n', plan.ike)
        self.assertIn(b'left=10.77.57.2\n', plan.ike)
        self.assertIn(b'type=transport\n', plan.ike)
        self.assertIn(b'install_routes = no\n', plan.strongswan)
        self.assertIn(b'routing_table = 0\n', plan.strongswan)
        self.assertIn(b'pppoptfile = /proc/12/fd/3\n', plan.xl2tp)
        self.assertIn(b'nodefaultroute\n', plan.ppp)
        self.assertIn(b'noresolvconf\n', plan.ppp)
        self.assertNotIn(b'usepeerdns', plan.ppp)
        self.assertIn(b'nopersist\n', plan.ppp)
        self.assertEqual([row for row in plan.ppp.splitlines() if row.startswith(b'lcp-')],
                         [b'lcp-max-terminate 1', b'lcp-restart 1'])
        self.assertNotIn('a'*32, repr(plan))
        self.assertNotIn('b'*32, repr(plan))

    def test_rejects_mutable_or_injected_input(self):
        for args in [('/tmp/lac', '/proc/12/fd/3', 'a'*32, 'b'*32),
                     ('/run/c3-testb/lac', '/tmp/options', 'a'*32, 'b'*32),
                     ('/run/c3-testb/lac', '/proc/12/fd/3', 'a'*31+'\n', 'b'*32)]:
            with self.subTest(args=args), self.assertRaises(ppp.Hold):
                ppp.compile_lac(*args)

    def test_memory_config_and_exact_transient_argv(self):
        password, psk = 'e'*32, 'f'*32
        configs = []
        with ppp._memconfigs(password, psk, stage=configs.append) as paths:
            self.assertIn(password.encode(), Path(paths['ppp']).read_bytes())
            self.assertEqual(set(paths), {'ppp','xl2tp'})
            self.assertIn(psk.encode(), configs[0].secrets)
            self.assertEqual(Path(paths['ppp']).stat().st_mode & 0o777, 0o400)
            fd = int(paths['ppp'].rsplit('/', 1)[1])
            with self.assertRaises(PermissionError):
                os.pwrite(fd, b'overwrite', 0)
            ike, xl = [ppp._systemd_argv(unit, 30, paths) for unit in ppp.SERVICES]
            self.assertIn('--service-type=notify', ike)
            self.assertIn('NotifyAccess=main', ike)
            self.assertIn('--setenv=STRONGSWAN_CONF=/etc/strongswan.conf', ike)
            self.assertFalse(any('LoadCredential' in token for token in ike))
            self.assertIn(b'secrets_file = /etc/ipsec.d/c3-testb-lac.secrets', configs[0].strongswan)
            self.assertNotIn(b'include /etc/strongswan.conf', configs[0].strongswan)
            self.assertEqual(xl[-8:], ('/usr/sbin/xl2tpd','-D','-c',paths['xl2tp'],'-p',str(ppp.WORK/'pid'),'-C',str(ppp.WORK/'control')))
            self.assertIn('RuntimeDirectory=xl2tpd', xl)
            self.assertIn('RuntimeDirectoryMode=0700', xl)
            self.assertIn('SuccessExitStatus=1', xl)
            self.assertNotIn('SuccessExitStatus=1', ike)
            self.assertNotIn('RuntimeDirectory=xl2tpd', ike)
            for argv in (ike, xl):
                self.assertIn('KillMode=control-group', argv)
                self.assertIn('RuntimeMaxSec=30s', argv)
                self.assertNotIn(password, repr(argv))
                self.assertNotIn(psk, repr(argv))
        self.assertFalse(any(Path(name).exists() for name in paths.values()))

    def test_zero_exit_starter_is_a_failed_service_without_charon(self):
        outcome = []
        child = SimpleNamespace(poll=lambda: 0, returncode=0)
        with (patch.object(sys,'argv',['supervisor','1']), patch.object(subprocess,'Popen',return_value=child),
              patch.object(subprocess,'run') as status, patch('signal.signal'),
              patch('builtins.print',side_effect=lambda line, **_: outcome.append(line))):
            with self.assertRaises(SystemExit) as ended:
                exec(ppp._LAC_IPSEC_SUPERVISOR, {'__name__':'__main__'})
        self.assertEqual(ended.exception.code, 1)
        self.assertIn('starter exited before shutdown', outcome[0])
        status.assert_not_called()

    def test_statusall_zero_without_charon_reply_does_not_report_ready(self):
        child = unittest.mock.Mock()
        child.poll.return_value = None
        with (patch.object(sys,'argv',['supervisor','1']), patch.object(subprocess,'Popen',return_value=child),
              patch.object(subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'',b'')) as status,
              patch('signal.signal'), patch('time.monotonic',side_effect=(0,.1,1.1)), patch('time.sleep'),
              patch('socket.socket') as notify, patch('builtins.print')):
            with self.assertRaises(SystemExit) as ended:
                exec(ppp._LAC_IPSEC_SUPERVISOR, {'__name__':'__main__'})
        self.assertEqual(ended.exception.code, 1)
        self.assertEqual(status.call_args.args[0], ['/usr/sbin/ipsec','statusall'])
        notify.assert_not_called()
        child.terminate.assert_called_once()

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
            ike.write_bytes(ppp.compile_lac(str(ppp.WORK), '/proc/12/fd/3', 'a'*32, 'b'*32).ike)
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

    def test_fabric_accepts_only_ppp_rows_and_countdown_metadata(self):
        before = ([{'ifname':'test0','addr_info':[{'local':'10.77.57.2', 'prefixlen':24,
                    'valid_life_time':700, 'preferred_life_time':400}]}],
                  [{'dev':'test0','dst':'10.77.57.0/24','expires':700}],
                  [{'dev':'test0','dst':'fe80::/64','expires':600}],
                  [{'priority':32766,'table':'main'}],[{'priority':32766,'table':'main'}])
        live4 = [{'dev':'ppp0','dst':'10.255.40.1','protocol':'kernel'},
                 {'dev':'ppp0','dst':'10.255.40.11','protocol':'kernel','table':'local','type':'local'}]
        after: tuple[list[dict[str, Any]], ...] = copy.deepcopy(before)
        after[0][0]['addr_info'][0].update(valid_life_time=699, preferred_life_time=399)
        after[0].append({'ifname':'ppp0'})
        after[1][0]['expires'] -= 1
        after[1].extend(live4)
        after[2][0]['expires'] -= 1
        after[2].extend([{'dev':'ppp0','dst':'ff00::/8','table':'local','type':'multicast'},
                         {'dev':'ppp0','dst':'fe80::/64'}])
        after[3].append({'ifname':'ppp0','priority':200,'table':'main'})
        after[4].append({'dev':'ppp0','priority':200,'table':'main'})
        ppp._p_active_routes(before, after, '10.255.40.11','10.255.40.1')

        changed = copy.deepcopy(after)
        changed[0][0]['addr_info'][0]['local'] = '10.77.57.19'
        changed[2].append({'dev':'test0','dst':'2001:db8::/64','expires':5})
        changed[4][0]['table'] = 'local'
        with self.assertRaisesRegex(ppp.FabricChanged, '^FORK_PPP_FABRIC_CHANGED$') as seen:
            ppp._p_active_routes(before, changed, '10.255.40.11','10.255.40.1')
        tables = seen.exception.tables
        self.assertEqual(set(tables), {'addr','routes6','rules6'})
        self.assertEqual(tables['addr']['removed'], [{'ifname':'test0','addr_info':[{'local':'10.77.57.2','prefixlen':24}]}])
        self.assertEqual(tables['addr']['added'][0]['addr_info'][0]['local'], '10.77.57.19')
        self.assertEqual(tables['routes6']['added'], [{'dev':'test0','dst':'2001:db8::/64'}])
        self.assertEqual(tables['rules6']['removed'], [{'priority':32766,'table':'main'}])

    def test_fabric_rule_order_remains_strict(self):
        first, second = {'priority':1,'table':'main'}, {'priority':1,'table':'local'}
        before = ([{'ifname':'lo'}], [], [], [first,second], [])
        after = (before[0], [], [], [second,first], [])
        with self.assertRaisesRegex(ppp.FabricChanged,'^FORK_PPP_FABRIC_CHANGED$') as seen:
            ppp._p_active_routes(before, after, '10.255.40.11','10.255.40.1')
        self.assertEqual(seen.exception.tables['rules4'], {'removed':[],'added':[],
                              'order':{'before':[first,second],'after':[second,first]}})

    def test_ike_ack_is_not_sas_and_policies(self):
        block = 'src {} dst {}\n\tproto esp spi 0x{:x} reqid 1 mode transport\n\treplay-window 32 flag af-unspec\n'
        state = (block.format(ppp.P, ppp.R1,4)+block.format(ppp.R1, ppp.P,9)).encode()
        policy = (f'src {ppp.P}/32 dst {ppp.R1}/32 proto udp sport 1701 dport 1701\n'
                  '\tdir out priority 355711\n\ttmpl src 0.0.0.0 dst 0.0.0.0\n'
                  '\t\tproto esp spi 0x00000004 reqid 1 mode transport\n').encode()
        self.assertTrue(ppp._sa_ready(state))
        self.assertFalse(ppp._sa_ready(block.format(ppp.P, ppp.R1,4).encode()))
        self.assertFalse(ppp._sa_ready(state.replace(b'transport', b'tunnel')))
        self.assertTrue(ppp._policy_ready(policy, (4,1)))
        for old,new in ((b'dir out',b'dir in'),(b'dport 1701',b'dport 0'),(b'spi 0x00000004',b'spi 0x00000009'),
                        (b'reqid 1',b'reqid 2'),(b'spi 0x00000004 ',b''),(b'dir out',b'dir out action block'),
                        (b'mode transport\n', b'mode transport\n\t\tlevel use\n')):
            with self.subTest(new=new):
                self.assertFalse(ppp._policy_ready(policy.replace(old,new), (4,1)))


class NativeBoundaryTest(unittest.TestCase):
    xl_identity = ('a'*32, 42, '/system.slice/'+ppp.XL_UNIT)
    xl_before = {'LoadState':'loaded','ActiveState':'active','SubState':'running','Result':'success',
                 'MainPID':'42','Job':'','InvocationID':xl_identity[0],'ControlGroup':xl_identity[2],
                 'ExecMainCode':'0','ExecMainStatus':'0'}
    xl_dead = {'LoadState':'not-found','ActiveState':'inactive','SubState':'dead','Result':'success',
               'MainPID':'0','Job':'','InvocationID':'','ControlGroup':'','ExecMainCode':'0','ExecMainStatus':'0'}
    xl_signal = {'_PID':'42','_SYSTEMD_UNIT':ppp.XL_UNIT,'_SYSTEMD_INVOCATION_ID':xl_identity[0],
                 'MESSAGE':'xl2tpd[42]: death_handler: Fatal signal 15 received','__MONOTONIC_TIMESTAMP':'210'}
    xl_done = {'_PID':'1','UNIT':ppp.XL_UNIT,'MESSAGE_ID':'9d1aaa27d60140bd96365438aad20286',
               'JOB_TYPE':'stop','JOB_RESULT':'done','__MONOTONIC_TIMESTAMP':'220'}

    @staticmethod
    def _journal(*rows):
        return b'\n'.join(json.dumps(row).encode() for row in rows)

    @staticmethod
    def _stop_sample(at):
        return {'atUs':at, 'cgroup':'read', 'processes':[], 'truncated':False}

    @staticmethod
    def _stop_logs(xl2tpd=''):
        return {'xl2tpd':{'exit':0,'text':xl2tpd,'truncated':False}, 'pppd':{'exit':0,'text':'','truncated':False}}

    def test_lac_stop_rejects_preexisting_exit_without_dispatch(self):
        receipts = []
        with (patch.object(ppp,'_lac_stop_state',return_value=self.xl_dead),
              patch.object(ppp,'_lac_stop_snapshot',return_value=self._stop_sample(205)),
              patch.object(ppp,'_lac_stop_logs',return_value=self._stop_logs()),
              patch.object(ppp,'_native') as native, self.assertRaisesRegex(ppp.Hold,'UNIT_STOP_PREIMAGE')):
            ppp._stop_lac_unit(ppp.XL_UNIT,self.xl_identity,lambda pin,raw: receipts.append((pin,raw)))
        native.assert_not_called()
        (pin, raw), = receipts
        self.assertEqual(vm_guest.check_evidence(pin,raw),'fork-ppp-lac-stop')
        row = json.loads(raw)
        self.assertIsNone(row['snapshots']['afterStop'])
        self.assertIsNotNone(row['snapshots']['atFailure'])

    def test_lac_stop_requires_live_pid_and_publishes_joined_sigterm_only_after_stop(self):
        traces = []
        for state in (self.xl_dead, {**self.xl_dead, 'LoadState':'loaded',
                      'ExecMainCode':'1', 'ExecMainStatus':'1', 'InvocationID':self.xl_identity[0]}):
            with (patch.object(ppp,'_lac_stop_state',side_effect=[self.xl_before,state]),
                  patch.object(ppp,'_native',return_value=b'') as native,
                  patch.object(ppp,'_monotonic_us',return_value=200),
                  patch.object(ppp,'_lac_stop_snapshot',return_value=self._stop_sample(205)),
                  patch.object(ppp,'_lac_stop_logs',return_value=self._stop_logs()),
                  patch.object(ppp,'_observe_xl_stop',return_value=(210,220,230)) as journal):
                def stop(*args, observe_exit):
                    self.assertEqual(args[2:], (ppp.SYSTEMCTL,'--no-ask-password','stop',ppp.XL_UNIT))
                    observe_exit(0)
                    return b''
                native.side_effect = stop
                ppp._stop_lac_unit(ppp.XL_UNIT,self.xl_identity,lambda pin,raw: traces.append((pin,raw)))
                native.assert_called_once()
                journal.assert_called_once()
        self.assertEqual(len(traces),2)
        for pin,raw in traces:
            self.assertEqual(vm_guest.check_evidence(pin,raw),'fork-ppp-lac-stop')
            item=json.loads(raw)
            self.assertEqual((item['signal'],item['sigtermUs'],item['stoppedUs']), (15,210,220))
            self.assertIsNone(item['failure'])
            self.assertIsNotNone(item['snapshots']['afterStop'])
            self.assertIsNone(item['snapshots']['atFailure'])
            poisoned = copy.deepcopy(item)
            poisoned['snapshots']['afterStop']['xl2tpd']['text'] = '[0.000208] systemd[1]: Killing process 43 (pppd) with signal SIGKILL.'
            with self.assertRaisesRegex(RuntimeError,'PANEL_LAC_STOP'):
                ppp.check_lac_stop(poisoned)
            item['after']['Result']='exit-code'
            invalid=json.dumps(item).encode()
            with self.assertRaisesRegex(RuntimeError,'PANEL_LAC_STOP'):
                vm_guest.check_evidence(hashlib.sha256(invalid).hexdigest(),invalid)

    def test_lac_timeout_snapshots_and_exports_before_sibling_teardown(self):
        actions, receipts = [], []
        state = dict(self.xl_dead, LoadState='loaded', ActiveState='failed', SubState='failed',
                     Result='timeout', InvocationID=self.xl_identity[0], ExecMainCode='1', ExecMainStatus='1')
        def native(*args, observe_exit):
            actions.append('systemctl stop')
            observe_exit(0)
        def sample(identity):
            actions.append('snapshot')
            self.assertEqual(identity,self.xl_identity)
            return dict(self._stop_sample(210+actions.count('snapshot')), processes=[[43,'pppd']])
        def retain(pin, raw):
            kind = vm_guest.check_evidence(pin,raw)
            actions.append(kind)
            receipts.append(json.loads(raw))
        def stop(unit, identity):
            if unit == ppp.XL_UNIT:
                ppp._stop_lac_unit(unit, identity, retain, ('e'*32,'f'*32))
            else:
                actions.append('stop sibling')
        with (patch.object(ppp,'_lac_stop_state',side_effect=[self.xl_before,state]),
              patch.object(ppp,'_native',side_effect=native), patch.object(ppp,'_monotonic_us',return_value=200),
              patch.object(ppp,'_lac_stop_snapshot',side_effect=sample),
              patch.object(ppp,'_lac_stop_logs',return_value=self._stop_logs()) as logs,
              self.assertRaisesRegex(ppp.Hold,'^FORK_PPP_UNIT_STOP_UNVERIFIED$')):
            with ppp._lac_unwind(stop,self.fail,lambda _: state,retain) as own:
                own(ppp.IPSEC_UNIT,('b'*32,41,'/system.slice/'+ppp.IPSEC_UNIT))
                own(ppp.XL_UNIT,self.xl_identity)
        self.assertEqual(actions, ['systemctl stop','snapshot','snapshot','fork-ppp-lac-stop','stop sibling','fork-ppp-failure'])
        self.assertEqual(receipts[0]['after']['Result'],'timeout')
        self.assertEqual([x.args[:2] for x in logs.call_args_list], [(self.xl_identity,('e'*32,'f'*32))]*2)
        self.assertEqual(receipts[0]['snapshots']['atFailure']['processes'],[[43,'pppd']])
        self.assertIsNone(receipts[0]['signal'])
        self.assertEqual(receipts[1]['primary']['code'],'FORK_PPP_UNIT_STOP_UNVERIFIED')

    def test_lac_snapshot_reads_bound_procfs_and_redacts_invocation_journals(self):
        with tempfile.TemporaryDirectory() as tmp:
            cg, proc = Path(tmp)/'cgroup', Path(tmp)/'proc'
            group = self.xl_identity[2]
            unit = cg/group.lstrip('/')
            unit.mkdir(parents=True)
            (unit/'cgroup.procs').write_bytes(b'44\n43\n42\n')
            for pid,comm,path in ((43,'pppd',group),(44,'foreign','/other.scope')):
                child = proc/str(pid)
                child.mkdir(parents=True)
                (child/'comm').write_text(comm+'\n')
                (child/'cgroup').write_text('0::'+path+'\n')
            self.assertEqual(ppp._stop_processes(group,cg,proc), ('read',[[42,None],[43,'pppd'],[44,None]],False))
            (unit/'cgroup.procs').unlink()
            self.assertEqual(ppp._stop_processes(group,cg,proc), ('missing',[],False))
        raw = (b'[   14.921000] portal systemd[1]: Killing process 43 (pppd) with signal SIGKILL.\n'
               b'[   14.910000] portal pppd[43]: password unsafe\n'
               b'[   14.912000] portal xl2tpd[42]: '+b'e'*32+b'\n'
               b'[   14.913000] portal pppd[43]: Terminating on signal 15\n'
               b'[   14.914000] portal unrelated[45]: never copy\n'
               b'continuation never copy\n')
        with patch.object(ppp.sp,'run',return_value=SimpleNamespace(returncode=0,stdout=raw)) as native:
            sample = ppp._lac_stop_logs(self.xl_identity,('e'*32,),time.monotonic()+1)
        calls = [x.args[0] for x in native.call_args_list]
        self.assertEqual(calls[0][-5:], ('-n','60','-u',ppp.XL_UNIT,'--invocation='+self.xl_identity[0]))
        self.assertEqual(calls[1][-4:], ('-n','40','-t','pppd'))
        for key in ('xl2tpd','pppd'):
            text = sample[key]['text']
            self.assertIn('SIGKILL',text)
            self.assertIn('Terminating on signal 15',text)
            for private in ('e'*32,'unsafe','never copy'):
                self.assertNotIn(private,text)
        self.assertEqual(ppp._stop_log(raw,('e'*32,),60,8), ('',True))

    def test_lac_stop_journal_requires_exact_invocation_and_successful_stop_job(self):
        parse=lambda *r: ppp._xl_stop_journal(self._journal(*r),self.xl_identity,200,230)
        self.assertEqual(parse(self.xl_signal,self.xl_done),(210,220))
        self.assertEqual(parse(self.xl_done,self.xl_signal),(210,220))
        for rows in ((self.xl_signal,), (self.xl_done,), ()):
            self.assertIsNone(parse(*rows))
        for forged in ({**self.xl_signal,'_PID':'41'}, {**self.xl_signal,'_SYSTEMD_INVOCATION_ID':'b'*32},
                       {**self.xl_signal,'_SYSTEMD_UNIT':ppp.IPSEC_UNIT},
                       {**self.xl_signal,'__MONOTONIC_TIMESTAMP':'199'},
                       {**self.xl_signal,'MESSAGE':'xl2tpd[42]: death_handler: Fatal signal 11 received'},
                       {**self.xl_signal,'__MONOTONIC_TIMESTAMP':'231'}):
            with self.subTest(forged=forged), self.assertRaisesRegex(ppp.Hold,'UNIT_STOP_JOURNAL'):
                parse(forged,self.xl_done)
        for manager in ({**self.xl_done,'_PID':'42'}, {**self.xl_done,'JOB_TYPE':'start'},
                        {**self.xl_done,'JOB_RESULT':'failed'}, {**self.xl_done,'UNIT':ppp.IPSEC_UNIT}):
            with self.subTest(manager=manager), self.assertRaisesRegex(ppp.Hold,'UNIT_STOP_JOURNAL'):
                parse(self.xl_signal,manager)
        with self.assertRaisesRegex(ppp.Hold,'UNIT_STOP_JOURNAL'):
            parse(self.xl_signal,self.xl_done,self.xl_signal)

    def test_failed_stop_does_not_replace_primary_and_both_are_serialized(self):
        trace, reports = [], []

        def snapshot(item):
            trace.append(item['code'])

        def stop(unit, identity):
            trace.append(unit)
            raise ppp.Hold('FORK_PPP_UNIT_STOP_UNVERIFIED')

        def stop_state(unit):
            return {'ActiveState':'failed','Job':'','MainPID':'0'}

        def retain(pin, raw):
            self.assertEqual(vm_guest.check_evidence(pin, raw), 'fork-ppp-failure')
            reports.append(json.loads(raw))

        with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_CONTROL_FIFO$'):
            with ppp._lac_unwind(stop, snapshot, stop_state, retain) as own:
                own(ppp.IPSEC_UNIT, ('a'*32, 42, '/system.slice/'+ppp.IPSEC_UNIT))
                own(ppp.XL_UNIT, ('b'*32, 44, '/system.slice/'+ppp.XL_UNIT))
                raise ppp.Hold('FORK_PPP_CONTROL_FIFO')
        self.assertEqual(trace, ['FORK_PPP_CONTROL_FIFO',ppp.XL_UNIT,ppp.IPSEC_UNIT])
        ledger, = reports
        self.assertEqual(ledger['primary']['code'], 'FORK_PPP_CONTROL_FIFO')
        self.assertEqual(ledger['primary']['frame']['file'], 'test_vm_fork_ppp.py')
        self.assertEqual([x['code'] for x in ledger['cleanup']], ['FORK_PPP_UNIT_STOP_UNVERIFIED']*2)
        self.assertEqual([x['state']['Job'] for x in ledger['cleanup']], ['',''])

    def test_ike_observer_keeps_nokeys_and_redacts_snapshots(self):
        from io import TextIOWrapper, BytesIO, StringIO
        private = 'b'*32
        boot = '12345678-1234-4234-8234-123456789abc'
        out = StringIO()
        with (patch.object(sys,'argv',['collector','P',boot]), patch.object(Path,'read_text',return_value=boot),
              patch.object(sys,'stdin',TextIOWrapper(BytesIO(json.dumps({'private':[private]}).encode()))),
              patch.object(sys,'stdout',out), patch.object(subprocess,'run',return_value=subprocess.CompletedProcess(
                  [],0,f'value {private}\n    enc cbc(aes) 0xdeadbeef\n'.encode(),b'')) as native):
            exec(ppp._IKE_PROBE, {})
        commands = [c.args[0] for c in native.call_args_list]
        self.assertIn(('/usr/sbin/ip','xfrm','state','list','nokeys'), commands)
        self.assertIn(('/usr/sbin/ip','xfrm','policy','list','nosock'), commands)
        self.assertIn(('/usr/sbin/nft','-a','list','ruleset'), commands)
        self.assertIn(('--no-pager','-q','-o','short-monotonic','-n','120','-k','--grep=DENIED'), [c[2:] for c in commands])
        payload = json.loads(out.getvalue())
        self.assertEqual(set(payload['commands']),set(vm_guest.IKE_SNAPSHOT_COMMANDS))
        self.assertNotIn(private,out.getvalue())
        self.assertNotIn('0xdeadbeef',out.getvalue())

    def test_lac_start_refusal_retains_fixed_local_diagnostics_without_credentials(self):
        private = ('e'*32, 'f'*32)
        retained = []
        state = b'ActiveState=inactive\nSubState=dead\nResult=success\nExecMainStatus=0\n'

        def read_command(argv, **_):
            if argv[0] == '/usr/bin/systemctl':
                self.assertIn(ppp.IPSEC_UNIT, argv)
                self.assertIn('ExecMainStatus', ' '.join(argv))
                raw = state
            elif argv[0] == '/usr/bin/journalctl':
                self.assertEqual(argv[argv.index('-n')+1], '80')
                if '-k' in argv:
                    self.assertIn('--grep=DENIED', argv)
                    raw = b'apparmor="DENIED" operation="open"\n'
                else:
                    raw = f'IKE bootstrap error; value={private[0]}\nsecret PSK literal {private[1]}\n'.encode()
            elif argv[0] == '/usr/sbin/ip':
                self.assertEqual(argv[1:], ('link',))
                raw = b'1: lo: <LOOPBACK>\n'
            else:
                self.assertEqual(argv, ('/usr/bin/ls','-la','--','/var/run/xl2tpd'))
                raw = b'total 0\n'
            return subprocess.CompletedProcess(argv, 0, raw, b'')

        def retain(pin, raw):
            self.assertEqual(vm_guest.check_evidence(pin, raw), 'fork-ppp-unit')
            self.assertFalse(any(secret.encode() in raw for secret in private))
            retained.append(json.loads(raw))

        kernel = {'modules':{'l2tp_ppp':True}, 'pppDevice':True, 'pidsEvents':{'root':0, 'unit':None}}
        with patch.object(ppp.sp, 'run', side_effect=read_command), patch.object(ppp, '_lac_kernel_status', return_value=kernel):
            ppp._lac_start_diagnostic(ppp.IPSEC_UNIT, 'FORK_PPP_UNIT_NOT_RUNNING',
                                      time.monotonic()+10, private, retain)
        got, = retained
        self.assertEqual(got['unit'], ppp.IPSEC_UNIT)
        self.assertEqual(got['kernel'], kernel)
        self.assertEqual(got['commands']['show']['stdout'], state.decode())
        self.assertIn('IKE bootstrap error', got['commands']['journalUnit']['stdout'])
        self.assertIn('[redacted]', got['commands']['journalUnit']['stdout'])
        self.assertIn('DENIED', got['commands']['kernelDenied']['stdout'])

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

    def test_first_failed_lac_readback_records_before_second_service_or_cleanup(self):
        down = dict(ActiveState='inactive',SubState='dead',MainPID='0',InvocationID='',ControlGroup='')
        private = ('e'*32, 'f'*32)
        with (tempfile.TemporaryDirectory() as tmp,
              patch.object(ppp,'WORK',Path(tmp)/'lac'), patch.object(ppp.stock,'guest_identity'),
              patch.object(ppp,'_p_device'), patch.object(ppp,'_lac_pins'), patch.object(ppp,'_p_routes'),
              patch.object(ppp,'_stage_lac_ipsec',return_value={}),
              patch.object(ppp,'_inactive',return_value=True), patch.object(ppp.os.path,'lexists',return_value=False),
              patch.object(ppp,'_native',return_value=b'') as native, patch.object(ppp,'_service',return_value=down),
              patch.object(ppp,'_lac_start_diagnostic') as capture, patch.object(ppp,'_wait') as wait):
            retain = self.fail
            with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_UNIT_NOT_RUNNING$'):
                with ppp._dial(SimpleNamespace(p_boot='p',p_dmi='p'), lambda:None, time.monotonic()+80,
                               *private, '10.255.40.11','10.255.40.1',lambda _:None,retain):
                    self.fail('no admission after failed start')
            unit, reason, _, credentials, writer = capture.call_args.args
            self.assertEqual((unit,reason,credentials,writer), (ppp.IPSEC_UNIT,'FORK_PPP_UNIT_NOT_RUNNING',private,retain))
            wait.assert_not_called()
            self.assertEqual(len([c for c in native.call_args_list if '/usr/bin/systemd-run' in c.args]), 1)

    def test_missing_ike_readback_never_starts_xl2tp_or_dials(self):
        calls = []
        capture = unittest.mock.Mock(side_effect=lambda *_: calls.append(('diagnostic',)))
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
            patch.object(ppp,'_stage_lac_ipsec',return_value={}),
            patch.object(ppp,'_inactive',return_value=True), patch.object(ppp.os.path,'lexists',return_value=False),
            patch.object(ppp,'_native',side_effect=native), patch.object(ppp,'_service',return_value=identity),
            patch.object(ppp,'_wait',side_effect=wait),
            patch.object(ppp,'_lac_start_diagnostic',capture),
            patch.object(ppp,'_ike_timeout_snapshot') as ike_capture,
        ):
            with self.assertRaisesRegex(ppp.Hold,'DEADLINE'):
                with ppp._dial(SimpleNamespace(p_boot='p',p_dmi='p'),lambda:None,time.monotonic()+80,
                               'a'*32,'b'*32,'10.255.40.11','10.255.40.1',lambda _:None,self.fail):
                    self.fail('caller ran with no observed IKE state')
        systemd = [arg for arg in calls if arg[0].endswith('/systemd-run')]
        self.assertEqual(len(systemd), 1)
        self.assertIn('--unit='+ppp.IPSEC_UNIT, systemd[0])
        self.assertIn((ppp.SYSTEMCTL,'--no-ask-password','stop',ppp.IPSEC_UNIT), calls)
        capture.assert_called_once()
        ike_capture.assert_called_once()
        self.assertEqual(capture.call_args.args[:2], (ppp.IPSEC_UNIT,'FORK_PPP_DEADLINE'))
        self.assertLess(calls.index(('diagnostic',)), calls.index((ppp.SYSTEMCTL,'--no-ask-password','stop',ppp.IPSEC_UNIT)))
        self.assertFalse(any('connect-lac' in argv for argv in calls))


class BaselineMainTest(unittest.TestCase):
    def setUp(self):
        ids = [f'{n:024x}' for n in range(1, 9)]
        self.portal = ppp.stock.sha(b'{"x":"portal"}\n')
        self.raw = b'{"z":1,"a":2}\n'
        self.relay = ppp.stock.sha(self.raw)
        self.links = (('R1', 'P', 25101, ids[0], self.portal),
                      ('A', 'R1', 25103, ids[6], self.relay),
                      ('B', 'R1', 25102, ids[7], self.relay))
        targets = scenario.Target('geo.testb.invalid', 'e'*64), scenario.Target('else.testb.invalid', 'f'*64)
        self.plan = scenario.Plan(ids[0], ids[1], ids[2], ids[3], ids[4], ids[5], targets[0], targets[1], 10)
        self.preview, self.apply, self.batch = (f'11111111-1111-4111-8111-{n:012x}' for n in range(1, 4))
        self.times = (1797709500123456789, 1797709501123456789, 1797709502123456789, 1797709503123456789)

    def observe_gate(self, native_sha, reason, links=None, expect_receipt=True):
        events = []
        session = vm_panel.PanelSession(lambda: 180, 'synthetic-session', 'z'*43)
        book = baseline.Baseline(self.plan, self.links if links is None else links, self.preview, self.apply, self.batch,
                                 settled_read_unix_ns=self.times[:2])
        setattr(session, '_simple_fork_baseline_ack', book)
        prep = ppp.PreparedLac({}, 'host-boot', 'a'*64, 'p-boot', 'p-dmi', 'r-boot', 'r-dmi', (1, 2))
        with (patch.object(ppp.stock, 'guest_identity'), patch.object(ppp, '_claim_identity', return_value=prep.claim),
              patch.object(ppp, '_r1_receipt'), patch.object(ppp, '_host_pin', return_value='c'*64),
              patch.object(ppp.time, 'time_ns', side_effect=self.times[2:]),
              patch.object(ppp, '_r1_read', return_value={'main': native_sha, 'machine': 'b'*32}),
              patch.object(ppp, '_stock_calls', side_effect=ppp.Hold('REACHED_INSTALL_GATE')) as install):
            with self.assertRaisesRegex(ppp.Hold, '^'+reason+'$'):
                with ppp.active(session, book, prep, {}, readback=self.fail, r1_source=b'x',
                                r1_source_sha256=ppp.stock.sha(b'x'), deadline=time.monotonic()+160,
                                record=events.append, retain=self.fail):
                    self.fail('PPP may not dispatch in this test')
        self.assertEqual(install.call_count, int(reason == 'REACHED_INSTALL_GATE'))
        if expect_receipt:
            row, = events
            self.assertEqual(row['operationId'], self.apply)
            self.assertEqual(row['panelMainSha256ByDialer'], {'A': book.links[1][4], 'B': book.links[2][4]})
            self.assertEqual(row['nativeMainSha256'], native_sha)
            self.assertEqual(row['panelReadUnixNs'], list(self.times[:2]))
            self.assertEqual(row['nativeReadUnixNs'], list(self.times[2:]))
            frames = []
            ctx = vm_guest.ActivationContext(dict(nonce='a'*32, roles={}, seeds={}, relay={}, hostBoot='', sshChallenge=''),
                                             {}, session, None, frames.append)
            ctx.record(row)
            token, frame = frames[0].split(maxsplit=1)
            self.assertEqual(token, b'PANEL_EVENT')
            projected = json.loads(frame)
            self.assertEqual({k: projected[k] for k in row}, row)
        else:
            self.assertEqual(events, [])

    def test_source_main_is_on_listener_not_reverse_dialer(self):
        self.observe_gate(self.relay, 'REACHED_INSTALL_GATE')

    def test_wrong_source_and_byte_mismatches_hold_with_receipt(self):
        for wrong in (self.portal, ppp.stock.sha(self.raw.rstrip(b'\n')), ppp.stock.sha(b'{"a":2,"z":1}\n')):
            with self.subTest(wrong=wrong):
                self.observe_gate(wrong, 'FORK_PPP_R1_BASELINE_MAIN')
        changed = (*self.links[:2], (*self.links[2][:4], self.portal))
        self.observe_gate(self.relay, 'FORK_PPP_R1_BASELINE_MAIN', changed)

    def test_missing_relay_leg_holds(self):
        self.observe_gate(self.relay, 'FORK_PPP_R1_BASELINE_MAIN', self.links[:2], expect_receipt=False)


class UnitSnapshotTest(unittest.TestCase):
    def test_stock_pending_predicates_and_private_projection(self):
        root = Path(__file__).resolve().parents[2]
        payload = ppp._direct_unit_sources(root)
        nonce, boot, machine = 'a'*32, '12345678-1234-4234-8234-123456789abc', 'b'*32
        rows = {
            'xl2tpd.service': dict(LoadState='loaded', ActiveState='inactive', SubState='dead', MainPID='0',
                                   Job='', NeedDaemonReload='no', DropInPaths='', UnitFileState='generated',
                                   FragmentPath='/run/systemd/generator.late/xl2tpd.service', SourcePath='/etc/init.d/xl2tpd'),
            'strongswan-starter.service': dict(LoadState='loaded', ActiveState='inactive', SubState='dead', MainPID='0',
                                              Job='', NeedDaemonReload='no', DropInPaths='', UnitFileState='disabled',
                                              FragmentPath='/usr/lib/systemd/system/strongswan-starter.service',
                                              ExecStart='{ path=/usr/sbin/ipsec ; argv[]=/usr/sbin/ipsec start --nofork ; }',
                                              PrivateNetwork='no', KillMode='control-group', User='root', Group=''),
            vm_guest.SEED_SERVICE: dict(LoadState='loaded', ActiveState='active', SubState='running', MainPID='80',
                                        Job='', Type='exec'),
        }

        def run_case(override=None):
            def query(argv, **_):
                self.assertEqual(argv[:3], ('/usr/bin/systemctl', '--no-pager', 'show'))
                vals = dict(rows[argv[-1]])
                if override and argv[-1] == override[0]:
                    vals.update(override[1])
                raw = ''.join(f'{k}={v}\n' for k, v in vals.items()).encode()
                return subprocess.CompletedProcess(argv, 0, raw, None)

            def stock_query(*args):
                if args[0] == '/usr/bin/systemctl':
                    self.assertEqual(args[-3:], ('list-jobs','--no-legend','--plain'))
                    return subprocess.CompletedProcess(args, 0, '', '')
                self.assertEqual(args[0], '/usr/bin/dpkg-query')
                return subprocess.CompletedProcess(args, 0, 'wrong package version\n', '')

            text = ppp._R1_DIAG_BODY.replace('host,runtime,ensure = modules\n',
                'host,runtime,ensure = modules\nhost.stock_runtime_command = stock_query\n'
                'runtime.directory = lambda *a, **k: Path("/usr/lib")\n'
                'runtime.regular_bytes = lambda *a, **k: b"ID=debian\\nVERSION_CODENAME=trixie\\n"\n')
            out = io.StringIO()
            with (patch.object(sys, 'argv', ['-c', nonce, boot, boot, ppp.stock.sha(payload), machine]),
                  patch.object(sys, 'stdin', io.TextIOWrapper(io.BytesIO(payload))), patch.object(sys, 'stdout', out),
                  patch.object(Path, 'read_text', return_value=machine), patch.object(subprocess, 'run', side_effect=query)):
                exec(compile(text, '<fixture diagnostic>', 'exec'), dict(sys=sys, hashlib=hashlib, json=json,
                     Path=Path, scaled=lambda x: x, nonce=nonce, stock_query=stock_query))
            reply = json.loads(out.getvalue())
            self.assertEqual(reply.pop('nonce'), nonce)
            raw = json.dumps(dict(reply, kind='r1-unit-snapshot', nodeId='a'*24, bootId=boot)).encode()
            self.assertEqual(vm_guest.check_evidence(ppp.stock.sha(raw), raw), 'r1-unit-snapshot')
            return reply, raw

        inactive, _ = run_case()
        self.assertTrue(inactive['ikeNative'])
        self.assertEqual(inactive['managerJobs'], {'exit':0,'stdoutBytes':0,'stderrBytes':0,'empty':True})
        self.assertEqual(inactive['seedService'], {'Type':'exec','ActiveState':'active','SubState':'running','MainPID':'80','Job':False})
        self.assertEqual([e['code'] for e in inactive['refusals']], ['RUNTIME_NATIVE_UNIT_REQUIRED', 'PACKAGE_FACTS'])
        self.assertIn('verify_package', [f[2] for f in inactive['refusals'][1]['frames']])
        active, raw = run_case(('xl2tpd.service', {'ActiveState':'active', 'DropInPaths':'some hidden argument'}))
        self.assertEqual([e['code'] for e in active['refusals']], ['RUNTIME_NATIVE_UNIT_REQUIRED'])
        self.assertEqual(active['units']['xl2tpd.service']['ActiveState'], 'active')
        self.assertTrue(active['units']['xl2tpd.service']['DropInPaths'])
        self.assertNotIn(b'some hidden argument', raw)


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
                     local='10.255.40.1',cidr='10.255.40.0/24',fwmark=115,routeTable=144)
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

    def stock(self, *, drops=None, continuation=False):
        existing = vm_panel.EXERCISE_ROUTES
        post = dict(existing,POST=tuple(existing['POST'])+ppp.EXERCISE_ROUTES['POST'])
        todo = iter(self.calls)
        reads = iter(self.reads)
        def wire(method,path,timeout,headers,body):
            expected, payload, code, response = next(todo)
            self.assertEqual((method,path,json.loads(body)), ('POST',expected,payload))
            self.assertEqual(headers['X-CSRF-Token'], 'z'*43)
            self.assertEqual(headers.get('x-rebuild-l2tp-install-continuation'),
                             '1' if continuation and path == self.base+'/admission/confirm' else None)
            if path == self.base+'/install':
                self.assertEqual(body, json.dumps(payload, separators=(',', ':')).encode())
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
                                    self.intents.append,self.password, before_install=lambda: self.events.append('unit-snapshot'),
                                    **({'continuation': True} if continuation else {}))

    def continued(self):
        # Modeled public DTOs: the real serializer, guards and one-shot fixture
        # orchestration run; no grant or ticket is minted by these unit tests.
        ticket = 'a'*64
        self.calls[2] = (*self.calls[2][:3], dict(self.binding, continuationTicket=ticket))
        self.calls[3] = (self.calls[3][0], {'continuationTicket': ticket}, *self.calls[3][2:])
        return ticket

    def test_continuation_writes_only_exact_ticket_after_grant_and_unit_readback(self):
        ticket = self.continued()
        self.stock(continuation=True)
        self.assertEqual(self.events[:8], ['majority', *(row[0] for row in self.calls[:3]), 'majority',
                                          'unit-snapshot', self.base+'/install', 'majority'])
        self.assertEqual(self.events.count(self.base+'/install'), 1)
        self.assertNotIn(ticket, json.dumps(self.intents))

    def test_continuation_requires_complete_strict_confirm_receipt(self):
        for change in ('missing', 'bad-token', 'wrong-pin', 'extra-field', 'wrong-type'):
            with self.subTest(change=change):
                self.setUp()
                self.continued()
                confirm = self.calls[2][3]
                if change == 'missing':
                    del confirm['continuationTicket']
                elif change == 'bad-token':
                    confirm['continuationTicket'] = 'A'*64
                elif change == 'wrong-pin':
                    confirm['sshHostKeySha256'] = '9'*64
                elif change == 'extra-field':
                    confirm['generation'] = 'not-public'
                else:
                    confirm['port'] = 22.0
                with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_CONFIRM_ACK$'):
                    self.stock(continuation=True)
                self.assertEqual(self.events[-2:], [self.base+'/admission/confirm', 'majority'])
                self.assertNotIn(self.base+'/install', self.events)

    def test_continuation_lost_confirm_or_install_never_falls_back(self):
        for phase in ('confirm', 'install'):
            with self.subTest(phase=phase):
                self.setUp()
                self.continued()
                path = self.base+('/admission/confirm' if phase == 'confirm' else '/install')
                with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_'+phase.upper()+'_NO_ACK$'):
                    self.stock(drops=path, continuation=True)
                self.assertEqual(self.events[-2:], [path, 'majority'])
                self.assertEqual(self.events.count(path), 1)
                self.assertEqual(self.events.count(self.base+'/install'), int(phase == 'install'))
                self.assertNotIn(ppp.ACCOUNT, self.events)
                self.assertTrue(self.session._unknown)
                self.assertEqual(self.intents[-1]['phase'], phase+'-majority-observed')

    def test_lost_confirm_and_unavailable_majority_read_keeps_original_hold(self):
        self.continued()
        self.reads = self.reads[:1]
        path = self.base+'/admission/confirm'
        with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_CONFIRM_NO_ACK$'):
            self.stock(drops=path, continuation=True)
        self.assertEqual(self.events[-2:], [path, 'majority'])
        self.assertNotIn(self.base+'/install', self.events)
        self.assertEqual(self.intents[-1]['phase'], 'confirm-inconclusive')

    def test_direct_rejects_unsolicited_ticket_in_legacy_confirm(self):
        self.continued()
        with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_CONFIRM_ACK$'):
            self.stock()
        self.assertNotIn(self.base+'/install', self.events)

    def test_actual_panel_session_uses_fresh_challenges_and_reads_each_boundary(self):
        local, peer, psk, policy = self.stock()
        self.assertEqual((local,peer,psk),('10.255.40.11','10.255.40.1',self.psk))
        self.assertEqual((policy.clientCidr,policy.fwmark,policy.routeTable),('10.255.40.0/24',115,144))
        self.assertEqual(next(r['network'] for r in self.intents if r['kind']=='fork-ppp-install-verified'),
                         {'clientCidr':'10.255.40.0/24','fwmark':115,'routeTable':144})
        probe, verify, confirm, install, create, reveal = (row[0] for row in self.calls)
        self.assertEqual(self.events, ['majority',probe,verify,confirm,'majority','unit-snapshot',install,'majority',
                                       'native-r1',create,'majority',reveal])
        blob = json.dumps(self.intents)
        for secret in (self.password,self.psk,'d'*64,'e'*64):
            self.assertNotIn(secret, blob)

    def test_missing_grant_blocks_install(self):
        self.reads[1]['grants'] = []
        with self.assertRaisesRegex(ppp.Hold, 'GRANT_MAJORITY'):
            self.stock()
        self.assertNotIn(self.base+'/install', self.events)
        self.assertNotIn('unit-snapshot', self.events)

    def test_missing_install_policy_blocks_account_creation(self):
        del self.reads[2]['states'][0]['fwmark']
        with self.assertRaisesRegex(ppp.Hold,'INSTALL_MAJORITY'):
            self.stock()
        self.assertNotIn(ppp.ACCOUNT,self.events)

    def test_policy_change_after_install_blocks_reveal(self):
        self.reads[3]['states'] = [dict(self.reads[2]['states'][0],routeTable=145)]
        with self.assertRaisesRegex(ppp.Hold,'ACCOUNT_ROSTER'):
            self.stock()
        self.assertNotIn(self.base+'/psk/reveal',self.events)

    def test_lost_install_ack_never_reveals_or_retries(self):
        install = self.base+'/install'
        with self.assertRaisesRegex(ppp.Hold, '^FORK_PPP_INSTALL_NO_ACK$'):
            self.stock(drops=install)
        self.assertEqual(self.events[-3:], ['unit-snapshot',install,'majority'])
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
