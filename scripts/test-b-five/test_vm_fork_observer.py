"""TEST-only observer regressions; optional isolated native ELF, no guests."""
from contextlib import ExitStack
from copy import deepcopy
from io import BytesIO
from pathlib import Path
import os
import shutil
import socket
import subprocess as sp
import tempfile
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm_fork_traffic as v
import vm_guest


def modeled_r2_runtime(uid=981, gid=982):
    return dict(user='xray', group='xray', uid=uid, gid=gid, logsDirectory='xray',
                logOwner=[uid,gid,0o755], dropInOwner=[0,0,0o644], configDir=[0,gid,0o750],
                configOwner=[0,gid,0o640], dropInSha256=v.digest(v.XRAY_LOG_DROP_BYTES))


class Observer(unittest.TestCase):
    def test_agent_store_distinguishes_missing_ready_and_wrong_roster(self):
        for role in ('P','R2'):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as scratch:
                def mapped(name):
                    return Path(scratch)/name.lstrip('/')
                cfg, main, users = map(mapped, ('/etc/cc-agent/config.json', '/usr/local/etc/xray/config.json',
                                                '/var/lib/cc-agent/users.json'))
                for p in (cfg,main,users):
                    p.parent.mkdir(parents=True, exist_ok=True)
                roster = [{'id':'fixture-user','email':'fixture@example.invalid','flow':''}] if role == 'P' else []
                cfg.write_bytes(v.encode({'data_dir':str(users.parent),'inbounds':[{'tag':'vless-in','flow':''}]}))
                main.write_bytes(v.encode({'inbounds':[{'tag':'vless-in','protocol':'vless','settings':{'clients':roster}}]}))
                owned = os.fstat
                def stat_as_guest(fd):
                    st = owned(fd)
                    return SimpleNamespace(st_uid=0, **{k: getattr(st,k) for k in (
                        'st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_nlink','st_mode')})
                with patch.object(v,'Path',side_effect=mapped), patch.object(v.os,'fstat',side_effect=stat_as_guest):
                    self.assertEqual(v.managed_agent_store(role),'absent')
                    users.write_bytes(v.encode({'users':roster}))
                    users.chmod(0o600)
                    self.assertEqual(v.managed_agent_store(role),'ready')
                    users.write_bytes(v.encode({'users':None}))
                    with self.assertRaisesRegex(v.Refused, 'AGENT_STORE_ROSTER'):
                        v.managed_agent_store(role)
                    users.unlink()
                    users.symlink_to(users.parent/'missing')
                    with self.assertRaises(OSError):
                        v.managed_agent_store(role)

    def binder(self, managed, cold):
        targets = [scenario.Target(name, 'e'*64) for name, _ in v.LANES.values()]
        plan = scenario.Plan(*('a'*24 for _ in range(6)), *targets, 10, scenario.Limits(), cold)
        links = tuple((d,l,25101+i,format(i,'024x'),'b'*64) for i,(d,l) in enumerate(scenario.PAIRS))
        return SimpleNamespace(bound=False,managed_updates=managed,geo_target=targets[0],default_target=targets[1]), \
               baseline.Baseline(plan,links,'x','y','z',True)

    def test_cold_portal_binding_requires_opt_in_and_hot_binding_is_unchanged(self):
        login = v.Login('a','b','c')
        for managed,cold,accepted in ((False,False,True),(False,True,False),
                                      (True,True,True),(True,False,False)):
            with self.subTest(managed=managed,cold=cold):
                fixture, book = self.binder(managed,cold)
                def bind():
                    return v.Fixture.bind(fixture,book,login,tproxy=v.TproxyPolicy('10.255.193.0/24',115,144),read_wires=lambda *_: [])
                if accepted:
                    self.assertIs(bind().baseline,book)
                else:
                    with self.assertRaisesRegex(v.Refused,'BIND_SCOPE'):
                        bind()
                    self.assertFalse(fixture.bound)

    def test_cold_enrollment_uses_https_and_never_calls_routing_rpc(self):
        fixture,book = self.binder(True,True)
        end = time.monotonic()+5
        fixture.deadline = lambda _: end
        fixture.rows = fixture.ready = {}
        captured = []
        def retain(proof,_):
            body = v.encode(proof)
            pin = v.digest(body)
            self.assertEqual(vm_guest.check_evidence(pin,body),proof['kind'])
            captured.append(proof)
            return pin
        fixture.keep = retain
        witness = v.Fixture.bind(fixture,book,v.Login('a','b','c'),
            tproxy=v.TproxyPolicy('10.255.193.0/24',115,144),read_wires=lambda *_: [])
        marks = {role:{'epoch':[21,'20'],'in':[], 'out':[], 'owners':{},'profile':'b'*64} for role in v.sf.ROLES}
        with ExitStack() as stack:
            verify=stack.enter_context(patch.object(witness,'_verified_marks',return_value=(marks,marks)))
            stack.enter_context(patch.object(witness,'_windows'))
            stack.enter_context(patch.object(v,'edge',return_value=[]))
            stack.enter_context(patch.object(v,'link_id_ok',return_value=True))
            stack.enter_context(patch.object(v,'probe_environment',return_value={}))
            rpc=stack.enter_context(patch.object(v,'rpc_info',side_effect=AssertionError('old P routing CLI')))
            enrolled = witness.enroll(book.plan,'a'*32,1)
        verify.assert_called_once_with(end)
        rpc.assert_not_called()
        self.assertTrue(enrolled.portal_restart)
        self.assertIsNone(captured[-1]['nativeApiSha256'])
        self.assertIsNone(captured[-1]['noBalancerReply'])

    def native_model(self):
        end = time.monotonic()+5
        f = SimpleNamespace(managed_updates=True,deadline=lambda _: end,gate=lambda:5,
            targets={lane:scenario.Target(name,'e'*64) for lane,(name,_) in v.LANES.items()})
        w = v.Witness(f,None,None,tproxy=None,wires=[],read_wires=lambda *_: [])
        w.enrolled,w.wire_phase,w.managed_phase=True,'added','after-add'
        self.opening = {}
        for i,r in enumerate(v.sf.ROLES,21):
            self.opening[r] = dict(phase='after-add',exe=[v.phase_pin(r,'after-add'),1,i,1,1,1],
                epoch=[i,'100'],invocation=f'{i:032x}',profile='b'*64,log=[1,i],offset=10,
                owners={'61000':['127.0.0.1',i]}, **{'in':[], 'out':[]})
        self.opening['R2']['r2Runtime'] = modeled_r2_runtime()
        w._managed_epoch=deepcopy(self.opening)
        reader = patch.object(w,'_read_marks',side_effect=lambda *a,**k:deepcopy(self.opening))
        reader.start(); self.addCleanup(reader.stop)
        def verify(lane,marks,endpoint,nonce,cutoff,role,*,opening):
            for row in self.opening.values():
                row['offset']+=3
            return {'windows':{r:dict(deepcopy(row),data='model') for r,row in self.opening.items()}}
        probe = patch.object(w,'_observe_subscriber',side_effect=verify)
        self.probe=probe.start(); self.addCleanup(probe.stop)
        return w

    def phase(self, target, *changed):
        for role,row in self.opening.items():
            row['phase']=target
            row['exe'][0]=v.phase_pin(role,target)
            row['offset']+=10
            if role in changed:
                row['epoch']=[row['epoch'][0]+100,str(int(row['epoch'][1])+100)]
                row['invocation']=f'{row["epoch"][0]:032x}'
                row['exe'][2]+=100
                for bind in row['owners'].values():
                    bind[1]+=100

    def test_explicit_old_rollback_then_separate_successful_rebinds(self):
        w=self.native_model()
        before=w.managed_marks(1)
        self.phase('after-add','R2')
        rolled=w.rebind_after_updates(before,1,role='R2',rollback=True)
        self.assertEqual(rolled['R2']['exe'][0],v.OLD_XRAY_SHA256)
        self.assertGreater(rolled['R2']['offset'],before['R2']['offset'])
        self.assertEqual(rolled['P']['epoch'],before['P']['epoch'])
        before=w.managed_marks(1)
        self.phase('after-r2','R2')
        r2=w.rebind_after_updates(before,1,role='R2')
        self.assertEqual(r2['R2']['exe'][0],v.sf.XRAY_SHA256)
        self.assertEqual(r2['P']['exe'][0],v.OLD_XRAY_SHA256)
        before=w.managed_marks(1)
        self.phase('after-p','P')
        final=w.rebind_after_updates(before,1,role='P')
        self.assertEqual(final['R2']['epoch'],r2['R2']['epoch'])
        self.assertEqual(final['P']['exe'][0],v.sf.XRAY_SHA256)
        self.assertEqual(w.managed_phase,'after-p')
        self.assertEqual(self.probe.call_count,12)
        with self.assertRaisesRegex(v.Refused,'MANAGED_REBIND_INPUT'):
            w.rebind_after_updates(before,1,role='P')

    def test_rollback_admits_reused_inode_with_fresh_ctime_and_pinned_contents(self):
        for delta, expected in (('ctime',None),('none','MANAGED_UPDATE_EXE'),
                                ('pin','MANAGED_PHASE_MARK'),('profile','MANAGED_UPDATE_PROFILE'),
                                ('address','MANAGED_UPDATE_LISTENERS')):
            with self.subTest(delta=delta):
                w=self.native_model()
                before=w.managed_marks(1,probe=False)
                self.phase('after-add','R2')
                row=self.opening['R2']
                row['exe']=before['R2']['exe'][:]
                if delta=='ctime':
                    row['exe'][5]+=1
                elif delta=='pin':
                    row['exe'][0]=v.sf.XRAY_SHA256
                elif delta in ('profile','address'):
                    row['exe'][5]+=1
                    if delta=='profile':
                        row['profile']='d'*64
                    else:
                        row['owners']['61000'][0]='127.0.0.2'
                def join():
                    return w.rebind_after_updates(before,1,role='R2',rollback=True,probe=False)
                if expected:
                    with self.assertRaisesRegex(v.Refused,expected):
                        join()
                else:
                    rolled=join()
                    self.assertEqual(rolled['R2']['exe'][1:3],before['R2']['exe'][1:3])
                    self.assertEqual(rolled['P'],self.opening['P'])
                self.probe.assert_not_called()

    def test_rollback_and_update_refuse_missing_or_changed_runtime_proof(self):
        for rollback in (True,False):
            for fault, reason in (('missing','MANAGED_R2_RUNTIME'),('wrong-group','MANAGED_R2_RUNTIME'),
                                  ('changed-owner','MANAGED_UPDATE_ACCOUNT')):
                with self.subTest(rollback=rollback, fault=fault):
                    w = self.native_model()
                    before = w.managed_marks(1,probe=False)
                    self.phase('after-add' if rollback else 'after-r2','R2')
                    row = self.opening['R2']
                    if fault == 'missing':
                        del row['r2Runtime']
                    elif fault == 'wrong-group':
                        row['r2Runtime']['group'] = 'nogroup'
                    else:
                        row['r2Runtime']['configOwner'] = [0,0,0o644]
                    with self.assertRaisesRegex(v.Refused, reason):
                        w.rebind_after_updates(before,1,role='R2',rollback=rollback,probe=False)
                    self.probe.assert_not_called()

    def test_rebind_refuses_each_stale_generation_before_subscriber(self):
        for field in ('epoch','start','invocation','exe','owners','offset','profile','peer','pin'):
            with self.subTest(field=field):
                w=self.native_model()
                before=w.managed_marks(1)
                previous=deepcopy(self.opening)
                self.phase('after-r2','R2')
                row=self.opening['R2']
                if field=='start':
                    row['epoch'][1]=previous['R2']['epoch'][1]
                elif field=='exe':
                    row['exe'][2]=previous['R2']['exe'][2]
                elif field=='peer':
                    self.opening['P']['invocation']='d'*32
                elif field=='pin':
                    row['exe'][0]=v.OLD_XRAY_SHA256
                elif field=='profile':
                    row[field]='d'*64
                elif field=='offset':
                    row[field]=before['R2']['offset']-1
                else:
                    row[field]=previous['R2'][field]
                with self.assertRaisesRegex(v.Refused,'MANAGED_(?:FRESH_EPOCH|UPDATE_EXE|UPDATE_PROFILE|PEER_DRIFT|PHASE_MARK)'):
                    w.rebind_after_updates(before,1,role='R2')
                self.assertEqual(self.probe.call_count,2)
                self.assertEqual(w.managed_phase,'after-add')
                with self.assertRaisesRegex(v.Refused,'MANAGED_MARK_INPUT'):
                    w.managed_marks(1)

    def test_update_book_preserves_native_guards_without_pre_preview_https(self):
        w = self.native_model()
        before = w.managed_marks(1, probe=False)
        self.phase('after-add', 'R2')
        w.rebind_after_updates(before, 1, role='R2', rollback=True, probe=False)
        before = w.managed_marks(1, probe=False)
        self.phase('after-p', 'R2', 'P')
        result = w.rebind_after_updates(before, 1, probe=False)
        self.assertEqual(w.managed_phase, 'after-p')
        self.assertNotEqual(result['P']['epoch'], before['P']['epoch'])
        self.probe.assert_not_called()

    def test_no_https_rebind_still_refuses_live_generation_drift(self):
        w = self.native_model()
        before = w.managed_marks(1, probe=False)
        self.phase('after-p', 'R2', 'P')
        self.opening['P']['invocation'] = before['P']['invocation']
        with self.assertRaisesRegex(v.Refused, 'MANAGED_FRESH_EPOCH'):
            w.rebind_after_updates(before, 1, probe=False)
        self.assertEqual(w.managed_phase, 'after-add')
        self.probe.assert_not_called()

    def test_confirmed_add_batch_then_hot_remove_does_not_rebind_portal_again(self):
        w=self.native_model()
        w.wire_phase=w.managed_phase='baseline'
        for row in w._managed_epoch.values():
            row['phase']='baseline'
        w._managed_epoch['R2'].update(epoch=[11,'10'],invocation='1'*32,
                                      owners={'61000':['127.0.0.1',11]},offset=0)
        w._managed_epoch['P']['owners']['443']=['0.0.0.0',666]
        self.opening['P']['owners']['443']=['0.0.0.0',777]
        self.phase('after-add','P')
        self.opening['P']['exe'][2]=w._managed_epoch['P']['exe'][2]  # cold Add restarts, no binary update
        before=w.managed_marks(1,added=True)
        self.assertEqual(w.wire_phase,'added')
        self.phase('after-p','R2','P')
        current=w.rebind_after_updates(before,1)
        self.phase('after-remove')
        after,_=w._change_wires('removed',time.monotonic()+2)
        self.assertEqual(after['P']['epoch'],current['P']['epoch'])
        self.assertEqual(after['P']['owners'],current['P']['owners'])
        self.assertEqual(w.managed_phase,'after-remove')
        self.assertEqual(self.probe.call_count,6)

    def test_remote_latches_phase_for_windows_and_refuses_downgrade(self):
        frames=[dict(op='mark',ms=500,wires=[],phase=p) for p in ('baseline','after-add','after-r2')]
        frames.insert(2,dict(op='window',ms=500))
        frames.append(dict(op='mark',ms=500,wires=[],phase='after-add'))
        src=SimpleNamespace(buffer=BytesIO(b''.join(map(v.encode,frames))))
        dst=SimpleNamespace(buffer=BytesIO())
        seen=[]
        def snap(role,end,offset=None,*,wires,phase):
            seen.append((role,offset,phase,v.phase_pin(role,phase)))
            return {'offset':15}
        with patch.object(v.os,'umask'),patch.object(v.signal,'alarm'),patch.object(v.signal,'signal'), \
             patch.object(v.sys,'stdin',src),patch.object(v.sys,'stdout',dst),patch.object(v,'guest'), \
             patch.object(v,'snapshot',side_effect=snap),self.assertRaises(SystemExit):
            v.remote(dict(boot={'role':'R2','boot':'b','dmi':'d'},lease=4,nonce='a'*32,materials=None,managed_updates=True))
        self.assertEqual([(r,o,p) for r,o,p,_ in seen],[('R2',None,'baseline'),('R2',None,'after-add'),
                                                          ('R2',15,'after-add'),('R2',None,'after-r2')])
        self.assertEqual([x[-1] for x in seen],[v.OLD_XRAY_SHA256]*3+[v.sf.XRAY_SHA256])
        self.assertIn(b'SIMPLE_FORK_TRAFFIC_XRAY_PHASE',dst.buffer.getvalue())

    def test_inactive_r2_is_not_a_setup_baseline_or_an_applied_reserve(self):
        idle=dict(MainPID='0',InvocationID='',ActiveState='inactive')
        with patch.object(v,'service',return_value=idle),patch.object(v,'binary_identity',side_effect=lambda p,h:[h,1,2]) as exe:
            self.assertEqual(v.snapshot('R2',0,wires=[])['epoch'],[0,'0'])
            for phase in ('baseline','after-add','after-r2','after-p'):
                with self.subTest(phase=phase),self.assertRaisesRegex(v.Refused,'RESERVE_XRAY_PHASE'):
                    v.snapshot('R2',0,wires=[],phase=phase)
            exe.assert_not_called()
            self.assertEqual(v.snapshot('R2',0,wires=[],phase='after-remove')['exe'][0],v.sf.XRAY_SHA256)


class NativeObserver(unittest.TestCase):
    def test_r2_runtime_uses_proc_credentials_and_exact_native_file_policy(self):
        uid, gid = os.getuid(), os.getgid()
        if not uid or not gid:
            self.skipTest('needs an ordinary nonroot test process to read real /proc credentials')
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            drop, log, profile = root/'90-celerity-logs-directory.conf', root/'log/xray/access.log', root/'etc/xray/config.json'
            log.parent.mkdir(parents=True)
            log.parent.chmod(0o755)
            profile.parent.mkdir(parents=True)
            profile.parent.chmod(0o750)
            drop.write_bytes(b'# Managed by Celerity Xray setup\n[Service]\nLogsDirectory=xray\n')
            drop.chmod(0o644)
            # Real procfs, file bytes and modes. Model the named guest NSS
            # account, manager properties and root ownership in this nonroot test.
            owner = SimpleNamespace(pw_uid=uid, pw_gid=gid)
            group = SimpleNamespace(gr_gid=gid)
            stack.enter_context(patch.multiple(v, XRAY_LOG_DROP=str(drop), LOG=str(log)))
            stack.enter_context(patch.object(v.pwd, 'getpwnam', return_value=owner))
            stack.enter_context(patch.object(v.grp, 'getgrnam', return_value=group))
            row = dict(User='xray', Group='xray', DynamicUser='no', NeedDaemonReload='no', FragmentPath=v.XRAY_UNIT,
                       DropInPaths=str(drop), LogsDirectory='xray')
            def show(argv, end):
                self.assertEqual(argv[-1], 'xray.service')
                return SimpleNamespace(stdout=''.join(f'{k}={val}\n' for k,val in row.items()).encode())
            stack.enter_context(patch.object(v, 'run', side_effect=show))
            actual_lstat, actual_readfile = Path.lstat, v.readfile
            def with_owner(st, u, g):
                return SimpleNamespace(st_mode=st.st_mode, st_nlink=st.st_nlink, st_uid=u, st_gid=g)
            def lstat(path):
                st = actual_lstat(path)
                return with_owner(st,0,gid) if path == profile.parent else st
            def read(path, cap):
                data, meta = actual_readfile(path,cap)
                return data,with_owner(meta,0,0)
            stack.enter_context(patch.object(v.Path, 'lstat', lstat))
            stack.enter_context(patch.object(v, 'readfile', side_effect=read))
            def sample(config_gid=gid, mode=0o640):
                return v.r2_runtime(os.getpid(),str(profile),SimpleNamespace(st_uid=0,st_gid=config_gid,
                    st_mode=mode,st_nlink=1),time.monotonic()+2)
            self.assertEqual(sample(),modeled_r2_runtime(uid,gid))
            self.assertEqual(sample(0,0o644)['configOwner'],[0,0,0o644])
            with self.assertRaisesRegex(v.Refused,'R2_XRAY_OWNERS'):
                sample(0,0o640)
            for field, wrong in (('Group','nogroup'),('User','root'),('LogsDirectory',''),('NeedDaemonReload','yes'),
                                 ('DropInPaths',str(drop)+' /run/foreign.conf')):
                with self.subTest(field=field), patch.dict(row,{field:wrong}), self.assertRaisesRegex(v.Refused,'R2_XRAY_UNIT_ACCOUNT'):
                    sample()
            owner.pw_gid = group.gr_gid = gid+1
            with self.assertRaisesRegex(v.Refused,'R2_XRAY_PROC_ACCOUNT'):
                sample()
            owner.pw_gid = group.gr_gid = gid
            log.parent.chmod(0o777)
            with self.assertRaisesRegex(v.Refused,'R2_XRAY_OWNERS'):
                sample()
            log.parent.chmod(0o755)
            drop.write_bytes(drop.read_bytes()+b'\n')
            with self.assertRaisesRegex(v.Refused,'R2_XRAY_LOG_DROP'):
                sample()

    @unittest.skipUnless(os.getenv('C3_OBSERVER_HOST_NET'), 'opt-in exact local ELF pins in private loopback netns')
    def test_native_old_api_and_exact_live_exe_replacement(self):
        end=time.monotonic()+12
        self.assertNotEqual(os.environ['C3_OBSERVER_HOST_NET'],os.readlink('/proc/self/ns/net'))
        ip=lambda *args:v.decode(v.run(['/usr/sbin/ip','-j',*args],end).stdout)
        links=ip('link')
        self.assertEqual([x['ifname'] for x in links],['lo'])
        self.assertIn('UP',links[0]['flags'])
        for family in ('-4','-6'):
            self.assertTrue(all(row['dev']=='lo' and row['dst']!='default' and 'gateway' not in row
                                for row in ip(family,'route','show','table','all')))
        old=Path(os.environ['C3_OBSERVER_OLD_XRAY'])
        new=Path(os.environ['C3_OBSERVER_NEW_XRAY'])
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            canonical=Path(directory)/'xray'
            cfg=canonical.with_suffix('.json')
            log=canonical.with_suffix('.log')
            stack.enter_context(patch.object(v,'XRAY',str(canonical)))
            with socket.socket() as reserved:
                reserved.bind(('127.0.0.1',0))
                port=reserved.getsockname()[1]
            cfg.write_bytes(v.encode({'log':{'loglevel':'warning','access':str(log)},
                'api':{'tag':'API','services':['HandlerService','RoutingService']},
                'inbounds':[{'protocol':'dokodemo-door','tag':'API_INBOUND','listen':'127.0.0.1',
                             'port':port,'settings':{'address':'127.0.0.1'}}],
                'outbounds':[{'protocol':'blackhole','tag':'block'}],
                'routing':{'rules':[{'type':'field','inboundTag':['API_INBOUND'],'outboundTag':'API'}],
                           'balancers':[{'tag':'sample','selector':['block'],'strategy':{'type':'random'}}]}}))
            def install(path,pin):
                stage=canonical.with_suffix('.next')
                shutil.copyfile(path,stage); stage.chmod(0o700)
                self.assertEqual(v.digest(stage.read_bytes()),pin)
                stage.replace(canonical)
            def launch():
                child=sp.Popen([canonical,'run','-config',cfg],stdout=sp.DEVNULL,stderr=sp.DEVNULL,env=v.ENV)
                def stop():
                    if child.poll() is None:
                        child.terminate()
                    try:
                        self.assertEqual(child.wait(2),0)
                    except sp.TimeoutExpired:
                        child.kill(); child.wait(2)
                        raise
                stack.callback(stop)
                while True:
                    self.assertIsNone(child.poll())
                    try:
                        self.assertEqual(v.listeners(child.pid,{port})[str(port)][0],'127.0.0.1')
                        return child,stop
                    except v.Refused:
                        time.sleep(min(.025,v.left(end)))
            install(old,v.OLD_XRAY_SHA256)
            older,stop=launch()
            opened=v.proc_epoch(older.pid)
            old_exe=v.binary_identity(older.pid,v.phase_pin('P','after-add'))
            with self.assertRaisesRegex(v.Refused,'XRAY_PIN'):
                v.binary(older.pid)
            with self.assertRaisesRegex(v.sf.Refused,'XRAY_PIN'):
                with v.sf.pinned_binary(canonical):
                    self.fail('old P ELF admitted as subscriber')
            source=v.sf.AccessLog(str(log),older.pid)
            self.assertGreater(v.prove_api_log('P',source,source.mark(),port,end).offset,0)
            info,_=v.rpc_info(older.pid,port,None,None,end,expected=v.OLD_XRAY_SHA256)
            self.assertIn('outbounds',info)
            controller=Path(__file__).resolve().parents[2]/'src/services/rebuildPathControllerRuntime.py'
            rt=v.load_controller(controller.read_bytes())
            group={'balancerTag':'sample','paths':[{'tag':'block'}]}
            override,reply=v.rpc_info(older.pid,port,group,rt,end,expected=v.OLD_XRAY_SHA256)
            self.assertIsNone(override)
            self.assertIn(b'Selects:',reply)
            # Model guest account/directory enrollment and manager state here;
            # exercise the real detached MAIN process, profile, listeners and log.
            running = dict(MainPID=str(older.pid), InvocationID='a'*32,
                           ActiveState='active', SubState='running')
            with patch.object(v,'service',return_value=running), \
                 patch.object(v,'r2_runtime',return_value=modeled_r2_runtime()), \
                 patch.object(v,'RESERVE_MAIN',cfg), patch.object(v,'LOG',str(log)), patch.object(v,'API',port):
                mark = v.snapshot('R2',end,wires=[],phase='baseline')
                self.assertEqual((mark['phase'],mark['epoch'],mark['exe']),('baseline',opened,old_exe))
                self.assertEqual((mark['in'],mark['out']),([],[]))
                self.assertEqual(mark['owners'],v.listeners(older.pid,{port}))
                current = v.snapshot('R2',end,mark['offset'],wires=[],phase='baseline')
                self.assertEqual(v.window_mark(mark,current),b'')
                with self.assertRaisesRegex(v.Refused,'REVERSE_INBOUND'):
                    v.snapshot('R2',end,wires=[['R2','A',40000,'a'*8]],phase='baseline')
                with self.assertRaisesRegex(v.Refused,'XRAY_PIN'):
                    v.snapshot('R2',end,wires=[],phase='after-r2')
            backup=canonical.with_suffix('.previous')
            shutil.copy2(canonical,backup)
            install(new,v.sf.XRAY_SHA256)
            for pin in (v.OLD_XRAY_SHA256,v.sf.XRAY_SHA256):
                with self.assertRaisesRegex(v.Refused,'XRAY_LIVE_EXE'):
                    v.binary(older.pid,pin)
            stop()
            successor,stop_successor=launch()
            self.assertNotEqual(v.proc_epoch(successor.pid)[0],opened[0])
            self.assertGreater(int(v.proc_epoch(successor.pid)[1]),int(opened[1]))
            self.assertNotEqual(v.binary_identity(successor.pid,v.phase_pin('P','after-p'))[1:3],old_exe[1:3])
            with v.sf.pinned_binary(canonical) as fd:
                self.assertEqual(os.fstat(fd.fileno()).st_ino,canonical.stat().st_ino)
            restore=canonical.with_suffix('.restore')
            shutil.copy2(backup,restore)
            restore.replace(canonical)
            stop_successor()
            restored,_=launch()
            running.update(MainPID=str(restored.pid),InvocationID='b'*32)
            with patch.object(v,'service',return_value=running), \
                 patch.object(v,'r2_runtime',return_value=modeled_r2_runtime()), \
                 patch.object(v,'RESERVE_MAIN',cfg), patch.object(v,'LOG',str(log)), patch.object(v,'API',port):
                rolled=v.snapshot('R2',end,wires=[],phase='after-add')
                self.assertEqual(rolled['exe'][0],old_exe[0])
                self.assertEqual(rolled['exe'][3:5],old_exe[3:5])
                v.fresh_mark(mark,rolled,binary_update=True,rollback=True)
