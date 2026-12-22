"""Subprocess fixture for the production transaction. Only manager/proc and
physical uid observations are modeled. Native file replacement/readback is real."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import nodeBinaryUpdatesHost as native

WORKTREE = Path(__file__).resolve().parents[3]
REAL_READ = native.read_file
PICTURE = b'\x7fELF\x02\x01' + b'\x00'*12 + b'\x3e\x00' + b'\x00'*48
OLD = PICTURE+b'old-fixture'
NEW = PICTURE+b'new-fixture'


def execute(which, directory, payload=None, req=None):
    target = Path(directory)/'xray'
    marker = Path(directory)/'main.json'
    marker.write_bytes(b'{ "profile": "unaltered" }\n')
    target.write_bytes(OLD)
    target.chmod(0o750)
    os.utime(target,ns=(1000000000,2000000000))
    # Fixture's entire regular-file universe is beneath the disposable path.
    native.canonical = lambda path: native.need(os.path.commonpath([directory,path])==directory and
                                               os.path.realpath(path)==path)
    def safe_read(path, cap, executable=False, **kwargs):
        native.canonical(os.path.dirname(path))
        return REAL_READ(path,cap,**kwargs)
    native.read_file = safe_read
    native.BINS[native.MAIN] = str(target)
    events = []
    class Model(native.Host):
        sequence = 1
        active = OLD
        active_inode = target.stat().st_ino

        @contextlib.contextmanager
        def lock(self):
            events.append('host-lock')
            yield

        def machine(self):
            return 'amd64'

        def idle(self):
            return True

        def current_version(self,path,kind):
            return '26.11.9' if Path(path).read_bytes() == NEW else '26.3.27'

        def snapshot(self,ready=True):
            if which=='drift' and self.sequence>1:
                stable = ('drift',)
            else:
                stable = ('stock',)
            process = (self.sequence+100,self.sequence,str(self.sequence),native.sha(self.active),
                       (target.stat().st_dev,self.active_inode),{('tcp','00000000',443)})
            return {native.MAIN: {'stable':stable,'process':process,'config':{},'state':'active'},
                    native.BRIDGE: {'stable':('sidecar',),'process':process,'config':{},'state':'active'}}

        def candidate(self,path,units,version):
            for unit in self.targets(units):
                events.append('config-test:'+unit)
                assert target.read_bytes()==OLD
            if which=='reject':
                raise native.Refusal('CANDIDATE_REJECTED')
            return self.current_version(path,self.kind)

        def dependencies(self,units):
            events.append('dependencies')

        def restart(self,names):
            assert names == [native.MAIN,native.BRIDGE]
            self.sequence += 1
            self.active = target.read_bytes()
            self.active_inode = target.stat().st_ino
            events.append('restart-new' if self.active == NEW else 'restart-old')
            if which == 'timeout':
                raise native.Unknown()
            return not (which=='rollback' and self.active==NEW or which=='rollback-unknown')

    if req is None:
        package = io.BytesIO()
        with zipfile.ZipFile(package,'w',compression=zipfile.ZIP_DEFLATED) as out:
            out.writestr('xray',OLD if which=='same' else NEW)
            # None of the zip member paths except exact 'xray' are extracted.
            out.writestr('../no-extraction','ignored')
        payload = package.getvalue()
        req = {'operationId':'11398b12-c021-477a-973e-ff0d3340afba','machine':'c'*32,'kind':'xray','action':'apply',
               'expected':{'version':'26.3.27','digest':native.sha(OLD)},'version':'26.3.27' if which=='same' else '26.11.9',
               'sha256':native.sha(payload),'size':len(payload),'arch':'amd64'}
        req,payload = native.receive(io.BytesIO(json.dumps(req).encode()+b'\n'+payload))
    answer = native.perform(req,payload,Model)
    if which!='wire':
        backup = target.parent/'.c3-binary-previous'/'xray'
        assert marker.read_bytes() == b'{ "profile": "unaltered" }\n'
        assert not (target.parent.parent/'no-extraction').exists()
        if which in ('success','rollback','timeout','drift','rollback-unknown'):
            assert backup.read_bytes() == OLD
            assert backup.stat().st_mode & 0o777 == 0o750 and backup.stat().st_mtime_ns == 2000000000
        if which in ('rollback','same','reject'):
            assert target.read_bytes()==OLD and target.stat().st_mtime_ns==2000000000
        if which in ('success','timeout','drift'):
            assert target.read_bytes()==NEW
        answer['events'] = events
    return {'operationId':req['operationId'],'action':req['action'],**answer}


def agent_baseline():
    host = native.Host({'kind':'agent'})
    users = {('local-fixture','synthetic-id')}
    cfg = {'xray_api':'127.0.0.1:61000','inbounds':[{'tag':'client','flow':'xtls-rprx-vision'}]}
    main = {'config':{'inbounds':[{'tag':'client','protocol':'vless',
                                  'settings':{'clients':[{'id':'synthetic-id','email':'local-fixture','flow':'xtls-rprx-vision'}]}}]},
            'process':(1,2,3,4,5,{('tcp','0100007F',61000)})}
    host.agent_baseline(cfg, users, main)
    for change in ('id','flow','api-owner'):
        bad = json.loads(json.dumps(main['config']))
        if change != 'api-owner':
            bad['inbounds'][0]['settings']['clients'][0][change] = 'different'
        try:
            host.agent_baseline(cfg, users, {'config':bad,'process':(*main['process'][:5],set()) if change=='api-owner' else main['process']})
        except native.Refusal as exc:
            assert exc.reason == 'BASELINE_UNVERIFIED'
        else:
            raise AssertionError('agent startup could overwrite unverified MAIN: '+change)


if __name__=='__main__':
    name = sys.argv[1]
    if name == 'agent-baseline':
        agent_baseline()
        sys.exit(0)
    with tempfile.TemporaryDirectory(prefix='.bu-host-',dir=WORKTREE) as directory:
        if name == 'wire':
            req, payload = native.receive(sys.stdin.buffer)
            print(json.dumps(execute(name,directory,payload,req),separators=(',',':')))
        else:
            print(json.dumps(execute(name,directory),separators=(',',':')))
