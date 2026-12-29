from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
from queue import Queue
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import launcher
import topology_window as stock
import vm_fabric as fabric
import vm_five_insert as insert
from insert_history_model import ProbeWindow, Sample
import vm_fork_traffic as traffic
import vm_guest as guest
import vm_prepare as prep


class InsertPath(unittest.TestCase):
    def test_only_insert_accepts_exact_three_edge_attribution(self):
        roles = ('P', 'R1', 'R2', 'B')
        marks = {r: dict(epoch=[i+10, '1'], out=[], **{'in': [], 'owners': {}})
                 for i, r in enumerate(traffic.sf.ROLES)}
        for i, (listener, dialer) in enumerate(zip(roles, roles[1:]), 1):
            port = {('P','R1'):25101,('R1','R2'):25105,('R2','B'):25104}[listener,dialer]
            marks[listener]['in'].append([port, f'rebuild-rp-egress-{i:08x}', '0.0.0.0'])
            marks[listener]['owners'][str(port)] = ['0.0.0.0']
            marks[dialer]['out'].append([traffic.ADDRESSES[listener],port,f'rebuild-rp-ingress-{i:08x}'])
        access = dict.fromkeys(traffic.sf.ROLES, [])
        for i, r in enumerate(roles):
            access[r] = [('peer', 'target', 'vless-in' if not i else f'rebuild-rp-ingress-{i:08x}',
                          f'rebuild-rp-egress-{i+1:08x}' if i < 3 else 'freedom')]
        origin = traffic.sf.OriginReceipt('0'*32, 'default.fixture.invalid', ('192.0.0.53', 30000),
                                           ('192.0.0.53', 40000), 'B', marks['B']['epoch'][0])
        self.assertEqual(traffic.attributed(marks, access, origin, exercise='five-insert'), roles)
        with self.assertRaises(traffic.Refused):
            traffic.attributed(marks, access, origin)
        access['R2'] = [('peer', 'target', 'rebuild-rp-ingress-00000002', 'freedom')]
        with self.assertRaises(traffic.Refused):
            traffic.attributed(marks, access, origin, exercise='five-insert')

    def test_harness_and_traffic_port_guards_match(self):
        self.assertEqual(traffic.INSERT_PORTS,{(listener,dialer):port for port,(dialer,listener)
                                              in fabric._INSERT_WIRES.items()})
        self.assertTrue(set(traffic.INSERT_PORTS.values()).issubset(fabric.TEST_TUNNEL_PORTS))


class FabricScope(unittest.TestCase):
    def test_only_insert_ports_and_underlay(self):
        f = fabric.Fabric(exercise='five-insert')

        def packet(src,dst,sport,dport,*,outer=None):
            tcp = sport.to_bytes(2,'big')+dport.to_bytes(2,'big')+bytes(16)
            ip = b'\x45\0\0\x28'+bytes(4)+b'\x40\x06\0\0'+f._ip[src]+(outer or f._ip[dst])
            return f._mac[dst]+f._mac[src]+b'\x08\x00'+ip+tcp

        self.assertEqual(set(fabric.INSERT_CARRIERS.values()),{('B','R2'),('R2','R1')})
        self.assertTrue(f._insert_packet('R2','R1',packet('R2','R1',37001,25105)))
        self.assertTrue(f._insert_packet('R1','R2',packet('R1','R2',25105,37001)))
        self.assertTrue(f._insert_packet('B','R2',packet('B','R2',37001,25104)))
        self.assertFalse(f._insert_packet('B','R1',packet('B','R1',37001,25105)))
        self.assertFalse(f._insert_packet('R2','R1',packet('R2','R1',37001,25104)))
        self.assertFalse(f._insert_packet('R2','R1',packet('R2','R1',25104,25105)))
        self.assertFalse(f._insert_packet('R1','R2',packet('R1','R2',25105,25104)))
        self.assertFalse(f._insert_packet('P','B',packet('P','B',37001,443,outer=bytes((192,0,0,53)))))
        self.assertFalse(fabric.Fabric()._insert)
        self.assertNotIn(frozenset(('R1','R2')),fabric.PRIMARY_PAIRS)
        self.assertTrue(traffic.insert_wires([['R1','R2',25105,'1'*8]]))
        self.assertFalse(traffic.insert_wires([['R1','R2',25104,'1'*8]]))


class SeedScope(unittest.TestCase):
    root = Path(__file__).resolve().parent
    controller = root.parents[1]/'src/services/rebuildPathControllerRuntime.py'

    def sources(self):
        exercise = launcher.VM_FIVE_INSERT
        names = (*launcher.harness_modules(exercise), *launcher.exercise_modules({}, exercise))
        pins = {name: launcher.digest(self.root/name) for name in names}
        return {**prep.exercise_sources(pins, self.root, exercise),
                'exercise-vm_fork_controller.py': self.controller.read_bytes()}

    def test_insert_seed_packs_the_relay_dependencies_within_stock_member_cap(self):
        sources = self.sources()
        self.assertTrue({'exercise-vm_five_relay.py', 'exercise-acceptance_170.py',
                         'exercise-topology_window.py', 'exercise-vm_five_insert.py'} <= sources.keys())
        self.assertFalse({'exercise-vm_fabric.py','exercise-launcher.py'}.intersection(sources))
        files = {**sources, 'panel_worker': 1, 'panel_payload': 1}
        self.assertEqual(len([name for name in guest.seed_destinations('P', files) if name.startswith('exercise-')]), 15)
        with self.assertRaisesRegex(RuntimeError, '^SEED_EXERCISE_ROSTER$'):
            guest.seed_destinations('P', {**files, 'exercise-unexpected.py': b'extra'})
        for missing in ('exercise-vm_five_relay.py', 'exercise-acceptance_170.py', 'exercise-topology_window.py'):
            with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, '^SEED_FIVE_ROSTER$'):
                guest.seed_destinations('P', {name: value for name, value in files.items() if name != missing})

    def test_insert_seed_rejects_missing_controller_and_same_count_foreign_replacement(self):
        files = {**self.sources(), 'panel_worker': 1, 'panel_payload': 1}
        missing = {name: value for name, value in files.items() if name != 'exercise-vm_fork_controller.py'}
        for row in (missing, {**missing, 'exercise-foreign.py': b'pass'}):
            with self.subTest(members=len(row)), self.assertRaisesRegex(RuntimeError, '^SEED_FIVE_ROSTER$'):
                guest.seed_destinations('P', row)

    def test_insert_guest_dispatch_checks_full_sources_before_panel_action(self):
        # Only bootstrap modules and the staged P sources are importable.
        # Use the real source reader/dispatcher; model only seed-file owner UID.
        code = '''
import hashlib, os, sys, types
from pathlib import Path
root, stage = map(Path, sys.argv[1:3])
for name in ('vm_timing', 'vm_guest', 'vm_panel'):
    module = sys.modules[name] = types.ModuleType(name)
    path = root/(name+'.py')
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), module.__dict__)
guest, panel = sys.modules['vm_guest'], sys.modules['vm_panel']
guest.EXERCISE_ROOT, guest.EXERCISE_SOURCE_UID = stage, os.getuid()
files = {'exercise-'+p.name: [len(raw),hashlib.sha256(raw).hexdigest()]
         for p in stage.iterdir() for raw in (p.read_bytes(),)}
expected = sys.argv[3]
if expected == 'PANEL_ACTIVATION_INSERT_SCOPE':
    del files['exercise-vm_fork_controller.py']
data = dict(nonce='a'*32, roles={}, seeds={}, relay={}, hostBoot='b'*32, sshChallenge='c'*32)
def unexpected(_):
    raise AssertionError('terminal frame from an unqualified insert')
try:
    guest.run_activation(panel, data, {'role':'P', 'files':files}, None, None, unexpected)
except RuntimeError as exc:
    assert str(exc) == expected, str(exc)
    assert ('vm_five_insert' in sys.modules) == (expected.startswith('FIVE_INSERT_'))
else:
    raise AssertionError('missing native gate')
assert not {'launcher', 'vm_fabric'}.intersection(sys.modules)
'''
        with tempfile.TemporaryDirectory() as temp:
            stage = Path(temp)
            for name, data in self.sources().items():
                target = stage/name.removeprefix('exercise-')
                target.write_bytes(data)
                target.chmod(0o400)
            for expected in ('FIVE_INSERT_ACTIVATION_SCOPE', 'PANEL_ACTIVATION_INSERT_SCOPE'):
                with self.subTest(expected=expected):
                    proc = subprocess.run(['/usr/bin/python3','-IB','-c', code, str(self.root), temp, expected],
                                          env={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}, capture_output=True, timeout=4)
                    self.assertEqual(proc.returncode, 0, proc.stderr.decode())


class InventoryScope(unittest.TestCase):
    def test_deleted_reference_and_surviving_listener_are_both_refused(self):
        wire = ['R1','R2',25105,'1'*8]
        cfg = {'inbounds':[],'outbounds':[], 'routing':{'rules':[{'outboundTag':'rebuild-rp-egress-'+'1'*8}]}}
        with self.assertRaisesRegex(traffic.Refused,'INSERT_PROFILE_REFS'):
            traffic.insert_refs(cfg,'R1',[])
        self.assertEqual(traffic.insert_refs({'tags':['rebuild-rp-conn-'+'1'*8,'rebuild-rp-egress-'+'1'*8]},'R1',[wire]),
                         ['rebuild-rp-conn-'+'1'*8,'rebuild-rp-egress-'+'1'*8])

        deadline = time.monotonic()+3
        with patch.object(traffic,'service',return_value={'ActiveState':'inactive','MainPID':'0'}), \
             patch.object(traffic,'readfile',side_effect=FileNotFoundError), \
             patch.object(traffic.os.path,'lexists',return_value=False):
            self.assertEqual(set(traffic.insert_inventory('R1',[],deadline)),{'main','bridge'})
            with socket.socket() as leaked:
                leaked.bind(('127.0.0.1',25105))
                leaked.listen()
                with self.assertRaisesRegex(traffic.Refused,'INSERT_LISTENERS'):
                    traffic.insert_inventory('R1',[],deadline)


class PanelModel:
    """Local HTTP framing exercise; no app/DB/Xray or fabricated native result."""

    def __init__(self, *, lost=False, refused=False, preview_fault=None):
        self.cards = dict(zip(traffic.sf.ROLES,(f'{n:024x}' for n in range(1,6))))
        self.opening = {(a,b):stock.Edge(f'{i:024x}',self.cards[a],self.cards[b],port,100 if b=='A' else 50)
                        for i,(a,b,port) in enumerate(insert.baseline.EDGES,11)}
        self.edges = {e.id:(e,'1'*32) for e in self.opening.values()}
        self.calls, self.journal, self.tickets = [], {}, {}
        self.lost, self.refused = lost, refused
        self.preview_fault = preview_fault

    def observe(self, _expected, _deadline):
        rows = {lid:(e,epoch,hashlib.sha256(repr((e,epoch)).encode()).hexdigest()) for lid,(e,epoch) in self.edges.items()}
        def pin(node):
            settings = {'_id': node.rjust(43,'0')}
            hashed = lambda value: traffic.digest(traffic.encode(value)[:-1])
            return dict(settings=settings,telemetry={},settingsSha256=hashed(settings),telemetrySha256=hashed({}))
        return insert.State(tuple(pin(self.cards[r]) for r in traffic.sf.ROLES),rows,{r:r for r in self.cards},'a'*64)

    def component(self,lid):
        edge,_ = self.edges[lid]
        nodes = {edge.source,edge.target}
        for _ in self.edges:
            for e,_ in self.edges.values():
                if nodes.intersection((e.source,e.target)):
                    nodes.update((e.source,e.target))
        return [e for e,_ in self.edges.values() if e.source in nodes]

    def request(self,method,path,body,op):
        self.calls.append((method,path,body,op))
        if path.startswith(stock.OPERATIONS):
            oid = path.split('/')[-2]
            return dict(operationId=oid,kind=self.journal[oid],status='succeeded')
        if path.startswith(stock.PRECHECK):
            lid = path.split('/')[-1]
            rows = self.component(lid)
            fork = len(rows)>3
            order, pending = [], rows.copy()
            while pending and not fork:
                tail, = [e for e in pending if all(n.source!=e.target for n in pending)]
                order.append(tail)
                pending.remove(tail)
            return dict(version=1,coverage='complete',target=dict(id=lid,kind='link',presence='present'),
                        blockers=['exit-in-use'] if self.refused and not fork else [],
                        actions=dict(standard=True,chain=1<len(rows)<=3),
                        links=[dict(id=e.id,source=e.source,target=e.target) for e in rows],
                        chain=dict(state='ambiguous' if fork else 'none' if len(rows)==1 else 'ordered',
                                   steps=[] if fork or len(rows)==1 else [e.id for e in order]))
        if path==stock.PREVIEW:
            lid = body['linkId']
            ticket = hashlib.sha256(op.encode()).hexdigest()
            rows = self.component(lid)
            profiles = [dict(profile=p,change='unchanged',protectedChanged=False) for p in ('main','bridge')]
            self.tickets[lid] = ticket
            self.journal[op] = 'preview'
            report = dict(allowed=True,previewId=ticket,nodes=[dict(nodeId=n,profiles=profiles)
                          for n in {p for e in rows for p in (e.source,e.target)}])
            if self.preview_fault=='noChanges':
                report['noChanges'] = True
            if not body.get('remove') and self.edges[lid][0].port==25105:
                portal = next(n for n in report['nodes'] if n['nodeId']==self.cards['P'])
                old = self.opening['R1','B'].id
                tail = next(e.id for e,_ in self.edges.values() if e.port==25104)
                if self.preview_fault=='wrongExit':
                    tail = old
                portal['portalExitChange'] = dict(before=dict(nodeId=self.cards['B'],linkId=old),
                                                 after=dict(nodeId=self.cards['B'],linkId=tail))
                if self.preview_fault=='geoChanged':
                    portal['portalExitGeoChange'] = dict(before=[dict(nodeId=self.cards['A'])],
                                                        after=[None])
            if body.get('remove') is True:
                report.update(removal=True,previewGraph=dict(version=1,kind='remove-link',edges=[
                    dict(id=e.id,source=e.source,target=e.target,state='removed' if e.id==lid else 'retained') for e in rows]))
            return report
        if method=='PUT' or path==stock.LINKS:
            if method=='PUT':
                lid = path.split('/')[-1]
                e,epoch = self.edges[lid]
                self.edges[lid] = (insert.replace(e,priority=body['priority']),epoch)
            else:
                lid = f'{len(self.edges)+21:024x}'
                self.edges[lid] = (stock.Edge(lid,body['portalNodeId'],body['bridgeNodeId'],body['tunnelPort'],body['priority']),None)
            self.journal[op] = 'link-draft'
            return dict(executionMode='rebuild',desiredSaved=True,status='saved',linkId=lid)
        lid = path.split('/')[-1 if method=='DELETE' else -2]
        ticket = self.tickets.pop(lid)
        assert body=={'expectedPreview':ticket}
        result = dict(allowed=True,operationId=op,previewId=ticket,executionMode='rebuild')
        if method=='DELETE':
            del self.edges[lid]
            self.journal[op] = 'delete'
            return None if self.lost else dict(result,kind='delete',deleted=lid,deleteOutcome='applied')
        e,_ = self.edges[lid]
        self.edges[lid] = (e,uuid4().hex)
        self.journal[op] = 'apply'
        return dict(result,status='succeeded')

    @contextmanager
    def serve(self):
        model = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):
                pass

            def handle_request(self):
                raw = self.rfile.read(int(self.headers.get('Content-Length',0)))
                reply = model.request(self.command,self.path,json.loads(raw) if raw else None,
                                      self.headers.get('X-Rebuild-Operation-Id'))
                body = b'{"allowed":' if reply is None else json.dumps(reply).encode()
                self.send_response(200)
                self.send_header('Content-Type','application/json')
                self.send_header('Content-Length',str(len(body)+(100 if reply is None else 0)))
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            do_GET = do_POST = do_PUT = do_DELETE = handle_request

        with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
            worker = threading.Thread(target=server.serve_forever,kwargs={'poll_interval':.005})
            worker.start()
            try:
                with patch.dict(stock.panel_wire.PORTS,panel=server.server_port):
                    yield
            finally:
                server.shutdown()
                worker.join()


class WindowTest(unittest.TestCase):
    def exercise(self, model, wrong=False, no_recovery=False, *, ppp_fault=None):
        session = SimpleNamespace(check=lambda:3, _unknown=False, _spent=set(), _operations=set(),
                                  _setup_identity=False,_onboarding_wizard=False,_broadcast_wire=None,
                                  _cookie='offline-session',_csrf='offline-csrf')
        events = []
        stream = Queue()

        def push(paths,*,miss=False):
            for lane,path in paths.items():
                if not miss and lane=='ppp':
                    if ppp_fault=='absent':
                        continue
                    if ppp_fault=='direct' and path==('R1','R2','B'):
                        path = ('R1',)
                status = 'miss' if miss else 'ok'
                stream.put((lane,time.monotonic(),Sample(uuid4().hex,() if miss else path,status,'2'*64)))

        def sample(phase,before,after,write,deadline):
            @contextmanager
            def open_samples(_phase,_deadline):
                push(before)
                yield stream

            # The queued offline observations model one transient miss per lane.
            # Supply settled samples no earlier than the writer's final clock read.
            joined = ProbeWindow(open_samples,events.append)
            original_get = stream.get
            post = False

            def get(*a,**kw):
                nonlocal post
                if post and stream.empty():
                    if not no_recovery:
                        push(dict(after,default=('P','B')) if wrong else after)
                    post = False
                return original_get(*a,**kw)

            def observed_write():
                nonlocal post
                write()
                if phase=='apply-middle':
                    push(before,miss=True)
                post = True

            with patch.object(stream,'get',get):
                joined(phase,before,after,observed_write,deadline)

        return insert.Window(session,read=model.observe,probes=sample,retain=events.append,
                             timeout=.35 if no_recovery or ppp_fault=='absent' else 3), events

    def test_http_sequence_and_actual_precheck(self):
        with (m := PanelModel()).serve():
            w, events = self.exercise(m)
            result = w.run(m.cards,m.opening)
        self.assertEqual(len(result['operations']),8)
        self.assertEqual({r['lane'] for r in events if r['kind']=='insert-interruption' and r['boundsNs']},
                         {'default','geo','ppp'})
        self.assertIn(('R1','R2','B'), [r['path'] for r in events if r['kind']=='insert-flow' and r['lane']=='ppp'])
        self.assertEqual(m.edges,{})
        pre = [r[1].rsplit('/',1)[1] for r in m.calls if r[1].startswith(stock.PRECHECK)]
        by_phase = {phase:lid for phase,lid,_ in result['operations'] if phase!='delete-chain'}
        self.assertEqual(pre,[by_phase['delete-old'],by_phase['delete-geo'],by_phase['apply-middle'],
                             m.opening['P','R1'].id,m.opening['P','R1'].id])
        self.assertEqual([e['phase'] for e in events if e['kind']=='insert-interruption'],
                         [phase for phase in ('apply-priority','apply-tail','apply-middle','delete-old') for _ in range(3)])
        self.assertFalse(w.session._unknown)

    def test_settings_drift_after_first_apply_fences_next_save_and_reentry(self):
        class Drift(PanelModel):
            def observe(self, expected, deadline):
                state = super().observe(expected,deadline)
                if 'apply' not in self.journal.values():
                    return state
                cards = list(state.cards)
                settings = {**cards[1]['settings'],'xray.accessLogs.enabled':'b'*43}
                cards[1] = {**cards[1],'settings':settings,
                            'settingsSha256':traffic.digest(traffic.encode(settings)[:-1])}
                return insert.replace(state,cards=tuple(cards))

        with (model := Drift()).serve():
            window, events = self.exercise(model)
            with self.assertRaisesRegex(insert.CardDrift,'^FIVE_INSERT_CARD_DRIFT$'):
                window.run(model.cards,model.opening)
            self.assertTrue(window.session._unknown)
            self.assertEqual(len(model.edges),3)
            self.assertEqual(window.operations,[])
            self.assertEqual([kind for kind in model.journal.values()],['link-draft','preview','apply'])
            self.assertEqual(events[-1],dict(kind='insert-card-drift',phase='state',role='R1',fields=['xray.accessLogs.enabled']))
            count = len(model.calls)
            with self.assertRaisesRegex(insert.Hold,'^FIVE_INSERT_PANEL_SESSION$'):
                window.run(model.cards,model.opening)
            self.assertEqual(len(model.calls),count)

    def test_server_commits_delete_but_ack_is_truncated(self):
        with (m := PanelModel(lost=True)).serve():
            w, events = self.exercise(m)
            with self.assertRaisesRegex(stock.Hold,'HTTP_FRAMING'):
                w.run(m.cards,m.opening)
            self.assertTrue(w.session._unknown)
            self.assertEqual(m.calls[-1][0],'DELETE')
            self.assertNotIn(m.calls[-1][1].split('/')[-1],m.edges)
            count = len(m.calls)
            with self.assertRaises(insert.Hold):
                w.run(m.cards,m.opening)
            self.assertEqual(len(m.calls),count)
        self.assertFalse(any(r.get('phase')=='delete-old' and r['kind']=='ack' for r in events))

    def test_wrong_path_stops_before_next_http(self):
        with (m := PanelModel()).serve():
            w,_ = self.exercise(m,wrong=True)
            with self.assertRaisesRegex(insert.Hold,'FLOW_WRONG_PATH'):
                w.run(m.cards,m.opening)
        self.assertTrue(w.session._unknown)
        self.assertEqual(len([r for r in m.calls if r[0]=='POST' and r[1].endswith('/deploy')]),1)

    def test_ppp_is_required_before_apply(self):
        with (m := PanelModel()).serve():
            w,_ = self.exercise(m,ppp_fault='absent')
            with self.assertRaisesRegex(insert.Hold,'FLOW_NOT_RESTORED'):
                w.run(m.cards,m.opening)
        self.assertTrue(w.session._unknown)
        self.assertFalse(any(route.endswith('/deploy') for _,route,*_ in m.calls))

    def test_ppp_direct_after_insert_stops_before_delete(self):
        with (m := PanelModel()).serve():
            w,_ = self.exercise(m,ppp_fault='direct')
            with self.assertRaisesRegex(insert.Hold,'FLOW_WRONG_PATH'):
                w.run(m.cards,m.opening)
        self.assertTrue(w.session._unknown)
        self.assertEqual(sum(route.endswith('/deploy') for _,route,*_ in m.calls),3)
        self.assertFalse(any(method=='DELETE' for method,*_ in m.calls))

    def test_preview_refusal_precedes_confirmation(self):
        for fault, reason, earlier_applies in (('noChanges','PREVIEW_REFUSED',0),('wrongExit','PREVIEW_WRONG_EXIT',2),
                                              ('geoChanged','PREVIEW_EXIT_DRIFT',2)):
            with self.subTest(fault=fault), (m := PanelModel(preview_fault=fault)).serve():
                w,_ = self.exercise(m)
                with self.assertRaisesRegex(insert.Hold,reason):
                    w.run(m.cards,m.opening)
                self.assertTrue(w.session._unknown)
                self.assertEqual(m.calls[-1][1],stock.PREVIEW)
                self.assertEqual(sum(method=='POST' and route.endswith('/deploy') for method,route,*_ in m.calls),
                                 earlier_applies)

    def test_no_positive_recovery_never_advances(self):
        with (m := PanelModel()).serve():
            w,_ = self.exercise(m,no_recovery=True)
            with self.assertRaisesRegex(insert.Hold,'FLOW_NOT_RESTORED'):
                w.run(m.cards,m.opening)
        self.assertTrue(w.session._unknown)
        self.assertEqual(len([r for r in m.calls if r[0]=='POST' and r[1].endswith('/deploy')]),1)

    def test_precheck_refusal_does_not_substitute_an_expected_order(self):
        with (m := PanelModel(refused=True)).serve():
            w,_ = self.exercise(m)
            with self.assertRaisesRegex(insert.Hold,'PRECHECK_REFUSED'):
                w.run(m.cards,m.opening)
        self.assertEqual(len([r for r in m.calls if r[0]=='DELETE']),2)
        self.assertTrue(m.calls[-1][1].startswith(stock.PRECHECK))

    def test_missing_native_context_means_no_activation(self):
        with self.assertRaisesRegex(insert.Hold,'ACTIVATION_SCOPE'):
            insert.activate(None,None)
