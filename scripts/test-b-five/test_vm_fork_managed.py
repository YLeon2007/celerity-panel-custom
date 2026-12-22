"""Socket-denied replay of the managed orchestration with a real PanelSession."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import simple_fork_scenario as sf
from test_vm_fork_broadcast import BASE, CURRENT, IDS, P, R2, fault_rollback, response
from test_vm_fork_observer import modeled_r2_runtime
from test_simple_fork_scenario import Lab, pin
import vm_fork_entry as entry
import vm_fork_managed as managed
import vm_panel


def modeled_r2_mark(rollback):
    pid = 321 if rollback else 432
    return {'R2':{'epoch':[pid,str(pid)], 'invocation':f'{pid:032x}', 'r2Runtime':modeled_r2_runtime(),
                  'exe':[managed.traffic.phase_pin('R2', 'after-add' if rollback else 'after-p')]}}


class PreviewTests(unittest.TestCase):
    def test_cold_add_then_hot_remove_preview_without_apply(self):
        lab = Lab(self)
        book = sf._Book(lab.panel, lab.plan, lab, lab, lab.notes.append, lab.clock)
        with patch.object(vm_panel, '_http_request', lab.http):
            added = book.change(True, lab)
            # Only the product model of the post-upgrade preview is hot here.
            lab.plan = replace(lab.plan, portal_restart=False)
            book.phase(lab.plan.limits.change_phase)
            preview, _, _ = book.draft_preview(False, portal_restart=False)
        self.assertTrue(book.plan.portal_restart)
        self.assertNotEqual(added, preview)
        self.assertIsNone(lab.desired)
        self.assertEqual(lab.applied, lab.plan.reserve)
        self.assertEqual([row for row in lab.events if row[0] == 'apply'], [('apply', True)])
        self.assertEqual(lab.journals[preview], 'preview')


class ManagedLab(Lab):
    def __init__(self, case, failure=None):
        super().__init__(case)
        self.plan = replace(self.plan, portal=P, reserve=R2)
        self.failure = failure
        self.posts, self.order = [], []
        self.replies = [(200, {'operation': None})]
        self.stages = {
            'fault': fault_rollback(),
            'xray': response('xray', 'succeeded', rows=[('26.11.9', 'succeeded',
                'SNAPSHOT_REVIEW_REQUIRED' if failure == 'review' else None)]*2),
            'agent-upgrade': response('agent-upgrade', 'succeeded', rows=[('1.6.2', 'succeeded', None)]*2),
            'agent-current': response('agent-current', 'succeeded', rows=[('1.6.2', 'skipped', 'ALREADY_CURRENT')]),
        }
        for stage, terminal in self.stages.items():
            for row in terminal['operation']['rows']:
                row['nodeName'] = 'fixture-private-name'
            self.replies.extend([(202, response(stage)), (200, terminal), (200, terminal), (200, terminal)])
        self.snapshots = iter((('opening', 1), ('opening', 2 if failure == 'snapshot-drift' else 1), ('successor', 2)))
        old = managed.Agent('1.5.1', 'a'*32, 4, 1, 'b'*64, (1, 2))
        upgraded = managed.Agent('1.6.2', 'b'*32, 5, 2, managed.AGENT_PIN, (1, 3))
        self.agents = iter((old, upgraded, replace(upgraded, invocation='c'*32) if failure == 'restart' else upgraded))

    def http(self, method, path, timeout, headers, raw, **options):
        if not path.startswith(BASE):
            if path == sf.PREVIEW and self.applied is not None:
                self.order.append('preview')
                plan = self.plan
                self.plan = replace(plan, portal_restart=self.failure == 'cold-preview')
                try:
                    return super().http(method, path, timeout, headers, raw)
                finally:
                    self.plan = plan
            return super().http(method, path, timeout, headers, raw)
        self.assert_broadcast(method, path, timeout, headers, raw, options)
        code, value = self.replies.pop(0)
        return code, [], json.dumps(value).encode()

    def assert_broadcast(self, method, path, timeout, headers, raw, options):
        self.t.assertTrue(options['complete'])
        self.t.assertGreater(timeout, 0)
        self.t.assertNotIn('X-Rebuild-Operation-Id', headers)
        if method == 'POST':
            self.t.assertEqual(path, BASE)
            expected_stage = tuple(self.stages)[len(self.posts)]
            value = self.stages[expected_stage]['operation']
            nodes = [row['nodeId'] for row in value['rows']]
            self.t.assertEqual(json.loads(raw), dict(kind=value['kind'], nodeIds=nodes,
                canaryId=nodes[0], targetVersion=value['rows'][0]['targetVersion']))
            self.posts.append(expected_stage)
            self.order.append(expected_stage)
        else:
            self.t.assertIsNone(raw)
            if path != CURRENT:
                self.t.assertEqual(path, BASE + '/' + IDS[len(self.posts)-1])

    def snapshot_read(self, timeout):
        self.order.append('majority')
        self.t.assertEqual(self.applied, self.plan.reserve)
        self.t.assertGreater(timeout, 0)
        return next(self.snapshots)

    def verify_successor(self, before, after, *, nodes):
        self.order.append('verify-successor')
        self.t.assertEqual((before, after), (('opening', 1), ('successor', 2)))
        self.t.assertEqual(nodes, dict(P=P, R1=self.plan.primary, R2=R2, A=self.plan.geo, B=self.plan.default))
        if self.failure == 'stale-successor':
            raise sf.Hold('modeled successor refusal')

    def managed_marks(self, timeout, *, added=False, probe):
        self.t.assertIs(probe, False)
        self.order.append('native-opening' if added else 'native-before-success')
        return 'opening' if added else 'rolled'

    def rebind_after_updates(self, before, timeout, *, role=None, rollback=False, probe):
        self.t.assertIs(probe, False)
        self.t.assertEqual((before, role), ('opening', 'R2') if rollback else ('rolled', None))
        self.order.append('native-rollback' if rollback else 'native-success')
        if self.failure == 'native-drift' and not rollback:
            raise sf.Hold('modeled native refusal')
        return modeled_r2_mark(rollback)

    def read_agent(self, timeout):
        self.order.append('native-agent')
        return next(self.agents)

    def flow(self, request, timeout):
        self.order.append('flow:' + request.phase)
        return super().flow(request, timeout)

    def route(self, *args):
        self.t.assertIn('preview', self.order)
        result = super().route(*args)
        if self.failure == 'route-drift' and self.active_cut is not None:
            return replace(result, generation_sha256=pin('foreign generation'))
        return result

    def run(self):
        update_book = managed.broadcast.bind_broadcast(self.panel, portal=P, reserve=R2)
        with patch.object(vm_panel, '_http_request', self.http):
            return managed._run(self.panel, self.plan, self, self, self.ppp, self.notes.append,
                prepare_add=lambda: self.order.append('reserve-prepared'), updates=update_book,
                read_snapshot=self.snapshot_read, verify_successor=self.verify_successor,
                read_agent=self.read_agent, clock=self.clock)


class ManagedTests(unittest.TestCase):
    def test_one_stock_book_cold_add_rollback_success_hot_preview_then_three_faults(self):
        lab = ManagedLab(self)
        receipt = lab.run()
        self.assertEqual(lab.order[:21], ['flow:baseline', 'flow:baseline', 'reserve-prepared', 'majority',
                         'native-opening', 'fault', 'majority', 'native-rollback', 'native-before-success',
                         'xray', 'majority', 'verify-successor', 'native-success', 'native-agent',
                         'agent-upgrade', 'native-agent', 'agent-current', 'native-agent', 'preview',
                         'flow:added', 'flow:added'])
        self.assertEqual(set(receipt), {'schema', 'addOperationId', 'previewOperationId', 'faults', 'events', 'ppp', 'updates'})
        self.assertEqual(receipt['schema'], 'c3-test-b-managed-fork/v1')
        self.assertEqual(receipt['updates'], dict(zip(lab.stages, IDS)))
        self.assertEqual(receipt['faults'], sf.FAULT_LABELS)
        self.assertEqual([row['phase'] for row in receipt['events'] if row['kind'] == 'fault-settled'], list(sf.FAULT_LABELS))
        self.assertEqual([e for e in lab.events if e[0] == 'apply'], [('apply', True)])
        self.assertEqual((lab.desired, lab.applied), (None, R2))
        self.assertEqual(lab.labels, ['opening', *managed.MANAGED_PPP_LABELS, 'closing'])
        self.assertTrue(lab.joined)
        self.assertFalse(lab.panel._unknown)
        self.assertNotIn('fixture-private-name', json.dumps(receipt))

    def test_refused_gate_never_spends_its_successor_or_starts_traffic(self):
        for failure, reason, admitted in (
            ('snapshot-drift', 'MANAGED_ROLLBACK_SNAPSHOT', 1), ('review', 'XRAY_OUTCOME', 2),
            ('stale-successor', 'successor refusal', 2), ('native-drift', 'native refusal', 2),
            ('restart', 'MANAGED_AGENT_RESTARTED', 4), ('cold-preview', 'RESTART_SCOPE', 4),
        ):
            with self.subTest(failure=failure):
                lab = ManagedLab(self, failure)
                with self.assertRaisesRegex(RuntimeError, reason):
                    lab.run()
                self.assertEqual(lab.posts, list(lab.stages)[:admitted])
                self.assertEqual([x for x in lab.order if x.startswith('flow:')], ['flow:baseline']*2)
                self.assertFalse(lab.joined)
                self.assertEqual('preview' in lab.order, failure == 'cold-preview')
                if failure == 'review':
                    self.assertEqual(lab.notes[-1], {'kind': 'managed-terminal', 'phase': 'xray', 'operationId': IDS[1],
                                     'status': 'succeeded', 'reasons': ('SNAPSHOT_REVIEW_REQUIRED',)*2})

    def test_route_generation_remains_fenced_during_fault(self):
        lab = ManagedLab(self, 'route-drift')
        with self.assertRaisesRegex(RuntimeError, 'ROUTE_GENERATION'):
            lab.run()
        self.assertIsNone(lab.active_cut)
        self.assertNotIn('flow:p-r1-cut', lab.order)

    def test_agent_sample_requires_running_installed_elf_generation(self):
        blob = b'\x7fELF agent fixture'
        stat = SimpleNamespace(st_uid=0, st_mode=0o100755, st_dev=1, st_ino=2, st_size=len(blob), st_mtime_ns=3, st_ctime_ns=4)
        start = dict(MainPID='9', InvocationID='a'*32, ActiveState='active', SubState='running')
        with patch.object(managed, 'AGENT_PIN', hashlib.sha256(blob).hexdigest()), \
             patch.object(managed.traffic, 'guest'), patch.object(managed.traffic, 'service', return_value=start), \
             patch.object(managed.traffic, 'proc_epoch', return_value=[9, '31']), \
             patch.object(managed.traffic, 'readfile', return_value=(blob, stat)), \
             patch.object(managed.traffic, 'run', return_value=subprocess.CompletedProcess([], 0, b'', b'2026/12/22 01:02:03 cc-agent 1.6.2\n')) as call, \
             patch.object(Path, 'stat', return_value=stat), patch.object(Path, 'lstat', return_value=stat):
            agent = managed.agent_sample({'role': 'P'}, 4)
            self.assertEqual((agent.version, agent.pid, agent.start, agent.invocation), ('1.6.2', 9, 31, 'a'*32))
            self.assertEqual(call.call_args.args[0], ['/usr/local/bin/cc-agent', '-version'])
            call.return_value = subprocess.CompletedProcess([], 0, b'cc-agent 1.5.1\n', b'')
            with self.assertRaisesRegex(sf.Hold, 'MANAGED_AGENT_PIN'):
                managed.agent_sample({'role': 'P'}, 4)

    def test_original_p_entry_selects_only_verified_manifest_marker(self):
        from contextlib import nullcontext

        for opted_in in (False, True):
            with self.subTest(opted_in=opted_in):
                lab = Lab(self)
                manifest = {'files': {entry.guest.SOURCE_PREFIX+'vm_fork_managed.py': (10, '1'*64)} if opted_in else {}}
                context = SimpleNamespace(roles=entry.guest.ROLES, remaining=lambda: 1200,
                    source=Mock(return_value=(b'fixture', '2'*64)), _manifest=manifest, record=Mock(), retain=Mock(),
                    relay={'archiveSha256': '3'*64}, substrate={}, host_boot='fixture', faults=Mock())
                controller = SimpleNamespace(FAILURES=3, PERIOD=.625, API_TIMEOUT=.42)
                fixture = SimpleNamespace(geo_target=lab.plan.geo_target, default_target=lab.plan.default_target,
                                          bind=Mock(), agent_store=Mock(return_value='ready'))
                def setup(_, __, ___, ____, *, before_setup, portal_restart, **options):
                    self.assertIs(portal_restart, opted_in)
                    if opted_in:
                        self.assertIs(options['managed_agent_store'], fixture.agent_store)
                    else:
                        self.assertNotIn('managed_agent_store', options)
                    before_setup(lab.plan.portal, 8)
                    return SimpleNamespace(plan=lab.plan)
                with patch.object(entry.traffic, 'load_controller', return_value=controller), \
                     patch.object(entry.traffic, 'provision', return_value=nullcontext(fixture)) as provision, \
                     patch.object(entry.provision, 'provision_from_substrate'), \
                     patch.object(entry.provision, 'read_owned', return_value=b'private-fixture'), \
                     patch.object(entry.ppp, 'prepare_lac'), patch.object(entry.ppp, 'active',
                         return_value=nullcontext((Mock(), 'policy'))), patch.object(entry, 'subscriber'), \
                     patch.object(entry.baseline, 'prepare', side_effect=setup), \
                     patch.object(entry.baseline, 'capture_snapshot', return_value=SimpleNamespace(plan=lab.plan)), \
                     patch.object(managed, 'run', return_value='managed') as m, \
                     patch.object(sf, 'run', return_value='ordinary') as ordinary:
                    result = entry.run(Mock(), context)
                self.assertEqual(result, 'managed' if opted_in else 'ordinary')
                self.assertEqual((m.call_count, ordinary.call_count), (int(opted_in), int(not opted_in)))
                self.assertEqual(provision.call_args.kwargs.get('managed_updates', False), opted_in)
                self.assertEqual(any(call.args == ('vm_fork_managed.py',) for call in context.source.call_args_list), opted_in)


if __name__ == '__main__':
    unittest.main()
