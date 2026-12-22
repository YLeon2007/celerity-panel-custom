"""Offline guard/receipt regression tests, not guest acceptance."""
import os
from pathlib import Path
import subprocess as sp
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import launcher as l


class LauncherTests(unittest.TestCase):
    def test_vm_activation_stages_only_explicit_harness_pins_over_exact_commit_archive(self):
        commit, tree = sp.check_output([*l.GIT, 'rev-parse', 'HEAD', 'HEAD^{tree}'], env=l.GIT_ENV, text=True).split()
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            here = root/'worktree-inputs'
            here.mkdir()
            for filename in (*l.VM_HARNESS, *l.VM_EXERCISE_MODULES):
                (here/filename).write_bytes(b'# fixture worktree harness projection\n')
            pins = {path.name:l.digest(path) for path in here.iterdir()}
            entry = here/'vm_fork_entry.py'
            entry.write_bytes(b'# changed after operator pin\n')
            refusal, run = root/'refusal', root/'staged'
            refusal.mkdir()
            run.mkdir()
            with patch.object(l,'HERE',here):
                with self.assertRaisesRegex(l.Hold, 'VM_EXERCISE_PIN:vm_fork_entry.py'):
                    l.bind_source(refusal, commit, tree, 'vm', exercise=l.VM_EXERCISE, pins=pins)
                self.assertFalse((refusal/'candidate.tar').exists())
                pins[entry.name] = l.digest(entry)
                l.bind_source(run, commit, tree, 'vm', exercise=l.VM_FORK_CONTINUATION, pins=pins)
            source = l.load(run/'source.json')
            self.assertEqual((source['commit'], source['tree']), (commit, tree))
            self.assertEqual(source['exercise'], l.VM_FORK_CONTINUATION)
            self.assertEqual(source['harness'], pins)
            self.assertEqual(source['harnessOverlay'], pins)
            self.assertEqual((run/'harness'/entry.name).read_bytes(), entry.read_bytes())
            with tarfile.open(run/'candidate.tar') as archive:
                name = 'scripts/test-b-five/launcher.py'
                blob = archive.extractfile(name)
                self.assertIsNotNone(blob)
                assert blob is not None
                self.assertEqual(blob.read(), sp.check_output([*l.GIT, 'show', f'{commit}:{name}'], env=l.GIT_ENV))

    def test_roster_is_five_roles_not_four_and_client(self):
        self.assertEqual(tuple(l.ROLES), ('P', 'R1', 'R2', 'A', 'B'))
        self.assertEqual(len(set(l.ROLES.values())), 5)
        self.assertEqual([l.slot(r) for r in l.ROLES], ['xray'] * 3 + ['xray-bridge'] * 2)

    def test_vm_ram_budget_leaves_host_overhead_and_matches_systemd(self):
        mib = 1 << 20
        self.assertEqual(l.VM_RAM_MIB, dict(P=3072, R1=1024, R2=1024, A=1024, B=1024))
        total = sum(l.VM_RAM_MIB.values()) * mib
        argv = l.scope_command(Path('/work'), 'scope', 'test-b', 'vm', l.VM_EXERCISE)
        for prop, key in (('MemoryHigh', 'memory.high'), ('MemoryMax', 'memory.max'),
                          ('MemorySwapMax', 'memory.swap.max'), ('TasksMax', 'pids.max')):
            self.assertIn(f'{prop}={l.VM_CAPS[key]}', argv)
        self.assertGreaterEqual(int(l.VM_CAPS['memory.high']), total + 2048*mib)
        self.assertGreater(int(l.VM_CAPS['memory.max']), int(l.VM_CAPS['memory.high']))
        self.assertEqual(l.VM_PID_LIMITS, dict(P=512, R1=256, R2=256, A=256, B=256))
        self.assertEqual(int(l.VM_CAPS['pids.max']), sum(l.VM_PID_LIMITS.values()) + l.VM_SUPERVISOR_PIDS)
        self.assertIn('Delegate=pids', argv)
        self.assertEqual(l.VM_CAPS['memory.swap.max'], '0')

    def test_dangling_stop_is_a_stop(self):
        with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as d:
            p = Path(d) / 'stop'
            l.absent(p, 'STOP')
            p.symlink_to(Path(d) / 'absent')
            with self.assertRaisesRegex(l.Hold, 'STOP'):
                l.absent(p, 'STOP')

    def test_generation_compares_hash_mtime_ctime_and_exact_loaded_command(self):
        argv = ['/usr/local/bin/xray', 'run', '-config', '/usr/local/etc/xray/config.json']
        loaded = ('{ path=/usr/local/bin/xray ; argv[]=' + ' '.join(argv) + ' ; ignore_errors=no ; '
                  'start_time=[Sat 2026-12-19 00:55:12 UTC] ; stop_time=[n/a] ; pid=45 ; code=(null) ; status=0/0 }')
        l.check_execstart(loaded, argv, 45)
        for bad in (loaded + loaded, loaded.replace('ignore_errors=no', 'ignore_errors=yes'),
                    loaded.replace('run -config', 'run -test -config'), loaded.replace('pid=45', 'pid=46'),
                    loaded.replace('status=0/0', 'status=0/0 ; path=/elsewhere')):
            with self.assertRaisesRegex(l.Hold, 'LOADED_EXECSTART'):
                l.check_execstart(bad, argv, 45)
        pre = {'sha256': 'a' * 64, 'mtimeNs': 1_999_999, 'ctimeNs': 1_999_999, 'dev': 1, 'ino': 2}
        l.check_opening_profile(pre, pre, 2000)
        for key, value in (('sha256', 'b' * 64), ('mtimeNs', 2), ('ctimeNs', 2), ('ino', 3)):
            with self.assertRaisesRegex(l.Hold, 'PROFILE_DRIFT'):
                l.check_opening_profile(pre, {**pre, key: value}, 2000)
        for key in ('mtimeNs', 'ctimeNs'):
            with self.assertRaisesRegex(l.Hold, 'PROFILE_NOT_BEFORE_EXEC'):
                l.check_opening_profile({**pre, key: 2_000_000}, {**pre, key: 2_000_000}, 2000)

    def test_native_boots_are_not_independent_vms(self):
        self.assertFalse(l.independent_boots({r: {'boot': 'host'} for r in l.ROLES}, 'host'))
        self.assertFalse(l.independent_boots({'P': {'boot': 'p'}}, 'host'))
        self.assertTrue(l.independent_boots({r: {'boot': r} for r in l.ROLES}, 'host'))

    def test_route_guard_denies_default_and_external_gateway(self):
        local = {'dst': '10.77.57.0/24', 'dev': 'test0'}
        l.check_routes([local], 'test0', 4)
        for row in ({'dst': 'default', 'dev': 'test0'}, {**local, 'gateway': '10.77.57.1'},
                    {**local, 'dev': 'eth0'}, {'dst': '8.8.8.8', 'dev': 'test0'}):
            with self.assertRaisesRegex(l.Hold, 'ROUTE_'):
                l.check_routes([row], 'test0', 4)


if __name__ == '__main__':
    unittest.main()
