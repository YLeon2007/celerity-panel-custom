"""Offline guard/receipt regression tests, not guest acceptance."""
import os
from pathlib import Path
import tempfile
import unittest

import launcher as l


class LauncherTests(unittest.TestCase):
    def test_roster_is_five_roles_not_four_and_client(self):
        self.assertEqual(tuple(l.ROLES), ('P', 'R1', 'R2', 'A', 'B'))
        self.assertEqual(len(set(l.ROLES.values())), 5)
        self.assertEqual([l.slot(r) for r in l.ROLES], ['xray'] * 3 + ['xray-bridge'] * 2)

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
