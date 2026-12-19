"""Timeout math, native process propagation, and stock threshold separation."""
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import launcher
import vm_guest
import vm_panel
import vm_timing as timing


class TcgTiming(unittest.TestCase):
    def test_host_accel_requires_read_write_device_and_kvm_overrides_slowdown(self):
        kvm = Path('/dev/kvm')
        with patch.object(Path, 'lstat', return_value=type('Stat', (), {'st_mode': 0o20660, 'st_rdev': os.makedev(10, 232)})()), \
             patch.object(os, 'access', return_value=True) as access:
            self.assertEqual(timing.host_accel(), 'kvm')
            access.assert_called_once_with(kvm, os.R_OK | os.W_OK)
        with patch.object(timing, 'kvm_rw', return_value=False):
            self.assertEqual(timing.host_accel(), 'tcg')
        self.assertEqual(timing.host_factor({'TCG_SLOWDOWN': '8'}, accel='kvm'), 1)
        self.assertEqual(timing.host_factor({'TCG_SLOWDOWN': '2'}, accel='tcg'), 2)

    def test_host_selection_and_strict_override(self):
        self.assertEqual(timing.host_factor({}, accel='kvm'), 1)
        self.assertEqual(timing.host_factor({}, accel='tcg'), 8)
        self.assertEqual(timing.host_factor({'TCG_SLOWDOWN': '2'}, accel='tcg'), 2)
        for bad in ('0', '-1', '08', 'True', '9', '1.5'):
            with self.assertRaises(ValueError):
                timing.host_factor({'TCG_SLOWDOWN': bad}, accel='tcg')

    def test_controller_watchdog_scope_include_cleanup_inside_three_hours(self):
        for factor in (1, 8):
            with patch.dict(os.environ, TCG_SLOWDOWN=str(factor)):
                controller, watchdog, scope = launcher.vm_seconds(exercise=True)
                self.assertEqual(watchdog - controller, 20 * factor)
                self.assertEqual(scope - watchdog, 10 * factor)
                self.assertEqual(scope, 2010 if factor == 1 else 10800)
                argv = launcher.scope_command(Path('/run/example'), 'fixture', 'test-b', 'vm', 'simple-fork', factor=factor)
                self.assertIn(f'RuntimeMaxSec={scope}s', argv)
                self.assertIn(f'{watchdog}s', argv)
                self.assertIn(f'TCG_SLOWDOWN={factor}', argv)

    def test_guest_protocol_and_health_reserve(self):
        with patch.dict(os.environ, TCG_SLOWDOWN='8'):
            nonce = '1' * 32
            self.assertEqual(vm_guest.panel_args(f'PANEL {nonce} 7040'.encode(), {'role': 'P', 'files': {'panel_payload': True}}), (nonce, 7040))
            self.assertEqual(vm_panel.health_deadline(10, 1000), 730)
            self.assertEqual(vm_panel.health_deadline(10, 500), 300)
            self.assertIn('ConnectTimeout=200', vm_guest.ssh_argv('R1'))

    def test_pinned_preload_survives_isolated_python_and_nested_preload(self):
        code = timing.embed(b'import vm_timing as t\nassert t.scaled(8) == 64\nassert t.embed(b"pass").endswith(b"pass")\n')
        subprocess.run([sys.executable, '-IB', '-c', code.decode()], check=True,
                       env={'TCG_SLOWDOWN': '8'}, timeout=10)


if __name__ == '__main__':
    unittest.main()
