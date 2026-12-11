"""Socket-free DIRECT lifecycle checks over a relocated Debian config tree."""
import json
import os
from unittest import TestCase, main, mock

import rebuildRelayDirectReattestHost as fixture


DROPIN = '/etc/systemd/networkd.conf.d/90-celerity-rebuild-l2tp.conf'


class NetworkdProtection(TestCase):
    def setUp(self):
        host = fixture.RuntimeReattest()
        self.addCleanup(host.doCleanups)
        host.setUp()
        host.stage_pinned_network(historical=True)
        self.assertEqual(host.reattest()[0], 0)
        host.request.pop('nodeId')
        self.host, self.h = host, host.h
        self.backup = self.h['read_manifest'](host.token)[2]
        self.path = host.physical(DROPIN)

    def ensure(self, **kwargs):
        return self.h['ensure_networkd_protection'](self.backup, **kwargs)

    def test_preview_and_apply_migrate_historical_install(self):
        image = self.host.image()
        check = self.host.call('check-apply-network')
        self.assertEqual(check[0], 0)
        self.assertEqual(self.host.image(), image)
        self.assertEqual(self.host.call('prepare-apply-network'), check)
        self.assertEqual(self.path.read_bytes(), (
            f'# Celerity Rebuild L2TP backup {self.host.token}\n[Network]\n'
            'ManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n').encode())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o755)
        applied = self.host.image()
        self.assertEqual({k: v for k, v in applied.items() if k != DROPIN.lstrip('/')}, image)
        self.assertEqual(self.host.call('prepare-apply-network'), check)
        self.assertEqual(self.host.call('verify-apply-network', proof=json.loads(check[1])['proof']), check)
        self.assertEqual(self.host.image(), applied)

    def test_foreign_file_mode_token_or_symlink_refused(self):
        for kind in ('foreign', 'same bytes at wrong mode', 'symlink', 'hardlink'):
            with self.subTest(kind=kind):
                self.ensure()
                own = self.path.read_bytes()
                if kind == 'foreign':
                    self.path.write_bytes(own.replace(self.host.token.encode(), b'9' * 32))
                elif kind == 'same bytes at wrong mode':
                    self.path.chmod(0o600)
                else:
                    neighbor = self.path.with_suffix('.saved')
                    self.path.rename(neighbor)
                    if kind == 'symlink':
                        self.path.symlink_to(neighbor)
                    else:
                        os.link(neighbor, self.path)
                image = self.host.image()
                for action in ('check-apply-network', 'prepare-apply-network'):
                    self.assertEqual(self.host.call(action), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
                self.assertEqual(self.host.image(), image)
                self.path.unlink()

    def test_precedence_rejects_either_key_and_honors_mask_and_order(self):
        vendor = '/usr/lib/systemd/networkd.conf.d/'
        admin = '/etc/systemd/networkd.conf.d/'
        self.host.put(admin + '99-other.conf', b'[Network]\nSpeedMeter=yes\n', 0o644)
        self.host.put(vendor + '50-early.conf', b'[Network]\nManageForeignRoutes=yes\n', 0o644)
        for folder in (admin, vendor):
            self.host.physical(folder).chmod(0o755)
        for key in ('ManageForeignRoutingPolicyRules', 'ManageForeignRoutes'):
            with self.subTest(key=key):
                self.host.put(vendor + '95-late.conf', f'[Network]\n{key} \\\n # comment\n = yes\n'.encode(), 0o644)
                image = self.host.image()
                for action in ('check-apply-network', 'prepare-apply-network'):
                    self.assertEqual(self.host.call(action), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
                self.assertEqual(self.host.image(), image)
        self.host.physical(admin + '95-late.conf').symlink_to('/dev/null')
        self.host.put(vendor + '96-safe.conf', b'[Network]\nManageForeignRoutes=OFF\n', 0o644)
        self.assertEqual(self.host.call('prepare-apply-network')[0], 0)
        self.assertTrue(self.path.exists())

    def test_fresh_collision_and_release_pin(self):
        self.ensure(fresh=True)
        with self.assertRaisesRegex(self.h['Refusal'], 'PREREQUISITE'):
            self.ensure(fresh=True)
        owner = self.h['networkd_protection_owner'](self.host.token)
        replacement = self.path.with_suffix('.replacement')
        replacement.write_bytes(self.path.read_bytes())
        replacement.chmod(0o644)
        replacement.replace(self.path)
        with self.assertRaisesRegex(self.h['Refusal'], 'ROLLBACK_DRIFT'):
            self.h['release_networkd_protection'](self.host.token, owner)
        self.ensure()
        self.h['release_networkd_protection'](self.host.token, self.h['networkd_protection_owner'](self.host.token))
        self.assertFalse(self.path.exists())
        self.assertTrue(self.path.parent.is_dir())

    def test_publication_failure_before_and_after_atomic_write(self):
        write = self.h['write']
        for published in (False, True):
            with self.subTest(published=published):
                def fault(*args, **kwargs):
                    self.assertEqual(args[0], DROPIN)
                    if published:
                        write(*args, **kwargs)
                    raise OSError('injected publication failure')

                with mock.patch.dict(self.h, write=fault):
                    self.assertEqual(self.host.call('prepare-apply-network'), (75, '', ''))
                self.assertEqual(self.path.exists(), published)
                self.assertEqual(self.host.call('prepare-apply-network')[0], 0)
                self.h['release_networkd_protection'](self.host.token, self.h['networkd_protection_owner'](self.host.token))
                self.assertFalse(self.path.exists())


if __name__ == '__main__':
    main()
