"""Ordinary Apply: real DIRECT wire and file replacements, modeled kernel/manager."""
import json
from contextlib import contextmanager
import os
from pathlib import Path
import runpy
import unittest


fixture = runpy.run_path(str(Path(__file__).with_name('rebuildRelayDirectReattestHost.py')))
OP = '196e3fae-8049-4ea1-8b62-7ce000000000'
OBSERVE = 'observe-apply-recovery'


class OrdinaryApplyRecovery(fixture['RuntimeReattest']):
    def prepare(self, *, bridge=False, legacy=False):
        self.physical('/run').mkdir(exist_ok=True)
        params, port = self.apply_fixture(bridge=bridge)
        self.selector = dict(operationId=OP, stageId=params['stageId'])
        return (params if legacy else {**params, **self.selector}), port

    def observe(self, status, reason, **selector):
        h, trace = self.h, []
        before = self.image()
        old = h['write']
        def forbidden(*args, **kwargs):
            trace.append(args[0])
            raise AssertionError('observation attempted a write')
        h['write'] = forbidden
        try:
            rc, out, err = self.call(OBSERVE, **{**self.selector, **selector})
        finally:
            h['write'] = old
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'state': status, 'reason': reason})
        self.assertEqual(trace, [])
        self.assertEqual(self.image(), before)

    def publish(self, params):
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        return json.loads(out)['proof']

    def cut(self, params, site):
        h = self.h
        old = h['write']
        seen = []
        def write(path, *args, **kwargs):
            if (site == 'between-pair' and path == h['MAIN'] or
                    site == 'before-pair' and path == h['BRIDGE'] or
                    site == 'before-refinement' and path == self.manifest_path and seen or
                    site == 'before-witness' and path == h['ordinary_recovery_path']()):
                raise OSError('fixture cut')
            value = old(path, *args, **kwargs)
            if path == self.manifest_path:
                seen.append(path)
            return value
        h['write'] = write
        try:
            self.assertEqual(self.call('publish-apply-profiles', **params), (75, '', ''))
        finally:
            h['write'] = old

    def test_recovery_first_intent_with_exact_old_pair(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        self.observe('can-return', 'EXACT_PREIMAGE')
        self.observe('stop', 'OPERATION_MISMATCH', operationId='f636413d-6804-4dfe-958f-190042533b46')
        manifest = self.physical(self.manifest_path)
        clone = manifest.with_name('clone')
        clone.write_bytes(manifest.read_bytes())
        os.replace(clone, manifest)
        self.observe('stop', 'JOURNAL_GENERATION')

    def test_recovery_mixed_pair(self):
        params, _ = self.prepare()
        self.cut(params, 'between-pair')
        self.observe('stop', 'PREIMAGE_CHANGED')

    def test_recovery_both_new_without_refinement(self):
        params, _ = self.prepare()
        self.cut(params, 'before-refinement')
        self.observe('stop', 'PREIMAGE_CHANGED')

    def test_recovery_unacknowledged_first_journal_receipt(self):
        params, _ = self.prepare()
        self.cut(params, 'before-witness')
        self.observe('stop', 'JOURNAL_GENERATION')

    def test_recovery_refined_restart_and_happy_completion(self):
        params, port = self.prepare()
        proof = self.publish(params)
        self.observe('stop', 'LAUNCH_UNPROVED')
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.observe('stop', 'LAUNCH_UNPROVED')
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        self.observe('completed', 'APPLIED_LOCALLY')

    def test_recovery_boot_and_legacy(self):
        params, _ = self.prepare(legacy=True)
        self.publish(params)
        self.observe('stop', 'LEGACY_PENDING')

    def test_recovery_reboot(self):
        params, _ = self.prepare()
        self.publish(params)
        self.boot = '12345678-1234-1234-1234-123456789abd'
        self.observe('stop', 'BOOT_CHANGED')

    @contextmanager
    def old_receiver(self, legacy):
        current, old = self.h, {'__name__': 'dc0833e8_receiver'}
        exec(compile(legacy.read_bytes(), str(legacy), 'exec'), old)
        # Identical local file tree and only the base fixture's native seams.
        for key in ('os', 'directory', 'boot', 'require_machine', 'preflight', 'ppp_device', 'ppp_registered',
                    'missing_network_observers', 'command', 'open', 'sock_rows', 'unit', 'in_cgroup', 'xray_users',
                    'xray_argv', 'NATIVE_XL_SHA', 'NETWORK_RUN'):
            old[key] = current[key]
        writes, effects = [], []
        native_sc = old['sc']

        def no_write(path, *_args, **_kwargs):
            writes.append(path)
            raise AssertionError('old receiver tried to write')

        def read_sc(*args, **options):
            if args[0] != 'list-jobs':
                effects.append(args[0])
                raise AssertionError('old receiver tried a manager effect')
            return native_sc(*args, **options)

        old.update(write=no_write, sc=read_sc)
        self.h = old
        image = self.image()
        try:
            yield
        finally:
            self.h = current
            self.assertEqual((writes, effects), ([], []))
            self.assertEqual(self.image(), image)

    def test_recovery_compatibility_dc0833e8(self):
        path = os.environ.get('C3_LEGACY_DIRECT_HOST')
        if not path:
            self.skipTest('provide the verified dc0833e8 host export')
        params, port = self.prepare()
        opening = self.h['read_manifest'](self.token)[2]
        proof = self.publish(params)
        legacy = Path(path)
        # The refined pair has exact pins and the genuine original proof.
        # Using an invalid proof would exercise the wrong downgrade veto.
        with self.old_receiver(legacy):
            for action, data in [('check-apply-network', {}), ('prepare-apply-network', {}),
                                 ('verify-apply-network', {'proof': proof}), ('restart-apply-network', {'proof': proof}),
                                 ('finalize-apply-profiles', {'proof': proof})]:
                with self.subTest(action=action):
                    self.assertEqual(self.call(action, **data), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        # Even the old finalize attempt after a live successor stays closed.
        with self.old_receiver(legacy):
            self.assertEqual(self.call('finalize-apply-profiles', proof=proof), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        finished = self.h['read_manifest'](self.token)[2]
        self.assertEqual(set(finished['currentApply']), {'nodeId', 'files', 'bridgeUnit', 'bridgeActive', 'tcp'})
        self.assertEqual({k: v for k, v in finished.items() if k != 'currentApply'}, opening)
        with self.old_receiver(legacy):
            rc, out, err = self.call('check-apply-network')
            self.assertEqual((rc, err), (0, ''))
            self.assertEqual(json.loads(out)['backupId'], self.token)


def load_tests(loader, _tests, _pattern):
    return unittest.TestSuite(OrdinaryApplyRecovery(name) for name in loader.getTestCaseNames(OrdinaryApplyRecovery)
                              if name.startswith('test_recovery_'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
