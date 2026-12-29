"""Ordinary Apply: real DIRECT wire and file replacements, modeled kernel/manager."""
import json
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import runpy
import unittest


fixture = runpy.run_path(str(Path(__file__).with_name('rebuildRelayDirectReattestHost.py')))
OP = '196e3fae-8049-4ea1-8b62-7ce000000000'
OBSERVE = 'observe-apply-recovery'
RETURN = 'return-apply-recovery'
COMPLETE = 'complete-apply-recovery'


class OrdinaryApplyRecovery(fixture['RuntimeReattest']):
    def prepare(self, *, bridge=False, legacy=False, classic=False):
        self.physical('/run').mkdir(exist_ok=True)
        h = self.h
        self.units[h['B']].update(FragmentPath='', UnitFileState='', ExecStart='', ControlGroup='', InvocationID='0' * 32)
        params, port = self.apply_fixture(bridge=bridge, classic=classic)
        self.selector = dict(operationId=OP, stageId=params['stageId'])
        return (params if legacy else {**params, **self.selector}), port

    def observe(self, status, reason, *, action=OBSERVE, **selector):
        h, trace = self.h, []
        before = self.image()
        units = {name: value.copy() for name, value in self.units.items()}
        old, sc = h['write'], h['sc']
        def forbidden(*args, **kwargs):
            trace.append(args[0])
            raise AssertionError('observation attempted a write')
        def no_effect(*args, **kwargs):
            if args[0] != 'list-jobs':
                return forbidden(*args, **kwargs)
            return sc(*args, **kwargs)
        h['write'] = forbidden
        h['sc'] = no_effect
        try:
            rc, out, err = self.call(action, **{**self.selector, **selector})
        finally:
            h['write'] = old
            h['sc'] = sc
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'state': status, 'reason': reason})
        self.assertEqual(trace, [])
        self.assertEqual(self.image(), before)
        self.assertEqual(self.units, units)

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
                    site == 'before-fragment' and path == h['SYSTEM'] + '/' + h['B'] or
                    site == 'before-refinement' and path == self.manifest_path and seen or
                    site == 'before-witness' and path == h['ordinary_recovery_path']() or
                    site == 'before-pair-witness' and path == h['ordinary_recovery_path']() and len(seen) == 2):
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
        for action in (OBSERVE, RETURN, COMPLETE):
            self.observe('stop', 'LEGACY_PENDING', action=action)

    def test_recovery_reboot(self):
        params, _ = self.prepare()
        self.publish(params)
        self.boot = '12345678-1234-1234-1234-123456789abd'
        self.observe('stop', 'BOOT_CHANGED')

    def test_recovery_return_exact_old_bytes_and_only_manifest_and_receipt(self):
        params, _ = self.prepare()
        h = self.h
        path = self.physical(self.manifest_path)
        original = path.read_bytes()
        self.cut(params, 'before-pair')
        before = self.image()
        self.observe('stop', 'RETURN_NOT_REQUESTED', action=COMPLETE)
        with h['directory'](h['SYSTEM']) as held:
            fcntl.flock(held, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.observe('stop', 'WRITER_BUSY', action=RETURN)
        rc, out, err = self.call(RETURN, **self.selector)
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'state': 'completed', 'reason': 'RETURNED_LOCALLY'})
        self.assertEqual(path.read_bytes(), original)
        image = self.image()
        self.assertEqual({k for k in image.keys() | before.keys() if image.get(k) != before.get(k)},
                         {self.manifest_path.lstrip('/'), h['ordinary_recovery_path']().lstrip('/')})
        self.observe('completed', 'RETURNED_LOCALLY')
        self.observe('completed', 'RETURNED_LOCALLY', action=RETURN)
        self.observe('stop', 'ALREADY_RETURNED', action=COMPLETE)
        legacy = os.environ.get('C3_LEGACY_DIRECT_HOST')
        if legacy:
            with self.old_receiver(Path(legacy)):
                self.assertEqual(self.call('check-apply-network')[0], 0)

    def test_recovery_return_preserves_previous_current_apply(self):
        params, port = self.prepare()
        proof = self.publish(params)
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        original = self.physical(self.manifest_path).read_bytes()
        self.assertIn('currentApply', json.loads(original))
        rc, out, err = self.call('prepare-apply-network')
        self.assertEqual((rc, err), (0, ''))
        self.selector['operationId'] = 'f636413d-6804-4dfe-958f-190042533b46'
        self.cut({**params, 'proof': json.loads(out)['proof'], **self.selector}, 'before-pair')
        rc, out, err = self.call(RETURN, **self.selector)
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(json.loads(out), {'state': 'completed', 'reason': 'RETURNED_LOCALLY'})
        self.assertEqual(self.physical(self.manifest_path).read_bytes(), original)

    def test_recovery_return_protects_selector_boot_and_bridge_generation(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        self.observe('stop', 'OPERATION_MISMATCH', action=RETURN,
                     operationId='f636413d-6804-4dfe-958f-190042533b46')
        self.observe('stop', 'OPERATION_MISMATCH', action=RETURN,
                     stageId='f636413d-6804-4dfe-958f-190042533b46')
        self.boot = '12345678-1234-1234-1234-123456789abd'
        self.observe('stop', 'BOOT_CHANGED', action=RETURN)
        self.boot = self.old_boot
        self.observe('can-return', 'EXACT_PREIMAGE')
        bridge, h = self.h['BRIDGE'], self.h
        old = h['read'](bridge)
        if old is None:
            self.put(bridge, b'{}', 0o600)
        else:
            name = bridge + '.clone'
            self.put(name, h['raw'](old), old['mode'])
            os.replace(self.physical(name), self.physical(bridge))
        self.observe('stop', 'PREIMAGE_CHANGED', action=RETURN)

    def test_recovery_return_unit_and_runtime_drift(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        b, h = self.h['B'], self.h
        self.units[b]['NeedDaemonReload'] = 'yes'
        self.observe('stop', 'RUNTIME_CHANGED', action=RETURN)
        self.units[b]['NeedDaemonReload'] = 'no'
        self.put(h['SYSTEM'] + '/' + b, b'foreign unit', 0o644)
        self.observe('stop', 'BRIDGE_UNIT_CHANGED', action=RETURN)

    def test_recovery_return_same_bytes_different_main_generation(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        h = self.h
        main = self.physical(h['MAIN'])
        clone = main.with_name('clone')
        clone.write_bytes(main.read_bytes())
        clone.chmod(main.stat().st_mode & 0o777)
        os.replace(clone, main)
        self.observe('stop', 'PREIMAGE_CHANGED', action=RETURN)

    def test_recovery_return_abandoned_staged_files_are_not_owned(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        h = self.h
        for target in (self.manifest_path, h['MAIN'], h['BRIDGE'], h['SYSTEM'] + '/' + h['B'], h['ordinary_recovery_path']()):
            with self.subTest(target=target):
                residue = self.physical(target).with_name('.direct-' + '7' * 32)
                residue.write_bytes(b'modeled process death before rename')
                residue.chmod(0o600)
                try:
                    self.observe('stop', 'JOURNAL_RESIDUE')
                    self.observe('stop', 'JOURNAL_RESIDUE', action=RETURN)
                finally:
                    residue.unlink()

    def test_recovery_return_loaded_bridge_with_exact_preimage_is_unfenced(self):
        params, _ = self.prepare(bridge=True, classic=True)
        self.cut(params, 'before-pair')
        self.observe('stop', 'BRIDGE_TRANSITION_UNFENCED')
        self.observe('stop', 'BRIDGE_TRANSITION_UNFENCED', action=RETURN)

    def test_recovery_historical_finalization_is_not_current_applied_runtime(self):
        params, port = self.prepare()
        proof = self.publish(params)
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        self.observe('completed', 'APPLIED_LOCALLY', action=COMPLETE)
        h = self.h
        self.units[h['X']]['InvocationID'] = 'f' * 32
        self.observe('stop', 'RUNTIME_CHANGED', action=COMPLETE)
        self.units[h['X']]['InvocationID'] = '1' * 32
        self.put(h['SYSTEM'] + '/' + h['B'], b'foreign unit', 0o644)
        self.observe('stop', 'BRIDGE_UNIT_CHANGED', action=COMPLETE)

    def test_recovery_return_rechecks_after_staged_fsync(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        h, hit = self.h, []
        old = h['write']
        image = self.image()

        def write(path, *args, **kwargs):
            if path == self.manifest_path:
                check = kwargs['staged_check']

                def after_stage(fd, stage):
                    self.assertTrue(self.physical(path).with_name(stage).is_file())
                    hit.append(True)
                    self.units[h['B']]['NeedDaemonReload'] = 'yes'
                    return check(fd, stage)

                kwargs['staged_check'] = after_stage
            return old(path, *args, **kwargs)

        h['write'] = write
        try:
            self.assertEqual(self.call(RETURN, **self.selector), (75, '', ''))
        finally:
            h['write'] = old
        self.assertEqual(hit, [True])
        self.assertEqual(self.image(), image)
        self.observe('stop', 'RUNTIME_CHANGED', action=RETURN)

    def test_recovery_autorestart_is_not_completion(self):
        params, port = self.prepare(bridge=True)
        self.publish(params)
        self.observe('stop', 'LAUNCH_UNPROVED', action=COMPLETE)
        self.model_apply_main_restart(port)
        h = self.h
        h['sc']('restart', h['X'])  # independent manager event; no DIRECT restart or acknowledgement
        self.units[h['B']].update(LoadState='loaded', ActiveState='active', SubState='running', User='nobody',
                                 UnitFileState='enabled', MainPID='22', InvocationID='3' * 32, ModelCgroup=['22'])
        self.starts['22'] = 202
        self.rows.append(('tcp', '127.0.0.1', 9443, ['22']))
        self.observe('stop', 'LAUNCH_UNPROVED', action=COMPLETE)
        self.observe('stop', 'LAUNCH_UNPROVED', action=RETURN)

    def test_recovery_before_bridge_fragment_is_not_returnable(self):
        params, _ = self.prepare(bridge=True)
        self.cut(params, 'before-fragment')
        self.observe('stop', 'PREIMAGE_CHANGED', action=RETURN)

    def test_recovery_unacknowledged_refinement_is_not_returnable(self):
        params, _ = self.prepare(bridge=True)
        self.cut(params, 'before-pair-witness')
        self.observe('stop', 'JOURNAL_GENERATION', action=RETURN)

    def test_recovery_cut_in_finalize_before_and_after_manifest(self):
        params, port = self.prepare()
        proof = self.publish(params)
        h = self.h
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        old = h['write']
        for site, reason in [('before', 'LAUNCH_UNPROVED'), ('after', 'NO_BOUND_OUTCOME')]:
            def cut(path, *args, **kwargs):
                if path == self.manifest_path:
                    if site == 'after':
                        old(path, *args, **kwargs)
                    raise OSError('lost finalize acknowledgement')
                return old(path, *args, **kwargs)
            h['write'] = cut
            try:
                self.assertEqual(self.call('finalize-apply-profiles', proof=proof), (75, '', ''))
            finally:
                h['write'] = old
            self.observe('stop', reason, action=COMPLETE)

    def test_recovery_cut_before_return_manifest_can_repeat_explicitly(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        self.cut_return('before-manifest')
        self.observe('can-return', 'EXACT_PREIMAGE')
        self.assertEqual(json.loads(self.call(RETURN, **self.selector)[1])['reason'], 'RETURNED_LOCALLY')

    def test_recovery_cut_before_return_receipt_cannot_repeat(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        self.cut_return('before-receipt')
        self.observe('stop', 'NO_BOUND_OUTCOME', action=RETURN)

    def test_recovery_cut_after_return_receipt_does_not_write_on_repeat(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        self.cut_return('after-receipt')
        self.observe('completed', 'RETURNED_LOCALLY', action=RETURN)

    def cut_return(self, at):
        h = self.h
        target = self.manifest_path if at == 'before-manifest' else h['ordinary_recovery_path']()
        old = h['write']
        def cut(path, *a, **kw):
            if path == target and not at.startswith('after'):
                raise OSError('modeled I/O cut before publication')
            result = old(path, *a, **kw)
            if path == target:
                raise OSError('modeled I/O cut after publication')
            return result
        h['write'] = cut
        try:
            self.assertEqual(self.call(RETURN, **self.selector), (75, '', ''))
        finally:
            h['write'] = old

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
