"""Ordinary Apply: real DIRECT wire and file replacements, modeled kernel/manager."""
import json
from contextlib import contextmanager
import fcntl
import io
import os
from pathlib import Path
import runpy
from types import SimpleNamespace
import unittest


fixture = runpy.run_path(str(Path(__file__).with_name('rebuildRelayDirectReattestHost.py')))
OP = '196e3fae-8049-4ea1-8b62-7ce000000000'
OBSERVE = 'observe-apply-recovery'
RETURN = 'return-apply-recovery'
COMPLETE = 'complete-apply-recovery'
RESTART = 'restart-apply-recovery'
NEXT = 'f636413d-6804-4dfe-958f-190042533b46'


class OrdinaryApplyRecovery(fixture['RuntimeReattest']):
    def prepare(self, *, bridge=False, legacy=False, classic=False, direct=False, enabled=True):
        self.physical('/run').mkdir(exist_ok=True)
        h = self.h
        self.units[h['B']].update(FragmentPath='', UnitFileState='', ExecStart='', ControlGroup='', InvocationID='0' * 32)
        for unit in self.units.values():
            unit.update(Job='', WantedBy='', TriggeredBy='')
        self.units[h['X']]['UnitFileState'] = 'enabled' if enabled else 'disabled'
        old_unit = h['unit']
        self.extra = {name: dict.fromkeys(h.get('ORDINARY_UNIT_VIEW', ('BindPaths', 'BindReadOnlyPaths', 'UpheldBy')), '')
                      for name in (h['X'], h['B'])}
        if not direct:
            # Exercise the preserved stock tail in the baseline cases.
            self.extra[h['X']]['BindPaths'] = '/unmodeled'
        h['unit'] = lambda name, ordinary=False: {**old_unit(name), **(self.extra[name] if ordinary else {})}
        self.boundary = 1500000000
        self.elapsed = self.boundary
        self.env = b''
        self.namespaces = {}
        self.put(self.units[h['X']]['FragmentPath'], b'modeled owned MAIN fragment\n', 0o644)
        old_lstat, old_stat, old_open = h['os'].lstat, h['os'].stat, h['open']

        def lstat(path):
            if path == '/proc/1/root' + h['MAIN']:
                path = h['MAIN']
            return old_lstat(path)

        def stat(path, **kw):
            if path.startswith('/proc/') and '/ns/' in path:
                return SimpleNamespace(st_dev=1, st_ino=self.namespaces.get(path, 9))
            return old_stat(path, **kw)

        def proc_open(path, mode):
            if path == '/proc/' + self.units[h['X']]['MainPID'] + '/environ' and mode == 'rb':
                return io.BytesIO(self.env)
            return old_open(path, mode)

        class Clock:
            def __getattr__(_, key):
                return getattr(time, key)

            def clock_gettime_ns(_, clock):
                assert clock == time.CLOCK_BOOTTIME
                return self.elapsed

        time = h['time']
        h.update(open=proc_open, time=Clock())
        h['os'].stat, h['os'].lstat = stat, lstat
        h['os'].sysconf = lambda name: 100 if name == 'SC_CLK_TCK' else os.sysconf(name)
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

    def direct_publish(self, params, side='not-found'):
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        frame = json.loads(out)
        self.assertEqual(frame['ordinaryTail'], 'direct-only-v1:' + side)
        pending = self.h['read_manifest'](self.token)[2]['applyPending']
        self.assertEqual(pending['launch']['tail'], frame['ordinaryTail'])
        self.assertEqual(pending['launch']['boottimeNs'], self.boundary)
        return frame['proof']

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
        self.observe('stop', 'ORDINARY_TAIL_UNFENCED')
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.observe('stop', 'ORDINARY_TAIL_UNFENCED')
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

    def test_recovery_foreign_applied_receipt_is_read_only_on_same_boot_and_install(self):
        params, port = self.prepare(direct=True)
        proof = self.direct_publish(params)
        self.model_apply_main_restart(port)
        self.elapsed = 3000000000
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        self.physical(self.h['MAIN'] + '.rebuild-' + params['stageId'] + '.json').unlink(missing_ok=True)
        self.physical(self.h['BRIDGE'] + '.rebuild-' + params['stageId'] + '.json').unlink(missing_ok=True)
        self.observe('completed', 'APPLIED_LOCALLY')
        for action in (RETURN, COMPLETE, RESTART):
            self.observe('stop', 'OPERATION_MISMATCH', action=action, operationId=NEXT)
        self.observe('stop', 'OPERATION_MISMATCH', stageId=NEXT)
        self.observe('stop', 'NO_BOUND_OUTCOME', operationId=NEXT, stageId=NEXT)

    def test_recovery_foreign_returned_receipt_does_not_attest_the_preimage(self):
        params, _ = self.prepare()
        self.cut(params, 'before-pair')
        self.observe('stop', 'OPERATION_MISMATCH', operationId=NEXT)  # foreign pending
        self.assertEqual(json.loads(self.call(RETURN, **self.selector)[1])['reason'], 'RETURNED_LOCALLY')
        h = self.h
        for target in (h['MAIN'], h['BRIDGE']):
            self.physical(target + '.rebuild-' + params['stageId'] + '.json').unlink(missing_ok=True)
        residue = h['SYSTEM'] + '/.direct-' + '7' * 32
        self.put(residue, b'fixture abandoned stage', 0o600)
        self.observe('stop', 'JOURNAL_RESIDUE', operationId=NEXT)
        self.physical(residue).unlink()
        self.boot = '12345678-1234-1234-1234-123456789abd'
        self.observe('stop', 'BOOT_CHANGED')
        self.observe('stop', 'NO_BOUND_OUTCOME', operationId=NEXT)
        self.boot = self.old_boot
        current = self.units[h['X']]['InvocationID']
        self.units[h['X']]['InvocationID'] = 'f' * 32
        self.observe('stop', 'RUNTIME_CHANGED')
        self.observe('stop', 'NO_BOUND_OUTCOME', operationId=NEXT)
        self.units[h['X']]['InvocationID'] = current
        self.observe('stop', 'NO_BOUND_OUTCOME', operationId=NEXT)

    def test_recovery_settled_receipt_only_checks_the_bound_operation(self):
        params, _ = self.prepare()
        self.observe('stop', 'NO_BOUND_OUTCOME')
        self.cut(params, 'before-pair')
        self.assertEqual(json.loads(self.call(RETURN, **self.selector)[1])['reason'], 'RETURNED_LOCALLY')
        h = self.h
        for target in (h['MAIN'], h['BRIDGE']):
            self.physical(target + '.rebuild-' + params['stageId'] + '.json').unlink(missing_ok=True)
        path = h['ordinary_recovery_path']()
        _, _, receipt = h['ordinary_boot_receipt']()
        for overrides, reason in [({'state': 'intent'}, 'JOURNAL_GENERATION'),
                                   ({'stageId': 'invalid'}, 'OPERATION_MISMATCH'),
                                   ({'manifest': []}, 'JOURNAL_GENERATION')]:
            with self.subTest(reason=reason, fields=list(overrides)):
                self.put(path, h['encode']({**receipt, **overrides}), 0o600)
                self.observe('stop', reason)

    def test_recovery_unbound_receipt_after_staging_reinstall_or_manifest_change(self):
        params, _ = self.prepare()
        h = self.h
        self.cut(params, 'before-pair')
        self.observe('stop', 'OPERATION_MISMATCH', operationId=NEXT, stageId=NEXT)
        self.assertEqual(json.loads(self.call(RETURN, **self.selector)[1])['reason'], 'RETURNED_LOCALLY')
        for target in (h['MAIN'], h['BRIDGE']):
            # Keep the previous operation's stage too.
            self.put(target + '.rebuild-' + NEXT + '.json', b'{}', 0o600)
            self.assertTrue(self.physical(target + '.rebuild-' + params['stageId'] + '.json').exists())
        self.observe('stop', 'NO_BOUND_OUTCOME', operationId=NEXT, stageId=NEXT)

        generation = h['remove_generation'](self.manifest_path)
        self.put(self.manifest_path, self.physical(self.manifest_path).read_bytes(), 0o600)
        self.assertNotEqual(h['remove_generation'](self.manifest_path), generation)
        self.observe('stop', 'JOURNAL_GENERATION')
        self.observe('stop', 'NO_BOUND_OUTCOME', operationId=NEXT, stageId=NEXT)

        path = h['ordinary_recovery_path']()
        _, _, receipt = h['ordinary_boot_receipt']()
        self.put(path, h['encode']({**receipt, 'backupId': 'f' * 32}), 0o600)
        self.observe('stop', 'NO_BOUND_OUTCOME')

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

    def test_recovery_return_loaded_bridge_with_exact_preimage(self):
        params, _ = self.prepare(bridge=True, classic=True)
        original = self.physical(self.manifest_path).read_bytes()
        self.cut(params, 'before-pair')
        b = self.h['B']
        self.extra[b]['UpheldBy'] = 'other.service'
        self.observe('stop', 'BRIDGE_TRANSITION_UNFENCED')
        self.observe('stop', 'BRIDGE_TRANSITION_UNFENCED', action=RETURN)
        self.extra[b]['UpheldBy'] = ''
        self.observe('can-return', 'EXACT_PREIMAGE')
        self.assertEqual(json.loads(self.call(RETURN, **self.selector)[1])['reason'], 'RETURNED_LOCALLY')
        self.assertEqual(self.physical(self.manifest_path).read_bytes(), original)
        self.observe('completed', 'RETURNED_LOCALLY')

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
        self.observe('stop', 'ACTIVE_BRIDGE_OUT_OF_SCOPE', action=COMPLETE)
        self.model_apply_main_restart(port)
        h = self.h
        h['sc']('restart', h['X'])  # independent manager event; no DIRECT restart or acknowledgement
        self.units[h['B']].update(LoadState='loaded', ActiveState='active', SubState='running', User='nobody',
                                 UnitFileState='enabled', MainPID='22', InvocationID='3' * 32, ModelCgroup=['22'])
        self.starts['22'] = 202
        self.rows.append(('tcp', '127.0.0.1', 9443, ['22']))
        self.observe('stop', 'ACTIVE_BRIDGE_OUT_OF_SCOPE', action=COMPLETE)
        self.observe('stop', 'ACTIVE_BRIDGE_OUT_OF_SCOPE', action=RETURN)
        self.observe('stop', 'ACTIVE_BRIDGE_OUT_OF_SCOPE', action=RESTART)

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
        for site, reason in [('before', 'ORDINARY_TAIL_UNFENCED'), ('after', 'JOURNAL_GENERATION')]:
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
        self.observe('stop', 'JOURNAL_GENERATION', action=RETURN)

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

    def direct_successor(self, port):
        self.model_apply_main_restart(port)
        self.elapsed = 3000000000
        self.h['sc']('restart', self.h['X'])  # independent manager event

    def no_late_direct_effect(self, proof):
        h, image, calls = self.h, self.image(), []
        sc, write = h['sc'], h['write']

        def denied(*args, **kwargs):
            calls.append(args[0])
            raise AssertionError('delayed DIRECT effect')

        h['sc'] = lambda *a, **kw: sc(*a, **kw) if a[0] == 'list-jobs' else denied(*a, **kw)
        h['write'] = denied
        try:
            for action in ('restart-apply-network', 'finalize-apply-profiles'):
                with self.subTest(action=action):
                    rc, out, err = self.call(action, proof=proof)
                    self.assertEqual((rc, out), (70, ''))
                    self.assertIn(err, ('DIRECT_ROLLBACK_DRIFT\n', 'DIRECT_RUNTIME_UNPROVED\n'))
        finally:
            h.update(sc=sc, write=write)
        self.assertEqual((calls, self.image()), ([], image))

    def test_recovery_direct_autorestart_strict_lower_bound_and_late_commands(self):
        params, port = self.prepare(direct=True)
        proof = self.direct_publish(params)
        self.observe('can-restart', 'MAIN_PREDECESSOR')
        self.observe('stop', 'MAIN_PREDECESSOR', action=COMPLETE)
        self.observe('stop', 'PAIR_ALREADY_PUBLISHED', action=RETURN)
        self.direct_successor(port)
        for ticks in (149, 150):
            with self.subTest(ticks=ticks):
                self.starts['21'] = ticks
                self.observe('stop', 'START_NOT_AFTER_PUBLICATION', action=COMPLETE)
        self.starts['21'] = 151
        self.observe('can-complete', 'LAUNCH_PROVED')
        self.assertEqual(json.loads(self.call(COMPLETE, **self.selector)[1]), {'state': 'completed', 'reason': 'APPLIED_LOCALLY'})
        self.no_late_direct_effect(proof)

        h, new_stage = self.h, NEXT
        old_stages, new_stages = [], []
        for target in (h['MAIN'], h['BRIDGE']):
            old = target + '.rebuild-' + params['stageId'] + '.json'
            new = target + '.rebuild-' + new_stage + '.json'
            old_stages.append(self.physical(old))
            new_stages.append(self.physical(new))
            self.put(new, self.physical(old).read_bytes(), 0o600)
        # Model rm -f for the old UUID after staging a successor, then the
        # late creation of an old UUID file. Neither can satisfy the other's pin.
        for old in old_stages:
            data = old.read_bytes()
            old.unlink()
            old.write_bytes(data)
            self.assertTrue(old.is_file())
        prep = json.loads(self.call('prepare-apply-network')[1])['proof']
        self.selector = dict(operationId=NEXT, stageId=new_stage)
        self.boundary = self.elapsed
        self.direct_publish({**params, **self.selector, 'proof': prep})
        self.no_late_direct_effect(proof)
        self.observe('can-restart', 'MAIN_PREDECESSOR')
        for old, new in zip(old_stages, new_stages):
            old.unlink()
            self.assertTrue(new.is_file())
        self.observe('can-restart', 'MAIN_PREDECESSOR')

    def test_recovery_direct_refuses_stale_views_and_environment(self):
        params, port = self.prepare(direct=True)
        self.direct_publish(params)
        self.direct_successor(port)
        for ns in ('mnt', 'time'):
            key = '/proc/21/ns/' + ns
            self.namespaces[key] = 17
            self.observe('stop', 'OBSERVATION_UNPROVED', action=COMPLETE)
            del self.namespaces[key]
        for var in (b'XRAY_LOCATION_CONFDIR', b'xray.location.confdir'):
            self.env = var + b'=/synthetic\0'
            self.observe('stop', 'OBSERVATION_UNPROVED', action=COMPLETE)
        self.env = b'FIXTURE=1\0'
        h = self.h
        self.put('/foreign-main', self.physical(h['MAIN']).read_bytes(), 0o600)
        self.process_main = '/foreign-main'
        self.observe('stop', 'OBSERVATION_UNPROVED', action=COMPLETE)
        self.process_main = h['MAIN']
        self.observe('can-complete', 'LAUNCH_PROVED')
        path = self.physical(h['MAIN'])
        other = path.with_name('replacement')
        other.write_bytes(path.read_bytes())
        other.chmod(path.stat().st_mode & 0o777)
        os.replace(other, path)
        self.observe('stop', 'POSTIMAGE_CHANGED', action=COMPLETE)

    def test_recovery_direct_restart_spend_blocks_panel_after_lost_reply(self):
        params, port = self.prepare(direct=True, classic=True)
        proof = self.direct_publish(params, 'loaded')
        h, trace = self.h, []
        sc = h['sc']

        def lost(*args, **kwargs):
            if args == ('restart', h['X']):
                trace.append(args)
                raise OSError('modeled unavailable restart reply')
            return sc(*args, **kwargs)

        h['sc'] = lost
        installed = self.physical(self.manifest_path).read_bytes()
        self.assertEqual(self.call(RESTART, **self.selector), (75, '', ''))
        self.assertEqual(self.physical(self.manifest_path).read_bytes(), installed)
        self.observe('stop', 'RESTART_OUTCOME_UNKNOWN', action=RESTART)
        self.no_late_direct_effect(proof)
        self.assertEqual(trace, [('restart', h['X'])])
        self.direct_successor(port)
        # An independent start is not evidence the old systemctl client sent
        # its request. A delayed client can still overwrite this successor.
        self.observe('stop', 'RESTART_OUTCOME_UNKNOWN')
        self.observe('stop', 'RESTART_OUTCOME_UNKNOWN', action=COMPLETE)
        self.no_late_direct_effect(proof)
        self.assertEqual(self.physical(self.manifest_path).read_bytes(), installed)

    def test_recovery_direct_panel_restart_lost_reply_keeps_i2_pending(self):
        params, port = self.prepare(direct=True)
        proof = self.direct_publish(params)
        h, sc = self.h, self.h['sc']
        pending = []

        def delayed(*args, **kwargs):
            if args == ('restart', h['X']):
                pending.append(lambda: self.units[h['X']].update(InvocationID='b' * 32))
                raise OSError('modeled receiver loss before the client sends RestartUnit')
            return sc(*args, **kwargs)

        h['sc'] = delayed
        self.assertEqual(self.call('restart-apply-network', proof=proof), (75, '', ''))
        h['sc'] = sc
        self.direct_successor(port)
        self.no_late_direct_effect(proof)
        self.observe('stop', 'RESTART_OUTCOME_UNKNOWN', action=COMPLETE)
        self.assertEqual(len(pending), 1)
        before = self.units[h['X']]['InvocationID']
        pending[0]()
        self.assertNotEqual(self.units[h['X']]['InvocationID'], before)
        self.observe('stop', 'RESTART_OUTCOME_UNKNOWN', action=COMPLETE)

    def test_recovery_direct_panel_restart_settles_then_finalize_completes(self):
        params, port = self.prepare(direct=True)
        proof = self.direct_publish(params)
        self.model_apply_main_restart(port)
        self.elapsed = 3000000000
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.h['ordinary_boot_receipt']()[2]['state'], 'restart-settled')
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 70)
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        self.observe('completed', 'APPLIED_LOCALLY')
        self.no_late_direct_effect(proof)

    def test_recovery_direct_explicit_restart_does_not_finalize(self):
        params, port = self.prepare(direct=True)
        proof = self.direct_publish(params)
        self.model_apply_main_restart(port)
        self.elapsed = 3000000000
        path = self.physical(self.manifest_path)
        original = path.read_bytes()
        self.assertEqual(json.loads(self.call(RESTART, **self.selector)[1]), {'state': 'dispatched', 'reason': 'RESTART_DISPATCHED'})
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(self.h['ordinary_boot_receipt']()[2]['state'], 'restart-settled')
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 70)
        self.observe('can-complete', 'LAUNCH_PROVED')

    def assert_restart_settlement_cut(self, after):
        params, port = self.prepare(direct=True)
        proof = self.direct_publish(params)
        self.model_apply_main_restart(port)
        self.elapsed = 3000000000
        h, old = self.h, self.h['write']

        def cut(path, expected, replacement, *a, **kw):
            if path == h['ordinary_recovery_path']() and json.loads(h['raw'](replacement))['state'] == 'restart-settled':
                if after:
                    old(path, expected, replacement, *a, **kw)
                raise OSError('modeled cut at restart-settled publication')
            return old(path, expected, replacement, *a, **kw)

        h['write'] = cut
        try:
            self.assertEqual(self.call(RESTART, **self.selector), (75, '', ''))
        finally:
            h['write'] = old
        if after:
            self.observe('can-complete', 'LAUNCH_PROVED')
            self.assertEqual(json.loads(self.call(COMPLETE, **self.selector)[1])['reason'], 'APPLIED_LOCALLY')
        else:
            self.observe('stop', 'RESTART_OUTCOME_UNKNOWN', action=COMPLETE)
        self.no_late_direct_effect(proof)

    def test_recovery_direct_restart_cut_before_settlement(self):
        self.assert_restart_settlement_cut(False)

    def test_recovery_direct_restart_cut_after_settlement(self):
        self.assert_restart_settlement_cut(True)

    def test_recovery_direct_return_fences_prepare_proof_and_postrename_bridge(self):
        params, _ = self.prepare(bridge=True, classic=True)
        self.cut(params, 'before-pair')
        h, old = self.h, self.h['write']
        original = h['ordinary_boot_receipt']()[:2]

        def drift(path, *args, **kwargs):
            value = old(path, *args, **kwargs)
            if path == self.manifest_path:
                self.extra[h['B']]['UpheldBy'] = 'modeled.service'
            return value

        h['write'] = drift
        try:
            self.assertEqual(self.call(RETURN, **self.selector), (75, '', ''))
        finally:
            h['write'] = old
        self.assertEqual(h['ordinary_boot_receipt']()[:2], original)
        self.observe('stop', 'JOURNAL_GENERATION')
        self.no_late_direct_effect(params['proof'])

    def test_recovery_direct_main_disabled_keeps_legacy_path(self):
        params, _ = self.prepare(direct=True, enabled=False)
        rc, out, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        self.assertNotIn('ordinaryTail', json.loads(out))
        for action in (OBSERVE, RESTART, COMPLETE):
            self.observe('stop', 'ORDINARY_TAIL_UNFENCED', action=action)

    def test_recovery_direct_rechecks_vpn_net_and_pid_at_staged_rename(self):
        params, port = self.prepare(direct=True)
        self.direct_publish(params)
        self.direct_successor(port)
        h, old_snapshot = self.h, self.h['apply_network_snapshot']

        def vpn_change(*args, **kwargs):
            legacy, stable, invocation, ready = old_snapshot(*args, **kwargs)
            stable[0][-1] += '.changed'
            return legacy, stable, invocation, ready

        h['apply_network_snapshot'] = vpn_change
        self.observe('stop', 'OBSERVATION_UNPROVED', action=COMPLETE)
        h['apply_network_snapshot'] = old_snapshot
        old, hit = h['write'], []

        def fault(path, *args, **kwargs):
            if path == self.manifest_path:
                check = kwargs['staged_check']

                def replaced(fd, stage):
                    hit.append(stage)
                    self.starts['21'] += 1
                    return check(fd, stage)

                kwargs['staged_check'] = replaced
            return old(path, *args, **kwargs)

        image = self.image()
        h['write'] = fault
        try:
            self.assertEqual(self.call(COMPLETE, **self.selector), (75, '', ''))
        finally:
            h['write'] = old
        self.assertEqual(len(hit), 1)
        self.assertEqual(self.image(), image)
        net = self.physical(h['NET'])
        data = net.read_bytes()
        net.write_bytes(data)
        self.observe('stop', 'OBSERVATION_UNPROVED', action=COMPLETE)

    def test_recovery_direct_completion_cuts_at_manifest_and_receipt(self):
        params, port = self.prepare(direct=True)
        self.direct_publish(params)
        self.direct_successor(port)
        h, old = self.h, self.h['write']
        for path, reason in ((self.manifest_path, 'LAUNCH_PROVED'), (h['ordinary_recovery_path'](), 'JOURNAL_GENERATION')):
            def cut(target, *args, **kwargs):
                if target == path:
                    raise OSError('modeled pre-write cut')
                return old(target, *args, **kwargs)

            h['write'] = cut
            try:
                self.assertEqual(self.call(COMPLETE, **self.selector), (75, '', ''))
            finally:
                h['write'] = old
            self.observe('can-complete' if reason == 'LAUNCH_PROVED' else 'stop', reason)

    def test_recovery_direct_after_receipt_loss_rechecks_live_proof(self):
        params, port = self.prepare(direct=True)
        self.direct_publish(params)
        self.direct_successor(port)
        h, old = self.h, self.h['write']

        def cut(path, *args, **kwargs):
            result = old(path, *args, **kwargs)
            if path == h['ordinary_recovery_path']():
                raise OSError('lost return after receipt publication')
            return result

        h['write'] = cut
        try:
            self.assertEqual(self.call(COMPLETE, **self.selector), (75, '', ''))
        finally:
            h['write'] = old
        self.observe('completed', 'APPLIED_LOCALLY', action=COMPLETE)
        self.extra[h['B']]['OnFailureOf'] = 'later.service'
        self.observe('stop', 'OBSERVATION_UNPROVED', action=COMPLETE)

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
        params, port = self.prepare(direct=True)
        opening = self.h['read_manifest'](self.token)[2]
        proof = self.direct_publish(params)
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
        self.elapsed = 3000000000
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