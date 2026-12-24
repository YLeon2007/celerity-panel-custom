"""Exercise shipping Install / Apply receipts with modeled native I/O."""
import copy
import errno
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


Fixture = runpy.run_path(str(Path(__file__).with_name('rebuildRelayDirectReattestHost.py')))['RuntimeReattest']


class LegacyAuthority(Fixture):
    def settled_stock(self):
        self.stage_pinned_network()
        h, (x, xl, ike, _) = self.h, self.watch
        self.boot = self.old_boot
        before = self.manifest['before']
        before['units'][x]['InvocationID'] = 'a' * 32
        records = {key: h['read'](path) for key, path in h['operation_files'](self.manifest['after']).items()}
        dependencies = {name: h[name] for name in ('neighbors', 'native_vpn', 'swan_inputs')}
        try:
            h.update(neighbors=lambda *_: None, native_vpn=lambda *_: True)
            install = h['installed_runtime'](self.network, self.token, before, records)
        finally:
            h.update(dependencies)
        self.assertEqual(set(install), {'bootEnrollment', 'files', 'nft', 'invocations'})
        self.assertEqual(install['invocations'], [self.units[n]['InvocationID'] for n in self.watch])
        self.manifest['runtime'] = install
        self.save_manifest()
        params, port = self.apply_fixture()
        rc, reply, err = self.call('publish-apply-profiles', **params)
        self.assertEqual((rc, err), (0, ''))
        proof = json.loads(reply)['proof']
        self.model_apply_main_restart(port)
        self.assertEqual(self.call('restart-apply-network', proof=proof)[0], 0)
        self.assertEqual(self.call('finalize-apply-profiles', proof=proof)[0], 0)
        for key in ('MAIN', 'BRIDGE'):
            self.physical(h[key] + '.rebuild-' + params['stageId'] + '.json').unlink()
        self.request['nodeId'] = self.node
        self.manifest = h['read_manifest'](self.token)[2]
        self.assertEqual(self.manifest['runtime'], install)
        for name in (x, xl, ike):
            path = self.units[name]['FragmentPath']
            if not self.physical(path).exists():
                self.put(path, b'modeled service fragment\n', 0o644)
        self.put(h['XRAY'], b'modeled xray executable\n', 0o755)
        self.model_clocks()
        return copy.deepcopy(install)

    def model_clocks(self):
        h = self.h
        self.file_time = self.physical(h['MAIN']).stat().st_ctime_ns
        self.main_birth = self.file_time + 20_000_000
        self.clock_now = self.file_time + 1_000_000_000
        hz = os.sysconf('SC_CLK_TCK')
        def born_monotonic():
            pid = self.units[self.watch[0]]['MainPID']
            return self.starts[pid] * 10**9 // hz
        def elapsed():
            return self.clock_now - self.main_birth + born_monotonic()
        h['time'] = SimpleNamespace(monotonic=time.monotonic, time_ns=lambda: self.clock_now,
                                    monotonic_ns=elapsed, CLOCK_BOOTTIME=time.CLOCK_BOOTTIME,
                                    clock_gettime_ns=lambda _: elapsed())
        observer = h['command']
        def command(*args, **kwargs):
            if args == ('/usr/bin/busctl', '--no-pager', 'get-property', 'org.freedesktop.systemd1',
                        '/org/freedesktop/systemd1/unit/xray_2eservice', 'org.freedesktop.systemd1.Service',
                        'ExecMainStartTimestamp', 'ExecMainStartTimestampMonotonic'):
                return f't {(self.main_birth + 5000) // 1000}\nt {born_monotonic() // 1000 + 5}\n'.encode()
            return observer(*args, **kwargs)
        h['command'] = command

    def preview(self, succeeds=True):
        input_image = self.image()
        rc, data, err = self.call(self.h['SCOPED_AUTHORITY_READ'], settledLegacy=True)
        self.assertEqual(input_image, self.image())
        if not succeeds:
            self.assertEqual((rc, data), (70, ''), (rc, data, err))
            return
        self.assertEqual((rc, err), (0, ''), (rc, data, err))
        return json.loads(data)

    def restart_main(self):
        main = self.units[self.watch[0]]
        old = main['MainPID']
        main.update(MainPID='31', InvocationID='4' * 32, ExecStart=main['ExecStart'].replace(f'pid={old}', 'pid=31'))
        self.starts['31'] = 301
        self.rows = [(p, a, n, ['31'] if owners == [old] else owners) for p, a, n, owners in self.rows]
        self.main_birth += 10_000_000

    def test_stock_legacy_receipt_is_read_only_and_matches_completed_authority(self):
        install = self.settled_stock()
        h = self.h
        legacy = self.preview()
        self.assertEqual(self.call(h['SCOPED_AUTHORITY_READ'])[:2], (70, ''))
        epoch = h['reattest_sample'](self.request, self.manifest)[0]
        self.assertNotEqual(install['invocations'], epoch['invocations'])
        self.assertEqual(install['invocations'][1:], epoch['invocations'][1:])
        self.assertEqual(self.call('reattest-runtime')[0], 0)
        self.manifest = h['read_manifest'](self.token)[2]
        self.assertEqual(self.manifest['runtime'], {**install, **epoch})
        full = self.preview()
        rc, data, err = self.call(h['SCOPED_AUTHORITY_READ'])
        self.assertEqual((rc, json.loads(data), err), (0, full, ''))
        self.assertEqual(legacy['authority'], full['authority'])
        self.assertNotEqual(legacy['receipt'], full['receipt'])
        self.assertNotEqual(legacy['generation'], full['generation'])
        self.restart_main()
        self.assertEqual(self.preview(), full)
        self.manifest['runtime'] = install
        self.save_manifest()
        self.assertEqual(self.preview()['authority'], full['authority'])

    def test_stock_legacy_refuses_foreign_epochs_files_and_listeners(self):
        install = self.settled_stock()
        self.preview()
        self.boot = '12345678-1234-1234-1234-123456789abe'
        self.preview(False)
        self.boot = self.old_boot
        for n in self.watch[1:]:
            with self.subTest(service=n):
                inv = self.units[n]['InvocationID']
                self.units[n]['InvocationID'] = '5' * 32
                self.preview(False)
                self.units[n]['InvocationID'] = inv
        for key in ('boot', 'pids'):
            with self.subTest(half=key):
                self.manifest['runtime'] = {**install, key: self.h['reattest_sample'](self.request, {**self.manifest,
                                                                                    'runtime': install})[0][key]}
                self.save_manifest()
                self.preview(False)
        self.manifest['runtime'] = install
        self.save_manifest()
        birth = self.main_birth
        self.main_birth = self.file_time - 20_000_000
        self.preview(False)
        self.main_birth = birth
        self.rows.append(('tcp', '*', 12456, ['999']))
        self.preview(False)
        self.rows.pop()
        self.preview()
        for name in ('BRIDGE', 'MAIN'):
            with self.subTest(profile=name):
                h = self.h
                path = self.physical(h[name])
                before = path.read_bytes()
                path.write_bytes(before + b' ')
                self.preview(False)
                original = path.with_suffix('.saved')
                original.write_bytes(before)
                original.chmod(path.stat().st_mode & 0o777)
                os.replace(original, path)  # identical bytes, different inode and ctime
                self.preview(False)
                # Restore the semantic preimage and pin its new generation only for the next case.
                self.manifest['currentApply']['files'][name.lower()] = h['file_pin'](*h['apply_profile_read'](h[name]))
                self.save_manifest()

    def test_stock_legacy_busctl_failure_is_a_distinct_refusal_without_fallback(self):
        self.settled_stock()
        opening = self.preview()
        h = self.h
        native = h['command']
        snapshot = self.image()
        for fault in ('exit', 'missing', 'malformed', 'timeout'):
            with self.subTest(fault=fault):
                calls = []

                def run(argv, **_):
                    self.assertEqual(argv, ('/usr/bin/busctl', '--no-pager', 'get-property', 'org.freedesktop.systemd1',
                                           '/org/freedesktop/systemd1/unit/xray_2eservice', 'org.freedesktop.systemd1.Service',
                                           'ExecMainStartTimestamp', 'ExecMainStartTimestampMonotonic'))
                    calls.append(argv[0])
                    if fault == 'missing':
                        raise FileNotFoundError(errno.ENOENT, 'private fixture detail')
                    if fault == 'timeout':
                        raise subprocess.TimeoutExpired(argv, 6)
                    return SimpleNamespace(returncode=1 if fault == 'exit' else 0, stdout=b'private fixture detail')

                def command(*args, **kw):
                    if args[0] == '/usr/bin/busctl':
                        with patch.object(subprocess, 'run', run):
                            return self.native_command(*args, **kw)
                    return native(*args, **kw)

                h['command'] = command
                for action, request in ((h['SCOPED_AUTHORITY_READ'], {'settledLegacy': True}),
                                        (h['SCOPED_RUNTIME_COMPLETE'], {'opening': opening})):
                    with self.subTest(action=action):
                        calls.clear()
                        expected = (75, '', '') if fault == 'timeout' and action == h['SCOPED_AUTHORITY_READ'] else (70, '',
                            ('DIRECT_RUNTIME_UNPROVED\n' if action == h['SCOPED_AUTHORITY_READ'] else
                             'DIRECT_SCOPED_RUNTIME_OBSERVATION_REFUSED\n') if fault == 'malformed' else 'DIRECT_XRAY_BUSCTL_FAILED\n')
                        self.assertEqual(self.call(action, **request), expected)
                        self.assertEqual(calls, ['/usr/bin/busctl'])
                        self.assertEqual(self.image(), snapshot)

    def test_stock_legacy_completion_uses_one_atomic_metadata_write_and_exact_ack(self):
        for i, fault in enumerate(('none', 'before', 'io-after', 'after')):
            if i:
                self.doCleanups()
                self.setUp()
            with self.subTest(fault=fault):
                self.settled_stock()
                h = self.h
                opening = self.preview()
                before = self.image()
                units = copy.deepcopy(self.units)
                write = h['write']
                calls = []
                def faulting(path, *args, **kwargs):
                    calls.append(path)
                    if fault == 'before':
                        raise OSError('modeled failure before atomic replacement')
                    result = write(path, *args, **kwargs)
                    if fault == 'io-after':
                        raise OSError('modeled host I/O failure after replacement')
                    if fault == 'after':
                        raise subprocess.TimeoutExpired('modeled acknowledgement loss after replacement', 1)
                    return result
                h['write'] = faulting
                try:
                    rc, data, err = self.call('complete-ordinary-scoped-runtime', opening=opening)
                finally:
                    h['write'] = write
                path, _, self.manifest = h['read_manifest'](self.token)
                self.assertEqual(calls, [path])
                self.assertEqual(self.units, units)
                after = self.image()
                if fault == 'before':
                    self.assertEqual((rc, data, err), (70, '', 'DIRECT_SCOPED_RUNTIME_IO\n'))
                    self.assertEqual(after, before)
                    self.assertEqual(self.preview(), opening)
                    continue
                if fault == 'io-after':
                    self.assertEqual((rc, data, err), (70, '', 'DIRECT_SCOPED_RUNTIME_IO\n'))
                elif fault == 'after':
                    self.assertEqual((rc, data, err), (70, '', 'DIRECT_SCOPED_RUNTIME_OBSERVATION_REFUSED\n'))
                else:
                    self.assertEqual((rc, err), (0, ''))
                closing = self.preview()
                if fault == 'none':
                    self.assertEqual(json.loads(data), closing)
                self.assertEqual(before.keys(), after.keys())
                self.assertEqual(closing['authority'], opening['authority'])
                self.assertEqual(closing['receipt'], opening['completion'])
                self.assertNotEqual(closing['generation'], opening['generation'])
                self.assertEqual([key for key in before if before[key] != after[key]], [str(self.physical(path).relative_to(self.root))])

    def test_stock_legacy_observation_failure_after_metadata_publish_still_refuses(self):
        for i, fault in enumerate(('exit', 'timeout', 'confirm', 'deadline')):
            if i:
                self.doCleanups()
                self.setUp()
            with self.subTest(fault=fault):
                self.check_late_failure(fault)

    def check_late_failure(self, fault):
        self.settled_stock()
        h = self.h
        opening = self.preview()
        before, units = self.image(), copy.deepcopy(self.units)
        path = h['manifest_path'](self.token)
        native, write, sample = h['command'], h['write'], h['reattest_sample']
        published = False
        failures = []

        def write_manifest(target, *args, **kw):
            nonlocal published
            result = write(target, *args, **kw)
            self.assertEqual(target, path)
            published = True
            if fault == 'deadline':
                h['DEADLINE'] = time.monotonic() - 1
            return result

        def command(*args, **kw):
            if published and fault in ('exit', 'timeout') and args[0] == '/usr/bin/busctl' and not failures:
                failures.append(args[0])
                with patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired(args, 6) if fault == 'timeout' else None,
                                  return_value=SimpleNamespace(returncode=1, stdout=b'private output')):
                    return self.native_command(*args, **kw)
            return native(*args, **kw)

        def sampling(*args):
            result = sample(*args)
            if published and fault == 'confirm' and not failures:
                failures.append('confirm')
                return (*result, 'different observation')
            return result

        h.update(command=command, write=write_manifest, reattest_sample=sampling)
        try:
            response = self.call(h['SCOPED_RUNTIME_COMPLETE'], opening=opening)
        finally:
            h.update(command=native, write=write, reattest_sample=sample)
        self.assertTrue(published)
        self.assertEqual(response, (70, '', 'DIRECT_XRAY_BUSCTL_FAILED\n' if fault in ('exit', 'timeout')
                                    else 'DIRECT_SCOPED_RUNTIME_OBSERVATION_REFUSED\n'))
        self.assertEqual(failures, [] if fault == 'deadline' else ['confirm' if fault == 'confirm' else '/usr/bin/busctl'])
        after = self.image()
        self.assertEqual(before.keys(), after.keys())
        self.assertEqual([key for key in before if before[key] != after[key]], [str(self.physical(path).relative_to(self.root))])
        self.assertEqual(self.units, units)
        self.assertEqual(self.preview()['receipt'], opening['completion'])

    def test_stock_legacy_completion_reports_io_error_reading_published_receipt(self):
        self.settled_stock()
        h = self.h
        opening = self.preview()
        before, units = self.image(), copy.deepcopy(self.units)
        path = h['manifest_path'](self.token)
        observe, stock_read = h['observe_ordinary_scoped_authority'], h['read']
        failed = []

        def read(p, *args, **kwargs):
            if p == path:
                failed.append(p)
                raise OSError(errno.EIO, 'modeled manifest read failure')
            return stock_read(p, *args, **kwargs)

        def observing(request, lock_fd=None):
            if request.get('settledLegacy'):
                return observe(request, lock_fd)
            h['read'] = read
            try:
                return observe(request, lock_fd)
            finally:
                h['read'] = stock_read

        h['observe_ordinary_scoped_authority'] = observing
        try:
            reply = self.call('complete-ordinary-scoped-runtime', opening=opening)
        finally:
            h['observe_ordinary_scoped_authority'] = observe
        self.assertEqual(failed, [path])
        # A real metadata replacement did succeed. Observing its successor
        # does not erase the host's reported I/O error for this Apply.
        closing = self.preview()
        self.assertEqual(closing['authority'], opening['authority'])
        self.assertEqual(closing['receipt'], opening['completion'])
        self.assertNotEqual(closing['generation'], opening['generation'])
        after = self.image()
        self.assertEqual(before.keys(), after.keys())
        self.assertEqual([p for p in before if before[p] != after[p]], [str(self.physical(path).relative_to(self.root))])
        self.assertEqual(self.units, units)
        self.assertEqual(reply, (70, '', 'DIRECT_SCOPED_RUNTIME_IO\n'))

    def test_stock_legacy_flock_excludes_fresh_admission_before_and_after_rename(self):
        self.settled_stock()
        h = self.h
        opening = self.preview()
        path = h['manifest_path'](self.token)
        write = h['write']
        samples = []

        def locked_writer(target, *args, **kwargs):
            self.assertEqual(target, path)
            for label in ('before', 'after'):
                # A separate open file description contends even in this
                # process. Call dispatch, not main, to preserve outer state.
                request = {'action': h['SCOPED_AUTHORITY_READ'], 'settledLegacy': True,
                           'machineId': self.machine, 'backupId': self.token, 'nodeId': self.node,
                           'network': self.network}
                with self.assertRaises(BlockingIOError):
                    h['dispatch'](request)
                samples.append(label)
                if label == 'before':
                    generation = write(target, *args, **kwargs)
            return generation

        h['write'] = locked_writer
        try:
            rc, reply, err = self.call(h['SCOPED_RUNTIME_COMPLETE'], opening=opening)
        finally:
            h['write'] = write
        self.assertEqual((rc, err), (0, ''))
        self.assertEqual(samples, ['before', 'after'])
        self.assertEqual(json.loads(reply), self.preview())


def scoped_stdio(fault):
    # The mounted panel owns the wire and the fault at the SSH reply boundary.
    # Native observers here use the same fake-root Install/Apply as the host tests.
    fixture = LegacyAuthority()
    fixture.setUp()
    running = None

    def finish_writer():
        nonlocal running
        pid, gate = running
        running = None
        os.close(gate)  # EOF lets the original writer close its own flock.
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0

    try:
        fixture.settled_stock()
        h = fixture.h
        write, native, sample = h['write'], h['command'], h['reattest_sample']
        published = failed = first_attempt = False
        path = h['manifest_path'](fixture.token)
        units = copy.deepcopy(fixture.units)
        image = fixture.image()

        def writer(target, *args, **kwargs):
            nonlocal published
            assert target == path and not published
            if fault == 'io-before':
                raise OSError(errno.EIO, 'modeled I/O before completion write')
            stamp = write(target, *args, **kwargs)
            published = True
            if fault == 'deadline':
                h['DEADLINE'] = time.monotonic() - 1
            if fault == 'io-after':
                raise OSError(errno.EIO, 'modeled I/O at completion write')
            return stamp

        def command(*args, **kwargs):
            nonlocal failed
            if not failed and args[0] == '/usr/bin/busctl' and (fault == 'busctl-before' or fault == 'busctl-after' and published):
                failed = True
                raise subprocess.TimeoutExpired(args, 6)
            return native(*args, **kwargs)

        def sampling(*args):
            nonlocal failed
            result = sample(*args)
            if fault == 'confirm-after' and published and not failed:
                failed = True
                return (*result, 'different observation')
            return result

        for raw_line in sys.stdin:
            wire = json.loads(raw_line)
            action = wire.pop('action')
            if action == 'fixture-release-writer':
                assert not wire and running is not None
                finish_writer()
                print(json.dumps({'code': 0, 'stdout': '', 'stderr': '', 'published': True}), flush=True)
                continue
            assert action in (h['SCOPED_AUTHORITY_READ'], h['SCOPED_RUNTIME_COMPLETE'])
            assert set(wire) <= {'opening', 'settledLegacy'}
            if action == h['SCOPED_RUNTIME_COMPLETE'] and fault in ('held-before', 'held-after') and not first_attempt:
                first_attempt = True
                ready_r, ready_w = os.pipe()
                gate_r, gate_w = os.pipe()
                pid = os.fork()
                if pid == 0:
                    os.close(ready_r)
                    os.close(gate_w)

                    def pause():
                        os.write(ready_w, b'1')
                        os.close(ready_w)
                        assert os.read(gate_r, 1) == b''
                        os.close(gate_r)

                    def held_write(*args, **kwargs):
                        if fault == 'held-before':
                            pause()
                        result = writer(*args, **kwargs)
                        if fault == 'held-after':
                            pause()
                        return result

                    try:
                        h['write'] = held_write
                        assert Fixture.call(fixture, action, **wire)[0] == 0
                        assert fixture.units == units
                    except BaseException:
                        import traceback
                        traceback.print_exc()
                        os._exit(1)
                    os._exit(0)
                os.close(ready_w)
                os.close(gate_r)
                running = (pid, gate_w)
                ready = os.read(ready_r, 1)
                os.close(ready_r)
                assert ready == b'1'
                print(json.dumps({'code': None, 'stdout': '', 'stderr': '', 'published': fault == 'held-after'}), flush=True)
                continue
            if action == h['SCOPED_RUNTIME_COMPLETE'] and not first_attempt:
                first_attempt = True
                h.update(write=writer, command=command, reattest_sample=sampling)
            try:
                # Use fixture-local identities, never the host's live network or paths.
                rc, stdout, stderr = Fixture.call(fixture, action, **wire)
            finally:
                h.update(write=write, command=native, reattest_sample=sample)
            published = 'boot' in h['read_manifest'](fixture.token)[2]['runtime']
            permitted = {str(fixture.physical(path).relative_to(fixture.root))}
            assert fixture.units == units
            assert {k: v for k, v in fixture.image().items() if k not in permitted} == {
                k: v for k, v in image.items() if k not in permitted}
            print(json.dumps({'code': rc, 'stdout': stdout, 'stderr': stderr, 'published': published}), flush=True)
    finally:
        if running is not None:
            finish_writer()
        fixture.doCleanups()


if __name__ == '__main__' and len(sys.argv) == 3 and sys.argv[1] == '--scoped-stdio':
    scoped_stdio(sys.argv[2])
elif __name__ == '__main__':
    suite = unittest.TestSuite(LegacyAuthority(name) for name in unittest.defaultTestLoader.getTestCaseNames(LegacyAuthority)
                               if name.startswith('test_stock_legacy_'))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
