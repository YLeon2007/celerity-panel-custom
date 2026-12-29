"""Admission-only replay with no filesystem or runtime effects."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import errno
import hashlib
import json
import os
import stat
from threading import Barrier, Lock
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import five_admission as admission


EXERCISE = 'five-insert'
ORIGINAL = ('32490a63116219ddedb6faf0ab796a4ffca274b3',
            'd905c0654dcc2d1667fcd0913cd557251ec741f9')
CANDIDATE = ('16e3d10d25e95341ef727f23ed78ac2c0fb017d0',
             'fde963370076c672f432d6ff9dc027444d6cf3c7')
LATER = ('3' * 40, '4' * 40)
RETRY = 'five-insert-retry'
PIN = '1f456112b54a6ea1c9b9b42d23ecbd3b50fa078997424907f6e40e705948f32a'
INPUTS = {'boot/disk': 'a' * 64, 'panel/dependencies': 'b' * 64}
OWNER = {'pid': 4321, 'start': '1234', 'boot': '0e64392c-2c5d-4fcb-bc21-26280f6cf95d', 'nonce': 'f' * 32}


def encoded(row):
    return json.dumps(row, sort_keys=True, separators=(',', ':')).encode('ascii') + b'\n'


PREDECESSOR = encoded({'version': 1, 'commit': ORIGINAL[0], 'tree': ORIGINAL[1], 'backend': 'vm',
                       'exercise': EXERCISE, 'approvalSha256': '3' * 64, 'inputsSha256': '4' * 64, **OWNER})
ORIGINAL_MARKER = (1, 21, 0o100400, 1000, 1000, 1, len(PREDECESSOR), 510, 610)
RETRY_MARKER_NAME = RETRY + '.used'


class SpendOS:
    """Small in-memory model of the exclusive-create/I/O boundary; no fallthrough to os."""

    fd = 902
    O_RDWR, O_CREAT, O_EXCL, O_NOFOLLOW, O_CLOEXEC = (os.O_RDWR, os.O_CREAT, os.O_EXCL,
                                                     os.O_NOFOLLOW, os.O_CLOEXEC)

    def __init__(self, case, fault=None, *, marker=RETRY_MARKER_NAME):
        self.case = case
        self.fault = fault
        self.marker = marker
        self.raw = None
        self.mode = None
        self.events = []
        self.lock = Lock()
        self.race = None

    def open(self, name, flags, mode, *, dir_fd):
        self.case.assertEqual((name, flags, mode, dir_fd), (
            self.marker, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o400, self.case.spent_fd))
        if self.race is not None:
            self.race.wait(timeout=5)
        with self.lock:
            self.events.append('exclusive-open')
            if self.raw is not None:
                raise FileExistsError(errno.EEXIST, name)
            self.raw = b''  # Creation spends the slot even before any bytes are written.
            self.mode = mode
        return self.fd

    def stat(self, name, *, dir_fd, follow_symlinks):
        self.case.assertEqual((dir_fd, follow_symlinks), (self.case.spent_fd, False))
        if name == 'five-insert.used':
            if self.case.original_spend is None:
                raise FileNotFoundError(name)
            return SimpleNamespace(st_ino=ORIGINAL_MARKER[1])
        self.case.assertEqual(name, self.marker)
        if self.raw is None:
            raise FileNotFoundError(name)
        return self.fstat(self.fd)

    def fstat(self, fd):
        self.case.assertEqual(fd, self.fd)
        self.case.assertIsNotNone(self.raw)
        return SimpleNamespace(st_dev=1, st_ino=22, st_mode=stat.S_IFREG | self.mode,
                               st_uid=1000, st_gid=1000, st_nlink=1, st_size=len(self.raw),
                               st_mtime_ns=520, st_ctime_ns=620)

    def fchmod(self, fd, mode):
        self.case.assertEqual((fd, mode), (self.fd, 0o400))
        self.mode = mode

    def write(self, fd, raw):
        self.case.assertEqual(fd, self.fd)
        self.events.append('write')
        self.raw = raw[:9] if self.fault == 'short-write' else raw
        return len(self.raw)

    def fsync(self, fd):
        self.case.assertIn(fd, (self.fd, self.case.spent_fd))
        event = 'file-fsync' if fd == self.fd else 'directory-fsync'
        self.events.append(event)
        if self.fault == event:
            raise OSError(errno.EIO, event)
        if self.fault == 'predecessor-lost' and event == 'directory-fsync':
            self.case.original_spend = None

    def pread(self, fd, count, offset):
        self.case.assertEqual((fd, count, offset), (self.fd, len(self.raw) + 1, 0))
        self.events.append('readback')
        return self.raw[:-1] if self.fault == 'readback' else self.raw

    def close(self, fd):
        self.case.assertEqual(fd, self.fd)
        self.events.append('close')


class InsertRetryAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.main_files = {}
        self.main_fd = 900
        self.spent_fd = 901
        self.main_metadata = (1, 11, 0o100444, 0, 0, 1, 100, 500, 600)
        self.original_spend = PREDECESSOR
        self.spend_os = SpendOS(self)
        self.directory_mock = self.enterContext(patch.object(admission, '_directory', side_effect=self.directory))
        self.read_mock = self.enterContext(patch.object(admission, '_read', side_effect=self.read_file))
        self.enterContext(patch.object(admission, 'os', self.spend_os))

    @contextmanager
    def directory(self, path, *, spent=False):
        self.assertEqual(path, admission.SPENT_DIR if spent else admission.MAIN_DIR)
        yield self.spent_fd if spent else self.main_fd

    def read_file(self, directory, name, *, uid, gid=None):
        if directory == self.spent_fd:
            self.assertEqual((uid, gid), (admission.RUN_UID, None))
            if name == 'five-insert.used':
                if self.original_spend is None:
                    raise FileNotFoundError(name)
                return self.original_spend, ORIGINAL_MARKER
            self.assertEqual(name, self.spend_os.marker)
            if self.spend_os.raw is None:
                raise FileNotFoundError(name)
            return self.spend_os.raw, admission._mark(self.spend_os.fstat(self.spend_os.fd))
        self.assertEqual((directory, uid, gid), (self.main_fd, admission.ROOT_UID, admission.ROOT_GID))
        if name not in self.main_files:
            raise FileNotFoundError(name)
        return self.main_files[name], self.main_metadata

    def model_enrolled_bytes_digest(self, raw):
        # The historical bytes are not loaded by this fixture. Map only the
        # canonical synthetic original to its enrolled digest; hash every other
        # byte sequence normally, including substitutions and approval bytes.
        return PIN if raw == PREDECESSOR else hashlib.sha256(raw).hexdigest()

    def publish(self, pair=CANDIDATE, *, slot=RETRY, version=2, **changes):
        commit, tree = pair
        row = {'version': version, 'commit': commit, 'tree': tree, 'backend': 'vm',
               'exercise': EXERCISE, 'inputs': INPUTS.copy()}
        if version == 2:
            row['previousSpendSha256'] = PIN
        row.update(changes)
        self.main_files[slot + '.json'] = encoded(row)
        return row

    def read(self, pair=CANDIDATE):
        return admission.read_main(*pair, 'vm', EXERCISE)

    def verify_controller(self, source, receive):
        owner = {**OWNER, 'exercise': EXERCISE, 'scope': 'unserialized-owner-field'}
        return admission.require_controller(owner, source, is_creator_ancestor=lambda pid: pid == OWNER['pid'],
                                            receive=receive)

    def test_original_pair_and_successors_choose_distinct_fixed_slots(self):
        original = self.publish(ORIGINAL, slot=EXERCISE, version=1)
        approval = self.read(ORIGINAL)
        self.assertEqual((approval.slot, approval.document), (EXERCISE, original))
        self.read_mock.assert_called_once_with(self.main_fd, 'five-insert.json', uid=0, gid=0)
        # A successor must not fall back to the original filename if its own MAIN is absent.
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_MAIN_MISSING$'):
            self.read()
        self.read_mock.assert_called_with(self.main_fd, 'five-insert-retry.json', uid=0, gid=0)
        expected = self.publish(CANDIDATE)
        approval = self.read(CANDIDATE)
        self.assertEqual((approval.slot, approval.document), (RETRY, expected))
        for pair in (LATER, ('5'*40, '6'*40)):
            self.assertEqual(admission._slot(admission._source(*pair, 'vm', EXERCISE)),admission.INSERT_FINAL_SLOT)
        # The historical commit may not enter either slot under a wrong tree.
        self.directory_mock.reset_mock()
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_SOURCE$'):
            self.read((ORIGINAL[0], LATER[1]))
        self.directory_mock.assert_not_called()
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_SOURCE$'):
            self.read((CANDIDATE[0], LATER[1]))
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_ALREADY_SPENT$'):
            admission.ensure_unspent(self.read(ORIGINAL))

    def test_main_draft_uses_closed_v2_schema_and_literal_predecessor_pin(self):
        draft = self.publish()
        self.assertEqual(self.read().document, draft)
        changed = encoded({**json.loads(PREDECESSOR), 'nonce': '0' * 32})
        substituted = hashlib.sha256(changed).hexdigest()
        self.publish(previousSpendSha256=substituted)
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_MAIN_MISMATCH$'):
            self.read()
        for changes in ({'version': 1}, {'version': 2.0}, {'version': True}, {'extra': None},
                        {'previousSpendSha256': 'A' * 64}, {'previousSpendSha256': [PIN]}):
            with self.subTest(changes=changes), self.assertRaisesRegex(admission.Refusal, '^FIVE_MAIN_SCHEMA$'):
                self.publish(**changes)
                self.read()
        missing = {key: value for key, value in draft.items() if key != 'previousSpendSha256'}
        for raw in (encoded(missing), b'{"version":2,' + encoded(draft)[1:]):
            self.main_files['five-insert-retry.json'] = raw
            with self.assertRaisesRegex(admission.Refusal, '^FIVE_MAIN_SCHEMA$'):
                self.read()
        self.publish()
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_SOURCE$'):
            self.read((CANDIDATE[0],LATER[1]))
        with self.assertRaisesRegex(admission.Refusal, '^FIVE_MAIN_MISSING$'):
            self.read((LATER[0],CANDIDATE[1]))

    def test_runtime_requires_original_spend_and_rejects_matching_repin(self):
        self.publish()
        approval = self.read()
        with patch.object(admission, '_sha', side_effect=self.model_enrolled_bytes_digest):
            admission.ensure_unspent(approval)
            for original, code in ((None, 'FIVE_PREVIOUS_SPEND_MISSING'),
                                   (PREDECESSOR.rstrip(b'\n'), 'FIVE_PREVIOUS_SPEND_MISMATCH'),
                                   (encoded({**json.loads(PREDECESSOR), 'nonce': '0' * 32}),
                                    'FIVE_PREVIOUS_SPEND_MISMATCH')):
                with self.subTest(code=code), self.assertRaisesRegex(admission.Refusal, f'^{code}$'):
                    self.original_spend = original
                    admission.ensure_unspent(approval)
            # Even a matching in-memory approval/receipt substitution cannot
            # stand in for the constant required at the spend gate.
            approval.document['previousSpendSha256'] = self.model_enrolled_bytes_digest(self.original_spend)
            with self.assertRaisesRegex(admission.Refusal, '^FIVE_PREVIOUS_SPEND_MISMATCH$'):
                admission.ensure_unspent(approval)

    def test_final_slot_checks_both_predecessors_before_exclusive_create(self):
        slot = 'five-insert-l2tp-deny-retry'
        self.spend_os.marker = slot+'.used'
        retry_pin = '398885bedf42c4d3dfbc27988f81871f2d11b46a5785c092ddbb3c5a037b75f7'
        retry = encoded(dict(json.loads(PREDECESSOR),version=2,commit=CANDIDATE[0],tree=CANDIDATE[1],
                             previousSpendSha256=PIN))
        self.publish(LATER,slot=slot,version=3,previousSpendSha256=PIN,previousRetrySpendSha256=retry_pin)
        final = self.read(LATER)
        self.assertEqual(final.slot,slot)
        self.assertEqual({k:final.receipt(OWNER)[k] for k in ('previousSpendSha256','previousRetrySpendSha256')},
                         dict(previousSpendSha256=PIN,previousRetrySpendSha256=retry_pin))
        history = {RETRY_MARKER_NAME:retry}
        def read(fd,name,**kwargs):
            if fd==self.spent_fd and name==RETRY_MARKER_NAME:
                if name not in history:
                    raise FileNotFoundError(name)
                return history[name],ORIGINAL_MARKER
            return self.read_file(fd,name,**kwargs)
        self.read_mock.side_effect = read
        def sha(raw):
            return retry_pin if raw==retry else self.model_enrolled_bytes_digest(raw)
        with patch.object(admission,'_sha',side_effect=sha):
            admission.ensure_unspent(final)
            del history[RETRY_MARKER_NAME]
            with self.assertRaisesRegex(admission.Refusal,'^FIVE_PREVIOUS_RETRY_SPEND_MISSING$'):
                admission.claim(final,OWNER)
            history[RETRY_MARKER_NAME] = retry+b'\n'
            with self.assertRaisesRegex(admission.Refusal,'^FIVE_PREVIOUS_RETRY_SPEND_MISMATCH$'):
                admission.claim(final,OWNER)
            history[RETRY_MARKER_NAME] = retry
            self.original_spend = None
            with self.assertRaisesRegex(admission.Refusal,'^FIVE_PREVIOUS_SPEND_MISSING$'):
                admission.claim(final,OWNER)
            self.assertEqual(self.spend_os.events,[])
            self.original_spend = PREDECESSOR
            source = {'commit':LATER[0],'tree':LATER[1],'exercise':EXERCISE,'backend':'vm',
                      'archiveSha256':'7'*64,'harness':{'vm.py':'8'*64},'harnessOverlay':{},'inputs':{}}
            claimed = admission.claim(final,OWNER)
            self.assertEqual(claimed[0],final.receipt(OWNER))
            self.assertEqual(self.spend_os.events,
                             ['exclusive-open','write','file-fsync','directory-fsync','readback','close'])
            packet = admission.creator_packet(claimed,final,source)
            self.assertEqual(self.verify_controller(source,lambda _:packet),claimed[0]['inputsSha256'])
            del history[RETRY_MARKER_NAME]
            def no_handoff(_pid):
                self.fail('creator handoff reached without prior retry spend')
            with self.assertRaisesRegex(admission.Refusal,'^FIVE_PREVIOUS_RETRY_SPEND_MISSING$'):
                self.verify_controller(source,no_handoff)
            history[RETRY_MARKER_NAME] = retry
            another = ('7'*40,'8'*40)
            self.publish(another,slot=slot,version=3,previousSpendSha256=PIN,previousRetrySpendSha256=retry_pin)
            with self.assertRaisesRegex(admission.Refusal,'^FIVE_ALREADY_SPENT$'):
                admission.ensure_unspent(self.read(another))

    def test_changed_original_pair_refuses_even_with_the_enrolled_digest(self):
        self.publish()
        approval = self.read()
        for field, value in (('commit', CANDIDATE[0]), ('tree', CANDIDATE[1]), ('version', 2),
                             ('exercise', 'five-ordinary')):
            with self.subTest(field=field), patch.object(admission, '_sha', return_value=PIN):
                self.original_spend = encoded({**json.loads(PREDECESSOR), field: value})
                with self.assertRaisesRegex(admission.Refusal, '^FIVE_PREVIOUS_SPEND_MISMATCH$'):
                    admission.ensure_unspent(approval)

    def test_claim_and_controller_bind_v2_receipt_without_changing_the_envelopes(self):
        self.publish()
        source = {'commit': CANDIDATE[0], 'tree': CANDIDATE[1], 'backend': 'vm', 'exercise': EXERCISE,
                  'archiveSha256': '3' * 64, 'harnessOverlay': {}, 'harness': {'vm.py': '4' * 64}}
        approval = self.read()
        input_sha = hashlib.sha256(encoded(INPUTS)[:-1]).hexdigest()
        with patch.object(admission, '_sha', side_effect=self.model_enrolled_bytes_digest):
            for raw, code in ((None, 'FIVE_PREVIOUS_SPEND_MISSING'),
                              (PREDECESSOR + b'\n', 'FIVE_PREVIOUS_SPEND_MISMATCH')):
                self.original_spend = raw
                with self.subTest(code=code), self.assertRaisesRegex(admission.Refusal, f'^{code}$'):
                    admission.claim(approval, OWNER)
                self.assertEqual(self.spend_os.events, [])
            self.original_spend = PREDECESSOR
            self.read_mock.reset_mock()
            claimed = admission.claim(approval, OWNER)
            receipt, _ = claimed
            self.assertEqual(receipt, {'version': 2, 'commit': CANDIDATE[0], 'tree': CANDIDATE[1],
                                       'backend': 'vm', 'exercise': EXERCISE, 'previousSpendSha256': PIN,
                                       'approvalSha256': approval.sha256, 'inputsSha256': input_sha, **OWNER})
            self.assertEqual(self.spend_os.raw, encoded(receipt))
            self.assertEqual(self.spend_os.events, ['exclusive-open', 'write', 'file-fsync', 'directory-fsync',
                                                   'readback', 'close'])
            self.assertEqual([call.args[1] for call in self.read_mock.call_args_list],
                             ['five-insert-retry.json', 'five-insert.used', 'five-insert.used'])
            packet = admission.creator_packet(claimed, approval, source)
            self.assertEqual(set(json.loads(packet)), {'claim', 'marker', 'main', 'sourceSha256'})
            self.assertEqual(self.verify_controller(source, lambda pid: packet if pid == OWNER['pid'] else b''),
                             input_sha)
            with self.assertRaisesRegex(admission.Refusal, '^FIVE_CREATOR_BINDING$'):
                self.verify_controller({**source, 'archiveSha256': '5' * 64}, lambda _: packet)
            def deny_receive(_):
                self.fail('creator handoff reached without original spend')
            for raw, code in ((None, 'FIVE_PREVIOUS_SPEND_MISSING'),
                              (PREDECESSOR + b'\n', 'FIVE_PREVIOUS_SPEND_MISMATCH')):
                self.original_spend = raw
                with self.subTest(code=code), self.assertRaisesRegex(admission.Refusal, f'^{code}$'):
                    self.verify_controller(source, deny_receive)
            self.assertEqual(self.spend_os.raw, encoded(receipt))

    def test_simultaneous_exclusive_contenders_and_changed_approval_share_the_slot(self):
        self.publish()
        approval = self.read()

        def claim(pid):
            try:
                return admission.claim(approval, {**OWNER, 'pid': pid})[0]['pid']
            except admission.Refusal as exc:
                return str(exc)

        with patch.object(admission, '_sha', side_effect=self.model_enrolled_bytes_digest):
            self.spend_os.race = Barrier(2)
            with ThreadPoolExecutor(max_workers=2) as pool:
                pids = (4321, 5678)
                results = list(pool.map(claim, pids))
            self.spend_os.race = None
            self.assertEqual(results.count('FIVE_ALREADY_SPENT'), 1)
            winner, = (result for result in results if result in pids)
            self.assertEqual(json.loads(self.spend_os.raw)['pid'], winner)
            self.assertEqual(self.spend_os.events.count('exclusive-open'), 2)
            self.assertEqual(self.spend_os.events.count('write'), 1)
            saved = self.spend_os.raw
            self.publish(inputs={'boot/disk': '5' * 64})
            later = self.read()
            self.assertNotEqual(later.sha256, approval.sha256)
            for action in (lambda: admission.ensure_unspent(later), lambda: admission.claim(later, OWNER)):
                with self.assertRaisesRegex(admission.Refusal, '^FIVE_ALREADY_SPENT$'):
                    action()
            self.assertEqual(self.spend_os.raw, saved)
            self.assertEqual(self.original_spend, PREDECESSOR)

    def test_uncertain_claim_retains_slot_after_exclusive_create(self):
        for fault, code in (('short-write', 'FIVE_SPENT_WRITE_UNKNOWN'), ('file-fsync', 'FIVE_SPENT_IO'),
                            ('directory-fsync', 'FIVE_SPENT_IO'), ('readback', 'FIVE_SPENT_CHANGED'),
                            ('predecessor-lost', 'FIVE_PREVIOUS_SPEND_MISSING')):
            with self.subTest(fault=fault):
                self.original_spend = PREDECESSOR
                self.publish()
                approval = self.read()
                fs = SpendOS(self, fault)
                with patch.object(admission, 'os', fs), \
                        patch.object(admission, '_sha', side_effect=self.model_enrolled_bytes_digest):
                    with self.assertRaisesRegex(admission.Refusal, f'^{code}$'):
                        admission.claim(approval, OWNER)
                    saved = fs.raw
                    self.assertIsNotNone(saved)
                    self.assertEqual(fs.events[0], 'exclusive-open')
                    self.assertEqual(fs.events[-1], 'close')
                    if fault == 'short-write':
                        self.assertEqual(saved, encoded(approval.receipt(OWNER))[:9])
                    self.publish(inputs={'boot/disk':'5'*64})
                    with self.assertRaisesRegex(admission.Refusal, '^FIVE_ALREADY_SPENT$'):
                        admission.ensure_unspent(self.read())
                    self.assertEqual(fs.raw, saved)


if __name__ == '__main__':
    unittest.main()
