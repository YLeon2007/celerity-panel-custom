"""Private local operation ledger; never a recovery writer or a lock release.

Only a trusted owner may select the fixed slot and its private parent. A
fresh slot must not be used to bypass an unresolved one. The journal relies
on that parent and cooperating exclusion, not on cryptographic trust in root.
"""
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from rebuildTransitMainSession import _json_bytes
from rebuildTransitMainWindow import DIR, _read_main, parse_json, require, WindowError

JOURNAL = 'REBUILD_MEMBERSHIP_JOURNAL_UNPROVED'
STEPS = ('stop-agent', 'capture', 'replace-main', 'replace-agent', 'restart-xray', 'start-agent', 'reconcile')
ARTIFACTS = frozenset(('before-main', 'before-agent', 'template-main', 'template-agent',
                       'drained-main', 'desired-main'))
INITIAL = frozenset(('before-main', 'before-agent', 'template-main', 'template-agent'))
MAX_STATE = 65536


def image_pin(image):
    return dict(sha256=sha256(image.data).hexdigest(), size=len(image.data),
                metadata=list(image.metadata), generation=list(image.generation))


def _directory(fd, path):
    held, named = os.fstat(fd), path.lstat()
    require(stat.S_ISDIR(named.st_mode) and named.st_mode == held.st_mode
            and stat.S_IMODE(held.st_mode) == 0o700 and held.st_uid == named.st_uid == os.geteuid()
            and (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino), JOURNAL)


def _file(fd, name):
    image = _read_main(fd, name)
    require(image.metadata[:2] == (0o600, os.geteuid()), JOURNAL)
    return image


def _write_new(fd, name, data):
    stage = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600, dir_fd=fd)
    with os.fdopen(stage, 'wb') as out:
        require(out.write(data) == len(data), JOURNAL)
        out.flush()
        os.fchmod(out.fileno(), 0o600)
        os.fsync(out.fileno())
    image = _file(fd, name)
    require(image.data == data, JOURNAL)
    return image


class MembershipJournal:
    def __init__(self, slot):
        self.slot = Path(slot)
        require(self.slot.is_absolute() and '..' not in self.slot.parts and self.slot.name, JOURNAL)
        self.fd = None
        self.state: dict | None = None
        self.record = None

    def __enter__(self):
        parent = os.open(self.slot.parent, DIR)
        try:
            _directory(parent, self.slot.parent)
            # Any existing slot, including an empty interrupted mkdir, refuses.
            os.mkdir(self.slot.name, 0o700, dir_fd=parent)
            os.fsync(parent)
            fd = os.open(self.slot.name, DIR, dir_fd=parent)
            try:
                _directory(fd, self.slot)
                _directory(parent, self.slot.parent)
            except BaseException:
                os.close(fd)
                raise
            self.fd = fd
        finally:
            os.close(parent)
        return self

    def __exit__(self, *_):
        fd, self.fd = self.fd, None
        os.close(fd)

    def _check(self):
        _directory(self.fd, self.slot)
        if self.record is not None:
            require(_file(self.fd, 'state.json') == self.record and self.record.data == _json_bytes(self.state), JOURNAL)

    def _save(self, state):
        self._check()
        raw = _json_bytes(state)
        require(len(raw) <= MAX_STATE, JOURNAL)
        scratch = '.state-' + uuid4().hex
        staged = _write_new(self.fd, scratch, raw)
        self._check()
        os.replace(scratch, 'state.json', src_dir_fd=self.fd, dst_dir_fd=self.fd)
        os.fsync(self.fd)
        published = _file(self.fd, 'state.json')
        require(published.data == staged.data and published.metadata == staged.metadata
                and published.generation[:2] == staged.generation[:2], JOURNAL)
        self.state, self.record = state, published
        self._check()

    def _store(self, values):
        pins = {}
        self._check()
        for key, data in values.items():
            require(key in ARTIFACTS, JOURNAL)
            pins[key] = image_pin(_write_new(self.fd, key, data))
        os.fsync(self.fd)
        self._check()
        return pins

    def open_artifact(self, key):
        self._check()
        require(key in ARTIFACTS and key in self.state['artifacts'], JOURNAL)
        file = _file(self.fd, key)
        require(image_pin(file) == self.state['artifacts'][key], JOURNAL)
        return file.data

    def prepare(self, values, baseline):
        require(self.state is None and values.keys() == INITIAL, JOURNAL)
        self._save(dict(version=1, baseline=baseline, artifacts=self._store(values), acks={}, pending=None))

    def pending(self, phase, proof=None):
        state = self.state
        if state is None:
            raise WindowError(JOURNAL)
        acks = state['acks']
        require(state['pending'] is None and len(acks) < len(STEPS) and STEPS[len(acks)] == phase, JOURNAL)
        self._save(dict(state, pending=dict(phase=phase, proof=proof)))

    def ack(self, phase, proof, *, artifacts=None):
        state = self.state
        if state is None:
            raise WindowError(JOURNAL)
        pending = state['pending']
        if pending is None or pending['phase'] != phase:
            raise WindowError(JOURNAL)
        pins = state['artifacts']
        if artifacts is not None:
            require(phase == 'capture' and artifacts.keys() == ARTIFACTS - INITIAL, JOURNAL)
            pins = pins | self._store(artifacts)
        else:
            require(phase != 'capture', JOURNAL)
        done = dict(intent=pending['proof'], witness=proof)
        self._save(dict(state, pending=None, artifacts=pins, acks=state['acks'] | {phase: done}))


def _complete(state, acks):
    """Join durable file identities and terminal process witnesses, not live authority."""
    capture = acks['capture']['witness']
    require(_json_bytes(acks['stop-agent']['witness']) == b'{"agent_exited":true}'
            and type(capture['named']) is int and capture['named'] > 0, JOURNAL)
    baseline, end, artifacts = state['baseline'], acks['reconcile']['witness'], state['artifacts']
    for step, key in (('restart-xray', 'xray'), ('start-agent', 'cc_agent')):
        process = end[key]
        require(type(process) is list and len(process) == 5 and type(process[0]) is int and process[0] > 0
                and type(process[1]) is str and re.fullmatch(r'[a-f0-9]{32}', process[1]) is not None
                and type(process[2]) is int and process[2] > 0
                and _json_bytes(acks[step]['witness']) == _json_bytes(process), JOURNAL)
    for kind, original, drained, desired in (('main', 'before-main', 'drained-main', 'desired-main'),
                                            ('agent', 'before-agent', 'before-agent', 'template-agent')):
        ack = acks['replace-' + kind]
        intent, result = ack['intent'], ack['witness']
        before, staged = intent['before'], intent['staged']
        require(re.fullmatch(r'\.c3-membership-[a-f0-9]{32}', intent['stage_name']) is not None and
                _json_bytes(before) == _json_bytes(capture[kind]) and
                _json_bytes(result) == _json_bytes(end[kind]) and
                _json_bytes(result['metadata']) == _json_bytes(staged['metadata']) ==
                _json_bytes(before['metadata']) == _json_bytes(baseline[kind]['metadata']) and
                _json_bytes(result['generation'][:2]) == _json_bytes(staged['generation'][:2]), JOURNAL)
        for field in ('sha256', 'size'):
            require(_json_bytes(result[field]) == _json_bytes(staged[field]) == _json_bytes(artifacts[desired][field])
                    and _json_bytes(before[field]) == _json_bytes(artifacts[drained][field])
                    and _json_bytes(baseline[kind][field]) == _json_bytes(artifacts[original][field]), JOURNAL)


def observe(slot):
    """Cold read-only projection. No terminal observation supplies a missing ACK.

    Incomplete, malformed, or altered evidence is UNKNOWN. This does not
    authenticate the currently running host and is never a handback decision.
    """
    path = Path(slot)
    phase = None
    try:
        fd = os.open(path, DIR)
        try:
            _directory(fd, path)
            parent = os.open(path.parent, DIR)
            try:
                _directory(parent, path.parent)
            finally:
                os.close(parent)
            record = _file(fd, 'state.json')
            require(len(record.data) <= MAX_STATE, JOURNAL)
            state = parse_json(record.data.decode('utf-8'))
            require(type(state) is dict and state.keys() == {'version', 'baseline', 'artifacts', 'acks', 'pending'}
                    and _json_bytes(state) == record.data and type(state['version']) is int
                    and state['version'] == 1, JOURNAL)
            acks = state['acks']
            if type(acks) is not dict:
                raise WindowError(JOURNAL)
            count = len(acks)
            require(acks.keys() == set(STEPS[:count]) and
                    all(type(ack) is dict and ack.keys() == {'intent', 'witness'} for ack in acks.values()), JOURNAL)
            pending = state['pending']
            if pending is not None:
                require(count < len(STEPS) and type(pending) is dict and pending.keys() == {'phase', 'proof'}
                        and pending['phase'] == STEPS[count], JOURNAL)
                phase = pending['phase']
            keys = ARTIFACTS if 'capture' in state['acks'] else INITIAL
            require(type(state['artifacts']) is dict and state['artifacts'].keys() == keys, JOURNAL)
            for key, pin in state['artifacts'].items():
                require(_json_bytes(image_pin(_file(fd, key))) == _json_bytes(pin), JOURNAL)
            if count == len(STEPS):
                _complete(state, acks)
            _directory(fd, path)
            require(_file(fd, 'state.json') == record, JOURNAL)
        finally:
            os.close(fd)
        return dict(outcome='VERIFIED' if count == len(STEPS) else 'UNKNOWN', pending=phase,
                    acknowledged=list(STEPS[:count]), artifacts_verified=True)
    except (OSError, ValueError, TypeError, LookupError, RecursionError, WindowError):
        return dict(outcome='UNKNOWN', pending=phase, acknowledged=[], artifacts_verified=False)
