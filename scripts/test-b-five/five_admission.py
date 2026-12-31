"""Host-side, fixed-path MAIN admission for the stock five-VM exercises.

MAIN is operator-owned; the launcher never publishes or updates it. The
append-only spent directory must also be provisioned independently. A spent
slot cannot be reset by replacing MAIN, changing the source pair, or deleting
scratch. This is a gate on the stock launch chain, not a sandbox for the host
account (which can of course execute arbitrary other programs).
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct


RECOVERY_SLOTS = ('five-recovery-apply', 'five-recovery-delete')
EXERCISES = ('five-ordinary', 'five-insert', *RECOVERY_SLOTS)
MAIN_DIR = Path('/etc/celerity/test-b-five/MAIN')
SPENT_DIR = Path('/var/lib/celerity-test-b-five/spent')
ROOT_UID = 0
ROOT_GID = 0
RUN_UID = 1000
RUN_GID = 1000
MAX_BYTES = 128 * 1024
# Linux FS_IOC_GETFLAGS = _IOR('f', 1, long) on the supported x86_64 host.
FS_IOC_GETFLAGS = 0x80086601
FS_APPEND_FL = 0x00000020
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
FIELDS = {'version', 'commit', 'tree', 'exercise', 'backend', 'inputs'}
SOURCE_FIELDS = ('commit', 'tree', 'exercise', 'backend')
ORIGINAL_ORDINARY = '7d617c902c495bba1bfa4f0b33ceccf244d45080'
ORIGINAL_TREE = 'd3b67ede9663cb3735f33fe198da81bd43411a58'
RETRY_ORDINARY = '5542a60622f7c0efd69edc27830c8d2e6f725948'
RETRY_TREE = '239bd282b17d4f66c80ac506fc9c2977983588d4'
ORIGINAL_SLOT = 'five-ordinary'
RETRY_SLOT = 'five-ordinary-retry'
CENSUS_RETRY_SLOT = 'five-ordinary-census-retry'
INSERT_SLOT = 'five-insert'
INSERT_RETRY_SLOT = 'five-insert-retry'
INSERT_FINAL_SLOT = 'five-insert-l2tp-deny-retry'
ORIGINAL_INSERT = '32490a63116219ddedb6faf0ab796a4ffca274b3'
ORIGINAL_INSERT_TREE = 'd905c0654dcc2d1667fcd0913cd557251ec741f9'
ORIGINAL_INSERT_SPEND_SHA256 = '1f456112b54a6ea1c9b9b42d23ecbd3b50fa078997424907f6e40e705948f32a'
RETRY_INSERT = '16e3d10d25e95341ef727f23ed78ac2c0fb017d0'
RETRY_INSERT_TREE = 'fde963370076c672f432d6ff9dc027444d6cf3c7'
RETRY_INSERT_SPEND_SHA256 = '398885bedf42c4d3dfbc27988f81871f2d11b46a5785c092ddbb3c5a037b75f7'
RECOVERY_DELETE_RETRY_SLOT = 'five-recovery-delete-retry'
RECOVERY_DELETE = 'c7ca3bead4ebe30ba92699e45666511644cc1e64'
RECOVERY_DELETE_TREE = '7aab3dc304642ed21ec4fb25cd09f7795739893c'
RECOVERY_DELETE_SPEND_SHA256 = 'ec7dcbd5c70fbfd308d4c5ccc882ad07cca445cc9be52f31c86aa204e00859ab'
PREVIOUS_PIN = 'previousSpendSha256'
PREVIOUS_RETRY_PIN = 'previousRetrySpendSha256'
RETRY_SCHEMAS = {
    RETRY_SLOT: (2, (PREVIOUS_PIN,)),
    CENSUS_RETRY_SLOT: (3, (PREVIOUS_PIN, PREVIOUS_RETRY_PIN)),
    INSERT_RETRY_SLOT: (2, (PREVIOUS_PIN,)),
    INSERT_FINAL_SLOT: (3, (PREVIOUS_PIN, PREVIOUS_RETRY_PIN)),
    RECOVERY_DELETE_RETRY_SLOT: (2, (PREVIOUS_PIN,)),
}
RECEIPT_FIELDS = {'version', *SOURCE_FIELDS, 'approvalSha256', 'inputsSha256', 'pid', 'start', 'boot', 'nonce'}

CREATOR_SOCKET = 'five-creator.sock'
CREATOR_WAIT = 5
HANDOFF_BYTES = 4096


class Refusal(RuntimeError):
    pass


def _need(ok, code):
    if not ok:
        raise Refusal(code)


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _decode(raw, code):
    def object_pairs(pairs):
        result = dict(pairs)
        _need(len(pairs) == len(result), code)
        return result

    def constant(_):
        raise Refusal(code)

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=object_pairs, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise Refusal(code) from exc


def _mark(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _persistent(fd):
    flags = bytearray(struct.calcsize('@l'))
    fcntl.ioctl(fd, FS_IOC_GETFLAGS, flags, True)
    _need(struct.unpack_from('@I', flags)[0] & FS_APPEND_FL, 'FIVE_SPENT_NOT_APPEND_ONLY')


def _open_root():
    return os.open('/', DIR_FLAGS)


@contextmanager
def _directory(path, *, spent=False):
    def trusted(st, leaf):
        return (stat.S_ISDIR(st.st_mode) and st.st_uid == ROOT_UID and
                (st.st_gid == RUN_GID and stat.S_IMODE(st.st_mode) == 0o770 if leaf and spent else
                 st.st_gid == ROOT_GID and not (st.st_mode & 0o7022)))

    with ExitStack() as stack:
        fd = _open_root()
        stack.callback(os.close, fd)
        _need(trusted(os.fstat(fd), False), 'FIVE_DIRECTORY_TRUST')
        for idx, name in enumerate(path.parts[1:], 2):
            fd = os.open(name, DIR_FLAGS, dir_fd=fd)
            stack.callback(os.close, fd)
            _need(trusted(os.fstat(fd), idx == len(path.parts)), 'FIVE_DIRECTORY_TRUST')
        if spent:
            _persistent(fd)
        yield fd


def _read(directory, name, *, uid, gid=None):
    def trusted(st):
        return (stat.S_ISREG(st.st_mode) and st.st_uid == uid and (gid is None or st.st_gid == gid) and
                st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == (0o444 if gid is not None else 0o400) and
                0 < st.st_size <= MAX_BYTES)

    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    _need(trusted(before), 'FIVE_FILE_TRUST')
    fd = os.open(name, READ_FLAGS, dir_fd=directory)
    try:
        _need(_mark(os.fstat(fd)) == _mark(before), 'FIVE_FILE_CHANGED')
        chunks, remaining = [], MAX_BYTES + 1
        while remaining:
            block = os.read(fd, remaining)
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b''.join(chunks)
        _need(len(raw) == before.st_size and _mark(os.fstat(fd)) == _mark(before) ==
              _mark(os.stat(name, dir_fd=directory, follow_symlinks=False)), 'FIVE_FILE_CHANGED')
        return raw, _mark(before)
    finally:
        os.close(fd)


def _pin_map(pins):
    return (type(pins) is dict and bool(pins) and all(
        type(key) is str and re.fullmatch(r'[!-~]{1,256}', key) and
        type(digest) is str and re.fullmatch(r'[0-9a-f]{64}', digest) for key, digest in pins.items()))


def _source(commit, tree, backend, exercise):
    _need(exercise in EXERCISES and backend == 'vm' and all(
        type(value) is str and re.fullmatch(r'[0-9a-f]{40}', value) for value in (commit, tree)), 'FIVE_SOURCE')
    return dict(commit=commit, tree=tree, exercise=exercise, backend=backend)


def _slot(source):
    exercise = source['exercise']
    if exercise == 'five-recovery-delete' and source['commit'] != RECOVERY_DELETE:
        return RECOVERY_DELETE_RETRY_SLOT
    if exercise in RECOVERY_SLOTS:
        return exercise
    if exercise == INSERT_SLOT:
        if source['commit'] == ORIGINAL_INSERT:
            _need(source['tree'] == ORIGINAL_INSERT_TREE, 'FIVE_SOURCE')
            return INSERT_SLOT
        if source['commit'] == RETRY_INSERT:
            _need(source['tree'] == RETRY_INSERT_TREE, 'FIVE_SOURCE')
            return INSERT_RETRY_SLOT
        # One fixed successor slot, not one per commit or approval document.
        return INSERT_FINAL_SLOT
    if exercise != ORIGINAL_SLOT or source['commit'] == ORIGINAL_ORDINARY:
        return exercise
    if source['commit'] == RETRY_ORDINARY:
        _need(source['tree'] == RETRY_TREE, 'FIVE_SOURCE')
        return RETRY_SLOT
    # Every other ordinary commit shares one fixed final slot, not a slot
    # keyed to the candidate pair or to the replaceable approval bytes.
    return CENSUS_RETRY_SLOT


def _hex(value, size):
    return type(value) is str and re.fullmatch(r'[0-9a-f]{%d}' % size, value) is not None


def _check_predecessor(directory, slot, version, commit, tree, digest, lineage, *, exercise=ORIGINAL_SLOT):
    prefix = 'FIVE_PREVIOUS_SPEND' if slot == exercise else 'FIVE_PREVIOUS_RETRY_SPEND'
    try:
        raw, _ = _read(directory, slot + '.used', uid=RUN_UID)
    except FileNotFoundError as exc:
        raise Refusal(prefix + '_MISSING') from exc
    code = prefix + '_MISMATCH'
    row = _decode(raw, code)
    source = _source(commit, tree, 'vm', exercise)
    _need(type(row) is dict and row.keys() == (RECEIPT_FIELDS | lineage.keys()) and type(row['version']) is int and
          row['version'] == version and all(row[k] == v for k, v in (source | lineage).items()) and
          _hex(row['approvalSha256'], 64) and _hex(row['inputsSha256'], 64) and
          type(row['pid']) is int and row['pid'] > 1 and type(row['start']) is str and
          re.fullmatch(r'[1-9][0-9]*', row['start']) and type(row['boot']) is str and
          re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', row['boot']) and
          _hex(row['nonce'], 32) and raw == _encode(row) + b'\n' and
          _sha(raw) == digest, code)


def _previous(directory, approval):
    slot = approval.slot
    if slot not in RETRY_SCHEMAS:
        return
    original = approval.document[PREVIOUS_PIN]
    if slot == RECOVERY_DELETE_RETRY_SLOT:
        _need(original == RECOVERY_DELETE_SPEND_SHA256, 'FIVE_PREVIOUS_SPEND_MISMATCH')
        _check_predecessor(directory, 'five-recovery-delete', 1, RECOVERY_DELETE, RECOVERY_DELETE_TREE,
                           RECOVERY_DELETE_SPEND_SHA256, {}, exercise='five-recovery-delete')
        return
    if slot in (INSERT_RETRY_SLOT, INSERT_FINAL_SLOT):
        # MAIN cannot authorize another original receipt, even with a matching digest.
        _need(original == ORIGINAL_INSERT_SPEND_SHA256, 'FIVE_PREVIOUS_SPEND_MISMATCH')
        _check_predecessor(directory, INSERT_SLOT, 1, ORIGINAL_INSERT, ORIGINAL_INSERT_TREE,
                           ORIGINAL_INSERT_SPEND_SHA256, {}, exercise=INSERT_SLOT)
        if slot == INSERT_FINAL_SLOT:
            _need(approval.document[PREVIOUS_RETRY_PIN] == RETRY_INSERT_SPEND_SHA256, 'FIVE_PREVIOUS_RETRY_SPEND_MISMATCH')
            _check_predecessor(directory, INSERT_RETRY_SLOT, 2, RETRY_INSERT, RETRY_INSERT_TREE,
                               RETRY_INSERT_SPEND_SHA256, {PREVIOUS_PIN: original}, exercise=INSERT_SLOT)
        return
    _check_predecessor(directory, ORIGINAL_SLOT, 1, ORIGINAL_ORDINARY, ORIGINAL_TREE, original, {})
    if slot == CENSUS_RETRY_SLOT:
        # The v2 receipt must name the same v1 bytes just verified above.
        _check_predecessor(directory, RETRY_SLOT, 2, RETRY_ORDINARY, RETRY_TREE,
                           approval.document[PREVIOUS_RETRY_PIN], {PREVIOUS_PIN: original})


@dataclass(frozen=True)
class Approval:
    document: dict
    sha256: str
    metadata: tuple

    @property
    def slot(self):
        return _slot(self.document)

    def check_inputs(self, observed):
        _need(_pin_map(observed) and observed == self.document['inputs'], 'FIVE_INPUTS_MISMATCH')

    def receipt(self, owner):
        _, pins = RETRY_SCHEMAS.get(self.slot, (1, ()))
        return {'version': self.document['version'], **{key: self.document[key] for key in SOURCE_FIELDS},
                'approvalSha256': self.sha256, 'inputsSha256': _sha(_encode(self.document['inputs'])),
                **{key: owner[key] for key in ('pid', 'start', 'boot', 'nonce')},
                **{key: self.document[key] for key in pins}}


def read_main(commit, tree, backend, exercise):
    source = _source(commit, tree, backend, exercise)
    slot = _slot(source)
    version, pins = RETRY_SCHEMAS.get(slot, (1, ()))
    try:
        with _directory(MAIN_DIR) as directory:
            raw, metadata = _read(directory, slot + '.json', uid=ROOT_UID, gid=ROOT_GID)
    except FileNotFoundError as exc:
        raise Refusal('FIVE_MAIN_MISSING') from exc
    except OSError as exc:
        raise Refusal('FIVE_MAIN_IO') from exc
    data = _decode(raw, 'FIVE_MAIN_SCHEMA')
    fields = FIELDS.union(pins)
    _need(type(data) is dict and data.keys() == fields and type(data['version']) is int and
          data['version'] == version and _pin_map(data['inputs']) and
          all(_hex(data[key], 64) for key in pins), 'FIVE_MAIN_SCHEMA')
    _need(all(data[key] == expected for key, expected in source.items()), 'FIVE_MAIN_MISMATCH')
    if slot in (INSERT_RETRY_SLOT, INSERT_FINAL_SLOT):
        _need(data[PREVIOUS_PIN] == ORIGINAL_INSERT_SPEND_SHA256, 'FIVE_MAIN_MISMATCH')
        if slot == INSERT_FINAL_SLOT:
            _need(data[PREVIOUS_RETRY_PIN] == RETRY_INSERT_SPEND_SHA256, 'FIVE_MAIN_MISMATCH')
    return Approval(data, _sha(raw), metadata)


def ensure_unspent(approval):
    _need(type(approval) is Approval, 'FIVE_SOURCE')
    try:
        with _directory(SPENT_DIR, spent=True) as directory:
            try:
                os.stat(approval.slot + '.used', dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                _previous(directory, approval)
                return
    except OSError as exc:
        raise Refusal('FIVE_SPENT_IO') from exc
    raise Refusal('FIVE_ALREADY_SPENT')


def claim(approval, owner):
    """Consume the exercise slot. The stock launcher calls under its dispatch flock.

    EEXIST for any inode always refuses. Never remove a marker, including on
    fchmod/write/fsync/close failure or uncertainty after this function returns.
    """
    doc = approval.document
    exercise = doc['exercise']
    slot = approval.slot
    _need(read_main(doc['commit'], doc['tree'], doc['backend'], exercise) == approval, 'FIVE_MAIN_CHANGED')
    receipt = approval.receipt(owner)
    raw = _encode(receipt) + b'\n'
    try:
        with _directory(SPENT_DIR, spent=True) as directory:
            _previous(directory, approval)
            try:
                fd = os.open(slot + '.used', os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o400, dir_fd=directory)
            except FileExistsError as exc:
                raise Refusal('FIVE_ALREADY_SPENT') from exc
            try:
                os.fchmod(fd, 0o400)
                st = os.fstat(fd)
                _need(stat.S_ISREG(st.st_mode) and st.st_uid == RUN_UID and st.st_nlink == 1 and
                      stat.S_IMODE(st.st_mode) == 0o400, 'FIVE_SPENT_FILE_TRUST')
                _need(os.write(fd, raw) == len(raw), 'FIVE_SPENT_WRITE_UNKNOWN')
                os.fsync(fd)
                os.fsync(directory)
                saved = os.fstat(fd)
                _need((saved.st_dev, saved.st_ino) == (st.st_dev, st.st_ino) and
                      os.pread(fd, len(raw) + 1, 0) == raw and _mark(saved) == _mark(os.fstat(fd)) ==
                      _mark(os.stat(slot + '.used', dir_fd=directory, follow_symlinks=False)),
                      'FIVE_SPENT_CHANGED')
                _previous(directory, approval)
            finally:
                os.close(fd)
    except OSError as exc:
        raise Refusal('FIVE_SPENT_IO') from exc
    return receipt, _mark(saved)


def creator_packet(claimed, approval, source):
    receipt, marker = claimed
    return _encode({'claim': receipt, 'marker': marker, 'main': approval.metadata,
                    'sourceSha256': _sha(_encode(source))})


def peer(sock):
    return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i')))


class CreatorHandoff:
    """One packet, only from the live stock launcher to its scope descendant."""
    def __init__(self, work, packet):
        _need(0 < len(packet) < HANDOFF_BYTES, 'FIVE_CREATOR_PACKET')
        self.path, self.packet = work/CREATOR_SOCKET, packet
        self.socket = None

    def __enter__(self):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            self.socket.bind(str(self.path))
            self.socket.listen(2)
            self.socket.setblocking(False)
        except BaseException:
            self.socket.close()
            raise
        return self

    def __exit__(self, *_):
        self.socket.close()

    def offer(self, is_scope_descendant):
        try:
            conn, _ = self.socket.accept()
        except BlockingIOError:
            return
        with conn:
            pid, uid, _ = peer(conn)
            if self.packet is not None and uid == RUN_UID and pid > 1 and is_scope_descendant(pid):
                raw, self.packet = self.packet, None  # A failed send is not reusable.
                conn.settimeout(1)
                try:
                    _need(conn.send(raw) == len(raw), 'FIVE_CREATOR_PACKET')
                except OSError as exc:
                    raise Refusal('FIVE_CREATOR_PACKET') from exc


def receive_creator(work, creator_pid):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as conn:
            conn.settimeout(CREATOR_WAIT)
            conn.connect(str(work/CREATOR_SOCKET))
            pid, uid, _ = peer(conn)
            _need((pid, uid) == (creator_pid, RUN_UID), 'FIVE_CREATOR_PEER')
            raw = conn.recv(HANDOFF_BYTES)
            _need(0 < len(raw) < HANDOFF_BYTES, 'FIVE_CREATOR_PACKET')
            return raw
    except OSError as exc:
        raise Refusal('FIVE_CREATOR_PACKET') from exc


def require_controller(owner, source, *, is_creator_ancestor, receive):
    """For the host VM controller, before fence/setup or any effects.

    `is_creator_ancestor(pid)` must observe the actual controller's procfs
    ancestry. The existing vm.fence must still prove PID/start/boot, exact
    scope, heartbeat, and the original shared flock; this is not its substitute.
    """
    exercises = (owner.get('exercise'), source.get('exercise'))
    if not any(mode in EXERCISES for mode in exercises):
        return False
    _need(exercises[0] == exercises[1] and source.get('harnessOverlay') == {} and
          type(owner.get('pid')) is int and owner['pid'] > 1 and is_creator_ancestor(owner['pid']),
          'FIVE_CONTROLLER_CREATOR')
    launch = read_main(source.get('commit'), source.get('tree'), source.get('backend'), exercises[0])
    try:
        expected = launch.receipt(owner)
    except KeyError as exc:
        raise Refusal('FIVE_CONTROLLER_CLAIM') from exc
    try:
        with _directory(SPENT_DIR, spent=True) as directory:
            _previous(directory, launch)
            raw, marker = _read(directory, launch.slot + '.used', uid=RUN_UID)
    except OSError as exc:
        raise Refusal('FIVE_CONTROLLER_CLAIM') from exc
    _need(raw == _encode(expected) + b'\n', 'FIVE_CONTROLLER_CLAIM')
    # A writable projection and the on-disk slot alone are not authority.
    # Live peer delivery binds the original spend metadata and the creator's
    # Git-derived staging manifest to the controller's local projection.
    packet = receive(owner['pid'])
    _need(packet == creator_packet((expected, marker), launch, source), 'FIVE_CREATOR_BINDING')
    return expected['inputsSha256']
