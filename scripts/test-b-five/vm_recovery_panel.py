"""Opt-in P crash fixture: Linux PID namespaces, not Docker/Alpine attestation."""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess as sp
from threading import get_ident
import time

from vm_timing import scaled

BOOT = Path('/proc/sys/kernel/random/boot_id')
LOCK = '.rebuild-online-delete-panel.lock'
UNSHARE, SETPRIV, FLOCK = '/usr/bin/unshare', '/usr/bin/setpriv', '/usr/bin/flock'
UUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
PIN_KEYS = {'pid', 'start', 'namespace', 'boot', 'data', 'lock'}


def need(ok, label):
    if not ok:
        raise RuntimeError('FIVE_RECOVERY_'+label)


def bounded(path, length=4096):
    with path.open('rb') as stream:
        raw = stream.read(length+1)
    if len(raw) > length:
        raise ValueError('oversize procfs record')
    return raw.decode('ascii')


def valid_pin(pin):
    return (type(pin) is dict and pin.keys() == PIN_KEYS and
            all(type(pin[k]) is int and pin[k] > 0 for k in ('pid', 'start', 'namespace')) and
            type(pin['boot']) is str and re.fullmatch(UUID, pin['boot']) and
            all(type(pin[k]) is list and len(pin[k]) == 2 and
                all(type(n) is int and n > 0 for n in pin[k]) for k in ('data', 'lock')))


def successor(old, new, old_listener, new_listener):
    need(valid_pin(old) and valid_pin(new), 'PIN_SHAPE')
    need(old['pid'] != new['pid'] and old['start'] < new['start'], 'NEW_PROCESS')
    need(old['namespace'] != new['namespace'], 'NEW_NAMESPACE')
    need(old['boot'] == new['boot'], 'BOOT_CHANGED')
    need(old['data'] == new['data'] and old['lock'] == new['lock'], 'VOLUME_CHANGED')
    need(new_listener and old_listener != new_listener, 'NEW_LISTENER')


def refresh_auth(session, read, mode, private):
    # Same Redis-backed cookie, authorized again by the successor. Do not
    # mint a new session, touch replay state or clear write uncertainty.
    try:
        session.check()
        anon, _, _ = read(mode)
        status, _, body = read(mode, cookie=session._cookie)
        need(anon == 401 and status == 200 and json.loads(body) == {'mode': 'rebuild'}, 'NEW_AUTH')
        status, _, body = read('/api/cascade/rebuild/csrf-token', cookie=session._cookie)
        csrf = json.loads(body) if status == 200 else None
        need(type(csrf) is dict and csrf.keys() == {'csrfRequired', 'csrfToken'} and
             csrf['csrfRequired'] is True and type(csrf['csrfToken']) is str and
             re.fullmatch(r'[A-Za-z0-9_-]{43}', csrf['csrfToken']), 'NEW_AUTH')
        session.check()
        private.append(csrf['csrfToken'])
        session._csrf = csrf['csrfToken']
    except Exception:
        raise RuntimeError('FIVE_RECOVERY_NEW_AUTH') from None


def file_id(st):
    return [st.st_dev, st.st_ino]


def filesystem(mountinfo, path, dev, kind):
    # Select the visible mount covering the exact absolute path; reject stacked
    # aliases rather than granting authority from an unrelated ext-family row.
    matches = []
    for line in bounded(mountinfo, 1 << 20).splitlines():
        left, right = line.split(' - ', 1)
        fields = left.split()
        target = re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), fields[4])
        if target == '/' or str(path) == target or str(path).startswith(target+'/'):
            matches.append((len(target), fields[2], right.split()[0]))
    if not matches:
        return False
    longest = max(matches)[0]
    visible = [row[1:] for row in matches if row[0] == longest]
    return visible == [(f'{os.major(dev)}:{os.minor(dev)}', kind)]


class Volume:
    """Keep O_PATH references (not read/write handles or a borrowed lock OFD)."""
    def __init__(self, data, uid):
        self.path, self.uid = data, uid
        self._dir = self._lock = self._generation = None

    def prepare(self, budget):
        try:
            need(hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'), 'PIDFD_REQUIRED')
            need(self.path.resolve(strict=True) == self.path, 'DATA_PATH')
            self._dir = os.open(self.path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            directory = os.fstat(self._dir)
            local = Path('/proc/self/mountinfo')
            need(directory.st_uid == self.uid and filesystem(local, self.path, directory.st_dev, 'ext4'),
                 'EXT4_REQUIRED')
            for tool in (UNSHARE, SETPRIV, FLOCK):
                info = Path(tool).lstat()
                need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022 and
                     info.st_mode & 0o111, 'KERNEL_TOOLS')
            version = sp.run([FLOCK, '--version'], env={'LC_ALL':'C'}, stdin=sp.DEVNULL, capture_output=True,
                             timeout=budget(scaled(3)))
            need(version.returncode == 0 and not version.stderr and
                 re.fullmatch(rb'flock from util-linux [0-9.]+\n', version.stdout), 'FLOCK_TOOL')
        except (OSError, ValueError, sp.SubprocessError):
            raise RuntimeError('FIVE_RECOVERY_VOLUME_PREFLIGHT') from None

    def pins(self, proc):
        try:
            actual = proc/'root'/self.path.relative_to('/')
            directory = self.path.lstat()
            file = (self.path/LOCK).lstat()
            need(file_id(directory) == file_id(os.fstat(self._dir)) == file_id(actual.lstat()) and
                 filesystem(proc/'mountinfo', self.path, directory.st_dev, 'ext4'), 'DATA_GENERATION')
            observed = (actual/LOCK).lstat()
            need(stat.S_ISREG(file.st_mode) and stat.S_IMODE(file.st_mode) == 0o600 and file.st_nlink == 1 and
                 file.st_uid == self.uid and file.st_size == 0 and file.st_dev == directory.st_dev and
                 file_id(file) == file_id(observed) and file.st_ctime_ns == observed.st_ctime_ns, 'LOCK_FILE')
            if self._lock is None:
                self._lock = os.open(LOCK, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self._dir)
                self._generation = file.st_ctime_ns
            retained = os.fstat(self._lock)
            need(file_id(file) == file_id(retained) and file.st_ctime_ns == retained.st_ctime_ns ==
                 self._generation, 'LOCK_GENERATION')
            need(held_flock(proc, file), 'FLOCK_NOT_HELD')
            return file_id(directory), file_id(file)
        except (OSError, ValueError):
            raise RuntimeError('FIVE_RECOVERY_VOLUME_READ') from None

    def close(self):
        for attr in ('_lock', '_dir'):
            fd = getattr(self, attr)
            setattr(self, attr, None)
            if fd is not None:
                os.close(fd)


def held_flock(proc, lock):
    """fdinfo's lock row belongs to the exact original open file description.

    Its recorded lock PID need not be Node: the stock util-linux flock child
    acquires through Node's inherited FD and exits. Do not reopen or try flock.
    """
    device = os.major(lock.st_dev), os.minor(lock.st_dev)
    rows = 0
    for fd in (proc/'fd').iterdir():
        if not fd.name.isdecimal():
            continue
        try:
            if file_id(fd.stat()) != file_id(lock):
                continue
            info = bounded(proc/'fdinfo'/fd.name)
            for line in info.splitlines():
                match = re.fullmatch(r'lock:\s+\d+: FLOCK\s+ADVISORY\s+WRITE\s+-?\d+\s+'
                                     r'([0-9a-f]+):([0-9a-f]+):(\d+)\s+0\s+EOF', line)
                if (match and (int(match[1], 16), int(match[2], 16)) == device and
                        int(match[3]) == lock.st_ino and file_id(fd.stat()) == file_id(lock)):
                    rows += 1
        except FileNotFoundError:
            continue  # Unrelated Node descriptors can close during the census.
    return rows == 1


def birth(path, pid):
    raw = bounded(path)
    fields = raw.rsplit(') ', 1)[1].split()
    if not raw.startswith(f'{pid} (') or fields[0] in ('Z', 'X'):
        raise ValueError('child exited')
    return int(fields[19])


def is_dead(pidfd, timeout=0):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return bool(poller.poll(int(timeout*1000)))


class NamespaceChild:
    """unshare's one original fork/exec child is Node, PID 1 in fresh procfs.

    util-linux waits for that child and re-raises a terminating signal on
    itself. The Popen wait only counts for a cut when the pinned Node pidfd
    was signalled and becomes readable and that original wait reports -9.
    """
    def __init__(self, argv, app, uid, env, body, log, volume, *, unshare_user=()):
        self.argv, self.app, self.uid = argv, app, uid
        self.env, self.body, self.log, self.volume = env, body, log, volume
        self._unshare_user = unshare_user  # direct inert no-VM test only
        self._proc = self._wrapper_fd = self._node_fd = self._ns_fd = None
        self._pid = None

    @property
    def pid(self):
        return self._pid if self._pid is not None else self._proc.pid

    def launch(self, budget):
        args = [UNSHARE, *self._unshare_user, '--pid', '--fork', '--mount-proc', '--kill-child', '--']
        if self.uid is not None:
            # Clearing groups/UID can clear PDEATHSIG; rearm it before exec.
            args += [SETPRIV, '--reuid', str(self.uid), '--regid', str(self.uid), '--clear-groups', '--pdeathsig', 'SIGKILL', '--']
        try:
            with self.log.open('ab') as out:
                self._proc = sp.Popen([*args, *self.argv], cwd=self.app, env=self.env, stdin=sp.PIPE,
                                      stdout=out, stderr=out, umask=0o077)
                self._wrapper_fd = os.pidfd_open(self._proc.pid)
            with self._proc.stdin as inp:
                inp.write(self.body)
            while not self._discover():
                need(self._proc.poll() is None, 'NAMESPACE_LAUNCH')
                time.sleep(min(.025, budget(.025)))
        except (OSError, ValueError, sp.SubprocessError):
            raise RuntimeError('FIVE_RECOVERY_NAMESPACE_LAUNCH') from None

    def _discover(self):
        if self._node_fd is not None:
            return True
        if self._proc is None or self._proc.poll() is not None:
            return False
        p = self._proc.pid
        children = Path(f'/proc/{p}/task/{p}/children')
        try:
            first = bounded(children).strip()
            if not re.fullmatch(r'[1-9][0-9]{0,9}', first):
                return False
            fd = os.pidfd_open(int(first))
        except (FileNotFoundError, ProcessLookupError):
            return False
        try:
            if self._proc.poll() is not None or bounded(children).strip() != first or is_dead(fd):
                return False
            self._node_fd, self._pid = fd, int(first)
            fd = None
            return True
        except FileNotFoundError:
            return False
        finally:
            if fd is not None:
                os.close(fd)

    def poll(self):
        return self._proc.poll() if self._proc is not None else 0

    def identity(self):
        need(self._node_fd is not None and self.poll() is None and not is_dead(self._node_fd), 'PROCESS_GONE')
        proc = Path(f'/proc/{self._pid}')
        try:
            start = birth(proc/'stat', self._pid)
            status = dict(line.split(':', 1) for line in bounded(proc/'status').splitlines())
            need(status['NSpid'].split() == [str(self._pid), '1'] and
                 int(status['PPid']) == self._proc.pid, 'NAMESPACE_PID1')
            if self.uid is not None:
                need(status['Uid'].split() == status['Gid'].split() == [str(self.uid)]*4 and
                     not status['Groups'].split(), 'PROCESS_UID')
            need(os.readlink(proc/'exe') == str(self.argv[0]) and os.path.samefile(proc/'cwd', self.app),
                 'PROCESS_IMAGE')
            ns = (proc/'ns/pid').stat()
            if self._ns_fd is None:
                self._ns_fd = os.open(proc/'ns/pid', os.O_RDONLY | os.O_CLOEXEC)
            outer = Path('/proc/self/ns/pid').stat()
            inner = proc/'root/proc/1'
            boot = bounded(BOOT).strip()
            need((ns.st_dev, ns.st_ino) != (outer.st_dev, outer.st_ino) and
                 file_id(ns) == file_id(os.fstat(self._ns_fd)) == file_id((inner/'ns/pid').stat()) and
                 birth(inner/'stat', 1) == start and bounded(proc/'root'/BOOT.relative_to('/')).strip() == boot,
                 'PRIVATE_PROCFS')
            data, lock = self.volume.pins(proc)
            pin = dict(pid=self._pid, start=start, namespace=ns.st_ino, boot=boot, data=data, lock=lock)
            need(valid_pin(pin) and self.poll() is None and not is_dead(self._node_fd) and
                 birth(proc/'stat', self._pid) == start, 'PROCESS_DRIFT')
            return pin
        except (OSError, ValueError, IndexError, KeyError):
            raise RuntimeError('FIVE_RECOVERY_PROCESS_READ') from None

    def send(self, sig):
        need(self._node_fd is not None and self.poll() is None and not is_dead(self._node_fd), 'PROCESS_GONE')
        signal.pidfd_send_signal(self._node_fd, sig)

    def wait(self, timeout):
        rc = self._proc.wait(timeout=timeout)
        need(self._node_fd is not None and is_dead(self._node_fd), 'ORIGINAL_WAIT')
        return rc

    def stop(self):
        if self._proc is None:
            return None
        if self.poll() is None:
            cutoff = time.monotonic() + scaled(1)
            while not self._discover() and self.poll() is None and time.monotonic() < cutoff:
                time.sleep(.025)
            if self._node_fd is None and self.poll() is None:
                # Setup failed before a child could be identified. Stop only the
                # original launcher, with its kernel --kill-child policy.
                try:
                    if self._wrapper_fd is None:
                        self._wrapper_fd = os.pidfd_open(self._proc.pid)
                    signal.pidfd_send_signal(self._wrapper_fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self._proc.wait(timeout=scaled(2))
                need(False, 'CLEANUP_UNKNOWN')
        if self._node_fd is None:
            # A util-linux setup refusal before there was an exec/health pin.
            return self._proc.wait(timeout=scaled(2))
        if not is_dead(self._node_fd):
            # Even an unexpectedly lost launcher does not dispose of the
            # child for us. Keep using only the original pinned descriptor.
            try:
                signal.pidfd_send_signal(self._node_fd, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if not is_dead(self._node_fd, scaled(5)):
                try:
                    signal.pidfd_send_signal(self._node_fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        return self.wait(scaled(2))

    def close(self):
        for attr in ('_ns_fd', '_node_fd', '_wrapper_fd'):
            fd = getattr(self, attr)
            setattr(self, attr, None)
            if fd is not None:
                os.close(fd)


class RecoveryPanel:
    """One owner thread with a fixed, non-renewable cut quota."""
    def __init__(self, open_child, volume, budget, listener, absent, peers, *, cuts=1):
        need(type(cuts) is int and cuts in (1, 2), 'CUT_QUOTA')
        self._quota, self._retired = cuts, []
        self._open, self._volume, self._budget = open_child, volume, budget
        self._listener, self._absent, self._peers = listener, absent, peers
        self._owner = get_ident()
        self._phase = 'fresh'
        self._child = self._baseline = self._socket = None
        self._health = self._auth = None

    @property
    def pid(self):
        return self._child.pid

    def poll(self):
        return self._child.poll()

    def _check(self, *phases):
        need(self._owner == get_ident(), 'OWNER_THREAD')
        need(self._phase in phases, 'ORDER')
        self._budget(1)

    def _launch(self):
        self._child = self._open()  # register before any process or FD birth
        deadline = time.monotonic() + self._budget(scaled(8))

        def birth_budget(cap):
            remaining = min(self._budget(cap), deadline-time.monotonic())
            need(remaining > 0, 'NAMESPACE_TIMEOUT')
            return remaining

        self._child.launch(birth_budget)

    def start(self):
        self._check('fresh')
        self._phase = 'opening'
        self._volume.prepare(self._budget)
        self._launch()

    def _sample(self):
        self._peers()
        pin = self._child.identity()
        listener = self._listener(self._child)
        need(valid_pin(pin) and listener and self._child.identity() == pin, 'PIN_DRIFT')
        self._budget(1)
        return deepcopy(pin), listener

    def admit(self, health, auth):
        self._check('opening')
        self._baseline, self._socket = self._sample()
        self._health, self._auth = health, auth
        self._phase = 'armed'

    def pin(self):
        self._check('armed', 'restarted')
        now, listener = self._sample()
        need((now, listener) == (self._baseline, self._socket), 'PIN_DRIFT')
        return now

    def cut(self, expected, *, pending=lambda:None):
        self._check('armed', 'restarted')
        need(len(self._retired) < self._quota, 'CUT_QUOTA')
        now = self.pin()
        need(valid_pin(expected) and now == expected, 'STALE_PIN')
        left = self._budget(scaled(5))
        pending()
        self._phase = 'kill-unknown'  # latch before the one irreversible signal
        try:
            started = time.monotonic_ns()
            self._child.send(signal.SIGKILL)
            queued = time.monotonic_ns()
            rc = self._child.wait(left)
        except (OSError, sp.SubprocessError):
            raise RuntimeError('FIVE_RECOVERY_KILL_UNKNOWN') from None
        need(rc == -signal.SIGKILL, 'KILL_WAIT')
        need(self._absent(), 'OLD_LISTENER')
        self._peers()
        self._budget(1)
        self._phase = 'cut'
        return dict(old=now, signal=int(signal.SIGKILL), wait=rc, signalNs=[started, queued])

    def restart(self):
        self._check('cut')
        self._phase = 'restart-unknown'
        self._peers()
        need(self._absent(), 'OLD_LISTENER')
        self._retired.append(self._child)  # keep all old namespace inodes and pidfds until disposal
        self._launch()
        healthy_listener = self._health()
        fresh, listener = self._sample()
        successor(self._baseline, fresh, self._socket, listener)
        need(healthy_listener == listener, 'NEW_LISTENER')
        self._auth()
        need(self._sample() == (fresh, listener), 'NEW_PIN_DRIFT')
        self._baseline, self._socket = fresh, listener
        self._phase = 'restarted'
        return deepcopy(fresh)

    def down(self):
        self._check('cut')
        need(self._child.poll() is not None and self._absent(), 'OLD_LISTENER')
        self._peers()

    def complete(self):
        self._check('restarted')
        need(len(self._retired) == self._quota, 'CUT_QUOTA')
        self.pin()

    def close(self):
        self._phase = 'closed'
        self._health = self._auth = None
        try:
            return self._child.stop() if self._child is not None else None
        finally:
            try:
                if self._child is not None:
                    self._child.close()
                for child in self._retired:
                    if child is not self._child:
                        child.close()
            finally:
                self._volume.close()
