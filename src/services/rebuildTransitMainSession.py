"""Single-use held host MAIN step. No CLI or default command runner.

The injected callbacks are trusted composition seams, not product bindings.
In particular the directory flock excludes cooperating DIRECT writers, not a
separate administrator, scheduler, or writer that does not take that lock.
The caller owns the live operation/host authority and durable mutation intent;
any lost phase acknowledgement stays unresolved. Closing this local session
only releases its descriptor; it never retries, restores MAIN or starts a unit.
"""
import fcntl
import hashlib
import json
import math
import os
import select
import stat
import subprocess
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from rebuildTransitMainWindow import (
    AgentWindow, CGROUP_ROOT, DIR, MAIN, MAIN_DRIFT, MAX_MAIN, TAG, UNIT, XRAY, _check_dir, _read_main,
    AgentConfigPin, MainImage, WindowError, agent_pin, config_transition, merge_clients, merge_rollover_clients,
    parse_json, read_agent_config, require, topology_bytes,
)

# rebuildRelayDirectHost.py takes this directory inode's flock, not a file in it.
DIRECT_LOCK = Path('/etc/systemd/system')
LOCK = 'REBUILD_MAIN_LOCK_UNPROVED'
AUTHORITY = 'REBUILD_MAIN_AUTHORITY_UNPROVED'
RUNTIME = 'REBUILD_MAIN_RUNTIME_UNPROVED'
STATE = 'REBUILD_MAIN_SESSION_STATE'
STOP = ('/usr/bin/systemctl', 'stop', '--job-mode=fail', '--', UNIT)
RESTART = ('/usr/bin/systemctl', 'restart', '--job-mode=fail', '--', XRAY)
START = ('/usr/bin/systemctl', 'start', '--job-mode=fail', '--', UNIT)
ROLLBACK_READY_SECONDS = 30


class XrayGeneration(NamedTuple):
    pid: int
    invocation_id: str


class MainSnapshot(NamedTuple):
    main: MainImage
    xray: XrayGeneration
    agent_config: AgentConfigPin | None = None


class GuardedSnapshot(NamedTuple):
    main: MainSnapshot
    bridge: AgentConfigPin  # same raw SHA, metadata and generation codec as the config pin
    bridge_invocation: str | None
    agent: XrayGeneration  # the manager PID/InvocationID pair for cc-agent


class _StopDrift(Exception):
    """An affirmative mismatch at the read-only side of the native STOP seam."""


class MainPublication(NamedTuple):
    before: MainImage
    desired: bytes


class AgentMainPublication(NamedTuple):
    before: MainImage
    desired: bytes
    agent_before: MainImage
    agent_desired: bytes


class HostMainFlock:
    """Operation-scoped DIRECT flock. A step borrows but never releases it."""
    def __init__(self, path=DIRECT_LOCK):
        self.path = Path(path)
        require(self.path.is_absolute(), LOCK)
        self._fd = None
        self._owner = None
        self._borrowed = False
        self._lost = False

    def __enter__(self):
        require(self._owner is None, LOCK)
        self._owner = (os.getpid(), threading.get_ident())
        try:
            self._fd = os.open(self.path, DIR)
            info = os.fstat(self._fd)
            self._identity = (info.st_dev, info.st_ino)
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.check()
            return self
        except BaseException as error:
            self._dispose(error)
            if isinstance(error, OSError):
                raise WindowError(LOCK) from None
            raise

    def check(self):
        fd = self._fd
        if fd is None or self._lost or self._owner != (os.getpid(), threading.get_ident()):
            raise WindowError(LOCK)
        try:
            held, named = os.fstat(fd), self.path.lstat()
            require(stat.S_ISDIR(held.st_mode) and stat.S_ISDIR(named.st_mode)
                    and (held.st_dev, held.st_ino) == self._identity == (named.st_dev, named.st_ino), LOCK)
        except (OSError, WindowError):
            self._lost = True
            raise WindowError(LOCK) from None

    @contextmanager
    def borrow(self):
        self.check()
        require(not self._borrowed, LOCK)
        self._borrowed = True
        try:
            yield self
            self.check()
        finally:
            self._borrowed = False

    def _dispose(self, error):
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                if error is None:
                    raise WindowError(LOCK) from None
                error.add_note('REBUILD_MAIN_LOCK_CLOSE_UNCONFIRMED')

    def __exit__(self, exc_type, error, traceback):
        require(not self._borrowed and self._owner == (os.getpid(), threading.get_ident()), LOCK)
        try:
            if error is None:
                self.check()
        except BaseException as lock_error:
            self._dispose(lock_error)
            raise
        self._dispose(error)


def _generation(row):
    return XrayGeneration(int(row['MainPID']), row['InvocationID'])


def _json_bytes(profile):
    try:
        return json.dumps(profile, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    except (ValueError, TypeError, RecursionError):
        raise WindowError(MAIN_DRIFT) from None


class _HeldWindow(AgentWindow):
    def __init__(self, session, **kwargs):
        super().__init__(session._run, **kwargs)
        self._session = session

    def _check_main_dir(self, parent):
        # AgentWindow calls this after staging/fsync, just before its final
        # file/stage CAS and rename, and again on publication readback.
        if self._session._state == 'captured':
            self._session._check_authority()
        super()._check_main_dir(parent)

    def _guard_main_rename(self):
        self._session._check_deadline()


class HostMainSession:
    """Use one lexical context on one thread, with exactly one AgentWindow.

    read() -> MainSnapshot before stop (also allowed after reconcile).
    stop() -> None; joins the original cc-agent shutdown, after a read().
    capture(expected: MainSnapshot, target: bytes) -> MainPublication;
        expected is the prior read, target is the authorized profile image.
        Only the managed clients are refreshed from the exact post-drain MAIN.
    publish(before: MainImage, desired: bytes) -> MainImage;
        use the capture's exact before/desired, reopened from durable pins by
        the caller. The returned image has the new file generation.
    restart() -> MainSnapshot; start() -> None; reconcile() -> MainSnapshot.

    run(argv, timeout) must synchronously join the fixed commands and raise on
    nonzero/timeout/truncation/uncertain completion. verify_authority() must
    return True only for the live exact host, writer scope, loaded agent config
    (including managed tags), and the operation's current fence (including
    durable intent before any mutation). verify_runtime(phase, snapshot) must
    return True only after independent read-only verification of
    the scoped runtime against the snapshot ('baseline', 'capture', 'restart', 'reconcile').
    Callbacks must be bounded, not reenter the session or retain its authority.
    No callback or returned snapshot replaces durable intent/artifact proofs.
    Path/clock overrides are for trusted fixtures, not request parameters.
    """

    def __init__(self, run, verify_authority, verify_runtime, managed, *,
                 main=MAIN, cgroup_root=CGROUP_ROOT, lock_dir=DIRECT_LOCK,
                 clock=time.monotonic, sleep=time.sleep, flock=None, deadline=None,
                 agent_config=None, agent_tag=None, next_managed=None, validate_main=None, accept_agent_config=None,
                 bridge=None, bridge_invocation: Callable[[], str | None] | None = None,
                 verify_rollback_scope=None, observe_start_scope=None):
        require(all(callable(f) for f in (run, verify_authority, verify_runtime)), STATE)
        require(type(managed) in (set, frozenset) and managed
                and all(type(tag) is str and TAG.fullmatch(tag) for tag in managed),
                'REBUILD_AGENT_MANAGED_PROFILE_UNPROVED')
        self._managed = frozenset(managed)
        require(deadline is None or type(deadline) in (int, float) and math.isfinite(deadline), AUTHORITY)
        self._clock, self._deadline = clock, deadline
        self._runner = run
        self._authority = verify_authority
        self._runtime = verify_runtime
        self._flock = HostMainFlock(lock_dir) if flock is None else flock
        require(type(self._flock) is HostMainFlock, LOCK)
        self._lock_context = self._flock if flock is None else flock.borrow()
        self._lock_entered = False
        self._owner = None
        self._state = 'new'
        self._busy = False
        self._baseline = None
        self._baseline_topology = None
        self._publication = None
        self._written = None
        self._agent_path = agent_config
        self._agent_tag = agent_tag
        self._next_managed = frozenset(next_managed) if next_managed is not None else None
        self._validate_main = validate_main
        self._accept_agent_config = accept_agent_config
        self._agent_before = self._agent_desired = self._agent_written = None
        require((bridge is None and bridge_invocation is None) or
                (flock is not None and agent_config is None and bridge is not None and callable(bridge_invocation)), STATE)
        self._bridge = None if bridge is None else Path(bridge)
        self._bridge_invocation = bridge_invocation
        require(verify_rollback_scope is None or
                (callable(verify_rollback_scope) and bridge is None and agent_config is None), STATE)
        self._verify_rollback_scope = verify_rollback_scope
        require(observe_start_scope is None or (verify_rollback_scope is not None and flock is not None
                                                and callable(observe_start_scope)), STATE)
        self._observe_start_scope = observe_start_scope
        self._start_scope = None
        self._rollback_agent = self._rollback_xray = None
        self._rollback_start_only = False
        self._xray_pidfd = None
        self._start_peer = None
        self._rollback_health_deadline = None
        self._guarded_before = None
        self._original_agent = None
        self._stop_peer = None
        self._stop_handed_off = False
        self._agent_earliest_start = None
        self._main_earliest_start = None
        self._primary = self._new_flow = None
        if agent_config is not None:
            require(callable(validate_main) and callable(accept_agent_config) and self._next_managed
                    and self._managed ^ self._next_managed == {agent_tag}, STATE)
        self._window = _HeldWindow(self, main=Path(main), cgroup_root=Path(cgroup_root), clock=clock, sleep=sleep)

    def __enter__(self):
        require(self._state == 'new', STATE)
        self._state = 'entering'
        self._owner = (os.getpid(), threading.get_ident())
        try:
            self._lock_context.__enter__()
            self._lock_entered = True
            self._check_authority()
            self._state = 'ready'
            return self
        except BaseException as error:
            self._close(error)
            raise

    def __exit__(self, exc_type, error, traceback):
        require(self._owner == (os.getpid(), threading.get_ident()) and not self._busy
                and self._state not in ('entering', 'closed'), STATE)
        try:
            if error is None and self._state != 'failed':
                self._check_lock()
        except BaseException as lock_error:
            self._close(lock_error)
            raise
        self._close(error)

    def _close(self, error):
        self._state = 'closed'
        fd, self._xray_pidfd = self._xray_pidfd, None
        try:
            if fd is not None:
                os.close(fd)
        except OSError:
            if error is None:
                failure = WindowError(RUNTIME, check_id='runtime-pid')
                self._close_lock(failure)
                raise failure from None
            error.add_note(RUNTIME)
        self._close_lock(error)

    def _close_lock(self, error):
        if self._lock_entered:
            self._lock_entered = False
            if self._lock_context is self._flock:
                # __exit__ already checked lock identity on a clean step.
                self._flock._dispose(error)
            else:
                self._lock_context.__exit__(type(error) if error is not None else None, error,
                                            error.__traceback__ if error is not None else None)

    def _check_lock(self):
        require(self._lock_entered and self._state not in ('failed', 'closed'), STATE)
        self._flock.check()

    @property
    def _fd(self):
        # DIRECT verifies this very same FD before its receipt CAS.
        self._check_lock()
        fd = self._flock._fd
        if fd is None:
            raise WindowError(LOCK)
        return fd

    def _check_authority(self):
        self._check_deadline()
        self._check_lock()
        allowed = self._authority()
        self._check_lock()
        self._check_deadline()
        require(allowed is True, AUTHORITY)
        self._check_xray_process()

    def _check_xray_process(self):
        if self._xray_pidfd is not None:
            poll = select.poll()
            poll.register(self._xray_pidfd, select.POLLIN)
            require(not poll.poll(0), RUNTIME, check_id='runtime-pid')

    def _check_deadline(self):
        require(self._deadline is None or self._clock() < self._deadline, AUTHORITY)

    @contextmanager
    def _action(self, allowed, advance=None):
        require(self._owner == (os.getpid(), threading.get_ident()), STATE)
        if self._busy:
            # Reentry cannot clear the outer call's busy bit or close its FD.
            self._state = 'failed'
            raise WindowError(STATE)
        try:
            require(self._state in allowed, STATE)
            self._busy = True
            self._check_authority()
            yield
            self._check_authority()
            if advance is not None:
                self._state = advance
        except BaseException:
            # A caught error cannot revive the same capability or release the
            # lock while a caller is still disposing of the failed operation.
            if self._state != 'closed':
                self._state = 'failed'
            raise
        finally:
            self._busy = False

    def _run(self, argv, timeout):
        self._check_lock()
        command = tuple(argv)
        if command in (STOP, RESTART, START):
            self._check_authority()
            self._check_agent_config()
            if command == STOP:
                if self._bridge is None:
                    baseline = self._baseline
                    if baseline is None or self._window._xray is None or _generation(self._window._xray) != baseline.xray:
                        raise WindowError(RUNTIME, check_id='runtime-xray')
                    image = self._window.read_main()
                    if self._verify_rollback_scope is not None:
                        require(image == baseline.main and self._window._old == self._rollback_agent
                                and self._window._xray == self._rollback_xray, MAIN_DRIFT)
                    else:
                        self._check_baseline_image(image)
                else:
                    require(self._stop_peer is not None and not self._stop_handed_off, STATE)
            else:
                expected = self._expected_main()
                require(expected is not None and self._window.read_main() == expected, MAIN_DRIFT)
            self._check_lock()
        result = self._runner(argv, timeout)
        self._check_lock()
        return result

    def _sample(self, *, xray=None, main=None):
        self._check_xray_process()
        row = self._window._main_unit()
        require(xray is None or row == xray, RUNTIME, check_id='runtime-xray')
        image = self._window.read_main()
        require(self._window._main_unit() == row, RUNTIME, check_id='runtime-xray')
        require(main is None or image == main, MAIN_DRIFT)
        self._check_xray_process()
        return MainSnapshot(image, _generation(row), self._check_agent_config())

    def _expected_main(self):
        if self._rollback_start_only and self._baseline is not None:
            return self._baseline.main
        return self._written

    def _check_agent_config(self):
        if self._agent_before is None:
            return None
        actual = read_agent_config(self._agent_path)
        require(actual == (self._agent_written or self._agent_before), MAIN_DRIFT)
        return agent_pin(actual)

    def configure_agent_config(self, tag, before_sha256, target):
        # Negotiated only on read, before any manager command. The old file
        # is read privately from the held host, not supplied by the caller.
        with self._action(('ready',)):
            require(self._baseline is None and self._agent_before is None and self._agent_path is not None
                    and tag == self._agent_tag, STATE)
            before = read_agent_config(self._agent_path)
            require(agent_pin(before).sha256 == before_sha256, MAIN_DRIFT)
            self._primary, self._new_flow = config_transition(before.data, target, tag, self._managed, self._next_managed)
            self._agent_before, self._agent_desired = before, target

    @property
    def agent_config_pin(self):
        return agent_pin(self._agent_written) if self._agent_written is not None else None

    def _check_baseline_image(self, image):
        require(topology_bytes(parse_json(image.data), self._managed) == self._baseline_topology, MAIN_DRIFT)

    def _bridge_pin(self):
        path = self._bridge
        if path is None:
            raise WindowError(STATE)
        parent = os.open(path.parent, DIR)
        try:
            result = agent_pin(_read_main(parent, path.name))
            _check_dir(path, parent)
            return result
        finally:
            os.close(parent)

    def _check_bridge(self):
        before, observe = self._guarded_before, self._bridge_invocation
        if before is None or observe is None:
            raise WindowError(STATE)
        require(observe() == before.bridge_invocation and self._bridge_pin() == before.bridge, MAIN_DRIFT)

    def _guard_stop_handoff(self, agent, xray, bridge_invocation):
        # The native adapter calls this after its last manager/job/authority
        # checks and immediately before the fixed STOP child. The running
        # cc-agent has its own flock-free atomic persister. Take the last
        # exact MAIN read here, after all those potentially slow observations.
        before, peer = self._guarded_before, self._stop_peer
        if before is None or peer is None or self._stop_handed_off:
            raise WindowError(STATE)
        if (agent != self._original_agent or _generation(xray) != before.main.xray
                or bridge_invocation != before.bridge_invocation or self._bridge_pin() != before.bridge
                or self._window.read_main() != before.main.main):
            raise _StopDrift()
        self._check_lock()
        self._check_deadline()
        peer()
        self._stop_handed_off = True

    def _guard_start_handoff(self):
        require(self._rollback_start_only and self._rollback_health_deadline is None, STATE)
        peer = self._start_peer
        if peer is None:
            raise WindowError(STATE)
        self._check_xray_process()
        self._check_lock()
        self._check_deadline()
        peer()
        health_end = self._clock() + ROLLBACK_READY_SECONDS
        self._rollback_health_deadline = min(self._deadline, health_end) if self._deadline is not None else health_end

    def _check_started(self):
        window = self._window
        require(window._new is not None and window._unit() == window._new and window._cgroup_populated()
                and window._unit() == window._new, RUNTIME, check_id='runtime-agent')

    def _prove_runtime(self, phase, snapshot):
        self._check_authority()
        allowed = self._runtime(phase, snapshot)
        self._check_authority()
        require(allowed is True, RUNTIME, check_id='runtime-proof-reply')
        if phase == 'reconcile':
            self._check_started()
        elif phase != 'baseline':
            self._window.require_quiet()
        require(self._sample(xray=self._window._xray, main=snapshot.main) == snapshot,
                RUNTIME, check_id='runtime-resample')

    def _read_baseline(self, *, current_sha256=None, xray=None):
        require(self._agent_path is None or self._agent_before is not None, STATE)
        baseline = self._sample(xray=xray)
        if current_sha256 is not None:
            require(hashlib.sha256(baseline.main.data).hexdigest() == current_sha256, MAIN_DRIFT)
        topology = topology_bytes(parse_json(baseline.main.data), self._managed)
        # Prove live MAIN before STOP and against the drained image at capture.
        self._prove_runtime('baseline', baseline)
        self._baseline_topology = topology
        self._baseline = baseline
        return baseline

    def read(self):
        with self._action(('ready', 'reconciled')):
            if self._state == 'reconciled':
                self._check_started()
                if self._bridge is not None:
                    self._check_bridge()
                return self._sample(xray=self._window._xray, main=self._expected_main())
            require(self._bridge is None and self._verify_rollback_scope is None, STATE)
            return self._read_baseline()

    def read_rollback(self, current_sha256, *, start_only=False):
        with self._action(('ready',)):
            scope = self._verify_rollback_scope
            if scope is None or self._baseline is not None or type(current_sha256) is not str:
                raise WindowError(STATE)
            require(type(start_only) is bool, STATE)
            require(scope() is True, AUTHORITY)
            agent = self._window.observe_rollback_agent()
            xray = self._window._main_unit()
            if start_only:
                require(agent['ActiveState'] == 'inactive', 'REBUILD_AGENT_EXCLUSION_UNPROVED')
                self._xray_pidfd = os.pidfd_open(int(xray['MainPID']))
                self._window.join_stopped(agent, xray)
            baseline = self._read_baseline(current_sha256=current_sha256, xray=xray)
            if start_only:
                if self._observe_start_scope is None:
                    raise WindowError(STATE)
                self._start_scope = self._observe_start_scope(xray, baseline)
            require(scope() is True, AUTHORITY)
            require(self._window.observe_rollback_agent() == agent)
            require(self._sample(xray=xray, main=baseline.main) == baseline, MAIN_DRIFT)
            self._rollback_agent, self._rollback_xray = agent, xray
            self._rollback_start_only = start_only
            return baseline

    def read_guarded(self):
        with self._action(('ready',)):
            observe = self._bridge_invocation
            if observe is None or self._guarded_before is not None:
                raise WindowError(STATE)
            agent = self._window._unit()
            require(agent['ActiveState'] == 'active' and self._window._cgroup_populated(), RUNTIME, check_id='runtime-agent')
            bridge_invocation, bridge = observe(), self._bridge_pin()
            baseline = self._read_baseline()
            require(self._window._unit() == agent and observe() == bridge_invocation
                    and self._bridge_pin() == bridge and self._window.read_main() == baseline.main, MAIN_DRIFT)
            self._original_agent = agent
            self._guarded_before = GuardedSnapshot(baseline, bridge, bridge_invocation, _generation(agent))
            return self._guarded_before

    def stop(self):
        with self._action(('ready',), 'quiet'):
            baseline = self._baseline
            if self._bridge is not None or baseline is None or self._rollback_start_only:
                raise WindowError(STATE)
            scope = self._verify_rollback_scope
            if scope is not None:
                agent, xray = self._rollback_agent, self._rollback_xray
                if agent is None or xray is None:
                    raise WindowError(STATE)
                require(scope() is True, AUTHORITY)
                require(self._window.observe_rollback_agent() == agent)
                require(self._sample(xray=xray, main=baseline.main) == baseline, MAIN_DRIFT)
                if agent['ActiveState'] == 'inactive':
                    self._window.join_stopped(agent, xray)
                    require(self._sample(xray=xray, main=baseline.main) == baseline, MAIN_DRIFT)
                    return
            self._window.quiesce()

    def stop_guarded(self, peer_ready):
        with self._action(('ready',)):
            require(self._guarded_before is not None and self._stop_peer is None and callable(peer_ready), STATE)
            self._stop_peer = peer_ready
            try:
                self._window.quiesce()
            except _StopDrift:
                require(not self._stop_handed_off, STATE)
                return False
            require(self._stop_handed_off, STATE)
            self._state = 'quiet'
            return True

    def capture(self, expected, target):
        with self._action(('quiet',), 'captured'):
            require(type(expected) is MainSnapshot and expected == self._baseline
                    and type(target) is bytes and 0 < len(target) <= MAX_MAIN, MAIN_DRIFT)
            self._window.require_quiet()
            fresh = self._sample(xray=self._window._xray)
            require(fresh.xray == expected.xray, RUNTIME, check_id='runtime-xray')
            if self._bridge is not None:
                self._check_bridge()
            if self._bridge is not None or self._verify_rollback_scope is not None:
                require(fresh == expected, MAIN_DRIFT)
            self._check_baseline_image(fresh.main)
            candidate = parse_json(target)
            live = parse_json(fresh.main.data)
            if self._agent_before is None:
                merged = _json_bytes(merge_clients(candidate, live, self._managed))
            else:
                merged = _json_bytes(merge_rollover_clients(candidate, live, self._managed,
                                     self._next_managed, self._agent_tag, self._primary, self._new_flow))
            same_clients = merged == _json_bytes(candidate)
            require(self._bridge is None or same_clients, MAIN_DRIFT)
            desired = target if same_clients else merged
            require(len(desired) <= MAX_MAIN, MAIN_DRIFT)
            self._prove_runtime('capture', fresh)
            if self._bridge is not None:
                self._check_bridge()
            self._publication = (MainPublication(fresh.main, desired) if self._agent_before is None else
                                 AgentMainPublication(fresh.main, desired, self._agent_before, self._agent_desired))
            return self._publication

    def publish(self, before, desired):
        with self._action(('captured',), 'published'):
            publication = self._publication
            if publication is None:
                raise WindowError(STATE)
            require(type(before) is MainImage and type(desired) is bytes
                    and (publication.before, publication.desired) == (before, desired), MAIN_DRIFT)
            if self._bridge is not None:
                self._check_bridge()
            if isinstance(publication, MainPublication):
                self._written = self._window.publish_main(before, desired)
                if self._bridge is not None or self._verify_rollback_scope is not None:
                    # The held path observer compares file ctime with the
                    # lower bound of the new process birth tick.
                    self._main_earliest_start = self._clock() + 2 / os.sysconf('SC_CLK_TCK')
            else:
                def validate_agent(data):
                    return config_transition(publication.agent_before.data, data, self._agent_tag,
                                             self._managed, self._next_managed) == (self._primary, self._new_flow)
                self._written, self._agent_written = self._window.publish_main(before, desired, agent=(
                    self._agent_path, publication.agent_before, publication.agent_desired,
                    self._validate_main, validate_agent, self._accept_agent_config))
                # The independent loaded-config proof rounds boot time down
                # to seconds and process birth down to a clock tick. Do not
                # dispatch a successor too soon to satisfy that stock proof.
                self._agent_earliest_start = self._clock() + 1 + 1 / os.sysconf('SC_CLK_TCK')
            return self._written

    def restart(self, timing=None):
        with self._action(('published',), 'restarted'):
            if self._main_earliest_start is not None:
                require(self._deadline is None or self._main_earliest_start < self._deadline, AUTHORITY)
                remaining = self._main_earliest_start - self._clock()
                if remaining > 0:
                    self._window._sleep(remaining)
                require(self._clock() >= self._main_earliest_start, AUTHORITY)
            self._window.require_quiet()
            started = self._clock() if timing is not None else 0.0
            try:
                self._run(list(RESTART), 25)
            except (OSError, subprocess.SubprocessError):
                raise WindowError('REBUILD_MAIN_RESTART_UNCONFIRMED') from None
            ready_start = self._clock() if timing is not None else 0.0
            self._window.join_xray_restart()
            current = self._sample(xray=self._window._xray, main=self._written)
            self._prove_runtime('restart', current)
            if timing is not None:
                timing.update(restartMs=round((ready_start - started) * 1000),
                              readinessMs=round((self._clock() - ready_start) * 1000))
            return current

    def start(self, *, peer_ready=None):
        start_only = self._rollback_start_only
        with self._action(('ready',) if start_only else ('restarted',), 'started'):
            require(callable(peer_ready) if start_only else peer_ready is None, STATE)
            self._start_peer = peer_ready
            if self._agent_earliest_start is not None:
                require(self._deadline is None or self._agent_earliest_start < self._deadline, AUTHORITY)
                remaining = self._agent_earliest_start - self._clock()
                if remaining > 0:
                    self._window._sleep(remaining)
                require(self._clock() >= self._agent_earliest_start, AUTHORITY)
            self._window.resume()
            if start_only:
                health_end = self._rollback_health_deadline
                require(health_end is not None and self._clock() < health_end, 'REBUILD_AGENT_START_UNCONFIRMED')
            elif self._verify_rollback_scope is not None:
                self._rollback_health_deadline = self._clock() + ROLLBACK_READY_SECONDS
            self._sample(xray=self._window._xray, main=self._expected_main())

    def reconcile(self):
        with self._action(('started',), 'reconciled'):
            if self._rollback_health_deadline is None:
                self._window.wait_reconciled()
            elif self._rollback_start_only:
                self._window.wait_reconciled(deadline=self._rollback_health_deadline)
                self._rollback_health_deadline = None  # Readiness passed. Use the held deadline for readback.
            else:
                self._window.wait_reconciled(timeout=self._rollback_health_deadline - self._clock())
            self._check_started()
            current = self._sample(xray=self._window._xray, main=self._expected_main())
            self._prove_runtime('reconcile', current)
            return current
