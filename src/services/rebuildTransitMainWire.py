"""One held HostMainSession over an authenticated, lockstep NDJSON channel.

The embedding caller owns peer authentication, durable intent and artifact
pins. No CLI, connection establishment, replay, or compensation lives here.
"""
import base64
from contextlib import ExitStack
import hashlib
import hmac
import json
import math
import os
import re
import select
from threading import Lock
import time

from rebuildTransitMainWindow import (MAIN_DRIFT, MAX_AGENT_CONFIG, MAX_MAIN, RECONCILE_CHECKS, RECONCILE_UNPROVED, TAG,
                                      ManagerScopeError, WindowError, require)

REQUEST = 'REBUILD_MAIN_WIRE_REQUEST'
PHASE = 'REBUILD_MAIN_WIRE_PHASE'
EOF = 'REBUILD_MAIN_WIRE_EOF'
LIMIT = 'REBUILD_MAIN_WIRE_LIMIT'
SETTLEMENT = 'REBUILD_MAIN_WIRE_SETTLEMENT'
UNKNOWN = 'REBUILD_MAIN_WIRE_UNCONFIRMED'
STOP_NO_EFFECT = 'REBUILD_MAIN_STOP_NO_EFFECT'
_RUNTIME = 'REBUILD_MAIN_RUNTIME_UNPROVED'
# Exact allowlist: do not let an injected WindowError, manager output, path,
# request data, or an unexpected exception message escape on a refusal.
_REASONS = frozenset({
    REQUEST, PHASE, EOF, LIMIT, SETTLEMENT, MAIN_DRIFT,
    'REBUILD_DIRECT_RECEIPT_UNPROVED', 'REBUILD_DIRECT_RECEIPT_LAYOUT_UNSUPPORTED',
    'REBUILD_DIRECT_RECEIPT_REQUIRES_NETWORK', 'REBUILD_DIRECT_RECEIPT_MAIN_DRIFT',
    'REBUILD_DIRECT_RECEIPT_WRITER_EXCLUSION_UNPROVED', 'REBUILD_DIRECT_RECEIPT_FINAL_UNPROVED',
    'REBUILD_DIRECT_RECEIPT_WRITE_UNCONFIRMED',
    'REBUILD_MAIN_LOCK_UNPROVED', 'REBUILD_MAIN_AUTHORITY_UNPROVED',
    _RUNTIME, 'REBUILD_MAIN_SESSION_STATE',
    'REBUILD_MAIN_PUBLICATION_UNCONFIRMED', 'REBUILD_MAIN_RESTART_UNCONFIRMED',
    'REBUILD_AGENT_EXCLUSION_UNPROVED', 'REBUILD_AGENT_MANAGED_PROFILE_UNPROVED',
    'REBUILD_AGENT_WINDOW_STATE', 'REBUILD_AGENT_STOP_UNCONFIRMED',
    'REBUILD_AGENT_START_UNCONFIRMED', RECONCILE_UNPROVED,
})
_FIELDS = {
    'read': (), 'stop': (), 'capture': ('target',),
    'publish': ('beforeSha256', 'desiredSha256'),
    'restart': (), 'start': (), 'reconcile': (), 'verify': (),
    'hold': (), 'check': (), 'discard-read': (), 'release': (),
}
_DIRECT_CHECKS = frozenset({
    'install-owner', 'runtime-boot', 'profile-pin', 'ppp-observer', 'runtime-sample', 'runtime-epoch',
    'unit-dependencies', 'bridge-unit', 'framework-files', 'kernel-policy', 'live-sockets', 'receipt-boundary',
})
_RUNTIME_CHECKS = frozenset({
    'runtime-deadline', 'runtime-snapshot', 'runtime-routes', 'runtime-plan', 'runtime-proof-file',
    'runtime-unit', 'runtime-pid', 'runtime-process', 'runtime-listener', 'runtime-proof-exec',
    'runtime-proof-reply', 'runtime-resample', 'runtime-xray', 'runtime-agent',
    'runtime-plan-size', 'runtime-proof-input', 'runtime-proof-api', 'runtime-proof-route', 'runtime-proof-users',
})
_SHA256 = re.compile(r'[0-9a-f]{64}')
_UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
_NODE_ID = re.compile(r'[0-9a-f]{24}')
_STEP = re.compile(r'step-([1-9][0-9]{0,2})')
_CUTOVER_STEP = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}')
_AUTHORITY = 'REBUILD_MAIN_AUTHORITY_UNPROVED'
_HOLD_CHECKS = frozenset(('machine-id', 'agent-config', 'agent-runtime', 'authority-pin', 'loaded-agent'))
_MANAGER_CHECKS = frozenset({
    'list-jobs', 'active-invocations', 'shutdown.target:ActiveState',
    *(f'{unit}:{field}' for unit in ('cc-agent.service', 'xray.service') for field in (
        'RequiredBy RequisiteOf BoundBy UpheldBy ConsistsOf TriggeredBy PropagatesStopTo PropagatesReloadTo '
        'StopPropagatedFrom OnSuccess OnFailure StopWhenUnneeded RefuseManualStop RefuseManualStart Requires '
        'BindsTo Wants Conflicts ConflictedBy ActiveState PartOf Triggers Upholds Requisite UnitFile UnitLayout').split()),
})
_SCOPE_FIELDS = ('scope', 'operationId', 'fenceId', 'planDigest', 'nodeId')
_SMALL_FRAME = 1024  # including LF
_B64_MAX = 4 * ((MAX_MAIN + 2) // 3)
_AGENT_B64_MAX = 4 * ((MAX_AGENT_CONFIG + 2) // 3)
_CAPTURE_FRAME = _B64_MAX + _SMALL_FRAME
_MAX_REPLY = 2 * _B64_MAX + _SMALL_FRAME
_CHUNK = 65536


def _json(value):
    return json.dumps(value, separators=(',', ':'), allow_nan=False).encode('ascii')


def _b64(data):
    return base64.b64encode(data).decode('ascii')


def _image(image):
    return {'data': _b64(image.data), 'metadata': list(image.metadata),
            'generation': [str(part) for part in image.generation]}


def _snapshot(snapshot):
    return {**_published(snapshot.main, snapshot.agent_config), 'xray': list(snapshot.xray)}


def _guarded_snapshot(snapshot):
    bridge = snapshot.bridge
    return {**_snapshot(snapshot.main), 'agent': list(snapshot.agent),
            'bridge': {'sha256': bridge.sha256, 'metadata': list(bridge.metadata),
                       'generation': [str(part) for part in bridge.generation],
                       'invocationId': snapshot.bridge_invocation}}


def _stop_before_sha(snapshot, reply):
    bridge = reply['bridge']
    main_sha = hashlib.sha256(snapshot.main.main.data).hexdigest()
    return hashlib.sha256(_json(['rebuild-main-stop-before-v1',
                                 [main_sha, reply['metadata'], reply['generation'], reply['xray']],
                                 [bridge[key] for key in ('sha256', 'metadata', 'generation', 'invocationId')],
                                 reply['agent']])).hexdigest()


def _scope_binding(scoped_stop):
    require(type(scoped_stop) is dict and scoped_stop.keys() == set(_SCOPE_FIELDS), REQUEST)
    operands = tuple(scoped_stop[field] for field in _SCOPE_FIELDS)
    require(all(type(value) is str and pattern.fullmatch(value) for pattern, value in
                zip((_UUID, _UUID, _UUID, _SHA256, _NODE_ID), operands, strict=True)), REQUEST)
    return operands


def _rollback_pins(steps):
    require(type(steps) is list and 0 < len(steps) <= 128, REQUEST)
    pins = {}
    fields = {'stepId', 'currentSha256', 'targetSha256'}
    for step in steps:
        if type(step) is not dict or step.keys() not in (fields, fields | {'startOnly'}):
            raise WindowError(REQUEST)
        step_id, current, target = step['stepId'], step['currentSha256'], step['targetSha256']
        start_only = 'startOnly' in step
        require(type(step_id) is str and _CUTOVER_STEP.fullmatch(step_id) and step_id not in pins
                and all(type(digest) is str and _SHA256.fullmatch(digest) for digest in (current, target))
                and (not start_only or step['startOnly'] is True and current == target), REQUEST)
        pins[step_id] = (current, target, start_only)
    return tuple(pins.items())


def _published(main, agent):
    image = _image(main)
    if agent is not None:
        image['agentConfig'] = {'sha256': agent.sha256, 'metadata': list(agent.metadata),
                                'generation': [str(part) for part in agent.generation]}
    return image


def _pairs(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), REQUEST)
    return result


def _reject_number(_):
    # All admitted request values are strings.
    raise WindowError(REQUEST)


def _request(line, expected, rollover=False, scoped_stop=False, rollback_only=False):
    try:
        obj = json.loads(line.decode('utf-8'), object_pairs_hook=_pairs,
                         parse_int=_reject_number, parse_float=_reject_number, parse_constant=_reject_number)
    except (ValueError, RecursionError):
        raise WindowError(REQUEST) from None
    if type(obj) is not dict or type(action := obj.get('action')) is not str or action not in _FIELDS:
        raise WindowError(REQUEST)
    fields = _FIELDS[action]
    if rollover and action == 'read':
        fields = ('agentConfigTag', 'agentConfigBeforeSha256', 'agentConfigTarget')
    if scoped_stop and action in ('read', 'stop'):
        fields = ('stepId', 'direction') if action == 'read' else ('beforeSha256',)
    if rollback_only and action == 'read':
        fields = ('stepId', 'direction')
    require(obj.keys() == {'action', *fields} and all(type(obj[key]) is str for key in fields), REQUEST)
    require(action in expected, PHASE)
    return obj


def _target(value, limit=MAX_MAIN):
    require(len(value) <= 4 * ((limit + 2) // 3), LIMIT)
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise WindowError(REQUEST) from None
    require(len(data) <= limit, LIMIT)
    require(data and _b64(data) == value, REQUEST)
    return data


def _digest_matches(supplied, data):
    return hmac.compare_digest(supplied, hashlib.sha256(data).hexdigest())


class _TransportLost(Exception):
    """No further output is safe (expired deadline or broken transport)."""


class _Channel:
    def __init__(self, read_fd, write_fd, deadline, rollover=False, scoped_stop=False, rollback_only=False):
        self.read_fd = read_fd
        self.write_fd = write_fd
        self.deadline = deadline
        self.rollover = rollover
        self.scoped_stop = scoped_stop
        self.rollback_only = rollback_only
        self.reader = select.poll()
        self.reader.register(read_fd, select.POLLIN)
        self.writer = select.poll()
        self.writer.register(write_fd, select.POLLOUT)

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise _TransportLost()
        return remaining

    def _wait(self, poller):
        # Round up for poll(2), then enforce strict monotonic < on wakeup.
        try:
            while not poller.poll(math.ceil(1000 * min(1.0, self.remaining()))):
                pass
        except OSError:
            raise _TransportLost() from None
        self.remaining()

    def _read(self, size):
        try:
            return os.read(self.read_fd, size)
        except BlockingIOError:
            return None
        except OSError:
            raise _TransportLost() from None

    def _read_wait(self, size):
        while True:
            self._wait(self.reader)
            data = self._read(size)
            if data is not None:
                return data

    def _peer_waiting(self):
        self.remaining()
        pending = self._read(1)
        require(pending != b'', EOF)
        require(pending is None, PHASE)
        self.remaining()

    def request(self, *actions):
        limit = _CAPTURE_FRAME if actions == ('capture',) else _SMALL_FRAME
        if self.rollover and 'read' in actions:
            limit += _AGENT_B64_MAX
        line = bytearray()
        while len(line) < limit:
            chunk = self._read_wait(min(_CHUNK, limit - len(line)))
            require(chunk, EOF)
            end = chunk.find(b'\n')
            if end < 0:
                line.extend(chunk)
                continue
            require(end == len(chunk) - 1, PHASE)
            line.extend(chunk[:end])
            result = _request(line, actions, self.rollover, self.scoped_stop, self.rollback_only)
            # The caller must wait for this phase's reply, including verify.
            # Check already available bytes/EOF before dispatch, without waiting.
            self._peer_waiting()
            return result
        raise WindowError(LIMIT)

    def send(self, reply):
        self.remaining()
        data = memoryview(_json(reply) + b'\n')
        require(len(data) <= _MAX_REPLY + (2 * _AGENT_B64_MAX if self.rollover else 0), LIMIT)
        while data:
            self._wait(self.writer)
            try:
                size = os.write(self.write_fd, data)
            except BlockingIOError:
                continue
            except OSError:
                raise _TransportLost() from None
            if not size:
                raise _TransportLost()
            data = data[size:]
        self.remaining()

    def ok(self, value=None, restart_timing=None):
        self._peer_waiting()
        reply = {'ok': True, 'value': value}
        if restart_timing is not None:
            reply['restartTiming'] = restart_timing
        self.send(reply)

    def terminal_eof(self):
        require(self._read_wait(1) == b'', PHASE)
        self.remaining()


class HostMainWire:
    """Single-use receiver. Call serve(read_fd, write_fd, deadline=...) once.

    FDs are exclusively borrowed raw pipes/stream descriptors (no buffered
    peers on this side). The embedder closes them and propagates the returned
    exit status. The single absolute time.monotonic() deadline is supplied to
    session_factory(deadline) and all optional hooks. The trusted factory and
    runner must clip native waits; the receiver cannot safely interrupt
    synchronous host work, but never acknowledges a late result. Read and
    capture hooks take (session, observation, deadline) and must return True
    before stop or publish respectively. Settlement hooks take (MainSnapshot,
    deadline), must return True, and are followed by a fresh exact read on
    the original held session before acknowledgement.

    Requests/replies are one UTF-8 JSON object per LF-terminated line. Request
    keys are action only, except capture adds target (canonical base64) and
    publish adds beforeSha256 and desiredSha256 (lowercase hex). Capture yields
    {before: MainImage wire object, desired: base64}. The panel must authenticate
    and reopen the bound artifacts and hash their exact plaintext: before is
    compact JSON with keys data, metadata, generation in that order (no LF),
    and desired is raw MAIN bytes. Hashes only select the captured pair in this
    live session; the native publication still checks the exact file preimage.
    Read/restart/reconcile/verify yield snapshots with an extra xray pair;
    publish yields a MainImage, and stop/start yield null. Generation integers
    are decimal strings. The caller must wait for each acknowledgement before
    sending the next request, then close its input only after verify's reply.
    In a trusted held rollover only, read adds agentConfigTag,
    agentConfigBeforeSha256 and agentConfigTarget. Capture adds the full agent
    preimage under before.agentConfig and wraps desired as {data,agentConfig}
    (two base64 strings). Publish hashes those exact compact JSON objects in
    key order; snapshots and publish ACKs carry only the agent config pin.
    Only terminal input EOF followed by successful session disposal returns 0.
    A generic refusal or missing acknowledgement provides no effect proof.
    The trusted scoped_stop binding selects the distinct held STOP contract
    documented in docs/development/rebuild-ordinary-scoped-activation.md.
    A held rollback_only wire instead takes an ordered rollback_steps roster.
    Each read supplies stepId and direction='rollback'. The read joins the
    pinned current raw MAIN and capture must produce the pinned target bytes.
    A row with startOnly:true and equal current and target digests instead
    takes only start, reconcile and verify after the opening read. Both
    settlement replies must match that read. The read and verify hooks run
    under the same flock in either lane.
    """

    def __init__(self, session_factory, *, on_read=None, on_capture=None, on_reconcile=None, on_verify=None, on_discard=None,
                 rollover=False, scoped_stop=None, rollback_steps=None, preview_only=False, restart_timing=False):
        self._factory = session_factory
        self._on_read = on_read
        self._on_capture = on_capture
        self._on_reconcile = on_reconcile
        self._on_verify = on_verify
        self._on_discard = on_discard
        self._rollover = rollover
        require(scoped_stop is None or not rollover, REQUEST)
        self._scope = None if scoped_stop is None else _scope_binding(scoped_stop)
        require(type(preview_only) is bool and (not preview_only or self._scope is not None and rollback_steps is None), REQUEST)
        self._preview_only = preview_only
        self._restart_timing = restart_timing
        self._opening = False
        require(rollback_steps is None or not rollover, REQUEST)
        self._rollback = None if rollback_steps is None else _rollback_pins(rollback_steps)
        require(self._scope is None or self._rollback is None or all(not pin[2] for _, pin in self._rollback), REQUEST)
        self._admission = Lock()

    def _settle(self, channel, session, callback, snapshot):
        channel.remaining()
        if callback is not None:
            channel._peer_waiting()
            require(callback(snapshot, channel.deadline) is True, SETTLEMENT)
            channel.remaining()
            require(session.read() == snapshot, MAIN_DRIFT)
        channel.ok(_snapshot(snapshot))

    def _exchange(self, channel, session, *, held=False, first=None, rollback=None):
        if self._rollover:
            if first is None:
                raise WindowError(PHASE)
            tag, digest = first['agentConfigTag'], first['agentConfigBeforeSha256']
            require(TAG.fullmatch(tag) and _SHA256.fullmatch(digest), REQUEST)
            session.configure_agent_config(tag, digest, _target(first['agentConfigTarget'], MAX_AGENT_CONFIG))
        before_sha = None
        start_only = rollback is not None and rollback[2]
        if self._scope is not None:
            guarded = session.read_guarded()
            baseline = guarded.main
            if rollback is not None:
                require(_digest_matches(rollback[0], baseline.main.data), MAIN_DRIFT)
            snapshot = _guarded_snapshot(guarded)
            before_sha = _stop_before_sha(guarded, snapshot)
        else:
            baseline = session.read() if rollback is None else session.read_rollback(rollback[0], start_only=start_only)
            snapshot = _snapshot(baseline)
        if self._on_read is not None:
            require(self._on_read(session, baseline, channel.deadline) is True, SETTLEMENT)
        channel.ok(snapshot)
        del snapshot

        if start_only:
            channel.request('start')
            session.start(peer_ready=channel._peer_waiting)
            channel.ok()
            return self._finish_step(channel, session, held=held, unchanged=baseline)

        first = channel.request('stop', 'discard-read') if held else channel.request('stop')
        if first['action'] == 'discard-read':
            self._discard(channel, session)
            return False
        if before_sha is not None:
            supplied = first['beforeSha256']
            require(_SHA256.fullmatch(supplied), REQUEST)
            if not hmac.compare_digest(supplied, before_sha):
                self._discard(channel, session)
                return supplied
            stopped = session.stop_guarded(channel._peer_waiting)
            if stopped is False:
                self._discard(channel, session)
                return supplied
            require(stopped is True, SETTLEMENT)
        else:
            session.stop()
        channel.ok()

        target = _target(channel.request('capture')['target'])
        channel.remaining()
        if rollback is not None:
            require(_digest_matches(rollback[1], target), MAIN_DRIFT)
        capture = session.capture(baseline, target)
        if rollback is not None:
            require(capture.desired == target, MAIN_DRIFT)
        if self._on_capture is not None:
            require(self._on_capture(session, capture, channel.deadline) is True, SETTLEMENT)
        del baseline, target
        before = _image(capture.before)
        desired = _b64(capture.desired)
        if self._rollover:
            before['agentConfig'] = _image(capture.agent_before)
            desired = {'data': desired, 'agentConfig': _b64(capture.agent_desired)}
        channel.ok({'before': before, 'desired': desired})

        request = channel.request('publish')
        before_hash, desired_hash = request['beforeSha256'], request['desiredSha256']
        require(_SHA256.fullmatch(before_hash) and _SHA256.fullmatch(desired_hash), REQUEST)
        desired_bytes = _json(desired) if self._rollover else capture.desired
        require(_digest_matches(before_hash, _json(before)) and _digest_matches(desired_hash, desired_bytes), MAIN_DRIFT)
        channel.remaining()
        written = session.publish(capture.before, capture.desired)
        channel.ok(_published(written, session.agent_config_pin if self._rollover else None))
        del before, capture, desired, desired_bytes, first

        channel.request('restart')
        if self._restart_timing:
            timing = {}
            channel.ok(_snapshot(session.restart(timing=timing)), restart_timing=timing)
        else:
            channel.ok(_snapshot(session.restart()))
        channel.request('start')
        session.start()
        channel.ok()
        return self._finish_step(channel, session, held=held)

    def _finish_step(self, channel, session, *, held, unchanged=None):
        channel.request('reconcile')
        reconciled = session.reconcile()
        require(unchanged is None or reconciled == unchanged, MAIN_DRIFT)
        self._settle(channel, session, self._on_reconcile, reconciled)
        channel.request('verify')
        verified = session.read()
        require(verified == reconciled, MAIN_DRIFT)
        self._settle(channel, session, self._on_verify, verified)
        if not held:
            channel.terminal_eof()
        return True

    def _discard(self, channel, session):
        if self._on_discard is not None:
            channel.remaining()
            require(self._on_discard(session, channel.deadline) is True, SETTLEMENT)

    def _held_exchange(self, channel, lock_factory, verify_hold):
        channel.request('hold')
        with lock_factory() as flock:
            def confirm():
                channel.remaining()
                flock.check()
                require(verify_hold(channel.deadline) is True, 'REBUILD_MAIN_AUTHORITY_UNPROVED')
                flock.check()
                channel.remaining()

            self._opening = True
            confirm()
            if self._preview_only:
                # Prove the current baseline under this flock. Discard any
                # DIRECT capture in memory, never export a writable snapshot.
                with self._factory(channel.deadline, flock) as session:
                    baseline = session.read_guarded().main
                    if self._on_read is not None:
                        require(self._on_read(session, baseline, channel.deadline) is True, SETTLEMENT)
                    self._discard(channel, session)
                confirm()
            self._opening = False
            channel.ok()
            steps = 0
            bound_steps = set()
            while True:
                request = channel.request('release') if self._preview_only else channel.request('read', 'check', 'release')
                action = request['action']
                confirm()
                if action == 'read':
                    steps += 1
                    require(steps <= 256, LIMIT)
                    step = ()
                    rollback = None
                    if self._rollback is not None:
                        require(steps <= len(self._rollback), PHASE)
                        step_id, rollback = self._rollback[steps - 1]
                        require(request['direction'] == 'rollback' and request['stepId'] == step_id, PHASE)
                    if self._scope is not None:
                        step = request['stepId'], request['direction']
                        match = _STEP.fullmatch(step[0])
                        require(match and int(match[1]) <= 128 and step[1] in ('forward', 'rollback'), REQUEST)
                        require(step not in bound_steps, PHASE)
                        bound_steps.add(step)
                    # The original flock survives step cleanup, later steps,
                    # journal ACK, graph COMMIT and exact panel readback.
                    with self._factory(channel.deadline, flock) as session:
                        complete = self._exchange(channel, session, held=True, first=request, rollback=rollback)
                    confirm()
                    if type(complete) is str and self._scope is not None:
                        # A scoped refusal exists only after the read session
                        # disposes and the original operation hold rejoins.
                        binding = hashlib.sha256(_json(['rebuild-main-stop-no-effect-v1',
                                                         *self._scope, *step, complete])).hexdigest()
                        channel._peer_waiting()
                        channel.send({'ok': False, 'reason': STOP_NO_EFFECT, 'bindingSha256': binding})
                    elif complete is False:
                        channel.ok()
                    continue
                channel.ok()
                if action == 'release':
                    # A release reply is only intent. Clean EOF and exit zero
                    # after the original FD closes is the release receipt.
                    channel.terminal_eof()
                    confirm()
                    return

    def serve_held(self, read_fd, write_fd, *, deadline, lock_factory, verify_hold):
        """Serve one operation; the trusted factory takes (deadline, flock).

        Hold before the first read; check at idle between completed steps;
        discard-read is available only before stop. Explicit release, then
        EOF/exit zero, is the sole success path. Any interrupted step revokes
        this transport; there is no automatic compensation or new holder.
        """
        return self._serve(read_fd, write_fd, deadline, lock_factory, verify_hold)

    def serve(self, read_fd, write_fd, *, deadline):
        return self._serve(read_fd, write_fd, deadline, None, None)

    def _serve(self, read_fd, write_fd, deadline, lock_factory, verify_hold):
        if not self._admission.acquire(blocking=False):  # deliberately never reopened
            return 1
        try:
            if not math.isfinite(deadline) or (lock_factory is None and
                    (self._rollover or self._scope is not None or self._rollback is not None)):
                return 1
            with ExitStack() as restore:
                for fd in dict.fromkeys((read_fd, write_fd)):
                    if os.get_blocking(fd):
                        os.set_blocking(fd, False)
                        restore.callback(os.set_blocking, fd, True)
                channel = _Channel(read_fd, write_fd, deadline, self._rollover, self._scope is not None,
                                   self._rollback is not None)
                try:
                    if lock_factory is None:
                        channel.request('read')
                        with self._factory(deadline) as session:
                            channel.remaining()
                            self._exchange(channel, session)
                    else:
                        self._held_exchange(channel, lock_factory, verify_hold)
                except _TransportLost:
                    return 1
                except Exception as error:
                    # A terminal diagnostic, including after STOP, cannot
                    # certify no effect. Only the bound receipt in the held
                    # exchange can do so; every exception here still exits 1.
                    code = error.code if isinstance(error, WindowError) else None
                    refusal = {'ok': False, 'reason': code if type(code) is str and code in _REASONS else UNKNOWN}
                    if isinstance(error, ManagerScopeError) and (self._scope is None or self._opening):
                        checks = error.checks
                        if (refusal['reason'] == _AUTHORITY and type(checks) is list and 0 < len(checks) <= len(_MANAGER_CHECKS)
                                and all(type(item) is str and item in _MANAGER_CHECKS for item in checks)):
                            refusal['checks'] = checks
                    elif type(error) is WindowError:
                        allowed = {RECONCILE_UNPROVED: RECONCILE_CHECKS,
                                   _AUTHORITY: _HOLD_CHECKS if self._scope is not None and self._opening else (),
                                   _RUNTIME: _RUNTIME_CHECKS if self._scope is not None else (),
                                   'REBUILD_DIRECT_RECEIPT_UNPROVED': _DIRECT_CHECKS}.get(refusal['reason'], ())
                        check = error.check_id
                        if type(check) is str and check in allowed:
                            refusal['checkId'] = check
                    channel.send(refusal)
                    return 1
            channel.remaining()
            return 0
        except Exception:
            # Broken/refused output or local disposal failure is not completion.
            return 1
