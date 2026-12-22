"""Finite TEST B Broadcast wire on the joined P PanelSession; no entrypoint.

Only the caller observes physical effects, versions at the opening, and snapshots.
Do not write the returned public DTOs or exceptions' terminal DTOs to evidence.
"""
import json
import math
import re
import time
from types import MappingProxyType

import vm_panel as panel
from vm_timing import scaled

BASE = '/panel/broadcast-updates'
CURRENT = BASE + '/current'
OID = re.compile(panel.OBJECT_ID).fullmatch
UUID = re.compile(panel.OPERATION_ID).fullmatch
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}').fullmatch
ACTIVE = frozenset(('queued', 'running'))
OUTCOMES = ACTIVE | {'succeeded', 'failed', 'unknown'}
ROWS = OUTCOMES | {'skipped', 'stopped', 'rolled-back'}
REASONS = frozenset((None, 'ALREADY_CURRENT', 'REBUILD_BUSY', 'CANARY_NOT_VERIFIED', 'NODE_INELIGIBLE',
    'IDENTITY_UNBOUND', 'UNSUPPORTED_LAYOUT', 'BASELINE_UNVERIFIED', 'RELEASE_UNAVAILABLE',
    'ASSET_INVALID', 'STAGE_FAILED', 'CANDIDATE_REJECTED', 'UPDATE_REVERTED', 'REMOTE_UNCONFIRMED',
    'ROLLBACK_UNCONFIRMED', 'LOCK_UNCONFIRMED', 'PANEL_INTERRUPTED', 'AFTER_FAILURE', 'SNAPSHOT_REVIEW_REQUIRED'))
POLL_LIMIT = 640
# Agent release tags and the version of the delivered cc-agent are different.
AGENT_RELEASE = '1.6.90'
AGENT_VERSION = '1.6.2'
NEXT = MappingProxyType({None: ('fault',), 'fault': ('xray',), 'xray': ('agent-upgrade', 'agent-current'),
                         'agent-upgrade': ('agent-current',), 'agent-current': ()})
OUTCOME_ERROR = MappingProxyType({'fault': 'FAULT_OUTCOME', 'xray': 'XRAY_OUTCOME',
                                   'agent-upgrade': 'AGENT_UPGRADE_OUTCOME', 'agent-current': 'AGENT_CURRENT_OUTCOME'})


class Hold(RuntimeError):
    """Fixed refusal text; ``terminal`` is the same-ID raw public DTO or None."""
    def __init__(self, code, terminal=None):
        super().__init__('SIMPLE_FORK_BROADCAST_' + code)
        self.terminal = terminal


def need(condition, code):
    if not condition:
        raise Hold(code)


def literal(matcher, value):
    return type(value) is str and matcher(value) is not None

def terminal_fields(row):
    """Closed, credential-free terminal fields for the guest serial receipt."""
    stage, status, reasons = (row.get(key) for key in ('phase', 'status', 'reasons'))
    need(row.get('kind') == 'managed-terminal' and literal(UUID, row.get('operationId')) and
         type(stage) is str and stage in OUTCOME_ERROR and type(status) is str and status in OUTCOMES - ACTIVE and
         type(reasons) in (list, tuple) and len(reasons) == (1 if stage == 'agent-current' else 2) and
         all(reason is None or type(reason) is str and reason in REASONS for reason in reasons), 'TERMINAL_FIELDS')
    return {'status': status, 'reasons': list(reasons)}


def dto(body):
    need(type(body) is dict and body.keys() == {'operation'}, 'ENVELOPE')
    op = body['operation']
    if op is None:
        return None
    need(type(op) is dict and op.keys() == {'operationId', 'kind', 'status', 'progress', 'rows'} and
         literal(UUID, op['operationId']) and op['kind'] in ('xray', 'agent') and
         type(op['status']) is str and op['status'] in OUTCOMES and
         type(op['progress']) is int and 0 <= op['progress'] <= 100 and
         (op['progress'] == 100) == (op['status'] == 'succeeded') and
         type(op['rows']) is list and 1 <= len(op['rows']) <= 2, 'DTO')
    used = set()
    for row in op['rows']:
        need(type(row) is dict and row.keys() == {'nodeId', 'nodeName', 'currentVersion', 'targetVersion', 'status', 'reason'} and
             literal(OID, row['nodeId']) and row['nodeId'] not in used and
             type(row['status']) is str and row['status'] in ROWS and
             (row['reason'] is None or type(row['reason']) is str and row['reason'] in REASONS) and
             (row['nodeName'] is None or type(row['nodeName']) is str and len(row['nodeName']) <= 120) and
             all(row[k] is None or literal(VERSION, row[k]) for k in ('targetVersion', 'currentVersion')), 'ROW')
        used.add(row['nodeId'])
    return op


def expected(stage, op):
    rows = op['rows']
    if stage == 'fault':
        canary, tail = rows
        # The stock updater preserves the exact preimage on UPDATE_REVERTED.
        # Independent native readback must still bind it to this run's opening.
        return (op['status'] == 'failed' and canary['status'] == 'rolled-back' and
                canary['reason'] == 'UPDATE_REVERTED' and canary['currentVersion'] not in (None, canary['targetVersion']) and
                tail['status'] == 'stopped' and tail['reason'] == 'AFTER_FAILURE' and tail['currentVersion'] is None)
    if stage == 'agent-current':
        row, = rows
        return (op['status'] == 'succeeded' and row['status'] == 'skipped' and
                row['reason'] == 'ALREADY_CURRENT' and row['currentVersion'] == AGENT_VERSION)
    version = '26.11.9' if stage == 'xray' else AGENT_VERSION
    # The product marks snapshot review as a succeeded row with a reason.
    return op['status'] == 'succeeded' and all(
        row['status'] == 'succeeded' and row['reason'] is None and row['currentVersion'] == version for row in rows)


class _BroadcastWire:
    def __init__(self, book, stage, end):
        self.book, self.end = book, end
        self.kind, self.target, self.nodes = book._plan[stage]
        self.request = {'kind': self.kind, 'nodeIds': list(self.nodes), 'canaryId': self.nodes[0],
                        'targetVersion': self.target}
        self.body = json.dumps(self.request, sort_keys=True, separators=(',', ':')).encode()
        self.phase = 'opening'
        self.operation_id = self.terminal = None
        self.pending = self.may_write = False
        self.polls = 0

    @staticmethod
    def route(method, path):
        return ((method == 'POST' and path == BASE) or
                (method == 'GET' and (path == CURRENT or
                 path.startswith(BASE + '/') and literal(UUID, path[len(BASE)+1:]))))

    def admit(self, method, path, expect, body):
        need(not self.pending and time.monotonic() < self.end, 'WIRE_PENDING_OR_EXPIRED')
        candidate = (method, path, expect, body)
        if self.phase in ('opening', 'closing'):
            allowed = candidate == ('GET', CURRENT, 200, None)
        elif self.phase == 'post':
            allowed = candidate == ('POST', BASE, 202, self.body)
        elif self.phase == 'poll':
            allowed = self.polls < POLL_LIMIT and candidate == ('GET', BASE+'/'+self.operation_id, 200, None)
        else:
            allowed = False
        need(allowed, 'WIRE_ADMISSION')
        self.pending = True
        self.may_write |= method == 'POST'
        self.polls += self.phase == 'poll'

    @staticmethod
    def unique_object(pairs):
        obj = dict(pairs)
        need(len(obj) == len(pairs), 'DUPLICATE_REPLY_KEY')
        return obj

    def bind(self, op, operation_id):
        need(op is not None and op['operationId'] == operation_id and op['kind'] == self.kind and
             tuple(row['nodeId'] for row in op['rows']) == self.nodes and
             all(row['targetVersion'] == self.target for row in op['rows']), 'OPERATION_BINDING')

    def accept(self, payload):
        need(time.monotonic() < self.end, 'WIRE_LATE_REPLY')
        op = dto(payload)
        if self.phase == 'opening':
            need(op == self.book._previous, 'CURRENT_OPENING')
            self.phase = 'post'
        elif self.phase == 'post':
            need(op is not None and op['status'] == 'queued' and op['progress'] == 0 and
                 op['operationId'] not in self.book._ids and all(
                     row['status'] == 'queued' and row['currentVersion'] is None and row['reason'] is None
                     for row in op['rows']), 'ORIGINAL_POST_ACK')
            self.bind(op, op['operationId'])
            self.operation_id = op['operationId']
            self.book._ids.add(self.operation_id)
            self.phase = 'poll'
        elif self.phase == 'poll':
            self.bind(op, self.operation_id)
            if op['status'] not in ACTIVE:
                self.terminal = op
                self.phase = 'unknown' if op['status'] == 'unknown' else 'closing'
        else:
            need(self.phase == 'closing' and op == self.terminal, 'CURRENT_SETTLEMENT')
            self.phase = 'done'
        self.pending = False


class _BroadcastBook:
    def __init__(self, session, portal, reserve):
        self._session = session
        pair = reserve, portal
        self._plan = MappingProxyType({'fault': ('xray', '26.11.8', pair), 'xray': ('xray', '26.11.9', pair),
            'agent-upgrade': ('agent', AGENT_RELEASE, pair), 'agent-current': ('agent', AGENT_RELEASE, (portal,))})
        self._ids = set()
        self._last = self._previous = None
        self._closed = False

    def run(self, stage, *, timeout):
        """Return the raw terminal operation in memory; never replay a POST.

        ``timeout`` is the caller's remaining wall budget in seconds, including
        POST and polling. Skip ``agent-upgrade`` only when its stock kit is not
        the old 1.5.1 kit. ``Hold.terminal`` can be projected before re-raising.
        """
        session = self._session
        left = session.check()
        need(type(stage) is str and stage in NEXT[self._last] and not self._closed and
             session._broadcast_owner is self and session._broadcast_wire is None and not session._unknown, 'WIRE_SCOPE')
        need(type(timeout) in (int, float) and 0 < timeout and
             (type(timeout) is int or math.isfinite(timeout)) and left > 0, 'TIMEOUT')
        end = time.monotonic() + min(timeout, left)
        wire = _BroadcastWire(self, stage, end)
        session._broadcast_wire = wire

        def remaining(cap):
            left = min(cap, session.check(), end-time.monotonic())
            need(left > 0, 'DEADLINE')
            return left

        def send(method, path, expect=200, body=None):
            session.request(method, path, expect=expect, json_body=body, timeout=remaining(scaled(15)))

        try:
            send('GET', CURRENT)
            send('POST', BASE, 202, wire.request)
            for _ in range(POLL_LIMIT):
                send('GET', BASE+'/'+wire.operation_id)
                if wire.terminal is not None:
                    break
                time.sleep(remaining(.5))
            else:
                raise Hold('POLL_BUDGET')
            if wire.phase == 'unknown':
                raise Hold('UNKNOWN_OPERATION', wire.terminal)
            send('GET', CURRENT)
            if not expected(stage, wire.terminal):
                raise Hold(OUTCOME_ERROR[stage], wire.terminal)
            self._last, self._previous = stage, json.loads(json.dumps(wire.terminal))
            return wire.terminal
        except panel._ExerciseRefusal as exc:
            code = 'HTTP_STATUS' if str(exc) == 'PANEL_EXERCISE_HTTP_STATUS' else 'WIRE_REPLY'
            raise Hold(code, wire.terminal) from None
        except Hold as exc:
            exc.terminal = wire.terminal
            raise
        finally:
            if wire.may_write and wire.phase != 'done':
                session._unknown = True
            self._closed |= self._last != stage
            session._broadcast_wire = None


def bind_broadcast(session, *, portal, reserve):
    """Bind once to baseline P/R2 ObjectIds on the original TEST session."""
    need(type(session) is panel.PanelSession, 'OWNER')
    session.check()
    need(literal(OID, portal) and literal(OID, reserve) and portal != reserve, 'ROSTER')
    need(not session._unknown and not session._setup_identity and not session._onboarding_wizard and
         session._broadcast_owner is None and session._broadcast_wire is None, 'WIRE_SCOPE')
    book = _BroadcastBook(session, portal, reserve)
    session._broadcast_owner = book
    return book
