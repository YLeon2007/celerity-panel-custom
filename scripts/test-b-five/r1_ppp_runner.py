"""Join R1's read-only PPP window from the original TEST-only caller on P.

Consume an independently pinned r1_ppp.py and R1 boot/DMI from the live
five-guest admission. The caller continues to own product work and receipts.

Install path (not run here): adapt relay_vm.provision from the retained
c3-1661-pinned-link-testb to the R1-only seed, with daemon auto-start blocked;
check the guest /dev/ppp open and stock manager before touching the panel.
Use the stock /panel/rebuild/relays/:id/l2tp/admission/{probe,verify,confirm}
and /panel/rebuild/relays/:id/l2tp/install against R1. Connect a separately
owned stock LAC/IPsec TEST client over the private fabric; do not install
the LAC into the R1 LNS unit or expose a host /dev/ppp to any guest.
"""
from vm_timing import embed, scaled
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
from math import floor
import os
import re
import select
import shlex
import subprocess as sp
import time
from uuid import uuid4

import r1_ppp as ppp
from vm_guest import ENV, ssh_argv


def bounded_window_seconds(remaining):
    """Fit the window to both existing absolute budget and guest input limit."""
    return min(floor(remaining), scaled(ppp.MAX_SECONDS))


def ssh_command(source, pin, nonce, boot, dmi, iface, seconds):
    ppp.inputs(nonce, boot, dmi, iface, seconds)
    ppp.need(0 < len(source) <= 32768 and hashlib.sha256(source).hexdigest() == pin, 'PPP_SOURCE_PIN')
    guest = embed(f'exec(compile({source!r}, "r1_ppp.py", "exec"))'.encode()).decode('utf-8')
    payload = shlex.join(['/usr/bin/env', f'TCG_SLOWDOWN={scaled(1)}', '/usr/bin/python3', '-IBu', '-c', guest,
                          nonce, boot, dmi, iface, str(seconds)])
    return [*ssh_argv('R1'), 'exec ' + payload]


class Checkpoints:
    """One joined channel and original wait; a lost ACK is not replayed."""

    def __init__(self, proc, gate, nonce, boot, dmi, iface, deadline, labels, source_pin):
        self._proc = proc
        self._gate = gate
        self._deadline = deadline
        self._guest = dict(nonce=nonce, role='R1', boot=boot, dmi=dmi)
        self._iface = iface
        self._labels = labels
        self._source_pin = source_pin
        self._rows = []
        self._failed = False
        self._buf = bytearray()
        self._intent = time.monotonic_ns()
        self._exit = None
        self._joined_ns = None

    def _limit(self):
        remaining = self._deadline-time.monotonic()
        ppp.need(remaining > 0, 'PPP_CALLER_TIMEOUT')
        return remaining

    def _line(self, deadline=None):
        end = min(self._deadline, time.monotonic()+scaled(35))
        if deadline is not None:
            end = min(end, deadline)
        while b'\n' not in self._buf:
            self._gate()
            remaining = end-time.monotonic()
            ppp.need(remaining > 0, 'PPP_CALLER_TIMEOUT')
            if not select.select([self._proc.stdout], [], [], min(remaining, .25))[0]:
                continue
            chunk = os.read(self._proc.stdout.fileno(), ppp.MAX_FRAME+1-len(self._buf))
            ppp.need(chunk, 'PPP_SSH_EOF')
            self._buf.extend(chunk)
            ppp.need(len(self._buf) <= ppp.MAX_FRAME, 'PPP_SSH_FRAME_LIMIT')
        if deadline is not None:
            ppp.need(time.monotonic() < end, 'PPP_CALLER_TIMEOUT')
        line, rest = self._buf.split(b'\n', 1)
        self._buf = rest
        return line

    def _checkpoint(self, label, action=None, deadline=None):
        self._gate()
        before = time.monotonic_ns()
        if action is not None:
            if deadline is not None:
                left = min(deadline,self._deadline)-time.monotonic()
                ppp.need(left > 0 and select.select([], [self._proc.stdin], [], left)[1], 'PPP_CALLER_TIMEOUT')
                ppp.need(time.monotonic() < min(deadline,self._deadline), 'PPP_CALLER_TIMEOUT')
            written = self._proc.stdin.write(action)
            if deadline is not None:
                ppp.need(written == len(action), 'PPP_SSH_FRAME')
        try:
            row = json.loads(self._line() if deadline is None else self._line(deadline))
        except (ValueError, UnicodeError):
            raise ppp.Hold('PPP_SSH_FRAME') from None
        now = time.monotonic_ns()
        ppp.need(type(row) is dict and row.get('nonce') == self._guest['nonce'], 'PPP_SSH_CHALLENGE')
        if row.get('kind') == 'hold':
            reason = row.get('reason')
            ppp.need(type(reason) is str and re.fullmatch(r'PPP_[A-Z0-9_]{1,70}', reason), 'PPP_SSH_FRAME')
            projection = {k:v for k,v in row.items() if k not in ('kind','nonce','reason')}
            if reason == 'PPP_OBSERVATION_INVALID':
                ppp.need(ppp.valid_observer_error(projection), 'PPP_SSH_FRAME')
                raise ppp.ObserverHold(reason, {'phase':label, **projection})
            ppp.need(not projection, 'PPP_SSH_FRAME')
            raise ppp.Hold(reason)
        ppp.need(set(row) == set(self._guest) | {'kind', 'label', 'guestNs', 'identity'} and
                 row['kind'] == 'checkpoint' and row['label'] == label and
                 all(row[k] == v for k, v in self._guest.items()) and type(row['guestNs']) is int and
                 row['guestNs'] > (self._rows[-1]['guestNs'] if self._rows else 0), 'PPP_SSH_CHECKPOINT')
        validate_identity(row['identity'], self._iface)
        if self._rows:
            ppp.assert_same(self._rows[0]['identity'], row['identity'])
        self._gate()
        if deadline is not None:
            ppp.need(time.monotonic() < min(deadline,self._deadline), 'PPP_CALLER_TIMEOUT')
        row = {**row, 'callerBeforeNs': before, 'callerAfterNs': now}
        self._rows.append(row)
        return deepcopy(row)

    def checkpoint(self, label, *, deadline=None):
        i = len(self._rows)-1
        ppp.need(self._exit is None and not self._failed and 0 <= i < len(self._labels) and self._labels[i] == label,
                 'PPP_CALLER_LABEL')
        self._failed = True  # Poison the window on a lost or refused ACK, even if the caller catches it.
        row = self._checkpoint(label, b'MARK '+label.encode()+b'\n', **(
            {'deadline':deadline} if deadline is not None else {}))
        self._failed = False
        return row

    def close(self, *, cleanup=None):
        ppp.need(self._exit is None and not self._failed and len(self._rows) == len(self._labels)+1,
                 'PPP_CALLER_INCOMPLETE')
        if cleanup is None:
            self._checkpoint('closing', b'CLOSE\n')
            status = self._proc.wait(timeout=self._limit())
        else:
            end = min(self._deadline, cleanup.end)
            self._checkpoint('closing', b'CLOSE\n', deadline=end)
            status = self._proc.wait(timeout=cleanup.left(self._limit()))
            # A descendant holding the pipe can survive its creator's wait.
            left = cleanup.left(self._limit())
            ppp.need(status == 0 and not self._buf and left > 0 and
                     select.select([self._proc.stdout], [], [], left)[0] and
                     time.monotonic() < end, 'PPP_SSH_EXIT')
        ppp.need(status == 0 and not self._buf and not os.read(self._proc.stdout.fileno(), 1), 'PPP_SSH_EXIT')
        self._gate()
        if cleanup is not None:
            ppp.need(time.monotonic() < end, 'PPP_CALLER_TIMEOUT')
        self._exit = status
        self._joined_ns = time.monotonic_ns()

    def receipt(self):
        ppp.need(self._exit == 0 and len(self._rows) >= 3 and self._rows[-1]['label'] == 'closing',
                 'PPP_WINDOW_NOT_JOINED')
        # Both clocks are preserved independently; do not subtract guest from caller ticks.
        return {'schema': 'c3-test-b-r1-ppp/v1', 'callerIntentNs': self._intent,
                'callerJoinedNs': self._joined_ns, 'sshExit': self._exit,
                'sourceSha256': self._source_pin, 'checkpoints': deepcopy(self._rows)}


def validate_identity(row, iface):
    def positive(value):
        return type(value) is int and value > 0
    ppp.need(type(row) is dict and row.keys() == {'ifname', 'ifindex', 'netnsInode', 'xl2tpd', 'pppd', 'l2tp'}
             and row['ifname'] == iface and positive(row['ifindex']) and positive(row['netnsInode']),
             'PPP_RECEIPT_IDENTITY')
    for key, binary in (('xl2tpd', ppp.XL), ('pppd', ppp.PPP)):
        proc = row[key]
        numbers = {'pid', 'startTicks', 'exeDev', 'exeInode'}
        ppp.need(type(proc) is dict and set(proc) == numbers | {'exeSha256'} |
                 ({'invocation'} if key == 'xl2tpd' else set()) and all(positive(proc[x]) for x in numbers) and
                 proc['pid'] > 1 and proc['exeSha256'] == ppp.STOCK[binary] and
                 (key != 'xl2tpd' or (type(proc['invocation']) is str and re.fullmatch(r'[a-f0-9]{32}', proc['invocation']))),
                 'PPP_RECEIPT_PROCESS')
    l2tp = row['l2tp']
    ppp.need(row['xl2tpd']['pid'] != row['pppd']['pid'] and type(l2tp) is dict and
             set(l2tp) == {'socketInode', 'ids', 'ipv4Mode'} and l2tp['ipv4Mode'] == 'pass' and
             positive(l2tp['socketInode']) and type(l2tp['ids']) is list and len(l2tp['ids']) == 4 and
             all(positive(x) and x <= 65535 for x in l2tp['ids']), 'PPP_RECEIPT_SESSION')


@contextmanager
def window(gate, source, pin, *, boot, dmi, labels, iface='ppp0', seconds=180, deadline=None, cleanup=None):
    """On P, use the existing pinned SSH route. Call checkpoint around each
    already-authorized operation; publish receipt only after clean context exit.
    Callers are responsible for the expected label/operation roster and traffic.
    """
    labels = tuple(labels)
    ppp.need(1 <= len(labels) <= 30 and all(type(x) is str and re.fullmatch(ppp.LABEL, x) and
             x not in ('opening', 'closing') for x in labels) and len(labels) == len(set(labels)), 'PPP_CALLER_LABELS')
    nonce = uuid4().hex
    argv = ssh_command(source, pin, nonce, boot, dmi, iface, seconds)
    gate()
    opened = time.monotonic()
    deadline = opened+seconds if deadline is None else min(deadline,opened+seconds)
    ppp.need(deadline > opened, 'PPP_CALLER_TIMEOUT')
    if cleanup is not None:
        ppp.need(cleanup.left() > 0, 'PPP_CALLER_TIMEOUT')
        proc = sp.Popen(argv, env=ENV, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0)
        before = len(cleanup.errors)
        try:
            session = Checkpoints(proc, gate, nonce, boot, dmi, iface, deadline, labels, pin)
            session._checkpoint('opening')
            yield session
            cleanup.attempt('r1-close', session.close, cleanup=cleanup)
        finally:
            if proc.returncode is None:
                cleanup.attempt('r1-kill', proc.kill)
                cleanup.attempt('r1-wait', proc.wait, timeout=cleanup.left(scaled(3)))
            for name, stream in (('r1-stdout', proc.stdout), ('r1-stdin', proc.stdin)):
                if stream is not None:
                    cleanup.attempt(name, stream.close)
        if len(cleanup.errors) != before:
            raise RuntimeError('FIVE_RECOVERY_CLEANUP_UNKNOWN')
        return
    with sp.Popen(argv, env=ENV, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0) as proc:
        session = Checkpoints(proc, gate, nonce, boot, dmi, iface, deadline, labels, pin)
        try:
            session._checkpoint('opening')
            yield session
            session.close()
        except BaseException:
            # Terminate only this owned observer/SSH child, never a guest daemon.
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=scaled(3))
            raise


def window_from_substrate(gate, source, pin, runtime, **options):
    """Adapt the original VM controller's already checked runtime-substrate row.

    Only use from its still-live scope, with its existing owner gate. This
    function does not grant a product dispatch or qualify an archived row.
    """
    row = runtime.get('ssh', {}).get('R1', {})
    ppp.need(runtime.get('status') == 'VM_PRIVATE_STOCK_SSH_SUBSTRATE' and runtime.get('sshFrom') == 'P' and
             type(runtime.get('challenge')) is str and re.fullmatch(r'[a-f0-9]{32}', runtime['challenge']) and
             row.get('role') == 'R1' and row.get('pid1') == 'systemd' and
             row.get('address') == '10.77.57.3' and row.get('nonce') == runtime.get('challenge') and
             type(row.get('boot')) is str and type(row.get('dmi')) is str, 'PPP_SUBSTRATE_R1')
    return window(gate, source, pin, boot=row['boot'], dmi=row['dmi'], **options)
