"""One-shot managed fork book, opt-in on the original TEST P callback only."""
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import time

import simple_fork_scenario as sf
import vm_fork_broadcast as broadcast
import vm_fork_traffic as traffic
from vm_fork_release import DONORS
from vm_timing import scaled

SCHEMA = 'c3-test-b-managed-fork/v1'
MANAGED_PPP_LABELS = tuple(label for label in sf.PPP_LABELS if label not in ('before-remove', 'after-remove'))
AGENT = Path('/usr/local/bin/cc-agent')
AGENT_PIN = DONORS['cc-agent-linux-amd64'][1]
AGENT_VERSIONS = ('1.5.1', broadcast.AGENT_VERSION)
OLD_XRAY = '26.3.27'
R2_PROGRESS_PINS = {'rollback-verified': traffic.OLD_XRAY_SHA256, 'reattested': traffic.sf.XRAY_SHA256}


def r2_runtime_fields(row):
    phase = row.get('phase')
    if row.get('kind') != 'managed-progress' or type(phase) is not str or phase not in R2_PROGRESS_PINS:
        sf.need('r2Runtime' not in row, 'MANAGED_R2_PROGRESS')
        return {}
    value = row.get('r2Runtime')
    sf.need(type(value) is dict and value.keys() == {'epoch','invocation','xraySha256','runtime'} and
            value['xraySha256'] == R2_PROGRESS_PINS[phase] and traffic.valid_r2_runtime(value['runtime']) and
            sf.hexstr(value['invocation'], 32) and value['invocation'] != '0'*32, 'MANAGED_R2_PROGRESS')
    epoch = value['epoch']
    sf.need(type(epoch) is list and len(epoch) == 2 and type(epoch[0]) is int and 1 < epoch[0] < 2**31 and
            traffic.matches(r'[1-9][0-9]{0,19}', epoch[1]), 'MANAGED_R2_PROGRESS')
    return {'r2Runtime': value}


@dataclass(frozen=True, slots=True)
class Agent:
    version: str
    invocation: str
    pid: int
    start: int
    elf: str
    generation: tuple


def agent_sample(portal, timeout):
    """Independent local unit/process/installed-ELF read, never the HTTP DTO."""
    end = time.monotonic() + timeout
    try:
        traffic.guest(portal, end)
        unit = traffic.service('cc-agent.service', end)
        pid = int(unit['MainPID'])
        sf.need(pid > 1 and unit['ActiveState'] == 'active' and unit['SubState'] == 'running' and
                sf.hexstr(unit['InvocationID'], 32), 'MANAGED_AGENT_UNIT')
        epoch = traffic.proc_epoch(pid)
        installed, st = traffic.readfile(AGENT, 32 << 20)
        generation = traffic._version(st)
        exe = Path(f'/proc/{pid}/exe')
        sf.need(installed.startswith(b'\x7fELF') and st.st_uid == 0 and st.st_mode & 0o100 and
                not st.st_mode & 0o022 and traffic._version(exe.stat()) == generation, 'MANAGED_AGENT_ELF')
        result = traffic.run([str(AGENT), '-version'], end, check=False)
        reply = result.stdout + b'\n' + result.stderr
        versions = re.findall(rb'(?m)^(?:[0-9/]+ [0-9:]+ )?cc-agent ([0-9]+\.[0-9]+\.[0-9]+)[ \t\r]*$', reply)
        sf.need(result.returncode == 0 and len(reply) <= 1024 and len(versions) == 1, 'MANAGED_AGENT_VERSION')
        version = versions[0].decode('ascii')
        elf = sha256(installed).hexdigest()
        sf.need(version in AGENT_VERSIONS and (elf == AGENT_PIN) == (version == broadcast.AGENT_VERSION),
                'MANAGED_AGENT_PIN')
        sf.need(traffic._version(AGENT.lstat()) == traffic._version(exe.stat()) == generation and
                traffic.proc_epoch(pid) == epoch and traffic.service('cc-agent.service', end) == unit,
                'MANAGED_AGENT_GENERATION')
        traffic.left(end)
        return Agent(version, unit['InvocationID'], pid, int(epoch[1]), elf, generation)
    except sf.Hold:
        raise
    except Exception:
        # Neither subprocess output nor observed machine state belongs in HOLD.
        raise sf.Hold('SIMPLE_FORK_MANAGED_AGENT_READ') from None


def _terminal_hold(record, stage, terminal):
    # Re-project the exact original operation; no raw node IDs, names, versions,
    # response bodies or upstream error text cross the evidence boundary.
    if type(terminal) is not dict or not broadcast.literal(broadcast.UUID, terminal.get('operationId')):
        return
    status = terminal.get('status')
    if type(status) is not str or status not in broadcast.OUTCOMES - broadcast.ACTIVE:
        return
    rows = terminal.get('rows')
    if type(rows) is not list or not 1 <= len(rows) <= 2 or any(type(row) is not dict for row in rows):
        return
    reasons = tuple(row.get('reason') for row in rows)
    if not all(reason is None or type(reason) is str and reason in broadcast.REASONS for reason in reasons):
        return
    with suppress(Exception):
        record({'kind': 'managed-terminal', 'phase': stage, 'operationId': terminal['operationId'],
                'status': status, 'reasons': reasons})


def _dispatch(book, updates, stage, timeout):
    try:
        terminal = updates.run(stage, timeout=timeout)
    except broadcast.Hold as exc:
        _terminal_hold(book.diagnostic, stage, exc.terminal)
        raise
    operation = terminal['operationId']
    if operation in book.operations or (stage == 'fault' and terminal['rows'][0]['currentVersion'] != OLD_XRAY):
        _terminal_hold(book.diagnostic, stage, terminal)
        sf.refuse('MANAGED_UPDATE_OUTCOME')
    book.operations.add(operation)
    return operation


def _run(panel, plan, witness, faults, open_ppp, record, *, prepare_add, updates,
         read_snapshot, verify_successor, read_agent, clock=time):
    events = []

    def keep(row):
        events.append(row)
        record(row)

    def progress(phase, operation, marks=None):
        row = {'kind': 'managed-progress', 'phase': phase, 'operationId': operation}
        if phase in R2_PROGRESS_PINS:
            r2 = marks['R2']
            row['r2Runtime'] = dict(epoch=r2['epoch'], invocation=r2['invocation'],
                                   xraySha256=r2['exe'][0], runtime=r2['r2Runtime'])
        r2_runtime_fields(row)
        keep(row)

    book = sf._Book(panel, plan, witness, faults, keep, clock)
    book.diagnostic = record
    limits = plan.limits
    read = limits.read
    update_ids = {}
    nodes = dict(zip(('P', 'R1', 'R2', 'A', 'B'), (plan.portal, plan.primary, plan.reserve, plan.geo, plan.default)))

    def settled_stage(stage):
        timeout = min(scaled(185), panel.check() - 2 * read)
        sf.need(timeout >= read, 'MANAGED_UPDATE_BUDGET')
        book.phase(timeout + read)
        update_ids[stage] = _dispatch(book, updates, stage, book.left(timeout))
        book.left()
        progress(stage, update_ids[stage])

    book.phase(3 * read)
    with open_ppp(book.left) as ppp:
        carriers = book.enroll()
        book.check_fabric()
        book.traffic('baseline', 'R1')
        ppp.checkpoint('baseline')
        prepare_add()
        add = book.change(True, ppp)

        # The opening publication must be from the confirmed Add, not a new Capture.
        book.phase(2 * read)
        opening = read_snapshot(book.left(read))
        book.left()
        before = witness.managed_marks(book.left(read), added=True, probe=False)
        book.left()
        progress('opening', add)

        settled_stage('fault')
        book.phase(3 * read)
        rolled = read_snapshot(book.left(read))
        book.left()
        sf.need(rolled == opening, 'MANAGED_ROLLBACK_SNAPSHOT')
        restored = witness.rebind_after_updates(before, book.left(read), role='R2', rollback=True, probe=False)
        before = witness.managed_marks(book.left(read), probe=False)
        book.left()
        progress('rollback-verified', update_ids['fault'], restored)

        settled_stage('xray')  # Stock ordered roster: R2 canary, then P.
        book.phase(2 * read)
        successor = read_snapshot(book.left(read))
        book.left()
        verify_successor(opening, successor, nodes=nodes)
        updated = witness.rebind_after_updates(before, book.left(read), probe=False)
        book.left()
        progress('reattested', update_ids['xray'], updated)

        book.phase(read)
        old = read_agent(book.left(read))
        sf.need(old.version == AGENT_VERSIONS[0], 'MANAGED_AGENT_PREIMAGE')
        settled_stage('agent-upgrade')
        book.phase(read)
        upgraded = read_agent(book.left(read))
        sf.need(upgraded.version == broadcast.AGENT_VERSION and upgraded.elf != old.elf and
                upgraded.pid != old.pid and upgraded.start > old.start and upgraded.invocation != old.invocation and
                upgraded.generation[:2] != old.generation[:2], 'MANAGED_AGENT_UPGRADE')
        settled_stage('agent-current')
        book.phase(read)
        sf.need(read_agent(book.left(read)) == upgraded, 'MANAGED_AGENT_RESTARTED')
        book.left()
        progress('agent-no-restart', update_ids['agent-current'])

        book.phase(limits.draft_budget + limits.preview_wire + 2 * read)
        preview, _, _ = book.draft_preview(False, portal_restart=False)
        book.selector(None, plan.reserve)
        progress('preview', preview)

        # The first route read binds the successor P generation. No pre-update
        # route sample, and no subscriber traffic in the post-Add proof gates.
        book.phase(3 * read)
        book.wait_primary()
        book.traffic('added', 'R1')
        for label, carrier in zip(sf.FAULT_LABELS, carriers):
            book.fault(label, carrier, ppp)
        book.phase(2 * read)
        book.selector(None, plan.reserve)  # GET desired/applied; never refresh health or Remove.
        ppp.checkpoint('verified')
        book.phase(read)
    receipt = ppp.receipt()
    sf.need(type(receipt) is dict and type(receipt.get('sshExit')) is int and receipt['sshExit'] == 0 and
            tuple(row['label'] for row in receipt.get('checkpoints', ())) ==
            ('opening', *MANAGED_PPP_LABELS, 'closing'), 'MANAGED_PPP_JOIN')
    return {'schema': SCHEMA, 'addOperationId': add, 'previewOperationId': preview,
            'faults': sf.FAULT_LABELS, 'events': events, 'ppp': receipt, 'updates': update_ids}


def run(panel, captured, *, witness, faults, ppp, prepare_add, context):
    """Dispatch only from the original P entry after stock baseline Capture."""
    from vm_fork_snapshot import majority_reader, verify_successor

    plan = captured.plan
    sf.validate(plan, witness, faults, ppp)
    sf.need(plan.portal_restart is True and captured.snapshot_verified is True and
            getattr(panel, '_simple_fork_captured', None) is captured, 'MANAGED_BASELINE')
    nodes = dict(zip(('P', 'R1', 'R2', 'A', 'B'), (plan.portal, plan.primary, plan.reserve, plan.geo, plan.default)))
    read_snapshot = panel.bind_observer(majority_reader, anchor=plan.anchor, nodes=nodes)
    updates = broadcast.bind_broadcast(panel, portal=plan.portal, reserve=plan.reserve)

    def open_ppp(gate):
        return sf.r1_ppp_runner.window_from_substrate(
            gate, ppp.source, ppp.digest, ppp.substrate, labels=MANAGED_PPP_LABELS, iface=ppp.interface,
            seconds=sf.r1_ppp_runner.bounded_window_seconds(panel.check()))

    try:
        return _run(panel, plan, witness, faults, open_ppp, context.record, prepare_add=prepare_add,
                    updates=updates, read_snapshot=read_snapshot, verify_successor=verify_successor,
                    read_agent=lambda timeout: agent_sample(context.roles['P'], timeout))
    except sf.Hold as exc:
        reason = str(exc)
        with suppress(Exception):
            context.record({'kind': 'hold', 'reason': reason if re.fullmatch(r'SIMPLE_FORK_[A-Z_]{1,40}', reason)
                            else 'SIMPLE_FORK_MANAGED_HOLD'})
        raise
