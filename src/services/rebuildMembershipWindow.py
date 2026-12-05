"""Unmounted host primitive for a stock cc-agent two-image membership window.

The caller must own execution-spanning exclusion (including external agent
HTTP, manager jobs, and direct Xray/host writers), accept the exact plan and
stock binaries, and retain its own operation hold on UNKNOWN. No receiver,
root command runner, replay, inverse dispatch, or handback lives here.
"""
from contextlib import ExitStack
import hashlib
import hmac
import http.client
import math
import os
from pathlib import Path
import re
import select
import socket
import ssl
import stat
import sys
import time
from typing import NamedTuple
from uuid import uuid4

from rebuildMembershipJournal import MembershipJournal, image_pin, observe
from rebuildMembershipPlan import AGENT_LIMIT, API, MembershipPlan, _agent
from rebuildTransitMainRuntime import (
    MainRuntimeObserver, PROC_FDS_LIMIT, PROC_TABLE_LIMIT, _alive, _bounded_read, _canonical, _exchange, _exec_identity, _id,
)
from rebuildTransitMainSession import DIRECT_LOCK, HostMainFlock, MainSnapshot, RESTART, START, STOP, _generation, _json_bytes
from rebuildTransitMainWindow import (
    AgentWindow, CGROUP_ROOT, DIR, MAIN, MAX_MAIN, MainImage, WindowError, _file_generation,
    _file_metadata, _read_main, _running, parse_json, require,
)

UNPROVED = 'REBUILD_MEMBERSHIP_WINDOW_UNPROVED'
UNKNOWN = 'REBUILD_MEMBERSHIP_OUTCOME_UNKNOWN'
DISABLED = 'REBUILD_MEMBERSHIP_EFFECTS_DISABLED'
AGENT_CONFIG = Path('/etc/cc-agent/config.json')
AGENT = Path('/usr/local/bin/cc-agent')
XRAY = Path('/usr/local/bin/xray')
LO = f'{int.from_bytes(bytes([127, 0, 0, 1]), sys.byteorder):08X}'.encode('ascii')


class ProcessPin(NamedTuple):
    pid: int
    invocation_id: str
    start_ticks: int
    executable: tuple
    net: tuple


class Receipt(NamedTuple):
    main: MainImage
    agent_config: MainImage
    xray: ProcessPin
    agent: ProcessPin


def _need(ok):
    require(ok, UNPROVED)


def _read(path, limit=MAX_MAIN):
    fd = os.open(path.parent, DIR)
    try:
        image = _read_main(fd, path.name)
        _need(len(image.data) <= limit and _id(os.fstat(fd)) == _id(path.parent.lstat()))
        return image
    finally:
        os.close(fd)


def _dead(fd):
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    _need(bool(poll.poll(0)))


def _process(row, fd, argv, config_path, image, executable, *, born_after=False):
    _alive(fd)
    pid = int(row['MainPID'])
    root = Path('/proc') / str(pid)
    prefix, sep, suffix = _bounded_read(root / 'stat', 4096).rpartition(b') ')
    fields = suffix.split()
    _need(sep and prefix.startswith(f'{pid} ('.encode()) and len(fields) > 19
          and fields[0] not in (b'Z', b'X', b'x', b'T', b't') and fields[19].isdigit() and int(fields[19]) > 0)
    ticks = int(fields[19])
    running, config = (root / 'exe').stat(), (root / 'root' / config_path.relative_to('/')).stat()
    net = _id((root / 'ns/net').stat())
    _need(net == _id(Path('/proc/thread-self/ns/net').stat())
          and (root / 'exe').readlink() == Path(argv[0])
          and _bounded_read(root / 'cmdline', 4096) == b'\0'.join(map(os.fsencode, argv)) + b'\0'
          and executable == (_file_generation(running), _file_metadata(running))
          and (image.generation, image.metadata) == (_file_generation(config), _file_metadata(config)))
    if born_after:
        # Same conservative stock receiver check: btime is rounded down.
        boot = re.findall(rb'^btime ([1-9][0-9]{0,19})$', _bounded_read(Path('/proc/stat'), 1 << 20), re.M)
        _need(len(boot) == 1 and image.generation[2] <= int(boot[0]) * 10**9
              + ticks * 10**9 // os.sysconf('SC_CLK_TCK'))
    _alive(fd)
    return ProcessPin(pid, row['InvocationID'], ticks, executable, net)


def _port_rows(ports):
    rows = {p: [] for p in ports}
    for table in ('tcp', 'tcp6', 'udp', 'udp6'):
        raw = _bounded_read(Path('/proc/thread-self/net') / table, PROC_TABLE_LIMIT)
        lines = raw.splitlines()
        _need(raw.endswith(b'\n') and bool(lines) and lines[0].split()[:2] == [b'sl', b'local_address'])
        for line in lines[1:]:
            fields = line.split()
            _need(len(fields) >= 10)
            address, sep, port = fields[1].partition(b':')
            _need(sep and len(port) == 4 and len(address) == (32 if table.endswith('6') else 8))
            number = int(port, 16)
            if number in rows and (table.startswith('udp') or fields[3] == b'0A'):
                rows[number].append((table, address, fields[9]))
    return rows


def _sockets(owners, *, wildcard=(), deadline=None):
    """Require one PID-owned TCP socket of the admitted shape; None means absent."""
    observed = _port_rows(owners)
    for port, pid in owners.items():
        rows = observed[port]
        if pid is None:
            _need(not rows)
            continue
        address = ('tcp6', b'0' * 32) if port in wildcard else ('tcp', LO)
        _need(len(rows) == 1 and rows[0][:2] == address and rows[0][2].isdigit() and int(rows[0][2]) > 0)
        want = 'socket:[' + rows[0][2].decode('ascii') + ']'
        with os.scandir(f'/proc/{pid}/fd') as fds:
            for i, entry in enumerate(fds):
                _need(i < PROC_FDS_LIMIT)
                try:
                    if os.readlink(entry.path) == want:
                        owned = entry.path
                        break
                except FileNotFoundError:
                    continue
            else:
                raise WindowError(UNPROVED)
        _need(os.readlink(owned) == want)
        if port in wildcard:
            # /proc/net/tcp6 doesn't distinguish dual-stack from V6ONLY.
            # Prove IPv4 reachability to the sole observed wildcard listener.
            left = (deadline if deadline is not None else 0) - time.monotonic()
            _need(left > 0)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(min(0.5, left))
                probe.connect(('127.0.0.1', port))
            _need(os.readlink(owned) == want)
    _need(_port_rows(owners) == observed)


def _health(port, token, timeout, *, cert_sha256=None):
    client = http.client.HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        if cert_sha256 is not None:
            # Stock agent uses a self-signed host leaf, not a PKI identity for
            # localhost. Exact independently supplied DER pin, NOT TOFU.
            # No HTTP bytes (especially the bearer) before the match.
            _need(type(cert_sha256) is str and re.fullmatch(r'[0-9a-f]{64}', cert_sha256))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            client.connect()
            with ctx.wrap_socket(client.sock, server_hostname=None) as peer:
                cert = peer.getpeercert(binary_form=True)
                _need(cert and hmac.compare_digest(hashlib.sha256(cert).hexdigest(), cert_sha256))
                client.sock = peer
                client.auto_open = False  # Never reopen as plaintext.
                _request_health(client, token)
            return
        _request_health(client, token)
    finally:
        client.close()


def _request_health(client, token):
    client.request('GET', '/health', headers={'Authorization': 'Bearer ' + token})
    with client.getresponse() as result:
        raw = result.read(4097)
        _need(result.status == 200 and len(raw) <= 4096 and parse_json(raw) == {'status': 'ok'})


class _Stage:
    """Held-directory same-filesystem stage, never cleaned on UNKNOWN."""
    def __init__(self, stack, path, before, data):
        self.path, self.before = path, before
        self.parent = os.open(path.parent, DIR)
        stack.callback(os.close, self.parent)
        self.name = '.c3-membership-' + uuid4().hex
        fd = os.open(self.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=self.parent)
        with os.fdopen(fd, 'wb') as out:
            _need(out.write(data) == len(data))
            out.flush()
            mode, uid, gid = before.metadata
            if _file_metadata(os.fstat(fd))[1:] != (uid, gid):
                os.fchown(fd, uid, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
            self.image = MainImage(data, before.metadata, _file_generation(os.fstat(fd)))
        os.fsync(self.parent)
        self.check()

    def _dir(self):
        named = self.path.parent.lstat()
        _need(stat.S_ISDIR(named.st_mode) and _id(named) == _id(os.fstat(self.parent)))

    def check(self):
        self._dir()
        _need(_read_main(self.parent, self.name) == self.image
              and _read_main(self.parent, self.path.name) == self.before)

    def replace(self, guard):
        self.check()
        guard()
        os.replace(self.name, self.path.name, src_dir_fd=self.parent, dst_dir_fd=self.parent)
        os.fsync(self.parent)
        result = _read_main(self.parent, self.path.name)
        self._dir()
        _need(result.generation[:2] == self.image.generation[:2]
              and result.metadata == self.image.metadata and result.data == self.image.data)
        return result


def _receipt(main, config, core, agent):
    return dict(main=image_pin(main), agent=image_pin(config), xray=core, cc_agent=agent)


def run_membership_window(plan, authorized, *, expected_main, expected_agent, slot, flock, run,
                          verify_authority, routes_for, deadline, expected_processes=None, effects=False,
                          agent_cert_sha256=None, _fixture=None):
    """Run one fresh operation, not a recovery entry. Default: no effects.

    `flock` is an already-held stock DIRECT HostMainFlock. `run` is a trusted
    finite manager adapter, not a shell; `verify_authority` must re-establish
    the external hold at each boundary. `routes_for` supplies independent
    bounded static route expectations to the existing native observer.
    `agent_cert_sha256` is an independent DER leaf pin, required only for the
    wildcard TLS portal fixture. That mode is disabled without `_fixture`.
    `authorized` is a sorted tuple of ordinary named accounts frozen by the
    caller's exclusion. Their complete named-index membership is proved
    after actual stop, then again after Xray boot and agent reconciliation.
    """
    require(effects is True, DISABLED)
    require(type(flock) is HostMainFlock and type(plan) is MembershipPlan
            and (_fixture is not None or flock.path == DIRECT_LOCK)
            and type(deadline) in (int, float) and math.isfinite(deadline), UNPROVED)
    require(not plan.stock_portal or _fixture is not None, DISABLED)
    mutation_possible = False
    try:
        with flock.borrow(), ExitStack() as stack:
            def live():
                flock.check()
                _need(time.monotonic() < deadline)

            def guard():
                live()
                _need(verify_authority() is True)
                live()

            guard()
            # Re-entry must not touch runtime or depend on how far the old
            # invocation progressed. The exclusive mkdir below also closes
            # the absence-observation race.
            try:
                Path(slot).lstat()
            except FileNotFoundError:
                pass
            else:
                mutation_possible = True
                raise WindowError(UNKNOWN)
            plan = MembershipPlan(tag=plan.tag, main_before=plan.main_before, agent_before=plan.agent_before,
                                  main_after=plan.main_after, agent_after=plan.agent_after,
                                  _fixture_retained_native=plan._fixture_retained_native if _fixture is not None else False)
            if plan.stock_portal:
                _need(_fixture is not None and type(agent_cert_sha256) is str
                      and re.fullmatch(r'[0-9a-f]{64}', agent_cert_sha256))
            else:
                _need(agent_cert_sha256 is None)
            main, conf, agent_bin, xray_bin, cgroup, observer_paths = (
                (MAIN, AGENT_CONFIG, AGENT, XRAY, CGROUP_ROOT, None) if _fixture is None else _fixture)
            agent_exec, xray_exec = (_exec_identity(path, _fixture is None) for path in (agent_bin, xray_bin))
            agent_doc, agent_port, _ = _agent(plan.agent_before)
            store_path = Path(agent_doc['data_dir']) / 'users.json'
            _need(store_path.is_absolute() and '..' not in store_path.parts)
            old_agent_row = old_core_row = None
            agent_fd = core_fd = None
            agent_pin = core_pin = None
            written_main = written_agent = store = None
            journal = None

            def manager(argv, timeout):
                live()
                command = tuple(argv)
                if command in (STOP, RESTART, START):
                    guard()
                    phase = {STOP: 'stop-agent', RESTART: 'restart-xray', START: 'start-agent'}[command]
                    _need(journal is not None and journal.state['pending']['phase'] == phase)
                    journal._check()
                    if command == STOP:
                        _need(window._old == old_agent_row and window._xray == old_core_row)
                        check_pair(expected_main, expected_agent)
                        _need(active_agent(old_agent_row, agent_fd, expected_agent) == agent_pin)
                        _need(core(old_core_row, core_fd, expected_main) == core_pin)
                        check_sockets(plan.old_ports, core_pin.pid, agent_pin.pid)
                    else:
                        check_written()
                        _need(core(window._xray, core_fd, written_main) == core_pin)
                        check_sockets(plan.old_ports if command == RESTART else plan.new_ports, core_pin.pid, None)
                    live()
                remaining = deadline - time.monotonic()
                _need(remaining > 0)
                out = run(argv, min(timeout, remaining))
                live()
                return out

            def pidfd(row):
                fd = os.pidfd_open(int(row['MainPID']))
                stack.callback(os.close, fd)
                return fd

            def check_pair(im, cfg):
                _need(_read(main) == im and _read(conf, AGENT_LIMIT) == cfg
                      and _exec_identity(agent_bin, _fixture is None) == agent_exec
                      and _exec_identity(xray_bin, _fixture is None) == xray_exec)

            def active_agent(row, fd, cfg):
                _need(_running(row) and window._unit() == row and window._cgroup_populated())
                return _process(row, fd, (str(agent_bin),), conf, cfg, agent_exec, born_after=True)

            def core(row, fd, im, *, born_after=False):
                _need(window._main_unit() == row)
                option = '-config' if ' run -config ' in row['ExecStart'] else '-c'
                return _process(row, fd, (str(xray_bin), 'run', option, str(main)), main, im,
                                xray_exec, born_after=born_after)

            def check_sockets(ports, xpid, apid):
                owners = {port: None for port in set(plan.old_ports.values()) | set(plan.new_ports.values())}
                owners.update(dict.fromkeys(ports.values(), xpid))
                owners[agent_port] = apid
                wildcard = ({port for tag, port in ports.items() if tag != API} | {agent_port}
                            if plan.stock_portal else ())
                _sockets(owners, wildcard=wildcard, deadline=deadline)

            def verify_agent(row, fd, image, ports, xpid):
                before = active_agent(row, fd, image)
                check_sockets(ports, xpid, before.pid)
                _health(agent_port, agent_doc['token'], min(2, deadline - time.monotonic()),
                        cert_sha256=agent_cert_sha256)
                check_sockets(ports, xpid, before.pid)
                _need(active_agent(row, fd, image) == before)
                return before

            def prove(phase, image, row, roster):
                opts = {} if observer_paths is None else dict(_fixture_paths=observer_paths, _fixture_show=manager)
                observer = MainRuntimeObserver(frozenset(roster), routes_for, deadline=deadline, **opts)
                _need(observer(phase, MainSnapshot(image, _generation(row))) is True)

            def check_written():
                check_pair(written_main, written_agent)
                _need(_read(store_path) == store)

            def syntax(data):
                # Syntax testing can initialize configured log files. Check
                # identical JSON except for these two observational sinks.
                obj = _canonical(parse_json(data), 'log')
                if 'log' in obj:
                    _canonical(obj['log'], 'access', 'error')
                    for sink in ('access', 'error'):
                        if sink in obj['log']:
                            obj['log'][sink] = 'none'
                _exchange((str(xray_bin), 'run', '-test', '-config', 'stdin:'), _json_bytes(obj),
                          timeout=8, limit=65536, end=deadline)

            window = AgentWindow(manager, main=main, cgroup_root=cgroup)
            _need(type(expected_main) is MainImage and type(expected_agent) is MainImage
                  and expected_main.data == plan.main_before and expected_agent.data == plan.agent_before)
            # Agent's stock persister only replaces MAIN; allow its normal
            # safe file modes and never broaden ownership or mode at handback.
            for image in (expected_main, expected_agent):
                _need(image.metadata[0] in (0o600, 0o640, 0o644) and image.metadata[1] == os.geteuid())
            check_pair(expected_main, expected_agent)
            old_core_row, old_agent_row = window._main_unit(), window._unit()
            core_fd, agent_fd = pidfd(old_core_row), pidfd(old_agent_row)
            core_pin = core(old_core_row, core_fd, expected_main)
            agent_pin = verify_agent(old_agent_row, agent_fd, expected_agent, plan.old_ports, core_pin.pid)
            _need(expected_processes is None or expected_processes == (core_pin, agent_pin))
            # Syntax-check before dispatch. MAIN may still lag a previously
            # admitted user delta; only the joined drain can freeze its roster.
            syntax(plan.main_after)
            live()
            guard()
            check_pair(expected_main, expected_agent)
            # From the first durable slot onward an interrupted call is not
            # retryable, even if only a partial journal or a lost ACK survives.
            mutation_possible = True
            journal = stack.enter_context(MembershipJournal(slot))
            journal.prepare({'before-main': expected_main.data, 'before-agent': expected_agent.data,
                             'template-main': plan.main_after, 'template-agent': plan.agent_after},
                            _receipt(expected_main, expected_agent, core_pin, agent_pin))
            journal.pending('stop-agent')
            window.quiesce()
            _dead(agent_fd)
            check_sockets(plan.old_ports, core_pin.pid, None)
            guard()
            journal.ack('stop-agent', dict(agent_exited=True))

            journal.pending('capture')
            window.require_quiet()
            drained = _read(main)
            _need(drained.metadata == expected_main.metadata
                  and (drained == expected_main or plan.clients_changed(drained.data)))
            check_pair(drained, expected_agent)
            _need(core(old_core_row, core_fd, drained) == core_pin)
            store = _read(store_path)
            plan.check_store(store.data, authorized)
            desired = plan.frozen_main(drained.data, authorized)
            prove('capture', drained, old_core_row, plan.before)
            syntax(desired)
            window.require_quiet()
            guard()
            check_pair(drained, expected_agent)
            _need(_read(store_path) == store)
            journal.ack('capture', dict(main=image_pin(drained), agent=image_pin(expected_agent), store=image_pin(store),
                                        named=len(authorized)), artifacts={'drained-main': drained.data, 'desired-main': desired})

            main_stage = _Stage(stack, main, drained, journal.open_artifact('desired-main'))
            agent_stage = _Stage(stack, conf, expected_agent, journal.open_artifact('template-agent'))

            def replace(phase, stage, preimage, candidate, previous_main):
                journal.pending(phase, dict(before=image_pin(stage.before), staged=image_pin(stage.image),
                                            stage_name=stage.name))
                window.require_quiet()
                guard()
                _need(journal.open_artifact(preimage) == stage.before.data
                      and journal.open_artifact(candidate) == stage.image.data)
                check_pair(previous_main, expected_agent)
                _need(core(old_core_row, core_fd, previous_main) == core_pin and _read(store_path) == store)
                check_sockets(plan.old_ports, core_pin.pid, None)
                result = stage.replace(live)
                check_pair(result if phase == 'replace-main' else previous_main,
                           expected_agent if phase == 'replace-main' else result)
                guard()
                journal.ack(phase, image_pin(result))
                return result

            written_main = replace('replace-main', main_stage, 'drained-main', 'desired-main', drained)
            written_agent = replace('replace-agent', agent_stage, 'before-agent', 'template-agent', written_main)

            journal.pending('restart-xray')
            window.require_quiet()
            manager(list(RESTART), 25)
            _dead(core_fd)
            window.join_xray_restart()
            core_fd = pidfd(window._xray)
            check_written()
            core_pin = core(window._xray, core_fd, written_main, born_after=True)
            check_sockets(plan.new_ports, core_pin.pid, None)
            prove('restart', written_main, window._xray, plan.after)
            check_written()
            window.require_quiet()
            guard()
            journal.ack('restart-xray', core_pin)

            journal.pending('start-agent')
            window.resume()
            agent_fd = pidfd(window._new)
            check_written()
            agent_pin = verify_agent(window._new, agent_fd, written_agent, plan.new_ports, core_pin.pid)
            _need(agent_pin.pid != int(old_agent_row['MainPID']))
            guard()
            journal.ack('start-agent', agent_pin)

            journal.pending('reconcile')
            window.wait_reconciled()
            check_written()
            _need(core(window._xray, core_fd, written_main) == core_pin)
            prove('reconcile', written_main, window._xray, plan.after)
            _need(verify_agent(window._new, agent_fd, written_agent, plan.new_ports, core_pin.pid) == agent_pin)
            check_written()
            _need(core(window._xray, core_fd, written_main) == core_pin)
            guard()
            journal.ack('reconcile', _receipt(written_main, written_agent, core_pin, agent_pin))
            _need(observe(slot)['outcome'] == 'VERIFIED')
            guard()
            return Receipt(written_main, written_agent, core_pin, agent_pin)
    except Exception:
        # Do not echo private command output, config, or callback error chains.
        pass
    raise WindowError(UNKNOWN if mutation_possible else UNPROVED)
