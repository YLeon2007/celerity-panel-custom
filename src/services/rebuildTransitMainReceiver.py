"""Packaged held MAIN writer; invoked only by the authenticated SSH bootstrap.

The panel owns durable intent, per-frame authority and artifact authentication.
The host keeps the original DIRECT flock and validates its local stock writer
scope. Neither is an exclusion claim against independently acting root.
"""
import math
import os
from pathlib import Path
import re
import time

from rebuildTransitDirectReceipt import direct_main_wire
from rebuildTransitMainHost import _run, _trusted_file, create_main_session, verify_manager_scope
from rebuildTransitMainRuntime import (
    MAX_INBOUNDS, MAX_ROUTES, MAX_USERS, MainRuntimeObserver, RouteCheck, _PackagedProof,
    _alive, _boot_offset_lower, _bounded_read, _config_predates_birth, _exec_identity,
)
from rebuildTransitMainSession import AUTHORITY, HostMainFlock
from rebuildTransitMainWindow import (
    AGENT_CONFIG, INVOCATION, MAIN_DRIFT, MAX_AGENT_CONFIG, MAX_MAIN, PID, TAG, AgentWindow, WindowError,
    _file_generation, _file_metadata, client_settings, managed_inbounds, parse_json, require,
)
from rebuildTransitMainWire import HostMainWire

LIFETIME = 30 * 60
_MACHINE = Path('/etc/machine-id')
_BOOT = Path('/proc/sys/kernel/random/boot_id')
_AGENT = Path('/usr/local/bin/cc-agent')
_AGENT_CONFIG = AGENT_CONFIG
_AGENT_USERS = Path('/var/lib/cc-agent/users.json')


def _hex(value, size):
    return type(value) is str and re.fullmatch('[0-9a-f]{%d}' % size, value) is not None


def _bootstrap(bootstrap, direct):
    keys = {'machineId', 'managed', 'direct', 'routes'}
    require(type(bootstrap) is dict and bootstrap.keys() in (
        keys, keys | {'agentConfig'}, keys | {'scopedStop'}, keys | {'rollbackOnly', 'rollbackSteps'},
        keys | {'scopedStop', 'rollbackOnly', 'rollbackSteps'}, keys | {'scopedStop', 'previewOnly'}), AUTHORITY)
    if 'previewOnly' in bootstrap:
        require(bootstrap['previewOnly'] is True, AUTHORITY)
    machine = bootstrap['machineId']
    tags = bootstrap['managed']
    grant = bootstrap['direct']
    routes = bootstrap['routes']
    require(machine is None or _hex(machine, 32), AUTHORITY)
    tags = _tags(tags)
    require((direct is None) == (grant is None), AUTHORITY)
    if 'rollbackOnly' in bootstrap:
        require(bootstrap['rollbackOnly'] is True and type(bootstrap['rollbackSteps']) is list, AUTHORITY)
    if grant is not None:
        require(machine is not None and type(grant) is dict and grant.keys() == {'backupId', 'nodeId', 'network'}
                and _hex(grant['backupId'], 32) and _hex(grant['nodeId'], 24) and type(grant['network']) is dict, AUTHORITY)
        grant = dict(backup_id=grant['backupId'], node_id=grant['nodeId'], network=direct.routing(dict(grant['network'])))
    return machine, tags, grant, _routes(routes, tags)


def _tags(tags):
    require(type(tags) is list and 0 < len(tags) <= MAX_INBOUNDS
            and all(type(tag) is str and TAG.fullmatch(tag) for tag in tags) and len(set(tags)) == len(tags), AUTHORITY)
    return frozenset(tags)


def _routes(routes, tags):
    require(type(routes) is list and 0 < len(routes) <= MAX_ROUTES, AUTHORITY)
    checks = []
    fields = {'inboundTag', 'network', 'targetPort', 'outboundTag'}
    for route in routes:
        require(type(route) is dict and fields <= route.keys() <= fields | {'targetDomain', 'targetIP'}
                and bool(route.keys() & {'targetDomain', 'targetIP'}) and type(route['inboundTag']) is str
                and route['inboundTag'] in tags and route['network'] in ('tcp', 'udp')
                and type(route['targetPort']) is int and 0 < route['targetPort'] <= 65535
                and type(route['outboundTag']) is str and TAG.fullmatch(route['outboundTag'])
                and all(type(route[key]) is str for key in route.keys() - fields), AUTHORITY)
        checks.append(RouteCheck(route['inboundTag'], route['network'], route['targetPort'], route['outboundTag'],
                                 route.get('targetDomain'), route.get('targetIP')))
    require(len({(r.inbound_tag, r.network, r.target_port, r.target_domain, r.target_ip) for r in checks})
            == len(checks), AUTHORITY)
    return tuple(checks)


def _machine():
    raw, _ = _trusted_file(_MACHINE, 33)
    machine = raw.removesuffix(b'\n').decode('ascii')
    require(_hex(machine, 32) and machine != '0' * 32, AUTHORITY)
    return machine


def _boot():
    boot = _bounded_read(_BOOT, 37)
    require(re.fullmatch(rb'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n', boot), AUTHORITY)
    return boot


class _Authority:
    def __init__(self, flock, deadline, machine, managed):
        self.flock, self.deadline = flock, deadline
        self.expected_machine, self.managed = machine, managed
        self.pin = None

    def _live(self):
        require(os.geteuid() == 0 and time.monotonic() < self.deadline, AUTHORITY)
        self.flock.check()

    def check(self):
        self._live()
        check = 'machine-id'
        try:
            machine = _machine() if self.expected_machine is not None else None
            require(machine == self.expected_machine, AUTHORITY)
            check = 'agent-config'
            config, config_pin = _trusted_file(_AGENT_CONFIG, 65536)
            check = 'agent-runtime'
            observed = machine, _boot(), config_pin, _exec_identity(_AGENT, True)
            if self.pin is None:
                check = 'agent-config'
                cfg = parse_json(config)
                require(managed_inbounds(cfg) == self.managed and cfg.get('xray_api', '127.0.0.1:61000') == '127.0.0.1:61000'
                        and all(key.casefold() not in ('xray_api', 'http_mutation_policy') or key == 'xray_api'
                                for key in cfg), AUTHORITY)
                self.pin = observed
            check = 'authority-pin'
            require(observed == self.pin, AUTHORITY)
        except (OSError, ValueError, WindowError):
            raise WindowError(AUTHORITY, check_id=check) from None
        self._live()
        return True

    def advance_config(self, before, after, managed):
        # Only the original stopped session calls this after two canonical,
        # fsynced renames and exact readback. No arbitrary disk re-pin.
        self._live()
        require(self.pin is not None and self.pin[2] == (before.generation, before.metadata)
                and before.metadata == after.metadata and before.generation[:2] != after.generation[:2]
                and len(self.managed ^ managed) == 1, AUTHORITY)
        raw, pin = _trusted_file(_AGENT_CONFIG, MAX_AGENT_CONFIG)
        require(raw == after.data and pin == (after.generation, after.metadata)
                and managed_inbounds(parse_json(raw)) == managed, AUTHORITY)
        expected = self.pin[:2] + (pin, self.pin[3])
        machine = _machine() if self.expected_machine is not None else None
        require((machine, _boot(), pin, _exec_identity(_AGENT, True)) == expected, AUTHORITY)
        self._live()
        self.pin, self.managed = expected, managed
        return self.check()

    def start_users(self, snapshot):
        # The stock startup flush must be a no-op. If it changes client keys,
        # the same invocation can also ask systemd to restart Xray.
        require(self.check() is True, AUTHORITY)
        config, config_pin = _trusted_file(_AGENT_CONFIG, MAX_AGENT_CONFIG)
        require(self.pin is not None and config_pin == self.pin[2], AUTHORITY)
        cfg = parse_json(config.decode('utf-8'))
        require(cfg.get('data_dir', '/var/lib/cc-agent') == '/var/lib/cc-agent'
                and all(key.casefold() != 'data_dir' or key == 'data_dir' for key in cfg), AUTHORITY)
        raw, pin = _trusted_file(_AGENT_USERS, MAX_MAIN)
        saved = parse_json(raw.decode('utf-8'))
        if type(saved) is not dict or saved.keys() != {'users', 'lastSync'} or type(saved['lastSync']) is not str:
            raise WindowError(MAIN_DRIFT)
        rows = saved['users']
        if type(rows) is not list or len(rows) > MAX_USERS:
            raise WindowError(MAIN_DRIFT)
        users = set()
        for row in rows:
            if type(row) is not dict or row.keys() - {'id', 'email', 'flow'}:
                raise WindowError(MAIN_DRIFT)
            require(all(type(row.get(k)) is str and row[k] for k in ('id', 'email'))
                    and type(row.get('flow', '')) is str, MAIN_DRIFT)
            users.add((row['id'], row['email']))
        require(len({email for _, email in users}) == len(rows), MAIN_DRIFT)
        main = parse_json(snapshot.main.data.decode('utf-8'))
        scoped = client_settings(main, self.managed)
        entries = cfg.get('inbounds')
        if not entries:
            # The legacy loader decodes the whole profile to probe the first
            # client's flow. Reject inputs where it can silently default it.
            for inbound in main['inbounds']:
                settings = inbound.get('settings')
                if settings is None:
                    continue
                require(type(settings) is dict and all(k.casefold() != 'clients' or k == 'clients' for k in settings),
                        MAIN_DRIFT)
                rows = settings.get('clients')
                require(rows is None or (type(rows) is list and all(type(row) is dict
                        and type(row.get('flow', '')) is str and all(k.casefold() != 'flow' or k == 'flow' for k in row)
                        for row in rows)), MAIN_DRIFT)
            tag, settings = next(iter(scoped.items()))
            rows = settings['clients']
            entries = [{'tag': tag, 'flow': rows[0].get('flow', '') if rows else ''}]
        for entry in entries:
            flow = entry.get('flow', '')
            rows = scoped[entry['tag']]['clients']
            require(flow in ('', 'xtls-rprx-vision') and all(k.casefold() != 'flow' or k == 'flow' for k in entry)
                    and len(rows) == len(users) and all(row.get('flow', '') == flow and all(
                        type(row.get(k)) is str for k in ('id', 'email')) for row in rows)
                    and {(row['id'], row['email']) for row in rows} == users, MAIN_DRIFT)
        require(self.check() is True, AUTHORITY)
        return pin

    def _loaded_agent(self, row):
        # The fixed ExecStart and manager's invocation alone do not prove
        # this process loaded the pinned config. Reject post-birth edits,
        # mount aliases, replaced executables and a stopped/recycled PID.
        require(PID.fullmatch(row['MainPID']) and INVOCATION.fullmatch(row['InvocationID'])
                and row['InvocationID'] != '0' * 32, AUTHORITY)
        pid = int(row['MainPID'])
        root = Path('/proc') / str(pid)
        fd = os.pidfd_open(pid)
        try:
            pin = self.pin
            if pin is None:
                raise WindowError(AUTHORITY)
            _alive(fd)
            off_before = _boot_offset_lower()
            prefix, sep, suffix = _bounded_read(root / 'stat', 4096).rpartition(b') ')
            stat = suffix.split()
            require(sep and prefix.startswith(f'{pid} ('.encode('ascii')) and len(stat) > 19
                    and stat[0] not in (b'Z', b'X', b'x', b'T', b't') and stat[19].isdigit(), AUTHORITY)
            require((root / 'exe').readlink() == _AGENT
                    and _bounded_read(root / 'cmdline', 4096) == os.fsencode(_AGENT) + b'\0', AUTHORITY)
            binary = (root / 'exe').stat()
            config = (root / 'root' / _AGENT_CONFIG.relative_to('/')).stat()
            require((_file_generation(binary), _file_metadata(binary)) == pin[3]
                    and (_file_generation(config), _file_metadata(config)) == pin[2], AUTHORITY)
            ticks = int(stat[19])
            require(ticks > 0 and _config_predates_birth(config.st_ctime_ns, ticks, off_before), AUTHORITY)
            _alive(fd)
        finally:
            os.close(fd)

    def scope(self, deadline, *, active=False, observe_stopped=None):
        require(deadline == self.deadline and self.check() is True, AUTHORITY)
        row = verify_manager_scope(deadline)
        try:
            if row['ActiveState'] == 'active':
                self._loaded_agent(row)
            else:
                require(not active, AUTHORITY)
                if observe_stopped is not None:
                    stopped = observe_stopped()
                    require(all(stopped[k] == row[k] for k in (
                        'ActiveState', 'SubState', 'MainPID', 'InvocationID', 'Job')), AUTHORITY)
        except (OSError, ValueError, WindowError):
            raise WindowError(AUTHORITY, check_id='loaded-agent') from None
        return self.check()


def serve(bootstrap, proof_bytes, direct, *, deadline=None):
    """Borrow raw SSH fd 0/1, return the original wire's process status.

    If the loader reads a preamble first, pass its original monotonic start
    plus LIFETIME; this entry does not renew that budget. A null machineId
    uses the existing ordinary NodeSSH peer and the held boot identity.
    DIRECT must provide its existing granted machineId.

    A trusted rollbackOnly:true bootstrap adds ordered rollbackSteps, with
    stepId, currentSha256 (current raw MAIN) and targetSha256 (inverse raw
    MAIN) for each step. A startOnly:true row uses equal digests and joins
    the already inactive agent and unchanged MAIN. DIRECT additionally
    verifies its installation receipt in the same held session.
    """
    now = time.monotonic()
    try:
        if deadline is None:
            deadline = now + LIFETIME
        require(type(deadline) in (int, float) and math.isfinite(deadline) and now < deadline <= now + LIFETIME, AUTHORITY)
        restart_timing = type(bootstrap) is dict and 'restartTiming' in bootstrap
        if restart_timing:
            bootstrap = dict(bootstrap)
            require(bootstrap.pop('restartTiming') is True and 'previewOnly' not in bootstrap, AUTHORITY)
        machine, managed, grant, routes = _bootstrap(bootstrap, direct)
        rollover = 'agentConfig' in bootstrap
        rollback_only = 'rollbackOnly' in bootstrap
        rollback_steps = bootstrap.get('rollbackSteps')
        scoped_stop = bootstrap.get('scopedStop')
        preview_only = 'previewOnly' in bootstrap
        if 'scopedStop' in bootstrap:
            require(type(scoped_stop) is dict and (grant is None or scoped_stop.get('nodeId') == grant['node_id']), AUTHORITY)
        if rollover:
            selection = bootstrap['agentConfig']
            require(grant is None and type(selection) is dict and selection.keys() == {'tag', 'managed', 'routes'}, AUTHORITY)
            tag = selection['tag']
            successor = _tags(selection['managed'])
            require(type(tag) is str and TAG.fullmatch(tag) and managed ^ successor == {tag}, AUTHORITY)
            route_sets = {managed: routes, successor: _routes(selection['routes'], successor)}
        proof = _PackagedProof(proof_bytes, scoped=scoped_stop is not None)
        flock = HostMainFlock()
        authority = _Authority(flock, deadline, machine, managed)
        stopped = AgentWindow(lambda argv, timeout: _run(deadline, argv, timeout))._stopped if rollback_only else None
        joined = False

        def routes_for(phase, snapshot):
            return routes

        def factory(end, held):
            require(held is flock and end == deadline, AUTHORITY)
            if rollover:
                current = authority.managed
                require(current in route_sets, AUTHORITY)
                target = successor if current == managed else managed
                return create_main_session(end, held, managed=current, routes_for=lambda *_: route_sets[current],
                                           packaged_proof=proof, verify_authority=authority.check,
                                           verify_manager_scope=authority.scope, rollover=(
                                               _AGENT_CONFIG, tag, target, lambda *_: route_sets[target],
                                               lambda before, after: authority.advance_config(before, after, target)))
            # A scoped inverse requires an active agent and the guarded STOP.
            # Keep the rollback roster in the wire even in this session mode.
            start_only_supported = rollback_only and scoped_stop is None
            return create_main_session(end, held, managed=managed, routes_for=routes_for, packaged_proof=proof,
                                       verify_authority=authority.check, verify_manager_scope=authority.scope,
                                       scoped_stop=scoped_stop is not None, rollback_only=start_only_supported,
                                       verify_start_users=authority.start_users if start_only_supported else None)

        def verify_hold(end):
            if scoped_stop is not None or not rollback_only or joined:
                return authority.scope(end, active=True)
            return authority.scope(end, observe_stopped=stopped)

        def verify_rollback_final(_snapshot, end):
            nonlocal joined
            joined = authority.scope(end, active=True)
            return joined

        if grant is None:
            wire = HostMainWire(factory, on_verify=verify_rollback_final if rollback_only else lambda _, end: verify_hold(end),
                                rollover=rollover, scoped_stop=scoped_stop, rollback_steps=rollback_steps,
                                preview_only=preview_only, restart_timing=restart_timing)
            return wire.serve_held(0, 1, deadline=deadline, lock_factory=lambda: flock, verify_hold=verify_hold)

        final_observer = MainRuntimeObserver(managed, routes_for, deadline=deadline, packaged_proof=proof)

        def prove_final(snapshot, end):
            if rollback_only and not verify_rollback_final(snapshot, end):
                return False
            return (verify_hold(end) is True and final_observer('reconcile', snapshot) is True
                    and verify_hold(end) is True)

        wire = direct_main_wire(factory, direct=direct, machine_id=machine, **grant,
                                verify_writers=authority.check, prove_final=prove_final, scoped_stop=scoped_stop,
                                rollback_steps=rollback_steps, preview_only=preview_only, restart_timing=restart_timing)
        original_deadline = direct.DEADLINE
        try:
            direct.DEADLINE = deadline  # The loaded DIRECT observers use this same absolute end.
            return wire.serve_held(0, 1, deadline=deadline, lock_factory=lambda: flock, verify_hold=verify_hold)
        finally:
            direct.DEADLINE = original_deadline
    except Exception:
        # Never print bootstrap contents, credentials or a private observer error.
        return 1
