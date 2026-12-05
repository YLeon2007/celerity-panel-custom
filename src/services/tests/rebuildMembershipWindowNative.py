"""Native stock agent/Xray in a private fixture; manager and cgroup modeled."""
import copy
from contextlib import ExitStack
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import sys
import time
from typing import Any
from unittest.mock import patch
from uuid import uuid4

from rebuildTransitMainWindowNative import AGENT, BOOT, CONF, ROOT, TAG, TOKEN, Native, loopback_only, publish, publish_bytes
from rebuildMembershipJournal import MembershipJournal, STEPS, observe
from rebuildMembershipPlan import API, API_PORT, MembershipPlan, NamedUser, PLAN
import rebuildMembershipWindow as host
from rebuildMembershipWindow import DISABLED, UNKNOWN, UNPROVED, _read, _sockets, run_membership_window
from rebuildTransitMainRuntime import RouteCheck
from rebuildTransitMainSession import HostMainFlock, RESTART, START, STOP
from rebuildTransitMainWindow import WindowError

XRAY = Path('/usr/local/bin/xray')
PROOF = Path('/tools/proof')
AGENT = Path(AGENT)
EXTRA = 'vless-extra-fixture'
VISION = 'xtls-rprx-vision'
FLOW = {TAG: VISION, EXTRA: ''}


def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)


def wait_for(probe):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        if probe():
            return
        time.sleep(.025)
    raise AssertionError('native readiness timeout')


def exit_child(child):
    if child.poll() is None:
        child.terminate()
    assert child.wait(timeout=6) == 0
    emit('child-wait', pid=child.pid, status=child.returncode)


def cold(slot):
    source = 'from rebuildMembershipJournal import observe; import json,sys; print(json.dumps(observe(sys.argv[1])))'
    return json.loads(sp.check_output([sys.executable, '-B', '-c', source, str(slot)], timeout=4))


def geoip_fixture(*, bridge=False):
    # GeoIPList.entry -> (country code, CIDR) -> (IPv4, prefix).
    def field(number, raw):
        assert len(raw) < 128
        return bytes([number * 8 + 2, len(raw)]) + raw
    countries = [(b'XY', 10), (b'ZZ', 20)]
    if bridge:
        countries.append((b'PRIVATE', 11))
    return b''.join(field(1, field(1, name) + field(2, field(1, bytes([192, 0, 2, last])) + b'\x10\x20'))
                    for name, last in countries)


def main(mode):
    loopback_only()
    for family in ('-4', '-6'):
        assert not sp.check_output(['/usr/sbin/ip', family, 'route', 'show', 'default'])
    emit('isolation', loopback_only=True, no_default_routes=True, manager='modeled')
    portal = mode.startswith('portal-')
    retained_native = mode in ('portal-retained-native', 'portal-retained-native-default')
    roundtrip = retained_native or mode in ('roundtrip', 'portal-roundtrip', 'portal-ip-if-nonmatch')
    has_acl = mode not in ('portal-ip-if-nonmatch', 'portal-retained-native-default')
    composed_key = { 'portal-retained-native': 'retainedNative',
                     'portal-retained-native-default': 'retainedNativeDefault' }.get(mode, 'withAcl' if has_acl else 'withoutAcl')
    composed = json.loads(Path('/fixture/portal.json').read_bytes())[composed_key] if portal else {}
    cert_agent = CONF.parent / 'cert.pem'
    pin = None
    if portal:
        # Shared native parse and test of the real generated geo policy, not
        # existing host geodata. The default asset directory is the ELF's.
        (XRAY.parent / 'geoip.dat').write_bytes(geoip_fixture(bridge=retained_native))
        agentport, mainport, extra_port = 19105, 19101, 19102
        retained = tuple(r['port'] for r in composed['before']['main']['inbounds']
                         if r['tag'].startswith('rebuild-rp-conn-'))
        assert retained == ((19103,) if mode == 'portal-retained-native-default' else (19103, 19104))
        store = Path('/var/lib/cc-agent')
    else:
        with socket.socket() as a, socket.socket() as b, socket.socket() as c, socket.socket() as d:
            for sock, port in ((a, 0), (b, 0), (c, 0), (d, API_PORT)):
                sock.bind(('127.0.0.1', port))
            agentport, mainport, extra_port = (s.getsockname()[1] for s in (a,b,c))
        retained = ()
        store = ROOT / 'store'
    slots = ROOT / 'slots'
    model_lock = ROOT / 'system'
    for directory in (store, slots, model_lock):
        directory.mkdir(mode=0o700, parents=True)
    user1, user2, user3 = [dict(id=str(uuid4()), email=f'fixture{n}@example.invalid', flow='') for n in range(3)]
    agent: dict[str, Any] = dict(listen=f'127.0.0.1:{agentport}', xray_api=f'127.0.0.1:{API_PORT}', token=TOKEN,
                 data_dir=str(store), inbound_tag=TAG, inbounds=[dict(tag=TAG, flow=VISION)])
    if portal:
        agent = composed['before']['agent']
    publish(CONF, agent)
    CONF.chmod(0o640)
    cert, key = ((BOOT.parent / 'cert.pem', BOOT.parent / 'key.pem') if portal
                 else (ROOT / 'cert.pem', ROOT / 'key.pem'))
    sp.run(['/usr/bin/openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'ec', '-pkeyopt',
            'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=portal.example.invalid',
            '-out', cert, '-keyout', key], check=True, capture_output=True, timeout=5)
    past: dict[str, Any] = dict(log=dict(loglevel='warning'), stats={},
                api=dict(tag='api', services=['HandlerService', 'RoutingService', 'StatsService']),
                inbounds=[dict(tag=API, listen='127.0.0.1', port=API_PORT, protocol='dokodemo-door',
                               settings=dict(address='127.0.0.1')),
                          dict(tag=TAG, listen='127.0.0.1', port=mainport, protocol='vless',
                               settings=dict(decryption='none', clients=[]),
                               streamSettings=dict(network='tcp', security='tls', tlsSettings=dict(
                                   certificates=[dict(certificateFile=str(cert), keyFile=str(key))])))],
                outbounds=[dict(tag='refuse', protocol='blackhole')],
                routing=dict(domainStrategy='AsIs', rules=[
                    dict(type='field', ruleTag='api-rule', inboundTag=[API], outboundTag='api'),
                    dict(type='field', ruleTag='payload', network='tcp,udp', outboundTag='refuse')]))
    if portal:
        past = composed['before']['main']
        assert cert_agent == Path(agent['tls']['cert'])
        key_agent = Path(agent['tls']['key'])
        sp.run(['/usr/bin/openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'ec', '-pkeyopt',
                'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=fixture-agent.invalid',
                '-out', cert_agent, '-keyout', key_agent], check=True, capture_output=True, timeout=5)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert_agent.read_text())).hexdigest()
    publish(BOOT, past)
    cores = []

    def boot():
        # Match the conservative btime rounding bound, not a modified guard.
        time.sleep(1.07)
        with (ROOT / f'core-{len(cores)}.log').open('xb') as log:
            proc = sp.Popen([XRAY, 'run', '-config', BOOT], stdout=log, stderr=log, stdin=sp.DEVNULL)
        cores.append(proc)
        want_extra = any(r['tag'] == EXTRA for r in json.loads(BOOT.read_bytes())['inbounds'])
        def ready():
            assert proc.poll() is None, 'Xray failed to boot'
            if portal:
                # Independent IPv4 reachability check, before the writer's
                # stricter procfs ownership/shape check.
                try:
                    for port in (API_PORT, mainport, *retained, *((extra_port,) if want_extra else ())):
                        socket.create_connection(('127.0.0.1', port), timeout=.2).close()
                except OSError:
                    return False
                return True
            try:
                _sockets({API_PORT: proc.pid, mainport: proc.pid, extra_port: proc.pid if want_extra else None})
            except WindowError:
                return False
            return True
        wait_for(ready)
        return proc

    core = boot()
    cgroup = ROOT / 'fake-system.slice'
    cgroup.mkdir()
    class TLSNative(Native):
        def call(self, path, method='GET', data=None):
            trust = ssl.create_default_context(cafile=str(cert_agent))
            # Stock leaf is CN-only, not named for the loopback observer. The
            # fixture already trusts its unique self-signed leaf explicitly.
            trust.check_hostname = False
            with_client = http.client.HTTPSConnection('127.0.0.1', self.port, timeout=1, context=trust)
            try:
                with_client.request(method, path, json.dumps(data) if data is not None else None,
                                    {'Authorization': 'Bearer ' + TOKEN, 'Content-Type': 'application/json'})
                response = with_client.getresponse()
                assert response.status == 200
                return json.loads(response.read(1 << 20))
            finally:
                with_client.close()

    mgr = (TLSNative if portal else Native)(cgroup, agentport, lambda: core)
    actions = []

    def read_named(tags, users):
        for tag in tags:
            raw = sp.check_output([XRAY, 'api', 'inbounduser', f'--server=127.0.0.1:{API_PORT}', '-t=1', '-tag='+tag], timeout=4)
            got = sorted((u['email'], u['account']['id'], u['account'].get('flow',''), u.get('level',0))
                         for u in json.loads(raw)['users'])
            assert got == sorted((u['email'], u['id'], FLOW[tag], 0) for u in users)
        emit('exact-native-users', tags=list(tags), count=len(users))

    def sync(users, add):
        got = mgr.call('/sync', 'POST', {'users': users})
        assert got == dict(added=add, removed=0, errors=0, total=len(users))
        emit('authenticated-sync', http=200, added=add, users=len(users))

    def disk_count(count):
        return all(len(r['settings']['clients']) == count for r in json.loads(BOOT.read_bytes())['inbounds'] if r['tag'] in FLOW)

    def runner(argv, timeout):
        nonlocal core
        command = tuple(argv)
        if command in (STOP, RESTART, START):
            actions.append(command[1])
        if command == STOP and roundtrip and len(actions) == 4:
            assert disk_count(1), 'the late delta was not left for the stock stop flush'
        if command == RESTART:
            exit_child(core)
            core = boot()
            mgr.xray_generation += 1
            return ''
        if command == START:
            # Stock config must predate the new process, despite btime rounding.
            time.sleep(1.07)
        return mgr(argv, timeout)

    def execute(slot, plan, users, *, effects=True, expected=None, fixture=True):
        def routes_for(_phase, snap):
            tags = [r['tag'] for r in json.loads(snap.main.data)['inbounds'] if r['tag'] in FLOW]
            if portal:
                cases = [('192.0.2.38', 'rebuild-rp-egress-44444444')]
                if has_acl:
                    cases += [('192.0.2.10', 'block'), ('192.0.2.20', 'rebuild-rp-egress-55555555')]
                return tuple(RouteCheck(t, 'tcp', 443, outbound, target_ip=ip) for t in tags
                             for ip, outbound in cases)
            return tuple(RouteCheck(t, 'tcp', 443, 'refuse', target_ip='192.0.2.38') for t in tags)
        return run_membership_window(plan, tuple(sorted(NamedUser(u['email'], u['id']) for u in users)),
                                     expected_main=_read(BOOT), expected_agent=_read(CONF), slot=slot,
                                     flock=flock, run=runner, verify_authority=lambda: True, routes_for=routes_for,
                                     expected_processes=expected, deadline=time.monotonic()+74, effects=effects,
                                     _fixture=(BOOT, CONF, AGENT, XRAY, mgr.root, (PROOF, XRAY, BOOT)) if fixture else None,
                                     **({'agent_cert_sha256': '0' * 64 if mode == 'portal-pin' else pin} if portal else {}))

    def make(before_main, before_conf, after_main, after_conf, *, native=retained_native):
        return MembershipPlan(tag=EXTRA, main_before=before_main, agent_before=before_conf,
                              main_after=after_main, agent_after=after_conf, _fixture_retained_native=native)

    stack = ExitStack()
    traffic = None
    try:
        sync([user1], 1)
        wait_for(lambda: disk_count(1))
        read_named([TAG], [user1])
        before_main, before_conf = BOOT.read_bytes(), CONF.read_bytes()

        target = copy.deepcopy(json.loads(before_main))
        target['inbounds'].append(dict(tag=EXTRA, listen='127.0.0.1', port=extra_port, protocol='vless',
                                       settings=dict(decryption='none', clients=[]),
                                       streamSettings=dict(network='ws', security='none', wsSettings=dict(path='/fixture'))))
        agent['inbounds'].append(dict(tag=EXTRA, flow=''))
        if portal:
            target, agent = (composed['after'][k] for k in ('main', 'agent'))
            # A normal agent persist populates the managed primary clients;
            # the composer target has no enrolled fixture clients at input.
            emit('composer-preimage', wildcard_subscriber=True, retained_reverse_listeners=len(retained),
                 stock_agent_tls=True, strategy=past['routing']['domainStrategy'])
        plan = make(before_main, before_conf, json.dumps(target).encode(), json.dumps(agent).encode())
        if retained_native:
            from rebuildMembershipRetainedNative import Traffic, retained_plan_negatives
            try:
                make(plan.main_before, plan.agent_before, plan.main_after, plan.agent_after, native=False)
            except WindowError as error:
                assert error.code == PLAN
                emit('default-plan-refused', fixture_override_required=True)
            else:
                raise AssertionError('retained native shape escaped the fixture validator')
            retained_plan_negatives(plan, make, target, agent, user1)
            traffic = Traffic(stack, composed)
            traffic.attach(user1)
            traffic.stage('before', core, [user1], [0])
        if portal:
            for edit in (
                lambda m: m['routing']['rules'][-1]['inboundTag'].pop(),
                lambda m: next(r for r in m['routing']['rules'] if r.get('ruleTag') ==
                               ('rebuild-policy-default' if mode == 'portal-retained-native-default'
                                else 'rebuild-policy-geo-0-domain')).update(outboundTag='block'),
                lambda m: m['routing'].update(domainStrategy='AsIs'),
                lambda m: m['inbounds'][-1]['settings']['clients'][0].update(id=str(uuid4())),
                lambda m: m['inbounds'][-1]['settings'].update(decryption='unproved'),
                lambda m: m['inbounds'][-1]['streamSettings'].update(network='kcp'),
                lambda m: next(r for r in m['inbounds'] if r['tag'] == EXTRA)['streamSettings'].update(
                    tcpSettings={'acceptProxyProtocol': True}),
            ):
                drift = copy.deepcopy(target)
                edit(drift)
                try:
                    make(before_main, before_conf, json.dumps(drift).encode(), json.dumps(agent).encode())
                except WindowError:
                    pass
                else:
                    raise AssertionError('unproved portal shape admitted')
        slot = slots / 'add'
        with HostMainFlock(model_lock) as flock:
            if roundtrip:
                try:
                    execute(slot, plan, [user1], effects=False)
                except WindowError as error:
                    assert error.code == DISABLED and not actions and not slot.exists()
                else:
                    raise AssertionError('default effects gate bypassed')
                if portal:
                    with patch.object(host, 'DIRECT_LOCK', model_lock):
                        try:
                            execute(slot, plan, [user1], fixture=False)
                        except WindowError as error:
                            assert error.code == DISABLED and not actions and not slot.exists()
                        else:
                            raise AssertionError('portal effects escaped the fixture gate')
                    if retained_native:
                        emit('effects-gates-refused', dispatched=False, journal_created=False)
                try:
                    add = execute(slot, plan, [user1])
                except WindowError:
                    emit('add-refused', **cold(slot))
                    raise
                settled = cold(slot)
                assert settled == dict(outcome='VERIFIED', pending=None, acknowledged=list(STEPS), artifacts_verified=True)
                emit('add', **settled)
                assert add.agent_config.data == plan.agent_after
                assert _read(BOOT) == add.main and _read(CONF) == add.agent_config
                read_named([TAG, EXTRA], [user1])
                if traffic is not None:
                    traffic.stage('after-add', core, [user1], [0, 1])
                sync([user1], 0)
                sync([user1, user2], 1)
                if portal:
                    read_named([TAG, EXTRA], [user1, user2])
                if traffic is not None:
                    traffic.stage('after-user-delta', core, [user2], [0, 1])
                assert disk_count(1)
                # Reverse only the confirmed old configuration, with the current
                # ACK's process generations and its independently refreshed users.
                drop = make(BOOT.read_bytes(), add.agent_config.data, (slot / 'before-main').read_bytes(),
                            (slot / 'before-agent').read_bytes())
                reverse = slots / 'drop'
                try:
                    done = execute(reverse, drop, [user1, user2], expected=(add.xray, add.agent))
                except WindowError:
                    emit('drop-refused', **cold(reverse))
                    raise
                settled = cold(reverse)
                assert settled['outcome'] == 'VERIFIED' and settled['artifacts_verified']
                journal = json.loads((reverse / 'state.json').read_bytes())
                assert journal['baseline']['main']['metadata'] == list(done.main.metadata)
                assert journal['baseline']['agent']['metadata'] == list(done.agent_config.metadata)
                assert done.agent_config.metadata[0] == 0o640
                for step, before, after in (('replace-main', 'main', done.main), ('replace-agent', 'agent', done.agent_config)):
                    ack = journal['acks'][step]
                    assert ack['intent']['before'] == journal['acks']['capture']['witness'][before]
                    assert ack['intent']['staged']['generation'][:2] == ack['witness']['generation'][:2] == list(after.generation[:2])
                    assert ack['witness']['generation'] == list(after.generation)
                assert (reverse / 'drained-main').read_bytes() != (reverse / 'before-main').read_bytes()
                assert done.agent_config.data == before_conf
                assert actions == ['stop', 'restart', 'start'] * 2
                if portal:
                    rows = json.loads(BOOT.read_bytes())['inbounds']
                    assert [r for r in rows if r['port'] in retained] == [r for r in past['inbounds'] if r['port'] in retained]
                    assert json.loads(BOOT.read_bytes())['routing'] == past['routing']
                    _sockets({extra_port: None})
                else:
                    _sockets({extra_port: None, mainport: core.pid, API_PORT: core.pid, agentport: mgr.agent.pid})
                read_named([TAG], [user1, user2])
                if traffic is not None:
                    # Compare the whole original MAIN after substituting only
                    # the primary's exact late-drained rows from the inverse.
                    expected = json.loads(before_main)
                    drained = json.loads((reverse / 'drained-main').read_bytes())
                    next(r for r in expected['inbounds'] if r['tag'] == TAG)['settings']['clients'] = next(
                        r for r in drained['inbounds'] if r['tag'] == TAG)['settings']['clients']
                    assert host._json_bytes(expected) == host._json_bytes(json.loads(done.main.data))
                    emit('inverse-retained-main', exact_except_late_subscriber_rows=True, extra_port_absent=True)
                    traffic.stage('after-inverse', core, [user1, user2], [0])
                sync([user1, user2, user3], 1)
                read_named([TAG], [user1, user2, user3])
                emit('drop', added_port_absent=True, stock_drain_replaced_main=True, **settled)
            elif mode == 'config-drift':
                # New same-byte config inode can no longer be attributed to
                # the already-running stock executable.
                publish_bytes(CONF, before_conf)
                CONF.chmod(0o640)
                try:
                    execute(slot, plan, [user1])
                except WindowError as error:
                    assert error.code == UNPROVED and not actions and not slot.exists()
                else:
                    raise AssertionError('old agent adopted a new disk generation')
                emit('config-drift', stopped=False, journal_created=False)
            elif mode == 'portal-pin':
                with patch.object(host, '_request_health', side_effect=AssertionError) as request:
                    try:
                        execute(slot, plan, [user1])
                    except WindowError as error:
                        assert error.code == UNPROVED and not actions and not slot.exists()
                    else:
                        raise AssertionError('wrong cert passed preflight')
                    request.assert_not_called()
                emit(mode, stopped=False, journal_created=False, bearer_sent=False)
            elif mode in ('port-conflict', 'portal-conflict'):
                with socket.socket(socket.AF_INET6 if mode == 'portal-conflict' else socket.AF_INET) as foreign:
                    foreign.bind(('::' if mode == 'portal-conflict' else '127.0.0.1', extra_port))
                    foreign.listen(1)
                    try:
                        execute(slot, plan, [user1])
                    except WindowError as error:
                        assert error.code == UNPROVED and not actions and not slot.exists()
                    else:
                        raise AssertionError('occupied listen port passed preflight')
                emit(mode, stopped=False, journal_created=False)
            elif mode in ('terminal-reply-loss', 'portal-terminal-reply-loss'):
                ack = MembershipJournal.ack
                def cut_after_ack(self, phase, *args, **kwargs):
                    ack(self, phase, *args, **kwargs)
                    if phase == 'reconcile':
                        raise BrokenPipeError('synthetic loss after terminal fsync')
                with patch.object(MembershipJournal, 'ack', cut_after_ack):
                    try:
                        execute(slot, plan, [user1])
                    except WindowError as error:
                        assert error.code == UNKNOWN
                    else:
                        raise AssertionError('missing reply became success')
                seen = cold(slot)
                assert seen == dict(outcome='VERIFIED', pending=None, acknowledged=list(STEPS), artifacts_verified=True)
                try:
                    execute(slot, plan, [user1])
                except WindowError as error:
                    assert error.code == UNKNOWN
                else:
                    raise AssertionError('local terminal witness granted replay')
                assert actions == ['stop', 'restart', 'start'] and cold(slot) == seen
                read_named([TAG, EXTRA], [user1])
                emit('terminal-reply-loss', caller='UNKNOWN', durable_local_outcome=seen['outcome'], manager_actions=actions)
            else:
                index = STEPS.index(mode)
                ack = MembershipJournal.ack
                def cut(self, phase, *args, **kwargs):
                    if phase == mode:
                        assert cold(slot)['pending'] == phase
                        raise BrokenPipeError('synthetic lost reply after native effect')
                    return ack(self, phase, *args, **kwargs)
                with patch.object(MembershipJournal, 'ack', cut):
                    try:
                        execute(slot, plan, [user1])
                    except WindowError as error:
                        assert error.code == UNKNOWN
                    else:
                        raise AssertionError('missing reply became success')
                seen = cold(slot)
                assert seen == dict(outcome='UNKNOWN', pending=mode, acknowledged=list(STEPS[:index]), artifacts_verified=True)
                assert (BOOT.read_bytes() != before_main) == (index >= STEPS.index('replace-main'))
                assert (CONF.read_bytes() != before_conf) == (index >= STEPS.index('replace-agent'))
                assert (mgr.agent.poll() is None) == (index >= STEPS.index('start-agent'))
                wanted = ['stop'] + (['restart'] if index >= STEPS.index('restart-xray') else []) + (
                    ['start'] if index >= STEPS.index('start-agent') else [])
                assert actions == wanted
                # A new invocation refuses this slot even if visible images
                # happen to match a candidate; no stop/start/publish follows.
                try:
                    execute(slot, plan, [user1])
                except WindowError as error:
                    assert error.code == UNKNOWN
                else:
                    raise AssertionError('unsettled slot accepted replay')
                assert actions == wanted and cold(slot) == seen
                emit('loss-after-effect', main_is_new=BOOT.read_bytes()!=before_main,
                     agent_config_is_new=CONF.read_bytes()!=before_conf, manager_actions=actions, **seen)
    finally:
        try:
            stack.close()
        finally:
            mgr.close()
        assert mgr.agent.returncode == 0
        emit('child-wait', pid=mgr.agent.pid, status=mgr.agent.returncode)
        for proc in cores:
            if proc.returncode is None:
                exit_child(proc)
        _sockets(dict.fromkeys([agentport, mainport, extra_port, API_PORT, *retained]))
    emit('PASS', row=mode)


if __name__ == '__main__':
    main(sys.argv[1])
