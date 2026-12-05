"""Native stock agent/Xray in a private fixture; manager and cgroup modeled."""
import copy
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time
from unittest.mock import patch
from uuid import uuid4

from rebuildTransitMainWindowNative import AGENT, BOOT, CONF, ROOT, TAG, TOKEN, Native, loopback_only, publish, publish_bytes
from rebuildMembershipJournal import MembershipJournal, STEPS, observe
from rebuildMembershipPlan import API, API_PORT, MembershipPlan, NamedUser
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


def main(mode):
    loopback_only()
    for family in ('-4', '-6'):
        assert not sp.check_output(['/usr/sbin/ip', family, 'route', 'show', 'default'])
    emit('isolation', loopback_only=True, no_default_routes=True, manager='modeled')
    with socket.socket() as a, socket.socket() as b, socket.socket() as c, socket.socket() as d:
        for sock, port in ((a, 0), (b, 0), (c, 0), (d, API_PORT)):
            sock.bind(('127.0.0.1', port))
        agentport, mainport, extra_port = (s.getsockname()[1] for s in (a,b,c))
    store = ROOT / 'store'
    slots = ROOT / 'slots'
    model_lock = ROOT / 'system'
    for directory in (store, slots, model_lock):
        directory.mkdir(mode=0o700)
    user1, user2, user3 = [dict(id=str(uuid4()), email=f'fixture{n}@example.invalid', flow='') for n in range(3)]
    agent = dict(listen=f'127.0.0.1:{agentport}', xray_api=f'127.0.0.1:{API_PORT}', token=TOKEN,
                 data_dir=str(store), inbound_tag=TAG, inbounds=[dict(tag=TAG, flow=VISION)])
    publish(CONF, agent)
    CONF.chmod(0o640)
    cert, key = ROOT / 'cert.pem', ROOT / 'key.pem'
    sp.run(['/usr/bin/openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'ec', '-pkeyopt',
            'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=portal.example.invalid',
            '-out', cert, '-keyout', key], check=True, capture_output=True, timeout=5)
    past = dict(log=dict(loglevel='warning'), stats={},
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
    mgr = Native(cgroup, agentport, lambda: core)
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
        return all(len(r['settings']['clients']) == count for r in json.loads(BOOT.read_bytes())['inbounds'] if r['protocol']=='vless')

    def runner(argv, timeout):
        nonlocal core
        command = tuple(argv)
        if command in (STOP, RESTART, START):
            actions.append(command[1])
        if command == STOP and mode == 'roundtrip' and len(actions) == 4:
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

    def execute(slot, plan, users, *, effects=True, expected=None):
        def routes_for(_phase, snap):
            tags = [r['tag'] for r in json.loads(snap.main.data)['inbounds'] if r['protocol']=='vless']
            return tuple(RouteCheck(t, 'tcp', 443, 'refuse', target_ip='192.0.2.38') for t in tags)
        return run_membership_window(plan, tuple(sorted(NamedUser(u['email'], u['id']) for u in users)),
                                     expected_main=_read(BOOT), expected_agent=_read(CONF), slot=slot,
                                     flock=flock, run=runner, verify_authority=lambda: True, routes_for=routes_for,
                                     expected_processes=expected, deadline=time.monotonic()+74, effects=effects,
                                     _fixture=(BOOT, CONF, AGENT, XRAY, mgr.root, (PROOF, XRAY, BOOT)))

    def make(before_main, before_conf, after_main, after_conf):
        return MembershipPlan(tag=EXTRA, main_before=before_main, agent_before=before_conf,
                              main_after=after_main, agent_after=after_conf)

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
        plan = make(before_main, before_conf, json.dumps(target).encode(), json.dumps(agent).encode())
        slot = slots / 'add'
        with HostMainFlock(model_lock) as flock:
            if mode == 'roundtrip':
                try:
                    execute(slot, plan, [user1], effects=False)
                except WindowError as error:
                    assert error.code == DISABLED and not actions and not slot.exists()
                else:
                    raise AssertionError('default effects gate bypassed')
                add = execute(slot, plan, [user1])
                settled = cold(slot)
                assert settled == dict(outcome='VERIFIED', pending=None, acknowledged=list(STEPS), artifacts_verified=True)
                emit('add', **settled)
                assert add.agent_config.data == plan.agent_after
                assert _read(BOOT) == add.main and _read(CONF) == add.agent_config
                read_named([TAG, EXTRA], [user1])
                sync([user1], 0)
                sync([user1, user2], 1)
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
                _sockets({extra_port: None, mainport: core.pid, API_PORT: core.pid, agentport: mgr.agent.pid})
                read_named([TAG], [user1, user2])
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
            elif mode == 'port-conflict':
                with socket.socket() as foreign:
                    foreign.bind(('127.0.0.1', extra_port))
                    foreign.listen(1)
                    try:
                        execute(slot, plan, [user1])
                    except WindowError as error:
                        assert error.code == UNPROVED and not actions and not slot.exists()
                    else:
                        raise AssertionError('occupied listen port passed preflight')
                emit('port-conflict', stopped=False, journal_created=False)
            elif mode == 'terminal-reply-loss':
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
        mgr.close()
        assert mgr.agent.returncode == 0
        emit('child-wait', pid=mgr.agent.pid, status=mgr.agent.returncode)
        for proc in cores:
            if proc.returncode is None:
                exit_child(proc)
        _sockets(dict.fromkeys([agentport, mainport, extra_port, API_PORT]))
    emit('PASS', row=mode)


if __name__ == '__main__':
    main(sys.argv[1])
