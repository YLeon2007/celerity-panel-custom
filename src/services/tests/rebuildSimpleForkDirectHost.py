"""Run real stock DIRECT dispatch and CAS; model systemd, sockets and Xray API."""
import copy
import json
import sys
import unittest
from uuid import uuid4

from rebuildRelayDirectReattestHost import RuntimeReattest


def exercise(f, images):
    h = f.h
    f.stage_pinned_network()
    f.boot = f.old_boot
    f.manifest['runtime']['invocations'] = [f.units[n]['InvocationID'] for n in f.watch]
    f.manifest['runtime']['boot'] = f.boot
    f.manifest['runtime']['pids'] = [f.units[n]['MainPID'] for n in f.watch]
    f.save_manifest()
    x, *vpn = f.watch
    f.units[h['B']].update(UnitFileState='', FragmentPath='', ControlGroup='', ExecStart='', InvocationID='')
    for name in (x, h['IKE']):
        f.put(f.units[name]['FragmentPath'], b'# modeled fixture unit\n', 0o644)
    f.put(h['XRAY'], b'modeled fixture executable', 0o755)
    # Use the stock fixture's pinned Install-shaped opening and bridge unit wire.
    seed, _ = f.apply_fixture()
    profiles = {'main': h['MAIN'], 'bridge': h['BRIDGE']}
    preserved = [h['NET'], h['NFT_FILE'], h['DROP'], h['NAMES']['chap']]
    network = [h['apply_profile_read'](path) for path in preserved]
    vpn_units = [copy.deepcopy(f.units[n]) for n in vpn]
    restarts = []
    command, sc = h['command'], h['sc']

    def installed_main():
        return json.loads(f.physical(h['MAIN']).read_bytes())

    def modeled_command(*args, **kwargs):
        if args[:3] == (h['XRAY'], 'api', 'inbounduser'):
            data = installed_main()
            api = next(row for row in data['inbounds'] if row['tag'] == 'API_INBOUND')
            _, _, _, server, tag = args
            f.assertEqual(server, f'--server=127.0.0.1:{api["port"]}')
            row = next(row for row in data['inbounds'] if '-tag=' + row['tag'] == tag)
            f.assertEqual(row['settings']['clients'], [])
            return b'{}'
        return command(*args, **kwargs)

    def modeled_sc(*args, **kwargs):
        if args != ('restart', x):
            return sc(*args, **kwargs)
        data = installed_main()
        old_pid = f.units[x]['MainPID']
        pid = str(21 + len(restarts))
        f.units[x].update(MainPID=pid, InvocationID=f'{int(pid) + 100:032x}')
        f.starts[pid] = int(pid) + 200
        f.rows = [(p, a, n, ids) for p, a, n, ids in f.rows if ids != [old_pid]]
        for row in data['inbounds']:
            networks = ('tcp', 'udp') if row['tag'] == h['FOLLOW_RELAY_SOCKS'] or row['tag'].startswith('relay-l2tp-') else ('tcp',)
            for protocol in networks:
                f.rows.append((protocol, row.get('listen', '0.0.0.0'), row['port'], [pid]))
        restarts.append(pid)

    in_cgroup = h['in_cgroup']
    h.update(command=modeled_command, sc=modeled_sc, xray_users=f.xray_users,
             in_cgroup=lambda pid, u: str(pid) == u['MainPID'] if u.get('ControlGroup') == '/xray' else in_cgroup(pid, u))

    def reply(action, **kwargs):
        status, out, err = f.call(action, **kwargs)
        f.assertEqual((status, err), (0, ''), (action, status, err))
        return json.loads(out)

    def stage(pair):
        params = {**seed, 'stageId': str(uuid4()), 'profiles': {}}
        for profile, path in profiles.items():
            raw = pair[profile].encode()
            f.put(path + '.rebuild-' + params['stageId'] + '.json', raw, 0o600)
            params['profiles'][profile] = h['digest'](raw)
        return params

    def clean(params):
        for path in profiles.values():
            f.physical(path + '.rebuild-' + params['stageId'] + '.json').unlink()

    def settle(params):
        owned = 'currentApply' in h['read_manifest'](f.token)[2]
        if owned:
            before = reply('observe-ordinary-scoped-authority', nodeId=f.node)
            before_check = reply('check-apply-network')['proof']
        prepared = reply('prepare-apply-network')['proof']
        if owned:
            f.assertEqual(prepared, before_check)
            f.assertEqual(reply('observe-ordinary-scoped-authority', nodeId=f.node), before)
        f.assertEqual(reply('verify-apply-network', proof=prepared)['proof'], prepared)
        proof = reply('publish-apply-profiles', **{**params, 'proof': prepared})['proof']
        f.assertNotEqual(prepared, proof)
        pending = h['read_manifest'](f.token)[2]
        f.assertEqual(pending['phase'], h['APPLY_PROFILES_PHASE'])
        opening = f.image()
        # A pending publication is not an admitted starting point for inverse
        # or replay. Only its original restart and finalization may settle it.
        f.assertEqual(f.call('prepare-apply-network'), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
        f.assertEqual(f.image(), opening)
        f.assertEqual(reply('restart-apply-network', proof=proof)['proof'], proof)
        f.assertEqual(reply('finalize-apply-profiles', proof=proof)['proof'], proof)
        settled = h['read_manifest'](f.token)[2]
        f.assertNotIn('applyPending', settled)
        f.assertEqual(settled['currentApply']['nodeId'], f.node)
        f.assertFalse(settled['currentApply']['bridgeActive'])
        for profile, path in profiles.items():
            observed = h['file_pin'](*h['apply_profile_read'](path))
            f.assertEqual(settled['currentApply']['files'][profile], observed)
            f.assertEqual(observed[0]['data'], params['profiles'][profile])
        if owned:
            after = reply('observe-ordinary-scoped-authority', nodeId=f.node)
            f.assertNotEqual(after['receipt'], before['receipt'])
            f.assertNotEqual(after['generation'], before['generation'])
            f.assertNotEqual(reply('check-apply-network')['proof'], prepared)
        clean(params)
        return settled['currentApply']['files']

    clean(seed)
    detached = settle(stage(images['detached']))
    for name in ('simple', 'foreign'):
        adjacent = stage(images[name])
        adjacent['proof'] = reply('check-apply-network')['proof']
        before = f.image()
        f.assertEqual(f.call('publish-apply-profiles', **adjacent), (70, '', 'DIRECT_CANDIDATE_INVALID\n'))
        f.assertEqual(f.image(), before)
        f.assertFalse(h['NETWORK_UPGRADE_ENTERED'])
        clean(adjacent)
    mismatch = stage(images['exact'])
    mismatch['proof'] = reply('check-apply-network')['proof']
    # Same decoded JSON, wrong exact staged bytes: no fresh manifest or rename.
    f.put(h['MAIN'] + '.rebuild-' + mismatch['stageId'] + '.json', (images['exact']['main'] + '\n').encode(), 0o600)
    before = f.image()
    f.assertEqual(f.call('publish-apply-profiles', **mismatch), (70, '', 'DIRECT_ROLLBACK_DRIFT\n'))
    f.assertEqual(f.image(), before)
    f.assertFalse(h['NETWORK_UPGRADE_ENTERED'])
    clean(mismatch)
    for name in ('exact', 'ordinary'):
        attached = settle(stage(images[name]))
        restored = settle(stage(images['detached']))
        for profile, path in profiles.items():
            f.assertEqual(detached[profile][0], restored[profile][0])
            f.assertNotEqual(detached[profile][1], attached[profile][1])
            f.assertNotEqual(attached[profile][1], restored[profile][1])
            f.assertEqual(f.physical(path).read_bytes(), images['detached'][profile].encode())
        # Unchanged BRIDGE bytes still have a new generation after managed putPair.
        f.assertEqual(detached['bridge'][0], attached['bridge'][0])
        detached = restored
    f.assertEqual(len(restarts), 5)
    f.assertEqual([h['apply_profile_read'](path) for path in preserved], network)
    f.assertEqual([f.units[n] for n in vpn], vpn_units)


if __name__ == '__main__':
    fixture = RuntimeReattest()
    # Propagate the original assertion as a real failing child wait.
    try:
        fixture.setUp()
        exercise(fixture, json.load(sys.stdin))
    finally:
        fixture.doCleanups()
    print('DIRECT: exact managed fork and ordinary inverses accepted; unmanaged and foreign policy refused')