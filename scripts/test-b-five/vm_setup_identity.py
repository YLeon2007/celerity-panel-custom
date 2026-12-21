"""Single joined stock Setup identity book and read-only relay serial witness."""
import base64
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import time
import uuid


SCHEMA = 'c3-test-b-setup-identity/v1'
PORTAL = '10.77.57.2'
ROLES = {'R1': '10.77.57.3', 'R2': '10.77.57.4', 'B': '10.77.57.6'}
WITNESSES = (
    ('B', 'control-before'), ('B', 'control-save'), ('R1', 'tofu-before'),
    ('R1', 'no-consent'), ('R1', 'stale'), ('R1', 'tofu'), ('R1', 'pinned-repeat'),
    ('R2', 'expected-before'), ('R2', 'wrong-fingerprint'), ('R2', 'expected'), ('B', 'control-close'),
)
OPERATIONS = (
    ('R1', 'no-consent', 409, 'SETUP_IDENTITY_APPROVAL_REQUIRED'),
    ('R1', 'stale', 412, 'SETUP_IDENTITY_STALE'),
    ('R1', 'tofu', 200, None), ('R1', 'pinned-repeat', 200, None),
    ('R2', 'wrong-fingerprint', 409, 'SETUP_IDENTITY_KEY_MISMATCH'), ('R2', 'expected', 200, None),
)
AGENT_SHA = 'e5f2456b62817b105d6294ded259695c14a4b924b961c1d5f671ca603d33b064'
HEX = r'[a-f0-9]'
BOOT = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
TAG = r'"[a-f0-9]{64}"'
MAIN = '/usr/local/etc/xray/config.json'


def need(ok, stage):
    if not ok:
        raise RuntimeError('SETUP_IDENTITY_' + stage.upper().replace('-', '_'))


def matches(text, pattern):
    return type(text) is str and re.fullmatch(pattern, text) is not None


def hexd(text, size):
    return matches(text, HEX + '{' + str(size) + '}')


def fingerprint(pin):
    need(hexd(pin, 64), 'PIN')
    return 'SHA256:' + base64.b64encode(bytes.fromhex(pin)).decode('ascii').rstrip('=')


def host_pin(public):
    need(len(public) < 512 and len(public.splitlines()) == 1, 'HOST_PUBLIC_KEY')
    fields = public.strip().split(maxsplit=2)
    need(len(fields) >= 2 and fields[0] == b'ssh-ed25519', 'HOST_PUBLIC_KEY')
    blob = base64.b64decode(fields[1], validate=True)
    need(len(blob) == 51 and blob.startswith(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'), 'HOST_PUBLIC_KEY')
    return hashlib.sha256(blob).hexdigest()


def ssh_counts(raw):
    # This is a server-side observable, not a transcript of USERAUTH packets.
    # Native negatives require no accepted or failed root authentication. The
    # exact no-USERAUTH-before-pin ordering is qualified separately offline.
    need(len(raw) < 128*1024, 'SSH_JOURNAL_BOUND')
    addr = re.escape(PORTAL.encode())
    suffix = rb' port [1-9][0-9]{0,4}(?: |$)'
    patterns = (rb'^Connection from ' + addr + suffix,
                rb'^Accepted publickey for root from ' + addr + suffix,
                rb'^(?:Failed [a-z0-9-]+|Postponed publickey) for root from ' + addr + suffix)
    return [sum(re.match(pattern, line) is not None for line in raw.splitlines()) for pattern in patterns]


def guest_snapshot(manifest):
    from vm_guest import RUN, cmd, digest, slot
    role = manifest['role']
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    machine = Path('/etc/machine-id').read_text().strip()
    pub = cmd('/usr/bin/ssh-keygen', '-y', '-f', str(RUN/'host_key'), timeout=2)
    # journalctl emits only a fixed-size projection to this local observer;
    # no message, key, stdout/stderr or configuration bytes cross the serial leg.
    journal = cmd('/usr/bin/journalctl', '-b', '-u', 'ssh.service', '-q', '-o', 'cat', '-n', '257',
                  '--no-pager', '--grep=^(Connection from |Accepted publickey for root from |Failed |Postponed publickey )', timeout=2)
    need(len(journal.splitlines()) < 257, 'SSH_JOURNAL_BOUND')
    counts = ssh_counts(journal)

    def file(path):
        path = Path(path)
        try:
            st = path.lstat()
        except FileNotFoundError:
            return None
        need(stat.S_ISREG(st.st_mode) and 0 < st.st_size < 64*1024**2, 'NATIVE_FILE')
        return digest(path)

    def unit(name, executable, config=None):
        raw = cmd('/usr/bin/systemctl', 'show', '-p', 'LoadState,ActiveState,SubState,MainPID,InvocationID,FragmentPath',
                  name+'.service', timeout=2)
        props = dict(line.split('=', 1) for line in raw.decode().splitlines())
        pid = int(props['MainPID'])
        state = props['LoadState'], props['ActiveState'], props['SubState']
        if pid == 0 and state in (('loaded', 'inactive', 'dead'), ('not-found', 'inactive', 'dead')):
            need(props['InvocationID'] == '', 'NATIVE_IDLE')
            return state[0]
        need(pid > 1 and state == ('loaded', 'active', 'running') and hexd(props['InvocationID'], 32) and
             props['FragmentPath'] == f'/etc/systemd/system/{name}.service', 'NATIVE_UNIT')
        proc = Path('/proc')/str(pid)
        argv = (proc/'cmdline').read_bytes().split(b'\0')
        need((proc/'exe').readlink() == Path(executable) and argv[0] == executable.encode() and
             (config is None or argv[1:] == [b'run', b'-config', config.encode(), b'']), 'NATIVE_EXEC')
        return {'pid': pid, 'invocation': props['InvocationID']}

    # Also look for a mistakenly installed MAIN unit on the control bridge.
    return {'boot': boot, 'machineId': machine, 'keySha256': host_pin(pub), 'ssh': counts,
            'mainSha256': file(MAIN), 'xraySha256': file('/usr/local/bin/xray'),
            'xray': unit('xray', '/usr/local/bin/xray', MAIN),
            'bridge': unit('xray-bridge', '/usr/local/bin/xray') if slot(role) == 'xray-bridge' else 'not-seeded',
            'agent': unit('cc-agent', '/usr/local/bin/cc-agent'), 'agentSha256': file('/usr/local/bin/cc-agent'),
            'agentConfigSha256': file('/etc/cc-agent/config.json')}


def activate(session, context, manifest):
    from vm_guest import WIZARD_SOURCE
    if WIZARD_SOURCE in manifest['files']:
        import vm_onboarding_wizard
        return vm_onboarding_wizard.run(session, context)
    return run(session, context)


def serve(wire, send, line, manifest):
    from vm_guest import serial_frame, WIZARD_SOURCE
    roster, observe = WITNESSES, lambda m, _: guest_snapshot(m)
    if WIZARD_SOURCE in manifest.get('files', {}):
        import vm_onboarding_wizard as wizard
        roster, observe = wizard.WITNESSES, wizard.guest_snapshot
    expected = [phase for role, phase in roster if role == manifest['role']]
    owner = None
    while line != b'POWEROFF':
        request = re.fullmatch(rb'SETUP_WITNESS ([a-f0-9]{32}) ([a-z-]{1,32})', line)
        need(request is not None and expected, 'WITNESS_COMMAND')
        token, phase = (v.decode('ascii') for v in request.groups())
        owner = token if owner is None else owner
        need(owner == token and phase == expected.pop(0), 'WITNESS_ORDER')
        frame = {'nonce': token, 'phase': phase, 'role': manifest['role']}
        try:
            frame['snapshot'] = observe(manifest, phase)
        except Exception:
            frame['snapshot'] = None  # no arbitrary guest error or journal output
        send(serial_frame('SETUP_WITNESS', frame))
        line = wire.readline(128).strip()
    return line


def validate_snapshot(row, role, boot):
    from native import ASSETS
    need(type(row) is dict and row.keys() == {'boot', 'machineId', 'keySha256', 'ssh', 'mainSha256',
         'xraySha256', 'xray', 'bridge', 'agent', 'agentSha256', 'agentConfigSha256'} and row['boot'] == boot and
         matches(boot, BOOT) and hexd(row['machineId'], 32) and hexd(row['keySha256'], 64) and
         row['xraySha256'] == ASSETS['xray'] and row['bridge'] == ('loaded' if role == 'B' else 'not-seeded') and
         type(row['ssh']) is list and len(row['ssh']) == 3 and all(type(n) is int and 0 <= n < 257 for n in row['ssh']) and
         0 < row['ssh'][1] <= row['ssh'][0], 'WITNESS_DTO')
    for key in ('mainSha256', 'agentSha256', 'agentConfigSha256'):
        need(row[key] is None or hexd(row[key], 64), 'WITNESS_DIGEST')
    for unit in ('xray', 'agent'):
        value = row[unit]
        need(value in ('loaded', 'not-found') or (type(value) is dict and value.keys() == {'pid', 'invocation'} and
             type(value['pid']) is int and 1 < value['pid'] < 2**31 and hexd(value['invocation'], 32)), 'WITNESS_UNIT')


def check_transition(role, phase, row, opening):
    if phase in ('control-before', 'control-save', 'control-close', 'tofu-before', 'no-consent', 'stale',
                 'expected-before', 'wrong-fingerprint'):
        need(row['mainSha256'] is row['agentSha256'] is row['agentConfigSha256'] is None and row['agent'] == 'not-found' and
             row['xray'] == ('not-found' if role == 'B' else 'loaded'), phase)
        if phase == 'wrong-fingerprint':
            need(row['ssh'][0] > opening['ssh'][0] and row['ssh'][1:] == opening['ssh'][1:] and
                 {**row, 'ssh': opening['ssh']} == opening, phase)
        else:
            need(row == opening, phase)
    else:
        need(row['keySha256'] == opening['keySha256'] and row['machineId'] == opening['machineId'] and
             row['ssh'][0] > opening['ssh'][0] and row['ssh'][1] > opening['ssh'][1] and row['ssh'][2] >= opening['ssh'][2] and
             row['mainSha256'] is not None and row['agentSha256'] == AGENT_SHA and row['agentConfigSha256'] is not None and
             type(row['xray']) is type(row['agent']) is dict and row['xray']['pid'] != row['agent']['pid'], phase)


# Separate process and driver, no panel cookies or authority to write. Check the
# exact original database/member before and after bounded primary-majority reads.
READ_MAJORITY = r'''
const { MongoClient } = require('mongodb');
const { uri, name, replica, member } = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const ms = 2500 * Number(process.env.TCG_SLOWDOWN || 1);
const opts = { readPreference: 'primary', readConcern: { level: 'majority' }, timeoutMS: ms };
const client = new MongoClient(uri, { ...opts, retryReads: false, retryWrites: false, maxPoolSize: 1 });
(async () => {
    try {
        const db = client.db(name), admin = db.admin();
        const check = async () => {
            const h = await admin.command({hello: 1}), c = await admin.command({replSetGetConfig: 1, commitmentStatus: true});
            if (h.isWritablePrimary !== true || h.me !== member || h.primary !== member ||
                h.hosts?.length !== 1 || h.hosts[0] !== member || c.commitmentStatus !== true ||
                c.config?._id !== h.setName || String(c.config.settings.replicaSetId) !== replica) throw Error();
        };
        await check();
        const projection = Object.fromEntries(('_id name ip type active cascadeRole status agentStatus agentVersion ' +
            'machineId sshHostKeySha256 setupIdentityTrustSource ssh.port ssh.username ssh.machineId ssh.hostKeySha256').split(' ').map(k => [k,1]));
        const cards = await db.collection('hynodes').find({}, {...opts, projection, limit: 4}).toArray();
        const empty = ['cascadelinks','hyusers','c3_rebuild_locks','c3_rebuild_membership_operations',
            'c3_rebuild_applied_profile_snapshots','c3_rebuild_main_recovery','c3_rebuild_l2tp_relay_grants','relayl2tpstates','l2tpusers'];
        for (const col of empty) if (await db.collection(col).findOne({}, {...opts, projection: {_id: 1}})) throw Error();
        const journal = await db.collection('rebuild_operations').find({}, {...opts, limit: 7,
            projection: {_id:1, kind:1, nodeId:1, status:1, error:1}}).toArray();
        await check();
        process.stdout.write(JSON.stringify({cards, journal}));
    } finally { await client.close(); }
})().catch(() => { process.exitCode = 1; });
'''


def majority_reader(runtime, app, env, uid, *, uri, db, replica, verify):
    from vm_timing import environment
    member = '127.0.0.1:27157'
    need(matches(db, r'c3_testb_[a-f0-9]{24}') and hexd(replica, 24) and callable(verify) and
         uri == f'mongodb://{member}/{db}?replicaSet=testb_{db[-24:]}&w=majority', 'MONGO_BINDING')
    data = json.dumps(dict(uri=uri, name=db, replica=replica, member=member)).encode()

    def read(timeout):
        verify()
        proc = subprocess.run([runtime/'bin/node', '-e', READ_MAJORITY], cwd=app, env={**env, **environment()},
                              user=uid, group=uid, extra_groups=() if uid is not None else None,
                              input=data, capture_output=True, timeout=timeout, umask=0o077)
        verify()
        need(proc.returncode == 0 and not proc.stderr and 0 < len(proc.stdout) < 8192, 'MONGO_READ')
        return json.loads(proc.stdout)
    return read


def operation_readback(journal, operations, ids):
    need(type(journal) is list and len(journal) <= len(operations), 'MONGO_OPERATION_ROSTER')
    expected = {row['operationId']: {'_id': row['operationId'], 'kind': 'node-setup', 'nodeId': ids[row['role']],
                **({'status': 'succeeded'} if row['status'] == 200 else {'status': 'failed', 'error': 'refused'})}
                for row in operations}
    seen = set()
    for row in journal:
        want = expected.get(row['_id'])
        need(want is not None and row['_id'] not in seen, 'MONGO_OPERATION_ROSTER')
        seen.add(row['_id'])
        if row['status'] == 'running':
            need(row == {**{k:v for k,v in want.items() if k != 'error'}, 'status': 'running'}, 'MONGO_OPERATION')
        else:
            need(row == want, 'MONGO_OPERATION')
    return len(seen) == len(expected) and all(row['status'] != 'running' for row in journal)


def check_unbound_card(row):
    fields = {'sshHostKeySha256', 'machineId', 'setupIdentityTrustSource'}
    need(not row.keys() & fields, 'MONGO_UNBOUND_IDENTITY')
    # The stock minute health sweep marks active Xray cards without an agent
    # token unknown without contacting the node. Native SSH and file witnesses
    # independently enforce zero Setup effects on unbound cards.
    need(row.get('status') in ('offline', 'unknown') and row.get('agentStatus') == 'unknown', 'MONGO_UNBOUND_HEALTH')


def run(session, context):
    from vm_guest import RUN
    from vm_timing import scaled
    end = time.monotonic() + scaled(535)
    readback = session.bind_observer(majority_reader)
    ids, operations, pinned = {}, [], {}

    def left(cap, *, intact=False):
        remaining = min(session.check(), end-time.monotonic())
        need(remaining >= scaled(cap) if intact else remaining > 0, 'BUDGET')
        return min(remaining, scaled(cap))

    def witness(role, phase, opening=None):
        result = context._rpc('setup-witness', {'role': role, 'phase': phase}, left(8))
        check_transition(role, phase, result, result if opening is None else opening)
        return result

    def create(role):
        raw = session.request('POST', '/api/nodes', expect=201, timeout=left(12), json_body={
            'name': role, 'ip': ROLES[role], 'type': 'xray', 'cascadeRole': 'standalone', 'port': 443, 'groups': [],
            'xray': {'transport': 'tcp', 'security': 'none', 'flow': '', 'inboundTag': 'vless-in',
                     'apiPort': 61000, 'agentPort': 62080, 'agentTls': True, 'extraInbounds': []},
            'ssh': {'port': 22, 'username': 'root', 'privateKey': (RUN/'client').read_text()},
        })
        node = raw.get('_id') if type(raw) is dict else None
        need(hexd(node, 24) and node not in ids.values(), 'CREATE')
        ids[role] = node

    def read(role):
        public = session.request('GET', f'/panel/nodes/{ids[role]}/setup-identity', expect=200, timeout=left(8))
        expected = {'status': 'unbound'} if role not in pinned else {'status': 'pinned',
            'pinnedFingerprint': fingerprint(pinned[role][0]), 'trustSource': pinned[role][2]}
        need(type(public) is dict and matches(public.get('cardTag'), TAG) and public == {**expected,
             'endpoint': {'host': ROLES[role], 'port': 22, 'username': 'root'}, 'cardTag': public['cardTag']}, 'PUBLIC_READ')
        read_end = time.monotonic() + left(12)
        # The stock advisory journal finishes asynchronously after the HTTP ACK.
        # Poll only the independent reader; never resend an operation.
        while True:
            remaining = read_end-time.monotonic()
            need(remaining > 0, 'MONGO_OPERATION_TIMEOUT')
            snapshot = readback(remaining)
            if operation_readback(snapshot['journal'], operations, ids):
                rows = snapshot['cards']
                break
            time.sleep(min(scaled(.2), max(0, read_end-time.monotonic())))
        need(type(rows) is list and len(rows) == len(ids) and {r['_id'] for r in rows} == set(ids.values()), 'MONGO_ROSTER')
        for r in rows:
            name = r['name']
            need(ids.get(name) == r['_id'] and r['type'] == 'xray' and r['active'] is True and
                 r['cascadeRole'] == 'standalone' and r['ip'] == ROLES[name] and
                 r['ssh'] == {'port': 22, 'username': 'root'}, 'MONGO_CARD')
            fields = ('sshHostKeySha256', 'machineId', 'setupIdentityTrustSource')
            if name in pinned:
                need(tuple(r[k] for k in fields) == pinned[name] and r['status'] == r['agentStatus'] == 'online' and
                     r['agentVersion'] == '1.5.1', 'MONGO_PINNED')
            else:
                check_unbound_card(r)
        return public

    def setup(role, phase, tag, body, *, bound=None):
        expected_role, expected_phase, status, code = OPERATIONS[len(operations)]
        need((role, phase) == (expected_role, expected_phase), 'ORDER')
        operation = str(uuid.uuid4())
        cap = 115 if bound else 38
        # Reserve the full HTTP window plus non-writing verification before dispatch.
        left(cap + 20, intact=True)
        context.record({'kind': 'setup-identity-intent', 'phase': phase, 'operationId': operation})
        reply = session.request('POST', f'/panel/nodes/{ids[role]}/setup', expect=status, timeout=left(cap),
                                json_body=body, operation_id=operation, if_match=tag)
        need(type(reply) is dict, phase)
        if bound:
            pin, _, source = bound
            need(reply.get('success') is True and reply.get('xray_status') == 'online' and
                 reply.get('xray_verification') == 'available' and 'error' not in reply and 'warning' not in reply and
                 reply.get('identity') == {'status': 'pinned', 'pinnedFingerprint': fingerprint(pin), 'trustSource': source}, phase)
            pinned[role] = bound
        else:
            need(reply.get('success') is False and reply.get('code') == code and 'identity' not in reply and
                 reply.get('logs') == [], phase)
        operations.append({'role': role, 'phase': phase, 'status': status, 'code': code, 'operationId': operation})

    def same(role, before):
        need(read(role) == before, 'CARD_CHANGED_ON_REFUSAL')

    control = witness('B', 'control-before')
    create('B')
    unbound = read('B')
    witness('B', 'control-save', control)

    first = witness('R1', 'tofu-before')
    create('R1')
    initial = read('R1')
    setup('R1', 'no-consent', initial['cardTag'], {})
    same('R1', initial)
    witness('R1', 'no-consent', first)
    # A genuine mounted tag for a different card is stale for this card. No
    # edit, second writer or private knowledge of the tag key is required.
    need(unbound['cardTag'] != initial['cardTag'], 'STALE_OPERAND')
    tofu = {'identity': {'trustOnFirstUse': True}}
    setup('R1', 'stale', unbound['cardTag'], tofu)
    same('R1', initial)
    witness('R1', 'stale', first)
    approved = (first['keySha256'], first['machineId'], 'tofu')
    setup('R1', 'tofu', initial['cardTag'], tofu, bound=approved)
    confirmed = read('R1')
    need(confirmed['cardTag'] != initial['cardTag'], 'R1_TAG')
    installed = witness('R1', 'tofu', first)
    setup('R1', 'pinned-repeat', confirmed['cardTag'], {}, bound=approved)
    read('R1')
    witness('R1', 'pinned-repeat', installed)

    second = witness('R2', 'expected-before')
    need(len({row['keySha256'] for row in (control, first, second)}) == 3 and
         len({row['machineId'] for row in (control, first, second)}) == 3, 'PHYSICAL_INDEPENDENCE')
    create('R2')
    initial = read('R2')
    setup('R2', 'wrong-fingerprint', initial['cardTag'], {'identity': {'fingerprint': fingerprint(first['keySha256'])}})
    same('R2', initial)
    witness('R2', 'wrong-fingerprint', second)
    approved = (second['keySha256'], second['machineId'], 'fingerprint')
    setup('R2', 'expected', initial['cardTag'], {'identity': {'fingerprint': fingerprint(approved[0])}}, bound=approved)
    need(read('R2')['cardTag'] != initial['cardTag'], 'R2_TAG')
    witness('R2', 'expected', second)
    # B never received a Setup request. Its original tag served as the foreign
    # stale operand above, but the stock health tick can advance updatedAt and
    # hence the closing tag. Revalidate the unbound card, exact journal and
    # endpoint; keep exact tag equality for the actual refusal checks.
    read('B')
    witness('B', 'control-close', control)
    return {'schema': SCHEMA, 'cards': ids, 'operations': operations, 'pins': {k: list(v) for k, v in pinned.items()},
            'runtimeBoundary': 'sshd-connections-and-auth-outcomes-plus-native-state',
            'packetOrdering': 'requires-separate-offline-product-test'}


def check_case(case, witnesses, runtime, *, after, before):
    need(type(case) is dict and case.keys() == {'schema', 'cards', 'operations', 'pins', 'runtimeBoundary', 'packetOrdering'} and
         case['schema'] == SCHEMA and case['runtimeBoundary'] == 'sshd-connections-and-auth-outcomes-plus-native-state' and
         case['packetOrdering'] == 'requires-separate-offline-product-test', 'CASE_DTO')
    cards, ops, pins = case['cards'], case['operations'], case['pins']
    need(type(cards) is dict and cards.keys() == ROLES.keys() and all(hexd(v, 24) for v in cards.values()) and
         len(set(cards.values())) == 3 and type(ops) is list and len(ops) == len(OPERATIONS), 'CASE_ROSTER')
    for row, expected in zip(ops, OPERATIONS):
        need(type(row) is dict and row.keys() == {'role', 'phase', 'status', 'code', 'operationId'} and
             tuple(row[k] for k in ('role', 'phase', 'status', 'code')) == expected and matches(row['operationId'], BOOT), 'CASE_HTTP')
    need(len({row['operationId'] for row in ops}) == len(OPERATIONS) and type(witnesses) is list and
         len(witnesses) == len(WITNESSES), 'CASE_WITNESSES')
    opening = {}
    for row, (role, phase) in zip(witnesses, WITNESSES):
        need(row.keys() == {'role', 'phase', 'atNs', 'snapshot'} and (row['role'], row['phase']) == (role, phase) and
             type(row['atNs']) is int and after < row['atNs'] < before, 'CASE_WITNESS_ORDER')
        snap = row['snapshot']
        validate_snapshot(snap, role, runtime[role]['boot'])
        baseline = opening.setdefault(role, snap)
        check_transition(role, phase, snap, baseline)
        if phase in ('tofu', 'wrong-fingerprint'):
            opening[role] = snap
        after = row['atNs']
    need(type(pins) is dict and pins == {role: [opening[role]['keySha256'], opening[role]['machineId'], source]
         for role, source in (('R1', 'tofu'), ('R2', 'fingerprint'))} and
         all(len({row[key] for row in opening.values()}) == 3 for key in ('keySha256', 'machineId')), 'CASE_PIN_JOIN')
