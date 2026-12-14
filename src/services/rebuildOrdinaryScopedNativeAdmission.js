'use strict';

const { createHash } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');
const { bootstrapDirect, deriveRoutes, mainCardIdentity, observeMain } = require('./rebuildMainAuthority');
const { planOrdinaryScopedActivation } = require('./rebuildOrdinaryScopedApply');
const { getOrdinaryScopedStageProof } = require('./rebuildOrdinaryScopedStageImages');
const { stockSyncIsNoop } = require('./rebuildTransitMainApply');
const { markNativeFailure } = require('./rebuildOrdinaryScopedNativeDiagnostics');
const { usersReplyChecks } = require('./rebuildOrdinaryScopedUsersReplyChecks');
const { readNodesSerial } = require('./rebuildOrdinaryScopedReadBatch');

const { scopedMode: ordinary } = require('./rebuildMode');
const failure = () => Object.assign(new Error('REBUILD_MAIN_AUTHORITY_UNPROVED'), { code: 'REBUILD_MAIN_AUTHORITY_UNPROVED' });
const need = ok => { if (!ok) throw failure(); };
const refuse = (code, nodeId, cause, fields) => markNativeFailure(failure(), code, nodeId, cause, fields);
const needStep = (ok, code, nodeId) => { if (!ok) throw refuse(code, nodeId); };
const sha = value => createHash('sha256').update(value).digest('hex');
const hex = (value, size) => typeof value === 'string' && value.length === size && /^[a-f0-9]+$/.test(value);
const tag = value => typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,128}(?![\s\S])/.test(value);
const uuid = value => typeof value === 'string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?![\s\S])/.test(value);
const flow = value => value === '' || value === 'xtls-rprx-vision';
const generation = value => Array.isArray(value) && value.length === 3 && value.every(n =>
    typeof n === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(n));
const metadata = value => Array.isArray(value) && value.length === 3 && value.every(n => Number.isSafeInteger(n) && n >= 0);
const runtime = (value, agent = false) => Array.isArray(value) && value.length === (agent ? 3 : 2) &&
    Number.isSafeInteger(value[0]) && value[0] > 0 && value[0] < 2 ** 31 && hex(value[1], 32) && !/^0+$/.test(value[1]) &&
    (!agent || Number.isSafeInteger(value[2]) && value[2] > 0);
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
const userObserverRefusals = new Map(usersReplyChecks.map(check => [`STEP:${check}\n`, `USERS_RPC_REPLY:${check}`]));

// Count/list/count uses the same unfiltered HandlerService API as the held
// observer. Project only a digest to SSH. The loopback API must have exactly
// one listener owned by the observed MAIN process in this network namespace.
const userObserver = String.raw`import hashlib, json, os, subprocess, sys

def listener():
    assert os.readlink(root + '/ns/net') == os.readlink('/proc/self/ns/net')
    rows = []
    for proto in ('tcp', 'tcp6'):
        with open(root + '/net/' + proto, 'rb') as f:
            data = f.read((8 << 20) + 1)
        assert len(data) <= 8 << 20
        for line in data.splitlines()[1:]:
            fields = line.split()
            if fields[3] == b'0A' and fields[1].endswith(b':EE48'):
                rows.append((proto, fields[1], fields[9].decode('ascii')))
    assert len(rows) == 1 and rows[0][:2] == ('tcp', b'0100007F:EE48')
    sock = 'socket:[' + rows[0][2] + ']'
    for entry in os.scandir(root + '/fd'):
        try:
            if os.readlink(entry.path) == sock:
                return rows[0][2]
        except FileNotFoundError:
            pass
    raise ValueError()

def unique(pairs):
    output = dict(pairs)
    assert len(output) == len(pairs)
    return output

def rpc(method, tag):
    global check
    check = 'users-rpc-exec'
    args = ['/usr/local/bin/xray', 'api', method, '--server=127.0.0.1:61000', '-t=2', '-tag=' + tag]
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
        raw = p.stdout.read((8 << 20) + 1)
        if len(raw) > 8 << 20:
            p.kill()
            raise ValueError()
        assert p.wait(timeout=3) == 0
    check = 'users-rpc-decode'
    result = json.loads(raw, object_pairs_hook=unique)
    assert type(result) is dict
    return result

def count(tag):
    global check
    previous = check
    result = rpc('inboundusercount', tag)
    check = 'users-count'
    assert result.keys() <= {'count'}
    n = result.get('count', 0)
    assert type(n) is int and 0 <= n <= 10000
    check = previous
    return n

check = 'users-input'
try:
    pid, *tags = sys.argv[1:]
    root = '/proc/' + pid
    check = 'users-listener'
    before = listener()
    all_users = []
    for tag in tags:
        first = count(tag)
        data = rpc('inbounduser', tag)
        check = 'users-roster'
        assert data.keys() <= {'users'} and type(data.get('users', [])) is list
        users = []
        for user in data.get('users', []):
            assert type(user) is dict and user.keys() <= {'email','level','account'}
            account = user['account']
            assert type(account) is dict and account.keys() <= {'id','flow','_TypedMessage_'}
            assert account['_TypedMessage_'] == 'xray.proxy.vless.Account'
            email, level, uid, flow = user['email'], user.get('level', 0), account['id'], account.get('flow', '')
            assert type(email) is str and email.isascii() and type(uid) is str and uid.isascii()
            assert type(level) is int and type(flow) is str and flow.isascii()
            users.append([email, uid, flow, level])
        check = 'users-roster-resample'
        assert len(users) == first == count(tag) and len({u[0] for u in users}) == first
        all_users.append([tag, sorted(users)])
    check = 'users-listener-resample'
    assert listener() == before
    check = 'users-encode'
    raw = json.dumps(all_users, ensure_ascii=True, separators=(',', ':')).encode('ascii')
    print(json.dumps(dict(roster=hashlib.sha256(raw).hexdigest())))
except Exception:
    try:
        os.write(1, ('STEP:' + check + '\n').encode('ascii'))
    except OSError:
        pass
    sys.exit(70)
`;

function subscriberRoster(config, managed, effectiveFlows, nodeId) {
    let size = 0;
    const rows = managed.map(inboundTag => {
        const inbounds = config.inbounds.filter(inbound => inbound.tag === inboundTag);
        needStep(inbounds.length === 1 && inbounds[0].protocol === 'vless', 'USERS_INBOUND', nodeId);
        const { clients, flow: defaultFlow = '' } = inbounds[0].settings;
        needStep(Array.isArray(clients) && flow(defaultFlow), 'USERS_CONFIG', nodeId);
        const users = clients.map(({ email, id, flow: clientFlow = '', level = 0 }) => {
            needStep(typeof email === 'string' && /^[!-~]{1,254}(?![\s\S])/.test(email) && uuid(id) && flow(clientFlow) &&
                Number.isInteger(level) && level >= 0 && level <= 0xffffffff && ++size <= 10000, 'USERS_CLIENT', nodeId);
            const loadedFlow = clientFlow || defaultFlow;
            needStep(loadedFlow === effectiveFlows.get(inboundTag), 'USERS_FLOW', nodeId);
            return [email, id, loadedFlow, level];
        });
        users.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
        needStep(new Set(users.map(user => user[0])).size === users.length, 'USERS_DUPLICATE', nodeId);
        return [inboundTag, users];
    });
    return sha(JSON.stringify(rows));
}

function validateApi(config) {
    const api = config.inbounds.filter(inbound => inbound.tag === 'API_INBOUND');
    need(equal(api, [{ tag: 'API_INBOUND', listen: '127.0.0.1', port: 61000, protocol: 'dokodemo-door', settings: { address: '127.0.0.1' } }]) &&
        tag(config.api?.tag) && !Object.hasOwn(config.api, 'listen') && Array.isArray(config.api.services) &&
        config.api.services.includes('HandlerService') && config.api.services.includes('RoutingService') &&
        equal(config.routing.rules[0], { type: 'field', inboundTag: ['API_INBOUND'], outboundTag: config.api.tag }) &&
        [config.outbounds, config.reverse?.portals ?? [], config.reverse?.bridges ?? []].every(list =>
            list.every(definition => definition.tag !== config.api.tag)));
}

async function observeServing(transport, node, before, managed, config, roster, nodeId) {
    let step = 'ROUTING_SERVICE';
    try {
        need(await transport.checkMainRoutingService(config) === true);
        const command = `exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ${quote(userObserver)} ${before.xray[0]} ${managed.map(quote).join(' ')}`;
        step = 'USERS_RPC_EXEC';
        const result = await transport.observeMain(command);
        step = 'USERS_RPC_REPLY';
        if (result?.code === 70 && result.stderr === '') {
            step = userObserverRefusals.get(result.stdout) ?? step;
        }
        need(result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string' && result.stdout.length <= 128);
        step = 'USERS_RPC_DECODE';
        const observed = JSON.parse(result.stdout);
        step = 'USERS_RPC_ROSTER';
        need(equal(observed, { roster }));
        step = 'MAIN_OBSERVE_EXEC';
        const after = await observeMain(transport, node, true);
        step = 'MAIN_OBSERVE_CHANGED';
        need(equal(after, before));
    } catch (error) { throw refuse(step, nodeId, error); }
}

function validateObservation(value) {
    need(metadata(value.metadata) && generation(value.generation) && runtime(value.xray) && runtime(value.agent, true) &&
        value.agentConfigPin?.metadata[1] === 0);
}

async function prepareOrdinaryScopedNativeAdmission(input) {
    try {
        const { images, plan, composition, portalId, inboundTag, peers, transports, states, bindings, verify, verifyOwner, timeout,
            readNodes = readNodesSerial } = input;
        const { plannerInput } = images;
        const proof = getOrdinaryScopedStageProof(plannerInput);
        need(ordinary() && proof && plan && equal(planOrdinaryScopedActivation(plannerInput), plan) &&
            plannerInput.portalId === portalId && plannerInput.inboundTag === inboundTag &&
            [peers, transports, states, bindings].every(map => map instanceof Map) &&
            peers.size === plannerInput.nodes.length && transports.size === peers.size &&
            typeof verify === 'function' && typeof verifyOwner === 'function' &&
            Number.isSafeInteger(timeout) && timeout > 0 && timeout <= 30 * 60 * 1000);
        const deadline = performance.now() + timeout;
        let authorityTail = Promise.resolve();
        const fence = (id, transport, position) => {
            // Reprove each original fence. Serialize the shared authority
            // callback, while independent remote host observations overlap.
            const authority = authorityTail.then(async () => {
                let check = 'ADMISSION_DEADLINE';
                const live = () => need(ordinary() && performance.now() < deadline);
                try {
                    live();
                    check = 'ADMISSION_OWNER';
                    need(await verifyOwner() !== false);
                    check = 'ADMISSION_SNAPSHOT';
                    need(await verify() === true);
                    check = 'ADMISSION_CONNECTION';
                    if (transport) {
                        need(await transport.verifyMainConnection() === true);
                        if (position) check = 'ADMISSION_CONNECTION_ISSUE';
                        need(transport.mainConnectionIssue() === undefined);
                    }
                    check = 'ADMISSION_DEADLINE';
                    live();
                } catch (error) { throw refuse(check, id, position ? undefined : error, { fence: position }); }
            });
            // A failed shared fence also vetoes the checks queued behind it.
            authorityTail = authority;
            return authority;
        };
        const cards = new Map(composition.nodes.map(node => [String(node._id), node]));
        const steps = new Map(plan.steps.map(step => [step.id, Object.freeze({ ...step })]));
        const touched = [...new Set(plan.steps.map(step => step.nodeId))].sort();
        await fence(portalId);
        const entries = await readNodes(touched, async id => {
            let step = 'ADMISSION_PEER';
            try {
                const node = cards.get(id), transport = transports.get(id), peer = peers.get(id);
                const state = states.get(id), binding = bindings.get(id)?.binding;
                const plannedPeer = plannerInput.nodes.find(row => row.id === id);
                need(node && transport === peer?.transport && !!state === !!binding &&
                    peer.direct === (plannedPeer?.direct ?? null) &&
                    (state ? hex(peer.direct, 64) : peer.direct === null) &&
                    ['openOrdinaryScopedMainWindow', 'observeMain', 'mainConnectionIssue', 'verifyMainConnection', 'checkMainRoutingService']
                        .every(method => typeof transport?.[method] === 'function'));
                step = 'ADMISSION_IDENTITY';
                const card = mainCardIdentity(node);
                const identity = binding ?? card;
                need(hex(identity.machineId, 32) && hex(identity.sshHostKeySha256, 64) && (!binding ||
                    (binding.nodeId === id && (card.machineId === null || card.machineId === binding.machineId) &&
                        (card.sshHostKeySha256 === null || card.sshHostKeySha256 === binding.sshHostKeySha256))));
                const opening = proof.openingPins.find(pin => pin.nodeId === id && pin.profile === 'main');
                step = 'BOOTSTRAP_DIRECT';
                const direct = bootstrapDirect(state, id, identity.machineId);
                const phases = [plannerInput.before, plannerInput.prepared, plannerInput.switched, plannerInput.after].map((rows, i) => {
                    step = 'ADMISSION_IMAGE_MISSING';
                    const index = rows.findIndex(row => row.nodeId === id && row.profile === 'main');
                    need(index >= 0);
                    step = 'ADMISSION_IMAGE_DIGEST';
                    const bytes = Buffer.from(rows[index].bytes), digest = sha(bytes);
                    need(digest === proof.phaseDigests[i][index]);
                    step = 'ADMISSION_IMAGE_DECODE';
                    const config = JSON.parse(bytes);
                    step = 'ADMISSION_API';
                    validateApi(config);
                    return { bytes, digest, config };
                });
                await fence(id, transport);
                step = 'MAIN_OBSERVE_EXEC';
                const first = await observeMain(transport, node, true);
                step = 'MAIN_RUNTIME';
                validateObservation(first);
                step = 'MAIN_OPENING_PIN';
                need(first.main === opening.sha256 && first.generation.join(':') === opening.generation);
                step = 'MANAGED_TAGS';
                const managed = first.flows.map(([name]) => name).sort();
                const subscriberTags = new Set([node.xray?.inboundTag || 'vless-in', ...(node.xray?.extraInbounds ?? []).map(row => row.inboundTag)]);
                need(managed.every(name => subscriberTags.has(name)) && (id !== portalId || managed.includes(inboundTag)));
                step = 'USERS_STOCK_SYNC';
                const users = (composition.usersByNode instanceof Map ? composition.usersByNode.get(id) : composition.usersByNode?.[id]) ?? [];
                const stockUsers = users.filter(user => user.xrayUuid).map(user => ({ id: user.xrayUuid, email: user.userId, flow: '' }));
                const resolveFlows = config => new Map(first.flows.map(([name, configured]) => {
                    step = 'MANAGED_FLOW_INBOUND';
                    const inbound = config.inbounds.find(row => row.tag === name);
                    need(inbound?.protocol === 'vless');
                    step = 'MANAGED_FLOW_VALUE';
                    const value = configured ?? inbound.settings?.clients?.[0]?.flow ?? '';
                    need(flow(value));
                    return [name, value];
                }));
                const effectiveFlows = resolveFlows(phases[0].config);
                for (const phase of phases) {
                    const resolved = resolveFlows(phase.config);
                    step = 'MANAGED_FLOW_DRIFT';
                    need(equal(resolved, effectiveFlows));
                    step = 'USERS_STOCK_SYNC';
                    need(stockSyncIsNoop(phase.bytes, managed, effectiveFlows, stockUsers));
                    step = 'USERS_CONFIG';
                    phase.roster = subscriberRoster(phase.config, managed, effectiveFlows, id);
                }
                step = 'USERS_PHASE_DRIFT';
                need(phases.every(phase => phase.roster === phases[0].roster));
                step = 'BOOTSTRAP_ROUTES';
                const routes = deriveRoutes(phases.map(phase => phase.config), managed);
                const bootstrap = Object.freeze({ machineId: identity.machineId, managed: Object.freeze(managed),
                    direct: direct && Object.freeze({ ...direct, network: Object.freeze(direct.network) }),
                    routes: Object.freeze(routes.map(Object.freeze)) });
                await observeServing(transport, node, first, managed, phases[0].config, phases[0].roster, id);
                await fence(id, transport);
                const byHash = new Map(phases.map(phase => [phase.digest, phase]));
                return { id, bootstrap, host: { node, transport, first, latest: first, managed, byHash },
                    row: [id, identity.sshHostKeySha256, peer.direct, bootstrap, first, phases[0].roster] };
            } catch (error) { throw refuse(step, id, error); }
        });
        const bootstraps = new Map(entries.map(({ id, bootstrap }) => [id, bootstrap]));
        const admitted = new Map(entries.map(({ id, host }) => [id, host]));
        await fence(portalId);
        const binding = sha(JSON.stringify(['ordinary-scoped-native-admission-v1', plan.planDigest, entries.map(({ row }) => row)]));
        let operation, checking = false, invalid = false;
        const verified = new Set();
        async function verifyReconciled(ctx, snapshot, transport) {
            if (checking) invalid = true;
            needStep(!invalid, 'RECONCILE_CONCURRENT', ctx?.nodeId);
            checking = true;
            let stepCode = 'RECONCILE_CONTEXT';
            try {
                const { identity, stepId, nodeId, phase, direction } = ctx;
                const step = steps.get(stepId), host = admitted.get(nodeId);
                need(step && host && transport === host.transport && step.nodeId === nodeId && step.phase === phase &&
                    ['forward', 'rollback'].includes(direction) && uuid(identity?.scope) && identity.scope === identity.operationId &&
                    uuid(identity.fenceId) && hex(identity.planDigest, 64));
                // The business layer binds extra Mongo facts into its plan digest.
                // The adapter already validates its journal. Here bind that one
                // identity and join the exact admitted steps independently.
                const scope = [identity.scope, identity.fenceId, identity.planDigest];
                operation ??= scope;
                const key = `${direction}:${stepId}`;
                stepCode = 'RECONCILE_ORDER';
                need(equal(operation, scope) && !verified.has(key) && (direction !== 'rollback' || verified.has(`forward:${stepId}`)));
                const previous = host.latest;
                const [source, target] = direction === 'forward' ? [step.beforeSha256, step.afterSha256] : [step.afterSha256, step.beforeSha256];
                const expected = host.byHash.get(target);
                stepCode = 'RECONCILE_SNAPSHOT';
                need(expected && previous.main === source && snapshot?.data === expected.bytes.toString('base64') &&
                    equal(snapshot.metadata, previous.metadata) && generation(snapshot.generation) &&
                    !equal(snapshot.generation.slice(0, 2), previous.generation.slice(0, 2)) &&
                    runtime(snapshot.xray) && snapshot.xray[1] !== previous.xray[1]);
                await fence(nodeId, transport, 'before-observe');
                stepCode = 'MAIN_OBSERVE_EXEC';
                const live = await observeMain(transport, host.node, true);
                stepCode = 'MAIN_RUNTIME';
                validateObservation(live);
                stepCode = 'RECONCILE_GENERATION';
                need(live.main === target && equal(live.metadata, snapshot.metadata) && equal(live.generation, snapshot.generation) &&
                    equal(live.xray, snapshot.xray) && equal(live.agentConfigPin, host.first.agentConfigPin) &&
                    equal(live.flows, host.first.flows) && live.agent[1] !== previous.agent[1] && live.agent[2] > previous.agent[2]);
                await observeServing(transport, host.node, live, host.managed, expected.config, expected.roster, nodeId);
                await fence(nodeId, transport, 'after-serving');
                stepCode = 'RECONCILE_CONCURRENT';
                need(!invalid);
                // Native restart and reconcile already prove the named users,
                // successful agent startup and unchanged MAIN. A /sync POST
                // marks MAIN dirty and can replace its inode on roster drift.
                const evidence = Buffer.from(JSON.stringify(['ordinary-scoped-native-reconciled-v1', binding, scope, nodeId, stepId,
                    phase, direction, live.main, live.metadata, live.generation, live.xray, live.agent, live.agentConfigPin, expected.roster]));
                host.latest = live;
                verified.add(key);
                return evidence;
            } catch (error) { invalid = true; throw refuse(stepCode, ctx?.nodeId, error); }
            finally { checking = false; }
        }
        return Object.freeze({ binding, bootstraps, verifyReconciled });
    } catch (error) { throw refuse('ADMISSION_INPUT', input?.portalId, error); }
}

module.exports = { prepareOrdinaryScopedNativeAdmission };
