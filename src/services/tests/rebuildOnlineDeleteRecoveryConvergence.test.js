'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { once } = require('node:events');
const net = require('node:net');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const { test } = require('node:test');
const { Types } = require('mongoose');
const { rebuildApplyMachineGuard } = require('./helpers/rebuildApplyMachineGuard');
const { unframeDirectStdin } = require('./helpers/unframeDirectStdin');
const { fixture: mongoFixture } = require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture');

function isolate(specifier, exports) {
    const id = require.resolve(specifier);
    require.cache[id] = { id, filename: id, loaded: true, exports };
}
isolate('../../utils/logger', { warn() {} });
isolate('../sshPoolService', {
    ...require('./helpers/sshPoolIdentityEpochs')(), hostKeyOptions: (_, options) => options, closeAll() {},
});
isolate('../cryptoService', {});
isolate('../cascadeService', { _invalidateTopologyCache() {} });
const NodeSSH = require('../nodeSSH');
const { MAIN, BRIDGE } = require('../classicAppliedConfig');
const { createRebuildService } = require('../rebuildService');
const { makeLocks, REBUILD_LOCK_COLLECTION, nodeLockVerifier } = require('../rebuildLocks');
const { createRebuildOperationStore } = require('../rebuildOperationStore');
const { deleteRecoveryWriters, profileDigest } = require('../rebuildOnlineDeleteRecovery');
const { appliedLink } = require('../rebuildAppliedLink');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
require('../configGenerator').buildPanelInlineCertificate = () => null;

// Same disposable DIRECT host model as rebuildOrdinaryPanelConvergence. Use
// the real receiver, its flock and durable files; model only the systemd,
// kernel, SSH and Xray command boundaries. Do not manufacture return/ACK frames.
const hostProgram = String.raw`
import json, runpy, sys
Recovery = runpy.run_path(sys.argv.pop(1))['OrdinaryApplyRecovery']

class Host(Recovery):
    def apply_fixture(self, **_):
        info, main = self.opening
        h = self.h
        self.node, self.machine = info['node'], info['rebuildMachineId']
        self.request.update(machineId=self.machine)
        del self.request['nodeId']
        self.boot = self.old_boot
        self.manifest.update(machineId=self.machine)
        self.manifest['runtime']['invocations'] = [self.units[n]['InvocationID'] for n in self.watch]
        self.put(h['MAIN'], main.encode(), 0o600)
        record, generation = h['apply_profile_read'](h['MAIN'])
        self.manifest['after']['main'] = h['file_pin'](record, generation)[0]
        self.manifest['runtime']['files']['main'] = generation
        self.stage_pinned_network()
        self.restarts = 0
        self.cut = None
        x = h['X']
        def listen(pid, old):
            self.rows = [r for r in self.rows if r[3] != [old]]
            for row in json.loads(self.physical(h['MAIN']).read_bytes())['inbounds']:
                port, addr = row['port'], row.get('listen', '0.0.0.0')
                self.rows.append(('tcp', addr, port, [pid]))
                if row['protocol'] == 'socks' or row['tag'].startswith('relay-l2tp-') or 'udp' in row.get('settings', {}).get('network', '').split(','):
                    self.rows.append(('udp', addr, port, [pid]))
        listen(self.units[x]['MainPID'], self.units[x]['MainPID'])
        h['in_cgroup'] = lambda pid, u: pid == self.units[x]['MainPID'] if u['ControlGroup'] == '/xray' else pid in u['ModelCgroup']
        sc, write = h['sc'], h['write']
        def restart(*args, **kw):
            if args != ('restart', x):
                return sc(*args, **kw)
            if self.cut == 'restart-unconfirmed':
                self.cut = None
                raise OSError('fixture: manager reply unavailable after durable spend')
            old = self.units[x]['MainPID']
            self.restarts += 1
            pid = str(20 + self.restarts)
            self.elapsed += 1000000000
            self.starts[pid] = self.elapsed // 10000000 - 1
            self.units[x].update(MainPID=pid, InvocationID=f'{200 + self.restarts:032x}')
            listen(pid, old)
        def interrupted(path, before, after, *args, **kw):
            if self.cut == 'return' and path == h['BRIDGE']:
                self.cut = None
                raise OSError('fixture: before first profile replacement')
            if self.cut == 'replacement' and path == h['MAIN']:
                self.cut = None
                write(path, before, after, *args, **kw)
                raise OSError('fixture: MAIN replaced before pair witness')
            if self.cut == 'complete' and path == self.manifest_path and after is not None:
                row = json.loads(h['raw'](after))
                if 'currentApply' in row and 'applyPending' not in row:
                    self.cut = None
                    raise OSError('fixture: before terminal manifest replacement')
            return write(path, before, after, *args, **kw)
        h.update(sc=restart, write=interrupted)
        return {'stageId': '12345678-1234-4234-8234-123456789abc'}, None

    def dispatch(self, op, *args):
        h = self.h
        if op == 'wire':
            code, stdout, stderr = self.call(None, wire=args[0].encode())
            return dict(code=code, stdout=stdout, stderr=stderr)
        if op == 'stage':
            self.put(args[0], args[1].encode(), 0o600)
        elif op == 'clear':
            for path in args:
                self.physical(path).unlink(missing_ok=True)
        elif op == 'read':
            p = self.physical(args[0])
            return p.read_text() if p.exists() else None
        elif op == 'cut':
            self.cut = args[0]
        elif op == 'snapshot':
            row = h['read_manifest'](self.token)[2]
            receipt = h['ordinary_boot_receipt']()[2]
            return dict(phase=row['phase'], operationId=receipt.get('operationId'),
                        state=receipt.get('state'), restarts=self.restarts)
        else:
            raise AssertionError(op)

hosts = {}
try:
    for line in sys.stdin:
        node, op, *args = json.loads(line)
        if op == 'seed':
            host = hosts[node] = Host()
            host.opening = args
            host.setUp()
            host.prepare(direct=True)
            result = None
        else:
            result = hosts[node].dispatch(op, *args)
        print(json.dumps(result), flush=True)
finally:
    for host in hosts.values():
        host.doCleanups()
`;

const stringId = n => n.toString(16).padStart(24, '0');
const oid = value => new Types.ObjectId(value);
const syntheticUuid = n => `12345678-1234-4234-8234-${n.toString(16).padStart(12, '0')}`;
const sha = value => createHash('sha256').update(value).digest('hex');
const majority = { readPreference: 'primary', readConcern: { level: 'majority' } };
const binding = 'fixture-delete-admin';

async function joinedFixture(t) {
    const mongo = mongoFixture({ connectionOptions: { autoIndex: false, autoCreate: false }, registerModels: false });
    t.after(() => mongo.stop());
    await mongo.start();
    const db = mongo.connection;
    const connectSocket = net.Socket.prototype.connect;
    t.mock.method(net.Socket.prototype, 'connect', function (...args) {
        const target = Array.isArray(args[0]) ? args[0][0] : args[0];
        assert.ok(target?.host === '127.0.0.1' && target.port === db.port, 'only the fixture-owned Mongo socket is allowed');
        return connectSocket.apply(this, args);
    });
    t.mock.method(net.Server.prototype, 'listen', () => assert.fail('unexpected fixture listener'));

    const child = spawn('/usr/bin/python3', ['-I', '-B', '-c', hostProgram, join(__dirname, 'rebuildRelayDirectApplyRecoveryHost.py')],
        { cwd: tmpdir(), env: { TMPDIR: tmpdir() }, stdio: ['pipe', 'pipe', 'ignore'] });
    const exited = once(child, 'close');
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let tail = Promise.resolve();
    t.after(async () => { child.stdin.end(); assert.deepEqual(await exited, [0, null], 'DIRECT fixture process failed'); });
    const host = (node, op, ...args) => {
        const result = tail.then(async () => {
            assert.equal(child.exitCode, null, 'DIRECT fixture already exited');
            child.stdin.write(`${JSON.stringify([node, op, ...args])}\n`);
            const line = await lines.next();
            assert.equal(line.done, false, 'DIRECT fixture EOF');
            return JSON.parse(line.value);
        });
        tail = result.catch(() => {});
        return result;
    };

    const Node = require('../../models/hyNodeModel');
    const Link = require('../../models/cascadeLinkModel');
    const State = require('../../modules/relay-l2tp/models/relayL2tpStateModel');
    const L2tpUser = require('../../modules/relay-l2tp/models/l2tpUserModel');
    const nodes = ['relay', 'relay', 'bridge'].map((cascadeRole, i) => ({ _id: stringId(i + 1), name: `Fixture ${i + 1}`,
        ip: `node${i}.fixture.invalid`, type: 'xray', active: true, cascadeRole, port: 443,
        xray: { security: 'none', transport: 'tcp', apiPort: 10085 }, ssh: { port: 2222, username: 'root', password: 'fixture-only' } }));
    const [first, second, exit] = nodes.map(n => n._id);
    const states = [first, second].map((node, i) => ({ _id: node, node, backupId: 'a'.repeat(32),
        rebuildMachineId: String(i + 1).repeat(32), rebuildInstallToken: syntheticUuid(1), status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1, clientCidr: '10.60.0.0/24', tproxyPort: 12456, fwmark: 805, routeTable: 210, secretRevision: 1 }));
    const edge = (n, portalNode, bridgeNode) => ({ _id: stringId(n), portalNode, bridgeNode, active: true, status: 'deployed', mode: 'forward',
        tunnelTransport: 'tcp', tunnelProtocol: 'vless', tunnelSecurity: 'none', tunnelEncryption: 'none', tunnelPort: 40000 + n,
        tunnelUuid: syntheticUuid(n) });
    const selected = edge(11, first, second), survivor = edge(12, second, exit);
    const compose = links => new Map(composeRebuildProfiles({ nodes, links, controlPlaneAddresses: nodes.map(n => n.ip),
        followRelayStates: states }).map(row => [`${row.nodeId}/${row.profile}`, JSON.stringify(row.config)]));
    const before = compose([selected, survivor]);
    const after = compose([survivor]);
    // Initial installed graph is modeled; manufacture no DELETE intent, receipt,
    // lock or terminal output. Store the actual composer's opening MAIN pins.
    for (const row of [selected, survivor]) {
        row.rebuildApplied = appliedLink(row);
        row.rebuildApplyEpoch = 'e'.repeat(32);
        row.rebuildAppliedMainSha256 = sha(before.get(`${row.portalNode}/main`));
    }
    await Node.collection.insertMany(nodes.map(row => ({ ...row, _id: oid(row._id) })));
    await State.collection.insertMany(states.map(row => ({ ...row, _id: oid(row._id), node: oid(row.node) })));
    await Link.collection.insertMany([selected, survivor].map(row => ({ ...row, _id: oid(row._id),
        portalNode: oid(row.portalNode), bridgeNode: oid(row.bridgeNode), rebuildApplied: { ...row.rebuildApplied, listener: oid(row.rebuildApplied.listener) } })));
    for (const state of states) await host(state.node, 'seed', state, before.get(`${state.node}/main`));
    const exitFiles = new Map([[MAIN, before.get(`${exit}/main`)], [BRIDGE, before.get(`${exit}/bridge`)]]);
    const exitPin = {machineId:'b'.repeat(32),sshHostKeySha256:'b'.repeat(64)};
    await Node.collection.updateOne({_id:oid(exit)},{$set:exitPin});

    const lockStore = db.collection(REBUILD_LOCK_COLLECTION);
    const lockRow = () => lockStore.findOne({ _id: 'apply' }, majority);
    const operationsRows = db.db.collection('rebuild_operations');
    const makeOperations = () => createRebuildOperationStore({ connect: () => ({ db: db.db, collection: operationsRows }) });
    const operations = makeOperations();
    const trace = [], ioFailures = [];
    const staged = [];
    let dropAction, cutBefore, loseCommitReply, unprovedExitRuntime=false, exitEpoch=100, invalidations = 0, bridgeNotFound;
    let hotExitPreimage=false, hotExitAfter=false;
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' });
    const stagePath = `(?:${MAIN.replaceAll('.', '\\.')}|${BRIDGE.replaceAll('.', '\\.')})\\.rebuild-[a-f0-9-]{36}\\.json`;
    const stageCommand = new RegExp(`cat > (${stagePath})\\); /usr/local/bin/xray run -test -config \\1 >/dev/null 2>&1$`);
    const clearCommand = new RegExp(`^rm -f -- (${stagePath}) (${stagePath})$`);
    const moveCommand = new RegExp(`(?:^|; )mv -fT (${stagePath}) (${MAIN}|${BRIDGE})$`);
    const profileRead = path => `if test -f ${path}; then cat ${path}; elif test ! -e ${path}; then printf 'C3_CLASSIC_PROFILE_ABSENT'; else exit 1; fi`;
    async function dispatch(node, frame, opts, beforeStdin) {
        const state = states.find(row => row.node === node);
        const { command, accepts } = rebuildApplyMachineGuard(frame);
        const machine=state?.rebuildMachineId??exitPin.machineId;
        if (accepts) assert.ok(accepts(machine));
        if (command === '/usr/bin/head -c 34 /etc/machine-id') return ok(`${machine}\n`);
        if(command.startsWith('exec /usr/bin/timeout -k 1s 10s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c ')){
            assert.equal(node,exit);
            assert.ok(command.endsWith(` ${MAIN} ${BRIDGE}`) && command.includes('def serve(') && opts.stdin===undefined);
            const after=command.endsWith(` after ${MAIN} ${BRIDGE}`);
            assert.ok(after||command.endsWith(` before ${MAIN} ${BRIDGE}`));
            if(unprovedExitRuntime||hotExitPreimage&&exitEpoch===100&&after||hotExitAfter&&after)return {code:70,stdout:'',stderr:''};
            const modified=hotExitPreimage&&exitEpoch===100?'1999999999999':'4';
            const files=[MAIN,BRIDGE].map((path,i)=>exitFiles.has(path)?[sha(exitFiles.get(path)),['1',String(i+2),modified,modified,
                String(Buffer.byteLength(exitFiles.get(path)))]]:null);
            const bridge=JSON.parse(exitFiles.get(BRIDGE)??'null');
            const active=bridge&&(bridge.inbounds.length>0||bridge.outbounds.some(o=>o.protocol==='vless'&&o.settings?.reverse?.tag));
            return ok(JSON.stringify([syntheticUuid(22),files,[[String(exitEpoch),'a'.repeat(32),String(exitEpoch)],
                active?[String(exitEpoch+1),'b'.repeat(32),String(exitEpoch+1)]:null]]));
        }
        if (command === '/usr/local/bin/xray version') return ok('Xray 26.3.27\n');
        if (/^\/usr\/bin\/timeout -k (?:4s 125s|1s 22s) \/usr\/bin\/python3 -I -B -c /.test(command)) {
            assert.ok(state && !accepts);
            const wire = unframeDirectStdin(command, opts.stdin), { action, operationId, stageId } = JSON.parse(wire);
            await beforeStdin?.();
            if (cutBefore?.node === node && cutBefore?.action === action) {
                cutBefore = undefined;
                throw Error('fixture: original wire was not delivered');
            }
            opts.onPinnedStdin?.();
            if (action.endsWith('-apply-recovery') && action !== 'observe-apply-recovery') {
                assert.equal(nodeLockVerifier(node)(), true);
                const held = await lockRow();
                assert.equal(held?.onlineDelete?.operationId, operationId);
                assert.equal(held.onlineDelete.nodes.find(p => p.nodeId === node)?.phase, 'sending');
            }
            const result = await host(node, 'wire', wire);
            trace.push({ node, action, operationId, stageId, code: result.code });
            if (dropAction === action) {
                assert.equal(result.code, 0, 'loss must follow a completed original receiver invocation');
                dropAction = undefined;
                throw Error('fixture: response lost after receiver completion');
            }
            return result;
        }
        for (const [path, unit] of [[MAIN, 'xray'], [BRIDGE, 'xray-bridge']]) {
            if (command === profileRead(path)) return ok((state ? await host(node, 'read', path) : exitFiles.get(path)) ?? 'C3_CLASSIC_PROFILE_ABSENT');
            if (command === `systemctl show -p LoadState --value ${unit}.service` && path===BRIDGE && state && bridgeNotFound) {
                trace.push({node,action:'loadstate-bridge-not-found',code:bridgeNotFound.code});
                return bridgeNotFound;
            }
            if (command === `systemctl show -p LoadState --value ${unit}.service`)
                return ok(path === BRIDGE && state ? 'not-found\n' : 'loaded\n');
            if (command === `systemctl show -p ExecStart --value ${unit}.service`)
                return ok(`path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${path} ;\n`);
        }
        const stage = stageCommand.exec(command);
        if (stage) {
            const held = await lockRow();
            const intent = held?.onlineDelete;
            assert.equal(held?.allowStaleUnlock, false);
            assert.equal(intent?.nodes.find(p => p.nodeId === node)?.phase, 'staging');
            const record = await operationsRows.findOne({ _id: intent.operationId }, majority);
            assert.equal(record?.kind, 'delete');
            assert.deepEqual(record.ordinaryRecoveryStages.map(row => row.nodeId).sort(), [first, second]);
            if (state) assert.ok(stage[1].endsWith(`-${record.ordinaryRecoveryStages.find(row => row.nodeId === node).stageId}.json`));
            staged.push({ operationId: intent.operationId, node, path: stage[1].startsWith(`${MAIN}.`) ? 'main' : 'bridge' });
            if (state) { assert.ok(accepts); await host(node, 'stage', stage[1], opts.stdin); }
            else exitFiles.set(stage[1], opts.stdin);
            return ok();
        }
        const clear = clearCommand.exec(command);
        if (clear) {
            if (state) { assert.ok(accepts); await host(node, 'clear', ...clear.slice(1)); }
            else clear.slice(1).forEach(path => exitFiles.delete(path));
            return ok();
        }
        assert.equal(node === exit, true, 'unexpected DIRECT shell command');
        const move = moveCommand.exec(command);
        if (move) {
            assert.ok(exitFiles.has(move[1]));
            exitFiles.set(move[2], exitFiles.get(move[1]));
            exitFiles.delete(move[1]);
            return ok();
        }
        assert.ok(['systemctl stop xray-bridge.service', 'systemctl disable xray-bridge.service',
            'systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service',
            'systemctl enable xray-bridge.service && systemctl restart xray-bridge.service && systemctl is-active --quiet xray-bridge.service'
        ].includes(command), 'unexpected ordinary shell command');
        if(command.includes('restart xray'))exitEpoch++;
        return ok();
    }
    async function modeledExec(...args) {
        try { return await dispatch(...args); }
        catch (error) {
            if (error.code === 'ERR_ASSERTION') ioFailures.push(error.message.split('\n')[0]);
            throw error;
        }
    }
    t.after(() => assert.deepEqual(ioFailures, [], 'stock service must not hide a fixture assertion from a transport catch'));
    t.mock.method(NodeSSH.prototype, 'connectDirectOnce', async function () {
        assert.ok(!this.usePool && states.some(row => row.node === String(this.node._id)));
        return Object.assign((cmd, opts, beforeStdin) => modeledExec(String(this.node._id), cmd, opts, beforeStdin), { verifyConnection: () => true });
    });
    t.mock.method(NodeSSH.prototype,'connectApplyOnce',async function(){
        assert.ok(!this.usePool&&String(this.node._id)===exit&&this.node.sshHostKeySha256===exitPin.sshHostKeySha256);
        return Object.assign((cmd,opts,beforeStdin)=>modeledExec(exit,cmd,opts,beforeStdin),{verifyConnection:()=>true});
    });
    t.mock.method(NodeSSH.prototype, 'connect', async function () { assert.equal(String(this.node._id), exit); });
    t.mock.method(NodeSSH.prototype, 'disconnect', function () {});
    t.mock.method(NodeSSH.prototype, 'exec', function (cmd, opts) { return modeledExec(String(this.node._id), cmd, opts); });
    const env = { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', NODE_ENV: 'test', ENCRYPTION_KEY: '1'.repeat(64),
        C3_REBUILD_L2TP_RELAYS_JSON: JSON.stringify(states.map((state, i) => ({ nodeId: state.node, host: nodes[i].ip, port: 2222,
            username: 'root', machineId: state.rebuildMachineId, sshHostKeySha256: state.rebuildMachineId.repeat(2) }))) };
    const makeService = () => createRebuildService({ env, Node, Link, State, L2tpUser, locks: makeLocks(lockStore),
        sync: { async _getUsersForNode() { return []; } }, cache: { async invalidateAllSubscriptions() { invalidations++; } } });
    const service = makeService();
    let failDelete;
    const originalDelete = Link.deleteMany;
    t.mock.method(Link, 'deleteMany', function (...args) {
        if (failDelete) {
            failDelete = false;
            throw Error('fixture: stop settlement before COMMIT');
        }
        return originalDelete.apply(this, args);
    });
    const client = db.getClient(), originalDb = client.db;
    t.mock.method(client, 'db', function (name, ...args) {
        const handle = originalDb.call(this, name, ...args);
        if (name !== 'admin' || !loseCommitReply) return handle;
        const originalCommand = handle.command;
        handle.command = async function (document, options) {
            const reply = await originalCommand.call(this, document, options);
            if (document.commitTransaction === 1 && loseCommitReply) {
                assert.equal(reply.ok, 1);
                assert.equal(reply.writeConcernError, undefined);
                loseCommitReply = false;
                throw Error('fixture: original majority COMMIT reply lost');
            }
            return reply;
        };
        return handle;
    });
    function recovery() {
        const reader = makeOperations();
        return makeService().onlineDeleteRecoveryPanel(id => reader.readOrdinaryRecovery(id, 'delete'),
            (id, row, action) => reader.claimOrdinaryRecovery(id, row, action, 'delete'), (...args) => reader.recordDeleteRelease(...args));
    }
    const preview = () => service.execute({ linkId: selected._id, remove: true, preview: true });
    const remove = async (expectedPreview, operationId = randomUUID(), save = progress => progress.saveOrdinaryStages) => {
        const progress = operations.track(operationId, binding, 'delete');
        const input = { linkId: selected._id, remove: true, preview: false, expectedPreview };
        deleteRecoveryWriters.set(input, { operationId, save: save(progress) });
        let disposition = 'refused';
        try {
            const result = await service.execute(input);
            disposition = result.allowed === true ? 'succeeded' : 'refused';
            return result;
        } catch (error) {
            if (error.code === 'REBUILD_DELETE_OUTCOME_UNKNOWN') disposition = 'unknown';
            throw error;
        } finally { await progress.finish(disposition); }
    };
    return { first, second, exit, survivor, after, host, trace, recovery, preview, remove, lockRow, staged,
        commands: mongo.commands, operation: id => operationsRows.findOne({ _id: id }, majority),
        setExitCard: changes => Node.collection.updateOne({_id:oid(exit)},{$set:changes},majority),exitPin,
        unprovedExitRuntime: value => {unprovedExitRuntime=value;},
        hotExitPreimage: () => {hotExitPreimage=true;},
        hotExitAfter: (value=true) => {hotExitAfter=value;},
        bridgeNotFound: reply => {bridgeNotFound=reply;},
        shiftExitEpoch: amount => {exitEpoch+=amount;},
        setWriter: (writer,drained) => lockStore.updateOne({_id:'apply'},{$set:{'onlineDelete.writer':writer,
            'onlineDelete.drained':drained}},majority),
        links: () => Link.collection.find({}, majority).sort({ _id: 1 }).toArray(),
        states: () => State.collection.find({}, majority).sort({ _id: 1 }).toArray(),
        read: (node, path) => node === exit ? exitFiles.get(path) : host(node, 'read', path),
        cutBefore: (node, action) => { cutBefore = { node, action }; },
        failDelete: () => { failDelete = true; }, loseCommitReply: () => { loseCommitReply = true; },
        dropNext: action => { dropAction = action; }, invalidations: () => invalidations };
}

function assertTransaction(f, since, fields) {
    const commands = f.commands.slice(since).filter(x => x.autocommit === false &&
        ['update', 'delete', 'commitTransaction', 'abortTransaction'].includes(x.name));
    assert.deepEqual(commands.map(x => x.name), [...fields, 'commitTransaction']);
    const commit = commands.at(-1);
    assert.equal(commit.writeConcern?.w, 'majority');
    assert.ok(commands.every(x => x.lsid && x.lsid === commit.lsid && x.txnNumber === commit.txnNumber));
    return commands;
}

async function assertDeleted(f, id, since) {
    const commands = assertTransaction(f, since, ['update', 'update', 'update', 'delete', 'update']);
    assert.deepEqual(commands.slice(0, -1).map(x => x.collection),
        ['relayl2tpstates', 'relayl2tpstates', 'cascadelinks', 'cascadelinks', REBUILD_LOCK_COLLECTION]);
    const [link, ...other] = await f.links();
    assert.equal(other.length, 0);
    assert.equal(String(link?._id), f.survivor._id);
    assert.equal(link.rebuildAppliedMainSha256, sha(await f.read(f.second, MAIN)));
    assert.notEqual(link.rebuildApplyEpoch, f.survivor.rebuildApplyEpoch);
    assert.equal(await f.lockRow(), null);
    assert.equal((await f.operation(id))?.status, 'succeeded');
    assert.equal(f.invalidations(), 1);
    assert.deepEqual(f.staged.filter(row => row.operationId === id).map(row => `${row.node}/${row.path}`).sort(),
        [f.first, f.second, f.exit].flatMap(node => [`${node}/bridge`, `${node}/main`]).sort());
    for (const node of [f.first, f.second, f.exit]) for (const [label, path] of [['main', MAIN], ['bridge', BRIDGE]]) {
        assert.equal((await f.read(node, path)) === f.after.get(`${node}/${label}`), true, `final ${label} bytes`);
    }
    for (const node of [f.first, f.second]) {
        const state = await f.host(node, 'snapshot');
        assert.equal(state.phase, 'installed');
        assert.equal(state.state, 'applied');
        assert.equal(state.operationId, id);
    }
}

test('emitted ordinary peer observer checks stock absence and the exact running profile',async t=>{
    const {spawnSync}=require('node:child_process');
    const {observeDeletePeer}=require('../rebuildOnlineDeleteRecovery');
    const config={inbounds:[],outbounds:[]};
    const fixture=String.raw`import builtins,io,json,os,shlex,stat,subprocess,sys,time
from types import SimpleNamespace as S
from unittest.mock import patch
case=sys.argv[1]; argv=shlex.split(sys.stdin.read()); phase,main,bridge=argv[-3:]
assert argv[:-4]==['exec','/usr/bin/timeout','-k','1s','10s','/usr/bin/env','-i','LC_ALL=C','/usr/bin/python3','-I','-B','-c']
binary='/usr/local/bin/xray'; payload=b'{"inbounds":[],"outbounds":[]}'
file_stat=S(st_mode=stat.S_IFREG|0o640,st_uid=0,st_nlink=1,st_dev=1,st_ino=20,st_ctime_ns=1,st_mtime_ns=1,st_size=len(payload))
if case in ('late-ctime','agent-rewrite'): file_stat.st_ctime_ns=2*10**12
if case=='agent-rewrite': file_stat.st_mtime_ns=2*10**12
class Profile(io.BytesIO):
    def fileno(self): return 5
def readlink(path):
    if path=='/proc/7/exe': return binary if case!='foreign-exe' else '/fixture/xray'
    assert path in {f'/proc/{pid}/ns/{kind}' for pid in ('1','7','self') for kind in ('mnt','net','time')}
    if path.endswith('/ns/time') and (case=='no-time-ns' or case=='partial-time-ns' and path!='/proc/1/ns/time'):
        raise FileNotFoundError(path)
    return 'other' if case=='foreign-mount' and path=='/proc/7/ns/mnt' or case=='foreign-net' and path=='/proc/7/ns/net' else path.rsplit('/',1)[-1]
def stat_path(path,**kwargs):
    assert path in (main,'/proc/1/root'+main,'/proc/7/root'+main)
    return file_stat
def open_fd(path,flags):
    if path==bridge: raise FileNotFoundError(path)
    assert path==main and flags&os.O_NOFOLLOW
    return 5
def proc(path,*args,**kwargs):
    if path=='/proc/sys/kernel/random/boot_id': return io.StringIO('12345678-1234-4234-8234-123456789abc\n')
    if path=='/proc/7/stat': return io.BytesIO(b'7 (xray) '+b'0 '*19+(b'2000 ' if case=='restarted' else b'1000 '))
    if path=='/proc/7/cmdline': return io.BytesIO(b'\0'.join([binary.encode(),b'run',b'-config',(main if case!='wrong-path' else bridge).encode(),b'']))
    assert path=='/proc/7/environ'
    env={'confdir-upper':b'XRAY_LOCATION_CONFDIR=/fixture-only\0','confdir-lower':b'xray.location.confdir=/fixture-only\0'}
    return io.BytesIO(env.get(case,b'LANG=C\0'))
def show(args,**options):
    assert args[:3]==['/usr/bin/systemctl','show','--all'] and args[-2]=='--'
    name=args[-1]
    is_main=name=='xray.service'
    assert is_main or name=='xray-bridge.service'
    loaded=is_main or case in ('loaded-historical','loaded-busy-cgroup')
    row={'Id':name,'LoadState':'loaded' if loaded else 'not-found','ActiveState':'active' if is_main else 'inactive',
         'SubState':'running' if is_main else 'dead','Job':'0','MainPID':'7' if is_main else '0',
         'InvocationID':'a'*32 if is_main else 'b'*32 if case in ('loaded-historical','loaded-busy-cgroup','absent-historical') else '',
         'NeedDaemonReload':'no','ControlGroup':('/system.slice/'+name) if is_main or case=='loaded-busy-cgroup' else ''}
    if loaded: row.update(RootDirectory='',RootImage='',BindPaths='',BindReadOnlyPaths='')
    if loaded: row['ExecStart']='{ path='+binary+' ; argv[]='+binary+' run -config '+(main if is_main else bridge)+' ; ignore_errors=no ; start_time=[Tue 2026-12-29 00:00:00 UTC] ; stop_time=[n/a] ; pid=7 ; code=(null) ; status=0/0 }'
    elif case not in ('absent-exit0','absent-exit1'): row['ExecStart']=''
    if case=='busy-job': row['Job']='42'
    keys={arg[2:] for arg in args[3:-2]}
    rc=(1 if not is_main and case=='absent-exit1' else 0)
    if is_main and case=='failed-loaded': rc=1
    if rc and options.get('check'): raise subprocess.CalledProcessError(rc,args)
    raw=''.join(k+'='+v+'\n' for k,v in row.items() if k in keys).encode()
    return S(stdout=raw,stderr=b'',returncode=rc)
sys.argv=['probe',phase,main,bridge]
with patch.object(subprocess,'run',show),patch.object(builtins,'open',proc),patch.object(os,'readlink',readlink),\
     patch.object(os,'open',open_fd),patch.object(os,'fstat',lambda fd:file_stat),\
     patch.object(os,'fdopen',lambda fd,mode:Profile(payload)),patch.object(os,'stat',stat_path),\
     patch.object(time,'time_ns',lambda:10**12),patch.object(time,'clock_gettime_ns',lambda _:10**9):
    seen=[]
    def trace(frame,event,value):
        if event=='exception' and frame.f_code.co_filename=='<emitted probe>' and not isinstance(value[1],SystemExit):
            seen.append((frame.f_code.co_name,frame.f_lineno,value[0].__name__))
        return trace
    sys.settrace(trace)
    try: exec(compile(argv[-4],'<emitted probe>','exec'),{})
    except SystemExit:
        if seen: print(json.dumps(seen),file=sys.stderr)
        raise
    finally: sys.settrace(None)`;
    const read=async (name,hash,exact)=>{
        assert.equal(name,'main');
        assert.equal(hash,sha(JSON.stringify(config)));
        assert.equal(exact,true);
        return config;
    };
    function observe(caseName,accepted,phase='before'){
        return observeDeletePeer({verifyMainConnection:async()=>true,read,observeMain:async command=>{
            const result=spawnSync(process.env.C3_TEST_PEER_PYTHON||'/usr/bin/python3',['-I','-B','-c',fixture,caseName],{input:command,encoding:'utf8',timeout:5000});
            assert.equal(result.error,undefined);
            assert.equal(result.status,accepted?0:70,`${caseName}: ${result.stderr}`);
            if(accepted) assert.equal(result.stderr,'',caseName);
            else {
                assert.equal(result.stdout,'',caseName);
                const assertion=JSON.parse(result.stderr).find(([, ,kind])=>kind==='AssertionError');
                const origin=['failed-loaded','busy-job'].includes(caseName)?'unit':
                    ['loaded-busy-cgroup','absent-historical'].includes(caseName)?'active':'serve';
                assert.equal(assertion?.[0],origin,caseName);
            }
            return {code:result.status,stdout:result.stdout,stderr:''};
        }},profileDigest(config,null),phase);
    }
    for(const scenario of ['absent-exit0','absent-exit1','loaded-historical','no-time-ns','late-ctime','agent-rewrite'])
        await t.test(scenario,()=>observe(scenario,true));
    for(const scenario of ['failed-loaded','confdir-upper','confdir-lower','foreign-mount','foreign-net','foreign-exe','wrong-path',
        'partial-time-ns','busy-job','loaded-busy-cgroup','absent-historical'])
        await t.test(scenario,()=>assert.rejects(observe(scenario,false),{code:'REBUILD_DELETE_RECOVERY_UNPROVED'},scenario));
    await t.test('old kernel also permits AFTER with the strict chronology intact',()=>observe('no-time-ns',true,'after'));
    for(const scenario of ['late-ctime','agent-rewrite'])
        await t.test(`${scenario} still excluded in AFTER`,()=>assert.rejects(observe(scenario,false,'after'),{code:'REBUILD_DELETE_RECOVERY_UNPROVED'}));
    await t.test('same file after an unrelated restart cannot reproduce BEFORE',async()=>{
        assert.notEqual(await observe('restarted',true),await observe('no-time-ns',true));
    });
});

test('original DELETE joins real DIRECT publication to one majority business transaction and releases its owner', { timeout: 30000 }, async t => {
    const f = await joinedFixture(t), opening = await f.preview();
    assert.equal(opening.allowed, true, opening.removalRefusal?.code ?? opening.transitRefusal);
    f.bridgeNotFound({code:1,stdout:'not-found\n',stderr:''});
    const id = randomUUID(), since = f.commands.length;
    assert.equal((await f.remove(opening.previewId, id)).allowed, true);
    await assertDeleted(f, id, since);
    assert.deepEqual(f.trace.filter(row=>row.action==='loadstate-bridge-not-found').map(x=>x.node).sort(),[f.first,f.second]);
});

test('unacknowledged selector stops the original DELETE before any staging or node mutation', {timeout:30000},async t=>{
    const f=await joinedFixture(t), opening=await f.preview();
    const id=randomUUID(), links=await f.links(), installations=await f.states();
    const since=f.trace.length;
    await assert.rejects(f.remove(opening.previewId,id,progress=>async rows=>{
        assert.equal(await progress.saveOrdinaryStages(rows),true);
        throw Error('fixture: lost acknowledgement at selector handoff');
    }),{code:'REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED'});
    assert.ok(f.trace.slice(since).every(row=>row.action==='check-apply-network'));
    assert.deepEqual(f.staged,[]);
    assert.deepEqual(await f.links(),links);
    assert.deepEqual(await f.states(),installations);
    assert.equal(await f.lockRow(),null);
    assert.equal((await f.operation(id)).ordinaryRecoveryStages.length,2);
});

test('unproved ordinary peer prevents DELETE staging and business writes', {timeout:30000},async t=>{
    const f=await joinedFixture(t), opening=await f.preview();
    const before=await f.links(), installations=await f.states();
    const id=randomUUID(), at=f.trace.length;
    f.unprovedExitRuntime(true);
    await assert.rejects(f.remove(opening.previewId,id),{code:'REBUILD_DELETE_RECOVERY_UNPROVED'});
    assert.ok(f.trace.slice(at).every(row=>row.action==='check-apply-network'));
    assert.deepEqual(f.staged,[]);
    assert.deepEqual(await f.links(),before);
    assert.deepEqual(await f.states(),installations);
    assert.equal(await f.lockRow(),null);
    assert.equal((await f.operation(id))?.ordinaryRecoveryStages,undefined);
});

for (const [action, peerAhead] of [['complete', false], ['return', true], ['restart', false]]) test(`lost local ${action} reply: release without business writes, fresh Preview and second DELETE`,
    { timeout: 30000 }, async t => {
        const f = await joinedFixture(t), opening = await f.preview();
        assert.equal(opening.allowed, true, opening.removalRefusal?.code ?? opening.transitRefusal);
        const original = await f.links(), originalStates = await f.states(), id = randomUUID(), since = f.commands.length;
        if (action === 'return') f.hotExitPreimage();
        const target = peerAhead ? f.second : f.first;
        if (action === 'restart') f.cutBefore(target, 'restart-apply-network');
        else await f.host(target, 'cut', action);
        await assert.rejects(f.remove(opening.previewId, id), { code: 'REBUILD_DELETE_OUTCOME_UNKNOWN', retryAllowed: false });
        assert.deepEqual(await f.links(), original);
        assert.deepEqual(await f.states(), originalStates);
        assert.equal(f.commands.slice(since).some(x => x.name === 'commitTransaction'), false);
        const retained = await f.lockRow();
        assert.equal(retained?.allowStaleUnlock, false);
        assert.equal(retained.onlineDelete.operationId, id);
        assert.equal(retained.onlineDelete.drained, true);
        assert.equal(retained.onlineDelete.db, 'open');
        const atBusy = f.trace.length;
        await assert.rejects(f.preview(), { code: 'REBUILD_BUSY' });
        assert.equal(f.trace.length, atBusy);

        const panel = f.recovery(), inspect = () => panel.inspect(id, binding);
        const offered = (await inspect()).nodes.find(x => x.nodeId === target);
        assert.equal(offered?.action, action, offered?.reason);
        const current = async () => true, isCurrent = () => true;
        const invalidAt = f.trace.length;
        await panel.act(id, binding, f.exit, action, offered.confirmation, current, isCurrent);
        await panel.act(id, binding, target, action, randomUUID(), current, isCurrent);
        assert.deepEqual(await f.lockRow(), retained, 'wrong node and stale ticket must not update the singleton');
        assert.equal(f.trace.length,invalidAt);
        f.dropNext(`${action}-apply-recovery`);
        const result = await panel.act(id, binding, target, action, offered.confirmation, current, isCurrent);
        assert.deepEqual([result.state, result.reason], ['unknown', 'ACTION_OUTCOME_UNKNOWN']);
        const actionSends = () => f.trace.filter(row => row.node === target && row.action === `${action}-apply-recovery`);
        assert.deepEqual(actionSends().map(row => [row.operationId, row.code]), [[id, 0]]);
        const afterEffect = await f.host(target, 'snapshot');
        assert.equal(afterEffect.operationId, id);
        assert.equal(afterEffect.state, {complete:'applied',return:'returned',restart:'restart-settled'}[action]);
        await panel.act(id, binding, target, action, offered.confirmation, current, isCurrent);
        assert.equal(actionSends().length, 1);
        assert.deepEqual(await f.links(), original);
        assert.deepEqual(await f.states(), originalStates);
        assert.equal((await f.lockRow()).token === retained.token, true);

        assert.equal((await f.operation(id)).ordinaryRecoveryDispatch?.[target]?.[action], true);
        if (action === 'restart') {
            const updated = await inspect();
            assert.equal(updated.releaseConfirmation, undefined);
            const {confirmation,action: next} = updated.nodes.find(row => row.nodeId === target);
            assert.equal(next, 'complete');
            // Distinct explicit finalization only after a fresh receiver proof.
            assert.equal((await panel.act(id, binding, target, next, confirmation, current, isCurrent)).reason, 'APPLIED_LOCALLY');
        }
        const expected = node => node === target ? (action === 'return' ? 'before' : 'after') : peerAhead && node === f.first ? 'after' : 'before';
        for (const node of retained.onlineDelete.nodes) {
            const main = await f.read(node.nodeId, MAIN), bridge = await f.read(node.nodeId, BRIDGE);
            const side = expected(node.nodeId);
            assert.equal(profileDigest(JSON.parse(main), bridge === null ? null : JSON.parse(bridge)) === node[side], true,
                'independent profile census must match the corresponding retained operand');
        }
        const observationAt = f.trace.length, commandsAt = f.commands.length;
        const view = await inspect();
        assert.equal(view.linkState, 'not-committed');
        const diagnostic = JSON.stringify({ nodes: view.nodes.map(row => [row.state, row.reason, row.profileState]),
            wire: f.trace.slice(observationAt).map(row => [row.action, row.code]) });
        for (const node of view.nodes) assert.equal(node.profileState, expected(node.nodeId), diagnostic);
        assert.equal(typeof view.releaseConfirmation, 'string', diagnostic);
        assert.equal(f.commands.slice(commandsAt).some(x => x.name !== 'find'), false, 'census is read only');
        const releaseAt = f.commands.length;
        assert.deepEqual(await panel.release(id, binding, view.releaseConfirmation, current, isCurrent), { state: 'released', linkState: 'not-committed' });
        assert.deepEqual(assertTransaction(f, releaseAt, ['update', 'delete']).slice(0, 2).map(x => x.collection),
            ['rebuild_operations', REBUILD_LOCK_COLLECTION]);
        assert.equal(await f.lockRow(), null);
        assert.equal((await f.operation(id)).deleteRelease, 'not-committed');
        assert.equal((await f.operation(id)).ordinaryRecoverySlot, undefined);
        assert.equal((await f.recovery().inspect(id, binding)).released, true);
        assert.deepEqual(await f.links(), original);
        assert.deepEqual(await f.states(), originalStates);
        assert.equal(f.invalidations(), 0);

        const reopened = await f.preview();
        assert.equal(reopened.allowed, true, reopened.removalRefusal?.code ?? reopened.transitRefusal);
        if (action === 'complete') assert.equal(reopened.previewId === opening.previewId, false);
        const secondId = randomUUID(), rerunAt = f.commands.length;
        assert.equal((await f.remove(reopened.previewId, secondId)).allowed, true);
        assert.equal(actionSends().length, 1);
        await assertDeleted(f, secondId, rerunAt);
    });

for (const [point, reason, state] of [['replacement','PREIMAGE_CHANGED','intent'],
    ['restart-unconfirmed','RESTART_OUTCOME_UNKNOWN','restart-attempt']]) test(`unproved ${point} retains owner and original Mongo rows`,
    { timeout: 30000 }, async t => {
        const f = await joinedFixture(t), opening = await f.preview();
        const id = randomUUID(), original = await f.links(), installations = await f.states();
        await f.host(f.first, 'cut', point);
        await assert.rejects(f.remove(opening.previewId,id),{code:'REBUILD_DELETE_OUTCOME_UNKNOWN'});
        const observed = await f.host(f.first, 'snapshot');
        assert.equal(observed.state,state);
        const view=await f.recovery().inspect(id,binding), stop=view.nodes.find(row=>row.nodeId===f.first);
        assert.equal(view.linkState,'not-committed');
        assert.equal(stop.reason,reason);
        assert.equal(stop.action,undefined);
        assert.equal(view.releaseConfirmation,undefined);
        assert.deepEqual(await f.links(),original);
        assert.deepEqual(await f.states(),installations);
        assert.equal((await f.lockRow()).onlineDelete.operationId,id);
    });

for (const committed of [false,true]) test(`original transaction ${committed?'commit ACK lost':'stopped before COMMIT'}: separate release does not settle business rows`,
    { timeout: 30000 },async t=>{
        const f=await joinedFixture(t), opening=await f.preview();
        const id=randomUUID(), original=await f.links(), installations=await f.states();
        if(committed)f.loseCommitReply();else f.failDelete();
        const since=f.commands.length;
        await assert.rejects(f.remove(opening.previewId,id),{code:'REBUILD_DELETE_OUTCOME_UNKNOWN'});
        assert.deepEqual(f.commands.slice(since).filter(x=>/Transaction$/.test(x.name)).map(x=>x.name),
            [committed?'commitTransaction':'abortTransaction']);
        const after=await f.links(), afterInstallations=await f.states();
        if(committed)assert.deepEqual(after.map(row=>String(row._id)),[f.survivor._id]);
        else{assert.deepEqual(after,original);assert.deepEqual(afterInstallations,installations);}
        if(!committed){
            const {spawnSync}=require('node:child_process');
            const {mkdtempSync}=require('node:fs');
            const {join}=require('node:path');
            const lifetime=require('../rebuildDeletePanelLifetime');
            const {processGone}=require('../rebuildOnlineDeleteRecovery');
            const data=mkdtempSync(join(process.env.TMPDIR,'commit-guard-'));
            const child=spawnSync('/usr/bin/unshare',['-Urpf','--mount-proc',process.execPath,'-e',`
                require(process.argv[1]).startPanelLifetime(process.argv[3]).then(ok=>{
                    if(!ok||process.pid!==1)process.exit(2);
                    process.stdout.write(JSON.stringify(require(process.argv[2]).processPin()));
                })`,require.resolve('../rebuildDeletePanelLifetime'),require.resolve('../rebuildOnlineDeleteRecovery'),data],
                {encoding:'utf8',timeout:8000});
            assert.equal(child.status,0,child.stderr);
            const dead=JSON.parse(child.stdout), retained=await f.lockRow();
            assert.equal(await lifetime.startPanelLifetime(data),true);
            assert.equal(processGone(dead),true);
            assert.equal(retained.onlineDelete.db,'committing');
            // Model death at the earlier durable boundary, before the live
            // fixture had an opportunity to record the observed drain.
            await f.setWriter(dead,false);
            const uncertain=await f.recovery().inspect(id,binding);
            assert.equal(uncertain.linkState,'unproved');
            assert.equal(uncertain.nodes.length,3);
            assert.ok(uncertain.nodes.every(node=>node.profileState==='after'&&!node.confirmation));
            assert.equal(uncertain.fencePending,true);
            assert.equal(typeof uncertain.releaseConfirmation,'string');
            const recovery=f.recovery(), current=async()=>true;
            const offer=await recovery.inspect(id,binding);
            assert.deepEqual(await recovery.release(id,binding,offer.releaseConfirmation,current,()=>true),{state:'commit-fenced'});
            assert.equal((await f.lockRow()).onlineDelete.db,'commit-fenced');
            assert.equal((await f.operation(id)).deleteRelease,undefined);
            assert.deepEqual(await f.links(),original);
            assert.deepEqual(await recovery.release(id,binding,offer.releaseConfirmation,current,()=>true),{state:'stop',reason:'CONFIRMATION_STALE'});
        }
        const panel=f.recovery(), outcome=committed?'committed':'not-committed';
        const view=await panel.inspect(id,binding);
        assert.equal(view.linkState,outcome);
        assert.ok(view.nodes.every(row=>row.profileState==='after'));
        assert.equal(typeof view.releaseConfirmation,'string');
        await f.setExitCard({sshHostKeySha256:'c'.repeat(64)});
        const changed=await panel.inspect(id,binding);
        assert.equal(changed.nodes.find(node=>node.nodeId===f.exit).reason,'DELETE_PEER_UNPROVED');
        assert.equal(changed.releaseConfirmation,undefined);
        await f.setExitCard(f.exitPin);
        f.unprovedExitRuntime(true);
        const noRuntime=await panel.inspect(id,binding);
        assert.equal(noRuntime.nodes.find(node=>node.nodeId===f.exit).reason,'DELETE_PEER_UNPROVED');
        assert.equal(noRuntime.releaseConfirmation,undefined);
        const held=await f.lockRow();
        assert.equal((await panel.release(id,binding,view.releaseConfirmation,async()=>true,()=>true)).state,'stop');
        assert.deepEqual(await f.lockRow(),held);
        f.unprovedExitRuntime(false);
        f.hotExitAfter();
        const postWrite=await panel.inspect(id,binding);
        assert.equal(postWrite.linkState,outcome);
        assert.equal(postWrite.nodes.find(node=>node.nodeId===f.exit).reason,'DELETE_PEER_UNPROVED');
        assert.equal(postWrite.releaseConfirmation,undefined);
        // Restore the modeled witness to isolate the unrelated-restart case.
        f.hotExitAfter(false);
        f.shiftExitEpoch(1);
        const changedRuntime=await panel.inspect(id,binding);
        assert.equal(changedRuntime.nodes.find(node=>node.nodeId===f.exit).reason,'DELETE_PEER_UNPROVED');
        assert.equal(changedRuntime.releaseConfirmation,undefined);
        f.shiftExitEpoch(-1);
        const confirmed=await panel.inspect(id,binding);
        const at=f.commands.length;
        const reply=await panel.release(id,binding,confirmed.releaseConfirmation,async()=>true,()=>true);
        assert.deepEqual(reply,{state:'released',linkState:outcome});
        assert.deepEqual(assertTransaction(f,at,['update','delete']).slice(0,2).map(x=>x.collection),
            ['rebuild_operations',REBUILD_LOCK_COLLECTION]);
        assert.equal((await f.recovery().inspect(id,binding)).released,true);
        assert.equal(await f.lockRow(),null);
        assert.deepEqual(await f.links(),after);
        assert.deepEqual(await f.states(),afterInstallations);
    });
