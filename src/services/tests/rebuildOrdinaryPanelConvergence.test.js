'use strict';

const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const net = require('node:net');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { createInterface } = require('node:readline');
const test = require('node:test');
const { rebuildApplyMachineGuard } = require('./helpers/rebuildApplyMachineGuard');
const { unframeDirectStdin } = require('./helpers/unframeDirectStdin');
const deferred=require('../../../scripts/test-helpers/with-resolvers.cjs');

// Same import isolation as the neighboring deploy test: no application
// settings, logger files, cache process, or SSH pool.
function fixtureModule(specifier, exports) {
    const id = require.resolve(specifier);
    require.cache[id] = { id, filename: id, loaded: true, exports };
}
fixtureModule('../../utils/logger', { warn() {} });
fixtureModule('../sshPoolService', {
    ...require('./helpers/sshPoolIdentityEpochs')(), hostKeyOptions: (_, options) => options, closeAll() {},
});
fixtureModule('../cryptoService', {});
fixtureModule('../cascadeService', { _invalidateTopologyCache() {} });
const NodeSSH = require('../nodeSSH');
const { MAIN, BRIDGE } = require('../classicAppliedConfig');
const { createRebuildService } = require('../rebuildService');
const { makeLocks, nodeLockVerifier, withNode } = require('../rebuildLocks');
const {stageWriters}=require('../rebuildOrdinaryRecovery');
const {applyOperationIds}=require('../rebuildOrdinaryApplyObservation');
const { appliedLink } = require('../rebuildAppliedLink');
const { fingerprintLinks } = require('../rebuildCoordinator');
const { neighborRefusalForError } = require('../rebuildNeighborRefusal');
const { composeRebuildProfiles } = require('../../modules/relay-l2tp/services/rebuildTopologyComposer');
const generator = require('../configGenerator');
generator.buildPanelInlineCertificate = () => null;

// Use the recovery host's real receiver with its existing disposable-file,
// modeled systemd/kernel fixture. Feed it the ordinary composer's bytes, and
// derive sockets at the restart seam from the currently installed MAIN.
const hostProgram = String.raw`
import json, runpy, sys
Recovery = runpy.run_path(sys.argv.pop(1))['OrdinaryApplyRecovery']

class Host(Recovery):
    def apply_fixture(self, **_):  # prepare() supplies the native launch-observation seams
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
        self.restart_count = 0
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
            old = self.units[x]['MainPID']
            self.restart_count += 1
            pid = str(20 + self.restart_count)
            self.elapsed += 1000000000
            self.starts[pid] = self.elapsed // 10000000 - 1
            self.units[x].update(MainPID=pid, InvocationID=f'{200 + self.restart_count:032x}')
            listen(pid, old)
        def interrupted(path, before, after, *args, **kw):
            # No injected recovery result. Cut the original writer at two
            # write boundaries, then run the real recovery verbs separately.
            if self.cut == 'return' and path == h['BRIDGE']:
                self.cut = None
                raise OSError('fixture: before first profile replacement')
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
            return dict(phase=row['phase'], current=row.get('currentApply'),
                        receipt=h['ordinary_boot_receipt']()[2], restarts=self.restart_count)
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

const id = n => n.toString(16).padStart(24, '0');
const installToken = '12345678-1234-4234-8234-123456789abc';
const sha = value => createHash('sha256').update(value).digest('hex');
const query = rows => ({ select() { return this; }, read() { return this; }, readConcern() { return this; },
    session() { return this; }, maxTimeMS() { return this; }, async lean() { return structuredClone(rows); } });

async function fixture(t, mongoPort) {
    const connect=net.Socket.prototype.connect;
    t.mock.method(net.Socket.prototype, 'connect', function (...args) {
        const target=Array.isArray(args[0])?args[0][0]:args[0];
        assert.ok(mongoPort&&target?.host==='127.0.0.1'&&target.port===mongoPort,'fixture must not connect outside its Mongo socket');
        return connect.apply(this,args);
    });
    t.mock.method(net.Server.prototype, 'listen', () => assert.fail('fixture must not listen on sockets'));
    const child = spawn('/usr/bin/python3', ['-I', '-B', '-c', hostProgram, join(__dirname, 'rebuildRelayDirectApplyRecoveryHost.py')],
        { cwd: tmpdir(), env: {TMPDIR:tmpdir()} });
    const exited = once(child, 'close');
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let diagnostic = '', tail = Promise.resolve();
    child.stderr.setEncoding('utf8').on('data', chunk => { diagnostic += chunk; });
    t.after(async () => { child.stdin.end(); assert.deepEqual(await exited, [0, null], diagnostic); });
    const host = (node, op, ...args) => {
        const result = tail.then(async () => {
            assert.equal(child.exitCode, null, diagnostic);
            child.stdin.write(`${JSON.stringify([node, op, ...args])}\n`);
            const line = await lines.next();
            assert.equal(line.done, false, diagnostic || 'fixture EOF');
            return JSON.parse(line.value);
        });
        tail = result.catch(() => {});
        return result;
    };
    const nodes = ['relay', 'relay', 'bridge'].map((cascadeRole, i) => ({ _id: id(i + 1), name: `Fixture ${i + 1}`,
        ip: `node${i}.fixture.invalid`, type: 'xray', active: true, cascadeRole, port: 443,
        xray: { security: 'none', transport: 'tcp', apiPort: 10085 }, ssh: { port: 2222, username: 'root', password: 'fixture-only' } }));
    const [first, second, exit] = nodes.map(n => n._id);
    const states = [first, second].map((node, i) => ({ _id: node, node, backupId: 'a'.repeat(32),
        rebuildMachineId: String(i + 1).repeat(32), rebuildInstallToken: installToken, status: 'installed', desiredState: 'installed',
        routingMode: 'follow-relay', routingVersion: 1,
        clientCidr: '10.60.0.0/24', tproxyPort: 12456, fwmark: 805, routeTable: 210, secretRevision: 1 }));
    const edge = (n, portalNode, bridgeNode) => ({ _id: id(n), portalNode, bridgeNode, active: true, mode: 'forward',
        tunnelTransport: 'tcp', tunnelProtocol: 'vless', tunnelSecurity: 'none', tunnelEncryption: 'none',
        tunnelPort: 40000 + n, tunnelUuid: installToken });
    const added = { ...edge(11, first, second), status: 'pending', rebuildApplied: null };
    const existing = { ...edge(12, second, exit), status: 'deployed' };
    const compose = links => composeRebuildProfiles({ nodes, links, controlPlaneAddresses: nodes.map(n => n.ip),
        followRelayStates: states.map(row => ({ ...row, routingMode: 'follow-relay', routingVersion: 1 })) });
    const baseline = compose([existing]);
    const from = (rows, node, profile) => rows.find(p => p.nodeId === node && p.profile === profile).config;
    const mainBase = node => JSON.stringify(from(baseline, node, 'main'));
    existing.rebuildApplied = appliedLink(existing);
    existing.rebuildApplyEpoch = 'e'.repeat(32);
    existing.rebuildAppliedMainSha256 = sha(mainBase(second));
    const links = [added, existing];
    for (const state of states) await host(state.node, 'seed', state, mainBase(state.node));
    const exitFiles = new Map([[MAIN, mainBase(exit)], [BRIDGE, JSON.stringify(from(baseline, exit, 'bridge'))]]);

    let held, clock = 1000000;
    const locks = makeLocks({
        async insertOne(row) {
            if (held) throw Object.assign(new Error('duplicate singleton'), { code: 11000 });
            held = structuredClone(row);
            return { acknowledged: true };
        },
        async findOne({ _id, token }) { return held?._id === _id && (token === undefined || held.token === token) ? structuredClone(held) : null; },
        async updateOne({ _id, token }, { $set }) {
            const matched = held?._id === _id && held.token === token;
            if (matched) Object.assign(held, $set);
            return { matchedCount: Number(matched) };
        },
        async deleteMany({ _id, token }) {
            const match = held?._id === _id && held.token === token;
            if(match&&orphanWriter){orphanWriter=false;throw new Error('fixture: panel died before lock handback');}
            if (match) held = undefined;
            return { acknowledged: true, deletedCount: Number(match) };
        },
        async deleteOne({ _id, token, heartbeat, cutover, membershipOperation, binaryUpdate, $expr }) {
            assert.deepEqual([cutover, membershipOperation, binaryUpdate], Array(3).fill({ $exists: false }));
            assert.deepEqual($expr, { $eq: ['$allowStaleUnlock', true] });
            if (held?.allowStaleUnlock !== true || held.heartbeat > heartbeat.$lte) return { acknowledged: true, deletedCount: 0 };
            return this.deleteMany({ _id, token });
        },
    }, () => clock);
    const trace = [], publications = new Map();
    const savedStages=new Map();
    let saveAllowed=true, accountIntent=false, dropAction, beforeGate, beforeAccountCheck, afterRecoverySend,
        cutBeforePublish=false, orphanWriter=false;
    let transactions = 0;
    const effects = { stage: 0, put: 0, invalidate: 0 };
    const snapshot = node => host(node, 'snapshot');
    const invoke = async (node, wire) => {
        const request = JSON.parse(wire);
        if (request.action === 'publish-apply-profiles') {
            effects.put++;
            const { operationId, stageId } = request;
            assert.match(operationId, /^[a-f0-9-]{36}$/);
            publications.set(node, { operationId, stageId });
            if(savedStages.has(operationId))assert.equal(savedStages.get(operationId).nodes.find(row=>row.nodeId===node).stageId,stageId);
        }
        const result = await host(node, 'wire', wire);
        trace.push({ node, action: request.action, ...result });
        if (request.action === 'complete-apply-recovery') await afterRecoverySend?.();
        if(request.action===dropAction){dropAction=undefined;throw new Error('fixture: dropped action response');}
        return result;
    };
    // Production transport and command/receipt codecs. Only the SSH I/O,
    // Xray test command and non-DIRECT endpoint's file/unit effects are modeled.
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' });
    const stagePath = `(?:${MAIN.replaceAll('.', '\\.')}|${BRIDGE.replaceAll('.', '\\.')})\\.rebuild-[a-f0-9-]{36}\\.json`;
    const stageCommand = new RegExp(`cat > (${stagePath})\\); /usr/local/bin/xray run -test -config \\1 >/dev/null 2>&1$`);
    const clearCommand = new RegExp(`^rm -f -- (${stagePath}) (${stagePath})$`);
    const moveCommand = new RegExp(`(?:^|; )mv -fT (${stagePath}) (${MAIN}|${BRIDGE})$`);
    const profileRead = path => `if test -f ${path}; then cat ${path}; elif test ! -e ${path}; then printf 'C3_CLASSIC_PROFILE_ABSENT'; else exit 1; fi`;
    async function dispatch(node, frame, opts, beforeStdin) {
        const state = states.find(row => row.node === node);
        const { command, accepts } = rebuildApplyMachineGuard(frame);
        if (accepts) assert.ok(state && accepts(state.rebuildMachineId));
        if (command === '/usr/bin/head -c 34 /etc/machine-id') return ok(`${state.rebuildMachineId}\n`);
        if (command === '/usr/local/bin/xray version') return ok('Xray 26.3.27\n');
        if (/^\/usr\/bin\/timeout -k (?:4s 125s|1s 22s) \/usr\/bin\/python3 -I -B -c /.test(command)) {
            assert.ok(state && !accepts);
            const wire=unframeDirectStdin(command,opts.stdin), request=JSON.parse(wire);
            if(request.action.endsWith('-apply-recovery')&&request.action!=='observe-apply-recovery'){
                assert.equal(held,undefined);
                assert.equal(nodeLockVerifier(node)(),true);
            }else if(request.action!=='observe-apply-recovery')assert.ok(held);
            await beforeStdin?.();
            if(request.action==='publish-apply-profiles'&&cutBeforePublish){
                cutBeforePublish=false;
                throw new Error('fixture: original panel disappeared before publication');
            }
            if(request.action.endsWith('-apply-recovery')&&request.action!=='observe-apply-recovery')await beforeGate?.();
            opts.onPinnedStdin?.();
            return invoke(node,wire);
        }
        assert.ok(held);
        for (const [path, unit] of [[MAIN, 'xray'], [BRIDGE, 'xray-bridge']]) {
            if (command === profileRead(path)) return ok((state ? await host(node, 'read', path) : exitFiles.get(path))
                ?? 'C3_CLASSIC_PROFILE_ABSENT');
            if (command === `systemctl show -p LoadState --value ${unit}.service`)
                return ok(path === BRIDGE && state ? 'not-found\n' : 'loaded\n');
            if (command === `systemctl show -p ExecStart --value ${unit}.service`)
                return ok(`path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${path} ;\n`);
        }
        const stage = stageCommand.exec(command);
        if (stage) {
            effects.stage++;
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
        assert.equal(node, exit, `unexpected DIRECT shell command: ${command.slice(0, 180)}`);
        const move = moveCommand.exec(command);
        if (move) {
            assert.ok(exitFiles.has(move[1]));
            if (move[2] === MAIN) effects.put++;
            exitFiles.set(move[2], exitFiles.get(move[1]));
            exitFiles.delete(move[1]);
            return ok();
        }
        assert.ok(['systemctl stop xray-bridge.service',
            'systemctl enable xray.service && systemctl restart xray.service && systemctl is-active --quiet xray.service',
            'systemctl enable xray-bridge.service && systemctl restart xray-bridge.service && systemctl is-active --quiet xray-bridge.service'
        ].includes(command), `unexpected ordinary shell command: ${command.slice(0, 180)}`);
        return ok();
    }
    t.mock.method(NodeSSH.prototype, 'connectDirectOnce', async function () {
        assert.ok(!this.usePool && states.some(row => row.node === this.node._id));
        return Object.assign((cmd, opts, beforeStdin) => dispatch(this.node._id, cmd, opts, beforeStdin),{verifyConnection:()=>true});
    });
    t.mock.method(NodeSSH.prototype, 'connect', async function () { assert.ok(held && this.node._id === exit); });
    t.mock.method(NodeSSH.prototype, 'disconnect', function () {});
    t.mock.method(NodeSSH.prototype, 'exec', function (cmd, opts) { return dispatch(this.node._id, cmd, opts); });
    const service = createRebuildService({ env: { C3_REBUILD_ENABLED: 'true', C3_REBUILD_L2TP_INSTALL_ENABLED: 'true', NODE_ENV: 'test',
        C3_REBUILD_L2TP_RELAYS_JSON: JSON.stringify(states.map((state, i) => ({ nodeId: state.node,
            host: nodes[i].ip, port: 2222, username: 'root', machineId: state.rebuildMachineId,
            sshHostKeySha256: state.rebuildMachineId.repeat(2) }))) }, locks,
    Node: { find: ({ _id }) => query(nodes.filter(n => _id.$in.includes(n._id))),findOne:({_id})=>query(nodes.find(n=>n._id===_id)) },
    State: { find: ({ node }) => query(states.filter(row => node.$in.includes(row.node))),
        async updateOne(filter, { $set }) {
            assert.ok(held);
            const row = states.find(r => r._id === filter._id && r.status === filter.status && r.desiredState === filter.desiredState &&
                r.secretRevision === filter.secretRevision && r.tproxyPort === filter.tproxyPort && (r.routeGroup ?? null) === filter.routeGroup);
            if (row) Object.assign(row, $set);
            return { matchedCount: Number(Boolean(row)) };
        } },
    Link: { find: ({ _id, $or } = {}) => query(links.filter(row => (!_id || _id.$in.includes(row._id)) &&
            (!$or || $or.some(branch => Object.keys(branch).every(k => row[k] === branch[k]))))),
        db: { async transaction(fn) { assert.ok(held); transactions++; return fn({}); } },
        async updateOne(filter, { $set, $unset }) {
            assert.ok(held);
            const row = links.find(r => r._id === filter._id && r.active !== filter.active.$ne && r.rebuildDelete !== filter.rebuildDelete.$ne);
            if (row) { Object.assign(row, structuredClone($set)); Object.keys($unset).forEach(k => delete row[k]); }
            return { acknowledged: true, matchedCount: Number(Boolean(row)) };
        } },
    L2tpUser: { collection: { name: 'l2tpusers' }, db: { collection(name) {
        assert.equal(name, 'l2tpusers');
        return { async findOne() { assert.ok(held); return null; } };
    } } }, assertNoRelayAccountIntent: async () => {
        // This shared guard also supports the read-only, non-locking journal.
        await beforeAccountCheck?.();
        if(accountIntent)throw Object.assign(new Error('fixture: account intent'),{code:'REBUILD_L2TP_ACCOUNTS_BLOCKED'});
    },
    sync: { async _getUsersForNode() { return []; } }, cache: { async invalidateAllSubscriptions() { effects.invalidate++; } } });
    const preview = () => service.execute({ linkId: added._id, preview: true });
    const apply = (expectedPreview,operationId,fullSync=false,saveStages) => {
        const input={linkId:added._id,expectedPreview};
        if(operationId){
            applyOperationIds.set(input,operationId);
            stageWriters.set(input,nodes=>{
                assert.equal(trace.some(row=>row.action==='prepare-apply-network'),false);
                assert.deepEqual(effects,{stage:0,put:0,invalidate:0});
                if(saveStages)return saveStages(nodes);
                if(!saveAllowed)return false;
                savedStages.set(operationId,{nodes:structuredClone(nodes),expiresAt:Date.now()+300000});
                return true;
            });
        }
        return fullSync?service.locks.run(verify=>service.execute(input,verify),fullSync==='retained'?{allowStaleUnlock:false}:undefined):service.execute(input);
    };
    const panel=service.ordinaryRecoveryPanel(async(operationId,binding)=>binding==='owner'&&savedStages.get(operationId));
    const claims=new Set();
    const claimKey=(id,node,action)=>`${id}/${node}/${action}`;
    const reopen=()=>service.ordinaryRecoveryPanel(async id=>{
        const record=savedStages.get(id);
        const updatedAt=record&&record.expiresAt-300000-(clock-1000000);
        return record&&{...record,updatedAt,status:'running',waitUntil:updatedAt+3600000,
            claimed:(node,action)=>claims.has(claimKey(id,node,action))};
    },async(id,row,action)=>{
        const key=claimKey(id,row.nodeId,action);
        if(claims.has(key))return false;
        claims.add(key);return true;
    });
    const recover = (node, action, selector = publications.get(node)) => {
        const { backupId, rebuildMachineId: machineId, clientCidr, tproxyPort, fwmark, routeTable } = states.find(s => s.node === node);
        assert.ok(selector);
        return invoke(node, JSON.stringify({ action, backupId, machineId, network: { clientCidr, tproxyPort, fwmark, routeTable },
            ...selector }));
    };
    return { first, second, exit, links, states, preview, apply, recover, host, snapshot, trace, effects, locks,panel,savedStages,reopen,
        claims, beforeAccountCheck: fn => { beforeAccountCheck = fn; }, afterRecoverySend: fn => { afterRecoverySend = fn; },
        setStoredLock: row => { held = row; },
        interruptBeforePublish:()=>{cutBeforePublish=true;}, orphanWriter:()=>{orphanWriter=true;},
        storedLock:()=>structuredClone(held), beforeGate:fn=>{beforeGate=fn;},
        refuseSave:()=>{saveAllowed=false;}, setAccountIntent:value=>{accountIntent=value;}, dropReply:action=>{dropAction=action;},
        get transactions() { return transactions; }, age: ms => { clock += ms; }, publications, compose, from, exitFiles };
}

test('real pinned SSH invokes the synchronous recovery gate after the last authority await and before any bytes',async()=>{
    const node={ip:'192.0.2.1',ssh:{port:22,username:'fixture'}};
    const ssh=new NodeSSH(node,{expectedHostKeySha256:'a'.repeat(64),expectedEndpoint:{ip:node.ip,...node.ssh}});
    ssh.usePool=false;
    const events=[], streams=[];
    const client=Object.assign(new EventEmitter(),{
        _sock:{writable:true}, end(){},
        exec(_command,callback){
            const stream=Object.assign(new EventEmitter(),{
                stderr:new EventEmitter(), close(){},
                write(bytes){events.push(`stdin:${bytes}`);return true;},
                end(finish){finish();queueMicrotask(()=>{this.emit('close',0);this.stderr.emit('end');});},
            });
            streams.push(stream);callback(null,stream);
        },
    });
    ssh._openDirectClient=async()=>client;
    try{
        const exec=await ssh.connectDirectOnce(1000);
        let expired=false;
        const verify=()=>{events.push('authority');queueMicrotask(()=>{expired=true;events.push('expired');});return true;};
        const gate=()=>{events.push('gate');assert.equal(streams.length,1);if(expired)throw Error('expired fixture confirmation');};
        await assert.rejects(exec('fixture-command',{stdin:'permit',timeout:1000,onPinnedStdin:gate},verify));
        assert.deepEqual(events,['authority','expired','gate']);
        await assert.rejects(ssh.exec('fixture-command',{stdin:'permit',onPinnedStdin:gate},async()=>true));
        assert.equal(streams.length,1);
        assert.deepEqual(await exec('fixture-command',{stdin:'permit',timeout:1000,
            onPinnedStdin:()=>events.push('accepted-gate')},async()=>true),{code:0,stdout:'',stderr:''});
        assert.deepEqual(events,['authority','expired','gate','accepted-gate','stdin:permit']);
    }finally{ssh.disconnect();}
});

for (const [cut, peerApplied] of [['complete', false], ['return', true], ['return', false]]) test(
    `ordinary Preview and Apply after local ${cut}${peerApplied ? ' with an already-published peer' : ''}`, { timeout: 30000 }, async t => {
    const f = await fixture(t);
    const opening = await f.preview();
    assert.equal(opening.allowed, true);
    assert.ok(opening.previewGraph?.edges.some(edge => edge.id === f.links[0]._id && edge.state === 'added'));
    const originalRows = structuredClone(f.links), originalStates = structuredClone(f.states);
    const cutNode = peerApplied ? f.second : f.first;
    const peerNode = peerApplied ? f.first : f.second;
    await f.host(cutNode, 'cut', cut);
    await assert.rejects(f.apply(opening.previewId,randomUUID(),peerApplied), { code: 'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN' });
    const oldSelector = f.publications.get(cutNode);
    const oldOperation = oldSelector.operationId;
    const staged = await f.snapshot(cutNode);
    const peer = await f.snapshot(peerNode);
    assert.deepEqual([peer.phase, peer.restarts, peer.receipt.operationId],
        ['installed', Number(peerApplied), peerApplied ? oldOperation : undefined]);
    assert.equal(Boolean(peer.current), peerApplied);
    assert.equal(staged.phase, 'apply-profiles-pending');
    assert.equal(staged.receipt.state, cut === 'complete' ? 'restart-settled' : 'intent');
    assert.equal(f.transactions, 0);
    assert.deepEqual(f.links, originalRows);
    assert.deepEqual(f.states, originalStates);
    assert.deepEqual(await f.locks.status(), { locked: false }); // known callback unwind, not a crashed panel
    const before = { ...f.effects };
    await assert.rejects(f.preview(), error => {
        assert.equal(neighborRefusalForError(error)?.reason, 'APPLY_NETWORK_REFUSED');
        return true;
    });
    assert.ok(f.trace.some(r => r.node === cutNode && r.action === 'check-apply-network' && r.stderr === 'DIRECT_ROLLBACK_DRIFT\n'));
    const view=await f.panel.inspect(oldOperation,'owner');
    assert.equal(view.status,'unknown');
    let selected=view.nodes.find(row=>row.nodeId===cutNode);
    assert.equal(selected.action,cut,JSON.stringify(view));
    assert.equal(view.nodes.find(row=>row.nodeId===peerNode).action,undefined);
    assert.equal(JSON.stringify(view).includes(oldSelector.stageId),false);
    assert.equal(await f.panel.act(oldOperation,'other-session',cutNode,cut,selected.confirmation),null);
    const other=await f.panel.act(oldOperation,'owner',peerNode,cut,selected.confirmation);
    assert.equal(other.reason,'CONFIRMATION_STALE');
    if(cut==='complete'){
        f.setAccountIntent(true);
        try{
            const busy=(await f.panel.inspect(oldOperation,'owner')).nodes.find(row=>row.nodeId===cutNode);
            assert.deepEqual(busy,{nodeId:cutNode,state:'stop',reason:'WRITER_BUSY'});
        }finally{f.setAccountIntent(false);}
        for(const reserve of [work=>f.locks.run(work),work=>withNode(cutNode,work)]){
            const entered=deferred(),leave=deferred();
            const writer=reserve(async()=>{entered.resolve();await leave.promise;});
            await entered.promise;
            try{
                const lock=await f.locks.status();
                const busy=(await f.panel.inspect(oldOperation,'owner')).nodes.find(row=>row.nodeId===cutNode);
                assert.deepEqual(busy,{nodeId:cutNode,state:'stop',reason:'WRITER_BUSY'});
                assert.equal((await f.panel.act(oldOperation,'owner',cutNode,cut,selected.confirmation)).reason,'WRITER_BUSY');
                assert.deepEqual(await f.locks.status(),lock);
            }finally{leave.resolve();await writer;}
            selected=(await f.panel.inspect(oldOperation,'owner')).nodes.find(row=>row.nodeId===cutNode);
            assert.equal(selected.action,cut);
        }
    }
    const result=await f.panel.act(oldOperation,'owner',cutNode,cut,selected.confirmation);
    assert.deepEqual(result,{operationId:oldOperation,nodeId:cutNode,state:'completed',reason:cut==='complete'?'APPLIED_LOCALLY':'RETURNED_LOCALLY'});
    assert.deepEqual(f.links, originalRows);
    assert.deepEqual(f.states, originalStates);
    assert.deepEqual(f.effects, before);
    const locallySettled = await f.snapshot(cutNode);
    assert.deepEqual(await f.snapshot(peerNode), peer);
    assert.equal(locallySettled.phase, 'installed');
    assert.equal(locallySettled.restarts, staged.restarts);
    assert.equal(locallySettled.receipt.operationId, oldOperation);
    assert.equal(Boolean(locallySettled.current), cut === 'complete');

    const reopened = await f.preview();
    assert.equal(reopened.allowed, true);
    assert.equal(reopened.previewId.slice(0, 64), opening.previewId.slice(0, 64));
    const hostAhead = peerApplied || cut === 'complete';
    assert.equal(reopened.previewId !== opening.previewId, hostAhead);
    assert.equal(Object.hasOwn(reopened, 'previewGraph'), !hostAhead); // graph is display-only, not admission
    assert.deepEqual(await f.snapshot(cutNode), locallySettled); // read-only ordinary check, no terminal replay
    if (hostAhead) await assert.rejects(f.apply(opening.previewId), { code: 'REBUILD_PREVIEW_CHANGED' });
    assert.deepEqual(f.effects, before);

    // Health-only status drift is not a link-version change; a desired edit is.
    f.links[0].status = 'offline';
    assert.equal((await f.preview()).previewId, reopened.previewId);
    f.links[0].tunnelPort++;
    await assert.rejects(f.apply(reopened.previewId), { code: 'REBUILD_LINK_CHANGED' });
    f.links[0].tunnelPort--;
    assert.deepEqual(f.effects, before);

    // Model a crashed owner separately from the real callback unwind above.
    // Aging a stale-enabled ordinary row alone does not make Preview acquire it.
    await assert.rejects(f.locks.run(async (_verify, retain) => {
        retain(); throw new Error('fixture: owner row survived');
    }), /fixture: owner row survived/);
    const lock = await f.locks.status();
    assert.equal(lock.stale, false);
    const count = f.trace.length;
    await assert.rejects(f.preview(), { code: 'REBUILD_BUSY' });
    await assert.rejects(f.locks.unlock(lock.token), { code: 'REBUILD_LOCK_NOT_STALE' });
    f.age(120000);
    assert.deepEqual(await f.locks.status(), { ...lock, stale: true });
    await assert.rejects(f.preview(), { code: 'REBUILD_BUSY' });
    await assert.rejects(f.apply(reopened.previewId), { code: 'REBUILD_BUSY' });
    assert.equal(f.trace.length, count);
    assert.deepEqual(await f.locks.unlock(lock.token), { locked: false });

    const desired = f.compose(f.links);
    const applied = await f.apply(reopened.previewId);
    assert.equal(applied.allowed, true);
    assert.deepEqual(f.effects, { stage: before.stage + 6, put: before.put + 3, invalidate: 1 });
    assert.equal(f.transactions, 1);
    for (const node of [f.first, f.second]) {
        const remote = await f.snapshot(node);
        assert.equal(remote.phase, 'installed');
        assert.equal(remote.current.bridgeActive, false);
        for (const profile of ['main', 'bridge'])
            assert.equal(remote.current.files[profile][0].data, sha(JSON.stringify(f.from(desired, node, profile))));
        assert.equal(remote.receipt.operationId, f.publications.get(node).operationId);
        assert.notEqual(remote.receipt.operationId, oldOperation);
        assert.equal(remote.receipt.state, 'applied');
    }
    const superseded = await f.recover(cutNode, 'observe-apply-recovery', oldSelector);
    assert.equal(superseded.code, 0, superseded.stderr);
    assert.deepEqual(JSON.parse(superseded.stdout), { state: 'stop', reason: 'FOREIGN_TERMINAL_RECEIPT' });
    for (const row of f.links) {
        assert.equal(row.status, 'deployed');
        assert.deepEqual(row.rebuildApplied, appliedLink(row));
        assert.match(row.rebuildApplyEpoch, /^[a-f0-9]{32}$/);
        assert.equal(row.rebuildAppliedMainSha256, sha(JSON.stringify(f.from(desired, row.portalNode, 'main'))));
    }
    for (const row of f.states) assert.deepEqual([row.routingMode, row.routingVersion], ['follow-relay', 1]);
    assert.equal(f.exitFiles.get(MAIN), JSON.stringify(f.from(desired, f.exit, 'main')));
    assert.equal(f.exitFiles.get(BRIDGE), JSON.stringify(f.from(desired, f.exit, 'bridge')));
    assert.deepEqual(await f.locks.status(), { locked: false });
    const settled = await f.preview();
    assert.equal(settled.allowed, true);
    assert.equal(settled.previewId.slice(0, 64), fingerprintLinks(f.links));
    assert.ok(settled.nodes.every(n => n.profiles.every(p => p.change === 'unchanged')));
});

for(const fullSync of [false,true])test(`unconfirmed stage save causes no activation, stage or publication on any peer (${fullSync?'Full Sync':'selected Apply'})`,async t=>{
    const f=await fixture(t);
    const opening=await f.preview();
    const original=await Promise.all([f.snapshot(f.first),f.snapshot(f.second)]);
    const at=f.trace.length;
    f.refuseSave();
    const id=randomUUID();
    await assert.rejects(f.apply(opening.previewId,id,fullSync),{code:'REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED'});
    assert.deepEqual(f.effects,{stage:0,put:0,invalidate:0});
    assert.deepEqual(await Promise.all([f.snapshot(f.first),f.snapshot(f.second)]),original);
    assert.deepEqual(f.trace.slice(at),[]);
    assert.equal(await f.panel.inspect(id,'owner'),null);
    assert.deepEqual(await f.locks.status(),{locked:false});
});

test('ordinary Apply reaches the host model only after provisioning and reading back the slot in native Mongo',
    {skip:!process.env.C3_MONGOD,timeout:30000},async t=>{
        const mongo=require('../../modules/relay-l2tp/tests/helpers/installedEditMongoFixture').fixture({
            connectionOptions:{autoIndex:false,autoCreate:false},registerModels:false,testCommands:true});
        t.after(()=>mongo.stop());
        await mongo.start();
        const f=await fixture(t,mongo.connection.port);
        const {createRebuildOperationStore}=require('../rebuildOperationStore');
        const db=mongo.connection.db,rows=db.collection('rebuild_operations'),admin=mongo.connection.getClient().db('admin');
        const operationStore=createRebuildOperationStore();
        const binding='ordinary-apply-provisioning-fixture',index='ordinary_recovery_slot_unique';
        const names=async()=> (await rows.listIndexes().toArray()).map(row=>row.name);
        const id=randomUUID();
        await rows.insertOne({_id:randomUUID(),kind:'preview',status:'succeeded'});
        assert.deepEqual(await names(),['_id_']);
        const opening=await f.preview();
        const dials=()=>({effects:{...f.effects},transactions:f.transactions,trace:f.trace.length});
        const initial=dials();
        const attempts=[];
        mongo.connection.getClient().on('commandStarted',e=>{
            if(e.commandName==='createIndexes'&&e.command.createIndexes===rows.collectionName)attempts.push(e.command.indexes.length);
        });
        const tryApply=async opts=>{
            const trial=randomUUID(),progress=operationStore.track(trial,binding,'apply');
            try {
                if(opts)await admin.command({configureFailPoint:'failCommand',mode:{times:1},
                    data:{failCommands:['createIndexes'],...opts}});
                await assert.rejects(f.apply(opening.previewId,trial,false,progress.saveOrdinaryStages),
                    {code:'REBUILD_ORDINARY_RECOVERY_BINDING_UNSAVED'});
            } finally {
                await admin.command({configureFailPoint:'failCommand',mode:'off'});
                await progress.finish('refused');
            }
            assert.deepEqual(dials(),initial);
            const row=await rows.findOne({_id:trial});
            assert.equal(row.status,'failed');
            assert.equal(row.ordinaryRecoveryStages,undefined);
        };
        await tryApply({errorCode:13});
        assert.deepEqual(await names(),['_id_']);
        await tryApply({closeConnection:true});
        assert.deepEqual(await names(),['_id_']);
        await tryApply({writeConcernError:{code:64,errmsg:'fixture: index completion uncertain'}});
        assert.deepEqual(await names(),['_id_',index]);
        assert.deepEqual(attempts,[1,1,1]);

        // This successful Apply is the first use of the newly committed index;
        // a later explicit Apply can observe it, but the uncertain one could not.
        const progress=operationStore.track(id,binding,'apply');
        try {
            const applied=await f.apply(opening.previewId,id,false,async nodes=>{
                const saved=await progress.saveOrdinaryStages(nodes);
                assert.equal(saved,true);
                const record=await rows.findOne({_id:id},{readConcern:{level:'majority'}});
                assert.deepEqual(record.ordinaryRecoveryStages,nodes);
                assert.equal(record.ordinaryRecoverySlot,0);
                return saved;
            });
            assert.equal(applied.allowed,true);
            assert.deepEqual(f.effects,{stage:6,put:3,invalidate:1});
            assert.equal(f.transactions,1);
            assert.deepEqual(attempts,[1,1,1]);
        } finally {await progress.finish('succeeded');}
    });

for(const action of ['complete','return','restart'])test(`lost ${action} response, one exact DIRECT action and no replay`,async t=>{
    const f=await fixture(t);
    const opening=await f.preview(),id=randomUUID();
    if(action==='restart')f.dropReply('publish-apply-profiles');
    else await f.host(f.first,'cut',action);
    await assert.rejects(f.apply(opening.previewId,id),{code:'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'});
    const old=f.publications.get(f.first);
    const wrong=await f.recover(f.first,`${action}-apply-recovery`,{...old,stageId:randomUUID()});
    assert.deepEqual(JSON.parse(wrong.stdout),{state:'stop',reason:'OPERATION_MISMATCH'});
    const other=await f.recover(f.first,`${action}-apply-recovery`,{...old,operationId:randomUUID()});
    assert.deepEqual(JSON.parse(other.stdout),{state:'stop',reason:'OPERATION_MISMATCH'});
    const offer=(await f.panel.inspect(id,'owner')).nodes.find(row=>row.nodeId===f.first);
    assert.equal(offer.action,action);
    f.dropReply(`${action}-apply-recovery`);
    const count=()=>f.trace.filter(row=>row.action===`${action}-apply-recovery`).length;
    const before=count();
    const originalRows=structuredClone(f.links);
    const [result,replay]=await Promise.all([f.panel.act(id,'owner',f.first,action,offer.confirmation),
        f.panel.act(id,'owner',f.first,action,offer.confirmation)]);
    assert.deepEqual([result.state,result.reason,replay.state,replay.reason],['unknown','ACTION_OUTCOME_UNKNOWN','stop','CONFIRMATION_STALE']);
    const afterwards=(await f.panel.inspect(id,'owner')).nodes.find(row=>row.nodeId===f.first);
    assert.equal(afterwards.action,action==='restart'?'complete':undefined);
    assert.equal(afterwards.reason,action==='restart'?'LAUNCH_PROVED':action==='return'?'RETURNED_LOCALLY':'APPLIED_LOCALLY');
    assert.equal(count(),before+1);
    assert.deepEqual(f.links,originalRows);
    assert.equal(f.transactions,0);
});

async function pendingComplete(t) {
    const f = await fixture(t), id = randomUUID(), opening = await f.preview();
    await f.host(f.first, 'cut', 'complete');
    await assert.rejects(f.apply(opening.previewId, id), { code: 'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN' });
    const panel = f.reopen();
    const offer = async () => (await panel.inspect(id, 'owner')).nodes.find(row => row.nodeId === f.first);
    const ticket = await offer();
    assert.equal(ticket.action, 'complete');
    const act = (confirmation = ticket.confirmation, current = () => true) =>
        panel.act(id, 'owner', f.first, 'complete', confirmation, async () => current(), current);
    const sent = () => f.trace.filter(row => row.node === f.first && row.action === 'complete-apply-recovery');
    return { f, opening, offer, act, sent };
}

for (const kind of ['health', 'Preview', 'Apply']) for (const point of ['before claim', 'before stdin', 'after dispatch'])
    test(`ordinary recovery waiter: ${kind} arrives ${point}`, { timeout: 8000 }, async t => {
        const { f, opening, act, sent } = await pendingComplete(t);
        const enter = deferred(), leave = deferred();
        const pause = () => { enter.resolve(); return leave.promise; };
        const setHook = point === 'before claim' ? f.beforeAccountCheck :
            point === 'before stdin' ? f.beforeGate : f.afterRecoverySend;
        setHook(pause);
        const original = act();
        let waiter, waiterFinished = false;
        try {
            assert.equal(await Promise.race([enter.promise.then(() => 'entered'), original]), 'entered');
            assert.equal(f.claims.size, point === 'before claim' ? 0 : 1);
            assert.equal(sent().length, point === 'after dispatch' ? 1 : 0);
            const request = kind === 'health' ? f.locks.runLinkHealth(() => 'health') :
                kind === 'Preview' ? f.preview() : f.apply(opening.previewId);
            waiter = request.then(value => { waiterFinished = true; return { value }; },
                error => { waiterFinished = true; return { error: error.code }; });
            await assert.rejects(f.locks.withOrdinaryRecoveryNode([f.second], () => assert.fail('new reader entered')),
                { code: 'REBUILD_BUSY' });
            assert.equal(waiterFinished, false);
            assert.equal(f.storedLock(), undefined, 'waiter must not publish before recovery drains');
            assert.ok(['CONFIRMATION_STALE', 'ACTION_ALREADY_CLAIMED'].includes((await act()).reason));
            assert.equal(f.claims.size, point === 'before claim' ? 0 : 1);
        } finally {
            setHook(undefined);
            leave.resolve();
            await original;
            await waiter;
        }
        const result = await original;
        assert.deepEqual([result.state, result.reason], ['completed', 'APPLIED_LOCALLY']);
        assert.equal(f.claims.size, 1);
        assert.equal(sent().length, 1);
        assert.equal((await act()).reason, 'ACTION_ALREADY_CLAIMED');
        assert.equal(sent().length, 1);
        if (kind === 'health') assert.deepEqual(await waiter, { value: 'health' });
        else assert.ok((await waiter).value !== undefined || (await waiter).error !== 'REBUILD_BUSY');
    });

test('ordinary recovery waiter: clean pre-admission denial records no claim', { timeout: 8000 }, async t => {
    const { f, offer, act, sent } = await pendingComplete(t);
    const enter = deferred(), leave = deferred();
    const active = f.locks.run(async () => { enter.resolve(); await leave.promise; });
    try {
        await enter.promise;
        assert.equal((await act()).reason, 'WRITER_BUSY');
        assert.equal(f.claims.size, 0);
        assert.equal(sent().length, 0);
    } finally { leave.resolve(); await active; }
    const fresh = await offer();
    assert.equal((await act(fresh.confirmation)).reason, 'APPLIED_LOCALLY');
    assert.equal(f.claims.size, 1);
    assert.equal(sent().length, 1);
});

test('ordinary recovery waiter: genuine singleton and final session loss still block stdin', { timeout: 8000 }, async t => {
    const { f, offer, act, sent } = await pendingComplete(t);
    f.beforeAccountCheck(() => f.setStoredLock({ _id: 'apply', token: randomUUID(), heartbeat: new Date(), allowStaleUnlock: false }));
    assert.equal((await act()).reason, 'WRITER_BUSY');
    assert.equal(f.claims.size, 0);
    assert.equal(sent().length, 0);
    f.setStoredLock(undefined);
    f.beforeAccountCheck(undefined);
    const fresh = await offer();
    let current = true;
    f.beforeGate(() => { current = false; });
    const refused = await act(fresh.confirmation, () => current);
    assert.deepEqual([refused.state, refused.reason], ['stop', 'OBSERVATION_UNPROVED']);
    assert.equal(f.claims.size, 1);
    assert.equal(sent().length, 0);
    assert.equal((await act(fresh.confirmation)).reason, 'ACTION_ALREADY_CLAIMED');
});

for(const cut of ['before','intent','published'])test(`cold panel, ${cut}: exact DIRECT read after stock lock handling`,{timeout:30000},async t=>{
    const f=await fixture(t), id=randomUUID(), opening=await f.preview();
    if(cut==='before')f.interruptBeforePublish();
    else await f.host(f.first,'cut',cut==='intent'?'return':'complete');
    f.orphanWriter();
    await assert.rejects(f.apply(opening.previewId,id),{code:'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'});
    const original=structuredClone(f.links), prior=await f.snapshot(f.first);
    const replacement=f.reopen(), liveLock=await f.locks.status();
    const calls=()=>f.trace.filter(x=>x.action.endsWith('-apply-recovery')&&x.action!=='observe-apply-recovery').length;
    assert.equal(liveLock.stale,false);
    const blocked=await replacement.inspect(id,'second-admin');
    assert.equal(blocked.status,'running');
    assert.equal(blocked.unlockAt,1120000);
    assert.ok(blocked.waitUntil>blocked.updatedAt);
    assert.equal(blocked.nodes[0].reason,'STALE_UNLOCK_REQUIRED');
    assert.equal(blocked.nodes[0].confirmation,undefined);
    assert.equal((await replacement.act(id,'second-admin',f.first,'complete',randomUUID())).reason,'CONFIRMATION_STALE');
    assert.deepEqual(await f.locks.status(),liveLock);
    assert.equal(calls(),0);
    f.age(120000);
    assert.equal((await f.locks.status()).stale,true);
    assert.deepEqual(await f.locks.unlock(liveLock.token),{locked:false}); // separate, stock operator action
    const fresh=await replacement.inspect(id,'second-admin');
    const offer=fresh.nodes.find(x=>x.nodeId===f.first);
    if(cut==='before'){
        assert.equal(offer.action,undefined);
        assert.equal(offer.reason,'NO_BOUND_OUTCOME');
        assert.equal(calls(),0);
        assert.deepEqual(await f.snapshot(f.first),prior);
    }else{
        const verb=cut==='intent'?'return':'complete';
        assert.equal(offer.action,verb); // before the hour when exact state is proved
        assert.equal((await replacement.act(id,'new-session',f.first,verb,offer.confirmation)).reason,'CONFIRMATION_STALE');
        f.dropReply(`${verb}-apply-recovery`);
        assert.equal((await replacement.act(id,'second-admin',f.first,verb,offer.confirmation)).reason,'ACTION_OUTCOME_UNKNOWN');
        const coldAgain=f.reopen(), after=(await coldAgain.inspect(id,'another-admin')).nodes.find(x=>x.nodeId===f.first);
        assert.equal(after.reason,verb==='return'?'RETURNED_LOCALLY':'APPLIED_LOCALLY');
        assert.equal(after.action,undefined);
        assert.equal((await coldAgain.act(id,'another-admin',f.first,verb,offer.confirmation)).reason,'ACTION_ALREADY_CLAIMED');
        assert.equal(calls(),1);
    }
    assert.deepEqual(f.links,original);
    assert.equal(f.transactions,0);
});

test('retained non-stale singleton never opens ordinary recovery even after one hour', {timeout:30000}, async t=>{
    const f=await fixture(t), id=randomUUID(), opening=await f.preview();
    await f.host(f.first,'cut','complete');
    f.orphanWriter();
    await assert.rejects(f.apply(opening.previewId,id,'retained'),{code:'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'});
    const retained=f.storedLock();
    assert.equal(retained.allowStaleUnlock,false);
    f.age(3600000);
    const panel=f.reopen();
    const view=await panel.inspect(id,'second');
    assert.equal(view.unlockAt,undefined);
    assert.equal(view.waitUntil,undefined);
    assert.ok(view.nodes.every(row=>row.reason==='RETAINED_LOCK'&&!row.action));
    await assert.rejects(f.locks.unlock(retained.token),{code:'REBUILD_LOCK_NOT_STALE'});
    assert.deepEqual(f.storedLock(),retained);
    assert.deepEqual(await f.locks.status(),{locked:true,stale:false});
    assert.equal(f.trace.some(row=>row.action.endsWith('-apply-recovery')),false);
});

for(const method of ['run','runLinkHealth'])test(`${method} waits behind recovery after the final async read`, {timeout:30000}, async t=>{
    const f=await fixture(t), id=randomUUID(), opening=await f.preview();
    await f.host(f.first,'cut','complete');
    await assert.rejects(f.apply(opening.previewId,id),{code:'REBUILD_L2TP_APPLY_NETWORK_OUTCOME_UNKNOWN'});
    const panel=f.reopen(), offer=(await panel.inspect(id,'owner')).nodes.find(x=>x.nodeId===f.first);
    let entered=false, sendsAtWriterEntry, writer;
    const sends=()=>f.trace.filter(x=>x.action==='complete-apply-recovery');
    f.beforeGate(()=>{
        writer=f.locks[method](async()=>{sendsAtWriterEntry=sends().length;entered=true;});
        assert.equal(entered,false);
        assert.equal(sends().length,0);
    });
    const result=await panel.act(id,'owner',f.first,'complete',offer.confirmation);
    await writer;
    assert.equal(result.reason,'APPLIED_LOCALLY');
    assert.equal(entered,true);
    assert.equal(sendsAtWriterEntry,1,'writer entered before recovery drained');
    assert.equal(sends().length,1);
    const cold=f.reopen();
    assert.equal((await cold.act(id,'second',f.first,'complete',offer.confirmation)).reason,'ACTION_ALREADY_CLAIMED');
    assert.equal(sends().length,1);
});
