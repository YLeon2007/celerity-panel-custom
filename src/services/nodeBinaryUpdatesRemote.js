'use strict';
const { readFileSync } = require('node:fs');
const { AsyncResource } = require('node:async_hooks');
const { createHash } = require('node:crypto');
const { join } = require('node:path');
const { isVersion } = require('./nodeBinaryUpdatesRelease');
const { validOperationId } = require('./nodeBinaryUpdates');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = (text, n) => typeof text === 'string' && text.length === n && /^[a-f0-9]+$/.test(text);
const core = value => isVersion(value?.version) && hex(value.digest,64) && Object.keys(value).length === 2;
const sameCore = (a,b) => core(a) && core(b) && a.version === b.version && a.digest === b.digest;
const result = (status, reason, current) => ({ status, reason, currentVersion:current?.version ?? null });
const limit = 64 * 1024 * 1024;
const known = new Map([
    ['REBUILD_BUSY','skipped'], ['UNSUPPORTED_LAYOUT','skipped'], ['BASELINE_UNVERIFIED','failed'],
    ['ASSET_INVALID','failed'], ['CANDIDATE_REJECTED','failed'], ['STAGE_FAILED','failed'],
    ['UPDATE_REVERTED','rolled-back'], ['REMOTE_UNCONFIRMED','unknown'], ['ROLLBACK_UNCONFIRMED','unknown'],
]);

// One exec per phase. Opening the channel is inert: the native entry waits
// for complete validated stdin. No reconnect, retry, or rollback on SSH loss.
function execUpdateFrame(client, command, header, bytes, permit, ms) {
    const opening = Buffer.from(`${JSON.stringify(header)}\n`);
    const budget = performance.now() + ms;
    const check = AsyncResource.bind(permit,'BinaryUpdatePermit');
    return new Promise((resolve,reject) => {
        let finished = false, channel, stdout = [], size = 0, stderr = false, exit, ended = false, closed = false, submitted = false;
        const timer = setTimeout(() => finish(new Error('UPDATE_TRANSPORT')),ms);
        const disconnect = () => finish(new Error('UPDATE_TRANSPORT'));
        const finish = (error,value) => {
            if (finished) return;
            finished = true;
            clearTimeout(timer);
            for (const event of ['end','close','error']) client.removeListener(event,disconnect);
            if (error) { try { channel?.destroy(); } catch {} reject(error); }
            else resolve(value);
        };
        const read = () => {
            if (!closed || !ended) return;
            if (exit !== 0 || stderr || !submitted || performance.now() >= budget) return disconnect();
            try {
                const raw = Buffer.concat(stdout,size).toString('utf8');
                if (!/^\{[^\r\n]+\}\n(?![\s\S])/.test(raw)) return disconnect();
                const frame = JSON.parse(raw);
                if (frame.operationId !== header.operationId || frame.action !== header.action) return disconnect();
                delete frame.operationId;
                delete frame.action;
                finish(null,frame);
            } catch { disconnect(); }
        };
        for (const event of ['end','close','error']) client.on(event,disconnect);
        try {
            client.exec(command, (err, stream) => {
                if (err) return disconnect();
                if (finished) { stream.on('error',()=>{}); stream.destroy(); return; }
                channel = stream;
                stream.stderr.on('data',() => { stderr = true; disconnect(); }).on('error',disconnect)
                    .on('end',() => { ended = true; read(); });
                ended = stream.stderr.readableEnded === true;
                stream.on('error',disconnect).on('data',chunk => {
                    size += chunk.length;
                    if (size > 4096) return disconnect();
                    stdout.push(Buffer.from(chunk));
                }).on('close',code => { exit = code; closed = true; read(); });
                const write = chunk => new Promise((done,bad) => stream.write(chunk, err => err ? bad(err) : done()));
                const send = async () => {
                    if (await check() === false) return disconnect();
                    if (finished || performance.now() >= budget) return disconnect();
                    await write(opening);
                    for (let i = 0; bytes && i < bytes.length; i += 64 * 1024) {
                        if (finished || performance.now() >= budget) return disconnect();
                        await write(bytes.subarray(i,i + 64 * 1024));
                    }
                    if (finished || performance.now() >= budget) return disconnect();
                    submitted = true;
                    stream.end();
                };
                void send().catch(disconnect);
            });
        } catch { disconnect(); }
    });
}

let native;
function command() {
    native ??= readFileSync(join(__dirname,'nodeBinaryUpdatesHost.py'),'utf8');
    return `/usr/bin/timeout --kill-after=3s 160s /usr/bin/python3 -I -B -c '${native.replaceAll("'", "'\\''")}'`;
}
async function openSSH(node) {
    const cmd = command();
    const client = await require('./nodeSetupIdentity').connectMaintenanceSSH(node,{ requirePin:true });
    return { call(action,header,artifact,permit) {
        return execUpdateFrame(client,cmd,{ ...header, action },artifact,permit,action === 'probe' ? 35000 : 170000);
    }, close() { client.destroy(); } };
}

function createRemoteUpdater({ open = openSSH } = {}) {
    return async function updateRemoteNode({ kind, node, release, verify, arm, operationId }) {
        if (!['xray','agent'].includes(kind) || !validOperationId(operationId) || !isVersion(release?.version)) throw new Error('UPDATE_INPUT');
        const { mainCardIdentity } = require('./rebuildMainAuthority');
        const { machineId:machine, sshHostKeySha256:pin } = mainCardIdentity(node);
        if (!hex(machine,32) || !hex(pin,64)) return result('skipped','IDENTITY_UNBOUND');
        const header = { kind, machine, operationId };
        if (kind === 'agent') {
            const port = node.xray?.agentPort ?? 62080;
            const token = node.xray?.agentToken;
            const tls = node.xray?.agentTls ?? true;
            if (!Number.isSafeInteger(port) || port < 1 || port > 65535 || typeof tls !== 'boolean' ||
                typeof token !== 'string' || token.length > 256 || !/^[!-~]+(?![\s\S])/.test(token)) return result('skipped','NODE_INELIGIBLE');
            header.agent = { port, token, tls };
        }
        let transport, before, armed = false;
        try {
            await verify();
            transport = await open(node);
            const observed = await transport.call('probe',header,null,verify);
            if (observed.status && known.get(observed.reason) === observed.status && ['skipped','failed'].includes(observed.status)) {
                return result(observed.status,observed.reason);
            }
            before = observed.current;
            if (!core(before) || !['amd64','arm64'].includes(observed.arch)) return result('failed','BASELINE_UNVERIFIED');
            let artifact, expected;
            try {
                expected = await release.digest(observed.arch);
                if (!hex(expected,64)) throw new Error('UPDATE_DIGEST');
                if (kind === 'agent' && before.digest === expected) return result('skipped','ALREADY_CURRENT',before);
                artifact = await release.artifact(observed.arch,expected);
                if (!Buffer.isBuffer(artifact) || artifact.length < 1 || artifact.length > limit || hash(artifact) !== expected) throw new Error('UPDATE_ARTIFACT');
            } catch { return result('failed','ASSET_INVALID',before); }
            await verify();
            armed = true;
            await arm();
            const response = await transport.call('apply',{ ...header, expected:before, version:release.version,
                sha256:expected, size:artifact.length, arch:observed.arch },artifact,verify);
            const next = response.current;
            if (response.status === 'succeeded' && response.reason === null && core(next) && !sameCore(before,next) &&
                (kind === 'xray' ? next.version === release.version : next.digest === expected)) {
                return { ...result('succeeded',null,next), ...(kind === 'xray' ? { previousCore:before,currentCore:next } : {}) };
            }
            if (response.status === 'skipped' && response.reason === 'ALREADY_CURRENT' && sameCore(before,next) &&
                (kind === 'xray' ? next.version === release.version : next.digest === expected)) return result('skipped','ALREADY_CURRENT',next);
            if (known.get(response.reason) === response.status &&
                (response.status === 'unknown' || (response.status === 'skipped' && response.reason === 'REBUILD_BUSY') ||
                    (['failed','rolled-back'].includes(response.status) && sameCore(before,next)))) {
                return result(response.status,response.reason,before);
            }
            return result('unknown','REMOTE_UNCONFIRMED',before);
        } catch { return result(armed ? 'unknown' : 'failed',armed ? 'REMOTE_UNCONFIRMED' : 'BASELINE_UNVERIFIED',before); }
        finally { try { transport?.close(); } catch {} }
    };
}
module.exports = { createRemoteUpdater, updateRemoteNode:createRemoteUpdater(), execUpdateFrame, command };
