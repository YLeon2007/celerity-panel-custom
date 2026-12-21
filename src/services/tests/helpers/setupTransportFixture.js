'use strict';

const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const fs = require('node:fs');
const { Transform } = require('node:stream');
const { Server, utils } = require('ssh2');
const cryptoService = require('../../cryptoService');

const machineId = 'ab'.repeat(16);
const machineCommand = '/usr/bin/head -c 34 /etc/machine-id';
// Independent loopback peer; 127.0.0.1 is the panel's same-VPS sentinel.
const host = '127.0.0.2';
const username = 'fixture';
const password = 'synthetic-setup-peer';
const { STATUS_CODE: status, OPEN_MODE } = utils.sftp;

// Socket-backed stock ssh2 on both ends. Only the peer's exec and filesystem
// effects are modeled; never substitute the client's channel or SFTP methods.
async function setupTransport(t, { spawnCommand, files = new Map(), beforeEffect, onSftp }) {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1',
        privateKeyEncoding: { type: 'sec1', format: 'pem' } });
    const pin = createHash('sha256').update(utils.parseKey(privateKey).getPublicSSH()).digest('hex');
    const clients = new Set();
    const failures = [];
    let sessions = 0;
    const server = new Server({ hostKeys: [privateKey] }, client => {
        const children = new Set();
        sessions++;
        clients.add(client);
        client.on('error', error => failures.push(error));
        client.on('close', () => {
            clients.delete(client);
            for (const child of children) child.kill();
        });
        client.on('authentication', ctx => {
            if (ctx.method === 'password' && ctx.username === username && ctx.password === password) ctx.accept();
            else ctx.reject();
        });
        client.on('ready', () => client.on('session', accept => {
            const session = accept();
            session.on('exec', (allow, deny, { command }) => {
                try {
                    beforeEffect();
                    if (command === machineCommand) {
                        const stream = allow();
                        stream.exit(0);
                        stream.end(`${machineId}\n`);
                        return;
                    }
                    const { child, transformInput, omitExit = false } = spawnCommand(command);
                    const stream = allow();
                    children.add(child);
                    child.on('error', error => { failures.push(error); stream.close(); });
                    child.stdin.on('error', error => { if (error.code !== 'EPIPE') failures.push(error); });
                    child.stdout.pipe(stream, { end: false });
                    child.stderr.pipe(stream.stderr, { end: false });
                    const input = transformInput ? stream.pipe(new Transform({
                        transform(chunk, _encoding, done) { done(null, transformInput(chunk)); },
                    })) : stream;
                    input.pipe(child.stdin);
                    stream.once('close', () => { if (children.has(child)) child.kill(); });
                    child.once('close', code => {
                        children.delete(child);
                        if (!omitExit && code !== null) stream.exit(code);
                        stream.end();
                    });
                } catch (error) { failures.push(error); deny(); }
            });
            session.on('sftp', allow => {
                const sftp = allow();
                const handles = new Map();
                let nextHandle = 0;
                sftp.on('error', error => failures.push(error));
                sftp.on('close', () => {
                    for (const { fd } of handles.values()) fs.closeSync(fd);
                    handles.clear();
                });
                function file(target) {
                    assert.ok(files.has(target), 'only exact fixture SFTP paths are allowed');
                    return files.get(target);
                }
                function opened(handle) {
                    const value = handles.get(handle.toString('hex'));
                    assert.ok(value, 'unknown SFTP handle');
                    return value;
                }
                function assertMode(attrs, mode) {
                    assert.deepEqual(Object.entries(attrs).filter(([, value]) => value !== undefined), [['mode', mode]]);
                }
                function on(kind, fn) {
                    sftp.on(kind, (request, ...args) => {
                        try {
                            beforeEffect();
                            fn(request, ...args);
                        } catch (error) {
                            if (kind === 'LSTAT' && error.code === 'ENOENT') sftp.status(request, status.NO_SUCH_FILE);
                            else { failures.push(error); sftp.status(request, status.FAILURE); }
                        }
                    });
                }
                on('LSTAT', (request, target) => {
                    const st = fs.lstatSync(file(target).path);
                    sftp.attrs(request, { mode: st.mode, size: st.size });
                });
                on('OPEN', (request, target, flags, attrs) => {
                    const { path, mode } = file(target);
                    assert.equal(flags, OPEN_MODE.WRITE | OPEN_MODE.CREAT | OPEN_MODE.TRUNC);
                    assertMode(attrs, mode);
                    const st = fs.lstatSync(path, { throwIfNoEntry: false });
                    if (st) assert.equal(st.mode & 0o7777 & ~mode, 0, 'tightened before OPEN');
                    const { O_WRONLY, O_CREAT, O_TRUNC, O_NOFOLLOW } = fs.constants;
                    const fd = fs.openSync(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
                    const handle = Buffer.from(String(++nextHandle));
                    handles.set(handle.toString('hex'), { fd, mode, offset: 0 });
                    sftp.handle(request, handle);
                });
                on('FSETSTAT', (request, handle, attrs) => {
                    const { fd, mode } = opened(handle);
                    assertMode(attrs, mode);
                    fs.fchmodSync(fd, mode);
                    sftp.status(request, status.OK);
                });
                on('WRITE', (request, handle, offset, bytes) => {
                    const state = opened(handle);
                    assert.equal(offset, state.offset);
                    assert.equal(fs.fstatSync(state.fd).mode & 0o7777, state.mode, 'permissions during WRITE');
                    assert.equal(fs.writeSync(state.fd, bytes, 0, bytes.length, offset), bytes.length);
                    state.offset += bytes.length;
                    sftp.status(request, status.OK);
                });
                on('CLOSE', (request, handle) => {
                    fs.closeSync(opened(handle).fd);
                    handles.delete(handle.toString('hex'));
                    sftp.status(request, status.OK);
                });
                on('SETSTAT', (request, target, attrs) => {
                    const { path, mode } = file(target);
                    assertMode(attrs, mode);
                    assert.ok(fs.lstatSync(path).isFile());
                    fs.chmodSync(path, mode);
                    sftp.status(request, status.OK);
                });
                onSftp?.();
            });
        }));
    });
    server.listen(0, host);
    await once(server, 'listening');
    t.after(async () => {
        for (const client of clients) client.end();
        await new Promise(resolve => server.close(resolve));
        assert.deepEqual(failures, [], 'unexpected fixture peer failure');
    });
    return { ip: host, machineId, sshHostKeySha256: pin,
        ssh: { port: server.address().port, username, password: cryptoService.encrypt(password) },
        get sessions() { return sessions; } };
}

module.exports = { setupTransport };
