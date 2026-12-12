'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { join } = require('node:path');
const { tmpdir } = require('node:os');
const { SFTP } = require('ssh2/lib/protocol/SFTP');
const NodeSSH = require('../nodeSSH');
const pool = require('../sshPoolService');

test.after(() => pool.closeAll());

// Real ssh2 WriteStream, with only SFTP requests mapped to a private file.
function fixture(t, direct) {
    const dir = fs.mkdtempSync(join(tmpdir(), 'sftp-mode-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const file = join(dir, 'remote');
    const calls = [];
    const sftp = {
        createWriteStream: SFTP.prototype.createWriteStream,
        lstat(_path, cb) { fs.lstat(file, (err, st) => cb(err && err.code === 'ENOENT' ? {code: 2} : err, st)); },
        open(_path, flags, mode, cb) {
            calls.push(['open', mode]);
            fs.open(file, flags, mode, (err, fd) => cb(err, err ? undefined : Buffer.from(String(fd))));
        },
        fchmod(handle, mode, cb) { fs.fchmod(Number(handle.toString()), mode, cb); },
        write(handle, buffer, offset, length, pos, cb) {
            calls.push(['write', fs.statSync(file).mode & 0o777]);
            fs.write(Number(handle.toString()), buffer, offset, length, pos, cb);
        },
        close(handle, cb) {
            fs.close(Number(handle.toString()), err => { calls.push(['close']); cb(err); });
        },
        chmod(_path, mode, cb) {
            calls.push(['chmod', mode]);
            fs.chmod(file, mode, cb);
        },
    };
    const client = { sftp(cb) { cb(null, sftp); } };
    const ssh = new NodeSSH({ _id: 'fixture', name: 'fixture', paths: { key: '/custom/private.pem', config: '/custom/config.yaml' } });
    if (direct) { ssh.usePool = false; ssh.directClient = client; }
    else t.mock.method(pool, 'getConnection', async () => client);
    t.mock.method(ssh, 'exec', async () => ({code: 0}));
    return { file, ssh, sftp, calls };
}

for (const direct of [false, true]) {
    const route = direct ? 'direct' : 'pool';
    for (const [path, mode] of [
        ['/etc/systemd/system/xray-bridge.service', 0o644],
        ['/usr/local/etc/xray/config.json', 0o644],
        ['/usr/local/etc/xray-bridge/config.json', 0o644],
        ['/etc/cc-agent/config.json', 0o600],
        ['/etc/hysteria/key.pem', 0o600],
        ['/custom/private.pem', 0o600],
        ['/etc/hysteria/config.yaml', 0o600],
        ['/custom/config.yaml', 0o600],
        ['/etc/hysteria/cert.pem', 0o644],
    ]) {
        test(`${route} creates and overwrites ${path} with explicit permissions`, async t => {
            const { ssh, file, calls } = fixture(t, direct);
            for (const value of ['created', 'overwritten']) {
                if (value === 'overwritten') fs.chmodSync(file, 0o666);
                calls.length = 0;
                await ssh.uploadContent(value, path);
                assert.deepEqual(calls.slice(-4), [['open', mode], ['write', mode], ['close'], ['chmod', mode]]);
                assert.equal(fs.statSync(file).mode & 0o7777, mode);
                assert.equal(fs.readFileSync(file, 'utf8'), value);
            }
            const changes = ssh.exec.mock.calls.filter(call => call.arguments[0].includes('chown'));
            assert.equal(changes.length, path === '/etc/hysteria/config.yaml' ? 2 : 0);
        });
    }
    test(`${route} does not broaden existing Xray service access`, async t => {
        const { ssh, file } = fixture(t, direct);
        fs.writeFileSync(file, 'existing');
        for (const mode of [0o640, 0o600]) {
            fs.chmodSync(file, mode);
            await ssh.writeFile('/usr/local/etc/xray/config.json', 'new');
            assert.equal(fs.statSync(file).mode & 0o7777, mode);
        }
    });
    test(`${route} final chmod is required even after successful WRITE and CLOSE`, async t => {
        const { ssh, calls, sftp } = fixture(t, direct);
        sftp.chmod = (_path, _mode, cb) => setImmediate(cb, new Error('chmod refused'));
        await assert.rejects(ssh.writeFile('/etc/systemd/system/cc-agent.service', 'unit'), /chmod refused/);
        assert.deepEqual(calls.at(-1), ['close']);
    });
    test(`${route} refuses an unverified or still exposed target before sending private bytes`, async t => {
        const { ssh, file, calls, sftp } = fixture(t, direct);
        fs.writeFileSync(file, 'old');
        fs.chmodSync(file, 0o666);
        sftp.chmod = (_path, _mode, cb) => cb(new Error('chmod refused'));
        const write = () => ssh.writeFile('/etc/cc-agent/config.json', 'replacement');
        await assert.rejects(write, /chmod refused/);
        sftp.lstat = (_path, cb) => cb(Object.assign(new Error('stat refused'), { code: 3 }));
        await assert.rejects(write, /stat refused/);
        sftp.lstat = (_path, cb) => cb(null, {isFile: () => false});
        await assert.rejects(write, /not a regular file/);
        assert.deepEqual(calls, []);
        assert.equal(fs.readFileSync(file, 'utf8'), 'old');
    });
    test(`${route} does not report success when the stock service cannot get config access`, async t => {
        const { ssh } = fixture(t, direct);
        ssh.exec.mock.mockImplementation(async () => ({code: 1}));
        await assert.rejects(ssh.writeFile('/etc/hysteria/config.yaml', 'new'), /configuration owner/);
    });
}