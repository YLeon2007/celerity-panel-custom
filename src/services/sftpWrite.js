'use strict';

const { posix: path } = require('node:path');
const { promisify } = require('node:util');

const profiles = new Set(['/usr/local/etc/xray/config.json', '/usr/local/etc/xray-bridge/config.json']);
const privateFiles = new Set(['/etc/cc-agent/config.json', '/etc/cc-agent/key.pem', '/etc/cc-agent/cert.pem',
    '/etc/hysteria/key.pem', '/usr/local/etc/xray/key.pem']);

function isHysteriaConfig(target, node) {
    return target === '/etc/hysteria/config.yaml' || (node?.type !== 'xray' && node?.paths?.config &&
        target === path.normalize(node.paths.config));
}

// The stock Hysteria installer may run the service as hysteria rather than root.
async function grantConfigAccess(remotePath, exec) {
    if (remotePath !== '/etc/hysteria/config.yaml') return;
    const result = await exec('if id -u hysteria >/dev/null 2>&1; then chown -h --from=root hysteria -- /etc/hysteria/config.yaml; fi');
    if (result?.code !== 0) throw new Error('Cannot set Hysteria configuration owner');
}

async function writeWithMode(sftp, remotePath, content, node, writeContents) {
    const target = path.normalize(remotePath);
    const secret = privateFiles.has(target) || isHysteriaConfig(target, node) ||
        (node?.paths?.key && target === path.normalize(node.paths.key));
    const chmod = promisify(sftp.chmod.bind(sftp));
    let mode = secret ? 0o600 : 0o644;
    let prior;
    try { prior = await promisify(sftp.lstat.bind(sftp))(remotePath); }
    catch (error) { if (error.code !== 2) throw error; } // SSH_FX_NO_SUCH_FILE
    if (prior) {
        if (!prior.isFile()) throw new Error('SFTP target is not a regular file');
        // Setup can restrict Xray to the service group. Never broaden that profile.
        if (profiles.has(target)) mode &= (prior.mode | 0o600);
        // ssh2 treats its own pre-WRITE fchmod and fallback chmod as best effort.
        if ((prior.mode & 0o7777) & ~mode) await chmod(remotePath, mode);
    }
    await writeContents(sftp, remotePath, content, mode);
    await chmod(remotePath, mode);
}

function writeSftpFile(sftp, remotePath, content, node) {
    return writeWithMode(sftp, remotePath, content, node, (sftp, remotePath, content, mode) => new Promise((resolve, reject) => {
        const stream = sftp.createWriteStream(remotePath, { mode });
        let written = false, closed = false;
        const complete = () => { if (written && closed) resolve(); };
        stream.on('error', reject);
        stream.once('close', () => { closed = true; complete(); });
        // A successful CLOSE can suppress a failed WRITE's error event in ssh2.
        stream.write(content, error => {
            if (error) return reject(error);
            written = true;
            complete();
        });
        stream.end();
    }));
}

async function writeSetupSftpFile(sftp, remotePath, content) {
    try {
        await writeWithMode(sftp, remotePath, content, undefined, async (sftp, remotePath, content, mode) => {
            const bytes = Buffer.from(content);
            const handle = await promisify(sftp.open)(remotePath, mode);
            await promisify(sftp.fchmod)(handle, mode);
            const write = promisify(sftp.writeChunk);
            for (let offset = 0; offset < bytes.length;) offset = await write(handle, bytes, offset);
            await promisify(sftp.close)(handle);
        });
    } finally {
        // Channel disposal, not an unchecked SFTP CLOSE after lost authority.
        sftp.dispose();
    }
}

module.exports = { writeSftpFile, writeSetupSftpFile, grantConfigAccess };