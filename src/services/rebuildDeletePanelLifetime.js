'use strict';

const { spawn } = require('node:child_process');
const { constants } = require('node:fs');
const { open, statfs, lstat } = require('node:fs/promises');
const { isDeepStrictEqual } = require('node:util');

const directory = '/app/data';
const filename = '.rebuild-online-delete-panel.lock';
const dec = value => typeof value === 'string' && /^\d{1,24}(?![\s\S])/.test(value);
const ext = 0xef53; // Linux ext-family magic, never NFS/CIFS/FUSE/overlay.
const uid = () => BigInt(process.geteuid());
const regular = s => s.isFile() && s.uid === uid() && s.nlink === 1n &&
    (s.mode & 0o7777n) === 0o600n && s.birthtimeNs > 0n && s.size === 0n;
const generation = s => [s.dev, s.ino, s.birthtimeNs, s.ctimeNs].map(String);

function command(exe, args, fd) {
    return new Promise((resolve, reject) => {
        const child = spawn(exe, args, {
            env: { LC_ALL: 'C' }, stdio: ['ignore', 'pipe', 'ignore', fd],
            timeout: 1000, killSignal: 'SIGKILL',
        });
        let output = '', over = false;
        child.stdout.on('data', chunk => {
            if (output.length + chunk.length <= 128) output += chunk.toString('ascii');
            else over = true;
        });
        child.once('error', reject);
        child.once('close', (code, signal) => {
            if (code === 0 && !signal && !over) resolve(output);
            else reject(new Error('Panel lifetime lock or file identity unavailable'));
        });
    });
}

// Only the startup process owns this open file description. Node opens with
// CLOEXEC. flock receives one explicit dup (fd 3), sets the OFD lock, and exits
// before a pin can be published. No child is responsible for keeping it held.
// Never unlink, rotate, truncate, unlock, or close a successfully pinned inode.
let acquired, acquisition;
function startPanelLifetime(path = directory) {
    if (acquisition) return acquisition;
    acquisition = (async () => {
        if (process.platform !== 'linux') return false;
        let dir, file;
        try {
            if ((await statfs(path)).type !== ext) return false;
            dir = await open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
            const entry = `/proc/self/fd/${dir.fd}/${filename}`;
            if ((await statfs(`/proc/self/fd/${dir.fd}`)).type !== ext) return false;
            file = await open(entry, constants.O_CREAT | constants.O_RDWR | constants.O_NONBLOCK | constants.O_NOFOLLOW, 0o600);
            const initial = await file.stat({ bigint: true });
            if (!regular(initial) || initial.dev !== (await dir.stat({ bigint: true })).dev ||
                (await statfs(`/proc/self/fd/${file.fd}`)).type !== ext) return false;
            if (await command('/usr/bin/flock', ['-x', '-n', '3'], file.fd) !== '') return false;
            const fsid = (await command('/bin/stat', ['-L', '-f', '-c', '%i', '/proc/self/fd/3'], file.fd)).trim();
            const seen = await lstat(entry, { bigint: true });
            const named = await lstat(`${path}/${filename}`, { bigint: true });
            if (!regular(seen) || !regular(named) || !isDeepStrictEqual(generation(seen), generation(initial)) ||
                !isDeepStrictEqual(generation(named), generation(initial))) return false;
            // A persisted DB pin must not outlive a newly created inode after
            // power loss. If sync fails, the panel can still run without a pin.
            await file.sync();
            await dir.sync();
            const [dev, ino, birth, change] = generation(initial);
            const identity = Object.freeze({ fsid, dev, ino, birth, change });
            if (!validPanelLifetime(identity)) return false;
            acquired = { file, identity };
            return true;
        } catch {
            return false;
        } finally {
            if (file && !acquired) await file.close().catch(() => {});
            if (dir) await dir.close().catch(() => {});
        }
    })();
    return acquisition;
}

function validPanelLifetime(pin) {
    return pin && Object.keys(pin).length === 5 && typeof pin.fsid === 'string' &&
        /^(?!0+$)[a-f0-9]{1,32}(?![\s\S])/.test(pin.fsid) &&
        [pin.dev, pin.ino, pin.birth, pin.change].every(dec) && pin.birth !== '0';
}

const panelLifetimePin = () => acquired?.identity;
// A DELETE can join startup's attempt without starting one itself. Failure
// still means there is no lifetime pin, not that ordinary DELETE is disabled.
const waitForPanelLifetime = () => acquisition?.catch(() => false);
module.exports = { startPanelLifetime, waitForPanelLifetime, panelLifetimePin, validPanelLifetime };
