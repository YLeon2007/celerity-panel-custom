'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW } = fs.constants;
const DATA_DIRECTORY = '/app/data';
const ROOT_NAME = 'rebuild-main';
const NAMES = ['journal', 'artifacts'];
const PATHS = Object.freeze(Object.fromEntries(NAMES.map(name => [name, path.join(DATA_DIRECTORY, ROOT_NAME, name)])));
const STAT = { bigint: true };

// Only the three private directories are managed here. The existing /app/data
// mount is a deployment prerequisite; never provision or repair its ancestors.
function checkStorage(dataDirectory, initialize) {
    const opened = [];
    let location = dataDirectory;
    try {
        if (!path.isAbsolute(dataDirectory) || path.resolve(dataDirectory) !== dataDirectory || dataDirectory === '/') {
            throw new Error('expected a canonical absolute data directory');
        }
        const uid = BigInt(process.geteuid());
        const checkPrivate = stat => {
            if (stat.uid !== uid || (stat.mode & 0o7777n) !== 0o700n) {
                throw new Error('expected a directory owned by the effective UID with mode 0700');
            }
        };
        // Node has no openat/mkdirat API. On Linux, resolve one name at a time
        // under a held parent FD so a renamed or symlinked ancestor cannot
        // redirect mkdir. O_NOFOLLOW applies to each component, not just leaves.
        const open = (parent, name, privateDir = false) => {
            location = parent ? path.join(parent.absolute, name) : '/';
            const at = parent ? `/proc/self/fd/${parent.fd}/${name}` : '/';
            let fd;
            try {
                fd = fs.openSync(at, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            } catch (error) {
                if (!privateDir || error.code !== 'ENOENT') throw error;
                if (!initialize) {
                    fs.accessSync(`/proc/self/fd/${parent.fd}`, fs.constants.W_OK | fs.constants.X_OK);
                    return;
                }
                try { fs.mkdirSync(at, { mode: 0o700 }); }
                catch (error) { if (error.code !== 'EEXIST') throw error; }
                // Validate the observed inode even if a concurrent start made it.
                fd = fs.openSync(at, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            }
            const dir = { fd, absolute: location, privateDir };
            opened.push(dir);
            if (privateDir) {
                checkPrivate(fs.fstatSync(fd, STAT));
                if (!initialize) fs.accessSync(`/proc/self/fd/${fd}`, fs.constants.W_OK | fs.constants.X_OK);
            }
            return dir;
        };
        let data = open();
        for (const part of dataDirectory.slice(1).split('/')) data = open(data, part);
        const root = open(data, ROOT_NAME, true);
        const leaves = root ? NAMES.map(name => open(root, name, true)).filter(Boolean) : [];

        // Sync children before the parent entries, including after an interrupted
        // startup that may already have created some of these directories.
        for (const dir of initialize ? [...leaves, root, data] : []) {
            location = dir.absolute;
            fs.fsyncSync(dir.fd);
        }
        for (const { fd, absolute, privateDir } of opened) {
            location = absolute;
            const held = fs.fstatSync(fd, STAT), named = fs.lstatSync(absolute, STAT);
            if (!named.isDirectory() || held.dev !== named.dev || held.ino !== named.ino) {
                throw new Error('directory path changed during startup');
            }
            if (privateDir) checkPrivate(named);
        }
    } catch (cause) {
        throw Object.assign(new Error(`REBUILD_MAIN_STORAGE_REFUSED: ${location}`, { cause }), {
            code: 'REBUILD_MAIN_STORAGE_REFUSED',
        });
    } finally {
        for (const { fd } of opened.reverse()) fs.closeSync(fd);
    }
}

const inspectRebuildMainStorage = (dataDirectory = DATA_DIRECTORY) => checkStorage(dataDirectory, false);
const initializeRebuildMainStorage = (dataDirectory = DATA_DIRECTORY) => checkStorage(dataDirectory, true);
module.exports = { initializeRebuildMainStorage, inspectRebuildMainStorage, PATHS };
