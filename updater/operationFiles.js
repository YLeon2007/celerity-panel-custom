'use strict';

// Shared by the panel and the standalone updater image. The two processes use
// separate directories and never update each other's records.
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

const isOperationId = value => typeof value === 'string' && value.length === 36
    && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(value);
const isVersion = value => typeof value === 'string' && value.length <= 48
    && /^v?\d+\.\d+\.\d+(?:\.\d+)?$/.test(value) && !/\s/.test(value);
const MAX_BYTES = 4096;

function syncDirectory(directory) {
    const fd = fs.openSync(directory, 'r');
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function operationFiles(directory) {
    directory = path.resolve(directory);
    function filename(id, suffix) {
        if (!isOperationId(id)) throw new Error('Invalid operation ID');
        return path.join(directory, `${id}${suffix}.json`);
    }

    function write(id, suffix, row, insert) {
        const target = filename(id, suffix);
        const firstCreated = fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
        const temp = path.join(directory, `.${randomUUID()}.tmp`);
        const raw = JSON.stringify(row);
        if (Buffer.byteLength(raw) > MAX_BYTES) throw new Error('Oversized operation receipt');
        const fd = fs.openSync(temp, 'wx', 0o600);
        try {
            try {
                fs.writeFileSync(fd, raw);
                fs.fsyncSync(fd);
            } finally {
                fs.closeSync(fd);
            }
            // No replace (including after a process restart) for admissions.
            if (insert) fs.linkSync(temp, target);
            else fs.renameSync(temp, target);
            syncDirectory(directory);
            syncDirectory(path.dirname(directory));
            if (firstCreated) {
                const top = path.dirname(firstCreated);
                for (let parent = path.dirname(directory); parent !== top;) {
                    parent = path.dirname(parent);
                    syncDirectory(parent);
                }
            }
        } finally {
            try { fs.unlinkSync(temp); } catch (_) { /* rename already removed it */ }
        }
    }

    function read(id, suffix) {
        const target = filename(id, suffix);
        let fd;
        try {
            fd = fs.openSync(target, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
            const stat = fs.fstatSync(fd);
            if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error('Invalid operation receipt');
            const raw = Buffer.alloc(MAX_BYTES + 1);
            const count = fs.readSync(fd, raw, 0, raw.length, 0);
            if (count !== stat.size) throw new Error('Invalid operation receipt length');
            return JSON.parse(raw.subarray(0, count).toString('utf8'));
        } catch (err) {
            if (err.code === 'ENOENT') return null;
            throw err;
        } finally {
            if (fd !== undefined) fs.closeSync(fd);
        }
    }

    return {
        admit: (id, row) => write(id, '', row, true),
        admission: id => read(id, ''),
        publish: (id, row) => write(id, '.state', row, false),
        state: id => read(id, '.state'),
        settle: (id, row) => write(id, '.result', row, true),
        result: id => read(id, '.result'),
    };
}

module.exports = { isOperationId, isVersion, operationFiles };
