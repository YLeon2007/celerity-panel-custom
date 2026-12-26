'use strict';

const { constants: fsFlags, promises: fs } = require('node:fs');
const { join } = require('node:path');
const { Transform } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const { createGunzip } = require('node:zlib');
const { REBUILD_LOCK_COLLECTION } = require('./rebuildLocks');
const { MAIN_DRIFT_COLLECTION } = require('./mainDrift');
const { checkGzip } = require('./backupRestoreGzip');
const { bsonReader } = require('./backupRestoreBson');

const EXCLUDED_COLLECTIONS = Object.freeze([REBUILD_LOCK_COLLECTION, MAIN_DRIFT_COLLECTION]);
// Backups still contain admins. Panel restores must not roll back credentials
// or session revocation state, or re-create a deleted administrator.
const RESTORE_EXCLUDED_COLLECTIONS = Object.freeze([...EXCLUDED_COLLECTIONS, 'admins']);
const block = 512;
const MiB = 1024 * 1024;
// Match the stock multipart cap and bound decompression at each layer.
const MAX_ARCHIVE_BYTES = 500 * MiB;
const MAX_TAR_BYTES = 512 * MiB;
const MAX_COLLECTION_GZIP_BYTES = 256 * MiB;
const MAX_COLLECTION_BYTES = 512 * MiB;
const MAX_SELECTED_BYTES = 1024 * MiB;
const MAX_TAR_HEADERS = 4096;
const zero = buffer => !buffer.some(byte => byte !== 0);
const utf8 = new TextDecoder('utf-8', { fatal: true });
const nameField = bytes => {
    const end = bytes.indexOf(0);
    if (end !== -1 && !zero(bytes.subarray(end))) throw invalid();
    return utf8.decode(end === -1 ? bytes : bytes.subarray(0, end));
};
function invalid() {
    return Object.assign(new Error('Unsupported or invalid panel backup archive'), { code: 'BACKUP_RESTORE_INVALID_ARCHIVE' });
}

function parseMetadata(text) {
    const metadata = JSON.parse(text);
    // In valid JSON only a property name is followed by a colon. Scan complete
    // string tokens (including escapes) and object braces, never string content.
    const objects = [];
    for (const [, key, colon, brace] of text.matchAll(/("(?:[^"\\]|\\.)*")([\t\r\n ]*:)?|([{}])/g)) {
        if (brace === '{') {
            if (objects.length >= 128) throw invalid();
            objects.push(new Set());
        } else if (brace === '}') {
            objects.pop();
        } else if (colon) {
            const decoded = JSON.parse(key);
            const keys = objects.at(-1);
            if (keys.has(decoded)) throw invalid();
            keys.add(decoded);
        }
    }
    return metadata;
}

function archiveByteLimit() {
    let total = 0;
    return new Transform({
        transform(chunk, _encoding, callback) {
            total += chunk.length;
            if (total > MAX_ARCHIVE_BYTES) callback(invalid());
            else callback(null, chunk);
        },
    });
}

function tarNumber(bytes) {
    // GNU/BusyBox can use base-256 for large BSON files.
    if (bytes[0] === 0x80) {
        let n = 0;
        for (const byte of bytes.subarray(1)) n = n * 256 + byte;
        if (Number.isSafeInteger(n)) return n;
    }
    const value = bytes.toString('latin1').replace(/[\0 ]+$/, '').trimStart();
    if (!/^[0-7]+$/.test(value)) throw invalid();
    return parseInt(value, 8);
}

function header(bytes) {
    const magic = bytes.subarray(257, 265).toString('latin1');
    if (!['ustar  \0', 'ustar\x0000'].includes(magic)) throw invalid();
    const sum = bytes.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
    if (sum !== tarNumber(bytes.subarray(148, 156))) throw invalid();
    const prefix = magic === 'ustar\x0000' ? nameField(bytes.subarray(345, 500)) : '';
    const name = nameField(bytes.subarray(0, 100));
    return { name: prefix ? `${prefix}/${name}` : name, type: bytes[156], size: tarNumber(bytes.subarray(124, 136)) };
}

// Never extract the supplied tar tree. Read only normal directories/files with
// canonical names; materialize only the chosen DB's ordinary dump members.
// No historical lock, MAIN diagnostic or admin BSON/metadata reaches disk in
// the tool's input. Neither the original archive nor another DB is passed.
async function stageDump(archivePath, dbName, dbDir) {
    // Reject special files/symlinks. Open nonblocking so a FIFO cannot hold
    // preflight; check and read the same descriptor even if its name changes.
    try {
        const archive = await fs.open(archivePath, fsFlags.O_RDONLY | fsFlags.O_NONBLOCK | fsFlags.O_NOFOLLOW);
        try {
            const info = await archive.stat();
            if (!info.isFile() || info.size > MAX_ARCHIVE_BYTES) throw invalid();
            await stageArchive(archive, dbName, dbDir);
        } finally { await archive.close(); }
    } catch {
        throw invalid();
    }
}

async function stageArchive(archive, dbName, dbDir) {
    const stream = createGunzip();
    let compressed = 0;
    const finished = pipeline(archive.createReadStream({ start: 0, end: MAX_ARCHIVE_BYTES, autoClose: false }),
        archiveByteLimit(), async function* (chunks) {
            for await (const chunk of chunks) { compressed += chunk.length; yield chunk; }
        }, stream);
    void finished.catch(() => {});
    const chunks = stream[Symbol.asyncIterator]();
    let tarBytes = 0, selectedBytes = 0;
    async function nextChunk() {
        const next = await chunks.next();
        if (!next.done && (tarBytes += next.value.length) > MAX_TAR_BYTES) throw invalid();
        return next;
    }
    let pending = Buffer.alloc(0);
    async function take(size, sink) {
        const parts = [];
        while (size > 0) {
            if (!pending.length) {
                const next = await nextChunk();
                if (next.done) throw invalid();
                pending = next.value;
            }
            const part = pending.subarray(0, size);
            if (sink) await sink(part); else parts.push(part);
            size -= part.length;
            pending = pending.subarray(part.length);
        }
        return sink ? undefined : Buffer.concat(parts);
    }
    const copied = new Map(), seen = new Set();
    let scope, longName;
    try {
        await fs.mkdir(dbDir, { mode: 0o700 });
        for (let count = 0; ; count++) {
            if (count >= MAX_TAR_HEADERS) throw invalid();
            const bytes = await take(block);
            if (zero(bytes)) {
                if (longName || !zero(await take(block)) || !zero(pending)) throw invalid();
                for (let entry = await nextChunk(); !entry.done; entry = await nextChunk()) {
                    if (!zero(entry.value)) throw invalid();
                }
                await finished;
                if (stream.bytesWritten !== compressed) throw invalid();
                break;
            }
            const { name, type, size } = header(bytes);
            if (!Number.isSafeInteger(size) || size > MAX_TAR_BYTES) throw invalid();
            const padding = (block - size % block) % block;
            if (type === 76 && name === '././@LongLink' && !longName && size > 1 && size <= 4096) {
                const value = await take(size);
                if (value.at(-1) !== 0) throw invalid();
                longName = nameField(value);
            } else {
                const actual = longName ?? name;
                longName = undefined;
                const dir = type === 53;
                if ((dir && size !== 0) || (!dir && type !== 48 && type !== 0)) throw invalid();
                let relative = actual.replace(/^\.\//, '');
                if (dir) relative = relative.replace(/\/$/, '');
                if (dir && (relative === '.' || (relative === '' && actual === './'))) continue;
                const parts = relative.split('/');
                if (parts.length > 16 || parts.some(part => !part || part === '.' || part === '..' || /[\\\x00-\x1f\x7f]/.test(part)) || seen.has(relative)) throw invalid();
                seen.add(relative);
                let dst;
                if (!dir && parts.at(-2) === dbName) {
                    const containing = parts.slice(0, -1).join('/');
                    if (scope !== undefined && scope !== containing) throw invalid();
                    scope = containing;
                    const leaf = parts.at(-1);
                    if (leaf !== 'prelude.json.gz') {
                        // Do not permit %-encoded tool aliases, system files,
                        // archive/oplog formats, or view/system collection input.
                        const member = /^([A-Za-z0-9_][A-Za-z0-9_.-]*)\.(bson|metadata\.json)\.gz$/.exec(leaf);
                        if (!member || member[1].startsWith('system.') || size < 1) throw invalid();
                        const [, collection, kind] = member;
                        if (!RESTORE_EXCLUDED_COLLECTIONS.includes(collection)) {
                            dst = join(dbDir, leaf);
                            if (!copied.has(collection)) copied.set(collection, new Set());
                            copied.get(collection).add(kind);
                            const metadata = kind === 'metadata.json';
                            if (size > (metadata ? 4 * MiB : MAX_COLLECTION_GZIP_BYTES)) throw invalid();
                            const file = await fs.open(dst, 'wx+', 0o600);
                            let meta;
                            try {
                                await take(size, part => file.writeFile(part));
                                // Validate the exact private BSON bytes the child will see.
                                const reader = metadata ? null : bsonReader();
                                const text = [];
                                let unpacked = 0;
                                await checkGzip(file, size, chunk => {
                                    unpacked += chunk.length;
                                    selectedBytes += chunk.length;
                                    if (unpacked > (metadata ? 8 * MiB : MAX_COLLECTION_BYTES) || selectedBytes > MAX_SELECTED_BYTES) throw invalid();
                                    if (reader) reader.push(chunk);
                                    else text.push(chunk);
                                });
                                if (reader) reader.finish();
                                else meta = parseMetadata(utf8.decode(Buffer.concat(text, unpacked)));
                            } finally { await file.close(); }
                            if (metadata) {
                                // Metadata may name the collection; it may not
                                // provide an alternate namespace or a view.
                                if (!meta || typeof meta !== 'object' || Array.isArray(meta) ||
                                    (Object.hasOwn(meta, 'collectionName') && meta.collectionName !== collection) ||
                                    (Object.hasOwn(meta, 'type') && meta.type !== 'collection') ||
                                    Object.keys(meta).some(key => ['collectionname', 'type', 'options'].includes(key.toLowerCase()) &&
                                        !['collectionName', 'type', 'options'].includes(key)) ||
                                    (Object.hasOwn(meta, 'options') && (!meta.options || typeof meta.options !== 'object' ||
                                        Array.isArray(meta.options) || Object.keys(meta.options).some(key =>
                                            ['viewon', 'timeseries', 'encryptedfields'].includes(key.toLowerCase()))))) throw invalid();
                                // Keep the exact validated bytes: reserialization
                                // can reorder integer-like compound index keys.
                            }
                        }
                    }
                }
                if (!dst) await take(size, () => {});
            }
            if (!zero(await take(padding))) throw invalid();
        }
        if (!copied.size || [...copied.values()].some(kinds => !kinds.has('bson'))) throw invalid();
    } catch {
        stream.destroy();
        await finished.catch(() => {});
        throw invalid();
    }
}

const validDatabase = name => typeof name === 'string' && /^[A-Za-z0-9_-]+$/.test(name) &&
    !['admin', 'config', 'local'].includes(name.toLowerCase());

module.exports = { stageDump, validDatabase, archiveByteLimit, EXCLUDED_COLLECTIONS, RESTORE_EXCLUDED_COLLECTIONS };
