'use strict';

const { pipeline } = require('node:stream/promises');
const { createInflateRaw } = require('node:zlib');

const malformed = () => new Error('Malformed gzip in restore input');
// Node 20 does not export zlib.crc32. RFC 1952 uses this CRC for both the
// optional header checksum and the required uncompressed-data checksum.
const table = Uint32Array.from({ length: 256 }, (_, n) => {
    for (let i = 0; i < 8; i++) n = (n >>> 1) ^ (n & 1 ? 0xedb88320 : 0);
    return n;
});
function crc32(bytes, crc = 0) {
    let n = ~crc;
    for (let i = 0; i < bytes.length; i++) n = (n >>> 8) ^ table[(n ^ bytes[i]) & 255];
    return ~n >>> 0;
}

async function readAt(file, size, offset) {
    const buffer = Buffer.allocUnsafe(size);
    for (let used = 0; used < size;) {
        const { bytesRead } = await file.read(buffer, used, size - used, offset + used);
        if (!bytesRead) throw malformed();
        used += bytesRead;
    }
    return buffer;
}

function headerLength(head) {
    const flags = head[3];
    if (head[0] !== 0x1f || head[1] !== 0x8b || head[2] !== 8 || flags & 0xe0) throw malformed();
    let pos = 10;
    if (flags & 4) {
        if (pos + 2 > head.length) throw malformed();
        pos += 2 + head.readUInt16LE(pos);
    }
    for (const flag of [8, 16]) {
        if (flags & flag) {
            const nul = head.indexOf(0, pos);
            if (nul < 0) throw malformed();
            pos = nul + 1;
        }
    }
    if (flags & 2) {
        if (pos + 2 > head.length || head.readUInt16LE(pos) !== (crc32(head.subarray(0, pos)) & 0xffff)) throw malformed();
        pos += 2;
    }
    if (pos > head.length) throw malformed();
    return pos;
}

// Stock mongodump writes one member. Gunzip accepts concatenation and can
// silently stop at zero padding. Instead require the raw DEFLATE stream to
// consume exactly the bytes between the bounded header and the final trailer.
async function checkGzip(file, size, consume) {
    if (size < 20) throw malformed();
    // Most stock members have no optional fields: avoid reading any payload
    // in that case. Bound the optional header probe even for hostile input.
    let head = await readAt(file, 10, 0);
    if (head[3] & 0x1e) head = await readAt(file, Math.min(size - 8, 65536), 0);
    const start = headerLength(head), trailer = size - 8;
    if (start >= trailer) throw malformed();
    const tail = await readAt(file, 8, trailer);
    let length = 0, crc = 0;
    const inflater = createInflateRaw();
    await pipeline(file.createReadStream({ start, end: trailer - 1, autoClose: false }), inflater, async chunks => {
        for await (const chunk of chunks) {
            consume(chunk); // Enforce per-stream and aggregate quotas before scanning/checksumming.
            length += chunk.length;
            crc = crc32(chunk, crc);
        }
    });
    if (inflater.bytesWritten !== trailer - start || tail.readUInt32LE(0) !== crc || tail.readUInt32LE(4) !== length) throw malformed();
}

module.exports = { checkGzip };
