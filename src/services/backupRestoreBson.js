'use strict';

const { isUtf8 } = require('node:buffer');

const maxDocumentBytes = 16 * 1024 * 1024; // MongoDB server document limit
const malformed = () => new Error('Malformed BSON in restore input');

// BSON 1.1 structure only: do not materialize JS objects, coerce field values,
// or interpret code/regexes. Every value is bounded by its immediate parent.
function document(buf, start, limit, depth = 1, array = false) {
    if (depth > 100 || limit - start < 5) throw malformed();
    const size = buf.readInt32LE(start);
    const end = start + size - 1;
    if (size < 5 || end >= limit || buf[end] !== 0) throw malformed();
    let pos = start + 4, index = 0;
    const skip = n => {
        if (n < 0 || n > end - pos) throw malformed();
        pos += n;
    };
    const int32 = () => {
        skip(4);
        return buf.readInt32LE(pos - 4);
    };
    const cstring = () => {
        const from = pos;
        const nul = buf.subarray(from, end).indexOf(0);
        if (nul < 0) throw malformed();
        pos = from + nul + 1;
        const text = buf.subarray(from, pos - 1);
        if (!isUtf8(text)) throw malformed();
        return text;
    };
    const string = () => {
        const n = int32(), from = pos;
        skip(n);
        if (n === 0 || buf[pos - 1] !== 0 || !isUtf8(buf.subarray(from, pos - 1))) throw malformed();
    };
    while (pos < end) {
        const type = buf[pos++];
        const key = cstring();
        if (array && key.toString('utf8') !== String(index++)) throw malformed();
        switch (type) {
        case 0x01: case 0x09: case 0x11: case 0x12: skip(8); break; // double, date, timestamp, int64
        case 0x02: case 0x0d: case 0x0e: string(); break; // string, JS code, symbol
        case 0x03: case 0x04: pos = document(buf, pos, end, depth + 1, type === 0x04); break;
        case 0x05: { // binary, including the old binary subtype's inner length
            const n = int32();
            skip(1);
            const subtype = buf[pos - 1];
            if (subtype === 2) {
                if (n < 4 || int32() !== n - 4) throw malformed();
                skip(n - 4);
            } else skip(n);
            break;
        }
        case 0x06: case 0x0a: case 0x7f: case 0xff: break; // undefined, null, maxkey, minkey
        case 0x07: skip(12); break;
        case 0x08:
            skip(1);
            if (buf[pos - 1] > 1) throw malformed();
            break;
        case 0x0b: { // regex pattern and sorted, unique BSON options
            cstring();
            if (!/^i?l?m?s?u?x?$/.test(cstring().toString('utf8'))) throw malformed();
            break;
        }
        case 0x0c: string(); skip(12); break; // DBPointer
        case 0x0f: { // total length, JS string, scope document
            const from = pos, n = int32();
            if (n < 14 || from + n > end) throw malformed();
            string();
            pos = document(buf, pos, from + n, depth + 1);
            if (pos !== from + n) throw malformed();
            break;
        }
        case 0x10: skip(4); break;
        case 0x13: skip(16); break;
        default: throw malformed();
        }
    }
    return end + 1;
}

// Carry at most one split document across inflater chunks. A zero-document
// stream (stock empty collection) and a framed empty document are both valid.
function bsonReader() {
    const length = Buffer.alloc(4);
    let used = 0, pending;
    const sizeOf = bytes => {
        const size = bytes.readInt32LE(0);
        if (size < 5 || size > maxDocumentBytes) throw malformed();
        return size;
    };
    return {
        push(chunk) {
            let pos = 0;
            while (pos < chunk.length) {
                if (!pending) {
                    if (used === 0 && chunk.length - pos >= 4) {
                        const size = sizeOf(chunk.subarray(pos, pos + 4));
                        if (size <= chunk.length - pos) {
                            pos = document(chunk, pos, pos + size);
                            continue;
                        }
                    }
                    const n = chunk.copy(length, used, pos, pos + 4 - used);
                    used += n;
                    pos += n;
                    if (used < 4) break;
                    pending = Buffer.allocUnsafe(sizeOf(length));
                    length.copy(pending);
                }
                const n = chunk.copy(pending, used, pos, pos + pending.length - used);
                used += n;
                pos += n;
                if (used === pending.length) {
                    document(pending, 0, used);
                    pending = undefined;
                    used = 0;
                }
            }
        },
        finish() { if (used !== 0) throw malformed(); },
    };
}

module.exports = { bsonReader };
