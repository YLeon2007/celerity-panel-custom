'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { join } = require('node:path');
const { TextDecoder } = require('node:util');
const { inflateSync } = require('node:zlib');
const { directSize, sha256 } = require('../../rebuildRelayDirectPayload.json');

// The producer's stdin loader is the bare zlib wrapper. The stock inline
// command instead assigns _c3_payload before the wrapper, with plain stdin.
const stdinCommand = /^\/usr\/bin\/timeout -k (?:1s (?:9|22)s|4s (?:125|220)s) \/usr\/bin\/python3 -I -B -c 'exec\(__import__\("zlib"\)\.decompress\(__import__\("base64"\)\.b64decode\("([A-Za-z0-9+/]+={0,2})"\)\)\)'(?![\s\S])/;
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function unframeDirectStdin(command, stdin) {
    const match = stdinCommand.exec(command);
    if (!match) return stdin;
    const encoded = Buffer.from(match[1], 'base64');
    assert.equal(encoded.toString('base64'), match[1], 'DIRECT stdin loader must use canonical base64');
    const loader = inflateSync(encoded, { maxOutputLength: 16 * 1024 }).toString('latin1');
    assert.ok(loader.startsWith('import hashlib,lzma,os,re,select,sys,time,types\ndef _c3_take(n,h):\n') &&
        loader.includes(`\n _c3_packed=_c3_take(${directSize},"${sha256}")\n`), 'DIRECT stdin loader pins must match the manifest');
    assert.ok(Buffer.isBuffer(stdin), 'DIRECT stdin frame must be binary');
    assert.ok(stdin.length > directSize, 'complete packed prefix and JSON required');
    assert.equal(createHash('sha256').update(stdin.subarray(0, directSize)).digest('hex'), sha256,
        'DIRECT stdin packed prefix must match the manifest');
    assert.equal(stdin[directSize], 0x7b, 'JSON must follow the exact payload immediately');
    // The returned string owns the tail; never decode any of the packed bytes.
    return utf8.decode(stdin.subarray(directSize));
}

const pythonDirectStdinReplay = `import runpy\nreplay_direct_stdin = runpy.run_path(${JSON.stringify(join(__dirname, 'rebuildDirectStdinReplay.py'))})['replay_direct_stdin']`;

module.exports = { unframeDirectStdin, pythonDirectStdinReplay };
