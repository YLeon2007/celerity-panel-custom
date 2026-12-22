#!/usr/bin/env node
/**
 * Builds the network map frontend bundle.
 *
 * Output is an ES module entry (public/js/network/dist/index.js) plus
 * content-hashed lazy chunks for the heavy views (graph, geo). The dist
 * directory is replaced only after compilation succeeds, to remove stale chunks.
 * Removal Preview has its own lazy entry with no dependency on the map UI.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const esbuild = require('esbuild');

const root = path.join(__dirname, '..');
const outdir = path.join(root, 'public/js/network/dist');

async function main() {
    const options = {
        absWorkingDir: root,
        bundle: true,
        format: 'esm',
        minify: true,
        target: ['es2020'],
        legalComments: 'none',
        write: false,
        metafile: true,
        logLevel: 'warning',
    };
    const results = await Promise.all([
        esbuild.build({ ...options, entryPoints: [path.join(root, 'public/js/network/src/index.js')],
            outdir, splitting: true, chunkNames: 'chunks/[name]-[hash]' }),
        esbuild.build({ ...options, entryPoints: [path.join(root, 'public/js/network/src/views/preview-graph.js')],
            outfile: path.join(outdir, 'preview-graph.js') }),
    ]);

    fs.rmSync(outdir, { recursive: true, force: true });
    for (const file of results.flatMap(result => result.outputFiles)) {
        fs.mkdirSync(path.dirname(file.path), { recursive: true });
        fs.writeFileSync(file.path, file.contents);
    }

    const outputs = results.flatMap(result => Object.entries(result.metafile.outputs))
        .map(([file, info]) => `  ${path.relative(root, file).replace(/\\/g, '/')}  ${(info.bytes / 1024).toFixed(1)} KB`);
    console.log(`network bundle built:\n${outputs.join('\n')}`);
}

main().catch(err => {
    console.error(err);
    process.exit(1);
});
