'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { realpathSync } = require('node:fs');
const { resolve } = require('node:path');
const { version } = require('../package.json');
const compatibility = require('../src/services/rebuildPathControllerCompat/releases.json');

const root = realpathSync(resolve(__dirname, '..'));
const git = (...args) => execFileSync('git', args, { cwd: root, timeout: 15000 });
const stable = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?![\s\S])/;
const current = stable.exec(version);
assert.ok(current, `Expected a stable panel version (X.Y.Z), got ${version}`);
assert.equal(git('rev-parse', '--show-toplevel').toString().trimEnd(), root,
    'Run the compatibility gate from the panel Git checkout');
assert.equal(git('rev-parse', '--is-shallow-repository').toString().trim(), 'false',
    'The compatibility gate requires a full Git checkout with release tags');

const older = parts => {
    for (let i = 1; i <= 3; i++) {
        if (parts[i] !== current[i]) return BigInt(parts[i]) < BigInt(current[i]);
    }
    return false;
};
const previous = git('tag', '--merged', 'HEAD', '--sort=-version:refname', '--list', 'v*')
    .toString().split('\n').find(tag => {
        const parts = stable.exec(tag.slice(1));
        return parts !== null && older(parts);
    });
assert.ok(previous, `No previous stable release tag found for ${version}; check local release tags`);

const matches = Object.values(compatibility).filter(entry => entry.releases.includes(previous.slice(1)));
assert.equal(matches.length, 1,
    `${previous} must appear exactly once in rebuildPathControllerCompat/releases.json for ${version}`);
const [entry] = matches;
const digest = file => createHash('sha256').update(git('cat-file', 'blob',
    `refs/tags/${previous}:src/services/${file}`)).digest('hex');
assert.equal(entry.runtimeSha256, digest('rebuildPathControllerRuntime.py'), `Wrong runtime for ${previous}`);
assert.equal(entry.unitSha256, digest('c3-path-controller.service'), `Wrong unit for ${previous}`);
console.log(`Path controller compatibility: ${previous} -> ${version} (runtime and unit match)`);