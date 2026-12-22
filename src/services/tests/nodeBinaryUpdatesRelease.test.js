'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { resolveBinaryRelease } = require('../nodeBinaryUpdatesRelease');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const api = 'https://api.github.com/repos/';
const version = '26.11.9';
const tag = `v${version}`;
const xray = 'Xray-linux-64.zip';
const agent = 'cc-agent-linux-amd64';
function fixture(kind, exact) {
    const repo = kind === 'xray' ? 'XTLS/Xray-core' : 'YLeon2007/celerity-panel-custom';
    const latest = `${api}${repo}/releases/${exact ? `tags/${tag}` : 'latest'}`;
    const paths = new Map(), seen = [];
    const metadata = { id:123,tag_name:tag,draft:false,prerelease:false,assets:[] };
    paths.set(latest,() => Response.json(metadata));
    return { seen, metadata, latest,
        asset(name,bytes,pin) {
            const id = metadata.assets.length + 1234;
            const url = `${api}${repo}/releases/assets/${id}`;
            const browser_download_url = `https://github.com/${repo}/releases/download/${tag}/${name}`;
            const row = { id, url, browser_download_url, state:'uploaded', name, size:Buffer.byteLength(bytes), digest:pin };
            metadata.assets.push(row);
            paths.set(url, () => new Response(bytes));
            return row;
        }, reply(url,factory) { paths.set(url,factory); },
        async fetch(url,options) {
            seen.push(url); assert.equal(options.redirect,'manual');
            assert.ok(paths.has(url),'fetch must use a declared fixture URL');
            return paths.get(url)();
        },
    };
}

test('Xray exact release uses fixed arch asset ID and official .dgst SHA256', async () => {
    const bytes = Buffer.from('local fixture');
    const f = fixture('xray',true);
    const asset = f.asset(xray,bytes);
    const sums = f.asset(xray+'.dgst',`MD5 ${'0'.repeat(32)}\nSHA2-256(${xray})= ${digest(bytes).toUpperCase()}\n`);
    const release = await resolveBinaryRelease('xray',version,f.fetch.bind(f));
    const pin = await release.digest('amd64');
    assert.equal(pin,digest(bytes));
    assert.deepEqual(await release.artifact('amd64',pin),bytes);
    await assert.rejects(release.digest('arm64'),{code:'ASSET_INVALID'});
    assert.deepEqual(f.seen,[f.latest,sums.url,asset.url]);
});

test('agent latest requires exact SHA256SUMS entry and rejects mutated asset bytes', async () => {
    const bytes = Buffer.from('local fixture');
    const f = fixture('agent');
    const asset = f.asset(agent,bytes);
    const sums = f.asset('SHA256SUMS',`${digest(bytes)} *${agent}\n`);
    const release = await resolveBinaryRelease('agent',undefined,f.fetch.bind(f));
    const pin = await release.digest('amd64');
    assert.deepEqual(await release.artifact('amd64',pin),bytes);
    f.reply(asset.url,() => new Response('wrong fixture'));
    await assert.rejects(release.artifact('amd64',pin),{code:'ASSET_INVALID'});
    f.reply(sums.url,() => new Response(`${digest(bytes)} *../${agent.slice(3)}\n`));
    await assert.rejects(release.digest('amd64'),{code:'ASSET_INVALID'});
});

test('API digest permits a pinned official browser fallback; arbitrary redirect is never fetched', async () => {
    const bytes = Buffer.from('local fixture');
    const f = fixture('xray');
    const asset = f.asset(xray,bytes,`sha256:${digest(bytes)}`);
    f.reply(asset.url,()=>Response.json(asset));
    const final = 'https://release-assets.githubusercontent.com/fixed-fixture';
    f.reply(asset.browser_download_url,()=>new Response(null,{status:302,headers:{location:final}}));
    f.reply(final,()=>new Response(bytes));
    const release = await resolveBinaryRelease('xray',undefined,f.fetch.bind(f));
    const pin = await release.digest('amd64');
    assert.deepEqual(await release.artifact('amd64',pin),bytes);
    f.reply(asset.browser_download_url,()=>new Response(null,{status:302,headers:{location:'https://example.invalid/redirect'}}));
    await assert.rejects(release.artifact('amd64',pin),{code:'ASSET_INVALID'});
    assert.ok(f.seen.every(url=>!url.includes('example.invalid')));
});

test('rejects prerelease, draft, wrong exact tag and arbitrary version before asset lookup', async () => {
    for (const flags of [{prerelease:true},{draft:true},{tag_name:'v1.2.3'}]) {
        const f=fixture('xray',true);
        Object.assign(f.metadata,flags);
        await assert.rejects(resolveBinaryRelease('xray',version,f.fetch.bind(f)),{code:'RELEASE_UNAVAILABLE'});
        assert.deepEqual(f.seen,[f.latest]);
    }
    const f=fixture('xray');
    await assert.rejects(resolveBinaryRelease('xray','../../elsewhere',f.fetch.bind(f)),{code:'RELEASE_UNAVAILABLE'});
    assert.deepEqual(f.seen,[]);
});
