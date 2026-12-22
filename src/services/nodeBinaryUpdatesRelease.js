'use strict';
const { createHash } = require('node:crypto');

const repositories = Object.freeze({ xray: 'XTLS/Xray-core', agent: 'YLeon2007/celerity-panel-custom' });
const names = Object.freeze({ xray: Object.freeze({ amd64:'Xray-linux-64.zip', arm64:'Xray-linux-arm64-v8a.zip' }),
    agent: Object.freeze({ amd64:'cc-agent-linux-amd64', arm64:'cc-agent-linux-arm64' }) });
const api = 'https://api.github.com';
const cdn = new Set(['release-assets.githubusercontent.com', 'objects.githubusercontent.com']);
const versionPattern = /^(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}(?![\s\S])/;
const isVersion = v => typeof v === 'string' && versionPattern.test(v);
const versionOfTag = v => typeof v === 'string' && (isVersion(v) ? v : v.startsWith('v') && isVersion(v.slice(1)) ? v.slice(1) : undefined) || undefined;
const digestPattern = /^[a-f0-9]{64}(?![\s\S])/i;
const fail = (code = 'ASSET_INVALID') => Object.assign(new Error(code), { code });
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const validId = id => Number.isSafeInteger(id) && id > 0;
const maxArtifact = 64 * 1024 * 1024;
const maxChecksum = 32 * 1024;

async function getBytes(fetch, initial, { limit, binary, exact }) {
    let url = new URL(initial);
    const signal = AbortSignal.timeout(binary ? 45000 : 10000);
    for (let redirects = 0; redirects <= 2; redirects++) {
        if (signal.aborted) throw fail('RELEASE_UNAVAILABLE');
        const response = await fetch(url.href, { redirect:'manual', signal, headers:{
            Accept:binary ? 'application/octet-stream' : 'application/vnd.github+json',
            'X-GitHub-Api-Version':'2022-11-28', 'User-Agent':'Celerity-Panel-Broadcast-Updates',
        } });
        if ([301,302,303,307,308].includes(response.status)) {
            await response.body?.cancel();
            const location = response.headers.get('location');
            if (!location || !binary || redirects === 2) throw fail();
            url = new URL(location, url);
            if (url.protocol !== 'https:' || !cdn.has(url.hostname) || url.port || url.username || url.password || url.hash) throw fail();
            continue;
        }
        if (binary && response.status === 200 && url.origin === api &&
            /(?:application\/json|\+json)(?:;|$)/i.test(response.headers.get('content-type') || '')) {
            await response.body?.cancel();
            throw fail('ASSET_API_METADATA');
        }
        const length = response.headers.get('content-length');
        if (response.status !== 200 || (length !== null && (!/^[0-9]{1,12}$/.test(length) || Number(length) > limit))) {
            await response.body?.cancel();
            throw fail(response.status === 200 ? 'ASSET_INVALID' : 'RELEASE_UNAVAILABLE');
        }
        const chunks = [];
        let total = 0;
        if (!response.body) throw fail();
        for await (const chunk of response.body) {
            total += chunk.length;
            if (total > limit || signal.aborted) throw fail();
            chunks.push(Buffer.from(chunk));
        }
        if (!total || (exact !== undefined && total !== exact)) throw fail();
        return Buffer.concat(chunks,total);
    }
    throw fail();
}

function selectAsset(release, name, repo, limit, optional = false) {
    const matches = release.assets.filter(item => item?.name === name);
    if (!matches.length && optional) return null;
    const asset = matches[0];
    if (matches.length !== 1 || !validId(asset?.id) || asset.state !== 'uploaded' ||
        !Number.isSafeInteger(asset.size) || asset.size < 1 || asset.size > limit) throw fail();
    const url = `${api}/repos/${repo}/releases/assets/${asset.id}`;
    const browser = `https://github.com/${repo}/releases/download/${release.tag_name}/${name}`;
    if (asset.url !== url || asset.browser_download_url !== browser) throw fail();
    if (asset.digest != null && (typeof asset.digest !== 'string' || !asset.digest.startsWith('sha256:') ||
        !digestPattern.test(asset.digest.slice(7)))) throw fail();
    return Object.freeze({ name, id:asset.id, url, browser, size:asset.size, digest:asset.digest?.slice(7).toLowerCase() });
}

function checksum(bytes, name, xray) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const sum = new RegExp(`^([a-fA-F0-9]{64}) [ *]${escaped}$`);
    const openssl = new RegExp(`^SHA(?:2-)?-?256 ?\\(${escaped}\\) ?= ?([a-fA-F0-9]{64})$`, 'i');
    const colon = /^SHA(?:2-)?-?256\s*[:=]\s*([a-fA-F0-9]{64})$/i;
    const bare = /^SHA(?:2-)?-?256\s+([a-fA-F0-9]{64})$/i;
    const matches = bytes.toString('ascii').split(/\r?\n/).map(line =>
        (sum.exec(line) ?? (xray ? openssl.exec(line) ?? colon.exec(line) ?? bare.exec(line) : null))?.[1]).filter(Boolean);
    if (matches.length !== 1) throw fail();
    return matches[0].toLowerCase();
}

async function resolveBinaryRelease(kind, version, fetch = globalThis.fetch) {
    const repo = Object.hasOwn(repositories,kind) && repositories[kind];
    if (!repo || (version !== undefined && !isVersion(version))) throw fail('RELEASE_UNAVAILABLE');
    const data = await getBytes(fetch, `${api}/repos/${repo}/releases/${version ? `tags/v${version}` : 'latest'}`,
        { limit:512 * 1024 });
    const release = JSON.parse(data);
    const found = versionOfTag(release?.tag_name);
    if (!found || release.tag_name !== `v${found}` || (version !== undefined && found !== version) ||
        release.draft !== false || release.prerelease !== false || !validId(release.id) ||
        !Array.isArray(release.assets) || release.assets.length > 256 ||
        new Set(release.assets.map(asset => asset?.id)).size !== release.assets.length) throw fail('RELEASE_UNAVAILABLE');
    const sums = kind === 'agent' ? selectAsset(release,'SHA256SUMS',repo,maxChecksum) : null;
    const resolveArch = arch => {
        if (!Object.hasOwn(names[kind],arch)) throw fail();
        const name = names[kind][arch];
        const asset = selectAsset(release,name,repo,maxArtifact);
        const meta = sums ?? (asset.digest ? null : selectAsset(release,`${name}.dgst`,repo,maxChecksum));
        return { asset, meta };
    };
    const pins = new Map(Object.keys(names[kind]).map(arch => {
        try { return [arch,resolveArch(arch)]; } catch { return [arch,null]; }
    }));
    if (![...pins.values()].some(Boolean)) throw fail();
    const load = async (asset, expected = asset.digest) => {
        const options = { binary:true,limit:asset.size,exact:asset.size };
        let bytes;
        try { bytes = await getBytes(fetch,asset.url,options); }
        catch (error) {
            // Public GitHub asset APIs may return JSON even with the octet
            // Accept header. Only the exact pinned route can fall back;
            // without a byte pin the release itself must be immutable.
            if (error?.code !== 'ASSET_API_METADATA' || (!expected && release.immutable !== true)) throw fail();
            bytes = await getBytes(fetch,asset.browser,options);
        }
        if (expected && hash(bytes) !== expected) throw fail();
        return bytes;
    };
    return Object.freeze({ id:release.id, tag:release.tag_name, version:found,
        async digest(arch) {
            const pin = pins.get(arch);
            if (!pin) throw fail();
            const declared = pin.meta ? checksum(await load(pin.meta),pin.asset.name,kind === 'xray') : pin.asset.digest;
            if (!declared || (pin.asset.digest && declared !== pin.asset.digest)) throw fail();
            return declared;
        },
        async artifact(arch, expected) {
            if (typeof expected !== 'string' || !digestPattern.test(expected)) throw fail();
            const pin = pins.get(arch);
            if (!pin) throw fail();
            if (pin.asset.digest && pin.asset.digest !== expected) throw fail();
            const bytes = await load(pin.asset,expected);
            return bytes;
        },
    });
}
module.exports = { resolveBinaryRelease, isVersion, versionOfTag };
