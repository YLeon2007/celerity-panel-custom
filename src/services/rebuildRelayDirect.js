'use strict';

const { readFileSync } = require('node:fs');
const { createHash, randomBytes } = require('node:crypto');
const { join } = require('node:path');
const { isIPv4 } = require('node:net');
const { performance } = require('node:perf_hooks');
const { deflateSync } = require('node:zlib');
const { identityChanged, isIdentityChanged } = require('./rebuildRelayEffectAuthority');
const { captureRelayBinding } = require('./rebuildRelayAuthorization');
const { CONNECT_TIMEOUT_MS, MAX_MAIN_PROOF_BYTES } = require('./rebuildSshLimits');
const { validCensus, validRetirementCensus } = require('./rebuildRelayCounts');
const { composeRebuildRelayPair } = require('./rebuildRelayInstallSteps');
const { isInstallStage, specificHostRefusal, packageWriteCheck, prerequisiteCheck, hasNativePreparation, hasPackagePreparation, requireInstallHostReady,
    withInstallCheck, freshConflictFromFrame, withFreshConflict, conflictCode } = require('./rebuildRelayInstallDiagnostics');
const { buildL2tpArtifacts } = require('../modules/relay-l2tp/services/l2tpConfigService');
const { reconcileChapSecrets } = require('../modules/relay-l2tp/services/l2tpUserSyncService');
const { reasonFromInspectionFrame } = require('./rebuildRelayInspection');
const { networkObservationRequired } = require('./rebuildRelayRuntimeRefusal');
const { targetDirectRefusal } = require('./rebuildRelayMainReattestDiagnostics');
const { beginMainWrite, confirmMainWrite, readMainForDrift, MARK_UNCONFIRMED } = require('./mainDrift');

const { progressWire } = require('./rebuildInstallProgressWire');
const TIMEOUT = 145000;
// The package host has 210s from bootstrap; allow shell startup, kill grace,
// and channel handoff/close without widening any other receiver.
const PACKAGE_PREPARE_TIMEOUT = 240000;
const SESSION_COUNT_TIMEOUT = 12000;
const RETIREMENT_COUNT_TIMEOUT = 25000;
const MACHINE_ID_COMMAND = '/usr/bin/head -c 34 /etc/machine-id';
const MACHINE_ID_FRAME = /^([a-f0-9]{32})\n?(?![\s\S])/;
const PIN = /^[a-f0-9]{64}$/;
const TOKEN = /^[a-f0-9]{32}$/;
const CHAP_ACTIONS = ['check-chap', 'sync-chap', 'inspect-chap', 'read-chap-generation', 'fence-chap'];
const RUNTIME_READS = new Set(['session-count', 'retirement-count', 'inspect-chap', 'check-chap', 'read-chap-generation', 'prepare-remove']);
const runtimeReattestRequired = Symbol('authenticated runtime reattestation refusal');
const runtimeReattestFrame = result => result?.code === 70 && result.stdout === ''
    && result.stderr === 'DIRECT_RUNTIME_REATTEST_REQUIRED\n';
const runtimeForeignFrame = result => result?.code === 70 && result.stdout === ''
    && result.stderr === 'DIRECT_RUNTIME_FOREIGN_CHANGE\n';
// Accepted only for installed observations and their metadata reattestation.
const networkObservationFrame = result => result?.code === 70 && result.stdout === ''
    && result.stderr === `DIRECT_${networkObservationRequired}\n`;
const runtimeIdentityFrame = result => result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_IDENTITY\n';
const directRefusals = new Set(['IDENTITY', 'PREREQUISITE', 'BASELINE_CHANGED', 'PROFILE_USERS', 'NETWORK_CONFLICT',
    'CANDIDATE_INVALID', 'ROLLBACK_DRIFT', 'RUNTIME_UNPROVED', 'COMMAND_FAILED']);
const refusalFrame = /^DIRECT_(NO_WRITE_)?([A-Z][A-Z0-9_]*)\n(?![\s\S])/;
const rollbackDiagnostic = /^DIRECT_UNCERTAIN_ROLLBACK_(DRIFT|TIMEOUT|UNPROVED) (guard|files|reload|xray|verify|foreign)\n(?![\s\S])/;
const exactKeys = (value, keys) => value && Object.keys(value).length === keys.length
    && keys.every(key => Object.hasOwn(value, key));
// Python's helper uses compact json.dumps(..., ensure_ascii=True) and LF.
const installReplyFrame = value => `${JSON.stringify(value).replace(/[\u007f-\uffff]/g,
    char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)}\n`;
const fail = (suffix, uncertain = false) => Object.assign(new Error(`REBUILD_L2TP_${suffix}`), {
    code: `REBUILD_L2TP_${suffix}`, ...(uncertain && { remoteOutcomeUncertain: true }),
});
const requireThat = (condition, suffix) => { if (!condition) throw fail(suffix); };
const integer = (v, lo, hi) => Number.isSafeInteger(v) && v >= lo && v <= hi;
const ipv4 = value => typeof value === 'string' && isIPv4(value)
    ? value.split('.').reduce((acc, octet) => acc * 256 + Number(octet), 0) : NaN;
const safeSecret = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,256}$/.test(value);
const tokenMatches = (re, value) => typeof value === 'string' && re.test(value);

async function readWithRuntimeReattestation(read, reattest) {
    try { return await read(); }
    catch (error) { if (error !== runtimeReattestRequired) throw error; }
    if (reattest) await reattest();
    else throw fail('DIRECT_RUNTIME_REATTEST_REQUIRED');
    // The ACK is not an observation. Only the original read, run once more
    // with its original inputs and authority, can yield a fresh observation.
    try { return await read(); }
    catch (error) {
        if (error === runtimeReattestRequired) throw fail('DIRECT_RUNTIME_REATTEST_REQUIRED');
        throw error;
    }
}

const runtimeAck = (result, backupId) => result?.code === 0 && result.stderr === ''
    && result.stdout === installReplyFrame({ ok: true, backupId });

function removeNetwork(value, invalid = 'REMOVE_INPUT_INVALID') {
    const keys = ['clientCidr', 'tproxyPort', 'fwmark', 'routeTable'];
    requireThat(value && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)),
        invalid);
    const { clientCidr, tproxyPort, fwmark, routeTable } = value;
    const match = typeof clientCidr === 'string' && /^(\d+\.\d+\.\d+\.\d+)\/(1[6-9]|2\d|30)(?![\s\S])/.exec(clientCidr);
    const first = match ? ipv4(match[1]) : NaN;
    const size = match ? 2 ** (32 - Number(match[2])) : 1;
    requireThat(first % size === 0 && [[0x0a000000, 0x0affffff], [0xac100000, 0xac1fffff], [0xc0a80000, 0xc0a8ffff]]
        .some(([lo, hi]) => first >= lo && first + size - 1 <= hi)
        && integer(tproxyPort, 1024, 65535) && ![1701, 4500].includes(tproxyPort)
        && integer(fwmark, 1, 0x7fffffff) && integer(routeTable, 1, 0x7fffffff)
        && ![253, 254, 255].includes(routeTable), invalid);
    return { clientCidr, tproxyPort, fwmark, routeTable };
}

function chapUsers(users, invalid) {
    requireThat(Array.isArray(users) && users.length <= 2048, invalid);
    const logins = new Set(), addresses = new Set();
    return Array.from(users, row => {
        const { login, password, ipAddress, enabled } = row ?? {};
        requireThat(typeof login === 'string' && /^[A-Za-z0-9._@-]{1,64}(?![\s\S])/.test(login)
            && typeof password === 'string' && (/^[ -~]{1,255}(?![\s\S])/.test(password) || /^[A-Za-z0-9_-]{256}(?![\s\S])/.test(password)) && !password.startsWith('@')
            && typeof ipAddress === 'string' && isIPv4(ipAddress) && typeof enabled === 'boolean'
            && !logins.has(login) && !addresses.has(ipAddress), invalid);
        logins.add(login); addresses.add(ipAddress);
        return { login, password, ipAddress, enabled };
    });
}

function makeDesired(input) {
    const bad = () => fail('INSTALL_INPUT_INVALID');
    try {
        const { psk, users, clientCidr, localAddress, poolStart, poolEnd, dnsServers, mtu, mru, tproxyPort, fwmark, routeTable } = input;
        const [network, prefixText, extra] = clientCidr.split('/');
        const prefix = Number(prefixText);
        const first = ipv4(network), size = 2 ** (32 - prefix), last = first + size - 1;
        const usable = address => ipv4(address) > first && ipv4(address) < last;
        const pool = address => usable(address) && ipv4(address) >= ipv4(poolStart) && ipv4(address) <= ipv4(poolEnd);
        if (input.routeGroup != null || !safeSecret(psk) || !Array.isArray(users) || users.length > 2048
            || extra !== undefined || String(prefix) !== prefixText || !integer(prefix, 16, 30) || first % size !== 0
            || ![[0x0a000000, 0x0affffff], [0xac100000, 0xac1fffff], [0xc0a80000, 0xc0a8ffff]]
                .some(([lo, hi]) => first >= lo && last <= hi)
            || ![localAddress, poolStart, poolEnd].every(usable) || ipv4(poolStart) > ipv4(poolEnd) || pool(localAddress)
            || !integer(mtu, 576, 1500) || !integer(mru, 576, 1500)
            || !integer(tproxyPort, 1024, 65535) || [1701, 4500].includes(tproxyPort)
            || !integer(fwmark, 1, 0x7fffffff) || !integer(routeTable, 1, 0x7fffffff) || [253, 254, 255].includes(routeTable)
            || !Array.isArray(dnsServers) || !integer(dnsServers.length, 1, 2) || !dnsServers.every(isIPv4)) throw bad();
        const addresses = new Set(), logins = new Set();
        const rows = Array.from(users, ({ login, password, ipAddress, enabled }) => {
            if (typeof login !== 'string' || !/^[A-Za-z0-9._@-]{1,64}$/.test(login) || !safeSecret(password)
                || !pool(ipAddress) || typeof enabled !== 'boolean' || logins.has(login) || addresses.has(ipAddress)) throw bad();
            logins.add(login); addresses.add(ipAddress);
            return Object.freeze({ login, password, ipAddress, enabled });
        });
        return Object.freeze({ psk, users: Object.freeze(rows), clientCidr, localAddress, poolStart, poolEnd,
            dnsServers: Object.freeze([...dnsServers]), mtu, mru, tproxyPort, fwmark, routeTable });
    } catch { throw bad(); }
}

function buildFiles(d, profiles, backupId) {
    const stock = Object.fromEntries(buildL2tpArtifacts(d).files.map(row => [row.path, row.content]));
    // Include the marker in the exclusive NEWTABLE, not in a later declaration.
    const nft = `create table inet celerity_rebuild_l2tp {
    comment "${backupId}"
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        iifname "ppp*" ip saddr ${d.clientCidr} meta l4proto { tcp, udp } tproxy ip to :${d.tproxyPort} meta mark set ${d.fwmark} accept
    }
    chain input {
        type filter hook input priority filter; policy accept;
        iifname "ppp*" ip saddr ${d.clientCidr} meta mark ${d.fwmark} accept
        iifname "ppp*" drop
        meta l4proto { tcp, udp } th dport ${d.tproxyPort} drop
        udp dport 1701 meta ipsec exists accept
        udp dport 1701 drop
    }
    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "ppp*" drop
    }
}
`;
    return Object.fromEntries(Object.entries({
        ...profiles, nft,
        ike: stock['etc/ipsec.d/celerity-l2tp.conf'].replace(/config setup\n    uniqueids=no\n\n/, ''),
        secrets: stock['etc/ipsec.secrets'], lns: stock['etc/xl2tpd/xl2tpd.conf'],
        options: stock['etc/ppp/options.xl2tpd'].replace('mtu 1400\nmru 1400', `mtu ${d.mtu}\nmru ${d.mru}\nnoipv6`),
        chap: reconcileChapSecrets('', d.users).content,
    }).map(([name, value]) => [name, Buffer.from(value).toString('base64')]));
}

let directBundle;
const DIRECT_ARGV_MAX = 128 * 1024; // Linux single shell argument, including NUL.
const DIRECT_MAP_INLINE_MAX = 120 * 1024;
const DIRECT_PACKED_MAX = 512 * 1024;
const DIRECT_SOURCE_MAX = 4 * 1024 * 1024;
const DIRECT_REQUEST_MAX = 25 * 1024 * 1024;
const directShellLimits = new Set(['-k 1s 22s', '-k 1s 9s', '-k 4s 220s', '-k 4s 125s']);
// The SSH exec string (no PTY) and
// POSIX single quotes preserve this ASCII alphabet verbatim. Exclude NUL,
// CR/LF, EOF/DEL and both layers' quote/escape characters.
const directExcluded = [10, 13, 26, 34, 39, 92, 127];
const directAlphabet = Array.from({ length: 127 }, (_, i) => i + 1)
    .filter(i => !directExcluded.includes(i)).map(i => String.fromCharCode(i)).join('');
function encodeDirectBytes(bytes) {
    let packed = '';
    // 120**139 covers all 120-byte words; larger blocks reduce radix padding
    // without needing any non-stdlib decoder or changing the SSH frame.
    for (let i = 0; i < bytes.length; i += 120) {
        let word = 0n;
        for (let j = 0; j < 120; j++) word = (word << 8n) | BigInt(bytes[i + j] ?? 0);
        let part = '';
        for (let j = 0; j < 139; j++) {
            part = directAlphabet[Number(word % 120n)] + part;
            word /= 120n;
        }
        packed += part;
    }
    return packed;
}

function bundleDirectScript() {
    if (directBundle) return directBundle;
    const sha = bytes => createHash('sha256').update(bytes).digest('hex');
    const names = ['../modules/relay-l2tp/node-artifacts/l2tp/ensure-xl2tpd-unit.py', 'rebuildRelayStockRuntime.py',
        'rebuildRelayPackageGuard.py', 'rebuildRelayReplacement.py', 'rebuildRelayDirectHost.py'];
    const manifest = require('./rebuildRelayDirectPayload.json');
    const payload = readFileSync(join(__dirname, 'rebuildRelayDirectPayload.xz'));
    // The legacy SSH exec argument keeps its exact original section. The
    // extra MAIN section is not encoded into that length-limited argument.
    requireThat(integer(manifest.directSize, 1, DIRECT_PACKED_MAX) &&
        manifest.directSize + manifest.main?.size === payload.length, 'DIRECT_BUNDLE_INVALID');
    const compressed = payload.subarray(0, manifest.directSize);
    requireThat(manifest.sources?.length === names.length && sha(compressed) === manifest.sha256, 'DIRECT_BUNDLE_INVALID');
    const dictionary = Object.entries(manifest.dictionary ?? {});
    requireThat(dictionary.length > 0 && dictionary.length <= 64 && dictionary.every(([key, value]) =>
        /^(?:16[1-9]|17[0-6]|21[1-9]|2[2-4]\d|25[0-5])$/.test(key) && typeof value === 'string' && /^[ \n!-~]{1,65}$/.test(value)),
    'DIRECT_BUNDLE_INVALID');
    // The indent codes are consecutive and their values are derived from the
    // code itself. Validate that representation before emitting the loader.
    requireThat(Array.from({ length: 16 }, (_, i) => manifest.dictionary[161 + i] === '\n' + '    '.repeat(i + 1)).every(Boolean),
        'DIRECT_BUNDLE_INVALID');
    const words = dictionary.filter(([key]) => Number(key) > 176);
    // Emit the values in numeric order; the fixed word-code ranges let the
    // receiver reconstruct the keys without repeating them in shell argv.
    requireThat(words.length === 44 && words.every(([key], i) => Number(key) === 211 + i + (i >= 15 ? 1 : 0)),
        'DIRECT_BUNDLE_INVALID');
    const offsets = [0];
    const joined = createHash('sha256');
    names.forEach((name, i) => {
        const source = readFileSync(join(__dirname, name));
        const saved = manifest.sources[i];
        requireThat(saved?.path === name && source.length === saved.size && sha(source) === saved.sha256, 'DIRECT_BUNDLE_INVALID');
        joined.update(source);
        offsets.push(offsets.at(-1) + source.length);
    });
    const total = offsets.at(-1);
    requireThat(integer(total, 1, DIRECT_SOURCE_MAX), 'DIRECT_BUNDLE_INVALID');
    const sourceSha = joined.digest('hex');
    const load = (key, index, name, filename) =>
        `${key}=_c3_load(${index},"${name}","${filename}")`;
    const restore = [
        `_c3_dict={160+i:b"\\n"+b"    "*i for i in range(1,17)}`,
        `_c3_dict.update(zip([*range(211,226),*range(227,256)],map(str.encode,${JSON.stringify(words.map(([, v]) => v))})))`,
        '_c3_pattern=bytes(_c3_dict)',
        '_c3_sources=re.sub(b"["+_c3_pattern+b"]",lambda m:_c3_dict[m[0][0]],_c3_sources)',
        `_c3_offsets=${JSON.stringify(offsets)}`,
        `hashlib.sha256(_c3_sources).hexdigest()=="${sourceSha}" or sys.exit(75)`,
    ];
    const modules = [
        '_c3_bytes=lambda n:_c3_sources[_c3_offsets[n]:_c3_offsets[n+1]]',
        '_c3_compile=lambda n,filename:compile(_c3_bytes(n),filename,"exec")',
        'def _c3_load(n,name,path):',
        ' m=types.ModuleType(name);m.__file__=path;sys.modules[name]=m',
        ' exec(_c3_compile(n,path),m.__dict__);return m.__dict__',
        load('C3_STOCK_RUNTIME', 1, 'c3_stock_runtime', '/__c3_direct__/services/rebuildRelayStockRuntime.py'),
        load('C3_STOCK_ENSURE', 0, 'c3_stock_ensure', '/__c3_direct__/modules/relay-l2tp/node-artifacts/l2tp/ensure-xl2tpd-unit.py'),
        load('C3_PACKAGE_GUARD', 2, 'c3_package_guard', '/__c3_direct__/services/rebuildRelayPackageGuard.py'),
        load('C3_REPLACEMENT', 3, 'c3_foreign_replacement', '/__c3_direct__/services/rebuildRelayReplacement.py'),
        'exec(_c3_compile(4,"<DIRECT host>"))',
    ];
    const loader = lines => {
        const script = deflateSync(lines.join('\n'), { level: 9 }).toString('base64');
        return `exec(__import__("zlib").decompress(__import__("base64").b64decode("${script}")))`;
    };
    const legacyLoader = loader([
        'import lzma,functools,hashlib,re,sys,types',
        `_c3_digits={chr(c):i for i,c in enumerate(c for c in range(1,128) if c not in ${JSON.stringify(directExcluded)})}`,
        '_c3_chunk=lambda chunk:functools.reduce(lambda n,c:n*120+_c3_digits[c],chunk,0).to_bytes(120,"big")',
        `_c3_sources=lzma.decompress(b"".join(_c3_chunk(_c3_payload[i:i+139]) for i in range(0,len(_c3_payload),139))[:${compressed.length}],memlimit=16777216)`,
        ...restore, ...modules,
    ]);
    // As with MAIN, consume only the known binary prefix from fd 0, without
    // buffered readahead into the unchanged JSON/EOF that the host reads next.
    // Authenticate compressed bytes before decompressing or running any module.
    const stdinLoader = loader([
        'import hashlib,lzma,os,re,select,sys,time,types',
        'def _c3_take(n,h):',
        ' b=bytearray();end=time.monotonic()+45',
        ' while len(b)<n:',
        '  left=end-time.monotonic()',
        '  if left<=0 or not select.select([0],[],[],left)[0]: sys.exit(75)',
        '  chunk=os.read(0,min(65536,n-len(b)))',
        '  if not chunk: sys.exit(75)',
        '  b.extend(chunk)',
        ' if time.monotonic()>=end or hashlib.sha256(b).hexdigest()!=h: sys.exit(75)',
        ' return b',
        'try:',
        ` _c3_packed=_c3_take(${compressed.length},"${manifest.sha256}")`,
        ' _c3_xz=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=16777216)',
        ` _c3_sources=_c3_xz.decompress(_c3_packed,max_length=${total + 1})`,
        ` if not _c3_xz.eof or _c3_xz.unused_data or len(_c3_sources)>${total}: sys.exit(75)`,
        ...restore.map(line => ` ${line}`),
        ` if len(_c3_sources)!=${total}: sys.exit(75)`,
        'except Exception:',
        ' sys.exit(75)',
        ...modules,
    ]);
    return directBundle = { legacyLoader, stdinLoader, compressed };
}

const receiverCommand = (limits, script) => `/usr/bin/timeout ${limits} /usr/bin/python3 -I -B -c '${script}'`;
const legacyDirectScript = (data, loader) => `_c3_payload="${data}"\n${loader}`;
const argvBytes = command => Buffer.byteLength(command) + 1;
function directBundleSizes(limits) {
    requireThat(directShellLimits.has(limits), 'DIRECT_COMMAND_INVALID');
    const { legacyLoader, stdinLoader, compressed } = bundleDirectScript();
    const encodedBytes = Math.ceil(compressed.length / 120) * 139;
    return { packedBytes: compressed.length, encodedBytes,
        legacyArgvBytes: argvBytes(receiverCommand(limits, legacyDirectScript('', legacyLoader))) + encodedBytes,
        stdinArgvBytes: argvBytes(receiverCommand(limits, stdinLoader)) };
}

// Call with the existing pinned, guarded executor. Never retry on the other
// framing after dispatch: refusal/loss has the caller's unchanged disposition.
function directRequest(limits, request, { mapApply = false } = {}) {
    const size = typeof request === 'string' ? Buffer.byteLength(request) : 0;
    requireThat(integer(size, 1, DIRECT_REQUEST_MAX), 'INSTALL_INPUT_INVALID');
    const sizes = directBundleSizes(limits);
    const bundle = bundleDirectScript();
    const framed = sizes.legacyArgvBytes > DIRECT_ARGV_MAX || (mapApply && sizes.encodedBytes > DIRECT_MAP_INLINE_MAX);
    if (!framed) bundle.encoded ??= encodeDirectBytes(bundle.compressed);
    const command = receiverCommand(limits, framed ? bundle.stdinLoader : legacyDirectScript(bundle.encoded, bundle.legacyLoader));
    requireThat(argvBytes(command) <= DIRECT_ARGV_MAX, 'DIRECT_COMMAND_TOO_LARGE');
    const stdin = framed ? Buffer.concat([bundle.compressed, Buffer.from(request)]) : request;
    return { command, stdin };
}

let mainFingerprintCommand;
function bundledMainFingerprintCommand() {
    if (mainFingerprintCommand) return mainFingerprintCommand;
    const sha = bytes => createHash('sha256').update(bytes).digest('hex');
    const manifest = require('./rebuildRelayDirectPayload.json');
    const payload = readFileSync(join(__dirname, 'rebuildRelayDirectPayload.xz'));
    const { directSize, main } = manifest;
    requireThat(Number.isSafeInteger(directSize) && directSize > 0 &&
        Number.isSafeInteger(main?.size) && main.size > 0 && directSize + main.size === payload.length, 'DIRECT_BUNDLE_INVALID');
    const packed = payload.subarray(directSize);
    const file = 'rebuildTransitMainWindow.py'; // first entry; no import from the host
    const source = readFileSync(join(__dirname, file));
    const entry = main.sources?.[0];
    requireThat(sha(packed) === main.sha256 && entry?.path === file &&
        entry.size === source.length && entry.sha256 === sha(source), 'DIRECT_BUNDLE_INVALID');
    const script = [
        'import base64,hashlib,lzma,sys,types',
        'try:',
        ` p=base64.b64decode("${packed.toString('base64')}",validate=True)`,
        ` if hashlib.sha256(p).hexdigest()!="${main.sha256}": sys.exit(75)`,
        ` b=lzma.decompress(p,memlimit=16777216)[:${source.length}]`,
        ` if hashlib.sha256(b).hexdigest()!="${entry.sha256}": sys.exit(75)`,
        ' m=types.ModuleType("rebuildTransitMainWindow");sys.modules[m.__name__]=m',
        ' exec(compile(b,"<MAIN window>","exec"),m.__dict__)',
        ' print(hashlib.sha256(m.AgentWindow(None).read_main().data).hexdigest())',
        'except Exception:',
        ' sys.exit(75)',
    ].join('\n');
    const command = `/usr/bin/timeout 5s /usr/bin/python3 -I -B -c '${script}'`;
    requireThat(Buffer.byteLength(command) + 1 <= 128 * 1024, 'DIRECT_COMMAND_TOO_LARGE');
    mainFingerprintCommand = command;
    return command;
}

const mainModuleNames = ['rebuildTransitMainWindow', 'rebuildTransitMainSession', 'rebuildTransitMainRuntime',
    'rebuildTransitMainHost', 'rebuildTransitMainWire', 'rebuildTransitDirectReceipt', 'rebuildTransitMainReceiver'];
const directModuleNames = ['c3_stock_ensure', 'c3_stock_runtime', 'c3_package_guard', 'c3_foreign_replacement', 'c3_direct_host'];
const shaBundle = data => createHash('sha256').update(data).digest('hex');
let mainWriterBundle;
function readMainWriterBundle() {
    if (mainWriterBundle) return mainWriterBundle;
    const manifest = require('./rebuildRelayDirectPayload.json');
    const payload = readFileSync(join(__dirname, 'rebuildRelayDirectPayload.xz'));
    const { directSize, main } = manifest;
    requireThat(Number.isSafeInteger(directSize) && directSize > 0 && directSize + main?.size === payload.length,
        'DIRECT_BUNDLE_INVALID');
    const directPacked = payload.subarray(0, directSize), mainPacked = payload.subarray(directSize);
    requireThat(shaBundle(directPacked) === manifest.sha256 && shaBundle(mainPacked) === main.sha256,
        'DIRECT_BUNDLE_INVALID');
    const checked = (sources, names, expected) => {
        requireThat(sources?.length === names.length, 'DIRECT_BUNDLE_INVALID');
        return names.map((name, i) => {
            const row = sources[i];
            requireThat(row.path === expected[i], 'DIRECT_BUNDLE_INVALID');
            const data = readFileSync(join(__dirname, row.path));
            requireThat(data.length === row.size && shaBundle(data) === row.sha256, 'DIRECT_BUNDLE_INVALID');
            return [name, row.path, row.size, row.sha256];
        });
    };
    const mainRows = checked(main.sources, mainModuleNames, mainModuleNames.map(name => `${name}.py`));
    const directRows = checked(manifest.sources, directModuleNames, ['../modules/relay-l2tp/node-artifacts/l2tp/ensure-xl2tpd-unit.py',
        'rebuildRelayStockRuntime.py', 'rebuildRelayPackageGuard.py', 'rebuildRelayReplacement.py', 'rebuildRelayDirectHost.py']);
    mainWriterBundle = { manifest, directPacked, mainPacked, mainRows, directRows };
    return mainWriterBundle;
}

// Only pinned application bytes enter the loader. The exact binary preamble
// precedes NDJSON on the original held exec, never a second command or SFTP.
function bundledMainReceiverCommand(bootstrap, proof) {
    return bundledHeldReceiver(bootstrap, proof, false);
}

function bundledMembershipReceiverCommand(proof, expectedProofSha256) {
    requireThat(Buffer.isBuffer(proof) && proof.length <= MAX_MAIN_PROOF_BYTES &&
        shaBundle(proof) === expectedProofSha256, 'REBUILD_MEMBERSHIP_WIRE_UNPROVED');
    return bundledHeldReceiver(null, proof, true);
}

// Separately pinned offline extension; no repack or version change to the stock receiver.
const membershipModules = [
    ['rebuildMembershipPlan', 'c0f129193eb2368be75a103f097d48b6506ae6843960d0f86a0da5f99817e915'],
    ['rebuildMembershipJournal', '5218fd48fa3ac4215bc62b5878047d3cdbd3bef0261d262f841f5facb35f6cbf'],
    ['rebuildMembershipWindow', '9ff0066775d03ec823861d31d9b5072e45abd602bb090e9e8cb7eb3670751ab2'],
    ['rebuildMembershipReceiver', '95142469e00406687c5cdebda6c235df7fb10bb6a523dd23025ceca268a6ef55'],
];
function bundledHeldReceiver(bootstrap, proof, membership) {
    requireThat(Buffer.isBuffer(proof) && proof.length > 64 && proof.length <= MAX_MAIN_PROOF_BYTES &&
        proof.subarray(0, 6).equals(Buffer.from([127, 69, 76, 70, 2, 1])), 'REBUILD_MAIN_AUTHORITY_UNPROVED');
    const { manifest, directPacked, mainPacked, mainRows, directRows } = readMainWriterBundle();
    const direct = bootstrap?.direct != null;
    const args = Buffer.from(JSON.stringify(bootstrap));
    requireThat(args.length > 0 && args.length <= 16384, 'REBUILD_MAIN_AUTHORITY_UNPROVED');
    const data = direct ? [mainPacked, directPacked, proof] : [mainPacked, proof];
    let extension, membershipRows;
    if (membership) {
        const sources = membershipModules.map(([name, pin]) => {
            const bytes = readFileSync(join(__dirname, `${name}.py`));
            requireThat(bytes.length > 0 && bytes.length <= 65536 && shaBundle(bytes) === pin, 'DIRECT_BUNDLE_INVALID');
            return bytes;
        });
        membershipRows = membershipModules.map(([name, pin], i) => [name, `${name}.py`, sources[i].length, pin]);
        extension = Buffer.concat(sources);
        data.push(extension);
    }
    const encoded = value => Buffer.from(JSON.stringify(value)).toString('base64');
    const script = [
        'import base64,hashlib,json,lzma,os,select,sys,time,types',
        'start=time.monotonic()',
        'def need(v):',
        ' if not v: raise ValueError()',
        'def sha(b): return hashlib.sha256(b).hexdigest()',
        'def obj(b): return json.loads(base64.b64decode(b,validate=True))',
        'def take(n,h):',
        ' b=bytearray()',
        ' while len(b)<n:',
        '  left=start+45-time.monotonic()',
        '  need(left>0 and select.select([0],[],[],left)[0])',
        '  p=os.read(0,min(65536,n-len(b)));need(p);b.extend(p)',
        ' need(sha(b)==h)',
        ' return bytes(b)',
        'def unpack(data,rows):',
        ' offset=0;out=[]',
        ' for name,path,n,h in rows:',
        '  b=data[offset:offset+n];offset+=n;need(len(b)==n and sha(b)==h)',
        '  m=types.ModuleType(name);m.__file__="/__c3_bundle__/services/"+path;sys.modules[name]=m',
        '  out.append((m,compile(b,m.__file__,"exec")))',
        ' need(offset==len(data));return out',
        'try:',
        ' need(os.geteuid()==0)',
        ` p=take(${mainPacked.length},"${manifest.main.sha256}")`,
        ...(direct ? [
            ` d=take(${directPacked.length},"${manifest.sha256}")`,
            ` table={int(k):v.encode() for k,v in obj("${encoded(manifest.dictionary)}").items()}`,
            ` stock=unpack(b"".join(table.get(i,bytes([i])) for i in lzma.decompress(d,memlimit=16777216)),obj("${encoded(directRows)}"))`,
            ' for m,code in stock[:-1]: exec(code,m.__dict__)',
            ' host,code=stock[-1]',
            ' for k,(m,_) in zip(("C3_STOCK_ENSURE","C3_STOCK_RUNTIME","C3_PACKAGE_GUARD","C3_REPLACEMENT"),stock[:-1]): host.__dict__[k]=m.__dict__',
            ' exec(code,host.__dict__)',
        ] : [' host=None']),
        ` proof=take(${proof.length},"${shaBundle(proof)}")`,
        ` for m,code in unpack(lzma.decompress(p,memlimit=16777216),obj("${encoded(mainRows)}")): exec(code,m.__dict__)`,
        ...(membership ? [
            ` e=take(${extension.length},"${shaBundle(extension)}")`,
            ` for m,code in unpack(e,obj("${encoded(membershipRows)}")): exec(code,m.__dict__)`,
            ' rc=sys.modules["rebuildMembershipReceiver"].serve(proof,deadline=start+1800)',
        ] : [
            ` boot=obj("${args.toString('base64')}")`,
            ' rc=sys.modules["rebuildTransitMainReceiver"].serve(boot,proof,host,deadline=start+1800)',
        ]),
        'except Exception:',
        ' rc=75',
        'sys.exit(rc)',
    ].join('\n');
    const command = `exec /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c '${script}'`;
    requireThat(Buffer.byteLength(command) + 1 <= (membership ? 16 * 1024 : DIRECT_ARGV_MAX), 'DIRECT_COMMAND_TOO_LARGE');
    return { command, preamble: Buffer.concat(data) };
}

const recoveryUnsent = new WeakSet();
const installRecoveryWasNotSent = error => recoveryUnsent.has(error);
// Only this driver's original mark call can attest non-dispatch, and only
// for the exact action and plan/request that were stopped by that call.
const mainMarkRefusals = new WeakMap();
function directMainMarkWasNotSent(error, action, subject) {
    const proof = mainMarkRefusals.get(error);
    return proof !== undefined && proof.action === action && proof.subject === subject;
}

const { measure } = require('./rebuildOperationTiming');

function createRelayDirect({ node, env = process.env, SSH, fence: authority, verifyRemoveStdin = false } = {}) {
    const nodeId = String(node?._id ?? node?.id ?? '');
    const markMainWrite = async (backupId, action, subject) => {
        try { return await beginMainWrite([nodeId], { source: 'direct', operationId: backupId }); }
        catch (error) {
            if (action && error?.code === MARK_UNCONFIRMED) mainMarkRefusals.set(error, { action, subject });
            throw error;
        }
    };
    const fence = authority ?? captureRelayBinding(env, nodeId, node);
    const merged = fence.merged === true;
    const { host: ip, port, username, machineId, sshHostKeySha256 } = fence.binding;
    // In list mode the card corroborates the endpoint but supplies only auth
    // material to the transport: no socket, proxy, or host verification options.
    const transportNode = fence.listMode ? Object.freeze({ _id: nodeId, name: nodeId, ip,
        ssh: Object.freeze({ port, username, password: node.ssh.password, privateKey: node.ssh.privateKey }),
    }) : node;

    const Transport = SSH || require('./nodeSSH');
    const ssh = new Transport(transportNode, {
        expectedHostKeySha256: sshHostKeySha256, expectedEndpoint: { ip, port, username },
    });
    ssh.usePool = false;
    let closed = false, busy = false, poisoned = false;
    let execPinned, held, chapObservation, packagePreparation, packageAttempt, appliedMain;
    const disconnect = () => { try { ssh.disconnect(); } catch { /* cleanup cannot replace outcome */ } };
    const poison = () => { if (!poisoned && !closed) { poisoned = true; disconnect(); } };
    async function checkBinding() {
        try {
            await fence.check();
        } catch (error) {
            poison();
            throw error;
        }
    }

    async function connect(timeout) {
        if (execPinned) return;
        try {
            const run = await ssh.connectDirectOnce(timeout);
            requireThat(!closed && typeof run === 'function', 'DIRECT_UNAVAILABLE');
            execPinned = run;
        } catch (error) {
            closed = true;
            disconnect();
            if (error?.code === 'SSH_HOST_KEY_MISMATCH') throw identityChanged();
            throw fail('SSH_CONNECT_FAILED');
        }
    }

    const attestMachine = timeout => measure('attest-machine', node, () => readAttestation(timeout));
    async function readAttestation(timeout) {
        let result;
        try { result = await execPinned(MACHINE_ID_COMMAND, { timeout, maxOutputBytes: 34 }); }
        catch { /* Unavailable, not evidence of a changed identity. */ }
        const observed = result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string'
            && MACHINE_ID_FRAME.exec(result.stdout)?.[1];
        if (observed === machineId && !closed && !poisoned) return;
        poison();
        throw observed && observed !== machineId ? identityChanged() : fail('DIRECT_OUTCOME_UNKNOWN');
    }

    async function exec(action, params = {}, write = false, validate = () => true, verifyLock, dispatch, notify) {
        const retirementCount = action === 'retirement-count';
        const count = action === 'session-count' || retirementCount;
        const chap = CHAP_ACTIONS.includes(action);
        const packageWrite = action === 'prepare-packages';
        const mainProof = action === 'prove-applied-main';
        const telemetry = progressWire(action, notify);
        const recovery = action === 'reconcile-install';
        const reattest = action === 'reattest-runtime';
        const guarded = chap || packageWrite || mainProof || recovery || action === 'install' || (merged && write)
            || reattest || (action === 'remove' && verifyRemoveStdin === true) || (RUNTIME_READS.has(action) && verifyLock !== undefined);
        requireThat(!closed && !poisoned, 'DIRECT_CLOSED');
        await checkBinding();
        await connect(count ? 5000 : CONNECT_TIMEOUT_MS);
        requireThat(!closed, 'DIRECT_CLOSED');
        await checkBinding();
        if (guarded) requireThat(typeof verifyLock === 'function', 'DIRECT_LOCK_REQUIRED');
        // No payload construction or receiver channel until this operation's
        // secret-free observation succeeds on the original pinned client.
        await attestMachine(count ? 5000 : CONNECT_TIMEOUT_MS);
        await checkBinding();
        requireThat(!closed && !poisoned, 'DIRECT_CLOSED');
        const request = JSON.stringify({ action, machineId, ...params, ...(telemetry && { progress: true }) });
        requireThat(Buffer.byteLength(request) <= DIRECT_REQUEST_MAX, 'INSTALL_INPUT_INVALID');
        let identityRefusal, localReadVeto;
        const verifyBeforeStdin = async () => {
            try {
                requireThat(busy && !closed && !poisoned, 'DIRECT_UNAVAILABLE');
                if (guarded) await lock(verifyLock);
                await fence.check();
                requireThat(busy && !closed && !poisoned, 'DIRECT_UNAVAILABLE');
            } catch (error) {
                // The SSH wrapper sanitizes stdin errors; preserve a local
                // identity veto made before the stream is allowed to write.
                if (isIdentityChanged(error)) identityRefusal = error;
                if (reattest || mainProof || RUNTIME_READS.has(action)) localReadVeto = { error };
                poison();
                throw error;
            }
        };
        const unknown = () => {
            if (write) poison();
            return fail('DIRECT_OUTCOME_UNKNOWN', write);
        };
        const shellLimits = retirementCount ? '-k 1s 22s' : count ? '-k 1s 9s' : packageWrite ? '-k 4s 220s' : '-k 4s 125s';
        const timeout = retirementCount ? RETIREMENT_COUNT_TIMEOUT : count ? SESSION_COUNT_TIMEOUT
            : packageWrite ? PACKAGE_PREPARE_TIMEOUT : TIMEOUT;
        let result;
        try {
            const { command, stdin } = directRequest(shellLimits, request);
            if (dispatch) dispatch.possible = true;
            result = await execPinned(command, {
                stdin, timeout,
                ...(packageWrite && { maxOutputBytes: 160 + (telemetry ? 64 : 0) }),
                ...(mainProof && { maxOutputBytes: 160 }),
                ...(telemetry && { observeStderr: telemetry.tap }),
                ...((recovery || reattest) && { maxOutputBytes: 256 }),
            }, verifyBeforeStdin);
        } catch (error) {
            if (dispatch && !SSH && Transport.execStdinWasNotAttempted(error)) dispatch.possible = false;
            if (localReadVeto) throw localReadVeto.error;
            if (reattest && !SSH && Transport.execStdinWasNotAttempted(error)) throw fail('SSH_CONNECT_FAILED');
            throw identityRefusal ?? unknown();
        }
        const conflictFrame = result;
        if (telemetry && result) result = { ...result, stderr: telemetry.strip(result.stderr) };
        try { await checkBinding(); }
        catch (error) { if (write && !isIdentityChanged(error)) throw fail('DIRECT_OUTCOME_UNKNOWN', true); throw error; }
        if (reattest) {
            if (!closed && runtimeAck(result, params.backupId)) return;
            if (!closed && runtimeIdentityFrame(result)) { poison(); throw identityChanged(); }
            if (!closed && runtimeForeignFrame(result)) throw fail('DIRECT_RUNTIME_FOREIGN_CHANGE');
            if (!closed && networkObservationFrame(result)) throw fail(`DIRECT_${networkObservationRequired}`);
            throw unknown();
        }
        // A verified diagnostic on rc75 is informational only. Missing or
        // tainted frames take the very same unknown/poison path without a hint.
        if (packageWrite && result?.code === 75) throw withInstallCheck(unknown(), packageWriteCheck(result));
        if (!closed && ['install', 'reconcile-install'].includes(action) && result?.code === 75 && result.stdout === '') {
            const proof = rollbackDiagnostic.exec(result.stderr);
            if (proof) {
                const [, reason, stage] = proof;
                try { require('../utils/logger').warn(JSON.stringify({ event: 'rebuild.l2tp.rollback.unconfirmed', action, reason, stage })); }
                catch { /* Diagnostics cannot change the result of a write. */ }
                const error = unknown();
                throw action === 'install' ? withInstallCheck(error, 'HOST_ROLLBACK_UNPROVED') : error;
            }
        }
        if (recovery && result?.code !== 0) throw unknown();
        if (!integer(result?.code, 0, 255) || [75, 124, 125, 126, 127].includes(result.code) || result.code >= 128) throw unknown();
        if (result.code !== 0) {
            if (action === 'install' && result.stderr?.startsWith('DIRECT_NO_WRITE_') && conflictFrame.stderr !== result.stderr) throw unknown();
            if (result.code === 70 && result.stdout === ''
                && (result.stderr === 'DIRECT_IDENTITY\n' || action === 'install' && result.stderr === 'DIRECT_NO_WRITE_IDENTITY\n')) {
                poison();
                throw identityChanged();
            }
            // A package-phase refusal isn't an Install no-write certificate.
            // Whatever stopped the helper, do not infer package settlement.
            if (packageWrite) throw withInstallCheck(unknown(), packageWriteCheck(result));
            if (RUNTIME_READS.has(action) && !closed) {
                if (runtimeReattestFrame(result)) throw runtimeReattestRequired;
                if (runtimeForeignFrame(result)) throw fail('DIRECT_RUNTIME_FOREIGN_CHANGE');
                if (networkObservationFrame(result)) throw fail(`DIRECT_${networkObservationRequired}`);
            }
            if (action === 'inspect-chap') {
                const reason = !closed && result.code === 70 && result.stdout === '' && reasonFromInspectionFrame(result.stderr);
                if (!reason) throw unknown();
                throw Object.assign(fail('DIRECT_INSPECT_UNPROVED'), { inspectionReason: reason });
            }
            // Restart progress follows host effects and contradicts a fresh no-write claim.
            const conflict = !closed && !poisoned && freshConflictFromFrame(action, conflictFrame);
            if (conflict) {
                const error = withFreshConflict(Object.assign(new Error(conflictCode(conflict)), { code: conflictCode(conflict) }), conflict);
                if (action === 'install') Object.assign(error, { commandSettled: true, noHostChanges: true });
                throw error;
            }
            const refusal = typeof result.stderr === 'string' && refusalFrame.exec(result.stderr);
            if (result.code !== 70 || result.stdout !== '' || !refusal) throw unknown();
            const [, noWrite, raw] = refusal;
            if (noWrite && action !== 'install') throw unknown();
            const specific = specificHostRefusal(action, raw, Boolean(noWrite));
            const ipsecBusy = ['prepare-remove', 'remove'].includes(action) && raw === 'REMOVE_IPSEC_BUSY';
            const retirementChanged = ['prepare-remove', 'remove'].includes(action) && params.retirement === true
                && raw === 'REMOVE_PREVIEW_CHANGED';
            const allowed = count ? raw === 'SESSION_COUNT_UNPROVED'
                : chap ? raw === 'CHAP_REFUSED'
                    : action === 'remove' ? retirementChanged || ipsecBusy || raw === 'REMOVE_REFUSED'
                        : retirementChanged || ipsecBusy || directRefusals.has(raw) || specific !== undefined;
            if (!allowed) throw unknown();
            // Only the installed helper's closed refusal frame certifies a settled write.
            // A shell/transport exit alone is not authority to race a remote mutation.
            const error = fail(`DIRECT_${specific ? 'PREREQUISITE' : raw}`);
            const check = specific?.check ?? (raw === 'PREREQUISITE' ? prerequisiteCheck(action) : undefined);
            withInstallCheck(error, check);
            // Shared PPP preparation may have no safe inverse.
            if (specific?.prerequisitePartial) {
                error.prerequisitePartial = true;
                throw error;
            }
            if (write) error.commandSettled = true;
            if (noWrite || chap) error.noHostChanges = true;
            throw error;
        }
        try {
            const replyLimit = recovery ? 256 : action === 'inspect-chap' ? 170 : (count || chap || packageWrite || mainProof) ? 160 : 46 * 1024 * 1024;
            if (result.stderr !== '' || Buffer.byteLength(result.stdout) > replyLimit) throw Error();
            const reply = JSON.parse(result.stdout);
            if ((count || chap) && (closed || result.stdout !== `${JSON.stringify(reply)}\n`)) throw Error();
            if ((packageWrite || mainProof || recovery || isInstallStage(action) || ['verify', 'rollback'].includes(action))
                && (closed || result.stdout !== installReplyFrame(reply))) throw Error();
            if (!validate(reply)) throw Error();
            return reply;
        } catch { throw unknown(); }
    }

    const serial = async fn => {
        requireThat(!busy && !closed && !poisoned, 'DIRECT_UNAVAILABLE');
        busy = true;
        try { return await fn(); } finally { busy = false; }
    };
    const readinessKeys = ['machineId', 'ppp', 'masked', 'unitsLoaded'];
    const preparationKeys = [...readinessKeys, 'pppPreparation'];
    const validReadiness = value => tokenMatches(TOKEN, value.machineId) && value.machineId.length === 32
        && ['ppp', 'masked', 'unitsLoaded'].every(key => typeof value[key] === 'boolean');
    async function preflight(cleanup) {
        const proof = await exec('preflight', cleanup ? { foreignCleanup: cleanup } : {}, false, value => hasPackagePreparation(value) || ((exactKeys(value, readinessKeys)
            || (exactKeys(value, preparationKeys) && value.pppPreparation === true)
            || hasNativePreparation(value)) && validReadiness(value)));
        if (proof.machineId !== machineId) { poison(); throw merged ? identityChanged() : fail('INSTALL_IDENTITY_MISMATCH'); }
        return proof;
    }
    async function lock(check) {
        requireThat(typeof check === 'function', 'DIRECT_LOCK_REQUIRED');
        requireThat(await check() !== false, 'DIRECT_LOCK_REQUIRED');
    }
    function readInstalled(action, params, validate, verifyLock) {
        const { backupId, network } = params;
        const installation = { nodeId, backupId, network };
        return readWithRuntimeReattestation(() => exec(action, params, false, validate, verifyLock), async () => {
            requireThat(nodeId.length === 24 && tokenMatches(/^[a-f0-9]{24}$/, nodeId), 'DIRECT_RUNTIME_REATTEST_REQUIRED');
            await lock(verifyLock);
            await exec('reattest-runtime', installation, true, undefined, verifyLock);
            await lock(verifyLock);
        });
    }
    const exactAck = backupId => value => value?.ok === true && value.backupId === backupId;
    const installAck = backupId => value => exactKeys(value, ['ok', 'backupId']) && exactAck(backupId)(value);
    const validGeneration = value => value?.length === 32 && tokenMatches(TOKEN, value);

    const chapOperation = (action, installation, currentUsers, desiredUsers, verifyLock, revokedLogin) => serial(async () => {
        const invalid = 'CHAP_INPUT_INVALID', sync = action === 'sync-chap';
        const inspect = action === 'inspect-chap', retire = action === 'fence-chap', write = sync || retire;
        if (!sync) chapObservation = undefined;
        requireThat(!held && installation?.nodeId === nodeId && Object.keys(installation).length === 3
            && ['nodeId', 'backupId', 'network'].every(key => Object.hasOwn(installation, key))
            && installation.backupId?.length === 32 && tokenMatches(TOKEN, installation.backupId), invalid);
        const { backupId } = installation;
        const revoke = revokedLogin !== undefined;
        requireThat(!revoke || (tokenMatches(/^[A-Za-z0-9._@-]{1,64}(?![\s\S])/, revokedLogin)
            && revokedLogin !== 'relay-bootstrap'), invalid);
        const binding = { nodeId, backupId, network: removeNetwork(installation.network, invalid) };
        const installKey = JSON.stringify(binding);
        const params = { ...binding,
            currentUsers: chapUsers(currentUsers, invalid), desiredUsers: chapUsers(desiredUsers, invalid),
            ...(revoke && { revokedLogin }) };
        requireThat(typeof verifyLock === 'function', 'DIRECT_LOCK_REQUIRED');
        if (sync) {
            requireThat(chapObservation?.installKey === installKey, 'DIRECT_CHAP_CHECK_REQUIRED');
            if (chapObservation.generation !== undefined) params.generation = chapObservation.generation;
        }
        await lock(verifyLock);
        if (retire) {
            // Read only the CAS preimage, not the CHAP/PPP projection. The
            // coordinator must inspect again after the retirement is durable.
            const preimage = await readInstalled('read-chap-generation', binding, value => exactAck(backupId)(value)
                && Object.keys(value).length === 3 && (value.generation === null || validGeneration(value.generation)), verifyLock);
            await lock(verifyLock);
            params.generation = preimage.generation;
        }
        const draining = revoke && sync;
        const validate = value => {
            if (!exactAck(backupId)(value)) return false;
            if (retire) return Object.keys(value).length === 3 && value.fenced === true;
            const versioned = Object.hasOwn(value, 'generation');
            if (versioned && (sync || !validGeneration(value.generation))) return false;
            const keys = Object.keys(value).length - Number(versioned);
            if (inspect) return keys === 4 && ['original', 'desired', 'both'].includes(value.projection)
                && integer(value.activeTargetSessions, 0, revoke ? Number.MAX_SAFE_INTEGER : 0);
            return typeof value.changed === 'boolean' && (draining ? keys === 5
                && integer(value.sessionsTerminated, 0, Number.MAX_SAFE_INTEGER) && typeof value.complete === 'boolean'
                : keys === 3);
        };
        const reply = RUNTIME_READS.has(action) ? await readInstalled(action, params, validate, verifyLock)
            : await exec(action, params, write, validate, verifyLock);
        try {
            await lock(verifyLock);
            requireThat(!closed, 'DIRECT_CLOSED');
        } catch (error) {
            if (!write) throw error;
            poison();
            if (isIdentityChanged(error)) throw error;
            throw fail('DIRECT_OUTCOME_UNKNOWN', true);
        }
        if (retire) return { fenced: true };
        if (!sync) chapObservation = { installKey, generation: reply.generation };
        if (inspect) return { projection: reply.projection, activeTargetSessions: reply.activeTargetSessions };
        const { changed, sessionsTerminated, complete } = reply;
        return draining ? { changed, sessionsTerminated, complete } : { changed };
    });

    const sessionCount = (input, retirement, verifyLock) => serial(async () => {
        const invalid = 'SESSION_COUNT_INPUT_INVALID';
        requireThat(input?.nodeId === nodeId
            && ['nodeId', 'backupId', 'network'].every(key => Object.hasOwn(input, key))
            && Object.keys(input).every(key => ['nodeId', 'backupId', 'network', 'transit', 'currentUsers'].includes(key))
            && (!Object.hasOwn(input, 'transit') || Array.isArray(input.transit))
            && input.backupId?.length === 32 && tokenMatches(TOKEN, input.backupId), invalid);
        const { backupId } = input;
        const network = removeNetwork(input.network, invalid);
        const params = { nodeId, backupId, network,
            ...(Object.hasOwn(input, 'currentUsers') && { currentUsers: chapUsers(input.currentUsers, invalid) }),
            ...(input.transit !== undefined && { transit: structuredClone(input.transit) }) };
        return retirement ? readInstalled('retirement-count', params, validRetirementCensus, verifyLock)
            : readInstalled('session-count', params, validCensus, verifyLock);
    });

    const reattestMain = (input, verify) => serial(async () => {
        const invalid = 'MAIN_REATTEST_INPUT_INVALID';
        requireThat(!held && !execPinned && exactKeys(input, ['nodeId', 'backupId', 'network', 'appliedMain'])
            && input.nodeId === nodeId && nodeId.length === 24 && tokenMatches(/^[a-f0-9]{24}$/, nodeId)
            && validGeneration(input.backupId) && input.appliedMain?.length === 64 && tokenMatches(PIN, input.appliedMain), invalid);
        const { backupId, appliedMain } = input;
        const network = removeNetwork(input.network, invalid);
        const uncertain = () => fail('MAIN_REATTEST_OUTCOME_UNKNOWN', true);
        let possible = false, refusal;
        try {
            requireThat(typeof verify === 'function', 'DIRECT_LOCK_REQUIRED');
            await fence.check();
            await connect(CONNECT_TIMEOUT_MS);
            requireThat(typeof execPinned.dispose === 'function', 'DIRECT_UNAVAILABLE');
            await attestMachine(CONNECT_TIMEOUT_MS);
            const { command, stdin } = directRequest('-k 4s 125s', JSON.stringify({ action: 'reattest-main', machineId,
                backupId, nodeId, network, appliedMain }));
            let result, veto;
            try {
                possible = true;
                result = await execPinned(command, { stdin, timeout: TIMEOUT, maxOutputBytes: 256 }, async () => {
                    try { await lock(verify); }
                    catch (error) { veto = error; throw error; }
                });
            } catch (error) {
                // A dropped channel, even on first write, is not a no-send witness.
                if (!SSH && Transport.execStdinWasNotAttempted(error)) {
                    possible = false;
                    throw veto ?? fail('SSH_CONNECT_FAILED');
                }
                throw uncertain();
            }
            await lock(verify); // Recheck the same authority after the original reply.
            if (result?.code === 70 && result.stdout === '') {
                if (result.stderr === 'DIRECT_MAIN_REATTEST_REFUSED\n') refusal = 'target-direct-reattest';
                if (result.stderr === 'DIRECT_MAIN_REATTEST_REFUSED BRIDGE_ACTIVE\n') refusal = 'target-direct-bridge-active';
            }
            if (!refusal && !runtimeAck(result, backupId)) throw uncertain();
        } catch (error) {
            if (!possible) throw error;
            throw uncertain();
        } finally {
            closed = true;
            if (execPinned && !poisoned) {
                try {
                    if (execPinned.dispose) await execPinned.dispose();
                    else disconnect();
                } catch { if (possible) throw uncertain(); }
            }
        }
        if (refusal) throw targetDirectRefusal(fail('DIRECT_MAIN_REATTEST_REFUSED'), refusal);
        return true;
    });

    return Object.freeze({
        reattestMain,
        preflight: cleanup => serial(async () => {
            packagePreparation = undefined;
            const proof = await preflight(cleanup);
            if (!packageAttempt && hasPackagePreparation(proof)) packagePreparation = proof.packagePreparation;
            return proof;
        }),
        proveAppliedMain: (sha256, guard) => serial(async () => {
            requireThat(sha256?.length === 64 && tokenMatches(PIN, sha256), 'INSTALL_INPUT_INVALID');
            const reply = await exec('prove-applied-main', { appliedMain: sha256 }, false,
                value => exactKeys(value, ['applied']) && typeof value.applied === 'boolean', guard);
            appliedMain = reply.applied ? sha256 : undefined;
            return reply.applied;
        }),
        preparePackages: (backupId, verifyLock, notify) => serial(async () => {
            requireThat(merged && fence.listMode === true && fence.source === 'db' && !held && !packageAttempt
                && appliedMain !== undefined && packagePreparation !== undefined && validGeneration(backupId), 'INSTALL_INPUT_INVALID');
            requireThat(typeof verifyLock === 'function', 'DIRECT_LOCK_REQUIRED');
            // Only the pinned client's preflight can supply this proof. Burn
            // it before attempting the write, even if the reply is lost.
            const params = { backupId, packagePreparation, appliedMain };
            packagePreparation = undefined;
            packageAttempt = { backupId, ready: false };
            await exec('prepare-packages', params, true, value => exactKeys(value, ['ok', 'backupId', 'packagesReady'])
                && exactAck(backupId)(value) && value.packagesReady === true, verifyLock, undefined, notify);
            packageAttempt.ready = true;
            return true;
        }),
        checkChap: (...args) => chapOperation('check-chap', ...args),
        syncChap: (...args) => chapOperation('sync-chap', ...args),
        inspectChap: (...args) => chapOperation('inspect-chap', ...args),
        fenceChap: (...args) => chapOperation('fence-chap', ...args),
        readSessionCount: (input, verifyLock) => sessionCount(input, false, verifyLock),
        readRetirementCount: (input, verifyLock) => sessionCount(input, true, verifyLock),
        prepare: input => serial(async () => {
            requireThat(!held && (!packageAttempt || packageAttempt.ready) && input?.nodeId === nodeId && typeof input.carryDomain === 'boolean'
                && Array.isArray(input.controlPlaneAddresses), 'INSTALL_INPUT_INVALID');
            const d = makeDesired(input.desired);
            const controlPlaneAddresses = [...input.controlPlaneAddresses], carryDomain = input.carryDomain;
            const cleanup = input.foreignCleanup;
            const host = await preflight(cleanup);
            requireInstallHostReady(host);
            const network = { clientCidr: d.clientCidr, tproxyPort: d.tproxyPort, fwmark: d.fwmark, routeTable: d.routeTable };
            const topology = { ...(input.transit !== undefined && { transit: structuredClone(input.transit) }),
                ...(cleanup && { foreignCleanup: cleanup }) };
            const snapshot = await readMainForDrift(nodeId, () => exec('prepare', { network, ...topology }, false, v => exactKeys(v,
                [...readinessKeys, 'baseline', 'main', 'mainSha256', 'bridge', 'bridgeSha256'])
                && validReadiness(v) && tokenMatches(PIN, v.baseline) && v.baseline.length === 64), value => {
                requireThat(value.machineId === machineId && typeof value.main === 'string' &&
                    shaBundle(value.main) === value.mainSha256, 'INSTALL_INPUT_INVALID');
                return value.main;
            });
            if (snapshot.machineId !== machineId) { poison(); throw merged ? identityChanged() : fail('INSTALL_IDENTITY_MISMATCH'); }
            // Prepare has no capability fields. Use only the fresh preflight
            // proof from this serial exchange on the same pinned connection.
            requireInstallHostReady(snapshot, host);
            if (input.appliedMain !== undefined && (input.appliedMain !== appliedMain || input.appliedMain !== snapshot.mainSha256)) {
                throw fail('TOPOLOGY_NOT_APPLIED');
            }
            const profiles = composeRebuildRelayPair(snapshot, { nodeId, tproxyPort: d.tproxyPort, controlPlaneAddresses,
                carryDomain, mainSha256: snapshot.mainSha256, bridgeSha256: snapshot.bridgeSha256 });
            const backupId = packageAttempt?.backupId ?? randomBytes(16).toString('hex');
            const params = { backupId, baseline: snapshot.baseline, network, ...topology, files: buildFiles(d, profiles, backupId) };
            await exec('check', params, false, installAck(backupId));
            const plan = { nodeId, backupId };
            Object.defineProperty(plan, 'getDesired', { value: () => d });
            held = { plan: Object.freeze(plan), params, originalMain: snapshot.main, phase: 'prepared' };
            return plan;
        }),
        install: (plan, verifyLock, notify) => serial(async () => {
            requireThat(held?.plan === plan && held.phase === 'prepared', 'DIRECT_PLAN_INVALID');
            await lock(verifyLock);
            requireThat(!closed, 'DIRECT_CLOSED');
            held.phase = 'install-marking';
            const ticket = await markMainWrite(plan.backupId, 'install', plan);
            requireThat(!closed, 'DIRECT_CLOSED');
            held.phase = 'failed';
            held.start = performance.now();
            try { await exec('install', held.params, true, installAck(plan.backupId), verifyLock, undefined, notify); }
            catch (error) {
                if (error.noHostChanges) held.phase = 'refused';
                if (error.prerequisitePartial) held.phase = 'prerequisite-partial';
                throw error;
            }
            held.phase = 'installed';
            // The exact Install ACK follows checked publication of files.main.
            if (ticket) await confirmMainWrite(ticket, nodeId, Buffer.from(held.params.files.main, 'base64'));
        }),
        verify: plan => serial(async () => {
            if (held?.plan !== plan || held.phase !== 'installed') return false;
            const { backupId, baseline, network } = held.params;
            try { await exec('verify', { backupId, baseline, network }, false, installAck(backupId)); return true; }
            catch (error) {
                // Bad or lost readback is not a checked negative receipt.
                if (error.code === 'REBUILD_L2TP_DIRECT_OUTCOME_UNKNOWN' || isIdentityChanged(error)) throw error;
                return false;
            }
        }),
        async rollback(plan, verifyLock) {
            if (poisoned || closed || busy || held?.plan !== plan || !['failed', 'installed'].includes(held.phase)
                || performance.now() - held.start >= 300000) return false;
            return serial(async () => {
                const { backupId, baseline, network } = held.params;
                const { originalMain } = held;
                const deadline = held.start + 300000;
                await lock(verifyLock);
                if (closed || performance.now() >= deadline) return false;
                const ticket = await markMainWrite(backupId);
                if (closed || performance.now() >= deadline) return false;
                held.phase = 'rollback-attempted';
                try { await exec('rollback', { backupId, baseline, network }, true, installAck(backupId), verifyLock); }
                catch (err) { if (err.remoteOutcomeUncertain || isIdentityChanged(err)) throw err; return false; }
                // The rollback ACK is bound to the original Prepare baseline;
                // the native receiver verifies the manifest's original MAIN.
                if (ticket) await confirmMainWrite(ticket, nodeId, originalMain, 'readback');
                return true;
            });
        },
        reconcileInstall(input, verifyLock) {
            const dispatch = { possible: false };
            return serial(async () => {
                const invalid = 'INSTALL_INPUT_INVALID';
                requireThat(merged && fence.listMode === true && fence.source === 'db' && !execPinned
                    && !held && !packageAttempt && input?.nodeId === nodeId && validGeneration(input.backupId)
                    && Object.keys(input).every(key => ['nodeId', 'backupId', 'network', 'packagePreparation'].includes(key)), invalid);
                const { backupId, packagePreparation: planDigest } = input;
                requireThat(!Object.hasOwn(input, 'packagePreparation') || (planDigest?.length === 64 && tokenMatches(PIN, planDigest)), invalid);
                const network = removeNetwork(input.network, invalid);
                const challenge = randomBytes(16).toString('hex');
                const params = { nodeId, backupId, network, challenge, ...(planDigest !== undefined && { packagePreparation: planDigest }) };
                try {
                    await lock(verifyLock);
                    // Unlike this instance's rollback, a recovered manifest's
                    // restored MAIN bytes are not part of the checked reply.
                    await markMainWrite(backupId, 'reconcile-install', input);
                    const proof = await exec('reconcile-install', params, true, value =>
                        ['absent', 'rolled_back'].includes(value?.result)
                        && JSON.stringify(value) === JSON.stringify({ nodeId, backupId, machineId, challenge, result: value.result }), verifyLock, dispatch);
                    await lock(verifyLock);
                    await checkBinding();
                    requireThat(!closed && !poisoned, 'DIRECT_UNAVAILABLE');
                    return proof.result;
                } finally {
                    // Recovery never joins or reuses an old Install connection, and
                    // this driver does not open a second channel to replay it.
                    if (!closed && !poisoned) disconnect();
                    closed = true;
                }
            }).catch(cause => {
                // Errors/codes supplied by a peer or an alternative transport
                // cannot certify no dispatch. Only the local writer can.
                const error = !dispatch.possible && directMainMarkWasNotSent(cause, 'reconcile-install', input)
                    ? cause : fail('DIRECT_OUTCOME_UNKNOWN', true);
                if (!dispatch.possible) recoveryUnsent.add(error);
                throw error;
            });
        },
        prepareRemove: (input, verifyLock) => serial(async () => {
            const invalid = 'REMOVE_INPUT_INVALID';
            requireThat(!held && input?.nodeId === nodeId
                && Object.keys(input).every(key => ['nodeId', 'backupId', 'network', 'transit', 'expectedCensus', 'currentUsers', 'retirement', 'drain'].includes(key))
                && typeof input.backupId === 'string'
                && input.backupId.length === 32 && TOKEN.test(input.backupId), 'REMOVE_INPUT_INVALID');
            const hasCensus = Object.hasOwn(input, 'expectedCensus');
            const { expectedCensus } = input;
            requireThat(!hasCensus || (tokenMatches(PIN, expectedCensus) && expectedCensus.length === 64), 'REMOVE_INPUT_INVALID');
            const retirement = Object.hasOwn(input, 'retirement'), drain = Object.hasOwn(input, 'drain');
            requireThat((!retirement || (input.retirement === true && hasCensus && verifyRemoveStdin === true))
                && (!drain || (retirement && input.drain === true)), invalid);
            const params = { nodeId, backupId: input.backupId, network: removeNetwork(input.network),
                ...(Object.hasOwn(input, 'currentUsers') && { currentUsers: chapUsers(input.currentUsers, invalid) }),
                ...(input.transit !== undefined && { transit: structuredClone(input.transit) }),
                ...(retirement && { retirement: true, expectedCensus, ...(drain && { drain: true }) }) };
            const proof = await readInstalled('prepare-remove', params, value => exactAck(params.backupId)(value)
                && tokenMatches(TOKEN, value.machineId) && typeof value.baseline === 'string' && value.baseline.length === 64
                && PIN.test(value.baseline), verifyLock);
            if (proof.machineId !== machineId) { poison(); throw identityChanged(); }
            const plan = Object.freeze({});
            held = { plan, params: { ...params, baseline: proof.baseline, ...(hasCensus && { expectedCensus }) },
                phase: 'remove-prepared' };
            return plan;
        }),
        remove(plan, verifyLock) {
            if (busy || closed || poisoned || held?.phase !== 'remove-prepared' || held.plan !== plan) return Promise.resolve(false);
            return serial(async () => {
                const { params } = held;
                held.phase = 'remove-attempted';
                // The caller owns exclusion against Apply throughout; DIRECT
                // also rechecks the host snapshot under its local flock.
                try { await lock(verifyLock); } catch (error) { if (isIdentityChanged(error)) throw error; return false; }
                if (closed) return false;
                // The host derives the removal image; no checked MAIN bytes
                // cross this interface even on a successful Remove.
                await markMainWrite(params.backupId, 'remove', plan);
                // After handoff, only the authenticated pre-intent refusal
                // may permit the caller to unwind its DB reservation.
                await exec('remove', params, true, value => exactAck(params.backupId)(value) && value.removed === true, verifyLock);
                try {
                    await lock(verifyLock);
                    requireThat(!closed, 'DIRECT_CLOSED');
                } catch (error) {
                    poison();
                    if (isIdentityChanged(error)) throw error;
                    throw fail('DIRECT_OUTCOME_UNKNOWN', true);
                }
                return true;
            });
        },
        async close() { if (!closed) { closed = true; held = undefined; if (!poisoned) disconnect(); } },
    });
}

// Pure candidate proof for the selected simple-fork R2. Start from the exact
// ordinary stock detached follow-relay pair, not from a generic MAIN or a
// policy that routes PPP through the new reserve. This grants no host effects:
// the service still owns selection, raw pins, DIRECT grant and PPP consent.
function projectSimpleForkDirectPair({ nodeId, state, scope, bareBefore, bareAfter, stockBefore, controlPlaneAddresses } = {}) {
    const bad = 'SIMPLE_FORK_PAIR_UNPROVED';
    const need = value => requireThat(value, bad);
    const id = value => typeof value === 'string' && tokenMatches(/^[a-f0-9]{24}(?![\s\S])/, value);
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const { attachLocalFollowRelay, REBUILD_RELAY_INGRESS_TAG: socks } = require('../modules/relay-l2tp/services/l2tpFollowRelay');
    const { field: accountMap } = require('./rebuildAccountApply');
    const names = ['reserveIngressLinkId', 'geoOutboundLinkId', 'reserveExitLinkId'];
    const ids = names.map(key => scope?.[key]);
    need(id(nodeId) && String(state?.node) === nodeId && state.status === 'installed' && state.desiredState === 'installed'
        && state.routingMode === 'follow-relay' && state.routingVersion === 1 && state.routeGroup == null && state.activePathKey == null
        && !Object.hasOwn(state, accountMap) && scope?.kind === 'simple-fork-reserve' && scope.role === 'reserve' && ids.every(id));
    const suffixes = ids.map(value => value.slice(-8));
    need(new Set(suffixes).size === 3);
    const [ingress, geo, fallback] = suffixes;
    const plainRows = rows => Array.isArray(rows) && rows.every(row => row && Object.getPrototypeOf(row) === Object.prototype);
    const pair = image => image && ['main', 'bridge'].every(profile => {
        const cfg = image[profile];
        return cfg && plainRows(cfg.inbounds) && plainRows(cfg.outbounds) && plainRows(cfg.routing?.rules);
    });
    need([bareBefore, bareAfter, stockBefore].every(pair) && same(bareBefore.bridge, bareAfter.bridge)
        && same(bareBefore.bridge, stockBefore.bridge) && stockBefore.bridge.inbounds.length === 0
        && !stockBefore.bridge.outbounds.some(row => row.settings?.reverse?.tag));
    const before = bareBefore.main, after = bareAfter.main;
    const inbounds = after.inbounds.slice(before.inbounds.length);
    const outbounds = after.outbounds.slice(before.outbounds.length);
    const rules = after.routing.rules.slice(before.routing.rules.length);
    need(same(before, { ...after, inbounds: after.inbounds.slice(0, before.inbounds.length),
        outbounds: after.outbounds.slice(0, before.outbounds.length),
        routing: { ...after.routing, rules: after.routing.rules.slice(0, before.routing.rules.length) } }));
    const reverseIngress = `rebuild-rp-ingress-${ingress}`;
    const egressTag = suffix => `rebuild-rp-egress-${suffix}`;
    const sockets = new Set([...stockBefore.main.inbounds, ...stockBefore.bridge.inbounds].map(row => row.port));
    need(inbounds.length === 2 && [geo, fallback].every(suffix => inbounds.filter(row =>
        row.tag === `rebuild-rp-conn-${suffix}` && row.protocol === 'vless' && row.listen === '0.0.0.0'
        && row.streamSettings?.network === 'tcp' && row.settings?.clients?.length === 1
        && row.settings.clients[0]?.reverse?.tag === egressTag(suffix) && integer(row.port, 1, 65535) && !sockets.has(row.port)).length === 1)
        && inbounds[0].port !== inbounds[1].port);
    need(outbounds.length === 1 && outbounds[0].tag === `rebuild-rp-dial-${ingress}` && outbounds[0].protocol === 'vless'
        && outbounds[0].streamSettings?.network === 'tcp' && outbounds[0].settings?.reverse?.tag === reverseIngress);
    need(rules.length >= 2 && rules.length <= 3 && rules.every((row, i) => {
        const last = i === rules.length - 1;
        const selector = Object.hasOwn(row, 'domain') ? 'domain' : 'ip';
        return exactKeys(row, ['type', 'ruleTag', 'inboundTag', 'outboundTag', ...(!last ? [selector] : [])])
            && row.type === 'field' && row.ruleTag === `rebuild-simple-fork-classify-${i}` && same(row.inboundTag, [reverseIngress])
            && row.outboundTag === egressTag(last ? fallback : geo) && (last || Array.isArray(row[selector]) && row[selector].length > 0);
    }));
    const installed = structuredClone(stockBefore);
    const baseline = structuredClone(bareBefore);
    const sharedPolicy = baseline.main.routing.rules.filter(row => row.outboundTag === 'block');
    const routeOnly = installed.main.inbounds.find(row => row.tag === socks)?.sniffing?.routeOnly;
    need(typeof routeOnly === 'boolean' && sharedPolicy.at(-1)?.ruleTag === 'rebuild-policy-default');
    try {
        attachLocalFollowRelay({ nodeId, state, main: baseline.main, bridge: baseline.bridge, policy: sharedPolicy,
            controlPlaneAddresses, carryDomain: !routeOnly });
    } catch { throw fail(bad); }
    need(same(baseline.main, installed.main) && same(baseline.bridge, installed.bridge));
    const next = structuredClone(installed);
    next.main.inbounds.push(...structuredClone(inbounds));
    next.main.outbounds.push(...structuredClone(outbounds));
    next.main.routing.rules.push(...structuredClone(rules));
    const toPair = images => ['main', 'bridge'].map(profile => ({ profile, config: images[profile] }));
    return { before: toPair(installed), after: toPair(next) };
}

const ACCOUNT_EXIT_LAYOUT_LEGACY = 'REBUILD_ACCOUNT_EXIT_LAYOUT_LEGACY';

async function applyRelayNetwork(run, machineId, state, action, proof, merged = false, runtime, publication, account = false) {
    const invalid = 'APPLY_NETWORK_NOT_OWNED';
    const { backupId, rebuildMachineId, clientCidr, tproxyPort, fwmark, routeTable } = state;
    requireThat(rebuildMachineId === machineId && backupId?.length === 32 && tokenMatches(TOKEN, backupId)
        && typeof state.rebuildInstallToken === 'string' && state.rebuildInstallToken.length === 36
        && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(state.rebuildInstallToken), invalid);
    const network = removeNetwork({ clientCidr, tproxyPort, fwmark, routeTable }, invalid);
    const publishing = action === 'publish-apply-profiles';
    const finalizing = action === 'finalize-apply-profiles';
    const accountLayout = account && ['check-apply-network', 'prepare-apply-network'].includes(action);
    if (publishing) requireThat(publication && publication.nodeId === String(state.node ?? '')
        && tokenMatches(/^[a-f0-9]{24}$/, publication.nodeId), invalid);
    let accountMap;
    if (publishing && Object.hasOwn(publication, 'accountMap')) {
        const frame = publication.accountMap;
        const { validatedAccountMap } = require('./rebuildAccountApply');
        requireThat(frame && Object.getPrototypeOf(frame) === Object.prototype && Reflect.ownKeys(frame).length === 2
            && Object.hasOwn(frame, 'before') && Object.hasOwn(frame, 'after') && publication.bridgeActive === false, invalid);
        const before = validatedAccountMap(frame.before), after = validatedAccountMap(frame.after);
        requireThat(before && after, invalid);
        accountMap = { before, after };
    }
    const unknown = () => fail('APPLY_NETWORK_OUTCOME_UNKNOWN', publishing || finalizing
        || ['prepare-apply-network', 'restart-apply-network'].includes(action));
    const read = async () => {
        let result;
        try {
            const { command, stdin } = directRequest('-k 4s 125s', JSON.stringify({ action, machineId, backupId, network,
                ...(accountLayout && { account: true }), ...(proof !== undefined && { proof }), ...(publishing && { nodeId: publication.nodeId,
                    stageId: publication.stageId, profiles: publication.profiles, bridgeUnit: publication.bridgeUnit,
                    ...(publication.operationId !== undefined && { operationId: publication.operationId }),
                    ...(accountMap && { accountMap }) }) }), { mapApply: !!accountMap });
            result = await run(command, { timeout: TIMEOUT, stdin });
        } catch (error) { if (isIdentityChanged(error)) throw error; throw unknown(); }
        // Pipeline Verify is bound to a previous proof and can follow live
        // writes. Do not change its epoch or replay any part of activation.
        if (['check-apply-network', 'verify-apply-network'].includes(action) && runtimeReattestFrame(result)) {
            throw runtimeReattestRequired;
        }
        if (action === 'check-apply-network') checkObservationRefusal(result);
        return result;
    };
    const checkObservationRefusal = result => {
        const reason = runtimeForeignFrame(result) ? 'RUNTIME_FOREIGN_CHANGE'
            : networkObservationFrame(result) ? networkObservationRequired : undefined;
        if (reason) throw Object.assign(fail('APPLY_NETWORK_REFUSED'), { reason });
    };
    const reattest = !accountLayout && action === 'check-apply-network' && typeof runtime?.run === 'function' ? async () => {
        const { nodeId } = runtime;
        requireThat(nodeId?.length === 24 && tokenMatches(/^[a-f0-9]{24}$/, nodeId)
            && String(state.node ?? '') === nodeId, 'APPLY_NETWORK_NOT_OWNED');
        const uncertain = () => fail('APPLY_NETWORK_OUTCOME_UNKNOWN', true);
        const { command, stdin } = directRequest('-k 4s 125s', JSON.stringify({ action: 'reattest-runtime', machineId,
            nodeId, backupId, network }));
        const response = await runtime.run(command, { timeout: TIMEOUT, maxOutputBytes: 256, stdin });
        if (runtimeIdentityFrame(response)) throw identityChanged();
        checkObservationRefusal(response);
        if (!runtimeAck(response, backupId)) throw uncertain();
    } : undefined;
    const result = await readWithRuntimeReattestation(read, reattest);
    if (accountLayout && result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_ACCOUNT_EXIT_LAYOUT_LEGACY\n') {
        throw Object.assign(new Error(ACCOUNT_EXIT_LAYOUT_LEGACY), { code: ACCOUNT_EXIT_LAYOUT_LEGACY });
    }
    if (merged && result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_IDENTITY\n') throw identityChanged();
    if (publishing && result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_BRIDGE_PLACEHOLDER_UNPROVED\n') {
        throw fail('APPLY_BRIDGE_PLACEHOLDER_UNPROVED');
    }
    if (result?.code === 70 && result.stdout === '' && /^DIRECT_(?:ROLLBACK_DRIFT|IDENTITY|PREREQUISITE|RUNTIME_UNPROVED|XRAY_BUSCTL_FAILED|CANDIDATE_INVALID|COMMAND_FAILED)\n$(?![\s\S])/.test(result.stderr)) {
        if (finalizing) throw unknown();
        throw fail('APPLY_NETWORK_REFUSED');
    }
    if (result?.code !== 0 || result.stderr !== '' || typeof result.stdout !== 'string' || result.stdout.length > (publishing ? 198 : 140)) throw unknown();
    let reply;
    try { reply = JSON.parse(result.stdout); } catch { throw unknown(); }
    const bridgeUnchanged = publishing && publication.bridgeActive === false && reply?.bridgeUnchanged === true;
    const ordinaryTail = publishing && !account && !Object.hasOwn(publication, 'accountMap') && publication.bridgeActive === false
        && tokenMatches(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/, publication.operationId)
        && (reply?.ordinaryTail === 'direct-only-v1:loaded' || reply?.ordinaryTail === 'direct-only-v1:not-found')
        ? reply.ordinaryTail : undefined;
    if (reply?.ok !== true || reply.backupId !== backupId || reply.proof?.length !== 64 || !tokenMatches(PIN, reply.proof)
        || result.stdout !== `${JSON.stringify({ ok: true, backupId, proof: reply.proof, ...(bridgeUnchanged && { bridgeUnchanged }), ordinaryTail })}\n`
        || (proof !== undefined && (publishing ? proof === reply.proof : proof !== reply.proof))) throw unknown();
    return publishing ? reply : reply.proof;
}

async function ordinaryApplyRecovery(run, machineId, state, action, operationId, stageId) {
    const {actions,uuid,hostResult}=require('./rebuildOrdinaryRecovery');
    const invalid='REBUILD_ORDINARY_RECOVERY_UNPROVED';
    requireThat(Object.hasOwn(actions,action)&&uuid(operationId)&&uuid(stageId)&&
        /^[a-f0-9]{32}(?![\s\S])/.test(machineId)&&state?.rebuildMachineId===machineId&&
        /^[a-f0-9]{32}(?![\s\S])/.test(state?.backupId)&&uuid(state?.rebuildInstallToken),invalid);
    const {backupId,clientCidr,tproxyPort,fwmark,routeTable}=state;
    const network=removeNetwork({clientCidr,tproxyPort,fwmark,routeTable},invalid);
    const reading=action==='observe';
    const {command,stdin}=directRequest(reading?'-k 1s 22s':'-k 4s 125s',JSON.stringify({
        action:actions[action],machineId,backupId,network,operationId,stageId,
    }),{mapApply:true});
    const reply=await run(command,{stdin,timeout:reading?26000:TIMEOUT,maxOutputBytes:256});
    requireThat(reply?.code===0&&reply.stderr===''&&typeof reply.stdout==='string'&&reply.stdout.length<=256,invalid);
    let projected;
    try{projected=hostResult(action,JSON.parse(reply.stdout));}catch{}
    requireThat(projected&&reply.stdout===JSON.stringify(projected)+'\n',invalid);
    return projected;
}

async function scopedAuthorityRequest(run, machineId, nodeId, state, preimage, opening, observation) {
    const invalid = 'ORDINARY_SCOPED_AUTHORITY_UNPROVED';
    const { backupId, rebuildMachineId, rebuildInstallToken, clientCidr, tproxyPort, fwmark, routeTable } = state;
    requireThat(tokenMatches(TOKEN, machineId) && machineId.length === 32 && rebuildMachineId === machineId
        && tokenMatches(TOKEN, backupId) && backupId.length === 32 && String(state.node ?? '') === nodeId
        && tokenMatches(/^[a-f0-9]{24}(?![\s\S])/, nodeId)
        && tokenMatches(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/, rebuildInstallToken), invalid);
    const network = removeNetwork({ clientCidr, tproxyPort, fwmark, routeTable }, invalid);
    requireThat(preimage === undefined || preimage && tokenMatches(PIN, preimage.sha256) &&
        typeof preimage.generation === 'string' && /^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/.test(preimage.generation), invalid);
    requireThat(opening === undefined || !preimage && opening && Reflect.ownKeys(opening).length === 4 &&
        ['authority', 'receipt', 'completion'].every(k => tokenMatches(PIN, opening[k])) &&
        typeof opening.generation === 'string' && /^(?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2}(?![\s\S])/.test(opening.generation), invalid);
    const { command, stdin } = directRequest('-k 4s 125s', JSON.stringify({
        action: opening ? 'complete-ordinary-scoped-runtime' : 'observe-ordinary-scoped-authority',
        machineId, backupId, nodeId, network, ...(preimage && { preimage: { sha256: preimage.sha256, generation: preimage.generation } }),
        ...(opening && { opening }), ...(observation && { [observation]: true }) }));
    const result = await run(command, { stdin, timeout: TIMEOUT, maxOutputBytes: observation === 'settledLegacy' ? 384 : 256 });
    if (runtimeIdentityFrame(result)) throw identityChanged();
    if (result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_XRAY_BUSCTL_FAILED\n')
        throw fail('XRAY_BUSCTL_FAILED');
    if (opening && result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_SCOPED_RUNTIME_IO\n')
        throw fail('SCOPED_RUNTIME_IO');
    if (opening && result?.code === 70 && result.stdout === '' && result.stderr === 'DIRECT_SCOPED_RUNTIME_OBSERVATION_REFUSED\n')
        throw fail('SCOPED_RUNTIME_OBSERVATION_REFUSED');
    if (preimage) {
        requireThat(result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string' && result.stdout.length <= 256, invalid);
        const { sha256, generation, metadata } = JSON.parse(result.stdout);
        requireThat(sha256 === preimage.sha256 && generation === preimage.generation &&
            Array.isArray(metadata) && metadata.length === 3 && metadata.every(n => Number.isSafeInteger(n) && n >= 0) &&
            result.stdout === `${JSON.stringify({ sha256, generation, metadata })}\n`, invalid);
        return { sha256, generation, metadata };
    }
    const match = result?.code === 0 && result.stderr === '' && typeof result.stdout === 'string'
        && /^\{"authority":"([a-f0-9]{64})","receipt":"([a-f0-9]{64})","generation":"((?:0|[1-9][0-9]{0,24})(?::(?:0|[1-9][0-9]{0,24})){2})"(?:,"completion":"([a-f0-9]{64})")?\}\n(?![\s\S])/.exec(result.stdout);
    requireThat(match, invalid);
    const [, authority, receipt, generation, completion] = match;
    requireThat(!completion || observation === 'settledLegacy', invalid);
    requireThat(!opening || authority === opening.authority && receipt === opening.completion &&
        generation !== opening.generation, invalid);
    return { authority, receipt, generation, ...(completion && { completion }) };
}

const observeOrdinaryScopedAuthority = (run, machineId, nodeId, state, preimage, observation) =>
    scopedAuthorityRequest(run, machineId, nodeId, state, preimage, undefined, observation);
const completeOrdinaryScopedRuntime = (run, machineId, nodeId, state, opening) =>
    scopedAuthorityRequest(run, machineId, nodeId, state, undefined, opening);

async function accountMapRequest(run, machineId, state, input, write) {
    const invalid = 'APPLY_NETWORK_REFUSED';
    const { validatedAccountMap, singleAccountMapChange } = require('./rebuildAccountApply');
    const { backupId, rebuildMachineId, rebuildInstallToken, clientCidr, tproxyPort, fwmark, routeTable } = state ?? {};
    requireThat(tokenMatches(TOKEN, machineId) && machineId.length === 32 && rebuildMachineId === machineId
        && tokenMatches(TOKEN, backupId) && backupId.length === 32
        && tokenMatches(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}(?![\s\S])/, rebuildInstallToken), invalid);
    const network = removeNetwork({ clientCidr, tproxyPort, fwmark, routeTable }, invalid);
    const keys = write ? ['profileSha256', 'before', 'after', 'generation'] : ['profileSha256', 'rows'];
    requireThat(input && Object.getPrototypeOf(input) === Object.prototype && Reflect.ownKeys(input).length === keys.length
        && keys.every(key => Object.hasOwn(input, key)), invalid);
    const { profileSha256, generation } = input;
    const validPin = pin => tokenMatches(PIN, pin) && pin.length === 64;
    requireThat(validPin(profileSha256) && (!write || validPin(generation)), invalid);
    const [base, bits] = network.clientCidr.split('/');
    const first = ipv4(base), last = first + 2 ** (32 - Number(bits)) - 1;
    const rows = value => {
        const ordered = validatedAccountMap(value);
        requireThat(ordered && ordered.every(row => {
            const ip = ipv4(row.ipAddress);
            return ip > first && ip < last && row.port !== tproxyPort;
        }), invalid);
        // Membership in the fixed listener roster is proved by the host, not by the rows.
        return ordered;
    };
    const before = write ? rows(input.before) : undefined;
    const expected = rows(write ? input.after : input.rows);
    if (write) requireThat(singleAccountMapChange(before, expected), invalid);
    const action = write ? 'apply-account-map' : 'observe-apply-account-map';
    const request = JSON.stringify({ action, machineId, backupId, network, profileSha256,
        ...(write && { before, after: expected, generation }) });
    requireThat(Buffer.byteLength(request) <= 256 * 1024, invalid);
    const { command, stdin } = directRequest('-k 4s 125s', request, { mapApply: true });
    const ack = next => ({ ok: true, backupId, profileSha256, rows: expected, generation: next });
    const unconfirmed = () => write ? Object.assign(fail('APPLY_NETWORK_OUTCOME_UNKNOWN', true), { retryAllowed: false }) : fail(invalid);
    try {
        const maxOutputBytes = Buffer.byteLength(installReplyFrame(ack('0'.repeat(64))));
        const result = await run(command, { stdin, timeout: TIMEOUT, maxOutputBytes });
        if (result?.code !== 0 || result.stderr !== '' || typeof result.stdout !== 'string' ||
            Buffer.byteLength(result.stdout) !== maxOutputBytes) throw unconfirmed();
        const next = JSON.parse(result.stdout)?.generation;
        // Rebuild the sole accepted wire image from independent pins and the
        // validated generation. Byte equality rejects duplicate/extra fields.
        if (!validPin(next) || (write && next === generation) || result.stdout !== installReplyFrame(ack(next))) throw unconfirmed();
        return ack(next);
    } catch { throw unconfirmed(); }
}

// Account Apply is qualified for these exact DIRECT host and compressed prefix
// pairs. The separately packed MAIN receiver has its own authority checks.
const accountProfileReceivers = new Map([
    // 1.6.52
    ['d0aedc7b052ce4aced4aa701e79e771caeba92fc1d4cee0011eefe031edd5a70',
        '166e1f505d831e3e332ec2a5843edd8ee6c3262de46c62ff61eceaa4c5f3f674'],
    // DIRECT with the ordinary scoped authority observation.
    ['6a539d33da0d284301a278e1aa1667ae4d46ca48983148f5e15dc50533b2b378',
        '719a262f0fba640a157b9163e14ea333480ae64ea747dfc911ee6936dc02a98d'],
    // 1.6.53 restores the installed stock pinned NET format.
    ['219e70aa4ecf39bb2bea18cce9f4de2d0f4c3f566b238f1ba91398c327bc28dc',
        'a8b2047f71826e93b30136072235824887a76176abe215b7b91c03654c4ee689'],
    // DIRECT with the scoped MAIN preimage metadata reader.
    ['f84e41d9a0f8a458a832eca54a7ed6879e273319a804e9fa5bcfcc36bb390b95',
        '757644a6c3f1c6a4e65ab5047b6740026c82a60631c8c29a5a5cf6795fba0346'],
    // DIRECT with exact historical pinned NET recognition and restoration.
    ['40468f026a481601c9401099cfd4c062ed3eaa0aaa211d8d15227c0931e63e1f',
        '1ea58d7b19cd8a58180b1cde19384b5ef95603690f99783d849ed0921caadbb4'],
    // DIRECT with Debian strongswan-charon conffile provenance checks.
    ['0986f7e759923e87e4a811cbe4291014831c8d960d48a8615af9f87994798e46',
        '278899c8eb923e679314309d8c542334c49e952b50bfe216802c7d3607eaf5bd'],
    // Preserve the enrolled L2TP policy across networkd restarts.
    ['45e9b9ad0a25ed819c4b905615a9ca626bca707ddd46426545662f91ec6f90f3',
        '32e61263dd9a9fbee44738c4a3129727ee4cd75594bc037dda446df851c23f44'],
    // Complete a settled legacy DIRECT receipt before a reserve Apply.
    ['6d7c84d58f76dac0498a456edc86c6fa4580b55a533523d5ff8e9e72446f89ef',
        'a8b6cb6c948fedeb611860a9e0beea53af38fb20205a5eeb34b1668930c4e7aa'],
    // Distinguish a failed busctl read from a missing completion reply.
    ['273a95576058e8926ba72230d262b15704b9cf0107509f6f5cae7663af4116c9',
        '38fd1beab4709ab32bcc000acb1c1d5e958237e5fab1dad174ac3fe2dcd657ac'],
    // DIRECT with exact legacy runtime completion acknowledgement.
    ['88e5b0f5d150caae6e53ce871545cab3c70a82fe302f14b6c1bbf201fd8096b9',
        '9f2b2deed7bf6f7d5e336980c0adf35017a191e9042f26d847696311af33ce35'],
    // DIRECT with the Install-receipt-bound CHAP layout.
    ['40133e47a1771c3f048abd9b641a6c3ac60514647814197683b876b15017fd22',
        'b266a68cfb98f6ee69cf2f6f624265fd7ab88cd89cd270bc5bc663d4b28c9b5e'],
    // DIRECT counting PPP sessions by the address assigned after CHAP.
    ['a256fe666cc70dbcb6a6b137c650f3e34523558c85e2137c14e5a0cd0bb2b634',
        'd522ce7dd4484b354f4888a72d1e123a551d7a23cd4f3d4e8955ceef1049a7e4'],
    // DIRECT reclaims only the networkd directory proved to be created by Install.
    ['fb407b6c6cb94e65acbb995684a2ea3d5f9bf60acb6889bc19f25e02f768cce3',
        '64b1b82a4a1c6b6ef500be47f27e73e382ffdbc229a282f69419a1cb3ee16f56'],
    // Recheck the account guard at the first Apply journal publication.
    ['b7d5e8913aafaf2e09712763b100905bcd0cad451e7e0c0bba3411305c587884',
        '70662de0780cc93dee02f157ae575d41cda719b2f3fc415e46a7beb0ad0e314a'],
    // Ordinary Apply recovery journal, compatible installed format.
    ['086ded91a539400df160f7d1ecb182e500a425f75784437c035be53f8d5590a6',
        '28de5ae216b8d8d50f5d18e168fd058094f2cc20f9c0084a975b2ae8cdafc354'],
    // Explicit same-boot return only for an untouched preimage with absent BRIDGE.
    ['28dadc4ec5910177273a4b8eb73ce2a7bbb6e4521ed1bc18ac6f82ebdf8abc5b',
        'f2c4df1c903279e4e8fd641aec8537053ebfc2e215115922d365c977526c3bbd'],
    // Ordinary Apply same-boot, DIRECT-only completion.
    ['1a25b25e3427228a8080b53706aa8213dae6eb91c0fcea95ee1780c215347902',
        'd63c3894d78f2268288a5bf101b4d9cac036ffadcac6d633555b297a70a5fe1a'],
    // Same-boot foreign-terminal observation for the DELETE peer census.
    ['54a7ad7af87686cbfc5cef52d285ede73b0863a3105530b23a03fdf53452dacb',
        '02a2f008ce079ae48328332cda1612af2d5c188900484a791c1f1939e8c78c53'],
    // A settled receipt from another operation is not bound to this observation.
    ['78f1b37008c12b3f7e68d49550182437f382a29176ed65bc59fd15df4062e959',
        'cd66f2ef5eb0d209d987cc27f5c1959c56585ee91c267ab949c04add73718712'],
]);
function supportsAccountProfileApply() {
    try {
        const manifest = require('./rebuildRelayDirectPayload.json');
        const expected = accountProfileReceivers.get(manifest.sources?.at(-1)?.sha256);
        if (!expected || manifest.sha256 !== expected) return false;
        bundleDirectScript();
        return true;
    } catch { return false; }
}
const observeApplyAccountMap = (run, machineId, state, input) => accountMapRequest(run, machineId, state, input, false);
const applyAccountMap = (run, machineId, state, input) => accountMapRequest(run, machineId, state, input, true);

module.exports = { createRelayDirect, applyRelayNetwork, ordinaryApplyRecovery, installRecoveryWasNotSent, directMainMarkWasNotSent, bundledMainFingerprintCommand,
    bundledMembershipReceiverCommand,
    observeApplyAccountMap, applyAccountMap, supportsAccountProfileApply, observeOrdinaryScopedAuthority, completeOrdinaryScopedRuntime,
    bundledMainReceiverCommand, directRequest, directBundleSizes, ACCOUNT_EXIT_LAYOUT_LEGACY, projectSimpleForkDirectPair };
