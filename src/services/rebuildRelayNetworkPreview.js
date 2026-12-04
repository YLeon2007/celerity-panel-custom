'use strict';

const { createHash } = require('node:crypto');
const { isIPv4 } = require('node:net');
const base = require('./rebuildRelayNetworkPreviewBase.json');

const MAP = 'acct';
const MAX_ACCOUNTS = 2048; // Same bound as DIRECT's CHAP account projection.
const own = (o, k) => Object.hasOwn(o, k);
const record = o => o !== null && typeof o === 'object' && [null, Object.prototype].includes(Object.getPrototypeOf(o));
const fields = (o, keys) => record(o) && Reflect.ownKeys(o).length === keys.length && keys.every(k => own(o, k));
const bounded = (n, lo, hi) => Number.isSafeInteger(n) && n >= lo && n <= hi;
const portOK = p => bounded(p, 1024, 65535) && p !== 1701 && p !== 4500;
const ipv4 = ip => typeof ip === 'string' && ip.length <= 15 && isIPv4(ip)
    ? ip.split('.').reduce((n, part) => n * 256 + Number(part), 0) : NaN;
const sha = text => createHash('sha256').update(text).digest('hex');
const invalid = () => Object.assign(new Error('REBUILD_L2TP_NETWORK_CANDIDATE_INVALID'), {
    code: 'REBUILD_L2TP_NETWORK_CANDIDATE_INVALID',
});

function clientBounds(network) {
    if (!fields(network, ['clientCidr', 'tproxyPort', 'fwmark', 'routeTable'])) throw invalid();
    const { clientCidr, tproxyPort, fwmark, routeTable } = network;
    // DIRECT routing() admits only canonical private /16–/30 IPv4 networks.
    const cidr = typeof clientCidr === 'string' && clientCidr.length <= 18
        && /^([^/]+)\/(1[6-9]|2[0-9]|30)(?![\s\S])/.exec(clientCidr);
    if (!cidr || !portOK(tproxyPort) || !bounded(fwmark, 1, 0x7fffffff)
        || !bounded(routeTable, 1, 0x7fffffff) || [253, 254, 255].includes(routeTable)) throw invalid();
    const first = ipv4(cidr[1]), size = 2 ** (32 - Number(cidr[2])), last = first + size - 1;
    if (first % size !== 0 || ![[0x0a000000, 0x0affffff], [0xac100000, 0xac1fffff], [0xc0a80000, 0xc0a8ffff]]
        .some(([lo, hi]) => first >= lo && last <= hi)) throw invalid();
    return { first, last };
}

function accountRows(value, { first, last }) {
    if (!Array.isArray(value) || value.length > MAX_ACCOUNTS) throw invalid();
    const rows = new Map();
    for (let i = 0; i < value.length; i++) {
        const row = value[i];
        if (!own(value, i) || !fields(row, ['ipAddress', 'port'])) throw invalid();
        const { ipAddress, port } = row;
        const address = ipv4(ipAddress);
        if (!(address > first && address < last) || !portOK(port) || rows.has(address)) throw invalid();
        rows.set(address, [ipAddress, port]);
    }
    return [...rows].sort(([a], [b]) => a - b).map(([, row]) => row);
}

function replaceOne(text, before, after) {
    const i = text.indexOf(before);
    if (i < 0 || text.indexOf(before, i + before.length) >= 0) throw new Error('REBUILD_L2TP_NETWORK_PREVIEW_BASE_MISMATCH');
    return text.slice(0, i) + after + text.slice(i + before.length);
}

// Extend only the Preview copy of the stock startup observer. The DIRECT
// observer and all three installed receipt formats continue to use their exact
// old source and reject this account-map variant. Bind the complete map via a
// fixed-size digest instead of putting every account in systemd's ExecStart.
function accountStart(source) {
    const changes = [
        ['    chains, rules, table =', `    account_map = None
    chains, rules, table =`],
        ["        elif key == 'chain':", `        elif key == 'map':
            require(account_map is None)
            account_map = value
        elif key == 'chain':`],
        ['    require(table == dict(family=', `    require(account_map is not None)
    elements = account_map['elem']
    require(type(elements) is list and 0 < len(elements) <= ${MAX_ACCOUNTS}
            and all(type(e) is list and len(e) == 2 and type(e[0]) is str and type(e[1]) is int for e in elements))
    require(account_map == dict(common, name='${MAP}', type='ipv4_addr', map='inet_service', elem=elements))
    ordered = sorted(elements, key=lambda e: [int(o) for o in e[0].split('.')])
    require(sha(canonical(ordered)) == d['accountMapSha'])
    selected = dict(map=dict(key=src['match']['left'], data='@${MAP}'))
    scoped = [ppp, src, l4]
    rpf = dict(match=dict(op='==', left=dict(fib=dict(result='oif', flags=['saddr', 'iif'])), right=True))
    expected['prerouting'][:0] = [
        [*scoped, rpf, dict(tproxy=dict(family='ip', port=selected)), expected['prerouting'][0][-2], accept],
        [*scoped, payload('ip', 'saddr', '@${MAP}'), drop],
    ]
    ports = sorted({port, *(e[1] for e in elements)})
    if len(ports) > 1:
        expected['input'][2][1] = payload('th', 'dport', dict(set=ports))
    require(table == dict(family=`],
        ['return sha(canonical([table, chains, rules]))', 'return sha(canonical([table, chains, rules, ordered]))'],
        ['port, witness = sys.argv[1:]', 'port, witness, account_sha = sys.argv[1:]'],
        ['tproxyPort=int(port))', 'tproxyPort=int(port), accountMapSha=account_sha)'],
    ];
    return changes.reduce((current, [from, to]) => replaceOne(current, from, to), source);
}

const fill = (template, data) => template.replace(/@([A-Za-z0-9]+)@/g, (_, key) => {
    if (!own(data, key)) throw new Error('REBUILD_L2TP_NETWORK_PREVIEW_BASE_MISMATCH');
    return data[key];
});

/**
 * Pure, internal stage-2 candidate; no publication or runtime authority.
 * The caller owns account allocation/eligibility and MAIN listener consistency.
 * nft and net are exact UTF-8 file contents (both mode 0644 in the native layout).
 * Omitted accountMap or [] retains the real stock pinned generation.
 */
function renderNetworkCandidate(input) {
    if (!record(input) || !own(input, 'network') || !own(input, 'backupId')
        || Reflect.ownKeys(input).some(k => !['network', 'backupId', 'sidecar', 'accountMap'].includes(k))) throw invalid();
    const { network, backupId, sidecar = false, accountMap = [] } = input;
    if (typeof sidecar !== 'boolean' || typeof backupId !== 'string' || backupId.length !== 32
        || !/^[0-9a-f]{32}$/.test(backupId)) throw invalid();
    const rows = accountRows(accountMap, clientBounds(network));
    const params = { ...network, backupId, sidecar: sidecar ? base.sidecar : '' };
    let nft = fill(base.nft, params);
    let start = base.start;
    let unit = base.net;
    if (rows.length) {
        const elements = rows.map(([ip, port]) => `${ip} : ${port}`).join(', ');
        nft = replaceOne(nft, '    chain prerouting {', `    map ${MAP} {
        type ipv4_addr : inet_service;
        elements = { ${elements} }
    }
    chain prerouting {`);
        const scope = `        iifname "ppp*" ip saddr ${network.clientCidr} meta l4proto { tcp, udp } `;
        const action = ` meta mark set ${network.fwmark} accept`;
        const fallback = scope + `tproxy ip to :${network.tproxyPort}` + action;
        // The peer /32 must be reachable back via the incoming PPP interface.
        // Mapped traffic that fails strict RPF or TPROXY must not fall through.
        nft = replaceOne(nft, fallback, scope + `fib saddr . iif oif exists tproxy ip to :ip saddr map @${MAP}` + action + '\n'
            + scope + `ip saddr @${MAP} drop\n` + fallback);
        const ports = [...new Set([network.tproxyPort, ...rows.map(([, port]) => port)])].sort((a, b) => a - b);
        if (ports.length > 1) nft = replaceOne(nft, `th dport ${network.tproxyPort} drop`, `th dport { ${ports.join(', ')} } drop`);
        start = accountStart(start);
        unit = replaceOne(unit, '@backupId@\n', `@backupId@ ${sha(JSON.stringify(rows))}\n`);
    }
    const nftSha256 = sha(nft);
    const net = fill(unit, { ...params, nftSha256, startHex: Buffer.from(start).toString('hex') });
    return { nft, net, nftSha256, netSha256: sha(net), accountMapCount: rows.length };
}

module.exports = { renderNetworkCandidate };
