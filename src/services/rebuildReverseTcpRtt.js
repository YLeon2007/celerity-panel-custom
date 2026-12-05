'use strict';

const { isIP } = require('node:net');
const { mainCardIdentity } = require('./rebuildMainAuthority');

const validPort = port => Number.isInteger(port) && port >= 1 && port <= 65535;

function canonicalAddress(ip) {
    const family = isIP(ip);
    if (!family || ip.includes('%')) return null;
    // ss may print the peer as IPv4, dotted mapped IPv6 or hex mapped IPv6.
    return new URL(`http://[${family === 4 ? `::ffff:${ip}` : ip}]/`).hostname;
}

function socketEndpoint(endpoint) {
    const match = /^(\[[^\]]+\]|[^\[\]]+):([0-9]{1,5})$/.exec(endpoint);
    if (!match) return null;
    const [, address, digits] = match;
    const ip = address.startsWith('[') ? address.slice(1, -1) : address;
    const port = Number(digits);
    const host = canonicalAddress(ip);
    return host && validPort(port) ? { host, port } : null;
}

function minimumSrtt(stdout, port, dialerIp) {
    const dialer = canonicalAddress(dialerIp);
    if (typeof stdout !== 'string' || !validPort(port) || !dialer) return null;
    let eligible = false, minimum = Infinity;
    for (const line of stdout.split('\n')) {
        // With a single state filter, ss can omit the State column. Read the
        // local endpoint, not the peer port, and reset attribution on every row.
        const row = /^\s*(?:([A-Z][A-Z0-9-]*)\s+)?\d+\s+\d+\s+(\S+)\s+(\S+)(?=\s|$)/.exec(line);
        if (row) eligible = (!row[1] || row[1] === 'ESTAB')
            && socketEndpoint(row[2])?.port === port && socketEndpoint(row[3])?.host === dialer;
        else if (!/^\s+\S/.test(line)) eligible = false;
        if (!eligible) continue;
        const details = row ? line.slice(row[0].length) : line;
        // ss -i prints one tcp_info line (or appends it inline).
        if (!row || details.trim()) eligible = false;
        const rtt = /(?:^|\s)rtt:(\d+(?:\.\d+)?)\/(\d+(?:\.\d+)?)(?=\s|$)/.exec(details);
        if (!rtt) continue;
        const srtt = Number(rtt[1]);
        if (srtt > 0 && Number.isFinite(srtt) && Number.isFinite(Number(rtt[2]))) minimum = Math.min(minimum, srtt);
    }
    return Number.isFinite(minimum) ? minimum : null;
}

async function readReverseTcpRtt(node, port, dialerIp) {
    if (!validPort(port) || !canonicalAddress(dialerIp) || (!node?.ssh?.password && !node?.ssh?.privateKey)) return null;
    try {
        const { sshHostKeySha256 } = mainCardIdentity(node);
        // Importing NodeSSH starts the shared pool's cleanup timer. Leave it
        // untouched when the cascade service never runs a reverse RTT probe.
        const NodeSSH = require('./nodeSSH');
        const ssh = new NodeSSH(node, sshHostKeySha256 ? {
            expectedHostKeySha256: sshHostKeySha256,
            expectedEndpoint: { ip: node.ip, port: node.ssh.port, username: node.ssh.username },
        } : undefined);
        // A present but malformed, conflicting or mismatched pin does not downgrade.
        const { code, stdout, stderr } = sshHostKeySha256 ? await ssh.execObserverOnce(
            `ss -Htni state established "( sport = :${port} )"`, { timeout: 5000, maxOutputBytes: 1024 * 1024 })
            : await ssh.readPooledTcpInfo(port);
        return code === 0 && !stderr.trim() ? minimumSrtt(stdout, port, dialerIp) : null;
    } catch {
        // No raw socket addresses, SSH errors or credential-bearing context escape.
        return null;
    }
}

module.exports = { minimumSrtt, readReverseTcpRtt };
