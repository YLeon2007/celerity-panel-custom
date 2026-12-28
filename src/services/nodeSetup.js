/**
 * Hysteria node auto-setup service via SSH
 */

const fs = require('fs');
const path = require('path');
const net = require('net');
const logger = require('../utils/logger');
const config = require('../../config');
const cryptoService = require('./cryptoService');
const Settings = require('../models/settingsModel');
const configGenerator = require('./configGenerator');
const xraySetupRuntime = require('./xraySetupRuntime');
const offlineAgentKit = require('./offlineAgentKit');
const { buildAgentConfig } = require('./buildAgentConfig');
const { writeExecStdin, discardLateExecStream } = require('./sshExecStdin');
const { writeSetupSftpFile, grantConfigAccess } = require('./sftpWrite');
const { withSetupIdentity, connectSetupSSH, beginSetupMainWrite, verifySetupIdentity, NodeSetupIdentityError } = require('./nodeSetupIdentity');
const protectedMainReceipt = Symbol('protectedMainReceipt');
const { confirmMainWrite, MARK_UNCONFIRMED } = require('./mainDrift');

// Live reporting is advisory. Never await the journal or expose remote text to it.
function setupCommandLog(progress) {
    try {
        const log = progress?.log;
        if (typeof log === 'function') return (...args) => {
            try { void Promise.resolve(log.apply(progress, args)).catch(() => {}); }
            catch { /* Ignore a broken observer. */ }
        };
    } catch { /* Ignore a broken observer. */ }
}

async function connectReportedSetupSSH(node, progress, report, readOnly = false) {
    report?.('ssh-opening');
    const conn = await connectSetupSSH(node, () => {
        report?.('ssh-ready'); // The SSH handshake and user authentication completed.
        progress?.advance('identity', node.name);
        report?.('identity-begin');
    }, ...(readOnly ? [true] : []));
    report?.('identity-ready'); // Machine identity and the Setup scope have been checked.
    return conn;
}

// Only Setup can arm a marker reader for one known command. Existing public
// exec callers get the same buffered output and have no stdout callback.
const setupMarkers = Symbol('setupMarkers');
const setupMarkerLine = code => `::celerity-setup:${code}::`;
const printSetupMarker = code => `printf '%s\\n' '${setupMarkerLine(code)}' || :`;

function setupMarkerReader(codes, report, alternate) {
    const lines = codes.map(setupMarkerLine);
    const alternateLine = alternate && setupMarkerLine(alternate);
    const matched = [];
    let pending = '';
    let offset = 0;
    let done = false;
    return {
        push(chunk) {
            // Compare only the next expected, complete LF-terminated stdout
            // line. Do not retain an oversized line or match its suffix.
            for (let start = 0; start < chunk.length && !done;) {
                const expected = lines[matched.length];
                // The alternate is a terminal branch, allowed only before the
                // first step (never after the external installer starts).
                const alternative = matched.length === 0 ? alternateLine : undefined;
                const lf = chunk.indexOf('\n', start);
                const end = lf === -1 ? chunk.length : lf;
                pending = pending !== null && pending.length + (end - start) <= Math.max(expected.length, alternative?.length ?? 0)
                    ? pending + chunk.slice(start, end) : null;
                if (lf === -1) break;
                const code = pending === expected ? codes[matched.length] : pending === alternative ? alternate : undefined;
                if (code) {
                    const endOffset = offset + lf + 1;
                    matched.push([endOffset - pending.length - 1, endOffset]);
                    done = code === alternate || matched.length === lines.length;
                    report?.(code);
                }
                pending = '';
                start = lf + 1;
            }
            offset += chunk.length;
        },
        complete() { return done; },
        output(stdout) {
            // Do not add instrumentation lines to the legacy Setup response.
            let clean = '', offset = 0;
            for (const [start, end] of matched) {
                clean += stdout.slice(offset, start);
                offset = end;
            }
            return clean + stdout.slice(offset);
        },
    };
}

/**
 * Check if a node is on the same VPS as the panel
 * Uses multiple heuristics: domain match, IP match via DNS, localhost detection
 * @param {Object} node - Node object with ip and domain fields
 * @returns {boolean} true if node appears to be on the same server as the panel
 */
function isSameVpsAsPanel(node) {
    const panelDomain = (config.PANEL_DOMAIN || '').toLowerCase().trim();
    
    // 1. Domain match - most reliable indicator
    if (node.domain && node.domain === panelDomain) {
        logger.debug(`[NodeSetup] Same VPS detected: domain match (${node.domain})`);
        return true;
    }
    
    // 2. Localhost / loopback detection
    const nodeIp = (node.ip || '').toLowerCase().trim();
    if (panelDomain && nodeIp === panelDomain) {
        logger.debug(`[NodeSetup] Same VPS detected: node IP/host matches panel domain (${nodeIp})`);
        return true;
    }
    if (nodeIp === 'localhost' || nodeIp === '127.0.0.1' || nodeIp === '::1') {
        logger.debug(`[NodeSetup] Same VPS detected: localhost IP (${nodeIp})`);
        return true;
    }
    
    // 3. Try to resolve panel domain and compare with node IP
    // This is a sync check using cached DNS or env variable
    const panelIpFromEnv = process.env.PANEL_IP || '';
    if (panelIpFromEnv && panelIpFromEnv === nodeIp) {
        logger.debug(`[NodeSetup] Same VPS detected: IP match via PANEL_IP env (${nodeIp})`);
        return true;
    }
    
    return false;
}

/**
 * Read panel's SSL certificates from Greenlock or Caddy directory
 * @param {string} domain - Panel domain
 * @returns {Object|null} { cert, key } or null if not found
 */
function getPanelCertificates(domain) {
    try {
        let cert, key;
        
        // Try Caddy certificates first (when USE_CADDY=true)
        // Caddy stores certs in /caddy_data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/{domain}/
        const caddyDir = path.join('/caddy_data/caddy/certificates/acme-v02.api.letsencrypt.org-directory', domain);
        const caddyCertPath = path.join(caddyDir, `${domain}.crt`);
        const caddyKeyPath = path.join(caddyDir, `${domain}.key`);
        
        if (fs.existsSync(caddyCertPath) && fs.existsSync(caddyKeyPath)) {
            cert = fs.readFileSync(caddyCertPath, 'utf8');
            key = fs.readFileSync(caddyKeyPath, 'utf8');
            logger.info(`[NodeSetup] Found Caddy certificates for ${domain}`);
            return { cert, key };
        }
        
        // Try Greenlock certificates (when USE_CADDY is not set)
        // Greenlock stores certs in greenlock.d/live/{domain}/:
        //   - cert.pem      : leaf certificate only (1 BEGIN CERTIFICATE)
        //   - fullchain.pem : leaf + intermediates (the bundle TLS servers must serve)
        //   - privkey.pem   : private key
        // We MUST prefer fullchain.pem; otherwise Hysteria serves an incomplete TLS
        // chain and strict clients (insecure=false) fail with x509: certificate
        // signed by unknown authority. See issue #63.
        const greenlockDir = path.join(__dirname, '../../greenlock.d/live', domain);
        const certPath = path.join(greenlockDir, 'cert.pem');
        const keyPath = path.join(greenlockDir, 'privkey.pem');
        const fullchainPath = path.join(greenlockDir, 'fullchain.pem');
        
        if (fs.existsSync(fullchainPath)) {
            cert = fs.readFileSync(fullchainPath, 'utf8');
            logger.info(`[NodeSetup] Using Greenlock fullchain.pem for ${domain}`);
        } else if (fs.existsSync(certPath)) {
            cert = fs.readFileSync(certPath, 'utf8');
            logger.warn(`[NodeSetup] fullchain.pem missing for ${domain}, falling back to cert.pem (TLS chain may be incomplete)`);
        }
        
        if (fs.existsSync(keyPath)) {
            key = fs.readFileSync(keyPath, 'utf8');
        }
        
        if (cert && key) {
            logger.info(`[NodeSetup] Found Greenlock certificates for ${domain}`);
            return { cert, key };
        }
        
        logger.warn(`[NodeSetup] Panel certificates not found (checked Caddy: ${caddyDir}, Greenlock: ${greenlockDir})`);
        return null;
        
    } catch (error) {
        logger.error(`[NodeSetup] Error reading panel certificates: ${error.message}`);
        return null;
    }
}

// Reusable shell snippet: enable and persist BBR congestion control + fq
// qdisc. Long-RTT inter-node links (cascade reverse tunnels) collapse under
// cubic on packet loss; BBR keeps the tunnel window open. Idempotent and
// safe on kernels without BBR: falls back to the current algorithm.
const TCP_BBR_SNIPPET = `
echo "=== TCP tuning (BBR) ==="
if modprobe tcp_bbr 2>/dev/null && sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1; then
    printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/99-celerity-bbr.conf
    echo tcp_bbr > /etc/modules-load.d/celerity-bbr.conf
    sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || true
    echo "Done: BBR + fq enabled and persisted (/etc/sysctl.d/99-celerity-bbr.conf)"
else
    echo "SKIP: BBR unavailable on this kernel, keeping $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo current)"
fi`;

// Reusable shell snippet: persist iptables rules across reboots
const IPTABLES_SAVE_SNIPPET = `
if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save 2>/dev/null
    echo "Done: Rules saved with netfilter-persistent"
elif [ -f /etc/debian_version ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y netfilter-persistent iptables-persistent 2>/dev/null || true
    netfilter-persistent save 2>/dev/null || true
elif command -v iptables-save &> /dev/null; then
    mkdir -p /etc/iptables
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
    echo "Done: Rules saved with iptables-save"
fi`;

const hysteriaInstallMarker = 'core-hysteria-install';
const hysteriaInstallScript = observe => `#!/bin/bash
set -e

echo "=== [0/5] System diagnostics ==="
echo "--- OS info ---"
cat /etc/os-release 2>/dev/null | grep -E "^(NAME|VERSION|ID)=" || echo "(os-release not found)"
uname -a 2>/dev/null || true
echo "--- Disk space ---"
df -h / 2>/dev/null || true
echo "--- Memory ---"
free -h 2>/dev/null || true
echo "--- Network interfaces ---"
ip addr show 2>/dev/null | grep -E "^[0-9]+:|inet " || ifconfig 2>/dev/null | grep -E "^[a-z]|inet " || true
echo "--- Checking required tools ---"

MISSING_TOOLS=""

if command -v curl &> /dev/null; then
    echo "OK: curl $(curl --version 2>&1 | head -1)"
else
    echo "MISSING: curl is not installed — trying to install..."
    if command -v apt-get &> /dev/null; then
        apt-get update -qq && apt-get install -y curl
        if command -v curl &> /dev/null; then
            echo "Done: curl installed via apt-get"
        else
            echo "ERROR: Failed to install curl via apt-get"
            MISSING_TOOLS="$MISSING_TOOLS curl"
        fi
    elif command -v yum &> /dev/null; then
        yum install -y curl
        if command -v curl &> /dev/null; then
            echo "Done: curl installed via yum"
        else
            echo "ERROR: Failed to install curl via yum"
            MISSING_TOOLS="$MISSING_TOOLS curl"
        fi
    elif command -v dnf &> /dev/null; then
        dnf install -y curl
        if command -v curl &> /dev/null; then
            echo "Done: curl installed via dnf"
        else
            echo "ERROR: Failed to install curl via dnf"
            MISSING_TOOLS="$MISSING_TOOLS curl"
        fi
    else
        echo "ERROR: No package manager found (apt-get/yum/dnf). Cannot install curl."
        MISSING_TOOLS="$MISSING_TOOLS curl"
    fi
fi

if command -v bash &> /dev/null; then
    echo "OK: bash $(bash --version 2>&1 | head -1)"
else
    echo "ERROR: bash is not available — this is very unusual"
    MISSING_TOOLS="$MISSING_TOOLS bash"
fi

if command -v systemctl &> /dev/null; then
    echo "OK: systemctl available ($(systemctl --version 2>&1 | head -1))"
else
    echo "WARNING: systemctl not found — service management may fail"
fi

if command -v openssl &> /dev/null; then
    echo "OK: openssl $(openssl version 2>&1)"
else
    echo "WARNING: openssl not installed (needed for self-signed cert)"
fi

if [ -n "$MISSING_TOOLS" ]; then
    echo "ERROR: Required tools are missing:$MISSING_TOOLS"
    echo "Cannot continue setup. Please install missing tools and try again."
    exit 1
fi

echo "--- Checking connectivity ---"
if curl -s --max-time 5 https://get.hy2.sh/ -o /dev/null -w "HTTPS connectivity: HTTP %{http_code}\\n"; then
    echo "OK: HTTPS connectivity confirmed"
else
    echo "WARNING: Could not reach get.hy2.sh — internet access may be limited"
fi

echo "=== [1/5] Checking Hysteria installation ==="

if ! command -v hysteria &> /dev/null; then
    echo "Hysteria not found. Installing..."
    echo "Running: bash <(curl -fsSL https://get.hy2.sh/)"
    INSTALL_EXIT=0
${observe ? `    ${printSetupMarker(hysteriaInstallMarker)}\n` : ''}    bash <(curl -fsSL https://get.hy2.sh/) || INSTALL_EXIT=$?
    if [ "$INSTALL_EXIT" -ne 0 ]; then
        echo "WARNING: Install script exited with code $INSTALL_EXIT"
    fi
    if command -v hysteria &> /dev/null; then
        echo "Done: Hysteria installed successfully"
    else
        echo "ERROR: Hysteria binary not found after installation script"
        echo "Install script exit code: $INSTALL_EXIT"
        echo "Checking common paths:"
        ls -la /usr/local/bin/hysteria 2>/dev/null || echo "  /usr/local/bin/hysteria — not found"
        ls -la /usr/bin/hysteria 2>/dev/null || echo "  /usr/bin/hysteria — not found"
        echo "Checking PATH:"
        echo "  PATH=$PATH"
        which hysteria 2>/dev/null || echo "  which hysteria — not found"
        exit 1
    fi
else
    echo "Done: Hysteria already installed"
fi

mkdir -p /etc/hysteria
echo "Done: Directory /etc/hysteria ready"

echo "Hysteria version:"
hysteria version
`;

function getPortHoppingScript(portRange, mainPort) {
    if (!portRange || !portRange.includes('-')) return '';
    
    const [start, end] = portRange.split('-').map(p => parseInt(p.trim()));
    
    return `
echo "=== [4/5] Setting up port hopping ${start}-${end} -> ${mainPort} ==="

# Clear old rules
iptables -D INPUT -p udp --dport ${start}:${end} -j ACCEPT 2>/dev/null || true
ip6tables -D INPUT -p udp --dport ${start}:${end} -j ACCEPT 2>/dev/null || true
iptables -t nat -D PREROUTING -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
ip6tables -t nat -D PREROUTING -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true

# Clear legacy interface-specific rules
for iface in eth0 eth1 ens3 ens5 enp0s3 eno1; do
    iptables -t nat -D PREROUTING -i $iface -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
    ip6tables -t nat -D PREROUTING -i $iface -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
done

# Open hop range in firewall before redirecting it
iptables -C INPUT -p udp --dport ${start}:${end} -j ACCEPT 2>/dev/null || iptables -I INPUT -p udp --dport ${start}:${end} -j ACCEPT
ip6tables -C INPUT -p udp --dport ${start}:${end} -j ACCEPT 2>/dev/null || ip6tables -I INPUT -p udp --dport ${start}:${end} -j ACCEPT 2>/dev/null || true
echo "Done: INPUT rules added"

# Add new rules (no interface binding)
iptables -t nat -C PREROUTING -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || iptables -t nat -A PREROUTING -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort}
ip6tables -t nat -C PREROUTING -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || ip6tables -t nat -A PREROUTING -p udp --dport ${start}:${end} -j REDIRECT --to-port ${mainPort} 2>/dev/null || true
echo "Done: iptables NAT rules added"

# Open ports in firewall (ufw)
if command -v ufw &> /dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow ${start}:${end}/udp 2>/dev/null || true
    echo "Done: UFW rules added"
fi

# Save rules
if command -v netfilter-persistent &> /dev/null; then
    netfilter-persistent save 2>/dev/null
    echo "Done: Rules saved with netfilter-persistent"
elif [ -f /etc/debian_version ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y netfilter-persistent 2>/dev/null || true
    netfilter-persistent save 2>/dev/null || true
elif command -v iptables-save &> /dev/null; then
    mkdir -p /etc/iptables
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
    ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
    echo "Done: Rules saved with iptables-save"
fi

echo "Done: Port hopping configured: ${start}-${end} -> ${mainPort}"
`;
}

const SELF_SIGNED_CERT_SCRIPT = `
echo "=== [2/5] Generating self-signed certificate ==="

if ! command -v openssl &> /dev/null; then
    echo "Installing openssl..."
    apt-get update && apt-get install -y openssl
fi

echo "Checking existing certificates..."
ls -la /etc/hysteria/*.pem 2>/dev/null || echo "No existing cert files"

CERT_VALID=0
if [ -f /etc/hysteria/cert.pem ] && [ -s /etc/hysteria/cert.pem ] && [ -f /etc/hysteria/key.pem ] && [ -s /etc/hysteria/key.pem ]; then
    if openssl x509 -in /etc/hysteria/cert.pem -noout 2>/dev/null; then
        echo "Done: Valid certificate already exists"
        CERT_VALID=1
        openssl x509 -in /etc/hysteria/cert.pem -noout -subject -dates
    else
        echo "Warning: Certificate file exists but is invalid, regenerating..."
    fi
fi

if [ "$CERT_VALID" = "0" ]; then
    echo "Generating new certificate..."
    
    rm -f /etc/hysteria/cert.pem /etc/hysteria/key.pem /tmp/ecparam.pem
    mkdir -p /etc/hysteria
    
    echo "Step 1: Generating EC parameters..."
    openssl ecparam -name prime256v1 -out /tmp/ecparam.pem
    if [ ! -f /tmp/ecparam.pem ]; then
        echo "Error: Failed to create EC parameters"
        exit 1
    fi
    echo "Done: EC parameters created"
    
    echo "Step 2: Generating certificate..."
    openssl req -x509 -nodes -newkey ec:/tmp/ecparam.pem \\
        -keyout /etc/hysteria/key.pem \\
        -out /etc/hysteria/cert.pem \\
        -subj "/CN=bing.com" \\
        -days 36500 2>&1
    
    if [ ! -f /etc/hysteria/cert.pem ] || [ ! -s /etc/hysteria/cert.pem ]; then
        echo "Error: Certificate file not created or empty!"
        echo "Trying alternative method with RSA..."
        
        openssl req -x509 -nodes -newkey rsa:2048 \\
            -keyout /etc/hysteria/key.pem \\
            -out /etc/hysteria/cert.pem \\
            -subj "/CN=bing.com" \\
            -days 36500 2>&1
    fi
    
    if [ ! -f /etc/hysteria/key.pem ] || [ ! -s /etc/hysteria/key.pem ]; then
        echo "Error: Key file not created or empty!"
        exit 1
    fi
    
    # Set correct ownership for hysteria user (if exists)
    if id "hysteria" &>/dev/null; then
        chown hysteria:hysteria /etc/hysteria/key.pem /etc/hysteria/cert.pem
        echo "Done: Ownership set to hysteria:hysteria"
    fi
    chmod 600 /etc/hysteria/key.pem
    chmod 644 /etc/hysteria/cert.pem
    rm -f /tmp/ecparam.pem
    
    echo "Step 3: Verifying certificate..."
    if openssl x509 -in /etc/hysteria/cert.pem -noout 2>/dev/null; then
        echo "Done: Certificate generated successfully!"
        openssl x509 -in /etc/hysteria/cert.pem -noout -subject -dates
        ls -la /etc/hysteria/*.pem
    else
        echo "Error: Certificate verification failed!"
        cat /etc/hysteria/cert.pem
        exit 1
    fi
fi
`;

function connectSSH(node) {
    return require('./nodeSetupIdentity').connectMaintenanceSSH(node);
}

function execSSH(conn, command, { stdin, timeoutMs, [setupMarkers]: markers } = {}) {
    return new Promise((resolve, reject) => {
        const guarded = typeof conn.sendStdin === 'function';
        const deadline = timeoutMs ? performance.now() + timeoutMs : Infinity;
        let settled = false;
        let stream;
        let writer;
        let inputEnded = stdin === undefined;
        let timer;
        const finish = (callback, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(timer);
            writer?.cancel();
            callback(value);
        };
        const fail = error => {
            if (settled) return;
            finish(reject, error);
            discardLateExecStream(stream, guarded);
        };
        const canDispatch = () => !settled && performance.now() < deadline;
        if (timeoutMs) timer = setTimeout(() => fail(new Error('SSH command timed out')), timeoutMs);
        try {
            conn.exec(command, (err, stream) => {
                if (settled) return discardLateExecStream(stream, guarded);
                if (err) return finish(reject, err);
                onChannel(stream);
            }, canDispatch);
        } catch (error) {
            fail(error);
        }

        function onChannel(channel) {
            stream = channel;
            
            let stdout = '';
            let stderr = '';
            
            stream.on('close', (code) => {
                const output = (markers ? markers.output(stdout) : stdout) + (stderr ? '\n[STDERR]:\n' + stderr : '');
                
                if (code === 0 && inputEnded) {
                    finish(resolve, { success: true, output, code });
                } else {
                    finish(resolve, { success: false, output, code, error: code === 0 ? 'SSH stdin incomplete' : `Exit code: ${code}` });
                }
            });
            
            stream.on('data', data => {
                const text = data.toString();
                stdout += text;
                if (!settled) markers?.push(text);
            });
            stream.stderr.on('data', (data) => { stderr += data.toString(); });
            if (stdin !== undefined || timeoutMs) {
                stream.on('error', fail);
                stream.stderr.on('error', fail);
            }
            if (stdin !== undefined) {
                const onComplete = () => { inputEnded = true; };
                if (guarded) void conn.sendStdin(stream, stdin, canDispatch, onComplete).catch(fail);
                else {
                    writer = writeExecStdin(stream, stdin, { onComplete, onError: fail });
                    if (settled) writer.cancel();
                }
            }
        }
    });
}

function resolveNodeServiceCandidates(node) {
    if (!node || node.type === 'virtual') return [];
    if (node.type === 'xray') return ['xray'];
    return ['hysteria-server', 'hysteria'];
}

function hasSshCredentials(node) {
    return !!(node?.ssh?.password || node?.ssh?.privateKey);
}

function serviceExistsCommand(serviceName) {
    return `systemctl list-unit-files ${serviceName}.service --no-legend 2>/dev/null | grep -q . || systemctl status ${serviceName} >/dev/null 2>&1`;
}

async function runRuntimeServiceCommand(node, action, buildCommand) {
    const candidates = resolveNodeServiceCandidates(node);
    if (candidates.length === 0) {
        return { success: true, attempted: false, reason: 'virtual node' };
    }

    if (!hasSshCredentials(node)) {
        return { success: false, attempted: false, reason: 'SSH credentials not configured' };
    }

    let conn;
    const failures = [];
    const redact = node.type === 'xray' ? require('./vlessServerConfig').redactVlessDiagnostics : value => value;
    try {
        conn = await connectSSH(node);

        for (const service of candidates) {
            const command = buildCommand(service);
            const result = await execSSH(conn, command);
            const output = redact((result.output || '').trim());
            const missing = result.code === 3 || output.includes(`SERVICE_MISSING ${service}`);

            if (missing && candidates.length > 1) {
                failures.push({ service, output, error: 'Service not found' });
                continue;
            }

            if (result.success) {
                return { success: true, attempted: true, action, service, output };
            }

            failures.push({
                service,
                output,
                error: redact(result.error) || `${action} failed`,
            });
        }
    } catch (error) {
        failures.push({ error: redact(error.message) });
    } finally {
        if (conn) conn.end();
    }

    const last = failures[failures.length - 1] || {};
    return {
        success: false,
        attempted: true,
        action,
        service: last.service || candidates[candidates.length - 1],
        output: last.output || '',
        error: last.error || `${action} failed`,
        failures,
    };
}

async function stopNodeRuntime(node) {
    return runRuntimeServiceCommand(node, 'stop', service => `
${serviceExistsCommand(service)} || { echo "SERVICE_MISSING ${service}"; exit 3; }
systemctl stop ${service} 2>&1 || true
systemctl disable ${service} 2>&1 || true
sleep 1
STATE="$(systemctl is-active ${service} 2>/dev/null || true)"
echo "STATE:$STATE"
[ "$STATE" != "active" ]
`);
}

async function startNodeRuntime(node) {
    return runRuntimeServiceCommand(node, 'start', service => `
${serviceExistsCommand(service)} || { echo "SERVICE_MISSING ${service}"; exit 3; }
systemctl daemon-reload 2>&1 || true
systemctl enable ${service} 2>&1
systemctl restart ${service} 2>&1
sleep 2
STATE="$(systemctl is-active ${service} 2>/dev/null || true)"
echo "STATE:$STATE"
[ "$STATE" = "active" ]
`);
}

function uploadFile(conn, content, remotePath) {
    return new Promise((resolve, reject) => {
        conn.sftp((err, sftp) => {
            if (err) return reject(err);
            
            writeSetupSftpFile(sftp, remotePath, content).then(resolve, reject);
        });
    });
}

/**
 * Execute a user-defined init script on the remote node via SSH.
 * Non-fatal: failures are logged but do not abort the main setup.
 * Injects NODE_IP, NODE_NAME, NODE_TYPE, NODE_DOMAIN as env variables.
 *
 * @param {Object} conn - Active SSH connection
 * @param {Object} node - Node document
 * @param {Function} log - Logging function from the parent setup context
 * @param {Array} logs - Log accumulator from the parent setup context
 */
async function runInitScript(conn, node, log, logs, { includeOutput = true } = {}) {
    const script = (node.initScript || '').trim();
    if (!script) return;

    log('=== Running user init script ===');

    // Single-quote escaping for bash: replace ' with '\'' (end quote, escaped quote, start quote)
    const sq = (v) => "'" + String(v || '').replace(/'/g, "'\\''") + "'";

    const envPrefix = [
        `export NODE_IP=${sq(node.ip)}`,
        `export NODE_NAME=${sq(node.name)}`,
        `export NODE_TYPE=${sq(node.type || 'hysteria')}`,
        `export NODE_DOMAIN=${sq(node.domain)}`,
    ].join('\n');

    const wrappedScript = `#!/bin/bash\nset +e\n${envPrefix}\n\n${script}`;

    try {
        const result = await execSSH(conn, wrappedScript);
        if (includeOutput && result.output) logs.push(result.output);

        if (result.success) {
            log('Init script completed successfully');
        } else {
            log(`Init script exited with code ${result.code} (non-fatal, continuing setup)`);
        }
    } catch (err) {
        if (err instanceof NodeSetupIdentityError) throw err;
        log(`Init script error${includeOutput ? `: ${err.message}` : ''} (non-fatal, continuing setup)`);
    }
}

function setupNode(node, options = {}) {
    return withSetupIdentity(node, () => setupNodeLocked(node, options));
}

async function setupNodeLocked(node, options) {
    const { installHysteria = true, setupPortHopping = true, restartService = true, progress, confirmServiceStart } = options;
    const report = setupCommandLog(progress);
    progress?.plan(['snapshot', 'ssh-connect', 'identity', ...(installHysteria ? ['core-install'] : []),
        'node-config', ...(restartService ? ['service-start'] : []), 'finish']);
    
    const logs = [];
    const log = (msg) => {
        const line = `[${new Date().toISOString()}] ${msg}`;
        logs.push(line);
        logger.info(`[NodeSetup] ${msg}`);
    };
    
    log(`Starting setup for ${node.name} (${node.ip})`);
    
    // Get settings for auth insecure option
    const settings = await Settings.get();
    const authInsecure = settings?.nodeAuth?.insecure ?? true;
    
    const authUrl = `${config.BASE_URL}/api/auth`;
    log(`Auth URL: ${authUrl} (insecure: ${authInsecure})`);
    
    let conn;
    
    try {
        progress?.advance('ssh-connect', node.name);
        log('Connecting via SSH...');
        conn = await connectReportedSetupSSH(node, progress, report);
        log('SSH connected');

        const initMainWrite = (node.initScript || '').trim() ? await beginSetupMainWrite(node) : null;
        progress?.advance(installHysteria ? 'core-install' : 'node-config', node.name);
        await runInitScript(conn, node, log, logs, { includeOutput: !initMainWrite });

        if (installHysteria) {
            log('Running system diagnostics and installing Hysteria...');
            const markers = report && setupMarkerReader([hysteriaInstallMarker], report);
            const installResult = await execSSH(conn, hysteriaInstallScript(markers), { [setupMarkers]: markers });
            logs.push(installResult.output);
            
            if (!installResult.success) {
                log(`ERROR: Installation script failed (exit code: ${installResult.code})`);
                log('Last output lines:');
                const lastLines = (installResult.output || '').split('\n').slice(-10).join('\n');
                log(lastLines);
                throw new Error(`Hysteria installation failed (exit code ${installResult.code}): ${installResult.error}`);
            }
            report?.('core-hysteria-ready');
            log('System diagnostics passed, Hysteria installed');
        }
        
        if (installHysteria) progress?.advance('node-config', node.name);
        report?.('node-config-begin');
        // Determine TLS mode: same-VPS (copy panel certs), ACME, or self-signed
        // Use improved detection: checks domain match, localhost, and PANEL_IP env
        report?.('node-tls-begin');
        const isSameVpsSetup = isSameVpsAsPanel(node);
        let useTlsFiles = false;
        
        if (isSameVpsSetup) {
            // Same server as panel - try to copy panel's certificates
            log(`Same-VPS setup detected (node IP: ${node.ip}, panel domain: ${config.PANEL_DOMAIN})`);
            log('Attempting to copy panel certificates to node...');
            
            const panelCerts = getPanelCertificates(config.PANEL_DOMAIN);
            
            if (panelCerts) {
                // Upload certificates to node
                await uploadFile(conn, panelCerts.cert, '/etc/hysteria/cert.pem');
                await uploadFile(conn, panelCerts.key, '/etc/hysteria/key.pem');
                
                // Set correct permissions
                await execSSH(conn, `
chmod 644 /etc/hysteria/cert.pem
chmod 600 /etc/hysteria/key.pem
if id "hysteria" &>/dev/null; then
    chown hysteria:hysteria /etc/hysteria/cert.pem /etc/hysteria/key.pem
fi
echo "Done: Panel certificates copied to node"
ls -la /etc/hysteria/*.pem
                `);
                
                log('Panel certificates copied successfully');
                useTlsFiles = true;
            } else {
                log('Warning: Could not read panel certificates, falling back to self-signed');
                const certResult = await execSSH(conn, SELF_SIGNED_CERT_SCRIPT);
                logs.push(certResult.output);
                if (certResult.success) report?.('node-tls-ready');
                useTlsFiles = true;
            }
            
        } else if (!node.domain) {
            // No domain and not same VPS - use self-signed certificate
            log('No domain specified, generating self-signed certificate...');
            const certResult = await execSSH(conn, SELF_SIGNED_CERT_SCRIPT);
            logs.push(certResult.output);
            
            if (!certResult.success) {
                throw new Error(`Certificate generation failed: ${certResult.error}`);
            }
            report?.('node-tls-ready');
            log('Certificate ready (self-signed)');
            useTlsFiles = true;
            
        } else {
            // Different domain on different VPS - use ACME
            log(`Domain detected (${node.domain}), ACME will be used`);
            log('⚠️  WARNING: If this node is on the same VPS as the panel, ACME may fail!');
            log('⚠️  Port 80 is used by the panel for its own ACME challenges.');
            log('⚠️  Consider using the panel domain or no domain (self-signed) for same-VPS setup.');
            log('Opening port 80 for ACME HTTP-01 challenge...');
            
            const acmeSetup = await execSSH(conn, `
echo "=== Setting up for ACME ==="

mkdir -p /etc/hysteria/acme
chmod 777 /etc/hysteria/acme
chmod 755 /etc/hysteria
echo "Done: ACME directory created with correct permissions"

ls -la /etc/hysteria/

if command -v iptables &> /dev/null; then
    iptables -I INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || true
    iptables -I INPUT -p udp --dport 80 -j ACCEPT 2>/dev/null || true
    echo "Done: Port 80 opened in iptables"
fi

if command -v ufw &> /dev/null && ufw status | grep -q "active"; then
    ufw allow 80/tcp 2>/dev/null || true
    ufw allow 80/udp 2>/dev/null || true
    echo "Done: Port 80 opened in ufw"
fi

${IPTABLES_SAVE_SNIPPET}

if ss -tlnp | grep -q ':80 '; then
    echo "⚠️  Warning: Port 80 is already in use (likely by the panel):"
    ss -tlnp | grep ':80 '
    echo "ACME challenge will likely fail if panel is on the same server!"
else
    echo "Done: Port 80 is free"
fi

echo "Done: ACME preparation complete"
echo "Note: Make sure DNS for ${node.domain} points to this server's IP!"
            `);
            logs.push(acmeSetup.output);
            log('ACME preparation done');
        }
        
        log('Uploading config...');
        const hysteriaConfig = configGenerator.generateNodeConfig(node, authUrl, { authInsecure, useTlsFiles });
        await uploadFile(conn, hysteriaConfig, '/etc/hysteria/config.yaml');
        await grantConfigAccess('/etc/hysteria/config.yaml', command => execSSH(conn, command, { timeoutMs: 10000 }));
        report?.('node-config-ready');
        log('Config uploaded to /etc/hysteria/config.yaml');
        logs.push('--- Config content ---');
        logs.push(hysteriaConfig);
        logs.push('--- End config ---');
        
        if (setupPortHopping && node.portRange) {
            if (isSameVpsAsPanel(node)) {
                log('Skipping port hopping for self-hosted node (incompatible with Docker networking)');
            } else {
                log(`Setting up port hopping (${node.portRange})...`);
                const portHoppingScript = getPortHoppingScript(node.portRange, node.port || 443);
                if (portHoppingScript) {
                    const hopResult = await execSSH(conn, portHoppingScript);
                    logs.push(hopResult.output);

                    if (!hopResult.success) {
                        log(`Port hopping setup warning: ${hopResult.error}`);
                    } else {
                        log('Port hopping configured');
                    }
                }
            }
        }
        
        const statsPort = node.statsPort || 9999;
        const mainPort = node.port || 443;
        log(`Opening firewall ports (${mainPort}, ${statsPort})...`);
        report?.('node-firewall-attempt');
        const firewallResult = await execSSH(conn, `
echo "=== [5/6] Opening firewall ports ==="

if command -v iptables &> /dev/null; then
    iptables -I INPUT -p tcp --dport ${mainPort} -j ACCEPT 2>/dev/null || true
    iptables -I INPUT -p udp --dport ${mainPort} -j ACCEPT 2>/dev/null || true
    iptables -I INPUT -p tcp --dport ${statsPort} -j ACCEPT 2>/dev/null || true
    echo "Done: Ports ${mainPort}, ${statsPort} opened in iptables"
fi

if command -v ufw &> /dev/null && ufw status | grep -q "active"; then
    ufw allow ${mainPort}/tcp 2>/dev/null || true
    ufw allow ${mainPort}/udp 2>/dev/null || true
    ufw allow ${statsPort}/tcp 2>/dev/null || true
    echo "Done: Ports ${mainPort}, ${statsPort} opened in ufw"
fi

${IPTABLES_SAVE_SNIPPET}

echo "Done: Firewall configured"
        `);
        logs.push(firewallResult.output);
        log('Firewall ports opened');
        
        let serviceStartConfirmed = false;
        if (restartService) {
            progress?.advance('service-start', node.name);
            log('Restarting Hysteria service...');
            const markers = (report || confirmServiceStart) && setupMarkerReader(['service-start-ready']);
            report?.('service-start-begin');
            const restartResult = await execSSH(conn, `
echo "=== [6/6] Restarting Hysteria service ==="
systemctl enable hysteria-server 2>/dev/null || true
systemctl restart hysteria-server
${markers ? 'cc_setup_restart_status=$?\n' : ''}sleep 3
echo "Service status:"
systemctl status hysteria-server --no-pager -l ${markers ? `&& {
    if [ "$cc_setup_restart_status" -eq 0 ]; then ${printSetupMarker('service-start-ready')}; fi
} ` : ''}|| true
echo ""
echo "Journal logs (last 20 lines):"
journalctl -u hysteria-server -n 20 --no-pager || true
            `, { [setupMarkers]: markers });
            logs.push(restartResult.output);
            
            if (!restartResult.success) {
                log(`Service restart warning: ${restartResult.error}`);
            } else {
                // The legacy script can exit zero even if restart/status failed.
                serviceStartConfirmed = markers?.complete() === true;
                if (serviceStartConfirmed) report?.('service-start-ready');
                log('Service restarted');
            }
        }
        
        log('Setup completed successfully!');

        if (node.initScript) {
            await Settings.update({ lastInitScript: node.initScript }).catch(() => {});
        }

        return { success: true, logs, useTlsFiles, ...(confirmServiceStart && { serviceStartConfirmed }) };
        
    } catch (error) {
        if (error instanceof NodeSetupIdentityError || error?.code === MARK_UNCONFIRMED) throw error;
        log(`Error: ${error.message}`);
        return { success: false, error: error.message, logs, useTlsFiles: false };
    }
}

async function checkNodeStatus(node) {
    try {
        const conn = await connectSSH(node);
        
        try {
            const result = await execSSH(conn, 'systemctl is-active hysteria-server');
            return result.output.trim() === 'active' ? 'online' : 'offline';
        } finally {
            conn.end();
        }
    } catch (error) {
        return 'error';
    }
}

async function getNodeLogs(node, lines = 50) {
    try {
        const conn = await connectSSH(node);
        
        try {
            const result = await execSSH(conn, `journalctl -u hysteria-server -n ${lines} --no-pager`);
            return { success: true, logs: result.output };
        } finally {
            conn.end();
        }
    } catch (error) {
        return { success: false, error: error.message };
    }
}

// ==================== XRAY SETUP ====================

const xrayInstallMarkers = ['core-xray-fetch-installer', 'core-xray-run-installer'];
const xrayAlreadyInstalled = 'core-xray-already-installed';
const xrayInstallScript = (needsPython, observe, protectedMain) => `#!/bin/bash

echo "=== [1/4] Installing Xray-core ==="
echo "Checking system..."
echo "OS: $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d'"' -f2 || uname -a)"
echo "Arch: $(uname -m)"

${protectedMain ? `# Install the protected publisher prerequisites before any MAIN work.
check_python() { /usr/bin/python3 -IB -c 'import fcntl,hashlib,json,lzma,select,zlib'; }
if ! command -v curl &> /dev/null || ! check_python 2>/dev/null; then
    if command -v apt-get &> /dev/null; then apt-get update && apt-get install -y curl python3 || exit 1
    elif command -v yum &> /dev/null; then yum install -y curl python3 || exit 1
    else apk add curl python3 || exit 1; fi
    check_python 2>/dev/null || exit 1
fi` : `${needsPython ? `# Keep Python prerequisites in the existing Debian package step.
if command -v apt-get &> /dev/null; then
    check_python() { /usr/bin/python3 -IB -c 'import lzma,hashlib,json,select'; }
    if ! command -v curl &> /dev/null ||
        [ "$(dpkg-query -W -f='\${db:Status-Status}' python3 2>/dev/null)" != installed ] ||
        ! check_python 2>/dev/null; then
        apt-get update && apt-get install -y curl python3 || exit 1
    fi
    check_python 2>/dev/null || { echo 'ERROR: Python standard library is unavailable'; exit 1; }
el` : ''}if ! command -v curl &> /dev/null; then
    echo "curl not found, installing..."
    apt-get update && apt-get install -y curl || yum install -y curl || apk add curl
fi`}

if ! command -v xray &> /dev/null; then
    echo "Xray not found. Installing via official script..."
${observe ? `    ${printSetupMarker(xrayInstallMarkers[0])}\n` : ''}    curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o /tmp/xray-install.sh
    chmod +x /tmp/xray-install.sh
${observe ? `    ${printSetupMarker(xrayInstallMarkers[1])}\n` : ''}    bash /tmp/xray-install.sh install 2>&1
    INSTALL_EXIT=$?
    rm -f /tmp/xray-install.sh
    if [ $INSTALL_EXIT -ne 0 ]; then
        echo "ERROR: Xray installation script exited with code $INSTALL_EXIT"
        exit 1
    fi
    # Verify installation
    if ! command -v xray &> /dev/null; then
        echo "ERROR: xray command not found after installation"
        exit 1
    fi
    echo "Done: Xray installed ($(xray version | head -1))"
else
${observe ? `    ${printSetupMarker(xrayAlreadyInstalled)}\n` : ''}    echo "Done: Xray already installed ($(xray version | head -1))"
fi

mkdir -p /usr/local/etc/xray
echo "Done: Directory /usr/local/etc/xray ready"

${TCP_BBR_SNIPPET}
`;

function installedXrayIs2611(output) {
    // execSSH appends stderr separately. Only the installer's own stdout completion line counts.
    if (typeof output !== 'string') return false;
    const [stdout] = output.split('\n[STDERR]:\n', 1);
    const markers = stdout.split(/\r?\n/).filter(line => /^Done: Xray (?:already )?installed\b/.test(line));
    return markers.length === 1 && /^Done: Xray (?:already )?installed \(Xray 26\.11\.\d{1,4}(?: \([ -~]*\))?\)$/.test(markers[0]);
}

// ACME (acme.sh) setup for tlsSource='acme': issue LE cert for `domain` via
// HTTP-01 standalone, install to /usr/local/etc/xray/{cert,key}.pem, register
// acme.sh cron for autonomous renewal. Inputs sanitized at the call-site.
function buildAcmeSetupScript({ domain, email, nodeIp, gid }) {
    const safe = (raw, allowed, max) => String(raw || '').replace(allowed, '').slice(0, max);
    const d = safe(domain, /[^A-Za-z0-9.\-]/g, 253);
    const e = safe(email, /[^A-Za-z0-9.\-_+@]/g, 254);
    const ip = safe(nodeIp, /[^A-Za-z0-9.:]/g, 45);
    if (!d) throw new Error('buildAcmeSetupScript: domain is required');
    if (!e) throw new Error('buildAcmeSetupScript: email is required');
    const reloadCommand = `${xraySetupRuntime.tlsFileHelpers(gid)}
secure_tls_file /usr/local/etc/xray/key.pem && secure_tls_file /usr/local/etc/xray/cert.pem &&
if [ "\${CELERITY_XRAY_SETUP:-}" != 1 ]; then systemctl reload xray.service || systemctl restart xray.service; fi`;

    return xraySetupRuntime.bash(`
set -e
umask 077
DOMAIN="${d}"
EMAIL="${e}"
NODE_IP="${ip}"
CERT_PATH=/usr/local/etc/xray/cert.pem
KEY_PATH=/usr/local/etc/xray/key.pem

echo "=== ACME setup for \${DOMAIN} ==="

# Pre-flight 1: domain must resolve (warn on mismatch, fail on no resolution).
RESOLVED=$(getent hosts "\${DOMAIN}" 2>/dev/null | awk '{print $1; exit}' || true)
if [ -z "\${RESOLVED}" ]; then
    echo "ERROR: DNS resolution failed for \${DOMAIN}. Set an A record pointing to \${NODE_IP} before retrying."
    exit 11
fi
if [ "\${RESOLVED}" != "\${NODE_IP}" ] && [ -n "\${NODE_IP}" ]; then
    echo "WARN: \${DOMAIN} resolves to \${RESOLVED}, expected \${NODE_IP}. Continuing — anycast/CDN may legitimately differ."
fi

# Pre-flight 2: port 80 must be free for HTTP-01 standalone.
if ss -tlnH 'sport = :80' 2>/dev/null | grep -q LISTEN; then
    echo "ERROR: Port 80 is busy on the node. Stop the listener (nginx/apache/caddy/etc.) and retry."
    ss -tlnp 'sport = :80' 2>/dev/null || true
    exit 12
fi

if [ ! -f "\${HOME}/.acme.sh/acme.sh" ]; then
    echo "Installing acme.sh..."
    if ! command -v curl &> /dev/null; then
        apt-get update && apt-get install -y curl || yum install -y curl || apk add --no-cache curl
    fi
    curl -fsSL https://get.acme.sh | sh -s email="\${EMAIL}" >/dev/null 2>&1 || {
        echo "ERROR: acme.sh installer failed."
        exit 13
    }
fi
ACME="\${HOME}/.acme.sh/acme.sh"

# Pin CA to LE (acme.sh default has flipped between ZeroSSL and LE).
"\${ACME}" --set-default-ca --server letsencrypt >/dev/null 2>&1 || true

# Skip --issue if cert already present; renewals run via acme.sh cron.
CERT_FILE="\${HOME}/.acme.sh/\${DOMAIN}_ecc/\${DOMAIN}.cer"
if [ ! -f "\${CERT_FILE}" ]; then
    echo "Issuing LE cert for \${DOMAIN} via HTTP-01 standalone..."
    "\${ACME}" --issue --standalone --server letsencrypt -d "\${DOMAIN}" --keylength ec-256
else
    echo "Existing cert present for \${DOMAIN}; skipping --issue (renewals run via acme.sh cron)."
fi

${xraySetupRuntime.tlsFileHelpers(gid)}
safe_tls_file "$KEY_PATH" && safe_tls_file "$CERT_PATH" || exit 36
for file in "$KEY_PATH" "$CERT_PATH"; do
    if [[ -e "$file" ]]; then secure_tls_file "$file" || exit 36; fi
done
# acme.sh runs this hook immediately and again at renewal. Only renewal
# may reload/restart Xray; setup owns its own optional restart.
CELERITY_XRAY_SETUP=1 "\${ACME}" --install-cert -d "\${DOMAIN}" --ecc \\
    --key-file       "\${KEY_PATH}" \\
    --fullchain-file "\${CERT_PATH}" \\
    --reloadcmd ${xraySetupRuntime.quote(xraySetupRuntime.bash(reloadCommand))}
[[ -s "$KEY_PATH" && -s "$CERT_PATH" ]] || exit 36
secure_tls_file "$KEY_PATH" && secure_tls_file "$CERT_PATH" || exit 36

if crontab -l 2>/dev/null | grep -q '\\.acme\\.sh/acme\\.sh.*--cron'; then
    echo "Done: cert installed; acme.sh cron is active."
else
    echo "WARN: acme.sh cron entry missing — auto-renewal may not run. Re-run 'acme.sh --install-cronjob' on the node."
fi

echo "ACME setup completed for \${DOMAIN}"
`);
}

/**
 * Setup Xray node via SSH:
 * 1. Install xray-core
 * 2. Generate x25519 Reality keys (if security=reality and no keys yet)
 * 3. Upload config.json
 * 4. Open firewall ports
 * 5. Enable and restart xray service
 *
 * @param {Object} node - Node document
 * @param {Object} options - { restartService, exitOnly }
 * @returns {{ success, serviceVerified, logs, realityKeys? }}
 */
function checkedSetupMainMode(node) {
    const mode = require('./protectedMainMode');
    const protectedMain = mode.isProtectedMain(node);
    if (protectedMain && !require('./rebuildMode').isRebuildEnabled()) {
        throw mode.protectedMainError('PROTECTED_MAIN_REBUILD_REQUIRED');
    }
    return protectedMain;
}

function setupXrayNode(node, options = {}) {
    checkedSetupMainMode(node);
    return withSetupIdentity(node, () => setupXrayNodeLocked(node, options));
}

async function setupXrayNodeLocked(node, options) {
    const { restartService = true, exitOnly = false, progress } = options;
    const protectedMain = checkedSetupMainMode(node);
    let mainWritten = null;
    let xrayRestarted = null;
    let mainReceipt;
    let admission;
    let inboundPlan;
    const protectedResult = () => protectedMain ? { mainWritten, xrayRestarted, ...(mainReceipt && { [protectedMainReceipt]: mainReceipt }) } : {};
    const report = setupCommandLog(progress);

    const logs = [];
    const log = (msg) => {
        const line = `[${new Date().toISOString()}] ${msg}`;
        logs.push(line);
        logger.info(`[XraySetup] ${msg}`);
    };

    log(`Starting Xray setup for ${node.name} (${node.ip})${exitOnly ? ' [exit/bridge mode]' : ''}`);

    if (!exitOnly) {
        // Detect port conflict: Xray on the same VPS as the panel (Caddy) using port 443/80
        const sameVps = isSameVpsAsPanel(node);
        const nodePort = node.port || 443;
        if (sameVps && (nodePort === 443 || nodePort === 80)) {
            const msg = `Port conflict detected: Xray port ${nodePort} is already used by the panel (Caddy) on this server. ` +
                `Use a different port (e.g. 8443) for the Xray node. ` +
                `After changing the port, save the node and run Auto Setup again.`;
            log(`ERROR: ${msg}`);
            return { success: false, serviceVerified: false, error: msg, logs, realityKeys: null };
        }

        // ACME on same-VPS is incompatible (port 80 held by panel Caddy).
        const xrayCfgEarly = node?.xray || {};
        if (sameVps && xrayCfgEarly.security === 'tls' && xrayCfgEarly.tlsSource === 'acme') {
            const msg = `tlsSource='acme' is incompatible with same-VPS deployment: ` +
                `port 80 is held by the panel's Caddy and cannot be used for HTTP-01. ` +
                `Switch the node to tlsSource='panel' (panel's LE cert is reused) or move the node to a separate VPS.`;
            log(`ERROR: ${msg}`);
            return { success: false, serviceVerified: false, error: msg, logs, realityKeys: null };
        }

        if (sameVps) {
            log(`Same-VPS setup detected (node port: ${nodePort}, panel domain: ${config.PANEL_DOMAIN})`);
        }
    }

    let conn;
    let generatedKeys = null;
    let protectedCandidate;
    let realityUpdates;
    const prepareReality = () => {
        const xrayCfg = node.xray || {};
        const updates = {};
        if (xrayCfg.security === 'reality') {
            // Generate x25519 keys if not set (locally, no dependency on xray binary)
            if (!xrayCfg.realityPrivateKey) {
                log('Generating x25519 Reality keys...');
                generatedKeys = cryptoService.generateX25519KeysLocal();
                log('Reality keys generated');
                updates['xray.realityPrivateKey'] = generatedKeys.privateKey;
                updates['xray.realityPublicKey'] = generatedKeys.publicKey;
                node.xray = { ...node.xray, realityPrivateKey: generatedKeys.privateKey, realityPublicKey: generatedKeys.publicKey };
            }

            // Generate shortId if not set or only contains empty string
            const currentShortIds = xrayCfg.realityShortIds || [''];
            const hasRealShortId = currentShortIds.some(id => id && id.length > 0);
            if (!hasRealShortId) {
                const shortId = require('crypto').randomBytes(8).toString('hex'); // 16 hex chars
                log('Reality shortId generated');
                updates['xray.realityShortIds'] = ['', shortId]; // empty + random
                node.xray = { ...node.xray, realityShortIds: ['', shortId] };
            }

        }
        return updates;
    };
    const generateSetupConfig = async (generator) => {
        const syncService = require('./syncService');
        // Lazy-load manualKey for nodes using tlsSource==='manual' since the
        // private key is select:false at the schema layer.
        if (typeof syncService.ensureManualKeyLoaded === 'function') {
            await syncService.ensureManualKeyLoaded(node);
        }
        const users = protectedMain
            ? await require('./protectedXrayRoster').readProtectedXrayRoster(node, require('../models/hyUserModel'), admission.verifyRoster)
            : await syncService._getUsersForNode(node);
        try {
            const generationNode = await require('./vlessServerConfig').loadVlessServerKeys(node);
            return { users, configContent: generator.generateXrayConfigWithApi(generationNode, users) };
        } catch (genErr) {
            if (genErr.code === 'PANEL_CERT_UNAVAILABLE' || genErr.code === 'MANUAL_CERT_UNAVAILABLE') {
                const human = genErr.code === 'PANEL_CERT_UNAVAILABLE'
                    ? `Panel certificate is not available on disk yet — issue/renew the panel cert (${config.PANEL_DOMAIN || '<PANEL_DOMAIN unset>'}) and re-run install.`
                    : 'Manual TLS PEM is missing — paste both certificate and private key in the node form before installing.';
                throw new XraySetupError(human);
            }
            throw new XraySetupError('Не удалось сформировать конфигурацию Xray.');
        }
    };
    const { CONFIG_PATH, XraySetupError, checkedExec, seedBridgeMainCommand, prepareAccessCommand, writeConfigCommand,
        selfSignedCommand, restartCommand, protectedSeedBridgeMainCommand, captureConfig, applyMain, admitProtectedMain } = xraySetupRuntime;
    const exec = (command, opts) => execSSH(conn, command, opts);

    try {
        if (protectedMain && node.initScript) {
            throw new XraySetupError('Защищённый Setup не запускает пользовательский init-скрипт: он может изменить MAIN.');
        }
        if (protectedMain) {
            admission = require('./nodeSetupIdentity').protectedSetupAdmission(node);
            if (admission.refusal) throw new XraySetupError(admission.refusal);
            if (!exitOnly) {
                const { inbounds, inbound_tag } = buildAgentConfig(node);
                const tags = inbounds.map(row => row.tag);
                if (new Set(tags).size !== tags.length || tags.some(tag => typeof tag !== 'string' || !tag
                    || /^(?:bridge-conn-|conn-down-|fwd-hop-|cascade-in-)/.test(tag))) {
                    throw new XraySetupError('Защищённый Setup: тег управляемого входа повторяется или зарезервирован для туннеля.');
                }
                inboundPlan = { inbounds, inbound_tag };
            }
        }
        progress?.advance('ssh-connect', node.name);
        log('Connecting via SSH...');
        conn = await connectReportedSetupSSH(node, progress, report, protectedMain);
        log('SSH connected');
        if (protectedMain) {
            await admitProtectedMain(exec, exitOnly);
            if (!exitOnly) {
                realityUpdates = prepareReality();
                protectedCandidate = await generateSetupConfig(configGenerator);
                xraySetupRuntime.validateProtectedCandidate(protectedCandidate.configContent, inboundPlan);
            }
            await admission.beginEffects();
        }

        // Init, bridge seed and the upstream installer can all change MAIN.
        // In exit-only mode none of them proves which bytes were published.
        const mainWrite = await beginSetupMainWrite(node);
        await options.beforeInstall?.();
        progress?.advance('core-install', node.name);
        await runInitScript(conn, node, log, logs, { includeOutput: false });
        report?.('core-xray-prepare');

        if (exitOnly) {
            await (protectedMain ? xraySetupRuntime.checkedProtectedExec : checkedExec)(exec, protectedMain ? protectedSeedBridgeMainCommand : seedBridgeMainCommand, 'Не удалось подготовить начальный профиль Xray для bridge.');
        }

        // Install Xray
        log('Installing Xray-core...');
        const markers = report && setupMarkerReader(xrayInstallMarkers, report, xrayAlreadyInstalled);
        const installOutput = await checkedExec(exec, xrayInstallScript(exitOnly || ['bridge', 'relay'].includes(node.cascadeRole), markers, protectedMain),
            'Не удалось установить Xray-core.', { timeoutMs: 0, usePhaseCodes: false, [setupMarkers]: markers });
        report?.('core-xray-ready');
        log('Xray-core installed');
        if (installedXrayIs2611(installOutput)) {
            log('⚠ Xray 26.11.x: на набирающей стороне REALITY для поля fingerprint поддерживаются только chrome, firefox и safari.');
        }

        progress?.advance('node-config', node.name);
        report?.('node-config-begin');
        const setupGenerator = require('./configGenerator');
        // Pin the installed preimage before any protected access metadata edit.
        const expectedMain = protectedMain ? await captureConfig(exec) : null;
        const prepareAccess = () => (protectedMain ? xraySetupRuntime.checkedProtectedExec : checkedExec)(exec,
            prepareAccessCommand(setupGenerator.generateXraySystemdService(), protectedMain ? { exitOnly, protectedMain } : { exitOnly }),
            'Не удалось подготовить права доступа службы Xray.');

        // Cascade owns the actual config and service activation on exit nodes.
        // Prepare main Xray access for a later deploy without replacing config.
        if (exitOnly) {
            await prepareAccess();
            report?.('node-config-ready');
            log('Exit node setup completed: xray.service config access prepared. Apply a cascade link to deploy the routing profile.');
            return { success: true, serviceVerified: false, logs, realityKeys: null };
        }

        const xrayCfg = node.xray || {};
        const updates = protectedMain ? realityUpdates : prepareReality();
        if (Object.keys(updates).length) {
            const HyNode = require('../models/hyNodeModel');
            await verifySetupIdentity(node);
            await HyNode.updateOne({ _id: node._id }, { $set: updates });
            log('Reality settings saved to database');
        }
        log('Generating Xray config...');
        const inlineTls = xrayCfg.security === 'tls' && ['panel', 'manual'].includes(xrayCfg.tlsSource || 'panel');
        if (inlineTls) report?.('node-tls-begin');
        const { configContent, users } = protectedMain ? protectedCandidate : await generateSetupConfig(setupGenerator);
        const access = await prepareAccess();
        const gid = /^XRAY_GID=(0|[1-9][0-9]{0,9})\n$/.exec(access)?.[1];
        if (!gid || Number(gid) >= 4294967295) throw new XraySetupError('Не удалось подтвердить группу доступа к конфигурации Xray.');

        // Self-signed TLS: openssl is only invoked when explicitly requested.
        // For tlsSource=panel/manual the certificate is inlined into config.json
        // by configGenerator and never written to disk on the remote node.
        if (xrayCfg.security === 'tls' && xrayCfg.tlsSource === 'self-signed') {
            log('Generating self-signed TLS certificate (testing only)...');
            // Strip shell metacharacters from CN (node.sni is admin-only but
            // not strictly validated) and cap at the X.509 64-char CN limit.
            const rawCn = String(node.domain || node.sni || node.ip || 'xray');
            const cn = (rawCn.replace(/[^A-Za-z0-9.\-:]/g, '').slice(0, 64)) || 'xray';
            report?.('node-tls-begin');
            await checkedExec(exec, selfSignedCommand(gid, cn), 'Не удалось подготовить самоподписанный сертификат Xray.');
            report?.('node-tls-ready');
        } else if (xrayCfg.security === 'tls' && xrayCfg.tlsSource === 'acme') {
            const domain = String(node.domain || '').trim();
            const email = (String(xrayCfg.acmeEmail || '').trim()) ||
                          (String(config.ACME_EMAIL || '').trim());
            if (!domain) {
                throw new XraySetupError('tlsSource=acme requires node.domain to be set in the Network section.');
            }
            if (!email) {
                throw new XraySetupError('tlsSource=acme requires acmeEmail (or the panel-wide ACME_EMAIL env var).');
            }
            log(`TLS source: acme — installing acme.sh and issuing LE cert for ${domain}...`);
            const acmeScript = buildAcmeSetupScript({ domain, email, nodeIp: node.ip, gid });
            report?.('node-tls-begin');
            await checkedExec(exec, acmeScript, 'Не удалось настроить сертификат ACME для Xray.', { timeoutMs: 0 });
            report?.('node-tls-ready');
            log('ACME cert installed and auto-renewal cron registered on the node.');
        } else if (xrayCfg.security === 'tls') {
            log(`TLS source: ${xrayCfg.tlsSource || 'panel'} — certificate inlined in config.json (no on-node openssl)`);
        }

        // Stream bytes into a private same-filesystem stage; publish config.json
        // only once the complete upload and private permissions are in place.
        if (!protectedMain) {
            const cardWrite = await require('./classicCardMainOwnership').prepareCardMain({ node, base: JSON.parse(configContent) });
            await checkedExec(exec, writeConfigCommand(gid, Buffer.byteLength(configContent)),
                'Не удалось безопасно записать config.json для Xray.', { stdin: configContent });
            // No extra agent stop/restart here. An existing writer may still
            // flush; a later checked Sync can settle the retained union.
            if (!cardWrite?.needsReadback) await cardWrite?.confirm?.();
            await confirmMainWrite(mainWrite, node._id, configContent, 'publication');
            if (inlineTls) report?.('node-tls-ready');
            report?.('node-config-ready');
            log(`Config uploaded to ${CONFIG_PATH} (${users.length} users)`);
        }

        // Collect all client-facing ports: main inbound + extra inbounds.
        // apiPort is local-only (127.0.0.1) and does not need a firewall rule.
        const mainPort = node.port || 443;
        const apiPort = (node.xray || {}).apiPort || 61000;
        const extraPorts = ((node.xray || {}).extraInbounds || [])
            .map(i => parseInt(i.port, 10))
            .filter(p => Number.isInteger(p) && p > 0 && p < 65536 && p !== mainPort);
        const allPorts = [mainPort, ...extraPorts];

        log(`Opening firewall ports (${allPorts.join(', ')}, api:${apiPort})...`);
        const portRules = allPorts.map(p => `
    iptables -I INPUT -p tcp --dport ${p} -j ACCEPT 2>/dev/null || true
    iptables -I INPUT -p udp --dport ${p} -j ACCEPT 2>/dev/null || true`).join('');
        const ufwRules = allPorts.map(p => `
    ufw allow ${p}/tcp 2>/dev/null || true
    ufw allow ${p}/udp 2>/dev/null || true`).join('');

        report?.('node-firewall-attempt');
        await execSSH(conn, `
echo "=== Opening firewall ports ==="
if command -v iptables &> /dev/null; then${portRules}
    echo "Done: iptables rules added"
fi
if command -v ufw &> /dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then${ufwRules}
    echo "Done: UFW rules added"
fi
${IPTABLES_SAVE_SNIPPET}
echo "Done: Firewall configured"
        `);
        log('Firewall configured');

        if (protectedMain) {
            await admission.verifyRoster();
            const status = await applyMain(exec, gid, configContent, expectedMain, Boolean(restartService), inboundPlan, admission.retain);
            mainReceipt = status.receipt;
            mainWritten = status.written;
            xrayRestarted = status.restarted;
            if (mainWritten) {
                await confirmMainWrite(mainWrite, node._id, configContent, 'publication');
                if (inlineTls) report?.('node-tls-ready');
                report?.('node-config-ready');
                log(`Config uploaded to ${CONFIG_PATH}`);
            }
            if (restartService && mainWritten) {
                progress?.advance('service-start', node.name);
                report?.('service-start-begin');
                if (xrayRestarted) report?.('service-start-ready');
            }
            if (status.error) throw new XraySetupError(status.error);
        } else if (restartService) {
            progress?.advance('service-start', node.name);
            log('Перезапуск и проверка xray.service…');
            report?.('service-start-begin');
            await checkedExec(exec, restartCommand, 'Не удалось подтвердить запуск и состояние xray.service.');
            report?.('service-start-ready');
            log('xray.service работает; новых перезапусков за время проверки не обнаружено.');
        } else {
            log('Конфигурация Xray подготовлена без перезапуска; состояние службы не проверялось.');
        }

        log('Xray installation and configuration steps finished');

        if (node.initScript) {
            await Settings.update({ lastInitScript: node.initScript }).catch(() => {});
        }

        return { success: true, serviceVerified: Boolean(restartService), logs, realityKeys: generatedKeys, ...protectedResult() };

    } catch (error) {
        if (error instanceof NodeSetupIdentityError || error?.code === MARK_UNCONFIRMED) throw error;
        const message = error instanceof XraySetupError || (protectedMain && error?.code === 'PROTECTED_MAIN_SETUP_NAME_COLLISION')
            ? error.message : 'Не удалось завершить настройку Xray. Проверьте SSH и настройки ноды.';
        log(`Error: ${message}`);
        return { success: false, serviceVerified: false, error: message, logs, realityKeys: generatedKeys, ...protectedResult() };
    }
}

/**
 * Check Xray service status via SSH
 */
async function checkXrayNodeStatus(node) {
    try {
        const conn = await connectSSH(node);
        try {
            const result = await execSSH(conn, 'systemctl is-active xray');
            return result.output.trim() === 'active' ? 'online' : 'offline';
        } finally {
            conn.end();
        }
    } catch (error) {
        return 'error';
    }
}

/**
 * Get Xray node logs via SSH
 */
async function getXrayNodeLogs(node, lines = 50) {
    const { redactVlessDiagnostics } = require('./vlessServerConfig');
    try {
        const conn = await connectSSH(node);
        try {
            const result = await execSSH(conn, `journalctl -u xray -n ${lines} --no-pager`);
            return { success: true, logs: redactVlessDiagnostics(result.output) };
        } finally {
            conn.end();
        }
    } catch (error) {
        return { success: false, error: redactVlessDiagnostics(error.message) };
    }
}

// ==================== CC AGENT SETUP ====================

/**
 * Generate a secure random token for the CC Agent
 */
function generateAgentToken() {
    return require('crypto').randomBytes(32).toString('hex');
}

/**
 * Ensure the Xray node has a persisted agent token in MongoDB.
 * MongoDB remains the source of truth; the installer only consumes the saved token.
 *
 * @param {Object} node - Node document
 * @returns {{ node: Object, token: string, created: boolean }}
 */
async function ensureXrayAgentToken(node) {
    if (node.type !== 'xray') {
        throw new Error(`Node ${node.name} is not an Xray node`);
    }

    const existingToken = (node.xray || {}).agentToken;
    if (existingToken) {
        return { node, token: existingToken, created: false };
    }

    const HyNode = require('../models/hyNodeModel');
    const generatedToken = generateAgentToken();

    const updatedNode = await HyNode.findOneAndUpdate(
        {
            _id: node._id,
            $or: [
                { 'xray.agentToken': { $exists: false } },
                { 'xray.agentToken': '' },
            ],
        },
        { $set: { 'xray.agentToken': generatedToken } },
        { new: true }
    );

    const freshNode = updatedNode || await HyNode.findById(node._id);
    const token = freshNode?.xray?.agentToken || '';

    if (!token) {
        throw new Error(`Could not persist agent token for node ${node.name}`);
    }

    return {
        node: freshNode,
        token,
        created: !!updatedNode,
    };
}

/**
 * Install and configure cc-agent on an Xray node via SSH.
 *
 * Flow:
 *  1. Install the explicitly configured MAIN kit, or use the original GitHub download
 *  2. Write /etc/cc-agent/config.json with token + TLS settings
 *  3. If TLS: generate self-signed cert with openssl
 *  4. Open port in firewall for the panel source or local Docker networks
 *  5. Install & start cc-agent.service
 *
 * @param {Object} conn  - Active ssh2 connection
 * @param {Object} node  - Node document
 * @param {string} token - Pre-generated agent token
 * @param {string} panelSource - Panel firewall source (IP/host hint for remote nodes)
 * @param {boolean} sameVps - Whether the node is on the same VPS as the panel
 * @param {Function} log - Logging callback
 * @returns {{ success, agentVersion }}
 */
async function installCCAgent(node, token, panelSource, sameVps, log, nodeLock) {
    const { withClassicAgentWriter } = require('./rebuildLocks');
    return withClassicAgentWriter(node._id, async () => {
        let kit;
        try { kit = await offlineAgentKit.loadSelectedKit(); }
        catch (error) { return { success: false, agentVersion: '', output: error.message }; }
        return withSetupIdentity(node, async () => {
            const conn = await connectSetupSSH(node);
            return installCCAgentFromSource(conn, node, token, panelSource, sameVps, log, kit);
        });
    }, nodeLock);
}

async function installCCAgentFromSource(conn, node, token, panelSource, sameVps, log, kit, report, receipt) {
    const protectedDigest = receipt?.digest;
    const agentPort = (node.xray || {}).agentPort || 62080;
    const useTls = (node.xray || {}).agentTls !== false;
    const apiPort = (node.xray || {}).apiPort || 61000;

    const agentConfig = buildAgentConfig(node, token, agentPort, apiPort, useTls);
    const configJson = JSON.stringify(agentConfig, null, 2);

    // Build firewall rules based on setup type
    let firewallRules = '';
    if (sameVps) {
        firewallRules = `
echo "Same-VPS setup: allowing loopback and Docker networks"
if command -v iptables &> /dev/null; then
    iptables -I INPUT -p tcp -s 127.0.0.1/32 --dport ${agentPort} -j ACCEPT 2>/dev/null || true
    iptables -I INPUT -p tcp -s 172.16.0.0/12 --dport ${agentPort} -j ACCEPT 2>/dev/null || true
    iptables -I INPUT -p tcp -s 192.168.0.0/16 --dport ${agentPort} -j ACCEPT 2>/dev/null || true
    echo "Done: iptables rules added"
fi
if command -v ufw &> /dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow from 127.0.0.1 to any port ${agentPort} proto tcp 2>/dev/null || true
    ufw allow from 172.16.0.0/12 to any port ${agentPort} proto tcp 2>/dev/null || true
    ufw allow from 192.168.0.0/16 to any port ${agentPort} proto tcp 2>/dev/null || true
    echo "Done: ufw rules added"
fi`;
    } else if (panelSource) {
        firewallRules = `
echo "Remote setup: allowing panel source ${panelSource}"
if command -v iptables &> /dev/null; then
    iptables -I INPUT -p tcp -s ${panelSource} --dport ${agentPort} -j ACCEPT 2>/dev/null || true
    echo "Done: iptables rule added"
fi
if command -v ufw &> /dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow from ${panelSource} to any port ${agentPort} proto tcp 2>/dev/null || true
    echo "Done: ufw rule added"
fi`;
    } else {
        firewallRules = 'echo "WARNING: Panel source unknown, skipping firewall rules"';
    }

    // Persist iptables rules across reboots
    if (firewallRules && !firewallRules.includes('WARNING')) {
        firewallRules += '\n' + IPTABLES_SAVE_SNIPPET;
    }

    let downloadResult;
    if (!protectedDigest) {
    // Step 1: The offline branch cannot enter the GitHub downloader, even on failure.
    log(kit ? 'Installing cc-agent from verified MAIN kit...' : 'Downloading cc-agent binary...');
    const binaryMarkers = !kit && report && setupMarkerReader(['agent-fetch', 'agent-binary-install', 'agent-binary-ready'], code => {
        if (code !== 'agent-binary-ready') report(code);
    });
    downloadResult = kit
        ? await offlineAgentKit.installSelectedKit(kit, (cmd, opts) => {
            // The architecture read is not a transfer. Report only the actual kit stdin command.
            if (opts?.stdin !== undefined) report?.('agent-transfer', Buffer.isBuffer(opts.stdin) ? opts.stdin.length : undefined);
            return execSSH(conn, cmd, opts);
        })
        : await execSSH(conn, `
ARCH=$(uname -m)
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    BIN="cc-agent-linux-arm64"
else
    BIN="cc-agent-linux-amd64"
fi
BASE_URL="https://github.com/YLeon2007/celerity-panel-custom/releases/latest/download"
URL="$BASE_URL/$BIN"
TMP="/usr/local/bin/cc-agent.new"
SUMS="/tmp/cc-agent-SHA256SUMS.$$"
rm -f "$TMP" "$SUMS"
echo "Downloading $URL ..."
${binaryMarkers ? `${printSetupMarker('agent-fetch')}\n` : ''}if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 300 "$URL" -o "$TMP"; then
    rm -f "$TMP" "$SUMS"
    echo "ERROR: Binary download failed; existing cc-agent was preserved"
    exit 1
fi
if [ ! -s "$TMP" ]; then
    rm -f "$TMP" "$SUMS"
    echo "ERROR: Downloaded file is empty; existing cc-agent was preserved"
    exit 1
fi
if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 60 "$BASE_URL/SHA256SUMS" -o "$SUMS"; then
    rm -f "$TMP" "$SUMS"
    echo "ERROR: Checksum download failed; existing cc-agent was preserved"
    exit 1
fi
EXPECTED=$(awk -v file="$BIN" '$2 == file { print $1; exit }' "$SUMS")
ACTUAL=$(sha256sum "$TMP" | cut -d' ' -f1)
if [ -z "$EXPECTED" ] || [ "$ACTUAL" != "$EXPECTED" ]; then
    rm -f "$TMP" "$SUMS"
    echo "ERROR: SHA-256 verification failed; existing cc-agent was preserved"
    exit 1
fi
${binaryMarkers ? `${printSetupMarker('agent-binary-install')}\n` : ''}chmod +x "$TMP"
${binaryMarkers ? 'cc_setup_chmod_status=$?\n' : ''}mv -f "$TMP" /usr/local/bin/cc-agent
${binaryMarkers ? `if [ "$?" -eq 0 ] && [ "$cc_setup_chmod_status" -eq 0 ]; then ${printSetupMarker('agent-binary-ready')}; fi\n` : ''}rm -f "$SUMS"
echo "OK: cc-agent binary ready (sha256: $ACTUAL)"
ls -la /usr/local/bin/cc-agent
`, { [setupMarkers]: binaryMarkers });

    if (!downloadResult.success) {
        log(`${kit ? 'Offline agent installation failed' : 'Binary download failed'}: ${downloadResult.output}`);
        return { success: false, agentVersion: '', output: downloadResult.output };
    }
    // The online downloader's final ls alone can see a previous binary after a failed mv.
    if (kit || binaryMarkers?.complete()) report?.('agent-binary-ready');
    log(kit ? 'Verified offline binary installed' : 'Binary downloaded');
    }

    // Step 2: Write config
    log('Writing agent config...');
    report?.('agent-config-begin');
    if (protectedDigest) {
        await xraySetupRuntime.configureProtectedAgent((cmd, opts) => execSSH(conn, cmd, opts), protectedDigest, configJson);
        report?.('agent-config-ready');
    } else {
        const agentDirs = await execSSH(conn, 'mkdir -p /etc/cc-agent /var/lib/cc-agent');
        await uploadFile(conn, configJson, '/etc/cc-agent/config.json');
        const agentMode = await execSSH(conn, 'chmod 600 /etc/cc-agent/config.json');
        if (agentDirs.success && agentMode.success) report?.('agent-config-ready');
    }
    log('Config written');

    // Step 3: Generate TLS cert if needed
    if (useTls) {
        log('Generating TLS certificate...');
        const tlsMarkers = report && setupMarkerReader(['agent-tls-ready']);
        report?.('agent-tls-begin');
        const tlsResult = await execSSH(conn, `
${protectedDigest ? 'set -e\n' : ''}openssl req -x509 -nodes -newkey rsa:2048 \
    -keyout /etc/cc-agent/key.pem \
    -out /etc/cc-agent/cert.pem \
    -subj "/CN=cc-agent" -days 36500 2>&1
${tlsMarkers ? 'cc_setup_openssl_status=$?\n' : ''}chmod 600 /etc/cc-agent/key.pem /etc/cc-agent/cert.pem
${tlsMarkers ? `if [ "$?" -eq 0 ] && [ "$cc_setup_openssl_status" -eq 0 ]; then ${printSetupMarker('agent-tls-ready')}; fi\n` : ''}echo "OK: TLS cert generated"
`, { [setupMarkers]: tlsMarkers });
        if (protectedDigest && !tlsResult.success) throw new Error('Не удалось создать TLS-сертификат защищённого cc-agent.');
        if (tlsResult.success && tlsMarkers?.complete()) report('agent-tls-ready');
        log('TLS certificate ready');
    }

    // Step 4: Install systemd service only in the stock lane.
    if (!protectedDigest) {
    log('Installing systemd service...');
    const serviceUnit = `[Unit]
Description=CC Xray Agent
After=network.target xray.service

[Service]
Type=simple
ExecStart=/usr/local/bin/cc-agent
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
`;
    await uploadFile(conn, serviceUnit, '/etc/systemd/system/cc-agent.service');
    report?.('agent-unit-ready');
    log('Service unit installed');
    }

    // Step 5: Firewall + start service
    log('Configuring firewall and starting service...');
    const firewallStage = sameVps || panelSource ? 'agent-firewall-attempt' : 'agent-firewall-skipped';
    const startMarkers = report && setupMarkerReader([firewallStage, 'agent-start-begin', 'agent-start-ready'], code => {
        if (code !== 'agent-start-ready') report(code);
    });
    if (protectedDigest) {
        const exec = (cmd, opts) => execSSH(conn, cmd, opts);
        await xraySetupRuntime.prestartProtectedAgent(exec, receipt);
        await xraySetupRuntime.checkedProtectedExec(exec, `
${startMarkers ? `${printSetupMarker(firewallStage)}\n` : ''}${firewallRules}
${startMarkers ? `${printSetupMarker('agent-start-begin')}\n` : ''}systemctl restart cc-agent.service || exit 54
sleep 4
`, 'Перезапуск защищённого cc-agent не подтверждён.', { [setupMarkers]: startMarkers });
        await xraySetupRuntime.verifyProtectedMain(exec, receipt);
        report?.('agent-start-ready');
        return { success: true, agentVersion: node.agentVersion || 'installed', output: '' };
    }
    const startResult = await execSSH(conn, `
${startMarkers ? `${printSetupMarker(firewallStage)}\n` : ''}${firewallRules}
systemctl daemon-reload
systemctl enable cc-agent
${startMarkers ? `${printSetupMarker('agent-start-begin')}\n` : ''}systemctl restart cc-agent
${startMarkers ? 'cc_setup_restart_status=$?\n' : ''}sleep 2
if systemctl is-active cc-agent > /dev/null 2>&1; then
    echo "OK: cc-agent running"
${startMarkers ? `    if [ "$cc_setup_restart_status" -eq 0 ]; then ${printSetupMarker('agent-start-ready')}; fi\n` : ''}    /usr/local/bin/cc-agent -version 2>/dev/null || true
else
    echo "ERROR: cc-agent failed to start"
    journalctl -u cc-agent -n 10 --no-pager 2>/dev/null || true
fi
`, { [setupMarkers]: startMarkers });

    const allOutput = [downloadResult.output, startResult.output].join('\n');
    const agentVersion = kit ? offlineAgentKit.VERSION : (allOutput.match(/cc-agent[:\s]+(v[\d.]+)/)?.[1] || 'installed');
    const isRunning = startResult.output.includes('OK: cc-agent running');
    if (startResult.success && isRunning && startMarkers?.complete()) report('agent-start-ready');

    return { success: isRunning, agentVersion, output: allOutput };
}

/**
 * Setup Xray node + CC Agent via SSH.
 * Extends setupXrayNode to also install the agent.
 */
async function setupXrayNodeWithAgent(node, { nodeLock, ...options } = {}) {
    checkedSetupMainMode(node);
    const { withClassicAgentWriter } = require('./rebuildLocks');
    return withClassicAgentWriter(node._id,
        () => withSetupIdentity(node, () => setupXrayNodeWithAgentLocked(node, options)), nodeLock);
}

async function setupXrayNodeWithAgentLocked(node, options) {
    let agentToken;
    const report = setupCommandLog(options.progress);
    // Validate the whole selected kit before even provisioning a token or starting Xray setup.
    let kit;
    const protectedMain = checkedSetupMainMode(node);
    try { if (!protectedMain) kit = await offlineAgentKit.loadSelectedKit(); }
    catch (error) { return { success: false, error: error.message, logs: [error.message] }; }

    const result = await setupXrayNodeLocked(node, { ...options, async beforeInstall() {
        await options.beforeInstall?.();
        if (protectedMain && options.exitOnly) return;
        // Token persistence can update the card version; it must not run before
        // the first-session identity readback and compare-and-set.
        await verifySetupIdentity(node);
        ({ token: agentToken } = await ensureXrayAgentToken(node));
    } });
    if (!result.success || protectedMain && options.exitOnly) return result;
    const receipt = result[protectedMainReceipt];
    const admission = protectedMain && require('./nodeSetupIdentity').protectedSetupAdmission(node);
    if (protectedMain && !receipt) return { ...result, success: false, error: 'Нет квитанции защищённой записи MAIN.' };

    const log = (msg) => {
        const line = `[${new Date().toISOString()}] ${msg}`;
        result.logs.push(line);
        logger.info(`[AgentSetup] ${msg}`);
    };

    try {
        options.progress?.advance('agent-install', node.name);
        if ((node.xray || {}).agentToken !== agentToken) {
            log('Agent token ensured in database');
        }

        report?.('agent-ssh-opening');
        const conn = await connectSetupSSH(node); // reuse the attested Setup session
        report?.('agent-ssh-ready');

        // Same-VPS setups must allow Docker bridge traffic to reach the host agent.
        const sameVps = isSameVpsAsPanel(node);
        const panelSourceRaw = process.env.PANEL_IP || config.BASE_URL || '';
        const panelSource = panelSourceRaw.replace(/^https?:\/\//, '').split(':')[0].split('/')[0];
        log(`Agent firewall mode: ${sameVps ? 'same-vps' : 'remote'}`);
        if (!sameVps) {
            log(`Panel source for firewall: ${panelSource || 'not provided'}`);
        }

        log('Installing CC Agent...');
        const agentResult = await installCCAgentFromSource(conn, node, agentToken, panelSource, sameVps, log, kit, report, receipt);
        if (agentResult.output) {
            result.logs.push(agentResult.output);
        }

        if (!agentResult.success) {
            throw new Error('CC Agent installation failed');
        }
        log(`Agent installed: ${agentResult.agentVersion}`);
        // The route continues this phase with the existing agent health check.
        options.progress?.advance('verify', node.name);
        if (result.serviceVerified) {
            // Agent startup can reconcile on-disk users and restart Xray.
            // Recheck the composed setup's final state; never restart a second time here.
            result.serviceVerified = false;
            report?.('verify-begin');
            const exec = (cmd, opts) => execSSH(conn, cmd, opts);
            if (receipt) await xraySetupRuntime.verifyProtectedMain(exec, receipt);
            else await xraySetupRuntime.checkedExec(exec, xraySetupRuntime.verifyCommand,
                'После установки агента не удалось проверить xray.service.');
            result.serviceVerified = true;
            report?.('verify-ready');
            log('После установки агента xray.service стабилен.');
        }

        const HyNode = require('../models/hyNodeModel');
        const updates = {
            'xray.agentToken': agentToken,
            agentVersion: agentResult.agentVersion,
            agentStatus: 'unknown', // will be updated on first health check
        };
        await verifySetupIdentity(node);
        await HyNode.updateOne({ _id: node._id }, { $set: updates });
        log('Agent metadata saved to database');

        result.agentToken = agentToken;

    } catch (error) {
        if (protectedMain) admission.retain();
        if (error instanceof NodeSetupIdentityError) throw error;
        const line = `[${new Date().toISOString()}] Agent install error: ${error.message}`;
        result.logs.push(line);
        logger.error(`[AgentSetup] ${error.message}`);
        return { ...result, success: false, ...(protectedMain && { serviceVerified: false }), error: error.message };
    }

    return result;
}

/**
 * Refresh /etc/cc-agent/config.json on the remote node to reflect the current
 * set of Xray inbounds (main + extras), then restart the agent so it picks
 * up the new tag→flow mapping. Safe to call on every config sync — the
 * payload is idempotent.
 *
 * Uses sftp uploadFile (no shell-substitution of user input) and a fixed
 * `systemctl restart cc-agent` command — no injection surface.
 *
 * @param {Object} node - Node document with xray.agentToken/agentPort/...
 * @param {NodeSSH} ssh - Already-connected NodeSSH wrapper from syncService
 */
async function waitForCcAgentSocket(host, port) {
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
        const ready = await new Promise(resolve => {
            let settled = false, socket, timer;
            const finish = value => {
                if (settled) return;
                settled = true;
                clearTimeout(timer);
                socket?.destroy();
                resolve(value);
            };
            timer = setTimeout(() => finish(false), Math.min(500, deadline - Date.now()));
            try {
                socket = net.createConnection({ host, port });
                socket.once('connect', () => finish(true));
                socket.once('error', () => finish(false));
            } catch (_) {
                finish(false);
            }
        });
        if (ready) return;
        const remaining = deadline - Date.now();
        if (remaining > 0) await new Promise(resolve => setTimeout(resolve, Math.min(200, remaining)));
    }
    const error = new Error('CC_AGENT_API_NOT_READY');
    error.code = 'CC_AGENT_API_NOT_READY';
    throw error;
}

async function reloadCcAgent(node, ssh, nodeLock) {
    if (!node.xray?.agentToken) return; // Nothing provisioned to refresh.
    const { withClassicAgentWriter } = require('./rebuildLocks');
    return withClassicAgentWriter(node._id, () => refreshAgentConfigLocked(node, ssh), nodeLock);
}

async function refreshAgentConfigLocked(node, ssh) {
    const xray = node.xray || {};
    const token = xray.agentToken;
    if (!token) {
        return; // Agent not provisioned — nothing to refresh
    }
    const agentPort = xray.agentPort || 62080;
    const apiPort = xray.apiPort || 61000;
    const useTls = xray.agentTls !== false;

    const host = node.ip || node.domain;
    if (typeof host !== 'string' || !host || !Number.isInteger(agentPort) || agentPort < 1 || agentPort > 65535) {
        throw new Error('CC_AGENT_API_ENDPOINT_INVALID');
    }

    // Resolve the access-log block for this node (best-effort). When the module
    // is disabled or the credential is missing we still write an explicit
    // disabled block so a previously-enabled agent is turned off cleanly.
    let accessLogs;
    try {
        accessLogs = await require('./accessLogs/provisionService').buildNodeAccessLogsConfig(node);
    } catch (e) {
        accessLogs = { enabled: false };
    }

    const agentConfig = buildAgentConfig(node, token, agentPort, apiPort, useTls, accessLogs);
    const configJson = JSON.stringify(agentConfig, null, 2);

    await ssh.uploadContent(configJson, '/etc/cc-agent/config.json');
    await ssh.exec('chmod 600 /etc/cc-agent/config.json');
    // Wait for systemd to confirm cc-agent is active again before returning,
    // so the caller (syncService) can immediately POST /restart to it without
    // racing the bring-up. The loop polls for up to ~5 s and exits 0 as soon
    // as the unit is active again, exit 1 on timeout.
    const waitResult = await ssh.exec(
        'systemctl restart cc-agent && '
        + 'for i in 1 2 3 4 5; do '
        + '  systemctl is-active cc-agent >/dev/null 2>&1 && exit 0; '
        + '  sleep 1; '
        + 'done; '
        + 'exit 1'
    );
    if (waitResult && typeof waitResult.code === 'number' && waitResult.code !== 0) {
        logger.warn(`[Agent] Node ${node.name}: cc-agent did not become active within ~5s (will continue anyway)`);
    }
    // Type=simple being active does not mean the agent has bound its API yet.
    // Probe only TCP readiness: never retry an ambiguous mutating HTTP request.
    await waitForCcAgentSocket(host, agentPort);
    logger.info(`[Agent] Node ${node.name}: cc-agent config refreshed (${agentConfig.inbounds.length} inbound(s))`);
    // Stock best-effort callers still proceed on warning. Ownership settlement
    // additionally needs the checked original systemctl restart result.
    return waitResult?.code === 0;
}

module.exports = {
    setupNode,
    checkNodeStatus,
    getNodeLogs,
    connectSSH,
    execSSH,
    uploadFile,
    setupXrayNode,
    setupXrayNodeWithAgent,
    installCCAgent,
    buildAgentConfig,
    reloadCcAgent,
    refreshAgentConfig: reloadCcAgent,
    resolveNodeServiceCandidates,
    stopNodeRuntime,
    startNodeRuntime,
    generateAgentToken,
    ensureXrayAgentToken,
    checkXrayNodeStatus,
    getXrayNodeLogs,
    getPanelCertificates,
    isSameVpsAsPanel,
};
