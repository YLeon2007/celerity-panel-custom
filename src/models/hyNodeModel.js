/**
 * Hysteria + Xray node model with cascade topology support
 */

const mongoose = require('mongoose');
const { MODES } = require('./realityGuardPolicy');
const { normalizeIpv6Input, isGlobalIpv6 } = require('../utils/netAddress');
const { CASCADE_PUBLISH_MODES, CASCADE_BALANCER_STRATEGIES, CASCADE_FALLBACKS, PORTAL_DEFAULTS,
    DURATION_RE, isValidProbeUrl } = require('../utils/cascadePublish');
const vlessEncryption = require('../utils/vlessEncryption');
const { normalizeExtraInboundExitLinkId } = require('../services/rebuildExtraInboundExits');

// API/MCP callers may send an empty field instead of omitting it. Defaults
// apply only to undefined; hydration of saved nodes must remain unchanged.
const defaultBlankFingerprint = value =>
    typeof value === 'string' && value.trim() === '' ? 'random' : value;

const portConfigSchema = new mongoose.Schema({
    name: { type: String, default: '' },
    port: { type: Number, required: true },
    portRange: { type: String, default: '' },
    enabled: { type: Boolean, default: true },
}, { _id: false });

const outboundSchema = new mongoose.Schema({
    name: { type: String, required: true },
    type: { type: String, enum: ['direct', 'socks5', 'http'], required: true },
    addr: { type: String, default: '' },
    username: { type: String, default: '' },
    password: { type: String, default: '' },
    insecure: { type: Boolean, default: false },
    direct: {
        mode: { type: String, default: '' },
        bindIPv4: { type: String, default: '' },
        bindIPv6: { type: String, default: '' },
        bindDevice: { type: String, default: '' },
        fastOpen: { type: Boolean, default: false },
    },
}, { _id: false });

const acmeOptionsSchema = new mongoose.Schema({
    email: { type: String, default: '' },
    ca: { type: String, default: 'letsencrypt' },
    listenHost: { type: String, default: '0.0.0.0' },
    type: { type: String, enum: ['', 'http', 'tls', 'dns'], default: '' },
    httpAltPort: { type: Number, default: 0 },
    tlsAltPort: { type: Number, default: 0 },
    dnsName: { type: String, default: '' },
    dnsConfig: { type: Object, default: {} },
}, { _id: false });

const masqueradeSchema = new mongoose.Schema({
    type: { type: String, enum: ['proxy', 'string'], default: 'proxy' },
    proxy: {
        url: { type: String, default: 'https://www.google.com' },
        rewriteHost: { type: Boolean, default: true },
        insecure: { type: Boolean, default: false },
    },
    string: {
        content: { type: String, default: 'Service Unavailable' },
        headers: { type: Object, default: { 'content-type': 'text/plain' } },
        statusCode: { type: Number, default: 503 },
    },
    listenHTTP: { type: String, default: '' },
    listenHTTPS: { type: String, default: '' },
    forceHTTPS: { type: Boolean, default: false },
}, { _id: false });

const bandwidthSchema = new mongoose.Schema({
    up: { type: String, default: '' },
    down: { type: String, default: '' },
}, { _id: false });

const resolverSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    type: { type: String, enum: ['udp', 'tcp', 'tls', 'https'], default: 'udp' },
    udpAddr: { type: String, default: '8.8.4.4:53' },
    udpTimeout: { type: String, default: '4s' },
    tcpAddr: { type: String, default: '8.8.8.8:53' },
    tcpTimeout: { type: String, default: '4s' },
    tlsAddr: { type: String, default: '1.1.1.1:853' },
    tlsTimeout: { type: String, default: '10s' },
    tlsSni: { type: String, default: 'cloudflare-dns.com' },
    tlsInsecure: { type: Boolean, default: false },
    httpsAddr: { type: String, default: '1.1.1.1:443' },
    httpsTimeout: { type: String, default: '10s' },
    httpsSni: { type: String, default: 'cloudflare-dns.com' },
    httpsInsecure: { type: Boolean, default: false },
}, { _id: false });

const aclSettingsSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: true },
    type: { type: String, enum: ['inline', 'file'], default: 'inline' },
    file: { type: String, default: '' },
    geoip: { type: String, default: '' },
    geosite: { type: String, default: '' },
    geoUpdateInterval: { type: String, default: '' },
}, { _id: false });

const sniffSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    enable: { type: Boolean, default: true },
    timeout: { type: String, default: '2s' },
    rewriteDomain: { type: Boolean, default: false },
    tcpPorts: { type: String, default: '80,443,8000-9000' },
    udpPorts: { type: String, default: '443,80,53' },
}, { _id: false });

const quicSchema = new mongoose.Schema({
    enabled: { type: Boolean, default: false },
    initStreamReceiveWindow: { type: Number, default: 8388608 },
    maxStreamReceiveWindow: { type: Number, default: 8388608 },
    initConnReceiveWindow: { type: Number, default: 20971520 },
    maxConnReceiveWindow: { type: Number, default: 20971520 },
    maxIdleTimeout: { type: String, default: '60s' },
    maxIncomingStreams: { type: Number, default: 256 },
    disablePathMTUDiscovery: { type: Boolean, default: false },
}, { _id: false });

function vlessEncryptionFields() {
    // No defaults: legacy/off nodes and extras must remain sparse.
    const boolError = 'VLESS Encryption enabled must be a boolean.';
    return {
        vlessEncryption: {
            type: Boolean,
            cast: [value => {
                if (typeof value !== 'boolean') throw new Error(boolError);
                return value;
            }, boolError],
            validate: { validator: value => typeof value === 'boolean', message: boolError },
        },
        vlessEncryptionAuth: { type: String, enum: vlessEncryption.AUTH_VALUES },
        vlessEncryptionMode: { type: String, enum: vlessEncryption.MODE_VALUES },
        vlessEncryptionTicket: { type: String, match: /^\d{1,5}(-\d{1,5})?s$/ },
        vlessEncryptionPrivateKey: { type: String, select: false },
        vlessEncryptionPublicKey: { type: String, match: /^[A-Za-z0-9_-]+$/ },
    };
}

// select:false covers queries, not unsaved/just-saved/explicitly selected
// documents. JSON serialization must never expose the private envelope.
function hideVlessKey(_doc, plain) {
    delete plain.vlessEncryptionPrivateKey;
    return plain;
}

// Per-inbound stream/security settings shared by the main inbound and extras.
// Extras add `id`, `label`, `port` and reuse their own `inboundTag` instead of
// the node-level fields.
const xrayExtraInboundSchema = new mongoose.Schema({
    // Stable client-generated id (uuid) used to track edits across form submits
    id: { type: String, required: true },
    // Explicit null inherits the portal route. No default on legacy rows.
    exitLinkId: { type: String, cast: normalizeExtraInboundExitLinkId },
    relayExitNodeId: { type: String, cast: normalizeExtraInboundExitLinkId,
        validate: { validator(value) { return value == null || this.exitLinkId == null; },
            message: 'An extra inbound can select only one exit.' } },
    label: { type: String, default: '' },
    // When true, the subscription server name is just the label (issue #74)
    // instead of "<node name> (<label>)".
    uniqueName: { type: Boolean, default: false },
    // Optional flag emoji for this inbound's subscription name. Empty uses the node flag.
    flag: { type: String, default: '' },
    port: { type: Number, required: true },
    inboundTag: { type: String, required: true },

    transport: { type: String, enum: ['tcp', 'ws', 'grpc', 'xhttp'], default: 'tcp' },
    security: { type: String, enum: ['reality', 'tls', 'none'], default: 'reality' },
    flow: { type: String, default: 'xtls-rprx-vision' },

    fingerprint: { type: String, default: 'random', set: defaultBlankFingerprint },
    // Optional set of fingerprints; when non-empty, one is chosen at random when
    // the subscription cache is (re)built, rotating per cache TTL rather than on
    // every request (overrides the single `fingerprint`).
    fingerprintPool: { type: [String], default: undefined },
    alpn: { type: [String], default: [] },

    realityDest: { type: String, default: 'www.google.com:443' },
    realitySni: { type: [String], default: ['www.google.com'] },
    realityPrivateKey: { type: String, default: '' },
    realityPublicKey: { type: String, default: '' },
    realityShortIds: { type: [String], default: [''] },
    realitySpiderX: { type: String, default: '' },

    wsPath: { type: String, default: '/' },
    wsHost: { type: String, default: '' },

    grpcServiceName: { type: String, default: 'grpc' },

    xhttpPath: { type: String, default: '/' },
    xhttpHost: { type: String, default: '' },
    xhttpMode: { type: String, enum: ['auto', 'packet-up', 'stream-up', 'stream-one'], default: 'auto' },

    // VLESS fallbacks[].dest — emitted only on tcp+tls; empty = no fallback.
    fallbackDest: { type: String, default: '', trim: true, maxlength: 253 },
    ...vlessEncryptionFields(),
}, { _id: false, toJSON: { transform: hideVlessKey } });

const xrayConfigSchema = new mongoose.Schema({
    // Transport: tcp, ws, grpc, xhttp (splithttp)
    transport: { type: String, enum: ['tcp', 'ws', 'grpc', 'xhttp'], default: 'tcp' },
    // Security: reality (no cert needed), tls (cert files), none
    security: { type: String, enum: ['reality', 'tls', 'none'], default: 'reality' },
    // XTLS flow — only for tcp+reality/tls
    flow: { type: String, default: 'xtls-rprx-vision' },

    // TLS Fingerprint (uTLS) — chrome, firefox, safari, ios, android, edge, 360, qq, random, randomized
    fingerprint: { type: String, default: 'random', set: defaultBlankFingerprint },
    // Optional set of fingerprints; when non-empty, one is chosen at random when
    // the subscription cache is (re)built, rotating per cache TTL rather than on
    // every request (overrides the single `fingerprint`).
    fingerprintPool: { type: [String], default: undefined },
    // ALPN — comma-separated or array: h3, h2, http/1.1
    alpn: { type: [String], default: [] },

    // Reality-specific
    realityDest: { type: String, default: 'www.google.com:443' },
    realitySni: { type: [String], default: ['www.google.com'] },
    realityPrivateKey: { type: String, default: '' },
    realityPublicKey: { type: String, default: '' },
    realityShortIds: { type: [String], default: [''] },
    realitySpiderX: { type: String, default: '' },

    // WebSocket-specific
    wsPath: { type: String, default: '/' },
    wsHost: { type: String, default: '' },

    // gRPC-specific
    grpcServiceName: { type: String, default: 'grpc' },

    // xhttp (splithttp) specific
    xhttpPath: { type: String, default: '/' },
    xhttpHost: { type: String, default: '' },
    xhttpMode: { type: String, enum: ['auto', 'packet-up', 'stream-up', 'stream-one'], default: 'auto' },

    // VLESS fallbacks[].dest — emitted only on tcp+tls; empty = no fallback.
    fallbackDest: { type: String, default: '', trim: true, maxlength: 253 },
    ...vlessEncryptionFields(),

    // TLS provisioning strategy (security==='tls'):
    //   panel       — inline panel's LE cert (PANEL_DOMAIN); no node files.
    //   acme        — acme.sh on node issues LE cert for node.domain; auto-renews.
    //   manual      — operator pastes node.domain + PEM; inlined into config.json.
    //   self-signed — openssl on node; client needs allowInsecure (testing only).
    tlsSource: { type: String, enum: ['panel', 'acme', 'manual', 'self-signed'], default: 'panel' },
    // Empty acmeEmail = use panel-wide ACME_EMAIL env var.
    acmeEmail: { type: String, default: '' },
    // Public PEM (full chain) for tlsSource==='manual'. Stored as-is; safe to return.
    manualCert: { type: String, default: '' },
    // Private key PEM for tlsSource==='manual'. select:false → never returned by
    // .find()/.findOne() unless explicitly selected. API responses must use a
    // ***SET*** placeholder when surfacing the field to the form (see routes).
    manualKey: { type: String, default: '', select: false },

    // gRPC API port for user management (local, not exposed)
    apiPort: { type: Number, default: 61000 },

    // Inbound tag used in config and API calls
    inboundTag: { type: String, default: 'vless-in' },

    // CC Agent settings
    agentPort: { type: Number, default: 62080 },
    agentToken: { type: String, default: '' },
    agentTls: { type: Boolean, default: true },

    // Additional VLESS inbounds running alongside the main one with their own
    // ports and transports (Reality TCP + WS+TLS + gRPC, etc). Optional, the
    // main inbound is still defined by the flat fields above.
    extraInbounds: { type: [xrayExtraInboundSchema], default: [] },

    // Per-node access-log shipping state. Independent of the node's core
    // health: a shipping failure never marks the node offline.
    accessLogs: {
        // Effective state for THIS node (may lag the global setting while
        // reconciliation is in progress or the agent is too old).
        enabled: { type: Boolean, default: false },
        status: {
            type: String,
            enum: ['disabled', 'pending', 'active', 'degraded', 'error', 'agent-outdated'],
            default: 'disabled',
        },
        // Per-node ingest credential. Encrypted at rest for re-provisioning;
        // a separate hash (below) is used for constant-time verification.
        // select:false so it never leaks via ordinary .find()/.findOne().
        ingestTokenEncrypted: { type: String, default: '', select: false },
        ingestTokenHash: { type: String, default: '' },
        // Fingerprint of the last successfully applied access-log config
        // (enabled + ingest URL + token). Reconciliation skips the expensive
        // config push + Xray restart when the fingerprint is unchanged.
        appliedFingerprint: { type: String, default: '' },
        lastError: { type: String, default: '' },
        lastBatchAt: { type: Date, default: null },
        spoolBytes: { type: Number, default: 0 },
        droppedEvents: { type: Number, default: 0 },
        lastReconcileAt: { type: Date, default: null },
    },

    realityGuard: {
        mode: { type: String, validate: function(value) {
            // Keep an untouched legacy value; explicit writes must use a known mode.
            return MODES.includes(value) || (this?.$isNew === false && !this.isModified('realityGuard.mode'));
        } },
        // Retain historical values without defaults or normalization; not editable policy.
        reserveSnis: mongoose.Schema.Types.Mixed,
        allowedCidr: mongoose.Schema.Types.Mixed,
        status: { type: String, enum: ['ok', 'failing', 'dead', 'no_candidate'] },
        failCount: Number,
        lastCheckAt: Date,
        lastError: { type: String, maxlength: 300 },
        lastRotatedAt: mongoose.Schema.Types.Mixed,
        lastRotatedFrom: mongoose.Schema.Types.Mixed,
        lastRotatedTo: mongoose.Schema.Types.Mixed,
        warning: { type: String, maxlength: 300 },
        nodeConfirmedAt: Date,
        reserveFailed: mongoose.Schema.Types.Mixed,
    },
}, { _id: false, toJSON: { transform: hideVlessKey } });

// Virtual node: a balancer entry that aggregates other nodes into a single
// subscription record. Carries no transport/server fields itself — only the
// selection rule and observatory config consumed by Xray's load balancer.
const virtualConfigSchema = new mongoose.Schema({
    // 'manual' — explicit list of HyNode ids; 'group' — all active nodes from one ServerGroup.
    selectMode: { type: String, enum: ['manual', 'group'], default: 'manual' },
    sources: [{ type: mongoose.Schema.Types.ObjectId, ref: 'HyNode' }],
    sourceGroup: { type: mongoose.Schema.Types.ObjectId, ref: 'ServerGroup', default: null },
    // Xray balancer strategy. leastLoad/leastPing require an observatory.
    strategy: {
        type: String,
        enum: ['random', 'roundRobin', 'leastPing', 'leastLoad'],
        default: 'leastLoad',
    },
    // When all probes fail, route through the first source instead of dropping traffic.
    fallbackToFirst: { type: Boolean, default: true },
    observatory: {
        destination: { type: String, default: 'http://www.gstatic.com/generate_204' },
        connectivity: { type: String, default: '' },
        interval: { type: String, default: '1m' },
        timeout: { type: String, default: '5s' },
        sampling: { type: Number, default: 3 },
    },
}, { _id: false });

const cascadePortalSchema = new mongoose.Schema({
    publishMode: { type: String, enum: CASCADE_PUBLISH_MODES, default: PORTAL_DEFAULTS.publishMode, required: true },
    balancerStrategy: { type: String, enum: CASCADE_BALANCER_STRATEGIES, default: PORTAL_DEFAULTS.balancerStrategy, required: true },
    fallback: { type: String, enum: CASCADE_FALLBACKS, default: PORTAL_DEFAULTS.fallback, required: true },
    probeUrl: { type: String, validate: isValidProbeUrl, default: PORTAL_DEFAULTS.probeUrl, required: true },
    probeInterval: { type: String, match: DURATION_RE, default: PORTAL_DEFAULTS.probeInterval, required: true },
}, { _id: false, strict: 'throw' });

// The dedicated status endpoint only reports whether the pair is set.
// Rebuild uses the raw/lean row. Ordinary forms and management responses
// serialize hydrated documents and do not need these physical identifiers.
function hidePhysicalIdentity(_doc, plain) {
    delete plain.rebuildAppliedCascadePortal;
    delete plain.machineId;
    delete plain.sshHostKeySha256;
    delete plain.setupIdentityTrustSource;
    if (plain.ssh) {
        delete plain.ssh.machineId;
        delete plain.ssh.hostKeySha256;
    }
    return plain;
}

const hyNodeSchema = new mongoose.Schema({
    // 'hysteria' (default), 'xray' or 'virtual' (balancer aggregator).
    type: { type: String, enum: ['hysteria', 'xray', 'virtual'], default: 'hysteria' },

    name: { type: String, required: true },
    flag: { type: String, default: '' },
    // Free-form operator note displayed in the node list and dashboard.
    // Trimmed and capped to avoid abuse / excessive payload size.
    comment: { type: String, default: '', trim: true, maxlength: 500 },
    // Required for hysteria/xray; null for virtual (no transport).
    ip: { type: String, default: null },
    // Optional Rebuild listener address. Management stays on ip.
    ipv6: {
        type: String, default: undefined,
        cast(raw) {
            const {value, error} = normalizeIpv6Input(raw);
            if (error) throw new mongoose.Error.CastError('String', raw, 'ipv6');
            return value;
        },
        validate: value => value === '' || isGlobalIpv6(value),
    },
    domain: { type: String, default: '' },
    sni: { type: String, default: '' },
    port: { type: Number, default: 443 },
    portRange: { type: String, default: '20000-50000' },
    hopInterval: { type: String, default: '' },
    portConfigs: { type: [portConfigSchema], default: [] },
    obfs: {
        type: { type: String, enum: ['', 'salamander', 'gecko'], default: '' },
        password: { type: String, default: '' },
    },
    acme: { type: acmeOptionsSchema, default: () => ({}) },
    masquerade: { type: masqueradeSchema, default: () => ({}) },
    bandwidth: { type: bandwidthSchema, default: () => ({}) },
    ignoreClientBandwidth: { type: Boolean, default: false },
    speedTest: { type: Boolean, default: false },
    disableUDP: { type: Boolean, default: false },
    udpIdleTimeout: { type: String, default: '' },
    sniff: { type: sniffSchema, default: () => ({}) },
    quic: { type: quicSchema, default: () => ({}) },
    resolver: { type: resolverSchema, default: () => ({}) },
    acl: { type: aclSettingsSchema, default: () => ({}) },
    statsPort: { type: Number, default: 9999 },
    statsSecret: { type: String, default: '' },

    // Xray-specific configuration (only used when type === 'xray')
    xray: { type: xrayConfigSchema, default: () => ({}) },
    // Private Rebuild settlement metadata, separate from replaceable Xray drafts.
    // No default: never infer applied listeners from a legacy document.
    rebuildAppliedExtraInbounds: { type: mongoose.Schema.Types.Mixed, select: false },
    rebuildSubscriberFingerprintDraft: { type: mongoose.Schema.Types.Mixed, select: false },
    rebuildSubscriberFingerprintPublished: { type: Boolean, select: false },
    rebuildAppliedCascadePortal: { type: mongoose.Schema.Types.Mixed, select: false },
    // Private guard only, not an applied-state or subscription receipt.
    rebuildExtraInboundRelayExitPins: { type: [String], default: undefined, select: false },

    // Virtual-specific configuration (only used when type === 'virtual')
    virtual: { type: virtualConfigSchema, default: () => ({}) },

    groups: [{
        type: mongoose.Schema.Types.ObjectId,
        ref: 'ServerGroup',
    }],
    
    // Dormant execution-binding CAS nonce, not endpoint/physical authority.
    executionBindingCheck: { type: String, select: false },

    // Physical identity for Rebuild MAIN. Only the verified enrollment writes
    // these leaves. Legacy cards remain sparse until an operator enrolls them.
    machineId: { type: String, match: /^[a-f0-9]{32}(?![\s\S])/ },
    sshHostKeySha256: { type: String, match: /^[a-f0-9]{64}(?![\s\S])/ },
    setupIdentityTrustSource: { type: String, enum: ['tofu', 'fingerprint', 'rotated'], select: false },

    ssh: {
        port: { type: Number, default: 22 },
        username: { type: String, default: 'root' },
        privateKey: { type: String, default: '' },
        password: { type: String, default: '' },
    },
    
    paths: {
        config: { type: String, default: '/etc/hysteria/config.yaml' },
        cert: { type: String, default: '/etc/hysteria/cert.pem' },
        key: { type: String, default: '/etc/hysteria/key.pem' },
    },
    
    outbounds: { type: [outboundSchema], default: [] },
    aclRules: { type: [String], default: [] },
    
    active: { type: Boolean, default: true },
    status: { type: String, enum: ['online', 'offline', 'unknown', 'error', 'syncing'], default: 'offline' },
    lastError: { type: String, default: '' },
    lastSync: { type: Date, default: null },

    // Agent & Xray version info (populated by health checks)
    xrayVersion: { type: String, default: '' },
    agentVersion: { type: String, default: '' },
    agentStatus: { type: String, enum: ['online', 'offline', 'unknown'], default: 'unknown' },
    agentLastSeen: { type: Date, default: null },
    onlineUsers: { type: Number, default: 0 },
    maxOnlineUsers: { type: Number, default: 0 },
    healthFailures: { type: Number, default: 0 },
    
    traffic: {
        tx: { type: Number, default: 0 },
        rx: { type: Number, default: 0 },
        lastUpdate: { type: Date, default: null },
    },
    
    rankingCoefficient: { type: Number, default: 1.0 },
    settings: { type: Object, default: {} },
    customConfig: { type: String, default: '' },
    useCustomConfig: { type: Boolean, default: false },
    useTlsFiles: { type: Boolean, default: false },
    initScript: { type: String, default: '' },

    // Cascade topology fields
    cascadeRole: {
        type: String,
        enum: ['standalone', 'portal', 'relay', 'bridge'],
        default: 'standalone',
    },
    // An absent draft preserves legacy Rebuild routing and publication.
    cascadePortal: { type: cascadePortalSchema, default: undefined },
    mapPosition: {
        x: { type: Number, default: null },
        y: { type: Number, default: null },
    },
    country: { type: String, default: '' },

}, { timestamps: true, toObject: { transform: hidePhysicalIdentity }, toJSON: { transform: hidePhysicalIdentity } });

// One IP may host at most one node per protocol type. Virtual nodes have no IP
// (null), so the partial filter excludes them from the unique constraint.
hyNodeSchema.index(
    { ip: 1, type: 1 },
    { unique: true, partialFilterExpression: { ip: { $type: 'string' } } }
);
hyNodeSchema.index({ active: 1 });
hyNodeSchema.index({ groups: 1 });
hyNodeSchema.index({ status: 1 });

// Type-conditional validation: hysteria/xray require ip; virtual requires either
// a non-empty sources list (manual) or a sourceGroup (group mode), and must not
// reference another virtual node (anti-cycle).
hyNodeSchema.pre('validate', function(next) {
    // The embedded Xray schema also exists on other card types and may be cast
    // before the parent's type is set. Seed only after the real type is known.
    if (this.$isNew && this.type === 'xray' && this.xray && this.get('xray.realityGuard.mode') === undefined) {
        this.set('xray.realityGuard.mode', 'off');
    }
    if (this.type === 'virtual') {
        const v = this.virtual || {};
        if (v.selectMode === 'manual' && (!v.sources || v.sources.length === 0)) {
            return next(new Error('Virtual node (manual): at least one source required'));
        }
        if (v.selectMode === 'group' && !v.sourceGroup) {
            return next(new Error('Virtual node (group): sourceGroup required'));
        }
        return next();
    }
    if (!this.ip) {
        return next(new Error(`Node type ${this.type} requires ip`));
    }
    if ((this.$isNew || this.isModified('xray')) && vlessEncryption.hasEnabledInbound(this.xray)) {
        // A create's document field is not a health observation. A trusted
        // caller doing a fresh health read may pass it out-of-band via $locals.
        // Query-based writers must run versionError against their held preimage.
        const trustedVersion = this.$locals.vlessEncryptionXrayVersion
            ?? (!this.$isNew && !this.isModified('xrayVersion') ? this.xrayVersion : undefined);
        const error = vlessEncryption.versionError(this.xray, trustedVersion);
        if (error) return next(new Error(error));
        try {
            for (const inbound of [this.xray, ...(this.xray.extraInbounds || [])]) {
                if (inbound?.vlessEncryption !== true) continue;
                if (!vlessEncryption.buildClientEncryption(inbound)) throw new Error();
                vlessEncryption.buildServerDecryption(inbound);
            }
        } catch {
            return next(new Error('VLESS Encryption keys must be prepared by the panel.'));
        }
    }
    return next();
});

hyNodeSchema.virtual('serverAddress').get(function() {
    if (this.type === 'virtual') return '';
    const host = this.domain || this.ip;
    return `${host}:${this.portRange}`;
});

hyNodeSchema.methods.getSubscriptionAddress = function() {
    if (this.type === 'virtual') return '';
    const host = this.domain || this.ip;
    if (this.portRange && this.portRange.includes('-')) {
        return `${host}:${this.portRange}`;
    }
    return `${host}:${this.port}`;
};

module.exports = mongoose.model('HyNode', hyNodeSchema);
