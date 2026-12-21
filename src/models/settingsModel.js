/**
 * Panel settings model
 */

const mongoose = require('mongoose');

const routingProfiles = ['routing', 'routingIos'];
const geoFields = ['geoipUrl', 'geositeUrl', 'useChunkFiles'];
const MAX_GEO_URL_LENGTH = 2048;

function normalizeGeoUrl(value) {
    if (typeof value !== 'string') return null;
    const url = value.trim();
    if (!url) return '';
    // Reject inputs that the URL parser would silently repair.
    if (url.length > MAX_GEO_URL_LENGTH || !/^https:\/\/[^/?#]/i.test(url) || /[\s\\\x00-\x1f\x7f]/.test(url)) return null;
    try {
        const parsed = new URL(url);
        return parsed.hostname && !parsed.username && !parsed.password ? url : null;
    } catch {
        return null;
    }
}

const settingsSchema = new mongoose.Schema({
    _id: {
        type: String,
        default: 'settings',
    },
    
    loadBalancing: {
        enabled: { type: Boolean, default: false },
        hideOverloaded: { type: Boolean, default: false },
        // Hide nodes the health checker marked as offline/error (status-based filter).
        // Default true: one dead node can break HAPP/v2rayTun/sing-box urltest groups.
        hideOffline: { type: Boolean, default: true },
    },
    
    // The map's virtual Internet icon has no HyNode document to store mapPosition.
    networkMap: {
        internetPosition: {
            x: { type: Number, default: null },
            y: { type: Number, default: null },
        },
    },

    deviceGracePeriod: { type: Number, default: 15 },
    
    cache: {
        subscriptionTTL: { type: Number, default: 3600 },
        userTTL: { type: Number, default: 900 },
        onlineSessionsTTL: { type: Number, default: 10 },
        activeNodesTTL: { type: Number, default: 30 },
    },
    
    rateLimit: {
        subscriptionPerMinute: { type: Number, default: 100 },
        authPerSecond: { type: Number, default: 200 },
    },
    
    sshPool: {
        enabled: { type: Boolean, default: true },
        maxIdleTime: { type: Number, default: 120 },        // seconds
        keepAliveInterval: { type: Number, default: 30 },   // seconds
        connectTimeout: { type: Number, default: 15 },      // seconds
        maxRetries: { type: Number, default: 2 },
    },
    
    nodeAuth: {
        // Allow nodes to connect to panel auth API with self-signed/invalid SSL
        // Enable if panel uses HTTP or self-signed certificate
        insecure: { type: Boolean, default: true },
    },

    lastInitScript: { type: String, default: '' },
    
    backup: {
        enabled: { type: Boolean, default: false },
        intervalHours: { type: Number, default: 24 },       // interval in hours
        keepLast: { type: Number, default: 7 },             // how many to keep locally
        lastBackup: { type: Date, default: null },          // last backup timestamp
        
        // S3 settings (optional)
        s3: {
            enabled: { type: Boolean, default: false },
            endpoint: { type: String, default: '' },        // for MinIO and similar
            region: { type: String, default: 'us-east-1' },
            bucket: { type: String, default: '' },
            prefix: { type: String, default: 'backups' },   // prefix in bucket
            accessKeyId: { type: String, default: '' },
            secretAccessKey: { type: String, default: '' },
            keepLast: { type: Number, default: 30 },        // how many to keep in S3
        },
    },

    webhook: {
        enabled: { type: Boolean, default: false },
        url: { type: String, default: '' },
        secret: { type: String, default: '' },
        // empty = all events; non-empty = only listed events
        events: { type: [String], default: [] },
        // Disk-space alert thresholds for the panel host (issue #103)
        diskWarnPct: { type: Number, default: 15 }, // warn when free space % < this
        diskCritGb: { type: Number, default: 1 },   // critical when free space < this many GiB
    },

    subscription: {
        supportUrl:     { type: String, default: '' },
        webPageUrl:     { type: String, default: '' },
        happProviderId: { type: String, default: '' },
        logoUrl:        { type: String, default: '' },
        pageTitle:      { type: String, default: '' },
        updateInterval: { type: Number, default: 12 },
        // Stock sing-box rejects the encryption field; enable only for compatible forks.
        singboxVlessEncryption: { type: Boolean, default: false },
        buttons: {
            type: [{
                _id: false,
                label: { type: String, default: '' },
                url:   { type: String, default: '' },
                icon:  { type: String, default: '' },
            }],
            default: [],
        },
        happ: {
            announce:     { type: String, default: '' },
            hideSettings: { type: Boolean, default: false },
            notifyExpire: { type: Boolean, default: false },
            alwaysHwid:   { type: Boolean, default: false },
            // HAPP No Limit Mode (raises the xray-core RAM limit). Sent only to
            // HAPP on iOS, where the Network Extension is capped at ~50 MB.
            noLimitIos:   { type: Boolean, default: false },
            pingType:     { type: String, enum: ['', 'proxy', 'proxy-head', 'tcp', 'icmp'], default: '' },
            pingUrl:      { type: String, default: '' },
            colorProfile: { type: String, default: '' },
            hwid: {
                mode: { type: String, enum: ['off', 'permissive', 'strict'], default: 'off' },
                inactiveDeviceCleanupDays: { type: Number, default: 90 },
                upsertRateLimitPerMinute: { type: Number, default: 60 },
                // HAPP popup text shown when device limit is reached (HAPP only).
                maxDevicesAnnounce: { type: String, default: '' },
                // Fake server name shown to non-HWID clients in strict mode
                // (Hiddify, Clash, Shadowrocket, sing-box, v2rayNG without x-hwid, etc.).
                notSupportedRemark: { type: String, default: '' },
                // Fake server name shown to any client when its device limit is reached.
                maxDevicesRemark: { type: String, default: '' },
            },
        },

        // Soft-block for invalid subscriptions (expired / disabled / traffic exceeded).
        // Instead of a 403, serve a valid subscription whose servers are fake
        // locations named after the admin text. Shown to all clients.
        // remark = fake locations; announce = Happ popup + HTML banner;
        // title  = optional subscription name override (empty = keep normal title).
        softBlock: {
            enabled: { type: Boolean, default: false },
            expired:         { remark: { type: String, default: '' }, announce: { type: String, default: '' }, title: { type: String, default: '' } },
            disabled:        { remark: { type: String, default: '' }, announce: { type: String, default: '' }, title: { type: String, default: '' } },
            trafficExceeded: { remark: { type: String, default: '' }, announce: { type: String, default: '' }, title: { type: String, default: '' } },
        },
    },

    deployment: {
        completed:   { type: Boolean, default: false },
        profile:     { type: String, enum: ['', 'self-host', 'remote'], default: '' },
        completedAt: { type: Date, default: null },
        // Single private onboarding receipt. The browser receives a narrow,
        // session-bound projection, never this persistence object.
        setupTask:   { type: mongoose.Schema.Types.Mixed, select: false },
    },

    // Opt-in Xray access-logs collection & analytics. Disabled by default so
    // the pipeline stays completely inert (no node provisioning, no ingest)
    // until an admin explicitly turns it on.
    accessLogs: {
        // Admin-requested state. Runtime reconciliation flips `state` as the
        // per-node provisioning progresses.
        enabled: { type: Boolean, default: false },
        state: {
            type: String,
            enum: ['disabled', 'enabling', 'active', 'disabling', 'error'],
            default: 'disabled',
        },
        // Retention window (days). Mapped to a native ClickHouse TTL on the
        // access_events table; still admin-configurable.
        retentionDays: { type: Number, default: 30 },
        // External ClickHouse connection. The password is AES-encrypted at rest
        // (cryptoService); everything analytical runs on this server, not the
        // panel. Empty host = feature not backed by storage.
        clickhouse: {
            host: { type: String, default: '' },
            port: { type: Number, default: 8123 },
            database: { type: String, default: 'default' },
            username: { type: String, default: 'default' },
            passwordEncrypted: { type: String, default: '' },
            secure: { type: Boolean, default: false },
        },
        // Which nodes ship access logs: all eligible xray nodes, or a subset.
        nodeScope: { type: String, enum: ['all', 'selected'], default: 'all' },
        nodeIds: { type: [String], default: [] },
        // Privacy: mask client IPs before storage. When on, exact source-IP
        // search is not possible (documented in the UI).
        maskClientIp: { type: Boolean, default: false },
        // Full ingest endpoint pushed to agents; empty = derive from BASE_URL.
        ingestUrl: { type: String, default: '' },
        lastEnabledAt: { type: Date, default: null },
        // Aggregate ingest counters for the settings dashboard.
        stats: {
            ingestedBatches: { type: Number, default: 0 },
            rejectedBatches: { type: Number, default: 0 },
            duplicateBatches: { type: Number, default: 0 },
            lastIngestAt: { type: Date, default: null },
        },
    },

    realityGuard: {
        enabled: { type: Boolean }, // Absent means off; never seed this opt-in.
    },

    homepage: {
        mode: { type: String, enum: ['nginx', 'custom'], default: 'nginx' },
        customHtml: { type: Buffer, default: null },
    },

    routing: {
        enabled: { type: Boolean, default: false },
        geoipUrl: { type: String },
        geositeUrl: { type: String },
        useChunkFiles: { type: Boolean },
        geoLastUpdated: { type: Number },
        rules: {
            type: [{
                _id: false,
                action:  { type: String, enum: ['direct', 'block'], default: 'direct' },
                type:    { type: String, enum: ['domain_suffix', 'domain_keyword', 'domain', 'geosite', 'geoip', 'ip_cidr'] },
                value:   { type: String },
                comment: { type: String, default: '' },
                enabled: { type: Boolean, default: true },
            }],
            default: [],
        },
        dns: {
            domestic: { type: String, default: '9.9.9.9' },
            dot:      { type: String, default: '' },
            doh:      { type: String, default: '' },
            remote:   { type: String, default: '' },
        },
    },

    // Optional HAPP iOS-specific split tunneling profile. When enabled and a
    // HAPP client is detected as iOS/iPadOS, this profile is used instead of
    // the default `routing` profile. Other clients keep using `routing`.
    routingIos: {
        enabled: { type: Boolean, default: false },
        geoipUrl: { type: String },
        geositeUrl: { type: String },
        useChunkFiles: { type: Boolean },
        geoLastUpdated: { type: Number },
        rules: {
            type: [{
                _id: false,
                action:  { type: String, enum: ['direct', 'block'], default: 'direct' },
                type:    { type: String, enum: ['domain_suffix', 'domain_keyword', 'domain', 'geosite', 'geoip', 'ip_cidr'] },
                value:   { type: String },
                comment: { type: String, default: '' },
                enabled: { type: Boolean, default: true },
            }],
            default: [],
        },
        dns: {
            domestic: { type: String, default: '9.9.9.9' },
            dot:      { type: String, default: '' },
            doh:      { type: String, default: '' },
            remote:   { type: String, default: '' },
        },
    },

    // Marzban legacy-link compatibility. When `enabled` is true the compat
    // middleware accepts incoming requests at /{path}/{token} (or /{salt}/{path}/{token}
    // when urlSalt is set), verifies the HMAC against jwtSecretEncrypted, and
    // delegates to the regular subscription pipeline. Stays inert until the
    // migration wizard finalizes — `enabled:false` is the safe default.
    migration: {
        marzban: {
            enabled:            { type: Boolean, default: false },
            path:               { type: String,  default: 'sub' },
            jwtSecretEncrypted: { type: String,  default: '' },
            // True if the source Marzban panel used XRAY_SUBSCRIPTION_URL_PREFIX
            // with a `*` placeholder — published URLs then look like
            // `https://host/<salt>/sub/<token>`. The salt segment is random per
            // user/link, so the compat regex only checks its shape, not value.
            acceptUrlSalt:      { type: Boolean, default: false },
            completedAt:        { type: Date,    default: null },
            stats: {
                imported: { type: Number, default: 0 },
                skipped:  { type: Number, default: 0 },
                errors:   { type: Number, default: 0 },
            },
        },
    },

}, { timestamps: true });

settingsSchema.statics.get = async function() {
    let settings = await this.findById('settings');
    if (!settings) {
        settings = await this.create({ _id: 'settings' });
    }
    return settings;
};

settingsSchema.statics.update = async function(updates) {
    const options = {
        new: true,
        upsert: true,
        setDefaultsOnInsert: true,
    };
    const profiles = routingProfiles.filter(prefix => geoFields.some(field => Object.hasOwn(updates, `${prefix}.${field}`)));
    if (!profiles.length) return this.findByIdAndUpdate('settings', { $set: updates }, options);

    const settings = { ...updates };
    for (const prefix of profiles) {
        for (const field of ['geoipUrl', 'geositeUrl']) {
            const key = `${prefix}.${field}`;
            if (!Object.hasOwn(settings, key)) continue;
            const value = normalizeGeoUrl(settings[key]);
            if (value === null) {
                const error = new Error('Geo file URLs must be valid HTTPS URLs without credentials.');
                error.code = 'INVALID_HAPP_GEO_URL';
                throw error;
            }
            settings[key] = value;
        }
    }

    // Save each selected profile's geo fields and version in the same write.
    // Retrying on version mismatch also handles two saves in the same second.
    const projection = profiles.flatMap(prefix => [...geoFields, 'geoLastUpdated'].map(field => `${prefix}.${field}`)).join(' ');
    for (let attempt = 0; attempt < 8; attempt++) {
        const previous = await this.findById('settings').select(projection).lean();
        const filter = { _id: 'settings' };
        const $set = { ...settings };
        for (const prefix of profiles) {
            const profile = previous?.[prefix];
            const version = profile?.geoLastUpdated;
            const versionKey = `${prefix}.geoLastUpdated`;
            filter[versionKey] = version ?? null;
            let changed = false;
            for (const field of geoFields) {
                const key = `${prefix}.${field}`;
                if (!Object.hasOwn($set, key)) continue;
                const empty = field === 'useChunkFiles' ? false : '';
                if ($set[key] === (profile?.[field] ?? empty)) delete $set[key];
                else changed = true;
            }
            if (changed) $set[versionKey] = Math.max(Math.floor(Date.now() / 1000), (version || 0) + 1);
        }
        try {
            const updated = await this.findOneAndUpdate(filter, { $set }, { ...options, upsert: !previous });
            if (updated) return updated;
        } catch (error) {
            // A competing upsert can insert the singleton after our read.
            if (previous || error.code !== 11000) throw error;
        }
    }
    throw new Error('Routing geo settings changed concurrently. Retry the save.');
};

module.exports = mongoose.model('Settings', settingsSchema);

