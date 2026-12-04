const mongoose = require('mongoose');
const { ROUTE_GROUP_MODE, FOLLOW_RELAY_MODE, FOLLOW_RELAY_VERSION } = require('../domain/l2tpRoutingSelection');
const { validAppliedAccountMap } = require('../../../services/rebuildAccountExitGuard');

const { stages, validPercent } = require('../../../services/rebuildInstallProgress');
const strictType = test => value => {
    if (!test(value)) throw new TypeError('Invalid install progress type');
    return value;
};
const installProgressSchema = new mongoose.Schema({
    stage: { type: String, enum: stages, required: true, set: strictType(v => typeof v === 'string') },
    percent: { type: Number, required: true, min: 0, max: 100, set: strictType(Number.isInteger),
        validate(v) { return validPercent(this.stage, v); } },
    at: { type: Date, required: true, set: strictType(v => v instanceof Date && Number.isFinite(v.getTime())) },
}, { _id: false, versionKey: false, strict: 'throw' });

const DESIRED_STATES = ['absent', 'installed'];
const STATUSES = [
    'not_installed',
    'queued',
    'preflight',
    'installing',
    'installed',
    'degraded',
    'drifted',
    'removing',
    'error',
    'role_lost',
];

const relayL2tpStateSchema = new mongoose.Schema({
    node: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'HyNode',
        required: true,
        unique: true,
        index: true,
    },
    desiredState: {
        type: String,
        enum: DESIRED_STATES,
        default: 'absent',
        required: true,
    },
    status: {
        type: String,
        enum: STATUSES,
        default: 'not_installed',
        required: true,
    },

    pskEncrypted: { type: String, default: '', select: false },
    pskHint: { type: String, default: '' },
    secretRevision: { type: Number, default: 0 },
    // Written with a PPP drift operation in one transaction. User credential
    // edits write this document too, so MongoDB detects concurrent changes.
    pppDriftQueueFence: { type: Number, default: 0 },

    clientCidr: { type: String, default: '10.66.0.0/24' },
    localAddress: { type: String, default: '10.66.0.1' },
    poolStart: { type: String, default: '' },
    poolEnd: { type: String, default: '' },
    dnsServers: { type: [String], default: ['9.9.9.9'] },
    mtu: { type: Number, default: null },
    mru: { type: Number, default: null },

    tproxyPort: { type: Number, default: null },
    fwmark: { type: Number, default: null },
    routeTable: { type: Number, default: null },
    routingMode: {
        type: String,
        enum: [ROUTE_GROUP_MODE, FOLLOW_RELAY_MODE],
        default: ROUTE_GROUP_MODE,
    },
    routingVersion: {
        type: Number,
        required() { return this.routingMode === FOLLOW_RELAY_MODE; },
        validate(value) { return this.routingMode === FOLLOW_RELAY_MODE && value === FOLLOW_RELAY_VERSION; },
    },
    routeGroup: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'CascadeRouteGroup',
        required() {
            return !(this.routingMode === FOLLOW_RELAY_MODE && this.routingVersion === FOLLOW_RELAY_VERSION)
                && (this.desiredState === 'installed' || this.status === 'installed');
        },
        default: null,
    },
    // Transactional fence: cutover writes the installed L2TP owner so a
    // concurrent state transition cannot commit unseen by the replacement.
    replacementFence: { type: Number, default: 0 },
    appliedTopologyRevision: { type: Number, default: null },
    activePathKey: { type: String, default: '' },

    managedVersion: { type: String, default: '' },
    configFingerprint: { type: String, default: '' },
    backupId: { type: String, default: '' },
    // Settled only by Apply against this exact installation/backup. Missing
    // means legacy/no overrides; never synthesize an array on old documents.
    rebuildAppliedAccountMap: { type: mongoose.Schema.Types.Mixed, select: false, validate: validAppliedAccountMap },
    // Rebuild-only first-install ownership. Keep it across follow-relay Apply;
    // backupId is an ownership witness, not permission to restore an old MAIN.
    rebuildInstallToken: { type: String, select: false },
    rebuildMachineId: { type: String, select: false },
    installProgress: { type: installProgressSchema, default: undefined },
    operationId: {
        type: mongoose.Schema.Types.ObjectId,
        ref: 'L2tpOperation',
        default: null,
    },
    installedAt: { type: Date, default: null },
    lastVerifiedAt: { type: Date, default: null },
    lastSyncAt: { type: Date, default: null },
    lastErrorCode: { type: String, default: '' },
    lastError: { type: String, default: '' },
}, { timestamps: true });

module.exports = mongoose.model('RelayL2tpState', relayL2tpStateSchema);
