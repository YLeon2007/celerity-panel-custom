'use strict';

const { Schema, model } = require('mongoose');
const { steps, statuses, results, errors, kinds } = require('../services/rebuildOperationProgress');
const { types, metrics, nodePattern } = require('../services/rebuildOperationTiming');
const { codes: setupLogCodes, isoTime, maxSetupLog, validSetupFileBytes } = require('../services/setupOperationLog');
const { nativeDetailCodes } = require('../services/rebuildOrdinaryScopedNativeDiagnostics');
const { ordinaryScopedReasons, pythonStdlibMissing, activationRefusalCode, scopedUnknownCode, activationDetailCodes, pinDiffs, acquisitionReasons } = require('../services/rebuildOrdinaryScopedRefusals');
const phase = {
    step: { type: String, enum: steps }, nodeName: String, index: Number, count: Number,
};
const stage = new Schema({ ...phase, startedAt: Date }, { _id: false, strict: 'throw' });
const event = new Schema({ ...phase, at: Date, result: { type: String, enum: results },
    error: { type: String, enum: errors }, type: { type: String, enum: types }, metric: { type: String, enum: metrics },
    nodeId: { type: String, match: nodePattern }, durationMs: Number, count: Number, errors: Number,
    incomplete: Boolean, failed: Boolean }, { _id: false, strict: 'throw' });
const setupEvent = new Schema({ at: { type: String, required: true, validate: at => !!isoTime(at) },
    code: { type: String, required: true, enum: setupLogCodes },
    fileBytes: { type: Number, validate(value) { return validSetupFileBytes(this.code, value); } },
}, { _id: false, strict: 'throw' });

// All detail expires. This is not an admission registry.
const schema = new Schema({ _id: String, binding: String, kind: { type: String, enum: kinds }, status: { type: String, enum: statuses },
    completed: Number, total: Number, current: stage,
    work: new Schema({ stepNumber: Number, stepCount: Number, completedWeight: Number, totalWeight: Number }, { _id: false, strict: 'throw' }),
    error: { type: String, enum: errors }, events: { type: [event], default: undefined },
    nodeId: { type: String, match: /^[a-f0-9]{24}(?![\s\S])/ },
    ordinaryRecoveryStages: { type: [new Schema({ nodeId:String, stageId:String, authority:String },
        { _id:false, strict:'throw' })], default:undefined, select:false },
    ordinaryRecoverySlot: { type:Number, min:0, max:255, select:false },
    ordinaryRecoveryDispatch: { type: Schema.Types.Mixed, select: false },
    deleteRelease: { type: String, enum: ['committed','not-committed'], select: false },
    setupLog: { type: [setupEvent], default: undefined, validate: rows => rows.length <= maxSetupLog },
    reserveActivationFailure: new Schema({ stage: String, code: String, role: String, profile: String, detail: String,
        controllerDiff: { type: [String], default: undefined } }, { _id: false, strict: 'throw' }),
    transitRefusal: new Schema({ code: { type: String, enum: [ordinaryScopedReasons.NATIVE_READINESS, ordinaryScopedReasons.WINDOW_READINESS,
        pythonStdlibMissing, activationRefusalCode, scopedUnknownCode] },
        detail: { code: { type: String, enum: [...nativeDetailCodes, ...activationDetailCodes, pythonStdlibMissing] },
            nodeId: { type: String, match: /^[a-f0-9]{24}(?![\s\S])/ },
            profile: { type: String, enum: ['main', 'bridge'] }, pinDiff: { type: String, enum: pinDiffs },
            reason: { type: String, enum: acquisitionReasons } },
    }, { _id: false, strict: 'throw' }),
    revision: Number, updatedAt: Date, finishedAt: Date, expiresAt: Date,
}, { strict: 'throw', versionKey: false, collection: 'rebuild_operations' });
schema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
schema.index({ ordinaryRecoverySlot: 1 }, { name:'ordinary_recovery_slot_unique', unique:true,
    partialFilterExpression:{ordinaryRecoverySlot:{$exists:true}} });
schema.index({ binding: 1, finishedAt: -1, _id: -1 }, { partialFilterExpression: { finishedAt: { $exists: true } } });
module.exports = model('RebuildOperation', schema);
