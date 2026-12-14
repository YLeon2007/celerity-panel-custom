'use strict';

const { Schema } = require('mongoose');
const embedded = { _id: false, versionKey: false, strict: 'throw' };
const id = { type: String, match: /^[a-f0-9]{24}$/, required: true };
const hopSchema = new Schema({
    linkId: id,
    family: { type: Number, enum: [4, 6], required: true },
}, embedded);
const pathSchema = new Schema({
    pathId: { type: String, match: /^[a-z0-9-]{1,64}$/, required: true },
    priority: { type: Number, min: 0, validate: Number.isSafeInteger, required: true },
    hops: { type: [hopSchema], default: undefined, required: true, validate: hops => hops.length > 0 },
}, embedded);

module.exports = new Schema({
    version: { type: Number, enum: [1], required: true },
    groupId: id,
    sourceNodeId: id,
    gatewayNodeId: id,
    paths: { type: [pathSchema], default: undefined, required: true, validate: paths => paths.length > 0 },
}, embedded);
