'use strict';

function ownValue(obj, key) {
    try { return Object.getOwnPropertyDescriptor(obj, key)?.value; }
    catch { return undefined; }
}

function deletionApplied(result, input) {
    if (!result || ownValue(result, 'allowed') !== true || ownValue(result, 'previewId') !== input.expectedPreview) return false;
    // Older writers return only the settled report. Never accept contradictory outcome fields.
    if (Object.hasOwn(result, 'status') && !['applied', 'succeeded'].includes(ownValue(result, 'status'))) return false;
    if (Object.hasOwn(result, 'deleteOutcome') && ownValue(result, 'deleteOutcome') !== 'applied') return false;
    if (Object.hasOwn(result, 'deleted') && ownValue(result, 'deleted') !== input.linkId) return false;
    if (Object.hasOwn(result, 'executionMode') && ownValue(result, 'executionMode') !== 'rebuild') return false;
    return ownValue(result, 'noChanges') !== true && ownValue(result, 'transitBlocked') !== true &&
        !Object.hasOwn(result, 'removalRefusal') && !Object.hasOwn(result, 'error');
}

module.exports = { deletionApplied };