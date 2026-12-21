'use strict';

const errors = Object.freeze({
    INVALID: [400, 'Invalid Auto Setup identity request.'],
    NOT_FOUND: [404, 'Node not found.'],
    SESSION_REQUIRED: [403, 'An authenticated panel session is required.'],
    APPROVAL_REQUIRED: [409, 'Open the node card and confirm its SSH identity before Auto Setup. If onboarding is open, skip it first.'],
    LOCK_REQUIRED: [409, 'Auto Setup requires a shared node and cascade writer lock, which is unavailable in this mode.'],
    FENCE_LOST: [409, 'The Auto Setup writer is no longer held. Review the node before retrying.'],
    CLASSIC_LINKED: [409, 'Auto Setup is unavailable while this Classic node or an alias has a cascade dependency.'],
    LINKED: [409, 'This node or a node with the same SSH identity belongs to a chain. Use the link’s Preview/Apply to change its configuration. Remove the node from the chain before reinstalling it.'],
    REVIEW: [409, 'The node identity or SSH endpoint requires review in the node card.'],
    CREDENTIALS: [400, 'SSH credentials are not configured.'],
    STALE: [412, 'The node card changed. Reload it before running Auto Setup.'],
    KEY_MISMATCH: [409, 'The SSH host key did not match. Review the node identity; no automatic rotation was performed.'],
    MACHINE_MISMATCH: [409, 'The SSH server did not match the enrolled machine. Review the node identity.'],
    MACHINE_UNAVAILABLE: [409, 'The SSH server machine identity could not be verified.'],
    UNAVAILABLE: [503, 'The Auto Setup identity could not be verified.'],
    OUTCOME_UNKNOWN: [503, 'The identity write was not confirmed. Do not retry before reviewing the node and held writer lock.'],
});

const linkContext = new WeakMap();
const MAX_LINK_NAME = 96;

function projectLink(row) {
    const { _id, name } = row ?? {};
    const { Types: { ObjectId } } = require('mongoose');
    const id = _id instanceof ObjectId ? _id.toHexString() : _id;
    if (typeof id !== 'string' || id.length !== 24 || !/^[0-9a-f]{24}$/i.test(id)) return;
    // A link title is untrusted display text. Do not coerce objects, pass
    // markup/control characters, or cut an emoji in the middle of a pair.
    const title = typeof name === 'string' ? name
        .replace(/[<>\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/gu, ' ')
        .replace(/\s+/g, ' ').trim().slice(0, MAX_LINK_NAME).replace(/\p{Cs}$/u, '').trimEnd() : '';
    return { id, name: title || id };
}

class NodeSetupIdentityError extends Error {
    constructor(kind, link) {
        const [status, message] = errors[kind];
        super(message);
        this.code = `SETUP_IDENTITY_${kind}`;
        this.status = status;
        if (link != null && (kind === 'LINKED' || kind === 'CLASSIC_LINKED')) {
            const projected = projectLink(link);
            if (projected) linkContext.set(this, projected);
        }
    }
}

const identityError = (kind, link) => new NodeSetupIdentityError(kind, link);

function describeSetupIdentityError(error) {
    if (!(error instanceof NodeSetupIdentityError)) return null;
    const link = linkContext.get(error);
    return { status: error.status, code: error.code, error: error.message, ...(link && { links: [{ ...link }] }) };
}

// The outer production response sanitizer may project only these known-safe
// 503 codes; it must not pass through a dynamic message or private payload.
function publicSetupUnavailable(code) {
    if (code === 'SETUP_IDENTITY_UNAVAILABLE') return errors.UNAVAILABLE[1];
    if (code === 'SETUP_IDENTITY_OUTCOME_UNKNOWN') return errors.OUTCOME_UNKNOWN[1];
}

module.exports = { NodeSetupIdentityError, identityError, describeSetupIdentityError, publicSetupUnavailable };
