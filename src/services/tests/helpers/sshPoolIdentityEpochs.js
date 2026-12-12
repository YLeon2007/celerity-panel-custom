'use strict';

// Mirror the pool's card and pin scope without starting the management singleton.
module.exports = function sshPoolIdentityEpochs() {
    const epochs = new Map();
    return {
        identityEpoch(cardId, options) {
            return epochs.get(String(cardId))?.get(options?.expectedHostKeySha256) ?? 0;
        },
        invalidateIdentityConnections(nodeId, oldPin) {
            const id = String(nodeId);
            const pins = epochs.get(id) ?? new Map();
            const next = Symbol();
            pins.set(undefined, next);
            pins.set(oldPin, next);
            epochs.set(id, pins);
        },
    };
};