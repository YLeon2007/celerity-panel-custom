'use strict';

const listenerCollisionCode = 'REBUILD_LISTENER_COLLISION';
const collisions = new WeakMap();

// Keep the error code stable. Only this producer supplies context; the error
// never carries a node, inbound, profile or arbitrary caller-supplied fields.
function listenerCollisionError(port, nodeName, inboundTag) {
    const error = Object.assign(new Error(listenerCollisionCode), { code: listenerCollisionCode });
    collisions.set(error, Object.freeze({ port, nodeName, inboundTag }));
    return error;
}

const listenerCollisionForError = error => collisions.get(error);

module.exports = { listenerCollisionCode, listenerCollisionError, listenerCollisionForError };
