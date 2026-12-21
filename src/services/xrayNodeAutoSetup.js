'use strict';

function isXrayBridge(node) {
    return node.type === 'xray' && node.cascadeRole === 'bridge';
}

// A bridge only stages Xray. Its runtime config belongs to cascade deployment.
async function setupXrayForRole(node, { restartService = true, nodeLock, progress } = {}) {
    const nodeSetup = require('./nodeSetup');
    const bridge = isXrayBridge(node);
    progress?.plan(['snapshot', 'ssh-connect', 'identity', 'core-install', 'node-config',
        ...(bridge ? [] : [...(restartService ? ['service-start'] : []), 'agent-install', 'verify']), 'finish']);
    if (!bridge) {
        const { publicationField } = require('./rebuildExtraInboundPublication');
        const verify = require('./rebuildRelayRoleGuard').nodeWriteVerifier(node);
        const beforeInstall = !verify || node.get(publicationField) === undefined ? undefined : async () => {
            // Full setup can replace MAIN before a later failure is reported.
            // Revoke before handing it the host, not on a success-only path.
            await verify();
            const result = await require('../models/hyNodeModel').updateOne({_id:node._id,
                [publicationField]:{$eq:node.get(publicationField),$exists:true}},{$unset:{[publicationField]:''}},
            {timestamps:false,writeConcern:{w:'majority'}});
            if (result.acknowledged !== true || result.matchedCount !== 1) throw new Error('Rebuild publication changed');
            node.set(publicationField, undefined);
        };
        return nodeSetup.setupXrayNodeWithAgent(node, { restartService, ...(beforeInstall && { beforeInstall }),
            ...(nodeLock && { nodeLock }), ...(progress && { progress }) });
    }

    const result = await nodeSetup.setupXrayNode(node, { restartService: false, exitOnly: true, ...(progress && { progress }) });
    if (result.success) {
        result.logs = result.logs || [];
        result.logs.push('[Bridge] Xray installed. Create a cascade link to deploy bridge config.');
    }
    return result;
}

module.exports = { isXrayBridge, setupXrayForRole };
