'use strict';

// Shared by the stock card action and the onboarding action. The adapters are
// the card route's existing imports; only the HTTP/progress host differs.
async function executePanelNodeSetup({ HyNode, setupIdentity, describeSetupIdentityError, withNodeWrite, describeRoleError,
    setupXrayForRole, isXrayBridge, nodeSetup, isSameVpsAsPanel, syncService, invalidateNodesCache, logger },
{ nodeId, body, ifMatch, isJson, translate, progress, checkCard, onAdmitted, onSuccess, confirmServiceStart, wizardTaskId }) {
    let setupStarted = false, confirmed;
    try {
        const approval = setupIdentity.parseSetupApproval(body, ifMatch, isJson);
        const heldOperation = wizardTaskId === undefined ? undefined : { kind: 'wizard', operationId: wizardTaskId };
        const reply = (status, body) => ({ status, body: { ...body, ...(confirmed && { identity: confirmed }) } });
        const result = await withNodeWrite(nodeId, async (options, current, verify, nodeLock) => {
            const node = current ?? await HyNode.findById(nodeId, '+setupIdentityTrustSource');

            if (!node) {
                return reply(404, { success: false, error: 'Нода не найдена', logs: [] });
            }

            if (node.type === 'virtual') {
                return reply(400, { success: false, error: 'Virtual nodes have no remote service to set up', logs: [] });
            }

            await checkCard?.(node, options);

            logger.info(`[Panel] Starting setup for node ${node.name} (type: ${node.type || 'hysteria'}, role: ${node.cascadeRole || 'standalone'})`);

            return setupIdentity.withSetupIdentity(node, async () => {
                await onAdmitted?.(node);
                const result = node.type === 'xray'
                    ? await setupXrayForRole(node, { nodeLock, ...(progress && { progress }) })
                    : await nodeSetup.setupNode(node, {
                        installHysteria: true,
                        setupPortHopping: !isSameVpsAsPanel(node),
                        restartService: true,
                        ...(confirmServiceStart && { confirmServiceStart }),
                        ...(progress && { progress }),
                    });
                if (setupStarted) await setupIdentity.verifySetupIdentity(node);

                if (result.success) {
                    if (node.type !== 'xray' && confirmServiceStart && !result.serviceStartConfirmed) {
                        return reply(200, { success: false });
                    }
                    let completion;
                    if (node.type === 'xray' && !isXrayBridge(node)) {
                        completion = await syncService.finishXraySetup(node, result.logs, {
                            agentToken: result.agentToken, writeOptions: options, verify: () => setupIdentity.verifySetupIdentity(node),
                        });
                        if (completion.success && completion.xray_verification !== 'unavailable') progress?.advance('finish', node.name);
                    } else {
                        progress?.advance('finish', node.name);
                        const updateFields = { status: node.cascadeRole === 'bridge' ? 'offline' : 'online',
                            lastSync: new Date(), lastError: '', healthFailures: 0 };
                        if (node.type !== 'xray') updateFields.useTlsFiles = result.useTlsFiles;
                        await verify();
                        await HyNode.findByIdAndUpdate(nodeId, { $set: updateFields }, options);
                    }
                    await invalidateNodesCache();
                    if (completion && !completion.success) return reply(502, completion);

                    await onSuccess?.(node, result, completion);

                    // Do not launch a detached classic redeploy here: it opens
                    // additional SSH sessions outside this Setup identity scope.
                    return reply(200, completion?.warning ? completion : {
                        success: true, message: 'Нода успешно настроена', logs: result.logs || [], ...completion,
                    });
                } else {
                    await verify();
                    await HyNode.findByIdAndUpdate(nodeId, {
                        $set: { status: 'error', lastError: result.error, healthFailures: 0 }
                    }, options);
                    await invalidateNodesCache();
                    return reply(500, { success: false, error: result.error, logs: result.logs || [] });
                }
            }, { ...approval, onVerified(identity) { confirmed = identity; setupStarted = true; } });
        }, { fullSetup: true, heldOperation });
        const receipt = result ?? { status: 404, body: { success: false, error: 'Нода не найдена', logs: [] } };
        return { ...receipt, outcome: !setupStarted ? 'refused' : result?.body.success === true ? 'succeeded' : 'unknown' };
    } catch (error) {
        const identityFailure = describeSetupIdentityError(error);
        if (identityFailure) {
            const { status, ...body } = identityFailure;
            return { status, typedRefusal: true, body: { success: false, ...body, logs: [], ...(confirmed && { identity: confirmed }) },
                outcome: setupStarted || body.code === 'SETUP_IDENTITY_OUTCOME_UNKNOWN' ? 'unknown' : 'refused' };
        }
        const conflict = describeRoleError(error, translate);
        if (conflict) {
            const { status, message, ...details } = conflict;
            return { status, typedRefusal: true, body: { success: false, error: message, logs: [], ...details }, outcome: setupStarted ? 'unknown' : 'refused' };
        }
        logger.error('[Panel] Setup error');
        return { status: 500, body: { success: false, error: 'Auto Setup failed', logs: [], ...(confirmed && { identity: confirmed }) }, outcome: 'unknown' };
    }
}

module.exports = executePanelNodeSetup;
