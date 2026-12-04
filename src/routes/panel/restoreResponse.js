'use strict';

const logger = require('../../utils/logger');

function sendRestoreError(res, error) {
    // These messages are safe through the stock response sanitizer and match
    // the existing clients' string `error` contract. Never log child argv.
    switch (error?.code) {
    case 'REBUILD_BUSY':
        return res.status(409).json({ code: 'REBUILD_BUSY', error: 'Another database or Rebuild operation holds the writer lock.' });
    case 'BACKUP_RESTORE_INVALID_ARCHIVE':
        return res.status(400).json({ code: 'BACKUP_RESTORE_INVALID_ARCHIVE', error: 'Unsupported or invalid panel backup archive.' });
    case 'BACKUP_RESTORE_UNCONFIRMED':
        logger.error('[Restore] Restore or writer-lock handback not confirmed');
        return res.status(409).json({ code: 'BACKUP_RESTORE_UNCONFIRMED', retryAllowed: false,
            error: 'Restore or writer-lock release could not be confirmed. Do not retry; check the database and writer lock.' });
    default:
        logger.error('[Restore] Could not prepare backup for restore');
        return res.status(500).json({ error: 'Could not prepare backup for restore.' });
    }
}

module.exports = { sendRestoreError };
