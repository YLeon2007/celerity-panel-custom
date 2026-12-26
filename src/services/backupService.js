/**
 * Backup Service - automatic MongoDB backups with optional S3 upload
 */

const { execFile, spawn } = require('child_process');
const { promisify } = require('util');
const path = require('path');
const fs = require('fs').promises;
const fsSync = require('fs');
const crypto = require('crypto');
const config = require('../../config');
const logger = require('../utils/logger');
const cryptoService = require('./cryptoService');
const { tmpdir } = require('node:os');
const { pipeline } = require('node:stream/promises');
const { makeLocks, REBUILD_LOCK_COLLECTION } = require('./rebuildLocks');
const { resetMainDrift } = require('./mainDrift');
const { stageDump, validDatabase, archiveByteLimit, EXCLUDED_COLLECTIONS, RESTORE_EXCLUDED_COLLECTIONS } = require('./backupRestoreArchive');

const execFileAsync = promisify(execFile);
const BACKUP_FILE_PREFIX = 'celerity-backup-';
const LEGACY_BACKUP_FILE_PREFIXES = ['hysteria-backup-'];
const BACKUP_FILE_PREFIXES = [BACKUP_FILE_PREFIX, ...LEGACY_BACKUP_FILE_PREFIXES];
const restoreWriters = new Set();
let restoreStopping = false;

function stopRestoreWrites() {
    restoreStopping = true;
    // Join admission, the original child's close, and exact-owner handback.
    // Read-only preflight may still be running, but can no longer dispatch.
    return Promise.allSettled(restoreWriters);
}

// Lazy-load S3 client (only when needed)
let s3Client = null;

function normalizeS3Prefix(prefix) {
    return String(prefix || 'backups').trim().replace(/^\/+|\/+$/g, '');
}

function buildS3Key(prefix, fileName) {
    const normalizedPrefix = normalizeS3Prefix(prefix);
    return normalizedPrefix ? `${normalizedPrefix}/${fileName}` : fileName;
}

function isBackupFileName(name) {
    return BACKUP_FILE_PREFIXES.some(prefix => name.startsWith(prefix)) && name.endsWith('.tar.gz');
}

function isBackupKeyForPrefix(key, prefix) {
    const normalizedPrefix = normalizeS3Prefix(prefix);
    return BACKUP_FILE_PREFIXES.some(filePrefix => key.startsWith(buildS3Key(normalizedPrefix, filePrefix))) && key.endsWith('.tar.gz');
}

function createS3Client(s3, secretAccessKey) {
    const { S3Client } = require('@aws-sdk/client-s3');
    return new S3Client({
        region: s3.region || 'us-east-1',
        endpoint: s3.endpoint || undefined,
        credentials: { accessKeyId: s3.accessKeyId, secretAccessKey },
        forcePathStyle: !!s3.endpoint,
        // S3-compatible endpoints may only support standard PUT/GET framing.
        ...(s3.endpoint ? {
            requestChecksumCalculation: 'WHEN_REQUIRED',
            responseChecksumValidation: 'WHEN_REQUIRED',
        } : {}),
    });
}

function getS3Client(settings) {
    const s3 = settings?.backup?.s3;
    if (!s3Client && s3?.enabled) {
        try {
            s3Client = createS3Client(s3, cryptoService.decryptSafe(s3.secretAccessKey));
        } catch (err) {
            logger.error(`[Backup] Failed to initialize S3 client: ${err.message}`);
            return null;
        }
    }
    return s3Client;
}

/**
 * Create MongoDB backup
 */
async function createBackup(settings, progress) {
    const backupDir = path.join(__dirname, '../../backups');

    await fs.mkdir(backupDir, { recursive: true });

    const timestamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const backupName = `${BACKUP_FILE_PREFIX}${timestamp}`;
    const archivePath = path.join(backupDir, `${backupName}.tar.gz`);
    const staging = await fs.mkdtemp(path.join(backupDir, '.backup-'));
    const backupPath = path.join(staging, backupName);
    const privateArchive = path.join(staging, 'archive.tar.gz');

    try {
        const mongoUri = config.MONGO_URI;

        logger.info(`[Backup] Starting backup: ${backupName}`);
        await execFileAsync('mongodump', ['--uri', mongoUri, '--out', backupPath, '--gzip']);
        // Keep the legacy dump scope, but never publish transient ownership or
        // the baseline for comparisons with the currently installed MAIN.
        for (const entry of await fs.readdir(backupPath, { withFileTypes: true })) {
            if (!entry.isDirectory()) continue;
            for (const collection of EXCLUDED_COLLECTIONS) {
                for (const suffix of ['bson.gz', 'metadata.json.gz']) {
                    await fs.rm(path.join(backupPath, entry.name, `${collection}.${suffix}`), { force: true });
                }
            }
        }
        progress?.complete();
        progress?.stage('archive');
        await execFileAsync('tar', ['-czf', privateArchive, '-C', staging, backupName]);
        await fs.chmod(privateArchive, 0o600);
        await fs.link(privateArchive, archivePath);
        logger.info(`[Backup] Archive created: ${archivePath}`);
        await fs.rm(backupPath, { recursive: true });

        const stats = await fs.stat(archivePath);
        const sizeMB = (stats.size / 1024 / 1024).toFixed(2);
        progress?.complete();

        let s3 = {
            enabled: !!settings?.backup?.s3?.enabled,
            success: false,
            skipped: !settings?.backup?.s3?.enabled,
            key: null,
            error: null,
        };

        if (settings?.backup?.s3?.enabled) {
            try {
                progress?.stage('s3');
                s3 = await uploadToS3(archivePath, `${backupName}.tar.gz`, settings, progress);
            } catch (error) {
                s3 = {
                    enabled: true,
                    success: false,
                    skipped: false,
                    key: null,
                    error: error.message,
                };
                logger.error(`[Backup] S3 upload error: ${error.message}`);
            }
        }

        const keepLast = settings?.backup?.keepLast || 7;
        progress?.stage('rotation');
        await rotateBackups(backupDir, keepLast, progress);

        const Settings = require('../models/settingsModel');
        await Settings.update({ 'backup.lastBackup': new Date() });

        logger.info(`[Backup] Completed: ${backupName} (${sizeMB} MB)`);

        return {
            success: true,
            filename: `${backupName}.tar.gz`,
            path: archivePath,
            size: stats.size,
            sizeMB: parseFloat(sizeMB),
            s3,
        };

    } catch (error) {
        logger.error(`[Backup] Error: ${error.message}`);
        throw error;
    } finally {
        await fs.rm(staging, { recursive: true, force: true }).catch(() => {});
    }
}

/**
 * Upload file to S3
 */
async function uploadToS3(filePath, fileName, settings, progress) {
    const client = getS3Client(settings);
    if (!client) {
        throw new Error('S3 client not available');
    }

    const { PutObjectCommand } = require('@aws-sdk/client-s3');
    const fileStream = fsSync.createReadStream(filePath);
    const stats = await fs.stat(filePath);

    const bucket = settings.backup.s3.bucket;
    const key = buildS3Key(settings.backup.s3.prefix, fileName);

    logger.info(`[Backup] Uploading to S3: ${bucket}/${key}`);

    await client.send(new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        Body: fileStream,
        ContentLength: stats.size,
        ContentType: 'application/gzip',
    }));

    logger.info(`[Backup] Uploaded to S3: ${key}`);
    progress?.complete();

    // Rotate in S3 if configured
    if (settings.backup.s3.keepLast) {
        progress?.stage('s3-rotation');
        await rotateS3Backups(settings, progress);
    }

    return {
        enabled: true,
        success: true,
        skipped: false,
        key,
        error: null,
    };
}

/**
 * Rotate backups in S3
 */
async function rotateS3Backups(settings, progress) {
    const client = getS3Client(settings);
    if (!client) {
        progress?.failStep?.();
        return;
    }
    
    try {
        const { ListObjectsV2Command, DeleteObjectCommand } = require('@aws-sdk/client-s3');
        
        const bucket = settings.backup.s3.bucket;
        const prefix = normalizeS3Prefix(settings.backup.s3.prefix);
        const keepLast = settings.backup.s3.keepLast || 7;
        
        const listResults = await Promise.all(BACKUP_FILE_PREFIXES.map(filePrefix => client.send(new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: buildS3Key(prefix, filePrefix),
        }))));
        const contents = listResults.flatMap(result => result.Contents || []);

        if (contents.length <= keepLast) {
            progress?.complete();
            return;
        }
        
        // Sort by date (oldest first)
        const sorted = contents
            .filter(obj => isBackupKeyForPrefix(obj.Key, prefix))
            .sort((a, b) => a.LastModified - b.LastModified);
        
        // Delete excess
        const toDelete = sorted.slice(0, sorted.length - keepLast);
        
        for (const obj of toDelete) {
            await client.send(new DeleteObjectCommand({
                Bucket: bucket,
                Key: obj.Key,
            }));
            logger.info(`[Backup] Deleted from S3: ${obj.Key}`);
        }
        progress?.complete();
        
    } catch (error) {
        progress?.failStep?.();
        logger.error(`[Backup] S3 rotation error: ${error.message}`);
    }
}

/**
 * Rotate local backups (keep last N)
 */
async function rotateBackups(backupDir, keepLast, progress) {
    try {
        const entries = await fs.readdir(backupDir, { withFileTypes: true });
        const files = await Promise.all(
            entries
                .filter(e => e.isFile() && isBackupFileName(e.name))
                .map(async (e) => {
                    const filePath = path.join(backupDir, e.name);
                    const stats = await fs.stat(filePath);
                    return { name: e.name, path: filePath, mtime: stats.mtime };
                })
        );
        files.sort((a, b) => a.mtime - b.mtime);

        if (files.length <= keepLast) {
            progress?.complete();
            return;
        }

        const toDelete = files.slice(0, files.length - keepLast);

        for (const file of toDelete) {
            await fs.unlink(file.path);
            logger.info(`[Backup] Rotated old backup: ${file.name}`);
        }

        logger.info(`[Backup] Rotation complete. Kept ${keepLast} backups, deleted ${toDelete.length}`);
        progress?.complete();

    } catch (error) {
        progress?.failStep?.();
        logger.error(`[Backup] Rotation error: ${error.message}`);
    }
}

/**
 * Get list of local backups
 */
async function listBackups() {
    const backupDir = path.join(__dirname, '../../backups');

    try {
        await fs.access(backupDir);
    } catch {
        return [];
    }

    const entries = await fs.readdir(backupDir, { withFileTypes: true });
    const files = await Promise.all(
        entries
            .filter(e => e.isFile() && isBackupFileName(e.name))
            .map(async (e) => {
                const filePath = path.join(backupDir, e.name);
                const stats = await fs.stat(filePath);
                return {
                    name: e.name,
                    path: filePath,
                    size: stats.size,
                    sizeMB: (stats.size / 1024 / 1024).toFixed(2),
                    created: stats.mtime,
                };
            })
    );
    files.sort((a, b) => b.created - a.created);
    return files;
}

/**
 * Check if backup should run
 */
async function shouldRunBackup(settings) {
    if (!settings?.backup?.enabled) {
        return false;
    }
    
    const intervalHours = settings.backup.intervalHours || 24;
    const lastBackup = settings.backup.lastBackup;
    
    if (!lastBackup) {
        return true; // Never backed up before
    }
    
    const hoursSinceLastBackup = (Date.now() - new Date(lastBackup).getTime()) / (1000 * 60 * 60);
    
    return hoursSinceLastBackup >= intervalHours;
}

/**
 * Scheduled backup (called from cron)
 */
async function scheduledBackup() {
    try {
        const Settings = require('../models/settingsModel');
        const settings = await Settings.get();
        
        if (await shouldRunBackup(settings)) {
            logger.info('[Backup] Starting scheduled backup');
            await createBackup(settings);
        }
    } catch (error) {
        logger.error(`[Backup] Scheduled backup failed: ${error.message}`);
    }
}

/**
 * Test S3 connection
 */
async function testS3Connection(s3Config) {
    let client;
    try {
        const {
            HeadBucketCommand,
            PutObjectCommand,
            DeleteObjectCommand,
        } = require('@aws-sdk/client-s3');

        client = createS3Client(s3Config, s3Config.secretAccessKey);
        
        await client.send(new HeadBucketCommand({ Bucket: s3Config.bucket }));

        const testKey = buildS3Key(
            s3Config.prefix || 'backups',
            `.celerity-s3-test-${Date.now()}-${crypto.randomBytes(6).toString('hex')}.txt`
        );

        await client.send(new PutObjectCommand({
            Bucket: s3Config.bucket,
            Key: testKey,
            Body: 'celerity-s3-write-test',
            ContentType: 'text/plain',
        }));

        await client.send(new DeleteObjectCommand({
            Bucket: s3Config.bucket,
            Key: testKey,
        }));

        return { success: true };
        
    } catch (error) {
        return { 
            success: false, 
            error: error.message,
        };
    } finally {
        client?.destroy();
    }
}

/**
 * Get list of backups from S3
 */
async function listS3Backups(settings) {
    const client = getS3Client(settings);
    if (!client) {
        return [];
    }
    
    try {
        const { ListObjectsV2Command } = require('@aws-sdk/client-s3');
        
        const bucket = settings.backup.s3.bucket;
        const prefix = normalizeS3Prefix(settings.backup.s3.prefix);
        
        const results = await Promise.all(BACKUP_FILE_PREFIXES.map(filePrefix => client.send(new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: buildS3Key(prefix, filePrefix),
        }))));
        const contents = results.flatMap(result => result.Contents || []);

        if (contents.length === 0) {
            return [];
        }
        
        return contents
            .filter(obj => isBackupKeyForPrefix(obj.Key, prefix))
            .map(obj => ({
                name: obj.Key.split('/').pop(),
                key: obj.Key,
                size: obj.Size,
                sizeMB: (obj.Size / 1024 / 1024).toFixed(2),
                created: obj.LastModified,
                source: 's3',
            }))
            .sort((a, b) => b.created - a.created); // newest first
            
    } catch (error) {
        logger.error(`[Backup] List S3 backups error: ${error.message}`);
        return [];
    }
}

/**
 * Get a readable stream for an S3 backup object (for HTTP download).
 * Returns { stream, contentLength, contentType }.
 */
async function getS3BackupStream(settings, key) {
    const client = getS3Client(settings);
    if (!client) {
        throw new Error('S3 client not available');
    }

    const { GetObjectCommand } = require('@aws-sdk/client-s3');
    const bucket = settings.backup.s3.bucket;

    const response = await client.send(new GetObjectCommand({
        Bucket: bucket,
        Key: key,
    }));

    return {
        stream: response.Body,
        contentLength: response.ContentLength,
        contentType: response.ContentType || 'application/gzip',
    };
}

/**
 * Resolve absolute path of a local backup file by name (with safety checks).
 */
function getLocalBackupPath(name) {
    const backupDir = path.join(__dirname, '../../backups');
    const safeName = path.basename(name || '');
    if (!safeName || safeName === '.' || safeName === '..') {
        throw new Error('Invalid backup name');
    }
    if (!isBackupFileName(safeName)) {
        throw new Error('Invalid backup name');
    }
    return path.join(backupDir, safeName);
}

/**
 * Download backup from S3 for restore
 */
async function downloadFromS3(settings, key, localPath) {
    const client = getS3Client(settings);
    if (!client) throw new Error('S3 client not available');
    const { GetObjectCommand } = require('@aws-sdk/client-s3');
    const response = await client.send(new GetObjectCommand({ Bucket: settings.backup.s3.bucket, Key: key }));
    await pipeline(response.Body, archiveByteLimit(), fsSync.createWriteStream(localPath, { flags: 'wx', mode: 0o600 }));
}

function runRestoreChild(args, notStarted) {
    return new Promise((resolve, reject) => {
        // Wait for close, not merely exit. Never expose tool stderr or argv (URI).
        const child = spawn('mongorestore', args, { stdio: 'ignore' });
        let spawned = false, failed = false, launchRefused = false;
        child.once('spawn', () => { spawned = true; });
        child.on('error', err => {
            launchRefused = !failed && !spawned && child.pid === undefined && err.syscall === 'spawn mongorestore' &&
                ['ENOENT', 'ENOTDIR', 'EACCES'].includes(err.code);
            failed = true;
        });
        child.once('close', (code, signal) => {
            if (!failed && code === 0 && signal === null) resolve();
            else if (launchRefused && !spawned && child.pid === undefined && signal === null) resolve(notStarted);
            else reject(new Error('Restore child did not complete successfully'));
        });
    });
}

// All restore sources share one cleanup stage, including the upload owned
// by the route. A failed best-effort removal doesn't advance that stage.
function trackRestore(progress) {
    let cleaning = false;
    let cleanupFailed = false;
    return {
        progress,
        cleanup(remove) {
            if (!cleaning) {
                cleaning = true;
                progress?.stage('cleanup');
            }
            return remove().catch(() => { cleanupFailed = true; });
        },
        finish(status) {
            if (cleaning && !cleanupFailed) progress?.complete();
            progress?.finish(cleanupFailed && status === 'succeeded' ? 'failed' : status);
        },
    };
}

function cleanupRestore(observation, remove) {
    return observation ? observation.cleanup(remove) : remove().catch(() => {});
}

async function restoreArchive(archivePath, observation) {
    const progress = observation?.progress;
    // Use the very DB the writer routes use, including multi-host/SRV URIs.
    const connection = require('mongoose').connection;
    const db = connection.db;
    const dbName = db?.databaseName;
    if (!validDatabase(dbName)) throw Object.assign(new Error('Restore database unavailable or unsupported'),
        { code: 'BACKUP_RESTORE_UNCONFIRMED' });
    const locks = makeLocks(connection.collection(REBUILD_LOCK_COLLECTION));
    const extractDir = await fs.mkdtemp(path.join(tmpdir(), 'celerity-restore-'));
    try {
        const dbDir = path.join(extractDir, dbName);
        await stageDump(archivePath, dbName, dbDir);
        progress?.complete();
        if (restoreStopping) throw Object.assign(new Error('Restore admission is closed for shutdown'), { code: 'BACKUP_RESTORE_STOPPING' });
        progress?.stage('restore');
        const writer = locks.runRestore(async notStarted => {
            // This must settle under the existing exclusion, before the child
            // can change any collection. A partial restore/lost reply then
            // cannot make the previous baseline comparable again.
            await resetMainDrift(db, 'restore');
            return runRestoreChild(['--uri', config.MONGO_URI, '--drop', '--gzip', '--stopOnError',
                '--writeConcern', '{"w":"majority"}',
                ...RESTORE_EXCLUDED_COLLECTIONS.flatMap(collection => ['--nsExclude', `${dbName}.${collection}`]),
                '--db', dbName, dbDir], notStarted);
        });
        restoreWriters.add(writer);
        try { await writer; }
        finally { restoreWriters.delete(writer); }
        progress?.complete();
        return { success: true };
    } finally {
        await cleanupRestore(observation, () => fs.rm(extractDir, { recursive: true, force: true }));
    }
}

async function restoreBackup(settings, source, identifier, observation) {
    if (source === 's3') {
        if (!isBackupKeyForPrefix(identifier, settings?.backup?.s3?.prefix || 'backups')) {
            throw new Error('Invalid S3 key');
        }
        const dir = await fs.mkdtemp(path.join(tmpdir(), 'celerity-s3-restore-'));
        const archivePath = path.join(dir, 'archive.tar.gz');
        try {
            await downloadFromS3(settings, identifier, archivePath);
            observation?.progress?.complete();
            observation?.progress?.stage('extract-validate');
            return await restoreArchive(archivePath, observation);
        } finally {
            await cleanupRestore(observation, () => fs.rm(dir, { recursive: true, force: true }));
        }
    }
    return restoreArchive(getLocalBackupPath(identifier), observation);
}

/**
 * Restore from an uploaded archive file.
 */
async function restoreUploadedBackup(filePath, originalName, observation) {
    const safeName = path.basename(originalName || filePath || '');
    if (!safeName || safeName === '.' || safeName === '..') {
        throw new Error('Invalid backup file');
    }
    if (!safeName.endsWith('.tar.gz') && !safeName.endsWith('.tgz')) {
        throw new Error('Only .tar.gz or .tgz files are allowed');
    }

    try {
        await fs.access(filePath);
    } catch {
        throw new Error('Backup file not found');
    }

    observation?.progress?.complete();
    observation?.progress?.stage('extract-validate');
    return restoreArchive(filePath, observation);
}

module.exports = {
    createBackup,
    listBackups,
    listS3Backups,
    getS3BackupStream,
    getLocalBackupPath,
    restoreBackup,
    restoreUploadedBackup,
    trackRestore,
    stopRestoreWrites,
    isBackupKeyForPrefix,
    shouldRunBackup,
    scheduledBackup,
    testS3Connection,
    rotateBackups,
    resetS3Client() { s3Client = null; },
};

