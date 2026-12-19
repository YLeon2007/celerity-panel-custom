'use strict';

// Opening-only port of the retained stock primary/majority observer. Do not
// export documents or a live writer. Presence is enough to stop enrollment.
const slow = Number(process.env.TCG_SLOWDOWN || '1');
if (!Number.isInteger(slow) || slow < 1 || slow > 8) throw Error('TCG_SLOWDOWN');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { createRequire } = require('node:module');
const load = createRequire(join(process.cwd(), 'package.json'));
const collections = [
    'servergroups', 'hynodes', 'cascadelinks', 'hyusers', 'c3_rebuild_locks',
    'rebuild_operations', 'c3_rebuild_membership_operations', 'c3_rebuild_main_recovery',
    'c3_rebuild_applied_profile_snapshots', 'c3_rebuild_l2tp_relay_grants', 'relayl2tpstates', 'l2tpusers',
];

async function main() {
    const { uri, dbName, replica } = JSON.parse(readFileSync(0, 'utf8'));
    const match = /^c3_testb_([a-f0-9]{24})$/.exec(dbName);
    const member = '127.0.0.1:27157';
    const set = match && `testb_${match[1]}`;
    if (!set || uri !== `mongodb://${member}/${dbName}?replicaSet=${set}&w=majority` ||
        typeof replica !== 'string' || !/^[a-f0-9]{24}$/.test(replica)) throw Error('binding');
    const { MongoClient } = load('mongodb');
    const client = new MongoClient(uri, { directConnection: true, retryReads: false, retryWrites: false,
        readPreference: 'primary', readConcern: { level: 'majority' }, serverSelectionTimeoutMS: 4000 * slow,
        connectTimeoutMS: 3000 * slow, socketTimeoutMS: 5000 * slow });
    let census;
    try {
        await client.connect();
        const db = client.db(dbName);
        const verify = async () => {
            const hello = await db.admin().command({ hello: 1 });
            const { config, commitmentStatus } = await db.admin().command({ replSetGetConfig: 1, commitmentStatus: true });
            if (hello.isWritablePrimary !== true || hello.setName !== set || hello.me !== member ||
                config._id !== set || String(config.settings.replicaSetId) !== replica || commitmentStatus !== true ||
                config.members.length !== 1 || config.members[0]._id !== 0 || config.members[0].host !== member) {
                throw Error('wrong primary');
            }
            return [hello.electionId?.toHexString(), hello.setVersion];
        };
        const [election, version] = await verify();
        const rows = await Promise.all(collections.map(async name => [name, (await db.collection(name)
            .find({}, { maxTimeMS: 3500, projection: { _id: 1 }, readPreference: 'primary',
                readConcern: { level: 'majority' } }).limit(1).toArray()).length]));
        const [afterElection, afterVersion] = await verify();
        if (!election || election !== afterElection || !Number.isSafeInteger(version) || version !== afterVersion) {
            throw Error('primary changed');
        }
        census = Object.fromEntries(rows);
    } finally {
        await client.close();
    }
    process.stdout.write(JSON.stringify(census));
}

main().catch(() => { process.stderr.write('MAJORITY_READ_FAILED\n'); process.exitCode = 1; });