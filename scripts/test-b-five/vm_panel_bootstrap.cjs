'use strict';

// Disposable P only. Derives the model/driver entry points from the exact app.
// The original donor initialized a replica then seeded and majority-read the
// stock Admin/Settings models. No enrollment or product documents are seeded.
const slow = Number(process.env.TCG_SLOWDOWN || '1');
if (!Number.isInteger(slow) || slow < 1 || slow > 8) throw Error('TCG_SLOWDOWN');
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');
const load = createRequire(path.join(process.cwd(), 'package.json'));
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const pause = () => new Promise(resolve => setTimeout(resolve, 150));

let stage = 'DRIVER';
async function bootstrap() {
    const { MongoClient } = load('mongodb');
    const client = new MongoClient(`mongodb://${input.member}/admin?directConnection=true`, {
        serverSelectionTimeoutMS: 4000 * slow, timeoutMS: 4500 * slow,
    });
    let replicaId;
    try {
        stage = 'CONNECT';
        await client.connect();
        const admin = client.db('admin');
        stage = 'EMPTY_REPLICA';
        const before = await admin.command({ hello: 1 });
        if (before.isreplicaset !== true || before.setName) throw new Error();
        stage = 'INITIATE';
        // Initial journal/replication writes on the TCG guest take longer
        // than a read. Spend exactly one command and never retry a lost ACK.
        await admin.command({ replSetInitiate: { _id: input.set, members: [{_id: 0, host: input.member}] } },
            { timeoutMS: 45000 * slow });
        stage = 'PRIMARY';
        const end = Date.now() + 13000 * slow;
        while (Date.now() < end) {
            const hello = await admin.command({ hello: 1 });
            if (hello.isWritablePrimary && hello.setName === input.set) {
                const { config } = await admin.command({ replSetGetConfig: 1 });
                if (config._id !== input.set || config.members.length !== 1 || config.members[0].host !== input.member) {
                    throw new Error();
                }
                replicaId = config.settings.replicaSetId.toHexString();
                break;
            }
            if (hello.setName && hello.setName !== input.set) throw new Error();
            await pause();
        }
        if (!replicaId) throw new Error();
    } finally { await client.close(); }
    stage = 'MODELS';
    const mongoose = load('mongoose');
    const Admin = load('./src/models/adminModel');
    const Settings = load('./src/models/settingsModel');
    try {
        await mongoose.connect(input.uri, { serverSelectionTimeoutMS: 3500 * slow, writeConcern: { w: 'majority' } });
        await Promise.all([Admin.init(), Settings.init()]);
        if (await Admin.exists({}) || await Settings.exists({})) throw new Error();
        await Admin.createAdmin(input.login.username, input.login.password);
        if (input.cleanWizard !== true) {
            await Settings.update({ 'deployment.completed': true, 'deployment.profile': 'remote',
                'deployment.completedAt': new Date() });
        }
        stage = 'MAJORITY';
        const [admin, settings] = await Promise.all([
            Admin.findOne({ username: input.login.username }).readConcern('majority').lean(),
            Settings.findById('settings').readConcern('majority').lean(),
        ]);
        if (!admin || admin.twoFactor?.enabled || (input.cleanWizard === true ? settings !== null :
            settings?.deployment?.completed !== true) ||
            !(await load('bcryptjs').compare(input.login.password, admin.passwordHash))) throw new Error();
    } finally { await mongoose.disconnect(); }
    process.stdout.write(JSON.stringify({ replicaId }));
}

if (process.argv[2] === 'serve') {
    // Only freshly generated fixture secrets. Pass through stdin rather than
    // argv, an env file, or the OS exec environment. Stock config reads them
    // inside this process. Do not log, serialize or export them in evidence.
    process.env.ENCRYPTION_KEY = input.encryptionKey;
    process.env.SESSION_SECRET = input.sessionSecret;
    load('./index.js');
} else if (process.argv[2] === 'bootstrap') {
    bootstrap().catch(error => {
        const timeout = stage === 'INITIATE' && (error?.name === 'MongoOperationTimeoutError' ||
            error?.name === 'MongoNetworkTimeoutError' || error?.code === 50);
        process.stderr.write(timeout ? 'INITIATE_TIMEOUT' : stage);
        process.exitCode = 1;
    });
} else {
    process.exitCode = 1;
}
