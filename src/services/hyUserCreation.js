'use strict';

const { xrayUserKey } = require('./protectedXrayUserKey');
const { t } = require('../middleware/i18n');

const CONFLICT_CODE = 'USER_ID_CASE_CONFLICT';
const translationKey = 'users.userIdCaseConflict';
const conflictMessage = translate => translate?.(translationKey) ?? t(translationKey, 'en');
// BSON encodes lone UTF-16 surrogates as U+FFFD. Reject them rather than
// check one ID and write a different one.
const validUserId = value => typeof value === 'string' && value.length > 0 && value.isWellFormed();

class UserIdConflict extends Error {
    constructor() {
        super(CONFLICT_CODE);
        this.code = CONFLICT_CODE;
    }
}

// One FIFO for every in-process HyUser creator, including batch writers. A
// rejected attempt must not poison the queue. Callers await their DB write
// inside the scope and run external side effects only after it is released.
let tail = Promise.resolve();
function withUserCreation(work) {
    const result = tail.then(work);
    tail = result.then(() => {}, () => {});
    return result;
}

function readUserIds(HyUser) {
    // Use the primary's current view (ordinary writes need not be majority).
    return HyUser.find({}, { userId: 1, _id: 0 }).read('primary').readConcern('local').lean();
}

async function assertNewUserId(HyUser, id) {
    if (!validUserId(id)) throw new TypeError('userId must be a nonempty Unicode string');
    const key = xrayUserKey(id);
    const rows = await readUserIds(HyUser);
    if (rows.some(({ userId }) => typeof userId === 'string' && xrayUserKey(userId) === key)) throw new UserIdConflict();
}

async function insertUser(id, write) {
    try {
        return await write();
    } catch (error) {
        if (error?.code === 11000 && error.keyPattern?.userId === 1 && Object.keys(error.keyPattern).length === 1
            && error.keyValue?.userId === id) throw new UserIdConflict();
        throw error;
    }
}

function createUser(HyUser, id, write) {
    return withUserCreation(async () => {
        await assertNewUserId(HyUser, id);
        return insertUser(id, write);
    });
}

module.exports = { CONFLICT_CODE, UserIdConflict, conflictMessage, validUserId, withUserCreation, readUserIds,
    assertNewUserId, insertUser, createUser };
