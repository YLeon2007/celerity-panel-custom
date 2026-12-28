'use strict';

// The server will own this decision once protected MAIN can be enrolled.
// No card field, request option, or environment variable enables it today.
function isProtectedMain(_nodeOrId) {
    return false;
}

function protectedMainError(code) {
    return Object.assign(new Error('Protected MAIN requires Rebuild. No write was started.'), {
        code, status: 409, retryAllowed: false,
    });
}

function protectedMainNameError(names) {
    return Object.assign(new Error(`Конфликт имён клиентов Xray: ${names.map(name => JSON.stringify(name)).join(' и ')}. MAIN не записан.`), {
        code: 'PROTECTED_MAIN_SETUP_NAME_COLLISION',
    });
}

module.exports = { isProtectedMain, protectedMainError, protectedMainNameError };
