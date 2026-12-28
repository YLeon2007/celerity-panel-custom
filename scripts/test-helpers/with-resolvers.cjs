'use strict';

// Test fixture equivalent of Promise.withResolvers() for the native Promise.
module.exports = function withResolversForTest() {
    let resolve, reject;
    const promise = new Promise((res, rej) => {
        resolve = res;
        reject = rej;
    });
    return { promise, resolve, reject };
};
