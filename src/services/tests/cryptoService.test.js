'use strict';

const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const test = require('node:test');
const cryptoService = require('../cryptoService');

test('decryptSafe preserves 5000 distinct legacy plaintext values without decrypting them', (t) => {
    const decrypt = t.mock.method(cryptoService, 'decrypt');
    const prefixes = ['legacy-password:', '  old credential: ', 'учётная запись: '];
    let changed = 0;
    for (let i = 0; i < 5000; i++) {
        const value = `${prefixes[i % prefixes.length]}${i}`;
        if (cryptoService.decryptSafe(value) !== value) changed++;
    }
    assert.equal(changed, 0, 'legacy plaintext values must remain unchanged');
    assert.equal(decrypt.mock.callCount(), 0, 'legacy plaintext must not reach the decryptor');
});

test('encrypted password and PEM still round-trip through the credential reader', () => {
    const password = 'local-compatibility-test-password';
    const { privateKey } = generateKeyPairSync('ed25519');
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    const encryptedPassword = cryptoService.encrypt(password);
    const encryptedPem = cryptoService.encrypt(pem);
    assert.ok(encryptedPassword.startsWith('U2FsdGVkX1'));
    assert.ok(encryptedPem.startsWith('U2FsdGVkX1'));
    assert.ok(cryptoService.decryptSafe(encryptedPassword) === password);
    assert.ok(cryptoService.decryptSafe(encryptedPem) === pem);
    assert.ok(cryptoService.decryptPrivateKey(encryptedPem) === pem);
    assert.ok(cryptoService.decryptPrivateKey(pem) === pem);
});

test('a truncated tagged value still reaches the decryptor and falls back unchanged', (t) => {
    const decrypt = t.mock.method(cryptoService, 'decrypt');
    const truncated = 'U2FsdGVkX18='; // OpenSSL header without its salt or payload.
    assert.equal(cryptoService.decryptSafe(truncated), truncated);
    assert.equal(decrypt.mock.callCount(), 1);
});
