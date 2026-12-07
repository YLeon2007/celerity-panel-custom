'use strict';
// Keep mounted product tests on Unix sockets and prevent eager service logs.
const assert = require('node:assert/strict');
const net = require('node:net');
const path = require('node:path');
const file = require('node:module');
const root = process.cwd();
const sink = { info() {}, debug() {}, warn() {}, error() {} };
for (const [name, exports] of Object.entries({ 'src/utils/logger.js': sink, 'config.js': {
    PANEL_DOMAIN: 'test-b.fixture.invalid', BASE_URL: 'https://test-b.fixture.invalid',
    ENCRYPTION_KEY: 'fixture-key-'.repeat(4), SESSION_SECRET: 'fixture-session-'.repeat(4),
    DEFAULT_NODE_CONFIG: { portRange: '20000-50000', mainPort: 443, statsPort: 9999 },
} })) {
    const filename = require.resolve(path.join(root, name));
    require.cache[filename] = Object.assign(new file.Module(filename), { filename, loaded: true, exports });
}
const originalConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...args) {
    const first = Array.isArray(args[0]) ? args[0][0] : args[0];
    const socket = typeof first === 'string' ? first : first?.path;
    assert.ok(typeof socket === 'string' && socket.startsWith(process.env.TMPDIR + '/'), 'offline connect fence');
    return Reflect.apply(originalConnect, this, args);
};
const originalListen = net.Server.prototype.listen;
net.Server.prototype.listen = function (...args) {
    const first = args[0];
    const socket = typeof first === 'string' ? first : first?.path;
    assert.ok(typeof socket === 'string' && socket.startsWith(process.env.TMPDIR + '/'), 'offline listen fence');
    return Reflect.apply(originalListen, this, args);
};
