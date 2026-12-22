"""Offline fixture tests. E2E is explicit and requires a private loopback.

  C3_TESTB_RELEASE_E2E=1 C3_TESTB_HOST_NET=$(readlink /proc/self/ns/net) \
    C3_TESTB_HOST_MNT=$(readlink /proc/self/ns/mnt) \
    unshare --user --map-auto --map-root-user --net --mount --propagation private sh -ec \
    'ip link set lo up; mount -t tmpfs -o mode=0755,size=8M tmpfs /run; \
     exec python3 -B scripts/test-b-five/test_vm_fork_release.py -v'
"""
import contextlib
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import socket
import ssl
import stat
import subprocess
import tempfile
import unittest

import vm_fork_release as release
from launcher import ROLES
from vm_panel_seed import DEPS

APP = Path(__file__).resolve().parents[2]
NODE = Path('/home/leon/.hermes/node/bin/node')
NODE_SHA = '93956de2e59480474a7b46571da1651180b1a050cdf32641ebec4ce6e478e068'
RESOLVER = APP/'src/services/nodeBinaryUpdatesRelease.js'
RESOLVER_SHA = 'eac3377323d260faedcf1935c243571ba277d0c4b1a5f0f814cd31eb10f2b096'
HOST = APP/'src/services/nodeBinaryUpdatesHost.py'
HOST_SHA = '085943fb8c93d64b21c7d2d7075405dbada7b7327f5e5a7e8765322be0f9c6c6'
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/nonexistent'}
GET_PATH = f'/repos/{release.XRAY_REPO}/releases/tags/v26.11.9'
HEADERS = ('Host: api.github.com\r\nAccept: application/vnd.github+json\r\n'
           'X-GitHub-Api-Version: 2022-11-28\r\nUser-Agent: Celerity-Panel-Broadcast-Updates\r\n')
# Adapted from the prior private loopback check.cjs: same stock resolver,
# pins, strict TLS and independent bytes check, without local DNS/hosts edits.
CHECK = r'''
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const [source, fault] = process.argv.slice(1);
const resolver = require(source).resolveBinaryRelease;
(async () => {
    assert.equal(process.version, 'v22.23.1');
    assert.equal(process.env.NODE_TLS_REJECT_UNAUTHORIZED, undefined);
    const x = 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82';
    const a = '9782bc27579a452f309b5862daa762c2930f21ad30a0f83f6fa42ede009d5995';
    const b = 'f525c3e5b5a24cbaa87755efc9ce9a4975cc7f2433e57c8008b51db4d9dc4692';
    assert.equal((await resolver('xray')).tag, 'v26.11.9');
    assert.equal((await resolver('agent','1.6.90')).tag, 'v1.6.90');
    for (const [kind, ver, tag, arch, expected] of [
        ['xray','26.11.9','v26.11.9','amd64',x], ['xray','26.11.8','v26.11.8','amd64',fault],
        ['agent',undefined,'v1.6.90','amd64',a], ['agent',undefined,'v1.6.90','arm64',b],
    ]) {
        const r = await resolver(kind,ver);
        assert.equal(r.tag,tag);
        assert.equal(await r.digest(arch),expected);
        const bytes = await r.artifact(arch,expected);
        assert.equal(createHash('sha256').update(bytes).digest('hex'),expected);
        // Wrong Xray digest is refused even when GitHub metadata has no digest.
        if (ver === '26.11.8') await assert.rejects(r.artifact(arch,'0'.repeat(64)),{code:'ASSET_INVALID'});
    }
    await assert.rejects(resolver('xray','26.11.7'),{code:'RELEASE_UNAVAILABLE'});
    console.log('STOCK_RESOLVER_OK');
})().catch(e => { console.error(e.code || e.cause?.code || e.name); process.exitCode = 1; });
'''


def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def check_namespace():
    for ns in ('net', 'mnt'):
        host = os.environ.get('C3_TESTB_HOST_'+ns.upper(), '')
        if not re.fullmatch(ns+r':\[\d+\]', host) or host == os.readlink('/proc/self/ns/'+ns):
            raise RuntimeError('TEST requires explicitly separate '+ns+' namespace')
    mounts = [line.split(' - ',1) for line in Path('/proc/self/mountinfo').read_text().splitlines()]
    if not any(left.split()[4] == '/run' and right.split()[0] == 'tmpfs' for left,right in mounts):
        raise RuntimeError('TEST requires private tmpfs at the stock /run path')
    def ip(*args):
        return json.loads(subprocess.check_output(['/usr/sbin/ip', '-j', *args], env=ENV, timeout=3))
    if [(row['ifname'], 'UP' in row['flags']) for row in ip('link')] != [('lo', True)]:
        raise RuntimeError('TEST requires only loopback')
    for family in ('-4', '-6'):
        if any(row.get('dev') != 'lo' or 'gateway' in row or row.get('dst') == 'default'
               for row in ip(family, 'route', 'show', 'table', 'all')):
            raise RuntimeError('TEST requires no routes outside loopback')


class SeedRefusals(unittest.TestCase):
    def test_bad_zip_is_refused_before_seed_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/'Xray-linux-64.zip').write_bytes(b'not the pinned release')
            root = base/'release'
            with self.assertRaisesRegex(ValueError, 'RELEASE_PIN:xray-good.zip'):
                release.build_seed(root, xray_dir=base)
            self.assertFalse(root.exists())

    def test_incomplete_seed_is_refused_before_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'RELEASE_SEED_ROSTER'):
                with release.serve(Path(tmp)):
                    self.fail('unexpected listener')


@unittest.skipUnless(os.environ.get('C3_TESTB_RELEASE_E2E') == '1', 'requires private loopback and pinned local donors')
class StockReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check_namespace()
        for path, pin in ((NODE, NODE_SHA), (RESOLVER, RESOLVER_SHA), (HOST, HOST_SHA)):
            if sha(path) != pin:
                raise RuntimeError('Pinned runtime/source drift: '+path.name)
        cls.base = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.root = cls.base/'release'
        cls.files = release.build_seed(cls.root)
        cls.env = cls.enterClassContext(cls._serving(cls.root))
        spec = importlib.util.spec_from_file_location('binary_update_host', HOST)
        cls.native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.native)

    @staticmethod
    @contextlib.contextmanager
    def _serving(root):
        with contextlib.ExitStack() as checks:
            with release.serve(root) as env:
                for port in (release.TLS_PORT, release.PROXY_PORT):
                    # Leave clients connected across teardown, including one
                    # incomplete TLS handshake and one incomplete CONNECT.
                    conn = checks.enter_context(socket.create_connection((release.LO,port), timeout=3))
                    checks.callback(StockReleaseTests._assert_closed, conn, port)
                yield env

    @staticmethod
    def _assert_closed(old, port):
        try:
            if old.recv(1) != b'':
                raise AssertionError('Unexpected post-disposal bytes')
        except ConnectionResetError:
            pass
        with socket.socket() as probe:
            probe.settimeout(3)
            if probe.connect_ex((release.LO, port)) != errno.ECONNREFUSED:
                raise AssertionError('Fixture port survives disposal')

    def fetch_probe(self, script, *args, trust=True):
        env = {**ENV, **self.env}
        if not trust:
            del env['NODE_EXTRA_CA_CERTS']
        result = subprocess.run([NODE, '-e', script, *args], cwd=self.base,
                                env=env, capture_output=True, timeout=25)
        warning = (rb'\(node:[0-9]+\) \[UNDICI-EHPA\] Warning: EnvHttpProxyAgent is experimental, expect them to change at any time\.\n'
                   rb'\(Use `node --trace-warnings \.\.\.` to show where the warning was created\)\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stderr, rb'\A'+warning+rb'\Z')
        return result.stdout

    def raw(self, port, line, headers, *, tls=False):
        with socket.create_connection((release.LO, port), timeout=3) as raw:
            context = ssl.create_default_context(cafile=str(self.root/'ca.pem')) if tls else None
            with context.wrap_socket(raw, server_hostname=release.API) if context else raw as conn:
                conn.sendall((line+'\r\n'+headers+'\r\n').encode('ascii'))
                with conn.makefile('rb') as response:
                    return response.readline(256).split()[1]

    def test_seed_exact_roster_modes_and_original_manifest(self):
        self.assertEqual(set(self.files), set(release.SEED_MODES))
        self.assertEqual(set(self.root.iterdir()), set(self.files.values()))
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        for name, path in self.files.items():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), release.SEED_MODES[name])
        self.assertEqual((self.root/'SHA256SUMS').read_bytes(), (release.AGENT_DIR/'SHA256SUMS').read_bytes())

    def test_stock_resolver_accepts_both_xray_releases_and_the_agent(self):
        self.assertEqual(self.fetch_probe(CHECK, str(RESOLVER), sha(self.root/'xray-fault.zip')), b'STOCK_RESOLVER_OK\n')

    def test_stock_setup_health_bypasses_release_proxy_for_every_guest(self):
        # No DNS/external interface. Bind each enrolled address to this test's
        # private lo and exercise the unchanged Axios-based Setup health reader.
        for address in ROLES.values():
            subprocess.run(['/usr/sbin/ip', 'addr', 'add', address+'/32', 'dev', 'lo'],
                           env=ENV, check=True, capture_output=True, timeout=3)
            self.addCleanup(subprocess.run, ['/usr/sbin/ip', 'addr', 'del', address+'/32', 'dev', 'lo'],
                            env=ENV, check=True, capture_output=True, timeout=3)
        with tempfile.TemporaryDirectory(dir=self.base) as folder:
            key, cert = Path(folder)/'test.key', Path(folder)/'test.pem'
            release._run([release.OPENSSL, 'req', '-new', '-x509', '-nodes', '-newkey', 'ec',
                          '-pkeyopt', 'ec_paramgen_curve:P-256', '-config', '/dev/null', '-days', '1',
                          '-subj', '/CN=TEST B synthetic agent', '-keyout', key, '-out', cert], Path(folder))
            script = r'''
const https = require('node:https');
const fs = require('node:fs');
const [app, key, cert, ...ips] = process.argv.slice(1);
const service = require(app + '/src/services/syncService');
const pool = require(app + '/src/services/sshPoolService');
(async () => {
    const rows = [];
    for (const ip of ips) {
        const seen = [];
        const agent = https.createServer({key: fs.readFileSync(key), cert: fs.readFileSync(cert)}, (req, res) => {
            seen.push(req.url);
            res.writeHead(200, {'Content-Type':'application/json', Connection:'close'});
            res.end(req.url === '/info' ? '{"agent_version":"1.5.1"}' : '{"xray_status":"online"}');
        });
        await new Promise((resolve, reject) => agent.once('error', reject).listen(0, ip, resolve));
        try {
            const node = {name:'synthetic agent', ip, xray:{agentPort:agent.address().port, agentTls:true, agentToken:'fixture'}};
            const health = await service.probeXrayHealth(node);
            rows.push([health.xrayStatus, health.info.agent_version || null, health.lastError, seen.sort()]);
        } finally {
            await new Promise(resolve => agent.close(resolve));
        }
    }
    console.log('SETUP_HEALTH ' + JSON.stringify(rows));
})().catch(() => { process.exitCode = 1; }).finally(() => pool.closeAll());
'''
            env = {**ENV, **self.env, 'NODE_PATH': str(DEPS), 'NODE_ENV': 'test',
                   'PANEL_DOMAIN': 'test.invalid', 'ACME_EMAIL': 'test@test.invalid',
                   'ENCRYPTION_KEY': 'a'*32, 'SESSION_SECRET': 'b'*32}
            result = subprocess.run([NODE, '-e', script, APP, key, cert, *ROLES.values()], cwd=folder,
                                    env=env, capture_output=True, timeout=25)
            self.assertEqual(result.returncode, 0, 'stock Setup health reader did not complete')
            rows = [line[len(b'SETUP_HEALTH '):] for line in result.stdout.splitlines()
                    if line.startswith(b'SETUP_HEALTH ')]
            self.assertEqual(len(rows), 1, 'missing stock health result')
            self.assertEqual(json.loads(rows[0]),
                             [['online', '1.5.1', '', ['/info', '/xray-health']]] * len(ROLES))

    def test_stock_fetch_without_fixture_ca_refuses_tls(self):
        script = r'''
        fetch('https://api.github.com/').then(()=>process.exitCode=3, e => {
            if (e.cause?.code !== 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' &&
                e.cause?.code !== 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY') process.exitCode=4;
        });
        '''
        self.assertEqual(self.fetch_probe(script, trust=False), b'')

    def test_proxy_refuses_foreign_or_malformed_authorities(self):
        for target in ('release-assets.githubusercontent.com:443', '127.0.0.1:18443', 'api.github.com:80', 'API.GITHUB.COM:443'):
            with self.subTest(target=target):
                self.assertEqual(self.raw(release.PROXY_PORT, f'CONNECT {target} HTTP/1.1', f'Host: {target}\r\n'), b'403')
        self.assertEqual(self.raw(release.PROXY_PORT, 'CONNECT api.github.com:443 HTTP/1.1',
                                  'Host: api.github.com:443\r\nHost: api.github.com:443\r\n'), b'403')

    def test_mirror_serves_only_exact_get_sni_host_path_and_headers(self):
        self.assertEqual(self.raw(release.TLS_PORT, f'GET {GET_PATH} HTTP/1.1', HEADERS, tls=True), b'200')
        for line, headers, status in (
            (f'HEAD {GET_PATH} HTTP/1.1', HEADERS, b'501'),
            (f'GET {GET_PATH}?foreign HTTP/1.1', HEADERS, b'404'),
            (f'GET /{GET_PATH} HTTP/1.1', HEADERS, b'404'),
            (f'GET {GET_PATH} HTTP/1.1', HEADERS.replace('Host: api.github.com', 'Host: foreign.invalid'), b'404'),
            (f'GET {GET_PATH} HTTP/1.1', HEADERS.replace('vnd.github+json', 'octet-stream'), b'404'),
            (f'GET {GET_PATH} HTTP/1.1', HEADERS+'Authorization: Denied-Test-Value\r\n', b'404'),
        ):
            self.assertEqual(self.raw(release.TLS_PORT, line, headers, tls=True), status)
        ctx = ssl.create_default_context(cafile=str(self.root/'ca.pem'))
        with socket.create_connection((release.LO, release.TLS_PORT), timeout=3) as raw:
            with self.assertRaises(ssl.SSLError):
                ctx.wrap_socket(raw, server_hostname='foreign.invalid')

    def write_xray(self, name, path):
        raw = (self.root/name).read_bytes()
        data = self.native.unpack({'kind':'xray', 'arch':'amd64', 'size':len(raw),
                                   'sha256':hashlib.sha256(raw).hexdigest()}, raw)
        path.write_bytes(data)
        path.chmod(0o755)
        return data

    def test_product_archive_checker_and_real_dropped_uid_stage(self):
        # The scratch config is a disposable MAIN/BRIDGE input, not a product
        # change: stock Host.candidate actually uses fds and the service uid.
        with tempfile.TemporaryDirectory(dir=self.base) as s, tempfile.TemporaryDirectory(dir='/run') as c:
            root = Path(s)
            Path(c).chmod(0o711)
            config = Path(c)/'config.json'
            config.write_text('{"inbounds":[],"outbounds":[{"protocol":"blackhole"}]}')
            config.chmod(0o444)
            native = self.native
            original = dict(native.CONFIGS)
            try:
                units = {name:{'stable': ({'User':'nobody'},)} for name in (native.MAIN, native.BRIDGE)}
                for unit in units:
                    native.CONFIGS[unit] = str(config)
                for name, version in [('xray-good.zip','26.11.9'), ('xray-fault.zip','26.11.8')]:
                    stage = root/version
                    stage.mkdir(mode=0o700)
                    path = stage/'candidate'
                    self.write_xray(name, path)
                    self.assertEqual(native.Host({'kind':'xray'}).candidate(str(path), units, version), version)
            finally:
                native.CONFIGS = original
        for arch in ('amd64', 'arm64'):
            name = 'cc-agent-linux-'+arch
            raw = (self.root/name).read_bytes()
            self.assertEqual(self.native.unpack({'kind':'agent','arch':arch,'size':len(raw),'sha256':sha(self.root/name)},raw),raw)
        with tempfile.TemporaryDirectory(dir=self.base) as work:
            agent = Path(work)/'agent'
            agent.write_bytes((self.root/'cc-agent-linux-amd64').read_bytes())
            agent.chmod(0o755)
            self.assertEqual(self.native.Host({'kind':'agent'}).current_version(str(agent), 'agent'), '1.6.2')

    def test_fault_process_is_alive_without_socket_and_fails_stock_readiness(self):
        fault = self.base/'fault-elf'
        data = self.write_xray('xray-fault.zip', fault)
        rc = subprocess.run([fault, 'run', '-test', '-config'], cwd=self.base, env=ENV, timeout=3).returncode
        self.assertEqual(rc, 64)
        cfg = '/usr/local/etc/xray/config.json'
        with subprocess.Popen([fault,'run','-config',cfg], cwd=self.base, env=ENV,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
            try:
                with selectors.DefaultSelector() as sel:
                    sel.register(child.stderr,selectors.EVENT_READ)
                    self.assertTrue(sel.select(3), 'no fixture process marker')
                    self.assertEqual(child.stderr.readline(128), release.FAULT_MARKER)
                self.assertIsNone(child.poll())
                listeners = self.native.listen(child.pid)
                self.assertEqual(listeners, set())
                st = fault.stat()
                inode = (st.st_dev, st.st_ino)
                identity = {'version':'26.11.8', 'digest':hashlib.sha256(data).hexdigest()}
                previous = {'process': (child.pid+1, b'older', 'older-invocation', 'other-sha', (0,0),
                                        {('tcp','0100007F',61000)})}
                after = {'process': (child.pid, self.native.identity(child.pid), 'new-invocation',
                                     identity['digest'], inode, listeners)}
                self.assertFalse(self.native.Host.process_matches(previous,after,identity,inode))
                self.assertTrue(self.native.Host.process_matches(previous,
                    {'process': (*after['process'][:5], previous['process'][5])}, identity,inode))
                self.assertIsNone(child.poll())
            finally:
                child.terminate()
                try:
                    self.assertEqual(child.wait(timeout=3), -15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
                    raise


if __name__ == '__main__':
    unittest.main()
