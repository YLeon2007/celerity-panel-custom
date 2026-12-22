"""P-only TEST B release mirror. No product hooks, DNS edits or outbound relay.

build_seed() builds private files; transfer the returned TAR members only to P.
Extract using SEED_MODES beneath FIXTURE_ROOT (directory 0711 or 0755 so the
unprivileged panel can read the CA). serve(root) yields a clean Node environment
*overlay*, for the disposable panel child only. Keep the context open until the
child exits; do not install this CA in the OS or sign anything else with it.
"""
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import zipfile

LO = '127.0.0.1'
TLS_PORT, PROXY_PORT = 18443, 18444
API = 'api.github.com'
XRAY_REPO, AGENT_REPO = 'XTLS/Xray-core', 'YLeon2007/celerity-panel-custom'
GOOD_VERSION, FAULT_VERSION, AGENT_TAG = '26.11.9', '26.11.8', 'v1.6.90'
XRAY_DIR = Path('/home/leon/c3-tools/xray-26.11.9')
AGENT_DIR = Path('/home/leon/c3-1673-release-assets')
FIXTURE_ROOT = Path('/run/c3-testb-release')
FIXTURE_DIR_MODE = 0o711
SEED_PREFIX = 'release/'
DONORS = {
    'xray-good.zip': ('Xray-linux-64.zip', 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'),
    'xray-good.dgst': ('Xray-linux-64.zip.dgst', '3f691231a7faed9c1c8491dbb4ebee1b4b5cf88410234ad9d885e459f861615d'),
    'cc-agent-linux-amd64': ('cc-agent-linux-amd64', '9782bc27579a452f309b5862daa762c2930f21ad30a0f83f6fa42ede009d5995'),
    'cc-agent-linux-arm64': ('cc-agent-linux-arm64', 'f525c3e5b5a24cbaa87755efc9ce9a4975cc7f2433e57c8008b51db4d9dc4692'),
    'SHA256SUMS': ('SHA256SUMS', '659f2e2c15aedae2bd9a2a73a50a7b5a6bdba6147c02c29a317b8bdcb3171179'),
}
SEED_MODES = {SEED_PREFIX + name: (0o400 if name == 'leaf.key' else 0o444) for name in
              (*DONORS, 'xray-fault.zip', 'xray-fault.dgst', 'ca.pem', 'leaf.pem', 'leaf.key')}
ARCHIVE_CAP = 64 << 20
CC = '/usr/bin/cc'
OPENSSL = '/usr/bin/openssl'
FAULT_MARKER = b'C3 TEST B Xray 26.11.8: deliberately no listeners\n'
# A real static ELF: the stock stage execs /proc/self/fd/N as the unit user.
# The stock Type=simple unit starts it. Enroll the fault only where the old
# target roster owns at least one listener, so readiness must fail. Stay alive
# without sockets until TERM so Restart=on-failure cannot enqueue jobs during
# verification, and the stock synchronous rollback owns the replacement.
FAULT_C = rb'''
#include <string.h>
#include <unistd.h>
int main(int n, char **v) {
    const char version[] = "Xray 26.11.8 (C3 TEST B fault fixture)\n";
    const char fault[] = "C3 TEST B Xray 26.11.8: deliberately no listeners\n";
    if (n == 2 && !strcmp(v[1], "version"))
        return write(1, version, sizeof version - 1) == sizeof version - 1 ? 0 : 65;
    if (n == 5 && !strcmp(v[1], "run") && !strcmp(v[2], "-test") && !strcmp(v[3], "-config") && v[4][0])
        return 0;
    if (n == 4 && !strcmp(v[1], "run") && !strcmp(v[2], "-config") && v[3][0]) {
        (void)write(2, fault, sizeof fault - 1);
        for (;;) pause();
    }
    return 64;
}
'''


def _need(value, code):
    if not value:
        raise ValueError(code)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _open(path, *, cap=ARCHIVE_CAP, mode=None):
    fd = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC), 'rb')
    try:
        st = os.fstat(fd.fileno())
        _need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= cap and
              (mode is None or (st.st_uid == os.geteuid() and st.st_nlink == 1 and
                                stat.S_IMODE(st.st_mode) == mode)), 'RELEASE_FILE:' + path.name)
        return fd
    except BaseException:
        fd.close()
        raise


def _pin(fd, name, expected=None):
    before = os.fstat(fd.fileno())
    digest = hashlib.file_digest(fd, 'sha256').hexdigest()
    after = os.fstat(fd.fileno())
    _need((before.st_size, before.st_ctime_ns) == (after.st_size, after.st_ctime_ns) and
          (expected is None or digest == expected), 'RELEASE_PIN:' + name)
    fd.seek(0)
    return before.st_size, digest


def _run(argv, tmp, data=None):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=30, cwd=tmp, umask=0o077,
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TMPDIR': str(tmp)})
    _need(result.returncode == 0, 'RELEASE_BUILD_' + Path(argv[0]).name.upper())


def _generate(root):
    with tempfile.TemporaryDirectory(prefix='build-', dir=root) as name:
        tmp = Path(name)
        work = tmp/'candidate'
        _run([CC, '-static', '-Os', '-s', '-fno-ident', '-Wl,--build-id=none',
              '-x', 'c', '-o', work, '-'], tmp, FAULT_C)
        data = work.read_bytes()
        _need(data[:6] == b'\x7fELF\x02\x01' and data[18:20] == b'\x3e\x00', 'RELEASE_FAULT_ELF')
        info = zipfile.ZipInfo('xray')
        info.create_system, info.external_attr = 3, (stat.S_IFREG | 0o755) << 16
        with zipfile.ZipFile(root/'xray-fault.zip', 'x', allowZip64=False) as archive:
            archive.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
        digest = _sha((root/'xray-fault.zip').read_bytes())
        (root/'xray-fault.dgst').write_text('SHA2-256= '+digest+'\n', encoding='ascii')
        _run([OPENSSL, 'req', '-new', '-x509', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
              '-config', '/dev/null', '-days', '7', '-subj', '/CN=C3 TEST B P release fixture',
              '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign',
              '-keyout', 'ca.key', '-out', root/'ca.pem'], tmp)
        (tmp/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                               'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+API+'\n', encoding='ascii')
        _run([OPENSSL, 'req', '-new', '-nodes', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
              '-config', '/dev/null', '-subj', '/CN='+API, '-keyout', root/'leaf.key', '-out', 'leaf.csr'], tmp)
        _run([OPENSSL, 'x509', '-req', '-in', 'leaf.csr', '-CA', root/'ca.pem', '-CAkey', 'ca.key',
              '-set_serial', '1', '-days', '7', '-extfile', 'ext', '-out', root/'leaf.pem'], tmp)


def build_seed(root, *, xray_dir=XRAY_DIR, agent_dir=AGENT_DIR, gate=lambda: None):
    """Return {P TAR member: Path}. root must be a new absolute owned directory.

    Publish only complete returns, using the caller's existing seed hash roster.
    Requires host cc (static amd64) and openssl; neither is needed in P.
    """
    root = Path(root)
    _need(root == root.resolve(), 'RELEASE_SEED_PATH')
    with contextlib.ExitStack() as stack:
        inputs = {}
        for name, (original, pin) in DONORS.items():
            gate()
            fd = stack.enter_context(_open(Path(xray_dir if name.startswith('xray-') else agent_dir)/original))
            _pin(fd, name, pin)
            inputs[name] = fd
        root.mkdir(mode=0o700)
        root.chmod(0o700)
        for name, fd in inputs.items():
            gate()
            with (root/name).open('xb') as out:
                shutil.copyfileobj(fd, out, 1 << 20)
            with _open(root/name) as copy:
                _pin(copy, name, DONORS[name][1])
        gate()
        _generate(root)
        files = {member: root/Path(member).name for member in SEED_MODES}
        for member, path in files.items():
            path.chmod(SEED_MODES[member])
        gate()
        return files


def _routes(files):
    routes = {}
    for release_id, repo, tag, assets, latest in (
        (1, XRAY_REPO, 'v'+GOOD_VERSION, ((101,'Xray-linux-64.zip','xray-good.zip'),
                                         (102,'Xray-linux-64.zip.dgst','xray-good.dgst')), True),
        (2, XRAY_REPO, 'v'+FAULT_VERSION, ((111,'Xray-linux-64.zip','xray-fault.zip'),
                                          (112,'Xray-linux-64.zip.dgst','xray-fault.dgst')), False),
        (3, AGENT_REPO, AGENT_TAG, tuple((i, name, name) for i, name in
          enumerate(('cc-agent-linux-amd64','cc-agent-linux-arm64','SHA256SUMS'), 201)), True),
    ):
        base = '/repos/'+repo+'/releases'
        rows = []
        for asset_id, name, file in assets:
            fd, size, digest = files[file]
            dest = f'{base}/assets/{asset_id}'
            routes[dest] = ('application/octet-stream', size, fd)
            item = {'id': asset_id, 'name': name, 'state': 'uploaded', 'size': size,
                    'url': f'https://{API}{dest}',
                    'browser_download_url': f'https://github.com/{repo}/releases/download/{tag}/{name}'}
            # Xray deliberately uses the stock .dgst path; the agent ships
            # GitHub digests AND the byte-exact original SHA256SUMS.
            if not file.endswith('.zip'):
                item['digest'] = 'sha256:'+digest
            rows.append(item)
        data = json.dumps({'id': release_id, 'tag_name': tag, 'draft': False, 'prerelease': False,
                           'assets': rows}, separators=(',', ':')).encode()
        row = ('application/vnd.github+json', len(data), data)
        routes[base+'/tags/'+tag] = row
        if latest:
            routes[base+'/latest'] = row
    return routes


class _Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass  # Never record arbitrary requests or their headers.

    def send_error(self, code, message=None, explain=None):
        self._head(code)

    def handle_expect_100(self):
        self._head(417)
        return False

    def _head(self, code, size=0, content=None):
        self.close_connection = True
        self.send_response_only(code)
        self.send_header('Content-Length', str(size))
        self.send_header('Connection', 'close')
        if content:
            self.send_header('Content-Type', content)
        self.end_headers()

    def _empty_request(self):
        return (self.request_version == 'HTTP/1.1' and
                self.headers.get_all('Content-Length') in (None, ['0']) and
                all(key not in self.headers for key in ('Transfer-Encoding', 'Authorization',
                                                        'Proxy-Authorization', 'Cookie')))


class _Mirror(_Handler):
    def do_GET(self):
        entry = self.server.routes.get(self.path)
        if (not entry or self.requestline != f'GET {self.path} HTTP/1.1' or not self._empty_request() or
                self.headers.get_all('Host') != [API] or self.headers.get_all('Accept') != [entry[0]] or
                self.headers.get_all('X-GitHub-Api-Version') != ['2022-11-28'] or
                self.headers.get_all('User-Agent') != ['Celerity-Panel-Broadcast-Updates']):
            self._head(404)
            return
        content, size, data = entry
        self._head(200, size, 'application/json' if isinstance(data, bytes) else content)
        if isinstance(data, bytes):
            self.wfile.write(data)
        else:
            for offset in range(0, size, 64 << 10):
                chunk = os.pread(data.fileno(), min(size-offset, 64 << 10), offset)
                if not chunk:
                    return  # A short body cannot satisfy the product verifier.
                self.wfile.write(chunk)


class _Connect(_Handler):
    rbufsize = 0  # Do not read beyond CONNECT's headers into the TLS stream.

    def do_CONNECT(self):
        target = API+':443'
        if (self.requestline != f'CONNECT {target} HTTP/1.1' or not self._empty_request() or
                self.headers.get_all('Host') not in ([target], [API])):
            self._head(403)
            return
        self.close_connection = True
        # Always connect to this exact local mirror, not the client authority.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as upstream, selectors.DefaultSelector() as ready:
            upstream.settimeout(5)
            upstream.connect((LO, TLS_PORT))
            self.connection.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            ready.register(self.connection, selectors.EVENT_READ, upstream)
            ready.register(upstream, selectors.EVENT_READ, self.connection)
            end = time.monotonic()+60
            while (left := end-time.monotonic()) > 0:
                events = ready.select(min(left, 5))
                if not events:
                    return
                for key, _ in events:
                    data = key.fileobj.recv(64 << 10)
                    if not data:
                        return
                    key.data.sendall(data)


class _Server(ThreadingHTTPServer):
    daemon_threads = False
    allow_reuse_address = False

    def __init__(self, port, handler, *, tls=None, routes=None):
        self.tls, self.routes = tls, routes
        self.lock = threading.Lock()
        self.active = set()
        self.stopping = False
        self.slots = threading.BoundedSemaphore(16)
        super().__init__((LO, port), handler)

    def process_request(self, request, peer):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, peer)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, peer):
        try:
            with self.lock:
                if self.stopping:
                    return
                request.settimeout(5)
                if self.tls:
                    request = self.tls.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
                self.active.add(request)
            if self.tls:
                request.do_handshake()
            self.finish_request(request, peer)
        except OSError:
            pass
        finally:
            with self.lock:
                self.active.discard(request)
            self.shutdown_request(request)
            self.slots.release()

    def handle_error(self, request, peer):
        pass  # Do not log request context or local key paths.

    @contextlib.contextmanager
    def running(self):
        thread = threading.Thread(target=self.serve_forever, kwargs={'poll_interval': .05})
        with self:
            thread.start()
            try:
                yield
            finally:
                self.shutdown()
                with self.lock:
                    self.stopping = True
                    for conn in self.active:
                        with contextlib.suppress(OSError):
                            conn.shutdown(socket.SHUT_RDWR)
                thread.join()


@contextlib.contextmanager
def serve(root=FIXTURE_ROOT):
    """Yield the TLS env overlay proven with Node 22.23.1; use a clean child env."""
    root = Path(root)
    _need(root == root.resolve() and set(p.name for p in root.iterdir()) ==
          {Path(member).name for member in SEED_MODES}, 'RELEASE_SEED_ROSTER')
    st = root.stat()
    _need(st.st_uid == os.geteuid() and not st.st_mode & 0o022, 'RELEASE_SEED_MODE')
    with contextlib.ExitStack() as stack:
        files = {}
        for member, mode in SEED_MODES.items():
            name = Path(member).name
            fd = stack.enter_context(_open(root/name, mode=mode,
                cap=ARCHIVE_CAP if name.endswith('.zip') or name.startswith('cc-agent-') else 32768))
            pin = DONORS.get(name, (None, None))[1]
            files[name] = (fd, *_pin(fd, name, pin))
        _need(files['xray-fault.dgst'][0].read() ==
              ('SHA2-256= '+files['xray-fault.zip'][2]+'\n').encode('ascii'), 'RELEASE_FAULT_PIN')
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(root/'leaf.pem', root/'leaf.key')
        tls.sni_callback = lambda conn, name, ctx: None if name == API else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        stack.enter_context(_Server(TLS_PORT, _Mirror, tls=tls, routes=_routes(files)).running())
        stack.enter_context(_Server(PROXY_PORT, _Connect).running())
        # Axios also reads HTTPS_PROXY. Keep the real Setup and Sync requests
        # on the private fabric; only release requests should reach this mirror.
        yield {'NODE_USE_ENV_PROXY':'1', 'HTTPS_PROXY':f'http://{LO}:{PROXY_PORT}',
               'NO_PROXY':'127.0.0.1,localhost,::1,10.77.57.2,10.77.57.3,10.77.57.4,10.77.57.5,10.77.57.6',
               'NODE_EXTRA_CA_CERTS':str(root/'ca.pem')}
