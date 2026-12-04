"""Owned Xray child for the account lifecycle sandbox. The manager is modeled."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time

ROOT = Path('/tmp/account-relay')
SOCK = '/tmp/account-native.sock'
XRAY = '/usr/local/bin/xray'
MAIN = ROOT / 'usr/local/etc/xray/config.json'
SCOPE = json.loads(Path('/fixture/scope.json').read_bytes())
assert SCOPE['lifecycle'] is True and os.geteuid() == 0
assert os.readlink('/proc/self/ns/net') != SCOPE['parentNet']
assert Path('/proc/net/dev').read_text().count(':') == 1


def call(action):
    assert action in ('restart', 'observe')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(9)
        conn.connect(SOCK)
        conn.sendall(action.encode() + b'\n')
        with conn.makefile('rb') as reply:
            result = json.loads(reply.readline(8192))
    if 'error' in result:
        raise RuntimeError(result['error'])
    return result


class Runtime:
    def __init__(self):
        self.child = None
        self.digest = None
        self.launch = None
        self.log = open('/run/account-xray.log', 'w+b')

    def stop(self):
        if self.child is None:
            return
        old = self.child
        self.child = None
        if old.poll() is None:
            old.terminate()
        try:
            status = old.wait(timeout=2)
        except subprocess.TimeoutExpired:
            old.kill()
            status = old.wait(timeout=2)
        print(f'# original Xray pid={old.pid} wait={status}', flush=True)
        assert status in (0, -15), 'Xray child did not exit cleanly'

    def restart(self):
        data = MAIN.read_bytes()
        ports = {i['port'] for i in json.loads(data)['inbounds']}
        self.stop()
        # /proc starttime is quantized to a clock tick; keep the native child
        # provably younger than its exact published inode even at a boundary.
        time.sleep(2 / os.sysconf('SC_CLK_TCK'))
        self.child = subprocess.Popen([XRAY, 'run', '-config', str(MAIN)], stdin=subprocess.DEVNULL,
                                      stdout=self.log, stderr=self.log)
        self.launch = (time.time_ns() // 1000, time.monotonic_ns() // 1000)
        self.digest = hashlib.sha256(data).hexdigest()
        end = time.monotonic() + 4
        while self.child.poll() is None and time.monotonic() < end:
            rows = subprocess.check_output(['/usr/bin/ss', '-H', '-lntup'], text=True, timeout=2)
            got = {int(re.split(r':', r.split()[4])[-1]) for r in rows.splitlines()
                   if f'pid={self.child.pid},' in r}
            if ports <= got:
                assert MAIN.read_bytes() == data
                return self.observe()
            time.sleep(.03)
        with open(self.log.name) if isinstance(self.log.name, str) else open('/run/account-xray.log') as log:
            raise RuntimeError('Xray did not publish expected listeners: ' + log.read()[-3000:])

    def observe(self):
        p = self.child
        assert p is not None and p.poll() is None and self.launch is not None
        proc = Path('/proc') / str(p.pid)
        assert os.path.samefile(proc / 'exe', XRAY)
        assert (proc / 'cmdline').read_bytes().split(b'\x00') == [XRAY.encode(), b'run', b'-config', os.fsencode(MAIN), b'']
        return {'pid': p.pid, 'start': int((proc / 'stat').read_text().rsplit(')', 1)[1].split()[19]), 'digest': self.digest,
                'launchRealtimeUs': self.launch[0], 'launchMonotonicUs': self.launch[1]}

    def close(self):
        try:
            self.stop()
        finally:
            self.log.close()


def serve():
    runtime = Runtime()
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            action = self.rfile.readline(16)
            try:
                if action == b'restart\n':
                    result = runtime.restart()
                elif action == b'observe\n':
                    result = runtime.observe()
                else:
                    raise ValueError('unknown native fixture action')
            except Exception as exc:
                result = {'error': str(exc) or type(exc).__name__}
            self.wfile.write(json.dumps(result).encode() + b'\n')
    with socketserver.UnixStreamServer(SOCK, Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Allow the joined lifecycle's multiple independent SSH proofs to
            # complete, without changing any RPC or host writer deadline.
            return subprocess.run(sys.argv[1:], timeout=220).returncode
        finally:
            server.shutdown()
            thread.join(timeout=3)
            runtime.close()
            Path(SOCK).unlink()


if __name__ == '__main__':
    if sys.argv[1] == '/opt/node':
        raise SystemExit(serve())
    assert len(sys.argv) == 2
    print(json.dumps(call(sys.argv[1])))
