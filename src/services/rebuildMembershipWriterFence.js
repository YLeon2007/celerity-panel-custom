'use strict';

const { randomUUID } = require('node:crypto');
const { isDeepStrictEqual: equal } = require('node:util');

// A read-only directory FD anchors the fence to the host and boot. The original
// SSH carrier and any accepted command hold shared locks. While holding its own
// lock, each command must still find the exact carrier's FD, PID and birth.
// Once an exclusive probe succeeds, a delayed command cannot obtain authority.
const script = String.raw`import fcntl, json, os, stat, sys

mode, nonce, path = sys.argv[1:4]

def inode(s):
    return [str(s.st_dev), str(s.st_ino)]

def proc_birth(pid):
    with open('/proc/'+str(pid)+'/stat', 'rb') as f:
        return f.read(4096).rsplit(b') ', 1)[1].split()[19].decode('ascii')

def current():
    with open('/proc/sys/kernel/random/boot_id') as f:
        return [f.read(64).strip(), *inode(os.fstat(fd))]

try:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(fd)
    assert info.st_uid == 0 and not info.st_mode & 0o022
    fcntl.flock(fd, (fcntl.LOCK_EX if mode == 'drained' else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    assert inode(info) == inode(os.stat(path, follow_symlinks=False))
    if mode == 'hold':
        assert sys.stdin.buffer.readline(64) == b'["ready"]\n'
        pid = os.getpid()
        print(json.dumps([*current(),str(pid),proc_birth(pid),str(fd)], separators=(',',':')), flush=True)
        assert not sys.stdin.buffer.read(1)
    else:
        boot, dev, ino, pid, birth, hold_fd = sys.argv[4:10]
        assert current() == [boot,dev,ino]
        if mode == 'drained':
            print('drained', flush=True)
        else:
            assert mode == 'exec'
            proc = '/proc/'+pid
            assert proc_birth(pid) == birth
            with open(proc+'/cmdline','rb') as f:
                assert f.read(16384).split(b'\0')[-4:] == [b'hold',nonce.encode(),path.encode(),b'']
            assert inode(os.stat(proc+'/fd/'+hold_fd)) == [dev,ino]
            assert proc_birth(pid) == birth
            os.set_inheritable(fd, True)
            os.execv('/bin/sh', ['/bin/sh','-c',sys.argv[10]])
except BlockingIOError:
    sys.exit(75)
except Exception:
    sys.exit(70)`;

const path = '/usr/local/etc/xray';
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(?![\s\S])/;
const number = /^(0|[1-9][0-9]{0,24})(?![\s\S])/;
const validFence = fence => Array.isArray(fence) && fence.length === 7 &&
    fence.every((value, i) => typeof value === 'string' && (i < 2 ? uuid : number).test(value));
const quote = value => `'${value.replaceAll("'", "'\\''")}'`;
function command(mode, nonce, args = [], directory = path) {
    return `exec /usr/bin/env -i LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/python3 -I -B -c ${
        [script, mode, nonce, directory, ...args].map(quote).join(' ')}`;
}
const fail = () => Object.assign(new Error('REBUILD_MEMBERSHIP_WRITER_UNCONFIRMED'), { code: 'REBUILD_MEMBERSHIP_WRITER_UNCONFIRMED' });

async function openMembershipWriterFence(exec, verify) {
    const nonce = randomUUID();
    const channel = await exec.openHeld(command('hold', nonce), {
        timeout: 15 * 60_000, maxFrameBytes: 512, verifyBeforeFrame: verify, attestExit: true,
    });
    try {
        const fence = [nonce, ...await channel.request(['ready'])];
        if (!validFence(fence) || !await verify()) throw fail();
        return {
            fence,
            async close() {
                try { await channel.finish(); }
                catch (error) { await channel.abortAndDrain(); throw error; }
            },
        };
    } catch (error) {
        await channel.abortAndDrain();
        throw error;
    }
}

function guardMembershipCommand(fence, stockCommand) {
    if (!validFence(fence)) throw fail();
    return command('exec', fence[0], [...fence.slice(1), stockCommand]);
}

async function membershipWriterDrained(transport, fence) {
    if (!validFence(fence)) throw fail();
    const reply = await transport.observeMain(command('drained', fence[0], fence.slice(1)));
    if (reply?.stderr !== '') throw fail();
    if (reply.code === 75 && reply.stdout === '') return false;
    if (reply.code !== 0 || reply.stdout !== 'drained\n') throw fail();
    return true;
}

module.exports = { openMembershipWriterFence, guardMembershipCommand, membershipWriterDrained, validFence, command };
