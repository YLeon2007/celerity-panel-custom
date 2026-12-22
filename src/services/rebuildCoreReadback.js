'use strict';

const { createMainApplyTransport, coreReadbackIssue } = require('./rebuildTransport');
const { observeProfilePins } = require('./rebuildOrdinaryLifecycle');
const { execFailureReason, isExecConnectionFailure } = require('./sshExecFailure');
const { isDeepStrictEqual: equal } = require('node:util');
const { hex, CORE_SNAPSHOT_UNSUPPORTED, CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNREACHABLE } = require('./rebuildCoreSnapshotStatus');
const fail = code => Object.assign(new Error(code), { code });

// Execute `version` from the descriptor whose bytes we hash, not from a
// second pathname lookup. The no-write stdio-free command does not start Xray.
const script = String.raw`import hashlib,json,os,re,stat,subprocess,sys
path='/usr/local/bin/xray'
def identity(s):
    return [s.st_dev,s.st_ino,s.st_ctime_ns,s.st_mtime_ns,s.st_size,s.st_mode,s.st_uid,s.st_nlink]
try:
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd)
        assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and not s.st_mode&0o7022
        assert 0<s.st_size<=128<<20
        h=hashlib.sha256()
        left=s.st_size
        while left:
            data=f.read(min(left,1<<20))
            assert data
            h.update(data)
            left-=len(data)
        assert f.read(1)==b''
        proc=subprocess.run([path,'version'],executable='/proc/self/fd/'+str(fd),pass_fds=(fd,),stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=4)
        assert not proc.stderr and 0<len(proc.stdout)<=4096
        version=re.match(rb'Xray (\d{1,4}\.\d{1,4}\.\d{1,4})(?=\s|$)',proc.stdout)
        assert version and identity(s)==identity(os.fstat(fd))==identity(os.stat(path,follow_symlinks=False))
        print(json.dumps([version[1].decode('ascii'),h.hexdigest(),[str(v) for v in identity(s)[:3]]]))
except Exception:
    sys.exit(70)
`;
const CORE_READ_COMMAND = `exec /usr/bin/timeout -k 1s 8s /usr/bin/env -i LC_ALL=C /usr/bin/python3 -I -B -c '${script.replaceAll("'", "'\\''")}'`;
const isCore = core => core && Object.getPrototypeOf(core) === Object.prototype && Object.keys(core).length === 2 &&
    typeof core.version === 'string' && /^\d{1,4}\.\d{1,4}\.\d{1,4}(?![\s\S])/.test(core.version) && hex(core.digest, 64);
const supportedCore = core => {
    if (!isCore(core)) return false;
    const [year, month, day] = core.version.split('.').map(Number);
    return year > 25 || year === 25 && (month > 9 || month === 9 && day >= 11);
};

function openCoreReadback(node, identity, verify) {
    const transport = createMainApplyTransport(node, identity, verify);
    let attested = false;
    async function observe(recheck) {
        if (!attested) {
            await transport.attest();
            attested = true;
        }
        const core = async () => {
            const reply = await transport.observeOrdinaryScopedPath(CORE_READ_COMMAND);
            if (reply?.code !== 0 || reply.stderr !== '' || typeof reply.stdout !== 'string' || reply.stdout.length > 384)
                throw fail(CORE_SNAPSHOT_UNSUPPORTED);
            let parsed;
            try { parsed = JSON.parse(reply.stdout); } catch { throw fail(CORE_SNAPSHOT_UNSUPPORTED); }
            if (!Array.isArray(parsed) || parsed.length !== 3) throw fail(CORE_SNAPSHOT_UNSUPPORTED);
            const [version, digest, generation] = parsed;
            if (!isCore({ version, digest }) || !Array.isArray(generation) || generation.length !== 3 ||
                !generation.every(s => typeof s === 'string' && /^(0|[1-9][0-9]{0,24})(?![\s\S])/.test(s))) throw fail(CORE_SNAPSHOT_UNSUPPORTED);
            return [{ version, digest }, generation];
        };
        const first = await core();
        const pins = await observeProfilePins(transport);
        const bytes = [];
        for (const [i, profile] of ['main', 'bridge'].entries()) {
            // This decoder verifies SHA on the transported original bytes;
            // neither pretty-printing nor semantic equality is accepted.
            const data = await transport.readOrdinaryScopedProfile(profile, pins[i][0]);
            if (recheck) bytes.push(data);
        }
        const after = await observeProfilePins(transport);
        const last = await core();
        if (!equal(pins, after) || !equal(first, last)) throw fail(CORE_SNAPSHOT_MISMATCH);
        return { core: first[0], coreGeneration: first[1], profiles: pins, ...(recheck && { bytes }) };
    }
    return Object.freeze({
        async observe({ recheck = false } = {}) {
            if (!recheck) return observe(false);
            try { return await observe(true); }
            catch (error) {
                if (['REBUILD_LOCK_LOST', CORE_SNAPSHOT_MISMATCH, CORE_SNAPSHOT_UNSUPPORTED].includes(error?.code)) throw error;
                const issue = coreReadbackIssue(error);
                if (issue === 'mismatch' || ['STEP:profile-pins-bridge-missing', 'STEP:profile-pins-generation'].includes(error?.detail))
                    throw fail(CORE_SNAPSHOT_MISMATCH);
                if (issue === 'unreachable' || isExecConnectionFailure(error) || execFailureReason(error) === 'timeout' ||
                    (attested && transport.mainConnectionIssue() === 'connection')) throw fail(CORE_SNAPSHOT_UNREACHABLE);
                throw fail(CORE_SNAPSHOT_UNSUPPORTED);
            }
        },
        close: () => transport.close(),
    });
}

module.exports = { openCoreReadback, CORE_READ_COMMAND, supportedCore };
