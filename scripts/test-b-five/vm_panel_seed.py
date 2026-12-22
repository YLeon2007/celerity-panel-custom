"""Pack the exact candidate app and pinned offline runtime into P-only seed bytes."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile
import types
import zipfile

import launcher as l
import vm_guest as guest
import vm_panel as panel

DONOR = Path('/home/leon/c3-1658-qualification-mMFqCXsB/lab/panel/redis/usr')
# Stable host input for the staged controller; build() still checks the exact
# lockfile and dependency-content pin inside the read-only mount.
DEPS = Path('/home/leon/c3-1677-fork-simple/node_modules')
INPUTS = {
    'node_modules': DEPS,
    'bin/node': Path('/home/leon/.hermes/node/bin/node'),  # canonical target of ~/.local/bin/node
    'bin/mongod': Path('/home/leon/c3-1667-testb/mongo-input-jA2ybkNu/mongodb-linux-x86_64-debian12-8.0.16/bin/mongod'),
    'bin/redis-server': DONOR/'bin/redis-check-rdb',  # invoke the pinned multicall ELF as redis-server
    'lib/libjemalloc.so.2': DONOR/'lib/x86_64-linux-gnu/libjemalloc.so.2',
    'lib/liblzf.so.1': DONOR/'lib/x86_64-linux-gnu/liblzf.so.1',
}
INPUT_PINS = {
    'bin/node': '93956de2e59480474a7b46571da1651180b1a050cdf32641ebec4ce6e478e068',
    'bin/mongod': '205b2229bfd4b2ece89cb8f9216460ba9b8c364fb90f52b52450db9d6c81a714',
    'bin/redis-server': 'b747f74364ce61350ce4d2cd0e38ca2eacbfa7fe6f3a2560483ab6403a2e8573',
    'lib/libjemalloc.so.2': '51952ffe97354b56197c9b765582023d435cfbe1930b0c03b778bdb5faa1fff5',
    'lib/liblzf.so.1': 'd8289e285ff229271f7b402d71b4cf8021711775d98112abfdce25ae1e3a57a2',
}
DEPENDENCY_PIN = '932a1ad0aff013fe84182dffb64287fda87d68951c7ab621db25055e1fd6b863'
APP = {'index.js', 'config.js', 'package.json', 'package-lock.json', 'src', 'public', 'views',
       'templates', 'deploy', 'updater', 'scripts', 'cc-agent', 'greenlock.d', 'Caddyfile'}
MANAGED_RELEASE_DIR = 'managed-release'
MANAGED_RELEASE_PINS = 'managed-release-pins.json'
MANAGED_RELEASE_INPUT = Path('/release-input')


def build_managed_release(run, gate):
    """Generate the private release seed before bwrap, using enrolled source bytes."""
    name = 'vm_fork_release.py'
    raw = (run/'harness'/name).read_bytes()
    l.need(hashlib.sha256(raw).hexdigest() == l.load(run/'source.json')['harness'][name], 'VM_RELEASE_SOURCE_PIN')
    release = types.ModuleType('vm_fork_release')
    exec(compile(raw, name, 'exec'), release.__dict__)
    l.need((release.SEED_MODES, release.FIXTURE_ROOT, release.FIXTURE_DIR_MODE) ==
           (guest.RELEASE_MODES, guest.RELEASE_ROOT, guest.RELEASE_DIR_MODE), 'VM_RELEASE_MODE_PARITY')
    root = run/MANAGED_RELEASE_DIR
    files = release.build_seed(root, gate=gate)
    l.need(files == {name: root/Path(name).name for name in guest.RELEASE_MODES}, 'VM_RELEASE_ROSTER')
    l.save(run/MANAGED_RELEASE_PINS, {name: l.digest(file) for name, file in files.items()})


def managed_release_inputs(run):
    """Expose only generated artifact leaves and their pin record to bwrap."""
    root = run/MANAGED_RELEASE_DIR
    names = (Path(name).name for name in guest.RELEASE_MODES)
    return {str(MANAGED_RELEASE_INPUT/MANAGED_RELEASE_PINS): run/MANAGED_RELEASE_PINS,
            **{str(MANAGED_RELEASE_INPUT/name): root/name for name in names}}


def read_managed_release(gate):
    root = MANAGED_RELEASE_INPUT
    path = root/MANAGED_RELEASE_PINS
    st = path.lstat()
    l.need(path.resolve() == path and stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 4096, 'VM_RELEASE_PINS')
    pins = l.load(path)
    l.need(type(pins) is dict and pins.keys() == guest.RELEASE_MODES.keys() and
           all(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value) for value in pins.values()), 'VM_RELEASE_PINS')
    files = {name: root/Path(name).name for name in guest.RELEASE_MODES}
    for name, file in files.items():
        gate()
        l.need(stat.S_IMODE(file.lstat().st_mode) == guest.RELEASE_MODES[name], 'VM_RELEASE_MODE:'+name)
        l.verify(file, pins[name])
    return files


def dependency_files(root, lock):
    locked = lock['packages']
    omitted = {name for name, row in locked.items() if row.get('dev', False)}
    for name, pkg in locked.items():
        if not name or name in omitted:
            continue
        l.need(name.startswith('node_modules/') and panel.safe_name('app/'+name), 'PANEL_LOCK_PATH')
        path = root.parent/name/'package.json'
        if pkg.get('optional') and not path.exists():
            continue
        l.need(path.is_file() and path.resolve() == path and
               json.loads(path.read_bytes())['version'] == pkg.get('version'), 'PANEL_LOCK_VERSION:'+name)
    for p, dirs, files in os.walk(root, followlinks=False):
        base = Path(p)
        sub = str(base.relative_to(root.parent))
        dirs[:] = sorted(d for d in dirs if d != '.bin' and sub+'/'+d not in omitted)
        for name in dirs:
            l.need(not (base/name).is_symlink(), 'PANEL_DEPS_SYMLINK')
        for name in sorted(files):
            if name == '.package-lock.json':
                continue
            path = base/name
            mode = path.lstat().st_mode
            l.need(stat.S_ISREG(mode), 'PANEL_DEPS_TYPE')
            yield 'app/'+sub+'/'+name, path, 0o755 if mode & 0o111 else 0o644


def zip_out(out, name, mode):
    l.need(panel.safe_name(name), 'PANEL_PACK_PATH')
    item = zipfile.ZipInfo(name)
    item.create_system = 3
    item.external_attr = (stat.S_IFREG | mode) << 16
    item.compress_type = zipfile.ZIP_DEFLATED
    # ZipInfo objects do not inherit the file's default level.
    item.compress_level = 1
    return out.open(item, 'w')


def copy_hash(source, dest):
    digest = hashlib.sha256()
    while data := source.read(1 << 20):
        digest.update(data)
        if dest is not None:
            dest.write(data)
    return digest.hexdigest()


def dependencies(root, lock, out=None, gate=lambda: None):
    inventory = hashlib.sha256()
    for name, file, mode in dependency_files(root, lock):
        gate()
        with file.open('rb') as inp:
            if out is None:
                sha = copy_hash(inp, None)
            else:
                with zip_out(out, name, mode) as dest:
                    sha = copy_hash(inp, dest)
        inventory.update(json.dumps([name, mode, sha], separators=(',', ':')).encode()+b'\n')
    return inventory.hexdigest()


def build(output, archive, sources, harness, gate, *, setup_identity=False, onboarding_wizard=False):
    l.need(set(sources) == set(INPUTS) and all(p.resolve() == p for p in sources.values()), 'PANEL_INPUTS')
    l.need(not onboarding_wizard or setup_identity, 'PANEL_WIZARD_SCOPE')
    with output.open('xb') as dest, zipfile.ZipFile(dest, 'w', allowZip64=False) as out, \
            tarfile.open(archive, 'r:') as tar:
        seen, tops, lock, entry_sha, version = set(), set(), None, None, None
        for item in tar:
            top = item.name.split('/')[0]
            if top not in APP or item.name.startswith('scripts/test-b-five/') or item.isdir():
                continue
            gate()
            l.need(item.name not in seen and item.isfile() and not item.sparse and
                   item.mode in (0o644, 0o664, 0o755, 0o775) and 0 <= item.size < 48*1024**2, 'PANEL_APP_MEMBER')
            seen.add(item.name)
            tops.add(top)
            source = tar.extractfile(item)
            assert source is not None
            with source, zip_out(out, 'app/'+item.name, item.mode & ~0o020) as member:
                if item.name in ('package-lock.json', 'package.json'):
                    raw = source.read()
                    member.write(raw)
                    if item.name == 'package-lock.json':
                        lock = json.loads(raw)
                    else:
                        version = json.loads(raw)['version']
                else:
                    sha = copy_hash(source, member)
                    if item.name == 'index.js':
                        entry_sha = sha
        l.need(tops == APP and lock is not None and lock['packages']['']['version'] == version, 'PANEL_APP_ROSTER')
        if setup_identity:
            l.need({'src/routes/panel/nodes.js', 'src/services/nodeSetupIdentity.js',
                    'public/js/node-setup-identity.js'} <= seen, 'PANEL_SETUP_IDENTITY_ARCHIVE')
        if onboarding_wizard:
            l.need({'src/routes/panel/wizard.js', 'src/routes/panel/executeNodeSetup.js', 'src/routes/panel/onboardingSetupTask.js',
                    'src/routes/panel/onboardingSetupRoutes.js', 'src/routes/panel/onboardingStarterAccess.js',
                    'views/wizard.ejs', 'views/partials/wizard-setup.ejs', 'public/js/wizard-setup.js'} <= seen,
                   'PANEL_WIZARD_ARCHIVE')
        dep_sha = dependencies(sources['node_modules'], lock, out, gate)
        l.need(dep_sha == DEPENDENCY_PIN, 'PANEL_DEPS_PIN')
        for name, pin in INPUT_PINS.items():
            gate()
            with zip_out(out, name, 0o755 if name.startswith('bin/') else 0o644) as member, sources[name].open('rb') as inp:
                l.need(copy_hash(inp, member) == pin, 'PANEL_TOOL_PIN:'+name)
        for name in ('bootstrap', 'opening'):
            with zip_out(out, name+'.cjs', 0o644) as member:
                member.write((harness/f'vm_panel_{name}.cjs').read_bytes())
        plan = {'candidateSha256': l.digest(archive), 'indexSha256': entry_sha, 'dependenciesSha256': dep_sha,
                'version': version, 'tools': INPUT_PINS}
        with zip_out(out, 'plan.json', 0o644) as member:
            member.write(json.dumps(plan, sort_keys=True).encode())
    l.need(output.stat().st_size <= panel.MAX_PAYLOAD, 'PANEL_PAYLOAD_SIZE')
    return {**plan, 'payloadSha256': l.digest(output)}
