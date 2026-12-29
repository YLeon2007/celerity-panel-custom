"""P-only seed reader, stock panel probe and in-worker TEST B session."""
from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import http.client
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import socket
import stat
import subprocess as sp
from threading import get_ident
import time
import zipfile

from vm_timing import environment as timing_env, scaled

READY = 'P_STOCK_PANEL_READINESS'
MAX_PAYLOAD = 180 * 1024**2
MAX_EXPANDED = 480 * 1024**2
TOOLS = {'bin/node', 'bin/mongod', 'bin/redis-server', 'lib/libjemalloc.so.2', 'lib/liblzf.so.1'}
META = {'plan.json', 'bootstrap.cjs', 'opening.cjs'}
LO = '127.0.0.1'
PORTS = {'mongo': 27157, 'redis': 16357, 'panel': 3000}
MODE = '/api/cascade/rebuild/mode'
BOOT_STAGES = {'DRIVER', 'CONNECT', 'EMPTY_REPLICA', 'INITIATE', 'INITIATE_TIMEOUT', 'PRIMARY', 'MODELS', 'MAJORITY'}
MAX_PANEL_SECONDS = 880
MAX_EXERCISE_SECONDS = 1610
# Include cold driver/model startup, the one-shot replica initiation, and
# primary/majority verification independent of the later health window.
BOOTSTRAP_SECONDS = 125
HEALTH_SECONDS = 90
POST_HEALTH_RESERVE_SECONDS = 25
OPENING_SECONDS = 20
OPENING_COLLECTIONS = ('servergroups', 'hynodes', 'cascadelinks', 'hyusers', 'c3_rebuild_locks',
                       'rebuild_operations', 'c3_rebuild_membership_operations', 'c3_rebuild_main_recovery',
                       'c3_rebuild_applied_profile_snapshots', 'c3_rebuild_l2tp_relay_grants',
                       'relayl2tpstates', 'l2tpusers')
PROBE_PHASES = ('STATE', 'SERVICES', 'REDIS', 'MONGO', 'BOOTSTRAP', 'APP', 'HEALTH', 'AUTH_HTTP',
                'OPENING_MAJORITY', 'CLEANUP')
HTTP_CHECKS = {'health': 200, 'loginPage': 200, 'anonymousMode': 401, 'badLogin': 401,
               'login': 200, 'authenticatedMode': 200, 'csrf': 200}
HTTP_LIMIT = 1024**2
HTTP_ERROR_LIMIT = 4096
HTTP_ERROR_COUNT = 8192
HTTP_ERROR_CODE = r'[A-Za-z][A-Za-z0-9_.:-]{0,95}'
HTTP_ERROR_CHECK = r'[A-Z][A-Z0-9_]{0,95}'
HTTP_ERROR_PATH = r'/[A-Za-z0-9_/.\-]{1,179}'
FIXED_HTTP_CODES = frozenset({'PANEL_HTTP_FRAMING', 'PANEL_HTTP_TRUNCATED', 'PANEL_HTTP_SIZE',
                             'PANEL_HTTP_TIMEOUT', 'PANEL_HTTP_IO', 'PANEL_HTTP_STATUS',
                             'PANEL_HTTP_METADATA', 'PANEL_HTTP_JSON'})
HTTP_ERROR_PRIVATE = re.compile(
    r'-----BEGIN [^-\n]*PRIVATE KEY-----|\b(?:Bearer|Basic)\s+\S|://|'
    r'\b(?:password|passphrase|psk|privateKey|credential|secret|authorization|'
    r'cookie|csrf(?:Token)?|connect\.sid|token)\s*["\']?\s*[:=]\s*\S', re.I)
HTTP_ERRORS: ContextVar[tuple[Callable[[bytes], None], list[str]] | None] = ContextVar('panel_http_errors', default=None)
REBUILD_TRACE_MARKER = b'[WARN] [TESTB_REBUILD_REFUSAL] '
STAGE_TRACE_MARKER = b'[WARN] [TESTB_REBUILD_STAGE] '
TRACE_MARKERS = (REBUILD_TRACE_MARKER, STAGE_TRACE_MARKER)
REBUILD_TRACE_ROUTE = 'src/routes/cascadeRebuild.js'
STAGE_TRACE_ROUTE = 'src/services/rebuildTransport.js'
CONTROLLER_TRACE_SOURCE = 'src/services/rebuildPathControllerRuntime.py'
CONTROLLER_TRACE_BASE_SHA = 'c27fa23866aa4add1a666389c66088c04ffe3d742723bd7157f3efa6ded42222'
REBUILD_TRACE_ANCHOR = b"        const rawCode=errorField(e,'code');"
# Inject into the disposable P export only, after the stock archive checks.
# Keep the original line number and avoid the product's WebSocket log stream.
REBUILD_TRACE = rb'''
    try {
        const op = req.get('X-Rebuild-Operation-Id');
        const text = errorField(e, 'message');
        const frames = errorField(e, 'stack');
        const secret = /-----BEGIN [^-\n]*PRIVATE KEY-----|\b(?:Bearer|Basic)\s+\S|:\/\/|\b(?:password|psk|privateKey|secret|cookie|csrf(?:Token)?|token|authorization)\s*["']?\s*[:=]\s*\S/i;
        const clean = value => secret.test(value) ? '[redacted]' : value.replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, 384);
        console.warn('[WARN] [TESTB_REBUILD_REFUSAL] ' + JSON.stringify({
            operationId: typeof op === 'string' && /^[0-9a-f-]{36}$/.test(op) ? op : null,
            rawCode: typeof rawCode === 'string' && /^[A-Za-z][A-Za-z0-9_.:-]{0,95}$/.test(rawCode) || Number.isSafeInteger(rawCode) ? rawCode : null,
            message: typeof text === 'string' ? clean(text) : null,
            stack: typeof frames === 'string' ? frames.split('\n').filter(line => /^\s+at\s/.test(line)).slice(0, 4).map(clean) : [],
            routeSha256: '__TESTB_ROUTE_SHA256__',
        }));
    } catch { /* Diagnostics cannot change the stock refusal or reply. */ }
'''
STAGE_CALL = b'''            await check(`set -eu; umask 077; test ! -L ${dir}; test ! -L ${path}; ${layout}; (set -C; cat > ${file}); /usr/local/bin/xray run -test -config ${file} >/dev/null 2>&1`,bytes,true,account);'''
STAGE_TRACE = rb'''
    let gotStageResult=false;
    const reportStage = result => {
        gotStageResult=true;
        try {
            const raw = typeof result?.stderr==='string' ? result.stderr : '';
            const match = /\nTESTB_STAGE:(paths|layout|write|xray-test):([0-9]{1,3})\n$/.exec(raw);
            const exit = Number.isInteger(result?.code) ? result.code : null;
            const step = match && Number(match[2])===exit ? match[1] : 'ssh-or-guard';
            const text = step==='xray-test' ? raw.slice(0,match.index) : null;
            const sensitive = /-----BEGIN [^-\n]*PRIVATE KEY-----|\b(?:Bearer|Basic)\s+\S|\b(?:password|psk|privateKey|secret|cookie|token|authorization)\s*["']?\s*[:=]\s*\S|\b(?:vless|vmess|trojan|ss):\/\//i;
            const redact=value=>Buffer.from(sensitive.test(value) ? '[redacted]' : value);
            const bounded=buf=>buf===null ? null : new TextDecoder().decode(buf.subarray(0,2048),{stream:true});
            const payload = text===null ? null : redact(text);
            const stdout = step==='xray-test' && exit!==0 && typeof result?.stdout==='string' ? redact(result.stdout) : null;
            console.warn('[WARN] [TESTB_REBUILD_STAGE] '+JSON.stringify({
                role: ({'10.77.57.2':'P','10.77.57.3':'R1','10.77.57.4':'R2','10.77.57.5':'A','10.77.57.6':'B'})[node.ip]
                   ?? (/^(P|R1|R2|A|B)$/.test(node.name) ? node.name : null),
                profile,account,step,exit,stderr:bounded(payload),stderrTruncated:payload!==null && payload.length>2048,
                stdout:bounded(stdout),stdoutTruncated:stdout!==null && stdout.length>2048,
            }));
        } catch { /* A diagnostic never changes the staging result. */ }
    };
    try {
        await check(`set -eu; umask 077; step=paths; trap 'rc=$?; printf "\\nTESTB_STAGE:%s:%s\\n" "$step" "$rc" >&2; exit "$rc"' 0; test ! -L ${dir}; test ! -L ${path}; step=layout; ${layout}; step=write; (set -C; cat > ${file}); step=xray-test; /usr/local/bin/xray run -test -config ${file}`,bytes,true,account,undefined,reportStage);
    } catch (error) { if(!gotStageResult)reportStage(null); throw error; }
'''
LOG_LINES = 200
LOG_LIMIT = 64 * 1024
EXERCISE_CLEANUP_RESERVE = 15
OBJECT_ID = '[a-f0-9]{24}'
L2TP_RELAY = f'/panel/rebuild/relays/{OBJECT_ID}/l2tp'
L2TP_CONFIRM = L2TP_RELAY+'/admission/confirm'
L2TP_WRITES = (L2TP_RELAY+r'/(?:admission/(?:probe|verify|confirm)|install|psk/reveal)',
               '/panel/rebuild/relays/l2tp/accounts/create')
FIVE_DISABLE = '/panel/rebuild/relays/l2tp/accounts/disable'
FIVE_WRITES = (L2TP_RELAY+'/remove', FIVE_DISABLE)
# Same anonymous stock file route as vm_onboarding_wizard, not its install mode.
FIVE_SUB_TOKEN = r'[a-f0-9]{16}'
OPERATION_ID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
CASCADE = '/api/cascade'
LINK = f'{CASCADE}/links/{OBJECT_ID}'
RESERVE = f'{CASCADE}/rebuild/relay-reserve/{OBJECT_ID}'
PUBLICATION = f'{CASCADE}/rebuild/portals/{OBJECT_ID}/publication'
JOURNALED = {'POST': (f'{CASCADE}/rebuild/preview', f'{CASCADE}/topology/deploy', f'{LINK}/deploy'),
             'DELETE': (LINK,)}
EXERCISE_ROUTES = {
    'GET': (MODE, f'{CASCADE}/topology', f'{CASCADE}/links', LINK, f'{LINK}/path-status', RESERVE, PUBLICATION,
            f'{CASCADE}/rebuild/lock', f'{CASCADE}/rebuild/operations/{OPERATION_ID}(?:/journal|/delete)?',
            '/api/nodes', f'/api/nodes/{OBJECT_ID}'),
    'POST': (*JOURNALED['POST'], f'{CASCADE}/links', f'{CASCADE}/topology/positions', '/api/nodes', '/api/groups', '/api/users',
             *L2TP_WRITES),
    'PUT': (LINK, RESERVE, PUBLICATION, f'/api/nodes/{OBJECT_ID}'),
    'DELETE': JOURNALED['DELETE'],
}


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def health_deadline(now, end):
    # This clock starts after the original bootstrap wait, not at guest
    # challenge receipt. Leave time for auth and independent majority reads.
    deadline = min(now + scaled(HEALTH_SECONDS), end - scaled(POST_HEALTH_RESERVE_SECONDS))
    need(now < deadline, 'PANEL_TIMEOUT_HEALTH')
    return deadline


def opening_empty(census):
    return (isinstance(census, dict) and set(census) == set(OPENING_COLLECTIONS) and
            all(type(row) is int and row == 0 for row in census.values()))


def observe_opening(runtime, app, env, uid, *, uri, db, replica, timeout):
    result = sp.run([runtime/'bin/node', runtime/'opening.cjs'], cwd=app, env=env,
                    user=uid, group=uid, extra_groups=() if uid is not None else None,
                    input=json.dumps({'uri': uri, 'dbName': db, 'replica': replica}).encode(),
                    capture_output=True, timeout=timeout, umask=0o077)
    need(result.returncode == 0 and not result.stderr and len(result.stdout) <= 2048, 'PANEL_OPENING_READ_FAILED')
    census = json.loads(result.stdout)
    need(opening_empty(census), 'PANEL_OPENING_NOT_EMPTY')
    return census


def safe_name(name):
    p = PurePosixPath(name)
    return (0 < len(name) < 512 and p.as_posix() == name and not p.is_absolute() and '..' not in p.parts and
            not any(ord(c) < 32 or c == '\\' for c in name) and
            (name.startswith('app/') or name in TOOLS | META))


def digest(path, check):
    sha = hashlib.sha256()
    with path.open('rb') as f:
        while data := f.read(1 << 20):
            check()
            sha.update(data)
    return sha.hexdigest()


def unpack(media, runtime, app=None, *, check=lambda: None, progress=lambda _: None):
    app = runtime/'app' if app is None else app
    with zipfile.ZipFile(media, 'r') as z:
        items = z.infolist()
        roster = {item.filename for item in items}
        # Check the full table before touching any destination. Only plain files
        # with canonical relative names; no symlink, devices or overwrite.
        need(len(items) <= 20000 and len(items) == len(roster) and
             all(item.orig_filename == item.filename and safe_name(item.filename) and
                 (item.external_attr >> 16) in (0o100644, 0o100755) and
                 0 <= item.file_size <= 240*1024**2 for item in items) and
             sum(item.file_size for item in items) <= MAX_EXPANDED, 'PANEL_ZIP_LAYOUT')
        need(TOOLS | META | {'app/index.js', 'app/package.json', 'app/package-lock.json'} <= roster and
             z.getinfo('plan.json').file_size <= 4096, 'PANEL_ZIP_ROSTER')
        plan = json.loads(z.read('plan.json'))
        need(set(plan) == {'candidateSha256', 'indexSha256', 'dependenciesSha256', 'version', 'tools'} and
             all(re.fullmatch(r'[0-9a-f]{64}', plan[k]) for k in ('candidateSha256', 'indexSha256', 'dependenciesSha256')) and
             re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', plan['version']) and set(plan['tools']) == TOOLS and
             all(re.fullmatch(r'[0-9a-f]{64}', p) for p in plan['tools'].values()), 'PANEL_ZIP_PLAN')
        runtime.mkdir(mode=0o755)
        runtime.chmod(0o755)
        app.mkdir(mode=0o755, exist_ok=True)
        need(app.resolve() == app and app.lstat().st_uid == os.geteuid() and not any(app.iterdir()), 'PANEL_APP_NOT_FRESH')
        app.chmod(0o755)
        for item in items:
            check()
            name = item.filename
            target = app/name[4:] if name.startswith('app/') else runtime/name
            for parent in reversed(target.parents):
                if not parent.exists():
                    parent.mkdir(mode=0o755)
                    parent.chmod(0o755)
            with z.open(item) as inp, target.open('xb') as out:
                while data := inp.read(1 << 20):
                    check()
                    out.write(data)
                os.fchmod(out.fileno(), (item.external_attr >> 16) & 0o777)
        progress('EXTRACTED_PINS')
        need(digest(app/'index.js', check) == plan['indexSha256'] and all(digest(runtime/name, check) == pin
             for name, pin in plan['tools'].items()), 'PANEL_EXTRACTED_PIN')
        return plan


def read_trace_source(app, relative):
    route = app / relative
    st = route.lstat()
    need(route.resolve() == route and stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and
         0 < st.st_size <= 256*1024, 'PANEL_TEST_TRACE_ROUTE')
    return route, route.read_bytes()


def stage_trace_source(raw):
    replace = (
        (b'    async function check(command,stdin,write=false,account=false,onExec) {',
         b'    async function check(command,stdin,write=false,account=false,onExec,testbResult) {'),
        (b'        // This refusal only describes this command, not earlier Apply effects.',
         b'        testbResult?.(result); // This refusal only describes this command, not earlier Apply effects.'),
        (STAGE_CALL, b'            '+b' '.join(line.strip() for line in STAGE_TRACE.splitlines()).strip()),
    )
    for before, after in replace:
        need(raw.count(before) == 1, 'PANEL_TEST_STAGE_ANCHOR')
        raw = raw.replace(before, after, 1)
    return raw


def install_rebuild_trace(app):
    route, raw = read_trace_source(app, REBUILD_TRACE_ROUTE)
    need(raw.count(REBUILD_TRACE_ANCHOR) == 1 and REBUILD_TRACE_MARKER not in raw, 'PANEL_TEST_TRACE_ANCHOR')
    code = b' '.join(line.strip() for line in REBUILD_TRACE.splitlines()).strip()
    code = code.replace(b'__TESTB_ROUTE_SHA256__', hashlib.sha256(raw).hexdigest().encode('ascii'))
    route.write_bytes(raw.replace(REBUILD_TRACE_ANCHOR, REBUILD_TRACE_ANCHOR+b' '+code, 1))


def install_stage_trace(app):
    route, raw = read_trace_source(app, STAGE_TRACE_ROUTE)
    route.write_bytes(stage_trace_source(raw))


def controller_trace_source(raw):
    # Only the extracted activation copy is transformed. The stock status
    # schema, requests, timeout, selection and bindings are left unchanged.
    need(hashlib.sha256(raw).hexdigest() == CONTROLLER_TRACE_BASE_SHA, 'PANEL_TEST_PROBE_TRACE_PIN')
    start, stop = raw.index(b'async def probe_https('), raw.index(b'def probe_bindings(')
    probe = raw[start:stop]
    edits = (
        (b'    async def request():\n', b"    start = time.monotonic_ns()\n    stage = 'connect'\n    error = None\n"
         b'    async def request():\n        nonlocal stage\n'),
        (b'        try:\n            writer.write', b"        stage = 'HTTP'\n        try:\n            writer.write"),
        (b'        return await asyncio.wait_for(request(), PROBE_TIMEOUT)\n'
         b'    except (OSError, asyncio.TimeoutError, ValueError):\n        return False\n', b'''        ok = await asyncio.wait_for(request(), PROBE_TIMEOUT)
        error = None if ok else 'HTTP'
        return ok
    except (OSError, asyncio.TimeoutError, ValueError) as exc:
        error = stage
        if isinstance(exc, asyncio.TimeoutError):
            error = 'timeout'
        elif isinstance(exc, ssl.SSLError):
            error = 'TLS'
        elif stage == 'connect':
            # CPython first connects the socket, then creates the TLS
            # transport. EOF/reset during that await need not be SSLError.
            tb = exc.__traceback__
            while tb is not None:
                frame = tb.tb_frame
                if (frame.f_globals.get('__name__') == 'asyncio.base_events' and
                        frame.f_code.co_name == '_create_connection_transport'):
                    error = 'TLS'
                    break
                tb = tb.tb_next
        return False
    finally:
        _testb_probes[port] = dict(error=error, elapsedMs=(time.monotonic_ns()-start)//1_000_000)
'''),
    )
    for before, after in edits:
        need(probe.count(before) == 1, 'PANEL_TEST_PROBE_TRACE_ANCHOR')
        probe = probe.replace(before, after, 1)
    raw = raw[:start] + b'_testb_probes = {}\n\n\n' + probe + raw[stop:]
    before = b'        began = time.monotonic()\n        before = probe_bindings(config)'
    publish = b"            groups[group['groupId']] = dict(status=row, bindings=bindings)\n"
    need(raw.count(before) == raw.count(publish) == 1, 'PANEL_TEST_PROBE_TRACE_ANCHOR')
    raw = raw.replace(before, b'        _testb_probes.clear()\n' + before, 1)
    raw = raw.replace(publish, publish + b'''            if selection.grouped and row['observedAt'] and row['paths'][1]['ok'] is False:
                reserve = group['paths'][1]['probePorts']
                if all(port in _testb_probes for port in reserve):
                    results = dict(zip(('geo', 'default'), (_testb_probes[port] for port in reserve)))
                    try:
                        print('testb-reserve-probes', group['groupId'], row['observedAt'], config_hash,
                              encode(results).decode().rstrip(), flush=True)
                    except OSError:
                        pass  # Journald is not authority for health or selection.
''', 1)
    compile(raw, CONTROLLER_TRACE_SOURCE, 'exec')
    return raw


def install_controller_trace(app):
    source, raw = read_trace_source(app, CONTROLLER_TRACE_SOURCE)
    source.write_bytes(controller_trace_source(raw))


def install_exercise_traces(app):
    install_rebuild_trace(app)
    install_stage_trace(app)
    install_controller_trace(app)


def listeners(ports):
    out = {port: [] for port in ports}
    for table in ('tcp', 'tcp6'):
        for row in Path('/proc/net', table).read_text().splitlines()[1:]:
            fields = row.split()
            addr, hexport = fields[1].split(':')
            port = int(hexport, 16)
            if fields[3] == '0A' and port in out:
                out[port].append((addr, fields[9]))
    return out


def owned(proc, name):
    need(proc.poll() is None, 'PANEL_CHILD_EXIT_'+name.upper())
    rows = listeners([PORTS[name]])[PORTS[name]]
    sockets = set()
    for path in Path(f'/proc/{proc.pid}/fd').iterdir():
        try:
            sockets.add(os.readlink(path))
        except FileNotFoundError:
            pass
    addresses = {'00000000', '0'*32} if name == 'panel' else {'0100007F'}
    need(len(rows) == 1 and rows[0][0] in addresses and f'socket:[{rows[0][1]}]' in sockets and
         proc.poll() is None, 'PANEL_LISTENER_'+name.upper())
    return rows[0]


def capture_http_error(method, path, headers, status, raw=b'', *, incomplete=False, fixed_code=None):
    capture = HTTP_ERRORS.get()
    if capture is None or (fixed_code is None and 200 <= status < 300):
        return
    report, private = capture
    if fixed_code is not None:
        # Never parse or project any upstream body, header value or exception text.
        need(fixed_code in FIXED_HTTP_CODES, 'PANEL_HTTP_DIAGNOSTIC_CODE')
        operation = headers.get('X-Rebuild-Operation-Id')
        def public(value, pattern):
            return value if value and re.fullmatch(pattern, value) and not any(s in value for s in private if s) else None
        row = {'method': method, 'path': public(path, HTTP_ERROR_PATH), 'status': status,
               'operationId': public(operation, OPERATION_ID), 'error': {'code': fixed_code, 'check': None},
               'message': None, 'truncated': fixed_code == 'PANEL_HTTP_TRUNCATED', 'fixed': True}
        report(json.dumps(row, separators=(',', ':')).encode('ascii'))
        return
    try:
        dto = json.loads(raw) if raw and len(raw) <= HTTP_LIMIT else None
    except (ValueError, RecursionError):
        dto = None
    dto = dto if type(dto) is dict else {}
    error = dto.get('error')
    fields = error if type(error) is dict else {}
    def label(key, pattern):
        value = fields.get(key)
        return value if type(value) is str and re.fullmatch(pattern, value) and not any(s in value for s in private if s) else None
    message = next((v for v in (fields.get('message'), dto.get('message'), error) if type(v) is str), None)
    if message is not None:
        # Retain text, not request material, cookies, HTML or arbitrary fields.
        for secret in sorted(set(private), key=len, reverse=True):
            if secret:
                message = message.replace(secret, '[redacted]')
        if HTTP_ERROR_PRIVATE.search(message):
            message = '[redacted]'
        message = message.encode('utf-8', 'replace').decode('utf-8')
    operation = headers.get('X-Rebuild-Operation-Id')
    row = {'method': method, 'path': path if re.fullmatch(HTTP_ERROR_PATH, path) else None,
           'status': status, 'operationId': operation if operation and re.fullmatch(OPERATION_ID, operation) else None,
           'error': {'code': label('code', HTTP_ERROR_CODE), 'check': label('check', HTTP_ERROR_CHECK)},
           'message': message, 'truncated': incomplete or len(raw) > HTTP_LIMIT}

    def encode():
        return json.dumps(row, ensure_ascii=False, separators=(',', ':')).encode('utf-8')

    encoded = encode()
    if len(encoded) > HTTP_ERROR_LIMIT and message is not None:
        row['truncated'] = True
        low, high = 0, min(len(message), HTTP_ERROR_LIMIT)
        while low < high:
            split = (low + high + 1) // 2
            row['message'] = message[:split]
            if len(encode()) <= HTTP_ERROR_LIMIT:
                low = split
            else:
                high = split - 1
        row['message'] = message[:low]
        encoded = encode()
    report(encoded)


def _l2tp_write(method, path):
    return method == 'POST' and any(re.fullmatch(route, path) for route in (*L2TP_WRITES,*FIVE_WRITES))


def _unique_l2tp_object(pairs):
    obj = dict(pairs)
    exercise_need(len(obj) == len(pairs), 'L2TP_REPLY_KEYS')
    return obj


def _five_json(raw):
    def invalid_constant(_):
        raise ValueError('PANEL_JSON_CONSTANT')
    def finite_float(text):
        value = float(text)
        if not math.isfinite(value):
            invalid_constant(text)
        return value
    return json.loads(raw, object_pairs_hook=_unique_l2tp_object,
                      parse_constant=invalid_constant, parse_float=finite_float)


def _fixed_json_reply(method, path, headers, status, raw):
    try:
        payload = _five_json(raw)
        if payload is None:
            raise ValueError('PANEL_JSON_NULL')
        return payload
    except (ValueError, _ExerciseRefusal, RecursionError):
        capture_http_error(method, path, headers, status, fixed_code='PANEL_HTTP_JSON')
        raise ValueError('PANEL_HTTP_JSON') from None


_FIXED_LINE_LIMIT = 8192
_FIXED_FIELDS_LIMIT = 64 * 1024
_FIXED_TOKEN = rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_FIXED_FIELD = re.compile(rb'(' + _FIXED_TOKEN + rb'):([\t\x20-\x7e\x80-\xff]*)')
_FIXED_STATUS = re.compile(rb'HTTP/(1\.[01]) ([1-5][0-9]{2}) [\t\x20-\x7e\x80-\xff]*')
_FIXED_HEX = re.compile(rb'[0-9A-Fa-f]+')
_FIXED_QUOTED = rb'"(?:[\t\x20\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t\x20-\x7e\x80-\xff])*"'
_FIXED_EXTENSIONS = re.compile(rb'(?:[ \t]*;[ \t]*' + _FIXED_TOKEN +
                               rb'(?:[ \t]*=[ \t]*(?:' + _FIXED_TOKEN + rb'|' + _FIXED_QUOTED + rb'))?)*')


class _FixedHTTPRefusal(RuntimeError):
    pass


def _fixed_need(ok, code):
    if not ok:
        raise _FixedHTTPRefusal('PANEL_HTTP_' + code)


class _FixedResponse:
    """Raw framed reader; HTTPResponse treats EOF in trailers as success."""
    def __init__(self, deadline):
        self.deadline = deadline
        self.status = None
        self.buf = bytearray()

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        _fixed_need(remaining > 0, 'TIMEOUT')
        return remaining

    def fill(self):
        self.sock.settimeout(self.remaining())
        part = self.sock.recv(_FIXED_LINE_LIMIT)
        _fixed_need(part, 'TRUNCATED')
        self.buf.extend(part)

    def line(self):
        offset = 0
        while (end := self.buf.find(b'\n', offset)) < 0:
            offset = len(self.buf)
            _fixed_need(offset < _FIXED_LINE_LIMIT, 'SIZE')
            self.fill()
        _fixed_need(end < _FIXED_LINE_LIMIT, 'SIZE')
        _fixed_need(end > 0 and self.buf[end - 1] == 13, 'FRAMING')
        out = bytes(self.buf[:end - 1])
        del self.buf[:end + 1]
        return out

    def read(self, count):
        while len(self.buf) < count:
            self.fill()
        out = bytes(self.buf[:count])
        del self.buf[:count]
        return out

    def fields(self, *, trailers=False):
        remaining, fields = _FIXED_FIELDS_LIMIT, {}
        while True:
            line = self.line()
            remaining -= len(line) + 2
            _fixed_need(remaining >= 0, 'SIZE')
            if not line:
                return fields
            field = _FIXED_FIELD.fullmatch(line)
            _fixed_need(field, 'FRAMING')
            key = field[1].lower()
            if trailers:
                _fixed_need(key not in (b'content-length', b'transfer-encoding', b'trailer'), 'FRAMING')
            # The fixed exercise is already authenticated and its routes
            # have no duplicate response fields, including Set-Cookie.
            _fixed_need(key not in fields, 'FRAMING')
            fields.setdefault(key, []).append(field[2].strip(b' \t'))

    def chunks(self):
        body, overhead = bytearray(), 0
        while True:
            line = self.line()
            overhead += len(line) + 2
            _fixed_need(overhead <= HTTP_LIMIT, 'SIZE')
            size = _FIXED_HEX.match(line)
            _fixed_need(size and _FIXED_EXTENSIONS.fullmatch(line[size.end():]), 'FRAMING')
            digits = size[0].lstrip(b'0')
            _fixed_need(len(digits) <= len(hex(HTTP_LIMIT)) - 2, 'SIZE')
            count = int(digits, 16) if digits else 0
            if count == 0:
                self.fields(trailers=True)
                return bytes(body)
            _fixed_need(count <= HTTP_LIMIT - len(body), 'SIZE')
            body.extend(self.read(count))
            _fixed_need(self.read(2) == b'\r\n', 'FRAMING')
            overhead += 2

    def response(self, sock, *, wizard, identity_json=False, length_only=False):
        self.sock = sock
        status = _FIXED_STATUS.fullmatch(self.line())
        _fixed_need(status, 'STATUS')
        self.status = int(status[2])
        _fixed_need(self.status >= 200, 'STATUS')  # No informational replies in this protocol.
        fields = self.fields()
        if identity_json:
            _fixed_need(b'content-encoding' not in fields, 'FRAMING')
            mime, = fields.get(b'content-type', [b''])
            _fixed_need(mime.partition(b';')[0].strip().lower() == b'application/json', 'JSON')
        lengths, encodings = fields.get(b'content-length', []), fields.get(b'transfer-encoding', [])
        if length_only:
            _fixed_need(not encodings and len(lengths)==1 and re.fullmatch(rb'[1-9][0-9]{0,6}',lengths[0]), 'FRAMING')
            self.body_read_start = time.monotonic()
        if encodings:
            _fixed_need(not lengths and len(encodings) == 1 and encodings[0].lower() == b'chunked' and
                        status[1] == b'1.1' and self.status not in (204, 304), 'FRAMING')
            body = self.chunks()
        else:
            _fixed_need(len(lengths) == 1 and re.fullmatch(rb'0|[1-9][0-9]*', lengths[0]), 'FRAMING')
            _fixed_need(len(lengths[0]) <= len(str(HTTP_LIMIT)), 'SIZE')
            count = int(lengths[0])
            _fixed_need(count <= HTTP_LIMIT, 'SIZE')
            _fixed_need(self.status not in (204, 304) or count == 0, 'FRAMING')
            body = self.read(count)
        # Every fixed request uses Connection: close. Join EOF under the same
        # budget so bytes beyond Content-Length or the trailers cannot be ACKed.
        _fixed_need(not self.buf, 'FRAMING')
        self.sock.settimeout(self.remaining())
        _fixed_need(not self.sock.recv(1), 'FRAMING')
        self.remaining()  # Never acknowledge a reply completed after its budget.
        if wizard:
            meta = {}
            for key in ('location', 'cache-control', 'content-type'):
                values = fields.get(key.encode('ascii'), [])
                meta[key] = (b', '.join(values).decode('latin-1') if values and
                             (key == 'cache-control' or len(values) == 1) else None)
        else:
            meta = [item.decode('latin-1') for item in fields.get(b'set-cookie', [])]
        return self.status, meta, body


def _fixed_http_request(method, path, timeout, headers, body, *, wizard, identity_json=False,
                        deadline=None, length_only=False, on_dispatch=None, on_reply=None):
    _fixed_need(type(timeout) in (int, float) and 0 < timeout <= scaled(180), 'TIMEOUT')
    end = time.monotonic() + timeout
    reader = _FixedResponse(end if deadline is None else min(end,deadline))
    conn = http.client.HTTPConnection(LO, PORTS['panel'], timeout=timeout)
    try:
        if deadline is not None:
            conn.timeout = reader.remaining()
            send = conn.send
            def bounded_send(data):
                conn.sock.settimeout(reader.remaining())
                send(data)
                reader.remaining()
            conn.send = bounded_send
        if conn.sock is None:
            conn.connect()
        conn.sock.settimeout(reader.remaining())
        conn.request(method, path, body, headers)
        if on_dispatch is not None:
            on_dispatch()
        reply = reader.response(conn.sock, wizard=wizard, **({'identity_json': True} if identity_json else {}),
                                **({'length_only':True} if length_only else {}))
        if on_reply is not None:
            on_reply(reader.body_read_start)
        return reply
    except (_FixedHTTPRefusal, OSError, http.client.HTTPException) as exc:
        code = (str(exc) if isinstance(exc, _FixedHTTPRefusal) else
                'PANEL_HTTP_TIMEOUT' if isinstance(exc, TimeoutError) else 'PANEL_HTTP_IO')
        capture_http_error(method, path, headers, reader.status, fixed_code=code)
        raise _FixedHTTPRefusal(code) from None
    finally:
        conn.close()


def _http_request(method, path, timeout, headers, body=None, *, wizard=False, complete=False, fixed=False):
    if fixed:
        return _fixed_http_request(method, path, timeout, headers, body, wizard=wizard)
    framed = complete or _l2tp_write(method, path)
    conn = http.client.HTTPConnection(LO, PORTS['panel'], timeout=timeout)
    try:
        conn.request(method, path, body, headers)
        with conn.getresponse() as reply:
            if framed:
                lengths = reply.headers.get_all('Content-Length', [])
                encodings = reply.headers.get_all('Transfer-Encoding', [])
                need((reply.chunked and not lengths and len(encodings) == 1 and encodings[0].lower() == 'chunked') or
                     (not reply.chunked and not encodings and len(lengths) == 1 and
                      re.fullmatch(r'(?:0|[1-9][0-9]{0,6})', lengths[0]) and reply.length == int(lengths[0])),
                     'PANEL_HTTP_FRAMING')
            try:
                body = reply.read(HTTP_LIMIT + 1)
            except (OSError, http.client.HTTPException) as exc:
                partial = exc.partial if isinstance(exc, http.client.IncompleteRead) else b''
                if not wizard and not complete:
                    capture_http_error(method, path, headers, reply.status, partial, incomplete=True)
                raise
            if framed and reply.length not in (None, 0):
                if not wizard and not complete:
                    capture_http_error(method, path, headers, reply.status, body, incomplete=True)
                raise http.client.IncompleteRead(b'')
            if not wizard and not complete:
                capture_http_error(method, path, headers, reply.status, body)
            need(len(body) <= HTTP_LIMIT, 'PANEL_HTTP_SIZE')
            if wizard:
                return reply.status, {key: reply.getheader(key) for key in
                                      ('location', 'cache-control', 'content-type')}, body
            return reply.status, reply.headers.get_all('Set-Cookie', []), body
    finally:
        conn.close()


def request(path, timeout, login=None, cookie=None):
    headers = {'Connection': 'close'}
    if login is not None:
        headers.update({'Content-Type': 'application/json', 'Origin': f"http://{LO}:{PORTS['panel']}"})
    if cookie:
        headers['Cookie'] = cookie
    return _http_request('POST' if login is not None else 'GET', path, timeout, headers,
                         json.dumps(login) if login is not None else None)


class _ExerciseRefusal(RuntimeError):
    pass


def exercise_need(ok, code):
    if not ok:
        raise _ExerciseRefusal('PANEL_EXERCISE_' + code)


class PanelSession:
    """Scoped JSON wire for the original operator. No credentials or raw headers in receipts."""
    def __init__(self, verify, cookie, csrf, *, setup_identity=False, onboarding_wizard=False):
        self._verify, self._cookie, self._csrf = verify, cookie, csrf
        self._setup_identity = setup_identity
        self._thread = get_ident()
        self._spent, self._operations = set(), set()
        self._unknown = False
        self._observer = None
        self._onboarding_wizard = onboarding_wizard
        self._wizard_wire = None
        # Only the trusted TEST exercise can bind a finite Broadcast plan.
        self._broadcast_owner = self._broadcast_wire = None
        self._five_owner = None
        self._five_fixed = False
        self._five_insert_end = None
        self._five_insert_work_spent = False

    def _close(self):
        self._verify = self._cookie = self._csrf = self._observer = None
        self._wizard_wire = None
        self._broadcast_owner = self._broadcast_wire = None
        self._five_owner = None

    def bind_observer(self, factory, **scope):
        self.check()
        exercise_need(callable(factory) and self._observer is not None, 'OBSERVER')
        assert self._observer is not None
        return self._observer(factory, scope)

    def check(self):
        """Check cancellation, deadline and original ownership; return seconds left."""
        verify = self._verify
        if verify is None or self._thread != get_ident():
            raise _ExerciseRefusal('PANEL_EXERCISE_CLOSED')
        remaining = verify()
        if self._five_insert_end is not None:
            remaining = min(remaining,self._five_insert_end-time.monotonic())
            exercise_need(remaining>0,'FIVE_BUDGET')
        return remaining

    def start_five(self):
        self.check()
        exercise_need(not self._five_fixed and not self._unknown and not self._spent and not self._operations and
                      not self._setup_identity and not self._onboarding_wizard and self._broadcast_wire is None,
                      'FIVE_OPENING')
        self._five_fixed = True

    def bind_five(self, owner):
        from simple_fork_baseline import Baseline, oid
        self.check()
        exercise_need(self._five_fixed and not self._unknown and not self._setup_identity and not self._onboarding_wizard and
                      self._broadcast_wire is None and self._five_owner is None and type(owner) is Baseline and
                      getattr(self,'_simple_fork_baseline_ack',None) is owner and oid(owner.plan.primary) and
                      all(type(s) is str and re.fullmatch(OPERATION_ID,s) for s in
                          (owner.batch_id,owner.apply_operation_id)), 'FIVE_OWNER')
        self._five_owner = owner

    @contextmanager
    def five_insert_work(self, owner, deadline):
        self.check()
        exercise_need(owner is not None and owner is self._five_owner and self._five_fixed and
                      not self._unknown and not self._five_insert_work_spent and
                      type(deadline) in (int,float) and math.isfinite(deadline) and
                      time.monotonic()<deadline, 'FIVE_BUDGET')
        self._five_insert_work_spent = True
        self._five_insert_end = deadline
        try:
            yield
        finally:
            # Leave the original owner gate available to record LAC cleanup.
            # The work scope cannot be renewed or entered a second time.
            self._five_insert_end = None

    def five_read(self, owner, kind, *, token=None, timeout=None):
        """Two private GETs and stock read-only census POST; never enter the write ledger."""
        budget = self.check()
        exercise_need(owner is not None and owner is self._five_owner and not self._unknown and
                      self._broadcast_wire is None, 'FIVE_OWNER')
        headers = {'Connection':'close', 'Sec-Fetch-Site':'same-origin', 'Accept':'application/json',
                   'Origin':f'http://{LO}:{PORTS["panel"]}'}
        relay = L2TP_RELAY.replace(OBJECT_ID,owner.plan.primary)
        method, body, content = 'GET', None, 'application/json'
        if kind == 'subscription':
            exercise_need(type(token) is str and re.fullmatch(FIVE_SUB_TOKEN,token), 'FIVE_TOKEN')
            path = '/api/files/'+token+'?format=raw'
            headers = {'Connection':'close','Accept':'text/plain','User-Agent':'C3-TestB-Five/1'}
            content = 'text/plain'
        else:
            exercise_need(token is None, 'FIVE_READ')
            headers['Cookie'] = self._cookie
            if kind == 'census':
                path, method, body = relay+'/session-census', 'POST', b'{}'
                headers.update({'Content-Type':'application/json','X-CSRF-Token':self._csrf})
            elif kind == 'remove-preview':
                path = '/panel/nodes/'+owner.plan.primary
                content = headers['Accept'] = 'text/html'
            else:
                raise _ExerciseRefusal('PANEL_EXERCISE_FIVE_READ')
        cap = scaled(8 if kind == 'subscription' else 30)
        timeout = cap if timeout is None else timeout
        exercise_need(type(timeout) in (int,float) and 0<timeout<=cap, 'FIVE_BUDGET')
        try:
            if self._five_insert_end is None:
                status, meta, raw = _http_request(method,path,min(timeout,budget),headers,body,
                                                  wizard=True,complete=True,fixed=True)
            else:
                status, meta, raw = _fixed_http_request(method,path,min(timeout,budget),headers,body,
                                                        wizard=True,deadline=self._five_insert_end)
            self.check()
            actual=(meta.get('content-type') or '').partition(';')[0].strip().lower()
            directives=(meta.get('cache-control') or '').lower().split(',')
            if status != 200:
                capture_http_error(method, path, headers, status, fixed_code='PANEL_HTTP_STATUS')
                exercise_need(False, 'FIVE_READ_REPLY')
            if actual != content or (kind != 'subscription' and 'no-store' not in {value.strip() for value in directives}):
                capture_http_error(method, path, headers, status, fixed_code='PANEL_HTTP_METADATA')
                exercise_need(False, 'FIVE_READ_REPLY')
            return _fixed_json_reply(method, path, headers, status, raw) if content == 'application/json' else raw
        except Exception:
            raise _ExerciseRefusal('PANEL_EXERCISE_FIVE_READ_REPLY') from None

    def request(self, method, path, *, expect, json_body=None, operation_id=None, timeout=None, if_match=None,
                install_continuation=False):
        """No redirects or retries. Caller must check exact product reply and independent readback."""
        self.check()
        exercise_need(not self._onboarding_wizard, 'WIZARD_ROUTE')
        timeout = scaled(8) if timeout is None else timeout
        exercise_need(type(method) is str and type(path) is str and len(path) <= 180, 'ROUTE')
        broadcast = self._broadcast_wire
        narrow = False
        setup = self._setup_identity and method == 'POST' and re.fullmatch(r'/panel/nodes/[a-f0-9]{24}/setup', path)
        if self._setup_identity:
            exercise_need(setup or method == 'POST' and path == '/api/nodes' or
                          method == 'GET' and re.fullmatch(r'/panel/nodes/[a-f0-9]{24}/setup-identity', path), 'ROUTE')
        elif broadcast is None:
            five = self._five_owner
            narrow = five is not None and method == 'POST' and (
                (path == FIVE_DISABLE and json_body == {'login':'testb-fork-lac'}) or
                (path == L2TP_RELAY.replace(OBJECT_ID,five.plan.primary)+'/remove' and type(json_body) is dict and
                 json_body.keys()=={'decision','ticket'} and json_body['decision']=='confirm' and
                 type(json_body['ticket']) is str and re.fullmatch('[a-f0-9]{64}',json_body['ticket'])))
            exercise_need(narrow or any(re.fullmatch(p, path) for p in EXERCISE_ROUTES.get(method, ())), 'ROUTE')
        else:
            exercise_need(broadcast.route(method, path), 'BROADCAST_ROUTE')
        exercise_need(type(if_match) is str and re.fullmatch(r'"[a-f0-9]{64}"', if_match) if setup
                      else if_match is None, 'CARD_TAG')
        exercise_need(type(expect) is int and 200 <= expect < 600 and not 300 <= expect < 400 and
                      type(timeout) in (int, float) and 0 < timeout <= scaled(180), 'REQUEST')
        write = method != 'GET'
        journal = setup or not self._setup_identity and any(re.fullmatch(p, path) for p in JOURNALED.get(method, ()))
        exercise_need((type(operation_id) is str and re.fullmatch(OPERATION_ID, operation_id))
                      if journal else operation_id is None, 'OPERATION_ID')
        exercise_need(json_body is None or write and type(json_body) is dict and '_csrf' not in json_body,
                      'BODY')
        exercise_need(install_continuation is False or (install_continuation is True and
                      not self._setup_identity and broadcast is None and method == 'POST' and
                      re.fullmatch(L2TP_CONFIRM, path) and expect == 200 and type(json_body) is dict and
                      json_body.keys() == {'challenge'} and type(json_body['challenge']) is str and
                      re.fullmatch(r'[a-f0-9]{64}', json_body['challenge'])), 'L2TP_CONTINUATION_ROUTE')
        try:
            body = (json.dumps(json_body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
                    if json_body is not None else None)
        except (TypeError, ValueError, RecursionError):
            raise _ExerciseRefusal('PANEL_EXERCISE_BODY') from None
        exercise_need(body is None or len(body) <= HTTP_LIMIT, 'BODY')
        headers = {'Connection': 'close', 'Accept': 'application/json', 'Cookie': self._cookie,
                   'Sec-Fetch-Site': 'same-origin', 'Origin': f'http://{LO}:{PORTS["panel"]}'}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        if operation_id is not None:
            headers.update({'X-Rebuild-Operation-Id': operation_id, 'X-Rebuild-Operation-Journal': '1'})
        if setup:
            headers['If-Match'] = if_match
        if install_continuation:
            headers['x-rebuild-l2tp-install-continuation'] = '1'
        budget = min(timeout, self.check())
        if write:
            exercise_need(not self._unknown, 'WRITE_UNKNOWN')
            sent = method, path, hashlib.sha256(body or b'').digest()
            if setup:
                sent += (if_match,)
            exercise_need(sent not in self._spent and operation_id not in self._operations, 'REPLAY')
            if narrow:
                exercise_need(not any(old[:2]==sent[:2] for old in self._spent),'FIVE_REPLAY')
        if broadcast is not None:
            broadcast.admit(method, path, expect, body)
        if write:
            self._spent.add(sent)
            if operation_id is not None:
                self._operations.add(operation_id)
            headers['X-CSRF-Token'] = self._csrf
        # Consume intent before sending. A lost or unexpected reply never
        # permits another mutation on this session; read-only checks may follow.
        try:
            if broadcast is None:
                # The fixed reader reports local refusal codes, never server error text.
                options = {'fixed':True,'complete':True} if self._five_fixed else {}
                status, _, raw = _http_request(method, path, budget, headers, body, **options)
            else:
                status, _, raw = _http_request(method, path, budget, headers, body, complete=True)
            self.check()
            if self._five_fixed and status != expect:
                capture_http_error(method, path, headers, status, fixed_code='PANEL_HTTP_STATUS')
            exercise_need(status == expect, 'HTTP_STATUS')
            if broadcast is None:
                if self._five_fixed:
                    payload = _fixed_json_reply(method, path, headers, status, raw)
                else:
                    payload = json.loads(raw, object_pairs_hook=_unique_l2tp_object if
                                         _l2tp_write(method, path) else None) if raw else None
            else:
                payload = json.loads(raw, object_pairs_hook=broadcast.unique_object)
                broadcast.accept(payload)
        except _ExerciseRefusal:
            self._unknown |= write or (broadcast is not None and broadcast.may_write)
            raise
        except (OSError, http.client.HTTPException, ValueError, RecursionError, RuntimeError):
            self._unknown |= write or (broadcast is not None and broadcast.may_write)
            raise _ExerciseRefusal('PANEL_EXERCISE_HTTP_REPLY') from None
        if write:
            error = payload.get('error') if isinstance(payload, dict) else None
            self._unknown |= (status >= 500 or isinstance(error, dict) and error.get('outcome') == 'unknown' or
                              isinstance(payload, dict) and payload.get('applyOutcome') == 'unknown')
        return payload

    def wizard_request(self, method, path, **options):
        self.check()
        exercise_need(self._onboarding_wizard, 'WIZARD_ROUTE')
        if self._wizard_wire is None:
            from vm_onboarding_wizard import WizardWire
            self._wizard_wire = WizardWire(self)
        return self._wizard_wire.request(method, path, **options)


class Refusal(RuntimeError):
    def __init__(self, code, waits, disposed):
        super().__init__(code)
        self.waits, self.disposed = waits, disposed


def log_tail(path, private, *, prefix=None):
    # Set a byte bound as well as a line bound. Do not export a partial
    # leading line (it could contain the suffix of a fixture secret).
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return b''
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(stream.fileno())
        need(stat.S_ISREG(st.st_mode), 'PANEL_LOG_TYPE')
        start = max(0, st.st_size - LOG_LIMIT)
        stream.seek(start)
        data = stream.read(min(st.st_size, LOG_LIMIT))
    if start:
        data = data.partition(b'\n')[2]
    for secret in private:
        data = data.replace(secret.encode(), b'[redacted]')
    lines = data.splitlines(keepends=True)
    if prefix is not None:
        lines = [line for line in lines if line.startswith(prefix)]
    return b''.join(lines[-LOG_LINES:])


def health_ps(children):
    # Read only the original worker and service PIDs, with no argv or env.
    pids = ','.join(map(str, sorted({os.getpid(), *(child.pid for child in children.values())})))
    try:
        ps = sp.run(['/usr/bin/ps', '-L', '-p', pids, '-o', 'pid,ppid,tid,stat,psr,pcpu,time,rss,wchan:32,comm'],
                    env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.DEVNULL,
                    timeout=scaled(3), check=True)
        return b''.join(ps.stdout[:LOG_LIMIT].splitlines(keepends=True)[:LOG_LINES])
    except (OSError, sp.SubprocessError):
        return b'guest ps unavailable\n'


def recovery_cleanup(cleanup, code, children, owner, paths, waits, progress):
    from vm_recovery_panel import reap_owned

    cleanup.attempt('progress', progress, 'CLEANUP')
    if owner is not None:
        # A partially constructed owner may not yet be in `children`.
        if code is None and cleanup.attempt('panel-poll', owner.poll) is not None:
            code = 'FIVE_RECOVERY_PROCESS_GONE'
        rc = cleanup.attempt('panel-owner-close', owner.close, cleanup=cleanup)
        if type(rc) is int:
            waits['panel'] = rc
    stores = {name: children[name] for name in ('mongo', 'redis') if name in children}
    forced, reaped = reap_owned(cleanup, stores, min(scaled(5), max(0, cleanup.left()-scaled(2))))
    waits.update(reaped)
    for name, was_running in forced.items():
        if not was_running and code is None:
            code = 'PANEL_CHILD_EXIT_'+name.upper()

    closed = cleanup.attempt('listeners', lambda: not any(listeners(PORTS.values()).values())) is True
    for path in paths:
        cleanup.attempt('remove-directory', shutil.rmtree, path)
    remaining = [cleanup.attempt('stat-directory', path.exists) for path in paths]
    removed = all(exists is False for exists in remaining)
    # Only actual creator waits count. Never replace a missing wait with zero.
    all_waited = waits.keys() == children.keys()
    if cleanup.errors or not all_waited:
        code = code or 'FIVE_RECOVERY_CLEANUP_UNKNOWN'
    return code, closed and removed and all_waited and not cleanup.errors


def probe(runtime, plan, nonce, timeout=None, app=None, *, progress=lambda _: None, cancelled=lambda: False,
          exercise=None, exercise_environment=None, report_log=None, report_http_error=None, setup_identity=False,
          onboarding_wizard=False, release_environment=None, recovery=False):
    """After exact opening checks, optionally run a trusted synchronous ``exercise(PanelSession)``.

    Only the fenced P worker (or the isolated offline TEST) may opt in. No
    callback return value is exported. Cooperate with ``session.check()`` during
    non-HTTP work; the original caller still owns the outer worker watchdog.
    """
    app = runtime/'app' if app is None else app
    limit = scaled(MAX_PANEL_SECONDS if exercise is None else MAX_EXERCISE_SECONDS)
    timeout = scaled(45) if timeout is None else timeout
    need(re.fullmatch(r'[0-9a-f]{32}', nonce) and 1 <= timeout <= limit, 'PANEL_CHALLENGE')
    need(exercise is None or callable(exercise), 'PANEL_EXERCISE_CALLBACK')
    need(not onboarding_wizard or setup_identity, 'PANEL_WIZARD_SCOPE')
    need(type(recovery) is bool and (not recovery or (exercise is not None and not setup_identity and
         release_environment is None and app == Path('/app') and os.geteuid() == 0)), 'FIVE_RECOVERY_SCOPE')
    if recovery:
        from vm_recovery_panel import Cleanup, NamespaceChild, RecoveryPanel, Volume, refresh_auth
    agent_env = {'CC_AGENT_OFFLINE_KIT_DIR': '/var/lib/c3-testb-agent'}
    need((setup_identity and exercise is not None and exercise_environment == agent_env) or
         (not setup_identity and (exercise_environment is None or (exercise is not None and exercise_environment == {
        'CC_AGENT_OFFLINE_KIT_DIR':'/var/lib/c3-testb-agent', 'C3_REBUILD_L2TP_INSTALL_ENABLED':'true',
        'C3_REBUILD_SIMPLE_FORK_PROBES':'{"default":{"host":"default.fixture.invalid"},"geo":{"host":"geo.fixture.invalid"}}',
    }))), 'PANEL_EXERCISE_ENVIRONMENT')
    need(release_environment is None or (exercise_environment is not None and exercise is not None and
         not setup_identity and type(release_environment) is dict and release_environment == {
             'NODE_USE_ENV_PROXY': '1', 'HTTPS_PROXY': 'http://127.0.0.1:18444',
             'NO_PROXY': '127.0.0.1,localhost,::1,10.77.57.2,10.77.57.3,10.77.57.4,10.77.57.5,10.77.57.6',
             'NODE_EXTRA_CA_CERTS': '/run/c3-testb-release/ca.pem',
         }), 'PANEL_RELEASE_ENVIRONMENT')
    release_env = dict(release_environment or {})  # freeze before any child starts
    progress('STATE')
    need(not cancelled(), 'PANEL_CANCELLED')
    need(not any(listeners(PORTS.values()).values()), 'PANEL_PORT_OCCUPIED')
    state = runtime/'state'
    state.mkdir(mode=0o700)
    children, waits, writable = {}, {}, []
    end = time.monotonic() + timeout
    cleanup = Cleanup(end) if recovery else None
    phase_end = end
    stage = 'STATE'
    health_state = 'NO_REPLY'
    private: list[str] = []
    run_uid = 65534 if os.geteuid() == 0 else None

    def directory(path):
        path.mkdir(mode=0o700)
        if run_uid is not None:
            os.chown(path, run_uid, run_uid)
        return path

    def budget(cap):
        need(not cancelled(), 'PANEL_CANCELLED')
        left = min(cap, phase_end - time.monotonic())
        need(left > 0, 'PANEL_TIMEOUT_'+stage+('_'+health_state if stage == 'HEALTH' else ''))
        return left

    def enter(label):
        nonlocal stage
        stage = label
        progress(label)
        budget(1)

    def live():
        for name, child in children.items():
            need(child.poll() is None, 'PANEL_CHILD_EXIT_'+name.upper())
        budget(1)

    def start(name, path, args, env, data=None):
        live()
        log = state/(name+'.log')
        with log.open('xb') as out:
            child = sp.Popen([runtime/path, *args], cwd=app, env=env, umask=0o077,
                             user=run_uid, group=run_uid, extra_groups=() if run_uid is not None else None,
                             stdin=sp.PIPE if data is not None else sp.DEVNULL, stdout=out, stderr=out)
            if recovery:
                children[name] = child  # register before the log's close
        children[name] = child
        if data is not None:
            assert child.stdin is not None
            with child.stdin as wire:
                wire.write(json.dumps(data).encode())
        return child

    def await_respond(test):
        while True:
            live()
            try:
                if test():
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(min(.15, budget(.15)))

    def redis_ping():
        with socket.create_connection((LO, PORTS['redis']), timeout=budget(scaled(1))) as sock:
            sock.sendall(b'*1\r\n$4\r\nPING\r\n')
            with sock.makefile('rb') as stream:
                return stream.readline(64) == b'+PONG\r\n'

    def call(*args, **kwargs):
        return request(*args, timeout=budget(scaled(8)), **kwargs)

    code, result, recovery_panel = None, None, None
    http_capture = HTTP_ERRORS.set((report_http_error, private) if report_http_error is not None else None)
    try:
        # The service account may traverse, but cannot replace runtime input or
        # supervisor logs. Only these private directories are writable to it.
        state.chmod(0o711)
        mongo_dir, redis_dir, home, tmp = [directory(state/key) for key in ('mongo', 'redis', 'home', 'tmp')]
        for path in (app/'data', app/'logs', app/'backups'):
            if recovery:
                path.mkdir(mode=0o700)
                writable.append(path)  # register before chown can fail
                if run_uid is not None:
                    os.chown(path, run_uid, run_uid)
            else:
                directory(path)
                writable.append(path)
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': str(home), 'TMPDIR': str(tmp)}
        member, identity = f"{LO}:{PORTS['mongo']}", secrets.token_hex(12)
        rs, db = 'testb_'+identity, 'c3_testb_'+identity
        uri = f'mongodb://{member}/{db}?replicaSet={rs}&w=majority'
        login = {'username': 'testb-admin', 'password': secrets.token_urlsafe(32)}
        private.append(login['password'])
        enter('SERVICES')
        start('mongo', 'bin/mongod', ['--bind_ip', LO, '--port', str(PORTS['mongo']), '--dbpath', mongo_dir,
              '--replSet', rs, '--nounixsocket', '--wiredTigerCacheSizeGB', '0.25', '--oplogSize', '64',
              '--setParameter', 'diagnosticDataCollectionEnabled=false', '--setParameter', 'ttlMonitorEnabled=false'], env)
        start('redis', 'bin/redis-server', ['--bind', LO, '--port', str(PORTS['redis']), '--dir', redis_dir,
              '--save', '', '--appendonly', 'no', '--protected-mode', 'yes', '--daemonize', 'no'],
              {**env, 'LD_LIBRARY_PATH': str(runtime/'lib')})
        enter('REDIS')
        await_respond(redis_ping)
        owned(children['redis'], 'redis')
        enter('MONGO')
        # Read the daemon's listener without consuming a probe connection. Keep
        # checking the original children rather than letting driver retries mask exit.
        await_respond(lambda: bool(listeners([PORTS['mongo']])[PORTS['mongo']]))
        owned(children['mongo'], 'mongo')
        enter('BOOTSTRAP')
        with (state/'bootstrap.log').open('xb') as log:
            try:
                bootstrap = sp.run([runtime/'bin/node', runtime/'bootstrap.cjs', 'bootstrap'], cwd=app, env={**env, **timing_env()},
                                   user=run_uid, group=run_uid, extra_groups=() if run_uid is not None else None,
                                   input=json.dumps({'member': member, 'set': rs, 'uri': uri, 'login': login,
                                       **({'cleanWizard': True} if onboarding_wizard else {})}).encode(),
                                   capture_output=True, timeout=budget(scaled(BOOTSTRAP_SECONDS)), umask=0o077)
            except sp.TimeoutExpired as exc:
                log.write(b'bootstrap deadline exceeded\n'+(exc.stdout or b'')+b'\n'+(exc.stderr or b''))
                raise
            log.write(f'bootstrap exit={bootstrap.returncode}\n'.encode()+bootstrap.stdout+b'\n'+bootstrap.stderr)
        label = bootstrap.stderr.decode('ascii', errors='ignore').strip()
        need(bootstrap.returncode == 0, 'PANEL_BOOTSTRAP_'+(label if label in BOOT_STAGES else 'EXIT'))
        replica = json.loads(bootstrap.stdout)['replicaId']
        need(re.fullmatch(r'[0-9a-f]{24}', replica), 'PANEL_REPLICA_ID')
        enter('APP')
        serve = {'encryptionKey': secrets.token_hex(32), 'sessionSecret': secrets.token_hex(32)}
        private.extend(serve.values())
        panel_env = {**env, 'NODE_ENV': 'production', 'PORT': str(PORTS['panel']), 'USE_CADDY': 'true',
               'PANEL_DOMAIN': 'panel.testb.invalid', 'PANEL_IP': LO, 'ACME_EMAIL': 'testb@panel.testb.invalid',
               'SESSION_COOKIE_SECURE': 'false', 'C3_REBUILD_ENABLED': 'true', 'C3_REBUILD_L2TP_RELAYS_JSON': '[]',
               'MONGO_URI': uri, 'REDIS_URL': f"redis://{LO}:{PORTS['redis']}/0", 'LOG_LEVEL': 'info' if report_log is not None else 'warn',
               'AWS_EC2_METADATA_DISABLED': 'true',
               **({'C3_REBUILD_RELAY_RESERVE': '1'} if exercise is not None and not setup_identity else {}),
               **(exercise_environment or {}), **release_env}
        if recovery:
            volume = Volume(app/'data', run_uid)
            def open_panel():
                return NamespaceChild([runtime/'bin/node', runtime/'bootstrap.cjs', 'serve'], app, run_uid,
                                      panel_env, json.dumps(serve).encode(), state/'panel.log', volume)
            def peers():
                for name in ('mongo', 'redis'):
                    owned(children[name], name)
            recovery_panel = RecoveryPanel(open_panel, volume, budget, lambda child: owned(child, 'panel'),
                                           lambda: not listeners([PORTS['panel']])[PORTS['panel']], peers, cuts=1)
            recovery_panel.start()
            children['panel'] = recovery_panel
        else:
            start('panel', 'bin/node', [runtime/'bootstrap.cjs', 'serve'], panel_env, serve)
        enter('HEALTH')
        phase_end = health_deadline(time.monotonic(), end)
        def health():
            nonlocal health_state
            try:
                status, _, body = call('/health')
            except ConnectionRefusedError:
                health_state = 'NO_LISTENER'
                return False
            except TimeoutError:
                health_state = 'HTTP_STALLED'
                return False
            except (OSError, http.client.HTTPException):
                health_state = 'HTTP_UNPROVED'
                return False
            if status != 200:
                health_state = 'NOT_200'
                return False
            try:
                report = json.loads(body)
                cache = report.get('cache', {}) if type(report) is dict else None
                if type(cache) is not dict:
                    raise ValueError()
            except (ValueError, RecursionError):
                health_state = 'REPLY_INVALID'
                return False
            health_state = 'CACHE_UNREADY' if cache.get('connected') is not True else 'APP_UNREADY'
            return report.get('status') == 'ok' and cache.get('connected') is True
        await_respond(health)
        budget(1)
        phase_end = end
        enter('AUTH_HTTP')
        status, _, body = call('/panel/login')
        need(status == 200 and f'class="login-footer">v{plan["version"]}</a>'.encode() in body, 'PANEL_RENDERED_VERSION')
        need(call(MODE)[0] == 401, 'PANEL_ANONYMOUS_MODE')
        bad_password = secrets.token_urlsafe(32)
        private.append(bad_password)
        need(call('/api/login', login={**login, 'password': bad_password})[0] == 401, 'PANEL_BAD_LOGIN')
        status, headers, body = call('/api/login', login=login)
        cookies = [cookie.split(';', 1)[0] for cookie in headers if cookie.startswith('connect.sid=')]
        private.extend(cookie.split('=', 1)[1] for cookie in cookies)
        need(status == 200 and json.loads(body).get('success') is True and len(cookies) == 1, 'PANEL_REAL_LOGIN')
        status, _, body = call(MODE, cookie=cookies[0])
        need(status == 200 and json.loads(body) == {'mode': 'rebuild'}, 'PANEL_STOCK_MODE')
        status, _, body = call('/api/cascade/rebuild/csrf-token', cookie=cookies[0])
        token = json.loads(body).get('csrfToken') if status == 200 else None
        need(isinstance(token, str) and token, 'PANEL_STOCK_CSRF')
        assert isinstance(token, str)
        private.append(token)
        enter('OPENING_MAJORITY')
        owned(children['mongo'], 'mongo')
        census = observe_opening(runtime, app, {**env, **timing_env()}, run_uid, uri=uri, db=db, replica=replica,
                                 timeout=budget(scaled(OPENING_SECONDS)))
        live()
        for name, child in children.items():
            owned(child, name)
        result = {'status': READY, 'nonce': nonce, 'candidateSha256': plan['candidateSha256'], 'version': plan['version'],
                  'indexSha256': plan['indexSha256'], 'replicaSetId': replica, 'majoritySeedVerified': True,
                  'checks': HTTP_CHECKS, 'openingCensus': census}
        if exercise is not None:
            # This is not a new serial phase or CLI mode. The original process
            # remains sole owner of the app, stores, authenticated session and wait.
            stage = 'EXERCISE'
            phase_end = end - scaled(EXERCISE_CLEANUP_RESERVE)

            def verify_session():
                live()
                owned(children['panel'], 'panel')
                return budget(limit)

            session = PanelSession(verify_session, cookies[0], token, setup_identity=True,
                                   onboarding_wizard=onboarding_wizard) if setup_identity else \
                PanelSession(verify_session, cookies[0], token)
            def observer_options(factory, scope):
                def owner():
                    session.check()
                    owned(children['mongo'], 'mongo')
                owner()
                return factory(runtime, app, env, run_uid, uri=uri, db=db, replica=replica, verify=owner, **scope)
            session._observer = observer_options
            try:
                session.check()
                if recovery_panel is not None:
                    def restart_health():
                        nonlocal phase_end
                        original = phase_end
                        phase_end = min(original, time.monotonic()+scaled(HEALTH_SECONDS))
                        listener = None
                        def owned_health():
                            nonlocal listener
                            if not listeners([PORTS['panel']])[PORTS['panel']]:
                                return False
                            listener = owned(children['panel'], 'panel')
                            return health() and owned(children['panel'], 'panel') == listener
                        try:
                            await_respond(owned_health)
                            return listener
                        except Exception:
                            raise RuntimeError('FIVE_RECOVERY_NEW_HEALTH') from None
                        finally:
                            phase_end = original

                    def current(path, cookie=None):
                        headers = {'Connection':'close', 'Accept':'application/json'}
                        if cookie is not None:
                            headers['Cookie'] = cookie
                        return _fixed_http_request('GET', path, budget(scaled(8)), headers, None,
                                                   wizard=False, deadline=phase_end)

                    recovery_panel.admit(restart_health, lambda: refresh_auth(session, current, MODE, private))
                    session._recovery_panel = recovery_panel
                    def recovery_lease():
                        peers()
                        return budget(float('inf'))
                    def recovery_observer(factory, **scope):
                        recovery_lease()
                        return factory(runtime, app, env, run_uid, uri=uri, db=db, replica=replica,
                                       verify=recovery_lease, **scope)
                    session._recovery_remaining = recovery_lease
                    session._recovery_bind_observer = recovery_observer
                try:
                    exercise(session)
                except _ExerciseRefusal:
                    raise
                except Exception as exc:
                    if recovery and isinstance(exc, RuntimeError) and re.fullmatch(r'FIVE_RECOVERY_[A-Z0-9_]{1,66}', str(exc)):
                        raise RuntimeError(str(exc)) from None
                    raise _ExerciseRefusal('PANEL_EXERCISE_FAILED') from None
                if recovery_panel is not None:
                    recovery_panel.complete()
                session.check()
                exercise_need(not session._unknown or recovery and recovery_panel is not None and
                              getattr(session, '_recovery_settled', False) is True, 'WRITE_UNKNOWN')
            except _ExerciseRefusal as exc:
                code = str(exc) if re.fullmatch(r'PANEL_EXERCISE_[A-Z_]+', str(exc)) else 'PANEL_EXERCISE_FAILED'
            finally:
                if cleanup is not None:
                    cleanup.attempt('session-close', session._close)
                    session._recovery_panel = session._recovery_remaining = session._recovery_bind_observer = None
                else:
                    session._close()
    except Exception as exc:
        # No arbitrary exception or process output in the terminal receipt.
        code = (str(exc) if type(exc) is RuntimeError and (re.fullmatch(r'PANEL_[A-Z0-9_]+', str(exc)) or
                 recovery and re.fullmatch(r'FIVE_RECOVERY_[A-Z0-9_]{1,66}', str(exc)))
                else f'PANEL_{stage}_{type(exc).__name__.upper()}')
    finally:
        if cleanup is not None:
            cleanup.limit(scaled(EXERCISE_CLEANUP_RESERVE))
            cleanup.attempt('http-context', HTTP_ERRORS.reset, http_capture)
            if report_log is not None and cleanup.attempt('cancelled', cancelled) is not True:
                if code and stage in ('BOOTSTRAP', 'HEALTH'):
                    if code.startswith('PANEL_TIMEOUT_HEALTH') and cleanup.left() >= scaled(3):
                        cleanup.attempt('health-log', lambda: report_log('health-ps', health_ps(children)))
                    for name in ('bootstrap', 'panel'):
                        cleanup.attempt(name+'-log', lambda: report_log(name, log_tail(state/(name+'.log'), private)))
                if stage == 'EXERCISE':
                    cleanup.attempt('exercise-log', lambda: report_log('panel', log_tail(state/'panel.log', private, prefix=TRACE_MARKERS)))
            code, disposed = recovery_cleanup(cleanup, code, children, recovery_panel, (*writable, state), waits, progress)
        else:
            HTTP_ERRORS.reset(http_capture)
            if code and not cancelled() and stage in ('BOOTSTRAP', 'HEALTH') and report_log is not None:
                if stage == 'HEALTH' and code.startswith('PANEL_TIMEOUT_HEALTH'):
                    try:
                        report_log('health-ps', health_ps(children))
                    except (OSError, RuntimeError, ValueError):
                        pass
                for name in ('bootstrap', 'panel'):
                    try:
                        report_log(name, log_tail(state/(name+'.log'), private))
                    except (OSError, RuntimeError, ValueError):
                        # Log export must never erase the original refusal or skip reaping.
                        pass
            if not cancelled() and stage == 'EXERCISE' and report_log is not None:
                try:
                    report_log('panel', log_tail(state/'panel.log', private, prefix=TRACE_MARKERS))
                except (OSError, RuntimeError, ValueError):
                    pass
            progress('CLEANUP')
            # Stop the app before its stores, but give the stores one shared
            # grace rather than stacking identical waits against the serial cutoff.
            for names in (('panel',), ('mongo', 'redis')):
                batch = {name: children[name] for name in names if name in children}
                for name, child in batch.items():
                    if child.poll() is None:
                        child.terminate()
                    elif code is None:
                        code = 'PANEL_CHILD_EXIT_'+name.upper()
                cutoff = time.monotonic() + scaled(5)
                while time.monotonic() < cutoff and any(child.poll() is None for child in batch.values()):
                    time.sleep(.05)
                for child in batch.values():
                    if child.poll() is None:
                        child.kill()
                cutoff = time.monotonic() + scaled(2)
                for name, child in batch.items():
                    waits[name] = child.wait(timeout=max(0, cutoff-time.monotonic()))
            closed = not any(listeners(PORTS.values()).values())
            for path in (*writable, state):
                try:
                    shutil.rmtree(path)
                except OSError:
                    closed = False
            disposed = closed and not any(path.exists() for path in (*writable, state))
    if cleanup is not None:
        if code or not disposed or any(waits.values()):
            refused = Refusal(code or 'PANEL_DISPOSAL', waits, disposed)
            cleanup.finish(refused)
            raise refused
    elif code or not disposed or any(waits.values()):
        raise Refusal(code or 'PANEL_DISPOSAL', waits, disposed)
    assert result is not None
    return {**result, 'waits': waits, 'disposed': disposed}
