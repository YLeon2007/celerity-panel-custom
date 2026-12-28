'use strict';

const { deflateSync } = require('node:zlib');
const { NodeSetupIdentityError } = require('./nodeSetupIdentityErrors');
const { xrayUserKey, packedSimpleLower } = require('./protectedXrayUserKey');

// POSIX SSH login shells need an explicit Bash invocation; a shebang in an
// SSH exec string does not select the interpreter. No config bytes in argv.
const quote = value => `'${String(value).replaceAll("'", "'\\''")}'`;
const bash = script => `/bin/bash -c ${quote(script)}`;
const CONFIG_DIR = '/usr/local/etc/xray';
const CONFIG_PATH = `${CONFIG_DIR}/config.json`;
const UNIT_PATH = '/etc/systemd/system/xray.service';

// Each phase publishes only a checked status, not raw systemctl, Xray or
// OpenSSL output (they can print paths, config data, or arguments).
const errors = new Map([
    [30, 'Не удалось получить данные xray.service из systemd.'],
    [31, 'xray.service не загружен или не использует управляемый /usr/local/etc/xray/config.json.'],
    [32, 'Не удалось определить пользователя или группу xray.service.'],
    [33, 'Не удалось настроить дополнение xray.service для группы xray; проверьте существующие drop-in файлы.'],
    [34, 'Не удалось безопасно настроить права /usr/local/etc/xray.'],
    [35, 'Не удалось безопасно записать config.json для Xray.'],
    [36, 'Не удалось подготовить файлы сертификата и ключа Xray.'],
    [37, 'Не удалось включить xray.service в systemd.'],
    [38, 'Не удалось перезапустить xray.service.'],
    [39, 'Не удалось проверить состояние xray.service через systemd.'],
    [40, 'xray.service не работает: требуется загруженная активная служба с основным процессом.'],
    [41, 'Не удалось прочитать корректные MainPID и NRestarts для xray.service.'],
    [42, 'Счётчик NRestarts xray.service изменился после запуска.'],
    [43, 'PID основного процесса xray.service изменился после запуска.'],
    [44, 'Не удалось безопасно настроить права существующего config.json для Xray.'],
    [45, 'Не удалось настроить LogsDirectory=xray; проверьте существующие drop-in файлы.'],
    [46, 'Не удалось подтвердить доступ пользователя xray.service к каталогу или существующему config.json.'],
]);

class XraySetupError extends Error {}

const protectedErrors = new Map([...errors,
    [47, 'Предобраз MAIN изменился или неоднозначен. Конфигурация Xray не записана.'],
    [48, 'Исход записи MAIN неизвестен. Если cc-agent был установлен, он оставлен остановленным.'],
    [49, 'Не удалось получить общий lock MAIN. Конфигурация Xray не записана.'],
    [52, 'MAIN записан, перезапуск Xray не подтверждён. Если cc-agent был установлен, он оставлен остановленным.'],
    [53, 'Не удалось подтвердить безопасную остановку или отсутствие cc-agent. MAIN не записан.'],
    [54, 'Не удалось подтвердить повторный запуск cc-agent. Проверьте состояние службы.'],
    [55, 'У xray.service есть хуки systemd. Защищённый Setup не перезапускает такую службу и не пишет MAIN.'],
    [56, 'Не подтверждён защищённый протокол cc-agent: проверьте бинарник, настройки unit и запущенный процесс. MAIN не записан.'],
    [57, 'Агент не установлен. Защищённый Setup пока не устанавливает новый cc-agent.'],
    [58, 'Не удалось подтвердить конфигурацию cc-agent или data_dir=/var/lib/cc-agent.'],
    [59, 'Задание xray.service не завершилось. MAIN не записан.'],
    [60, 'MAIN записан, но обновление конфигурации cc-agent не подтверждено. Агент оставлен остановленным, Xray не перезапущен.'],
    [61, 'Не удалось подтвердить неизменность MAIN и защищённый режим после запуска cc-agent. Проверьте MAIN и состояние Xray.'],
    [62, 'Исход остановки cc-agent неизвестен. MAIN не записан; проверьте состояние агента, не повторяйте Setup вслепую.'],
    [63, 'У xray.service есть настройки, меняющие пространство монтирования. MAIN не записан.'],
    [64, 'Не удалось подтвердить путь MAIN у живого Xray: процесс может видеть другой MAIN. MAIN не записан.'],
    [65, 'У cc-agent.service есть зависимости или хуки, которые могут повлиять на Xray. Остановка не выполнена, MAIN не записан.'],
    [66, 'Xray изменил состояние до или после остановки cc-agent. MAIN не записан.'],
    [67, 'MAIN записан, но Xray изменил состояние или его состояние не подтверждено после запуска cc-agent.'],
    [68, 'Xray изменил состояние после остановки cc-agent. MAIN не записан, повторный запуск агента не подтверждён.'],
    [69, 'MAIN записан, но безопасный перезапуск cc-agent не подтверждён: проверьте его зависимости и состояние Xray.'],
    [70, 'Запущенный cc-agent не видит те же MAIN, каталог общего lock, конфигурацию или каталог данных. MAIN не записан.'],
    [72, 'Не удалось записать users.json. MAIN и прежний users.json не изменены, cc-agent запущен обратно.'],
    [73, 'Не удалось записать users.json. MAIN не записан, cc-agent оставлен остановленным. Повторите Setup.'],
    [74, 'Исход записи users.json неизвестен. MAIN не записан, cc-agent оставлен остановленным. Повторите Setup.'],
]);

async function checkedProtectedExec(exec, command, fallback, options = {}) {
    let result;
    try {
        result = await exec(command, { timeoutMs: 45000, ...options });
    } catch (error) {
        if (error instanceof NodeSetupIdentityError) throw error;
        throw new XraySetupError(fallback);
    }
    if (!result.success) throw new XraySetupError(options.usePhaseCodes === false ? fallback : protectedErrors.get(result.code) || fallback);
    return result.output;
}

async function checkedExec(exec, command, fallback, options = {}) {
    let result;
    try {
        result = await exec(command, { timeoutMs: 45000, ...options });
    } catch (error) {
        if (error instanceof NodeSetupIdentityError) throw error;
        throw new XraySetupError(fallback);
    }
    if (!result.success) throw new XraySetupError(options.usePhaseCodes === false ? fallback : errors.get(result.code) || fallback);
    return result.output;
}

// Only root-owned, non-link directories that are not group/other-writable.
// The directories' parents are ordinary system administration paths.
const safeDir = `
safe_dir() {
    local meta mode
    [[ -d "$1" && ! -L "$1" ]] || return 1
    meta=$(stat -c '%u:%a' -- "$1") || return 1
    [[ "$meta" =~ ^0:([0-7]{3,4})$ ]] || return 1
    mode="\${BASH_REMATCH[1]}"
    (( (8#$mode & 0022) == 0 ))
}
`;

// The upstream installer preserves a pre-existing config directory. Create an
// idle MAIN for a fresh bridge before the installer can create its {} stub.
const seedBridgeMainCommand = bash(`
exec 2>/dev/null
export LC_ALL=C
umask 077
${safeDir}
dir=${quote(CONFIG_DIR)}
if command -v xray >/dev/null || [[ -e "$dir" || -L "$dir" ]]; then exit 0; fi
load_rc=0
load=$(timeout 4s systemctl --no-pager --no-ask-password show --property=LoadState --value xray.service) || load_rc=$?
if (( load_rc > 1 )); then exit 30; fi
if [[ "$load" == loaded ]]; then exit 0; fi
[[ "$load" == not-found ]] || exit 30
parent="\${dir%/*}"
safe_dir "$parent" || exit 34
stage=$(mktemp -d "$parent/.celerity-first-bridge.XXXXXXXX") || exit 35
trap 'rm -f -- "$stage/config.json"; rmdir -- "$stage"' EXIT
printf '%s\\n' '{"inbounds":[],"outbounds":[{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[]}}' > "$stage/config.json" || exit 35
chmod 0640 -- "$stage/config.json" && chmod 0750 -- "$stage" || exit 35
mv --no-clobber --no-target-directory -- "$stage" "$dir" || exit 35
[[ ! -e "$stage" ]] || exit 35
trap - EXIT
`);

// No bootstrap write by the upstream installer or the seed on a node with an agent.
const agentAbsent = `
agent_rc=0
agent_load=$(timeout 4s systemctl --no-pager --no-ask-password show --property=LoadState --value cc-agent.service) || agent_rc=$?
[[ "$agent_load" == not-found && "$agent_rc" -le 1 ]] || exit 53
`;
const MAIN_WRITER_DIR = '/etc/systemd/system';
const lockMainShell = `
lock_dir=${quote(MAIN_WRITER_DIR)}
safe_dir "$lock_dir" || exit 49
exec 9< "$lock_dir" || exit 49
flock -x -w 8 9 || exit 49
[[ "$lock_dir" -ef /proc/$$/fd/9 && ! -L "$lock_dir" ]] || exit 49
`;

// The upstream installer preserves a pre-existing config directory. Create an
// idle MAIN for a fresh bridge before the installer can create its {} stub.
const protectedSeedBridgeMainCommand = bash(`
exec 2>/dev/null
export LC_ALL=C
umask 077
${safeDir}
dir=${quote(CONFIG_DIR)}
if command -v xray >/dev/null || [[ -e "$dir" || -L "$dir" ]]; then exit 0; fi
${agentAbsent}
${lockMainShell}
${agentAbsent}
load_rc=0
load=$(timeout 4s systemctl --no-pager --no-ask-password show --property=LoadState --value xray.service) || load_rc=$?
if (( load_rc > 1 )); then exit 30; fi
if [[ "$load" == loaded ]]; then exit 0; fi
[[ "$load" == not-found ]] || exit 30
parent="\${dir%/*}"
safe_dir "$parent" || exit 34
stage=$(mktemp -d "$parent/.celerity-first-bridge.XXXXXXXX") || exit 35
trap 'rm -f -- "$stage/config.json"; rmdir -- "$stage"' EXIT
printf '%s\\n' '{"inbounds":[],"outbounds":[{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[]}}' > "$stage/config.json" || exit 35
chmod 0640 -- "$stage/config.json" && chmod 0750 -- "$stage" && sync "$stage/config.json" "$stage" || exit 35
identity=$(stat -c '%d:%i' -- "$stage/config.json") || exit 35
[[ "$lock_dir" -ef /proc/$$/fd/9 && ! -L "$lock_dir" ]] || exit 49
mv --no-clobber --no-target-directory -- "$stage" "$dir" || exit 35
[[ ! -e "$stage" ]] || exit 47
trap - EXIT
sync "$parent" && [[ $(stat -c '%d:%i' -- "$dir/config.json") == "$identity" && "$lock_dir" -ef /proc/$$/fd/9 ]] || exit 48
printf '%s\\n' '{"inbounds":[],"outbounds":[{"tag":"block","protocol":"blackhole"}],"routing":{"rules":[]}}' | cmp -s - "$dir/config.json" || exit 48
`);

function prepareAccessCommand(unitContent, { exitOnly = false, protectedMain = false } = {}) {
    const dropIn = setting => quote(`# Managed by Celerity Xray setup\n[Service]\n${setting}\n`);
    return bash(`
exec 2>/dev/null
export LC_ALL=C
umask 077
${safeDir}
ctl() { timeout 4s systemctl --no-pager --no-ask-password "$@"; }
prop() { ctl show --property="$1" --value xray.service; }
ensure_drop_in() (
    local filename="$1" content="$2" effective="$3" failure="$4" paths candidate stage
    local dropdir="$unit.d" drop="$unit.d/$filename"
    paths=$(prop DropInPaths) || exit 30
    # Do not shadow a same-named drop-in from another systemd unit layer.
    local -a candidates
    read -r -a candidates <<< "$paths"
    for candidate in "\${candidates[@]}"; do
        [[ "$candidate" != */"$filename" || "$candidate" == "$drop" ]] || exit "$failure"
    done
    if [[ ! -e "$dropdir" && ! -L "$dropdir" ]]; then mkdir -m 0755 -- "$dropdir" || exit "$failure"; fi
    safe_dir "$dropdir" || exit "$failure"
    stage=$(mktemp "$dropdir/.celerity-setup.XXXXXXXX") || exit "$failure"
    trap 'rm -f -- "$stage"' EXIT
    printf '%s' "$content" > "$stage" || exit "$failure"
    if [[ -e "$drop" || -L "$drop" ]]; then
        [[ -f "$drop" && ! -L "$drop" && $(stat -c '%u:%a:%h' -- "$drop") == 0:644:1 ]] &&
            cmp -s -- "$stage" "$drop" || exit "$failure"
    else
        chmod 0644 "$stage" && ln -T -- "$stage" "$drop" || exit "$failure"
    fi
    ctl daemon-reload >/dev/null || exit 30
    # Later admin drop-ins can reset list properties. Do not overwrite them.
    if ! "$effective"; then
        if [[ "$stage" -ef "$drop" ]]; then rm -f -- "$drop" && ctl daemon-reload >/dev/null || exit 30; fi
        exit "$failure"
    fi
)

# Preserve upstream and admin units, including their drop-ins. Write a new
# unit only when systemd positively reports not-found (it may exit nonzero).
ctl daemon-reload >/dev/null || exit 30
load_rc=0
load=$(prop LoadState) || load_rc=$?
unit=${quote(UNIT_PATH)}
if [[ "$load" == not-found && "$load_rc" -le 1 ]]; then
    safe_dir "$(dirname "$unit")" || exit 31
    stage=$(mktemp "$unit.setup.XXXXXXXX") || exit 31
    trap 'rm -f -- "$stage"' EXIT
    printf '%s' ${quote(unitContent)} > "$stage" && chmod 0644 "$stage" && ln -T -- "$stage" "$unit" && rm -f -- "$stage" || exit 31
    ctl daemon-reload >/dev/null || exit 30
    load=$(prop LoadState) || exit 30
elif (( load_rc != 0 )); then
    exit 30
fi
[[ "$load" == loaded ]] || exit 31
start=$(prop ExecStart) || exit 30
case "$start" in
    '{ path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -config ${CONFIG_PATH} ; ignore_errors=no ; '*|\
    '{ path=/usr/local/bin/xray ; argv[]=/usr/local/bin/xray run -c ${CONFIG_PATH} ; ignore_errors=no ; '*) ;;
    *) exit 31 ;;
esac
[[ "\${start#*argv\\[\\]=}" != *'argv[]='* ]] || exit 31

user=$(prop User) && group=$(prop Group) && dynamic=$(prop DynamicUser) || exit 30
[[ "$dynamic" == no ]] || exit 32
account=$(timeout 4s getent passwd "\${user:-root}") || exit 32
IFS=: read -r name _ uid primary _ <<< "$account"
[[ "$uid" =~ ^[0-9]+$ && "$primary" =~ ^[0-9]+$ ]] || exit 32
if [[ -n "$group" ]]; then
    entry=$(timeout 4s getent group "$group") || exit 32
    IFS=: read -r name _ primary _ <<< "$entry"
    [[ "$primary" =~ ^[0-9]+$ ]] || exit 32
fi

dir=${quote(CONFIG_DIR)}
safe_dir "$dir" || exit 34

if entry=$(timeout 4s getent group xray); then
    IFS=: read -r name _ gid _ <<< "$entry"
    [[ "$name" == xray && "$gid" =~ ^[0-9]+$ ]] || exit 32
    has_xray_group() {
        local groups
        groups=$(prop SupplementaryGroups) || exit 30
        [[ " $groups " == *' xray '* || " $groups " == *" $gid "* ]]
    }
    if [[ "$uid" != 0 && "$primary" != "$gid" ]] && ! has_xray_group; then
        ensure_drop_in 90-celerity-config-access.conf ${dropIn('SupplementaryGroups=xray')} has_xray_group 33 || exit "$?"
    fi
else
    [[ "$?" == 2 ]] || exit 32
    # Without xray, retain the effective primary group (never grant other access).
    if [[ "$uid" == 0 ]]; then gid=0; else gid=$primary; fi
fi

${protectedMain ? `${lockMainShell}\n` : ''}# Also protects contents if the root cc-agent later replaces config.json with
# a new inode: its historical 0644 mode is behind this private directory.
dir_meta=$(stat -c '%g:%a' -- "$dir") || exit 34
if [[ "$dir_meta" != *:750 ]]; then chmod 0750 -- "$dir" || exit 34; fi
if [[ "\${dir_meta%:*}" != "$gid" ]]; then chgrp -- "$gid" "$dir" || exit 34; fi
${exitOnly ? `
# Forward cascades can later use xray.service; leave reverse xray-bridge and
# all config bytes to the cascade deployer. The directory is root-owned and
# not writable by the service, so only adjust a root-owned, single-link file.
config=${quote(CONFIG_PATH)}
[[ ! -L "$config" ]] || exit 44
check_config=''
if [[ -e "$config" ]]; then
    check_config="$config"
    [[ -f "$config" ]] || exit 44
    meta=$(stat -c '%u:%h:%g:%a' -- "$config") || exit 44
    [[ "$meta" =~ ^0:1:([0-9]+):([0-7]{1,4})$ ]] || exit 44
    config_gid="\${BASH_REMATCH[1]}" mode="\${BASH_REMATCH[2]}"
    ${protectedMain ? `if [[ "$config_gid" != "$gid" ]] || (( (8#$mode & 0040) == 0 || (8#$mode & 0022) != 0 )); then
        ${agentAbsent}
    fi
    ` : ''}if [[ "$config_gid" != "$gid" ]]; then
        chmod 0600 -- "$config" && chgrp -- "$gid" "$config" && chmod 0640 -- "$config" || exit 44
    elif (( (8#$mode & 0040) == 0 || (8#$mode & 0022) != 0 )); then
        chmod 0640 -- "$config" || exit 44
    fi
fi
# Check actual host filesystem access (including ACLs/ancestor traversal)
# with the selected service IDs, without executing Xray or reading config bytes.
timeout 4s setpriv --reuid "$uid" --regid "$primary" --groups "$gid" -- /bin/bash -c \\
    '[[ -x "$1" && ( -z "$2" || -r "$2" ) ]]' bash "$dir" "$check_config" || exit 46
` : `
# The former generated unit provided this even before access logs were opted in.
# Preserve that capability without editing or taking ownership of log files.
has_logs_directory() {
    local dirs
    dirs=$(prop LogsDirectory) || exit 30
    [[ " $dirs " == *' xray '* ]]
}
if ! has_logs_directory; then
    ensure_drop_in 90-celerity-logs-directory.conf ${dropIn('LogsDirectory=xray')} has_logs_directory 45 || exit "$?"
fi
`}
printf 'XRAY_GID=%s\\n' "$gid"
`);
}

function writeConfigCommand(gid, byteLength) {
    return bash(`
exec 2>/dev/null
umask 077
${safeDir}
dir=${quote(CONFIG_DIR)}
config=${quote(CONFIG_PATH)}
safe_dir "$dir" && [[ $(stat -c '%g:%a' -- "$dir") == ${gid}:750 ]] || exit 34
[[ ! -L "$config" && ( ! -e "$config" || -f "$config" ) ]] || exit 35
stage=$(mktemp "$dir/.config.setup.XXXXXXXX") || exit 35
trap 'rm -f -- "$stage"' EXIT
cat > "$stage" && [[ $(stat -c '%s' -- "$stage") == ${byteLength} ]] || exit 35
chgrp -- ${gid} "$stage" && chmod 0640 "$stage" && mv -fT -- "$stage" "$config" || exit 35
`);
}

// The native manager owns the worker, not the SSH session. It consumes the
// complete stdin before STOP, and never depends on the observer after that.
const mainPublisher = String.raw`
import base64, datetime, fcntl, grp, hashlib, json, os, pwd, re, shlex, shutil, stat, subprocess, sys, tempfile, time

mode, lock_name, folder, *args = sys.argv[1:]
limit = 32 << 20
leaf = 'config.json'
agent = 'cc-agent.service'
agent_group = '/system.slice/' + agent
agent_exe = '/usr/local/bin/cc-agent'
agent_dir = '/etc/cc-agent'
agent_proc = '/proc/'
xray_exe = '/usr/local/bin/xray'
xray = 'xray.service'
main_path = os.path.join(folder, leaf)
data_dir_name = '/var/lib/' + 'cc-agent'
data_dir = '/var/lib/cc-agent'
protection = 'C3_MAIN_WRITER_PROTECTED'
empty_jobs = ('', '0', '0 /')
canonical = set('inbounds tag protocol settings clients id email flow'.split())

class Invalid(ValueError): pass
class Number(str): pass

class Refusal(Exception):
    def __init__(self, code):
        self.code = code

class NameCollision(Refusal):
    def __init__(self, first, second):
        super().__init__(71)
        self.names = (first, second)

def require(condition, code=47):
    if not condition:
        raise Refusal(code)

def fail():
    raise Invalid()

def pairs(items):
    obj, folded = {}, set()
    for k, v in items:
        key = k.casefold()
        if key in folded or key in canonical and key != k:
            fail()
        folded.add(key)
        obj[k] = v
    return obj

def check_strings(v):
    if type(v) is str:
        if '\ufffd' in v or any(0xd800 <= ord(c) <= 0xdfff for c in v):
            fail()
    elif type(v) is list:
        for item in v:
            check_strings(item)
    elif type(v) is dict:
        for k, item in v.items():
            check_strings(k)
            check_strings(item)

def parse(raw):
    v = json.loads(raw.decode('utf-8'), object_pairs_hook=pairs,
                   parse_int=Number, parse_float=Number, parse_constant=lambda _: fail())
    check_strings(v)
    return v

def render(v):
    if type(v) is Number:
        return str(v)
    if type(v) is dict:
        return '{' + ','.join(json.dumps(k) + ':' + render(v[k]) for k in sorted(v)) + '}'
    if type(v) is list:
        return '[' + ','.join(render(item) for item in v) + ']'
    return json.dumps(v, allow_nan=False)

def digest(v):
    return hashlib.sha256(render(v).encode('ascii')).hexdigest()

simple_lower = {cp: cp + delta for first, last, step, delta in ${packedSimpleLower}
                for cp in range(first, last + 1, step)}


def view(doc, check_names=False):
    if type(doc) is not dict:
        fail()
    if doc == {}:       # Initial upstream installer stub.
        return doc, {}
    if type(doc.get('inbounds')) is not list:
        fail()
    result, tags, entries = [], set(), {}
    for inbound in doc['inbounds']:
        if type(inbound) is not dict:
            fail()
        tag = inbound.get('tag')
        if 'tag' in inbound:
            if type(tag) is not str or not tag or tag in tags:
                fail()
            tags.add(tag)
        clean = inbound
        settings = inbound.get('settings')
        has_clients = type(settings) is dict and 'clients' in settings
        if inbound.get('protocol') == 'vless' and not has_clients:
            fail()
        if has_clients:
            clients = settings['clients']
            if tag is None or type(clients) is not list or any(type(c) is not dict for c in clients):
                fail()
            if inbound.get('protocol') == 'vless':
                check_tag = check_names is True or bool(check_names and tag in check_names)
                names, ids = {}, set()
                for c in clients:
                    if type(c.get('id')) is not str or not c['id'] or type(c.get('email', '')) is not str or type(c.get('flow', '')) is not str:
                        fail()
                    name, uid = c.get('email', ''), c['id'].lower()
                    key = name.translate(simple_lower) if check_tag else name
                    if name and key in names and check_tag:
                        raise NameCollision(names[key], name)
                    if uid in ids or name and key in names:
                        fail()
                    names[key] = name
                    ids.add(uid)
            clean = dict(inbound, settings={k: v for k, v in settings.items() if k != 'clients'})
            entries[tag] = (render(clean), clients, settings)
        result.append(clean)
    return dict(doc, inbounds=result), entries

def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_ctime_ns, s.st_mtime_ns)

def dirfd(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        ident = os.fstat(fd)
        if ident.st_uid != os.geteuid() or ident.st_mode & 0o022:
            fail()
        return fd
    except BaseException:
        os.close(fd)
        raise

def stat_inode(s):
    return s.st_dev, s.st_ino


def inode(fd):
    return stat_inode(os.fstat(fd))


def same_process_inode(pid, path, expected=None):
    # A read-only remount preserves inodes, but a bind of a different file
    # or directory can make the same path resolve to a different inode.
    host = stat_inode(os.stat(path))
    visible = stat_inode(os.stat(agent_proc + pid + '/root' + path))
    return host == visible and (expected is None or visible == expected)


def named(fd, path):
    a, b = os.fstat(fd), os.lstat(path)
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)

def read(name, directory=None):
    directory = parent if directory is None else directory
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None, None
    with os.fdopen(fd, 'rb') as f:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit or before.st_nlink != 1 or before.st_uid != os.geteuid() or before.st_mode & 0o7022 or os.listxattr(fd):
            fail()
        raw = f.read(limit + 1)
        if len(raw) != before.st_size or stamp(before) != stamp(os.fstat(fd)) or stamp(before) != stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)):
            fail()
        return raw, stamp(before)


def acquire():
    end = time.monotonic() + 8
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = end - time.monotonic()
            require(remaining > 0, 49)
            time.sleep(min(remaining, 0.02))


def preimage(raw, generation):
    shape, entries = (None, {}) if raw is None else view(parse(raw))
    rights = None if generation is None else generation[2:5]
    return digest([inode(lock), inode(parent), shape, rights]), entries


def ctl(*argv, timeout=None):
    return subprocess.run(['systemctl', '--no-pager', '--no-ask-password', *argv],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=timeout)


def show(unit, props, optional=(), timeout=4):
    keys = props.split()
    proc = ctl('show', '--all', *['-p' + key for key in keys], unit, timeout=timeout)
    rows = proc.stdout.decode('utf-8').splitlines()
    pairs = [row.split('=', 1) for row in rows]
    require(all(len(pair) == 2 for pair in pairs), 53)
    out = dict(pairs)
    require(len(rows) == len(out) and set(keys) - set(out) <= set(optional) and not set(out) - set(keys), 53)
    require(proc.returncode == 0 or proc.returncode == 1 and out.get('LoadState') == 'not-found', 53)
    return out


def agent_state():
    row = show(agent, 'LoadState ActiveState SubState Job MainPID ControlGroup InvocationID Result ExecMainCode ExecMainStatus')
    require(row['ControlGroup'] in ('', agent_group), 53)
    return row


def inactive(row):
    if row['MainPID'] != '0' or row['Job'] not in empty_jobs or row['ActiveState'] not in ('inactive', 'failed'):
        return False
    try:
        with open('/sys/fs/cgroup' + agent_group + '/cgroup.events', 'rb') as events:
            fields = events.read(1024).splitlines()
            return b'populated 0' in fields and b'populated 1' not in fields
    except FileNotFoundError:
        return os.path.isdir('/sys/fs/cgroup/system.slice')


def drained():
    state = agent_state()
    require(state == quiet_agent and inactive(state), 53)


def prove_agent(row, allow_absent=False):
    try:
        if row['LoadState'] == 'not-found':
            require(allow_absent, 57)
            require(not os.path.lexists(agent_exe) and row['ActiveState'] == 'inactive' and inactive(row), 56)
            return None
        require(row['LoadState'] == 'loaded', 56)
        binary = os.lstat(agent_exe)
        require(stat.S_ISREG(binary.st_mode) and binary.st_uid == os.geteuid() and not binary.st_mode & 0o022, 56)
        cap = subprocess.run([agent_exe, '-main-writer-protocol'], stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=4)
        require(cap.returncode == 0 and cap.stdout == b'c3-main-writer 1\n' and not cap.stderr, 56)
        fields = show(agent, 'ExecStart NeedDaemonReload EnvironmentFiles Environment UnsetEnvironment User Group DynamicUser',
                      ('EnvironmentFiles', 'UnsetEnvironment'))
        prefix = '{ path=' + agent_exe + ' ; argv[]=' + agent_exe + ' ; ignore_errors=no ; '
        require(fields['ExecStart'].startswith(prefix) and fields['ExecStart'].endswith(' }')
                and fields['ExecStart'].count('{') == 1 and fields['ExecStart'].count('}') == 1
                and fields['NeedDaemonReload'] == 'no' and not fields.get('EnvironmentFiles')
                and not fields.get('UnsetEnvironment') and fields['User'] in ('', 'root', '0')
                and fields['Group'] in ('', 'root', '0') and fields['DynamicUser'] == 'no', 56)
        values = [item for item in shlex.split(fields['Environment']) if item.split('=', 1)[0] == protection]
        require(values == [protection + '=1'], 56)
        pid = row['MainPID']
        if pid != '0':
            require(re.fullmatch('[1-9][0-9]*', pid), 56)
            running = os.stat(agent_proc + pid + '/exe')
            require((running.st_dev, running.st_ino) == (binary.st_dev, binary.st_ino), 56)
            with open(agent_proc + pid + '/environ', 'rb') as environ:
                raw = environ.read((1 << 20) + 1)
            try:
                require(all(same_process_inode(pid, path) for path in
                            (main_path, lock_name, os.path.join(agent_dir, leaf))), 70)
                if not os.path.lexists(data_dir) and not os.path.lexists(agent_proc + pid + '/root' + data_dir):
                    require(same_process_inode(pid, os.path.dirname(data_dir)), 70)
                else:
                    require(same_process_inode(pid, data_dir), 70)
            except OSError:
                raise Refusal(70) from None
            key = protection.encode() + b'='
            require(len(raw) <= 1 << 20 and [v for v in raw.split(b'\0') if v.startswith(key)] == [key + b'1'], 56)
        elif row['ActiveState'] == 'active':
            raise Refusal(56)
        require(stamp(binary) == stamp(os.lstat(agent_exe)) and row == agent_state(), 56)
        return stamp(binary)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Refusal(56) from None


def check_restart_hooks(allow_absent=False):
    # In particular the DIRECT account-ingress ExecStartPre tries G itself,
    # and its borrowed path requires an unrelated DIRECT pending receipt.
    try:
        hooks = ('ExecCondition', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost')
        fields = show('xray.service', 'LoadState NeedDaemonReload ' + ' '.join(hooks), hooks)
    except (Refusal, OSError, ValueError, subprocess.SubprocessError):
        raise Refusal(55) from None
    state = fields.pop('LoadState')
    require((state == 'loaded' or allow_absent and state == 'not-found')
            and fields.pop('NeedDaemonReload') == 'no' and not any(fields.values()), 55)


def check_agent_hooks():
    empty = ('RequiredBy BoundBy PartOf ConsistsOf PropagatesStopTo StopPropagatedFrom Upholds UpheldBy '
             'Triggers TriggeredBy OnSuccess OnFailure ExecCondition ExecStartPre ExecStartPost ExecStop ExecStopPost')
    keys = (empty + ' Conflicts ConflictedBy').split()
    try:
        fields = show(agent, 'LoadState ExecStart ' + ' '.join(keys), keys)
        require(fields['LoadState'] == 'loaded' and fields['ExecStart'], 65)
        require(all(not fields.get(key) for key in empty.split()), 65)
        require(all(set(fields.get(key, '').split()) <= {'shutdown.target'} for key in ('Conflicts', 'ConflictedBy')), 65)
    except (Refusal, OSError, ValueError, subprocess.SubprocessError):
        raise Refusal(65) from None


def check_xray_mounts():
    keys = 'RootDirectory RootImage BindPaths BindReadOnlyPaths TemporaryFileSystem InaccessiblePaths'
    try:
        fields = show(xray, 'LoadState ' + keys, keys.split())
        state = fields.pop('LoadState')
        require(state in ('loaded', 'not-found') and not any(fields.values()), 63)
    except (Refusal, OSError, ValueError, subprocess.SubprocessError):
        raise Refusal(63) from None


def xray_identity(allow_absent=False):
    row = show(xray, 'LoadState ActiveState MainPID InvocationID')
    state, pid, invocation = row['ActiveState'], row['MainPID'], row['InvocationID']
    require(row['LoadState'] == 'loaded' or allow_absent and row['LoadState'] == 'not-found' and state == 'inactive', 64)
    require(re.fullmatch('[0-9a-f]{32}', invocation) or invocation == '', 64)
    if state == 'active':
        require(re.fullmatch('[1-9][0-9]*', pid) and invocation not in ('', '0' * 32), 64)
    else:
        require(state in ('inactive', 'failed') and pid == '0', 64)
    return state, pid, invocation


def admit_xray(allow_absent=False):
    check_xray_mounts()
    try:
        identity = xray_identity(allow_absent)
        state, pid, _ = identity
        if state == 'active':
            require(same_process_inode(pid, main_path) and xray_identity() == identity, 64)
        return identity
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Refusal(64) from None


def verify_xray(expected, error):
    try:
        actual = xray_identity()
        require(actual == expected, error)
        if actual[0] == 'active':
            # PID1 can briefly report the old state before reaping the process.
            os.stat(agent_proc + actual[1] + '/exe')
            require(xray_identity() == actual, error)
    except (Refusal, OSError, ValueError, subprocess.SubprocessError):
        raise Refusal(error) from None


def prove_xray_profile(identity, publication, error):
    state, pid, invocation = identity
    require(state == 'active' and same_process_inode(pid, main_path, publication[1][:2]), error)
    proc = agent_proc + pid
    require(os.readlink(proc + '/exe') == xray_exe
            and stat_inode(os.stat(proc + '/exe')) == stat_inode(os.stat(xray_exe)), error)
    with open(proc + '/cmdline', 'rb') as cmdline:
        raw = cmdline.read(8193)
    require(raw in tuple(b'\0'.join((os.fsencode(xray_exe), b'run', flag, os.fsencode(main_path), b''))
                         for flag in (b'-config', b'-c')), error)
    with open(proc + '/environ', 'rb') as environ:
        raw = environ.read((1 << 20) + 1)
    require(len(raw) <= 1 << 20 and not any(v.split(b'=', 1)[0] in (b'XRAY_LOCATION_CONFDIR', b'xray.location.confdir')
                                            for v in raw.split(b'\0')), error)
    verify_xray(identity, error)


def prove_xray_restarted(before, publication):
    identity = xray_identity()
    require(identity[2] != before[2], 52)
    prove_xray_profile(identity, publication, 52)
    return identity


def wait_xray_job(seconds):
    end = time.monotonic() + seconds
    while True:
        try:
            timeout = min(4, max(0.001, end - time.monotonic())) if seconds else 4
            row = show('xray.service', 'LoadState Job', timeout=timeout)
        except (Refusal, OSError, ValueError, subprocess.SubprocessError):
            raise Refusal(59) from None
        if row['LoadState'] == 'loaded' and row['Job'] in empty_jobs:
            return
        remaining = end - time.monotonic()
        require(remaining > 0, 59)
        time.sleep(min(remaining, 0.05))


def load_agent_config(directory):
    try:
        entry = read(leaf, directory)
        doc = parse(entry[0])
        require(type(doc) is dict and doc.get('data_dir', data_dir_name) == data_dir_name
                and not any(k.casefold() in ('data_dir', 'inbound_tag') and k != k.casefold() for k in doc), 58)
        return entry, doc
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        raise Refusal(58) from None


def candidate_users(destination, managed, primary):
    roster = None
    for tag in managed:
        ids = {(c['email'], c['id']) for c in destination[tag][1] if c.get('email')}
        require(roster is None or ids == roster, 58)
        roster = ids
    return [dict(id=uid, email=email, flow=managed[primary]) for email, uid in sorted(roster)]


def users_match(directory, image):
    try:
        return directory is not None and named(directory, data_dir) and read('users.json', directory) == image
    except (OSError, Refusal, ValueError):
        return False


def write_user_store(users, clean_stop):
    global data_fd, start_users
    old = None
    attempted = False
    stage_name = None
    try:
        base_path, dirname = os.path.split(data_dir)
        base = dirfd(base_path)
        try:
            try:
                data_fd = dirfd(data_dir)
            except FileNotFoundError:
                # No preceding file can exist. Create only the agent's leaf
                # directory, not arbitrary parents or an existing symlink.
                require(named(base, base_path), 73)
                os.mkdir(dirname, 0o755, dir_fd=base)
                data_fd = dirfd(data_dir)
                require(named(base, base_path) and inode(data_fd) == stat_inode(
                    os.stat(dirname, dir_fd=base, follow_symlinks=False)), 73)
                os.fchmod(data_fd, 0o755)
                os.fsync(base)
            require(named(data_fd, data_dir), 73)
        finally:
            os.close(base)
        old = read('users.json', data_fd)  # bytes and generation only, never parse the old store
        store = dict(users=users, lastSync=datetime.datetime.now(datetime.timezone.utc).isoformat().replace('+00:00', 'Z'))
        if not users:
            store['panelConfirmedEmpty'] = True
        raw = json.dumps(store, ensure_ascii=False, indent=2).encode('utf-8')
        require(len(raw) <= limit, 73)
        fd, path = tempfile.mkstemp(prefix='.users.setup.', dir='/proc/self/fd/' + str(data_fd))
        stage_name = os.path.basename(path)
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fchmod(f.fileno(), 0o600)
            os.fsync(f.fileno())
            staged = stamp(os.fstat(f.fileno()))
            directory = os.fstat(data_fd)
            expected_gid = directory.st_gid if directory.st_mode & stat.S_ISGID else os.getegid()
            require(staged[2:5] == (stat.S_IFREG | 0o600, os.geteuid(), expected_gid), 73)
        require(users_match(data_fd, old) and read(stage_name, data_fd) == (raw, staged), 73)
        try:
            drained()
        except (Refusal, OSError, ValueError, subprocess.SubprocessError):
            raise Refusal(62) from None
        attempted = True
        os.replace(stage_name, 'users.json', src_dir_fd=data_fd, dst_dir_fd=data_fd)
        stage_name = None
        os.fsync(data_fd)
        actual = read('users.json', data_fd)
        require(actual[0] == raw and actual[1][:7] == staged[:7] and named(data_fd, data_dir), 74)
    except (Refusal, OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        if attempted:
            raise Refusal(74) from None
        if isinstance(error, Refusal) and error.code == 62:
            raise
        if clean_stop and old is not None and users_match(data_fd, old):
            start_users = old
            raise Refusal(72) from None  # Report restored only after confirmed START below.
        raise Refusal(73) from None
    finally:
        if stage_name is not None:
            try:
                os.unlink(stage_name, dir_fd=data_fd)
            except OSError:
                pass
    start_users = actual


def roster_patch(candidate, destination, current, managed):
    for tag, (shape, panel, settings) in destination.items():
        before = current.get(tag)
        same = before is not None and before[0] == shape
        if tag not in managed:
            if same:
                settings['clients'] = before[1]
            continue
        source = before[1] if same else panel
        settings['clients'] = [c for c in source if not c.get('email')] + [c for c in panel if c.get('email')]
    # Check the assembled clients, never the replaceable preimage.
    view(candidate, check_names=True)


def commit_agent_config(directory, old, doc, plan, row=None):
    require(named(directory, agent_dir) and read(leaf, directory) == old, 60)
    raw = (render(dict(doc, **plan)) + '\n').encode('ascii')
    fd, path = tempfile.mkstemp(prefix='.config.setup-agent.', dir='/proc/self/fd/' + str(directory))
    name = os.path.basename(path)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fchown(f.fileno(), old[1][3], old[1][4])
            os.fchmod(f.fileno(), stat.S_IMODE(old[1][2]))
            os.fsync(f.fileno())
            staged = stamp(os.fstat(f.fileno()))
        if row is None:
            drained()
        else:
            require(row == agent_state(), 58)
        require(named(directory, agent_dir) and read(leaf, directory) == old and read(name, directory) == (raw, staged), 60)
        os.replace(name, leaf, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
        actual, metadata = read(leaf, directory)
        require(actual == raw and metadata[:7] == staged[:7] and named(directory, agent_dir), 60)
    finally:
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass


def emit(mark):
    try:
        print(mark, flush=True)
    except OSError:
        # SSH may have gone away. The service still settles the original job.
        try:
            fd = os.open(os.devnull, os.O_WRONLY)
            if fd != 1:
                os.dup2(fd, 1)
                os.close(fd)
        except OSError:
            pass


def publish(candidate, candidate_bytes, destination, expected, gid, plan):
    global renamed, stage
    before, generation = read(leaf)
    pin, current = preimage(before, generation)
    require(pin == expected)
    agent_image, agent_doc = load_agent_config(agent_fd)
    original = render(candidate)
    roster_patch(candidate, destination, current, managed)
    dir_mode = os.fstat(parent)
    require(dir_mode.st_gid == gid and stat.S_IMODE(dir_mode.st_mode) == 0o750, 34)
    assembled = render(candidate)
    out = (assembled + '\n').encode('ascii') if assembled != original else candidate_bytes
    require(len(out) <= limit, 35)
    fd, stage_path = tempfile.mkstemp(prefix='.config.setup.', dir='/proc/self/fd/' + str(parent))
    stage = os.path.basename(stage_path)
    with os.fdopen(fd, 'wb') as f:
        f.write(out)
        f.flush()
        os.fchown(fd, os.geteuid(), gid)
        os.fchmod(fd, 0o640)
        os.fsync(fd)
        synced = stamp(os.fstat(fd))
    drained()
    check_restart_hooks()
    require(prove_agent(quiet_agent) == agent_stamp, 56)
    require(named(agent_fd, agent_dir) and read(leaf, agent_fd) == agent_image, 58)
    require(users_match(data_fd, start_users), 74)
    require(read(stage) == (out, synced) and read(leaf) == (before, generation)
            and named(lock, lock_name) and named(parent, folder))
    wait_xray_job(0)
    verify_xray(initial_xray, 66)
    # A failed/ambiguous rename cannot be classified as a prewrite refusal.
    renamed = True
    os.replace(stage, leaf, src_dir_fd=parent, dst_dir_fd=parent)
    stage = None
    os.fsync(parent)
    actual, published = read(leaf)
    require(actual == out and published[:7] == synced[:7] and named(parent, folder) and named(lock, lock_name), 48)
    emit('XRAY_MAIN_PUBLISHED=1')
    try:
        commit_agent_config(agent_fd, agent_image, agent_doc, plan)
    except (Refusal, OSError, ValueError, TypeError, RecursionError):
        raise Refusal(60) from None
    return actual, published


def inspect_existing_main():
    if os.path.lexists(folder):
        directory = dirfd(folder)
        try:
            raw, _ = read(leaf, directory)
            if raw is not None:
                view(parse(raw))
        finally:
            os.close(directory)


def active_agent(row):
    return (row['ActiveState'] == 'active' and row['SubState'] == 'running'
            and row['Job'] in empty_jobs and re.fullmatch('[1-9][0-9]*', row['MainPID']))


def confirm_running(expected):
    # Type=simple can return before exec. Wait only for the admitted executable
    # and environment, then observe MAIN under G after the startup flush window.
    end = time.monotonic() + 5
    while True:
        row = agent_state()
        try:
            require(active_agent(row) and prove_agent(row) == expected, 54)
            return row
        except Refusal:
            require(time.monotonic() < end, 54)
            time.sleep(0.05)


lock = parent = stage = agent_fd = data_fd = None
renamed = settled = restart_agent = False
receipt = collision = start_users = None
code = 0
try:
    if mode == 'admit':
        allow_absent = args[0]
        row = agent_state()
        check_restart_hooks(allow_absent=True)
        require(os.path.isdir('/sys/fs/cgroup/system.slice'), 53)
        admitted = prove_agent(row, allow_absent == '1')
        admit_xray(allow_absent=admitted is None)
        if admitted is not None:
            check_agent_hooks()
            require(shutil.which('xray') is not None, 57)
            agent_fd = dirfd(agent_dir)
            load_agent_config(agent_fd)
        inspect_existing_main()
        print('absent' if admitted is None else 'protected', flush=True)
    elif mode in ('capture', 'verify', 'agent-config', 'agent-prestart'):
        lock = dirfd(lock_name)
        acquire()
        parent = dirfd(folder)
        require(named(lock, lock_name) and named(parent, folder))
        entry = read(leaf)
        if mode == 'capture':
            print(preimage(*entry)[0], flush=True)
        else:
            expected, *xray_receipt = args
            require(entry[0] is not None and hashlib.sha256(entry[0]).hexdigest() == expected, 61)
            row = agent_state()
            prove_agent(row)
            if mode == 'verify':
                require(active_agent(row) and read(leaf) == entry, 61)
                verify_xray(tuple(xray_receipt), 67)
            elif mode == 'agent-prestart':
                try:
                    check_agent_hooks()
                    verify_xray(tuple(xray_receipt), 69)
                except Refusal:
                    raise Refusal(69) from None
            else:
                agent_fd = dirfd(agent_dir)
                old, doc = load_agent_config(agent_fd)
                plan = parse(sys.stdin.buffer.read(limit + 1))
                require(type(plan) is dict and plan.get('data_dir') == data_dir_name
                        and plan.get('inbounds') == doc.get('inbounds') and plan.get('inbound_tag') == doc.get('inbound_tag'), 58)
                commit_agent_config(agent_fd, old, doc, plan, row)
    else:
        expected, gid, size, restart, script, plan = args
        gid, size = int(gid), int(size)
        require(mode == 'apply' and restart in ('0', '1') and 0 < size <= limit, 35)
        script = base64.b64decode(script, validate=True).decode('ascii')
        plan = parse(base64.b64decode(plan, validate=True))
        require(set(plan) == {'inbounds', 'inbound_tag'} and type(plan['inbounds']) is list and bool(plan['inbounds']), 58)
        managed = {}
        for record in plan['inbounds']:
            tag, flow = record['tag'], record['flow']
            require(type(tag) is str and tag and tag not in managed and type(flow) is str, 58)
            managed[tag] = flow
        require(plan['inbound_tag'] in managed, 58)
        candidate_bytes = sys.stdin.buffer.read(size + 1)
        require(len(candidate_bytes) == size, 35)
        candidate = parse(candidate_bytes)
        require(bool(candidate))
        _, destination = view(candidate, check_names=managed.keys())
        vless = {row.get('tag') for row in candidate['inbounds'] if row.get('protocol') == 'vless'}
        require(managed.keys() <= destination.keys() and managed.keys() <= vless, 58)
        users = candidate_users(destination, managed, plan['inbound_tag'])
        check_restart_hooks()
        initial_agent = agent_state()
        agent_stamp = prove_agent(initial_agent)
        agent_fd = dirfd(agent_dir)
        load_agent_config(agent_fd)
        running = bool(active_agent(initial_agent))
        active = initial_agent['ActiveState']
        require(running or active in ('failed', 'activating') or active == 'inactive' and inactive(initial_agent), 53)
        check_agent_hooks()
        initial_xray = admit_xray()
        clean_stop = False
        try:
            if running or active in ('failed', 'activating'):
                job_mode = '--job-mode=replace' if active == 'activating' else '--job-mode=fail'
                stop = ctl('stop', job_mode, agent)
                after_stop = agent_state()
                clean_stop = (running and stop.returncode == 0 and after_stop['ActiveState'] == 'inactive'
                              and after_stop['Result'] == 'success' and after_stop['ExecMainCode'] == '1'
                              and after_stop['ExecMainStatus'] == '0')
            else:
                after_stop = initial_agent
            quiet_agent = agent_state()
            require(quiet_agent == after_stop and after_stop['LoadState'] == 'loaded' and inactive(after_stop), 62)
        except (OSError, ValueError, Refusal, subprocess.SubprocessError):
            raise Refusal(62) from None
        restart_agent = running
        write_user_store(users, clean_stop)
        verify_xray(initial_xray, 66)
        wait_xray_job(10)
        lock = dirfd(lock_name)
        acquire()
        parent = dirfd(folder)
        require(named(lock, lock_name) and named(parent, folder))
        drained()
        receipt = publish(candidate, candidate_bytes, destination, expected, gid, plan)
        settled_xray = initial_xray
        if restart == '1':
            try:
                child = subprocess.run(['/bin/bash', '-c', script], stdin=subprocess.DEVNULL, pass_fds=(lock,))
                require(child.returncode == 0 and read(leaf) == receipt
                        and named(parent, folder) and named(lock, lock_name), 52)
                drained()
                settled_xray = prove_xray_restarted(initial_xray, receipt)
            except (OSError, ValueError, Refusal, subprocess.SubprocessError):
                raise Refusal(52) from None
            emit('XRAY_MAIN_RESTARTED=1')
        settled = True
        if not restart_agent:
            verify_xray(settled_xray, 67)
except NameCollision as e:
    code, collision = e.code, e.names
except Refusal as e:
    code = e.code
except (OSError, ValueError, RecursionError, TypeError, KeyError, subprocess.SubprocessError):
    code = 48 if renamed else 35
finally:
    if stage is not None:
        try:
            os.unlink(stage, dir_fd=parent)
        except OSError:
            pass
    for fd in (parent, lock):
        if fd is not None:
            os.close(fd)
    if restart_agent and start_users is not None and code not in (62, 73, 74) and (settled or not renamed):
        try:
            row = agent_state()
            require(row == quiet_agent and inactive(row) and prove_agent(row) == agent_stamp, 54)
            require(users_match(data_fd, start_users), 74)
            start = ctl('start', '--job-mode=fail', agent)
            require(start.returncode == 0, 54)
            started = confirm_running(agent_stamp)
            if settled:
                # Do not hold G over START. The agent takes it on startup.
                time.sleep(3.2)
                lock = dirfd(lock_name)
                acquire()
                parent = dirfd(folder)
                require(started == agent_state() and read(leaf) == receipt
                        and named(parent, folder) and named(lock, lock_name), 61)
                verify_xray(settled_xray, 67)
        except (OSError, ValueError, Refusal, subprocess.SubprocessError) as e:
            code = (68 if code == 66 else e.code if isinstance(e, Refusal) and (e.code in (61, 67)
                    or e.code == 74 and not renamed) else 54)
    for fd in (data_fd, agent_fd):
        if fd is not None:
            os.close(fd)
    if settled and code == 0:
        emit('XRAY_MAIN_SHA256=' + hashlib.sha256(receipt[0]).hexdigest())
        emit('XRAY_MAIN_XRAY=' + ':'.join(settled_xray))
    if code == 71 and collision is not None:
        emit('XRAY_MAIN_NAME_COLLISION=' + json.dumps(collision, ensure_ascii=True))
sys.exit(code)
`;

// The SSH peer must receive the exec request in a supported packet size.
// Only the fixed program is compressed; MAIN and agent data still use stdin.
const publisherProgram = deflateSync(mainPublisher).toString('base64');
const publisherEntry = 'import base64,sys,zlib;exec(zlib.decompress(base64.b64decode(sys.argv.pop(1),validate=True)))';
const mainArgs = (mode, ...args) => `/usr/bin/python3 -IB -c ${quote(publisherEntry)} ${[publisherProgram, mode, MAIN_WRITER_DIR, CONFIG_DIR, ...args].map(quote).join(' ')}`;
const captureConfigCommand = bash(`
exec 2>/dev/null
umask 077
exec ${mainArgs('capture')}
`);
async function captureConfig(exec) {
    const fallback = 'Не удалось подтвердить предобраз config.json для Xray.';
    const output = await checkedProtectedExec(exec, captureConfigCommand, fallback);
    const pin = /^([0-9a-f]{64})\n$/.exec(output)?.[1];
    if (!pin) throw new XraySetupError(fallback);
    return pin;
}

// Work only on the managed TLS pair; avoid following symlinks or modifying a
// different file through hard links. A freshly generated pair is staged privately.
function tlsFileHelpers(gid) {
    return `
safe_tls_file() {
    [[ ! -L "$1" && ( ! -e "$1" || ( -f "$1" && $(stat -c '%h' -- "$1") == 1 ) ) ]]
}
secure_tls_file() {
    safe_tls_file "$1" && chmod 0600 -- "$1" && chown -- 0:${gid} "$1" && chmod 0640 -- "$1"
}
`;
}

function selfSignedCommand(gid, cn) {
    return bash(`
exec >/dev/null 2>&1
umask 077
${safeDir}
${tlsFileHelpers(gid)}
dir=${quote(CONFIG_DIR)}
key="$dir/key.pem" cert="$dir/cert.pem"
safe_dir "$dir" && [[ $(stat -c '%g:%a' -- "$dir") == ${gid}:750 ]] || exit 34
safe_tls_file "$key" && safe_tls_file "$cert" || exit 36
if [[ ! -s "$key" || ! -s "$cert" ]]; then
    stage=$(mktemp -d "$dir/.tls.setup.XXXXXXXX") || exit 36
    trap 'rm -f -- "$stage/key.pem" "$stage/cert.pem"; rmdir -- "$stage"' EXIT
    openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \\
        -keyout "$stage/key.pem" -out "$stage/cert.pem" -subj ${quote(`/CN=${cn}`)} -days 36500 || exit 36
    secure_tls_file "$stage/key.pem" && secure_tls_file "$stage/cert.pem" && \\
        mv -fT -- "$stage/key.pem" "$key" && mv -fT -- "$stage/cert.pem" "$cert" || exit 36
else
    secure_tls_file "$key" && secure_tls_file "$cert" || exit 36
fi
`);
}

const stableWindow = `
previous=''
for i in 0 1 2 3 4 5 6; do
    sample=$(timeout 1s systemctl --no-pager --no-ask-password show \\
        -p LoadState -p ActiveState -p SubState -p MainPID -p NRestarts xray.service) || exit 39
    identity=$(printf '%s\\n' "$sample" | awk -F= '
        NF != 2 || $1 !~ /^(LoadState|ActiveState|SubState|MainPID|NRestarts)$/ || seen[$1]++ { bad=1; next }
        { value[$1]=$2 }
        END {
            if (bad || NR!=5) exit 41
            pid=value["MainPID"]; count=value["NRestarts"]
            if (pid !~ /^(0|[1-9][0-9]*)$/ || length(pid)>10 || pid+0>2147483647 ||
                count !~ /^(0|[1-9][0-9]*)$/ || length(count)>10 || count+0>4294967295) exit 41
            if (value["LoadState"]!="loaded" || value["ActiveState"]!="active" ||
                value["SubState"]!="running" || pid=="0") exit 40
            printf "%s:%s", pid, count
        }') || exit "$?"
    if [[ -n "$previous" ]]; then
        [[ "$identity" == *:"\${previous#*:}" ]] || exit 42
        [[ "$identity" == "$previous" ]] || exit 43
    fi
    previous="$identity"
    if [[ "$i" != 6 ]]; then sleep 1 || exit 39; fi
done
`;
const quiet = 'export LC_ALL=C; exec >/dev/null 2>&1';
const verifyCommand = bash(`${quiet}
${stableWindow}`);
const restartCommand = bash(`${quiet}
timeout 4s systemctl --no-pager --no-ask-password enable xray.service || exit 37
timeout 25s systemctl --no-pager --no-ask-password restart xray.service || exit 38
${stableWindow}`);

const protectedRestartScript = `${quiet}
timeout 4s systemctl --no-pager --no-ask-password enable xray.service || exit 37
systemctl --no-pager --no-ask-password restart xray.service || exit 38
${stableWindow}`;
// systemd versions without --expand-environment=no still expand $ in ExecStart
// arguments. Transport the literal stock check script without that expansion.
const protectedRestartArg = Buffer.from(protectedRestartScript, 'ascii').toString('base64');
function protectedReadCommand(mode, ...args) {
    return bash(`exec 2>/dev/null; export LC_ALL=C; umask 077; exec ${mainArgs(mode, ...args)}`);
}

async function admitProtectedMain(exec, exitOnly) {
    const fallback = 'Не удалось проверить допуск защищённого Setup на узле.';
    const output = await checkedProtectedExec(exec, protectedReadCommand('admit', exitOnly ? '1' : '0'), fallback);
    if (output !== 'protected\n' && output !== 'absent\n') throw new XraySetupError(fallback);
}

// Json is generated locally by configGenerator, not accepted as a raw upload.
// Refuse invalid canonical fields before authorizing any Setup side effect. The
// host still validates both complete inputs independently before publication.
function validateProtectedCandidate(raw, { inbounds }) {
    const canonical = new Set('inbounds tag protocol settings clients id email flow'.split(' '));
    const validText = v => v.isWellFormed() && !v.includes('\ufffd');
    const check = value => {
        if (typeof value === 'string' && !validText(value)) throw new TypeError();
        if (!value || typeof value !== 'object') return;
        const seen = new Set();
        for (const [key, child] of Object.entries(value)) {
            const folded = key.toLowerCase();
            if (!validText(key) || seen.has(folded) || canonical.has(folded) && key !== folded) throw new TypeError();
            seen.add(folded);
            check(child);
        }
    };
    try {
        if (Buffer.byteLength(raw) > (32 << 20)) throw new TypeError();
        const doc = JSON.parse(raw);
        check(doc);
        const tags = doc.inbounds.map(row => row.tag).filter(tag => tag !== undefined);
        if (new Set(tags).size !== tags.length || inbounds.some(({ tag }) => !doc.inbounds.some(row =>
            row.tag === tag && row.protocol === 'vless' && Array.isArray(row.settings?.clients)))) throw new TypeError();
    } catch {
        throw new XraySetupError('Защищённый Setup: неоднозначная или некорректная конфигурация Xray. MAIN не записан.');
    }
}

async function verifyProtectedMain(exec, receipt) {
    const verifyExec = async (cmd, opts) => {
        const result = await exec(cmd, opts);
        return result.code === 67 ? result : { ...result, code: 61 };
    };
    await checkedProtectedExec(verifyExec, protectedReadCommand('verify', receipt.digest, ...receipt.xray), protectedErrors.get(61));
}

async function prestartProtectedAgent(exec, receipt) {
    await checkedProtectedExec(exec, protectedReadCommand('agent-prestart', receipt.digest, ...receipt.xray), protectedErrors.get(69), { usePhaseCodes: false });
}

async function configureProtectedAgent(exec, digest, json) {
    await checkedProtectedExec(exec, protectedReadCommand('agent-config', digest), 'Не удалось обновить конфигурацию защищённого cc-agent.', { stdin: json });
}

function applyMainCommand(gid, size, expected, restart, plan) {
    return bash(`
exec 2>/dev/null
export LC_ALL=C
umask 077
exec systemd-run --quiet --wait --pipe --collect --unit=celerity-setup-main.service --service-type=exec \\
    ${mainArgs('apply', expected, gid, size, restart ? '1' : '0', restart ? protectedRestartArg : '', Buffer.from(JSON.stringify(plan)).toString('base64'))}
`);
}

function confirmedMainNameCollision(result) {
    if (result?.code !== 71 || result.success !== false) return null;
    // No publication marks, stderr, or extra output can accompany a refusal.
    const reply = typeof result.output === 'string' && /^XRAY_MAIN_NAME_COLLISION=([ -~]+)\n(?![\s\S])/.exec(result.output)?.[1];
    if (!reply) return null;
    try {
        const names = JSON.parse(reply);
        if (Array.isArray(names) && names.length === 2 && names.every(name => typeof name === 'string' && name && name.isWellFormed())
            && xrayUserKey(names[0]) === xrayUserKey(names[1])) return names;
    } catch { /* Malformed replies cannot prove a pre-write refusal. */ }
    return null;
}

async function applyMain(exec, gid, config, expected, restart, plan, retain) {
    const unknown = 'Не получен итог защищённой записи MAIN. Проверьте её состояние на узле: cc-agent мог остаться остановленным. Не повторяйте Setup вслепую.';
    let result;
    try {
        result = await exec(applyMainCommand(gid, Buffer.byteLength(config), expected, restart, plan), { stdin: config, timeoutMs: 0 });
    } catch {
        retain();
        throw new XraySetupError(unknown);
    }
    const collision = confirmedMainNameCollision(result);
    if (collision) return { written: false, restarted: false, collision,
        error: `Конфликт имён клиентов Xray: ${collision.map(name => JSON.stringify(name)).join(' и ')}. MAIN не записан.` };
    const status = Number.isInteger(result?.code) && result.success === (result.code === 0) && typeof result.output === 'string';
    const marks = status && /^(XRAY_MAIN_PUBLISHED=1\n)(XRAY_MAIN_RESTARTED=1\n)?(?:XRAY_MAIN_SHA256=([a-f0-9]{64})\nXRAY_MAIN_XRAY=(active|inactive|failed):(0|[1-9][0-9]*):([a-f0-9]{32}|)\n)?(?![\s\S])/.exec(result.output);
    const preMain = status && result.output === '' && ![48, 52, 54, 60, 61, 67, 69].includes(result.code) && protectedErrors.has(result.code);
    const written = marks ? true : preMain ? false : null;
    const restarted = marks ? Boolean(marks[2]) : preMain ? false : null;
    const receipt = marks?.[3] && { digest: marks[3], xray: marks.slice(4, 7) };
    const complete = status && result.success && written && restarted === restart && receipt;
    // A terminal users-file error is a confirmed refusal of MAIN even if the
    // users file itself is unknown. A lost or contradictory reply is not.
    if (!complete && (!preMain || [62, 68].includes(result.code))) retain();
    const knownError = status && (preMain || marks && [52, 54, 60, 61, 67].includes(result.code)
        || result.output === '' && result.code === 48) && protectedErrors.get(result.code);
    return { written, restarted, receipt, error: complete ? null : knownError || unknown };
}

module.exports = {
    checkedProtectedExec, protectedSeedBridgeMainCommand, captureConfig, captureConfigCommand, applyMain, applyMainCommand,
    confirmedMainNameCollision, admitProtectedMain, validateProtectedCandidate, verifyProtectedMain, prestartProtectedAgent, configureProtectedAgent,
    XraySetupError, CONFIG_PATH, bash, quote, checkedExec, seedBridgeMainCommand, prepareAccessCommand, writeConfigCommand,
    selfSignedCommand, tlsFileHelpers, restartCommand, verifyCommand,
};
