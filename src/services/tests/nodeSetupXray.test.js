'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { deflateSync, inflateSync } = require('node:zlib');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const { test } = require('node:test');
const { classicWriterFixture, unlinkedSetupCard } = require('./helpers/setupClassicFixture');
const { setupTransport } = require('./helpers/setupTransportFixture');
const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');
const { classicQuery } = require('./helpers/setupIdentityFixture');
const HyUser = require('../../models/hyUserModel');

const secret = 'fixture-secret-not-for-logs';
const configBytes = JSON.stringify({ privateKey: secret, padding: 'ж'.repeat(80000) });
const configPath = '/usr/local/etc/xray/config.json';
const unitPath = '/etc/systemd/system/xray.service';
const baseUnit = '[Service]\nUser=nobody\nGroup=custom\nExecStart=/usr/local/bin/xray run -config ' + configPath + '\n';
const stockSingleConfig = '[Service]\nExecStart=\nExecStart=/usr/local/bin/xray run -config ' + configPath + '\n';
const accessDrop = '90-celerity-config-access.conf';
const logsDrop = '90-celerity-logs-directory.conf';
const mode = file => fs.statSync(file).mode & 0o7777;

// Real setup entry point and SSH/SFTP on loopback. Shell mutations run in a
// temp tree with fixture systemd, NSS and (except the optional DAC test) ownership.
async function fixture(t, options = {}) {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'xray-setup-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const at = name => path.join(root, name);
    const dir = at('/usr/local/etc/xray');
    const units = at('/etc/systemd/system');
    const unit = at(unitPath);
    const conf = at(configPath);
    const dropdir = `${unit}.d`;
    const journal = at('calls');
    fs.mkdirSync(dir, { recursive: true });
    fs.chmodSync(path.dirname(dir), 0o755);
    fs.chmodSync(dir, 0o750);
    fs.mkdirSync(dropdir, { recursive: true });
    // Match system unit-directory permissions independently of the runner's umask.
    fs.chmodSync(units, 0o755);
    fs.chmodSync(dropdir, 0o755);
    const adminDropIn = path.join(dropdir, '10-admin.conf');
    fs.writeFileSync(adminDropIn, '# fixture admin override\n[Service]\nUser=nobody\nGroup=custom\n');
    if (!options.noUnit) fs.writeFileSync(unit, baseUnit);
    if (options.stock) fs.writeFileSync(path.join(dropdir, '10-donot_touch_single_conf.conf'), stockSingleConfig);
    fs.writeFileSync(path.join(dir, 'unrelated'), 'unchanged', { mode: 0o600 });
    fs.writeFileSync(journal, '');
    const bin = at('bin');
    fs.mkdirSync(bin);
    const writeTool = (name, body, tools = bin) => fs.writeFileSync(path.join(tools, name), '#!/bin/bash\nset -eu\n' + body, { mode: 0o755 });
    writeTool('getent', `
case "$*" in
    'group xray') [[ "$FIXTURE_NO_XRAY" == 0 ]] || exit 2; echo 'xray:x:401:' ;;
    'hosts node.invalid') echo '192.0.2.5 node.invalid' ;;
    'group custom'|'group 402') echo 'custom:x:402:' ;;
    'passwd nobody') echo 'nobody:x:65534:402::/:/usr/sbin/nologin' ;;
    *) exit 2 ;;
esac`);
    // The prescribed unshare maps one UID/GID. Record the selected numeric GID
    // then perform the actual operation on the mapped GID; modes remain real.
    writeTool('chgrp', `
[[ "$1" == -- ]] && shift
printf 'chgrp %s\\n' "$1" >> "$FIXTURE_CALLS"
if [[ "$2" == "$FIXTURE_DIR" ]]; then echo "$1" > "$FIXTURE_DIR_GID"; fi
if [[ "$2" == "$FIXTURE_DIR/config.json" ]]; then echo "$1" > "$FIXTURE_CONFIG_GID"; fi
group="${options.protectedFixture ? '$1' : '$(id -g)'}"
shift
exec /usr/bin/chgrp -- "$group" "$@"`);
    writeTool('stat', `
if [[ "$*" == "-c %g:%a -- $FIXTURE_DIR" ]]; then
    printf '%s:%s\\n' "$(cat "$FIXTURE_DIR_GID")" "$(/usr/bin/stat -c %a -- "$FIXTURE_DIR")"
elif [[ "$*" == "-c %u:%h:%g:%a -- $FIXTURE_DIR/config.json" ]]; then
    printf '%s:%s:%s\\n' "0:$(/usr/bin/stat -c %h -- "$FIXTURE_DIR/config.json")" "$(cat "$FIXTURE_CONFIG_GID")" "$(/usr/bin/stat -c %a -- "$FIXTURE_DIR/config.json")"
elif [[ "$2" == '%u:%a' || "$2" == '%u:%a:%h' ]]; then
    [[ "$(/usr/bin/stat -c %u -- "$4")" == "$(id -u)" ]]
    exec /usr/bin/stat -c "0:\${2#%u:}" -- "$4"
else exec /usr/bin/stat "$@"; fi`);
    writeTool('chown', `
[[ "$1" == -- ]] && shift
printf 'chown %s\\n' "$1" >> "$FIXTURE_CALLS"
shift
exec /usr/bin/chown -- "$(id -u):$(id -g)" "$@"`);
    writeTool('setpriv', `
echo access-check >> "$FIXTURE_CALLS"
[[ "$FIXTURE_MODE" != access-denied ]]
gid=401; if [[ "$FIXTURE_NO_XRAY" == 1 ]]; then gid=402; fi
[[ "$1 $2 $3 $4 $5 $6 $7" == "--reuid 65534 --regid 402 --groups $gid --" ]]
[[ "$(<"$FIXTURE_DIR_GID")" == "$gid" && "$(/usr/bin/stat -c %a -- "$FIXTURE_DIR")" == 750 ]]
if [[ -e "$FIXTURE_DIR/config.json" ]]; then
    [[ "$(<"$FIXTURE_CONFIG_GID")" == "$gid" ]];
    (( (8#$(/usr/bin/stat -c %a -- "$FIXTURE_DIR/config.json") & 0040) != 0 ))
fi`);
    if (options.protectedFixture) {
        if (!options.freshBridgeInstaller) writeTool('xray', 'echo fixture');
        writeTool('systemd-run', `
[[ "$1 $2 $3 $4 $5 $6" == '--quiet --wait --pipe --collect --unit=celerity-setup-main.service --service-type=exec' ]]
shift 6
export FIXTURE_PROTECTED_APPLY=1
exec /usr/bin/python3 -IB -c 'import subprocess,sys; sys.exit(subprocess.Popen(sys.argv[1:], start_new_session=True).wait())' "$@"`);
        writeTool('journalctl', 'echo unexpected-journal-read >> "$FIXTURE_CALLS"; exit 99');
    }
    if (options.realDac) {
        for (const tool of ['chgrp', 'stat', 'chown', 'setpriv']) fs.unlinkSync(path.join(bin, tool));
        fs.chmodSync(root, 0o711);
        fs.chownSync(dir, 0, 401);
    }
    writeTool('sleep', `printf 'sleep %s\\n' "$*" >> "$FIXTURE_CALLS"`);
    writeTool('systemctl', `
while [[ "$1" == --* ]]; do shift; done
printf '%s\\n' "$1" >> "$FIXTURE_CALLS"
case "$1" in
    daemon-reload|enable) exit 0 ;;
    stop)
        [[ "$*" == 'stop --job-mode=fail cc-agent.service' || "$*" == 'stop --job-mode=replace cc-agent.service' ]]
        /usr/bin/flock -nx "$(dirname "$FIXTURE_UNIT")" /bin/true
        [[ "$FIXTURE_MODE" != stop-fails ]] || exit 1
        if [[ "$FIXTURE_MODE" == stop-drain-fails ]]; then
            echo failed > "$FIXTURE_AGENT_STATE"
            exit 1
        else
            echo inactive > "$FIXTURE_AGENT_STATE"
        fi
        if [[ "$FIXTURE_MODE" == xray-stops-on-stop ]]; then echo inactive > "$FIXTURE_XRAY_STATE"; fi ;;
    start)
        [[ "$*" == 'start --job-mode=fail cc-agent.service' ]]
        /usr/bin/flock -nx "$(dirname "$FIXTURE_UNIT")" /bin/true
        [[ "$FIXTURE_MODE" != start-fails ]] || exit 1
        if [[ -n "\${FIXTURE_FLUSH_TEST:-}" ]]; then
            "$FIXTURE_FLUSH_TEST" -test.run '^TestProtectedMainSetupFirstFlush$' -test.timeout=8s >/dev/null
            echo first-flush >> "$FIXTURE_CALLS"
        fi
        echo active > "$FIXTURE_AGENT_STATE"
        if [[ "$FIXTURE_MODE" == xray-stops-on-start ]]; then echo inactive > "$FIXTURE_XRAY_STATE"; fi ;;
    restart)
        if [[ "$*" == 'restart cc-agent.service' ]]; then
            if [[ -n "\${FIXTURE_FLUSH_TEST:-}" ]]; then
                "$FIXTURE_FLUSH_TEST" -test.run '^TestProtectedMainSetupFirstFlush$' -test.timeout=8s >/dev/null
                echo first-flush >> "$FIXTURE_CALLS"
            fi
            echo active > "$FIXTURE_AGENT_STATE"
            echo agent-restart >> "$FIXTURE_CALLS"
            if [[ "$FIXTURE_MODE" == xray-stops-on-agent-restart ]]; then echo inactive > "$FIXTURE_XRAY_STATE"; fi
            exit 0
        fi
        [[ "$FIXTURE_MODE" != restart-fails ]] || { echo '${secret}' >&2; exit 1; }
        if [[ "\${FIXTURE_PROTECTED_APPLY:-0}" == 1 ]]; then
            if /usr/bin/flock -nx "$(dirname "$FIXTURE_UNIT")" /bin/true; then exit 98; else [[ "$?" == 1 ]]; fi
            [[ "$(<"$FIXTURE_AGENT_STATE")" != active ]]
            echo exclusive-at-restart >> "$FIXTURE_CALLS"
            echo restarted > "$FIXTURE_XRAY_STATE"
        fi
        [[ "$(stat -c %a "$FIXTURE_DIR")" == 750 && "$(stat -c %a "$FIXTURE_DIR/config.json")" == 640 ]]
        if [[ "$FIXTURE_NO_XRAY" == 0 ]]; then
            [[ "$(cat "$FIXTURE_DIR_GID")" == 401 ]]
            grep -qs '^SupplementaryGroups=xray$' "$FIXTURE_UNIT".d/*
        else [[ "$(cat "$FIXTURE_DIR_GID")" == 402 ]]; fi ;;
    show)
        args="$*"
        if [[ "$args" == *cc-agent.service* ]]; then
            agent_state=$(<"$FIXTURE_AGENT_STATE")
            if [[ "$args" == *--value* ]]; then
                if [[ "$agent_state" == absent ]]; then echo not-found; exit 1; else echo loaded; exit 0; fi
            fi
            if [[ "$args" == *-pPropagatesStopTo* ]]; then
                echo LoadState=loaded
                echo "ExecStart={ path=$FIXTURE_AGENT_BIN ; argv[]=$FIXTURE_AGENT_BIN ; ignore_errors=no ; start_time=n/a }"
                echo Conflicts=shutdown.target
                if [[ "$FIXTURE_MODE" == xray-stop-propagation ]]; then echo PropagatesStopTo=xray.service; fi
                exit 0
            fi
            if [[ "$args" == *NeedDaemonReload* ]]; then
                echo "ExecStart={ path=$FIXTURE_AGENT_BIN ; argv[]=$FIXTURE_AGENT_BIN ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
                echo NeedDaemonReload=no
                printf 'User=\\nGroup=\\nDynamicUser=no\\n'
                echo "Environment=$FIXTURE_AGENT_ENV"
                if [[ -n "$FIXTURE_AGENT_ENVFILES" ]]; then echo "EnvironmentFiles=$FIXTURE_AGENT_ENVFILES"; fi
                exit 0
            fi
            case "$agent_state" in
                absent) load=not-found state=inactive sub=dead pid=0 result='' code=0 status=0 invocation='' ;;
                active) load=loaded state=active sub=running pid=99 result=success code=0 status=0 invocation=11111111111111111111111111111111 ;;
                inactive) load=loaded state=inactive sub=dead pid=0 result=success code=1 status=0 invocation='' ;;
                failed) load=loaded state=failed sub=failed pid=0 result=exit-code code=1 status=1 invocation='' ;;
                activating) load=loaded state=activating sub=start pid=99 result=success code=0 status=0 invocation=11111111111111111111111111111111 ;;
                *) exit 97 ;;
            esac
            printf 'LoadState=%s\\nActiveState=%s\\nSubState=%s\\nMainPID=%s\\nJob=0\\nControlGroup=\\nInvocationID=%s\\nResult=%s\\nExecMainCode=%s\\nExecMainStatus=%s\\n' \\
                "$load" "$state" "$sub" "$pid" "$invocation" "$result" "$code" "$status"
            [[ "$load" == loaded ]]
        elif [[ "$args" == *ExecCondition* ]]; then
            hook=''; if [[ "$FIXTURE_MODE" == hook ]]; then hook=fixture-locking-hook; fi
            load=loaded; if [[ ! -f "$FIXTURE_UNIT" ]]; then load=not-found; fi
            printf 'LoadState=%s\\nNeedDaemonReload=no\\nExecCondition=\\nExecStartPre=%s\\nExecStartPost=\\nExecStop=\\nExecStopPost=\\n' "$load" "$hook"
            [[ "$load" == loaded ]]
        elif [[ "$args" == *-pBindReadOnlyPaths* ]]; then
            load=loaded; if [[ ! -f "$FIXTURE_UNIT" ]]; then load=not-found; fi
            echo "LoadState=$load"
            printf 'RootDirectory=\\nRootImage=\\nBindPaths=\\nTemporaryFileSystem=\\nInaccessiblePaths=\\n'
            if [[ "$FIXTURE_MODE" == xray-bind-property ]]; then echo BindReadOnlyPaths=/fixture; else echo BindReadOnlyPaths=; fi
            [[ "$load" == loaded ]]
        elif [[ "$args" == *-pInvocationID* ]]; then
            case "$(<"$FIXTURE_XRAY_STATE")" in
                active) state=active pid=122 inv=22222222222222222222222222222222 ;;
                restarted) state=active pid=123 inv=33333333333333333333333333333333 ;;
                inactive) state=inactive pid=0 inv= ;;
                *) exit 96 ;;
            esac
            load=loaded; if [[ ! -f "$FIXTURE_UNIT" ]]; then load=not-found; fi
            printf 'LoadState=%s\\nActiveState=%s\\nMainPID=%s\\nInvocationID=%s\\n' "$load" "$state" "$pid" "$inv"
            [[ "$load" == loaded ]]
        elif [[ "$args" == *-pJob* ]]; then
            if [[ "$FIXTURE_MODE" == pending-xray-job ]]; then printf 'LoadState=loaded\\nJob=3 /job/3\\n';
            else printf 'LoadState=loaded\\nJob=\\n'; fi
        elif [[ "$args" == *NRestarts* ]]; then
            n=$(grep -c '^sample$' "$FIXTURE_CALLS" || :)
            echo sample >> "$FIXTURE_CALLS"
            if [[ "\${FIXTURE_PROTECTED_APPLY:-0}" == 1 ]]; then
                if /usr/bin/flock -nx "$(dirname "$FIXTURE_UNIT")" /bin/true; then exit 98; else [[ "$?" == 1 ]]; fi
            fi
            [[ "$FIXTURE_MODE" != unavailable ]] || { echo '${secret}' >&2; exit 1; }
            counter=7 pid=122 state=active sub=running load=loaded
            case "$FIXTURE_MODE" in
                inactive) state=failed; sub=failed ;;
                exited) sub=exited ;;
                no-pid) pid=0 ;;
                not-loaded) load=not-found ;;
                loop) [[ "$n" -lt 6 ]] || counter=8 ;;
                late-loop) [[ "$n" -lt 9 ]] || counter=8 ;;
                counter-decreases) [[ "$n" == 0 ]] || counter=0 ;;
                pid-change) [[ "$n" == 0 ]] || pid=123 ;;
                bad-counter) counter='7broken' ;;
                overflow) counter=4294967296 ;;
                duplicate) echo NRestarts=7 ;;
                empty-counter) counter='' ;;
                missing-counter) ;;
            esac
            printf 'MainPID=%s\\nSubState=%s\\nLoadState=%s\\nActiveState=%s\\n' "$pid" "$sub" "$load" "$state"
            if [[ "$FIXTURE_MODE" != missing-counter ]]; then printf 'NRestarts=%s\\n' "$counter"; fi
        elif [[ "$args" == *LoadState* ]]; then
            if [[ -f "$FIXTURE_UNIT" ]]; then echo loaded; else echo not-found; exit 1; fi
        elif [[ "$args" == *ExecStart* ]]; then
            argv=$(grep -sh '^ExecStart=.' "$FIXTURE_UNIT" "$FIXTURE_UNIT".d/*.conf | tail -n 1)
            argv="\${argv#ExecStart=}"
            canonical=/usr/local/etc/xray/config.json
            argv="\${argv/" $canonical"/" $FIXTURE_CONFIG_ARG"}"
            echo "{ path=/usr/local/bin/xray ; argv[]=$argv ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
        elif [[ "$args" == *DropInPaths* ]]; then
            printf '%s ' "$FIXTURE_UNIT".d/*.conf
        elif [[ "$args" == *LogsDirectory* ]]; then
            printf 'other-app'
            if [[ "$FIXTURE_MODE" != later-logs-reset ]] && grep -qs '^LogsDirectory=xray$' "$FIXTURE_UNIT" "$FIXTURE_UNIT".d/*.conf; then printf ' xray'; fi
            printf '\\n'
        elif [[ "$args" == *DynamicUser* ]]; then echo no
        elif [[ "$args" == *SupplementaryGroups* ]]; then
            printf audit
            if [[ "$FIXTURE_MODE" != later-reset ]] && grep -qs '^SupplementaryGroups=xray$' "$FIXTURE_UNIT".d/*; then printf ' xray'; fi
            printf '\\n'
        elif [[ "$args" == *User* ]]; then echo nobody
        elif [[ "$args" == *Group* ]]; then echo custom
        else exit 1
        fi ;;
    reload) exit 0 ;;
    status|is-active) echo '${secret}'; exit 0 ;;  # legacy bug: final command masks restart failure
    *) exit 99 ;;
esac`);
    if (!options.protectedFixture) writeTool('journalctl', `echo '${secret}'; exit 0`);
    const home = at('home');
    fs.mkdirSync(path.join(home, '.acme.sh', 'node.invalid_ecc'), { recursive: true });
    fs.writeFileSync(path.join(home, '.acme.sh', 'node.invalid_ecc', 'node.invalid.cer'), 'fixture');
    writeTool('ss', 'exit 0');
    writeTool('crontab', 'exit 0');
    for (const denied of ['curl', 'apt-get', 'yum', 'apk']) writeTool(denied, 'exit 99');
    fs.writeFileSync(path.join(home, '.acme.sh', 'acme.sh'), `#!/bin/bash
set -eu
if [[ "$1" == --set-default-ca ]]; then exit 0; fi
[[ "$1" == --install-cert ]] || exit 99
while (( $# )); do
    case "$1" in
        --key-file|--fullchain-file) printf '%s' '${secret}' > "$2"; shift ;;
        --reloadcmd) printf '%s' "$2" > "$HOME/acme-renewal"; /bin/sh -c "$2"; shift ;;
    esac
    shift
done`, { mode: 0o755 });
    const env = { HOME: home, PATH: `${bin}:/usr/bin:/bin`, LC_ALL: 'C', FIXTURE_CALLS: journal, FIXTURE_UNIT: unit,
        FIXTURE_DIR: dir, FIXTURE_DIR_GID: at('gid'), FIXTURE_CONFIG_ARG: options.configArg || conf,
        FIXTURE_CONFIG_GID: at('config-gid'),
        FIXTURE_NO_XRAY: options.noXray ? '1' : '0', FIXTURE_MODE: options.scenario || 'normal' };
    const installerStages = ['core-xray-fetch-installer', 'core-xray-run-installer'];
    const installerFile = at('xray-install.sh');
    if (options.nativeInstaller) {
        env.FIXTURE_INSTALLER = installerFile;
        env.FIXTURE_RELEASES = root;
        const waitFor = code => `
for i in {1..150}; do
    [[ ! -f "$FIXTURE_RELEASES/${code}" ]] || break
    /usr/bin/sleep 0.02
done
[[ -f "$FIXTURE_RELEASES/${code}" ]]
`;
        writeTool('curl', `
[[ "$*" == "-L https://github.com/XTLS/Xray-install/raw/main/install-release.sh -o $FIXTURE_INSTALLER" ]]
${waitFor(installerStages[0])}
cat > "$FIXTURE_INSTALLER" <<'FIXTURE'
#!/bin/bash
set -eu
[[ "$*" == install ]]
${waitFor(installerStages[1])}
printf '#!/bin/bash\\necho "Xray 26.11.9 (fixture)"\\n' > "$FIXTURE_RELEASES/bin/xray"
chmod +x "$FIXTURE_RELEASES/bin/xray"
FIXTURE`);
        if (options.nativeInstaller === 'existing') {
            writeTool('xray', 'echo "Xray 26.11.9 (fixture)"');
            writeTool('curl', 'printf "unexpected-installer-download\\n" >> "$FIXTURE_CALLS"; exit 99');
        }
        writeTool('modprobe', 'exit 1'); // Never reach sysctl or module-persistence writes.
        writeTool('sysctl', 'exit 99');
        for (const tool of ['bash', 'cat', 'grep', 'cut', 'uname', 'chmod', 'rm', 'head', 'mkdir']) {
            fs.symlinkSync(`/usr/bin/${tool}`, path.join(bin, tool));
        }
    }
    env.FIXTURE_AGENT_STATE = at('agent-state');
    fs.writeFileSync(env.FIXTURE_AGENT_STATE, options.agentState || (options.installedAgent ? 'active' : 'absent'));
    fs.writeFileSync(env.FIXTURE_CONFIG_GID, '0\n');
    fs.writeFileSync(env.FIXTURE_DIR_GID, options.dirGid || '0');
    const logs = [];
    const translate = cmd => cmd.replaceAll('/usr/local/etc/xray', dir)
        .replaceAll('/etc/systemd/system', units);
    const id = 'a'.repeat(24);
    const locks = options.protectedFixture ? new Map() : classicWriterFixture(t);
    if (options.protectedFixture) {
        const { mock } = t;
        const { isRebuildEnabled } = require('../rebuildMode');
        const previous = process.env.C3_REBUILD_ENABLED;
        process.env.C3_REBUILD_ENABLED = 'true';
        t.after(() => {
            if (previous === undefined) delete process.env.C3_REBUILD_ENABLED;
            else process.env.C3_REBUILD_ENABLED = previous;
        });
        // This suite exercises SSH and the publisher, not the DB lock store.
        const fence = {
            async verify() { this.assertHeld(); },
            assertHeld() {
                assert.equal(isRebuildEnabled(), true);
            },
            async beforeSetupEffects() { locks.set(id, { remoteUncertain: true }); },
            retain() { locks.set(id, { remoteUncertain: true, retained: true }); },
        };
        mock.method(require('../rebuildRelayRoleGuard'), options.borrowOnly ? 'borrowPinnedSetupWriter' : 'nodeSetupIdentityFence', row => {
            assert.equal(row._id, id);
            return fence;
        });
    }
    const agentConfig = at('/etc/cc-agent/config.json');
    const agentUnit = at('/etc/systemd/system/cc-agent.service');
    const agentBin = at('cc-agent');
    const dataDir = at('/var/lib/cc-agent');
    const storedUsers = path.join(dataDir, 'users.json');
    const cgroup = at('/sys/fs/cgroup');
    const proc = at('/proc');
    const xrayBin = at('xray-binary');
    if (options.protectedFixture) {
        env.FIXTURE_XRAY_STATE = at('xray-state');
        fs.writeFileSync(env.FIXTURE_XRAY_STATE, options.noUnit || options.xrayInactive ? 'inactive' : 'active');
        fs.writeFileSync(xrayBin, 'fixture', { mode: 0o755 });
        for (const pid of [122, 123]) {
            const p = path.join(proc, String(pid));
            fs.mkdirSync(p, { recursive: true });
            const substituted = pid === (options.scenario === 'xray-root-before' ? 122 : options.scenario === 'xray-root-after' ? 123 : 0);
            if (substituted) {
                const shadow = path.join(p, 'root', conf);
                fs.mkdirSync(path.dirname(shadow), { recursive: true });
                fs.writeFileSync(shadow, JSON.stringify(saImage('shadow-route')));
            } else fs.symlinkSync('/', path.join(p, 'root'));
            fs.symlinkSync(xrayBin, path.join(p, 'exe'));
            const flag = options.xrayShortConfig ? '-c' : '-config';
            fs.writeFileSync(path.join(p, 'cmdline'), [xrayBin, 'run', flag, conf, ''].join('\0'));
            fs.writeFileSync(path.join(p, 'environ'), pid === 123 && options.xrayConfdir ? `${options.xrayConfdir}=/fixture\0` : '');
        }
        if (options.firstFlush) Object.assign(env, {
            FIXTURE_FLUSH_TEST: process.env.C3_SETUP_FLUSH_TEST,
            C3_SETUP_FIXTURE_MAIN: conf, C3_SETUP_FIXTURE_AGENT_CONFIG: agentConfig,
            C3_SETUP_FIXTURE_USERS_DIR: dataDir, C3_SETUP_FIXTURE_G: units,
        });
        fs.mkdirSync(path.join(cgroup, 'system.slice'), { recursive: true });
        env.FIXTURE_AGENT_BIN = agentBin;
        env.FIXTURE_AGENT_ENV = options.agentEnv ?? 'C3_MAIN_WRITER_PROTECTED=1';
        env.FIXTURE_AGENT_ENVFILES = options.agentEnvFiles ?? '';
        if (options.installedAgent) {
            fs.mkdirSync(path.dirname(agentConfig), { recursive: true });
            fs.mkdirSync(path.join(proc, '99'), { recursive: true });
            fs.mkdirSync(dataDir, { recursive: true });
            if (options.stockAgent) fs.copyFileSync(process.env.C3_STOCK_AGENT, agentBin);
            else if ((options.firstFlush || options.nativeProtocol) && process.env.C3_PROTECTED_AGENT) {
                fs.copyFileSync(process.env.C3_PROTECTED_AGENT, agentBin);
            }
            else fs.writeFileSync(agentBin, '#!/bin/bash\nprintf "c3-main-writer 1\\n"\n');
            fs.chmodSync(agentBin, 0o755);
            fs.writeFileSync(agentUnit, '[Service]\nExecStart=/usr/local/bin/cc-agent\n');
            fs.symlinkSync(options.staleProcess ? process.env.C3_STOCK_AGENT || '/usr/bin/sleep' : agentBin, path.join(proc, '99', 'exe'));
            fs.writeFileSync(path.join(proc, '99', 'environ'), `${env.FIXTURE_AGENT_ENV}\0`);
            if (options.agentShadow) {
                const rootView = path.join(proc, '99', 'root');
                for (const file of [conf, units, agentConfig, dataDir]) {
                    const visible = path.join(rootView, file);
                    fs.mkdirSync(path.dirname(visible), { recursive: true });
                    if (file === units) fs.mkdirSync(visible);
                    else fs.symlinkSync(file, visible);
                }
            } else fs.symlinkSync('/', path.join(proc, '99', 'root'));
            const config = { token: 'fixture', data_dir: '/var/lib/cc-agent', inbound_tag: 'managed', inbounds: [{ tag: 'managed', flow: '' }], ...(options.agentConfig || {}) };
            putMain(agentConfig, config);
            if (options.users !== undefined) putMain(storedUsers, options.users);
        }
    }
    const translateProtected = cmd => {
        if (!options.protectedFixture) return cmd;
        return cmd.replace(/(sys\.argv\.pop\(1\),validate=True\)\)\)[^A-Za-z0-9]*)([A-Za-z0-9+/=]+)/,
            (_, entry, payload) => {
                let program = inflateSync(Buffer.from(payload, 'base64')).toString();
                program = program.replaceAll('/usr/local/bin/cc-agent', agentBin)
                    .replaceAll('/etc/cc-agent', path.dirname(agentConfig)).replaceAll('/var/lib/cc-agent', dataDir)
                    .replaceAll('/sys/fs/cgroup', cgroup).replace("agent_proc = '/proc/'", `agent_proc = '${proc}/'`)
                    .replace("xray_exe = '/usr/local/bin/xray'", `xray_exe = '${xrayBin}'`);
                if (cmd.includes('--unit=celerity-setup-main.service') && options.protectedFault) {
                    const [line, injected] = options.protectedFault;
                    assert.equal(program.split(line).length, 2, 'exactly one native fault boundary');
                    program = program.replace(line, line + injected);
                }
                return entry + deflateSync(program).toString('base64');
            });
    };
    const agentTools = at('agent-tools');
    if (options.nativeAgent) {
        fs.mkdirSync(agentTools);
        const tool = (name, body) => writeTool(name, body, agentTools);
        const asset = '#!/bin/bash\necho cc-agent: v1.2.3\n';
        env.FIXTURE_AGENT_ASSET = at('agent-asset');
        env.FIXTURE_AGENT_SUMS = at('agent-sums');
        env.FIXTURE_AGENT_DIR = path.dirname(agentConfig);
        fs.writeFileSync(env.FIXTURE_AGENT_ASSET, asset);
        const digest = createHash('sha256').update(asset).digest('hex');
        fs.writeFileSync(env.FIXTURE_AGENT_SUMS, `${digest}  cc-agent-linux-amd64\n${digest}  cc-agent-linux-arm64\n`);
        tool('curl', `
while [[ "$1" != https:* ]]; do shift; done
[[ "$2" == -o ]]
case "$1" in
    */cc-agent-linux-amd64|*/cc-agent-linux-arm64) cp "$FIXTURE_AGENT_ASSET" "$3" ;;
    */SHA256SUMS) cp "$FIXTURE_AGENT_SUMS" "$3" ;;
    *) exit 99 ;;
esac`);
        tool('openssl', `
[[ "$1" == req ]]
echo '${secret}' >&2
[[ "$FIXTURE_MODE" != agent-cert-fails ]] || exit 1
printf fixture-key > "$FIXTURE_AGENT_DIR/key.pem"
printf fixture-cert > "$FIXTURE_AGENT_DIR/cert.pem"`);
        // Keep the outer production shell and its status masking; substitute only host tools.
        tool('iptables', 'echo agent-firewall-refused >> "$FIXTURE_CALLS"; exit 1');
        tool('ufw', 'exit 1');
        tool('netfilter-persistent', 'exit 1');
        tool('systemctl', `
case "$*" in
    'daemon-reload'|'enable cc-agent'|'is-active cc-agent') exit 0 ;;
    'restart cc-agent') echo agent-restart >> "$FIXTURE_CALLS"; exit 0 ;;
    *) exit 99 ;;
esac`);
    }
    const files = new Map([[unitPath, { path: unit, mode: 0o644 }]]);
    if (options.withAgent && !options.protectedFixture) {
        // Exercise the online path without loading the selected offline kit.
        t.mock.method(require('../offlineAgentKit'), 'loadSelectedKit', async () => undefined);
        fs.mkdirSync(path.dirname(agentConfig), { recursive: true });
        for (const [target, file, mode] of [
            ['/etc/cc-agent/config.json', agentConfig, 0o600],
            ['/etc/systemd/system/cc-agent.service', agentUnit, 0o644],
        ]) {
            fs.writeFileSync(file, 'previous fixture bytes');
            fs.chmodSync(file, 0o666);
            files.set(target, { path: file, mode });
        }
    }
    let execCount = 0;
    const applyExits = [];
    const commands = [];
    const remote = await setupTransport(t, {
        files,
        beforeEffect() {
            if (options.protectedFixture && execCount === 0) return; // admission command is read-only
            assert.equal(locks.get(id)?.remoteUncertain, true, 'SSH requires the held writer generation');
        },
        spawnCommand(command) {
            execCount++;
            commands.push(command);
            if (options.protectedFixture && execCount === 1) assert.match(command.slice(-160), /admit/);
            assert.equal(command.includes(secret), false, 'secrets must not appear in SSH argv');
            let local = command;
            if (options.hysteriaFixture && command.includes('https://get.hy2.sh/')) {
                local = 'exit 16'; // Stop after init; no real Hysteria installer or TLS is run.
            } else if (options.nativeAgent && ['cc-agent.new', 'openssl req', 'systemctl restart cc-agent'].some(part => command.includes(part))) {
                // All writes of these three commands stay in the fixture tree.
                const script = command.replaceAll('/etc/cc-agent', path.dirname(agentConfig))
                    .replaceAll('/usr/local/bin/cc-agent', agentBin).replaceAll('/tmp/cc-agent-SHA256SUMS.', at('sums.'))
                    .replaceAll('/etc/debian_version', at('no-debian-version')).replaceAll('/etc/iptables', at('iptables'));
                return { child: spawn('/bin/bash', ['-c', script], { env: { ...env, PATH: `${agentTools}:${env.PATH}` }, cwd: root }) };
            } else if (options.withAgent && (command.includes('cc-agent.new') || command === 'mkdir -p /etc/cc-agent /var/lib/cc-agent')) {
                local = ':';
            } else if (options.withAgent && command === 'chmod 600 /etc/cc-agent/config.json') {
                local = `chmod 600 '${agentConfig}'`;
            } else if (options.withAgent && command.includes('systemctl restart cc-agent')) {
                local = "printf 'OK: cc-agent running\\n'";
            } else if (command.includes('Installing Xray-core')) {
                if (options.nativeInstaller) {
                    const script = translate(command).replaceAll('/tmp/xray-install.sh', installerFile);
                    return { child: spawn('/bin/bash', ['-c', script], { env: { ...env, PATH: bin }, cwd: root }) };
                }
                // Exercise the existing SSH output boundary, never the real installer.
                local = 'printf "%s" "$FIXTURE_INSTALL_STDOUT"; printf "%s" "$FIXTURE_INSTALL_STDERR" >&2';
                if (options.freshBridgeInstaller) {
                    // The upstream installer creates {} only when its config directory is absent.
                    local = 'if test ! -d "$FIXTURE_DIR"; then mkdir -m 0750 "$FIXTURE_DIR" && printf "{}\\n" > "$FIXTURE_DIR/config.json" || exit 1; fi';
                }
            } else if (command.includes('Opening firewall ports')) {
                local = ':';
            } else if (!(options.acme && command.includes('--install-cert'))) {
                assert.doesNotMatch(command, /curl |apt-get|github\.com|iptables|modprobe/);
            }
            const apply = command.includes('--unit=celerity-setup-main.service');
            if (apply) assert.ok(options.protectedFixture, 'never invoke the host manager from the fixture');
            if (apply) {
                options.beforeProtectedApply?.(conf, units, env);
                local = 'exec ' + local;
            }
            const child = spawn('/bin/sh', ['-c', translateProtected(translate(local))], { env, cwd: root });
            if (apply) child.once('close', code => applyExits.push(code));
            return { child, transformInput: options.truncate ? chunk => chunk.subarray(0, 1) : undefined };
        },
    });
    const original = Module._load;
    const source = require.resolve('../nodeSetup');
    let card;
    const run = (operation, fields) => {
        card = { _id: id, type: 'xray', ...remote, ...fields };
        return operation(card);
    };
    const Node = unlinkedSetupCard(t, id => card?._id === id ? card : null);
    if (options.protectedFixture) {
        const cardCollection = Node.db.collection;
        t.mock.method(Node.db, 'collection', function (name, ...args) {
            if (name !== 'c3_rebuild_locks') {
                return cardCollection.call(this, name, ...args);
            }
            return { async findOne(filter) {
                assert.equal(filter._id, 'apply');
                assert.ok(Array.isArray(filter.$or), 'ordinary agent-writer admission read');
                return null;
            } };
        });
    }
    if (options.aliases) t.mock.method(Node, 'distinct', () => classicQuery(options.aliases));
    const dbWrites = [], rosterReads = [];
    if (options.protectedFixture) t.mock.method(require('../protectedMainMode'), 'isProtectedMain',
        value => String(value?._id ?? value) === id);
    if (options.protectedFixture) t.mock.method(Node, 'updateOne', async (...args) => {
        dbWrites.push(args);
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    if (options.protectedFixture) t.mock.method(HyUser, 'find', filter => {
        assert.deepEqual(filter, { enabled: true, $or: [{ nodes: id },
            { groups: { $size: 0 }, $or: [{ nodes: { $size: 0 } }, { nodes: { $exists: false } }] }] });
        const checks = [];
        return { select(value) { checks.push(value); return this; }, read(value) { checks.push(value); return this; },
            readConcern(value) { checks.push(value); return this; }, maxTimeMS(value) { checks.push(value); return this; },
            async lean() {
                assert.deepEqual(checks, ['userId xrayUuid', 'primary', 'majority', 5000]);
                const selected = (options.panelUsers ?? []).map(({ id, email }) => ({ userId: email, xrayUuid: id }));
                rosterReads.push(filter);
                options.onRoster?.();
                return selected;
            } };
    });
    if (options.nativeAgent) t.mock.method(Node, 'updateOne', async (query, update) => {
        assert.deepEqual(query, { _id: id });
        assert.deepEqual(update, { $set: { 'xray.agentToken': 'fixture', agentVersion: 'v1.2.3', agentStatus: 'unknown' } });
        return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
    });
    Module._load = function (id, parent, isMain) {
        if (parent?.filename === source) {
            if (id === '../../config') return { PANEL_DOMAIN: 'panel.invalid', ...(options.nativeAgent && { BASE_URL: 'https://panel.invalid' }) };
            if (id === '../utils/logger') return { info: line => logs.push(line), error: line => logs.push(line), debug() {} };
            if (id === '../models/settingsModel') return { async get() { return {}; } };
            if (id === './syncService') return { _getUsersForNode: async () => {
                assert.ok(!options.protectedFixture, 'protected Setup must not use the stock roster');
                return [];
            } };
            if (id === './configGenerator') return {
                generateXrayConfigWithApi: (node, users) => {
                    assert.ok(!options.installOnly, 'exitOnly must not generate config');
                    if (!options.protectedFixture || !options.fromPanel) return options.image ?? configBytes;
                    const image = JSON.parse(options.image);
                    const { buildAgentConfig } = require('../buildAgentConfig');
                    const plan = buildAgentConfig(node, 'fixture', 62080, 61000, false);
                    for (const { tag, flow } of plan.inbounds) {
                        const { settings } = image.inbounds.find(inbound => inbound.tag === tag);
                        settings.clients = [...settings.clients.filter(client => !client.email), ...users.map(user => ({
                            id: user.xrayUuid, email: user.userId, level: 0, ...(flow && { flow }),
                        }))];
                    }
                    return JSON.stringify(image);
                },
                generateXraySystemdService: () => baseUnit + 'LogsDirectory=xray\n',
            };
        }
        return original.call(this, id, parent, isMain);
    };
    delete require.cache[source];
    t.after(() => { Module._load = original; delete require.cache[source]; });
    const setup = require(source);
    return { id, dir, unit, units, conf, dropdir, adminDropIn, logs, home, env, agentConfig, agentUnit, agentBin, storedUsers, dbWrites, rosterReads, locks, commands, applyExits, execCount: () => execCount,
        currentCard: () => card,
        releaseInstaller(code) { if (installerStages.includes(code)) fs.writeFileSync(at(code), ''); },
        calls: () => fs.readFileSync(journal, 'utf8').trim().split('\n'),
        fullSetup: (opts, xray = {}) => run(row => setup.setupXrayNodeWithAgent(row, opts), { port: 8443,
            name: 'fixture', xray: { security: 'none', agentToken: 'fixture', agentTls: Boolean(options.nativeAgent),
                ...(options.protectedFixture && { inboundTag: 'managed' }), ...xray } }),
        runHy: () => run(row => setup.setupNode(row), { type: 'hysteria', name: 'fixture', initScript: options.initScript }),
        run: (opts, xray = { security: 'none', ...(options.protectedFixture && { inboundTag: 'managed' }) }) => run(row => setup.setupXrayNode(row, opts), { name: 'fixture', port: 8443, cascadeRole: options.role,
            domain: options.acme ? 'node.invalid' : undefined, initScript: options.initScript, xray }) };
}

function noSecrets(f, result) {
    assert.equal(JSON.stringify([result, f.logs]).includes(secret), false, 'no config or raw systemd output');
}

test('normal Setup writes a fresh card, narrowing ownership only after checked stdin/rename', async t => {
    const { generateXrayConfigWithApi } = require('../configGenerator');
    const users = [{ userId: 'local-user', xrayUuid: '11111111-1111-4111-8111-111111111111' }];
    const card = { type: 'xray', xray: { security: 'none', transport: 'tcp',
        extraInbounds: [{ inboundTag: 'revoked', port: 7443, security: 'none', transport: 'tcp' }] },
    outbounds: [{ name: 'revoked-proxy', type: 'socks5', addr: '192.0.2.10:1080' }], aclRules: ['revoked-proxy(all)'] };
    const old = generateXrayConfigWithApi(card, users);
    const fresh = generateXrayConfigWithApi({ ...card, xray: { ...card.xray, extraInbounds: [] }, outbounds: [], aclRules: [] }, users);
    const options = { image: old };
    const f = await fixture(t, options);
    const db = require('mongoose').connection.db;
    const other = db.collection.bind(db);
    const writes = [];
    let row = null;
    t.mock.method(db, 'collection', name => name !== 'c3classiccardmainownership' ? other(name) : {
        findOne: async () => structuredClone(row),
        async insertOne(doc) {
            assert.ok(f.locks.get(f.id)?.remoteUncertain);
            row = structuredClone(doc);
            writes.push({ oldOnDisk: fs.existsSync(f.conf), roster: row.roster });
            return { acknowledged: true, insertedId: doc._id };
        },
        async replaceOne(filter, doc) {
            assert.ok(f.locks.get(f.id)?.remoteUncertain);
            assert.deepEqual(filter, { _id: row._id, revision: row.revision });
            row = structuredClone(doc);
            writes.push({ oldOnDisk: fs.readFileSync(f.conf, 'utf8') === old, roster: row.roster });
            return { acknowledged: true, matchedCount: 1, modifiedCount: 1 };
        },
    });
    const run = () => f.run();
    assert.equal((await run()).success, true);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), old);
    const inode = fs.statSync(f.conf).ino;
    options.image = fresh;
    assert.equal((await run()).success, true);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), fresh);
    assert.notEqual(fs.statSync(f.conf).ino, inode);
    assert.deepEqual(writes.map(({ oldOnDisk }) => oldOnDisk), [false, true, true, false]);
    assert.deepEqual(writes.map(({ roster }) => [roster.inbounds.length, roster.outbounds.length, roster.rules.length]),
        [[2, 1, 1], [2, 1, 1], [2, 1, 1], [1, 0, 0]]);
    assert.equal(f.locks.size, 0);
});

test('MAIN drift keeps actual Setup publication across restart failure and distinguishes clients from restored routing', async t => {
    const current = { inbounds: [{ tag: 'managed', protocol: 'vless', settings: { clients: [] } }],
        routing: { rules: [{ type: 'field', inboundTag: ['managed'], outboundTag: 'exit-b' }] } };
    const image = JSON.stringify(current, null, 2) + '\n';
    const oldImage = image.replace('exit-b', 'exit-a');
    const f = await fixture(t, { image, scenario: 'restart-fails', initScript: 'printf setup-init' });
    fs.writeFileSync(f.conf, oldImage, { mode: 0o640 });
    let checkLock = false;
    const { drift, events, rows } = mainDriftWriterFixture(t, { beforeMark(id) {
        if (!checkLock) return;
        assert.equal(f.locks.get(id)?.remoteUncertain, true);
        assert.equal(f.execCount(), 0, 'mark precedes init and external install');
    } });
    const predecessor = await drift.beginMainWrite([f.id], { source: 'fixture' });
    await drift.confirmMainWrite(predecessor, f.id, oldImage);
    let readStarted, deliverOld;
    const readReady = new Promise(resolve => { readStarted = resolve; });
    const late = drift.readMainForDrift(f.id, () => {
        const prior = fs.readFileSync(f.conf, 'utf8');
        readStarted();
        return new Promise(resolve => { deliverOld = () => resolve(prior); });
    });
    await readReady;
    checkLock = true;
    assert.equal((await f.run()).success, false);
    assert.ok(f.calls().includes('restart'));
    assert.equal(fs.readFileSync(f.conf, 'utf8'), image, 'actual shell mv installed the exact stdin');
    assert.deepEqual(events.slice(-2).map(row => row.kind), ['mark', 'confirm']);
    assert.equal(rows.get(f.id).basis, 'publication');
    assert.equal(rows.get(f.id).status, 'awaiting');
    const justPublished = structuredClone(rows.get(f.id));
    deliverOld();
    assert.equal(await late, oldImage);
    assert.deepEqual(rows.get(f.id), justPublished, 'an observation begun before Setup cannot supersede it');
    const observe = () => drift.readMainForDrift(f.id, () => fs.readFileSync(f.conf));
    current.inbounds[0].settings.clients.push({ id: 'new-fixture-user' });
    fs.writeFileSync(f.conf, JSON.stringify(current));
    await observe();
    assert.equal(rows.get(f.id).status, 'matched');
    current.routing.rules[0].outboundTag = 'exit-a';
    fs.writeFileSync(f.conf, JSON.stringify(current));
    await observe();
    assert.equal(rows.get(f.id).status, 'drift');
});

test('a lost MAIN mark ACK stops exit Setup before init, bridge seed or install', async t => {
    const f = await fixture(t, { installOnly: true, initScript: 'printf should-not-run' });
    const { rows } = mainDriftWriterFixture(t, { loseMarkAck: true });
    const guard = require('../rebuildRelayRoleGuard');
    const realWriter = guard.withClassicSetupWriter;
    let writerError;
    t.mock.method(guard, 'withClassicSetupWriter', (node, ids, work) => realWriter(node, ids, async (...held) => {
        try { return await work(...held); }
        catch (error) { writerError = error; throw error; }
    }));
    await assert.rejects(f.run({ exitOnly: true, restartService: false }));
    assert.equal(writerError?.code, 'C3_MAIN_DRIFT_MARK_UNCONFIRMED');
    assert.equal(rows.get(f.id)?.status, 'unknown');
    assert.equal(f.execCount(), 0);
    assert.equal(fs.existsSync(f.conf), false);
    assert.equal(f.locks.get(f.id)?.remoteUncertain, true, 'the existing Setup effects ledger is not handed back');
});

test('Hysteria Setup marks the attested host aliases before its init script, with no publication proof', async t => {
    const alias = 'e'.repeat(24);
    const f = await fixture(t, { hysteriaFixture: true, aliases: [alias],
        initScript: 'printf init-main > /usr/local/etc/xray/config.json' });
    const { rows, events } = mainDriftWriterFixture(t, { beforeMark(id) {
        assert.equal(f.locks.get(id)?.remoteUncertain, true);
        assert.equal(f.execCount(), 0);
    } });
    assert.equal((await f.runHy()).success, false);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), 'init-main');
    assert.deepEqual(events.map(event => [event.id, event.kind]).sort(), [[f.id, 'mark'], [alias, 'mark']].sort());
    assert.deepEqual([rows.get(f.id)?.status, rows.get(alias)?.status], ['unknown', 'unknown']);
});

test('Hysteria Setup refuses a lost mark before its init script, but no-script Setup does not mark', async t => {
    await t.test('lost ACK', async t => {
        const f = await fixture(t, { hysteriaFixture: true, initScript: 'printf should-not-run' });
        const { rows } = mainDriftWriterFixture(t, { loseMarkAck: true });
        const guard = require('../rebuildRelayRoleGuard');
        const original = guard.withClassicSetupWriter;
        let writerError;
        t.mock.method(guard, 'withClassicSetupWriter', (node, ids, work) => original(node, ids, async (...held) => {
            try { return await work(...held); }
            catch (error) { writerError = error; throw error; }
        }));
        await assert.rejects(f.runHy());
        assert.equal(writerError?.code, 'C3_MAIN_DRIFT_MARK_UNCONFIRMED');
        assert.equal(f.execCount(), 0);
        assert.equal(rows.get(f.id)?.status, 'unknown');
    });
    await t.test('no script', async t => {
        const f = await fixture(t, { hysteriaFixture: true });
        const { events } = mainDriftWriterFixture(t, { loseMarkAck: true });
        assert.equal((await f.runHy()).success, false);
        assert.equal(f.execCount(), 1);
        assert.deepEqual(events, []);
    });
});

test('actual Xray installer shell publishes both progress markers through SSH before either stub returns', async t => {
    const f = await fixture(t, { nativeInstaller: true });
    const live = [];
    const result = await f.run({ restartService: false, progress: { advance() {}, log(code) {
        live.push(code);
        f.releaseInstaller(code);
    } } });
    assert.equal(result.success, true, result.error);
    assert.deepEqual(live, ['ssh-opening', 'ssh-ready', 'identity-begin', 'identity-ready', 'core-xray-prepare', 'core-xray-fetch-installer',
        'core-xray-run-installer', 'core-xray-ready', 'node-config-begin', 'node-config-ready', 'node-firewall-attempt']);
    assert.ok(result.logs.some(line => line.includes('⚠ Xray 26.11.x')));
    assert.doesNotMatch(JSON.stringify([result.logs, f.logs]), /::celerity-setup:|Xray 26\.11\.9 \(fixture\)/);
});

test('actual Xray installer shell observes an existing binary without a download or installer run', async t => {
    const f = await fixture(t, { nativeInstaller: 'existing' });
    const live = [];
    const result = await f.run({ restartService: false, progress: { advance() {}, log(code) { live.push(code); } } });
    assert.equal(result.success, true, result.error);
    assert.deepEqual(live.filter(code => code.startsWith('core-xray-')), [
        'core-xray-prepare', 'core-xray-already-installed', 'core-xray-ready',
    ]);
    assert.ok(!f.calls().includes('unexpected-installer-download'));
    assert.doesNotMatch(JSON.stringify([result.logs, f.logs, live]), /::celerity-setup:|Xray 26\.11\.9 \(fixture\)/);
});

for (const scenario of ['agent-cert-fails', 'agent-cert-passes']) {
    test(`actual agent shell reports installation, TLS and firewall honestly: ${scenario}`, async t => {
        const f = await fixture(t, { nativeAgent: true, withAgent: true, scenario });
        const cert = path.join(path.dirname(f.agentConfig), 'cert.pem');
        fs.writeFileSync(cert, 'old fixture certificate');
        fs.writeFileSync(path.join(path.dirname(f.agentConfig), 'key.pem'), 'old fixture key');
        const live = [];
        const result = await f.fullSetup({ restartService: false, progress: { advance() {}, log(code) { live.push(code); } } });
        assert.equal(result.success, true, result.error);
        assert.deepEqual(live.filter(code => code.startsWith('agent-')), [
            'agent-ssh-opening', 'agent-ssh-ready', 'agent-fetch', 'agent-binary-install', 'agent-binary-ready',
            'agent-config-begin', 'agent-config-ready', 'agent-tls-begin',
            ...(scenario === 'agent-cert-passes' ? ['agent-tls-ready'] : []),
            'agent-unit-ready', 'agent-firewall-attempt', 'agent-start-begin', 'agent-start-ready',
        ]);
        assert.deepEqual(f.calls().filter(value => value.startsWith('agent-')), ['agent-firewall-refused', 'agent-restart']);
        assert.equal(fs.readFileSync(cert, 'utf8'), scenario === 'agent-cert-passes' ? 'fixture-cert' : 'old fixture certificate');
        noSecrets(f, result);
        assert.doesNotMatch(JSON.stringify([result.logs, f.logs, live]), /::celerity-setup:/);
    });
}

const installed = (version, already = false) =>
    `Done: Xray ${already ? 'already ' : ''}installed (Xray ${version} (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64))`;
for (const [name, stdout, stderr, warn] of [
    ['new install 26.11.9', installed('26.11.9'), '', true],
    ['existing 26.11.10', installed('26.11.10', true), '', true],
    ['26.3.27', installed('26.3.27'), '', false],
    ['no version', 'Done: Xray installed ()', '', false],
    ['unmarked banner', 'Xray 26.11.9', '', false],
    ['non-release suffix', installed('26.11.9-custom'), '', false],
    ['conflicting markers', installed('26.11.9') + '\n' + installed('26.3.27'), '', false],
    ['marker only on stderr', '', installed('26.11.9'), false],
]) {
    test(`setup compatibility notice: ${name}`, async t => {
        const f = await fixture(t);
        f.env.FIXTURE_INSTALL_STDOUT = `${secret}\n${stdout}\nDone: Directory /usr/local/etc/xray ready\n`;
        f.env.FIXTURE_INSTALL_STDERR = `${stderr}\n${secret}`;
        const result = await f.run({ restartService: false });
        assert.equal(result.success, true, result.error);
        assert.equal(f.execCount(), 4, 'only install, access, config write and firewall');
        noSecrets(f, result);
        assert.doesNotMatch(JSON.stringify([result.logs, f.logs]), /Penetrates Everything|Done: Xray|676eaf6|\[STDERR\]/);
        const notices = result.logs.filter(line => /REALITY|fingerprint|совместим/i.test(line));
        assert.equal(notices.length, warn ? 1 : 0);
        if (warn) assert.match(notices[0], /⚠.*Xray 26\.11\.x.*набирающей стороне REALITY.*только chrome, firefox и safari\./);
    });
}

// Optional kernel-DAC probe in a private multi-ID user namespace and tmpfs.
if (process.env.C3_XRAY_REAL_DAC === '1') test('kernel enforces Debian xray access before and after setup', async t => {
    const f = await fixture(t, { realDac: true, stock: true });
    fs.writeFileSync(f.conf, 'existing fixture', { mode: 0o600 });
    const canRead = group => spawnSync('/usr/bin/setpriv', [
        '--reuid', '65534', '--regid', '402', ...(group ? ['--groups', '401'] : ['--clear-groups']),
        '--', '/usr/bin/head', '-c', '1', f.conf,
    ], { stdio: 'ignore' }).status;
    assert.equal(canRead(false), 1, 'stock nobody cannot open config');
    const result = await f.run({ restartService: false });
    assert.equal(result.success, true, result.error);
    assert.equal(fs.statSync(f.conf).gid, 401);
    assert.equal(mode(f.conf), 0o640);
    assert.equal(mode(f.dir), 0o750);
    assert.match(fs.readFileSync(path.join(f.dropdir, accessDrop), 'utf8'), /^SupplementaryGroups=xray$/m);
    assert.equal(canRead(true), 0, 'service credentials can open the config');
    assert.equal(canRead(false), 1, 'same UID without the service group still cannot');
});

test('Debian layout is private before a deferred restart and existing units are preserved', async t => {
    const f = await fixture(t);
    const r = await f.run({ restartService: false });
    assert.equal(r.success, true, r.error);
    assert.equal(r.serviceVerified, false);
    assert.equal(mode(f.dir), 0o750);
    assert.equal(mode(f.conf), 0o640);
    assert.equal(fs.readFileSync(f.conf, 'utf8') === configBytes, true);
    assert.equal(fs.readFileSync(f.unit, 'utf8'), baseUnit);
    assert.match(fs.readFileSync(f.adminDropIn, 'utf8'), /Group=custom/);
    assert.ok(fs.readdirSync(f.dropdir).some(file =>
        fs.readFileSync(path.join(f.dropdir, file), 'utf8').includes('SupplementaryGroups=xray')));
    assert.ok(f.calls().includes('chgrp 401'));
    assert.ok(!f.calls().some(c => /^(restart|enable|sample)$/.test(c)));
    assert.equal(mode(path.join(f.dir, 'unrelated')), 0o600);
    noSecrets(f, r);
});

test('no dedicated group: prepares a missing unit and uses the effective primary group', async t => {
    const f = await fixture(t, { noXray: true, noUnit: true });
    const r = await f.run();
    assert.equal(r.success, true, r.error);
    assert.equal(r.serviceVerified, true);
    assert.ok(f.calls().includes('chgrp 402'));
    assert.equal(fs.readdirSync(f.dropdir).length, 1);
    assert.equal(f.calls().filter(c => c === 'sample').length, 7);
    assert.equal(f.calls().filter(c => c === 'sleep 1').length, 6);
    assert.equal(mode(f.conf), 0o640);
    noSecrets(f, r);
});

for (const [scenario, expected] of [
    ['restart-fails', /перезапустить/], ['inactive', /не работает/], ['exited', /не работает/],
    ['no-pid', /не работает/], ['not-loaded', /не работает/], ['loop', /NRestarts.*изменился/],
    ['pid-change', /PID.*изменился/], ['unavailable', /состояние.*systemd/], ['bad-counter', /NRestarts/],
    ['missing-counter', /NRestarts/], ['empty-counter', /NRestarts/], ['duplicate', /NRestarts/],
    ['counter-decreases', /NRestarts.*изменился/], ['overflow', /NRestarts/],
]) {
    test(`normal setup is unsuccessful for ${scenario}`, async t => {
        const f = await fixture(t, { scenario });
        const r = await f.run();
        assert.equal(r.success, false);
        assert.match(r.error, expected);
        noSecrets(f, r);
    });
}

test('agent installation followed by a late Xray crash-loop fails setup without another restart', async t => {
    const f = await fixture(t, { withAgent: true, scenario: 'late-loop' });
    const live = [];
    const result = await f.fullSetup({ progress: { advance() {}, log: code => live.push(code) } });
    assert.equal(result.success, false);
    assert.equal(result.serviceVerified, false, result.error);
    assert.match(result.error, /NRestarts/);
    assert.equal(f.calls().filter(c => c === 'restart').length, 1);
    assert.equal(mode(f.agentConfig), 0o600);
    assert.equal(JSON.parse(fs.readFileSync(f.agentConfig, 'utf8')).token, 'fixture');
    assert.equal(mode(f.agentUnit), 0o644);
    assert.match(fs.readFileSync(f.agentUnit, 'utf8'), /^ExecStart=\/usr\/local\/bin\/cc-agent$/m);
    assert.equal(live.at(-1), 'verify-begin');
    assert.ok(!live.includes('verify-ready'));
    assert.equal(f.locks.size, 1, 'late verification failure retains the Classic generation');
    noSecrets(f, result);
});

test('bridge without a normal unit prepares one but leaves config absent and defers activation', async t => {
    const f = await fixture(t, { noUnit: true, installOnly: true });
    const r = await f.run({ exitOnly: true, restartService: false });
    assert.equal(r.success, true, r.error);
    assert.equal(r.serviceVerified, false);
    assert.match(fs.readFileSync(f.unit, 'utf8'), /ExecStart=/);
    assert.equal(fs.existsSync(f.conf), false);
    assert.ok(fs.existsSync(path.join(f.dropdir, accessDrop)));
    assert.ok(!f.calls().some(c => /^(start|restart|reload|enable|sample)$/.test(c)));
});

test('first bridge setup supplies an idle MAIN that Rebuild can read', async t => {
    const f = await fixture(t, { noUnit: true, installOnly: true, freshBridgeInstaller: true });
    const { rows, events } = mainDriftWriterFixture(t);
    fs.unlinkSync(path.join(f.dir, 'unrelated'));
    fs.rmdirSync(f.dir);
    const result = await f.run({ exitOnly: true });
    assert.equal(result.success, true, result.error);
    assert.equal(result.serviceVerified, false);
    const { MAIN, readClassicProfile } = require('../classicAppliedConfig');
    const config = await readClassicProfile({
        exec: async () => ({ code: 0, stdout: fs.readFileSync(f.conf, 'utf8'), stderr: '' }),
    }, MAIN);
    assert.deepEqual(config.inbounds, []);
    assert.deepEqual(config.routing.rules, []);
    assert.deepEqual(config.outbounds.map(({ protocol }) => protocol), ['blackhole']);
    assert.equal(rows.get(f.id)?.status, 'unknown');
    assert.equal(Object.hasOwn(rows.get(f.id), 'expected'), false, 'the seed offers no publication receipt');
    assert.equal(events.some(row => row.kind === 'confirm'), false);
    assert.equal(mode(f.conf), 0o640);
    const first = { inode: fs.statSync(f.conf).ino, bytes: fs.readFileSync(f.conf) };
    assert.equal((await f.run({ exitOnly: true })).success, true);
    assert.equal(fs.statSync(f.conf).ino, first.inode);
    assert.deepEqual(fs.readFileSync(f.conf), first.bytes);
    assert.ok(!f.calls().some(c => /^(start|restart|reload|enable|sample)$/.test(c)));
});

test('bridge setup preserves a previously installed empty object', async t => {
    const f = await fixture(t, { installOnly: true, freshBridgeInstaller: true });
    fs.writeFileSync(f.conf, '{}\n', { mode: 0o640 });
    const inode = fs.statSync(f.conf).ino;
    assert.equal((await f.run({ exitOnly: true })).success, true);
    assert.equal(fs.statSync(f.conf).ino, inode);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), '{}\n');
});

test('bridge repairs existing main config in place and leaves the cascade sidecar untouched', async t => {
    const f = await fixture(t, { installOnly: true, dirGid: '401' }); // root:xray 0750, unit runs as nobody
    const sidecar = `${f.dir}-bridge`;
    fs.mkdirSync(sidecar);
    fs.writeFileSync(path.join(sidecar, 'config.json'), 'sidecar', { mode: 0o600 });
    fs.writeFileSync(f.conf, 'retained', { mode: 0o600 });
    const before = fs.statSync(f.conf);
    const r = await f.run({ exitOnly: true }); // Must defer even with restartService defaulting to true.
    assert.equal(r.success, true, r.error);
    assert.equal(r.serviceVerified, false);
    assert.equal(fs.statSync(f.conf).ino, before.ino);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), 'retained');
    assert.equal(mode(f.conf), 0o640);
    assert.equal(fs.readFileSync(f.env.FIXTURE_CONFIG_GID, 'utf8').trim(), '401');
    assert.equal(fs.readFileSync(f.env.FIXTURE_DIR_GID, 'utf8').trim(), '401');
    assert.match(fs.readFileSync(path.join(f.dropdir, accessDrop), 'utf8'), /^SupplementaryGroups=xray$/m);
    assert.equal(fs.readFileSync(f.unit, 'utf8'), baseUnit);
    assert.equal(fs.readFileSync(path.join(sidecar, 'config.json'), 'utf8'), 'sidecar');
    assert.equal(mode(path.join(sidecar, 'config.json')), 0o600);
    assert.ok(f.calls().includes('access-check'));
    assert.ok(!f.calls().some(c => /^(start|restart|reload|enable|sample)$/.test(c)));
    assert.doesNotMatch(r.logs.join('\n'), /binary only/i);
    const again = await f.run({ exitOnly: true });
    assert.equal(again.success, true, again.error);
    assert.equal(f.calls().filter(c => c === 'chgrp 401').length, 1, 'do not re-group readable paths');
});

test('bridge refuses handoff when the service identity cannot access the prepared paths', async t => {
    const f = await fixture(t, { installOnly: true, scenario: 'access-denied' });
    const r = await f.run({ exitOnly: true, restartService: false });
    assert.equal(r.success, false);
    assert.match(r.error, /доступ/);
    assert.equal(fs.existsSync(f.conf), false);
});

for (const type of ['symlink', 'hardlink']) {
    test(`bridge refuses a ${type} at config.json without modifying its target`, async t => {
        const f = await fixture(t, { installOnly: true });
        const target = path.join(f.dir, 'unrelated');
        if (type === 'symlink') fs.symlinkSync(target, f.conf);
        else fs.linkSync(target, f.conf);
        const r = await f.run({ exitOnly: true });
        assert.equal(r.success, false);
        assert.match(r.error, /config.json/);
        assert.equal(mode(target), 0o600);
        assert.equal(fs.readFileSync(target, 'utf8'), 'unchanged');
        assert.ok(!f.calls().some(c => /^(start|restart|reload|enable|sample)$/.test(c)));
    });
}

test('normal setup on the stock single-config unit retains LogsDirectory with an additive drop-in', async t => {
    const f = await fixture(t, { stock: true });
    assert.equal(fs.existsSync(f.conf), false);
    const xray = { accessLogs: { enabled: true } };
    const r = await f.run({ restartService: false }, xray);
    assert.equal(r.success, true, r.error);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), configBytes);
    assert.equal(fs.readFileSync(f.unit, 'utf8'), baseUnit);
    assert.equal(fs.readFileSync(path.join(f.dropdir, '10-donot_touch_single_conf.conf'), 'utf8'), stockSingleConfig);
    assert.match(fs.readFileSync(path.join(f.dropdir, logsDrop), 'utf8'), /^\[Service\]\nLogsDirectory=xray\n$/m);
    assert.ok(!f.calls().some(c => /^(start|restart|reload|enable|sample)$/.test(c)));
});

test('a later LogsDirectory reset fails without leaving an ineffective managed drop-in', async t => {
    const f = await fixture(t, { scenario: 'later-logs-reset' });
    const r = await f.run({ restartService: false });
    assert.equal(r.success, false);
    assert.match(r.error, /LogsDirectory/);
    assert.equal(fs.existsSync(path.join(f.dropdir, logsDrop)), false);
    assert.equal(fs.existsSync(f.conf), false);
});

test('logs drop-in collision is refused without overwriting it or uploading config', async t => {
    const f = await fixture(t);
    const drop = path.join(f.dropdir, logsDrop);
    fs.writeFileSync(drop, '[Service]\nLogsDirectory=admin\n');
    const r = await f.run({ restartService: false });
    assert.equal(r.success, false);
    assert.match(r.error, /LogsDirectory/);
    assert.equal(fs.readFileSync(drop, 'utf8'), '[Service]\nLogsDirectory=admin\n');
    assert.equal(fs.existsSync(f.conf), false);
});

test('an administrator-owned same-name drop-in is not changed', async t => {
    const f = await fixture(t);
    const drop = path.join(f.dropdir, '90-celerity-config-access.conf');
    fs.writeFileSync(drop, '# custom admin content\n');
    const r = await f.run({ restartService: false });
    assert.equal(r.success, false);
    assert.match(r.error, /drop-in/);
    assert.equal(fs.readFileSync(drop, 'utf8'), '# custom admin content\n');
    assert.equal(fs.existsSync(f.conf), false);
});

test('a later override removing the group fails before config upload', async t => {
    const f = await fixture(t, { scenario: 'later-reset' });
    const r = await f.run({ restartService: false });
    assert.equal(r.success, false);
    assert.match(r.error, /drop-in/);
    assert.deepEqual(fs.readdirSync(f.dropdir), ['10-admin.conf']);
    assert.equal(fs.existsSync(f.conf), false);
});

test('a unit reading a different config is preserved and rejected', async t => {
    const f = await fixture(t, { configArg: '/foreign/config.json' });
    const r = await f.run();
    assert.equal(r.success, false);
    assert.match(r.error, /не использует управляемый/);
    assert.equal(fs.readFileSync(f.unit, 'utf8'), baseUnit);
    assert.equal(fs.existsSync(f.conf), false);
});

test('incomplete stdin does not replace the existing config or leave a stage', async t => {
    const f = await fixture(t, { truncate: true, image: JSON.stringify({ ...JSON.parse(configBytes), routing: { rules: [] } }) });
    const { rows, events } = mainDriftWriterFixture(t);
    fs.writeFileSync(f.conf, 'old config', { mode: 0o640 });
    const r = await f.run();
    assert.equal(r.success, false);
    assert.match(r.error, /записать config.json/);
    assert.equal(rows.get(f.id).status, 'unknown');
    assert.equal(events.some(row => row.kind === 'confirm'), false);
    assert.equal(fs.readFileSync(f.conf, 'utf8'), 'old config');
    assert.deepEqual(fs.readdirSync(f.dir), ['config.json', 'unrelated']);
    assert.ok(!f.calls().includes('restart'));
    noSecrets(f, r);
});

test('self-signed TLS generates and reuses a private service-readable pair', async t => {
    const f = await fixture(t);
    const tls = { security: 'tls', tlsSource: 'self-signed' };
    const key = path.join(f.dir, 'key.pem');
    const cert = path.join(f.dir, 'cert.pem');
    const first = await f.run({ restartService: false }, tls);
    assert.equal(first.success, true, first.error);
    assert.equal(mode(key), 0o640);
    assert.equal(mode(cert), 0o640);
    assert.ok(f.calls().includes('chown 0:401'));
    const originalKey = fs.readFileSync(key);
    const second = await f.run({ restartService: false }, tls);
    assert.equal(second.success, true, second.error);
    assert.equal(fs.readFileSync(key).equals(originalKey), true);
    assert.ok(!f.calls().some(c => /^(restart|enable|sample)$/.test(c)));
    noSecrets(f, second);
});

test('ACME hook secures the pair without restarting deferred setup; renewal may reload', async t => {
    const f = await fixture(t, { acme: true, noXray: true });
    const r = await f.run({ restartService: false }, { security: 'tls', tlsSource: 'acme', acmeEmail: 'fixture@node.invalid' });
    assert.equal(r.success, true, r.error);
    assert.equal(r.serviceVerified, false);
    assert.equal(mode(path.join(f.dir, 'key.pem')), 0o640);
    assert.ok(f.calls().includes('chown 0:402'));
    assert.ok(!f.calls().some(c => /^(restart|reload|enable|sample)$/.test(c)));
    const renew = fs.readFileSync(path.join(f.home, 'acme-renewal'), 'utf8');
    const child = spawn('/bin/sh', ['-c', renew], { env: f.env, stdio: 'ignore' });
    assert.equal(await new Promise(resolve => child.once('close', resolve)), 0);
    assert.equal(f.calls().filter(c => c === 'reload').length, 1);
    noSecrets(f, r);
});

const panelNamed = { id: '11111111-1111-4111-8111-111111111111', email: 'u@example.invalid' };
const diskNamed = { ...panelNamed, id: '22222222-2222-4222-8222-222222222222', extension: 'disk' };
const anonymous = { id: '33333333-3333-4333-8333-333333333333', anonymous: true };
const panelNew = { id: '44444444-4444-4444-8444-444444444444', email: 'added@example.invalid' };
const persistedRoster = { users: [{ id: diskNamed.id, email: diskNamed.email }], lastSync: '2026-12-26T01:00:00Z' };
const reconciled = { ...panelNew, level: 0 };
const saImage = (route, clients = [diskNamed, anonymous], port = 8443) => ({
    inbounds: [{ tag: 'managed', protocol: 'vless', port, settings: { clients, decryption: 'none' } }],
    routing: { rules: [{ type: 'field', inboundTag: ['managed'], outboundTag: route }] },
});
const putMain = (file, value) => {
    fs.writeFileSync(file, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o640 });
    fs.chmodSync(file, 0o640);
};
const readMain = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const phases = f => f.calls().filter(call => ['stop', 'restart', 'start', 'exclusive-at-restart'].includes(call));
const state = f => fs.readFileSync(f.env.FIXTURE_AGENT_STATE, 'utf8').trim();

for (const position of ['before capture', 'after capture']) {
    test(`Protected Setup uses the majority panel roster and anonymous disk clients written ${position}`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, users: persistedRoster, xrayShortConfig: position === 'after capture',
            fromPanel: true, panelUsers: [panelNew], image: JSON.stringify(saImage('exit-b', [])), beforeProtectedApply(conf, units) {
                if (position !== 'after capture') return;
                const p = spawnSync('/usr/bin/flock', ['-nx', units, '/usr/bin/python3', '-IB', '-c',
                    'import os,sys; name=sys.argv[1]; fd=os.open(name+".writer",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o640);\nwith os.fdopen(fd,"wb") as out: out.write(sys.stdin.buffer.read()); out.flush(); os.fchmod(out.fileno(),0o640); os.fsync(out.fileno())\nos.replace(name+".writer",name)', conf],
                    { input: JSON.stringify(saImage('exit-a')), encoding: 'utf8' });
                assert.equal(p.status, 0, p.stderr);
            } });
        putMain(f.conf, saImage('exit-a', position === 'before capture' ? [diskNamed, anonymous] : [panelNamed]));
        const result = await f.run({});
        assert.equal(result.success, true, `${result.error} ${JSON.stringify(f.calls())}`);
        assert.equal(result.mainWritten, true);
        assert.equal(result.xrayRestarted, true);
        assert.deepEqual(readMain(f.conf), saImage('exit-b', [anonymous, reconciled]));
        assert.deepEqual(readMain(f.storedUsers).users, [{ ...panelNew, flow: '' }]);
        assert.equal(f.rosterReads.length, 1);
        assert.deepEqual(phases(f), ['stop', 'restart', 'exclusive-at-restart', 'start']);
        assert.equal(f.commands.filter(c => c.includes('--unit=celerity-setup-main.service')).length, 1);
        assert.ok(f.commands.findIndex(c => c.includes('Opening firewall ports')) < f.commands.findIndex(c => c.includes('--unit=celerity-setup-main.service')));
        assert.ok(f.commands.every(c => !c.includes('run -test')));
        assert.equal(state(f), 'active');
    });
}

for (const names of [['ivan', 'Ivan'], ['İ', 'i'], ['ΟΣ', 'οσ']]) {
    test(`Protected Setup refuses case-colliding panel users ${names.join('/')} before STOP`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true,
            panelUsers: [{ ...panelNamed, email: names[0] }, { ...panelNew, email: names[1] }],
            image: JSON.stringify(saImage('exit-b')) });
        putMain(f.conf, saImage('exit-a'));
        const inode = fs.statSync(f.conf).ino, before = fs.readFileSync(f.conf);
        const outcome = await f.run({});
        assert.equal(outcome.success, false, outcome.error);
        for (const name of names) assert.ok(outcome.error.includes(`"${name}"`), outcome.error);
        assert.equal(f.rosterReads.length, 1);
        assert.deepEqual(f.applyExits, []);
        assert.notEqual(f.locks.get(f.id)?.retained, true);
        assert.deepEqual(phases(f), []);
        assert.equal(state(f), 'active');
        assert.equal(fs.statSync(f.conf).ino, inode);
        assert.deepEqual(fs.readFileSync(f.conf), before);
    });
}

test('Protected Setup can replace a preimage with case-colliding names', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, users: persistedRoster,
        fromPanel: true, panelUsers: [panelNew], image: JSON.stringify(saImage('exit-b', [])) });
    putMain(f.conf, saImage('exit-a', [{ ...panelNamed, email: 'ivan' }, { ...panelNew, email: 'Ivan' }]));
    const outcome = await f.run({});
    assert.equal(outcome.success, true, outcome.error);
    assert.deepEqual(readMain(f.conf), saImage('exit-b', [reconciled]));
});

for (const key of ['inbounds', 'tag', 'protocol', 'settings', 'clients', 'id', 'email', 'flow']) {
    test(`Protected Setup refuses the single ${key} alias on disk`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-b')) });
        const bad = JSON.stringify(saImage('exit-a', [{ ...diskNamed, flow: '' }])).replace(`"${key}":`, `"${key.toUpperCase()}":`);
        putMain(f.conf, bad);
        const inode = fs.statSync(f.conf).ino;
        const result = await f.run({});
        assert.equal(result.success, false);
        assert.equal(fs.readFileSync(f.conf, 'utf8'), bad);
        assert.equal(fs.statSync(f.conf).ino, inode);
        assert.deepEqual(phases(f), []);
    });
}

test('Protected Setup publishes an authoritative empty store despite stale named clients', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, agentState: 'inactive', users: persistedRoster,
        fromPanel: true, image: JSON.stringify(saImage('exit-b', [])) });
    putMain(f.conf, saImage('exit-a'));
    const before = Date.now();
    const result = await f.run({ restartService: false });
    assert.equal(result.success, true, result.error);
    assert.deepEqual(readMain(f.conf), saImage('exit-b', [anonymous]));
    assert.equal(f.rosterReads.length, 1);
    const store = readMain(f.storedUsers);
    assert.deepEqual(Object.keys(store).sort(), ['lastSync', 'panelConfirmedEmpty', 'users']);
    assert.deepEqual(store.users, []);
    assert.equal(store.panelConfirmedEmpty, true);
    assert.ok(Date.parse(store.lastSync) >= before && Date.parse(store.lastSync) <= Date.now());
    assert.equal(mode(f.storedUsers), 0o600);
    const { uid, gid } = fs.statSync(f.storedUsers);
    assert.deepEqual([uid, gid], [process.getuid(), process.getgid()]);
});

test('Protected Setup has no roster read or STOP without its exact full Setup ingress fence', async t => {
    const f = await fixture(t, { protectedFixture: true, borrowOnly: true, installedAgent: true });
    putMain(f.conf, saImage('exit-a'));
    const result = await f.run({});
    assert.equal(result.success, false);
    assert.match(result.error, /действующий допуск Rebuild/);
    assert.equal(f.execCount(), 0);
    assert.deepEqual(f.rosterReads, []);
    assert.deepEqual(phases(f), []);
});

test('Protected Setup refuses a changed ingress fence during the majority roster read', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, onRoster() {
        require('../rebuildRelayRoleGuard').nodeSetupIdentityFence.mock.mockImplementation(() => undefined);
    } });
    putMain(f.conf, saImage('exit-a'));
    await assert.rejects(f.run({}), { code: 'SETUP_IDENTITY_STALE' });
    assert.equal(f.rosterReads.length, 1);
    assert.deepEqual(phases(f), []);
    assert.deepEqual(f.dbWrites, []);
});

test('Protected Setup accepts a nonzero STOP with positive absence proof', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, scenario: 'stop-drain-fails',
        fromPanel: true, panelUsers: [panelNew], image: JSON.stringify(saImage('exit-b', [])) });
    putMain(f.conf, saImage('exit-a'));
    const result = await f.run({ restartService: false });
    assert.equal(result.success, true, result.error);
    assert.deepEqual(phases(f), ['stop', 'start']);
    assert.deepEqual(readMain(f.conf), saImage('exit-b', [anonymous, reconciled]));
    assert.deepEqual(readMain(f.storedUsers).users, [{ ...panelNew, flow: '' }]);
    assert.equal(state(f), 'active');
});

for (const [label, scenario, afterRename, code] of [
    ['clean STOP', undefined, false, 72], ['nonzero STOP', 'stop-drain-fails', false, 73],
    ['EIO after users.json rename', undefined, true, 74],
]) {
    test(`Protected Setup leaves MAIN untouched on a users.json failure: ${label}`, async t => {
        const line = afterRename ? "        os.replace(stage_name, 'users.json', src_dir_fd=data_fd, dst_dir_fd=data_fd)\n"
            : "        require(users_match(data_fd, old) and read(stage_name, data_fd) == (raw, staged), 73)\n";
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, scenario, users: persistedRoster,
            fromPanel: true, panelUsers: [panelNew], image: JSON.stringify(saImage('exit-b', [])),
            protectedFault: [line, '        raise OSError(5, "fixture store EIO")\n'] });
        putMain(f.conf, saImage('exit-a'));
        const exact = file => [fs.readFileSync(file), fs.statSync(file).ino, mode(file)];
        const locked = [f.conf, f.agentConfig].map(exact), oldStore = exact(f.storedUsers);
        const result = await f.run({});
        assert.equal(result.success, false);
        assert.match(result.error, /users\.json.*MAIN не записан|users\.json.*запущен обратно/);
        assert.equal(result.mainWritten, false);
        assert.equal(result.xrayRestarted, false);
        assert.deepEqual(f.applyExits, [code]);
        assert.deepEqual([f.conf, f.agentConfig].map(exact), locked);
        assert.notEqual(f.locks.get(f.id)?.retained, true);
        if (afterRename) assert.deepEqual(readMain(f.storedUsers).users, [{ ...panelNew, flow: '' }]);
        else assert.deepEqual(exact(f.storedUsers), oldStore);
        assert.equal(state(f), code === 72 ? 'active' : code === 73 ? 'failed' : 'inactive');
        assert.deepEqual(phases(f), code === 72 ? ['stop', 'start'] : ['stop']);
        assert.ok(!fs.readdirSync(path.dirname(f.storedUsers)).some(name => name.startsWith('.users.setup.')));
    });
}

for (const [name, clients, code] of [
    ['different identities', [diskNamed], 58],
    ['case collision', [panelNamed, { ...panelNew, email: panelNamed.email.toUpperCase() }], 71],
]) {
    test(`Protected Setup publisher refuses ${name} in the second managed candidate before STOP`, async t => {
        const candidate = saImage('exit-b', [panelNamed]);
        candidate.inbounds.push({ ...candidate.inbounds[0], port: 9443, tag: 'extra-managed', settings: { clients } });
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, users: persistedRoster,
            image: JSON.stringify(candidate) });
        putMain(f.conf, saImage('exit-a'));
        const before = [f.conf, f.storedUsers].map(file => [fs.readFileSync(file), fs.statSync(file).ino]);
        const result = await f.run({ restartService: false }, { security: 'none', inboundTag: 'managed',
            extraInbounds: [{ inboundTag: 'extra-managed', security: 'none' }] });
        assert.equal(result.success, false);
        assert.equal(result.mainWritten, false);
        assert.equal(result.xrayRestarted, false);
        assert.deepEqual(f.applyExits, [code]);
        assert.deepEqual(phases(f), []);
        assert.equal(state(f), 'active');
        assert.deepEqual([f.conf, f.storedUsers].map(file => [fs.readFileSync(file), fs.statSync(file).ino]), before);
        assert.notEqual(f.locks.get(f.id)?.retained, true);
    });
}

test('Protected Setup takes the panel roster for the changed listener without restarting', async t => {
    const candidate = saImage('exit-b', [reconciled], 9443);
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, fromPanel: true,
        panelUsers: [panelNew], image: JSON.stringify(saImage('exit-b', [], 9443)) });
    putMain(f.conf, saImage('exit-a'));
    const result = await f.run({ restartService: false });
    assert.equal(result.success, true, result.error);
    assert.equal(result.mainWritten, true);
    assert.equal(result.xrayRestarted, false);
    assert.deepEqual(readMain(f.conf), candidate);
    assert.deepEqual(phases(f), ['stop', 'start']);
});

test('Generator names main and extra clients but leaves tunnel connector clients anonymous', () => {
    const gen = require('../configGenerator');
    const { buildAgentConfig } = require('../buildAgentConfig');
    const card = { port: 8443, xray: { inboundTag: 'main', security: 'none', extraInbounds: [
        { inboundTag: 'extra', port: 9443, security: 'none' },
    ] } };
    const link = { _id: 'a'.repeat(24), tunnelUuid: anonymous.id, tunnelSecurity: 'none' };
    const user = { userId: panelNamed.email, xrayUuid: panelNamed.id };
    const build = () => {
        const doc = JSON.parse(gen.generateXrayConfigWithApi(card, [user]));
        gen.applyReversePortal(doc, [link], ['main', 'extra']);
        return doc.inbounds;
    };
    const tunnelTag = 'bridge-conn-aaaaaaaa';
    const inbounds = build();
    for (const tag of ['main', 'extra']) {
        assert.deepEqual(inbounds.find(row => row.tag === tag).settings.clients,
            [{ id: user.xrayUuid, email: user.userId, level: 0 }]);
    }
    assert.deepEqual(inbounds.find(row => row.tag === tunnelTag).settings.clients, [{ id: anonymous.id }]);
    assert.deepEqual(buildAgentConfig(card).inbounds.map(row => row.tag), ['main', 'extra']);
    // Stock accepts this tag; protected Setup rejects it before SSH.
    card.xray.extraInbounds[0].inboundTag = tunnelTag;
    assert.equal(build().filter(row => row.tag === tunnelTag).length, 2);
    assert.ok(buildAgentConfig(card).inbounds.some(row => row.tag === tunnelTag));
});

test('Protected Setup refuses a reserved tunnel tag before opening SSH', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true });
    const result = await f.run({ protectedMain: true }, { security: 'none', inboundTag: 'managed',
        extraInbounds: [{ inboundTag: 'bridge-conn-aaaaaaaa', security: 'none' }] });
    assert.equal(result.success, false);
    assert.match(result.error, /зарезервирован для туннеля/);
    assert.equal(f.execCount(), 0);
    assert.deepEqual(f.dbWrites, []);
});

test('Protected Setup refuses a replacement character in the candidate before effects', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-\ufffd')) });
    putMain(f.conf, saImage('exit-a'));
    const { events } = mainDriftWriterFixture(t);
    const result = await f.run({ beforeInstall() { assert.fail('invalid candidate reached effects'); } });
    assert.equal(result.success, false);
    assert.match(result.error, /некорректная конфигурация Xray/);
    assert.deepEqual(readMain(f.conf), saImage('exit-a'));
    assert.deepEqual(events, []);
    assert.deepEqual(f.dbWrites, []);
    assert.equal(f.execCount(), 1);
});

test('Protected Setup refuses fresh ordinary installation before node or database writes', async t => {
    const f = await fixture(t, { protectedFixture: true, image: JSON.stringify(saImage('exit-b')) });
    putMain(f.conf, saImage('exit-a'));
    const before = fs.readFileSync(f.conf);
    let beforeInstall = 0;
    const result = await f.fullSetup({ beforeInstall() { beforeInstall++; } });
    assert.equal(result.success, false);
    assert.match(result.error, /не устанавливает новый/);
    assert.deepEqual(fs.readFileSync(f.conf), before);
    assert.equal(beforeInstall, 0);
    assert.deepEqual(f.dbWrites, []);
    assert.deepEqual(phases(f), []);
    assert.equal(f.execCount(), 1);
});

for (const [label, options] of [
    ['08acd089 without protection', { stockAgent: true, agentEnv: '' }],
    ['08acd089 with protection', { stockAgent: true }],
    ['new binary without protection', { agentEnv: '', nativeProtocol: true }],
    ['new file over an old process', { staleProcess: true, nativeProtocol: true }],
    ['duplicated environment setting', { agentEnv: 'C3_MAIN_WRITER_PROTECTED=1 C3_MAIN_WRITER_PROTECTED=1' }],
    ['EnvironmentFiles not empty', { agentEnvFiles: '/some/path (ignore_errors=no)' }],
    ['nonstandard data_dir', { agentConfig: { data_dir: '/different/store' }, error: /data_dir/ }],
]) {
    test(`Protected Setup refuses ${label} before Setup effects`, { skip: options.stockAgent && !process.env.C3_STOCK_AGENT }, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, ...options });
        const { events } = mainDriftWriterFixture(t);
        putMain(f.conf, saImage('exit-a'));
        const before = [f.conf, f.agentBin, f.agentConfig, f.agentUnit].map(file => [fs.readFileSync(file), fs.statSync(file).ino]);
        let beforeInstall = 0;
        const result = await f.fullSetup({ beforeInstall() { beforeInstall++; } }, { agentToken: undefined });
        assert.equal(result.success, false);
        assert.match(result.error, options.error ?? /Не подтверждён защищённый протокол/);
        assert.deepEqual([f.conf, f.agentBin, f.agentConfig, f.agentUnit].map(file => [fs.readFileSync(file), fs.statSync(file).ino]), before);
        assert.equal(beforeInstall, 0);
        assert.deepEqual(events, []);
        assert.deepEqual(f.dbWrites, []);
        assert.deepEqual(phases(f), []);
        assert.equal(f.execCount(), 1);
    });
}

for (const [scenario, expected, after, trace, status] of [
    ['stop-fails', false, 'active', ['stop'], /остановки/],
    ['hook', null, 'active', [], /хуки/],
    ['restart-fails', true, 'inactive', ['stop', 'restart'], /оставлен остановленным/],
    ['start-fails', true, 'inactive', ['stop', 'restart', 'exclusive-at-restart', 'start'], /повторный запуск/],
]) {
    test(`Protected Setup separates publication and restart on ${scenario}`, async t => {
        const f = await fixture(t, { scenario, protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-b')) });
        putMain(f.conf, saImage('exit-a'));
        const result = await f.run({});
        assert.equal(result.success, false);
        assert.match(result.error, status);
        assert.equal(result.mainWritten, expected);
        assert.equal(result.xrayRestarted, scenario === 'hook' ? null : scenario === 'start-fails');
        assert.deepEqual(readMain(f.conf), expected ? saImage('exit-b', [anonymous, diskNamed]) : saImage('exit-a'));
        assert.equal(state(f), after);
        assert.deepEqual(phases(f), trace);
        noSecrets(f, result);
    });
}

for (const [name, line, injection, renamed] of [
    ['stage fsync EIO', '        os.fsync(fd)\n', '        raise OSError(5, "fixture fsync EIO")\n', false],
    ['stage ENOSPC', '        f.write(out)\n', '        raise OSError(28, "fixture ENOSPC")\n', false],
    ['directory fsync EIO', '    os.fsync(parent)\n', '    raise OSError(5, "fixture EIO after rename")\n', true],
]) {
    test(`Protected Setup stops or restores at the correct boundary on ${name}`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true,
            image: JSON.stringify(saImage('exit-b')), protectedFault: [line, injection] });
        putMain(f.conf, saImage('exit-a'));
        const inode = fs.statSync(f.conf).ino;
        const result = await f.run({});
        assert.equal(result.success, false);
        assert.match(result.error, renamed ? /оставлен остановленным/ : /записать config.json/);
        assert.equal(result.mainWritten, renamed ? null : false);
        assert.equal(result.xrayRestarted, renamed ? null : false);
        assert.equal(fs.statSync(f.conf).ino === inode, !renamed);
        assert.deepEqual(readMain(f.conf), renamed ? saImage('exit-b', [anonymous, diskNamed]) : saImage('exit-a'));
        assert.equal(state(f), renamed ? 'inactive' : 'active');
        assert.deepEqual(phases(f), renamed ? ['stop'] : ['stop', 'start']);
        assert.ok(!fs.readdirSync(f.dir).some(name => name.startsWith('.config.setup.')));
    });
}

test('Protected Setup leaves the agent stopped if its config fsync fails after MAIN', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-b')),
        protectedFault: ['            os.fchmod(f.fileno(), stat.S_IMODE(old[1][2]))\n',
            '            raise OSError(5, "fixture config fsync")\n'] });
    putMain(f.conf, saImage('exit-a'));
    const config = fs.readFileSync(f.agentConfig);
    const result = await f.run({});
    assert.equal(result.success, false);
    assert.equal(result.mainWritten, true);
    assert.equal(result.xrayRestarted, false);
    assert.match(result.error, /Агент оставлен остановленным, Xray не перезапущен/);
    assert.deepEqual(fs.readFileSync(f.agentConfig), config);
    assert.equal(state(f), 'inactive');
    assert.deepEqual(phases(f), ['stop']);
});

test('Protected Setup worker completes after SSH command loss immediately after rename', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-b')),
        // Kill the modeled transient-service observer, not the independent service.
        protectedFault: ['    os.replace(stage, leaf, src_dir_fd=parent, dst_dir_fd=parent)\n', `    os.kill(os.getppid(), 9)
    os.close(1)
    os.close(2)
    time.sleep(0.4)
`] });
    putMain(f.conf, saImage('exit-a'));
    const result = await f.run({});
    assert.equal(result.success, false);
    assert.match(result.error, /Не получен итог/);
    assert.equal(state(f), 'inactive', 'SSH disappeared before the independent worker finished');
    for (let i = 0; i < 150 && state(f) !== 'active'; i++) await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(state(f), 'active');
    assert.deepEqual(readMain(f.conf), saImage('exit-b', [anonymous, diskNamed]));
    assert.deepEqual(phases(f), ['stop', 'restart', 'exclusive-at-restart', 'start']);
});

for (const [name, users] of [['missing', undefined], ['empty', { users: [] }], ['malformed', '{'], ['invalid index', { users: [null] }],
    ['case-colliding', { users: [{ ...panelNamed, email: 'ivan' }, { ...panelNew, email: 'Ivan' }] }]]) {
    test(`Protected Setup replaces ${name} users.json with the panel roster`, async t => {
        const disk = saImage('exit-a');
        const candidate = saImage('exit-b', []);
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, agentState: 'inactive', users,
            fromPanel: true, panelUsers: [panelNew], image: JSON.stringify(candidate) });
        putMain(f.conf, disk);
        const result = await f.run({ restartService: false });
        assert.equal(result.success, true, result.error);
        assert.deepEqual(readMain(f.conf), saImage('exit-b', [anonymous, reconciled]));
        const store = readMain(f.storedUsers);
        assert.deepEqual(Object.keys(store).sort(), ['lastSync', 'users']);
        assert.deepEqual(store.users, [{ ...panelNew, flow: '' }]);
        assert.deepEqual(phases(f), []);
    });
}

for (const initial of ['failed', 'activating']) {
    test(`Protected Setup stops a ${initial} agent without starting it`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, agentState: initial,
            image: JSON.stringify(saImage('exit-b')) });
        putMain(f.conf, saImage('exit-a'));
        const result = await f.run({ restartService: false });
        assert.equal(result.success, true, result.error);
        assert.equal(state(f), 'inactive');
        assert.deepEqual(phases(f), ['stop']);
    });
}

test('Protected Setup refuses pending Xray Job even without restart', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, scenario: 'pending-xray-job',
        image: JSON.stringify(saImage('exit-b')) });
    putMain(f.conf, saImage('exit-a'));
    const result = await f.run({ restartService: false });
    assert.equal(result.success, false);
    assert.match(result.error, /Задание xray.service не завершилось/);
    assert.deepEqual(readMain(f.conf), saImage('exit-a'));
    assert.deepEqual(phases(f), ['stop', 'start']);
});

for (const [label, options, expected] of [
    ['Xray sees a different MAIN', { scenario: 'xray-root-before' }, /Xray.*другой MAIN/],
    ['Xray unit changes its root view even when inactive', { scenario: 'xray-bind-property', xrayInactive: true }, /пространство монтирования/],
    ['agent STOP propagates to Xray', { scenario: 'xray-stop-propagation' }, /зависимости или хуки/],
    ['agent sees a different G', { agentShadow: true }, /cc-agent не видит те же MAIN, каталог общего lock/],
]) {
    test(`Protected runtime witness refuses before effects: ${label}`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-b')), ...options });
        putMain(f.conf, saImage('exit-a'));
        const { events } = mainDriftWriterFixture(t);
        const result = await f.fullSetup({ beforeInstall() { assert.fail('reached beforeInstall'); } }, { agentToken: undefined });
        assert.equal(result.success, false);
        assert.match(result.error, expected);
        assert.deepEqual(readMain(f.conf), saImage('exit-a'));
        assert.deepEqual(events, []);
        assert.deepEqual(f.dbWrites, []);
        assert.deepEqual(phases(f), []);
        assert.equal(f.execCount(), 1);
    });
}

for (const [label, options] of [
    ['different mounted MAIN after restart', { scenario: 'xray-root-after' }],
    ['XRAY_LOCATION_CONFDIR', { xrayConfdir: 'XRAY_LOCATION_CONFDIR' }],
    ['xray.location.confdir', { xrayConfdir: 'xray.location.confdir' }],
]) {
    test(`Protected runtime witness refuses restart receipt: ${label}`, async t => {
        const f = await fixture(t, { protectedFixture: true, installedAgent: true, image: JSON.stringify(saImage('exit-b')), ...options });
        putMain(f.conf, saImage('exit-a'));
        const result = await f.run({});
        assert.equal(result.success, false);
        assert.match(result.error, /MAIN записан, перезапуск Xray не подтверждён/);
        assert.equal(result.mainWritten, true);
        assert.equal(result.xrayRestarted, false);
        assert.equal(state(f), 'inactive');
        assert.deepEqual(f.applyExits, [52]);
        assert.deepEqual(phases(f), ['stop', 'restart', 'exclusive-at-restart']);
    });
}

for (const restartService of [false, true]) {
    for (const [when, scenario, error, mainWritten] of [
        ['STOP', 'xray-stops-on-stop', /Xray изменил состояние.*MAIN не записан/, false],
        ['START', 'xray-stops-on-start', /Xray изменил состояние.*после запуска cc-agent/, true],
        ['composed restart', 'xray-stops-on-agent-restart', /Xray изменил состояние.*после запуска cc-agent/, true],
    ]) {
        test(`Protected runtime witness reports Xray stopped after agent ${when} (restartService=${restartService})`, async t => {
            const f = await fixture(t, { protectedFixture: true, installedAgent: true, scenario, image: JSON.stringify(saImage('exit-b')) });
            putMain(f.conf, saImage('exit-a'));
            const run = when === 'composed restart' ? f.fullSetup : f.run;
            const result = await run({ restartService });
            assert.equal(result.success, false);
            assert.match(result.error, error);
            assert.equal(result.mainWritten, mainWritten);
            assert.equal(result.xrayRestarted, mainWritten && restartService);
            assert.equal(state(f), 'active');
            assert.equal(readMain(f.conf).routing.rules[0].outboundTag, mainWritten ? 'exit-b' : 'exit-a');
            assert.equal(f.calls().includes('agent-restart'), when === 'composed restart');
        });
    }
}

test('Protected runtime witness accepts an already inactive Xray when restart is deferred', async t => {
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, xrayInactive: true,
        image: JSON.stringify(saImage('exit-b')) });
    putMain(f.conf, saImage('exit-a'));
    const result = await f.fullSetup({ restartService: false });
    assert.equal(result.success, true, result.error);
    assert.equal(result.xrayRestarted, false);
    assert.equal(fs.readFileSync(f.env.FIXTURE_XRAY_STATE, 'utf8'), 'inactive');
});

test('Protected composed Setup preserves the agent binary, unit, anonymous client and first flush', {
    skip: !process.env.C3_SETUP_FLUSH_TEST || !process.env.C3_PROTECTED_AGENT,
}, async t => {
    const listener = (tag, port, clients) => ({ tag, protocol: 'vless', port, settings: { clients, decryption: 'none' } });
    const tunnel = listener('bridge-conn-fixture', 10999, [anonymous]);
    const extraAnonymous = { id: '55555555-5555-4555-8555-555555555555' };
    const initial = saImage('exit-a');
    initial.inbounds.push(listener('changed', 9443, [diskNamed, anonymous]), tunnel);
    const candidate = saImage('exit-b', [panelNew]);
    candidate.inbounds.push(listener('changed', 10443, [panelNew, extraAnonymous]), listener('new', 11443, [panelNew]),
        listener(tunnel.tag, tunnel.port, []));
    const f = await fixture(t, { protectedFixture: true, installedAgent: true, firstFlush: true, users: persistedRoster,
        fromPanel: true, panelUsers: [panelNew], agentConfig: { http_mutation_policy: 'deny' }, image: JSON.stringify(candidate) });
    putMain(f.conf, initial);
    const fingerprint = file => [fs.readFileSync(file), fs.statSync(file).ino, mode(file)];
    const baseline = [f.agentBin, f.agentUnit].map(fingerprint);
    const result = await f.fullSetup({ protectedMain: true }, { security: 'tls', tlsSource: 'panel',
        extraInbounds: [{ inboundTag: 'changed', security: 'none' }, { inboundTag: 'new', security: 'none' }] });
    assert.equal(result.success, true, `${result.error} ${JSON.stringify(f.calls())}`);
    assert.deepEqual([f.agentBin, f.agentUnit].map(fingerprint), baseline);
    assert.equal(readMain(f.agentConfig).http_mutation_policy, 'deny');
    assert.deepEqual(readMain(f.conf), {
        ...candidate,
        inbounds: [listener('managed', 8443, [anonymous, { ...reconciled, flow: 'xtls-rprx-vision' }]),
            listener('changed', 10443, [extraAnonymous, reconciled]), listener('new', 11443, [reconciled]), tunnel],
    });
    assert.equal(f.calls().filter(step => step === 'first-flush').length, 2);
    assert.equal(f.calls().filter(step => step === 'agent-restart').length, 1);
    assert.ok(!f.calls().includes('unexpected-journal-read'));
    assert.ok(!f.commands.some(c => c.includes('releases/latest/download') || c.includes('enable cc-agent')));
});

test('Protected bridge seed uses the same inode on a fresh node without an agent', async t => {
    const f = await fixture(t, { noUnit: true, installOnly: true, protectedFixture: true, freshBridgeInstaller: true });
    fs.unlinkSync(path.join(f.dir, 'unrelated'));
    fs.rmdirSync(f.dir);
    const lock = spawn('/usr/bin/flock', ['-x', f.units, '/bin/bash', '-c', 'printf "held\\n"; read -r _'], { env: f.env });
    t.after(() => lock.kill());
    await new Promise((resolve, reject) => {
        lock.stdout.once('data', resolve);
        lock.once('error', reject);
        lock.once('exit', code => reject(new Error(`flock exited before readiness: ${code}`)));
    });
    const running = f.run({ exitOnly: true });
    let seedDispatched;
    let existsWhileHeld;
    try {
        for (let n = 0; !(seedDispatched = f.commands.some(c => c.includes('.celerity-first-bridge.'))) && n < 400; n++) {
            await new Promise(resolve => setTimeout(resolve, 10));
        }
        existsWhileHeld = fs.existsSync(f.dir);
    } finally {
        lock.stdin.end('release\n');
    }
    const result = await running;
    assert.equal(seedDispatched, true);
    assert.equal(existsWhileHeld, false);
    assert.equal(result.success, true, result.error);
    assert.equal(readMain(f.conf).outbounds[0].protocol, 'blackhole');
    assert.deepEqual(phases(f), []);
});
