'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const { test } = require('node:test');
const { classicWriterFixture, unlinkedSetupCard } = require('./helpers/setupClassicFixture');
const { setupTransport } = require('./helpers/setupTransportFixture');
const { mainDriftWriterFixture } = require('./helpers/mainDriftWriterFixture');
const { classicQuery } = require('./helpers/setupIdentityFixture');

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
shift
exec /usr/bin/chgrp -- "$(id -g)" "$@"`);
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
    restart)
        [[ "$FIXTURE_MODE" != restart-fails ]] || { echo '${secret}' >&2; exit 1; }
        [[ "$(stat -c %a "$FIXTURE_DIR")" == 750 && "$(stat -c %a "$FIXTURE_DIR/config.json")" == 640 ]]
        if [[ "$FIXTURE_NO_XRAY" == 0 ]]; then
            [[ "$(cat "$FIXTURE_DIR_GID")" == 401 ]]
            grep -qs '^SupplementaryGroups=xray$' "$FIXTURE_UNIT".d/*
        else [[ "$(cat "$FIXTURE_DIR_GID")" == 402 ]]; fi ;;
    show)
        args="$*"
        if [[ "$args" == *NRestarts* ]]; then
            n=$(grep -c '^sample$' "$FIXTURE_CALLS" || :)
            echo sample >> "$FIXTURE_CALLS"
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
    writeTool('journalctl', `echo '${secret}'; exit 0`);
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
    fs.writeFileSync(env.FIXTURE_CONFIG_GID, '0\n');
    fs.writeFileSync(env.FIXTURE_DIR_GID, options.dirGid || '0');
    const logs = [];
    const translate = cmd => cmd.replaceAll('/usr/local/etc/xray', dir)
        .replaceAll('/etc/systemd/system', units);
    const id = 'a'.repeat(24);
    const locks = classicWriterFixture(t);
    const agentConfig = at('/etc/cc-agent/config.json');
    const agentUnit = at('/etc/systemd/system/cc-agent.service');
    const agentBin = at('cc-agent');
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
    if (options.withAgent) {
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
    const remote = await setupTransport(t, {
        files,
        beforeEffect() { assert.equal(locks.get(id)?.remoteUncertain, true, 'SSH requires the held Classic generation'); },
        spawnCommand(command) {
            execCount++;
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
            const child = spawn('/bin/sh', ['-c', translate(local)], { env, cwd: root });
            return { child, transformInput: options.truncate ? chunk => chunk.subarray(0, 1) : undefined };
        },
    });
    const original = Module._load;
    const source = require.resolve('../nodeSetup');
    let card;
    const run = (operation, options) => { card = { _id: id, type: 'xray', ...remote, ...options }; return operation(card); };
    const Node = unlinkedSetupCard(t, id => card?._id === id ? card : null);
    if (options.aliases) t.mock.method(Node, 'distinct', () => classicQuery(options.aliases));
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
            if (id === './syncService') return { _getUsersForNode: async () => [] };
            if (id === './configGenerator') return {
                generateXrayConfigWithApi: () => {
                    assert.ok(!options.installOnly, 'exitOnly must not generate config');
                    return options.image ?? configBytes;
                },
                generateXraySystemdService: () => baseUnit + 'LogsDirectory=xray\n',
            };
        }
        return original.call(this, id, parent, isMain);
    };
    delete require.cache[source];
    t.after(() => { Module._load = original; delete require.cache[source]; });
    const setup = require(source);
    return { id, dir, unit, conf, dropdir, adminDropIn, logs, home, env, agentConfig, agentUnit, locks, execCount: () => execCount,
        releaseInstaller(code) { if (installerStages.includes(code)) fs.writeFileSync(at(code), ''); },
        calls: () => fs.readFileSync(journal, 'utf8').trim().split('\n'),
        fullSetup: opts => run(row => setup.setupXrayNodeWithAgent(row, opts), { port: 8443,
            name: 'fixture', xray: { security: 'none', agentToken: 'fixture', agentTls: Boolean(options.nativeAgent) } }),
        runHy: () => run(row => setup.setupNode(row), { type: 'hysteria', name: 'fixture', initScript: options.initScript }),
        run: (opts, xray = { security: 'none' }) => run(row => setup.setupXrayNode(row, opts), { name: 'fixture', port: 8443,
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
