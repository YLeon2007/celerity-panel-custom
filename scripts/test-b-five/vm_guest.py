"""Guest-only seed installer and fixed inventory command (no product writes)."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import base64
import hashlib
import importlib
import json
import math
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess as sp
import sys
import time
import tty
import types
import zlib

from vm_timing import environment as timing_env, scaled

RUN = Path('/run/c3-testb')
ROLES = dict(zip(('P', 'R1', 'R2', 'A', 'B'), (f'10.77.57.{i}' for i in range(2, 7))))
ASSETS = {'bin': ('/usr/local/bin/xray', 0o755), 'geoip': ('/usr/local/share/xray/geoip.dat', 0o644),
          'geosite': ('/usr/local/share/xray/geosite.dat', 0o644)}
XRAY_ASSET_LINKS = {name: Path('../share/xray')/name for name in ('geoip.dat', 'geosite.dat')}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}
PANEL_WORKER = RUN/'panel.py'
PANEL_PAYLOAD = Path('/var/lib/c3-testb-panel.zip')
PANEL_RUNTIME = Path('/var/lib/c3-testb-panel')
EXERCISE_ROOT = RUN/'exercise'
SOURCE_PREFIX = 'exercise-'
SETUP_SOURCE = 'exercise-vm_setup_identity.py'
WIZARD_SOURCE = 'exercise-vm_onboarding_wizard.py'
MANAGED_SOURCE = 'exercise-vm_fork_managed.py'
FIVE_SOURCES = frozenset(SOURCE_PREFIX + name for name in ('vm_five_client.py','vm_five_relay.py','acceptance_170.py'))
INSERT_SOURCES = frozenset(SOURCE_PREFIX + name for name in ('vm_five_insert.py','topology_window.py'))
# These P seeds do not stage the launcher or fabric module.
FIVE_P_ROSTER = FIVE_SOURCES | frozenset(SOURCE_PREFIX + name + '.py' for name in (
    'vm_fork_entry simple_fork_baseline simple_fork_scenario subscriber_flow r1_ppp '
    'r1_ppp_runner r1_ppp_provision vm_fork_ppp vm_fork_traffic vm_fork_controller').split())
INSERT_ROSTER = FIVE_P_ROSTER | INSERT_SOURCES
RECOVERY_SOURCES = frozenset(SOURCE_PREFIX + name + '.py' for name in (
    'vm_five_recovery vm_recovery_wire vm_recovery_panel').split())
RECOVERY_ROSTER = FIVE_P_ROSTER | RECOVERY_SOURCES
RECOVERY_KINDS = frozenset(('five-recovery-book', 'five-recovery-step'))
RECOVERY_SCHEMA = 'c3-test-b-five-recovery/v2'
RECOVERY_OPERATIONS = ('apply','delete')
MANAGED_R2_UNIT = 'managed_r2_unit'
# The boot worker cannot import from the exercise directory before verifying it.
MANAGED_SOURCES = {SOURCE_PREFIX + name + '.py' for name in (
    'launcher vm_fabric vm_fork_entry simple_fork_baseline simple_fork_scenario subscriber_flow r1_ppp '
    'r1_ppp_runner r1_ppp_provision vm_fork_ppp vm_fork_traffic vm_fork_controller vm_fork_managed '
    'vm_fork_snapshot vm_fork_broadcast vm_fork_release').split()}
RELEASE_ROOT = Path('/run/c3-testb-release')
RELEASE_DIR_MODE = 0o711
RELEASE_MODES = {'release/'+name: (0o400 if name == 'leaf.key' else 0o444) for name in (
    'xray-good.zip xray-good.dgst cc-agent-linux-amd64 cc-agent-linux-arm64 SHA256SUMS '
    'xray-fault.zip xray-fault.dgst ca.pem leaf.pem leaf.key').split()}
SUBSCRIBER_XRAY = 'subscriber_xray'
SUBSCRIBER_XRAY_PATH = '/usr/local/bin/xray-testb-subscriber'
WIZARD_ORIGIN = '192.0.0.52'  # same isolated address used for a native fork origin
EXERCISE_MEMBER_MAX = 128*1024
EXERCISE_SOURCE_UID = 0
MAX_ACTIVATION_SECONDS = 1610
AGENT_KIT_ROOT = Path('/var/lib/c3-testb-agent')
AGENT_KIT_FILES = {'agent_manifest': 'SHA256SUMS', 'agent_amd64': 'cc-agent-linux-amd64', 'agent_arm64': 'cc-agent-linux-arm64'}
SERIAL_LIMIT = 3899
# One serial sequence shared by all activation events, including insertion.
ACTIVATION_EVENT_LIMIT = 384
LOG_CHUNK = 2048
RPC_WAIT_SECONDS = 5
EVIDENCE_MAX = 32*1024
EVIDENCE_COUNT = 1024
INSERT_SAMPLE_FIELDS = {'kind','lane','nonce','path','epoch'}
INSERT_ORIGIN_FIELDS = {'origin','tlsSha256','access','rawWindowSha256'}
INSERT_ATTEMPT_FIELDS = {'host','target','arm','finish','attempt'}
EVIDENCE_KEYS = {
    'listener': {'kind','challenge','linkId','leg','listener','dialer'},
    'enrollment': {'kind','challenge','roles','marks','nativeApiSha256','noBalancerReply','controllerPin','controllerProbe','originReadiness'},
    'route': {'kind','group','generation','status','nativeRpcSha256','boot','reserveProbes'},
    'subscriber': {'kind','request','origin','tlsSha256','path','target','epoch','access','rawWindowSha256'},
    'r1-provision': {'kind','reason','postimage','diagnostic'},
    'r1-unit-snapshot': {'kind','nodeId','bootId','units','pending','ikeNative','outcome','refusals','ensureUnitSha256',
                         'managerJobs','seedService'},
    'fork-ppp-unit': {'kind','role','unit','reason','commands','kernel'},
    'fork-ppp-ike': {'kind','reason','sides'},
    'fork-ppp-ppp': {'kind','reason','sides'},
    'fork-ppp-fabric': {'kind','reason','boot','tables'},
    'fork-ppp-failure': {'kind','primary','cleanup'},
    'fork-ppp-lac-stop': {'kind','role','unit','invocationId','before','after','stopExit','signal',
                          'requestedUs','sigtermUs','stoppedUs','observedUs','failure','snapshots'},
    'r2-card-preparation': {'kind','nodeId','anchorLinkId','baselineOperationId','observationOperationId',
                            'previewOperationId','operationId','before','after','r1'},
    'five-insert-inventory': {'kind','cardSettings','native','links','pppIdentity'},
    'five-insert-cut-arm': {'kind','operationId','deletedLinkId','middleLinkId','inventorySha256'},
    'five-insert-subscriber': INSERT_SAMPLE_FIELDS | INSERT_ORIGIN_FIELDS,
    'five-insert-ppp': INSERT_SAMPLE_FIELDS | INSERT_ORIGIN_FIELDS | INSERT_ATTEMPT_FIELDS | {'rpFilter'},
    'five-insert-blocked': INSERT_SAMPLE_FIELDS | INSERT_ATTEMPT_FIELDS,
    'five-insert-no-direct-b': {'kind','boot','wires','r1Main'},
    'five-insert-point': {'kind','label','samples'},
    'five-insert-write': {'kind','phase','operationId','linkId','beforeSha256','afterSha256',
                          'dispatchNs','sentNs','replyReadNs','settledNs','upperBoundNs'},
    'five-insert-ppp-identity': {'kind','pBoot','r1Boot','p','r1','r1SourceSha256','sshExit',
                                 'callerIntentNs','callerJoinedNs','checkpoints'},
}
INSERT_EVIDENCE_KINDS = frozenset(k for k in EVIDENCE_KEYS if k.startswith('five-insert-'))
INSERT_DELETE_CONFIRMED = 'insert-delete-confirmed'
INSERT_CARD_EVENTS = frozenset(('insert-card-drift','insert-card-telemetry'))
INSERT_CARD_PHASES = ('bookend','state')
INSERT_CARD_SETTING_FIELDS = 160
INSERT_CARD_EVENT_FIELDS = 24
INSERT_CARD_TELEMETRY_EVENTS = len(ROLES)*len(INSERT_CARD_PHASES)
# A refusal can replace every setting name on every card. Keep the slots
# for that single terminal comparison even if all other allowances are used.
INSERT_CARD_DRIFT_EVENTS = len(ROLES)*((2*INSERT_CARD_SETTING_FIELDS+INSERT_CARD_EVENT_FIELDS-1)//INSERT_CARD_EVENT_FIELDS)
INSERT_REGULAR_EVENTS = ACTIVATION_EVENT_LIMIT-INSERT_CARD_TELEMETRY_EVENTS-INSERT_CARD_DRIFT_EVENTS
CARD_FIELD = re.compile(r'(?:[A-Za-z_][A-Za-z0-9_-]{0,47}\.){0,2}(?:[A-Za-z_][A-Za-z0-9_-]{0,47}|\$other)')
INSERT_MIDDLE_CARRIER = ('R2','R1',25105)  # the insert P seed does not carry vm_fabric.py
BOOT_ID = r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
INSERT_DELETE_OPERATION = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
NONCE = r'[a-f0-9]{32}'
SHA = r'[a-f0-9]{64}'
R1_SNAPSHOT_UNITS = ('xl2tpd.service', 'strongswan-starter.service')
SEED_SERVICE = 'c3-testb-seed.service'
LAC_DIAG_UNITS = ('c3-testb-lac-ipsec.service','c3-testb-lac-xl2tpd.service')
LAC_DIAG_COMMANDS = ('show','kernelDenied','journalUnit','journalStock','ipLink','xl2tpdRunDir')
IKE_SNAPSHOT_COMMANDS = {'statusall':1500, 'journal':2800, 'nft':2200, 'xfrmState':1300, 'xfrmPolicy':1400,
                         'ssUdp':1100, 'kernelDenied':1300}
PPP_SNAPSHOT_COMMANDS = {'journal':2800, 'pppdJournal':2100, 'pppLinks':1000, 'ipAddr':1600, 'control':700,
                         'ssUdp':1000, 'xfrmState':2000, 'kernelJournal':1800, 'l2tpSessions':640, 'pppol2tp':768}
LAC_STOP_KEYS = ('LoadState','ActiveState','SubState','Result','MainPID','Job','InvocationID','ControlGroup',
                 'ExecMainCode','ExecMainStatus')
FABRIC_TABLES = ('addr','routes4','routes6','rules4','rules6')
R1_UNIT_LABELS = ('LoadState', 'ActiveState', 'SubState', 'UnitFileState', 'MainPID', 'NeedDaemonReload',
                  'User', 'Group', 'PrivateNetwork', 'KillMode', 'FragmentPath', 'SourcePath')
R1_UNIT_PRESENCE = ('Job', 'DropInPaths', 'ExecCondition', 'PassEnvironment', 'Environment', 'EnvironmentFiles',
                    'RootDirectory', 'RootImage', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost')
R1_DIAGNOSTIC_FILES = ('rebuildRelayDirectHost.py', 'rebuildRelayStockRuntime.py', 'ensure-xl2tpd-unit.py')
RELAY_DEBS = Path('/var/lib/c3-testb-relay-debs.tar')
LAC_DEBS = Path('/var/lib/c3-testb-lac-debs.tar')
MAX_PANEL_SECONDS = 880  # Also bounded by the pinned panel worker.
PANEL_CANCEL_SECONDS = 6
OPTIONS = ('IdentitiesOnly=yes', 'IdentityAgent=none', 'BatchMode=yes', 'StrictHostKeyChecking=yes',
           f'UserKnownHostsFile={RUN}/known_hosts', 'GlobalKnownHostsFile=/dev/null', 'UpdateHostKeys=no',
           'HostKeyAlgorithms=ssh-ed25519', 'PreferredAuthentications=publickey',
           'PasswordAuthentication=no', 'KbdInteractiveAuthentication=no', 'ConnectionAttempts=1',
           'ConnectTimeout=25', 'ServerAliveInterval=20', 'ServerAliveCountMax=3',
           'ClearAllForwardings=yes', 'ControlPath=none', 'VerifyHostKeyDNS=no', 'CheckHostIP=yes',
           'CanonicalizeHostname=no', 'ForwardAgent=no', 'ForwardX11=no', 'LogLevel=ERROR')


def need(ok, code):
    if not ok:
        raise RuntimeError(code)


def ssh_argv(role):
    need(role in ROLES, 'SSH_ROLE')
    return ['/usr/bin/ssh', '-F', '/dev/null', '-T', '-i', str(RUN/'client'),
            *(flag for option in OPTIONS for flag in ('-o',
              f'ConnectTimeout={scaled(25)}' if option == 'ConnectTimeout=25' else
              f'ServerAliveInterval={scaled(20)}' if option == 'ServerAliveInterval=20' else option)), f'root@{ROLES[role]}']


def slot(role):
    need(role in ROLES, 'ROLE')
    return 'xray-bridge' if role in ('A', 'B') else 'xray'


def destinations(role, panel=False, relay=False):
    need(not panel or role == 'P', 'SEED_PANEL_ROLE')
    need(not relay or role == 'R1', 'SEED_RELAY_ROLE')
    return {**ASSETS, 'unit': (f'/etc/systemd/system/{slot(role)}.service', 0o644),
            'host_key': (str(RUN/'host_key'), 0o600), 'authorized': (str(RUN/'authorized'), 0o600),
            **({'bridge_main': ('/usr/local/etc/xray/config.json', 0o640)} if slot(role) == 'xray-bridge' else {}),
            **({'client': (str(RUN/'client'), 0o600), 'known_hosts': (str(RUN/'known_hosts'), 0o600)} if role == 'P' else {}),
            **({'panel_worker': (str(PANEL_WORKER), 0o600), 'panel_payload': (str(PANEL_PAYLOAD), 0o400)} if panel else {}),
            **({'relay_debs': (str(RELAY_DEBS), 0o400)} if relay else {})}


def seed_destinations(role, files):
    targets = destinations(role, panel='panel_payload' in files, relay='relay_debs' in files)
    if MANAGED_R2_UNIT in files:
        need(role == 'R2' and set(files) == (targets.keys() - {'unit'}) | {MANAGED_R2_UNIT}, 'SEED_MANAGED_R2_ROSTER')
        targets[MANAGED_R2_UNIT] = targets.pop('unit')
    sources = sorted(name for name in files if name.startswith(SOURCE_PREFIX))
    if RECOVERY_SOURCES.intersection(sources):
        need(recovery_scope({'role': role, 'files': files}) and
             {'panel_worker', 'panel_payload', 'lac_debs', *AGENT_KIT_FILES} <= files.keys() and
             not ({SUBSCRIBER_XRAY, *RELEASE_MODES} & files.keys()), 'SEED_RECOVERY_ROSTER')
    elif MANAGED_SOURCE in files:
        need(role == 'P' and set(sources) == MANAGED_SOURCES and
             {*RELEASE_MODES, *AGENT_KIT_FILES, SUBSCRIBER_XRAY, 'panel_worker', 'panel_payload', 'lac_debs'} <= set(files),
             'SEED_MANAGED_ROSTER')
        targets.update({name: (str(RELEASE_ROOT/Path(name).name), mode) for name, mode in RELEASE_MODES.items()})
        targets[SUBSCRIBER_XRAY] = (SUBSCRIBER_XRAY_PATH, 0o755)
    elif SUBSCRIBER_XRAY in files or RELEASE_MODES.keys() & set(files):
        raise RuntimeError('SEED_MANAGED_ROSTER')
    elif SETUP_SOURCE in sources:
        need((sources == [SETUP_SOURCE] or role in ('P', 'R1') and set(sources) == {SETUP_SOURCE, WIZARD_SOURCE}) and
             ('panel_worker' in files if role == 'P' else
             role in ('R1', 'R2', 'B') and not set(files) & {'relay_debs', 'lac_debs', 'bridge_main'}), 'SEED_SETUP_ROSTER')
        if role == 'B':
            del targets['bridge_main']
    elif sources:
        need(role == 'P' and 'panel_worker' in files and WIZARD_SOURCE not in sources and SOURCE_PREFIX+'vm_fork_entry.py' in sources and
             len(sources) <= 15 and all(re.fullmatch(r'exercise-[a-z0-9_]{1,48}\.py', k) for k in sources),
             'SEED_EXERCISE_ROSTER')
        if INSERT_SOURCES.intersection(sources):
            need(INSERT_ROSTER == set(sources), 'SEED_FIVE_ROSTER')
        else:
            need(not FIVE_SOURCES.intersection(sources) or FIVE_SOURCES.issubset(sources), 'SEED_FIVE_ROSTER')
    targets.update({k: (str(EXERCISE_ROOT/k.removeprefix(SOURCE_PREFIX)), 0o400) for k in sources})
    if 'lac_debs' in files:
        need(role == 'P' and sources, 'SEED_LAC_ROLE')
        targets['lac_debs'] = (str(LAC_DEBS), 0o400)
    if set(files) & AGENT_KIT_FILES.keys():
        need(role == 'P' and sources and AGENT_KIT_FILES.keys() <= files.keys(), 'SEED_AGENT_KIT')
        targets.update({key: (str(AGENT_KIT_ROOT / name), 0o444) for key,name in AGENT_KIT_FILES.items()})
    return targets


def literal(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def recovery_scope(manifest):
    return manifest['role'] == 'P' and RECOVERY_ROSTER == {
        name for name in manifest['files'] if name.startswith(SOURCE_PREFIX)}


def recovery_reason(value):
    return literal(r'FIVE_RECOVERY_[A-Z0-9_]{1,66}', value)


def recovery_object(raw):
    def unique(pairs):
        row = dict(pairs)
        need(len(row) == len(pairs), 'FIVE_RECOVERY_EVIDENCE_JSON')
        return row

    def bad_constant(_):
        raise RuntimeError('FIVE_RECOVERY_EVIDENCE_JSON')

    def finite_float(text):
        value = float(text)
        need(math.isfinite(value), 'FIVE_RECOVERY_EVIDENCE_JSON')
        return value

    return json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant, parse_float=finite_float)


def five_insert_reason(exc):
    # Insertion is an optional, pinned exercise. Inspect only the class already
    # loaded by its dispatcher; diagnostics must not load it in other lanes.
    hold = getattr(sys.modules.get('vm_five_insert'), 'Hold', None)
    if (hold is not None and isinstance(exc, hold) and len(exc.args) == 1 and
            literal(r'FIVE_INSERT_[A-Z0-9_]{1,58}', exc.args[0])):
        return exc.args[0]
    diagnostic = getattr(sys.modules.get('vm_fork_traffic'), 'NoDirectConfigHold', None)
    if hold is not None and diagnostic is not None and isinstance(exc, diagnostic):
        return 'SIMPLE_FORK_TRAFFIC_INSERT_NO_DIRECT_B_CONFIG'
    return None


def lac_xl_stopped(state, invocation):
    if (type(state) is not dict or state.keys() != set(LAC_STOP_KEYS) or
            tuple(state[k] for k in ('ActiveState','SubState','Result','MainPID','Job','ControlGroup')) !=
            ('inactive','dead','success','0','','')):
        return False
    # PID 1 can garbage-collect a clean transient unit before show runs.
    # Its default not-found row is only usable together with both journal witnesses.
    terminal = tuple(state[k] for k in ('ExecMainCode','ExecMainStatus','InvocationID'))
    return ((state['LoadState'] == 'loaded' and terminal in (('1','1',invocation),('1','1',''))) or
            (state['LoadState'] == 'not-found' and terminal == ('0','0','')))


def check_lac_failure(proof):
    cleanup = proof['cleanup']
    need(type(cleanup) is list and len(cleanup) <= 6, 'PANEL_LAC_FAILURE')
    def valid_state(state):
        return (type(state) is dict and state.keys() <= set(LAC_STOP_KEYS) and
                all(literal(r'[A-Za-z0-9_.,/@: -]{0,170}',v) for v in state.values()))
    for item in [proof['primary'], *cleanup]:
        need(type(item) is dict and {'code','frame','unit','state'} <= item.keys() <=
             {'code','frame','unit','state','observer','stop','privateRoute','logProbe','reverseInbound','noDirectConfig'} and
             literal(r'[A-Z0-9_]{1,80}',item['code']) and item['unit'] in (None,*LAC_DIAG_UNITS), 'PANEL_LAC_FAILURE')
        frame, state = item['frame'], item['state']
        need(type(frame) is dict and frame.keys() == {'file','function','line'} and
             literal(r'[A-Za-z0-9_.<>-]{1,90}',frame['file']) and literal(r'[A-Za-z0-9_<>-]{1,80}',frame['function']) and
             type(frame['line']) is int and 0 <= frame['line'] <= 20000, 'PANEL_LAC_FAILURE_FRAME')
        need(state is None or (item['unit'] is not None and valid_state(state)), 'PANEL_LAC_STOP_STATE')
        if 'stop' in item:
            stop = item['stop']
            need(item['unit'] is not None and type(stop) is dict and stop.keys() == {'before','exit'} and
                 (stop['before'] is None or valid_state(stop['before'])) and
                 (stop['exit'] is None or (type(stop['exit']) is int and -255 <= stop['exit'] <= 255)),
                 'PANEL_LAC_STOP_TRACE')
        if 'observer' in item:
            info = item['observer']
            need(item['code'] == 'FORK_PPP_OBSERVATION_INVALID' and type(info) is dict and
                 info.keys() == {'phase','exc_type','message','frame'} and literal(r'[a-z][a-z0-9-]{0,47}',info['phase']) and
                 literal(r'[A-Za-z][A-Za-z0-9_]{0,47}',info['exc_type']) and
                 literal(r"[A-Za-z0-9_ :,.'()\[\]-]{0,200}",info['message']) and type(info['frame']) is dict and
                 info['frame'].keys() == {'file','function','line'} and
                 literal(r'[A-Za-z0-9_.<>-]{1,90}',info['frame']['file']) and
                 literal(r'[A-Za-z0-9_<>-]{1,80}',info['frame']['function']) and
                 type(info['frame']['line']) is int and 1 <= info['frame']['line'] <= 20000, 'PANEL_LAC_OBSERVER_TRACE')
        if 'privateRoute' in item:
            from vm_fork_traffic import PRIVATE_ROUTE, valid_private_route
            need(item['code'] == PRIVATE_ROUTE and valid_private_route(item['privateRoute']), 'PANEL_PRIVATE_ROUTE_TRACE')
        if 'logProbe' in item:
            from vm_fork_traffic import LOG_PROBE, valid_log_probe
            need(item['code'] == LOG_PROBE and valid_log_probe(item['logProbe']), 'PANEL_LOG_PROBE_TRACE')
        if 'reverseInbound' in item:
            from vm_fork_traffic import REVERSE_INBOUND, valid_reverse_inbound
            need(item['code'] == REVERSE_INBOUND and valid_reverse_inbound(item['reverseInbound']), 'PANEL_REVERSE_INBOUND_TRACE')
        if 'noDirectConfig' in item:
            from vm_fork_traffic import NO_DIRECT_CONFIG, valid_no_direct_config
            need(item['code']==NO_DIRECT_CONFIG and valid_no_direct_config(item['noDirectConfig']), 'PANEL_NO_DIRECT_TRACE')


EMPTY_BRIDGE_SHA256 = '3f76dce9030ac8ad74b85986721910a1b95f11e499f7694c7dc22c3d499d5d8c'


def valid_r2_profile_sample(row, stage):
    return (type(row) is dict and row.keys() == {'role','boot','dmi','mainSha256','bridgeSha256',
            'mainChange','bridgeInactive'} and row['role'] == 'R2' and literal(BOOT_ID,row['boot']) and
            literal(BOOT_ID,row['dmi']) and literal(SHA,row['mainSha256']) and row['bridgeInactive'] is True and
            (row['bridgeSha256'] is None and row['mainChange'] is None if stage == 'before' else
             row['bridgeSha256'] == EMPTY_BRIDGE_SHA256 and row['mainChange'] in ('unchanged','replace')))


def valid_r1_preparation_sample(row):
    return (type(row) is dict and row.keys() == {'role','boot','dmi','mainSha256','generationSha256'} and
            row['role'] == 'R1' and all(literal(BOOT_ID,row[k]) for k in ('boot','dmi')) and
            all(literal(SHA,row[k]) for k in ('mainSha256','generationSha256')))


def check_evidence(pin, raw, *, recovery=False):
    need(literal(SHA, pin) and type(raw) is bytes and 0 < len(raw) <= EVIDENCE_MAX and
         hashlib.sha256(raw).hexdigest() == pin, 'PANEL_ACTIVATION_EVIDENCE_PIN')
    proof = recovery_object(raw) if recovery else json.loads(raw)
    if type(proof) is dict and type(proof.get('kind')) is str and proof['kind'] in RECOVERY_KINDS:
        need(recovery, 'FIVE_RECOVERY_EVIDENCE_SCOPE')
        # The guest caller enables this only after verifying every staged pin.
        need(importlib.import_module('vm_five_recovery').validate_proof(proof) is not False, 'FIVE_RECOVERY_EVIDENCE_SHAPE')
        return proof['kind']
    need(type(proof) is dict and type(proof.get('kind')) is str and proof['kind'] in EVIDENCE_KEYS,
         'PANEL_ACTIVATION_EVIDENCE_SHAPE')
    kind = proof['kind']
    insert_evidence = kind in INSERT_EVIDENCE_KINDS
    extra = {'rpFilter'} if kind == 'five-insert-blocked' and proof.get('lane') == 'ppp' else set()
    need(proof.keys() == EVIDENCE_KEYS[kind] | extra, 'PANEL_ACTIVATION_EVIDENCE_SHAPE')
    if insert_evidence:
        def unique(pairs):
            row = dict(pairs)
            need(len(row) == len(pairs), 'PANEL_ACTIVATION_EVIDENCE_SHAPE')
            return row
        proof = json.loads(raw, object_pairs_hook=unique)
    if kind == 'five-insert-cut-arm':
        need(literal(INSERT_DELETE_OPERATION, proof['operationId']) and
             all(literal(r'[a-f0-9]{24}', proof[k]) for k in ('deletedLinkId','middleLinkId')) and
             proof['deletedLinkId'] != proof['middleLinkId'] and literal(SHA, proof['inventorySha256']),
             'PANEL_ACTIVATION_INSERT_ARM')
        return kind
    attempt = None
    if kind in ('five-insert-subscriber','five-insert-ppp','five-insert-blocked'):
        lanes = {'five-insert-subscriber':('default','geo'), 'five-insert-ppp':('ppp',),
                 'five-insert-blocked':('default','ppp')}
        need(proof['lane'] in lanes[kind] and literal(NONCE,proof['nonce']) and
             (proof['path'] == [] if kind == 'five-insert-blocked' else literal(SHA, proof['tlsSha256'])),
             'PANEL_ACTIVATION_EVIDENCE_SHAPE')
        if 'attempt' in proof:
            attempt = proof['attempt']
            need(type(attempt) is dict and
                 attempt.keys() == {'transport','source','stage','tcp','error','tlsPayloadSent','refusal'} and
                 attempt['transport'] == ('tcp-ppp0' if proof['lane']=='ppp' else 'stock-vless-socks') and
                 (attempt['tlsPayloadSent'] is None or type(attempt['tlsPayloadSent']) is int and
                  0 <= attempt['tlsPayloadSent'] < 2**64), 'PANEL_ACTIVATION_EVIDENCE_SHAPE')
    if proof['kind'] == 'r2-card-preparation':
        before, after = proof['before'], proof['after']
        ops = [proof[k] for k in ('baselineOperationId','observationOperationId','previewOperationId','operationId')]
        need(all(literal(r'[a-f0-9]{24}',proof[k]) for k in ('nodeId','anchorLinkId')) and
             all(literal(BOOT_ID,op) for op in ops) and len(set(ops)) == 4 and valid_r1_preparation_sample(proof['r1']) and
             valid_r2_profile_sample(before, 'before') and valid_r2_profile_sample(after, 'after') and
             (after['mainChange'] != 'replace' or before['mainSha256'] != after['mainSha256']) and
             (before['boot'],before['dmi']) == (after['boot'],after['dmi']), 'PANEL_RESERVE_CARD_PREPARATION')
        return proof['kind']
    if proof['kind'] == 'route':
        from vm_fork_traffic import check_route
        check_route(proof)
    if proof['kind'] == 'fork-ppp-failure':
        check_lac_failure(proof)
        return proof['kind']
    if proof['kind'] == 'fork-ppp-lac-stop':
        from vm_fork_ppp import check_lac_stop
        check_lac_stop(proof)
        return proof['kind']
    if proof['kind'] == 'fork-ppp-fabric':
        tables = proof['tables']
        need(proof['reason'] == 'FORK_PPP_FABRIC_CHANGED' and literal(BOOT_ID,proof['boot']) and
             type(tables) is dict and bool(tables) and tables.keys() <= set(FABRIC_TABLES), 'PANEL_FABRIC_DIFF')
        def rows(value):
            return type(value) is list and all(type(r) is dict for r in value)
        for diff in tables.values():
            need(type(diff) is dict and diff.keys() == {'removed','added','order'} and
                 rows(diff['removed']) and rows(diff['added']), 'PANEL_FABRIC_DIFF')
            order = diff['order']
            if order is None:
                need(diff['removed'] or diff['added'], 'PANEL_FABRIC_DIFF')
            else:
                need(not diff['removed'] and not diff['added'] and type(order) is dict and
                     order.keys() == {'before','after'} and rows(order['before']) and rows(order['after']) and
                     order['before'] != order['after'], 'PANEL_FABRIC_DIFF')
    if proof['kind'] in ('fork-ppp-ike','fork-ppp-ppp'):
        sides = proof['sides']
        ike = proof['kind'] == 'fork-ppp-ike'
        caps = IKE_SNAPSHOT_COMMANDS if ike else PPP_SNAPSHOT_COMMANDS
        need((proof['reason'] == 'FORK_PPP_DEADLINE' if ike else literal(r'[A-Z0-9_]{1,80}',proof['reason'])) and
             type(sides) is dict and sides.keys() == {'P','R1'}, 'PANEL_IKE_SNAPSHOT')
        for side in sides.values():
            need(type(side) is dict and side.keys() == {'boot','commands','error'} and literal(BOOT_ID,side['boot']) and
                 (side['error'] is None or side['error'] == 'OBSERVER_UNAVAILABLE') and type(side['commands']) is dict and
                 side['commands'].keys() == (caps.keys() if side['error'] is None else set()), 'PANEL_IKE_SNAPSHOT')
            for name,result in side['commands'].items():
                need(type(result) is dict and result.keys() == {'exit','stdout','stderr','truncated'} and
                     (result['exit'] is None or type(result['exit']) is int and -255 <= result['exit'] <= 255) and
                     type(result['truncated']) is bool and type(result['stdout']) is str and
                     len(result['stdout'].encode()) <= caps[name] and type(result['stderr']) is str and
                     len(result['stderr'].encode()) <= 256, 'PANEL_IKE_SNAPSHOT')
        return proof['kind']
    if proof['kind'] == 'fork-ppp-unit':
        commands, kernel = proof['commands'], proof['kernel']
        need(proof['role'] == 'P' and proof['unit'] in LAC_DIAG_UNITS and literal(r'FORK_PPP_[A-Z0-9_]{1,54}', proof['reason']) and
             type(commands) is dict and set(commands) == set(LAC_DIAG_COMMANDS) and type(kernel) is dict and
             set(kernel) <= {'modules','pppDevice','pidsEvents'}, 'PANEL_LAC_DIAGNOSTIC')
        for details in commands.values():
            need(type(details) is dict and details.keys() == {'exit','stdout','stderr','truncated'} and
                 (details['exit'] is None or (type(details['exit']) is int and -255 <= details['exit'] <= 255)) and
                 type(details['truncated']) is bool and all(type(details[k]) is str and len(details[k].encode()) <= cap
                 for k,cap in (('stdout',3000),('stderr',384))), 'PANEL_LAC_DIAGNOSTIC')
        need(type(kernel.get('pppDevice',False)) is bool and
             type(kernel.get('modules',{})) is dict and all(literal(r'[a-z0-9_]{1,28}', k) and type(v) is bool
             for k,v in kernel.get('modules',{}).items()) and type(kernel.get('pidsEvents',{})) is dict and
             all(k in ('root','system.slice','unit') and (v is None or type(v) is int and v >= 0)
             for k,v in kernel.get('pidsEvents',{}).items()), 'PANEL_LAC_DIAGNOSTIC')
        return proof['kind']
    if proof['kind'] == 'r1-unit-snapshot':
        units, refusals = proof['units'], proof['refusals']
        manager, seed = proof['managerJobs'], proof['seedService']
        need(literal(r'[a-f0-9]{24}', proof['nodeId']) and literal(BOOT_ID, proof['bootId']) and
             literal(SHA, proof['ensureUnitSha256']) and proof['pending'] in ('generated','missing','native','unobserved') and
             (proof['ikeNative'] is None or type(proof['ikeNative']) is bool) and
             proof['outcome'] in ('accepted','not-needed','refused') and type(units) is dict and
             set(units) == set(R1_SNAPSHOT_UNITS) and type(refusals) is list and len(refusals) <= 3,
             'PANEL_R1_UNIT_SNAPSHOT')
        need(manager is None or (type(manager) is dict and manager.keys() == {'exit','stdoutBytes','stderrBytes','empty'} and
             type(manager['exit']) is int and 0 <= manager['exit'] <= 255 and
             all(type(manager[k]) is int and 0 <= manager[k] <= 128*1024 for k in ('stdoutBytes','stderrBytes')) and
             type(manager['empty']) is bool and manager['empty'] == (manager['exit'] == manager['stdoutBytes'] == manager['stderrBytes'] == 0)),
             'PANEL_R1_MANAGER_JOBS')
        need(seed is None or (type(seed) is dict and seed.keys() == {'Type','ActiveState','SubState','MainPID','Job'} and
             all(seed[k] in (None, '[nonstandard]') or literal(r'[a-z0-9-]{0,40}', seed[k])
                 for k in ('Type','ActiveState','SubState','MainPID')) and type(seed['Job']) is bool), 'PANEL_R1_SEED_SERVICE')
        for row in units.values():
            need(row is None or (type(row) is dict and set(row) == set(R1_UNIT_LABELS) | set(R1_UNIT_PRESENCE) and
                 all(row[k] in (None, '[nonstandard]') or literal(r'[-/a-zA-Z0-9_.:@]{0,170}', row[k]) for k in R1_UNIT_LABELS) and
                 all(type(row[k]) is bool for k in R1_UNIT_PRESENCE)), 'PANEL_R1_UNIT_SNAPSHOT')
        for item in refusals:
            need(type(item) is dict and item.keys() == {'code','frames'} and literal(r'[A-Z0-9_]{1,70}', item['code']) and
                 type(item['frames']) is list and len(item['frames']) <= 8 and all(
                 type(f) is list and len(f) == 3 and f[0] in R1_DIAGNOSTIC_FILES and
                 type(f[1]) is int and 1 <= f[1] <= 20000 and literal(r'[a-zA-Z_][a-zA-Z0-9_]{0,63}', f[2])
                 for f in item['frames']), 'PANEL_R1_UNIT_SNAPSHOT')
        return proof['kind']
    if proof['kind'] == 'r1-provision':
        # Native dpkg/systemctl/ip output, captured before panel enrollment.
        # Bound decoded bytes as well as the surrounding compressed frame.
        d, post, reason = (proof[k] for k in ('diagnostic','postimage','reason'))
        need((d is None and reason is None) or (type(d) is dict and literal(r'R1_[A-Z0-9_]{1,64}', reason) and
             d.keys() == {'action','stdoutB64','stderrB64','truncated'} and
             (d['action'] is None or literal(r'[a-z][a-z0-9-]{0,63}',d['action'])) and
             type(d['truncated']) is bool and all(type(d[k]) is str and len(d[k]) <= 5464 for k in ('stdoutB64','stderrB64'))),
             'PANEL_R1_DIAGNOSTIC')
        if d is not None:
            streams = [base64.b64decode(d[k], validate=True) for k in ('stdoutB64','stderrB64')]
            need(sum(map(len,streams)) <= 4096 and (d['action'] is not None or not any(streams)) and
                 not any(re.search(rb'BEGIN .*PRIVATE KEY|Bearer |connect\.sid', b, re.I) for b in streams), 'PANEL_R1_DIAGNOSTIC')
        need(post is None or (type(post) is dict and post.keys() == {'versions','nftables'} and
             type(post['versions']) is dict and len(post['versions']) == 11 and
             all(literal(r'[a-z0-9][a-z0-9.+-]{0,63}', k) and literal(r'[0-9A-Za-z.:+~\-]{1,128}',v)
                 for k,v in post['versions'].items()) and
             {'nftables','libnftables1','libjansson4'} <= post['versions'].keys() and
             post['nftables'] == {'status':'installed','version':post['versions']['nftables']}), 'PANEL_R1_POSTIMAGE')
        return proof['kind']
    # These producers carry typed socket/profile projections, never payloads,
    # private keys, raw access lines or panel authentication material.
    fields = [proof]
    while fields:
        value = fields.pop()
        if type(value) is dict:
            pattern = r'pass(word)?|private|secret|cookie|csrf|authorization|credential|payload|^data$'
            if insert_evidence:
                pattern += r'|token|uuid|^uri$|^key$|^raw$'
            # Exactly this producer's bounded byte count, never TLS bytes.
            need(all((value is attempt and k == 'tlsPayloadSent') or not re.search(pattern, k, re.I)
                     for k in value), 'PANEL_ACTIVATION_EVIDENCE_PRIVATE')
            fields.extend(value.values())
        elif type(value) is list:
            fields.extend(value)
        elif type(value) is str:
            need(len(value) <= 512 and not re.search(r'BEGIN .*PRIVATE KEY|://|Bearer |connect\.sid', value, re.I),
                 'PANEL_ACTIVATION_EVIDENCE_PRIVATE')
    return proof['kind']


def evidence_bytes(pin, encoded):
    need(type(encoded) is str and len(encoded) < SERIAL_LIMIT, 'PANEL_ACTIVATION_EVIDENCE_BOUND')
    data = base64.b64decode(encoded, validate=True)
    decoder = zlib.decompressobj()
    raw = decoder.decompress(data, EVIDENCE_MAX+1)
    need(decoder.eof and not decoder.unconsumed_tail and not decoder.unused_data, 'PANEL_ACTIVATION_EVIDENCE_BOUND')
    return raw, check_evidence(pin, raw)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def put(path, chunks, mode, expected=None):
    need(path.parent.resolve() == path.parent, 'SEED_PATH')
    for parent in reversed(path.parents):
        if not parent.exists():
            parent.mkdir(mode=0o755)
            parent.chmod(0o755)  # stock User=nobody must be able to traverse the runtime asset paths
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    written = hashlib.sha256() if expected is not None else None
    with os.fdopen(fd, 'wb') as out:
        os.fchmod(out.fileno(), mode)
        for chunk in chunks:
            out.write(chunk)
            if written is not None:
                written.update(chunk)
        out.flush()
        os.fsync(out.fileno())
    need(written is None or written.hexdigest() == expected, 'SEED_DIGEST:'+path.name)


def member(tar, name, limit, exact=None):
    entry = tar.next()
    need(entry is not None and entry.name == name and entry.isfile() and not entry.sparse and
         0 < entry.size <= limit and (exact is None or entry.size == exact), 'SEED_MEMBER:' + name)
    stream = tar.extractfile(entry)
    need(stream is not None, 'SEED_STREAM:' + name)
    return stream


def install(tar, manifest, worker, root=Path('/')):
    role = manifest['role']
    metadata = manifest['files']
    files = seed_destinations(role, metadata)
    need(set(metadata) == set(files), 'SEED_ROSTER')
    runtime = root/str(RUN).lstrip('/')
    need(runtime.parent.resolve() == runtime.parent, 'SEED_RUNTIME_PATH')
    runtime.mkdir(mode=0o700)
    if MANAGED_SOURCE in metadata:
        release = root/str(RELEASE_ROOT).lstrip('/')
        release.mkdir(mode=RELEASE_DIR_MODE)
        release.chmod(RELEASE_DIR_MODE)
    for name, (target, mode) in files.items():
        size, sha = metadata[name]
        path = root/target.lstrip('/')
        ceiling = EXERCISE_MEMBER_MAX if name.startswith(SOURCE_PREFIX) else {
            'panel_payload': 180, 'relay_debs': 8, 'lac_debs': 8}.get(name, 48)*1024**2
        if name == 'bridge_main':
            ceiling = 4096
        elif name in RELEASE_MODES:
            ceiling = 64 << 20 if name.endswith('.zip') or Path(name).name.startswith('cc-agent-') else 32768
        with member(tar, name, ceiling, size) as data:
            put(path, iter(lambda: data.read(262144), b''), mode, sha if name == 'panel_payload' else None)
        need(name == 'panel_payload' or digest(path) == sha, 'SEED_DIGEST:' + name)
    need(tar.next() is None, 'SEED_TRAILING_MEMBER')
    # Plain SSH resolves Xray geodata beside the executable.
    for name, target in XRAY_ASSET_LINKS.items():
        link = root/'usr/local/bin'/name
        need(link.parent.resolve() == link.parent, 'SEED_ASSET_LINK_PARENT')
        link.symlink_to(target)
    if MANAGED_R2_UNIT in metadata:
        provision_r2_account(root)
    if 'bridge_main' in metadata:
        # The bridge syntax probe uses LogsDirectory before any service start.
        logdir = root/'var/log/xray'
        need(logdir.parent.resolve() == logdir.parent, 'SEED_XRAY_LOG_PARENT')
        for parent in reversed(logdir.parents):
            if not parent.exists():
                parent.mkdir(mode=0o755)
                parent.chmod(0o755)
        logdir.mkdir(mode=0o755)
        logdir.chmod(0o755)
    put(root/str(RUN/'worker.py').lstrip('/'), (worker,), 0o600)
    put(root/str(RUN/'manifest.json').lstrip('/'), (json.dumps(manifest).encode(),), 0o600)


def cmd(*args, timeout=20):
    return sp.run(args, env=ENV, stdin=sp.DEVNULL, capture_output=True, check=True, timeout=scaled(timeout)).stdout


def provision_r2_account(root):
    if root == Path('/'):
        need(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd' and
             os.stat('/').st_dev == os.stat('/dev/vda1').st_rdev, 'SEED_R2_ACCOUNT_GUEST')
    # Allocate a system account in this guest only. Do not assume a numeric
    # ID or alter any unit/config permissions here; Setup owns the latter.
    cmd('/usr/bin/systemd-sysusers', f'--root={root}', '--inline',
        'u xray - "Xray service" /nonexistent /usr/sbin/nologin')
    def account(name):
        rows = [row.split(':') for row in (root/'etc'/name).read_text().splitlines() if row.startswith('xray:')]
        need(len(rows) == 1, 'SEED_R2_ACCOUNT')
        return rows[0]
    user, group = account('passwd'), account('group')
    need(len(user) == 7 and len(group) == 4 and user[3] == group[2] and
         all(literal(r'[1-9][0-9]{0,9}', value) for value in user[2:4]) and
         user[-2:] == ['/nonexistent', '/usr/sbin/nologin'], 'SEED_R2_ACCOUNT')


def net():
    def ip(*args):
        return json.loads(cmd('/usr/sbin/ip', '-j', *args, timeout=3))
    return ip('addr', 'show'), ip('-4', 'route', 'show', 'table', 'all'), ip('-6', 'route', 'show', 'table', 'all')


def network_ok(role, mac, links, v4, v6, *, wizard_origin=False):
    need(len(links) == 2 and {r['ifname'] for r in links} == {'test0', 'lo'}, 'GUEST_LINKS')
    eth = next(r for r in links if r['ifname'] == 'test0')
    need(eth['address'] == mac and 'UP' in eth['flags'] and
         [(a['family'], a['local'], a['prefixlen']) for a in eth['addr_info']] == [('inet', ROLES[role], 24)],
         'GUEST_ADDRESS')
    allowed = {('main', 'unicast', '10.77.57.0/24', 'test0'), ('local', 'local', ROLES[role], 'test0'),
               ('local', 'broadcast', '10.77.57.255', 'test0'), ('local', 'broadcast', '10.77.57.0', 'test0'),
               ('local', 'local', '127.0.0.0/8', 'lo'), ('local', 'local', '127.0.0.1', 'lo'),
               ('local', 'broadcast', '127.255.255.255', 'lo')}
    if wizard_origin:
        expected = {'dst': WIZARD_ORIGIN, 'flags': []}
        if role == 'P':
            expected.update(table='local', type='local', dev='lo', scope='host', protocol='kernel', prefsrc=WIZARD_ORIGIN)
        else:
            need(role == 'R1', 'GUEST_ROUTES')
            expected.update(dev='test0', scope='link', protocol='static')
        need(v4.count(expected) == 1, 'GUEST_ROUTES')
        v4 = [row for row in v4 if row != expected]
    rows = {(r.get('table', 'main'), r.get('type', 'unicast'), r.get('dst'), r.get('dev')) for r in v4}
    need(not v6 and rows <= allowed and ('main', 'unicast', '10.77.57.0/24', 'test0') in rows and
         ('local', 'local', ROLES[role], 'test0') in rows and all(r.get('protocol') == 'kernel' and
          not r.keys() & {'gateway', 'via', 'nhid', 'nexthops', 'encap', 'newdst'} for r in v4), 'GUEST_ROUTES')


def configure(role, mac, *, setup_witness=False, wizard_origin=False):
    ip = '/usr/sbin/ip'
    sysctl = '/usr/sbin/sysctl'
    cmd(sysctl, '-qw', 'net.ipv6.conf.all.disable_ipv6=1', 'net.ipv6.conf.default.disable_ipv6=1',
        'net.ipv4.ip_forward=0')
    links, _, _ = net()
    need(len(links) == 2, 'GUEST_NIC_COUNT')
    nic, = (r['ifname'] for r in links if r.get('address') == mac and r['ifname'] != 'lo')
    need(re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', nic), 'GUEST_NIC_NAME')
    # Manage only this NIC in the disposable guest, with no gateway or DNS.
    put(Path('/run/systemd/network/05-c3-testb.network'),
        (f'[Match]\nMACAddress={mac}\n[Network]\nAddress={ROLES[role]}/24\nDHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\n'.encode(),), 0o644)
    cmd(ip, 'link', 'set', 'dev', nic, 'down')
    if nic != 'test0':
        cmd(ip, 'link', 'set', 'dev', nic, 'name', 'test0')
    cmd(ip, 'link', 'set', 'dev', 'lo', 'up')
    cmd(ip, 'link', 'set', 'dev', 'test0', 'up')
    cmd(ip, 'addr', 'replace', ROLES[role]+'/24', 'dev', 'test0')
    if wizard_origin:
        if role == 'P':
            cmd(ip, 'addr', 'add', WIZARD_ORIGIN+'/32', 'dev', 'lo')
        else:
            need(role == 'R1', 'GUEST_ROUTES')
            cmd(ip, 'route', 'add', WIZARD_ORIGIN+'/32', 'dev', 'test0', 'scope', 'link', 'proto', 'static')
    network_ok(role, mac, *net(), wizard_origin=wizard_origin)
    sshd = Path('/etc/ssh/sshd_config')
    need(not sshd.is_symlink() and sshd.is_file(), 'STOCK_SSHD_CONFIG')
    config = f'''AddressFamily inet
ListenAddress {ROLES[role]}
HostKey {RUN}/host_key
AllowUsers root
PermitRootLogin prohibit-password
PubkeyAuthentication yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
UsePAM yes
AuthorizedKeysFile {RUN}/authorized
DisableForwarding yes
PermitTunnel no
PrintMotd no
PrintLastLog no
Subsystem sftp internal-sftp
'''
    if setup_witness:
        config += 'LogLevel VERBOSE\n'
    staged = sshd.with_name('sshd_config.c3-testb')
    put(staged, (config.encode(),), 0o600)
    staged.replace(sshd)
    cmd('/usr/bin/systemctl', 'daemon-reload')
    cmd('/usr/bin/systemctl', 'restart', 'ssh.service')


def observe(nonce):
    need(os.geteuid() == 0 and re.fullmatch(r'[a-f0-9]{32}', nonce), 'INVENTORY_CHALLENGE')
    manifest = json.loads((RUN/'manifest.json').read_bytes())
    role, mac = manifest['role'], manifest['mac']
    network_ok(role, mac, *net(), wizard_origin=WIZARD_SOURCE in manifest['files'])
    files = {}
    for name, (path, mode) in seed_destinations(role, manifest['files']).items():
        path = Path(path)
        st = path.lstat()
        need(stat.S_ISREG(st.st_mode) and (st.st_uid, stat.S_IMODE(st.st_mode)) == (0, mode), 'GUEST_FILE_MODE:' + name)
        # The large panel payload is hashed on install and before unpack.
        files[name] = manifest['files'][name][1] if name == 'panel_payload' else digest(path)
        need([st.st_size, files[name]] == manifest['files'][name], 'GUEST_FILE_DRIFT:' + name)
    for name, target in XRAY_ASSET_LINKS.items():
        link = Path('/usr/local/bin')/name
        need(link.is_symlink() and link.readlink() == target and
             link.resolve(strict=True) == Path('/usr/local/share/xray')/name, 'SEED_ASSET_LINK:' + name)
    xray = slot(role)
    props = cmd('/usr/bin/systemctl', 'show', '-p', 'LoadState,FragmentPath,ActiveState,MainPID', f'{xray}.service')
    need(dict(line.split('=', 1) for line in props.decode().splitlines()) == {
        'LoadState': 'loaded', 'FragmentPath': f'/etc/systemd/system/{xray}.service', 'ActiveState': 'inactive', 'MainPID': '0',
    }, 'STOCK_XRAY_NOT_INACTIVE')
    need(cmd('/usr/bin/systemctl', 'is-active', 'ssh.service') == b'active\n', 'STOCK_SSH_NOT_ACTIVE')
    need(os.stat('/').st_dev == os.stat('/dev/vda1').st_rdev, 'GUEST_ROOT')
    return {'role': role, 'nonce': nonce, 'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'dmi': Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower(),
            'release': os.uname().release, 'pid1': Path('/proc/1/comm').read_text().strip(),
            'address': ROLES[role], 'mac': mac, 'slot': xray, 'filesSha256': hashlib.sha256(
                json.dumps(files, sort_keys=True).encode()).hexdigest()}


def ssh_inventory(nonce):
    need(re.fullmatch(r'[a-f0-9]{32}', nonce), 'SSH_CHALLENGE')
    def one(role):
        reply = cmd(*ssh_argv(role), f'/usr/bin/python3 -IB {RUN}/worker.py observe {nonce}', timeout=38)
        need(0 < len(reply) < 1024, 'SSH_INVENTORY_BOUND')
        return role, json.loads(reply)
    with ThreadPoolExecutor(max_workers=len(ROLES)) as pool:
        return dict(pool.map(one, ROLES))


def panel_args(line, manifest):
    parsed = re.fullmatch(rb'PANEL ([0-9a-f]{32}) ([0-9]{1,5})', line)
    need(parsed is not None and manifest['role'] == 'P' and 'panel_payload' in manifest['files'], 'PANEL_COMMAND')
    assert parsed is not None
    nonce, timeout = parsed[1].decode(), int(parsed[2])
    need(1 <= timeout <= scaled(MAX_PANEL_SECONDS), 'PANEL_TIMEOUT_BOUND')
    return nonce, timeout


def panel_identity(nonce, manifest):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    return {'nonce': nonce, 'boot': boot, 'payloadSha256': manifest['files']['panel_payload'][1]}


def activation_args(line, manifest, ssh_challenge=None):
    identity = SETUP_SOURCE in manifest['files']
    required = {SETUP_SOURCE} if identity else {'lac_debs', SOURCE_PREFIX+'vm_fork_entry.py'}
    need(line.startswith(b'ACTIVATE ') and len(line) < SERIAL_LIMIT and manifest['role'] == 'P' and
         required | {'panel_payload'} <= set(manifest['files']), 'ACTIVATION_COMMAND')
    data = json.loads(line[9:])
    continuation = type(data) is dict and 'l2tpInstallContinuation' in data
    recovery = type(data) is dict and 'fiveRecovery' in data
    if recovery or RECOVERY_SOURCES.intersection(manifest['files']):
        data = recovery_object(line[9:])
        need(recovery and data['fiveRecovery'] in RECOVERY_OPERATIONS and not continuation and recovery_scope(manifest),
             'FIVE_RECOVERY_SCOPE')
    fields = {'nonce', 'budget', 'roles', 'seeds', 'sshChallenge', 'relay', 'hostBoot'}
    need(type(data) is dict and data.keys() == fields | ({'l2tpInstallContinuation'} if continuation else set()) |
         ({'fiveRecovery'} if recovery else set()) and
         (not continuation or (data['l2tpInstallContinuation'] is True and not identity and MANAGED_SOURCE not in manifest['files']
                               and not (FIVE_SOURCES | INSERT_SOURCES | RECOVERY_SOURCES).intersection(manifest['files']))) and
         literal(NONCE, data['nonce']) and literal(NONCE, data['sshChallenge']) and data['nonce'] != data['sshChallenge'] and
         (ssh_challenge is None or data['sshChallenge'] == ssh_challenge) and
         literal(BOOT_ID, data['hostBoot']) and
         type(data['budget']) is int and 1 <= data['budget'] <= scaled(MAX_ACTIVATION_SECONDS), 'ACTIVATION_IDENTITY')
    roles, seeds, relay = data['roles'], data['seeds'], data['relay']
    need(type(roles) is dict and type(seeds) is dict and roles.keys() == seeds.keys() == ROLES.keys() and
         (relay is None if identity else type(relay) is dict and relay.keys() == {'role', 'archiveSha256'} and
          relay['role'] == 'R1' and literal(SHA, relay['archiveSha256']) and
          relay['archiveSha256'] == manifest['files']['lac_debs'][1]), 'ACTIVATION_ROSTER')
    for role, row in roles.items():
        seed = seeds[role]
        mac = '52:54:00:77:57:%02x' % int(ROLES[role].rsplit('.', 1)[1])
        need(type(row) is dict and row.keys() == {'role', 'nonce', 'boot', 'dmi', 'release', 'pid1', 'address',
             'mac', 'slot', 'filesSha256'} and row['role'] == role and row['address'] == ROLES[role] and
             row['pid1'] == 'systemd' and row['slot'] == slot(role) and row['mac'] == mac and
             literal(NONCE, row['nonce']) and row['nonce'] not in (data['nonce'], data['sshChallenge']) and
             literal(BOOT_ID, row['boot']) and row['boot'] != data['hostBoot'] and literal(BOOT_ID, row['dmi']) and literal(SHA, row['filesSha256']) and
             type(seed) is dict and seed.keys() == {'diskSha256', 'slot', 'filesSha256'} and
             literal(SHA, seed['diskSha256']) and seed['slot'] == row['slot'] and seed['filesSha256'] == row['filesSha256'],
             'ACTIVATION_ROLE')
    need(all(len({row[key] for row in roles.values()}) == 5 for key in ('boot', 'dmi', 'nonce')) and
         len({seed['diskSha256'] for seed in seeds.values()}) == 5, 'ACTIVATION_INDEPENDENCE')
    return data


TIMING_LIMITS = {'elapsedMs', 'sampleGapMs', 'budgetMs', 'dwellMs', 'switchAfterHealthyMs',
                 'failures', 'periodMs', 'apiTimeoutMs', 'primaryOK', 'reserveOK', 'activePath',
                 'timeoutMs', 'guestMs', 'timedOut', 'exit'}


INSERT_TIMING_KINDS = ('insert-flow', 'insert-interruption')
INSERT_TIMING_PHASES = ('apply-priority', 'apply-tail', 'apply-middle', 'delete-old')
INSERT_TIMING_PATHS = {'default': (('P','R1','B'), ('P','R1','R2','B')),
                       'geo': (('P','R1','A'), ('P','R1','A')),
                       'ppp': (('R1','B'), ('R1','R2','B'))}
# One summary per lane per window, never paged or truncated. At 19 digits
# per stamp the largest frame is 3835 bytes at 44 episodes; 45 can exceed 3899.
INSERT_EPISODE_LIMIT = 44


def valid_insert_delete(row):
    return (row.keys() == {'kind','phase','operationId'} and row['kind'] == INSERT_DELETE_CONFIRMED and
            row['phase'] == 'delete-old' and literal(INSERT_DELETE_OPERATION, row['operationId']))


def valid_insert_card_event(row):
    if type(row) is not dict or row.keys() != {'kind','phase','role','fields'} or (
            any(type(row[k]) is not str for k in ('kind','phase','role')) or
            row['kind'] not in INSERT_CARD_EVENTS or row['phase'] not in INSERT_CARD_PHASES or row['role'] not in ROLES):
        return False
    fields = row['fields']
    return (type(fields) is list and 1 <= len(fields) <= INSERT_CARD_EVENT_FIELDS and
            all(type(k) is str and CARD_FIELD.fullmatch(k) for k in fields) and fields == sorted(set(fields)))


def check_insert_timing(row, *, path_type):
    """Closed ProbeWindow timing row. Its sample pin does not admit an evidence body."""
    code = 'PANEL_ACTIVATION_INSERT_TIMING'
    kind, phase, lane = (row.get(k) for k in ('kind','phase','lane'))
    need(type(kind) is str and kind in INSERT_TIMING_KINDS and
         type(phase) is str and phase in INSERT_TIMING_PHASES and
         type(lane) is str and lane in INSERT_TIMING_PATHS, code)
    keys = {'kind','phase','lane'}

    def ns(value):
        return type(value) is int and 0 < value < 2**63

    if kind == 'insert-flow':
        need(row.keys() == keys | {'status','path','evidenceSha256','observedNs'}, code)
        status, path = row['status'], row['path']
        need(type(status) is str and type(path) is path_type and len(path) <= 4 and
             all(type(role) is str for role in path) and
             literal(SHA, row['evidenceSha256']) and ns(row['observedNs']), code)
        old, new = INSERT_TIMING_PATHS[lane]
        paths = (old, new) if phase == 'apply-middle' else (new,) if phase == 'delete-old' else (old,)
        need((status == 'ok' and tuple(path) in paths) or (status == 'miss' and not path), code)
        return

    need(row.keys() == keys | {'boundsNs'}, code)
    bounds = row['boundsNs']
    need(type(bounds) is list and len(bounds) <= INSERT_EPISODE_LIMIT, code)
    previous = 0
    for episode in bounds:
        # Opening/settled success on every lane means neither endpoint can be
        # null at emission. Rounded stamps may coincide; do not invent a gap.
        need(type(episode) is list and len(episode) == 4 and all(ns(t) for t in episode), code)
        before, first, last, after = episode
        need(previous <= before <= first <= last <= after, code)
        previous = after


def timing_fields(row):
    if row.get('kind') == 'reserve-change-timing':
        phase = row.get('phase')
        fields = {k: row.get(k) for k in ('elapsedMs', 'budgetMs', 'completed')}
        need(phase in ('add-draft', 'add-preview', 'remove-draft', 'remove-preview') and
             (literal(BOOT_ID, row.get('operationId')) if phase.endswith('-preview') else 'operationId' not in row) and
             type(fields['elapsedMs']) is int and 0 <= fields['elapsedMs'] <= 10800000 and
             type(fields['budgetMs']) is int and 0 < fields['budgetMs'] <= 10800000 and
             type(fields['completed']) is bool, 'PANEL_RESERVE_CHANGE_TIMING')
        return fields
    if row.get('kind') not in {'switch-timing', 'r1-stock-timing'}:
        return {}
    fields = {k: row[k] for k in TIMING_LIMITS & row.keys()}
    need(all((v in ('primary', 'reserve', 'none') if k == 'activePath' else
              type(v) is bool if k in ('primaryOK', 'reserveOK', 'timedOut') else
              type(v) is int and -10800000 <= v <= 10800000) for k, v in fields.items()),
         'PANEL_ACTIVATION_TIMING')
    return fields


def r1_baseline_fields(row):
    if row.get('kind') != 'fork-ppp-r1-baseline-main':
        return {}
    names = ('panelMainSha256ByDialer', 'nativeMainSha256', 'panelReadUnixNs', 'nativeReadUnixNs')
    pins, native, panel_read, native_read = (row.get(k) for k in names)
    need(literal(BOOT_ID, row.get('operationId')) and type(pins) is dict and pins.keys() == {'A', 'B'} and
         all(literal(SHA, p) for p in (*pins.values(), native)) and
         all(type(pair) is list and len(pair) == 2 and all(type(t) is int for t in pair) and
             0 < pair[0] <= pair[1] < 2**63 for pair in (panel_read, native_read)), 'PANEL_R1_BASELINE_MAIN')
    return {k: row[k] for k in names}


def exercise_source(manifest, name):
    key = SOURCE_PREFIX+name
    need(key in manifest['files'] and literal(r'[a-z0-9_]{1,48}\.py', name), 'PANEL_ACTIVATION_SOURCE')
    path = EXERCISE_ROOT/name
    st = path.lstat()
    size, pin = manifest['files'][key]
    need(stat.S_ISREG(st.st_mode) and (st.st_size, st.st_uid, stat.S_IMODE(st.st_mode)) == (size, EXERCISE_SOURCE_UID, 0o400)
         and 0 < size <= EXERCISE_MEMBER_MAX, 'PANEL_ACTIVATION_SOURCE')
    raw = path.read_bytes()
    need(len(raw) == size and hashlib.sha256(raw).hexdigest() == pin, 'PANEL_ACTIVATION_SOURCE_PIN')
    return raw, pin


class ActivationContext:
    """Bound to the single P exercise and its original, synchronous controller."""

    def __init__(self, data, manifest, session, rpc, emit):
        self.nonce, self.roles, self.seeds, self.relay = (data[k] for k in ('nonce', 'roles', 'seeds', 'relay'))
        self.host_boot = data['hostBoot']
        self.l2tp_install_continuation = data.get('l2tpInstallContinuation', False)
        challenge = data['sshChallenge']
        self.substrate = {'status': 'VM_PRIVATE_STOCK_SSH_SUBSTRATE', 'sshFrom': 'P', 'challenge': challenge,
                          'ssh': {k: {**v, 'nonce': challenge} for k,v in self.roles.items()}}
        self._manifest, self._session, self._rpc, self._emit = manifest, session, rpc, emit
        self._carriers = None
        self._spent = set()
        self._record_count = 0
        self._regular_count = self._card_drift_count = 0
        self._card_telemetry = {}
        self._evidence = {}
        self._peer_snapshots = set()
        self._insert_arm = self._insert_deleted = None
        self._recovery_verified = False
        self.faults = self  # implements simple_fork_scenario.Faults, without creating a fabric

    def remaining(self):
        return self._session.check()

    def recovery_remaining(self):
        lease = getattr(self._session, '_recovery_remaining', None)
        need(self._recovery_verified and callable(lease), 'FIVE_RECOVERY_LEASE')
        return lease()

    def bind_recovery_observer(self, factory, **scope):
        self.recovery_remaining()
        bind = getattr(self._session, '_recovery_bind_observer', None)
        need(callable(bind) and callable(factory), 'FIVE_RECOVERY_OBSERVER')
        return bind(factory, **scope)

    def _insert_scope(self):
        return (self._manifest.get('role') == 'P' and not self.l2tp_install_continuation and
                INSERT_ROSTER == {name for name in self._manifest.get('files', ()) if name.startswith(SOURCE_PREFIX)})

    def record(self, row):
        # Export only a digest, closed labels and typed proof fields.
        need(type(row) is dict, 'PANEL_ACTIVATION_EVENT_BOUND')
        kind = row.get('kind')
        if kind in INSERT_CARD_EVENTS:
            need(self._insert_scope() and valid_insert_card_event(row), 'PANEL_ACTIVATION_INSERT_CARD_EVENT')
            if kind == 'insert-card-telemetry':
                buckets = self._card_telemetry
                need(buckets is not None, 'PANEL_ACTIVATION_INSERT_CARD_EVENT')
                key = row['phase'],row['role']
                fields = buckets.get(key,set()).union(row['fields'])
                need(len(fields) <= INSERT_CARD_EVENT_FIELDS, 'PANEL_ACTIVATION_INSERT_CARD_EVENT')
                buckets[key] = fields
            else:
                # Report observed drift before a cleanup guard can replace it.
                # This is a bounded event on the existing channel, not wire I/O.
                need(self._card_drift_count < INSERT_CARD_DRIFT_EVENTS, 'PANEL_ACTIVATION_EVENT_BOUND')
                self._card_drift_count += 1
                self._record_event(row,row)
            return
        self.recovery_remaining() if self._recovery_verified else self.remaining()
        cap = INSERT_REGULAR_EVENTS if self._insert_scope() else ACTIVATION_EVENT_LIMIT
        need(self._regular_count < cap, 'PANEL_ACTIVATION_EVENT_BOUND')
        insert_timing = kind in INSERT_TIMING_KINDS
        insert_delete = kind == INSERT_DELETE_CONFIRMED
        if insert_delete:
            need(self._insert_scope() and self._insert_deleted is None and valid_insert_delete(row),
                 'PANEL_ACTIVATION_INSERT_DELETE')
            self._insert_deleted = row['operationId']
        if insert_timing:
            files = self._manifest['files']
            need(self._manifest['role'] == 'P' and (FIVE_SOURCES | INSERT_SOURCES).issubset(files) and
                 SETUP_SOURCE not in files and MANAGED_SOURCE not in files and
                 not self.l2tp_install_continuation, 'PANEL_ACTIVATION_INSERT_SCOPE')
            # Check before encoding (including very large integers and nested values).
            check_insert_timing(row, path_type=tuple)
        if insert_timing or insert_delete:
            public = row  # The exact checked projection is the original row.
        else:
            public = {k: row[k] for k in ('kind', 'phase') if literal(r'[a-z][a-z0-9-]{0,62}', row.get(k))}
            public.update(timing_fields(row))
            public.update(r1_baseline_fields(row))
            if row.get('kind') == 'managed-terminal':
                need(MANAGED_SOURCE in self._manifest['files'], 'PANEL_ACTIVATION_MANAGED_EVENT')
                from vm_fork_broadcast import terminal_fields
                public.update(terminal_fields(row))
            if row.get('kind') == 'managed-progress' or 'r2Runtime' in row:
                need(MANAGED_SOURCE in self._manifest['files'], 'PANEL_ACTIVATION_MANAGED_EVENT')
                from vm_fork_managed import r2_runtime_fields
                public.update(r2_runtime_fields(row))
            if literal(BOOT_ID, row.get('operationId')):
                public['operationId'] = row['operationId']
        self._record_event(row,public)
        self._regular_count += 1

    def _record_event(self, row, public):
        raw = json.dumps(row, sort_keys=True, separators=(',', ':')).encode()
        need(self._record_count < ACTIVATION_EVENT_LIMIT and len(raw) <= 65536, 'PANEL_ACTIVATION_EVENT_BOUND')
        self._record_count += 1
        self._emit(serial_frame('PANEL_EVENT', {'nonce': self.nonce, 'seq': self._record_count, **public,
                                                'sha256': hashlib.sha256(raw).hexdigest()}))

    def flush_insert_card_telemetry(self):
        buckets = self._card_telemetry
        need(self._insert_scope() and buckets is not None, 'PANEL_ACTIVATION_INSERT_CARD_EVENT')
        self._card_telemetry = None
        for (phase,role), fields in sorted(buckets.items()):
            row = dict(kind='insert-card-telemetry',phase=phase,role=role,fields=sorted(fields))
            self._record_event(row,row)

    def retain(self, pin, raw):
        recovery = getattr(self, '_recovery_verified', False)
        self.recovery_remaining() if recovery else self.remaining()
        kind = check_evidence(pin, raw, recovery=True) if recovery else check_evidence(pin, raw)
        if kind in INSERT_EVIDENCE_KINDS:
            need(self._insert_scope(), 'PANEL_ACTIVATION_INSERT_SCOPE')
        if kind == 'five-insert-cut-arm':
            proof = json.loads(raw)
            need(self._insert_arm is None and self._evidence.get(proof['inventorySha256']) == 'five-insert-inventory',
                 'PANEL_ACTIVATION_INSERT_ARM')
            self._insert_arm = (proof['operationId'], proof['deletedLinkId'], proof['middleLinkId'], pin)
        if kind in ('fork-ppp-ike','fork-ppp-ppp','fork-ppp-fabric','fork-ppp-lac-stop'):
            need(kind not in self._peer_snapshots, 'PANEL_IKE_SNAPSHOT_REPLAY')
            self._peer_snapshots.add(kind)
            for frame in panel_log_frames(self.nonce, kind, raw):
                self._emit(frame)
            return
        need(pin not in self._evidence and len(self._evidence) < EVIDENCE_COUNT, 'PANEL_ACTIVATION_EVIDENCE_BOUND')
        self._evidence[pin] = kind
        if kind in RECOVERY_KINDS:
            count = (len(raw)+LOG_CHUNK-1)//LOG_CHUNK
            for index in range(count):
                chunk = raw[index*LOG_CHUNK:(index+1)*LOG_CHUNK]
                self._emit(serial_frame('PANEL_EVIDENCE', {'nonce': self.nonce, 'seq': len(self._evidence), 'kind': kind,
                    'sha256': pin, 'index': index, 'count': count, 'body': base64.b64encode(chunk).decode('ascii')}))
            return
        self._emit(serial_frame('PANEL_EVIDENCE', {'nonce': self.nonce, 'seq': len(self._evidence), 'kind': kind,
            'sha256': pin, 'body': base64.b64encode(zlib.compress(raw, 1)).decode('ascii')}))

    def source(self, name):
        return exercise_source(self._manifest, name)

    def arm(self, enrollment):
        from simple_fork_baseline import EDGES
        from simple_fork_scenario import Carrier, Enrollment, PAIRS
        expected = {(dest, src, port) for src,dest,port in EDGES}
        need(self._carriers is None and type(enrollment) is Enrollment and literal(NONCE, enrollment.challenge) and
             literal(SHA, enrollment.evidence_sha256) and type(enrollment.carriers) is tuple and len(enrollment.carriers) == 3,
             'PANEL_ACTIVATION_ENROLLMENT')
        need(self._evidence.get(enrollment.evidence_sha256) == 'enrollment', 'PANEL_ACTIVATION_ENROLLMENT_EVIDENCE')
        carriers = {}
        for row, pair in zip(enrollment.carriers, PAIRS):
            need(type(row) is Carrier and (row.dialer, row.listener) == pair and type(row.port) is int and
                 (row.dialer, row.listener, row.port) in expected and literal(r'[a-f0-9]{24}', row.link_id) and
                 literal(SHA, row.listener_proof_sha256) and self._evidence.get(row.listener_proof_sha256) == 'listener',
                 'PANEL_ACTIVATION_CARRIER')
            carriers[row.dialer, row.listener, row.port] = dict(dialer=row.dialer, listener=row.listener, port=row.port,
                     linkId=row.link_id, listenerProofSha256=row.listener_proof_sha256)
        need(len({row['linkId'] for row in carriers.values()}) == 3, 'PANEL_ACTIVATION_CARRIER')
        self._carriers = carriers

    def arm_insert(self, operation_id, deleted_link_id, middle_link_id, evidence_sha256):
        """Arm just the middle carrier after the confirmed DELETE event and typed evidence."""
        self.remaining()
        need(self._insert_scope() and self._carriers is None and self._insert_deleted == operation_id and
             self._insert_arm == (operation_id, deleted_link_id, middle_link_id, evidence_sha256),
             'PANEL_ACTIVATION_INSERT_ARM')
        dialer, listener, port = INSERT_MIDDLE_CARRIER
        self._carriers = {INSERT_MIDDLE_CARRIER: dict(dialer=dialer, listener=listener, port=port,
            linkId=middle_link_id, operationId=operation_id, armEvidenceSha256=evidence_sha256)}

    def request(self, op, carrier, *, seconds=None):
        need(op in ('cut', 'restore') and self._carriers is not None and
             type(carrier) is tuple and carrier in self._carriers and
             ((op == 'cut' and seconds is not None) or (op == 'restore' and seconds is None)), 'PANEL_ACTIVATION_REQUEST')
        assert self._carriers is not None
        payload = {'carrier': self._carriers[carrier]}
        if op == 'cut':
            need(carrier not in self._spent, 'PANEL_ACTIVATION_SPENT')
            self._spent.add(carrier)  # consume before dispatch; do not retry an ambiguous cut
            payload['seconds'] = seconds
        return self._rpc(op, payload, self.remaining())

    def snapshot(self):
        return self._rpc('snapshot', {}, self.remaining())

    @contextmanager
    def cut_carrier(self, dialer, listener, port, *, seconds):
        carrier = (dialer, listener, port)
        row = self.request('cut', carrier, seconds=seconds)
        released, reads = None, 0
        def read():
            nonlocal reads
            if released is not None:
                return released
            reads += 1
            assert self._carriers is not None
            return row if reads == 1 else self._rpc('observe', {'carrier': self._carriers[carrier]}, self.remaining())
        try:
            yield read
        except BaseException:
            try:
                self.request('restore', carrier)
            except Exception:
                pass  # host finally releases on transport failure; preserve the original refusal
            raise
        else:
            released = self.request('restore', carrier)


class WorkerRPC:
    def __init__(self, nonce, emit, wire, cancelled):
        self.nonce, self.emit, self.wire, self.cancelled = nonce, emit, wire, cancelled
        self.seq, self.broken = 0, False

    def __call__(self, op, payload, seconds):
        need(not self.broken and not self.cancelled() and self.seq < 24 and seconds > 0, 'PANEL_ACTIVATION_RPC')
        self.seq += 1
        self.broken = True  # transport is spent until the exact synchronous reply joins
        end = time.monotonic() + min(seconds, scaled(8 if op == 'setup-witness' else RPC_WAIT_SECONDS))
        self.emit(serial_frame('FABRIC_REQUEST', {'nonce': self.nonce, 'seq': self.seq, 'op': op, **payload}))
        data = b''
        while not data.endswith(b'\n'):
            left = end-time.monotonic()
            need(left > 0 and not self.cancelled(), 'PANEL_ACTIVATION_RPC_TIMEOUT')
            if not select.select([self.wire], [], [], min(.2, left))[0]:
                continue
            part = os.read(self.wire.fileno(), 1024)
            need(part, 'PANEL_ACTIVATION_RPC_EOF')
            data += part
            need(len(data) < SERIAL_LIMIT and data.count(b'\n') <= 1, 'PANEL_ACTIVATION_RPC_FRAME')
        need(data.startswith(b'FABRIC_REPLY '), 'PANEL_ACTIVATION_RPC_FRAME')
        row = json.loads(data[13:])
        need(type(row) is dict and row.keys() == {'nonce', 'seq', 'op', 'result'} and
             row['nonce'] == self.nonce and type(row['seq']) is int and row['seq'] == self.seq and row['op'] == op and
             type(row['result']) is dict, 'PANEL_ACTIVATION_RPC_REPLY')
        self.broken = False
        return row['result']


def case_summary(receipt, context, *, managed=False):
    from simple_fork_scenario import FAULT_LABELS, PPP_LABELS
    schema, last, labels = 'c3-test-b-simple-fork/v1', 'removeOperationId', PPP_LABELS
    extra = set()
    if managed:
        from vm_fork_managed import MANAGED_PPP_LABELS, SCHEMA
        schema, last, labels = SCHEMA, 'previewOperationId', MANAGED_PPP_LABELS
        extra = {'updates'}
    fields = ('schema', 'addOperationId', last, 'faults')
    need(type(receipt) is dict and receipt.keys() == set(fields) | {'events', 'ppp'} | extra and
         receipt['schema'] == schema and receipt['faults'] == FAULT_LABELS and len(context._spent) == 3,
         'PANEL_ACTIVATION_CASE')
    ids = [receipt['addOperationId'], receipt[last]]
    if managed:
        updates = receipt['updates']
        need(type(updates) is dict and updates.keys() == {'fault', 'xray', 'agent-upgrade', 'agent-current'},
             'PANEL_ACTIVATION_CASE')
        ids.extend(updates.values())
    need(all(literal(BOOT_ID, op) for op in ids) and len(set(ids)) == len(ids), 'PANEL_ACTIVATION_CASE')
    events, ppp = receipt['events'], receipt['ppp']
    # Managed adds the ordered update checkpoints but never emits Remove Apply.
    need(type(events) is list and 0 < len(events) <= (34 if managed else 32) and all(type(row) is dict for row in events) and
         type(ppp) is dict and type(ppp.get('sshExit')) is int and ppp['sshExit'] == 0 and
         [row['label'] for row in ppp['checkpoints']] == ['opening', *labels, 'closing'], 'PANEL_ACTIVATION_CASE')
    def sha(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    reserve = [pin for pin, kind in context._evidence.items() if kind == 'r2-card-preparation']
    need(len(reserve) == 1, 'PANEL_RESERVE_CARD_PREPARATION')
    return {k: receipt[k] for k in (*fields, *sorted(extra))} | {
        'caseSha256': sha(receipt), 'pppSha256': sha(ppp), 'r2PreparationSha256': reserve[0],
        'pppCheckpoints': [row['label'] for row in ppp['checkpoints']],
        'traffic': {row['phase']: [flow['evidenceSha256'] for flow in row['flows']] for row in events if row.get('kind') == 'traffic'},
        'settled': {row['phase']: row['operationId'] for row in events if row.get('kind') == 'settled'},
        'restores': [{'label': row['phase'], 'linkId': row['linkId'], 'receiptSha256': sha(row['fabric']),
                      **{k: row[k] for k in ('reserveSwitchedNs', 'dwellLowerBoundNs', 'primaryHealthyOnReserveNs', 'primarySwitchedNs')}}
                     for row in events if row.get('kind') == 'fault-settled']}


def five_case(case):
    need(type(case) is dict and case.keys() == {'operationId','batchId','relayNodeId','flows','ppp','chap','l2tpRemove'} and
         literal(BOOT_ID, case['operationId']) and literal(BOOT_ID, case['batchId']) and
         literal(r'[a-f0-9]{24}', case['relayNodeId']) and
         case['operationId'] != case['batchId'] and type(case['ppp']) in (tuple, list) and
         tuple(case['ppp']) == (0, 1) and all(type(n) is int for n in case['ppp']) and
         type(case['flows']) is dict and case['flows'].keys() == {'main','geo'} and
         all(literal(SHA, pin) for pin in case['flows'].values()) and len(set(case['flows'].values())) == 2 and
         case['chap'] == case['l2tpRemove'] == 'verified', 'PANEL_ACTIVATION_FIVE_CASE')
    return case


def insert_case(case, evidence):
    """Closed terminal projection; all pins refer to frames already retained."""
    pins = {'armSha256':'five-insert-cut-arm','noDirectBSha256':'five-insert-no-direct-b',
            'blockedSha256':'five-insert-point','recoveredSha256':'five-insert-point',
            'pppIdentitySha256':'five-insert-ppp-identity'}
    need(type(case) is dict and case.keys() == set(pins) | {'schema','scope','teardownVerified','writes','cutReceiptSha256'} and
         case['schema']=='c3-test-b-five-insert/v1' and case['scope']==['insert','delete-old','cut','restore'] and
         case['teardownVerified'] is False and literal(SHA,case['cutReceiptSha256']) and
         type(case['writes']) is dict and set(case['writes'])==set(INSERT_TIMING_PHASES), 'PANEL_ACTIVATION_INSERT_CASE')
    expected = [(case[field],kind) for field,kind in pins.items()]
    expected.extend((pin,'five-insert-write') for pin in case['writes'].values())
    need(all(literal(SHA,pin) and evidence.get(pin)==kind for pin,kind in expected) and
         len({pin for pin,_ in expected})==len(expected), 'PANEL_ACTIVATION_INSERT_CASE')
    return case


def recovery_case(case, evidence, *, operation):
    need(operation in RECOVERY_OPERATIONS and type(case) is dict and
         case.keys() == {'schema', 'bookSha256', 'operation'} and case['operation'] == operation and
         case['schema'] == RECOVERY_SCHEMA and literal(SHA, case['bookSha256']) and
         [pin for pin, kind in evidence.items() if kind == 'five-recovery-book'] == [case['bookSha256']],
         'FIVE_RECOVERY_CASE')
    return case


def expose_exercise_sources(panel, manifest):
    for name in manifest['files']:
        if name.startswith(SOURCE_PREFIX):
            exercise_source(manifest, name.removeprefix(SOURCE_PREFIX))
    sys.modules['vm_panel'] = panel
    sys.modules['vm_guest'] = sys.modules[__name__]
    if not sys.path or sys.path[0] != str(EXERCISE_ROOT):
        sys.path.insert(0, str(EXERCISE_ROOT))


def run_activation(panel, data, manifest, session, rpc, emit):
    context = ActivationContext(data, manifest, session, rpc, emit)
    files = manifest['files']
    insertion = bool(INSERT_SOURCES.intersection(files))
    recovery = bool(RECOVERY_SOURCES.intersection(files))
    if recovery or 'fiveRecovery' in data:
        need(data.get('fiveRecovery') in RECOVERY_OPERATIONS and recovery_scope(manifest) and not context.l2tp_install_continuation,
             'FIVE_RECOVERY_SCOPE')
    if insertion:
        need(manifest['role'] == 'P' and INSERT_ROSTER == {name for name in files if name.startswith(SOURCE_PREFIX)} and
             not context.l2tp_install_continuation, 'PANEL_ACTIVATION_INSERT_SCOPE')
    if recovery:
        expose_exercise_sources(panel, manifest)
        context._recovery_verified = True
        operation = data['fiveRecovery']
        case = recovery_case(importlib.import_module('vm_five_recovery').activate(session, context, operation),
                             context._evidence, operation=operation)
        need(not context._spent, 'FIVE_RECOVERY_FABRIC')
        emit(serial_frame('PANEL_CASE', {'nonce': data['nonce'], 'case': case}))
        return
    for name in files:
        if name.startswith(SOURCE_PREFIX):
            context.source(name.removeprefix(SOURCE_PREFIX))
    sys.modules['vm_panel'] = panel
    sys.modules['vm_guest'] = sys.modules[__name__]
    sys.path.insert(0, str(EXERCISE_ROOT))
    if insertion:
        try:
            raw_case = importlib.import_module('vm_five_insert').activate(session, context)
        except Exception:
            try:
                context.flush_insert_card_telemetry()
            except (OSError, RuntimeError):
                pass  # A failed diagnostic write must not replace the original STOP.
            raise
        context.flush_insert_card_telemetry()
        case = insert_case(raw_case,context._evidence)
        need(context._spent == {INSERT_MIDDLE_CARRIER} and context._insert_deleted is not None,
             'PANEL_ACTIVATION_INSERT_CASE')
        emit(serial_frame('PANEL_CASE', {'nonce': data['nonce'], 'case': case}))
        return
    if SETUP_SOURCE in manifest['files']:
        entry = importlib.import_module('vm_setup_identity')
        emit(serial_frame('PANEL_CASE', {'nonce': data['nonce'], 'case': entry.activate(session, context, manifest)}))
        return
    entry = importlib.import_module('vm_fork_entry')
    need(callable(getattr(entry, 'run', None)), 'PANEL_ACTIVATION_ENTRY')
    managed = SOURCE_PREFIX+'vm_fork_managed.py' in manifest['files']
    five = FIVE_SOURCES.intersection(manifest['files'])
    if five:
        need(five == FIVE_SOURCES and not managed and not context.l2tp_install_continuation,
             'PANEL_ACTIVATION_FIVE_SOURCE')
        case = five_case(entry.run_ordinary(session, context))
        need(not context._spent and context._carriers is None, 'PANEL_ACTIVATION_FIVE_FAULT')
    else:
        case = case_summary(entry.run(session, context), context, managed=managed)
    emit(serial_frame('PANEL_CASE', {'nonce': data['nonce'], 'case': case}))


def panel_probe(nonce, timeout, manifest, report, cancelled, *, activation=None, rpc=None, emit=None):
    deadline = time.monotonic() + timeout
    receipt = panel_identity(nonce, manifest)
    identity = SETUP_SOURCE in manifest['files']
    managed = SOURCE_PREFIX+'vm_fork_managed.py' in manifest['files']
    recovery = bool(RECOVERY_SOURCES.intersection(manifest['files']))
    worker_sha = manifest['files']['panel_worker'][1]
    phase = 'NETWORK'
    result = None
    outcome = None

    def check():
        need(not cancelled(), 'PANEL_CANCELLED')
        need(time.monotonic() < deadline, 'PANEL_TIMEOUT_'+phase)

    def progress(label):
        nonlocal phase
        phase = label
        report(label)

    try:
        if recovery or (activation is not None and 'fiveRecovery' in activation):
            need(activation is not None and activation.get('fiveRecovery') in RECOVERY_OPERATIONS and recovery_scope(manifest) and
                 not activation.get('l2tpInstallContinuation', False), 'FIVE_RECOVERY_SCOPE')
        need(not managed or (activation is not None and not identity), 'PANEL_ACTIVATION_MODE')
        if activation is not None:
            need(activation['roles']['P'] == observe(activation['roles']['P']['nonce']), 'PANEL_ACTIVATION_PORTAL')
            put(RUN/'exercise.claim', (nonce.encode(),), 0o400)
        progress('NETWORK')
        check()
        network_ok('P', manifest['mac'], *net(), wizard_origin=WIZARD_SOURCE in manifest['files'])
        progress('WORKER')
        check()
        raw = PANEL_WORKER.read_bytes()
        need(hashlib.sha256(raw).hexdigest() == worker_sha, 'PANEL_WORKER_PIN')
        panel = types.ModuleType('vm_panel')
        panel.__file__ = str(PANEL_WORKER)
        exec(compile(raw, 'panel_probe', 'exec'), panel.__dict__)
        progress('PAYLOAD')
        check()
        with PANEL_PAYLOAD.open('rb') as media:
            payload_digest = hashlib.sha256()
            while data := media.read(1 << 20):
                check()
                payload_digest.update(data)
            need(payload_digest.hexdigest() == receipt['payloadSha256'], 'PANEL_PAYLOAD_PIN')
            media.seek(0)
            progress('UNPACK')
            plan = panel.unpack(media, PANEL_RUNTIME, Path('/app'), check=check, progress=progress)
        check()
        remaining = deadline-time.monotonic()
        need(remaining >= 1, 'PANEL_UNPACK_DEADLINE')
        def exercise(session):
            assert activation is not None and rpc is not None and emit is not None
            progress('EXERCISE')
            try:
                run_activation(panel, activation, manifest, session, rpc, emit)
            except Exception as exc:
                code = str(exc) if recovery and recovery_reason(str(exc)) else None
                if code is None and INSERT_ROSTER == {name for name in manifest['files'] if name.startswith(SOURCE_PREFIX)}:
                    code = five_insert_reason(exc)
                if code is None:
                    code = str(exc)
                    if not literal(r'(?:SIMPLE_FORK|PANEL_ACTIVATION|PANEL_EXERCISE|PPP|R1|SUBSCRIBER|FORK_PPP|FORK_TRAFFIC|SETUP_IDENTITY|WIZARD|FIVE_TOPOLOGY|FIVE_CLIENT)_[A-Z0-9_]{1,58}', code):
                        code = 'PANEL_ACTIVATION_FAILED'
                if recovery:
                    try:
                        emit(serial_frame('PANEL_CASE_HOLD', {'nonce': nonce, 'reason': code}))
                    except Exception:
                        BaseException.add_note(exc, 'Recovery cleanup: case-hold-send')
                else:
                    emit(serial_frame('PANEL_CASE_HOLD', {'nonce': nonce, 'reason': code}))
                raise
        try:
            options = {}
            if emit is not None and not identity:
                def report_log(name, contents):
                    for frame in panel_log_frames(nonce, name, contents):
                        emit(frame)
                options['report_log'] = report_log
                http_seq = 0
                def report_http_error(contents):
                    nonlocal http_seq
                    http_seq += 1
                    need(http_seq <= panel.HTTP_ERROR_COUNT, 'PANEL_HTTP_ERROR_COUNT')
                    for frame in panel_log_frames(nonce, str(http_seq), contents, tag='PANEL_HTTP_ERROR'):
                        emit(frame)
                options['report_http_error'] = report_http_error
            if activation is not None:
                for name, file in AGENT_KIT_FILES.items():
                    path = AGENT_KIT_ROOT/file
                    st = path.lstat()
                    need(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o444 and
                         [st.st_size, digest(path)] == manifest['files'][name], 'PANEL_ACTIVATION_AGENT_KIT')
                options['exercise'] = exercise
                options['exercise_environment'] = {'CC_AGENT_OFFLINE_KIT_DIR': str(AGENT_KIT_ROOT)}
                if identity:
                    options['setup_identity'] = True
                    options['onboarding_wizard'] = WIZARD_SOURCE in manifest['files']
                else:
                    if recovery:
                        # probe() imports the namespace/wait owner before
                        # starting Node, not from its later exercise callback.
                        expose_exercise_sources(panel, manifest)
                        options['recovery'] = True
                    else:
                        panel.install_exercise_traces(Path('/app'))
                    options['exercise_environment'].update(C3_REBUILD_L2TP_INSTALL_ENABLED='true',
                        C3_REBUILD_SIMPLE_FORK_PROBES='{"default":{"host":"default.fixture.invalid"},"geo":{"host":"geo.fixture.invalid"}}')
            if managed:
                source, _ = exercise_source(manifest, 'vm_fork_release.py')
                release = types.ModuleType('vm_fork_release')
                release.__file__ = str(EXERCISE_ROOT/'vm_fork_release.py')
                exec(compile(source, release.__file__, 'exec'), release.__dict__)
                with release.serve() as env:
                    check()
                    result = panel.probe(PANEL_RUNTIME, plan, nonce, timeout=deadline-time.monotonic(), app=Path('/app'),
                                         progress=progress, cancelled=cancelled, release_environment=env, **options)
                check()
            else:
                result = panel.probe(PANEL_RUNTIME, plan, nonce, timeout=remaining, app=Path('/app'),
                                     progress=progress, cancelled=cancelled, **options)
        except panel.Refusal as exc:
            outcome = {**receipt, 'status': 'HOLD', 'reason': str(exc), 'waits': exc.waits, 'disposed': exc.disposed}
            return outcome
        progress('NETWORK_AFTER')
        network_ok('P', manifest['mac'], *net(), wizard_origin=WIZARD_SOURCE in manifest['files'])
        outcome = {**result, **receipt}
        return outcome
    except Exception as exc:
        code = (str(exc) if ((recovery and recovery_reason(str(exc))) or
                             (type(exc) is RuntimeError and re.fullmatch(r'PANEL_[A-Z0-9_]+', str(exc))))
                else 'PANEL_'+phase+'_'+type(exc).__name__.upper())
        outcome = {**receipt, 'status': 'HOLD', 'reason': code, 'waits': result['waits'] if result else {},
                   'disposed': result['disposed'] if result else False}
        return outcome
    finally:
        if not recovery:
            PANEL_PAYLOAD.unlink(missing_ok=True)
        else:
            try:
                PANEL_PAYLOAD.unlink(missing_ok=True)
            except OSError:
                if outcome is not None and outcome['status'] != 'HOLD':
                    waits = outcome['waits']  # an unlink failure cannot invent or erase waits
                    outcome.clear()
                    outcome.update(receipt, status='HOLD', reason='FIVE_RECOVERY_CLEANUP_UNKNOWN',
                                   waits=waits, disposed=False)


def start_panel(nonce, timeout, activation=None):
    args = ['panel', nonce, str(timeout)] if activation is None else ['activate', activation.decode('ascii')]
    return sp.Popen(['/usr/bin/python3', '-IB', RUN/'worker.py', *args],
                    env={**ENV, **timing_env()}, stdin=sp.DEVNULL if activation is None else sp.PIPE,
                    stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0, start_new_session=True)


def cancel_panel(child):
    if child.returncode is None:
        child.terminate()
        try:
            child.wait(timeout=scaled(PANEL_CANCEL_SECONDS))
        except sp.TimeoutExpired:
            # No other waiter can reap this process group leader while we
            # address its original group; never signal the serial worker.
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=scaled(2))


def recovery_panel_cleanup(manifest, end):
    # At this boot-supervisor boundary exercise modules are not on sys.path.
    raw, _ = exercise_source(manifest, 'vm_recovery_panel.py')
    namespace = {'__name__': 'vm_recovery_supervisor_cleanup'}
    exec(compile(raw, 'vm_recovery_panel.py', 'exec'), namespace)
    return namespace['Cleanup'](end)


def dispose_panel_worker(child, cleanup, *, cancel):
    if cancel and child.returncode is None:
        # Close both pipes even when TERM, escalation, or the original wait fails.
        cleanup.attempt('guest-panel-term', child.terminate)
        try:
            child.wait(timeout=max(0, cleanup.left()-scaled(2)))
        except sp.TimeoutExpired:
            pass  # routine escalation, not a lost final wait
        except Exception as exc:
            cleanup.errors.append(('guest-panel-grace', exc))
        if child.returncode is None:
            # Only this creator waits; never address a reaped group leader.
            cleanup.attempt('guest-panel-kill', os.killpg, child.pid, signal.SIGKILL)
            cleanup.attempt('guest-panel-wait', child.wait, timeout=cleanup.left())
    for stream, name in ((child.stdout, 'stdout'), (child.stdin, 'stdin')):
        if stream is not None:
            cleanup.attempt('guest-panel-'+name, stream.close)


def recovery_poweroff(wire, command, cleanup):
    while b'\n' not in command:
        left = cleanup.left()
        need(left > 0 and select.select([wire], [], [], left)[0], 'GUEST_POWEROFF_COMMAND')
        data = os.read(wire.fileno(), 128-len(command))
        command += data
        need(data and b'POWEROFF\n'.startswith(command), 'GUEST_POWEROFF_COMMAND')
    need(cleanup.left() > 0, 'GUEST_POWEROFF_COMMAND')
    return command.strip()


def serial_frame(tag, record=None):
    data = (tag + ('' if record is None else ' '+json.dumps(record, separators=(',', ':'))) + '\n').encode()
    need(len(data) <= SERIAL_LIMIT, 'GUEST_SERIAL_FRAME')
    return data


def panel_log_frames(nonce, name, contents, *, tag='PANEL_LOG'):
    sha = hashlib.sha256(contents).hexdigest()
    chunks = [contents[i:i+LOG_CHUNK] for i in range(0, len(contents), LOG_CHUNK)] or [b'']
    for i, raw in enumerate(chunks):
        yield serial_frame(tag, {'nonce': nonce, 'name': name, 'index': i, 'count': len(chunks),
                                         'sha256': sha, 'body': base64.b64encode(raw).decode('ascii')})


def supervise_panel(wire, send, request, manifest, ssh_challenge=None):
    activation = request.startswith(b'ACTIVATE ')
    ops = ('setup-witness',) if SETUP_SOURCE in manifest['files'] else ('snapshot', 'cut', 'observe', 'restore')
    if recovery_scope(manifest):
        ops = ('snapshot',)
    if activation:
        data = activation_args(request, manifest, ssh_challenge)
        nonce, timeout = data['nonce'], data['budget']
    else:
        nonce, timeout = panel_args(request, manifest)
    prefix = f'PANEL_PHASE {nonce} '.encode()
    cleanup = recovery_panel_cleanup(manifest, time.monotonic()+timeout+scaled(PANEL_CANCEL_SECONDS+16)) if (
        activation and recovery_scope(manifest)) else None
    send(prefix + b'ACCEPTED\n')
    child = start_panel(nonce, timeout, request if activation else None)
    out = child.stdout
    command, buffer, terminal = b'', b'', None
    pending = None
    seq, deadline = 0, (time.monotonic()+timeout+scaled(PANEL_CANCEL_SECONDS+16) if cleanup is None else
                        cleanup.end-scaled(PANEL_CANCEL_SECONDS+2))
    primary = None
    retired = False
    try:
        assert out is not None
        while True:
            left = deadline-time.monotonic()
            need(left > 0, 'GUEST_PANEL_SUPERVISOR_DEADLINE')
            selected, _, _ = select.select([wire, out], [], [], min(.25, left))
            if wire in selected:
                data = os.read(wire.fileno(), 1024)
                need(data, 'GUEST_SERIAL_READ')
                command += data
                while b'\n' in command:
                    line, command = command.split(b'\n', 1)
                    if line == b'POWEROFF':
                        return line
                    need(pending is not None and line.startswith(b'FABRIC_REPLY ') and len(line) < SERIAL_LIMIT,
                         'GUEST_FABRIC_REPLY')
                    reply = json.loads(line[13:])
                    assert pending is not None
                    need(type(reply) is dict and reply.keys() == {'nonce', 'seq', 'op', 'result'} and
                         (reply['nonce'], reply['seq'], reply['op']) == (nonce, *pending) and type(reply['seq']) is int and
                         type(reply['result']) is dict, 'GUEST_FABRIC_REPLY')
                    assert child.stdin is not None
                    data = line+b'\n'
                    # At most one small response to a child known to be waiting.
                    need(child.stdin.write(data) == len(data), 'GUEST_FABRIC_PIPE')
                    pending = None
                need(len(command) < SERIAL_LIMIT and (not command or b'POWEROFF\n'.startswith(command) or
                     (pending is not None and (b'FABRIC_REPLY '.startswith(command) or command.startswith(b'FABRIC_REPLY ')))),
                     'GUEST_POWEROFF_COMMAND')
            if out not in selected:
                continue
            data = os.read(out.fileno(), 4096)
            if not data:
                # Publish a terminal receipt only after its original worker
                # exits normally. No result can be produced by cancel_panel.
                wait = scaled(1) if cleanup is None else cleanup.left(scaled(1))
                if child.wait(timeout=wait) != 0 or buffer or terminal is None or pending is not None:
                    terminal = serial_frame('PANEL', {**panel_identity(nonce, manifest), 'status': 'HOLD',
                                            'reason': 'PANEL_WORKER_EXIT', 'waits': {}, 'disposed': False})
                if cleanup is not None:
                    retired = True  # do not repeat either close on uncertainty
                    dispose_panel_worker(child, cleanup, cancel=False)
                    if cleanup.errors or cleanup.left() <= 0:
                        row = recovery_object(terminal[6:])
                        if row.get('status') != 'HOLD':
                            terminal = serial_frame('PANEL', {**panel_identity(nonce, manifest), 'status': 'HOLD',
                                'reason': 'FIVE_RECOVERY_CLEANUP_UNKNOWN', 'waits': row.get('waits', {}), 'disposed': False})
                send(terminal)
                if cleanup is not None:
                    return recovery_poweroff(wire, command, cleanup)
                return (command + wire.readline(128)).strip()
            buffer += data
            while b'\n' in buffer:
                row, buffer = buffer.split(b'\n', 1)
                need(terminal is None and len(row) < SERIAL_LIMIT, 'PANEL_WORKER_FRAME')
                if row.startswith(prefix) and re.fullmatch(rb'[A-Z_]{1,32}', row[len(prefix):]):
                    send(row+b'\n')
                elif row.startswith((b'PANEL_LOG ', b'PANEL_HTTP_ERROR ')):
                    send(row+b'\n')
                elif activation and row.startswith(b'FABRIC_REQUEST '):
                    request = json.loads(row[15:])
                    need(pending is None and type(request) is dict and request.get('nonce') == nonce and
                         type(request.get('seq')) is int and request['seq'] == seq+1 and seq < 24 and
                         request.get('op') in ops, 'GUEST_FABRIC_REQUEST')
                    seq += 1
                    pending = (seq, request['op'])
                    send(row+b'\n')
                elif activation and row.startswith((b'PANEL_CASE ', b'PANEL_CASE_HOLD ', b'PANEL_EVENT ', b'PANEL_EVIDENCE ')):
                    send(row+b'\n')
                else:
                    need(row.startswith(b'PANEL '), 'PANEL_WORKER_FRAME')
                    terminal = row+b'\n'
            need(len(buffer) < SERIAL_LIMIT, 'PANEL_WORKER_FRAME')
    except BaseException as exc:
        primary = exc
        raise
    finally:
        if cleanup is None:
            cancel_panel(child)
            out.close()
            if child.stdin is not None:
                child.stdin.close()
        elif not retired:
            cleanup.limit(scaled(PANEL_CANCEL_SECONDS+2))
            dispose_panel_worker(child, cleanup, cancel=True)
            cleanup.finish(primary)
        elif primary is not None:
            cleanup.finish(primary)


def memory_diagnostics(proc=Path('/proc')):
    def number(file, pattern):
        try:
            found = re.search(pattern, (proc/file).read_text(), re.MULTILINE)
            return int(found[1]) if found else None
        except OSError:
            return None

    markers = ('oom-kill', 'Out of memory', 'Killed process')
    try:
        run = sp.run(['/usr/bin/dmesg', '--color=never'], env=ENV,
                     stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=scaled(3), check=True)
        oom = {label: sum(label.encode() in line for line in run.stdout.splitlines()) for label in markers}
    except (OSError, sp.SubprocessError):
        oom = None
    return {'memTotalKiB': number('meminfo', r'^MemTotal:\s+([0-9]+)\s+kB$'),
            'oomKills': number('vmstat', r'^oom_kill ([0-9]+)$'), 'kernelOom': oom}


def main(tar, manifest, worker):
    role, mac = manifest['role'], manifest['mac']
    os.umask(0o077)
    install(tar, manifest, worker)
    witness = role != 'P' and SETUP_SOURCE in manifest['files']
    configure(role, mac, setup_witness=witness, wizard_origin=WIZARD_SOURCE in manifest['files'])
    with open('/dev/ttyS1', 'r+b', buffering=0) as wire:
        tty.setraw(wire.fileno())
        def send(data):
            while data:
                n = wire.write(data)
                need(n is not None and n > 0, 'GUEST_SERIAL_WRITE')
                data = data[n:]
        send(serial_frame('READY'))
        send(serial_frame('ATTEST', observe(wire.readline(128).strip().decode())))
        line = wire.readline(128).strip()
        if role == 'P' and line.startswith(b'SSH '):
            challenge = line[4:].decode()
            send(serial_frame('SSH', ssh_inventory(challenge)))
            line = wire.readline(SERIAL_LIMIT).rstrip(b'\n')
            if line.startswith((b'PANEL ', b'ACTIVATE ')):
                line = supervise_panel(wire, send, line, manifest, challenge)
        if witness:
            sys.modules['vm_guest'] = sys.modules[__name__]
            sys.path.insert(0, str(EXERCISE_ROOT))
            line = importlib.import_module('vm_setup_identity').serve(wire, send, line, manifest)
        need(line == b'POWEROFF', 'GUEST_POWEROFF_COMMAND')
        send(serial_frame('POWERDOWN'))
    if role == 'P':
        # Keep bounded kernel evidence on the console before its overlay is removed.
        try:
            with open('/dev/ttyS0', 'wb') as console:
                console.write(serial_frame('TESTB_MEMORY', memory_diagnostics()))
        except OSError:
            pass


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'observe':
        print(json.dumps(observe(sys.argv[2]), separators=(',', ':')))
    else:
        need(os.geteuid() == 0 and ((len(sys.argv) == 4 and sys.argv[1] == 'panel') or
             (len(sys.argv) == 3 and sys.argv[1] == 'activate')), 'GUEST_FIXED_COMMAND')
        manifest = json.loads((RUN/'manifest.json').read_bytes())
        activation = None
        if sys.argv[1] == 'activate':
            activation = activation_args(sys.argv[2].encode(), manifest)
            nonce, timeout = activation['nonce'], activation['budget']
        else:
            nonce, timeout = panel_args(('PANEL '+' '.join(sys.argv[2:])).encode(), manifest)
        cancelled = False
        def stop(*_):
            global cancelled
            cancelled = True
        signal.signal(signal.SIGTERM, stop)
        def emit(data):
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        result = panel_probe(nonce, timeout, manifest, lambda phase: emit(f'PANEL_PHASE {nonce} {phase}\n'.encode()),
                             lambda: cancelled, activation=activation, emit=emit,
                             rpc=WorkerRPC(nonce, emit, sys.stdin.buffer, lambda: cancelled) if activation is not None else None)
        emit(serial_frame('PANEL', result))
