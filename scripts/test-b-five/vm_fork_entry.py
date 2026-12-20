"""Join the stock simple-fork case entirely in the original seeded P worker."""
import base64
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import re
import subprocess
import time
from uuid import uuid4

import r1_ppp_provision as provision
import simple_fork_baseline as baseline
import simple_fork_scenario as scenario
import vm_fork_ppp as ppp
import vm_fork_traffic as traffic
import vm_guest as guest
from vm_timing import scaled


# nrb88mfa seq 74->75: 6.327 s from Add Preview intent through its
# journal check and the pre-Apply refusal. Twice that is below the 30 s floor.
RESERVE_LIMITS = scenario.Limits(cut=24, recover=30, read=8, apply_wire=60, preview_wire=30)


class Hold(RuntimeError):
    pass


def need(condition, phase):
    if not condition:
        raise Hold('SIMPLE_FORK_ENTRY_' + phase)


def match(pattern, text):
    return type(text) is str and re.fullmatch(pattern, text) is not None


# Fixed read over the already pinned SSH path, not discovery or trust on first use.
IDENTITY = ("/usr/bin/test \"$(/usr/bin/id -u)\" = 0 && "
            "/usr/bin/cat /etc/machine-id /proc/sys/kernel/random/boot_id /sys/class/dmi/id/product_uuid")


def identify(context, challenge, timeout):
    need(match(r'[a-f0-9]{32}', challenge), 'IDENTITY_CHALLENGE')
    hosts = provision.read_owned(guest.RUN/'known_hosts', 0o600, 4096).decode('ascii')
    expected = {}
    for row in hosts.splitlines():
        address, algo, blob = row.split()
        raw = base64.b64decode(blob, validate=True)
        need(address in guest.ROLES.values() and address not in expected and algo == 'ssh-ed25519'
             and len(raw) == 51 and raw[:15] == b'\x00\x00\x00\x0bssh-ed25519', 'IDENTITY_KEY_ROSTER')
        expected[address] = sha256(raw).hexdigest()
    need(len(expected) == 5, 'IDENTITY_KEY_ROSTER')
    deadline = time.monotonic()+min(timeout, context.remaining())

    def read(role):
        row = context.roles[role]
        left = min(scaled(14), deadline-time.monotonic())
        need(left > 0, 'IDENTITY_DEADLINE')
        result = subprocess.run([*guest.ssh_argv(role), IDENTITY], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=left, env=guest.ENV)
        need(result.returncode == 0 and not result.stderr and len(result.stdout) <= 115, 'IDENTITY_READ')
        machine, boot, dmi = result.stdout.decode('ascii').splitlines()
        need(match(r'[a-f0-9]{32}', machine) and boot == row['boot'] and dmi.lower() == row['dmi'], 'IDENTITY_GENERATION')
        address = guest.ROLES[role]
        return baseline.Identity(role, challenge, address, machine, expected[address], boot, dmi.lower())

    with ThreadPoolExecutor(max_workers=3) as pool:
        identities = tuple(pool.map(read, baseline.ROLES))
    context.remaining()
    return identities


def subscriber(session, portal_id, timeout):
    need(baseline.oid(portal_id), 'SUBSCRIBER_PORTAL')
    deadline = time.monotonic()+min(timeout, session.check())

    def send(method, path, status, body=None):
        remaining = min(scaled(8), deadline-time.monotonic(), session.check())
        need(remaining > 0, 'SUBSCRIBER_DEADLINE')
        return session.request(method,path,expect=status,json_body=body,timeout=remaining)

    suffix = uuid4().hex[:12]
    group_name = 'testb-'+suffix
    created = send('POST','/api/groups',201,{'name':group_name})
    group = created.get('group',{}).get('_id')
    need(created.get('success') is True and baseline.oid(group), 'SUBSCRIBER_GROUP')
    send('PUT','/api/nodes/'+portal_id,200,{'groups':[group]})
    card = send('GET','/api/nodes/'+portal_id,200)
    need(card.get('_id') == portal_id and [row.get('_id') for row in card.get('groups',[])] == [group], 'SUBSCRIBER_GROUP_READ')
    email = 'testb-user-'+suffix
    user = send('POST','/api/users',201,{'userId':email,'groups':[group],'enabled':True})
    need(user.get('userId') == email and user.get('enabled') is True and user.get('groups') == [group]
         and match(baseline.BOOT,user.get('xrayUuid')), 'SUBSCRIBER_CREATE')
    return traffic.Login(user['xrayUuid'],email)


class EnrolledWitness:
    def __init__(self, native, owner, lac):
        self.native, self.owner, self.lac = native, owner, lac

    def enroll(self, plan, challenge, timeout):
        self.lac()
        found = self.native.enroll(plan, challenge, timeout)
        self.owner.arm(found)
        return found

    def route(self, group_id, dwell_seconds, timeout):
        self.lac()
        return self.native.route(group_id,dwell_seconds,timeout)

    def flow(self, request, timeout):
        self.lac()
        return self.native.flow(request,timeout)


def run(session, context):
    """A missing native prerequisite stops before reserve Apply, without replay."""
    need(set(context.roles) == set(baseline.ROLES), 'ROSTER')
    gate, record = context.remaining, context.record
    need(gate() >= scaled(700), 'BUDGET')
    readback = session.bind_observer(baseline.majority_reader)
    actor, actor_sha = context.source('r1_ppp_provision.py')
    observer, observer_sha = context.source('r1_ppp.py')
    controller, _ = context.source('vm_fork_controller.py')
    stock_controller = traffic.load_controller(controller)
    record({'kind':'switch-timing', 'phase':'stock-controller', 'failures':stock_controller.FAILURES,
            'periodMs':round(stock_controller.PERIOD*1000), 'apiTimeoutMs':round(stock_controller.API_TIMEOUT*1000),
            'dwellMs':baseline.STOCK_DWELL_SECONDS*1000})
    archive = context.relay['archiveSha256']

    def deadline(cap):
        return time.monotonic()+min(scaled(cap),gate()-scaled(15))

    r1 = provision.provision_from_substrate(gate, actor, actor_sha, context.substrate,
        host_boot=context.host_boot,relay_archive_sha256=archive,deadline=deadline(155),record=record,retain=context.retain)
    lac = ppp.prepare_lac(context.substrate, host_boot=context.host_boot,archive_sha256=archive,
        gate=gate,deadline=deadline(145),record=record)
    limits = RESERVE_LIMITS.scaled()
    with traffic.provision(context.roles,gate=gate,retain=context.retain,controller_source=controller,
                           timeout=min(scaled(760),gate()-scaled(15))) as fixture:
        clients = []
        def before_setup(portal_id, timeout):
            clients.append(subscriber(session,portal_id,timeout))
        key = provision.read_owned(guest.RUN/'client',0o600,16384).decode('ascii')
        settled = baseline.prepare(session,lambda nonce,timeout: identify(context,nonce,timeout),key,readback,
            geo_target=fixture.geo_target,default_target=fixture.default_target,portal_restart=False,limits=limits,
            timeout=min(scaled(350),gate()-scaled(15)),record=record,before_setup=before_setup,access_logs=True,
            reserve_observe=fixture.reserve_profile,retain=context.retain)
        del key
        need(len(clients) == 1, 'SUBSCRIBER_ROSTER')
        relay_readback = session.bind_observer(ppp.majority_reader,node_id=settled.plan.primary)
        with ppp.active(session,settled,lac,r1,readback=relay_readback,r1_source=observer,
                        r1_source_sha256=observer_sha,deadline=deadline(650),record=record,retain=context.retain) as (link,tproxy):
            captured = baseline.capture_snapshot(session,settled,readback,timeout=min(scaled(110),gate()-scaled(15)),record=record)
            witness = EnrolledWitness(fixture.bind(captured,clients[0],tproxy=tproxy),context,link)
            return scenario.run(session,captured.plan,witness=witness,faults=context.faults,
                                ppp=scenario.PppInput(substrate=context.substrate,source=observer,digest=observer_sha),record=record)
