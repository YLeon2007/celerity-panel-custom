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


def subscriber(session, portal_id, timeout, *, ordinary=False):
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
    if ordinary:
        from vm_five_client import Assignment
        token=user.get('subscriptionToken')
        need(match(r'[a-f0-9]{16}',token),'SUBSCRIBER_TOKEN')
        return Assignment(portal_id,group,email,user['xrayUuid'],token)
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

    def managed_marks(self, timeout, **options):
        self.lac()
        return self.native.managed_marks(timeout, **options)

    def rebind_after_updates(self, before, timeout, **options):
        self.lac()
        return self.native.rebind_after_updates(before, timeout, **options)


def settled_wires(captured, phase, rows):
    """Project only the six exact applied fork edges from this P's Mongo."""
    p = captured.plan
    need(phase in ('added','removed'), 'WIRE_PHASE')
    added = phase == 'added'
    need(type(rows) is list and len(rows) == (6 if added else 3) and
         all(type(row) is dict and baseline.oid(row.get('id')) for row in rows), 'WIRE_ROWS')
    by_id = {row['id']:row for row in rows}
    need(len(by_id) == len(rows), 'WIRE_ROWS')
    nodes = dict(zip(('P','R1','R2','A','B'), (p.portal,p.primary,p.reserve,p.geo,p.default)))
    selection = by_id.get(p.anchor,{}).get('selection')
    edges = [(listener,dialer,link_id,port) for dialer,listener,port,link_id,_ in captured.links]
    if added:
        roles = {'inboundLinkId':('P','R2'),'outboundLinkId':('R2','B'),'geoOutboundLinkId':('R2','A')}
        need(type(selection) is dict and selection.keys() == roles.keys() | {'nodeId'} and
             selection['nodeId'] == p.reserve and all(baseline.oid(selection[key]) for key in roles), 'WIRE_SELECTION')
        edges.extend((*pair,selection[key],None) for key,pair in roles.items())
    else:
        need(selection is None, 'WIRE_SELECTION')
    need(len({link_id for _,_,link_id,_ in edges}) == len(edges) and
         {link_id for _,_,link_id,_ in edges} == by_id.keys(), 'WIRE_IDS')
    wires = []
    for i,(listener,dialer,link_id,original_port) in enumerate(edges):
        row = by_id[link_id]
        port = row.get('port')
        need(row.get('source') == nodes[listener] and row.get('target') == nodes[dialer] and
             row.get('active') is True and row.get('mode') == 'reverse' and row.get('protocol') == 'vless' and
             row.get('transport') == 'tcp' and row.get('ipVersion',4) == 4 and row.get('dualStack',False) is False and
             row.get('owner') == (p.anchor if i >= len(captured.links) else None) and
             (link_id == p.anchor or row.get('selection') is None) and traffic.valid_port(port) and
             (original_port is None or original_port == port) and
             row.get('applied') == {'port':port,'listener':nodes[listener],'mode':'reverse','protocol':'vless'} and
             type(row['applied']['port']) is int, 'WIRE_LINK')
        wires.append([listener,dialer,port,link_id[-8:]])
    need(traffic.valid_wires(wires), 'WIRE_ROSTER')
    return wires


def run(session, context):
    """A missing native prerequisite stops before reserve Apply, without replay."""
    return _run(session,context,ordinary=False)


def run_ordinary(session, context):
    """Explicit native exercise, no topology Add/Delete or automatic dispatch."""
    need(not context.l2tp_install_continuation,'ORDINARY_INSTALL_SCOPE')
    try:
        return _run(session,context,ordinary=True)
    except Exception:
        session._unknown=True
        raise


def _run(session, context, *, ordinary):
    need(set(context.roles) == set(baseline.ROLES), 'ROSTER')
    gate, record = context.remaining, context.record
    need(gate() >= scaled(700), 'BUDGET')
    marker = 'vm_fork_managed.py'
    managed = not ordinary and guest.SOURCE_PREFIX + marker in getattr(context, '_manifest', {}).get('files', {})
    if ordinary:
        for name in ('vm_five_client.py','vm_five_relay.py','acceptance_170.py'):
            context.source(name)
        import vm_five_client as five
    if managed:
        context.source(marker)
    readback = session.bind_observer(baseline.majority_reader)
    read_wires = session.bind_observer(baseline.majority_reader,wires_only=True)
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
                           timeout=min(scaled(790 if managed else 760),gate()-scaled(15)),
                           **({'managed_updates': True} if managed else {})) as fixture:
        clients = []
        def before_setup(portal_id, timeout):
            clients.append(subscriber(session,portal_id,timeout,ordinary=ordinary))
        key = provision.read_owned(guest.RUN/'client',0o600,16384).decode('ascii')
        settled = baseline.prepare(session,lambda nonce,timeout: identify(context,nonce,timeout),key,readback,
            geo_target=fixture.geo_target,default_target=fixture.default_target,portal_restart=managed,limits=limits,
            timeout=min(scaled(350),gate()-scaled(15)),record=record,before_setup=before_setup,access_logs=True,
            **({'managed_agent_store': fixture.agent_store} if managed else {}))
        del key
        need(len(clients) == 1, 'SUBSCRIBER_ROSTER')
        if ordinary:
            session.bind_five(settled)
            # An old/foreign apply authority must stop before touching R1 CHAP.
            five.need(session.five_read(settled,'chain')==five.chain_reply(settled),'CHAIN_APPLY')
        five_options={'ordinary':True} if ordinary else {}
        relay_readback = session.bind_observer(ppp.majority_reader,node_id=settled.plan.primary,**five_options)
        with ppp.active(session,settled,lac,r1,readback=relay_readback,r1_source=observer,
                        r1_source_sha256=observer_sha,deadline=deadline(780 if managed else 650),
                        record=record,retain=context.retain,continuation=context.l2tp_install_continuation,
                        **five_options) as (link,tproxy):
            captured = baseline.capture_snapshot(session,settled,readback,timeout=min(scaled(110),gate()-scaled(15)),record=record)
            login = five.issue(session,settled,captured,clients.pop(),context) if ordinary else clients[0]
            native = fixture.bind(captured,login,tproxy=tproxy,
                read_wires=lambda phase,timeout: settled_wires(captured,phase,read_wires(timeout)))
            if ordinary:
                # The fixture owns the native witnesses; context.arm is reserved
                # for the old scenario's fault plan and is deliberately unused.
                def left():
                    return min(captured.plan.limits.read,gate(),session.check())
                p_pin, = (pin for _,listener,_,_,pin in captured.links if listener=='P')
                def main_pin():
                    five.need(sha256(five.native_main(context,session)).hexdigest()==p_pin,'FLOW_MAIN_PIN')
                link()
                native.enroll(captured.plan,uuid4().hex,left())
                def flow(request,timeout):
                    link()
                    main_pin()
                    row=native.flow(request,min(timeout,left()))
                    main_pin()
                    return row
                flows=five.main_geo_obs(captured,flow,remaining=left)
                link()
                record({'kind':'five-ordinary-subscription','operationId':captured.apply_operation_id,
                        'batchId':captured.batch_id,'flows':flows})
            else:
                return _reserve_scenario(session,context,captured,fixture,native,link,readback,limits,managed,
                                         observer,observer_sha)
        # Reached only after known LAC close, stock Remove and its postimage.
        return {'operationId':captured.apply_operation_id,'batchId':captured.batch_id,
                'relayNodeId':captured.plan.primary,'flows':flows,
                'ppp':(0,1),'chap':'verified','l2tpRemove':'verified'}


def _reserve_scenario(session,context,captured,fixture,native,link,readback,limits,managed,observer,observer_sha):
    gate,record=context.remaining,context.record
    witness = EnrolledWitness(native,context,link)
    def prepare_add():
        baseline.prepare_reserve(session,captured,readback,
            timeout=min(scaled(baseline.RESERVE_PREPARE_SECONDS), gate()-limits.remaining_after_baseline),
            reserve_observe=fixture.reserve_profile,
            primary_observe=lambda stage,timeout: fixture.reserve_profile(stage,timeout,role='R1'),
            retain=context.retain,record=record)
    if managed:
        import vm_fork_managed
        return vm_fork_managed.run(session,captured,witness=witness,faults=context.faults,
            ppp=scenario.PppInput(substrate=context.substrate,source=observer,digest=observer_sha),
            prepare_add=prepare_add,context=context)
    return scenario.run(session,captured.plan,witness=witness,faults=context.faults,
                        ppp=scenario.PppInput(substrate=context.substrate,source=observer,digest=observer_sha),
                        prepare_add=prepare_add,record=record)
