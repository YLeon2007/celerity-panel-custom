"""Node-local Rebuild path selection. The routing API only changes ephemeral overrides."""
import asyncio
from datetime import datetime, timezone
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import time

DIRECTORY = Path('/etc/c3-path-controller')
RUNTIME = Path('/run/c3-path-controller')
XRAY = '/usr/local/bin/xray'
OS_CA_BUNDLE = '/etc/ssl/certs/ca-certificates.crt'
UNIT_NAME = 'c3-path-controller.service'
MAX_CONFIG = 65536
MAX_GROUPS = 32
MAX_PATHS = 64
RELAY_PATH_IDS = ('primary', 'reserve')
# Keep two independent samples. A failed path must not consume the whole
# polling period twice before a warm standby can be selected.
PERIOD = 0.625
PROBE_TIMEOUT = 0.55
# A stalled loop or API must not count as continuous grouped recovery.
GROUPED_MAX_GAP = 2 * PERIOD
API_TIMEOUT = 1.6
FAILURES = 2
# Let a downstream dual-stack controller recover before selecting a different relay.
RELAY_FAILURES = 8
FRESH_SEC = 8
IDENT = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}')
HOSTNAME = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
HEX24 = re.compile(r'[0-9a-f]{24}')
HEX32 = re.compile(r'[0-9a-f]{32}')
ISO = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z')


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def bounded(number, low, high):
    return type(number) is int and low <= number <= high


def keys(obj, *names):
    return type(obj) is dict and obj.keys() == set(names)


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def decode(data):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError('duplicate field')
        return result
    return json.loads(data, object_pairs_hook=pairs)


def has_relay_ids(paths):
    return tuple(path['pathId'] for path in paths) == RELAY_PATH_IDS


def path_probe_ports(path):
    return path['probePorts'] if 'probePorts' in path else (path['probePort'],)


def group_probe_ports(group):
    return [port for path in group['paths'] for port in path_probe_ports(path)]


def config_for(raw, allow_relay=True, allow_grouped=True):
    if not (keys(raw, 'version', 'apiPort', 'groups') and type(raw['version']) is int and raw['version'] == 1
            and bounded(raw['apiPort'], 1, 65535) and type(raw['groups']) is list
            and 0 < len(raw['groups']) <= MAX_GROUPS):
        raise ValueError('invalid config')
    groups, balancers, tags, ports = set(), set(), set(), {raw['apiPort']}
    canonical = []
    for group in raw['groups']:
        fields = ('groupId', 'balancerTag', 'returnDelaySec', 'paths')
        has_hosts = keys(group, *fields, 'probeHosts')
        if not ((has_hosts or keys(group, *fields))
                and matches(HEX24, group['groupId']) and group['groupId'] not in groups
                and matches(IDENT, group['balancerTag']) and group['balancerTag'] not in balancers
                and bounded(group['returnDelaySec'], 3, 300) and type(group['paths']) is list
                and 2 <= len(group['paths']) <= 8):
            raise ValueError('invalid group')
        groups.add(group['groupId'])
        balancers.add(group['balancerTag'])
        path_ids, priorities, grouped_count = set(), set(), 0
        for path in group['paths']:
            fields = ('pathId', 'family', 'tag', 'priority')
            grouped = keys(path, *fields, 'probePorts')
            if not ((grouped or keys(path, *fields, 'probePort'))
                    and matches(IDENT, path['pathId']) and path['pathId'] not in path_ids
                    and type(path['family']) is int and path['family'] in (4, 6)
                    and matches(IDENT, path['tag']) and path['tag'] not in tags
                    and bounded(path['priority'], 0, 255) and path['priority'] not in priorities):
                raise ValueError('invalid path')
            if grouped:
                if not (allow_grouped and type(path['probePorts']) is list and len(path['probePorts']) == 2):
                    raise ValueError('invalid probe pair')
                grouped_count += 1
            for port in path_probe_ports(path):
                if not bounded(port, 1, 65535) or port in ports:
                    raise ValueError('invalid probe port')
                ports.add(port)
            path_ids.add(path['pathId'])
            priorities.add(path['priority'])
            tags.add(path['tag'])
        paths = sorted(group['paths'], key=lambda path: path['priority'])
        if grouped_count != (len(paths) if has_hosts else 0):
            raise ValueError('unaligned probe group')
        if has_hosts:
            hosts = group['probeHosts']
            if not (type(hosts) is list and len(hosts) == 2
                    and all(matches(HOSTNAME, host) and len(host) <= 253 for host in hosts)
                    and hosts[0] != hosts[1]):
                raise ValueError('invalid probe hosts')
        if grouped_count or path_ids.intersection(RELAY_PATH_IDS) or len({path['family'] for path in paths}) != len(paths):
            if not (allow_relay and has_relay_ids(paths) and [path['priority'] for path in paths] == [0, 1]
                    and paths[0]['family'] == paths[1]['family']):
                raise ValueError('invalid relay paths')
        canonical.append(dict(group, paths=paths))
    if len(tags) > MAX_PATHS or tags & balancers:
        raise ValueError('invalid node scope')
    return dict(raw, groups=sorted(canonical, key=lambda group: group['groupId']))


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def status_for(group, controller, observed=None, switched=None, selected=None, checks=None):
    relay = group is not None and has_relay_ids(group['paths'])
    paths: list[dict] = []
    if group is None:
        paths = [dict(family=family, ok=None) for family in (6, 4)]
    else:
        for path in group['paths']:
            path_id = path['pathId']
            sample = dict(family=path['family'], ok=checks[path_id] if checks is not None else None)
            if relay:
                sample['pathId'] = path_id
            paths.append(sample)
    status = dict(activeFamily=selected['family'] if selected else None, lastSwitchAt=switched,
                  observedAt=observed, controller=controller, paths=paths)
    if relay:
        status['activePathId'] = selected['pathId'] if selected else None
    return status


def atomic_write(path, data, mode, durable=False):
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            os.fchmod(output.fileno(), mode)
            output.write(data)
            if durable:
                output.flush()
                os.fsync(output.fileno())
        os.replace(name, path)
        if durable:
            sync_dir(path.parent)
    finally:
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


async def probe(port):
    async def request():
        reader, writer = await asyncio.open_connection('127.0.0.1', port, limit=1024)
        try:
            writer.write(b'GET /health HTTP/1.1\r\nHost: 192.0.2.60:25400\r\nConnection: close\r\n\r\n')
            await writer.drain()
            return re.fullmatch(rb'HTTP/1\.[01] 403 [\x20-\x7e]*\r\n', await reader.readline()) is not None
        finally:
            writer.close()
    try:
        return await asyncio.wait_for(request(), PROBE_TIMEOUT)
    except (OSError, asyncio.TimeoutError, ValueError):
        return False


def probe_tls_context():
    # No config or environment override for trust roots. PROTOCOL_TLS_CLIENT
    # requires a trusted chain and verifies the supplied server_hostname.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=OS_CA_BUNDLE)
    return context


async def probe_https(port, hostname, *, context):
    async def request():
        reader, writer = await asyncio.open_connection('127.0.0.1', port, limit=1024,
                                                        ssl=context, server_hostname=hostname)
        try:
            writer.write(f'GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            await writer.drain()
            # No redirect handling or body processing: only a direct 200 passes.
            return re.fullmatch(rb'HTTP/1\.[01] 200 [\x20-\x7e]*\r\n', await reader.readline()) is not None
        finally:
            writer.transport.abort()  # Don't wait for the peer's TLS shutdown.
    try:
        return await asyncio.wait_for(request(), PROBE_TIMEOUT)
    except (OSError, asyncio.TimeoutError, ValueError):
        return False


def probe_bindings(config):
    """Observe the loopback LISTEN inodes for the API and configured probes."""
    api = config['apiPort']
    ports = {port for group in config['groups'] for port in group_probe_ports(group)}
    listeners = {}
    for table, literal in (('tcp', b'\x7f\x00\x00\x01'), ('tcp6', b'\x00' * 10 + b'\xff\xff\x7f\x00\x00\x01')):
        loopback = ''.join(f'{int.from_bytes(literal[i:i + 4], sys.byteorder):08X}' for i in range(0, len(literal), 4))
        with open('/proc/self/net/' + table, encoding='ascii') as stream:
            next(stream)
            for line in stream:
                fields = line.split()
                host, port_hex = fields[1].split(':')
                port = int(port_hex, 16)
                if fields[3] == '0A' and host == loopback and (port == api or port in ports):
                    listeners.setdefault(port, []).append(int(fields[9]))
    return {port: [listeners[api][0], listeners[port][0]] for port in ports
            if len(listeners.get(api, [])) == len(listeners.get(port, [])) == 1
            and min(listeners[api][0], listeners[port][0]) > 0}


class Unavailable(Exception):
    pass


class MissingBalancer(Unavailable):
    pass


def parse_override(data, group):
    # Stock bi prints a blank numbered override row, and may also print a
    # blank numbered selector row (for example after a cold forward restart).
    match = re.fullmatch(rb'  - Selecting Override:\n    1[ ]+([^\s]*)[ ]*\n  - Selects:\n'
                         rb'((?:    [0-9]+[ ]+[^\s]+[ ]*\n)*|    1[ ]*\n)', data)
    if not match:
        raise Unavailable('invalid balancer reply')
    try:
        target = match[1].decode('ascii') or None
        selectors = [line.split()[1].decode('ascii') for line in match[2].splitlines() if len(line.split()) == 2]
    except UnicodeDecodeError as error:
        raise Unavailable('invalid balancer reply') from error
    # The primary can be absent during a reverse dialer outage, leaving no candidates.
    if selectors not in ([], [group['paths'][0]['tag']]):
        raise Unavailable('unexpected balancer candidates')
    if target is not None and target not in {path['tag'] for path in group['paths']}:
        raise Unavailable('foreign override')
    return target


class RoutingApi:
    def __init__(self, port):
        self.server = '--server=127.0.0.1:' + str(port)
        self.slots = asyncio.Semaphore(8)

    async def call(self, verb, *args):
        async with self.slots:
            child = await asyncio.create_subprocess_exec(XRAY, 'api', verb, self.server, '-t=1', *args,
                                                         stdout=asyncio.subprocess.PIPE,
                                                         stderr=asyncio.subprocess.STDOUT,
                                                         stdin=asyncio.subprocess.DEVNULL,
                                                         env={'LC_ALL': 'C', 'GOMAXPROCS': '2'})
            assert child.stdout is not None
            try:
                try:
                    await asyncio.wait_for(child.stdout.readexactly(16385), API_TIMEOUT)
                    raise Unavailable('oversized balancer reply')
                except asyncio.IncompleteReadError as end:
                    data = end.partial
                code = await asyncio.wait_for(child.wait(), API_TIMEOUT)
                if code:
                    if verb == 'bi' and re.fullmatch(
                            rb'failed to get health information: rpc error: code = Unknown desc = '
                            rb"(?:cannot find tag|balancer '" + re.escape(args[0].encode('ascii')) + rb"' not found)\n", data):
                        raise MissingBalancer('balancer absent')
                    raise Unavailable('balancer RPC failed')
                return data
            except asyncio.TimeoutError as error:
                raise Unavailable('balancer RPC timeout') from error
            finally:
                if child.returncode is None:
                    try:
                        child.kill()
                    except ProcessLookupError:
                        pass
                    # Drain the pipe even on cancellation before reaping the child.
                    await child.communicate()

    async def info(self, group):
        return parse_override(await self.call('bi', group['balancerTag']), group)

    async def change(self, group, target):
        if target is None:
            await self.call('bo', '-r', '-b', group['balancerTag'])
        else:
            await self.call('bo', '-b', group['balancerTag'], target)
        if await self.info(group) != target:
            raise Unavailable('override unverified')


class Selection:
    def __init__(self, group):
        self.group = group
        self.paths = group['paths']
        self.by_tag = {path['tag']: path for path in self.paths}
        self.passing_since = {}
        self.misses = {}
        self.last_tag = None
        self.switched = None
        self.applied = False
        self.grouped = 'probeHosts' in group
        self.last_sample = None
        self.last_bindings = {}
        self.return_pending = False

    def choose(self, current, checks, now):
        if self.grouped:
            if self.last_sample is not None and now - self.last_sample > GROUPED_MAX_GAP:
                self.passing_since.clear()
                self.misses.clear()
            self.last_sample = now
        for path in self.paths:
            key = path['pathId']
            if checks[key]:
                self.passing_since.setdefault(key, now)
                self.misses[key] = 0
            else:
                self.passing_since.pop(key, None)
                self.misses[key] = self.misses.get(key, 0) + 1
        if self.grouped:
            primary, reserve = self.paths
            self.return_pending = self.return_pending or current == reserve['tag']
            if self.return_pending:
                began = self.passing_since.get(primary['pathId'])
                if began is not None and now - began >= self.group['returnDelaySec']:
                    return primary['tag']
                # Clearing a live reserve would expose the primary-only default,
                # bypassing the hold even without an explicit primary override.
                if current == reserve['tag'] or checks[reserve['pathId']]:
                    return reserve['tag']
                return None
        # A missing previously confirmed override is expected on Xray restart.
        # Prefer the last confirmed path if it still works and retain hysteresis.
        active = self.by_tag.get(current)
        if active is None and self.applied and self.last_tag is not None:
            old = self.by_tag[self.last_tag]
            if checks[old['pathId']]:
                active = old
        available = [path for path in self.paths if checks[path['pathId']]]
        failures = RELAY_FAILURES if has_relay_ids(self.paths) else FAILURES
        if active is None or self.misses[active['pathId']] >= failures:
            return available[0]['tag'] if available else None
        for path in available:
            if path['priority'] >= active['priority']:
                break
            if now - self.passing_since[path['pathId']] >= self.group['returnDelaySec']:
                return path['tag']
        return active['tag']

    def confirmed(self, tag, timestamp):
        if tag != self.last_tag or not self.applied and tag is not None:
            print(encode(dict(event='path-switch', groupId=self.group['groupId'],
                              previousPathId=self.by_tag[self.last_tag]['pathId'] if self.last_tag else None,
                              pathId=self.by_tag[tag]['pathId'] if tag else None, at=timestamp)).decode(), end='', flush=True)
            self.switched = timestamp
        self.last_tag = tag
        self.applied = True
        if self.grouped and tag is not None:
            self.return_pending = tag == self.paths[1]['tag']


async def observe(selection, api, check=None, monotonic=time.monotonic, clock=stamp, bindings=None):
    group = selection.group
    ports = group_probe_ports(group)
    started_at = monotonic() if selection.grouped else None
    if selection.grouped:
        if check is None:
            check = partial(probe_https, context=probe_tls_context())
        # group_probe_ports flattens primary then reserve, each Geo then default.
        requests = (check(port, host) for path in group['paths']
                    for port, host in zip(path['probePorts'], group['probeHosts']))
    else:
        check = probe if check is None else check
        requests = (check(port) for port in ports)
    results = dict(zip(ports, await asyncio.gather(*requests)))
    sampled_at = monotonic() if started_at is not None else None
    checks = {path['pathId']: all(results[port] is True for port in path_probe_ports(path))
              for path in group['paths']}
    verified = None
    try:
        current = await api.info(group)
        now = monotonic()
        if started_at is not None:
            if now - started_at > GROUPED_MAX_GAP:
                raise Unavailable('expired probe round')
            if bindings is not None:
                before, read_bindings = bindings
                after = read_bindings()
                for path in group['paths']:
                    key = path['pathId']
                    expected = [before.get(port) for port in path_probe_ports(path)]
                    actual = [after.get(port) for port in path_probe_ports(path)]
                    if None in actual or actual != expected:
                        checks[key] = False
                        actual = None
                    if selection.last_bindings.get(key) != actual:
                        selection.passing_since.pop(key, None)
                    selection.last_bindings[key] = actual
        target = selection.choose(current, checks, sampled_at if sampled_at is not None else now)
        if target != current:
            await api.change(group, target)
        verified = target
        selection.confirmed(target, clock())
    except Unavailable:
        # An interrupted observation breaks continuous recovery evidence.
        selection.passing_since.clear()
        selection.misses.clear()
        return status_for(group, 'running')
    return status_for(group, 'running', clock(), selection.switched, selection.by_tag.get(verified), checks)


def is_stopping(raw):
    rows = raw.splitlines()
    return len(rows) == 1 and re.fullmatch(rb'[ \t]*[1-9][0-9]*[ \t]+' + UNIT_NAME.encode().replace(b'.', rb'\.') +
                                          rb'[ \t]+stop[ \t]+running[ \t]*', rows[0]) is not None


def stop_job():
    try:
        output = subprocess.check_output(['/usr/bin/systemctl', '--system', '--no-pager', '--no-ask-password',
                                          'list-jobs', '--full', '--plain', '--no-legend', UNIT_NAME],
                                         env={'LC_ALL': 'C'}, stderr=subprocess.DEVNULL, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return False
    return is_stopping(output)


async def reset_group(api, group, stopping=False):
    for attempt in range(2):
        try:
            current = await api.info(group)
            if not stopping and has_relay_ids(group['paths']) and current == group['paths'][1]['tag']:
                # A restarted controller rechecks the live reserve and opens a
                # fresh primary recovery window. The manager can have no queued
                # restart yet, or its system bus can be unavailable here.
                return True
            if current is not None:
                await api.change(group, None)
            return True
        except MissingBalancer:
            return True
        except Unavailable:
            if not attempt:
                await asyncio.sleep(0.2)
    print(encode(dict(event='override-reset-unverified', groupId=group['groupId'])).decode(), end='', flush=True)
    return False


async def run(config, config_bytes, invocation):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stop.set)
    api = RoutingApi(config['apiPort'])
    selections = [Selection(group) for group in config['groups']]
    https_check = partial(probe_https, context=probe_tls_context()) if any(s.grouped for s in selections) else None
    config_hash = sha256(config_bytes).hexdigest()
    while not stop.is_set():
        began = time.monotonic()
        before = probe_bindings(config)
        check_binding = (before, lambda: probe_bindings(config))
        rows = await asyncio.gather(*(observe(selection, api, check=https_check, bindings=check_binding)
                                      if selection.grouped else observe(selection, api)
                                      for selection in selections))
        after = probe_bindings(config)
        groups = {}
        for selection, row in zip(selections, rows):
            group = selection.group
            ports = group_probe_ports(group)
            bindings = [before.get(port) for port in ports]
            invalid_ports = {port for binding, port in zip(bindings, ports) if binding is None or binding != after.get(port)}
            if invalid_ports:
                if selection.grouped:
                    for path in group['paths']:
                        if invalid_ports.intersection(path_probe_ports(path)):
                            selection.passing_since.pop(path['pathId'], None)
                else:
                    selection.passing_since.clear()
                    selection.misses.clear()
                row, bindings = status_for(group, 'running'), []
            groups[group['groupId']] = dict(status=row, bindings=bindings)
        state = dict(version=1, invocation=invocation, configSha256=config_hash,
                     groups=groups)
        atomic_write(RUNTIME / 'status.json', encode(state), 0o600)
        try:
            await asyncio.wait_for(stop.wait(), max(0, began + PERIOD - time.monotonic()))
        except asyncio.TimeoutError:
            pass


async def reset(config):
    api = RoutingApi(config['apiPort'])
    stopping = any(has_relay_ids(group['paths']) for group in config['groups']) and stop_job()
    return all(await asyncio.gather(*(reset_group(api, group, stopping) for group in config['groups'])))


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ('run', 'reset') or not 61184 <= os.geteuid() <= 65519:
        return 1
    try:
        with (DIRECTORY / 'config.json').open('rb') as stream:
            raw = stream.read(MAX_CONFIG + 1)
        if len(raw) > MAX_CONFIG:
            raise ValueError('oversized config')
        config = config_for(decode(raw))
        if sys.argv[1] == 'reset':
            return 0 if asyncio.run(reset(config)) else 1
        invocation = os.environ.get('INVOCATION_ID')
        if not matches(HEX32, invocation):
            raise ValueError('invalid invocation')
        asyncio.run(run(config, raw, invocation))
        return 0
    except (OSError, ValueError):
        print('path-controller-runtime-failed', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
