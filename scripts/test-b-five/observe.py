"""Read-only opening observer, sent over the run's pinned synthetic SSH channel."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def checked(*args):
    return subprocess.check_output(args, stderr=subprocess.PIPE, text=True, timeout=5).strip()


def file_info(path, *, proc_exe=False):
    flags = os.O_RDONLY | os.O_CLOEXEC
    if not proc_exe:
        flags |= os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), 'rb') as f:
        def info(s):
            if not stat.S_ISREG(s.st_mode):
                raise RuntimeError('not a regular observed input')
            return {'mtimeNs': s.st_mtime_ns, 'ctimeNs': s.st_ctime_ns, 'dev': s.st_dev, 'ino': s.st_ino}
        original = info(os.fstat(f.fileno()))
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
        if original != info(os.fstat(f.fileno())) or original != info(path.stat(follow_symlinks=proc_exe)):
            raise RuntimeError('input generation turnover')
        return {'sha256': digest, **original}


def show(unit):
    keys = ('MainPID', 'InvocationID', 'ActiveState', 'SubState', 'Restart', 'NRestarts', 'ExecStart',
            'ControlGroup', 'NeedDaemonReload', 'FragmentPath', 'DropInPaths')
    rows = checked('/usr/bin/systemctl', 'show', '-p', ','.join(keys), unit).splitlines()
    out = dict(r.split('=', 1) for r in rows)
    if len(rows) != len(keys) or out.keys() != set(keys):
        raise RuntimeError('unit projection')
    if (out['ActiveState'], out['SubState'], out['NeedDaemonReload'], out['DropInPaths'], out['FragmentPath']) != \
       ('active', 'running', 'no', '', f'/etc/systemd/system/{unit}'):
        raise RuntimeError('unit is not stock and active')
    return out


def timestamp(unit, field):
    path = '/org/freedesktop/systemd1/unit/' + re.sub(r'[^A-Za-z0-9]', lambda m: f'_{ord(m[0]):02x}', unit)
    raw = checked('/usr/bin/busctl', '--system', 'get-property', 'org.freedesktop.systemd1', path,
                  'org.freedesktop.systemd1.Service', field)
    if not re.fullmatch('t [1-9][0-9]*', raw):
        raise RuntimeError('invalid native start time')
    return int(raw[2:])


def start(pid_path):
    return int((pid_path/'stat').read_text().rsplit(')', 1)[1].split()[19])


def main(role):
    if role not in ('P', 'R1', 'R2', 'A', 'B') or os.geteuid() != 0 or Path('/proc/1/comm').read_text().strip() != 'systemd':
        raise RuntimeError('not a private systemd role')
    slot = 'xray-bridge' if role in ('A', 'B') else 'xray'
    unit = slot + '.service'
    row = show(unit)
    pid = int(row['MainPID'])
    if pid < 2 or not re.fullmatch('[a-f0-9]{32}', row['InvocationID']):
        raise RuntimeError('invalid manager generation')
    p = Path('/proc')/str(pid)
    ticks = start(p)
    exe = file_info(p/'exe', proc_exe=True)
    before = timestamp(unit, 'ExecMainStartTimestamp')
    activation = timestamp(unit, 'ExecMainStartTimestampMonotonic')
    argv = (p/'cmdline').read_bytes().split(b'\0')[:-1]
    profile = file_info(p/f'root/usr/local/etc/{slot}/config.json')
    unit_bytes = file_info(Path(row['FragmentPath']))
    rows = checked('/usr/bin/ss', '-Hltnep', 'sport', '=', ':61000').splitlines()
    if len(rows) != 1 or '127.0.0.1:61000' not in rows[0].split() or f'pid={pid},' not in rows[0]:
        raise RuntimeError('sole API is not owned by MainPID on loopback')
    inode, = re.findall(r'\bino:([1-9][0-9]*)\b', rows[0])
    if f'socket:[{inode}]' not in [os.readlink(x) for x in (p/'fd').iterdir()]:
        raise RuntimeError('API inode does not appear in MainPID FD table')
    rules = json.loads(checked('/usr/local/bin/xray', 'api', 'lsrules', '-s=127.0.0.1:61000', '-t=1'))['rules']
    cgroup = (p/'cgroup').read_text().strip()
    if cgroup != '0::'+row['ControlGroup'] or row != show(unit) or start(p) != ticks or file_info(p/'exe', proc_exe=True) != exe:
        raise RuntimeError('manager or proc generation turnover')
    version = checked('/usr/local/bin/xray', 'version').splitlines()[0]
    if not version.startswith('Xray 26.11.9 '):
        raise RuntimeError('unexpected native core version')
    print(json.dumps({'machine': Path('/etc/machine-id').read_text().strip(), 'init': 'systemd', 'hostname': os.uname().nodename,
                      'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'unit': unit,
                      'argv': [arg.decode() for arg in argv], 'loadedExecStart': row['ExecStart'], 'exeSha256': exe['sha256'],
                      'unitSha256': unit_bytes['sha256'], 'profile': profile, 'activationUs': activation,
                      'invocation': row['InvocationID'], 'pid': pid, 'startTicks': ticks, 'apiInode': int(inode), 'matchedOwner': True, 'apiRules': rules,
                      'cgroup': cgroup, 'policy': row['Restart'], 'nRestarts': int(row['NRestarts']), 'execStartRealtimeUs': before,
                      'version': version, 'pppDevicePresent': Path('/dev/ppp').exists(),
                      'pppdPresent': Path('/usr/sbin/pppd').is_file(), 'xl2tpdPresent': Path('/usr/sbin/xl2tpd').is_file()}, sort_keys=True))


if __name__ == '__main__':
    main(sys.argv[1])
