"""Timeout policy for the five-VM harness, never the installed product."""
import os
from pathlib import Path
import stat

KEY = 'TCG_SLOWDOWN'
MAX_RUN_SECONDS = 3 * 60 * 60
KVM = Path('/dev/kvm')


def parse(raw):
    if raw not in tuple(map(str, range(1, 9))):
        raise ValueError(KEY)
    return int(raw)


def kvm_rw():
    try:
        node = KVM.lstat()
    except OSError:
        return False
    return (stat.S_ISCHR(node.st_mode) and node.st_rdev == os.makedev(10, 232) and
            os.access(KVM, os.R_OK | os.W_OK))


def host_accel():
    """Select once, before entering the sandbox with its private /dev."""
    return 'kvm' if kvm_rw() else 'tcg'


def host_factor(env=os.environ, *, accel):
    return 1 if accel == 'kvm' else parse(env.get(KEY, '8'))


def factor():
    return parse(os.environ.get(KEY, '1'))


def scaled(seconds):
    return seconds * factor()


# Shared limits for the host switch and its already pinned guest caller.
# No guest needs the switch implementation just to check carrier bounds.
TEST_TUNNEL_PORTS = range(25000, 25200)


def max_cut_seconds():
    return scaled(90)


def environment():
    return {KEY: str(factor())}


def embed(source):
    """Carry this exact harness module into the standalone pinned seed/SSH code."""
    raw = globals().get('_embedded_source')
    if raw is None:
        raw = Path(__file__).read_bytes()
    return (
        'import sys as _testb_sys, types as _testb_types\n'
        '_testb_timing = _testb_types.ModuleType("vm_timing")\n'
        '_testb_sys.modules["vm_timing"] = _testb_timing\n'
        f'_testb_timing._embedded_source = {raw!r}\n'
        'exec(compile(_testb_timing._embedded_source, "vm_timing.py", "exec"), _testb_timing.__dict__)\n'
    ).encode() + source
