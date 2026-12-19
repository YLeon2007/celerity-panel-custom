"""Timeout policy for the five-VM harness, never the installed product."""
import os
from pathlib import Path

KEY = 'TCG_SLOWDOWN'
MAX_RUN_SECONDS = 3 * 60 * 60


def parse(raw):
    if raw not in tuple(map(str, range(1, 9))):
        raise ValueError(KEY)
    return int(raw)


def host_factor(env=os.environ, has_kvm=Path('/dev/kvm').exists):
    """Select once on the host, before entering namespaces that hide /dev/kvm."""
    return parse(env[KEY]) if KEY in env else (1 if has_kvm() else 8)


def factor():
    return parse(os.environ.get(KEY, '1'))


def scaled(seconds):
    return seconds * factor()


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
