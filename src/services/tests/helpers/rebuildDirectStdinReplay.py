"""Replay exact fixture bytes for a loader that uses os.read(0), then restore fd 0."""
import base64
from contextlib import contextmanager
import os


@contextmanager
def replay_direct_stdin(frame):
    if frame is None:  # stock inline loader does not read fd 0
        yield
        return
    replay = os.memfd_create('fixture-direct-stdin')
    try:
        remaining = memoryview(base64.b64decode(frame, validate=True))
        while remaining:
            remaining = remaining[os.write(replay, remaining):]
        os.lseek(replay, 0, os.SEEK_SET)
        original = os.dup(0)
        try:
            os.dup2(replay, 0)
            yield
        finally:
            os.dup2(original, 0)
            os.close(original)
    finally:
        os.close(replay)
