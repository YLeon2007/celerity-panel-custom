"""Byte forwarding for the isolated TEST B bridge6 management carrier."""
import asyncio


_IDLE_SECONDS = 360


class _IdleTimeout(TimeoutError):
    pass


async def relay_streams(reader, other, peer, writer):
    """Expire after no I/O progress, not a fixed age of the SSH connection.

    Only a completed forwarding write can renew this monotonic timer. The
    carrier does not reconnect, synthesize heartbeats, or inspect SSH frames.
    The caller still owns both endpoints and reaps its original SSH child.
    """
    now = asyncio.get_running_loop().time
    deadline = now() + _IDLE_SECONDS

    def remaining(at):
        left = deadline - at
        if left <= 0:
            raise _IdleTimeout('bridge6 management stream idle')
        return left

    async def copy(source, destination):
        nonlocal deadline
        try:
            while data := await source.read(65536):
                remaining(now())
                destination.write(data)
                await destination.drain()
                at = now()
                remaining(at)
                deadline = at + _IDLE_SECONDS
            remaining(now())
            if destination.can_write_eof():
                destination.write_eof()
        except _IdleTimeout:
            raise
        except (OSError, RuntimeError):
            # Preserve the original relay's half-close/I/O behavior.
            pass

    copiers = (asyncio.create_task(copy(reader, other)), asyncio.create_task(copy(peer, writer)))
    joined = asyncio.gather(*copiers)
    try:
        while not joined.done():
            await asyncio.wait({joined}, timeout=remaining(now()))
        await joined
        remaining(now())
    finally:
        for task in copiers:
            if not task.done():
                task.cancel()
        await asyncio.gather(joined, *copiers, return_exceptions=True)
