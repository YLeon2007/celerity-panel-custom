"""Virtual time on the actual asyncio loop; no credentials, hosts or waits."""
import asyncio
import unittest

from bridge6_management_stream import relay_streams


class Writer:
    def __init__(self):
        self.sent = asyncio.Queue()
        self.block = asyncio.Event()
        self.block.set()
        self.eof = False
        self.busy = False

    def write(self, data):
        self.sent.put_nowait(data)

    async def drain(self):
        self.busy = True
        try:
            await self.block.wait()
        finally:
            self.busy = False

    def can_write_eof(self):
        return True

    def write_eof(self):
        self.eof = True


class CarrierTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        original = loop.time
        debug = loop.get_debug()
        loop.set_debug(False)  # Virtual seconds are not slow callbacks.
        self.addCleanup(loop.set_debug, debug)
        self.now = original()
        loop.time = lambda: self.now
        self.addCleanup(setattr, loop, 'time', original)

    def pipe(self):
        reader, peer = asyncio.StreamReader(), asyncio.StreamReader()
        writer, other = Writer(), Writer()
        task = asyncio.create_task(relay_streams(reader, other, peer, writer))
        self.addAsyncCleanup(self.cancel, task)
        return reader, other, peer, writer, task

    @staticmethod
    async def cancel(task):
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    async def tick(self, seconds=0):
        self.now += seconds
        for _ in range(8):
            await asyncio.sleep(0)

    async def exchange(self, reader, other, peer, writer, step):
        reader.feed_data(f'step:{step}'.encode())
        await self.tick()
        self.assertEqual(other.sent.get_nowait(), f'step:{step}'.encode())
        peer.feed_data(f'ack:{step}'.encode())
        await self.tick()
        self.assertEqual(writer.sent.get_nowait(), f'ack:{step}'.encode())

    async def test_five_step_conversation_outlives_360_seconds(self):
        a, b, c, d, relay = self.pipe()
        await self.tick()
        for step, delay in enumerate((0, 110, 110, 110, 111), 1):
            await self.tick(delay)
            self.assertFalse(relay.done(), f'original channel closed before step {step}')
            await self.exchange(a, b, c, d, step)
        a.feed_eof()
        await self.tick()
        self.assertTrue(b.eof)
        self.assertFalse(relay.done())
        c.feed_data(b'terminal')
        c.feed_eof()
        await relay
        self.assertEqual(d.sent.get_nowait(), b'terminal')
        self.assertTrue(d.eof)

    async def test_idle_expiry_is_measured_from_last_completed_forward(self):
        a, b, c, d, relay = self.pipe()
        await self.tick(0)
        await self.tick(300)
        await self.exchange(a, b, c, d, 1)
        await self.tick(359)
        self.assertFalse(relay.done())
        await self.tick(1)
        self.assertTrue(relay.done())
        with self.assertRaises(TimeoutError):
            await relay
        self.assertFalse(b.busy or d.busy)

    async def test_blocked_drain_does_not_renew_idle(self):
        a, b, _, d, relay = self.pipe()
        b.block.clear()
        a.feed_data(b'not yet delivered')
        await self.tick()
        self.assertTrue(b.busy)
        await self.tick(360)
        self.assertTrue(relay.done())
        with self.assertRaises(TimeoutError):
            await relay
        self.assertFalse(b.busy or d.busy)

    async def test_eof_at_idle_cutoff_does_not_report_clean_shutdown(self):
        a, b, c, d, relay = self.pipe()
        await self.tick()
        self.now += 360
        a.feed_eof()
        c.feed_eof()
        with self.assertRaises(TimeoutError):
            await relay
        self.assertFalse(b.eof or d.eof)

    async def test_cancel_drains_both_copiers(self):
        a, b, c, d, relay = self.pipe()
        for reader, writer in ((a, b), (c, d)):
            writer.block.clear()
            reader.feed_data(b'held')
        await self.tick()
        self.assertTrue(b.busy and d.busy)
        relay.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await relay
        self.assertFalse(b.busy or d.busy)


if __name__ == '__main__':
    unittest.main()
