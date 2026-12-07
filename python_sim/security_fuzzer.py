"""Automated security, protocol resilience, and concurrency verification suite."""

from __future__ import annotations

import asyncio
import unittest
from typing import List

from protocol import (
    CommandId,
    Frame,
    StreamFrameParser,
    encode_frame,
)
from virtual_plc_server import VirtualPlcServer


async def read_frames(reader: asyncio.StreamReader, parser: StreamFrameParser, expected: int, timeout: float = 2.0) -> List[Frame]:
    collected: List[Frame] = []
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while len(collected) < expected:
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        try:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
        except asyncio.TimeoutError:
            break
        if not chunk:
            break
        collected.extend(parser.feed(chunk))
    return collected


class SecurityAndProtocolTestSuite(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.server = VirtualPlcServer(host="127.0.0.1", port=0, fault_mode="normal")
        self.port = await self.server.start()

    async def asyncTearDown(self) -> None:
        await self.server.stop()

    async def _connect_and_auth(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, StreamFrameParser]:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        parser = StreamFrameParser()
        writer.write(encode_frame(Frame(CommandId.AUTH_HANDSHAKE, 1, b"OLC-LINE-TOKEN-2026")))
        await writer.drain()
        frames = await read_frames(reader, parser, expected=1)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].payload, b"AUTH=OK")
        return reader, writer, parser

    async def test_01_normal_motion_and_aoi_flow(self) -> None:
        reader, writer, parser = await self._connect_and_auth()
        try:
            writer.write(encode_frame(Frame(CommandId.AXIS_MOVE, 2, b"AXIS=Z;POS=40.25;SPD=20.0")))
            writer.write(encode_frame(Frame(CommandId.TRIGGER_CAMERA, 3, b"CAM=AOI_TOP")))
            writer.write(encode_frame(Frame(CommandId.EMERGENCY_STOP, 4, b"ESTOP=1")))
            await writer.drain()

            replies = await read_frames(reader, parser, expected=3)
            self.assertEqual(len(replies), 3)
            self.assertIn(b"MOVE_OK;AXIS=Z;POS=40.25", replies[0].payload)
            self.assertIn(b"AOI=PASS", replies[1].payload)
            self.assertEqual(replies[2].payload, b"ESTOP=ENGAGED")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_02_tcp_sticking_and_single_byte_fragmentation(self) -> None:
        reader, writer, parser = await self._connect_and_auth()
        try:
            # Glue 5 heartbeat frames with noise prefix (粘包 + 噪声)
            glued = bytearray(b"\x00\xFE\xAA\x11")
            for seq in range(10, 15):
                glued.extend(encode_frame(Frame(CommandId.HEARTBEAT, seq, b"PING")))

            # Send 1 byte at a time (极端断包)
            for idx in range(len(glued)):
                writer.write(glued[idx : idx + 1])
                await writer.drain()

            replies = await read_frames(reader, parser, expected=5)
            self.assertEqual([f.seq for f in replies], [10, 11, 12, 13, 14])
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_03_oversized_buffer_overflow_and_corrupted_crc_defense(self) -> None:
        reader, writer, parser = await self._connect_and_auth()
        try:
            # Oversized length=65000 (0xFDE8) malicious frame
            oversized_evil = b"\xAA\x55\x10\x00\x01\xFD\xE8\x00\x00"
            # Corrupted CRC frame
            bad_crc = bytearray(encode_frame(Frame(CommandId.HEARTBEAT, 77, b"BAD")))
            bad_crc[-1] ^= 0xFF
            # Followed immediately by a valid heartbeat
            good_hb = encode_frame(Frame(CommandId.HEARTBEAT, 88, b"OK"))

            writer.write(oversized_evil + bytes(bad_crc) + good_hb)
            await writer.drain()

            replies = await read_frames(reader, parser, expected=1)
            self.assertEqual(len(replies), 1)
            self.assertEqual(replies[0].seq, 88)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_04_command_injection_and_axis_soft_limit_blocking(self) -> None:
        reader, writer, parser = await self._connect_and_auth()
        try:
            attack_payloads = [
                b"AXIS=X;POS=10;SPD=10\r\nRESET",
                b"AXIS=X;POS=10;SPD=10|whoami",
                b"AXIS=Z;POS=150.0;SPD=20.0",  # Z max is 80mm
                b"AXIS=X;POS=50.0;SPD=999.0",  # Speed limit exceeded
            ]
            for seq, p in enumerate(attack_payloads, start=20):
                writer.write(encode_frame(Frame(CommandId.AXIS_MOVE, seq, p)))
            await writer.drain()

            replies = await read_frames(reader, parser, expected=len(attack_payloads))
            self.assertEqual(len(replies), len(attack_payloads))
            for r in replies:
                self.assertTrue(r.payload.startswith(b"ERR=REJECTED"), f"Unexpected reply: {r.payload!r}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_05_unauthorized_token_rejected(self) -> None:
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        parser = StreamFrameParser()
        try:
            writer.write(encode_frame(Frame(CommandId.AUTH_HANDSHAKE, 1, b"WRONG-TOKEN")))
            await writer.drain()
            replies = await read_frames(reader, parser, expected=1)
            self.assertEqual(len(replies), 1)
            self.assertEqual(replies[0].payload, b"AUTH=DENIED")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_06_high_concurrency_burst_and_abrupt_disconnect(self) -> None:
        async def worker(worker_id: int) -> None:
            reader, writer, parser = await self._connect_and_auth()
            try:
                for i in range(10):
                    seq = worker_id * 100 + i
                    writer.write(encode_frame(Frame(CommandId.HEARTBEAT, seq, b"BURST")))
                await writer.drain()
                replies = await read_frames(reader, parser, expected=10)
                self.assertEqual(len(replies), 10)
            finally:
                # Simulate abrupt disconnect
                writer.close()
                await writer.wait_closed()

        await asyncio.gather(*(worker(i) for i in range(1, 9)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
