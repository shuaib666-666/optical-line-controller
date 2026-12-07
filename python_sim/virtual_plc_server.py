"""Asyncio virtual optical assembly station (PLC + 3-Axis Stage + AOI Camera) with fault injection."""

from __future__ import annotations

import argparse
import asyncio
import logging
import random
from typing import Set

from protocol import (
    VALID_CMD_IDS,
    CommandId,
    Frame,
    StreamFrameParser,
    encode_frame,
    validate_axis_move_payload,
    verify_auth_token,
)

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
LOGGER = logging.getLogger("virtual_plc")


class VirtualPlcServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9000,
        auth_token: str = "OLC-LINE-TOKEN-2026",
        allowed_ips: Set[str] | None = None,
        fault_mode: str = "normal",
    ) -> None:
        self.host = host
        self.port = port
        self.auth_token = auth_token
        self.allowed_ips = allowed_ips or {"127.0.0.1", "::1"}
        self.fault_mode = fault_mode
        self.axis_pos = {"X": 0.0, "Y": 0.0, "Z": 0.0}
        self._server: asyncio.AbstractServer | None = None
        self._seq = 1

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sock = self._server.sockets[0]
        actual_port = int(sock.getsockname()[1])
        LOGGER.info(
            "Virtual Optical PLC listening on %s:%d (fault_mode=%s)",
            self.host,
            actual_port,
            self.fault_mode,
        )
        return actual_port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_with_faults(self, writer: asyncio.StreamWriter, frame: Frame) -> None:
        wire = encode_frame(frame)
        if self.fault_mode == "fragment":
            # Deliberately split into tiny chunks to test host reassembly
            for idx in range(0, len(wire), 2):
                writer.write(wire[idx : idx + 2])
                await writer.drain()
                await asyncio.sleep(0.002)
        elif self.fault_mode == "sticky":
            # Glue a heartbeat right onto the response frame
            hb = encode_frame(Frame(CommandId.HEARTBEAT, self._next_seq(), b"HB"))
            writer.write(wire + hb)
            await writer.drain()
        elif self.fault_mode == "corrupt":
            # Prefix garbage + oversized spoof header before real frame
            spoof = b"\x00\xFF\xAA\x55\x10\x00\x01\xFD\xE8\x00\x00"
            writer.write(spoof + wire)
            await writer.drain()
        else:
            writer.write(wire)
            await writer.drain()

    def _next_seq(self) -> int:
        val = self._seq
        self._seq = (self._seq + 1) & 0xFFFF
        return val

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else "unknown"

        if peer_ip not in self.allowed_ips:
            LOGGER.warning("SECURITY: Rejected unauthorized IP %s", peer_ip)
            writer.close()
            await writer.wait_closed()
            return

        parser = StreamFrameParser()
        authenticated = False
        LOGGER.info("Client connected from %s", peer)

        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break

                for frame in parser.feed(chunk):
                    if frame.cmd_id not in VALID_CMD_IDS:
                        LOGGER.warning("SECURITY: Dropped unknown CmdID 0x%02X", frame.cmd_id)
                        continue

                    if frame.cmd_id == CommandId.AUTH_HANDSHAKE:
                        token = frame.payload.decode("utf-8", errors="ignore")
                        if verify_auth_token(token, self.auth_token):
                            authenticated = True
                            await self._send_with_faults(
                                writer,
                                Frame(CommandId.STATUS_REPORT, self._next_seq(), b"AUTH=OK"),
                            )
                        else:
                            await self._send_with_faults(
                                writer,
                                Frame(CommandId.STATUS_REPORT, self._next_seq(), b"AUTH=DENIED"),
                            )
                            return
                        continue

                    if not authenticated:
                        await self._send_with_faults(
                            writer,
                            Frame(CommandId.STATUS_REPORT, self._next_seq(), b"ERR=UNAUTHENTICATED"),
                        )
                        continue

                    if frame.cmd_id == CommandId.HEARTBEAT:
                        await self._send_with_faults(
                            writer,
                            Frame(CommandId.HEARTBEAT, frame.seq, b"PONG"),
                        )
                    elif frame.cmd_id == CommandId.AXIS_MOVE:
                        text = frame.payload.decode("utf-8", errors="ignore")
                        ok, reason, parsed = validate_axis_move_payload(text)
                        if not ok or parsed is None:
                            msg = f"ERR=REJECTED:{reason}".encode("utf-8")[:MAX_PAYLOAD_PREVIEW]
                            await self._send_with_faults(
                                writer,
                                Frame(CommandId.STATUS_REPORT, self._next_seq(), msg),
                            )
                        else:
                            axis, pos, spd = parsed
                            self.axis_pos[axis] = pos
                            reply = f"MOVE_OK;AXIS={axis};POS={pos:.2f};SPD={spd:.1f}".encode("utf-8")
                            await self._send_with_faults(
                                writer,
                                Frame(CommandId.STATUS_REPORT, self._next_seq(), reply),
                            )
                    elif frame.cmd_id == CommandId.TRIGGER_CAMERA:
                        focus_score = round(random.uniform(96.5, 99.8), 2)
                        reply = f"AOI=PASS;FOCUS={focus_score};Z={self.axis_pos['Z']:.2f}".encode("utf-8")
                        await self._send_with_faults(
                            writer,
                            Frame(CommandId.INSPECTION_DATA, self._next_seq(), reply),
                        )
                    elif frame.cmd_id == CommandId.EMERGENCY_STOP:
                        await self._send_with_faults(
                            writer,
                            Frame(CommandId.STATUS_REPORT, self._next_seq(), b"ESTOP=ENGAGED"),
                        )

                    if self.fault_mode == "drop" and random.random() < 0.25:
                        LOGGER.info("Fault injection: simulating abrupt cable disconnect")
                        break
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            LOGGER.info("Client disconnected: %s (stats=%s)", peer, parser.stats)


MAX_PAYLOAD_PREVIEW = 200


async def _run_cli() -> None:
    ap = argparse.ArgumentParser(description="Virtual Optical Line PLC Simulator")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument(
        "--fault-mode",
        choices=["normal", "sticky", "fragment", "corrupt", "drop"],
        default="normal",
        help="Inject industrial network faults to test host resilience",
    )
    args = ap.parse_args()

    srv = VirtualPlcServer(host=args.host, port=args.port, fault_mode=args.fault_mode)
    await srv.start()
    try:
        while True:
            await asyncio.sleep(3600)
    except (KeyboardInterrupt, asyncio.CancelledError):
        await srv.stop()


if __name__ == "__main__":
    asyncio.run(_run_cli())
