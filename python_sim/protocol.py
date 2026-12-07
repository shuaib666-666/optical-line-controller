"""Wire-compatible Python implementation of the Optical Line Controller binary protocol."""

from __future__ import annotations

import hmac
import math
import re
import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Dict, List, Optional, Tuple

FRAME_HEADER = b"\xAA\x55"
HEADER_SIZE = 7
CRC_SIZE = 2
MAX_PAYLOAD_SIZE = 1024


class CommandId(IntEnum):
    HEARTBEAT = 0x01
    AUTH_HANDSHAKE = 0x02
    AXIS_MOVE = 0x10
    TRIGGER_CAMERA = 0x11
    STATUS_REPORT = 0x20
    INSPECTION_DATA = 0x21
    EMERGENCY_STOP = 0xFF


VALID_CMD_IDS = {cmd.value for cmd in CommandId}
ALLOWED_PAYLOAD_RE = re.compile(r"^[A-Za-z0-9.\-=;]+$")

AXIS_LIMITS: Dict[str, Tuple[float, float, float]] = {
    "X": (0.0, 200.0, 120.0),
    "Y": (0.0, 200.0, 120.0),
    "Z": (0.0, 80.0, 50.0),  # Optical Z-axis focus stage
}


@dataclass
class Frame:
    cmd_id: int
    seq: int
    payload: bytes = b""


@dataclass
class ParserStats:
    frames_ok: int = 0
    dropped_garbage_bytes: int = 0
    rejected_oversized: int = 0
    rejected_bad_crc: int = 0


def compute_crc16_modbus(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x0001:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
    return crc & 0xFFFF


def encode_frame(frame: Frame) -> bytes:
    if len(frame.payload) > MAX_PAYLOAD_SIZE:
        raise ValueError(f"Payload length {len(frame.payload)} exceeds {MAX_PAYLOAD_SIZE}")
    body = struct.pack("!BHH", frame.cmd_id, frame.seq & 0xFFFF, len(frame.payload)) + frame.payload
    crc = compute_crc16_modbus(body)
    return FRAME_HEADER + body + struct.pack("!H", crc)


class StreamFrameParser:
    """Stateful parser handling TCP sticking, fragmentation, noise, and oversized attacks."""

    def __init__(self, max_buffer_size: int = 65536) -> None:
        self._buf = bytearray()
        self._max_buffer_size = max_buffer_size
        self.stats = ParserStats()

    def feed(self, data: bytes) -> List[Frame]:
        frames: List[Frame] = []
        if not data:
            return frames

        # Enforce bounded buffer to prevent OOM under flood attacks
        if len(self._buf) + len(data) > self._max_buffer_size:
            overflow = (len(self._buf) + len(data)) - self._max_buffer_size
            del self._buf[:overflow]
            self.stats.dropped_garbage_bytes += overflow

        self._buf.extend(data)

        while len(self._buf) >= HEADER_SIZE + CRC_SIZE:
            if self._buf[0] != 0xAA or self._buf[1] != 0x55:
                del self._buf[0]
                self.stats.dropped_garbage_bytes += 1
                continue

            cmd_id, seq, payload_len = struct.unpack("!BHH", self._buf[2:HEADER_SIZE])

            if payload_len > MAX_PAYLOAD_SIZE:
                del self._buf[:2]
                self.stats.rejected_oversized += 1
                continue

            total_len = HEADER_SIZE + payload_len + CRC_SIZE
            if len(self._buf) < total_len:
                break  # Fragmented frame: wait for remaining bytes

            raw_frame = bytes(self._buf[:total_len])
            expected_crc = compute_crc16_modbus(raw_frame[2 : total_len - CRC_SIZE])
            (wire_crc,) = struct.unpack("!H", raw_frame[total_len - CRC_SIZE :])

            if expected_crc != wire_crc:
                del self._buf[:2]
                self.stats.rejected_bad_crc += 1
                continue

            payload = raw_frame[HEADER_SIZE : HEADER_SIZE + payload_len]
            frames.append(Frame(cmd_id=cmd_id, seq=seq, payload=payload))
            del self._buf[:total_len]
            self.stats.frames_ok += 1

        return frames


def verify_auth_token(provided: str, expected: str) -> bool:
    return bool(expected) and hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def validate_axis_move_payload(payload_text: str) -> Tuple[bool, str, Optional[Tuple[str, float, float]]]:
    if not payload_text or len(payload_text) > 128:
        return False, "Payload length out of bounds", None
    if not ALLOWED_PAYLOAD_RE.match(payload_text):
        return False, "Unsafe character detected (potential command injection)", None

    parts = payload_text.split(";")
    if len(parts) != 3:
        return False, "Expected exactly 3 fields: AXIS, POS, SPD", None

    kv: Dict[str, str] = {}
    for part in parts:
        if "=" not in part:
            return False, "Malformed key=value pair", None
        k, v = part.split("=", 1)
        if not k or not v or k in kv:
            return False, "Invalid or duplicate key", None
        kv[k] = v

    axis = kv.get("AXIS", "")
    if axis not in AXIS_LIMITS:
        return False, f"Invalid axis: {axis}", None

    try:
        pos = float(kv["POS"])
        spd = float(kv["SPD"])
    except (KeyError, ValueError):
        return False, "Invalid numeric POS or SPD", None

    if not (math.isfinite(pos) and math.isfinite(spd)):
        return False, "Non-finite numeric value", None

    min_mm, max_mm, max_spd = AXIS_LIMITS[axis]
    if not (min_mm <= pos <= max_mm):
        return False, f"Axis {axis} target {pos}mm exceeds soft limits [{min_mm}, {max_mm}]", None
    if not (0.0 < spd <= max_spd):
        return False, f"Axis {axis} speed {spd}mm/s exceeds safety limit {max_spd}", None

    return True, "OK", (axis, pos, spd)
