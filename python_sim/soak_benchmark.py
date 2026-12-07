"""High-concurrency soak & fault-injection stress benchmark with Markdown report output."""

from __future__ import annotations

import argparse
import asyncio
import random
import statistics
import time
import tracemalloc
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from protocol import CommandId, Frame, StreamFrameParser, encode_frame
from virtual_plc_server import VirtualPlcServer


@dataclass
class BenchmarkMetrics:
    total_valid_frames: int = 0
    total_attacks_sent: int = 0
    total_attacks_blocked: int = 0
    reconnect_count: int = 0
    latencies_ms: List[float] = field(default_factory=list)


async def read_one_frame(
    reader: asyncio.StreamReader,
    parser: StreamFrameParser,
    timeout: float = 2.0,
) -> Frame | None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            return None
        try:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
        except asyncio.TimeoutError:
            return None
        if not chunk:
            return None
        frames = parser.feed(chunk)
        if frames:
            return frames[0]


async def client_worker(
    worker_id: int,
    port: int,
    duration_sec: float,
    metrics: BenchmarkMetrics,
) -> None:
    end_time = time.perf_counter() + duration_sec
    seq = worker_id * 1000 + 1

    while time.perf_counter() < end_time:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        parser = StreamFrameParser()
        try:
            writer.write(encode_frame(Frame(CommandId.AUTH_HANDSHAKE, seq, b"OLC-LINE-TOKEN-2026")))
            await writer.drain()
            seq += 1
            auth_reply = await read_one_frame(reader, parser)
            if auth_reply is None or auth_reply.payload != b"AUTH=OK":
                raise RuntimeError("Auth handshake failed during soak benchmark")

            for step in range(25):
                if time.perf_counter() >= end_time:
                    break

                t0 = time.perf_counter()
                if step % 7 == 0:
                    # Inject command injection / soft-limit violation probe
                    metrics.total_attacks_sent += 1
                    evil_payload = b"AXIS=Z;POS=999.0;SPD=50.0" if (step % 2 == 0) else b"AXIS=X;POS=10;SPD=10|calc"
                    writer.write(encode_frame(Frame(CommandId.AXIS_MOVE, seq, evil_payload)))
                    await writer.drain()
                    seq += 1
                    reply = await read_one_frame(reader, parser)
                    if reply and reply.payload.startswith(b"ERR=REJECTED"):
                        metrics.total_attacks_blocked += 1
                else:
                    # Normal optical stage move or AOI trigger
                    if step % 2 == 0:
                        z_pos = round(random.uniform(10.0, 65.0), 2)
                        payload = f"AXIS=Z;POS={z_pos};SPD=25.0".encode("utf-8")
                        cmd = CommandId.AXIS_MOVE
                    else:
                        payload = b"CAM=AOI_TOP"
                        cmd = CommandId.TRIGGER_CAMERA
                    writer.write(encode_frame(Frame(cmd, seq, payload)))
                    await writer.drain()
                    seq += 1
                    reply = await read_one_frame(reader, parser)
                    if reply is not None:
                        metrics.total_valid_frames += 1
                        metrics.latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        finally:
            writer.close()
            await writer.wait_closed()
            metrics.reconnect_count += 1


async def run_benchmark(duration_sec: float, clients: int, report_path: str | None) -> None:
    tracemalloc.start()
    mem_before, _ = tracemalloc.get_traced_memory()

    server = VirtualPlcServer(host="127.0.0.1", port=0, fault_mode="normal")
    port = await server.start()
    metrics = BenchmarkMetrics()
    t_start = time.perf_counter()

    try:
        await asyncio.gather(*(client_worker(i, port, duration_sec, metrics) for i in range(1, clients + 1)))
    finally:
        await server.stop()

    elapsed = max(time.perf_counter() - t_start, 0.001)
    mem_after, mem_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    sorted_lat = sorted(metrics.latencies_ms) if metrics.latencies_ms else [0.0]
    p50 = statistics.median(sorted_lat)
    p99 = sorted_lat[min(len(sorted_lat) - 1, int(len(sorted_lat) * 0.99))]
    throughput = metrics.total_valid_frames / elapsed

    assert metrics.total_attacks_sent == metrics.total_attacks_blocked, (
        f"Security regression: sent {metrics.total_attacks_sent}, blocked {metrics.total_attacks_blocked}"
    )

    report = "\n".join(
        [
            "# Soak & Security Stress Benchmark Report",
            "",
            f"- **Duration**: `{elapsed:.2f} s`",
            f"- **Concurrent Clients**: `{clients}`",
            f"- **Valid Frames Processed**: `{metrics.total_valid_frames}` (`{throughput:.1f} frames/s`)",
            f"- **Reconnect Cycles Verified**: `{metrics.reconnect_count}`",
            f"- **Latency (p50 / p99)**: `{p50:.2f} ms` / `{p99:.2f} ms`",
            f"- **Security Attacks Injected / Blocked**: `{metrics.total_attacks_sent}` / `{metrics.total_attacks_blocked}` (100% blocked)",
            f"- **Python Traced Memory (Before -> After / Peak)**: `{mem_before / 1024:.1f} KB` -> `{mem_after / 1024:.1f} KB` (Peak `{mem_peak / 1024:.1f} KB`)",
            "",
            "**Result**: PASS (Zero crashes, 100% attack interception).",
            "",
        ]
    )

    print(report)
    if report_path:
        Path(report_path).write_text(report, encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description="Optical Line Soak & Security Stress Benchmark")
    ap.add_argument("--duration", type=float, default=3.0, help="Benchmark duration in seconds")
    ap.add_argument("--clients", type=int, default=6, help="Number of concurrent virtual clients")
    ap.add_argument("--report", type=str, default=None, help="Optional path to save Markdown report")
    args = ap.parse_args()
    asyncio.run(run_benchmark(args.duration, args.clients, args.report))


if __name__ == "__main__":
    main()
