"""
PhishGuard-AI — Live Terminal Demo: Latency and Throughput.
============================================================

Runs the real analysis endpoint (POST /api/v1/analyze) in-process with the
real fine-tuned BERT model, the same way ``evaluation/evaluate_pipeline.py``
measured the Chapter 5 latency figures, and prints:

1. Latency per path (min, p50, p95, max in ms) over the 120-page Malaysian
   benchmark, one request at a time:
     - fast path : trusted domains (whitelist, BERT skipped)
     - BERT path : every other page (full model inference)
2. Throughput: many concurrent requests, then total requests, elapsed time,
   requests per second and latency under load.

Uses a fresh in-memory SQLite database, so phishguard.db is never touched.
Nothing is written to disk. By default the live certificate check (a network
TLS connection added after the Chapter 5 measurement) is switched off, so the
numbers are CPU-only like Table 5.15; ``--network`` switches it back on.

Run from the repository root:
    venv\\Scripts\\python.exe scripts\\demo_throughput_latency.py
    venv\\Scripts\\python.exe scripts\\demo_throughput_latency.py --requests 300 --concurrency 50
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Set before the app is imported: lift the per-IP rate limit (all demo requests
# share one client) and point any stray database path at a throw-away file.
os.environ["PHISHGUARD_RATE_LIMIT"] = "1000000/minute"
os.environ.setdefault("PHISHGUARD_DB_PATH", str(Path(tempfile.gettempdir()) / "phishguard_demo_unused.db"))

import aiosqlite  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402

DATASET = ROOT / "evaluation" / "datasets" / "malaysia_eval_v1.jsonl"


def pct(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, min(len(ordered) - 1, round(p / 100 * (len(ordered) - 1))))]


def row(name: str, values: list[float]) -> str:
    if not values:
        return f"  {name:<34}{'-':>8}"
    return (f"  {name:<34}{len(values):>5}{min(values):>9.1f}{pct(values, 50):>9.1f}"
            f"{pct(values, 95):>9.1f}{max(values):>9.1f}")


HEAD = f"  {'Path':<34}{'n':>5}{'min':>9}{'p50':>9}{'p95':>9}{'max':>9}"


async def main(n_requests: int, concurrency: int, network: bool) -> None:
    from core.config import API_SECRET_TOKEN, APP_VERSION
    from database.init_db import apply_schema
    from main import app
    from services.mule_scanner import MuleScanner
    from services.nlp_engine import SemanticEngine

    logging.disable(logging.WARNING)  # keep the terminal clean: hide per-request log lines
    samples = [json.loads(line) for line in DATASET.read_text(encoding="utf-8").splitlines() if line.strip()]
    print("=" * 78)
    print(f" PhishGuard-AI v{APP_VERSION}  |  Live latency and throughput test (CPU, in-process)")
    print("=" * 78)

    t0 = time.perf_counter()
    print(" Loading the fine-tuned BERT model (real weights) ...", end=" ", flush=True)
    engine = SemanticEngine()
    engine.warm_up()
    print(f"done in {time.perf_counter() - t0:.1f} s")

    db = await aiosqlite.connect(":memory:")  # fresh database, phishguard.db untouched
    await apply_schema(db)
    app.state.db = db
    app.state.semantic_engine = engine
    app.state.mule_scanner = MuleScanner()
    app.state.cache = None          # no result cache: every request is analysed in full
    app.state.visual_detector = None

    if not network:
        # Same conditions as the Chapter 5 measurement (Table 5.15): CPU work only, no network.
        # The live certificate check (opens a TLS connection, 2 s limit) is replaced by "no error found".
        import services.analysis_pipeline as pipeline

        async def _no_network_cert_check(host: str, port: int) -> None:
            return None

        pipeline.check_certificate = _no_network_cert_check
        print(" Network certificate check: OFF (CPU only, as in Table 5.15; add --network to include it)")
    else:
        print(" Network certificate check: ON (suspicious HTTPS pages open a live TLS connection, 2 s limit)")

    headers = {"Authorization": f"Bearer {API_SECRET_TOKEN}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://demo", timeout=120) as client:

        async def call(sample: dict) -> tuple[float, float, bool]:
            started = time.perf_counter()
            resp = await client.post("/api/v1/analyze", json={"url": sample["url"], "dom_content": sample["html"]},
                                     headers=headers)
            wall = (time.perf_counter() - started) * 1000
            resp.raise_for_status()
            data = resp.json()
            return data["processing_time_ms"], wall, bool(data.get("is_whitelisted"))

        for s in samples[:3]:                       # warm-up, not counted
            await call(s)

        # ── 1. Latency: one request at a time over the 120-page benchmark
        print(f"\n [1] LATENCY  ({len(samples)} benchmark pages, one request at a time; milliseconds)")
        fast, bert = [], []
        for s in samples:
            server_ms, _, whitelisted = await call(s)
            (fast if whitelisted else bert).append(server_ms)
        print(HEAD)
        print(row("Fast path (trusted domain)", fast))
        print(row("BERT path (full model inference)", bert))
        print(row("All requests", fast + bert))
        print("  Target: under 400 ms (Objective 3)")

        # ── 2. Throughput: concurrent requests
        print(f"\n [2] THROUGHPUT  ({n_requests} requests, {concurrency} at the same time)")
        gate = asyncio.Semaphore(concurrency)

        async def limited(i: int):
            async with gate:
                return await call(samples[i % len(samples)])

        started = time.perf_counter()
        results = await asyncio.gather(*(limited(i) for i in range(n_requests)), return_exceptions=True)
        elapsed = time.perf_counter() - started
        ok = [r for r in results if not isinstance(r, BaseException)]
        walls = [r[1] for r in ok]
        print(f"  Total requests      : {n_requests}")
        print(f"  Successful (HTTP 200): {len(ok)}   Errors: {n_requests - len(ok)}")
        print(f"  Elapsed time        : {elapsed:.2f} s")
        print(f"  Throughput          : {len(ok) / elapsed:.1f} requests per second")
        if walls:
            print(f"  Latency under load  : p50 {pct(walls, 50):.0f} ms, p95 {pct(walls, 95):.0f} ms, "
                  f"mean {statistics.mean(walls):.0f} ms (includes queueing)")

    await db.close()
    engine.shutdown()
    print("\n Done. In-memory database discarded; phishguard.db was not used.")
    print("=" * 78)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="PhishGuard-AI live latency and throughput demo")
    ap.add_argument("--requests", type=int, default=200, help="requests in the throughput test (default 200)")
    ap.add_argument("--concurrency", type=int, default=20, help="requests in flight at once (default 20)")
    ap.add_argument("--network", action="store_true",
                    help="include the live certificate check (real TLS connections; slower and network-dependent)")
    args = ap.parse_args()
    asyncio.run(main(args.requests, args.concurrency, args.network))
