# Benchmarking

SENTINEL is a local lab, not a high-volume SIEM. The figures below are a sanity check that the
ingestion and detection pipeline keeps up with demo-scale data on an ordinary laptop. They are not
a capacity guarantee.

## What is measured

`scripts/benchmark_pipeline.py` times the same code path that imports and replays use:
- normalisation
- secret redaction
- fingerprint deduplication
- rule evaluation
- correlation into incidents
- every database write

The script:
1. Resets the disposable `sentinel_test` database. It refuses to run against any other database.
2. Generates the `full-demo` synthetic scenario for seeds 1 to N.
3. Pushes the events through `process_batch` in batches of 500.
4. Prints wall-clock time and a JSON summary.

The timer covers processing only. Event generation and database migration happen before it
starts. HTTP parsing, the upload endpoint and the live stream are not part of the measurement.

## Running it

Start the database (`docker compose up -d db`) and make sure `.env` contains `TEST_DATABASE_URL`
and `TEST_MIGRATION_DATABASE_URL`, then run:

```powershell
.venv\Scripts\python scripts/benchmark_pipeline.py --seeds 25
```

## Results

Measured on 2026-12-01 at commit `fix(detector): break timestamp ties by content fingerprint`.

**Machine:**

| Component | Detail |
|---|---|
| CPU | 13th Gen Intel Core i5-1335U (10 cores, 12 threads) |
| Memory | 8 GB |
| Operating system | Windows 11 (10.0.26200) |
| Python | 3.14.6, SQLAlchemy 2.0.58, psycopg 3.3.9 |
| Database | PostgreSQL 16 (`postgres:16-alpine`) in Docker Desktop on the same machine |

**Workload:** `full-demo` × 25 seeds, which is 9,912 events in 20 batches.

| Run | Seconds | Events/s | Detections | Incidents |
|---|---|---|---|---|
| 1 (cold) | 16.28 | 609 | 65 | 6 |
| 2 | 11.98 | 827 | 65 | 6 |
| 3 | 11.97 | 828 | 65 | 6 |
| 4 | 11.23 | 883 | 65 | 6 |

Throughput after warm-up was roughly **830–880 events per second**. Every run accepted all 9,912
events, with no duplicates or rejections.

## Caveats

- These are four runs on one laptop running other software, so treat them as indicative only.
  Expect different numbers on other hardware, and with the database on another host.
- The synthetic scenario is small and bursty, so most of the time goes on per-batch database work.
  Production telemetry would have a different mix of event types, keys and rule hits.
- The import API adds request parsing and upload limits on top of this path (25 MB per file and
  10 imports per minute by default). End-to-end import throughput has not been measured.

## Determinism

The detection and incident counts must be identical for identical input. Benchmarking first
exposed a case where they were not: overlapping seeds produce events with the same actor and the
same timestamp, and rules broke such ties by random event ID. Rules now break ties by the
content fingerprint, and `tests/unit/test_rules.py` covers it. Since that fix, the count has been
65 detections in every repeated 25-seed run.
