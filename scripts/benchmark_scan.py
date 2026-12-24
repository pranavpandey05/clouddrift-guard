"""Benchmark POST /api/scan latency (median and P95 in milliseconds)."""

import argparse
import statistics
import sys
import time
from pathlib import Path
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round((pct / 100.0) * (len(sorted_values) - 1))))
    return sorted_values[idx]


def run_benchmark(
    runs: int,
    url: str | None,
    webapp_url: str,
    bucket_name: str,
    role_name: str,
) -> list[float]:
    payload = {
        "webapp_url": webapp_url,
        "bucket_name": bucket_name,
        "role_name": role_name,
    }
    latencies_ms: list[float] = []

    if url:
        endpoint = f"{url.rstrip('/')}/api/scan"
        with httpx.Client(timeout=30.0) as client:
            # 1 discarded warm-up
            resp = client.post(endpoint, json=payload)
            resp.raise_for_status()
            for _ in range(runs):
                t0 = time.perf_counter()
                resp = client.post(endpoint, json=payload)
                resp.raise_for_status()
                latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        return latencies_ms

    # In-process TestClient fallback (with mocked scanners if live lab isn't targeted)
    from fastapi.testclient import TestClient
    from app.main import app
    from app.models import Finding, SeverityLevel

    sample_cloud = [
        Finding(
            id="cloud-s3-public-policy-company-backups-dev",
            source="cloud",
            category="s3_public_policy",
            title="Public bucket policy",
            description="Sample",
            severity=SeverityLevel.CRITICAL,
            resource=f"arn:aws:s3:::{bucket_name}",
            evidence="Principal '*'",
            remediation="Delete policy",
            metadata={"bucket_name": bucket_name},
        )
    ]
    sample_web = [
        Finding(
            id="web-exposed-config",
            source="web",
            category="exposed_config",
            title="Exposed /api/config",
            description="Sample",
            severity=SeverityLevel.HIGH,
            resource=f"{webapp_url}/api/config",
            evidence="backup_url exposed",
            remediation="Restrict endpoint",
            metadata={"bucket_references": [bucket_name]},
        )
    ]

    with (
        patch("app.main.CloudScanner.scan", return_value=sample_cloud),
        patch("app.main.WebScanner.scan", return_value=sample_web),
        TestClient(app) as client,
    ):
        # 1 discarded warm-up
        resp = client.post("/api/scan", json=payload)
        resp.raise_for_status()
        for _ in range(runs):
            t0 = time.perf_counter()
            resp = client.post("/api/scan", json=payload)
            resp.raise_for_status()
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    return latencies_ms


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark CloudDrift Guard scan latency.")
    parser.add_argument("--runs", type=int, default=30, help="Number of timed scans (default: 30)")
    parser.add_argument("--url", type=str, default=None, help="Live backend base URL (e.g. http://localhost:8000)")
    parser.add_argument("--webapp-url", type=str, default="http://localhost:8001")
    parser.add_argument("--bucket-name", type=str, default="company-backups-dev")
    parser.add_argument("--role-name", type=str, default="dev-backup-role")
    args = parser.parse_args()

    latencies = run_benchmark(
        runs=args.runs,
        url=args.url,
        webapp_url=args.webapp_url,
        bucket_name=args.bucket_name,
        role_name=args.role_name,
    )
    latencies.sort()
    median_ms = statistics.median(latencies)
    p95_ms = _percentile(latencies, 95.0)
    mode = f"live ({args.url})" if args.url else "in-process TestClient (mocked scanners)"

    print(f"Benchmark mode : {mode}")
    print(f"Timed runs     : {len(latencies)} (after 1 warm-up)")
    print(f"Median latency : {median_ms:.2f} ms")
    print(f"P95 latency    : {p95_ms:.2f} ms")


if __name__ == "__main__":
    main()
