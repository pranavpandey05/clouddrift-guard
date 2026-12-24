# CloudDrift Guard

Web-to-cloud security posture correlator that scans web applications and AWS/LocalStack resources, links exposed web artifacts to cloud misconfigurations into multi-step `AttackChain` paths, scores risk monotonically (`0–100`), and tracks before/after remediation deltas.

## Architecture

- **`lab/`**: LocalStack (`s3,iam` on `:4566`), vulnerable FastAPI `sample_webapp` (`:8001`), and `seed_misconfigs.py` (`--remediate` supported).
- **`backend/`**: FastAPI + SQLAlchemy 2.0 (SQLite) + Pydantic v2 (`CloudScanner`, `WebScanner`, `correlator`, `scorer`, Markdown `generator`).
- **`frontend/`**: Minimalist dark single-page dashboard served at `/` with static assets at `/static`.
- **`tests/` & `scripts/`**: Unit tests (`test_correlator.py`) and scan latency benchmark (`benchmark_scan.py`).

## Quickstart

### 1. Start the Lab Environment

```bash
cd lab
docker compose up -d
```

Seed the intentional S3 and IAM misconfigurations in LocalStack:

```bash
python lab/seed_misconfigs.py
```

### 2. Install & Run the Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Open the dashboard at `http://localhost:8000/`.

## Before / After Remediation Workflow

1. **Baseline Scan**: Click **Run Scan** in the UI (or `POST /api/scan`) to detect exposed `/.env`, `/debug`, `/api/config`, permissive CORS, missing headers, public S3 ACL/policy, and wildcard IAM permissions. Both attack chains (`chain-web-config-to-public-s3` and `chain-web-exposure-to-iam-escalation`) are correlated.
2. **Remediate Cloud Lab**: Click **Remediate Cloud Lab** (`POST /api/remediate`, optionally with **Dry Run** checked) or run `python lab/seed_misconfigs.py --remediate`.
3. **Post-Remediation Scan**: Click **Run Scan** again.
4. **Compare Scans**: Click **Compare Latest Two** (or select two scans in **Scan History**) to view the risk score delta, resolved findings, and broken attack chains via `GET /api/scans/compare`.
5. **Export Report**: Click **Download Report** to save the Markdown report (`/api/scans/{scan_id}/report.md`).

## Tests & Benchmark

Run unit tests:

```bash
pytest tests/test_correlator.py -v
```

Run scan latency benchmark (30 timed runs after 1 warm-up):

```bash
# In-process TestClient fallback
python scripts/benchmark_scan.py

# Or against a running backend
python scripts/benchmark_scan.py --url http://localhost:8000
```

## Local Lab & Docker Notes

- **Windows host baseline**: `docker` was not installed on the test Windows host, so LocalStack and `sample_webapp` were not started there. Instead, offline verification used the `artifacts/` baseline (null-cloud scan score `57.63` and the in-process `TestClient` benchmark via `python scripts/benchmark_scan.py`) along with mocked `pytest` coverage in `tests/test_correlator.py`.
- **Running the full LocalStack lab once Docker Desktop is installed**:
  1. Install and start **Docker Desktop** (ensure `docker compose` is available in your shell).
  2. Start LocalStack (`s3,iam` on `:4566`) and `sample_webapp` (`:8001`):
     ```bash
     docker compose -f lab/docker-compose.yml up -d
     ```
  3. Seed the intentional S3 and IAM misconfigurations:
     ```bash
     python lab/seed_misconfigs.py
     ```
  4. Start the backend (`uvicorn app.main:app --reload --port 8000` from `backend/`) and open `http://localhost:8000/`.

## Live Web App Deployment (Render)

CloudDrift Guard can be deployed as a single Python web service on Render using [`deploy/render.yaml`](deploy/render.yaml):

- **Service root**: `backend/`
- **Build command**: `pip install -r requirements.txt`
- **Start command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`

The FastAPI backend serves the dashboard at `/` and static assets at `/static`. On non-localhost domains, **Demo Mode (Simulated Cloud Lab)** is automatically enabled in the UI (`demo_mode=True`) so visitors can run the full scan -> dry-run/remediate -> re-scan -> compare workflow without LocalStack or Docker.

1. Push the repository to GitHub.
2. In the Render dashboard, select **New +** -> **Blueprint** (or **Web Service**) and connect the repository using `deploy/render.yaml`.

## API Summary

| Method | Endpoint | Description |
| --- | --- | --- |
| `POST` | `/api/scan` | Run cloud + web scanners, correlate chains, score, persist, and return `ScanResponse` |
| `GET` | `/api/scans` | List recent scan summaries ordered by `created_at` descending |
| `GET` | `/api/scans/{scan_id}` | Retrieve full `ScanResponse` for a scan ID |
| `GET` | `/api/scans/compare?base_id=...&target_id=...` | Compare two scans and return `ScanDeltaResponse` |
| `POST` | `/api/remediate` | Remediate LocalStack S3 public access and wildcard IAM inline policies |
| `GET` | `/api/scans/{scan_id}/report.md` | Download the generated Markdown security report |
