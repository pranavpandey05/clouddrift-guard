"""FastAPI entrypoint for CloudDrift Guard."""

import json
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, ScanRecord, engine, get_db
from app.engine.correlator import correlate
from app.engine.scorer import build_playbook, compute_delta, score_findings
from app.models import (
    AttackChain,
    Finding,
    RemediateRequest,
    ScanDeltaResponse,
    ScanRequest,
    ScanResponse,
    SeverityLevel,
)
from app.reports.generator import generate_markdown_report
from app.scanners.cloud_scanner import CloudScanner
from app.scanners.web_scanner import WebScanner

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database tables on startup."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title=settings.app_name, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_frontend():
    """Serve the single-page dashboard."""
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend index.html not found")
    return FileResponse(str(index_path))


def _record_to_scan_response(record: ScanRecord) -> ScanResponse:
    payload = json.loads(record.summary_json)
    findings = [Finding.model_validate(item) for item in payload.get("findings", [])]
    attack_chains = [
        AttackChain.model_validate(item) for item in payload.get("attack_chains", [])
    ]
    return ScanResponse(
        scan_id=record.scan_id,
        created_at=record.created_at,
        webapp_url=record.webapp_url,
        bucket_name=record.bucket_name,
        risk_score=record.risk_score,
        severity=SeverityLevel(record.severity),
        findings=findings,
        attack_chains=attack_chains,
        report_markdown=record.report_markdown,
    )


@app.post("/api/scan", response_model=ScanResponse)
def run_scan(request: ScanRequest, db: Session = Depends(get_db)) -> ScanResponse:
    """Execute cloud + web scans, correlate attack chains, score, and persist."""
    cloud_scanner = CloudScanner()
    web_scanner = WebScanner()

    cloud_findings = cloud_scanner.scan(request.bucket_name, request.role_name)
    try:
        web_findings = web_scanner.scan(request.webapp_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    all_findings = cloud_findings + web_findings
    attack_chains = correlate(cloud_findings, web_findings)
    risk_score, severity = score_findings(all_findings, attack_chains)
    playbook = build_playbook(cloud_findings, web_findings, attack_chains)

    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
    created_at = datetime.now(timezone.utc)
    report_markdown = generate_markdown_report(
        scan_id=scan_id,
        created_at=created_at,
        webapp_url=request.webapp_url,
        bucket_name=request.bucket_name,
        risk_score=risk_score,
        severity=severity,
        cloud_findings=cloud_findings,
        web_findings=web_findings,
        attack_chains=attack_chains,
        playbook=playbook,
    )

    summary_payload = {
        "findings": [f.model_dump(mode="json") for f in all_findings],
        "attack_chains": [c.model_dump(mode="json") for c in attack_chains],
    }

    record = ScanRecord(
        scan_id=scan_id,
        created_at=created_at,
        webapp_url=request.webapp_url,
        bucket_name=request.bucket_name,
        risk_score=risk_score,
        severity=severity.value,
        summary_json=json.dumps(summary_payload),
        report_markdown=report_markdown,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return _record_to_scan_response(record)


@app.get("/api/scans")
def list_scans(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return recent scan summaries ordered by created_at descending."""
    records = (
        db.query(ScanRecord)
        .order_by(ScanRecord.created_at.desc(), ScanRecord.id.desc())
        .limit(limit)
        .all()
    )
    summaries: list[dict[str, Any]] = []
    for rec in records:
        payload = json.loads(rec.summary_json)
        summaries.append(
            {
                "scan_id": rec.scan_id,
                "created_at": rec.created_at.isoformat(),
                "webapp_url": rec.webapp_url,
                "bucket_name": rec.bucket_name,
                "risk_score": rec.risk_score,
                "severity": rec.severity,
                "finding_count": len(payload.get("findings", [])),
                "attack_chain_count": len(payload.get("attack_chains", [])),
            }
        )
    return summaries


@app.get("/api/scans/compare", response_model=ScanDeltaResponse)
def compare_scans(
    base_id: str = Query(..., description="Baseline scan_id"),
    target_id: str = Query(..., description="Target scan_id"),
    db: Session = Depends(get_db),
) -> ScanDeltaResponse:
    """Compare two persisted scans and return score delta and finding/chain diffs."""
    base_record = db.query(ScanRecord).filter(ScanRecord.scan_id == base_id).first()
    if base_record is None:
        raise HTTPException(status_code=404, detail=f"Baseline scan '{base_id}' not found")

    target_record = db.query(ScanRecord).filter(ScanRecord.scan_id == target_id).first()
    if target_record is None:
        raise HTTPException(status_code=404, detail=f"Target scan '{target_id}' not found")

    base_scan = _record_to_scan_response(base_record)
    target_scan = _record_to_scan_response(target_record)
    return compute_delta(base_scan, target_scan)


@app.get("/api/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanResponse:
    """Return full ScanResponse for a persisted scan_id."""
    record = db.query(ScanRecord).filter(ScanRecord.scan_id == scan_id).first()
    if record is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return _record_to_scan_response(record)


@app.get("/api/scans/{scan_id}/report.md")
def download_scan_report(scan_id: str, db: Session = Depends(get_db)) -> Response:
    """Download the Markdown security report for a scan."""
    record = db.query(ScanRecord).filter(ScanRecord.scan_id == scan_id).first()
    if record is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return Response(
        content=record.report_markdown,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="clouddrift-report-{scan_id}.md"'
        },
    )


def _has_wildcard_statement(doc: dict[str, Any]) -> bool:
    statements = doc.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if not isinstance(actions, list):
            actions = [actions]
        resources = stmt.get("Resource", [])
        if not isinstance(resources, list):
            resources = [resources]
        has_wild_action = any(a == "*" or str(a).endswith(":*") for a in actions)
        has_wild_resource = any(r == "*" for r in resources)
        if has_wild_action and has_wild_resource:
            return True
    return False


@app.post("/api/remediate")
def remediate_lab(request: RemediateRequest) -> dict[str, Any]:
    """Remediate S3 public exposure and clear wildcard inline IAM role policies."""
    actions_taken: list[str] = []
    if request.dry_run:
        return {
            "dry_run": True,
            "bucket_name": request.bucket_name,
            "role_name": request.role_name,
            "planned_actions": [
                f"Set S3 bucket '{request.bucket_name}' ACL to private",
                f"Delete public bucket policy on '{request.bucket_name}'",
                f"Enable PublicAccessBlock on '{request.bucket_name}'",
                f"Remove wildcard inline policies from IAM role '{request.role_name}'",
            ],
        }

    client_kwargs: dict[str, Any] = {"region_name": settings.aws_default_region}
    if settings.localstack_endpoint:
        client_kwargs["endpoint_url"] = settings.localstack_endpoint
        client_kwargs["aws_access_key_id"] = os.getenv("AWS_ACCESS_KEY_ID", "test")
        client_kwargs["aws_secret_access_key"] = os.getenv(
            "AWS_SECRET_ACCESS_KEY", "test"
        )

    s3 = boto3.client("s3", **client_kwargs)
    iam = boto3.client("iam", **client_kwargs)

    # S3 remediation
    try:
        s3.put_bucket_acl(Bucket=request.bucket_name, ACL="private")
        actions_taken.append(f"Set bucket '{request.bucket_name}' ACL to private")
    except (ClientError, BotoCoreError) as exc:
        actions_taken.append(f"Bucket ACL update skipped: {exc}")

    try:
        s3.delete_bucket_policy(Bucket=request.bucket_name)
        actions_taken.append(f"Deleted bucket policy on '{request.bucket_name}'")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchBucketPolicy":
            actions_taken.append(f"No bucket policy present on '{request.bucket_name}'")
        else:
            actions_taken.append(f"Bucket policy delete skipped: {exc}")
    except BotoCoreError as exc:
        actions_taken.append(f"Bucket policy delete skipped: {exc}")

    try:
        s3.put_public_access_block(
            Bucket=request.bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        actions_taken.append(f"Enabled PublicAccessBlock on '{request.bucket_name}'")
    except (ClientError, BotoCoreError) as exc:
        actions_taken.append(f"PublicAccessBlock update skipped: {exc}")

    # IAM remediation: remove wildcard inline policies on the role
    try:
        inline_resp = iam.list_role_policies(RoleName=request.role_name)
        for policy_name in inline_resp.get("PolicyNames", []):
            pol = iam.get_role_policy(
                RoleName=request.role_name, PolicyName=policy_name
            )
            doc = pol.get("PolicyDocument", {})
            if isinstance(doc, str):
                doc = json.loads(doc)
            if _has_wildcard_statement(doc):
                iam.delete_role_policy(
                    RoleName=request.role_name, PolicyName=policy_name
                )
                actions_taken.append(
                    f"Deleted wildcard inline policy '{policy_name}' from '{request.role_name}'"
                )
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchEntity":
            actions_taken.append(f"IAM role '{request.role_name}' not found")
        else:
            actions_taken.append(f"IAM remediation error: {exc}")
    except (BotoCoreError, json.JSONDecodeError) as exc:
        actions_taken.append(f"IAM remediation error: {exc}")

    return {
        "dry_run": False,
        "bucket_name": request.bucket_name,
        "role_name": request.role_name,
        "actions_taken": actions_taken,
    }
