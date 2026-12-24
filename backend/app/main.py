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
from app.reports.pdf_generator import generate_pdf_report
from app.scanners.cloud_scanner import CloudScanner
from app.scanners.web_scanner import WebScanner

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"

# Simulated lab state for built-in Demo Mode (no LocalStack/Docker required)
_demo_lab_state: dict[str, bool] = {"remediated": False}


def _build_demo_findings(
    webapp_url: str, bucket_name: str, role_name: str, remediated: bool
) -> tuple[list[Finding], list[Finding]]:
    """Generate realistic web and S3/IAM findings for Demo Mode."""
    base_url = webapp_url.rstrip("/")
    web_findings = [
        Finding(
            id="web-exposed-env",
            source="web",
            category="exposed_env",
            title="Exposed environment configuration at /.env",
            description="The web application serves /.env containing cloud storage references and credentials.",
            severity=SeverityLevel.CRITICAL,
            resource=f"{base_url}/.env",
            evidence=(
                f"BUCKET_URL=http://localhost:4566/{bucket_name}/backup-2026-12.tar.gz "
                "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=demo-secret-key"
            ),
            remediation="Remove /.env from web root and block access to dot-files.",
            metadata={"bucket_references": [bucket_name]},
        ),
        Finding(
            id="web-exposed-config",
            source="web",
            category="exposed_config",
            title="Exposed runtime configuration at /api/config",
            description="Unauthenticated /api/config endpoint leaks internal S3 backup bucket metadata.",
            severity=SeverityLevel.HIGH,
            resource=f"{base_url}/api/config",
            evidence=f"backup_url=http://localhost:4566/{bucket_name}/backup-2026-12.tar.gz",
            remediation="Require authentication on /api/config and omit internal bucket names.",
            metadata={"bucket_references": [bucket_name]},
        ),
        Finding(
            id="web-permissive-cors",
            source="web",
            category="permissive_cors",
            title="Wildcard CORS policy (Access-Control-Allow-Origin: *)",
            description="The application allows arbitrary origins to read responses.",
            severity=SeverityLevel.HIGH,
            resource=base_url,
            evidence="Access-Control-Allow-Origin: *",
            remediation="Restrict Access-Control-Allow-Origin to trusted origins.",
        ),
        Finding(
            id="web-missing-security-headers",
            source="web",
            category="missing_security_headers",
            title="Missing HTTP security headers",
            description="Response lacks Content-Security-Policy and X-Frame-Options headers.",
            severity=SeverityLevel.LOW,
            resource=base_url,
            evidence="Missing: Content-Security-Policy, X-Frame-Options",
            remediation="Add standard security headers at the reverse proxy or app middleware.",
        ),
    ]

    if remediated:
        return [], web_findings

    cloud_findings = [
        Finding(
            id=f"cloud-s3-public-acl-{bucket_name}",
            source="cloud",
            category="s3_public_acl",
            title=f"S3 bucket '{bucket_name}' has public ACL grants",
            description="The S3 bucket ACL grants read access to AllUsers (public).",
            severity=SeverityLevel.HIGH,
            resource=f"arn:aws:s3:::{bucket_name}",
            evidence="AllUsers (public):READ",
            remediation=f"Set bucket '{bucket_name}' ACL to private.",
            metadata={"bucket_name": bucket_name},
        ),
        Finding(
            id=f"cloud-s3-public-policy-{bucket_name}",
            source="cloud",
            category="s3_public_policy",
            title=f"S3 bucket '{bucket_name}' has public bucket policy",
            description="Bucket policy allows Principal '*' to perform s3:GetObject.",
            severity=SeverityLevel.CRITICAL,
            resource=f"arn:aws:s3:::{bucket_name}",
            evidence="Effect=Allow Principal=* Action=s3:GetObject",
            remediation=f"Delete public bucket policy on '{bucket_name}' and enable PublicAccessBlock.",
            metadata={"bucket_name": bucket_name},
        ),
        Finding(
            id=f"cloud-s3-no-pab-{bucket_name}",
            source="cloud",
            category="s3_public_access_block_disabled",
            title=f"S3 bucket '{bucket_name}' lacks PublicAccessBlock",
            description="PublicAccessBlock is not enabled on the S3 bucket.",
            severity=SeverityLevel.MEDIUM,
            resource=f"arn:aws:s3:::{bucket_name}",
            evidence="PublicAccessBlockConfiguration missing",
            remediation=f"Enable all four PublicAccessBlock settings on '{bucket_name}'.",
            metadata={"bucket_name": bucket_name},
        ),
        Finding(
            id=f"cloud-iam-wildcard-{role_name}-dev-backup-inline-policy",
            source="cloud",
            category="iam_wildcard_privilege",
            title=f"IAM role '{role_name}' has wildcard inline policy",
            description="Inline policy 'dev-backup-inline-policy' grants Action '*' on Resource '*'.",
            severity=SeverityLevel.HIGH,
            resource=f"arn:aws:iam::role/{role_name}",
            evidence="Policy=dev-backup-inline-policy Effect=Allow Action=* Resource=*",
            remediation=f"Remove wildcard inline policy from '{role_name}' and apply least-privilege permissions.",
            metadata={"role_name": role_name},
        ),
    ]
    return cloud_findings, web_findings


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
    if request.demo_mode:
        cloud_findings, web_findings = _build_demo_findings(
            webapp_url=request.webapp_url,
            bucket_name=request.bucket_name,
            role_name=request.role_name,
            remediated=_demo_lab_state["remediated"],
        )
    else:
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
        "demo_mode": request.demo_mode,
        "role_name": request.role_name,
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


@app.get("/api/scans/{scan_id}/report.pdf")
def download_scan_pdf_report(scan_id: str, db: Session = Depends(get_db)) -> Response:
    """Download an executive-ready PDF audit report for a scan."""
    record = db.query(ScanRecord).filter(ScanRecord.scan_id == scan_id).first()
    if record is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")

    payload = json.loads(record.summary_json)
    findings = [Finding.model_validate(item) for item in payload.get("findings", [])]
    attack_chains = [
        AttackChain.model_validate(item) for item in payload.get("attack_chains", [])
    ]
    cloud_findings = [f for f in findings if f.source == "cloud"]
    web_findings = [f for f in findings if f.source == "web"]

    prev_record = (
        db.query(ScanRecord)
        .filter(ScanRecord.id < record.id)
        .order_by(ScanRecord.id.desc())
        .first()
    )
    score_delta = (
        round(record.risk_score - prev_record.risk_score, 2)
        if prev_record is not None
        else None
    )

    pdf_bytes = generate_pdf_report(
        scan_id=record.scan_id,
        created_at=record.created_at,
        webapp_url=record.webapp_url,
        bucket_name=record.bucket_name,
        role_name=payload.get("role_name", settings.default_role_name),
        demo_mode=bool(payload.get("demo_mode", False)),
        risk_score=record.risk_score,
        severity=SeverityLevel(record.severity),
        cloud_findings=cloud_findings,
        web_findings=web_findings,
        attack_chains=attack_chains,
        score_delta=score_delta,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="clouddrift-audit-{scan_id}.pdf"'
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
            "demo_mode": request.demo_mode,
            "bucket_name": request.bucket_name,
            "role_name": request.role_name,
            "planned_actions": [
                f"Set S3 bucket '{request.bucket_name}' ACL to private",
                f"Delete public bucket policy on '{request.bucket_name}'",
                f"Enable PublicAccessBlock on '{request.bucket_name}'",
                f"Remove wildcard inline policies from IAM role '{request.role_name}'",
            ],
        }

    if request.demo_mode:
        _demo_lab_state["remediated"] = True
        return {
            "dry_run": False,
            "demo_mode": True,
            "bucket_name": request.bucket_name,
            "role_name": request.role_name,
            "actions_taken": [
                f"[Demo] Set bucket '{request.bucket_name}' ACL to private",
                f"[Demo] Deleted bucket policy on '{request.bucket_name}'",
                f"[Demo] Enabled PublicAccessBlock on '{request.bucket_name}'",
                f"[Demo] Deleted wildcard inline policy 'dev-backup-inline-policy' from '{request.role_name}'",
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
