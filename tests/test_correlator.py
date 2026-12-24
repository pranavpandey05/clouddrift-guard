"""Unit tests for attack correlation, scoring monotonicity, delta computation, and redaction."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app import main as app_main
from app.database import Base, get_db
from app.engine.correlator import correlate
from app.engine.scorer import compute_delta, score_findings
from app.main import app
from app.models import AttackChain, Finding, ScanResponse, SeverityLevel
from app.scanners.web_scanner import WebScanner


def _make_web_finding(
    finding_id: str,
    category: str,
    severity: SeverityLevel = SeverityLevel.HIGH,
    evidence: str = "sample evidence",
    bucket_references: list[str] | None = None,
) -> Finding:
    metadata = {}
    if bucket_references is not None:
        metadata["bucket_references"] = bucket_references
    return Finding(
        id=finding_id,
        source="web",
        category=category,
        title=f"Web finding {finding_id}",
        description="Test web finding",
        severity=severity,
        resource=f"http://localhost:8001/{category}",
        evidence=evidence,
        remediation="Fix web exposure",
        metadata=metadata,
    )


def _make_cloud_finding(
    finding_id: str,
    category: str,
    severity: SeverityLevel = SeverityLevel.HIGH,
    bucket_name: str | None = None,
    role_name: str | None = None,
) -> Finding:
    metadata = {}
    resource = "arn:aws:s3:::unknown"
    if bucket_name is not None:
        metadata["bucket_name"] = bucket_name
        resource = f"arn:aws:s3:::{bucket_name}"
    if role_name is not None:
        metadata["role_name"] = role_name
        resource = f"arn:aws:iam::role/{role_name}"
    return Finding(
        id=finding_id,
        source="cloud",
        category=category,
        title=f"Cloud finding {finding_id}",
        description="Test cloud finding",
        severity=severity,
        resource=resource,
        evidence="sample cloud evidence",
        remediation="Fix cloud misconfiguration",
        metadata=metadata,
    )


def test_web_config_to_public_s3_correlation():
    web_findings = [
        _make_web_finding(
            "web-exposed-config",
            "exposed_config",
            bucket_references=["company-backups-dev"],
        )
    ]
    cloud_findings = [
        _make_cloud_finding(
            "cloud-s3-public-policy-company-backups-dev",
            "s3_public_policy",
            severity=SeverityLevel.CRITICAL,
            bucket_name="company-backups-dev",
        )
    ]

    chains = correlate(cloud_findings, web_findings)
    chain_ids = [c.id for c in chains]
    assert "chain-web-config-to-public-s3" in chain_ids

    # Mismatched bucket name must NOT trigger speculative correlation
    mismatched_cloud = [
        _make_cloud_finding(
            "cloud-s3-public-policy-other-bucket",
            "s3_public_policy",
            severity=SeverityLevel.CRITICAL,
            bucket_name="other-bucket",
        )
    ]
    assert correlate(mismatched_cloud, web_findings) == []


def test_web_exposure_to_iam_escalation_correlation():
    web_findings = [
        _make_web_finding(
            "web-exposed-env",
            "exposed_env",
            severity=SeverityLevel.CRITICAL,
            evidence="BUCKET_URL=http://localhost:4566/company-backups-dev/backup.tar.gz",
        ),
        _make_web_finding(
            "web-permissive-cors",
            "permissive_cors",
            severity=SeverityLevel.HIGH,
        ),
    ]
    cloud_findings = [
        _make_cloud_finding(
            "cloud-iam-wildcard-dev-backup-role-dev-backup-inline-policy",
            "iam_wildcard_privilege",
            severity=SeverityLevel.HIGH,
            role_name="dev-backup-role",
        )
    ]

    chains = correlate(cloud_findings, web_findings)
    chain_ids = [c.id for c in chains]
    assert "chain-web-exposure-to-iam-escalation" in chain_ids


def test_empty_findings_yield_zero_score_and_no_chains():
    chains = correlate([], [])
    assert chains == []
    score, severity = score_findings([], chains)
    assert score == 0.0
    assert severity == SeverityLevel.INFO


def test_score_monotonicity_and_order_independence():
    f1 = _make_web_finding("w1", "exposed_config", SeverityLevel.HIGH)
    f2 = _make_cloud_finding(
        "c1", "s3_public_acl", SeverityLevel.HIGH, bucket_name="company-backups-dev"
    )
    f3 = _make_cloud_finding(
        "c2", "s3_public_policy", SeverityLevel.CRITICAL, bucket_name="company-backups-dev"
    )
    chain = AttackChain(
        id="chain-web-config-to-public-s3",
        title="Test Chain",
        description="Test",
        severity=SeverityLevel.CRITICAL,
        confidence=0.95,
        base_score_boost=20.0,
        steps=["step1"],
        related_finding_ids=["w1", "c1"],
    )

    s1, _ = score_findings([f1], [])
    s2, _ = score_findings([f1, f2], [])
    s3, _ = score_findings([f1, f2, f3], [])
    s4, _ = score_findings([f1, f2, f3], [chain])

    assert 0.0 <= s1 <= s2 <= s3 <= s4 <= 100.0

    # Order independence
    s_rev, _ = score_findings([f3, f2, f1], [chain])
    assert s_rev == s4


def test_compute_delta_before_after_remediation():
    wf = _make_web_finding(
        "web-exposed-config",
        "exposed_config",
        bucket_references=["company-backups-dev"],
    )
    cf = _make_cloud_finding(
        "cloud-s3-public-policy-company-backups-dev",
        "s3_public_policy",
        severity=SeverityLevel.CRITICAL,
        bucket_name="company-backups-dev",
    )

    before_chains = correlate([cf], [wf])
    before_score, before_sev = score_findings([cf, wf], before_chains)
    before_scan = ScanResponse(
        scan_id="scan-before",
        created_at=datetime.now(timezone.utc),
        webapp_url="http://localhost:8001",
        bucket_name="company-backups-dev",
        risk_score=before_score,
        severity=before_sev,
        findings=[cf, wf],
        attack_chains=before_chains,
    )

    after_chains = correlate([], [wf])
    after_score, after_sev = score_findings([wf], after_chains)
    after_scan = ScanResponse(
        scan_id="scan-after",
        created_at=datetime.now(timezone.utc),
        webapp_url="http://localhost:8001",
        bucket_name="company-backups-dev",
        risk_score=after_score,
        severity=after_sev,
        findings=[wf],
        attack_chains=after_chains,
    )

    delta = compute_delta(before_scan, after_scan)
    assert delta.risk_score_delta < 0
    assert [f.id for f in delta.resolved_findings] == [cf.id]
    assert delta.new_findings == []
    assert [c.id for c in delta.resolved_attack_chains] == [
        "chain-web-config-to-public-s3"
    ]


def test_web_scanner_secret_redaction():
    raw_secret = "super-secret-value-123"
    raw_access_key = "AKIAIOSFODNN7EXAMPLE"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                200,
                json={"status": "ok"},
                headers={"Access-Control-Allow-Origin": "*"},
            )
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                text=(
                    f"BUCKET_URL=http://localhost:4566/company-backups-dev/backup.tar.gz\n"
                    f"AWS_ACCESS_KEY_ID={raw_access_key}\n"
                    f"AWS_SECRET_ACCESS_KEY={raw_secret}\n"
                ),
            )
        if request.url.path == "/debug":
            return httpx.Response(
                200,
                json={
                    "debug_mode": True,
                    "bucket_url": "http://localhost:4566/company-backups-dev/backup.tar.gz",
                },
            )
        if request.url.path == "/api/config":
            return httpx.Response(
                200,
                json={
                    "backup_url": "http://localhost:4566/company-backups-dev/backup.tar.gz",
                    "storage_bucket": "company-backups-dev",
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        scanner = WebScanner(client=client)
        findings = scanner.scan("http://localhost:8001")

    env_findings = [f for f in findings if f.category == "exposed_env"]
    assert len(env_findings) == 1
    assert raw_secret not in env_findings[0].evidence
    assert raw_access_key not in env_findings[0].evidence
    assert "[REDACTED:sha256=" in env_findings[0].evidence
    assert "company-backups-dev" in env_findings[0].metadata.get("bucket_references", [])


class _MockS3Client:
    """Deterministic in-memory S3 client stub for offline remediation tests."""

    def __init__(self, state: dict) -> None:
        self._state = state

    def put_bucket_acl(self, Bucket: str, ACL: str) -> None:
        if ACL == "private":
            self._state["public_acl"] = False

    def delete_bucket_policy(self, Bucket: str) -> None:
        self._state["public_policy"] = False

    def put_public_access_block(
        self, Bucket: str, PublicAccessBlockConfiguration: dict
    ) -> None:
        if all(PublicAccessBlockConfiguration.values()):
            self._state["public_access_block"] = True


class _MockIAMClient:
    """Deterministic in-memory IAM client stub for offline remediation tests."""

    def __init__(self, state: dict) -> None:
        self._state = state

    def list_role_policies(self, RoleName: str) -> dict:
        return {"PolicyNames": list(self._state["inline_policies"].keys())}

    def get_role_policy(self, RoleName: str, PolicyName: str) -> dict:
        return {"PolicyDocument": json.dumps(self._state["inline_policies"][PolicyName])}

    def delete_role_policy(self, RoleName: str, PolicyName: str) -> None:
        self._state["inline_policies"].pop(PolicyName, None)


def test_offline_scan_remediate_compare_flow(tmp_path: Path):
    """Exercise POST /api/scan -> POST /api/remediate -> GET /api/scans/compare offline."""
    db_path = tmp_path / "test_clouddrift.db"
    test_engine = create_engine(
        f"sqlite:///{db_path}", connect_args={"check_same_thread": False}
    )
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine
    )
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    lab_state = {
        "public_acl": True,
        "public_policy": True,
        "public_access_block": False,
        "inline_policies": {
            "dev-backup-inline-policy": {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        },
    }

    def fake_cloud_scan(_self, bucket_name: str, role_name: str) -> list[Finding]:
        findings: list[Finding] = []
        if lab_state["public_acl"]:
            findings.append(
                _make_cloud_finding(
                    f"cloud-s3-public-acl-{bucket_name}",
                    "s3_public_acl",
                    severity=SeverityLevel.HIGH,
                    bucket_name=bucket_name,
                )
            )
        if lab_state["public_policy"]:
            findings.append(
                _make_cloud_finding(
                    f"cloud-s3-public-policy-{bucket_name}",
                    "s3_public_policy",
                    severity=SeverityLevel.CRITICAL,
                    bucket_name=bucket_name,
                )
            )
        if lab_state["inline_policies"]:
            findings.append(
                _make_cloud_finding(
                    f"cloud-iam-wildcard-{role_name}-dev-backup-inline-policy",
                    "iam_wildcard_privilege",
                    severity=SeverityLevel.HIGH,
                    role_name=role_name,
                )
            )
        return findings

    simulated_web_findings = [
        _make_web_finding(
            "web-exposed-env",
            "exposed_env",
            severity=SeverityLevel.CRITICAL,
            evidence="BUCKET_URL=http://localhost:4566/company-backups-dev/backup.tar.gz",
            bucket_references=["company-backups-dev"],
        ),
        _make_web_finding(
            "web-exposed-config",
            "exposed_config",
            severity=SeverityLevel.HIGH,
            bucket_references=["company-backups-dev"],
        ),
        _make_web_finding(
            "web-permissive-cors",
            "permissive_cors",
            severity=SeverityLevel.HIGH,
        ),
    ]

    def fake_boto3_client(service_name: str, **_kwargs):
        if service_name == "s3":
            return _MockS3Client(lab_state)
        if service_name == "iam":
            return _MockIAMClient(lab_state)
        raise AssertionError(f"Unexpected boto3 service: {service_name}")

    app.dependency_overrides[get_db] = override_get_db
    try:
        with (
            patch("app.main.CloudScanner.scan", new=fake_cloud_scan),
            patch("app.main.WebScanner.scan", return_value=simulated_web_findings),
            patch("app.main.boto3.client", side_effect=fake_boto3_client),
            TestClient(app) as client,
        ):
            scan_payload = {
                "webapp_url": "http://localhost:8001",
                "bucket_name": "company-backups-dev",
                "role_name": "dev-backup-role",
            }
            before_resp = client.post("/api/scan", json=scan_payload)
            assert before_resp.status_code == 200
            before_data = before_resp.json()
            before_chain_ids = {c["id"] for c in before_data["attack_chains"]}
            assert "chain-web-config-to-public-s3" in before_chain_ids
            assert "chain-web-exposure-to-iam-escalation" in before_chain_ids

            rem_resp = client.post(
                "/api/remediate",
                json={
                    "bucket_name": "company-backups-dev",
                    "role_name": "dev-backup-role",
                    "dry_run": False,
                },
            )
            assert rem_resp.status_code == 200
            rem_data = rem_resp.json()
            assert rem_data["dry_run"] is False
            assert len(rem_data["actions_taken"]) == 4

            after_resp = client.post("/api/scan", json=scan_payload)
            assert after_resp.status_code == 200
            after_data = after_resp.json()
            assert after_data["risk_score"] < before_data["risk_score"]
            assert after_data["attack_chains"] == []

            compare_resp = client.get(
                "/api/scans/compare",
                params={
                    "base_id": before_data["scan_id"],
                    "target_id": after_data["scan_id"],
                },
            )
            assert compare_resp.status_code == 200
            delta = compare_resp.json()
            assert delta["risk_score_delta"] < 0
            assert {f["id"] for f in delta["resolved_findings"]} == {
                "cloud-s3-public-acl-company-backups-dev",
                "cloud-s3-public-policy-company-backups-dev",
                "cloud-iam-wildcard-dev-backup-role-dev-backup-inline-policy",
            }
            assert delta["new_findings"] == []
            assert {c["id"] for c in delta["resolved_attack_chains"]} == {
                "chain-web-config-to-public-s3",
                "chain-web-exposure-to-iam-escalation",
            }

            pdf_resp = client.get(f"/api/scans/{after_data['scan_id']}/report.pdf")
            assert pdf_resp.status_code == 200
            assert pdf_resp.headers["content-type"].startswith("application/pdf")
            assert (
                f'clouddrift-audit-{after_data["scan_id"]}.pdf'
                in pdf_resp.headers["content-disposition"]
            )
            assert pdf_resp.content.startswith(b"%PDF")
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def test_demo_mode_scan_remediate_compare_flow(tmp_path: Path):
    """Exercise POST /api/scan -> POST /api/remediate -> GET /api/scans/compare with demo_mode=True."""
    db_path = tmp_path / "test_demo_clouddrift.db"
    test_engine = create_engine(
        f"sqlite:///{db_path}", connect_args={"check_same_thread": False}
    )
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine
    )
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app_main._demo_lab_state["remediated"] = False
    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as client:
            scan_payload = {
                "webapp_url": "http://localhost:8001",
                "bucket_name": "company-backups-dev",
                "role_name": "dev-backup-role",
                "demo_mode": True,
            }
            before_resp = client.post("/api/scan", json=scan_payload)
            assert before_resp.status_code == 200
            before_data = before_resp.json()
            before_chain_ids = {c["id"] for c in before_data["attack_chains"]}
            assert "chain-web-config-to-public-s3" in before_chain_ids
            assert "chain-web-exposure-to-iam-escalation" in before_chain_ids
            assert any(f["source"] == "cloud" for f in before_data["findings"])
            assert any(f["source"] == "web" for f in before_data["findings"])

            dry_resp = client.post(
                "/api/remediate",
                json={
                    "bucket_name": "company-backups-dev",
                    "role_name": "dev-backup-role",
                    "dry_run": True,
                    "demo_mode": True,
                },
            )
            assert dry_resp.status_code == 200
            assert dry_resp.json()["dry_run"] is True
            assert app_main._demo_lab_state["remediated"] is False

            rem_resp = client.post(
                "/api/remediate",
                json={
                    "bucket_name": "company-backups-dev",
                    "role_name": "dev-backup-role",
                    "dry_run": False,
                    "demo_mode": True,
                },
            )
            assert rem_resp.status_code == 200
            rem_data = rem_resp.json()
            assert rem_data["dry_run"] is False
            assert rem_data["demo_mode"] is True
            assert len(rem_data["actions_taken"]) == 4

            after_resp = client.post("/api/scan", json=scan_payload)
            assert after_resp.status_code == 200
            after_data = after_resp.json()
            assert after_data["risk_score"] < before_data["risk_score"]
            assert after_data["attack_chains"] == []
            assert all(f["source"] == "web" for f in after_data["findings"])

            compare_resp = client.get(
                "/api/scans/compare",
                params={
                    "base_id": before_data["scan_id"],
                    "target_id": after_data["scan_id"],
                },
            )
            assert compare_resp.status_code == 200
            delta = compare_resp.json()
            assert delta["risk_score_delta"] < 0
            assert {f["id"] for f in delta["resolved_findings"]} == {
                "cloud-s3-public-acl-company-backups-dev",
                "cloud-s3-public-policy-company-backups-dev",
                "cloud-s3-no-pab-company-backups-dev",
                "cloud-iam-wildcard-dev-backup-role-dev-backup-inline-policy",
            }
            assert delta["new_findings"] == []
            assert {c["id"] for c in delta["resolved_attack_chains"]} == {
                "chain-web-config-to-public-s3",
                "chain-web-exposure-to-iam-escalation",
            }

            pdf_resp = client.get(f"/api/scans/{after_data['scan_id']}/report.pdf")
            assert pdf_resp.status_code == 200
            assert pdf_resp.headers["content-type"].startswith("application/pdf")
            assert (
                f'clouddrift-audit-{after_data["scan_id"]}.pdf'
                in pdf_resp.headers["content-disposition"]
            )
            assert pdf_resp.content.startswith(b"%PDF")
    finally:
        app_main._demo_lab_state["remediated"] = False
        app.dependency_overrides.clear()
        test_engine.dispose()
