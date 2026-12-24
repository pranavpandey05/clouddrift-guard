"""Cloud posture scanner for S3 buckets and IAM roles (LocalStack or AWS)."""

import json
import os
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from app.config import settings
from app.models import Finding, SeverityLevel

_PUBLIC_ACL_URIS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers (public)",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}


def _ensure_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_wildcard_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for val in principal.values():
            if "*" in _ensure_list(val):
                return True
    return False


def _matches_wildcard_action(actions: list[str]) -> list[str]:
    return [a for a in actions if a == "*" or a.endswith(":*")]


def _matches_wildcard_resource(resources: list[str]) -> list[str]:
    return [r for r in resources if r == "*"]


class CloudScanner:
    """Scans S3 bucket exposure and IAM role least-privilege posture."""

    def __init__(
        self,
        endpoint_url: str | None = None,
        region_name: str | None = None,
        s3_client: Any = None,
        iam_client: Any = None,
    ) -> None:
        self.endpoint_url = (
            endpoint_url if endpoint_url is not None else settings.localstack_endpoint
        )
        self.region_name = region_name or settings.aws_default_region
        client_kwargs: dict[str, Any] = {"region_name": self.region_name}
        if self.endpoint_url:
            client_kwargs["endpoint_url"] = self.endpoint_url
            client_kwargs["aws_access_key_id"] = os.getenv("AWS_ACCESS_KEY_ID", "test")
            client_kwargs["aws_secret_access_key"] = os.getenv(
                "AWS_SECRET_ACCESS_KEY", "test"
            )

        self.s3 = s3_client or boto3.client("s3", **client_kwargs)
        self.iam = iam_client or boto3.client("iam", **client_kwargs)

    def scan(self, bucket_name: str, role_name: str) -> list[Finding]:
        """Run all S3 and IAM checks and return normalized findings."""
        findings: list[Finding] = []
        findings.extend(self.scan_s3_bucket(bucket_name))
        findings.extend(self.scan_iam_role(role_name))
        return findings

    def scan_s3_bucket(self, bucket_name: str) -> list[Finding]:
        """Audit S3 bucket ACL, bucket policy, and PublicAccessBlock."""
        findings: list[Finding] = []

        # 1. Bucket ACL
        try:
            acl_resp = self.s3.get_bucket_acl(Bucket=bucket_name)
            public_grants: list[str] = []
            for grant in acl_resp.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri = grantee.get("URI", "")
                if uri in _PUBLIC_ACL_URIS:
                    perm = grant.get("Permission", "UNKNOWN")
                    public_grants.append(f"{_PUBLIC_ACL_URIS[uri]}:{perm}")

            if public_grants:
                findings.append(
                    Finding(
                        id=f"cloud-s3-public-acl-{bucket_name}",
                        source="cloud",
                        category="s3_public_acl",
                        title=f"S3 bucket '{bucket_name}' has public ACL grants",
                        description=(
                            "The S3 bucket ACL grants access to public or authenticated "
                            "global AWS groups, exposing stored objects."
                        ),
                        severity=SeverityLevel.HIGH,
                        resource=f"arn:aws:s3:::{bucket_name}",
                        evidence=f"Public ACL grants detected: {', '.join(public_grants)}",
                        remediation=(
                            f"Set bucket ACL to 'private' on '{bucket_name}' and enable "
                            "S3 PublicAccessBlock."
                        ),
                        metadata={"bucket_name": bucket_name, "grants": public_grants},
                    )
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "NoSuchBucket":
                findings.append(
                    Finding(
                        id=f"cloud-s3-missing-{bucket_name}",
                        source="cloud",
                        category="s3_not_found",
                        title=f"S3 bucket '{bucket_name}' was not found",
                        description="Target S3 bucket does not exist in the configured account/endpoint.",
                        severity=SeverityLevel.INFO,
                        resource=f"arn:aws:s3:::{bucket_name}",
                        evidence=f"get_bucket_acl returned {code}",
                        remediation="Verify the target bucket name and endpoint configuration.",
                        metadata={"bucket_name": bucket_name},
                    )
                )
                return findings
            findings.append(
                self._error_finding(
                    f"cloud-s3-acl-error-{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}",
                    f"get_bucket_acl failed: {code or exc}",
                )
            )
        except BotoCoreError as exc:
            findings.append(
                self._error_finding(
                    f"cloud-s3-acl-error-{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}",
                    f"get_bucket_acl failed: {exc}",
                )
            )

        # 2. Bucket Policy (honoring explicit Deny statements)
        try:
            policy_resp = self.s3.get_bucket_policy(Bucket=bucket_name)
            policy_doc = json.loads(policy_resp.get("Policy", "{}"))
            statements = _ensure_list(policy_doc.get("Statement"))
            allow_public: list[dict[str, Any]] = []
            explicit_denies: list[dict[str, Any]] = []

            for stmt in statements:
                effect = stmt.get("Effect", "")
                principal = stmt.get("Principal")
                if effect == "Deny" and _is_wildcard_principal(principal):
                    explicit_denies.append(stmt)
                elif effect == "Allow" and _is_wildcard_principal(principal):
                    allow_public.append(stmt)

            if allow_public:
                deny_note = (
                    f" (Note: {len(explicit_denies)} explicit Deny statement(s) also present)"
                    if explicit_denies
                    else ""
                )
                actions = [
                    str(a)
                    for s in allow_public
                    for a in _ensure_list(s.get("Action"))
                ]
                findings.append(
                    Finding(
                        id=f"cloud-s3-public-policy-{bucket_name}",
                        source="cloud",
                        category="s3_public_policy",
                        title=f"S3 bucket '{bucket_name}' has a wildcard public bucket policy",
                        description=(
                            "The bucket policy allows Principal '*' to perform actions "
                            "against the bucket or its objects."
                        ),
                        severity=SeverityLevel.CRITICAL
                        if not explicit_denies
                        else SeverityLevel.MEDIUM,
                        resource=f"arn:aws:s3:::{bucket_name}",
                        evidence=(
                            f"Allow statements with Principal '*': actions={actions}{deny_note}"
                        ),
                        remediation=(
                            f"Remove or restrict the wildcard bucket policy on '{bucket_name}' "
                            "to specific IAM principals."
                        ),
                        metadata={
                            "bucket_name": bucket_name,
                            "actions": actions,
                            "explicit_deny_count": len(explicit_denies),
                        },
                    )
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "NoSuchBucketPolicy":
                findings.append(
                    self._error_finding(
                        f"cloud-s3-policy-error-{bucket_name}",
                        f"arn:aws:s3:::{bucket_name}",
                        f"get_bucket_policy failed: {code or exc}",
                    )
                )
        except (BotoCoreError, json.JSONDecodeError) as exc:
            findings.append(
                self._error_finding(
                    f"cloud-s3-policy-error-{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}",
                    f"get_bucket_policy failed: {exc}",
                )
            )

        # 3. Public Access Block
        try:
            pab_resp = self.s3.get_public_access_block(Bucket=bucket_name)
            cfg = pab_resp.get("PublicAccessBlockConfiguration", {})
            disabled = [
                k
                for k in (
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                )
                if not cfg.get(k, False)
            ]
            if disabled:
                findings.append(
                    Finding(
                        id=f"cloud-s3-pab-disabled-{bucket_name}",
                        source="cloud",
                        category="s3_public_access_block",
                        title=f"S3 bucket '{bucket_name}' has incomplete PublicAccessBlock",
                        description=(
                            "One or more S3 PublicAccessBlock settings are disabled, "
                            "leaving the bucket vulnerable to public ACLs or policies."
                        ),
                        severity=SeverityLevel.MEDIUM,
                        resource=f"arn:aws:s3:::{bucket_name}",
                        evidence=f"Disabled PublicAccessBlock flags: {', '.join(disabled)}",
                        remediation=f"Enable all four PublicAccessBlock flags on '{bucket_name}'.",
                        metadata={"bucket_name": bucket_name, "disabled_flags": disabled},
                    )
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "NoSuchPublicAccessBlockConfiguration":
                findings.append(
                    Finding(
                        id=f"cloud-s3-pab-missing-{bucket_name}",
                        source="cloud",
                        category="s3_public_access_block",
                        title=f"S3 bucket '{bucket_name}' has no PublicAccessBlock configuration",
                        description=(
                            "No PublicAccessBlock configuration is attached to the bucket."
                        ),
                        severity=SeverityLevel.MEDIUM,
                        resource=f"arn:aws:s3:::{bucket_name}",
                        evidence="get_public_access_block returned NoSuchPublicAccessBlockConfiguration",
                        remediation=f"Configure PublicAccessBlock with all flags True on '{bucket_name}'.",
                        metadata={"bucket_name": bucket_name},
                    )
                )
            else:
                findings.append(
                    self._error_finding(
                        f"cloud-s3-pab-error-{bucket_name}",
                        f"arn:aws:s3:::{bucket_name}",
                        f"get_public_access_block failed: {code or exc}",
                    )
                )
        except BotoCoreError as exc:
            findings.append(
                self._error_finding(
                    f"cloud-s3-pab-error-{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}",
                    f"get_public_access_block failed: {exc}",
                )
            )

        return findings

    def scan_iam_role(self, role_name: str) -> list[Finding]:
        """Audit inline and attached policies on an IAM role for wildcards."""
        findings: list[Finding] = []
        role_arn = f"arn:aws:iam::role/{role_name}"

        # Inline policies
        try:
            inline_resp = self.iam.list_role_policies(RoleName=role_name)
            for policy_name in inline_resp.get("PolicyNames", []):
                pol = self.iam.get_role_policy(
                    RoleName=role_name, PolicyName=policy_name
                )
                doc = pol.get("PolicyDocument", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                findings.extend(
                    self._audit_policy_document(
                        role_name=role_name,
                        role_arn=role_arn,
                        policy_name=policy_name,
                        policy_type="inline",
                        doc=doc,
                    )
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "NoSuchEntity":
                findings.append(
                    Finding(
                        id=f"cloud-iam-missing-{role_name}",
                        source="cloud",
                        category="iam_not_found",
                        title=f"IAM role '{role_name}' was not found",
                        description="Target IAM role does not exist in the configured account/endpoint.",
                        severity=SeverityLevel.INFO,
                        resource=role_arn,
                        evidence=f"list_role_policies returned {code}",
                        remediation="Verify the target IAM role name.",
                        metadata={"role_name": role_name},
                    )
                )
                return findings
            findings.append(
                self._error_finding(
                    f"cloud-iam-inline-error-{role_name}",
                    role_arn,
                    f"Inline IAM policy audit failed: {code or exc}",
                )
            )
        except (BotoCoreError, json.JSONDecodeError) as exc:
            findings.append(
                self._error_finding(
                    f"cloud-iam-inline-error-{role_name}",
                    role_arn,
                    f"Inline IAM policy audit failed: {exc}",
                )
            )

        # Attached managed policies
        try:
            attached_resp = self.iam.list_attached_role_policies(RoleName=role_name)
            for attached in attached_resp.get("AttachedPolicies", []):
                policy_arn = attached["PolicyArn"]
                policy_name = attached.get("PolicyName", policy_arn)
                meta = self.iam.get_policy(PolicyArn=policy_arn).get("Policy", {})
                version_id = meta.get("DefaultVersionId")
                if not version_id:
                    continue
                ver = self.iam.get_policy_version(
                    PolicyArn=policy_arn, VersionId=version_id
                )
                doc = ver.get("PolicyVersion", {}).get("Document", {})
                if isinstance(doc, str):
                    doc = json.loads(doc)
                findings.extend(
                    self._audit_policy_document(
                        role_name=role_name,
                        role_arn=role_arn,
                        policy_name=policy_name,
                        policy_type="attached",
                        doc=doc,
                    )
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "NoSuchEntity":
                findings.append(
                    self._error_finding(
                        f"cloud-iam-attached-error-{role_name}",
                        role_arn,
                        f"Attached IAM policy audit failed: {code or exc}",
                    )
                )
        except (BotoCoreError, json.JSONDecodeError) as exc:
            findings.append(
                self._error_finding(
                    f"cloud-iam-attached-error-{role_name}",
                    role_arn,
                    f"Attached IAM policy audit failed: {exc}",
                )
            )

        return findings

    def _audit_policy_document(
        self,
        role_name: str,
        role_arn: str,
        policy_name: str,
        policy_type: str,
        doc: dict[str, Any],
    ) -> list[Finding]:
        statements = _ensure_list(doc.get("Statement"))
        explicit_denies: list[dict[str, Any]] = [
            s for s in statements if s.get("Effect") == "Deny"
        ]
        deny_actions = {
            str(a)
            for d in explicit_denies
            for a in _ensure_list(d.get("Action"))
        }

        wildcard_hits: list[str] = []
        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            actions = [str(a) for a in _ensure_list(stmt.get("Action"))]
            resources = [str(r) for r in _ensure_list(stmt.get("Resource"))]
            wild_actions = _matches_wildcard_action(actions)
            wild_resources = _matches_wildcard_resource(resources)

            if wild_actions and wild_resources:
                # Honor explicit Deny if it explicitly denies the exact wildcard action
                if all(a in deny_actions or "*" in deny_actions for a in wild_actions):
                    continue
                wildcard_hits.append(
                    f"Allow actions={wild_actions} on resources={wild_resources}"
                )

        if not wildcard_hits:
            return []

        deny_note = (
            f"; explicit Deny statements present for actions={sorted(deny_actions)}"
            if explicit_denies
            else ""
        )
        return [
            Finding(
                id=f"cloud-iam-wildcard-{role_name}-{policy_name}",
                source="cloud",
                category="iam_wildcard_privilege",
                title=(
                    f"IAM role '{role_name}' has wildcard permissions in "
                    f"{policy_type} policy '{policy_name}'"
                ),
                description=(
                    "The IAM policy grants wildcard actions (such as '*' or 's3:*') "
                    "on wildcard resources ('*'), violating least-privilege."
                ),
                severity=SeverityLevel.HIGH,
                resource=role_arn,
                evidence=f"Policy '{policy_name}' ({policy_type}): {'; '.join(wildcard_hits)}{deny_note}",
                remediation=(
                    f"Scope '{policy_name}' on '{role_name}' down to specific actions "
                    "and explicit bucket/object ARNs."
                ),
                metadata={
                    "role_name": role_name,
                    "policy_name": policy_name,
                    "policy_type": policy_type,
                    "explicit_deny_count": len(explicit_denies),
                },
            )
        ]

    @staticmethod
    def _error_finding(finding_id: str, resource: str, detail: str) -> Finding:
        return Finding(
            id=finding_id,
            source="cloud",
            category="cloud_scan_error",
            title="Cloud scan check encountered an error",
            description="Unable to complete a cloud posture check.",
            severity=SeverityLevel.INFO,
            resource=resource,
            evidence=detail,
            remediation="Verify LocalStack/AWS connectivity and IAM permissions.",
        )
