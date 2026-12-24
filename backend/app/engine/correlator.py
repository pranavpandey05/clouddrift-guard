"""Correlation engine linking web exposures and cloud misconfigurations into attack chains."""

from dataclasses import dataclass, field
from typing import Literal

from app.models import AttackChain, Finding, SeverityLevel


@dataclass(frozen=True)
class CorrelationNode:
    """Typed node in the web-to-cloud correlation graph."""

    node_id: str
    node_type: Literal["web_endpoint", "bucket_ref", "s3_bucket", "iam_role"]
    label: str


@dataclass(frozen=True)
class CorrelationEdge:
    """Directed relationship between two correlation nodes."""

    source_id: str
    target_id: str
    relation: str
    finding_id: str


@dataclass
class CorrelationGraph:
    """Graph of observed web and cloud entities and their explicit links."""

    nodes: dict[str, CorrelationNode] = field(default_factory=dict)
    edges: list[CorrelationEdge] = field(default_factory=list)

    def add_node(self, node: CorrelationNode) -> None:
        self.nodes[node.node_id] = node

    def add_edge(self, edge: CorrelationEdge) -> None:
        self.edges.append(edge)


def _extract_bucket_name(finding: Finding) -> str | None:
    bucket = finding.metadata.get("bucket_name")
    if isinstance(bucket, str) and bucket:
        return bucket
    if finding.resource.startswith("arn:aws:s3:::"):
        return finding.resource.removeprefix("arn:aws:s3:::").split("/")[0] or None
    return None


def _extract_role_name(finding: Finding) -> str | None:
    role = finding.metadata.get("role_name")
    if isinstance(role, str) and role:
        return role
    if finding.resource.startswith("arn:aws:iam::role/"):
        return finding.resource.removeprefix("arn:aws:iam::role/") or None
    return None


def build_correlation_graph(
    cloud_findings: list[Finding],
    web_findings: list[Finding],
) -> CorrelationGraph:
    """Construct a typed correlation graph from explicit identifiers in findings."""
    graph = CorrelationGraph()

    for wf in web_findings:
        ep_node_id = f"web:{wf.id}"
        graph.add_node(
            CorrelationNode(
                node_id=ep_node_id,
                node_type="web_endpoint",
                label=wf.resource,
            )
        )
        for bucket_ref in wf.metadata.get("bucket_references", []):
            if not isinstance(bucket_ref, str) or not bucket_ref:
                continue
            ref_node_id = f"ref:{bucket_ref}"
            graph.add_node(
                CorrelationNode(
                    node_id=ref_node_id,
                    node_type="bucket_ref",
                    label=bucket_ref,
                )
            )
            graph.add_edge(
                CorrelationEdge(
                    source_id=ep_node_id,
                    target_id=ref_node_id,
                    relation="leaks_bucket_reference",
                    finding_id=wf.id,
                )
            )

    for cf in cloud_findings:
        if cf.category in ("s3_public_acl", "s3_public_policy", "s3_public_access_block"):
            bucket = _extract_bucket_name(cf)
            if bucket:
                s3_node_id = f"s3:{bucket}"
                graph.add_node(
                    CorrelationNode(
                        node_id=s3_node_id,
                        node_type="s3_bucket",
                        label=bucket,
                    )
                )
                ref_node_id = f"ref:{bucket}"
                if ref_node_id in graph.nodes:
                    graph.add_edge(
                        CorrelationEdge(
                            source_id=ref_node_id,
                            target_id=s3_node_id,
                            relation="resolves_to_s3_bucket",
                            finding_id=cf.id,
                        )
                    )
        elif cf.category == "iam_wildcard_privilege":
            role = _extract_role_name(cf)
            if role:
                iam_node_id = f"iam:{role}"
                graph.add_node(
                    CorrelationNode(
                        node_id=iam_node_id,
                        node_type="iam_role",
                        label=role,
                    )
                )

    return graph


def correlate(
    cloud_findings: list[Finding],
    web_findings: list[Finding],
) -> list[AttackChain]:
    """Correlate web and cloud findings into deterministic AttackChain objects."""
    build_correlation_graph(cloud_findings, web_findings)
    chains: list[AttackChain] = []

    # 1. chain-web-config-to-public-s3:
    #    Requires explicit bucket_references in web findings matching an observed public S3 bucket.
    web_bucket_leaks = [
        wf
        for wf in web_findings
        if wf.category in ("exposed_config", "exposed_env", "exposed_debug")
        and wf.metadata.get("bucket_references")
    ]
    public_s3_findings = [
        cf
        for cf in cloud_findings
        if cf.category in ("s3_public_acl", "s3_public_policy")
        and _extract_bucket_name(cf) is not None
    ]

    matched_web_s3: list[tuple[Finding, Finding, str]] = []
    for wf in web_bucket_leaks:
        refs = {
            str(r)
            for r in wf.metadata.get("bucket_references", [])
            if isinstance(r, str) and r
        }
        for cf in public_s3_findings:
            bucket = _extract_bucket_name(cf)
            if bucket and bucket in refs:
                matched_web_s3.append((wf, cf, bucket))

    if matched_web_s3:
        matched_buckets = sorted({bucket for _, _, bucket in matched_web_s3})
        related_ids = sorted(
            {wf.id for wf, _, _ in matched_web_s3}
            | {cf.id for _, cf, _ in matched_web_s3}
        )
        has_public_policy = any(
            cf.category == "s3_public_policy" for _, cf, _ in matched_web_s3
        )
        confidence = 0.95 if has_public_policy else 0.85

        steps = [
            f"Unauthenticated attacker queries exposed web endpoint(s) ({', '.join(sorted({wf.resource for wf, _, _ in matched_web_s3}))}) to discover S3 bucket reference(s): {', '.join(matched_buckets)}.",
            f"Attacker targets the referenced S3 bucket(s) ({', '.join(matched_buckets)}) which have public ACL or wildcard bucket policy exposure.",
            "Attacker lists and downloads sensitive backup objects directly without AWS credentials.",
        ]
        chains.append(
            AttackChain(
                id="chain-web-config-to-public-s3",
                title="Exposed Web Configuration to Public S3 Data Exfiltration",
                description=(
                    "Publicly accessible web configuration/debug endpoints leak S3 bucket "
                    "identifiers that resolve directly to publicly readable S3 storage."
                ),
                severity=SeverityLevel.CRITICAL,
                confidence=confidence,
                base_score_boost=20.0,
                steps=steps,
                related_finding_ids=related_ids,
            )
        )

    # 2. chain-web-exposure-to-iam-escalation:
    #    Exposed .env/.debug or wildcard/credentialed CORS + wildcard IAM role policy.
    exposure_findings = [
        wf
        for wf in web_findings
        if wf.category in ("exposed_env", "exposed_debug", "permissive_cors")
    ]
    iam_wildcard_findings = [
        cf
        for cf in cloud_findings
        if cf.category == "iam_wildcard_privilege"
        and _extract_role_name(cf) is not None
    ]

    if exposure_findings and iam_wildcard_findings:
        observed_roles = sorted(
            {
                role
                for cf in iam_wildcard_findings
                if (role := _extract_role_name(cf)) is not None
            }
        )
        # Check if any web finding explicitly references an observed role name
        role_referenced_in_web = any(
            role in wf.evidence
            for wf in exposure_findings
            for role in observed_roles
        )
        has_env_or_debug = any(
            wf.category in ("exposed_env", "exposed_debug")
            for wf in exposure_findings
        )
        has_credentialed_cors = any(
            wf.category == "permissive_cors" and wf.metadata.get("credentialed")
            for wf in exposure_findings
        )

        if role_referenced_in_web:
            confidence = 0.90
        elif has_env_or_debug or has_credentialed_cors:
            confidence = 0.80
        else:
            confidence = 0.70

        related_ids = sorted(
            {wf.id for wf in exposure_findings}
            | {cf.id for cf in iam_wildcard_findings}
        )
        steps = [
            f"Attacker leverages web exposure ({', '.join(sorted({wf.category for wf in exposure_findings}))}) to harvest runtime environment details, credentials, or cross-origin API responses.",
            f"Obtained cloud context maps to over-permissive IAM role(s): {', '.join(observed_roles)} with wildcard privileges.",
            "Attacker abuses wildcard S3/service permissions on the IAM role to read, modify, or pivot across cloud storage resources.",
        ]
        chains.append(
            AttackChain(
                id="chain-web-exposure-to-iam-escalation",
                title="Web Exposure to Over-Permissive IAM Privilege Escalation",
                description=(
                    "Web application exposure (.env, /debug, or permissive CORS) combined "
                    "with wildcard IAM role permissions enables broad cloud resource access."
                ),
                severity=SeverityLevel.HIGH if confidence < 0.90 else SeverityLevel.CRITICAL,
                confidence=confidence,
                base_score_boost=15.0,
                steps=steps,
                related_finding_ids=related_ids,
            )
        )

    return chains
