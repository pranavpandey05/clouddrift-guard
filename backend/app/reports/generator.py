"""Markdown security report generator."""

from datetime import datetime
from typing import Any

from app.engine.scorer import build_playbook
from app.models import AttackChain, Finding, SeverityLevel


def generate_markdown_report(
    scan_id: str,
    created_at: datetime,
    webapp_url: str,
    bucket_name: str,
    risk_score: float,
    severity: SeverityLevel,
    cloud_findings: list[Finding],
    web_findings: list[Finding],
    attack_chains: list[AttackChain],
    playbook: list[dict[str, Any]] | None = None,
) -> str:
    """Render a structured Markdown report with redacted evidence and remediation playbook."""
    if playbook is None:
        playbook = build_playbook(cloud_findings, web_findings, attack_chains)

    lines: list[str] = [
        "# CloudDrift Guard Security Report",
        "",
        "## Executive Summary",
        f"- **Scan ID:** `{scan_id}`",
        f"- **Timestamp (UTC):** `{created_at.isoformat()}`",
        f"- **Target Web App:** `{webapp_url}`",
        f"- **Target S3 Bucket:** `{bucket_name}`",
        f"- **Overall Risk Score:** **{risk_score:.2f} / 100.0** (`{severity.value.upper()}`)",
        f"- **Findings:** {len(cloud_findings)} cloud, {len(web_findings)} web",
        f"- **Correlated Attack Chains:** {len(attack_chains)}",
        "",
        "## Correlated Attack Chains",
    ]

    if not attack_chains:
        lines.append("No multi-step web-to-cloud attack chains were detected.")
    else:
        for chain in attack_chains:
            lines.extend(
                [
                    "",
                    f"### {chain.title} (`{chain.id}`)",
                    f"- **Severity:** `{chain.severity.value.upper()}` | **Confidence:** `{chain.confidence:.2f}`",
                    f"- **Description:** {chain.description}",
                    f"- **Related Findings:** {', '.join(f'`{fid}`' for fid in chain.related_finding_ids)}",
                    "- **Attack Path Narrative:**",
                ]
            )
            for idx, step in enumerate(chain.steps, start=1):
                lines.append(f"  {idx}. {step}")

    lines.extend(["", "## Cloud Findings"])
    lines.extend(_render_findings_section(cloud_findings, empty_msg="No cloud findings detected."))

    lines.extend(["", "## Web Findings"])
    lines.extend(_render_findings_section(web_findings, empty_msg="No web findings detected."))

    lines.extend(["", "## Prioritized Remediation Playbook"])
    if not playbook:
        lines.append("No remediation actions required.")
    else:
        for item in playbook:
            chains_note = (
                f" — breaks chain(s): {', '.join(f'`{c}`' for c in item['breaks_chains'])}"
                if item["breaks_chains"]
                else ""
            )
            lines.extend(
                [
                    f"{item['priority']}. **[{item['severity'].upper()}] {item['title']}** (`{item['finding_id']}`){chains_note}",
                    f"   - **Resource:** `{item['resource']}`",
                    f"   - **Action:** {item['remediation']}",
                ]
            )

    return "\n".join(lines) + "\n"


def _render_findings_section(findings: list[Finding], empty_msg: str) -> list[str]:
    if not findings:
        return [empty_msg]
    section: list[str] = []
    for f in findings:
        section.extend(
            [
                "",
                f"### [{f.severity.value.upper()}] {f.title} (`{f.id}`)",
                f"- **Category:** `{f.category}` | **Resource:** `{f.resource}`",
                f"- **Description:** {f.description}",
                f"- **Evidence (Redacted):** `{f.evidence}`",
                f"- **Remediation:** {f.remediation}",
            ]
        )
    return section
