"""Monotonic risk scoring, remediation playbook ranking, and scan delta computation."""

import math
from typing import Any

from app.models import AttackChain, Finding, ScanDeltaResponse, ScanResponse, SeverityLevel

_SEVERITY_WEIGHTS: dict[SeverityLevel, float] = {
    SeverityLevel.CRITICAL: 25.0,
    SeverityLevel.HIGH: 15.0,
    SeverityLevel.MEDIUM: 8.0,
    SeverityLevel.LOW: 3.0,
    SeverityLevel.INFO: 0.0,
}

_MAX_FINDING_SCORE = 70.0
_FINDING_SATURATION_SCALE = 45.0


def _score_to_severity(score: float) -> SeverityLevel:
    if score >= 80.0:
        return SeverityLevel.CRITICAL
    if score >= 55.0:
        return SeverityLevel.HIGH
    if score >= 30.0:
        return SeverityLevel.MEDIUM
    if score > 0.0:
        return SeverityLevel.LOW
    return SeverityLevel.INFO


def score_findings(
    findings: list[Finding],
    attack_chains: list[AttackChain],
) -> tuple[float, SeverityLevel]:
    """Compute a bounded (0.0-100.0), monotonic, order-independent risk score and severity."""
    raw_finding_sum = sum(_SEVERITY_WEIGHTS.get(f.severity, 0.0) for f in findings)
    if raw_finding_sum <= 0.0:
        finding_component = 0.0
    else:
        finding_component = _MAX_FINDING_SCORE * (
            1.0 - math.exp(-raw_finding_sum / _FINDING_SATURATION_SCALE)
        )

    # Order-independent per-template chain boost: take max boost per chain template ID
    template_boosts: dict[str, float] = {}
    for chain in attack_chains:
        boost = chain.base_score_boost * chain.confidence
        prev = template_boosts.get(chain.id, 0.0)
        if boost > prev:
            template_boosts[chain.id] = boost

    chain_component = sum(template_boosts.values())
    total = round(min(100.0, max(0.0, finding_component + chain_component)), 2)
    return total, _score_to_severity(total)


def build_playbook(
    cloud_findings: list[Finding],
    web_findings: list[Finding],
    attack_chains: list[AttackChain],
) -> list[dict[str, Any]]:
    """Rank remediation actions by impact, prioritizing findings that break attack chains."""
    all_findings = cloud_findings + web_findings
    finding_to_chains: dict[str, list[str]] = {}
    chain_boost_by_id = {
        c.id: c.base_score_boost * c.confidence for c in attack_chains
    }

    for chain in attack_chains:
        for fid in chain.related_finding_ids:
            finding_to_chains.setdefault(fid, []).append(chain.id)

    items: list[dict[str, Any]] = []
    for f in all_findings:
        if f.severity == SeverityLevel.INFO:
            continue
        linked_chains = sorted(set(finding_to_chains.get(f.id, [])))
        impact_score = _SEVERITY_WEIGHTS.get(f.severity, 0.0) + sum(
            chain_boost_by_id.get(cid, 0.0) for cid in linked_chains
        )
        items.append(
            {
                "finding_id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "source": f.source,
                "resource": f.resource,
                "remediation": f.remediation,
                "breaks_chains": linked_chains,
                "impact_score": round(impact_score, 2),
            }
        )

    items.sort(key=lambda x: (-x["impact_score"], x["finding_id"]))
    for idx, item in enumerate(items, start=1):
        item["priority"] = idx
    return items


def compute_delta(
    base_scan: ScanResponse,
    target_scan: ScanResponse,
) -> ScanDeltaResponse:
    """Compare two scans and return score delta, finding diffs, and broken attack chains."""
    base_findings = {f.id: f for f in base_scan.findings}
    target_findings = {f.id: f for f in target_scan.findings}

    resolved_findings = [
        base_findings[fid] for fid in sorted(base_findings.keys() - target_findings.keys())
    ]
    new_findings = [
        target_findings[fid] for fid in sorted(target_findings.keys() - base_findings.keys())
    ]
    persisting_findings = [
        target_findings[fid] for fid in sorted(base_findings.keys() & target_findings.keys())
    ]

    base_chains = {c.id: c for c in base_scan.attack_chains}
    target_chains = {c.id: c for c in target_scan.attack_chains}

    resolved_chains = [
        base_chains[cid] for cid in sorted(base_chains.keys() - target_chains.keys())
    ]
    new_chains = [
        target_chains[cid] for cid in sorted(target_chains.keys() - base_chains.keys())
    ]

    delta = round(target_scan.risk_score - base_scan.risk_score, 2)
    summary = (
        f"Risk score changed by {delta:+.2f} "
        f"({base_scan.risk_score:.2f} -> {target_scan.risk_score:.2f}); "
        f"{len(resolved_findings)} finding(s) resolved, "
        f"{len(new_findings)} new, "
        f"{len(resolved_chains)} attack chain(s) broken."
    )

    return ScanDeltaResponse(
        baseline_scan_id=base_scan.scan_id,
        target_scan_id=target_scan.scan_id,
        baseline_risk_score=base_scan.risk_score,
        target_risk_score=target_scan.risk_score,
        risk_score_delta=delta,
        resolved_findings=resolved_findings,
        new_findings=new_findings,
        persisting_findings=persisting_findings,
        resolved_attack_chains=resolved_chains,
        new_attack_chains=new_chains,
        summary=summary,
    )
