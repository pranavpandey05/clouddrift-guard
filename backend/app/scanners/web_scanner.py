"""Web application security scanner using httpx with secret redaction."""

import hashlib
import re
from urllib.parse import urlparse

import httpx

from app.config import settings
from app.models import Finding, SeverityLevel, redact_secrets

_DEFAULT_ALLOWLIST_HOSTS = {"localhost", "127.0.0.1", "sample_webapp"}

_BUCKET_URL_PATTERNS = [
    re.compile(r"https?://(?:localhost|127\.0\.0\.1):4566/([a-z0-9.-]+)(?:/[^\s\"'<>]*)?", re.I),
    re.compile(r"https?://([a-z0-9.-]+)\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com(?:/[^\s\"'<>]*)?", re.I),
    re.compile(r"s3://([a-z0-9.-]+)(?:/[^\s\"'<>]*)?", re.I),
]

_SECRET_HASH_RE = re.compile(
    r"(?i)\b(aws_secret_access_key|aws_access_key_id|secret_key|api_key|token|password|passwd)\s*([=:])\s*([^\s,;\"'\n]+)"
)

_SECURITY_HEADERS = (
    ("Content-Security-Policy", SeverityLevel.MEDIUM),
    ("X-Frame-Options", SeverityLevel.LOW),
    ("Strict-Transport-Security", SeverityLevel.MEDIUM),
)


def _hash_secret_matches(text: str) -> str:
    """Replace secret values with a deterministic redacted sha256 prefix."""

    def _repl(match: re.Match[str]) -> str:
        key, sep, val = match.group(1), match.group(2), match.group(3)
        digest = hashlib.sha256(val.encode("utf-8")).hexdigest()[:10]
        return f"{key}{sep}[REDACTED:sha256={digest}]"

    return redact_secrets(_SECRET_HASH_RE.sub(_repl, text))


def _extract_bucket_refs(text: str) -> list[str]:
    refs: list[str] = []
    for pattern in _BUCKET_URL_PATTERNS:
        for match in pattern.finditer(text):
            bucket = match.group(1)
            if bucket and bucket not in refs:
                refs.append(bucket)
    return refs


class WebScanner:
    """Probes allow-listed web targets for exposure, CORS, and missing headers."""

    def __init__(
        self,
        timeout: float | None = None,
        allowed_hosts: set[str] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.timeout = timeout or settings.request_timeout_seconds
        self.allowed_hosts = allowed_hosts or set(_DEFAULT_ALLOWLIST_HOSTS)
        self._external_client = client

    def _validate_url(self, base_url: str) -> str:
        parsed = urlparse(base_url.strip())
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
        hostname = (parsed.hostname or "").lower()
        if hostname not in self.allowed_hosts:
            raise ValueError(
                f"Target host {hostname!r} is not in allow-listed hosts: {sorted(self.allowed_hosts)}"
            )
        return base_url.rstrip("/")

    def scan(self, base_url: str) -> list[Finding]:
        """Run endpoint, CORS, and security header checks against base_url."""
        normalized_url = self._validate_url(base_url)
        findings: list[Finding] = []

        if self._external_client is not None:
            findings.extend(self._run_checks(self._external_client, normalized_url))
        else:
            with httpx.Client(timeout=self.timeout, follow_redirects=False) as client:
                findings.extend(self._run_checks(client, normalized_url))

        return findings

    def _run_checks(self, client: httpx.Client, base_url: str) -> list[Finding]:
        findings: list[Finding] = []
        probe_origin = "https://untrusted.example"

        # 1. Probe root for CORS and missing security headers
        try:
            root_resp = client.get(f"{base_url}/", headers={"Origin": probe_origin})
            findings.extend(self._check_cors(base_url, root_resp, probe_origin))
            findings.extend(self._check_security_headers(base_url, root_resp))
        except httpx.HTTPError as exc:
            findings.append(
                Finding(
                    id="web-connectivity-error",
                    source="web",
                    category="web_scan_error",
                    title="Unable to reach target web application",
                    description="HTTP request to target root endpoint failed.",
                    severity=SeverityLevel.INFO,
                    resource=base_url,
                    evidence=str(exc),
                    remediation="Ensure the target web application is running and reachable.",
                )
            )
            return findings

        # 2. Probe sensitive endpoints (/.env, /debug, /api/config)
        findings.extend(self._probe_env_file(client, base_url))
        findings.extend(self._probe_debug_endpoint(client, base_url))
        findings.extend(self._probe_config_endpoint(client, base_url))
        return findings

    def _check_cors(
        self, base_url: str, resp: httpx.Response, probe_origin: str
    ) -> list[Finding]:
        acao = resp.headers.get("access-control-allow-origin", "").strip()
        acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()
        credentialed = acac == "true"

        if not acao:
            return []

        is_wildcard = acao == "*"
        is_reflected = acao == probe_origin
        if not (is_wildcard or is_reflected):
            return []

        severity = SeverityLevel.HIGH if credentialed else SeverityLevel.MEDIUM
        cred_context = "credentialed (Allow-Credentials: true)" if credentialed else "non-credentialed"
        kind = "wildcard (*)" if is_wildcard else f"reflected origin ({probe_origin})"

        return [
            Finding(
                id="web-permissive-cors",
                source="web",
                category="permissive_cors",
                title=f"Permissive CORS policy ({kind})",
                description=(
                    f"The application returns Access-Control-Allow-Origin: {acao} in a "
                    f"{cred_context} context, allowing arbitrary origins to read responses."
                ),
                severity=severity,
                resource=f"{base_url}/",
                evidence=(
                    f"Access-Control-Allow-Origin={acao}; "
                    f"Access-Control-Allow-Credentials={acac or 'absent'} ({cred_context})"
                ),
                remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                metadata={
                    "acao": acao,
                    "credentialed": credentialed,
                    "reflected": is_reflected,
                },
            )
        ]

    def _check_security_headers(
        self, base_url: str, resp: httpx.Response
    ) -> list[Finding]:
        missing: list[str] = []
        highest = SeverityLevel.LOW
        for header, sev in _SECURITY_HEADERS:
            if header.lower() not in resp.headers:
                missing.append(header)
                if sev == SeverityLevel.MEDIUM:
                    highest = SeverityLevel.MEDIUM

        if not missing:
            return []

        return [
            Finding(
                id="web-missing-security-headers",
                source="web",
                category="missing_security_headers",
                title="Missing HTTP security headers",
                description=(
                    "Standard browser defense headers are absent from HTTP responses."
                ),
                severity=highest,
                resource=f"{base_url}/",
                evidence=f"Missing headers: {', '.join(missing)}",
                remediation=(
                    "Configure Content-Security-Policy, X-Frame-Options, and "
                    "Strict-Transport-Security headers on all responses."
                ),
                metadata={"missing_headers": missing},
            )
        ]

    def _probe_env_file(self, client: httpx.Client, base_url: str) -> list[Finding]:
        url = f"{base_url}/.env"
        try:
            resp = client.get(url)
        except httpx.HTTPError:
            return []

        if resp.status_code != 200:
            return []

        body = resp.text or ""
        env_markers = re.findall(
            r"(?im)^[A-Z0-9_]{3,}\s*=\s*.+$",
            body,
        )
        if not env_markers:
            return []

        bucket_refs = _extract_bucket_refs(body)
        safe_evidence = _hash_secret_matches(body[:400])

        return [
            Finding(
                id="web-exposed-env",
                source="web",
                category="exposed_env",
                title="Exposed .env file with environment configuration",
                description=(
                    "The /.env endpoint is publicly accessible and contains key=value "
                    "environment variables or credentials."
                ),
                severity=SeverityLevel.CRITICAL,
                resource=url,
                evidence=f"Matched {len(env_markers)} env entries; snippet: {safe_evidence}",
                remediation="Block public access to /.env and rotate any exposed credentials.",
                metadata={
                    "endpoint": "/.env",
                    "bucket_references": bucket_refs,
                    "entry_count": len(env_markers),
                },
            )
        ]

    def _probe_debug_endpoint(
        self, client: httpx.Client, base_url: str
    ) -> list[Finding]:
        url = f"{base_url}/debug"
        try:
            resp = client.get(url)
        except httpx.HTTPError:
            return []

        if resp.status_code != 200:
            return []

        body = resp.text or ""
        lower = body.lower()
        debug_indicators = ("debug_mode", "env_preview", "bucket_url", "iam_role", "traceback")
        matched = [k for k in debug_indicators if k in lower]
        if not matched:
            return []

        bucket_refs = _extract_bucket_refs(body)
        safe_evidence = _hash_secret_matches(body[:400])

        return [
            Finding(
                id="web-exposed-debug",
                source="web",
                category="exposed_debug",
                title="Exposed /debug endpoint revealing internal diagnostics",
                description=(
                    "The /debug endpoint returns internal runtime configuration, "
                    "IAM role names, or storage URLs."
                ),
                severity=SeverityLevel.HIGH,
                resource=url,
                evidence=f"Indicators={matched}; snippet: {safe_evidence}",
                remediation="Disable debug endpoints in deployed environments.",
                metadata={
                    "endpoint": "/debug",
                    "indicators": matched,
                    "bucket_references": bucket_refs,
                },
            )
        ]

    def _probe_config_endpoint(
        self, client: httpx.Client, base_url: str
    ) -> list[Finding]:
        url = f"{base_url}/api/config"
        try:
            resp = client.get(url)
        except httpx.HTTPError:
            return []

        if resp.status_code != 200:
            return []

        body = resp.text or ""
        lower = body.lower()
        config_indicators = ("backup_url", "storage_bucket", "bucket_url", "aws_region", "debug")
        matched = [k for k in config_indicators if k in lower]
        if not matched:
            return []

        bucket_refs = _extract_bucket_refs(body)
        safe_evidence = _hash_secret_matches(body[:400])

        return [
            Finding(
                id="web-exposed-config",
                source="web",
                category="exposed_config",
                title="Exposed /api/config endpoint leaking cloud storage references",
                description=(
                    "The /api/config endpoint exposes internal environment settings "
                    "and cloud storage bucket references."
                ),
                severity=SeverityLevel.HIGH,
                resource=url,
                evidence=f"Indicators={matched}; snippet: {safe_evidence}",
                remediation="Require authentication and strip internal cloud URLs from /api/config.",
                metadata={
                    "endpoint": "/api/config",
                    "indicators": matched,
                    "bucket_references": bucket_refs,
                },
            )
        ]
