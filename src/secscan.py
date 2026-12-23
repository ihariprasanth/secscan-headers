"""HTTP security headers, CORS, and cookie-flag auditor CLI (OWASP-aligned)."""

from __future__ import annotations

import argparse
import json
import urllib.request
from dataclasses import asdict, dataclass
from typing import Dict, List


@dataclass(frozen=True)
class HeaderFinding:
    rule_id: str
    severity: str
    header: str
    message: str


def audit_headers(headers: Dict[str, str]) -> List[HeaderFinding]:
    norm = {k.lower(): v for k, v in headers.items()}
    findings: List[HeaderFinding] = []

    if "strict-transport-security" not in norm:
        findings.append(HeaderFinding("SEC001", "high", "Strict-Transport-Security", "Missing HSTS header"))
    if "content-security-policy" not in norm:
        findings.append(HeaderFinding("SEC002", "high", "Content-Security-Policy", "Missing CSP header"))
    if norm.get("x-content-type-options", "").lower() != "nosniff":
        findings.append(HeaderFinding("SEC003", "medium", "X-Content-Type-Options", "Should be set to 'nosniff'"))
    if "x-frame-options" not in norm and "frame-ancestors" not in norm.get("content-security-policy", "").lower():
        findings.append(HeaderFinding("SEC004", "medium", "X-Frame-Options", "Missing clickjacking protection"))
    if "referrer-policy" not in norm:
        findings.append(HeaderFinding("SEC005", "low", "Referrer-Policy", "Missing Referrer-Policy header"))
    if norm.get("access-control-allow-origin", "").strip() == "*":
        findings.append(HeaderFinding("SEC006", "medium", "Access-Control-Allow-Origin", "Wildcard CORS origin '*'"))
    if "server" in norm and any(ch.isdigit() for ch in norm["server"]):
        findings.append(HeaderFinding("SEC007", "low", "Server", f"Exposes server version banner: {norm['server']}"))

    cookie = norm.get("set-cookie", "")
    if cookie:
        cl = cookie.lower()
        if "httponly" not in cl:
            findings.append(HeaderFinding("SEC008", "medium", "Set-Cookie", "Cookie missing HttpOnly flag"))
        if "secure" not in cl:
            findings.append(HeaderFinding("SEC009", "medium", "Set-Cookie", "Cookie missing Secure flag"))
        if "samesite" not in cl:
            findings.append(HeaderFinding("SEC010", "low", "Set-Cookie", "Cookie missing SameSite attribute"))
    return findings


def score_headers(findings: List[HeaderFinding]) -> int:
    penalty = {"high": 20, "medium": 10, "low": 5}
    return max(0, 100 - sum(penalty.get(f.severity, 5) for f in findings))


def audit_url(url: str, timeout: float = 5.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "secscan-headers/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        hdrs = dict(resp.headers.items())
        status = resp.status
    findings = audit_headers(hdrs)
    return {
        "url": url,
        "status": status,
        "score": score_headers(findings),
        "findings": [asdict(f) for f in findings],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit HTTP response security headers.")
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()
    print(json.dumps(audit_url(args.url, timeout=args.timeout), indent=2))


if __name__ == "__main__":
    main()
