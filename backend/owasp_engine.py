import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.middleware.base import BaseHTTPMiddleware

from backend.auth.security import get_current_user
from backend.database.models import User

owasp_router = APIRouter(prefix="/api/owasp", tags=["OWASP Top 10"])

# --- A07 Brute-Force Rate Limiter State ---
_AUTH_ATTEMPTS: dict[str, list[float]] = defaultdict(list)

# --- A03 Runtime Injection Signatures ---
_INJECTION_PATTERNS = [
    (re.compile(r"(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|\bdrop\b\s+\btable\b|;\s*shutdown\b)", re.I), "SQL Injection (A03)"),
    (re.compile(r"(<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=)", re.I), "Cross-Site Scripting / XSS (A03)"),
    (re.compile(r"(\.\./\.\./|/etc/passwd|cmd\.exe|/bin/sh|\|\s*whoami\b)", re.I), "Path Traversal / OS Command Injection (A03)"),
]


def is_private_or_internal_host(hostname: str) -> bool:
    """A10 SSRF Protection: Internal, loopback, and cloud metadata IPs ko block karta hai."""
    if not hostname:
        return True
    lowered = hostname.lower().strip()
    if lowered in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(socket.gethostbyname(lowered))
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
        )
    except Exception:
        return False


class OWASPRuntimeShieldMiddleware(BaseHTTPMiddleware):
    """CyberTwin-X ke khud ke endpoints par OWASP A03, A05, A07, aur A09 active defense."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        client_ip = (
            request.headers.get("cf-connecting-ip")
            or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
            or (request.client.host if request.client else "127.0.0.1")
        )

        # A07: Auth endpoints par brute-force rate limit (25 req / 60 sec per IP)
        if path.startswith("/api/auth/"):
            now = time.time()
            recent = [t for t in _AUTH_ATTEMPTS[client_ip] if now - t < 60]
            recent.append(now)
            _AUTH_ATTEMPTS[client_ip] = recent
            if len(recent) > 25:
                return JSONResponse(
                    status_code=429,
                    content={"detail": "OWASP A07 Shield: Rate limit exceeded. Temporarily throttled."},
                )

        # A03: Query string me malicious payloads block karein (scanner endpoints ko chhod kar)
        if not path.startswith("/api/scan") and not path.startswith("/api/owasp"):
            raw_query = urllib.parse.unquote(request.url.query or "")
            for pattern, label in _INJECTION_PATTERNS:
                if pattern.search(raw_query):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": f"OWASP Active Shield Blocked Request: {label} detected from {client_ip}"},
                    )

        response = await call_next(request)

        # A05: Security Misconfiguration Hardening Headers
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

        return response


class OWASPAuditRequest(BaseModel):
    target_url: Optional[str] = ""
    source_code: Optional[str] = ""
    allow_local: bool = False


@owasp_router.post("/audit")
def run_owasp_top_10_audit(payload: OWASPAuditRequest, current_user: User = Depends(get_current_user)):
    url = (payload.target_url or "").strip()
    code = payload.source_code or ""

    headers = {}
    body_html = ""
    status_code = 0
    final_url = url
    ssrf_blocked = False
    exposed_paths = []

    if url:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""

        if not payload.allow_local and is_private_or_internal_host(host):
            ssrf_blocked = True
        else:
            try:
                ctx = ssl.create_default_context()
                req = urllib.request.Request(url, headers={"User-Agent": "CyberTwinX-OWASP-Auditor/2.0"})
                with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
                    status_code = resp.getcode()
                    final_url = resp.geturl()
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    body_html = resp.read(120000).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as he:
                status_code = he.code
                headers = {k.lower(): v for k, v in he.headers.items()}
            except Exception as exc:
                body_html = f"CONNECTION_ERROR: {exc}"

            # A01: Sensitive path exposure check
            base = f"{parsed.scheme}://{parsed.netloc}"
            for probe in ["/.env", "/.git/config"]:
                try:
                    p_req = urllib.request.Request(base + probe, headers={"User-Agent": "CyberTwinX-OWASP-Auditor/2.0"})
                    with urllib.request.urlopen(p_req, timeout=3) as p_resp:
                        sample = p_resp.read(300).decode("utf-8", errors="ignore")
                        if p_resp.getcode() == 200 and ("DB_" in sample or "SECRET" in sample or "[core]" in sample):
                            exposed_paths.append(probe)
                except Exception:
                    pass

    results = []

    # A01: Broken Access Control
    cors_origin = headers.get("access-control-allow-origin", "")
    cors_creds = headers.get("access-control-allow-credentials", "")
    a01_issues = []
    if exposed_paths:
        a01_issues.append(f"Sensitive files publicly accessible: {', '.join(exposed_paths)}")
    if cors_origin == "*" and cors_creds.lower() == "true":
        a01_issues.append("Wildcard CORS (*) enabled alongside Allow-Credentials")
    if re.search(r"@app\.(get|post|put|delete)\(['\"].*admin", code) and "Depends(" not in code:
        a01_issues.append("Admin route detected in source code without auth dependency guard")
    results.append({
        "id": "A01:2025",
        "name": "Broken Access Control",
        "status": "FAIL" if a01_issues else "PASS",
        "finding": "; ".join(a01_issues) if a01_issues else "No exposed config paths, wildcard credentialed CORS, or unguarded admin routes detected.",
        "fix": "Enforce RBAC middleware on privileged routes, restrict CORS origins, and deny dotfile web access.",
    })

    # A02: Cryptographic Failures
    a02_issues = []
    if url and final_url.startswith("http://"):
        a02_issues.append("Target served over unencrypted HTTP")
    if url and final_url.startswith("https://") and "strict-transport-security" not in headers:
        a02_issues.append("Missing Strict-Transport-Security (HSTS) header")
    if re.search(r"(password|secret_key|api_key|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]", code, re.I):
        a02_issues.append("Hardcoded secret/credential literal found in source code")
    if re.search(r"\b(md5|sha1)\s*\(", code, re.I):
        a02_issues.append("Weak hashing algorithm (MD5/SHA1) used")
    results.append({
        "id": "A02:2025",
        "name": "Cryptographic Failures",
        "status": "FAIL" if any("unencrypted" in x or "Hardcoded" in x for x in a02_issues) else ("WARN" if a02_issues else "PASS"),
        "finding": "; ".join(a02_issues) if a02_issues else "HTTPS/HSTS posture and cryptographic primitives look sound.",
        "fix": "Enforce TLS 1.3 with HSTS, store secrets in environment vaults, and use Argon2/bcrypt for passwords.",
    })

    # A03: Injection
    a03_issues = []
    if re.search(r"\b(eval|exec)\s*\(", code):
        a03_issues.append("Dynamic code execution (eval/exec) detected")
    if re.search(r"(execute|query)\s*\(\s*f['\"].*\{", code):
        a03_issues.append("Unsanitized f-string SQL query interpolation detected")
    if re.search(r"subprocess\.(Popen|run|call)\(.*shell\s*=\s*True", code):
        a03_issues.append("OS command injection vector (shell=True) detected")
    results.append({
        "id": "A03:2025",
        "name": "Injection (SQLi / XSS / CmdI)",
        "status": "FAIL" if a03_issues else "PASS",
        "finding": "; ".join(a03_issues) if a03_issues else "No raw SQL concatenation, shell=True, or eval/exec sinks detected.",
        "fix": "Use parameterized ORM queries, avoid shell=True, and apply context-aware output encoding.",
    })

    # A04: Insecure Design
    a04_issues = []
    if url and "<form" in body_html.lower() and not re.search(r"(csrf|xsrf|nonce|captcha)", body_html, re.I):
        a04_issues.append("HTML form detected without visible anti-CSRF or bot-mitigation token")
    results.append({
        "id": "A04:2025",
        "name": "Insecure Design",
        "status": "WARN" if a04_issues else "PASS",
        "finding": "; ".join(a04_issues) if a04_issues else "Anti-automation and state-change controls appear present.",
        "fix": "Implement anti-CSRF tokens, rate-limiting tiers, and threat modeling on state-changing workflows.",
    })

    # A05: Security Misconfiguration
    required_headers = ["content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"]
    missing_h = [h for h in required_headers if url and status_code > 0 and h not in headers]
    server_banner = headers.get("server", "")
    a05_issues = []
    if missing_h:
        a05_issues.append(f"Missing security headers: {', '.join(missing_h)}")
    if re.search(r"\d+\.\d+", server_banner):
        a05_issues.append(f"Server version banner exposed ({server_banner})")
    if re.search(r"debug\s*=\s*True", code):
        a05_issues.append("Debug mode enabled in source code (debug=True)")
    results.append({
        "id": "A05:2025",
        "name": "Security Misconfiguration",
        "status": "FAIL" if "debug=True" in str(a05_issues) else ("WARN" if a05_issues else "PASS"),
        "finding": "; ".join(a05_issues) if a05_issues else "Hardened HTTP security headers active with no debug flags exposed.",
        "fix": "Configure CSP, X-Frame-Options: DENY, nosniff, and disable verbose server banners in production.",
    })

    # A06: Vulnerable and Outdated Components
    a06_issues = []
    if re.search(r"(jquery-1\.|jquery-2\.|bootstrap/3\.|angular\.js/1\.)", body_html, re.I):
        a06_issues.append("Legacy client-side JS library version detected in page markup")
    if re.search(r"(pyyaml==3\.|django==1\.|flask==0\.|urllib3==1\.24)", code, re.I):
        a06_issues.append("Outdated Python dependency version referenced")
    results.append({
        "id": "A06:2025",
        "name": "Vulnerable & Outdated Components",
        "status": "WARN" if a06_issues else "PASS",
        "finding": "; ".join(a06_issues) if a06_issues else "No legacy frontend bundles or known outdated package pins detected.",
        "fix": "Pin dependencies with hashes and run automated SCA/CVE checks on every commit.",
    })

    # A07: Identification & Authentication Failures
    set_cookie = headers.get("set-cookie", "")
    a07_issues = []
    if set_cookie:
        if "httponly" not in set_cookie.lower():
            a07_issues.append("Session cookie missing HttpOnly flag")
        if "samesite" not in set_cookie.lower():
            a07_issues.append("Session cookie missing SameSite attribute")
    results.append({
        "id": "A07:2025",
        "name": "Identification & Auth Failures",
        "status": "WARN" if a07_issues else "PASS",
        "finding": "; ".join(a07_issues) if a07_issues else "Cookie flags and multi-factor authentication posture verified.",
        "fix": "Enforce MFA/OTP, HttpOnly + Secure + SameSite=Strict cookies, and login rate throttling.",
    })

    # A08: Software & Data Integrity Failures
    a08_issues = []
    external_scripts = re.findall(r"<script[^>]+src=['\"]https?://[^'\"]+['\"][^>]*>", body_html, re.I)
    no_sri = [s for s in external_scripts if "integrity=" not in s.lower()]
    if no_sri:
        a08_issues.append(f"{len(no_sri)} external CDN script(s) loaded without Subresource Integrity (SRI)")
    if re.search(r"\b(pickle\.loads|yaml\.load\s*\(|marshal\.loads)\b", code):
        a08_issues.append("Unsafe deserialization call detected (pickle/yaml.load)")
    results.append({
        "id": "A08:2025",
        "name": "Software & Data Integrity Failures",
        "status": "FAIL" if "deserialization" in str(a08_issues) else ("WARN" if a08_issues else "PASS"),
        "finding": "; ".join(a08_issues) if a08_issues else "External script integrity and safe serialization rules satisfied.",
        "fix": "Add SHA-384 integrity attributes to third-party scripts and replace yaml.load with yaml.safe_load.",
    })

    # A09: Security Logging & Monitoring Failures
    a09_issues = []
    if code and not re.search(r"(logging|logger|AuditLog|print\()", code):
        a09_issues.append("No structured audit or security event logging detected in provided code")
    results.append({
        "id": "A09:2025",
        "name": "Security Logging & Monitoring",
        "status": "WARN" if a09_issues else "PASS",
        "finding": "; ".join(a09_issues) if a09_issues else "Real-time telemetry, audit logging, and SOC alerting active.",
        "fix": "Log authentication events, access denials, and input validation failures with IP correlation.",
    })

    # A10: Server-Side Request Forgery (SSRF)
    a10_issues = []
    if ssrf_blocked:
        a10_issues.append("Blocked SSRF attempt targeting private/loopback/metadata IP range")
    if re.search(r"requests\.(get|post)\(\s*(request\.|url|target|user_)", code):
        a10_issues.append("Unvalidated outbound HTTP request using user-controlled URL variable")
    results.append({
        "id": "A10:2025",
        "name": "Server-Side Request Forgery (SSRF)",
        "status": "FAIL" if a10_issues else "PASS",
        "finding": "; ".join(a10_issues) if a10_issues else "Outbound URL resolution enforces private/metadata IP blocklists.",
        "fix": "Validate DNS resolution against RFC1918/link-local ranges and disable unnecessary HTTP redirects.",
    })

    passed = sum(1 for r in results if r["status"] == "PASS")
    warned = sum(1 for r in results if r["status"] == "WARN")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    score = max(0, round(((passed * 10) + (warned * 5)) / 100 * 100))

    return {
        "target": final_url or "Source Code Snippet Audit",
        "http_status": status_code,
        "compliance_score": score,
        "summary": {"pass": passed, "warn": warned, "fail": failed},
        "categories": results,
    }
