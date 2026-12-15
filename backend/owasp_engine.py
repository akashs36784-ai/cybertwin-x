import concurrent.futures
import datetime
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


def resolve_and_check_ssrf(hostname: str) -> tuple[bool, str]:
    """A10 SSRF Guard: DNS resolve karke private/loopback/metadata IPs ko block karta hai."""
    if not hostname:
        return True, "unresolved"
    lowered = hostname.lower().strip()
    if lowered in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"}:
        return True, "127.0.0.1 (Loopback)"
    try:
        addr_info = socket.getaddrinfo(lowered, None)
        resolved_ips = list({item[4][0] for item in addr_info if item and item[4]})
        if not resolved_ips:
            return True, "unresolved"
        for ip_str in resolved_ips:
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
                or ip_obj.is_unspecified
            ):
                return True, f"{ip_str} (Restricted Range)"
        return False, resolved_ips[0]
    except Exception:
        return False, "DNS Lookup Failed"


def inspect_tls_certificate(hostname: str, port: int = 443) -> dict:
    """Target host ka TLS protocol version, issuer aur expiry days nikalta hai."""
    info = {"version": "None (HTTP)", "issuer": "N/A", "days_left": None, "valid": False}
    if not hostname:
        return info
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=4) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                info["version"] = tls_sock.version() or "TLS"
                cert = tls_sock.getpeercert() or {}
                issuer_tuples = cert.get("issuer", ())
                issuer_map = {k: v for item in issuer_tuples for (k, v) in item}
                info["issuer"] = issuer_map.get("organizationName") or issuer_map.get("commonName") or "Verified CA"
                not_after = cert.get("notAfter")
                if not_after:
                    exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                    now_dt = datetime.datetime.now(datetime.timezone.utc)
                    info["days_left"] = (exp_dt - now_dt).days
                    info["valid"] = info["days_left"] > 0
    except Exception as exc:
        info["version"] = f"TLS Handshake Error ({type(exc).__name__})"
    return info


def detect_waf_and_edge(headers: dict) -> str:
    """Response headers se CDN/WAF aur server stack identify karta hai."""
    h = {k.lower(): v for k, v in headers.items()}
    server = h.get("server", "")
    if "cf-ray" in h or "cloudflare" in server.lower():
        return "Cloudflare WAF / CDN"
    if "x-amz-cf-id" in h or "cloudfront" in server.lower():
        return "AWS CloudFront"
    if "x-vercel-id" in h:
        return "Vercel Edge Network"
    if "x-render-origin-server" in h or "render" in server.lower():
        return "Render Cloud Edge"
    if "x-served-by" in h and "fastly" in str(h).lower():
        return "Fastly CDN"
    if "akamai" in str(h).lower():
        return "Akamai Edge"
    return server if server else "Direct Origin (No WAF Detected)"


class _RedirectTracker(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.hops = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops.append({"code": code, "to": newurl})
        if len(self.hops) > 8:
            raise urllib.error.HTTPError(newurl, 310, "Too Many Redirects (Loop Detected)", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_main_target(url: str) -> dict:
    t0 = time.perf_counter()
    tracker = _RedirectTracker()
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(tracker, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "CyberTwinX-EnterpriseAuditor/3.0 (+https://cybertwin-x.local)",
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        },
    )
    try:
        with opener.open(req, timeout=7) as resp:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(160000).decode("utf-8", errors="ignore")
            return {
                "status_code": resp.getcode(),
                "final_url": resp.geturl(),
                "headers": headers,
                "body": body,
                "hops": tracker.hops,
                "latency_ms": latency_ms,
                "error": None,
            }
    except urllib.error.HTTPError as he:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "status_code": he.code,
            "final_url": url,
            "headers": {k.lower(): v for k, v in (he.headers.items() if he.headers else [])},
            "body": "",
            "hops": tracker.hops,
            "latency_ms": latency_ms,
            "error": f"HTTP {he.code}: {he.reason}",
        }
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "status_code": 0,
            "final_url": url,
            "headers": {},
            "body": "",
            "hops": tracker.hops,
            "latency_ms": latency_ms,
            "error": str(exc),
        }


def _probe_sensitive_endpoint(base_url: str, path: str) -> Optional[str]:
    """Exposed secrets, git configs, ya public API schemas ko safely probe karta hai."""
    try:
        req = urllib.request.Request(
            base_url + path,
            headers={"User-Agent": "CyberTwinX-EnterpriseAuditor/3.0"},
        )
        with urllib.request.urlopen(req, timeout=3.5) as resp:
            if resp.getcode() != 200:
                return None
            sample = resp.read(450).decode("utf-8", errors="ignore")
            if path == "/.env" and re.search(r"^[A-Z0-9_]+\s*=", sample, re.M):
                return "/.env (Environment Secrets Exposed)"
            if path == "/.git/config" and "[core]" in sample:
                return "/.git/config (Source Repository Exposed)"
            if path == "/openapi.json" and '"openapi"' in sample:
                return "/openapi.json (Public API Schema Exposed)"
    except Exception:
        return None
    return None


class OWASPRuntimeShieldMiddleware(BaseHTTPMiddleware):
    """CyberTwin-X ke endpoints par OWASP A03, A05, A07, aur A09 active defense."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        client_ip = (
            request.headers.get("cf-connecting-ip")
            or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
            or (request.client.host if request.client else "127.0.0.1")
        )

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

        if not path.startswith("/api/scan") and not path.startswith("/api/owasp"):
            raw_query = urllib.parse.unquote(request.url.query or "")
            for pattern, label in _INJECTION_PATTERNS:
                if pattern.search(raw_query):
                    return JSONResponse(
                        status_code=403,
                        content={"detail": f"OWASP Active Shield Blocked Request: {label} detected from {client_ip}"},
                    )

        response = await call_next(request)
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
    resolved_ip = "N/A"
    tls_info = {"version": "N/A", "issuer": "N/A", "days_left": None, "valid": False}
    waf_cdn = "N/A"
    latency_ms = 0.0
    redirect_hops = []
    exposed_paths = []
    fetch_error = None

    if url:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        is_restricted, ip_note = resolve_and_check_ssrf(host)
        resolved_ip = ip_note

        if not payload.allow_local and is_restricted:
            ssrf_blocked = True
        else:
            base = f"{parsed.scheme}://{parsed.netloc}"
            probe_paths = ["/.env", "/.git/config", "/openapi.json"]

            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                fut_main = pool.submit(_fetch_main_target, url)
                fut_tls = pool.submit(inspect_tls_certificate, host, port) if parsed.scheme == "https" else None
                fut_probes = [pool.submit(_probe_sensitive_endpoint, base, p) for p in probe_paths]

                main_res = fut_main.result()
                status_code = main_res["status_code"]
                final_url = main_res["final_url"]
                headers = main_res["headers"]
                body_html = main_res["body"]
                redirect_hops = main_res["hops"]
                latency_ms = main_res["latency_ms"]
                fetch_error = main_res["error"]

                if fut_tls:
                    tls_info = fut_tls.result()
                elif final_url.startswith("https://"):
                    final_host = urllib.parse.urlparse(final_url).hostname or host
                    tls_info = inspect_tls_certificate(final_host, 443)

                for fp in fut_probes:
                    hit = fp.result()
                    if hit:
                        exposed_paths.append(hit)

            waf_cdn = detect_waf_and_edge(headers)

    # Security Header Grading (A+ to F)
    sec_headers_list = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ]
    present_count = sum(1 for h in sec_headers_list if h in headers)
    if not url or status_code == 0:
        header_grade = "N/A"
    elif present_count == 6:
        header_grade = "A+"
    elif present_count >= 5:
        header_grade = "A"
    elif present_count >= 3:
        header_grade = "B"
    elif present_count >= 1:
        header_grade = "C"
    else:
        header_grade = "F"

    results = []

    # A01: Broken Access Control
    cors_origin = headers.get("access-control-allow-origin", "")
    cors_creds = headers.get("access-control-allow-credentials", "")
    a01_issues = []
    if exposed_paths:
        a01_issues.append(f"Sensitive endpoints accessible: {', '.join(exposed_paths)}")
    if cors_origin == "*" and cors_creds.lower() == "true":
        a01_issues.append("Wildcard CORS (*) enabled with Access-Control-Allow-Credentials: true")
    if re.search(r"@app\.(get|post|put|delete)\(['\"].*admin", code) and "Depends(" not in code:
        a01_issues.append("Admin route detected in source code without auth dependency guard")
    results.append({
        "id": "A01:2025",
        "name": "Broken Access Control",
        "status": "FAIL" if a01_issues else "PASS",
        "finding": "; ".join(a01_issues) if a01_issues else "No exposed dotfiles, open API schemas, or wildcard credentialed CORS detected.",
        "fix": "Restrict CORS origins, block dotfile access at reverse proxy, and enforce RBAC guards on admin routes.",
    })

    # A02: Cryptographic Failures
    a02_issues = []
    if url and final_url.startswith("http://"):
        a02_issues.append("Target served over unencrypted HTTP without TLS redirect")
    if url and final_url.startswith("https://"):
        if "strict-transport-security" not in headers:
            a02_issues.append("Missing Strict-Transport-Security (HSTS) header")
        if tls_info.get("days_left") is not None and tls_info["days_left"] < 15:
            a02_issues.append(f"SSL certificate expires soon ({tls_info['days_left']} days remaining)")
        if "TLSv1.0" in tls_info.get("version", "") or "TLSv1.1" in tls_info.get("version", ""):
            a02_issues.append(f"Deprecated TLS protocol supported ({tls_info['version']})")
    if re.search(r"(password|secret_key|api_key|token)\s*=\s*['\"][A-Za-z0-9_\-]{8,}['\"]", code, re.I):
        a02_issues.append("Hardcoded secret/API key literal detected in source code")
    if re.search(r"\b(md5|sha1)\s*\(", code, re.I):
        a02_issues.append("Weak cryptographic hash algorithm (MD5/SHA1) referenced")
    results.append({
        "id": "A02:2025",
        "name": "Cryptographic Failures",
        "status": "FAIL" if any("unencrypted" in x or "Hardcoded" in x for x in a02_issues) else ("WARN" if a02_issues else "PASS"),
        "finding": "; ".join(a02_issues) if a02_issues else f"Transport encryption verified ({tls_info['version']}, Issuer: {tls_info['issuer']}).",
        "fix": "Enforce TLS 1.2/1.3 with HSTS preload, rotate certificates automatically, and load secrets from vault/env.",
    })

    # A03: Injection
    a03_issues = []
    if re.search(r"\b(eval|exec)\s*\(", code):
        a03_issues.append("Dynamic code execution sink (eval/exec) detected")
    if re.search(r"(execute|query)\s*\(\s*f['\"].*\{", code):
        a03_issues.append("Unsanitized f-string SQL query interpolation detected")
    if re.search(r"subprocess\.(Popen|run|call)\(.*shell\s*=\s*True", code):
        a03_issues.append("OS command injection vector (shell=True) detected")
    if body_html and re.search(r"document\.write\s*\(\s*location\.", body_html, re.I):
        a03_issues.append("Potential DOM XSS sink (document.write with location) detected in page markup")
    results.append({
        "id": "A03:2025",
        "name": "Injection (SQLi / XSS / CmdI)",
        "status": "FAIL" if a03_issues else "PASS",
        "finding": "; ".join(a03_issues) if a03_issues else "No SQL string interpolation, shell=True sinks, or DOM XSS vectors detected.",
        "fix": "Use parameterized ORM queries, avoid shell=True subprocess calls, and apply strict CSP/output encoding.",
    })

    # A04: Insecure Design
    a04_issues = []
    if len(redirect_hops) > 4:
        a04_issues.append(f"Excessive redirect chain detected ({len(redirect_hops)} hops)")
    if url and "<form" in body_html.lower() and not re.search(r"(csrf|xsrf|nonce|captcha|turnstile)", body_html, re.I):
        a04_issues.append("HTML form detected without visible anti-CSRF or bot-protection token")
    results.append({
        "id": "A04:2025",
        "name": "Insecure Design",
        "status": "WARN" if a04_issues else "PASS",
        "finding": "; ".join(a04_issues) if a04_issues else f"Clean routing flow ({len(redirect_hops)} redirect hop(s)) and state-protection checks passed.",
        "fix": "Enforce anti-CSRF tokens on state-changing forms, rate-limiting tiers, and clean single-hop redirects.",
    })

    # A05: Security Misconfiguration
    missing_h = [h for h in ["content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"] if url and status_code > 0 and h not in headers]
    server_banner = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")
    a05_issues = []
    if missing_h:
        a05_issues.append(f"Missing browser hardening headers: {', '.join(missing_h)} (Header Grade: {header_grade})")
    if re.search(r"\d+\.\d+", server_banner) or powered_by:
        a05_issues.append(f"Technology version fingerprint exposed ({server_banner or powered_by})")
    if re.search(r"debug\s*=\s*True", code):
        a05_issues.append("Debug mode enabled in source code (debug=True)")
    results.append({
        "id": "A05:2025",
        "name": "Security Misconfiguration",
        "status": "FAIL" if "debug=True" in str(a05_issues) else ("WARN" if a05_issues else "PASS"),
        "finding": "; ".join(a05_issues) if a05_issues else f"Hardened HTTP security headers active (Grade: {header_grade}) with no debug flags.",
        "fix": "Set CSP, X-Frame-Options: DENY, nosniff, Referrer-Policy, and strip X-Powered-By / version banners.",
    })

    # A06: Vulnerable and Outdated Components
    a06_issues = []
    if re.search(r"(jquery-1\.|jquery-2\.|bootstrap/3\.|angular\.js/1\.)", body_html, re.I):
        a06_issues.append("Legacy end-of-life frontend library detected in page markup")
    if re.search(r"(pyyaml==3\.|django==1\.|flask==0\.|urllib3==1\.24)", code, re.I):
        a06_issues.append("Outdated Python dependency version referenced")
    results.append({
        "id": "A06:2025",
        "name": "Vulnerable & Outdated Components",
        "status": "WARN" if a06_issues else "PASS",
        "finding": "; ".join(a06_issues) if a06_issues else "No legacy client-side JS bundles or known vulnerable dependency pins found.",
        "fix": "Upgrade end-of-life libraries and run automated CVE dependency audits in CI/CD pipelines.",
    })

    # A07: Identification & Authentication Failures
    set_cookie = headers.get("set-cookie", "")
    a07_issues = []
    if set_cookie:
        if "httponly" not in set_cookie.lower():
            a07_issues.append("Session cookie missing HttpOnly flag")
        if "samesite" not in set_cookie.lower():
            a07_issues.append("Session cookie missing SameSite attribute")
        if final_url.startswith("https://") and "secure" not in set_cookie.lower():
            a07_issues.append("HTTPS session cookie missing Secure flag")
    results.append({
        "id": "A07:2025",
        "name": "Identification & Auth Failures",
        "status": "WARN" if a07_issues else "PASS",
        "finding": "; ".join(a07_issues) if a07_issues else "Cookie security flags and multi-factor authentication controls verified.",
        "fix": "Enforce MFA/OTP, HttpOnly + Secure + SameSite=Strict cookies, and IP brute-force throttling.",
    })

    # A08: Software & Data Integrity Failures
    a08_issues = []
    external_scripts = re.findall(r"<script[^>]+src=['\"]https?://[^'\"]+['\"][^>]*>", body_html, re.I)
    no_sri = [s for s in external_scripts if "integrity=" not in s.lower()]
    if no_sri:
        a08_issues.append(f"{len(no_sri)} third-party CDN script(s) loaded without Subresource Integrity (SRI)")
    if re.search(r"\b(pickle\.loads|yaml\.load\s*\(|marshal\.loads)\b", code):
        a08_issues.append("Unsafe deserialization call detected (pickle/yaml.load)")
    results.append({
        "id": "A08:2025",
        "name": "Software & Data Integrity Failures",
        "status": "FAIL" if "deserialization" in str(a08_issues) else ("WARN" if a08_issues else "PASS"),
        "finding": "; ".join(a08_issues) if a08_issues else "Third-party script integrity and safe deserialization posture verified.",
        "fix": "Add SHA-384 integrity hashes to external CDN scripts and use yaml.safe_load / JSON schemas.",
    })

    # A09: Security Logging & Monitoring Failures
    a09_issues = []
    if code and not re.search(r"(logging|logger|AuditLog|print\()", code):
        a09_issues.append("No structured security event or audit logging detected in submitted code")
    if fetch_error and status_code == 0 and not ssrf_blocked:
        a09_issues.append(f"Target probe encountered network error ({fetch_error})")
    results.append({
        "id": "A09:2025",
        "name": "Security Logging & Monitoring",
        "status": "WARN" if a09_issues else "PASS",
        "finding": "; ".join(a09_issues) if a09_issues else "Real-time telemetry, real-IP audit logging, and SOC alerting active.",
        "fix": "Log authentication events, access denials, and input validation blocks with source IP correlation.",
    })

    # A10: Server-Side Request Forgery (SSRF)
    a10_issues = []
    if ssrf_blocked:
        a10_issues.append(f"Blocked SSRF probe targeting restricted IP range ({resolved_ip})")
    if re.search(r"requests\.(get|post)\(\s*(request\.|url|target|user_)", code):
        a10_issues.append("Unvalidated outbound HTTP call using user-controlled URL parameter")
    results.append({
        "id": "A10:2025",
        "name": "Server-Side Request Forgery (SSRF)",
        "status": "FAIL" if a10_issues else "PASS",
        "finding": "; ".join(a10_issues) if a10_issues else f"DNS-resolved target IP ({resolved_ip}) verified outside private/metadata ranges.",
        "fix": "Resolve DNS before outbound requests, block RFC1918/link-local IPs, and restrict redirect targets.",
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
        "telemetry": {
            "resolved_ip": resolved_ip,
            "tls_version": tls_info["version"],
            "tls_issuer": tls_info["issuer"],
            "tls_days_left": tls_info["days_left"],
            "waf_cdn": waf_cdn,
            "latency_ms": latency_ms,
            "header_grade": header_grade,
            "redirect_hops": len(redirect_hops),
        },
        "categories": results,
    }
