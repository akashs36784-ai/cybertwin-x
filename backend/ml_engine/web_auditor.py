import re
import ssl
import time
import socket
import urllib.request
import urllib.error
from urllib.parse import urlparse, urljoin
from html.parser import HTMLParser


class LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.scripts = []
        self.meta_refreshes = []

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        if tag == "a" and "href" in attr_dict:
            self.links.append(attr_dict["href"])
        elif tag == "script" and "src" in attr_dict:
            self.scripts.append(attr_dict["src"])
        elif tag == "meta":
            http_equiv = attr_dict.get("http-equiv", "").lower()
            if http_equiv == "refresh" and "content" in attr_dict:
                self.meta_refreshes.append(attr_dict["content"])


class TraceRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.hops = []
        self.visited = []
        self.loop_detected = False
        self.loop_reason = ""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        current_url = req.full_url
        self.hops.append({
            "step": len(self.hops) + 1,
            "from": current_url,
            "to": newurl,
            "status": code
        })

        if newurl == current_url:
            self.loop_detected = True
            self.loop_reason = f"Self-Redirect Loop detected: {current_url} redirects to itself (HTTP {code})"
            raise urllib.error.HTTPError(newurl, code, self.loop_reason, headers, fp)

        if newurl in self.visited:
            self.loop_detected = True
            self.loop_reason = f"Circular Redirect Loop detected: {newurl} repeated in chain after {len(self.hops)} hops"
            raise urllib.error.HTTPError(newurl, code, self.loop_reason, headers, fp)

        if len(self.hops) >= 10:
            self.loop_detected = True
            self.loop_reason = "Infinite Redirect Chain: Exceeded maximum 10 redirect hops"
            raise urllib.error.HTTPError(newurl, code, self.loop_reason, headers, fp)

        self.visited.append(current_url)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def audit_website_url(raw_url: str) -> dict:
    target_url = raw_url.strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    parsed = urlparse(target_url)
    if not parsed.netloc:
        return {
            "url": target_url,
            "reachable": False,
            "status_code": 0,
            "latency_ms": 0,
            "risk_score": 100,
            "redirect_hops": [],
            "loops": [{"severity": "CRITICAL", "issue": "Invalid URL format provided"}],
            "errors": [{"severity": "CRITICAL", "issue": "Host/domain missing in URL"}],
            "security_warnings": []
        }

    tracer = TraceRedirectHandler()
    tracer.visited.append(target_url)

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(tracer, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(
        target_url,
        headers={"User-Agent": "CyberTwin-X-WebAuditor/2.0"}
    )

    loops = []
    errors = []
    security_warnings = []
    status_code = 0
    html_body = ""
    headers_dict = {}
    final_url = target_url

    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=7) as resp:
            status_code = resp.getcode()
            final_url = resp.geturl()
            headers_dict = {k.lower(): v for k, v in resp.headers.items()}
            content_type = headers_dict.get("content-type", "")
            if "text/html" in content_type:
                html_body = resp.read(250000).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        status_code = e.code
        if tracer.loop_detected:
            loops.append({"severity": "CRITICAL", "issue": tracer.loop_reason})
        else:
            sev = "CRITICAL" if e.code >= 500 else "HIGH"
            errors.append({"severity": sev, "issue": f"HTTP {e.code} Error: {e.reason} at {e.url}"})
    except urllib.error.URLError as e:
        reason_str = str(e.reason)
        if isinstance(e.reason, socket.timeout) or "timed out" in reason_str.lower():
            errors.append({"severity": "HIGH", "issue": "Connection Timeout: Target server took longer than 7s to respond"})
        else:
            errors.append({"severity": "CRITICAL", "issue": f"DNS / Network Unreachable Error: {reason_str}"})
    except Exception as e:
        errors.append({"severity": "HIGH", "issue": f"Unexpected Connection Failure: {str(e)}"})

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)

    if latency_ms > 3000 and status_code > 0:
        errors.append({"severity": "MEDIUM", "issue": f"High Server Latency detected ({latency_ms} ms) - possible bottleneck"})

    # Check Security Headers if response succeeded
    if status_code > 0:
        required_headers = {
            "strict-transport-security": "Missing HSTS header (vulnerable to SSL stripping)",
            "content-security-policy": "Missing Content-Security-Policy (XSS risk)",
            "x-frame-options": "Missing X-Frame-Options (Clickjacking risk)",
            "x-content-type-options": "Missing X-Content-Type-Options (MIME sniffing risk)"
        }
        for h_key, msg in required_headers.items():
            if h_key not in headers_dict:
                security_warnings.append({"severity": "MEDIUM", "issue": msg})

    # Inspect HTML for client-side redirect loops & broken links
    if html_body:
        parser = LinkExtractor()
        try:
            parser.feed(html_body)
        except Exception:
            pass

        for meta_c in parser.meta_refreshes:
            loops.append({"severity": "HIGH", "issue": f"HTML Meta-Refresh Redirect detected (content='{meta_c}') - potential client loop"})

        js_redirects = re.findall(r"(?:window\.location|location\.href|location\.replace)\s*=\s*['\"]([^'\"]+)['\"]", html_body)
        for dest in js_redirects:
            resolved_js = urljoin(final_url, dest)
            if resolved_js.rstrip("/") == final_url.rstrip("/"):
                loops.append({"severity": "CRITICAL", "issue": f"JavaScript Self-Redirect Loop detected pointing back to {resolved_js}"})
            else:
                security_warnings.append({"severity": "LOW", "issue": f"Client-side JS redirect found towards {resolved_js}"})

        # Probe up to 6 internal links/scripts for 404/500 errors or self-loops
        checked = set()
        candidates = [(u, "Anchor Link") for u in parser.links[:8]] + [(s, "Script Asset") for s in parser.scripts[:4]]
        for raw_link, kind in candidates:
            if not raw_link or raw_link.startswith(("#", "mailto:", "tel:", "javascript:")):
                continue
            full_link = urljoin(final_url, raw_link)
            if full_link in checked or len(checked) >= 6:
                continue
            checked.add(full_link)

            if full_link.rstrip("/") == final_url.rstrip("/") and raw_link not in ("/", "./"):
                loops.append({"severity": "LOW", "issue": f"Self-looping {kind} points back to current page: {raw_link}"})

            try:
                sub_req = urllib.request.Request(full_link, method="HEAD", headers={"User-Agent": "CyberTwin-X-WebAuditor/2.0"})
                with opener.open(sub_req, timeout=2.5) as sub_resp:
                    if sub_resp.getcode() >= 400:
                        errors.append({"severity": "MEDIUM", "issue": f"Broken {kind} (HTTP {sub_resp.getcode()}): {full_link}"})
            except urllib.error.HTTPError as he:
                if he.code in (404, 500, 502, 503):
                    errors.append({"severity": "MEDIUM", "issue": f"Broken {kind} (HTTP {he.code}): {full_link}"})
            except Exception:
                pass

    risk_score = min(100, (len(loops) * 35) + (len(errors) * 25) + (len(security_warnings) * 6))

    return {
        "url": target_url,
        "final_url": final_url,
        "reachable": status_code > 0,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "risk_score": risk_score,
        "redirect_hops": tracer.hops,
        "loops": loops,
        "errors": errors,
        "security_warnings": security_warnings
    }
