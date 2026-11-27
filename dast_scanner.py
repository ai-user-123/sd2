"""
dast_scanner.py
-----------------
A from-scratch Dynamic Application Security Testing (DAST) engine, built on
top of `requests` only (no ZAP/Burp/sqlmap/nikto etc.).

SCOPE / SAFETY MODEL
---------------------
This tool is for testing applications YOU run locally/in a lab, that you
own or are explicitly authorized to test (e.g. a demo app you built from
one of the frameworks in targets.py, running on localhost or your own LAN).

It therefore:
  * Refuses to run against a host unless it resolves to a loopback/private
    address, UNLESS you pass --i-am-authorized (an explicit, logged
    acknowledgement that you have permission to test the target).
  * Only performs *non-destructive* probes: reflection checks, boolean/
    error-based signal detection, header/config checks. It does NOT attempt
    to dump database contents, write/modify server-side data, achieve code
    execution, perform denial-of-service, or brute force credentials.
  * "Exploitation" in this tool means "produced a reproducible proof-of-
    concept request/response pair that demonstrates the vulnerability is
    real and controllable", not "weaponized the vulnerability for data
    theft or system takeover."

Checks implemented:
  1. Reflected XSS probe (marker-based reflection, no JS execution needed)
  2. Error-based SQL injection probe (DB error signatures)
  3. Boolean-based blind SQL injection probe (differential response analysis)
  4. Path traversal probe (classic ../ sequences against file-serving params)
  5. Open redirect probe
  6. Security header audit (CSP, HSTS, X-Frame-Options, etc.)
  7. Server/version information disclosure
  8. HTTP method / verb tampering check
  9. Basic CSRF token presence check on forms
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import socket
import time
import uuid
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Optional
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse

import requests

requests.packages.urllib3.disable_warnings()  # noqa -- lab/self-signed certs are common


@dataclass
class DastFinding:
    check_id: str
    title: str
    severity: str
    cwe: str
    url: str
    evidence: str
    poc_request: str
    poc_response_snippet: str
    description: str
    recommendation: str


# ---------------------------------------------------------------------------
# Safety gate
# ---------------------------------------------------------------------------

def _is_private_or_loopback(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_private:
            return True
    return False


def assert_authorized(base_url: str, i_am_authorized: bool) -> None:
    host = urlparse(base_url).hostname or ""
    if _is_private_or_loopback(host) or i_am_authorized:
        return
    raise PermissionError(
        f"Refusing to scan '{base_url}': host does not look like localhost/a private "
        "lab address. Re-run with --i-am-authorized only if you own this system or "
        "have explicit written permission to test it."
    )


# ---------------------------------------------------------------------------
# HTTP helper
# ---------------------------------------------------------------------------

class HttpClient:
    def __init__(self, base_url: str, timeout: float = 8.0, rate_limit_s: float = 0.15):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.rate_limit_s = rate_limit_s
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "edu-dast-scanner/1.0 (authorized-testing)"})

    def get(self, path: str = "", params: Optional[dict] = None, **kw):
        time.sleep(self.rate_limit_s)
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        return self.session.get(url, params=params, timeout=self.timeout, verify=False, **kw)

    def request(self, method: str, path: str = "", **kw):
        time.sleep(self.rate_limit_s)
        url = urljoin(self.base_url + "/", path.lstrip("/"))
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("verify", False)
        return self.session.request(method, url, **kw)


def _poc_text(resp: requests.Response, max_len: int = 400) -> str:
    try:
        body = resp.text
    except Exception:
        body = ""
    snippet = body[:max_len].replace("\n", " ")
    return f"HTTP {resp.status_code} | {len(body)} bytes | {snippet}"


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

SQL_ERROR_SIGNATURES = [
    "sql syntax", "mysql_fetch", "odbc microsoft access", "sqlite3.operationalerror",
    "postgresql error", "unclosed quotation mark", "pg_query(", "sqlstate",
    "ora-01756", "you have an error in your sql syntax",
]


def check_reflected_xss(client: HttpClient, path: str, param: str) -> Optional[DastFinding]:
    marker = f"xssPOC{uuid.uuid4().hex[:8]}"
    payload = f"<script>/*{marker}*/</script>"
    resp = client.get(path, params={param: payload})
    if marker in resp.text and "<script>" in resp.text:
        return DastFinding(
            check_id="DAST-XSS-001", title="Reflected Cross-Site Scripting (XSS)",
            severity="High", cwe="CWE-79",
            url=resp.url, evidence=f"Marker '{marker}' reflected unescaped in response body.",
            poc_request=f"GET {path}?{param}={payload}",
            poc_response_snippet=_poc_text(resp),
            description="User-supplied input is echoed back into the HTML response without "
                         "output encoding, allowing injected script to run in a victim's browser.",
            recommendation="HTML-encode all untrusted output (e.g. use your framework's auto-escaping "
                            "template engine) and set a strict Content-Security-Policy as defense in depth.",
        )
    return None


def check_error_based_sqli(client: HttpClient, path: str, param: str) -> Optional[DastFinding]:
    payload = "'\""
    resp = client.get(path, params={param: payload})
    lower = resp.text.lower()
    for sig in SQL_ERROR_SIGNATURES:
        if sig in lower:
            return DastFinding(
                check_id="DAST-SQLI-001", title="Error-based SQL Injection",
                severity="Critical", cwe="CWE-89",
                url=resp.url, evidence=f"Database error signature '{sig}' leaked in response.",
                poc_request=f"GET {path}?{param}={payload}",
                poc_response_snippet=_poc_text(resp),
                description="A single quote/double-quote in the parameter broke the SQL query and the "
                             "raw database error was returned to the client, confirming unsanitized "
                             "input reaches a SQL statement.",
                recommendation="Use parameterized queries/prepared statements exclusively; never "
                                "concatenate user input into SQL; disable verbose DB error output in production.",
            )
    return None


def check_boolean_blind_sqli(client: HttpClient, path: str, param: str) -> Optional[DastFinding]:
    true_payload = "1' OR '1'='1"
    false_payload = "1' AND '1'='2"
    r_true = client.get(path, params={param: true_payload})
    r_false = client.get(path, params={param: false_payload})
    if len(r_true.text) != len(r_false.text) and abs(len(r_true.text) - len(r_false.text)) > 10:
        return DastFinding(
            check_id="DAST-SQLI-002", title="Boolean-based Blind SQL Injection",
            severity="Critical", cwe="CWE-89",
            url=r_true.url,
            evidence=(f"Always-true payload returned {len(r_true.text)} bytes; "
                      f"always-false payload returned {len(r_false.text)} bytes -- "
                      "response content measurably changes with query logic, confirming "
                      "the parameter influences a SQL WHERE clause."),
            poc_request=f"GET {path}?{param}={true_payload}  vs  GET {path}?{param}={false_payload}",
            poc_response_snippet=f"TRUE: {_poc_text(r_true)}\nFALSE: {_poc_text(r_false)}",
            description="The application behaves differently for logically-true vs logically-false "
                         "injected conditions, confirming blind SQL injection even with no visible errors.",
            recommendation="Use parameterized queries/prepared statements exclusively; apply strict "
                            "input validation/allow-lists on all parameters used in queries.",
        )
    return None


def check_path_traversal(client: HttpClient, path: str, param: str) -> Optional[DastFinding]:
    payload = "../" * 6 + "etc/passwd"
    resp = client.get(path, params={param: payload})
    if "root:x:0:0:" in resp.text or "root:*:0:0:" in resp.text:
        return DastFinding(
            check_id="DAST-TRAV-001", title="Path Traversal / Local File Disclosure",
            severity="Critical", cwe="CWE-22",
            url=resp.url, evidence="Contents of /etc/passwd were returned in the response body.",
            poc_request=f"GET {path}?{param}={payload}",
            poc_response_snippet=_poc_text(resp),
            description="A file/path parameter is used to read files from disk without canonicalization "
                         "or an allow-list, letting an attacker read arbitrary files readable by the server process.",
            recommendation="Canonicalize the resolved path and verify it is still inside an allow-listed "
                            "base directory before opening; reject any path containing '..' segments.",
        )
    return None


def check_open_redirect(client: HttpClient, path: str, param: str) -> Optional[DastFinding]:
    target = "https://example-attacker-controlled.test/"
    resp = client.get(path, params={param: target}, allow_redirects=False)
    loc = resp.headers.get("Location", "")
    if resp.status_code in (301, 302, 303, 307, 308) and target.rstrip("/") in loc:
        return DastFinding(
            check_id="DAST-REDIR-001", title="Open Redirect", severity="Medium", cwe="CWE-601",
            url=resp.url, evidence=f"Response redirected to attacker-supplied URL: {loc}",
            poc_request=f"GET {path}?{param}={target}",
            poc_response_snippet=f"HTTP {resp.status_code} Location: {loc}",
            description="The application redirects to a URL taken directly from user input, which can "
                         "be abused for phishing (the link appears to originate from a trusted domain).",
            recommendation="Validate redirect targets against an allow-list of known-good paths/domains, "
                            "or use indirect reference tokens instead of raw URLs.",
        )
    return None


SECURITY_HEADERS = {
    "Content-Security-Policy": ("Medium", "CWE-1021", "Missing CSP allows a wider range of injected-content attacks."),
    "X-Frame-Options": ("Low", "CWE-1021", "Missing clickjacking protection."),
    "Strict-Transport-Security": ("Medium", "CWE-319", "Missing HSTS can allow protocol downgrade on HTTPS deployments."),
    "X-Content-Type-Options": ("Low", "CWE-16", "Missing nosniff can allow MIME-type confusion attacks."),
}


def check_security_headers(client: HttpClient, path: str = "") -> List[DastFinding]:
    resp = client.get(path)
    out = []
    for header, (sev, cwe, desc) in SECURITY_HEADERS.items():
        if header not in resp.headers:
            out.append(DastFinding(
                check_id=f"DAST-HDR-{header}", title=f"Missing security header: {header}",
                severity=sev, cwe=cwe, url=resp.url,
                evidence=f"'{header}' not present in response headers.",
                poc_request=f"GET {path}", poc_response_snippet=_poc_text(resp, 200),
                description=desc,
                recommendation=f"Set an appropriate '{header}' response header on all HTTP responses.",
            ))
    server_hdr = resp.headers.get("Server", "")
    if any(ch.isdigit() for ch in server_hdr):
        out.append(DastFinding(
            check_id="DAST-INFO-001", title="Server version disclosure", severity="Low", cwe="CWE-200",
            url=resp.url, evidence=f"Server header discloses version info: '{server_hdr}'",
            poc_request=f"GET {path}", poc_response_snippet=f"Server: {server_hdr}",
            description="The Server header reveals specific software/version info, helping attackers "
                         "fingerprint known vulnerabilities for that exact version.",
            recommendation="Suppress or genericize the Server header in production configuration.",
        ))
    return out


def check_verb_tampering(client: HttpClient, path: str) -> Optional[DastFinding]:
    # Hard, explicit per-request timeout (belt-and-braces alongside the
    # session's own timeout): some minimal/embedded HTTP libraries (seen in
    # practice with at least one lightweight C++ server) do not implement a
    # handler for uncommon verbs like TRACE and can stall the connection
    # instead of returning an error. We cap this single check tightly so a
    # misbehaving server can't stall the whole scan.
    resp = client.request("TRACE", path, timeout=3.0)
    if resp.status_code == 200 and "TRACE" in resp.text.upper():
        return DastFinding(
            check_id="DAST-HTTP-001", title="HTTP TRACE method enabled (XST risk)", severity="Low",
            cwe="CWE-16", url=resp.url, evidence="Server echoed back the TRACE request body.",
            poc_request=f"TRACE {path}", poc_response_snippet=_poc_text(resp),
            description="HTTP TRACE is enabled, which can assist Cross-Site Tracing (XST) attacks "
                         "against cookies marked HttpOnly in some older browsers/configs.",
            recommendation="Disable the TRACE/TRACK HTTP methods at the server/reverse-proxy level.",
        )
    return None


def check_csrf_token_presence(client: HttpClient, path: str) -> Optional[DastFinding]:
    resp = client.get(path)
    has_form = "<form" in resp.text.lower()
    has_token = ("csrf" in resp.text.lower()) or ("_token" in resp.text.lower())
    if has_form and not has_token:
        return DastFinding(
            check_id="DAST-CSRF-001", title="Form without visible CSRF token", severity="Medium",
            cwe="CWE-352", url=resp.url,
            evidence="A <form> element was found with no csrf/_token field detected in the HTML.",
            poc_request=f"GET {path}", poc_response_snippet=_poc_text(resp),
            description="State-changing forms without anti-CSRF tokens can be submitted cross-site, "
                         "forcing an authenticated victim's browser to perform unwanted actions.",
            recommendation="Add per-session (or per-request) CSRF tokens validated server-side on every "
                            "state-changing request, and set cookies with SameSite=Lax/Strict.",
        )
    return None


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def _normalize_path(base_path: str, href_or_action: str) -> Optional[str]:
    """Resolve a possibly-relative link/form-action against base_path into a
    same-origin path we can scan. Returns None for external/non-http links."""
    if href_or_action.startswith(("http://", "https://", "//", "mailto:", "javascript:", "#")):
        return None
    parsed = urlparse(urljoin("/" + base_path.lstrip("/"), href_or_action))
    return parsed.path or "/"


def discover_targets(client: HttpClient, start_path: str = "", max_pages: int = 12) -> Dict[str, set]:
    """Crawl same-origin links and forms up to `max_pages` pages (depth-limited,
    no external fetches) and return {path: {param_names}} so checks run against
    the actual endpoints that accept input, not just the start page."""
    to_visit = [start_path or "/"]
    visited: set = set()
    targets: Dict[str, set] = {}

    while to_visit and len(visited) < max_pages:
        path = to_visit.pop(0)
        if path in visited:
            continue
        visited.add(path)
        try:
            resp = client.get(path)
        except requests.RequestException:
            continue

        # Existing query-string params on this page's own URL (if any)
        own_q = parse_qs(urlparse(resp.url).query)
        if own_q:
            targets.setdefault(path, set()).update(own_q.keys())

        # <form action="..."> ... <input name="..."> ...
        for form_match in re.finditer(r"<form\b([^>]*)>(.*?)</form>", resp.text, re.IGNORECASE | re.DOTALL):
            attrs, form_body = form_match.group(1), form_match.group(2)
            action_match = re.search(r'action=["\']([^"\']*)["\']', attrs, re.IGNORECASE)
            action = action_match.group(1) if action_match else path
            form_path = _normalize_path(path, action) if action else path
            if form_path is None:
                continue
            input_names = re.findall(r'name=["\']([a-zA-Z0-9_\[\]]+)["\']', form_body)
            if input_names:
                targets.setdefault(form_path, set()).update(input_names)
            if form_path not in visited:
                to_visit.append(form_path)

        # <a href="..."> same-origin links, to find more pages worth crawling
        for href in re.findall(r'href=["\']([^"\']+)["\']', resp.text, re.IGNORECASE):
            linked_path = _normalize_path(path, href)
            if linked_path and linked_path not in visited:
                to_visit.append(linked_path)
                q = parse_qs(urlparse(urljoin("/" + path.lstrip("/"), href)).query)
                if q:
                    targets.setdefault(linked_path, set()).update(q.keys())

    if not targets:
        # Nothing discovered at all (e.g. a bare JSON API) -- fall back to a
        # short list of common parameter names on the start path so the scan
        # still attempts something rather than reporting zero coverage.
        targets[start_path or "/"] = {"id", "q", "search", "file", "page", "redirect", "url", "name"}

    return targets


# Category names used by --only / `only=` to select a subset of checks.
# "sqli" covers both the error-based and boolean-blind SQLi probes.
ALL_CHECK_CATEGORIES = {"headers", "verb", "csrf", "xss", "sqli", "traversal", "redirect"}

# Per-parameter checks, each tagged with the category it belongs to.
_PARAM_CHECKS = [
    ("xss", check_reflected_xss),
    ("sqli", check_error_based_sqli),
    ("sqli", check_boolean_blind_sqli),
    ("traversal", check_path_traversal),
    ("redirect", check_open_redirect),
]


def run_dast(base_url: str, path: str = "", i_am_authorized: bool = False,
             skip_verb_check: bool = False,
             only: Optional[List[str]] = None) -> List[DastFinding]:
    """
    only: optional list of category names to restrict the scan to, e.g.
    ["csrf", "sqli"]. Valid names: headers, verb, csrf, xss, sqli, traversal,
    redirect. None (default) runs everything.
    """
    assert_authorized(base_url, i_am_authorized)
    client = HttpClient(base_url)
    findings: List[DastFinding] = []

    enabled = set(only) if only else set(ALL_CHECK_CATEGORIES)
    unknown = enabled - ALL_CHECK_CATEGORIES
    if unknown:
        raise ValueError(f"Unknown check categor{'y' if len(unknown)==1 else 'ies'}: "
                          f"{', '.join(sorted(unknown))}. Valid: {', '.join(sorted(ALL_CHECK_CATEGORIES))}")

    if "headers" in enabled:
        try:
            findings.extend(check_security_headers(client, path))
        except Exception as e:
            print(f"[warn] security header check failed: {e}")

    if "verb" in enabled and not skip_verb_check:
        try:
            vt = check_verb_tampering(client, path)
            if vt:
                findings.append(vt)
        except Exception as e:
            # Some minimal/embedded HTTP servers mishandle uncommon verbs
            # (e.g. TRACE) rather than cleanly erroring -- don't let that
            # take down the rest of the scan.
            print(f"[warn] verb-tampering check failed or timed out, skipping: {e}")

    if "csrf" in enabled:
        try:
            cs = check_csrf_token_presence(client, path)
            if cs:
                findings.append(cs)
        except Exception as e:
            print(f"[warn] CSRF token check failed: {e}")

    needs_params = enabled & {"xss", "sqli", "traversal", "redirect"}
    if needs_params:
        try:
            targets = discover_targets(client, path)
        except Exception as e:
            print(f"[warn] crawl/discovery failed, falling back to start path only: {e}")
            targets = {path or "/": {"id", "q", "search", "file", "page", "redirect", "url", "name"}}

        active_checks = [fn for cat, fn in _PARAM_CHECKS if cat in enabled]
        for target_path, params in targets.items():
            for param in sorted(params):
                for check in active_checks:
                    try:
                        result = check(client, target_path, param)
                    except Exception:
                        continue
                    if result:
                        findings.append(result)

    return findings


def findings_to_dicts(findings: List[DastFinding]) -> List[Dict]:
    return [asdict(f) for f in findings]


if __name__ == "__main__":
    import json

    ap = argparse.ArgumentParser(description="Educational DAST scanner (no ZAP/Burp dependency)")
    ap.add_argument("base_url", help="e.g. http://127.0.0.1:8080")
    ap.add_argument("--path", default="", help="Path to scan, default '/'")
    ap.add_argument("--i-am-authorized", action="store_true",
                     help="Confirm you own/are authorized to test a non-local target")
    ap.add_argument("--skip-verb-check", action="store_true",
                     help="Skip the HTTP TRACE/verb-tampering check (some minimal servers mishandle it)")
    ap.add_argument("--only", default=None,
                     help="Comma-separated list of checks to run, e.g. 'csrf,sqli'. "
                          f"Valid: {','.join(sorted(ALL_CHECK_CATEGORIES))}. Default: all.")
    ap.add_argument("-o", "--output", default="dast_findings.json")
    args = ap.parse_args()

    only_list = [c.strip() for c in args.only.split(",")] if args.only else None
    results = run_dast(args.base_url, args.path, args.i_am_authorized, args.skip_verb_check, only_list)
    with open(args.output, "w") as f:
        json.dump(findings_to_dicts(results), f, indent=2)
    print(f"Scanned: {args.base_url}{args.path}")
    print(f"Findings: {len(results)} -> saved to {args.output}")