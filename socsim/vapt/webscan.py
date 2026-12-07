"""Web application scanner - OWASP WSTG-aligned checks.

Passive: security headers, cookie flags, version disclosure, CORS, HTTP methods, directory listing.
Discovery: sensitive files (with content verification + soft-404 baseline), crawler (links + forms).
Active (safe payloads only, no destructive actions): reflected XSS, error/boolean SQLi,
path traversal, OS command injection, open redirect.
"""
from __future__ import annotations

import difflib
import re
import uuid
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests
import urllib3

from ..models import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
UA = "Mozilla/5.0 (socsim-vapt/1.0; authorized security assessment)"

SECURITY_HEADERS = {
    "strict-transport-security": ("Missing HSTS header", "low", "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.", True),
    "content-security-policy": ("Missing Content-Security-Policy", "medium", "Define a restrictive CSP (default-src 'self'; object-src 'none'; frame-ancestors 'none').", False),
    "x-frame-options": ("Missing clickjacking protection (X-Frame-Options)", "low", "Add 'X-Frame-Options: DENY' or CSP frame-ancestors.", False),
    "x-content-type-options": ("Missing X-Content-Type-Options", "low", "Add 'X-Content-Type-Options: nosniff'.", False),
    "referrer-policy": ("Missing Referrer-Policy", "info", "Add 'Referrer-Policy: strict-origin-when-cross-origin'.", False),
}

# path, must-contain regex (None = status 200 + not soft-404), severity, title, remediation
SENSITIVE = [
    ("/.git/HEAD", r"^ref: refs/", "high", "Git repository exposed", "Block access to /.git; source + secrets can be fully reconstructed (git-dumper)."),
    ("/.git/config", r"\[core\]", "high", "Git config exposed", "Block access to /.git."),
    ("/.env", r"(?m)^[A-Z_]{3,}=", "critical", "Environment file (.env) with secrets exposed", "Remove from web root, rotate every secret in it."),
    ("/.svn/entries", r"^\d+\s", "high", "SVN metadata exposed", "Block access to /.svn."),
    ("/.DS_Store", r"Bud1", "low", ".DS_Store file exposed (directory listing leak)", "Delete and block dotfiles."),
    ("/config.php.bak", r"<\?php|\$db", "high", "Backup of config file exposed", "Remove backup files from web root."),
    ("/backup.zip", r"^PK", "high", "Backup archive downloadable", "Remove backups from web root."),
    ("/backup.sql", r"(?i)(insert into|create table)", "critical", "Database dump downloadable", "Remove dumps; rotate credentials."),
    ("/phpinfo.php", r"(?i)phpinfo\(\)|PHP Version", "medium", "phpinfo() page exposed", "Remove phpinfo pages."),
    ("/server-status", r"Apache Server Status", "medium", "Apache server-status exposed", "Restrict mod_status to localhost."),
    ("/console", r"(?i)werkzeug|interactive console", "critical", "Werkzeug debug console exposed (RCE)", "Never run with debug=True in production."),
    ("/actuator/env", r"propertySources|activeProfiles", "high", "Spring Boot actuator /env exposed", "Restrict actuator endpoints."),
    ("/actuator/heapdump", None, "critical", "Spring Boot heapdump exposed", "Restrict actuator endpoints; heap dumps contain secrets."),
    ("/.htpasswd", r"^\w+:\$?", "high", ".htpasswd exposed", "Move outside web root."),
    ("/wp-config.php.bak", r"DB_PASSWORD", "critical", "WordPress config backup exposed", "Remove; rotate DB password."),
    ("/.aws/credentials", r"aws_access_key_id", "critical", "AWS credentials exposed", "Remove, rotate keys, check CloudTrail."),
    ("/swagger.json", r"\"swagger\"|\"openapi\"", "info", "API specification exposed", "Confirm this is intended to be public."),
    ("/openapi.json", r"\"openapi\"", "info", "API specification exposed", "Confirm this is intended to be public."),
    ("/robots.txt", r"(?i)disallow", "info", "robots.txt present (review for sensitive paths)", "Do not rely on robots.txt to hide content."),
    ("/admin", None, "info", "Admin interface reachable", "Restrict admin panels by IP/VPN and enforce MFA."),
]

SQL_ERRORS = [r"SQL syntax.*MySQL", r"Warning.*mysql_", r"valid MySQL result", r"MariaDB server version",
              r"PostgreSQL.*ERROR", r"pg_query\(\)", r"ORA-\d{5}", r"Microsoft OLE DB Provider for SQL Server",
              r"Unclosed quotation mark after the character string", r"SQLite3?::", r"sqlite3\.OperationalError",
              r"SQLSTATE\[", r"unrecognized token:", r"near \".*\": syntax error", r"syntax error at or near"]


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self._form = set(), [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link") and a.get("href"):
            self.links.add(a["href"])
        elif tag in ("script", "iframe", "img") and a.get("src"):
            self.links.add(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": {}}
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None and a.get("name"):
            if a.get("type", "").lower() not in ("submit", "button", "image"):
                self._form["inputs"][a["name"]] = a.get("value") or "test"

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


class WebScanner:
    def __init__(self, base_url: str, timeout=5.0, max_pages=40, log=print, active=True, proxy: str | None = None):
        u = urlparse(base_url)
        self.base = f"{u.scheme}://{u.netloc}"
        self.start = base_url
        self.host = u.hostname
        self.port = u.port or (443 if u.scheme == "https" else 80)
        self.timeout, self.max_pages, self.log, self.active = timeout, max_pages, log, active
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA
        self.s.verify = False
        self.s.trust_env = False          # never leak target traffic through ambient HTTP(S)_PROXY
        if proxy:                          # explicit proxy, e.g. Burp: http://127.0.0.1:8080
            self.s.proxies = {"http": proxy, "https": proxy}
        self.findings: list[Finding] = []
        self._seen_titles = set()
        self.soft404 = None

    # ------------------------------------------------------------------ util
    def req(self, method, url, **kw):
        kw.setdefault("timeout", self.timeout)
        kw.setdefault("allow_redirects", False)
        try:
            return self.s.request(method, url, **kw)
        except requests.RequestException:
            return None

    def add(self, title, severity, category, desc, evidence, remediation, url=None, cvss=None, cwe=None, dedupe=None):
        key = dedupe or (title, url)
        if key in self._seen_titles:
            return
        self._seen_titles.add(key)
        self.findings.append(Finding(
            target=url or self.start, port=self.port, service="http", title=title, severity=severity,
            category=category, description=desc + (f" ({cwe})" if cwe else ""), evidence=str(evidence)[:2000],
            remediation=remediation, cvss=cvss))

    # ------------------------------------------------------------------ run
    def run(self) -> list[Finding]:
        r = self.req("GET", self.start, allow_redirects=True)
        if r is None:
            self.log(f"[web] {self.start} unreachable")
            return self.findings
        self.log(f"[web] {self.start} -> HTTP {r.status_code}, {len(r.content)} bytes")
        self.passive(r)
        self.cors()
        self.methods()
        self.discovery()
        pages, injectables = self.crawl(r.url)
        self.log(f"[web] crawled {len(pages)} pages, {len(injectables)} injection points")
        for p in pages:
            if "Index of /" in p[1]:
                self.add("Directory listing enabled", "medium", "misconfiguration",
                         "Web server lists directory contents.", p[0], "Disable autoindex/Options -Indexes.", url=p[0], cwe="CWE-548")
        if self.active:
            for point in injectables:
                self.active_tests(point)
        return self.findings

    # ------------------------------------------------------------------ passive
    def passive(self, r):
        h = {k.lower(): v for k, v in r.headers.items()}
        is_https = r.url.startswith("https")
        for name, (title, sev, fix, https_only) in SECURITY_HEADERS.items():
            if https_only and not is_https:
                continue
            if name not in h:
                self.add(title, sev, "security-headers", f"Response lacks the {name} header.", f"GET {r.url} headers: {dict(r.headers)}", fix, dedupe=title)
        if "content-security-policy" in h and re.search(r"unsafe-inline|unsafe-eval|\*", h["content-security-policy"]):
            self.add("Weak Content-Security-Policy", "low", "security-headers", "CSP allows unsafe-inline/unsafe-eval or wildcards.",
                     h["content-security-policy"], "Use nonces/hashes instead of unsafe-inline.")
        for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            if hdr in h and re.search(r"\d", h[hdr]):
                self.add(f"Version disclosure via {hdr} header", "low", "information-disclosure",
                         "Exact software versions help attackers pick exploits.", f"{hdr}: {h[hdr]}",
                         "Suppress version banners (ServerTokens Prod, expose_php Off).", dedupe=hdr)
        for c in r.cookies:
            flags = []
            if not c.secure and is_https:
                flags.append("Secure")
            if not c.has_nonstandard_attr("HttpOnly") and not c.has_nonstandard_attr("httponly"):
                flags.append("HttpOnly")
            raw = r.headers.get("set-cookie", "")
            if "samesite" not in raw.lower():
                flags.append("SameSite")
            if flags:
                self.add(f"Cookie '{c.name}' missing {', '.join(flags)}", "medium" if "HttpOnly" in flags else "low",
                         "session-management", "Session cookies without these flags are exposed to XSS theft / CSRF / sniffing.",
                         raw[:300], "Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax", cwe="CWE-1004")
        if not is_https:
            self.add("Site served over cleartext HTTP", "medium", "cryptography",
                     "Credentials and session tokens travel unencrypted.", r.url, "Serve over HTTPS and redirect HTTP->HTTPS.", cvss=5.3)

    def cors(self):
        evil = "https://evil-origin.example"
        r = self.req("GET", self.start, headers={"Origin": evil})
        if r is None:
            return
        acao, acac = r.headers.get("Access-Control-Allow-Origin", ""), r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == evil and acac.lower() == "true":
            self.add("CORS: arbitrary origin reflected with credentials", "high", "access-control",
                     "Any website can read authenticated responses from this origin.", f"ACAO: {acao}; ACAC: {acac}",
                     "Validate Origin against an explicit allowlist.", cvss=8.1, cwe="CWE-942")
        elif acao == evil:
            self.add("CORS: arbitrary origin reflected", "medium", "access-control",
                     "Origin is reflected without validation.", f"ACAO: {acao}", "Use an allowlist.", cwe="CWE-942")
        elif acao == "null":
            self.add("CORS: 'null' origin allowed", "medium", "access-control", "Sandboxed iframes can read responses.",
                     "ACAO: null", "Never allow the null origin.")

    def methods(self):
        r = self.req("OPTIONS", self.start)
        allow = (r.headers.get("Allow", "") if r is not None else "").upper()
        risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow]
        if risky:
            self.add(f"Risky HTTP methods enabled: {', '.join(risky)}", "low", "misconfiguration",
                     "Unneeded methods increase attack surface (TRACE -> XST, PUT -> file upload).", f"Allow: {allow}",
                     "Disable unused methods.")
        r = self.req("TRACE", self.start, headers={"X-Socsim-Trace": "probe"})
        if r is not None and r.status_code == 200 and "X-Socsim-Trace" in r.text:
            self.add("HTTP TRACE enabled (Cross-Site Tracing)", "low", "misconfiguration", "TRACE echoes request headers.",
                     r.text[:200], "Disable TRACE (TraceEnable Off).")

    # ------------------------------------------------------------------ discovery
    def discovery(self):
        rnd = self.req("GET", f"{self.base}/{uuid.uuid4().hex}")
        if rnd is not None and rnd.status_code == 200:
            self.soft404 = rnd.text
        found = 0
        for path, rx, sev, title, fix in SENSITIVE:
            url = self.base + path
            r = self.req("GET", url)
            if r is None or r.status_code != 200 or not r.content:
                continue
            body = r.content[:20000].decode(errors="replace")
            if rx is None:
                if self.soft404 and difflib.SequenceMatcher(None, body[:2000], self.soft404[:2000]).quick_ratio() > 0.9:
                    continue
            elif not re.search(rx, body):
                continue
            found += 1
            self.add(title, sev, "sensitive-exposure", f"{path} is publicly accessible.",
                     f"GET {url} -> 200\n{body[:400]}", fix, url=url,
                     cvss={"critical": 9.1, "high": 7.5, "medium": 5.3, "low": 3.1}.get(sev))
        self.log(f"[web] sensitive-file discovery: {found} hits")

    def crawl(self, start):
        pages, queue, seen, points = [], [start], set(), []
        point_keys = set()
        while queue and len(seen) < self.max_pages:
            url = queue.pop(0).split("#")[0]
            if url in seen:
                continue
            seen.add(url)
            u = urlparse(url)
            if u.query:   # every parameterised URL is an injection point, whatever it returns
                key = ("get", u.path, tuple(sorted(k for k, _ in parse_qsl(u.query))))
                if key not in point_keys:
                    point_keys.add(key)
                    points.append({"method": "get", "url": urlunparse(u._replace(query="")), "params": dict(parse_qsl(u.query))})
            r = self.req("GET", url, allow_redirects=True)
            if r is None or ("html" not in r.headers.get("Content-Type", "") and not r.text.lstrip().startswith("<")):
                continue
            pages.append((url, r.text))
            p = _LinkParser()
            try:
                p.feed(r.text)
            except Exception:
                continue
            for link in p.links:
                full = urljoin(url, link)
                if urlparse(full).netloc == urlparse(self.base).netloc and not re.search(r"\.(png|jpe?g|gif|css|svg|ico|woff2?|pdf|zip)$", full, re.I):
                    queue.append(full)
            for f in p.forms:
                action = urljoin(url, f["action"] or url)
                if urlparse(action).netloc != urlparse(self.base).netloc or not f["inputs"]:
                    continue
                key = (f["method"], urlparse(action).path, tuple(sorted(f["inputs"])))
                if key not in point_keys:
                    point_keys.add(key)
                    points.append({"method": f["method"], "url": action, "params": dict(f["inputs"])})
        return pages, points

    # ------------------------------------------------------------------ active
    def _send(self, point, params):
        if point["method"] == "post":
            return self.req("POST", point["url"], data=params, allow_redirects=False)
        return self.req("GET", point["url"], params=params, allow_redirects=False)

    def active_tests(self, point):
        base = self._send(point, point["params"])
        base_text = base.text if base is not None else ""
        where = f"{point['method'].upper()} {point['url']}"
        for name, orig in point["params"].items():
            # --- reflected XSS
            marker = "scx" + uuid.uuid4().hex[:6]
            payload = f'{marker}"><svg/onload=alert(1)>'
            r = self._send(point, {**point["params"], name: payload})
            if r is not None and f'"><svg/onload=alert(1)>' in r.text and marker in r.text:
                self.add(f"Reflected XSS in parameter '{name}'", "high", "injection",
                         "User input is reflected into HTML without encoding.", f"{where} {name}={payload}",
                         "Context-aware output encoding; CSP; template auto-escaping.", url=point["url"], cvss=6.1, cwe="CWE-79",
                         dedupe=("xss", point["url"], name))
            # --- SQLi error based
            for probe in ("'", '"', "1'\"", "\\"):
                r = self._send(point, {**point["params"], name: f"{orig}{probe}"})
                if r is None:
                    continue
                err = next((e for e in SQL_ERRORS if re.search(e, r.text, re.I) and not re.search(e, base_text, re.I)), None)
                if err or (r.status_code >= 500 and (base is not None and base.status_code < 500)):
                    sev, conf = ("critical", "DB error message returned") if err else ("medium", "HTTP 500 on quote injection")
                    self.add(f"SQL injection in parameter '{name}'" if err else f"Possible SQL injection in '{name}' (500 on quote)",
                             sev, "injection", f"{conf}. Attacker can read/modify the database and often achieve RCE.",
                             f"{where} {name}={orig}{probe}\n{(re.search(err, r.text, re.I).group(0) if err else r.status_code)}",
                             "Use parameterised queries / ORM; least-privilege DB account.", url=point["url"],
                             cvss=9.8 if err else 6.5, cwe="CWE-89", dedupe=("sqli", point["url"], name))
                    break
            else:
                self._boolean_sqli(point, name, orig, base_text, where)
            # --- path traversal
            if re.search(r"(?i)file|path|page|doc|template|include|dir|name|img", name):
                for tp in ("../../../../../../etc/passwd", "....//....//....//....//etc/passwd", "/etc/passwd"):
                    r = self._send(point, {**point["params"], name: tp})
                    if r is not None and re.search(r"root:.*:0:0:", r.text):
                        self.add(f"Path traversal / LFI in parameter '{name}'", "critical", "injection",
                                 "Arbitrary file read on the server.", f"{where} {name}={tp}\n" + re.search(r"root:.*", r.text).group(0),
                                 "Map user input to an allowlist of files; never concatenate into paths.", url=point["url"], cvss=7.5, cwe="CWE-22",
                                 dedupe=("lfi", point["url"], name))
                        break
            # --- OS command injection ($((7*191)) evaluates to 1337 only if a shell runs it)
            for cp in (f"{orig};echo scx$((7*191))", f"{orig}|echo scx$((7*191))", f"{orig}$(echo scx$((7*191)))"):
                r = self._send(point, {**point["params"], name: cp})
                if r is not None and "scx1337" in r.text and "scx1337" not in base_text:
                    self.add(f"OS command injection in parameter '{name}'", "critical", "injection",
                             "User input reaches a system shell - full server compromise.", f"{where} {name}={cp} -> 'scx1337' in response",
                             "Never pass input to a shell; use exec-style APIs with argument arrays + allowlists.",
                             url=point["url"], cvss=9.8, cwe="CWE-78", dedupe=("cmdi", point["url"], name))
                    break
            # --- open redirect
            if re.search(r"(?i)url|redirect|next|return|goto|dest|continue|target", name):
                r = self._send(point, {**point["params"], name: "https://redirect-probe.example/"})
                if r is not None and r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location", "").startswith("https://redirect-probe.example"):
                    self.add(f"Open redirect via '{name}'", "medium", "redirect",
                             "Attackers can bounce victims through this trusted domain to phishing sites.",
                             f"{where} {name}=https://redirect-probe.example/ -> Location: {r.headers['Location']}",
                             "Only redirect to relative paths or an allowlist.", url=point["url"], cvss=6.1, cwe="CWE-601",
                             dedupe=("redir", point["url"], name))

    def _boolean_sqli(self, point, name, orig, base_text, where):
        pairs = [(f"{orig}' AND '1'='1", f"{orig}' AND '1'='2"), (f"{orig} AND 1=1", f"{orig} AND 1=2"),
                 (f"{orig}' OR '1'='1", f"{orig}' OR '1'='2")]
        for t, f in pairs:
            rt, rf = self._send(point, {**point["params"], name: t}), self._send(point, {**point["params"], name: f})
            if rt is None or rf is None:
                continue
            sim_tf = difflib.SequenceMatcher(None, rt.text, rf.text).quick_ratio()
            if sim_tf < 0.95 and abs(len(rt.text) - len(rf.text)) > 20:
                # confirm it's stable (not just dynamic content)
                rf2 = self._send(point, {**point["params"], name: f})
                if rf2 is not None and difflib.SequenceMatcher(None, rf.text, rf2.text).quick_ratio() > 0.98:
                    self.add(f"Boolean-based blind SQL injection in '{name}'", "critical", "injection",
                             "TRUE and FALSE conditions produce different responses - the query is attacker-controlled.",
                             f"{where}\nTRUE : {name}={t} ({len(rt.text)} bytes)\nFALSE: {name}={f} ({len(rf.text)} bytes)",
                             "Use parameterised queries.", url=point["url"], cvss=9.8, cwe="CWE-89", dedupe=("sqli", point["url"], name))
                    return
