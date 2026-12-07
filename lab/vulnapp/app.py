"""DELIBERATELY VULNERABLE web app - the practice target for the VAPT module.

!!! NEVER expose this to a network you do not control. It binds to 127.0.0.1 by default. !!!

Vulnerabilities (each maps to a scanner check and a SIEM detection):
  /products?id=     SQL injection (error + boolean based)     WEB-001
  /search?q=        Reflected XSS                             WEB-002
  /view?file=       Path traversal / LFI                      WEB-003
  /ping?host=       OS command injection                      WEB-004
  /go?url=          Open redirect
  /login (POST)     SQLi auth bypass, no rate limit           WEB-007
  /.env /.git/HEAD  Sensitive file exposure                   WEB-008
  CORS reflection with credentials, missing security headers, insecure cookie
All requests are written in Apache combined format to logs/lab_access.log -> the SIEM tails it.
"""
import os
import secrets
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, make_response, redirect, request

ROOT = Path(__file__).resolve().parent
LOG = Path(os.environ.get("LAB_LOG", ROOT.parent.parent / "logs" / "lab_access.log"))
LOG.parent.mkdir(parents=True, exist_ok=True)
app = Flask(__name__)
# No credentials are stored in this repository. Every start generates random throwaway values,
# so the "leaked secrets" the scanner finds are unique per run and protect nothing.
ADMIN_PW, ALICE_PW = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
FAKE_ENV = (
    "# LAB DECOY - randomly generated at startup, not a real credential\n"
    "APP_ENV=lab\n"
    f"DB_PASSWORD=lab-decoy-{secrets.token_hex(8)}\n"
    f"API_TOKEN=lab-decoy-{secrets.token_hex(16)}\n"
)
SESSION_ID = secrets.token_hex(16)
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO products VALUES (1,'Firewall appliance',1999),(2,'EDR licence',49),(3,'Pentest voucher',4999);
CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);
""")
DB.executemany("INSERT INTO users VALUES (?,?,?)", [(1, "admin", ADMIN_PW), (2, "alice", ALICE_PW)])
FILES = ROOT / "files"
FILES.mkdir(exist_ok=True)
(FILES / "welcome.txt").write_text("Welcome to ACME Corp intranet.\n")

PAGE = """<!doctype html><html><head><title>ACME Shop (LAB)</title></head><body>
<h1>ACME Shop - vulnerable lab</h1>
<ul><li><a href="/products?id=1">Product 1</a></li><li><a href="/search?q=firewall">Search</a></li>
<li><a href="/view?file=welcome.txt">Docs</a></li><li><a href="/ping?host=127.0.0.1">Network check</a></li>
<li><a href="/go?url=/">Home redirect</a></li></ul>
<form method="post" action="/login"><input name="username" value="guest"><input name="password" type="password" value="guest"><input type="submit"></form>
{body}</body></html>"""


@app.after_request
def after(resp):
    origin = request.headers.get("Origin")
    if origin:  # VULN: reflects any origin with credentials
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["X-Powered-By"] = "PHP/7.4.3"   # VULN: version disclosure (fake, to exercise signatures)
    ts = datetime.now(timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
    path = request.full_path.rstrip("?") if request.query_string else request.path
    with open(LOG, "a") as fh:
        fh.write(f'{request.remote_addr} - - [{ts}] "{request.method} {path} HTTP/1.1" {resp.status_code} '
                 f'{resp.calculate_content_length() or 0} "{request.referrer or "-"}" "{request.user_agent.string}"\n')
    return resp


@app.route("/")
def index():
    r = make_response(PAGE.format(body=""))
    r.set_cookie("session", SESSION_ID)  # VULN: no HttpOnly/Secure/SameSite
    return r


@app.route("/products")
def products():
    pid = request.args.get("id", "1")
    try:  # VULN: SQL injection
        rows = DB.execute(f"SELECT id,name,price FROM products WHERE id = {pid}").fetchall()
    except sqlite3.Error as e:
        return PAGE.format(body=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
    return PAGE.format(body="".join(f"<p>#{r[0]} {r[1]} - ${r[2]}</p>" for r in rows) or "<p>No product</p>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return PAGE.format(body=f"<p>Results for: {q}</p>")  # VULN: reflected XSS


@app.route("/view")
def view():
    name = request.args.get("file", "welcome.txt")
    try:  # VULN: path traversal
        return Response(open(os.path.join(FILES, name)).read(), mimetype="text/plain")
    except OSError:
        return "not found", 404


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULN: command injection (echo instead of ping so it works in minimal containers)
    out = subprocess.run(f"echo pinging {host}", shell=True, capture_output=True, text=True, timeout=5).stdout
    return PAGE.format(body=f"<pre>{out}</pre>")


@app.route("/go")
def go():
    return redirect(request.args.get("url", "/"))  # VULN: open redirect


@app.route("/login", methods=["POST"])
def login():
    u, p = request.form.get("username", ""), request.form.get("password", "")
    try:  # VULN: SQLi auth bypass, no lockout
        row = DB.execute(f"SELECT username FROM users WHERE username='{u}' AND password='{p}'").fetchone()
    except sqlite3.Error as e:
        return PAGE.format(body=f"<pre>sqlite3.OperationalError: {e}</pre>"), 500
    return (PAGE.format(body=f"<p>Welcome {row[0]}</p>"), 200) if row else (PAGE.format(body="<p>Invalid credentials</p>"), 401)


@app.route("/.env")
def env():
    return Response(FAKE_ENV, mimetype="text/plain")


@app.route("/.git/HEAD")
def git_head():
    return Response("ref: refs/heads/main\n", mimetype="text/plain")


@app.route("/admin")
def admin():
    return PAGE.format(body="<h2>Admin panel</h2>")


if __name__ == "__main__":
    app.run(host=os.environ.get("LAB_HOST", "127.0.0.1"), port=int(os.environ.get("LAB_PORT", 5001)))
