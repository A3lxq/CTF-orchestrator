"""
The Ferryman -- portal. Flask + SQLite, port 5000 (published).
Combines techniques from earlier in this series (JWT, SQLi, SSRF) as
the entry point for this capstone box.
"""
import os
import sqlite3
import sys

import jwt
import requests
from flask import Flask, request, Response, jsonify, session

sys.path.insert(0, "/opt/shared")
from generate_flags import flag_for  # noqa: E402

SECRET = os.environ["CTF_SECRET"]
JWT_SECRET = "ferryman-guest"  # weak on purpose, but only guest-role tokens are ever issued by this app
DB_PATH = "/var/lib/portal/portal.db"

app = Flask(__name__)
app.secret_key = os.urandom(32).hex()

# Halcyon Dynamics house CSS, pushed to a darker "classified case file"
# palette for this capstone box -- same class names (.card/.pill/.site-header)
# as the rest of the series for brand continuity, different variable values.
STYLE_CSS = """
:root {
  --bg: #11161c;
  --surface: #182028;
  --border: #2b3640;
  --text: #dbe3ea;
  --text-muted: #8993a0;
  --brand: #4a6a85;
  --brand-dark: #324b60;
  --ok-bg: #123524; --ok-fg: #5fd38a;
  --warn-bg: #3a2e12; --warn-fg: #e3b84f;
  --err-bg: #3a1716; --err-fg: #f08b84;
  --radius: 6px;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
  font-size: 14px;
  line-height: 1.55;
}
a { color: #8fb4d4; text-decoration: none; }
a:hover { text-decoration: underline; }
header.site-header { background: var(--brand-dark); color: #fff; padding: 14px 24px; border-bottom: 1px solid #000; }
header.site-header .header-inner { max-width: 880px; margin: 0 auto; display: flex; align-items: center; gap: 10px; }
header.site-header .brand { font-weight: 700; font-size: 16px; color: #fff; letter-spacing: 0.2px; }
header.site-header .brand::before {
  content: ""; display: inline-block; width: 18px; height: 18px; margin-right: 8px;
  border-radius: 4px; background: linear-gradient(135deg, #ffffff55, #ffffff11); vertical-align: -3px;
}
header.site-header .tag { font-size: 12px; color: #9fb3c4; margin-left: auto; letter-spacing: 0.5px; }
main { max-width: 880px; margin: 32px auto; padding: 0 24px; }
h1 { font-size: 22px; margin: 0 0 6px; color: #f0f3f6; }
h2 { font-size: 16px; margin: 0 0 14px; color: #f0f3f6; }
.meta { color: var(--text-muted); margin: 0 0 18px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px 22px; margin-bottom: 16px; box-shadow: 0 1px 0 rgba(0,0,0,0.3); }
.case-id { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; color: var(--text-muted); font-size: 12px; letter-spacing: 0.5px; text-transform: uppercase; }
.pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.pill-ok { background: var(--ok-bg); color: var(--ok-fg); }
.pill-warn { background: var(--warn-bg); color: var(--warn-fg); }
.pill-err { background: var(--err-bg); color: var(--err-fg); }
.actions { display: flex; gap: 10px; margin-top: 14px; }
.btn { display: inline-block; padding: 8px 16px; border-radius: var(--radius); border: 1px solid var(--border); background: var(--brand); color: #fff; font-size: 13px; font-weight: 600; }
.btn:hover { background: var(--brand-dark); text-decoration: none; }
.btn-ghost { background: transparent; color: var(--text); }
form input { background: #0d1217; border: 1px solid var(--border); color: var(--text); border-radius: 4px; padding: 7px 10px; font-size: 13px; margin: 4px 0 10px; width: 220px; }
form label { font-size: 13px; color: var(--text-muted); }
.error-msg { color: var(--err-fg); font-size: 13px; margin: 6px 0 14px; }
code { background: #0d1217; border: 1px solid var(--border); border-radius: 4px; padding: 2px 6px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
"""


def flag(n):
    return flag_for(SECRET, n)


def db():
    return sqlite3.connect(DB_PATH)


def page(title, tag, body_html):
    return f"""<!DOCTYPE html><html><head><title>{title}</title>
    <link rel="stylesheet" href="/style.css"></head><body>
    <header class="site-header"><div class="header-inner">
      <span class="brand">Halcyon Dynamics</span>
      <span class="tag">{tag}</span>
    </div></header>
    <main>{body_html}</main>
    </body></html>"""


@app.route("/style.css")
def style_css():
    return Response(STYLE_CSS, mimetype="text/css")


@app.route("/")
def index():
    body = f"""<!-- {flag(1)} -->
    <h1>The Ferryman</h1>
    <p class="meta">Case Tracking Portal</p>
    <div class="card">
      <span class="case-id">Access</span>
      <p>This portal tracks open cases referred for internal review.</p>
      <div class="actions">
        <a class="btn" href="/guest-token">Get a guest token</a>
        <a class="btn btn-ghost" href="/login">Staff login</a>
      </div>
    </div>"""
    return page("The Ferryman", "Case Tracking Portal", body)


@app.route("/guest-token")
def guest_token():
    token = jwt.encode({"role": "guest", "note": flag(2)}, JWT_SECRET, algorithm="HS256")
    return jsonify({"token": token})


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # INTENTIONALLY VULNERABLE: raw string-built query, no admin
        # credential disclosed anywhere -- SQL injection is the only
        # way to authenticate as 'admin' (id=1).
        query = f"SELECT * FROM staff WHERE username = '{u}' AND password = '{p}' LIMIT 1"
        row = None
        try:
            cur = db().execute(query)
            row = cur.fetchone()
        except Exception:
            error = "Database error."
        if row:
            session["db_username"] = row[1]
            return Response(status=302, headers={"Location": "/admin"})
        error = error or "Invalid credentials."
    error_html = f'<p class="error-msg">{error}</p>' if error else ""
    body = f"""<h2>Staff Login</h2>
    <div class="card">
      {error_html}
      <form method="post">
        <label>Username</label><br>
        <input name="username"><br>
        <label>Password</label><br>
        <input name="password" type="password"><br>
        <button type="submit" class="btn">Log in</button>
      </form>
    </div>"""
    return page("Staff Login", "Case Tracking Portal", body)


@app.route("/admin")
def admin():
    if session.get("db_username") != "admin":
        return Response("403 -- admin only.", status=403)
    body = f"""<h1>Admin</h1>
    <p class="meta">Signed in as {session.get("db_username")}</p>
    <div class="card">
      <span class="pill pill-ok">Case open</span>
      <p>{flag(3)}</p>
      <p>Use <a href="/admin/preview?url=http://waystation:7000/">/admin/preview?url=...</a>
      to check an internal link before publishing it.</p>
    </div>"""
    return page("Admin", "Case Tracking Portal", body)


@app.route("/backup")
def backup_decoy():
    # Honeypot: a plausible path, nothing behind it.
    return Response("Not implemented yet.\n", status=501)


@app.route("/admin/preview")
def admin_preview():
    if session.get("db_username") != "admin":
        return Response("403 -- admin only.", status=403)
    # INTENTIONALLY VULNERABLE: SSRF, no allowlist on the target host.
    url = request.args.get("url", "")
    try:
        # Generous timeout: this often proxies a nested RCE+SSH pivot to
        # vault, which carries real handshake overhead on slow/heavily-
        # virtualized hardware -- don't shrink this back down.
        resp = requests.get(url, timeout=25)
        return Response(resp.text[:4000], mimetype="text/plain")
    except Exception as e:
        return Response(f"Fetch failed: {e}", status=502, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
