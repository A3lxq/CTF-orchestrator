"""
The Annex — gateway. Flask, port 5000 (published). INTENTIONALLY
VULNERABLE: Server-Side Template Injection in /welcome (user input is
passed straight into render_template_string, not as a variable).
"""
import os
import sys

from flask import Flask, request, Response, render_template_string

sys.path.insert(0, "/opt/shared")
from generate_flags import flag_for  # noqa: E402

SECRET = os.environ["CTF_SECRET"]
app = Flask(__name__)

DEPARTMENTS = ["Legal", "Finance", "Facilities", "IT Services", "Records", "Compliance"]

STYLE_CSS = """
:root {
  --bg: #f3f4f6;
  --surface: #ffffff;
  --border: #d7dbe0;
  --text: #1f2733;
  --text-muted: #5b6472;
  --brand: #3b4f63;
  --brand-dark: #2a3847;
  --ok-bg: #e6f4ea; --ok-fg: #1e7a46;
  --warn-bg: #fdf3dc; --warn-fg: #8a6100;
  --err-bg: #fbe8e7; --err-fg: #a32f27;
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
a { color: var(--brand); text-decoration: none; }
a:hover { text-decoration: underline; }
header.site-header { background: var(--brand); color: #fff; padding: 14px 24px; }
header.site-header .header-inner { max-width: 880px; margin: 0 auto; display: flex; align-items: center; gap: 10px; }
header.site-header .brand { font-weight: 700; font-size: 16px; color: #fff; letter-spacing: 0.2px; }
header.site-header .brand::before {
  content: ""; display: inline-block; width: 18px; height: 18px; margin-right: 8px;
  border-radius: 4px; background: linear-gradient(135deg, #ffffff88, #ffffff22); vertical-align: -3px;
}
header.site-header .tag { font-size: 12px; color: #d8e1ea; margin-left: auto; }
main { max-width: 880px; margin: 32px auto; padding: 0 24px; }
h1 { font-size: 22px; margin: 0 0 6px; }
h2 { font-size: 15px; margin: 24px 0 8px; }
.meta { color: var(--text-muted); margin: 0 0 18px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px 20px; margin-bottom: 16px; }
.pill { display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }
.pill-ok { background: var(--ok-bg); color: var(--ok-fg); }
.pill-warn { background: var(--warn-bg); color: var(--warn-fg); }
.pill-err { background: var(--err-bg); color: var(--err-fg); }
code { background: #eceff2; border-radius: 4px; padding: 2px 6px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.annex-layout { display: flex; gap: 24px; }
.annex-sidebar { width: 180px; flex-shrink: 0; }
.annex-sidebar .card { padding: 12px 0; }
.annex-sidebar h2 { margin: 0 12px 6px; font-size: 12px; text-transform: none; color: var(--text-muted); }
.annex-sidebar ul { list-style: none; margin: 0; padding: 0; }
.annex-sidebar li a { display: block; padding: 7px 14px; color: var(--text); font-size: 13px; border-left: 3px solid transparent; }
.annex-sidebar li a:hover { background: var(--bg); border-left-color: var(--brand); text-decoration: none; }
.annex-content { flex: 1; min-width: 0; }
input[type=text], input[type=password] { padding: 6px 10px; border: 1px solid var(--border); border-radius: var(--radius); font-size: 13px; }
button { background: var(--brand); color: #fff; border: none; padding: 7px 16px; border-radius: var(--radius); cursor: pointer; font-size: 13px; }
button:hover { background: var(--brand-dark); }
"""


def flag(n):
    return flag_for(SECRET, n)


def sidebar_html(active=None):
    items = "".join(
        f'<li><a href="#">{d}</a></li>' for d in DEPARTMENTS
    )
    return f"""<aside class="annex-sidebar"><div class="card">
      <h2>Departments</h2>
      <ul>{items}</ul>
    </div></aside>"""


def page(title, body_html):
    return f"""<!DOCTYPE html><html><head><title>{title}</title>
    <link rel="stylesheet" href="/style.css"></head><body>
    <header class="site-header"><div class="header-inner">
      <span class="brand">Halcyon Dynamics</span>
      <span class="tag">The Annex &mdash; Departmental Portal</span>
    </div></header>
    <main><div class="annex-layout">
      {sidebar_html()}
      <div class="annex-content">{body_html}</div>
    </div></main>
    </body></html>"""


@app.route("/style.css")
def style():
    return Response(STYLE_CSS, mimetype="text/css")


@app.route("/")
def index():
    body = f"""
    <!-- {flag(1)} -->
    <div class="card">
      <h1>The Annex</h1>
      <p class="meta">Departmental portal. See <a href="/login">staff login</a> or
      <a href="/welcome">customize your welcome message</a>.</p>
    </div>"""
    return page("The Annex", body)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        if request.form.get("username") == "annex_staff" and request.form.get("password") == "welcome2024":
            body = f"""<div class="card"><h2>Welcome.</h2><p>{flag(2)}</p></div>"""
            return page("The Annex — Welcome", body)
        error = "Invalid credentials."
    error_html = f'<p class="pill pill-err">{error}</p>' if error else ""
    body = f"""
    <div class="card">
      <h2>Staff Login</h2>
      {error_html}
      <form method="post">
        <p>Username: <input type="text" name="username"></p>
        <p>Password: <input type="password" name="password"></p>
        <button type="submit">Log in</button>
      </form>
    </div>"""
    return page("The Annex — Staff Login", body)


@app.route("/admin")
def admin_decoy():
    # Honeypot: a plausible path, nothing behind it.
    return Response("Not implemented yet.\n", status=501)


@app.route("/welcome", methods=["GET", "POST"])
def welcome():
    name = request.args.get("name") or request.form.get("name") or "Guest"
    # INTENTIONALLY VULNERABLE: user input rendered as a TEMPLATE, not a
    # variable. Classic Jinja2 SSTI -> RCE via sandbox escape.
    try:
        rendered = render_template_string(f"<p>Hello, {name}!</p>")
        return Response(rendered, mimetype="text/html")
    except Exception as e:
        return Response(f"Render error: {e}\n", status=400, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
