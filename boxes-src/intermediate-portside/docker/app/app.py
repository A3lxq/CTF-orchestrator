"""
Portside — Halcyon's logistics subsidiary portal. Flask app, port 5000
(published). INTENTIONALLY VULNERABLE in several distinct ways, each
documented inline at the point of the bug.
"""
import os
import jwt
import requests
from flask import Flask, request, jsonify, Response

from generate_flags import flag_for

SECRET = os.environ["CTF_SECRET"]
# INTENTIONALLY WEAK: a short, guessable JWT signing secret -- crackable
# with jwt_tool's bundled secret list or a small rockyou-derived wordlist,
# not a brute-force-proof random value.
JWT_SECRET = "letmein"
INTERNAL_API_TOKEN = "diag-9f3a-internal"

app = Flask(__name__)
app.debug = True  # INTENTIONAL: Werkzeug's debugger shows source on unhandled exceptions


def flag(n):
    return flag_for(SECRET, n)


def require_role(role):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[len("Bearer "):]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except Exception:
        return None
    if payload.get("role") != role:
        return None
    return payload


@app.route("/")
def index():
    return """<!DOCTYPE html><html><head><title>Portside</title>
    <link rel="stylesheet" href="/static/style.css"></head><body>
    <header class="site-header"><div class="header-inner">
      <span class="brand">Halcyon Dynamics</span>
      <span class="tag">Portside — Logistics Operations</span>
    </div></header>
    <main>
      <h1>Portside — Halcyon Logistics</h1>
      <p class="meta">Shipment tracking and manifest portal.</p>
      <div class="card">
        <p>See <a href="/docs">API docs</a>, or request a
        <a href="/guest-token">guest token</a> to explore the API.</p>
      </div>
      <h2>Containers in transit</h2>
      <table class="ops-table">
        <tr><th>Container</th><th>Status</th><th>ETA</th></tr>
        <tr><td><code>HLCU-440192</code></td><td><span class="pill pill-ok">In transit</span></td><td>2 days</td></tr>
        <tr><td><code>HLCU-440188</code></td><td><span class="pill pill-warn">Delayed</span></td><td>5 days</td></tr>
        <tr><td><code>HLCU-440201</code></td><td><span class="pill pill-ok">In transit</span></td><td>1 day</td></tr>
      </table>
    </main>
    </body></html>"""


@app.route("/docs")
def docs():
    # flag1: left in a comment by whoever wrote this page, same as every
    # other "temporary" internal docs page nobody ever cleans up.
    return f"""<!DOCTYPE html><html><head><title>Portside API Docs</title>
    <link rel="stylesheet" href="/static/style.css"></head>
    <body>
    <!-- {flag("1")} -->
    <header class="site-header"><div class="header-inner">
      <span class="brand">Halcyon Dynamics</span>
      <span class="tag">Portside — Logistics Operations</span>
    </div></header>
    <main>
      <h1>Portside API (internal)</h1>
      <p class="meta">Undocumented, unversioned, and apparently load-bearing. Handle with care.</p>
      <div class="docs-layout">
        <nav class="docs-sidebar">
          <div class="sidebar-title">Endpoints</div>
          <ul>
            <li><a href="#guest-token">guest-token</a></li>
            <li><a href="#manifest">manifest</a></li>
            <li><a href="#reports">reports</a></li>
            <li><a href="#preview">preview</a></li>
            <li><a href="#admin">admin/dashboard</a></li>
          </ul>
        </nav>
        <div class="docs-main">
          <table class="ops-table">
            <tr><th>Method</th><th>Path</th><th>Description</th></tr>
            <tr id="guest-token"><td>GET</td><td><code>/guest-token</code></td><td class="desc">issue a guest JWT</td></tr>
            <tr id="manifest"><td>GET</td><td><code>/manifest/&lt;id&gt;</code></td><td class="desc">look up a shipment manifest by numeric id</td></tr>
            <tr id="reports"><td>GET</td><td><code>/reports?file=...</code></td><td class="desc">download a named report from the reports/ folder</td></tr>
            <tr id="preview"><td>GET</td><td><code>/preview?url=...</code></td><td class="desc">preview an external label image URL before attaching it to a manifest</td></tr>
            <tr id="admin"><td>GET</td><td><code>/admin/dashboard</code></td><td class="desc">admin only (Bearer JWT, role=admin)</td></tr>
          </table>
        </div>
      </div>
    </main>
    </body></html>"""


@app.route("/guest-token")
def guest_token():
    # flag3: lives right in the token's own payload -- decode it, don't
    # crack anything to get this one.
    token = jwt.encode(
        {"role": "guest", "note": flag("3")},
        JWT_SECRET,
        algorithm="HS256",
    )
    return jsonify({"token": token})


@app.route("/manifest/<manifest_id>")
def manifest(manifest_id):
    # Debug mode being on is the actual vulnerability -- it shows this
    # whole function's source (including the line right below) in the
    # traceback whenever manifest_id isn't an integer.
    numeric_id = int(manifest_id)  # flag2: FLAG2_PLACEHOLDER
    return jsonify({"manifest_id": numeric_id, "status": "in transit"})


@app.route("/reports")
def reports():
    # INTENTIONALLY VULNERABLE: classic path-traversal LFI. No
    # sanitization of "file" at all before joining it onto REPORTS_DIR.
    reports_dir = "/opt/portside/reports"
    filename = request.args.get("file", "")
    path = os.path.join(reports_dir, filename)
    try:
        with open(path, "r", errors="replace") as f:
            return Response(f.read(), mimetype="text/plain")
    except Exception as e:
        return Response(f"Could not read report: {e}", status=404, mimetype="text/plain")


@app.route("/preview")
def preview():
    # INTENTIONALLY VULNERABLE: SSRF. The only "filter" is a weak,
    # trivially-bypassed substring block on the literal word "localhost"
    # -- 127.0.0.1, 0.0.0.0, and [::1] all sail straight through, and so
    # does the internal-only diagnostics API on :5001 (never published
    # to the host -- see docker-compose.yml).
    url = request.args.get("url", "")
    if "localhost" in url.lower():
        return Response("Blocked: internal URLs are not allowed.", status=400)
    try:
        # Generous timeout: the RUN command this proxies to (including a
        # `su` call, which carries real PAM session-setup overhead) can
        # legitimately take several seconds on slower hardware -- confirmed
        # 18s+ for a single `su` under heavy VM emulation.
        resp = requests.get(url, timeout=25)
        return Response(resp.text[:4000], mimetype="text/plain")
    except Exception as e:
        return Response(f"Fetch failed: {e}", status=502, mimetype="text/plain")


@app.route("/admin/dashboard")
def admin_dashboard():
    if not require_role("admin"):
        return Response("403 — admin JWT required.", status=403)
    return f"""<!DOCTYPE html><html><head><title>Admin</title>
    <link rel="stylesheet" href="/static/style.css"></head><body>
    <header class="site-header"><div class="header-inner">
      <span class="brand">Halcyon Dynamics</span>
      <span class="tag">Portside — Logistics Operations</span>
    </div></header>
    <main>
      <h1>Admin Dashboard <span class="pill pill-ok">admin</span></h1>
      <div class="card">
        <p>{flag("4")}</p>
      </div>
      <p>See also: <a href="/incident-capture.pcap">incident-capture.pcap</a>
      (last week's flagged traffic, forwarded by the SOC).</p>
    </main>
    </body></html>"""


@app.route("/incident-capture.pcap")
def incident_capture():
    if not require_role("admin"):
        return Response("403 — admin JWT required.", status=403)
    pcap_path = "/opt/portside/incident-capture.pcap"
    try:
        with open(pcap_path, "rb") as f:
            return Response(f.read(), mimetype="application/vnd.tcpdump.pcap")
    except Exception as e:
        return Response(f"Could not read capture: {e}", status=404)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
