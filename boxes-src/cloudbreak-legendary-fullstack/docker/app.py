"""
Nimbus Freight -- the "fullstack" finale. Flask app, port 5000
(published). Synthesizes two of this game's own earlier techniques
into one chain: a real exposed .git directory (same mechanic as
cloudbreak-beginner-gitleak) leaks a cloud-style access key that was
removed from HEAD but still recoverable from history, then that key
unlocks a small internal vault service reachable only via this app's
own SSRF-vulnerable /fetch endpoint (same mechanic as
cloudbreak-intermediate-metadata).
"""
import os
import requests
from flask import Flask, request, Response

from generate_flags import flag_for

SECRET = os.environ["CTF_SECRET"]

app = Flask(__name__)


def flag(n):
    return flag_for(SECRET, n)


@app.route("/")
def index():
    return """<!DOCTYPE html><html><head><title>Nimbus Freight -- Fullstack</title></head>
    <body>
    <h1>Nimbus Freight Logistics -- Internal Platform</h1>
    <p>See <a href="/docs">API docs</a> or the <a href="/changelog">changelog</a>.</p>
    </body></html>"""


@app.route("/docs")
def docs():
    return f"""<!DOCTYPE html><html><head><title>Docs</title></head>
    <body>
    <!-- {flag(1)} -->
    <h1>Internal Platform API</h1>
    <ul>
      <li><code>GET /fetch?url=...</code> -- server-side fetch, used by the
      vendor-invoice preview feature</li>
    </ul>
    </body></html>"""


@app.route("/changelog")
def changelog():
    return f"""<!DOCTYPE html><html><head><title>Changelog</title></head>
    <body>
    <h1>Deploy notes</h1>
    <ul>
      <li>2026-11-01: migrated the deploy pipeline off the old static-site
      repo. Hope nobody left anything behind in it.</li>
      <!-- {flag(2)} -->
      <li>2026-11-14: rolled the vendor-invoice preview fetcher out to
      prod.</li>
    </ul>
    </body></html>"""


@app.route("/fetch")
def fetch():
    # INTENTIONALLY VULNERABLE: SSRF, same weak "localhost" substring
    # filter every other box in this game uses -- 127.0.0.1 sails
    # straight through.
    url = request.args.get("url", "")
    if "localhost" in url.lower():
        return Response("Blocked: internal URLs are not allowed.", status=400)
    try:
        resp = requests.get(url, timeout=10)
        return Response(resp.text[:4000], mimetype="text/plain")
    except Exception as e:
        return Response(f"Fetch failed: {e}", status=502, mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
