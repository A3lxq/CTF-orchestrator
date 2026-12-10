"""
Front Desk — the regional branch's public-facing workstation. Flask,
port 5000 (published). INTENTIONALLY VULNERABLE: XXE in the schedule
importer. This host also serves final.enc from the very start (teased
upfront) -- it can't be decrypted until you've rooted BOTH hosts in this
box and combined what each one gives you.
"""
import os
import sys

from flask import Flask, request, Response, render_template
from lxml import etree

sys.path.insert(0, "/opt/shared")
from generate_flags import flag_for  # noqa: E402

SECRET = os.environ["CTF_SECRET"]
app = Flask(__name__)


def flag(n):
    return flag_for(SECRET, n)


@app.route("/")
def index():
    return render_template("index.html", flag1=flag(1))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        # INTENTIONALLY WEAK: real, working default creds, no injection needed.
        if u == "branch_staff" and p == "branch2024":
            return render_template("login_success.html", flag2=flag(2))
        error = "Invalid credentials."
    return render_template("login.html", error=error)


@app.route("/import-schedule", methods=["GET", "POST"])
def import_schedule():
    if request.method == "GET":
        return render_template("import_schedule.html")
    # INTENTIONALLY VULNERABLE: classic XXE. External entities and DTDs
    # are explicitly enabled here, with no allowlist on what a <!ENTITY>
    # can point at.
    parser = etree.XMLParser(resolve_entities=True, no_network=False, load_dtd=True)
    try:
        tree = etree.fromstring(request.data, parser)
        name = tree.findtext("name") or "(no name field)"
        return Response(f"Schedule imported: {name}\n", mimetype="text/plain")
    except Exception as e:
        return Response(f"Import failed: {e}\n", status=400, mimetype="text/plain")


@app.route("/admin")
def admin_decoy():
    # Honeypot: a plausible path, nothing behind it.
    return Response("Not implemented yet. Ticket IT-2290.\n", status=501)


@app.route("/final.enc")
def final_enc():
    try:
        with open("/opt/frontdesk/final.enc", "rb") as f:
            return Response(f.read(), mimetype="application/octet-stream")
    except Exception as e:
        return Response(f"not ready: {e}", status=404)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
