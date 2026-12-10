"""
Ferryman Relay -- web front door. Flask, port 5000 (published).
"""
import os
import sys

from flask import Flask, request, Response, render_template, send_from_directory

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
        if request.form.get("username") == "relay_ops" and request.form.get("password") == "ferryman2024":
            return render_template("login.html", success=True, flag2=flag(2))
        error = "Invalid credentials."
    return render_template("login.html", success=False, error=error)


@app.route("/admin")
def admin_decoy():
    # Honeypot: a plausible path, nothing behind it.
    return Response("Not implemented yet.\n", status=501)


@app.route("/downloads/relay-client")
def download_client():
    return send_from_directory("/opt/web/downloads", "relay-client", as_attachment=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
