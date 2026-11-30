"""
Meridian Systems -- the CI pipeline's actual build runner. Internal
only, reachable solely from ci-app's own job-trigger endpoint. Takes a
raw shell command string and runs it -- this is the box's real
headline bug: ci-app builds that command by directly string-
interpolating the "nightly-build" job's own "target" parameter into a
shell command (meant to be a hostname for a connectivity check), never
sanitized, and this runner executes whatever it's handed with
`shell=True`. A classic, real-world CI/CD argument-injection class of
bug, not weakened for this box.
"""
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/run", methods=["POST"])
def run():
    cmd = (request.get_json(silent=True) or {}).get("cmd", "")
    # INTENTIONALLY VULNERABLE: shell=True on a string this runner never
    # validates -- ci-app is supposed to be the only caller, but it
    # passes through whatever the "target" parameter contained.
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15)
    return jsonify({"stdout": result.stdout, "stderr": result.stderr, "returncode": result.returncode})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9090)
