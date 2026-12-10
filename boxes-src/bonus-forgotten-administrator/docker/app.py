"""
ledger-tools -- the "forgotten administrator" box's internal web app.
Flask, port 5000 (published). INTENTIONALLY VULNERABLE: an IDOR in the
records viewer (Stage 4a) -- /records/<id> only checks that *someone*
is logged in, never that the viewer owns that record. A normal user
(john) can read another user's (admin's) record just by changing the
id in the URL, disclosing the admin web password -- which is also (the
box's real second vulnerability: credential reuse) the real Linux
`admin` account's own SSH password.
"""
import os
import sys
from pathlib import Path

from flask import Flask, Response, redirect, render_template, request, send_file, session, url_for

sys.path.insert(0, "/opt/shared")
from generate_flags import flag_for  # noqa: E402

SECRET = os.environ["CTF_SECRET"]
MATERIALS = Path("/var/www/materials")

app = Flask(__name__)
app.secret_key = os.urandom(32)

# Fixed/narrative, identical for every team -- not derived from
# CTF_SECRET. Two separate identity spaces, same as the original box:
# these are *web app* accounts; the real Linux `admin` SSH account
# happens to share admin's password (that reuse is the puzzle).
USERS = {
    "john": {"password": "Summer2019!", "is_admin": False},
    "admin": {"password": "N3tOps-Diag#7", "is_admin": True},
}

RECORDS = {
    1: {
        "owner": "john",
        "title": "Handover notes",
        "body": (
            "Reminder to self: finish migrating the internal tools before "
            "I leave. Ask admin if anything looks broken after the handover."
        ),
    },
    2: {
        "owner": "admin",
        "title": "Access notes",
        "body": (
            "Login for this account during the handover window: "
            "admin / N3tOps-Diag#7 -- rotate after the review. (Same "
            "password on the server itself, saves remembering two -- "
            "never got around to rotating that either.)"
        ),
    },
}


def flag(n: int) -> str:
    return flag_for(SECRET, n)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/profile")
def profile():
    # Decoy d1a: loud on purpose, a red-bordered "cached status badge"
    # that looks like a flag but scores nothing.
    return render_template("profile.html")


@app.route("/project")
def project():
    # Flag 1: plaintext, buried in ordinary changelog prose -- requires
    # actually reading the line, not just skimming for brackets.
    return render_template("project.html", flag1=flag(1))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        user = USERS.get(u)
        if user and user["password"] == p:
            session["username"] = u
            return render_template("welcome.html", username=u)
        error = "Invalid credentials."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.pop("username", None)
    return redirect(url_for("index"))


@app.route("/records/mine")
def my_record():
    username = session.get("username")
    if not username:
        return Response("login required", status=401)
    for record_id, record in RECORDS.items():
        if record["owner"] == username:
            return Response(f'redirecting to /records/{record_id}\n', status=302,
                             headers={"Location": f"/records/{record_id}"})
    return Response("not found", status=404)


@app.route("/records/<int:record_id>")
def view_record(record_id):
    # --- INTENTIONAL VULNERABILITY (IDOR) ---
    # A correct implementation would also check that the logged-in
    # user owns this record. That check is deliberately absent: any
    # logged-in user can view any record by id, which is exactly how a
    # player reaches admin's own record (id=2) while logged in as john.
    if not session.get("username"):
        return Response("login required", status=401)
    record = RECORDS.get(record_id)
    if record is None:
        return Response("not found", status=404)
    return render_template("record.html", record=record, record_id=record_id)


# Unauthenticated and read-only, same as the rest of /materials -- this
# is the documented player-facing starting point (see
# forgotten-administrator-ctf/player-material/Getting-Started.md),
# missing from this box's own port until now: the file-serving routes
# below always existed, but nothing linked to them or to the decrypt
# tool, leaving flags 2 (EXIF), 3, and 5 (both need flagcrypto.py)
# undiscoverable without already knowing the exact filenames.
@app.route("/materials")
def materials_index():
    return render_template("materials_index.html")


@app.route("/materials/tools/flagcrypto.py")
def flagcrypto_tool():
    return send_file("/opt/shared/flagcrypto.py")


@app.route("/materials/metadata/<path:filename>")
def metadata_file(filename):
    path = MATERIALS / "metadata" / filename
    if not path.is_file():
        return Response("not found", status=404)
    return send_file(path)


@app.route("/materials/stage3/<path:filename>")
def stage3_file(filename):
    path = MATERIALS / "stage3" / filename
    if not path.is_file():
        return Response("not found", status=404)
    return send_file(path)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
