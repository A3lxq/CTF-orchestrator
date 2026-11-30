"""
A tiny fake vault/secrets service, bound to 127.0.0.1:8700 only --
never published, reachable solely via the main app's /fetch SSRF. Same
hand-rolled, no-real-signature-verification convention this project's
other fake AWS-shaped services already use (cloudbreak-noob-bucket's
s3server.py, cloudbreak-intermediate-metadata's secretsmgr.py): it just
checks the caller supplied the access key recovered from the exposed
.git directory's history, as an ?AccessKeyId= query parameter (a plain
GET-based SSRF proxy can't forward arbitrary headers, so the
"credential" travels in the URL, exactly like a real pre-signed URL
would).
"""
import os
from flask import Flask, request, Response

from generate_flags import flag_for

SECRET = os.environ["CTF_SECRET"]
EXPECTED_ACCESS_KEY_ID = "AKIANIMBUSFULLSTACK01"
SSH_PASSWORD = "Fullstack-Vault-Rotate-77!"  # fixed/narrative -- identical for every team

app = Flask(__name__)


@app.route("/vault/health")
def health():
    # Flag 5: proves the SSRF reaches this internal-only service at
    # all, before the player tries the real credential-gated endpoint.
    return Response(f"ok\n{flag_for(SECRET, 5)}\n", mimetype="text/plain")


@app.route("/vault/get-secret")
def get_secret():
    access_key_id = request.args.get("AccessKeyId", "")
    if access_key_id != EXPECTED_ACCESS_KEY_ID:
        return Response("AccessDeniedException: no valid credential supplied", status=403)
    return {
        "SecretId": "nimbus/prod/vault-ops-ssh",
        "SecretString": f'{{"username": "vault-ops", "password": "{SSH_PASSWORD}"}}',
        "Note": f"Flag 6: {flag_for(SECRET, 6)}",
    }


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8700)
