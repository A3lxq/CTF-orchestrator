#!/usr/bin/env python3
"""Derives this box's 3 flags from CTF_SECRET (set per-team by the
orchestrator) instead of the literal strings this box used to ship with.
Those were identical for every team/every deployment -- anyone who
read this git-tracked repo, or who got the flag from another team,
could submit it without ever touching the box. Each flag keeps its
original readable/narrative slug (the box's whole flavor) and gets a
per-team HMAC suffix appended, so the story stays but the actual
submitted value is unique and unguessable per deployment."""
import hashlib
import hmac
import os
import sys

BOX_ID = "apex-cyber-defense-ctf"
SLUGS = {
    1: "w3b_r3c0n_us3rn4m3_f0und",
    2: "ssh_k3y_auth_p0rt_2222_pwn3d",
    3: "r00t_gtf0b1n5_pr1v3sc_succ3ss",
}


def flag_for(n: int, secret: str) -> str:
    digest = hmac.new(secret.encode(), f"{BOX_ID}:{n}".encode(), hashlib.sha256).hexdigest()
    return f"FLAG{{{SLUGS[n]}_{digest[:8]}}}"


if __name__ == "__main__":
    secret = os.environ.get("CTF_SECRET")
    if not secret:
        print("CTF_SECRET must be set", file=sys.stderr)
        sys.exit(1)
    print(flag_for(int(sys.argv[1]), secret))
