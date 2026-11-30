#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

# Flags 7-10: written into a named volume that is NEVER mounted into
# ad-dc, ci-app, or ci-runner -- reachable only by spinning up a fresh
# throwaway container that mounts it, which is exactly what stealing
# ci-runner's own docker.sock access lets a player do. Same idiom
# legendary-ferrymans-relay's own host-secrets volume already uses
# (flags 9-10 there), reused here rather than re-invented.
mkdir -p /hostsecrets
cat > /hostsecrets/escape-confirmed.txt <<EOF
If you're reading this, the ci-runner container's mounted
/var/run/docker.sock genuinely let you spin up a brand-new container
against this instance's own nested Docker daemon -- the real
"container escape" this box's whole chain was building toward.

$(flag 7)
EOF
cat > /hostsecrets/next-steps.txt <<EOF
$(flag 8)

This volume isn't mounted into any of the three containers you've
already touched. The only way to read it is the way you just did --
docker run with a fresh container and a -v pointed straight at it.
EOF
cat > /hostsecrets/decommission-notes.txt <<EOF
Case closed: a temporary onboarding credential that was never rotated
unlocked a pipeline dashboard job with an unsanitized parameter, which
unlocked a runner container that should never have had docker.sock
mounted into it in the first place. Three small oversights, one full
infrastructure compromise.

$(flag 9)
EOF
echo "$(flag 10)" > /hostsecrets/root.txt

echo "[*] domainzero-god-pipeline host-secrets written."
