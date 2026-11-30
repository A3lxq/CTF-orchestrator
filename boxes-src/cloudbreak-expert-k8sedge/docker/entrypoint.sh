#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"

# Flags 1/2/3/6/7/8 are computed by the Java app itself (App.java's own
# flag() method, same HMAC formula). Flags 4/5/9/10 live in plain local
# files an RCE reads -- computed here via openssl rather than pulling in
# python3 just for 4 values.
flag() {
    local n="$1"
    printf '%s' "cloudbreak-expert-k8sedge:${n}" \
        | openssl dgst -sha256 -hmac "${CTF_SECRET}" -hex \
        | sed 's/^.*= //' \
        | cut -c1-10 \
        | xargs -I{} printf 'HLC{%s}' {}
}

mkdir -p /opt/app/data

# Flag 4: the first thing a real player reads via the RCE, proving
# arbitrary command execution actually works (not just that the
# deserialization gadget's own class got constructed).
cat > /opt/app/data/rce-proof.txt <<EOF
fleet-sync RCE proof-of-concept marker.

$(flag 4)
EOF

# Flag 5: the next thing a player reads via the SAME RCE -- points
# toward the mounted ServiceAccount token and the k8s Secret it unlocks.
cat > /opt/app/data/ops-notes.txt <<EOF
Ops notes -- fleet-sync deployment

This pod's own default ServiceAccount token
(/var/run/secrets/kubernetes.io/serviceaccount/token) has read access
to exactly one Secret in this namespace: nimbus-k8s-secrets. Nobody's
gotten around to removing that grant since the migration.

$(flag 5)
EOF

# Flag 9: reachable via RCE only once you already know to look (same
# "the real player already got this far" convention every other box's
# own pre-finale note uses).
cat > /opt/app/data/decommission-notes.txt <<EOF
This whole fleet-sync service is getting replaced by a proper message
queue next quarter. Nobody's gone back to check whether the admin
console's password (= whatever nimbus-k8s-secrets actually holds) has
ever been rotated since it was wired up to that Secret.

$(flag 9)
EOF

# Flag 10: the final flag, same RCE.
echo "$(flag 10)" > /opt/app/data/compromise-complete.txt

echo "[*] cloudbreak-expert-k8sedge ready."
exec java -cp /opt/app/classes App
