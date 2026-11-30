#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

cd /opt/app
flag() { python3 generate_flags.py "$1"; }

echo "[*] Initializing Nimbus Freight cluster config preview tool..."

# Flag 5: the first real RCE proof -- readable only via the YAML
# preview endpoint's own python/object/apply primitive, not exposed
# anywhere over plain HTTP.
mkdir -p /opt/app/data
echo "$(flag 5)" > /opt/app/data/rce-proof.txt
chmod 644 /opt/app/data/rce-proof.txt

exec python3 /opt/app/app.py
