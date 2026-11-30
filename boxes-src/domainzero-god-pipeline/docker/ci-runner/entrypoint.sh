#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

cd /opt/app
flag() { python3 generate_flags.py "$1"; }

echo "[*] Starting Meridian Systems CI runner..."

# Flag 6: the first real command-exec proof, read via the "target"
# parameter injection -- this file never leaves this one container's
# own filesystem (unlike flags 7-10, which need the docker.sock escape).
mkdir -p /opt/app/data
echo "$(flag 6)" > /opt/app/data/flag6.txt
chmod 644 /opt/app/data/flag6.txt

exec python3 /opt/app/app.py
