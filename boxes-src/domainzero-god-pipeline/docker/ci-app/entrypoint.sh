#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

PIPELINE_OPS_PASSWORD="Debug-Shell-77!"  # fixed/narrative -- stated plainly on the docs page, same convention as every other multi-host box's own front-door relay foothold

if ! id pipeline-ops &>/dev/null; then
    useradd -m -s /bin/bash pipeline-ops
fi
echo "pipeline-ops:${PIPELINE_OPS_PASSWORD}" | chpasswd
mkdir -p /run/sshd
ssh-keygen -A

cd /opt/app
python3 app.py &

exec /usr/sbin/sshd -D -e
