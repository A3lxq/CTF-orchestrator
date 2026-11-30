#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

cd /opt/app
flag() { python3 generate_flags.py "$1"; }

VAULT_SSH_PASSWORD="Fullstack-Vault-Rotate-77!"  # fixed/narrative -- discoverable only via the stolen vault secret

echo "[*] Initializing Nimbus Freight fullstack deployment..."

# --- Flag substitution, before anything gets committed to git ----------
mkdir -p /tmp/site
cp /opt/web/index.html /opt/web/status.html /opt/web/robots.txt /tmp/site/
cp /opt/templates/secrets.yml /tmp/site/secrets.yml.staged

sed -i "s/FLAG3_PLACEHOLDER/$(flag 3)/" /tmp/site/robots.txt
sed -i "s/FLAG4_PLACEHOLDER/$(flag 4)/" /tmp/site/secrets.yml.staged

# --- The legacy static site's own git repo -- built fresh every boot, --
# --- same convention as cloudbreak-beginner-gitleak: a real secret is ---
# --- committed, then removed in a later commit, recoverable only from ---
# --- history via the exposed .git directory, never present in HEAD's ---
# --- own working tree (which IS the served docroot). ---------------------
export GIT_AUTHOR_NAME="deploy-bot" GIT_AUTHOR_EMAIL="deploy@nimbusfreight.internal"
export GIT_COMMITTER_NAME="deploy-bot" GIT_COMMITTER_EMAIL="deploy@nimbusfreight.internal"
export GIT_AUTHOR_DATE="2026-09-01T09:00:00" GIT_COMMITTER_DATE="2026-09-01T09:00:00"

rm -rf /var/www/legacy
mkdir -p /var/www/legacy
cd /var/www/legacy
git init -q -b main
cp /tmp/site/index.html /tmp/site/status.html /tmp/site/robots.txt .
cp /tmp/site/secrets.yml.staged secrets.yml
git add -A
git commit -q -m "Initial legacy static site + deploy secrets"

export GIT_AUTHOR_DATE="2026-11-01T10:15:00" GIT_COMMITTER_DATE="2026-11-01T10:15:00"
git rm -q secrets.yml
git commit -q -m "Decommission: move to the new platform, drop secrets.yml"

# Dumb-HTTP git clients need info/refs regenerated after every commit --
# git commit doesn't do this on its own.
git update-server-info

chown -R www-data:www-data /var/www/legacy
cd /opt/app

# --- Linux account (the SSH foothold -- password only ever recoverable --
# --- from the vault secret stolen via the SSRF chain) --------------------
if ! id vault-ops &>/dev/null; then
    useradd -m -s /bin/bash vault-ops
fi
echo "vault-ops:${VAULT_SSH_PASSWORD}" | chpasswd
mkdir -p /run/sshd
ssh-keygen -A

HOME_DIR="/home/vault-ops"
echo "$(flag 7)" > "$HOME_DIR/user.txt"
cat << EOF > "$HOME_DIR/notes.txt"
Ops gave me passwordless sudo on 'man' ages ago, for looking up flags
on deploy scripts without having to ask someone with real access.
Never got around to asking for anything narrower.
EOF
chown -R vault-ops:vault-ops "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only file, reachable via the 'man' GTFOBins pager-escape ----
# --- trick (sudo man man -> !/bin/sh) before going for a full root ------
# --- shell (flag 8) -------------------------------------------------------
cat << EOF > /var/log/deploy-audit.log
[audit] secrets.yml removal didn't scrub it from git history
[audit] vault-ops still has an unscoped sudo grant on 'man'

Flag 8: $(flag 8)
EOF
chown root:root /var/log/deploy-audit.log
chmod 600 /var/log/deploy-audit.log

# --- sudoers: vault-ops may run 'man' as root, no password ---------------
cat << 'EOF' > /etc/sudoers.d/vault-ops
vault-ops ALL=(ALL) NOPASSWD: /usr/bin/man
EOF
chmod 440 /etc/sudoers.d/vault-ops

# --- Post-escalation checkpoint (flag 9) + final root flag (flag 10) ----
mkdir -p /root
cat << EOF > /root/decommission_notes.txt
This whole chain traces back to one thing: an access key that outlived
the static site it was issued for, plus an internal service that
trusted it forever. Everything after that was just connecting the dots.

Flag 9: $(flag 9)
EOF
chmod 600 /root/decommission_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

service nginx start

echo "[*] Starting internal vault service (127.0.0.1:8700)..."
python3 /opt/app/vault.py &

echo "[*] Starting Nimbus Freight platform app (0.0.0.0:5000)..."
python3 /opt/app/app.py &

exec /usr/sbin/sshd -D -e
