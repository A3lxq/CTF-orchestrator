#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

REALM="DOMAINZERO.LOCAL"
DOMAIN="DOMAINZERO"
ADMIN_BOOTSTRAP_PASSWORD="Pr0vis10n-Only-2024!"  # provisioning-only, never meant to be found by a player
MIGRATION_USER="m.osei"
MIGRATION_PASSWORD="MOsei-Welcome-2026!"  # fixed/narrative -- derivable from the staff-directory's own stated convention

DECOY_USERS=(j.alvarez p.natarajan m.webb d.kowalski s.okafor t.nguyen l.fischer a.bianchi \
             k.oyelaran b.santos c.wren h.park f.dubois n.ibrahim q.delgado v.sokolov)
DECOY_PASSWORD="NotTheWeakOne#2026"

echo "[*] Provisioning the DOMAINZERO domain..."
rm -f /etc/samba/smb.conf  # the package's own default (standalone server role) conflicts with provision
samba-tool domain provision \
    --use-rfc2307 \
    --realm="${REALM}" \
    --domain="${DOMAIN}" \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="${ADMIN_BOOTSTRAP_PASSWORD}" >/tmp/provision.log 2>&1

echo "[*] Creating domain accounts..."
for u in "${DECOY_USERS[@]}"; do
    samba-tool user create "$u" "${DECOY_PASSWORD}" >/dev/null
done
samba-tool user create "${MIGRATION_USER}" "${MIGRATION_PASSWORD}" >/dev/null

# --- Start samba once so LDAPS is reachable for the attribute/ACL writes ---
samba -i &
echo "[*] Waiting for samba to come up..."
for i in $(seq 1 30); do
    if timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/389" 2>/dev/null; then break; fi
    sleep 1
done
sleep 2

BASE_DN="DC=domainzero,DC=local"
ldap_set_description() {
    local dn="$1" value="$2"
    cat > /tmp/mod.ldif <<EOF
dn: ${dn}
changetype: modify
replace: description
description: ${value}
EOF
    LDAPTLS_REQCERT=never ldapmodify -x \
        -D "CN=Administrator,CN=Users,${BASE_DN}" -w "${ADMIN_BOOTSTRAP_PASSWORD}" \
        -H ldaps://127.0.0.1 -f /tmp/mod.ldif >/dev/null
}

# Flag 3: m.osei's own description -- proves the guessed convention
# password genuinely authenticates, plus the hint toward the real
# headline bug: this account's own rights on Domain Admins, left over
# from the migration project nobody finished cleaning up.
ldap_set_description "CN=${MIGRATION_USER},CN=Users,${BASE_DN}" \
    "$(flag 3) -- migration ticket MIG-4471 never got closed: this account still has a leftover AD rights grant on Domain Admins from when it was used to script the directory cutover. Nobody's gone back to revoke it."

# Flag 4: Domain Admins' own description -- a second, more technical
# confirmation, readable by any authenticated domain bind (same
# default-ACL convention this game's other AD boxes already use for a
# low-stakes attribute read) BEFORE the group's own ACE is actually
# exploited.
ldap_set_description "CN=Domain Admins,CN=Users,${BASE_DN}" \
    "$(flag 4) -- audit flagged this group's own ACL as non-standard months ago, ticket still open."

# --- THE headline bug: a real, exploitable ACE on Domain Admins ---------
# WriteProperty on the 'member' attribute + the Self-Membership
# extended right, both granted to m.osei. Confirmed via a pre-build
# spike that BOTH are needed on this Samba version -- Self-Membership
# alone was rejected with "insufficient access rights," only the
# combination actually lets an authenticated bind add itself.
MIGRATION_SID=$(samba-tool user show "${MIGRATION_USER}" 2>/dev/null | grep '^objectSid:' | awk '{print $2}')
samba-tool dsacl set --objectdn="CN=Domain Admins,CN=Users,${BASE_DN}" \
    --sddl="(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;${MIGRATION_SID})(OA;;SW;ab721a53-1e2f-11d0-9819-00aa0040529b;;${MIGRATION_SID})" \
    >/dev/null 2>&1

# --- Custom file shares ------------------------------------------------
mkdir -p /srv/shares/corp-share /srv/shares/boardroom-restricted /srv/shares/domain-root
cp /opt/shares/corp-share/* /srv/shares/corp-share/

sed -i "s/FLAG1_PLACEHOLDER/$(flag 1)/" /srv/shares/corp-share/welcome.txt
sed -i "s/FLAG2_PLACEHOLDER/$(flag 2)/" /srv/shares/corp-share/staff-directory.txt
chmod -R a+rX /srv/shares/corp-share

# Flags 5-6: a share reachable only once the player is a genuine
# member of Domain Admins (not a per-account ACL -- real Samba group
# membership, same as every other AD box's own group-gated share
# convention).
cat > /srv/shares/boardroom-restricted/readme.txt <<EOF
Domain Admins only.

$(flag 5)

Next step once you're actually here: this account's new membership
is genuinely real, not a display artifact -- it can reset ANY
account's password domain-wide, including Administrator's own.
EOF
cat > /srv/shares/boardroom-restricted/next-steps.txt <<EOF
$(flag 6)

Reset CN=Administrator,CN=Users,DC=domainzero,DC=local's own
unicodePwd attribute (the standard AD "admin reset" write -- new
password only, no old password needed) and log back in as that
account for the final takeover.
EOF
chmod -R a+rX /srv/shares/boardroom-restricted

# Flags 7-10: gated specifically to the Administrator account's own
# identity (valid users = Administrator), not to any fixed password --
# the player resets Administrator's real password to whatever they
# choose via the ACL-abuse write above, so these just need to
# recognize that account, not a predetermined credential value.
cat > /srv/shares/domain-root/takeover-confirmed.txt <<EOF
If you're reading this as Administrator, the reset genuinely worked --
this isn't gated on any password this box shipped with.

$(flag 7)
EOF
cat > /srv/shares/domain-root/decommission-notes.txt <<EOF
Case closed: MIG-4471 (the leftover Domain Admins ACE on m.osei) is
the root cause of this entire chain. Every earlier Domain Zero
Directory incident this season traced back to credential hygiene --
this one traced back to an access grant nobody remembered to revoke
once its one-time purpose was done.

$(flag 8)
EOF
cat > /srv/shares/domain-root/cleanup-todo.txt <<EOF
Follow-up for next quarter: audit every group's own DACL for
leftover Self-Membership/WriteProperty grants, not just account-level
ACLs. This one hid in plain sight for months.

$(flag 9)
EOF
echo "$(flag 10)" > /srv/shares/domain-root/root.txt
chmod -R a+rX /srv/shares/domain-root

cat >> /etc/samba/smb.conf <<EOF

[corp-share]
    path = /srv/shares/corp-share
    guest ok = yes
    browseable = yes
    read only = yes

[boardroom-restricted]
    path = /srv/shares/boardroom-restricted
    guest ok = no
    browseable = no
    read only = yes
    valid users = @"Domain Admins"

[domain-root]
    path = /srv/shares/domain-root
    guest ok = no
    browseable = no
    read only = yes
    valid users = ${DOMAIN}\\Administrator
EOF

# Reload smb.conf (new shares) without a full samba restart.
smbcontrol all reload-config >/dev/null 2>&1 || true

echo "[*] domainzero-legendary-domainfall ready."
wait -n
