#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

REALM="DOMAINZERO.LOCAL"
DOMAIN="DOMAINZERO"
ADMIN_BOOTSTRAP_PASSWORD="Pr0vis10n-Only-2024!"  # provisioning-only, never meant to be found by a player
ANALYST_USER="a.reyes"
ANALYST_PASSWORD="Threat-Hunter-99!"  # fixed/narrative -- leaked via the DEBUG trace line in incident-2026-1118.log
SYNC_USER="svc-reports-sync"
SYNC_PASSWORD="Autumn-Sync-2024!"  # fixed/narrative -- deliberately weak, cracked from the kerberoast hash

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

# Forces RC4 end-to-end for this DC's own Kerberos traffic -- without
# this, a real Kerberoasting attempt against this Samba AD DC fails
# with KRB_AP_ERR_INAPP_CKSUM (confirmed by direct reproduction: the
# underlying protocol mechanism works fine via plain kinit/kvno, but
# Impacket's own GetUserSPNs.py -- and, it turns out, the etype
# negotiation this setting controls -- hits a checksum-type mismatch
# without it). Must be set BEFORE samba first starts below, not
# patched in afterward -- a live reload (smbcontrol/SIGHUP) was tried
# and confirmed NOT sufficient; the AD DC's embedded KDC only picks
# this up from smb.conf at its own startup.
sed -i "/\[global\]/a kerberos encryption types = legacy" /etc/samba/smb.conf

echo "[*] Creating domain accounts..."
for u in "${DECOY_USERS[@]}"; do
    samba-tool user create "$u" "${DECOY_PASSWORD}" >/dev/null
done
samba-tool user create "${ANALYST_USER}" "${ANALYST_PASSWORD}" >/dev/null
samba-tool user create "${SYNC_USER}" "${SYNC_PASSWORD}" >/dev/null
samba-tool group add IR-Responders >/dev/null
samba-tool group addmembers IR-Responders "${SYNC_USER}" >/dev/null
# The headline flag: a real SPN, making svc-reports-sync genuinely
# Kerberoastable (request a TGS for this SPN, extract the ticket's
# crackable hash, crack SYNC_PASSWORD offline).
samba-tool spn add "HTTP/dc1.${REALM,,}" "${SYNC_USER}" >/dev/null

# --- Start samba once so LDAPS is reachable for the attribute writes ---
samba -i &
echo "[*] Waiting for samba to come up..."
for i in $(seq 1 30); do
    if timeout 1 bash -c "echo > /dev/tcp/127.0.0.1/389" 2>/dev/null; then break; fi
    sleep 1
done
sleep 2

BASE_DN="DC=domainzero,DC=local"
ldap_set_description() {
    local cn="$1" value="$2"
    cat > /tmp/mod.ldif <<EOF
dn: CN=${cn},CN=Users,${BASE_DN}
changetype: modify
replace: description
description: ${value}
EOF
    LDAPTLS_REQCERT=never ldapmodify -x \
        -D "CN=Administrator,CN=Users,${BASE_DN}" -w "${ADMIN_BOOTSTRAP_PASSWORD}" \
        -H ldaps://127.0.0.1 -f /tmp/mod.ldif >/dev/null
}

# Flag 4: a.reyes's own description -- proves the credential leaked via
# the forensic log genuinely authenticates, plus a hint toward the
# Kerberoastable SPN account.
ldap_set_description "${ANALYST_USER}" \
    "$(flag 4) -- heads up, svc-reports-sync has an SPN set (HTTP/dc1.${REALM,,}) and nobody's gotten around to rotating its password since it was provisioned."
# Flag 5: svc-reports-sync's own description -- proves the cracked
# Kerberoast hash's password genuinely authenticates.
ldap_set_description "${SYNC_USER}" "$(flag 5)"
# Flag 10 (AD-native finale): krbtgt's own description, readable by any
# authenticated domain account under AD's own default ACLs -- same
# "no privilege left to separately earn at this point" convention this
# game's other AD boxes already use for their own finale, themed here
# around the box's own Kerberos headline technique.
ldap_set_description "krbtgt" "$(flag 10)"

# --- Custom file shares ------------------------------------------------
mkdir -p /srv/shares/siem-exports /srv/shares/ir-case-files /srv/shares/ir-privileged-ops
cp /opt/shares/siem-exports/* /srv/shares/siem-exports/
cp /opt/shares/ir-case-files/* /srv/shares/ir-case-files/
cp /opt/shares/ir-privileged-ops/* /srv/shares/ir-privileged-ops/

sed -i "s/FLAG1_PLACEHOLDER/$(flag 1)/" /srv/shares/siem-exports/welcome.txt
sed -i "s/FLAG2_PLACEHOLDER/$(flag 2)/" /srv/shares/siem-exports/case-index.txt
sed -i "s/FLAG3_PLACEHOLDER/$(flag 3)/" /srv/shares/siem-exports/incident-2026-1118.log
sed -i "s/FLAG6_PLACEHOLDER/$(flag 6)/" /srv/shares/ir-case-files/readme.txt
sed -i "s/FLAG7_PLACEHOLDER/$(flag 7)/" /srv/shares/ir-case-files/handoff-notes.txt
sed -i "s/FLAG8_PLACEHOLDER/$(flag 8)/" /srv/shares/ir-privileged-ops/access-confirmed.txt
sed -i "s/FLAG9_PLACEHOLDER/$(flag 9)/" /srv/shares/ir-privileged-ops/notes.txt
chmod -R a+rX /srv/shares

cat >> /etc/samba/smb.conf <<EOF

[siem-exports]
    path = /srv/shares/siem-exports
    guest ok = yes
    browseable = yes
    read only = yes

[ir-case-files]
    path = /srv/shares/ir-case-files
    guest ok = no
    browseable = no
    read only = yes
    valid users = ${DOMAIN}\\${SYNC_USER}, ${DOMAIN}\\Administrator

[ir-privileged-ops]
    path = /srv/shares/ir-privileged-ops
    guest ok = no
    browseable = no
    read only = yes
    valid users = @IR-Responders, ${DOMAIN}\\Administrator
EOF

# Reload smb.conf (new shares) without a full samba restart.
smbcontrol all reload-config >/dev/null 2>&1 || true

echo "[*] domainzero-veteran-breachlog ready."
wait -n
