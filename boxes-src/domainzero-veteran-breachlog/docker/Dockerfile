FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        samba samba-dsdb-modules samba-vfs-modules winbind krb5-user \
        ldap-utils python3 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/shares/siem-exports /opt/shares/ir-case-files /opt/shares/ir-privileged-ops

COPY docker/shares/siem-exports/ /opt/shares/siem-exports/
COPY docker/shares/ir-case-files/ /opt/shares/ir-case-files/
COPY docker/shares/ir-privileged-ops/ /opt/shares/ir-privileged-ops/
COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

# AD DC: DNS, Kerberos, LDAP/LDAPS, SMB, Global Catalog, RPC.
EXPOSE 53 88 135 139 389 445 464 636 3268 3269

ENTRYPOINT ["/opt/entrypoint.sh"]
