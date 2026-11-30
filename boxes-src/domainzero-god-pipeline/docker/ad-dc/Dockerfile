FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        samba samba-dsdb-modules samba-vfs-modules winbind krb5-user \
        ldap-utils python3 \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/shares/it-onboarding

COPY docker/ad-dc/shares/it-onboarding/ /opt/shares/it-onboarding/
COPY docker/ad-dc/generate_flags.py /opt/generate_flags.py
COPY docker/ad-dc/entrypoint.sh /opt/entrypoint.sh
COPY docker/ad-dc/init_hostsecrets.sh /opt/init_hostsecrets.sh
RUN chmod +x /opt/entrypoint.sh /opt/init_hostsecrets.sh

# AD DC: DNS, Kerberos, LDAP/LDAPS, SMB, Global Catalog, RPC.
EXPOSE 53 88 135 139 389 445 464 636 3268 3269

ENTRYPOINT ["/opt/entrypoint.sh"]
