FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

# Install essential services and tools
RUN apt-get update && apt-get install -y --no-install-recommends     openssh-server     vsftpd     nginx     sudo     curl     net-tools     procps     iproute2     python3     ca-certificates     && rm -rf /var/lib/apt/lists/*

# Copy configuration files
COPY docker/config/sshd_config /etc/ssh/sshd_config
COPY docker/config/vsftpd.conf /etc/vsftpd.conf
COPY docker/config/sudoers_exam /etc/sudoers_exam

# Copy web files
RUN rm -rf /var/www/html/*
COPY docker/web/ /var/www/html/

# Copy startup scripts and the assets entrypoint.sh expects alongside
# it (id_rsa/id_rsa.pub -- the intentionally-static key also embedded
# in security_backup.png's EXIF, not meant to be freshly regenerated
# per container -- and ssh_instructions.txt).
COPY docker/scripts/entrypoint.sh /scripts/entrypoint.sh
COPY docker/scripts/id_rsa /scripts/id_rsa
COPY docker/scripts/id_rsa.pub /scripts/id_rsa.pub
COPY docker/scripts/ssh_instructions.txt /scripts/ssh_instructions.txt
COPY docker/scripts/generate_flags.py /scripts/generate_flags.py
COPY docker/scripts/about.html.template /scripts/about.html.template
RUN chmod +x /scripts/entrypoint.sh

# Expose only the 3 designated challenge ports (+ passive FTP ports)
EXPOSE 80 21 2222 21100-21110

ENTRYPOINT ["/scripts/entrypoint.sh"]
