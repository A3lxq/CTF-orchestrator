FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

# debian:12-slim excludes man pages/docs at install time by default
# (/etc/dpkg/dpkg.cfg.d/docker) -- this box's own privesc mechanic
# needs a real man page to open, so that exclusion must go first.
RUN rm -f /etc/dpkg/dpkg.cfg.d/docker

RUN apt-get update && apt-get install -y --no-install-recommends \
        nginx-light \
        git \
        openssh-server \
        sudo \
        man-db \
        manpages \
        less \
        python3 \
        python3-pip \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/web /opt/templates /opt/app

COPY docker/requirements.txt /opt/app/requirements.txt
RUN pip3 install --break-system-packages --no-cache-dir -r /opt/app/requirements.txt

COPY docker/web/ /opt/web/
COPY docker/templates/ /opt/templates/
COPY docker/nginx-default.conf /etc/nginx/sites-available/default
COPY docker/generate_flags.py /opt/app/generate_flags.py
COPY docker/app.py /opt/app/app.py
COPY docker/vault.py /opt/app/vault.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 22 80 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
