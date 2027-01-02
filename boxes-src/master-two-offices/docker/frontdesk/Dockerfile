FROM debian:12-slim

RUN apt-get update -qq && apt-get install -y --no-install-recommends -qq \
        python3 python3-venv python3-pip \
        openssh-server cron supervisor \
        libxml2-dev libxslt1-dev \
        curl netcat-traditional \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /var/run/sshd /var/log/supervisor /opt/shared

RUN python3 -m venv /opt/venv
COPY docker/frontdesk/requirements.txt /opt/app/requirements.txt
RUN /opt/venv/bin/pip install -q --no-cache-dir --retries 10 --timeout 120 \
        -r /opt/app/requirements.txt

COPY docker/generate_flags.py /opt/shared/generate_flags.py
COPY docker/flagcrypto.py /opt/shared/flagcrypto.py
COPY docker/frontdesk/app.py /opt/app/app.py
COPY docker/frontdesk/templates/ /opt/app/templates/
COPY docker/frontdesk/static/ /opt/app/static/
COPY docker/frontdesk/entrypoint.sh /opt/entrypoint.sh
COPY docker/frontdesk/supervisord.conf /etc/supervisor/conf.d/ctf.conf

RUN chmod +x /opt/entrypoint.sh
RUN useradd -m -s /bin/bash clerk
# The app runs as this unprivileged account, not root and not clerk --
# otherwise its own XXE could read clerk's flag4.txt directly (app and
# clerk sharing a uid) in addition to root's flag5 (app running as
# root), skipping both the SSH pivot and the cron PATH-hijack privesc.
RUN useradd -m -s /usr/sbin/nologin svc

EXPOSE 22 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
