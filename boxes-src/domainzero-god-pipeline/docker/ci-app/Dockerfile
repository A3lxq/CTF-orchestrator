FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-server smbclient ldap-utils \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/app

COPY docker/ci-app/requirements.txt /opt/app/requirements.txt
RUN pip install --no-cache-dir -r /opt/app/requirements.txt

COPY docker/ci-app/generate_flags.py /opt/app/generate_flags.py
COPY docker/ci-app/app.py /opt/app/app.py
COPY docker/ci-app/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 8080 22

ENTRYPOINT ["/opt/entrypoint.sh"]
