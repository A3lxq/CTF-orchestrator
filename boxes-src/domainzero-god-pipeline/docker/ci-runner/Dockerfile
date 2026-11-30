FROM python:3.11-slim

# Debian's own docker.io package on this image doesn't actually ship
# the `docker` CLI client binary (confirmed by direct inspection --
# only dockerd/docker-proxy/docker-init land in /usr/bin, no `docker`
# itself) -- same gap this project already hit once before for its
# own test-runner image. Install docker-ce-cli from the real upstream
# Docker apt repo instead, which is needed once a player steals this
# container's own mounted /var/run/docker.sock and wants to actually
# use it (the box's real "container escape" step).
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg \
    && chmod a+r /etc/apt/keyrings/docker.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian $(. /etc/os-release && echo $VERSION_CODENAME) stable" \
        > /etc/apt/sources.list.d/docker.list \
    && apt-get update && apt-get install -y --no-install-recommends docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/app

COPY docker/ci-runner/requirements.txt /opt/app/requirements.txt
RUN pip install --no-cache-dir -r /opt/app/requirements.txt

COPY docker/ci-runner/generate_flags.py /opt/app/generate_flags.py
COPY docker/ci-runner/app.py /opt/app/app.py
COPY docker/ci-runner/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 9090

ENTRYPOINT ["/opt/entrypoint.sh"]
