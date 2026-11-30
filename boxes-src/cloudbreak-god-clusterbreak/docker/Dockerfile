FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/app/data

COPY docker/requirements.txt /opt/app/requirements.txt
RUN pip install --no-cache-dir -r /opt/app/requirements.txt

COPY docker/generate_flags.py /opt/app/generate_flags.py
COPY docker/app.py /opt/app/app.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
